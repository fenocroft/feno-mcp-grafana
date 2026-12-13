use std::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
    time::Duration,
};

use anyhow::{Result, ensure};
use feno_plugin_sdk::{
    async_trait,
    events::{
        CursorCodec, EventDescriptor, EventOccurrence, EventStreamSink, EventsPollPage,
        McpEventDeliveryMode, Sep3415Error, Sep3415EventSource, now_ms,
    },
};
use globset::{Glob, GlobMatcher};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::{Mutex, watch};

use crate::{
    Grafana,
    tools::{clean, unix_ms},
};

pub(crate) const ALERTS: &[&str] = &["api", "alertmanager", "grafana", "api", "v2", "alerts"];
const FIRING: &str = "alert.firing";
const RESOLVED: &str = "alert.resolved";
const POLL_MS: u64 = 30_000;
const WEBHOOK_OVERLAY_MS: u64 = 60_000;
const JOURNAL_SIZE: usize = 256;
// 128 × at most 48 ASCII bytes plus timestamps fits the SDK's 16 KiB signed cursor.
const MAX_ACTIVE: usize = 128;

#[derive(Clone, Deserialize)]
pub(crate) struct Alert {
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default, rename = "startsAt", alias = "activeAt")]
    starts_at: String,
    #[serde(default, rename = "endsAt")]
    ends_at: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
    #[serde(default)]
    status: Value,
    #[serde(default, rename = "generatorURL")]
    generator_url: String,
}

impl Alert {
    pub fn state(&self) -> &str {
        self.status
            .as_str()
            .or_else(|| self.status["state"].as_str())
            .unwrap_or_default()
    }

    pub fn ended(&self, now: u64) -> bool {
        self.end_ms().is_some_and(|end| end <= now)
    }

    fn end_ms(&self) -> Option<u64> {
        unix_ms(&self.ends_at).filter(|ms| *ms > 0)
    }

    pub fn active(&self, now: u64) -> bool {
        self.state() == "active" && !self.ended(now)
    }

    fn start(&self) -> Result<u64> {
        ensure!(
            !self.fingerprint.is_empty()
                && self.fingerprint.len() <= 48
                && self
                    .fingerprint
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
            "invalid Grafana alert fingerprint"
        );
        unix_ms(&self.starts_at)
            .filter(|ms| *ms > 0)
            .ok_or_else(|| anyhow::anyhow!("invalid Grafana alert startsAt"))
    }

    pub fn summary(&self) -> Value {
        let labels = self
            .labels
            .iter()
            .take(16)
            .map(|(key, val)| (clean(key, 64), clean(val, 128)))
            .collect::<BTreeMap<_, _>>();
        // The generator URL is display-only; remove credentials, queries and fragments.
        let generator = reqwest::Url::parse(&self.generator_url)
            .ok()
            .and_then(|mut url| {
                if !matches!(url.scheme(), "http" | "https") {
                    return None;
                }
                url.set_username("").ok()?;
                url.set_password(None).ok()?;
                url.set_query(None);
                url.set_fragment(None);
                Some(clean(url.as_str(), 384))
            });
        json!({
            "severity":self.labels.get("severity").map(|val| clean(val,128)),
            "labels":labels,"summary":self.annotations.get("summary").map(|val| clean(val,256)),
            "startsAt":clean(&self.starts_at,64),"generatorURL":generator
        })
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Filter {
    severity: Option<String>,
    alertname_glob: Option<String>,
    #[serde(default)]
    label_match: BTreeMap<String, String>,
}

struct Subscription {
    firing: bool,
    filter: Filter,
    glob: Option<GlobMatcher>,
    codec: CursorCodec,
}

impl Subscription {
    fn matches(&self, alert: &Alert) -> bool {
        self.filter
            .severity
            .as_ref()
            .is_none_or(|val| alert.labels.get("severity") == Some(val))
            && self.glob.as_ref().is_none_or(|glob| {
                alert
                    .labels
                    .get("alertname")
                    .is_some_and(|name| glob.is_match(name))
            })
            && self
                .filter
                .label_match
                .iter()
                .all(|(key, val)| alert.labels.get(key) == Some(val))
    }
}

type Active = BTreeMap<String, u64>;

#[derive(Clone, Copy)]
enum Observation {
    Poll,
    StreamRefresh,
    Webhook,
}

#[derive(Serialize, Deserialize)]
struct Watermark {
    epoch: String,
    seq: u64,
    active: Active,
}

#[derive(Clone)]
struct Record {
    seq: u64,
    observed: u64,
    start: u64,
    firing: bool,
    alert: Alert,
}

#[derive(Default)]
struct Journal {
    seq: u64,
    records: VecDeque<Record>,
}

#[derive(Clone)]
pub(crate) struct Alerts {
    codec: CursorCodec,
    epoch: String,
    journal: Arc<Mutex<Journal>>,
    wake: watch::Sender<u64>,
}

impl Alerts {
    pub fn new(codec: CursorCodec, epoch: [u8; 32]) -> Self {
        Self {
            codec,
            epoch: hex::encode(&epoch[..16]),
            journal: Arc::default(),
            wake: watch::channel(0).0,
        }
    }

    pub async fn ingest(&self, alerts: Vec<Alert>) -> Result<()> {
        ensure!(
            alerts.len() <= JOURNAL_SIZE,
            "too many Grafana webhook alerts"
        );
        let changes = alerts
            .into_iter()
            .map(|alert| {
                let start = alert.start()?;
                let firing = match alert.state() {
                    "firing" => true,
                    "resolved" => false,
                    _ => anyhow::bail!("unknown Grafana webhook alert state"),
                };
                Ok((alert, start, firing))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut journal = self.journal.lock().await;
        let observed = now_ms();
        for (alert, start, firing) in changes {
            let latest = journal
                .records
                .iter()
                .rev()
                .find(|item| item.alert.fingerprint == alert.fingerprint);
            // Ignore retries and deliveries older than the latest known alert instance.
            if latest.is_some_and(|item| {
                item.start > start || (item.start == start && (!item.firing || firing))
            }) {
                continue;
            }
            journal.seq += 1;
            let seq = journal.seq;
            journal.records.push_back(Record {
                seq,
                observed,
                start,
                firing,
                alert,
            });
            if journal.records.len() > JOURNAL_SIZE {
                journal.records.pop_front();
            }
        }
        self.wake.send_if_modified(|seq| {
            if *seq == journal.seq {
                return false;
            }
            *seq = journal.seq;
            true
        });
        Ok(())
    }

    fn subscribe(&self, name: &str, args: &Value) -> Result<Subscription, Sep3415Error> {
        if !matches!(name, FIRING | RESOLVED) {
            return Err(Sep3415Error::invalid_params("unknown Grafana event"));
        }
        let filter: Filter = serde_json::from_value(args.clone())
            .map_err(|_| Sep3415Error::invalid_params("invalid alert filters"))?;
        if filter
            .severity
            .as_ref()
            .is_some_and(|val| name != FIRING || val.len() > 128)
            || filter.label_match.len() > 16
            || filter
                .label_match
                .iter()
                .any(|(key, val)| key.is_empty() || key.len() > 128 || val.len() > 256)
        {
            return Err(Sep3415Error::invalid_params(
                "invalid alert filter size or severity",
            ));
        }
        let glob = filter
            .alertname_glob
            .as_ref()
            .map(|pattern| {
                if pattern.len() > 256 {
                    return Err(Sep3415Error::invalid_params("alertname_glob too long"));
                }
                Ok(Glob::new(pattern)
                    .map_err(|_| Sep3415Error::invalid_params("invalid alertname_glob"))?
                    .compile_matcher())
            })
            .transpose()?;
        let scope = serde_json::to_vec(&(name, &filter))
            .map_err(|_| Sep3415Error::invalid_params("invalid filters"))?;
        Ok(Subscription {
            firing: name == FIRING,
            filter,
            glob,
            codec: self.codec.scoped(scope),
        })
    }
}

impl Grafana {
    async fn alert_page(
        &self,
        sub: &Subscription,
        cursor: Option<&str>,
        max_age_ms: Option<u64>,
        limit: usize,
        observation: Observation,
    ) -> Result<EventsPollPage, Sep3415Error> {
        let previous = cursor
            .map(|cursor| {
                let cursor = sub.codec.decode(cursor)?;
                serde_json::from_str::<Watermark>(&cursor.last_id)
                    .map_err(|_| Sep3415Error::InvalidCursor)
            })
            .transpose()?;
        let snapshot = if !matches!(observation, Observation::Webhook) || previous.is_none() {
            Some(self.client.get::<Vec<Alert>>(ALERTS).await?)
        } else {
            None
        };
        let now = now_ms();
        let (head, records) = {
            let journal = self.alerts.journal.lock().await;
            (journal.seq, journal.records.clone())
        };
        let mut page = EventsPollPage {
            next_poll_ms: Some(POLL_MS),
            ..Default::default()
        };
        let current = snapshot
            .map(|snapshot| current_alerts(snapshot, &records, sub, now))
            .transpose()?;
        let mut watermark = previous.unwrap_or_else(|| Watermark {
            epoch: self.alerts.epoch.clone(),
            // A new subscriber observes current state; it does not replay past webhooks.
            seq: head,
            active: if matches!(observation, Observation::Poll) {
                Active::new()
            } else {
                current
                    .iter()
                    .flatten()
                    .map(|(fp, (start, _))| (fp.clone(), *start))
                    .collect()
            },
        });
        if watermark.epoch != self.alerts.epoch {
            // A stable key retains the Alertmanager active set; process-local webhook history is lost.
            watermark.epoch.clone_from(&self.alerts.epoch);
            watermark.seq = head;
            page.truncated = true;
        } else if records
            .front()
            .is_some_and(|first| first.seq > watermark.seq.saturating_add(1))
        {
            page.truncated = true;
        }
        let requested_limit = limit.clamp(1, 100);
        let mut apply = |change: Change<'_>, mark: &mut Watermark| -> Result<bool, Sep3415Error> {
            let old = mark.active.get(change.fp).copied();
            let applies = if change.firing {
                old.is_none_or(|old| old < change.start)
            } else {
                old == Some(change.start)
            };
            let emit = applies
                && sub.firing == change.firing
                && max_age_ms.is_none_or(|max_age| now.saturating_sub(change.timestamp) <= max_age);
            if emit && page.events.len() == requested_limit {
                page.has_more = true;
                return Ok(false);
            }
            if applies {
                if change.firing {
                    mark.active.insert(change.fp.to_owned(), change.start);
                } else {
                    mark.active.remove(change.fp);
                }
            }
            if let Some(seq) = change.seq {
                mark.seq = seq;
            }
            if emit {
                page.events
                    .push(change.occurrence(encode(sub, mark, now)?)?);
            }
            Ok(true)
        };
        let after = watermark.seq;
        for record in records.iter().filter(|record| record.seq > after) {
            let fp = record.alert.fingerprint.as_str();
            let old = watermark.active.get(fp).copied();
            if record.firing && !sub.matches(&record.alert) {
                watermark.seq = record.seq;
                continue;
            }
            if record.firing && old.is_some_and(|old| old < record.start) {
                let old = old.expect("previous alert");
                if !apply(
                    Change::resolved(fp, old, record.observed, None),
                    &mut watermark,
                )? {
                    page.cursor = Some(encode(sub, &watermark, now)?);
                    return Ok(page);
                }
            }
            let timestamp = if record.firing {
                record.start
            } else {
                record
                    .alert
                    .end_ms()
                    .filter(|end| *end <= now)
                    .unwrap_or(record.observed)
            };
            let change = Change {
                fp,
                start: record.start,
                firing: record.firing,
                timestamp,
                alert: Some(&record.alert),
                seq: Some(record.seq),
            };
            if !apply(change, &mut watermark)? {
                page.cursor = Some(encode(sub, &watermark, now)?);
                return Ok(page);
            }
        }
        watermark.seq = head;
        if let Some(current) = &current {
            for (fp, start) in watermark.active.clone() {
                if current.get(&fp).is_some_and(|(seen, _)| *seen == start) {
                    continue;
                }
                if !apply(Change::resolved(&fp, start, now, None), &mut watermark)? {
                    page.cursor = Some(encode(sub, &watermark, now)?);
                    return Ok(page);
                }
            }
            for (fp, (start, alert)) in current {
                let change = Change {
                    fp,
                    start: *start,
                    firing: true,
                    timestamp: *start,
                    alert: Some(alert),
                    seq: None,
                };
                if !apply(change, &mut watermark)? {
                    break;
                }
            }
        }
        page.cursor = Some(encode(sub, &watermark, now)?);
        Ok(page)
    }
}

fn current_alerts(
    snapshot: Vec<Alert>,
    records: &VecDeque<Record>,
    sub: &Subscription,
    now: u64,
) -> Result<BTreeMap<String, (u64, Alert)>> {
    let mut current = BTreeMap::new();
    for alert in snapshot {
        ensure!(
            matches!(alert.state(), "active" | "suppressed" | "unprocessed"),
            "invalid Grafana Alertmanager status"
        );
        if alert.active(now) && sub.matches(&alert) {
            let start = alert.start()?;
            current.insert(alert.fingerprint.clone(), (start, alert));
        }
    }
    for record in records
        .iter()
        .filter(|record| now.saturating_sub(record.observed) < WEBHOOK_OVERLAY_MS)
    {
        let fp = &record.alert.fingerprint;
        if current
            .get(fp)
            .is_some_and(|(start, _)| *start > record.start)
        {
            continue;
        }
        if record.firing && sub.matches(&record.alert) && !record.alert.ended(now) {
            current.insert(fp.clone(), (record.start, record.alert.clone()));
        } else {
            current.remove(fp);
        }
    }
    ensure!(
        current.len() <= MAX_ACTIVE,
        "too many matching active alerts; narrow the subscription filter"
    );
    Ok(current)
}

fn encode(sub: &Subscription, mark: &Watermark, now: u64) -> Result<String, Sep3415Error> {
    if mark.active.len() > MAX_ACTIVE {
        return Err(Sep3415Error::upstream(
            "too many matching active alerts; narrow the subscription filter",
        ));
    }
    let state = serde_json::to_string(mark)
        .map_err(|_| Sep3415Error::upstream("could not serialize alert watermark"))?;
    sub.codec.encode(now, &state)
}

struct Change<'a> {
    fp: &'a str,
    start: u64,
    firing: bool,
    timestamp: u64,
    alert: Option<&'a Alert>,
    seq: Option<u64>,
}

impl<'a> Change<'a> {
    fn resolved(fp: &'a str, start: u64, timestamp: u64, alert: Option<&'a Alert>) -> Self {
        Self {
            fp,
            start,
            firing: false,
            timestamp,
            alert,
            seq: None,
        }
    }

    fn occurrence(&self, cursor: String) -> Result<EventOccurrence, Sep3415Error> {
        let event_type = if self.firing { "firing" } else { "resolved" };
        let mut data = self.alert.map_or_else(|| json!({}), Alert::summary);
        data["fingerprint"] = json!(self.fp);
        data["startsAtMs"] = json!(self.start);
        let timestamp =
            OffsetDateTime::from_unix_timestamp_nanos(i128::from(self.timestamp) * 1_000_000)
                .map_err(|_| Sep3415Error::upstream("invalid alert timestamp"))?
                .format(&Rfc3339)
                .map_err(|_| Sep3415Error::upstream("invalid alert timestamp"))?;
        Ok(EventOccurrence {
            event_id: format!("grafana:{event_type}:{}:{}", self.fp, self.start),
            name: format!("alert.{event_type}"),
            timestamp,
            data,
            cursor: Some(cursor),
        })
    }
}

#[async_trait]
impl Sep3415EventSource for Grafana {
    fn emit_bootstrap_events(&self) -> bool {
        true
    }

    fn descriptors(&self) -> Vec<EventDescriptor> {
        [FIRING,RESOLVED].into_iter().map(|name| {
            let firing = name == FIRING;
            let mut properties = json!({
                "alertname_glob":{"type":"string"},
                "label_match":{"type":"object","additionalProperties":{"type":"string"}}
            });
            if firing { properties["severity"] = json!({"type":"string"}); }
            EventDescriptor {
                name:name.to_owned(),
                description:if firing {"Grafana alert entered active state."} else {"Grafana alert left active state."}.to_owned(),
                input_schema:json!({"type":"object","properties":properties,"additionalProperties":false}),
                delivery:vec![McpEventDeliveryMode::Poll,McpEventDeliveryMode::Push],
            }
        }).collect()
    }

    async fn poll_events(
        &self,
        name: &str,
        args: &Value,
        cursor: Option<&str>,
        max_age_ms: Option<u64>,
        limit: usize,
    ) -> Result<EventsPollPage, Sep3415Error> {
        let sub = self.alerts.subscribe(name, args)?;
        self.alert_page(&sub, cursor, max_age_ms, limit, Observation::Poll)
            .await
    }

    async fn stream_events(
        &self,
        name: &str,
        args: &Value,
        cursor: Option<&str>,
        max_age_ms: Option<u64>,
        sink: EventStreamSink,
    ) -> Result<(), Sep3415Error> {
        let sub = self.alerts.subscribe(name, args)?;
        let mut wake = self.alerts.wake.subscribe();
        let mut cursor = cursor.map(str::to_owned);
        if let Some(initial) = &cursor {
            sub.codec.decode(initial)?;
            sink.active(initial.clone()).await?;
        }
        let mut refresh = true;
        let mut next_refresh = tokio::time::Instant::now();
        loop {
            let observation = if refresh {
                Observation::StreamRefresh
            } else {
                Observation::Webhook
            };
            match self
                .alert_page(&sub, cursor.as_deref(), max_age_ms, 100, observation)
                .await
            {
                Ok(page) => {
                    let mut truncated = page.truncated;
                    for event in page.events {
                        sink.emit(event, truncated).await?;
                        truncated = false;
                    }
                    if cursor != page.cursor {
                        if let Some(next) = &page.cursor {
                            sink.active(next.clone()).await?;
                        }
                        cursor = page.cursor;
                    }
                    if page.has_more {
                        continue;
                    }
                }
                // Keep an established stream available to webhooks during an upstream outage.
                Err(Sep3415Error::Upstream(error)) if refresh && cursor.is_some() => {
                    eprintln!("Grafana alert refresh failed: {error}");
                }
                Err(error) => return Err(error),
            }
            if refresh {
                next_refresh = tokio::time::Instant::now() + Duration::from_millis(POLL_MS);
            }
            refresh = tokio::select! {
                _ = sink.closed() => return Ok(()),
                _ = tokio::time::sleep_until(next_refresh) => true,
                _ = wake.changed() => false,
            };
        }
    }
}
