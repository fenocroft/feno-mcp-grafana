use std::{collections::BTreeMap, sync::LazyLock};

use anyhow::{Context, Result, bail, ensure};
use feno_plugin_sdk::{ToolPlugin, async_trait, redact::redact_secrets};
use regex::Regex;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{
    Grafana, downsample,
    events::{ALERTS, Alert},
};

const RULES: &[&str] = &["api", "prometheus", "grafana", "api", "v1", "rules"];
const SILENCES: &[&str] = &["api", "alertmanager", "grafana", "api", "v2", "silences"];
const MAX_SERIES: usize = 25;
const MAX_LOG_BYTES: usize = 16 * 1024;
const DASHBOARD_BYTES: usize = 2047;

pub fn tools() -> Vec<Value> {
    let string = json!({"type":"string"});
    let strings = json!({"type":"array","items":string});
    let tool = |name, description, properties, required, read_only| {
        json!({
            "name": name, "description": description,
            "inputSchema": {"type":"object","properties":properties,"required":required},
            "annotations":{"readOnlyHint":read_only}
        })
    };
    vec![
        tool(
            "list_datasources_and_dashboards",
            "Find datasources and dashboards.",
            json!({"query":string,"tag":string,"include_datasources":{"type":"boolean","default":true},
                "limit":{"type":"integer","minimum":1,"maximum":100,"default":25}}),
            json!([]),
            true,
        ),
        tool(
            "get_dashboard_queries",
            "Extract panel queries and thresholds.",
            json!({"dashboard_uid":string,"panel_filter":string}),
            json!(["dashboard_uid"]),
            true,
        ),
        tool(
            "query_metrics",
            "Summarize PromQL series via Grafana.",
            json!({"datasource_uid":string,"expr":string,"start":{"type":"string","default":"now-1h"},
                "end":{"type":"string","default":"now"},"max_points":{"type":"integer","minimum":1,"maximum":120,"default":60}}),
            json!(["datasource_uid", "expr"]),
            true,
        ),
        tool(
            "query_logs",
            "Return bounded, redacted Loki logs.",
            json!({"datasource_uid":string,"expr":string,"start":{"type":"string","default":"now-30m"},
                "end":{"type":"string","default":"now"},"limit":{"type":"integer","minimum":1,"maximum":200,"default":100},
                "direction":{"enum":["BACKWARD","FORWARD"]}}),
            json!(["datasource_uid", "expr"]),
            true,
        ),
        tool(
            "list_alerts",
            "List matching Unified Alerting alerts.",
            json!({"state":{"enum":["firing","pending","suppressed","all"]},"label_filters":strings}),
            json!([]),
            true,
        ),
        tool(
            "manage_silence_or_annotation",
            "Create or expire a silence, or post an annotation.",
            json!({"action":{"enum":["create_silence","expire_silence","post_annotation"]},
                "matchers":{"type":"array","items":{"type":"object","properties":{"name":string,"value":string,"isRegex":{"type":"boolean"}},
                    "required":["name","value","isRegex"]}},
                "duration_minutes":{"type":"integer","minimum":1,"maximum":1440},"silence_id":string,
                "dashboard_uid":string,"text":string,"tags":strings}),
            json!(["action", "text"]),
            false,
        ),
    ]
}

#[async_trait]
impl ToolPlugin for Grafana {
    fn tools(&self) -> Vec<Value> {
        tools()
    }

    async fn call(&self, name: &str, arguments: Value) -> Result<Value> {
        match name {
            "list_datasources_and_dashboards" => self.list(decode(arguments)?).await,
            "get_dashboard_queries" => self.dashboard(decode(arguments)?).await,
            "query_metrics" => self.metrics(decode(arguments)?).await,
            "query_logs" => self.logs(decode(arguments)?).await,
            "list_alerts" => self.list_alerts(decode(arguments)?).await,
            "manage_silence_or_annotation" => self.manage(decode(arguments)?).await,
            _ => bail!("unknown Grafana tool"),
        }
    }
}

fn decode<T: DeserializeOwned>(arguments: Value) -> Result<T> {
    serde_json::from_value(arguments).map_err(|_| anyhow::anyhow!("invalid tool arguments"))
}

#[derive(Deserialize)]
struct List {
    query: Option<String>,
    tag: Option<String>,
    include_datasources: Option<bool>,
    limit: Option<u8>,
}

#[derive(Deserialize)]
struct Dashboard {
    dashboard_uid: String,
    panel_filter: Option<String>,
}

#[derive(Deserialize)]
struct Query {
    datasource_uid: String,
    expr: String,
    start: Option<String>,
    end: Option<String>,
}

#[derive(Deserialize)]
struct Metrics {
    #[serde(flatten)]
    query: Query,
    max_points: Option<u16>,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "UPPERCASE")]
enum Direction {
    #[default]
    Backward,
    Forward,
}

#[derive(Deserialize)]
struct Logs {
    #[serde(flatten)]
    query: Query,
    limit: Option<u16>,
    #[serde(default)]
    direction: Direction,
}

#[derive(Default, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AlertState {
    #[default]
    Firing,
    Pending,
    Suppressed,
    All,
}

#[derive(Deserialize)]
struct ListAlerts {
    #[serde(default)]
    state: AlertState,
    #[serde(default)]
    label_filters: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    CreateSilence,
    ExpireSilence,
    PostAnnotation,
}

#[derive(Deserialize, Serialize)]
struct Matcher {
    name: String,
    value: String,
    #[serde(rename = "isRegex")]
    is_regex: bool,
}

#[derive(Deserialize)]
struct Manage {
    action: Action,
    matchers: Option<Vec<Matcher>>,
    duration_minutes: Option<u32>,
    silence_id: Option<String>,
    dashboard_uid: Option<String>,
    text: String,
    tags: Option<Vec<String>>,
}

impl Grafana {
    async fn list(&self, args: List) -> Result<Value> {
        let limit = usize::from(args.limit.unwrap_or(25).clamp(1, 100));
        let mut query = vec![("type", "dash-db".to_owned()), ("limit", limit.to_string())];
        for (name, value) in [("query", args.query), ("tag", args.tag)] {
            if let Some(value) = value {
                ensure!(value.len() <= 512, "{name} is too long");
                query.push((name, value));
            }
        }
        let search = self
            .client
            .get_query::<Vec<Value>>(&["api", "search"], &query);
        let sources = async {
            if args.include_datasources.unwrap_or(true) {
                self.client.get::<Vec<Value>>(&["api", "datasources"]).await
            } else {
                Ok(Vec::new())
            }
        };
        let (dashboards, sources) = tokio::try_join!(search, sources)?;
        let mut datasources = Vec::new();
        for source in sources.iter().take(limit) {
            if let (Some(uid), Some(kind)) = (source["uid"].as_str(), source["type"].as_str()) {
                self.client.cache_type(uid, kind).await;
            }
            datasources.push(
                json!({"uid":field(source,"uid",128),"name":field(source,"name",256),
                "type":field(source,"type",100)}),
            );
        }
        let dashboards = dashboards.iter().take(limit).map(|dashboard| json!({
            "uid":field(dashboard,"uid",128),"title":field(dashboard,"title",256),
            "folder":field(dashboard,"folderTitle",256),"tags":strings_at(dashboard,"tags",16,64)
        })).collect::<Vec<_>>();
        Ok(json!({"datasources":datasources,"dashboards":dashboards}))
    }

    async fn dashboard(&self, args: Dashboard) -> Result<Value> {
        identifier(&args.dashboard_uid)?;
        ensure!(
            args.panel_filter
                .as_ref()
                .is_none_or(|filter| filter.len() <= 512),
            "panel_filter is too long"
        );
        let result: Value = self
            .client
            .get(&["api", "dashboards", "uid", &args.dashboard_uid])
            .await?;
        let mut pending = Vec::new();
        append_panels(&mut pending, &result["dashboard"]["panels"]);
        append_panels(&mut pending, &result["dashboard"]["rows"]);
        let filter = args.panel_filter.map(|filter| filter.to_lowercase());
        let mut panels = Vec::new();
        let mut panel_thresholds = Vec::new();
        let mut bytes = json!({"panels":[],"truncated":false}).to_string().len();
        let mut truncated = false;
        while let Some(panel) = pending.pop() {
            append_panels(&mut pending, &panel["panels"]);
            let title = panel["title"].as_str().unwrap_or_default();
            if filter
                .as_ref()
                .is_some_and(|filter| !title.to_lowercase().contains(filter))
            {
                continue;
            }
            let targets = panel["targets"].as_array().into_iter().flatten();
            let defaults = &panel["fieldConfig"]["defaults"];
            let mut entry = json!({"title":clean(title,160),"queries":[]});
            if let Some(unit) = defaults["unit"]
                .as_str()
                .or_else(|| panel["yaxes"][0]["format"].as_str())
            {
                entry["unit"] = json!(clean(unit, 64));
            }
            let mut size = entry.to_string().len();
            let separator = usize::from(!panels.is_empty());
            for target in targets {
                let Some(expr) = target["expr"].as_str() else {
                    continue;
                };
                if expr.len() > DASHBOARD_BYTES {
                    truncated = true;
                    continue;
                }
                let datasource = target
                    .get("datasource")
                    .filter(|value| !value.is_null())
                    .unwrap_or(&panel["datasource"]);
                let uid = datasource.as_str().or_else(|| datasource["uid"].as_str());
                let mut query = json!({"expr":clean(expr,DASHBOARD_BYTES)});
                if let Some(uid) = uid {
                    query["datasource_uid"] = json!(clean(uid, 128));
                }
                let queries = entry["queries"].as_array_mut().expect("query array");
                let query_size = query.to_string().len() + usize::from(!queries.is_empty());
                if bytes + size + separator + query_size > DASHBOARD_BYTES {
                    truncated = true;
                    continue;
                }
                queries.push(query);
                size += query_size;
            }
            if !entry["queries"].as_array().expect("query array").is_empty() {
                bytes += size + separator;
                panels.push(entry);
                panel_thresholds.push(
                    defaults
                        .get("thresholds")
                        .or_else(|| panel.get("thresholds")),
                );
            }
        }
        // Keep raw queries ahead of threshold metadata when the dashboard hits the cap.
        for (panel, thresholds) in panels.iter_mut().zip(panel_thresholds) {
            if let Some(thresholds) = thresholds {
                let thresholds = scrub(thresholds.clone());
                let size = r#","thresholds":"#.len() + thresholds.to_string().len();
                if bytes + size <= DASHBOARD_BYTES {
                    bytes += size;
                    panel["thresholds"] = thresholds;
                } else {
                    truncated = true;
                }
            }
        }
        Ok(json!({"panels":panels,"truncated":truncated}))
    }

    async fn metrics(&self, args: Metrics) -> Result<Value> {
        let max_points = usize::from(args.max_points.unwrap_or(60).clamp(1, 120));
        let (from, to, kind) = self.prepare(&args.query, "now-1h").await?;
        ensure!(
            matches!(
                kind.as_str(),
                "prometheus" | "victoriametrics" | "victoriametrics-metrics-datasource" | "mimir"
            ),
            "query_metrics requires a Prometheus-compatible datasource"
        );
        let instant = from == to;
        let interval = (to - from).max(1).div_ceil(max_points as u64);
        let frames = self
            .query_frames(
                from,
                to,
                json!({
                    "datasource":{"uid":args.query.datasource_uid,"type":kind},
                    "expr":args.query.expr,"intervalMs":interval,"maxDataPoints":max_points,
                    "instant":instant,"range":!instant,"format":"time_series",
                    "queryType":if instant {"instant"} else {"range"}
                }),
            )
            .await?;
        let mut series = Vec::new();
        let mut truncated = false;
        for frame in &frames {
            let (fields, columns) = dataframe(frame)?;
            let Some(times) = time_column(fields, columns) else {
                continue;
            };
            for (field, values) in fields.iter().zip(columns) {
                if field["type"] != "number" {
                    continue;
                }
                if series.len() == MAX_SERIES {
                    truncated = true;
                    break;
                }
                let Some(values) = values.as_array() else {
                    continue;
                };
                let points = times
                    .iter()
                    .zip(values)
                    .filter_map(|(time, value)| {
                        let value = value.as_f64()?;
                        value.is_finite().then_some((timestamp(time)?, value))
                    })
                    .collect();
                if let Some(mut summary) = downsample::summarize(points, max_points) {
                    summary["name"] = self::field(field, "name", 128);
                    summary["labels"] = json!(labels(&field["labels"], 12));
                    series.push(summary);
                }
            }
            if truncated {
                break;
            }
        }
        Ok(json!({"intervalMs":interval,"series":series,"truncated":truncated}))
    }

    async fn logs(&self, args: Logs) -> Result<Value> {
        let limit = usize::from(args.limit.unwrap_or(100).clamp(1, 200));
        let (from, to, kind) = self.prepare(&args.query, "now-30m").await?;
        ensure!(kind == "loki", "query_logs requires a Loki datasource");
        ensure!(from < to, "log queries require a nonempty time range");
        let frames = self.query_frames(from, to, json!({
            "datasource":{"uid":args.query.datasource_uid,"type":kind},"expr":args.query.expr,
            "queryType":"range","direction":args.direction,"maxLines":limit,"maxDataPoints":limit,
            "intervalMs":(to-from).div_ceil(limit as u64)
        })).await?;
        // Keep only the best candidates across all stream frames before cleaning their text.
        let mut rows = BTreeMap::new();
        let mut ordinal = 0usize;
        let mut truncated = false;
        for frame in &frames {
            let (fields, columns) = dataframe(frame)?;
            let Some(times) = time_column(fields, columns) else {
                continue;
            };
            let line = fields
                .iter()
                .position(|field| {
                    field["type"] == "string"
                        && field["name"].as_str().is_some_and(|name| {
                            name.eq_ignore_ascii_case("line") || name.eq_ignore_ascii_case("body")
                        })
                })
                .or_else(|| fields.iter().position(|field| field["type"] == "string"));
            let Some(lines) = line.and_then(|index| columns[index].as_array()) else {
                continue;
            };
            let nanos = fields
                .iter()
                .position(|field| field["name"] == "tsNs")
                .and_then(|index| columns[index].as_array());
            for (index, (time, line)) in times.iter().zip(lines).enumerate() {
                let (Some(time), Some(line)) = (timestamp(time), line.as_str()) else {
                    continue;
                };
                let order = nanos
                    .and_then(|array| array.get(index))
                    .and_then(Value::as_str)
                    .and_then(|value| value.parse::<i128>().ok())
                    .unwrap_or(i128::from(time) * 1_000_000);
                let order = match args.direction {
                    Direction::Forward => order,
                    Direction::Backward => order.saturating_neg(),
                };
                rows.insert((order, ordinal), (time, line));
                ordinal += 1;
                if rows.len() > limit {
                    rows.pop_last();
                    truncated = true;
                }
            }
        }
        let mut lines = Vec::new();
        let mut bytes = json!({"lines":[],"truncated":false}).to_string().len();
        for (time, line) in rows.into_values() {
            let cleaned = clean(line, usize::MAX);
            let line = char_prefix(&cleaned, 1024);
            truncated |= line.len() < cleaned.len();
            let row = json!({"ts":time,"line":line});
            let size = row.to_string().len() + usize::from(!lines.is_empty());
            if bytes + size > MAX_LOG_BYTES {
                truncated = true;
                break;
            }
            bytes += size;
            lines.push(row);
        }
        Ok(json!({"lines":lines,"truncated":truncated}))
    }

    async fn prepare(&self, query: &Query, default_start: &str) -> Result<(u64, u64, String)> {
        identifier(&query.datasource_uid)?;
        ensure!(
            !query.expr.trim().is_empty() && query.expr.len() <= 16 * 1024,
            "invalid query expression length"
        );
        let now = feno_plugin_sdk::events::now_ms();
        let from = parse_time(query.start.as_deref().unwrap_or(default_start), now)?;
        let to = parse_time(query.end.as_deref().unwrap_or("now"), now)?;
        ensure!(
            from <= to && to - from <= 31 * 86_400_000,
            "query range must be ordered and at most 31 days"
        );
        Ok((
            from,
            to,
            self.client.datasource_type(&query.datasource_uid).await?,
        ))
    }

    async fn query_frames(&self, from: u64, to: u64, mut query: Value) -> Result<Vec<Value>> {
        query["refId"] = json!("A");
        let mut response: Value = self
            .client
            .post(
                &["api", "ds", "query"],
                &json!({
                    "from":from.to_string(),"to":to.to_string(),"queries":[query]
                }),
            )
            .await?;
        let result = response
            .get_mut("results")
            .and_then(|results| results.get_mut("A"))
            .and_then(Value::as_object_mut)
            .context("missing Grafana query result A")?;
        ensure!(
            result.get("error").is_none_or(Value::is_null)
                && result.get("status").and_then(Value::as_u64).unwrap_or(200) < 400,
            "Grafana datasource query failed"
        );
        match result.get_mut("frames") {
            Some(Value::Array(frames)) => Ok(std::mem::take(frames)),
            None | Some(Value::Null) => Ok(Vec::new()),
            _ => bail!("invalid Grafana datasource frames"),
        }
    }

    async fn list_alerts(&self, args: ListAlerts) -> Result<Value> {
        ensure!(args.label_filters.len() <= 16, "at most 16 label filters");
        let filters = args
            .label_filters
            .iter()
            .map(|filter| {
                let (key, value) = filter
                    .split_once('=')
                    .context("label filters must use name=value")?;
                ensure!(
                    !key.is_empty() && filter.len() <= 512,
                    "invalid label filter"
                );
                Ok((key, value))
            })
            .collect::<Result<Vec<_>>>()?;
        let (manager, rules) = tokio::join!(
            self.client.get::<Vec<Alert>>(ALERTS),
            self.client.get::<Value>(RULES)
        );
        if manager.is_err() && rules.is_err() {
            bail!("Grafana Alertmanager and rules endpoints both failed");
        }
        let mut grouped = BTreeMap::<String, Vec<Value>>::new();
        let mut seen = std::collections::HashSet::new();
        let mut truncated = false;
        let mut append = |alert: &Alert, state: AlertState, name: Option<&str>| {
            if (args.state != AlertState::All && args.state != state)
                || filters
                    .iter()
                    .any(|(key, value)| alert.labels.get(*key).map(String::as_str) != Some(*value))
            {
                return;
            }
            if seen.contains(&alert.labels) {
                return;
            }
            if seen.len() == 50 {
                truncated = true;
                return;
            }
            seen.insert(alert.labels.clone());
            let name = clean(
                alert
                    .labels
                    .get("alertname")
                    .map(String::as_str)
                    .or(name)
                    .unwrap_or("unknown"),
                128,
            );
            let state = match state {
                AlertState::Firing => "firing",
                AlertState::Pending => "pending",
                AlertState::Suppressed => "suppressed",
                AlertState::All => unreachable!(),
            };
            let mut data = alert.summary();
            data["state"] = json!(state);
            grouped.entry(name).or_default().push(data);
        };
        let mut unavailable = Vec::new();
        match &manager {
            Ok(alerts) => {
                let now = feno_plugin_sdk::events::now_ms();
                for alert in alerts {
                    if alert.active(now) {
                        append(alert, AlertState::Firing, None);
                    } else if alert.state() == "suppressed" && !alert.ended(now) {
                        append(alert, AlertState::Suppressed, None);
                    }
                }
            }
            Err(_) => unavailable.push("alertmanager"),
        }
        let managed_labels = manager
            .as_ref()
            .ok()
            .into_iter()
            .flatten()
            .map(|alert| &alert.labels)
            .collect::<std::collections::HashSet<_>>();
        match rules {
            Ok(rules) if rules["data"]["groups"].is_array() => {
                for group in rules["data"]["groups"].as_array().into_iter().flatten() {
                    for rule in group["rules"].as_array().into_iter().flatten() {
                        for instance in rule["alerts"].as_array().into_iter().flatten() {
                            let state = match instance["state"].as_str() {
                                Some("pending") => AlertState::Pending,
                                Some("firing") => AlertState::Firing,
                                _ => continue,
                            };
                            if let Ok(mut alert) = serde_json::from_value::<Alert>(instance.clone())
                            {
                                if let Some(name) = rule["name"].as_str() {
                                    alert
                                        .labels
                                        .entry("alertname".to_owned())
                                        .or_insert_with(|| name.to_owned());
                                }
                                if state == AlertState::Firing
                                    && managed_labels.contains(&alert.labels)
                                {
                                    continue;
                                }
                                append(&alert, state, rule["name"].as_str());
                            }
                        }
                    }
                }
            }
            _ => unavailable.push("rules"),
        }
        ensure!(
            unavailable.len() < 2,
            "Grafana Alertmanager and rules endpoints both failed"
        );
        Ok(json!({"groups":grouped,"unavailable":unavailable,"truncated":truncated}))
    }

    async fn manage(&self, args: Manage) -> Result<Value> {
        ensure!(args.text.len() <= 4096, "text exceeds 4096 bytes");
        match args.action {
            Action::CreateSilence => {
                let matchers = args.matchers.context("matchers are required")?;
                ensure!(
                    (1..=16).contains(&matchers.len())
                        && matchers.iter().all(|matcher| {
                            !matcher.name.is_empty()
                                && matcher.name.len() <= 128
                                && matcher.value.len() <= 512
                        }),
                    "invalid silence matchers"
                );
                let duration = args
                    .duration_minutes
                    .context("duration_minutes is required")?;
                ensure!(
                    (1..=1440).contains(&duration),
                    "silence duration must be 1–1440 minutes"
                );
                ensure!(!args.text.trim().is_empty(), "silence requires a comment");
                let start = OffsetDateTime::now_utc();
                let end = start + Duration::minutes(i64::from(duration));
                let response: Value = self.client.post(SILENCES,&json!({
                    "matchers": matchers,"startsAt":start.format(&Rfc3339)?,"endsAt":end.format(&Rfc3339)?,
                    "createdBy":"feno-mcp-grafana","comment":args.text
                })).await?;
                Ok(
                    json!({"silence_id":response["silenceID"].as_str().context("missing silenceID")?}),
                )
            }
            Action::ExpireSilence => {
                let id = args.silence_id.context("silence_id is required")?;
                identifier(&id)?;
                let mut path = SILENCES.to_vec();
                *path.last_mut().expect("silences path") = "silence";
                path.push(&id);
                self.client.delete(&path).await?;
                Ok(json!({"silence_id":id,"expired":true}))
            }
            Action::PostAnnotation => {
                ensure!(!args.text.trim().is_empty(), "annotation requires text");
                let tags = args.tags.unwrap_or_default();
                ensure!(
                    tags.len() <= 16 && tags.iter().all(|tag| tag.len() <= 128),
                    "invalid annotation tags"
                );
                let mut body =
                    json!({"text":args.text,"tags":tags,"time":feno_plugin_sdk::events::now_ms()});
                if let Some(uid) = &args.dashboard_uid {
                    identifier(uid)?;
                    body["dashboardUID"] = json!(uid);
                }
                let response: Value = self.client.post(&["api", "annotations"], &body).await?;
                Ok(
                    json!({"annotation_id":response["id"].as_u64().context("missing annotation id")?}),
                )
            }
        }
    }
}

fn append_panels<'a>(pending: &mut Vec<&'a Value>, panels: &'a Value) {
    pending.extend(panels.as_array().into_iter().flatten().rev());
}

fn dataframe(frame: &Value) -> Result<(&[Value], &[Value])> {
    let fields = frame["schema"]["fields"]
        .as_array()
        .context("Grafana frame has no fields")?;
    let values = frame["data"]["values"]
        .as_array()
        .context("Grafana frame has no values")?;
    ensure!(
        fields.len() == values.len(),
        "Grafana frame fields and columns disagree"
    );
    Ok((fields, values))
}

fn time_column<'a>(fields: &[Value], columns: &'a [Value]) -> Option<&'a Vec<Value>> {
    fields
        .iter()
        .position(|field| field["type"] == "time")
        .and_then(|index| columns[index].as_array())
}

fn timestamp(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| {
        let text = value.as_str()?;
        text.parse()
            .ok()
            .or_else(|| i64::try_from(unix_ms(text)?).ok())
    })
}

pub(crate) fn unix_ms(text: &str) -> Option<u64> {
    let time = OffsetDateTime::parse(text, &Rfc3339).ok()?;
    u64::try_from(time.unix_timestamp_nanos() / 1_000_000).ok()
}

fn parse_time(input: &str, now: u64) -> Result<u64> {
    if input == "now" {
        return Ok(now);
    }
    if let Some(relative) = input.strip_prefix("now-") {
        let (amount, unit) = relative
            .split_at_checked(relative.len().saturating_sub(1))
            .context("invalid relative time")?;
        let multiplier = match unit {
            "s" => 1000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            "w" => 604_800_000,
            _ => bail!("invalid relative time unit"),
        };
        return amount
            .parse::<u64>()
            .ok()
            .and_then(|n| n.checked_mul(multiplier))
            .and_then(|n| now.checked_sub(n))
            .context("invalid relative time");
    }
    input
        .parse::<u64>()
        .ok()
        .or_else(|| unix_ms(input))
        .filter(|ms| *ms <= i64::MAX as u64)
        .context("time must be now, now-N[s|m|h|d|w], epoch milliseconds, or RFC3339")
}

fn identifier(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
            && !matches!(value, "." | ".."),
        "invalid Grafana identifier"
    );
    Ok(())
}

static ANSI: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?:\x1b\]|\x{009d})[^\x07\x1b\x{009c}]*(?:\x07|\x1b\\|\x{009c})|(?:\x1b\[|\x{009b})[0-?]*[ -/]*[@-~]|\x1b[ -/]*[@-Z\\-_]"
).expect("valid ANSI pattern")
});
static GRAFANA_SECRETS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:glsa_|eyJrIjoi)[a-z0-9_+/=-]+|\bbearer[ \t]+[a-z0-9._~+/=-]+")
        .expect("valid token pattern")
});

pub(crate) fn clean(text: &str, bytes: usize) -> String {
    let stripped: String = ANSI
        .replace_all(text, "")
        .chars()
        .filter(|ch| !ch.is_control() || matches!(ch, '\t' | '\n' | '\r'))
        .collect();
    let redacted = redact_secrets(&stripped);
    let redacted = GRAFANA_SECRETS.replace_all(&redacted, "[REDACTED]");
    redacted[..redacted.floor_char_boundary(bytes.min(redacted.len()))].to_owned()
}

fn char_prefix(text: &str, count: usize) -> &str {
    &text[..text
        .char_indices()
        .nth(count)
        .map_or(text.len(), |(index, _)| index)]
}

fn field(value: &Value, name: &str, max: usize) -> Value {
    value[name]
        .as_str()
        .map_or(Value::Null, |text| json!(clean(text, max)))
}

fn strings_at(value: &Value, name: &str, limit: usize, max: usize) -> Vec<String> {
    value[name]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .take(limit)
        .map(|text| clean(text, max))
        .collect()
}

fn labels(value: &Value, limit: usize) -> BTreeMap<String, String> {
    value
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(key, value)| Some((clean(key, 64), clean(value.as_str()?, 128))))
        .take(limit)
        .collect()
}

fn scrub(value: Value) -> Value {
    match value {
        Value::String(text) => json!(clean(&text, 256)),
        Value::Array(entries) => Value::Array(entries.into_iter().take(16).map(scrub).collect()),
        Value::Object(entries) => Value::Object(
            entries
                .into_iter()
                .take(16)
                .map(|(key, value)| (clean(&key, 64), scrub(value)))
                .collect(),
        ),
        value => value,
    }
}
