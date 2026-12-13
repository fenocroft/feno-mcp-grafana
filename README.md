# Grafana MCP server

`feno-mcp-grafana` is a stdio MCP server for Grafana OSS and Enterprise with
Unified Alerting (target versions 9.5–11+). It uses the Grafana API for dashboard
inspection, PromQL and LogQL queries, and alert transitions. It connects to
Prometheus-compatible datasources and Loki through Grafana's `/api/ds/query`;
the MCP server needs no direct datasource credentials.

## Run

Build with Rust 1.94 or later (`cargo build --locked --release`) or install the
`feno-mcp-grafana` release package. Configure the MCP host to launch
`feno-mcp-grafana` on stdio with these environment variables. Diagnostic output
goes to stderr. `feno-mcp-grafana --tools-json` works without credentials and
prints the six tool definitions.

| Variable | Purpose |
| --- | --- |
| `GRAFANA_URL` | Required HTTP(S) Grafana base URL. A reverse-proxy subpath is supported. |
| `GRAFANA_TOKEN` | Required Grafana service-account token. Use a Viewer token with access to the dashboards, datasources and alerting endpoints you need. |
| `GRAFANA_ORG_ID` | Optional positive organization ID, sent as `X-Grafana-Org-Id`. |
| `GRAFANA_CURSOR_KEY` | Optional stable signing key of at least 32 bytes. With no key, cursors expire when the process restarts. Use the same secret for successive processes serving the same Grafana instance and org. |
| `GRAFANA_WEBHOOK_BIND` | Optional webhook listener socket, e.g. `127.0.0.1:9481`. |
| `GRAFANA_WEBHOOK_SECRET` | Required with the webhook bind. Shared bearer token or Grafana HMAC secret. |

Use HTTPS for a remote Grafana. The HTTP client uses rustls and bundled WebPKI
roots, does not follow redirects, and caps Grafana responses at 16 MiB. Its
request timeout is 20 seconds. A token with only Viewer permissions will not
be able to create/expire silences or write annotations; those require the
corresponding alerting and annotation write permissions. Gate
`mcp.grafana.manage_silence_or_annotation` with `require_approval` in the MCP host.

## Tools

| Tool | Behavior |
| --- | --- |
| `list_datasources_and_dashboards` | Search dashboard titles/tags with optional datasource summaries. `limit` defaults to 25 and caps each list at 100. Datasource types are cached up to five minutes. |
| `get_dashboard_queries` | Extract `expr`, datasource UIDs, titles, units and thresholds from classic Grafana dashboard panels, including nested rows. `panel_filter` matches title substrings case-insensitively. Compact JSON is below 2 KiB; `truncated` signals omitted content. |
| `query_metrics` | PromQL for Prometheus-compatible datasources. Defaults to `now-1h` through `now`, and equal endpoints select an instant query. Returns up to 25 series and 120 points each (default 60); `min`, `max`, `avg` and `latest` use the finite samples returned by Grafana. Ordered bucket averages retain the first and last samples when the point budget permits. |
| `query_logs` | Loki LogQL, default `now-30m` through `now`, newest first (`BACKWARD`). Returns at most 200 lines (default 100), 1,024 characters per line and 16 KiB serialized JSON. Removes ANSI escapes and redacts recognized credentials, including Grafana service-account tokens. Redaction is pattern-based; it cannot recognize every secret format. |
| `list_alerts` | Group alerts by name from Alertmanager and Prometheus-compatible Grafana rules. `state` defaults to `firing`; also accepts `pending`, `suppressed` and `all`. Pass exact `name=value` label filters. Returns up to 50 instances and reports unavailable endpoints. |
| `manage_silence_or_annotation` | `create_silence` requires matchers, a comment in `text`, and a duration of 1–1,440 minutes. `expire_silence` requires `silence_id` (`text` can be empty). `post_annotation` requires `text` and accepts `dashboard_uid` and `tags`. |

Query windows accept `now`, `now-Ns`, `now-Nm`, `now-Nh`, `now-Nd`, `now-Nw`,
RFC 3339, or decimal Unix milliseconds. The maximum range is 31 days. Numeric
point timestamps and log `ts` values are Unix milliseconds. Grafana controls
datasource-side permissions, evaluation limits, and upstream retention.

## Alert events

- `alert.firing`: optional `severity`, `alertname_glob` and `label_match`.
- `alert.resolved`: optional `alertname_glob` and `label_match`.

Both support SEP-3415 `events/poll` and `events/stream`. The first
`alert.firing` poll reports currently active matching alerts (subject to the
page limit and `maxAgeMs`). The first `alert.resolved` poll records active
alerts so later polls can detect when they resolve. A new stream establishes
a baseline without replay. Save the returned signed cursor and resume with
the same event and filters. Firing IDs identify a fingerprint and its
`startsAt` in milliseconds; polling the same active alert does not emit it
again. Resolution is detected when a tracked alert disappears, no longer
reports `active`, or passes its `endsAt`. An inferred resolution has a
fingerprint and original start time; a webhook can also carry alert metadata.
Narrow the filter if more than 128 active alerts match a subscription.

The pinned SDK v0.1.0 currently suppresses occurrences on cursorless
`events/poll` responses over stdio, including the first `alert.firing` page.

Without webhooks, streams refresh Alertmanager every 30 seconds; an alert
that fires and resolves between observations can go unseen. To receive
updates immediately, point a Grafana Unified Alerting webhook contact point at
`POST /webhook` on the configured listener and enable resolved notifications:

- Set the contact point's authorization scheme to `Bearer` and its
  credentials to `GRAFANA_WEBHOOK_SECRET`; or use Grafana's HMAC-SHA256 option
  with the `X-Grafana-Alerting-Signature` header. If using timestamped HMAC,
  configure `X-Grafana-Alerting-Timestamp`; timestamps must be within five
  minutes of the listener's clock.
- Bind the plain HTTP listener to loopback or place it behind a trusted TLS
  proxy. If `GRAFANA_ORG_ID` is set, the webhook's `orgId` must match.
- Webhook replay is process-local and bounded to 256 records; recent webhook
  state takes precedence over polling for up to 60 seconds while Alertmanager
  catches up. A cursor with a stable key can still reconcile its active set
  after restart, but cannot recover webhook-only transitions lost on restart
  or journal overflow.

## Verify and package

`CARGO_BUILD_JOBS=3 cargo test --locked` exercises mock Grafana endpoints,
dashboard compression, high-cardinality queries, webhook authentication and
stdio events, alert cursors, and the SDK schema budget. CI also verifies the
920-token release budget and static musl binary. The shared release workflow
builds `.deb`, `.rpm` and `.tar.zst` artifacts for Linux amd64 and arm64.
