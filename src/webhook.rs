use std::sync::Arc;

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    routing::post,
};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use tokio::{net::TcpListener, task::JoinHandle};

use crate::events::{Alert, Alerts};

type Signature = Hmac<Sha256>;

#[derive(Clone)]
struct Webhook {
    secret: Arc<str>,
    org: Option<u64>,
    alerts: Alerts,
}

#[derive(Deserialize)]
struct Delivery {
    #[serde(rename = "orgId")]
    org: Option<u64>,
    alerts: Vec<Alert>,
}

pub(crate) fn serve(
    listener: TcpListener,
    alerts: Alerts,
    secret: String,
    org: Option<u64>,
) -> JoinHandle<()> {
    let app = Router::new()
        .route("/webhook", post(receive))
        .layer(DefaultBodyLimit::max(256 * 1024))
        .with_state(Webhook {
            secret: Arc::from(secret),
            org,
            alerts,
        });
    tokio::spawn(async move {
        if let Err(error) = axum::serve(listener, app).await {
            eprintln!("Grafana webhook listener stopped: {error}");
        }
    })
}

async fn receive(State(state): State<Webhook>, headers: HeaderMap, body: Bytes) -> StatusCode {
    if !authenticated(&headers, &body, state.secret.as_bytes()) {
        return StatusCode::UNAUTHORIZED;
    }
    let Ok(payload) = serde_json::from_slice::<Delivery>(&body) else {
        return StatusCode::BAD_REQUEST;
    };
    if state.org.is_some() && state.org != payload.org {
        return StatusCode::FORBIDDEN;
    }
    if state.alerts.ingest(payload.alerts).await.is_err() {
        return StatusCode::BAD_REQUEST;
    }
    StatusCode::NO_CONTENT
}

fn authenticated(headers: &HeaderMap, body: &[u8], secret: &[u8]) -> bool {
    if let Some(bearer) = headers
        .get(AUTHORIZATION)
        .and_then(|val| val.as_bytes().strip_prefix(b"Bearer "))
    {
        let mut expected = Signature::new_from_slice(secret).expect("HMAC accepts any key");
        expected.update(b"feno.grafana.webhook.bearer");
        let mut candidate = Signature::new_from_slice(bearer).expect("HMAC accepts any key");
        candidate.update(b"feno.grafana.webhook.bearer");
        if expected
            .verify_slice(&candidate.finalize().into_bytes())
            .is_ok()
        {
            return true;
        }
    }
    let Some(signature) = headers
        .get("x-grafana-alerting-signature")
        .and_then(|val| val.to_str().ok())
    else {
        return false;
    };
    let mut decoded = [0; 32];
    if hex::decode_to_slice(signature, &mut decoded).is_err() {
        return false;
    }
    let mut mac = Signature::new_from_slice(secret).expect("HMAC accepts any key");
    if let Some(timestamp) = headers.get("x-grafana-alerting-timestamp") {
        let Some(seconds) = timestamp
            .to_str()
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
        else {
            return false;
        };
        if seconds.abs_diff(feno_plugin_sdk::events::now_ms() / 1000) > 300 {
            return false;
        }
        mac.update(timestamp.as_bytes());
        mac.update(b":");
    }
    mac.update(body);
    mac.verify_slice(&decoded).is_ok()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::routing::get;
    use feno_plugin_sdk::{events::Sep3415EventSource, testing::spawn_tools_events};
    use serde_json::{Value, json};

    use super::*;

    #[tokio::test]
    async fn authenticated_webhooks_wake_stdio_stream_and_share_poll_cursor() {
        let grafana = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let root = format!("http://{}", grafana.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(
                grafana,
                Router::new().route(
                    "/api/alertmanager/grafana/api/v2/alerts",
                    get(|| async { "[]" }),
                ),
            )
            .await
            .unwrap();
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/webhook", listener.local_addr().unwrap());
        let plugin = crate::Grafana::new(&root, "mock", Some(7)).unwrap();
        let secret = "test-webhook-secret";
        let task = serve(listener, plugin.alerts.clone(), secret.to_owned(), Some(7));
        let client = reqwest::Client::new();
        let args = json!({"label_match":{"team":"ops"}});
        let mut resolved = plugin
            .poll_events("alert.resolved", &args, None, None, 10)
            .await
            .unwrap();
        let firing = json!({"orgId":7,"alerts":[alert("firing")]});
        assert_eq!(
            client
                .post(&endpoint)
                .json(&firing)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let wrong_org = json!({"orgId":8,"alerts":[alert("firing")]});
        assert_eq!(
            client
                .post(&endpoint)
                .bearer_auth(secret)
                .json(&wrong_org)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        let mut mcp = spawn_tools_events(plugin);
        mcp.initialize().await.unwrap();
        mcp.send(
            &json!({"jsonrpc":"2.0","id":1,"method":"events/stream","params":{
                "name":"alert.firing","arguments":args
            }}),
        )
        .await
        .unwrap();
        let response = timeout_frame(&mut mcp).await;
        assert_eq!(response["id"], 1);
        assert!(response["result"]["subscriptionId"].is_string());
        let active = timeout_frame(&mut mcp).await;
        assert_eq!(active["method"], "notifications/events/active");

        assert_eq!(
            client
                .post(&endpoint)
                .bearer_auth(secret)
                .json(&firing)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
        let occurrence = timeout_frame(&mut mcp).await;
        assert_eq!(occurrence["method"], "notifications/events/event");
        assert_eq!(
            occurrence["params"]["occurrence"]["eventId"],
            "grafana:firing:fp_webhook:1796083200000"
        );
        let _active = timeout_frame(&mut mcp).await;

        // Track the webhook-only active alert through the same signed poll watermark.
        mcp.send(
            &json!({"jsonrpc":"2.0","id":2,"method":"events/poll","params":{
                "name":"alert.resolved","arguments":args,"cursor":resolved.cursor
            }}),
        )
        .await
        .unwrap();
        let response = timeout_frame(&mut mcp).await;
        assert_eq!(response["id"], 2);
        assert_eq!(response["result"]["events"], json!([]));
        resolved.cursor = response["result"]["cursor"].as_str().map(str::to_owned);

        let body = json!({"orgId":7,"alerts":[alert("resolved")]}).to_string();
        let timestamp = (feno_plugin_sdk::events::now_ms() / 1000).to_string();
        let mut mac = Signature::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(format!("{timestamp}:{body}").as_bytes());
        let response = client
            .post(&endpoint)
            .header(
                "X-Grafana-Alerting-Signature",
                hex::encode(mac.finalize().into_bytes()),
            )
            .header("X-Grafana-Alerting-Timestamp", timestamp)
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        mcp.send(
            &json!({"jsonrpc":"2.0","id":3,"method":"events/poll","params":{
                "name":"alert.resolved","arguments":args,"cursor":resolved.cursor
            }}),
        )
        .await
        .unwrap();
        // The firing subscription may send a watermark-only update first.
        let result = loop {
            let response = timeout_frame(&mut mcp).await;
            if response["id"] == 3 {
                break response;
            }
            assert_eq!(response["method"], "notifications/events/active");
        };
        assert_eq!(
            result["result"]["events"][0]["eventId"],
            "grafana:resolved:fp_webhook:1796083200000"
        );
        assert_eq!(
            client
                .post(&endpoint)
                .bearer_auth(secret)
                .json(&firing)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(150), mcp.recv())
                .await
                .is_err()
        );
        mcp.shutdown().await.unwrap();
        task.abort();
    }

    fn alert(state: &str) -> Value {
        json!({"fingerprint":"fp_webhook","startsAt":"2026-12-01T00:00:00Z","status":state,"labels":{"team":"ops"}})
    }

    async fn timeout_frame(mcp: &mut feno_plugin_sdk::testing::StdioHarness) -> Value {
        tokio::time::timeout(Duration::from_secs(3), mcp.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
    }
}
