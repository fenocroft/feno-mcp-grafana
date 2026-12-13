use std::sync::atomic::{AtomicUsize, Ordering};

use axum::{Router, extract::Request, routing::any};
use feno_mcp_grafana::Grafana;
use feno_plugin_sdk::{
    ToolPlugin,
    events::{EventsPollPage, JSONRPC_INVALID_CURSOR, Sep3415EventSource},
    testing::{StdioHarness, assert_token_budget, spawn_tools_events},
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

async fn mock(
    handler: impl Fn(Request, Value) -> Value + Clone + Send + Sync + 'static,
) -> Grafana {
    let server = Router::new().fallback(any(move |request: Request| {
        let handler = handler.clone();
        async move {
            assert_eq!(
                request.headers()["authorization"],
                "Bearer fake-grafana-token"
            );
            assert_eq!(request.headers()["x-grafana-org-id"], "7");
            let (parts, body) = request.into_parts();
            let body = axum::body::to_bytes(body, 64 * 1024).await.unwrap();
            let value = serde_json::from_slice(&body).unwrap_or_default();
            handler(Request::from_parts(parts, axum::body::Body::empty()), value).to_string()
        }
    }));
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(socket, server).await.unwrap() });
    Grafana::new(
        &format!("http://{addr}/grafana/"),
        "fake-grafana-token",
        Some(7),
    )
    .unwrap()
}

#[test]
fn schema_budget() {
    let server = Grafana::new("http://127.0.0.1:1", "mock", None).unwrap();
    assert_token_budget(&server, 1000);
    assert_token_budget(&server, 920);
    let tools = server.tools();
    assert_eq!(tools.len(), 6);
    assert_eq!(
        tools
            .iter()
            .filter(|tool| tool["annotations"]["readOnlyHint"] == false)
            .count(),
        1
    );
}

#[tokio::test]
async fn grafana_compression_and_downsample_test() {
    let expressions = (0..12)
        .map(|id| {
            if id % 2 == 0 {
                format!("sum(rate(metric_{id}[5m]))")
            } else {
                format!(r#"{{app="app-{id}"}} |= "failure""#)
            }
        })
        .collect::<Vec<_>>();
    let panels = expressions.iter().enumerate().map(|(index, expr)| json!({
        "title":format!("Panel {index}"),"datasource":{"uid":if index % 2 == 0 {"prom"} else {"logs"}},
        "fieldConfig":{"defaults":{"unit":"short","thresholds":{"mode":"absolute","steps":[{"value":50}]}}},
        "targets":[{"expr":expr,"irrelevant":"X".repeat(10_240)}]
    })).collect::<Vec<_>>();
    let dashboard = json!({"dashboard":{"panels":[{"title":"Row","panels":panels}]}});
    assert!(dashboard.to_string().len() > 120_000);
    let frames = (0..60).map(|id| json!({
        "schema":{"fields":[{"name":"Time","type":"time"},
            {"name":"Value","type":"number","labels":{"instance":format!("instance-{id}")}}]},
        "data":{"values":[(0..3600u64).map(|point| 1000 * point).collect::<Vec<_>>(),
            (0..3600).map(|point| point + id).collect::<Vec<_>>()]},
    })).collect::<Vec<_>>();
    let response = json!({"results":{"A":{"frames":frames}}});
    let server = mock(move |request, body| match request.uri().path() {
        "/grafana/api/dashboards/uid/demo" => dashboard.clone(),
        "/grafana/api/datasources/uid/prom" => json!({"type":"prometheus"}),
        "/grafana/api/ds/query" => {
            assert_eq!(request.method(), "POST");
            assert_eq!(body["queries"][0]["maxDataPoints"], 60);
            assert_eq!(body["queries"][0]["intervalMs"], 60_000);
            assert_eq!(body["queries"][0]["range"], true);
            assert_eq!(body["queries"][0]["datasource"]["uid"], "prom");
            response.clone()
        }
        _ => panic!("unexpected request: {}", request.uri()),
    })
    .await;
    let extracted = server
        .call("get_dashboard_queries", json!({"dashboard_uid":"demo"}))
        .await
        .unwrap();
    assert!(extracted.to_string().len() < 2048);
    assert_eq!(extracted["truncated"], false);
    let returned = extracted["panels"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|panel| panel["queries"][0]["expr"].as_str())
        .collect::<Vec<_>>();
    assert_eq!(returned, expressions);
    let metrics = server
        .call(
            "query_metrics",
            json!({"datasource_uid":"prom",
        "expr":"sum(up)","start":"0","end":"3600000","max_points":60}),
        )
        .await
        .unwrap();
    assert_eq!(metrics["truncated"], true);
    let series = metrics["series"].as_array().unwrap();
    assert_eq!(series.len(), 25);
    for (id, entry) in series.iter().enumerate() {
        assert_eq!(entry["points"].as_array().unwrap().len(), 60);
        assert_eq!(entry["min"].as_f64().unwrap(), id as f64);
        assert_eq!(entry["max"].as_f64().unwrap(), 3599.0 + id as f64);
        assert!((entry["avg"].as_f64().unwrap() - (1799.5 + id as f64)).abs() < 1e-9);
        assert_eq!(entry["latest"], entry["max"]);
    }
}

#[tokio::test]
async fn grafana_alert_transition_cursor_test() {
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let requests = calls.clone();
    let server = mock(move |request,_| {
        assert_eq!(request.uri().path(),"/grafana/api/alertmanager/grafana/api/v2/alerts");
        match requests.fetch_add(1,Ordering::Relaxed) {
            4 | 5 => json!([]),
            _ => json!([{"fingerprint":"fp_abc","startsAt":"2026-12-01T00:00:00Z",
                "status":{"state":"active"},"labels":{"alertname":"Errors","severity":"critical"}}]),
        }
    }).await;
    let mut mcp = spawn_tools_events(server);
    mcp.initialize().await.unwrap();
    let mut poll = async |name, cursor: Option<&str>| {
        poll_rpc(&mut mcp, name, json!({}), cursor).await.unwrap()
    };

    // Cycle 1: Grafana is already firing on the first cursorless events/poll.
    let first = poll("alert.firing", None).await;
    assert_eq!(first.events.len(), 1);
    assert_eq!(
        first.events[0].event_id,
        "grafana:firing:fp_abc:1796083200000"
    );
    let resolved = poll("alert.resolved", None).await;
    assert!(resolved.events.is_empty());

    // Cycle 2: the same fingerprint and start time produce no duplicate.
    let second = poll("alert.firing", first.cursor.as_deref()).await;
    assert!(second.events.is_empty());
    let tracking = poll("alert.resolved", resolved.cursor.as_deref()).await;
    assert!(tracking.events.is_empty());

    // Cycle 3: the fingerprint disappears; only the resolution subscription emits.
    let third = poll("alert.firing", second.cursor.as_deref()).await;
    assert!(third.events.is_empty());
    let third = poll("alert.resolved", tracking.cursor.as_deref()).await;
    assert_eq!(third.events.len(), 1);
    assert_eq!(
        third.events[0].event_id,
        "grafana:resolved:fp_abc:1796083200000"
    );
    assert_eq!(
        poll_rpc(
            &mut mcp,
            "alert.resolved",
            json!({"alertname_glob":"Errors"}),
            third.cursor.as_deref()
        )
        .await
        .unwrap_err(),
        i64::from(JSONRPC_INVALID_CURSOR)
    );
    let mut tampered = third.cursor.unwrap();
    tampered.push('x');
    assert_eq!(
        poll_rpc(&mut mcp, "alert.resolved", json!({}), Some(&tampered))
            .await
            .unwrap_err(),
        i64::from(JSONRPC_INVALID_CURSOR)
    );
    assert_eq!(calls.load(Ordering::Relaxed), 6);
    mcp.shutdown().await.unwrap();
}

async fn poll_rpc(
    mcp: &mut StdioHarness,
    name: &str,
    arguments: Value,
    cursor: Option<&str>,
) -> Result<EventsPollPage, i64> {
    let mut params = json!({"name":name,"arguments":arguments,"limit":10});
    if let Some(cursor) = cursor {
        params["cursor"] = json!(cursor);
    }
    mcp.send(&json!({"jsonrpc":"2.0","id":1,"method":"events/poll","params":params}))
        .await
        .unwrap();
    let response = tokio::time::timeout(std::time::Duration::from_secs(3), mcp.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(response["id"], 1);
    if let Some(code) = response["error"]["code"].as_i64() {
        return Err(code);
    }
    Ok(serde_json::from_value(response["result"].clone()).unwrap())
}

#[tokio::test]
async fn grafana_logs_are_sorted_redacted_and_bounded() {
    let server = mock(|request,body| match request.uri().path() {
        "/grafana/api/datasources/uid/loki" => json!({"type":"loki"}),
        "/grafana/api/ds/query" => {
            assert_eq!(body["queries"][0]["direction"],"BACKWARD");
            assert_eq!(body["queries"][0]["maxLines"],200);
            let frame = |start: i32| json!({
                "schema":{"fields":[{"name":"Time","type":"time"},{"name":"Line","type":"string"}]},
                "data":{"values":[(start..start+210).collect::<Vec<_>>(),vec![
                    format!("\u{1b}[31mAuthorization: Bearer glsa_secrettoken\u{1b}[0m {}", "ü".repeat(2048));210]]}
            });
            json!({"results":{"A":{"frames":[frame(0),frame(1000)]}}})
        }
        _ => panic!("unexpected request"),
    }).await;
    let output = server
        .call(
            "query_logs",
            json!({"datasource_uid":"loki","expr":"{app=\"demo\"}","limit":200}),
        )
        .await
        .unwrap();
    let text = output.to_string();
    assert!(text.len() <= 16 * 1024);
    assert!(!text.contains("glsa_secrettoken") && !text.contains("\\u001b"));
    assert!(text.contains("[REDACTED]"));
    assert_eq!(output["truncated"], true);
    let lines = output["lines"].as_array().unwrap();
    assert_eq!(lines[0]["ts"], 1209);
    for line in lines {
        assert_eq!(line["line"].as_str().unwrap().chars().count(), 1024);
    }
}

#[tokio::test]
async fn grafana_silence_duration_and_mutation_routes() {
    let server = mock(
        |request, body| match (request.method().as_str(), request.uri().path()) {
            ("POST", "/grafana/api/alertmanager/grafana/api/v2/silences") => {
                let parse = |key: &str| {
                    time::OffsetDateTime::parse(
                        body[key].as_str().unwrap(),
                        &time::format_description::well_known::Rfc3339,
                    )
                    .unwrap()
                };
                assert_eq!((parse("endsAt") - parse("startsAt")).whole_hours(), 24);
                assert_eq!(body["matchers"][0]["isRegex"], false);
                json!({"silenceID":"mock-id"})
            }
            ("DELETE", "/grafana/api/alertmanager/grafana/api/v2/silence/mock-id") => json!({}),
            ("POST", "/grafana/api/annotations") => {
                assert_eq!(body["dashboardUID"], "demo");
                json!({"id":12})
            }
            _ => panic!("unexpected request"),
        },
    )
    .await;
    let mut args = json!({"action":"create_silence","duration_minutes":1441,"text":"Maintenance",
        "matchers":[{"name":"alertname","value":"Demo","isRegex":false}]});
    assert!(
        server
            .call("manage_silence_or_annotation", args.clone())
            .await
            .is_err()
    );
    args["duration_minutes"] = json!(1440);
    assert_eq!(
        server
            .call("manage_silence_or_annotation", args)
            .await
            .unwrap()["silence_id"],
        "mock-id"
    );
    assert_eq!(
        server
            .call(
                "manage_silence_or_annotation",
                json!({"action":"expire_silence","silence_id":"mock-id","text":""})
            )
            .await
            .unwrap()["expired"],
        true
    );
    assert_eq!(server.call("manage_silence_or_annotation",json!({"action":"post_annotation","dashboard_uid":"demo","text":"Incident timeline"})).await.unwrap()["annotation_id"],12);
}

#[tokio::test]
async fn grafana_lists_dashboard_inventory_and_alert_states() {
    let server = mock(|request,body| match request.uri().path() {
        "/grafana/api/search" => {
            assert_eq!(request.uri().query(),Some("type=dash-db&limit=1&query=Ops&tag=sre"));
            json!([{"uid":"overview","title":"Ops","folderTitle":"SRE","tags":["sre"]}])
        }
        "/grafana/api/datasources" => json!([
            {"uid":"metrics","type":"prometheus","name":"Metrics","secureJsonData":"not exposed"},
            {"uid":"logs","type":"loki","name":"Logs"}
        ]),
        "/grafana/api/ds/query" => {
            assert_eq!(body["queries"][0]["instant"],true);
            assert_eq!(body["queries"][0]["range"],false);
            json!({"results":{"A":{"frames":[]}}})
        }
        "/grafana/api/alertmanager/grafana/api/v2/alerts" => json!([{
            "fingerprint":"fp_quiet","labels":{"alertname":"Quiet","severity":"warn","team":"ops"},
            "status":{"state":"suppressed"},"annotations":{"summary":"Test suppression"},
            "startsAt":"2026-12-01T00:00:00Z","generatorURL":"https://example.com/alert?secret=example"
        }]),
        "/grafana/api/prometheus/grafana/api/v1/rules" => json!({"status":"success","data":{"groups":[{"rules":[
            {"name":"Quiet","alerts":[{"state":"firing","labels":{"alertname":"Quiet","severity":"warn","team":"ops"}}]},
            {"name":"Queue","alerts":[{"state":"pending","labels":{"team":"ops"}}]}
        ]}]}}),
        _ => panic!("unexpected request (datasource type should already be cached): {}",request.uri()),
    }).await;
    let inventory = server
        .call(
            "list_datasources_and_dashboards",
            json!({"query":"Ops","tag":"sre","limit":1}),
        )
        .await
        .unwrap();
    assert_eq!(
        inventory["datasources"],
        json!([{"uid":"metrics","name":"Metrics","type":"prometheus"}])
    );
    assert_eq!(inventory["dashboards"][0]["folder"], "SRE");
    assert_eq!(
        server
            .call(
                "query_metrics",
                json!({"datasource_uid":"metrics","expr":"up","start":"now"})
            )
            .await
            .unwrap()["series"],
        json!([])
    );
    let alerts = server
        .call(
            "list_alerts",
            json!({"state":"all","label_filters":["team=ops"]}),
        )
        .await
        .unwrap();
    assert_eq!(alerts["groups"]["Quiet"][0]["state"], "suppressed");
    assert_eq!(
        alerts["groups"]["Quiet"][0]["generatorURL"],
        "https://example.com/alert"
    );
    assert_eq!(alerts["groups"]["Queue"][0]["state"], "pending");
    let firing = server.call("list_alerts", json!({})).await.unwrap();
    assert_eq!(firing["groups"], json!({}));
}

#[tokio::test]
async fn grafana_alert_cursor_pages_and_resolves_expired_alerts() {
    let requests = std::sync::Arc::new(AtomicUsize::new(0));
    let server = mock(move |_, _| {
        let cycle = requests.fetch_add(1, Ordering::Relaxed);
        let alert = |fingerprint, ended| {
            json!({
                "fingerprint":fingerprint,"startsAt":"2020-12-01T00:00:00Z",
                "endsAt":if ended {"2020-12-01T01:00:00Z"} else {"0001-01-01T00:00:00Z"},
                "status":{"state":"active"},"labels":{"alertname":"Errors","severity":"critical"}
            })
        };
        json!([alert("fp_a", cycle >= 3), alert("fp_b", false)])
    })
    .await;
    let args = json!({"alertname_glob":"Err*"});
    let first = server
        .poll_events("alert.firing", &args, None, None, 1)
        .await
        .unwrap();
    assert!(first.has_more);
    assert_eq!(first.events[0].data["fingerprint"], "fp_a");
    let second = server
        .poll_events(
            "alert.firing",
            &args,
            first.events[0].cursor.as_deref(),
            None,
            1,
        )
        .await
        .unwrap();
    assert!(!second.has_more);
    assert_eq!(second.events[0].data["fingerprint"], "fp_b");
    let baseline = server
        .poll_events("alert.resolved", &args, None, None, 1)
        .await
        .unwrap();
    let resolved = server
        .poll_events("alert.resolved", &args, baseline.cursor.as_deref(), None, 1)
        .await
        .unwrap();
    assert_eq!(resolved.events.len(), 1);
    assert_eq!(resolved.events[0].data["fingerprint"], "fp_a");
}
