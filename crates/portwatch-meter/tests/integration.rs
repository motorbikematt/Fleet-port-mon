//! End-to-end tests against a mock llama.cpp upstream on loopback.

use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use futures_util::StreamExt;
use portwatch_core::config::TokenMeterConfig;
use portwatch_meter::db::RunFilter;
use portwatch_meter::proxy::{self, ProxyState};
use portwatch_meter::supervisor::Supervisor;
use portwatch_meter::{Meter, MeterHost};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Notify;

const SENTINEL_PROMPT: &str = "SENTINEL-PROMPT-7f3a";
const SENTINEL_IMAGE: &str = "U0VOVElORUwtSU1BR0UtN2YzYQ";
const SENTINEL_COMPLETION: &str = "SENTINEL-COMPLETION-7f3a";
const SECRET_KEY: &str = "sk-test-SENTINEL-KEY-7f3a";

#[derive(Default)]
struct TestHost {
    events: Mutex<Vec<(String, String, String)>>,
    rejections: Mutex<Vec<portwatch_core::reject::RejectionRecord>>,
}

impl MeterHost for TestHost {
    fn device_name(&self, ip: &str) -> Option<String> {
        ip.starts_with("127.").then(|| "host-a".to_string())
    }
    fn host_event(&self, event_type: &str, severity: &str, message: String) {
        self.events.lock().unwrap().push((event_type.into(), severity.into(), message));
    }
    fn tailscale_ip(&self) -> Option<String> {
        None
    }
    fn request_rejected(&self, rec: portwatch_core::reject::RejectionRecord) {
        self.rejections.lock().unwrap().push(rec);
    }
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pw-meter-it-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn meter(name: &str, cfg_mut: impl FnOnce(&mut TokenMeterConfig)) -> (Arc<Meter>, Arc<TestHost>, std::path::PathBuf) {
    let dir = temp_dir(name);
    let mut cfg = TokenMeterConfig { db_path: dir.join("ledger.db").to_string_lossy().into_owned(), ..Default::default() };
    cfg_mut(&mut cfg);
    let host = Arc::new(TestHost::default());
    let m = Meter::new(cfg, host.clone(), Arc::new(RwLock::new(vec![])), false).unwrap();
    (m, host, dir)
}

/// Mock llama.cpp: /health, and /v1/chat/completions that requires the bearer and streams
/// its SSE response in two parts, the second only after `gate` is notified.
fn mock_llama(gate: Arc<Notify>) -> Router {
    Router::new()
        .route("/health", get(|| async { (StatusCode::OK, "{\"status\":\"ok\"}") }))
        .route(
            "/v1/chat/completions",
            post(move |req: Request| {
                let gate = gate.clone();
                async move {
                    let auth = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).map(String::from);
                    if auth.as_deref() != Some(&format!("Bearer {SECRET_KEY}")) {
                        return (StatusCode::UNAUTHORIZED, "{\"error\":{\"message\":\"Invalid API Key\"}}").into_response();
                    }
                    let body = axum::body::to_bytes(req.into_body(), 64 << 20).await.unwrap();
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    if v["stream"].as_bool() == Some(true) {
                        sse_response(gate)
                    } else {
                        let out = json!({
                            "choices": [{"finish_reason": "stop", "index": 0, "message": {"role": "assistant", "content": SENTINEL_COMPLETION}}],
                            "model": v["model"], "system_fingerprint": "b200-test", "object": "chat.completion",
                            "usage": {"completion_tokens": 4, "prompt_tokens": 18, "total_tokens": 22},
                            "timings": {"cache_n": 0, "prompt_n": 18, "predicted_n": 4, "predicted_per_second": 54.9}
                        });
                        ([(header::CONTENT_TYPE, "application/json; charset=utf-8")], out.to_string()).into_response()
                    }
                }
            }),
        )
}

const SSE_PART1: &str = "data: {\"choices\":[{\"finish_reason\":null,\"index\":0,\"delta\":{\"content\":\"SENTINEL-COMPLETION-7f3a\"}}],\"model\":\"m-stream\",\"system_fingerprint\":\"b200-test\",\"object\":\"chat.completion.chunk\"}\n\n";
const SSE_PART2: &str = "data: {\"choices\":[{\"finish_reason\":\"length\",\"index\":0,\"delta\":{}}],\"model\":\"m-stream\",\"system_fingerprint\":\"b200-test\",\"timings\":{\"cache_n\":13,\"prompt_n\":5,\"predicted_n\":8,\"predicted_per_second\":9.9}}\n\ndata: [DONE]\n\n";

fn sse_response(gate: Arc<Notify>) -> Response {
    let s = futures_util::stream::unfold(0u8, move |step| {
        let gate = gate.clone();
        async move {
            match step {
                0 => Some((Ok::<Bytes, std::io::Error>(Bytes::from_static(SSE_PART1.as_bytes())), 1)),
                1 => {
                    gate.notified().await;
                    Some((Ok(Bytes::from_static(SSE_PART2.as_bytes())), 2))
                }
                _ => None,
            }
        }
    });
    ([(header::CONTENT_TYPE, "text/event-stream")], Body::from_stream(s)).into_response()
}

async fn serve(addr: &str, app: Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind(addr).await.unwrap();
    let a = l.local_addr().unwrap();
    let h = tokio::spawn(async move {
        let _ = axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>()).await;
    });
    (a, h)
}

async fn post_json(addr: SocketAddr, body: Value, key: &str) -> (StatusCode, Body) {
    let client = proxy::new_client();
    let req = axum::http::Request::post(format!("http://{addr}/v1/chat/completions"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {key}"))
        .header("X-Job-Name", "it-job")
        .header("X-Job-Item", "page-1")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    (resp.status(), Body::new(resp.into_body()))
}

async fn wait_rows(m: &Meter, n: usize) -> Value {
    for _ in 0..100 {
        let v = m.ledger.runs(&RunFilter { limit: 50, ..Default::default() }, 500.0, 0.15).unwrap();
        if v["runs"].as_array().unwrap().len() >= n {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("expected {n} rows");
}

async fn start_proxy(m: &Arc<Meter>, upstream: SocketAddr) -> SocketAddr {
    let app = proxy::router(ProxyState { meter: m.clone(), upstream: Arc::from(upstream.to_string()), client: proxy::new_client() });
    serve("127.0.0.1:0", app).await.0
}

#[tokio::test]
async fn non_stream_text_and_vision_are_recorded_without_content() {
    let (m, _host, dir) = meter("nonstream", |_| {});
    let (up, _) = serve("127.0.0.1:0", mock_llama(Arc::new(Notify::new()))).await;
    let px = start_proxy(&m, up).await;

    let text_req = json!({"model": "m-text", "messages": [{"role": "user", "content": SENTINEL_PROMPT}]});
    let (st, body) = post_json(px, text_req, SECRET_KEY).await;
    assert_eq!(st, StatusCode::OK);
    let bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["choices"][0]["message"]["content"], SENTINEL_COMPLETION, "response passes through");

    let vision_req = json!({"model": "m-vision", "messages": [{"role": "user", "content": [
        {"type": "text", "text": SENTINEL_PROMPT},
        {"type": "image_url", "image_url": {"url": format!("data:image/png;base64,{SENTINEL_IMAGE}")}}
    ]}]});
    let (st, body) = post_json(px, vision_req, SECRET_KEY).await;
    assert_eq!(st, StatusCode::OK);
    let _ = axum::body::to_bytes(body, 1 << 20).await.unwrap();

    let runs = wait_rows(&m, 2).await;
    let runs = runs["runs"].as_array().unwrap();
    let vision = runs.iter().find(|r| r["model"] == "m-vision").unwrap();
    assert_eq!(vision["modality"], "vision");
    assert_eq!(vision["imageCount"], 1);
    let text = runs.iter().find(|r| r["model"] == "m-text").unwrap();
    assert_eq!(text["modality"], "text");
    for r in runs {
        assert_eq!(r["device"], "host-a");
        assert_eq!(r["job"], "it-job");
        assert_eq!(r["item"], "page-1");
        assert_eq!(r["build"], "b200-test");
        assert_eq!(r["promptTokens"], 18);
        assert_eq!(r["completionTokens"], 4);
        assert_eq!(r["stream"], false);
    }
    assert_eq!(m.status().requests_24h, 2);

    // Zero-content invariant: no prompt, image, completion or key bytes in the db or its WAL.
    for f in std::fs::read_dir(&dir).unwrap() {
        let bytes = std::fs::read(f.unwrap().path()).unwrap();
        let hay = String::from_utf8_lossy(&bytes);
        for s in [SENTINEL_PROMPT, SENTINEL_IMAGE, SENTINEL_COMPLETION, SECRET_KEY, "SENTINEL"] {
            assert!(!hay.contains(s), "ledger file contains {s}");
        }
    }
}

#[tokio::test]
async fn foreign_host_header_is_rejected() {
    let (m, host, _dir) = meter("rebind", |_| {});
    let (up, _) = serve("127.0.0.1:0", mock_llama(Arc::new(Notify::new()))).await;
    let px = start_proxy(&m, up).await;
    let client = proxy::new_client();
    let req = axum::http::Request::get(format!("http://{px}/health"))
        .header(header::HOST, "evil.example:9931")
        .body(Body::empty())
        .unwrap();
    assert_eq!(client.request(req).await.unwrap().status(), StatusCode::FORBIDDEN);
    assert!(proxy::probe_health(&client, &px.to_string()).await, "loopback Host is accepted");
    let req = axum::http::Request::get(format!("http://{px}/meter/summary?mode=SECRET"))
        .header(header::HOST, "evil.example")
        .body(Body::empty())
        .unwrap();
    assert_eq!(client.request(req).await.unwrap().status(), StatusCode::FORBIDDEN);
    let rej = host.rejections.lock().unwrap().clone();
    assert_eq!(rej.len(), 2, "one per refused request; accepted ones are not reported: {rej:?}");
    assert_eq!(rej[0].path, "/health");
    assert_eq!(rej[0].ip, "127.0.0.1");
    assert_eq!(rej[0].host.as_deref(), Some("evil.example:9931"));
    assert_eq!(rej[0].reason, "Host header not allowed (DNS-rebinding protection)");
    assert_eq!(rej[1].path, "/meter/summary", "query string is not kept");
}

#[tokio::test]
async fn sse_passes_through_live_and_records_from_timings() {
    let (m, _host, _dir) = meter("sse", |_| {});
    let gate = Arc::new(Notify::new());
    let (up, _) = serve("127.0.0.1:0", mock_llama(gate.clone())).await;
    let px = start_proxy(&m, up).await;

    let req = json!({"model": "m-stream", "stream": true, "messages": [{"role": "user", "content": SENTINEL_PROMPT}]});
    let (st, body) = post_json(px, req, SECRET_KEY).await;
    assert_eq!(st, StatusCode::OK);
    let mut stream = body.into_data_stream();
    let mut got = Vec::new();
    // The first part must arrive while the upstream is still holding back the rest.
    while got.len() < SSE_PART1.len() {
        let chunk = tokio::time::timeout(Duration::from_secs(5), stream.next()).await.expect("first chunk not live").unwrap().unwrap();
        got.extend_from_slice(&chunk);
    }
    assert!(m.ledger.runs(&RunFilter { limit: 5, ..Default::default() }, 500.0, 0.15).unwrap()["runs"].as_array().unwrap().is_empty());
    gate.notify_one();
    while let Some(chunk) = stream.next().await {
        got.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(String::from_utf8(got).unwrap(), format!("{SSE_PART1}{SSE_PART2}"), "SSE bytes unchanged");

    let runs = wait_rows(&m, 1).await;
    let r = &runs["runs"][0];
    assert_eq!(r["stream"], true);
    assert_eq!(r["promptTokens"], 18);
    assert_eq!(r["completionTokens"], 8);
    assert_eq!(r["finishReason"], "length");
    assert_eq!(r["model"], "m-stream");
}

#[tokio::test]
async fn unauthorized_passes_through_and_is_not_recorded() {
    let (m, _host, _dir) = meter("unauth", |_| {});
    let (up, _) = serve("127.0.0.1:0", mock_llama(Arc::new(Notify::new()))).await;
    let px = start_proxy(&m, up).await;
    let (st, body) = post_json(px, json!({"model": "m", "messages": []}), "wrong").await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let b = axum::body::to_bytes(body, 1 << 20).await.unwrap();
    assert!(String::from_utf8_lossy(&b).contains("Invalid API Key"));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let runs = m.ledger.runs(&RunFilter { limit: 5, ..Default::default() }, 500.0, 0.15).unwrap();
    assert!(runs["runs"].as_array().unwrap().is_empty());
}

async fn free_port() -> u16 {
    // A port free on both 127.0.0.1 and 127.0.0.2.
    loop {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = l.local_addr().unwrap().port();
        drop(l);
        if TcpListener::bind(("127.0.0.2", p)).await.is_ok() {
            return p;
        }
    }
}

#[tokio::test]
async fn supervisor_waits_falls_back_and_goes_inline() {
    let port = free_port().await;
    let fb = free_port().await;
    let (m, host, _dir) = meter("sup", |c| {
        c.listen_host = Some("127.0.0.2".into());
        c.listen_port = port;
        c.fallback_port = fb;
        c.upstream_url = format!("http://127.0.0.1:{port}");
    });
    let mut sup = Supervisor::new(m.clone());
    let client = proxy::new_client();

    // 1. No upstream anywhere: nothing bound, the port stays free for llama.cpp.
    sup.tick().await;
    assert_eq!(sup.describe().0, "waiting");
    drop(TcpListener::bind(("127.0.0.2", port)).await.expect("meter must not hold the port"));

    // 2. "llama" listening on the client address itself: fallback on the fallback port + warning.
    let (_, llama_ts) = serve(&format!("127.0.0.2:{port}"), mock_llama(Arc::new(Notify::new()))).await;
    sup.tick().await;
    let (state, addr) = sup.describe();
    assert_eq!(state, "fallback");
    assert_eq!(addr.unwrap().port(), fb);
    assert!(proxy::probe_health(&client, &format!("127.0.0.2:{fb}")).await, "fallback forwards to llama");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(host.events.lock().unwrap().iter().any(|(t, s, _)| t == "TokenMeterBypass" && s == "warn"));

    // 3. "llama" moves to loopback: the meter takes the client address and forwards to it.
    llama_ts.abort();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (_, _llama_lo) = serve(&format!("127.0.0.1:{port}"), mock_llama(Arc::new(Notify::new()))).await;
    for _ in 0..5 {
        sup.tick().await;
        if sup.describe().0 == "inline" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let (state, addr) = sup.describe();
    assert_eq!(state, "inline");
    assert_eq!(addr.unwrap().to_string(), format!("127.0.0.2:{port}"));
    assert!(proxy::probe_health(&client, &format!("127.0.0.2:{port}")).await, "inline forwards to loopback");
    assert_eq!(m.status().mode, "inline");
    sup.shutdown();
}
