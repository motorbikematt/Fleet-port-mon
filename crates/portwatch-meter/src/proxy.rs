//! Transparent reverse proxy to llama.cpp that meters completion requests.
//!
//! Every request is forwarded unchanged (minus hop-by-hop headers). For `POST` completion
//! endpoints the request JSON is buffered once to read `stream`, `model` and the image count,
//! then forwarded byte-for-byte. Usage is read from the response: the JSON body, or for SSE
//! the frames that carry `usage` / `timings` / `finish_reason`, while every chunk is passed to
//! the client as soon as it arrives. Nothing from either body is stored.

use crate::api;
use crate::db::RequestRow;
use crate::{timefmt, Meter};
use axum::body::{to_bytes, Body, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use http_body::{Frame, SizeHint};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use portwatch_core::auth::host_matches_allowlist;
use portwatch_core::classify::{is_loopback_ip, is_tailscale_ip, strip_v6_mapped};
use portwatch_core::reject::{Rejection, RejectionRecord};
use serde_json::Value;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

pub type HttpClient = Client<HttpConnector, Body>;

/// Largest non-streaming completion response buffered for metering.
const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// Longest partial SSE line kept while waiting for its newline.
const MAX_SSE_LINE: usize = 4 * 1024 * 1024;

pub fn new_client() -> HttpClient {
    let mut conn = HttpConnector::new();
    conn.set_nodelay(true);
    conn.set_connect_timeout(Some(Duration::from_secs(5)));
    // No request timeout: long generations are legitimate. Idle pooled connections are
    // dropped before llama.cpp's own 5 s keep-alive closes them, so a request never goes out
    // on a connection the server is closing (which would surface as a spurious 502).
    Client::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(2))
        .pool_max_idle_per_host(4)
        .build(conn)
}

#[derive(Clone)]
pub struct ProxyState {
    pub meter: Arc<Meter>,
    /// Upstream `host:port` for this listener.
    pub upstream: Arc<str>,
    pub client: HttpClient,
}

pub fn router(state: ProxyState) -> Router {
    let meter = Arc::clone(&state.meter);
    Router::new()
        .route("/meter/summary", get(api::summary))
        .route("/meter/runs", get(api::runs))
        .route("/meter/status", get(api::status))
        .route("/meter/ui", get(api::ui))
        .route("/meter/ui.js", get(api::ui_js))
        .fallback(proxy_handler)
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(meter, log_rejections))
}

/// Marks a guard refusal so `log_rejections` reports it to the host.
pub(crate) fn rejected(mut resp: Response, reason: &'static str) -> Response {
    resp.extensions_mut().insert(Rejection { reason, detail: None });
    resp
}

/// Reports marked refusals to the host with method, path, source IP and Host only.
async fn log_rejections(
    State(meter): State<Arc<Meter>>,
    req: Request,
    next: axum::middleware::Next,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).map(String::from);
    let resp = next.run(req).await;
    if let Some(r) = resp.extensions().get::<Rejection>() {
        let ip = peer.map(|p| strip_v6_mapped(&p.ip().to_string()).to_string()).unwrap_or_default();
        meter.host().request_rejected(RejectionRecord {
            method,
            path,
            ip,
            host,
            reason: r.reason.to_string(),
            detail: r.detail.clone(),
        });
    }
    resp
}

/// `host:port` from an `http://host:port[/]` URL.
pub fn authority_of(url: &str) -> String {
    url.trim()
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .split('/')
        .next()
        .unwrap_or("")
        .to_string()
}

fn is_metered_path(path: &str) -> bool {
    matches!(
        path,
        "/v1/chat/completions" | "/chat/completions" | "/v1/completions" | "/completions"
    )
}

const HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn strip_hop_headers(h: &mut HeaderMap) {
    let listed: Vec<HeaderName> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|n| HeaderName::from_bytes(n.trim().as_bytes()).ok())
        .collect();
    for n in listed {
        h.remove(n);
    }
    for n in HOP_HEADERS {
        h.remove(*n);
    }
}

/// A short printable label from a client header (job / item tags), or None.
fn header_label(h: &HeaderMap, name: &str) -> Option<String> {
    let v = h.get(name)?.to_str().ok()?.trim();
    let clean: String = v.chars().filter(|c| !c.is_control()).take(128).collect();
    (!clean.is_empty()).then_some(clean)
}

fn error_json(status: StatusCode, msg: &str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        serde_json::json!({ "error": msg }).to_string(),
    )
        .into_response()
}

/// What the request said about itself; read from the JSON, then the JSON is dropped.
#[derive(Debug, Default, Clone)]
pub(crate) struct RequestInfo {
    pub model: Option<String>,
    pub image_count: i64,
}

pub(crate) fn inspect_request(body: &[u8]) -> RequestInfo {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return RequestInfo::default();
    };
    let mut images = 0i64;
    if let Some(msgs) = v.get("messages").and_then(|m| m.as_array()) {
        for m in msgs {
            if let Some(parts) = m.get("content").and_then(|c| c.as_array()) {
                images += parts
                    .iter()
                    .filter(|p| {
                        matches!(p.get("type").and_then(|t| t.as_str()), Some("image_url") | Some("input_image"))
                    })
                    .count() as i64;
            }
        }
    }
    RequestInfo {
        model: v.get("model").and_then(|s| s.as_str()).map(String::from),
        image_count: images,
    }
}

/// Usage numbers gathered from a JSON response or from SSE frames.
#[derive(Debug, Default, Clone)]
pub(crate) struct UsageAcc {
    pub model: Option<String>,
    pub build: Option<String>,
    pub prompt: Option<i64>,
    pub completion: Option<i64>,
    pub prompt_n: Option<i64>,
    pub cache_n: Option<i64>,
    pub predicted_n: Option<i64>,
    pub tps: Option<f64>,
    pub finish: Option<String>,
}

impl UsageAcc {
    pub fn absorb(&mut self, v: &Value) {
        if let Some(m) = v.get("model").and_then(|s| s.as_str()) {
            self.model = Some(m.to_string());
        }
        if let Some(b) = v.get("system_fingerprint").and_then(|s| s.as_str()) {
            self.build = Some(b.to_string());
        }
        if let Some(u) = v.get("usage").filter(|u| u.is_object()) {
            if let Some(p) = u.get("prompt_tokens").and_then(|n| n.as_i64()) {
                self.prompt = Some(p);
            }
            if let Some(c) = u.get("completion_tokens").and_then(|n| n.as_i64()) {
                self.completion = Some(c);
            }
        }
        if let Some(t) = v.get("timings").filter(|t| t.is_object()) {
            let n = |k: &str| t.get(k).and_then(|x| x.as_i64());
            self.prompt_n = n("prompt_n").or(self.prompt_n);
            self.cache_n = n("cache_n").or(self.cache_n);
            self.predicted_n = n("predicted_n").or(self.predicted_n);
            if let Some(tps) = t.get("predicted_per_second").and_then(|x| x.as_f64()) {
                self.tps = Some(tps);
            }
        }
        if let Some(fr) = v
            .get("choices")
            .and_then(|c| c.as_array())
            .and_then(|c| c.iter().find_map(|ch| ch.get("finish_reason").and_then(|f| f.as_str())))
        {
            self.finish = Some(fr.to_string());
        }
    }

    /// (prompt, completion): `usage` when present, else llama.cpp `timings`
    /// (prompt = evaluated + cached tokens, completion = predicted tokens).
    pub fn tokens(&self) -> Option<(i64, i64)> {
        if let (Some(p), Some(c)) = (self.prompt, self.completion) {
            return Some((p, c));
        }
        let c = self.predicted_n?;
        Some((self.prompt_n.unwrap_or(0) + self.cache_n.unwrap_or(0), c))
    }
}

/// Line-oriented SSE scanner. Parses only `data:` lines that carry metering fields.
#[derive(Default)]
pub(crate) struct SseScan {
    partial: Vec<u8>,
    overflow: bool,
    pub acc: UsageAcc,
}

impl SseScan {
    pub fn feed(&mut self, chunk: &[u8]) {
        let mut rest = chunk;
        while let Some(pos) = rest.iter().position(|&b| b == b'\n') {
            let (line, tail) = rest.split_at(pos);
            rest = &tail[1..];
            if self.overflow {
                self.overflow = false;
                self.partial.clear();
                continue;
            }
            if self.partial.is_empty() {
                self.line(line);
            } else {
                self.partial.extend_from_slice(line);
                let full = std::mem::take(&mut self.partial);
                self.line(&full);
            }
        }
        if !rest.is_empty() && !self.overflow {
            if self.partial.len() + rest.len() > MAX_SSE_LINE {
                self.partial.clear();
                self.overflow = true;
            } else {
                self.partial.extend_from_slice(rest);
            }
        }
    }

    fn line(&mut self, line: &[u8]) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(payload) = line.strip_prefix(b"data:") else { return };
        let payload = payload.trim_ascii_start();
        if payload.first() != Some(&b'{') {
            return;
        }
        let needs_identity = self.acc.model.is_none() || self.acc.build.is_none();
        let interesting = needs_identity
            || contains(payload, b"\"usage\"")
            || contains(payload, b"\"timings\"")
            || contains(payload, b"\"finish_reason\":\"");
        if interesting {
            if let Ok(v) = serde_json::from_slice::<Value>(payload) {
                self.acc.absorb(&v);
            }
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Everything needed to write the row once the response is complete.
pub(crate) struct Pending {
    meter: Arc<Meter>,
    client_ip: String,
    job: Option<String>,
    item: Option<String>,
    path: String,
    info: RequestInfo,
    started: Instant,
}

impl Pending {
    fn finish(self, acc: &UsageAcc, stream: bool) {
        let Some((prompt, completion)) = acc.tokens() else { return };
        let row = RequestRow {
            dedupe_key: None,
            ts_utc: timefmt::now_secs(),
            llama_build: acc.build.clone().unwrap_or_else(|| "unknown".into()),
            model_id: acc
                .model
                .clone()
                .or_else(|| self.info.model.clone())
                .unwrap_or_else(|| "unknown".into()),
            client_ip: self.client_ip,
            client_device: String::new(),
            job_name: self.job,
            item_label: self.item,
            endpoint_path: self.path,
            stream,
            modality: if self.info.image_count > 0 { "vision" } else { "text" }.into(),
            image_count: self.info.image_count,
            prompt_tokens: prompt,
            completion_tokens: completion,
            elapsed_ms: self.started.elapsed().as_millis() as i64,
            predicted_tps: acc.tps,
            finish_reason: acc.finish.clone(),
            http_status: 200,
            source: "proxy".into(),
        };
        self.meter.record(row);
    }
}

/// SSE response body: passes every frame through untouched and records on end (or drop,
/// if the client went away after the usage frame).
struct MeteredSse {
    inner: Body,
    scan: SseScan,
    pending: Option<Pending>,
}

impl MeteredSse {
    fn done(&mut self) {
        if let Some(p) = self.pending.take() {
            p.finish(&self.scan.acc, true);
        }
    }
}

impl http_body::Body for MeteredSse {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(d) = frame.data_ref() {
                    this.scan.feed(d);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                this.done();
                Poll::Ready(None)
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for MeteredSse {
    fn drop(&mut self) {
        self.done();
    }
}

pub(crate) fn client_ip_allowed(peer: &SocketAddr, allow_lan: bool) -> Option<String> {
    let raw = peer.ip().to_string();
    let ip = strip_v6_mapped(&raw).to_string();
    (allow_lan || is_loopback_ip(&ip) || is_tailscale_ip(&ip)).then_some(ip)
}

async fn proxy_handler(
    State(st): State<ProxyState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let Some(client_ip) = client_ip_allowed(&peer, st.meter.allow_lan) else {
        return rejected(
            error_json(StatusCode::FORBIDDEN, "Access restricted to Tailscale and localhost clients."),
            "source IP is not Tailscale or localhost",
        );
    };
    // DNS-rebinding protection, as on the PortWatch UI: only this machine's names/IPs.
    let host_ok = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| host_matches_allowlist(h, &st.meter.allowed_hosts.read().unwrap()));
    if !host_ok {
        return rejected(
            error_json(StatusCode::FORBIDDEN, "Host header rejected (DNS-rebinding protection)."),
            "Host header not allowed (DNS-rebinding protection)",
        );
    }
    let started = Instant::now();
    let (mut parts, body) = req.into_parts();
    let path = parts.uri.path().to_string();
    let metered = parts.method == Method::POST && is_metered_path(&path);
    let pq = parts.uri.path_and_query().map(|x| x.as_str()).unwrap_or("/").to_string();
    let Ok(uri) = format!("http://{}{}", st.upstream, pq).parse::<Uri>() else {
        return error_json(StatusCode::BAD_REQUEST, "Bad request target.");
    };
    let job = header_label(&parts.headers, "x-job-name");
    let item = header_label(&parts.headers, "x-job-item");
    strip_hop_headers(&mut parts.headers);
    if let Ok(hv) = HeaderValue::from_str(&st.upstream) {
        parts.headers.insert(header::HOST, hv);
    }

    let mut info = None;
    let body = if metered {
        // Keep the response uncompressed so usage can be read from it.
        parts.headers.remove(header::ACCEPT_ENCODING);
        let limit = (st.meter.cfg.max_request_mb as usize).saturating_mul(1024 * 1024);
        let bytes = match to_bytes(body, limit).await {
            Ok(b) => b,
            Err(_) => return error_json(StatusCode::PAYLOAD_TOO_LARGE, "Request body too large for the token meter."),
        };
        info = Some(inspect_request(&bytes));
        Body::from(bytes)
    } else {
        body
    };
    parts.uri = uri;

    let resp = match st.client.request(axum::http::Request::from_parts(parts, body)).await {
        Ok(r) => r,
        Err(_) => return error_json(StatusCode::BAD_GATEWAY, "llama.cpp upstream is not reachable."),
    };
    let (mut rparts, rbody) = resp.into_parts();
    strip_hop_headers(&mut rparts.headers);
    let rbody = Body::new(rbody);

    let Some(info) = info else {
        return Response::from_parts(rparts, rbody);
    };
    if rparts.status != StatusCode::OK || rparts.headers.contains_key(header::CONTENT_ENCODING) {
        return Response::from_parts(rparts, rbody);
    }
    let pending = Pending { meter: Arc::clone(&st.meter), client_ip, job, item, path, info, started };
    let is_sse = rparts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/event-stream"));
    if is_sse {
        let body = MeteredSse { inner: rbody, scan: SseScan::default(), pending: Some(pending) };
        return Response::from_parts(rparts, Body::new(body));
    }
    let bytes = match to_bytes(rbody, MAX_RESPONSE_BYTES).await {
        Ok(b) => b,
        Err(_) => return error_json(StatusCode::BAD_GATEWAY, "llama.cpp response could not be read."),
    };
    let mut acc = UsageAcc::default();
    if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
        acc.absorb(&v);
    }
    pending.finish(&acc, false);
    rparts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(rparts, Body::from(bytes))
}

/// `GET http://<authority>/health` answered 200 within 2 s.
pub async fn probe_health(client: &HttpClient, authority: &str) -> bool {
    let Ok(uri) = format!("http://{authority}/health").parse::<Uri>() else { return false };
    let Ok(req) = axum::http::Request::get(uri).body(Body::empty()) else { return false };
    match tokio::time::timeout(Duration::from_secs(2), client.request(req)).await {
        Ok(Ok(resp)) => resp.status() == StatusCode::OK,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_scan_handles_split_frames_and_timings_fallback() {
        let stream = concat!(
            "data: {\"choices\":[{\"finish_reason\":null,\"delta\":{\"content\":\"hi\"}}],\"model\":\"m1\",\"system_fingerprint\":\"b1-x\"}\n\n",
            "data: {\"choices\":[{\"finish_reason\":\"length\",\"delta\":{}}],\"model\":\"m1\",",
            "\"timings\":{\"cache_n\":13,\"prompt_n\":5,\"predicted_n\":8,\"predicted_per_second\":9.5}}\n\n",
            "data: [DONE]\n\n"
        )
        .as_bytes();
        // Feed in awkward 7-byte pieces so frames split mid-line.
        let mut scan = SseScan::default();
        for c in stream.chunks(7) {
            scan.feed(c);
        }
        assert_eq!(scan.acc.tokens(), Some((18, 8)));
        assert_eq!(scan.acc.finish.as_deref(), Some("length"));
        assert_eq!(scan.acc.build.as_deref(), Some("b1-x"));
        assert_eq!(scan.acc.model.as_deref(), Some("m1"));
    }

    #[test]
    fn usage_wins_over_timings() {
        let mut acc = UsageAcc::default();
        acc.absorb(&serde_json::json!({
            "usage": {"prompt_tokens": 18, "completion_tokens": 4},
            "timings": {"prompt_n": 1, "cache_n": 0, "predicted_n": 99}
        }));
        assert_eq!(acc.tokens(), Some((18, 4)));
    }

    #[test]
    fn counts_images() {
        let body = br#"{"model":"m","stream":true,"messages":[{"role":"user","content":[
            {"type":"text","text":"x"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]}]}"#;
        let i = inspect_request(body);
        assert_eq!(i.image_count, 1);
        assert_eq!(i.model.as_deref(), Some("m"));
    }

    #[test]
    fn authority() {
        assert_eq!(authority_of("http://127.0.0.1:9931"), "127.0.0.1:9931");
        assert_eq!(authority_of("http://127.0.0.1:9931/"), "127.0.0.1:9931");
    }
}
