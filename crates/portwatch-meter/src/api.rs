//! `/meter/*`: read-only scoreboard (numbers only). Same guards as the PortWatch UI:
//! Tailscale/localhost source IP plus a Host allowlist (DNS-rebinding protection).

use crate::db::RunFilter;
use crate::pricing::PriceMode;
use crate::proxy::{client_ip_allowed, rejected, ProxyState};
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use portwatch_core::auth::host_matches_allowlist;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;

const UI_HTML: &str = include_str!("../ui/meter.html");
const UI_JS: &str = include_str!("../ui/meter.js");

fn json_resp(status: StatusCode, v: Value) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::X_FRAME_OPTIONS, "DENY"),
        ],
        v.to_string(),
    )
        .into_response()
}

fn guard(st: &ProxyState, peer: &SocketAddr, headers: &HeaderMap) -> Result<(), Response> {
    if client_ip_allowed(peer, st.meter.allow_lan).is_none() {
        return Err(rejected(
            json_resp(StatusCode::FORBIDDEN, json!({ "error": "Access restricted to Tailscale and localhost clients." })),
            "source IP is not Tailscale or localhost",
        ));
    }
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return Err(rejected(
            json_resp(StatusCode::BAD_REQUEST, json!({ "error": "Missing Host header." })),
            "missing Host header",
        ));
    };
    let allowed = st.meter.allowed_hosts.read().unwrap().clone();
    if !host_matches_allowlist(host, &allowed) {
        return Err(rejected(
            json_resp(StatusCode::FORBIDDEN, json!({ "error": "Host header rejected (DNS-rebinding protection)." })),
            "Host header not allowed (DNS-rebinding protection)",
        ));
    }
    Ok(())
}

#[derive(Debug, Default, Deserialize)]
pub struct SummaryQuery {
    mode: Option<String>,
    since: Option<i64>,
    until: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
pub struct RunsQuery {
    limit: Option<usize>,
    job: Option<String>,
    device: Option<String>,
    model: Option<String>,
}

pub async fn summary(
    State(st): State<ProxyState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<SummaryQuery>,
) -> Response {
    if let Err(r) = guard(&st, &peer, &headers) {
        return r;
    }
    let meter = st.meter.clone();
    let mode = PriceMode::parse(q.mode.as_deref().unwrap_or("current"));
    let res = tokio::task::spawn_blocking(move || {
        meter
            .ledger
            .summary(mode, q.since, q.until, meter.cfg.gpu_watts, meter.cfg.electricity_usd_per_kwh)
    })
    .await;
    match res {
        Ok(Ok(v)) => json_resp(StatusCode::OK, v),
        _ => json_resp(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": "ledger query failed" })),
    }
}

pub async fn runs(
    State(st): State<ProxyState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<RunsQuery>,
) -> Response {
    if let Err(r) = guard(&st, &peer, &headers) {
        return r;
    }
    let meter = st.meter.clone();
    let f = RunFilter { limit: q.limit.unwrap_or(50), job: q.job, device: q.device, model: q.model };
    let res = tokio::task::spawn_blocking(move || {
        meter.ledger.runs(&f, meter.cfg.gpu_watts, meter.cfg.electricity_usd_per_kwh)
    })
    .await;
    match res {
        Ok(Ok(v)) => json_resp(StatusCode::OK, v),
        _ => json_resp(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": "ledger query failed" })),
    }
}

pub async fn status(
    State(st): State<ProxyState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = guard(&st, &peer, &headers) {
        return r;
    }
    json_resp(StatusCode::OK, serde_json::to_value(st.meter.status()).unwrap_or_default())
}

fn static_resp(content_type: &'static str, body: &'static str) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-cache"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'self'; style-src 'self' 'unsafe-inline'; base-uri 'none'; form-action 'none'",
            ),
        ],
        body,
    )
        .into_response()
}

pub async fn ui(
    State(st): State<ProxyState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = guard(&st, &peer, &headers) {
        return r;
    }
    static_resp("text/html; charset=utf-8", UI_HTML)
}

pub async fn ui_js(
    State(st): State<ProxyState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = guard(&st, &peer, &headers) {
        return r;
    }
    static_resp("application/javascript; charset=utf-8", UI_JS)
}
