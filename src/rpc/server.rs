use super::handlers::handle_rpc_request;
use super::types::{RpcRequest, RpcResponse};
use crate::node::Node;
use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Json, Response},
    routing::get,
    Router,
};
use std::sync::{Arc, Mutex};

/// Block-Explorer (eine Datei, wird beim Bauen eingebettet)
const EXPLORER_HTML: &str = include_str!("../../web/explorer.html");
/// ML-DSA-44 für die Browser-Wallet (@noble/post-quantum, MIT), lokal mitgeliefert
const PQ_JS: &str = include_str!("../../web/vendor/pq.min.js");

/// Startet JSON-RPC (POST /) und Block-Explorer (GET /). Standard: nur lokal (127.0.0.1).
pub async fn start_rpc_server(node: Arc<Mutex<Node>>, addr: &str) -> std::io::Result<()> {
    let app = Router::new()
        .route("/", get(explorer).post(rpc_handler))
        .route("/rpc", axum::routing::post(rpc_handler))
        .route("/pq.js", get(pq_js))
        .layer(axum::extract::DefaultBodyLimit::max(256 * 1024))
        .with_state(node);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("🌐 RPC + Explorer: http://{}", addr);
    axum::serve(listener, app).await
}

/// Schutz gegen DNS-Rebinding: fremde Webseiten dürfen den lokalen Node nicht ansprechen.
/// Erlaubt sind nur Host-Namen, die direkt auf diesen Rechner zeigen (oder per RJ_CHAIN_HOSTS freigegeben sind).
fn host_allowed(headers: &HeaderMap) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|h| h.to_str().ok()) else { return true };
    let name = if host.starts_with('[') { host.split(']').next().unwrap_or("").trim_start_matches('[') } else { host.split(':').next().unwrap_or("") };
    if matches!(name, "localhost" | "127.0.0.1" | "::1") {
        return true;
    }
    std::env::var("RJ_CHAIN_HOSTS").map(|v| v.split(',').any(|h| h.trim().eq_ignore_ascii_case(name))).unwrap_or(false)
}

async fn explorer(headers: HeaderMap) -> Response {
    if !host_allowed(&headers) {
        return (StatusCode::FORBIDDEN, "host not allowed").into_response();
    }
    (
        [
            (header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Html(EXPLORER_HTML),
    )
        .into_response()
}

async fn pq_js(headers: HeaderMap) -> Response {
    if !host_allowed(&headers) {
        return (StatusCode::FORBIDDEN, "host not allowed").into_response();
    }
    ([(header::CONTENT_TYPE, "application/javascript; charset=utf-8"), (header::CACHE_CONTROL, "no-cache"), (header::X_CONTENT_TYPE_OPTIONS, "nosniff")], PQ_JS).into_response()
}

async fn rpc_handler(State(node): State<Arc<Mutex<Node>>>, headers: HeaderMap, Json(request): Json<RpcRequest>) -> Response {
    if !host_allowed(&headers) {
        return (StatusCode::FORBIDDEN, "host not allowed").into_response();
    }
    let resp: RpcResponse = handle_rpc_request(&node, request);
    Json(resp).into_response()
}
