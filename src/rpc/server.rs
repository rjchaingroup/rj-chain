use super::handlers::handle_rpc_request;
use super::types::{RpcRequest, RpcResponse};
use crate::node::Node;
use axum::{
    extract::{ConnectInfo, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Json, Response},
    routing::get,
    Router,
};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Größte RPC-Anfrage (submitBlocks schickt bis zu ~2 MB, ein einzelner Block kann größer sein)
pub const RPC_BODY_LIMIT: usize = 32 * 1024 * 1024;

/// Block-Explorer (eine Datei, wird beim Bauen eingebettet)
const EXPLORER_HTML: &str = include_str!("../../web/explorer.html");
/// ML-DSA-44 für die Browser-Wallet (@noble/post-quantum, MIT), lokal mitgeliefert
const PQ_JS: &str = include_str!("../../web/vendor/pq.min.js");
/// Bitcoin Quantum Risk Checker + post-quantum report (static pages, built by tools/quantum-checker)
const QUANTUM_CHECKER_HTML: &str = include_str!("../../web/quantum-checker.html");
const QUANTUM_REPORT_HTML: &str = include_str!("../../web/quantum-report.html");
const BLUEPRINT_HTML: &str = include_str!("../../web/blueprint.html");
/// Bitcoin address derivation from an extended PUBLIC key (@scure/bip32 + btc-signer, MIT), used by the checker
const BTC_DERIVE_JS: &str = include_str!("../../web/vendor/rj-btc-derive.js");

/// Anfragen-Begrenzung pro IP (Token-Bucket) + Faucet-Sperre pro IP.
/// Einstellbar per Umgebung:
///   RJ_RPC_RATE      Anfragen pro Sekunde und IP (Standard 20, 0 = aus)
///   RJ_RPC_BURST     kurzzeitige Spitze (Standard 100)
///   RJ_FAUCET_IP_COOLDOWN  Sekunden zwischen Faucet-Auszahlungen pro IP (Standard 3600)
///   RJ_TRUST_PROXY=1 Client-IP aus CF-Connecting-IP / X-Forwarded-For lesen (nur hinter eigenem Proxy/Tunnel setzen!)
pub struct RateLimiter {
    rate: f64,
    burst: f64,
    faucet_cooldown: i64,
    trust_proxy: bool,
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
    faucet: Mutex<HashMap<IpAddr, i64>>,
}

fn env_num<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(default)
}

impl RateLimiter {
    pub fn from_env() -> Self {
        Self::new(
            env_num("RJ_RPC_RATE", 20.0),
            env_num("RJ_RPC_BURST", 100.0),
            env_num("RJ_FAUCET_IP_COOLDOWN", crate::node::FAUCET_COOLDOWN),
            matches!(std::env::var("RJ_TRUST_PROXY").as_deref(), Ok("1") | Ok("true") | Ok("yes")),
        )
    }
    pub fn new(rate: f64, burst: f64, faucet_cooldown: i64, trust_proxy: bool) -> Self {
        RateLimiter { rate, burst: burst.max(1.0), faucet_cooldown, trust_proxy, buckets: Mutex::new(HashMap::new()), faucet: Mutex::new(HashMap::new()) }
    }

    /// Echte Client-IP: hinter eigenem Proxy aus dem Header, sonst die Verbindungs-IP
    pub fn client_ip(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        if self.trust_proxy {
            let h = headers
                .get("cf-connecting-ip")
                .or_else(|| headers.get("x-real-ip"))
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
                .or_else(|| headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(|s| s.split(',').next()).map(|s| s.to_string()));
            if let Some(ip) = h.and_then(|s| s.trim().parse().ok()) {
                return ip;
            }
        }
        peer
    }

    /// Lokale Aufrufe ohne Proxy (eigene Nodes, rj-cli) sind nicht begrenzt
    fn exempt(&self, ip: IpAddr) -> bool {
        self.rate <= 0.0 || (!self.trust_proxy && ip.is_loopback())
    }

    pub fn allow(&self, ip: IpAddr) -> bool {
        self.allow_at(ip, Instant::now())
    }

    fn allow_at(&self, ip: IpAddr, now: Instant) -> bool {
        if self.exempt(ip) {
            return true;
        }
        let mut b = self.buckets.lock().unwrap_or_else(|p| p.into_inner());
        if b.len() > 50_000 {
            // Speicher begrenzen: volle (= lange ruhige) Einträge entfernen
            let (rate, burst) = (self.rate, self.burst);
            b.retain(|_, (t, last)| (*t + now.duration_since(*last).as_secs_f64() * rate) < burst);
        }
        let e = b.entry(ip).or_insert((self.burst, now));
        e.0 = (e.0 + now.duration_since(e.1).as_secs_f64() * self.rate).min(self.burst);
        e.1 = now;
        if e.0 >= 1.0 {
            e.0 -= 1.0;
            true
        } else {
            false
        }
    }

    /// Restsekunden der Faucet-Sperre für diese IP (None = darf)
    pub fn faucet_wait(&self, ip: IpAddr, now: i64) -> Option<i64> {
        if !self.trust_proxy && ip.is_loopback() {
            return None;
        }
        let f = self.faucet.lock().unwrap_or_else(|p| p.into_inner());
        f.get(&ip).map(|t| self.faucet_cooldown - (now - t)).filter(|w| *w > 0)
    }

    pub fn faucet_used(&self, ip: IpAddr, now: i64) {
        let mut f = self.faucet.lock().unwrap_or_else(|p| p.into_inner());
        let cd = self.faucet_cooldown;
        if f.len() > 50_000 {
            f.retain(|_, t| now - *t < cd);
        }
        f.insert(ip, now);
    }
}

#[derive(Clone)]
struct AppState {
    node: Arc<Mutex<Node>>,
    limiter: Arc<RateLimiter>,
}

/// Startet JSON-RPC (POST /) und Block-Explorer (GET /). Standard: nur lokal (127.0.0.1).
pub async fn start_rpc_server(node: Arc<Mutex<Node>>, addr: &str) -> std::io::Result<()> {
    let limiter = Arc::new(RateLimiter::from_env());
    let app = Router::new()
        .route("/", get(explorer).post(rpc_handler))
        .route("/rpc", axum::routing::post(rpc_handler))
        .route("/pq.js", get(pq_js))
        .route("/quantum-checker", get(quantum_checker))
        .route("/quantum-report", get(quantum_report))
        .route("/blueprint", get(blueprint))
        .route("/btc-derive.js", get(btc_derive_js))
        .route("/install.sh", get(|h: HeaderMap| async move { download(h, "install.sh".into()).await }))
        .route("/install.ps1", get(|h: HeaderMap| async move { download(h, "install.ps1".into()).await }))
        .route("/whitepaper", get(|h: HeaderMap| async move { download(h, "RJ-Chain-Whitepaper.pdf".into()).await }))
        .route("/dl/*path", get(|h: HeaderMap, axum::extract::Path(p): axum::extract::Path<String>| async move { download(h, p).await }))
        .layer(axum::extract::DefaultBodyLimit::max(RPC_BODY_LIMIT))
        .with_state(AppState { node, limiter: limiter.clone() });
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("🌐 RPC + Explorer: http://{}", addr);
    if limiter.rate > 0.0 {
        println!("🛡  Limit: {} requests/s per IP (burst {}), faucet once per {} s and IP{}", limiter.rate, limiter.burst, limiter.faucet_cooldown, if limiter.trust_proxy { ", IP from proxy header" } else { "" });
    }
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await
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

/// Release files (installer, binaries, genesis) from the folder in RJ_DOWNLOADS, so a public node
/// can serve its own one-line install: GET /install.sh and GET /dl/<file> or /dl/<network>/<file>.
/// Only plain names (A-Z a-z 0-9 . _ -, no leading dot), at most one sub-folder, regular files only.
pub fn download_path(root: &std::path::Path, rel: &str) -> Option<std::path::PathBuf> {
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.is_empty() || parts.len() > 2 {
        return None;
    }
    let mut p = root.to_path_buf();
    for seg in parts {
        if seg.is_empty() || seg.len() > 100 || seg.starts_with('.') || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
            return None;
        }
        p.push(seg);
    }
    let meta = std::fs::symlink_metadata(&p).ok()?;
    meta.file_type().is_file().then_some(p)
}

async fn download(headers: HeaderMap, rel: String) -> Response {
    if !host_allowed(&headers) {
        return (StatusCode::FORBIDDEN, "host not allowed").into_response();
    }
    let Some(root) = std::env::var_os("RJ_DOWNLOADS") else { return (StatusCode::NOT_FOUND, "not found").into_response() };
    let Some(path) = download_path(std::path::Path::new(&root), &rel) else { return (StatusCode::NOT_FOUND, "not found").into_response() };
    let Ok(data) = tokio::fs::read(&path).await else { return (StatusCode::NOT_FOUND, "not found").into_response() };
    let ct = match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "sh" | "ps1" | "txt" | "hash" => "text/plain; charset=utf-8",
        "zip" => "application/zip",
        "json" => "application/json",
        "gz" => "application/gzip",
        "pdf" => "application/pdf",
        _ => "application/octet-stream",
    };
    let name = if rel.ends_with("SHA256SUMS") { "text/plain; charset=utf-8" } else { ct };
    ([(header::CONTENT_TYPE, name), (header::CACHE_CONTROL, "public, max-age=300"), (header::X_CONTENT_TYPE_OPTIONS, "nosniff")], data).into_response()
}

async fn pq_js(headers: HeaderMap) -> Response {
    if !host_allowed(&headers) {
        return (StatusCode::FORBIDDEN, "host not allowed").into_response();
    }
    ([(header::CONTENT_TYPE, "application/javascript; charset=utf-8"), (header::CACHE_CONTROL, "no-cache"), (header::X_CONTENT_TYPE_OPTIONS, "nosniff")], PQ_JS).into_response()
}

/// Static info page. The checker may only talk to the public mempool.space API (address lookups from the browser).
fn static_page(headers: &HeaderMap, html: &'static str, connect: &str) -> Response {
    if !host_allowed(headers) {
        return (StatusCode::FORBIDDEN, "host not allowed").into_response();
    }
    let csp = format!("default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; connect-src {}; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'", connect);
    let mut resp = Html(html).into_response();
    let h = resp.headers_mut();
    if let Ok(v) = header::HeaderValue::from_str(&csp) {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    h.insert(header::X_CONTENT_TYPE_OPTIONS, header::HeaderValue::from_static("nosniff"));
    h.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("public, max-age=300"));
    h.insert(header::REFERRER_POLICY, header::HeaderValue::from_static("no-referrer"));
    resp
}

async fn quantum_checker(headers: HeaderMap) -> Response {
    static_page(&headers, QUANTUM_CHECKER_HTML, "https://mempool.space")
}

async fn quantum_report(headers: HeaderMap) -> Response {
    static_page(&headers, QUANTUM_REPORT_HTML, "'none'")
}

async fn blueprint(headers: HeaderMap) -> Response {
    static_page(&headers, BLUEPRINT_HTML, "'none'")
}

async fn btc_derive_js(headers: HeaderMap) -> Response {
    if !host_allowed(&headers) {
        return (StatusCode::FORBIDDEN, "host not allowed").into_response();
    }
    ([(header::CONTENT_TYPE, "application/javascript; charset=utf-8"), (header::CACHE_CONTROL, "no-cache"), (header::X_CONTENT_TYPE_OPTIONS, "nosniff")], BTC_DERIVE_JS).into_response()
}

async fn rpc_handler(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(request): Json<RpcRequest>) -> Response {
    if !host_allowed(&headers) {
        return (StatusCode::FORBIDDEN, "host not allowed").into_response();
    }
    let ip = st.limiter.client_ip(peer.ip(), &headers);
    if !st.limiter.allow(ip) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(RpcResponse::error(request.id, -32005, "Too many requests – please wait a moment"))).into_response();
    }
    let is_faucet = request.method == "faucet";
    let now = chrono::Utc::now().timestamp();
    if is_faucet {
        if let Some(wait) = st.limiter.faucet_wait(ip, now) {
            let msg = format!("This IP already received test RJC – try again in {} min", (wait + 59) / 60);
            return Json(RpcResponse::error(request.id, -32000, msg)).into_response();
        }
    }
    let resp: RpcResponse = handle_rpc_request(&st.node, request);
    if is_faucet && resp.error.is_none() {
        st.limiter.faucet_used(ip, now);
    }
    Json(resp).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn rate_limit_per_ip() {
        let l = RateLimiter::new(2.0, 3.0, 3600, false);
        let a: IpAddr = "203.0.113.5".parse().unwrap();
        let b: IpAddr = "203.0.113.6".parse().unwrap();
        let t = Instant::now();
        assert!(l.allow_at(a, t) && l.allow_at(a, t) && l.allow_at(a, t));
        assert!(!l.allow_at(a, t), "Spitze erschöpft");
        assert!(l.allow_at(b, t), "andere IP unabhängig");
        assert!(l.allow_at(a, t + Duration::from_millis(600)), "nach 0,6 s wieder 1 Anfrage");
    }

    #[test]
    fn loopback_exempt_only_without_proxy() {
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let l = RateLimiter::new(1.0, 1.0, 3600, false);
        let t = Instant::now();
        assert!((0..10).all(|_| l.allow_at(lo, t)));
        let p = RateLimiter::new(1.0, 1.0, 3600, true);
        assert!(p.allow_at(lo, t) && !p.allow_at(lo, t));
    }

    #[test]
    fn proxy_header_only_when_trusted() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "198.51.100.7, 10.0.0.1".parse().unwrap());
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(RateLimiter::new(1.0, 1.0, 1, false).client_ip(peer, &h), peer);
        assert_eq!(RateLimiter::new(1.0, 1.0, 1, true).client_ip(peer, &h), "198.51.100.7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn faucet_cooldown_per_ip() {
        let l = RateLimiter::new(1.0, 1.0, 3600, false);
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(l.faucet_wait(ip, 1000), None);
        l.faucet_used(ip, 1000);
        assert_eq!(l.faucet_wait(ip, 1060), Some(3540));
        assert_eq!(l.faucet_wait(ip, 4600), None);
    }

    #[test]
    fn download_paths_stay_inside_the_folder() {
        let d = std::env::temp_dir().join(format!("rj-dl-{}", std::process::id()));
        std::fs::create_dir_all(d.join("rj-testnet-2")).unwrap();
        std::fs::write(d.join("install.sh"), "x").unwrap();
        std::fs::write(d.join("rj-testnet-2/genesis.json"), "{}").unwrap();
        std::fs::write(d.join(".secret"), "no").unwrap();
        assert!(download_path(&d, "install.sh").is_some());
        assert!(download_path(&d, "rj-testnet-2/genesis.json").is_some());
        for bad in ["../install.sh", "rj-testnet-2/../install.sh", ".secret", "rj-testnet-2", "", "a/b/c", "x%2F..", "rj-testnet-2/", "/etc/passwd"] {
            assert!(download_path(&d, bad).is_none(), "{}", bad);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

}
