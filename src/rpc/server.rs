use super::errors;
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
use serde_json::Value;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Größte RPC-Anfrage (submitBlocks schickt bis zu ~2 MB, ein einzelner Block kann größer sein)
pub const RPC_BODY_LIMIT: usize = 32 * 1024 * 1024;
/// Size step of the pre-parse rate check (`RateLimiter::admit`)
pub const ADMIT_CHUNK: usize = 512 * 1024;

/// Block-Explorer (eine Datei, wird beim Bauen eingebettet)
const EXPLORER_HTML: &str = include_str!("../../web/explorer.html");
/// ML-DSA-44 für die Browser-Wallet (@noble/post-quantum, MIT), lokal mitgeliefert
const PQ_JS: &str = include_str!("../../web/vendor/pq.min.js");
/// Bitcoin Quantum Risk Checker + post-quantum report (static pages, built by tools/quantum-checker)
const QUANTUM_CHECKER_HTML: &str = include_str!("../../web/quantum-checker.html");
const QUANTUM_REPORT_HTML: &str = include_str!("../../web/quantum-report.html");
const BLUEPRINT_HTML: &str = include_str!("../../web/blueprint.html");
const BUG_BOUNTY_HTML: &str = include_str!("../../web/bug-bounty.html");
/// Bitcoin address derivation from an extended PUBLIC key (@scure/bip32 + btc-signer, MIT), used by the checker
const BTC_DERIVE_JS: &str = include_str!("../../web/vendor/rj-btc-derive.js");

/// Anfragen-Begrenzung pro IP (Token-Bucket) + Faucet-Sperre pro IP.
/// Einstellbar per Umgebung:
///   RJ_RPC_RATE      Anfragen pro Sekunde und IP (Standard 20, 0 = aus)
///   RJ_RPC_BURST     kurzzeitige Spitze (Standard 100)
///   RJ_FAUCET_IP_COOLDOWN  Sekunden zwischen Faucet-Auszahlungen pro IP (Standard 3600)
///   RJ_TRUST_PROXY=1 (or "cloudflare") client IP from CF-Connecting-IP only;
///   RJ_TRUST_PROXY=xff client IP from X-Real-IP or the LAST X-Forwarded-For entry (own nginx etc.).
///   Proxy headers are only believed when the connection itself comes from loopback (the local
///   tunnel/proxy) – a direct client can never choose its own IP. A proxy elsewhere (Docker bridge,
///   another machine) must be named: RJ_TRUST_PROXY_FROM=172.17.0.1,10.0.0.0/24 (IPs or CIDRs).
///   Before 0.7.4 every private network was trusted, so any device on the LAN/VPC could fake its IP.
///   IPv6 clients are limited per /64 network (one customer line), not per single address.
pub struct RateLimiter {
    rate: f64,
    burst: f64,
    faucet_cooldown: i64,
    trust_proxy: bool,
    xff: bool,
    /// proxies besides loopback whose headers are believed (RJ_TRUST_PROXY_FROM)
    proxy_from: Vec<(IpAddr, u8)>,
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
            matches!(std::env::var("RJ_TRUST_PROXY").as_deref(), Ok("1") | Ok("true") | Ok("yes") | Ok("cloudflare") | Ok("xff")),
        )
        .with_xff(matches!(std::env::var("RJ_TRUST_PROXY").as_deref(), Ok("xff")))
        .with_proxy_from(&std::env::var("RJ_TRUST_PROXY_FROM").unwrap_or_default())
    }
    /// Comma-separated IPs or CIDRs; entries that do not parse are reported and skipped
    pub fn with_proxy_from(mut self, list: &str) -> Self {
        for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match parse_net(item) {
                Some(n) => self.proxy_from.push(n),
                None => eprintln!("⚠️  RJ_TRUST_PROXY_FROM: ignoring \"{}\" (expected an IP or CIDR such as 10.0.0.0/24)", item),
            }
        }
        self
    }
    /// The connection comes from a proxy whose headers we believe
    fn trusted_proxy(&self, peer: IpAddr) -> bool {
        let peer = canon(peer);
        peer.is_loopback() || self.proxy_from.iter().any(|&(net, bits)| in_net(peer, net, bits))
    }
    /// Text for the start message
    pub fn proxy_desc(&self) -> String {
        let mut v = vec!["loopback".to_string()];
        v.extend(self.proxy_from.iter().map(|(n, b)| format!("{}/{}", n, b)));
        v.join(", ")
    }
    pub fn with_xff(mut self, xff: bool) -> Self {
        self.xff = xff;
        self
    }
    pub fn new(rate: f64, burst: f64, faucet_cooldown: i64, trust_proxy: bool) -> Self {
        RateLimiter { rate, burst: burst.max(1.0), faucet_cooldown, trust_proxy, xff: false, proxy_from: Vec::new(), buckets: Mutex::new(HashMap::new()), faucet: Mutex::new(HashMap::new()) }
    }

    /// Echte Client-IP: hinter eigenem Proxy aus dem Header, sonst die Verbindungs-IP
    pub fn client_ip(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        if self.trust_proxy && self.trusted_proxy(peer) {
            let h = if self.xff {
                headers
                    .get("x-real-ip")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string())
                    // the last entry is the one our own proxy appended; earlier ones are client-made
                    .or_else(|| headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(|s| s.rsplit(',').next()).map(|s| s.to_string()))
            } else {
                headers.get("cf-connecting-ip").and_then(|v| v.to_str().ok()).map(|s| s.to_string())
            };
            if let Some(ip) = h.and_then(|s| s.trim().parse().ok()) {
                return ip;
            }
        }
        peer
    }

    /// Bucket key: IPv4 as is, IPv6 per /64 (an attacker usually owns a whole /64).
    pub(super) fn key(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return IpAddr::V4(v4);
                }
                let s = v6.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
            v4 => v4,
        }
    }

    /// Lokale Aufrufe ohne Proxy (eigene Nodes, rj-cli) sind nicht begrenzt
    fn exempt(&self, ip: IpAddr) -> bool {
        self.rate <= 0.0 || (!self.trust_proxy && ip.is_loopback())
    }

    pub fn allow(&self, ip: IpAddr) -> bool {
        self.allow_at(ip, Instant::now())
    }

    /// Gate BEFORE a message is parsed (M3): an IP whose bucket is empty is refused without its
    /// JSON being read, and large messages pay extra – one token per started 512 KiB above the
    /// first 512 KiB, so a 32 MiB body costs 64 of the 100 burst tokens. The requests inside are
    /// still charged one by one afterwards (`allow` in dispatch_one).
    pub fn admit(&self, ip: IpAddr, bytes: usize) -> bool {
        self.admit_at(ip, bytes, Instant::now())
    }

    fn admit_at(&self, ip: IpAddr, bytes: usize, now: Instant) -> bool {
        if self.exempt(ip) {
            return true;
        }
        let extra = (bytes.saturating_sub(1) / ADMIT_CHUNK) as f64;
        let mut b = self.buckets.lock().unwrap_or_else(|p| p.into_inner());
        if b.len() > 50_000 {
            // same memory bound as allow_at: drop full (= long quiet) entries
            let (rate, burst) = (self.rate, self.burst);
            b.retain(|_, (t, last)| (*t + now.duration_since(*last).as_secs_f64() * rate) < burst);
        }
        let e = b.entry(Self::key(ip)).or_insert((self.burst, now));
        e.0 = (e.0 + now.duration_since(e.1).as_secs_f64() * self.rate).min(self.burst);
        e.1 = now;
        // at least one token must stay for the request itself
        if e.0 - extra >= 1.0 {
            e.0 -= extra;
            true
        } else {
            false
        }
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
        let e = b.entry(Self::key(ip)).or_insert((self.burst, now));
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
        f.get(&Self::key(ip)).map(|t| self.faucet_cooldown - (now - t)).filter(|w| *w > 0)
    }

    /// Check and claim the faucet slot of this IP in one step (no race between parallel requests).
    /// Ok(previous claim time, to hand back to `faucet_release` if the payout fails) or Err(seconds to wait).
    pub fn faucet_reserve(&self, ip: IpAddr, now: i64) -> std::result::Result<Option<i64>, i64> {
        if !self.trust_proxy && ip.is_loopback() {
            return Ok(None);
        }
        let mut f = self.faucet.lock().unwrap_or_else(|p| p.into_inner());
        let k = Self::key(ip);
        let prev = f.get(&k).copied();
        if let Some(w) = prev.map(|t| self.faucet_cooldown - (now - t)).filter(|w| *w > 0) {
            return Err(w);
        }
        let cd = self.faucet_cooldown;
        if f.len() > 50_000 {
            f.retain(|_, t| now - *t < cd);
        }
        f.insert(k, now);
        Ok(prev)
    }

    /// Undo `faucet_reserve` after a failed payout (only if nobody claimed the slot since)
    pub fn faucet_release(&self, ip: IpAddr, now: i64, prev: Option<i64>) {
        if !self.trust_proxy && ip.is_loopback() {
            return;
        }
        let mut f = self.faucet.lock().unwrap_or_else(|p| p.into_inner());
        let k = Self::key(ip);
        if f.get(&k) == Some(&now) {
            match prev {
                Some(t) => { f.insert(k, t); }
                None => { f.remove(&k); }
            }
        }
    }

    pub fn faucet_used(&self, ip: IpAddr, now: i64) {
        let mut f = self.faucet.lock().unwrap_or_else(|p| p.into_inner());
        let cd = self.faucet_cooldown;
        if f.len() > 50_000 {
            f.retain(|_, t| now - *t < cd);
        }
        f.insert(Self::key(ip), now);
    }
}

/// IPv4-mapped IPv6 (::ffff:a.b.c.d) as plain IPv4
fn canon(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// "10.0.0.0/24", "fd00::/8" or a single IP (= /32 or /128)
fn parse_net(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, bits) = match s.split_once('/') {
        Some((a, b)) => (a.parse::<IpAddr>().ok()?, Some(b.parse::<u8>().ok()?)),
        None => (s.parse::<IpAddr>().ok()?, None),
    };
    let ip = canon(ip);
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits = bits.unwrap_or(max);
    (bits <= max).then_some((ip, bits))
}

fn in_net(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let m = if bits == 0 { 0 } else { u32::MAX << (32 - bits as u32) };
            u32::from(a) & m == u32::from(n) & m
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let m = if bits == 0 { 0 } else { u128::MAX << (128 - bits as u32) };
            u128::from(a) & m == u128::from(n) & m
        }
        _ => false,
    }
}

#[derive(Clone)]
pub(super) struct AppState {
    pub(super) node: Arc<Mutex<Node>>,
    pub(super) limiter: Arc<RateLimiter>,
    pub(super) hub: Arc<super::ws::Hub>,
}

/// Startet JSON-RPC (POST /) und Block-Explorer (GET /). Standard: nur lokal (127.0.0.1).
pub async fn start_rpc_server(node: Arc<Mutex<Node>>, addr: &str) -> std::io::Result<()> {
    let limiter = Arc::new(RateLimiter::from_env());
    let hub = super::ws::Hub::start(node.clone());
    let app = Router::new()
        .route("/", get(explorer).post(rpc_handler))
        .route("/rpc", axum::routing::post(rpc_handler))
        .route("/ws", get(super::ws::ws_handler))
        .route("/pq.js", get(pq_js))
        .route("/bin/blocks", get(bin_get_blocks).post(bin_submit_blocks))
        .route("/metrics", get(metrics))
        .route("/quantum-checker", get(quantum_checker))
        .route("/quantum-report", get(quantum_report))
        .route("/btc-derive.js", get(btc_derive_js))
        .route("/whitepaper", get(|h: HeaderMap| async move { download(h, "RJ-Chain-Whitepaper.pdf".into()).await }))
        .route("/blueprint", get(blueprint))
        .route("/bug-bounty", get(bug_bounty))
        .route("/robots.txt", get(robots_txt))
        .route("/sitemap.xml", get(sitemap_xml))
        .route("/install.sh", get(|h: HeaderMap| async move { download(h, "install.sh".into()).await }))
        .route("/install.ps1", get(|h: HeaderMap| async move { download(h, "install.ps1".into()).await }))
        .route("/dl/*path", get(|h: HeaderMap, axum::extract::Path(p): axum::extract::Path<String>| async move { download(h, p).await }))
        .layer(axum::extract::DefaultBodyLimit::max(RPC_BODY_LIMIT))
        .layer(axum::middleware::map_response(security_headers))
        .with_state(AppState { node, limiter: limiter.clone(), hub });
    let listener = tokio::net::TcpListener::bind(addr).await?;
    if let Ok(local) = listener.local_addr() {
        if !local.ip().is_unspecified() && !local.ip().is_loopback() {
            let _ = BIND_IP.set(local.ip());
        }
    }
    println!("🌐 RPC + Explorer: http://{}  (WebSocket: ws://{}/ws)", addr, addr);
    if limiter.rate > 0.0 {
        println!("🛡  Limit: {} requests/s per IP (burst {}), faucet once per {} s and IP{}", limiter.rate, limiter.burst, limiter.faucet_cooldown, if limiter.trust_proxy { format!(", IP from proxy header (trusted: {})", limiter.proxy_desc()) } else { String::new() });
    }
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await
}

/// Headers on every response (pages that set their own value keep it). Browsers ignore HSTS on
/// plain http, so a local node at http://127.0.0.1 is not affected; behind https it pins https.
async fn security_headers(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.entry(header::STRICT_TRANSPORT_SECURITY).or_insert(header::HeaderValue::from_static("max-age=31536000; includeSubDomains"));
    h.entry(header::REFERRER_POLICY).or_insert(header::HeaderValue::from_static("no-referrer"));
    h.entry(header::X_CONTENT_TYPE_OPTIONS).or_insert(header::HeaderValue::from_static("nosniff"));
    res
}

/// IP from --rpc when it is a fixed, non-loopback address (set once at start)
static BIND_IP: std::sync::OnceLock<IpAddr> = std::sync::OnceLock::new();

/// Schutz gegen DNS-Rebinding: fremde Webseiten dürfen den lokalen Node nicht ansprechen.
/// Erlaubt sind nur Host-Namen, die direkt auf diesen Rechner zeigen (oder per RJ_CHAIN_HOSTS freigegeben sind).
pub(super) fn host_allowed(headers: &HeaderMap) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|h| h.to_str().ok()) else { return true };
    let name = if host.starts_with('[') { host.split(']').next().unwrap_or("").trim_start_matches('[') } else { host.split(':').next().unwrap_or("") };
    if matches!(name, "localhost" | "127.0.0.1" | "::1") {
        return true;
    }
    // The fixed IP this node listens on (e.g. a private network address other validators use).
    // A literal IP cannot be rebound by DNS, so this keeps the protection intact.
    if BIND_IP.get().is_some_and(|ip| name.parse::<IpAddr>().is_ok_and(|n| n == *ip)) {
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

async fn bug_bounty(headers: HeaderMap) -> Response {
    static_page(&headers, BUG_BOUNTY_HTML, "'none'")
}

/// Public pages for search engines. The URLs are absolute and name rjchain.pw like the pages'
/// canonical links do, so a sitemap served by another node still points at the public site.
const SITEMAP_PAGES: &[&str] = &["/", "/blueprint", "/bug-bounty", "/quantum-checker", "/quantum-report", "/whitepaper"];
const SITE_URL: &str = "https://rjchain.pw";

fn plain_page(headers: &HeaderMap, content_type: &'static str, body: String) -> Response {
    if !host_allowed(headers) {
        return (StatusCode::FORBIDDEN, "host not allowed").into_response();
    }
    ([(header::CONTENT_TYPE, content_type), (header::CACHE_CONTROL, "public, max-age=3600")], body).into_response()
}

async fn robots_txt(headers: HeaderMap) -> Response {
    let body = format!("User-agent: *\nDisallow: /rpc\nDisallow: /ws\nDisallow: /bin/\nDisallow: /metrics\nAllow: /\n\nSitemap: {}/sitemap.xml\n", SITE_URL);
    plain_page(&headers, "text/plain; charset=utf-8", body)
}

async fn sitemap_xml(headers: HeaderMap) -> Response {
    let mut body = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n");
    for p in SITEMAP_PAGES {
        body.push_str(&format!("  <url><loc>{}{}</loc></url>\n", SITE_URL, p));
    }
    body.push_str("</urlset>\n");
    plain_page(&headers, "application/xml; charset=utf-8", body)
}

async fn btc_derive_js(headers: HeaderMap) -> Response {
    if !host_allowed(&headers) {
        return (StatusCode::FORBIDDEN, "host not allowed").into_response();
    }
    ([(header::CONTENT_TYPE, "application/javascript; charset=utf-8"), (header::CACHE_CONTROL, "no-cache"), (header::X_CONTENT_TYPE_OPTIONS, "nosniff")], BTC_DERIVE_JS).into_response()
}

/// Most requests in one JSON-RPC batch (an array of requests)
pub const MAX_BATCH: usize = 50;

async fn rpc_handler(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    if !host_allowed(&headers) {
        return (StatusCode::FORBIDDEN, "host not allowed").into_response();
    }
    let ip = st.limiter.client_ip(peer.ip(), &headers);
    if !st.limiter.admit(ip, body.len()) {
        RPC_LIMITED.fetch_add(1, Ordering::Relaxed);
        return (StatusCode::TOO_MANY_REQUESTS, Json(rate_limited_json())).into_response();
    }
    match dispatch_text(&st, ip, &body).await {
        Some(v) => {
            // a refused single request keeps HTTP 429, so plain HTTP clients can back off
            let limited = v.get("error").and_then(|e| e.get("code")).and_then(|c| c.as_i64()) == Some(errors::RATE_LIMITED as i64);
            let code = if limited { StatusCode::TOO_MANY_REQUESTS } else { StatusCode::OK };
            (code, Json(v)).into_response()
        }
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

/// One JSON-RPC message (single request or batch) from HTTP or WebSocket → the answer
/// (None for a batch of only notifications – not used by RJ clients, kept for the standard).
pub(super) async fn dispatch_text(st: &AppState, ip: IpAddr, body: &[u8]) -> Option<Value> {
    let v: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => return Some(err_json(Value::Null, errors::PARSE_ERROR, format!("Parse error: {}", e))),
    };
    match v {
        Value::Array(list) => {
            if list.is_empty() {
                return Some(err_json(Value::Null, errors::INVALID_REQUEST, "Empty batch"));
            }
            if list.len() > MAX_BATCH {
                return Some(err_json(Value::Null, errors::LIMIT_EXCEEDED, format!("At most {} requests per batch", MAX_BATCH)));
            }
            let mut out = Vec::with_capacity(list.len());
            for r in list {
                out.push(dispatch_one(st, ip, r).await);
            }
            Some(Value::Array(out))
        }
        v => Some(dispatch_one(st, ip, v).await),
    }
}

/// Answer for a message refused before parsing (its id is unknown)
pub(super) fn rate_limited_json() -> Value {
    serde_json::to_value(RpcResponse::error_data(Value::Null, errors::RATE_LIMITED, "Too many requests – please wait a moment", serde_json::json!({ "retryAfter": 1 }))).unwrap_or(Value::Null)
}

pub(super) fn count_limited() {
    RPC_LIMITED.fetch_add(1, Ordering::Relaxed);
}

fn err_json(id: Value, code: i32, msg: impl Into<String>) -> Value {
    serde_json::to_value(RpcResponse::error(id, code, msg)).unwrap_or(Value::Null)
}

async fn dispatch_one(st: &AppState, ip: IpAddr, v: Value) -> Value {
    let id = v.get("id").cloned().unwrap_or(Value::Null);
    let request: RpcRequest = match serde_json::from_value(v) {
        Ok(r) => r,
        Err(_) => return err_json(id, errors::INVALID_REQUEST, "Invalid request: expected {\"jsonrpc\":\"2.0\",\"method\":…,\"params\":…,\"id\":…}"),
    };
    RPC_REQUESTS.fetch_add(1, Ordering::Relaxed);
    if !st.limiter.allow(ip) {
        RPC_LIMITED.fetch_add(1, Ordering::Relaxed);
        let r = RpcResponse::error_data(request.id, errors::RATE_LIMITED, "Too many requests – please wait a moment", serde_json::json!({ "retryAfter": 1 }));
        return serde_json::to_value(r).unwrap_or(Value::Null);
    }
    let is_faucet = request.method == "faucet";
    let now = chrono::Utc::now().timestamp();
    let mut faucet_prev = None;
    if is_faucet {
        match st.limiter.faucet_reserve(ip, now) {
            Ok(prev) => faucet_prev = prev,
            Err(wait) => {
                let msg = format!("This IP already received test RJC – try again in {} min", (wait + 59) / 60);
                return serde_json::to_value(RpcResponse::error_data(request.id, errors::FAUCET_COOLDOWN, msg, serde_json::json!({ "retryAfter": wait }))).unwrap_or(Value::Null);
            }
        }
    }
    // the handlers take the node lock and verify signatures – keep that off the async threads
    let node = st.node.clone();
    let resp = match tokio::task::spawn_blocking(move || handle_rpc_request(&node, request)).await {
        Ok(r) => r,
        Err(_) => RpcResponse::error(id, errors::INTERNAL, "Internal error"),
    };
    if is_faucet && resp.error.is_some() {
        st.limiter.faucet_release(ip, now, faucet_prev);
    }
    serde_json::to_value(resp).unwrap_or(Value::Null)
}

static RPC_REQUESTS: AtomicU64 = AtomicU64::new(0);
static RPC_LIMITED: AtomicU64 = AtomicU64::new(0);

/// Prometheus metrics (GET /metrics) – public chain data only. RJ_METRICS=0 turns it off.
async fn metrics(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    if !host_allowed(&headers) {
        return (StatusCode::FORBIDDEN, "host not allowed").into_response();
    }
    if matches!(std::env::var("RJ_METRICS").as_deref(), Ok("0") | Ok("false") | Ok("no")) {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    if !st.limiter.allow(st.limiter.client_ip(peer.ip(), &headers)) {
        RPC_LIMITED.fetch_add(1, Ordering::Relaxed);
        return (StatusCode::TOO_MANY_REQUESTS, "too many requests").into_response();
    }
    let body = {
        let n = st.node.lock().unwrap_or_else(|p| p.into_inner());
        super::handlers::metrics_text(&n, RPC_REQUESTS.load(Ordering::Relaxed), RPC_LIMITED.load(Ordering::Relaxed))
    };
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8"), (header::CACHE_CONTROL, "no-store")], body).into_response()
}

/// Binary block sync (speed step 2): same framing as blocks.bin, about half the size of JSON and
/// much faster to parse. GET /bin/blocks?from=N&limit=M, POST /bin/blocks (body = frames).
/// Old nodes answer 404 – callers then fall back to getBlocksFull / submitBlocks (JSON).
#[derive(serde::Deserialize)]
struct BinQuery {
    from: Option<u64>,
    limit: Option<u64>,
}

async fn bin_get_blocks(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, axum::extract::Query(q): axum::extract::Query<BinQuery>) -> Response {
    if !host_allowed(&headers) {
        return (StatusCode::FORBIDDEN, "host not allowed").into_response();
    }
    if !st.limiter.allow(st.limiter.client_ip(peer.ip(), &headers)) {
        return (StatusCode::TOO_MANY_REQUESTS, "too many requests").into_response();
    }
    let from = q.from.unwrap_or(1).max(1) as usize;
    let limit = q.limit.unwrap_or(50).clamp(1, 200) as usize;
    let body = {
        let n = st.node.lock().unwrap_or_else(|p| p.into_inner());
        let mut out = Vec::new();
        for b in n.chain.blocks.iter().skip(from).take(limit) {
            match crate::storage::encode_blocks(std::slice::from_ref(b)) {
                Ok(f) => {
                    if !out.is_empty() && out.len() + f.len() > 24 * 1024 * 1024 {
                        break;
                    }
                    out.extend(f);
                }
                Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
            }
        }
        out
    };
    ([(header::CONTENT_TYPE, "application/octet-stream")], body).into_response()
}

async fn bin_submit_blocks(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    if !host_allowed(&headers) {
        return (StatusCode::FORBIDDEN, "host not allowed").into_response();
    }
    if !st.limiter.allow(st.limiter.client_ip(peer.ip(), &headers)) {
        return (StatusCode::TOO_MANY_REQUESTS, "too many requests").into_response();
    }
    let blocks = match crate::storage::decode_blocks(&body, crate::network::PUSH_MAX_BLOCKS) {
        Ok(b) => b,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))).into_response(),
    };
    let node = st.node.clone();
    // full block checks are CPU work – keep them off the async worker threads
    let r = tokio::task::spawn_blocking(move || crate::network::receive_blocks(&node, blocks)).await;
    match r {
        Ok(Ok(v)) => Json(serde_json::json!({ "result": v })).into_response(),
        Ok(Err(e)) => (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({ "error": e }))).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "task failed").into_response(),
    }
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
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "6.6.6.6, 198.51.100.7".parse().unwrap());
        h.insert("cf-connecting-ip", "203.0.113.9".parse().unwrap());
        let peer = ip("127.0.0.1");
        // not trusted: the connection's own address
        assert_eq!(RateLimiter::new(1.0, 1.0, 1, false).client_ip(peer, &h), peer);
        // cloudflare mode: only CF-Connecting-IP
        let cf = RateLimiter::new(1.0, 1.0, 1, true);
        assert_eq!(cf.client_ip(peer, &h), ip("203.0.113.9"));
        let mut only_xff = HeaderMap::new();
        only_xff.insert("x-forwarded-for", "6.6.6.6".parse().unwrap());
        only_xff.insert("x-real-ip", "6.6.6.7".parse().unwrap());
        assert_eq!(cf.client_ip(peer, &only_xff), peer, "client-made headers are ignored in cloudflare mode");
        // xff mode: last X-Forwarded-For entry (appended by our proxy), never the client-made first one
        let x = RateLimiter::new(1.0, 1.0, 1, true).with_xff(true);
        h.remove("cf-connecting-ip");
        assert_eq!(x.client_ip(peer, &h), ip("198.51.100.7"));
        // a direct (non-local) client can never choose its IP by header
        assert_eq!(cf.client_ip(ip("8.8.8.8"), &h), ip("8.8.8.8"));
        assert_eq!(x.client_ip(ip("2001:db8::1"), &h), ip("2001:db8::1"));
    }

    #[test]
    fn proxy_headers_only_from_loopback_or_named_nets() {
        // M4: before 0.7.4 any private-network peer could set its own client IP
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut h = HeaderMap::new();
        h.insert("cf-connecting-ip", "203.0.113.9".parse().unwrap());
        let cf = RateLimiter::new(1.0, 1.0, 1, true);
        for lan in ["10.0.0.5", "192.168.1.20", "172.17.0.1", "fd00::5", "::ffff:10.0.0.5"] {
            assert_eq!(cf.client_ip(ip(lan), &h), ip(lan), "{} must not be trusted by default", lan);
        }
        assert_eq!(cf.client_ip(ip("::1"), &h), ip("203.0.113.9"));
        assert_eq!(cf.client_ip(ip("::ffff:127.0.0.1"), &h), ip("203.0.113.9"));
        let named = RateLimiter::new(1.0, 1.0, 1, true).with_proxy_from(" 172.17.0.1 , 10.0.0.0/24, fd00::/8, bogus, 10.1.0.0/33");
        assert_eq!(named.proxy_from.len(), 3, "invalid entries are skipped");
        assert_eq!(named.client_ip(ip("172.17.0.1"), &h), ip("203.0.113.9"));
        assert_eq!(named.client_ip(ip("172.17.0.2"), &h), ip("172.17.0.2"));
        assert_eq!(named.client_ip(ip("10.0.0.200"), &h), ip("203.0.113.9"));
        assert_eq!(named.client_ip(ip("10.0.1.1"), &h), ip("10.0.1.1"));
        assert_eq!(named.client_ip(ip("::ffff:10.0.0.7"), &h), ip("203.0.113.9"));
        assert_eq!(named.client_ip(ip("fd12::1"), &h), ip("203.0.113.9"));
        assert_eq!(named.client_ip(ip("fe80::1"), &h), ip("fe80::1"));
        // a named proxy is still ignored while RJ_TRUST_PROXY is off
        let off = RateLimiter::new(1.0, 1.0, 1, false).with_proxy_from("10.0.0.0/8");
        assert_eq!(off.client_ip(ip("10.0.0.5"), &h), ip("10.0.0.5"));
        assert_eq!(named.proxy_desc(), "loopback, 172.17.0.1/32, 10.0.0.0/24, fd00::/8");
    }

    #[test]
    fn admit_refuses_before_parsing_and_charges_size() {
        // M3: the gate in front of serde_json
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let t = Instant::now();
        let l = RateLimiter::new(20.0, 100.0, 3600, false);
        assert!(l.admit_at(ip, 200, t), "small message: free while tokens are left");
        assert!(l.admit_at(ip, 32 * 1024 * 1024, t), "32 MiB fits once into a full burst");
        assert!(!l.admit_at(ip, 32 * 1024 * 1024, t), "… but not twice: 64 extra tokens each");
        // drain the rest, then even a tiny message is refused unparsed
        while l.allow_at(ip, t) {}
        assert!(!l.admit_at(ip, 10, t));
        assert!(l.admit_at(ip, 10, t + std::time::Duration::from_millis(100)), "refills at the normal rate");
        // exactly one chunk costs nothing extra, one byte more costs one token
        let c = RateLimiter::new(1.0, 2.0, 3600, false);
        assert!(c.admit_at(ip, ADMIT_CHUNK, t) && c.admit_at(ip, ADMIT_CHUNK + 1, t) && !c.admit_at(ip, ADMIT_CHUNK + 1, t));
        // loopback without proxy and rate 0 stay unlimited
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert!((0..1000).all(|_| l.admit_at(lo, 32 * 1024 * 1024, t)));
        let off = RateLimiter::new(0.0, 1.0, 3600, false);
        assert!((0..1000).all(|_| off.admit_at(ip, 32 * 1024 * 1024, t)));
    }

    #[test]
    fn ipv6_limited_per_64() {
        let l = RateLimiter::new(1.0, 2.0, 3600, false);
        let now = Instant::now();
        assert!(l.allow_at("2001:db8:1:2::1".parse().unwrap(), now));
        assert!(l.allow_at("2001:db8:1:2::ffff".parse().unwrap(), now));
        assert!(!l.allow_at("2001:db8:1:2:abcd::9".parse().unwrap(), now), "same /64 shares one bucket");
        assert!(l.allow_at("2001:db8:1:3::1".parse().unwrap(), now), "other /64 has its own");
        l.faucet_used("2001:db8:1:2::1".parse().unwrap(), 1000);
        assert!(l.faucet_wait("2001:db8:1:2::42".parse().unwrap(), 1001).is_some());
        assert!(l.faucet_wait("::ffff:1.2.3.4".parse().unwrap(), 1001).is_none());
        l.faucet_used("1.2.3.4".parse().unwrap(), 1000);
        assert!(l.faucet_wait("::ffff:1.2.3.4".parse().unwrap(), 1001).is_some(), "IPv4-mapped = same IPv4");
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


    #[test]
    fn faucet_reserve_is_atomic_and_released_on_failure() {
        let l = RateLimiter::new(1.0, 1.0, 3600, false);
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        // first request claims the slot, a parallel second one is refused at once
        let prev = l.faucet_reserve(ip, 1000).expect("first claim");
        assert_eq!(prev, None);
        assert!(l.faucet_reserve(ip, 1000).is_err(), "second parallel claim must wait");
        // payout failed -> slot is free again
        l.faucet_release(ip, 1000, prev);
        assert!(l.faucet_reserve(ip, 1001).is_ok());
        // after the cooldown a new claim works, a failure restores the old time
        let prev = l.faucet_reserve(ip, 1001 + 3600).unwrap();
        assert_eq!(prev, Some(1001));
        l.faucet_release(ip, 1001 + 3600, prev);
        assert_eq!(l.faucet_wait(ip, 1001 + 3600), None, "old claim expired, so still free");
        // loopback without proxy is never limited
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(l.faucet_reserve(lo, 1000).is_ok() && l.faucet_reserve(lo, 1000).is_ok());
    }
}
