//! rj-watch – monitoring agents and control center for an RJ Chain network.
//!
//! Every `--interval` seconds the agents look at all nodes (read-only JSON-RPC) and report findings:
//!   node        reachable, height, lag, version
//!   consensus   forks, conflicting final blocks, finality stalls, genesis mismatch
//!   validators  set size, stake concentration, not producing, inactive/jailed
//!   supply      unexpected RJC supply changes, fixed-supply tokens that change, look-alike tokens
//!   security    slashing evidence (double votes), mempool flood, pool price jumps
//! New warnings and critical findings become alerts (web panel + optional webhook / Telegram), and
//! are resolved automatically when the finding disappears. With --reporter-wallet the security agent
//! also submits slashing proofs it sees (SlashVotes) – the only write action, and it can only hit a
//! validator that really signed two conflicting votes.
//!
//! The panel (default http://127.0.0.1:8590) needs RJ_WATCH_PASSWORD and also keeps a small CRM:
//! operators, exchanges, bridge and team wallets with labels, tags and notes.
use axum::{
    extract::{ConnectInfo, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use clap::Parser;
use rj_chain::blockchain::{Transaction, TxAction};
use rj_chain::consensus::finality::Vote;
use rj_chain::crypto::{public_key_to_address, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PANEL_HTML: &str = include_str!("../../web/watch.html");
const MAX_ALERTS: usize = 2000;

#[derive(Parser, Clone)]
#[command(name = "rj-watch", version, about = "RJ Chain monitoring agents + control center")]
struct Args {
    /// Node to watch, `name=url` or `url` (repeatable), e.g. --node seed=https://rjchain.pw
    #[arg(long = "node", required = true)]
    nodes: Vec<String>,
    /// Panel address (keep it local; put it behind your own proxy/tunnel if needed)
    #[arg(long, default_value = "127.0.0.1:8590", env = "RJ_WATCH_LISTEN")]
    listen: String,
    /// Folder for alerts.jsonl, crm.json, state.json
    #[arg(long, default_value = "rj-watch-data", env = "RJ_WATCH_DATA")]
    data: PathBuf,
    /// Seconds between two agent rounds
    #[arg(long, default_value_t = 15)]
    interval: u64,
    /// Webhook for alerts (Discord/Slack-compatible JSON: {"content": …, "text": …})
    #[arg(long, env = "RJ_WATCH_WEBHOOK")]
    webhook: Option<String>,
    #[arg(long, env = "RJ_WATCH_TELEGRAM_TOKEN")]
    telegram_token: Option<String>,
    #[arg(long, env = "RJ_WATCH_TELEGRAM_CHAT")]
    telegram_chat: Option<String>,
    /// Fewer validators than this → warning (BFT tolerates one faulty validator from 4 on)
    #[arg(long, default_value_t = 4)]
    min_validators: usize,
    /// Warn when nothing became final for this long although blocks wait for finality
    #[arg(long, default_value_t = 120)]
    finality_stall_secs: u64,
    /// Wallet file that pays the fee for slashing proofs (optional; enables auto-slashing)
    #[arg(long)]
    reporter_wallet: Option<PathBuf>,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "lowercase")]
enum Sev {
    Info,
    Warn,
    Critical,
}

#[derive(Clone, Serialize)]
struct Finding {
    agent: &'static str,
    sev: Sev,
    /// stable identity: the same problem keeps the same key (one alert, not one per round)
    key: String,
    msg: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct Alert {
    id: u64,
    opened: i64,
    closed: Option<i64>,
    agent: String,
    sev: Sev,
    key: String,
    msg: String,
    acked: bool,
}

#[derive(Clone, Serialize, Default)]
struct NodeStatus {
    name: String,
    url: String,
    ok: bool,
    error: Option<String>,
    height: u64,
    finalized: u64,
    head: String,
    genesis: String,
    version: String,
    latency_ms: u64,
    mempool: u64,
    peers: usize,
    last_ok: Option<i64>,
    /// node counter `rj_rpc_rate_limited_total` from /metrics (None = not readable)
    rate_limited: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Contact {
    id: u64,
    address: String,
    label: String,
    /// validator, exchange, bridge, team, partner, user, watch
    kind: String,
    tags: Vec<String>,
    notes: String,
    created: i64,
    updated: i64,
}

#[derive(Serialize, Deserialize, Default)]
struct Crm {
    next_id: u64,
    contacts: Vec<Contact>,
}

/// What the agents remember between rounds
#[derive(Default)]
struct Memory {
    supply: Option<u128>,
    token_supply: HashMap<String, (u128, bool)>,
    pool_price: HashMap<String, f64>,
    finalized: u64,
    finalized_at: Option<Instant>,
    behind: HashMap<String, u32>,
    slashed_sent: HashSet<String>,
    /// node name → (rate-limited counter, when read)
    limited: HashMap<String, (u64, Instant)>,
}

struct Watch {
    args: Args,
    nodes: Vec<NodeStatus>,
    agents: BTreeMap<&'static str, (i64, Vec<Finding>)>,
    alerts: VecDeque<Alert>,
    next_alert: u64,
    mem: Memory,
    crm: Crm,
    /// latest snapshots for the panel
    chain: Value,
    validators: Value,
    tokens: Value,
    pools: Value,
    rounds: u64,
}

struct App {
    w: Mutex<Watch>,
    http: reqwest::Client,
    sessions: Mutex<HashMap<String, Instant>>,
    logins: Mutex<HashMap<std::net::IpAddr, Vec<Instant>>>,
    pw_hash: [u8; 32],
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}
fn sha256(d: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(d).into()
}
fn num(v: &Value) -> u128 {
    v.as_str().and_then(|s| s.parse().ok()).or_else(|| v.as_u64().map(|x| x as u128)).unwrap_or(0)
}
fn lock(a: &App) -> std::sync::MutexGuard<'_, Watch> {
    a.w.lock().unwrap_or_else(|p| p.into_inner())
}

async fn rpc(http: &reqwest::Client, url: &str, method: &str, params: Value) -> Result<Value, String> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let r = http.post(url).json(&body).send().await.map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!("HTTP {}", r.status()));
    }
    let bytes = r.bytes().await.map_err(|e| e.to_string())?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err("answer too large".into());
    }
    let v: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if let Some(e) = v.get("error") {
        return Err(e["message"].as_str().unwrap_or("error").to_string());
    }
    Ok(v["result"].clone())
}

/// One counter from the node's Prometheus endpoint `<url>/metrics` (None if not available)
async fn metrics_counter(http: &reqwest::Client, url: &str, name: &str) -> Option<u64> {
    let body = http.get(format!("{}/metrics", url.trim_end_matches('/'))).send().await.ok()?.text().await.ok()?;
    body.lines().find_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix(' ')).and_then(|v| v.trim().parse::<f64>().ok())).map(|v| v as u64)
}

// ---------------------------------------------------------------- agents

struct Snapshot {
    infos: Vec<(usize, Value)>,
    primary: Option<String>,
    validators: Value,
    finality: Value,
    tokens: Value,
    pools: Value,
    /// node index → block hash at the common height / at the common final height
    common: Option<(u64, Vec<(usize, String)>)>,
    common_final: Option<(u64, Vec<(usize, String)>)>,
}

async fn collect(app: &Arc<App>) -> Snapshot {
    let targets: Vec<(usize, String, String)> = {
        let w = lock(app);
        w.args.nodes.iter().enumerate().map(|(i, n)| match n.split_once('=') {
            Some((name, url)) if url.starts_with("http") => (i, name.to_string(), url.to_string()),
            _ => (i, n.clone(), n.clone()),
        }).collect()
    };
    let mut handles = vec![];
    for (i, name, url) in targets.clone() {
        let http = app.http.clone();
        handles.push(tokio::spawn(async move {
            let t = Instant::now();
            let r = rpc(&http, &url, "getChainInfo", json!({})).await;
            let ms = t.elapsed().as_millis() as u64;
            let lim = metrics_counter(&http, &url, "rj_rpc_rate_limited_total").await;
            (i, name, url, ms, r, lim)
        }));
    }
    let mut infos = vec![];
    let mut statuses = vec![NodeStatus::default(); targets.len()];
    for h in handles {
        let Ok((i, name, url, ms, r, lim)) = h.await else { continue };
        let mut s = NodeStatus { name, url, latency_ms: ms, rate_limited: lim, ..Default::default() };
        match r {
            Ok(v) => {
                s.ok = true;
                s.height = v["height"].as_u64().unwrap_or(0);
                s.finalized = v["finalizedHeight"].as_u64().unwrap_or(0);
                s.head = v["headHash"].as_str().unwrap_or("").to_string();
                s.genesis = v["genesisHash"].as_str().unwrap_or("").to_string();
                s.version = v["version"].as_str().unwrap_or("").to_string();
                s.mempool = v["mempool"]["transactions"].as_u64().unwrap_or(0);
                s.peers = v["peers"].as_array().map_or(0, |a| a.len());
                s.last_ok = Some(now());
                infos.push((i, v));
            }
            Err(e) => s.error = Some(e),
        }
        statuses[i] = s;
    }
    {
        let mut w = lock(app);
        for s in statuses.iter_mut() {
            if !s.ok {
                s.last_ok = w.nodes.iter().find(|o| o.url == s.url).and_then(|o| o.last_ok);
            }
        }
        w.nodes = statuses.clone();
    }
    let primary = infos.iter().max_by_key(|(_, v)| v["height"].as_u64().unwrap_or(0)).map(|(i, _)| statuses[*i].url.clone());
    let mut snap = Snapshot { infos, primary: primary.clone(), validators: Value::Null, finality: Value::Null, tokens: Value::Null, pools: Value::Null, common: None, common_final: None };
    if let Some(p) = &primary {
        let h = &app.http;
        let (a, b, c, d) = tokio::join!(rpc(h, p, "getValidators", json!({})), rpc(h, p, "getFinality", json!({})), rpc(h, p, "getTokens", json!({})), rpc(h, p, "getPools", json!({})));
        snap.validators = a.unwrap_or(Value::Null);
        snap.finality = b.unwrap_or(Value::Null);
        snap.tokens = c.unwrap_or(Value::Null);
        snap.pools = d.unwrap_or(Value::Null); // older nodes: no pools
    }
    // block hashes at the common height and at the common final height (fork detection)
    let ok: Vec<(usize, u64, u64)> = snap.infos.iter().map(|(i, v)| (*i, v["height"].as_u64().unwrap_or(0), v["finalizedHeight"].as_u64().unwrap_or(0))).collect();
    if ok.len() >= 2 {
        for (final_, hgt) in [(false, ok.iter().map(|x| x.1).min().unwrap()), (true, ok.iter().map(|x| x.2).min().unwrap())] {
            if hgt == 0 {
                continue;
            }
            let mut v = vec![];
            for (i, _, _) in &ok {
                if let Ok(b) = rpc(&app.http, &statuses[*i].url, "getBlock", json!({ "height": hgt })).await {
                    v.push((*i, b["hash"].as_str().unwrap_or("").to_string()));
                }
            }
            if final_ { snap.common_final = Some((hgt, v)); } else { snap.common = Some((hgt, v)); }
        }
    }
    snap
}

fn agents(w: &mut Watch, s: &Snapshot) -> Vec<Finding> {
    let mut f = vec![];
    let mut add = |agent: &'static str, sev: Sev, key: String, msg: String| f.push(Finding { agent, sev, key, msg });

    // node agent
    let max_h = w.nodes.iter().filter(|n| n.ok).map(|n| n.height).max().unwrap_or(0);
    let up = w.nodes.iter().filter(|n| n.ok).count();
    if up == 0 {
        add("node", Sev::Critical, "all-down".into(), "No node answers".into());
    }
    let versions: HashSet<&str> = w.nodes.iter().filter(|n| n.ok).map(|n| n.version.as_str()).collect();
    for n in w.nodes.clone() {
        if !n.ok {
            add("node", Sev::Warn, format!("down:{}", n.name), format!("Node {} unreachable: {}", n.name, n.error.clone().unwrap_or_default()));
            continue;
        }
        let c = w.mem.behind.entry(n.name.clone()).or_default();
        *c = if n.height + 5 < max_h { *c + 1 } else { 0 };
        if *c >= 2 {
            add("node", Sev::Warn, format!("behind:{}", n.name), format!("Node {} is {} blocks behind", n.name, max_h - n.height));
        }
        if n.latency_ms > 3000 {
            add("node", Sev::Info, format!("slow:{}", n.name), format!("Node {} answers slowly ({} ms)", n.name, n.latency_ms));
        }
    }
    if versions.len() > 1 {
        add("node", Sev::Info, "versions".into(), format!("Nodes run different versions: {}", versions.into_iter().collect::<Vec<_>>().join(", ")));
    }

    // consensus agent
    let genesis: HashSet<&str> = w.nodes.iter().filter(|n| n.ok).map(|n| n.genesis.as_str()).collect();
    if genesis.len() > 1 {
        add("consensus", Sev::Critical, "genesis".into(), "Nodes are on different networks (genesis hash differs)".into());
    }
    if let Some((h, v)) = &s.common_final {
        if v.iter().map(|x| &x.1).collect::<HashSet<_>>().len() > 1 {
            add("consensus", Sev::Critical, format!("final-conflict:{}", h), format!("CONFLICTING FINAL BLOCKS at height {} – stop trading, investigate", h));
        }
    }
    if let Some((h, v)) = &s.common {
        if v.iter().map(|x| &x.1).collect::<HashSet<_>>().len() > 1 {
            add("consensus", Sev::Warn, "fork".into(), format!("Fork: nodes disagree on block {}", h));
        }
    }
    let fin = s.infos.iter().map(|(_, v)| v["finalizedHeight"].as_u64().unwrap_or(0)).max().unwrap_or(0);
    if fin > w.mem.finalized || w.mem.finalized_at.is_none() {
        w.mem.finalized = fin;
        w.mem.finalized_at = Some(Instant::now());
    }
    let stalled = w.mem.finalized_at.map_or(0, |t| t.elapsed().as_secs());
    if max_h > fin + 2 && stalled > w.args.finality_stall_secs {
        add("consensus", Sev::Warn, "finality-stall".into(), format!("No new final block for {} s ({} blocks wait) – fewer than 2/3 of the stake vote?", stalled, max_h - fin));
    }

    // validator agent
    if let Some(vals) = s.validators["validators"].as_array() {
        let n = vals.len();
        if n < w.args.min_validators {
            add("validators", Sev::Warn, "few".into(), format!("Only {} validators – with fewer than 4 one faulty validator can break safety or liveness", n));
        }
        for v in vals {
            let a = v["address"].as_str().unwrap_or("?");
            let pct = v["sharePct"].as_f64().unwrap_or(0.0);
            if pct > 66.6 {
                add("validators", Sev::Critical, format!("share:{}", a), format!("Validator {} holds {:.1} % – it alone can finalize", short(a), pct));
            } else if pct > 33.3 {
                add("validators", Sev::Warn, format!("share:{}", a), format!("Validator {} holds {:.1} % – it alone can stop finality", short(a), pct));
            }
            if let Some(lb) = v["lastBlock"].as_u64().or(Some(0)) {
                if max_h > 50 && max_h.saturating_sub(lb) > (20 * n as u64).max(50) {
                    add("validators", Sev::Warn, format!("idle:{}", a), format!("Validator {} produced no block since height {}", short(a), lb));
                }
            }
        }
    }
    if let Some(st) = s.validators["stakes"].as_array() {
        for x in st {
            let a = x["address"].as_str().unwrap_or("?");
            if x["jailed"].as_bool() == Some(true) {
                add("validators", Sev::Info, format!("jailed:{}", a), format!("Validator RJ{} was slashed ({} units)", short(a), x["slashed"].as_str().unwrap_or("0")));
            } else if x["inactive"].as_bool() == Some(true) {
                add("validators", Sev::Warn, format!("inactive:{}", a), format!("Staker RJ{} marked inactive (offline in the last era)", short(a)));
            }
        }
    }

    // supply agent
    if let Some((_, info)) = s.infos.iter().max_by_key(|(_, v)| v["height"].as_u64().unwrap_or(0)) {
        // scheduled emission ("emitted" since genesis) is expected growth: compare the supply without it
        let total = num(&info["totalSupply"]);
        let sup = total.saturating_sub(num(&info["emitted"]));
        let max = num(&info["maxSupply"]);
        if max > 0 && total > max {
            add("supply", Sev::Critical, "over-max".into(), format!("RJC supply {} is above the hard cap {}", total, max));
        }
        if let Some(old) = w.mem.supply {
            if sup > old {
                add("supply", Sev::Warn, format!("supply-up:{}", sup), format!("RJC supply grew by {} units more than the emission schedule – investigate", sup - old));
            } else if sup < old {
                add("supply", Sev::Info, format!("supply-down:{}", sup), format!("RJC supply shrank by {} units (fee burn or slashing)", old - sup));
            }
        }
        w.mem.supply = Some(sup);
    }
    if let Some(toks) = s.tokens["tokens"].as_array() {
        const BIG: [&str; 10] = ["USDT", "USDC", "BTC", "WBTC", "ETH", "WETH", "SOL", "TRX", "BNB", "RJC"];
        let known_owners: HashSet<String> = w.crm.contacts.iter().filter(|c| matches!(c.kind.as_str(), "bridge" | "team")).map(|c| c.address.trim_start_matches("RJ").to_lowercase()).collect();
        for t in toks {
            let sym = t["symbol"].as_str().unwrap_or("").to_string();
            let supply = num(&t["supply"]);
            let mintable = t["mintable"].as_bool().unwrap_or(false);
            if let Some((old, _)) = w.mem.token_supply.get(&sym) {
                if !mintable && supply > *old {
                    add("supply", Sev::Critical, format!("token-grew:{}", sym), format!("Fixed-supply token {} grew from {} to {}", sym, old, supply));
                }
            }
            w.mem.token_supply.insert(sym.clone(), (supply, mintable));
            let owner = t["owner"].as_str().unwrap_or("").to_lowercase();
            if BIG.iter().any(|b| sym == *b || sym.starts_with(&format!("W{}", b)) || sym.ends_with(b)) && !known_owners.contains(&owner) {
                add("supply", Sev::Info, format!("lookalike:{}", sym), format!("Token {} uses a well-known name and its owner is not a known bridge/team wallet – possible impersonation", sym));
            }
        }
    }

    // security agent
    let ev = s.finality["evidenceVotes"].as_array().map_or(0, |a| a.len());
    if ev > 0 {
        add("security", Sev::Critical, "double-vote".into(), format!("{} proof(s) of conflicting validator votes – slashable", ev));
    }
    for n in w.nodes.clone() {
        if n.mempool > 5000 {
            add("security", Sev::Warn, format!("mempool:{}", n.name), format!("Node {} has {} waiting transactions (spam?)", n.name, n.mempool));
        }
        // RPC flood: the node keeps refusing requests because one client (or one /64 network) sends too many
        if let Some(c) = n.rate_limited {
            if let Some((old, at)) = w.mem.limited.get(&n.name) {
                let secs = at.elapsed().as_secs_f64();
                if c >= *old && secs >= 5.0 {
                    let per_s = (c - old) as f64 / secs;
                    if per_s >= 1.0 {
                        add("security", Sev::Warn, format!("flood:{}", n.name), format!("Node {} refuses about {:.0} requests/s (rate limit) – a client floods the RPC; visitors on the same network see OFFLINE", n.name, per_s));
                    }
                }
            }
            w.mem.limited.insert(n.name.clone(), (c, Instant::now()));
        }
    }
    if let Some(pools) = s.pools["pools"].as_array() {
        for p in pools {
            let sym = p["symbol"].as_str().unwrap_or("").to_string();
            let (r, t) = (num(&p["rjc"]) as f64, num(&p["token"]) as f64);
            if r <= 0.0 || t <= 0.0 {
                continue;
            }
            let price = r / t;
            if let Some(old) = w.mem.pool_price.get(&sym) {
                let ch = (price / old - 1.0).abs();
                if ch > 0.25 {
                    add("security", Sev::Warn, format!("pool-jump:{}:{}", sym, w.rounds), format!("Pool RJC/{} price moved {:.0} % since the last round", sym, ch * 100.0));
                }
            }
            w.mem.pool_price.insert(sym, price);
        }
    }
    f
}

fn short(a: &str) -> String {
    let a = a.trim_start_matches("RJ");
    if a.len() > 14 { format!("{}…{}", &a[..8], &a[a.len() - 4..]) } else { a.to_string() }
}

/// Opens alerts for new warn/critical findings, closes alerts whose finding is gone.
/// Returns the messages to notify.
fn reconcile(w: &mut Watch, findings: &[Finding]) -> Vec<String> {
    let mut out = vec![];
    let keys: HashSet<String> = findings.iter().map(|f| format!("{}/{}", f.agent, f.key)).collect();
    let t = now();
    for a in w.alerts.iter_mut().filter(|a| a.closed.is_none()) {
        if !keys.contains(&format!("{}/{}", a.agent, a.key)) {
            a.closed = Some(t);
            if a.sev >= Sev::Warn {
                out.push(format!("✅ resolved: {}", a.msg));
            }
        }
    }
    for f in findings.iter().filter(|f| f.sev >= Sev::Warn) {
        let open = w.alerts.iter().any(|a| a.closed.is_none() && a.agent == f.agent && a.key == f.key);
        if !open {
            w.next_alert += 1;
            let a = Alert { id: w.next_alert, opened: t, closed: None, agent: f.agent.to_string(), sev: f.sev, key: f.key.clone(), msg: f.msg.clone(), acked: false };
            append_line(&w.args.data.join("alerts.jsonl"), &a);
            w.alerts.push_front(a);
            out.push(format!("{} {}: {}", if f.sev == Sev::Critical { "🚨" } else { "⚠️" }, f.agent, f.msg));
        }
    }
    while w.alerts.len() > MAX_ALERTS {
        w.alerts.pop_back();
    }
    out
}

fn append_line<T: Serialize>(p: &std::path::Path, v: &T) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
        let _ = writeln!(f, "{}", serde_json::to_string(v).unwrap_or_default());
    }
}

async fn notify(app: &App, msgs: &[String]) {
    if msgs.is_empty() {
        return;
    }
    let (hook, tg, chat) = {
        let w = lock(app);
        (w.args.webhook.clone(), w.args.telegram_token.clone(), w.args.telegram_chat.clone())
    };
    let text = format!("RJ Chain watch\n{}", msgs.join("\n"));
    if let Some(h) = hook {
        let _ = app.http.post(&h).json(&json!({ "content": text, "text": text })).send().await;
    }
    if let (Some(t), Some(c)) = (tg, chat) {
        let _ = app.http.post(format!("https://api.telegram.org/bot{}/sendMessage", t)).json(&json!({ "chat_id": c, "text": text })).send().await;
    }
}

/// Security agent, active part: submit slashing proofs (needs --reporter-wallet)
async fn auto_slash(app: &Arc<App>, s: &Snapshot, kp: &KeyPair) {
    let Some(primary) = &s.primary else { return };
    let Some(ev) = s.finality["evidenceVotes"].as_array() else { return };
    for pair in ev {
        let Ok((a, b)) = serde_json::from_value::<(Vote, Vote)>(pair.clone()) else { continue };
        let id = format!("{}:{}:{}", hex::encode(&a.validator[..16]), a.target.epoch, b.target.epoch);
        if lock(app).mem.slashed_sent.contains(&id) {
            continue;
        }
        let chain_id = s.infos.first().and_then(|(_, v)| v["chainId"].as_str()).unwrap_or("").to_string();
        let me = public_key_to_address(&kp.public_key);
        let nonce = rpc(&app.http, primary, "getNonce", json!({ "address": rj_chain::crypto::address_to_string(&me) })).await
            .ok().and_then(|n| n["pendingNonce"].as_u64().or(n["nonce"].as_u64())).unwrap_or(0);
        let fee = s.infos.first().map(|(_, v)| num(&v["minFee"]) as u64).unwrap_or(0).max(1);
        let mut tx = Transaction::new_token(&chain_id, me, me, TxAction::SlashVotes { a: Box::new(a), b: Box::new(b) }, fee, nonce);
        if tx.sign(kp).is_err() {
            continue;
        }
        // fee per byte: a slashing proof carries two votes, so it is larger than a transfer
        let per_byte = s.infos.first().map(|(_, v)| num(&v["feePerByte"]) as u64).unwrap_or(0);
        let need = fee.saturating_add(per_byte.saturating_mul(tx.size() as u64));
        if need > tx.fee {
            tx.fee = need;
            if tx.sign(kp).is_err() {
                continue;
            }
        }
        let r = rpc(&app.http, primary, "sendRawTransaction", json!({ "tx": tx })).await;
        let mut w = lock(app);
        w.mem.slashed_sent.insert(id.clone());
        let msg = match r { Ok(v) => format!("Slashing proof submitted ({})", v["txHash"].as_str().unwrap_or("")), Err(e) => format!("Slashing proof refused: {}", e) };
        append_line(&w.args.data.join("alerts.jsonl"), &json!({ "time": now(), "action": "slash", "evidence": id, "result": msg }));
    }
}

async fn round(app: &Arc<App>, reporter: &Option<KeyPair>) {
    let snap = collect(app).await;
    let msgs = {
        let mut w = lock(app);
        w.rounds += 1;
        let f = agents(&mut w, &snap);
        let t = now();
        let mut by: BTreeMap<&'static str, (i64, Vec<Finding>)> = ["node", "consensus", "validators", "supply", "security"].into_iter().map(|a| (a, (t, vec![]))).collect();
        for x in &f {
            by.entry(x.agent).or_insert((t, vec![])).1.push(x.clone());
        }
        w.agents = by;
        w.chain = snap.infos.iter().max_by_key(|(_, v)| v["height"].as_u64().unwrap_or(0)).map(|(_, v)| v.clone()).unwrap_or(Value::Null);
        w.validators = snap.validators.clone();
        w.tokens = snap.tokens.clone();
        w.pools = snap.pools.clone();
        reconcile(&mut w, &f)
    };
    notify(app, &msgs).await;
    for m in &msgs {
        println!("{}", m);
    }
    if let Some(kp) = reporter {
        auto_slash(app, &snap, kp).await;
    }
}

// ---------------------------------------------------------------- panel

fn host_ok(h: &HeaderMap) -> bool {
    let Some(host) = h.get(header::HOST).and_then(|v| v.to_str().ok()) else { return true };
    let name = host.rsplit_once(':').map_or(host, |(a, p)| if p.chars().all(|c| c.is_ascii_digit()) { a } else { host }).trim_matches(['[', ']']);
    matches!(name, "localhost" | "127.0.0.1" | "::1")
        || std::env::var("RJ_WATCH_HOSTS").map(|v| v.split(',').any(|x| x.trim().eq_ignore_ascii_case(name))).unwrap_or(false)
}

fn session_of(h: &HeaderMap) -> Option<String> {
    let c = h.get(header::COOKIE)?.to_str().ok()?;
    c.split(';').map(str::trim).find_map(|kv| kv.strip_prefix("rjw=")).map(str::to_string)
}

fn authed(app: &App, h: &HeaderMap) -> bool {
    let Some(tok) = session_of(h) else { return false };
    let mut s = app.sessions.lock().unwrap_or_else(|p| p.into_inner());
    s.retain(|_, t| t.elapsed() < Duration::from_secs(12 * 3600));
    s.contains_key(&tok)
}

/// POSTs must carry this header: a foreign web page cannot set it without a CORS preflight
/// (which this server never allows) → no cross-site requests with the session cookie
fn csrf_ok(h: &HeaderMap) -> bool {
    h.get("x-rjw").and_then(|v| v.to_str().ok()) == Some("1")
}

fn deny(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({ "error": msg }))).into_response()
}

async fn page(h: HeaderMap) -> Response {
    if !host_ok(&h) {
        return deny(StatusCode::FORBIDDEN, "host not allowed");
    }
    (
        [
            (header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        Html(PANEL_HTML),
    ).into_response()
}

#[derive(Deserialize)]
struct LoginReq {
    password: String,
}

async fn login(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, Json(r): Json<LoginReq>) -> Response {
    if !host_ok(&h) || !csrf_ok(&h) {
        return deny(StatusCode::FORBIDDEN, "forbidden");
    }
    {
        let mut l = app.logins.lock().unwrap_or_else(|p| p.into_inner());
        let v = l.entry(peer.ip()).or_default();
        v.retain(|t| t.elapsed() < Duration::from_secs(300));
        if v.len() >= 5 {
            return deny(StatusCode::TOO_MANY_REQUESTS, "too many attempts – wait 5 minutes");
        }
        v.push(Instant::now());
    }
    let got = sha256(r.password.as_bytes());
    let same = got.iter().zip(app.pw_hash.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0;
    if !same {
        return deny(StatusCode::UNAUTHORIZED, "wrong password");
    }
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).expect("random");
    let tok = hex::encode(b);
    app.sessions.lock().unwrap_or_else(|p| p.into_inner()).insert(tok.clone(), Instant::now());
    // behind an https proxy set RJ_WATCH_SECURE_COOKIE=1 (cookie only over https)
    let secure = if std::env::var("RJ_WATCH_SECURE_COOKIE").as_deref() == Ok("1") { "; Secure" } else { "" };
    ([(header::SET_COOKIE, format!("rjw={}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200{}", tok, secure))], Json(json!({ "ok": true }))).into_response()
}

async fn logout(State(app): State<Arc<App>>, h: HeaderMap) -> Response {
    if !host_ok(&h) || !csrf_ok(&h) {
        return deny(StatusCode::FORBIDDEN, "forbidden");
    }
    if let Some(t) = session_of(&h) {
        app.sessions.lock().unwrap_or_else(|p| p.into_inner()).remove(&t);
    }
    ([(header::SET_COOKIE, "rjw=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0".to_string())], Json(json!({ "ok": true }))).into_response()
}

async fn state(State(app): State<Arc<App>>, h: HeaderMap) -> Response {
    if !host_ok(&h) || !authed(&app, &h) {
        return deny(StatusCode::UNAUTHORIZED, "login required");
    }
    let w = lock(&app);
    Json(json!({
        "time": now(),
        "rounds": w.rounds,
        "interval": w.args.interval,
        "nodes": w.nodes,
        "agents": w.agents.iter().map(|(k, (t, f))| json!({ "name": k, "lastRun": t, "findings": f })).collect::<Vec<_>>(),
        "alerts": w.alerts.iter().take(300).collect::<Vec<_>>(),
        "openAlerts": w.alerts.iter().filter(|a| a.closed.is_none() && a.sev >= Sev::Warn).count(),
        "chain": w.chain,
        "validators": w.validators,
        "tokens": w.tokens,
        "pools": w.pools,
        "crm": w.crm.contacts,
        "notify": { "webhook": w.args.webhook.is_some(), "telegram": w.args.telegram_token.is_some() && w.args.telegram_chat.is_some() },
        "autoSlash": w.args.reporter_wallet.is_some(),
    })).into_response()
}

#[derive(Deserialize)]
struct AckReq {
    id: u64,
}

async fn ack(State(app): State<Arc<App>>, h: HeaderMap, Json(r): Json<AckReq>) -> Response {
    if !host_ok(&h) || !csrf_ok(&h) || !authed(&app, &h) {
        return deny(StatusCode::UNAUTHORIZED, "login required");
    }
    let mut w = lock(&app);
    if let Some(a) = w.alerts.iter_mut().find(|a| a.id == r.id) {
        a.acked = true;
    }
    Json(json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
struct ContactReq {
    id: Option<u64>,
    #[serde(default)]
    delete: bool,
    #[serde(default)]
    address: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    notes: String,
}

const KINDS: [&str; 7] = ["validator", "exchange", "bridge", "team", "partner", "user", "watch"];

async fn contact(State(app): State<Arc<App>>, h: HeaderMap, Json(r): Json<ContactReq>) -> Response {
    if !host_ok(&h) || !csrf_ok(&h) || !authed(&app, &h) {
        return deny(StatusCode::UNAUTHORIZED, "login required");
    }
    let mut w = lock(&app);
    if r.delete {
        w.crm.contacts.retain(|c| Some(c.id) != r.id);
    } else {
        let addr = r.address.trim().to_string();
        if rj_chain::crypto::string_to_address(&addr).is_none() {
            return deny(StatusCode::BAD_REQUEST, "address must be RJ + 64 hex characters");
        }
        if r.label.trim().is_empty() || r.label.chars().count() > 80 || r.notes.chars().count() > 5000 || r.tags.len() > 20 || r.tags.iter().any(|t| t.chars().count() > 30) {
            return deny(StatusCode::BAD_REQUEST, "label 1-80, notes ≤ 5000, ≤ 20 tags of ≤ 30 characters");
        }
        if !KINDS.contains(&r.kind.as_str()) {
            return deny(StatusCode::BAD_REQUEST, "unknown kind");
        }
        let t = now();
        match r.id.and_then(|id| w.crm.contacts.iter().position(|c| c.id == id)) {
            Some(i) => {
                let c = &mut w.crm.contacts[i];
                c.address = addr;
                c.label = r.label.trim().into();
                c.kind = r.kind;
                c.tags = r.tags;
                c.notes = r.notes;
                c.updated = t;
            }
            None => {
                if w.crm.contacts.len() >= 5000 {
                    return deny(StatusCode::BAD_REQUEST, "contact list full");
                }
                w.crm.next_id += 1;
                let id = w.crm.next_id;
                w.crm.contacts.push(Contact { id, address: addr, label: r.label.trim().into(), kind: r.kind, tags: r.tags, notes: r.notes, created: t, updated: t });
            }
        }
    }
    let p = w.args.data.join("crm.json");
    let tmp = p.with_extension("json.tmp");
    if std::fs::write(&tmp, serde_json::to_string_pretty(&w.crm).unwrap_or_default()).and_then(|_| std::fs::rename(&tmp, &p)).is_err() {
        return deny(StatusCode::INTERNAL_SERVER_ERROR, "could not save crm.json");
    }
    Json(json!({ "ok": true })).into_response()
}

/// Balance / transactions of one address via the primary node (for the CRM detail view)
async fn lookup(State(app): State<Arc<App>>, h: HeaderMap, Json(r): Json<Value>) -> Response {
    if !host_ok(&h) || !csrf_ok(&h) || !authed(&app, &h) {
        return deny(StatusCode::UNAUTHORIZED, "login required");
    }
    let addr = r["address"].as_str().unwrap_or("").to_string();
    if rj_chain::crypto::string_to_address(&addr).is_none() {
        return deny(StatusCode::BAD_REQUEST, "invalid address");
    }
    let url = { let w = lock(&app); w.nodes.iter().filter(|n| n.ok).max_by_key(|n| n.height).map(|n| n.url.clone()) };
    let Some(url) = url else { return deny(StatusCode::SERVICE_UNAVAILABLE, "no node reachable") };
    match rpc(&app.http, &url, "getAddressTxs", json!({ "address": addr, "limit": 20 })).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => deny(StatusCode::BAD_GATEWAY, &e),
    }
}

async fn test_alert(State(app): State<Arc<App>>, h: HeaderMap) -> Response {
    if !host_ok(&h) || !csrf_ok(&h) || !authed(&app, &h) {
        return deny(StatusCode::UNAUTHORIZED, "login required");
    }
    notify(&app, &["🔔 Test message from the RJ Chain control center".to_string()]).await;
    Json(json!({ "ok": true })).into_response()
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let pw = std::env::var("RJ_WATCH_PASSWORD").unwrap_or_default();
    if pw.chars().count() < 12 {
        eprintln!("❌ Set RJ_WATCH_PASSWORD (at least 12 characters) – the panel never runs without a password");
        std::process::exit(2);
    }
    if let Err(e) = std::fs::create_dir_all(&args.data) {
        eprintln!("❌ {}: {}", args.data.display(), e);
        std::process::exit(1);
    }
    let reporter = match &args.reporter_wallet {
        None => None,
        Some(p) => {
            let s = std::fs::read_to_string(p).unwrap_or_default();
            let v: Value = serde_json::from_str(&s).unwrap_or(Value::Null);
            let kp = KeyPair {
                public_key: hex::decode(v["public_key"].as_str().unwrap_or("")).unwrap_or_default(),
                secret_key: hex::decode(v["secret_key"].as_str().unwrap_or("")).unwrap_or_default(),
            };
            if kp.check().is_err() {
                eprintln!("❌ {} is not a valid wallet file", p.display());
                std::process::exit(2);
            }
            Some(kp)
        }
    };
    let crm: Crm = std::fs::read_to_string(args.data.join("crm.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    let mut alerts: VecDeque<Alert> = VecDeque::new();
    if let Ok(s) = std::fs::read_to_string(args.data.join("alerts.jsonl")) {
        for l in s.lines() {
            if let Ok(a) = serde_json::from_str::<Alert>(l) {
                alerts.push_front(a);
            }
        }
    }
    // alerts open in an earlier run are judged again in the first round
    for a in alerts.iter_mut() {
        if a.closed.is_none() {
            a.closed = Some(now());
        }
    }
    alerts.truncate(MAX_ALERTS);
    let next_alert = alerts.iter().map(|a| a.id).max().unwrap_or(0);
    let listen = args.listen.clone();
    let interval = args.interval.max(5);
    let app = Arc::new(App {
        w: Mutex::new(Watch { args, nodes: vec![], agents: BTreeMap::new(), alerts, next_alert, mem: Memory::default(), crm, chain: Value::Null, validators: Value::Null, tokens: Value::Null, pools: Value::Null, rounds: 0 }),
        http: reqwest::Client::builder().timeout(Duration::from_secs(8)).build().expect("http"),
        sessions: Mutex::new(HashMap::new()),
        logins: Mutex::new(HashMap::new()),
        pw_hash: sha256(pw.as_bytes()),
    });
    let a2 = app.clone();
    tokio::spawn(async move {
        loop {
            round(&a2, &reporter).await;
            tokio::time::sleep(Duration::from_secs(interval)).await;
        }
    });
    let router = Router::new()
        .route("/", get(page))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/state", get(state))
        .route("/api/ack", post(ack))
        .route("/api/contact", post(contact))
        .route("/api/lookup", post(lookup))
        .route("/api/test-alert", post(test_alert))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .with_state(app);
    let l = match tokio::net::TcpListener::bind(&listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("❌ {}: {}", listen, e);
            std::process::exit(1);
        }
    };
    println!("🛰  RJ Chain control center: http://{} (agents every {} s)", listen, interval);
    let _ = axum::serve(l, router.into_make_service_with_connect_info::<SocketAddr>()).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn watch() -> Watch {
        let args = Args::parse_from(["rj-watch", "--node", "a=http://127.0.0.1:1", "--data", "/tmp/rj-watch-test-none"]);
        Watch { args, nodes: vec![], agents: BTreeMap::new(), alerts: VecDeque::new(), next_alert: 0, mem: Memory::default(), crm: Crm::default(), chain: Value::Null, validators: Value::Null, tokens: Value::Null, pools: Value::Null, rounds: 0 }
    }

    #[test]
    fn alerts_open_once_and_resolve() {
        let mut w = watch();
        let f = vec![Finding { agent: "node", sev: Sev::Warn, key: "down:a".into(), msg: "down".into() }];
        assert_eq!(reconcile(&mut w, &f).len(), 1);
        assert_eq!(reconcile(&mut w, &f).len(), 0, "same finding → no second alert");
        let out = reconcile(&mut w, &[]);
        assert!(out[0].contains("resolved"));
        assert!(w.alerts[0].closed.is_some());
        // info findings never alert
        assert!(reconcile(&mut w, &[Finding { agent: "x", sev: Sev::Info, key: "k".into(), msg: "m".into() }]).is_empty());
    }

    #[test]
    fn agents_detect_fork_concentration_and_token_growth() {
        let mut w = watch();
        w.nodes = vec![
            NodeStatus { name: "a".into(), ok: true, height: 100, genesis: "g".into(), ..Default::default() },
            NodeStatus { name: "b".into(), ok: true, height: 100, genesis: "g".into(), ..Default::default() },
        ];
        let mk = |sup: &str| Snapshot {
            infos: vec![(0, json!({ "height": 100, "finalizedHeight": 90, "totalSupply": sup }))],
            primary: None,
            validators: json!({ "validators": [ { "address": "RJaa", "sharePct": 50.0, "lastBlock": 99 }, { "address": "RJbb", "sharePct": 50.0, "lastBlock": 98 } ] }),
            finality: json!({ "evidenceVotes": [] }),
            tokens: json!({ "tokens": [ { "symbol": "USDT", "supply": "100", "mintable": false, "owner": "ff" } ] }),
            pools: Value::Null,
            common: Some((100, vec![(0, "x".into()), (1, "y".into())])),
            common_final: Some((90, vec![(0, "z".into()), (1, "z".into())])),
        };
        let f = agents(&mut w, &mk("1000"));
        let keys: Vec<String> = f.iter().map(|x| format!("{}/{}", x.agent, x.key)).collect();
        assert!(keys.contains(&"consensus/fork".to_string()));
        assert!(keys.contains(&"validators/few".to_string()));
        assert!(keys.iter().any(|k| k.starts_with("validators/share:")));
        assert!(keys.contains(&"supply/lookalike:USDT".to_string()));
        assert!(!keys.iter().any(|k| k.contains("final-conflict")));
        let mut s2 = mk("1001");
        s2.tokens = json!({ "tokens": [ { "symbol": "USDT", "supply": "200", "mintable": false, "owner": "ff" } ] });
        s2.common_final = Some((90, vec![(0, "z".into()), (1, "q".into())]));
        let f2 = agents(&mut w, &s2);
        let keys: Vec<String> = f2.iter().map(|x| format!("{}/{}", x.agent, x.key)).collect();
        assert!(keys.contains(&"supply/token-grew:USDT".to_string()));
        assert!(keys.iter().any(|k| k.starts_with("supply/supply-up")));
        assert!(f2.iter().any(|x| x.key.starts_with("final-conflict") && x.sev == Sev::Critical));
        // growth that matches the emission schedule is no finding; growth beyond it is
        let mut e = mk("1100");
        e.infos = vec![(0, json!({ "height": 100, "finalizedHeight": 90, "totalSupply": "1100", "emitted": "99", "maxSupply": "5000" }))];
        assert!(!agents(&mut w, &e).iter().any(|x| x.key.starts_with("supply-up") || x.key == "over-max"));
        e.infos = vec![(0, json!({ "height": 100, "finalizedHeight": 90, "totalSupply": "6000", "emitted": "100", "maxSupply": "5000" }))];
        let f3 = agents(&mut w, &e);
        assert!(f3.iter().any(|x| x.key.starts_with("supply-up")));
        assert!(f3.iter().any(|x| x.key == "over-max" && x.sev == Sev::Critical));
    }

    #[test]
    fn flood_warning_from_rate_limit_counter() {
        let mut w = watch();
        let snap = || Snapshot { infos: vec![], primary: None, validators: Value::Null, finality: Value::Null, tokens: Value::Null, pools: Value::Null, common: None, common_final: None };
        let node = |c: u64| vec![NodeStatus { name: "seed".into(), ok: true, rate_limited: Some(c), ..Default::default() }];
        // 50 refused requests in 10 s → 5/s → warning
        w.mem.limited.insert("seed".into(), (100, Instant::now() - Duration::from_secs(10)));
        w.nodes = node(150);
        assert!(agents(&mut w, &snap()).iter().any(|f| f.key == "flood:seed"));
        // a few refusals (below 1/s) or a node restart (counter back to 0) → no warning
        w.mem.limited.insert("seed".into(), (150, Instant::now() - Duration::from_secs(10)));
        w.nodes = node(155);
        assert!(!agents(&mut w, &snap()).iter().any(|f| f.key == "flood:seed"));
        w.mem.limited.insert("seed".into(), (155, Instant::now() - Duration::from_secs(10)));
        w.nodes = node(3);
        assert!(!agents(&mut w, &snap()).iter().any(|f| f.key == "flood:seed"));
    }

    #[test]
    fn host_and_csrf_checks() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "127.0.0.1:8590".parse().unwrap());
        assert!(host_ok(&h));
        h.insert(header::HOST, "evil.example:8590".parse().unwrap());
        assert!(!host_ok(&h));
        assert!(!csrf_ok(&h));
        h.insert("x-rjw", "1".parse().unwrap());
        assert!(csrf_ok(&h));
    }
}
