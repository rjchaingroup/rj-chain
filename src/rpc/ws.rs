//! WebSocket at GET /ws: the same JSON-RPC methods as HTTP, plus live subscriptions.
//!
//! Subscribe:   {"jsonrpc":"2.0","id":1,"method":"subscribe","params":{"topic":"newHeads"}}
//!              → {"jsonrpc":"2.0","id":1,"result":"s1"}
//! Topics:      newHeads   every new block (summary + state root); `reorg: true` when the chain
//!                         switched to another branch – the blocks then start at the fork point
//!              finalized  the final checkpoint moved (height, hash, epoch)
//!              address    transactions from or to one address, as they land in blocks
//!                         (params: {"topic":"address","address":"RJ…"})
//! Unsubscribe: {"method":"unsubscribe","params":["s1"]} → true
//! Pushes:      {"jsonrpc":"2.0","method":"subscription","params":{"subscription":"s1","topic":"newHeads","result":{…}}}
//!
//! Limits: RJ_WS_MAX connections in total (default 500), RJ_WS_PER_IP per IP (default 8),
//! 16 subscriptions per connection; every request counts against the normal RPC rate limit.
//! A client that reads too slowly gets {"method":"lagged","params":{"missed":N}} and should
//! re-read the head with getChainInfo. The server pings every 30 s (proxies drop idle sockets).
use super::errors::{self, LIMIT_EXCEEDED};
use super::handlers::{block_summary, tx_json};
use super::server::{dispatch_text, host_allowed, AppState};
use crate::blockchain::Block;
use crate::node::Node;
use crate::{Address, Hash};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::broadcast;

/// Most subscriptions on one connection
pub const MAX_SUBS: usize = 16;
/// Largest message a client may send (a full sendRawTransactions batch fits)
pub const MAX_MESSAGE: usize = 4 * 1024 * 1024;
/// Most blocks pushed per poll; a longer gap (node was syncing) sends only the newest ones
const MAX_PUSH_BLOCKS: usize = 200;
/// Remembered (height, hash) pairs to find the fork point after a reorg
const RECENT: usize = 512;

/// What the chain did since the last poll
#[derive(Debug)]
pub enum Event {
    Heads { blocks: Vec<Block>, reorg: bool, skipped: u64 },
    Finalized { height: u64, hash: Hash, epoch: u64 },
}

pub struct Hub {
    tx: broadcast::Sender<Arc<Event>>,
    conns: Mutex<HashMap<IpAddr, usize>>,
    max_total: usize,
    max_per_ip: usize,
}

/// Remembers what was already pushed and works out the next events from the node
#[derive(Default)]
pub struct Tracker {
    recent: VecDeque<(u64, Hash)>,
    finalized: Option<(u64, Hash)>,
}

impl Tracker {
    pub fn new(n: &Node) -> Self {
        let mut t = Tracker::default();
        let c = &n.chain;
        let from = c.blocks.len().saturating_sub(RECENT);
        t.recent.extend(c.blocks[from..].iter().map(|b| (b.height, b.hash)));
        t.finalized = Some((n.finality.finalized.height, n.finality.finalized.hash));
        t
    }

    /// Events since the last call. `want_blocks = false` (no one listens) only moves the marks.
    pub fn poll(&mut self, n: &Node, want_blocks: bool) -> Vec<Event> {
        let mut out = Vec::new();
        let c = &n.chain;
        let head = c.latest_block();
        if self.recent.back().map(|x| x.1) != Some(head.hash) {
            // newest remembered block that is still on our chain = where the new part starts
            let base = self.recent.iter().rev().find(|(h, hash)| c.blocks.get(*h as usize).map(|b| b.hash) == Some(*hash)).copied();
            let reorg = base.map(|b| Some(&b) != self.recent.back()).unwrap_or(!self.recent.is_empty());
            let start = base.map(|b| b.0 + 1).unwrap_or(0) as usize;
            let all = c.blocks.len().saturating_sub(start);
            let take = all.min(MAX_PUSH_BLOCKS);
            let first = c.blocks.len() - take;
            if want_blocks && take > 0 {
                out.push(Event::Heads { blocks: c.blocks[first..].to_vec(), reorg, skipped: (all - take) as u64 });
            }
            while self.recent.back().is_some_and(|(h, _)| *h + 1 > start as u64) {
                self.recent.pop_back();
            }
            let keep_from = c.blocks.len().saturating_sub(RECENT).max(start);
            self.recent.extend(c.blocks[keep_from..].iter().map(|b| (b.height, b.hash)));
            while self.recent.len() > RECENT {
                self.recent.pop_front();
            }
        }
        let f = &n.finality.finalized;
        if self.finalized != Some((f.height, f.hash)) {
            self.finalized = Some((f.height, f.hash));
            if want_blocks {
                out.push(Event::Finalized { height: f.height, hash: f.hash, epoch: f.epoch });
            }
        }
        out
    }
}

impl Hub {
    /// Starts the poller (4× per second, one node lock per poll, shared by all connections)
    pub fn start(node: Arc<Mutex<Node>>) -> Arc<Hub> {
        let (tx, _) = broadcast::channel(256);
        let hub = Arc::new(Hub {
            tx,
            conns: Mutex::new(HashMap::new()),
            max_total: std::env::var("RJ_WS_MAX").ok().and_then(|v| v.parse().ok()).unwrap_or(500),
            max_per_ip: std::env::var("RJ_WS_PER_IP").ok().and_then(|v| v.parse().ok()).unwrap_or(8),
        });
        let h = hub.clone();
        tokio::spawn(async move {
            let mut tr = {
                let n = node.lock().unwrap_or_else(|p| p.into_inner());
                Tracker::new(&n)
            };
            let mut tick = tokio::time::interval(Duration::from_millis(250));
            loop {
                tick.tick().await;
                let want = h.tx.receiver_count() > 0;
                let ev = {
                    let n = node.lock().unwrap_or_else(|p| p.into_inner());
                    tr.poll(&n, want)
                };
                for e in ev {
                    let _ = h.tx.send(Arc::new(e));
                }
            }
        });
        hub
    }

    fn enter(&self, ip: IpAddr) -> bool {
        let mut c = self.conns.lock().unwrap_or_else(|p| p.into_inner());
        let total: usize = c.values().sum();
        let mine = c.entry(ip).or_insert(0);
        if total >= self.max_total || *mine >= self.max_per_ip {
            return false;
        }
        *mine += 1;
        true
    }

    fn leave(&self, ip: IpAddr) {
        let mut c = self.conns.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = c.get_mut(&ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                c.remove(&ip);
            }
        }
    }
}

pub(super) async fn ws_handler(ws: WebSocketUpgrade, State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    if !host_allowed(&headers) {
        return (StatusCode::FORBIDDEN, "host not allowed").into_response();
    }
    let ip = super::server::RateLimiter::key(st.limiter.client_ip(peer.ip(), &headers));
    if !st.hub.enter(ip) {
        return (StatusCode::TOO_MANY_REQUESTS, "too many WebSocket connections").into_response();
    }
    ws.max_message_size(MAX_MESSAGE).on_upgrade(move |socket| async move {
        let hub = st.hub.clone();
        run(socket, st, ip).await;
        hub.leave(ip);
    })
}

/// A subscription of one connection
#[derive(Debug, Clone, PartialEq)]
pub enum Sub {
    Heads,
    Finalized,
    Address(Address),
}

impl Sub {
    fn topic(&self) -> &'static str {
        match self {
            Sub::Heads => "newHeads",
            Sub::Finalized => "finalized",
            Sub::Address(_) => "address",
        }
    }

    /// The `result` values this subscription gets for one event
    pub fn results(&self, e: &Event) -> Vec<Value> {
        match (self, e) {
            (Sub::Heads, Event::Heads { blocks, reorg, skipped }) => blocks.iter().enumerate().map(|(i, b)| {
                let mut j = block_summary(b);
                j["stateRoot"] = json!(b.state_root.map(|h| h.to_hex()));
                if i == 0 && *reorg {
                    j["reorg"] = json!(true);
                }
                if i == 0 && *skipped > 0 {
                    j["skipped"] = json!(skipped);
                }
                j
            }).collect(),
            (Sub::Finalized, Event::Finalized { height, hash, epoch }) => vec![json!({ "height": height, "hash": hash.to_hex(), "epoch": epoch })],
            (Sub::Address(a), Event::Heads { blocks, reorg, .. }) => blocks.iter().flat_map(|b| {
                b.transactions.iter().filter(|t| t.from == *a || t.to == *a).map(move |t| {
                    let mut j = tx_json(Some(b), t);
                    j["blockHash"] = json!(b.hash.to_hex());
                    if *reorg {
                        j["reorg"] = json!(true);
                    }
                    j
                })
            }).collect(),
            _ => vec![],
        }
    }
}

/// Parses subscribe params: {"topic":…} or ["topic", "address"]
pub fn parse_sub(p: &Value) -> Result<Sub, String> {
    let topic = p.get("topic").or_else(|| p.get(0)).and_then(|v| v.as_str()).ok_or("Expected params.topic (newHeads, finalized or address)")?;
    match topic {
        "newHeads" => Ok(Sub::Heads),
        "finalized" => Ok(Sub::Finalized),
        "address" => {
            let s = p.get("address").or_else(|| p.get(1)).and_then(|v| v.as_str()).ok_or("Expected params.address")?;
            crate::crypto::string_to_address(s).map(Sub::Address).ok_or_else(|| "Invalid address (RJ + 64 hex characters; mixed case must match the checksum)".to_string())
        }
        t => Err(format!("Unknown topic {} (newHeads, finalized or address)", t)),
    }
}

fn reply(id: Value, result: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string()
}

fn reply_err(id: Value, code: i32, msg: impl Into<String>) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": msg.into() } }).to_string()
}

/// subscribe / unsubscribe are handled here; None = a normal RPC call
fn subscription_call(v: &Value, subs: &mut Vec<(String, Sub)>, next: &mut u64) -> Option<String> {
    let method = v.get("method")?.as_str()?;
    let id = v.get("id").cloned().unwrap_or(Value::Null);
    let p = v.get("params").cloned().unwrap_or(Value::Null);
    match method {
        "subscribe" => Some(match parse_sub(&p) {
            Err(e) => reply_err(id, errors::INVALID_PARAMS, e),
            Ok(_) if subs.len() >= MAX_SUBS => reply_err(id, LIMIT_EXCEEDED, format!("At most {} subscriptions per connection", MAX_SUBS)),
            Ok(s) => {
                *next += 1;
                let sid = format!("s{}", next);
                subs.push((sid.clone(), s));
                reply(id, json!(sid))
            }
        }),
        "unsubscribe" => {
            let sid = p.get(0).or_else(|| p.get("subscription")).and_then(|v| v.as_str()).unwrap_or("");
            let before = subs.len();
            subs.retain(|(s, _)| s != sid);
            Some(reply(id, json!(subs.len() < before)))
        }
        _ => None,
    }
}

async fn run(mut socket: WebSocket, st: AppState, ip: IpAddr) {
    let mut rx = st.hub.tx.subscribe();
    let mut subs: Vec<(String, Sub)> = Vec::new();
    let mut next = 0u64;
    let mut ping = tokio::time::interval(Duration::from_secs(30));
    ping.tick().await;
    loop {
        tokio::select! {
            m = socket.recv() => {
                let text = match m {
                    Some(Ok(Message::Text(t))) => t.into_bytes(),
                    Some(Ok(Message::Binary(b))) => b,
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                    Some(Ok(_)) => continue,
                };
                // refused before the message is parsed (M3)
                if !st.limiter.admit(ip, text.len()) {
                    super::server::count_limited();
                    if socket.send(Message::Text(super::server::rate_limited_json().to_string())).await.is_err() {
                        return;
                    }
                    continue;
                }
                let parsed: Option<Value> = serde_json::from_slice(&text).ok();
                let local = parsed.as_ref().filter(|v| v.is_object()).and_then(|v| subscription_call(v, &mut subs, &mut next));
                let out = match local {
                    Some(o) => {
                        if !st.limiter.allow(ip) {
                            // subscribing also counts against the rate limit
                            Some(reply_err(parsed.and_then(|v| v.get("id").cloned()).unwrap_or(Value::Null), errors::RATE_LIMITED, "Too many requests – please wait a moment"))
                        } else {
                            Some(o)
                        }
                    }
                    None => dispatch_text(&st, ip, &text).await.map(|v| v.to_string()),
                };
                if let Some(o) = out {
                    if socket.send(Message::Text(o)).await.is_err() {
                        return;
                    }
                }
            }
            e = rx.recv() => {
                match e {
                    Ok(ev) => {
                        for (sid, s) in &subs {
                            for r in s.results(&ev) {
                                let msg = json!({ "jsonrpc": "2.0", "method": "subscription", "params": { "subscription": sid, "topic": s.topic(), "result": r } });
                                if socket.send(Message::Text(msg.to_string())).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(k)) => {
                        let msg = json!({ "jsonrpc": "2.0", "method": "lagged", "params": { "missed": k } });
                        if socket.send(Message::Text(msg.to_string())).await.is_err() {
                            return;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
            _ = ping.tick() => {
                if socket.send(Message::Ping(Vec::new())).await.is_err() {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::{Allocation, Blockchain, GenesisConfig, PubKey, Transaction};
    use crate::crypto::{public_key_to_address, KeyPair};
    use crate::rpc::server::RateLimiter;

    fn node() -> (Node, KeyPair, Address) {
        let auth = KeyPair::generate();
        let alice = KeyPair::generate();
        let a = public_key_to_address(&alice.public_key);
        let cfg = GenesisConfig {
            decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 1000, staking: None, vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: true,
            chain_id: "t".into(), timestamp: 1, authorities: vec![PubKey(auth.public_key.clone())], record_writers: vec![],
            allocations: vec![Allocation { address: a, amount: 1000 }], message: String::new(),
        };
        (Node::in_memory(Blockchain::from_genesis(cfg).unwrap(), auth), alice, a)
    }

    fn send(n: &mut Node, k: &KeyPair, from: Address, to: Address, nonce: u64) {
        let mut t = Transaction::new("t", from, to, 10, 0, nonce);
        t.sign(k).unwrap();
        n.submit_transaction(t).unwrap();
        // one block per 1 s slot
        for _ in 0..60 {
            if n.produce_block().unwrap().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("no block produced");
    }

    fn heads(ev: &[Event]) -> (Vec<u64>, bool) {
        for e in ev {
            if let Event::Heads { blocks, reorg, .. } = e {
                return (blocks.iter().map(|b| b.height).collect(), *reorg);
            }
        }
        (vec![], false)
    }

    #[test]
    fn tracker_pushes_new_blocks_and_reorgs() {
        let (mut n, k, a) = node();
        let mut tr = Tracker::new(&n);
        assert!(tr.poll(&n, true).is_empty(), "nothing new");
        send(&mut n, &k, a, [5u8; 32], 0);
        send(&mut n, &k, a, [6u8; 32], 1);
        assert_eq!(heads(&tr.poll(&n, true)), (vec![1, 2], false));
        assert!(tr.poll(&n, true).is_empty(), "each block only once");
        // no listener: marks move, nothing is built
        send(&mut n, &k, a, [7u8; 32], 2);
        assert!(tr.poll(&n, false).is_empty());
        assert!(tr.poll(&n, true).is_empty(), "already seen while nobody listened");
        // the node switched to another block 3 (fork choice): pushed again, marked as reorg
        let mut b = n.chain.blocks.pop().unwrap();
        b.hash = crate::crypto::hash_sha512(b"other branch");
        n.chain.blocks.push(b);
        assert_eq!(heads(&tr.poll(&n, true)), (vec![3], true));
        assert!(tr.poll(&n, true).is_empty());
    }

    #[test]
    fn subscriptions_filter_their_events() {
        let (mut n, k, a) = node();
        send(&mut n, &k, a, [5u8; 32], 0);
        let ev = Event::Heads { blocks: n.chain.blocks[1..].to_vec(), reorg: false, skipped: 0 };
        let h = Sub::Heads.results(&ev);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0]["height"], 1);
        assert!(h[0]["stateRoot"].as_str().is_some_and(|s| s.len() == 128), "state root in the head");
        assert_eq!(Sub::Address(a).results(&ev).len(), 1);
        assert_eq!(Sub::Address([5u8; 32]).results(&ev)[0]["amount"], "10");
        assert!(Sub::Address([8u8; 32]).results(&ev).is_empty());
        assert!(Sub::Finalized.results(&ev).is_empty());
        let f = Event::Finalized { height: 1, hash: n.chain.blocks[1].hash, epoch: 0 };
        assert_eq!(Sub::Finalized.results(&f)[0]["height"], 1);
        assert!(Sub::Heads.results(&f).is_empty());
    }

    #[test]
    fn subscribe_and_unsubscribe() {
        let (_, _, a) = node();
        let (mut subs, mut next) = (vec![], 0);
        let call = |m: &str, p: Value| json!({ "jsonrpc": "2.0", "id": 7, "method": m, "params": p });
        let r: Value = serde_json::from_str(&subscription_call(&call("subscribe", json!({ "topic": "newHeads" })), &mut subs, &mut next).unwrap()).unwrap();
        assert_eq!(r["result"], "s1");
        assert_eq!(r["id"], 7);
        let r: Value = serde_json::from_str(&subscription_call(&call("subscribe", json!(["address", crate::crypto::address_to_string(&a)])), &mut subs, &mut next).unwrap()).unwrap();
        assert_eq!(r["result"], "s2");
        assert_eq!(subs[1].1, Sub::Address(a));
        let r: Value = serde_json::from_str(&subscription_call(&call("subscribe", json!({ "topic": "nope" })), &mut subs, &mut next).unwrap()).unwrap();
        assert_eq!(r["error"]["code"], errors::INVALID_PARAMS);
        let r: Value = serde_json::from_str(&subscription_call(&call("unsubscribe", json!(["s1"])), &mut subs, &mut next).unwrap()).unwrap();
        assert_eq!(r["result"], true);
        assert_eq!(subs.len(), 1);
        while subs.len() < MAX_SUBS {
            subscription_call(&call("subscribe", json!({ "topic": "finalized" })), &mut subs, &mut next);
        }
        let r: Value = serde_json::from_str(&subscription_call(&call("subscribe", json!({ "topic": "finalized" })), &mut subs, &mut next).unwrap()).unwrap();
        assert_eq!(r["error"]["code"], LIMIT_EXCEEDED);
        assert!(subscription_call(&call("getChainInfo", json!([])), &mut subs, &mut next).is_none(), "normal calls go to the RPC");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dispatch_error_codes_and_batches() {
        let (n, _, _) = node();
        let node = Arc::new(Mutex::new(n));
        let st = AppState { hub: Hub::start(node.clone()), node, limiter: Arc::new(RateLimiter::new(1000.0, 1000.0, 3600, false)) };
        let ip: IpAddr = "203.0.113.1".parse().unwrap();
        let code = |v: &Value| v["error"]["code"].as_i64().unwrap_or(0) as i32;
        assert_eq!(code(&dispatch_text(&st, ip, b"{not json").await.unwrap()), errors::PARSE_ERROR);
        assert_eq!(code(&dispatch_text(&st, ip, b"{\"id\":1}").await.unwrap()), errors::INVALID_REQUEST);
        assert_eq!(code(&dispatch_text(&st, ip, b"[]").await.unwrap()), errors::INVALID_REQUEST);
        let r = dispatch_text(&st, ip, br#"{"jsonrpc":"2.0","id":3,"method":"nope"}"#).await.unwrap();
        assert_eq!((code(&r), r["id"].clone()), (errors::METHOD_NOT_FOUND, json!(3)));
        assert_eq!(code(&dispatch_text(&st, ip, br#"{"jsonrpc":"2.0","id":1,"method":"getBlock","params":[99]}"#).await.unwrap()), errors::NOT_FOUND);
        assert_eq!(code(&dispatch_text(&st, ip, br#"{"jsonrpc":"2.0","id":1,"method":"faucet","params":["RJ00"]}"#).await.unwrap()), errors::INVALID_PARAMS);
        let f = dispatch_text(&st, ip, format!(r#"{{"jsonrpc":"2.0","id":1,"method":"faucet","params":["RJ{}"]}}"#, "ab".repeat(32)).as_bytes()).await.unwrap();
        assert_eq!(code(&f), errors::UNAVAILABLE, "{}", f);
        // a transaction the node refuses carries a reason
        let bad = json!({ "jsonrpc": "2.0", "id": 1, "method": "sendRawTransaction", "params": { "tx": Transaction::new("t", [1u8; 32], [2u8; 32], 1, 0, 0) } });
        let r = dispatch_text(&st, ip, bad.to_string().as_bytes()).await.unwrap();
        assert_eq!(code(&r), errors::REJECTED);
        assert!(r["error"]["data"]["reason"].is_string(), "{}", r);
        // batch: answers in order, each with its own id
        let r = dispatch_text(&st, ip, br#"[{"jsonrpc":"2.0","id":1,"method":"getChainInfo"},{"jsonrpc":"2.0","id":2,"method":"nope"}]"#).await.unwrap();
        assert_eq!(r[0]["result"]["height"], 0);
        assert_eq!((r[1]["id"].clone(), code(&r[1])), (json!(2), errors::METHOD_NOT_FOUND));
        let many = format!("[{}]", vec![r#"{"method":"getChainInfo","id":1}"#; crate::rpc::server::MAX_BATCH + 1].join(","));
        assert_eq!(code(&dispatch_text(&st, ip, many.as_bytes()).await.unwrap()), LIMIT_EXCEEDED);
        // rate limit
        let tight = AppState { limiter: Arc::new(RateLimiter::new(1.0, 1.0, 3600, false)), ..st.clone() };
        dispatch_text(&tight, ip, br#"{"method":"getChainInfo","id":1}"#).await;
        let r = dispatch_text(&tight, ip, br#"{"method":"getChainInfo","id":1}"#).await.unwrap();
        assert_eq!((code(&r), r["error"]["data"]["retryAfter"].clone()), (errors::RATE_LIMITED, json!(1)));
    }

    #[test]
    fn faucet_errors_have_their_own_codes() {
        use crate::rpc::handlers::faucet_error;
        let e = |m: &str| faucet_error(Value::Null, m.into()).error.unwrap();
        let c = e("Invalid transaction: This address already received test RJC – try again in 59 min");
        assert_eq!((c.code, c.data.unwrap()["retryAfter"].clone()), (errors::FAUCET_COOLDOWN, json!(3540)));
        assert_eq!(e("Invalid transaction: The faucet is not enabled on this node").code, errors::UNAVAILABLE);
        assert_eq!(e("Invalid transaction: Faucet is busy – please try again in a minute").code, errors::RATE_LIMITED);
        assert_eq!(e("Invalid transaction: Faucet empty").code, errors::REJECTED);
    }
}
