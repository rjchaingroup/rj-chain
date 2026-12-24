//! Netzwerk zwischen Nodes (über die JSON-RPC-Schnittstelle der Nachbarn).
//!
//! - Sync: Jeder Node fragt regelmäßig seine Peers nach ihrer Höhe und holt fehlende Blöcke.
//!   Jeder Block wird vor dem Anhängen vollständig geprüft (Signatur, Slot, Guthaben …).
//! - Fork-Auflösung: Hat ein Peer eine andere, aber längere gültige Kette (gleiche Genesis),
//!   wird sie übernommen (höchstens `MAX_REORG` Blöcke zurück).
//! - Gossip: Neue Transaktionen und Records werden an alle Peers weitergereicht.
//!
//! Peers sind andere RJ-Chain-Nodes, z. B. `http://127.0.0.1:8546`.
pub mod discovery;

use crate::blockchain::{Block, Blockchain};
use crate::node::Node;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const MAX_REORG: u64 = 1000;
const PAGE: u64 = 50;
/// Höchstgröße einer Peer-Antwort – schützt vor Speicher-Überflutung durch bösartige Peers
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024; // ein voller Block passt sicher hinein
/// Höchstzahl Blöcke, die für eine Fork-Prüfung geladen werden
pub const MAX_FORK_DOWNLOAD: usize = 2000;
/// Höchstens so viele Blöcke pro submitBlocks-Aufruf
pub const PUSH_MAX_BLOCKS: usize = 20;
/// Zielgröße eines submitBlocks-Aufrufs (der Empfänger erlaubt bis RPC_BODY_LIMIT)
pub const PUSH_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Transactions per gossip call (must stay ≤ rpc::handlers::MAX_BATCH_TXS)
pub const GOSSIP_BATCH: usize = 200;

pub struct Peers {
    /// seeds (--peer) + discovered peers
    pub book: Mutex<discovery::PeerBook>,
    client: reqwest::Client,
    /// per peer: newest justified epoch we already fetched votes for (avoids pulling the same votes every second)
    pulled: Mutex<std::collections::HashMap<String, u64>>,
    /// peers that answered 404 on /bin/blocks (older version) → JSON only
    no_bin: Mutex<std::collections::HashSet<String>>,
    /// client for discovered peers: public addresses only (checked on every DNS lookup, so a
    /// host name cannot be re-pointed to 127.0.0.1 / 169.254.169.254 after it was verified),
    /// no redirects
    public_client: reqwest::Client,
}

/// DNS resolver that drops every non-public address (FIX 2026-12-06: DNS rebinding / SSRF)
struct PublicOnlyResolver;
impl reqwest::dns::Resolve for PublicOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?
                .filter(|a| discovery::allow_private() || discovery::is_global(a.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(format!("{} has no public address", host).into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

impl Peers {
    pub fn new(urls: Vec<String>) -> Self {
        Self::with_discovery(urls, None, None)
    }
    /// `own` = our public URL (--advertise), `path` = where the address book is kept
    pub fn with_discovery(seeds: Vec<String>, own: Option<String>, path: Option<std::path::PathBuf>) -> Self {
        let client = reqwest::Client::builder().timeout(Duration::from_secs(5)).build().expect("http client");
        let public_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(std::sync::Arc::new(PublicOnlyResolver))
            .build()
            .expect("http client");
        Peers { book: Mutex::new(discovery::PeerBook::new(seeds, own, path)), client, public_client, pulled: Mutex::new(Default::default()), no_bin: Mutex::new(Default::default()) }
    }
    fn book(&self) -> std::sync::MutexGuard<'_, discovery::PeerBook> {
        self.book.lock().unwrap_or_else(|p| p.into_inner())
    }
    /// Everyone we talk to: seeds + active discovered peers
    pub fn targets(&self) -> Vec<String> {
        let b = self.book();
        let mut v = b.seeds.clone();
        v.extend(b.active.iter().filter(|a| !b.seeds.contains(a)).cloned());
        v
    }
    pub fn is_empty(&self) -> bool {
        let b = self.book();
        b.seeds.is_empty() && b.known.is_empty() && b.own.is_empty()
    }

    /// Seeds (--peer, chosen by the operator) may be anything, e.g. 127.0.0.1 in a local test
    /// network; every peer we only learned from the network goes through `public_client`.
    fn client_for(&self, peer: &str) -> &reqwest::Client {
        if self.book().seeds.iter().any(|s| s == peer) { &self.client } else { &self.public_client }
    }

    async fn call(&self, peer: &str, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({ "jsonrpc": "2.0", "method": method, "params": params, "id": 1 });
        let mut resp = self.client_for(peer).post(peer).json(&body).send().await.map_err(|e| e.to_string())?;
        if resp.content_length().map_or(false, |n| n as usize > MAX_RESPONSE_BYTES) {
            return Err("Response too large".into());
        }
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
            if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err("Response too large".into());
            }
            buf.extend_from_slice(&chunk);
        }
        let v: Value = serde_json::from_slice(&buf).map_err(|e| e.to_string())?;
        if let Some(e) = v.get("error") {
            return Err(e["message"].as_str().unwrap_or("error").to_string());
        }
        Ok(v["result"].clone())
    }

    fn bin_url(peer: &str) -> String {
        format!("{}/bin/blocks", peer.trim_end_matches('/'))
    }
    fn uses_bin(&self, peer: &str) -> bool {
        !self.no_bin.lock().unwrap_or_else(|p| p.into_inner()).contains(peer)
    }
    fn mark_no_bin(&self, peer: &str) {
        self.no_bin.lock().unwrap_or_else(|p| p.into_inner()).insert(peer.to_string());
    }
    async fn read_limited(mut resp: reqwest::Response) -> Result<Vec<u8>, String> {
        if resp.content_length().map_or(false, |n| n as usize > MAX_RESPONSE_BYTES) {
            return Err("Response too large".into());
        }
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
            if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err("Response too large".into());
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    }

    async fn blocks(&self, peer: &str, from: u64, limit: u64) -> Result<Vec<Block>, String> {
        if self.uses_bin(peer) {
            let r = self.client_for(peer).get(Self::bin_url(peer)).query(&[("from", from), ("limit", limit)]).send().await.map_err(|e| e.to_string())?;
            if r.status() == reqwest::StatusCode::NOT_FOUND {
                self.mark_no_bin(peer);
            } else if !r.status().is_success() {
                return Err(format!("HTTP {}", r.status()));
            } else {
                let buf = Self::read_limited(r).await?;
                return crate::storage::decode_blocks(&buf, 200).map_err(|e| e.to_string());
            }
        }
        let v = self.call(peer, "getBlocksFull", json!({ "from": from, "limit": limit })).await?;
        serde_json::from_value(v["blocks"].clone()).map_err(|e| e.to_string())
    }

    /// Push blocks to a peer: binary if it knows /bin/blocks, JSON submitBlocks otherwise
    pub async fn submit_blocks(&self, peer: &str, blocks: &[Block]) -> Result<Value, String> {
        if self.uses_bin(peer) {
            let body = crate::storage::encode_blocks(blocks).map_err(|e| e.to_string())?;
            let r = self.client_for(peer).post(Self::bin_url(peer)).header("content-type", "application/octet-stream").body(body).send().await.map_err(|e| e.to_string())?;
            let status = r.status();
            if status == reqwest::StatusCode::NOT_FOUND || status == reqwest::StatusCode::METHOD_NOT_ALLOWED {
                self.mark_no_bin(peer);
            } else {
                let buf = Self::read_limited(r).await?;
                let v: Value = serde_json::from_slice(&buf).map_err(|e| e.to_string())?;
                if let Some(e) = v.get("error") {
                    return Err(e.as_str().unwrap_or("error").to_string());
                }
                if !status.is_success() {
                    return Err(format!("HTTP {}", status));
                }
                return Ok(v["result"].clone());
            }
        }
        self.call(peer, "submitBlocks", json!({ "blocks": blocks })).await
    }
}

use crate::blockchain::chain::is_better_chain as better;
use crate::consensus::finality::{Checkpoint, Vote};

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// The peer has votes we lack (newer justified or final block) → fetch them once per peer epoch
async fn pull_votes(node: &Arc<Mutex<Node>>, peers: &Peers, peer: &str, info: &Value) -> Result<(), String> {
    let cp = |k: &str| serde_json::from_value::<Checkpoint>(info["finality"][k].clone()).ok();
    let (Some(pj), Some(pf)) = (cp("justified"), cp("finalized")) else { return Ok(()) }; // older peer
    let (mj, mf, my_h) = {
        let n = lock(node);
        (n.finality.justified, n.finality.finalized, n.chain.height())
    };
    if pj.epoch <= mj.epoch && pf.epoch <= mf.epoch {
        return Ok(());
    }
    // FIX 2026-12-25: votes for blocks above our height cannot be weighed yet (PoS: has_quorum needs
    // the block), so a fresh node rejected the peer's certificate and, because the peer was marked as
    // pulled below, never asked again – it stayed at final 0 until the next new block. Fetch the
    // blocks first; the votes are pulled in a later round once we hold the peer's final block.
    if pf.height > my_h {
        return Ok(());
    }
    {
        let mut pulled = peers.pulled.lock().unwrap_or_else(|p| p.into_inner());
        if pulled.get(peer).map_or(false, |e| *e >= pj.epoch.max(pf.epoch)) {
            return Ok(());
        }
        pulled.insert(peer.to_string(), pj.epoch.max(pf.epoch));
    }
    let v = peers.call(peer, "getVotes", json!({ "fromEpoch": mf.epoch + 1 })).await?;
    let cert: Vec<Vote> = serde_json::from_value(v["certificate"].clone()).unwrap_or_default();
    let votes: Vec<Vote> = serde_json::from_value(v["votes"].clone()).unwrap_or_default();
    // signatures are checked one by one inside (ML-DSA, cheap compared with a block)
    let mut n = lock(node);
    if n.receive_certificate(&cert, now_ms()) {
        println!("🗳  Finality certificate ({} signatures) fetched from {}", cert.len(), peer);
    }
    let (ok, bad) = n.receive_votes(votes, now_ms());
    drop(n);
    if ok > 0 || bad > 0 {
        println!("🗳  {} vote(s) fetched from {}{}", ok, peer, if bad > 0 { format!(", {} rejected", bad) } else { String::new() });
    }
    Ok(())
}

fn lock(node: &Arc<Mutex<Node>>) -> std::sync::MutexGuard<'_, Node> {
    match node.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

/// Ein Sync-Durchgang mit einem Peer. Gibt eine Meldung zurück, wenn sich etwas geändert hat.
pub async fn sync_with(node: &Arc<Mutex<Node>>, peers: &Peers, peer: &str) -> Result<Option<String>, String> {
    let info = peers.call(peer, "getChainInfo", json!({})).await?;
    let (genesis_hash, my_h, my_head) = {
        let n = lock(node);
        (n.chain.blocks[0].hash.to_hex(), n.chain.height(), n.chain.latest_block().hash)
    };
    if info["genesisHash"].as_str() != Some(genesis_hash.as_str()) {
        return Err("anderes Netz (Genesis-Hash weicht ab)".into());
    }
    let peer_h = info["height"].as_u64().ok_or("height missing")?;
    let peer_head = info["headHash"].as_str().and_then(|h| crate::Hash::from_hex(h));
    if let Err(e) = pull_votes(node, peers, peer, &info).await {
        eprintln!("⚠️  Votes from {}: {}", peer, e);
    }
    // a peer whose chain holds a newer justified block than ours wins even if it is shorter
    let peer_justified = serde_json::from_value::<Checkpoint>(info["finality"]["justified"].clone()).ok().filter(|pj| {
        let n = lock(node);
        pj.epoch > n.finality.justified.epoch && n.finality.is_justified(pj)
            && n.chain.blocks.get(pj.height as usize).map_or(true, |b| b.hash != pj.hash)
    });
    let peer_better = peer_justified.is_some() || match peer_head { Some(ph) => better(peer_h, &ph, my_h, &my_head), None => peer_h > my_h };
    if !peer_better {
        if peer_h < my_h || (peer_h == my_h && peer_head.map_or(false, |ph| ph != my_head)) {
            // Peer ist zurück oder auf einem schlechteren Fork gleicher Höhe (z. B. kann er uns hinter
            // NAT nicht erreichen) → unsere Blöcke hinschicken
            return push_to(node, peers, peer, peer_h).await;
        }
        return Ok(None);
    }

    // Normalfall: Peer ist einfach weiter -> fehlende Blöcke anhängen
    let first = if peer_h > my_h { peers.blocks(peer, my_h + 1, PAGE).await? } else { vec![] };
    if first.first().map(|b| b.previous_hash) == Some(my_head) {
        let mut n = lock(node);
        let mut added = 0;
        for b in first {
            if b.height != n.chain.height() + 1 {
                break;
            }
            n.apply_remote_block(b).map_err(|e| format!("Block rejected: {}", e))?;
            added += 1;
        }
        return Ok(Some(format!("⇣ {} block(s) adopted from {} (height {})", added, peer, n.chain.height())));
    }

    // Fork: gemeinsamen Vorgänger suchen (nie unter den finalen Block)
    let mut anc = my_h.min(peer_h);
    let fin_h = lock(node).finality.finalized.height.min(my_h);
    let floor = my_h.saturating_sub(MAX_REORG).max(fin_h);
    loop {
        let theirs = peers.call(peer, "getBlock", json!({ "height": anc })).await?;
        let mine = lock(node).chain.blocks.get(anc as usize).map(|b| b.hash.to_hex());
        if theirs["hash"].as_str().map(|s| s.to_string()) == mine {
            break;
        }
        if anc <= fin_h {
            return Err(format!("Peer chain conflicts with the final block {} – ignored", fin_h));
        }
        if anc == 0 || anc <= floor {
            return Err("Fork too deep – not adopted".into());
        }
        anc -= 1;
    }
    let mut theirs: Vec<Block> = Vec::new();
    let mut from = anc + 1;
    while from <= peer_h {
        let page = peers.blocks(peer, from, PAGE).await?;
        if page.is_empty() {
            break;
        }
        from += page.len() as u64;
        theirs.extend(page);
        if theirs.len() > MAX_FORK_DOWNLOAD {
            return Err("Fork too long – not adopted".into());
        }
    }
    let (genesis, mut base) = {
        let n = lock(node);
        (n.chain.genesis.clone(), n.chain.blocks[1..=anc as usize].to_vec())
    };
    base.extend(theirs);
    // Prüfung außerhalb der Sperre (kann bei langen Ketten dauern)
    let candidate = tokio::task::spawn_blocking(move || Blockchain::replay(genesis, base)).await.map_err(|e| e.to_string())?.map_err(|e| format!("Fork chain invalid: {}", e))?;
    let mut n = lock(node);
    if !n.prefers(&candidate) {
        return Ok(None);
    }
    let dropped = n.adopt_chain(candidate).map_err(|e| e.to_string())?;
    Ok(Some(format!("⑂ Fork resolved: {} block(s) replaced, new height {} (from {})", dropped, n.chain.height(), peer)))
}

/// Schickt einem Peer, der hinter uns liegt, die fehlenden Blöcke (ab dem gemeinsamen Vorgänger).
async fn push_to(node: &Arc<Mutex<Node>>, peers: &Peers, peer: &str, peer_h: u64) -> Result<Option<String>, String> {
    // gemeinsamen Vorgänger suchen (normalerweise sofort: Peer-Kopf liegt auf unserer Kette)
    let my_h = lock(node).chain.height();
    let floor = peer_h.saturating_sub(MAX_REORG);
    let mut anc = peer_h;
    loop {
        let theirs = peers.call(peer, "getBlock", json!({ "height": anc })).await?;
        let mine = lock(node).chain.blocks.get(anc as usize).map(|b| b.hash.to_hex());
        if mine.is_some() && theirs["hash"].as_str().map(|s| s.to_string()) == mine {
            break;
        }
        if anc == 0 || anc <= floor {
            return Err("Peer is on a fork that is too deep".into());
        }
        anc -= 1;
    }
    let mut from = anc + 1;
    let mut sent = 0usize;
    // pro Durchgang höchstens 5 Pakete, der Rest folgt in der nächsten Sekunde
    for _ in 0..5 {
        if from > my_h {
            break;
        }
        let batch: Vec<Block> = {
            let n = lock(node);
            let mut out = Vec::new();
            let mut size = 0usize;
            for b in n.chain.blocks.iter().skip(from as usize).take(PUSH_MAX_BLOCKS) {
                size += serde_json::to_string(b).map(|s| s.len()).unwrap_or(0);
                if !out.is_empty() && size > PUSH_MAX_BYTES {
                    break;
                }
                out.push(b.clone());
            }
            out
        };
        if batch.is_empty() {
            break;
        }
        let n_batch = batch.len() as u64;
        // ein Fork beim Peer muss als Ganzes ankommen: dann alles ab dem Vorgänger in einem Paket
        peers.submit_blocks(peer, &batch).await?;
        from += n_batch;
        sent += n_batch as usize;
    }
    Ok(if sent > 0 { Some(format!("⇡ {} block(s) sent to {}", sent, peer)) } else { None })
}

/// Blöcke annehmen, die uns ein Peer schickt (submitBlocks). Prüft alles selbst:
/// - passt der erste Block auf unseren Kopf → normal anhängen
/// - zweigt er früher ab → nur übernehmen, wenn die neue Kette gültig UND länger ist
pub fn receive_blocks(node: &Arc<Mutex<Node>>, mut blocks: Vec<Block>) -> Result<Value, String> {
    if blocks.is_empty() || blocks.len() > PUSH_MAX_BLOCKS {
        return Err(format!("expected 1 to {} blocks", PUSH_MAX_BLOCKS));
    }
    blocks.sort_by_key(|b| b.height);
    if blocks.windows(2).any(|w| w[1].height != w[0].height + 1 || w[1].previous_hash != w[0].hash) {
        return Err("Blocks are not contiguous".into());
    }
    let first_h = blocks[0].height;
    if first_h == 0 {
        return Err("Genesis cannot be replaced".into());
    }
    let anc = first_h - 1;
    let (genesis, base, my_h) = {
        let n = lock(node);
        let my_h = n.chain.height();
        if anc > my_h {
            return Err(format!("Gap: this node is at height {}", my_h));
        }
        if n.chain.blocks[anc as usize].hash != blocks[0].previous_hash {
            return Err(format!("unknown parent at height {}", anc));
        }
        let last_h = blocks.last().map(|b| b.height).unwrap_or(0);
        let last_hash = blocks.last().map(|b| b.hash).unwrap_or(blocks[0].hash);
        // a pushed block that holds a newer justified checkpoint than ours counts even if shorter
        let je = n.finality.justified.epoch;
        let newer_justified = blocks.iter().any(|b| n.finality.justified_epoch_of(b.height, &b.hash).map_or(false, |e| e > je));
        if !better(last_h, &last_hash, my_h, &n.chain.latest_block().hash) && !newer_justified {
            // nichts Neues (schon bekannt oder kürzerer Fork)
            return Ok(json!({ "accepted": 0, "height": my_h }));
        }
        if anc == my_h {
            // Normalfall: hängt direkt an unseren Kopf an
            let mut n = n;
            let mut added = 0;
            for b in blocks {
                n.apply_remote_block(b).map_err(|e| format!("Block rejected: {}", e))?;
                added += 1;
            }
            let h = n.chain.height();
            println!("⇣ {} block(s) adopted via push (height {})", added, h);
            return Ok(json!({ "accepted": added, "height": h }));
        }
        if my_h - anc > MAX_REORG {
            return Err("Fork too deep – not adopted".into());
        }
        let fin_h = n.finality.finalized.height;
        if anc < fin_h && fin_h <= my_h {
            return Err(format!("Fork would revert the final block {} – rejected", fin_h));
        }
        // Cheap checks before the expensive full replay: every pushed block must be signed by the
        // validator that owns its slot. Without this, forged blocks would cost a full chain replay each (DoS).
        let now = chrono::Utc::now().timestamp();
        for b in &blocks {
            // PoS: the fork may have its own validator set after an era boundary – the cheap check
            // only requires a recent validator; the full replay below checks the exact slot owner
            let set = if n.chain.genesis.staking.is_none() {
                if n.chain.producer_for(b.height, b.timestamp) != b.producer.as_slice() {
                    return Err(format!("Block {} rejected: not this validator's slot", b.height));
                }
                n.chain.validators_at(b.height)
            } else {
                match n.chain.vsets.iter().rev().take(2).map(|(_, s)| s).find(|s| s.contains(&b.producer)) {
                    Some(s) => s,
                    None => return Err(format!("Block {} rejected: producer is not a validator", b.height)),
                }
            };
            if b.timestamp > now + crate::blockchain::chain::MAX_FUTURE_DRIFT {
                return Err(format!("Block {} rejected: timestamp too far in the future", b.height));
            }
            if b.hash != b.calculate_hash() {
                return Err(format!("Block {} rejected: invalid hash", b.height));
            }
            crate::consensus::verify_block(b, set).map_err(|e| format!("Block {} rejected: {}", b.height, e))?;
        }
        (n.chain.genesis.clone(), n.chain.blocks[1..=anc as usize].to_vec(), my_h)
    };
    // Fork: komplette Kandidaten-Kette prüfen (ohne Sperre)
    let mut all = base;
    all.extend(blocks);
    let candidate = Blockchain::replay(genesis, all).map_err(|e| format!("Fork chain invalid: {}", e))?;
    let mut n = lock(node);
    if !n.prefers(&candidate) {
        return Ok(json!({ "accepted": 0, "height": n.chain.height() }));
    }
    let dropped = n.adopt_chain(candidate).map_err(|e| e.to_string())?;
    let h = n.chain.height();
    println!("⑂ Fork resolved via push: {} block(s) replaced, new height {} (before {})", dropped, h, my_h);
    Ok(json!({ "accepted": h - anc, "height": h }))
}

/// Sends a freshly produced block to all peers at once (in parallel), so the next validator
/// has it before its own slot starts. The 1-s sync loop stays as the fallback.
pub fn broadcast_block(peers: Arc<Peers>, block: Block) {
    let targets = peers.targets();
    if targets.is_empty() {
        return;
    }
    let block = Arc::new(block);
    for peer in targets {
        let (p, b) = (peers.clone(), block.clone());
        tokio::spawn(async move {
            let _ = p.submit_blocks(&peer, std::slice::from_ref(&*b)).await;   // errors: sync loop catches up
        });
    }
}

/// Errors that prove a peer is on another network or sends invalid data → ban; anything else
/// (timeouts, connection errors) just counts as a failure
fn is_misbehaviour(e: &str) -> bool {
    e.contains("anderes Netz") || e.contains("Block rejected") || e.contains("Fork chain invalid")
}

/// Hintergrund-Aufgaben: Sync (jede Sekunde), Gossip (alle 300 ms) und Peer-Suche (alle 20 s)
pub fn spawn(node: Arc<Mutex<Node>>, peers: Arc<Peers>) {
    if peers.is_empty() {
        // Ohne Peers nichts weitergeben – Warteschlange leeren, damit sie nicht wächst
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(2));
            loop {
                iv.tick().await;
                lock(&node).outbox.clear();
            }
        });
        return;
    }
    spawn_discovery(node.clone(), peers.clone());
    let (n1, p1) = (node.clone(), peers.clone());
    tokio::spawn(async move {
        let mut last_err: std::collections::HashMap<String, String> = Default::default();
        let mut iv = tokio::time::interval(Duration::from_secs(1));
        let mut tick: u64 = 0;
        loop {
            iv.tick().await;
            tick += 1;
            // Seeds every second while we know few other peers, later every 15 s (fallback) –
            // plus 2 random active peers each second. Spreads the load over all public nodes.
            let (seeds, active, healthy) = {
                let b = p1.book();
                (b.seeds.clone(), b.active.clone(), b.healthy_active())
            };
            let mut round: Vec<String> = Vec::new();
            if healthy < 3 || tick % 15 == 0 {
                round.extend(seeds.iter().cloned());
            }
            let mut pool: Vec<String> = active.into_iter().filter(|a| !seeds.contains(a)).collect();
            for _ in 0..2 {
                if pool.is_empty() {
                    break;
                }
                round.push(pool.swap_remove(discovery::rand_below(pool.len())));
            }
            for peer in &round {
                let now = now_ms();
                match sync_with(&n1, &p1, peer).await {
                    Ok(r) => {
                        p1.book().ok(peer, now);
                        if let Some(msg) = r {
                            println!("{}", msg);
                        } else if last_err.remove(peer).is_some() {
                            println!("🔗 Peer {} reachable again", peer);
                        }
                    }
                    Err(e) => {
                        if is_misbehaviour(&e) {
                            p1.book().ban(peer, now);
                        } else {
                            p1.book().fail(peer, now);
                        }
                        if last_err.get(peer) != Some(&e) {
                            eprintln!("⚠️  Peer {}: {}", peer, e);
                            last_err.insert(peer.clone(), e);
                        }
                    }
                }
            }
            if last_err.len() > 1000 {
                last_err.clear();
            }
        }
    });
    tokio::spawn(async move {
        let mut iv = tokio::time::interval(Duration::from_millis(300));
        loop {
            iv.tick().await;
            let msgs: Vec<Value> = std::mem::take(&mut lock(&node).outbox);
            if msgs.is_empty() {
                continue;
            }
            // transactions go out in batches (one call per GOSSIP_BATCH tx instead of one per tx)
            let (txs, other): (Vec<Value>, Vec<Value>) = msgs.into_iter().partition(|m| m["method"] == "sendRawTransaction");
            let txs: Vec<Value> = txs.into_iter().map(|m| m["params"]["tx"].clone()).collect();
            let peers2 = peers.clone();
            // all peers in parallel
            let jobs: Vec<_> = peers2.targets().into_iter().map(|peer| {
                let (p, txs, other) = (peers2.clone(), txs.clone(), other.clone());
                tokio::spawn(async move {
                    // "best effort": Duplikate lehnt der Peer ab; was verloren geht, kommt spätestens mit dem Block
                    for chunk in txs.chunks(GOSSIP_BATCH) {
                        if let Err(e) = p.call(&peer, "sendRawTransactions", json!({ "txs": chunk })).await {
                            if e.contains("Method not found") {
                                for t in chunk {   // older peer without batch support
                                    let _ = p.call(&peer, "sendRawTransaction", json!({ "tx": t })).await;
                                }
                            }
                        }
                    }
                    for m in &other {
                        let _ = p.call(&peer, m["method"].as_str().unwrap_or(""), m["params"].clone()).await;
                    }
                })
            }).collect();
            for j in jobs {
                let _ = j.await;
            }
        }
    });
}

/// Peer search: verify announced/shared addresses, ask peers for more, announce ourselves,
/// rotate the active set and save the address book
fn spawn_discovery(node: Arc<Mutex<Node>>, peers: Arc<Peers>) {
    tokio::spawn(async move {
        let (genesis_hash, my_addr) = {
            let n = lock(&node);
            (n.chain.blocks[0].hash.to_hex(), crate::crypto::address_to_string(&crate::crypto::public_key_to_address(n.public_key())))
        };
        // RJ_DISCOVERY_SECS: shorter rounds for tests (default 20 s)
        let secs = std::env::var("RJ_DISCOVERY_SECS").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(20).max(1);
        let mut iv = tokio::time::interval(Duration::from_secs(secs));
        let mut round: u64 = 0;
        loop {
            iv.tick().await;
            let now = now_ms();
            // addresses that announced themselves via RPC
            let announced: Vec<String> = std::mem::take(&mut lock(&node).announced);
            {
                let mut b = peers.book();
                for a in &announced {
                    b.add_candidate(a, now);
                }
            }
            // every minute: ask one random peer for its peer list
            if round % 3 == 0 {
                let t = peers.targets();
                if !t.is_empty() {
                    let peer = t[discovery::rand_below(t.len())].clone();
                    if let Ok(v) = peers.call(&peer, "getPeers", json!({})).await {
                        let mut b = peers.book();
                        for u in v["peers"].as_array().into_iter().flatten().take(discovery::SHARE + 10) {
                            if let Some(u) = u.as_str() {
                                b.add_candidate(u, now);
                            }
                        }
                    }
                }
            }
            // verify up to 4 candidates: public address, reachable, same network, not ourselves
            for _ in 0..4 {
                let Some(c) = peers.book().next_candidate() else { break };
                if let Err(e) = discovery::resolves_public(&c).await {
                    let _ = e;
                    continue;
                }
                match peers.call(&c, "getChainInfo", json!({})).await {
                    Ok(info) if info["genesisHash"].as_str() == Some(genesis_hash.as_str()) => {
                        if info["nodeAddress"].as_str() == Some(my_addr.as_str()) {
                            peers.book().is_self(&c);
                        } else {
                            peers.book().verified(&c, now_ms());
                            println!("🌍 New peer {}", c);
                        }
                    }
                    Ok(_) => peers.book().ban(&c, now_ms()),
                    Err(_) => {}
                }
            }
            // announce our own public URL every 10 minutes
            let own: Vec<String> = peers.book().own.iter().cloned().collect();
            if round % 30 == 1 && !own.is_empty() {
                let mut t = peers.targets();
                for _ in 0..3 {
                    if t.is_empty() {
                        break;
                    }
                    let p = t.swap_remove(discovery::rand_below(t.len()));
                    for o in &own {
                        let _ = peers.call(&p, "announce", json!({ "url": o })).await;
                    }
                }
            }
            {
                let mut b = peers.book();
                b.refresh_active(round % 30 == 29); // swap one active peer every 10 minutes
                if round % 3 == 2 {
                    b.save();
                }
                let share = b.share(now_ms());
                drop(b);
                let targets = peers.targets();
                let mut n = lock(&node);
                n.peer_share = share;
                n.peers = targets;
            }
            round += 1;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::{GenesisConfig, PubKey, Record};
    use crate::crypto::KeyPair;

    fn genesis(auth: &KeyPair) -> GenesisConfig {
        GenesisConfig {
            decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 1000, staking: None, vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false,
            chain_id: "push".into(), timestamp: 1,
            authorities: vec![PubKey(auth.public_key.clone())],
            record_writers: vec![], allocations: vec![], message: String::new(),
        }
    }

    /// erzeugt `count` Blöcke (je 1 Record, 1 Slot = 1 s Abstand)
    fn produce(node: &mut Node, auth: &KeyPair, tag: &str, count: usize) -> Vec<Block> {
        let mut out = Vec::new();
        for i in 0..count {
            if !out.is_empty() || node.chain.height() > 0 {
                std::thread::sleep(Duration::from_millis(1050));
            }
            let mut r = Record::new("test", &format!("{{\"n\":\"{}-{}\"}}", tag, i));
            r.sign(auth).unwrap();
            node.submit_record(r).unwrap();
            out.push(node.produce_block().unwrap().expect("Block"));
        }
        out
    }

    fn arc(n: Node) -> Arc<Mutex<Node>> {
        Arc::new(Mutex::new(n))
    }

    #[test]
    fn push_append_gap_duplicate_and_fork() {
        let auth = KeyPair::generate();
        let g = genesis(&auth);
        let mut a = Node::in_memory(Blockchain::from_genesis(g.clone()).unwrap(), auth.clone());
        let blocks = produce(&mut a, &auth, "a", 3);

        // Beobachter (fremder Schlüssel) nimmt gepushte Blöcke an
        let b = arc(Node::in_memory(Blockchain::from_genesis(g.clone()).unwrap(), KeyPair::generate()));
        let v = receive_blocks(&b, blocks.clone()).unwrap();
        assert_eq!(v["accepted"], 3);
        assert_eq!(lock(&b).chain.height(), 3);
        // nochmal → nichts Neues
        assert_eq!(receive_blocks(&b, blocks.clone()).unwrap()["accepted"], 0);

        // Lücke wird abgelehnt
        let c = arc(Node::in_memory(Blockchain::from_genesis(g.clone()).unwrap(), KeyPair::generate()));
        assert!(receive_blocks(&c, vec![blocks[1].clone()]).is_err());
        // nicht lückenlose Liste wird abgelehnt
        assert!(receive_blocks(&c, vec![blocks[0].clone(), blocks[2].clone()]).is_err());
        // manipulierter Block wird abgelehnt
        let mut bad = blocks[0].clone();
        bad.records.clear();
        assert!(receive_blocks(&c, vec![bad]).is_err());
        assert_eq!(lock(&c).chain.height(), 0);

        // Fork: d hat einen eigenen Block 1, bekommt dann die längere Kette 1..3 → übernimmt sie
        let mut d0 = Node::in_memory(Blockchain::from_genesis(g.clone()).unwrap(), auth.clone());
        let other = produce(&mut d0, &auth, "d", 1);
        let d = arc(Node::in_memory(Blockchain::from_genesis(g).unwrap(), KeyPair::generate()));
        receive_blocks(&d, other.clone()).unwrap();
        assert_eq!(lock(&d).chain.blocks[1].hash, other[0].hash);
        // equal-height fork: adopted only if its head hash is smaller (deterministic tie-break)
        let before = lock(&d).chain.latest_block().hash;
        receive_blocks(&d, vec![blocks[0].clone()]).unwrap();
        let expect = if blocks[0].hash < other[0].hash { blocks[0].hash } else { before };
        assert_eq!(lock(&d).chain.latest_block().hash, expect);
        // pushing the same equal-height block again changes nothing
        assert_eq!(receive_blocks(&d, vec![blocks[0].clone()]).unwrap()["accepted"], 0);
        let v = receive_blocks(&d, blocks.clone()).unwrap();
        assert_eq!(v["height"], 3);
        assert_eq!(lock(&d).chain.latest_block().hash, blocks[2].hash);
    }

    #[tokio::test]
    async fn discovered_peers_cannot_reach_private_addresses() {
        // a local listener that must never be reached through the discovered-peer client
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let peers = Peers::new(vec![format!("http://127.0.0.1:{}", port)]);
        let seed = format!("http://127.0.0.1:{}", port);
        // the seed (set by the operator) uses the normal client …
        assert!(std::ptr::eq(peers.client_for(&seed), &peers.client));
        // … a discovered host name that resolves to 127.0.0.1 is refused at DNS level
        let found = format!("http://localhost:{}", port);
        assert!(std::ptr::eq(peers.client_for(&found), &peers.public_client));
        if !discovery::allow_private() {
            // refused at once by the resolver (a real connection to the silent listener would hang
            // until the 5 s timeout)
            let t = std::time::Instant::now();
            assert!(peers.call(&found, "getChainInfo", json!({})).await.is_err());
            assert!(t.elapsed() < std::time::Duration::from_secs(2), "refused by DNS, not by timeout");
        }
    }
}
