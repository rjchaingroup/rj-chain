//! Netzwerk zwischen Nodes (über die JSON-RPC-Schnittstelle der Nachbarn).
//!
//! - Sync: Jeder Node fragt regelmäßig seine Peers nach ihrer Höhe und holt fehlende Blöcke.
//!   Jeder Block wird vor dem Anhängen vollständig geprüft (Signatur, Slot, Guthaben …).
//! - Fork-Auflösung: Hat ein Peer eine andere, aber längere gültige Kette (gleiche Genesis),
//!   wird sie übernommen (höchstens `MAX_REORG` Blöcke zurück).
//! - Gossip: Neue Transaktionen und Records werden an alle Peers weitergereicht.
//!
//! Peers sind andere RJ-Chain-Nodes, z. B. `http://127.0.0.1:8546`.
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

pub struct Peers {
    pub urls: Vec<String>,
    client: reqwest::Client,
}

impl Peers {
    pub fn new(urls: Vec<String>) -> Self {
        let client = reqwest::Client::builder().timeout(Duration::from_secs(5)).build().expect("http client");
        Peers { urls, client }
    }

    async fn call(&self, peer: &str, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({ "jsonrpc": "2.0", "method": method, "params": params, "id": 1 });
        let mut resp = self.client.post(peer).json(&body).send().await.map_err(|e| e.to_string())?;
        if resp.content_length().map_or(false, |n| n as usize > MAX_RESPONSE_BYTES) {
            return Err("Antwort zu groß".into());
        }
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
            if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err("Antwort zu groß".into());
            }
            buf.extend_from_slice(&chunk);
        }
        let v: Value = serde_json::from_slice(&buf).map_err(|e| e.to_string())?;
        if let Some(e) = v.get("error") {
            return Err(e["message"].as_str().unwrap_or("error").to_string());
        }
        Ok(v["result"].clone())
    }

    async fn blocks(&self, peer: &str, from: u64, limit: u64) -> Result<Vec<Block>, String> {
        let v = self.call(peer, "getBlocksFull", json!({ "from": from, "limit": limit })).await?;
        serde_json::from_value(v["blocks"].clone()).map_err(|e| e.to_string())
    }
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
    let peer_h = info["height"].as_u64().ok_or("Höhe fehlt")?;
    if peer_h <= my_h {
        return Ok(None);
    }

    // Normalfall: Peer ist einfach weiter -> fehlende Blöcke anhängen
    let first = peers.blocks(peer, my_h + 1, PAGE).await?;
    if first.first().map(|b| b.previous_hash) == Some(my_head) {
        let mut n = lock(node);
        let mut added = 0;
        for b in first {
            if b.height != n.chain.height() + 1 {
                break;
            }
            n.apply_remote_block(b).map_err(|e| format!("Block abgelehnt: {}", e))?;
            added += 1;
        }
        return Ok(Some(format!("⇣ {} Block/Blöcke von {} übernommen (Höhe {})", added, peer, n.chain.height())));
    }

    // Fork: gemeinsamen Vorgänger suchen
    let mut anc = my_h.min(peer_h);
    let floor = my_h.saturating_sub(MAX_REORG);
    loop {
        let theirs = peers.call(peer, "getBlock", json!({ "height": anc })).await?;
        let mine = lock(node).chain.blocks.get(anc as usize).map(|b| b.hash.to_hex());
        if theirs["hash"].as_str().map(|s| s.to_string()) == mine {
            break;
        }
        if anc == 0 || anc <= floor {
            return Err("Fork zu tief – wird nicht übernommen".into());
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
            return Err("Fork zu lang – wird nicht übernommen".into());
        }
    }
    let (genesis, mut base) = {
        let n = lock(node);
        (n.chain.genesis.clone(), n.chain.blocks[1..=anc as usize].to_vec())
    };
    base.extend(theirs);
    // Prüfung außerhalb der Sperre (kann bei langen Ketten dauern)
    let candidate = tokio::task::spawn_blocking(move || Blockchain::replay(genesis, base)).await.map_err(|e| e.to_string())?.map_err(|e| format!("Fork-Kette ungültig: {}", e))?;
    let mut n = lock(node);
    if candidate.height() <= n.chain.height() {
        return Ok(None);
    }
    let dropped = n.adopt_chain(candidate).map_err(|e| e.to_string())?;
    Ok(Some(format!("⑂ Fork aufgelöst: {} Block/Blöcke ersetzt, neue Höhe {} (von {})", dropped, n.chain.height(), peer)))
}

/// Hintergrund-Aufgaben: Sync (jede Sekunde) und Gossip (alle 300 ms)
pub fn spawn(node: Arc<Mutex<Node>>, peers: Arc<Peers>) {
    if peers.urls.is_empty() {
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
    let (n1, p1) = (node.clone(), peers.clone());
    tokio::spawn(async move {
        let mut last_err: std::collections::HashMap<String, String> = Default::default();
        let mut iv = tokio::time::interval(Duration::from_secs(1));
        loop {
            iv.tick().await;
            for peer in &p1.urls {
                match sync_with(&n1, &p1, peer).await {
                    Ok(Some(msg)) => println!("{}", msg),
                    Ok(None) => {
                        if last_err.remove(peer).is_some() {
                            println!("🔗 Peer {} wieder erreichbar", peer);
                        }
                    }
                    Err(e) => {
                        if last_err.get(peer) != Some(&e) {
                            eprintln!("⚠️  Peer {}: {}", peer, e);
                            last_err.insert(peer.clone(), e);
                        }
                    }
                }
            }
        }
    });
    tokio::spawn(async move {
        let mut iv = tokio::time::interval(Duration::from_millis(300));
        loop {
            iv.tick().await;
            let msgs: Vec<Value> = std::mem::take(&mut lock(&node).outbox);
            for m in msgs {
                for peer in &peers.urls {
                    // "best effort": Duplikate lehnt der Peer ab; was verloren geht, kommt spätestens mit dem Block
                    let _ = peers.call(peer, m["method"].as_str().unwrap_or(""), m["params"].clone()).await;
                }
            }
        }
    });
}
