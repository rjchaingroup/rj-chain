//! JSON-RPC-Methoden
//!
//! Lesen:     getChainInfo, getBalance, getNonce, getBlock, getLatestBlock, getBlocks,
//!            getRecord, getRecords, getTransaction, getMempool, verifyChain,
//!            getAddressTxs, getTopAccounts, getFaucetInfo
//!            getBlocksFull (für Sync zwischen Nodes), submitBlocks (Push von Peers, z. B. hinter NAT)
//! Beträge sind Strings in der kleinsten Einheit (1 RJC = 10^8), damit JavaScript sie exakt lesen kann.
//! Testnetz:  faucet (nur wenn der Node mit --faucet-wallet gestartet wurde)
//! Schreiben: sendRawTransaction (fertig signierte Transaktion), submitRecord (fertig signierter Record)
//! Private Schlüssel werden NIE an den Node geschickt – signiert wird in der Wallet.
use super::types::{RpcRequest, RpcResponse};
use crate::blockchain::{Block, Record, Transaction};
use crate::crypto::{address_to_string, public_key_to_address, string_to_address};
use crate::node::Node;
use crate::Hash;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

const INVALID_PARAMS: i32 = -32602;
const NOT_FOUND: i32 = -32001;
const REJECTED: i32 = -32002;

fn param<'a>(p: &'a Value, name: &str, pos: usize) -> Option<&'a Value> {
    p.get(name).or_else(|| p.get(pos))
}

fn parse_address(v: Option<&Value>) -> Option<crate::Address> {
    let s = v?.as_str()?;
    string_to_address(s).or_else(|| {
        let b = hex::decode(s.trim_start_matches("0x")).ok()?;
        if b.len() != 32 {
            return None;
        }
        let mut a = [0u8; 32];
        a.copy_from_slice(&b);
        Some(a)
    })
}

fn parse_hash(v: Option<&Value>) -> Option<Hash> {
    Hash::from_hex(v?.as_str()?)
}

fn short(pk: &[u8]) -> String {
    if pk.is_empty() {
        return String::new();
    }
    address_to_string(&public_key_to_address(pk))
}

pub fn block_summary(b: &Block) -> Value {
    json!({
        "height": b.height,
        "hash": b.hash.to_hex(),
        "previousHash": b.previous_hash.to_hex(),
        "timestamp": b.timestamp,
        "transactions": b.transactions.len(),
        "records": b.records.len(),
        "producer": short(&b.producer),
    })
}

fn record_json(b: &Block, r: &Record) -> Value {
    json!({
        "hash": r.hash().to_hex(),
        "kind": r.kind,
        "payload": r.payload,
        "timestamp": r.timestamp,
        "signer": short(&r.public_key),
        "blockHeight": b.height,
        "blockHash": b.hash.to_hex(),
        "blockTimestamp": b.timestamp,
    })
}

fn tx_json(b: Option<&Block>, t: &Transaction) -> Value {
    json!({
        "hash": t.hash().to_hex(),
        "from": address_to_string(&t.from),
        "to": address_to_string(&t.to),
        "amount": t.amount.to_string(),
        "fee": t.fee.to_string(),
        "nonce": t.nonce,
        "timestamp": t.timestamp,
        "blockHeight": b.map(|b| b.height),
    })
}

pub fn handle_rpc_request(node: &Arc<Mutex<Node>>, req: RpcRequest) -> RpcResponse {
    let id = req.id.clone();
    let p = &req.params;
    if req.method == "submitBlocks" {
        // eigene Sperr-Logik (Fork-Prüfung läuft ohne Sperre)
        let blocks: Option<Vec<Block>> = param(p, "blocks", 0).and_then(|v| serde_json::from_value(v.clone()).ok());
        return match blocks {
            Some(b) => match crate::network::receive_blocks(node, b) {
                Ok(v) => RpcResponse::success(id, v),
                Err(e) => RpcResponse::error(id, REJECTED, e),
            },
            None => RpcResponse::error(id, INVALID_PARAMS, "Expected params.blocks (array of full blocks)"),
        };
    }
    let mut n = match node.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    match req.method.as_str() {
        "getChainInfo" | "getBlockchainInfo" => {
            let c = &n.chain;
            let head = c.latest_block();
            RpcResponse::success(id, json!({
                "chainId": c.genesis.chain_id,
                "height": head.height,
                "headHash": head.hash.to_hex(),
                "headTimestamp": head.timestamp,
                "genesisHash": c.blocks[0].hash.to_hex(),
                "totalSupply": c.total_supply().to_string(),
                "decimals": c.genesis.decimals,
                "symbol": "RJC",
                "blockTime": c.genesis.block_time,
                "minFee": c.genesis.min_fee.to_string(),
                "peers": n.peers,
                "nodeAddress": short(n.public_key()),
                "accounts": c.balances.len(),
                "transactions": c.tx_index.len(),
                "records": c.record_index.len(),
                "authorities": c.genesis.authorities.iter().map(|a| short(&a.0)).collect::<Vec<_>>(),
                "mempool": { "transactions": n.mempool_txs.len(), "records": n.mempool_records.len() },
                "consensus": "proof-of-authority",
                "signatureScheme": "ml-dsa-44",
                "hash": "sha512",
                "version": env!("CARGO_PKG_VERSION"),
            }))
        }
        "getBalance" | "getNonce" => match parse_address(param(p, "address", 0)) {
            Some(a) => {
                let v = if req.method == "getBalance" {
                    json!({ "balance": n.chain.get_balance(&a).to_string() })
                } else {
                    // nonce = bestätigt; pendingNonce = nächste freie inkl. wartender Transaktionen
                    json!({ "nonce": n.chain.get_nonce(&a), "pendingNonce": n.next_nonce(&a) })
                };
                RpcResponse::success(id, v)
            }
            None => RpcResponse::error(id, INVALID_PARAMS, "Invalid address"),
        },
        "getBlock" => {
            let h = param(p, "height", 0).and_then(|v| v.as_u64());
            match h.and_then(|h| n.chain.blocks.get(h as usize)) {
                Some(b) => RpcResponse::success(id, serde_json::to_value(b).unwrap_or(Value::Null)),
                None => RpcResponse::error(id, NOT_FOUND, "Block not found"),
            }
        }
        "getLatestBlock" => RpcResponse::success(id, block_summary(n.chain.latest_block())),
        "getBlocksFull" => {
            // vollständige Blöcke ab Höhe `from` (aufsteigend), für den Sync zwischen Nodes
            let limit = param(p, "limit", 1).and_then(|v| v.as_u64()).unwrap_or(50).clamp(1, 50) as usize;
            let from = param(p, "from", 0).and_then(|v| v.as_u64()).unwrap_or(1) as usize;
            // höchstens ~24 MB pro Antwort (mindestens ein Block), damit Peers nie zu große Antworten bekommen
            let mut list: Vec<Value> = Vec::new();
            let mut size = 0usize;
            for b in n.chain.blocks.iter().skip(from).take(limit) {
                let v = serde_json::to_value(b).unwrap_or(Value::Null);
                size += serde_json::to_string(&v).map(|s| s.len()).unwrap_or(0);
                if !list.is_empty() && size > 24 * 1024 * 1024 {
                    break;
                }
                list.push(v);
            }
            RpcResponse::success(id, json!({ "blocks": list }))
        }
        "getBlocks" => {
            // neueste zuerst; params: { before?: höhe (exklusiv), limit?: 1..100 }
            let limit = param(p, "limit", 1).and_then(|v| v.as_u64()).unwrap_or(20).clamp(1, 100) as usize;
            let top = n.chain.blocks.len() as u64;
            let before = param(p, "before", 0).and_then(|v| v.as_u64()).unwrap_or(top).min(top) as usize;
            let list: Vec<Value> = n.chain.blocks[..before].iter().rev().take(limit).map(block_summary).collect();
            RpcResponse::success(id, json!({ "blocks": list }))
        }
        "getRecord" => match parse_hash(param(p, "hash", 0)) {
            Some(h) => match n.chain.get_record(&h) {
                Some((b, r)) => RpcResponse::success(id, record_json(b, r)),
                None => {
                    if n.mempool_records.iter().any(|r| r.hash() == h) {
                        RpcResponse::success(id, json!({ "hash": h.to_hex(), "pending": true }))
                    } else {
                        RpcResponse::error(id, NOT_FOUND, "Record not found")
                    }
                }
            },
            None => RpcResponse::error(id, INVALID_PARAMS, "Invalid hash"),
        },
        "getRecords" => {
            // neueste zuerst; params: { kind?: "signal", limit?: 1..200 }
            let limit = param(p, "limit", 1).and_then(|v| v.as_u64()).unwrap_or(50).clamp(1, 200) as usize;
            let kind = param(p, "kind", 0).and_then(|v| v.as_str()).map(|s| s.to_string());
            let mut out = Vec::new();
            'outer: for b in n.chain.blocks.iter().rev() {
                for r in b.records.iter().rev() {
                    if kind.as_ref().map_or(true, |k| &r.kind == k) {
                        out.push(record_json(b, r));
                        if out.len() >= limit {
                            break 'outer;
                        }
                    }
                }
            }
            RpcResponse::success(id, json!({ "records": out }))
        }
        "getTransaction" => match parse_hash(param(p, "hash", 0)) {
            Some(h) => match n.chain.get_transaction(&h) {
                Some((b, t)) => RpcResponse::success(id, tx_json(Some(b), t)),
                None => match n.mempool_txs.iter().find(|t| t.hash() == h) {
                    Some(t) => RpcResponse::success(id, tx_json(None, t)),
                    None => RpcResponse::error(id, NOT_FOUND, "Transaction not found"),
                },
            },
            None => RpcResponse::error(id, INVALID_PARAMS, "Invalid hash"),
        },
        "getAddressTxs" => match parse_address(param(p, "address", 0)) {
            // neueste zuerst, inkl. wartender (Mempool) und Genesis-Zuteilung; params: { address, limit?: 1..200 }
            Some(a) => {
                let limit = param(p, "limit", 1).and_then(|v| v.as_u64()).unwrap_or(50).clamp(1, 200) as usize;
                let mut out: Vec<Value> = n.mempool_txs.iter().filter(|t| t.from == a || t.to == a).map(|t| tx_json(None, t)).collect();
                'scan: for b in n.chain.blocks.iter().rev() {
                    for t in b.transactions.iter().rev() {
                        if out.len() >= limit {
                            break 'scan;
                        }
                        if t.from == a || t.to == a {
                            out.push(tx_json(Some(b), t));
                        }
                    }
                }
                let genesis_alloc: u64 = n.chain.genesis.allocations.iter().filter(|x| x.address == a).map(|x| x.amount).sum();
                RpcResponse::success(id, json!({
                    "address": address_to_string(&a),
                    "balance": n.chain.get_balance(&a).to_string(),
                    "nonce": n.chain.get_nonce(&a),
                    "genesisAllocation": genesis_alloc.to_string(),
                    "isAuthority": n.chain.genesis.authorities.iter().any(|k| public_key_to_address(&k.0) == a),
                    "isFaucet": n.faucet.as_ref().map_or(false, |f| f.address() == a),
                    "transactions": out.into_iter().take(limit).collect::<Vec<_>>(),
                }))
            }
            None => RpcResponse::error(id, INVALID_PARAMS, "Invalid address"),
        },
        "getTopAccounts" => {
            let limit = param(p, "limit", 0).and_then(|v| v.as_u64()).unwrap_or(20).clamp(1, 100) as usize;
            let mut v: Vec<(&crate::Address, &u64)> = n.chain.balances.iter().filter(|(_, b)| **b > 0).collect();
            v.sort_by(|x, y| y.1.cmp(x.1).then(x.0.cmp(y.0)));
            let total = n.chain.total_supply().max(1) as f64;
            let list: Vec<Value> = v.into_iter().take(limit).map(|(a, b)| json!({ "address": address_to_string(a), "balance": b.to_string(), "share": (*b as f64) / total })).collect();
            RpcResponse::success(id, json!({ "accounts": list }))
        }
        "getFaucetInfo" => match &n.faucet {
            Some(f) => {
                let a = f.address();
                RpcResponse::success(id, json!({ "enabled": true, "address": address_to_string(&a), "amount": f.amount.to_string(), "balance": n.chain.get_balance(&a).to_string(), "cooldownSeconds": crate::node::FAUCET_COOLDOWN }))
            }
            None => RpcResponse::success(id, json!({ "enabled": false })),
        },
        "faucet" => match parse_address(param(p, "address", 0)) {
            Some(a) => match n.faucet_claim(a, chrono::Utc::now().timestamp()) {
                Ok(h) => RpcResponse::success(id, json!({ "txHash": h.to_hex(), "status": "pending" })),
                Err(e) => RpcResponse::error(id, REJECTED, e.to_string()),
            },
            None => RpcResponse::error(id, INVALID_PARAMS, "Ungültige Adresse (erwartet RJ + 64 Hex-Zeichen)"),
        },
        "getMempool" => RpcResponse::success(id, json!({ "transactions": n.mempool_txs.len(), "records": n.mempool_records.len() })),
        "verifyChain" => match n.chain.verify_all() {
            Ok(h) => RpcResponse::success(id, json!({ "valid": true, "verifiedHeight": h, "headHash": n.chain.latest_block().hash.to_hex() })),
            Err(e) => RpcResponse::success(id, json!({ "valid": false, "error": e.to_string() })),
        },
        "sendRawTransaction" => {
            let tx: Option<Transaction> = param(p, "tx", 0).and_then(|v| serde_json::from_value(v.clone()).ok());
            match tx {
                Some(t) => match n.submit_transaction(t) {
                    Ok(h) => RpcResponse::success(id, json!({ "txHash": h.to_hex(), "status": "pending" })),
                    Err(e) => RpcResponse::error(id, REJECTED, e.to_string()),
                },
                None => RpcResponse::error(id, INVALID_PARAMS, "Expected params.tx (signed transaction)"),
            }
        }
        "submitRecord" => {
            let r: Option<Record> = param(p, "record", 0).and_then(|v| serde_json::from_value(v.clone()).ok());
            match r {
                Some(r) => match n.submit_record(r) {
                    Ok(h) => RpcResponse::success(id, json!({ "recordHash": h.to_hex(), "status": "pending" })),
                    Err(e) => RpcResponse::error(id, REJECTED, e.to_string()),
                },
                None => RpcResponse::error(id, INVALID_PARAMS, "Expected params.record (signed record)"),
            }
        }
        _ => RpcResponse::error(id, -32601, "Method not found"),
    }
}
