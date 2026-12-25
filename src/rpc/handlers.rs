//! JSON-RPC-Methoden
//!
//! Lesen:     getChainInfo, getBalance, getNonce, getBlock, getLatestBlock, getBlocks,
//!            getRecord, getRecords, getTransaction, getMempool, verifyChain,
//!            getAddressTxs, getTopAccounts, getFaucetInfo, getTokens, getToken, getTokenBalances
//!            getBlocksFull (für Sync zwischen Nodes), submitBlocks (Push von Peers, z. B. hinter NAT)
//! State:     getStateProof (Merkle proof of an account against the state root, testnet-3)
//! Finality:  getFinality, getVotes (for peers catching up), submitVotes (validator votes, from peers)
//! Beträge sind Strings in der kleinsten Einheit (1 RJC = 10^8), damit JavaScript sie exakt lesen kann.
//! Testnetz:  faucet (nur wenn der Node mit --faucet-wallet gestartet wurde)
//! Schreiben: sendRawTransaction (fertig signierte Transaktion), submitRecord (fertig signierter Record)
//! Private Schlüssel werden NIE an den Node geschickt – signiert wird in der Wallet.
//! Error codes: see rpc::errors. The same methods work over the WebSocket (rpc::ws), which also
//! has subscribe/unsubscribe for live pushes.
use super::types::{RpcRequest, RpcResponse};
use crate::blockchain::{Block, Record, Transaction};
use crate::crypto::{address_to_string, public_key_to_address};
use crate::node::Node;
use crate::Hash;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

use super::errors::*;

fn validators_json(c: &crate::blockchain::Blockchain) -> Vec<Value> {
    let set = c.validators();
    let total = set.total().max(1);
    // one pass over the newest blocks (this runs for every getChainInfo – peers call it each second)
    let mut last: std::collections::HashMap<&[u8], u64> = std::collections::HashMap::new();
    for b in c.blocks.iter().rev().take(5000) {
        if last.len() == set.len() {
            break;
        }
        last.entry(b.producer.as_slice()).or_insert(b.height);
    }
    set.members.iter().map(|(pk, w)| {
        let a = public_key_to_address(&pk.0);
        json!({ "address": address_to_string(&a), "weight": w.to_string(), "sharePct": (*w as f64) * 100.0 / total as f64,
            "lastBlock": last.get(pk.0.as_slice()) })
    }).collect()
}

fn stakes_sorted(c: &crate::blockchain::Blockchain) -> Vec<&crate::blockchain::ext::StakeInfo> {
    let mut v: Vec<_> = c.x.stakes.values().collect();
    v.sort_by(|a, b| b.bonded.cmp(&a.bonded).then(a.address.cmp(&b.address)));
    v.truncate(200);
    v
}

/// A governance proposal; while voting, `live` shows the count with today's weights
fn gov_json(c: &crate::blockchain::Blockchain, p: &crate::blockchain::gov::GovProposal, w: &std::collections::HashMap<crate::Address, u64>) -> Value {
    let mut j = json!(p);
    if p.state == "voting" {
        let (y, no, a, total) = crate::blockchain::gov::count(&c.x, &p.id, w);
        j["live"] = json!({ "yes": y.to_string(), "no": no.to_string(), "abstain": a.to_string(), "total": total.to_string() });
    }
    j
}

fn pool_json(c: &crate::blockchain::Blockchain, p: &crate::blockchain::ext::Pool) -> Value {
    let dec = c.tokens.get(&p.symbol).map_or(0, |t| t.decimals);
    json!({ "symbol": p.symbol, "rjc": p.rjc.to_string(), "token": p.token.to_string(), "shares": p.shares.to_string(),
        "tokenDecimals": dec, "createdHeight": p.created_height, "feeBps": crate::blockchain::ext::DEX_FEE_BPS as u64 })
}

fn param<'a>(p: &'a Value, name: &str, pos: usize) -> Option<&'a Value> {
    p.get(name).or_else(|| p.get(pos))
}

/// HTLC for the RPC: RJ addresses, and whether it can still be claimed or already refunded
fn htlc_json(h: &crate::blockchain::chain::Htlc, now: i64) -> Value {
    let mut j = serde_json::to_value(h).unwrap_or(Value::Null);
    j["sender"] = json!(address_to_string(&h.sender));
    j["recipient"] = json!(address_to_string(&h.recipient));
    j["amount"] = json!(h.amount.to_string());
    j["expired"] = json!(now >= h.timelock);
    j
}

fn parse_address(v: Option<&Value>) -> Option<crate::Address> {
    crate::crypto::address::parse_address_str(v?.as_str()?).ok()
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

fn vesting_json(v: &crate::blockchain::genesis::Vesting) -> Value {
    let now = chrono::Utc::now().timestamp();
    json!({
        "address": address_to_string(&v.address), "label": v.label, "amount": v.amount.to_string(),
        "locked": v.locked_at(now).to_string(), "start": v.start, "cliffEnd": v.start.saturating_add(v.cliff_secs),
        "end": v.start.saturating_add(v.duration_secs),
    })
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

pub(crate) fn tx_json(b: Option<&Block>, t: &Transaction) -> Value {
    json!({
        "hash": t.hash().to_hex(),
        "from": address_to_string(&t.from),
        "to": address_to_string(&t.to),
        "amount": t.amount.to_string(),
        "fee": t.fee.to_string(),
        "nonce": t.nonce,
        "timestamp": t.timestamp,
        "blockHeight": b.map(|b| b.height),
        // Token-Aktion (fehlt bei normalen RJC-Überweisungen)
        "action": if t.action.is_transfer() { Value::Null } else { serde_json::to_value(&t.action).unwrap_or(Value::Null) },
        // the lock this tx created or closed
        "htlcId": match &t.action {
            crate::blockchain::TxAction::HtlcLock { .. } => Value::String(crate::blockchain::transaction::htlc_id(&t.chain_id, &t.from, t.nonce).to_hex()),
            crate::blockchain::TxAction::HtlcClaim { id, .. } | crate::blockchain::TxAction::HtlcRefund { id } => Value::String(id.to_hex()),
            _ => Value::Null,
        },
    })
}

fn finality_json(n: &Node) -> Value {
    use crate::consensus::finality as fin;
    let f = &n.finality;
    let g = &n.chain.genesis;
    let now = chrono::Utc::now().timestamp_millis();
    json!({
        "finalized": f.finalized,
        "justified": f.justified,
        "epoch": fin::epoch_at(g, now),
        "epochSeconds": fin::epoch_ms(g) / 1000,
        "validators": f.validators,
        "quorum": f.quorum,
        "votesInPool": f.pool_len(),
        "evidence": f.evidence.len(),
        "lastVoteEpoch": f.last_vote.as_ref().map(|v| v.target.epoch),
    })
}

/// Faucet refusals: switched off, already paid (with seconds to wait) or busy
pub fn faucet_error(id: Value, msg: String) -> RpcResponse {
    let msg = msg.trim_start_matches("Invalid transaction: ").to_string();
    if msg.contains("not enabled") {
        return RpcResponse::error(id, UNAVAILABLE, msg);
    }
    if msg.contains("busy") {
        return RpcResponse::error_data(id, RATE_LIMITED, msg, json!({ "retryAfter": 60 }));
    }
    if let Some(min) = msg.split("try again in ").nth(1).and_then(|r| r.split(' ').next()).and_then(|m| m.parse::<i64>().ok()) {
        return RpcResponse::error_data(id, FAUCET_COOLDOWN, msg, json!({ "retryAfter": min * 60 }));
    }
    RpcResponse::error(id, REJECTED, msg)
}

/// Most transactions per sendRawTransactions call
/// = network::GOSSIP_BATCH, the most a node sends in one call (was 500: up to 500 ML-DSA checks for one request)
pub const MAX_BATCH_TXS: usize = 200;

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
    // Transactions: parse + verify the ML-DSA signature BEFORE taking the node lock (and in
    // parallel for batches) – the lock is then held only for the cheap state checks.
    if req.method == "sendRawTransaction" {
        let tx: Option<Transaction> = param(p, "tx", 0).and_then(|v| serde_json::from_value(v.clone()).ok());
        let Some(t) = tx else { return RpcResponse::error(id, INVALID_PARAMS, "Expected params.tx (signed transaction)") };
        if let Err(e) = t.validate() {
            return RpcResponse::error(id, REJECTED, e.to_string());
        }
        let mut n = node.lock().unwrap_or_else(|p| p.into_inner());
        return match n.submit_prevalidated(t) {
            Ok(h) => RpcResponse::success(id, json!({ "txHash": h.to_hex(), "status": "pending" })),
            Err(e) => RpcResponse::error(id, REJECTED, e.to_string()),
        };
    }
    if req.method == "sendRawTransactions" {
        use rayon::prelude::*;
        let list: Option<Vec<Value>> = param(p, "txs", 0).and_then(|v| v.as_array().cloned());
        let Some(list) = list else { return RpcResponse::error(id, INVALID_PARAMS, "Expected params.txs (array of signed transactions)") };
        if list.len() > MAX_BATCH_TXS {
            return RpcResponse::error(id, INVALID_PARAMS, format!("At most {} transactions per call", MAX_BATCH_TXS));
        }
        let checked: Vec<std::result::Result<Transaction, String>> = list.into_par_iter().map(|v| {
            let t: Transaction = serde_json::from_value(v).map_err(|e| format!("Invalid transaction JSON: {}", e))?;
            t.validate().map_err(|e| e.to_string())?;
            Ok(t)
        }).collect();
        let mut n = node.lock().unwrap_or_else(|p| p.into_inner());
        let results: Vec<Value> = checked.into_iter().map(|r| match r.and_then(|t| n.submit_prevalidated(t).map_err(|e| e.to_string())) {
            Ok(h) => json!({ "txHash": h.to_hex() }),
            Err(e) => json!({ "error": e, "code": REJECTED, "reason": reason(&e) }),
        }).collect();
        let accepted = results.iter().filter(|r| r.get("txHash").is_some()).count();
        return RpcResponse::success(id, json!({ "accepted": accepted, "results": results }));
    }
    let mut n = match node.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    match req.method.as_str() {
        "getChainInfo" | "getBlockchainInfo" => {
            let c = &n.chain;
            let head = c.latest_block();
            let state_root_info = c.state_root_on().then(|| json!({ "root": c.state_root.to_hex(), "afterHeight": head.height, "inBlock": head.height + 1 }));
            RpcResponse::success(id, json!({
                "chainId": c.genesis.chain_id,
                "height": head.height,
                "headHash": head.hash.to_hex(),
                "headTimestamp": head.timestamp,
                "genesisHash": c.blocks[0].hash.to_hex(),
                "totalSupply": n.rpc_cache.lock().unwrap_or_else(|p| p.into_inner()).snapshot(c).total_supply.to_string(),
                "maxSupply": crate::units::MAX_SUPPLY.to_string(),
                "decimals": c.genesis.decimals,
                "symbol": "RJC",
                "blockTime": c.genesis.block_time,
                "minFee": c.rules.min_fee.to_string(),
                "feePerByte": c.rules.fee_per_byte.to_string(),
                "feeBurnPct": c.rules.fee_burn_pct,
                "emissionTotal": c.genesis.emission_total().to_string(),
                "emissionYears": c.genesis.emission_years(),
                "emitted": c.genesis.emitted_at(head.timestamp).to_string(),
                "emissionNextYear": c.genesis.emitted_at(head.timestamp.saturating_add(crate::blockchain::genesis::EMISSION_YEAR))
                    .saturating_sub(c.genesis.emitted_at(head.timestamp)).to_string(),
                "peers": n.peers,
                "nodeAddress": short(n.public_key()),
                "accounts": c.balances.len(),
                "tokens": c.tokens.len(),
                "htlc": c.height() + 1 >= crate::blockchain::transaction::htlc_activation(&c.genesis.chain_id),
                "htlcs": c.htlcs.len(),
                "tokenCreateFee": c.rules.token_create_fee.to_string(),
                "transactions": c.tx_index.len(),
                "records": c.record_index.len(),
                "authorities": c.genesis.authorities.iter().map(|a| short(&a.0)).collect::<Vec<_>>(),
                "mempool": { "transactions": n.mempool_txs.len(), "records": n.mempool_records.len() },
                "consensus": if c.genesis.staking.is_some() { "proof-of-stake + bft-finality" } else { "proof-of-authority + bft-finality" },
                "ext": c.height() + 1 >= crate::blockchain::transaction::ext_activation(&c.genesis.chain_id),
                "pools": c.x.pools.len(),
                "multisigWallets": c.x.wallets.len(),
                "validators": validators_json(c),
                "finalizedHeight": n.finality.finalized.height,
                "finality": finality_json(&n),
                "signatureScheme": "ml-dsa-44",
                "hash": "sha512",
                "version": env!("CARGO_PKG_VERSION"),
                // root of the state after the head block; block height+1 will carry it
                "stateRoot": state_root_info,
            }))
        }
        // Merkle proof of one account against the state root (light clients, bridges): the root
        // is the state after block `afterHeight` and is carried by block `afterHeight + 1`
        "getStateProof" => {
            let c = &n.chain;
            if !c.state_root_on() {
                return RpcResponse::error(id, UNAVAILABLE, "This network has no state roots");
            }
            let Some(a) = parse_address(param(p, "address", 0)) else {
                return RpcResponse::error(id, INVALID_PARAMS, "address missing or invalid");
            };
            let mut cache = n.rpc_cache.lock().unwrap_or_else(|p| p.into_inner());
            let tree = cache.tree(c);
            match crate::blockchain::state::prove_in(&tree.entries, &tree.levels, &crate::blockchain::state::account_key(&a)) {
                Some(pr) => {
                    let (balance, nonce) = pr.value.as_deref().and_then(crate::blockchain::state::account_value).unwrap_or((0, 0));
                    RpcResponse::success(id, json!({
                        "address": address_to_string(&a), "balance": balance.to_string(), "nonce": nonce,
                        "root": c.state_root.to_hex(), "afterHeight": c.height(), "inBlock": c.height() + 1,
                        "proof": pr,
                    }))
                }
                None => RpcResponse::error(id, NOT_FOUND, "No state entry for this address (balance 0 and nonce 0)"),
            }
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
            None => RpcResponse::error(id, INVALID_PARAMS, "Invalid address (RJ + 64 hex characters; mixed case must match the checksum)"),
        },
        "getBlock" => {
            let h = param(p, "height", 0).and_then(|v| v.as_u64());
            match h.and_then(|h| n.chain.blocks.get(h as usize)) {
                Some(b) => RpcResponse::success(id, serde_json::to_value(b).unwrap_or(Value::Null)),
                None => RpcResponse::error(id, NOT_FOUND, "Block not found"),
            }
        }
        "getLatestBlock" => RpcResponse::success(id, block_summary(n.chain.latest_block())),
        // the transactions of one block with their hashes (watchers, bridges, indexers)
        "getBlockTxs" => {
            let h = param(p, "height", 0).and_then(|v| v.as_u64());
            match h.and_then(|h| n.chain.blocks.get(h as usize)) {
                Some(b) => RpcResponse::success(id, json!({ "height": b.height, "hash": b.hash.to_hex(), "final": b.height <= n.finality.finalized.height,
                    "transactions": b.transactions.iter().map(|t| tx_json(Some(b), t)).collect::<Vec<_>>() })),
                None => RpcResponse::error(id, NOT_FOUND, "Block not found"),
            }
        }
        "getFinality" => {
            let mut v = finality_json(&n);
            v["certificate"] = serde_json::to_value(&n.finality.certificate).unwrap_or(Value::Null);
            v["evidenceVotes"] = serde_json::to_value(&n.finality.evidence).unwrap_or(Value::Null);
            RpcResponse::success(id, v)
        }
        "getVotes" => {
            let from = param(p, "fromEpoch", 0).and_then(|v| v.as_u64()).unwrap_or(0);
            let max = crate::consensus::finality::MAX_VOTES_PER_CALL;
            RpcResponse::success(id, json!({
                "votes": n.finality.votes_since(from, max),
                "certificate": n.finality.certificate,
                "finalized": n.finality.finalized,
            }))
        }
        "submitVotes" => {
            let votes: Option<Vec<crate::consensus::finality::Vote>> = param(p, "votes", 0).and_then(|v| serde_json::from_value(v.clone()).ok());
            match votes {
                Some(v) if v.len() <= crate::consensus::finality::MAX_VOTES_PER_CALL => {
                    let (ok, bad) = n.receive_votes(v, chrono::Utc::now().timestamp_millis());
                    RpcResponse::success(id, json!({ "accepted": ok, "rejected": bad }))
                }
                Some(_) => RpcResponse::error(id, INVALID_PARAMS, "Too many votes in one call"),
                None => RpcResponse::error(id, INVALID_PARAMS, "Expected params.votes (array of signed votes)"),
            }
        }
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
            let c = &n.chain;
            let mut cache = n.rpc_cache.lock().unwrap_or_else(|p| p.into_inner());
            let out: Vec<Value> = cache.index(c).records(kind.as_deref()).take(limit)
                .filter_map(|(bi, ri)| { let b = c.blocks.get(bi as usize)?; Some(record_json(b, b.records.get(ri as usize)?)) }).collect();
            RpcResponse::success(id, json!({ "records": out }))
        }
        "getTransaction" => match parse_hash(param(p, "hash", 0)) {
            Some(h) => match n.chain.get_transaction(&h) {
                Some((b, t)) => RpcResponse::success(id, tx_json(Some(b), t)),
                None => match if n.mempool_contains(&h) { n.mempool_txs.iter().find(|t| t.hash() == h) } else { None } {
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
                if out.len() < limit {
                    let c = &n.chain;
                    let mut cache = n.rpc_cache.lock().unwrap_or_else(|p| p.into_inner());
                    let need = limit - out.len();
                    out.extend(cache.index(c).address_txs(&a).take(need).filter_map(|(bi, ti)| { let b = c.blocks.get(bi as usize)?; Some(tx_json(Some(b), b.transactions.get(ti as usize)?)) }));
                }
                let genesis_alloc: u64 = n.chain.genesis.allocations.iter().filter(|x| x.address == a).map(|x| x.amount).sum();
                RpcResponse::success(id, json!({
                    "address": address_to_string(&a),
                    "balance": n.chain.get_balance(&a).to_string(),
                    "nonce": n.chain.get_nonce(&a),
                    "genesisAllocation": genesis_alloc.to_string(),
                    "locked": n.chain.genesis.locked_at(&a, chrono::Utc::now().timestamp()).to_string(),
                    "vesting": n.chain.genesis.vesting.iter().filter(|v| v.address == a).map(vesting_json).collect::<Vec<_>>(),
                    "isAuthority": n.chain.genesis.authorities.iter().any(|k| public_key_to_address(&k.0) == a),
                    "isFaucet": n.faucet.as_ref().map_or(false, |f| f.address() == a),
                    "multisig": n.chain.x.wallets.get(&a),
                    "stake": n.chain.x.stakes.get(&a),
                    "poolShares": n.chain.x.lp.iter().filter(|((_, o), v)| *o == a && **v > 0).map(|((sym, _), v)| json!({ "symbol": sym, "shares": v.to_string() })).collect::<Vec<_>>(),
                    "tokens": n.chain.token_balances_of(&a).into_iter().map(|(s, amt)| {
                        let t = n.chain.tokens.get(&s);
                        json!({ "symbol": s, "balance": amt.to_string(), "decimals": t.map(|t| t.decimals).unwrap_or(0), "name": t.map(|t| t.name.clone()).unwrap_or_default() })
                    }).collect::<Vec<_>>(),
                    "transactions": out.into_iter().take(limit).collect::<Vec<_>>(),
                }))
            }
            None => RpcResponse::error(id, INVALID_PARAMS, "Invalid address (RJ + 64 hex characters; mixed case must match the checksum)"),
        },
        "getTopAccounts" => {
            let limit = param(p, "limit", 0).and_then(|v| v.as_u64()).unwrap_or(20).clamp(1, 100) as usize;
            let mut cache = n.rpc_cache.lock().unwrap_or_else(|p| p.into_inner());
            let snap = cache.snapshot(&n.chain);
            let total = snap.total_supply.max(1) as f64;
            let list: Vec<Value> = snap.top.iter().take(limit).map(|(a, b)| json!({ "address": address_to_string(a), "balance": b.to_string(), "share": (*b as f64) / total })).collect();
            RpcResponse::success(id, json!({ "accounts": list }))
        }
        "getFaucetInfo" => match &n.faucet {
            Some(f) => {
                let a = f.address();
                RpcResponse::success(id, json!({ "enabled": true, "address": address_to_string(&a), "amount": f.amount.to_string(), "balance": n.chain.get_balance(&a).to_string(), "cooldownSeconds": f.cooldown }))
            }
            None => RpcResponse::success(id, json!({ "enabled": false })),
        },
        "getTokens" => {
            let c = &n.chain;
            let mut cache = n.rpc_cache.lock().unwrap_or_else(|p| p.into_inner());
            let snap = cache.snapshot(c);
            let mut list: Vec<&crate::blockchain::chain::TokenInfo> = c.tokens.values().collect();
            list.sort_by(|a, b| a.created_height.cmp(&b.created_height).then(a.symbol.cmp(&b.symbol)));
            let v: Vec<Value> = list.iter().map(|t| {
                let mut j = serde_json::to_value(t).unwrap_or(Value::Null);
                j["holders"] = json!(snap.holders(&t.symbol).len());
                j
            }).collect();
            RpcResponse::success(id, json!({ "tokens": v }))
        }
        "getPeers" => RpcResponse::success(id, json!({ "peers": n.peer_share })),
        // delegations of an address: as delegator and, if it is a validator, those it received
        "getDelegations" => match parse_address(param(p, "address", 0)) {
            Some(a) => {
                let c = &n.chain;
                let j = |d: &crate::blockchain::ext::Delegation| {
                    let v = c.x.stakes.get(&d.validator);
                    let value = v.filter(|v| v.del_shares > 0).map_or(0, |v| (d.shares as u128 * v.del_tokens as u128 / v.del_shares as u128) as u64);
                    let unb: u64 = v.filter(|v| v.ub_shares > 0).map_or(0, |v| d.unbonding.iter().map(|u| (u.0 as u128 * v.ub_tokens as u128 / v.ub_shares as u128) as u64).sum());
                    json!({ "delegator": address_to_string(&d.delegator), "validator": address_to_string(&d.validator), "shares": d.shares.to_string(),
                        "value": value.to_string(), "unbonding": unb.to_string(), "unbondingEntries": d.unbonding.iter().map(|u| json!({ "shares": u.0.to_string(), "releaseTime": u.1 })).collect::<Vec<_>>(),
                        "commissionBps": v.map(|v| v.commission_at(chrono::Utc::now().timestamp())) })
                };
                let live = |d: &&crate::blockchain::ext::Delegation| d.shares > 0 || !d.unbonding.is_empty();
                let mut given: Vec<_> = c.x.delegations.values().filter(|d| d.delegator == a).filter(live).collect();
                given.sort_by_key(|d| d.validator);
                let mut received: Vec<_> = c.x.delegations.values().filter(|d| d.validator == a).filter(live).collect();
                received.sort_by(|x, y| y.shares.cmp(&x.shares).then(x.delegator.cmp(&y.delegator)));
                let total = received.len();
                received.truncate(200);
                RpcResponse::success(id, json!({
                    "delegations": given.into_iter().map(j).collect::<Vec<_>>(),
                    "received": received.into_iter().map(j).collect::<Vec<_>>(),
                    "receivedCount": total,
                }))
            }
            None => RpcResponse::error(id, INVALID_PARAMS, "Invalid address (RJ + 64 hex characters; mixed case must match the checksum)"),
        },
        // all vesting schedules of the genesis (insider allocations are public)
        "getVesting" => {
            let v = &n.chain.genesis.vesting;
            let now = chrono::Utc::now().timestamp();
            RpcResponse::success(id, json!({
                "schedules": v.iter().map(vesting_json).collect::<Vec<_>>(),
                "total": v.iter().map(|x| x.amount).sum::<u64>().to_string(),
                "locked": v.iter().map(|x| x.locked_at(now)).sum::<u64>().to_string(),
            }))
        }
        "getValidators" => RpcResponse::success(id, json!({
            "validators": validators_json(&n.chain),
            "sets": n.chain.vsets.iter().rev().take(10).map(|(h, s)| json!({ "fromHeight": h, "members": s.len(), "totalWeight": s.total().to_string() })).collect::<Vec<_>>(),
            "staking": n.chain.rules.staking.as_ref().map(|st| json!({ "minStake": st.min_stake.to_string(), "maxValidators": st.max_validators, "unbondingSecs": st.unbonding_secs, "eraBlocks": st.era_blocks, "slashPct": st.slash_pct, "reporterPct": st.reporter_pct, "blockReward": st.block_reward.to_string() })),
            "stakes": stakes_sorted(&n.chain),
            "evidence": n.finality.evidence.len(),
        })),
        "getMultisig" => match parse_address(param(p, "address", 0)) {
            Some(a) => match n.chain.x.wallets.get(&a) {
                Some(w) => {
                    let mut props: Vec<_> = n.chain.x.proposals.values().filter(|p| p.wallet == a).collect();
                    props.sort_by(|x, y| y.created_height.cmp(&x.created_height));
                    RpcResponse::success(id, json!({
                        "wallet": w, "balance": n.chain.get_balance(&a).to_string(),
                        "tokens": n.chain.token_balances_of(&a).into_iter().map(|(s, v)| json!({ "symbol": s, "balance": v.to_string() })).collect::<Vec<_>>(),
                        "proposals": props.into_iter().take(100).collect::<Vec<_>>(),
                    }))
                }
                None => RpcResponse::error(id, NOT_FOUND, "Not a multisig wallet"),
            },
            None => RpcResponse::error(id, INVALID_PARAMS, "address missing or invalid"),
        },
        "getProposal" => {
            let pid = param(p, "id", 0).and_then(|v| v.as_str()).and_then(crate::Hash::from_hex);
            match pid.and_then(|h| n.chain.x.proposals.get(&h)) {
                Some(pr) => RpcResponse::success(id, json!(pr)),
                None => RpcResponse::error(id, NOT_FOUND, "Proposal not found"),
            }
        }
        // governance: rules, parameters in force, proposals (live count while voting);
        // with `address`: its voting weight
        "getGovernance" => {
            use crate::blockchain::gov;
            let c = &n.chain;
            let w = gov::weights(&c.x);
            let mut props: Vec<_> = c.x.gov.values().collect();
            props.sort_by(|a, b| b.created_height.cmp(&a.created_height).then(a.id.cmp(&b.id)));
            let addr = param(p, "address", 0).and_then(|v| parse_address(Some(v)));
            RpcResponse::success(id, json!({
                "enabled": c.rules.staking.as_ref().and_then(|s| s.gov.as_ref()).is_some(),
                "config": c.rules.staking.as_ref().and_then(|s| s.gov.as_ref()),
                "totalStake": gov::total_stake(&c.x).to_string(),
                "params": gov::PARAMS.iter().map(|(name, lo, hi, about)| json!({
                    "name": name, "value": gov::param_value(&c.rules, name).map(|v| v.to_string()),
                    "genesis": gov::param_value(&c.genesis, name).map(|v| v.to_string()),
                    "min": lo.to_string(), "max": hi.to_string(), "about": about })).collect::<Vec<_>>(),
                "proposals": props.into_iter().take(100).map(|pr| gov_json(c, pr, &w)).collect::<Vec<_>>(),
                "votingPower": addr.map(|a| w.get(&a).copied().unwrap_or(0).to_string()),
            }))
        }
        "getGovProposal" => {
            use crate::blockchain::gov;
            let c = &n.chain;
            let pid = param(p, "id", 0).and_then(|v| v.as_str()).and_then(crate::Hash::from_hex);
            match pid.and_then(|h| c.x.gov.get(&h)) {
                Some(pr) => {
                    let w = gov::weights(&c.x);
                    let mut votes: Vec<_> = c.x.gov_votes.iter().filter(|((pid, _), _)| *pid == pr.id)
                        .map(|((_, a), ch)| (w.get(a).copied().unwrap_or(0), *a, *ch)).collect();
                    votes.sort_by(|x, y| y.0.cmp(&x.0).then(x.1.cmp(&y.1)));
                    let count = votes.len();
                    RpcResponse::success(id, json!({
                        "proposal": gov_json(c, pr, &w),
                        "voteCount": count,
                        "votes": votes.into_iter().take(500).map(|(wt, a, ch)| json!({ "voter": address_to_string(&a), "choice": ch, "weight": wt.to_string() })).collect::<Vec<_>>(),
                    }))
                }
                None => RpcResponse::error(id, NOT_FOUND, "Governance proposal not found"),
            }
        }
        "getPools" => {
            let mut v: Vec<_> = n.chain.x.pools.values().collect();
            v.sort_by(|a, b| b.rjc.cmp(&a.rjc));
            RpcResponse::success(id, json!({ "pools": v.into_iter().take(500).map(|p| pool_json(&n.chain, p)).collect::<Vec<_>>() }))
        }
        "getPool" | "quoteSwap" => {
            let sym = param(p, "symbol", 0).and_then(|v| v.as_str()).unwrap_or("").to_uppercase();
            match n.chain.x.pools.get(&sym) {
                Some(pool) => {
                    let mut j = pool_json(&n.chain, pool);
                    // quote: params amountIn (smallest units, string or number) + sellRjc
                    if let Some(ain) = param(p, "amountIn", 1).and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_u64().map(|x| x.to_string()))).and_then(|v| v.parse::<u64>().ok()) {
                        let sell_rjc = param(p, "sellRjc", 2).and_then(|v| v.as_bool()).unwrap_or(true);
                        let (ri, ro) = if sell_rjc { (pool.rjc, pool.token) } else { (pool.token, pool.rjc) };
                        let out = crate::blockchain::ext::swap_out(ain, ri, ro);
                        j["quote"] = json!({ "amountIn": ain.to_string(), "sellRjc": sell_rjc, "amountOut": out.to_string() });
                    }
                    RpcResponse::success(id, j)
                }
                None => RpcResponse::error(id, NOT_FOUND, "No pool for this token"),
            }
        }
        "announce" => {
            // a node tells us its public URL; the network task verifies it before using it
            match param(p, "url", 0).and_then(|v| v.as_str()).and_then(crate::network::discovery::normalize) {
                Some(u) => {
                    if n.announced.len() < 100 && !n.announced.contains(&u) {
                        n.announced.push(u);
                    }
                    RpcResponse::success(id, json!({ "ok": true }))
                }
                None => RpcResponse::error(id, INVALID_PARAMS, "url must be http(s)://host[:port]"),
            }
        }
        "getHtlc" => {
            let hid = param(p, "id", 0).and_then(|v| v.as_str()).and_then(crate::Hash::from_hex);
            match hid.and_then(|h| n.chain.htlcs.get(&h)) {
                Some(h) => RpcResponse::success(id, htlc_json(h, chrono::Utc::now().timestamp())),
                None => RpcResponse::error(id, NOT_FOUND, "HTLC not found"),
            }
        }
        "getHtlcs" => match parse_address(param(p, "address", 0)) {
            Some(a) => {
                let now = chrono::Utc::now().timestamp();
                let list: Vec<Value> = n.chain.htlcs_of(&a).into_iter().take(100).map(|h| htlc_json(h, now)).collect();
                RpcResponse::success(id, json!({ "htlcs": list }))
            }
            None => RpcResponse::error(id, INVALID_PARAMS, "address missing or invalid"),
        },
        "getToken" => {
            let sym = param(p, "symbol", 0).and_then(|v| v.as_str()).unwrap_or("").to_uppercase();
            let c = &n.chain;
            match c.tokens.get(&sym) {
                Some(t) => {
                    let mut cache = n.rpc_cache.lock().unwrap_or_else(|p| p.into_inner());
                    let holders = cache.snapshot(c).holders(&sym);
                    let count = holders.len();
                    let top: Vec<Value> = holders.iter().take(50)
                        .map(|(a, amt)| json!({ "address": address_to_string(&a), "balance": amt.to_string() })).collect();
                    let mut j = serde_json::to_value(t).unwrap_or(Value::Null);
                    j["holders"] = json!(count);
                    j["topHolders"] = json!(top);
                    RpcResponse::success(id, j)
                }
                None => RpcResponse::error(id, INVALID_PARAMS, format!("Unknown token {}", sym)),
            }
        }
        "getTokenBalances" => match parse_address(param(p, "address", 0)) {
            Some(a) => {
                let c = &n.chain;
                let v: Vec<Value> = c.token_balances_of(&a).into_iter().map(|(s, amt)| {
                    let t = c.tokens.get(&s);
                    json!({ "symbol": s, "balance": amt.to_string(), "decimals": t.map(|t| t.decimals).unwrap_or(0), "name": t.map(|t| t.name.clone()).unwrap_or_default() })
                }).collect();
                RpcResponse::success(id, json!({ "tokens": v }))
            }
            None => RpcResponse::error(id, INVALID_PARAMS, "Invalid address (RJ + 64 hex characters; mixed case must match the checksum)"),
        },
        "faucet" => match parse_address(param(p, "address", 0)) {
            Some(a) => match n.faucet_claim(a, chrono::Utc::now().timestamp()) {
                Ok(h) => RpcResponse::success(id, json!({ "txHash": h.to_hex(), "status": "pending" })),
                Err(e) => faucet_error(id, e.to_string()),
            },
            None => RpcResponse::error(id, INVALID_PARAMS, "Invalid address (RJ + 64 hex characters; mixed case must match the checksum)"),
        },
        "getMempool" => RpcResponse::success(id, json!({ "transactions": n.mempool_txs.len(), "records": n.mempool_records.len() })),
        "verifyChain" => {
            // A full replay is expensive and runs under the node lock: compute it at most once per head
            // block, otherwise any client could keep the node busy by calling this repeatedly (DoS).
            // FIX 2026-12-06: a new head alone is not enough – anyone can make blocks (faucet, cheap
            // transfers) and then force a full replay each time. At most one replay per
            // VERIFY_MIN_SECS; in between the last result is returned with its age.
            const VERIFY_MIN_SECS: i64 = 600;
            static VERIFY_CACHE: Mutex<Option<(String, Value, i64)>> = Mutex::new(None);
            let head = n.chain.latest_block().hash.to_hex();
            let now = chrono::Utc::now().timestamp();
            let mut c = VERIFY_CACHE.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((h, v, at)) = c.as_ref() {
                if *h == head || now - *at < VERIFY_MIN_SECS {
                    let mut v = v.clone();
                    v["checkedSecsAgo"] = json!(now - *at);
                    return RpcResponse::success(id, v);
                }
            }
            let v = match n.chain.verify_all() {
                Ok(h) => json!({ "valid": true, "verifiedHeight": h, "headHash": head }),
                Err(e) => json!({ "valid": false, "error": e.to_string() }),
            };
            *c = Some((head, v.clone(), now));
            let mut v = v;
            v["checkedSecsAgo"] = json!(0);
            RpcResponse::success(id, v)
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
        _ => RpcResponse::error(id, METHOD_NOT_FOUND, format!("Method not found: {}", req.method)),
    }
}

/// Prometheus text format (GET /metrics). Only public chain data – the same as getChainInfo.
pub fn metrics_text(n: &Node, rpc_requests: u64, rpc_limited: u64) -> String {
    use std::fmt::Write;
    let c = &n.chain;
    let head = c.latest_block();
    let now = chrono::Utc::now().timestamp_millis();
    let set = c.validators();
    let me = n.public_key();
    let mut o = String::with_capacity(4096);
    let mut g = |name: &str, help: &str, kind: &str, v: String| {
        let _ = writeln!(o, "# HELP rj_{name} {help}\n# TYPE rj_{name} {kind}\nrj_{name} {v}");
    };
    g("block_height", "Height of the newest block", "gauge", head.height.to_string());
    if head.height > 0 {
        g("head_age_seconds", "Seconds since the newest block was produced (blocks are only made when transactions wait)", "gauge", format!("{:.3}", (now - head.timestamp).max(0) as f64 / 1000.0));
    }
    g("finalized_height", "Height of the newest final block", "gauge", n.finality.finalized.height.to_string());
    g("justified_height", "Height of the newest justified checkpoint", "gauge", n.finality.justified.height.to_string());
    g("finality_lag_blocks", "Blocks between the head and the final block", "gauge", head.height.saturating_sub(n.finality.finalized.height).to_string());
    g("finality_evidence", "Stored pairs of conflicting votes", "gauge", n.finality.evidence.len().to_string());
    g("peers", "Known peers", "gauge", n.peers.len().to_string());
    g("mempool_transactions", "Transactions waiting in the mempool", "gauge", n.mempool_txs.len().to_string());
    g("mempool_records", "Records waiting in the mempool", "gauge", n.mempool_records.len().to_string());
    g("transactions", "Transactions in the chain", "gauge", c.tx_index.len().to_string());
    g("accounts", "Accounts with a balance", "gauge", c.balances.len().to_string());
    g("total_supply_rjc", "Total RJC supply", "gauge", format!("{:.8}", c.total_supply() as f64 / 1e8));
    g("tokens", "Tokens created", "gauge", c.tokens.len().to_string());
    g("pools", "DEX pools", "gauge", c.x.pools.len().to_string());
    g("multisig_wallets", "Multisig wallets", "gauge", c.x.wallets.len().to_string());
    g("validators", "Validators in the current set", "gauge", set.len().to_string());
    g("validator_weight_total", "Total weight of the current set (stake in RJC with proof of stake, 1 per validator otherwise)", "gauge",
        if set.pos { format!("{:.8}", set.total() as f64 / 1e8) } else { set.total().to_string() });
    g("is_validator", "1 if this node is in the current validator set", "gauge", (set.contains(me) as u8).to_string());
    g("rpc_requests_total", "RPC requests since start", "counter", rpc_requests.to_string());
    g("rpc_rate_limited_total", "RPC requests refused by the rate limit since start", "counter", rpc_limited.to_string());
    let _ = writeln!(o, "# HELP rj_build_info Version and chain\n# TYPE rj_build_info gauge\nrj_build_info{{version=\"{}\",chain_id=\"{}\",consensus=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION"), prom_label(&c.genesis.chain_id), if set.pos { "pos" } else { "poa" });
    // blocks per validator in the newest 1000 blocks (missed slots show up as a falling share)
    let mut cnt: std::collections::HashMap<&[u8], u64> = set.members.iter().map(|(pk, _)| (pk.0.as_slice(), 0)).collect();
    let mut last: std::collections::HashMap<&[u8], u64> = std::collections::HashMap::new();
    for b in c.blocks.iter().rev().take(1000) {
        if let Some(v) = cnt.get_mut(b.producer.as_slice()) {
            *v += 1;
            last.entry(b.producer.as_slice()).or_insert(b.height);
        }
    }
    let _ = writeln!(o, "# HELP rj_validator_recent_blocks Blocks produced in the newest 1000 blocks\n# TYPE rj_validator_recent_blocks gauge");
    for (pk, _) in &set.members {
        let _ = writeln!(o, "rj_validator_recent_blocks{{validator=\"{}\"}} {}", short(&pk.0), cnt.get(pk.0.as_slice()).copied().unwrap_or(0));
    }
    let _ = writeln!(o, "# HELP rj_validator_weight Weight of each validator in the current set\n# TYPE rj_validator_weight gauge");
    for (pk, w) in &set.members {
        let v = if set.pos { format!("{:.8}", *w as f64 / 1e8) } else { w.to_string() };
        let _ = writeln!(o, "rj_validator_weight{{validator=\"{}\"}} {}", short(&pk.0), v);
    }
    let _ = writeln!(o, "# HELP rj_validator_last_block Height of the newest block of each validator (in the newest 1000)\n# TYPE rj_validator_last_block gauge");
    for (pk, _) in &set.members {
        if let Some(h) = last.get(pk.0.as_slice()) {
            let _ = writeln!(o, "rj_validator_last_block{{validator=\"{}\"}} {}", short(&pk.0), h);
        }
    }
    o
}

/// label value: only safe characters (chain ids are short ASCII names)
fn prom_label(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c)).take(64).collect()
}
