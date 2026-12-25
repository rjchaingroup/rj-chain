//! Indexes and caches for the public read calls (M2 of the DeepSeek review).
//!
//! Before 0.7.4, getAddressTxs and getRecords walked the whole chain backwards and getStateProof,
//! getTopAccounts and the token holder counts went over the whole state, on every call and while
//! the node lock was held. A client could keep the lock busy (and slow down consensus) with cheap
//! requests, more so the longer the chain grows.
//!
//! The state only changes with blocks, so everything here is tied to the chain tip (number of
//! blocks + hash of the last one): results for the same tip are reused, a new block extends the
//! indexes, and a tip that no longer continues the indexed chain (fork switch) rebuilds them.

use crate::blockchain::{Block, Blockchain};
use crate::{Address, Hash};
use std::collections::HashMap;

/// Identifies the state a cached result belongs to
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Tip {
    pub len: usize,
    pub hash: Option<Hash>,
}

impl Tip {
    pub fn of(c: &Blockchain) -> Tip {
        Tip { len: c.blocks.len(), hash: c.blocks.last().map(|b| b.hash) }
    }
}

/// Position of a transaction or record: (block index = height, index inside the block)
type Pos = (u32, u32);

/// Transactions per address and records per kind, in chain order
#[derive(Default)]
pub struct ChainIndex {
    tip: Option<Tip>,
    by_addr: HashMap<Address, Vec<Pos>>,
    records: Vec<Pos>,
    by_kind: HashMap<String, Vec<Pos>>,
    /// full rebuilds (tests)
    pub rebuilds: u64,
}

impl ChainIndex {
    /// Bring the index up to the chain's tip
    pub fn sync(&mut self, blocks: &[Block]) {
        let continues = match self.tip {
            Some(t) => t.len <= blocks.len() && (t.len == 0 || Some(blocks[t.len - 1].hash) == t.hash),
            None => false,
        };
        let from = if continues {
            self.tip.map_or(0, |t| t.len)
        } else {
            self.by_addr.clear();
            self.records.clear();
            self.by_kind.clear();
            self.rebuilds += 1;
            0
        };
        for (bi, b) in blocks.iter().enumerate().skip(from) {
            for (ti, t) in b.transactions.iter().enumerate() {
                let pos = (bi as u32, ti as u32);
                self.by_addr.entry(t.from).or_default().push(pos);
                if t.to != t.from {
                    self.by_addr.entry(t.to).or_default().push(pos);
                }
            }
            for (ri, r) in b.records.iter().enumerate() {
                let pos = (bi as u32, ri as u32);
                self.records.push(pos);
                self.by_kind.entry(r.kind.clone()).or_default().push(pos);
            }
        }
        self.tip = Some(Tip { len: blocks.len(), hash: blocks.last().map(|b| b.hash) });
    }

    /// Transactions of an address, newest first
    pub fn address_txs(&self, a: &Address) -> impl Iterator<Item = Pos> + '_ {
        self.by_addr.get(a).into_iter().flat_map(|v| v.iter().rev().copied())
    }

    /// Records (of one kind or all), newest first
    pub fn records(&self, kind: Option<&str>) -> impl Iterator<Item = Pos> + '_ {
        let v = match kind {
            Some(k) => self.by_kind.get(k).map(|v| v.as_slice()).unwrap_or(&[]),
            None => self.records.as_slice(),
        };
        v.iter().rev().copied()
    }
}

/// Merkle tree of the state (all levels), for proofs without rehashing the state each time
pub struct StateTree {
    pub tip: Tip,
    pub entries: Vec<(Vec<u8>, Vec<u8>)>,
    pub levels: Vec<Vec<Hash>>,
}

/// State-derived lists, computed once per tip
pub struct Snapshot {
    pub tip: Tip,
    pub total_supply: u64,
    /// accounts with a balance, largest first (at most TOP_MAX)
    pub top: Vec<(Address, u64)>,
    /// per token: holders with a balance, largest first
    pub token_holders: HashMap<String, Vec<(Address, u64)>>,
}

/// Most accounts kept for getTopAccounts (its limit is 1..100)
pub const TOP_MAX: usize = 100;

impl Snapshot {
    pub fn build(c: &Blockchain) -> Snapshot {
        let mut top: Vec<(Address, u64)> = c.balances.iter().filter(|(_, b)| **b > 0).map(|(a, b)| (*a, *b)).collect();
        top.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(&y.0)));
        top.truncate(TOP_MAX);
        let mut token_holders: HashMap<String, Vec<(Address, u64)>> = HashMap::new();
        for ((s, a), amt) in c.token_balances.iter() {
            if *amt > 0 {
                token_holders.entry(s.clone()).or_default().push((*a, *amt));
            }
        }
        for v in token_holders.values_mut() {
            v.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(&y.0)));
        }
        Snapshot { tip: Tip::of(c), total_supply: c.total_supply(), top, token_holders }
    }

    pub fn holders(&self, symbol: &str) -> &[(Address, u64)] {
        self.token_holders.get(symbol).map(|v| v.as_slice()).unwrap_or(&[])
    }
}

#[derive(Default)]
pub struct RpcCache {
    pub index: ChainIndex,
    pub tree: Option<StateTree>,
    pub snapshot: Option<Snapshot>,
}

impl RpcCache {
    pub fn index(&mut self, c: &Blockchain) -> &ChainIndex {
        self.index.sync(&c.blocks);
        &self.index
    }

    pub fn snapshot(&mut self, c: &Blockchain) -> &Snapshot {
        let tip = Tip::of(c);
        if self.snapshot.as_ref().is_none_or(|s| s.tip != tip) {
            self.snapshot = Some(Snapshot::build(c));
        }
        self.snapshot.as_ref().expect("just built")
    }

    pub fn tree(&mut self, c: &Blockchain) -> &StateTree {
        let tip = Tip::of(c);
        if self.tree.as_ref().is_none_or(|t| t.tip != tip) {
            let (entries, levels) = crate::blockchain::state::tree(c);
            self.tree = Some(StateTree { tip, entries, levels });
        }
        self.tree.as_ref().expect("just built")
    }
}
