//! State root (rj-testnet-3): one SHA-512 Merkle root over the whole state of the chain, so that
//!   * every node can check after each block that it computed exactly the same state as the
//!     producer (a node with a bug or corrupted data stops at the first different block instead
//!     of silently drifting apart), and
//!   * a light client or a bridge can check one account with a short proof against a block
//!     header, without downloading the chain (`getStateProof`).
//!
//! The state is a sorted list of entries (key → value). Each entry is a leaf
//! `SHA-512(0x00 ‖ len(key) as u32 LE ‖ key ‖ value)`; the leaves, sorted by key, form a Merkle tree
//! built exactly like `block::merkle_root` (inner node = SHA-512(0x01 ‖ left ‖ right), an odd node
//! is paired with itself). Keys start with one byte for the kind of entry:
//!
//! | byte | entry                     | key after the byte          | value (bincode)                     |
//! |------|---------------------------|-----------------------------|-------------------------------------|
//! | 0x01 | account                   | address (32)                | (balance u64, nonce u64)            |
//! | 0x02 | token                     | symbol                      | TokenInfo                           |
//! | 0x03 | token balance             | symbol ‖ 0x00 ‖ address     | amount u64                          |
//! | 0x04 | hash time lock            | id (64)                     | Htlc                                |
//! | 0x10 | multisig wallet           | address                     | MsigWallet                          |
//! | 0x11 | multisig proposal         | id                          | Proposal                            |
//! | 0x12 | DEX pool                  | symbol                      | Pool                                |
//! | 0x13 | pool shares               | symbol ‖ 0x00 ‖ address     | shares u64                          |
//! | 0x14 | stake                     | address                     | StakeInfo                           |
//! | 0x15 | delegation                | delegator ‖ validator       | Delegation                          |
//! | 0x16 | name reference            | address ‖ name              | hash                                |
//! | 0x17 | governance proposal       | id                          | GovProposal                         |
//! | 0x18 | governance vote           | proposal id ‖ voter         | choice                              |
//! | 0x19 | open governance proposals | –                           | u32                                 |
//! | 0x20 | rules in force            | –                           | GenesisConfig::hash()               |
//! | 0x21 | next validator set        | –                           | ValidatorSet                        |
//! | 0x22 | RANDAO mix                | –                           | hash                                |
//!
//! Empty entries (account with balance 0 and nonce 0, token balance 0, pool shares 0) are left
//! out, so "missing" and "zero" give the same root.
//!
//! The root is recomputed from scratch after every block. That costs O(size of the state) per
//! block – fine for the test networks; before mainnet it becomes incremental (only changed leaves
//! are rehashed), which does not change the root.
use super::block::merkle_root;
use super::chain::Blockchain;
use crate::crypto::hash_sha512;
use crate::{Address, Hash};
use serde::Serialize;

pub const K_ACCOUNT: u8 = 0x01;

fn leaf_hash(key: &[u8], value: &[u8]) -> Hash {
    let mut d = Vec::with_capacity(1 + 4 + key.len() + value.len());
    d.push(0u8);
    d.extend_from_slice(&(key.len() as u32).to_le_bytes());
    d.extend_from_slice(key);
    d.extend_from_slice(value);
    hash_sha512(&d)
}

fn enc<T: Serialize + ?Sized>(v: &T) -> Vec<u8> {
    bincode::serialize(v).expect("state entry to bincode")
}

fn key(kind: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut k = vec![kind];
    for p in parts {
        k.extend_from_slice(p);
    }
    k
}

/// Key of an account entry
pub fn account_key(a: &Address) -> Vec<u8> {
    key(K_ACCOUNT, &[a])
}

/// All entries of the state as (key, value), sorted by key
pub fn entries(c: &Blockchain) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut e: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(c.balances.len() + c.token_balances.len() + 64);
    let mut accts: Vec<&Address> = c.balances.keys().chain(c.nonces.keys()).collect();
    accts.sort();
    accts.dedup();
    for a in accts {
        let (b, n) = (c.get_balance(a), c.get_nonce(a));
        if b != 0 || n != 0 {
            e.push((account_key(a), enc(&(b, n))));
        }
    }
    for (s, t) in &c.tokens {
        e.push((key(0x02, &[s.as_bytes()]), enc(t)));
    }
    for ((s, a), v) in &c.token_balances {
        if *v != 0 {
            e.push((key(0x03, &[s.as_bytes(), &[0], a]), enc(v)));
        }
    }
    for (id, h) in &c.htlcs {
        e.push((key(0x04, &[id.as_bytes()]), enc(h)));
    }
    let x = &c.x;
    for (a, w) in &x.wallets {
        e.push((key(0x10, &[a]), enc(w)));
    }
    for (id, p) in &x.proposals {
        e.push((key(0x11, &[id.as_bytes()]), enc(p)));
    }
    for (s, p) in &x.pools {
        e.push((key(0x12, &[s.as_bytes()]), enc(p)));
    }
    for ((s, a), v) in &x.lp {
        if *v != 0 {
            e.push((key(0x13, &[s.as_bytes(), &[0], a]), enc(v)));
        }
    }
    for (a, st) in &x.stakes {
        e.push((key(0x14, &[a]), enc(st)));
    }
    for ((d, v), del) in &x.delegations {
        e.push((key(0x15, &[d, v]), enc(del)));
    }
    for ((a, name), h) in &x.refs {
        e.push((key(0x16, &[a, name.as_bytes()]), enc(h)));
    }
    for (id, p) in &x.gov {
        e.push((key(0x17, &[id.as_bytes()]), enc(p)));
    }
    for ((id, voter), ch) in &x.gov_votes {
        e.push((key(0x18, &[id.as_bytes(), voter]), enc(ch)));
    }
    if let Some(n) = x.gov_open {
        e.push((vec![0x19], enc(&n)));
    }
    e.push((vec![0x20], enc(&c.rules.hash())));
    e.push((vec![0x21], enc(c.validators_at(c.height() + 1))));
    if let Some(m) = c.mixes.last() {
        e.push((vec![0x22], enc(m)));
    }
    e.sort_by(|a, b| a.0.cmp(&b.0));
    e
}

fn leaves(e: &[(Vec<u8>, Vec<u8>)]) -> Vec<Hash> {
    use rayon::prelude::*;
    e.par_iter().map(|(k, v)| leaf_hash(k, v)).collect()
}

/// Root of the current state (after the chain's last block)
pub fn root(c: &Blockchain) -> Hash {
    merkle_root(leaves(&entries(c)))
}

/// Proof that one entry is part of a state root
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Proof {
    #[serde(with = "crate::hexbytes")]
    pub key: Vec<u8>,
    /// bincode value of the entry
    #[serde(with = "opt_hex")]
    pub value: Option<Vec<u8>>,
    pub index: u64,
    pub leaves: u64,
    /// sibling hashes from the leaf up to the root
    pub path: Vec<Hash>,
}

mod opt_hex {
    use serde::Serializer;
    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(b) => s.serialize_some(&hex::encode(b)),
            None => s.serialize_none(),
        }
    }
}

/// Sorted state entries and every level of their Merkle tree (level 0 = leaves, last = root).
/// Built once per block by the RPC cache, so proofs need no rehashing (`prove_in`).
pub fn tree(c: &Blockchain) -> (Vec<(Vec<u8>, Vec<u8>)>, Vec<Vec<Hash>>) {
    let e = entries(c);
    let mut levels = vec![leaves(&e)];
    while levels.last().map_or(0, |l| l.len()) > 1 {
        let l = levels.last().expect("non-empty");
        let next: Vec<Hash> = l.chunks(2).map(|ch| inner(&ch[0], ch.get(1).unwrap_or(&ch[0]))).collect();
        levels.push(next);
    }
    (e, levels)
}

/// Same proof as `prove`, from a tree built by `tree`
pub fn prove_in(entries: &[(Vec<u8>, Vec<u8>)], levels: &[Vec<Hash>], k: &[u8]) -> Option<Proof> {
    let i = entries.binary_search_by(|x| x.0.as_slice().cmp(k)).ok()?;
    let mut path = Vec::new();
    let mut idx = i;
    for l in levels.iter().take(levels.len().saturating_sub(1)) {
        path.push(if idx % 2 == 0 { *l.get(idx + 1).unwrap_or(&l[idx]) } else { l[idx - 1] });
        idx /= 2;
    }
    Some(Proof { key: k.to_vec(), value: Some(entries[i].1.clone()), index: i as u64, leaves: entries.len() as u64, path })
}

/// Sibling hashes for leaf `index` (same pairing as merkle_root: an odd last node pairs with itself)
fn path(mut level: Vec<Hash>, mut index: usize) -> Vec<Hash> {
    let mut out = Vec::new();
    while level.len() > 1 {
        let sib = if index % 2 == 0 { *level.get(index + 1).unwrap_or(&level[index]) } else { level[index - 1] };
        out.push(sib);
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for ch in level.chunks(2) {
            next.push(inner(&ch[0], ch.get(1).unwrap_or(&ch[0])));
        }
        level = next;
        index /= 2;
    }
    out
}

fn inner(l: &Hash, r: &Hash) -> Hash {
    let mut d = Vec::with_capacity(129);
    d.push(1u8);
    d.extend_from_slice(l.as_bytes());
    d.extend_from_slice(r.as_bytes());
    hash_sha512(&d)
}

/// Proof for one key against the current root (None if the key is not in the state – an
/// account that never received anything has no entry)
pub fn prove(c: &Blockchain, k: &[u8]) -> Option<Proof> {
    let e = entries(c);
    let lv = leaves(&e);
    match e.binary_search_by(|x| x.0.as_slice().cmp(k)) {
        Ok(i) => Some(Proof { key: k.to_vec(), value: Some(e[i].1.clone()), index: i as u64, leaves: lv.len() as u64, path: path(lv, i) }),
        Err(_) => None,
    }
}

/// Checks a proof of presence against a root
pub fn verify(root: &Hash, p: &Proof) -> bool {
    let Some(v) = &p.value else { return false };
    if p.index >= p.leaves || p.path.len() > 64 {
        return false;
    }
    // the path length is fixed by the number of leaves
    let (mut n, mut depth) = (p.leaves, 0usize);
    while n > 1 {
        n = n.div_ceil(2);
        depth += 1;
    }
    if p.path.len() != depth {
        return false;
    }
    let (mut h, mut i, mut width) = (leaf_hash(&p.key, v), p.index, p.leaves);
    for sib in &p.path {
        // the last node of an odd level pairs with itself
        let last_odd = i % 2 == 0 && i + 1 == width;
        if last_odd && *sib != h {
            return false;
        }
        h = if i % 2 == 0 { inner(&h, sib) } else { inner(sib, &h) };
        i /= 2;
        width = width.div_ceil(2);
    }
    h == *root
}

/// Decodes the value of an account entry: (balance, nonce)
pub fn account_value(v: &[u8]) -> Option<(u64, u64)> {
    bincode::deserialize(v).ok()
}
