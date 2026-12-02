//! BFT finality on top of proof-of-authority block production (Casper-FFG style).
//!
//! Blocks are still produced slot by slot (the chain keeps running even when validators are
//! offline). On top of that, every validator signs one **vote** per epoch (ML-DSA):
//!
//!   vote = (source checkpoint → target checkpoint),  checkpoint = (block height, block hash, epoch)
//!
//! - target = the newest block of the voter's chain produced before the epoch started
//! - source = the newest *justified* checkpoint on the voter's chain
//! - A checkpoint is **justified** when ≥ 2/3 of the validators voted for the same link from a
//!   justified source (the genesis block is justified).
//! - A justified checkpoint S is **final** when ≥ 2/3 voted the link S → T with T in the very next
//!   epoch. A final block is never reverted: no fork choice, sync or push may replace it.
//!
//! An honest validator never casts two votes for the same target epoch and never casts a vote that
//! surrounds (or is surrounded by) one of its earlier votes. Two conflicting final blocks are
//! therefore only possible if ≥ 1/3 of the validators broke one of these rules – and their two
//! signed votes prove it (kept as `evidence`). With 4 validators one may fail or cheat; with 3,
//! finality continues when one is offline but needs all of them to be honest.
//!
//! Votes are exchanged between nodes (submitVotes / getVotes) and are not part of the blocks,
//! so block format and block hashes are unchanged.
use crate::blockchain::genesis::ValidatorSet;
use crate::blockchain::{Blockchain, GenesisConfig};
use crate::crypto::{verify_signature, KeyPair};
use crate::{Hash, RJError, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

/// An epoch lasts one slot, but at least this many seconds (votes need time to travel)
pub const MIN_EPOCH_SECS: u64 = 2;
/// A validator votes this far (percent) into the epoch, so the latest block and the previous
/// epoch's votes have arrived
pub const VOTE_DELAY_PCT: i64 = 40;
/// Votes older than this many epochs are dropped from the pool
pub const VOTE_WINDOW_EPOCHS: u64 = 512;
pub const MAX_EVIDENCE: usize = 100;
/// Most votes per submitVotes / getVotes call
pub const MAX_VOTES_PER_CALL: usize = 512;

pub fn epoch_ms(g: &GenesisConfig) -> i64 {
    (g.block_time.max(MIN_EPOCH_SECS) * 1000) as i64
}
pub fn epoch_at(g: &GenesisConfig, now_ms: i64) -> u64 {
    ((now_ms - g.timestamp * 1000).max(0) / epoch_ms(g)) as u64
}
pub fn epoch_start_ms(g: &GenesisConfig, e: u64) -> i64 {
    g.timestamp * 1000 + e as i64 * epoch_ms(g)
}
/// At least 2/3 of the validators (rounded up)
pub fn quorum(validators: usize) -> usize {
    ((2 * validators + 2) / 3).max(1)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct Checkpoint {
    pub height: u64,
    pub hash: Hash,
    pub epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Vote {
    pub source: Checkpoint,
    pub target: Checkpoint,
    /// public key of the validator
    #[serde(with = "crate::hexbytes")]
    pub validator: Vec<u8>,
    #[serde(with = "crate::hexbytes")]
    pub signature: Vec<u8>,
}

pub fn vote_signing_data(genesis: &Hash, s: &Checkpoint, t: &Checkpoint) -> Vec<u8> {
    let mut d = b"RJ-VOTE-v1".to_vec();
    d.extend_from_slice(genesis.as_bytes());
    for c in [s, t] {
        d.extend_from_slice(&c.epoch.to_le_bytes());
        d.extend_from_slice(&c.height.to_le_bytes());
        d.extend_from_slice(c.hash.as_bytes());
    }
    d
}

impl Vote {
    pub fn sign(key: &KeyPair, genesis: &Hash, source: Checkpoint, target: Checkpoint) -> Result<Vote> {
        let signature = key.sign(&vote_signing_data(genesis, &source, &target))?;
        Ok(Vote { source, target, validator: key.public_key.clone(), signature })
    }

    /// `is_validator` = is this key a (recent) validator
    pub fn verify(&self, genesis: &Hash, is_validator: impl Fn(&[u8]) -> bool) -> Result<()> {
        if self.target.epoch <= self.source.epoch || self.target.height < self.source.height {
            return Err(RJError::ConsensusError("Vote target must be newer than its source".into()));
        }
        if !is_validator(&self.validator) {
            return Err(RJError::ConsensusError("Vote from a key that is not a validator".into()));
        }
        if !verify_signature(&vote_signing_data(genesis, &self.source, &self.target), &self.signature, &self.validator)? {
            return Err(RJError::ConsensusError("Invalid vote signature".into()));
        }
        Ok(())
    }

    fn link(&self) -> (Checkpoint, Checkpoint) {
        (self.source, self.target)
    }
}

/// The two slashing conditions: two different votes for the same target epoch, or one vote
/// surrounding the other
pub fn is_slashable(a: &Vote, b: &Vote) -> bool {
    if a.validator != b.validator || a.link() == b.link() {
        return false;
    }
    let surrounds = |x: &Vote, y: &Vote| x.source.epoch < y.source.epoch && y.target.epoch < x.target.epoch;
    a.target.epoch == b.target.epoch || surrounds(a, b) || surrounds(b, a)
}

#[derive(Serialize, Deserialize, Default)]
struct Saved {
    finalized: Option<Checkpoint>,
    justified: Vec<Checkpoint>,
    certificate: Vec<Vote>,
    last_vote: Option<Vote>,
}

pub struct Finality {
    genesis_hash: Hash,
    pub quorum: usize,
    pub validators: usize,
    /// target epoch → validator → vote
    pool: BTreeMap<u64, HashMap<Vec<u8>, Vote>>,
    /// justified checkpoints (on any chain), pruned below the finalized epoch
    justified_set: HashSet<Checkpoint>,
    /// source → votes of a quorum link to the next epoch (source becomes final once on our chain)
    final_links: HashMap<Checkpoint, Vec<Vote>>,
    /// newest final checkpoint – never reverted
    pub finalized: Checkpoint,
    /// votes that made `finalized` final (lets other nodes check it)
    pub certificate: Vec<Vote>,
    /// newest justified checkpoint on our chain
    pub justified: Checkpoint,
    /// our own newest vote (validators only) – kept on disk so a restart cannot double-vote
    pub last_vote: Option<Vote>,
    /// pairs of conflicting signed votes (proof of a misbehaving validator)
    pub evidence: Vec<(Vote, Vote)>,
    path: Option<PathBuf>,
    /// copy of the chain's validator sets (Blockchain::vsets), updated by refresh()
    sets: Vec<(u64, ValidatorSet)>,
    /// our chain height when the sets were copied: with proof of stake, the set for a height above
    /// it is not known yet – votes for such links are not counted (a node that is still syncing
    /// would otherwise weigh them with an outdated set and justify a wrong checkpoint)
    known_height: u64,
}

impl Finality {
    /// `path` = finality.json in the data folder (None: in memory only)
    pub fn load(chain: &Blockchain, path: Option<PathBuf>) -> Result<Self> {
        let g0 = Checkpoint { height: 0, hash: chain.blocks[0].hash, epoch: 0 };
        let mut f = Finality {
            genesis_hash: g0.hash,
            quorum: quorum(chain.validators().len()),
            validators: chain.validators().len(),
            pool: BTreeMap::new(),
            justified_set: [g0].into_iter().collect(),
            final_links: HashMap::new(),
            finalized: g0,
            certificate: vec![],
            justified: g0,
            last_vote: None,
            evidence: vec![],
            path,
            sets: chain.vsets.clone(),
            known_height: chain.height(),
        };
        if let Some(p) = f.path.clone().filter(|p| p.exists()) {
            let s: Saved = serde_json::from_str(&std::fs::read_to_string(&p).map_err(|e| RJError::StorageError(e.to_string()))?)
                .map_err(|e| RJError::StorageError(format!("{}: {}", p.display(), e)))?;
            if let Some(fin) = s.finalized {
                f.finalized = fin;
                f.justified_set.insert(fin);
            }
            // PoS: justification depends on the validator sets – recompute it from votes instead
            // of trusting an old file
            if chain.genesis.staking.is_none() {
                f.justified_set.extend(s.justified);
            }
            f.certificate = s.certificate;
            f.last_vote = s.last_vote;
            f.prune();
        }
        f.refresh(chain);
        Ok(f)
    }

    fn save(&self) -> Result<()> {
        let Some(p) = &self.path else { return Ok(()) };
        let s = Saved {
            finalized: Some(self.finalized),
            justified: self.justified_set.iter().copied().collect(),
            certificate: self.certificate.clone(),
            last_vote: self.last_vote.clone(),
        };
        let tmp = p.with_extension("json.tmp");
        let io = |e: std::io::Error| RJError::StorageError(format!("{}: {}", p.display(), e));
        {
            use std::io::Write;
            let mut file = std::fs::File::create(&tmp).map_err(io)?;
            file.write_all(serde_json::to_string(&s).unwrap_or_default().as_bytes()).map_err(io)?;
            file.sync_all().map_err(io)?;
        }
        std::fs::rename(&tmp, p).map_err(io)
    }

    fn set_for(&self, height: u64) -> &ValidatorSet {
        let i = self.sets.partition_point(|(h, _)| *h <= height);
        &self.sets[i.saturating_sub(1)].1
    }
    /// member of the current or the previous validator set
    fn is_member(&self, pk: &[u8]) -> bool {
        self.sets.iter().rev().take(2).any(|(_, s)| s.contains(pk))
    }
    /// Votes for a link from `s` are weighed with the set that verifies the block after `s`
    fn has_quorum<'a>(&self, s: &Checkpoint, voters: impl Iterator<Item = &'a [u8]>) -> bool {
        let set = self.set_for(s.height + 1);
        if set.pos && s.height > self.known_height {
            return false;
        }
        let mut seen: Vec<&[u8]> = Vec::new();
        let mut w = 0u64;
        for v in voters {
            if !seen.contains(&v) {
                seen.push(v);
                w += set.weight(v);
            }
        }
        set.is_quorum(w)
    }
    fn sync_sets(&mut self, chain: &Blockchain) {
        let grown = chain.height() > self.known_height;
        self.known_height = chain.height();
        if self.sets != chain.vsets {
            self.sets = chain.vsets.clone();
            self.validators = chain.validators().len();
            self.quorum = quorum(self.validators);
            // weights changed: everything justified with the old weights is judged again
            let fin = self.finalized;
            self.justified_set.retain(|c| *c == fin || c.height == 0);
            self.final_links.clear();
            self.recompute();
        } else if grown && chain.genesis.staking.is_some() {
            self.recompute(); // links that were above our height can count now
        }
    }

    fn prune(&mut self) {
        let fe = self.finalized.epoch;
        self.justified_set.retain(|c| c.epoch >= fe);
        self.final_links.retain(|c, _| c.epoch >= fe);
        self.pool.retain(|e, _| *e > fe);
    }

    /// Drop votes that are too old to matter
    pub fn prune_window(&mut self, now_epoch: u64) {
        self.pool.retain(|e, _| e + VOTE_WINDOW_EPOCHS >= now_epoch);
    }

    pub fn is_justified(&self, c: &Checkpoint) -> bool {
        self.justified_set.contains(c)
    }

    /// Newest epoch in which this block was justified (None: not justified)
    pub fn justified_epoch_of(&self, height: u64, hash: &Hash) -> Option<u64> {
        self.justified_set.iter().filter(|c| c.height == height && c.hash == *hash).map(|c| c.epoch).max()
    }

    /// Number of votes in the pool
    pub fn pool_len(&self) -> usize {
        self.pool.values().map(|m| m.len()).sum()
    }

    /// Votes with target epoch ≥ `from_epoch` (oldest first, at most `limit`)
    pub fn votes_since(&self, from_epoch: u64, limit: usize) -> Vec<Vote> {
        self.pool.range(from_epoch..).flat_map(|(_, m)| m.values().cloned()).take(limit).collect()
    }

    /// Adds a vote from the network. Ok(true) = new and valid, Ok(false) = known or too old to matter.
    pub fn add_vote(&mut self, v: Vote, g: &GenesisConfig, now_ms: i64) -> Result<bool> {
        let now_e = epoch_at(g, now_ms);
        if v.target.epoch > now_e + 1 {
            return Err(RJError::ConsensusError("Vote for a future epoch".into()));
        }
        if v.target.epoch <= self.finalized.epoch || v.target.epoch + VOTE_WINDOW_EPOCHS < now_e {
            return Ok(false);
        }
        if let Some(old) = self.pool.get(&v.target.epoch).and_then(|m| m.get(&v.validator)) {
            if old.link() == v.link() {
                return Ok(false); // same vote (signatures are randomised, so compare the content)
            }
        }
        v.verify(&self.genesis_hash, |pk| self.is_member(pk))?;
        let other = self.pool.values().filter_map(|m| m.get(&v.validator)).find(|o| is_slashable(o, &v)).cloned();
        if let Some(o) = other {
            if self.evidence.len() < MAX_EVIDENCE && !self.evidence.iter().any(|(a, b)| (a.link(), b.link()) == (o.link(), v.link())) {
                eprintln!("🚨 Validator {} signed conflicting votes (epochs {}→{} and {}→{}) – proof kept",
                    crate::crypto::address_to_string(&crate::crypto::public_key_to_address(&v.validator)),
                    o.source.epoch, o.target.epoch, v.source.epoch, v.target.epoch);
                self.evidence.push((o, v));
            }
            return Err(RJError::ConsensusError("Conflicting vote (double or surround vote)".into()));
        }
        self.pool.entry(v.target.epoch).or_default().insert(v.validator.clone(), v);
        self.recompute();
        Ok(true)
    }

    /// A finality certificate (quorum of votes for one link S → S+1) proves S final regardless of its
    /// age. Old single votes are dropped by the window above (memory bound); certificates are bounded
    /// by the validator count, so a node that joins long after the last block can still verify
    /// finality. Returns true if the certificate was new and valid.
    pub fn add_certificate(&mut self, votes: &[Vote], g: &GenesisConfig, now_ms: i64) -> bool {
        let Some(first) = votes.first() else { return false };
        let (s, t) = first.link();
        if t.epoch != s.epoch + 1 || s.epoch <= self.finalized.epoch || t.epoch > epoch_at(g, now_ms) + 1
            || self.final_links.contains_key(&s) || votes.len() > self.set_for(s.height + 1).len() {
            return false;
        }
        let mut seen: Vec<&[u8]> = Vec::new();
        for v in votes {
            if v.link() != (s, t) || seen.contains(&v.validator.as_slice()) || v.verify(&self.genesis_hash, |pk| self.is_member(pk)).is_err() {
                return false;
            }
            seen.push(v.validator.as_slice());
        }
        if !self.has_quorum(&s, seen.iter().copied()) {
            return false;
        }
        self.justified_set.insert(s);
        self.justified_set.insert(t);
        self.final_links.insert(s, votes.to_vec());
        true
    }

    /// Justification from the vote pool (independent of any particular chain)
    fn recompute(&mut self) {
        let mut links: HashMap<(Checkpoint, Checkpoint), Vec<&Vote>> = HashMap::new();
        for m in self.pool.values() {
            for v in m.values() {
                links.entry(v.link()).or_default().push(v);
            }
        }
        let links: Vec<_> = links.into_iter().filter(|((s, _), vs)| self.has_quorum(s, vs.iter().map(|v| v.validator.as_slice()))).collect();
        loop {
            let mut changed = false;
            for ((s, t), vs) in &links {
                let consecutive = t.epoch == s.epoch + 1;
                // a quorum link to the next epoch also proves its source: honest validators only
                // vote from a justified source (lets a node that missed old votes catch up)
                if consecutive {
                    changed |= self.justified_set.insert(*s);
                    self.final_links.entry(*s).or_insert_with(|| vs.iter().map(|v| (*v).clone()).collect());
                }
                if self.justified_set.contains(s) {
                    changed |= self.justified_set.insert(*t);
                }
            }
            if !changed {
                break;
            }
        }
    }

    fn on_chain(chain: &Blockchain, c: &Checkpoint) -> bool {
        chain.blocks.get(c.height as usize).map_or(false, |b| b.hash == c.hash)
    }

    /// Updates finalized/justified for our (possibly changed) chain. Returns a log line when a
    /// new block became final.
    pub fn refresh(&mut self, chain: &Blockchain) -> Option<String> {
        self.sync_sets(chain);
        let fin = self.finalized;
        let best = self.final_links.keys()
            .filter(|s| s.epoch > fin.epoch && s.height >= fin.height && Self::on_chain(chain, s))
            .max_by_key(|s| s.epoch).copied();
        let mut msg = None;
        if let Some(s) = best {
            self.certificate = self.final_links.get(&s).cloned().unwrap_or_default();
            self.finalized = s;
            self.prune();
            if let Err(e) = self.save() {
                eprintln!("❌ Could not save finality: {}", e);
            }
            if s.height > fin.height {
                msg = Some(format!("✅ Final up to block {} ({}…)", s.height, &s.hash.to_hex()[..16]));
            }
        }
        self.justified = self.justified_set.iter()
            .filter(|c| Self::on_chain(chain, c))
            .max_by_key(|c| (c.epoch, c.height)).copied()
            .unwrap_or(self.finalized);
        msg
    }

    /// Fork choice score of a chain: None if it conflicts with our final block, otherwise the
    /// epoch of the newest justified checkpoint it contains (higher wins before length).
    pub fn score(&self, chain: &Blockchain) -> Option<u64> {
        if chain.blocks.get(self.finalized.height as usize).map_or(false, |b| b.hash != self.finalized.hash) {
            return None;
        }
        Some(self.justified_set.iter().filter(|c| Self::on_chain(chain, c)).map(|c| c.epoch).max().unwrap_or(0))
    }

    /// Our vote for the current epoch, if it is time and there is something to finalize.
    /// The vote is saved to disk before it is returned.
    pub fn make_vote(&mut self, chain: &Blockchain, key: &KeyPair, now_ms: i64) -> Result<Option<Vote>> {
        let g = &chain.genesis;
        self.sync_sets(chain);
        if !chain.validators().contains(&key.public_key) {
            return Ok(None);
        }
        let e = epoch_at(g, now_ms);
        let start = epoch_start_ms(g, e);
        if e == 0 || now_ms < start + epoch_ms(g) * VOTE_DELAY_PCT / 100 {
            return Ok(None);
        }
        if self.last_vote.as_ref().map_or(false, |l| l.target.epoch >= e) {
            return Ok(None);
        }
        // target: newest block made before this epoch began
        let mut i = chain.height() as usize;
        while i > 0 && chain.blocks[i].timestamp * 1000 >= start {
            i -= 1;
        }
        if (i as u64) <= self.finalized.height {
            return Ok(None); // nothing new to finalize
        }
        let target = Checkpoint { height: i as u64, hash: chain.blocks[i].hash, epoch: e };
        let Some(source) = self.justified_set.iter()
            .filter(|c| c.height <= target.height && c.epoch < e && Self::on_chain(chain, c))
            .max_by_key(|c| (c.epoch, c.height)).copied() else { return Ok(None) };
        // never surround our own earlier vote: sources only move forward
        if self.last_vote.as_ref().map_or(false, |l| source.epoch < l.source.epoch) {
            return Ok(None);
        }
        let v = Vote::sign(key, &self.genesis_hash, source, target)?;
        self.last_vote = Some(v.clone());
        self.save()?;
        self.pool.entry(e).or_default().insert(v.validator.clone(), v.clone());
        self.recompute();
        Ok(Some(v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::{Block, PubKey};
    use crate::consensus::sign_block;

    struct Net {
        keys: Vec<KeyPair>,
        chain: Blockchain,
    }

    fn net(n: usize, block_time: u64) -> Net {
        let keys: Vec<KeyPair> = (0..n).map(|_| KeyPair::generate()).collect();
        let g = GenesisConfig {
            decimals: 8, block_time, min_fee: 0, token_create_fee: 1000, staking: None, vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false, chain_id: "fin".into(), timestamp: 1000,
            authorities: keys.iter().map(|k| PubKey(k.public_key.clone())).collect(),
            record_writers: vec![], allocations: vec![], message: String::new(),
        };
        Net { keys, chain: Blockchain::from_genesis(g).unwrap() }
    }

    /// appends an empty block in the slot of `ts` (signed by the slot owner)
    fn block_at(c: &mut Blockchain, keys: &[KeyPair], ts: i64) -> Block {
        let pk = c.producer_for(c.height() + 1, ts).to_vec();
        let k = keys.iter().find(|k| k.public_key == pk).unwrap();
        let mut b = Block::new(c.height() + 1, ts, c.latest_block().hash, vec![], vec![]);
        sign_block(&mut b, k).unwrap();
        c.apply_block(b.clone(), false).unwrap();
        b
    }

    fn ms(g: &GenesisConfig, e: u64) -> i64 {
        epoch_start_ms(g, e) + epoch_ms(g) / 2 // middle of epoch e (after the vote delay)
    }

    #[test]
    fn quorum_sizes() {
        assert_eq!([1, 2, 3, 4, 5, 6, 7].map(quorum), [1, 2, 2, 3, 4, 4, 5]);
    }

    #[test]
    fn two_epochs_finalize_and_restart_keeps_it() {
        let mut t = net(3, 2);
        let g = t.chain.genesis.clone();
        block_at(&mut t.chain, &t.keys, 1001); // epoch 0
        let dir = std::env::temp_dir().join(format!("rj-fin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("finality.json");
        let _ = std::fs::remove_file(&path);
        let mut f: Vec<Finality> = (0..3).map(|i| Finality::load(&t.chain, if i == 0 { Some(path.clone()) } else { None }).unwrap()).collect();

        // epoch 1: validators 0 and 1 vote (2 of 3 = quorum), validator 2 is offline
        let mut votes = vec![];
        for i in 0..2 {
            votes.push(f[i].make_vote(&t.chain, &t.keys[i], ms(&g, 1)).unwrap().expect("vote"));
            assert!(f[i].make_vote(&t.chain, &t.keys[i], ms(&g, 1) + 10).unwrap().is_none(), "one vote per epoch");
        }
        for v in &votes {
            for x in f.iter_mut() {
                x.add_vote(v.clone(), &g, ms(&g, 1)).unwrap();
            }
        }
        let target1 = votes[0].target;
        assert_eq!(target1.height, 1);
        assert!(f[2].is_justified(&target1));
        assert!(f[0].refresh(&t.chain).is_none(), "justified, not yet final");

        // epoch 2: link from (block 1, epoch 1) to the next epoch → block 1 final
        let mut votes = vec![];
        for i in 0..2 {
            let v = f[i].make_vote(&t.chain, &t.keys[i], ms(&g, 2)).unwrap().expect("vote");
            assert_eq!(v.source, target1);
            votes.push(v);
        }
        for v in &votes {
            for x in f.iter_mut() {
                x.add_vote(v.clone(), &g, ms(&g, 2)).unwrap();
            }
        }
        for x in f.iter_mut() {
            assert!(x.refresh(&t.chain).is_some());
            assert_eq!(x.finalized.height, 1);
            assert_eq!(x.certificate.len(), 2);
        }
        // nothing left to finalize → no more votes
        assert!(f[0].make_vote(&t.chain, &t.keys[0], ms(&g, 3)).unwrap().is_none());

        // restart: final block and last vote come back from disk
        let again = Finality::load(&t.chain, Some(path.clone())).unwrap();
        assert_eq!(again.finalized, f[0].finalized);
        assert_eq!(again.last_vote.as_ref().unwrap().target.epoch, 2);

        // a node that missed everything catches up from the certificate alone
        let mut late = Finality::load(&t.chain, None).unwrap();
        for v in f[0].certificate.clone() {
            late.add_vote(v, &g, ms(&g, 3)).unwrap();
        }
        late.refresh(&t.chain);
        assert_eq!(late.finalized.height, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fork_cannot_revert_final_block() {
        let mut t = net(1, 2);
        let g = t.chain.genesis.clone();
        let mut fork = Blockchain::from_genesis(g.clone()).unwrap();
        block_at(&mut t.chain, &t.keys, 1001);
        block_at(&mut fork, &t.keys, 1003);
        block_at(&mut fork, &t.keys, 1005);
        let mut f = Finality::load(&t.chain, None).unwrap();
        for e in 1..=2 {
            f.make_vote(&t.chain, &t.keys[0], ms(&g, e)).unwrap().expect("vote");
        }
        f.refresh(&t.chain);
        assert_eq!(f.finalized.height, 1);
        assert_eq!(f.score(&fork), None, "longer fork without the final block is refused");
        assert!(f.score(&t.chain).is_some());
    }

    #[test]
    fn justified_chain_beats_longer_chain() {
        let mut t = net(1, 2);
        let g = t.chain.genesis.clone();
        let mut longer = Blockchain::from_genesis(g.clone()).unwrap();
        block_at(&mut t.chain, &t.keys, 1001);
        for ts in [1003, 1005, 1007] {
            block_at(&mut longer, &t.keys, ts);
        }
        let mut f = Finality::load(&t.chain, None).unwrap();
        f.make_vote(&t.chain, &t.keys[0], ms(&g, 1)).unwrap().expect("vote");
        f.refresh(&t.chain);
        assert!(f.score(&t.chain).unwrap() > f.score(&longer).unwrap());
    }

    #[test]
    fn late_joiner_verifies_old_certificate() {
        // a node that joins long after the last final block (old votes are outside the window)
        let mut t = net(3, 2);
        let g = t.chain.genesis.clone();
        block_at(&mut t.chain, &t.keys, 1001);
        let mut f: Vec<Finality> = (0..3).map(|_| Finality::load(&t.chain, None).unwrap()).collect();
        for e in 1..=2 {
            let votes: Vec<Vote> = (0..2).map(|i| f[i].make_vote(&t.chain, &t.keys[i], ms(&g, e)).unwrap().expect("vote")).collect();
            for v in &votes { for x in f.iter_mut() { x.add_vote(v.clone(), &g, ms(&g, e)).unwrap(); } }
        }
        f[0].refresh(&t.chain);
        assert_eq!(f[0].finalized.height, 1);
        let cert = f[0].certificate.clone();
        assert_eq!(cert.len(), 2);

        let late = ms(&g, 10_000);                                  // far outside VOTE_WINDOW_EPOCHS
        let mut joiner = Finality::load(&t.chain, None).unwrap();
        for v in &cert { assert!(!joiner.add_vote(v.clone(), &g, late).unwrap(), "single old votes are ignored"); }
        assert!(!joiner.add_certificate(&cert[..1], &g, late), "one signature is not a quorum");
        let mut dup = cert.clone(); dup[1] = dup[0].clone();
        assert!(!joiner.add_certificate(&dup, &g, late), "same validator twice is not a quorum");
        let mut forged = cert.clone(); forged[1].signature[0] ^= 1;
        assert!(!joiner.add_certificate(&forged, &g, late), "bad signature");
        assert!(joiner.add_certificate(&cert, &g, late));
        assert!(!joiner.add_certificate(&cert, &g, late), "already known");
        joiner.refresh(&t.chain);
        assert_eq!(joiner.finalized, f[0].finalized);
    }

    #[test]
    fn conflicting_votes_are_proof() {
        let t = net(3, 2);
        let g = t.chain.genesis.clone();
        let mut f = Finality::load(&t.chain, None).unwrap();
        let gh = t.chain.blocks[0].hash;
        let g0 = Checkpoint { height: 0, hash: gh, epoch: 0 };
        let a = Checkpoint { height: 1, hash: crate::crypto::hash_sha512(b"a"), epoch: 3 };
        let b = Checkpoint { height: 1, hash: crate::crypto::hash_sha512(b"b"), epoch: 3 };
        let k = &t.keys[1];
        let now = ms(&g, 4);
        assert!(f.add_vote(Vote::sign(k, &gh, g0, a).unwrap(), &g, now).unwrap());
        // the same vote again (fresh randomised signature) is just a duplicate
        assert!(!f.add_vote(Vote::sign(k, &gh, g0, a).unwrap(), &g, now).unwrap());
        // double vote
        assert!(f.add_vote(Vote::sign(k, &gh, g0, b).unwrap(), &g, now).is_err());
        // surround vote: (1 → 2) inside (0 → 3)
        let s1 = Checkpoint { height: 1, hash: a.hash, epoch: 1 };
        let t2 = Checkpoint { height: 1, hash: a.hash, epoch: 2 };
        assert!(f.add_vote(Vote::sign(k, &gh, s1, t2).unwrap(), &g, now).is_err());
        assert_eq!(f.evidence.len(), 2);
        // forged signature, foreign key, future epoch
        let mut bad = Vote::sign(&t.keys[2], &gh, g0, a).unwrap();
        bad.signature[10] ^= 1;
        assert!(f.add_vote(bad, &g, now).is_err());
        assert!(f.add_vote(Vote::sign(&KeyPair::generate(), &gh, g0, a).unwrap(), &g, now).is_err());
        let far = Checkpoint { epoch: 99, ..a };
        assert!(f.add_vote(Vote::sign(&t.keys[2], &gh, g0, far).unwrap(), &g, now).is_err());
        // a vote signed for another network does not verify here
        let other = Vote::sign(&t.keys[2], &crate::crypto::hash_sha512(b"x"), g0, a).unwrap();
        assert!(f.add_vote(other, &g, now).is_err());
    }
}
