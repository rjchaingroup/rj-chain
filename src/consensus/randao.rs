//! Unpredictable block-producer schedule (RANDAO with hash chains, post-quantum safe).
//!
//! Every validator commits to the end of a SHA-512 hash chain: from a secret seed `s` it computes
//! `e_N = s, e_{k-1} = H(e_k)` and publishes `commit = e_0 = H^N(s)`. With each block it produces it
//! reveals the next element (`e_1`, `e_2`, …); everybody checks `H(reveal) == previous value`. The
//! reveal is therefore unique – a producer cannot try many values (no grinding), it can only withhold
//! its block, which changes at most one bit of influence per withheld slot.
//!
//! All reveals are mixed into a running value (`mix`). The producers of era E are drawn from the mix
//! after the last block of era E-1, so they are known at most one era in advance instead of forever.
//!
//! The seed is derived from the validator's secret key and a generation number, so a node needs no
//! extra secret file and can recompute every reveal after a restart. After CHAIN_LEN reveals (or
//! earlier) the validator commits to a new generation with a `RandaoCommit` transaction; the
//! generation must increase, so an already revealed chain can never be used again.
use crate::crypto::hash_sha512;
use crate::Hash;

/// Reveals per commitment. Computing a reveal costs at most this many SHA-512 hashes (≈ 50 ms).
#[cfg(not(test))]
pub const CHAIN_LEN: u32 = 100_000;
/// A node commits to a new generation when fewer than this many reveals are left
#[cfg(not(test))]
pub const RECOMMIT_MARGIN: u32 = 5_000;
// short chains in unit tests (same logic, faster)
#[cfg(test)]
pub const CHAIN_LEN: u32 = 1_000;
#[cfg(test)]
pub const RECOMMIT_MARGIN: u32 = 10;

/// One step back along the chain: the value that `x` must hash to
pub fn step(x: &Hash) -> Hash {
    let mut d = b"RJ-RANDAO-v1".to_vec();
    d.extend_from_slice(x.as_bytes());
    hash_sha512(&d)
}

fn seed(secret_key: &[u8], generation: u32) -> Hash {
    let mut d = b"RJ-RANDAO-SEED-v1".to_vec();
    d.extend_from_slice(&generation.to_le_bytes());
    d.extend_from_slice(secret_key);
    hash_sha512(&d)
}

fn iterate(mut x: Hash, n: u32) -> Hash {
    for _ in 0..n {
        x = step(&x);
    }
    x
}

/// Public commitment for a generation (e_0)
pub fn commit(secret_key: &[u8], generation: u32) -> Hash {
    iterate(seed(secret_key, generation), CHAIN_LEN)
}

/// The reveal for the next block after `used` reveals of this generation (None = chain used up)
pub fn reveal(secret_key: &[u8], generation: u32, used: u32) -> Option<Hash> {
    if used >= CHAIN_LEN {
        return None;
    }
    Some(iterate(seed(secret_key, generation), CHAIN_LEN - used - 1))
}

/// Checks a reveal against the last known value of the producer's chain
pub fn verify(last: &Hash, reveal: &Hash) -> bool {
    &step(reveal) == last
}

/// Running mix before block 1
pub fn initial_mix(genesis_hash: &Hash) -> Hash {
    let mut d = b"RJ-RANDAO-MIX0-v1".to_vec();
    d.extend_from_slice(genesis_hash.as_bytes());
    hash_sha512(&d)
}

/// Mix after a block with this reveal
pub fn mix(prev: &Hash, reveal: &Hash) -> Hash {
    let mut d = b"RJ-RANDAO-MIX-v1".to_vec();
    d.extend_from_slice(prev.as_bytes());
    d.extend_from_slice(reveal.as_bytes());
    hash_sha512(&d)
}

/// Producer state of one validator, kept with its stake
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
pub struct RandaoState {
    /// last revealed value (the commitment right after a commit)
    pub last: Hash,
    /// reveals of this generation so far
    pub used: u32,
    pub generation: u32,
}

impl RandaoState {
    pub fn new(commit: Hash, generation: u32) -> Self {
        RandaoState { last: commit, used: 0, generation }
    }
    pub fn usable(&self) -> bool {
        self.used < CHAIN_LEN
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KeyPair;

    #[test]
    fn reveals_walk_back_along_the_chain() {
        let k = KeyPair::generate();
        let c = commit(&k.secret_key, 0);
        let r1 = reveal(&k.secret_key, 0, 0).unwrap();
        let r2 = reveal(&k.secret_key, 0, 1).unwrap();
        assert!(verify(&c, &r1), "first reveal hashes to the commitment");
        assert!(verify(&r1, &r2), "second reveal hashes to the first");
        assert!(!verify(&c, &r2), "a reveal cannot skip a step");
        assert!(!verify(&r1, &r1), "a reveal cannot be repeated");
        assert_eq!(reveal(&k.secret_key, 0, CHAIN_LEN - 1).map(|r| step(&r)), Some(iterate(seed(&k.secret_key, 0), 1)));
        assert_eq!(reveal(&k.secret_key, 0, CHAIN_LEN), None, "chain used up");
    }

    #[test]
    fn generations_and_keys_give_unrelated_chains() {
        let a = KeyPair::generate();
        let b = KeyPair::generate();
        assert_ne!(commit(&a.secret_key, 0), commit(&a.secret_key, 1));
        assert_ne!(commit(&a.secret_key, 0), commit(&b.secret_key, 0));
        // the same key and generation always give the same chain (node restart)
        assert_eq!(commit(&a.secret_key, 3), commit(&a.secret_key, 3));
    }

    #[test]
    fn mix_depends_on_every_reveal() {
        let g = initial_mix(&Hash::zero());
        let x = Hash::new([1u8; 64]);
        let y = Hash::new([2u8; 64]);
        assert_ne!(mix(&g, &x), mix(&g, &y));
        assert_ne!(mix(&mix(&g, &x), &y), mix(&mix(&g, &y), &x), "order matters");
    }
}
