use super::genesis::GenesisConfig;
use super::record::Record;
use super::transaction::Transaction;
use crate::crypto::{hash_sha512, hash_to_hex};
use crate::{Hash, RJError, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Block {
    pub height: u64,
    pub timestamp: i64,
    pub previous_hash: Hash,
    pub transactions_root: Hash,
    pub records_root: Hash,
    pub transactions: Vec<Transaction>,
    pub records: Vec<Record>,
    /// Nur in Block 0
    pub genesis: Option<GenesisConfig>,
    /// Öffentlicher Schlüssel des Producers (leer bei Block 0)
    #[serde(with = "crate::hexbytes")]
    pub producer: Vec<u8>,
    pub hash: Hash,
    /// Signatur des Producers über `hash` (leer bei Block 0)
    #[serde(with = "crate::hexbytes")]
    pub signature: Vec<u8>,
    /// RANDAO: next value of the producer's hash chain (networks with `staking.randao` only)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub randao_reveal: Option<Hash>,
    /// State root (networks with `state_root` in the genesis only): Merkle root of the whole
    /// state after the PREVIOUS block (see blockchain::state). Block N commits to the state that
    /// block N-1 left, so a producer never has to execute its block twice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_root: Option<Hash>,
}

/// Block hash from the header fields. The prefix depends on the optional fields, so blocks
/// without them keep the hash they always had:
///   v1 – no RANDAO reveal, no state root (rj-testnet-1/2)
///   v2 – RANDAO reveal
///   v3 – state root (with or without a reveal)
#[allow(clippy::too_many_arguments)]
pub fn header_hash_parts(height: u64, timestamp: i64, previous_hash: &Hash, transactions_root: &Hash, records_root: &Hash,
    genesis_hash: Option<Hash>, producer: &[u8], randao_reveal: Option<&Hash>, state_root: Option<&Hash>) -> Hash {
    let data = match (randao_reveal, state_root) {
        (r, Some(sr)) => bincode::serialize(&("RJ-BLOCK-v3", height, timestamp, previous_hash, transactions_root, records_root, genesis_hash, producer, r, sr)),
        (Some(r), None) => bincode::serialize(&("RJ-BLOCK-v2", height, timestamp, previous_hash, transactions_root, records_root, genesis_hash, producer, r)),
        (None, None) => bincode::serialize(&("RJ-BLOCK-v1", height, timestamp, previous_hash, transactions_root, records_root, genesis_hash, producer)),
    };
    hash_sha512(&data.unwrap())
}

/// Merkle-Root über eine Liste von Hashes (leere Liste -> Null-Hash)
pub fn merkle_root(mut hashes: Vec<Hash>) -> Hash {
    if hashes.is_empty() {
        return Hash::zero();
    }
    while hashes.len() > 1 {
        let mut next = Vec::with_capacity((hashes.len() + 1) / 2);
        for chunk in hashes.chunks(2) {
            let mut data = Vec::with_capacity(129);
            data.push(1u8); // Präfix für innere Knoten
            data.extend_from_slice(chunk[0].as_bytes());
            data.extend_from_slice(chunk.get(1).unwrap_or(&chunk[0]).as_bytes());
            next.push(hash_sha512(&data));
        }
        hashes = next;
    }
    hashes[0]
}

impl Block {
    /// Unsignierter Block (Producer und Signatur setzt `consensus::sign_block`)
    pub fn new(height: u64, timestamp: i64, previous_hash: Hash, transactions: Vec<Transaction>, records: Vec<Record>) -> Self {
        let mut block = Block {
            height,
            timestamp,
            previous_hash,
            transactions_root: merkle_root(transactions.iter().map(|t| t.hash()).collect()),
            records_root: merkle_root(records.iter().map(|r| r.hash()).collect()),
            transactions,
            records,
            genesis: None,
            producer: Vec::new(),
            hash: Hash::zero(),
            signature: Vec::new(),
            randao_reveal: None,
            state_root: None,
        };
        block.hash = block.calculate_hash();
        block
    }

    pub fn genesis(cfg: &GenesisConfig) -> Self {
        let mut block = Block {
            height: 0,
            timestamp: cfg.timestamp,
            previous_hash: Hash::zero(),
            transactions_root: Hash::zero(),
            records_root: Hash::zero(),
            transactions: Vec::new(),
            records: Vec::new(),
            genesis: Some(cfg.clone()),
            producer: Vec::new(),
            hash: Hash::zero(),
            signature: Vec::new(),
            randao_reveal: None,
            state_root: None,
        };
        block.hash = block.calculate_hash();
        block
    }

    /// Hash über alle Kopfdaten inkl. Producer (Signatur ausgenommen)
    pub fn calculate_hash(&self) -> Hash {
        header_hash_parts(self.height, self.timestamp, &self.previous_hash, &self.transactions_root, &self.records_root,
            self.genesis.as_ref().map(|g| g.hash()), &self.producer, self.randao_reveal.as_ref(), self.state_root.as_ref())
    }

    /// The header as slashing evidence (everything the hash covers, plus the signature)
    pub fn header(&self) -> super::transaction::BlockHeader {
        super::transaction::BlockHeader {
            height: self.height, timestamp: self.timestamp, previous_hash: self.previous_hash, transactions_root: self.transactions_root,
            records_root: self.records_root, producer: self.producer.clone(), signature: self.signature.clone(),
            randao_reveal: self.randao_reveal, state_root: self.state_root,
        }
    }

    /// Prüfungen ohne Kettenzustand: Hash, Merkle-Roots, Inhalte
    pub fn validate_structure(&self) -> Result<()> {
        self.validate_structure_opts(true)
    }

    /// `check_entries = false` skips the per-transaction/record checks (signatures). Only for a
    /// block this node just built from its own mempool, whose entries were all verified on submit.
    pub fn validate_structure_opts(&self, check_entries: bool) -> Result<()> {
        use rayon::prelude::*;
        let hashes: Vec<Hash> = self.transactions.par_iter().map(|t| t.hash()).collect();
        self.validate_structure_with(&hashes, check_entries)
    }

    /// Same, with the transaction hashes already computed (apply_block reuses them)
    pub fn validate_structure_with(&self, tx_hashes: &[Hash], check_entries: bool) -> Result<()> {
        use rayon::prelude::*;
        let tx_root = merkle_root(tx_hashes.to_vec());
        if self.transactions_root != tx_root {
            return Err(RJError::InvalidBlock("Invalid transactions root".into()));
        }
        let rec_root = merkle_root(self.records.par_iter().map(|r| r.hash()).collect());
        if self.records_root != rec_root {
            return Err(RJError::InvalidBlock("Invalid records root".into()));
        }
        if self.hash != self.calculate_hash() {
            return Err(RJError::InvalidBlock("Invalid block hash".into()));
        }
        if self.height > 0 && self.genesis.is_some() {
            return Err(RJError::InvalidBlock("Genesis config only allowed in block 0".into()));
        }
        if !check_entries {
            return Ok(());
        }
        // signatures on all cores (the dominant cost of a full block)
        self.transactions.par_iter().try_for_each(|tx| tx.validate())?;
        self.records.par_iter().try_for_each(|r| r.validate())?;
        Ok(())
    }

    pub fn hash_hex(&self) -> String {
        hash_to_hex(&self.hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merkle_root() {
        let a = hash_sha512(b"a");
        let b = hash_sha512(b"b");
        assert_eq!(merkle_root(vec![]), Hash::zero());
        assert_eq!(merkle_root(vec![a]), a);
        assert_ne!(merkle_root(vec![a, b]), merkle_root(vec![b, a]));
    }

    #[test]
    fn test_block_hash_changes_with_content() {
        let b1 = Block::new(1, 100, Hash::zero(), vec![], vec![]);
        let b2 = Block::new(1, 101, Hash::zero(), vec![], vec![]);
        assert_eq!(b1.hash, b1.calculate_hash());
        assert_ne!(b1.hash, b2.hash);
        assert!(b1.validate_structure().is_ok());
    }
}
