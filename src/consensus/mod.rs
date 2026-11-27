//! Proof of Authority: Nur Schlüssel aus der Genesis-Liste `authorities` dürfen Blöcke signieren.
//! Der Producer-Schlüssel ist Teil des Block-Hashes; die Signatur geht über diesen Hash.
pub mod finality;
pub mod randao;

use crate::blockchain::genesis::ValidatorSet;
use crate::blockchain::Block;
use crate::crypto::{verify_signature, KeyPair};
use crate::{RJError, Result};

pub fn block_signing_data(hash: &crate::Hash) -> Vec<u8> {
    let mut d = b"RJ-BLOCKSIG-v1".to_vec();
    d.extend_from_slice(hash.as_bytes());
    d
}
fn signing_data(block: &Block) -> Vec<u8> {
    block_signing_data(&block.hash)
}

/// Setzt Producer, berechnet den Hash neu und signiert
pub fn sign_block(block: &mut Block, keypair: &KeyPair) -> Result<()> {
    block.producer = keypair.public_key.clone();
    block.hash = block.calculate_hash();
    block.signature = keypair.sign(&signing_data(block))?;
    Ok(())
}

/// Prüft Producer-Berechtigung und Signatur (Block 0 hat keinen Producer)
/// `set` = the validator set for this block's height
pub fn verify_block(block: &Block, set: &ValidatorSet) -> Result<()> {
    if block.height == 0 {
        return Ok(());
    }
    if !set.contains(&block.producer) {
        return Err(RJError::ConsensusError("Block producer is not an authority".into()));
    }
    if !verify_signature(&signing_data(block), &block.signature, &block.producer)? {
        return Err(RJError::ConsensusError("Invalid block signature".into()));
    }
    Ok(())
}
