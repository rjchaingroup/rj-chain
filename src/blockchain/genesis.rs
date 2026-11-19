//! Genesis-Konfiguration: legt fest, wer Blöcke erzeugen darf (Authorities),
//! wer Records schreiben darf und welche Startguthaben es gibt.
//! Sie ist Teil von Block 0 – jede Änderung ergibt eine andere Kette.
use crate::crypto::hash_sha512;
use crate::{Address, Hash};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Allocation {
    #[serde(with = "crate::hexaddr")]
    pub address: Address,
    #[serde(with = "crate::u64str")]
    pub amount: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PubKey(#[serde(with = "crate::hexbytes")] pub Vec<u8>);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GenesisConfig {
    /// Name der Kette, z. B. "rj-chain-main"
    pub chain_id: String,
    /// Fester Zeitstempel -> jeder Node berechnet denselben Genesis-Block
    pub timestamp: i64,
    /// Öffentliche Schlüssel der Block-Producer (Proof of Authority)
    pub authorities: Vec<PubKey>,
    /// Zusätzliche Schlüssel, die Records schreiben dürfen (Authorities dürfen immer)
    pub record_writers: Vec<PubKey>,
    /// Startguthaben
    pub allocations: Vec<Allocation>,
    /// Freitext
    pub message: String,
    /// Nachkommastellen der Münze (RJC: 8)
    #[serde(default = "default_decimals")]
    pub decimals: u8,
    /// Sekunden pro Slot. Jeder Slot gehört reihum genau einem Validator.
    #[serde(default = "default_block_time")]
    pub block_time: u64,
    /// Mindestgebühr pro Transaktion (kleinste Einheit) – Schutz vor Spam
    #[serde(default, with = "crate::u64str")]
    pub min_fee: u64,
    /// Mindestgebühr für das Anlegen eines Tokens (Schutz vor Spam-Tokens), Standard 100 RJC
    #[serde(default = "default_token_create_fee", with = "crate::u64str")]
    pub token_create_fee: u64,
}

fn default_decimals() -> u8 {
    8
}
fn default_block_time() -> u64 {
    5
}
fn default_token_create_fee() -> u64 {
    100 * 100_000_000
}

impl GenesisConfig {
    pub fn hash(&self) -> Hash {
        hash_sha512(&bincode::serialize(self).unwrap())
    }

    pub fn is_authority(&self, pk: &[u8]) -> bool {
        self.authorities.iter().any(|a| a.0 == pk)
    }

    /// Slot-Nummer eines Zeitstempels
    pub fn slot(&self, timestamp: i64) -> i64 {
        timestamp.div_euclid(self.block_time.max(1) as i64)
    }

    /// Welcher Validator in diesem Slot einen Block erzeugen darf (reihum)
    pub fn producer_for(&self, timestamp: i64) -> &PubKey {
        let n = self.authorities.len().max(1) as i64;
        &self.authorities[self.slot(timestamp).rem_euclid(n) as usize]
    }

    pub fn may_write_records(&self, pk: &[u8]) -> bool {
        self.is_authority(pk) || self.record_writers.iter().any(|a| a.0 == pk)
    }
}
