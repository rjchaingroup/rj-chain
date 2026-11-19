use crate::crypto::{hash_sha512, public_key_to_address, verify_signature};
use crate::{Address, Hash, RJError, Result, Signature};
use serde::{Deserialize, Serialize};

/// Höchstbetrag pro Transaktion (schützt vor Überläufen in Summen)
pub const MAX_AMOUNT: u64 = 1_000_000_000_000_000_000; // 10 Mrd. RJC

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Transaction {
    /// Kette, für die signiert wurde – verhindert, dass eine Testnetz-Signatur im Hauptnetz gilt
    pub chain_id: String,
    /// Absender-Adresse (muss zum öffentlichen Schlüssel passen)
    #[serde(with = "crate::hexaddr")]
    pub from: Address,
    /// Empfänger-Adresse
    #[serde(with = "crate::hexaddr")]
    pub to: Address,
    /// Betrag (kleinste Einheit, 1 RJC = 10^8)
    #[serde(with = "crate::u64str")]
    pub amount: u64,
    /// Gebühr (geht an den Block-Producer)
    #[serde(with = "crate::u64str")]
    pub fee: u64,
    /// Laufende Nummer des Absenders (Schutz vor Wiederholung)
    pub nonce: u64,
    /// Zeitstempel (Unix-Sekunden)
    pub timestamp: i64,
    /// ML-DSA-44-Signatur
    #[serde(with = "crate::hexbytes")]
    pub signature: Signature,
    /// Öffentlicher Schlüssel des Absenders
    #[serde(with = "crate::hexbytes")]
    pub public_key: Vec<u8>,
}

impl Transaction {
    /// Neue (unsignierte) Transaktion
    pub fn new(chain_id: &str, from: Address, to: Address, amount: u64, fee: u64, nonce: u64) -> Self {
        Transaction {
            chain_id: chain_id.to_string(),
            from,
            to,
            amount,
            fee,
            nonce,
            timestamp: chrono::Utc::now().timestamp(),
            signature: Vec::new(),
            public_key: Vec::new(),
        }
    }

    /// Zu signierende Daten (ohne Signatur). Mit Domänen-Präfix, damit eine Signatur
    /// nie als Signatur für einen anderen Datentyp (Record, Block) missbraucht werden kann.
    pub fn signable_data(&self) -> Vec<u8> {
        bincode::serialize(&(
            "RJ-TX-v2",
            &self.chain_id,
            &self.from,
            &self.to,
            self.amount,
            self.fee,
            self.nonce,
            self.timestamp,
        ))
        .unwrap()
    }

    pub fn sign(&mut self, keypair: &crate::crypto::KeyPair) -> Result<()> {
        if public_key_to_address(&keypair.public_key) != self.from {
            return Err(RJError::InvalidTransaction("Key does not belong to sender address".into()));
        }
        self.public_key = keypair.public_key.clone();
        let data = self.signable_data();
        self.signature = keypair.sign(&data)?;
        Ok(())
    }

    pub fn verify(&self) -> Result<bool> {
        if self.signature.is_empty() || self.public_key.is_empty() {
            return Ok(false);
        }
        verify_signature(&self.signable_data(), &self.signature, &self.public_key)
    }

    pub fn hash(&self) -> Hash {
        hash_sha512(&bincode::serialize(self).unwrap())
    }

    /// Prüfungen, die ohne Kettenzustand möglich sind
    pub fn validate(&self) -> Result<()> {
        // Absender muss zum Schlüssel passen – sonst könnte man von fremden Adressen senden
        if public_key_to_address(&self.public_key) != self.from {
            return Err(RJError::InvalidTransaction("Sender address does not match public key".into()));
        }
        if !self.verify()? {
            return Err(RJError::InvalidTransaction("Invalid signature".into()));
        }
        if self.amount == 0 {
            return Err(RJError::InvalidTransaction("Amount must be > 0".into()));
        }
        if self.amount > MAX_AMOUNT || self.fee > MAX_AMOUNT {
            return Err(RJError::InvalidTransaction("Amount or fee too large".into()));
        }
        if self.from == self.to {
            return Err(RJError::InvalidTransaction("Cannot send to self".into()));
        }
        Ok(())
    }

    /// Betrag + Gebühr ohne Überlauf
    pub fn total_cost(&self) -> Result<u64> {
        self.amount
            .checked_add(self.fee)
            .ok_or_else(|| RJError::InvalidTransaction("Amount + fee overflow".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{public_key_to_address, KeyPair};

    fn signed(kp: &KeyPair, to: Address, amount: u64, nonce: u64) -> Transaction {
        let from = public_key_to_address(&kp.public_key);
        let mut tx = Transaction::new("test", from, to, amount, 1, nonce);
        tx.sign(kp).unwrap();
        tx
    }

    #[test]
    fn test_transaction_creation() {
        let tx = Transaction::new("test", [1u8; 32], [2u8; 32], 100, 1, 0);
        assert_eq!(tx.amount, 100);
        assert_eq!(tx.fee, 1);
    }

    #[test]
    fn test_transaction_sign_verify() {
        let kp = KeyPair::generate();
        let tx = signed(&kp, [2u8; 32], 100, 0);
        assert!(tx.verify().unwrap());
        assert!(tx.validate().is_ok());
    }

    #[test]
    fn test_transaction_hash_deterministic() {
        let mut a = Transaction::new("test", [1u8; 32], [2u8; 32], 100, 1, 0);
        let mut b = a.clone();
        a.timestamp = 5;
        b.timestamp = 5;
        assert_eq!(a.hash(), b.hash());
    }

    #[test]
    fn test_transaction_validation() {
        let kp = KeyPair::generate();
        let from = public_key_to_address(&kp.public_key);
        let mut to_self = Transaction::new("test", from, from, 100, 1, 0);
        to_self.sign(&kp).unwrap();
        assert!(to_self.validate().is_err());
        let zero = signed(&kp, [2u8; 32], 0, 0);
        assert!(zero.validate().is_err());
    }

    #[test]
    fn test_cannot_spend_from_foreign_address() {
        // Angreifer signiert mit eigenem Schlüssel, setzt aber fremde Adresse als Absender
        let victim = KeyPair::generate();
        let attacker = KeyPair::generate();
        let mut tx = Transaction::new("test", public_key_to_address(&victim.public_key), [9u8; 32], 500, 1, 0);
        assert!(tx.sign(&attacker).is_err());
        // auch manuell zusammengebaut wird sie abgelehnt
        tx.public_key = attacker.public_key.clone();
        tx.signature = attacker.sign(&tx.signable_data()).unwrap();
        assert!(tx.validate().is_err());
    }

    #[test]
    fn test_tampered_amount_rejected() {
        let kp = KeyPair::generate();
        let mut tx = signed(&kp, [2u8; 32], 100, 0);
        tx.amount = 100_000;
        assert!(tx.validate().is_err());
    }

    #[test]
    fn test_json_roundtrip_uses_hex() {
        let kp = KeyPair::generate();
        let tx = signed(&kp, [2u8; 32], 100, 0);
        let j = serde_json::to_string(&tx).unwrap();
        assert!(j.contains(&hex::encode([2u8; 32])));
        let back: Transaction = serde_json::from_str(&j).unwrap();
        assert_eq!(back, tx);
        assert!(back.validate().is_ok());
    }
}
