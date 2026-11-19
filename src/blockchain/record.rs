//! Records: signierte Einträge ohne Geldbewegung, z. B. Trading-Signale und ihre Ergebnisse.
//! Einmal in einem Block, können sie nicht mehr unbemerkt geändert oder gelöscht werden.
use crate::crypto::{hash_sha512, verify_signature};
use crate::{Hash, RJError, Result, Signature};
use serde::{Deserialize, Serialize};

pub const MAX_KIND_LEN: usize = 32;
pub const MAX_PAYLOAD_LEN: usize = 16 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Record {
    /// Art des Eintrags, z. B. "signal", "signal.result" (a-z, 0-9, . _ -)
    pub kind: String,
    /// Inhalt, typischerweise JSON (max. 16 KB)
    pub payload: String,
    /// Zeitstempel (Unix-Sekunden), vom Einreicher gesetzt
    pub timestamp: i64,
    /// Öffentlicher Schlüssel des Einreichers
    #[serde(with = "crate::hexbytes")]
    pub public_key: Vec<u8>,
    /// ML-DSA-44-Signatur über (kind, payload, timestamp)
    #[serde(with = "crate::hexbytes")]
    pub signature: Signature,
}

impl Record {
    pub fn new(kind: &str, payload: &str) -> Self {
        Record {
            kind: kind.to_string(),
            payload: payload.to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            public_key: Vec::new(),
            signature: Vec::new(),
        }
    }

    pub fn signable_data(&self) -> Vec<u8> {
        bincode::serialize(&("RJ-REC-v1", &self.kind, &self.payload, self.timestamp)).unwrap()
    }

    pub fn sign(&mut self, keypair: &crate::crypto::KeyPair) -> Result<()> {
        self.public_key = keypair.public_key.clone();
        self.signature = keypair.sign(&self.signable_data())?;
        Ok(())
    }

    pub fn hash(&self) -> Hash {
        hash_sha512(&bincode::serialize(self).unwrap())
    }

    /// Prüfungen ohne Kettenzustand (Format + Signatur)
    pub fn validate(&self) -> Result<()> {
        if self.kind.is_empty() || self.kind.len() > MAX_KIND_LEN {
            return Err(RJError::InvalidRecord("kind must be 1-32 characters".into()));
        }
        if !self.kind.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' || c == '-') {
            return Err(RJError::InvalidRecord("kind may only contain a-z 0-9 . _ -".into()));
        }
        if self.payload.len() > MAX_PAYLOAD_LEN {
            return Err(RJError::InvalidRecord("payload larger than 16 KB".into()));
        }
        if self.public_key.is_empty() || self.signature.is_empty() {
            return Err(RJError::InvalidRecord("record not signed".into()));
        }
        if !verify_signature(&self.signable_data(), &self.signature, &self.public_key)? {
            return Err(RJError::InvalidRecord("Invalid signature".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KeyPair;

    #[test]
    fn test_record_sign_validate() {
        let kp = KeyPair::generate();
        let mut r = Record::new("signal", r#"{"symbol":"BTCUSDT","side":"LONG","entry":64000}"#);
        r.sign(&kp).unwrap();
        assert!(r.validate().is_ok());
    }

    #[test]
    fn test_record_tamper_detected() {
        let kp = KeyPair::generate();
        let mut r = Record::new("signal", r#"{"entry":64000}"#);
        r.sign(&kp).unwrap();
        r.payload = r#"{"entry":60000}"#.into();
        assert!(r.validate().is_err());
    }

    #[test]
    fn test_record_kind_rules() {
        let kp = KeyPair::generate();
        for bad in ["", "Signal", "sig nal", &"x".repeat(33)] {
            let mut r = Record::new(bad, "{}");
            r.sign(&kp).unwrap();
            assert!(r.validate().is_err(), "kind {:?} should be rejected", bad);
        }
        let mut big = Record::new("signal", &"a".repeat(MAX_PAYLOAD_LEN + 1));
        big.sign(&kp).unwrap();
        assert!(big.validate().is_err());
    }
}
