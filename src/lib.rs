//! RJ Chain — kleine Proof-of-Authority-Blockchain mit Post-Quanten-Signaturen (ML-DSA-44).
//!
//! Bausteine:
//! - `crypto`     SHA-512, ML-DSA-44-Schlüssel/Signaturen, Adressen
//! - `blockchain` Transaktionen, Records (signierte Einträge), Blöcke, Genesis, Kettenzustand
//! - `consensus`  Proof of Authority: nur berechtigte Producer dürfen Blöcke signieren
//! - `storage`    dauerhafte Speicherung (blocks.bin, genesis.json, node_key.json)
//! - `node`       Mempool + Blockproduktion
//! - `rpc`        JSON-RPC-Schnittstelle

pub mod blockchain;
pub mod consensus;
pub mod crypto;
pub mod network;
pub mod node;
pub mod rpc;
pub mod storage;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::ops::{Index, Range, RangeFrom, RangeFull, RangeTo};
use thiserror::Error;

pub type Result<T> = std::result::Result<T, RJError>;

/// SHA-512 hash (64 bytes). In JSON als Hex-String, binär (bincode) als rohe Bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hash([u8; 64]);

impl Hash {
    pub fn new(bytes: [u8; 64]) -> Self {
        Hash(bytes)
    }
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
    pub fn zero() -> Self {
        Hash([0u8; 64])
    }
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
    pub fn from_hex(s: &str) -> Option<Self> {
        let v = hex::decode(s.trim_start_matches("0x")).ok()?;
        if v.len() != 64 {
            return None;
        }
        let mut a = [0u8; 64];
        a.copy_from_slice(&v);
        Some(Hash(a))
    }
}

impl From<[u8; 64]> for Hash {
    fn from(bytes: [u8; 64]) -> Self {
        Hash(bytes)
    }
}

impl AsRef<[u8]> for Hash {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Index<Range<usize>> for Hash {
    type Output = [u8];
    fn index(&self, range: Range<usize>) -> &[u8] {
        &self.0[range]
    }
}
impl Index<RangeFrom<usize>> for Hash {
    type Output = [u8];
    fn index(&self, range: RangeFrom<usize>) -> &[u8] {
        &self.0[range]
    }
}
impl Index<RangeTo<usize>> for Hash {
    type Output = [u8];
    fn index(&self, range: RangeTo<usize>) -> &[u8] {
        &self.0[range]
    }
}
impl Index<RangeFull> for Hash {
    type Output = [u8];
    fn index(&self, _: RangeFull) -> &[u8] {
        &self.0
    }
}
impl Index<usize> for Hash {
    type Output = u8;
    fn index(&self, idx: usize) -> &u8 {
        &self.0[idx]
    }
}

impl Serialize for Hash {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_hex())
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for Hash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let bytes: Vec<u8> = if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            hex::decode(s.trim_start_matches("0x")).map_err(serde::de::Error::custom)?
        } else {
            Vec::<u8>::deserialize(deserializer)?
        };
        if bytes.len() != 64 {
            return Err(serde::de::Error::custom("Hash must be 64 bytes"));
        }
        let mut arr = [0u8; 64];
        arr.copy_from_slice(&bytes);
        Ok(Hash(arr))
    }
}

/// Serde-Helfer: Byte-Felder in JSON als Hex-String, binär als rohe Bytes.
pub mod hexbytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(&hex::encode(v))
        } else {
            s.serialize_bytes(v)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<u8>, D::Error> {
        if d.is_human_readable() {
            let s = String::deserialize(d)?;
            hex::decode(s.trim_start_matches("0x")).map_err(serde::de::Error::custom)
        } else {
            Vec::<u8>::deserialize(d)
        }
    }
}

/// Serde-Helfer für 32-Byte-Adressen (JSON: Hex-String).
/// Serialize-only helper for an optional address (RPC output)
pub mod hexaddr_opt {
    use serde::Serializer;
    pub fn serialize<S: Serializer>(v: &Option<[u8; 32]>, s: S) -> std::result::Result<S::Ok, S::Error> {
        match v {
            Some(a) => crate::hexaddr::serialize(a, s),
            None => s.serialize_none(),
        }
    }
}

pub mod hexaddr {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> std::result::Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(&hex::encode(v))
        } else {
            serde::Serialize::serialize(v, s)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<[u8; 32], D::Error> {
        if d.is_human_readable() {
            let s = String::deserialize(d)?;
            let v = hex::decode(s.trim_start_matches("RJ").trim_start_matches("0x")).map_err(serde::de::Error::custom)?;
            if v.len() != 32 {
                return Err(serde::de::Error::custom("address must be 32 bytes"));
            }
            let mut a = [0u8; 32];
            a.copy_from_slice(&v);
            Ok(a)
        } else {
            <[u8; 32]>::deserialize(d)
        }
    }
}

pub type Address = [u8; 32];

/// Serde-Helfer: u64 in JSON als String (JavaScript kann Zahlen > 2^53 nicht genau darstellen).
/// Beim Einlesen werden String und Zahl akzeptiert. Binär (bincode) unverändert.
pub mod u64str {
    use serde::{de, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &u64, s: S) -> std::result::Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(&v.to_string())
        } else {
            s.serialize_u64(*v)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<u64, D::Error> {
        struct V;
        impl<'de> de::Visitor<'de> for V {
            type Value = u64;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("u64 as number or string")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<u64, E> {
                Ok(v)
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<u64, E> {
                u64::try_from(v).map_err(E::custom)
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<u64, E> {
                v.parse().map_err(E::custom)
            }
        }
        if d.is_human_readable() {
            d.deserialize_any(V)
        } else {
            d.deserialize_u64(V)
        }
    }
}

/// RJC-Einheiten: 1 RJC = 100.000.000 kleinste Einheiten (wie Bitcoin/Satoshi)
/// Serde helper for a list of addresses (JSON: list of hex strings, "RJ" prefix accepted)
pub mod hexaddrs {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    #[derive(Serialize, Deserialize)]
    struct A(#[serde(with = "crate::hexaddr")] [u8; 32]);
    pub fn serialize<S: Serializer>(v: &[[u8; 32]], s: S) -> std::result::Result<S::Ok, S::Error> {
        v.iter().map(|a| A(*a)).collect::<Vec<_>>().serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<[u8; 32]>, D::Error> {
        Ok(Vec::<A>::deserialize(d)?.into_iter().map(|a| a.0).collect())
    }
}

pub mod units {
    pub const DECIMALS: u32 = 8;
    pub const COIN: u64 = 100_000_000;
    /// Hard cap: there can never be more than 1,000,000,000 RJC (genesis + all block rewards).
    pub const MAX_SUPPLY: u64 = 1_000_000_000 * COIN;

    /// "12.5" -> 1_250_000_000; höchstens 8 Nachkommastellen, kein Überlauf
    pub fn parse_rjc(s: &str) -> Option<u64> {
        let s = s.trim().replace(',', ".");
        let (int, frac) = match s.split_once('.') {
            Some((i, f)) => (i.to_string(), f.to_string()),
            None => (s.clone(), String::new()),
        };
        if int.is_empty() && frac.is_empty() {
            return None;
        }
        if !int.chars().all(|c| c.is_ascii_digit()) || !frac.chars().all(|c| c.is_ascii_digit()) || frac.len() > DECIMALS as usize {
            return None;
        }
        let i: u64 = if int.is_empty() { 0 } else { int.parse().ok()? };
        let f: u64 = if frac.is_empty() { 0 } else { format!("{:0<8}", frac).parse().ok()? };
        i.checked_mul(COIN)?.checked_add(f)
    }

    /// 1_250_000_000 -> "12.5"
    pub fn format_rjc(v: u64) -> String {
        let (i, f) = (v / COIN, v % COIN);
        if f == 0 {
            return i.to_string();
        }
        let fs = format!("{:08}", f);
        format!("{}.{}", i, fs.trim_end_matches('0'))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn test_units() {
            assert_eq!(parse_rjc("12.5"), Some(1_250_000_000));
            assert_eq!(parse_rjc("0,00000001"), Some(1));
            assert_eq!(parse_rjc("1000"), Some(100_000_000_000));
            assert_eq!(parse_rjc("0.000000001"), None);
            assert_eq!(parse_rjc("-1"), None);
            assert_eq!(parse_rjc("abc"), None);
            assert_eq!(parse_rjc("999999999999999999"), None);
            assert_eq!(format_rjc(1_250_000_000), "12.5");
            assert_eq!(format_rjc(1), "0.00000001");
            assert_eq!(format_rjc(100_000_000_000), "1000");
        }
    }
}
pub type Signature = Vec<u8>;

#[derive(Error, Debug)]
pub enum RJError {
    #[error("Invalid block: {0}")]
    InvalidBlock(String),

    #[error("Invalid transaction: {0}")]
    InvalidTransaction(String),

    #[error("Invalid record: {0}")]
    InvalidRecord(String),

    #[error("Cryptographic error: {0}")]
    CryptoError(String),

    #[error("Network error: {0}")]
    NetworkError(String),

    #[error("Storage error: {0}")]
    StorageError(String),

    #[error("Consensus error: {0}")]
    ConsensusError(String),
}
