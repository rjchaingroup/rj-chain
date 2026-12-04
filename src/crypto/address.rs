use crate::{Address, crypto::hash::hash_sha512};
use sha2::{Digest, Sha256};

pub fn public_key_to_address(public_key: &[u8]) -> Address {
    let hash = hash_sha512(public_key);
    let mut address = [0u8; 32];
    address.copy_from_slice(&hash[..32]);
    address
}

/// Domain tag of the address checksum (changing it changes every checksummed address).
const CHECKSUM_TAG: &[u8] = b"RJ-ADDR-v1:";

/// Mixed-case checksum (like Ethereum EIP-55): hex letter i is upper case when nibble i of
/// SHA-256("RJ-ADDR-v1:" + lower-case hex) is >= 8. Same length as before, so all-lower-case
/// addresses stay valid; a typed address in mixed case is checked letter by letter (~24 bits).
pub fn checksum_hex(address: &Address) -> String {
    let lower = hex::encode(address);
    let mut h = Sha256::new();
    h.update(CHECKSUM_TAG);
    h.update(lower.as_bytes());
    let d = h.finalize();
    lower
        .chars()
        .enumerate()
        .map(|(i, c)| {
            let nib = (d[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 0x0f;
            if c.is_ascii_alphabetic() && nib >= 8 { c.to_ascii_uppercase() } else { c }
        })
        .collect()
}

pub fn address_to_string(address: &Address) -> String {
    format!("RJ{}", checksum_hex(address))
}

/// Why an address string was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressError {
    Format,
    Checksum,
}

impl std::fmt::Display for AddressError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self {
            AddressError::Format => "address must be RJ followed by 64 hex characters",
            AddressError::Checksum => "address checksum is wrong (typo?) – check upper/lower case letters",
        })
    }
}

/// Parses 64 hex characters (optional "RJ" or "0x" prefix). All lower or all upper case is
/// accepted without checksum; mixed case must match the checksum exactly.
pub fn parse_address_str(s: &str) -> Result<Address, AddressError> {
    let h = s.strip_prefix("RJ").or_else(|| s.strip_prefix("0x")).unwrap_or(s);
    if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AddressError::Format);
    }
    let bytes = hex::decode(h).map_err(|_| AddressError::Format)?;
    let mut address = [0u8; 32];
    address.copy_from_slice(&bytes);
    let has_lower = h.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = h.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper && checksum_hex(&address) != h {
        return Err(AddressError::Checksum);
    }
    Ok(address)
}

/// "RJ" + 64 hex characters, checksum checked when written in mixed case.
pub fn string_to_address(s: &str) -> Option<Address> {
    if !s.starts_with("RJ") {
        return None;
    }
    parse_address_str(s).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_address_generation() {
        let public_key = vec![1u8; 1312];
        let address = public_key_to_address(&public_key);
        assert_eq!(address.len(), 32);
    }

    #[test]
    fn test_address_string_conversion() {
        let address = [0u8; 32];
        let address_str = address_to_string(&address);
        assert!(address_str.starts_with("RJ"));
        assert_eq!(address_str.len(), 66);
        let parsed = string_to_address(&address_str).unwrap();
        assert_eq!(parsed, address);
    }

    #[test]
    fn checksum_roundtrip_and_typos() {
        for seed in 0u8..50 {
            let a = public_key_to_address(&[seed; 1312]);
            let s = address_to_string(&a);
            assert_eq!(string_to_address(&s), Some(a));
            // lower and upper case stay valid (old addresses, QR codes)
            assert_eq!(string_to_address(&format!("RJ{}", hex::encode(a))), Some(a));
            assert_eq!(string_to_address(&format!("RJ{}", hex::encode_upper(a))), Some(a));
            let body = &s[2..];
            if body.bytes().any(|b| b.is_ascii_lowercase()) && body.bytes().any(|b| b.is_ascii_uppercase()) {
                // one wrong character in a checksummed address is refused
                let mut t: Vec<u8> = body.bytes().collect();
                let i = t.iter().position(|b| b.is_ascii_digit()).unwrap();
                t[i] = if t[i] == b'0' { b'1' } else { b'0' };
                assert_eq!(parse_address_str(&format!("RJ{}", String::from_utf8(t).unwrap())), Err(AddressError::Checksum));
                // flipped case of one letter is refused
                let mut t: Vec<u8> = body.bytes().collect();
                let i = t.iter().position(|b| b.is_ascii_alphabetic()).unwrap();
                t[i] ^= 0x20;
                let t = String::from_utf8(t).unwrap();
                if t.bytes().any(|b| b.is_ascii_lowercase()) && t.bytes().any(|b| b.is_ascii_uppercase()) {
                    assert_eq!(parse_address_str(&format!("RJ{t}")), Err(AddressError::Checksum));
                }
            }
        }
        assert_eq!(parse_address_str("RJ1234"), Err(AddressError::Format));
        assert_eq!(parse_address_str(&format!("RJ{}", "g".repeat(64))), Err(AddressError::Format));
    }

    #[test]
    fn checksum_known_vector() {
        // fixed vector, also checked by the explorer's JavaScript (web/explorer.html rjChecksum)
        let a = [0xabu8; 32];
        assert_eq!(address_to_string(&a), KNOWN);
    }
    const KNOWN: &str = "RJaBAbabAbABaBAbAbaBababAbAbaBaBAbAbABaBAbaBABABaBaBAbabaBAbabAbAB";
}
