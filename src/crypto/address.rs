use crate::{Address, crypto::hash::hash_sha512};

pub fn public_key_to_address(public_key: &[u8]) -> Address {
    let hash = hash_sha512(public_key);
    let mut address = [0u8; 32];
    address.copy_from_slice(&hash[..32]);
    address
}

pub fn address_to_string(address: &Address) -> String {
    format!("RJ{}", hex::encode(address))
}

pub fn string_to_address(s: &str) -> Option<Address> {
    if !s.starts_with("RJ") {
        return None;
    }
    let hex_part = &s[2..];
    let bytes = hex::decode(hex_part).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut address = [0u8; 32];
    address.copy_from_slice(&bytes);
    Some(address)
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
}
