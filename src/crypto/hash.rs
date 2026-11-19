use sha2::{Sha512, Digest};
use crate::Hash;

/// Calculate SHA-512 hash of data
pub fn hash_sha512(data: &[u8]) -> Hash {
    let mut hasher = Sha512::new();
    hasher.update(data);
    let result = hasher.finalize();
    
    let mut hash_bytes = [0u8; 64];
    hash_bytes.copy_from_slice(&result);
    Hash::new(hash_bytes)
}

/// Calculate double SHA-512 hash (for extra security)
pub fn double_hash(data: &[u8]) -> Hash {
    let first_hash = hash_sha512(data);
    hash_sha512(first_hash.as_bytes())
}

/// Convert hash to hex string for display
pub fn hash_to_hex(hash: &Hash) -> String {
    hex::encode(hash.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha512_hash() {
        let data = b"Hello RJ Chain!";
        let hash = hash_sha512(data);
        
        // SHA-512 should produce 64 bytes
        assert_eq!(hash.as_bytes().len(), 64);
        
        // Same input should produce same hash
        let hash2 = hash_sha512(data);
        assert_eq!(hash, hash2);
    }

    #[test]
    fn test_double_hash() {
        let data = b"RJ Chain Genesis";
        let hash1 = hash_sha512(data);
        let hash2 = double_hash(data);
        
        // Double hash should be different from single hash
        assert_ne!(hash1, hash2);
    }

    #[test]
    fn test_hash_to_hex() {
        let data = b"test";
        let hash = hash_sha512(data);
        let hex_string = hash_to_hex(&hash);
        
        // Hex string should be 128 characters (64 bytes * 2)
        assert_eq!(hex_string.len(), 128);
    }
}
