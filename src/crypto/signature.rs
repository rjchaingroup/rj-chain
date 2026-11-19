//! Post-Quanten-Signaturen mit ML-DSA-44 (NIST FIPS 204), leerer Kontext.
//! Umsetzung: RustCrypto `ml-dsa` (reines Rust, gepflegt) – ersetzt das archivierte PQClean/pqcrypto.
//!
//! Geheimer Schlüssel in zwei Formaten:
//! - 32 Bytes  = Seed (empfohlenes Format nach FIPS 204, für alle neuen Schlüssel)
//! - 2560 Bytes = erweiterter Schlüssel (älteres Format, wird weiter gelesen)
//! Signaturen: 2420 Bytes, "hedged" (mit frischem Zufall), byte-kompatibel zum Standard.
use crate::{RJError, Result, Signature};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, Keypair as _, MlDsa44, SigningKey, VerifyingKey, B32};
use serde::{Deserialize, Serialize};

pub const PUBLIC_KEY_LEN: usize = 1312;
pub const SEED_LEN: usize = 32;
pub const EXPANDED_SECRET_LEN: usize = 2560;
pub const SIGNATURE_LEN: usize = 2420;

#[derive(Clone, Serialize, Deserialize)]
pub struct KeyPair {
    #[serde(with = "crate::hexbytes")]
    pub public_key: Vec<u8>,
    #[serde(with = "crate::hexbytes")]
    pub secret_key: Vec<u8>,
}

impl std::fmt::Debug for KeyPair {
    // Geheimen Schlüssel nie in Logs ausgeben
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyPair {{ public_key: {}…, secret_key: <verborgen> }}", hex::encode(&self.public_key[..8.min(self.public_key.len())]))
    }
}

fn random32() -> Result<[u8; 32]> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|e| RJError::CryptoError(format!("Zufallsquelle: {}", e)))?;
    Ok(b)
}

fn seed_from(bytes: &[u8]) -> B32 {
    B32::try_from(bytes).expect("32 bytes")
}

/// Erweiterten Schlüssel aus Seed (32 B) oder altem Format (2560 B) bilden.
fn expanded(secret: &[u8]) -> Result<ExpandedSigningKey<MlDsa44>> {
    match secret.len() {
        SEED_LEN => Ok(ExpandedSigningKey::<MlDsa44>::from_seed(&seed_from(secret))),
        EXPANDED_SECRET_LEN => {
            let enc = ml_dsa::ExpandedSigningKeyBytes::<MlDsa44>::try_from(secret).map_err(|_| RJError::CryptoError("Invalid secret key".into()))?;
            // Das alte Format wird von ml-dsa nicht geprüft und kann bei kaputten Daten "panicken" -> abfangen
            #[allow(deprecated)]
            std::panic::catch_unwind(|| ExpandedSigningKey::<MlDsa44>::from_expanded(&enc)).map_err(|_| RJError::CryptoError("Invalid secret key".into()))
        }
        n => Err(RJError::CryptoError(format!("Invalid secret key length {}", n))),
    }
}

impl KeyPair {
    /// Neues Schlüsselpaar; der geheime Schlüssel ist ein 32-Byte-Seed
    pub fn generate() -> Self {
        let seed = random32().expect("Zufallsquelle nicht verfügbar");
        let sk = SigningKey::<MlDsa44>::from_seed(&seed_from(&seed));
        KeyPair { public_key: sk.verifying_key().encode().to_vec(), secret_key: seed.to_vec() }
    }

    /// Prüft, ob die Bytes gültige ML-DSA-44-Schlüssel sind und zusammenpassen.
    pub fn check(&self) -> Result<()> {
        if self.public_key.len() != PUBLIC_KEY_LEN {
            return Err(RJError::CryptoError("Invalid public key".into()));
        }
        if self.secret_key.len() == SEED_LEN {
            let derived = SigningKey::<MlDsa44>::from_seed(&seed_from(&self.secret_key)).verifying_key().encode();
            if derived.as_slice() != self.public_key.as_slice() {
                return Err(RJError::CryptoError("Public and secret key do not match".into()));
            }
        }
        let probe = b"rj-chain key check";
        let sig = self.sign(probe)?;
        if !verify_signature(probe, &sig, &self.public_key)? {
            return Err(RJError::CryptoError("Public and secret key do not match".into()));
        }
        Ok(())
    }

    /// Signiert nach FIPS 204 (ML-DSA.Sign, leerer Kontext, hedged mit 32 Byte frischem Zufall)
    pub fn sign(&self, data: &[u8]) -> Result<Signature> {
        let esk = expanded(&self.secret_key)?;
        let rnd = B32::from(random32()?);
        // M' = 0x00 || len(ctx)=0 || ctx (leer) || M  – genau wie ML-DSA.Sign mit leerem Kontext
        let sig = esk.sign_internal(&[&[0u8, 0u8], data], &rnd);
        Ok(sig.encode().to_vec())
    }
}

/// Prüft eine getrennte ML-DSA-44-Signatur. Ungültiger Schlüssel -> Fehler, ungültige Signatur -> false.
pub fn verify_signature(data: &[u8], signature: &Signature, public_key: &[u8]) -> Result<bool> {
    let pk_enc = EncodedVerifyingKey::<MlDsa44>::try_from(public_key).map_err(|_| RJError::CryptoError("Invalid public key".into()))?;
    let vk = VerifyingKey::<MlDsa44>::decode(&pk_enc);
    let Ok(sig_enc) = EncodedSignature::<MlDsa44>::try_from(signature.as_slice()) else { return Ok(false) };
    let Some(sig) = ml_dsa::Signature::<MlDsa44>::decode(&sig_enc) else { return Ok(false) };
    Ok(vk.verify_with_context(data, &[], &sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keypair_generation() {
        let keypair = KeyPair::generate();
        assert_eq!(keypair.public_key.len(), 1312);
        assert_eq!(keypair.secret_key.len(), 32);
        keypair.check().unwrap();
    }

    #[test]
    fn test_sign_and_verify() {
        let keypair = KeyPair::generate();
        let data = b"RJ Chain Transaction";
        let signature = keypair.sign(data).unwrap();
        assert_eq!(signature.len(), 2420);
        assert!(verify_signature(data, &signature, &keypair.public_key).unwrap());
        assert!(!verify_signature(b"Wrong data", &signature, &keypair.public_key).unwrap());
        let other = KeyPair::generate();
        assert!(!verify_signature(data, &signature, &other.public_key).unwrap());
        assert!(!verify_signature(data, &vec![0u8; 10], &keypair.public_key).unwrap());
    }

    #[test]
    fn test_debug_hides_secret() {
        let kp = KeyPair::generate();
        let s = format!("{:?}", kp);
        assert!(s.contains("verborgen"));
        assert!(!s.contains(&hex::encode(&kp.secret_key[..16])));
    }
}
