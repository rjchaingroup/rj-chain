use crate::crypto::{hash_sha512, public_key_to_address, verify_signature};
use crate::{Address, Hash, RJError, Result, Signature};
use serde::{Deserialize, Serialize};

/// Höchstbetrag pro Transaktion (schützt vor Überläufen in Summen)
pub const MAX_AMOUNT: u64 = 1_000_000_000_000_000_000; // 10 Mrd. RJC
/// Höchstmenge eines Tokens (Summe aller Guthaben) – gleiche Grenze wie bei RJC
pub const MAX_TOKEN_SUPPLY: u64 = MAX_AMOUNT;
pub const MAX_TOKEN_DECIMALS: u8 = 18;

/// Was eine Transaktion tut. `Transfer` = RJC senden (wie bisher, gleiche Signatur wie v2).
/// Token-Aktionen bewegen kein RJC (`amount` = 0); die Gebühr wird immer in RJC bezahlt.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TxAction {
    #[default]
    Transfer,
    /// Neuen Token anlegen; die Anfangsmenge geht an den Absender
    TokenCreate {
        symbol: String,
        name: String,
        decimals: u8,
        #[serde(with = "crate::u64str")]
        supply: u64,
        /// darf der Ersteller später nachprägen?
        mintable: bool,
    },
    /// Token an `to` senden
    TokenTransfer {
        symbol: String,
        #[serde(with = "crate::u64str")]
        amount: u64,
    },
    /// Nachprägen (nur Ersteller, nur wenn `mintable`) – geht an `to`
    TokenMint {
        symbol: String,
        #[serde(with = "crate::u64str")]
        amount: u64,
    },
    /// Eigene Token vernichten
    TokenBurn {
        symbol: String,
        #[serde(with = "crate::u64str")]
        amount: u64,
    },
    /// Hash time lock: lock `amount` of `asset` ("RJC" or a token symbol) for `to`. `to` can claim it
    /// with the secret whose SHA-256 is `hashlock` before `timelock` (unix seconds); after that the
    /// sender gets it back. SHA-256 + absolute time = the same lock Bitcoin uses → atomic swaps.
    /// The lock's id is htlc_id(chain_id, from, nonce), so it is known before the tx is included.
    HtlcLock {
        asset: String,
        #[serde(with = "crate::u64str")]
        amount: u64,
        #[serde(with = "crate::hexbytes")]
        hashlock: Vec<u8>,
        timelock: i64,
    },
    /// Claim a lock with its secret (anyone may send it; the funds always go to the lock's
    /// recipient, which must be `to`)
    HtlcClaim {
        id: Hash,
        #[serde(with = "crate::hexbytes")]
        preimage: Vec<u8>,
    },
    /// Return an expired lock to its sender (anyone may send it; `to` must be the lock's sender)
    HtlcRefund { id: Hash },
}

pub const HTLC_MIN_SECS: i64 = 60;
pub const HTLC_MAX_SECS: i64 = 365 * 24 * 3600;
pub const HTLC_MAX_PREIMAGE: usize = 64;

/// Id of the lock created by (from, nonce) on chain_id
pub fn htlc_id(chain_id: &str, from: &Address, nonce: u64) -> Hash {
    hash_sha512(&bincode::serialize(&("RJ-HTLC-ID-v1", chain_id, from, nonce)).unwrap())
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
}

/// Height from which HTLCs are allowed. Networks that existed before HTLCs switch them on only
/// after all validators run a version that knows them (a coordinated upgrade).
pub fn htlc_activation(chain_id: &str) -> u64 {
    match chain_id {
        "rj-testnet-1" | "rj-testnet-2" => u64::MAX,
        _ => 0,
    }
}

impl TxAction {
    pub fn is_transfer(&self) -> bool {
        matches!(self, TxAction::Transfer)
    }
    pub fn symbol(&self) -> Option<&str> {
        match self {
            TxAction::Transfer => None,
            TxAction::TokenCreate { symbol, .. }
            | TxAction::TokenTransfer { symbol, .. }
            | TxAction::TokenMint { symbol, .. }
            | TxAction::TokenBurn { symbol, .. } => Some(symbol),
            TxAction::HtlcLock { asset, .. } => if asset == "RJC" { None } else { Some(asset) },
            TxAction::HtlcClaim { .. } | TxAction::HtlcRefund { .. } => None,
        }
    }
    pub fn kind(&self) -> &'static str {
        match self {
            TxAction::Transfer => "transfer",
            TxAction::TokenCreate { .. } => "token_create",
            TxAction::TokenTransfer { .. } => "token_transfer",
            TxAction::TokenMint { .. } => "token_mint",
            TxAction::TokenBurn { .. } => "token_burn",
            TxAction::HtlcLock { .. } => "htlc_lock",
            TxAction::HtlcClaim { .. } => "htlc_claim",
            TxAction::HtlcRefund { .. } => "htlc_refund",
        }
    }
    pub fn is_htlc(&self) -> bool {
        matches!(self, TxAction::HtlcLock { .. } | TxAction::HtlcClaim { .. } | TxAction::HtlcRefund { .. })
    }
}

/// Token-Symbol: 2–10 Zeichen, Großbuchstaben/Ziffern, beginnt mit Buchstabe; „RJC“ ist reserviert
pub fn valid_symbol(s: &str) -> bool {
    let b = s.as_bytes();
    (2..=10).contains(&b.len())
        && b[0].is_ascii_uppercase()
        && b.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        && s != "RJC"
}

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
    /// Art der Transaktion (fehlt = RJC-Überweisung)
    #[serde(default, skip_serializing_if = "TxAction::is_transfer")]
    pub action: TxAction,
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
            action: TxAction::Transfer,
        }
    }

    /// Neue (unsignierte) Token-Transaktion; `to` = Empfänger (bei Create/Burn der Absender selbst)
    pub fn new_token(chain_id: &str, from: Address, to: Address, action: TxAction, fee: u64, nonce: u64) -> Self {
        let mut tx = Transaction::new(chain_id, from, to, 0, fee, nonce);
        tx.action = action;
        tx
    }

    /// Zu signierende Daten (ohne Signatur). Mit Domänen-Präfix, damit eine Signatur
    /// nie als Signatur für einen anderen Datentyp (Record, Block) missbraucht werden kann.
    pub fn signable_data(&self) -> Vec<u8> {
        // Token-Aktionen: eigener Präfix + alle Felder ausdrücklich in fester Reihenfolge
        // (einfach in anderen Sprachen nachzubauen: Strings = u64-Länge + Bytes, Zahlen little-endian)
        if self.action.is_htlc() {
            let none = Hash::zero();
            let (asset, amount, hashlock, timelock, id, preimage): (&str, u64, &[u8], i64, &Hash, &[u8]) = match &self.action {
                TxAction::HtlcLock { asset, amount, hashlock, timelock } => (asset, *amount, hashlock, *timelock, &none, &[]),
                TxAction::HtlcClaim { id, preimage } => ("", 0, &[], 0, id, preimage),
                TxAction::HtlcRefund { id } => ("", 0, &[], 0, id, &[]),
                _ => unreachable!(),
            };
            return bincode::serialize(&(
                "RJ-HTLC-v1",
                &self.chain_id,
                &self.from,
                &self.to,
                self.amount,
                self.fee,
                self.nonce,
                self.timestamp,
                self.action.kind(),
                asset,
                amount,
                hashlock,
                timelock,
                id.as_bytes().as_slice(),
                preimage,
            ))
            .unwrap();
        }
        if !self.action.is_transfer() {
            let (sym, name, decimals, qty, mintable): (&str, &str, u8, u64, bool) = match &self.action {
                TxAction::TokenCreate { symbol, name, decimals, supply, mintable } => (symbol, name, *decimals, *supply, *mintable),
                TxAction::TokenTransfer { symbol, amount } | TxAction::TokenMint { symbol, amount } | TxAction::TokenBurn { symbol, amount } => (symbol, "", 0, *amount, false),
                _ => unreachable!(),
            };
            return bincode::serialize(&(
                "RJ-TOKEN-v1",
                &self.chain_id,
                &self.from,
                &self.to,
                self.amount,
                self.fee,
                self.nonce,
                self.timestamp,
                self.action.kind(),
                sym,
                name,
                decimals,
                qty,
                mintable,
            ))
            .unwrap();
        }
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
        if self.fee > MAX_AMOUNT {
            return Err(RJError::InvalidTransaction("Fee too large".into()));
        }
        if self.action.is_htlc() {
            return self.validate_htlc_action();
        }
        if !self.action.is_transfer() {
            return self.validate_token_action();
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

    fn validate_token_action(&self) -> Result<()> {
        let bad = |m: &str| Err(RJError::InvalidTransaction(m.to_string()));
        if self.amount != 0 {
            return bad("Token transactions must not move RJC (amount must be 0)");
        }
        let sym = self.action.symbol().unwrap_or("");
        if !valid_symbol(sym) {
            return bad("Invalid token symbol (2-10 chars A-Z/0-9, starts with a letter, not RJC)");
        }
        match &self.action {
            TxAction::TokenCreate { name, decimals, supply, mintable, .. } => {
                let n = name.trim();
                if n.is_empty() || n.chars().count() > 40 || n.chars().any(|c| c.is_control()) || n != name {
                    return bad("Token name: 1-40 printable characters, no leading/trailing spaces");
                }
                if *decimals > MAX_TOKEN_DECIMALS {
                    return bad("Token decimals must be 0-18");
                }
                if *supply > MAX_TOKEN_SUPPLY {
                    return bad("Token supply too large");
                }
                if *supply == 0 && !*mintable {
                    return bad("A token without supply must be mintable");
                }
                if self.to != self.from {
                    return bad("Token create: 'to' must be the creator");
                }
            }
            TxAction::TokenTransfer { amount, .. } => {
                if *amount == 0 || *amount > MAX_TOKEN_SUPPLY {
                    return bad("Token amount must be > 0");
                }
                if self.to == self.from {
                    return bad("Cannot send to self");
                }
            }
            TxAction::TokenMint { amount, .. } => {
                if *amount == 0 || *amount > MAX_TOKEN_SUPPLY {
                    return bad("Token amount must be > 0");
                }
            }
            TxAction::TokenBurn { amount, .. } => {
                if *amount == 0 || *amount > MAX_TOKEN_SUPPLY {
                    return bad("Token amount must be > 0");
                }
                if self.to != self.from {
                    return bad("Token burn: 'to' must be the sender");
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn validate_htlc_action(&self) -> Result<()> {
        let bad = |m: &str| Err(RJError::InvalidTransaction(m.to_string()));
        if self.amount != 0 {
            return bad("HTLC transactions carry their amount in the action (amount must be 0)");
        }
        match &self.action {
            TxAction::HtlcLock { asset, amount, hashlock, timelock } => {
                if asset != "RJC" && !valid_symbol(asset) {
                    return bad("HTLC asset must be RJC or a token symbol");
                }
                if *amount == 0 || *amount > MAX_AMOUNT {
                    return bad("HTLC amount must be > 0");
                }
                if hashlock.len() != 32 {
                    return bad("HTLC hashlock must be a SHA-256 hash (32 bytes)");
                }
                if *timelock <= 0 {
                    return bad("HTLC timelock must be a unix time");
                }
                if self.to == self.from {
                    return bad("HTLC recipient must be another address");
                }
            }
            TxAction::HtlcClaim { preimage, .. } => {
                if preimage.is_empty() || preimage.len() > HTLC_MAX_PREIMAGE {
                    return bad("HTLC secret must be 1-64 bytes");
                }
            }
            TxAction::HtlcRefund { .. } => {}
            _ => unreachable!(),
        }
        Ok(())
    }

    /// All RJC this tx takes from the sender: amount + fee, plus RJC locked by an HTLC
    pub fn rjc_spend(&self) -> Result<u64> {
        let locked = match &self.action { TxAction::HtlcLock { asset, amount, .. } if asset == "RJC" => *amount, _ => 0 };
        self.total_cost()?.checked_add(locked).ok_or_else(|| RJError::InvalidTransaction("Amount + fee overflow".into()))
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
