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
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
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

    // ---- since rj-testnet-3 (see ext_activation) – signed as "RJ-EXT-v1", stored as JSON ----
    /// New multisig wallet: `threshold` of `owners` must approve every payment. The wallet's
    /// address is msig_address(chain_id, from, nonce) – nobody holds a key for it. `to` = sender.
    MultisigCreate {
        #[serde(with = "crate::hexaddrs")]
        owners: Vec<Address>,
        threshold: u8,
    },
    /// An owner proposes an operation for `wallet` (and approves it). Executes as soon as
    /// `threshold` owners approved, before `expires` (unix seconds). Proposal id =
    /// msig_proposal_id(chain_id, from, nonce). `to` = wallet.
    MultisigPropose {
        #[serde(with = "crate::hexaddr")]
        wallet: Address,
        op: MsigOp,
        expires: i64,
        /// optional unique reference per wallet (bridges: the burn event on the other chain) –
        /// a second proposal with the same reference is refused while the first is open or executed
        #[serde(default, skip_serializing_if = "String::is_empty")]
        reference: String,
    },
    /// An owner approves a proposal (executes it when the threshold is reached). `to` = wallet.
    MultisigApprove { proposal: Hash },
    /// The proposer withdraws an open proposal. `to` = wallet.
    MultisigCancel { proposal: Hash },
    /// Token owner hands the token (mint right) to `to` – e.g. to a multisig wallet (bridges)
    TokenSetOwner { symbol: String },
    /// DEX: add liquidity to the RJC/`symbol` pool (creates it if missing). Pays `rjc` RJC and the
    /// matching amount of tokens (at most `token_max`); gets pool shares (at least `min_shares`).
    PoolAdd {
        symbol: String,
        #[serde(with = "crate::u64str")]
        rjc: u64,
        #[serde(with = "crate::u64str")]
        token_max: u64,
        #[serde(with = "crate::u64str")]
        min_shares: u64,
        deadline: i64,
    },
    /// DEX: return pool shares for RJC + tokens (at least the given minimums)
    PoolRemove {
        symbol: String,
        #[serde(with = "crate::u64str")]
        shares: u64,
        #[serde(with = "crate::u64str")]
        min_rjc: u64,
        #[serde(with = "crate::u64str")]
        min_token: u64,
        deadline: i64,
    },
    /// DEX: swap against the pool (constant product, 0.3 % fee for the liquidity providers).
    /// `sell_rjc` = pay RJC and get tokens, otherwise the other way round. Fails if less than
    /// `min_out` would come out (slippage protection) or after `deadline`.
    Swap {
        symbol: String,
        sell_rjc: bool,
        #[serde(with = "crate::u64str")]
        amount_in: u64,
        #[serde(with = "crate::u64str")]
        min_out: u64,
        deadline: i64,
    },
    /// Staking: bond RJC; the sender's key becomes a validator candidate (`to` = sender)
    Stake {
        #[serde(with = "crate::u64str")]
        amount: u64,
    },
    /// Staking: start unbonding (stays slashable until released after the unbonding period)
    Unstake {
        #[serde(with = "crate::u64str")]
        amount: u64,
    },
    /// Staking: pay out all unbonded RJC whose unbonding period is over (to the payout address
    /// if one is set, otherwise to the staker)
    Withdraw,
    /// Staking: where withdrawn stake goes (a cold wallet). `to` = the staker. The first time it is
    /// set by the staker itself; after that ONLY the current payout address can change it – so a
    /// stolen validator (hot) key can never redirect the stake.
    StakePayout {
        #[serde(with = "crate::hexaddr")]
        payout: Address,
    },
    /// Proof that a validator signed two conflicting finality votes → its stake is slashed
    SlashVotes { a: Box<crate::consensus::finality::Vote>, b: Box<crate::consensus::finality::Vote> },
    /// Proof that a validator signed two different blocks for the same slot → slashed
    SlashBlocks { a: Box<BlockHeader>, b: Box<BlockHeader> },
    /// RJC transfer (`amount` to `to`) with a short note – e.g. the destination address for a
    /// bridge deposit or an exchange's deposit reference
    TransferMemo { memo: String },
    /// RANDAO: the staker (`to` = sender) commits to a new hash chain for its block reveals.
    /// `generation` must be higher than the current one, so a revealed chain is never reused.
    RandaoCommit {
        generation: u32,
        commit: Hash,
    },
    /// Delegation: bond RJC with the validator `to` without running a node. The delegator gets
    /// shares of the validator's delegation pool; fees earned by the validator flow into the pool
    /// (minus its commission), slashing shrinks it by the same percentage as the validator's stake.
    Delegate {
        #[serde(with = "crate::u64str")]
        amount: u64,
    },
    /// Delegation: start unbonding `amount` RJC from validator `to` (stays slashable until released)
    Undelegate {
        #[serde(with = "crate::u64str")]
        amount: u64,
    },
    /// Delegation: pay out everything unbonded from validator `to` whose unbonding period is over
    WithdrawDelegation,
    /// Validator (`to` = sender): commission in basis points (100 = 1 %) on the delegators' part of
    /// its fees. A raise takes effect only after the unbonding period, so delegators can leave first.
    SetCommission { bps: u16 },
    /// Governance: propose a parameter change or an upgrade signal (`to` = sender). Needs at least
    /// min_stake of own or delegated stake and the token creation fee. Id = gov::proposal_id(chain_id, from, nonce).
    GovPropose { change: crate::blockchain::gov::GovChange, title: String },
    /// Governance: vote yes / no / abstain (`to` = sender); a later vote replaces the earlier one.
    /// Weight = own bonded stake + delegations, counted when the vote ends.
    GovVote { proposal: Hash, choice: crate::blockchain::gov::GovChoice },
}

/// Highest commission (100 %)
pub const MAX_COMMISSION_BPS: u16 = 10_000;

pub const MAX_MEMO: usize = 128;

/// What a multisig proposal does
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum MsigOp {
    /// Pay `amount` of `asset` ("RJC" or a token) from the wallet to `to`
    Transfer {
        asset: String,
        #[serde(with = "crate::hexaddr")]
        to: Address,
        #[serde(with = "crate::u64str")]
        amount: u64,
    },
    /// Mint a token owned by the wallet (bridges: wrapped assets)
    TokenMint {
        symbol: String,
        #[serde(with = "crate::hexaddr")]
        to: Address,
        #[serde(with = "crate::u64str")]
        amount: u64,
    },
    /// Replace owners and threshold
    SetOwners {
        #[serde(with = "crate::hexaddrs")]
        owners: Vec<Address>,
        threshold: u8,
    },
}

/// A block header as evidence (everything the block hash covers, plus the signature)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BlockHeader {
    pub height: u64,
    pub timestamp: i64,
    pub previous_hash: Hash,
    pub transactions_root: Hash,
    pub records_root: Hash,
    #[serde(with = "crate::hexbytes")]
    pub producer: Vec<u8>,
    #[serde(with = "crate::hexbytes")]
    pub signature: Vec<u8>,
    /// RANDAO reveal of the block (part of its hash on RANDAO networks). Omitted when None, so
    /// older evidence keeps its signed bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub randao_reveal: Option<Hash>,
    /// State root of the block (part of its hash on networks with a state root)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_root: Option<Hash>,
}

pub const MSIG_MAX_OWNERS: usize = 20;
pub const MSIG_MAX_OPEN_PROPOSALS: usize = 32;
pub const PROPOSAL_MAX_SECS: i64 = 30 * 24 * 3600;

/// Address of the multisig wallet created by (from, nonce). Different domain than key addresses
/// (SHA-512 of a public key), so no key can ever belong to it.
pub fn msig_address(chain_id: &str, from: &Address, nonce: u64) -> Address {
    let h = hash_sha512(&bincode::serialize(&("RJ-MSIG-ADDR-v1", chain_id, from, nonce)).unwrap());
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    a
}
pub fn msig_proposal_id(chain_id: &str, from: &Address, nonce: u64) -> Hash {
    hash_sha512(&bincode::serialize(&("RJ-MSIG-PROP-v1", chain_id, from, nonce)).unwrap())
}

/// Height from which multisig, DEX, token owner change and staking transactions are allowed
pub fn ext_activation(chain_id: &str) -> u64 {
    match chain_id {
        "rj-testnet-1" | "rj-testnet-2" => u64::MAX,
        _ => 0,
    }
}

fn valid_owners(owners: &[Address], threshold: u8) -> std::result::Result<(), &'static str> {
    if owners.is_empty() || owners.len() > MSIG_MAX_OWNERS {
        return Err("Multisig needs 1-20 owners");
    }
    let mut s = owners.to_vec();
    s.sort();
    s.dedup();
    if s.len() != owners.len() {
        return Err("Multisig owners must be different");
    }
    if threshold == 0 || threshold as usize > owners.len() {
        return Err("Multisig threshold must be 1..=number of owners");
    }
    Ok(())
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
            TxAction::TokenSetOwner { symbol }
            | TxAction::PoolAdd { symbol, .. }
            | TxAction::PoolRemove { symbol, .. }
            | TxAction::Swap { symbol, .. } => Some(symbol),
            _ => None,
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
            TxAction::MultisigCreate { .. } => "multisig_create",
            TxAction::MultisigPropose { .. } => "multisig_propose",
            TxAction::MultisigApprove { .. } => "multisig_approve",
            TxAction::MultisigCancel { .. } => "multisig_cancel",
            TxAction::TokenSetOwner { .. } => "token_set_owner",
            TxAction::PoolAdd { .. } => "pool_add",
            TxAction::PoolRemove { .. } => "pool_remove",
            TxAction::Swap { .. } => "swap",
            TxAction::Stake { .. } => "stake",
            TxAction::Unstake { .. } => "unstake",
            TxAction::Withdraw => "withdraw",
            TxAction::StakePayout { .. } => "stake_payout",
            TxAction::SlashVotes { .. } => "slash_votes",
            TxAction::SlashBlocks { .. } => "slash_blocks",
            TxAction::TransferMemo { .. } => "transfer_memo",
            TxAction::RandaoCommit { .. } => "randao_commit",
            TxAction::Delegate { .. } => "delegate",
            TxAction::Undelegate { .. } => "undelegate",
            TxAction::WithdrawDelegation => "withdraw_delegation",
            TxAction::SetCommission { .. } => "set_commission",
            TxAction::GovPropose { .. } => "gov_propose",
            TxAction::GovVote { .. } => "gov_vote",
        }
    }
    /// Actions added with rj-testnet-3 (multisig, DEX, owner change, staking)
    pub fn is_ext(&self) -> bool {
        !self.is_transfer() && !self.is_htlc() && !matches!(self,
            TxAction::TokenCreate { .. } | TxAction::TokenTransfer { .. } | TxAction::TokenMint { .. } | TxAction::TokenBurn { .. })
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

    /// Bytes the transaction takes: signed data + signature + public key (basis of the fee per byte)
    pub fn size(&self) -> usize {
        self.signable_data().len() + self.signature.len() + self.public_key.len()
    }

    /// Zu signierende Daten (ohne Signatur). Mit Domänen-Präfix, damit eine Signatur
    /// nie als Signatur für einen anderen Datentyp (Record, Block) missbraucht werden kann.
    pub fn signable_data(&self) -> Vec<u8> {
        // Actions since testnet-3: the action itself as JSON (fixed field order, numbers > 2^53
        // as strings) – simple to rebuild in JavaScript or any other language
        if self.action.is_ext() {
            return bincode::serialize(&(
                "RJ-EXT-v1",
                &self.chain_id,
                &self.from,
                &self.to,
                self.amount,
                self.fee,
                self.nonce,
                self.timestamp,
                self.action.kind(),
                serde_json::to_string(&self.action).unwrap(),
            ))
            .unwrap();
        }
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
        if self.action.is_ext() {
            return self.validate_ext_action();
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

    fn validate_ext_action(&self) -> Result<()> {
        let bad = |m: &str| Err(RJError::InvalidTransaction(m.to_string()));
        if let TxAction::TransferMemo { memo } = &self.action {
            if self.amount == 0 || self.amount > MAX_AMOUNT || self.from == self.to {
                return bad("Transfer: amount must be > 0 and the recipient another address");
            }
            if memo.is_empty() || memo.len() > MAX_MEMO || memo.chars().any(|c| c.is_control()) {
                return bad("Memo: 1-128 bytes, no control characters");
            }
            return Ok(());
        }
        if self.amount != 0 {
            return bad("This transaction type carries its amounts in the action (amount must be 0)");
        }
        let amt_ok = |a: u64| a > 0 && a <= MAX_AMOUNT;
        match &self.action {
            TxAction::MultisigCreate { owners, threshold } => {
                if let Err(e) = valid_owners(owners, *threshold) {
                    return bad(e);
                }
                if self.to != self.from {
                    return bad("Multisig create: 'to' must be the sender");
                }
            }
            TxAction::MultisigPropose { wallet, op, expires, reference } => {
                if reference.len() > MAX_MEMO || reference.chars().any(|c| c.is_control()) {
                    return bad("Reference: at most 128 bytes, no control characters");
                }
                if self.to != *wallet {
                    return bad("Multisig propose: 'to' must be the wallet");
                }
                if *expires <= 0 {
                    return bad("Proposal expiry must be a unix time");
                }
                match op {
                    MsigOp::Transfer { asset, amount, to } => {
                        if asset != "RJC" && !valid_symbol(asset) {
                            return bad("Asset must be RJC or a token symbol");
                        }
                        if !amt_ok(*amount) {
                            return bad("Amount must be > 0");
                        }
                        if to == wallet {
                            return bad("Cannot pay the wallet itself");
                        }
                    }
                    MsigOp::TokenMint { symbol, amount, .. } => {
                        if !valid_symbol(symbol) || !amt_ok(*amount) {
                            return bad("Invalid token mint");
                        }
                    }
                    MsigOp::SetOwners { owners, threshold } => {
                        if let Err(e) = valid_owners(owners, *threshold) {
                            return bad(e);
                        }
                    }
                }
            }
            TxAction::MultisigApprove { .. } | TxAction::MultisigCancel { .. } => {}
            TxAction::TokenSetOwner { symbol } => {
                if !valid_symbol(symbol) {
                    return bad("Invalid token symbol");
                }
                if self.to == self.from {
                    return bad("New owner must be another address");
                }
            }
            TxAction::PoolAdd { symbol, rjc, token_max, deadline, .. } => {
                if !valid_symbol(symbol) || !amt_ok(*rjc) || !amt_ok(*token_max) || *deadline <= 0 {
                    return bad("Invalid pool deposit");
                }
            }
            TxAction::PoolRemove { symbol, shares, deadline, .. } => {
                if !valid_symbol(symbol) || !amt_ok(*shares) || *deadline <= 0 {
                    return bad("Invalid pool withdrawal");
                }
            }
            TxAction::Swap { symbol, amount_in, deadline, .. } => {
                if !valid_symbol(symbol) || !amt_ok(*amount_in) || *deadline <= 0 {
                    return bad("Invalid swap");
                }
            }
            TxAction::Stake { amount } | TxAction::Unstake { amount } => {
                if !amt_ok(*amount) {
                    return bad("Amount must be > 0");
                }
            }
            TxAction::StakePayout { payout } => {
                if *payout == [0u8; 32] {
                    return bad("Invalid payout address");
                }
            }
            TxAction::RandaoCommit { .. } => {}
            TxAction::Delegate { amount } | TxAction::Undelegate { amount } => {
                if !amt_ok(*amount) {
                    return bad("Amount must be > 0");
                }
                if self.to == self.from {
                    return bad("'to' must be the validator, not the sender");
                }
            }
            TxAction::WithdrawDelegation => {
                if self.to == self.from {
                    return bad("'to' must be the validator, not the sender");
                }
            }
            TxAction::SetCommission { bps } => {
                if *bps > MAX_COMMISSION_BPS {
                    return bad("Commission above 100 %");
                }
            }
            TxAction::GovPropose { change, title } => {
                if title.trim().is_empty() || title.len() > crate::blockchain::gov::GOV_MAX_TITLE || title.chars().any(|c| c.is_control()) {
                    return bad("Proposal title: 1-128 bytes, no control characters");
                }
                if let Err(e) = crate::blockchain::gov::check_change(change) {
                    return Err(RJError::InvalidTransaction(e));
                }
            }
            TxAction::GovVote { .. } => {}
            TxAction::Withdraw | TxAction::SlashVotes { .. } | TxAction::SlashBlocks { .. } => {}
            _ => unreachable!(),
        }
        if matches!(self.action, TxAction::PoolAdd { .. } | TxAction::PoolRemove { .. } | TxAction::Swap { .. }
            | TxAction::Stake { .. } | TxAction::Unstake { .. } | TxAction::Withdraw | TxAction::RandaoCommit { .. } | TxAction::SetCommission { .. }
            | TxAction::GovPropose { .. } | TxAction::GovVote { .. }) && self.to != self.from {
            return bad("'to' must be the sender");
        }
        Ok(())
    }

    /// All RJC this tx takes from the sender: amount + fee, plus RJC locked by an HTLC
    pub fn rjc_spend(&self) -> Result<u64> {
        let locked = match &self.action {
            TxAction::HtlcLock { asset, amount, .. } if asset == "RJC" => *amount,
            TxAction::Stake { amount } | TxAction::Delegate { amount } => *amount,
            TxAction::PoolAdd { rjc, .. } => *rjc,
            TxAction::Swap { sell_rjc: true, amount_in, .. } => *amount_in,
            _ => 0,
        };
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
