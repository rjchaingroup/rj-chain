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
    /// Proof of stake (since rj-testnet-3). None = proof of authority with the fixed `authorities`.
    /// Omitted from the hash when None, so older genesis files keep their hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staking: Option<StakingConfig>,
    /// Locked insider allocations (founder, team, investors) released over time. The coins are
    /// part of `allocations`; until released they cannot leave the account (no transfer, fee,
    /// stake, pool or HTLC). Omitted from the hash when empty, so older genesis files keep their hash.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vesting: Vec<Vesting>,
    /// Extra fee per byte of the signed transaction (on top of `min_fee`), so large transactions
    /// pay for the space they take. Omitted from the hash when 0.
    #[serde(default, skip_serializing_if = "is_zero", with = "crate::u64str")]
    pub fee_per_byte: u64,
    /// Percent of every transaction fee that is burned (leaves the supply); the rest goes to the
    /// producer and its delegators. Omitted from the hash when 0.
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub fee_burn_pct: u8,
    /// Every block carries the Merkle root of the state after the previous block (see
    /// blockchain::state). Omitted from the hash when false, so older genesis files keep their hash.
    #[serde(default, skip_serializing_if = "is_false")]
    pub state_root: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}
fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

/// Length of an emission year (365.25 days)
pub const EMISSION_YEAR: i64 = 31_557_600;
/// Default number of years over which the emission is paid out (genesis `emission_years` = 0)
pub const EMISSION_YEARS: u32 = 10;
/// Allowed range for `emission_years` in a genesis
pub const EMISSION_YEARS_MAX: u8 = 30;

/// Coins emitted by `secs` seconds after the genesis, out of `total`, paid out over `years` years
/// (N; 0 = EMISSION_YEARS). Year y (0-based) has the budget total·4^y·5^(N−1−y) / (5^N − 4^N)
/// (each year 80 % of the one before; the last year takes the rounding remainder), paid out
/// linearly over that year. Never decreases, reaches exactly `total` after N years.
/// u128 is enough: total ≤ 10^17 units, 5^29 < 2·10^20.
pub fn emitted(total: u64, years: u8, secs: i64) -> u64 {
    let n: u32 = if years == 0 { EMISSION_YEARS } else { years.min(EMISSION_YEARS_MAX) as u32 };
    if total == 0 || secs <= 0 {
        return 0;
    }
    let denom: u128 = 5u128.pow(n) - 4u128.pow(n);
    let budget = |y: u32| -> u128 {
        if y + 1 == n {
            total as u128 - (0..y).map(|i| total as u128 * 4u128.pow(i) * 5u128.pow(n - 1 - i) / denom).sum::<u128>()
        } else {
            total as u128 * 4u128.pow(y) * 5u128.pow(n - 1 - y) / denom
        }
    };
    let year = (secs / EMISSION_YEAR) as u64;
    if year >= n as u64 {
        return total;
    }
    let y = year as u32;
    let done: u128 = (0..y).map(budget).sum();
    let into = (secs - year as i64 * EMISSION_YEAR) as u128;
    (done + budget(y) * into / EMISSION_YEAR as u128) as u64
}

/// Maximum vesting schedules in a genesis (each transaction checks all of them)
pub const MAX_VESTING: usize = 256;

/// One vesting schedule: nothing is released before `start + cliff_secs`; after that the released
/// part grows linearly from `start` and reaches `amount` at `start + duration_secs`.
/// Example "1-year cliff, 5-year vesting": cliff 1 year, duration 5 years → 20 % at the cliff.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Vesting {
    #[serde(with = "crate::hexaddr")]
    pub address: Address,
    #[serde(with = "crate::u64str")]
    pub amount: u64,
    /// unix time the schedule starts (usually the genesis timestamp)
    pub start: i64,
    pub cliff_secs: i64,
    pub duration_secs: i64,
    /// public purpose, e.g. "founder", "team", "investors" (max. 32 bytes)
    #[serde(default)]
    pub label: String,
}

impl Vesting {
    /// Part of `amount` that is still locked at `time`
    pub fn locked_at(&self, time: i64) -> u64 {
        let elapsed = time.saturating_sub(self.start);
        if elapsed < self.cliff_secs {
            return self.amount;
        }
        if elapsed >= self.duration_secs {
            return 0;
        }
        let released = self.amount as u128 * elapsed as u128 / self.duration_secs as u128;
        self.amount - released as u64
    }
    pub fn is_valid(&self) -> bool {
        self.amount > 0 && self.duration_secs > 0 && self.cliff_secs >= 0 && self.cliff_secs <= self.duration_secs
            && self.start.checked_add(self.duration_secs).is_some() && self.label.len() <= 32
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GenesisStake {
    pub public_key: PubKey,
    #[serde(with = "crate::u64str")]
    pub amount: u64,
    /// RANDAO commitment (generation 0) – required when `StakingConfig::randao` is on
    #[serde(default)]
    pub randao_commit: Option<Hash>,
}

/// Proof of stake parameters. The validator set is recomputed from the bonded stakes every
/// `era_blocks` blocks; a validator's weight (block slots and finality votes) is its stake.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StakingConfig {
    /// Validators at the start (they must also be listed in `authorities`)
    pub genesis_stakes: Vec<GenesisStake>,
    /// Smallest stake that can become a validator
    #[serde(with = "crate::u64str")]
    pub min_stake: u64,
    pub max_validators: u32,
    /// Seconds before unbonded RJC can be withdrawn (slashing still possible until then)
    pub unbonding_secs: i64,
    /// The validator set changes only every this many blocks
    pub era_blocks: u64,
    /// Percent of the stake taken from a validator caught signing conflicting votes/blocks
    pub slash_pct: u8,
    /// Percent of the slashed amount paid to whoever submitted the proof (the rest is burned)
    pub reporter_pct: u8,
    /// New RJC per block for the producer (0 = fees only; tokenomics not decided yet)
    #[serde(default, with = "crate::u64str")]
    pub block_reward: u64,
    /// Unpredictable producer schedule (consensus::randao): every block reveals the next value of
    /// its producer's hash chain. Off for networks created before v0.7.
    #[serde(default)]
    pub randao: bool,
    /// New RJC paid out over `emission_years` years from the genesis time (see `emitted`). Each
    /// block pays what was emitted since the previous block, shared with the producer's
    /// delegators like a fee. Reserved in the genesis: allocations + stakes + this ≤ MAX_SUPPLY.
    /// Omitted from the hash when 0.
    #[serde(default, skip_serializing_if = "is_zero", with = "crate::u64str")]
    pub emission_total: u64,
    /// Years over which `emission_total` is paid out (1–30, chosen per network at the genesis).
    /// 0 = EMISSION_YEARS (10). Omitted from the hash when 0, so older genesis files keep their hash.
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub emission_years: u8,
    /// On-chain governance (stake-weighted votes on parameter changes and upgrade signals).
    /// None = off. Omitted from the hash when None, so older genesis files keep their hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gov: Option<GovConfig>,
}

/// Rules of on-chain governance (see blockchain::gov)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GovConfig {
    /// How long a proposal can be voted on
    pub voting_secs: i64,
    /// Share of the total stake that must vote (yes, no or abstain) for a result to count
    pub quorum_pct: u8,
    /// Delay between a passed parameter change and the time it takes effect
    pub param_delay_secs: i64,
    /// Smallest delay between the end of the vote on an upgrade and its activation
    pub upgrade_delay_secs: i64,
}

impl GovConfig {
    /// Defaults of the white paper: 40 % quorum, parameter changes after 48 h, upgrades after 14 days
    pub fn standard(voting_secs: i64) -> Self {
        GovConfig { voting_secs, quorum_pct: 40, param_delay_secs: 48 * 3600, upgrade_delay_secs: 14 * 24 * 3600 }
    }
    pub fn is_valid(&self) -> bool {
        (60..=90 * 24 * 3600).contains(&self.voting_secs) && (1..=100).contains(&self.quorum_pct)
            && (0..=365 * 24 * 3600).contains(&self.param_delay_secs) && (0..=365 * 24 * 3600).contains(&self.upgrade_delay_secs)
    }
}

/// Validators with their weight (PoA: every authority weight 1; PoS: bonded stake)
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ValidatorSet {
    pub members: Vec<(PubKey, u64)>,
    pub pos: bool,
}

impl ValidatorSet {
    pub fn total(&self) -> u64 {
        self.members.iter().map(|m| m.1).sum()
    }
    pub fn weight(&self, pk: &[u8]) -> u64 {
        self.members.iter().find(|m| m.0 .0 == pk).map_or(0, |m| m.1)
    }
    pub fn contains(&self, pk: &[u8]) -> bool {
        self.weight(pk) > 0
    }
    pub fn len(&self) -> usize {
        self.members.len()
    }
    /// PoA keeps the old rule (≥ 2/3 of the validators, rounded up). PoS needs strictly more than
    /// 2/3 of the stake, so two conflicting quorums always share > 1/3 of the stake.
    pub fn is_quorum(&self, w: u64) -> bool {
        if self.pos {
            (w as u128) * 3 > (self.total() as u128) * 2
        } else {
            w as usize >= crate::consensus::finality::quorum(self.members.len())
        }
    }
    /// Producer of a slot: PoA round robin (unchanged), PoS a stake-weighted pseudo-random pick
    pub fn producer_for_slot(&self, slot: i64) -> &PubKey {
        if !self.pos {
            let n = self.members.len().max(1) as i64;
            return &self.members[slot.rem_euclid(n) as usize].0;
        }
        let h = hash_sha512(&bincode::serialize(&("RJ-SLOT-v1", slot)).unwrap());
        self.pick(&h)
    }
    /// PoS with RANDAO: the pick also depends on the era's random seed
    pub fn producer_for_slot_seeded(&self, slot: i64, seed: &Hash) -> &PubKey {
        let h = hash_sha512(&bincode::serialize(&("RJ-SLOT-v2", seed, slot)).unwrap());
        self.pick(&h)
    }
    fn pick(&self, h: &Hash) -> &PubKey {
        let mut r = u64::from_le_bytes(h[..8].try_into().unwrap()) % self.total().max(1);
        for (pk, w) in &self.members {
            if r < *w {
                return pk;
            }
            r -= w;
        }
        &self.members[0].0
    }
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
    /// Smallest fee a transaction must pay: the minimum plus `fee_per_byte` for every byte of the
    /// signed transaction (the fee field has a fixed width, so the size does not depend on it)
    pub fn required_fee(&self, tx: &crate::blockchain::Transaction) -> u64 {
        let base = self.min_fee.saturating_add(self.fee_per_byte.saturating_mul(tx.size() as u64));
        if matches!(tx.action, crate::blockchain::TxAction::TokenCreate { .. }) { base.max(self.token_create_fee) } else { base }
    }
    /// Part of a fee that is burned
    pub fn fee_burn(&self, fee: u64) -> u64 {
        (fee as u128 * self.fee_burn_pct.min(100) as u128 / 100) as u64
    }
    pub fn emission_total(&self) -> u64 {
        self.staking.as_ref().map_or(0, |s| s.emission_total)
    }
    /// Years over which the emission is paid out (EMISSION_YEARS when the genesis does not say)
    pub fn emission_years(&self) -> u8 {
        match self.staking.as_ref().map_or(0, |s| s.emission_years) {
            0 => EMISSION_YEARS as u8,
            y => y,
        }
    }
    /// Coins emitted up to this block time
    pub fn emitted_at(&self, time: i64) -> u64 {
        emitted(self.emission_total(), self.emission_years(), time.saturating_sub(self.timestamp))
    }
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

    /// Validator set at block 1
    pub fn initial_validators(&self) -> ValidatorSet {
        match &self.staking {
            None => ValidatorSet { members: self.authorities.iter().map(|a| (a.clone(), 1)).collect(), pos: false },
            Some(s) => ValidatorSet { members: s.genesis_stakes.iter().map(|g| (g.public_key.clone(), g.amount)).collect(), pos: true },
        }
    }

    /// RJC of `address` that is still locked at `time` (sum over its vesting schedules)
    pub fn locked_at(&self, address: &Address, time: i64) -> u64 {
        self.vesting.iter().filter(|v| v.address == *address).map(|v| v.locked_at(time)).sum()
    }

    pub fn may_write_records(&self, pk: &[u8]) -> bool {
        self.is_authority(pk) || self.record_writers.iter().any(|a| a.0 == pk)
    }
}
