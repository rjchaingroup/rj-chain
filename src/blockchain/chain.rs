use super::ext::{self, ExtState};
use super::genesis::{GenesisConfig, ValidatorSet};
use super::transaction::{ext_activation, msig_proposal_id, MsigOp};
use super::{Block, Record, Transaction, TxAction};
use super::transaction::{htlc_activation, htlc_id, sha256, HTLC_MAX_SECS, HTLC_MIN_SECS, MAX_TOKEN_SUPPLY};
use crate::consensus;
use crate::crypto::{public_key_to_address, KeyPair};
use crate::{Address, Hash, RJError, Result};
use serde::Serialize;
use std::collections::HashMap;

/// Wie weit ein Block-Zeitstempel in der Zukunft liegen darf (Sekunden)
pub const MAX_FUTURE_DRIFT: i64 = 120;
pub const MAX_TXS_PER_BLOCK: usize = 2000;
pub const MAX_RECORDS_PER_BLOCK: usize = 2000;
/// Producer-side block size per second of slot time (not a consensus rule – see producer_tx_limit)
pub const PRODUCER_TXS_PER_SECOND: usize = 2000;

/// Fork choice: the longer chain wins; at equal height the chain whose head hash is smaller wins.
/// The tie-break makes all nodes converge on ONE chain even when no further block follows
/// (blocks are only produced when transactions wait – an equal-height fork would otherwise stay forever).
pub fn is_better_chain(cand_height: u64, cand_head: &Hash, my_height: u64, my_head: &Hash) -> bool {
    cand_height > my_height || (cand_height == my_height && cand_head < my_head)
}

/// Fundstelle eines Eintrags: (Blockhöhe, Index im Block)
pub type Location = (u64, usize);

/// Ein Token auf RJ Chain
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TokenInfo {
    pub symbol: String,
    pub name: String,
    pub decimals: u8,
    #[serde(with = "crate::hexaddr")]
    pub owner: Address,
    pub mintable: bool,
    /// aktuelle Gesamtmenge (Anfangsmenge + nachgeprägt − verbrannt)
    #[serde(with = "crate::u64str")]
    pub supply: u64,
    pub created_height: u64,
}

/// A hash time lock (see TxAction::HtlcLock). Kept after claim/refund so anyone can read the
/// revealed secret (the other side of an atomic swap needs it).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Htlc {
    pub id: Hash,
    #[serde(with = "crate::hexaddr")]
    pub sender: Address,
    #[serde(with = "crate::hexaddr")]
    pub recipient: Address,
    pub asset: String,
    #[serde(with = "crate::u64str")]
    pub amount: u64,
    #[serde(with = "crate::hexbytes")]
    pub hashlock: Vec<u8>,
    pub timelock: i64,
    /// "open", "claimed" or "refunded"
    pub state: &'static str,
    #[serde(with = "crate::hexbytes")]
    pub preimage: Vec<u8>,
    pub created_height: u64,
    pub closed_height: Option<u64>,
}

/// Veränderlicher Zustand, auf den Transaktionen angewendet werden
#[derive(Clone, Default)]
pub struct Ledger {
    pub balances: HashMap<Address, u64>,
    pub nonces: HashMap<Address, u64>,
    pub tokens: HashMap<String, TokenInfo>,
    pub token_balances: HashMap<(String, Address), u64>,
    pub htlcs: HashMap<Hash, Htlc>,
    /// multisig, DEX, staking (testnet-3)
    pub x: ExtState,
}

pub struct Blockchain {
    pub blocks: Vec<Block>,
    pub balances: HashMap<Address, u64>,
    pub nonces: HashMap<Address, u64>,
    pub tokens: HashMap<String, TokenInfo>,
    pub token_balances: HashMap<(String, Address), u64>,
    pub htlcs: HashMap<Hash, Htlc>,
    pub x: ExtState,
    /// validator sets: (first height they verify, set) – ascending, never empty
    pub vsets: Vec<(u64, ValidatorSet)>,
    /// RANDAO mix after each block (index = height; [0] = before block 1)
    pub mixes: Vec<Hash>,
    pub genesis: GenesisConfig,
    /// The rules in force: the genesis plus the parameter changes passed by governance so far.
    /// Every check uses these; `genesis` itself never changes (its hash identifies the network).
    pub rules: GenesisConfig,
    pub tx_index: HashMap<Hash, Location>,
    pub record_index: HashMap<Hash, Location>,
    /// Merkle root of the state after the last block (networks with `state_root` only, else zero).
    /// The next block must carry it.
    pub state_root: Hash,
    /// RJC ever issued: genesis allocations + genesis stakes + reserved emission + fixed block
    /// rewards paid so far. Burns are not subtracted, so `issued <= MAX_SUPPLY` is a safe, O(1)
    /// upper bound for the hard cap (rebuilt by replay, never stored).
    pub issued: u64,
}

impl Blockchain {
    /// Neue Kette aus der Genesis-Konfiguration
    pub fn from_genesis(cfg: GenesisConfig) -> Result<Self> {
        if cfg.authorities.is_empty() {
            return Err(RJError::ConsensusError("Genesis needs at least one authority".into()));
        }
        let mut balances = HashMap::new();
        let mut total: u64 = 0;
        for a in &cfg.allocations {
            total = total.checked_add(a.amount).ok_or_else(|| RJError::InvalidBlock("Genesis supply overflow".into()))?;
            let e = balances.entry(a.address).or_insert(0u64);
            *e += a.amount;
        }
        if cfg.vesting.len() > super::genesis::MAX_VESTING || cfg.vesting.iter().any(|v| !v.is_valid()) {
            return Err(RJError::ConsensusError("Invalid vesting schedule".into()));
        }
        let mut vested: HashMap<Address, u64> = HashMap::new();
        for v in &cfg.vesting {
            let e = vested.entry(v.address).or_insert(0);
            *e = e.checked_add(v.amount).ok_or_else(|| RJError::ConsensusError("Vesting overflow".into()))?;
        }
        if vested.iter().any(|(a, v)| balances.get(a).copied().unwrap_or(0) < *v) {
            return Err(RJError::ConsensusError("Vesting exceeds the allocation of its address".into()));
        }
        let mut x = ExtState::default();
        if let Some(st) = &cfg.staking {
            // PoS: the starting validators are exactly the authorities, each with a stake
            let mut a: Vec<&[u8]> = cfg.authorities.iter().map(|k| k.0.as_slice()).collect();
            let mut b: Vec<&[u8]> = st.genesis_stakes.iter().map(|k| k.public_key.0.as_slice()).collect();
            a.sort();
            b.sort();
            b.dedup();
            if a != b || st.genesis_stakes.len() != b.len() || st.genesis_stakes.iter().any(|s| s.amount < st.min_stake.max(1))
                || st.era_blocks == 0 || st.max_validators == 0 || st.unbonding_secs < 0 || st.slash_pct > 100 || st.reporter_pct > 100 {
                return Err(RJError::ConsensusError("Invalid staking config (stakes must match authorities, ≥ min_stake)".into()));
            }
            if st.randao && st.genesis_stakes.iter().any(|s| s.randao_commit.is_none()) {
                return Err(RJError::ConsensusError("RANDAO is on: every genesis validator needs a randao_commit".into()));
            }
            for gs in &st.genesis_stakes {
                total = total.checked_add(gs.amount).ok_or_else(|| RJError::InvalidBlock("Genesis supply overflow".into()))?;
                let addr = public_key_to_address(&gs.public_key.0);
                x.stakes.insert(addr, ext::StakeInfo { address: addr, public_key: gs.public_key.0.clone(), bonded: gs.amount,
                    randao: if st.randao { gs.randao_commit.map(|c| crate::consensus::randao::RandaoState::new(c, 0)) } else { None }, ..Default::default() });
            }
        }
        if let Some(st) = &cfg.staking {
            if st.emission_total > 0 && st.block_reward > 0 {
                return Err(RJError::ConsensusError("Use either a fixed block_reward or an emission_total, not both".into()));
            }
            if st.emission_years > crate::blockchain::genesis::EMISSION_YEARS_MAX {
                return Err(RJError::ConsensusError("emission_years must be 1-30 (0 = 10)".into()));
            }
            // the emission is reserved up front, so it always fits under the cap
            total = total.checked_add(st.emission_total).ok_or_else(|| RJError::InvalidBlock("Genesis supply overflow".into()))?;
        }
        if cfg.staking.as_ref().and_then(|s| s.gov.as_ref()).is_some_and(|g| !g.is_valid()) {
            return Err(RJError::ConsensusError("Invalid governance config (voting 60 s-90 days, quorum 1-100 %, delays 0-365 days)".into()));
        }
        if cfg.fee_burn_pct > 100 {
            return Err(RJError::ConsensusError("fee_burn_pct must be 0–100".into()));
        }
        if total > crate::units::MAX_SUPPLY {
            return Err(RJError::InvalidBlock("Genesis supply (with the emission) exceeds the hard cap of 1,000,000,000 RJC".into()));
        }
        let genesis = Block::genesis(&cfg);
        let mix0 = crate::consensus::randao::initial_mix(&genesis.hash);
        let mut chain = Blockchain {
            blocks: vec![genesis],
            balances,
            nonces: HashMap::new(),
            tokens: HashMap::new(),
            token_balances: HashMap::new(),
            htlcs: HashMap::new(),
            x,
            vsets: vec![(1, cfg.initial_validators())],
            mixes: vec![mix0],
            rules: cfg.clone(),
            genesis: cfg,
            tx_index: HashMap::new(),
            record_index: HashMap::new(),
            state_root: Hash::zero(),
            issued: total,
        };
        chain.update_state_root();
        Ok(chain)
    }

    /// Does every block on this network carry a state root?
    pub fn state_root_on(&self) -> bool {
        self.genesis.state_root
    }

    fn update_state_root(&mut self) {
        if self.state_root_on() {
            self.state_root = super::state::root(self);
        }
    }

    /// Kette aus gespeicherten Blöcken (ab Höhe 1) neu aufbauen – jeder Block wird vollständig geprüft
    pub fn replay(cfg: GenesisConfig, blocks: Vec<Block>) -> Result<Self> {
        let mut chain = Blockchain::from_genesis(cfg)?;
        for b in blocks {
            chain.apply_block(b, false)?;
        }
        Ok(chain)
    }

    pub fn latest_block(&self) -> &Block {
        self.blocks.last().unwrap()
    }
    pub fn height(&self) -> u64 {
        self.latest_block().height
    }
    pub fn get_balance(&self, address: &Address) -> u64 {
        *self.balances.get(address).unwrap_or(&0)
    }
    pub fn get_nonce(&self, address: &Address) -> u64 {
        *self.nonces.get(address).unwrap_or(&0)
    }
    pub fn get_token_balance(&self, symbol: &str, address: &Address) -> u64 {
        *self.token_balances.get(&(symbol.to_string(), *address)).unwrap_or(&0)
    }
    /// Alle Token-Guthaben einer Adresse (Symbol, Menge), nach Symbol sortiert
    pub fn token_balances_of(&self, address: &Address) -> Vec<(String, u64)> {
        let mut v: Vec<(String, u64)> = self.token_balances.iter()
            .filter(|((_, a), amt)| a == address && **amt > 0)
            .map(|((s, _), amt)| (s.clone(), *amt)).collect();
        v.sort();
        v
    }
    /// Zahl der Inhaber eines Tokens
    pub fn token_holders(&self, symbol: &str) -> usize {
        self.token_balances.iter().filter(|((s, _), amt)| s == symbol && **amt > 0).count()
    }
    /// Small ledger holding only the entries `tx` can touch (sender, recipient, producer and the
    /// token involved), taken from `diff` first and from the chain state otherwise. apply_tx never
    /// reads or writes anything else, so applying a tx to this is equivalent to applying it to the
    /// full state – without copying the whole state for every transaction.
    fn touched(&self, diff: &Ledger, tx: &Transaction, producer_addr: &Address) -> Ledger {
        let mut l = Ledger::default();
        for a in [tx.from, tx.to, *producer_addr] {
            if let Some(b) = diff.balances.get(&a).or_else(|| self.balances.get(&a)) { l.balances.insert(a, *b); }
            if let Some(n) = diff.nonces.get(&a).or_else(|| self.nonces.get(&a)) { l.nonces.insert(a, *n); }
        }
        let mut sym = tx.action.symbol().map(str::to_string);
        let hid = match &tx.action {
            TxAction::HtlcLock { .. } => Some(htlc_id(&tx.chain_id, &tx.from, tx.nonce)),
            TxAction::HtlcClaim { id, .. } | TxAction::HtlcRefund { id } => Some(*id),
            _ => None,
        };
        if let Some(id) = hid {
            if let Some(h) = diff.htlcs.get(&id).or_else(|| self.htlcs.get(&id)) {
                if h.asset != "RJC" { sym = Some(h.asset.clone()); }
                l.htlcs.insert(id, h.clone());
            }
        }
        if let Some(sym) = sym {
            if let Some(t) = diff.tokens.get(&sym).or_else(|| self.tokens.get(&sym)) { l.tokens.insert(sym.clone(), t.clone()); }
            for a in [tx.from, tx.to] {
                let k = (sym.clone(), a);
                if let Some(b) = diff.token_balances.get(&k).or_else(|| self.token_balances.get(&k)) { l.token_balances.insert(k, *b); }
            }
        }
        if tx.action.is_ext() {
            self.touch_ext(diff, tx, &mut l);
        }
        // the producer's stake: part of every fee goes to its delegators (ext::share_fee)
        if !l.x.stakes.contains_key(producer_addr) {
            if let Some(x) = diff.x.stakes.get(producer_addr).or_else(|| self.x.stakes.get(producer_addr)) { l.x.stakes.insert(*producer_addr, x.clone()); }
        }
        l
    }

    /// The extra entries an ext action can touch (wallet, proposal, its payee and token, pool,
    /// pool shares, stakes). Must list EVERYTHING ext::apply reads or writes – checked against a
    /// full-state run in the tests (test_touched_matches_full_state).
    fn touch_ext(&self, diff: &Ledger, tx: &Transaction, l: &mut Ledger) {
        let bal = |l: &mut Ledger, a: Address| {
            if let Some(b) = diff.balances.get(&a).or_else(|| self.balances.get(&a)) { l.balances.insert(a, *b); }
        };
        let tok = |l: &mut Ledger, s: &str, a: Address| {
            let k = (s.to_string(), a);
            if let Some(b) = diff.token_balances.get(&k).or_else(|| self.token_balances.get(&k)) { l.token_balances.insert(k, *b); }
            if let Some(t) = diff.tokens.get(s).or_else(|| self.tokens.get(s)) { l.tokens.insert(s.to_string(), t.clone()); }
        };
        let wallet = |l: &mut Ledger, w: Address| {
            if let Some(x) = diff.x.wallets.get(&w).or_else(|| self.x.wallets.get(&w)) { l.x.wallets.insert(w, x.clone()); }
        };
        let op_keys = |l: &mut Ledger, w: Address, op: &MsigOp| match op {
            MsigOp::Transfer { asset, to, .. } => {
                if asset == "RJC" { bal(l, w); bal(l, *to); } else { tok(l, asset, w); tok(l, asset, *to); }
            }
            MsigOp::TokenMint { symbol, to, .. } => tok(l, symbol, *to),
            MsigOp::SetOwners { .. } => {}
        };
        let stake = |l: &mut Ledger, a: Address| {
            if let Some(x) = diff.x.stakes.get(&a).or_else(|| self.x.stakes.get(&a)) { l.x.stakes.insert(a, x.clone()); }
        };
        match &tx.action {
            TxAction::MultisigCreate { .. } => {
                let a = super::transaction::msig_address(&tx.chain_id, &tx.from, tx.nonce);
                wallet(l, a);
            }
            TxAction::MultisigPropose { wallet: w, op, reference, .. } => {
                wallet(l, *w);
                let id = msig_proposal_id(&tx.chain_id, &tx.from, tx.nonce);
                if let Some(p) = diff.x.proposals.get(&id).or_else(|| self.x.proposals.get(&id)) { l.x.proposals.insert(id, p.clone()); }
                if !reference.is_empty() {
                    let k = (*w, reference.clone());
                    if let Some(old) = diff.x.refs.get(&k).or_else(|| self.x.refs.get(&k)) {
                        let old = *old;
                        l.x.refs.insert(k, old);
                        if let Some(p) = diff.x.proposals.get(&old).or_else(|| self.x.proposals.get(&old)) { l.x.proposals.insert(old, p.clone()); }
                    }
                }
                op_keys(l, *w, op);
            }
            TxAction::MultisigApprove { proposal } | TxAction::MultisigCancel { proposal } => {
                if let Some(p) = diff.x.proposals.get(proposal).or_else(|| self.x.proposals.get(proposal)) {
                    let p = p.clone();
                    wallet(l, p.wallet);
                    op_keys(l, p.wallet, &p.op);
                    l.x.proposals.insert(*proposal, p);
                }
            }
            TxAction::PoolAdd { symbol, .. } | TxAction::PoolRemove { symbol, .. } | TxAction::Swap { symbol, .. } => {
                if let Some(p) = diff.x.pools.get(symbol).or_else(|| self.x.pools.get(symbol)) { l.x.pools.insert(symbol.clone(), p.clone()); }
                let k = (symbol.clone(), tx.from);
                if let Some(v) = diff.x.lp.get(&k).or_else(|| self.x.lp.get(&k)) { l.x.lp.insert(k, *v); }
            }
            TxAction::Stake { .. } | TxAction::Unstake { .. } => stake(l, tx.from),
            TxAction::Withdraw => {
                stake(l, tx.from);
                if let Some(p) = l.x.stakes.get(&tx.from).and_then(|s| s.payout) { bal(l, p); }
            }
            TxAction::StakePayout { .. } => stake(l, tx.to),
            TxAction::RandaoCommit { .. } | TxAction::SetCommission { .. } => stake(l, tx.from),
            TxAction::Delegate { .. } | TxAction::Undelegate { .. } | TxAction::WithdrawDelegation => {
                stake(l, tx.to);
                let k = (tx.from, tx.to);
                if let Some(d) = diff.x.delegations.get(&k).or_else(|| self.x.delegations.get(&k)) { l.x.delegations.insert(k, d.clone()); }
            }
            TxAction::GovPropose { .. } | TxAction::GovVote { .. } => {
                // voting weight: own stake + every delegation of the sender with its validator's pool
                stake(l, tx.from);
                let mine = |m: &HashMap<(Address, Address), ext::Delegation>| m.iter().filter(|((d, _), _)| *d == tx.from).map(|(k, v)| (*k, v.clone())).collect::<Vec<_>>();
                let mut dels = mine(&self.x.delegations);
                dels.extend(mine(&diff.x.delegations)); // diff entries come last → they win
                for (k, d) in dels {
                    stake(l, k.1);
                    l.x.delegations.insert(k, d);
                }
                if let TxAction::GovVote { proposal, .. } = &tx.action {
                    if let Some(p) = diff.x.gov.get(proposal).or_else(|| self.x.gov.get(proposal)) { l.x.gov.insert(*proposal, p.clone()); }
                } else {
                    let id = crate::blockchain::gov::proposal_id(&tx.chain_id, &tx.from, tx.nonce);
                    if let Some(p) = diff.x.gov.get(&id).or_else(|| self.x.gov.get(&id)) { l.x.gov.insert(id, p.clone()); }
                    // the sender's open proposals (limit per proposer); diff entries win
                    for (pid, p) in self.x.gov.iter().chain(diff.x.gov.iter()) {
                        if p.proposer == tx.from {
                            l.x.gov.insert(*pid, p.clone());
                        }
                    }
                    l.x.gov_open = diff.x.gov_open.or(self.x.gov_open);
                }
            }
            TxAction::SlashVotes { a, .. } => stake(l, public_key_to_address(&a.validator)),
            TxAction::SlashBlocks { a, .. } => stake(l, public_key_to_address(&a.producer)),
            _ => {}
        }
    }
    fn merge(diff: &mut Ledger, l: Ledger) {
        diff.balances.extend(l.balances);
        diff.nonces.extend(l.nonces);
        diff.tokens.extend(l.tokens);
        diff.token_balances.extend(l.token_balances);
        diff.htlcs.extend(l.htlcs);
        diff.x.merge(l.x);
    }
    /// All RJC: balances plus RJC held in open locks
    pub fn total_supply(&self) -> u64 {
        self.balances.values().sum::<u64>() + self.htlcs.values().filter(|h| h.state == "open" && h.asset == "RJC").map(|h| h.amount).sum::<u64>()
            + self.x.rjc_held()
    }
    /// Locks where the address is sender or recipient, newest first
    pub fn htlcs_of(&self, a: &Address) -> Vec<&Htlc> {
        let mut v: Vec<&Htlc> = self.htlcs.values().filter(|h| h.sender == *a || h.recipient == *a).collect();
        v.sort_by(|x, y| y.created_height.cmp(&x.created_height));
        v
    }
    fn ctx(&self, height: u64, time: i64) -> ext::Ctx<'_> {
        ext::Ctx { g: &self.rules, height, time, set: self.validators_at(height), prev_set: self.validators_before(height), genesis_hash: &self.blocks[0].hash }
    }
    /// Validator set that verifies the block at `height`
    pub fn validators_at(&self, height: u64) -> &ValidatorSet {
        let i = self.vsets.partition_point(|(h, _)| *h <= height);
        &self.vsets[i.saturating_sub(1)].1
    }
    /// The set that was active before the one verifying `height`, but only during the first era
    /// after the change – finality may still weigh that set's votes then (None otherwise).
    pub fn validators_before(&self, height: u64) -> Option<&ValidatorSet> {
        let era = self.genesis.staking.as_ref().map(|s| s.era_blocks).unwrap_or(0);
        let i = self.vsets.partition_point(|(h, _)| *h <= height);
        let j = i.checked_sub(2)?;
        let since = self.vsets[i - 1].0;
        (height < since.saturating_add(era)).then(|| &self.vsets[j].1)
    }
    /// Validator set for the next block
    pub fn validators(&self) -> &ValidatorSet {
        self.validators_at(self.height() + 1)
    }
    /// Who may produce the block at `height` with this timestamp
    pub fn producer_for(&self, height: u64, timestamp: i64) -> &[u8] {
        let set = self.validators_at(height);
        let slot = self.genesis.slot(timestamp);
        match self.randao_seed(height) {
            Some(seed) => &set.producer_for_slot_seeded(slot, &seed).0,
            None => &set.producer_for_slot(slot).0,
        }
    }
    pub fn randao_on(&self) -> bool {
        self.genesis.staking.as_ref().is_some_and(|s| s.randao)
    }
    /// Seed for the producers of the era containing `height`: the mix after the previous era's
    /// last block (None = RANDAO off). Known at most one era in advance.
    pub fn randao_seed(&self, height: u64) -> Option<Hash> {
        let era = self.genesis.staking.as_ref().filter(|s| s.randao)?.era_blocks;
        let start = height.saturating_sub(1) / era * era;
        Some(*self.mixes.get(start as usize).unwrap_or_else(|| self.mixes.last().unwrap()))
    }
    /// The reveal this key must put into its next block (None = RANDAO off, no stake or chain used up)
    pub fn randao_reveal_for(&self, keypair: &KeyPair) -> Option<Hash> {
        if !self.randao_on() {
            return None;
        }
        let r = self.x.stakes.get(&public_key_to_address(&keypair.public_key))?.randao?;
        crate::consensus::randao::reveal(&keypair.secret_key, r.generation, r.used)
    }
    /// Is this key a validator now or in the previous set (finality votes may still arrive)
    pub fn is_recent_validator(&self, pk: &[u8]) -> bool {
        self.vsets.iter().rev().take(2).any(|(_, s)| s.contains(pk))
    }

    pub fn get_record(&self, h: &Hash) -> Option<(&Block, &Record)> {
        let (bh, i) = *self.record_index.get(h)?;
        let b = &self.blocks[bh as usize];
        Some((b, &b.records[i]))
    }
    pub fn get_transaction(&self, h: &Hash) -> Option<(&Block, &Transaction)> {
        let (bh, i) = *self.tx_index.get(h)?;
        let b = &self.blocks[bh as usize];
        Some((b, &b.transactions[i]))
    }

    /// Applies transactions in order without changing the chain. Returns only the changed
    /// entries (a diff on top of the current state).
    fn simulate(&self, txs: &[Transaction], producer_addr: &Address, height: u64, time: i64) -> Result<Ledger> {
        let mut diff = Ledger::default();
        let c = self.ctx(height, time);
        for tx in txs {
            let mut l = self.touched(&diff, tx, producer_addr);
            Self::apply_tx(&c, &mut l, tx, producer_addr)?;
            Self::merge(&mut diff, l);
        }
        Ok(diff)
    }

    fn add(map_val: u64, v: u64) -> Result<u64> {
        map_val.checked_add(v).ok_or_else(|| RJError::InvalidTransaction("Balance overflow".into()))
    }

    /// `time` = the block's timestamp (HTLC time locks are checked against it)
    fn apply_tx(c: &ext::Ctx, l: &mut Ledger, tx: &Transaction, producer_addr: &Address) -> Result<()> {
        let (g, height, time) = (c.g, c.height, c.time);
        let bad = |m: String| Err(RJError::InvalidTransaction(m));
        if tx.chain_id != g.chain_id {
            return bad(format!("Wrong chain id: expected {}, got {}", g.chain_id, tx.chain_id));
        }
        if tx.fee < g.min_fee {
            return bad(format!("Fee below minimum ({})", g.min_fee));
        }
        if matches!(tx.action, TxAction::TokenCreate { .. }) && tx.fee < g.token_create_fee {
            return bad(format!("Creating a token needs a fee of at least {}", g.token_create_fee));
        }
        if tx.fee < g.required_fee(tx) {
            return bad(format!("Fee below minimum for {} bytes ({})", tx.size(), g.required_fee(tx)));
        }
        if tx.action.is_htlc() && height < htlc_activation(&g.chain_id) {
            return bad("HTLCs are not active on this network yet".into());
        }
        if tx.action.is_ext() && height < ext_activation(&g.chain_id) {
            return bad("This transaction type is not active on this network".into());
        }
        let expected = *l.nonces.get(&tx.from).unwrap_or(&0);
        if tx.nonce != expected {
            return bad(format!("Invalid nonce: expected {}, got {}", expected, tx.nonce));
        }
        // RJC: Betrag + Gebühr (bei Token-Aktionen ist der Betrag 0 → nur die Gebühr)
        let cost = tx.total_cost()?;
        let bal = *l.balances.get(&tx.from).unwrap_or(&0);
        if bal < cost {
            return bad("Insufficient balance".into());
        }
        // Token-Teil zuerst prüfen und ausführen (auf einer Kopie der betroffenen Werte → alles oder nichts)
        match &tx.action {
            TxAction::Transfer => {}
            TxAction::TokenCreate { symbol, name, decimals, supply, mintable } => {
                if l.tokens.contains_key(symbol) {
                    return bad(format!("Token {} already exists", symbol));
                }
                l.tokens.insert(symbol.clone(), TokenInfo {
                    symbol: symbol.clone(), name: name.clone(), decimals: *decimals, owner: tx.from,
                    mintable: *mintable, supply: *supply, created_height: height,
                });
                if *supply > 0 {
                    l.token_balances.insert((symbol.clone(), tx.from), *supply);
                }
            }
            TxAction::TokenTransfer { symbol, amount } => {
                if !l.tokens.contains_key(symbol) {
                    return bad(format!("Unknown token {}", symbol));
                }
                let kf = (symbol.clone(), tx.from);
                let have = *l.token_balances.get(&kf).unwrap_or(&0);
                if have < *amount {
                    return bad(format!("Insufficient {} balance", symbol));
                }
                // debit first, then read the recipient: stays correct even if from == to ever got through
                let kt = (symbol.clone(), tx.to);
                let to_old = *l.token_balances.get(&kt).unwrap_or(&0);
                Self::add(if kt == kf { have - amount } else { to_old }, *amount)?;
                l.token_balances.insert(kf, have - amount);
                let to_have = Self::add(*l.token_balances.get(&kt).unwrap_or(&0), *amount)?;
                l.token_balances.insert(kt, to_have);
            }
            TxAction::TokenMint { symbol, amount } => {
                let t = match l.tokens.get(symbol) { Some(t) => t.clone(), None => return bad(format!("Unknown token {}", symbol)) };
                if t.owner != tx.from {
                    return bad(format!("Only the creator of {} may mint", symbol));
                }
                if !t.mintable {
                    return bad(format!("Token {} is not mintable", symbol));
                }
                let new_supply = Self::add(t.supply, *amount)?;
                if new_supply > MAX_TOKEN_SUPPLY {
                    return bad(format!("Token {} would exceed the maximum supply", symbol));
                }
                let kt = (symbol.clone(), tx.to);
                let to_have = Self::add(*l.token_balances.get(&kt).unwrap_or(&0), *amount)?;
                l.token_balances.insert(kt, to_have);
                l.tokens.get_mut(symbol).unwrap().supply = new_supply;
            }
            TxAction::TokenBurn { symbol, amount } => {
                if !l.tokens.contains_key(symbol) {
                    return bad(format!("Unknown token {}", symbol));
                }
                let kf = (symbol.clone(), tx.from);
                let have = *l.token_balances.get(&kf).unwrap_or(&0);
                if have < *amount {
                    return bad(format!("Insufficient {} balance", symbol));
                }
                l.token_balances.insert(kf, have - amount);
                let t = l.tokens.get_mut(symbol).unwrap();
                t.supply -= amount;
            }
            TxAction::HtlcLock { asset, amount, hashlock, timelock } => {
                if *timelock < time + HTLC_MIN_SECS || *timelock > time + HTLC_MAX_SECS {
                    return bad(format!("HTLC timelock must be {} s to 365 days after the block time", HTLC_MIN_SECS));
                }
                let id = htlc_id(&tx.chain_id, &tx.from, tx.nonce);
                if l.htlcs.contains_key(&id) {
                    return bad("HTLC already exists".into());
                }
                if asset == "RJC" {
                    // the locked RJC come out of the sender's balance together with the fee
                    let need = cost.checked_add(*amount).ok_or_else(|| RJError::InvalidTransaction("Amount overflow".into()))?;
                    if bal < need {
                        return bad("Insufficient balance".into());
                    }
                    l.balances.insert(tx.from, bal - *amount);
                } else {
                    if !l.tokens.contains_key(asset) {
                        return bad(format!("Unknown token {}", asset));
                    }
                    let kf = (asset.clone(), tx.from);
                    let have = *l.token_balances.get(&kf).unwrap_or(&0);
                    if have < *amount {
                        return bad(format!("Insufficient {} balance", asset));
                    }
                    l.token_balances.insert(kf, have - amount);
                }
                l.htlcs.insert(id, Htlc {
                    id, sender: tx.from, recipient: tx.to, asset: asset.clone(), amount: *amount, hashlock: hashlock.clone(),
                    timelock: *timelock, state: "open", preimage: vec![], created_height: height, closed_height: None,
                });
            }
            TxAction::HtlcClaim { .. } | TxAction::HtlcRefund { .. } => {
                let (id, claim) = match &tx.action { TxAction::HtlcClaim { id, .. } => (*id, true), TxAction::HtlcRefund { id } => (*id, false), _ => unreachable!() };
                let mut h = match l.htlcs.get(&id) { Some(h) => h.clone(), None => return bad("Unknown HTLC".into()) };
                if h.state != "open" {
                    return bad(format!("HTLC already {}", h.state));
                }
                if claim {
                    let TxAction::HtlcClaim { preimage, .. } = &tx.action else { unreachable!() };
                    if time >= h.timelock {
                        return bad("HTLC expired – only a refund to the sender is possible".into());
                    }
                    if sha256(preimage).as_slice() != h.hashlock.as_slice() {
                        return bad("Wrong HTLC secret".into());
                    }
                    if tx.to != h.recipient {
                        return bad("HTLC claim: 'to' must be the lock's recipient".into());
                    }
                    h.preimage = preimage.clone();
                    h.state = "claimed";
                } else {
                    if time < h.timelock {
                        return bad("HTLC not expired yet".into());
                    }
                    if tx.to != h.sender {
                        return bad("HTLC refund: 'to' must be the lock's sender".into());
                    }
                    h.state = "refunded";
                }
                h.closed_height = Some(height);
                // pay out to tx.to (recipient or sender); the fee payer's RJC is handled below
                if h.asset == "RJC" {
                    let v = Self::add(l.balances.get(&tx.to).copied().unwrap_or(0), h.amount)?;
                    l.balances.insert(tx.to, v);
                } else {
                    let k = (h.asset.clone(), tx.to);
                    let v = Self::add(*l.token_balances.get(&k).unwrap_or(&0), h.amount)?;
                    l.token_balances.insert(k, v);
                }
                l.htlcs.insert(id, h);
            }
            _ => ext::apply(c, l, tx, cost)?,
        }
        // RJC bewegen (read again: an HTLC payout to the sender itself may have changed it)
        let bal = *l.balances.get(&tx.from).unwrap_or(&0);
        l.balances.insert(tx.from, bal - cost);
        if tx.amount > 0 {
            let to_bal = Self::add(l.balances.get(&tx.to).copied().unwrap_or(0), tx.amount)?;
            l.balances.insert(tx.to, to_bal);
        }
        // part of the fee is burned (it was debited above and is credited to nobody)
        // a governance proposal's fee is burned in full (spam costs the proposer, nobody earns it)
        let paid = if matches!(tx.action, TxAction::GovPropose { .. }) { 0 } else { tx.fee - g.fee_burn(tx.fee) };
        if paid > 0 {
            let keep = ext::share_fee(c, l, producer_addr, paid)?;
            let p = Self::add(l.balances.get(producer_addr).copied().unwrap_or(0), keep)?;
            l.balances.insert(*producer_addr, p);
        }
        l.nonces.insert(tx.from, expected + 1);
        // vesting: no account may fall below its still locked amount. Balances only shrink through
        // a debit, and genesis starts every account at or above it, so checking the accounts this
        // transaction touched is enough (the lock only ever gets smaller over time).
        for v in &g.vesting {
            if let Some(b) = l.balances.get(&v.address) {
                if *b < g.locked_at(&v.address, time) {
                    return bad("Locked by vesting: only released coins can be spent".into());
                }
            }
        }
        Ok(())
    }

    /// Vollständige Prüfung eines neuen Blocks; bei Erfolg wird er angehängt (alles oder nichts)
    pub fn apply_block(&mut self, block: Block, check_clock: bool) -> Result<()> {
        self.apply_block_opts(block, check_clock, true)
    }

    /// Our own freshly built block: entries come from the mempool and were verified on submit, so
    /// their signatures are not verified a second time. Every other rule is still checked; peers
    /// always verify everything (apply_block).
    pub fn apply_own_block(&mut self, block: Block) -> Result<()> {
        self.apply_block_opts(block, true, false)
    }

    fn apply_block_opts(&mut self, block: Block, check_clock: bool, check_entries: bool) -> Result<()> {
        let prev = self.latest_block();
        if block.height != prev.height + 1 {
            return Err(RJError::InvalidBlock(format!("Wrong height: expected {}, got {}", prev.height + 1, block.height)));
        }
        if block.previous_hash != prev.hash {
            return Err(RJError::InvalidBlock("Previous hash does not match".into()));
        }
        if block.timestamp < prev.timestamp {
            return Err(RJError::InvalidBlock("Timestamp before previous block".into()));
        }
        // Slot-Regel: pro Slot höchstens ein Block, und nur vom Validator, dem der Slot gehört
        if block.height > 1 && self.genesis.slot(block.timestamp) <= self.genesis.slot(prev.timestamp) {
            return Err(RJError::InvalidBlock("Slot already used".into()));
        }
        if self.producer_for(block.height, block.timestamp) != block.producer.as_slice() {
            return Err(RJError::ConsensusError("Not this validator's slot".into()));
        }
        if check_clock && block.timestamp > chrono::Utc::now().timestamp() + MAX_FUTURE_DRIFT {
            return Err(RJError::InvalidBlock("Timestamp too far in the future".into()));
        }
        if block.transactions.len() > MAX_TXS_PER_BLOCK || block.records.len() > MAX_RECORDS_PER_BLOCK {
            return Err(RJError::InvalidBlock("Too many entries in block".into()));
        }
        // state root: the block commits to the state the previous block left – a node that
        // computed a different state stops here instead of drifting apart silently
        match (self.state_root_on(), &block.state_root) {
            (true, Some(r)) if *r == self.state_root => {}
            (true, Some(_)) => return Err(RJError::ConsensusError(format!("State root mismatch at height {}", block.height))),
            (true, None) => return Err(RJError::InvalidBlock("Missing state root".into())),
            (false, Some(_)) => return Err(RJError::InvalidBlock("State root on a network without state roots".into())),
            (false, None) => {}
        }
        // validator signature first (one check) – forged blocks are rejected before the
        // many transaction signatures inside are verified
        consensus::verify_block(&block, self.validators_at(block.height))?;
        use rayon::prelude::*;
        let tx_hashes: Vec<Hash> = block.transactions.par_iter().map(|t| t.hash()).collect();
        block.validate_structure_with(&tx_hashes, check_entries)?;

        // Records: Schreibrecht und keine Duplikate (auch nicht innerhalb des Blocks)
        let mut seen_rec = std::collections::HashSet::new();
        for r in &block.records {
            if !self.genesis.may_write_records(&r.public_key) {
                return Err(RJError::InvalidRecord("Key not allowed to write records".into()));
            }
            let h = r.hash();
            if self.record_index.contains_key(&h) || !seen_rec.insert(h) {
                return Err(RJError::InvalidRecord("Duplicate record".into()));
            }
        }
        // Transaktionen: nacheinander anwenden -> kein doppeltes Ausgeben im selben Block
        let mut seen_tx = std::collections::HashSet::new();
        for h in tx_hashes.iter().copied() {
            if self.tx_index.contains_key(&h) || !seen_tx.insert(h) {
                return Err(RJError::InvalidTransaction("Duplicate transaction".into()));
            }
        }
        let producer_addr = public_key_to_address(&block.producer);
        // RANDAO: the block must carry the next value of its producer's hash chain
        let randao_before = if self.randao_on() {
            let st = self.x.stakes.get(&producer_addr).and_then(|s| s.randao).filter(|r| r.usable());
            match (st, &block.randao_reveal) {
                (Some(st), Some(r)) if crate::consensus::randao::verify(&st.last, r) => Some(st),
                _ => return Err(RJError::ConsensusError("Missing or invalid RANDAO reveal".into())),
            }
        } else {
            if block.randao_reveal.is_some() {
                return Err(RJError::InvalidBlock("RANDAO reveal on a network without RANDAO".into()));
            }
            None
        };
        let mut l = self.simulate(&block.transactions, &producer_addr, block.height, block.timestamp)?;
        // PoS block reward: a fixed amount per block, or what the emission curve paid out since the
        // previous block (reserved in the genesis, so it never crosses the cap)
        let reward = match &self.genesis.staking {
            Some(s) if s.emission_total > 0 => {
                let prev = self.latest_block().timestamp;
                self.genesis.emitted_at(block.timestamp).saturating_sub(self.genesis.emitted_at(prev))
            }
            Some(s) => s.block_reward,
            None => 0,
        };
        // O(1): with emission the reward is reserved in the genesis; a fixed reward stops once
        // everything ever issued (burns not subtracted) would cross the cap
        let fixed_reward = self.genesis.emission_total() == 0;
        let cap_ok = !fixed_reward || self.issued.saturating_add(reward) <= crate::units::MAX_SUPPLY;
        if reward > 0 && cap_ok {
            // the producer's delegators get their part, as with fees
            if let (std::collections::hash_map::Entry::Vacant(e), Some(x)) = (l.x.stakes.entry(producer_addr), self.x.stakes.get(&producer_addr)) {
                e.insert(x.clone());
            }
            let c = self.ctx(block.height, block.timestamp);
            let keep = ext::share_fee(&c, &mut l, &producer_addr, reward)?;
            let b = l.balances.get(&producer_addr).or_else(|| self.balances.get(&producer_addr)).copied().unwrap_or(0);
            l.balances.insert(producer_addr, Self::add(b, keep)?);
        }
        // counted only once the block is really taken over (below)
        let newly_issued = if reward > 0 && cap_ok && fixed_reward { reward } else { 0 };
        let slashed = block.transactions.iter().any(|t| matches!(t.action, TxAction::SlashVotes { .. } | TxAction::SlashBlocks { .. }));

        // Übernehmen (only the changed entries)
        self.balances.extend(l.balances);
        self.nonces.extend(l.nonces);
        self.tokens.extend(l.tokens);
        self.token_balances.extend(l.token_balances);
        self.htlcs.extend(l.htlcs);
        self.x.merge(l.x);
        // RANDAO: advance the producer's chain – unless the block itself committed a new generation
        let mut mix = *self.mixes.last().unwrap();
        if let (Some(before), Some(r)) = (randao_before, block.randao_reveal) {
            if let Some(s) = self.x.stakes.get_mut(&producer_addr) {
                if let Some(cur) = s.randao.as_mut().filter(|c| c.generation == before.generation) {
                    cur.last = r;
                    cur.used = before.used + 1;
                }
            }
            mix = crate::consensus::randao::mix(&mix, &r);
        }
        self.mixes.push(mix);
        // governance: close ended votes, let passed parameter changes take effect (for the next block)
        crate::blockchain::gov::end_of_block(&mut self.rules, &mut self.x, block.height, block.timestamp);
        for (i, h) in tx_hashes.into_iter().enumerate() {
            self.tx_index.insert(h, (block.height, i));
        }
        for (i, r) in block.records.iter().enumerate() {
            self.record_index.insert(r.hash(), (block.height, i));
        }
        let height = block.height;
        self.blocks.push(block);
        self.issued = self.issued.saturating_add(newly_issued);
        // (after the push: the era's last block counts too)
        // PoS: new validator set at every era boundary, and right after a slashing
        if let Some(st) = &self.genesis.staking {
            let era_end = height % st.era_blocks == 0;
            if era_end && height >= st.era_blocks {
                self.mark_inactive(st.era_blocks);
            }
            if era_end || slashed {
                if let Some(set) = ext::compute_set(&self.rules, &self.x.stakes) {
                    if &set != self.validators_at(height + 1) {
                        self.vsets.push((height + 1, set));
                    }
                }
            }
        }
        self.update_state_root();
        Ok(())
    }

    /// End of an era: validators that produced nothing although they should have produced many
    /// blocks leave the set (see ext::INACTIVE_MIN_EXPECTED)
    fn mark_inactive(&mut self, era: u64) {
        let h = self.height();
        let set = self.validators_at(h).clone();
        let total = set.total().max(1) as u128;
        let from = (h + 1).saturating_sub(era).max(1);
        // only blocks verified by this same set count (a set change inside the era → skip)
        if self.validators_at(from) != &set {
            return;
        }
        for (pk, w) in &set.members {
            let expected = (era as u128 * *w as u128 / total) as u64;
            if expected < ext::INACTIVE_MIN_EXPECTED {
                continue;
            }
            let produced = self.blocks[from as usize..=h as usize].iter().any(|b| b.producer == pk.0);
            if !produced {
                if let Some(s) = self.x.stakes.get_mut(&public_key_to_address(&pk.0)) {
                    s.inactive = true;
                }
            }
        }
    }

    /// Prüft eine einzelne Transaktion gegen den aktuellen Zustand (für den Wartebereich).
    /// Sinnvoll nur, wenn ihre Nonce die nächste fällige des Absenders ist.
    /// The signature is NOT checked here – callers pass transactions that already went through
    /// `tx.validate()` (submit path, mempool).
    pub fn check_transaction(&self, tx: &Transaction) -> Result<()> {
        // only the entries the tx can touch (instead of the whole state)
        let mut l = self.touched(&Ledger::default(), tx, &[0u8; 32]);
        let time = chrono::Utc::now().timestamp().max(self.latest_block().timestamp);
        Self::apply_tx(&self.ctx(self.height() + 1, time), &mut l, tx, &[0u8; 32])
    }

    /// Wählt aus Kandidaten die Transaktionen, die nacheinander gültig sind (ungültige werden übersprungen).
    /// Candidates come from the mempool, whose signatures were verified on submit; the block is
    /// fully verified again by apply_block. Already included txs fail the nonce check.
    /// `time` = the timestamp the block will get.
    pub fn select_valid_transactions(&self, candidates: &[Transaction], producer_addr: &Address, time: i64) -> Vec<Transaction> {
        let mut diff = Ledger::default();
        let height = self.height() + 1;
        let time = time.max(self.latest_block().timestamp);
        let mut out = Vec::new();
        let c = self.ctx(height, time);
        let mut sorted: Vec<&Transaction> = candidates.iter().collect();
        sorted.sort_by(|a, b| a.from.cmp(&b.from).then(a.nonce.cmp(&b.nonce)));
        for tx in sorted {
            if out.len() >= self.producer_tx_limit() {
                break;
            }
            let mut l = self.touched(&diff, tx, producer_addr);
            if Self::apply_tx(&c, &mut l, tx, producer_addr).is_ok() {
                Self::merge(&mut diff, l);
                out.push(tx.clone());
            }
        }
        out
    }

    /// How many transactions this node puts into one block: a block must be built, sent and
    /// checked within one slot, otherwise the next validator misses it and a fork follows.
    /// PRODUCER_TXS_PER_SECOND per second of slot time, capped by the consensus limit.
    /// (RJ_BLOCK_TX_RATE overrides it for benchmarks.)
    pub fn producer_tx_limit(&self) -> usize {
        let rate = std::env::var("RJ_BLOCK_TX_RATE").ok().and_then(|v| v.parse::<usize>().ok()).unwrap_or(PRODUCER_TXS_PER_SECOND);
        (rate * self.genesis.block_time.max(1) as usize).clamp(1, MAX_TXS_PER_BLOCK)
    }

    /// Baut einen signierten Block (ohne ihn anzuhängen)
    pub fn build_block(&self, keypair: &KeyPair, transactions: Vec<Transaction>, records: Vec<Record>, timestamp: i64) -> Result<Block> {
        let prev = self.latest_block();
        let ts = timestamp.max(prev.timestamp);
        let mut block = Block::new(prev.height + 1, ts, prev.hash, transactions, records);
        block.randao_reveal = self.randao_reveal_for(keypair);
        block.state_root = self.state_root_on().then_some(self.state_root);
        consensus::sign_block(&mut block, keypair)?;
        Ok(block)
    }

    /// Prüft die gesamte Kette erneut von Genesis an
    pub fn verify_all(&self) -> Result<u64> {
        let rebuilt = Blockchain::replay(self.genesis.clone(), self.blocks[1..].to_vec())?;
        if rebuilt.latest_block().hash != self.latest_block().hash {
            return Err(RJError::ConsensusError("Replay produced a different head".into()));
        }
        Ok(rebuilt.height())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::genesis::{Allocation, PubKey};

    struct Setup {
        chain: Blockchain,
        auth: KeyPair,
        alice: KeyPair,
    }

    fn setup() -> Setup {
        let auth = KeyPair::generate();
        let alice = KeyPair::generate();
        let cfg = GenesisConfig {
            decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 10, staking: None, vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false,
            chain_id: "test".into(),
            timestamp: 1_700_000_000,
            authorities: vec![PubKey(auth.public_key.clone())],
            record_writers: vec![],
            allocations: vec![Allocation { address: public_key_to_address(&alice.public_key), amount: 1000 }],
            message: "test".into(),
        };
        Setup { chain: Blockchain::from_genesis(cfg).unwrap(), auth, alice }
    }

    fn tx(kp: &KeyPair, to: Address, amount: u64, fee: u64, nonce: u64) -> Transaction {
        let mut t = Transaction::new("test", public_key_to_address(&kp.public_key), to, amount, fee, nonce);
        t.sign(kp).unwrap();
        t
    }

    fn produce(s: &mut Setup, txs: Vec<Transaction>, recs: Vec<Record>) -> Result<()> {
        let b = s.chain.build_block(&s.auth, txs, recs, s.chain.latest_block().timestamp + 1)?;
        s.chain.apply_block(b, true)
    }

    #[test]
    fn test_genesis_deterministic() {
        let s = setup();
        let again = Blockchain::from_genesis(s.chain.genesis.clone()).unwrap();
        assert_eq!(s.chain.latest_block().hash, again.latest_block().hash);
        assert_eq!(s.chain.total_supply(), 1000);
    }

    #[test]
    fn test_transfer_and_fee_to_producer() {
        let mut s = setup();
        let bob = [7u8; 32];
        let t = tx(&s.alice, bob, 100, 2, 0);
        produce(&mut s, vec![t], vec![]).unwrap();
        assert_eq!(s.chain.get_balance(&public_key_to_address(&s.alice.public_key)), 898);
        assert_eq!(s.chain.get_balance(&bob), 100);
        assert_eq!(s.chain.get_balance(&public_key_to_address(&s.auth.public_key)), 2);
        assert_eq!(s.chain.total_supply(), 1000, "supply must stay constant");
    }

    #[test]
    fn test_double_spend_in_same_block_rejected() {
        let mut s = setup();
        let a = tx(&s.alice, [7u8; 32], 900, 0, 0);
        let b = tx(&s.alice, [8u8; 32], 900, 0, 1);
        assert!(produce(&mut s, vec![a.clone(), b.clone()], vec![]).is_err());
        // gleiche Nonce zweimal
        let c = tx(&s.alice, [8u8; 32], 50, 0, 0);
        assert!(produce(&mut s, vec![a.clone(), c], vec![]).is_err());
        assert_eq!(s.chain.height(), 0, "failed block must not change state");
        assert_eq!(s.chain.total_supply(), 1000);
        // Auswahl lässt nur die gültige zu
        let sel = s.chain.select_valid_transactions(&[a, b], &[0u8; 32], chrono::Utc::now().timestamp());
        assert_eq!(sel.len(), 1);
    }

    #[test]
    fn test_replay_of_transaction_rejected() {
        let mut s = setup();
        let a = tx(&s.alice, [7u8; 32], 10, 0, 0);
        produce(&mut s, vec![a.clone()], vec![]).unwrap();
        assert!(produce(&mut s, vec![a], vec![]).is_err());
    }

    #[test]
    fn test_block_from_non_authority_rejected() {
        let mut s = setup();
        let intruder = KeyPair::generate();
        let b = s.chain.build_block(&intruder, vec![], vec![], s.chain.latest_block().timestamp + 1).unwrap();
        assert!(s.chain.apply_block(b, true).is_err());
    }

    #[test]
    fn test_tampered_block_rejected() {
        let mut s = setup();
        let mut b = s.chain.build_block(&s.auth, vec![], vec![], s.chain.latest_block().timestamp + 1).unwrap();
        b.timestamp += 5; // Hash stimmt nicht mehr
        assert!(s.chain.apply_block(b.clone(), true).is_err());
        b.hash = b.calculate_hash(); // Hash passt, Signatur nicht
        assert!(s.chain.apply_block(b, true).is_err());
    }

    /// M2: the RPC index answers exactly like the full backward scan it replaced, also after the
    /// chain got shorter or its tip was replaced (fork switch)
    #[test]
    fn rpc_index_matches_full_scan() {
        use crate::rpc::cache::ChainIndex;
        fn scan_txs(bl: &[Block], a: &Address) -> Vec<Hash> {
            bl.iter().rev().flat_map(|b| b.transactions.iter().rev()).filter(|t| t.from == *a || t.to == *a).map(|t| t.hash()).collect()
        }
        fn scan_recs(bl: &[Block], k: Option<&str>) -> Vec<Hash> {
            bl.iter().rev().flat_map(|b| b.records.iter().rev()).filter(|r| k.map_or(true, |k| r.kind == k)).map(|r| r.hash()).collect()
        }
        fn check(ix: &mut ChainIndex, bl: &[Block], addrs: &[Address]) {
            ix.sync(bl);
            for a in addrs {
                let got: Vec<Hash> = ix.address_txs(a).map(|(b, t)| bl[b as usize].transactions[t as usize].hash()).collect();
                assert_eq!(got, scan_txs(bl, a));
            }
            for k in [None, Some("signal"), Some("note"), Some("missing")] {
                let got: Vec<Hash> = ix.records(k).map(|(b, r)| bl[b as usize].records[r as usize].hash()).collect();
                assert_eq!(got, scan_recs(bl, k), "records {:?}", k);
            }
        }
        let mut s = setup();
        let alice = public_key_to_address(&s.alice.public_key);
        let (bob, carol) = ([7u8; 32], [8u8; 32]);
        let addrs = [alice, bob, carol, [10u8; 32], [9u8; 32]];
        let mut ix = ChainIndex::default();
        check(&mut ix, &s.chain.blocks, &addrs);
        for i in 0..6u64 {
            let to = if i % 2 == 0 { bob } else { carol };
            let mut r = Record::new(if i % 3 == 0 { "note" } else { "signal" }, &format!("{{\"n\":{}}}", i));
            r.sign(&s.auth).unwrap();
            let txs = vec![tx(&s.alice, to, 10, 1, 2 * i), tx(&s.alice, if i % 2 == 0 { carol } else { [10u8; 32] }, 1, 1, 2 * i + 1)];
            produce(&mut s, txs, vec![r]).unwrap();
            check(&mut ix, &s.chain.blocks, &addrs);
        }
        assert_eq!(ix.rebuilds, 1, "new blocks are appended, not rebuilt");
        // chain got shorter, then its tip was replaced by another block of the same height
        let bl = s.chain.blocks.clone();
        check(&mut ix, &bl[..bl.len() - 2], &addrs);
        assert_eq!(ix.rebuilds, 2);
        // a chain that continues the indexed (shorter) one is only appended to
        check(&mut ix, &bl, &addrs);
        assert_eq!(ix.rebuilds, 2);
        let mut alt = bl.clone();
        let last = alt.last_mut().unwrap();
        last.transactions.truncate(1);
        last.records.clear();
        // a real block commits to its content: other transactions → other roots → other hash
        last.transactions_root = crate::blockchain::block::merkle_root(last.transactions.iter().map(|t| t.hash()).collect());
        last.records_root = crate::blockchain::block::merkle_root(vec![]);
        last.hash = last.calculate_hash();
        assert_ne!(last.hash, bl.last().unwrap().hash);
        check(&mut ix, &alt, &addrs);
        assert_eq!(ix.rebuilds, 3);
        check(&mut ix, &alt, &addrs);
        assert_eq!(ix.rebuilds, 3, "same tip: nothing to do");
    }

    #[test]
    fn test_records_and_permissions() {
        let mut s = setup();
        let mut r = Record::new("signal", r#"{"symbol":"BTCUSDT","side":"LONG"}"#);
        r.sign(&s.auth).unwrap();
        let h = r.hash();
        produce(&mut s, vec![], vec![r.clone()]).unwrap();
        assert!(s.chain.get_record(&h).is_some());
        // doppelt -> abgelehnt
        assert!(produce(&mut s, vec![], vec![r]).is_err());
        // fremder Schlüssel darf keine Records schreiben
        let mut r2 = Record::new("signal", "{}");
        r2.sign(&s.alice).unwrap();
        assert!(produce(&mut s, vec![], vec![r2]).is_err());
    }

    #[test]
    fn test_replay_and_verify_all() {
        let mut s = setup();
        let t = tx(&s.alice, [7u8; 32], 10, 1, 0);
        produce(&mut s, vec![t], vec![]).unwrap();
        let mut r = Record::new("note", "hello");
        r.sign(&s.auth).unwrap();
        produce(&mut s, vec![], vec![r]).unwrap();
        assert_eq!(s.chain.verify_all().unwrap(), 2);
        let rebuilt = Blockchain::replay(s.chain.genesis.clone(), s.chain.blocks[1..].to_vec()).unwrap();
        assert_eq!(rebuilt.get_balance(&[7u8; 32]), 10);
        // manipulierte Historie -> Replay schlägt fehl
        let mut blocks = s.chain.blocks[1..].to_vec();
        blocks[0].transactions[0].amount = 999;
        assert!(Blockchain::replay(s.chain.genesis.clone(), blocks).is_err());
    }

    #[test]
    fn test_slots_with_multiple_validators() {
        let (a, b) = (KeyPair::generate(), KeyPair::generate());
        let cfg = GenesisConfig {
            decimals: 8, block_time: 5, min_fee: 0, token_create_fee: 1000, staking: None, vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false,
            chain_id: "multi".into(),
            timestamp: 1_700_000_000,
            authorities: vec![PubKey(a.public_key.clone()), PubKey(b.public_key.clone())],
            record_writers: vec![],
            allocations: vec![],
            message: String::new(),
        };
        let mut c = Blockchain::from_genesis(cfg).unwrap();
        // Slot 340000001 (ungerade) gehört b, 340000002 (gerade) gehört a
        let t_b = 1_700_000_005;
        assert!(c.apply_block(c.build_block(&a, vec![], vec![], t_b).unwrap(), false).is_err(), "falscher Validator");
        c.apply_block(c.build_block(&b, vec![], vec![], t_b).unwrap(), false).unwrap();
        // gleicher Slot nochmal -> abgelehnt, auch vom richtigen Validator
        let t_same = t_b + 4;
        assert!(c.apply_block(c.build_block(&b, vec![], vec![], t_same).unwrap(), false).is_err(), "Slot doppelt");
        c.apply_block(c.build_block(&a, vec![], vec![], t_b + 5).unwrap(), false).unwrap();
        assert_eq!(c.height(), 2);
    }

    #[test]
    fn test_wrong_chain_id_and_min_fee() {
        let mut s = setup();
        s.chain.genesis.min_fee = 5;
        s.chain.rules.min_fee = 5;
        let mut other = Transaction::new("other-net", public_key_to_address(&s.alice.public_key), [7u8; 32], 10, 5, 0);
        other.sign(&s.alice).unwrap();
        assert!(produce(&mut s, vec![other], vec![]).is_err(), "andere Kette");
        let cheap = tx(&s.alice, [7u8; 32], 10, 4, 0);
        assert!(produce(&mut s, vec![cheap], vec![]).is_err(), "Gebühr zu niedrig");
        let ok = tx(&s.alice, [7u8; 32], 10, 5, 0);
        produce(&mut s, vec![ok], vec![]).unwrap();
    }

    // ── Tokens ──
    fn ttx(kp: &KeyPair, to: Address, action: TxAction, fee: u64, nonce: u64) -> Transaction {
        let from = public_key_to_address(&kp.public_key);
        let mut t = Transaction::new_token("test", from, to, action, fee, nonce);
        t.sign(kp).unwrap();
        t
    }
    fn create(sym: &str, supply: u64, mintable: bool) -> TxAction {
        TxAction::TokenCreate { symbol: sym.into(), name: format!("{} Token", sym), decimals: 6, supply, mintable }
    }

    #[test]
    fn test_token_lifecycle() {
        let mut s = setup();
        let ak = s.alice.clone();
        let alice = public_key_to_address(&s.alice.public_key);
        let bob = [9u8; 32];
        let producer = public_key_to_address(&s.auth.public_key);
        produce(&mut s, vec![ttx(&ak, alice, create("USDT", 1_000_000, true), 10, 0)], vec![]).unwrap();
        assert_eq!(s.chain.get_token_balance("USDT", &alice), 1_000_000);
        assert_eq!(s.chain.tokens["USDT"].owner, alice);
        assert_eq!(s.chain.tokens["USDT"].created_height, 1);
        assert_eq!(s.chain.get_balance(&alice), 990, "create fee paid in RJC");
        assert_eq!(s.chain.get_balance(&producer), 10);

        let t1 = ttx(&ak, bob, TxAction::TokenTransfer { symbol: "USDT".into(), amount: 250_000 }, 1, 1);
        let t2 = ttx(&ak, bob, TxAction::TokenMint { symbol: "USDT".into(), amount: 5_000 }, 1, 2);
        let t3 = ttx(&ak, alice, TxAction::TokenBurn { symbol: "USDT".into(), amount: 50_000 }, 1, 3);
        produce(&mut s, vec![t1, t2, t3], vec![]).unwrap();
        assert_eq!(s.chain.get_token_balance("USDT", &alice), 700_000);
        assert_eq!(s.chain.get_token_balance("USDT", &bob), 255_000);
        assert_eq!(s.chain.tokens["USDT"].supply, 955_000, "1M + 5k minted - 50k burned");
        assert_eq!(s.chain.token_holders("USDT"), 2);
        assert_eq!(s.chain.token_balances_of(&bob), vec![("USDT".to_string(), 255_000)]);
        assert_eq!(s.chain.total_supply(), 1000, "RJC supply unchanged");
        // Neu aufbauen ergibt denselben Zustand
        assert_eq!(s.chain.verify_all().unwrap(), 2);
        let rebuilt = Blockchain::replay(s.chain.genesis.clone(), s.chain.blocks[1..].to_vec()).unwrap();
        assert_eq!(rebuilt.tokens, s.chain.tokens);
        assert_eq!(rebuilt.token_balances, s.chain.token_balances);
    }

    #[test]
    fn test_token_rules() {
        let mut s = setup();
        let ak = s.alice.clone();
        let alice = public_key_to_address(&s.alice.public_key);
        let mallory = KeyPair::generate();
        let m_addr = public_key_to_address(&mallory.public_key);
        // Gebühr unter der Token-Gebühr
        assert!(produce(&mut s, vec![ttx(&ak, alice, create("ABC", 100, false), 9, 0)], vec![]).is_err());
        produce(&mut s, vec![ttx(&ak, alice, create("ABC", 100, false), 10, 0), tx(&ak, m_addr, 50, 0, 1)], vec![]).unwrap();
        // Symbol schon vergeben (auch für andere)
        let dup = ttx(&mallory, m_addr, create("ABC", 1, false), 10, 0);
        assert!(produce(&mut s, vec![dup], vec![]).is_err());
        // Nicht nachprägbar / nicht Ersteller
        assert!(produce(&mut s, vec![ttx(&ak, alice, TxAction::TokenMint { symbol: "ABC".into(), amount: 1 }, 0, 2)], vec![]).is_err());
        assert!(produce(&mut s, vec![ttx(&mallory, m_addr, TxAction::TokenMint { symbol: "ABC".into(), amount: 1 }, 0, 0)], vec![]).is_err());
        // Mehr senden/verbrennen als vorhanden, unbekannter Token
        assert!(produce(&mut s, vec![ttx(&ak, m_addr, TxAction::TokenTransfer { symbol: "ABC".into(), amount: 101 }, 0, 2)], vec![]).is_err());
        assert!(produce(&mut s, vec![ttx(&mallory, m_addr, TxAction::TokenBurn { symbol: "ABC".into(), amount: 1 }, 0, 0)], vec![]).is_err());
        assert!(produce(&mut s, vec![ttx(&ak, m_addr, TxAction::TokenTransfer { symbol: "XYZ".into(), amount: 1 }, 0, 2)], vec![]).is_err());
        // Doppeltes Ausgeben von Tokens im selben Block
        let a = ttx(&ak, m_addr, TxAction::TokenTransfer { symbol: "ABC".into(), amount: 80 }, 0, 2);
        let b = ttx(&ak, m_addr, TxAction::TokenTransfer { symbol: "ABC".into(), amount: 80 }, 0, 3);
        assert!(produce(&mut s, vec![a.clone(), b.clone()], vec![]).is_err());
        // Auswahl für einen Block überspringt die ungültige
        let sel = s.chain.select_valid_transactions(&[a, b], &public_key_to_address(&s.auth.public_key), chrono::Utc::now().timestamp());
        assert_eq!(sel.len(), 1);
        assert_eq!(s.chain.get_token_balance("ABC", &alice), 100, "nothing applied by failed blocks");
    }

    #[test]
    fn test_token_tx_validation_and_signature() {
        let s = setup();
        let alice = public_key_to_address(&s.alice.public_key);
        for bad in ["RJC", "A", "abc", "1AB", "TOOLONGSYMBOL", "AB-C"] {
            assert!(ttx(&s.alice, alice, create(bad, 1, false), 0, 0).validate().is_err(), "{} must be rejected", bad);
        }
        assert!(ttx(&s.alice, alice, create("ZERO", 0, false), 0, 0).validate().is_err(), "no supply and not mintable");
        assert!(ttx(&s.alice, [1u8; 32], create("OTHER", 1, false), 0, 0).validate().is_err(), "create must go to creator");
        // RJC-Betrag bei Token-Aktion verboten
        let mut t = Transaction::new_token("test", alice, [2u8; 32], TxAction::TokenTransfer { symbol: "ABC".into(), amount: 1 }, 0, 0);
        t.amount = 5;
        t.sign(&s.alice).unwrap();
        assert!(t.validate().is_err());
        // Aktion nach dem Signieren ändern → Signatur ungültig
        let mut t = ttx(&s.alice, [2u8; 32], TxAction::TokenTransfer { symbol: "ABC".into(), amount: 1 }, 0, 0);
        t.action = TxAction::TokenTransfer { symbol: "ABC".into(), amount: 1_000 };
        assert!(t.validate().is_err());
        // JSON: RJC-Überweisung ohne "action"-Feld (kompatibel), Token mit Typ
        let plain = serde_json::to_value(tx(&s.alice, [2u8; 32], 1, 0, 0)).unwrap();
        assert!(plain.get("action").is_none());
        let tok = ttx(&s.alice, [2u8; 32], TxAction::TokenTransfer { symbol: "ABC".into(), amount: 7 }, 0, 0);
        let j = serde_json::to_value(&tok).unwrap();
        assert_eq!(j["action"]["type"], "token_transfer");
        assert_eq!(j["action"]["amount"], "7");
        let back: Transaction = serde_json::from_value(j).unwrap();
        assert_eq!(back, tok);
        assert!(back.validate().is_ok());
    }

    // ── HTLC ──
    fn produce_at(s: &mut Setup, txs: Vec<Transaction>, ts: i64) -> Result<()> {
        let b = s.chain.build_block(&s.auth, txs, vec![], ts)?;
        s.chain.apply_block(b, true)
    }
    fn lock(kp: &KeyPair, to: Address, asset: &str, amount: u64, secret: &[u8], timelock: i64, nonce: u64) -> Transaction {
        ttx(kp, to, TxAction::HtlcLock { asset: asset.into(), amount, hashlock: sha256(secret).to_vec(), timelock }, 1, nonce)
    }

    #[test]
    fn test_htlc_claim_with_secret() {
        let mut s = setup();
        let ak = s.alice.clone();
        let alice = public_key_to_address(&ak.public_key);
        let bob_k = KeyPair::generate();
        let bob = public_key_to_address(&bob_k.public_key);
        let t0 = s.chain.latest_block().timestamp;
        let supply = s.chain.total_supply();
        // give bob a little RJC for fees
        produce(&mut s, vec![tx(&ak, bob, 10, 1, 0)], vec![]).unwrap();
        let secret = b"a secret only alice knows, 32 b!";
        let lk = lock(&ak, bob, "RJC", 300, secret, t0 + 3600, 1);
        let id = htlc_id("test", &alice, 1);
        produce(&mut s, vec![lk], vec![]).unwrap();
        assert_eq!(s.chain.get_balance(&alice), 1000 - 11 - 301);
        assert_eq!(s.chain.htlcs[&id].state, "open");
        assert_eq!(s.chain.total_supply(), supply, "locked RJC still count");
        // refund before expiry, wrong secret, wrong payee → rejected
        assert!(produce(&mut s, vec![ttx(&ak, alice, TxAction::HtlcRefund { id }, 1, 2)], vec![]).is_err());
        assert!(produce(&mut s, vec![ttx(&bob_k, bob, TxAction::HtlcClaim { id, preimage: b"guess".to_vec() }, 1, 0)], vec![]).is_err());
        assert!(produce(&mut s, vec![ttx(&bob_k, alice, TxAction::HtlcClaim { id, preimage: secret.to_vec() }, 1, 0)], vec![]).is_err());
        // bob claims: funds to bob, secret now public
        produce(&mut s, vec![ttx(&bob_k, bob, TxAction::HtlcClaim { id, preimage: secret.to_vec() }, 1, 0)], vec![]).unwrap();
        assert_eq!(s.chain.get_balance(&bob), 10 - 1 + 300);
        let h = &s.chain.htlcs[&id];
        assert_eq!((h.state, h.preimage.as_slice()), ("claimed", secret.as_slice()));
        assert_eq!(s.chain.total_supply(), supply);
        // no second payout, no refund after claim
        assert!(produce(&mut s, vec![ttx(&bob_k, bob, TxAction::HtlcClaim { id, preimage: secret.to_vec() }, 1, 1)], vec![]).is_err());
        assert!(produce_at(&mut s, vec![ttx(&ak, alice, TxAction::HtlcRefund { id }, 1, 2)], t0 + 7200).is_err());
        assert_eq!(s.chain.htlcs_of(&bob).len(), 1);
    }

    #[test]
    fn test_htlc_refund_after_expiry_and_token_lock() {
        let mut s = setup();
        let ak = s.alice.clone();
        let alice = public_key_to_address(&ak.public_key);
        let bob_k = KeyPair::generate();
        let bob = public_key_to_address(&bob_k.public_key);
        let t0 = s.chain.latest_block().timestamp;
        produce(&mut s, vec![ttx(&ak, alice, create("USDT", 1_000, false), 10, 0), tx(&ak, bob, 10, 1, 1)], vec![]).unwrap();
        let lk = lock(&ak, bob, "USDT", 400, b"s3cret", t0 + 600, 2);
        let id = htlc_id("test", &alice, 2);
        // a timelock too close or too far is refused
        assert!(produce(&mut s, vec![lock(&ak, bob, "USDT", 400, b"s3cret", t0 + 30, 2)], vec![]).is_err());
        assert!(produce(&mut s, vec![lock(&ak, bob, "USDT", 400, b"s3cret", t0 + 400 * 86400, 2)], vec![]).is_err());
        assert!(produce(&mut s, vec![lock(&ak, bob, "USDT", 1_001, b"s3cret", t0 + 600, 2)], vec![]).is_err(), "more than owned");
        produce(&mut s, vec![lk], vec![]).unwrap();
        assert_eq!(s.chain.get_token_balance("USDT", &alice), 600);
        // after expiry: claim refused, refund (sent by anyone, here bob) returns the tokens
        assert!(produce_at(&mut s, vec![ttx(&bob_k, bob, TxAction::HtlcClaim { id, preimage: b"s3cret".to_vec() }, 1, 0)], t0 + 600).is_err());
        assert!(produce_at(&mut s, vec![ttx(&bob_k, bob, TxAction::HtlcRefund { id }, 1, 0)], t0 + 600).is_err(), "refund goes to the sender only");
        produce_at(&mut s, vec![ttx(&bob_k, alice, TxAction::HtlcRefund { id }, 1, 0)], t0 + 600).unwrap();
        assert_eq!(s.chain.get_token_balance("USDT", &alice), 1_000);
        assert_eq!(s.chain.get_token_balance("USDT", &bob), 0);
        assert_eq!(s.chain.htlcs[&id].state, "refunded");
        assert_eq!(s.chain.tokens["USDT"].supply, 1_000);
        // the whole chain replays to the same state
        let again = Blockchain::replay(s.chain.genesis.clone(), s.chain.blocks[1..].to_vec()).unwrap();
        assert_eq!(again.htlcs, s.chain.htlcs);
    }

    #[test]
    fn test_htlc_off_on_existing_testnet() {
        let auth = KeyPair::generate();
        let alice = KeyPair::generate();
        let a = public_key_to_address(&alice.public_key);
        let cfg = GenesisConfig {
            decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 10, staking: None, vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false, chain_id: "rj-testnet-2".into(), timestamp: 1_700_000_000,
            authorities: vec![PubKey(auth.public_key.clone())], record_writers: vec![],
            allocations: vec![Allocation { address: a, amount: 1000 }], message: "t".into(),
        };
        let chain = Blockchain::from_genesis(cfg).unwrap();
        let mut t = Transaction::new_token("rj-testnet-2", a, [7u8; 32], TxAction::HtlcLock { asset: "RJC".into(), amount: 5, hashlock: vec![1; 32], timelock: 1_700_003_600 }, 1, 0);
        t.sign(&alice).unwrap();
        assert!(t.validate().is_ok());
        assert!(chain.check_transaction(&t).unwrap_err().to_string().contains("not active"));
    }

}

#[cfg(test)]
#[path = "ext_tests.rs"]
mod ext_tests;
