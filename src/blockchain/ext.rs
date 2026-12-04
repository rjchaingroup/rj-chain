//! Features since rj-testnet-3: multisig wallets, a built-in DEX (constant product pools RJC/token)
//! and proof-of-stake bookkeeping (stakes, unbonding, slashing).
//!
//! Everything here works on a `Ledger` that contains exactly the entries the transaction may touch
//! (see `Blockchain::touched`). Every function checks all conditions before it changes anything,
//! or changes only entries of the local ledger copy, so a failing transaction leaves no trace.
use super::chain::Ledger;
use super::genesis::{GenesisConfig, ValidatorSet};
use super::transaction::{
    msig_address, msig_proposal_id, BlockHeader, MsigOp, Transaction, TxAction, MAX_AMOUNT, MAX_TOKEN_SUPPLY,
    MSIG_MAX_OPEN_PROPOSALS, PROPOSAL_MAX_SECS,
};
use crate::consensus::finality::{is_slashable, Vote};
use crate::crypto::{public_key_to_address, verify_signature};
use crate::{Address, Hash, RJError, Result};
use serde::Serialize;
use std::collections::HashMap;

/// Pool fee in basis points (0.3 %), stays in the pool for the liquidity providers
pub const DEX_FEE_BPS: u128 = 30;
/// Shares locked forever when a pool is created (prevents the "first depositor" share inflation)
pub const MIN_LIQUIDITY: u64 = 1000;
pub const MAX_UNBONDING_ENTRIES: usize = 16;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct MsigWallet {
    #[serde(with = "crate::hexaddr")]
    pub address: Address,
    #[serde(with = "crate::hexaddrs")]
    pub owners: Vec<Address>,
    pub threshold: u8,
    pub open_proposals: u32,
    pub created_height: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Proposal {
    pub id: Hash,
    #[serde(with = "crate::hexaddr")]
    pub wallet: Address,
    #[serde(with = "crate::hexaddr")]
    pub proposer: Address,
    pub op: MsigOp,
    #[serde(with = "crate::hexaddrs")]
    pub approvals: Vec<Address>,
    pub expires: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reference: String,
    /// "open", "executed" or "cancelled"
    pub state: &'static str,
    pub created_height: u64,
    pub closed_height: Option<u64>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Pool {
    pub symbol: String,
    #[serde(with = "crate::u64str")]
    pub rjc: u64,
    #[serde(with = "crate::u64str")]
    pub token: u64,
    #[serde(with = "crate::u64str")]
    pub shares: u64,
    pub created_height: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct StakeInfo {
    #[serde(with = "crate::hexaddr")]
    pub address: Address,
    /// validator key (1312 bytes – left out of RPC answers, the address identifies it)
    #[serde(skip)]
    pub public_key: Vec<u8>,
    #[serde(with = "crate::u64str")]
    pub bonded: u64,
    /// (amount, unix time from which it can be withdrawn)
    pub unbonding: Vec<(u64, i64)>,
    pub jailed: bool,
    #[serde(with = "crate::u64str")]
    pub slashed: u64,
    /// produced no block in an era where it should have produced many → left out of the set
    /// until it sends a Stake transaction again (no slashing – it may just have been offline)
    pub inactive: bool,
    /// cold wallet that receives withdrawn stake (None = the staker itself)
    #[serde(with = "crate::hexaddr_opt", skip_serializing_if = "Option::is_none")]
    pub payout: Option<Address>,
    /// RANDAO hash chain of this validator (None = never committed → cannot produce blocks)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub randao: Option<crate::consensus::randao::RandaoState>,
    /// delegation pool: RJC bonded by delegators and the shares they hold of it
    #[serde(with = "crate::u64str")]
    pub del_tokens: u64,
    #[serde(with = "crate::u64str")]
    pub del_shares: u64,
    /// delegated RJC in unbonding (still slashable) and the shares of it
    #[serde(with = "crate::u64str")]
    pub ub_tokens: u64,
    #[serde(with = "crate::u64str")]
    pub ub_shares: u64,
    /// commission on the delegators' part of the fees, in basis points
    pub commission_bps: u16,
    /// a raised commission and the time it takes effect
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commission_next: Option<(u16, i64)>,
}

impl StakeInfo {
    pub fn unbonding_total(&self) -> u64 {
        self.unbonding.iter().map(|u| u.0).sum()
    }
    /// Weight in the validator set: own stake plus delegated stake
    pub fn weight(&self) -> u64 {
        self.bonded.saturating_add(self.del_tokens)
    }
    pub fn commission_at(&self, time: i64) -> u16 {
        match self.commission_next {
            Some((b, t)) if t <= time => b,
            _ => self.commission_bps,
        }
    }
}

/// One delegator's position with one validator
#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct Delegation {
    #[serde(with = "crate::hexaddr")]
    pub delegator: Address,
    #[serde(with = "crate::hexaddr")]
    pub validator: Address,
    /// shares of the validator's delegation pool
    #[serde(with = "crate::u64str")]
    pub shares: u64,
    /// (shares of the unbonding pool, unix time from which they can be withdrawn)
    pub unbonding: Vec<(u64, i64)>,
}

/// State of the testnet-3 features (also used as a diff inside `Ledger`)
#[derive(Clone, Default)]
pub struct ExtState {
    pub wallets: HashMap<Address, MsigWallet>,
    pub proposals: HashMap<Hash, Proposal>,
    pub pools: HashMap<String, Pool>,
    pub lp: HashMap<(String, Address), u64>,
    pub stakes: HashMap<Address, StakeInfo>,
    /// (delegator, validator) → delegation
    pub delegations: HashMap<(Address, Address), Delegation>,
    /// (wallet, reference) → proposal using it
    pub refs: HashMap<(Address, String), Hash>,
    /// governance proposals and votes ((proposal, voter) → choice)
    pub gov: HashMap<Hash, super::gov::GovProposal>,
    pub gov_votes: HashMap<(Hash, Address), super::gov::GovChoice>,
    /// number of governance proposals still in voting (None = 0; set in a diff when it changed)
    pub gov_open: Option<u32>,
}

impl ExtState {
    pub fn merge(&mut self, o: ExtState) {
        self.wallets.extend(o.wallets);
        self.proposals.extend(o.proposals);
        self.pools.extend(o.pools);
        self.lp.extend(o.lp);
        self.stakes.extend(o.stakes);
        self.delegations.extend(o.delegations);
        self.refs.extend(o.refs);
        self.gov.extend(o.gov);
        self.gov_votes.extend(o.gov_votes);
        if o.gov_open.is_some() {
            self.gov_open = o.gov_open;
        }
    }
    /// RJC held by pools and stakes (part of the total supply)
    pub fn rjc_held(&self) -> u64 {
        self.pools.values().map(|p| p.rjc).sum::<u64>()
            + self.stakes.values().map(|s| s.bonded + s.unbonding_total() + s.del_tokens + s.ub_tokens).sum::<u64>()
    }
}

/// What apply needs besides the ledger
pub struct Ctx<'a> {
    pub g: &'a GenesisConfig,
    pub height: u64,
    pub time: i64,
    /// validator set that verifies this block
    pub set: &'a ValidatorSet,
    /// the set before `set` during the first era after the change (finality may still count its
    /// votes, so its members stay slashable); None afterwards
    pub prev_set: Option<&'a ValidatorSet>,
    /// hash of block 0 (finality votes sign it)
    pub genesis_hash: &'a Hash,
}

fn bad<T>(m: impl Into<String>) -> Result<T> {
    Err(RJError::InvalidTransaction(m.into()))
}
fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).filter(|v| *v <= MAX_AMOUNT).ok_or_else(|| RJError::InvalidTransaction("Amount overflow".into()))
}
fn bal(l: &Ledger, a: &Address) -> u64 {
    *l.balances.get(a).unwrap_or(&0)
}
fn tbal(l: &Ledger, s: &str, a: &Address) -> u64 {
    *l.token_balances.get(&(s.to_string(), *a)).unwrap_or(&0)
}
fn debit(l: &mut Ledger, asset: &str, a: &Address, v: u64) -> Result<()> {
    if asset == "RJC" {
        let b = bal(l, a);
        if b < v {
            return bad("Insufficient balance");
        }
        l.balances.insert(*a, b - v);
    } else {
        let b = tbal(l, asset, a);
        if b < v {
            return bad(format!("Insufficient {} balance", asset));
        }
        l.token_balances.insert((asset.to_string(), *a), b - v);
    }
    Ok(())
}
fn credit(l: &mut Ledger, asset: &str, a: &Address, v: u64) -> Result<()> {
    if asset == "RJC" {
        let b = add(bal(l, a), v)?;
        l.balances.insert(*a, b);
    } else {
        let b = add(tbal(l, asset, a), v)?;
        l.token_balances.insert((asset.to_string(), *a), b);
    }
    Ok(())
}

/// Integer square root (floor)
pub fn isqrt(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut x = (n as f64).sqrt() as u128;
    while x * x > n {
        x -= 1;
    }
    while (x + 1) * (x + 1) <= n {
        x += 1;
    }
    x
}

/// Output of a swap of `amount_in` against reserves (r_in, r_out), fee included, rounded in the
/// pool's favour. All products stay below 2^128: reserves and amounts are at most MAX_AMOUNT (10^18),
/// so r_in·r_out ≤ 10^36 (an amount·fee·reserve product would not fit and must not be used).
pub fn swap_out(amount_in: u64, r_in: u64, r_out: u64) -> u64 {
    if r_in == 0 || r_out == 0 {
        return 0;
    }
    let a = amount_in as u128 * (10_000 - DEX_FEE_BPS) / 10_000; // amount after the fee (floor)
    let k = r_in as u128 * r_out as u128;
    let new_out = k.div_ceil(r_in as u128 + a);
    (r_out as u128 - new_out.min(r_out as u128)) as u64
}

/// Applies an ext action. `cost` = fee (already checked to be covered by the sender's balance);
/// the fee itself is moved by the caller afterwards.
pub fn apply(c: &Ctx, l: &mut Ledger, tx: &Transaction, cost: u64) -> Result<()> {
    let g = c.g;
    match &tx.action {
        TxAction::MultisigCreate { owners, threshold } => {
            if tx.fee < g.token_create_fee {
                return bad(format!("Creating a multisig wallet needs a fee of at least {}", g.token_create_fee));
            }
            let addr = msig_address(&tx.chain_id, &tx.from, tx.nonce);
            if l.x.wallets.contains_key(&addr) {
                return bad("Wallet already exists");
            }
            l.x.wallets.insert(addr, MsigWallet { address: addr, owners: owners.clone(), threshold: *threshold, open_proposals: 0, created_height: c.height });
        }
        TxAction::MultisigPropose { wallet, op, expires, reference } => {
            let mut w = match l.x.wallets.get(wallet) { Some(w) => w.clone(), None => return bad("Unknown multisig wallet") };
            if !w.owners.contains(&tx.from) {
                return bad("Only an owner may propose");
            }
            if *expires <= c.time || *expires > c.time + PROPOSAL_MAX_SECS {
                return bad("Proposal expiry must be within 30 days after the block time");
            }
            if w.open_proposals as usize >= MSIG_MAX_OPEN_PROPOSALS {
                return bad("Too many open proposals for this wallet (cancel old ones)");
            }
            let id = msig_proposal_id(&tx.chain_id, &tx.from, tx.nonce);
            if l.x.proposals.contains_key(&id) {
                return bad("Proposal already exists");
            }
            if !reference.is_empty() {
                if let Some(old) = l.x.refs.get(&(*wallet, reference.clone())) {
                    // allowed again only if the earlier proposal was cancelled
                    if l.x.proposals.get(old).map_or(true, |p| p.state != "cancelled") {
                        return bad("A proposal with this reference already exists");
                    }
                }
                l.x.refs.insert((*wallet, reference.clone()), id);
            }
            let mut p = Proposal { id, wallet: *wallet, proposer: tx.from, op: op.clone(), approvals: vec![tx.from], expires: *expires,
                reference: reference.clone(), state: "open", created_height: c.height, closed_height: None };
            w.open_proposals += 1;
            try_execute(c, l, &mut w, &mut p)?;
            l.x.wallets.insert(*wallet, w);
            l.x.proposals.insert(id, p);
        }
        TxAction::MultisigApprove { proposal } => {
            let mut p = match l.x.proposals.get(proposal) { Some(p) => p.clone(), None => return bad("Unknown proposal") };
            if tx.to != p.wallet {
                return bad("'to' must be the proposal's wallet");
            }
            let mut w = match l.x.wallets.get(&p.wallet) { Some(w) => w.clone(), None => return bad("Unknown multisig wallet") };
            if p.state != "open" {
                return bad(format!("Proposal already {}", p.state));
            }
            if c.time >= p.expires {
                return bad("Proposal expired");
            }
            if !w.owners.contains(&tx.from) {
                return bad("Only an owner may approve");
            }
            if p.approvals.contains(&tx.from) {
                // An owner who already approved may only trigger the execution: needed when an owner
                // change lowered the threshold after the approvals were given – otherwise nobody
                // could ever run the proposal (all current owners approved, no new approval possible)
                let n = p.approvals.iter().filter(|a| w.owners.contains(a)).count();
                if n < w.threshold as usize {
                    return bad("Already approved");
                }
            } else {
                p.approvals.push(tx.from);
            }
            try_execute(c, l, &mut w, &mut p)?;
            l.x.wallets.insert(p.wallet, w);
            l.x.proposals.insert(p.id, p);
        }
        TxAction::MultisigCancel { proposal } => {
            let mut p = match l.x.proposals.get(proposal) { Some(p) => p.clone(), None => return bad("Unknown proposal") };
            if tx.to != p.wallet {
                return bad("'to' must be the proposal's wallet");
            }
            let mut w = match l.x.wallets.get(&p.wallet) { Some(w) => w.clone(), None => return bad("Unknown multisig wallet") };
            if p.state != "open" {
                return bad(format!("Proposal already {}", p.state));
            }
            // the proposer any time; any owner once it expired (frees the slot)
            if !(tx.from == p.proposer || (w.owners.contains(&tx.from) && c.time >= p.expires)) {
                return bad("Only the proposer (or any owner after expiry) may cancel");
            }
            p.state = "cancelled";
            p.closed_height = Some(c.height);
            w.open_proposals = w.open_proposals.saturating_sub(1);
            l.x.wallets.insert(p.wallet, w);
            l.x.proposals.insert(p.id, p);
        }
        TxAction::TokenSetOwner { symbol } => {
            let t = match l.tokens.get_mut(symbol) { Some(t) => t, None => return bad(format!("Unknown token {}", symbol)) };
            if t.owner != tx.from {
                return bad(format!("Only the owner of {} may hand it over", symbol));
            }
            t.owner = tx.to;
        }
        TxAction::PoolAdd { symbol, rjc, token_max, min_shares, deadline } => {
            if c.time > *deadline {
                return bad("Deadline passed");
            }
            if !l.tokens.contains_key(symbol) {
                return bad(format!("Unknown token {}", symbol));
            }
            let mut p = l.x.pools.get(symbol).cloned();
            let (token_in, minted, locked) = match &p {
                Some(p) if p.shares > 0 => {
                    // same ratio as the pool; tokens rounded up, shares rounded down (in the pool's favour)
                    let t = (*rjc as u128 * p.token as u128).div_ceil(p.rjc as u128);
                    let s = *rjc as u128 * p.shares as u128 / p.rjc as u128;
                    if t == 0 || t > *token_max as u128 {
                        return bad("Pool price moved: more tokens needed than token_max");
                    }
                    let s = u64::try_from(s).ok().filter(|v| *v <= MAX_AMOUNT).ok_or_else(|| RJError::InvalidTransaction("Too many pool shares".into()))?;
                    (t as u64, s, 0)
                }
                _ => {
                    if tx.fee < g.token_create_fee {
                        return bad(format!("Creating a pool needs a fee of at least {}", g.token_create_fee));
                    }
                    let s = isqrt(*rjc as u128 * *token_max as u128) as u64;
                    if s <= MIN_LIQUIDITY {
                        return bad("First deposit too small");
                    }
                    (*token_max, s - MIN_LIQUIDITY, MIN_LIQUIDITY)
                }
            };
            if minted == 0 || minted < *min_shares {
                return bad("Fewer pool shares than min_shares");
            }
            let need = cost.checked_add(*rjc).ok_or_else(|| RJError::InvalidTransaction("Amount overflow".into()))?;
            if bal(l, &tx.from) < need {
                return bad("Insufficient balance");
            }
            debit(l, "RJC", &tx.from, *rjc)?;
            debit(l, symbol, &tx.from, token_in)?;
            let pool = p.get_or_insert_with(|| Pool { symbol: symbol.clone(), rjc: 0, token: 0, shares: 0, created_height: c.height });
            pool.rjc = add(pool.rjc, *rjc)?;
            pool.token = add(pool.token, token_in)?;
            pool.shares = add(pool.shares, minted + locked)?;
            let k = (symbol.clone(), tx.from);
            let have = add(*l.x.lp.get(&k).unwrap_or(&0), minted)?;
            l.x.lp.insert(k, have);
            l.x.pools.insert(symbol.clone(), p.unwrap());
        }
        TxAction::PoolRemove { symbol, shares, min_rjc, min_token, deadline } => {
            if c.time > *deadline {
                return bad("Deadline passed");
            }
            let mut p = match l.x.pools.get(symbol) { Some(p) => p.clone(), None => return bad("No pool for this token") };
            let k = (symbol.clone(), tx.from);
            let have = *l.x.lp.get(&k).unwrap_or(&0);
            if have < *shares {
                return bad("Not enough pool shares");
            }
            let r = (*shares as u128 * p.rjc as u128 / p.shares as u128) as u64;
            let t = (*shares as u128 * p.token as u128 / p.shares as u128) as u64;
            if r < *min_rjc || t < *min_token || (r == 0 && t == 0) {
                return bad("Less out than the minimums");
            }
            // the locked MIN_LIQUIDITY shares are never owned, so the pool can never be emptied
            p.rjc -= r;
            p.token -= t;
            p.shares -= shares;
            l.x.lp.insert(k, have - shares);
            l.x.pools.insert(symbol.clone(), p);
            credit(l, "RJC", &tx.from, r)?;
            credit(l, symbol, &tx.from, t)?;
        }
        TxAction::Swap { symbol, sell_rjc, amount_in, min_out, deadline } => {
            if c.time > *deadline {
                return bad("Deadline passed");
            }
            let mut p = match l.x.pools.get(symbol) { Some(p) => p.clone(), None => return bad("No pool for this token") };
            let (r_in, r_out) = if *sell_rjc { (p.rjc, p.token) } else { (p.token, p.rjc) };
            let out = swap_out(*amount_in, r_in, r_out);
            if out == 0 || out < *min_out {
                return bad("Less out than min_out (price moved)");
            }
            if out >= r_out {
                return bad("Pool too small");
            }
            let (ain, aout) = if *sell_rjc { ("RJC", symbol.as_str()) } else { (symbol.as_str(), "RJC") };
            if *sell_rjc {
                let need = cost.checked_add(*amount_in).ok_or_else(|| RJError::InvalidTransaction("Amount overflow".into()))?;
                if bal(l, &tx.from) < need {
                    return bad("Insufficient balance");
                }
            }
            debit(l, ain, &tx.from, *amount_in)?;
            credit(l, aout, &tx.from, out)?;
            if *sell_rjc {
                p.rjc = add(p.rjc, *amount_in)?;
                p.token -= out;
            } else {
                p.token = add(p.token, *amount_in)?;
                p.rjc -= out;
            }
            l.x.pools.insert(symbol.clone(), p);
        }
        TxAction::Stake { amount } => {
            if g.staking.is_none() {
                return bad("Staking is not enabled on this network");
            }
            let mut s = l.x.stakes.get(&tx.from).cloned().unwrap_or(StakeInfo {
                address: tx.from, public_key: tx.public_key.clone(), ..Default::default()
            });
            if s.jailed {
                return bad("This validator was slashed and cannot stake again");
            }
            let need = cost.checked_add(*amount).ok_or_else(|| RJError::InvalidTransaction("Amount overflow".into()))?;
            if bal(l, &tx.from) < need {
                return bad("Insufficient balance");
            }
            debit(l, "RJC", &tx.from, *amount)?;
            s.bonded = add(s.bonded, *amount)?;
            s.inactive = false; // staking again = "I am back online"
            l.x.stakes.insert(tx.from, s);
        }
        TxAction::Unstake { amount } => {
            let Some(cfg) = &g.staking else { return bad("Staking is not enabled on this network") };
            let mut s = match l.x.stakes.get(&tx.from) { Some(s) => s.clone(), None => return bad("No stake") };
            if s.bonded < *amount {
                return bad("Not that much bonded");
            }
            if s.unbonding.len() >= MAX_UNBONDING_ENTRIES {
                return bad("Too many unbonding entries – withdraw first");
            }
            s.bonded -= amount;
            s.unbonding.push((*amount, c.time.saturating_add(cfg.unbonding_secs)));
            l.x.stakes.insert(tx.from, s);
        }
        TxAction::Withdraw => {
            let mut s = match l.x.stakes.get(&tx.from) { Some(s) => s.clone(), None => return bad("No stake") };
            // an active validator stays fully slashable: withdraw only after it left the set
            if c.set.contains(&s.public_key) {
                return bad("Still in the active validator set – wait for the next era");
            }
            // finality also weighs votes of the previous set: stay slashable until that set is gone too
            if c.prev_set.is_some_and(|p| p.contains(&s.public_key)) {
                return bad("Was in the previous validator set – wait until one era after the change");
            }
            let ready: u64 = s.unbonding.iter().filter(|u| u.1 <= c.time).map(|u| u.0).sum();
            if ready == 0 {
                return bad("Nothing to withdraw yet");
            }
            s.unbonding.retain(|u| u.1 > c.time);
            let to = s.payout.unwrap_or(tx.from);
            credit(l, "RJC", &to, ready)?;
            l.x.stakes.insert(tx.from, s);
        }
        TxAction::StakePayout { payout } => {
            if g.staking.is_none() {
                return bad("Staking is not enabled on this network");
            }
            let mut s = match l.x.stakes.get(&tx.to) { Some(s) => s.clone(), None => return bad("No stake for this address") };
            let allowed = match s.payout { None => tx.from == tx.to, Some(p) => tx.from == p };
            if !allowed {
                return bad("Only the current payout address may change it (or the staker, the first time)");
            }
            s.payout = Some(*payout);
            l.x.stakes.insert(tx.to, s);
        }
        TxAction::SlashVotes { a, b } => {
            check_vote_evidence(c, a, b)?;
            slash(c, l, &a.validator, &tx.from)?;
        }
        TxAction::SlashBlocks { a, b } => {
            check_block_evidence(c, a, b)?;
            slash(c, l, &a.producer, &tx.from)?;
        }
        TxAction::RandaoCommit { generation, commit } => {
            if !g.staking.as_ref().is_some_and(|s| s.randao) {
                return bad("RANDAO is not enabled on this network");
            }
            let mut s = match l.x.stakes.get(&tx.from) { Some(s) => s.clone(), None => return bad("No stake for this address") };
            if s.randao.is_some_and(|r| *generation <= r.generation) {
                return bad("RANDAO generation must be higher than the current one");
            }
            s.randao = Some(crate::consensus::randao::RandaoState::new(*commit, *generation));
            l.x.stakes.insert(tx.from, s);
        }
        TxAction::Delegate { amount } => {
            if g.staking.is_none() {
                return bad("Staking is not enabled on this network");
            }
            let mut v = match l.x.stakes.get(&tx.to) { Some(v) => v.clone(), None => return bad("No validator at this address") };
            if v.jailed {
                return bad("This validator was slashed – choose another one");
            }
            let need = cost.checked_add(*amount).ok_or_else(|| RJError::InvalidTransaction("Amount overflow".into()))?;
            if bal(l, &tx.from) < need {
                return bad("Insufficient balance");
            }
            let new = shares_for(*amount, v.del_tokens, v.del_shares)?;
            let k = (tx.from, tx.to);
            let mut d = l.x.delegations.get(&k).cloned().unwrap_or(Delegation { delegator: tx.from, validator: tx.to, ..Default::default() });
            debit(l, "RJC", &tx.from, *amount)?;
            v.del_tokens = add(v.del_tokens, *amount)?;
            v.del_shares = v.del_shares.checked_add(new).ok_or_else(|| RJError::InvalidTransaction("Share overflow".into()))?;
            d.shares += new; // ≤ del_shares
            l.x.stakes.insert(tx.to, v);
            l.x.delegations.insert(k, d);
        }
        TxAction::Undelegate { amount } => {
            let Some(cfg) = &g.staking else { return bad("Staking is not enabled on this network") };
            let k = (tx.from, tx.to);
            let (Some(mut v), Some(mut d)) = (l.x.stakes.get(&tx.to).cloned(), l.x.delegations.get(&k).cloned()) else {
                return bad("No delegation with this validator");
            };
            if d.shares == 0 || v.del_tokens == 0 {
                return bad("Nothing delegated");
            }
            if d.unbonding.len() >= MAX_UNBONDING_ENTRIES {
                return bad("Too many unbonding entries – withdraw first");
            }
            let held = (d.shares as u128 * v.del_tokens as u128 / v.del_shares as u128) as u64;
            if *amount > held {
                return bad("Not that much delegated");
            }
            // all of it → every share; otherwise round the burned shares up (in the pool's favour)
            let burn = if *amount == held { d.shares } else {
                ((*amount as u128 * v.del_shares as u128).div_ceil(v.del_tokens as u128) as u64).min(d.shares)
            };
            let ub = shares_for(*amount, v.ub_tokens, v.ub_shares)?;
            d.shares -= burn;
            v.del_shares -= burn;
            v.del_tokens -= amount;
            v.ub_tokens = add(v.ub_tokens, *amount)?;
            v.ub_shares = v.ub_shares.checked_add(ub).ok_or_else(|| RJError::InvalidTransaction("Share overflow".into()))?;
            d.unbonding.push((ub, c.time.saturating_add(cfg.unbonding_secs)));
            l.x.stakes.insert(tx.to, v);
            l.x.delegations.insert(k, d);
        }
        TxAction::WithdrawDelegation => {
            let k = (tx.from, tx.to);
            let (Some(mut v), Some(mut d)) = (l.x.stakes.get(&tx.to).cloned(), l.x.delegations.get(&k).cloned()) else {
                return bad("No delegation with this validator");
            };
            let ready: u64 = d.unbonding.iter().filter(|u| u.1 <= c.time).map(|u| u.0).sum();
            if ready == 0 || v.ub_shares == 0 {
                return bad("Nothing to withdraw yet");
            }
            let out = (ready as u128 * v.ub_tokens as u128 / v.ub_shares as u128) as u64;
            d.unbonding.retain(|u| u.1 > c.time);
            v.ub_shares -= ready;
            v.ub_tokens -= out;
            if out > 0 {
                credit(l, "RJC", &tx.from, out)?;
            }
            l.x.stakes.insert(tx.to, v);
            l.x.delegations.insert(k, d);
        }
        TxAction::SetCommission { bps } => {
            let Some(cfg) = &g.staking else { return bad("Staking is not enabled on this network") };
            let mut v = match l.x.stakes.get(&tx.from) { Some(v) => v.clone(), None => return bad("No stake for this address") };
            let now = v.commission_at(c.time);
            v.commission_bps = now;
            v.commission_next = None;
            if *bps <= now || v.del_shares == 0 {
                v.commission_bps = *bps; // lower, or nobody to protect yet → at once
            } else {
                v.commission_next = Some((*bps, c.time.saturating_add(cfg.unbonding_secs)));
            }
            l.x.stakes.insert(tx.from, v);
        }
        TxAction::TransferMemo { .. } => {} // the RJC move itself (tx.amount) is done by the caller
        TxAction::GovPropose { .. } | TxAction::GovVote { .. } => super::gov::apply_tx(c, l, tx)?,
        _ => return bad("not an ext action"),
    }
    Ok(())
}

/// Shares of a pool (tokens, shares) that `amount` buys, rounded down (in the pool's favour)
fn shares_for(amount: u64, tokens: u64, shares: u64) -> Result<u64> {
    if shares == 0 {
        return Ok(amount);
    }
    if tokens == 0 {
        return bad("This pool was slashed to zero");
    }
    let n = (amount as u128 * shares as u128 / tokens as u128) as u64;
    if n == 0 {
        return bad("Amount too small");
    }
    Ok(n)
}

/// Part of a fee the producer pays into its delegation pool: the delegators' share of its weight,
/// minus its commission. Returns what the producer keeps. Needs the producer's stake in `l`.
pub fn share_fee(c: &Ctx, l: &mut Ledger, producer: &Address, fee: u64) -> Result<u64> {
    let Some(v) = l.x.stakes.get(producer) else { return Ok(fee) };
    if v.del_shares == 0 || v.del_tokens == 0 {
        return Ok(fee);
    }
    let keep_bps = (super::transaction::MAX_COMMISSION_BPS - v.commission_at(c.time).min(super::transaction::MAX_COMMISSION_BPS)) as u128;
    let part = (fee as u128 * v.del_tokens as u128 / v.weight() as u128 * keep_bps / 10_000) as u64;
    if part == 0 {
        return Ok(fee);
    }
    let mut v = v.clone();
    v.del_tokens = add(v.del_tokens, part)?;
    l.x.stakes.insert(*producer, v);
    Ok(fee - part)
}

/// Runs the proposal's operation if enough current owners approved
fn try_execute(c: &Ctx, l: &mut Ledger, w: &mut MsigWallet, p: &mut Proposal) -> Result<()> {
    let n = p.approvals.iter().filter(|a| w.owners.contains(a)).count();
    if n < w.threshold as usize {
        return Ok(());
    }
    match &p.op {
        MsigOp::Transfer { asset, to, amount } => {
            if asset != "RJC" && !l.tokens.contains_key(asset) {
                return bad(format!("Unknown token {}", asset));
            }
            debit(l, asset, &w.address, *amount)?;
            credit(l, asset, to, *amount)?;
        }
        MsigOp::TokenMint { symbol, to, amount } => {
            let t = match l.tokens.get(symbol) { Some(t) => t.clone(), None => return bad(format!("Unknown token {}", symbol)) };
            if t.owner != w.address || !t.mintable {
                return bad(format!("Wallet may not mint {}", symbol));
            }
            let ns = t.supply.checked_add(*amount).filter(|v| *v <= MAX_TOKEN_SUPPLY).ok_or_else(|| RJError::InvalidTransaction("Token supply too large".into()))?;
            credit(l, symbol, to, *amount)?;
            l.tokens.get_mut(symbol).unwrap().supply = ns;
        }
        MsigOp::SetOwners { owners, threshold } => {
            w.owners = owners.clone();
            w.threshold = *threshold;
        }
    }
    p.state = "executed";
    p.closed_height = Some(c.height);
    w.open_proposals = w.open_proposals.saturating_sub(1);
    Ok(())
}

fn check_vote_evidence(c: &Ctx, a: &Vote, b: &Vote) -> Result<()> {
    if a.validator != b.validator || !is_slashable(a, b) {
        return bad("Votes do not conflict");
    }
    for v in [a, b] {
        // signature only (the set may have changed since): the offender must have a stake below
        if !verify_signature(&vote_data(c.genesis_hash, v), &v.signature, &v.validator)? {
            return bad("Invalid vote signature");
        }
    }
    Ok(())
}
fn vote_data(genesis: &Hash, v: &Vote) -> Vec<u8> {
    crate::consensus::finality::vote_signing_data(genesis, &v.source, &v.target)
}

/// Hash of an evidence header – exactly Block::calculate_hash (FIX 2026-12-02: the RANDAO reveal
/// was left out before, so double blocks on RANDAO networks could not be proven)
pub fn header_hash(h: &BlockHeader) -> Hash {
    super::block::header_hash_parts(h.height, h.timestamp, &h.previous_hash, &h.transactions_root, &h.records_root, None,
        &h.producer, h.randao_reveal.as_ref(), h.state_root.as_ref())
}

fn check_block_evidence(c: &Ctx, a: &BlockHeader, b: &BlockHeader) -> Result<()> {
    if a.producer != b.producer || a.height == 0 || b.height == 0 {
        return bad("Blocks are not from the same producer");
    }
    if c.g.slot(a.timestamp) != c.g.slot(b.timestamp) {
        return bad("Blocks are not from the same slot");
    }
    let (ha, hb) = (header_hash(a), header_hash(b));
    if ha == hb {
        return bad("Same block twice");
    }
    for (h, x) in [(ha, a), (hb, b)] {
        if !verify_signature(&crate::consensus::block_signing_data(&h), &x.signature, &x.producer)? {
            return bad("Invalid block signature");
        }
    }
    Ok(())
}

fn slash(c: &Ctx, l: &mut Ledger, pk: &[u8], reporter: &Address) -> Result<()> {
    let Some(cfg) = &c.g.staking else { return bad("Staking is not enabled on this network") };
    let addr = public_key_to_address(pk);
    let mut s = match l.x.stakes.get(&addr) { Some(s) => s.clone(), None => return bad("Offender has no stake") };
    if s.jailed {
        return bad("Already slashed");
    }
    let pct = cfg.slash_pct.min(100) as u128;
    let total = s.bonded as u128 + s.unbonding_total() as u128;
    let mut take = (total * pct / 100) as u64;
    // delegators share the penalty: both delegation pools lose the same percentage
    let del_cut = (s.del_tokens as u128 * pct / 100) as u64;
    let ub_cut = (s.ub_tokens as u128 * pct / 100) as u64;
    s.del_tokens -= del_cut;
    s.ub_tokens -= ub_cut;
    let slashed = take + del_cut + ub_cut;
    let from_bonded = take.min(s.bonded);
    s.bonded -= from_bonded;
    take -= from_bonded;
    for u in s.unbonding.iter_mut().rev() {
        let t = take.min(u.0);
        u.0 -= t;
        take -= t;
    }
    s.unbonding.retain(|u| u.0 > 0);
    s.jailed = true;
    s.slashed = slashed;
    l.x.stakes.insert(addr, s);
    let reward = (slashed as u128 * cfg.reporter_pct.min(100) as u128 / 100) as u64;
    if reward > 0 {
        credit(l, "RJC", reporter, reward)?;
    }
    // the rest is burned (leaves the supply)
    Ok(())
}

/// New validator set from the stakes: not jailed, at least min_stake, the largest first
/// (ties: smaller address first), at most max_validators. None = nobody qualifies (keep the old).
pub fn compute_set(g: &GenesisConfig, stakes: &HashMap<Address, StakeInfo>) -> Option<ValidatorSet> {
    let cfg = g.staking.as_ref()?;
    // with RANDAO only validators that can reveal (committed, chain not used up) may produce
    let mut c: Vec<&StakeInfo> = stakes.values()
        .filter(|s| !s.jailed && !s.inactive && s.bonded >= cfg.min_stake && (!cfg.randao || s.randao.is_some_and(|r| r.usable())))
        .collect();
    // own stake must reach min_stake (skin in the game); the weight includes delegated stake
    c.sort_by(|a, b| b.weight().cmp(&a.weight()).then(a.address.cmp(&b.address)));
    c.truncate(cfg.max_validators as usize);
    if c.is_empty() {
        return None;
    }
    Some(ValidatorSet { members: c.into_iter().map(|s| (super::genesis::PubKey(s.public_key.clone()), s.weight())).collect(), pos: true })
}

/// A validator is expected to produce `era_blocks · weight / total` blocks per era. Who should have
/// produced at least this many and produced none is marked inactive (chance for an online validator:
/// about e^-8 ≈ 0.03 %).
pub const INACTIVE_MIN_EXPECTED: u64 = 8;
