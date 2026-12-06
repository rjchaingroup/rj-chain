//! On-chain governance (rj-testnet-3): stake-weighted votes on
//!   * parameter changes – fees, fee burn, staking limits – from a fixed list with fixed bounds
//!     (quorum + simple majority, effective `param_delay_secs` after the vote), and
//!   * upgrade signals – "all nodes run version X from height H" (quorum + more than 2/3 yes,
//!     H must lie at least `upgrade_delay_secs` after the vote). The code of a node is never
//!     changed by a vote: operators update their software, the signal coordinates the height.
//!
//! What governance can NOT touch: the 1,000,000,000 RJC cap, the emission, block time, era
//! length, finality rules, signature scheme, allocations and vesting – they are not in the list.
//!
//! Voting weight = own bonded stake + current value of the voter's delegations. Locked (vesting)
//! coins cannot be bonded, so they carry no votes. Coins in unbonding carry no votes. Weights are
//! taken when the vote ends (not when the vote was cast), so every coin counts exactly once: where
//! it is bonded at the end. A delegator's vote is its own – validators do not vote for delegators.
use super::ext::ExtState;
use super::genesis::GenesisConfig;
use crate::{Address, Hash, RJError, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Open proposals at the same time (spam limit)
pub const GOV_MAX_OPEN: u32 = 16;
/// Open proposals per proposer (FIX 2026-12-06: one address could fill all GOV_MAX_OPEN slots and
/// block governance for a whole voting period). The proposal fee is burned in full as well.
pub const GOV_MAX_OPEN_PER_PROPOSER: usize = 2;
pub const GOV_MAX_TITLE: usize = 128;
pub const GOV_MAX_NAME: usize = 64;

/// What a proposal changes
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GovChange {
    /// Set a protocol parameter (see PARAMS) to `value` (smallest units / seconds / percent)
    Param {
        name: String,
        #[serde(with = "crate::u64str")]
        value: u64,
    },
    /// Signal: software version `name` (e.g. "v0.8.0") activates at block `height`
    Upgrade { name: String, height: u64 },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GovChoice {
    Yes,
    No,
    Abstain,
}

/// Parameters governance may change, with the allowed range. The bounds keep the chain usable
/// whatever a vote decides: fees can never become so high that nobody can send (or vote) any more.
pub const PARAMS: &[(&str, u64, u64, &str)] = &[
    ("min_fee", 0, 1_000_000_000, "minimum fee per transaction (≤ 10 RJC)"),
    ("fee_per_byte", 0, 1_000_000, "fee per byte of a signed transaction (≤ 0.01 RJC)"),
    ("fee_burn_pct", 0, 100, "percent of every fee that is burned"),
    ("token_create_fee", 0, 1_000_000_000_000, "fee to create a token, pool or multisig wallet (≤ 10,000 RJC)"),
    ("min_stake", 1, 1_000_000_000_000_000, "own stake needed to become a validator"),
    ("max_validators", 1, 1_000, "size of the active validator set"),
    ("unbonding_secs", 86_400, 90 * 86_400, "unbonding period (1–90 days)"),
    ("slash_pct", 1, 100, "percent of the stake slashed for double signing"),
    ("reporter_pct", 0, 100, "percent of a slashed amount paid to the reporter"),
];

/// Checks name and range of a parameter change
pub fn check_param(name: &str, value: u64) -> std::result::Result<(), String> {
    match PARAMS.iter().find(|p| p.0 == name) {
        None => Err(format!("Unknown parameter '{}' (allowed: {})", name, PARAMS.iter().map(|p| p.0).collect::<Vec<_>>().join(", "))),
        Some((_, lo, hi, _)) if value < *lo || value > *hi => Err(format!("Parameter '{}' must be {}..={}", name, lo, hi)),
        Some(_) => Ok(()),
    }
}

/// Current value of a parameter in the rules
pub fn param_value(r: &GenesisConfig, name: &str) -> Option<u64> {
    let st = r.staking.as_ref();
    Some(match name {
        "min_fee" => r.min_fee,
        "fee_per_byte" => r.fee_per_byte,
        "fee_burn_pct" => r.fee_burn_pct as u64,
        "token_create_fee" => r.token_create_fee,
        "min_stake" => st?.min_stake,
        "max_validators" => st?.max_validators as u64,
        "unbonding_secs" => st?.unbonding_secs as u64,
        "slash_pct" => st?.slash_pct as u64,
        "reporter_pct" => st?.reporter_pct as u64,
        _ => return None,
    })
}

/// Applies a parameter change to the rules (checked again; out-of-range values are never applied)
pub fn apply_param(r: &mut GenesisConfig, name: &str, value: u64) -> bool {
    if check_param(name, value).is_err() {
        return false;
    }
    match name {
        "min_fee" => r.min_fee = value,
        "fee_per_byte" => r.fee_per_byte = value,
        "fee_burn_pct" => r.fee_burn_pct = value as u8,
        "token_create_fee" => r.token_create_fee = value,
        _ => {
            let Some(st) = r.staking.as_mut() else { return false };
            match name {
                "min_stake" => st.min_stake = value,
                "max_validators" => st.max_validators = value as u32,
                "unbonding_secs" => st.unbonding_secs = value as i64,
                "slash_pct" => st.slash_pct = value as u8,
                "reporter_pct" => st.reporter_pct = value as u8,
                _ => return false,
            }
        }
    }
    true
}

/// Checks a change before it is proposed (stateless part)
pub fn check_change(c: &GovChange) -> std::result::Result<(), String> {
    match c {
        GovChange::Param { name, value } => check_param(name, *value),
        GovChange::Upgrade { name, height } => {
            if name.is_empty() || name.len() > GOV_MAX_NAME || !name.chars().all(|c| c.is_ascii_alphanumeric() || ".-_+".contains(c)) {
                return Err("Upgrade name: 1-64 characters A-Z a-z 0-9 . - _ +".into());
            }
            if *height == 0 {
                return Err("Upgrade height must be > 0".into());
            }
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GovProposal {
    pub id: Hash,
    #[serde(with = "crate::hexaddr")]
    pub proposer: Address,
    pub title: String,
    pub change: GovChange,
    /// voting runs from `start` (block time of the proposal) to `end`
    pub start: i64,
    pub end: i64,
    /// "voting", "passed", "rejected" or "executed" (a parameter change that took effect)
    pub state: &'static str,
    /// why it was rejected ("no quorum", "majority against", "upgrade height too early")
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    /// parameter changes: time from which the new value applies (set when passed)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activate_at: Option<i64>,
    /// result when the vote ended (weights at that time)
    #[serde(with = "crate::u64str")]
    pub yes: u64,
    #[serde(with = "crate::u64str")]
    pub no: u64,
    #[serde(with = "crate::u64str")]
    pub abstain: u64,
    /// total stake when the vote ended (quorum base)
    #[serde(with = "crate::u64str")]
    pub total: u64,
    pub created_height: u64,
    pub closed_height: Option<u64>,
}

/// Id of the proposal created by (from, nonce) on chain_id
pub fn proposal_id(chain_id: &str, from: &Address, nonce: u64) -> Hash {
    crate::crypto::hash_sha512(&bincode::serialize(&("RJ-GOV-PROP-v1", chain_id, from, nonce)).unwrap())
}

/// Voting weight of every address that has one: own bonded stake + value of its delegations
pub fn weights(x: &ExtState) -> HashMap<Address, u64> {
    let mut w: HashMap<Address, u64> = HashMap::new();
    for (a, s) in &x.stakes {
        if s.bonded > 0 {
            *w.entry(*a).or_insert(0) += s.bonded;
        }
    }
    for ((d, v), del) in &x.delegations {
        if let Some(s) = x.stakes.get(v) {
            let val = delegation_value(del.shares, s.del_tokens, s.del_shares);
            if val > 0 {
                let e = w.entry(*d).or_insert(0);
                *e = e.saturating_add(val);
            }
        }
    }
    w
}

/// Voting weight of one address (only reads the entries of `x` that belong to it)
pub fn weight_of(x: &ExtState, a: &Address) -> u64 {
    let own = x.stakes.get(a).map_or(0, |s| s.bonded);
    x.delegations.iter().filter(|((d, _), _)| d == a).fold(own, |acc, ((_, v), del)| {
        acc.saturating_add(x.stakes.get(v).map_or(0, |s| delegation_value(del.shares, s.del_tokens, s.del_shares)))
    })
}

fn delegation_value(shares: u64, tokens: u64, total_shares: u64) -> u64 {
    if total_shares == 0 { 0 } else { (shares as u128 * tokens as u128 / total_shares as u128) as u64 }
}

/// Total stake that can vote: all bonded stake plus all delegated stake
pub fn total_stake(x: &ExtState) -> u64 {
    x.stakes.values().fold(0u64, |a, s| a.saturating_add(s.bonded).saturating_add(s.del_tokens))
}

/// Result of a vote with the weights of `x`: (yes, no, abstain, total)
pub fn count(x: &ExtState, id: &Hash, w: &HashMap<Address, u64>) -> (u64, u64, u64, u64) {
    let (mut y, mut n, mut a) = (0u64, 0u64, 0u64);
    for ((pid, voter), choice) in &x.gov_votes {
        if pid != id {
            continue;
        }
        let v = w.get(voter).copied().unwrap_or(0);
        match choice {
            GovChoice::Yes => y = y.saturating_add(v),
            GovChoice::No => n = n.saturating_add(v),
            GovChoice::Abstain => a = a.saturating_add(v),
        }
    }
    (y, n, a, total_stake(x))
}

/// End of block: close the votes that ended, let passed parameter changes take effect.
/// Runs on the full state after all transactions of the block; cannot fail.
pub fn end_of_block(rules: &mut GenesisConfig, x: &mut ExtState, height: u64, time: i64) {
    let Some(gc) = rules.staking.as_ref().and_then(|s| s.gov.clone()) else { return };
    // sorted → the same order on every node (HashMap order is random)
    let mut ended: Vec<Hash> = x.gov.values().filter(|p| p.state == "voting" && p.end <= time).map(|p| p.id).collect();
    ended.sort();
    if !ended.is_empty() {
        let w = weights(x);
        for id in ended {
            let (y, n, a, total) = count(x, &id, &w);
            let p = x.gov.get_mut(&id).unwrap();
            (p.yes, p.no, p.abstain, p.total) = (y, n, a, total);
            p.closed_height = Some(height);
            let quorum = (y as u128 + n as u128 + a as u128) * 100 >= total as u128 * gc.quorum_pct as u128 && total > 0;
            let (ok, why) = match &p.change {
                _ if !quorum => (false, "no quorum"),
                GovChange::Param { .. } if y > n => (true, ""),
                GovChange::Upgrade { height: h, .. } if y as u128 * 3 > (y as u128 + n as u128) * 2 => {
                    // the activation height must leave operators at least upgrade_delay_secs
                    let min_h = height.saturating_add((gc.upgrade_delay_secs.max(0) as u64).div_ceil(rules.block_time.max(1)));
                    if *h >= min_h { (true, "") } else { (false, "upgrade height too early") }
                }
                _ => (false, "majority against"),
            };
            if ok {
                p.state = "passed";
                if matches!(p.change, GovChange::Param { .. }) {
                    p.activate_at = Some(p.end.saturating_add(gc.param_delay_secs));
                }
            } else {
                p.state = "rejected";
                p.reason = why.into();
            }
            x.gov_open = Some(x.gov_open.unwrap_or(0).saturating_sub(1));
        }
    }
    // passed parameter changes whose delay is over, oldest first
    let mut due: Vec<(i64, Hash)> = x.gov.values()
        .filter(|p| p.state == "passed" && p.activate_at.is_some_and(|t| t <= time))
        .map(|p| (p.activate_at.unwrap(), p.id)).collect();
    due.sort();
    for (_, id) in due {
        let p = x.gov.get_mut(&id).unwrap();
        if let GovChange::Param { name, value } = &p.change {
            if apply_param(rules, name, *value) {
                p.state = "executed";
            } else {
                p.state = "rejected";
                p.reason = "parameter not applicable on this network".into();
            }
        }
    }
}

/// Checks and records a proposal or vote (part of ext::apply)
pub fn apply_tx(c: &super::ext::Ctx, l: &mut super::chain::Ledger, tx: &crate::blockchain::Transaction) -> Result<()> {
    use crate::blockchain::TxAction;
    let bad = |m: String| Err(RJError::InvalidTransaction(m));
    let Some(gc) = c.g.staking.as_ref().and_then(|s| s.gov.as_ref()) else {
        return bad("Governance is not enabled on this network".into());
    };
    match &tx.action {
        TxAction::GovPropose { change, title } => {
            if tx.fee < c.g.token_create_fee {
                return bad(format!("A proposal needs a fee of at least {}", c.g.token_create_fee));
            }
            let min = c.g.staking.as_ref().map_or(1, |s| s.min_stake.max(1));
            if weight_of(&l.x, &tx.from) < min {
                return bad(format!("Only holders of at least {} bonded or delegated RJC (min_stake) may propose", crate::units::format_rjc(min)));
            }
            if let GovChange::Param { name, .. } = change {
                if param_value(c.g, name).is_none() {
                    return bad(format!("Parameter '{}' does not exist on this network", name));
                }
            }
            // the sender's open proposals are loaded into `l` (Blockchain::touched)
            let mine = l.x.gov.values().filter(|p| p.proposer == tx.from && p.state == "voting").count();
            if mine >= GOV_MAX_OPEN_PER_PROPOSER {
                return bad(format!("At most {} open proposals per address – wait until one of yours ends", GOV_MAX_OPEN_PER_PROPOSER));
            }
            let open = l.x.gov_open.unwrap_or(0);
            if open >= GOV_MAX_OPEN {
                return bad(format!("Too many open proposals ({}) – wait until a vote ends", GOV_MAX_OPEN));
            }
            let id = proposal_id(&tx.chain_id, &tx.from, tx.nonce);
            if l.x.gov.contains_key(&id) {
                return bad("Proposal already exists".into());
            }
            l.x.gov.insert(id, GovProposal {
                id, proposer: tx.from, title: title.clone(), change: change.clone(), start: c.time, end: c.time.saturating_add(gc.voting_secs),
                state: "voting", reason: String::new(), activate_at: None, yes: 0, no: 0, abstain: 0, total: 0,
                created_height: c.height, closed_height: None,
            });
            l.x.gov_open = Some(open + 1);
        }
        TxAction::GovVote { proposal, choice } => {
            let Some(p) = l.x.gov.get(proposal) else { return bad("Unknown proposal".into()) };
            if p.state != "voting" || c.time >= p.end {
                return bad("Voting on this proposal has ended".into());
            }
            if weight_of(&l.x, &tx.from) == 0 {
                return bad("No voting weight: bond or delegate RJC first".into());
            }
            // a later vote replaces the earlier one
            l.x.gov_votes.insert((*proposal, tx.from), *choice);
        }
        _ => unreachable!(),
    }
    Ok(())
}
