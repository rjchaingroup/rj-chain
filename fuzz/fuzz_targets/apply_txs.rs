#![no_main]
// State transitions: random sequences of signed transactions of every kind, one per block, on a
// chain with emission, fee per byte and fee burn switched on. Never a panic; a rejected block
// leaves the state untouched; after every accepted block
//     total RJC = genesis RJC + emitted so far − burned so far
// (slashing is not generated: it burns by design). Governance is on (60 s votes, 1 % quorum,
// no delays), so passed parameter changes – fees, burn, staking limits – are fuzzed too.
use libfuzzer_sys::fuzz_target;
use rj_chain::blockchain::genesis::{GenesisStake, StakingConfig};
use rj_chain::blockchain::gov::{GovChange, GovChoice};
use rj_chain::blockchain::transaction::{htlc_id, msig_address, msig_proposal_id, sha256, MsigOp};
use rj_chain::blockchain::{Allocation, Blockchain, GenesisConfig, PubKey, Transaction, TxAction};
use rj_chain::crypto::{public_key_to_address, KeyPair};
use std::sync::OnceLock;

const T0: i64 = 1_700_000_000;
const SECRET: &[u8] = b"fuzz-secret";

struct Keys {
    val: KeyPair,
    users: Vec<KeyPair>,
}

fn keys() -> &'static Keys {
    static K: OnceLock<Keys> = OnceLock::new();
    K.get_or_init(|| Keys { val: KeyPair::generate(), users: (0..3).map(|_| KeyPair::generate()).collect() })
}

fn genesis(k: &Keys) -> GenesisConfig {
    GenesisConfig {
        decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 10, chain_id: "fuzz".into(), timestamp: T0,
        // the validator's stake (100,000 RJC) is above what a user owns (10,000 RJC) → it stays the
        // only producer, while a user can still reach the 1 % governance quorum
        staking: Some(StakingConfig { genesis_stakes: vec![GenesisStake { public_key: PubKey(k.val.public_key.clone()), amount: 10_000_000_000_000, randao_commit: None }],
            min_stake: 1000, max_validators: 1, unbonding_secs: 10, era_blocks: 3, slash_pct: 50, reporter_pct: 10, block_reward: 0, randao: false,
            emission_total: 10_000_000_000_000,
            emission_years: 5,
            gov: Some(rj_chain::blockchain::genesis::GovConfig { voting_secs: 60, quorum_pct: 1, param_delay_secs: 0, upgrade_delay_secs: 0 }) }),
        authorities: vec![PubKey(k.val.public_key.clone())], record_writers: vec![],
        allocations: k.users.iter().map(|u| Allocation { address: public_key_to_address(&u.public_key), amount: 1_000_000_000_000 }).collect(),
        message: "fuzz".into(), vesting: vec![], fee_per_byte: 1, fee_burn_pct: 30, state_root: true,
    }
}

/// reads the fuzzer's bytes as numbers (zeros once the input is used up)
struct In<'a>(&'a [u8]);
impl In<'_> {
    fn u8(&mut self) -> u8 {
        let Some((b, rest)) = self.0.split_first() else { return 0 };
        self.0 = rest;
        *b
    }
    fn u64(&mut self) -> u64 {
        (0..8).fold(0u64, |a, _| a << 8 | self.u8() as u64)
    }
    /// mostly small amounts, sometimes extreme ones
    fn amount(&mut self) -> u64 {
        match self.u8() % 4 {
            0 => self.u64(),
            _ => self.u64() % 10_000_000,
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let k = keys();
    let g = genesis(k);
    let mut chain = Blockchain::from_genesis(g.clone()).unwrap();
    let addrs: Vec<_> = k.users.iter().map(|u| public_key_to_address(&u.public_key)).collect();
    let val = public_key_to_address(&k.val.public_key);
    let supply0 = chain.total_supply();
    let mut burned: u64 = 0;
    let mut wallets = vec![];
    let mut proposals = vec![];
    let mut locks = vec![];
    let mut gov = vec![];
    let mut input = In(data);
    let mut ts = T0;
    for _ in 0..24 {
        if input.0.is_empty() {
            break;
        }
        let i = input.u8() as usize % 3;
        let (kp, me, other) = (&k.users[i], addrs[i], addrs[(i + 1) % 3]);
        let n = chain.get_nonce(&me);
        let amt = input.amount();
        let sym = if input.u8() % 4 == 0 { "XX".to_string() } else { "TT".to_string() };
        let pick = |v: &Vec<rj_chain::Hash>, b: u8| v.get(b as usize % v.len().max(1)).copied().unwrap_or(rj_chain::Hash::zero());
        let (to, action) = match input.u8() % 25 {
            22 => {
                let names = ["min_fee", "fee_per_byte", "fee_burn_pct", "token_create_fee", "min_stake", "max_validators", "unbonding_secs", "slash_pct", "reporter_pct"];
                let change = if input.u8() % 4 == 0 { GovChange::Upgrade { name: "v9".into(), height: input.u64() % 1000 } }
                    else { GovChange::Param { name: names[input.u8() as usize % names.len()].into(), value: input.u64() % 2_000_000 } };
                (me, TxAction::GovPropose { change, title: "t".into() })
            }
            23 => { let p = pick(&gov, input.u8()); (me, TxAction::GovVote { proposal: p, choice: [GovChoice::Yes, GovChoice::No, GovChoice::Abstain][input.u8() as usize % 3] }) }
            0 => (other, TxAction::Transfer),
            1 => (me, TxAction::TokenCreate { symbol: sym, name: "t".into(), decimals: 2, supply: amt, mintable: true }),
            2 => (other, TxAction::TokenTransfer { symbol: sym, amount: amt }),
            3 => (other, TxAction::TokenMint { symbol: sym, amount: amt }),
            4 => (me, TxAction::TokenBurn { symbol: sym, amount: amt }),
            5 => (me, TxAction::PoolAdd { symbol: sym, rjc: amt, token_max: input.amount(), min_shares: 0, deadline: i64::MAX }),
            6 => (me, TxAction::PoolRemove { symbol: sym, shares: amt, min_rjc: 0, min_token: 0, deadline: i64::MAX }),
            7 => (me, TxAction::Swap { symbol: sym, sell_rjc: input.u8() % 2 == 0, amount_in: amt, min_out: 0, deadline: i64::MAX }),
            8 => (me, TxAction::Stake { amount: amt }),
            9 => (me, TxAction::Unstake { amount: amt }),
            10 => (me, TxAction::Withdraw),
            11 => (if input.u8() % 2 == 0 { val } else { other }, TxAction::Delegate { amount: amt }),
            12 => (if input.u8() % 2 == 0 { val } else { other }, TxAction::Undelegate { amount: amt }),
            13 => (if input.u8() % 2 == 0 { val } else { other }, TxAction::WithdrawDelegation),
            14 => (me, TxAction::SetCommission { bps: (amt % 12_000) as u16 }),
            15 => (other, TxAction::HtlcLock { asset: if input.u8() % 2 == 0 { "RJC".into() } else { sym }, amount: amt, hashlock: sha256(SECRET).to_vec(),
                timelock: ts + 60 + (input.u8() as i64) }),
            16 => { let id = pick(&locks, input.u8()); (me, TxAction::HtlcClaim { id, preimage: SECRET.to_vec() }) }
            17 => { let id = pick(&locks, input.u8()); (if input.u8() % 2 == 0 { me } else { other }, TxAction::HtlcRefund { id }) }
            18 => (me, TxAction::MultisigCreate { owners: vec![me, other], threshold: 1 + input.u8() % 2 }),
            19 => {
                let w = wallets.get(input.u8() as usize % wallets.len().max(1)).copied().unwrap_or(other);
                let op = match input.u8() % 3 {
                    0 => MsigOp::Transfer { asset: "RJC".into(), to: other, amount: amt },
                    1 => MsigOp::TokenMint { symbol: sym, to: me, amount: amt },
                    _ => MsigOp::SetOwners { owners: vec![me], threshold: 1 },
                };
                (w, TxAction::MultisigPropose { wallet: w, op, expires: ts + 100, reference: String::new() })
            }
            20 => {
                let p = pick(&proposals, input.u8());
                let w = wallets.first().copied().unwrap_or(other);
                (w, if input.u8() % 3 == 0 { TxAction::MultisigCancel { proposal: p } } else { TxAction::MultisigApprove { proposal: p } })
            }
            _ => (other, TxAction::TransferMemo { memo: "m".into() }),
        };
        let mut tx = Transaction::new_token("fuzz", me, to, action.clone(), 0, n);
        if matches!(action, TxAction::Transfer | TxAction::TransferMemo { .. }) {
            tx.amount = amt;
        }
        if tx.sign(kp).is_err() {
            continue;
        }
        // the fee is a fixed-width field: the size does not depend on it
        tx.fee = (chain.rules.required_fee(&tx) + input.u64() % 10_000).saturating_sub(if input.u8() % 8 == 0 { 1 } else { 0 });
        if tx.sign(kp).is_err() {
            continue;
        }
        // time jumps of up to 32 s, so votes end and passed changes take effect
        let step = 1 + (input.u8() % 32) as i64;
        ts += step;
        // fee and burn rules in force for this block (governance may change them at its end)
        // (a governance proposal's fee is burned in full)
        let burn_now = if matches!(tx.action, TxAction::GovPropose { .. }) { tx.fee } else { chain.rules.fee_burn(tx.fee) };
        let before = (chain.height(), chain.total_supply(), chain.balances.clone(), chain.x.stakes.clone(), chain.x.pools.clone());
        let block = chain.build_block(&k.val, vec![tx.clone()], vec![], ts).unwrap();
        match chain.apply_block(block, false) {
            Ok(()) => {
                burned += burn_now;
                match &action {
                    TxAction::HtlcLock { .. } => locks.push(htlc_id("fuzz", &me, n)),
                    TxAction::MultisigCreate { .. } => wallets.push(msig_address("fuzz", &me, n)),
                    TxAction::MultisigPropose { .. } => proposals.push(msig_proposal_id("fuzz", &me, n)),
                    TxAction::GovPropose { .. } => gov.push(rj_chain::blockchain::gov::proposal_id("fuzz", &me, n)),
                    _ => {}
                }
                let emitted = g.emitted_at(ts) - g.emitted_at(chain.blocks[0].timestamp);
                assert_eq!(chain.total_supply(), supply0 + emitted - burned, "supply bookkeeping broken after {:?}", action);
            }
            Err(_) => {
                ts -= step;
                assert_eq!(before.0, chain.height());
                assert_eq!(before.1, chain.total_supply());
                assert_eq!(before.2, chain.balances);
                assert_eq!(before.3, chain.x.stakes);
                assert_eq!(before.4, chain.x.pools);
            }
        }
    }
});
