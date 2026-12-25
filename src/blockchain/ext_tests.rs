//! Tests for multisig, DEX and staking (child module of chain → may use its private functions)
use super::*;
use crate::blockchain::ext::{header_hash, isqrt, swap_out, MIN_LIQUIDITY};
use crate::blockchain::genesis::{Allocation, GenesisStake, PubKey, StakingConfig, Vesting};
use crate::blockchain::transaction::{msig_address, MAX_AMOUNT};
use crate::consensus::finality::{Checkpoint, Vote};

const T0: i64 = 1_700_000_000;

struct S {
    chain: Blockchain,
    vals: Vec<KeyPair>,
    users: Vec<KeyPair>,
    /// same transactions applied to a full copy of the state (no `touched` shortcut)
    full: Ledger,
}

trait CloneKeys { fn clone_keys(&self) -> Vec<KeyPair>; }
impl CloneKeys for Vec<KeyPair> {
    fn clone_keys(&self) -> Vec<KeyPair> { self.iter().map(|k| KeyPair { public_key: k.public_key.clone(), secret_key: k.secret_key.clone() }).collect() }
}

fn addr(k: &KeyPair) -> Address {
    public_key_to_address(&k.public_key)
}

fn full_of(c: &Blockchain) -> Ledger {
    Ledger {
        balances: c.balances.clone(), nonces: c.nonces.clone(), tokens: c.tokens.clone(), token_balances: c.token_balances.clone(),
        htlcs: c.htlcs.clone(), x: c.x.clone(),
    }
}

fn setup(pos: bool, n_vals: usize) -> S {
    setup_with(pos, n_vals, false)
}

fn setup_with(pos: bool, n_vals: usize, randao: bool) -> S {
    setup_cfg(pos, n_vals, randao, |_| {})
}

fn setup_cfg(pos: bool, n_vals: usize, randao: bool, tweak: impl FnOnce(&mut GenesisConfig)) -> S {
    let vals: Vec<KeyPair> = (0..n_vals).map(|_| KeyPair::generate()).collect();
    let users: Vec<KeyPair> = (0..4).map(|_| KeyPair::generate()).collect();
    let staking = pos.then(|| StakingConfig {
        genesis_stakes: vals.iter().map(|v| GenesisStake { public_key: PubKey(v.public_key.clone()), amount: 1_000_000,
            randao_commit: randao.then(|| crate::consensus::randao::commit(&v.secret_key, 0)) }).collect(),
        min_stake: 500_000, max_validators: 3, unbonding_secs: 100, era_blocks: 5, slash_pct: 50, reporter_pct: 10, block_reward: 0, randao, emission_total: 0, emission_years: 0, gov: None
    });
    let cfg = GenesisConfig {
        decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 10, staking, chain_id: "test".into(), timestamp: T0,
        authorities: vals.iter().map(|v| PubKey(v.public_key.clone())).collect(), record_writers: vec![],
        allocations: users.iter().map(|u| Allocation { address: addr(u), amount: 100_000_000 }).collect(), message: "t".into(), vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false,
    };
    let mut cfg = cfg;
    tweak(&mut cfg);
    let chain = Blockchain::from_genesis(cfg).unwrap();
    let full = full_of(&chain);
    S { chain, vals, users, full }
}

fn t(k: &KeyPair, to: Address, action: TxAction, fee: u64, nonce: u64) -> Transaction {
    let mut x = Transaction::new_token("test", addr(k), to, action, fee, nonce);
    x.sign(k).unwrap();
    x
}

impl S {
    fn nonce(&self, k: &KeyPair) -> u64 {
        self.chain.get_nonce(&addr(k))
    }
    /// next slot that belongs to the producer of the next block
    fn next_slot(&self) -> (i64, &KeyPair) {
        let mut ts = self.chain.latest_block().timestamp + 1;
        loop {
            let pk = self.chain.producer_for(self.chain.height() + 1, ts).to_vec();
            if let Some(v) = self.vals.iter().find(|v| v.public_key == pk) {
                return (ts, v);
            }
            ts += 1;
        }
    }
    /// one block with these txs; also applies them to the full-state ledger and compares
    fn block(&mut self, txs: Vec<Transaction>) -> Result<()> {
        let (ts, _) = self.next_slot();
        self.block_at(txs, ts)
    }
    /// one block at timestamp `ts` (its slot must belong to one of `vals`)
    fn block_at(&mut self, txs: Vec<Transaction>, ts: i64) -> Result<()> {
        let pk = self.chain.producer_for(self.chain.height() + 1, ts).to_vec();
        let v = self.vals.iter().find(|v| v.public_key == pk).expect("slot of a test validator");
        let b = self.chain.build_block(v, txs.clone(), vec![], ts)?;
        let paddr = addr(v);
        let mut full = self.full.clone();
        let c = self.chain.ctx(b.height, b.timestamp);
        let full_res: Result<()> = txs.iter().try_for_each(|x| Blockchain::apply_tx(&c, &mut full, x, &paddr));
        let res = self.chain.apply_block(b, false);
        assert_eq!(res.is_ok(), full_res.is_ok(), "touched and full state disagree on validity: {:?} vs {:?}", res, full_res);
        if res.is_ok() {
            self.full = full;
            // era processing (inactive flags) and RANDAO reveals happen outside apply_tx – take them from the chain
            for (a, st) in &self.chain.x.stakes {
                if let Some(f) = self.full.x.stakes.get_mut(a) { f.inactive = st.inactive; f.randao = st.randao; }
            }
            // governance closes votes at the end of the block
            self.full.x.gov = self.chain.x.gov.clone();
            self.full.x.gov_open = self.chain.x.gov_open;
            // so does the emission's block reward (producer balance and its delegators' pool)
            if self.chain.genesis.emission_total() > 0 {
                self.full.balances.insert(paddr, self.chain.get_balance(&paddr));
                if let (Some(f), Some(st)) = (self.full.x.stakes.get_mut(&paddr), self.chain.x.stakes.get(&paddr)) { f.del_tokens = st.del_tokens; }
            }
            self.assert_same();
        }
        res
    }
    fn assert_same(&self) {
        let nz = |m: &HashMap<Address, u64>| m.iter().filter(|(_, v)| **v > 0).map(|(k, v)| (*k, *v)).collect::<HashMap<_, _>>();
        let nzt = |m: &HashMap<(String, Address), u64>| m.iter().filter(|(_, v)| **v > 0).map(|(k, v)| (k.clone(), *v)).collect::<HashMap<_, _>>();
        assert_eq!(nz(&self.chain.balances), nz(&self.full.balances), "balances differ");
        assert_eq!(nzt(&self.chain.token_balances), nzt(&self.full.token_balances), "token balances differ");
        assert_eq!(self.chain.tokens, self.full.tokens);
        assert_eq!(self.chain.x.wallets, self.full.x.wallets);
        assert_eq!(self.chain.x.proposals, self.full.x.proposals);
        assert_eq!(self.chain.x.pools, self.full.x.pools);
        assert_eq!(nzt(&self.chain.x.lp), nzt(&self.full.x.lp));
        assert_eq!(self.chain.x.stakes, self.full.x.stakes);
        assert_eq!(self.chain.x.refs, self.full.x.refs);
        assert_eq!(self.chain.x.gov_votes, self.full.x.gov_votes, "governance votes differ");
        let nzd = |m: &HashMap<(Address, Address), crate::blockchain::ext::Delegation>| m.iter()
            .filter(|(_, d)| d.shares > 0 || !d.unbonding.is_empty()).map(|(k, d)| (*k, d.clone())).collect::<HashMap<_, _>>();
        assert_eq!(nzd(&self.chain.x.delegations), nzd(&self.full.x.delegations), "delegations differ");
    }
    fn time(&self) -> i64 {
        self.chain.latest_block().timestamp
    }
}

#[test]
fn multisig_two_of_three() {
    let mut s = setup(false, 1);
    let [a, b, c, d] = [&s.users[0], &s.users[1], &s.users[2], &s.users[3]].map(|k| KeyPair { public_key: k.public_key.clone(), secret_key: k.secret_key.clone() });
    let owners = vec![addr(&a), addr(&b), addr(&c)];
    // fee below the creation fee → refused
    assert!(s.block(vec![t(&a, addr(&a), TxAction::MultisigCreate { owners: owners.clone(), threshold: 2 }, 9, 0)]).is_err());
    s.block(vec![t(&a, addr(&a), TxAction::MultisigCreate { owners: owners.clone(), threshold: 2 }, 10, 0)]).unwrap();
    let w = msig_address("test", &addr(&a), 0);
    assert_eq!(s.chain.x.wallets[&w].threshold, 2);
    // fund it
    let mut fund = Transaction::new("test", addr(&d), w, 50_000, 1, 0);
    fund.sign(&d).unwrap();
    s.block(vec![fund]).unwrap();
    let exp = s.time() + 3600;
    let pay = MsigOp::Transfer { asset: "RJC".into(), to: addr(&d), amount: 20_000 };
    // a non-owner cannot propose
    assert!(s.block(vec![t(&d, w, TxAction::MultisigPropose { wallet: w, op: pay.clone(), expires: exp, reference: String::new() }, 1, 1)]).is_err());
    let n = s.nonce(&b);
    s.block(vec![t(&b, w, TxAction::MultisigPropose { wallet: w, op: pay.clone(), expires: exp, reference: String::new() }, 1, n)]).unwrap();
    let pid = msig_proposal_id("test", &addr(&b), n);
    assert_eq!(s.chain.x.proposals[&pid].state, "open", "1 of 2 approvals → not executed");
    assert_eq!(s.chain.get_balance(&w), 50_000);
    // proposer cannot approve twice, outsider cannot approve
    assert!(s.block(vec![t(&b, w, TxAction::MultisigApprove { proposal: pid }, 1, n + 1)]).is_err());
    assert!(s.block(vec![t(&d, w, TxAction::MultisigApprove { proposal: pid }, 1, 1)]).is_err());
    let before = s.chain.get_balance(&addr(&d));
    let nc = s.nonce(&c);
    s.block(vec![t(&c, w, TxAction::MultisigApprove { proposal: pid }, 1, nc)]).unwrap();
    assert_eq!(s.chain.x.proposals[&pid].state, "executed");
    assert_eq!(s.chain.get_balance(&w), 30_000);
    assert_eq!(s.chain.get_balance(&addr(&d)), before + 20_000);
    // executed proposals cannot run again
    let na = s.nonce(&a);
    assert!(s.block(vec![t(&a, w, TxAction::MultisigApprove { proposal: pid }, 1, na)]).is_err());
    // overdraft: the approving tx is refused, the proposal stays open
    let big = MsigOp::Transfer { asset: "RJC".into(), to: addr(&d), amount: 1_000_000 };
    s.block(vec![t(&a, w, TxAction::MultisigPropose { wallet: w, op: big, expires: exp, reference: String::new() }, 1, na)]).unwrap();
    let pid2 = msig_proposal_id("test", &addr(&a), na);
    let nb = s.nonce(&b);
    assert!(s.block(vec![t(&b, w, TxAction::MultisigApprove { proposal: pid2 }, 1, nb)]).is_err());
    // only the proposer may cancel before expiry
    assert!(s.block(vec![t(&b, w, TxAction::MultisigCancel { proposal: pid2 }, 1, nb)]).is_err());
    s.block(vec![t(&a, w, TxAction::MultisigCancel { proposal: pid2 }, 1, na + 1)]).unwrap();
    assert_eq!(s.chain.x.proposals[&pid2].state, "cancelled");
    assert_eq!(s.chain.x.wallets[&w].open_proposals, 0);
    // change owners to 1-of-1 (d) – needs 2 approvals
    let set = MsigOp::SetOwners { owners: vec![addr(&d)], threshold: 1 };
    let na = s.nonce(&a);
    s.block(vec![t(&a, w, TxAction::MultisigPropose { wallet: w, op: set, expires: exp, reference: String::new() }, 1, na)]).unwrap();
    let pid3 = msig_proposal_id("test", &addr(&a), na);
    s.block(vec![t(&b, w, TxAction::MultisigApprove { proposal: pid3 }, 1, nb)]).unwrap();
    assert_eq!(s.chain.x.wallets[&w].owners, vec![addr(&d)]);
    // the old owners lost their rights, d alone can spend
    let na = s.nonce(&a);
    assert!(s.block(vec![t(&a, w, TxAction::MultisigPropose { wallet: w, op: pay.clone(), expires: exp, reference: String::new() }, 1, na)]).is_err());
    let nd = s.nonce(&d);
    s.block(vec![t(&d, w, TxAction::MultisigPropose { wallet: w, op: pay, expires: exp, reference: String::new() }, 1, nd)]).unwrap();
    assert_eq!(s.chain.get_balance(&w), 10_000);
    // expired proposals cannot be approved
    let np = s.nonce(&d);
    let set2 = MsigOp::SetOwners { owners: vec![addr(&a), addr(&d)], threshold: 2 };
    s.block(vec![t(&d, w, TxAction::MultisigPropose { wallet: w, op: set2, expires: exp, reference: String::new() }, 1, np)]).unwrap();
    assert_eq!(s.chain.x.wallets[&w].threshold, 2);
    let pay2 = MsigOp::Transfer { asset: "RJC".into(), to: addr(&a), amount: 1 };
    let nd = s.nonce(&d);
    s.block(vec![t(&d, w, TxAction::MultisigPropose { wallet: w, op: pay2, expires: s.time() + 61, reference: String::new() }, 1, nd)]).unwrap();
    let pid4 = msig_proposal_id("test", &addr(&d), nd);
    while s.time() < s.chain.x.proposals[&pid4].expires {
        let n = s.nonce(&c);
        let mut x = Transaction::new("test", addr(&c), addr(&b), 1, 0, n);
        x.sign(&c).unwrap();
        s.block(vec![x]).unwrap();
    }
    let na = s.nonce(&a);
    assert!(s.block(vec![t(&a, w, TxAction::MultisigApprove { proposal: pid4 }, 1, na)]).is_err(), "expired");
    s.block(vec![t(&a, w, TxAction::MultisigCancel { proposal: pid4 }, 1, na)]).unwrap();
    assert_eq!(s.chain.total_supply(), 400_000_000);
}

/// An owner change that lowers the threshold must not leave already approved proposals stuck:
/// an owner who approved before may then trigger the execution (but never approve twice otherwise)
#[test]
fn multisig_lowered_threshold_runs_old_proposal() {
    let mut s = setup(false, 1);
    let [a, b, c, d] = [&s.users[0], &s.users[1], &s.users[2], &s.users[3]].map(|k| KeyPair { public_key: k.public_key.clone(), secret_key: k.secret_key.clone() });
    s.block(vec![t(&a, addr(&a), TxAction::MultisigCreate { owners: vec![addr(&a), addr(&b), addr(&c)], threshold: 3 }, 10, 0)]).unwrap();
    let w = msig_address("test", &addr(&a), 0);
    let mut fund = Transaction::new("test", addr(&d), w, 50_000, 1, 0);
    fund.sign(&d).unwrap();
    s.block(vec![fund]).unwrap();
    let exp = s.time() + 3600;
    // P1: pay d, approved by a (proposer) and b → 2 of 3, open
    let pay = MsigOp::Transfer { asset: "RJC".into(), to: addr(&d), amount: 1_000 };
    let na = s.nonce(&a);
    s.block(vec![t(&a, w, TxAction::MultisigPropose { wallet: w, op: pay, expires: exp, reference: String::new() }, 1, na)]).unwrap();
    let p1 = msig_proposal_id("test", &addr(&a), na);
    let nb = s.nonce(&b);
    s.block(vec![t(&b, w, TxAction::MultisigApprove { proposal: p1 }, 1, nb)]).unwrap();
    assert_eq!(s.chain.x.proposals[&p1].state, "open");
    // b may not approve again while the threshold is not reached
    let nb = s.nonce(&b);
    assert!(s.block(vec![t(&b, w, TxAction::MultisigApprove { proposal: p1 }, 1, nb)]).is_err(), "double approval below threshold");
    // P2: owners → a, b with threshold 2 (needs all 3 today)
    let set = MsigOp::SetOwners { owners: vec![addr(&a), addr(&b)], threshold: 2 };
    let na = s.nonce(&a);
    s.block(vec![t(&a, w, TxAction::MultisigPropose { wallet: w, op: set, expires: exp, reference: String::new() }, 1, na)]).unwrap();
    let p2 = msig_proposal_id("test", &addr(&a), na);
    let nb = s.nonce(&b);
    s.block(vec![t(&b, w, TxAction::MultisigApprove { proposal: p2 }, 1, nb)]).unwrap();
    let nc = s.nonce(&c);
    s.block(vec![t(&c, w, TxAction::MultisigApprove { proposal: p2 }, 1, nc)]).unwrap();
    assert_eq!(s.chain.x.wallets[&w].threshold, 2);
    // P1 now has 2 of 2 current owners, but every current owner already approved it.
    // c is no longer an owner and cannot trigger it
    let nc = s.nonce(&c);
    assert!(s.block(vec![t(&c, w, TxAction::MultisigApprove { proposal: p1 }, 1, nc)]).is_err(), "former owner");
    let before = s.chain.get_balance(&addr(&d));
    let na = s.nonce(&a);
    s.block(vec![t(&a, w, TxAction::MultisigApprove { proposal: p1 }, 1, na)]).unwrap();
    assert_eq!(s.chain.x.proposals[&p1].state, "executed");
    assert_eq!(s.chain.x.proposals[&p1].approvals, vec![addr(&a), addr(&b)], "no duplicate approval recorded");
    assert_eq!(s.chain.get_balance(&addr(&d)), before + 1_000);
    assert_eq!(s.chain.x.wallets[&w].open_proposals, 0);
    let again = Blockchain::replay(s.chain.genesis.clone(), s.chain.blocks[1..].to_vec()).unwrap();
    assert_eq!(again.latest_block().hash, s.chain.latest_block().hash);
}

#[test]
fn multisig_validation() {
    let k = KeyPair::generate();
    let me = addr(&k);
    for (owners, th) in [(vec![], 1u8), (vec![me, me], 1), (vec![me], 0), (vec![me], 2), (vec![[1u8; 32]; 21], 1)] {
        assert!(t(&k, me, TxAction::MultisigCreate { owners, threshold: th }, 10, 0).validate().is_err());
    }
    assert!(t(&k, me, TxAction::MultisigCreate { owners: vec![me, [2; 32]], threshold: 2 }, 10, 0).validate().is_ok());
    // a signature for one action never fits another (the action is part of the signed data)
    let mut x = t(&k, me, TxAction::MultisigCreate { owners: vec![me, [2; 32]], threshold: 2 }, 10, 0);
    x.action = TxAction::MultisigCreate { owners: vec![me, [3; 32]], threshold: 2 };
    assert!(x.validate().is_err());
    // JSON round trip keeps the signature valid
    let ok = t(&k, me, TxAction::Swap { symbol: "USDT".into(), sell_rjc: true, amount_in: 5, min_out: 1, deadline: 9 }, 1, 0);
    let back: Transaction = serde_json::from_str(&serde_json::to_string(&ok).unwrap()).unwrap();
    assert_eq!(back, ok);
    assert!(back.validate().is_ok());
}

#[test]
fn token_owned_by_multisig_mints() {
    let mut s = setup(false, 1);
    let [a, b] = [&s.users[0], &s.users[1]].map(|k| KeyPair { public_key: k.public_key.clone(), secret_key: k.secret_key.clone() });
    s.block(vec![t(&a, addr(&a), TxAction::MultisigCreate { owners: vec![addr(&a), addr(&b)], threshold: 2 }, 10, 0)]).unwrap();
    let w = msig_address("test", &addr(&a), 0);
    s.block(vec![t(&a, addr(&a), TxAction::TokenCreate { symbol: "WUSDT".into(), name: "Wrapped USDT".into(), decimals: 6, supply: 0, mintable: true }, 10, 1)]).unwrap();
    // b is not the owner
    assert!(s.block(vec![t(&b, w, TxAction::TokenSetOwner { symbol: "WUSDT".into() }, 1, 0)]).is_err());
    s.block(vec![t(&a, w, TxAction::TokenSetOwner { symbol: "WUSDT".into() }, 1, 2)]).unwrap();
    assert_eq!(s.chain.tokens["WUSDT"].owner, w);
    // a alone can no longer mint
    assert!(s.block(vec![t(&a, addr(&a), TxAction::TokenMint { symbol: "WUSDT".into(), amount: 5 }, 1, 3)]).is_err());
    let exp = s.time() + 600;
    s.block(vec![t(&a, w, TxAction::MultisigPropose { wallet: w, op: MsigOp::TokenMint { symbol: "WUSDT".into(), to: addr(&b), amount: 777 }, expires: exp, reference: String::new() }, 1, 3)]).unwrap();
    let pid = msig_proposal_id("test", &addr(&a), 3);
    s.block(vec![t(&b, w, TxAction::MultisigApprove { proposal: pid }, 1, 0)]).unwrap();
    assert_eq!(s.chain.get_token_balance("WUSDT", &addr(&b)), 777);
    assert_eq!(s.chain.tokens["WUSDT"].supply, 777);
}

#[test]
fn dex_pool_swap_and_withdraw() {
    let mut s = setup(false, 1);
    let [a, b] = [&s.users[0], &s.users[1]].map(|k| KeyPair { public_key: k.public_key.clone(), secret_key: k.secret_key.clone() });
    s.block(vec![t(&a, addr(&a), TxAction::TokenCreate { symbol: "USDT".into(), name: "Test USDT".into(), decimals: 6, supply: 10_000_000, mintable: false }, 10, 0)]).unwrap();
    let dl = s.time() + 1000;
    let add = |rjc, tmax, n, fee| t(&a, addr(&a), TxAction::PoolAdd { symbol: "USDT".into(), rjc, token_max: tmax, min_shares: 1, deadline: dl }, fee, n);
    assert!(s.block(vec![add(1_000_000, 2_000_000, 1, 1)]).is_err(), "creating a pool needs the creation fee");
    assert!(s.block(vec![add(10, 10, 1, 10)]).is_err(), "first deposit too small");
    s.block(vec![add(1_000_000, 2_000_000, 1, 10)]).unwrap();
    let p = s.chain.x.pools["USDT"].clone();
    assert_eq!((p.rjc, p.token), (1_000_000, 2_000_000));
    let first = isqrt(2_000_000_000_000) as u64;
    assert_eq!(p.shares, first);
    assert_eq!(s.chain.x.lp[&("USDT".to_string(), addr(&a))], first - MIN_LIQUIDITY);
    // second deposit at the same ratio; token_max too small → refused
    assert!(s.block(vec![add(100_000, 199_999, 2, 1)]).is_err());
    s.block(vec![add(100_000, 200_000, 2, 1)]).unwrap();
    // b buys tokens with RJC
    let k_before = s.chain.x.pools["USDT"].rjc as u128 * s.chain.x.pools["USDT"].token as u128;
    let expect = swap_out(50_000, 1_100_000, 2_200_000);
    let sw = |amount_in, min_out, sell_rjc, n, dl| t(&b, addr(&b), TxAction::Swap { symbol: "USDT".into(), sell_rjc, amount_in, min_out, deadline: dl }, 1, n);
    assert!(s.block(vec![sw(50_000, expect + 1, true, 0, dl)]).is_err(), "slippage protection");
    assert!(s.block(vec![sw(50_000, 1, true, 0, s.time())]).is_err(), "deadline passed (block is later)");
    s.block(vec![sw(50_000, expect, true, 0, dl)]).unwrap();
    assert_eq!(s.chain.get_token_balance("USDT", &addr(&b)), expect);
    let p = s.chain.x.pools["USDT"].clone();
    assert!(p.rjc as u128 * p.token as u128 >= k_before, "constant product never shrinks");
    // and sells them back: gets less RJC than paid (fee)
    let back = swap_out(expect, p.token, p.rjc);
    s.block(vec![sw(expect, back, false, 1, dl)]).unwrap();
    assert!(back < 50_000);
    // cannot take more shares than owned; withdrawing all own shares leaves the locked minimum
    let mine = s.chain.x.lp[&("USDT".to_string(), addr(&a))];
    let rm = |shares, n| t(&a, addr(&a), TxAction::PoolRemove { symbol: "USDT".into(), shares, min_rjc: 0, min_token: 0, deadline: dl }, 1, n);
    assert!(s.block(vec![rm(mine + 1, 3)]).is_err());
    s.block(vec![rm(mine, 3)]).unwrap();
    let p = s.chain.x.pools["USDT"].clone();
    assert_eq!(p.shares, MIN_LIQUIDITY);
    assert!(p.rjc > 0 && p.token > 0, "pool never empties");
    // RJC and USDT supply unchanged by all of this
    assert_eq!(s.chain.total_supply(), 400_000_000);
    let usdt: u64 = s.chain.token_balances.iter().filter(|((sym, _), _)| sym == "USDT").map(|(_, v)| *v).sum::<u64>() + p.token;
    assert_eq!(usdt, 10_000_000);
    // b has no shares
    assert!(s.block(vec![t(&b, addr(&b), TxAction::PoolRemove { symbol: "USDT".into(), shares: 1, min_rjc: 0, min_token: 0, deadline: dl }, 1, 2)]).is_err());
}

#[test]
fn swap_math_rounds_for_the_pool() {
    assert_eq!(swap_out(0, 100, 100), 0);
    assert_eq!(swap_out(1, 1, 1), 0);
    assert_eq!(swap_out(1000, 1000, 1000), 499); // 1000 − ceil(10^6/(1000+997)) = 1000 − 501
    // large numbers do not overflow
    let big = swap_out(MAX_AMOUNT, MAX_AMOUNT, MAX_AMOUNT);
    assert!(big < MAX_AMOUNT && big > MAX_AMOUNT / 3);
    for n in [0u128, 1, 2, 3, 4, 15, 16, 17, u64::MAX as u128 * 7] {
        let r = isqrt(n);
        assert!(r * r <= n && (r + 1) * (r + 1) > n);
    }
}

#[test]
fn pos_era_change_unstake_withdraw() {
    let mut s = setup(true, 2);
    let u = KeyPair { public_key: s.users[0].public_key.clone(), secret_key: s.users[0].secret_key.clone() };
    assert!(s.chain.validators().pos);
    assert_eq!(s.chain.validators().len(), 2);
    assert_eq!(s.chain.total_supply(), 400_000_000 + 2_000_000);
    // below min_stake → stays a candidate only
    s.block(vec![t(&u, addr(&u), TxAction::Stake { amount: 400_000 }, 1, 0)]).unwrap();
    s.block(vec![t(&u, addr(&u), TxAction::Stake { amount: 1_600_000 }, 1, 1)]).unwrap();
    assert_eq!(s.chain.x.stakes[&addr(&u)].bonded, 2_000_000);
    assert_eq!(s.chain.validators().len(), 2, "set changes only at the era boundary");
    s.vals.push(KeyPair { public_key: u.public_key.clone(), secret_key: u.secret_key.clone() });
    while s.chain.height() % 5 != 0 {
        let n = s.nonce(&s.users[1]);
        let x = { let mut x = Transaction::new("test", addr(&s.users[1]), [9; 32], 1, 0, n); x.sign(&s.users[1]).unwrap(); x };
        s.block(vec![x]).unwrap();
    }
    let set = s.chain.validators().clone();
    assert_eq!(set.len(), 3);
    assert_eq!(set.members[0].0 .0, u.public_key, "largest stake first");
    assert_eq!(set.weight(&u.public_key), 2_000_000);
    // the new validator now produces blocks in some slots
    let mut produced = false;
    for _ in 0..30 {
        let (_, v) = s.next_slot();
        produced |= v.public_key == u.public_key;
        let n = s.nonce(&s.users[1]);
        let x = { let mut x = Transaction::new("test", addr(&s.users[1]), [9; 32], 1, 0, n); x.sign(&s.users[1]).unwrap(); x };
        s.block(vec![x]).unwrap();
    }
    assert!(produced);
    // unstake: nothing to withdraw while still validator / before the period ends
    let n = s.nonce(&u);
    s.block(vec![t(&u, addr(&u), TxAction::Unstake { amount: 2_000_000 }, 1, n)]).unwrap();
    assert!(s.block(vec![t(&u, addr(&u), TxAction::Withdraw, 1, n + 1)]).is_err());
    assert!(s.block(vec![t(&u, addr(&u), TxAction::Unstake { amount: 1 }, 1, n + 1)]).is_err(), "nothing bonded left");
    let filler = |s: &mut S| {
        let n = s.nonce(&s.users[1]);
        let x = { let mut x = Transaction::new("test", addr(&s.users[1]), [9; 32], 1, 0, n); x.sign(&s.users[1]).unwrap(); x };
        s.block(vec![x]).unwrap();
    };
    // run until the next era removed it from the active set
    while s.chain.validators().contains(&u.public_key) {
        filler(&mut s);
    }
    // finality may still weigh the previous set during this era → still slashable, no withdraw
    assert!(s.chain.validators_before(s.chain.height() + 1).is_some_and(|p| p.contains(&u.public_key)));
    let n = s.nonce(&u);
    let e = s.block(vec![t(&u, addr(&u), TxAction::Withdraw, 1, n)]).unwrap_err().to_string();
    assert!(e.contains("previous validator set"), "{e}");
    // one era later the previous set no longer counts; also wait for the unbonding time
    while s.chain.validators_before(s.chain.height() + 1).is_some() || s.time() < s.chain.x.stakes[&addr(&u)].unbonding[0].1 {
        filler(&mut s);
    }
    let before = s.chain.get_balance(&addr(&u));
    let n = s.nonce(&u);
    s.block(vec![t(&u, addr(&u), TxAction::Withdraw, 1, n)]).unwrap();
    assert_eq!(s.chain.get_balance(&addr(&u)), before + 2_000_000 - 1);
    // replay gives the same sets and state
    let again = Blockchain::replay(s.chain.genesis.clone(), s.chain.blocks[1..].to_vec()).unwrap();
    assert_eq!(again.vsets, s.chain.vsets);
    assert_eq!(again.x.stakes, s.chain.x.stakes);
}

#[test]
fn pos_staking_off_on_poa() {
    let mut s = setup(false, 1);
    let u = KeyPair { public_key: s.users[0].public_key.clone(), secret_key: s.users[0].secret_key.clone() };
    assert!(s.block(vec![t(&u, addr(&u), TxAction::Stake { amount: 5 }, 1, 0)]).is_err());
}

#[test]
fn pos_slash_double_vote_and_double_block() {
    let mut s = setup(true, 3);
    let reporter = KeyPair { public_key: s.users[0].public_key.clone(), secret_key: s.users[0].secret_key.clone() };
    let gh = s.chain.blocks[0].hash;
    let cheat = KeyPair { public_key: s.vals[1].public_key.clone(), secret_key: s.vals[1].secret_key.clone() };
    let g0 = Checkpoint { height: 0, hash: gh, epoch: 0 };
    let x1 = Checkpoint { height: 1, hash: crate::crypto::hash_sha512(b"x"), epoch: 5 };
    let x2 = Checkpoint { height: 1, hash: crate::crypto::hash_sha512(b"y"), epoch: 5 };
    let va = Vote::sign(&cheat, &gh, g0, x1).unwrap();
    let vb = Vote::sign(&cheat, &gh, g0, x2).unwrap();
    // the same vote twice is no proof
    assert!(s.block(vec![t(&reporter, addr(&reporter), TxAction::SlashVotes { a: Box::new(va.clone()), b: Box::new(va.clone()) }, 1, 0)]).is_err());
    // forged signature is no proof
    let mut forged = vb.clone();
    forged.signature[10] ^= 1;
    assert!(s.block(vec![t(&reporter, addr(&reporter), TxAction::SlashVotes { a: Box::new(va.clone()), b: Box::new(forged) }, 1, 0)]).is_err());
    let before = s.chain.get_balance(&addr(&reporter));
    let supply = s.chain.total_supply();
    s.block(vec![t(&reporter, addr(&reporter), TxAction::SlashVotes { a: Box::new(va.clone()), b: Box::new(vb.clone()) }, 1, 0)]).unwrap();
    let st = &s.chain.x.stakes[&addr(&cheat)];
    assert!(st.jailed);
    assert_eq!(st.bonded, 500_000);
    assert_eq!(s.chain.get_balance(&addr(&reporter)), before - 1 + 50_000, "10 % of the slashed 500 000");
    assert_eq!(s.chain.total_supply(), supply - 450_000, "the rest is burned");
    assert!(!s.chain.validators().contains(&cheat.public_key), "removed from the set right away");
    // only once
    assert!(s.block(vec![t(&reporter, addr(&reporter), TxAction::SlashVotes { a: Box::new(va), b: Box::new(vb) }, 1, 1)]).is_err());
    // cannot stake again
    assert!(s.chain.check_transaction(&t(&cheat, addr(&cheat), TxAction::Stake { amount: 1 }, 0, 0)).is_err());

    // double block: two different blocks for one slot by validator 3
    let v3 = KeyPair { public_key: s.vals[2].public_key.clone(), secret_key: s.vals[2].secret_key.clone() };
    let mk = |ts: i64, root: &[u8]| {
        let mut b = Block::new(7, ts, crate::crypto::hash_sha512(root), vec![], vec![]);
        crate::consensus::sign_block(&mut b, &v3).unwrap();
        b.header()
    };
    let (h1, h2, h3) = (mk(T0 + 50, b"a"), mk(T0 + 50, b"b"), mk(T0 + 51, b"b"));
    assert_eq!(header_hash(&h1), { let mut b = Block::new(7, T0 + 50, crate::crypto::hash_sha512(b"a"), vec![], vec![]); b.producer = v3.public_key.clone(); b.calculate_hash() });
    assert!(s.block(vec![t(&reporter, addr(&reporter), TxAction::SlashBlocks { a: Box::new(h1.clone()), b: Box::new(h3) }, 1, 1)]).is_err(), "different slots");
    s.block(vec![t(&reporter, addr(&reporter), TxAction::SlashBlocks { a: Box::new(h1), b: Box::new(h2) }, 1, 1)]).unwrap();
    assert!(s.chain.x.stakes[&addr(&v3)].jailed);
    assert_eq!(s.chain.validators().len(), 1);
}

#[test]
fn pos_finality_weighs_stake() {
    use crate::consensus::finality::Finality;
    // stakes 1 000 000 each but one validator gets much more → it alone has > 2/3
    let mut s = setup(true, 3);
    let big = KeyPair { public_key: s.vals[0].public_key.clone(), secret_key: s.vals[0].secret_key.clone() };
    let set = s.chain.validators().clone();
    assert!(!set.is_quorum(2_000_000), "exactly 2/3 is not enough for PoS");
    assert!(set.is_quorum(2_000_001));
    let n = s.nonce(&big);
    let mut fund = Transaction::new("test", addr(&s.users[0]), addr(&big), 10_000_000, 0, 0);
    fund.sign(&s.users[0]).unwrap();
    s.block(vec![fund]).unwrap();
    s.block(vec![t(&big, addr(&big), TxAction::Stake { amount: 9_000_000 }, 0, n)]).unwrap();
    while s.chain.height() % 5 != 0 {
        let n = s.nonce(&s.users[1]);
        let x = { let mut x = Transaction::new("test", addr(&s.users[1]), [9; 32], 1, 0, n); x.sign(&s.users[1]).unwrap(); x };
        s.block(vec![x]).unwrap();
    }
    let set = s.chain.validators();
    assert_eq!(set.weight(&big.public_key), 10_000_000);
    assert!(set.is_quorum(10_000_000), "10M of 12M > 2/3");
    let f = Finality::load(&s.chain, None).unwrap();
    assert_eq!(f.validators, 3);
}

#[test]
fn poa_testnet2_rules_unchanged() {
    // the old networks: ext actions refused, producer round robin as before
    let auth: Vec<KeyPair> = (0..3).map(|_| KeyPair::generate()).collect();
    let cfg = GenesisConfig {
        decimals: 8, block_time: 5, min_fee: 0, token_create_fee: 10, staking: None, vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false, chain_id: "rj-testnet-2".into(), timestamp: T0,
        authorities: auth.iter().map(|a| PubKey(a.public_key.clone())).collect(), record_writers: vec![], allocations: vec![], message: "t".into(),
    };
    let c = Blockchain::from_genesis(cfg.clone()).unwrap();
    for ts in [T0, T0 + 5, T0 + 10, T0 + 15, T0 + 1234] {
        let i = (cfg.slot(ts).rem_euclid(3)) as usize;
        assert_eq!(c.producer_for(1, ts), auth[i].public_key.as_slice());
    }
    let k = KeyPair::generate();
    let x = t(&k, addr(&k), TxAction::Stake { amount: 1 }, 1, 0);
    let mut x2 = x.clone();
    x2.chain_id = "rj-testnet-2".into();
    x2.sign(&k).unwrap();
    assert!(c.check_transaction(&x2).unwrap_err().to_string().contains("not active"));
}

/// Random transactions of every kind: the shortcut state (`touched`) must always equal the full
/// state, and RJC/token supply must never change (no rewards, no slashing in this run)
#[test]
fn random_ext_transactions_keep_state_consistent() {
    let mut s = setup(true, 1);
    // users may stake enough to become validators – they then produce blocks too
    for u in s.users.clone_keys() { s.vals.push(u); }
    let ks: Vec<KeyPair> = s.users.iter().map(|k| KeyPair { public_key: k.public_key.clone(), secret_key: k.secret_key.clone() }).collect();
    let mut rng = 0x9E3779B97F4A7C15u64;
    let mut next = move |n: u64| { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; rng % n.max(1) };
    // setup: a token, a pool, a wallet
    s.block(vec![t(&ks[0], addr(&ks[0]), TxAction::TokenCreate { symbol: "TT".into(), name: "T".into(), decimals: 2, supply: 50_000_000, mintable: true }, 10, 0)]).unwrap();
    let mut give = Transaction::new_token("test", addr(&ks[0]), addr(&ks[1]), TxAction::TokenTransfer { symbol: "TT".into(), amount: 20_000_000 }, 0, 1);
    give.sign(&ks[0]).unwrap();
    s.block(vec![give]).unwrap();
    s.block(vec![t(&ks[0], addr(&ks[0]), TxAction::PoolAdd { symbol: "TT".into(), rjc: 5_000_000, token_max: 5_000_000, min_shares: 1, deadline: i64::MAX }, 10, 2)]).unwrap();
    let owners: Vec<Address> = ks.iter().take(3).map(addr).collect();
    s.block(vec![t(&ks[0], addr(&ks[0]), TxAction::MultisigCreate { owners: owners.clone(), threshold: 2 }, 10, 3)]).unwrap();
    let w = msig_address("test", &addr(&ks[0]), 3);
    let v0 = addr(&s.vals[0]);
    let rjc0 = s.chain.total_supply();
    let tt = |c: &Blockchain| c.token_balances.iter().filter(|((x, _), _)| x == "TT").map(|(_, v)| *v).sum::<u64>() + c.x.pools.get("TT").map_or(0, |p| p.token);
    let tt0 = tt(&s.chain);
    let mut props: Vec<Hash> = vec![];
    let mut ok = 0;
    for _round in 0..60 {
        let mut txs = vec![];
        let mut used = std::collections::HashSet::new();
        for _ in 0..4 {
            let i = next(4) as usize;
            if !used.insert(i) { continue; }
            let k = &ks[i];
            let me = addr(k);
            let n = s.chain.get_nonce(&me);
            let amt = 1 + next(3_000_000);
            let target = if next(2) == 0 { v0 } else { addr(&ks[(i + 1) % 4]) };
            let action = match next(15) {
                11 => TxAction::Delegate { amount: amt },
                12 => TxAction::Undelegate { amount: 1 + next(amt) },
                13 => TxAction::WithdrawDelegation,
                14 => TxAction::SetCommission { bps: next(3000) as u16 },
                0 => TxAction::Swap { symbol: "TT".into(), sell_rjc: next(2) == 0, amount_in: amt, min_out: 0, deadline: i64::MAX },
                1 => TxAction::PoolAdd { symbol: "TT".into(), rjc: amt, token_max: amt * 2, min_shares: 0, deadline: i64::MAX },
                2 => TxAction::PoolRemove { symbol: "TT".into(), shares: 1 + next(2_000_000), min_rjc: 0, min_token: 0, deadline: i64::MAX },
                3 => TxAction::Stake { amount: amt },
                4 => TxAction::Unstake { amount: amt },
                5 => TxAction::Withdraw,
                6 => TxAction::MultisigPropose { wallet: w, op: MsigOp::Transfer { asset: if next(2) == 0 { "RJC".into() } else { "TT".into() }, to: owners[next(3) as usize], amount: 1 + next(100_000) }, expires: s.time() + 1000, reference: if next(4) == 0 { format!("r{}", next(3)) } else { String::new() } },
                7 if !props.is_empty() => TxAction::MultisigApprove { proposal: props[next(props.len() as u64) as usize] },
                8 => TxAction::TokenTransfer { symbol: "TT".into(), amount: amt },
                9 => { let mut x = Transaction::new("test", me, w, amt, 1, n); x.sign(k).unwrap(); txs.push(x); continue; }
                _ => TxAction::MultisigPropose { wallet: w, op: MsigOp::TokenMint { symbol: "TT".into(), to: me, amount: 5 }, expires: s.time() + 1000, reference: String::new() },
            };
            let to = match &action {
                TxAction::MultisigPropose { .. } | TxAction::MultisigApprove { .. } => w,
                TxAction::TokenTransfer { .. } => addr(&ks[(i + 1) % 4]),
                TxAction::Delegate { .. } | TxAction::Undelegate { .. } | TxAction::WithdrawDelegation => target,
                _ => me,
            };
            if matches!(action, TxAction::MultisigPropose { .. }) { props.push(msig_proposal_id("test", &me, n)); }
            // larger fees so the producer's delegators get a measurable part
            txs.push(t(k, to, action, 1 + next(5_000), n));
        }
        // whole block first; if it is invalid, the txs one by one (valid ones get in)
        if s.block(txs.clone()).is_ok() { ok += txs.len(); continue; }
        for x in txs {
            let mut x = x;
            let n = s.chain.get_nonce(&x.from);
            if x.nonce != n { x.nonce = n; let k = ks.iter().find(|k| addr(k) == x.from).unwrap(); x.sign(k).unwrap(); }
            if s.block(vec![x]).is_ok() { ok += 1; }
        }
    }
    assert!(ok > 60, "enough valid transactions ({})", ok);
    assert!(s.chain.x.delegations.values().any(|d| d.shares > 0), "some delegations happened");
    // TokenMint through the wallet is refused (owner is ks[0], not the wallet) → supply constant
    assert_eq!(s.chain.total_supply(), rjc0);
    assert_eq!(tt(&s.chain), tt0);
    let again = Blockchain::replay(s.chain.genesis.clone(), s.chain.blocks[1..].to_vec()).unwrap();
    assert_eq!(again.latest_block().hash, s.chain.latest_block().hash);
    assert_eq!(again.x.pools, s.chain.x.pools);
    assert_eq!(again.x.stakes, s.chain.x.stakes);
    assert_eq!(again.x.delegations, s.chain.x.delegations);
}

/// Supply bookkeeping over random transactions of every kind with emission, fee per byte and fee
/// burn switched on: after every block  total RJC = genesis RJC + emitted so far − burned so far.
/// (Slashing is left out: it burns by design and has its own test.)
#[test]
fn supply_equals_genesis_plus_emission_minus_burn() {
    let mut s = setup_cfg(true, 1, false, |g| {
        g.fee_per_byte = 5;
        g.fee_burn_pct = 30;
        g.staking.as_mut().unwrap().emission_total = 10_000_000_000_000;
    });
    for u in s.users.clone_keys() { s.vals.push(u); }
    let ks = s.users.clone_keys();
    let mut rng = 0xD1B54A32D192ED03u64;
    let mut next = move |n: u64| { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; rng % n.max(1) };
    let genesis_ts = s.chain.blocks[0].timestamp;
    let supply0 = s.chain.total_supply();
    let mut burned: u64 = 0;
    // after a successful block: add its burn and compare
    let check = |s: &S, burned: u64| {
        let emitted = s.chain.genesis.emitted_at(s.time()) - s.chain.genesis.emitted_at(genesis_ts);
        assert_eq!(s.chain.total_supply(), supply0 + emitted - burned, "supply != genesis + emitted − burned at height {}", s.chain.height());
    };
    let fee = |next: &mut dyn FnMut(u64) -> u64| 30_000 + next(20_000);
    let mk = |k: &KeyPair, to: Address, action: TxAction, fee: u64, n: u64| -> Transaction { t(k, to, action, fee, n) };
    // a token and a pool so swaps and liquidity have something to work on
    let f = fee(&mut next);
    s.block(vec![mk(&ks[0], addr(&ks[0]), TxAction::TokenCreate { symbol: "TT".into(), name: "T".into(), decimals: 2, supply: 50_000_000, mintable: true }, f.max(10), 0)]).unwrap();
    burned += s.chain.genesis.fee_burn(f.max(10));
    let f = fee(&mut next);
    s.block(vec![mk(&ks[0], addr(&ks[0]), TxAction::PoolAdd { symbol: "TT".into(), rjc: 5_000_000, token_max: 5_000_000, min_shares: 1, deadline: i64::MAX }, f, 1)]).unwrap();
    burned += s.chain.genesis.fee_burn(f);
    check(&s, burned);
    let secret = b"rj-secret".to_vec();
    let mut locks: Vec<(Hash, usize)> = vec![];
    let v0 = addr(&s.vals[0]);
    let mut ok = 0;
    for _round in 0..80 {
        let i = next(4) as usize;
        let k = &ks[i];
        let me = addr(k);
        let n = s.chain.get_nonce(&me);
        let amt = 1 + next(2_000_000);
        let other = addr(&ks[(i + 1) % 4]);
        let target = if next(2) == 0 { v0 } else { other };
        let (to, action) = match next(13) {
            0 => (me, TxAction::Swap { symbol: "TT".into(), sell_rjc: next(2) == 0, amount_in: amt, min_out: 0, deadline: i64::MAX }),
            1 => (me, TxAction::PoolAdd { symbol: "TT".into(), rjc: amt, token_max: amt * 2, min_shares: 0, deadline: i64::MAX }),
            2 => (me, TxAction::PoolRemove { symbol: "TT".into(), shares: 1 + next(2_000_000), min_rjc: 0, min_token: 0, deadline: i64::MAX }),
            3 => (me, TxAction::Stake { amount: amt }),
            4 => (me, TxAction::Unstake { amount: amt }),
            5 => (me, TxAction::Withdraw),
            6 => (target, TxAction::Delegate { amount: amt }),
            7 => (target, TxAction::Undelegate { amount: 1 + next(amt) }),
            8 => (target, TxAction::WithdrawDelegation),
            9 => (me, TxAction::SetCommission { bps: next(3000) as u16 }),
            10 => (other, TxAction::HtlcLock { asset: "RJC".into(), amount: amt, hashlock: sha256(&secret).to_vec(), timelock: s.time() + 120 }),
            11 if !locks.is_empty() => {
                let (id, who) = locks[next(locks.len() as u64) as usize];
                if who != i { continue; }
                (me, TxAction::HtlcClaim { id, preimage: secret.clone() })
            }
            _ => (other, TxAction::TransferMemo { memo: "m".into() }),
        };
        let f = fee(&mut next);
        let mut x = mk(k, to, action.clone(), f, n);
        if matches!(action, TxAction::TransferMemo { .. }) {
            x = Transaction::new_token("test", me, other, action.clone(), f, n);
            x.amount = amt;
            x.sign(k).unwrap();
        }
        assert!(x.fee >= s.chain.genesis.required_fee(&x), "test fee too low for {} bytes", x.size());
        if s.block(vec![x]).is_ok() {
            ok += 1;
            burned += s.chain.genesis.fee_burn(f);
            if let TxAction::HtlcLock { .. } = action { locks.push((htlc_id("test", &me, n), (i + 1) % 4)); }
        }
        check(&s, burned);
    }
    assert!(ok > 30, "enough valid transactions ({})", ok);
    assert!(burned > 0 && s.chain.genesis.emitted_at(s.time()) > 0);
    // the mix really covered the paths that move RJC in and out of locks and pools
    assert!(s.chain.htlcs.values().any(|h| h.state == "claimed"), "an HTLC was claimed");
    assert!(s.chain.htlcs.values().any(|h| h.state == "open"), "an HTLC is still locked");
    assert!(s.chain.x.delegations.values().any(|d| d.shares > 0), "a delegation exists");
    assert!(s.chain.x.pools["TT"].rjc != 5_000_000, "the pool was traded");
    let again = Blockchain::replay(s.chain.genesis.clone(), s.chain.blocks[1..].to_vec()).unwrap();
    assert_eq!(again.total_supply(), s.chain.total_supply());
}

#[test]
fn storage_roundtrip_of_ext_actions() {
    let k = KeyPair::generate();
    let me = addr(&k);
    let txs = vec![
        t(&k, me, TxAction::MultisigCreate { owners: vec![me, [5; 32]], threshold: 1 }, 10, 0),
        t(&k, me, TxAction::Swap { symbol: "USDT".into(), sell_rjc: false, amount_in: u64::MAX / 3, min_out: 7, deadline: 99 }, 1, 1),
        t(&k, me, TxAction::Withdraw, 1, 2),
    ];
    let mut b = Block::new(1, T0, Hash::zero(), txs, vec![]);
    crate::consensus::sign_block(&mut b, &k).unwrap();
    let enc = crate::storage::encode_for_test(&b).unwrap();
    let back = crate::storage::decode_for_test(&enc[4..]).unwrap();
    assert_eq!(back, b);
    let _ = MAX_AMOUNT;
}

/// A node that is still syncing must not weigh votes with an outdated validator set (it would
/// justify a checkpoint the real set never justified – seen in the 4-node test, stalled finality)
#[test]
fn pos_lagging_node_does_not_justify_with_old_set() {
    use crate::consensus::finality::Finality;
    let mut s = setup(true, 2);
    let u = s.users.clone_keys().remove(0);
    s.vals.push(KeyPair { public_key: u.public_key.clone(), secret_key: u.secret_key.clone() });
    s.block(vec![t(&u, addr(&u), TxAction::Stake { amount: 2_000_000 }, 1, 0)]).unwrap();
    while s.chain.height() < 7 {
        let n = s.nonce(&s.users[1]);
        let x = { let mut x = Transaction::new("test", addr(&s.users[1]), [9; 32], 1, 0, n); x.sign(&s.users[1]).unwrap(); x };
        s.block(vec![x]).unwrap();
    }
    assert_eq!(s.chain.validators_at(6).len(), 3, "set changed after block 5");
    let gh = s.chain.blocks[0].hash;
    let cp = |h: u64, e: u64| Checkpoint { height: h, hash: s.chain.blocks[h as usize].hash, epoch: e };
    let (src, tgt) = (cp(5, 10), cp(6, 11));
    let votes: Vec<Vote> = s.vals[..2].iter().map(|k| Vote::sign(k, &gh, src, tgt).unwrap()).collect();
    let now = (T0 + 24) * 1000;
    // full node: 2 of 4 M stake is no quorum
    let mut full = Finality::load(&s.chain, None).unwrap();
    for v in &votes { let _ = full.add_vote(v.clone(), &s.chain.genesis, now); }
    assert!(!full.is_justified(&tgt));
    // lagging node (only blocks 1..4): must not count them either
    let lag = Blockchain::replay(s.chain.genesis.clone(), s.chain.blocks[1..=4].to_vec()).unwrap();
    let mut f = Finality::load(&lag, None).unwrap();
    for v in &votes { let _ = f.add_vote(v.clone(), &lag.genesis, now); }
    assert!(!f.is_justified(&tgt) && !f.is_justified(&src), "outdated set must not justify");
}

#[test]
fn pos_offline_validator_becomes_inactive() {
    // era of 40 blocks, 4 validators with equal stake: expected 10 blocks each; validator 4 is offline
    let mut s = setup(true, 4);
    if let Some(st) = s.chain.genesis.staking.as_mut() { st.era_blocks = 40; st.max_validators = 10; }
    let s_chain = Blockchain::from_genesis(s.chain.genesis.clone()).unwrap();
    s.chain = s_chain;
    s.full = full_of(&s.chain);
    let offline = s.vals.pop().unwrap();
    while s.chain.height() < 40 {
        // skip slots of the offline validator (next_slot only finds the online ones)
        let n = s.nonce(&s.users[1]);
        let x = { let mut x = Transaction::new("test", addr(&s.users[1]), [9; 32], 1, 0, n); x.sign(&s.users[1]).unwrap(); x };
        s.block(vec![x]).unwrap();
    }
    assert!(s.chain.x.stakes[&addr(&offline)].inactive);
    assert!(!s.chain.validators().contains(&offline.public_key));
    assert_eq!(s.chain.validators().len(), 3);
    assert!(s.chain.x.stakes.values().filter(|x| x.address != addr(&offline)).all(|x| !x.inactive));
    // it comes back with a Stake transaction (any amount) – in the set again after the next era
    let mut fund = Transaction::new("test", addr(&s.users[0]), addr(&offline), 10, 0, 0);
    fund.sign(&s.users[0]).unwrap();
    s.block(vec![fund]).unwrap();
    s.block(vec![t(&offline, addr(&offline), TxAction::Stake { amount: 1 }, 0, 0)]).unwrap();
    assert!(!s.chain.x.stakes[&addr(&offline)].inactive);
}

#[test]
fn transfer_with_memo() {
    let mut s = setup(false, 1);
    let a = s.users.clone_keys().remove(0);
    let mut x = Transaction::new_token("test", addr(&a), [8; 32], TxAction::TransferMemo { memo: "TRON:TXyz123".into() }, 1, 0);
    x.amount = 500;
    x.sign(&a).unwrap();
    assert!(x.validate().is_ok());
    s.block(vec![x]).unwrap();
    assert_eq!(s.chain.get_balance(&[8; 32]), 500);
    assert_eq!(s.chain.total_supply(), 400_000_000);
    let mut bad = Transaction::new_token("test", addr(&a), [8; 32], TxAction::TransferMemo { memo: "x\n".into() }, 1, 1);
    bad.amount = 5;
    bad.sign(&a).unwrap();
    assert!(bad.validate().is_err());
    let mut zero = Transaction::new_token("test", addr(&a), [8; 32], TxAction::TransferMemo { memo: "x".into() }, 1, 1);
    zero.sign(&a).unwrap();
    assert!(zero.validate().is_err());
}

#[test]
fn multisig_reference_is_unique() {
    let mut s = setup(false, 1);
    let [a, b] = [&s.users[0], &s.users[1]].map(|k| KeyPair { public_key: k.public_key.clone(), secret_key: k.secret_key.clone() });
    s.block(vec![t(&a, addr(&a), TxAction::MultisigCreate { owners: vec![addr(&a), addr(&b)], threshold: 2 }, 10, 0)]).unwrap();
    let w = msig_address("test", &addr(&a), 0);
    let mut fund = Transaction::new("test", addr(&b), w, 1000, 0, 0);
    fund.sign(&b).unwrap();
    s.block(vec![fund]).unwrap();
    let exp = s.time() + 600;
    let pay = |r: &str| TxAction::MultisigPropose { wallet: w, op: MsigOp::Transfer { asset: "RJC".into(), to: [4; 32], amount: 10 }, expires: exp, reference: r.into() };
    s.block(vec![t(&a, w, pay("tron:burn:1"), 1, 1)]).unwrap();
    let p1 = msig_proposal_id("test", &addr(&a), 1);
    // same reference again → refused (also by the other owner)
    assert!(s.block(vec![t(&b, w, pay("tron:burn:1"), 1, 1)]).is_err());
    s.block(vec![t(&b, w, pay("tron:burn:2"), 1, 1)]).unwrap();
    // after cancelling, the reference can be used again
    s.block(vec![t(&a, w, TxAction::MultisigCancel { proposal: p1 }, 1, 2)]).unwrap();
    s.block(vec![t(&b, w, pay("tron:burn:1"), 1, 2)]).unwrap();
    let p3 = msig_proposal_id("test", &addr(&b), 2);
    s.block(vec![t(&a, w, TxAction::MultisigApprove { proposal: p3 }, 1, 3)]).unwrap();
    assert_eq!(s.chain.get_balance(&[4; 32]), 10);
    // executed → never again
    assert!(s.block(vec![t(&a, w, pay("tron:burn:1"), 1, 4)]).is_err());
}

#[test]
fn supply_hard_cap_one_billion() {
    use crate::units::{COIN, MAX_SUPPLY};
    assert_eq!(MAX_SUPPLY, 1_000_000_000 * COIN);
    let v = KeyPair::generate();
    let u = KeyPair::generate();
    let mk = |alloc: u64, reward: u64| GenesisConfig {
        decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 10, chain_id: "cap".into(), timestamp: T0,
        authorities: vec![PubKey(v.public_key.clone())], record_writers: vec![],
        allocations: vec![Allocation { address: addr(&u), amount: alloc }], message: "t".into(), vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false,
        staking: Some(StakingConfig {
            genesis_stakes: vec![GenesisStake { public_key: PubKey(v.public_key.clone()), amount: 1_000 * COIN, randao_commit: None }],
            min_stake: 1, max_validators: 3, unbonding_secs: 100, era_blocks: 5, slash_pct: 50, reporter_pct: 10, block_reward: reward, randao: false, emission_total: 0, emission_years: 0, gov: None
        }),
    };
    // genesis above the cap is rejected (allocations + stakes)
    assert!(Blockchain::from_genesis(mk(MAX_SUPPLY, 0)).is_err());
    // exactly at the cap is fine
    let mut c = Blockchain::from_genesis(mk(MAX_SUPPLY - 1_000 * COIN - 3 * COIN, 2 * COIN)).unwrap();
    assert_eq!(c.total_supply(), MAX_SUPPLY - 3 * COIN);
    // block rewards stop before the cap is crossed
    for _ in 0..4 {
        let mut ts = c.latest_block().timestamp + 1;
        while c.producer_for(c.height() + 1, ts).to_vec() != v.public_key { ts += 1; }
        let b = c.build_block(&v, vec![], vec![], ts).unwrap();
        c.apply_block(b, true).unwrap();
        assert!(c.total_supply() <= MAX_SUPPLY);
        assert_eq!(c.issued, c.total_supply(), "no burns: the O(1) counter equals the real supply");
    }
    assert_eq!(c.total_supply(), MAX_SUPPLY - COIN, "one reward of 2 RJC fits, the next would cross the cap");
    // the counter is rebuilt identically from the blocks (it is never stored)
    let again = Blockchain::replay(c.genesis.clone(), c.blocks[1..].to_vec()).unwrap();
    assert_eq!(again.issued, c.issued);
}

#[test]
fn stake_payout_cold_wallet() {
    let mut s = setup(true, 2);
    let k = |i: usize, s: &S| KeyPair { public_key: s.users[i].public_key.clone(), secret_key: s.users[i].secret_key.clone() };
    let (hot, cold, thief) = (k(0, &s), k(2, &s), k(3, &s));
    // no stake yet → no payout
    assert!(s.block(vec![t(&hot, addr(&hot), TxAction::StakePayout { payout: addr(&cold) }, 1, 0)]).is_err());
    s.block(vec![t(&hot, addr(&hot), TxAction::Stake { amount: 400_000 }, 1, 0)]).unwrap(); // below min_stake: candidate only
    // first time: the staker sets it
    s.block(vec![t(&hot, addr(&hot), TxAction::StakePayout { payout: addr(&cold) }, 1, 1)]).unwrap();
    assert_eq!(s.chain.x.stakes[&addr(&hot)].payout, Some(addr(&cold)));
    // a stolen hot key cannot redirect it any more, nor can anybody else
    assert!(s.block(vec![t(&hot, addr(&hot), TxAction::StakePayout { payout: addr(&thief) }, 1, 2)]).is_err());
    assert!(s.block(vec![t(&thief, addr(&hot), TxAction::StakePayout { payout: addr(&thief) }, 1, 0)]).is_err());
    // the payout wallet itself may change it
    s.block(vec![t(&cold, addr(&hot), TxAction::StakePayout { payout: addr(&cold) }, 1, 0)]).unwrap();
    // withdraw pays the cold wallet, the hot key only pays fees
    s.block(vec![t(&hot, addr(&hot), TxAction::Unstake { amount: 400_000 }, 1, 2)]).unwrap();
    while s.time() < s.chain.x.stakes[&addr(&hot)].unbonding[0].1 {
        let n = s.nonce(&s.users[1]);
        let x = { let mut x = Transaction::new("test", addr(&s.users[1]), [9; 32], 1, 0, n); x.sign(&s.users[1]).unwrap(); x };
        s.block(vec![x]).unwrap();
    }
    let (h0, c0) = (s.chain.get_balance(&addr(&hot)), s.chain.get_balance(&addr(&cold)));
    s.block(vec![t(&hot, addr(&hot), TxAction::Withdraw, 1, 3)]).unwrap();
    assert_eq!(s.chain.get_balance(&addr(&hot)), h0 - 1);
    assert_eq!(s.chain.get_balance(&addr(&cold)), c0 + 400_000);
    let again = Blockchain::replay(s.chain.genesis.clone(), s.chain.blocks[1..].to_vec()).unwrap();
    assert_eq!(again.x.stakes, s.chain.x.stakes);
}

// ---------- RANDAO (unpredictable producer schedule) ----------

/// a block for the next slot, built by its producer, with the reveal replaced and re-signed
fn block_with_reveal(s: &S, reveal: Option<Hash>) -> Block {
    let (ts, v) = s.next_slot();
    let mut b = s.chain.build_block(v, vec![], vec![], ts).unwrap();
    b.randao_reveal = reveal;
    crate::consensus::sign_block(&mut b, v).unwrap();
    b
}

#[test]
fn randao_every_block_must_reveal_the_next_chain_value() {
    let mut s = setup_with(true, 3, true);
    s.block(vec![]).unwrap();
    // missing reveal
    assert!(s.chain.apply_block(block_with_reveal(&s, None), false).is_err());
    // a random value instead of the chain's next one
    assert!(s.chain.apply_block(block_with_reveal(&s, Some(Hash::new([7u8; 64]))), false).is_err());
    // the producer's last revealed value again (replay)
    let v = s.next_slot().1.clone_keys_one();
    let st = s.chain.x.stakes[&addr(&v)].randao.unwrap();
    let replay = block_with_reveal(&s, Some(st.last));
    assert!(s.chain.apply_block(replay, false).is_err());
    // the value after the next one (skipping a step)
    let skip = block_with_reveal(&s, crate::consensus::randao::reveal(&v.secret_key, st.generation, st.used + 1));
    assert!(s.chain.apply_block(skip, false).is_err());
    // the correct reveal still works afterwards
    s.block(vec![]).unwrap();
}

#[test]
fn randao_counts_reveals_and_mixes_them() {
    let mut s = setup_with(true, 3, true);
    let mix0 = s.chain.mixes[0];
    for _ in 0..12 {
        s.block(vec![]).unwrap();
    }
    assert_eq!(s.chain.mixes.len() as u64, s.chain.height() + 1);
    let used: u32 = s.chain.x.stakes.values().map(|st| st.randao.unwrap().used).sum();
    assert_eq!(used, 12, "one reveal per block");
    // every block changes the mix
    let distinct: std::collections::HashSet<_> = s.chain.mixes.iter().collect();
    assert_eq!(distinct.len(), s.chain.mixes.len());
    // the seed is fixed within an era (5 blocks) and taken from the end of the previous era
    assert_eq!(s.chain.randao_seed(1), Some(mix0));
    assert_eq!(s.chain.randao_seed(5), Some(mix0));
    assert_eq!(s.chain.randao_seed(6), Some(s.chain.mixes[5]));
    assert_eq!(s.chain.randao_seed(10), Some(s.chain.mixes[5]));
    assert_eq!(s.chain.randao_seed(11), Some(s.chain.mixes[10]));
    // a replay from the stored blocks reaches the same state
    let r = Blockchain::replay(s.chain.genesis.clone(), s.chain.blocks[1..].to_vec()).unwrap();
    assert_eq!(r.mixes, s.chain.mixes);
    assert_eq!(r.x.stakes, s.chain.x.stakes);
}

#[test]
fn randao_recommit_needs_a_higher_generation() {
    let mut s = setup_with(true, 3, true);
    let v = s.vals[0].clone_keys_one();
    let a = addr(&v);
    let c1 = crate::consensus::randao::commit(&v.secret_key, 1);
    // generation 0 again is refused (its chain values are partly public already)
    let n = s.nonce(&v);
    assert!(s.block(vec![t(&v, a, TxAction::RandaoCommit { generation: 0, commit: c1 }, 0, n)]).is_err());
    // only the staker itself, `to` = sender
    let u = s.users[0].clone_keys_one();
    assert!(s.block(vec![t(&u, addr(&u), TxAction::RandaoCommit { generation: 1, commit: c1 }, 0, 0)]).is_err(), "no stake");
    s.block(vec![t(&v, a, TxAction::RandaoCommit { generation: 1, commit: c1 }, 0, n)]).unwrap();
    let st = s.chain.x.stakes[&a].randao.unwrap();
    assert_eq!((st.generation, st.used, st.last), (1, 0, c1), "the new chain starts fresh, even if v produced this block");
    // v keeps producing with generation 1
    for _ in 0..8 {
        s.block(vec![]).unwrap();
    }
    assert_eq!(s.chain.x.stakes[&a].randao.unwrap().generation, 1);
}

#[test]
fn randao_staker_without_commitment_is_not_selected() {
    let mut s = setup_with(true, 2, true);
    let u = s.users[0].clone_keys_one();
    let a = addr(&u);
    s.block(vec![t(&u, a, TxAction::Stake { amount: 2_000_000 }, 0, 0)]).unwrap();
    while s.chain.height() < 6 {
        s.block(vec![]).unwrap();
    }
    assert!(!s.chain.validators_at(s.chain.height() + 1).contains(&u.public_key), "no commitment → not a producer");
    let c0 = crate::consensus::randao::commit(&u.secret_key, 0);
    s.block(vec![t(&u, a, TxAction::RandaoCommit { generation: 0, commit: c0 }, 0, 1)]).unwrap();
    while s.chain.height() < 11 {
        s.block(vec![]).unwrap();
    }
    assert!(s.chain.validators_at(s.chain.height() + 1).contains(&u.public_key), "committed → selected at the next era");
    // and it can produce blocks with valid reveals (the harness needs its key)
    s.vals.push(u.clone_keys_one());
    for _ in 0..30 {
        s.block(vec![]).unwrap();
    }
    assert!(s.chain.x.stakes[&a].randao.unwrap().used > 0, "the new validator produced blocks");
}

#[test]
fn randao_off_networks_reject_reveals_and_genesis_needs_commitments() {
    let mut s = setup_with(true, 3, false);
    s.block(vec![]).unwrap();
    assert!(s.chain.latest_block().randao_reveal.is_none());
    assert!(s.chain.apply_block(block_with_reveal(&s, Some(Hash::new([1u8; 64]))), false).is_err());
    // RANDAO on, but a genesis validator without commitment
    let mut g = setup_with(true, 3, true).chain.genesis;
    g.staking.as_mut().unwrap().genesis_stakes[1].randao_commit = None;
    assert!(Blockchain::from_genesis(g).is_err());
}

trait CloneOne { fn clone_keys_one(&self) -> KeyPair; }
impl CloneOne for KeyPair {
    fn clone_keys_one(&self) -> KeyPair { KeyPair { public_key: self.public_key.clone(), secret_key: self.secret_key.clone() } }
}

#[test]
fn randao_reveal_survives_storage_and_old_blocks_keep_their_bytes() {
    let mut s = setup_with(true, 3, true);
    s.block(vec![]).unwrap();
    let b = s.chain.latest_block().clone();
    assert!(b.randao_reveal.is_some());
    let back = crate::storage::decode_blocks(&crate::storage::encode_blocks(std::slice::from_ref(&b)).unwrap(), 10).unwrap();
    assert_eq!(back[0], b);
    assert_eq!(back[0].hash, back[0].calculate_hash());
    // JSON (RPC, submitBlocks) keeps it too
    let j: Block = serde_json::from_str(&serde_json::to_string(&b).unwrap()).unwrap();
    assert_eq!(j, b);
    // a block without reveal: same frame as before v0.7, and the reveal is part of the hash
    let mut old = b.clone();
    old.randao_reveal = None;
    let e_old = crate::storage::encode_blocks(std::slice::from_ref(&old)).unwrap();
    let e_new = crate::storage::encode_blocks(std::slice::from_ref(&b)).unwrap();
    assert_eq!(e_new.len(), e_old.len() + 64);
    assert_ne!(old.calculate_hash(), b.hash);
    assert!(!serde_json::to_string(&old).unwrap().contains("randao"));
}

// ---------- vesting ----------

/// PoS network with one validator; `users[0]` has 60 of its 100 M locked from T0
/// (cliff 100 s, fully released after 1000 s)
fn setup_vesting() -> S {
    let mut s = setup(true, 1);
    let mut g = s.chain.genesis.clone();
    g.vesting = vec![Vesting { address: addr(&s.users[0]), amount: 60_000_000, start: T0, cliff_secs: 100, duration_secs: 1000, label: "founder".into() }];
    s.chain = Blockchain::from_genesis(g).unwrap();
    s.full = full_of(&s.chain);
    s
}

#[test]
fn vesting_schedule_math() {
    let y = 365 * 86_400;
    let v = Vesting { address: [0u8; 32], amount: 250_000_000, start: 1000, cliff_secs: y, duration_secs: 5 * y, label: String::new() };
    assert_eq!(v.locked_at(0), 250_000_000, "before the start everything is locked");
    assert_eq!(v.locked_at(1000 + y - 1), 250_000_000, "nothing before the cliff");
    assert_eq!(v.locked_at(1000 + y), 200_000_000, "20 % at the 1-year cliff of a 5-year schedule");
    assert_eq!(v.locked_at(1000 + y * 5 / 2), 125_000_000, "half after 2.5 years");
    assert_eq!(v.locked_at(1000 + 5 * y), 0);
    assert_eq!(v.locked_at(i64::MAX), 0);
    // the lock never grows
    let mut prev = u64::MAX;
    for t in (0..6 * y).step_by(86_400 * 7) {
        let l = v.locked_at(t);
        assert!(l <= prev);
        prev = l;
    }
    let bad = |f: fn(&mut Vesting)| { let mut x = v.clone(); f(&mut x); !x.is_valid() };
    assert!(v.is_valid());
    assert!(bad(|x| x.amount = 0));
    assert!(bad(|x| x.duration_secs = 0));
    assert!(bad(|x| x.cliff_secs = x.duration_secs + 1));
    assert!(bad(|x| x.cliff_secs = -1));
    assert!(bad(|x| x.start = i64::MAX));
    assert!(bad(|x| x.label = "x".repeat(33)));
}

#[test]
fn vesting_locked_coins_cannot_be_spent_until_released() {
    let mut s = setup_vesting();
    let (a, b) = (s.users[0].clone_keys_one(), s.users[1].clone_keys_one());
    let pay = |k: &KeyPair, amount: u64, nonce: u64| { let mut x = Transaction::new("test", addr(k), addr(&b), amount, 1, nonce); x.sign(k).unwrap(); x };
    // 40 M are free: amount + fee may use exactly them
    s.block_at(vec![pay(&a, 39_999_999, 0)], T0 + 1).unwrap();
    assert_eq!(s.chain.get_balance(&addr(&a)), 60_000_000);
    // not a single locked unit, not even for a fee
    assert!(s.block_at(vec![pay(&a, 1, 1)], T0 + 2).is_err());
    assert!(s.block_at(vec![pay(&a, 0, 1)], T0 + 2).is_err(), "fees cannot come from locked coins");
    assert!(s.block_at(vec![pay(&a, 1, 1)], T0 + 99).is_err(), "still before the cliff");
    // at the cliff 10 % of 60 M are released
    assert!(s.block_at(vec![pay(&a, 6_000_000, 1)], T0 + 100).is_err(), "amount + fee is one too many");
    s.block_at(vec![pay(&a, 5_999_999, 1)], T0 + 100).unwrap();
    // halfway: 30 M released in total
    s.block_at(vec![pay(&a, 23_999_999, 2)], T0 + 500).unwrap();
    // one second later 60 000 more are released (60 M / 1000 s) – one unit more is refused
    assert!(s.block_at(vec![pay(&a, 60_000, 3)], T0 + 501).is_err());
    s.block_at(vec![pay(&a, 59_999, 3)], T0 + 501).unwrap();
    // after the full duration everything is free
    s.block_at(vec![pay(&a, 29_939_999, 4)], T0 + 1000).unwrap();
    assert_eq!(s.chain.get_balance(&addr(&a)), 0);
    assert_eq!(s.chain.genesis.locked_at(&addr(&a), T0 + 1000), 0);
}

#[test]
fn vesting_received_coins_stay_free() {
    let mut s = setup_vesting();
    let (a, b) = (s.users[0].clone_keys_one(), s.users[1].clone_keys_one());
    // a spends its free 40 M, then receives 5 M → those 5 M can be spent again despite the lock
    let mut x = Transaction::new("test", addr(&a), addr(&b), 39_999_999, 1, 0);
    x.sign(&a).unwrap();
    s.block_at(vec![x], T0 + 1).unwrap();
    let mut y = Transaction::new("test", addr(&b), addr(&a), 5_000_000, 1, 0);
    y.sign(&b).unwrap();
    s.block_at(vec![y], T0 + 2).unwrap();
    let mut z = Transaction::new("test", addr(&a), addr(&b), 4_999_999, 1, 1);
    z.sign(&a).unwrap();
    s.block_at(vec![z], T0 + 3).unwrap();
    assert_eq!(s.chain.get_balance(&addr(&a)), 60_000_000);
}

#[test]
fn vesting_locked_coins_cannot_be_staked_pooled_or_locked_away() {
    let mut s = setup_vesting();
    let a = s.users[0].clone_keys_one();
    let w = msig_address("test", &addr(&a), 0);
    // stake: 40 M free → 50 M is refused, 39 M is fine
    assert!(s.block_at(vec![t(&a, addr(&a), TxAction::Stake { amount: 50_000_000 }, 1, 0)], T0 + 1).is_err());
    s.block_at(vec![t(&a, addr(&a), TxAction::Stake { amount: 39_000_000 }, 1, 0)], T0 + 1).unwrap();
    // HTLC: 999 999 free → 2 M refused, 500 000 fine (so the refusal is the lock, not the HTLC)
    let bob = addr(&s.users[1]);
    let h = |amount: u64| t(&a, bob, TxAction::HtlcLock { asset: "RJC".into(), amount, hashlock: vec![7u8; 32], timelock: T0 + 5000 }, 1, 1);
    assert!(s.block_at(vec![h(2_000_000)], T0 + 2).is_err());
    let ok = h(500_000);
    s.block_at(vec![ok], T0 + 2).unwrap();
    // multisig wallet funding: 499 998 free
    let fund = |amount: u64, nonce: u64| { let mut f = Transaction::new("test", addr(&a), w, amount, 1, nonce); f.sign(&a).unwrap(); f };
    assert!(s.block_at(vec![fund(2_000_000, 2)], T0 + 3).is_err());
    s.block_at(vec![fund(400_000, 2)], T0 + 3).unwrap();
    assert_eq!(s.chain.get_balance(&addr(&a)), 60_099_997);
    // the mempool check uses the current time, long after T0 + 1000 → everything released there
    assert!(s.chain.check_transaction(&fund(2_000_000, 3)).is_ok());
}

#[test]
fn vesting_genesis_rules() {
    let s = setup(true, 1);
    let u = addr(&s.users[0]);
    let mk = |amount: u64, cliff: i64, dur: i64| {
        let mut g = s.chain.genesis.clone();
        g.vesting = vec![Vesting { address: u, amount, start: T0, cliff_secs: cliff, duration_secs: dur, label: "team".into() }];
        Blockchain::from_genesis(g)
    };
    assert!(mk(100_000_000, 10, 100).is_ok(), "the whole allocation may be locked");
    assert!(mk(100_000_001, 10, 100).is_err(), "more than the allocation");
    assert!(mk(10, 101, 100).is_err(), "cliff after the end");
    assert!(mk(10, 0, 0).is_err(), "zero duration");
    // two schedules on one address together must fit the allocation
    let mut g = s.chain.genesis.clone();
    let v = Vesting { address: u, amount: 60_000_000, start: T0, cliff_secs: 0, duration_secs: 100, label: String::new() };
    g.vesting = vec![v.clone(), v];
    assert!(Blockchain::from_genesis(g).is_err());
    // an empty vesting list leaves the genesis hash unchanged (field left out of the hash)
    let mut g = s.chain.genesis.clone();
    g.vesting.clear();
    let plain = bincode::serialize(&g).unwrap();
    g.vesting.push(Vesting { address: u, amount: 1, start: T0, cliff_secs: 0, duration_secs: 1, label: String::new() });
    assert_ne!(bincode::serialize(&g).unwrap(), plain);
    assert!(serde_json::from_str::<GenesisConfig>(&serde_json::to_string(&g).unwrap()).unwrap() == g, "JSON round trip");
}

// ---------- delegation ----------

fn tx_to(k: &KeyPair, to: Address, action: TxAction, fee: u64, s: &S) -> Transaction {
    t(k, to, action, fee, s.nonce(k))
}
fn pay(s: &S, k: &KeyPair, fee: u64) -> Transaction {
    let mut x = Transaction::new("test", addr(k), [9; 32], 1, fee, s.nonce(k));
    x.sign(k).unwrap();
    x
}

#[test]
fn delegation_adds_weight_and_earns_fees() {
    let mut s = setup(true, 1);
    let v = s.vals[0].clone_keys_one();
    let (d, u) = (s.users[0].clone_keys_one(), s.users[1].clone_keys_one());
    let va = addr(&v);
    let supply = s.chain.total_supply();
    // commission 10 %, set before anyone delegated → applies at once
    s.block(vec![tx_to(&v, va, TxAction::SetCommission { bps: 1000 }, 0, &s)]).unwrap();
    assert_eq!(s.chain.x.stakes[&va].commission_bps, 1000);
    // delegate 3 M to the validator (own stake 1 M) → weight 4 M from the next era
    s.block(vec![tx_to(&d, va, TxAction::Delegate { amount: 3_000_000 }, 0, &s)]).unwrap();
    assert_eq!(s.chain.get_balance(&addr(&d)), 97_000_000);
    let st = &s.chain.x.stakes[&va];
    assert_eq!((st.del_tokens, st.del_shares, st.weight()), (3_000_000, 3_000_000, 4_000_000));
    while s.chain.height() % 5 != 0 { let x = pay(&s, &u, 0); s.block(vec![x]).unwrap(); }
    assert_eq!(s.chain.validators().weight(&v.public_key), 4_000_000, "delegated stake counts in the set");
    // of a fee of 10 000 the delegators get 3/4 · 90 % = 6 750
    let before = s.chain.get_balance(&va);
    let x = pay(&s, &u, 10_000);
    s.block(vec![x]).unwrap();
    assert_eq!(s.chain.x.stakes[&va].del_tokens, 3_006_750);
    assert_eq!(s.chain.get_balance(&va), before + 3_250);
    assert_eq!(s.chain.total_supply(), supply, "fees are moved, not created");
    // a second delegator buys in at the higher share price and gets no part of past fees
    let e = s.users[2].clone_keys_one();
    s.block(vec![tx_to(&e, va, TxAction::Delegate { amount: 1_002_250 }, 0, &s)]).unwrap();
    assert_eq!(s.chain.x.delegations[&(addr(&e), va)].shares, 1_000_000);
    // undelegate everything: d gets its 3 M plus the fees, after the unbonding period
    s.block(vec![tx_to(&d, va, TxAction::Undelegate { amount: 3_006_750 }, 0, &s)]).unwrap();
    assert_eq!(s.chain.x.delegations[&(addr(&d), va)].shares, 0);
    assert!(s.block(vec![tx_to(&d, va, TxAction::WithdrawDelegation, 0, &s)]).is_err(), "unbonding period not over");
    assert!(s.block(vec![tx_to(&d, va, TxAction::Undelegate { amount: 1 }, 0, &s)]).is_err(), "nothing left");
    let ready = s.chain.x.delegations[&(addr(&d), va)].unbonding[0].1;
    while s.time() < ready { let x = pay(&s, &u, 0); s.block(vec![x]).unwrap(); }
    s.block(vec![tx_to(&d, va, TxAction::WithdrawDelegation, 0, &s)]).unwrap();
    assert_eq!(s.chain.get_balance(&addr(&d)), 100_006_750);
    assert!(s.block(vec![tx_to(&d, va, TxAction::WithdrawDelegation, 0, &s)]).is_err(), "only once");
    assert_eq!(s.chain.total_supply(), supply);
    let again = Blockchain::replay(s.chain.genesis.clone(), s.chain.blocks[1..].to_vec()).unwrap();
    assert_eq!(again.x.stakes, s.chain.x.stakes);
    assert_eq!(again.x.delegations, s.chain.x.delegations);
}

#[test]
fn delegation_rules() {
    let mut s = setup(true, 1);
    let v = s.vals[0].clone_keys_one();
    let (d, u) = (s.users[0].clone_keys_one(), s.users[1].clone_keys_one());
    let va = addr(&v);
    // only to an existing validator, not to oneself, not more than the balance
    assert!(s.block(vec![tx_to(&d, addr(&u), TxAction::Delegate { amount: 10 }, 0, &s)]).is_err(), "no stake there");
    assert!(tx_to(&v, va, TxAction::Delegate { amount: 10 }, 0, &s).validate().is_err(), "validators use Stake");
    assert!(s.block(vec![tx_to(&d, va, TxAction::Delegate { amount: 100_000_001 }, 0, &s)]).is_err());
    // nobody can undelegate someone else's coins
    s.block(vec![tx_to(&d, va, TxAction::Delegate { amount: 1_000 }, 0, &s)]).unwrap();
    assert!(s.block(vec![tx_to(&u, va, TxAction::Undelegate { amount: 1 }, 0, &s)]).is_err());
    assert!(s.block(vec![tx_to(&d, va, TxAction::Undelegate { amount: 1_001 }, 0, &s)]).is_err());
    // a delegator cannot set the validator's commission (SetCommission works on the sender's own stake)
    assert!(s.block(vec![tx_to(&d, addr(&d), TxAction::SetCommission { bps: 5000 }, 0, &s)]).is_err());
    assert!(tx_to(&v, va, TxAction::SetCommission { bps: 10_001 }, 0, &s).validate().is_err());
    // with delegators a raise waits for the unbonding period, a cut applies at once
    s.block(vec![tx_to(&v, va, TxAction::SetCommission { bps: 2000 }, 0, &s)]).unwrap();
    let st = s.chain.x.stakes[&va].clone();
    assert_eq!(st.commission_bps, 0);
    assert_eq!(st.commission_next.map(|n| n.0), Some(2000));
    assert_eq!(st.commission_at(s.time()), 0);
    assert_eq!(st.commission_at(st.commission_next.unwrap().1), 2000);
    s.block(vec![tx_to(&v, va, TxAction::SetCommission { bps: 0 }, 0, &s)]).unwrap();
    assert_eq!(s.chain.x.stakes[&va].commission_next, None, "a cut cancels the pending raise");
    // vesting: locked coins cannot be delegated either
    let mut g = s.chain.genesis.clone();
    g.vesting = vec![Vesting { address: addr(&d), amount: 100_000_000, start: T0, cliff_secs: 10_000, duration_secs: 20_000, label: String::new() }];
    let mut s2 = S { chain: Blockchain::from_genesis(g).unwrap(), vals: s.vals.clone_keys(), users: s.users.clone_keys(), full: Ledger::default() };
    s2.full = full_of(&s2.chain);
    assert!(s2.block(vec![tx_to(&d, va, TxAction::Delegate { amount: 1_000 }, 0, &s2)]).is_err());
}

#[test]
fn delegators_share_a_slash() {
    let mut s = setup(true, 2);
    let (v, w) = (s.vals[0].clone_keys_one(), s.vals[1].clone_keys_one());
    let (d, e, u) = (s.users[0].clone_keys_one(), s.users[1].clone_keys_one(), s.users[2].clone_keys_one());
    let va = addr(&v);
    s.block(vec![tx_to(&d, va, TxAction::Delegate { amount: 2_000_000 }, 0, &s), tx_to(&e, va, TxAction::Delegate { amount: 1_000_000 }, 0, &s)]).unwrap();
    // e starts unbonding half – still slashable
    s.block(vec![tx_to(&e, va, TxAction::Undelegate { amount: 500_000 }, 0, &s)]).unwrap();
    let supply = s.chain.total_supply();
    // v signs two different blocks for the same slot
    let mut ts = s.time() + 1;
    while s.chain.producer_for(s.chain.height() + 1, ts) != v.public_key.as_slice() { ts += 1; }
    let a = s.chain.build_block(&v, vec![], vec![], ts).unwrap();
    let b = s.chain.build_block(&v, vec![pay(&s, &u, 0)], vec![], ts).unwrap();
    let hdr = |b: &Block| b.header();
    let rep_before = s.chain.get_balance(&addr(&u));
    let x = tx_to(&u, addr(&u), TxAction::SlashBlocks { a: Box::new(hdr(&a)), b: Box::new(hdr(&b)) }, 0, &s);
    s.vals = vec![w.clone_keys_one()]; // v is jailed now; let w produce
    let mut ts = s.time() + 1;
    while s.chain.producer_for(s.chain.height() + 1, ts) != w.public_key.as_slice() { ts += 1; }
    s.block_at(vec![x], ts).unwrap();
    let st = &s.chain.x.stakes[&va];
    assert!(st.jailed);
    // 50 %: own 1 M → 500 k, delegation pool 2.5 M → 1.25 M, unbonding pool 500 k → 250 k
    assert_eq!((st.bonded, st.del_tokens, st.ub_tokens), (500_000, 1_250_000, 250_000));
    // reporter gets 10 % of everything slashed (2 M), the rest is burned
    assert_eq!(s.chain.get_balance(&addr(&u)), rep_before + 200_000);
    assert_eq!(s.chain.total_supply(), supply - 1_800_000);
    // no new delegations to a slashed validator, but delegators can leave
    assert!(s.block(vec![tx_to(&u, va, TxAction::Delegate { amount: 10 }, 0, &s)]).is_err());
    s.block(vec![tx_to(&d, va, TxAction::Undelegate { amount: 1_000_000 }, 0, &s)]).unwrap();
}

// ---------- emission and fees ----------

#[test]
fn emission_curve() {
    use crate::blockchain::genesis::{emitted, EMISSION_YEAR as Y};
    let total = 300_000_000 * crate::units::COIN;
    assert_eq!(emitted(total, 0, 0), 0);
    assert_eq!(emitted(total, 0, -5), 0);
    // year 1 = total · 5^9 / (5^10 − 4^10) ≈ 22.4 %
    let y1 = emitted(total, 0, Y);
    assert_eq!(y1, (total as u128 * 1_953_125 / 8_717_049) as u64);
    // half a year in: half of year 1
    assert_eq!(emitted(total, 0, Y / 2), y1 / 2);
    // each year pays 80 % of the year before
    let mut prev = y1;
    for y in 2..=9 {
        let this = emitted(total, 0, y * Y) - emitted(total, 0, (y - 1) * Y);
        let ratio = this as f64 / prev as f64;
        assert!((ratio - 0.8).abs() < 1e-6, "year {}: {}", y, ratio);
        prev = this;
    }
    // exactly the total after 10 years, never more
    assert_eq!(emitted(total, 0, 10 * Y), total);
    assert!(emitted(total, 0, 10 * Y - 1) < total);
    assert_eq!(emitted(total, 0, 50 * Y), total);
    // never decreases
    let mut last = 0;
    for i in 0..2_000 {
        let e = emitted(total, 0, i * (Y / 173));
        assert!(e >= last);
        last = e;
    }
    // the largest possible total does not overflow
    assert_eq!(emitted(crate::units::MAX_SUPPLY, 0, 10 * Y), crate::units::MAX_SUPPLY);
    // a network can choose its own length: 5 years ends after 5 years, 1 and 30 are the limits
    for years in [1u8, 4, 5, 7, 30] {
        let n = years as i64;
        assert_eq!(emitted(total, years, n * Y), total, "{} years", years);
        assert!(emitted(total, years, n * Y - 1) < total);
        assert_eq!(emitted(crate::units::MAX_SUPPLY, years, n * Y), crate::units::MAX_SUPPLY);
        let mut prev = 0;
        for y in 1..=n {
            let this = emitted(total, years, y * Y) - emitted(total, years, (y - 1) * Y);
            if y > 1 && y < n {
                assert!(this < prev && this * 10 >= prev * 8 - 10, "year {} of {}: 80 % of the year before", y, years);
            }
            prev = this;
        }
    }
    assert_eq!(emitted(total, 10, 3 * Y), emitted(total, 0, 3 * Y), "0 means 10 years");
    assert!(emitted(total, 5, Y) > emitted(total, 10, Y), "shorter emission pays more per year");
}

#[test]
fn emission_pays_producers_and_their_delegators() {
    use crate::blockchain::genesis::EMISSION_YEAR as Y;
    let total = 1_000_000_000_000u64;
    let mut s = setup_cfg(true, 1, false, |g| g.staking.as_mut().unwrap().emission_total = total);
    let v = s.vals[0].clone_keys_one();
    let (d, u) = (s.users[0].clone_keys_one(), s.users[1].clone_keys_one());
    let va = addr(&v);
    let supply0 = s.chain.total_supply();
    // the reward is what the curve paid out since the previous block – gaps are not lost
    let x = pay(&s, &u, 0);
    s.block_at(vec![x], T0 + 1000).unwrap();
    let e1 = s.chain.genesis.emitted_at(T0 + 1000);
    assert!(e1 > 0);
    assert_eq!(s.chain.get_balance(&va), e1);
    assert_eq!(s.chain.total_supply(), supply0 + e1);
    // commission 10 %, then a delegator with 3 M next to the validator's own 1 M
    s.block(vec![tx_to(&v, va, TxAction::SetCommission { bps: 1000 }, 0, &s)]).unwrap();
    s.block(vec![tx_to(&d, va, TxAction::Delegate { amount: 3_000_000 }, 0, &s)]).unwrap();
    let (bal, pool, prev) = (s.chain.get_balance(&va), s.chain.x.stakes[&va].del_tokens, s.time());
    let ts = prev + 86_400;
    let x = pay(&s, &u, 0);
    s.block_at(vec![x], ts).unwrap();
    let r = s.chain.genesis.emitted_at(ts) - s.chain.genesis.emitted_at(prev);
    let to_pool = s.chain.x.stakes[&va].del_tokens - pool;
    let w = 1_000_000u128 + pool as u128;
    assert_eq!(to_pool as u128, r as u128 * pool as u128 / w * 9_000 / 10_000, "delegators' part, after commission");
    assert_eq!(s.chain.get_balance(&va) - bal + to_pool, r, "nothing created beyond the curve");
    // after 10 years the whole emission is out and supply never passes the reserved amount
    let x = pay(&s, &u, 0);
    s.block_at(vec![x], T0 + 11 * Y).unwrap();
    assert_eq!(s.chain.total_supply(), supply0 + total);
    let x = pay(&s, &u, 0);
    s.block_at(vec![x], T0 + 12 * Y).unwrap();
    assert_eq!(s.chain.total_supply(), supply0 + total, "no reward after the last year");
    let again = Blockchain::replay(s.chain.genesis.clone(), s.chain.blocks[1..].to_vec()).unwrap();
    assert_eq!(again.balances, s.chain.balances);
    assert_eq!(again.x.stakes, s.chain.x.stakes);
}

#[test]
fn emission_genesis_rules() {
    use crate::units::{COIN, MAX_SUPPLY};
    let try_cfg = |f: &dyn Fn(&mut GenesisConfig)| {
        let v = KeyPair::generate();
        let mut g = GenesisConfig {
            decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 10, chain_id: "e".into(), timestamp: T0,
            authorities: vec![PubKey(v.public_key.clone())], record_writers: vec![],
            allocations: vec![Allocation { address: [1; 32], amount: 600_000_000 * COIN }], message: "t".into(), vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false,
            staking: Some(StakingConfig {
                genesis_stakes: vec![GenesisStake { public_key: PubKey(v.public_key.clone()), amount: 1_000 * COIN, randao_commit: None }],
                min_stake: 1, max_validators: 3, unbonding_secs: 100, era_blocks: 5, slash_pct: 50, reporter_pct: 10, block_reward: 0, randao: false, emission_total: 0, emission_years: 0, gov: None
            }),
        };
        f(&mut g);
        Blockchain::from_genesis(g)
    };
    // the emission is reserved: 600 M + 1 000 + 300 M fits, 400 M more does not
    assert!(try_cfg(&|g| g.staking.as_mut().unwrap().emission_total = 300_000_000 * COIN).is_ok());
    assert!(try_cfg(&|g| { let st = g.staking.as_mut().unwrap(); st.emission_total = 300_000_000 * COIN; st.emission_years = 5; }).is_ok());
    assert!(try_cfg(&|g| { let st = g.staking.as_mut().unwrap(); st.emission_total = 300_000_000 * COIN; st.emission_years = 31; }).is_err());
    assert!(try_cfg(&|g| g.staking.as_mut().unwrap().emission_total = 400_000_000 * COIN).is_err());
    assert!(try_cfg(&|g| g.staking.as_mut().unwrap().emission_total = MAX_SUPPLY).is_err());
    // not together with a fixed block reward
    assert!(try_cfg(&|g| { let st = g.staking.as_mut().unwrap(); st.emission_total = COIN; st.block_reward = 1; }).is_err());
    assert!(try_cfg(&|g| g.fee_burn_pct = 101).is_err());
    assert!(try_cfg(&|g| g.fee_burn_pct = 100).is_ok());
    // the new fields are left out of the hash when unused (older genesis files keep their hash)
    let a = try_cfg(&|_| {}).unwrap();
    let j = serde_json::to_string(&a.genesis).unwrap();
    assert!(!j.contains("fee_per_byte") && !j.contains("fee_burn_pct") && !j.contains("emission_total"));
}

#[test]
fn fee_per_byte_and_burn() {
    let mut s = setup_cfg(true, 1, false, |g| { g.min_fee = 100; g.fee_per_byte = 2; g.fee_burn_pct = 30; });
    let v = s.vals[0].clone_keys_one();
    let (u, d) = (s.users[1].clone_keys_one(), s.users[0].clone_keys_one());
    let va = addr(&v);
    let supply = s.chain.total_supply();
    let probe = pay(&s, &u, 0);
    let need = 100 + 2 * probe.size() as u64;
    assert!(probe.size() > 3_700, "ML-DSA signature + key + data: {}", probe.size());
    assert_eq!(s.chain.genesis.required_fee(&probe), need);
    // one unit short → refused, also by the node's mempool rule (same function)
    let x = pay(&s, &u, need - 1);
    assert!(s.block(vec![x]).is_err());
    // enough: 30 % burned, 70 % to the producer
    let x = pay(&s, &u, need);
    s.block(vec![x]).unwrap();
    let burned = need * 30 / 100;
    assert_eq!(s.chain.get_balance(&va), need - burned);
    assert_eq!(s.chain.total_supply(), supply - burned);
    // larger transactions pay more: a memo makes the transfer bigger
    let big = t(&u, [9; 32], TxAction::TransferMemo { memo: "x".repeat(120) }, 0, s.nonce(&u));
    assert!(s.chain.genesis.required_fee(&big) >= need + 2 * 120);
    // delegators share the producer's part, not the burned part
    s.block(vec![tx_to(&d, va, TxAction::Delegate { amount: 1_000_000 }, 100_000, &s)]).unwrap();
    let pool = s.chain.x.stakes[&va].del_tokens;
    let fee = 100_000u64;
    let x = pay(&s, &u, fee);
    s.block(vec![x]).unwrap();
    let paid = (fee - fee * 30 / 100) as u128;
    assert_eq!((s.chain.x.stakes[&va].del_tokens - pool) as u128, paid * pool as u128 / (1_000_000 + pool as u128), "by weight, commission 0");
}

// ---------------------------------------------------------------- governance

use crate::blockchain::genesis::GovConfig;
use crate::blockchain::gov::{proposal_id, GovChange, GovChoice};

/// 3 validators with 1,000,000 stake each and 1,000,000 RJC to pay fees; voting 100 s,
/// quorum 40 %, parameter changes 50 s after the vote, upgrades 30 s notice
fn gov_setup() -> S {
    setup_cfg(true, 3, false, |g| {
        let vals: Vec<Address> = g.authorities.iter().map(|a| public_key_to_address(&a.0)).collect();
        for v in vals { g.allocations.push(Allocation { address: v, amount: 1_000_000 }); }
        g.staking.as_mut().unwrap().gov = Some(GovConfig { voting_secs: 100, quorum_pct: 40, param_delay_secs: 50, upgrade_delay_secs: 30 });
    })
}

impl S {
    /// first block whose time is at least `t`
    fn block_from(&mut self, t: i64, txs: Vec<Transaction>) -> Result<()> {
        let mut ts = t.max(self.time() + 1);
        loop {
            let pk = self.chain.producer_for(self.chain.height() + 1, ts).to_vec();
            if self.vals.iter().any(|v| v.public_key == pk) { return self.block_at(txs, ts); }
            ts += 1;
        }
    }
    fn propose(&mut self, k: &KeyPair, change: GovChange) -> Result<Hash> {
        let n = self.nonce(k);
        self.block(vec![t(k, addr(k), TxAction::GovPropose { change, title: "test".into() }, 10, n)])?;
        Ok(proposal_id("test", &addr(k), n))
    }
    fn vote(&mut self, k: &KeyPair, id: Hash, choice: GovChoice) -> Result<()> {
        let n = self.nonce(k);
        self.block(vec![t(k, addr(k), TxAction::GovVote { proposal: id, choice }, 0, n)])
    }
}

fn fee_param(v: u64) -> GovChange {
    GovChange::Param { name: "fee_per_byte".into(), value: v }
}

#[test]
fn gov_parameter_change_passes_and_applies_after_the_delay() {
    let mut s = gov_setup();
    let v = s.vals.clone_keys();
    let id = s.propose(&v[0], fee_param(2)).unwrap();
    assert_eq!(s.chain.x.gov[&id].state, "voting");
    assert_eq!(s.chain.x.gov_open, Some(1));
    s.vote(&v[0], id, GovChoice::Yes).unwrap();
    s.vote(&v[1], id, GovChoice::No).unwrap();
    s.vote(&v[1], id, GovChoice::Yes).unwrap(); // changed its mind: the later vote counts
    let end = s.chain.x.gov[&id].end;
    // still voting just before the end
    s.block_from(end - 5, vec![]).unwrap();
    assert_eq!(s.chain.x.gov[&id].state, "voting");
    s.block_from(end, vec![]).unwrap();
    let p = s.chain.x.gov[&id].clone();
    assert_eq!((p.state, p.yes, p.no, p.total), ("passed", 2_000_000, 0, 3_000_000));
    assert_eq!(p.activate_at, Some(end + 50));
    assert_eq!(s.chain.x.gov_open, Some(0));
    // voting is closed
    assert!(s.vote(&v[2], id, GovChoice::No).is_err());
    // not yet in force
    assert_eq!(s.chain.rules.fee_per_byte, 0);
    s.block_from(end + 49, vec![]).unwrap();
    assert_eq!(s.chain.rules.fee_per_byte, 0);
    s.block_from(end + 50, vec![]).unwrap();
    assert_eq!(s.chain.x.gov[&id].state, "executed");
    assert_eq!(s.chain.rules.fee_per_byte, 2, "new rule in force");
    assert_eq!(s.chain.genesis.fee_per_byte, 0, "the genesis (network identity) never changes");
    // the new fee is enforced
    let n = s.nonce(&s.users[0]);
    let mut low = Transaction::new("test", addr(&s.users[0]), addr(&s.users[1]), 5, 100, n);
    low.sign(&s.users[0]).unwrap();
    assert!(s.block(vec![low.clone()]).is_err(), "fee below 2 per byte");
    low.fee = s.chain.rules.required_fee(&low);
    low.sign(&s.users[0]).unwrap();
    s.block(vec![low]).unwrap();
    // a node that replays the blocks reaches the same rules
    let again = Blockchain::replay(s.chain.genesis.clone(), s.chain.blocks[1..].to_vec()).unwrap();
    assert_eq!(again.rules, s.chain.rules);
    assert_eq!(again.x.gov, s.chain.x.gov);
    assert_eq!(again.latest_block().hash, s.chain.latest_block().hash);
}

#[test]
fn gov_quorum_majority_and_abstain() {
    let mut s = gov_setup();
    let v = s.vals.clone_keys();
    // 1 of 3 votes = 33 % < 40 % quorum
    let a = s.propose(&v[0], fee_param(3)).unwrap();
    s.vote(&v[0], a, GovChoice::Yes).unwrap();
    // yes vs no 1:1 → no majority (a tie fails)
    let b = s.propose(&v[1], fee_param(4)).unwrap();
    s.vote(&v[0], b, GovChoice::Yes).unwrap();
    s.vote(&v[1], b, GovChoice::No).unwrap();
    // abstain counts for the quorum, not for the result: 1 yes + 1 abstain → passes
    let c = s.propose(&v[2], fee_param(5)).unwrap();
    s.vote(&v[2], c, GovChoice::Yes).unwrap();
    s.vote(&v[1], c, GovChoice::Abstain).unwrap();
    let end = s.chain.x.gov[&c].end;
    s.block_from(end, vec![]).unwrap();
    assert_eq!((s.chain.x.gov[&a].state, s.chain.x.gov[&a].reason.as_str()), ("rejected", "no quorum"));
    assert_eq!((s.chain.x.gov[&b].state, s.chain.x.gov[&b].reason.as_str()), ("rejected", "majority against"));
    assert_eq!(s.chain.x.gov[&c].state, "passed");
    assert_eq!(s.chain.x.gov_open, Some(0));
}

#[test]
fn gov_weight_counts_at_the_end_and_delegators_vote_themselves() {
    let mut s = gov_setup();
    let v = s.vals.clone_keys();
    let u = s.users.clone_keys();
    // u0 delegates 2,000,000 to v0 → total stake 5,000,000
    let n = s.nonce(&u[0]);
    s.block(vec![t(&u[0], addr(&v[0]), TxAction::Delegate { amount: 2_000_000 }, 0, n)]).unwrap();
    // u1 has no stake → cannot propose or vote
    assert!(s.propose(&u[1], fee_param(1)).is_err(), "no stake, no proposal");
    let id = s.propose(&v[0], fee_param(1)).unwrap();
    assert!(s.vote(&u[1], id, GovChoice::Yes).is_err(), "no stake, no vote");
    // v0 votes yes with its OWN 1,000,000 only – its delegator votes no with 2,000,000
    s.vote(&v[0], id, GovChoice::Yes).unwrap();
    s.vote(&u[0], id, GovChoice::No).unwrap();
    // v1 votes yes, then unbonds most of its stake before the end: only what is bonded at the end counts
    s.vote(&v[1], id, GovChoice::Yes).unwrap();
    let n = s.nonce(&v[1]);
    s.block(vec![t(&v[1], addr(&v[1]), TxAction::Unstake { amount: 900_000 }, 0, n)]).unwrap();
    let end = s.chain.x.gov[&id].end;
    s.block_from(end, vec![]).unwrap();
    let p = &s.chain.x.gov[&id];
    assert_eq!((p.yes, p.no, p.total), (1_100_000, 2_000_000, 4_100_000));
    assert_eq!((p.state, p.reason.as_str()), ("rejected", "majority against"));
}

#[test]
fn gov_upgrade_needs_two_thirds_and_notice() {
    let mut s = gov_setup();
    let v = s.vals.clone_keys();
    let h = s.chain.height();
    // 2 of 3 = 66.7 % – not MORE than 2/3
    let a = s.propose(&v[0], GovChange::Upgrade { name: "v0.8.0".into(), height: h + 10_000 }).unwrap();
    s.vote(&v[0], a, GovChoice::Yes).unwrap();
    s.vote(&v[1], a, GovChoice::Yes).unwrap();
    s.vote(&v[2], a, GovChoice::No).unwrap();
    // all yes, but the height leaves less than 30 s notice after the vote
    let b = s.propose(&v[1], GovChange::Upgrade { name: "v0.8.1".into(), height: h + 5 }).unwrap();
    for k in &v { s.vote(k, b, GovChoice::Yes).unwrap(); }
    // all yes, enough notice
    let c = s.propose(&v[2], GovChange::Upgrade { name: "v0.8.2".into(), height: h + 10_000 }).unwrap();
    for k in &v { s.vote(k, c, GovChoice::Yes).unwrap(); }
    let end = s.chain.x.gov[&c].end;
    s.block_from(end, vec![]).unwrap();
    assert_eq!((s.chain.x.gov[&a].state, s.chain.x.gov[&a].reason.as_str()), ("rejected", "majority against"));
    assert_eq!((s.chain.x.gov[&b].state, s.chain.x.gov[&b].reason.as_str()), ("rejected", "upgrade height too early"));
    assert_eq!(s.chain.x.gov[&c].state, "passed");
    // an upgrade signal never changes the rules
    assert_eq!(s.chain.rules, s.chain.genesis);
}

#[test]
fn gov_rules_and_limits() {
    let mut s = gov_setup();
    let v = s.vals.clone_keys();
    let me = addr(&v[0]);
    let bad_tx = |change: GovChange, title: &str| {
        let mut x = Transaction::new_token("test", me, me, TxAction::GovPropose { change, title: title.into() }, 10, 0);
        x.sign(&v[0]).unwrap();
        x.validate()
    };
    // things governance can never touch are not in the list
    for name in ["block_time", "era_blocks", "emission_total", "emission_years", "max_supply", "chain_id", "decimals", "randao"] {
        assert!(bad_tx(GovChange::Param { name: name.into(), value: 1 }, "x").is_err(), "{} must not be governable", name);
    }
    // bounds: fees can never become prohibitive, unbonding stays 1-90 days
    assert!(bad_tx(GovChange::Param { name: "min_fee".into(), value: 1_000_000_001 }, "x").is_err());
    assert!(bad_tx(GovChange::Param { name: "fee_burn_pct".into(), value: 101 }, "x").is_err());
    assert!(bad_tx(GovChange::Param { name: "unbonding_secs".into(), value: 3600 }, "x").is_err());
    assert!(bad_tx(GovChange::Param { name: "max_validators".into(), value: 0 }, "x").is_err());
    assert!(bad_tx(GovChange::Upgrade { name: "bad name!".into(), height: 5 }, "x").is_err());
    assert!(bad_tx(fee_param(1), "").is_err(), "empty title");
    assert!(bad_tx(fee_param(1), &"x".repeat(129)).is_err(), "title too long");
    assert!(bad_tx(fee_param(1), "ok").is_ok());
    // fee below the proposal fee
    let n = s.nonce(&v[0]);
    assert!(s.block(vec![t(&v[0], me, TxAction::GovPropose { change: fee_param(1), title: "t".into() }, 9, n)]).is_err());
    // 'to' must be the sender
    assert!(t(&v[0], addr(&v[1]), TxAction::GovPropose { change: fee_param(1), title: "t".into() }, 10, n).validate().is_err());
    assert!(t(&v[0], addr(&v[1]), TxAction::GovVote { proposal: Hash::zero(), choice: GovChoice::Yes }, 0, n).validate().is_err());
    // at most GOV_MAX_OPEN_PER_PROPOSER open proposals per address, and the fee is burned in full
    let supply = s.chain.total_supply();
    for i in 0..crate::blockchain::gov::GOV_MAX_OPEN_PER_PROPOSER as u64 {
        s.propose(&v[0], fee_param(i)).unwrap();
    }
    assert_eq!(s.chain.total_supply(), supply - 2 * 10, "proposal fees are burned, not paid to the producer");
    let e = s.propose(&v[0], fee_param(98)).unwrap_err().to_string();
    assert!(e.contains("per address"), "{}", e);
    assert!(s.propose(&v[1], fee_param(98)).is_ok(), "another address may still propose");
    // the maximum fees still leave the chain usable: a vote costs at most min_fee + 0.01 RJC per byte
    let worst = (1_000_000_000u64 + 1_000_000 * 5_000) as f64 / 1e8;
    assert!(worst < 100.0, "worst-case fee {} RJC", worst);
}

#[test]
fn gov_open_limits_and_a_slot_frees_when_a_vote_ends() {
    use crate::blockchain::gov::{GOV_MAX_OPEN, GOV_MAX_OPEN_PER_PROPOSER};
    // 9 stakers: 8 of them fill all GOV_MAX_OPEN slots, the 9th is refused by the global limit
    let mut s = setup_cfg(true, 9, false, |g| {
        let vals: Vec<Address> = g.authorities.iter().map(|a| public_key_to_address(&a.0)).collect();
        for v in vals { g.allocations.push(Allocation { address: v, amount: 1_000_000 }); }
        g.staking.as_mut().unwrap().gov = Some(GovConfig { voting_secs: 100, quorum_pct: 40, param_delay_secs: 50, upgrade_delay_secs: 30 });
    });
    let v = s.vals.clone_keys();
    let per = GOV_MAX_OPEN_PER_PROPOSER;
    let mut first = None;
    for i in 0..GOV_MAX_OPEN as usize {
        let id = s.propose(&v[i / per], fee_param(i as u64)).unwrap();
        first.get_or_insert(id);
    }
    assert_eq!(s.chain.x.gov_open, Some(GOV_MAX_OPEN));
    let e = s.propose(&v[8], fee_param(99)).unwrap_err().to_string();
    assert!(e.contains("Too many open proposals"), "{}", e);
    // once the votes have ended, the proposer may propose again
    let end = s.chain.x.gov[&first.unwrap()].end;
    s.block_from(end + 1, vec![]).unwrap();
    assert!(s.propose(&v[0], fee_param(100)).is_ok());
    // a node that replays the blocks reaches the same state
    let again = Blockchain::replay(s.chain.genesis.clone(), s.chain.blocks[1..].to_vec()).unwrap();
    assert_eq!(again.x.gov, s.chain.x.gov);
    assert_eq!(again.latest_block().hash, s.chain.latest_block().hash);
}

#[test]
fn gov_off_without_config_and_on_testnet2() {
    // PoS without governance
    let mut s = setup(true, 1);
    let v = s.vals.clone_keys();
    let n = s.nonce(&s.users[0]);
    let u = s.users.clone_keys();
    s.block(vec![t(&u[0], addr(&v[0]), TxAction::Delegate { amount: 1_000_000 }, 0, n)]).unwrap();
    let n = s.nonce(&u[0]);
    let e = s.block(vec![t(&u[0], addr(&u[0]), TxAction::GovPropose { change: fee_param(1), title: "t".into() }, 10, n)]).unwrap_err();
    assert!(format!("{e}").contains("not enabled"), "{e}");
}


// ---------- state root ----------

fn with_root(g: &mut GenesisConfig) {
    g.state_root = true;
}

/// rebuilds the block for the next slot with another state root and signs it again
fn block_with_root(s: &S, root: Option<Hash>) -> Block {
    let (ts, v) = s.next_slot();
    let mut b = s.chain.build_block(v, vec![], vec![], ts).unwrap();
    b.state_root = root;
    crate::consensus::sign_block(&mut b, v).unwrap();
    b
}

#[test]
fn state_root_is_carried_and_checked() {
    let mut s = setup_cfg(true, 3, true, with_root);
    let r0 = s.chain.state_root;
    assert_ne!(r0, Hash::zero());
    // every block carries the root its parent left
    let u = s.users[0].clone_keys_one();
    let before = s.chain.state_root;
    s.block(vec![pay(&s, &u, 0)]).unwrap();
    assert_eq!(s.chain.latest_block().state_root, Some(before));
    assert_ne!(s.chain.state_root, before, "a transfer changes the state");
    s.block(vec![tx_to(&u, addr(&s.vals[0]), TxAction::Delegate { amount: 1_000 }, 0, &s)]).unwrap();
    s.block(vec![]).unwrap();
    // an empty block still moves the RANDAO mix → new root
    assert_ne!(s.chain.latest_block().state_root, Some(s.chain.state_root));
    // a replay from the genesis ends with the same root
    let again = Blockchain::replay(s.chain.genesis.clone(), s.chain.blocks[1..].to_vec()).unwrap();
    assert_eq!(again.state_root, s.chain.state_root);
    assert_eq!(again.state_root, crate::blockchain::state::root(&s.chain));
    // wrong or missing root: rejected, chain unchanged
    let h = s.chain.height();
    let e = s.chain.apply_block(block_with_root(&s, Some(crate::crypto::hash_sha512(b"x"))), false).unwrap_err();
    assert!(format!("{e}").contains("State root mismatch"), "{e}");
    assert!(s.chain.apply_block(block_with_root(&s, None), false).is_err());
    assert_eq!(s.chain.height(), h);
    // the root is part of the block hash: changing it without re-signing breaks the block
    let mut b = block_with_root(&s, Some(s.chain.state_root));
    b.state_root = Some(Hash::zero());
    assert!(s.chain.apply_block(b, false).is_err());
    s.block(vec![]).unwrap();
}

#[test]
fn no_state_root_on_old_networks() {
    let mut s = setup_with(true, 3, true);
    assert_eq!(s.chain.state_root, Hash::zero());
    s.block(vec![]).unwrap();
    assert!(s.chain.latest_block().state_root.is_none());
    // a block with a root is refused where roots are off
    let e = s.chain.apply_block(block_with_root(&s, Some(crate::crypto::hash_sha512(b"r"))), false).unwrap_err();
    assert!(format!("{e}").contains("without state roots"), "{e}");
    // the flag is left out of the genesis JSON when off → old genesis hashes stay the same
    assert!(!serde_json::to_string(&s.chain.genesis).unwrap().contains("state_root"));
    let mut g = s.chain.genesis.clone();
    g.state_root = true;
    assert_ne!(g.hash(), s.chain.genesis.hash());
}

#[test]
fn state_root_survives_storage_and_json() {
    for randao in [true, false] {
        let mut s = setup_cfg(randao, 3, randao, with_root);
        s.block(vec![]).unwrap();
        let b = s.chain.latest_block().clone();
        assert!(b.state_root.is_some());
        assert_eq!(b.randao_reveal.is_some(), randao);
        let enc = crate::storage::encode_blocks(std::slice::from_ref(&b)).unwrap();
        let back = crate::storage::decode_blocks(&enc, 10).unwrap();
        assert_eq!(back[0], b);
        assert_eq!(back[0].hash, back[0].calculate_hash());
        let j: Block = serde_json::from_str(&serde_json::to_string(&b).unwrap()).unwrap();
        assert_eq!(j, b);
        // and a node restarted from storage accepts its own chain
        let again = Blockchain::replay(s.chain.genesis.clone(), back).unwrap();
        assert_eq!(again.state_root, s.chain.state_root);
    }
    // a damaged trailer is refused
    let mut s = setup_cfg(false, 1, false, with_root);
    s.block(vec![]).unwrap();
    let mut enc = crate::storage::encode_blocks(std::slice::from_ref(s.chain.latest_block())).unwrap();
    let n = enc.len();
    enc[n - 129] = 7;
    assert!(crate::storage::decode_blocks(&enc, 10).is_err());
}

#[test]
fn state_proof_for_an_account() {
    use crate::blockchain::state::{account_key, account_value, prove, root, verify};
    let mut s = setup_cfg(true, 3, true, with_root);
    let u = s.users[1].clone_keys_one();
    s.block(vec![pay(&s, &u, 0)]).unwrap();
    let r = s.chain.state_root;
    let p = prove(&s.chain, &account_key(&addr(&u))).unwrap();
    assert!(verify(&r, &p));
    assert_eq!(account_value(p.value.as_ref().unwrap()), Some((s.chain.get_balance(&addr(&u)), 1)));
    // the next block's header carries exactly this root
    s.block(vec![]).unwrap();
    assert_eq!(s.chain.latest_block().state_root, Some(r));
    // forged balance, wrong index, cut path, other root: all refused
    let mut f = p.clone();
    f.value = Some(bincode::serialize(&(u64::MAX, 1u64)).unwrap());
    assert!(!verify(&r, &f));
    let mut f = p.clone();
    f.index ^= 1;
    assert!(!verify(&r, &f));
    let mut f = p.clone();
    f.path.pop();
    assert!(!verify(&r, &f));
    assert!(!verify(&s.chain.state_root, &p));
    // every entry of a state with an odd number of leaves can be proven
    let e = crate::blockchain::state::entries(&s.chain);
    for (k, _) in &e {
        assert!(verify(&root(&s.chain), &prove(&s.chain, k).unwrap()));
    }
    // an address that never received anything has no entry
    assert!(prove(&s.chain, &account_key(&[42; 32])).is_none());
    // M2: the cached tree of the RPC gives the very same proofs, and is rebuilt after a block
    let mut cache = crate::rpc::cache::RpcCache::default();
    let t = cache.tree(&s.chain);
    for (k, _) in &e {
        assert_eq!(crate::blockchain::state::prove_in(&t.entries, &t.levels, k), prove(&s.chain, k));
    }
    assert!(crate::blockchain::state::prove_in(&t.entries, &t.levels, &account_key(&[42; 32])).is_none());
    let before = cache.tree(&s.chain).tip;
    s.block(vec![pay(&s, &u, 0)]).unwrap();
    let t = cache.tree(&s.chain);
    assert_ne!(t.tip, before);
    let p = crate::blockchain::state::prove_in(&t.entries, &t.levels, &account_key(&addr(&u))).unwrap();
    assert!(verify(&root(&s.chain), &p));
    assert_eq!(account_value(p.value.as_ref().unwrap()), Some((s.chain.get_balance(&addr(&u)), 2)));
    // getTopAccounts / supply snapshot: same as computing it directly
    let snap = cache.snapshot(&s.chain);
    assert_eq!(snap.total_supply, s.chain.total_supply());
    let mut v: Vec<(Address, u64)> = s.chain.balances.iter().filter(|(_, b)| **b > 0).map(|(a, b)| (*a, *b)).collect();
    v.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(&y.0)));
    v.truncate(crate::rpc::cache::TOP_MAX);
    assert_eq!(snap.top, v);
    // empty accounts do not change the root ("missing" = "zero")
    let r1 = root(&s.chain);
    s.chain.balances.insert([43; 32], 0);
    assert_eq!(root(&s.chain), r1);
}

#[test]
fn double_blocks_with_randao_and_state_root_can_be_slashed() {
    // FIX 2026-12-02: the evidence hash left out the RANDAO reveal, so this was impossible
    let mut s = setup_cfg(true, 2, true, with_root);
    let (v, w, u) = (s.vals[0].clone_keys_one(), s.vals[1].clone_keys_one(), s.users[0].clone_keys_one());
    let mut ts = s.time() + 1;
    while s.chain.producer_for(s.chain.height() + 1, ts) != v.public_key.as_slice() { ts += 1; }
    let a = s.chain.build_block(&v, vec![], vec![], ts).unwrap();
    let b = s.chain.build_block(&v, vec![pay(&s, &u, 0)], vec![], ts).unwrap();
    assert!(a.randao_reveal.is_some() && a.state_root.is_some());
    assert_eq!(header_hash(&a.header()), a.hash);
    let x = tx_to(&u, addr(&u), TxAction::SlashBlocks { a: Box::new(a.header()), b: Box::new(b.header()) }, 0, &s);
    s.vals = vec![w.clone_keys_one()];
    let mut ts = s.time() + 1;
    while s.chain.producer_for(s.chain.height() + 1, ts) != w.public_key.as_slice() { ts += 1; }
    s.block_at(vec![x], ts).unwrap();
    assert!(s.chain.x.stakes[&addr(&v)].jailed);
}
