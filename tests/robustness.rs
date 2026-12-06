//! Robustness ("fuzz") tests on stable Rust: thousands of random and mutated inputs against every
//! place that reads data from the network. Nothing may panic (release builds have overflow checks
//! on, so an arithmetic overflow would show up here as a panic), invalid input must be rejected,
//! and a rejected block must leave the state untouched.
//! Deeper coverage-guided fuzzing: see fuzz/ (cargo +nightly fuzz run …).
use rj_chain::blockchain::genesis::{GenesisStake, StakingConfig};
use rj_chain::blockchain::gov::{GovChange, GovChoice};
use rj_chain::blockchain::transaction::MsigOp;
use rj_chain::blockchain::{Allocation, Block, Blockchain, GenesisConfig, PubKey, Transaction, TxAction};
use rj_chain::crypto::{public_key_to_address, KeyPair};
use rj_chain::node::Node;
use rj_chain::rpc::handlers::handle_rpc_request;
use rj_chain::rpc::RpcRequest;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    /// interesting numbers: edges of every integer type plus random ones
    fn num(&mut self) -> u64 {
        const E: [u64; 12] = [0, 1, 2, 999, 1000, 1001, u32::MAX as u64, i64::MAX as u64, u64::MAX, u64::MAX - 1, 1 << 53, 1_000_000_000_000_000_000];
        if self.below(3) == 0 { self.next() } else { E[self.below(E.len() as u64) as usize] }
    }
}

const T0: i64 = 1_700_000_000;

fn setup() -> (Blockchain, KeyPair, Vec<KeyPair>) {
    let val = KeyPair::generate();
    let users: Vec<KeyPair> = (0..3).map(|_| KeyPair::generate()).collect();
    let cfg = GenesisConfig {
        decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 10, chain_id: "fuzz".into(), timestamp: T0,
        staking: Some(StakingConfig { genesis_stakes: vec![GenesisStake { public_key: PubKey(val.public_key.clone()), amount: 1_000_000, randao_commit: None }],
            min_stake: 1000, max_validators: 5, unbonding_secs: 10, era_blocks: 3, slash_pct: 50, reporter_pct: 10, block_reward: 0, randao: false, emission_total: 0, emission_years: 0,
            gov: Some(rj_chain::blockchain::genesis::GovConfig { voting_secs: 60, quorum_pct: 1, param_delay_secs: 0, upgrade_delay_secs: 0 }) }),
        authorities: vec![PubKey(val.public_key.clone())], record_writers: vec![],
        allocations: users.iter().map(|u| Allocation { address: public_key_to_address(&u.public_key), amount: 1_000_000_000 }).collect(),
        message: "fuzz".into(), vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false,
    };
    (Blockchain::from_genesis(cfg).unwrap(), val, users)
}

fn random_action(r: &mut Rng) -> TxAction {
    let sym = ["TT", "USDT", "X", "", "RJC", "AAAAAAAAAAAAAAA", "tt"][r.below(7) as usize].to_string();
    let a = [r.below(256) as u8; 32];
    match r.below(19) {
        16 => TxAction::GovPropose { change: if r.below(2) == 0 { GovChange::Param { name: ["min_fee", "fee_per_byte", "max_validators", "x", ""][r.below(5) as usize].into(), value: r.num() } }
            else { GovChange::Upgrade { name: ["v1", "", "a b", "v0.9.0"][r.below(4) as usize].into(), height: r.num() } }, title: ["t", "", "\u{7}"][r.below(3) as usize].into() },
        17 => TxAction::GovVote { proposal: rj_chain::Hash::new([r.below(256) as u8; 64]), choice: [GovChoice::Yes, GovChoice::No, GovChoice::Abstain][r.below(3) as usize] },
        0 => TxAction::Transfer,
        1 => TxAction::TokenCreate { symbol: sym, name: "n".into(), decimals: r.below(30) as u8, supply: r.num(), mintable: r.below(2) == 0 },
        2 => TxAction::TokenTransfer { symbol: sym, amount: r.num() },
        3 => TxAction::MultisigCreate { owners: (0..r.below(25)).map(|i| [i as u8; 32]).collect(), threshold: r.below(30) as u8 },
        4 => TxAction::MultisigPropose { wallet: a, op: MsigOp::Transfer { asset: sym, to: a, amount: r.num() }, expires: r.num() as i64, reference: String::new() },
        5 => TxAction::MultisigApprove { proposal: rj_chain::Hash::new([r.below(256) as u8; 64]) },
        6 => TxAction::PoolAdd { symbol: sym, rjc: r.num(), token_max: r.num(), min_shares: r.num(), deadline: r.num() as i64 },
        7 => TxAction::PoolRemove { symbol: sym, shares: r.num(), min_rjc: r.num(), min_token: r.num(), deadline: r.num() as i64 },
        8 => TxAction::Swap { symbol: sym, sell_rjc: r.below(2) == 0, amount_in: r.num(), min_out: r.num(), deadline: r.num() as i64 },
        9 => TxAction::Stake { amount: r.num() },
        10 => TxAction::Unstake { amount: r.num() },
        11 => TxAction::Withdraw,
        12 => { let n = r.below(40) as usize; TxAction::HtlcLock { asset: sym, amount: r.num(), hashlock: r.bytes(n), timelock: r.num() as i64 } }
        13 => TxAction::TokenSetOwner { symbol: sym },
        14 => TxAction::MultisigCancel { proposal: rj_chain::Hash::new([0; 64]) },
        _ => TxAction::TokenMint { symbol: sym, amount: r.num() },
    }
}

/// Random signed transactions of every type straight into blocks: no panic, failed blocks change nothing
#[test]
fn random_transactions_never_panic_and_failed_blocks_change_nothing() {
    let (mut chain, val, users) = setup();
    let mut r = Rng(0x1234_5678_9abc_def1);
    let mut ts = T0;
    let mut accepted = 0;
    let mut burned = 0u64; // governance proposal fees are burned in full
    for _ in 0..1000 {
        let k = &users[r.below(3) as usize];
        let from = public_key_to_address(&k.public_key);
        let to = if r.below(2) == 0 { from } else { [r.below(256) as u8; 32] };
        let mut tx = Transaction::new_token("fuzz", from, to, random_action(&mut r), r.num() % 1_000_000, chain.get_nonce(&from));
        if r.below(5) == 0 { tx.amount = r.num(); }
        if tx.sign(k).is_err() { continue; }
        let _ = tx.validate(); // must not panic
        let _ = chain.check_transaction(&tx);
        ts += 1;
        let before = (chain.height(), chain.total_supply(), chain.balances.clone(), chain.x.pools.clone(), chain.x.stakes.clone());
        let gov_fee = if matches!(tx.action, rj_chain::blockchain::TxAction::GovPropose { .. }) { tx.fee } else { 0 };
        let b = chain.build_block(&val, vec![tx], vec![], ts).unwrap();
        match chain.apply_block(b, false) {
            Ok(()) => { accepted += 1; burned += gov_fee; }
            Err(_) => {
                assert_eq!(before.0, chain.height());
                assert_eq!(before.1, chain.total_supply());
                assert_eq!(before.2, chain.balances);
                assert_eq!(before.3, chain.x.pools);
                assert_eq!(before.4, chain.x.stakes);
            }
        }
    }
    // supply only changes through slashing (impossible here), rewards (0) and burned proposal fees
    assert_eq!(chain.total_supply(), 3_000_000_000 + 1_000_000 - burned);
    assert!(accepted > 5, "some random transactions should be valid ({})", accepted);
}

/// Mutated blocks (bit flips anywhere in the binary form) are rejected without panic
#[test]
fn mutated_binary_blocks_are_rejected() {
    let (mut chain, val, users) = setup();
    let k = &users[0];
    let from = public_key_to_address(&k.public_key);
    let mut tx = Transaction::new("fuzz", from, [7; 32], 5, 1, 0);
    tx.sign(k).unwrap();
    let good = chain.build_block(&val, vec![tx], vec![], T0 + 1).unwrap();
    let enc = rj_chain::storage::encode_blocks(std::slice::from_ref(&good)).unwrap();
    let mut r = Rng(42);
    for i in 0..3000 {
        let mut m = enc.clone();
        match i % 4 {
            0 => { let p = r.below(m.len() as u64) as usize; m[p] ^= 1 << r.below(8); }
            1 => { m.truncate(r.below(m.len() as u64) as usize); }
            2 => { let p = r.below(m.len() as u64) as usize; let n = r.below(16) as usize + 1; let ins = r.bytes(n); m.splice(p..p, ins); }
            _ => { let n = r.below(300) as usize; m = r.bytes(n); }
        }
        if let Ok(bs) = rj_chain::storage::decode_blocks(&m, 20) {
            for b in bs {
                if b != good {
                    let mut c2 = Blockchain::from_genesis(chain.genesis.clone()).unwrap();
                    assert!(c2.apply_block(b, false).is_err() || false, "a changed block must never be accepted");
                }
            }
        }
    }
    chain.apply_block(good, false).unwrap();
}

/// Random JSON for every RPC method: always an answer, never a panic
#[test]
fn rpc_handles_random_params() {
    let (chain, val, _) = setup();
    let node = Arc::new(Mutex::new(Node::in_memory(chain, val)));
    let methods = ["getChainInfo", "getBalance", "getNonce", "getBlock", "getFinality", "getVotes", "submitVotes", "getBlocksFull", "getBlocks",
        "getRecord", "getRecords", "getTransaction", "getAddressTxs", "getTopAccounts", "getFaucetInfo", "getTokens", "getPeers", "announce",
        "getHtlc", "getHtlcs", "getToken", "getTokenBalances", "faucet", "getGovernance", "getGovProposal", "getMempool", "verifyChain", "submitRecord", "sendRawTransaction",
        "sendRawTransactions", "submitBlocks", "getValidators", "getMultisig", "getProposal", "getPools", "getPool", "quoteSwap", "nope"];
    let mut r = Rng(7);
    let vals = |r: &mut Rng| -> Value {
        match r.below(9) {
            0 => json!(null), 1 => json!(r.num()), 2 => json!(-1), 3 => json!("RJ".to_string() + &"f".repeat(64)),
            4 => json!("x".repeat(r.below(5000) as usize)), 5 => json!([1, 2, {"a": []}]), 6 => json!({"blocks": [{}], "tx": {"from": 1}}),
            7 => json!(r.num().to_string()), _ => json!(true),
        }
    };
    for _ in 0..3000 {
        let m = methods[r.below(methods.len() as u64) as usize];
        let mut p = serde_json::Map::new();
        for k in ["address", "height", "hash", "from", "limit", "symbol", "amountIn", "sellRjc", "id", "tx", "txs", "blocks", "votes", "url", "record", "fromEpoch"] {
            if r.below(3) == 0 { p.insert(k.into(), vals(&mut r)); }
        }
        let params = if r.below(5) == 0 { json!([vals(&mut r), vals(&mut r)]) } else { Value::Object(p) };
        let req: RpcRequest = serde_json::from_value(json!({ "jsonrpc": "2.0", "id": 1, "method": m, "params": params })).unwrap();
        let _ = handle_rpc_request(&node, req);
    }
}

/// Mutated transaction JSON: parse + validate never panic, and a tampered signed tx is never valid
#[test]
fn mutated_transaction_json() {
    let k = KeyPair::generate();
    let me = public_key_to_address(&k.public_key);
    let mut tx = Transaction::new_token("fuzz", me, me, TxAction::Swap { symbol: "TT".into(), sell_rjc: true, amount_in: 5, min_out: 1, deadline: 9 }, 1, 0);
    tx.sign(&k).unwrap();
    let s = serde_json::to_string(&tx).unwrap();
    let mut r = Rng(99);
    let mut parsed = 0;
    for _ in 0..4000 {
        let mut b = s.clone().into_bytes();
        for _ in 0..1 + r.below(3) {
            let p = r.below(b.len() as u64) as usize;
            b[p] = b"0123456789abcdef\"{}[],:-ex"[r.below(26) as usize];
        }
        if let Ok(t) = serde_json::from_slice::<Transaction>(&b) {
            parsed += 1;
            if t != tx {
                assert!(t.validate().is_err(), "tampered transaction accepted: {}", String::from_utf8_lossy(&b));
            }
        }
    }
    assert!(parsed > 100);
    let _ = Block::new(1, T0, rj_chain::Hash::zero(), vec![], vec![]);
}
