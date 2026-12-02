//! RJ Chain benchmark tool.
//!   cargo run --release --example bench -- micro
//!   cargo run --release --example bench -- keys N keys.json
//!   cargo run --release --example bench -- txs keys.json CHAIN_ID PER_SENDER out.jsonl
use rj_chain::blockchain::{Allocation, Blockchain, GenesisConfig, PubKey, Transaction};
use rj_chain::crypto::{address_to_string, public_key_to_address, verify_signature, KeyPair};
use std::time::Instant;

fn threads() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4)
}

fn micro() {
    let kp = KeyPair::generate();
    let data = vec![7u8; 200];
    let n = 2000;
    let t = Instant::now();
    let mut sig = Vec::new();
    for _ in 0..n {
        sig = kp.sign(&data).unwrap();
    }
    let sign_s = n as f64 / t.elapsed().as_secs_f64();
    let t = Instant::now();
    for _ in 0..n {
        assert!(verify_signature(&data, &sig, &kp.public_key).unwrap());
    }
    let verify_s = n as f64 / t.elapsed().as_secs_f64();
    println!("ML-DSA-44, 1 core: sign {:.0}/s, verify {:.0}/s ({} cores available)", sign_s, verify_s, threads());

    // block with N transfers from N funded senders
    let auth = KeyPair::generate();
    let senders: Vec<KeyPair> = (0..2000).map(|_| KeyPair::generate()).collect();
    let cfg = GenesisConfig {
        decimals: 8, block_time: 1, min_fee: 1, token_create_fee: 100, staking: None, vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false, chain_id: "bench".into(), timestamp: 1,
        authorities: vec![PubKey(auth.public_key.clone())], record_writers: vec![],
        allocations: senders.iter().map(|k| Allocation { address: public_key_to_address(&k.public_key), amount: 1_000_000 }).collect(),
        message: String::new(),
    };
    let chain = Blockchain::from_genesis(cfg.clone()).unwrap();
    let txs: Vec<Transaction> = senders.iter().map(|k| {
        let mut t = Transaction::new("bench", public_key_to_address(&k.public_key), [9u8; 32], 10, 1, 0);
        t.sign(k).unwrap();
        t
    }).collect();
    let json = serde_json::to_vec(&txs[0]).unwrap().len();
    let bin = bincode::serialize(&txs[0]).unwrap().len();
    println!("transfer size: {} bytes (binary), {} bytes (JSON over RPC)", bin, json);
    for &n in &[100usize, 500, 2000] {
        let block = chain.build_block(&auth, txs[..n].to_vec(), vec![], chrono::Utc::now().timestamp()).unwrap();
        let size = serde_json::to_vec(&block).unwrap().len();
        let mut c2 = Blockchain::from_genesis(cfg.clone()).unwrap();
        let t = Instant::now();
        c2.apply_block(block, false).unwrap();
        let ms = t.elapsed().as_secs_f64() * 1000.0;
        println!("block with {:>4} tx: verify+apply {:>7.1} ms  ({:.0} tx/s on 1 core), size {:.2} MB", n, ms, n as f64 / (ms / 1000.0), size as f64 / 1e6);
    }
}

fn keys(n: usize, out: &str) {
    let ks: Vec<KeyPair> = (0..n).map(|_| KeyPair::generate()).collect();
    let addrs: Vec<String> = ks.iter().map(|k| address_to_string(&public_key_to_address(&k.public_key))).collect();
    std::fs::write(out, serde_json::to_string(&ks).unwrap()).unwrap();
    std::fs::write(format!("{}.addrs", out), addrs.join("\n")).unwrap();
    println!("{} keys -> {}", n, out);
}

fn txs(keyfile: &str, chain_id: &str, per: u64, out: &str) {
    let ks: Vec<KeyPair> = serde_json::from_str(&std::fs::read_to_string(keyfile).unwrap()).unwrap();
    let chunks: Vec<Vec<KeyPair>> = ks.chunks(ks.len().div_ceil(threads())).map(|c| c.to_vec()).collect();
    let t = Instant::now();
    let handles: Vec<_> = chunks.into_iter().map(|c| {
        let chain_id = chain_id.to_string();
        std::thread::spawn(move || {
            let mut lines = Vec::new();
            for k in &c {
                let from = public_key_to_address(&k.public_key);
                for nonce in 0..per {
                    let mut t = Transaction::new(&chain_id, from, [9u8; 32], 1000, 1000, nonce);
                    t.sign(k).unwrap();
                    lines.push(serde_json::to_string(&t).unwrap());
                }
            }
            lines
        })
    }).collect();
    let all: Vec<String> = handles.into_iter().flat_map(|h| h.join().unwrap()).collect();
    std::fs::write(out, all.join("\n")).unwrap();
    println!("{} signed tx in {:.1} s -> {}", all.len(), t.elapsed().as_secs_f64(), out);
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(|s| s.as_str()) {
        Some("micro") => micro(),
        Some("keys") => keys(a[2].parse().unwrap(), &a[3]),
        Some("txs") => txs(&a[2], &a[3], a[4].parse().unwrap(), &a[5]),
        _ => eprintln!("usage: bench micro | keys N FILE | txs KEYS CHAIN_ID PER_SENDER OUT"),
    }
}
