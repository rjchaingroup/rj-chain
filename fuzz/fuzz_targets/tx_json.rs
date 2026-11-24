#![no_main]
// Transactions from wallets/peers (JSON): parsing and validation must never panic
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(tx) = serde_json::from_slice::<rj_chain::blockchain::Transaction>(data) {
        let _ = tx.validate();
        let _ = tx.rjc_spend();
        let _ = tx.hash();
    }
});
