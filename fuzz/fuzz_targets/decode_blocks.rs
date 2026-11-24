#![no_main]
// Blocks from peers (binary sync): decoding and the stateless checks must never panic
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(blocks) = rj_chain::storage::decode_blocks(data, 20) {
        for b in blocks {
            let _ = b.validate_structure();
        }
    }
});
