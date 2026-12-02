//! Dauerhafte Speicherung in einem Datenordner:
//!   genesis.json   – Genesis-Konfiguration
//!   node_key.json  – ML-DSA-Schlüssel des Nodes (Rechte 600)
//!   blocks.bin     – Blöcke ab Höhe 1, binär: je [u32 Länge LE][bincode] (nur anhängen, mit fsync)
//!   blocks.jsonl   – altes Format (ein JSON-Block pro Zeile); wird beim Start gelesen und
//!                    nach erfolgreicher Prüfung nach blocks.bin umgeschrieben (→ blocks.jsonl.migrated)
use crate::blockchain::{Block, GenesisConfig, Record, Transaction, TxAction};
use crate::crypto::KeyPair;
use crate::{RJError, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

pub struct Store {
    dir: PathBuf,
}

const BIN: &str = "blocks.bin";
const LEGACY: &str = "blocks.jsonl";

/// Storage mirror of the block types: every field always present and no internally tagged enum,
/// so bincode can read it back (Transaction omits `action` for transfers and TxAction is tagged –
/// both fine for JSON, not for bincode). Half the size of JSON and much faster to write.
mod bin {
    use super::*;
    use crate::{Address, Hash};
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize)]
    enum BinAction {
        Transfer,
        TokenCreate { symbol: String, name: String, decimals: u8, supply: u64, mintable: bool },
        TokenTransfer { symbol: String, amount: u64 },
        TokenMint { symbol: String, amount: u64 },
        TokenBurn { symbol: String, amount: u64 },
        // new variants only at the end (bincode stores the variant index)
        HtlcLock { asset: String, amount: u64, hashlock: Vec<u8>, timelock: i64 },
        HtlcClaim { id: Hash, preimage: Vec<u8> },
        HtlcRefund { id: Hash },
        /// every action since testnet-3, as its JSON (keeps this mirror small and future-proof)
        Json(String),
    }
    #[derive(Serialize, Deserialize)]
    struct BinTx {
        chain_id: String, from: Address, to: Address, amount: u64, fee: u64, nonce: u64, timestamp: i64,
        signature: Vec<u8>, public_key: Vec<u8>, action: BinAction,
    }
    #[derive(Serialize, Deserialize)]
    struct BinRecord { kind: String, payload: String, timestamp: i64, public_key: Vec<u8>, signature: Vec<u8> }
    #[derive(Serialize, Deserialize)]
    struct BinBlock {
        height: u64, timestamp: i64, previous_hash: Hash, transactions_root: Hash, records_root: Hash,
        transactions: Vec<BinTx>, records: Vec<BinRecord>, producer: Vec<u8>, hash: Hash, signature: Vec<u8>,
    }

    fn tx_to(t: &Transaction) -> BinTx {
        let action = match &t.action {
            TxAction::Transfer => BinAction::Transfer,
            TxAction::TokenCreate { symbol, name, decimals, supply, mintable } => BinAction::TokenCreate { symbol: symbol.clone(), name: name.clone(), decimals: *decimals, supply: *supply, mintable: *mintable },
            TxAction::TokenTransfer { symbol, amount } => BinAction::TokenTransfer { symbol: symbol.clone(), amount: *amount },
            TxAction::TokenMint { symbol, amount } => BinAction::TokenMint { symbol: symbol.clone(), amount: *amount },
            TxAction::TokenBurn { symbol, amount } => BinAction::TokenBurn { symbol: symbol.clone(), amount: *amount },
            TxAction::HtlcLock { asset, amount, hashlock, timelock } => BinAction::HtlcLock { asset: asset.clone(), amount: *amount, hashlock: hashlock.clone(), timelock: *timelock },
            TxAction::HtlcClaim { id, preimage } => BinAction::HtlcClaim { id: *id, preimage: preimage.clone() },
            TxAction::HtlcRefund { id } => BinAction::HtlcRefund { id: *id },
            a => BinAction::Json(serde_json::to_string(a).expect("action to JSON")),
        };
        BinTx { chain_id: t.chain_id.clone(), from: t.from, to: t.to, amount: t.amount, fee: t.fee, nonce: t.nonce, timestamp: t.timestamp,
            signature: t.signature.clone(), public_key: t.public_key.clone(), action }
    }
    fn tx_from(b: BinTx) -> Result<Transaction> {
        let action = match b.action {
            BinAction::Transfer => TxAction::Transfer,
            BinAction::TokenCreate { symbol, name, decimals, supply, mintable } => TxAction::TokenCreate { symbol, name, decimals, supply, mintable },
            BinAction::TokenTransfer { symbol, amount } => TxAction::TokenTransfer { symbol, amount },
            BinAction::TokenMint { symbol, amount } => TxAction::TokenMint { symbol, amount },
            BinAction::TokenBurn { symbol, amount } => TxAction::TokenBurn { symbol, amount },
            BinAction::HtlcLock { asset, amount, hashlock, timelock } => TxAction::HtlcLock { asset, amount, hashlock, timelock },
            BinAction::HtlcClaim { id, preimage } => TxAction::HtlcClaim { id, preimage },
            BinAction::HtlcRefund { id } => TxAction::HtlcRefund { id },
            BinAction::Json(j) => {
                let a: TxAction = serde_json::from_str(&j).map_err(serr)?;
                if !a.is_ext() {
                    return Err(RJError::StorageError("JSON action must be a testnet-3 action".into()));
                }
                a
            }
        };
        Ok(Transaction { chain_id: b.chain_id, from: b.from, to: b.to, amount: b.amount, fee: b.fee, nonce: b.nonce, timestamp: b.timestamp,
            signature: b.signature, public_key: b.public_key, action })
    }

    pub fn encode(b: &Block) -> Result<Vec<u8>> {
        if b.genesis.is_some() {
            return Err(RJError::StorageError("genesis block is not stored in blocks.bin".into()));
        }
        let bb = BinBlock {
            height: b.height, timestamp: b.timestamp, previous_hash: b.previous_hash, transactions_root: b.transactions_root, records_root: b.records_root,
            transactions: b.transactions.iter().map(tx_to).collect(),
            records: b.records.iter().map(|r| BinRecord { kind: r.kind.clone(), payload: r.payload.clone(), timestamp: r.timestamp, public_key: r.public_key.clone(), signature: r.signature.clone() }).collect(),
            producer: b.producer.clone(), hash: b.hash, signature: b.signature.clone(),
        };
        let mut data = bincode::serialize(&bb).map_err(serr)?;
        // trailer – blocks without the optional fields keep the old byte format:
        //   0 bytes   nothing
        //   64 bytes  RANDAO reveal
        //   129 bytes flags (bit 0 reveal, bit 1 state root) ‖ reveal or zeros ‖ state root
        match (&b.randao_reveal, &b.state_root) {
            (None, None) => {}
            (Some(r), None) => data.extend_from_slice(r.as_bytes()),
            (r, Some(sr)) => {
                data.push(if r.is_some() { 3 } else { 2 });
                data.extend_from_slice(r.unwrap_or_else(Hash::zero).as_bytes());
                data.extend_from_slice(sr.as_bytes());
            }
        }
        let mut out = Vec::with_capacity(data.len() + 4);
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&data);
        Ok(out)
    }
    pub fn decode(data: &[u8]) -> Result<Block> {
        let bb: BinBlock = bincode::deserialize(data).map_err(serr)?;
        let used = bincode::serialized_size(&bb).map_err(serr)? as usize;
        let h64 = |b: &[u8]| {
            let mut a = [0u8; 64];
            a.copy_from_slice(b);
            Hash::new(a)
        };
        let t = &data[used.min(data.len())..];
        let (randao_reveal, state_root) = match t.len() {
            _ if used > data.len() => return Err(RJError::StorageError("invalid block frame length".into())),
            0 => (None, None),
            64 => (Some(h64(t)), None),
            129 if t[0] == 2 && t[1..65].iter().all(|x| *x == 0) => (None, Some(h64(&t[65..]))),
            129 if t[0] == 3 => (Some(h64(&t[1..65])), Some(h64(&t[65..]))),
            _ => return Err(RJError::StorageError("invalid block frame length".into())),
        };
        Ok(Block {
            height: bb.height, timestamp: bb.timestamp, previous_hash: bb.previous_hash, transactions_root: bb.transactions_root, records_root: bb.records_root,
            transactions: bb.transactions.into_iter().map(tx_from).collect::<Result<Vec<_>>>()?,
            records: bb.records.into_iter().map(|r| Record { kind: r.kind, payload: r.payload, timestamp: r.timestamp, public_key: r.public_key, signature: r.signature }).collect(),
            genesis: None, producer: bb.producer, hash: bb.hash, signature: bb.signature, randao_reveal, state_root,
        })
    }
}

/// Wire format for blocks between nodes (same as blocks.bin): [u32 length LE][bincode] per block
pub fn encode_blocks(blocks: &[Block]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for b in blocks {
        out.extend(bin::encode(b)?);
    }
    Ok(out)
}
/// Reverse of encode_blocks; at most `max` blocks, every frame must be complete
pub fn decode_blocks(mut data: &[u8], max: usize) -> Result<Vec<Block>> {
    let mut v = Vec::new();
    while !data.is_empty() {
        if v.len() >= max {
            return Err(RJError::StorageError(format!("more than {} blocks", max)));
        }
        if data.len() < 4 {
            return Err(RJError::StorageError("truncated block frame".into()));
        }
        let n = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
        if data.len() < 4 + n {
            return Err(RJError::StorageError("truncated block frame".into()));
        }
        v.push(bin::decode(&data[4..4 + n])?);
        data = &data[4 + n..];
    }
    Ok(v)
}

#[cfg(test)]
pub fn encode_for_test(b: &Block) -> Result<Vec<u8>> {
    bin::encode(b)
}
#[cfg(test)]
pub fn decode_for_test(d: &[u8]) -> Result<Block> {
    bin::decode(d)
}

fn serr<E: std::fmt::Display>(e: E) -> RJError {
    RJError::StorageError(e.to_string())
}

#[cfg(unix)]
fn write_private(path: &Path, data: &str) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(serr)?;
    f.write_all(data.as_bytes()).map_err(serr)?;
    f.sync_all().map_err(serr)
}
#[cfg(not(unix))]
fn write_private(path: &Path, data: &str) -> Result<()> {
    let mut f = OpenOptions::new().write(true).create_new(true).open(path).map_err(serr)?;
    f.write_all(data.as_bytes()).map_err(serr)?;
    f.sync_all().map_err(serr)
}

impl Store {
    pub fn open(dir: impl Into<PathBuf>) -> Self {
        Store { dir: dir.into() }
    }
    pub fn dir(&self) -> &Path {
        &self.dir
    }
    fn p(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
    /// Writes a small file atomically (temp file + fsync + rename)
    pub fn write_small(&self, name: &str, data: &str) -> Result<()> {
        let tmp = self.p(&format!("{}.tmp", name));
        {
            let mut f = File::create(&tmp).map_err(serr)?;
            f.write_all(data.as_bytes()).map_err(serr)?;
            f.sync_all().map_err(serr)?;
        }
        fs::rename(&tmp, self.p(name)).map_err(serr)
    }
    pub fn is_initialized(&self) -> bool {
        self.p("genesis.json").exists()
    }

    /// Legt Datenordner, Genesis und Node-Schlüssel an (überschreibt nie etwas)
    pub fn init(&self, genesis: &GenesisConfig, key: &KeyPair) -> Result<()> {
        if self.is_initialized() {
            return Err(RJError::StorageError(format!("{} already initialized", self.dir.display())));
        }
        fs::create_dir_all(&self.dir).map_err(serr)?;
        write_private(&self.p("node_key.json"), &serde_json::to_string_pretty(key).map_err(serr)?)?;
        let mut g = File::create(self.p("genesis.json")).map_err(serr)?;
        g.write_all(serde_json::to_string_pretty(genesis).map_err(serr)?.as_bytes()).map_err(serr)?;
        g.sync_all().map_err(serr)?;
        File::create(self.p(BIN)).map_err(serr)?;
        Ok(())
    }

    /// Only the node key (validator key ceremony: the key never leaves this machine, only the
    /// public key is shared for the genesis)
    pub fn init_key(&self, key: &KeyPair) -> Result<()> {
        if self.p("node_key.json").exists() || self.is_initialized() {
            return Err(RJError::StorageError(format!("{} already has a key", self.dir.display())));
        }
        fs::create_dir_all(&self.dir).map_err(serr)?;
        write_private(&self.p("node_key.json"), &serde_json::to_string_pretty(key).map_err(serr)?)
    }

    /// Genesis for a folder that already holds its key (from init_key)
    pub fn init_genesis(&self, genesis: &GenesisConfig) -> Result<()> {
        if self.is_initialized() {
            return Err(RJError::StorageError(format!("{} already initialized", self.dir.display())));
        }
        let mut g = File::create(self.p("genesis.json")).map_err(serr)?;
        g.write_all(serde_json::to_string_pretty(genesis).map_err(serr)?.as_bytes()).map_err(serr)?;
        g.sync_all().map_err(serr)?;
        File::create(self.p(BIN)).map_err(serr)?;
        Ok(())
    }

    pub fn has_key(&self) -> bool {
        self.p("node_key.json").exists()
    }

    pub fn load_genesis(&self) -> Result<GenesisConfig> {
        serde_json::from_str(&fs::read_to_string(self.p("genesis.json")).map_err(serr)?).map_err(serr)
    }

    pub fn load_key(&self) -> Result<KeyPair> {
        let path = self.p("node_key.json");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).map_err(serr)?.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(RJError::StorageError(format!("{} must not be readable by others (chmod 600)", path.display())));
            }
        }
        let kp: KeyPair = serde_json::from_str(&fs::read_to_string(&path).map_err(serr)?).map_err(serr)?;
        kp.check()?;
        Ok(kp)
    }

    /// true while the data folder still uses the old JSON block file (Node::load then rewrites it)
    pub fn uses_legacy_format(&self) -> bool {
        !self.p(BIN).exists() && self.p(LEGACY).exists()
    }

    /// Lädt alle Blöcke. Ein unvollständiger letzter Eintrag (Absturz beim Schreiben) wird gemeldet und ignoriert.
    pub fn load_blocks(&self) -> Result<(Vec<Block>, bool)> {
        if self.uses_legacy_format() {
            return self.load_legacy_json();
        }
        let path = self.p(BIN);
        if !path.exists() {
            return Ok((vec![], false));
        }
        let raw = fs::read(&path).map_err(serr)?;
        let mut blocks = Vec::new();
        let mut pos = 0usize;
        while pos < raw.len() {
            if raw.len() - pos < 4 {
                return Ok((blocks, true));
            }
            let len = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
            if raw.len() - pos - 4 < len {
                return Ok((blocks, true)); // half-written last entry
            }
            let b = bin::decode(&raw[pos + 4..pos + 4 + len]).map_err(|e| RJError::StorageError(format!("blocks.bin entry {}: {}", blocks.len() + 1, e)))?;
            blocks.push(b);
            pos += 4 + len;
        }
        Ok((blocks, false))
    }

    fn load_legacy_json(&self) -> Result<(Vec<Block>, bool)> {
        let path = self.p(LEGACY);
        let raw = fs::read(&path).map_err(serr)?;
        let complete = raw.last().map_or(true, |c| *c == b'\n');
        let reader = BufReader::new(&raw[..]);
        let lines: Vec<String> = reader.lines().collect::<std::io::Result<_>>().map_err(serr)?;
        let n = lines.len();
        let mut blocks = Vec::with_capacity(n);
        let mut truncated = false;
        for (i, line) in lines.into_iter().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<Block>(&line) {
                Ok(b) => blocks.push(b),
                Err(_) if i == n - 1 && !complete => truncated = true,
                Err(e) => return Err(RJError::StorageError(format!("blocks.jsonl line {}: {}", i + 1, e))),
            }
        }
        Ok((blocks, truncated))
    }

    /// Schreibt die Blockdatei (binär) komplett neu – ohne unvollständigen letzten Eintrag bzw. als
    /// Umstellung vom alten JSON-Format (nur nach erfolgreicher Prüfung aufrufen)
    pub fn repair_tail(&self, blocks: &[Block]) -> Result<()> {
        let tmp = self.p("blocks.bin.tmp");
        {
            let mut oo = OpenOptions::new();
            oo.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                oo.mode(0o600);
            }
            let mut f = oo.open(&tmp).map_err(serr)?;
            let mut w = std::io::BufWriter::new(&mut f);
            for b in blocks {
                w.write_all(&bin::encode(b)?).map_err(serr)?;
            }
            w.flush().map_err(serr)?;
            drop(w);
            f.sync_all().map_err(serr)?;
        }
        fs::rename(&tmp, self.p(BIN)).map_err(serr)?;
        if self.p(LEGACY).exists() {
            fs::rename(self.p(LEGACY), self.p("blocks.jsonl.migrated")).map_err(serr)?;
        }
        Ok(())
    }

    pub fn append_block(&self, block: &Block) -> Result<()> {
        if self.uses_legacy_format() {
            return Err(RJError::StorageError("blocks.jsonl must be migrated first (restart the node)".into()));
        }
        let data = bin::encode(block)?;
        let mut f = OpenOptions::new().append(true).create(true).open(self.p(BIN)).map_err(serr)?;
        f.write_all(&data).map_err(serr)?;
        f.sync_data().map_err(serr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::{Blockchain, PubKey, Record};

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rjchain-test-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn test_persist_and_reload() {
        let dir = tmpdir("persist");
        let key = KeyPair::generate();
        let cfg = GenesisConfig {
            decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 1000, staking: None, vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false, chain_id: "t".into(), timestamp: 1, authorities: vec![PubKey(key.public_key.clone())], record_writers: vec![], allocations: vec![], message: String::new() };
        let store = Store::open(&dir);
        store.init(&cfg, &key).unwrap();
        assert!(store.init(&cfg, &key).is_err(), "must not overwrite");

        let mut chain = Blockchain::from_genesis(store.load_genesis().unwrap()).unwrap();
        let k2 = store.load_key().unwrap();
        for i in 0..3 {
            let mut r = Record::new("note", &format!("entry {}", i));
            r.sign(&k2).unwrap();
            let b = chain.build_block(&k2, vec![], vec![r], 10 + i).unwrap();
            store.append_block(&b).unwrap();
            chain.apply_block(b, true).unwrap();
        }
        let (blocks, truncated) = store.load_blocks().unwrap();
        assert!(!truncated);
        let reloaded = Blockchain::replay(store.load_genesis().unwrap(), blocks).unwrap();
        assert_eq!(reloaded.latest_block().hash, chain.latest_block().hash);

        // halb geschriebener letzter Eintrag wird erkannt
        let mut f = OpenOptions::new().append(true).open(dir.join("blocks.bin")).unwrap();
        f.write_all(&[200, 0, 0, 0, 1, 2, 3]).unwrap();
        let (blocks, truncated) = store.load_blocks().unwrap();
        assert!(truncated);
        assert_eq!(blocks.len(), 3);
        store.repair_tail(&blocks).unwrap();
        assert!(!store.load_blocks().unwrap().1);
        fs::remove_dir_all(&dir).ok();
    }

    /// Transfers + every token action + records survive the binary format unchanged (same hashes)
    #[test]
    fn test_binary_roundtrip_and_legacy_migration() {
        use crate::crypto::public_key_to_address;
        let dir = tmpdir("bin");
        let key = KeyPair::generate();
        let me = public_key_to_address(&key.public_key);
        let cfg = GenesisConfig {
            decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 0, staking: None, vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false, chain_id: "t".into(), timestamp: 1,
            authorities: vec![PubKey(key.public_key.clone())], record_writers: vec![],
            allocations: vec![crate::blockchain::Allocation { address: me, amount: 1_000_000 }], message: String::new() };
        let mut chain = Blockchain::from_genesis(cfg.clone()).unwrap();
        let other = [7u8; 32];
        let acts = vec![
            TxAction::Transfer,
            TxAction::TokenCreate { symbol: "TST".into(), name: "Test".into(), decimals: 2, supply: 500, mintable: true },
            TxAction::TokenTransfer { symbol: "TST".into(), amount: 5 },
            TxAction::TokenMint { symbol: "TST".into(), amount: 9 },
            TxAction::TokenBurn { symbol: "TST".into(), amount: 1 },
        ];
        let txs: Vec<Transaction> = acts.into_iter().enumerate().map(|(i, a)| {
            let mut t = if a.is_transfer() { Transaction::new("t", me, other, 10, 1, i as u64) } else {
                let to = if matches!(a, TxAction::TokenCreate { .. } | TxAction::TokenBurn { .. }) { me } else { other };
                Transaction::new_token("t", me, to, a, 1, i as u64) };
            t.sign(&key).unwrap();
            t
        }).collect();
        let mut r = Record::new("note", "{\"x\":1}");
        r.sign(&key).unwrap();
        let b = chain.build_block(&key, txs, vec![r], 10).unwrap();
        let back = bin::decode(&bin::encode(&b).unwrap()[4..]).unwrap();
        assert_eq!(serde_json::to_string(&back).unwrap(), serde_json::to_string(&b).unwrap());
        assert_eq!(back.calculate_hash(), b.hash);
        chain.apply_block(b.clone(), false).unwrap();

        // old data folder with blocks.jsonl: still readable, rewritten to blocks.bin
        let store = Store::open(&dir);
        store.init(&cfg, &key).unwrap();
        fs::remove_file(dir.join("blocks.bin")).unwrap();
        fs::write(dir.join("blocks.jsonl"), serde_json::to_string(&b).unwrap() + "\n").unwrap();
        assert!(store.uses_legacy_format());
        assert!(store.append_block(&b).is_err(), "no appending to the old format");
        let (blocks, _) = store.load_blocks().unwrap();
        store.repair_tail(&blocks).unwrap();
        assert!(!store.uses_legacy_format());
        assert!(dir.join("blocks.jsonl.migrated").exists());
        let (again, t) = store.load_blocks().unwrap();
        assert!(!t);
        assert_eq!(again[0].hash, b.hash);
        fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn test_key_permissions_enforced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir("perm");
        let key = KeyPair::generate();
        let cfg = GenesisConfig {
            decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 1000, staking: None, vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false, chain_id: "t".into(), timestamp: 1, authorities: vec![PubKey(key.public_key.clone())], record_writers: vec![], allocations: vec![], message: String::new() };
        let store = Store::open(&dir);
        store.init(&cfg, &key).unwrap();
        assert!(store.load_key().is_ok());
        fs::set_permissions(dir.join("node_key.json"), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(store.load_key().is_err());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_htlc_tx_roundtrip_binary() {
        let kp = crate::crypto::KeyPair::generate();
        let from = crate::crypto::public_key_to_address(&kp.public_key);
        let mut b = Block::new(1, 5, crate::Hash::zero(), vec![], vec![]);
        for (n, a) in [
            TxAction::HtlcLock { asset: "RJC".into(), amount: 5, hashlock: vec![9; 32], timelock: 99 },
            TxAction::HtlcClaim { id: crate::crypto::hash_sha512(b"x"), preimage: b"secret".to_vec() },
            TxAction::HtlcRefund { id: crate::crypto::hash_sha512(b"y") },
        ].into_iter().enumerate() {
            let mut t = Transaction::new_token("test", from, [2u8; 32], a, 1, n as u64);
            t.sign(&kp).unwrap();
            b.transactions.push(t);
        }
        let enc = bin::encode(&b).unwrap();
        let back = bin::decode(&enc[4..]).unwrap();
        assert_eq!(back.transactions, b.transactions);
        assert!(back.transactions.iter().all(|t| t.validate().is_ok()));
    }

}
