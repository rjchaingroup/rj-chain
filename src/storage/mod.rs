//! Dauerhafte Speicherung in einem Datenordner:
//!   genesis.json   – Genesis-Konfiguration
//!   node_key.json  – ML-DSA-Schlüssel des Nodes (Rechte 600)
//!   blocks.jsonl   – ein Block pro Zeile ab Höhe 1 (nur anhängen, mit fsync)
use crate::blockchain::{Block, GenesisConfig};
use crate::crypto::KeyPair;
use crate::{RJError, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

pub struct Store {
    dir: PathBuf,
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
        File::create(self.p("blocks.jsonl")).map_err(serr)?;
        Ok(())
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

    /// Lädt alle Blöcke. Eine unvollständige letzte Zeile (Absturz beim Schreiben) wird gemeldet und ignoriert.
    pub fn load_blocks(&self) -> Result<(Vec<Block>, bool)> {
        let path = self.p("blocks.jsonl");
        if !path.exists() {
            return Ok((vec![], false));
        }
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

    /// Schreibt die Blockdatei ohne unvollständige letzte Zeile neu (nur nach erfolgreicher Prüfung aufrufen)
    pub fn repair_tail(&self, blocks: &[Block]) -> Result<()> {
        let tmp = self.p("blocks.jsonl.tmp");
        {
            let mut oo = OpenOptions::new();
            oo.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                oo.mode(0o600);
            }
            let mut f = oo.open(&tmp).map_err(serr)?;
            for b in blocks {
                let mut line = serde_json::to_string(b).map_err(serr)?;
                line.push('\n');
                f.write_all(line.as_bytes()).map_err(serr)?;
            }
            f.sync_all().map_err(serr)?;
        }
        fs::rename(&tmp, self.p("blocks.jsonl")).map_err(serr)
    }

    pub fn append_block(&self, block: &Block) -> Result<()> {
        let mut line = serde_json::to_string(block).map_err(serr)?;
        line.push('\n');
        let mut f = OpenOptions::new().append(true).create(true).open(self.p("blocks.jsonl")).map_err(serr)?;
        f.write_all(line.as_bytes()).map_err(serr)?;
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
            decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 1000, chain_id: "t".into(), timestamp: 1, authorities: vec![PubKey(key.public_key.clone())], record_writers: vec![], allocations: vec![], message: String::new() };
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

        // halb geschriebene letzte Zeile wird erkannt
        let mut f = OpenOptions::new().append(true).open(dir.join("blocks.jsonl")).unwrap();
        f.write_all(b"{\"height\":4,").unwrap();
        let (blocks, truncated) = store.load_blocks().unwrap();
        assert!(truncated);
        assert_eq!(blocks.len(), 3);
        store.repair_tail(&blocks).unwrap();
        assert!(!store.load_blocks().unwrap().1);
        fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn test_key_permissions_enforced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir("perm");
        let key = KeyPair::generate();
        let cfg = GenesisConfig {
            decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 1000, chain_id: "t".into(), timestamp: 1, authorities: vec![PubKey(key.public_key.clone())], record_writers: vec![], allocations: vec![], message: String::new() };
        let store = Store::open(&dir);
        store.init(&cfg, &key).unwrap();
        assert!(store.load_key().is_ok());
        fs::set_permissions(dir.join("node_key.json"), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(store.load_key().is_err());
        fs::remove_dir_all(&dir).ok();
    }
}
