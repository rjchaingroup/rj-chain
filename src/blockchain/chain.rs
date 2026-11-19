use super::genesis::GenesisConfig;
use super::{Block, Record, Transaction};
use crate::consensus;
use crate::crypto::{public_key_to_address, KeyPair};
use crate::{Address, Hash, RJError, Result};
use std::collections::HashMap;

/// Wie weit ein Block-Zeitstempel in der Zukunft liegen darf (Sekunden)
pub const MAX_FUTURE_DRIFT: i64 = 120;
pub const MAX_TXS_PER_BLOCK: usize = 2000;
pub const MAX_RECORDS_PER_BLOCK: usize = 2000;

/// Fundstelle eines Eintrags: (Blockhöhe, Index im Block)
pub type Location = (u64, usize);

pub struct Blockchain {
    pub blocks: Vec<Block>,
    pub balances: HashMap<Address, u64>,
    pub nonces: HashMap<Address, u64>,
    pub genesis: GenesisConfig,
    pub tx_index: HashMap<Hash, Location>,
    pub record_index: HashMap<Hash, Location>,
}

impl Blockchain {
    /// Neue Kette aus der Genesis-Konfiguration
    pub fn from_genesis(cfg: GenesisConfig) -> Result<Self> {
        if cfg.authorities.is_empty() {
            return Err(RJError::ConsensusError("Genesis needs at least one authority".into()));
        }
        let mut balances = HashMap::new();
        let mut total: u64 = 0;
        for a in &cfg.allocations {
            total = total.checked_add(a.amount).ok_or_else(|| RJError::InvalidBlock("Genesis supply overflow".into()))?;
            let e = balances.entry(a.address).or_insert(0u64);
            *e += a.amount;
        }
        let genesis = Block::genesis(&cfg);
        Ok(Blockchain {
            blocks: vec![genesis],
            balances,
            nonces: HashMap::new(),
            genesis: cfg,
            tx_index: HashMap::new(),
            record_index: HashMap::new(),
        })
    }

    /// Kette aus gespeicherten Blöcken (ab Höhe 1) neu aufbauen – jeder Block wird vollständig geprüft
    pub fn replay(cfg: GenesisConfig, blocks: Vec<Block>) -> Result<Self> {
        let mut chain = Blockchain::from_genesis(cfg)?;
        for b in blocks {
            chain.apply_block(b, false)?;
        }
        Ok(chain)
    }

    pub fn latest_block(&self) -> &Block {
        self.blocks.last().unwrap()
    }
    pub fn height(&self) -> u64 {
        self.latest_block().height
    }
    pub fn get_balance(&self, address: &Address) -> u64 {
        *self.balances.get(address).unwrap_or(&0)
    }
    pub fn get_nonce(&self, address: &Address) -> u64 {
        *self.nonces.get(address).unwrap_or(&0)
    }
    pub fn total_supply(&self) -> u64 {
        self.balances.values().sum()
    }
    pub fn get_record(&self, h: &Hash) -> Option<(&Block, &Record)> {
        let (bh, i) = *self.record_index.get(h)?;
        let b = &self.blocks[bh as usize];
        Some((b, &b.records[i]))
    }
    pub fn get_transaction(&self, h: &Hash) -> Option<(&Block, &Transaction)> {
        let (bh, i) = *self.tx_index.get(h)?;
        let b = &self.blocks[bh as usize];
        Some((b, &b.transactions[i]))
    }

    /// Wendet Transaktionen der Reihe nach auf einen Zustand an (für Prüfung und Auswahl).
    /// Gibt die neuen Guthaben/Nonces zurück, ohne die Kette zu verändern.
    fn simulate(&self, txs: &[Transaction], producer_addr: &Address) -> Result<(HashMap<Address, u64>, HashMap<Address, u64>)> {
        let mut balances = self.balances.clone();
        let mut nonces = self.nonces.clone();
        for tx in txs {
            Self::apply_tx(&self.genesis, &mut balances, &mut nonces, tx, producer_addr)?;
        }
        Ok((balances, nonces))
    }

    fn apply_tx(g: &GenesisConfig, balances: &mut HashMap<Address, u64>, nonces: &mut HashMap<Address, u64>, tx: &Transaction, producer_addr: &Address) -> Result<()> {
        if tx.chain_id != g.chain_id {
            return Err(RJError::InvalidTransaction(format!("Wrong chain id: expected {}, got {}", g.chain_id, tx.chain_id)));
        }
        if tx.fee < g.min_fee {
            return Err(RJError::InvalidTransaction(format!("Fee below minimum ({})", g.min_fee)));
        }
        let expected = *nonces.get(&tx.from).unwrap_or(&0);
        if tx.nonce != expected {
            return Err(RJError::InvalidTransaction(format!("Invalid nonce: expected {}, got {}", expected, tx.nonce)));
        }
        let cost = tx.total_cost()?;
        let bal = *balances.get(&tx.from).unwrap_or(&0);
        if bal < cost {
            return Err(RJError::InvalidTransaction("Insufficient balance".into()));
        }
        balances.insert(tx.from, bal - cost);
        let to_bal = balances.get(&tx.to).copied().unwrap_or(0);
        balances.insert(tx.to, to_bal.checked_add(tx.amount).ok_or_else(|| RJError::InvalidTransaction("Balance overflow".into()))?);
        if tx.fee > 0 {
            let p = balances.get(producer_addr).copied().unwrap_or(0);
            balances.insert(*producer_addr, p.checked_add(tx.fee).ok_or_else(|| RJError::InvalidTransaction("Balance overflow".into()))?);
        }
        nonces.insert(tx.from, expected + 1);
        Ok(())
    }

    /// Vollständige Prüfung eines neuen Blocks; bei Erfolg wird er angehängt (alles oder nichts)
    pub fn apply_block(&mut self, block: Block, check_clock: bool) -> Result<()> {
        let prev = self.latest_block();
        if block.height != prev.height + 1 {
            return Err(RJError::InvalidBlock(format!("Wrong height: expected {}, got {}", prev.height + 1, block.height)));
        }
        if block.previous_hash != prev.hash {
            return Err(RJError::InvalidBlock("Previous hash does not match".into()));
        }
        if block.timestamp < prev.timestamp {
            return Err(RJError::InvalidBlock("Timestamp before previous block".into()));
        }
        // Slot-Regel: pro Slot höchstens ein Block, und nur vom Validator, dem der Slot gehört
        if block.height > 1 && self.genesis.slot(block.timestamp) <= self.genesis.slot(prev.timestamp) {
            return Err(RJError::InvalidBlock("Slot already used".into()));
        }
        if self.genesis.producer_for(block.timestamp).0 != block.producer {
            return Err(RJError::ConsensusError("Not this validator's slot".into()));
        }
        if check_clock && block.timestamp > chrono::Utc::now().timestamp() + MAX_FUTURE_DRIFT {
            return Err(RJError::InvalidBlock("Timestamp too far in the future".into()));
        }
        if block.transactions.len() > MAX_TXS_PER_BLOCK || block.records.len() > MAX_RECORDS_PER_BLOCK {
            return Err(RJError::InvalidBlock("Too many entries in block".into()));
        }
        block.validate_structure()?;
        consensus::verify_block(&block, &self.genesis)?;

        // Records: Schreibrecht und keine Duplikate (auch nicht innerhalb des Blocks)
        let mut seen_rec = std::collections::HashSet::new();
        for r in &block.records {
            if !self.genesis.may_write_records(&r.public_key) {
                return Err(RJError::InvalidRecord("Key not allowed to write records".into()));
            }
            let h = r.hash();
            if self.record_index.contains_key(&h) || !seen_rec.insert(h) {
                return Err(RJError::InvalidRecord("Duplicate record".into()));
            }
        }
        // Transaktionen: nacheinander anwenden -> kein doppeltes Ausgeben im selben Block
        let mut seen_tx = std::collections::HashSet::new();
        for tx in &block.transactions {
            let h = tx.hash();
            if self.tx_index.contains_key(&h) || !seen_tx.insert(h) {
                return Err(RJError::InvalidTransaction("Duplicate transaction".into()));
            }
        }
        let producer_addr = public_key_to_address(&block.producer);
        let (balances, nonces) = self.simulate(&block.transactions, &producer_addr)?;

        // Übernehmen
        self.balances = balances;
        self.nonces = nonces;
        for (i, tx) in block.transactions.iter().enumerate() {
            self.tx_index.insert(tx.hash(), (block.height, i));
        }
        for (i, r) in block.records.iter().enumerate() {
            self.record_index.insert(r.hash(), (block.height, i));
        }
        self.blocks.push(block);
        Ok(())
    }

    /// Wählt aus Kandidaten die Transaktionen, die nacheinander gültig sind (ungültige werden übersprungen)
    pub fn select_valid_transactions(&self, candidates: &[Transaction], producer_addr: &Address) -> Vec<Transaction> {
        let mut balances = self.balances.clone();
        let mut nonces = self.nonces.clone();
        let mut out = Vec::new();
        let mut sorted: Vec<&Transaction> = candidates.iter().collect();
        sorted.sort_by(|a, b| a.from.cmp(&b.from).then(a.nonce.cmp(&b.nonce)));
        for tx in sorted {
            if out.len() >= MAX_TXS_PER_BLOCK || self.tx_index.contains_key(&tx.hash()) {
                continue;
            }
            let (mut b2, mut n2) = (balances.clone(), nonces.clone());
            if tx.validate().is_ok() && Self::apply_tx(&self.genesis, &mut b2, &mut n2, tx, producer_addr).is_ok() {
                balances = b2;
                nonces = n2;
                out.push(tx.clone());
            }
        }
        out
    }

    /// Baut einen signierten Block (ohne ihn anzuhängen)
    pub fn build_block(&self, keypair: &KeyPair, transactions: Vec<Transaction>, records: Vec<Record>, timestamp: i64) -> Result<Block> {
        let prev = self.latest_block();
        let ts = timestamp.max(prev.timestamp);
        let mut block = Block::new(prev.height + 1, ts, prev.hash, transactions, records);
        consensus::sign_block(&mut block, keypair)?;
        Ok(block)
    }

    /// Prüft die gesamte Kette erneut von Genesis an
    pub fn verify_all(&self) -> Result<u64> {
        let rebuilt = Blockchain::replay(self.genesis.clone(), self.blocks[1..].to_vec())?;
        if rebuilt.latest_block().hash != self.latest_block().hash {
            return Err(RJError::ConsensusError("Replay produced a different head".into()));
        }
        Ok(rebuilt.height())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::genesis::{Allocation, PubKey};

    struct Setup {
        chain: Blockchain,
        auth: KeyPair,
        alice: KeyPair,
    }

    fn setup() -> Setup {
        let auth = KeyPair::generate();
        let alice = KeyPair::generate();
        let cfg = GenesisConfig {
            decimals: 8, block_time: 1, min_fee: 0,
            chain_id: "test".into(),
            timestamp: 1_700_000_000,
            authorities: vec![PubKey(auth.public_key.clone())],
            record_writers: vec![],
            allocations: vec![Allocation { address: public_key_to_address(&alice.public_key), amount: 1000 }],
            message: "test".into(),
        };
        Setup { chain: Blockchain::from_genesis(cfg).unwrap(), auth, alice }
    }

    fn tx(kp: &KeyPair, to: Address, amount: u64, fee: u64, nonce: u64) -> Transaction {
        let mut t = Transaction::new("test", public_key_to_address(&kp.public_key), to, amount, fee, nonce);
        t.sign(kp).unwrap();
        t
    }

    fn produce(s: &mut Setup, txs: Vec<Transaction>, recs: Vec<Record>) -> Result<()> {
        let b = s.chain.build_block(&s.auth, txs, recs, s.chain.latest_block().timestamp + 1)?;
        s.chain.apply_block(b, true)
    }

    #[test]
    fn test_genesis_deterministic() {
        let s = setup();
        let again = Blockchain::from_genesis(s.chain.genesis.clone()).unwrap();
        assert_eq!(s.chain.latest_block().hash, again.latest_block().hash);
        assert_eq!(s.chain.total_supply(), 1000);
    }

    #[test]
    fn test_transfer_and_fee_to_producer() {
        let mut s = setup();
        let bob = [7u8; 32];
        let t = tx(&s.alice, bob, 100, 2, 0);
        produce(&mut s, vec![t], vec![]).unwrap();
        assert_eq!(s.chain.get_balance(&public_key_to_address(&s.alice.public_key)), 898);
        assert_eq!(s.chain.get_balance(&bob), 100);
        assert_eq!(s.chain.get_balance(&public_key_to_address(&s.auth.public_key)), 2);
        assert_eq!(s.chain.total_supply(), 1000, "supply must stay constant");
    }

    #[test]
    fn test_double_spend_in_same_block_rejected() {
        let mut s = setup();
        let a = tx(&s.alice, [7u8; 32], 900, 0, 0);
        let b = tx(&s.alice, [8u8; 32], 900, 0, 1);
        assert!(produce(&mut s, vec![a.clone(), b.clone()], vec![]).is_err());
        // gleiche Nonce zweimal
        let c = tx(&s.alice, [8u8; 32], 50, 0, 0);
        assert!(produce(&mut s, vec![a.clone(), c], vec![]).is_err());
        assert_eq!(s.chain.height(), 0, "failed block must not change state");
        assert_eq!(s.chain.total_supply(), 1000);
        // Auswahl lässt nur die gültige zu
        let sel = s.chain.select_valid_transactions(&[a, b], &[0u8; 32]);
        assert_eq!(sel.len(), 1);
    }

    #[test]
    fn test_replay_of_transaction_rejected() {
        let mut s = setup();
        let a = tx(&s.alice, [7u8; 32], 10, 0, 0);
        produce(&mut s, vec![a.clone()], vec![]).unwrap();
        assert!(produce(&mut s, vec![a], vec![]).is_err());
    }

    #[test]
    fn test_block_from_non_authority_rejected() {
        let mut s = setup();
        let intruder = KeyPair::generate();
        let b = s.chain.build_block(&intruder, vec![], vec![], s.chain.latest_block().timestamp + 1).unwrap();
        assert!(s.chain.apply_block(b, true).is_err());
    }

    #[test]
    fn test_tampered_block_rejected() {
        let mut s = setup();
        let mut b = s.chain.build_block(&s.auth, vec![], vec![], s.chain.latest_block().timestamp + 1).unwrap();
        b.timestamp += 5; // Hash stimmt nicht mehr
        assert!(s.chain.apply_block(b.clone(), true).is_err());
        b.hash = b.calculate_hash(); // Hash passt, Signatur nicht
        assert!(s.chain.apply_block(b, true).is_err());
    }

    #[test]
    fn test_records_and_permissions() {
        let mut s = setup();
        let mut r = Record::new("signal", r#"{"symbol":"BTCUSDT","side":"LONG"}"#);
        r.sign(&s.auth).unwrap();
        let h = r.hash();
        produce(&mut s, vec![], vec![r.clone()]).unwrap();
        assert!(s.chain.get_record(&h).is_some());
        // doppelt -> abgelehnt
        assert!(produce(&mut s, vec![], vec![r]).is_err());
        // fremder Schlüssel darf keine Records schreiben
        let mut r2 = Record::new("signal", "{}");
        r2.sign(&s.alice).unwrap();
        assert!(produce(&mut s, vec![], vec![r2]).is_err());
    }

    #[test]
    fn test_replay_and_verify_all() {
        let mut s = setup();
        let t = tx(&s.alice, [7u8; 32], 10, 1, 0);
        produce(&mut s, vec![t], vec![]).unwrap();
        let mut r = Record::new("note", "hello");
        r.sign(&s.auth).unwrap();
        produce(&mut s, vec![], vec![r]).unwrap();
        assert_eq!(s.chain.verify_all().unwrap(), 2);
        let rebuilt = Blockchain::replay(s.chain.genesis.clone(), s.chain.blocks[1..].to_vec()).unwrap();
        assert_eq!(rebuilt.get_balance(&[7u8; 32]), 10);
        // manipulierte Historie -> Replay schlägt fehl
        let mut blocks = s.chain.blocks[1..].to_vec();
        blocks[0].transactions[0].amount = 999;
        assert!(Blockchain::replay(s.chain.genesis.clone(), blocks).is_err());
    }

    #[test]
    fn test_slots_with_multiple_validators() {
        let (a, b) = (KeyPair::generate(), KeyPair::generate());
        let cfg = GenesisConfig {
            decimals: 8, block_time: 5, min_fee: 0,
            chain_id: "multi".into(),
            timestamp: 1_700_000_000,
            authorities: vec![PubKey(a.public_key.clone()), PubKey(b.public_key.clone())],
            record_writers: vec![],
            allocations: vec![],
            message: String::new(),
        };
        let mut c = Blockchain::from_genesis(cfg).unwrap();
        // Slot 340000001 (ungerade) gehört b, 340000002 (gerade) gehört a
        let t_b = 1_700_000_005;
        assert!(c.apply_block(c.build_block(&a, vec![], vec![], t_b).unwrap(), false).is_err(), "falscher Validator");
        c.apply_block(c.build_block(&b, vec![], vec![], t_b).unwrap(), false).unwrap();
        // gleicher Slot nochmal -> abgelehnt, auch vom richtigen Validator
        let t_same = t_b + 4;
        assert!(c.apply_block(c.build_block(&b, vec![], vec![], t_same).unwrap(), false).is_err(), "Slot doppelt");
        c.apply_block(c.build_block(&a, vec![], vec![], t_b + 5).unwrap(), false).unwrap();
        assert_eq!(c.height(), 2);
    }

    #[test]
    fn test_wrong_chain_id_and_min_fee() {
        let mut s = setup();
        s.chain.genesis.min_fee = 5;
        let mut other = Transaction::new("other-net", public_key_to_address(&s.alice.public_key), [7u8; 32], 10, 5, 0);
        other.sign(&s.alice).unwrap();
        assert!(produce(&mut s, vec![other], vec![]).is_err(), "andere Kette");
        let cheap = tx(&s.alice, [7u8; 32], 10, 4, 0);
        assert!(produce(&mut s, vec![cheap], vec![]).is_err(), "Gebühr zu niedrig");
        let ok = tx(&s.alice, [7u8; 32], 10, 5, 0);
        produce(&mut s, vec![ok], vec![]).unwrap();
    }
}
