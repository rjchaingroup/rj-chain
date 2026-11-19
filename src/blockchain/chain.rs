use super::genesis::GenesisConfig;
use super::{Block, Record, Transaction, TxAction};
use super::transaction::MAX_TOKEN_SUPPLY;
use crate::consensus;
use crate::crypto::{public_key_to_address, KeyPair};
use crate::{Address, Hash, RJError, Result};
use serde::Serialize;
use std::collections::HashMap;

/// Wie weit ein Block-Zeitstempel in der Zukunft liegen darf (Sekunden)
pub const MAX_FUTURE_DRIFT: i64 = 120;
pub const MAX_TXS_PER_BLOCK: usize = 2000;
pub const MAX_RECORDS_PER_BLOCK: usize = 2000;

/// Fundstelle eines Eintrags: (Blockhöhe, Index im Block)
pub type Location = (u64, usize);

/// Ein Token auf RJ Chain
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TokenInfo {
    pub symbol: String,
    pub name: String,
    pub decimals: u8,
    #[serde(with = "crate::hexaddr")]
    pub owner: Address,
    pub mintable: bool,
    /// aktuelle Gesamtmenge (Anfangsmenge + nachgeprägt − verbrannt)
    #[serde(with = "crate::u64str")]
    pub supply: u64,
    pub created_height: u64,
}

/// Veränderlicher Zustand, auf den Transaktionen angewendet werden
#[derive(Clone, Default)]
pub struct Ledger {
    pub balances: HashMap<Address, u64>,
    pub nonces: HashMap<Address, u64>,
    pub tokens: HashMap<String, TokenInfo>,
    pub token_balances: HashMap<(String, Address), u64>,
}

pub struct Blockchain {
    pub blocks: Vec<Block>,
    pub balances: HashMap<Address, u64>,
    pub nonces: HashMap<Address, u64>,
    pub tokens: HashMap<String, TokenInfo>,
    pub token_balances: HashMap<(String, Address), u64>,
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
            tokens: HashMap::new(),
            token_balances: HashMap::new(),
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
    pub fn get_token_balance(&self, symbol: &str, address: &Address) -> u64 {
        *self.token_balances.get(&(symbol.to_string(), *address)).unwrap_or(&0)
    }
    /// Alle Token-Guthaben einer Adresse (Symbol, Menge), nach Symbol sortiert
    pub fn token_balances_of(&self, address: &Address) -> Vec<(String, u64)> {
        let mut v: Vec<(String, u64)> = self.token_balances.iter()
            .filter(|((_, a), amt)| a == address && **amt > 0)
            .map(|((s, _), amt)| (s.clone(), *amt)).collect();
        v.sort();
        v
    }
    /// Zahl der Inhaber eines Tokens
    pub fn token_holders(&self, symbol: &str) -> usize {
        self.token_balances.iter().filter(|((s, _), amt)| s == symbol && **amt > 0).count()
    }
    fn ledger(&self) -> Ledger {
        Ledger { balances: self.balances.clone(), nonces: self.nonces.clone(), tokens: self.tokens.clone(), token_balances: self.token_balances.clone() }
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
    /// Gibt den neuen Zustand zurück, ohne die Kette zu verändern.
    fn simulate(&self, txs: &[Transaction], producer_addr: &Address, height: u64) -> Result<Ledger> {
        let mut l = self.ledger();
        for tx in txs {
            Self::apply_tx(&self.genesis, &mut l, tx, producer_addr, height)?;
        }
        Ok(l)
    }

    fn add(map_val: u64, v: u64) -> Result<u64> {
        map_val.checked_add(v).ok_or_else(|| RJError::InvalidTransaction("Balance overflow".into()))
    }

    fn apply_tx(g: &GenesisConfig, l: &mut Ledger, tx: &Transaction, producer_addr: &Address, height: u64) -> Result<()> {
        let bad = |m: String| Err(RJError::InvalidTransaction(m));
        if tx.chain_id != g.chain_id {
            return bad(format!("Wrong chain id: expected {}, got {}", g.chain_id, tx.chain_id));
        }
        if tx.fee < g.min_fee {
            return bad(format!("Fee below minimum ({})", g.min_fee));
        }
        if matches!(tx.action, TxAction::TokenCreate { .. }) && tx.fee < g.token_create_fee {
            return bad(format!("Creating a token needs a fee of at least {}", g.token_create_fee));
        }
        let expected = *l.nonces.get(&tx.from).unwrap_or(&0);
        if tx.nonce != expected {
            return bad(format!("Invalid nonce: expected {}, got {}", expected, tx.nonce));
        }
        // RJC: Betrag + Gebühr (bei Token-Aktionen ist der Betrag 0 → nur die Gebühr)
        let cost = tx.total_cost()?;
        let bal = *l.balances.get(&tx.from).unwrap_or(&0);
        if bal < cost {
            return bad("Insufficient balance".into());
        }
        // Token-Teil zuerst prüfen und ausführen (auf einer Kopie der betroffenen Werte → alles oder nichts)
        match &tx.action {
            TxAction::Transfer => {}
            TxAction::TokenCreate { symbol, name, decimals, supply, mintable } => {
                if l.tokens.contains_key(symbol) {
                    return bad(format!("Token {} already exists", symbol));
                }
                l.tokens.insert(symbol.clone(), TokenInfo {
                    symbol: symbol.clone(), name: name.clone(), decimals: *decimals, owner: tx.from,
                    mintable: *mintable, supply: *supply, created_height: height,
                });
                if *supply > 0 {
                    l.token_balances.insert((symbol.clone(), tx.from), *supply);
                }
            }
            TxAction::TokenTransfer { symbol, amount } => {
                if !l.tokens.contains_key(symbol) {
                    return bad(format!("Unknown token {}", symbol));
                }
                let kf = (symbol.clone(), tx.from);
                let have = *l.token_balances.get(&kf).unwrap_or(&0);
                if have < *amount {
                    return bad(format!("Insufficient {} balance", symbol));
                }
                // debit first, then read the recipient: stays correct even if from == to ever got through
                let kt = (symbol.clone(), tx.to);
                let to_old = *l.token_balances.get(&kt).unwrap_or(&0);
                Self::add(if kt == kf { have - amount } else { to_old }, *amount)?;
                l.token_balances.insert(kf, have - amount);
                let to_have = Self::add(*l.token_balances.get(&kt).unwrap_or(&0), *amount)?;
                l.token_balances.insert(kt, to_have);
            }
            TxAction::TokenMint { symbol, amount } => {
                let t = match l.tokens.get(symbol) { Some(t) => t.clone(), None => return bad(format!("Unknown token {}", symbol)) };
                if t.owner != tx.from {
                    return bad(format!("Only the creator of {} may mint", symbol));
                }
                if !t.mintable {
                    return bad(format!("Token {} is not mintable", symbol));
                }
                let new_supply = Self::add(t.supply, *amount)?;
                if new_supply > MAX_TOKEN_SUPPLY {
                    return bad(format!("Token {} would exceed the maximum supply", symbol));
                }
                let kt = (symbol.clone(), tx.to);
                let to_have = Self::add(*l.token_balances.get(&kt).unwrap_or(&0), *amount)?;
                l.token_balances.insert(kt, to_have);
                l.tokens.get_mut(symbol).unwrap().supply = new_supply;
            }
            TxAction::TokenBurn { symbol, amount } => {
                if !l.tokens.contains_key(symbol) {
                    return bad(format!("Unknown token {}", symbol));
                }
                let kf = (symbol.clone(), tx.from);
                let have = *l.token_balances.get(&kf).unwrap_or(&0);
                if have < *amount {
                    return bad(format!("Insufficient {} balance", symbol));
                }
                l.token_balances.insert(kf, have - amount);
                let t = l.tokens.get_mut(symbol).unwrap();
                t.supply -= amount;
            }
        }
        // RJC bewegen
        l.balances.insert(tx.from, bal - cost);
        if tx.amount > 0 {
            let to_bal = Self::add(l.balances.get(&tx.to).copied().unwrap_or(0), tx.amount)?;
            l.balances.insert(tx.to, to_bal);
        }
        if tx.fee > 0 {
            let p = Self::add(l.balances.get(producer_addr).copied().unwrap_or(0), tx.fee)?;
            l.balances.insert(*producer_addr, p);
        }
        l.nonces.insert(tx.from, expected + 1);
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
        // validator signature first (one check) – forged blocks are rejected before the
        // many transaction signatures inside are verified
        consensus::verify_block(&block, &self.genesis)?;
        block.validate_structure()?;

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
        let l = self.simulate(&block.transactions, &producer_addr, block.height)?;

        // Übernehmen
        self.balances = l.balances;
        self.nonces = l.nonces;
        self.tokens = l.tokens;
        self.token_balances = l.token_balances;
        for (i, tx) in block.transactions.iter().enumerate() {
            self.tx_index.insert(tx.hash(), (block.height, i));
        }
        for (i, r) in block.records.iter().enumerate() {
            self.record_index.insert(r.hash(), (block.height, i));
        }
        self.blocks.push(block);
        Ok(())
    }

    /// Prüft eine einzelne Transaktion gegen den aktuellen Zustand (für den Wartebereich).
    /// Sinnvoll nur, wenn ihre Nonce die nächste fällige des Absenders ist.
    pub fn check_transaction(&self, tx: &Transaction) -> Result<()> {
        tx.validate()?;
        let mut l = Ledger { balances: HashMap::new(), nonces: HashMap::new(), tokens: HashMap::new(), token_balances: HashMap::new() };
        // nur die betroffenen Einträge kopieren (statt des ganzen Zustands)
        for a in [tx.from, tx.to] {
            if let Some(b) = self.balances.get(&a) { l.balances.insert(a, *b); }
            if let Some(n) = self.nonces.get(&a) { l.nonces.insert(a, *n); }
        }
        if let Some(sym) = tx.action.symbol() {
            if let Some(t) = self.tokens.get(sym) { l.tokens.insert(sym.to_string(), t.clone()); }
            for a in [tx.from, tx.to] {
                if let Some(b) = self.token_balances.get(&(sym.to_string(), a)) { l.token_balances.insert((sym.to_string(), a), *b); }
            }
        }
        Self::apply_tx(&self.genesis, &mut l, tx, &[0u8; 32], self.height() + 1)
    }

    /// Wählt aus Kandidaten die Transaktionen, die nacheinander gültig sind (ungültige werden übersprungen)
    pub fn select_valid_transactions(&self, candidates: &[Transaction], producer_addr: &Address) -> Vec<Transaction> {
        let mut ledger = self.ledger();
        let height = self.height() + 1;
        let mut out = Vec::new();
        let mut sorted: Vec<&Transaction> = candidates.iter().collect();
        sorted.sort_by(|a, b| a.from.cmp(&b.from).then(a.nonce.cmp(&b.nonce)));
        for tx in sorted {
            if out.len() >= MAX_TXS_PER_BLOCK || self.tx_index.contains_key(&tx.hash()) {
                continue;
            }
            let mut l2 = ledger.clone();
            if tx.validate().is_ok() && Self::apply_tx(&self.genesis, &mut l2, tx, producer_addr, height).is_ok() {
                ledger = l2;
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
            decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 10,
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
            decimals: 8, block_time: 5, min_fee: 0, token_create_fee: 1000,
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

    // ── Tokens ──
    fn ttx(kp: &KeyPair, to: Address, action: TxAction, fee: u64, nonce: u64) -> Transaction {
        let from = public_key_to_address(&kp.public_key);
        let mut t = Transaction::new_token("test", from, to, action, fee, nonce);
        t.sign(kp).unwrap();
        t
    }
    fn create(sym: &str, supply: u64, mintable: bool) -> TxAction {
        TxAction::TokenCreate { symbol: sym.into(), name: format!("{} Token", sym), decimals: 6, supply, mintable }
    }

    #[test]
    fn test_token_lifecycle() {
        let mut s = setup();
        let ak = s.alice.clone();
        let alice = public_key_to_address(&s.alice.public_key);
        let bob = [9u8; 32];
        let producer = public_key_to_address(&s.auth.public_key);
        produce(&mut s, vec![ttx(&ak, alice, create("USDT", 1_000_000, true), 10, 0)], vec![]).unwrap();
        assert_eq!(s.chain.get_token_balance("USDT", &alice), 1_000_000);
        assert_eq!(s.chain.tokens["USDT"].owner, alice);
        assert_eq!(s.chain.tokens["USDT"].created_height, 1);
        assert_eq!(s.chain.get_balance(&alice), 990, "create fee paid in RJC");
        assert_eq!(s.chain.get_balance(&producer), 10);

        let t1 = ttx(&ak, bob, TxAction::TokenTransfer { symbol: "USDT".into(), amount: 250_000 }, 1, 1);
        let t2 = ttx(&ak, bob, TxAction::TokenMint { symbol: "USDT".into(), amount: 5_000 }, 1, 2);
        let t3 = ttx(&ak, alice, TxAction::TokenBurn { symbol: "USDT".into(), amount: 50_000 }, 1, 3);
        produce(&mut s, vec![t1, t2, t3], vec![]).unwrap();
        assert_eq!(s.chain.get_token_balance("USDT", &alice), 700_000);
        assert_eq!(s.chain.get_token_balance("USDT", &bob), 255_000);
        assert_eq!(s.chain.tokens["USDT"].supply, 955_000, "1M + 5k minted - 50k burned");
        assert_eq!(s.chain.token_holders("USDT"), 2);
        assert_eq!(s.chain.token_balances_of(&bob), vec![("USDT".to_string(), 255_000)]);
        assert_eq!(s.chain.total_supply(), 1000, "RJC supply unchanged");
        // Neu aufbauen ergibt denselben Zustand
        assert_eq!(s.chain.verify_all().unwrap(), 2);
        let rebuilt = Blockchain::replay(s.chain.genesis.clone(), s.chain.blocks[1..].to_vec()).unwrap();
        assert_eq!(rebuilt.tokens, s.chain.tokens);
        assert_eq!(rebuilt.token_balances, s.chain.token_balances);
    }

    #[test]
    fn test_token_rules() {
        let mut s = setup();
        let ak = s.alice.clone();
        let alice = public_key_to_address(&s.alice.public_key);
        let mallory = KeyPair::generate();
        let m_addr = public_key_to_address(&mallory.public_key);
        // Gebühr unter der Token-Gebühr
        assert!(produce(&mut s, vec![ttx(&ak, alice, create("ABC", 100, false), 9, 0)], vec![]).is_err());
        produce(&mut s, vec![ttx(&ak, alice, create("ABC", 100, false), 10, 0), tx(&ak, m_addr, 50, 0, 1)], vec![]).unwrap();
        // Symbol schon vergeben (auch für andere)
        let dup = ttx(&mallory, m_addr, create("ABC", 1, false), 10, 0);
        assert!(produce(&mut s, vec![dup], vec![]).is_err());
        // Nicht nachprägbar / nicht Ersteller
        assert!(produce(&mut s, vec![ttx(&ak, alice, TxAction::TokenMint { symbol: "ABC".into(), amount: 1 }, 0, 2)], vec![]).is_err());
        assert!(produce(&mut s, vec![ttx(&mallory, m_addr, TxAction::TokenMint { symbol: "ABC".into(), amount: 1 }, 0, 0)], vec![]).is_err());
        // Mehr senden/verbrennen als vorhanden, unbekannter Token
        assert!(produce(&mut s, vec![ttx(&ak, m_addr, TxAction::TokenTransfer { symbol: "ABC".into(), amount: 101 }, 0, 2)], vec![]).is_err());
        assert!(produce(&mut s, vec![ttx(&mallory, m_addr, TxAction::TokenBurn { symbol: "ABC".into(), amount: 1 }, 0, 0)], vec![]).is_err());
        assert!(produce(&mut s, vec![ttx(&ak, m_addr, TxAction::TokenTransfer { symbol: "XYZ".into(), amount: 1 }, 0, 2)], vec![]).is_err());
        // Doppeltes Ausgeben von Tokens im selben Block
        let a = ttx(&ak, m_addr, TxAction::TokenTransfer { symbol: "ABC".into(), amount: 80 }, 0, 2);
        let b = ttx(&ak, m_addr, TxAction::TokenTransfer { symbol: "ABC".into(), amount: 80 }, 0, 3);
        assert!(produce(&mut s, vec![a.clone(), b.clone()], vec![]).is_err());
        // Auswahl für einen Block überspringt die ungültige
        let sel = s.chain.select_valid_transactions(&[a, b], &public_key_to_address(&s.auth.public_key));
        assert_eq!(sel.len(), 1);
        assert_eq!(s.chain.get_token_balance("ABC", &alice), 100, "nothing applied by failed blocks");
    }

    #[test]
    fn test_token_tx_validation_and_signature() {
        let s = setup();
        let alice = public_key_to_address(&s.alice.public_key);
        for bad in ["RJC", "A", "abc", "1AB", "TOOLONGSYMBOL", "AB-C"] {
            assert!(ttx(&s.alice, alice, create(bad, 1, false), 0, 0).validate().is_err(), "{} must be rejected", bad);
        }
        assert!(ttx(&s.alice, alice, create("ZERO", 0, false), 0, 0).validate().is_err(), "no supply and not mintable");
        assert!(ttx(&s.alice, [1u8; 32], create("OTHER", 1, false), 0, 0).validate().is_err(), "create must go to creator");
        // RJC-Betrag bei Token-Aktion verboten
        let mut t = Transaction::new_token("test", alice, [2u8; 32], TxAction::TokenTransfer { symbol: "ABC".into(), amount: 1 }, 0, 0);
        t.amount = 5;
        t.sign(&s.alice).unwrap();
        assert!(t.validate().is_err());
        // Aktion nach dem Signieren ändern → Signatur ungültig
        let mut t = ttx(&s.alice, [2u8; 32], TxAction::TokenTransfer { symbol: "ABC".into(), amount: 1 }, 0, 0);
        t.action = TxAction::TokenTransfer { symbol: "ABC".into(), amount: 1_000 };
        assert!(t.validate().is_err());
        // JSON: RJC-Überweisung ohne "action"-Feld (kompatibel), Token mit Typ
        let plain = serde_json::to_value(tx(&s.alice, [2u8; 32], 1, 0, 0)).unwrap();
        assert!(plain.get("action").is_none());
        let tok = ttx(&s.alice, [2u8; 32], TxAction::TokenTransfer { symbol: "ABC".into(), amount: 7 }, 0, 0);
        let j = serde_json::to_value(&tok).unwrap();
        assert_eq!(j["action"]["type"], "token_transfer");
        assert_eq!(j["action"]["amount"], "7");
        let back: Transaction = serde_json::from_value(j).unwrap();
        assert_eq!(back, tok);
        assert!(back.validate().is_ok());
    }
}
