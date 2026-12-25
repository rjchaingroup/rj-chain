//! Node: Kette + Speicher + Mempool + Blockproduktion
use crate::blockchain::{Block, Blockchain, Record, Transaction, TxAction};
use crate::crypto::{public_key_to_address, KeyPair};
use crate::storage::Store;
use crate::consensus::finality::{self, Finality, Vote};
use crate::{Hash, RJError, Result};

pub const MAX_MEMPOOL_TXS: usize = 10_000;
pub const MAX_MEMPOOL_RECORDS: usize = 10_000;
/// At most this many waiting transactions per sender (protects the mempool against spam with future nonces)
pub const MAX_PENDING_PER_SENDER: u64 = 16;
/// Records mit Zeitstempel weiter als das in der Zukunft/Vergangenheit werden nicht angenommen
pub const RECORD_MAX_SKEW: i64 = 3600;
/// Faucet: Wartezeit pro Adresse (Sekunden) und höchstens so viele Auszahlungen pro Minute insgesamt
pub const FAUCET_COOLDOWN: i64 = 3600;
pub const FAUCET_MAX_PER_MINUTE: usize = 10;

/// Testnetz-Faucet: verschenkt Test-RJC aus einer eigenen Wallet
pub struct Faucet {
    pub key: KeyPair,
    pub amount: u64,
    pub fee: u64,
    /// seconds between two payouts to the same address (RJ_FAUCET_IP_COOLDOWN, default FAUCET_COOLDOWN)
    pub cooldown: i64,
    last_claim: std::collections::HashMap<crate::Address, i64>,
    recent: Vec<i64>,
}

impl Faucet {
    pub fn new(key: KeyPair, amount: u64) -> Self {
        let cooldown = std::env::var("RJ_FAUCET_IP_COOLDOWN").ok().and_then(|v| v.parse::<i64>().ok()).filter(|c| *c > 0).unwrap_or(FAUCET_COOLDOWN);
        Faucet { key, amount, fee: 1, cooldown, last_claim: Default::default(), recent: vec![] }
    }
    pub fn address(&self) -> crate::Address {
        public_key_to_address(&self.key.public_key)
    }
}

pub struct Node {
    pub chain: Blockchain,
    pub store: Option<Store>,
    key: KeyPair,
    pub mempool_txs: Vec<Transaction>,
    /// hash of mempool_txs[i] (kept aligned) + lookup indexes – no O(n) scans per submit
    mempool_hashes: Vec<Hash>,
    mempool_set: std::collections::HashSet<Hash>,
    pending_nonces: std::collections::HashSet<(crate::Address, u64)>,
    pending_cost: std::collections::HashMap<crate::Address, u128>,
    pub mempool_records: Vec<Record>,
    pub faucet: Option<Faucet>,
    /// Neue Transaktionen/Records, die an andere Nodes weitergegeben werden (JSON-RPC-Aufrufe)
    pub outbox: Vec<serde_json::Value>,
    /// Bekannte Peers (nur zur Anzeige)
    pub peers: Vec<String>,
    /// addresses handed out by getPeers (kept up to date by the network task)
    pub peer_share: Vec<String>,
    /// URLs that announced themselves via RPC, waiting to be verified by the network task
    pub announced: Vec<String>,
    /// BFT finality (votes of the validators, final block)
    pub finality: Finality,
    /// Slashing protection: newest slot this node signed a block for (kept on disk in
    /// signed_slot.txt) – never sign two blocks for one slot, even after a fork switch or restart
    signed_slot: i64,
    /// Trusted checkpoint (height, block hash) from the network's release / peers.txt – protects a
    /// new node against long-range attacks (old validator keys signing an alternative history):
    /// a chain whose block at this height has another hash is never accepted. File checkpoint.txt.
    pub checkpoint: Option<(u64, Hash)>,
    /// indexes and per-block caches of the read calls (getAddressTxs, getRecords, getStateProof …)
    pub rpc_cache: std::sync::Mutex<crate::rpc::cache::RpcCache>,
}

/// "HEIGHT:HASH" → (height, hash)
pub fn parse_checkpoint(s: &str) -> Option<(u64, Hash)> {
    let (h, x) = s.trim().split_once(':')?;
    Some((h.trim().parse().ok()?, Hash::from_hex(x.trim())?))
}

/// Does this chain agree with the checkpoint (a shorter chain agrees – it is still syncing)
pub fn matches_checkpoint(cp: Option<(u64, Hash)>, chain: &Blockchain) -> bool {
    cp.map_or(true, |(h, x)| chain.blocks.get(h as usize).map_or(true, |b| b.hash == x))
}

fn load_signed_slot(store: &Store, chain: &Blockchain, me: &[u8]) -> i64 {
    let own = chain.blocks.iter().rev().find(|b| b.producer == me).map_or(-1, |b| chain.genesis.slot(b.timestamp));
    let file = std::fs::read_to_string(store.dir().join("signed_slot.txt")).ok().and_then(|s| s.trim().parse::<i64>().ok()).unwrap_or(-1);
    own.max(file)
}

pub const MAX_OUTBOX: usize = 2_000;
/// After this many rejected votes in one submitVotes call the rest is not checked (DoS guard)
pub const MAX_BAD_VOTES_PER_CALL: usize = 8;

impl Node {
    /// Lädt Genesis, Schlüssel und alle Blöcke aus dem Datenordner und prüft die gesamte Kette
    pub fn load(store: Store) -> Result<(Self, bool)> {
        let genesis = store.load_genesis()?;
        let key = store.load_key()?;
        // Schlüssel ohne Validator-Rolle = Beobachter-Node: prüft und speichert Blöcke,
        // produce_block() erzeugt nur im eigenen Slot, also nie für Beobachter
        let legacy = store.uses_legacy_format();
        let (blocks, truncated) = store.load_blocks()?;
        let chain = Blockchain::replay(genesis, blocks)?;
        if truncated || legacy {
            // also converts an old blocks.jsonl to the binary blocks.bin (after the full check above)
            store.repair_tail(&chain.blocks[1..])?;
            if legacy {
                println!("💾 Block file converted to the binary format (blocks.bin, {} blocks)", chain.height());
            }
        }
        let finality = Finality::load(&chain, Some(store.dir().join("finality.json")))?;
        if finality.finalized.height > chain.height() {
            eprintln!("⚠️  The final block {} is above the stored chain (height {}) – the missing blocks are fetched from peers", finality.finalized.height, chain.height());
        }
        let signed_slot = load_signed_slot(&store, &chain, &key.public_key);
        let checkpoint = match std::fs::read_to_string(store.dir().join("checkpoint.txt")) {
            Err(_) => None,
            Ok(s) => Some(parse_checkpoint(&s).ok_or_else(|| RJError::StorageError("checkpoint.txt: expected HEIGHT:HASH".into()))?),
        };
        if !matches_checkpoint(checkpoint, &chain) {
            return Err(RJError::ConsensusError("The stored chain contradicts the trusted checkpoint (checkpoint.txt) – delete the blocks and sync again".into()));
        }
        Ok((Node { chain, store: Some(store), key, mempool_txs: vec![], mempool_hashes: vec![], mempool_set: Default::default(), pending_nonces: Default::default(), pending_cost: Default::default(), mempool_records: vec![], faucet: None, outbox: vec![], peers: vec![], peer_share: vec![], announced: vec![], finality, signed_slot, checkpoint, rpc_cache: Default::default() }, truncated))
    }

    /// Node nur im Speicher (für Tests)
    pub fn in_memory(chain: Blockchain, key: KeyPair) -> Self {
        let finality = Finality::load(&chain, None).expect("in-memory finality");
        Node { chain, store: None, key, mempool_txs: vec![], mempool_hashes: vec![], mempool_set: Default::default(), pending_nonces: Default::default(), pending_cost: Default::default(), mempool_records: vec![], faucet: None, outbox: vec![], peers: vec![], peer_share: vec![], announced: vec![], finality, signed_slot: -1, checkpoint: None, rpc_cache: Default::default() }
    }

    pub fn public_key(&self) -> &[u8] {
        &self.key.public_key
    }

    fn mempool_push(&mut self, tx: Transaction, h: Hash) {
        self.mempool_set.insert(h);
        self.pending_nonces.insert((tx.from, tx.nonce));
        *self.pending_cost.entry(tx.from).or_insert(0) += tx.rjc_spend().unwrap_or(u64::MAX) as u128;
        self.mempool_hashes.push(h);
        self.mempool_txs.push(tx);
    }
    fn mempool_reindex(&mut self) {
        self.mempool_set = self.mempool_hashes.iter().copied().collect();
        self.pending_nonces = self.mempool_txs.iter().map(|t| (t.from, t.nonce)).collect();
        self.pending_cost.clear();
        for t in &self.mempool_txs {
            *self.pending_cost.entry(t.from).or_insert(0) += t.rjc_spend().unwrap_or(u64::MAX) as u128;
        }
    }
    pub fn mempool_contains(&self, h: &Hash) -> bool {
        self.mempool_set.contains(h)
    }

    pub fn submit_transaction(&mut self, tx: Transaction) -> Result<Hash> {
        tx.validate()?;
        self.submit_prevalidated(tx)
    }

    /// Like submit_transaction, for a tx whose `validate()` (signature) was already checked by the
    /// caller – lets the RPC layer verify signatures in parallel and outside the node lock.
    pub fn submit_prevalidated(&mut self, tx: Transaction) -> Result<Hash> {
        if tx.chain_id != self.chain.genesis.chain_id {
            return Err(RJError::InvalidTransaction(format!("Wrong chain: {} (this node: {})", tx.chain_id, self.chain.genesis.chain_id)));
        }
        let need = self.chain.rules.required_fee(&tx);
        if tx.fee < need {
            return Err(RJError::InvalidTransaction(format!("Fee too low – at least {} RJC for {} bytes", crate::units::format_rjc(need), tx.size())));
        }
        // Token-Aktionen: verständliche Fehler schon beim Einreichen (endgültig geprüft wird im Block)
        match &tx.action {
            crate::blockchain::TxAction::TokenCreate { symbol, .. } => {
                if tx.fee < self.chain.rules.token_create_fee {
                    return Err(RJError::InvalidTransaction(format!("Creating a token costs a fee of at least {} RJC", crate::units::format_rjc(self.chain.rules.token_create_fee))));
                }
                if self.chain.tokens.contains_key(symbol) || self.mempool_txs.iter().any(|t| matches!(&t.action, crate::blockchain::TxAction::TokenCreate { symbol: s2, .. } if s2 == symbol)) {
                    return Err(RJError::InvalidTransaction(format!("Token symbol {} is already taken", symbol)));
                }
            }
            a if !a.is_transfer() && a.symbol().is_some() => {
                let sym = a.symbol().unwrap_or("");
                if !self.chain.tokens.contains_key(sym) {
                    return Err(RJError::InvalidTransaction(format!("Unknown token {}", sym)));
                }
            }
            _ => {}
        }
        let h = tx.hash();
        if self.chain.tx_index.contains_key(&h) || self.mempool_set.contains(&h) {
            return Err(RJError::InvalidTransaction("Transaction already known".into()));
        }
        if tx.nonce < self.chain.get_nonce(&tx.from) {
            return Err(RJError::InvalidTransaction("Nonce already used".into()));
        }
        let base = self.chain.get_nonce(&tx.from);
        if tx.nonce >= base + MAX_PENDING_PER_SENDER {
            return Err(RJError::InvalidTransaction(format!("Too many pending transactions from this address (max {})", MAX_PENDING_PER_SENDER)));
        }
        // The balance must cover this and every other waiting transaction of the sender –
        // otherwise addresses without funds could fill the mempool for free.
        let need = tx.rjc_spend()? as u128 + self.pending_cost.get(&tx.from).copied().unwrap_or(0);
        if need > self.chain.get_balance(&tx.from) as u128 {
            return Err(RJError::InvalidTransaction("Insufficient balance (including your pending transactions)".into()));
        }
        // Ist sie als Nächstes dran, gleich vollständig prüfen (Guthaben, Token-Regeln …),
        // damit nichts Ungültiges im Wartebereich hängen bleibt und spätere Transaktionen blockiert
        if tx.nonce == self.chain.get_nonce(&tx.from) {
            self.chain.check_transaction(&tx)?;
        }
        if self.pending_nonces.contains(&(tx.from, tx.nonce)) {
            return Err(RJError::InvalidTransaction("Nonce already in use (another transaction is pending) – please send again".into()));
        }
        if self.mempool_txs.len() >= MAX_MEMPOOL_TXS {
            return Err(RJError::InvalidTransaction("Mempool full".into()));
        }
        if self.outbox.len() < MAX_OUTBOX {
            self.outbox.push(serde_json::json!({ "method": "sendRawTransaction", "params": { "tx": &tx } }));
        }
        self.mempool_push(tx, h);
        Ok(h)
    }

    pub fn submit_record(&mut self, r: Record) -> Result<Hash> {
        r.validate()?;
        if !self.chain.genesis.may_write_records(&r.public_key) {
            return Err(RJError::InvalidRecord("Key not allowed to write records".into()));
        }
        let now = chrono::Utc::now().timestamp();
        if (r.timestamp - now).abs() > RECORD_MAX_SKEW {
            return Err(RJError::InvalidRecord("Record timestamp too far from node time".into()));
        }
        let h = r.hash();
        if self.chain.record_index.contains_key(&h) || self.mempool_records.iter().any(|x| x.hash() == h) {
            return Err(RJError::InvalidRecord("Record already known".into()));
        }
        if self.mempool_records.len() >= MAX_MEMPOOL_RECORDS {
            return Err(RJError::InvalidRecord("Mempool full".into()));
        }
        if self.outbox.len() < MAX_OUTBOX {
            self.outbox.push(serde_json::json!({ "method": "submitRecord", "params": { "record": &r } }));
        }
        self.mempool_records.push(r);
        Ok(h)
    }

    /// Nächste freie Nonce einer Adresse (bestätigt + wartend im Mempool)
    pub fn next_nonce(&self, addr: &crate::Address) -> u64 {
        let mut n = self.chain.get_nonce(addr);
        while self.pending_nonces.contains(&(*addr, n)) {
            n += 1;
        }
        n
    }

    /// Faucet-Auszahlung an `to` (nur wenn ein Faucet konfiguriert ist)
    pub fn faucet_claim(&mut self, to: crate::Address, now: i64) -> Result<Hash> {
        let (from, amount, fee, key) = match &mut self.faucet {
            None => return Err(RJError::InvalidTransaction("The faucet is not enabled on this node".into())),
            Some(f) => {
                if let Some(t) = f.last_claim.get(&to) {
                    if now - t < f.cooldown {
                        let min = (f.cooldown - (now - t) + 59) / 60;
                        return Err(RJError::InvalidTransaction(format!("This address already received test RJC – try again in {} min", min)));
                    }
                }
                f.recent.retain(|t| now - t < 60);
                if f.recent.len() >= FAUCET_MAX_PER_MINUTE {
                    return Err(RJError::InvalidTransaction("Faucet is busy – please try again in a minute".into()));
                }
                (f.address(), f.amount, f.fee, f.key.clone())
            }
        };
        if to == from {
            return Err(RJError::InvalidTransaction("The faucet cannot pay itself".into()));
        }
        let fee = fee.max(self.chain.rules.min_fee);
        let pending: u64 = self.mempool_txs.iter().filter(|t| t.from == from).map(|t| t.amount + t.fee).sum();
        if self.chain.get_balance(&from) < pending + amount + fee {
            return Err(RJError::InvalidTransaction("The faucet is empty".into()));
        }
        let mut tx = Transaction::new(&self.chain.genesis.chain_id.clone(), from, to, amount, fee, self.next_nonce(&from));
        tx.sign(&key)?;
        let need = self.chain.rules.required_fee(&tx);
        if tx.fee < need {
            // the size does not depend on the fee, so one re-sign is enough
            tx.fee = need;
            tx.sign(&key)?;
        }
        if self.chain.get_balance(&from) < pending + amount + tx.fee {
            return Err(RJError::InvalidTransaction("The faucet is empty".into()));
        }
        let h = self.submit_transaction(tx)?;
        if let Some(f) = &mut self.faucet {
            f.last_claim.insert(to, now);
            f.recent.push(now);
        }
        Ok(h)
    }

    /// RANDAO: a staking node commits to a new hash chain when it has none yet or when its chain is
    /// nearly used up. Returns the commit transaction's hash if one was submitted.
    pub fn maybe_randao_commit(&mut self) -> Option<Hash> {
        use crate::consensus::randao::{commit, CHAIN_LEN, RECOMMIT_MARGIN};
        if !self.chain.randao_on() {
            return None;
        }
        let me = public_key_to_address(&self.key.public_key);
        let s = self.chain.x.stakes.get(&me)?;
        if s.jailed || s.bonded == 0 {
            return None;
        }
        let generation = match s.randao {
            Some(r) if r.used + RECOMMIT_MARGIN < CHAIN_LEN => return None,
            Some(r) => r.generation.checked_add(1)?,
            None => 0,
        };
        if self.mempool_txs.iter().any(|t| t.from == me && matches!(t.action, TxAction::RandaoCommit { .. })) {
            return None; // already waiting for a block
        }
        let action = TxAction::RandaoCommit { generation, commit: commit(&self.key.secret_key, generation) };
        let mut tx = Transaction::new_token(&self.chain.genesis.chain_id.clone(), me, me, action, 0, self.next_nonce(&me));
        tx.sign(&self.key).ok()?;
        tx.fee = self.chain.rules.required_fee(&tx);
        tx.sign(&self.key).ok()?;
        let pending: u64 = self.mempool_txs.iter().filter(|t| t.from == me).map(|t| t.rjc_spend().unwrap_or(0)).sum();
        if self.chain.get_balance(&me) < pending.saturating_add(tx.fee) {
            return None;
        }
        let h = self.submit_transaction(tx).ok()?;
        println!("🎲 RANDAO: committed to hash chain generation {}", generation);
        Some(h)
    }

    /// Erzeugt einen Block aus dem Mempool (falls etwas ansteht), speichert ihn und hängt ihn an
    pub fn produce_block(&mut self) -> Result<Option<Block>> {
        self.maybe_randao_commit();
        if self.mempool_txs.is_empty() && self.mempool_records.is_empty() {
            return Ok(None);
        }
        // Nur im eigenen Slot und höchstens ein Block pro Slot
        let now = chrono::Utc::now().timestamp();
        let g = &self.chain.genesis;
        if self.chain.producer_for(self.chain.height() + 1, now) != self.key.public_key.as_slice() {
            return Ok(None);
        }
        let prev = self.chain.latest_block();
        let slot = g.slot(now);
        if (prev.height > 0 && slot <= g.slot(prev.timestamp)) || slot <= self.signed_slot {
            return Ok(None);
        }
        let producer_addr = public_key_to_address(&self.key.public_key);
        let txs = self.chain.select_valid_transactions(&self.mempool_txs, &producer_addr, now);
        let mut records: Vec<Record> = Vec::new();
        for r in &self.mempool_records {
            if records.len() >= crate::blockchain::chain::MAX_RECORDS_PER_BLOCK {
                break;
            }
            if !self.chain.record_index.contains_key(&r.hash()) {
                records.push(r.clone());
            }
        }
        // Transaktionen, die (noch) nicht passen, z. B. Nonce-Lücke, bleiben im Mempool; endgültig ungültige fliegen raus
        if txs.is_empty() && records.is_empty() {
            self.prune_mempool();
            return Ok(None);
        }
        // timestamp = the time the slot was checked (not "now" after the selection – that could
        // already fall into the next validator's slot)
        // remember the slot on disk BEFORE signing (a crash after signing must not lead to a second block)
        if let Some(store) = &self.store {
            store.write_small("signed_slot.txt", &slot.to_string())?;
        }
        self.signed_slot = slot;
        let block = self.chain.build_block(&self.key, txs, records, now)?;
        if let Some(store) = &self.store {
            store.append_block(&block)?; // erst dauerhaft speichern, dann anwenden
        }
        self.chain.apply_own_block(block.clone())?;
        self.prune_mempool();
        self.refresh_finality();
        Ok(Some(block))
    }

    /// Block von einem anderen Node: vollständig prüfen, anhängen, speichern
    pub fn apply_remote_block(&mut self, block: Block) -> Result<()> {
        if let Some((h, x)) = self.checkpoint {
            if block.height == h && block.hash != x {
                return Err(RJError::ConsensusError(format!("Block {} contradicts the trusted checkpoint", h)));
            }
        }
        self.chain.apply_block(block.clone(), true)?;
        if let Some(store) = &self.store {
            store.append_block(&block)?;
        }
        self.prune_mempool();
        self.refresh_finality();
        Ok(())
    }

    /// Längere gültige Kette übernehmen (Fork-Auflösung). Transaktionen/Records aus verworfenen
    /// Blöcken kommen zurück in den Mempool. Gibt die Anzahl verworfener Blöcke zurück.
    pub fn adopt_chain(&mut self, new_chain: Blockchain) -> Result<usize> {
        if new_chain.genesis != self.chain.genesis {
            return Err(RJError::ConsensusError("different genesis".into()));
        }
        if !matches_checkpoint(self.checkpoint, &new_chain) {
            return Err(RJError::ConsensusError("candidate chain contradicts the trusted checkpoint".into()));
        }
        if self.finality.score(&new_chain).is_none() {
            return Err(RJError::ConsensusError("candidate chain would revert a final block".into()));
        }
        if !self.prefers(&new_chain) {
            return Err(RJError::ConsensusError("candidate chain is not better (newer justified block, longer, or same height with smaller head hash)".into()));
        }
        let mut common = 0usize;
        while common < self.chain.blocks.len() && common < new_chain.blocks.len() && self.chain.blocks[common].hash == new_chain.blocks[common].hash {
            common += 1;
        }
        if let Some(store) = &self.store {
            store.repair_tail(&new_chain.blocks[1..])?;
        }
        let old = std::mem::replace(&mut self.chain, new_chain);
        let dropped = old.blocks.len() - common;
        for b in old.blocks.into_iter().skip(common) {
            for t in b.transactions {
                let h = t.hash();
                if !self.chain.tx_index.contains_key(&h) && !self.mempool_set.contains(&h) {
                    self.mempool_push(t, h);
                }
            }
            for r in b.records {
                if !self.chain.record_index.contains_key(&r.hash()) && !self.mempool_records.iter().any(|m| m.hash() == r.hash()) {
                    self.mempool_records.push(r);
                }
            }
        }
        self.prune_mempool();
        self.refresh_finality();
        Ok(dropped)
    }

    /// Fork choice: never a chain that reverts our final block; then the chain with the newer
    /// justified block; then the longer chain (tie-break: smaller head hash)
    pub fn prefers(&self, cand: &Blockchain) -> bool {
        if !matches_checkpoint(self.checkpoint, cand) {
            return false;
        }
        let (Some(c), Some(m)) = (self.finality.score(cand), self.finality.score(&self.chain)) else { return false };
        c > m || (c == m && crate::blockchain::chain::is_better_chain(cand.height(), &cand.latest_block().hash, self.chain.height(), &self.chain.latest_block().hash))
    }

    fn refresh_finality(&mut self) {
        if let Some(msg) = self.finality.refresh(&self.chain) {
            println!("{}", msg);
        }
    }

    /// Validators: cast this epoch's vote when it is due (called several times per second)
    pub fn tick_vote(&mut self, now_ms: i64) -> Option<Vote> {
        let g = &self.chain.genesis;
        self.finality.prune_window(finality::epoch_at(g, now_ms));
        match self.finality.make_vote(&self.chain, &self.key, now_ms) {
            Ok(Some(v)) => {
                if self.outbox.len() < MAX_OUTBOX {
                    self.outbox.push(serde_json::json!({ "method": "submitVotes", "params": { "votes": [v] } }));
                }
                self.refresh_finality();
                Some(v)
            }
            Ok(None) => None,
            Err(e) => {
                eprintln!("❌ Vote failed: {}", e);
                None
            }
        }
    }

    /// Votes from a peer: checks each one; new valid votes are passed on to our peers.
    /// Returns (accepted, rejected).
    /// A peer's finality certificate (see Finality::add_certificate)
    pub fn receive_certificate(&mut self, votes: &[Vote], now_ms: i64) -> bool {
        let ok = self.finality.add_certificate(votes, &self.chain.genesis, now_ms);
        if ok {
            self.refresh_finality();
        }
        ok
    }

    pub fn receive_votes(&mut self, votes: Vec<Vote>, now_ms: i64) -> (usize, usize) {
        let (mut ok, mut bad, mut fresh) = (0, 0, vec![]);
        for v in votes.into_iter().take(finality::MAX_VOTES_PER_CALL) {
            // FIX 2026-12-06: validator keys are public, so anyone can send up to 512 votes "from a
            // validator" with a bad signature, each costing a full ML-DSA check under the node lock.
            // Honest peers send at most a handful of rejected votes (clock skew, a double vote).
            if bad >= MAX_BAD_VOTES_PER_CALL {
                bad += 1;
                continue;
            }
            match self.finality.add_vote(v.clone(), &self.chain.genesis, now_ms) {
                Ok(true) => {
                    ok += 1;
                    fresh.push(v);
                }
                Ok(false) => {}
                Err(_) => bad += 1,
            }
        }
        if !fresh.is_empty() {
            if self.outbox.len() < MAX_OUTBOX {
                self.outbox.push(serde_json::json!({ "method": "submitVotes", "params": { "votes": fresh } }));
            }
            self.refresh_finality();
        }
        (ok, bad)
    }

    fn prune_mempool(&mut self) {
        let chain = &self.chain;
        let txs = std::mem::take(&mut self.mempool_txs);
        let hashes = std::mem::take(&mut self.mempool_hashes);
        for (t, h) in txs.into_iter().zip(hashes) {
            let next = chain.get_nonce(&t.from);
            if !chain.tx_index.contains_key(&h) && t.nonce >= next && (t.nonce > next || chain.check_transaction(&t).is_ok()) {
                self.mempool_txs.push(t);
                self.mempool_hashes.push(h);
            }
        }
        self.mempool_records.retain(|r| !chain.record_index.contains_key(&r.hash()));
        self.mempool_reindex();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::{Allocation, GenesisConfig, PubKey};

    #[test]
    fn test_mempool_spam_protection() {
        let auth = KeyPair::generate();
        let alice = KeyPair::generate();
        let mallory = KeyPair::generate();
        let alice_addr = public_key_to_address(&alice.public_key);
        let mallory_addr = public_key_to_address(&mallory.public_key);
        let cfg = GenesisConfig {
            decimals: 8, block_time: 1, min_fee: 1, token_create_fee: 1000, staking: None, vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false,
            chain_id: "t".into(), timestamp: 1,
            authorities: vec![PubKey(auth.public_key.clone())], record_writers: vec![],
            allocations: vec![Allocation { address: alice_addr, amount: 1000 }],
            message: String::new(),
        };
        let mut node = Node::in_memory(Blockchain::from_genesis(cfg).unwrap(), auth.clone());
        // no balance + future nonce: used to skip every balance check
        let mut m = Transaction::new("t", mallory_addr, [5u8; 32], 10, 1, 5);
        m.sign(&mallory).unwrap();
        assert!(node.submit_transaction(m).is_err(), "address without funds must not fill the mempool");
        // at most MAX_PENDING_PER_SENDER waiting transactions per sender
        for nonce in 0..MAX_PENDING_PER_SENDER {
            let mut t = Transaction::new("t", alice_addr, [5u8; 32], 1, 1, nonce);
            t.sign(&alice).unwrap();
            node.submit_transaction(t).unwrap();
        }
        let mut t = Transaction::new("t", alice_addr, [5u8; 32], 1, 1, MAX_PENDING_PER_SENDER);
        t.sign(&alice).unwrap();
        assert!(node.submit_transaction(t).is_err(), "too many pending");
        // the balance has to cover all pending transactions together
        let cfg2 = node.chain.genesis.clone();
        let mut node2 = Node::in_memory(Blockchain::from_genesis(cfg2).unwrap(), auth);
        let mut a = Transaction::new("t", alice_addr, [5u8; 32], 600, 1, 0);
        a.sign(&alice).unwrap();
        node2.submit_transaction(a).unwrap();
        let mut b = Transaction::new("t", alice_addr, [5u8; 32], 600, 1, 1);
        b.sign(&alice).unwrap();
        assert!(node2.submit_transaction(b).is_err(), "1202 > 1000 balance");
    }

    #[test]
    fn test_forged_votes_stop_being_checked() {
        use crate::consensus::finality::{Checkpoint, Vote};
        let auth = KeyPair::generate();
        let auth2 = KeyPair::generate();
        let cfg = GenesisConfig {
            decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 1000, staking: None, vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false,
            chain_id: "t".into(), timestamp: 1, authorities: vec![PubKey(auth.public_key.clone()), PubKey(auth2.public_key.clone())], record_writers: vec![],
            allocations: vec![], message: String::new(),
        };
        let mut node = Node::in_memory(Blockchain::from_genesis(cfg).unwrap(), auth.clone());
        let g = node.chain.blocks[0].hash;
        let src = Checkpoint { height: 0, hash: g, epoch: 0 };
        let tgt = |i: u8| Checkpoint { height: 1, hash: crate::Hash::new([i; 64]), epoch: 1 };
        // a real validator key with a garbage signature: costs a full check each time
        let forged = |i: u8| Vote { source: src, target: tgt(i), validator: auth.public_key.clone(), signature: vec![7u8; 2420] };
        let good = Vote::sign(&auth, &g, src, tgt(250)).unwrap();
        let now = 1_000 * 3; // inside epoch 0/1
        // honest vote first: accepted
        let (ok, _) = node.receive_votes(vec![good.clone()], now);
        assert_eq!(ok, 1);
        // after MAX_BAD_VOTES_PER_CALL rejected votes the rest of the call is not checked at all
        let mut many: Vec<Vote> = (0..20).map(forged).collect();
        // a valid vote of the second validator (same link, no conflict) behind the forged ones …
        let good2 = Vote::sign(&auth2, &g, src, tgt(250)).unwrap();
        many.push(good2.clone());
        let (ok, bad) = node.receive_votes(many, now);
        assert_eq!((ok, bad), (0, 21), "checking stopped after {} bad votes", MAX_BAD_VOTES_PER_CALL);
        // … is accepted when it comes on its own
        assert_eq!(node.receive_votes(vec![good2], now).0, 1);
    }

    #[test]
    fn test_node_produces_from_mempool() {
        let auth = KeyPair::generate();
        let alice = KeyPair::generate();
        let alice_addr = public_key_to_address(&alice.public_key);
        let cfg = GenesisConfig {
            decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 1000, staking: None, vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false,
            chain_id: "t".into(),
            timestamp: 1,
            authorities: vec![PubKey(auth.public_key.clone())],
            record_writers: vec![],
            allocations: vec![Allocation { address: alice_addr, amount: 100 }],
            message: String::new(),
        };
        let mut node = Node::in_memory(Blockchain::from_genesis(cfg.clone()).unwrap(), auth.clone());
        assert!(node.produce_block().unwrap().is_none());

        // Nonce 1 vor Nonce 0 eingereicht -> beide landen trotzdem in einem Block
        let mut t1 = Transaction::new("t", alice_addr, [5u8; 32], 10, 0, 1);
        t1.sign(&alice).unwrap();
        let mut t0 = Transaction::new("t", alice_addr, [5u8; 32], 10, 0, 0);
        t0.sign(&alice).unwrap();
        node.submit_transaction(t1).unwrap();
        node.submit_transaction(t0.clone()).unwrap();
        assert!(node.submit_transaction(t0).is_err(), "duplicate");
        let mut t0b = Transaction::new("t", alice_addr, [6u8; 32], 11, 0, 0);
        t0b.sign(&alice).unwrap();
        assert!(node.submit_transaction(t0b).is_err(), "gleiche Nonce");

        let mut r = Record::new("signal", "{}");
        r.sign(&auth).unwrap();
        node.submit_record(r).unwrap();

        let b = node.produce_block().unwrap().unwrap();
        assert_eq!(b.transactions.len(), 2);
        assert_eq!(b.records.len(), 1);
        assert!(node.mempool_txs.is_empty() && node.mempool_records.is_empty());
        assert_eq!(node.chain.get_balance(&[5u8; 32]), 20);

        // Faucet
        let mut node2 = Node::in_memory(Blockchain::from_genesis(cfg).unwrap(), auth.clone());
        assert!(node2.faucet_claim([7u8; 32], 1000).is_err(), "kein Faucet");
        node2.faucet = Some(Faucet::new(alice.clone(), 45));
        node2.faucet_claim([7u8; 32], 1000).unwrap();
        assert!(node2.faucet_claim([7u8; 32], 1001).is_err(), "Wartezeit");
        node2.faucet_claim([8u8; 32], 1001).unwrap();
        assert_eq!(node2.mempool_txs[1].nonce, node2.mempool_txs[0].nonce + 1);
        node2.produce_block().unwrap().unwrap();
        assert_eq!(node2.chain.get_balance(&[7u8; 32]), 45);
        assert!(node2.faucet_claim([9u8; 32], 1000 + FAUCET_COOLDOWN).is_err(), "Faucet leer");

        // Fremder darf keine Records einreichen
        let mut bad = Record::new("signal", "{}");
        bad.sign(&alice).unwrap();
        assert!(node.submit_record(bad).is_err());
    }

    #[test]
    fn test_node_renews_its_randao_chain() {
        use crate::blockchain::genesis::{GenesisStake, StakingConfig};
        use crate::consensus::randao::{commit, reveal, CHAIN_LEN, RECOMMIT_MARGIN};
        let v = KeyPair::generate();
        let me = public_key_to_address(&v.public_key);
        let cfg = GenesisConfig {
            decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 1000, chain_id: "t".into(), timestamp: 1,
            authorities: vec![PubKey(v.public_key.clone())], record_writers: vec![], allocations: vec![], message: String::new(), vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false,
            staking: Some(StakingConfig {
                genesis_stakes: vec![GenesisStake { public_key: PubKey(v.public_key.clone()), amount: 1000, randao_commit: Some(commit(&v.secret_key, 0)) }],
                min_stake: 1, max_validators: 5, unbonding_secs: 10, era_blocks: 100, slash_pct: 50, reporter_pct: 10, block_reward: 0, randao: true, emission_total: 0, emission_years: 0, gov: None
            }),
        };
        let mut node = Node::in_memory(Blockchain::from_genesis(cfg).unwrap(), v.clone());
        // plenty of reveals left → nothing to do, no block
        assert!(node.maybe_randao_commit().is_none());
        assert!(node.produce_block().unwrap().is_none());
        // pretend the chain is nearly used up (state as after `u` valid reveals)
        let u = CHAIN_LEN - RECOMMIT_MARGIN;
        let st = node.chain.x.stakes.get_mut(&me).unwrap().randao.as_mut().unwrap();
        st.used = u;
        st.last = reveal(&v.secret_key, 0, u - 1).unwrap();
        // the node commits to generation 1 by itself; the block carrying it still reveals from generation 0
        let b = node.produce_block().unwrap().expect("block with the commit");
        assert_eq!(b.randao_reveal, reveal(&v.secret_key, 0, u));
        assert!(matches!(b.transactions[0].action, TxAction::RandaoCommit { generation: 1, .. }));
        let st = node.chain.x.stakes[&me].randao.unwrap();
        assert_eq!((st.generation, st.used, st.last), (1, 0, commit(&v.secret_key, 1)));
        assert!(node.maybe_randao_commit().is_none(), "fresh chain – no second commit");
    }

    #[test]
    fn test_checkpoint_blocks_other_history() {
        let auth = KeyPair::generate();
        let cfg = GenesisConfig {
            decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 1000, staking: None, vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false, chain_id: "cp".into(),
            timestamp: 1_700_000_000, authorities: vec![PubKey(auth.public_key.clone())], record_writers: vec![],
            allocations: vec![], message: String::new(),
        };
        // two histories signed by the same (old) validator key
        let mut real = Blockchain::from_genesis(cfg.clone()).unwrap();
        let mut fake = Blockchain::from_genesis(cfg.clone()).unwrap();
        for ts in [1_700_000_010, 1_700_000_011] {
            let b = real.build_block(&auth, vec![], vec![], ts).unwrap();
            real.apply_block(b, false).unwrap();
        }
        for ts in [1_700_000_012, 1_700_000_013, 1_700_000_014] {
            let b = fake.build_block(&auth, vec![], vec![], ts).unwrap();
            fake.apply_block(b, false).unwrap();
        }
        let cp = parse_checkpoint(&format!("1:{}", real.blocks[1].hash.to_hex())).unwrap();
        assert!(parse_checkpoint("1:zz").is_none() && parse_checkpoint("x").is_none());
        // a fresh node with the checkpoint refuses the longer fake history, block by block and as a chain
        let mut node = Node::in_memory(Blockchain::from_genesis(cfg.clone()).unwrap(), KeyPair::generate());
        node.checkpoint = Some(cp);
        assert!(!node.prefers(&fake));
        assert!(node.apply_remote_block(fake.blocks[1].clone()).is_err());
        let fake2 = Blockchain::replay(fake.genesis.clone(), fake.blocks[1..].to_vec()).unwrap();
        assert!(node.adopt_chain(fake2).is_err());
        // without the checkpoint the longer fake chain would win
        let mut naive = Node::in_memory(Blockchain::from_genesis(cfg).unwrap(), KeyPair::generate());
        assert!(naive.prefers(&fake));
        // the real chain is accepted
        node.apply_remote_block(real.blocks[1].clone()).unwrap();
        node.apply_remote_block(real.blocks[2].clone()).unwrap();
        assert_eq!(node.chain.height(), 2);
        let _ = naive.adopt_chain(fake);
    }

    #[test]
    fn test_adopt_longer_fork() {
        let auth = KeyPair::generate();
        let alice = KeyPair::generate();
        let alice_addr = public_key_to_address(&alice.public_key);
        let cfg = GenesisConfig {
            decimals: 8, block_time: 1, min_fee: 0, token_create_fee: 1000, staking: None, vesting: vec![], fee_per_byte: 0, fee_burn_pct: 0, state_root: false,
            chain_id: "f".into(),
            timestamp: 1_700_000_000,
            authorities: vec![PubKey(auth.public_key.clone())],
            record_writers: vec![],
            allocations: vec![Allocation { address: alice_addr, amount: 100 }],
            message: String::new(),
        };
        // Kette A: 1 Block mit Tx; Kette B: 2 leere Blöcke -> B ist länger
        let mut node = Node::in_memory(Blockchain::from_genesis(cfg.clone()).unwrap(), auth.clone());
        let mut t = Transaction::new("f", alice_addr, [5u8; 32], 10, 0, 0);
        t.sign(&alice).unwrap();
        let b1 = node.chain.build_block(&auth, vec![t.clone()], vec![], 1_700_000_010).unwrap();
        node.chain.apply_block(b1, false).unwrap();
        let mut other = Blockchain::from_genesis(cfg).unwrap();
        for ts in [1_700_000_011, 1_700_000_012] {
            let b = other.build_block(&auth, vec![], vec![], ts).unwrap();
            other.apply_block(b, false).unwrap();
        }
        assert!(node.adopt_chain(Blockchain::from_genesis(node.chain.genesis.clone()).unwrap()).is_err(), "kürzer");
        assert_eq!(node.adopt_chain(other).unwrap(), 1);
        assert_eq!(node.chain.height(), 2);
        // Tx aus dem verworfenen Block ist wieder im Mempool
        assert_eq!(node.mempool_txs.len(), 1);
        assert_eq!(node.mempool_txs[0].hash(), t.hash());
    }
}
