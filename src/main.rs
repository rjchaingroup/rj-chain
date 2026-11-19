use clap::{Parser, Subcommand};
use rj_chain::blockchain::{Allocation, GenesisConfig, PubKey};
use rj_chain::crypto::{address_to_string, public_key_to_address, string_to_address, KeyPair};
use rj_chain::network::{self, Peers};
use rj_chain::node::Node;
use rj_chain::rpc::start_rpc_server;
use rj_chain::storage::Store;
use rj_chain::units::{format_rjc, parse_rjc};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Parser)]
#[command(name = "rj-chain", version, about = "RJ Chain Node (Proof of Authority, ML-DSA-44)")]
struct Cli {
    /// Datenordner (genesis.json, node_key.json, blocks.jsonl)
    #[arg(long, global = true, default_value = "./data", env = "RJ_CHAIN_DATA")]
    data: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Args, Clone)]
struct GenesisArgs {
    #[arg(long, default_value = "rj-chain-main")]
    chain_id: String,
    /// Startguthaben in RJC, z. B. --alloc RJabc…:1000000 (mehrfach möglich)
    #[arg(long)]
    alloc: Vec<String>,
    /// Wallet-Datei, deren Schlüssel zusätzlich Records schreiben darf (mehrfach möglich)
    #[arg(long)]
    writer_wallet: Vec<PathBuf>,
    #[arg(long, default_value = "RJ Chain Genesis – quantum resistant records")]
    message: String,
    /// Sekunden pro Slot (jeder Slot gehört reihum einem Validator)
    #[arg(long, default_value_t = 5)]
    block_time: u64,
    /// Mindestgebühr pro Transaktion in RJC
    #[arg(long, default_value = "0.00001")]
    min_fee: String,
    /// Mindestgebühr für das Anlegen eines Tokens in RJC
    #[arg(long, default_value = "100")]
    token_create_fee: String,
}

#[derive(Subcommand)]
enum Cmd {
    /// Neue Kette mit einem Validator anlegen (dieser Node)
    Init {
        #[command(flatten)]
        g: GenesisArgs,
    },
    /// Testnetz mit mehreren Validatoren anlegen: OUT/node1 … OUT/nodeN, gleiche Genesis, je eigener Schlüssel
    Testnet {
        #[arg(long, default_value_t = 3)]
        nodes: usize,
        #[arg(long)]
        out: PathBuf,
        #[command(flatten)]
        g: GenesisArgs,
    },
    /// Bestehendem Netz als Beobachter-Node beitreten (prüft und speichert alle Blöcke, erzeugt keine)
    Join {
        /// genesis.json des Netzes, z. B. networks/rj-testnet-2/genesis.json
        #[arg(long)]
        genesis: PathBuf,
        /// Erwarteter Genesis-Hash (Schutz vor falscher/manipulierter Datei)
        #[arg(long)]
        expect_hash: Option<String>,
    },
    /// Node starten
    Run {
        /// RPC + Explorer (Standard nur lokal erreichbar)
        #[arg(long, default_value = "127.0.0.1:8545", env = "RJ_CHAIN_RPC")]
        rpc: String,
        /// Andere Nodes, z. B. --peer http://127.0.0.1:8546 (mehrfach möglich)
        #[arg(long)]
        peer: Vec<String>,
        /// Testnetz-Faucet: Wallet-Datei, aus der Test-RJC verschenkt werden
        #[arg(long)]
        faucet_wallet: Option<PathBuf>,
        /// RJC pro Faucet-Auszahlung
        #[arg(long, default_value = "1000")]
        faucet_amount: String,
    },
    /// Gesamte gespeicherte Kette prüfen
    Verify,
    /// Infos zum Datenordner (Adresse des Nodes, Genesis-Hash)
    Info,
}

#[derive(serde::Deserialize)]
struct WalletFile {
    public_key: String,
}

#[derive(serde::Deserialize)]
struct FullWalletFile {
    public_key: String,
    secret_key: String,
}

fn load_keypair(path: &Path) -> Result<KeyPair, String> {
    let s = std::fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let w: FullWalletFile = serde_json::from_str(&s).map_err(|e| format!("{}: {}", path.display(), e))?;
    let kp = KeyPair {
        public_key: hex::decode(w.public_key).map_err(|e| e.to_string())?,
        secret_key: hex::decode(w.secret_key).map_err(|e| e.to_string())?,
    };
    kp.check().map_err(|e| e.to_string())?;
    Ok(kp)
}

fn main() {
    let cli = Cli::parse();
    let code = match cli.cmd {
        Cmd::Init { g } => init(&Store::open(&cli.data), g),
        Cmd::Testnet { nodes, out, g } => testnet(nodes, out, g),
        Cmd::Join { genesis, expect_hash } => join(&Store::open(&cli.data), genesis, expect_hash),
        Cmd::Run { rpc, peer, faucet_wallet, faucet_amount } => run(Store::open(&cli.data), rpc, peer, faucet_wallet, faucet_amount),
        Cmd::Verify => verify(Store::open(&cli.data)),
        Cmd::Info => info(&Store::open(&cli.data)),
    };
    std::process::exit(code);
}

/// Genesis aus den Argumenten bauen
fn genesis_from(g: &GenesisArgs, authorities: Vec<PubKey>) -> Result<GenesisConfig, String> {
    let mut allocations = Vec::new();
    for a in &g.alloc {
        let (addr, amount) = a.rsplit_once(':').ok_or_else(|| format!("--alloc erwartet ADRESSE:BETRAG, bekam {}", a))?;
        let address = string_to_address(addr).ok_or_else(|| format!("ungültige Adresse in {}", a))?;
        let amount = parse_rjc(amount).ok_or_else(|| format!("ungültiger Betrag in {}", a))?;
        allocations.push(Allocation { address, amount });
    }
    let mut record_writers = Vec::new();
    for w in &g.writer_wallet {
        let pk = std::fs::read_to_string(w)
            .ok()
            .and_then(|s| serde_json::from_str::<WalletFile>(&s).ok())
            .and_then(|wf| hex::decode(wf.public_key).ok())
            .ok_or_else(|| format!("Wallet {} nicht lesbar", w.display()))?;
        record_writers.push(PubKey(pk));
    }
    let min_fee = parse_rjc(&g.min_fee).ok_or("ungültige --min-fee")?;
    let token_create_fee = parse_rjc(&g.token_create_fee).ok_or("ungültige --token-create-fee")?;
    if g.block_time == 0 {
        return Err("--block-time muss mindestens 1 sein".into());
    }
    Ok(GenesisConfig {
        decimals: 8,
        block_time: g.block_time,
        min_fee,
        token_create_fee,
        chain_id: g.chain_id.clone(),
        timestamp: chrono::Utc::now().timestamp(),
        authorities,
        record_writers,
        allocations,
        message: g.message.clone(),
    })
}

fn init(store: &Store, g: GenesisArgs) -> i32 {
    let key = KeyPair::generate();
    let genesis = match genesis_from(&g, vec![PubKey(key.public_key.clone())]) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("❌ {}", e);
            return 2;
        }
    };
    match store.init(&genesis, &key) {
        Ok(()) => {
            let chain = rj_chain::blockchain::Blockchain::from_genesis(genesis).expect("genesis");
            println!("✅ Kette angelegt in {}", store.dir().display());
            println!("   Node-/Validator-Adresse: {}", address_to_string(&public_key_to_address(&key.public_key)));
            println!("   Genesis-Hash: {}", chain.blocks[0].hash.to_hex());
            println!("   ⚠️  node_key.json sichern – ohne ihn kann niemand mehr Blöcke erzeugen.");
            0
        }
        Err(e) => {
            eprintln!("❌ {}", e);
            1
        }
    }
}

fn testnet(nodes: usize, out: PathBuf, g: GenesisArgs) -> i32 {
    if !(1..=21).contains(&nodes) {
        eprintln!("❌ --nodes muss zwischen 1 und 21 liegen");
        return 2;
    }
    let keys: Vec<KeyPair> = (0..nodes).map(|_| KeyPair::generate()).collect();
    let genesis = match genesis_from(&g, keys.iter().map(|k| PubKey(k.public_key.clone())).collect()) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("❌ {}", e);
            return 2;
        }
    };
    for (i, k) in keys.iter().enumerate() {
        let store = Store::open(out.join(format!("node{}", i + 1)).join("data"));
        if let Err(e) = store.init(&genesis, k) {
            eprintln!("❌ node{}: {}", i + 1, e);
            return 1;
        }
        println!("✅ node{}: Validator {}", i + 1, address_to_string(&public_key_to_address(&k.public_key)));
    }
    let chain = rj_chain::blockchain::Blockchain::from_genesis(genesis).expect("genesis");
    println!("   Genesis-Hash: {}", chain.blocks[0].hash.to_hex());
    0
}

fn join(store: &Store, genesis: PathBuf, expect_hash: Option<String>) -> i32 {
    let g: GenesisConfig = match std::fs::read_to_string(&genesis)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
    {
        Ok(g) => g,
        Err(e) => {
            eprintln!("❌ {}: {}", genesis.display(), e);
            return 2;
        }
    };
    let chain = match rj_chain::blockchain::Blockchain::from_genesis(g.clone()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("❌ Genesis ungültig: {}", e);
            return 2;
        }
    };
    let hash = chain.blocks[0].hash.to_hex();
    if let Some(want) = expect_hash {
        if !want.trim().eq_ignore_ascii_case(&hash) {
            eprintln!("❌ Genesis-Hash passt nicht: Datei {} – erwartet {}", hash, want.trim());
            return 2;
        }
    }
    // eigener Schlüssel nur zur Identifikation – steht nicht in der Validatorliste, erzeugt also keine Blöcke
    let key = KeyPair::generate();
    match store.init(&g, &key) {
        Ok(()) => {
            println!("✅ Beobachter-Node angelegt in {} – Netz {}", store.dir().display(), g.chain_id);
            println!("   Genesis-Hash: {}", hash);
            println!("   Starten: rj-chain --data {} run --peer <URL eines Netz-Nodes>", store.dir().display());
            0
        }
        Err(e) => {
            eprintln!("❌ {}", e);
            1
        }
    }
}

fn load(store: Store) -> Option<Node> {
    match Node::load(store) {
        Ok((node, repaired)) => {
            if repaired {
                eprintln!("⚠️  unvollständige letzte Zeile in blocks.jsonl entfernt (Absturz beim Schreiben)");
            }
            Some(node)
        }
        Err(e) => {
            eprintln!("❌ Kette konnte nicht geladen werden: {}", e);
            None
        }
    }
}

fn verify(store: Store) -> i32 {
    let Some(node) = load(store) else { return 1 };
    let c = &node.chain;
    println!("✅ Kette gültig: {} Blöcke geprüft", c.height());
    println!("   Kopf: {}", c.latest_block().hash.to_hex());
    println!("   Transaktionen: {}, Records: {}, Konten: {}", c.tx_index.len(), c.record_index.len(), c.balances.len());
    0
}

fn info(store: &Store) -> i32 {
    match (store.load_genesis(), store.load_key()) {
        (Ok(g), Ok(k)) => {
            let chain = rj_chain::blockchain::Blockchain::from_genesis(g.clone()).expect("genesis");
            println!("Chain-ID: {}", g.chain_id);
            println!("Genesis-Hash: {}", chain.blocks[0].hash.to_hex());
            println!("Node-Adresse: {}", address_to_string(&public_key_to_address(&k.public_key)));
            println!("Validatoren: {}, Record-Schreiber: {}, Slot: {} s, Mindestgebühr: {} RJC", g.authorities.len(), g.record_writers.len(), g.block_time, format_rjc(g.min_fee));
            0
        }
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("❌ {}", e);
            1
        }
    }
}

fn run(store: Store, rpc: String, peer: Vec<String>, faucet_wallet: Option<PathBuf>, faucet_amount: String) -> i32 {
    let Some(mut node) = load(store) else { return 1 };
    if let Some(fw) = faucet_wallet {
        let Some(amount) = parse_rjc(&faucet_amount).filter(|a| *a > 0) else {
            eprintln!("❌ ungültige --faucet-amount");
            return 2;
        };
        match load_keypair(&fw) {
            Ok(kp) => {
                let f = rj_chain::node::Faucet::new(kp, amount);
                let a = f.address();
                println!("🚰 Faucet aktiv: {} – {} RJC pro Auszahlung, Bestand {} RJC", address_to_string(&a), format_rjc(f.amount), format_rjc(node.chain.get_balance(&a)));
                node.faucet = Some(f);
            }
            Err(e) => {
                eprintln!("❌ Faucet-Wallet: {}", e);
                return 1;
            }
        }
    }
    let peers: Vec<String> = peer.into_iter().map(|p| p.trim_end_matches('/').to_string()).filter(|p| p.starts_with("http://") || p.starts_with("https://")).collect();
    node.peers = peers.clone();
    let g = &node.chain.genesis;
    let me = node.public_key().to_vec();
    let role = match g.authorities.iter().position(|a| a.0 == me) {
        Some(i) => format!("Validator {}/{}", i + 1, g.authorities.len()),
        None => format!("Beobachter ({} Validatoren)", g.authorities.len()),
    };
    println!("🚀 RJ Chain Node – {} – Höhe {} – {} – Slot {} s", g.chain_id, node.chain.height(), role, g.block_time);
    if !peers.is_empty() {
        println!("🔗 Peers: {}", peers.join(", "));
    }
    let node = Arc::new(Mutex::new(node));
    let rt = tokio::runtime::Runtime::new().expect("tokio");
    rt.block_on(async move {
        let producer = node.clone();
        tokio::spawn(async move {
            // jede Sekunde prüfen, ob unser Slot dran ist und etwas im Mempool liegt
            let mut iv = tokio::time::interval(Duration::from_secs(1));
            loop {
                iv.tick().await;
                let res = { producer.lock().map(|mut n| n.produce_block()) };
                match res {
                    Ok(Ok(Some(b))) => println!("⛓  Block {} – {} Tx, {} Records – {}…", b.height, b.transactions.len(), b.records.len(), &b.hash.to_hex()[..16]),
                    Ok(Ok(None)) => {}
                    Ok(Err(e)) => eprintln!("❌ Blockproduktion fehlgeschlagen: {}", e),
                    Err(_) => {
                        eprintln!("❌ Node-Zustand beschädigt (Mutex) – beende");
                        std::process::exit(1);
                    }
                }
            }
        });
        network::spawn(node.clone(), Arc::new(Peers::new(peers)));
        if let Err(e) = start_rpc_server(node, &rpc).await {
            eprintln!("❌ RPC-Server: {}", e);
            return 1;
        }
        0
    })
}
