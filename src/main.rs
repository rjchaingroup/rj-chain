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
    /// Data folder (genesis.json, node_key.json, blocks.jsonl)
    #[arg(long, global = true, default_value = "./data", env = "RJ_CHAIN_DATA")]
    data: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Args, Clone)]
struct GenesisArgs {
    #[arg(long, default_value = "rj-chain-main")]
    chain_id: String,
    /// Initial balance in RJC, e.g. --alloc RJabc…:1000000 (repeatable)
    #[arg(long)]
    alloc: Vec<String>,
    /// Locked allocation released over time, from the genesis time:
    /// --vest ADDRESS:AMOUNT:CLIFF_DAYS:DURATION_DAYS[:LABEL], e.g. RJabc…:250000000:365:1825:founder
    /// (repeatable; the amount is added to the address's allocation)
    #[arg(long)]
    vest: Vec<String>,
    /// Wallet file whose key may also write records (repeatable)
    #[arg(long)]
    writer_wallet: Vec<PathBuf>,
    #[arg(long, default_value = "RJ Chain Genesis – quantum resistant records")]
    message: String,
    /// Seconds per slot (validators take turns, one slot each)
    #[arg(long, default_value_t = 5)]
    block_time: u64,
    /// Minimum fee per transaction in RJC
    #[arg(long, default_value = "0.00001")]
    min_fee: String,
    /// Extra fee per byte of the signed transaction in RJC (a plain transfer is about 3,850 bytes)
    #[arg(long, default_value = "0")]
    fee_per_byte: String,
    /// Percent of every transaction fee that is burned (0–100)
    #[arg(long, default_value_t = 0)]
    fee_burn_pct: u8,
    /// PoS: new RJC paid to block producers over --emission-years years, each year 80 % of the one before
    /// (reserved in the genesis, counts against the 1 billion cap)
    #[arg(long, default_value = "0")]
    emission: String,
    /// Years over which --emission is paid out (1–30); each year pays 80 % of the year before
    #[arg(long, default_value_t = 10)]
    emission_years: u8,
    /// PoS: on-chain governance with this voting period in seconds (0 = off). Quorum 40 %,
    /// parameter changes take effect 48 h after the vote, upgrades need 14 days notice
    #[arg(long, default_value_t = 0)]
    gov_voting_secs: i64,
    /// Governance: quorum in percent of the total stake (with --gov-voting-secs)
    #[arg(long, default_value_t = 40)]
    gov_quorum_pct: u8,
    /// Governance: seconds between a passed parameter change and the time it applies
    #[arg(long, default_value_t = 48 * 3600)]
    gov_param_delay_secs: i64,
    /// Governance: minimum notice in seconds between the end of an upgrade vote and its activation
    #[arg(long, default_value_t = 14 * 24 * 3600)]
    gov_upgrade_delay_secs: i64,
    /// Minimum fee for creating a token in RJC
    #[arg(long, default_value = "100")]
    token_create_fee: String,
    /// Proof of stake: every validator starts with this stake in RJC (empty = proof of authority)
    #[arg(long)]
    pos_stake: Option<String>,
    /// PoS: stake of each validator in the order of --validator-pub (one --stake per validator;
    /// replaces --pos-stake for that genesis, which still switches proof of stake on)
    #[arg(long)]
    stake: Vec<String>,
    /// PoS: smallest stake that can become a validator (RJC)
    #[arg(long, default_value = "10000")]
    min_stake: String,
    /// PoS: most validators at the same time
    #[arg(long, default_value_t = 50)]
    max_validators: u32,
    /// PoS: unbonding period in seconds (default 7 days)
    #[arg(long, default_value_t = 7 * 24 * 3600)]
    unbonding_secs: i64,
    /// PoS: blocks per era (the validator set changes only at era boundaries)
    #[arg(long, default_value_t = 100)]
    era_blocks: u64,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new chain with one validator (this node)
    Init {
        #[command(flatten)]
        g: GenesisArgs,
    },
    /// Create a test network with several validators: OUT/node1 … OUT/nodeN, same genesis, own key each
    Testnet {
        #[arg(long, default_value_t = 3)]
        nodes: usize,
        #[arg(long)]
        out: PathBuf,
        #[command(flatten)]
        g: GenesisArgs,
    },
    /// Join an existing network as an observer node (verifies and stores all blocks, produces none)
    Join {
        /// genesis.json of the network, e.g. networks/rj-testnet-2/genesis.json
        #[arg(long)]
        genesis: PathBuf,
        /// Expected genesis hash (protects against a wrong or tampered file)
        #[arg(long)]
        expect_hash: Option<String>,
        /// Trusted checkpoint HEIGHT:HASH of a final block (from the release / peers.txt) –
        /// protects against long-range attacks; a chain with another block there is refused
        #[arg(long)]
        checkpoint: Option<String>,
    },
    /// Start the node
    Run {
        /// RPC + explorer (by default only reachable locally)
        #[arg(long, default_value = "127.0.0.1:8545", env = "RJ_CHAIN_RPC")]
        rpc: String,
        /// This node's public URL, e.g. --advertise https://node.example.org – other nodes learn it
        /// and fetch blocks from it (only for nodes reachable from the internet)
        #[arg(long, env = "RJ_ADVERTISE")]
        advertise: Option<String>,
        /// Other nodes, e.g. --peer http://127.0.0.1:8546 (repeatable)
        #[arg(long)]
        peer: Vec<String>,
        /// Testnet faucet: wallet file that hands out test RJC
        #[arg(long)]
        faucet_wallet: Option<PathBuf>,
        /// RJC per faucet payout
        #[arg(long, default_value = "1000")]
        faucet_amount: String,
        /// Trusted checkpoint HEIGHT:HASH (saved to checkpoint.txt in the data folder)
        #[arg(long, env = "RJ_CHECKPOINT")]
        checkpoint: Option<String>,
    },
    /// Validator key ceremony, step 1 (on the validator's own machine): create the node key in
    /// --data and write its public key to validator.pub – only that file is shared
    Keygen,
    /// Step 2 (coordinator): build genesis.json from the validators' public keys
    Genesis {
        /// validator.pub files (repeatable, order = validator order)
        #[arg(long = "validator-pub", required = true)]
        validator_pub: Vec<PathBuf>,
        #[arg(long, default_value = "genesis.json")]
        out: PathBuf,
        #[command(flatten)]
        g: GenesisArgs,
    },
    /// Verify the whole stored chain
    Verify,
    /// Info about the data folder (node address, genesis hash)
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
        Cmd::Join { genesis, expect_hash, checkpoint } => join(&Store::open(&cli.data), genesis, expect_hash, checkpoint),
        Cmd::Run { rpc, peer, advertise, faucet_wallet, faucet_amount, checkpoint } => {
            let store = Store::open(&cli.data);
            match save_checkpoint(&store, checkpoint.as_deref()) {
                Ok(()) => run(store, rpc, peer, advertise, faucet_wallet, faucet_amount),
                Err(e) => { eprintln!("❌ {}", e); 2 }
            }
        }
        Cmd::Keygen => keygen(&Store::open(&cli.data)),
        Cmd::Genesis { validator_pub, out, g } => genesis_cmd(validator_pub, out, g),
        Cmd::Verify => verify(Store::open(&cli.data)),
        Cmd::Info => info(&Store::open(&cli.data)),
    };
    std::process::exit(code);
}

/// Genesis aus den Argumenten bauen
/// `validators` = (public key, RANDAO commitment of generation 0). PoS networks use RANDAO, so
/// every validator needs a commitment there.
fn genesis_from(g: &GenesisArgs, validators: Vec<(PubKey, Option<rj_chain::Hash>)>) -> Result<GenesisConfig, String> {
    let authorities: Vec<PubKey> = validators.iter().map(|v| v.0.clone()).collect();
    let mut allocations = Vec::new();
    for a in &g.alloc {
        let (addr, amount) = a.rsplit_once(':').ok_or_else(|| format!("--alloc expects ADDRESS:AMOUNT, got {}", a))?;
        let address = string_to_address(addr).ok_or_else(|| format!("invalid address in {}", a))?;
        let amount = parse_rjc(amount).ok_or_else(|| format!("invalid amount in {}", a))?;
        allocations.push(Allocation { address, amount });
    }
    let timestamp = chrono::Utc::now().timestamp();
    let mut vesting = Vec::new();
    for v in &g.vest {
        let p: Vec<&str> = v.splitn(5, ':').collect();
        if p.len() < 4 {
            return Err(format!("--vest expects ADDRESS:AMOUNT:CLIFF_DAYS:DURATION_DAYS[:LABEL], got {}", v));
        }
        let address = string_to_address(p[0]).ok_or_else(|| format!("invalid address in {}", v))?;
        let amount = parse_rjc(p[1]).ok_or_else(|| format!("invalid amount in {}", v))?;
        let days = |x: &str| x.parse::<i64>().ok().filter(|d| (0..=36_500).contains(d)).map(|d| d * 86_400);
        let cliff_secs = days(p[2]).ok_or_else(|| format!("invalid cliff days in {}", v))?;
        let duration_secs = days(p[3]).ok_or_else(|| format!("invalid duration days in {}", v))?;
        let s = rj_chain::blockchain::genesis::Vesting { address, amount, start: timestamp, cliff_secs, duration_secs, label: p.get(4).unwrap_or(&"").to_string() };
        if !s.is_valid() {
            return Err(format!("invalid vesting {} (amount > 0, duration > 0, cliff ≤ duration, label ≤ 32 bytes)", v));
        }
        allocations.push(Allocation { address, amount });
        vesting.push(s);
    }
    let mut record_writers = Vec::new();
    for w in &g.writer_wallet {
        let pk = std::fs::read_to_string(w)
            .ok()
            .and_then(|s| serde_json::from_str::<WalletFile>(&s).ok())
            .and_then(|wf| hex::decode(wf.public_key).ok())
            .ok_or_else(|| format!("Wallet {} not readable", w.display()))?;
        record_writers.push(PubKey(pk));
    }
    let min_fee = parse_rjc(&g.min_fee).ok_or("invalid --min-fee")?;
    let token_create_fee = parse_rjc(&g.token_create_fee).ok_or("invalid --token-create-fee")?;
    let fee_per_byte = parse_rjc(&g.fee_per_byte).ok_or("invalid --fee-per-byte")?;
    let emission_total = parse_rjc(&g.emission).ok_or("invalid --emission")?;
    if g.fee_burn_pct > 100 {
        return Err("--fee-burn-pct must be 0–100".into());
    }
    if !(1..=rj_chain::blockchain::genesis::EMISSION_YEARS_MAX).contains(&g.emission_years) {
        return Err("--emission-years must be 1–30".into());
    }
    if emission_total > 0 && g.pos_stake.is_none() {
        return Err("--emission needs proof of stake (--pos-stake)".into());
    }
    if g.gov_voting_secs != 0 && g.pos_stake.is_none() {
        return Err("--gov-voting-secs needs proof of stake (--pos-stake): votes are weighted by stake".into());
    }
    let gov = (g.gov_voting_secs != 0).then_some(rj_chain::blockchain::genesis::GovConfig {
        voting_secs: g.gov_voting_secs, quorum_pct: g.gov_quorum_pct, param_delay_secs: g.gov_param_delay_secs, upgrade_delay_secs: g.gov_upgrade_delay_secs,
    });
    if gov.as_ref().is_some_and(|c| !c.is_valid()) {
        return Err("Governance: voting 60 s–90 days, quorum 1–100 %, delays 0–365 days".into());
    }
    if g.block_time == 0 {
        return Err("--block-time must be at least 1".into());
    }
    let staking = match &g.pos_stake {
        None => None,
        Some(st) => {
            let amount = parse_rjc(st).ok_or("invalid --pos-stake")?;
            let min_stake = parse_rjc(&g.min_stake).ok_or("invalid --min-stake")?;
            let amounts: Vec<u64> = if g.stake.is_empty() {
                vec![amount; validators.len()]
            } else {
                if g.stake.len() != validators.len() {
                    return Err("--stake: give one value per --validator-pub, in the same order".into());
                }
                g.stake.iter().map(|x| parse_rjc(x).ok_or("invalid --stake")).collect::<Result<_, _>>()?
            };
            if amounts.iter().any(|a| *a < min_stake) || amount < min_stake || g.max_validators == 0 || g.era_blocks == 0 || g.unbonding_secs < 0 {
                return Err("PoS: stake below --min-stake or invalid parameters".into());
            }
            if validators.iter().any(|v| v.1.is_none()) {
                return Err("PoS: every validator.pub needs its RANDAO commitment (second line) – run `rj-chain keygen` with v0.7 or newer".into());
            }
            Some(rj_chain::blockchain::genesis::StakingConfig {
                genesis_stakes: validators.iter().zip(&amounts).map(|(v, a)| rj_chain::blockchain::genesis::GenesisStake { public_key: v.0.clone(), amount: *a, randao_commit: v.1 }).collect(),
                min_stake,
                max_validators: g.max_validators,
                unbonding_secs: g.unbonding_secs,
                era_blocks: g.era_blocks,
                slash_pct: 50,
                reporter_pct: 10,
                block_reward: 0,
                randao: true,
                emission_total,
                // 10 = the default: leave it out so the genesis looks like before
                emission_years: if emission_total == 0 || g.emission_years == 10 { 0 } else { g.emission_years },
                gov,
            })
        }
    };
    Ok(GenesisConfig {
        decimals: 8,
        block_time: g.block_time,
        min_fee,
        token_create_fee,
        chain_id: g.chain_id.clone(),
        timestamp,
        authorities,
        record_writers,
        allocations,
        message: g.message.clone(),
        staking,
        vesting,
        fee_per_byte,
        fee_burn_pct: g.fee_burn_pct,
        state_root: true,
    })
}

/// Public key and RANDAO commitment (generation 0) of a key this program holds
fn with_commit(k: &KeyPair) -> (PubKey, Option<rj_chain::Hash>) {
    (PubKey(k.public_key.clone()), Some(rj_chain::consensus::randao::commit(&k.secret_key, 0)))
}

fn init(store: &Store, g: GenesisArgs) -> i32 {
    let key = KeyPair::generate();
    let genesis = match genesis_from(&g, vec![with_commit(&key)]) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("❌ {}", e);
            return 2;
        }
    };
    match store.init(&genesis, &key) {
        Ok(()) => {
            let chain = rj_chain::blockchain::Blockchain::from_genesis(genesis).expect("genesis");
            println!("✅ Chain created in {}", store.dir().display());
            println!("   Node/validator address: {}", address_to_string(&public_key_to_address(&key.public_key)));
            println!("   Genesis hash: {}", chain.blocks[0].hash.to_hex());
            println!("   ⚠️  Back up node_key.json – without it nobody can produce blocks any more.");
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
        eprintln!("❌ --nodes must be between 1 and 21");
        return 2;
    }
    let keys: Vec<KeyPair> = (0..nodes).map(|_| KeyPair::generate()).collect();
    let genesis = match genesis_from(&g, keys.iter().map(with_commit).collect()) {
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
    println!("   Genesis hash: {}", chain.blocks[0].hash.to_hex());
    0
}

fn keygen(store: &Store) -> i32 {
    let key = KeyPair::generate();
    if let Err(e) = store.init_key(&key) {
        eprintln!("❌ {}", e);
        return 1;
    }
    let pubfile = store.dir().join("validator.pub");
    // line 1: public key, line 2: RANDAO commitment (generation 0) – both public
    let commit = rj_chain::consensus::randao::commit(&key.secret_key, 0);
    if let Err(e) = std::fs::write(&pubfile, format!("{}\n{}\n", hex::encode(&key.public_key), commit.to_hex())) {
        eprintln!("❌ {}: {}", pubfile.display(), e);
        return 1;
    }
    println!("🔑 Validator key created in {} (node_key.json, private – back it up offline)", store.dir().display());
    println!("   Address: {}", address_to_string(&public_key_to_address(&key.public_key)));
    println!("   Send ONLY {} to the network coordinator.", pubfile.display());
    0
}

fn genesis_cmd(pubs: Vec<PathBuf>, out: PathBuf, g: GenesisArgs) -> i32 {
    let mut keys: Vec<(PubKey, Option<rj_chain::Hash>)> = Vec::new();
    for p in &pubs {
        let text = std::fs::read_to_string(p).unwrap_or_default();
        let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
        let k = lines.next().and_then(|l| hex::decode(l).ok());
        let commit = match lines.next() {
            None => None,
            Some(l) => match rj_chain::Hash::from_hex(l) {
                Some(h) => Some(h),
                None => {
                    eprintln!("❌ {}: second line is not a RANDAO commitment (64 bytes hex)", p.display());
                    return 2;
                }
            },
        };
        match k {
            Some(k) if k.len() == 1312 => {
                if keys.iter().any(|x| x.0 .0 == k) {
                    eprintln!("❌ {}: same key twice", p.display());
                    return 2;
                }
                keys.push((PubKey(k), commit))
            }
            _ => {
                eprintln!("❌ {}: not an ML-DSA-44 public key (1312 bytes hex)", p.display());
                return 2;
            }
        }
    }
    let genesis = match genesis_from(&g, keys) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("❌ {}", e);
            return 2;
        }
    };
    let chain = match rj_chain::blockchain::Blockchain::from_genesis(genesis.clone()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("❌ Invalid genesis: {}", e);
            return 2;
        }
    };
    if out.exists() {
        eprintln!("❌ {} exists – will not overwrite", out.display());
        return 2;
    }
    let hash = chain.blocks[0].hash.to_hex();
    if let Err(e) = std::fs::write(&out, serde_json::to_string_pretty(&genesis).unwrap_or_default())
        .and_then(|_| std::fs::write(out.with_extension("hash"), format!("{}\n", hash)))
    {
        eprintln!("❌ {}: {}", out.display(), e);
        return 1;
    }
    println!("✅ {} – {} validators, chain {}", out.display(), genesis.authorities.len(), genesis.chain_id);
    println!("   Genesis hash: {}", hash);
    println!("   Every validator: rj-chain --data <its folder> join --genesis {} --expect-hash {}", out.display(), hash);
    0
}

/// Validates and stores a checkpoint given on the command line (None = keep the existing file)
fn save_checkpoint(store: &Store, cp: Option<&str>) -> Result<(), String> {
    let Some(cp) = cp.map(str::trim).filter(|s| !s.is_empty()) else { return Ok(()) };
    let (h, x) = rj_chain::node::parse_checkpoint(cp).ok_or("--checkpoint expects HEIGHT:HASH (hash = 128 hex characters)")?;
    store.write_small("checkpoint.txt", &format!("{}:{}", h, x.to_hex())).map_err(|e| e.to_string())?;
    println!("🔖 Trusted checkpoint: block {} = {}…", h, &x.to_hex()[..16]);
    Ok(())
}

fn join(store: &Store, genesis: PathBuf, expect_hash: Option<String>, checkpoint: Option<String>) -> i32 {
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
            eprintln!("❌ Invalid genesis: {}", e);
            return 2;
        }
    };
    let hash = chain.blocks[0].hash.to_hex();
    if let Some(want) = expect_hash {
        if !want.trim().eq_ignore_ascii_case(&hash) {
            eprintln!("❌ Genesis hash mismatch: file {} – expected {}", hash, want.trim());
            return 2;
        }
    }
    // a folder with a key from `keygen` keeps it (validator); otherwise a fresh key only
    // identifies this observer node – it is not in the validator list and produces no blocks
    let res = if store.has_key() {
        store.init_genesis(&g).and_then(|_| store.load_key()).map(|k| g.authorities.iter().any(|a| a.0 == k.public_key))
    } else {
        store.init(&g, &KeyPair::generate()).map(|_| false)
    };
    if let Err(e) = res.as_ref().map_err(|e| e.to_string()).and_then(|_| save_checkpoint(store, checkpoint.as_deref())) {
        eprintln!("❌ {}", e);
        return 1;
    }
    match res {
        Ok(is_validator) => {
            println!("✅ {} node created in {} – network {}", if is_validator { "Validator" } else { "Observer" }, store.dir().display(), g.chain_id);
            println!("   Genesis hash: {}", hash);
            println!("   Start: rj-chain --data {} run --peer <URL of a network node>", store.dir().display());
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
                eprintln!("⚠️  removed incomplete last line in blocks.jsonl (crash while writing)");
            }
            Some(node)
        }
        Err(e) => {
            eprintln!("❌ Could not load the chain: {}", e);
            None
        }
    }
}

fn verify(store: Store) -> i32 {
    let Some(node) = load(store) else { return 1 };
    let c = &node.chain;
    println!("✅ Chain valid: {} blocks verified", c.height());
    println!("   Head: {}", c.latest_block().hash.to_hex());
    println!("   Transactions: {}, records: {}, accounts: {}", c.tx_index.len(), c.record_index.len(), c.balances.len());
    0
}

fn info(store: &Store) -> i32 {
    match (store.load_genesis(), store.load_key()) {
        (Ok(g), Ok(k)) => {
            let chain = rj_chain::blockchain::Blockchain::from_genesis(g.clone()).expect("genesis");
            println!("Chain-ID: {}", g.chain_id);
            println!("Genesis hash: {}", chain.blocks[0].hash.to_hex());
            println!("Node address: {}", address_to_string(&public_key_to_address(&k.public_key)));
            println!("Validators: {}, record writers: {}, slot: {} s, minimum fee: {} RJC", g.authorities.len(), g.record_writers.len(), g.block_time, format_rjc(g.min_fee));
            0
        }
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("❌ {}", e);
            1
        }
    }
}

fn run(store: Store, rpc: String, peer: Vec<String>, advertise: Option<String>, faucet_wallet: Option<PathBuf>, faucet_amount: String) -> i32 {
    let data_dir = store.dir().to_path_buf();
    let own = match advertise.as_deref().map(|a| (a, rj_chain::network::discovery::normalize(a))) {
        None => None,
        Some((_, Some(u))) => {
            // our own public host name must pass the DNS-rebinding check
            if let Some((h, _)) = rj_chain::network::discovery::host_port(&u) {
                let hosts = std::env::var("RJ_CHAIN_HOSTS").unwrap_or_default();
                std::env::set_var("RJ_CHAIN_HOSTS", if hosts.is_empty() { h } else { format!("{},{}", hosts, h) });
            }
            println!("📣 Public URL: {}", u);
            Some(u)
        }
        Some((a, None)) => {
            eprintln!("❌ --advertise must be http(s)://host[:port], got {}", a);
            return 2;
        }
    };
    let Some(mut node) = load(store) else { return 1 };
    if let Some(fw) = faucet_wallet {
        let Some(amount) = parse_rjc(&faucet_amount).filter(|a| *a > 0) else {
            eprintln!("❌ invalid --faucet-amount");
            return 2;
        };
        match load_keypair(&fw) {
            Ok(kp) => {
                let f = rj_chain::node::Faucet::new(kp, amount);
                let a = f.address();
                println!("🚰 Faucet active: {} – {} RJC per payout, balance {} RJC", address_to_string(&a), format_rjc(f.amount), format_rjc(node.chain.get_balance(&a)));
                node.faucet = Some(f);
            }
            Err(e) => {
                eprintln!("❌ Faucet wallet: {}", e);
                return 1;
            }
        }
    }
    let peers: Vec<String> = peer.iter().filter_map(|p| rj_chain::network::discovery::normalize(p)).collect();
    if peers.len() < peer.len() {
        eprintln!("⚠️  Ignored invalid --peer value(s) (expected http(s)://host[:port])");
    }
    node.peers = peers.clone();
    let g = &node.chain.genesis;
    let me = node.public_key().to_vec();
    let role = match g.authorities.iter().position(|a| a.0 == me) {
        Some(i) => format!("Validator {}/{}", i + 1, g.authorities.len()),
        None => format!("Observer ({} validators)", g.authorities.len()),
    };
    println!("🚀 RJ Chain node – {} – height {} – {} – slot {} s", g.chain_id, node.chain.height(), role, g.block_time);
    if !peers.is_empty() {
        println!("🔗 Peers: {}", peers.join(", "));
    }
    let node = Arc::new(Mutex::new(node));
    let rt = tokio::runtime::Runtime::new().expect("tokio");
    rt.block_on(async move {
        let producer = node.clone();
        let peers = Arc::new(Peers::with_discovery(peers, own, Some(data_dir.join("peers.json"))));
        let peers_p = peers.clone();
        tokio::spawn(async move {
            // check 4× per second whether it is our slot and something is waiting (with 1-s slots a
            // 1-s tick could miss the slot entirely)
            let mut iv = tokio::time::interval(Duration::from_millis(250));
            loop {
                iv.tick().await;
                let res = {
                    producer.lock().map(|mut n| {
                        let r = n.produce_block();
                        n.tick_vote(chrono::Utc::now().timestamp_millis()); // finality vote when due
                        r
                    })
                };
                match res {
                    Ok(Ok(Some(b))) => {
                        println!("⛓  Block {} – {} Tx, {} Records – {}…", b.height, b.transactions.len(), b.records.len(), &b.hash.to_hex()[..16]);
                        network::broadcast_block(peers_p.clone(), b);
                    }
                    Ok(Ok(None)) => {}
                    Ok(Err(e)) => eprintln!("❌ Block production failed: {}", e),
                    Err(_) => {
                        eprintln!("❌ Node state corrupted (mutex) – exiting");
                        std::process::exit(1);
                    }
                }
            }
        });
        network::spawn(node.clone(), peers);
        if let Err(e) = start_rpc_server(node, &rpc).await {
            eprintln!("❌ RPC-Server: {}", e);
            return 1;
        }
        0
    })
}
