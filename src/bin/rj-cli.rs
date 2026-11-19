//! RJ Chain wallet & tools. Always signs locally – the private key never leaves this computer.
use clap::{Parser, Subcommand};
use rj_chain::blockchain::{Record, Transaction, TxAction};
use rj_chain::crypto::{address_to_string, public_key_to_address, string_to_address, KeyPair};
use rj_chain::units::{format_rjc, parse_rjc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "rj-cli", version, about = "RJ Chain Wallet")]
struct Cli {
    /// Wallet file
    #[arg(long, global = true, default_value = "wallet.json", env = "RJ_WALLET")]
    wallet: PathBuf,
    /// RPC address of the node
    #[arg(long, global = true, default_value = "http://127.0.0.1:8545", env = "RJ_RPC")]
    rpc: String,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create a new wallet (file with permissions 600)
    New,
    /// Show address
    Address,
    /// Balance
    Balance {
        /// other address (default: your own)
        address: Option<String>,
    },
    /// Send RJC, e.g. send RJabc… 12.5
    Send {
        to: String,
        /// Amount in RJC (up to 8 decimals)
        amount: String,
        /// Fee in RJC
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Submit a signed record
    Record {
        /// e.g. signal, signal.result, note
        kind: String,
        /// Content (usually JSON)
        payload: String,
    },
    /// Get a record by hash
    GetRecord { hash: String },
    /// Chain info
    Info,
    /// Get a block
    Block { height: u64 },
    /// Let the node verify the whole chain
    Verify,
    /// All tokens on the chain
    Tokens,
    /// Token balances (default: your own address)
    TokenBalance { address: Option<String> },
    /// Create a new token, e.g. token-create USDT "Tether USD" 1000000 --decimals 6
    TokenCreate {
        symbol: String,
        name: String,
        /// Initial supply (in whole tokens, decimals per --decimals)
        supply: String,
        #[arg(long, default_value_t = 8)]
        decimals: u8,
        /// may be minted later
        #[arg(long)]
        mintable: bool,
        /// Fee in RJC (default = the chain's minimum fee)
        #[arg(long)]
        fee: Option<String>,
    },
    /// Send tokens, e.g. token-send USDT RJabc… 25.5
    TokenSend {
        symbol: String,
        to: String,
        amount: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Mint more (creator only, only if mintable)
    TokenMint {
        symbol: String,
        amount: String,
        /// Recipient (default: your own address)
        #[arg(long)]
        to: Option<String>,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Burn your own tokens
    TokenBurn {
        symbol: String,
        amount: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
}

/// "12.5" mit `dec` Nachkommastellen → kleinste Einheit
fn parse_units(s: &str, dec: u8) -> Option<u64> {
    let s = s.trim();
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    if int.is_empty() && frac.is_empty() || frac.len() > dec as usize || !int.chars().all(|c| c.is_ascii_digit()) || !frac.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let scale = 10u64.checked_pow(dec as u32)?;
    let i: u64 = if int.is_empty() { 0 } else { int.parse().ok()? };
    let f: u64 = if frac.is_empty() { 0 } else { format!("{:0<width$}", frac, width = dec as usize).parse().ok()? };
    i.checked_mul(scale)?.checked_add(f)
}
fn format_units(v: u64, dec: u8) -> String {
    if dec == 0 {
        return v.to_string();
    }
    let scale = 10u64.pow(dec as u32);
    let frac = format!("{:0width$}", v % scale, width = dec as usize);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() { (v / scale).to_string() } else { format!("{}.{}", v / scale, frac) }
}

/// Token-Transaktion bauen, signieren und einreichen
async fn submit_token(rpc: &str, kp: &KeyPair, to: [u8; 32], action: TxAction, fee: u64) -> Result<Value, String> {
    let from = public_key_to_address(&kp.public_key);
    let info = call(rpc, "getChainInfo", json!({})).await?;
    let chain_id = info["chainId"].as_str().unwrap_or("").to_string();
    let n = call(rpc, "getNonce", json!({ "address": address_to_string(&from) })).await?;
    let nonce = n["pendingNonce"].as_u64().or_else(|| n["nonce"].as_u64()).unwrap_or(0);
    let mut tx = Transaction::new_token(&chain_id, from, to, action, fee, nonce);
    tx.sign(kp).map_err(|e| e.to_string())?;
    tx.validate().map_err(|e| e.to_string())?;
    call(rpc, "sendRawTransaction", json!({ "tx": tx })).await
}

async fn token_decimals(rpc: &str, symbol: &str) -> Result<u8, String> {
    let t = call(rpc, "getToken", json!({ "symbol": symbol })).await?;
    Ok(t["decimals"].as_u64().unwrap_or(0) as u8)
}

#[derive(Serialize, Deserialize)]
struct WalletData {
    public_key: String,
    secret_key: String,
    address: String,
}

fn main() {
    let cli = Cli::parse();
    let rt = tokio::runtime::Runtime::new().expect("tokio");
    let code = rt.block_on(run(cli));
    std::process::exit(code);
}

fn load_wallet(path: &Path) -> Option<KeyPair> {
    let data = std::fs::read_to_string(path).map_err(|_| eprintln!("❌ No wallet at {} – run 'rj-cli new' first", path.display())).ok()?;
    let w: WalletData = serde_json::from_str(&data).map_err(|e| eprintln!("❌ Wallet file damaged: {}", e)).ok()?;
    let kp = KeyPair { public_key: hex::decode(&w.public_key).ok()?, secret_key: hex::decode(&w.secret_key).ok()? };
    if let Err(e) = kp.check() {
        eprintln!("❌ Wallet key invalid: {}", e);
        return None;
    }
    Some(kp)
}

async fn call(rpc: &str, method: &str, params: Value) -> Result<Value, String> {
    let body = json!({ "jsonrpc": "2.0", "method": method, "params": params, "id": 1 });
    let resp = reqwest::Client::new().post(rpc).json(&body).send().await.map_err(|e| format!("Node not reachable ({}): {}", rpc, e))?;
    let v: Value = resp.json().await.map_err(|e| e.to_string())?;
    if let Some(err) = v.get("error") {
        return Err(err["message"].as_str().unwrap_or("Error").to_string());
    }
    Ok(v["result"].clone())
}

fn print(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

async fn run(cli: Cli) -> i32 {
    let rpc = cli.rpc.as_str();
    let res: Result<(), String> = match cli.command {
        Commands::New => new_wallet(&cli.wallet),
        Commands::Address => match load_wallet(&cli.wallet) {
            Some(kp) => {
                println!("{}", address_to_string(&public_key_to_address(&kp.public_key)));
                Ok(())
            }
            None => Err(String::new()),
        },
        Commands::Balance { address } => {
            let addr = match address {
                Some(a) => a,
                None => match load_wallet(&cli.wallet) {
                    Some(kp) => address_to_string(&public_key_to_address(&kp.public_key)),
                    None => return 1,
                },
            };
            call(rpc, "getBalance", json!({ "address": addr })).await.map(|v| {
                let units: u64 = v["balance"].as_str().and_then(|s| s.parse().ok()).or_else(|| v["balance"].as_u64()).unwrap_or(0);
                println!("💰 {} RJC", format_rjc(units))
            })
        }
        Commands::Send { to, amount, fee } => {
            let Some(kp) = load_wallet(&cli.wallet) else { return 1 };
            let Some(to_addr) = string_to_address(&to) else {
                eprintln!("❌ Invalid recipient address (expected RJ + 64 hex characters)");
                return 1;
            };
            let (Some(amount), Some(fee)) = (parse_rjc(&amount).filter(|a| *a > 0), parse_rjc(&fee)) else {
                eprintln!("❌ Invalid amount or fee (example: 12.5 – at most 8 decimals)");
                return 1;
            };
            let from = public_key_to_address(&kp.public_key);
            let chain_id = match call(rpc, "getChainInfo", json!({})).await {
                Ok(v) => v["chainId"].as_str().unwrap_or("").to_string(),
                Err(e) => {
                    eprintln!("❌ {}", e);
                    return 1;
                }
            };
            match call(rpc, "getNonce", json!({ "address": address_to_string(&from) })).await {
                Ok(v) => {
                    let nonce = v["pendingNonce"].as_u64().or_else(|| v["nonce"].as_u64()).unwrap_or(0);
                    let mut tx = Transaction::new(&chain_id, from, to_addr, amount, fee, nonce);
                    if let Err(e) = tx.sign(&kp) {
                        eprintln!("❌ {}", e);
                        return 1;
                    }
                    call(rpc, "sendRawTransaction", json!({ "tx": tx })).await.map(|v| {
                        println!("📤 {} RJC sent (fee {} RJC), confirmed in the next block", format_rjc(amount), format_rjc(fee));
                        println!("   TxHash: {}", v["txHash"].as_str().unwrap_or(""));
                    })
                }
                Err(e) => Err(e),
            }
        }
        Commands::Record { kind, payload } => {
            let Some(kp) = load_wallet(&cli.wallet) else { return 1 };
            let mut r = Record::new(&kind, &payload);
            if let Err(e) = r.sign(&kp).and_then(|_| r.validate()) {
                eprintln!("❌ {}", e);
                return 1;
            }
            call(rpc, "submitRecord", json!({ "record": r })).await.map(|v| {
                println!("📝 submitted, anchored in the next block");
                println!("   RecordHash: {}", v["recordHash"].as_str().unwrap_or(""));
            })
        }
        Commands::GetRecord { hash } => call(rpc, "getRecord", json!({ "hash": hash })).await.map(|v| print(&v)),
        Commands::Info => call(rpc, "getChainInfo", json!({})).await.map(|v| print(&v)),
        Commands::Block { height } => call(rpc, "getBlock", json!({ "height": height })).await.map(|v| print(&v)),
        Commands::Verify => call(rpc, "verifyChain", json!({})).await.map(|v| print(&v)),
        Commands::Tokens => call(rpc, "getTokens", json!({})).await.map(|v| {
            let list = v["tokens"].as_array().cloned().unwrap_or_default();
            if list.is_empty() {
                println!("No tokens yet.");
            }
            for t in list {
                let dec = t["decimals"].as_u64().unwrap_or(0) as u8;
                let sup: u64 = t["supply"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0);
                println!("{:<10} {:<28} supply {:>22}  holders {:>4}{}", t["symbol"].as_str().unwrap_or(""), t["name"].as_str().unwrap_or(""),
                    format_units(sup, dec), t["holders"], if t["mintable"].as_bool() == Some(true) { "  (mintable)" } else { "" });
            }
        }),
        Commands::TokenBalance { address } => {
            let addr = match address {
                Some(a) => a,
                None => match load_wallet(&cli.wallet) {
                    Some(kp) => address_to_string(&public_key_to_address(&kp.public_key)),
                    None => return 1,
                },
            };
            call(rpc, "getTokenBalances", json!({ "address": addr })).await.map(|v| {
                let list = v["tokens"].as_array().cloned().unwrap_or_default();
                if list.is_empty() {
                    println!("No tokens.");
                }
                for t in list {
                    let dec = t["decimals"].as_u64().unwrap_or(0) as u8;
                    let b: u64 = t["balance"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0);
                    println!("🪙 {} {}", format_units(b, dec), t["symbol"].as_str().unwrap_or(""));
                }
            })
        }
        Commands::TokenCreate { symbol, name, supply, decimals, mintable, fee } => {
            let Some(kp) = load_wallet(&cli.wallet) else { return 1 };
            let Some(sup) = parse_units(&supply, decimals) else {
                eprintln!("❌ Invalid amount (at most {} decimals)", decimals);
                return 1;
            };
            let fee = match fee {
                Some(f) => match parse_rjc(&f) { Some(x) => x, None => { eprintln!("❌ Invalid fee"); return 1; } },
                None => match call(rpc, "getChainInfo", json!({})).await {
                    Ok(v) => v["tokenCreateFee"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0),
                    Err(e) => { eprintln!("❌ {}", e); return 1; }
                },
            };
            let me = public_key_to_address(&kp.public_key);
            let symbol = symbol.to_uppercase();
            let action = TxAction::TokenCreate { symbol: symbol.clone(), name, decimals, supply: sup, mintable };
            submit_token(rpc, &kp, me, action, fee).await.map(|v| {
                println!("🪙 Token {} created ({} units, fee {} RJC) – confirmed in the next block", symbol, supply, format_rjc(fee));
                println!("   TxHash: {}", v["txHash"].as_str().unwrap_or(""));
            })
        }
        Commands::TokenSend { symbol, to, amount, fee } => {
            let Some(kp) = load_wallet(&cli.wallet) else { return 1 };
            let symbol = symbol.to_uppercase();
            let Some(to_addr) = string_to_address(&to) else { eprintln!("❌ Invalid recipient address (expected RJ + 64 hex characters)"); return 1; };
            let dec = match token_decimals(rpc, &symbol).await { Ok(d) => d, Err(e) => { eprintln!("❌ {}", e); return 1; } };
            let (Some(amt), Some(fee)) = (parse_units(&amount, dec).filter(|a| *a > 0), parse_rjc(&fee)) else {
                eprintln!("❌ Invalid amount or fee ({} has {} decimals)", symbol, dec);
                return 1;
            };
            submit_token(rpc, &kp, to_addr, TxAction::TokenTransfer { symbol: symbol.clone(), amount: amt }, fee).await.map(|v| {
                println!("📤 {} {} sent, confirmed in the next block", amount, symbol);
                println!("   TxHash: {}", v["txHash"].as_str().unwrap_or(""));
            })
        }
        Commands::TokenMint { symbol, amount, to, fee } => {
            let Some(kp) = load_wallet(&cli.wallet) else { return 1 };
            let symbol = symbol.to_uppercase();
            let to_addr = match to {
                Some(t) => match string_to_address(&t) { Some(a) => a, None => { eprintln!("❌ Invalid recipient address"); return 1; } },
                None => public_key_to_address(&kp.public_key),
            };
            let dec = match token_decimals(rpc, &symbol).await { Ok(d) => d, Err(e) => { eprintln!("❌ {}", e); return 1; } };
            let (Some(amt), Some(fee)) = (parse_units(&amount, dec).filter(|a| *a > 0), parse_rjc(&fee)) else { eprintln!("❌ Invalid amount or fee"); return 1; };
            submit_token(rpc, &kp, to_addr, TxAction::TokenMint { symbol: symbol.clone(), amount: amt }, fee).await.map(|v| {
                println!("➕ {} {} minted", amount, symbol);
                println!("   TxHash: {}", v["txHash"].as_str().unwrap_or(""));
            })
        }
        Commands::TokenBurn { symbol, amount, fee } => {
            let Some(kp) = load_wallet(&cli.wallet) else { return 1 };
            let symbol = symbol.to_uppercase();
            let me = public_key_to_address(&kp.public_key);
            let dec = match token_decimals(rpc, &symbol).await { Ok(d) => d, Err(e) => { eprintln!("❌ {}", e); return 1; } };
            let (Some(amt), Some(fee)) = (parse_units(&amount, dec).filter(|a| *a > 0), parse_rjc(&fee)) else { eprintln!("❌ Invalid amount or fee"); return 1; };
            submit_token(rpc, &kp, me, TxAction::TokenBurn { symbol: symbol.clone(), amount: amt }, fee).await.map(|v| {
                println!("🔥 {} {} burned", amount, symbol);
                println!("   TxHash: {}", v["txHash"].as_str().unwrap_or(""));
            })
        }
    };
    match res {
        Ok(()) => 0,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("❌ {}", e);
            }
            1
        }
    }
}

fn new_wallet(path: &Path) -> Result<(), String> {
    if path.exists() {
        return Err(format!("{} already exists – not overwriting", path.display()));
    }
    let kp = KeyPair::generate();
    let address = address_to_string(&public_key_to_address(&kp.public_key));
    let data = WalletData { public_key: hex::encode(&kp.public_key), secret_key: hex::encode(&kp.secret_key), address: address.clone() };
    let text = serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?;
    write_private(path, &text).map_err(|e| e.to_string())?;
    println!("✅ Wallet created: {}", path.display());
    println!("📍 Address: {}", address);
    println!("⚠️  Back up this file and keep it secret – it contains the private key.");
    Ok(())
}

#[cfg(unix)]
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(text.as_bytes())
}
#[cfg(not(unix))]
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    f.write_all(text.as_bytes())
}
