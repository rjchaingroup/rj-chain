//! RJ Chain Wallet & Werkzeuge. Signiert immer lokal – der private Schlüssel verlässt den Rechner nie.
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
    /// Wallet-Datei
    #[arg(long, global = true, default_value = "wallet.json", env = "RJ_WALLET")]
    wallet: PathBuf,
    /// RPC-Adresse des Nodes
    #[arg(long, global = true, default_value = "http://127.0.0.1:8545", env = "RJ_RPC")]
    rpc: String,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Neue Wallet anlegen (Datei mit Rechten 600)
    New,
    /// Adresse anzeigen
    Address,
    /// Kontostand
    Balance {
        /// andere Adresse (Standard: eigene)
        address: Option<String>,
    },
    /// RJC senden, z. B. send RJabc… 12.5
    Send {
        to: String,
        /// Betrag in RJC (bis 8 Nachkommastellen)
        amount: String,
        /// Gebühr in RJC
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Signierten Eintrag (Record) einreichen
    Record {
        /// z. B. signal, signal.result, note
        kind: String,
        /// Inhalt (meist JSON)
        payload: String,
    },
    /// Record per Hash abrufen
    GetRecord { hash: String },
    /// Infos zur Kette
    Info,
    /// Block abrufen
    Block { height: u64 },
    /// Kette vom Node vollständig prüfen lassen
    Verify,
    /// Alle Tokens auf der Kette
    Tokens,
    /// Token-Guthaben (Standard: eigene Adresse)
    TokenBalance { address: Option<String> },
    /// Neuen Token anlegen, z. B. token-create USDT "Tether USD" 1000000 --decimals 6
    TokenCreate {
        symbol: String,
        name: String,
        /// Anfangsmenge (in ganzen Token, Nachkommastellen nach --decimals)
        supply: String,
        #[arg(long, default_value_t = 8)]
        decimals: u8,
        /// darf später nachgeprägt werden
        #[arg(long)]
        mintable: bool,
        /// Gebühr in RJC (Standard = Mindestgebühr der Kette)
        #[arg(long)]
        fee: Option<String>,
    },
    /// Token senden, z. B. token-send USDT RJabc… 25.5
    TokenSend {
        symbol: String,
        to: String,
        amount: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Nachprägen (nur Ersteller, nur wenn mintable)
    TokenMint {
        symbol: String,
        amount: String,
        /// Empfänger (Standard: eigene Adresse)
        #[arg(long)]
        to: Option<String>,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Eigene Token vernichten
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
    let data = std::fs::read_to_string(path).map_err(|_| eprintln!("❌ Keine Wallet unter {} – erst 'rj-cli new'", path.display())).ok()?;
    let w: WalletData = serde_json::from_str(&data).map_err(|e| eprintln!("❌ Wallet beschädigt: {}", e)).ok()?;
    let kp = KeyPair { public_key: hex::decode(&w.public_key).ok()?, secret_key: hex::decode(&w.secret_key).ok()? };
    if let Err(e) = kp.check() {
        eprintln!("❌ Wallet-Schlüssel ungültig: {}", e);
        return None;
    }
    Some(kp)
}

async fn call(rpc: &str, method: &str, params: Value) -> Result<Value, String> {
    let body = json!({ "jsonrpc": "2.0", "method": method, "params": params, "id": 1 });
    let resp = reqwest::Client::new().post(rpc).json(&body).send().await.map_err(|e| format!("Node nicht erreichbar ({}): {}", rpc, e))?;
    let v: Value = resp.json().await.map_err(|e| e.to_string())?;
    if let Some(err) = v.get("error") {
        return Err(err["message"].as_str().unwrap_or("Fehler").to_string());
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
                eprintln!("❌ Ungültige Zieladresse (erwartet RJ + 64 Hex-Zeichen)");
                return 1;
            };
            let (Some(amount), Some(fee)) = (parse_rjc(&amount).filter(|a| *a > 0), parse_rjc(&fee)) else {
                eprintln!("❌ Ungültiger Betrag oder Gebühr (Beispiel: 12.5 – höchstens 8 Nachkommastellen)");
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
                        println!("📤 {} RJC gesendet (Gebühr {} RJC), wird im nächsten Block bestätigt", format_rjc(amount), format_rjc(fee));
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
                println!("📝 eingereicht, wird im nächsten Block festgeschrieben");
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
                println!("Noch keine Tokens.");
            }
            for t in list {
                let dec = t["decimals"].as_u64().unwrap_or(0) as u8;
                let sup: u64 = t["supply"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0);
                println!("{:<10} {:<28} Menge {:>22}  Inhaber {:>4}{}", t["symbol"].as_str().unwrap_or(""), t["name"].as_str().unwrap_or(""),
                    format_units(sup, dec), t["holders"], if t["mintable"].as_bool() == Some(true) { "  (nachprägbar)" } else { "" });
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
                    println!("Keine Tokens.");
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
                eprintln!("❌ Ungültige Menge (höchstens {} Nachkommastellen)", decimals);
                return 1;
            };
            let fee = match fee {
                Some(f) => match parse_rjc(&f) { Some(x) => x, None => { eprintln!("❌ Ungültige Gebühr"); return 1; } },
                None => match call(rpc, "getChainInfo", json!({})).await {
                    Ok(v) => v["tokenCreateFee"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0),
                    Err(e) => { eprintln!("❌ {}", e); return 1; }
                },
            };
            let me = public_key_to_address(&kp.public_key);
            let symbol = symbol.to_uppercase();
            let action = TxAction::TokenCreate { symbol: symbol.clone(), name, decimals, supply: sup, mintable };
            submit_token(rpc, &kp, me, action, fee).await.map(|v| {
                println!("🪙 Token {} angelegt ({} Stück, Gebühr {} RJC) – wird im nächsten Block bestätigt", symbol, supply, format_rjc(fee));
                println!("   TxHash: {}", v["txHash"].as_str().unwrap_or(""));
            })
        }
        Commands::TokenSend { symbol, to, amount, fee } => {
            let Some(kp) = load_wallet(&cli.wallet) else { return 1 };
            let symbol = symbol.to_uppercase();
            let Some(to_addr) = string_to_address(&to) else { eprintln!("❌ Ungültige Zieladresse (erwartet RJ + 64 Hex-Zeichen)"); return 1; };
            let dec = match token_decimals(rpc, &symbol).await { Ok(d) => d, Err(e) => { eprintln!("❌ {}", e); return 1; } };
            let (Some(amt), Some(fee)) = (parse_units(&amount, dec).filter(|a| *a > 0), parse_rjc(&fee)) else {
                eprintln!("❌ Ungültige Menge oder Gebühr ({} hat {} Nachkommastellen)", symbol, dec);
                return 1;
            };
            submit_token(rpc, &kp, to_addr, TxAction::TokenTransfer { symbol: symbol.clone(), amount: amt }, fee).await.map(|v| {
                println!("📤 {} {} gesendet, wird im nächsten Block bestätigt", amount, symbol);
                println!("   TxHash: {}", v["txHash"].as_str().unwrap_or(""));
            })
        }
        Commands::TokenMint { symbol, amount, to, fee } => {
            let Some(kp) = load_wallet(&cli.wallet) else { return 1 };
            let symbol = symbol.to_uppercase();
            let to_addr = match to {
                Some(t) => match string_to_address(&t) { Some(a) => a, None => { eprintln!("❌ Ungültige Zieladresse"); return 1; } },
                None => public_key_to_address(&kp.public_key),
            };
            let dec = match token_decimals(rpc, &symbol).await { Ok(d) => d, Err(e) => { eprintln!("❌ {}", e); return 1; } };
            let (Some(amt), Some(fee)) = (parse_units(&amount, dec).filter(|a| *a > 0), parse_rjc(&fee)) else { eprintln!("❌ Ungültige Menge oder Gebühr"); return 1; };
            submit_token(rpc, &kp, to_addr, TxAction::TokenMint { symbol: symbol.clone(), amount: amt }, fee).await.map(|v| {
                println!("➕ {} {} nachgeprägt", amount, symbol);
                println!("   TxHash: {}", v["txHash"].as_str().unwrap_or(""));
            })
        }
        Commands::TokenBurn { symbol, amount, fee } => {
            let Some(kp) = load_wallet(&cli.wallet) else { return 1 };
            let symbol = symbol.to_uppercase();
            let me = public_key_to_address(&kp.public_key);
            let dec = match token_decimals(rpc, &symbol).await { Ok(d) => d, Err(e) => { eprintln!("❌ {}", e); return 1; } };
            let (Some(amt), Some(fee)) = (parse_units(&amount, dec).filter(|a| *a > 0), parse_rjc(&fee)) else { eprintln!("❌ Ungültige Menge oder Gebühr"); return 1; };
            submit_token(rpc, &kp, me, TxAction::TokenBurn { symbol: symbol.clone(), amount: amt }, fee).await.map(|v| {
                println!("🔥 {} {} verbrannt", amount, symbol);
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
        return Err(format!("{} existiert bereits – wird nicht überschrieben", path.display()));
    }
    let kp = KeyPair::generate();
    let address = address_to_string(&public_key_to_address(&kp.public_key));
    let data = WalletData { public_key: hex::encode(&kp.public_key), secret_key: hex::encode(&kp.secret_key), address: address.clone() };
    let text = serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?;
    write_private(path, &text).map_err(|e| e.to_string())?;
    println!("✅ Wallet angelegt: {}", path.display());
    println!("📍 Adresse: {}", address);
    println!("⚠️  Datei sichern und geheim halten – sie enthält den privaten Schlüssel.");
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
