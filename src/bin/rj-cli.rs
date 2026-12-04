//! RJ Chain wallet & tools. Always signs locally – the private key never leaves this computer.
use clap::{Parser, Subcommand};
use rj_chain::blockchain::{Record, Transaction, TxAction};
use rj_chain::crypto::{address_to_string, public_key_to_address, string_to_address, KeyPair};

/// Reason why an address was refused (format or checksum), for error messages.
fn addr_err(s: &str) -> String {
    if !s.starts_with("RJ") {
        return format!("invalid address {s}: must start with RJ");
    }
    match rj_chain::crypto::parse_address_str(s) {
        Err(e) => format!("invalid address {s}: {e}"),
        Ok(_) => format!("invalid address {s}"),
    }
}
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
    /// New random secret for an HTLC (keep it private until you claim) and its SHA-256 hash
    HtlcSecret,
    /// Lock RJC or tokens for someone: htlc-lock RJabc… 25 --hash <sha256> --expires 24h [--asset USDT]
    HtlcLock {
        to: String,
        amount: String,
        /// SHA-256 of the secret (hex, 64 characters)
        #[arg(long)]
        hash: String,
        /// how long the recipient has to claim: e.g. 30m, 12h, 2d (or a unix time)
        #[arg(long, default_value = "24h")]
        expires: String,
        /// RJC (default) or a token symbol
        #[arg(long, default_value = "RJC")]
        asset: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Claim a lock with its secret (pays out to the lock's recipient)
    HtlcClaim {
        id: String,
        /// the secret (hex)
        secret: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Return an expired lock to its sender
    HtlcRefund {
        id: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Show one lock, or all locks of an address: htlc <id> | htlc --address RJ…
    Htlc {
        id: Option<String>,
        #[arg(long)]
        address: Option<String>,
    },
    /// Burn your own tokens
    TokenBurn {
        symbol: String,
        amount: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Hand a token you own (mint right) to another address, e.g. a multisig wallet
    TokenSetOwner {
        symbol: String,
        to: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// New multisig wallet: multisig-create RJa…,RJb…,RJc… 2
    MultisigCreate {
        /// owner addresses, comma separated (include your own if you want to be an owner)
        owners: String,
        threshold: u8,
        /// Fee in RJC (default = the chain's creation fee)
        #[arg(long)]
        fee: Option<String>,
    },
    /// Show a multisig wallet and its proposals
    Multisig { address: String },
    /// Propose a payment from a multisig wallet (counts as your approval)
    MultisigPay {
        /// the multisig wallet address
        multisig: String,
        to: String,
        amount: String,
        #[arg(long, default_value = "RJC")]
        asset: String,
        /// how long the other owners have to approve: e.g. 12h, 7d
        #[arg(long, default_value = "7d")]
        expires: String,
        /// unique reference (e.g. the bridge burn it pays out) – refused if already used
        #[arg(long, default_value = "")]
        reference: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Propose minting a token the wallet owns
    MultisigMint {
        /// the multisig wallet address
        multisig: String,
        symbol: String,
        to: String,
        amount: String,
        #[arg(long, default_value = "7d")]
        expires: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Propose new owners/threshold: multisig-owners <wallet> RJa…,RJb… 2
    MultisigOwners {
        /// the multisig wallet address
        multisig: String,
        owners: String,
        threshold: u8,
        #[arg(long, default_value = "7d")]
        expires: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Approve a proposal (runs it once enough owners approved)
    MultisigApprove {
        proposal: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Withdraw your own proposal (or any expired one)
    MultisigCancel {
        proposal: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// All DEX pools
    Pools,
    /// Add liquidity: pool-add USDT 1000 --tokens 2000 (creates the pool if missing)
    PoolAdd {
        symbol: String,
        /// RJC to deposit
        rjc: String,
        /// most tokens to deposit (first deposit: exactly this, sets the price)
        #[arg(long)]
        tokens: String,
        /// accepted price move in percent
        #[arg(long, default_value = "1")]
        slippage: String,
        /// Fee in RJC (default: creation fee for a new pool, else 0.0001)
        #[arg(long)]
        fee: Option<String>,
    },
    /// Remove liquidity: pool-remove USDT <shares|all>
    PoolRemove {
        symbol: String,
        shares: String,
        #[arg(long, default_value = "1")]
        slippage: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Swap: swap USDT 10 (pay 10 RJC for USDT) or swap USDT 25 --sell-token (pay 25 USDT for RJC)
    Swap {
        symbol: String,
        amount: String,
        #[arg(long)]
        sell_token: bool,
        /// accepted price move in percent
        #[arg(long, default_value = "1")]
        slippage: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Validators, weights and stakes
    Validators,
    /// Bond RJC (proof of stake) – your key becomes a validator candidate
    Stake {
        amount: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Start unbonding RJC (can be withdrawn after the unbonding period)
    Unstake {
        amount: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Pay out unbonded RJC whose period is over
    Withdraw {
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Set the cold wallet that receives withdrawn stake. First time: run it with the validator
    /// wallet. Later only the payout wallet can change it: run with --wallet <payout> --staker <validator address>
    StakePayout {
        payout: String,
        /// validator (staker) address – only needed when the payout wallet changes it
        #[arg(long)]
        staker: Option<String>,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Delegate RJC to a validator without running a node: delegate RJabc… 500
    Delegate {
        validator: String,
        amount: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Start unbonding delegated RJC (withdraw after the unbonding period): undelegate RJabc… 500
    Undelegate {
        validator: String,
        amount: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Pay out undelegated RJC whose unbonding period is over
    WithdrawDelegation {
        validator: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Validator: commission on the delegators' part of your fees in percent, e.g. set-commission 5
    /// (a raise takes effect after the unbonding period)
    SetCommission {
        percent: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Your delegations (or those of --address / to a validator)
    Delegations {
        #[arg(long)]
        address: Option<String>,
    },
    /// Governance: rules, parameters in force, proposals and your voting power
    Gov {
        #[arg(long)]
        address: Option<String>,
    },
    /// Governance: one proposal with its votes
    GovShow { id: String },
    /// Governance: propose a parameter change, e.g. gov-param fee_per_byte 2 --title "…"
    /// (value in the parameter's unit: smallest RJC units, seconds, percent or count – see `gov`).
    /// Needs min_stake of own or delegated stake; the fee is the token creation fee.
    GovParam {
        name: String,
        value: u64,
        #[arg(long)]
        title: String,
        /// default: the token creation fee of the network
        #[arg(long)]
        fee: Option<String>,
    },
    /// Governance: signal that software version VERSION activates at block HEIGHT (needs > 2/3 yes)
    GovUpgrade {
        version: String,
        height: u64,
        #[arg(long)]
        title: String,
        #[arg(long)]
        fee: Option<String>,
    },
    /// Governance: vote yes, no or abstain (a later vote replaces the earlier one)
    GovVote {
        id: String,
        choice: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
}

fn parse_addrs(s: &str) -> Result<Vec<[u8; 32]>, String> {
    s.split(',').map(|a| string_to_address(a.trim()).ok_or_else(|| addr_err(a.trim()))).collect()
}

/// amount × (100 − pct) / 100, rounded down
fn minus_pct(v: u64, pct: &str) -> Result<u64, String> {
    let p = parse_units(pct, 2).filter(|p| *p <= 10_000).ok_or("invalid --slippage (0-100)")?;
    Ok((v as u128 * (10_000 - p as u128) / 10_000) as u64)
}

async fn creation_fee(rpc: &str, fee: &Option<String>) -> Result<u64, String> {
    match fee {
        Some(f) => parse_rjc(f).ok_or_else(|| "invalid fee".to_string()),
        None => {
            let info = call(rpc, "getChainInfo", json!({})).await?;
            info["tokenCreateFee"].as_str().and_then(|v| v.parse().ok()).ok_or_else(|| "node did not report tokenCreateFee".to_string())
        }
    }
}

fn now_s() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// the ext commands (testnet-3); None = not one of them
async fn run_ext(cli: &Cli) -> Option<Result<(), String>> {
    use rj_chain::blockchain::transaction::{msig_address, MsigOp};
    let rpc = cli.rpc.as_str();
    let fee_of = |f: &str| parse_rjc(f).ok_or_else(|| "invalid fee".to_string());
    let tx_line = |v: &Value| println!("   TxHash: {}", v["txHash"].as_str().unwrap_or(""));
    let is_ext = matches!(cli.command, Commands::TokenSetOwner { .. } | Commands::MultisigCreate { .. } | Commands::Multisig { .. }
        | Commands::MultisigPay { .. } | Commands::MultisigMint { .. } | Commands::MultisigOwners { .. } | Commands::MultisigApprove { .. }
        | Commands::MultisigCancel { .. } | Commands::Pools | Commands::PoolAdd { .. } | Commands::PoolRemove { .. } | Commands::Swap { .. }
        | Commands::Validators | Commands::Stake { .. } | Commands::Unstake { .. } | Commands::Withdraw { .. } | Commands::StakePayout { .. }
        | Commands::Delegate { .. } | Commands::Undelegate { .. } | Commands::WithdrawDelegation { .. } | Commands::SetCommission { .. } | Commands::Delegations { .. }
        | Commands::Gov { .. } | Commands::GovShow { .. } | Commands::GovParam { .. } | Commands::GovUpgrade { .. } | Commands::GovVote { .. });
    if !is_ext {
        return None;
    }
    let needs_wallet = !matches!(cli.command, Commands::Multisig { .. } | Commands::Pools | Commands::Validators | Commands::Delegations { address: Some(_) }
        | Commands::Gov { address: Some(_) } | Commands::GovShow { .. });
    let kp = if needs_wallet {
        match load_wallet(&cli.wallet) { Some(k) => Some(k), None => return Some(Err(String::new())) }
    } else { None };
    let me = kp.as_ref().map(|k| public_key_to_address(&k.public_key)).unwrap_or([0; 32]);
    let r: Result<(), String> = async {
        match &cli.command {
            Commands::TokenSetOwner { symbol, to, fee } => {
                let to = string_to_address(to).ok_or_else(|| addr_err(to))?;
                let v = submit_token(rpc, kp.as_ref().unwrap(), to, TxAction::TokenSetOwner { symbol: symbol.to_uppercase() }, fee_of(fee)?).await?;
                println!("🔑 {} now owned by {}", symbol.to_uppercase(), address_to_string(&to));
                tx_line(&v);
            }
            Commands::MultisigCreate { owners, threshold, fee } => {
                let owners = parse_addrs(owners)?;
                let fee = creation_fee(rpc, fee).await?;
                let n = call(rpc, "getNonce", json!({ "address": address_to_string(&me) })).await?;
                let nonce = n["pendingNonce"].as_u64().or_else(|| n["nonce"].as_u64()).unwrap_or(0);
                let info = call(rpc, "getChainInfo", json!({})).await?;
                let w = msig_address(info["chainId"].as_str().unwrap_or(""), &me, nonce);
                let v = submit_token(rpc, kp.as_ref().unwrap(), me, TxAction::MultisigCreate { owners: owners.clone(), threshold: *threshold }, fee).await?;
                println!("👥 Multisig wallet {} ({} of {})", address_to_string(&w), threshold, owners.len());
                println!("   Send RJC or tokens to this address like to any other.");
                tx_line(&v);
            }
            Commands::Multisig { address } => {
                let v = call(rpc, "getMultisig", json!({ "address": address })).await?;
                print(&v);
            }
            Commands::MultisigPay { multisig, expires, fee, .. } | Commands::MultisigMint { multisig, expires, fee, .. } | Commands::MultisigOwners { multisig, expires, fee, .. } => {
                let w = string_to_address(multisig).ok_or("invalid wallet address")?;
                let exp = parse_expiry(expires, now_s()).ok_or("invalid --expires")?;
                let op = match &cli.command {
                    Commands::MultisigPay { to, amount, asset, .. } => {
                        let asset = asset.to_uppercase();
                        let dec = asset_decimals(rpc, &asset).await?;
                        MsigOp::Transfer { asset, to: string_to_address(to).ok_or_else(|| addr_err(to))?, amount: parse_units(amount, dec).filter(|a| *a > 0).ok_or("invalid amount")? }
                    }
                    Commands::MultisigMint { symbol, to, amount, .. } => {
                        let symbol = symbol.to_uppercase();
                        let dec = token_decimals(rpc, &symbol).await?;
                        MsigOp::TokenMint { symbol, to: string_to_address(to).ok_or_else(|| addr_err(to))?, amount: parse_units(amount, dec).filter(|a| *a > 0).ok_or("invalid amount")? }
                    }
                    Commands::MultisigOwners { owners, threshold, .. } => MsigOp::SetOwners { owners: parse_addrs(owners)?, threshold: *threshold },
                    _ => unreachable!(),
                };
                let n = call(rpc, "getNonce", json!({ "address": address_to_string(&me) })).await?;
                let nonce = n["pendingNonce"].as_u64().or_else(|| n["nonce"].as_u64()).unwrap_or(0);
                let info = call(rpc, "getChainInfo", json!({})).await?;
                let pid = rj_chain::blockchain::transaction::msig_proposal_id(info["chainId"].as_str().unwrap_or(""), &me, nonce);
                let v = submit_token(rpc, kp.as_ref().unwrap(), w, TxAction::MultisigPropose { wallet: w, op, expires: exp, reference: match &cli.command { Commands::MultisigPay { reference, .. } => reference.clone(), _ => String::new() } }, fee_of(fee)?).await?;
                println!("📝 Proposal {}", pid.to_hex());
                println!("   The other owners approve with: rj-cli multisig-approve {}", pid.to_hex());
                tx_line(&v);
            }
            Commands::MultisigApprove { proposal, fee } | Commands::MultisigCancel { proposal, fee } => {
                let pid = rj_chain::Hash::from_hex(proposal).ok_or("invalid proposal id")?;
                let p = call(rpc, "getProposal", json!({ "id": proposal })).await?;
                let w = p["wallet"].as_str().and_then(|a| string_to_address(&format!("RJ{}", a.trim_start_matches("RJ")))).ok_or("proposal without wallet")?;
                let action = if matches!(cli.command, Commands::MultisigApprove { .. }) { TxAction::MultisigApprove { proposal: pid } } else { TxAction::MultisigCancel { proposal: pid } };
                let v = submit_token(rpc, kp.as_ref().unwrap(), w, action, fee_of(fee)?).await?;
                println!("✅ sent");
                tx_line(&v);
            }
            Commands::Pools => {
                let v = call(rpc, "getPools", json!({})).await?;
                for p in v["pools"].as_array().cloned().unwrap_or_default() {
                    let rjc: u64 = p["rjc"].as_str().and_then(|x| x.parse().ok()).unwrap_or(0);
                    let tok: u64 = p["token"].as_str().and_then(|x| x.parse().ok()).unwrap_or(0);
                    let dec = p["tokenDecimals"].as_u64().unwrap_or(0) as u8;
                    println!("{:<10} {} RJC / {} {}", p["symbol"].as_str().unwrap_or(""), format_rjc(rjc), format_units(tok, dec), p["symbol"].as_str().unwrap_or(""));
                }
            }
            Commands::PoolAdd { symbol, rjc, tokens, slippage, fee } => {
                let symbol = symbol.to_uppercase();
                let dec = token_decimals(rpc, &symbol).await?;
                let rjc = parse_rjc(rjc).filter(|v| *v > 0).ok_or("invalid RJC amount")?;
                let tmax = parse_units(tokens, dec).filter(|v| *v > 0).ok_or("invalid --tokens")?;
                let pool = call(rpc, "getPool", json!({ "symbol": symbol })).await.ok();
                let (fee, min_shares) = match &pool {
                    Some(p) => {
                        let (r, sh): (u64, u64) = (p["rjc"].as_str().and_then(|x| x.parse().ok()).unwrap_or(1), p["shares"].as_str().and_then(|x| x.parse().ok()).unwrap_or(0));
                        (fee.as_deref().map_or(Ok(100_000), fee_of)?, minus_pct((rjc as u128 * sh as u128 / r.max(1) as u128) as u64, slippage)?)
                    }
                    None => (creation_fee(rpc, fee).await?, 1),
                };
                let v = submit_token(rpc, kp.as_ref().unwrap(), me, TxAction::PoolAdd { symbol: symbol.clone(), rjc, token_max: tmax, min_shares, deadline: now_s() + 600 }, fee).await?;
                println!("💧 Liquidity sent to the RJC/{} pool{}", symbol, if pool.is_none() { " (new pool)" } else { "" });
                tx_line(&v);
            }
            Commands::PoolRemove { symbol, shares, slippage, fee } => {
                let symbol = symbol.to_uppercase();
                let p = call(rpc, "getPool", json!({ "symbol": symbol })).await?;
                let acc = call(rpc, "getAddressTxs", json!({ "address": address_to_string(&me), "limit": 1 })).await?;
                let mine: u64 = acc["poolShares"].as_array().and_then(|a| a.iter().find(|x| x["symbol"] == symbol.as_str())).and_then(|x| x["shares"].as_str()).and_then(|x| x.parse().ok()).unwrap_or(0);
                let sh = if shares == "all" { mine } else { shares.parse().map_err(|_| "shares must be a number or 'all'")? };
                let num = |k: &str| p[k].as_str().and_then(|x| x.parse::<u64>().ok()).unwrap_or(0) as u128;
                let (r, t, total) = (num("rjc"), num("token"), num("shares").max(1));
                let v = submit_token(rpc, kp.as_ref().unwrap(), me, TxAction::PoolRemove { symbol: symbol.clone(), shares: sh,
                    min_rjc: minus_pct((sh as u128 * r / total) as u64, slippage)?, min_token: minus_pct((sh as u128 * t / total) as u64, slippage)?, deadline: now_s() + 600 }, fee_of(fee)?).await?;
                println!("💧 {} shares returned", sh);
                tx_line(&v);
            }
            Commands::Swap { symbol, amount, sell_token, slippage, fee } => {
                let symbol = symbol.to_uppercase();
                let dec = if *sell_token { token_decimals(rpc, &symbol).await? } else { 8 };
                let ain = parse_units(amount, dec).filter(|v| *v > 0).ok_or("invalid amount")?;
                let q = call(rpc, "quoteSwap", json!({ "symbol": symbol, "amountIn": ain.to_string(), "sellRjc": !sell_token })).await?;
                let out: u64 = q["quote"]["amountOut"].as_str().and_then(|x| x.parse().ok()).unwrap_or(0);
                if out == 0 {
                    return Err("Pool too small for this amount".into());
                }
                let min_out = minus_pct(out, slippage)?.max(1);
                let tdec = q["tokenDecimals"].as_u64().unwrap_or(0) as u8;
                let v = submit_token(rpc, kp.as_ref().unwrap(), me, TxAction::Swap { symbol: symbol.clone(), sell_rjc: !sell_token, amount_in: ain, min_out, deadline: now_s() + 300 }, fee_of(fee)?).await?;
                if *sell_token {
                    println!("🔄 {} {} → about {} RJC (at least {})", amount, symbol, format_rjc(out), format_rjc(min_out));
                } else {
                    println!("🔄 {} RJC → about {} {} (at least {})", amount, format_units(out, tdec), symbol, format_units(min_out, tdec));
                }
                tx_line(&v);
            }
            Commands::Validators => {
                let v = call(rpc, "getValidators", json!({})).await?;
                print(&v);
            }
            Commands::Stake { amount, fee } | Commands::Unstake { amount, fee } => {
                let amt = parse_rjc(amount).filter(|v| *v > 0).ok_or("invalid amount")?;
                let stake = matches!(cli.command, Commands::Stake { .. });
                let action = if stake { TxAction::Stake { amount: amt } } else { TxAction::Unstake { amount: amt } };
                let v = submit_token(rpc, kp.as_ref().unwrap(), me, action, fee_of(fee)?).await?;
                println!("{} {} RJC", if stake { "🔒 Staked" } else { "⏳ Unbonding" }, amount);
                tx_line(&v);
            }
            Commands::Withdraw { fee } => {
                let v = submit_token(rpc, kp.as_ref().unwrap(), me, TxAction::Withdraw, fee_of(fee)?).await?;
                println!("💸 Withdraw sent");
                tx_line(&v);
            }
            Commands::StakePayout { payout, staker, fee } => {
                let payout = string_to_address(payout.trim()).ok_or("invalid payout address")?;
                let to = match staker { Some(s) => string_to_address(s.trim()).ok_or("invalid staker address")?, None => me };
                let v = submit_token(rpc, kp.as_ref().unwrap(), to, TxAction::StakePayout { payout }, fee_of(fee)?).await?;
                println!("🧊 Payout address set to {} (withdrawn stake goes there)", address_to_string(&payout));
                tx_line(&v);
            }
            Commands::Delegate { validator, amount, fee } | Commands::Undelegate { validator, amount, fee } => {
                let to = string_to_address(validator.trim()).ok_or("invalid validator address")?;
                let amt = parse_rjc(amount).filter(|v| *v > 0).ok_or("invalid amount")?;
                let del = matches!(cli.command, Commands::Delegate { .. });
                let action = if del { TxAction::Delegate { amount: amt } } else { TxAction::Undelegate { amount: amt } };
                let v = submit_token(rpc, kp.as_ref().unwrap(), to, action, fee_of(fee)?).await?;
                println!("{} {} RJC {} {}", if del { "🤝 Delegated" } else { "⏳ Unbonding" }, amount, if del { "to" } else { "from" }, validator.trim());
                tx_line(&v);
            }
            Commands::WithdrawDelegation { validator, fee } => {
                let to = string_to_address(validator.trim()).ok_or("invalid validator address")?;
                let v = submit_token(rpc, kp.as_ref().unwrap(), to, TxAction::WithdrawDelegation, fee_of(fee)?).await?;
                println!("💸 Withdrawal of undelegated RJC sent");
                tx_line(&v);
            }
            Commands::SetCommission { percent, fee } => {
                let p: f64 = percent.trim().trim_end_matches('%').parse().map_err(|_| "invalid percent")?;
                if !(0.0..=100.0).contains(&p) {
                    return Err("commission must be 0–100 %".into());
                }
                let bps = (p * 100.0).round() as u16;
                let v = submit_token(rpc, kp.as_ref().unwrap(), me, TxAction::SetCommission { bps }, fee_of(fee)?).await?;
                println!("📊 Commission {} % sent (a raise takes effect after the unbonding period)", p);
                tx_line(&v);
            }
            Commands::Delegations { address } => {
                let a = match address { Some(a) => a.trim().to_string(), None => address_to_string(&me) };
                let v = call(rpc, "getDelegations", json!({ "address": a })).await?;
                print(&v);
            }
            Commands::Gov { address } => {
                let a = match address { Some(a) => a.trim().to_string(), None => address_to_string(&me) };
                let v = call(rpc, "getGovernance", json!({ "address": a })).await?;
                print(&v);
            }
            Commands::GovShow { id } => {
                let v = call(rpc, "getGovProposal", json!({ "id": id.trim() })).await?;
                print(&v);
            }
            Commands::GovParam { name, value, title, fee } | Commands::GovUpgrade { version: name, height: value, title, fee } => {
                use rj_chain::blockchain::gov::GovChange;
                let change = if matches!(cli.command, Commands::GovParam { .. }) {
                    GovChange::Param { name: name.trim().to_string(), value: *value }
                } else {
                    GovChange::Upgrade { name: name.trim().to_string(), height: *value }
                };
                rj_chain::blockchain::gov::check_change(&change)?;
                let fee = creation_fee(rpc, fee).await?;
                let n = call(rpc, "getNonce", json!({ "address": address_to_string(&me) })).await?;
                let v = submit_token(rpc, kp.as_ref().unwrap(), me, TxAction::GovPropose { change, title: title.clone() }, fee).await?;
                let info = call(rpc, "getChainInfo", json!({})).await?;
                let pid = n["pendingNonce"].as_u64().or_else(|| n["nonce"].as_u64()).map(|n| rj_chain::blockchain::gov::proposal_id(info["chainId"].as_str().unwrap_or(""), &me, n).to_hex());
                println!("🗳  Proposal sent{}", pid.map(|p| format!(" – id {}", p)).unwrap_or_default());
                tx_line(&v);
            }
            Commands::GovVote { id, choice, fee } => {
                use rj_chain::blockchain::gov::GovChoice;
                let proposal = rj_chain::Hash::from_hex(id.trim()).ok_or("invalid proposal id")?;
                let choice = match choice.trim().to_lowercase().as_str() {
                    "yes" | "y" => GovChoice::Yes,
                    "no" | "n" => GovChoice::No,
                    "abstain" | "a" => GovChoice::Abstain,
                    _ => return Err("choice must be yes, no or abstain".into()),
                };
                let v = submit_token(rpc, kp.as_ref().unwrap(), me, TxAction::GovVote { proposal, choice }, fee_of(fee)?).await?;
                println!("🗳  Vote {:?} sent", choice);
                tx_line(&v);
            }
            _ => unreachable!(),
        }
        Ok(())
    }.await;
    Some(r)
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

/// The chain's fee per byte: if the signed transaction pays less than the minimum for its size,
/// raise the fee to that minimum and sign again (the size does not depend on the fee)
fn raise_fee(info: &Value, tx: &mut Transaction, kp: &KeyPair) -> Result<(), String> {
    let num = |k: &str| info[k].as_str().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let need = num("minFee").saturating_add(num("feePerByte").saturating_mul(tx.size() as u64));
    if tx.fee < need {
        eprintln!("ℹ️  Fee raised to {} RJC – the minimum for {} bytes", format_rjc(need), tx.size());
        tx.fee = need;
        tx.sign(kp).map_err(|e| e.to_string())?;
    }
    Ok(())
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
    raise_fee(&info, &mut tx, kp)?;
    tx.validate().map_err(|e| e.to_string())?;
    call(rpc, "sendRawTransaction", json!({ "tx": tx })).await
}

async fn token_decimals(rpc: &str, symbol: &str) -> Result<u8, String> {
    let t = call(rpc, "getToken", json!({ "symbol": symbol })).await?;
    Ok(t["decimals"].as_u64().unwrap_or(0) as u8)
}


/// "30m", "12h", "2d", "90s" → seconds from now; a plain number > 1e9 is a unix time
fn parse_expiry(s: &str, now: i64) -> Option<i64> {
    let s = s.trim();
    if let Ok(v) = s.parse::<i64>() {
        return Some(if v > 1_000_000_000 { v } else { now + v });
    }
    let (num, unit) = s.split_at(s.len().checked_sub(1)?);
    let n: i64 = num.parse().ok()?;
    let mult = match unit { "s" => 1, "m" => 60, "h" => 3600, "d" => 86400, _ => return None };
    Some(now + n.checked_mul(mult)?)
}

fn htlc_line(h: &Value, dec: u8) -> String {
    let amt = h["amount"].as_str().and_then(|a| a.parse::<u64>().ok()).unwrap_or(0);
    let when = chrono::DateTime::from_timestamp(h["timelock"].as_i64().unwrap_or(0), 0).map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string()).unwrap_or_default();
    let state = match (h["state"].as_str().unwrap_or(""), h["expired"].as_bool().unwrap_or(false)) {
        ("open", true) => "open – EXPIRED (sender can refund)".to_string(),
        (st, _) => st.to_string(),
    };
    let mut out = format!("🔒 {} {}  {}\n   from {}\n   to   {}\n   hash {}\n   expires {}  ·  {}",
        format_units(amt, dec), h["asset"].as_str().unwrap_or(""), h["id"].as_str().unwrap_or(""),
        h["sender"].as_str().unwrap_or(""), h["recipient"].as_str().unwrap_or(""), h["hashlock"].as_str().unwrap_or(""), when, state);
    if h["state"] == "claimed" {
        out += &format!("\n   secret {}", h["preimage"].as_str().unwrap_or(""));
    }
    out
}

async fn asset_decimals(rpc: &str, asset: &str) -> Result<u8, String> {
    if asset == "RJC" { Ok(8) } else { token_decimals(rpc, asset).await }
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
    if let Some(r) = run_ext(&cli).await {
        return match r {
            Ok(()) => 0,
            Err(e) => {
                if !e.is_empty() {
                    eprintln!("❌ {}", e);
                }
                1
            }
        };
    }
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
                eprintln!("❌ Recipient: {}", addr_err(&to));
                return 1;
            };
            let (Some(amount), Some(fee)) = (parse_rjc(&amount).filter(|a| *a > 0), parse_rjc(&fee)) else {
                eprintln!("❌ Invalid amount or fee (example: 12.5 – at most 8 decimals)");
                return 1;
            };
            let from = public_key_to_address(&kp.public_key);
            let info = match call(rpc, "getChainInfo", json!({})).await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("❌ {}", e);
                    return 1;
                }
            };
            let chain_id = info["chainId"].as_str().unwrap_or("").to_string();
            match call(rpc, "getNonce", json!({ "address": address_to_string(&from) })).await {
                Ok(v) => {
                    let nonce = v["pendingNonce"].as_u64().or_else(|| v["nonce"].as_u64()).unwrap_or(0);
                    let mut tx = Transaction::new(&chain_id, from, to_addr, amount, fee, nonce);
                    if let Err(e) = tx.sign(&kp).map_err(|e| e.to_string()).and_then(|_| raise_fee(&info, &mut tx, &kp)) {
                        eprintln!("❌ {}", e);
                        return 1;
                    }
                    let fee = tx.fee;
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
            let Some(to_addr) = string_to_address(&to) else { eprintln!("❌ Recipient: {}", addr_err(&to)); return 1; };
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
                Some(t) => match string_to_address(&t) { Some(a) => a, None => { eprintln!("❌ Recipient: {}", addr_err(&t)); return 1; } },
                None => public_key_to_address(&kp.public_key),
            };
            let dec = match token_decimals(rpc, &symbol).await { Ok(d) => d, Err(e) => { eprintln!("❌ {}", e); return 1; } };
            let (Some(amt), Some(fee)) = (parse_units(&amount, dec).filter(|a| *a > 0), parse_rjc(&fee)) else { eprintln!("❌ Invalid amount or fee"); return 1; };
            submit_token(rpc, &kp, to_addr, TxAction::TokenMint { symbol: symbol.clone(), amount: amt }, fee).await.map(|v| {
                println!("➕ {} {} minted", amount, symbol);
                println!("   TxHash: {}", v["txHash"].as_str().unwrap_or(""));
            })
        }
        Commands::HtlcSecret => {
            let mut secret = [0u8; 32];
            if getrandom::getrandom(&mut secret).is_err() { eprintln!("❌ No random source"); return 1; }
            println!("🔑 Secret (keep it private until you claim):\n   {}", hex::encode(secret));
            println!("🔒 Hash (give this to the other side, use it in htlc-lock --hash):\n   {}", hex::encode(rj_chain::blockchain::transaction::sha256(&secret)));
            Ok(())
        }
        Commands::HtlcLock { to, amount, hash, expires, asset, fee } => {
            let Some(kp) = load_wallet(&cli.wallet) else { return 1 };
            let asset = asset.to_uppercase();
            let Some(to_addr) = string_to_address(&to) else { eprintln!("❌ Recipient: {}", addr_err(&to)); return 1; };
            let hashlock = match hex::decode(hash.trim().trim_start_matches("0x")) { Ok(h) if h.len() == 32 => h, _ => { eprintln!("❌ --hash must be a SHA-256 hash (64 hex characters)"); return 1; } };
            let Some(timelock) = parse_expiry(&expires, chrono::Utc::now().timestamp()) else { eprintln!("❌ Invalid --expires (e.g. 30m, 12h, 2d)"); return 1; };
            let dec = match asset_decimals(rpc, &asset).await { Ok(d) => d, Err(e) => { eprintln!("❌ {}", e); return 1; } };
            let (Some(amt), Some(fee)) = (parse_units(&amount, dec).filter(|a| *a > 0), parse_rjc(&fee)) else { eprintln!("❌ Invalid amount or fee"); return 1; };
            let from = public_key_to_address(&kp.public_key);
            let chain_id = match call(rpc, "getChainInfo", json!({})).await { Ok(v) => v["chainId"].as_str().unwrap_or("").to_string(), Err(e) => { eprintln!("❌ {}", e); return 1; } };
            let nonce = match call(rpc, "getNonce", json!({ "address": address_to_string(&from) })).await {
                Ok(n) => n["pendingNonce"].as_u64().or_else(|| n["nonce"].as_u64()).unwrap_or(0), Err(e) => { eprintln!("❌ {}", e); return 1; } };
            let id = rj_chain::blockchain::transaction::htlc_id(&chain_id, &from, nonce);
            submit_token(rpc, &kp, to_addr, TxAction::HtlcLock { asset: asset.clone(), amount: amt, hashlock, timelock }, fee).await.map(|v| {
                println!("🔒 {} {} locked for {} – confirmed in the next block", amount, asset, to);
                println!("   HTLC id: {}", id.to_hex());
                println!("   Expires: {} (after that you can take it back with htlc-refund)", chrono::DateTime::from_timestamp(timelock, 0).map(|d| d.to_rfc3339()).unwrap_or_default());
                println!("   TxHash:  {}", v["txHash"].as_str().unwrap_or(""));
            })
        }
        Commands::HtlcClaim { .. } | Commands::HtlcRefund { .. } => {
            let (id, secret, fee) = match &cli.command {
                Commands::HtlcClaim { id, secret, fee } => (id.clone(), Some(secret.clone()), fee.clone()),
                Commands::HtlcRefund { id, fee } => (id.clone(), None, fee.clone()),
                _ => unreachable!(),
            };
            let Some(kp) = load_wallet(&cli.wallet) else { return 1 };
            let Some(hid) = rj_chain::Hash::from_hex(id.trim()) else { eprintln!("❌ Invalid HTLC id"); return 1; };
            let Some(fee) = parse_rjc(&fee) else { eprintln!("❌ Invalid fee"); return 1; };
            let h = match call(rpc, "getHtlc", json!({ "id": id.trim() })).await { Ok(h) => h, Err(e) => { eprintln!("❌ {}", e); return 1; } };
            let who = if secret.is_some() { "recipient" } else { "sender" };
            let Some(payee) = h[who].as_str().and_then(string_to_address) else { eprintln!("❌ Node returned no {}", who); return 1; };
            let action = match secret {
                Some(sec) => match hex::decode(sec.trim().trim_start_matches("0x")) {
                    Ok(p) if !p.is_empty() => TxAction::HtlcClaim { id: hid, preimage: p },
                    _ => { eprintln!("❌ Secret must be hex"); return 1; }
                },
                None => TxAction::HtlcRefund { id: hid },
            };
            let claim = matches!(action, TxAction::HtlcClaim { .. });
            submit_token(rpc, &kp, payee, action, fee).await.map(|v| {
                println!("{} – paid to the {} in the next block", if claim { "🔓 Claimed" } else { "↩️  Refund sent" }, who);
                println!("   TxHash: {}", v["txHash"].as_str().unwrap_or(""));
            })
        }
        Commands::Htlc { id, address } => {
            let list = match (id, address) {
                (Some(id), _) => call(rpc, "getHtlc", json!({ "id": id.trim() })).await.map(|h| vec![h]),
                (None, a) => {
                    let a = match a { Some(a) => a, None => match load_wallet(&cli.wallet) { Some(kp) => address_to_string(&public_key_to_address(&kp.public_key)), None => return 1 } };
                    call(rpc, "getHtlcs", json!({ "address": a })).await.map(|v| v["htlcs"].as_array().cloned().unwrap_or_default())
                }
            };
            match list {
                Ok(l) if l.is_empty() => { println!("No HTLCs."); Ok(()) }
                Ok(l) => {
                    for h in &l {
                        let dec = asset_decimals(rpc, h["asset"].as_str().unwrap_or("RJC")).await.unwrap_or(0);
                        println!("{}", htlc_line(h, dec));
                    }
                    Ok(())
                }
                Err(e) => Err(e),
            }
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
        _ => unreachable!("handled by run_ext"),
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
