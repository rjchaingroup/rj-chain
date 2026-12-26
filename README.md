# RJ Chain

[![CI](https://github.com/rjchaingroup/rj-chain/actions/workflows/ci.yml/badge.svg?branch=testnet-3)](https://github.com/rjchaingroup/rj-chain/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/rjchaingroup/rj-chain)](https://github.com/rjchaingroup/rj-chain/releases/latest) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE) [![Network](https://img.shields.io/badge/network-rj--testnet--3-00f0ff)](https://rjchain.pw) [![Signatures](https://img.shields.io/badge/signatures-ML--DSA--44%20(FIPS%20204)-a855f7)](https://csrc.nist.gov/pubs/fips/204/final)

**A layer-1 blockchain that is quantum-safe from block 0.** Every block, transaction and wallet is signed with **ML-DSA-44 (NIST FIPS 204)** – no migration needed when large quantum computers arrive. Written in Rust, native coin **RJC** (8 decimals).

**Who it is for:** RJ Chain is the public post-quantum **test network for developers and wallets** – build and test on post-quantum signatures today, before the large chains switch. **First use case (2027): quantum-safe proof of documents** – only a SHA-256 fingerprint goes on chain, signed with ML-DSA, so the proof stays valid after quantum computers arrive. Signed records already work today (`rj-cli record`). Testnet coins have no value; nothing here is an investment offer.

[Explorer](https://rjchain.pw) · [White Paper](https://rjchain.pw/whitepaper) · [Bitcoin Quantum Risk Checker](https://rjchain.pw/quantum-checker) · [Post-quantum measurements](https://rjchain.pw/quantum-report)

### Why post-quantum?
Bitcoin, Ethereum and most chains sign with elliptic curves (ECDSA, Schnorr, Ed25519), which Shor's algorithm on a large quantum computer can break. Bitcoin is debating how to migrate (BIP-360 / BIP-361). RJ Chain started with NIST's post-quantum standard instead and publishes what it costs in practice:

| | Bitcoin (Schnorr) | RJ Chain (ML-DSA-44) |
|---|---|---|
| Signature | 64 B | 2,420 B |
| Public key | 32 B | 1,312 B |
| Simple transfer | ~141 vB | 3,857 B |
| Verification (desktop, all cores) | – | ~11,800 transfers/s |

Also from the RJ Chain team: the **[Bitcoin Quantum Risk Checker](https://rjchain.pw/quantum-checker)** – check whether a Bitcoin address or a whole wallet (xpub, scanned in your browser) has an exposed public key. Source: [`tools/quantum-checker`](tools/quantum-checker).

> ⚠️ **Testnet only.** `rj-testnet-3` coins have **no value**. The software has not had an external security audit yet. Do not use it for real funds.

## Features
- Proof of Authority: validators take turns in fixed slots (5 s on the testnet)
- ML-DSA-44 signatures for blocks, transactions and wallets
- Transfers with fees, signed data **records** (timestamped proofs)
- **Hash time locks (HTLC)**: SHA-256 + time lock, Bitcoin-compatible – the base for atomic swaps (active on `rj-testnet-3` since block 0)
- **Tokens**: anyone can create a token (symbol, name, decimals, supply, optionally mintable) and send, mint or burn it – fees are paid in RJC
- **New in testnet-3** (live on `rj-testnet-3` since 23 December 2026):
  - **Proof of Stake**: bond RJC (`stake`/`unstake`/`withdraw`), stake-weighted slots, finality needs > 2/3 of the stake, validator set changes every era, offline validators become inactive
  - **Slashing**: anyone can submit proof of double votes or double blocks – 50 % of the stake is taken (10 % to the reporter, the rest burned); nodes never sign two blocks for one slot (`signed_slot.txt`)
  - **Multisig wallets**: m-of-n owners, proposals with expiry, owner changes, unique references (bridge payouts)
  - **DEX**: constant-product pools RJC/token with 0.3 % fee, slippage limit and deadline on every swap
  - Token owner hand-over (e.g. to a multisig), transfers with a memo
  - Binary block sync between nodes (`/bin/blocks`, JSON fallback for older nodes)
  - **rj-watch**: monitoring agents + password-protected control center with alerts (webhook/Telegram) and an operator CRM
  - Validator key ceremony: `keygen` → `genesis` → `join` (private keys never leave the validator's machine)
  - TRON bridge prototype (wRJC TRC-20, guardian multisig) in `contracts/tron-bridge` – not deployed
- Built-in RPC, block explorer and browser wallet (`http://127.0.0.1:8545`) – public explorer: **https://rjchain.pw**
- Testnet faucet, append-only storage with crash repair, full chain verification

## Run a node

Anyone can run an **observer node**: it downloads every block, checks every signature and rule itself, and serves the explorer and RPC. Only the validators listed in the genesis file produce blocks.

### Quick start – one command
**Linux** (x86_64 or ARM64):
```bash
curl -sSfL https://rjchain.pw/install.sh | sh
```
**Windows 10/11** (64-bit) – open PowerShell as a **normal user** (not as administrator), no admin rights needed:
```powershell
irm https://rjchain.pw/install.ps1 | iex
```

**macOS** (Apple Silicon or Intel):
```bash
curl -sSfL https://rjchain.pw/install.sh | sh
```

> **macOS:** the installer currently installs version 0.7.2 on macOS (a newer macOS build follows); it syncs with `rj-testnet-3` like the other platforms. You can also build from source (`cargo build --release`).
>
> **Windows SmartScreen / Defender:** the binaries are not code-signed yet, so Windows may warn the first time `rj-chain.exe` starts. The installer checks the SHA-256 of the download against the value built into the script; you can compare it with [`SHA256SUMS`](https://rjchain.pw/dl/SHA256SUMS).

On Windows the node starts hidden after every sign-in (scheduled task) at below-normal priority; on macOS it
runs as a background launchd agent; on Linux as a systemd service. Laptops are fine: after sleep the node
simply catches up.
This downloads the `rj-chain` and `rj-cli` binaries (static, no dependencies, SHA-256 checked), verifies the
`rj-testnet-3` genesis hash, and starts an observer node as a background service (systemd user service; as
root a system service). No root needed. Run the same command again to update; your data is kept.

The node is light on purpose: about 10 MB of RAM and well under 1 % CPU when synced. The service runs at low
priority with 2 worker threads and is capped at half a CPU core and 300 MB RAM.

| Option | |
|---|---|
| `… \| sh -s -- --port 8600` | use another RPC/explorer port (default: first free from 8545) |
| `… \| sh -s -- --public https://node.example.org` | your node is reachable under this URL (reverse proxy or tunnel to the local port): other nodes find it and fetch blocks from it |
| `… \| sh -s -- --no-service` | plain background process instead of systemd |
| `… \| sh -s -- --uninstall` | stop and remove the node (chain data is kept) |

Release files are built with `scripts/make-release.sh` (static musl binaries via `cargo zigbuild`).

### How nodes find each other
`--peer` URLs are only the first contact (seeds). Every node keeps an address book (`peers.json`) of other
public nodes, learns new ones from its peers (`getPeers`) and from nodes that announce themselves
(`--advertise URL`). Each address is checked first: public IP only, reachable, same genesis. Nodes poll a few
random peers instead of everyone polling the seeds, so the network gets stronger with every public node and
keeps running when a seed goes down. Peers on another network or sending invalid blocks are banned for a day.

### Option A – Docker
```bash
docker build -t rj-chain .
docker run -d --name rj-chain -p 127.0.0.1:8545:8545 -v rj-chain-data:/data \
  -e RJ_PEERS="https://rjchain.pw" rj-chain
```
Open http://127.0.0.1:8545 for the explorer.

### Option B – from source
Requirements: Rust 1.85 or newer (`https://rustup.rs`).
```bash
git clone <this repo> rj-chain && cd rj-chain
scripts/join-testnet.sh ~/.rj-chain/rj-testnet-3 https://rjchain.pw
```
Or step by step:
```bash
cargo build --release --locked
./target/release/rj-chain --data ./data join \
  --genesis networks/rj-testnet-3/genesis.json \
  --expect-hash "$(cat networks/rj-testnet-3/genesis.hash)"
./target/release/rj-chain --data ./data run --peer https://rjchain.pw
```

Public seed nodes are listed in [`networks/rj-testnet-3/peers.txt`](networks/rj-testnet-3/peers.txt).

For a permanent server install see [`contrib/rj-chain.service`](contrib/rj-chain.service).

### Useful commands
| Command | What it does |
|---|---|
| `rj-chain --data DIR info` | chain ID, genesis hash, node address |
| `rj-chain --data DIR verify` | re-check the whole stored chain |
| `rj-chain --data DIR run --rpc 127.0.0.1:8545 --peer URL` | start the node |
| `rj-cli address \| balance \| send RJ… 12.5` | command-line wallet (`RJ_WALLET=wallet.json`) |
| `rj-cli tokens` · `token-balance` | list tokens · own token balances |
| `rj-cli token-create USDT "Tether USD" 1000000 --decimals 6 [--mintable]` | create a token (fee: see `tokenCreateFee` in `getChainInfo`) |
| `rj-cli token-send USDT RJ… 25.5` · `token-mint` · `token-burn` | move, mint (creator only) or burn tokens |
| `rj-cli htlc-secret` · `htlc-lock RJ… 25 --hash H --expires 24h` · `htlc-claim ID SECRET` · `htlc-refund ID` · `htlc` | hash time locks for atomic swaps |
| `rj-cli multisig-create RJa…,RJb…,RJc… 2` · `multisig-pay` · `multisig-approve ID` · `multisig` | multisig wallets (testnet-3) |
| `rj-cli pools` · `pool-add USDT 1000 --tokens 2000` · `swap USDT 10` · `pool-remove USDT all` | DEX (testnet-3) |
| `rj-cli validators` · `stake 10000` · `unstake 5000` · `withdraw` | proof of stake (testnet-3) |
| `rj-chain --data DIR keygen` · `rj-chain genesis --validator-pub …` · `rj-chain --data DIR join --genesis … --expect-hash …` | start a network with validators on separate machines |
| `RJ_WATCH_PASSWORD=… rj-watch --node seed=https://… --node local=http://127.0.0.1:8545` | monitoring agents + control center on http://127.0.0.1:8590 |
| `scripts/local-testnet.sh start DIR` | local 4-validator PoS network for development |

### Keep secret
`node_key.json` (in the data folder) and every `*wallet*.json` file contain private keys. File mode 600, back them up, never share or commit them.

### Running a public node
RPC listens on `127.0.0.1` by default. To serve it publicly, put a reverse proxy (nginx, Caddy, Cloudflare Tunnel) in front and set:

| Variable | Default | Meaning |
|---|---|---|
| `RJ_CHAIN_HOSTS` | – | public host names allowed in the `Host` header, e.g. `testnet.example.org` (DNS-rebinding protection). The fixed IP given to `--rpc` (e.g. a private network address) is always allowed |
| `RJ_TRUST_PROXY` | off | `1` / `cloudflare` = client IP from `CF-Connecting-IP`; `xff` = from `X-Real-IP` / last `X-Forwarded-For`. **Only** behind your own proxy, otherwise clients can fake it |
| `RJ_TRUST_PROXY_FROM` | – | (from v0.7.4) proxies besides `127.0.0.1`/`::1` whose headers are believed, e.g. `172.17.0.1` (Docker bridge) or `10.0.0.0/24` (IPs or CIDRs, comma-separated) |
| `RJ_RPC_RATE` | `20` | requests per second per IP (`0` = off) |
| `RJ_RPC_BURST` | `100` | short burst per IP |
| `RJ_FAUCET_IP_COOLDOWN` | `3600` | seconds between faucet payouts per IP and per address (max. 10 per minute) |

Local calls from `127.0.0.1` are not limited unless `RJ_TRUST_PROXY` is set. In Docker all clients arrive from the bridge address – use a proxy, `RJ_TRUST_PROXY=1` and `RJ_TRUST_PROXY_FROM=<the proxy's address as the container sees it>` there.

### Security notes
- Always check the genesis hash (`--expect-hash`) – a different genesis means a different network.

## Reporting security issues
See [SECURITY.md](SECURITY.md).

## License
[MIT](LICENSE). `web/vendor/pq.min.js` is from noble-post-quantum (MIT, see `web/vendor/LICENSE-noble-post-quantum`).



## Examples

- [Read-only JSON-RPC client](examples/rpc_client.rs): calls `getChainInfo` and `getLatestBlock`, plus `getBalance` when you pass an address. Run it against a local node with `cargo run --example rpc_client -- <address>`. Set `RPC_URL` to use a different endpoint.
