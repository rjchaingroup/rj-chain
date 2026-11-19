# RJ Chain

**English** · [Deutsch](#deutsch)

RJ Chain is a small Proof-of-Authority blockchain written in Rust, with **post-quantum signatures (ML-DSA-44, NIST FIPS 204)**. Native coin: **RJC** (8 decimals).

> ⚠️ **Testnet only.** `rj-testnet-1` coins have **no value**. The software has not had an external security audit yet. Do not use it for real funds.

## Features
- Proof of Authority: validators take turns in fixed slots (5 s on the testnet)
- ML-DSA-44 signatures for blocks, transactions and wallets
- Transfers with fees, signed data **records** (timestamped proofs)
- Built-in RPC, block explorer and browser wallet (`http://127.0.0.1:8545`)
- Testnet faucet, append-only storage with crash repair, full chain verification

## Run a node

Anyone can run an **observer node**: it downloads every block, checks every signature and rule itself, and serves the explorer and RPC. Only the validators listed in the genesis file produce blocks.

### Option A – Docker
```bash
docker build -t rj-chain .
docker run -d --name rj-chain -p 127.0.0.1:8545:8545 -v rj-chain-data:/data \
  -e RJ_PEERS="https://SEED-NODE-URL" rj-chain
```
Open http://127.0.0.1:8545 for the explorer.

### Option B – from source
Requirements: Rust 1.85 or newer (`https://rustup.rs`).
```bash
git clone <this repo> rj-chain && cd rj-chain
scripts/join-testnet.sh ~/.rj-chain/rj-testnet-1 https://SEED-NODE-URL
```
Or step by step:
```bash
cargo build --release --locked
./target/release/rj-chain --data ./data join \
  --genesis networks/rj-testnet-1/genesis.json \
  --expect-hash "$(cat networks/rj-testnet-1/genesis.hash)"
./target/release/rj-chain --data ./data run --peer https://SEED-NODE-URL
```

Public seed nodes are listed in [`networks/rj-testnet-1/peers.txt`](networks/rj-testnet-1/peers.txt). *(No public seed node is online yet – coming soon.)*

For a permanent server install see [`contrib/rj-chain.service`](contrib/rj-chain.service).

### Useful commands
| Command | What it does |
|---|---|
| `rj-chain --data DIR info` | chain ID, genesis hash, node address |
| `rj-chain --data DIR verify` | re-check the whole stored chain |
| `rj-chain --data DIR run --rpc 127.0.0.1:8545 --peer URL` | start the node |
| `rj-cli address \| balance \| send RJ… 12.5` | command-line wallet (`RJ_WALLET=wallet.json`) |

### Keep secret
`node_key.json` (in the data folder) and every `*wallet*.json` file contain private keys. File mode 600, back them up, never share or commit them.

### Running a public node
RPC listens on `127.0.0.1` by default. To serve it publicly, put a reverse proxy (nginx, Caddy, Cloudflare Tunnel) in front and set:

| Variable | Default | Meaning |
|---|---|---|
| `RJ_CHAIN_HOSTS` | – | public host names allowed in the `Host` header, e.g. `testnet.example.org` (DNS-rebinding protection) |
| `RJ_TRUST_PROXY` | off | `1` = take the client IP from `CF-Connecting-IP` / `X-Real-IP` / `X-Forwarded-For`. **Only** behind your own proxy, otherwise clients can fake it |
| `RJ_RPC_RATE` | `20` | requests per second per IP (`0` = off) |
| `RJ_RPC_BURST` | `100` | short burst per IP |
| `RJ_FAUCET_IP_COOLDOWN` | `3600` | seconds between faucet payouts per IP (plus 1 per address per hour, max. 10 per minute) |

Local calls from `127.0.0.1` are not limited unless `RJ_TRUST_PROXY` is set. In Docker all clients arrive from the bridge address – use a proxy and `RJ_TRUST_PROXY=1` there.

### Security notes
- Always check the genesis hash (`--expect-hash`) – a different genesis means a different network.

## License
[MIT](LICENSE). `web/vendor/pq.min.js` is from noble-post-quantum (MIT, see `web/vendor/LICENSE-noble-post-quantum`).

---

<a id="deutsch"></a>
# RJ Chain (Deutsch)

RJ Chain ist eine kleine Proof-of-Authority-Blockchain in Rust mit **quantensicheren Signaturen (ML-DSA-44, NIST FIPS 204)**. Eigene Münze: **RJC** (8 Nachkommastellen).

> ⚠️ **Nur Testnetz.** Coins im `rj-testnet-1` haben **keinen Wert**. Eine externe Sicherheitsprüfung gab es noch nicht. Nicht für echtes Geld verwenden.

## Eigene Node betreiben

Jeder kann eine **Beobachter-Node** betreiben: Sie lädt alle Blöcke, prüft jede Signatur und Regel selbst und stellt Explorer und RPC bereit. Blöcke erzeugen nur die Validatoren aus der Genesis-Datei.

**Mit Docker:**
```bash
docker build -t rj-chain .
docker run -d --name rj-chain -p 127.0.0.1:8545:8545 -v rj-chain-data:/data \
  -e RJ_PEERS="https://SEED-NODE-URL" rj-chain
```

**Aus dem Quellcode** (Rust 1.85+):
```bash
scripts/join-testnet.sh ~/.rj-chain/rj-testnet-1 https://SEED-NODE-URL
```

Danach Explorer und Browser-Wallet unter http://127.0.0.1:8545.
Öffentliche Seed-Nodes stehen in `networks/rj-testnet-1/peers.txt` *(noch keiner online – folgt)*.

**Geheim halten:** `node_key.json` und alle `*wallet*.json` enthalten private Schlüssel – Rechte 600, sichern, nie weitergeben oder einchecken.

Lizenz: [MIT](LICENSE).
