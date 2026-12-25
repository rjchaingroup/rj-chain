# rj-testnet-3 – launch plan (launch: Sunday 21 Dec 2026, 20:00 CET / 19:00 UTC)

testnet-3 needs a new genesis (proof of stake, HTLC and all new transaction types from block 0).
rj-testnet-2 keeps running unchanged until the switch; its rules are untouched by this code
(same genesis hash, new transaction types refused there – checked by tests and a replay of the
real testnet-2 data).

## Before the launch (checklist)

- [x] Owner OK for the launch date (12.12.2026: Sunday 21 Dec 2026)
- [x] Code review of branch `testnet-3`, merge to `main`, tag v0.7.0 (security fixes of 6 Dec 2026 → v0.7.1, blueprint + Host fix → v0.7.2)
- [x] Rehearsal on the 3 real machines (12.12.2026, test genesis, v0.7.1): sync, transfers, finality on all 3,
      validator restart (blocks continue, finality waits for the 3rd vote, catches up within seconds)
- [x] Release build dry run v0.7.2 (Linux x86_64/aarch64 musl, Windows) with `scripts/make-release.sh`
- [ ] CI green (tests on Linux/Windows/macOS, cargo audit, robustness + fuzz)
- [ ] 4th validator on an independent machine/provider (with 4, one may fail or cheat).
      Launch goes ahead with 3 (data centre ×2 + home PC): if one is offline, blocks continue but
      nothing new is finalized until it is back – acceptable for a testnet, said openly in the announcement
- [x] Total supply decided (27.11.2026): **hard cap 1,000,000,000 RJC** (`units::MAX_SUPPLY`).
      Genesis allocations + genesis stakes + all block rewards can never exceed it; a genesis
      above the cap is refused, block rewards stop at the cap. Shown as `maxSupply` in getChainInfo.
- [ ] Split of the 1 billion RJC (team, validators/staking rewards, ecosystem, liquidity, faucet)
- [ ] Decide parameters (testnet values – mainnet needs the tokenomics decision):
      block time 1–5 s, `--pos-stake` per validator, `--min-stake`, `--max-validators`,
      `--era-blocks`, `--unbonding-secs`, faucet allocation
- [ ] rj-watch running against all validators, alerts to a channel the owner reads

## Launch day (Sunday 21 Dec 2026)

Validators: hub server (public seed rjchain.pw), validator-2 (second data-centre machine, pull only,
no open port), home PC (pull only). Every node that others reach by a name must have that name in
`RJ_CHAIN_HOSTS` (otherwise HTTP 403 "host not allowed" → votes never arrive → no finality; found in
the rehearsal). Since v0.7.2 the fixed IP given to `--rpc` is allowed automatically.

| Time (CET) | Step |
|---|---|
| 18:00 | CI green on the release commit; tag `v0.7.2`; binaries for all 3 machines in place (`rj-chain --version`) |
| 18:15 | `keygen` on each validator machine → collect only the three `validator.pub` files |
| 18:30 | `genesis` (parameters below) → `networks/rj-testnet-3/{genesis.json,genesis.hash,peers.txt}`, commit |
| 18:45 | `join --expect-hash` on all 3; testnet-2 node data + binary archived (rollback) |
| 19:00 | Start: hub first (seed), then validator-2, then PC; first transfer from the faucet wallet |
| 19:15 | Check on all 3: same height + hash, `getFinality` finalized height rising, rj-watch no alerts |
| 19:30 | `NET=rj-testnet-3 scripts/make-release.sh` → upload `dist/` to rjchain.pw/dl, GitHub release v0.7.2; test the one-line install on a fresh machine |
| 19:45 | White Paper v0.6 live at /whitepaper; README "testnet-3 is live" |
| 20:00 | Announcements (`{START}`, `{GENESIS}` filled in) |

Genesis parameters (decided 06.12.2026):

```bash
rj-chain genesis --chain-id rj-testnet-3 --block-time 2 \
  --validator-pub hub.pub --validator-pub v2.pub --validator-pub pc.pub \
  --pos-stake 1000000 --stake 1000000 --stake 1000000 --stake 900000 --min-stake 10000 --max-validators 50 --era-blocks 100 --unbonding-secs 604800 \
  --emission 300000000 --emission-years 3 \
  --alloc RJ<faucet>:50000000 --out networks/rj-testnet-3/genesis.json
```

Stakes (owner decision 13.12.2026): the two data-centre validators hold 2.0 of 2.9 million = 69 % > 2/3,
so the network keeps finalizing while the home PC is switched off at night (tested locally: PC off →
finality continues, PC back → catches up within seconds). If one data-centre machine fails, finality
waits until it is back; blocks continue.

Faucet (owner decision 13.12.2026): on the hub, 1,000 RJC per payout, once per 24 h per IP and per
address: `--faucet-wallet <file> --faucet-amount 1000` with `RJ_FAUCET_IP_COOLDOWN=86400`.
Nobody else may send from the faucet wallet (shared nonces would drop payouts).

Abort rule: if the network is not finalizing by 19:45, the launch is postponed, testnet-2 stays the
public network (nothing was switched yet), announcements are not posted.

## Ceremony (keys never leave their machines)

```bash
# on every validator machine (server, home PC, 4th operator …)
rj-chain --data /var/lib/rj-chain/node keygen          # → validator.pub (share only this file)
# validator.pub has two public lines: the ML-DSA key and the RANDAO commitment (generation 0).
# PoS genesis needs both – files from keygen before v0.7 have only the key: run keygen again.

# coordinator: collect the validator.pub files
rj-chain genesis --chain-id rj-testnet-3 --block-time 2 \
  --validator-pub v1.pub --validator-pub v2.pub --validator-pub v3.pub --validator-pub v4.pub \
  --pos-stake 1000000 --min-stake 10000 --max-validators 50 --era-blocks 100 --unbonding-secs 604800 \
  --alloc RJ<faucet>:50000000 --out networks/rj-testnet-3/genesis.json
# → genesis.json + genesis.hash; publish both (repo + rjchain.pw/dl)

# on every validator machine
rj-chain --data /var/lib/rj-chain/node join --genesis genesis.json --expect-hash <hash>
# protect the stake: withdrawn RJC go to a cold wallet (afterwards only that wallet can change it)
rj-cli --wallet validator-wallet.json stake-payout RJ<cold wallet>
# new observer nodes later: pin a final block from the release / peers.txt (long-range protection)
rj-chain --data <dir> join --genesis genesis.json --expect-hash <hash> --checkpoint <height>:<hash of a final block>
rj-chain --data /var/lib/rj-chain/node run --peer https://<seed> …
```

Tested locally (4 validators, separate folders): blocks and finality from the first transaction.

## Unpredictable producers (RANDAO, since v0.7)

Every PoS block carries `randao_reveal`, the next value of its producer's SHA-512 hash chain
(`src/consensus/randao.rs`). The producers of an era are drawn from the mix of all reveals up to the
end of the previous era, so they are known at most one era in advance (before: forever). A reveal is
unique, so a producer cannot grind; it can only skip its block (at most one bit of influence).
Nodes commit to a new chain by themselves (`randao_commit` transaction) before 100,000 reveals are
used up; this needs the validator key to hold a little RJC for the fee. A staker without a commitment
is not selected as a producer. Tested: unit tests, 4 local validators over 3 eras including a restart.

## Vesting (locked insider allocations, since v0.7)

Founder, team and investor coins are locked by the protocol from genesis. The coordinator adds
them with `--vest ADDRESS:AMOUNT:CLIFF_DAYS:DURATION_DAYS[:LABEL]` (repeatable), for example

    rj-chain genesis … --vest RJ<founder>:250000000:365:1825:founder \
                       --vest RJ<team>:100000000:365:1460:team \
                       --vest RJ<investors>:100000000:365:1095:investors

- The amount is added to the address's allocation and counts towards the 1 billion RJC cap.
- Nothing is released before the cliff; after that the released part grows linearly from the
  genesis time and reaches the full amount at the end (1-year cliff of 5 years → 20 % at the cliff).
- Until released, the coins cannot leave the account in any way: no transfer, fee, stake, pool,
  multisig or HTLC. Coins the address receives later are not locked.
- Every node checks this in every block; the schedules are part of the genesis hash.
- Public: `getVesting` lists all schedules with the amount still locked, `getAddressTxs`
  shows `locked` and `vesting` for one address.

## Delegation (since v0.7)

Anyone can bond RJC with a validator without running a node:

    rj-cli delegate RJ<validator> 500          # bond 500 RJC
    rj-cli delegations                         # value incl. earned fees, unbonding
    rj-cli undelegate RJ<validator> 200        # start unbonding (unbonding period, slashable)
    rj-cli withdraw-delegation RJ<validator>   # pay out after the period
    rj-cli set-commission 5                    # validator: 5 % commission

- A validator's weight (block slots, finality votes) is its own stake plus the delegated stake.
  Its own stake must still reach `min_stake`.
- Delegators hold shares of the validator's delegation pool. Of every fee the validator earns,
  the delegators' part (delegated / weight, minus the commission) flows into the pool, so
  shares grow in value automatically – no claim transaction needed.
- If the validator is slashed, its delegators lose the same percentage, also on RJC that is
  still unbonding. A slashed validator accepts no new delegations; delegators can leave.
- A commission raise takes effect only after the unbonding period (delegators can leave
  first); a cut takes effect at once. Without delegators a validator can set it at once.
- Locked vesting coins cannot be delegated.

## Emission and fees (since v0.7)

    rj-chain genesis … --pos-stake 100000 --emission 300000000 \
        --min-fee 0.00001 --fee-per-byte 0.0000001 --fee-burn-pct 30

- **Emission**: `--emission` RJC are paid to block producers over `--emission-years` N years
  (1–30, default 10; 365.25 days each) from the genesis time. Year 1 pays
  5^(N−1)/(5^N − 4^N) of the total, every following year 80 % of the year before; the last year
  takes the rounding remainder, so exactly the total is paid out. 300 M over 3 years (testnet-3):
  123.0 M, 98.4 M, 78.7 M; over 10 years: 67.22 M in year 1, 9.02 M in year 10. The amount is
  reserved in the genesis: allocations + stakes + emission must fit under the 1 billion cap.
  `emission_years` is part of the genesis (left out when 10, so older networks keep their hash).
- The curve is time based: a block pays what the curve released since the previous block, so
  quiet periods without blocks lose nothing and the block time does not change the schedule.
  The producer's delegators get their share of the reward exactly as of a fee (by weight,
  minus the commission). Not together with the old fixed `block_reward`.
- **Fee per byte**: a transaction must pay `min_fee + fee_per_byte × size`, size = signed data +
  ML-DSA signature (2,420 bytes) + public key (1,312 bytes). A plain transfer is about
  3,850 bytes; a slashing proof or a memo is larger and pays more. The fee field has a fixed
  width, so wallets know the size before signing. rj-cli, rj-watch, the node's faucet and
  RANDAO commits and the explorer wallet raise the fee to this minimum automatically.
- **Burn**: `--fee-burn-pct` of every fee is burned (leaves the supply); the rest goes to the
  producer and its delegators.
- `getChainInfo` shows `feePerByte`, `feeBurnPct`, `emissionTotal`, `emissionYears`, `emitted` and
  `emissionNextYear`; the explorer shows them on the About page.
- All three fields are left out of the genesis hash when 0, so testnet-2 keeps its hash.

## Governance (since v0.7)

Stake-weighted on-chain votes, as in section 11 of the white paper. Enable it in the genesis:

    rj-chain genesis … --pos-stake … --gov-voting-secs 604800
        [--gov-quorum-pct 40 --gov-param-delay-secs 172800 --gov-upgrade-delay-secs 1209600]

- **What can be voted on**:
  - **Parameter changes** from a fixed list with fixed bounds: `min_fee` (≤ 10 RJC),
    `fee_per_byte` (≤ 0.01 RJC), `fee_burn_pct`, `token_create_fee` (≤ 10,000 RJC),
    `min_stake`, `max_validators` (1–1,000), `unbonding_secs` (1–90 days), `slash_pct`
    (1–100) and `reporter_pct`.
  - **Upgrade signals**: "version X activates at block H". They change no code. Operators update
    their nodes, and the signal fixes the height.
- **What can never be voted on**: the 1 billion cap, the emission, block time, era length,
  finality rules, the signature scheme, allocations and vesting. None of them is in the list.
- **Who votes**: everyone with stake, with own bonded stake plus the value of their delegations.
  A delegator's vote is its own; a validator never votes for its delegators. Locked vesting
  coins cannot be bonded, so they carry no votes. Coins in unbonding carry no votes either.
- **Proposing** needs at least `min_stake` of own or delegated stake and the token creation fee
  as the fee. That fee is **burned in full** (nobody earns from spam). At most 16 proposals can
  be in voting at once, and at most 2 per address, so one address cannot block governance.
- **Result**: the weights are counted when the vote ends, so every coin counts once, where it is
  bonded at that moment. A later vote replaces an earlier one.
  - Quorum: yes + no + abstain ≥ 40 % of the total stake.
  - Parameter changes need more yes than no and take effect 48 h after the vote.
  - Upgrades need more than 2/3 yes. Their height must leave at least 14 days after the vote.
- **Network identity**: the genesis never changes, so its hash stays the network's identity.
  The rules in force (`chain.rules`) are the genesis plus every executed change. Every node
  recomputes them from the blocks, so a restart or a replay always reaches the same rules.
- **Bounds**: the parameter limits keep the chain usable whatever a vote decides. At most
  10 RJC + 0.01 RJC per byte means a vote never costs more than about 60 RJC.
- **CLI**:
  - `rj-cli gov` shows the rules, the parameters (in force and in the genesis), the proposals
    with a live count and your voting power.
  - `rj-cli gov-show ID` shows one proposal with its votes.
  - `rj-cli gov-param NAME VALUE --title "…"` and `rj-cli gov-upgrade VERSION HEIGHT --title "…"`
    create proposals.
  - `rj-cli gov-vote ID yes|no|abstain` votes.
- **RPC**: `getGovernance` (with `address` for its voting power) and `getGovProposal`.
  `getChainInfo` and `getValidators` show the values in force.
- **Local test**:

      RJ_GENESIS_EXTRA="--gov-voting-secs 60 --gov-param-delay-secs 10" scripts/local-testnet.sh start DIR

## State root (since v0.7)

- Every block carries `state_root`: the Merkle root (SHA-512) of the whole state after the
  **previous** block – balances and nonces, tokens, swaps, multisig, DEX, stakes, delegations,
  governance, the rules in force, the next validator set and the RANDAO mix. Every node recomputes
  it and refuses a block whose root differs ("State root mismatch"), so a node with a bug or
  damaged data stops at the first wrong block instead of silently computing another state.
- Switched on in every genesis made with v0.7 (`"state_root": true`); left out of older genesis
  files, so rj-testnet-2 keeps its hashes and blocks.
- Block hash prefix `RJ-BLOCK-v3` when a root is present (v1/v2 unchanged); blocks.bin and the
  binary sync add a 129-byte trailer (flags, RANDAO reveal, root).
- **Proofs**: `getStateProof {address}` returns the account's balance and nonce with a Merkle path.
  The root it proves against is the state after block `afterHeight` and appears in the header of
  block `inBlock` (= afterHeight + 1). Checking it needs only SHA-512 – leaf
  `SHA-512(0x00 ‖ len(key) u32 LE ‖ key ‖ value)`, inner node `SHA-512(0x01 ‖ left ‖ right)`, key of an
  account `0x01 ‖ address`, value `balance u64 LE ‖ nonce u64 LE`. Layout of all entries:
  `src/blockchain/state.rs`.
- `getChainInfo.stateRoot` shows the current root; the explorer shows it on every block page.
- The root is recomputed in full after each block (O(state)); before mainnet it becomes incremental
  without changing its value.
- Also fixed with it: evidence for double blocks (`SlashBlocks`) now hashes the header exactly like
  the block (RANDAO reveal and state root included). Before, double blocks on RANDAO networks could
  not be proven. Evidence headers carry the two optional fields.

## WebSocket and error codes (since v0.7)

Node-side only, no genesis change: works on every network.

- **WebSocket** at `ws://HOST:PORT/ws` (`wss://` behind the tunnel). Every JSON-RPC method works
  over it as over HTTP, plus live subscriptions:

  ```
  → {"jsonrpc":"2.0","id":1,"method":"subscribe","params":{"topic":"newHeads"}}
  ← {"jsonrpc":"2.0","id":1,"result":"s1"}
  ← {"jsonrpc":"2.0","method":"subscription","params":{"subscription":"s1","topic":"newHeads","result":{"height":12,"hash":"…","stateRoot":"…",…}}}
  ```

  | topic       | pushes                                                                        |
  |-------------|-------------------------------------------------------------------------------|
  | `newHeads`  | every new block (summary + state root); `reorg: true` on the first block after a switch to another branch |
  | `finalized` | the final checkpoint moved (`height`, `hash`, `epoch`)                        |
  | `address`   | transactions from or to one address as they land in blocks (`params: {"topic":"address","address":"RJ…"}`) |

  `unsubscribe` with `["s1"]` stops one. One poller per node reads the chain 4× per second and
  feeds all connections. Limits: `RJ_WS_MAX` connections in total (500), `RJ_WS_PER_IP` (8),
  16 subscriptions per connection, 4 MB per message; requests count against the normal rate
  limit. A client that reads too slowly gets `{"method":"lagged"}` and should re-read the head.
  The server pings every 30 s so proxies keep the socket open.
- **Batches**: a JSON array of up to 50 requests (100 before v0.7.4), over HTTP and WebSocket;
  `sendRawTransactions` takes up to 200 transactions (500 before v0.7.4).
- **Error codes** (same for HTTP and WebSocket; table in `src/rpc/errors.rs`):

  | code   | meaning                                                                   |
  |--------|---------------------------------------------------------------------------|
  | -32700 | body is not valid JSON (before: plain-text HTTP 400 from the framework)   |
  | -32600 | not a JSON-RPC request / empty batch                                      |
  | -32601 | unknown method (message names it)                                         |
  | -32602 | parameter missing or malformed                                            |
  | -32603 | internal error                                                            |
  | -32001 | not found                                                                 |
  | -32002 | refused; `data.reason` = `insufficient_balance`, `fee_too_low`, `bad_nonce`, `nonce_pending`, `too_many_pending`, `duplicate`, `mempool_full`, `bad_signature`, `wrong_chain`, `unknown_token`, `token_exists`, `bad_amount`, `not_allowed`, `bad_time`, `bad_block`, `not_active` or `invalid` |
  | -32003 | faucet already paid this IP/address; `data.retryAfter` in seconds (before: -32000 / -32002) |
  | -32004 | feature off on this node or network (faucet, state roots)                 |
  | -32005 | rate limit; `data.retryAfter`; HTTP 429 for a single request              |
  | -32006 | too many subscriptions, batch entries or connections                      |

  Messages stay English sentences for people; programs use `code` and `data`. `sendRawTransactions`
  results carry `code` and `reason` per refused transaction. Older clients keep working: the
  `code`/`message` fields are unchanged in form, `data` is new and optional.

## Address checksum (since v0.7)

Addresses keep their form `RJ` + 64 hex characters, but are now **written with a checksum in the
upper/lower case of the letters** (same idea as Ethereum EIP-55):

- hex letter *i* is upper case when nibble *i* of `SHA-256("RJ-ADDR-v1:" + lower-case hex)` is ≥ 8
- node, rj-cli, explorer, wallet and the TRON bridge print addresses this way
- input in **mixed case must match the checksum** – one mistyped character is refused with
  "address checksum is wrong" (about 24 checked letters per address, so a typo slips through with a
  chance of roughly 1 in 16 million)
- input in only lower case or only upper case is still accepted (old addresses, QR codes) – it has
  no checksum, so wallets should always show and copy the checksummed form
- the address itself (the 32 bytes) is unchanged: no genesis change, testnet-2 addresses stay valid
- test vector: 32 bytes `0xab` → `RJaBAbabAbABaBAbAbaBababAbAbaBaBAbAbABaBAbaBABABaBaBAbabaBAbabAbAB`
  (checked in Rust, in the explorer's JavaScript and in the bridge contract)

## Security fixes before the launch (04.12.2026)

- **Withdraw after leaving the set:** a validator that left the active set can withdraw only one era
  after the change – finality may still weigh the previous set's votes during that era, so its stake
  stays slashable until then.
- **Hard cap check in O(1):** `issued` = genesis + reserved emission + fixed block rewards paid
  (burns not subtracted, rebuilt by replay) – the cap check no longer walks all accounts per block.
- **Client IP behind a proxy:** `RJ_TRUST_PROXY=1` (or `cloudflare`) now reads **only**
  `CF-Connecting-IP`; `RJ_TRUST_PROXY=xff` reads `X-Real-IP` or the last `X-Forwarded-For` entry
  (own nginx). Headers are believed only when the connection comes from loopback (since v0.7.4;
  before: any private network) or from a proxy named in `RJ_TRUST_PROXY_FROM`, so a client that
  reaches the node directly cannot pick its own IP.
- **IPv6 rate limits per /64:** RPC rate limit, faucet cooldown and WebSocket connections per IP
  count a whole IPv6 /64 network as one client (an attacker usually owns a /64 = 2^64 addresses).

## Security fixes in v0.7.4 (from the DeepSeek review)

- **M3 – rate limit before parsing:** every HTTP or WebSocket message passes the rate limit
  *before* its JSON is read. An IP that used up its tokens is refused unread (HTTP 429, `-32005`).
  Large messages cost more: one extra token per started 512 KiB above the first 512 KiB (a 32 MiB
  body = 64 of the 100 burst tokens). Batches: 50 requests (was 100), `sendRawTransactions` 200
  transactions (was 500 – up to 500 ML-DSA checks for one token).
- **M2 – no full scans under the node lock:** `getAddressTxs` and `getRecords` use an index (per
  address, per record kind) that new blocks extend and a fork switch rebuilds. `getStateProof`,
  `getTopAccounts`, the total supply in `getChainInfo` and the token holder counts are computed
  once per block instead of on every call. Answers are unchanged (tests compare them with the old
  full scans, and against a 0.7.3 node on testnet-3).
- **M4 – trusted proxies:** proxy headers (`CF-Connecting-IP`, `X-Real-IP`, `X-Forwarded-For`) are
  believed only from loopback. Before, any address of a private network was trusted, so any device
  in the same LAN, VPC or Docker network could fake its IP and skip the rate limit and the faucet
  cooldown. A proxy elsewhere is named explicitly: `RJ_TRUST_PROXY_FROM=172.17.0.1,10.0.0.0/24`.
  The start message lists the trusted proxies.

## Switch and rollback

- testnet-2 data and binaries stay archived (as for every upgrade before); explorer/seed URL switch
  to testnet-3 after the network is final and rj-watch shows no alerts.
- Rollback = point the seed URL back to the testnet-2 node (still running on the old binary).

## Not part of testnet-3 (later)

- single-slot BFT (Tendermint style), gossip networking, `/metrics` for Prometheus
- bridge deployment on TRON Nile (prototype ready in `contracts/tron-bridge`)
- security review (internal reviews, community review, bug bounty; external audit when funding allows) and MiCA white paper – required before anything with real value
