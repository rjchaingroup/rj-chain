# rj-testnet-3 – launch plan (NOT launched yet)

testnet-3 needs a new genesis (proof of stake, HTLC and all new transaction types from block 0).
rj-testnet-2 keeps running unchanged until the switch; its rules are untouched by this code
(same genesis hash, new transaction types refused there – checked by tests and a replay of the
real testnet-2 data).

## Before the launch (checklist)

- [ ] Owner OK for the launch date
- [ ] Code review of branch `testnet-3`, merge to `main`, tag v0.7.0
- [ ] CI green (tests on Linux/Windows/macOS, cargo audit, robustness + fuzz)
- [ ] 4th validator on an independent machine/provider (with 4, one may fail or cheat)
- [x] Total supply decided (27.11.2026): **hard cap 1,000,000,000 RJC** (`units::MAX_SUPPLY`).
      Genesis allocations + genesis stakes + all block rewards can never exceed it; a genesis
      above the cap is refused, block rewards stop at the cap. Shown as `maxSupply` in getChainInfo.
- [ ] Split of the 1 billion RJC (team, validators/staking rewards, ecosystem, liquidity, faucet)
- [ ] Decide parameters (testnet values – mainnet needs the tokenomics decision):
      block time 1–5 s, `--pos-stake` per validator, `--min-stake`, `--max-validators`,
      `--era-blocks`, `--unbonding-secs`, faucet allocation
- [ ] rj-watch running against all validators, alerts to a channel the owner reads

## Ceremony (keys never leave their machines)

```bash
# on every validator machine (server, home PC, 4th operator …)
rj-chain --data /var/lib/rj-chain/node keygen          # → validator.pub (share only this file)

# coordinator: collect the validator.pub files
rj-chain genesis --chain-id rj-testnet-3 --block-time 2 \
  --validator-pub v1.pub --validator-pub v2.pub --validator-pub v3.pub --validator-pub v4.pub \
  --pos-stake 1000000 --min-stake 10000 --max-validators 50 --era-blocks 1000 --unbonding-secs 604800 \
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

## Switch and rollback

- testnet-2 data and binaries stay archived (as for every upgrade before); explorer/seed URL switch
  to testnet-3 after the network is final and rj-watch shows no alerts.
- Rollback = point the seed URL back to the testnet-2 node (still running on the old binary).

## Not part of testnet-3 (later)

- single-slot BFT (Tendermint style), gossip networking, `/metrics` for Prometheus
- bridge deployment on TRON Nile (prototype ready in `contracts/tron-bridge`)
- external audit, MiCA white paper – required before anything with real value
