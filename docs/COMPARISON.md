# RJ Chain compared – what others have, what we do better, what we take over

Status: November 2026, branch `testnet-3`. Figures for other chains are rough public numbers.

| | Bitcoin | Ethereum | Solana | Cosmos (CometBFT) | Monero | QRL 2.0 (testnet) | **RJ Chain testnet-3** |
|---|---|---|---|---|---|---|---|
| Signatures | ECDSA/Schnorr | ECDSA (BLS for validators) | Ed25519 | Ed25519/secp256k1 | EdDSA + ring sigs | ML-DSA-87 (post-quantum) | **ML-DSA-44 (FIPS 204, post-quantum) for every account, block and vote** |
| Quantum safe today | no | no | no | no | no | yes | **yes** |
| Consensus | PoW | PoS + Casper FFG | PoS + PoH/Tower BFT | PoS + Tendermint | PoW | PoS | **PoS (stake-weighted slots) + Casper-FFG-style BFT finality** |
| Final after | ~60 min (probabilistic) | ~12–13 min | seconds | ~6 s | ~20 min (probabilistic) | – | **3–5 s measured (1-s slots, 4 validators)** |
| Throughput | ~7 tx/s | ~15 tx/s L1 | thousands tx/s | hundreds–thousands | ~30 tx/s | – | **~400–670 tx/s measured** (ML-DSA signatures are 2.4 KB) |
| Smart contracts | script | EVM | SVM | modules / CosmWasm | no | EVM-compatible | **native features instead of a VM**: tokens, HTLC, multisig, DEX, staking |
| Built-in DEX | no | no (Uniswap contracts) | no (programs) | Osmosis chain | no | no | **yes, constant product pools RJC/token** |
| Multisig | script | Safe contracts | programs | x/multisig | multisig wallets | contracts | **native m-of-n wallets with proposals, expiry, unique references** |
| Atomic swaps | HTLC | HTLC contracts | – | IBC | via adaptor sigs | – | **native HTLC (SHA-256, Bitcoin-compatible)** |
| Slashing | – | yes | yes | yes | – | yes | **yes: double votes and double blocks, proof by anyone, reporter reward** |
| Bridges | – | many (often hacked) | Wormhole | IBC (light clients) | – | – | **prototype: guardian multisig + finality-only + daily limit + pause (TRON Nile)** |
| Monitoring | external | external | external | external | external | – | **built-in agents + control center (rj-watch)** |

## Where RJ Chain is better

1. **Post-quantum from block 0.** Every key, transaction, block signature and finality vote uses
   ML-DSA-44. Ethereum, Solana, Cosmos and Bitcoin would need a hard migration of every account;
   Algorand only protects its state proofs (Falcon), not transactions.
2. **Fast deterministic finality with proofs.** Final in seconds (Ethereum ~12 min); a final block is
   never reverted, and conflicting votes are stored as evidence and can be slashed by anyone.
3. **Safety features as native transactions instead of contracts.** Multisig, DEX, HTLC, staking are
   part of the protocol and covered by the same tests – no contract bugs like the many Safe/DEX
   clones, no re-entrancy, overflow checks on in release builds.
4. **Bridge rules learned from the big hacks** (Ronin 5/9 keys, Wormhole signature check,
   Kelp DAO forged message 2026): guardians sign only after BFT finality, majority threshold, low-s
   signatures, unique payout references on chain, 24 h limit, single-guardian pause.
5. **Operator tooling in the box:** one-line installer, binary block sync, monitoring agents with
   alerts and an operator CRM.

## Where others are (still) better – and what we take over

| Topic | Who | What we take over | Status |
|---|---|---|---|
| BFT engine with single-slot finality | Cosmos/CometBFT, Malachite (Rust) | Tendermint-style propose/prevote/precommit → final in 1 block | planned (testnet-4), study `circlefin/malachite` |
| Signature size | Falcon (FIPS 206 draft), Algorand state proofs | aggregate/compact signatures for votes; Falcon as an option later | research |
| Networking | libp2p gossipsub (Ethereum, Polkadot, Malachite) | replace HTTP polling with gossip | planned |
| Privacy | Monero (ring signatures, RingCT, FCMP++) | optional private transfers – but Monero's crypto is elliptic-curve, not quantum safe; needs lattice-based ZK | research only |
| Light-client bridges | IBC (Cosmos) | replace guardians with RJ light client on the other chain (verifies ML-DSA finality certificates) | later, after audit |
| Ecosystem / smart contracts | Ethereum, Solana | WASM contracts only if users need them; native features first | open |
| Decentralisation | all big chains | ≥ 4 independent validators now, open staking (done in testnet-3), more operators | in progress |
| Audits | all big chains | external audit before any real value | required before mainnet |

## GitHub repositories that help us

| Repository | Why |
|---|---|
| [circlefin/malachite](https://github.com/circlefin/malachite) (formerly informalsystems/malachite) (Rust, Tendermint BFT, Apache-2.0) | reference for single-slot finality; possible engine for testnet-4 (alpha, unaudited) |
| [hotstuff_rs](https://docs.rs/crate/hotstuff_rs/latest) | HotStuff BFT in Rust (alternative design) |
| RustCrypto `ml-dsa` (in use), `fips204` crate | second implementation to cross-check our signatures |
| theQRL `go-zond` / `qrysm` | closest peer: post-quantum PoS chain (ML-DSA-87) – compare staking and key handling |
| [Stanotron/Post-Quantum-Blockchain](https://github.com/Stanotron/Post-Quantum-Blockchain) | Dilithium/Falcon/Hawk benchmarks for the signature decision |
| Uniswap `v2-core` | the AMM rules our DEX follows (minimum liquidity, rounding in the pool's favour) |
| Safe `safe-smart-account` | multisig UX patterns (proposal queue, owner changes) |
| `libp2p/rust-libp2p` | gossip networking |
| `rust-fuzz/cargo-fuzz`, `proptest` | fuzzing (fuzz/ added) |
| `rustsec/rustsec` (cargo-audit) | dependency advisories (in CI now) |
| `blockscout/blockscout-rs`, `barreleye` | indexer ideas for a bigger explorer |
| Solana exporter / Prometheus | `/metrics` endpoint for nodes (next step for rj-watch) |

Sources: arXiv 2601.17785 (ML-DSA-44 trade-offs), arXiv 2510.09271, QRL press release 31 Mar 2026
(testnet v2), bridge incident roundups 2025–2026 (DEV Community, KuCoin, PeckShield figures),
Malachite docs, Ethereum/Solana 2026 comparisons (KuCoin, Cobo).
