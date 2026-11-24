# RJ Chain ⇄ TRON bridge (prototype, Nile testnet)

wRJC is a TRC-20 token on TRON, backed 1:1 by RJC locked in a multisig wallet on RJ Chain.
**Prototype – not deployed, not audited. Testnets only.**

```
RJ → TRON   user ──TransferMemo "TRON:T…"──▶ bridge multisig wallet (RJ Chain)
            guardians (each on its own) wait until the block is FINAL, sign the mint message
            relayer ──mint(rjTx, to, amount, m signatures)──▶ RJBridge ──▶ wRJC to the user

TRON → RJ   user ──approve + burn(amount, "RJ…")──▶ RJBridge (event BurnedForRJ, burnId)
            guardians wait for the solid TRON block, one proposes the payout from the multisig
            wallet with reference "tron:<burnId>", the others check and approve → RJC to the user
```

## Safety rails

| Risk | Protection |
|---|---|
| one guardian key stolen | m-of-n signatures on TRON, m-of-n multisig on RJ Chain; threshold must be a majority |
| replaying a deposit | `processed[keccak(rjTx)]` on TRON |
| paying a burn twice | RJ Chain refuses a second proposal with the same `reference` while the first is open or executed |
| RJ reorg after minting | guardians only sign deposits in **final** blocks (BFT finality – never reverted) |
| signature tricks | signers strictly sorted (no duplicates), low-s only, v ∈ {27, 28}, domain-separated digest with chain id + contract address |
| a bug or attack drains the bridge | rolling 24 h mint limit; any single guardian can pause, unpausing needs the threshold |
| guardian changes | only with threshold signatures and a nonce (no replay); majority threshold enforced |
| guardian approves a fake payout | the guardian compares asset, recipient and amount of the proposal with the burn event before approving |

Known limits (to solve before mainnet): guardians are a trusted committee (no light client yet);
the TRON side uses ECDSA (not quantum safe – TRON's own limitation); the relayer and key storage
(HSM) are not part of the prototype; an external audit is required, and operating a bridge for
others is a crypto-asset service under MiCA.

## Files

- `contracts/WRJC.sol` – the token (8 decimals, only the bridge mints/burns)
- `contracts/RJBridge.sol` – guardian multisig, mint/burn, limits, pause
- `guardian/guardian.js` – the guardian program (one per operator)
- `test/` – contract and guardian tests

```bash
npm install
npx hardhat test          # 10 tests
```

Deploying on Nile (later, with OK): compile with TronBox (same Solidity), deploy `RJBridge` with the
guardian addresses, threshold and daily limit; create the multisig wallet on RJ Chain with the same
guardians (`rj-cli multisig-create`), then start one `guardian.js` per guardian.
