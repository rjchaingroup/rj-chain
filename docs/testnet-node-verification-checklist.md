# Testnet node verification checklist

Use this checklist after starting a testnet node to confirm that the node is ready for testing.

## Startup checks

- Confirm the node starts without configuration errors.
- Check that the chain identity matches the intended testnet.
- Verify that peers are discovered and block sync progresses.
- Confirm the RPC endpoint responds to a basic read request.

## Wallet and transaction checks

- Create or import a test wallet and back up its recovery details securely.
- Request test funds only from the documented faucet or funding source.
- Send a small test transaction and confirm it appears in the explorer or node logs.
- Record the transaction hash, block number, and node version when reporting a problem.

## Safety notes

Never reuse a mainnet private key on a testnet. Treat testnet funds as worthless and keep test credentials separate from production credentials.
