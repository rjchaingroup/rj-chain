# Security policy

RJ Chain is **testnet software** and has not had an external security audit yet. Testnet coins have no value.

## Reporting a vulnerability
Please **do not open a public issue** for security problems. Use GitHub's private reporting instead:
**Security → Report a vulnerability** on this repository.

Rewards for valid reports: see the bug bounty at https://rjchain.pw/bug-bounty.

Include what you found, how to reproduce it and which version (`rj-chain --version`) you used.
You will get an answer within a few days. Please give us reasonable time to fix the issue before you publish it.

## Scope
In scope: consensus and finality, block/transaction validation, signatures (ML-DSA-44), the RPC server
(including rate limits and host checks), the installer and release files.

Out of scope: denial of service by sheer traffic volume against the public testnet node, and anything that needs
access to a node's own data folder (`node_key.json`, wallets).

## Supported versions
Only the latest release receives fixes.
