# Support

RJ Chain is a testnet. Testnet coins have no value, and the software has not had an external security audit yet.

Start with the README quick start for your platform and the documents in `docs/`.

## Before opening an issue

- Run `rj-chain --data DIR info` and note the chain ID and genesis hash. A different genesis hash means a different network.
- Run `rj-chain --data DIR verify` if you suspect stored chain data is damaged.
- Say how you installed the node: the one command installer, Docker or a source build.

## What to include

- Your operating system and the `rj-chain` or `rj-cli` version.
- The command you ran and the full error message.
- Whether the problem is with an observer node, a validator, the wallet or the explorer.

Never share `node_key.json`, any wallet file or any private key. No support answer needs them.

## Security reports

Report security issues as `SECURITY.md` describes, not in a public issue.
