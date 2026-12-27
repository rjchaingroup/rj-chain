# Frequently asked questions

## What is rj-chain?

rj-chain is a post quantum layer 1 blockchain project. It uses ML-DSA signatures, the scheme standardised in NIST FIPS 204, and its coin is called RJC.

## Is this a mainnet or a testnet?

The project is presented as a testnet. Treat testnet coins and contracts as experimental and do not rely on them for real value.

## Why post quantum signatures?

Classical signature schemes can be weakened by large scale quantum computers. ML-DSA is designed to resist that class of attack while remaining practical for signing and verification.

## Where should I start as a developer?

Start with the README, then the guides in this docs folder. The repository also includes examples, contracts, scripts, and Docker files for local work.

## How do I run it locally?

Follow the build and run steps in the README for your platform. If you use Docker, check the docker folder and the Dockerfile for the supported setup.

## What should I include in a bug report?

Include your operating system, Rust version, the command you ran, the network you connected to, and the full error output. For transaction problems, include the transaction hash if it is safe to share.

## Where can I report a security issue?

Follow SECURITY.md. Do not post private keys, seed phrases, or exploit details in a public issue.
