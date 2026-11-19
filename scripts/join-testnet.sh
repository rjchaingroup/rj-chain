#!/usr/bin/env bash
# Builds rj-chain and starts an observer node for rj-testnet-2.
# Usage: scripts/join-testnet.sh [DATA_DIR] [PEER_URL ...]
set -euo pipefail
cd "$(dirname "$0")/.."
NET=networks/rj-testnet-2
DATA="${1:-$HOME/.rj-chain/rj-testnet-2}"; shift || true
cargo build --release --locked
BIN=./target/release/rj-chain
if [ ! -f "$DATA/genesis.json" ]; then
  "$BIN" --data "$DATA" join --genesis "$NET/genesis.json" --expect-hash "$(cat "$NET/genesis.hash")"
fi
PEERS=("$@")
if [ ${#PEERS[@]} -eq 0 ]; then mapfile -t PEERS < <(grep -v '^#' "$NET/peers.txt" | grep -v '^\s*$' || true); fi
ARGS=()
for p in "${PEERS[@]}"; do ARGS+=(--peer "$p"); done
[ ${#ARGS[@]} -eq 0 ] && echo "⚠️  No peers given – the node runs but will not sync." >&2
exec "$BIN" --data "$DATA" run "${ARGS[@]}"
