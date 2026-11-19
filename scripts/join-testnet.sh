#!/usr/bin/env bash
# Baut rj-chain und startet eine Beobachter-Node für rj-testnet-1.
# Nutzung: scripts/join-testnet.sh [DATENORDNER] [PEER-URL ...]
set -euo pipefail
cd "$(dirname "$0")/.."
NET=networks/rj-testnet-1
DATA="${1:-$HOME/.rj-chain/rj-testnet-1}"; shift || true
cargo build --release --locked
BIN=./target/release/rj-chain
if [ ! -f "$DATA/genesis.json" ]; then
  "$BIN" --data "$DATA" join --genesis "$NET/genesis.json" --expect-hash "$(cat "$NET/genesis.hash")"
fi
PEERS=("$@")
if [ ${#PEERS[@]} -eq 0 ]; then mapfile -t PEERS < <(grep -v '^#' "$NET/peers.txt" | grep -v '^\s*$' || true); fi
ARGS=()
for p in "${PEERS[@]}"; do ARGS+=(--peer "$p"); done
[ ${#ARGS[@]} -eq 0 ] && echo "⚠️  Keine Peers angegeben – Node läuft, synchronisiert aber nicht." >&2
exec "$BIN" --data "$DATA" run "${ARGS[@]}"
