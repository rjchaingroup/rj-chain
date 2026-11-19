#!/bin/sh
# On first start, creates an observer node for $RJ_NETWORK, then starts it.
# RJ_PEERS: space-separated peer URLs (default: networks/$RJ_NETWORK/peers.txt)
set -e
NET_DIR="/networks/$RJ_NETWORK"
if [ ! -f "$RJ_CHAIN_DATA/genesis.json" ]; then
  rj-chain --data "$RJ_CHAIN_DATA" join \
    --genesis "$NET_DIR/genesis.json" \
    --expect-hash "$(cat "$NET_DIR/genesis.hash")"
fi
PEERS="${RJ_PEERS:-$(grep -v '^#' "$NET_DIR/peers.txt" 2>/dev/null | tr '\n' ' ')}"
ARGS=""
for p in $PEERS; do ARGS="$ARGS --peer $p"; done
exec rj-chain --data "$RJ_CHAIN_DATA" run --rpc "${RJ_RPC:-0.0.0.0:8545}" $ARGS "$@"
