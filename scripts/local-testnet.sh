#!/usr/bin/env bash
# Local proof-of-stake test network with 4 validators (ports 9601-9604) – for development only.
#   scripts/local-testnet.sh start DIR     create (if missing) and start
#   scripts/local-testnet.sh stop DIR      stop all nodes
#   scripts/local-testnet.sh status DIR    height / final height of each node
# Creates three funded test wallets DIR/u1.json … u3.json (1 000 000 test RJC each).
# Extra genesis flags: RJ_GENESIS_EXTRA="--gov-voting-secs 60 --gov-param-delay-secs 10" scripts/local-testnet.sh start DIR
set -euo pipefail
cmd=${1:-}; D=${2:-}
[ -n "$cmd" ] && [ -n "$D" ] || { echo "usage: $0 start|stop|status DIR"; exit 2; }
B=${RJ_BIN:-$(cd "$(dirname "$0")/.." && pwd)/target/release}
N=4
case "$cmd" in
start)
  mkdir -p "$D"
  if [ ! -d "$D/node1" ]; then
    for u in u1 u2 u3; do "$B/rj-cli" --wallet "$D/$u.json" new >/dev/null; done
    A=(); for u in u1 u2 u3; do A+=(--alloc "$("$B/rj-cli" --wallet "$D/$u.json" address | grep -o 'RJ[0-9a-fA-F]*'):1000000"); done
    "$B/rj-chain" testnet --nodes $N --out "$D" --chain-id rj-local-3 --block-time 1 \
      --pos-stake 100000 --min-stake 10000 --era-blocks 20 --unbonding-secs 60 "${A[@]}" ${RJ_GENESIS_EXTRA:-}
  fi
  : > "$D/pids"
  for i in $(seq 1 $N); do
    P=(); for j in $(seq 1 $N); do [ "$i" != "$j" ] && P+=(--peer "http://127.0.0.1:960$j"); done
    nohup "$B/rj-chain" --data "$D/node$i/data" run --rpc "127.0.0.1:960$i" "${P[@]}" >> "$D/node$i.log" 2>&1 &
    echo $! >> "$D/pids"
  done
  echo "started: RPC http://127.0.0.1:9601 … 960$N (logs in $D/node*.log)";;
stop)
  [ -f "$D/pids" ] && while read -r p; do kill "$p" 2>/dev/null || true; done < "$D/pids"; rm -f "$D/pids"; echo stopped;;
status)
  for i in $(seq 1 $N); do
    printf 'node%s ' "$i"
    curl -s -m 2 -X POST "http://127.0.0.1:960$i" -H 'content-type: application/json' \
      -d '{"jsonrpc":"2.0","id":1,"method":"getChainInfo","params":{}}' \
      | sed -n 's/.*"height":\([0-9]*\).*"finalizedHeight":\([0-9]*\).*/height \1 final \2/p' || true
    echo
  done;;
*) echo "unknown command $cmd"; exit 2;;
esac
