#!/bin/sh
# RJ Chain – one-line install of an observer node for rj-testnet-3 (Linux and macOS).
#
#   curl -sSfL @BASE@/install.sh | sh
#
# Options (after "sh -s --"):  --port N   --public URL   --no-service   --uninstall
#   curl -sSfL @BASE@/install.sh | sh -s -- --port 8600
#
# What it does: downloads the rj-chain + rj-cli binaries for this machine, checks their SHA-256,
# downloads the testnet genesis and checks its hash, creates a node data folder and starts the node
# as a background service (systemd if available). Runs as a normal user, no root needed.
# The node is light on purpose: low priority, 2 worker threads, capped CPU and memory.
# --public https://node.example.org : this machine is reachable from the internet under that URL
#   (reverse proxy / tunnel to the local port) – other nodes then find it and fetch blocks from it.
set -eu

VERSION="0.5.0"
# Set by make-release.sh when the macOS build is from an older release (empty = same as VERSION)
MACOS_VERSION=""
NETWORK="rj-testnet-3"
GENESIS_HASH="@GENESIS_HASH@"
SHA_X86_64="@SHA_X86_64@"
SHA_AARCH64="@SHA_AARCH64@"
SHA_X86_64_MACOS="@SHA_X86_64_MACOS@"
SHA_AARCH64_MACOS="@SHA_AARCH64_MACOS@"
BASE="${RJ_BASE:-@BASE@}"

PORT=""; SERVICE=1; UNINSTALL=0; PUBLIC=""
# A peer or public URL becomes a command-line argument: allow only plain http(s) URLs, so a changed
# peers.txt can never split into extra arguments or glob characters.
safe_url() {
  case "$1" in https://?*|http://?*) ;; *) return 1 ;; esac
  case "$1" in *[!A-Za-z0-9.:/_~%-]*) return 1 ;; esac
  [ ${#1} -le 200 ]
}
while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="$2"; shift 2 ;;
    --port=*) PORT="${1#*=}"; shift ;;
    --public) PUBLIC="$2"; shift 2 ;;
    --public=*) PUBLIC="${1#*=}"; shift ;;
    --no-service) SERVICE=0; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) sed -n '2,12p' "$0" 2>/dev/null || true; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

say()  { printf '\033[1;36m▸\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m✓\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m✗ %s\033[0m\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

if [ "$(id -u)" = 0 ]; then
  BIN_DIR=/usr/local/bin; DATA=/var/lib/rj-chain/$NETWORK; UNIT_DIR=/etc/systemd/system; SCTL="systemctl"; RUN_USER=rjchain
else
  BIN_DIR="$HOME/.local/bin"; DATA="$HOME/.rj-chain/$NETWORK"; UNIT_DIR="$HOME/.config/systemd/user"; SCTL="systemctl --user"; RUN_USER=""
fi
UNIT=rj-chain-node.service
PIDFILE="$DATA/node.pid"
OS=$(uname -s)
PLIST="$HOME/Library/LaunchAgents/pw.rjchain.node.plist"
use_systemd() { [ "$SERVICE" = 1 ] && [ "$OS" = Linux ] && have systemctl && $SCTL show-environment >/dev/null 2>&1; }
use_launchd() { [ "$SERVICE" = 1 ] && [ "$OS" = Darwin ] && have launchctl; }

# ── uninstall ──
if [ "$UNINSTALL" = 1 ]; then
  if have systemctl && [ -f "$UNIT_DIR/$UNIT" ]; then $SCTL disable --now "$UNIT" 2>/dev/null || true; rm -f "$UNIT_DIR/$UNIT"; $SCTL daemon-reload || true; fi
  if [ -f "$PLIST" ]; then launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true; rm -f "$PLIST"; fi
  [ -f "$PIDFILE" ] && kill "$(cat "$PIDFILE")" 2>/dev/null || true
  rm -f "$BIN_DIR/rj-chain" "$BIN_DIR/rj-cli"
  ok "RJ Chain node removed. The chain data is kept in $DATA (delete it yourself if you want)."
  exit 0
fi

# ── platform ──
case "$OS" in
  Linux) PLAT=linux ;;
  Darwin) PLAT=macos; [ "$(id -u)" = 0 ] && die "On macOS run the installer as your normal user (not with sudo)." ;;
  *) die "This installer supports Linux and macOS. On Windows use:  irm $BASE/install.ps1 | iex" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
  *) die "Unsupported CPU $(uname -m) (supported: x86_64, aarch64)." ;;
esac
case "$PLAT-$ARCH" in
  linux-x86_64) SHA="$SHA_X86_64" ;; linux-aarch64) SHA="$SHA_AARCH64" ;;
  macos-x86_64) SHA="$SHA_X86_64_MACOS" ;; macos-aarch64) SHA="$SHA_AARCH64_MACOS" ;;
esac
if [ "$PLAT" = macos ] && [ -n "$MACOS_VERSION" ]; then VERSION="$MACOS_VERSION"; fi
case "$SHA" in ""|@*) die "No $PLAT build for $ARCH in this release yet – please try again later." ;; esac
if have curl; then fetch() { curl -sSfL --retry 3 -o "$2" "$1"; }
elif have wget; then fetch() { wget -q -O "$2" "$1"; }
else die "Need curl or wget."; fi
if have sha256sum; then sha() { sha256sum "$1" | cut -d' ' -f1; }
elif have shasum; then sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
else die "Need sha256sum or shasum."; fi

TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT INT TERM

# ── binaries ──
PKG="rj-chain-$VERSION-$ARCH-$PLAT.tar.gz"
say "Downloading RJ Chain $VERSION for $ARCH …"
fetch "$BASE/$PKG" "$TMP/$PKG" || die "Download failed: $BASE/$PKG"
[ "$(sha "$TMP/$PKG")" = "$SHA" ] || die "Checksum mismatch for $PKG – not installing."
tar -xzf "$TMP/$PKG" -C "$TMP"
mkdir -p "$BIN_DIR"
WAS_RUNNING=0
if use_systemd && $SCTL is-active --quiet "$UNIT" 2>/dev/null; then WAS_RUNNING=1; $SCTL stop "$UNIT"; fi
if use_launchd && [ -f "$PLIST" ]; then launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true; fi
install -m 755 "$TMP/rj-chain" "$BIN_DIR/rj-chain.new" && mv -f "$BIN_DIR/rj-chain.new" "$BIN_DIR/rj-chain"
install -m 755 "$TMP/rj-cli" "$BIN_DIR/rj-cli.new" && mv -f "$BIN_DIR/rj-cli.new" "$BIN_DIR/rj-cli"
ok "Installed rj-chain and rj-cli to $BIN_DIR (checksum verified)"

# ── node data (first run only) ──
if [ ! -f "$DATA/genesis.json" ]; then
  fetch "$BASE/$NETWORK/genesis.json" "$TMP/genesis.json" || die "Genesis download failed."
  mkdir -p "$DATA"; chmod 700 "$DATA"
  "$BIN_DIR/rj-chain" --data "$DATA" join --genesis "$TMP/genesis.json" --expect-hash "$GENESIS_HASH" >/dev/null \
    || die "Genesis check failed – this is not $NETWORK."
  ok "Node created for $NETWORK (genesis hash verified)"
else
  ok "Existing node data kept: $DATA"
fi
fetch "$BASE/$NETWORK/peers.txt" "$DATA/peers.txt" 2>/dev/null || true
PEERS=""
if [ -s "$DATA/peers.txt" ]; then
  n=0
  for p in $(grep -v '^#' "$DATA/peers.txt" | tr -d '\r' | head -n 64); do
    safe_url "$p" || continue
    PEERS="$PEERS --peer $p"; n=$((n + 1)); [ "$n" -ge 16 ] && break
  done
fi
[ -n "$PEERS" ] || PEERS="--peer https://rjchain.pw"

# ── RPC port: given, kept from the last install, or the first free one from 8545 ──
port_busy() {
  if have ss; then ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$1\$" && return 0; fi
  if [ "$OS" = Darwin ] && have lsof; then lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1 && return 0; fi
  curl -s -m 1 -o /dev/null "http://127.0.0.1:$1/" 2>/dev/null && return 0
  return 1
}
if [ -z "$PORT" ] && [ -f "$DATA/rpc.port" ]; then PORT=$(cat "$DATA/rpc.port"); fi
if [ -z "$PORT" ]; then PORT=8545; while port_busy "$PORT"; do PORT=$((PORT + 1)); [ "$PORT" -gt 8599 ] && die "No free port 8545-8599 – use --port N."; done; fi
echo "$PORT" > "$DATA/rpc.port"
if [ -n "$PUBLIC" ]; then
  safe_url "$PUBLIC" || die "--public must be a plain URL like https://node.example.org (letters, digits, . : / - only)"
  echo "$PUBLIC" > "$DATA/public.url"
elif [ -f "$DATA/public.url" ]; then PUBLIC=$(head -n 1 "$DATA/public.url"); safe_url "$PUBLIC" || PUBLIC=""; fi
CMD="$BIN_DIR/rj-chain --data $DATA run --rpc 127.0.0.1:$PORT$PEERS${PUBLIC:+ --advertise $PUBLIC}"

# ── light by design ──
LIGHT_ENV="TOKIO_WORKER_THREADS=2 RAYON_NUM_THREADS=1 RUST_LOG=warn"

# ── start ──
if use_systemd; then
  mkdir -p "$UNIT_DIR"
  if [ -n "$RUN_USER" ]; then
    id "$RUN_USER" >/dev/null 2>&1 || useradd --system --home-dir /var/lib/rj-chain --shell /usr/sbin/nologin "$RUN_USER"
    chown -R "$RUN_USER" /var/lib/rj-chain
    USER_LINE="User=$RUN_USER"; WANTED=multi-user.target
    HARDEN="NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/rj-chain
PrivateTmp=yes"
  else
    USER_LINE=""; WANTED=default.target; HARDEN="NoNewPrivileges=yes"
  fi
  cat > "$UNIT_DIR/$UNIT" <<EOF
[Unit]
Description=RJ Chain observer node ($NETWORK)
After=network-online.target
Wants=network-online.target

[Service]
$USER_LINE
ExecStart=$CMD
Environment=$LIGHT_ENV
Restart=on-failure
RestartSec=10
# keep the machine free for other work
Nice=10
CPUSchedulingPolicy=batch
IOSchedulingClass=idle
CPUQuota=50%
MemoryHigh=200M
MemoryMax=300M
TasksMax=64
UMask=0077
$HARDEN

[Install]
WantedBy=$WANTED
EOF
  $SCTL daemon-reload
  $SCTL enable --now "$UNIT" >/dev/null 2>&1 || $SCTL restart "$UNIT"
  [ "$WAS_RUNNING" = 1 ] && $SCTL restart "$UNIT"
  STOP="$SCTL stop $UNIT"; START="$SCTL start $UNIT"
  if [ -n "$RUN_USER" ]; then LOGS="journalctl -u $UNIT -f"; else LOGS="journalctl --user-unit $UNIT -f"; fi
  [ -z "$RUN_USER" ] && have loginctl && [ "$(loginctl show-user "$(id -un)" -p Linger --value 2>/dev/null)" != yes ] && \
    NOTE="Tip: to keep the node running after you log out (servers):  sudo loginctl enable-linger $(id -un)"
elif use_launchd; then
  mkdir -p "$(dirname "$PLIST")"
  xml() { printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'; }
  {
    echo '<?xml version="1.0" encoding="UTF-8"?>'
    echo '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
    echo '<plist version="1.0"><dict>'
    echo '<key>Label</key><string>pw.rjchain.node</string>'
    echo '<key>ProgramArguments</key><array>'
    for a in $CMD; do echo "<string>$(xml "$a")</string>"; done
    echo '</array>'
    echo '<key>EnvironmentVariables</key><dict><key>TOKIO_WORKER_THREADS</key><string>2</string><key>RAYON_NUM_THREADS</key><string>1</string><key>RUST_LOG</key><string>warn</string></dict>'
    echo '<key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ThrottleInterval</key><integer>10</integer>'
    echo '<key>ProcessType</key><string>Background</string><key>Nice</key><integer>10</integer><key>LowPriorityIO</key><true/>'
    echo "<key>StandardOutPath</key><string>$(xml "$DATA/node.log")</string><key>StandardErrorPath</key><string>$(xml "$DATA/node.log")</string>"
    echo '</dict></plist>'
  } > "$PLIST"
  launchctl bootstrap "gui/$(id -u)" "$PLIST" 2>/dev/null || launchctl load -w "$PLIST"
  STOP="launchctl bootout gui/$(id -u) $PLIST"; START="launchctl bootstrap gui/$(id -u) $PLIST"; LOGS="tail -f $DATA/node.log"
else
  [ -f "$PIDFILE" ] && kill "$(cat "$PIDFILE")" 2>/dev/null && sleep 1 || true
  # shellcheck disable=SC2086
  env $LIGHT_ENV nohup nice -n 10 $CMD >> "$DATA/node.log" 2>&1 &
  echo $! > "$PIDFILE"
  STOP="kill \$(cat $PIDFILE)"; START="curl -sSfL $BASE/install.sh | sh -s -- --no-service"; LOGS="tail -f $DATA/node.log"
fi

# ── check ──
say "Starting node and syncing …"
RPC="http://127.0.0.1:$PORT"; H=""
i=0; while [ $i -lt 30 ]; do
  R=$(curl -s -m 2 -X POST "$RPC" -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getChainInfo","params":{}}' 2>/dev/null || true)
  H=$(printf '%s' "$R" | sed -n 's/.*"height":\([0-9]*\).*/\1/p'); [ -n "$H" ] && [ "$H" -gt 0 ] && break
  i=$((i + 1)); sleep 2
done
[ -n "$H" ] || die "Node did not answer on $RPC – see the log: $LOGS"
F=$(printf '%s' "$R" | sed -n 's/.*"finalizedHeight":\([0-9]*\).*/\1/p')
echo
ok "RJ Chain node is running"
echo "   Network     $NETWORK   height $H   final ${F:-?}"
[ -n "$PUBLIC" ] && echo "   Public URL  $PUBLIC  (other nodes will find this node and fetch blocks from it)"
[ "$H" = 0 ] && echo "   (still connecting to the network – the height goes up within a minute or two)"
echo "   Explorer    $RPC   (open in your browser; on a server: ssh -L $PORT:127.0.0.1:$PORT …)"
echo "   Wallet CLI  RJ_RPC=$RPC $BIN_DIR/rj-cli address"
echo "   Logs        $LOGS"
echo "   Stop/start  $STOP   ·   $START"
echo "   Update      run the same install command again (keeps your data)"
echo "   Remove      curl -sSfL $BASE/install.sh | sh -s -- --uninstall"
case ":$PATH:" in *":$BIN_DIR:"*) ;; *) echo "   Note        add $BIN_DIR to your PATH to use rj-cli directly" ;; esac
[ -n "${NOTE:-}" ] && echo "   $NOTE"
echo "   Testnet coins have no value. Keep node_key.json and wallet files private."
exit 0
