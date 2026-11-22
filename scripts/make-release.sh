#!/usr/bin/env bash
# Builds static Linux binaries (x86_64 + aarch64, musl) and the one-line installer into dist/.
# Needs: rustup targets *-unknown-linux-musl, cargo-zigbuild, zig (pip install ziglang).
#   BASE=https://example.org/chain scripts/make-release.sh   → dist/ (upload its contents to $BASE)
set -euo pipefail
cd "$(dirname "$0")/.."
VER=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
NET=rj-testnet-2
BASE="${BASE:-https://rjchain.pw/dl}"; BASE="${BASE%/}"
rm -rf dist && mkdir -p dist/$NET
declare -A SHA
for A in x86_64 aarch64; do
  T=$A-unknown-linux-musl
  nice cargo zigbuild --release --locked --target $T --bin rj-chain --bin rj-cli
  D=$(mktemp -d); cp target/$T/release/rj-chain target/$T/release/rj-cli "$D/"
  tar --owner=0 --group=0 --mtime='2026-01-01' -czf dist/rj-chain-$VER-$A-linux.tar.gz -C "$D" rj-chain rj-cli
  rm -rf "$D"
  SHA[$A]=$(sha256sum dist/rj-chain-$VER-$A-linux.tar.gz | cut -d' ' -f1)
done
cp networks/$NET/genesis.json networks/$NET/peers.txt dist/$NET/
GH=$(cat networks/$NET/genesis.hash | tr -d '[:space:]')
sed -e "s|@BASE@|$BASE|g" -e "s/@GENESIS_HASH@/$GH/" -e "s/@SHA_X86_64@/${SHA[x86_64]}/" -e "s/@SHA_AARCH64@/${SHA[aarch64]}/" \
    -e "s/^VERSION=\".*\"/VERSION=\"$VER\"/" -e "s/^NETWORK=\".*\"/NETWORK=\"$NET\"/" scripts/install.sh > dist/install.sh
chmod 644 dist/install.sh
(cd dist && sha256sum install.sh rj-chain-*.tar.gz > SHA256SUMS)
echo "dist/ ready (v$VER) for $BASE:"; ls -la dist dist/$NET
