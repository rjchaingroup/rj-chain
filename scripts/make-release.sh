#!/usr/bin/env bash
# Builds static Linux binaries (x86_64 + aarch64, musl) and the one-line installer into dist/.
# Needs: rustup targets *-unknown-linux-musl, cargo-zigbuild, zig (pip install ziglang).
#   BASE=https://example.org/chain scripts/make-release.sh   → dist/ (upload its contents to $BASE)
set -euo pipefail
cd "$(dirname "$0")/.."
VER=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
NET=${NET:-rj-testnet-3}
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
# Windows (x86_64; ARM64 Windows runs it through its x64 emulation)
T=x86_64-pc-windows-gnu
nice cargo zigbuild --release --locked --target $T --bin rj-chain --bin rj-cli
D=$(mktemp -d); cp target/$T/release/rj-chain.exe target/$T/release/rj-cli.exe "$D/"
touch -d '2026-01-01' "$D"/*.exe
(cd "$D" && zip -q -X -D "$OLDPWD/dist/rj-chain-$VER-x86_64-windows.zip" rj-chain.exe rj-cli.exe)
rm -rf "$D"
SHA[win64]=$(sha256sum dist/rj-chain-$VER-x86_64-windows.zip | cut -d' ' -f1)
cp networks/$NET/genesis.json networks/$NET/peers.txt dist/$NET/
GH=$(cat networks/$NET/genesis.hash | tr -d '[:space:]')
# macOS builds come from CI (GitHub Actions, macOS runner): put rj-chain-$VER-{x86_64,aarch64}-macos.tar.gz into
# release-extra/ before running this script; without them the installer says "no macOS build yet".
# MACVER=0.7.2 instead ships the macOS builds of that older release (same network) when CI cannot build macOS.
MACVER=${MACVER:-$VER}
for A in x86_64 aarch64; do
  f=release-extra/rj-chain-$MACVER-$A-macos.tar.gz
  if [ -f "$f" ]; then cp "$f" dist/; SHA[mac_$A]=$(sha256sum "$f" | cut -d' ' -f1); else SHA[mac_$A]=""; fi
done
[ "$MACVER" = "$VER" ] || { [ -n "${SHA[mac_x86_64]}" ] && [ -n "${SHA[mac_aarch64]}" ]; } || { echo "MACVER=$MACVER: release-extra/ has no macOS build of $MACVER" >&2; exit 1; }
MACSET=""; [ "$MACVER" = "$VER" ] || MACSET=$MACVER
sed -e "s|@BASE@|$BASE|g" -e "s/@GENESIS_HASH@/$GH/" -e "s/@SHA_X86_64@/${SHA[x86_64]}/" -e "s/@SHA_AARCH64@/${SHA[aarch64]}/" \
    -e "s/@SHA_X86_64_MACOS@/${SHA[mac_x86_64]}/" -e "s/@SHA_AARCH64_MACOS@/${SHA[mac_aarch64]}/" \
    -e "s/^VERSION=\".*\"/VERSION=\"$VER\"/" -e "s/^NETWORK=\".*\"/NETWORK=\"$NET\"/" -e "s/^MACOS_VERSION=\".*\"/MACOS_VERSION=\"$MACSET\"/" scripts/install.sh > dist/install.sh
sed -e "s|@BASE@|$BASE|g" -e "s/@GENESIS_HASH@/$GH/" -e "s/@SHA_WIN64@/${SHA[win64]}/" \
    -e "s/^\$Version     = \".*\"/\$Version     = \"$VER\"/" -e "s/^\$Network     = \".*\"/\$Network     = \"$NET\"/" \
    -e "s/(rj-testnet-[0-9]*)/($NET)/" scripts/install.ps1 > dist/install.ps1
grep -q "^\$Network     = \"$NET\"" dist/install.ps1 || { echo "install.ps1: network not set to $NET" >&2; exit 1; }
grep -q "^NETWORK=\"$NET\"" dist/install.sh || { echo "install.sh: network not set to $NET" >&2; exit 1; }
grep -q "^MACOS_VERSION=\"$MACSET\"" dist/install.sh || { echo "install.sh: MACOS_VERSION not set" >&2; exit 1; }
chmod 644 dist/install.sh dist/install.ps1
(cd dist && sha256sum install.sh install.ps1 rj-chain-*.tar.gz rj-chain-*.zip > SHA256SUMS)
echo "dist/ ready (v$VER) for $BASE:"; ls -la dist dist/$NET
