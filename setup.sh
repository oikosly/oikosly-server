#!/usr/bin/env bash
# Oikosly: set up your family's own hub server (Mac and Linux).
# Run in Terminal:   curl -fsSL https://oikosly.com/own/setup.sh | bash
# It downloads the server files from https://github.com/oikosly/oikosly-server into ~/oikosly-hub
# and runs setup.mjs there, which signs you in to Cloudflare and puts your server live.
set -euo pipefail

DIR="$HOME/oikosly-hub"
SRC="https://github.com/oikosly/oikosly-server/archive/refs/heads/main.tar.gz"

if ! command -v node >/dev/null 2>&1; then
  echo "Oikosly's setup needs Node.js first."
  echo "Install the LTS version from https://nodejs.org, then run this again."
  exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
echo "Downloading the Oikosly server files..."
curl -fsSL "$SRC" | tar -xz -C "$TMP"
mkdir -p "$DIR"
cp -R "$TMP/oikosly-server-main/." "$DIR/"
cd "$DIR"
if [ -r /dev/tty ]; then node setup.mjs < /dev/tty; else node setup.mjs; fi
