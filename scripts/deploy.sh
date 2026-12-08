#!/bin/bash
# Push this checkout to a sandbox host over ssh and install it there.
#   scripts/deploy.sh HOST [--mac]      (--mac also runs `sudo macos/install.sh`, asks for the sudo password)
# The checkout lands in $SBX_ROOT/src on the host; site config stays in $SBX_ROOT/manager/.env and
# /usr/local/sbx/etc/sbx.conf, which this never touches.
set -euo pipefail
HOST="${1:?usage: deploy.sh HOST [--mac]}"
SRC="$(cd "$(dirname "$0")/.." && pwd)"
"$SRC/scripts/check-secrets.sh"
ROOT="$(ssh "$HOST" 'sed -n "s/^SBX_ROOT=//p" ~/browser-sandbox/manager/.env 2>/dev/null')"
ROOT="${ROOT:-browser-sandbox}"   # relative = the remote user's home
rsync -a --delete --exclude .git --exclude __pycache__ "$SRC/" "$HOST:$ROOT/src/"
ssh "$HOST" "$ROOT/src/scripts/install-host.sh"
if [[ "${2:-}" == "--mac" ]]; then
  ssh -t "$HOST" "sudo $ROOT/src/macos/install.sh"
fi
