#!/bin/bash
# Install / update the sandbox host (as the desktop user, NOT root) from this checkout:
# manager + gateway (Docker / OrbStack), Linux sandbox templates, maintenance jobs.
# The macOS-native part needs root separately: sudo macos/install.sh
#
#   scripts/install-host.sh [--no-restart]
# Reads SBX_ROOT from $SBX_ROOT or <checkout>/../manager/.env or ~/browser-sandbox/manager/.env.
set -euo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)"
[[ $EUID -ne 0 ]] || { echo "run as the desktop user"; exit 1; }
export PATH="$HOME/.orbstack/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

if [[ -z "${SBX_ROOT:-}" ]]; then
  for e in "$SRC/../manager/.env" "$HOME/browser-sandbox/manager/.env"; do
    [[ -f "$e" ]] && SBX_ROOT="$(sed -n 's/^SBX_ROOT=//p' "$e")" && [[ -n "$SBX_ROOT" ]] && break
  done
fi
: "${SBX_ROOT:?set SBX_ROOT or create manager/.env from manager/.env.example}"
R="$SBX_ROOT"
[[ -f "$R/manager/.env" ]] || { echo "missing $R/manager/.env (see manager/.env.example)"; exit 1; }
for k in SBX_ROOT GATE_KEY SBX_ROUTER SBX_GW_HOST; do
  grep -q "^$k=." "$R/manager/.env" || { echo "$R/manager/.env lacks $k"; exit 1; }
done

mkdir -p "$R"/{manager/app,manager/sandboxes,templates,secrets,archive,exports,maint,mac}
chmod 700 "$R" "$R/secrets"
[[ -f "$R/sandboxes.json" ]] || echo "[]" > "$R/sandboxes.json"
[[ -f "$R/mac/sandboxes.json" ]] || echo "[]" > "$R/mac/sandboxes.json"

changed=0
put() {  # put SRC DST [mode] — copy only when different
  if ! cmp -s "$1" "$2"; then install -m "${3:-644}" "$1" "$2"; echo "  updated ${2#$R/}"; changed=1; fi
}
echo "manager / templates / maintenance -> $R"
for f in Caddyfile compose.yaml; do put "$SRC/manager/$f" "$R/manager/$f"; done
for f in Dockerfile main.py sbxcore.py index.html; do put "$SRC/manager/app/$f" "$R/manager/app/$f"; done
for f in "$SRC"/templates/*; do put "$f" "$R/templates/$(basename "$f")"; done
put "$SRC/maint/sbx-maint.py" "$R/sbx-maint.py" 755

for j in backup patrol update; do
  dst="$HOME/Library/LaunchAgents/local.sbx-$j.plist"
  tmp="$(mktemp)"; sed "s#__SBX_ROOT__#$R#g" "$SRC/maint/launchd/local.sbx-$j.plist.in" > "$tmp"
  if ! cmp -s "$tmp" "$dst"; then
    launchctl bootout "gui/$(id -u)/local.sbx-$j" 2>/dev/null || true
    install -m 644 "$tmp" "$dst"; launchctl bootstrap "gui/$(id -u)" "$dst"; echo "  reloaded local.sbx-$j"
  fi
  rm -f "$tmp"
done

if [[ "${1:-}" != "--no-restart" && $changed == 1 ]]; then
  echo "rebuilding manager"
  (cd "$R/manager" && docker compose up -d --build)
fi
echo "done"
