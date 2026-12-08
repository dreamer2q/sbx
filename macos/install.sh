#!/bin/bash
# macOS host side of sbx: native-Chrome sandboxes (pf isolation, sing-box, virtual displays, VNC).
#
#   sudo macos/install.sh            # install / update helpers, pf rules, daemons (idempotent)
#   macos/install.sh --build         # as the desktop user: build sbx-vdisplay, macVNC (patched), noVNC, websockify
#
# Reads /usr/local/sbx/etc/sbx.conf (copy macos/sbx.conf.example there first).
# Needs: Homebrew (cmake, libvncserver), Google Chrome, a sing-box binary at /usr/local/sbx/sing-box.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CONF=/usr/local/sbx/etc/sbx.conf
SBX=/usr/local/sbx

jget() { /usr/bin/python3 -I -c "import json,sys; print(json.load(open('$CONF')).get(sys.argv[1], sys.argv[2]))" "$1" "${2:-}"; }

if [[ "${1:-}" == "--build" ]]; then
  [[ $EUID -ne 0 ]] || { echo "run --build as the desktop user, not root"; exit 1; }
  ROOT="$(jget root "$HOME/browser-sandbox")"; M="$ROOT/mac"
  mkdir -p "$M/bin" "$M/src" "$M/run"
  clang -fobjc-arc -O2 -framework Foundation -framework CoreGraphics -framework AppKit \
        "$HERE/vdisplay/sbx-vdisplay.m" -o "$M/bin/sbx-vdisplay"
  [[ -d "$M/src/noVNC" ]] || git clone -q --depth 1 https://github.com/novnc/noVNC.git "$M/src/noVNC"
  [[ -x "$M/venv/bin/websockify" ]] || { python3 -m venv "$M/venv" && "$M/venv/bin/pip" -q install websockify; }
  if [[ ! -d "$M/src/macVNC" ]]; then
    git clone -q https://github.com/LibVNC/macVNC.git "$M/src/macVNC"
    git -C "$M/src/macVNC" checkout -q 6c45640168dd170120d96661b3b711d283257166
    git -C "$M/src/macVNC" apply "$HERE/macvnc/macvnc-sbx.diff"
  fi
  mkdir -p "$M/src/macVNC/build"
  (cd "$M/src/macVNC/build" && cmake .. -DCMAKE_PREFIX_PATH=/opt/homebrew -DCMAKE_BUILD_TYPE=Release >/dev/null && cmake --build . >/dev/null)
  echo "built: $M/bin/sbx-vdisplay, $M/src/macVNC/build/macVNC.app"
  echo "next: sign it with a stable identity (see macos/macvnc/README.md), copy to /Applications/macVNC.app,"
  echo "      then grant Screen Recording + Accessibility to /Applications/macVNC.app once."
  exit 0
fi

[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }
[[ -f $CONF ]] || { echo "missing $CONF (see macos/sbx.conf.example)"; exit 1; }
GW_HOST="$(jget gw_host)"; GW_PORT="$(jget gw_port 17890)"; DUSER="$(jget user)"
[[ -n "$GW_HOST" && -n "$DUSER" ]] || { echo "sbx.conf needs user and gw_host"; exit 1; }
id "$DUSER" >/dev/null

install -d -m 755 $SBX $SBX/disabled
install -d -m 711 $SBX/etc   # sbxgw must reach its own mac-<n>.json (0400); macd_token stays 0600
for f in sbx-macd sbx-runas sbx-pf-guard; do install -m 755 "$HERE/bin/$f" $SBX/$f; done
install -m 644 "$HERE/bin/sbxpf.py" $SBX/sbxpf.py
# window watchdog helper (sbx-macd reopens a Chrome window when a sandbox has none)
tmpw="$(mktemp -d)"
clang -O2 -framework CoreGraphics -framework CoreFoundation "$HERE/wincount/sbx-wincount.c" -o "$tmpw/sbx-wincount"
install -m 755 "$tmpw/sbx-wincount" $SBX/sbx-wincount; rm -rf "$tmpw"
[[ -f $SBX/etc/macd_token ]] || { openssl rand -hex 24 > $SBX/etc/macd_token; chmod 600 $SBX/etc/macd_token; }
[[ -x $SBX/sing-box ]] || echo "WARN: put a sing-box binary at $SBX/sing-box"

# service account for sing-box (only it may reach the Clash gateway)
if ! id sbxgw >/dev/null 2>&1; then
  uid=611; while dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx $uid; do uid=$((uid+1)); done
  dscl . -create /Users/sbxgw; dscl . -create /Users/sbxgw UniqueID $uid
  dscl . -create /Users/sbxgw PrimaryGroupID 20; dscl . -create /Users/sbxgw UserShell /usr/bin/false
  dscl . -create /Users/sbxgw NFSHomeDirectory /var/empty; dscl . -create /Users/sbxgw IsHidden 1
fi
# one group per slot; pf matches browser sockets by group
for k in 1 2 3; do
  dscl . -read /Groups/sbxg$k >/dev/null 2>&1 || {
    dscl . -create /Groups/sbxg$k; dscl . -create /Groups/sbxg$k PrimaryGroupID $((720+k)); }
done

sed -e "s/__GW_HOST__/$GW_HOST/" -e "s/__GW_PORT__/$GW_PORT/" "$HERE/pf/sbx-browser.in" > /etc/pf.anchors/sbx-browser
grep -q 'anchor "com.apple/\*"' /etc/pf.conf || { echo "/etc/pf.conf lacks anchor \"com.apple/*\"; refusing"; exit 1; }
pfctl -a com.apple/sbx-browser -f /etc/pf.anchors/sbx-browser
pfctl -E 2>/dev/null || true

# Chrome policy: never share location (sites get "denied", not the host's real location)
install -d "/Library/Managed Preferences"
install -m 644 "$HERE/policy/com.google.Chrome.plist" "/Library/Managed Preferences/com.google.Chrome.plist"

for d in local.sbx-pf local.sbx-macd; do
  install -m 644 "$HERE/launchd/$d.plist" /Library/LaunchDaemons/$d.plist
  launchctl bootout system/$d 2>/dev/null || true
  for _ in $(seq 40); do launchctl print system/$d >/dev/null 2>&1 || break; sleep 0.25; done   # bootout is async
  for _ in 1 2 3 4 5; do launchctl bootstrap system /Library/LaunchDaemons/$d.plist && break; sleep 1; done
  launchctl print system/$d >/dev/null || { echo "failed to load $d"; exit 1; }
done

# the manager container reads the macd token from the sandbox root
ROOT="$(jget root "$(dscl . -read /Users/$DUSER NFSHomeDirectory | awk '{print $2}')/browser-sandbox")"
install -d -o "$DUSER" -m 700 "$ROOT/secrets" "$ROOT/mac"
install -o "$DUSER" -m 600 $SBX/etc/macd_token "$ROOT/secrets/macd_token"
[[ -f "$ROOT/mac/sandboxes.json" ]] || { echo "[]" > "$ROOT/mac/sandboxes.json"; chown "$DUSER" "$ROOT/mac/sandboxes.json"; }
echo "ok. Keep the display awake (sudo pmset -a displaysleep 0) — a locked screen captures black."
