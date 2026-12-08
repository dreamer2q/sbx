"""Shared pf checks for the macOS browser sandboxes (root only). Installed as /usr/local/sbx/sbxpf.py.

The sandbox rules live in /etc/pf.anchors/sbx-browser and are loaded into anchor
com.apple/sbx-browser, which the stock /etc/pf.conf already evaluates (anchor "com.apple/*").
A browser sandbox with group GID is protected only if ALL of these hold:
  * pf is enabled
  * the main ruleset contains anchor "com.apple/*"
  * the sbx anchor blocks tcp and udp for that GID
"""
import re
import subprocess

ANCHOR = "com.apple/sbx-browser"
RULES = "/etc/pf.anchors/sbx-browser"
PFCTL = "/sbin/pfctl"


def _pf(*args):
    r = subprocess.run([PFCTL, *args], capture_output=True, text=True)
    return r.returncode, r.stdout


def enabled():
    return "Status: Enabled" in _pf("-s", "info")[1]


def main_has_anchor():
    return 'anchor "com.apple/*"' in _pf("-s", "rules")[1]


def anchor_rules():
    return _pf("-a", ANCHOR, "-s", "rules")[1]


def file_gids():
    """GIDs the rules file is meant to protect (from its block rules / browsers macro)."""
    txt = open(RULES).read()
    names = set()
    m = re.search(r'^browsers\s*=\s*"\{([^}]*)\}"', txt, re.M)
    if m:
        names |= set(m.group(1).replace(",", " ").split())
    gids = set()
    for n in names:
        if n.isdigit():
            gids.add(int(n))
        else:
            out = subprocess.run(["/usr/bin/dscl", ".", "-read", f"/Groups/{n}", "PrimaryGroupID"],
                                 capture_output=True, text=True).stdout
            mm = re.search(r"PrimaryGroupID:\s*(\d+)", out)
            if mm:
                gids.add(int(mm.group(1)))
    return gids


def gid_protected(gid, rules=None):
    rules = anchor_rules() if rules is None else rules
    tcp = re.search(rf"^block drop out .*quick proto tcp all group = {gid}$", rules, re.M)
    udp = re.search(rf"^block drop out .*quick proto udp all group = {gid}$", rules, re.M)
    return bool(tcp and udp)


def check(gid):
    """Return None if GID is protected, else a reason string."""
    if not enabled():
        return "pf is disabled"
    if not main_has_anchor():
        return 'main ruleset lacks anchor "com.apple/*"'
    if not gid_protected(gid):
        return f"no sandbox block rules for gid {gid} in anchor {ANCHOR}"
    return None
