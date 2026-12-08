#!/bin/bash
# Refuse to commit / deploy if the tree contains anything site-specific or secret.
# Site-specific words live in .sbx-private (gitignored, one regex per line), e.g. your domain or LAN prefix.
set -uo pipefail
cd "$(dirname "$0")/.."
pat='BEGIN [A-Z ]*PRIVATE KEY|gho_[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|"secret": *"[0-9a-f]{16,}"|GATE_KEY=[0-9a-f]{16,}'
if [[ -f .sbx-private ]]; then
  while IFS= read -r l; do [[ -n "$l" && "$l" != \#* ]] && pat="$pat|$l"; done < .sbx-private
fi
files=$(git ls-files -co --exclude-standard 2>/dev/null || find . -type f -not -path './.git/*')
hits=$(echo "$files" | grep -v '^scripts/check-secrets.sh$' | xargs grep -nIE "$pat" 2>/dev/null)
if [[ -n "$hits" ]]; then
  echo "check-secrets: site-specific or secret content found:"; echo "$hits"; exit 1
fi
echo "check-secrets: clean"
