#!/usr/bin/env bash
set -euo pipefail
# Fail if any credentials, private keys, or em dashes appear in tracked files.
PATTERNS=(
  'rk_live_[A-Za-z0-9]{16,}'
  'sk_live_[A-Za-z0-9]{16,}'
  'ghp_[A-Za-z0-9_]{20,}'
  'github_pat_[A-Za-z0-9_]{20,}'
  'AIza[0-9A-Za-z_-]{30,}'
  'AKIA[0-9A-Z]{16}'
  'AGE-SECRET-KEY-1[A-Z0-9]{20,}'
  '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----'
)

FAILED=0
for pat in "${PATTERNS[@]}"; do
  if grep -rnE --exclude-dir=.git --exclude-dir=node_modules --exclude=leak-check.sh --exclude="*.test.ts" -- "$pat" .; then
    echo "LEAK CHECK FAILED on pattern: $pat" >&2
    FAILED=1
  fi
done

if grep -rn --exclude-dir=.git --exclude-dir=node_modules $'\xe2\x80\x94' .; then
  echo "STYLE CHECK FAILED: em dash found" >&2
  FAILED=1
fi

exit $FAILED
