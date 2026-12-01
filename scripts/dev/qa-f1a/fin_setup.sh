#!/bin/bash
# fin_setup.sh ARCHIVE DIR : lay out a tree, touch every .rs, make it a throw-away repository (backend-tests.sh diffs snapshots)
set -e
mkdir -p "$2"
tar -xf "/arc/$1.tar" -C "$2"
find "$2" -name '*.rs' -exec touch {} +
cd "$2"
git init -q .
git add -A >/dev/null 2>&1
git -c user.name=qa -c user.email=qa@example.invalid commit -q -m fin >/dev/null 2>&1
echo "repo ok: $(git rev-parse --short HEAD)"
echo "net: $(tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' ' | tr '\n' ' ')  VEZHA_TEST vars: $(env | grep -c '^VEZHA_TEST')"
