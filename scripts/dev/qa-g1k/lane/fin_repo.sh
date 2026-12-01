#!/bin/bash
# make /fin (or $1) a throw-away repository (backend-tests.sh checks snapshot drift with a diff) and touch every .rs
d=${1:-/fin}
cd $d
find $d -name '*.rs' -exec touch {} +
git init -q .
git add -A >/dev/null 2>&1
git -c user.name=qa -c user.email=qa@example.invalid commit -q -m fin >/dev/null 2>&1
echo "repo ok: $(git rev-parse --short HEAD)"
