#!/bin/bash
# like fin_repo.sh but WITHOUT touching the sources (the tree is already built)
d=${1:-/fin}
cd $d
git init -q .
git add -A >/dev/null 2>&1
git -c user.name=qa -c user.email=qa@example.invalid commit -q -m fin >/dev/null 2>&1
echo "repo ok: $(git rev-parse --short HEAD)"
