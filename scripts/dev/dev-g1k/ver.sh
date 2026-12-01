#!/bin/bash
# item verifier and fmt on the worktree vs the before tree
S=rust-backend/crates/vezha-backend/src
cd /wt
python3 scripts/dev/move-region.py verify --before /t/before/$S --after /wt/$S --loose 2>&1 | tail -5
echo "--- verify-methods whole tree"
python3 scripts/dev/move-region.py verify-methods --before /t/before/$S --after /wt/$S --ignore-order --allow-visibility --loose --skip-unreadable 2>&1 | tail -4
echo "--- fmt"
cd /wt/rust-backend && cargo fmt --all --check > /out/fmt.log 2>&1; echo "fmt rc=$?"; head -20 /out/fmt.log
