#!/bin/bash
# the tree of git merge-tree of the tip with the O1b QA tip (conflict markers in three non-source files only): cargo check of the whole workspace
export CARGO_TARGET_DIR=/target/r8g1hq CARGO_HOME=/cargo-home
mkdir -p /t/o1bm
tar -xf /job/o1bmerge.tar -C /t/o1bm
find /t/o1bm/rust-backend -name '*.rs' -exec touch {} +
echo "files with markers:"
grep -rlE '^(<<<<<<<|>>>>>>>)' /t/o1bm --include=* 2>/dev/null | sed 's#/t/o1bm/##' | head
echo "markers in .rs files: $(grep -rlE '^(<<<<<<<|>>>>>>>)' /t/o1bm/rust-backend --include=*.rs 2>/dev/null | wc -l)"
cd /t/o1bm/rust-backend
s=$(date +%s)
cargo check --workspace --all-targets --locked --offline --message-format=short > /w/o1bm-check.log 2>&1
echo "cargo check --workspace --all-targets --locked on the merged tree: exit $? in $(( $(date +%s) - s )) s, warning lines: $(grep -c 'warning' /w/o1bm-check.log), error lines: $(grep -c 'error' /w/o1bm-check.log)"
