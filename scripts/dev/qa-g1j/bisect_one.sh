#!/bin/bash
# bisect_one.sh TAG : cargo check --all-targets of /t/bis, the arch gate (no refresh), the root line count
export CARGO_HOME=/cargo-home
S=rust-backend/crates/vezha-backend/src
find /t/bis/rust-backend -name '*.rs' -exec touch {} +
cd /t/bis/rust-backend
export CARGO_TARGET_DIR=/target/r8g1jq
s=$(date +%s)
cargo check --workspace --all-targets --locked --offline --message-format=short > /out/bis-$1.log 2>&1
rc=$?
e=$(date +%s)
echo "$1 check exit=$rc warnings=$(grep -c 'warning' /out/bis-$1.log) errors=$(grep -c 'error' /out/bis-$1.log) secs=$((e-s)) root_lines=$(grep -c '' /t/bis/$S/grpc_modes.rs)" >> /out/bis-summary.log
cd /t/bis
export CARGO_TARGET_DIR=/target/r8g1jq-gates
bash scripts/ci/arch-gate.sh > /out/bis-arch-$1.log 2>&1
echo "$1 arch exit=$? $(grep -E '^ratchet' /out/bis-arch-$1.log | head -1)" >> /out/bis-summary.log
