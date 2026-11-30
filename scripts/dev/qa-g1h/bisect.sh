#!/bin/bash
# bisectability: cargo check of the five code commits, one tree, touched after each extract
export CARGO_TARGET_DIR=/target/r8g1hq CARGO_HOME=/cargo-home
mkdir -p /t/bis
for c in 5d17702e 1a867bfd 5119c188 a66ec823 4068a0f3; do
  tar -xf /job/c_$c.tar -C /t/bis
  find /t/bis/rust-backend -name '*.rs' -exec touch {} +
  cd /t/bis/rust-backend
  s=$(date +%s)
  cargo check -p vezha-backend --all-targets --locked --offline --message-format=short > /w/bis-$c.log 2>&1
  rc=$?
  e=$(date +%s)
  echo "$c exit=$rc warnings=$(grep -c 'warning' /w/bis-$c.log) errors=$(grep -c 'error' /w/bis-$c.log) secs=$((e-s)) root_lines=$(wc -l < src/../crates/vezha-backend/src/grpc_modes.rs)" >> /w/bis-summary.log
done
echo done >> /w/bis-summary.log
