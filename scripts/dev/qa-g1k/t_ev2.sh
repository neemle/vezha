#!/bin/bash
export CARGO_TARGET_DIR=/target/r8g1kq CARGO_HOME=/cargo-home CARGO_NET_OFFLINE=true
cp /s/mine/pool_cooldown_tests.rs /w/q/rust-backend/crates/vezha-backend/src/grpc_modes/pool_cooldown_tests.rs
cd /w/q/rust-backend
cargo test -p vezha-backend --bin vezha-backend --locked --offline -- qa_g1k_ > /out/ev.log 2>&1
echo "rc=$?" >> /out/ev.log
