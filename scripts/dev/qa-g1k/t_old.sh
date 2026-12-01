#!/bin/bash
# the QA tests of this review on the OLD code (main bd3142a8): they must pass there, so they pin the old behaviour
export CARGO_TARGET_DIR=/target/r8g1kq CARGO_HOME=/cargo-home CARGO_NET_OFFLINE=true
export VEZHA_TEST_DATABASE_URL=postgres://postgres@r8g1kq-pg:5432/postgres VEZHA_TEST_DATABASE_ALLOW_REMOTE=1
mkdir -p /w && cp -a /t/before /w/old
D=/w/old/rust-backend/crates/vezha-backend/src/grpc_modes
cp /s/mine/mint_token_tests.rs $D/mint_token_tests.rs
cp /s/mine/pool_cooldown_tests.rs $D/pool_cooldown_tests.rs
find /w/old/rust-backend -name '*.rs' -exec touch {} +
cd /w/old/rust-backend
cargo test -p vezha-backend --bin vezha-backend --locked --offline -- qa_g1k_ > /out/old.log 2>&1
echo "plain rc=$?" >> /out/old.log
cargo test -p vezha-backend --bin vezha-backend --locked --offline -- --ignored qa_g1k_ >> /out/old.log 2>&1
echo "db rc=$?" >> /out/old.log
