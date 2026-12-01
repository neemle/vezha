#!/bin/bash
export CARGO_TARGET_DIR=/target/r8g1kq-p CARGO_HOME=/cargo-home CARGO_NET_OFFLINE=true
export VEZHA_TEST_DATABASE_URL=postgres://postgres@r8g1kq-pg:5432/postgres VEZHA_TEST_DATABASE_ALLOW_REMOTE=1
cp /s/mine/mint_token_tests.rs /w/p/rust-backend/crates/vezha-backend/src/grpc_modes/mint_token_tests.rs
touch /w/p/rust-backend/crates/vezha-backend/src/grpc_modes/mint_token_tests.rs
cd /w/p/rust-backend
cargo test -p vezha-backend --bin vezha-backend --locked --offline -- qa_g1k_ > /out/n07.log 2>&1
echo "plain rc=$?" >> /out/n07.log
cargo test -p vezha-backend --bin vezha-backend --locked --offline -- --ignored qa_g1k_ >> /out/n07.log 2>&1
echo "db rc=$?" >> /out/n07.log
