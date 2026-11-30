#!/bin/bash
# usage: chk.sh TREE LOG
export CARGO_TARGET_DIR=/target/r8g1hq CARGO_HOME=/cargo-home
cd $1/rust-backend
cargo check -p vezha-backend --tests --locked --offline --message-format=short > $2 2>&1
echo "exit $?" >> $2
