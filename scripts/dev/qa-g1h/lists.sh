#!/bin/bash
# the sorted test lists of a tree: lists.sh TREE TAG   (cargo test --workspace -- --list and -- --list --ignored)
export CARGO_TARGET_DIR=/target/r8g1hq CARGO_HOME=/cargo-home LC_ALL=C
cd $1/rust-backend
cargo test --workspace --locked --offline -- --list 2>/dev/null | grep ': test$' | sort > /w/list-$2-plain.txt
cargo test --workspace --locked --offline -- --list --ignored 2>/dev/null | grep ': test$' | sort > /w/list-$2-ignored.txt
echo "$2: plain-list $(wc -l < /w/list-$2-plain.txt) ignored-list $(wc -l < /w/list-$2-ignored.txt)"
