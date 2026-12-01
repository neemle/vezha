#!/bin/bash
# sorted `cargo test --workspace -- --list` (plain and --ignored) of main and of the final tree, and their difference
export CARGO_TARGET_DIR=/target/r8f1aq/full CARGO_HOME=/cargo-home CARGO_NET_OFFLINE=true LC_ALL=C
L=/out/lists.sum
: > $L
mkdir -p /target/r8f1aq/main-src
tar -xf /arc/ad65fc8c.tar -C /target/r8f1aq/main-src
find /target/r8f1aq/main-src -name '*.rs' -exec touch {} +
lists() { # tree tag
  cd $1/rust-backend
  cargo test --workspace --locked --offline -- --list 2>/dev/null | grep ': test$' | sort > /out/list-$2-plain.txt
  cargo test --workspace --locked --offline -- --list --ignored 2>/dev/null | grep ': test$' | sort > /out/list-$2-ignored.txt
  echo "$2: plain-list $(wc -l < /out/list-$2-plain.txt) ignored-list $(wc -l < /out/list-$2-ignored.txt)" >> $L
}
lists /target/r8f1aq/main-src main
lists /target/r8f1aq/fin tip
comm -23 /out/list-main-plain.txt /out/list-tip-plain.txt > /out/list-only-main.txt
comm -13 /out/list-main-plain.txt /out/list-tip-plain.txt > /out/list-only-tip.txt
echo "only in main: $(wc -l < /out/list-only-main.txt); only in tip: $(wc -l < /out/list-only-tip.txt); ignored lists equal: $(cmp -s /out/list-main-ignored.txt /out/list-tip-ignored.txt && echo yes || echo NO)" >> $L
echo LISTSDONE >> $L
