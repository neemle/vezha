#!/bin/bash
# sorted test lists of main (bd3142a8, /t/before laid in /bt) and the tip (/fin2), the release build of the tip
export CARGO_HOME=/cargo-home LC_ALL=C CARGO_TARGET_DIR=/target/r8g1k-np CARGO_NET_OFFLINE=true
L=/out/lanec.txt
: > $L
mkdir -p /bt_x && cd /bt_x && tar xf /out/before.tar && mv /bt_x/before /bt
find /bt -name '*.rs' -exec touch {} +
lists() { # tree tag
  cd $1/rust-backend
  cargo test --workspace --locked --offline -- --list 2>/dev/null | grep ': test$' | sort > /out/list-$2-plain.txt
  cargo test --workspace --locked --offline -- --list --ignored 2>/dev/null | grep ': test$' | sort > /out/list-$2-ignored.txt
  echo "$2: plain-list $(wc -l < /out/list-$2-plain.txt) ignored-list $(wc -l < /out/list-$2-ignored.txt)" >> $L
}
lists /bt main
lists /fin2 tip
comm -23 /out/list-main-plain.txt /out/list-tip-plain.txt > /out/list-only-main.txt
comm -13 /out/list-main-plain.txt /out/list-tip-plain.txt > /out/list-only-tip.txt
echo "only in main: $(wc -l < /out/list-only-main.txt); only in tip: $(wc -l < /out/list-only-tip.txt); ignored lists equal: $(cmp -s /out/list-main-ignored.txt /out/list-tip-ignored.txt && echo yes || echo NO)" >> $L
cd /fin2/rust-backend
s=$(date +%s)
cargo build --release -p vezha-backend --locked --offline > /out/rel-tip.log 2>&1
echo "release tip rc=$? secs=$(( $(date +%s)-s )) warnings=$(grep -c warning /out/rel-tip.log)" >> $L
ls -l /target/r8g1k-np/release/vezha-backend >> $L
echo LANECDONE >> $L
