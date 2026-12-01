#!/bin/bash
# the release binaries of main (ad65fc8c) and of the final tip, built the SAME way: one source path, one target directory, in turn
export CARGO_TARGET_DIR=/target/r8f1aq/rel CARGO_HOME=/cargo-home CARGO_NET_OFFLINE=true
L=/out/rel.sum
: > $L
P=/target/r8f1aq/rel-src
mkdir -p /target/r8f1aq/relout
build() { # archive tag
  mkdir -p $P
  tar -xf /arc/$1.tar -C $P
  find $P -name '*.rs' -exec touch {} +
  cd $P/rust-backend
  s=$(date +%s)
  cargo build --release -p vezha-backend --locked --offline > /out/rel-$2.log 2>&1
  echo "release $2 rc=$? secs=$(( $(date +%s)-s )) warning-lines=$(grep -c '^warning' /out/rel-$2.log)" >> $L
  cp $CARGO_TARGET_DIR/release/vezha-backend /target/r8f1aq/relout/$2.bin
  ls -l /target/r8f1aq/relout/$2.bin >> $L
  sha256sum /target/r8f1aq/relout/$2.bin >> $L
}
build ad65fc8c main
mv $P /target/r8f1aq/rel-src-main
build final tip
cd /target/r8f1aq/relout
if cmp -s main.bin tip.bin; then echo "cmp: IDENTICAL (byte for byte)" >> $L; else echo "cmp: DIFFERENT" >> $L; fi
strings -a main.bin | sort > main.strings
strings -a tip.bin | sort > tip.strings
echo "strings: main $(wc -l < main.strings) lines, tip $(wc -l < tip.strings) lines, diff lines: $(diff main.strings tip.strings | wc -l)" >> $L
size -A main.bin > main.size 2>/dev/null; size -A tip.bin > tip.size 2>/dev/null
echo "section sizes (size -A) diff lines: $(diff main.size tip.size | wc -l)" >> $L
echo RELDONE >> $L
