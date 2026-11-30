#!/bin/bash
# lane C (work container): sorted test lists of main (d9c7eb10) and the tip, then the release builds of both and the size analysis
export CARGO_HOME=/cargo-home LC_ALL=C
L=/out/lanec.txt
: > $L
lists() { # tree tag
  export CARGO_TARGET_DIR=/target/r8g1jq
  find $1/rust-backend -name '*.rs' -exec touch {} +
  cd $1/rust-backend
  cargo test --workspace --locked --offline -- --list 2>/dev/null | grep ': test$' | sort > /out/list-$2-plain.txt
  cargo test --workspace --locked --offline -- --list --ignored 2>/dev/null | grep ': test$' | sort > /out/list-$2-ignored.txt
  echo "$2: plain-list $(wc -l < /out/list-$2-plain.txt) ignored-list $(wc -l < /out/list-$2-ignored.txt)" >> $L
}
lists /t/main2 main
lists /t/fin tip
comm -23 /out/list-main-plain.txt /out/list-tip-plain.txt > /out/list-only-main.txt
comm -13 /out/list-main-plain.txt /out/list-tip-plain.txt > /out/list-only-tip.txt
echo "only in main: $(wc -l < /out/list-only-main.txt); only in tip: $(wc -l < /out/list-only-tip.txt); ignored lists equal: $(cmp -s /out/list-main-ignored.txt /out/list-tip-ignored.txt && echo yes || echo NO)" >> $L
for v in main2 fin; do
  export CARGO_TARGET_DIR=/target/r8g1jq-rel
  find /t/$v/rust-backend -name '*.rs' -exec touch {} +
  cd /t/$v/rust-backend
  s=$(date +%s)
  cargo build --release -p vezha-backend --locked --offline > /out/rel-$v.log 2>&1
  echo "release $v rc=$? secs=$(( $(date +%s)-s )) warnings=$(grep -c warning /out/rel-$v.log)" >> $L
  cp /target/r8g1jq-rel/release/vezha-backend /out/vezha-backend-$v
  ls -l /out/vezha-backend-$v >> $L
done
echo LANECDONE >> $L
