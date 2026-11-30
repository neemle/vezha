#!/bin/bash
export CARGO_TARGET_DIR=/target/r8g1jq CARGO_HOME=/cargo-home
for r in 7 8 9 10; do
  find /t/d8/rust-backend -name '*.rs' -exec touch {} +
  cd /t/d8/rust-backend
  cargo check -p vezha-backend --all-targets --locked --offline --message-format=short > /out/d8-r$r.log 2>&1
  rc=$?
  echo "round $r exit=$rc errors=$(grep -c 'error' /out/d8-r$r.log) warnings=$(grep -c 'warning' /out/d8-r$r.log)" >> /out/d8-words.txt
  if [ $rc -eq 0 ]; then break; fi
  python3 /s/d8loop.py /out/d8-r$r.log >> /out/d8-words.txt 2>&1
done
echo done2 >> /out/d8-words.txt
