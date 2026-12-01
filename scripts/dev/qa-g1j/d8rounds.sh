#!/bin/bash
# d8 trial rounds: check, name the words from the errors, add them, repeat (the round-1 log is /out/d8-r1.log)
export CARGO_TARGET_DIR=/target/r8g1jq CARGO_HOME=/cargo-home
: > /out/d8-words.txt
python3 /s/d8loop.py /out/d8-r1.log >> /out/d8-words.txt 2>&1
for r in 2 3 4 5 6 7 8; do
  find /t/d8/rust-backend -name '*.rs' -exec touch {} +
  cd /t/d8/rust-backend
  cargo check -p vezha-backend --all-targets --locked --offline --message-format=short > /out/d8-r$r.log 2>&1
  rc=$?
  echo "round $r exit=$rc errors=$(grep -c 'error' /out/d8-r$r.log) warnings=$(grep -c 'warning' /out/d8-r$r.log)" >> /out/d8-words.txt
  if [ $rc -eq 0 ]; then break; fi
  python3 /s/d8loop.py /out/d8-r$r.log >> /out/d8-words.txt 2>&1
done
echo done >> /out/d8-words.txt
