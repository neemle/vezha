#!/bin/bash
# compile rounds: check, name the words from the errors, add them, repeat
: > /out/words2.txt
for r in 1 2 3 4 5 6 7 8; do
  find /wt/rust-backend -name '*.rs' -exec touch {} +
  cd /wt/rust-backend
  cargo check -p vezha-backend --all-targets --locked --offline --message-format=short > /out/s2r$r.log 2>&1
  rc=$?
  echo "round $r exit=$rc errors=$(grep -c 'error' /out/s2r$r.log) warnings=$(grep -c 'warning' /out/s2r$r.log)" >> /out/words2.txt
  if [ $rc -eq 0 ]; then break; fi
  python3 /s/d8loop.py /out/s2r$r.log agent_hub.rs runtime_state.rs >> /out/words2.txt 2>&1
done
echo done >> /out/words2.txt
