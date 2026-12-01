#!/bin/bash
# usage: chk.sh LOGNAME  (check the bin crate, all targets, short messages)
cd /wt/rust-backend
find /wt/rust-backend -name '*.rs' -exec touch {} +
cargo check -p vezha-backend --all-targets --locked --offline --message-format=short > /out/$1.log 2>&1
echo "exit=$? errors=$(grep -c 'error' /out/$1.log) warnings=$(grep -c 'warning' /out/$1.log)"
grep -E "error" /out/$1.log | sed -E 's/.*(error(\[E[0-9]+\])?: .*)/\1/' | sort | uniq -c | sort -rn | head -30
