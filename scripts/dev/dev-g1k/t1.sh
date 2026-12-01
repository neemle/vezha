#!/bin/bash
# usage: t1.sh LOG FILTERS...  : bin crate tests with filters (plain, no db env)
cd /wt/rust-backend
find /wt/rust-backend -name '*.rs' -exec touch {} +
log=$1; shift
cargo test -p vezha-backend --bin vezha-backend --locked --offline --no-fail-fast -- "$@" > /out/$log.log 2>&1
echo "rc=$?" >> /out/$log.log
tail -30 /out/$log.log | grep -E "test result|rc=|FAILED|failed"
