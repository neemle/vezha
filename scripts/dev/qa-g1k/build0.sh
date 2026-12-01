#!/bin/bash
mkdir -p /w && cp -a /t/m /w/p && cd /w/p && find . -name '*.rs' -exec touch {} +
cd /w/p/rust-backend
s=$(date +%s)
cargo test -p vezha-backend --bin vezha-backend --locked --offline --no-run > /out/build0.log 2>&1
echo "rc=$? secs=$(( $(date +%s)-s ))" >> /out/build0.log
tail -5 /out/build0.log
