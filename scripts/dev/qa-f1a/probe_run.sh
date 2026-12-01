#!/bin/bash
# probe_run.sh : run the four probe compiles (main/tip x prod/test) and read them
export CARGO_TARGET_DIR=/target/r8f1aq CARGO_HOME=/cargo-home CARGO_NET_OFFLINE=true
for t in main tip; do
  cd /t/$t/rust-backend
  cargo check -p vezha-backend --bin vezha-backend --locked --offline --message-format=json > /out/probe-$t-prod.json 2> /out/probe-$t-prod.err
  echo "$t prod rc=$?"
  cargo check -p vezha-backend --tests --locked --offline --message-format=json > /out/probe-$t-test.json 2> /out/probe-$t-test.err
  echo "$t test rc=$?"
  for c in prod test; do
    python3 /tools/probe_read.py /out/names.txt /out/probe-$t-$c.json /out/probe-$t-$c.tsv
  done
done
echo PROBE_DONE
