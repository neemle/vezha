#!/bin/bash
# differential reach probes: the same probe modules compiled against the main tree and against the tip tree (cargo check --tests)
export CARGO_TARGET_DIR=/target/r8g1jq CARGO_HOME=/cargo-home
S=rust-backend/crates/vezha-backend/src
cp /s/probe_cmp.py /w/probe_cmp.py
cp /s/qa_purity.py /w/qa_purity.py
mkdir -p /t/pm /t/pt
cp -a /t/main/. /t/pm/
cp -a /t/tip/. /t/pt/
python3 /w/gen_probes_j.py /t/tip/$S /t/pm/$S /w/probe-manifest-m.json
python3 /w/gen_probes_j.py /t/tip/$S /t/pt/$S /w/probe-manifest-t.json
cmp /w/probe-manifest-m.json /w/probe-manifest-t.json && echo manifests-equal
for side in pm pt; do
  find /t/$side/rust-backend -name '*.rs' -exec touch {} +
  cd /t/$side/rust-backend
  cargo check -p vezha-backend --tests --locked --offline --message-format=short > /out/probe-$side.log 2>&1
  echo "exit $?" >> /out/probe-$side.log
done
python3 /w/probe_cmp.py /w/probe-manifest-t.json /out/probe-pm.log /out/probe-pt.log --table > /out/probe-cmp.txt 2>&1
echo done > /out/probes.done
