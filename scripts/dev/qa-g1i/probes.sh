#!/bin/bash
# differential reach probes: the same probe modules compiled against the main tree and against the tip tree (cargo check --tests)
export CARGO_TARGET_DIR=/target/r8g1iq CARGO_HOME=/cargo-home
S=rust-backend/crates/vezha-backend/src
rm -rf /t/pm2 /t/pt2 /w/probes2.done
cp /sp/gen_probes_g1i.py /w/gen_probes_g1i.py
cp -a /t/main2 /t/pm2
cp -a /t/tip2 /t/pt2
python3 /w/gen_probes_g1i.py /t/tip2/$S /t/pm2/$S /w/probe2-manifest-m.json
python3 /w/gen_probes_g1i.py /t/tip2/$S /t/pt2/$S /w/probe2-manifest-t.json
cmp /w/probe2-manifest-m.json /w/probe2-manifest-t.json && echo manifests-equal
for side in pm2 pt2; do
  find /t/$side/rust-backend -name '*.rs' -exec touch {} +
  cd /t/$side/rust-backend
  cargo check -p vezha-backend --tests --locked --offline --message-format=short > /w/probe2-$side.log 2>&1
  echo "exit $?" >> /w/probe2-$side.log
done
python3 /w/probe_cmp.py /w/probe2-manifest-t.json /w/probe2-pm.log /w/probe2-pt.log --table > /w/probe2-cmp.txt 2>&1
echo done > /w/probes2.done
