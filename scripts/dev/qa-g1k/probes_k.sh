#!/bin/bash
# differential reach probes: the same probe modules compiled against the BEFORE tree (bd3142a8) and against the merged tip
export CARGO_TARGET_DIR=/target/r8g1kq CARGO_HOME=/cargo-home CARGO_NET_OFFLINE=true
S=rust-backend/crates/vezha-backend/src
mkdir -p /w/pr && cp -a /t/before /w/pr/pm && cp -a /t/m /w/pr/pt
python3 /s/mine/gen_probes_k.py /t/m/$S /w/pr/pm/$S /w/pr/manifest-m.json
python3 /s/mine/gen_probes_k.py /t/m/$S /w/pr/pt/$S /w/pr/manifest-t.json
cmp /w/pr/manifest-m.json /w/pr/manifest-t.json && echo manifests-equal
python3 /s/mine/hand_probes.py /w/pr/pm/$S; python3 /s/mine/hand_probes.py /w/pr/pt/$S
for side in pm pt; do
  find /w/pr/$side/rust-backend -name '*.rs' -exec touch {} +
  cd /w/pr/$side/rust-backend
  cargo check -p vezha-backend --tests --locked --offline --message-format=short > /out/probe-$side.log 2>&1
  echo "exit $?" >> /out/probe-$side.log
done
python3 /s/tools/qa-g1h/probe_cmp.py /w/pr/manifest-t.json /out/probe-pm.log /out/probe-pt.log --table > /out/probe-cmp.txt 2>&1
grep -h "qa_hp_" /out/probe-pm.log | sed "s/^.*qa_hp_/BEFORE qa_hp_/" > /out/hand-cmp.txt; grep -h "qa_hp_" /out/probe-pt.log | sed "s/^.*qa_hp_/AFTER qa_hp_/" >> /out/hand-cmp.txt
echo done > /out/probes.done
