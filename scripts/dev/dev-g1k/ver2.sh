#!/bin/bash
S=rust-backend/crates/vezha-backend/src
cd /wt
python3 scripts/dev/move-region.py verify --before /t/before/$S --after /wt/$S --loose 2>&1 | cut -c1-220 > /out/ver2-full.txt
tail -1 /out/ver2-full.txt
echo "differing by file:"; grep DIFF /out/ver2-full.txt | grep -o "(source_corpus[^)]*)\|(grpc_modes[^)]*)" | sort | uniq -c
echo "--- production-only: the before tree with the edited test files laid over it"
B2=/t/b2_$(date +%s)
mkdir -p $B2 && cp -a /t/before/$S $B2/src
cp -a /wt/$S/source_corpus/. $B2/src/source_corpus/
cp /wt/$S/grpc_modes/policy/qa_g1b_target_tests.rs $B2/src/grpc_modes/policy/qa_g1b_target_tests.rs
python3 scripts/dev/move-region.py verify --before $B2/src --after /wt/$S --loose 2>&1 | cut -c1-220
