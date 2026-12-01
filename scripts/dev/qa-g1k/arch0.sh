#!/bin/bash
export CARGO_TARGET_DIR=/target/r8g1kq-gates
cd /t/m
find . -name '*.rs' -exec touch {} +
bash scripts/ci/arch-gate.sh 2>&1 | tail -25
echo "---- refresh"
bash scripts/ci/arch-gate.sh --refresh --allow-increase 2>&1 | tail -15
cp ci/arch/baseline.txt /out/baseline.merged.txt
diff <(cat /t/main/ci/arch/baseline.txt) ci/arch/baseline.txt | head -30
