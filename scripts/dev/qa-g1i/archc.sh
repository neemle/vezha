#!/bin/bash
# archc.sh SHA : the arch gate (ratchet, no slack) on the tree /t/ac_SHA (laid by the host from git archive)
cd /t/ac_$1 || exit 3
ARCH_GATE_BIN=${ARCH_BIN:-/target/r8g1iq/arch-old/release/arch-check} bash scripts/ci/arch-gate.sh > /w/arch-$1.log 2>&1
rc=$?
echo "$1 rc=$rc :: $(grep -E 'ratchet:|OK|FAIL' /w/arch-$1.log | tr '\n' '|' | cut -c1-300)"
