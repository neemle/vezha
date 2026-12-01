#!/bin/bash
# per-commit gates on a fresh git-archive tree of each commit: check (warnings counted), fmt, clippy (no slack), arch
export CARGO_TARGET_DIR=/target/r8f1aq/gates CARGO_HOME=/cargo-home CARGO_NET_OFFLINE=true
: > /out/gates-summary.txt
for c in "$@"; do
  d=/t/g-$c
  mkdir -p $d && tar -xf /arc/$c.tar -C $d
  find $d -name '*.rs' -exec touch {} +
  cd $d/rust-backend
  s=$(date +%s)
  cargo check --workspace --all-targets --locked --offline > /out/g-$c-check.log 2>&1
  rc_check=$?
  warns=$(grep -cE '^warning' /out/g-$c-check.log)
  cd $d
  bash scripts/ci/fmt-gate.sh backend > /out/g-$c-fmt.log 2>&1
  rc_fmt=$?
  BASELINE_NO_SLACK=1 bash scripts/ci/clippy-gate.sh backend > /out/g-$c-clippy.log 2>&1
  rc_clip=$?
  bash scripts/ci/arch-gate.sh > /out/g-$c-arch.log 2>&1
  rc_arch=$?
  echo "== $c check rc=$rc_check warning-lines=$warns | fmt rc=$rc_fmt | clippy rc=$rc_clip: $(grep -E 'OK:|FAIL|nothing new|worse|ratchet' /out/g-$c-clippy.log | tr '\n' ' ' | cut -c1-200) | arch rc=$rc_arch: $(grep -E 'groups now|OK:|FAIL|new or worse' /out/g-$c-arch.log | tr '\n' ' ' | cut -c1-200) | secs=$(( $(date +%s)-s ))" >> /out/gates-summary.txt
done
echo GATES_DONE >> /out/gates-summary.txt
