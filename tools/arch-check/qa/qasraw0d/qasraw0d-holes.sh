#!/usr/bin/env bash
# qasraw0d-holes.sh: the planted proofs of the findings of the S-RAW-0d QA (VEZHA-29, round 3). By hand, in a worker laid out like the one of
# rust-backend/TESTING.md `## VEZHA-29 S-RAW-0d QA` section 1:  /w = the tree (a git repository: the gates read `git ls-files`), /pristine = a copy of
# it, CARGO_TARGET_DIR warm. Each hole is planted into /w, both gates run (arch-gate.sh = the scan, check-sql-lint.sh = the compiler guard), the
# tree is put back. A hole whose two gates are both GREEN prints `HOLE`; the script exits 1 while any hole is open. THESE ARE KNOWN GAPS: the exit
# code is 1 today; when a hole is closed its line reads `closed` and the case belongs in the regular self-tests.
#
#   qasraw0d-holes.sh [h1 h2 h3 h4 ...]       default: all
#     h1  raw SQL in code a glibc / debug / default-feature clippy run never compiles (cfg(not(debug_assertions)), cfg(target_env = "musl")),
#         through verbs the scan has no entry for (Transaction::bind, CollectedQuery::new), the text built from bytes
#     h2  diesel's hidden `__diesel_infix_operator!` with an arbitrary operator text (not on the macro list; its expansion is diesel's own)
#     h3  a neutral-name EXTERNAL crate (a git dependency) that wraps the driver the backend may already name
#     h4  typed bindings of SQL-executing / state-changing functions that the closed deny-list does not name, in the exempt library file
#     h5  a wrapper that already exists in the pin (bootstrap::utility::apply_migration) fed with run-time text; a pinned statement swapped
set -u
here=$(cd "$(dirname "$0")" && pwd)
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-/ct/main}
tree=${QA_TREE:-/w}
plant() { # plant <hole>: leave the tree planted
  case $1 in
    h1)
      cat "$here/qasraw0d-r1-adapter2.rs" >>"$tree/rust-backend/crates/vezha-adapter-postgres/src/bounds.rs"
      python3 "$here/qasraw0d-patch-r1b.py" ;;
    h2)
      cat >>"$tree/rust-backend/crates/vezha-adapter-postgres/src/bounds.rs" <<'EOF'
mod qa_h2 {
    diesel::__diesel_infix_operator!(QaEvilOp, " ; select pg_sleep(100) ; ", ConstantNullability diesel::sql_types::Bool);
}
EOF
      ;;
    h3) bash "$here/qasraw0d-d1.sh" ;;
    h4) cat "$here/qasraw0d-libplant2.rs" >>"$tree/rust-backend/crates/vezha-adapter-postgres/src/functions.rs" ;;
    h5) bash "$here/qasraw0d-r4.sh" ;;
  esac
  (cd "$tree" && git add -A rust-backend >/dev/null 2>&1)
}
verdict() { # verdict <hole>
  local arch=GREEN comp=GREEN
  (cd "$tree" && bash scripts/ci/arch-gate.sh >/tmp/qasraw0d-h-arch.log 2>&1) || arch=RED
  (cd "$tree" && bash scripts/ci/check-sql-lint.sh >/tmp/qasraw0d-h-comp.log 2>&1) || comp=RED
  if [ "$arch" = GREEN ] && [ "$comp" = GREEN ]; then echo "$1: scan $arch, compiler guard $comp  => HOLE"; return 1
  else echo "$1: scan $arch, compiler guard $comp  => closed (one gate sees it)"; return 0; fi
}
open=0
for h in ${*:-h1 h2 h3 h4 h5}; do
  bash "$here/qasraw0d-reset.sh" >/dev/null
  plant "$h"
  verdict "$h" || open=$((open + 1))
done
bash "$here/qasraw0d-reset.sh" >/dev/null
echo "qasraw0d-holes: $open hole(s) open"
[ "$open" -eq 0 ]
