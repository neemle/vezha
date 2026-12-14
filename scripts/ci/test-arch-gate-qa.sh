#!/usr/bin/env bash
# Detection-quality cases for the architecture checker (VEZHA-39 A1, independent QA).
#
#   test-arch-gate-qa.sh
#
# tools/arch-check/fixtures/qa has one case per file under crates/qa/src. Line 1 of a case is
# `// EXPECT: rule=count ...` (the IDEAL result for that file, `none` for a clean one); a case the checker does
# not get right today also carries `// KNOWN-GAP: why`. The script prints one line per case:
#   ok        the checker emits exactly the ideal result
#   GAP       known gap, the checker's result differs from the ideal (shown); does not fail the script
#   FAIL      a case WITHOUT a KNOWN-GAP marker differs from the ideal, or a KNOWN-GAP case now matches
#             (remove its marker: the gap is closed)
# ARCH_CHECK_BIN=<path> skips the build.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tool_dir="$root/tools/arch-check"
fx="$tool_dir/fixtures/qa"
work=$(mktemp -d)
trap 'rm -f "$work/build.log" "$work/qa.txt" "$work/report.txt"; rmdir "$work"' EXIT

if [ -n "${ARCH_CHECK_BIN:-}" ]; then
  bin=$ARCH_CHECK_BIN
else
  (cd "$tool_dir" && cargo build --locked --release >"$work/build.log" 2>&1) || { tail -n 40 "$work/build.log" >&2; echo "FAIL: build" >&2; exit 1; }
  bin="${CARGO_TARGET_DIR:-$tool_dir/target}/release/arch-check"
fi
[ -x "$bin" ] || { echo "FAIL: $bin is not executable" >&2; exit 1; }

"$bin" --root "$fx" --config "$fx/architecture.toml" --emit "$work/qa.txt" --mode report >"$work/report.txt"

failures=0 gaps=0 oks=0
norm() { tr ' ' '\n' | grep -v '^$' | grep -v '^none$' | sort | tr '\n' ' ' | sed 's/ $//' || true; }
judge() { # judge <label> <ideal> <actual> <known-gap 0|1>
  local label=$1 ideal=$2 actual=$3 gap=$4
  if [ "$ideal" = "$actual" ]; then
    if [ "$gap" -eq 1 ]; then
      echo "FAIL: $label now matches the ideal; drop its KNOWN-GAP marker"; failures=$((failures + 1))
    else
      echo "ok:   $label"; oks=$((oks + 1))
    fi
  elif [ "$gap" -eq 1 ]; then
    echo "GAP:  $label  ideal [${ideal:-none}]  actual [${actual:-none}]"; gaps=$((gaps + 1))
  else
    echo "FAIL: $label  ideal [${ideal:-none}]  actual [${actual:-none}]"; failures=$((failures + 1))
  fi
}
# S-RAW-0e: the twin finding of a raw-SQL finding under a cfg that the compiler guard never compiles (raw-sql-under-uncompiled-cfg) is not
# part of what these cases judge (the cfg predicate cases d2_cfg_names / d_cfg_any_test are about test / production, not about the guard's
# configurations); section 19 of test-arch-gate.sh holds the cases of the twin
actual_of() { awk -v r="$1" '$3 == r && $2 != "raw-sql-under-uncompiled-cfg" { print $2 "=" $1 }' "$work/qa.txt" | norm; }

for f in "$fx"/crates/qa/src/*.rs; do
  name=$(basename "$f")
  rel="crates/qa/src/$name"
  if [ "$name" = lib.rs ]; then
    ideal=
    gap=0
  else
    line=$(sed -n 's#^// EXPECT: ##p' "$f" | head -n 1)
    [ -n "$line" ] || { echo "FAIL: $name has no // EXPECT line"; failures=$((failures + 1)); continue; }
    ideal=$(printf '%s\n' "$line" | norm)
    gap=0
    if grep -q '^// KNOWN-GAP' "$f"; then gap=1; fi
  fi
  judge "$name" "$ideal" "$(actual_of "$rel")" "$gap"
done
# the manifest: a renamed dependency and a target-specific table, both forbidden for the domain layer
judge "Cargo.toml (rename + [target.*.dependencies])" "forbidden-crate=2" "$(actual_of crates/qa/Cargo.toml)" 0
# S-RAW-0 sql-file-outside-migrations (the walk of the tree, not a Rust file): outside the migrations glob is a finding,
# inside it is not, the extension is compared case-insensitively and `.sqlite` is not a SQL file
judge "sql file outside the migrations directory (crates/qa/sql/stray.sql)" "sql-file-outside-migrations=1" "$(actual_of crates/qa/sql/stray.sql)" 0
judge "sql file inside the migrations directory (crates/qa/migrations/0001.sql)" "" "$(actual_of crates/qa/migrations/0001.sql)" 0
judge "sql file with a mixed-case extension (crates/qa/docs/Notes.PsqL)" "sql-file-outside-migrations=1" "$(actual_of crates/qa/docs/Notes.PsqL)" 0
judge "a .sqlite file is not a SQL file (crates/qa/docs/data.sqlite)" "" "$(actual_of crates/qa/docs/data.sqlite)" 0
# S-RAW-0 independent QA (run8-sraw0-qa): production Rust the checker never reads, or reads as test code. Each is a hole of the
# gate for "NO RAW SQL" (the code compiles into production); the KNOWN-GAP flag turns into a FAIL the day the hole is closed.
judge "Rust reached by include! that a #[cfg(test)] mod also names is production code (crates/qa/src/e_qa_incl/hid_inner.rs)" "diesel-raw-escape=1" "$(actual_of crates/qa/src/e_qa_incl/hid_inner.rs)" 0
judge "Rust under a dot-directory reached by #[path] (crates/qa/src/.e_qa_hid/x.rs)" "diesel-raw-escape=1" "$(actual_of crates/qa/src/.e_qa_hid/x.rs)" 0
judge "Rust outside every crate directory reached by #[path] (outside/x.rs)" "diesel-raw-escape=1" "$(actual_of outside/x.rs)" 0

# run8-sraw0b-qa: payloads that are not read at all (the walk of the tree never reaches them and they are not *.rs files), each a hole of the gate:
# KNOWN-GAP, and a FAIL the day the hole is closed (flip the last argument to 0)
judge "production module in a non-.rs file loaded by a #[path] mod in a fn body (crates/qa/src/e_qb_hid_payload.txt)" "diesel-raw-escape=1" "$(actual_of crates/qa/src/e_qb_hid_payload.txt)" 1
judge "include! of an expression fragment in an .inc file (crates/qa/src/e_qb_incl_expr.inc)" "diesel-raw-escape=1" "$(actual_of crates/qa/src/e_qb_incl_expr.inc)" 1

echo "test-arch-gate-qa: $oks ok, $gaps known gap(s), $failures failure(s)"
[ "$failures" -eq 0 ]
