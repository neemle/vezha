#!/usr/bin/env bash
# Mutation check of the plain-tier TEXT scan of the readers that leave an answer unread (VEZHA-29 S-RAW-12d; rulebook 803.9: a guard is proven by
# breaking it). The scan is rust-backend/crates/vezha-adapter-postgres/tests/get_result_on_writes.rs, the backstop of the compiler guard
# (scripts/ci/check-sql-lint.sh).
#
#   test-get-result-scan-mutants.sh                    all mutants
#   SCAN_MUTANTS="11 12" test-get-result-scan-mutants.sh   only these
#
# Each mutant is the scan with ONE change that weakens it (a reader dropped from the list, the function-level rule off, the judgement restricted
# to the adapter, the scan of the crates narrowed ..). `cargo test -p vezha-adapter-postgres --test get_result_on_writes` is run on the mutated
# file and must turn red; a mutant that leaves it green SURVIVED, is listed, and the script exits 1. A mutant whose target text is gone (the scan
# was refactored) is an error, never a silent no-op. M11 and M12 are the two that the S-RAW-12c QA found alive (QF-3).
#
# Needs bash, python3, cargo and the workspace of this repository (about 1 to 2 minutes per mutant: one incremental test build each). The scan
# file is restored from a copy when the script ends, also when it is interrupted.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
scan=$root/rust-backend/crates/vezha-adapter-postgres/tests/get_result_on_writes.rs
work=$(mktemp -d)
cp "$scan" "$work/original.rs"
restore() { cp "$work/original.rs" "$scan"; rm -r "$work"; }
trap restore EXIT

ids=() whats=() olds=() news=()
add() { # add <id> <what is broken> <old text> <new text>
  ids+=("$1") whats+=("$2") olds+=("$3") news+=("$4")
}

add 1 "the function-level rule is off (only the chain of the call is judged)" \
  "(self.write || self.tainted)" "(self.write)"
add 2 "every site counts as inside a transaction" \
  "in_transaction: in_transaction(&code, anchor)," "in_transaction: true,"
add 3 "load_iter is not a reader" \
  '    "load_iter",
' ''
add 4 "only this crate is scanned" \
  'let crates = if dir == "src" {' 'let crates = if false {'
add 5 "the chain rule is off" \
  "let write = method && is_write(&code[chain_start(&code, anchor)..anchor], defs);" "let write = false;"
add 7 "update_and_fetch is not a reader" \
  '    "update_and_fetch",
' ''
add 8 "save_changes is not a reader" \
  '    "save_changes",
    "update_and_fetch",' '    "update_and_fetch",'
add 9 "the path form of a call is not seen" \
  'let path = k >= 2 && &b[k - 2..k] == b"::";' 'let path = false;'
add 10 "source files named *_tests are not scanned" \
  'path.extension().is_some_and(|e| e == "rs")' 'path.extension().is_some_and(|e| e == "rs") && !path.to_string_lossy().contains("_tests")'
add 11 "the real judgement sees only the adapter (QF-3 of the S-RAW-12c QA: M11)" \
  'let problems = problems_of(&judged);' \
  'let problems = problems_of(&judged.iter().filter(|(f, _)| f.starts_with("vezha-adapter-postgres/")).cloned().collect::<Vec<_>>());'
add 12 "the listing of the crates is narrowed to two (QF-3 of the S-RAW-12c QA: M12)" \
  'dirs.sort();
        dirs' 'dirs.sort();
        dirs.retain(|d| d.file_name().is_some_and(|n| n == "vezha-adapter-postgres" || n == "vezha-backend"));
        dirs'
add 13 "internal_load is not a reader (QF-1 of the S-RAW-12c QA)" \
  '    // S-RAW-12d (QF-1 of the S-RAW-12c QA): the one method that all of the above call
    "internal_load",
' ''
add 14 "the function text is the INNERMOST function item, so a nested fn cuts it again (QF-2)" \
  "holding.iter().min_by_key(|f| f.start).copied()," "holding.iter().max_by_key(|f| f.start).copied(),"
add 15 "a signature that takes or returns a builder does not taint its function (the wrapper and generic shapes, QF-2)" \
  "signature_names_a_builder(&code[f.start..f.open])
                        ||" "false
                        ||"
add 16 "a call of a function that returns a builder is not a write in the chain (the helper shape, QF-2 / QF-6)" \
  ".any(|name| has_word(chain, name, Some(b'(')))" ".any(|_| false)"
add 17 "a reader outside every function body is not exposed (the macro body shape)" \
  "None => true," "None => false,"
add 18 "a corpus block is named by ANY site in it, exposed or not (the controls would be named)" \
  ".any(|s| s.exposed() && s.line >= *first && s.line <= *last)" ".any(|s| s.line >= *first && s.line <= *last)"
add 19 "a crate with no file in the scan is not reported as missing" \
  "!texts.iter().any(|(f, _)| f.starts_with(&prefix))" "false"
add 20 "the trap is not planted in the crates (the real test judges the sources alone, as before QF-3)" \
  'judged.push((format!("{label}/zz_planted.rs"), PLANTED_TRAP.to_string()));' 'let _ = &label;'

subst() { # subst <old> <new>: replace the first occurrence in the scan; the target gone is an error
  python3 -I - "$scan" "$work/original.rs" "$1" "$2" <<'PY'
import sys
path, original, old, new = sys.argv[1:5]
text = open(original, encoding="utf-8").read()
if old not in text:
    sys.exit(f"mutant target not found: {old[:80]!r}")
open(path, "w", encoding="utf-8", newline="\n").write(text.replace(old, new, 1))
PY
}

survivors=()
killed=0
for i in "${!ids[@]}"; do
  case " ${SCAN_MUTANTS:-${ids[$i]}} " in *" ${ids[$i]} "*) ;; *) continue ;; esac
  subst "${olds[$i]}" "${news[$i]}" || { echo "test-get-result-scan-mutants: mutant ${ids[$i]}: the target text is gone" >&2; exit 2; }
  out=$(cd "$root/rust-backend" && cargo test --locked -p vezha-adapter-postgres --test get_result_on_writes 2>&1) || true
  if printf '%s\n' "$out" | grep -qE '^error(\[E[0-9]+\]|: could not compile)'; then
    echo "test-get-result-scan-mutants: mutant ${ids[$i]} does not compile (a stale mutant is an error)" >&2
    printf '%s\n' "$out" | grep -E '^error' | head -3 >&2
    exit 2
  fi
  red=$(printf '%s\n' "$out" | grep -E '^test .* FAILED$' | sed -e 's/^test //' -e 's/ \.\.\. FAILED//' | tr '\n' ' ')
  if [ -z "$red" ]; then
    survivors+=("${ids[$i]}")
    echo "SURVIVED mutant ${ids[$i]}: ${whats[$i]}"
  else
    killed=$((killed + 1))
    echo "killed   mutant ${ids[$i]}: ${whats[$i]} <- ${red:0:170}"
  fi
done
echo "test-get-result-scan-mutants: $killed killed, ${#survivors[@]} survived"
[ "${#survivors[@]}" -eq 0 ] || { echo "test-get-result-scan-mutants: SURVIVORS: ${survivors[*]}" >&2; exit 1; }
echo "test-get-result-scan-mutants: OK"
