#!/usr/bin/env bash
# Mutation check of the plain-tier TEXT scan of the readers that leave an answer unread (VEZHA-29 S-RAW-12d / 12e; rulebook 803.9: a guard is proven by
# breaking it). The scan is rust-backend/crates/vezha-adapter-postgres/tests/get_result_on_writes.rs, the backstop of the compiler guard
# (scripts/ci/check-sql-lint.sh).
#
#   test-get-result-scan-mutants.sh                    all mutants
#   SCAN_MUTANTS="11 12" test-get-result-scan-mutants.sh   only these
#
# Each mutant is the scan with ONE change that weakens it (a reader dropped from the list, a trait name dropped, the scan of the crates narrowed, the lexer
# broken in one of the ways the QA found, the include check off ..). `cargo test -p vezha-adapter-postgres --test get_result_on_writes` is run on the mutated
# file and must turn red; a mutant that leaves it green SURVIVED, is listed, and the script exits 1. A mutant whose target text is gone (the scan
# was refactored) is an error, never a silent no-op.
#
# S-RAW-12e rewrote the scan (the word is named wherever it stands: no function span, no chain, no transaction judgement), so the S-RAW-12d mutants of those
# rules (1, 2, 5, 14, 15, 16, 17 of that file) have nothing to mutate any more; the ones that stay meaningful keep their intent under new ids. The QA's
# mutants of the lexer (101 to 104) are 15 to 18 here; QA 107 (the brace of an array length in a signature) died with the brace matcher.
#
# This file is guard code (baseline-guard.sh `guard_specs`: scripts/ci/test-get-result-*): gutting it needs the owner's label.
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

add 1 "get_result is not a reader" \
  '    "get_result",
    "load_stream",' '    "load_stream",'
add 2 "load_stream is not a reader" \
  '    "load_stream",
    "load_iter",' '    "load_iter",'
add 3 "load_iter is not a reader" \
  '    "load_iter",
    "save_changes",' '    "save_changes",'
add 4 "save_changes is not a reader" \
  '    "save_changes",
    "update_and_fetch",' '    "update_and_fetch",'
add 5 "update_and_fetch is not a reader" \
  '    "update_and_fetch",
    "internal_load",' '    "internal_load",'
add 6 "internal_load is not a reader (QF-1 of the S-RAW-12c QA)" \
  '    "internal_load",
];' '];'
add 7 "no trait name is banned (the connection's own load is not named)" \
  '&["AsyncConnectionCore", "LoadConnection"];' '&[];'
add 8 "LoadConnection is not banned (the blocking own load)" \
  '&["AsyncConnectionCore", "LoadConnection"];' '&["AsyncConnectionCore"];'
add 9 "only this crate is scanned" \
  'let crates = if dir == "src" {' 'let crates = if false {'
add 10 "the listing of the crates is narrowed to two (M12 of the S-RAW-12c QA)" \
  '    dirs.sort();
    dirs
}' '    dirs.sort();
    dirs.retain(|d| d.file_name().is_some_and(|n| n == "vezha-adapter-postgres" || n == "vezha-backend"));
    dirs
}'
add 11 "files with the extension .inc are not scanned" \
  'e == "rs" || e == "inc"' 'e == "rs"'
add 12 "the build.rs of a crate is not scanned (QF-1 of the QA: any crates/*/src and the build scripts)" \
  'if dir == "src" && build.is_file() {' 'if false && build.is_file() {'
add 13 "source files named *_tests are not scanned" \
  '.is_some_and(|e| e == "rs" || e == "inc") {' '.is_some_and(|e| e == "rs" || e == "inc") && !path.to_string_lossy().contains("_tests") {'
add 14 "the whole-word check is off (get_results, my_get_result are named)" \
  'if (start > 0 && is_word_byte(b[start - 1])) || (end < b.len() && is_word_byte(b[end]))
            {
                continue;' 'if false
            {
                continue;'
add 15 "QA 101: the raw-string branch of the lexer is off" \
  "} else if c == b'r' && is_raw_string_start(b, i) {" "} else if false && is_raw_string_start(b, i) {"
add 16 "QA 102: block comments do not nest" \
  "if b[j] == b'/' && b.get(j + 1) == Some(&b'*') {
                    depth += 1;" "if b[j] == b'/' && b.get(j + 1) == Some(&b'*') {
                    depth += 0;"
add 17 "QA 103: char literals are not blanked" \
  "} else if c == b'\\'' {" "} else if false {"
add 18 "QA 104: a backslash does not escape the quote of a string" \
  "j += if b[j] == b'\\\\' { 2 } else { 1 };" "j += 1;"
add 19 "QF-2: the b / c prefix of a raw string is not accepted (br\"\\\" and cr\"\\\")" \
  "let prefix = matches!(b[i - 1], b'b' | b'c');" "let prefix = false;"
add 20 "QF-2: the escaped quote of a char literal ('\\'') closes it one byte early again" \
  "b.get(i + 3..)
                    .and_then(|rest| rest.iter().position(|&x| x == b'\\'').map(|n| i + 3 + n))" "b.get(i + 2..)
                    .and_then(|rest| rest.iter().position(|&x| x == b'\\'').map(|n| i + 2 + n))"
add 21 "QF-2: a raw identifier r#name is taken for the start of a raw string" \
  "    b.get(j) == Some(&b'\"')
}" "    true
}"
add 22 "an include!/#[path] target that is not in the scan is accepted" \
  'Some(target) if texts.iter().any(|(f, _)| *f == target) => {}' 'Some(_) => {}'
add 23 "#[path] attributes are not looked for" \
  'found.push((start, literal_at(eq + 1), "#[path]"));' 'let _ = literal_at(eq + 1);'
add 24 "include! is not looked for" \
  'found.push((start, literal_at(open + 1), "include!"));' 'let _ = literal_at(open + 1);'
add 25 "an include!/#[path] with a computed path is accepted" \
  '            let Some(literal) = literal else {
                problems.push(format!(
                    "{label}:{line}: {kind} with a path that is not a string literal"
                ));
                continue;
            };' '            let Some(literal) = literal else {
                continue;
            };'
add 26 "the files that a source pulls in are not followed (they stay unread)" \
  '    follow_includes(&mut texts);' '    let _ = &mut texts;'
add 27 "the trap is not planted in the crates (the real test judges the sources alone)" \
  'judged.push((format!("{label}/zz_planted.rs"), PLANTED_TRAP.to_string()));' 'let _ = &label;'
add 28 "the real judgement sees only the adapter (M11 of the S-RAW-12c QA)" \
  'let problems = problems_of(&judged);' \
  'let problems = problems_of(&judged.iter().filter(|(f, _)| f.starts_with("vezha-adapter-postgres/")).cloned().collect::<Vec<_>>());'
add 29 "a crate with no file in the scan is not reported as missing" \
  '!texts.iter().any(|(f, _)| f.starts_with(&prefix))' 'false'
add 30 "a corpus block is named by ANY site in the file, not by its own lines" \
  'let named = sites.iter().any(|s| s.line >= *first && s.line <= *last);' 'let named = !sites.is_empty();'
add 31 "the control check of the corpus is off (QF-5: a trap recorded as a control passes)" \
  '        if text == "control" {' '        if false {'
add 32 "a test: shape recorded as quiet is not a hole (QF-5)" \
  'if (compiler == "-" || compiler.starts_with("cfg:") || compiler.starts_with("test:"))' 'if (compiler == "-" || compiler.starts_with("cfg:"))'
add 33 "a control may hold a reader word in a comment (the strict reading is off)" \
  'banned_words().find(|w| has_word(&raw, w, None))' 'banned_words().find(|w| has_word(&blank(&raw), w, None))'
add 34 "the trait names are not words of the scan (banned_words lists the readers only)" \
  'READERS.iter().chain(READER_TRAITS.iter()).copied()' 'READERS.iter().copied()'
add 35 "a #[cfg_attr(.., path = \"..\")] is not an include" \
  "b'(' | b',' => in_cfg_attr()," "b'(' | b',' => false,"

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
