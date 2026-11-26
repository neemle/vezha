#!/usr/bin/env bash
# Mutation check of the architecture gate (VEZHA-39 A1 QA-fix batch; rulebook 803.9: a guard is proven by breaking
# it). Each mutant is a copy of tools/arch-check (or of scripts/ci/arch-gate.sh) with ONE small change that makes the
# gate weaker; scripts/ci/test-arch-gate.sh must turn red on it. A mutant that leaves the self-test green SURVIVED:
# the script lists it and exits 1 (a survivor is a gap in the self-test, to be closed or documented).
#
#   test-arch-gate-mutants.sh                          all mutants
#   ARCH_MUTANTS="1 4 13" test-arch-gate-mutants.sh    only these
#
# CARGO_TARGET_DIR is honoured for the mutant builds (debug profile, `cargo build --locked`); the self-test runs
# with ARCH_CHECK_BIN set and ARCH_TEST_SKIP_REAL=1 (the mutants are judged on the fixtures, not the repository).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tool_dir="$root/tools/arch-check"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$work/target}

# subst <file> <old> <new>: replace the FIRST occurrence of a fixed string; a mutant whose target text is gone (the
# source was refactored) is an error, never a silent no-op
subst() {
  local file=$1 old=$2 new=$3 content
  content=$(cat "$file"; echo x)
  content=${content%x}
  case "$content" in
    *"$old"*) ;;
    *) echo "mutant target not found in $file: $old" >&2; exit 2 ;;
  esac
  printf '%s' "${content/"$old"/"$new"}" >"$file"
}

ids=() whats=() files=() olds=() news=()
add() { # add <id> <what is broken> <file under the copy | gate> <old text> <new text>
  ids+=("$1") whats+=("$2") files+=("$3") olds+=("$4") news+=("$5")
}
add 1 "invert a layer edge (allowed edges become violations)" tool/src/visit.rs \
  '} else if !self.world.edges.contains(&(from.to_string(), to.clone())) {' \
  '} else if self.world.edges.contains(&(from.to_string(), to.clone())) {'
add 2 "drop the first forbidden crate of every [[forbid]]" tool/src/main.rs \
  '.flat_map(|f| f.crates.iter().map(|c| norm(c)))' \
  '.flat_map(|f| f.crates.iter().skip(1).map(|c| norm(c)))'
add 3 "strict mode never fails" tool/src/main.rs \
  'if counted.is_empty() {' \
  'if true || counted.is_empty() {'
add 4 "ratchet comparison > becomes >= (fails on its own baseline)" tool/src/main.rs \
  'if *now > was {' \
  'if *now >= was {'
add 5 "ratchet tolerates one more finding per group" tool/src/main.rs \
  'if *now > was {' \
  'if *now > was + 1 {'
add 6 "skip a directory (deep/) while collecting sources" tool/src/main.rs \
  "if name != \"target\" && !name.starts_with('.') {" \
  "if name != \"target\" && name != \"deep\" && !name.starts_with('.') {"
add 7 "no directory recursion" tool/src/main.rs \
  'collect_rs(&path, out);' \
  'let _ = &path;'
add 8 "file-size limit doubled" tool/src/main.rs \
  'if lines > config.settings.size_limit_lines {' \
  'if lines > config.settings.size_limit_lines * 2 {'
add 9 "a *_test file name exempts a production module (QA finding 1)" tool/src/main.rs \
  'Some(i) => i.test,' \
  'Some(i) => i.test || in_crate.contains("_test"),'
add 10 "cfg(any(test, feature)) counts as test code" tool/src/tree.rs \
  '!args.is_empty() && args.iter().all(implies_test)' \
  'args.iter().any(implies_test)'
add 11 "same_layer = deny is ignored (QA finding 3)" tool/src/visit.rs \
  'if self.world.deny_same.contains(from) && target_id != self.source_id() {' \
  'if false && self.world.deny_same.contains(from) && target_id != self.source_id() {'
add 12 "an expired waiver keeps applying (QA finding 4)" tool/src/main.rs \
  '.is_some_and(|d| d >= today);' \
  '.is_some_and(|d| d >= today || true);'
add 13 "arch-gate.sh swallows the exit code of the checker (QA finding 7)" gate \
  '"$bin" "${args[@]}" --mode "$mode"' \
  '"$bin" "${args[@]}" --mode "$mode" || true'
add 14 "arch-gate.sh --refresh never refuses an increase (QA finding 4)" gate \
  '        if [ "$allow_increase" -eq 1 ]; then' \
  '        if true; then'
add 15 "ratchet tolerates a NEW group" tool/src/main.rs \
  'let was = baseline.get(key).copied().unwrap_or(0);' \
  'let was = baseline.get(key).copied().unwrap_or(usize::MAX);'
add 16 "macro token scanner switched off (QA finding 2)" tool/src/visit.rs \
  'Err(_) => self.scan_tokens(node.tokens.clone()),' \
  'Err(_) => {}'
add 17 "the default mode of arch-gate.sh is report again (the CI step would never fail; VEZHA-39 A2)" gate \
  'mode=${ARCH_GATE_MODE:-ratchet}' \
  'mode=${ARCH_GATE_MODE:-report}'
add 18 "the no-slack check is switched off (an improvement without a refresh passes; VEZHA-39 A2)" gate \
  'if [ "$mode" = ratchet ] && [ -f "$baseline" ] && [ "${BASELINE_NO_SLACK:-1}" != 0 ]; then' \
  'if false; then'
add 19 "the no-slack failure is swallowed (VEZHA-39 A2)" gate \
  '"arch-gate" "$hint"' \
  '"arch-gate" "$hint" || true'
add 20 "the no-slack check compares with the wrong file (the baseline with itself; VEZHA-39 A2)" gate \
  '"$baseline" "$work/current.txt" "arch-gate"' \
  '"$baseline" "$baseline" "arch-gate"'

copy_tree() { # copy_tree <dir>: a throwaway copy of the tool sources and the gate scripts
  local d=$1
  mkdir -p "$d/tool" "$d/scripts/ci"
  cp -R "$tool_dir/src" "$tool_dir/Cargo.toml" "$tool_dir/Cargo.lock" "$d/tool/"
  cp "$root/scripts/ci/arch-gate.sh" "$root/scripts/ci/baseline.py" "$root/scripts/ci/baseline_guard.py" "$d/scripts/ci/"
}

build() { # build <dir>: debug build of the copy
  (cd "$1/tool" && cargo build --locked >"$1/build.log" 2>&1) || { tail -n 30 "$1/build.log" >&2; return 1; }
}
bin="$CARGO_TARGET_DIR/debug/arch-check"

selftest() { # selftest <gate script>
  ARCH_CHECK_BIN=$bin ARCH_GATE_SCRIPT=$1 ARCH_TEST_SKIP_REAL=1 bash "$root/scripts/ci/test-arch-gate.sh" >"$work/st.log" 2>&1
}

echo "test-arch-gate-mutants: control run (unmutated copy)"
copy_tree "$work/c0"
build "$work/c0" || { echo "FAIL: the unmutated copy does not build" >&2; exit 1; }
control_bin=$work/control-arch-check
cp "$bin" "$control_bin"
if ! selftest "$work/c0/scripts/ci/arch-gate.sh"; then
  tail -n 20 "$work/st.log" >&2
  echo "FAIL: the self-test is red on the UNMUTATED copy; mutants mean nothing" >&2
  exit 1
fi
echo "control: self-test green"

survivors=0 killed=0 total=0
for i in "${!ids[@]}"; do
  id=${ids[$i]}
  case " ${ARCH_MUTANTS:-$id} " in *" $id "*) ;; *) continue ;; esac
  total=$((total + 1))
  d="$work/m$id"
  copy_tree "$d"
  if [ "${files[$i]}" = gate ]; then
    subst "$d/scripts/ci/arch-gate.sh" "${olds[$i]}" "${news[$i]}"
    cp "$control_bin" "$bin"
  else
    subst "$d/${files[$i]}" "${olds[$i]}" "${news[$i]}"
    build "$d" || { echo "FAIL: mutant $id does not compile" >&2; exit 2; }
  fi
  if selftest "$d/scripts/ci/arch-gate.sh"; then
    survivors=$((survivors + 1))
    echo "SURVIVED  mutant $id: ${whats[$i]}"
  else
    killed=$((killed + 1))
    first=$(grep -m1 '^FAIL' "$work/st.log" || true)
    echo "killed    mutant $id: ${whats[$i]}   [${first:-no FAIL line}]"
  fi
  rm -rf "$d"
done
echo "test-arch-gate-mutants: $killed killed, $survivors survived, $total mutants"
[ "$survivors" -eq 0 ]
