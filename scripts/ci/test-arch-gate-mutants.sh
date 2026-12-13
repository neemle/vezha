#!/usr/bin/env bash
# Mutation check of the architecture gate (VEZHA-39 A1 QA-fix batch; rulebook 803.9: a guard is proven by breaking
# it). Each mutant is a copy of tools/arch-check (or of scripts/ci/arch-gate.sh) with ONE small change that makes the
# gate weaker; scripts/ci/test-arch-gate.sh must turn red on it. A mutant that leaves the self-test green SURVIVED:
# the script lists it and exits 1 (a survivor is a gap in the self-test, to be closed or documented).
#
#   test-arch-gate-mutants.sh                          all mutants
#   ARCH_MUTANTS="1 4 13" test-arch-gate-mutants.sh    only these
#
# Mutants 21 to 39 (VEZHA-39 A2 QA-fix batch) also break the other guards of that batch: baseline_guard.py and
# baseline-guard.sh (judged by test-baseline-guard.sh) and check-ci-guards.sh (judged by test-ci-guard-calls.sh), each
# in a throw-away copy of scripts/ci with its own control run. Mutants 40 to 63 (VEZHA-39 A2 TL-notes batch) break the
# arch-config kind of the baseline guard, the on: filters and the bound step list of check-ci-guards.sh and the hook
# refusal of arch-gate.sh in GitHub Actions.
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

# ---- VEZHA-39 A2 QA-fix batch: the new guards (kinds: gate / tool/... as above, bg = baseline_guard.py and bgsh =
# baseline-guard.sh, judged by test-baseline-guard.sh; cg = check-ci-guards.sh, judged by test-ci-guard-calls.sh)
add 21 "arch-gate.sh accepts ARCH_GATE_MODE=report in GitHub Actions (a job-level env: could switch the gate off; QA fix 1)" gate \
  '  if [ "$mode" = report ]; then' \
  '  if false; then'
add 22 "arch-gate.sh accepts BASELINE_NO_SLACK=0 in GitHub Actions (QA fix 1)" gate \
  '  if [ "${BASELINE_NO_SLACK:-1}" = 0 ]; then' \
  '  if false; then'
add 23 "path dependencies are not followed (a crate that is only a path dependency is not scanned; QA fix 3)" tool/src/main.rs \
  'for target in manifest_path_deps(root, &dir) {' \
  'for target in Vec::<String>::new() {'
add 24 "the allowlist width limit is lifted (a glob may match any number of files; QA fix 6)" tool/src/main.rs \
  'if *hits > config::MAX_ALLOW_SQL_FILES {' \
  'if *hits > 100_000 {'
add 25 "an allowlist approval may be free text (QA fix 6)" tool/src/config.rs \
  'if !approval_is_reference(&a.approval) {' \
  'if false {'
add 26 "an allowlist entry may waive a main.rs / lib.rs / mod.rs (QA fix 6)" tool/src/config.rs \
  'if matches!(parts.last().copied(), Some("main.rs" | "lib.rs" | "mod.rs")) {' \
  'if false {'
add 27 "the path form of a call (Client::execute(c, sql)) is not seen (QA fix 5)" tool/src/visit.rs \
  'if !node.args.is_empty() && call_matches(&name, node.args.len() - 1, &words) {' \
  'if false {'
add 28 "every one-argument execute(x) counts, a request too (QA fix 5: false positives)" tool/src/visit.rs \
  'if name == "execute" && arity == 1 {' \
  'if false {'
add 29 "Title-case SQL is not looked at (QA fix 4)" tool/src/sqlshape.rs \
  'if first.is_empty() || first.chars().all(|c| c.is_ascii_uppercase()) {' \
  'if first.is_empty() || first.chars().any(|c| c.is_ascii_uppercase()) {'
add 30 "the prose list of one-word names is dropped (ANALYZE failed / LISTEN port become SQL; QA fix 4)" tool/src/sqlshape.rs \
  '            && !PROSE_NAMES.contains(&n)' \
  '            && true'
add 31 "baseline_guard.py does not look at the architecture baseline (a hand-raised ci/arch/baseline.txt passes; QA fix 2)" bg \
  'findings += check_arch(name, parse_counted(base_path, base_lines), head_entries)' \
  'pass'
add 32 "baseline_guard.py tolerates a higher count in the architecture baseline (QA fix 2)" bg \
  '        elif now > base[key]:' \
  '        elif now > base[key] + 1000:'
add 33 "baseline_guard.py flags a DECREASE of the architecture baseline (over-strict; QA fix 2)" bg \
  '        elif now > base[key]:' \
  '        elif now != base[key]:'
add 34 "baseline-guard.sh never copies the head arch baseline (QA fix 2)" bgsh \
  '  cp ci/arch/baseline.txt "$work/head/$arch_name"' \
  '  true'
add 35 "baseline-guard.sh never reads the base arch baseline (QA fix 2)" bgsh \
  '  git show "${base}:ci/arch/baseline.txt" >"$work/base/$arch_name"' \
  '  true'
add 36 "check-ci-guards.sh no longer refuses a job-level env: on arch-gate (QA fix 1)" cg \
  '  if (jobenv) {' \
  '  if (0 && jobenv) {'
add 37 "check-ci-guards.sh no longer refuses a workflow-level env: naming ARCH_GATE_* (QA fix 1)" cg \
  '  if (wfenv) {' \
  '  if (0 && wfenv) {'
add 38 "check-ci-guards.sh no longer refuses a paths / paths-ignore filter of the triggers (QA fix 1)" cg \
  '  if (trigger != "") {' \
  '  if (0) {'
add 39 "check-ci-guards.sh never runs the env / paths check (QA fix 1)" cg \
  '  if ! arch_env_ok arch-gate; then' \
  '  if false; then'

# ---- VEZHA-39 A2 TL-notes batch: the arch-config kind of the baseline guard, the hook refusal of arch-gate.sh, the
# on: filters and the bound step list of check-ci-guards.sh (same kinds as above)
add 40 "baseline_guard.py does not flag a rule added to informational_rules (the gate stops counting it; TL finding 1)" bg \
  'for rule in sorted(set(str_list(head_path, hs, "informational_rules")) - set(str_list(base_path, bs, "informational_rules"))):' \
  'for rule in []:'
add 41 "baseline_guard.py does not flag a raised size_limit_lines (TL finding 1)" bg \
  '    if new > old:' \
  '    if new > old + 100000:'
add 42 "baseline_guard.py does not flag a wider sql_adapter_globs (TL finding 1)" bg \
  '    for key in ("sql_adapter_globs", "infra_allowed_layers"):' \
  '    for key in ("infra_allowed_layers",):'
add 43 "baseline_guard.py does not flag a new [[edge]] (TL finding 1)" bg \
  'for source, target in sorted(arch_pairs(head_path, head, "edge", "from", "to") - arch_pairs(base_path, base, "edge", "from", "to")):' \
  'for source, target in []:'
add 44 "baseline_guard.py does not flag a removed or narrowed [[forbid]] (TL finding 1)" bg \
  'for layer, crate in sorted(arch_forbidden(base_path, base) - arch_forbidden(head_path, head)):' \
  'for layer, crate in []:'
add 45 "baseline_guard.py does not flag a new [[allow_sql]] / [[ignore]] / [[test_glob]] (TL finding 1)" bg \
  '            if key not in was:' \
  '            if False:'
add 46 "baseline_guard.py does not flag a later expires of an existing waiver (TL finding 1)" bg \
  'elif kind != "test_glob" and date_later(' \
  'elif False and date_later('
add 47 "baseline_guard.py flags every change of informational_rules, a removed entry too (over-strict; TL finding 1)" bg \
  'str_list(head_path, hs, "informational_rules")) - set(' \
  'str_list(head_path, hs, "informational_rules")) ^ set('
add 48 "baseline_guard.py reads an unparseable architecture.toml as an empty one (fails open; TL finding 1)" bg \
  'die(f"baseline-guard: {path} cannot be parsed as TOML ({error})")' \
  'return {"settings": {"size_limit_lines": 0}}'
add 49 "baseline_guard.py does not flag a [[module]] / [[crate]] remapped to another layer (TL finding 1)" bg \
  '            if key in was and was[key].get("layer") != now[key].get("layer"):' \
  '            if False:'
add 50 "baseline_guard.py does not flag same_layer going from deny to allow (TL finding 1)" bg \
  '        if mode == "deny" and head_layers.get(layer, "deny") != "deny":' \
  '        if False:'
add 51 "baseline-guard.sh never copies the head architecture.toml (TL finding 1)" bgsh \
  '  cp ci/arch/architecture.toml "$work/head/$config_name"' \
  '  true'
add 52 "baseline-guard.sh never reads the base architecture.toml (TL finding 1)" bgsh \
  '  git show "${base}:ci/arch/architecture.toml" >"$work/base/$config_name"' \
  '  true'
add 53 "check-ci-guards.sh no longer refuses a branches / branches-ignore / types filter of pull_request (TL finding 3b)" cg \
  '  if (prfilter != "") {' \
  '  if (0) {'
add 54 "check-ci-guards.sh no longer refuses a branches-ignore or a narrowed branches of push (TL finding 3b)" cg \
  '  if (pushfilter != "") {' \
  '  if (0) {'
add 55 "check-ci-guards.sh accepts any branches value of push (only [\"**\"] is allowed; TL finding 3b)" cg \
  '&& $0 !~ allbranches)' \
  '&& 0)'
add 56 "check-ci-guards.sh no longer refuses a flow-style on: block (TL finding 3b)" cg \
  '  if (flowon) {' \
  '  if (0) {'
add 57 "check-ci-guards.sh no longer requires a pull_request trigger (TL finding 3b)" cg \
  '  if (!seen["pull_request"]) {' \
  '  if (0) {'
add 58 "check-ci-guards.sh never runs the bound step list check of arch-gate (TL finding 3c)" cg \
  '  if ! arch_steps_ok arch-gate; then' \
  '  if false; then'
add 59 "the bound step list lets a step AFTER the gate through (TL finding 3c)" cg \
  '  for (j = 1; j <= n || j <= nwant; j++) {' \
  '  for (j = 1; j <= nwant; j++) {'
add 60 "arch-gate.sh accepts ARCH_GATE_BIN in GitHub Actions (/bin/true makes every run green; TL finding 3a)" gate \
  'for hook in ARCH_GATE_ROOT ARCH_GATE_CONFIG ARCH_GATE_BASELINE ARCH_GATE_BIN; do' \
  'for hook in ARCH_GATE_ROOT ARCH_GATE_CONFIG ARCH_GATE_BASELINE; do'
add 61 "arch-gate.sh accepts ARCH_GATE_ROOT in GitHub Actions (TL finding 3a)" gate \
  'for hook in ARCH_GATE_ROOT ARCH_GATE_CONFIG ARCH_GATE_BASELINE ARCH_GATE_BIN; do' \
  'for hook in ARCH_GATE_CONFIG ARCH_GATE_BASELINE ARCH_GATE_BIN; do'
add 62 "arch-gate.sh accepts ARCH_GATE_CONFIG in GitHub Actions (TL finding 3a)" gate \
  'for hook in ARCH_GATE_ROOT ARCH_GATE_CONFIG ARCH_GATE_BASELINE ARCH_GATE_BIN; do' \
  'for hook in ARCH_GATE_ROOT ARCH_GATE_BASELINE ARCH_GATE_BIN; do'
add 63 "arch-gate.sh accepts ARCH_GATE_BASELINE in GitHub Actions (TL finding 3a)" gate \
  'for hook in ARCH_GATE_ROOT ARCH_GATE_CONFIG ARCH_GATE_BASELINE ARCH_GATE_BIN; do' \
  'for hook in ARCH_GATE_ROOT ARCH_GATE_CONFIG ARCH_GATE_BIN; do'
# Mutants 64 to 81 (S-RAW-0, VEZHA-29): the three rules diesel-raw-escape, sql-file-outside-migrations and
# embed-migrations-outside-adapter, and the PR guard's reading of the new config entries. The killing check of each is named
# in rust-backend/TESTING.md, section "VEZHA-29 S-RAW-0" (section 16 of test-arch-gate.sh, the bad fixture's expected.txt
# and test-baseline-guard.sh).
add 64 "diesel-raw-escape exempts the adapter again (the blind spot the rule closes)" tool/src/visit.rs \
  $'    fn escape(&mut self, what: &str, line: usize) {\n        let rule = if self.in_test() {' \
  $'    fn escape(&mut self, what: &str, line: usize) {\n        if self.cx.in_adapter_sql {\n            return;\n        }\n        let rule = if self.in_test() {'
add 65 "diesel-raw-escape no longer sees the path form diesel::sql_query / use diesel::sql_query" tool/src/visit.rs \
  '|| (n >= 2 && last == "sql_query")' \
  '|| (n >= 3 && last == "sql_query")'
add 66 "diesel-raw-escape no longer sees the .sql(..) method of SqlLiteral" tool/src/visit.rs \
  'matches!(name, "sql" | "push_sql") && arity == 1' \
  'matches!(name, "push_sql") && arity == 1'
add 67 "an escape hatch in test code is counted as production (the twin is not informational)" tool/src/visit.rs \
  $'        let rule = if self.in_test() {\n            rules::DIESEL_RAW_ESCAPE_TEST\n        } else {\n            rules::DIESEL_RAW_ESCAPE\n        };' \
  '        let rule = rules::DIESEL_RAW_ESCAPE;'
add 68 "the SQL file walk skips hidden directories" tool/src/sqlfiles.rs \
  'if matches!(name.as_str(), ".git" | "target" | "node_modules")' \
  $'if name.starts_with(\x27.\x27) || matches!(name.as_str(), "target" | "node_modules")'
add 69 "a SQL file in ANY directory called migrations is allowed (the glob is not the rule)" tool/src/sqlfiles.rs \
  'globs.iter().any(|g| glob::matches(g, rel))' \
  'globs.iter().any(|g| glob::matches(g, rel)) || rel.contains("/migrations/")'
add 70 "the operator list admits every SQL file of the directory of a listed script" tool/src/sqlfiles.rs \
  '!allowed.contains(f.as_str()) &&' \
  $'!allowed.iter().any(|a| a.rsplit_once(\x27/\x27).map(|x| x.0) == f.rsplit_once(\x27/\x27).map(|x| x.0)) &&'
add 71 "an include_str! path that cannot be resolved counts as inside the migrations" tool/src/visit.rs \
  '.is_some_and(|r| crate::sqlfiles::in_migrations(self.cx.migration_globs, r));' \
  '.is_none_or(|r| crate::sqlfiles::in_migrations(self.cx.migration_globs, r));'
add 72 "an include_str! of a SQL file outside the migrations is not reported" tool/src/visit.rs \
  'if !inside {' \
  'if !inside && false {'
add 73 "the migration facility is allowed in every crate" tool/src/visit.rs \
  $'    fn migration(&mut self, what: &str, line: usize) {\n        if self.cx.in_adapter_sql {' \
  $'    fn migration(&mut self, what: &str, line: usize) {\n        if true {'
add 74 "a diesel_migrations dependency outside the adapter is not looked at" tool/src/main.rs \
  'if dep == "diesel_migrations"' \
  'if dep == "diesel_migrations_never"'
add 75 "the test-code twins of the new rules are counted (they fail the gate)" tool/src/main.rs \
  '.chain(ALWAYS_INFORMATIONAL.iter().copied())' \
  '.chain(ALWAYS_INFORMATIONAL.iter().copied().take(0))'
add 76 "diesel-raw-escape becomes informational (the gate stops counting it)" tool/src/main.rs \
  '&[rules::DIESEL_RAW_ESCAPE_TEST, rules::EMBED_MIGRATIONS_TEST];' \
  '&[rules::DIESEL_RAW_ESCAPE, rules::DIESEL_RAW_ESCAPE_TEST, rules::EMBED_MIGRATIONS_TEST];'
add 77 "an allow entry for a SQL file that is gone is tolerated (a dead allowance)" tool/src/sqlfiles.rs \
  'if !found.contains(allow.file.as_str()) {' \
  'if false && !found.contains(allow.file.as_str()) {'
add 78 "the SQL file walk enters a nested git checkout" tool/src/sqlfiles.rs \
  '|| path.join(".git").exists()' \
  '|| false'
add 79 "baseline_guard.py no longer reads [[sql_file_allow]] (a new operator script goes through)" bg \
  '("sql_file_allow", ("file",))):' \
  '("sql_file_allow_off", ("file",))):'
add 80 "baseline_guard.py no longer compares settings.sql_migration_globs" bg \
  '"infra_allowed_layers", "sql_migration_globs", "sql_file_skip_dirs"):' \
  '"infra_allowed_layers", "sql_file_skip_dirs"):'
add 81 "baseline_guard.py no longer compares settings.sql_file_skip_dirs" bg \
  '"infra_allowed_layers", "sql_migration_globs", "sql_file_skip_dirs"):' \
  '"infra_allowed_layers", "sql_migration_globs"):'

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

copy_ci_tree() { # copy_ci_tree <dir>: a throwaway copy of the CI scripts and the files their self-tests read (bg / bgsh / cg mutants)
  local d=$1
  mkdir -p "$d/ci" "$d/scripts" "$d/docker" "$d/rust-backend/crates/vezha-backend/tests" "$d/agent/tests"
  cp -R "$root/scripts/ci" "$d/scripts/"
  cp -R "$root/ci/." "$d/ci/"
  cp -R "$root/.github" "$d/"
  # test-ci-guard-calls.sh reads proto/conformance (the conformance guard of check-ci-guards.sh); the copy lacked it, so the
  # control run of the cg mutants was red on the UNMUTATED copy (found by S-RAW-0 when it ran this script)
  mkdir -p "$d/proto"
  cp -R "$root/proto/." "$d/proto/"
  cp "$root/Dockerfile.production" "$root/Dockerfile.tests" "$d/"
  cp "$root/docker/Dockerfile.agent-linux" "$d/docker/"
  cp "$root/rust-backend/clippy.toml" "$d/rust-backend/"
  cp "$root/rust-backend/crates/vezha-backend/Cargo.toml" "$d/rust-backend/crates/vezha-backend/"
  cp "$root/rust-backend/crates/vezha-backend/tests/clippy_threshold_canary.rs" "$d/rust-backend/crates/vezha-backend/tests/"
  cp "$root/agent/clippy.toml" "$root/agent/Cargo.toml" "$d/agent/"
  cp "$root/agent/tests/clippy_threshold_canary.rs" "$d/agent/tests/"
}
ci_selftest() { # ci_selftest <dir> <bg|bgsh|cg>
  if [ "$2" = cg ]; then
    bash "$1/scripts/ci/test-ci-guard-calls.sh" >"$work/st.log" 2>&1
  else
    bash "$1/scripts/ci/test-baseline-guard.sh" >"$work/st.log" 2>&1
  fi
}
want_ci=0
for i in "${!ids[@]}"; do
  case "${files[$i]}" in bg | bgsh | cg) case " ${ARCH_MUTANTS:-${ids[$i]}} " in *" ${ids[$i]} "*) want_ci=1 ;; esac ;; esac
done
if [ "$want_ci" -eq 1 ]; then
  copy_ci_tree "$work/cc"
  for kind in bg cg; do
    if ! ci_selftest "$work/cc" "$kind"; then
      tail -n 20 "$work/st.log" >&2
      echo "FAIL: the $kind self-test is red on the UNMUTATED copy; its mutants mean nothing" >&2
      exit 1
    fi
  done
  rm -rf "$work/cc"
  echo "control: test-baseline-guard.sh and test-ci-guard-calls.sh green"
fi

survivors=0 killed=0 total=0
for i in "${!ids[@]}"; do
  id=${ids[$i]}
  case " ${ARCH_MUTANTS:-$id} " in *" $id "*) ;; *) continue ;; esac
  total=$((total + 1))
  d="$work/m$id"
  kind=${files[$i]}
  case "$kind" in
    bg | bgsh | cg)
      copy_ci_tree "$d"
      case "$kind" in
        bg) subst "$d/scripts/ci/baseline_guard.py" "${olds[$i]}" "${news[$i]}" ;;
        bgsh) subst "$d/scripts/ci/baseline-guard.sh" "${olds[$i]}" "${news[$i]}" ;;
        cg) subst "$d/scripts/ci/check-ci-guards.sh" "${olds[$i]}" "${news[$i]}" ;;
      esac
      if ci_selftest "$d" "$kind"; then green=1; else green=0; fi
      ;;
    *)
      copy_tree "$d"
      if [ "$kind" = gate ]; then
        subst "$d/scripts/ci/arch-gate.sh" "${olds[$i]}" "${news[$i]}"
        cp "$control_bin" "$bin"
      else
        subst "$d/${files[$i]}" "${olds[$i]}" "${news[$i]}"
        build "$d" || { echo "FAIL: mutant $id does not compile" >&2; exit 2; }
      fi
      if selftest "$d/scripts/ci/arch-gate.sh"; then green=1; else green=0; fi
      ;;
  esac
  if [ "$green" -eq 1 ]; then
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
