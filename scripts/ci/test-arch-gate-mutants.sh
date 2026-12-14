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
add 6 "skip a directory (sub/) while collecting sources (an orphan file in it is never scanned)" tool/src/main.rs \
  'if name != ".git"' \
  'if name != ".git" && name != "sub"'
add 7 "no directory recursion" tool/src/main.rs \
  'collect_rs(&path, out);' \
  'let _ = &path;'
add 8 "file-size limit doubled" tool/src/main.rs \
  'if lines > config.settings.size_limit_lines {' \
  'if lines > config.settings.size_limit_lines * 2 {'
add 9 "a *_test file name exempts a production module (QA finding 1)" tool/src/main.rs \
  '!production.contains(path)' \
  '!production.contains(path) || in_crate.contains("_test")'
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
  '    for key in ("sql_adapter_globs", "infra_allowed_layers", "sql_migration_globs", "sql_file_skip_dirs",' \
  '    for key in ("infra_allowed_layers", "sql_migration_globs", "sql_file_skip_dirs",'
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
  'elif kind in ("allow_sql", "ignore") and date_later(' \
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
  'matches!(name, "sql" | "push_sql" | "push_identifier") && arity == 1' \
  'matches!(name, "push_sql" | "push_identifier") && arity == 1'
add 67 "an escape hatch in test code is counted as production (the twin is not informational)" tool/src/visit.rs \
  $'        let rule = if self.in_test() {\n            rules::DIESEL_RAW_ESCAPE_TEST\n        } else {\n            rules::DIESEL_RAW_ESCAPE\n        };' \
  '        let rule = rules::DIESEL_RAW_ESCAPE;'
add 68 "the file walk skips hidden directories" tool/src/files.rs \
  'if name == ".git"' \
  $'if name.starts_with(\x27.\x27)'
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
  $'    rules::UNKNOWN_DB_SINK_TEST,\n];' \
  $'    rules::UNKNOWN_DB_SINK_TEST,\n    rules::DIESEL_RAW_ESCAPE,\n];'
add 77 "an allow entry for a SQL file that is gone is tolerated (a dead allowance)" tool/src/sqlfiles.rs \
  'if !found.contains(allow.file.as_str()) {' \
  'if false && !found.contains(allow.file.as_str()) {'
add 78 "the file walk enters a nested git checkout" tool/src/files.rs \
  '|| path.join(".git").exists()' \
  '|| false'
add 79 "baseline_guard.py no longer reads [[sql_file_allow]] (a new operator script goes through)" bg \
  '("sql_file_allow", ("file",)),' \
  '("sql_file_allow_off", ("file",)),'
add 80 "baseline_guard.py no longer compares settings.sql_migration_globs" bg \
  '    for key in ("sql_adapter_globs", "infra_allowed_layers", "sql_migration_globs", "sql_file_skip_dirs",' \
  '    for key in ("sql_adapter_globs", "infra_allowed_layers", "sql_file_skip_dirs",'
add 81 "baseline_guard.py no longer compares settings.sql_file_skip_dirs" bg \
  '    for key in ("sql_adapter_globs", "infra_allowed_layers", "sql_migration_globs", "sql_file_skip_dirs",' \
  '    for key in ("sql_adapter_globs", "infra_allowed_layers", "sql_migration_globs",'
# (the dry pass `check_targets` below runs before the first build: a mutant whose old text has gone stale, as 42 did when S-RAW-0
# extended the tuple it targets, stops the run in seconds instead of after the mutants before it)
# Mutants 82 to 109 (S-RAW-0 independent QA, run8-sraw0-qa): one change each to the code of the three new rules, chosen
# AFTER reading the code and NOT the dev's own list above (the dev's mutants 64 to 81 were each re-planted in another form
# first: 82, 84, 86, 88, 90, 92, 96, 99, 106 are different cuts of the same rules; the rest are code the dev's list never touches).
add 82 "diesel-raw-escape forgets SimpleAsyncConnection (the batch_execute trait of diesel-async)" tool/src/visit.rs \
  $'    "SimpleAsyncConnection",\n];' \
  '];'
add 83 "diesel-raw-escape forgets UncheckedBind" tool/src/visit.rs \
  $'    "UncheckedBind",\n' \
  ''
add 84 "diesel-raw-escape forgets the sql_literal module path (diesel::expression::sql_literal::sql)" tool/src/visit.rs \
  'matches!(segs[n - 2].as_str(), "dsl" | "sql_literal" | "diesel")' \
  'matches!(segs[n - 2].as_str(), "dsl" | "diesel")'
add 85 "diesel-raw-escape forgets Statement::from_sql_and_values" tool/src/visit.rs \
  '("Statement", "from_string" | "from_sql_and_values")' \
  '("Statement", "from_string")'
add 86 "diesel-raw-escape forgets the push_sql method (AstPass)" tool/src/visit.rs \
  'matches!(name, "sql" | "push_sql" | "push_identifier") && arity == 1' \
  'matches!(name, "sql" | "push_identifier") && arity == 1'
add 87 "diesel-raw-escape flags a .sql(..) method with any number of arguments (look-alikes)" tool/src/visit.rs \
  'matches!(name, "sql" | "push_sql" | "push_identifier") && arity == 1' \
  'matches!(name, "sql" | "push_sql" | "push_identifier") && arity >= 1'
add 88 "the macro-body scanner needs two arguments for the bare sql_query(..)" tool/src/visit.rs \
  'id_s == "sql_query" && group.is_some_and(|a| a >= 1)' \
  'id_s == "sql_query" && group.is_some_and(|a| a >= 2)'
add 89 "the call-site check of a bare sql(..) wants the turbofish (the one-argument form of a glob import is missed)" tool/src/visit.rs \
  'n == 1 && name == "sql" && (turbofish || node.args.len() == 1)' \
  'n == 1 && name == "sql" && turbofish'
add 90 "the call-site check of alias::sql::<T>(..) is dropped" tool/src/visit.rs \
  '|| n >= 2 && name == "sql" && turbofish && !named_dsl' \
  '|| n >= 2 && name == "sql" && turbofish && !named_dsl && false'
add 91 "the migration facility check forgets diesel::migration::*" tool/src/visit.rs \
  '|| (first == "diesel" && segs.get(1).is_some_and(|s| s == "migration"))' \
  '|| false'
add 92 "the migration facility check forgets HarnessWithOutput" tool/src/visit.rs \
  $'    "HarnessWithOutput",\n];' \
  '];'
add 93 "an include_str! of a SQL file in TEST code is a production finding" tool/src/visit.rs \
  $'        if !self.in_test()\n            && let Some(file) = lits.iter()' \
  $'        if true\n            && let Some(file) = lits.iter()'
add 94 "include path resolution does not collapse .. (a path through migrations/.. reads as inside)" tool/src/sqlfiles.rs \
  $'            ".." => {\n                parts.pop()?;\n            }' \
  $'            ".." => {\n                parts.push("..");\n            }'
add 95 "env!(CARGO_MANIFEST_DIR) paths resolve against the including file, not the crate" tool/src/sqlfiles.rs \
  $'    let base = if manifest_dir {\n        crate_dir.to_string()' \
  $'    let base = if manifest_dir {\n        file_rel.rsplit_once(\x27/\x27).map_or(String::new(), |(dir, _)| dir.to_string())'
add 96 "the SQL extension list forgets .ddl" tool/src/sqlfiles.rs \
  '"sql", "psql", "pgsql", "plpgsql", "ddl", "dml",' \
  '"sql", "psql", "pgsql", "plpgsql", "dml",'
add 97 "the SQL extension list forgets .plpgsql" tool/src/sqlfiles.rs \
  '"sql", "psql", "pgsql", "plpgsql", "ddl", "dml",' \
  '"sql", "psql", "pgsql", "ddl", "dml",'
add 98 "the SQL extension is compared case-sensitively (.SQL escapes)" tool/src/sqlfiles.rs \
  'parts.map(str::to_ascii_lowercase).collect();' \
  'parts.map(str::to_string).collect();'
add 173 "the SQL extension of a string literal is compared case-sensitively" tool/src/sqlfiles.rs \
  '.is_some_and(|(_, ext)| SQL_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))' \
  '.is_some_and(|(_, ext)| SQL_EXTENSIONS.contains(&ext))'
add 99 "the file walk skips node_modules but no longer target" tool/src/files.rs \
  '|| (name == "target" && has_cargo)' \
  '|| false'
add 100 "a listed operator script also admits a file whose path merely ENDS with the listed path" tool/src/sqlfiles.rs \
  '!allowed.contains(f.as_str()) &&' \
  '!allowed.iter().any(|a| f.ends_with(*a)) &&'
add 101 "the migrations glob check does not read the glob (the rule never finds a file outside)" tool/src/sqlfiles.rs \
  'globs.iter().any(|g| glob::matches(g, rel))' \
  'globs.iter().any(|g| !g.is_empty())'
add 102 "[[sql_file_allow]] paths are not checked (a glob or a non-SQL file is accepted)" tool/src/config.rs \
  '            check_sql_file_path(&a.file)?;' \
  '            let _ = check_sql_file_path(&a.file);'
add 103 "a migrations glob of two segments is accepted" tool/src/config.rs \
  'if parts.len() < 3 {' \
  'if parts.len() < 2 {'
add 104 "[[sql_file_allow]] approval is not checked" tool/src/config.rs \
  $'            if !approval_is_reference(&a.approval) {\n                return Err(format!(\n                    "[[sql_file_allow]]' \
  $'            if false && !approval_is_reference(&a.approval) {\n                return Err(format!(\n                    "[[sql_file_allow]]'
add 105 "sql_file_skip_dirs accepts an absolute path or a trailing slash (the empty-segment test; the two explicit tests were redundant with it, the QA's equivalent survivor, and are gone)" tool/src/config.rs \
  $'                || d.split(\x27/\x27).any(|p| p.is_empty() || p == "." || p == "..");' \
  $'                || d.split(\x27/\x27).any(|p| p == "." || p == "..");'
add 106 "the embed-migrations twin is counted (only the diesel-raw-escape twin stays informational)" tool/src/main.rs \
  $'    rules::EMBED_MIGRATIONS_TEST,\n    rules::UNKNOWN_DB_SINK_TEST,\n];' \
  $'    rules::UNKNOWN_DB_SINK_TEST,\n];'
add 107 "diesel-raw-escape decides test code by the file only (an inline #[cfg(test)] module is production)" tool/src/visit.rs \
  $'    fn escape(&mut self, what: &str, line: usize) {\n        let rule = if self.in_test() {' \
  $'    fn escape(&mut self, what: &str, line: usize) {\n        let rule = if self.cx.file_is_test {'
add 108 "a diesel_migrations build-dependency is not counted (only the normal table)" tool/src/main.rs \
  'if dep == "diesel_migrations"' \
  $'if dep == "diesel_migrations" \x26\x26 section != "build-dependencies"'
add 109 "the PR guard no longer compares settings.sql_adapter_globs" bg \
  'for key in ("sql_adapter_globs", "infra_allowed_layers",' \
  'for key in ("infra_allowed_layers",'

# ---- S-RAW-0b (VEZHA-29, the holes of the QA of S-RAW-0): one mutant per new check, 110 on
# hole 1: aliases and renames
add 110 "a path that resolves (through an alias) to an escape hatch is no longer flagged where it is used" tool/src/visit.rs \
  'if let Some(what) = self.resolved_escape(segs) {' \
  'if let Some(what) = None::<String> {'
add 111 "the alias table forgets renames (use .. as ..)" tool/src/alias.rs \
  '            if name != "_" && !target.is_empty() {' \
  '            if false && name != "_" && !target.is_empty() {'
add 112 "the alias table forgets extern crate renames" tool/src/alias.rs \
  '                if alias != "_" {' \
  '                if false && alias != "_" {'
add 113 "the alias resolution drops the rest of the path (d::sql resolves to diesel::dsl)" tool/src/alias.rs \
  'next.extend_from_slice(&current[i + 1..]);' \
  'next.extend_from_slice(&current[current.len()..]);'
add 114 "the alias collector does not read the use items inside macro bodies" tool/src/alias.rs \
  '        self.tokens(node.tokens.clone());' \
  '        let _ = &node.tokens;'
add 115 "the fail-closed lexical reading of unreadable macro bodies is off" tool/src/visit.rs \
  '&& let Some((name, line)) = lexical_escape(&tokens)' \
  '&& let Some((name, line)) = None::<(String, usize)>'
add 116 "no file counts as one that mentions diesel (the lexical reading never applies)" tool/src/main.rs \
  'diesel_file: text.contains("diesel"),' \
  'diesel_file: false,'
add 117 "the calling of an alias of an escape hatch (use diesel::dsl::sql as raw; raw::<T>(..)) is not judged" tool/src/visit.rs \
  '        if let Some(target) = hit {' \
  '        if let Some(target) = None::<String> {'
# hole 2
add 118 "AstPass::push_sql / QueryBuilder::push_identifier are not seen in path form" tool/src/visit.rs \
  '        || (n >= 2 && AST_PASS_METHODS.contains(&last))' \
  '        || false'
add 119 "<AstPass<Pg>>::push_sql (a qualified self type) is not seen" tool/src/visit.rs \
  '            if node.qself.is_some()' \
  '            if false && node.qself.is_some()'
add 120 "push_identifier is not a text method of the path form" tool/src/visit.rs \
  'const AST_PASS_METHODS: &[&str] = &["push_sql", "push_identifier", "begin_transaction_sql"];' \
  'const AST_PASS_METHODS: &[&str] = &["push_sql", "begin_transaction_sql"];'
# hole 3
add 121 "a typed-binding macro may be declared in any module (the place list is not checked)" tool/src/visit.rs \
  '        if !self.cx.binding_ok {' \
  '        if false && !self.cx.binding_ok {'
add 122 "a sql_name may be any text (the shape is not checked)" tool/src/visit.rs \
  '            Some(v) if valid_sql_name(v) => {}' \
  '            Some(_) => {}'
add 123 "an operator macro may splice any text (the operator list is not checked)" tool/src/visit.rs \
  '                Some(t) if valid_operator(&t, self.cx.operator_tokens) => {}' \
  '                Some(_) => {}'
add 124 "an operator may be padded with any number of spaces" tool/src/visit.rs \
  $'    let inner = inner.strip_suffix(\x27 \x27).unwrap_or(inner);' \
  '    let inner = inner.trim();'
add 125 "the #[sql_name = ..] attribute form is not read" tool/src/visit.rs \
  '        if path.is_ident("sql_name")' \
  '        if false && path.is_ident("sql_name")'
add 126 "the sql_name of a macro body (define_sql_function!, table!) is not read" tool/src/visit.rs \
  '            self.sql_names(&node.tokens);' \
  '            let _ = &node.tokens;'
add 127 "#[declare_sql_function] is not a typed-binding declaration" tool/src/visit.rs \
  '.is_some_and(|s| s.ident == "declare_sql_function")' \
  '.is_some_and(|_| false)'
# hole 4
add 128 "include! is not followed (an included file is read as test code when a #[cfg(test)] mod names it)" tool/src/tree.rs \
  '                    self.file(&target, modpath, include_test, primary, false, Some(&base));' \
  '                    let _ = (&target, include_test);'
add 129 "a file reached through a test path first stays test code when production reaches it later" tool/src/tree.rs \
  '            Some(info) if info.test && !test => info.test = false,' \
  '            Some(info) if false && info.test && !test => info.test = false,'
add 130 "a file outside the crate directory (#[path], include!) is never loaded" tool/src/tree.rs \
  '        if self.failed.contains(path) || !inside || !path.is_file() {' \
  '        if true {'
add 131 "the crate walk skips dot-directories again" tool/src/main.rs \
  '            if name != ".git"' \
  $'            if name != ".git" \x26\x26 !name.starts_with(\x27.\x27)'
add 132 "the crate walk skips every directory called target (src/target/mod.rs is never read)" tool/src/main.rs \
  '                && !(name == "target" && has_cargo)' \
  '                && name != "target"'
add 133 "the unreachable-rust-file rule is off" tool/src/main.rs \
  '        if reached.contains(&abs) || exempt(rel) {' \
  '        if true {'
add 134 "a [[rust_out_of_scope]] directory exempts nothing" tool/src/main.rs \
  '        if reached.contains(&abs) || exempt(rel) {' \
  '        if reached.contains(&abs) {'
add 135 "an include! the checker cannot locate is not a finding" tool/src/tree.rs \
  '                    if !include_test {' \
  '                    if false && !include_test {'
add 136 "the file universe ignores git ls-files (a tracked file under a skipped directory is invisible)" tool/src/files.rs \
  '    if let Some(tracked) = tracked(root) {' \
  '    if let Some(tracked) = None::<Vec<String>> {'
add 137 "a path in cfg_attr(.., path = \"..\") is not read" tool/src/tree.rs \
  '                .find_map(from_meta),' \
  '                .find_map(|_| None),'
add 138 "every directory called target is skipped by the file walk (not only cargo's)" tool/src/files.rs \
  '|| (name == "target" && has_cargo)' \
  '|| name == "target"'
add 139 "every directory called node_modules is skipped by the file walk" tool/src/files.rs \
  '|| (name == "node_modules" && has_package_json)' \
  '|| name == "node_modules"'
# hole 5
add 140 "Command::new is not judged" tool/src/visit.rs \
  '            if self.is_command_new(&segs) {' \
  '            if false && self.is_command_new(&segs) {'
add 141 "Command::new in a free-form macro body is not judged" tool/src/visit.rs \
  '                        && self.is_command_new(&segs)' \
  '                        && false'
add 142 "a foreign-function block is not a sink" tool/src/visit.rs \
  '            if !self.cx.ffi_ok {' \
  '            if false && !self.cx.ffi_ok {'
add 143 "the functions of the database client libraries are not recognised" tool/src/visit.rs \
  '                    && DB_FFI_PREFIXES.iter().any(|p| name.starts_with(p))' \
  '                    && false'
add 144 "the name of a database client library is not a sink" tool/src/visit.rs \
  '            && DB_LIBRARIES.iter().any(|l| lower.starts_with(l))' \
  '            && false'
add 145 "#[link(name = \"pq\")] is not a sink" tool/src/visit.rs \
  '                    if DB_LINK_NAMES.iter().any(|n| lower.contains(n)) {' \
  '                    if false {'
add 146 "a crate is a database crate only by its exact name (the name parts are ignored)" tool/src/dbdeps.rs \
  '        .find(|p| n.contains(&normalise(p)))' \
  '        .find(|_| false)'
add 147 "the allow list of a manifest allows nothing (every database dependency fails)" tool/src/dbdeps.rs \
  '            if allow.contains(&name) {' \
  '            if false && allow.contains(&name) {'
add 148 "an allowance for a dependency that is gone is tolerated" tool/src/dbdeps.rs \
  '            if !declared.contains(name) {' \
  '            if false && !declared.contains(name) {'
add 149 "[workspace.dependencies] is not read" tool/src/main.rs \
  '        .and_then(|w| w.get("dependencies"))
        .and_then(|v| v.as_table())
    {
        tables.push(("workspace.dependencies".to_string(), table));' \
  '        .and_then(|w| w.get("dependencies_off"))
        .and_then(|v| v.as_table())
    {
        tables.push(("workspace.dependencies".to_string(), table));'
add 150 "a renamed dependency (package = \"..\") is judged by its key, not by the crate it is" tool/src/main.rs \
  $'            let mut name = dep\n                .get("package")\n                .and_then(|p| p.as_str())\n                .unwrap_or(key)\n                .to_string();' \
  $'            let mut name = key.to_string();'
add 151 "the name check of a database crate is a no-op when the lists are empty only (an empty db_crate_allow is an error)" tool/src/dbdeps.rs \
  '    if config.settings.db_crate_names.is_empty() && config.settings.db_crate_name_parts.is_empty() {' \
  '    if true {'
# findings 6 to 10
add 152 "a driver method path used as a function value is not a call" tool/src/visit.rs \
  '            if !is_callee && n >= 2 && call_min_args(&name).is_some() {' \
  '            if false && !is_callee && n >= 2 && call_min_args(&name).is_some() {'
add 153 "a call through a method path is judged twice (the callee is not told from a value)" tool/src/visit.rs \
  '        let is_callee = std::ptr::from_ref(node) as usize == self.callee;' \
  '        let is_callee = false;'
add 154 "a raw identifier (r#sql_query) is not the same name" tool/src/visit.rs \
  '    match text.strip_prefix("r#") {' \
  '    match None::<&str> {'
add 155 "any attribute path that ends in ::test makes the item test code" tool/src/tree.rs \
  '        .any(|p| p.len() == segs.len() && p.iter().zip(&segs).all(|(a, b)| a == b))' \
  '        .any(|p| p.len() == segs.len() && p.iter().zip(&segs).all(|(a, b)| a == b) || segs.last().is_some_and(|s| s == "test"))'
add 156 "a SQL extension is looked for in the last component only (x.sql.txt is not a SQL file)" tool/src/sqlfiles.rs \
  '    exts.iter().any(|e| SQL_EXTENSIONS.contains(&e.as_str()))' \
  '    exts.last().is_some_and(|e| SQL_EXTENSIONS.contains(&e.as_str()))'
add 157 "the SQL extension list forgets .dml" tool/src/sqlfiles.rs \
  '"ddl", "dml", "sqlx", "sqlt",' \
  '"ddl", "sqlx", "sqlt",'
add 158 "the SQL extension list forgets .sqlx, .sqlt and .pls" tool/src/sqlfiles.rs \
  '"ddl", "dml", "sqlx", "sqlt", "pls",' \
  '"ddl", "dml", "pks",'
add 159 "a SQL file named by a path literal in production code is not a finding" tool/src/visit.rs \
  '            && crate::sqlfiles::ends_with_sql_ext(value)' \
  '            && false'
add 160 "include_str! of a SQL file inside a free-form macro body is not judged" tool/src/visit.rs \
  '                                self.include_check(&macro_name, &g.stream(), line);' \
  '                                let _ = line;'
add 161 "settings.no_sql_waivers does nothing" tool/src/config.rs \
  '        if self.settings.no_sql_waivers {' \
  '        if false && self.settings.no_sql_waivers {'
add 162 "no_sql_waivers refuses [[allow_sql]] but lets an [[ignore]] of a no-raw-SQL rule through" tool/src/config.rs \
  '                .find(|i| crate::NO_WAIVER_RULES.contains(&i.rule.as_str()))' \
  '                .find(|_| false)'
add 163 "a free-text approval of a [[db_crate_allow]] is accepted" tool/src/config.rs \
  $'            if !approval_is_reference(&a.approval) {\n                return bad(' \
  $'            if false {\n                return bad('
add 164 "a wildcard in a [[rust_out_of_scope]] directory is accepted" tool/src/config.rs \
  "                || r.dir.contains(['*', '?', '\\\\'])" \
  '                || false'
# the PR guard of the new settings
add 165 "the PR guard does not notice no_sql_waivers going from true to false" bg \
  '    if bs.get("no_sql_waivers") is True and hs.get("no_sql_waivers") is not True:' \
  '    if False:'
add 166 "the PR guard does not notice a database crate name or part going from the lists" bg \
  '    for key in ("db_crate_names", "db_crate_name_parts", "db_graph_manifests", "db_links", "db_description_parts", "sql_dangerous_functions"):' \
  '    for key in ():'
add 167 "the PR guard does not notice a crate added to an existing [[db_crate_allow]]" bg \
  '                for crate in sorted(set(now[key]["crates"]) - set(was[key]["crates"])):' \
  '                for crate in []:'
add 168 "the PR guard does not read [[rust_out_of_scope]]" bg \
  '("rust_out_of_scope", ("dir",)),' \
  '("rust_out_of_scope_off", ("dir",)),'
add 169 "the PR guard does not compare settings.sql_binding_globs" bg \
  '                "sql_binding_globs", "sql_operator_tokens", "process_spawn_globs", "ffi_extern_globs", "cargo_allowed_sources"):' \
  '                "sql_operator_tokens", "process_spawn_globs", "ffi_extern_globs", "cargo_allowed_sources"):'
add 170 "the PR guard does not compare settings.sql_operator_tokens" bg \
  '                "sql_binding_globs", "sql_operator_tokens", "process_spawn_globs", "ffi_extern_globs", "cargo_allowed_sources"):' \
  '                "sql_binding_globs", "process_spawn_globs", "ffi_extern_globs", "cargo_allowed_sources"):'
add 171 "the PR guard does not compare settings.process_spawn_globs" bg \
  '                "sql_binding_globs", "sql_operator_tokens", "process_spawn_globs", "ffi_extern_globs", "cargo_allowed_sources"):' \
  '                "sql_binding_globs", "sql_operator_tokens", "ffi_extern_globs", "cargo_allowed_sources"):'
add 172 "the PR guard does not compare settings.ffi_extern_globs" bg \
  '                "sql_binding_globs", "sql_operator_tokens", "process_spawn_globs", "ffi_extern_globs", "cargo_allowed_sources"):' \
  '                "sql_binding_globs", "sql_operator_tokens", "process_spawn_globs", "cargo_allowed_sources"):'

# ---- S-RAW-0b QA (run8-sraw0b-qa): 19 mutants of the QA, one per rule the first 173 did not break at this spot. A survivor is a gap
# of the self-test (see rust-backend/TESTING.md, "VEZHA-29 S-RAW-0b QA").
add 174 "QA: any(test, X) counts as test-only (a production module gated by any(test, unix) becomes informational)" tool/src/tree.rs \
  '!args.is_empty() && args.iter().all(implies_test)' \
  '!args.is_empty() && args.iter().any(implies_test)'
add 175 "QA: an operator text may carry any number of leading spaces" tool/src/visit.rs \
  "let inner = text.strip_prefix(' ').unwrap_or(text);" \
  'let inner = text.trim_start();'
add 176 "QA: a sql_name may start with an upper-case letter" tool/src/visit.rs \
  ".is_some_and(|c| c.is_ascii_lowercase() || c == '_')" \
  ".is_some_and(|c| c.is_ascii_alphabetic() || c == '_')"
add 177 "QA: unreachable-rust-file may be waived by an [[ignore]] (it leaves NO_WAIVER_RULES)" tool/src/main.rs \
  '    rules::UNKNOWN_DB_SINK,
    rules::UNREACHABLE_RUST,
    rules::DB_DEPENDENCY,
    rules::EXPORTED_MACRO,
    rules::CFG_UNCOMPILED,
    rules::DEPENDENCY_SOURCE,
];' \
  '    rules::UNKNOWN_DB_SINK,
    rules::DB_DEPENDENCY,
    rules::EXPORTED_MACRO,
    rules::CFG_UNCOMPILED,
    rules::DEPENDENCY_SOURCE,
];'
add 178 "QA: the database-crate rule judges a renamed dependency by its key, not by its package" tool/src/main.rs \
  '            let mut name = dep
                .get("package")
                .and_then(|p| p.as_str())
                .unwrap_or(key)
                .to_string();' \
  '            let mut name = key.to_string();'
add 179 "QA: [workspace.dependencies] is not read by the database-crate rule" tool/src/main.rs \
  '.get("workspace")' \
  '.get("workspace_")'
add 180 "QA, S-RAW-0c: an unreadable Rust file is not set aside in the per-file loop (the later index panics instead of the finding standing alone)" tool/src/main.rs \
  'if !sk.texts.contains_key(path) {' \
  'if false && !sk.texts.contains_key(path) {'
add 181 "QA: an include! whose file cannot be located is not reported" tool/src/tree.rs \
  'if !include_test {' \
  'if false && !include_test {'
add 182 "QA: the file list is the walk only (git ls-files is not united with it)" tool/src/files.rs \
  'if let Some(tracked) = tracked(root) {' \
  'if let Some(tracked) = tracked(root).filter(|_| false) {'
add 183 "QA: the .push_sql(..) method rule needs two arguments" tool/src/visit.rs \
  'if matches!(name, "sql" | "push_sql" | "push_identifier") && arity == 1 {' \
  'if matches!(name, "sql" | "push_sql" | "push_identifier") && arity == 2 {'
add 184 "QA: SimpleAsyncConnection is not an escape type" tool/src/visit.rs \
  '    "UncheckedBind",
    "SimpleConnection",
    "SimpleAsyncConnection",
];' \
  '    "UncheckedBind",
    "SimpleConnection",
];'
add 185 "QA: a SQL extension is looked for in the last dot component only" tool/src/sqlfiles.rs \
  'exts.iter().any(|e| SQL_EXTENSIONS.contains(&e.as_str()))' \
  'exts.last().is_some_and(|e| SQL_EXTENSIONS.contains(&e.as_str()))'
add 186 "QA: a Command::new outside the allow list is not a sink" tool/src/visit.rs \
  '_ if !self.cx.process_ok => self.sink(' \
  '_ if false => self.sink('
add 187 "QA: a foreign-function extern block outside the allow list is not a sink" tool/src/visit.rs \
  'if !self.cx.ffi_ok {' \
  'if false {'
add 188 "QA: a database client library is only recognised in a very short literal" tool/src/visit.rs \
  'value.len() <= 200' \
  'value.len() <= 2'
add 189 "QA: sql_query as the last segment of a path needs three segments" tool/src/visit.rs \
  '|| (n >= 2 && last == "sql_query")' \
  '|| (n >= 3 && last == "sql_query")'
add 190 "QA: a database crate is recognised by a name PREFIX instead of a contained part" tool/src/dbdeps.rs \
  'n.contains(&normalise(p))' \
  'n.starts_with(&normalise(p))'
add 191 "QA: a file loaded on demand that does not parse as Rust is not reported even when it is a .rs file" tool/src/tree.rs \
  'if path.extension().is_some_and(|e| e == "rs") {' \
  'if false {'
add 192 "QA: a path whose alias target is a single segment is never an escape (single-segment aliases of glob imports)" tool/src/visit.rs \
  '.find_map(|t| escape_path(t).map(|_| t.join("::")));' \
  '.find_map(|t| (t.len() > 9).then(|| t.join("::")));'

# ---- S-RAW-0c: one mutant per new check (the compiler guard's own mutants are in test-check-sql-lint-mutants.sh)
add 193 "S-RAW-0c: --require-git is ignored (a root without .git is judged by the walk)" tool/src/files.rs \
  'if REQUIRE_GIT.load(std::sync::atomic::Ordering::Relaxed) {' \
  'if false && REQUIRE_GIT.load(std::sync::atomic::Ordering::Relaxed) {'
add 194 "S-RAW-0c: a failing git ls-files is not fatal (the walk of the tree is used again)" tool/src/files.rs \
  '        Ok(o) => crate::die(&format!(' \
  '        Ok(_) => None,
        Ok(o) => crate::die(&format!('
add 195 "S-RAW-0c: a cargo target directory is recognised by nothing but its name (CACHEDIR.TAG is ignored)" tool/src/files.rs \
  'b.starts_with(b"Signature: 8a477f597d28d172789f06886806bc55")' \
  'false && b.starts_with(b"x")'
add 196 "S-RAW-0c: only the DIRECT dependencies of a member are judged against the database lists (a transitive driver passes)" tool/src/dbgraph.rs \
  'let Some(why) = db_reason(config, &graph.pkgs[p]) else {' \
  'let Some(why) = db_reason(config, &graph.pkgs[p]).filter(|_| graph.pkgs[m].deps.contains(&p)) else {'
add 197 "S-RAW-0c: every database package of the graph is allowed (the allow-list is not consulted)" tool/src/dbgraph.rs \
  'if allowed.contains(&pname) {' \
  'if true || allowed.contains(&pname) {'
add 198 "S-RAW-0c: an allowance for a package that is gone from the graph is tolerated" tool/src/dbgraph.rs \
  'if !found_in_entry.contains(&(*idx, normalise(pkg))) {' \
  'if false && !found_in_entry.contains(&(*idx, normalise(pkg))) {'
add 199 "S-RAW-0c: a dependency graph that cannot be read is skipped instead of stopping the run" tool/src/dbgraph.rs \
  'Err(lock) => crate::die(&format!(' \
  'Err(_lock) => continue,
                Err(lock) => crate::die(&format!('
add 200 "S-RAW-0c: #[macro_export] is not recognised" tool/src/visit.rs \
  'a.path().is_ident("macro_export") || {' \
  'false && a.path().is_ident("macro_export") || {'
add 201 "S-RAW-0c: [lib] proc-macro = true is read as false" tool/src/dbdeps.rs \
  '== Some(true)' \
  '== Some(false)'
add 202 "S-RAW-0c: an impl QueryFragment is not recognised" tool/src/visit.rs \
  's.ident == "QueryFragment")' \
  's.ident == "QueryFragmentX")'
add 203 "S-RAW-0c: the schema qualifier of a dangerous function name is not stripped (pg_catalog.pg_ls_dir passes)" tool/src/visit.rs \
  'let last = name.rsplit('\''.'\'').next().unwrap_or(name).to_ascii_lowercase();' \
  'let last = name.to_ascii_lowercase();'
add 204 "S-RAW-0c: a dangerous-name entry with a trailing * matches only the exact prefix text (lo_import passes lo_*)" tool/src/visit.rs \
  'Some(prefix) => last.starts_with(&prefix.to_ascii_lowercase()),' \
  'Some(prefix) => last == prefix.to_ascii_lowercase(),'
add 205 "S-RAW-0c: a place list that names no file is accepted (pre-authorisation of a file that does not exist)" tool/src/main.rs \
  'if !universe.iter().any(|f| glob::matches(g, f)) {' \
  'if false && !universe.iter().any(|f| glob::matches(g, f)) {'
add 206 "S-RAW-0c: the PR guard does not notice sql_dangerous_functions losing an entry" bg \
  '"db_links", "db_description_parts", "sql_dangerous_functions"):' \
  '"db_links", "db_description_parts"):'
add 207 "S-RAW-0c: the PR guard does not read ci/sql-lint/clippy.toml (a path that goes is not weaker)" bg \
  '    if name == SQL_CONFIG_NAME:' \
  '    if False and name == SQL_CONFIG_NAME:'
add 208 "S-RAW-0c: the PR guard accepts a listed inventory entry that becomes safe" bg \
  'if status == "listed" and (pkg, fn) in head and head[(pkg, fn)] != "listed"]' \
  'if False]'
add 209 "S-RAW-0c: the PR guard accepts a new line in an allow-list of the compiled-set check" bg \
  'for line in sorted(plain_lines(head_lines) - plain_lines(base_lines))]' \
  'for line in sorted(plain_lines(head_lines) & set())]'
add 210 "S-RAW-0c: baseline-guard.sh does not hand ci/sql-lint over to the guard" bgsh \
  'if [ -f "ci/sql-lint/$src" ]; then cp "ci/sql-lint/$src" "$work/head/$dst"; fi' \
  'if false; then cp "ci/sql-lint/$src" "$work/head/$dst"; fi'
add 211 "S-RAW-0c: a path-loaded .rs that cannot be read is not reported" tool/src/tree.rs \
  'if path.extension().is_some_and(|x| x == "rs") {' \
  'if false && path.extension().is_some_and(|x| x == "rs") {'

# ---- S-RAW-0d: the typed function library (settings.sql_library_files). 220 and 223 are killed by the unit tests of the checker
# (cargo test, the harness default: "no FAIL line"), the others by section 21 of test-arch-gate.sh or by test-baseline-guard.sh. The mutants of the
# compiler-guard side (the exemption list read by check-sql-lint.sh) are 32 to 50 of scripts/ci/test-check-sql-lint-mutants.sh.
add 212 "S-RAW-0d: the PR guard does not notice sql_library_files gaining a file" bg \
  '    for entry in sorted(set(str_list(head_path, hs, "sql_library_files")) - set(str_list(base_path, bs, "sql_library_files"))):' \
  '    for entry in sorted(set(str_list(head_path, hs, "sql_library_files")) & set()):'
add 213 "S-RAW-0d: no file is a library file (the declarations-only rules never apply)" tool/src/main.rs \
  '.any(|f| f.as_str() == rel.as_str()),' \
  '.any(|f| f.as_str() == "-"),'
add 214 "S-RAW-0d: a library file that does not exist is accepted (pre-authorisation of a file someone creates later)" tool/src/main.rs \
  'if !universe.iter().any(|u| u == f) {' \
  'if false && !universe.iter().any(|u| u == f) {'
add 215 "S-RAW-0d: a free function with a body in a library file is accepted" tool/src/visit.rs \
  '        if self.cx.library {
            self.escape(
                &format!(
                    "a free function' \
  '        if false && self.cx.library {
            self.escape(
                &format!(
                    "a free function'
add 216 "S-RAW-0d: a string literal outside the typed declarations of a library file is accepted" tool/src/visit.rs \
  'if self.cx.library && !self.in_library_macro() {' \
  'if false && self.cx.library && !self.in_library_macro() {'
add 217 "S-RAW-0d: an impl QueryFragment in a library file is accepted (the file is a binding module)" tool/src/visit.rs \
  '&& (!self.cx.binding_ok || self.cx.library)' \
  '&& (!self.cx.binding_ok)'
add 218 "S-RAW-0d: a macro other than the typed declarations in a library file is accepted" tool/src/visit.rs \
  'if self.cx.library && !LIBRARY_MACROS.contains(&name.as_str()) {' \
  'if false && self.cx.library && !LIBRARY_MACROS.contains(&name.as_str()) {'
add 219 "S-RAW-0d: a mod in a library file is accepted" tool/src/visit.rs \
  '        if self.cx.library {
            self.escape(
                &format!(
                    "a `mod {}`' \
  '        if false && self.cx.library {
            self.escape(
                &format!(
                    "a `mod {}`'
add 220 "S-RAW-0d: the whitelist of operator tokens takes any text that starts with :: (a second cast token)" tool/src/config.rs \
  'if t == "::jsonb" {' \
  'if t.starts_with("::") {'
add 221 "S-RAW-0d: the closed list of library macros is widened with format" tool/src/visit.rs \
  '    "joinable",
];' \
  '    "joinable",
    "format",
];'
add 222 "S-RAW-0d: a library file need not be named by sql_binding_globs" tool/src/config.rs \
  'if !self.settings.sql_binding_globs.iter().any(|g| g == f) {' \
  'if false && !self.settings.sql_binding_globs.iter().any(|g| g == f) {'
add 223 "S-RAW-0d: a library file may be a glob (a whole directory of declarations-only files)" tool/src/config.rs \
  'if f.contains(['"'"'*'"'"', '"'"'?'"'"', '"'"'\\'"'"'])' \
  'if f.contains(['"'"'?'"'"', '"'"'\\'"'"'])'


# ---- VEZHA-29 S-RAW-0e: the cfg ranges, the verbs and types, the hidden macros, the dependents and sources of the graph, the statement text pin,
# and the new kinds of the PR guard (the guard code, the manifests, the locks, the library pin, the crate map)
add 224 "S-RAW-0e: cfg(debug_assertions) is read as a predicate no configuration of the guard satisfies" tool/src/cfgrange.rs \
  '"debug_assertions" => debug,' \
  '"debug_assertions" => false,'
add 225 "S-RAW-0e: any target_env is read as satisfied (cfg(all(aarch64, gnu)) is compiled)" tool/src/cfgrange.rs \
  '"target_env" => v == env,' \
  '"target_env" => true,'
add 226 "S-RAW-0e: the twin finding of a raw call under an uncompiled cfg is given in test code only" tool/src/visit.rs \
  ') && !self.in_test()' \
  ') && self.in_test()'
add 227 "S-RAW-0e: Transaction::bind(text, params) needs three arguments to be a database call" tool/src/visit.rs \
  '| "bind" | "bind_raw" => 2,' \
  '| "bind" | "bind_raw" => 3,'
add 228 "S-RAW-0e: the __diesel_* hidden macros are matched by a prefix that no macro has" tool/src/visit.rs \
  'name.starts_with("__diesel_")' \
  'name.starts_with("__diesel_zz")'
add 229 "S-RAW-0e: CollectedQuery is not an escape type" tool/src/visit.rs \
  '    "BoxedCloneSqlQuery",
    "CollectedQuery",' \
  '    "BoxedCloneSqlQuery",'
add 230 "S-RAW-0e: a [[db_dependents_allow]] entry for a package that depends on no database package is tolerated" tool/src/dbgraph.rs \
  '        if !seen.contains(pkg) {' \
  '        if false && !seen.contains(pkg) {'
add 231 "S-RAW-0e: a package from a git or private-registry source is accepted" tool/src/dbgraph.rs \
  'Some(s) if allowed.iter().any(|a| s == a) => continue,' \
  'Some(_) => continue,'
add 232 "S-RAW-0e: the text of a counted SQL literal is not recorded for the pin" tool/src/visit.rs \
  'if matches!(rule, rules::RAW_SQL_LITERAL | rules::RAW_SQL_IN_ADAPTER) {' \
  'if false {'
add 233 "S-RAW-0e: the gate does not compare the statement texts with their pin" gate \
  'if [ "$mode" != report ] && { [ -z "${ARCH_GATE_ROOT:-}" ] || [ -f "$text_pin" ]; }; then' \
  'if false; then'
add 234 "S-RAW-0e: --refresh takes a changed statement text into the pin without --allow-increase" gate \
  'if [ -f "$text_pin" ] && [ "$allow_increase" -eq 0 ]; then' \
  'if false; then'
add 235 "S-RAW-0e: a new [[crate]] of the map is free again (PR guard)" bg \
  'elif kind == "crate" and key not in was:' \
  'elif False and kind == "crate" and key not in was:'
add 236 "S-RAW-0e: the guard code is not judged (the list of guard paths is empty) (PR guard)" bgsh \
  "  'scripts/ci/check-*' scripts/ci/sql_lint.py" \
  "  scripts/ci/sql_lint.py"
add 237 "S-RAW-0e: a Cargo.lock package from a git or another registry is not a finding (PR guard)" bg \
  'for lock, pkg, version, source in sorted(head - base) if source != CRATES_IO]' \
  'for lock, pkg, version, source in sorted(head - base) if False]'
add 238 "S-RAW-0e: a new dependency of a Cargo manifest is not a finding (PR guard)" bg \
  '        if was is None:
            what = ' \
  '        if False:
            what = '
add 239 "S-RAW-0e: a package added to [[db_dependents_allow]] is not a finding (PR guard)" bg \
  'elif kind == "db_dependents_allow":' \
  'elif False:'
add 240 "S-RAW-0e: a new safe line of the inventory is not a finding (PR guard)" bg \
  'if (pkg, fn) not in base and not status.startswith("listed")]' \
  'if False]'
add 241 "S-RAW-0e: a binding that is new in the library pin is not a finding (PR guard)" bg \
  '    new = entries(head_lines) - entries(base_lines)' \
  '    new = entries(head_lines) - entries(head_lines)'
add 242 "S-RAW-0e: a source added to settings.cargo_allowed_sources is not a finding (PR guard)" bg \
  '"ffi_extern_globs", "cargo_allowed_sources"):' \
  '"ffi_extern_globs"):'

# ---- VEZHA-29 S-RAW-0f: the one inert `impl SimpleConnection` ([[inert_connection_impl]]: file, type and the tokens of the whole impl)
add 243 "S-RAW-0f: an inert impl matches by file and type only (the tokens are not compared)" tool/src/visit.rs \
  '.find(|i| self.cx.inert[*i].tokens == flat);' \
  '.find(|i| self.cx.inert[*i].tokens == flat || true);'
add 244 "S-RAW-0f: the type of the entry is not compared (any impl in the file is the pinned one)" tool/src/visit.rs \
  'e.file == self.cx.rel && e.type_name == name' \
  'e.file == self.cx.rel'
add 245 "S-RAW-0f: the file of the entry is not compared (an impl of that type anywhere is the pinned one)" tool/src/visit.rs \
  'e.file == self.cx.rel && e.type_name == name' \
  'e.type_name == name'
add 246 "S-RAW-0f: the body of a pinned impl is not visited (only its trait path is exempt)" tool/src/visit.rs \
  'self.visit_impl_item(item);' \
  'let _ = item;'
add 247 "S-RAW-0f: a stale [[inert_connection_impl]] entry (matching no impl) does not stop the run" tool/src/main.rs \
  'if *hits != 1 {' \
  'if *hits > 1 {'
add 248 "S-RAW-0f: an entry may match more than one impl" tool/src/main.rs \
  'if *hits != 1 {' \
  'if *hits == 0 {'
add 249 "S-RAW-0f: the same (file, type) may be listed twice" tool/src/config.rs \
  'if !seen_inert.insert((e.file.as_str(), e.type_name.as_str())) {' \
  'if false && !seen_inert.insert((e.file.as_str(), e.type_name.as_str())) {'
add 250 "S-RAW-0f: the flattened tokens leave out the punctuation (the pin would compare identifiers only)" tool/src/visit.rs \
  'TokenTree::Punct(p) => out.push(p.as_char().to_string()),' \
  'TokenTree::Punct(_) => {}'
add 251 "S-RAW-0f: a new [[inert_connection_impl]] is not a finding (PR guard)" bg \
  '("db_dependents_allow", ("manifest",)), ("inert_connection_impl", ("file", "type"))):' \
  '("db_dependents_allow", ("manifest",))):'
add 252 "S-RAW-0f: a changed token pin of an [[inert_connection_impl]] is not a finding (PR guard)" bg \
  'elif kind == "inert_connection_impl" and now[key].get("tokens") != was[key].get("tokens"):' \
  'elif False:'

check_targets() { # dry pass: every selected mutant's old text must still exist in the file it targets (QA of S-RAW-0, finding 14)
  local i src content stale=0
  for i in "${!ids[@]}"; do
    case " ${ARCH_MUTANTS:-${ids[$i]}} " in *" ${ids[$i]} "*) ;; *) continue ;; esac
    case "${files[$i]}" in
      gate) src="$root/scripts/ci/arch-gate.sh" ;;
      bg) src="$root/scripts/ci/baseline_guard.py" ;;
      bgsh) src="$root/scripts/ci/baseline-guard.sh" ;;
      cg) src="$root/scripts/ci/check-ci-guards.sh" ;;
      tool/*) src="$tool_dir/${files[$i]#tool/}" ;;
      *) echo "mutant ${ids[$i]}: unknown target kind ${files[$i]}" >&2; exit 2 ;;
    esac
    content=$(cat "$src"; echo x)
    content=${content%x}
    case "$content" in
      *"${olds[$i]}"*) ;;
      *) echo "mutant ${ids[$i]}: its old text is not in $src any more (stale mutant): ${olds[$i]}" >&2; stale=1 ;;
    esac
  done
  [ "$stale" -eq 0 ] || exit 2
}
check_targets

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
  # test-baseline-guard.sh reads the released migration hashes of the adapter (S-RAW-1b, handed over as migration-hashes.txt); the integration
  # of S-RAW-0f found the copy without it (the control run of the bg mutants was red on the UNMUTATED copy)
  mkdir -p "$d/rust-backend/crates/vezha-adapter-postgres/migrations"
  cp "$root/rust-backend/crates/vezha-adapter-postgres/migrations/released-hashes.txt" "$d/rust-backend/crates/vezha-adapter-postgres/migrations/"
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
      # The CI job runs test-arch-gate.sh WITHOUT ARCH_CHECK_BIN, i.e. with `cargo test --locked` of the checker first, but the
      # self-test above runs with it (the mutants are judged on the fixtures). ARCH_MUTANTS_UNIT=1 gives a mutant of the
      # checker's source the unit tests too, so that a survivor of the shell checks is not reported when CI would kill it
      # (S-RAW-0 QA: 89 and 90 were such survivors; the mutated source is rebuilt as a test binary, about a minute each).
      # (S-RAW-0b: the default, as the QA of S-RAW-0 asked, finding 13; ARCH_MUTANTS_UNIT=0 turns it off for a quick pass)
      if [ "$green" -eq 1 ] && [ "${ARCH_MUTANTS_UNIT:-1}" = 1 ]; then
        case "$kind" in
          tool/*)
            if ! (cd "$d/tool" && cargo test --locked >"$work/unit.log" 2>&1); then
              green=0
              echo "  (the shell self-test stayed green; the unit tests of tools/arch-check, which CI also runs, are red)"
            fi
            ;;
        esac
      fi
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
