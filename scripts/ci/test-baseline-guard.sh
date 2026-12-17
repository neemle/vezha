#!/usr/bin/env bash
# Self-test of the baseline governance (VEZHA-184): scripts/ci/baseline-guard.sh (with
# baseline_guard.py), the no-slack check of clippy-gate.sh / fmt-gate.sh, and the wiring in
# .github/CODEOWNERS and ci.yml.
#
#   test-baseline-guard.sh
#
# PASS cases show that the allowed edits (a move between files, an improvement, a raised floor, a new banned
# crate, an accepted label) go through; PLANTED cases show red: each plants one weakening of a copy of the real
# ci/baselines/ in a throw-away repository (base commit on origin/main, the change on a branch) and must make
# the guard FAIL for the reason it names. The gate cases run clippy-gate.sh / fmt-gate.sh of a copy against a
# fake `cargo` (no compile). The tree itself is never touched; everything lives in a mktemp directory.
#
# Needs bash, git, python3 (standard library), sed, awk. Exit 0 when every case behaves as expected.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The numbers of the real baselines move with every refresh (the refresh commit of VEZHA-184 itself moved
# 94 -> 90 and 303 -> 250 and broke the first version of this test, which had them hard-coded): read them,
# never write them down. QA of VEZHA-184 (run8-ci184-qa).
bl() { awk -v l="$2" -v f="$3" '$1 ~ /^[0-9]+$/ && $2 == l && $3 == f { print $1 }' "$root/ci/baselines/$1"; }
floor() { awk -v t="$1" '$1 == t { print $2 }' "$root/ci/baselines/test-floor.txt"; }
# N is the crate total of explicit_auto_deref in vezha-backend (the guard compares per (lint, crate)); the planted edits
# change ONE group of that lint: G is the count of the group with the highest count that no other group shares (a sed
# edit matches a line by its count, so it must be unique) and GF its file. After the main.rs split (VEZHA-37) the
# warnings are spread over many files and no `main.rs` group exists any more; reading the file from the baseline keeps
# the test independent of where the next move puts them.
EA=clippy::explicit_auto_deref
GF=$(awk -v l="$EA" '$2 == l && $3 ~ /^crates\/vezha-backend\// { n[$1]++; f[$1] = $3 } END { m = 0; for (c in n) if (n[c] == 1 && c + 0 > m) { m = c + 0; file = f[c] } print file }' "$root/ci/baselines/clippy-backend.txt")
G=$(bl clippy-backend.txt "$EA" "$GF")
N=$(awk -v l="$EA" '$2 == l && $3 ~ /^crates\/vezha-backend\// { s += $1 } END { print s + 0 }' "$root/ci/baselines/clippy-backend.txt")
S=$(bl fmt-agent.txt rustfmt src/grpc/stream.rs)
P=$(floor plain)
D=$(floor db)
nfiles=$(find "$root/ci/baselines" -maxdepth 1 -type f | wc -l | tr -d ' ')
# the architecture baseline (VEZHA-39 A2 QA fix) is a baseline file of the guard too (handed over as arch-baseline.txt)
[ -f "$root/ci/arch/baseline.txt" ] || { echo "test-baseline-guard: ci/arch/baseline.txt is missing (the cases for the architecture baseline need it)" >&2; exit 2; }
nfiles=$((nfiles + 1))
# ... and so is the architecture config ci/arch/architecture.toml (VEZHA-39 A2 TL fix; handed over as arch-config.toml)
[ -f "$root/ci/arch/architecture.toml" ] || { echo "test-baseline-guard: ci/arch/architecture.toml is missing (the cases for the architecture config need it)" >&2; exit 2; }
nfiles=$((nfiles + 1))
# ... and the four files of ci/sql-lint (S-RAW-0c; ci/baselines/sql-lint.txt is already one of the files counted above) and the three names
# that baseline-guard.sh hands over (S-RAW-0e: the guard code that changed, the Cargo manifests, the Cargo.lock files)
nfiles=$((nfiles + 4 + 3))
# ... and the released migration hashes of the Postgres adapter (VEZHA-29 S-RAW-1b, QF-7; handed over as migration-hashes.txt)
[ -f "$root/rust-backend/crates/vezha-adapter-postgres/migrations/released-hashes.txt" ] || { echo "test-baseline-guard: the released migration hashes file is missing (the cases for it need it)" >&2; exit 2; }
nfiles=$((nfiles + 1))
# the group the arch cases plant on: the first raw-sql-call group of the real baseline (count A, file AF)
AF=$(awk '$2 == "raw-sql-call" { print $3; exit }' "$root/ci/arch/baseline.txt")
A=$(awk '$2 == "raw-sql-call" { print $1; exit }' "$root/ci/arch/baseline.txt")
case "$A" in '' | *[!0-9]*) echo "test-baseline-guard: no raw-sql-call group in ci/arch/baseline.txt (the baseline changed shape): fix the test" >&2; exit 2 ;; esac
[ "$A" -gt 1 ] || { echo "test-baseline-guard: the arch group is too small for the planted edits" >&2; exit 2; }
for v in "$N" "$G" "$S" "$P" "$D"; do
  case "$v" in '' | *[!0-9]*) echo "test-baseline-guard: a value the cases need is missing from ci/baselines (the baselines changed shape): fix the test" >&2; exit 2 ;; esac
done
[ "$N" -gt 6 ] && [ "$G" -gt 6 ] && [ "$P" -gt 1 ] && [ "$D" -gt 1 ] || { echo "test-baseline-guard: the baseline values are too small for the planted edits" >&2; exit 2; }

failures=0
cases=0
planted=0
rc=0
out=""

# check NAME EXPECTED-RC PATTERN: compares $rc / $out of the last run (PATTERN is an ERE, '' = none)
check() {
  local name=$1 want=$2 pattern=${3:-}
  cases=$((cases + 1))
  if [ "$rc" -ne "$want" ]; then
    failures=$((failures + 1))
    echo "FAIL: $name: exit $rc, expected $want"
    printf '%s\n' "$out" | sed 's/^/    | /'
  elif [ -n "$pattern" ] && ! printf '%s\n' "$out" | grep -Eq -- "$pattern"; then
    failures=$((failures + 1))
    echo "FAIL: $name: exit $rc as expected, but the output does not match /$pattern/"
    printf '%s\n' "$out" | sed 's/^/    | /'
  elif [ "$want" -ne 0 ]; then
    planted=$((planted + 1))
    echo "ok (red as planted, exit $rc): $name"
  else
    echo "ok (exit 0): $name"
  fi
}

# ---------------------------------------------------------------- the guard against a throw-away repo
mkdir -p "$tmp/pristine/scripts/ci" "$tmp/pristine/ci/arch"
cp "$root/scripts/ci/baseline-guard.sh" "$root/scripts/ci/baseline_guard.py" "$tmp/pristine/scripts/ci/"
cp -R "$root/ci/baselines" "$tmp/pristine/ci/baselines"
cp "$root/ci/arch/baseline.txt" "$tmp/pristine/ci/arch/baseline.txt"
cp "$root/ci/arch/architecture.toml" "$tmp/pristine/ci/arch/architecture.toml"
# S-RAW-0c: the files of the compiler-resolved raw-SQL guard are baseline files of the guard too (handed over as sql-lint-*.{toml,txt})
mkdir -p "$tmp/pristine/ci/sql-lint"
for f in clippy.toml uncompiled-allow.txt compiled-data-allow.txt inventory.txt; do
  [ -f "$root/ci/sql-lint/$f" ] || { echo "test-baseline-guard: ci/sql-lint/$f is missing (the S-RAW-0c cases need it)" >&2; exit 2; }
  cp "$root/ci/sql-lint/$f" "$tmp/pristine/ci/sql-lint/$f"
done
# S-RAW-0e (QA finding 7 of round 3): the guard CODE and the dependency set. A synthetic backend workspace, two guard scripts, an arch checker file
mkdir -p "$tmp/pristine/rust-backend/crates/a" "$tmp/pristine/tools/arch-check/src" "$tmp/pristine/agent"
cat >"$tmp/pristine/rust-backend/Cargo.toml" <<'TOML'
[workspace]
members = ["crates/a"]
resolver = "2"

[workspace.dependencies]
serde = "1"
tokio = { version = "1", features = ["rt"] }
TOML
cat >"$tmp/pristine/rust-backend/crates/a/Cargo.toml" <<'TOML'
[package]
name = "a"
version = "0.1.0"

[dependencies]
serde = { workspace = true }
tokio = { workspace = true }

[dev-dependencies]
tempfile = "3"

[target.'cfg(unix)'.dependencies]
libc = "0.2"
TOML
cat >"$tmp/pristine/rust-backend/Cargo.lock" <<'TOML'
version = 4

[[package]]
name = "a"
version = "0.1.0"
dependencies = ["serde"]

[[package]]
name = "serde"
version = "1.0.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
TOML
cat >"$tmp/pristine/agent/Cargo.toml" <<'TOML'
[package]
name = "agent"
version = "0.1.0"

[dependencies]
serde = "1"
TOML
printf '%s\n' '#!/usr/bin/env bash' 'echo guard' >"$tmp/pristine/scripts/ci/check-sql-lint.sh"
printf '%s\n' '#!/usr/bin/env bash' 'echo guard' >"$tmp/pristine/scripts/ci/check-domain-deps.sh"
printf '%s\n' 'print("lint")' >"$tmp/pristine/scripts/ci/sql_lint.py"
printf '%s\n' '#!/usr/bin/env bash' 'echo gate' >"$tmp/pristine/scripts/ci/clippy-gate.sh"
printf '%s\n' 'fn main() {}' >"$tmp/pristine/tools/arch-check/src/dbgraph.rs"
printf '%s\n' '// canary' >"$tmp/pristine/ci/sql-lint/canary-backend.rs.in"
# S-RAW-12d (QF-3 of the S-RAW-12c QA): the plain-tier scan of the readers that leave an answer unread, and the evasion corpus it reads, are guard code
printf '%s\n' '// shape' >"$tmp/pristine/ci/sql-lint/corpus-adapter.rs.in"
printf '%s\n' 's01 - control' >"$tmp/pristine/ci/sql-lint/corpus.txt"
mkdir -p "$tmp/pristine/rust-backend/crates/vezha-adapter-postgres/tests"
printf '%s\n' '#[test] fn scan() {}' >"$tmp/pristine/rust-backend/crates/vezha-adapter-postgres/tests/get_result_on_writes.rs"
printf '%s\n' '#[test] fn first_row() {}' >"$tmp/pristine/rust-backend/crates/vezha-adapter-postgres/tests/first_row_contract.rs"
# S-RAW-12e (QF-3 of the S-RAW-12d QA): the runners that prove the scan and the corpus (scripts/ci/test-get-result-*) are guard code too
printf '%s\n' '#!/usr/bin/env bash' 'echo mutants' >"$tmp/pristine/scripts/ci/test-get-result-scan-mutants.sh"
printf '%s\n' '#!/usr/bin/env bash' 'echo proof' >"$tmp/pristine/scripts/ci/test-get-result-external-macros.sh"
mkdir -p "$tmp/pristine/rust-backend/crates/vezha-adapter-postgres/migrations"
cp "$root/rust-backend/crates/vezha-adapter-postgres/migrations/released-hashes.txt" "$tmp/pristine/rust-backend/crates/vezha-adapter-postgres/migrations/released-hashes.txt"
(
  cd "$tmp/pristine"
  git init -q -b main
  git config user.name tester
  git config user.email tester@example.invalid
  git config core.autocrlf false
  git add -A
  git commit -qm base
  git update-ref refs/remotes/origin/main HEAD
  git checkout -q -b pr
)

fresh() { # a clean copy of the repository with the real baselines on the base commit
  rm -rf "$tmp/r"
  cp -R "$tmp/pristine" "$tmp/r"
}
commit() { # commit the planted change on the branch
  git -C "$tmp/r" add -A
  git -C "$tmp/r" commit -qm change
}
b() { echo "$tmp/r/ci/baselines/$1"; } # path of a baseline in the copy
edit() { # edit FILE SED-EXPRESSION: a sed edit that must change the file
  local before after
  before=$(cat "$(b "$1")")
  sed -i -E "$2" "$(b "$1")"
  after=$(cat "$(b "$1")")
  if [ "$before" = "$after" ]; then
    echo "FAIL: the test edit '$2' changed nothing in $1 (the baseline format moved?)"
    exit 2
  fi
}
guard() { # guard [VAR=value...]: run the guard of the copy; sets $rc and $out
  rc=0
  out=$(cd "$tmp/r" && env "$@" bash scripts/ci/baseline-guard.sh 2>&1) || rc=$?
}

# --- PASS cases
fresh
guard
check "PASS unchanged baselines" 0 "OK: ${nfiles} baseline file\\(s\\) checked"

fresh
edit clippy-backend.txt "s#^${G} (clippy::explicit_auto_deref) (${GF})#$((G - 5)) \\1 \\2#"
echo "5 clippy::explicit_auto_deref crates/vezha-backend/src/main_split.rs" >>"$(b clippy-backend.txt)"
commit
guard
check "PASS move-invariant refresh: 5 warnings move from main.rs to a new file of the same crate" 0 'a move, fine'

fresh
edit clippy-backend.txt "s#^${G} (clippy::explicit_auto_deref)#$((G - 4)) \\1#"
commit
guard
check "PASS an improvement that is refreshed (${N} -> $((N - 4)))" 0 'OK:'

fresh
edit fmt-agent.txt 's#src/grpc/stream.rs#src/grpc/stream_new.rs#'
commit
guard
check "PASS agent fmt baseline: a renamed file counts as a move, the total is equal" 0 'a move, fine'

fresh
edit test-floor.txt "s#^plain ${P}#plain $((P + 39))#"
commit
guard
check "PASS a raised test floor" 0 'OK:'

fresh
printf '\n# serde_yaml: unmaintained.\nserde_yaml\n' >>"$(b banned-crates.txt)"
commit
guard
check "PASS a new banned crate (stricter)" 0 'OK:'

fresh
printf '\n# a new comment in the header only\n' >>"$(b clippy-agent.txt)"
commit
guard
check "PASS a comment-only edit" 0 'OK:'

fresh
edit clippy-agent.txt 's#^1 (clippy::manual_is_multiple_of)#2 \1#'
commit
guard BASELINE_ACCEPTED=true
check "PASS the same rise with BASELINE_ACCEPTED=true is printed as ACCEPTED" 0 'ACCEPTED \(label baseline-accepted\)'

fresh
printf '1 clippy::needless_return src/lib.rs\n' >>"$(b clippy-agent.txt)"
guard
check "PLANTED an uncommitted refresh is read from the working tree too" 1 'needless_return rose 0 -> 1'

# --- PLANTED failures
fresh
edit clippy-backend.txt "s#^${G} (clippy::explicit_auto_deref)#$((G + 1)) \\1#"
commit
guard
check "PLANTED clippy: one more explicit_auto_deref in main.rs (${N} -> $((N + 1)))" 1 "explicit_auto_deref in crate vezha-backend rose ${N} -> $((N + 1))"

fresh
printf '1 clippy::needless_return crates/vezha-backend/src/main.rs\n' >>"$(b clippy-backend.txt)"
commit
guard
check "PLANTED clippy: a new lint in a crate (new group, rise from 0)" 1 'needless_return in crate vezha-backend rose 0 -> 1'

fresh
edit clippy-backend.txt "s#^${G} (clippy::explicit_auto_deref)#$((G - 5)) \\1#"
echo "5 clippy::explicit_auto_deref crates/new-crate/src/lib.rs" >>"$(b clippy-backend.txt)"
commit
guard
check "PLANTED clippy: a move into ANOTHER crate rises there (needs the label)" 1 'explicit_auto_deref in crate new-crate rose 0 -> 5'

fresh
edit clippy-backend.txt "s#^${G} (clippy::explicit_auto_deref)#$((G - 5)) \\1#"
echo "6 clippy::explicit_auto_deref crates/vezha-backend/src/main_split.rs" >>"$(b clippy-backend.txt)"
commit
guard
check "PLANTED clippy: a 'move' that carries one extra warning ($((N - 5)) + 6 > ${N})" 1 "rose ${N} -> $((N + 1))"

fresh
edit fmt-agent.txt "s#^${S} (rustfmt) (src/grpc/stream.rs)#$((S + 1)) \\1 \\2#"
commit
guard
check "PLANTED fmt-agent: one more diff line in a file" 1 'fmt-agent.txt: rustfmt rose'

fresh
printf '# reason\nRUSTSEC-2099-0001 evilcrate\n' >>"$(b audit-agent.txt)"
commit
guard
check "PLANTED audit: a new advisory in the agent baseline" 1 'new advisory RUSTSEC-2099-0001 evilcrate'

fresh
printf '# reason\nRUSTSEC-2023-0089 othercrate\n' >>"$(b audit-agent.txt)"
commit
guard
check "PLANTED audit: an advisory id that is already accepted for ANOTHER crate is a new pair (QA mutant Q04)" 1 'new advisory RUSTSEC-2023-0089 othercrate'

fresh
printf '# reason\nRUSTSEC-2099-0002 evilcrate\n' >>"$(b audit-backend.txt)"
commit
guard
check "PLANTED audit: the EMPTY backend baseline gets its first advisory" 1 'new advisory RUSTSEC-2099-0002 evilcrate'

fresh
sed -i '0,/^RUSTSEC-2023-0089 atomic-polyfill/s##\# TODO(owner): reason required\nRUSTSEC-2023-0089 atomic-polyfill#' "$(b audit-agent.txt)"
commit
guard
check "PLANTED audit: a TODO(owner) placeholder where a reason is required" 1 'new TODO\(owner\)'

fresh
printf '# TODO(owner): reason required\n' >>"$(b audit-agent.txt)"
commit
git -C "$tmp/r" update-ref refs/remotes/origin/main HEAD
git -C "$tmp/r" checkout -q -b pr2
printf '# TODO(owner): reason required\n' >>"$(b audit-agent.txt)"
commit
guard
check "PLANTED audit: a SECOND identical TODO(owner) line is new even when the base has one (QA mutant Q09)" 1 'new TODO\(owner\)'

fresh
edit test-floor.txt "s#^plain ${P}#plain $((P - 1))#"
commit
guard
check "PLANTED test floor lowered (plain ${P} -> $((P - 1)))" 1 "floor plain lowered ${P} -> $((P - 1))"

fresh
edit test-floor.txt "/^db ${D}/d"
commit
guard
check "PLANTED test floor removed (db)" 1 'floor db removed'

fresh
edit banned-crates.txt '/^chrono$/d'
commit
guard
check "PLANTED banned crate removed (chrono)" 1 'banned crate chrono removed'

fresh
rm "$tmp/r/ci/baselines/clippy-agent.txt"
commit
guard
check "PLANTED a baseline file deleted" 1 'clippy-agent.txt: the baseline file is deleted'

fresh
printf '1 clippy::x src/a.rs\n' >"$(b other-new.txt)"
commit
guard
check "PLANTED an unknown baseline kind is not waved through" 1 'other-new.txt: unknown baseline kind'

# the label value must be exactly `true` (a string expression result): nothing else opens the gate
for value in false True 1 yes ''; do
  fresh
  edit clippy-agent.txt 's#^1 (clippy::manual_is_multiple_of)#2 \1#'
  commit
  guard "BASELINE_ACCEPTED=$value"
  check "PLANTED BASELINE_ACCEPTED='$value' is not the label" 1 'FAIL: 1 change'
done

# --- cannot compare: exit 2, never a pass
fresh
guard BASE_REF=origin/does-not-exist
check "PLANTED unknown BASE_REF fails closed" 2 "is not a commit here"

fresh
unrelated=$(cd "$tmp/r" && git commit-tree "$(git hash-object -t tree /dev/null)" -m unrelated)
git -C "$tmp/r" update-ref refs/remotes/origin/unrelated "$unrelated"
guard BASE_REF=origin/unrelated
check "PLANTED no merge base (what a shallow checkout looks like) fails closed" 2 'no merge base'

fresh
edit clippy-agent.txt 's#^1 (clippy::manual_is_multiple_of) src/tls/mod.rs#1 \1#'
commit
guard BASELINE_ACCEPTED=true
check "PLANTED a malformed baseline line fails even with the label" 2 "expected '<count> <lint> <file>'"

fresh
edit clippy-agent.txt 's#^1 (clippy::manual_is_multiple_of)#abc \1#'
commit
guard BASELINE_ACCEPTED=true
check "PLANTED a non-numeric count fails with the format message, even with the label (QA mutant Q21)" 2 "expected '<count> <lint> <file>'"

fresh
git -C "$tmp/r" rm -rq ci/baselines
git -C "$tmp/r" commit -qm "no baselines at all"
git -C "$tmp/r" update-ref refs/remotes/origin/main HEAD
guard
check "PLANTED no baseline file on either side is refused, not read as 'nothing weaker' (QA mutant Q19)" 2 'nothing was compared'

fresh
mkdir -p "$tmp/r/ci/baselines/sub"
echo "# nested" >"$tmp/r/ci/baselines/sub/x.txt"
commit
git -C "$tmp/r" update-ref refs/remotes/origin/main HEAD
guard
check "PLANTED a nested baseline file on the base side is refused (QA mutant S04)" 2 'nested baseline file'

fresh
printf '1 clippy::too_many_arguments src/metrics/mod.rs\n1 clippy::too_many_arguments src/metrics/mod.rs\n' >>"$(b clippy-agent.txt)"
commit
guard BASELINE_ACCEPTED=true
check "PLANTED a duplicated (lint, file) line is refused, even with the label (QA mutant Q14)" 2 "duplicate entry"

fresh
guard BASE_REF=
check "PASS an empty BASE_REF still means origin/main" 0 'OK:'

# the comparison is with the MERGE BASE, not with the tip of the base branch: main moved on (and lowered a count)
# after the branch was cut; the branch, which still has the old count, is not "weaker" than what it was cut from
fresh
git -C "$tmp/r" checkout -q main
edit clippy-backend.txt "s#^${G} (clippy::explicit_auto_deref)#$((G - 4)) \\1#"
commit
git -C "$tmp/r" update-ref refs/remotes/origin/main HEAD
git -C "$tmp/r" checkout -q pr
guard
check "PASS the base is the merge base: main lowered a count after the branch was cut (QA mutant S02)" 0 'OK:'

# ---------------------------------------------------------------- the gates: no slack (fake cargo)
mkdir -p "$tmp/bin"
cat >"$tmp/bin/cargo" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  clippy) cat "$FAKE_DIR/clippy.json" ;;
  fmt) cat "$FAKE_DIR/fmt.out"; exit "$(cat "$FAKE_DIR/fmt.rc")" ;;
  *) echo "fake cargo: unexpected $*" >&2; exit 9 ;;
esac
EOF
chmod +x "$tmp/bin/cargo"

gates_fresh() { # a minimal tree for the gates: scripts, a one-group backend baseline, a one-file agent baseline
  rm -rf "$tmp/t" "$tmp/fake"
  mkdir -p "$tmp/t/scripts/ci" "$tmp/t/ci/baselines" "$tmp/t/rust-backend" "$tmp/t/agent" "$tmp/fake"
  cp "$root/scripts/ci/clippy-gate.sh" "$root/scripts/ci/fmt-gate.sh" "$root/scripts/ci/baseline.py" "$root/scripts/ci/baseline_guard.py" "$tmp/t/scripts/ci/"
  printf '# header\n2 clippy::a crates/x/src/a.rs\n' >"$tmp/t/ci/baselines/clippy-backend.txt"
  printf '# header\n10 rustfmt src/a.rs\n' >"$tmp/t/ci/baselines/fmt-agent.txt"
}
clippy_json() { # clippy_json N: N warnings of clippy::a in crates/x/src/a.rs
  {
    echo '{"reason":"compiler-artifact","package_id":"x"}'
    local i
    for ((i = 1; i <= $1; i++)); do
      echo "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"warning\",\"code\":{\"code\":\"clippy::a\"},\"spans\":[{\"is_primary\":true,\"file_name\":\"crates/x/src/a.rs\",\"line_start\":$i,\"column_start\":1}]}}"
    done
    echo '{"reason":"build-finished","success":true}'
  } >"$tmp/fake/clippy.json"
}
fmt_out() { # fmt_out PAIRS: PAIRS hunks of one '-' and one '+' line each in src/a.rs
  local i
  : >"$tmp/fake/fmt.out"
  for ((i = 1; i <= $1; i++)); do
    printf 'Diff in %s/agent/src/a.rs:%d:\n-old\n+new\n' "$tmp/t" "$i" >>"$tmp/fake/fmt.out"
  done
  echo 1 >"$tmp/fake/fmt.rc"
}
gate() { # gate SCRIPT ARGS...: run a gate of the copy with the fake cargo; extra env through $genv
  rc=0
  out=$(cd "$tmp/t" && env PATH="$tmp/bin:$PATH" FAKE_DIR="$tmp/fake" $genv bash "scripts/ci/$@" 2>&1) || rc=$?
}
genv=""

gates_fresh; clippy_json 2
gate clippy-gate.sh backend
check "PASS clippy gate: count equals the baseline" 0 'no slack'

gates_fresh; clippy_json 1
gate clippy-gate.sh backend
check "PLANTED clippy gate: 2 -> 1 without a refresh (slack)" 1 'better than the baseline records'

gates_fresh; clippy_json 1
genv="BASELINE_NO_SLACK=0" gate clippy-gate.sh backend
check "PASS clippy gate: the same improvement with BASELINE_NO_SLACK=0 (local run)" 0 'improved on the baseline'

gates_fresh; clippy_json 0
gate clippy-gate.sh backend
check "PLANTED clippy gate: every warning fixed, baseline entry not removed (slack)" 1 'better than the baseline records'

gates_fresh; clippy_json 3
gate clippy-gate.sh backend
check "PLANTED clippy gate: a new warning still fails as before" 1 'got worse'

gates_fresh; clippy_json 1
gate clippy-gate.sh --refresh backend
gate clippy-gate.sh backend
check "PASS clippy gate: after --refresh the improvement is locked in" 0 'no slack'

gates_fresh; fmt_out 5
gate fmt-gate.sh agent
check "PASS fmt gate (agent): diff lines equal the baseline (5 hunks x 2 = 10)" 0 'no slack'

gates_fresh; fmt_out 4
gate fmt-gate.sh agent
check "PLANTED fmt gate (agent): fewer diff lines without a refresh (slack)" 1 'better than the baseline records'

gates_fresh; fmt_out 6
gate fmt-gate.sh agent
check "PLANTED fmt gate (agent): more diff lines still fail as before" 1 'got worse'

# ---------------------------------------------------------------- the wiring (CODEOWNERS, ci.yml)
codeowners="$root/.github/CODEOWNERS"
wiring() { # wiring NAME EXPECT FILE PATTERN: FILE must (EXPECT=0) / must not (EXPECT=1) match PATTERN
  rc=0
  out=""
  grep -Eq -- "$4" "$3" || rc=1
  check "$1" "$2" ""
}
for path in /ci/ /scripts/ci/ /.github/ /ci/arch/ /tools/arch-check/; do
  wiring "PASS CODEOWNERS has a rule for $path" 0 "$codeowners" "^${path} +@[A-Za-z0-9_/.-]+"
done
rm -rf "$tmp/co"
mkdir "$tmp/co"
sed '/^\/scripts\/ci\//d' "$codeowners" >"$tmp/co/CODEOWNERS"
rc=0; out=""
grep -Eq '^/scripts/ci/ +@' "$tmp/co/CODEOWNERS" || rc=1
check "PLANTED CODEOWNERS without the /scripts/ci/ rule is seen as missing" 1 ""

workflow="$root/.github/workflows/ci.yml"
# the baseline-guard job: pull_request only, reads the label through env:, never in a run: line, full history
job=$(awk '/^  baseline-guard:/{on=1; print; next} on && /^  [A-Za-z0-9_-]+:/{exit} on{print}' "$workflow")
job_ok() { # job_ok PATTERN: the job text matches
  printf '%s\n' "$job" | grep -Eq -- "$1"
}
rc=0; job_ok "^    if: github.event_name == 'pull_request'" || rc=1; out=""
check "PASS ci.yml: the baseline-guard job runs on pull requests only" 0 ""
rc=0; job_ok 'BASELINE_ACCEPTED: \$\{\{ contains\(github.event.pull_request.labels.\*.name, .baseline-accepted.\) \}\}' || rc=1; out=""
check "PASS ci.yml: the label reaches the script through env:" 0 ""
rc=0; job_ok 'fetch-depth: 0' || rc=1; out=""
check "PASS ci.yml: the checkout has the full history for the merge base" 0 ""
rc=0
printf '%s\n' "$job" | awk '/^ +run:/{r=1; next} r && /\$\{\{/{bad=1} END{exit bad}' || rc=1
out=""
check "PASS ci.yml: no expression is interpolated into a run: text of the job" 0 ""
# plant: the label interpolated inline into the run line
rc=0
printf '%s\n' "$job" | sed 's#run: |#run: echo ${{ github.event.pull_request.title }}#' | awk '/^ +run:/{r=1} r && /\$\{\{/{bad=1} END{exit bad}' && rc=0 || rc=1
out=""
check "PLANTED an inline \${{ }} in the run: line is detected by the same scan" 1 ""
rc=0; printf '%s\n' "$job" | sed "s#^    if: github.event_name == 'pull_request'##" | grep -Eq "^    if: github.event_name == 'pull_request'" || rc=1; out=""
check "PLANTED the job without its pull_request-only condition is detected" 1 ""

# ---------------------------------------------------------------- QA fix (finding 3): the guard code comes from the BASE
# The job runs from the merge ref: a pull request that edits baseline-guard.sh / baseline_guard.py together with the
# baselines would be judged by its own, weakened rules. The job therefore runs the guard of a checkout of the base
# commit (`base/`) against the pull request's tree (BASELINE_TREE). Here `$tmp/pristine` is the base's code and
# `$tmp/r` the pull request's tree.
base_guard() { # base_guard [VAR=value...]: the BASE copy of the script against the tree $tmp/r
  rc=0
  out=$(cd "$tmp/r" && env BASELINE_TREE="$tmp/r" "$@" bash "$tmp/pristine/scripts/ci/baseline-guard.sh" 2>&1) || rc=$?
}
neuter() { # the pull request replaces the guard's rules by 'always pass', in the same commit as the weakened baseline
  printf 'import sys\nsys.exit(0)\n' >"$tmp/r/scripts/ci/baseline_guard.py"
  git -C "$tmp/r" add -A
  git -C "$tmp/r" commit -qm "neuter the guard"
}

fresh
edit clippy-backend.txt "s#^${G} (clippy::explicit_auto_deref)#$((G + 3)) \\1#"
commit
guard
check "PLANTED a weakened baseline is red with the tree's own guard (control)" 1 'rose'
neuter
guard
check "PLANTED (the hole) the same weakened baseline + a neutered baseline_guard.py in the SAME pull request passes the PR's own guard" 0 ''
base_guard
check "PASS the base's guard code against the neutered pull request tree: still RED (self-protection)" 1 'rose'
base_guard BASELINE_ACCEPTED=true
check "PASS the base's guard code with the label: ACCEPTED (the override is unchanged)" 0 'ACCEPTED'

fresh
printf '#!/usr/bin/env bash\nexit 0\n' >"$tmp/r/scripts/ci/baseline-guard.sh"
edit test-floor.txt "s#^plain ${P}#plain $((P - 1))#"
commit
guard
check "PLANTED (the hole) a replaced baseline-guard.sh + a lowered floor passes the PR's own script" 0 ''
base_guard
check "PASS the base's guard code: the lowered floor is RED although the PR replaced the script" 1 'floor plain lowered'

fresh
edit clippy-backend.txt "s#^${G} (clippy::explicit_auto_deref)#$((G - 4)) \\1#"
commit
base_guard
check "PASS the base's guard code against a clean improvement of the pull request tree" 0 'OK:'
rc=0; printf '%s\n' "$out" | grep -q "at HEAD against" || rc=1
check "PASS the base's guard code reads the PULL REQUEST's history and baselines, not its own" 0 ''

fresh
base_guard BASELINE_TREE=/nonexistent-r8ci184fix
check "PLANTED BASELINE_TREE that is not a directory is refused" 2 'is not a directory'

# the job: the guard code is a second checkout of the BASE commit and the script run is the base's
rc=0; job_ok 'path: base' || rc=1; out=""
check "PASS ci.yml: the baseline-guard job checks out the base commit into base/" 0 ""
rc=0; job_ok 'ref: \$\{\{ github.event.pull_request.base.sha \}\}' || rc=1; out=""
check "PASS ci.yml: ... at github.event.pull_request.base.sha" 0 ""
rc=0; job_ok 'bash base/scripts/ci/baseline-guard.sh' || rc=1; out=""
check "PASS ci.yml: ... and runs base/scripts/ci/baseline-guard.sh" 0 ""
rc=0; job_ok 'BASELINE_TREE: \$\{\{ github.workspace \}\}' || rc=1; out=""
check "PASS ci.yml: ... against the pull request's workspace (BASELINE_TREE)" 0 ""
rc=0; printf '%s\n' "$job" | sed 's#bash base/scripts/ci/baseline-guard.sh#bash scripts/ci/baseline-guard.sh#' | grep -Eq 'bash base/scripts/ci/baseline-guard.sh' || rc=1; out=""
check "PLANTED the job running the pull request's own script is detected by the same match" 1 ""

# ---------------------------------------------------------------- VEZHA-39 A2 QA fix (finding 2): ci/arch/baseline.txt
# A pull request that raises the architecture baseline by hand, together with the violation, passed the gate (equal to
# the baseline) and the guard (which read ci/baselines only). Now: per (rule, file) group no new group and no higher
# count; a decrease is fine; a move to another file is a new group (red, unlike the clippy baselines).
ab() { echo "$tmp/r/ci/arch/baseline.txt"; }
aedit() { # aedit SED-EXPRESSION on ci/arch/baseline.txt of the copy; fails loudly when nothing changed
  local before after
  before=$(cat "$(ab)")
  sed -i -E "$1" "$(ab)"
  after=$(cat "$(ab)")
  if [ "$before" = "$after" ]; then
    echo "FAIL: the test edit '$1' changed nothing in ci/arch/baseline.txt (the baseline format moved?)"
    exit 2
  fi
}
AFre=$(printf '%s' "$AF" | sed 's#[][\.*^$/+?(){}|]#\\&#g')

fresh
guard
check "PASS the arch baseline unchanged: counted among the ${nfiles} files" 0 "OK: ${nfiles} baseline file\\(s\\) checked"

fresh
aedit "s#^${A} (raw-sql-call ${AFre})\$#$((A + 1)) \\1#"
commit
guard
check "PLANTED the arch baseline RAISED by hand ($A -> $((A + 1)) raw-sql-call in $AF): the case a hand edit made green" 1 "arch-baseline.txt: raw-sql-call .* rose ${A} -> $((A + 1))"

fresh
printf '1 raw-sql-literal rust-backend/crates/vezha-backend/src/planted_by_the_pull_request.rs\n' >>"$(ab)"
commit
guard
check "PLANTED a NEW (rule, file) group added to the arch baseline" 1 "new group 'raw-sql-literal rust-backend/crates/vezha-backend/src/planted_by_the_pull_request.rs'"

fresh
aedit "s#^${A} (raw-sql-call ${AFre})\$#$((A - 1)) \\1#"
printf '1 raw-sql-call rust-backend/crates/vezha-backend/src/moved_here.rs\n' >>"$(ab)"
commit
guard
check "PLANTED a MOVE (one violation from $AF to a new file, the total unchanged) is red for the arch baseline" 1 "new group 'raw-sql-call .*moved_here.rs'"

# S-RAW-0: the three new rules are groups of the same file and are judged by the same rule (no new group, no higher count)
fresh
printf '1 diesel-raw-escape rust-backend/crates/vezha-adapter-postgres/src/planted_by_the_pull_request.rs\n' >>"$(ab)"
commit
guard
check "PLANTED a NEW diesel-raw-escape group in the adapter (S-RAW-0)" 1 "new group 'diesel-raw-escape rust-backend/crates/vezha-adapter-postgres/src/planted_by_the_pull_request.rs'"

fresh
printf '1 embed-migrations-outside-adapter rust-backend/crates/vezha-backend/Cargo.toml\n' >>"$(ab)"
commit
guard
check "PLANTED a NEW embed-migrations-outside-adapter group (S-RAW-0)" 1 "new group 'embed-migrations-outside-adapter rust-backend/crates/vezha-backend/Cargo.toml'"

fresh
SQLF=$(awk '$2 == "sql-file-outside-migrations" { print $3; exit }' "$(ab)")
[ -n "$SQLF" ] || { echo "test-baseline-guard: no sql-file-outside-migrations group in ci/arch/baseline.txt (S-RAW-0 baseline): fix the test" >&2; exit 2; }
sed -i -E "/^1 sql-file-outside-migrations ${SQLF//\//\\/}\$/d" "$(ab)"
printf '1 sql-file-outside-migrations rust-backend/crates/vezha-adapter-postgres/sql/moved_here.sql\n' >>"$(ab)"
commit
guard
check "PLANTED a MOVE of a SQL file outside the migrations (one group out, one in) is a new group (S-RAW-0)" 1 "new group 'sql-file-outside-migrations .*moved_here.sql'"

fresh
sed -i -E "/^1 sql-file-outside-migrations ${SQLF//\//\\/}\$/d" "$(ab)"
commit
guard
check "PASS a SQL file moved INTO the migrations (its group removed) is allowed (S-RAW-0)" 0 'OK:'

fresh
aedit "s#^${A} (raw-sql-call ${AFre})\$#$((A - 1)) \\1#"
commit
guard
check "PASS a DECREASE of one group ($A -> $((A - 1))) is allowed" 0 'OK:'

fresh
aedit "/^${A} raw-sql-call ${AFre}\$/d"
commit
guard
check "PASS a group removed from the arch baseline (fixed) is allowed" 0 'OK:'

fresh
printf '\n# a new comment in the header only\n' >>"$(ab)"
commit
guard
check "PASS a comment-only edit of the arch baseline" 0 'OK:'

fresh
printf '# TODO(owner): accept this\n' >>"$(ab)"
commit
guard
check "PLANTED a new TODO(owner) line in the arch baseline" 1 'new TODO\(owner\)'

fresh
aedit "s#^${A} (raw-sql-call ${AFre})\$#$((A + 1)) \\1#"
commit
guard BASELINE_ACCEPTED=true
check "PASS the owner label turns the raised arch baseline into ACCEPTED (the override is the same as for the others)" 0 'ACCEPTED'

fresh
rm "$(ab)"
commit
guard
check "PLANTED the arch baseline deleted" 1 'arch-baseline.txt: the baseline file is deleted'

fresh
aedit "s#^${A} (raw-sql-call ${AFre})\$#xyz \\1#"
commit
guard
check "PLANTED a malformed arch baseline is refused (exit 2, not read as nothing weaker)" 2 "expected '<count> <lint> <file>'"

fresh
cp "$(ab)" "$tmp/r/ci/baselines/arch-baseline.txt"
commit
guard
check "PLANTED the reserved name arch-baseline.txt inside ci/baselines is refused" 2 'name is reserved'

# the pull request raises the arch baseline AND replaces the guard: the BASE's code judges (as for the other baselines)
fresh
aedit "s#^${A} (raw-sql-call ${AFre})\$#$((A + 1)) \\1#"
commit
neuter
base_guard
check "PLANTED the raised arch baseline + a neutered baseline_guard.py in the same pull request: the BASE's guard is still red" 1 'rose'

# the pull request that INTRODUCES the arch baseline (the base has none): nothing to compare with
rm -rf "$tmp/intro"
mkdir -p "$tmp/intro/scripts/ci" "$tmp/intro/ci"
cp "$root/scripts/ci/baseline-guard.sh" "$root/scripts/ci/baseline_guard.py" "$tmp/intro/scripts/ci/"
cp -R "$root/ci/baselines" "$tmp/intro/ci/baselines"
(
  cd "$tmp/intro"
  git init -q -b main
  git config user.name tester
  git config user.email tester@example.invalid
  git config core.autocrlf false
  git add -A
  git commit -qm base
  git update-ref refs/remotes/origin/main HEAD
  git checkout -q -b pr
  mkdir -p ci/arch
  cp "$root/ci/arch/baseline.txt" ci/arch/baseline.txt
  git add -A
  git commit -qm "add the arch baseline"
)
rc=0
out=$(cd "$tmp/intro" && env BASELINE_TREE="$tmp/intro" bash scripts/ci/baseline-guard.sh 2>&1) || rc=$?
check "PASS the change that introduces ci/arch/baseline.txt (none on the base) compares with nothing" 0 'not on the base branch yet'

# ---------------------------------------------------------------- VEZHA-39 A2 TL fix (finding 1): ci/arch/architecture.toml
# The config decides WHAT the architecture gate counts and allows. A pull request that moves a rule to informational_rules
# (or raises a limit, widens a glob, adds an edge / allowance / ignore, drops a forbid) makes the gate stop counting while
# the baseline FALLS, which the baseline rules above accept. The kind `arch-config` makes that red; tightening is free.
cb() { echo "$tmp/r/ci/arch/architecture.toml"; }
cedit() { # cedit SED-EXPRESSION on ci/arch/architecture.toml of the copy; fails loudly when nothing changed
  local before after
  before=$(cat "$(cb)")
  sed -i -E "$1" "$(cb)"
  after=$(cat "$(cb)")
  if [ "$before" = "$after" ]; then
    echo "FAIL: the test edit '$1' changed nothing in ci/arch/architecture.toml (the config format moved?)"
    exit 2
  fi
}
cappend() { printf '\n%s\n' "$1" >>"$(cb)"; } # a block appended to the config of the copy
ALLOW_BLOCK='[[allow_sql]]
file = "rust-backend/crates/vezha-adapter-postgres/src/maintenance.rs"
reason = "maintenance statements without an ORM form"
approval = "VEZHA-29"
owner = "team-core"
expires = "2027-02-25"'
IGNORE_BLOCK='[[ignore]]
file = "rust-backend/crates/vezha-backend/src/some_file.rs"
rule = "raw-sql-call"
reason = "a known false positive of the call rule"
owner = "team-core"
expires = "2027-02-25"'
GLOB_BLOCK='[[test_glob]]
glob = "rust-backend/crates/vezha-backend/src/some_helper_tests.rs"
reason = "no module declares it, test-only helper file"'

# a base that already holds one entry of each waiver kind (for the "later expiry" and "removed" cases)
rm -rf "$tmp/pristine2"
cp -R "$tmp/pristine" "$tmp/pristine2"
{ printf '\n%s\n\n%s\n\n%s\n' "$ALLOW_BLOCK" "$IGNORE_BLOCK" "$GLOB_BLOCK"; } >>"$tmp/pristine2/ci/arch/architecture.toml"
(
  cd "$tmp/pristine2"
  git checkout -q main
  git add -A
  git commit -qm "base with waivers"
  git update-ref refs/remotes/origin/main HEAD
  git checkout -q -B pr
)
fresh2() { rm -rf "$tmp/r"; cp -R "$tmp/pristine2" "$tmp/r"; }

fresh
guard
check "PASS the arch config unchanged: counted among the ${nfiles} files" 0 "OK: ${nfiles} baseline file\\(s\\) checked"

# -- loosening: red, each names what got weaker
fresh
cedit 's#^(informational_rules = \[.*)\]$#\1, "raw-sql-literal"]#'
commit
guard
check "PLANTED informational_rules gains raw-sql-literal (the gate stops counting SQL literals: the case of the TL review)" 1 "arch-config.toml: settings.informational_rules gains 'raw-sql-literal'"

fresh
cedit 's#^(informational_rules = \[.*)\]$#\1, "layer-edge", "forbidden-crate-use"]#'
commit
guard
check "PLANTED informational_rules gains layer-edge and forbidden-crate-use (two findings)" 1 "informational_rules gains 'forbidden-crate-use'"

fresh
cedit 's#^size_limit_lines = 2000$#size_limit_lines = 2001#'
commit
guard
check "PLANTED size_limit_lines raised 2000 -> 2001" 1 'size_limit_lines raised 2000 -> 2001'

fresh
cedit 's#^(sql_adapter_globs = \[.*)\]$#\1, "rust-backend/crates/vezha-backend/src/**"]#'
commit
guard
check "PLANTED sql_adapter_globs gains an entry" 1 "settings.sql_adapter_globs gains 'rust-backend/crates/vezha-backend/src/\\*\\*'"

fresh
cedit 's#^sql_adapter_globs = .*#sql_adapter_globs = ["rust-backend/crates/**"]#'
commit
guard
check "PLANTED sql_adapter_globs widened to rust-backend/crates/**" 1 "settings.sql_adapter_globs gains 'rust-backend/crates/\\*\\*'"

fresh
cedit 's#^infra_allowed_layers = .*#infra_allowed_layers = ["adapters", "backend"]#'
commit
guard
check "PLANTED infra_allowed_layers gains backend" 1 "settings.infra_allowed_layers gains 'backend'"

fresh
cedit 's#^workspace_manifests = .*#workspace_manifests = []#'
commit
guard
check "PLANTED workspace_manifests emptied (its members are no longer checked)" 1 "settings.workspace_manifests loses 'rust-backend/Cargo.toml'"

fresh
cedit 's#^banned_crates_file = .*#banned_crates_file = "ci/arch/no-banned.txt"#'
commit
guard
check "PLANTED banned_crates_file points at another list" 1 'settings.banned_crates_file changed'

fresh
cappend '[[edge]]
from = "domain"
to = "adapters"'
commit
guard
check "PLANTED a new [[edge]] domain -> adapters (the business layer may now use an adapter)" 1 'new \[\[edge\]\] domain -> adapters'

fresh
cedit '/^\[\[forbid\]\]$/{N;/layers = \["domain"\]$/{N;N;d}}'
commit
guard
check "PLANTED a [[forbid]] removed (tokio is allowed in the domain again)" 1 "no longer forbids crate 'tokio' in layer 'domain'"

fresh
cedit 's#^crates = \["axum", "tonic"\]$#crates = ["axum"]#'
commit
guard
check "PLANTED a [[forbid]] narrowed (tonic is allowed in the adapters again)" 1 "no longer forbids crate 'tonic' in layer 'adapters'"

fresh
cedit 's#^layers = \["domain", "application"\]$#layers = ["domain"]#'
commit
guard
check "PLANTED a [[forbid]] narrowed by a layer (the application may import the drivers again)" 1 "no longer forbids crate 'sqlx' in layer 'application'"

fresh
cedit '/^same_layer = "deny"$/d'
commit
guard
check "PLANTED same_layer = deny removed from the adapters layer (adapters may use each other)" 1 'adapters: same_layer goes from deny to allow'

fresh
cedit 's#^same_layer = "deny"$#same_layer = "allow"#'
commit
guard
check "PLANTED same_layer = deny turned into allow" 1 'same_layer goes from deny to allow'

fresh
cappend "$ALLOW_BLOCK"
commit
guard
check "PLANTED a new [[allow_sql]] (hand-written SQL allowed in a file)" 1 'new \[\[allow_sql\]\] rust-backend/crates/vezha-adapter-postgres/src/maintenance.rs'

fresh
cappend "$IGNORE_BLOCK"
commit
guard
check "PLANTED a new [[ignore]] (a finding is waived)" 1 'new \[\[ignore\]\] rust-backend/crates/vezha-backend/src/some_file.rs raw-sql-call'

fresh
cappend "$GLOB_BLOCK"
commit
guard
check "PLANTED a new [[test_glob]] (a file is declared test-only)" 1 'new \[\[test_glob\]\] rust-backend/crates/vezha-backend/src/some_helper_tests.rs'

fresh
cedit '/nats_auth\.rs"$/{n;s#layer = "adapters"#layer = "backend"#}'
commit
guard
check "PLANTED an existing [[module]] remapped to another layer (nats_auth.rs: adapters -> backend)" 1 "\\[\\[module\\]\\] rust-backend/crates/vezha-backend/src/nats_auth.rs is mapped to layer 'backend' instead of 'adapters'"

fresh
cedit '/^name = "mock-agent"$/{n;n;s#layer = "backend"#layer = "domain"#}'
commit
guard
check "PLANTED an existing [[crate]] remapped to another layer" 1 "\\[\\[crate\\]\\] mock-agent is mapped to layer 'domain' instead of 'backend'"

fresh2
cedit 's#^expires = "2027-02-25"$#expires = "2027-05-01"#'
commit
guard
check "PLANTED the expiry of an existing waiver pushed later (allow_sql, ignore: two findings)" 1 'expires 2027-02-25 -> 2027-05-01 \(a longer waiver\)'

fresh2
cedit 's#^file = "rust-backend/crates/vezha-adapter-postgres/src/maintenance\.rs"$#file = "rust-backend/crates/vezha-adapter-postgres/src/*.rs"#'
commit
guard
check "PLANTED an existing [[allow_sql]] widened to src/*.rs (a changed glob is a new entry: needs the owner)" 1 'new \[\[allow_sql\]\] rust-backend/crates/vezha-adapter-postgres/src/\*\.rs'

# S-RAW-0: the places where a SQL file stops being a finding are as guarded as the allowlists above
fresh
cedit 's#^(sql_migration_globs = \[.*)\]$#\1, "rust-backend/crates/vezha-backend/migrations/**"]#'
commit
guard
check "PLANTED sql_migration_globs gains a second migrations directory (S-RAW-0: SQL files may live in one more place)" 1 "settings.sql_migration_globs gains 'rust-backend/crates/vezha-backend/migrations/\\*\\*'"

fresh
cedit 's#^sql_migration_globs = .*#sql_migration_globs = ["rust-backend/crates/vezha-adapter-postgres/**"]#'
commit
guard
check "PLANTED sql_migration_globs widened to the whole adapter crate" 1 "settings.sql_migration_globs gains 'rust-backend/crates/vezha-adapter-postgres/\\*\\*'"

fresh
cedit 's#^(sql_file_skip_dirs = \[.*)\]$#\1, "scripts"]#'
commit
guard
check "PLANTED sql_file_skip_dirs gains scripts (the SQL file scan stops entering a directory)" 1 "settings.sql_file_skip_dirs gains 'scripts'"

fresh
cappend '[[sql_file_allow]]
file = "scripts/ops/a-new-operator-script.sql"
reason = "an operator script that someone wants outside the migrations"
approval = "VEZHA-29"
owner = "team-core"'
commit
guard
check "PLANTED a new [[sql_file_allow]] (S-RAW-0: another SQL file allowed outside the migrations)" 1 'new \[\[sql_file_allow\]\] scripts/ops/a-new-operator-script.sql'

# S-RAW-0b: the places a typed binding / a process spawn / a foreign-function block may be declared, the operators a binding may
# splice, the waiver switch, the database-crate lists and allowances
fresh
cedit 's#^sql_binding_globs = \[$#sql_binding_globs = [\n  "rust-backend/crates/vezha-backend/src/anywhere.rs",#'
commit
guard
check "PLANTED sql_binding_globs gains a module (S-RAW-0b: a typed binding may be declared in one more place)" 1 "settings.sql_binding_globs gains 'rust-backend/crates/vezha-backend/src/anywhere.rs'"

fresh
cedit 's#^sql_operator_tokens = \[#sql_operator_tokens = ["=", #'
commit
guard
check "PLANTED sql_operator_tokens gains an operator (S-RAW-0b)" 1 "settings.sql_operator_tokens gains '='"

# S-RAW-0d: the whitelist stays closed (`::jsonb` is the one cast token) and the typed function library is a list the owner extends
fresh
cedit 's#^sql_operator_tokens = \[#sql_operator_tokens = ["::text", #'
commit
guard
check "PLANTED sql_operator_tokens gains a second cast token (S-RAW-0d: the whitelist was widened)" 1 "settings.sql_operator_tokens gains '::text'"

fresh
cedit 's#^sql_library_files = \[$#sql_library_files = [\n  "rust-backend/crates/vezha-adapter-postgres/src/tx.rs",#'
commit
guard
check "PLANTED sql_library_files gains a file (S-RAW-0d: the typed-binding macros of one more file are counted as zero)" 1 "settings.sql_library_files gains 'rust-backend/crates/vezha-adapter-postgres/src/tx.rs'"

fresh
cedit '/^sql_library_files = \[/,/^\]/{/catalog\.rs/d}'
commit
guard
check "PASS sql_library_files loses a file (the exemption shrinks: tightening is free)" 0 'OK'

fresh
cedit '/^sql_library_files = \[/,/^\]/d'
commit
guard
check "PASS sql_library_files removed altogether (nothing exempt any more)" 0 'OK'

fresh
cedit 's#^process_spawn_globs = \[\]#process_spawn_globs = ["rust-backend/crates/vezha-backend/src/runner.rs"]#'
commit
guard
check "PLANTED process_spawn_globs gains a module (S-RAW-0b: a process may be spawned there)" 1 "settings.process_spawn_globs gains 'rust-backend/crates/vezha-backend/src/runner.rs'"

fresh
cedit 's#^ffi_extern_globs = \[\]#ffi_extern_globs = ["rust-backend/crates/vezha-backend/src/ffi.rs"]#'
commit
guard
check "PLANTED ffi_extern_globs gains a module (S-RAW-0b: a foreign-function block may be declared there)" 1 "settings.ffi_extern_globs gains 'rust-backend/crates/vezha-backend/src/ffi.rs'"

fresh
cedit 's#^no_sql_waivers = true$#no_sql_waivers = false#'
commit
guard
check "PLANTED no_sql_waivers = false (S-RAW-0b: a waiver of raw SQL is accepted again)" 1 'settings.no_sql_waivers is no longer true'

fresh
cedit '/^no_sql_waivers = true$/d'
commit
guard
check "PLANTED no_sql_waivers removed" 1 'settings.no_sql_waivers is no longer true'

fresh
cedit 's#"rusqlite", ##'
commit
guard
check "PLANTED db_crate_names loses rusqlite (S-RAW-0b: it is no longer a database crate)" 1 "settings.db_crate_names loses 'rusqlite'"

fresh
cedit 's#"sql", ##'
commit
guard
check "PLANTED db_crate_name_parts loses the part sql" 1 "settings.db_crate_name_parts loses 'sql'"

fresh
cedit 's#^crates = \["tokio-postgres", "vezha-adapter-postgres"\]#crates = ["tokio-postgres", "vezha-adapter-postgres", "rusqlite"]#'
commit
guard
check "PLANTED a database crate added to the allowance of an existing manifest (rusqlite in the backend)" 1 "\\[\\[db_crate_allow\\]\\] rust-backend/crates/vezha-backend/Cargo.toml gains 'rusqlite'"

fresh
cappend '[[db_crate_allow]]
manifest = "rust-backend/crates/vezha-application/Cargo.toml"
crates = ["rusqlite"]
reason = "someone wants a database driver in the application layer"
approval = "VEZHA-29"
owner = "team-core"'
commit
guard
check "PLANTED a new [[db_crate_allow]] (S-RAW-0b: another manifest may name a database crate)" 1 'new \[\[db_crate_allow\]\] rust-backend/crates/vezha-application/Cargo.toml'

fresh
cappend '[[rust_out_of_scope]]
dir = "rust-backend/crates/vezha-backend/src/hidden"
reason = "someone wants a directory of Rust sources the scan does not reach"
approval = "VEZHA-29"
owner = "team-core"'
commit
guard
check "PLANTED a new [[rust_out_of_scope]] directory (S-RAW-0b: Rust sources the unreachable-rust-file rule stops reporting)" 1 'new \[\[rust_out_of_scope\]\] rust-backend/crates/vezha-backend/src/hidden'

# S-RAW-0f: the one `impl SimpleConnection` that executes nothing is pinned by file, type and tokens: another one, or another body, is the owner's
fresh
cappend '[[inert_connection_impl]]
file = "rust-backend/crates/vezha-adapter-postgres/src/other.rs"
type = "Recorder"
tokens = "impl diesel : : connection : : SimpleConnection for Recorder { }"
reason = "someone wants a second impl of the trait that runs a SQL string"
approval = "VEZHA-29"
owner = "team-core"'
commit
guard
check "PLANTED a new [[inert_connection_impl]] (S-RAW-0f: a second impl of SimpleConnection stops being a finding)" 1 'new \[\[inert_connection_impl\]\] rust-backend/crates/vezha-adapter-postgres/src/other.rs Recorder'

fresh
cedit 's#SimpleConnection for Recorder \{ fn batch_execute \( & mut self , query : & str \) - > QueryResult < \( \) > \{ self \. scripts \. push#SimpleConnection for Recorder { fn batch_execute ( \& mut self , query : \& str ) - > QueryResult < ( ) > { self . run ( query ) ; self . scripts . push#'
commit
guard
check "PLANTED the pinned tokens of the [[inert_connection_impl]] change (S-RAW-0f: another body under the same file and type)" 1 'the pinned tokens of the impl changed'

# -- tightening and neutral edits: green
fresh
cedit 's#^db_crate_names = \[$#db_crate_names = [\n  "a_new_database_crate",#'
cedit 's#^db_crate_name_parts = \["postgres"#db_crate_name_parts = ["newpart", "postgres"#'
commit
guard
check "PASS db_crate_names / db_crate_name_parts gain an entry (tightening: more crates are judged)" 0 'OK:'

fresh
cedit 's#^sql_migration_globs = .*#sql_migration_globs = []#'
commit
guard
check "PASS sql_migration_globs emptied (tightening: every SQL file is a finding)" 0 'OK:'

fresh
cedit 's#^informational_rules = .*#informational_rules = ["raw-sql-literal-test"]#'
commit
guard
check "PASS informational_rules loses an entry (tightening: the gate counts more)" 0 'OK:'

fresh
cedit 's#^size_limit_lines = 2000$#size_limit_lines = 1500#'
commit
guard
check "PASS size_limit_lines lowered 2000 -> 1500" 0 'OK:'

fresh
cedit 's#^sql_adapter_globs = .*#sql_adapter_globs = []#'
commit
guard
check "PASS sql_adapter_globs emptied (tightening)" 0 'OK:'

fresh
cedit 's#^workspace_manifests = .*#workspace_manifests = ["rust-backend/Cargo.toml", "agent/Cargo.toml"]#'
commit
guard
check "PASS workspace_manifests gains an entry (more is checked)" 0 'OK:'

fresh
cedit '/^\[\[edge\]\]$/{N;N;/from = "application"\nto = "domain"$/d}'
commit
guard
check "PASS an [[edge]] removed (tightening)" 0 'OK:'

fresh
cedit 's#^crates = \["axum", "tonic"\]$#crates = ["axum", "tonic", "hyper"]#'
commit
guard
check "PASS a [[forbid]] widened by a crate (tightening)" 0 'OK:'

fresh
cappend '[[forbid]]
layers = ["backend"]
crates = ["diesel"]
reason = "a new rule of the owner: nothing but sqlx-free adapters"'
commit
guard
check "PASS a new [[forbid]] block" 0 'OK:'

fresh
cappend '[[module]]
glob = "rust-backend/crates/vezha-backend/src/brand_new.rs"
layer = "backend"
note = "a new file must be mapped"

[[layer]]
name = "extra"
description = "a new layer, free by itself (its edges are not)"'
commit
guard
check "PASS a new [[module]] and [[layer]] (new files must be mapped)" 0 'OK:'

# S-RAW-0e (QA finding 7 of round 3): a new [[crate]] is no longer free: the crate map decides which crates are scanned and in which layer
fresh
cappend '[[crate]]
name = "new-crate"
path = "rust-backend/crates/new-crate"
layer = "backend"'
commit
guard
check "PLANTED a new [[crate]] of the map (S-RAW-0e: a new crate needs the owner)" 1 "arch-config.toml: new \\[\\[crate\\]\\] new-crate"
guard BASELINE_ACCEPTED=true
check "PASS the same with the label baseline-accepted" 0 'ACCEPTED'

fresh
cedit 's#^(\[\[layer\]\])$#\# a comment-only edit\n\1#'
commit
guard
check "PASS a comment-only edit of the arch config" 0 'OK:'

fresh2
cedit 's#^expires = "2027-02-25"$#expires = "2027-01-15"#'
commit
guard
check "PASS the expiry of existing waivers shortened" 0 'OK:'

fresh2
cedit '/^\[\[allow_sql\]\]$/,/^expires = /d'
commit
guard
check "PASS an [[allow_sql]] removed (tightening)" 0 'OK:'

# -- the label, the self-protection, the shape of the file
fresh
cedit 's#^(informational_rules = \[.*)\]$#\1, "raw-sql-literal"]#'
commit
guard BASELINE_ACCEPTED=true
check "PASS the owner label turns the loosened arch config into ACCEPTED (the one override, not a new one)" 0 'ACCEPTED'

fresh
cedit 's#^(informational_rules = \[.*)\]$#\1, "raw-sql-literal"]#'
commit
neuter
base_guard
check "PLANTED the loosened arch config + a neutered baseline_guard.py in the same pull request: the BASE's guard is still red" 1 'informational_rules gains'

fresh
rm "$(cb)"
commit
guard
check "PLANTED the arch config deleted" 1 'arch-config.toml: the baseline file is deleted'

fresh
printf '[[edge\n' >>"$(cb)"
commit
guard
check "PLANTED an unparseable arch config is refused (exit 2, fail closed, not 'nothing weaker')" 2 'cannot be parsed as TOML'

fresh
cedit 's#^size_limit_lines = 2000$#size_limit_lines = "2000"#'
commit
guard
check "PLANTED a wrong type (size_limit_lines as a string) is refused (exit 2)" 2 'size_limit_lines must be an integer'

fresh
cedit 's#^(informational_rules = \[.*)\]$#\1, "raw-sql-literal"]#'
printf '[[edge\n' >>"$(cb)"
commit
guard BASELINE_ACCEPTED=true
check "PLANTED an unparseable arch config still fails with the label (the label accepts findings, not unreadable input)" 2 'cannot be parsed as TOML'

fresh
cp "$(cb)" "$tmp/r/ci/baselines/arch-config.toml"
commit
guard
check "PLANTED the reserved name arch-config.toml inside ci/baselines is refused" 2 'name is reserved for ci/arch/architecture.toml'

# the change that INTRODUCES the config (the base has none): nothing to compare with, but it must parse
rm -rf "$tmp/intro2"
mkdir -p "$tmp/intro2/scripts/ci" "$tmp/intro2/ci"
cp "$root/scripts/ci/baseline-guard.sh" "$root/scripts/ci/baseline_guard.py" "$tmp/intro2/scripts/ci/"
cp -R "$root/ci/baselines" "$tmp/intro2/ci/baselines"
(
  cd "$tmp/intro2"
  git init -q -b main
  git config user.name tester
  git config user.email tester@example.invalid
  git config core.autocrlf false
  git add -A
  git commit -qm base
  git update-ref refs/remotes/origin/main HEAD
  git checkout -q -b pr
  mkdir -p ci/arch
  cp "$root/ci/arch/architecture.toml" ci/arch/architecture.toml
  git add -A
  git commit -qm "add the arch config"
)
rc=0
out=$(cd "$tmp/intro2" && env BASELINE_TREE="$tmp/intro2" bash scripts/ci/baseline-guard.sh 2>&1) || rc=$?
check "PASS the change that introduces ci/arch/architecture.toml (none on the base) compares with nothing" 0 'arch-config.toml: not on the base branch yet'

# ---------------------------------------------------------------- VEZHA-29 S-RAW-1b (QF-7): the released migration hashes are append-only
hp=rust-backend/crates/vezha-adapter-postgres/migrations/released-hashes.txt
hfile() { echo "$tmp/r/$hp"; }
first_hash_line=$(grep -v '^#' "$root/$hp" | head -n 1)
[ -n "$first_hash_line" ] || { echo "test-baseline-guard: $hp has no entry (the cases for the migration hashes need one)" >&2; exit 2; }
hash_file=$(printf '%s' "$first_hash_line" | cut -d' ' -f1)

fresh
guard
check "PASS the migration hashes unchanged: counted among the ${nfiles} files" 0 "OK: ${nfiles} baseline file\\(s\\) checked"

fresh
printf 'business/00000000000099_new_one/up.sql 120 0123456789abcdef\n' >>"$(hfile)"
commit
guard
check "PASS a NEW migration's lines are appended (the normal edit)" 0 'OK:'

fresh
awk -v f="$hash_file" '$1 == f { $3 = "ffffffffffffffff" } { print }' "$(hfile)" >"$tmp/h.new" && cp "$tmp/h.new" "$(hfile)"
commit
guard
check "PLANTED a released migration file's hash is changed (it was edited)" 1 "released migration file ${hash_file//./\\.} changed"

fresh
grep -v -F "$first_hash_line" "$(hfile)" >"$tmp/h.new" && cp "$tmp/h.new" "$(hfile)"
commit
guard
check "PLANTED a released migration file's line is removed from the list" 1 "released migration file ${hash_file//./\\.} is no longer listed"

fresh
rm "$(hfile)"
commit
guard
check "PLANTED the list of migration hashes is deleted" 1 'migration-hashes.txt: the baseline file is deleted'

fresh
printf 'business/x/up.sql nolength 0123456789abcdef\n' >>"$(hfile)"
guard
check "PLANTED a malformed line of the hash list fails closed" 2 "expected '<file> <length> <hash>'"

# VEZHA-29 S-RAW-1b QA: the cases the dev's six leave open (a line of the OTHER sets, a length, a rename, a duplicate, order and comments)
fresh
grep -v '^#' "$root/$hp" | awk '{ l[NR] = $0 } END { for (i = NR; i >= 1; i--) print l[i] }' >"$tmp/h.rev"
{ grep '^#' "$root/$hp"; cat "$tmp/h.rev"; } >"$(hfile)"
commit
guard
check "PASS the lines of the hash list only REORDERED (order is not part of the pin)" 0 'OK:'

fresh
printf '# a new comment line\n' | cat - "$(hfile)" >"$tmp/h.new" && cp "$tmp/h.new" "$(hfile)"
commit
guard
check "PASS a comment-only edit of the hash list" 0 'OK:'

fresh
metrics_line=$(grep '^metrics/' "$root/$hp" | head -n 1)
[ -n "$metrics_line" ] || { echo "test-baseline-guard: $hp has no metrics/ entry" >&2; exit 2; }
metrics_file=$(printf '%s' "$metrics_line" | cut -d' ' -f1)
awk -v f="$metrics_file" '$1 == f { $3 = "ffffffffffffffff" } { print }' "$(hfile)" >"$tmp/h.new" && cp "$tmp/h.new" "$(hfile)"
commit
guard
check "PLANTED a released migration of the METRICS set is edited (the guard covers every set, not only the business one)" 1 "released migration file ${metrics_file//./\\.} changed"

fresh
awk -v f="$hash_file" '$1 == f { $2 = $2 + 1 } { print }' "$(hfile)" >"$tmp/h.new" && cp "$tmp/h.new" "$(hfile)"
commit
guard
check "PLANTED only the LENGTH of a released migration file changes in the list" 1 "released migration file ${hash_file//./\\.} changed"

fresh
awk -v f="$hash_file" '$1 == f { $1 = "business/00000000000001_baseline_renamed/up.sql" } { print }' "$(hfile)" >"$tmp/h.new" && cp "$tmp/h.new" "$(hfile)"
commit
guard
check "PLANTED a released migration directory is renamed (the same hash under a new path: the old path is gone)" 1 "released migration file ${hash_file//./\\.} is no longer listed"

fresh
printf '%s\n' "$first_hash_line" >>"$(hfile)"
guard
check "PLANTED a duplicate entry in the hash list fails closed" 2 "duplicate entry for"

# ---------------------------------------------------------------- the wire conformance call (VEZHA-59 M5b, M5c Q4/Q6)
# baseline-guard.sh also runs scripts/ci/check-conformance-changes.sh against the same merge base: a frame of
# proto/conformance that changed or went missing needs a contract version and a CHANGES.md row; the label does not accept
# it. A small repository of its own (two synthetic frames), the base commit on origin/main, the change on a branch.
rm -rf "$tmp/confbase"
mkdir -p "$tmp/confbase/scripts/ci" "$tmp/confbase/ci/arch" "$tmp/confbase/proto/conformance"
cp "$root/scripts/ci/baseline-guard.sh" "$root/scripts/ci/baseline_guard.py" "$root/scripts/ci/check-conformance-changes.sh" "$tmp/confbase/scripts/ci/"
cp -R "$root/ci/baselines" "$tmp/confbase/ci/baselines"
cp "$root/ci/arch/baseline.txt" "$root/ci/arch/architecture.toml" "$tmp/confbase/ci/arch/"
printf '1.3.0\n' >"$tmp/confbase/proto/CONTRACT_VERSION"
printf '000000000208010a\n' >"$tmp/confbase/proto/conformance/a.frame.hex"
printf '000000000208020b\n' >"$tmp/confbase/proto/conformance/b.frame.hex"
printf '# Changed frames\n\n| Frame | Contract version | Reason |\n|---|---|---|\n' >"$tmp/confbase/proto/conformance/CHANGES.md"
(
  cd "$tmp/confbase"
  git init -q -b main
  git config user.name tester
  git config user.email tester@example.invalid
  git config core.autocrlf false
  git add -A
  git commit -qm base
  git update-ref refs/remotes/origin/main HEAD
  git checkout -q -b pr
)
fresh_conf() { rm -rf "$tmp/r"; cp -R "$tmp/confbase" "$tmp/r"; }
cf() { echo "$tmp/r/proto/conformance/$1"; }

fresh_conf
guard
check "PASS conformance: the frames unchanged (control)" 0 'check-conformance-changes: OK: no frame'

fresh_conf
printf '000000000208010b\n' >"$(cf a.frame.hex)"
commit
guard
check "PLANTED conformance: a frame changed without a contract version and a CHANGES.md row" 1 'frame a changed: CHANGES.md has no NEW row'
guard BASELINE_ACCEPTED=true
check "PLANTED conformance: the label baseline-accepted does not accept a changed frame" 1 'frame a changed'
guard CI=true
check "PLANTED conformance: the same in CI" 1 'frame a changed'

fresh_conf
printf '000000000208010b\n' >"$(cf a.frame.hex)"
printf '1.4.0\n' >"$tmp/r/proto/CONTRACT_VERSION"
printf '| a | 1.4.0 | the heartbeat moved |\n' >>"$(cf CHANGES.md)"
commit
guard
check "PASS conformance: a changed frame with its version bump and its CHANGES.md row" 0 'check-conformance-changes: OK: 1 changed frame'

fresh_conf
rm "$(cf b.frame.hex)"
commit
guard
check "PLANTED conformance: a frame removed" 1 'frame b removed'

fresh_conf
git -C "$tmp/r" rm -q -r proto/conformance
commit
guard
check "PLANTED conformance: the WHOLE proto/conformance directory deleted is a failure, not a skip (Q4)" 1 'the whole directory proto/conformance is gone'
guard BASELINE_ACCEPTED=true
check "PLANTED conformance: ... and the label does not accept it" 1 'the whole directory proto/conformance is gone'
guard CI=true
check "PLANTED conformance: ... in CI too" 1 'the whole directory proto/conformance is gone'

fresh_conf
git -C "$tmp/r" rm -q -r proto/conformance
printf '1.4.0\n' >"$tmp/r/proto/CONTRACT_VERSION"
commit
guard
check "PLANTED conformance: the directory deleted together with a contract version bump is still a failure" 1 'the whole directory proto/conformance is gone'

# the base has no frames (the change that introduces them): nothing to compare, and not a failure
fresh_conf
git -C "$tmp/r" checkout -q main
git -C "$tmp/r" rm -q -r proto/conformance
git -C "$tmp/r" commit -qm "no frames on the base"
git -C "$tmp/r" update-ref refs/remotes/origin/main HEAD
git -C "$tmp/r" checkout -q -b intro
mkdir -p "$tmp/r/proto/conformance"
printf '000000000208010a\n' >"$(cf a.frame.hex)"
commit
guard CI=true
check "PASS conformance: a base without frames (this change introduces them) is skipped, in CI too" 0 'SKIPPED: the base .* has no frame'

# a base whose checkout has no conformance guard at all (the change that introduces it): the call is skipped
fresh_conf
# (S-RAW-0e: the guard script is a guard path, so its absence has to be the BASE's too: the change that introduces it is the one that has none)
git -C "$tmp/r" rm -q scripts/ci/check-conformance-changes.sh
git -C "$tmp/r" commit -qm "no conformance guard yet"
git -C "$tmp/r" update-ref refs/remotes/origin/main HEAD
git -C "$tmp/r" checkout -q -b boot
printf '000000000208010b\n' >"$(cf a.frame.hex)"
guard
check "PASS conformance: no check-conformance-changes.sh in the guard's own tree (the bootstrap): nothing is run" 0 'baseline-guard: OK'

# ---------------------------------------------------------------- S-RAW-0c: the compiler-resolved raw-SQL guard
sl() { echo "$tmp/r/ci/sql-lint/$1"; }
sledit() { # sledit FILE-OF-ci/sql-lint SED-EXPRESSION: must change the file
  local before after
  before=$(cat "$(sl "$1")")
  sed -i -E "$2" "$(sl "$1")"
  after=$(cat "$(sl "$1")")
  if [ "$before" = "$after" ]; then
    echo "FAIL: the test edit '$2' changed nothing in ci/sql-lint/$1"
    exit 2
  fi
}
SF=$(awk '$1 ~ /^[0-9]+$/ && $1 > 1 { print $3; exit }' "$root/ci/baselines/sql-lint.txt")
SP=$(awk '$1 ~ /^[0-9]+$/ && $1 > 1 { print $2; exit }' "$root/ci/baselines/sql-lint.txt")
SC=$(awk '$1 ~ /^[0-9]+$/ && $1 > 1 { print $1; exit }' "$root/ci/baselines/sql-lint.txt")
[ -n "$SF" ] && [ "$SC" -gt 1 ] || { echo "test-baseline-guard: ci/baselines/sql-lint.txt has no group with a count above 1: fix the test" >&2; exit 2; }

fresh
edit sql-lint.txt "s#^${SC} ${SP} ${SF}\$#$((SC + 1)) ${SP} ${SF}#"
commit
guard
check "PLANTED sql-lint.txt: a higher count of a pinned (path, file) group (S-RAW-0c)" 1 "sql-lint.txt: ${SP} ${SF} rose ${SC} -> $((SC + 1))"

fresh
echo "1 tokio_postgres::Client::query rust-backend/crates/vezha-backend/src/new_module.rs" >>"$(b sql-lint.txt)"
commit
guard
check "PLANTED sql-lint.txt: a NEW group (a raw call that moved to another file)" 1 "sql-lint.txt: new group 'tokio_postgres::Client::query rust-backend/crates/vezha-backend/src/new_module.rs'"

fresh
edit sql-lint.txt "s#^${SC} ${SP} ${SF}\$#$((SC - 1)) ${SP} ${SF}#"
commit
guard
check "PASS sql-lint.txt: a lower count (the debt shrinks)" 0 'OK:'

fresh
sledit clippy.toml '/path = "tokio_postgres::Client::query_one_scalar"/d'
commit
guard
check "PLANTED ci/sql-lint/clippy.toml loses a disallowed path (the compiler stops reporting it)" 1 "sql-lint-config.toml: disallowed-methods no longer disallows tokio_postgres::Client::query_one_scalar"

fresh
sledit clippy.toml '/path = "diesel::query_builder::SqlQuery"/d'
commit
guard
check "PLANTED ci/sql-lint/clippy.toml loses a disallowed TYPE" 1 "sql-lint-config.toml: disallowed-types no longer disallows diesel::query_builder::SqlQuery"

fresh
sledit clippy.toml '/path = "diesel::infix_operator"/d'
commit
guard
check "PLANTED ci/sql-lint/clippy.toml loses a disallowed MACRO" 1 "sql-lint-config.toml: disallowed-macros no longer disallows diesel::infix_operator"

fresh
printf 'avoid-breaking-exported-api = false\nmsrv = "1.0.0"\n' >>"$(sl clippy.toml)"
commit
guard
check "PLANTED ci/sql-lint/clippy.toml gains a key the guard does not know" 1 "sql-lint-config.toml: a new key 'avoid-breaking-exported-api'"

fresh
sledit clippy.toml 's#^(disallowed-macros = \[)$#\1\n    { path = "diesel::an_extra_macro", allow-invalid = true, reason = "x" },#'
commit
guard
# S-RAW-0e: no baseline kind finds anything weaker (the path is a tightening); the ONE finding is that the guard code ci/sql-lint/** changed
check "PASS ci/sql-lint/clippy.toml gains a disallowed path (tightening): nothing weaker but the edit of the guard code itself" 1 'guard-paths.txt: the guard code ci/sql-lint/clippy.toml changed'
if printf '%s\n' "$out" | grep -q 'FAIL: 1 change(s) make a baseline weaker'; then
  cases=$((cases + 1)); echo "ok: that is the ONLY finding (the tightening itself is no weaker)"
else
  failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: more than the guard-code finding for a tightening of clippy.toml"
fi
guard BASELINE_ACCEPTED=true
check "PASS the same with the label baseline-accepted" 0 'ACCEPTED'

fresh
printf 'rust-backend/crates/vezha-backend/src/dead.rs\n' >>"$(sl uncompiled-allow.txt)"
commit
guard
check "PLANTED uncompiled-allow.txt gains a file (a Rust file the compiler never reads)" 1 "sql-lint-uncompiled.txt: new entry 'rust-backend/crates/vezha-backend/src/dead.rs'"

fresh
printf 'rust-backend/crates/vezha-backend/src/queries.sql\n' >>"$(sl compiled-data-allow.txt)"
commit
guard
check "PLANTED compiled-data-allow.txt gains a file (a SQL text compiled into production)" 1 "sql-lint-data.txt: new entry 'rust-backend/crates/vezha-backend/src/queries.sql'"

fresh
sledit inventory.txt 's#^(tokio-postgres execute_typed) listed$#\1 safe:no_sql#'
commit
guard
check "PLANTED inventory.txt: a listed entry point is declared safe" 1 "sql-lint-inventory.txt: tokio-postgres execute_typed was .listed. and is .safe:no_sql. now"

fresh
printf 'tokio-postgres a_new_verb listed\n' >>"$(sl inventory.txt)"
commit
guard
check "PASS inventory.txt gains a `listed` line (a new entry point that is disallowed): only the edit of the guard code is found" 1 'guard-paths.txt: the guard code ci/sql-lint/inventory.txt changed'
if printf '%s\n' "$out" | grep -q 'new `safe` entry'; then
  failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: a new listed line was read as a new safe one"
else
  cases=$((cases + 1)); echo "ok: a new listed line is not a safe entry"
fi

fresh
printf 'tokio-postgres a_new_verb safe:no_sql_in_it\n' >>"$(sl inventory.txt)"
commit
guard
check "PLANTED inventory.txt gains a SAFE line (S-RAW-0e: an entry point of a SQL crate that takes text is declared harmless, no gate reads the claim)" 1 'new .safe. entry tokio-postgres a_new_verb'

fresh
cedit_sql() { # a sed edit of the architecture config that must change it
  local before after
  before=$(cat "$(cb)")
  sed -i -E "$1" "$(cb)"
  after=$(cat "$(cb)")
  [ "$before" != "$after" ] || { echo "FAIL: the test edit '$1' changed nothing in ci/arch/architecture.toml"; exit 2; }
}
cedit_sql 's#"dblink\*", ##'
commit
guard
check "PLANTED sql_dangerous_functions loses dblink* (a binding of dblink_exec is no longer refused)" 1 "settings.sql_dangerous_functions loses 'dblink\*'"

fresh
cedit_sql 's#^db_graph_manifests = \["rust-backend/Cargo.toml", #db_graph_manifests = [#'
commit
guard
check "PLANTED db_graph_manifests loses the backend workspace (its resolved graph is no longer judged)" 1 "settings.db_graph_manifests loses 'rust-backend/Cargo.toml'"

fresh
cedit_sql 's#^packages = \["postgres-protocol", "postgres-types"\]#packages = ["postgres-protocol", "postgres-types", "rusqlite"]#'
commit
guard
check "PLANTED [[db_graph_allow]] gains the database package rusqlite for the domain-side members" 1 "gains the database package 'rusqlite'"

fresh
cedit_sql 's#^members = \["vezha-adapter-postgres", "vezha-backend"\]#members = ["vezha-adapter-postgres", "vezha-backend", "vezha-domain"]#'
commit
guard
check "PLANTED [[db_graph_allow]] widens the adapter entry to another member (the domain crate may now hold diesel)" 1 "vezha-domain gains the database package 'diesel'"

# =================================================================================================================== S-RAW-0e
# QA finding 7 of round 3: the guard code and the dependency set were not judged by the PR guard; finding 4: the library is pinned by binding name;
# finding 3: a neutral-name dependency; finding 5: the content of a pinned statement
first_data_line() { awk '!/^#/ && NF { print; exit }' "$1"; }
lines_but_first() { awk '!/^#/ && NF && !seen { seen = 1; next } { print }' "$1"; }

# --- ci/baselines/sql-library.txt: the typed function library pinned by name
fresh
printf 'rust-backend/crates/vezha-adapter-postgres/src/functions.rs | define_sql_function | pg_new | pg_new |  | ( a : Text ) - > Text\n' >>"$(b sql-library.txt)"
commit
guard
check "PLANTED sql-library.txt: a NEW typed binding (the library is the owner's decision, not a Rust signature)" 1 'sql-library.txt: new or changed typed binding: .*pg_new'
guard BASELINE_ACCEPTED=true
check "PASS the same with the label baseline-accepted" 0 'ACCEPTED'

fresh
{ grep '^#' "$(b sql-library.txt)"; first_data_line "$(b sql-library.txt)" | sed 's/Text/BigInt/;s/$/ x/'; lines_but_first "$(b sql-library.txt)"; } >"$tmp/lib.new"
cp "$tmp/lib.new" "$(b sql-library.txt)"
commit
guard
check "PLANTED sql-library.txt: a binding whose signature CHANGED (a removed line and a new one)" 1 'sql-library.txt: new or changed typed binding'

fresh
{ grep '^#' "$(b sql-library.txt)"; lines_but_first "$(b sql-library.txt)"; } >"$tmp/lib.new"
cp "$tmp/lib.new" "$(b sql-library.txt)"
commit
guard
check "PASS sql-library.txt: a binding removed from the library (the library shrinks)" 0 'OK:'

fresh
rm "$(b sql-library.txt)"
commit
guard
check "PLANTED sql-library.txt is deleted" 1 'sql-library.txt: the baseline file is deleted'

# --- ci/baselines/sql-macros.txt and sql-text.txt: the same rule as the architecture baseline (no new group, no higher count)
for pin in sql-macros.txt sql-text.txt; do
  fresh
  line=$(first_data_line "$(b $pin)")
  count=${line%% *}
  rest=${line#* }
  { grep '^#' "$(b $pin)"; echo "$((count + 1)) $rest"; lines_but_first "$(b $pin)"; } >"$tmp/pin.new"
  cp "$tmp/pin.new" "$(b $pin)"
  commit
  guard
  check "PLANTED $pin: a higher count of a pinned group" 1 "$pin: ${rest%% *} .* rose $count -> $((count + 1))"

  fresh
  printf '1 0123456789abcdef rust-backend/crates/vezha-backend/src/new_module.rs\n' >>"$(b $pin)"
  commit
  guard
  check "PLANTED $pin: a NEW group (a new macro invocation site, or a changed / new statement text)" 1 "$pin: new group '0123456789abcdef rust-backend/crates/vezha-backend/src/new_module.rs'"

  fresh
  line=$(first_data_line "$(b $pin)")
  rest=${line#* }
  { grep '^#' "$(b $pin)"; echo "1 ffffffffffffffff ${rest#* }"; lines_but_first "$(b $pin)"; } >"$tmp/pin.new"
  cp "$tmp/pin.new" "$(b $pin)"
  commit
  guard
  check "PLANTED $pin: a pinned entry swapped for another of the same file (the statement SELECT -> DELETE case: every count is as it was)" 1 "$pin: new group 'ffffffffffffffff"

  fresh
  { grep '^#' "$(b $pin)"; lines_but_first "$(b $pin)"; } >"$tmp/pin.new"
  cp "$tmp/pin.new" "$(b $pin)"
  commit
  guard
  check "PASS $pin: an entry removed (the debt shrinks)" 0 'OK:'
done

# --- the guard code itself
gcommit_edit() { # gcommit_edit RELATIVE-PATH: append a line to a file of the copy and commit
  printf '# an edit\n' >>"$tmp/r/$1"
  commit
}
for path in scripts/ci/check-sql-lint.sh scripts/ci/sql_lint.py scripts/ci/check-domain-deps.sh ci/sql-lint/canary-backend.rs.in tools/arch-check/src/dbgraph.rs \
            scripts/ci/baseline_guard.py ci/sql-lint/corpus-adapter.rs.in ci/sql-lint/corpus.txt \
            rust-backend/crates/vezha-adapter-postgres/tests/get_result_on_writes.rs rust-backend/crates/vezha-adapter-postgres/tests/first_row_contract.rs \
            scripts/ci/test-get-result-scan-mutants.sh scripts/ci/test-get-result-external-macros.sh; do
  fresh
  gcommit_edit "$path"
  guard
  check "PLANTED an edit of the guard code $path needs the owner's label (S-RAW-0e)" 1 "guard-paths.txt: the guard code $path changed"
done
fresh
gcommit_edit scripts/ci/check-sql-lint.sh
guard BASELINE_ACCEPTED=true
check "PASS an edit of the guard code with the label baseline-accepted" 0 'ACCEPTED'

fresh
printf '# an uncommitted edit\n' >>"$tmp/r/scripts/ci/check-sql-lint.sh"
guard
check "PLANTED an UNCOMMITTED edit of a guard script (the working tree is judged)" 1 'the guard code scripts/ci/check-sql-lint.sh changed'

fresh
rm "$tmp/r/scripts/ci/check-sql-lint.sh"
commit
guard
check "PLANTED a guard script is DELETED" 1 'the guard code scripts/ci/check-sql-lint.sh changed'

fresh
printf '#!/usr/bin/env bash\ntrue\n' >"$tmp/r/scripts/ci/check-brand-new-guard.sh"
commit
guard
check "PLANTED a NEW check-* script (a guard that is a no-op, or one that replaces another)" 1 'the guard code scripts/ci/check-brand-new-guard.sh changed'

# S-RAW-12e (QF-3 of the S-RAW-12d QA, plant p4): the QA gutted the mutant runner to `exit 0` and the guard answered rc 0 with no finding
for runner in test-get-result-scan-mutants.sh test-get-result-external-macros.sh; do
  fresh
  printf '#!/usr/bin/env bash\nexit 0\n' >"$tmp/r/scripts/ci/$runner"
  commit
  guard
  check "PLANTED the runner $runner is GUTTED to exit 0 (S-RAW-12e: it is guard code, the guard names it)" 1 "guard-paths.txt: the guard code scripts/ci/$runner changed"
  fresh
  rm "$tmp/r/scripts/ci/$runner"
  commit
  guard
  check "PLANTED the runner $runner is DELETED" 1 "guard-paths.txt: the guard code scripts/ci/$runner changed"
done
fresh
printf '#!/usr/bin/env bash\nexit 0\n' >"$tmp/r/scripts/ci/test-get-result-brand-new.sh"
commit
guard
check "PLANTED a NEW sibling script test-get-result-* (any script of the family is judged, a new one included)" 1 'guard-paths.txt: the guard code scripts/ci/test-get-result-brand-new.sh changed'
fresh
printf '#!/usr/bin/env bash\nexit 0\n' >"$tmp/r/scripts/ci/test-get-results-brand-new.sh"
commit
guard
check "PASS a script whose name only looks like the family (test-get-results-*: not a pattern of the guard)" 0 'OK:'

fresh
printf '# an edit\n' >>"$tmp/r/scripts/ci/clippy-gate.sh"
commit
guard
check "PASS an edit of a script that is not guard code (clippy-gate.sh has its own no-slack baseline)" 0 'OK:'

# --- the Cargo manifests: every new dependency, a git / path / other-registry / renamed one in particular
cargo_a() { # cargo_a EXTRA-DEPENDENCIES-LINE: rewrite crates/a/Cargo.toml with one more line under [dependencies]
  cat >"$tmp/r/rust-backend/crates/a/Cargo.toml" <<TOML
[package]
name = "a"
version = "0.1.0"

[dependencies]
serde = { workspace = true }
tokio = { workspace = true }
$1

[dev-dependencies]
tempfile = "3"

[target.'cfg(unix)'.dependencies]
libc = "0.2"
TOML
}
fresh
cargo_a 'quickfetch = { git = "https://example.invalid/quickfetch" }'
commit
guard
check "PLANTED a GIT dependency in a crate of the backend (finding 3 of round 3: a neutral-name crate that wraps a driver)" 1 'cargo-manifests.txt: rust-backend/crates/a/Cargo.toml \[dependencies\] gains quickfetch \(a GIT dependency'
guard BASELINE_ACCEPTED=true
check "PASS the same with the label baseline-accepted" 0 'ACCEPTED'

fresh
cargo_a 'anyhow = "1"'
commit
guard
check "PLANTED a new registry dependency (every new edge needs the owner)" 1 'gains anyhow \(a new dependency'

fresh
cargo_a 'helper = { path = "../helper" }'
commit
guard
check "PLANTED a path dependency" 1 'gains helper \(a path dependency'

fresh
cargo_a 'helper = { version = "1", registry = "private" }'
commit
guard
check "PLANTED a dependency from another registry" 1 'gains helper \(a dependency from another registry'

fresh
cargo_a 'neutral = { version = "0.7", package = "tokio-postgres" }'
commit
guard
check "PLANTED a renamed dependency (package = tokio-postgres under a neutral name)" 1 'gains neutral \(a new dependency, package tokio-postgres\)'

fresh
sed 's#^tempfile = "3"#tempfile = "3"\nmockall = "0.13"#' "$tmp/r/rust-backend/crates/a/Cargo.toml" >"$tmp/m.new"
cp "$tmp/m.new" "$tmp/r/rust-backend/crates/a/Cargo.toml"
commit
guard
check "PLANTED a new dev-dependency" 1 '\[dev-dependencies\] gains mockall'

fresh
printf '[target.%s.dependencies]\nwinreg = "0.55"\n' "'cfg(windows)'" >>"$tmp/r/rust-backend/crates/a/Cargo.toml"
commit
guard
check "PLANTED a new target-specific dependency" 1 'gains winreg'

fresh
printf 'chrono = "0.4"\n' >>"$tmp/r/rust-backend/Cargo.toml"
commit
guard
check "PLANTED a new [workspace.dependencies] entry" 1 '\[workspace.dependencies\] gains chrono'

fresh
sed 's#^serde = { workspace = true }#serde = { git = "https://example.invalid/serde" }#' "$tmp/r/rust-backend/crates/a/Cargo.toml" >"$tmp/m.new"
cp "$tmp/m.new" "$tmp/r/rust-backend/crates/a/Cargo.toml"
commit
guard
check "PLANTED an existing dependency now comes from git" 1 'serde changed its source workspace/serde -> git/serde'

fresh
printf 'regex = "1"\n' >>"$tmp/r/agent/Cargo.toml"
commit
guard
check "PLANTED a new dependency of the agent" 1 'agent/Cargo.toml \[dependencies\] gains regex'

fresh
sed 's#^tempfile = "3"#tempfile = "3.19"#; s#^libc = "0.2"#libc = "0.2.170"#' "$tmp/r/rust-backend/crates/a/Cargo.toml" >"$tmp/m.new"
cp "$tmp/m.new" "$tmp/r/rust-backend/crates/a/Cargo.toml"
sed 's#^tokio = { version = "1", features = \["rt"\] }#tokio = { version = "1.40", features = ["rt", "macros"] }#' "$tmp/r/rust-backend/Cargo.toml" >"$tmp/m.new"
cp "$tmp/m.new" "$tmp/r/rust-backend/Cargo.toml"
commit
guard
check "PASS version bumps and a feature added to an existing dependency (no new edge)" 0 'OK:'

fresh
sed '/^libc = /d' "$tmp/r/rust-backend/crates/a/Cargo.toml" >"$tmp/m.new"
cp "$tmp/m.new" "$tmp/r/rust-backend/crates/a/Cargo.toml"
commit
guard
check "PASS a dependency removed" 0 'OK:'

# --- Cargo.lock: a package that is not from crates.io
lock_add() { # lock_add NAME VERSION [SOURCE-LINE]
  printf '\n[[package]]\nname = "%s"\nversion = "%s"\n%s\n' "$1" "$2" "${3:-}" >>"$tmp/r/rust-backend/Cargo.lock"
}
fresh
lock_add quickfetch 0.1.0 'source = "git+https://example.invalid/quickfetch#abc123"'
commit
guard
check "PLANTED a Cargo.lock package from a GIT source" 1 'cargo-locks.txt: rust-backend/Cargo.lock has a new package quickfetch 0.1.0 from .git\+https://example.invalid/quickfetch#abc123.'

fresh
lock_add other 1.0.0 'source = "registry+https://private.example.invalid/index"'
commit
guard
check "PLANTED a Cargo.lock package from another registry" 1 'has a new package other 1.0.0 from .registry\+https://private'

fresh
lock_add vendored 0.1.0
commit
guard
check "PLANTED a Cargo.lock package without a source (a new path package outside the workspace)" 1 'has a new package vendored 0.1.0 from .path.'

fresh
lock_add anyhow 1.0.99 'source = "registry+https://github.com/rust-lang/crates.io-index"'
commit
guard
check "PASS a new crates.io package in the lock (the normal result of a version bump)" 0 'OK:'

# --- the arch config: the closed list of the packages that may depend on a database package, the sources, the crate map
fresh
cedit_sql 's#^  "vezha-domain"\]#  "vezha-domain", "quickfetch"]#'
commit
guard
check "PLANTED [[db_dependents_allow]] gains a package (a neutral-name crate that wraps a driver)" 1 "\\[\\[db_dependents_allow\\]\\] rust-backend/Cargo.toml gains 'quickfetch'"

fresh
cedit_sql 's#^cargo_allowed_sources = \["registry\+https://github.com/rust-lang/crates.io-index"\]#cargo_allowed_sources = ["registry+https://github.com/rust-lang/crates.io-index", "git+https://example.invalid/x"]#'
commit
guard
check "PLANTED settings.cargo_allowed_sources gains a source (a git dependency would pass the arch gate)" 1 "settings.cargo_allowed_sources gains 'git\\+https://example.invalid/x'"

fresh
cedit_sql 's#"ts_stat\*", ##'
commit
guard
check "PLANTED sql_dangerous_functions loses ts_stat* (a binding of the function that runs its text as SQL passes the library check)" 1 "settings.sql_dangerous_functions loses 'ts_stat\\*'"

echo
echo "test-baseline-guard: $cases cases, $planted planted failures went red as expected, $failures unexpected"
if [ "$failures" -ne 0 ]; then
  echo "test-baseline-guard: FAILED" >&2
  exit 1
fi
echo "test-baseline-guard: OK"
