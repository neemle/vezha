#!/usr/bin/env bash
# Self-test of scripts/ci/check-agent-thread-lint.sh (VEZHA-26 E-VIEW-7 QA, extended by E-VIEW-8).
#
#   test-check-agent-thread-lint.sh
#
# The script is the thread guard of the Windows-only code (clippy `disallowed-methods`, run natively by the
# `Agent tests (Windows)` job). It had no self-test: a refactor that stopped it failing (an `|| true`, a
# dropped `-D`, a precondition that no longer looked at the config) was green everywhere. This test runs the
# REAL script against a FAKE `cargo` (no compile): the arguments clippy is given (two runs: `-D`, and
# `--force-warn` whose output the script reads), the exit status that is passed on, what a hit outside
# src/thread_heap.rs does, and every precondition (every path of the list in clippy.toml, the `deny` in
# Cargo.toml) with the failure it has to name. The copy lives in a mktemp directory; the tree is never
# touched. Needs bash, sed, grep, tr, awk.
#
# E-VIEW-8 turned the two KNOWN GAPS of the E-VIEW-7 QA (an empty `disallowed-methods = []` and the `deny`
# line under another table satisfied the preconditions) into planted cases, and added the cases of the
# `--force-warn` run (a group allow cannot hide a spawn from it).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

failures=0
cases=0
planted=0
rc=0
out=""

check() { # check NAME EXPECTED-RC PATTERN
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

# the fake cargo: records its arguments and compiles nothing. The deny run answers with $FAKE_CARGO_RC (0 when
# unset); the --force-warn run prints $FAKE_FORCE_HITS (by default the one call of a helper of thread_heap.rs
# that the real run reports; set it empty for a run that reports nothing) and answers with $FAKE_FORCE_RC.
mkdir -p "$tmp/bin"
cat >"$tmp/bin/cargo" <<'FAKE'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$FAKE_CARGO_LOG"
default_hit='src/thread_heap.rs:129:5: warning: use of a disallowed method `std::thread::spawn`'
case " $* " in
  *" --force-warn "*)
    printf '%s\n' "${FAKE_FORCE_HITS-$default_hit}"
    exit "${FAKE_FORCE_RC:-0}"
    ;;
esac
[ "${FAKE_CARGO_RC:-0}" -eq 0 ] || echo "error: use of a disallowed method \`std::thread::spawn\` (fake cargo)" >&2
exit "${FAKE_CARGO_RC:-0}"
FAKE
chmod +x "$tmp/bin/cargo"

fresh() {
  rm -rf "$tmp/t"
  mkdir -p "$tmp/t/scripts/ci" "$tmp/t/agent"
  cp "$root/scripts/ci/check-agent-thread-lint.sh" "$tmp/t/scripts/ci/"
  cp "$root/agent/clippy.toml" "$root/agent/Cargo.toml" "$tmp/t/agent/"
  : >"$tmp/cargo.log"
}
edit() { # edit FILE-OF-agent/ SED-EXPRESSION in the copy; fails loudly when nothing changed
  local f="$tmp/t/agent/$1"
  sed -E -e "$2" "$f" >"$f.new"
  if cmp -s "$f" "$f.new"; then
    echo "FAIL: the test edit '$2' changed nothing in $1 (the file format moved?)"
    exit 2
  fi
  mv "$f.new" "$f"
}
run() { # run [ARGS...]: the script of the copy, the fake cargo first on the PATH
  rc=0
  out=$(cd "$tmp/t" && PATH="$tmp/bin:$PATH" FAKE_CARGO_LOG="$tmp/cargo.log" bash scripts/ci/check-agent-thread-lint.sh "$@" 2>&1) || rc=$?
}
cargo_calls() { grep -c . "$tmp/cargo.log" || true; }

DENY_RUN='clippy --locked --bins -- -A clippy::all -D clippy::disallowed_methods'
FORCE_RUN='clippy --locked --color never --message-format=short --bins -- -A clippy::all --force-warn clippy::disallowed_methods'
DENY_RUN_WIN='clippy --locked --bins --target x86_64-pc-windows-gnu -- -A clippy::all -D clippy::disallowed_methods'
FORCE_RUN_WIN='clippy --locked --color never --message-format=short --bins --target x86_64-pc-windows-gnu -- -A clippy::all --force-warn clippy::disallowed_methods'

fresh; run
check "PASS the real config (fake cargo answers 0, the force-warn run reports the helpers of thread_heap.rs)" 0 'check-agent-thread-lint: OK'
if [ "$(cargo_calls)" != 2 ] || [ "$(sed -n 1p "$tmp/cargo.log")" != "$DENY_RUN" ] || [ "$(sed -n 2p "$tmp/cargo.log")" != "$FORCE_RUN" ]; then
  failures=$((failures + 1)); cases=$((cases + 1))
  echo "FAIL: the two clippy runs are not exactly '$DENY_RUN' and '$FORCE_RUN':"
  sed 's/^/    | /' "$tmp/cargo.log"
else
  cases=$((cases + 1)); echo "ok: the two cargo calls are the -D run and the --force-warn run"
fi

fresh; run --target x86_64-pc-windows-gnu
check "PASS the arguments after the script name reach clippy (--target)" 0 'OK'
if [ "$(cargo_calls)" != 2 ] || [ "$(sed -n 1p "$tmp/cargo.log")" != "$DENY_RUN_WIN" ] || [ "$(sed -n 2p "$tmp/cargo.log")" != "$FORCE_RUN_WIN" ]; then
  failures=$((failures + 1)); cases=$((cases + 1))
  echo "FAIL: --target did not reach both clippy runs before the --:"; sed 's/^/    | /' "$tmp/cargo.log"
else
  cases=$((cases + 1)); echo "ok: the target is passed to both runs before the lint flags"
fi

fresh; FAKE_CARGO_RC=101; export FAKE_CARGO_RC; run
check "PLANTED clippy finds a raw thread (cargo exits 101): the script fails and says what to do" 1 'FAIL: a thread or a runtime of the agent is started outside src/thread_heap.rs'
[ "$(cargo_calls)" = 1 ] && { cases=$((cases + 1)); echo "ok: no --force-warn run after a failed -D run"; } || { failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: the second run was made after the first failed"; }
unset FAKE_CARGO_RC
fresh; FAKE_CARGO_RC=1; export FAKE_CARGO_RC; run --target x86_64-pc-windows-gnu
check "PLANTED cargo exits 1 (a build break): not green" 1 'FAIL'
unset FAKE_CARGO_RC

# the --force-warn run: every call of a listed path is reported, whatever allow stands over it
fresh; FAKE_FORCE_RC=101; export FAKE_FORCE_RC; run
check "PLANTED the --force-warn run breaks the build" 1 'the --force-warn run broke the build'
unset FAKE_FORCE_RC
fresh; FAKE_FORCE_HITS=''; export FAKE_FORCE_HITS; run
check "PLANTED the --force-warn run reports no call at all (the output changed, or the config is not read)" 1 'reported no call at all'
unset FAKE_FORCE_HITS
fresh; FAKE_FORCE_HITS='src/thread_heap.rs:90:23: warning: use of a disallowed method `tokio::runtime::Builder::new_multi_thread`
src/wire.rs:9:47: warning: use of a disallowed method `std::thread::spawn`'; export FAKE_FORCE_HITS; run
check "PLANTED a call outside thread_heap.rs under an allow the -D run does not see (a group allow)" 1 'outside src/thread_heap.rs, under an allow.*|src/wire.rs:9:47'
unset FAKE_FORCE_HITS
fresh; FAKE_FORCE_HITS='src/thread_heap.rs:129:5: warning: use of a disallowed method `std::thread::spawn`
src\service\windows.rs:40:9: warning: use of a disallowed method `tokio::runtime::Runtime::new`'; export FAKE_FORCE_HITS; run
check "PLANTED the same, with a Windows path" 1 'service.windows.rs:40:9'
unset FAKE_FORCE_HITS
fresh; FAKE_FORCE_HITS='src/thread_heap_extra.rs:3:5: warning: use of a disallowed method `std::thread::spawn`'; export FAKE_FORCE_HITS; run
check "PLANTED a file whose name only starts like thread_heap.rs" 1 'thread_heap_extra.rs'
unset FAKE_FORCE_HITS
fresh; FAKE_FORCE_HITS='tools/pack_sign.rs:3:5: warning: use of a disallowed method `std::thread::spawn`'; export FAKE_FORCE_HITS; run
check "PLANTED a call in another bin of the package" 1 'pack_sign.rs'
unset FAKE_FORCE_HITS
# E-VIEW-8 QA: a renamed copy of the guard file in a sub-directory is not the guard file (the real script flags it:
# plant `src/qa_x/thread_heap.rs` under `#![allow(clippy::all)]`); only `src/thread_heap.rs` itself is allowed
fresh; FAKE_FORCE_HITS='src/thread_heap.rs:129:5: warning: use of a disallowed method `std::thread::spawn`
src/qa_x/thread_heap.rs:2:20: warning: use of a disallowed method `std::thread::spawn`'; export FAKE_FORCE_HITS; run
check "PLANTED a copy of thread_heap.rs in a sub-directory (Unix path)" 1 'qa_x/thread_heap.rs'
unset FAKE_FORCE_HITS
fresh; FAKE_FORCE_HITS='src/thread_heap.rs:129:5: warning: use of a disallowed method `std::thread::spawn`
src\qa_x\thread_heap.rs:2:20: warning: use of a disallowed method `std::thread::spawn`'; export FAKE_FORCE_HITS; run
check "PLANTED a copy of thread_heap.rs in a sub-directory (Windows path)" 1 'qa_x.thread_heap.rs'
unset FAKE_FORCE_HITS
fresh; FAKE_FORCE_HITS='tools/thread_heap.rs:2:20: warning: use of a disallowed method `std::thread::spawn`'; export FAKE_FORCE_HITS; run
check "PLANTED a file called thread_heap.rs outside src/" 1 'tools/thread_heap.rs'
unset FAKE_FORCE_HITS
fresh; FAKE_FORCE_HITS='./src/thread_heap.rs:129:5: warning: use of a disallowed method `std::thread::spawn`'; export FAKE_FORCE_HITS; run
check "PLANTED the guard file under a different spelling of its path (fails closed, never passes)" 1 'thread_heap.rs:129:5'
unset FAKE_FORCE_HITS
fresh; FAKE_FORCE_HITS='src\thread_heap.rs:129:5: warning: use of a disallowed method `std::thread::spawn`
src\thread_heap.rs:151:10: warning: use of a disallowed method `std::thread::Builder::spawn`'; export FAKE_FORCE_HITS; run
check "PASS only calls of the helpers, Windows path" 0 'OK'
unset FAKE_FORCE_HITS
# E-VIEW-8 QA: the report filter reads the one lint only: another warning of the same run (dead code, an unused
# variable, a deprecation; the real run prints some) is not a call of a listed path and must not fail the run
fresh; FAKE_FORCE_HITS='src/vnc/capture.rs:236:5: warning: variants `Ok` and `Retry` are never constructed
src/thread_heap.rs:129:5: warning: use of a disallowed method `std::thread::spawn`
src/wire.rs:9:9: warning: unused variable: `x`'; export FAKE_FORCE_HITS; run
check "PASS other warnings of the --force-warn run are not reports of the lint" 0 'OK'
unset FAKE_FORCE_HITS

# the preconditions: no list, no deny. cargo must not be run at all
fresh; edit clippy.toml '/^disallowed-methods/,/^\]/d'; run
check "PLANTED clippy.toml has no disallowed-methods list" 1 "agent/clippy.toml has no 'disallowed-methods = \[' list"
[ "$(cargo_calls)" = 0 ] && { cases=$((cases + 1)); echo "ok: no clippy run on a config without the list"; } || { failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: cargo was run although the list is gone"; }
fresh; edit clippy.toml 's/^disallowed-methods/#&/'; run
check "PLANTED the list is commented out" 1 "no 'disallowed-methods = \[' list"
fresh; edit clippy.toml 's/^disallowed-methods/disallowed_methods/'; run
check "PLANTED the key is spelled with an underscore (clippy ignores it)" 1 "no 'disallowed-methods = \[' list"
fresh; edit Cargo.toml '/^\[lints\.clippy\]/,$d'; run
check "PLANTED Cargo.toml has no [lints.clippy] table" 1 'does not set disallowed_methods = "deny"'
fresh; edit Cargo.toml 's/^(disallowed_methods[[:space:]]*=[[:space:]]*)"deny"/\1"warn"/'; run
check "PLANTED the lint is only warn" 1 'does not set disallowed_methods = "deny"'
fresh; edit Cargo.toml 's/^(disallowed_methods[[:space:]]*=[[:space:]]*)"deny"/\1"allow"/'; run
check "PLANTED the lint is allowed" 1 'does not set disallowed_methods = "deny"'
fresh; edit Cargo.toml 's/^disallowed_methods/#&/'; run
check "PLANTED the deny line is commented out" 1 'does not set disallowed_methods = "deny"'

# E-VIEW-8 (E7-QA-6): what used to be the two GAPS. An EMPTY list, a list that lacks one path, a list with a
# path too many, entries that are only comments, entries of ANOTHER array, and the deny line under another table
fresh; edit clippy.toml '/^disallowed-methods/,/^\]/c\disallowed-methods = []'; run
check "PLANTED an EMPTY list 'disallowed-methods = []' (the lint then flags nothing)" 1 'does not disallow std::thread::spawn'
[ "$(cargo_calls)" = 0 ] && { cases=$((cases + 1)); echo "ok: no clippy run on an empty list"; } || { failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: cargo was run on an empty list"; }
fresh; edit Cargo.toml 's/^\[lints\.clippy\]/[lints.rust]/'; run
check "PLANTED the deny line under another table" 1 'does not set disallowed_methods = "deny"'
fresh; edit Cargo.toml 's/^\[lints\.clippy\]/[lints.clippy] # the table/'; run
check "PASS the table header with a trailing comment is still the table" 0 'OK'
fresh; edit clippy.toml 's/^disallowed-methods = \[/disallowed-methods = []\ndisallowed-types = [/'; run
check "PLANTED the entries are under ANOTHER array (disallowed-types) after an empty list" 1 'does not disallow std::thread::spawn'
fresh; edit clippy.toml 's/^(\]\s*)$/\1\ndisallowed-types = [\n    { path = "std::thread::Builder::spawn_unchecked" },\n]/'; run
check "PASS entries of another array after the list are not counted (the list itself is complete)" 0 'OK'
# every path of the script's list, removed from the toml one by one, and commented out
mapfile -t required < <(awk '/^REQUIRED_PATHS=\(/{f=1;next} f&&/^\)/{exit} f{gsub(/^[ \t]+|[ \t]+$/,"");print}' "$root/scripts/ci/check-agent-thread-lint.sh")
if [ "${#required[@]}" -lt 11 ]; then
  failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: could not read REQUIRED_PATHS from the script (${#required[@]} read)"
else
  cases=$((cases + 1)); echo "ok: REQUIRED_PATHS of the script has ${#required[@]} paths"
fi
for p in "${required[@]}"; do
  fresh; edit clippy.toml "/path = \"${p//\//\\/}\"/d"; run
  check "PLANTED the path $p is not in the list" 1 "does not disallow ${p//./\\.}"
  fresh; edit clippy.toml "s/^(\\s*)\\{ path = \"${p//\//\\/}\"/\\1# { path = \"${p//\//\\/}\"/"; run
  check "PLANTED the entry for $p is only commented out" 1 "does not disallow ${p//./\\.}"
done
fresh; edit clippy.toml 's/^\]\s*$/    { path = "std::process::exit", reason = "x" },\n]/'; run
check "PLANTED a path the script does not know is added (the three copies must move together)" 1 'disallows 12 paths'
fresh; edit clippy.toml 's/^(\s*)\{ path = "std::thread::spawn"(.*)$/&\n\1{ path = "std::thread::spawn"\2/'; run
check "PLANTED a path listed twice" 1 'disallows 12 paths'

# the three copies of the list: the script's, the toml's and the canary's agree
tomlpaths=$(sed -n 's/^[[:space:]]*{ path = "\([^"]*\)".*/\1/p' "$root/agent/clippy.toml" | sort)
scriptpaths=$(printf '%s\n' "${required[@]}" | sort)
canarypaths=$(awk '/^const (PATHS|FOREIGN_PATHS|UNCANARIED_FOREIGN_PATHS)/{f=1;next} f&&/^\];/{f=0} f' "$root/agent/tests/clippy_disallowed_canary.rs" | grep -o '"[^"]*"' | tr -d '"' | sort)
for pair in "script:$scriptpaths" "canary:$canarypaths"; do
  name=${pair%%:*}; list=${pair#*:}
  cases=$((cases + 1))
  if [ "$list" = "$tomlpaths" ]; then
    echo "ok: the list of the $name equals the list of clippy.toml ($(printf '%s\n' "$list" | grep -c .) paths)"
  else
    failures=$((failures + 1))
    echo "FAIL: the list of the $name differs from the list of agent/clippy.toml:"
    diff <(printf '%s\n' "$tomlpaths") <(printf '%s\n' "$list") | sed 's/^/    | /' || true
  fi
done

# the files as Windows checks them out
fresh; sed 's/$/\r/' "$tmp/t/agent/clippy.toml" >"$tmp/t/agent/clippy.toml.new"; mv "$tmp/t/agent/clippy.toml.new" "$tmp/t/agent/clippy.toml"
sed 's/$/\r/' "$tmp/t/agent/Cargo.toml" >"$tmp/t/agent/Cargo.toml.new"; mv "$tmp/t/agent/Cargo.toml.new" "$tmp/t/agent/Cargo.toml"; run
check "PASS CRLF files (a Windows checkout) are read the same" 0 'OK'

# the working directory of the caller does not matter (the script goes to agent/ by itself)
fresh
rc=0; out=$(cd / && PATH="$tmp/bin:$PATH" FAKE_CARGO_LOG="$tmp/cargo.log" bash "$tmp/t/scripts/ci/check-agent-thread-lint.sh" 2>&1) || rc=$?
check "PASS run from another directory (the root is found from the script's own path)" 0 'OK'

# not bash: refused (a POSIX sh would read `set -o pipefail` and `[[` differently)
if [ -z "$(sh -c 'echo ${BASH_VERSION:-}' 2>/dev/null)" ]; then
  fresh; rc=0; out=$(cd "$tmp/t" && PATH="$tmp/bin:$PATH" FAKE_CARGO_LOG="$tmp/cargo.log" sh scripts/ci/check-agent-thread-lint.sh 2>&1) || rc=$?
  check "PLANTED run with sh instead of bash is refused" 2 'needs bash'
else
  echo "skip: sh is bash here (the refusal of a non-bash shell is not testable)"
fi

# the text of the script: nothing in it can make a clippy run pass on its own (the `|| true` of a plain grep
# that may find nothing is not that: only a line that runs cargo counts)
fresh
s="$tmp/t/scripts/ci/check-agent-thread-lint.sh"
if grep -Eq 'cargo.*\|\|[[:space:]]*(true|:)|set \+e|continue-on-error|exit 0' "$s"; then
  failures=$((failures + 1)); cases=$((cases + 1))
  echo "FAIL: check-agent-thread-lint.sh contains a construct that can turn a clippy failure green (|| true on cargo, set +e, exit 0):"
  grep -nE 'cargo.*\|\|[[:space:]]*(true|:)|set \+e|continue-on-error|exit 0' "$s" | sed 's/^/    | /'
else
  cases=$((cases + 1)); echo "ok: no '|| true' on a cargo line, no 'set +e' or 'exit 0' in the script"
fi
grep -q '^set -euo pipefail' "$s" && { cases=$((cases + 1)); echo "ok: set -euo pipefail"; } || { failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: set -euo pipefail is gone"; }

if [ "$failures" -ne 0 ]; then
  echo "test-check-agent-thread-lint: FAILED: $failures of $cases checks"
  exit 1
fi
echo "test-check-agent-thread-lint: OK: $cases checks ($planted planted failures red as expected)"
