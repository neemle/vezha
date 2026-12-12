#!/usr/bin/env bash
# Self-test of scripts/ci/check-agent-thread-lint.sh (VEZHA-26 E-VIEW-7 QA).
#
#   test-check-agent-thread-lint.sh
#
# The script is the thread guard of the Windows-only code (clippy `disallowed-methods`, run natively by the
# `Agent tests (Windows)` job). It had no self-test: a refactor that stopped it failing (an `|| true`, a
# dropped `-D`, a precondition that no longer looked at the config) was green everywhere. This test runs the
# REAL script against a FAKE `cargo` (no compile): the arguments clippy is given, the exit status that is
# passed on, and every precondition (the list in clippy.toml, the `deny` in Cargo.toml) with the failure it
# has to name. The copy lives in a mktemp directory; the tree is never touched. Needs bash, sed, grep, tr.
#
# KNOWN GAPS are cases of the script as it is today that a better script would refuse (marked GAP: they
# expect exit 0 and say so in their name). They are not hidden: when the script is fixed the case turns
# red (exit 1, expected 0): then it is a PLANTED case, change it to expect 1.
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

# the fake cargo: records its arguments, answers with $FAKE_CARGO_RC (0 when unset), compiles nothing
mkdir -p "$tmp/bin"
cat >"$tmp/bin/cargo" <<'FAKE'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$FAKE_CARGO_LOG"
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

fresh; run
check "PASS the real config (fake cargo answers 0)" 0 'check-agent-thread-lint: OK'
if [ "$(cargo_calls)" != 1 ] || [ "$(cat "$tmp/cargo.log")" != "clippy --locked --bins -- -A clippy::all -D clippy::disallowed_methods" ]; then
  failures=$((failures + 1)); cases=$((cases + 1))
  echo "FAIL: the clippy command is not 'cargo clippy --locked --bins -- -A clippy::all -D clippy::disallowed_methods' exactly once:"
  sed 's/^/    | /' "$tmp/cargo.log"
else
  cases=$((cases + 1)); echo "ok: the one cargo call is clippy --locked --bins ... -D clippy::disallowed_methods"
fi

fresh; run --target x86_64-pc-windows-gnu
check "PASS the arguments after the script name reach clippy (--target)" 0 'OK'
if ! grep -qx 'clippy --locked --bins --target x86_64-pc-windows-gnu -- -A clippy::all -D clippy::disallowed_methods' "$tmp/cargo.log"; then
  failures=$((failures + 1)); cases=$((cases + 1))
  echo "FAIL: --target did not reach cargo clippy before the --:"; sed 's/^/    | /' "$tmp/cargo.log"
else
  cases=$((cases + 1)); echo "ok: the target is passed before the lint flags"
fi

fresh; FAKE_CARGO_RC=101; export FAKE_CARGO_RC; run
check "PLANTED clippy finds a raw thread (cargo exits 101): the script fails and says what to do" 1 'FAIL: a thread or a runtime of the agent is started outside src/thread_heap.rs'
unset FAKE_CARGO_RC
fresh; FAKE_CARGO_RC=1; export FAKE_CARGO_RC; run --target x86_64-pc-windows-gnu
check "PLANTED cargo exits 1 (a build break): not green" 1 'FAIL'
unset FAKE_CARGO_RC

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

# the text of the script: nothing in it can make the lint pass on its own
fresh
s="$tmp/t/scripts/ci/check-agent-thread-lint.sh"
if grep -Eq '\|\|[[:space:]]*(true|:)|set \+e|continue-on-error|exit 0' "$s"; then
  failures=$((failures + 1)); cases=$((cases + 1))
  echo "FAIL: check-agent-thread-lint.sh contains a construct that can turn a clippy failure green (|| true, set +e, exit 0):"
  grep -nE '\|\|[[:space:]]*(true|:)|set \+e|continue-on-error|exit 0' "$s" | sed 's/^/    | /'
else
  cases=$((cases + 1)); echo "ok: no '|| true', 'set +e' or 'exit 0' in the script"
fi
grep -q '^set -euo pipefail' "$s" && { cases=$((cases + 1)); echo "ok: set -euo pipefail"; } || { failures=$((failures + 1)); cases=$((cases + 1)); echo "FAIL: set -euo pipefail is gone"; }

# KNOWN GAPS of the script (its preconditions read the TEXT of the two files, not their meaning). The
# canary of the agent (tests/clippy_disallowed_canary.rs, `cargo test`, and the unfulfilled expectations
# the clippy baseline gate rejects) is what catches both on Linux; the native Windows step alone does not.
fresh; edit clippy.toml '/^disallowed-methods/,/^\]/c\disallowed-methods = []'; run
check "GAP an EMPTY list 'disallowed-methods = []' satisfies the precondition (the lint then flags nothing; the canary catches it, this step does not)" 0 'OK'
fresh; edit Cargo.toml 's/^\[lints\.clippy\]/[lints.rust]/'; run
check "GAP the deny line under another table satisfies the precondition (the script's own -D still denies on its run)" 0 'OK'

if [ "$failures" -ne 0 ]; then
  echo "test-check-agent-thread-lint: FAILED: $failures of $cases checks"
  exit 1
fi
echo "test-check-agent-thread-lint: OK: $cases checks ($planted planted failures red as expected)"
