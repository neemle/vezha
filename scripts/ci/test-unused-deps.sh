#!/usr/bin/env bash
# Self-test of scripts/ci/unused-deps.sh (VEZHA-244): runs the script against a FAKE `cargo-machete`
# that prints canned reports and exits with a canned status, and checks that the script reports
# findings without ever failing on them (exit 0, `N findings (report-only)`), and fails (exit 2)
# exactly when the tool itself is missing, crashes, or prints something unreadable after exit 1.
#
#   test-unused-deps.sh
#
# Runs on the committed/working tree without touching it (a copy of the script lives in a mktemp
# directory with an empty rust-backend/ and agent/, removed on exit; no real machete, no compile).
# Needs bash, awk, coreutils. Exit 0 when every case behaves as expected.
# Backticks and `$` in single quotes are literal text on purpose (Markdown and the fake tool's output).
# shellcheck disable=SC2016
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The fake tool: in directory D it prints $FAKE_DIR/D.out (stdout), $FAKE_DIR/D.err (stderr, when
# there is one) and exits with the number in $FAKE_DIR/D.rc (default 0). `--version` prints a version.
mkdir -p "$tmp/bin" "$tmp/nobin"
cat >"$tmp/bin/cargo-machete" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "--version" ]; then echo "0.0.0-fake"; exit 0; fi
d=$(basename "$PWD")
echo "$d" >>"$FAKE_DIR/calls"
[ -f "$FAKE_DIR/$d.out" ] && cat "$FAKE_DIR/$d.out"
[ -f "$FAKE_DIR/$d.err" ] && cat "$FAKE_DIR/$d.err" >&2
exit "$(cat "$FAKE_DIR/$d.rc" 2>/dev/null || echo 0)"
EOF
chmod +x "$tmp/bin/cargo-machete"

# fresh: an empty copy of the tree the script reads, and an empty fake-output directory
fresh() {
  rm -rf "$tmp/t" "$tmp/fake" "$tmp/summary.md" "$tmp/out"
  mkdir -p "$tmp/t/scripts/ci" "$tmp/t/rust-backend" "$tmp/t/agent" "$tmp/fake"
  cp "$root/scripts/ci/unused-deps.sh" "$tmp/t/scripts/ci/"
  : >"$tmp/t/rust-backend/Cargo.toml"
  : >"$tmp/t/agent/Cargo.toml"
}

# what the real tool prints (0.10.x): banner, per crate a header and tab-indented names, the hint
banner() { printf 'Analyzing dependencies of crates in this directory...\n'; }
hint() {
  printf '\nIf you believe cargo-machete has detected an unused dependency incorrectly, you can add the dependency to the list of dependencies to ignore in the `[package.metadata.cargo-machete]` section of the appropriate Cargo.toml.\n\nFor example:\n\n[package.metadata.cargo-machete]\nignored = ["prost"]\n\nYou can also try running it with the `--with-metadata` flag for better accuracy, though this may modify your Cargo.lock files.\nDone!\n'
}
found() { # found DIR RC then lines of the report body on stdin
  { banner; echo 'cargo-machete found the following unused dependencies in this directory:'; cat; hint; } >"$tmp/fake/$1.out"
  echo "$2" >"$tmp/fake/$1.rc"
}
clean() { # clean DIR
  { banner; echo "cargo-machete didn't find any unused dependencies in this directory. Good job!"; echo 'Done!'; } >"$tmp/fake/$1.out"
  echo 0 >"$tmp/fake/$1.rc"
}

failures=0
# run NAME WANT_EXIT [ENV=VALUE...]: run the script in the copy against the fake tool; the output of
# the run is in $tmp/out for the expect_* checks that follow
run() {
  local name=$1 want=$2 rc=0
  shift 2
  (cd "$tmp/t" && env PATH="$tmp/bin:$PATH" FAKE_DIR="$tmp/fake" GITHUB_STEP_SUMMARY= "$@" bash scripts/ci/unused-deps.sh >"$tmp/out" 2>&1) || rc=$?
  if [ "$rc" -ne "$want" ]; then
    echo "FAIL $name: script exit $rc, expected $want"
    sed -e 's/^/     | /' "$tmp/out"
    failures=$((failures + 1))
    return 1
  fi
  echo "ok   $name (exit $rc)"
}
expect() { # expect NAME FILE TEXT: FILE contains TEXT (fixed string)
  if ! grep -qF -- "$3" "$2"; then
    echo "FAIL $1: $2 lacks: $3"
    sed -e 's/^/     | /' "$2"
    failures=$((failures + 1))
  fi
}
expect_not() { # expect_not NAME FILE TEXT: FILE does not contain TEXT
  if grep -qF -- "$3" "$2"; then
    echo "FAIL $1: $2 contains: $3"
    sed -e 's/^/     | /' "$2"
    failures=$((failures + 1))
  fi
}
last_line() { tail -n 1 "$tmp/out"; }

# --- 1. findings in both roots: reported, exit 0, the count, a table row each, the Markdown summary
fresh
printf 'mock-agent -- ./crates/mock-agent/Cargo.toml:\n\tprost\n\ttonic-prost\n' | found rust-backend 1
printf 'vezha-agent -- ./Cargo.toml:\n\ttonic-prost\n' | found agent 1
if run "findings in both roots" 0 GITHUB_STEP_SUMMARY="$tmp/summary.md"; then
  expect "findings in both roots" "$tmp/out" "unused-deps: 3 findings (report-only)"
  [ "$(last_line)" = "unused-deps: 3 findings (report-only)" ] || { echo "FAIL findings in both roots: last line is not the count: $(last_line)"; failures=$((failures + 1)); }
  expect "findings in both roots" "$tmp/out" "rust-backend  mock-agent     prost"
  expect "findings in both roots" "$tmp/out" "agent         vezha-agent    tonic-prost"
  expect "findings in both roots" "$tmp/out" "rust-backend/crates/mock-agent/Cargo.toml"
  expect "step summary" "$tmp/summary.md" "### Unused dependencies (report only)"
  expect "step summary" "$tmp/summary.md" '| rust-backend | mock-agent | `prost` | `rust-backend/crates/mock-agent/Cargo.toml` |'
  expect "step summary" "$tmp/summary.md" '| agent | vezha-agent | `tonic-prost` | `agent/Cargo.toml` |'
  expect "step summary" "$tmp/summary.md" "3 findings (report-only)"
  [ "$(sort "$tmp/fake/calls" | tr '\n' ' ')" = "agent rust-backend " ] || { echo "FAIL findings in both roots: the tool must run once in each root, ran in: $(tr '\n' ' ' <"$tmp/fake/calls")"; failures=$((failures + 1)); }
fi

# --- 2. no findings: exit 0, 0 findings, the summary says so
fresh
clean rust-backend
clean agent
if run "no findings" 0 GITHUB_STEP_SUMMARY="$tmp/summary.md"; then
  [ "$(last_line)" = "unused-deps: 0 findings (report-only)" ] || { echo "FAIL no findings: last line is: $(last_line)"; failures=$((failures + 1)); }
  expect_not "no findings" "$tmp/out" "ROOT "
  expect "step summary (none)" "$tmp/summary.md" "cargo-machete reported nothing."
fi

# --- 3. GITHUB_STEP_SUMMARY unset: no file is written, the run is the same
fresh
printf 'vezha-agent -- ./Cargo.toml:\n\tx-y\n' | found agent 1
clean rust-backend
if run "no step summary variable" 0 GITHUB_STEP_SUMMARY=; then
  [ "$(last_line)" = "unused-deps: 1 findings (report-only)" ] || { echo "FAIL no step summary variable: last line is: $(last_line)"; failures=$((failures + 1)); }
  [ ! -e "$tmp/summary.md" ] || { echo "FAIL no step summary variable: a summary file appeared"; failures=$((failures + 1)); }
fi

# --- 4. tool missing: exit 2 (a broken tool must be visible), a clear message, nothing scanned
fresh
if (cd "$tmp/t" && PATH="$tmp/nobin:/usr/bin:/bin" command -v cargo-machete >/dev/null 2>&1); then
  echo "FAIL tool missing: cargo-machete is in /usr/bin or /bin, the case cannot hide it"
  failures=$((failures + 1))
else
  rc=0
  (cd "$tmp/t" && env PATH="$tmp/nobin:/usr/bin:/bin" GITHUB_STEP_SUMMARY="$tmp/summary.md" bash scripts/ci/unused-deps.sh >"$tmp/out" 2>&1) || rc=$?
  if [ "$rc" -eq 2 ]; then echo "ok   tool missing (exit 2)"; else echo "FAIL tool missing: exit $rc, expected 2"; failures=$((failures + 1)); fi
  expect "tool missing" "$tmp/out" "cargo-machete is not on PATH"
  expect "tool missing (summary)" "$tmp/summary.md" "nothing was scanned"
fi

# --- 5. the tool crashes in one root (exit 101 = a Rust panic): exit 2, the other root still reported
fresh
printf 'mock-agent -- ./crates/mock-agent/Cargo.toml:\n\tprost\n' | found rust-backend 1
echo 101 >"$tmp/fake/agent.rc"
echo "thread 'main' panicked at src/main.rs:1:1: boom" >"$tmp/fake/agent.err"
if run "tool crash (101) in the agent root" 2 GITHUB_STEP_SUMMARY="$tmp/summary.md"; then
  expect "tool crash" "$tmp/out" "agent: cargo-machete failed (exit 101)"
  expect "tool crash" "$tmp/out" "panicked at"
  expect "tool crash" "$tmp/out" "unused-deps: 1 findings (report-only)"
  expect "tool crash (summary)" "$tmp/summary.md" "1 root(s) could not be scanned"
fi

# --- 6. killed (137), segfault (139) and a usage error (2): all exit 2
for code in 137 139 2; do
  fresh
  clean agent
  echo "$code" >"$tmp/fake/rust-backend.rc"
  if run "tool exit $code in the backend root" 2; then
    expect "tool exit $code" "$tmp/out" "rust-backend: cargo-machete failed (exit $code)"
  fi
done

# --- 7. the tool finds no Cargo.toml (real exit 2, error on stderr): exit 2
fresh
clean rust-backend
printf 'Error: Errors when walking over directories:\nfound no Cargo.toml in .\n' >"$tmp/fake/agent.err"
echo 2 >"$tmp/fake/agent.rc"
run "tool error (exit 2 with an error text)" 2 || true

# --- 8. odd output: exit 1 but nothing readable = exit 2 (a changed format must not look clean) ...
fresh
clean rust-backend
printf 'something else entirely\n' >"$tmp/fake/agent.out"
echo 1 >"$tmp/fake/agent.rc"
if run "exit 1 with unreadable output" 2; then
  expect "unreadable output" "$tmp/out" "no finding could be read"
fi
#     ... but exit 0 with unreadable output is a clean run (nothing reported, nothing claimed)
fresh
clean rust-backend
printf 'odd text\n\tindented but no header\n' >"$tmp/fake/agent.out"
run "exit 0 with odd output" 0 || true
[ "$(last_line)" = "unused-deps: 0 findings (report-only)" ] || { echo "FAIL exit 0 with odd output: last line is: $(last_line)"; failures=$((failures + 1)); }

# --- 9. odd names never reach the table or the Markdown (a `|` or a backtick would break it): the
#     line is dropped, valid ones next to it are kept
fresh
clean agent
printf 'good-crate -- ./Cargo.toml:\n\tok-dep\n\tbad|dep\n\t`tick`\nevil|crate -- ./Cargo.toml:\n\thidden\n' | found rust-backend 1
if run "odd names" 0 GITHUB_STEP_SUMMARY="$tmp/summary.md"; then
  [ "$(last_line)" = "unused-deps: 1 findings (report-only)" ] || { echo "FAIL odd names: last line is: $(last_line)"; failures=$((failures + 1)); }
  expect "odd names" "$tmp/summary.md" '`ok-dep`'
  expect_not "odd names" "$tmp/summary.md" "bad|dep"
  expect_not "odd names" "$tmp/summary.md" "hidden"
fi

# --- 10. CRLF output and several crates in one root (a workspace with two members)
fresh
clean agent
printf 'a-crate -- ./crates/a/Cargo.toml:\r\n\tdep-one\r\nb-crate -- ./crates/b/Cargo.toml:\r\n\tdep-two\r\n\tdep-three\r\n' | found rust-backend 1
if run "CRLF, two crates" 0; then
  [ "$(last_line)" = "unused-deps: 3 findings (report-only)" ] || { echo "FAIL CRLF: last line is: $(last_line)"; failures=$((failures + 1)); }
  expect "CRLF" "$tmp/out" "b-crate"
  expect "CRLF" "$tmp/out" "rust-backend/crates/b/Cargo.toml"
fi

# --- 11. a root without a Cargo.toml (moved or deleted): exit 2, not a silent skip
fresh
clean agent
rm "$tmp/t/rust-backend/Cargo.toml"
if run "root without Cargo.toml" 2; then
  expect "root without Cargo.toml" "$tmp/out" "rust-backend/Cargo.toml not found"
fi

# --- 11b. report-only must survive an unwritable step summary (VEZHA-244 QA): a failed write of the
#     summary (a directory where the file should be, a full disk) is not a finding and not a tool
#     failure: findings still exit 0 with the count line, a broken tool still exits exactly 2
fresh
printf 'vezha-agent -- ./Cargo.toml:\n\tx-y\n' | found agent 1
clean rust-backend
mkdir -p "$tmp/summary-is-a-dir"
if run "findings, unwritable step summary" 0 GITHUB_STEP_SUMMARY="$tmp/summary-is-a-dir"; then
  [ "$(last_line)" = "unused-deps: 1 findings (report-only)" ] || { echo "FAIL unwritable summary: last line is: $(last_line)"; failures=$((failures + 1)); }
fi
fresh
clean rust-backend
echo 101 >"$tmp/fake/agent.rc"
run "tool crash, unwritable step summary" 2 GITHUB_STEP_SUMMARY="$tmp/summary-is-a-dir" || true

# --- 11c. the summary of a failed scan says so (a green-looking "0 findings" next to a failure would lie)
fresh
clean rust-backend
echo 101 >"$tmp/fake/agent.rc"
if run "tool crash, summary text" 2 GITHUB_STEP_SUMMARY="$tmp/summary.md"; then
  expect "tool crash (summary)" "$tmp/summary.md" "could not be scanned"
fi

# --- 12. the script itself: report-only has no exit 1 anywhere, and no install, no network
if grep -nE '^[[:space:]]*(exit 1|cargo install|curl|wget)\b' "$root/scripts/ci/unused-deps.sh"; then
  echo "FAIL unused-deps.sh has an exit 1, an install or a download (it is report-only and installs nothing)"
  failures=$((failures + 1))
else
  echo "ok   no 'exit 1', install or download in unused-deps.sh"
fi

if [ "$failures" -ne 0 ]; then
  echo "test-unused-deps: $failures check(s) FAILED" >&2
  exit 1
fi
echo "test-unused-deps: OK"
