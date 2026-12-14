#!/usr/bin/env bash
# Self-test of scripts/ci/check-toolchain-pin.sh (VEZHA-190) and of the meta-check
# scripts/ci/check-ci-guards.sh (VEZHA-243): plants mismatches and deletions in a COPY of the files
# they read and checks that they fail (or, for innocuous text, stay green). It also runs
# setup-rust.sh in the copy with a fake rustup/rustc/cargo first on the PATH (no network, no
# install), to prove that the Rust jobs, which all start with that script, fail on a drifted pin
# or a deleted guard.
#
#   test-toolchain-pin.sh
#
# Runs on the committed/working tree without touching it (the copy lives in a mktemp directory,
# removed on exit). Needs bash, GNU sed, cp, mkdir. Exit 0 when every case behaves as expected.
# shellcheck disable=SC2016 # the sed expressions name a literal `${{ ... }}`, not a shell variable
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fresh() {
  rm -rf "$tmp/t"
  mkdir -p "$tmp/t/ci" "$tmp/t/scripts" "$tmp/t/docker" "$tmp/t/rust-backend/crates/vezha-backend/tests"
  cp "$root/ci/RUST_VERSION" "$tmp/t/ci/"
  cp -R "$root/scripts/ci" "$tmp/t/scripts/ci"
  cp -R "$root/.github" "$tmp/t/.github"
  cp "$root/README.md" "$tmp/t/"
  cp "$root"/Dockerfile* "$tmp/t/"
  cp "$root"/docker/Dockerfile* "$tmp/t/docker/"
  cp "$root/rust-backend/clippy.toml" "$tmp/t/rust-backend/"
  cp "$root/rust-backend/crates/vezha-backend/Cargo.toml" "$tmp/t/rust-backend/crates/vezha-backend/"
  cp "$root/rust-backend/crates/vezha-backend/tests/clippy_threshold_canary.rs" "$tmp/t/rust-backend/crates/vezha-backend/tests/"
  # the host agent's clippy.toml, canary and manifest (VEZHA-246): only when the tree has them
  if [ -f "$root/agent/clippy.toml" ]; then
    mkdir -p "$tmp/t/agent/tests"
    cp "$root/agent/clippy.toml" "$tmp/t/agent/"
    [ ! -f "$root/agent/Cargo.toml" ] || cp "$root/agent/Cargo.toml" "$tmp/t/agent/"
    [ ! -f "$root/agent/tests/clippy_threshold_canary.rs" ] || cp "$root/agent/tests/clippy_threshold_canary.rs" "$tmp/t/agent/tests/"
  fi
}
# agent_files: a known-good agent clippy.toml, canary and manifest in the copy, whatever the tree has
agent_files() {
  mkdir -p "$tmp/t/agent/tests"
  printf '# agent clippy config\nlarge-error-threshold = 177\n' >"$tmp/t/agent/clippy.toml"
  printf '[package]\nname = "vezha-agent"\nversion = "0.0.0"\n' >"$tmp/t/agent/Cargo.toml"
  printf '#![allow(dead_code)]\n\n#[expect(clippy::result_large_err)]\npub fn canary() -> Result<(), [u8; 177]> {\n    Ok(())\n}\n' >"$tmp/t/agent/tests/clippy_threshold_canary.rs"
}
# no_agent: the copy of a tree that has no agent canary (the state before VEZHA-246 is merged)
no_agent() {
  rm -f "$tmp/t/agent/clippy.toml" "$tmp/t/agent/Cargo.toml" "$tmp/t/agent/tests/clippy_threshold_canary.rs"
}
# set_flag N: the require_agent_canary switch of the copy's check-ci-guards.sh
set_flag() {
  sed -e "s/^require_agent_canary=.*/require_agent_canary=$1/" "$tmp/t/scripts/ci/check-ci-guards.sh" >"$tmp/t/flag.new"
  mv "$tmp/t/flag.new" "$tmp/t/scripts/ci/check-ci-guards.sh"
}

# a fake toolchain for setup-rust.sh: every command succeeds and prints that it was called
mkdir -p "$tmp/shim"
for t in rustup rustc cargo; do
  printf '#!/bin/sh\necho "fake %s $*"\n' "$t" >"$tmp/shim/$t"
  chmod +x "$tmp/shim/$t"
done

# edit FILE SED-EXPRESSION: apply a sed edit inside the copy and fail loudly if it changed nothing
edit() {
  local f="$tmp/t/$1"
  sed -e "$2" "$f" >"$f.new"
  if cmp -s "$f" "$f.new"; then
    echo "test-toolchain-pin: the planted edit '$2' changed nothing in $1 (the file format moved on?)" >&2
    exit 2
  fi
  mv "$f.new" "$f"
}

failures=0
# run_script NAME EXPECT(0|1) SCRIPT: run a script of the copy (the fake toolchain first on the
# PATH) and compare its exit status
# GITHUB_ENV is blanked (VEZHA-243 QA): on a runner it names the REAL environment file, and a
# setup-rust.sh run against the fake toolchain would append RUSTUP_TOOLCHAIN=... to it, from a step
# that runs before the real toolchain install. A case that needs it passes its own file (4th arg).
run_script() {
  local name=$1 want=$2 script=$3 genv=${4:-} rc=0
  (cd "$tmp/t" && GITHUB_ENV="$genv" PATH="$tmp/shim:$PATH" bash "$script" >"$tmp/out" 2>&1) || rc=$?
  if [ "$rc" -eq "$want" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name: $script exit $rc, expected $want"
    sed -e 's/^/     | /' "$tmp/out"
    failures=$((failures + 1))
  fi
}
run() { run_script "$1" "$2" scripts/ci/check-toolchain-pin.sh; }
meta() { run_script "$1" "$2" scripts/ci/check-ci-guards.sh; }
setup() { run_script "$1" "$2" scripts/ci/setup-rust.sh "${3:-}"; }
# the toolchain must not be installed when setup-rust.sh stopped on a guard
not_installed() {
  if grep -q 'fake rustup' "$tmp/out"; then
    echo "FAIL $1: setup-rust.sh went on to install the toolchain after a guard failed"
    failures=$((failures + 1))
  fi
}

fresh;                                                                      run "tree as committed passes" 0
fresh; echo 1.101.0 >"$tmp/t/ci/RUST_VERSION";                              run "ci/RUST_VERSION bumped alone" 1
fresh; edit Dockerfile.tests 's/rust:1\.100-/rust:1.99-/';                  run "a Dockerfile at another version" 1
fresh; edit docker/Dockerfile.agent-linux 's/RUST_VERSION=1\.100/RUST_VERSION=1.99/'; run "a Dockerfile ARG at another version" 1
fresh; edit README.md 's/Rust 1\.100/Rust 1.99/';                           run "README stack table at another version" 1
fresh; edit .github/workflows/ci.yml 's|rust-toolchain@df2a[0-9a-f]*|rust-toolchain@1.100.0|'; run "a dtolnay step selecting the toolchain by its ref" 1
fresh; edit .github/workflows/ci.yml 's|toolchain: \${{ steps.rust-version.outputs.version }}|toolchain: "1.99.0"|'; run "a quoted hard-coded toolchain input" 1
fresh; edit .github/workflows/ci.yml 's|toolchain: \${{ steps.rust-version.outputs.version }}|components: clippy|'; run "a dtolnay step without the toolchain input" 1
# the agent test job (VEZHA-223) is read like every other job: a literal planted in it is found
fresh; edit .github/workflows/ci.yml 's|^  test-agent:$|  test-agent:\n    env:\n      RUSTUP_TOOLCHAIN: 1.99.0|'; run "a toolchain literal in the agent test job" 1
# innocuous text must not block an unrelated documentation edit
fresh; printf '\nRust 1.75 added async fn in traits; Rust 1.0 shipped in 2015.\n' >>"$tmp/t/README.md"; run "README prose naming other Rust versions passes" 0
fresh; printf '\n# needs Rust 1.75 or newer, see the docs\n' >>"$tmp/t/Dockerfile.tests"; run "a Dockerfile comment naming a Rust version passes" 0
# shell scripts must be LF: outside a git checkout (working-tree scan) ...
fresh; printf '#!/usr/bin/env bash\r\necho hi\r\n' >"$tmp/t/scripts/crlf-planted.sh"; run "a CRLF shell script (no git)" 1
fresh; printf '#!/usr/bin/env bash\necho hi\n' >"$tmp/t/scripts/lf-planted.sh";        run "an LF shell script (no git)" 0
# ... and in a git index (the CI case)
if command -v git >/dev/null 2>&1; then
  fresh
  # the Dockerfile rules of .gitattributes only: the copy's Dockerfiles must pass the VEZHA-246 check, while
  # the planted CRLF script must stay CRLF on `git add` (the `*.sh` rule would convert it)
  grep -E '^(Dockerfile|\*\.Dockerfile)' "$root/.gitattributes" >"$tmp/t/.gitattributes"
  printf '#!/usr/bin/env bash\r\necho hi\r\n' >"$tmp/t/scripts/crlf-planted.sh"
  git -C "$tmp/t" init -q
  git -C "$tmp/t" -c core.autocrlf=false -c core.safecrlf=false add -A
  run "a CRLF shell script in the index (git)" 1
  rm -f "$tmp/t/scripts/crlf-planted.sh"
  git -C "$tmp/t" add -A
  run "the same tree without it (git)" 0
fi

# --- the meta-check scripts/ci/check-ci-guards.sh (VEZHA-243) --------------------------------------
# the guard steps of ci.yml (job lint-rust)
ci=.github/workflows/ci.yml
fresh;                                                                      meta "meta: tree as committed passes" 0
fresh; edit $ci '/- name: Toolchain pin consistency/,/run: bash scripts\/ci\/check-toolchain-pin.sh/d'; meta "meta: the pin guard step deleted from ci.yml" 1
fresh; edit $ci '/- name: Toolchain pin guard self-test/,/run: bash scripts\/ci\/test-toolchain-pin.sh/d'; meta "meta: the self-test step deleted from ci.yml" 1
fresh; edit $ci '/- name: CI guards present/,/run: bash scripts\/ci\/check-ci-guards.sh/d'; meta "meta: the meta-check step deleted from ci.yml" 1
fresh; edit $ci 's|^        run: bash scripts/ci/check-toolchain-pin.sh$|        run: echo skipped # bash scripts/ci/check-toolchain-pin.sh|'; meta "meta: the pin guard step commented out" 1
fresh; edit $ci 's|^        run: bash scripts/ci/test-toolchain-pin.sh$|        run: bash scripts/ci/test-toolchain-pin.sh \|\| true|'; meta "meta: the self-test step made non-fatal with || true" 1
fresh; edit $ci 's|^      - name: Toolchain pin consistency.*$|&\n        if: false|'; meta "meta: the pin guard step made conditional" 1
fresh; edit $ci 's|^      - name: Toolchain pin guard self-test.*$|&\n        continue-on-error: true|'; meta "meta: the self-test step continue-on-error" 1
fresh; edit $ci 's|^    name: Rust fmt + clippy$|&\n    if: false|';             meta "meta: lint-rust made conditional as a job" 1
fresh; edit $ci 's|^  lint-rust:$|  lint-rust-moved:|';                    meta "meta: the guard job renamed away" 1
# the frontend audit gate (check 5, VEZHA-23 QA-fix batch 2): job audit-node
audit='^      - run: cd frontend [&][&] npm audit --omit=dev --audit-level=high$'
fresh; edit $ci "s|$audit|      - run: cd frontend \&\& npm audit --omit=dev --audit-level=critical|"; meta "audit gate: the level weakened to critical" 1
fresh; edit $ci "s|$audit|      - run: cd frontend \&\& npm audit --omit=dev --audit-level=moderate|"; meta "audit gate: the level moved to moderate (not the pinned high)" 1
fresh; edit $ci "s|$audit|      - run: cd frontend \&\& npm audit --omit=dev|";                    meta "audit gate: the level dropped" 1
fresh; edit $ci "s|$audit|      - run: cd frontend \&\& npm audit --audit-level=high|";             meta "audit gate: --omit=dev dropped" 1
fresh; edit $ci "s|$audit|      - run: cd frontend \&\& npm audit --omit=dev --audit-level=high \|\| true|"; meta "audit gate: made non-fatal with || true" 1
fresh; edit $ci "s|$audit|      - run: cd frontend \&\& npm audit --omit=dev --audit-level=high; true|"; meta "audit gate: made non-fatal with ; true" 1
fresh; edit $ci "s|$audit|      - run: cd frontend \&\& npm audit --omit=dev --audit-level=high \| tail -5|"; meta "audit gate: piped (the exit status is lost)" 1
fresh; edit $ci "s|$audit|      - run: \"true\"|";                                                meta "audit gate: the step replaced by true" 1
fresh; edit $ci "/$audit/d";                                                                      meta "audit gate: the step deleted" 1
fresh; edit $ci "s|$audit|&\n        continue-on-error: true|";                                   meta "audit gate: continue-on-error on the step" 1
fresh; edit $ci "s|$audit|&\n        if: false|";                                                 meta "audit gate: the step made conditional" 1
fresh; edit $ci 's|^    name: Node security audit$|&\n    continue-on-error: true|';                   meta "audit gate: continue-on-error on the job" 1
fresh; edit $ci 's|^    name: Node security audit$|&\n    if: false|';                                 meta "audit gate: the job made conditional" 1
fresh; edit $ci "s|$audit|      - run: cd frontend \&\& npm audit --omit=dev --audit-level=high\n      - run: cd frontend \&\& npm audit|"; meta "audit gate: a second, weaker npm audit step" 1
fresh; edit $ci "s|$audit|      - run: npm audit --omit=dev --audit-level=high|";                 meta "audit gate: the same flags without the cd pass" 0
# setup-rust.sh, which every Rust job runs
sr=scripts/ci/setup-rust.sh
fresh; edit $sr '/^bash "$root\/scripts\/ci\/check-toolchain-pin.sh"$/d'; meta "meta: the pin guard call deleted from setup-rust.sh" 1
fresh; edit $sr '/^bash "$root\/scripts\/ci\/check-ci-guards.sh"$/d';     meta "meta: the meta-check call deleted from setup-rust.sh" 1
fresh; edit $sr 's|^bash "$root/scripts/ci/check-toolchain-pin.sh"$|# &|';  meta "meta: the pin guard call commented out in setup-rust.sh" 1
fresh; edit $sr 's/^bash "$root\/scripts\/ci\/check-toolchain-pin.sh"$/& || true/'; meta "meta: the pin guard call made non-fatal in setup-rust.sh" 1
fresh; edit $sr '/^set -euo pipefail$/d';                                   meta "meta: set -e removed from setup-rust.sh" 1
# the clippy canary of rust-backend/clippy.toml
canary=rust-backend/crates/vezha-backend/tests/clippy_threshold_canary.rs
fresh; rm "$tmp/t/rust-backend/clippy.toml";                                meta "meta: clippy.toml deleted" 1
fresh; rm "$tmp/t/$canary";                                                 meta "meta: the canary deleted" 1
fresh; edit rust-backend/clippy.toml 's/^large-error-threshold = 177/large-error-threshold = 300/'; meta "meta: the threshold raised alone" 1
fresh; edit rust-backend/clippy.toml 's/^large-error-threshold = 177/large-error-threshold = 128/'; meta "meta: the threshold lowered alone" 1
fresh; edit rust-backend/clippy.toml 's/^large-error-threshold = 177/# large-error-threshold = 177/'; meta "meta: the threshold commented out" 1
fresh; edit $canary 's/#\[expect(clippy::result_large_err)\]/#[allow(clippy::result_large_err)]/'; meta "meta: the canary's expect turned into allow" 1
fresh; edit rust-backend/clippy.toml 's/^large-error-threshold = 177/large-error-threshold = 200/'; edit $canary 's/\[u8; 177\]/[u8; 200]/'; meta "meta: threshold and canary moved together pass" 0

# --- setup-rust.sh runs both guards first, so every Rust job fails on drift (fake toolchain) --------
fresh;                                                                      setup "setup-rust: tree as committed passes" 0
fresh; edit Dockerfile.tests 's/rust:1\.100-/rust:1.99-/';                  setup "setup-rust: a bumped Dockerfile fails the job" 1; not_installed "setup-rust: a bumped Dockerfile"
fresh; edit docker/Dockerfile.agent-linux 's/RUST_VERSION=1\.100/RUST_VERSION=1.99/'; setup "setup-rust: a bumped Dockerfile ARG fails the job" 1
fresh; edit README.md 's/Rust 1\.100/Rust 1.99/';                           setup "setup-rust: the README stack table at another version fails the job" 1
fresh; edit $ci '/- name: Toolchain pin consistency/,/run: bash scripts\/ci\/check-toolchain-pin.sh/d'; setup "setup-rust: the guard step deleted from ci.yml fails the job" 1; not_installed "setup-rust: the guard step deleted"
fresh; rm "$tmp/t/$canary";                                                 setup "setup-rust: the canary deleted fails the job" 1
fresh; edit $sr '/^bash "$root\/scripts\/ci\/check-toolchain-pin.sh"$/d';   setup "setup-rust: the pin guard call deleted from itself fails the job" 1
# on a runner GITHUB_ENV is the real environment file: the harness blanks it (see run_script), and
# this is the reason: with it set, the fake install does write to it
fresh; : >"$tmp/genv";                                                      setup "setup-rust: with GITHUB_ENV set it exports the toolchain" 0 "$tmp/genv"
if ! grep -qx 'RUSTUP_TOOLCHAIN=1.100.0' "$tmp/genv"; then
  echo "FAIL setup-rust: GITHUB_ENV did not get RUSTUP_TOOLCHAIN=1.100.0 (the harness assumption moved)"
  failures=$((failures + 1))
fi
fresh; : >"$tmp/genv";                                                      setup "setup-rust: without GITHUB_ENV the caller's file stays untouched" 0
if [ -s "$tmp/genv" ]; then
  echo "FAIL setup-rust: a run without GITHUB_ENV wrote to an environment file"
  failures=$((failures + 1))
fi

# --- spellings and shapes of a skipped or fake guard step (found by the QA of VEZHA-243) -------------
# Each of these used to pass the meta-check (the step looked unconditional) although the guard would
# not run, or would run as something else. They are the reason a guard step may carry only the keys
# name, id and timeout-minutes.
pin_step='^      - name: Toolchain pin consistency.*$'
self_step='^      - name: Toolchain pin guard self-test.*$'
fresh; edit $ci "s|$pin_step|&\n        \"if\": false|";                   meta "meta: a quoted \"if\" key on the pin guard step" 1
fresh; edit $ci "s|$pin_step|&\n        'continue-on-error' : true|";      meta "meta: continue-on-error, quoted and spaced, on the pin guard step" 1
fresh; edit $ci "s|$self_step|&\n        shell: sh -c \"exit 0\" {0}|";     meta "meta: a shell: override on the self-test step" 1
fresh; edit $ci "s|$self_step|&\n        working-directory: /tmp|";         meta "meta: a working-directory on the self-test step" 1
fresh; edit $ci "s|$pin_step|&\n        env:\n          PATH: /nonexistent|"; meta "meta: an env: override on the pin guard step" 1
fresh; edit $ci 's#^        run: bash scripts/ci/check-toolchain-pin.sh$#&\n          || true#'; meta "meta: a continuation line after the pin guard run:" 1
fresh; edit $ci 's#^        run: bash scripts/ci/test-toolchain-pin.sh$#&\n        run: echo noop#'; meta "meta: a second run: key on the self-test step" 1
fresh; edit $ci '/- name: Toolchain pin consistency/,/run: bash scripts\/ci\/check-toolchain-pin.sh/c\      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262\n        with:\n          run: bash scripts/ci/check-toolchain-pin.sh'; meta "meta: the pin guard run: moved into a with: input" 1
fresh; edit $ci '/- name: Toolchain pin consistency/,/run: bash scripts\/ci\/check-toolchain-pin.sh/c\      - name: fake\n        run: |\n          echo hi\n          run: bash scripts/ci/check-toolchain-pin.sh'; meta "meta: the pin guard run: text inside another step's script" 1
fresh; edit $ci '/- name: Toolchain pin consistency/,/run: bash scripts\/ci\/check-toolchain-pin.sh/c\      - {name: pin, run: bash scripts/ci/check-toolchain-pin.sh, if: false}'; meta "meta: the pin guard as a flow mapping with if: false" 1
fresh; edit $ci 's|^    name: Rust fmt + clippy$|&\n    "if": false|';                 meta "meta: a quoted job-level \"if\" on lint-rust" 1
fresh; edit $ci 's|^    name: Rust fmt + clippy$|&\n    needs: [no-such-job]|';        meta "meta: a job-level needs on lint-rust" 1
fresh; edit $ci 's|^    name: Rust fmt + clippy$|&\n    defaults:\n      run:\n        shell: sh -c "exit 0" {0}|'; meta "meta: a job-level default shell on lint-rust" 1
fresh; edit $ci 's|^jobs:$|defaults:\n  run:\n    shell: sh -c "exit 0" {0}\n\njobs:|'; meta "meta: a workflow-level default shell" 1
fresh; edit $ci 's|^  test-agent:$|  lint-rust:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n\n  test-agent:|'; meta "meta: the job lint-rust defined a second time" 1
# every Rust job runs setup-rust.sh, which runs the guards: a job that stops calling it is flagged
fresh; edit $ci '/^      # the toolchain comes from ci\/RUST_VERSION (VEZHA-190)/,/^        run: bash scripts\/ci\/setup-rust.sh$/d'; meta "meta: the toolchain step deleted from test-agent" 1
fresh; edit $ci 's|^      - name: cargo audit against the committed baselines$|      - name: cargo audit against the committed baselines|; /^  audit-rust:$/,/^  audit-node:$/ s|^        timeout-minutes: 10$|        if: false\n&|'; meta "meta: the toolchain step of audit-rust made conditional" 1
fresh; edit $ci 's|^    name: Backend tests (unit + integration)$|&\n    if: false|'; meta "meta: test-backend made conditional as a job" 1
fresh; edit $ci 's|^        id: setup-rust$|&\n        continue-on-error: true|'; meta "meta: the toolchain step of lint-rust made non-fatal" 1
# line endings and indentation of ci.yml
fresh; edit $ci 's/$/\r/';                                                  meta "meta: a CRLF ci.yml passes" 0
fresh; edit $ci 's/$/\r/'; edit $ci '/- name: Toolchain pin consistency/,/check-toolchain-pin.sh/d'; meta "meta: a CRLF ci.yml with the pin guard step deleted" 1
fresh; edit $ci 's/$/\r/'; edit $ci "s|$self_step|&\r\n        if: false|"; meta "meta: a CRLF ci.yml with the self-test step conditional" 1
fresh; edit $ci 's/$/\r/'; edit $ci 's#^        run: bash scripts/ci/check-toolchain-pin.sh\r$#        run: bash scripts/ci/check-toolchain-pin.sh || true\r#'; meta "meta: a CRLF ci.yml with the pin guard made non-fatal" 1
fresh; edit $ci '/^jobs:$/,$ s/^\( \+\)/\1  /';                              meta "meta: a ci.yml indented by two more columns under jobs: passes" 0
fresh; edit $ci '/^jobs:$/,$ s/^\( \+\)/\1  /'; edit $ci 's|^ *- name: Toolchain pin guard self-test.*$|&\n          if: false|'; meta "meta: the same, with the self-test step conditional" 1

# --- every third-party `uses:` is pinned by a 40-hex commit SHA (VEZHA-245) -----------------------
# plant FILE LINE...: a minimal workflow (or composite action) file in the copy whose only step is the
# given line(s); meta_says PATTERN LABEL: the last meta run printed a violation that matches PATTERN
sha=11d5960a326750d5838078e36cf38b85af677262
plant() {
  local f="$tmp/t/$1"
  shift
  mkdir -p "$(dirname "$f")"
  { printf 'name: planted\non: push\njobs:\n  planted:\n    runs-on: ubuntu-latest\n    steps:\n'; printf '%s\n' "$@"; } >"$f"
}
meta_says() {
  if ! grep -Eq -- "$1" "$tmp/out"; then
    echo "FAIL $2: the output does not say '$1'"; sed -e 's/^/     | /' "$tmp/out"
    failures=$((failures + 1))
  fi
}
# the ticket's case: a mutable tag in a real workflow, and the same tag planted next to everything else
fresh; edit $ci "s|uses: actions/checkout@[0-9a-f]\{40\}.*\$|uses: actions/checkout@v4|"; meta "pins: actions/checkout@v4 planted in ci.yml fails" 1
meta_says 'ci\.yml:[0-9]+: uses: actions/checkout@v4 is not pinned by a 40-hex' "pins: the planted tag is named with file and line"
fresh; plant .github/workflows/planted.yml "      - uses: actions/checkout@v4";               meta "pins: a planted actions/checkout@v4 fails" 1
fresh; plant .github/workflows/planted.yml "      - uses: actions/checkout@$sha # v4.4.0 (v4), 2026-07-16"; meta "pins: a 40-hex pin with a dated comment passes" 0
fresh; plant .github/workflows/planted.yml "      - uses: actions/checkout@$sha";            meta "pins: a 40-hex pin without a comment passes" 0
fresh; plant .github/workflows/planted.yml "      - uses: actions/checkout@${sha%?}";        meta "pins: a 39-hex ref fails" 1
fresh; plant .github/workflows/planted.yml "      - uses: actions/checkout@${sha}0";         meta "pins: a 41-hex ref fails" 1
fresh; plant .github/workflows/planted.yml "      - uses: actions/checkout@$(printf %s "$sha" | tr a-f A-F)"; meta "pins: an uppercase-hex ref fails" 1
fresh; plant .github/workflows/planted.yml "      - uses: actions/checkout@${sha%??}zz";     meta "pins: a 40-char non-hex ref fails" 1
fresh; plant .github/workflows/planted.yml "      - uses: actions/checkout@main";            meta "pins: a branch ref fails" 1
fresh; plant .github/workflows/planted.yml "      - uses: actions/checkout@v4.4.0";          meta "pins: an exact release tag fails" 1
fresh; plant .github/workflows/planted.yml "      - uses: actions/checkout";                 meta "pins: a ref-less uses fails" 1
fresh; plant .github/workflows/planted.yml "      - uses: actions/checkout@$sha@v4";         meta "pins: a second @ fails" 1
fresh; plant .github/workflows/planted.yml "      - uses: owner/repo/sub/dir@$sha";          meta "pins: a pinned action in a sub path passes" 0
fresh; plant .github/workflows/planted.yml "      - uses: owner/repo/sub/dir@v1";            meta "pins: a tag on an action in a sub path fails" 1
fresh; plant .github/workflows/planted.yml "      - uses: \"actions/checkout@v4\"";          meta "pins: a double-quoted tag fails" 1
fresh; plant .github/workflows/planted.yml "      - uses: 'actions/checkout@v4' # note";     meta "pins: a single-quoted tag with a comment fails" 1
fresh; plant .github/workflows/planted.yml "      - uses: \"actions/checkout@$sha\"";        meta "pins: a double-quoted pin passes" 0
fresh; plant .github/workflows/planted.yml "      - \"uses\": actions/checkout@v4";          meta "pins: a quoted uses key fails" 1
fresh; plant .github/workflows/planted.yml "      - name: x" "        uses: actions/checkout@v4"; meta "pins: a uses key after a name key fails" 1
fresh; plant .github/workflows/planted.yml "      - name: x" "        uses:   actions/checkout@v4   "; meta "pins: a uses with extra blanks fails" 1
fresh; plant .github/workflows/planted.yml "      - {uses: actions/checkout@v4}";            meta "pins: a flow-style uses fails (cannot be read)" 1
fresh; plant .github/workflows/planted.yml "      - {name: x, uses: actions/checkout@$sha}"; meta "pins: a flow-style uses fails closed even with a SHA" 1
fresh; plant .github/workflows/planted.yml "      - uses: >-" "          actions/checkout@v4"; meta "pins: a multi-line uses value fails" 1
fresh; plant .github/workflows/planted.yml "      - uses:" "          actions/checkout@v4"; meta "pins: a uses with the value on the next line fails" 1
fresh; plant .github/workflows/planted.yml "      - uses: \${{ matrix.action }}";            meta "pins: an expression as the action fails" 1
fresh; plant .github/workflows/planted.yml "      - uses: *checkout";                        meta "pins: a YAML alias as the action fails" 1
# reusable workflows are `uses:` too, at the job level
fresh; printf 'name: planted\non: push\njobs:\n  call:\n    uses: owner/repo/.github/workflows/x.yml@v1\n' >"$tmp/t/.github/workflows/planted.yml"; meta "pins: a reusable workflow on a tag fails" 1
fresh; printf 'name: planted\non: push\njobs:\n  call:\n    uses: owner/repo/.github/workflows/x.yml@%s\n' "$sha" >"$tmp/t/.github/workflows/planted.yml"; meta "pins: a reusable workflow on a SHA passes" 0
# local actions and workflows of this repo are exempt; docker:// images only with a digest
fresh; plant .github/workflows/planted.yml "      - uses: ./.github/actions/local";          meta "pins: a local action passes" 0
fresh; printf 'name: planted\non: push\njobs:\n  call:\n    uses: ./.github/workflows/ci.yml\n' >"$tmp/t/.github/workflows/planted.yml"; meta "pins: a local reusable workflow passes" 0
fresh; plant .github/workflows/planted.yml "      - uses: ../outside@v1";                    meta "pins: a ../ path is not a local action and fails" 1
# QA (VEZHA-245): a local action is exempt only under .github/, where its steps are scanned too
fresh; mkdir -p "$tmp/t/ci/evil"; printf 'runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v4\n' >"$tmp/t/ci/evil/action.yml"; plant .github/workflows/planted.yml "      - uses: ./ci/evil"; meta "pins: a local action OUTSIDE .github/ fails (its steps are not scanned)" 1
meta_says 'local action outside \.github/' "pins: the local action outside .github/ is named"
fresh; plant .github/workflows/planted.yml "      - uses: ./.github/../ci/evil";            meta "pins: a ./.github/../ local path fails" 1
fresh; plant .github/workflows/planted.yml "      - uses: ./.github/actions/x/..";          meta "pins: a local path ending in .. fails" 1
fresh; plant .github/workflows/planted.yml "      - uses: actions/checkout/../x@$sha";      meta "pins: a .. segment in the action path fails even with a SHA" 1
fresh; plant .github/workflows/planted.yml "      - uses: owner/repo/a..b/c@$sha";          meta "pins: a path segment that merely contains .. passes" 0
# a symlinked yml under .github is read by the runner (composite action files): scanned; dangling fails closed
fresh; mkdir -p "$tmp/t/ci/evil" "$tmp/t/.github/actions/x"; printf 'runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v4\n' >"$tmp/t/ci/evil/action.yml"; ln -s ../../../ci/evil/action.yml "$tmp/t/.github/actions/x/action.yml"; meta "pins: a symlinked action.yml holding a tag fails" 1
fresh; ln -s /nonexistent/target.yml "$tmp/t/.github/workflows/dangling.yml"; meta "pins: a dangling symlinked workflow fails closed" 1
# a uses: line inside a run: script is flagged (documented: fails closed); one-line mentions are not
fresh; plant .github/workflows/planted.yml "      - run: |" "          cat <<'EOF' > w.yml" "          - uses: actions/checkout@v4" "          EOF"; meta "pins: a uses: line inside a run: heredoc is flagged (fails closed)" 1
fresh; plant .github/workflows/planted.yml "      - run: echo 'uses: actions/checkout@v4'"; meta "pins: a uses: mention inside a one-line run: passes" 0
fresh; plant .github/workflows/planted.yml "      - uses: actions/checkout@$sha#v4";        meta "pins: a SHA glued to a #comment is not a pin" 1
fresh; plant .github/workflows/planted.yml "      - uses: \"actions/checkout\\x40v4\"";      meta "pins: an escaped @ in a double-quoted value fails" 1
fresh; plant .github/workflows/planted.yml "      - uses: docker://alpine:3.20";             meta "pins: a docker:// image on a tag fails" 1
fresh; plant .github/workflows/planted.yml "      - uses: docker://alpine@sha256:$sha$sha";  meta "pins: a docker:// digest of 80 hex fails" 1
fresh; plant .github/workflows/planted.yml "      - uses: docker://alpine@sha256:$(printf '%064d' 7)"; meta "pins: a docker:// image with a sha256 digest passes" 0
# every file under .github is scanned, not only ci.yml
fresh; plant .github/workflows/planted.yaml "      - uses: actions/checkout@v4";              meta "pins: a .yaml workflow is scanned" 1
fresh; plant .github/actions/x/action.yml "      - uses: actions/checkout@v4";               meta "pins: a composite action is scanned" 1
fresh; edit .github/workflows/release.yml "0,/uses: actions\/cache@[0-9a-f]\{40\}.*\$/s||uses: actions/cache@v4|"; meta "pins: a tag planted in release.yml fails" 1
fresh; edit .github/workflows/cleanup-ghcr.yml "0,/uses: actions\/delete-package-versions@[0-9a-f]\{40\}.*\$/s||uses: actions/delete-package-versions@v5|"; meta "pins: a tag planted in cleanup-ghcr.yml fails" 1
# text that merely mentions a uses: line is not a step
fresh; plant .github/workflows/planted.yml "      # - uses: actions/checkout@v4" "      - run: echo ok"; meta "pins: a commented-out tag passes" 0
# line endings
fresh; plant .github/workflows/planted.yml "      - uses: actions/checkout@$sha # v4"; edit .github/workflows/planted.yml 's/$/\r/'; meta "pins: a CRLF workflow with a pin passes" 0
fresh; plant .github/workflows/planted.yml "      - uses: actions/checkout@v4"; edit .github/workflows/planted.yml 's/$/\r/'; meta "pins: a CRLF workflow with a tag fails" 1
# the scan cannot be starved: no workflows, or no uses: at all, is an error, not a pass
fresh; rm -f "$tmp/t/.github/workflows/"*; rmdir "$tmp/t/.github/workflows"; meta "pins: no .github/workflows fails (nothing checked)" 1
meta_says '\.github/workflows is missing' "pins: the missing workflows directory is named"
# the Rust jobs run the same check through setup-rust.sh, before the toolchain install
fresh; plant .github/workflows/planted.yml "      - uses: actions/checkout@v4";              setup "pins: setup-rust.sh fails the Rust jobs on a planted tag" 1; not_installed "pins: a planted tag"

# --- setup-rust.sh: the calls must really run first (the dev version only looked for the lines) ------
pin_call='^bash "$root/scripts/ci/check-toolchain-pin.sh"$'
fresh; edit $sr "s|$pin_call|if false; then\n&\nfi|";                      meta "meta: the guard calls inside an if false" 1
fresh; edit $sr "s|$pin_call|exit 0\n&|";                                   meta "meta: an exit 0 ahead of the guard calls" 1
fresh; edit $sr "s|$pin_call|set +e\n&|";                                   meta "meta: set +e ahead of the guard calls" 1
fresh; edit $sr "s|$pin_call|bash() { :; }\n&|";                            meta "meta: bash shadowed by a function ahead of the guard calls" 1
fresh; edit $sr "s|$pin_call|: <<'EOF'\n&\nEOF|";                           meta "meta: the guard calls inside a heredoc" 1
fresh; edit $sr "s|$pin_call|f() {\n&\n}|";                                 meta "meta: the guard calls inside a function nobody calls" 1
fresh; edit $sr '/^set -euo pipefail$/d'; edit $sr 's|^bash "$root/scripts/ci/check-ci-guards.sh"$|&\nset -euo pipefail|'; meta "meta: set -euo pipefail moved behind the guard calls" 1
fresh; edit $sr '/^bash "$root\/scripts\/ci\/check-toolchain-pin.sh"$/d'; edit $sr '/^bash "$root\/scripts\/ci\/check-ci-guards.sh"$/d'; edit $sr 's|^rustc --version$|bash "$root/scripts/ci/check-toolchain-pin.sh"\nbash "$root/scripts/ci/check-ci-guards.sh"\n&|'; meta "meta: the guard calls moved behind the toolchain install" 1
fresh; edit $sr "s|$pin_call|&\n&|";                                        meta "meta: the pin guard call twice" 1
fresh; edit $sr "s|$pin_call|&\n  # a note about the guards|";              meta "meta: an indented comment between the guard calls passes" 0
fresh; edit $sr 's/$/\r/';                                                  meta "meta: a CRLF setup-rust.sh passes" 0

# --- the canary must be compiled (found by the QA of VEZHA-243) ----------------------------------
fresh; edit $canary 's|^#\[expect(clippy::result_large_err)\]$|#[cfg(any())]\n&|'; meta "meta: the canary compiled out with cfg(any())" 1
fresh; edit $canary 's|^#\[expect(clippy::result_large_err)\]$|#[ignore]\n&|';       meta "meta: an ignore attribute on the canary" 1
# a Windows checkout may give clippy.toml and the canary CRLF endings (this repo has no eol rule for them)
fresh; edit rust-backend/clippy.toml 's/$/\r/'; edit $canary 's/$/\r/';     meta "meta: a CRLF clippy.toml and canary pass" 0
fresh; edit rust-backend/clippy.toml 's/$/\r/'; edit $canary 's/$/\r/'; edit rust-backend/clippy.toml 's/^large-error-threshold = 177\r$/large-error-threshold = 300\r/'; meta "meta: a CRLF clippy.toml with the threshold raised alone" 1

# --- the host agent's canary (VEZHA-246): checked like the backend's once it exists ----------------
# The agent files are required (require_agent_canary=1, VEZHA-246 is merged); the switch is kept and
# each case below sets it or plants known-good agent files first, so it holds in both states.
agent_toml=agent/clippy.toml
agent_canary=agent/tests/clippy_threshold_canary.rs
fresh; no_agent; set_flag 0;                                                meta "meta: no agent canary yet (VEZHA-246 not merged) passes" 0
fresh; no_agent; set_flag 1;                                                meta "meta: no agent canary while required" 1
fresh; agent_files; set_flag 0;                                             meta "meta: an agent canary pair, threshold 177 on both sides, passes" 0
fresh; agent_files; set_flag 1;                                             meta "meta: an agent canary pair, required, passes" 0
fresh; agent_files; edit $agent_toml 's/^large-error-threshold = 177/large-error-threshold = 300/'; meta "meta: the agent threshold raised alone" 1
fresh; agent_files; edit $agent_toml 's/^large-error-threshold = 177/# large-error-threshold = 177/'; meta "meta: the agent threshold commented out" 1
fresh; agent_files; rm "$tmp/t/$agent_canary";                              meta "meta: the agent canary deleted, clippy.toml kept" 1
fresh; agent_files; rm "$tmp/t/$agent_toml";                                meta "meta: the agent clippy.toml deleted, canary kept" 1
fresh; agent_files; edit $agent_canary 's/#\[expect(clippy::result_large_err)\]/#[allow(clippy::result_large_err)]/'; meta "meta: the agent canary's expect turned into allow" 1
fresh; agent_files; edit $agent_canary 's/\[u8; 177\]/[u8; 128]/';          meta "meta: the agent canary array shrunk alone" 1
fresh; agent_files; edit $agent_canary 's|^#\[expect(clippy::result_large_err)\]$|#[cfg(any())]\n&|'; meta "meta: the agent canary compiled out" 1
fresh; agent_files; printf '\nautotests = false\n' >>"$tmp/t/agent/Cargo.toml"; meta "meta: autotests = false in the agent manifest" 1
fresh; agent_files; edit $agent_toml 's/^large-error-threshold = 177/large-error-threshold = 200/'; edit $agent_canary 's/\[u8; 177\]/[u8; 200]/'; meta "meta: the agent threshold and canary moved together pass" 0
fresh; agent_files; setup "setup-rust: an agent canary pair passes" 0; rm "$tmp/t/$agent_canary"; setup "setup-rust: the agent canary deleted fails the job" 1

# Dockerfiles are LF and .gitattributes keeps them LF (VEZHA-246). pin_case NAME EXPECT [PATTERN]: run the
# guard in the copy; with a PATTERN its output must match too (so a case fails for the reason it names).
pin_case() {
  local name=$1 want=$2 pat=${3:-} rc=0
  (cd "$tmp/t" && bash scripts/ci/check-toolchain-pin.sh >"$tmp/out" 2>&1) || rc=$?
  if [ "$rc" -eq "$want" ] && { [ -z "$pat" ] || grep -qE "$pat" "$tmp/out"; }; then
    echo "ok   $name"
  else
    echo "FAIL $name: guard exit $rc, expected $want${pat:+ with output matching '$pat'}"
    sed -e 's/^/     | /' "$tmp/out"
    failures=$((failures + 1))
  fi
}
# crlf FILE: turn an LF file of the copy into CRLF (GNU sed, as everywhere in this script)
crlf() { sed -e 's/$/\r/' "$tmp/t/$1" >"$tmp/t/$1.new"; mv "$tmp/t/$1.new" "$tmp/t/$1"; }
# git_add: init the copy as a repository and stage everything WITHOUT touching the endings of the files
# (core.autocrlf=false; the attributes of the copy's .gitattributes still apply, as in a real checkout)
git_add() {
  git -C "$tmp/t" init -q
  git -C "$tmp/t" -c core.autocrlf=false -c core.safecrlf=false add -A
}
fresh; crlf Dockerfile.tests;                                       pin_case "a CRLF Dockerfile (no git)" 1 'Dockerfile\.tests: a Dockerfile with CRLF line endings'
# the version literals of a CRLF Dockerfile are read like those of an LF one (grep -o stops at the digits)
fresh; crlf Dockerfile.tests; edit Dockerfile.tests 's/rust:1\.100-/rust:1.99-/'; pin_case "a CRLF Dockerfile at another version is still read (no git)" 1 'Dockerfile\.tests:[0-9]+: Rust 1\.99'
fresh; crlf Dockerfile.tests; crlf docker/Dockerfile.agent-linux;   pin_case "CRLF Dockerfiles at the pinned version: only the line endings are reported (no git)" 1 'Dockerfile\.tests: a Dockerfile with CRLF'
if grep -q 'but ci/RUST_VERSION' "$tmp/out"; then
  echo "FAIL CRLF Dockerfiles at the pinned version reported a version mismatch"; sed -e 's/^/     | /' "$tmp/out"; failures=$((failures + 1))
fi
fresh; pin_case "LF Dockerfiles (no git)" 0 '7 Dockerfiles are LF'
if command -v git >/dev/null 2>&1; then
  fresh; cp "$root/.gitattributes" "$tmp/t/.gitattributes"; git_add; pin_case "the real .gitattributes and LF Dockerfiles (git)" 0 '7 Dockerfiles are LF'
  # a CRLF Dockerfile put under the rule is stored as LF by `git add`: that is the point of the rule
  fresh; cp "$root/.gitattributes" "$tmp/t/.gitattributes"; crlf Dockerfile.tests; git_add; pin_case "a CRLF Dockerfile staged under the rule is stored LF (git)" 0
  # without the rule the CRLF file stays CRLF in the index: the guard names the file and the missing rule
  fresh; : >"$tmp/t/.gitattributes"; crlf Dockerfile.tests; git_add; pin_case "a CRLF Dockerfile in the index (git)" 1 'Dockerfile\.tests: a Dockerfile with CRLF line endings in the index'
  fresh; : >"$tmp/t/.gitattributes"; git_add; pin_case "no Dockerfile rule in .gitattributes (git)" 1 'Dockerfile\.tests: \.gitattributes gives text=unspecified eol=unspecified'
  fresh; grep -v 'Dockerfile' "$root/.gitattributes" >"$tmp/t/.gitattributes"; git_add; pin_case ".gitattributes without its Dockerfile rules (git)" 1 'docker/Dockerfile\.agent-macos: \.gitattributes gives'
  # .gitattributes removed from the index and the tree (git also reads a staged one when the file is gone from the tree)
  fresh; cp "$root/.gitattributes" "$tmp/t/.gitattributes"; git_add; git -C "$tmp/t" rm -q -f .gitattributes; pin_case "a deleted .gitattributes (git)" 1 'Dockerfile\.services: \.gitattributes gives'
  # a later rule that unsets or changes what the Dockerfile rules set (the last matching pattern wins)
  fresh; cp "$root/.gitattributes" "$tmp/t/.gitattributes"; echo 'Dockerfile.tests -text' >>"$tmp/t/.gitattributes"; git_add; pin_case "a later -text rule on a Dockerfile (git)" 1 'Dockerfile\.tests: \.gitattributes gives text=unset'
  fresh; cp "$root/.gitattributes" "$tmp/t/.gitattributes"; echo 'docker/Dockerfile.agent-windows eol=crlf' >>"$tmp/t/.gitattributes"; git_add; pin_case "a later eol=crlf rule on a Dockerfile (git)" 1 'docker/Dockerfile\.agent-windows: \.gitattributes gives text=set eol=crlf'
  # a Dockerfile added later with a new name is covered by the patterns
  fresh; cp "$root/.gitattributes" "$tmp/t/.gitattributes"; cp "$tmp/t/Dockerfile.tests" "$tmp/t/docker/Dockerfile"; cp "$tmp/t/Dockerfile.tests" "$tmp/t/docker/agent.Dockerfile"; git_add; pin_case "new Dockerfile, Dockerfile.x and x.Dockerfile names are covered (git)" 0 '9 Dockerfiles are LF'
fi

# --- VEZHA-36 O1a QA, item 14 of check-ci-guards.sh: the dependency-rule guards cannot be switched off in silence -----------
# The copy of this self-test has no crate manifests, so the blocks of items 9 to 13 do nothing in it: every case below was GREEN before
# item 14 (the harness gap the PG0b integrator found). Each plant removes or disables ONE piece of ONE guard.
cg=scripts/ci/check-ci-guards.sh
fresh; edit $cg '/^nats_adapter_manifest=/,/^fi$/d';    meta "item 14: the block of the NATS adapter guard deleted from check-ci-guards.sh" 1
meta_says 'nats_adapter_script=scripts/ci/check-adapter-nats-deps.sh at column 0' "item 14: the deleted block is named"
fresh; edit $cg '/^adapter_manifest=/,/^fi$/d';         meta "item 14: the block of the Postgres adapter guard deleted" 1
fresh; edit $cg '/^domain_manifest=/,/^fi$/d';          meta "item 14: the block of the domain guard deleted" 1
fresh; edit $cg '/^application_manifest=/,/^fi$/d';     meta "item 14: the block of the application guard deleted" 1
fresh; edit $cg '/^conf_script=/,/^fi$/d';              meta "item 14: the block of the conformance guard deleted" 1
fresh; edit $cg 's|bash "\$nats_adapter_script"|true "$nats_adapter_script"|'; meta "item 14: the call of the NATS adapter guard replaced by true" 1
meta_says 'no call bash .\$nats_adapter_script. within 14 lines' "item 14: the replaced call is named"
fresh; edit $cg 's|bash "\$domain_script"|true "$domain_script"|';              meta "item 14: the call of the domain guard replaced by true" 1
fresh; rm "$tmp/t/scripts/ci/check-adapter-nats-deps.sh";                      meta "item 14: the NATS adapter guard script deleted" 1
meta_says 'scripts/ci/check-adapter-nats-deps.sh is missing' "item 14: the missing guard is named"
fresh; rm "$tmp/t/scripts/ci/test-adapter-nats-deps.sh";                       meta "item 14: the self-test of the NATS adapter guard deleted" 1
fresh; edit $cg '/^redis_adapter_manifest=/,/^fi$/d';   meta "item 14: the block of the Redis adapter guard deleted from check-ci-guards.sh" 1
meta_says 'redis_adapter_script=scripts/ci/check-adapter-redis-deps.sh at column 0' "item 14: the deleted Redis block is named"
fresh; edit $cg 's|bash "\$redis_adapter_script"|true "$redis_adapter_script"|'; meta "item 14: the call of the Redis adapter guard replaced by true" 1
meta_says 'no call bash .\$redis_adapter_script. within 14 lines' "item 14: the replaced Redis call is named"
fresh; rm "$tmp/t/scripts/ci/check-adapter-redis-deps.sh";                      meta "item 14: the Redis adapter guard script deleted" 1
meta_says 'scripts/ci/check-adapter-redis-deps.sh is missing' "item 14: the missing Redis guard is named"
fresh; rm "$tmp/t/scripts/ci/test-adapter-redis-deps.sh";                       meta "item 14: the self-test of the Redis adapter guard deleted" 1
fresh; edit $ci '/bash scripts\/ci\/test-adapter-redis-deps.sh/d';              meta "item 14: the self-test line of the Redis adapter guard deleted from ci.yml" 1
meta_says "plain step line 'bash scripts/ci/test-adapter-redis-deps.sh'" "item 14: the missing Redis self-test line is named"
fresh; edit $ci 's|^\( *\(run: \)\{0,1\}\)bash scripts/ci/test-adapter-redis-deps.sh$|\1# bash scripts/ci/test-adapter-redis-deps.sh|'; meta "item 14: the Redis self-test line commented out" 1
fresh; edit $cg 's|redis_adapter_script:check-adapter-redis-deps.sh:test-adapter-redis-deps.sh ||'; meta "item 14: the Redis row removed from the table" 1
meta_says 'check-adapter-redis-deps.sh is a dependency-rule guard that item 14 does not list' "item 14: the unlisted Redis guard is named"
fresh; edit $ci '/bash scripts\/ci\/test-adapter-nats-deps.sh/d';              meta "item 14: the self-test line of the NATS adapter guard deleted from ci.yml" 1
meta_says "plain step line 'bash scripts/ci/test-adapter-nats-deps.sh'" "item 14: the missing self-test line is named"
fresh; edit $ci 's|^\( *\(run: \)\{0,1\}\)bash scripts/ci/test-adapter-nats-deps.sh$|\1# bash scripts/ci/test-adapter-nats-deps.sh|'; meta "item 14: the self-test line commented out" 1
fresh; edit $cg '/^keycloak_adapter_manifest=/,/^fi$/d'; meta "item 14: the block of the Keycloak adapter guard deleted from check-ci-guards.sh" 1
meta_says 'keycloak_adapter_script=scripts/ci/check-adapter-keycloak-deps.sh at column 0' "item 14: the deleted Keycloak block is named"
fresh; edit $cg 's|bash "\$keycloak_adapter_script"|true "$keycloak_adapter_script"|'; meta "item 14: the call of the Keycloak adapter guard replaced by true" 1
meta_says 'no call bash .\$keycloak_adapter_script. within 14 lines' "item 14: the replaced Keycloak call is named"
fresh; rm "$tmp/t/scripts/ci/check-adapter-keycloak-deps.sh";                   meta "item 14: the Keycloak adapter guard script deleted" 1
meta_says 'scripts/ci/check-adapter-keycloak-deps.sh is missing' "item 14: the missing Keycloak guard is named"
fresh; rm "$tmp/t/scripts/ci/test-adapter-keycloak-deps.sh";                    meta "item 14: the self-test of the Keycloak adapter guard deleted" 1
fresh; edit $ci '/bash scripts\/ci\/test-adapter-keycloak-deps.sh/d';           meta "item 14: the self-test line of the Keycloak adapter guard deleted from ci.yml" 1
meta_says "plain step line 'bash scripts/ci/test-adapter-keycloak-deps.sh'" "item 14: the missing Keycloak self-test line is named"
fresh; edit $ci 's|^\( *\(run: \)\{0,1\}\)bash scripts/ci/test-adapter-keycloak-deps.sh$|\1# bash scripts/ci/test-adapter-keycloak-deps.sh|'; meta "item 14: the Keycloak self-test line commented out" 1
fresh; edit $cg '/^smtp_adapter_manifest=/,/^fi$/d'; meta "item 14: the block of the SMTP adapter guard deleted from check-ci-guards.sh" 1
meta_says 'smtp_adapter_script=scripts/ci/check-adapter-smtp-deps.sh at column 0' "item 14: the deleted SMTP block is named"
fresh; edit $cg 's|bash "\$smtp_adapter_script"|true "$smtp_adapter_script"|'; meta "item 14: the call of the SMTP adapter guard replaced by true" 1
meta_says 'no call bash .\$smtp_adapter_script. within 14 lines' "item 14: the replaced SMTP call is named"
fresh; rm "$tmp/t/scripts/ci/check-adapter-smtp-deps.sh";                   meta "item 14: the SMTP adapter guard script deleted" 1
meta_says 'scripts/ci/check-adapter-smtp-deps.sh is missing' "item 14: the missing SMTP guard is named"
fresh; rm "$tmp/t/scripts/ci/test-adapter-smtp-deps.sh";                    meta "item 14: the self-test of the SMTP adapter guard deleted" 1
fresh; edit $ci '/bash scripts\/ci\/test-adapter-smtp-deps.sh/d';           meta "item 14: the self-test line of the SMTP adapter guard deleted from ci.yml" 1
meta_says "plain step line 'bash scripts/ci/test-adapter-smtp-deps.sh'" "item 14: the missing SMTP self-test line is named"
fresh; edit $ci 's|^\( *\(run: \)\{0,1\}\)bash scripts/ci/test-adapter-smtp-deps.sh$|\1# bash scripts/ci/test-adapter-smtp-deps.sh|'; meta "item 14: the SMTP self-test line commented out" 1
fresh; edit $cg '/^agent_ports_script=/,/^fi$/d'; meta "item 14: the block of the agent ports guard deleted from check-ci-guards.sh (VEZHA-208 S0)" 1
meta_says 'agent_ports_script=scripts/ci/check-agent-ports.sh at column 0' "item 14: the deleted agent ports block is named"
fresh; edit $cg 's|bash "\$agent_ports_script"|true "$agent_ports_script"|'; meta "item 14: the call of the agent ports guard replaced by true" 1
meta_says 'no call bash .\$agent_ports_script. within 14 lines' "item 14: the replaced agent ports call is named"
fresh; rm "$tmp/t/scripts/ci/check-agent-ports.sh";                          meta "item 14: the agent ports guard script deleted" 1
meta_says 'scripts/ci/check-agent-ports.sh is missing' "item 14: the missing agent ports guard is named"
fresh; rm "$tmp/t/scripts/ci/test-agent-ports.sh";                          meta "item 14: the self-test of the agent ports guard deleted" 1
fresh; edit $ci '/bash scripts\/ci\/test-agent-ports.sh/d';                 meta "item 14: the self-test line of the agent ports guard deleted from ci.yml" 1
meta_says "plain step line 'bash scripts/ci/test-agent-ports.sh'" "item 14: the missing agent ports self-test line is named"
fresh; edit $ci 's|^\( *\(run: \)\{0,1\}\)bash scripts/ci/test-agent-ports.sh\( [A-Za-z0-9_]*\)$|\1# bash scripts/ci/test-agent-ports.sh\3|'; meta "item 14: the agent ports self-test lines (one per case group, batch integration 3) commented out" 1
fresh; edit $cg 's|agent_ports_script:check-agent-ports.sh:test-agent-ports.sh ||'; meta "item 14: the agent ports row removed from the table" 1
meta_says 'check-agent-ports.sh is a dependency-rule guard that item 14 does not list' "item 14: the unlisted agent ports guard is named"
fresh; edit $cg '/^notify_http_adapter_manifest=/,/^fi$/d'; meta "item 14: the block of the HTTP notification adapter guard deleted from check-ci-guards.sh" 1
meta_says 'notify_http_adapter_script=scripts/ci/check-adapter-notify-http-deps.sh at column 0' "item 14: the deleted HTTP notification block is named"
fresh; edit $cg 's|bash "\$notify_http_adapter_script"|true "$notify_http_adapter_script"|'; meta "item 14: the call of the HTTP notification adapter guard replaced by true" 1
meta_says 'no call bash .\$notify_http_adapter_script. within 14 lines' "item 14: the replaced HTTP notification call is named"
fresh; rm "$tmp/t/scripts/ci/check-adapter-notify-http-deps.sh";            meta "item 14: the HTTP notification adapter guard script deleted" 1
meta_says 'scripts/ci/check-adapter-notify-http-deps.sh is missing' "item 14: the missing HTTP notification guard is named"
fresh; rm "$tmp/t/scripts/ci/test-adapter-notify-http-deps.sh";             meta "item 14: the self-test of the HTTP notification adapter guard deleted" 1
fresh; edit $ci '/bash scripts\/ci\/test-adapter-notify-http-deps.sh/d';    meta "item 14: the self-test line of the HTTP notification adapter guard deleted from ci.yml" 1
meta_says "plain step line 'bash scripts/ci/test-adapter-notify-http-deps.sh'" "item 14: the missing HTTP notification self-test line is named"
fresh; edit $ci 's|^\( *\(run: \)\{0,1\}\)bash scripts/ci/test-adapter-notify-http-deps.sh$|\1# bash scripts/ci/test-adapter-notify-http-deps.sh|'; meta "item 14: the HTTP notification self-test line commented out" 1
fresh; edit $cg '/^crypto_adapter_manifest=/,/^fi$/d'; meta "item 14: the block of the secret cipher guard deleted from check-ci-guards.sh" 1
meta_says 'crypto_adapter_script=scripts/ci/check-adapter-crypto-deps.sh at column 0' "item 14: the deleted secret cipher block is named"
fresh; edit $cg 's|bash "\$crypto_adapter_script"|true "$crypto_adapter_script"|'; meta "item 14: the call of the secret cipher guard replaced by true" 1
meta_says 'no call bash .\$crypto_adapter_script. within 14 lines' "item 14: the replaced secret cipher call is named"
fresh; rm "$tmp/t/scripts/ci/check-adapter-crypto-deps.sh";                  meta "item 14: the secret cipher guard script deleted" 1
meta_says 'scripts/ci/check-adapter-crypto-deps.sh is missing' "item 14: the missing secret cipher guard is named"
fresh; rm "$tmp/t/scripts/ci/test-adapter-crypto-deps.sh";                   meta "item 14: the self-test of the secret cipher guard deleted" 1
fresh; edit $ci '/bash scripts\/ci\/test-adapter-crypto-deps.sh/d';         meta "item 14: the self-test line of the secret cipher guard deleted from ci.yml" 1
meta_says "plain step line 'bash scripts/ci/test-adapter-crypto-deps.sh'" "item 14: the missing secret cipher self-test line is named"
fresh; edit $ci 's|^\( *\(run: \)\{0,1\}\)bash scripts/ci/test-adapter-crypto-deps.sh$|\1# bash scripts/ci/test-adapter-crypto-deps.sh|'; meta "item 14: the secret cipher self-test line commented out" 1
fresh; edit $ci 's|^\( *\(run: \)\{0,1\}\)bash scripts/ci/test-adapter-postgres-deps.sh$|\1bash scripts/ci/test-adapter-postgres-deps.sh \|\| true|'; meta "item 14: the Postgres self-test line made non-fatal" 1
fresh; edit $ci '/bash scripts\/ci\/test-conformance-changes.sh/d';            meta "item 14: the self-test line of the conformance guard deleted from ci.yml" 1
# --- VEZHA-36 O2 / O3 integration, item 15: the self-tests of the CI scripts are one step each (split from one `run: |` step) ----------------
# A split step deleted in whole (name, limit and call), its call commented out, made non-fatal or conditional, or two steps calling one
# script: red, for the six scripts that item 14 does not list and for the dependency-rule ones alike.
for st in 'Baseline guard self-test:test-baseline-guard.sh' 'Dockerfile Rust-tag check self-test:test-check-rust-version.sh' \
  'start-postgres self-test:test-start-postgres.sh' 'Agent-build path filter self-test:test-ci-paths.sh' \
  'Guard-call checks self-test:test-ci-guard-calls.sh' 'Domain dependency guard self-test:test-domain-deps.sh' \
  'Application dependency guard self-test:test-application-deps.sh' 'Postgres adapter dependency guard self-test:test-adapter-postgres-deps.sh' \
  'NATS adapter dependency guard self-test:test-adapter-nats-deps.sh' 'Redis adapter dependency guard self-test:test-adapter-redis-deps.sh' \
  'Keycloak adapter dependency guard self-test:test-adapter-keycloak-deps.sh' 'SMTP adapter dependency guard self-test:test-adapter-smtp-deps.sh' \
  'Notify HTTP adapter dependency guard self-test:test-adapter-notify-http-deps.sh' \
  'Crypto adapter dependency guard self-test:test-adapter-crypto-deps.sh' \
  'Conformance guard self-test:test-conformance-changes.sh' 'Agent thread guard self-test:test-check-agent-thread-lint.sh' \
  'Raw-SQL guard self-test:test-check-sql-lint.sh'; do
  st_name=${st%%:*}; st_script=${st#*:}; st_esc=${st_script//./\\.}
  fresh; edit $ci "/^      - name: ${st_name}/,/^        run: bash scripts\/ci\/${st_esc}\$/d"; meta "item 15: the whole step of $st_script deleted from ci.yml" 1
  meta_says "no step of job lint-rust calls .bash scripts/ci/${st_esc}." "item 15: the deleted step of $st_script is named"
  # the four weakenings of a step are planted on one script that item 14 does not list and two that it does (time: each case copies the tree)
  case $st_script in test-ci-paths.sh | test-ci-guard-calls.sh | test-adapter-keycloak-deps.sh) ;; *) continue ;; esac
  fresh; edit $ci "s|^        run: bash scripts/ci/${st_script}\$|        run: # bash scripts/ci/${st_script}|"; meta "item 15: the call of $st_script commented out" 1
  fresh; edit $ci "s|^        run: bash scripts/ci/${st_script}\$|        run: bash scripts/ci/${st_script} \|\| true|"; meta "item 15: the step of $st_script made non-fatal with || true" 1
  fresh; edit $ci "s|^      - name: ${st_name}.*\$|&\n        continue-on-error: true|"; meta "item 15: the step of $st_script continue-on-error" 1
  fresh; edit $ci "s|^      - name: ${st_name}.*\$|&\n        if: false|"; meta "item 15: the step of $st_script conditional (if: false)" 1
done
fresh; edit $ci 's|^        run: bash scripts/ci/test-ci-paths.sh$|&\n\n      - name: A decoy\n        run: bash scripts/ci/test-ci-paths.sh|'; meta "item 15: a second step calling test-ci-paths.sh (a decoy next to the real one)" 1
# item 15b (batch integration 3): the agent ports self-test is one step per case group; each step deleted in whole is red and named
for st in 'rules 1 and 2:rules_1_2' 'rules 3 and 4:rules_3_4' 'rules 3b to 3e:rules_3b_3e' 'rules 4 to 6:rules_4_6' 'rules 3f and 3g:rules_3f_3g' 'rule 3i:rules_3i'; do
  st_name=${st%%:*}; st_group=${st#*:}
  fresh; edit $ci "/^      - name: Agent ports guard self-test, ${st_name}\$/,/^        run: bash scripts\/ci\/test-agent-ports\.sh ${st_group}\$/d"; meta "item 15b: the whole step of the agent ports group $st_group deleted from ci.yml" 1
  meta_says "no step of job lint-rust calls .bash scripts/ci/test-agent-ports.sh ${st_group}." "item 15b: the deleted step of the group $st_group is named"
done
fresh; edit $ci 's|^        run: bash scripts/ci/test-agent-ports.sh rules_3b_3e$|        run: bash scripts/ci/test-agent-ports.sh rules_3b_3e \|\| true|'; meta "item 15b: the step of an agent ports group made non-fatal with || true" 1
fresh; meta "item 15: the tree as committed passes (sixteen split steps and the six case groups of the agent ports self-test, each with a limit of its own)" 0
# item 16 (VEZHA-26 E-VIEW-7 QA): the thread guard of the Windows-only code is a step of job test-agent-windows. Deleted in whole, commented
# out, made non-fatal, conditional, or a decoy next to a neutered step: red and named. The job-level `if:` and the step's `shell: bash`
# are what that job has by design: they pass.
fresh; meta "item 16: the tree as committed passes (the thread guard step of the Windows job)" 0
fresh; edit $ci '/^      - name: Agent thread guard (clippy disallowed-methods, Windows code)$/,/^        run: bash scripts\/ci\/check-agent-thread-lint\.sh$/d'; meta "item 16: the whole thread guard step of the Windows job deleted from ci.yml" 1
meta_says 'no step of job test-agent-windows calls .bash scripts/ci/check-agent-thread-lint\.sh.' "item 16: the deleted step is named"
fresh; edit $ci 's|^        run: bash scripts/ci/check-agent-thread-lint\.sh$|        run: # bash scripts/ci/check-agent-thread-lint.sh|'; meta "item 16: the call of the thread guard commented out" 1
fresh; edit $ci 's|^        run: bash scripts/ci/check-agent-thread-lint\.sh$|        run: bash scripts/ci/check-agent-thread-lint.sh \|\| true|'; meta "item 16: the thread guard step made non-fatal with || true" 1
fresh; edit $ci 's|^      - name: Agent thread guard (clippy disallowed-methods, Windows code)$|&\n        continue-on-error: true|'; meta "item 16: the thread guard step continue-on-error" 1
fresh; edit $ci 's|^      - name: Agent thread guard (clippy disallowed-methods, Windows code)$|&\n        if: false|'; meta "item 16: the thread guard step conditional (if: false)" 1
fresh; edit $ci 's|^      - name: Agent thread guard (clippy disallowed-methods, Windows code)$|&\n        working-directory: agent|'; meta "item 16: the thread guard step moved to another working directory" 1
fresh; edit $ci 's|^        run: bash scripts/ci/check-agent-thread-lint\.sh$|&\n\n      - name: A decoy\n        run: bash scripts/ci/check-agent-thread-lint.sh|'; meta "item 16: a second step calling the thread guard (a decoy next to the real one)" 1
fresh; edit $ci 's|^        run: bash scripts/ci/check-agent-thread-lint\.sh$|        run: bash scripts/ci/check-agent-thread-lint.sh --help|'; meta "item 16: the thread guard step called with an option (a plain call only, as item 15)" 1
# item 17 (VEZHA-29 S-RAW-0c): the compiler-resolved raw-SQL guard is a step of job lint-rust. Deleted in whole, commented out, made
# non-fatal, conditional, given an env, or a decoy next to a neutered step: red and named.
fresh; meta "item 17: the tree as committed passes (the raw-SQL guard step of job lint-rust)" 0
fresh; edit $ci '/^      - name: raw-SQL guard (clippy, compiler-resolved, baseline)$/,/^        run: bash scripts\/ci\/check-sql-lint\.sh$/d'; meta "item 17: the whole raw-SQL guard step deleted from ci.yml" 1
meta_says 'no step of job lint-rust calls .bash scripts/ci/check-sql-lint\.sh.' "item 17: the deleted step is named"
fresh; edit $ci 's|^        run: bash scripts/ci/check-sql-lint\.sh$|        run: # bash scripts/ci/check-sql-lint.sh|'; meta "item 17: the call of the raw-SQL guard commented out" 1
fresh; edit $ci 's|^        run: bash scripts/ci/check-sql-lint\.sh$|        run: bash scripts/ci/check-sql-lint.sh \|\| true|'; meta "item 17: the raw-SQL guard step made non-fatal with || true" 1
fresh; edit $ci 's|^      - name: raw-SQL guard (clippy, compiler-resolved, baseline)$|&\n        continue-on-error: true|'; meta "item 17: the raw-SQL guard step continue-on-error" 1
fresh; edit $ci 's|^      - name: raw-SQL guard (clippy, compiler-resolved, baseline)$|&\n        if: false|'; meta "item 17: the raw-SQL guard step conditional (if: false)" 1
fresh; edit $ci 's|^      - name: raw-SQL guard (clippy, compiler-resolved, baseline)$|&\n        env:\n          RUSTFLAGS: --cap-lints=allow|'; meta "item 17: the raw-SQL guard step given an env (a RUSTFLAGS cap)" 1
fresh; edit $ci 's|^        run: bash scripts/ci/check-sql-lint\.sh$|&\n\n      - name: A decoy\n        run: bash scripts/ci/check-sql-lint.sh|'; meta "item 17: a second step calling the raw-SQL guard (a decoy next to the real one)" 1
fresh; edit $ci 's|^        run: bash scripts/ci/check-sql-lint\.sh$|        run: bash scripts/ci/check-sql-lint.sh --refresh|'; meta "item 17: the raw-SQL guard step called with --refresh (it would rewrite the pin and pass)" 1
fresh; edit $ci 's|^        timeout-minutes: 40$|        timeout-minutes: 45|'; meta "item 17 control: a changed limit of the raw-SQL guard step passes" 0
fresh; edit $ci 's|^        timeout-minutes: 15$|        timeout-minutes: 20|'; meta "item 16 control: a changed limit of the thread guard step passes" 0
fresh; edit $ci 's|^        timeout-minutes: 3$|        timeout-minutes: 4|'; meta "item 15 control: a changed limit of a step passes" 0
fresh; : >"$tmp/t/scripts/ci/check-adapter-zzplant-deps.sh";                      meta "item 14: a new dependency-rule guard that the table does not list" 1
meta_says 'check-adapter-zzplant-deps.sh is a dependency-rule guard that item 14 does not list' "item 14: the unlisted guard is named"
fresh; edit $cg 's|^domain_manifest=.*|exit 0\n&|';                             meta "item 14: a bare exit at column 0 above the blocks" 1
meta_says 'exit or return at column 0' "item 14: the bare exit is named"
fresh;                                                                          meta "item 14: the tree as committed passes" 0

if [ "$failures" -ne 0 ]; then
  echo "test-toolchain-pin: $failures case(s) failed" >&2
  exit 1
fi
echo "test-toolchain-pin: all cases behave as expected"
