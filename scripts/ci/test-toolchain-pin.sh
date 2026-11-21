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
run_script() {
  local name=$1 want=$2 script=$3 rc=0
  (cd "$tmp/t" && PATH="$tmp/shim:$PATH" bash "$script" >"$tmp/out" 2>&1) || rc=$?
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
setup() { run_script "$1" "$2" scripts/ci/setup-rust.sh; }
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

if [ "$failures" -ne 0 ]; then
  echo "test-toolchain-pin: $failures case(s) failed" >&2
  exit 1
fi
echo "test-toolchain-pin: all cases behave as expected"
