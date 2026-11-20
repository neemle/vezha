#!/usr/bin/env bash
# Self-test of scripts/ci/check-toolchain-pin.sh (VEZHA-190): plants mismatches in a COPY of the
# files the guard reads and checks that the guard fails (or, for innocuous text, stays green).
#
#   test-toolchain-pin.sh
#
# Runs on the committed/working tree without touching it (the copy lives in a mktemp directory,
# removed on exit). Needs bash, sed, cp, mkdir. Exit 0 when every case behaves as expected.
# shellcheck disable=SC2016 # the sed expressions name a literal `${{ ... }}`, not a shell variable
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fresh() {
  rm -rf "$tmp/t"
  mkdir -p "$tmp/t/ci" "$tmp/t/scripts" "$tmp/t/docker"
  cp "$root/ci/RUST_VERSION" "$tmp/t/ci/"
  cp -R "$root/scripts/ci" "$tmp/t/scripts/ci"
  cp -R "$root/.github" "$tmp/t/.github"
  cp "$root/README.md" "$tmp/t/"
  cp "$root"/Dockerfile* "$tmp/t/"
  cp "$root"/docker/Dockerfile* "$tmp/t/docker/"
}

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
# run NAME EXPECT(0|1): run the guard in the copy and compare its exit status
run() {
  local name=$1 want=$2 rc=0
  (cd "$tmp/t" && bash scripts/ci/check-toolchain-pin.sh >"$tmp/out" 2>&1) || rc=$?
  if [ "$rc" -eq "$want" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name: guard exit $rc, expected $want"
    sed -e 's/^/     | /' "$tmp/out"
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

if [ "$failures" -ne 0 ]; then
  echo "test-toolchain-pin: $failures case(s) failed" >&2
  exit 1
fi
echo "test-toolchain-pin: all cases behave as expected"
