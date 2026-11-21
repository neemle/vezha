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

if [ "$failures" -ne 0 ]; then
  echo "test-toolchain-pin: $failures case(s) failed" >&2
  exit 1
fi
echo "test-toolchain-pin: all cases behave as expected"
