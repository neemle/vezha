#!/usr/bin/env bash
# Self-test of the public workflow validator (check-workflows.sh) and of the export overlay: plants one
# failure per rule in a copy of the workflows and checks that the validator catches it, that harmless variants
# stay quiet, and that the export refuses a tree whose workflows fail.
#
#   test-public-workflows.sh
#
# Runs offline. Needs bash, python3 >= 3.8, GNU sed, awk and (for the export part) git, tar. Works in Git Bash
# (python3 may be missing there: run it in a container) and in the vezha165-live:1 container:
#   docker run --rm -v <repo>:/work:ro vezha165-live:1 bash /work/scripts/public-export/test-public-workflows.sh
# Which workflows it mutates: ci/public-export/workflows (the private repository, where the drafts are NOT
# active) or .github/workflows (the public repository). Every scratch directory lives under mktemp and is
# removed on exit. Exit 0 = every case behaved.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
check="$here/check-workflows.sh"

if [ -d "$root/ci/public-export/workflows" ]; then wf="$root/ci/public-export/workflows"; else wf="$root/.github/workflows"; fi
[ -f "$wf/ci.yml" ] && [ -f "$wf/release.yml" ] || { echo "test-public-workflows: ci.yml and release.yml not found in $wf" >&2; exit 2; }
py=""
for c in python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then py=$c; break; fi
done
[ -n "$py" ] || { echo "test-public-workflows: python3 >= 3.8 is required" >&2; exit 2; }

tmp=$(mktemp -d)
trap "rm -rf '$tmp'" EXIT

pass=0
fail=0
ok() { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; }

n=0
fresh() { # fresh : a new copy of the workflows, its path in $case
  n=$((n + 1))
  case="$tmp/case$n"
  mkdir -p "$case"
  cp "$wf"/*.yml "$case/"
}
run() { # run DIR : validator output in $out, exit code in $rc
  rc=0
  out=$(bash "$check" --workflows "$1" --known-pins /nonexistent 2>&1) || rc=$?
}
# planted FILE RULE DESCRIPTION SED-SCRIPT : mutate FILE of a fresh copy; the validator must exit 1 and name RULE
planted() {
  local file=$1 rule=$2 desc=$3 script=$4
  fresh
  sed -i -e "$script" "$case/$file"
  if cmp -s "$wf/$file" "$case/$file"; then bad "$desc: the mutation changed nothing (the draft moved?)"; return; fi
  run "$case"
  if [ "$rc" = 1 ] && grep -qE "^FAIL +$rule +$file" <<<"$out"; then ok "$desc -> $rule caught"; else bad "$desc -> $rule NOT caught (exit $rc)"; printf '%s\n' "$out" | tail -5; fi
}
# quiet FILE DESCRIPTION SED-SCRIPT : a harmless variant must still pass
quiet() {
  local file=$1 desc=$2 script=$3
  fresh
  sed -i -e "$script" "$case/$file"
  run "$case"
  if [ "$rc" = 0 ]; then ok "$desc stays quiet"; else bad "$desc was flagged (exit $rc)"; printf '%s\n' "$out" | tail -5; fi
}
# a step inserted at the top of the first job's steps
step() {
  local e
  e=$(printf '%s' "$1" | sed 's#/#\\/#g')
  printf '0,/^    steps:$/s//    steps:\\n      - name: planted\\n        timeout-minutes: 1\\n%s/' "$e"
}

printf '[1] syntax\n'
if bash -n "$check" && bash -n "$0"; then ok "bash -n check-workflows.sh, test-public-workflows.sh"; else bad "bash -n"; fi
if "$py" -c 'import ast,sys; ast.parse(open(sys.argv[1]).read())' "$here/check_workflows.py"; then ok "check_workflows.py parses"; else bad "check_workflows.py does not parse"; fi

printf '[2] the real workflows pass\n'
run "$wf"
base=$(printf '%s\n' "$out" | sed -n 's/.* \([0-9][0-9]*\) owner-TODO marker.*/\1/p')
base=${base:-0}
printf '%s\n' "$out" | tail -2
if [ "$rc" = 0 ]; then ok "ci.yml and release.yml pass with no FAIL"; else bad "the real workflows fail (exit $rc)"; printf '%s\n' "$out"; fi
if grep -q '^check-workflows: 2 file(s)' <<<"$out"; then ok "both files were read"; else bad "file count is not 2"; fi
if grep -q '^WARN ' <<<"$out"; then bad "the real workflows have WARN findings"; printf '%s\n' "$out" | grep '^WARN '; else ok "no WARN finding"; fi

printf '[3] planted failures (each must be caught by its rule)\n'
planted ci.yml W01 "unpinned action (tag instead of SHA)" '0,/actions\/checkout@[0-9a-f]\{40\}/s//actions\/checkout@v4/'
planted ci.yml W01 "action on a branch ref" '0,/actions\/checkout@[0-9a-f]\{40\}/s//actions\/checkout@main/'
planted ci.yml W01 "short SHA" '0,/actions\/checkout@[0-9a-f]\{40\}/s//actions\/checkout@11d5960/'
planted ci.yml W01 "pinned action without a version comment" '0,/\(uses: actions\/checkout@[0-9a-f]\{40\}\) #.*/s//\1/'
planted ci.yml W01 "local action path" '0,/uses: actions\/checkout@[0-9a-f]\{40\} #.*/s//uses: .\/.github\/actions\/local/'
planted ci.yml W02 "pull_request_target trigger" '0,/^  pull_request:$/s//  pull_request_target:/'
planted ci.yml W02 "workflow_run trigger" '0,/^  workflow_dispatch:$/s//  workflow_run:/'
planted ci.yml W03 "write permission at the top level" '0,/^  contents: read$/s//  contents: write/'
planted ci.yml W03 "no top-level permissions" '/^permissions:$/,/^  contents: read$/d'
planted ci.yml W03 "a second top-level scope with write" '/^permissions:$/{n;s/.*/  contents: read\n  packages: write/}'
planted ci.yml W04 "secret on a pull_request workflow" "$(step '        env:\n          K: ${{ secrets.PUBLISH_TOKEN }}\n        run: echo hi\n')"
planted ci.yml W05 "expression injection: github.event.* in run:" "$(step '        run: echo "${{ github.event.pull_request.title }}"\n')"
planted ci.yml W05 "expression injection: github.head_ref in run:" "$(step '        run: git checkout ${{ github.head_ref }}\n')"
planted ci.yml W05 "expression injection: step output in run:" "$(step '        run: echo ${{ steps.x.outputs.y }}\n')"
planted ci.yml W06 "job without timeout-minutes" '0,/^    timeout-minutes: [0-9]*$/{//d}'
planted ci.yml W07 "checkout that keeps the token" '0,/^          persist-credentials: false$/{//d}'
planted ci.yml W08 "self-hosted runner" '0,/^    runs-on: ubuntu-latest$/s//    runs-on: self-hosted/'
planted ci.yml W08 "paid larger runner" '0,/^    runs-on: ubuntu-latest$/s//    runs-on: ubuntu-latest-8-cores/'
planted ci.yml W09 "curl piped into a shell" "$(step '        run: curl -fsSL https://example.com/install.sh | bash\n')"
planted ci.yml W10 "pull_request workflow without concurrency" '/^concurrency:$/,/^  cancel-in-progress:/d'
planted ci.yml W11 "push without branches next to pull_request" '0,/^    branches: \[main\]$/{//d}'
planted ci.yml W12 "write permission in a pull_request workflow" '0,/^    runs-on: ubuntu-latest$/s//&\n    permissions:\n      contents: write/'
planted release.yml W12 "release job no longer needs check-tag" '/^  publish:$/,$ s/needs: \[assemble\]/needs: []/'
planted release.yml W12 "release workflow also on workflow_dispatch" 's/^      - "v\*\.\*\.\*"$/&\n  workflow_dispatch:/'
planted release.yml W13 "tag guard without the numeric pattern" 's/if ! \[\[ "$GITHUB_REF_NAME" =~ .*\]\]; then/if false; then/'
planted release.yml W04 "signing secret outside a protected environment" '/^    environment: release-signing$/d'
planted release.yml W03 "release workflow with write at the top level" '0,/^  contents: read$/s//  contents: write/'

printf '[3b] QA additions (VEZHA-62 QA): gaps the first 58 cases left open\n'
planted ci.yml W01 "docker image by tag, not by digest" "$(step '        uses: docker://alpine:3\n')"
planted ci.yml W02 "issue_comment trigger (not on the allow-list)" '0,/^  workflow_dispatch:$/s//  issue_comment:/'
planted ci.yml W02 "pull_request_review trigger (not on the allow-list)" '0,/^  workflow_dispatch:$/s//  pull_request_review:/'
planted ci.yml W04 "secret read through an index" "$(step "        env:\n          K: \${{ secrets['PUBLISH_TOKEN'] }}\n        run: echo hi\n")"
planted ci.yml W04 "the whole secrets context" "$(step '        env:\n          K: ${{ toJSON(secrets) }}\n        run: echo hi\n')"
planted ci.yml W05 "env value from an outsider text, used as an env.X expression in run:" "$(step '        env:\n          TITLE: ${{ github.event.pull_request.title }}\n        run: echo "${{ env.TITLE }}"\n')"
planted ci.yml W09 "curl piped into sudo -E bash" "$(step '        run: curl -fsSL https://example.com/i.sh | sudo -E bash\n')"
planted ci.yml W09 "bash <(curl ...)" "$(step '        run: bash <(curl -fsSL https://example.com/i.sh)\n')"
planted ci.yml W14 "untrusted text written to GITHUB_ENV" "$(step '        env:\n          TITLE: ${{ github.event.pull_request.title }}\n        run: echo "T=$TITLE" >> "$GITHUB_ENV"\n')"
planted ci.yml W14 "eval in a script" "$(step '        run: eval "echo hi"\n')"
planted ci.yml W15 "rust-cache that a pull request may save" '0,/^          save-if: .*$/{//d}'
planted release.yml W12 "publish without a protected environment" '/^    environment: release$/d'
planted release.yml W12 "publish with if: always()" '/^  publish:$/,$ s/^    runs-on: ubuntu-latest$/&\n    if: ${{ always() }}/'
planted release.yml W12 "continue-on-error in the chain of publish" '/^  assemble:$/,/^    runs-on/ s/^    runs-on: ubuntu-latest$/&\n    continue-on-error: true/'
planted release.yml W13 "tag guard satisfied only by a comment" 's/if ! \[\[ "$GITHUB_REF_NAME" =~ .*\]\]; then/if ! [[ "$GITHUB_REF_NAME" =~ ^v ]]; then # [0-9]/'
planted release.yml W15 "download of an artifact of another run" '/^  publish:$/,$ s/^          name: release-bundle$/&\n          run-id: 1/'
planted release.yml W15 "tag workflow that writes the Docker build cache" 's/^          cache-from: type=gha,scope=agent-linux-amd64$/&\n          cache-to: type=gha,mode=max,scope=agent-linux-amd64/'
# survivors of the mutation run (a validator with that rule weakened still passed the first 58 cases)
planted ci.yml W02 "pull_request_target in the list form of on:" '/^on:$/,/^concurrency:$/{/^concurrency:$/!d}
s/^concurrency:$/on: [pull_request_target]\nconcurrency:/'
planted ci.yml W03 "top-level permissions without contents: read" '/^permissions:$/{n;s/.*/  packages: read/}'
planted ci.yml W04 "secret in the workflow-level env" '0,/^name: CI$/s//name: CI\nenv:\n  K: ${{ secrets.X }}/'
planted ci.yml W04 "secret in a job with an environment, in a pull_request workflow" '0,/^    runs-on: ubuntu-latest$/s//&\n    environment: e\n    env:\n      K: ${{ secrets.X }}/'
planted ci.yml W04 "secrets: inherit on a reusable workflow" '$a\
\
  reuse:\
    uses: o/r/.github/workflows/x.yml@0123456789012345678901234567890123456789 # v1.0.0\
    secrets: inherit'
planted ci.yml W05 "github.event.* inside a github-script script" "$(step '        uses: actions/github-script@0123456789012345678901234567890123456789 # v7.0.0\n        with:\n          script: |\n            console.log("${{ github.event.pull_request.title }}")\n')"
planted ci.yml W06 "job timeout of 9999 minutes" '0,/^    timeout-minutes: [0-9]*$/s//    timeout-minutes: 9999/'
planted ci.yml W08 "runs-on from a matrix value that is not defined" '0,/^    runs-on: ubuntu-latest$/s//    runs-on: ${{ matrix.nothing }}/'
planted ci.yml W08 "runs-on as a list with self-hosted" '0,/^    runs-on: ubuntu-latest$/s//    runs-on: [self-hosted, linux]/'
planted ci.yml W09 "curl piped into sh" "$(step '        run: curl -fsSL https://example.com/i.sh | sh\n')"
planted ci.yml W11 "push with branches ** next to pull_request" '0,/^    branches: \[main\]$/s//    branches: ["**"]/'
planted ci.yml W12 "job permissions: write-all" '0,/^    runs-on: ubuntu-latest$/s//&\n    permissions: write-all/'
planted ci.yml Y00 "anchor in a sequence item" '0,/^      - uses: actions\/checkout@\(.*\)$/s//      - \&a uses: actions\/checkout@\1/'
planted ci.yml Y00 "a workflow without jobs" '/^jobs:$/,$d'
planted release.yml W13 "tag trigger that also lists branches" 's/^    tags:$/    branches: [main]\n    tags:/'
fresh
sed -i '/^  assemble:$/,/^    runs-on/ s/^    runs-on: ubuntu-latest$/&\n    permissions:\n      contents: write/' "$case/release.yml"
run "$case"
if grep -q 'more than one job with write permission' <<<"$out"; then ok "a second job with write permission -> W12 caught"; else bad "second writer NOT caught"; fi
quiet ci.yml "an untrusted value in env and the shell variable in run:" "$(step '        env:\n          TITLE: ${{ github.event.pull_request.title }}\n        run: printf "%s\\n" "$TITLE" >> "$GITHUB_OUTPUT"\n')"

printf '[4] the reader fails closed on YAML it cannot read (Y00)\n'
planted ci.yml Y00 "anchor" '0,/^name: CI$/s//name: \&a CI/'
planted ci.yml Y00 "duplicate key" '0,/^name: CI$/s//name: CI\nname: Other/'
planted ci.yml Y00 "non-empty flow mapping" '0,/^name: CI$/s//name: {a: b}/'
planted ci.yml Y00 "tab in indentation" '/^permissions:$/{n;s/^  /\t/}'
planted ci.yml Y00 "multi-line plain scalar" '0,/^name: CI$/s//name: CI\n  more text/'

printf '[5] harmless variants stay quiet\n'
quiet ci.yml "matrix, github.sha and env expressions in run:" "$(step '        run: echo "${{ matrix.target }} ${{ github.sha }} ${{ env.FOO }} ${{ runner.os }}"\n')"
quiet ci.yml "an untrusted value passed through env:" "$(step '        env:\n          TITLE: ${{ github.event.pull_request.title }}\n        run: echo "$TITLE"\n')"
quiet ci.yml "secrets.GITHUB_TOKEN on a pull_request workflow" "$(step '        env:\n          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n        run: echo hi\n')"
quiet ci.yml "a pinned docker image digest" "$(step '        uses: docker://alpine@sha256:0000000000000000000000000000000000000000000000000000000000000000\n')"
quiet ci.yml "a comment that mentions pull_request_target and secrets.X" '0,/^name: CI$/s//# never pull_request_target, never secrets.X\nname: CI/'

printf '[6] pins, exit codes and counts\n'
fresh
mkdir -p "$tmp/known"
printf 'jobs:\n  a:\n    steps:\n      - uses: actions/checkout@%s # v4\n' "$(printf '%040d' 1)" >"$tmp/known/k.yml"
rc=0
out=$(bash "$check" --workflows "$case" --known-pins "$tmp/known" 2>&1) || rc=$?
if [ "$rc" = 0 ] && grep -q '^WARN  W01c' <<<"$out"; then ok "a pin no known workflow uses is a WARN, not a FAIL"; else bad "W01c behaviour (exit $rc)"; fi
rc=0
bash "$check" --workflows "$tmp/no-such-dir" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 2 ]; then ok "missing workflow directory exits 2"; else bad "missing directory exited $rc"; fi
mkdir -p "$tmp/empty"
rc=0
bash "$check" --workflows "$tmp/empty" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 2 ]; then ok "directory without workflows exits 2 (never a silent pass)"; else bad "empty directory exited $rc"; fi
rc=0
bash "$check" --bogus >/dev/null 2>&1 || rc=$?
if [ "$rc" = 2 ]; then ok "unknown option exits 2"; else bad "unknown option exited $rc"; fi
fresh
printf '# TO''DO(owner): x\n# TO''DO(owner): y\n' >>"$case/ci.yml"
run "$case"
want=$((base + 2))
if grep -q " $want owner-TODO marker" <<<"$out"; then ok "owner markers are counted, not failed"; else bad "owner marker count"; fi

printf '[7] the export puts the overlay in the public tree and the validator gates it\n'
if ! command -v git >/dev/null 2>&1; then
  printf '  skip  git is not available\n'
else
  mk_repo() { # mk_repo DIR : a repository with the real drafts, an overlay map and a tiny agent
    mkdir -p "$1/ci/public-export/workflows" "$1/ci/public-export/repo-files" "$1/agent/src"
    git -C "$1" init -q
    git -C "$1" config user.name Fixture
    git -C "$1" config user.email fixture@example.com
    git -C "$1" config core.autocrlf false
    git -C "$1" config commit.gpgsign false
    cp "$root/ci/public-export/overlay.txt" "$1/ci/public-export/overlay.txt"
    cp "$root/ci/public-export/workflows"/*.yml "$1/ci/public-export/workflows/"
    cp "$root/ci/public-export/repo-files"/* "$1/ci/public-export/repo-files/"
    printf 'pub fn f() {}\n' >"$1/agent/src/lib.rs"
  }
  commit_all() { git -C "$1" add -A && git -C "$1" commit -q -m fixture; }
  printf 'agent/**\n' >"$tmp/al.txt"
  exp() { # exp REPO OUT [args] : export with the tiny allow-list and the repository's own overlay map
    local r=$1 o=$2
    shift 2
    bash "$here/export.sh" --repo "$r" --allowlist "$tmp/al.txt" --overlay "$r/ci/public-export/overlay.txt" \
      --denylist /nonexistent --exceptions /nonexistent --no-identities "$@" "$o"
  }
  if [ -d "$root/ci/public-export/workflows" ] && [ -f "$root/ci/public-export/overlay.txt" ]; then
    r1="$tmp/r1"
    mk_repo "$r1"
    commit_all "$r1"
    rc=0
    exp "$r1" "$tmp/o1" >"$tmp/o1.txt" 2>&1 || rc=$?
    if [ "$rc" = 0 ]; then ok "export with the overlay exits 0"; else bad "export with the overlay exited $rc"; tail -8 "$tmp/o1.txt"; fi
    allok=1
    while read -r s d; do
      case "$s" in '' | '#'*) continue ;; esac
      [ -f "$tmp/o1/$d" ] && cmp -s "$r1/$s" "$tmp/o1/$d" || { allok=0; echo "    missing or different: $d"; }
    done <"$r1/ci/public-export/overlay.txt"
    if [ "$allok" = 1 ]; then ok "every overlay destination exists and equals its source"; else bad "overlay destinations"; fi
    if [ ! -e "$tmp/o1/ci" ]; then ok "the sources are not exported under their own names"; else bad "ci/ leaked into the export"; fi
    if grep -q '^check-workflows: .*0 FAIL' "$tmp/o1.txt"; then ok "the export ran the workflow validator over .github/workflows"; else bad "validator did not run in the export"; fi
    if grep -Eq '^O01 +WARN' "$tmp/o1.txt"; then ok "the scan reports the owner markers (O01, WARN)"; else bad "scan did not report O01"; fi
    rc=0
    exp "$r1" "$tmp/o1s" --strict >/dev/null 2>&1 || rc=$?
    if [ "$rc" = 1 ]; then ok "--strict refuses a tree that still has owner markers"; else bad "--strict exited $rc"; fi

    # a workflow that fails the validator stops the export
    r2="$tmp/r2"
    mk_repo "$r2"
    sed -i '0,/actions\/checkout@[0-9a-f]\{40\}/s//actions\/checkout@v4/' "$r2/ci/public-export/workflows/ci.yml"
    commit_all "$r2"
    rc=0
    exp "$r2" "$tmp/o2" >"$tmp/o2.txt" 2>&1 || rc=$?
    if [ "$rc" = 1 ] && grep -q 'workflow validator reported findings' "$tmp/o2.txt"; then ok "an unpinned action in the overlay stops the export (exit 1)"; else bad "unpinned overlay workflow: exit $rc"; fi

    # an unsafe or colliding overlay entry is refused
    r3="$tmp/r3"
    mk_repo "$r3"
    printf 'ci/public-export/repo-files/SECURITY.md  ../outside.md\n' >"$r3/ci/public-export/overlay.txt"
    commit_all "$r3"
    rc=0
    exp "$r3" "$tmp/o3" >/dev/null 2>&1 || rc=$?
    if [ "$rc" = 2 ] && [ ! -e "$tmp/outside.md" ]; then ok "a destination with .. is refused (exit 2)"; else bad "destination with ..: exit $rc"; fi
    printf 'agent/src/lib.rs  COPY.rs\n' >"$r3/ci/public-export/overlay.txt"
    commit_all "$r3"
    rc=0
    exp "$r3" "$tmp/o3a" >/dev/null 2>&1 || rc=$?
    if [ "$rc" = 2 ] && [ ! -e "$tmp/o3a/COPY.rs" ]; then ok "an overlay source outside ci/public-export/ is refused (the allow-list is not bypassed)"; else bad "overlay source outside ci/public-export/: exit $rc"; fi
    printf 'ci/public-export/repo-files/SECURITY.md  agent/src/lib.rs\n' >"$r3/ci/public-export/overlay.txt"
    commit_all "$r3"
    rc=0
    exp "$r3" "$tmp/o3b" >/dev/null 2>&1 || rc=$?
    if [ "$rc" = 2 ]; then ok "an overlay destination that the allow-list already exported is refused, never overwritten"; else bad "collision: exit $rc"; fi
    printf 'ci/public-export/repo-files/NOPE.md  NOPE.md\nci/public-export/repo-files/SECURITY.md  SECURITY.md\n' >"$r3/ci/public-export/overlay.txt"
    commit_all "$r3"
    rc=0
    exp "$r3" "$tmp/o3c" >"$tmp/o3c.txt" 2>&1 || rc=$?
    if [ "$rc" = 0 ] && grep -q 'not tracked' "$tmp/o3c.txt" && [ ! -e "$tmp/o3c/NOPE.md" ] && [ -f "$tmp/o3c/SECURITY.md" ]; then ok "an untracked overlay source is skipped with a warning"; else bad "untracked source: exit $rc"; fi
    # the working tree is not read: an uncommitted edit of a draft does not reach the export
    printf '# uncommitted\n' >>"$r1/ci/public-export/repo-files/SECURITY.md"
    rc=0
    exp "$r1" "$tmp/o1c" >/dev/null 2>&1 || rc=$?
    if [ "$rc" = 0 ] && ! grep -q '^# uncommitted' "$tmp/o1c/SECURITY.md"; then ok "an uncommitted edit of an overlay source is not exported"; else bad "uncommitted overlay edit leaked (exit $rc)"; fi
  else
    printf '  skip  no overlay map here (this is the public tree)\n'
  fi
fi

printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" = 0 ]
