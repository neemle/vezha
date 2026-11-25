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
planted release.yml W15 "tag workflow that writes the Docker build cache" 's/^          outputs: type=local,dest=.\/out$/&\n          cache-to: type=gha,mode=max,scope=agent-linux-amd64/'
# survivors of the mutation run (a validator with that rule weakened still passed the first 58 cases)
planted ci.yml W02 "pull_request_target in the list form of on:" '/^on:$/,/^concurrency:$/{/^concurrency:$/!d}
s/^concurrency:$/on: [pull_request_target]\nconcurrency:/'
planted ci.yml W03 "top-level permissions without contents: read" '/^permissions:$/{n;s/.*/  packages: read/}'
planted ci.yml W04 "secret in the workflow-level env" '0,/^name: CI$/s//name: CI\nenv:\n  K: ${{ secrets.X }}/'
planted ci.yml W04 "secret in a job with an environment, in a pull_request workflow" '/^  lint:$/,/^    runs-on: ubuntu-latest$/ s/^    runs-on: ubuntu-latest$/&\n    environment: e\n    env:\n      K: ${{ secrets.X }}/'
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

printf '[3c] VEZHA-62 QA-fix batch: release drift, gating, signing, DCO, paths filter, concurrency\n'
# a tag that differs from the agent version (F2)
planted release.yml W16 "tag not compared with the agent version (version mismatch not caught)" 's/^          if \[ "${GITHUB_REF_NAME#v}" != "$cargo_version" \]; then$/          if false; then/'
planted release.yml W16 "check-tag no longer publishes the version it checked" '/echo "version=$cargo_version" >> "$GITHUB_OUTPUT"/d'
planted release.yml W16 "check-tag that never reads agent/Cargo.toml" 's#agent/Cargo\.toml#agent/Other.toml#g'
# release gating (F3)
planted release.yml W17 "ungated publish: the build jobs no longer need release-gate" 's/needs: \[check-tag, release-gate\]/needs: [check-tag]/'
planted release.yml W17 "gate that does not ask for the CI run" 's#actions/workflows/ci.yml/runs#actions/workflows/other.yml/runs#'
planted release.yml W17 "gate that does not compare with the default branch" 's#/compare/#/commits/#'
planted release.yml W17 "gate with write permission" '/^  release-gate:$/,/^      actions: read$/ s/^      contents: read$/      contents: write/'
# signing (F1): the enabled variant must stay quiet, every half-enabled variant must be caught
sign_off_if='/^  sign:$/,/^    environment:/{/^    if: ${{ false }}$/d}'
sign_marker='/^# UNSIGNED-RELEASE:/d'
sign_needs='/^  publish:$/,/^    runs-on/ s/needs: \[assemble\]/needs: [assemble, sign]/'
sign_sigs='s/^\(            bundle\/vezha-agent-[^ ]*\)$/\1\n\1.sig/'
quiet release.yml "signing enabled consistently (sign job on, needed, every binary has a .sig)" "$sign_off_if
$sign_marker
$sign_needs
$sign_sigs"
planted release.yml W18 "signing enabled, one binary without a .sig entry (missing .sig)" "$sign_off_if
$sign_marker
$sign_needs
s/^\(            bundle\/vezha-agent-\(linux\|macos-x86\|windows\)[^ ]*\)\$/\1\n\1.sig/"
planted release.yml W18 "signing enabled, no .sig entries at all" "$sign_off_if
$sign_marker
$sign_needs"
planted release.yml W18 "signing enabled but publish does not need the sign job" "$sign_off_if
$sign_marker
$sign_sigs"
planted release.yml W18 "signing enabled but the UNSIGNED-RELEASE marker stays" "$sign_off_if
$sign_needs
$sign_sigs"
planted release.yml W18 "signing job outside a protected environment" "$sign_off_if
$sign_marker
$sign_needs
$sign_sigs
/^    environment: release-signing\$/d"
planted release.yml W18 "signing off but .sig files listed" "$sign_sigs"
planted release.yml W18 "unsigned release without the UNSIGNED-RELEASE marker" "$sign_marker"
# xsfx (F2): no silent unpacked binary
planted release.yml W20 "Linux binary no longer packed (the xsfx step removed)" '/^      - name: Pack with xsfx (fails closed without the owner pin)$/,/^        run: bash scripts\/public-export\/xsfx-pack.sh vezha-agent-linux-musl-x86_64/d'
planted release.yml W20 "macOS binaries no longer packed" 's#bash scripts/public-export/xsfx-pack.sh "$ASSET" "$XSFX_TARGET"#echo skipped#'
# DCO exemption (F5)
planted ci.yml W19 "Dependabot exempt by author e-mail (spoofable)" 's/^          for c in \$(git rev-list.*; do$/&\n            if [ "$(git show -s --format=%ae "$c")" = "49699333+dependabot[bot]@users.noreply.github.com" ]; then continue; fi/'
planted ci.yml W19 "Dependabot exemption without GitHub's verification field" 's/\.commit\.verification\.verified/.commit.verification.nothing/'
# paths filter, concurrency (F5)
planted ci.yml W21 "paths-ignore on pull_request (required checks stay pending)" '0,/^  pull_request:$/s//  pull_request:\n    paths-ignore:\n      - "**.md"/'
planted ci.yml W22 "nightly schedule shares the concurrency group of main" 's/^  group: ci-${{ github.workflow }}-${{ github.event_name }}-${{ github.ref }}$/  group: ci-${{ github.workflow }}-${{ github.ref }}/'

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

printf '[8] the guards behave: the real scripts of the drafts run against fixtures (a fake gh, throwaway repositories)\n'
if ! command -v git >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1 || ! command -v awk >/dev/null 2>&1; then
  printf '  skip  git, jq and awk are needed\n'
else
  extract() { # extract FILE JOB STEP-NAME-PART OUT : the run: script of that step of a workflow
    "$py" -I -B - "$here" "$1" "$2" "$3" "$4" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import check_workflows as c
doc = c.load_yaml(open(sys.argv[2], encoding="utf-8").read())
for st in doc["jobs"][sys.argv[3]]["steps"]:
    if sys.argv[4] in str(st.get("name", "")) and "run" in st:
        open(sys.argv[5], "w", encoding="utf-8", newline="\n").write(str(st["run"]))
        sys.exit(0)
sys.exit(1)
PY
  }
  # a deliberately broken script: what it gets wrong is the point of the run, not a failure of this test
  mutant() { local p0=$pass f0=$fail; "$@" >/dev/null; pass=$p0; fail=$f0; }
  gitq() { git -C "$1" -c user.name=Fixture -c user.email=fixture@example.com -c commit.gpgsign=false -c core.autocrlf=false "${@:2}"; }
  mkdir -p "$tmp/bin" "$tmp/rows"

  # -- check-tag: the tag, the agent version, main ---------------------------------------------------
  extract "$wf/release.yml" check-tag "Tag is vMAJOR" "$tmp/check-tag.sh" || { bad "could not extract the check-tag script"; }
  mk_tagrepo() { # mk_tagrepo DIR VERSION
    mkdir -p "$1/agent"
    git -C "$1" init -q
    git -C "$1" symbolic-ref HEAD refs/heads/main
    printf '[package]\nname = "vezha-agent"\nversion = "%s"\nedition = "2021"\n\n[dependencies.foo]\nversion = "9.9.9"\n' "$2" >"$1/agent/Cargo.toml"
    gitq "$1" add -A
    gitq "$1" commit -q -m init
    git -C "$1" update-ref refs/remotes/origin/main HEAD
  }
  run_tag() { # run_tag SCRIPT DIR TAG : $rc, $gho (GITHUB_OUTPUT text), $tagout
    : >"$tmp/gho"
    rc=0
    (cd "$2" && GITHUB_REF_NAME="$3" GITHUB_OUTPUT="$tmp/gho" bash "$1") >"$tmp/tagout" 2>&1 || rc=$?
    gho=$(cat "$tmp/gho")
    tagout=$(cat "$tmp/tagout")
  }
  tag_cases() { # tag_cases SCRIPT LABEL : prints nothing, sets $tagfail to the number of misbehaving cases
    local s=$1 l=$2 r
    tagfail=0
    r="$tmp/tr$RANDOM"
    mk_tagrepo "$r" 0.8.36
    git -C "$r" tag v0.8.36
    git -C "$r" tag v0.8.37
    git -C "$r" tag v0.8.36-rc1
    run_tag "$s" "$r" v0.8.36
    if [ "$rc" = 0 ] && [ "$gho" = "version=0.8.36" ]; then ok "$l: tag equal to the agent version on main passes and publishes the version"; else bad "$l: matching tag (exit $rc, output '$gho')"; tagfail=$((tagfail + 1)); fi
    run_tag "$s" "$r" v0.8.37
    if [ "$rc" != 0 ] && [ -z "$gho" ]; then ok "$l: tag v0.8.37 against agent version 0.8.36 is refused"; else bad "$l: version mismatch NOT refused (exit $rc)"; tagfail=$((tagfail + 1)); fi
    run_tag "$s" "$r" v0.8.36-rc1
    if [ "$rc" != 0 ]; then ok "$l: a non-numeric tag is refused"; else bad "$l: v0.8.36-rc1 accepted"; tagfail=$((tagfail + 1)); fi
    git -C "$r" checkout -q -b side
    printf '[package]\nversion = "0.8.40"\n' >"$r/agent/Cargo.toml"
    gitq "$r" commit -q -am side
    git -C "$r" tag v0.8.40
    run_tag "$s" "$r" v0.8.40
    if [ "$rc" != 0 ] && grep -q 'not on main' <<<"$tagout"; then ok "$l: a tag on a commit that is not on main is refused"; else bad "$l: tag outside main (exit $rc)"; tagfail=$((tagfail + 1)); fi
  }
  if [ -s "$tmp/check-tag.sh" ]; then
    tag_cases "$tmp/check-tag.sh" "check-tag"
    sed 's/^if \[ "${GITHUB_REF_NAME#v}" != "$cargo_version" \]; then$/if false; then/' "$tmp/check-tag.sh" >"$tmp/check-tag-mut.sh"
    if cmp -s "$tmp/check-tag.sh" "$tmp/check-tag-mut.sh"; then
      bad "mutation of check-tag changed nothing"
    else
      mutant tag_cases "$tmp/check-tag-mut.sh" "mutant without the version comparison"
      if [ "$tagfail" -ge 1 ]; then ok "the harness notices a check-tag without the version comparison"; else bad "the harness did NOT notice a check-tag without the version comparison"; fi
    fi
  fi

  # -- release-gate: default branch and a successful CI run, asked of the API ----------------------------
  cat >"$tmp/bin/gh" <<'GH'
#!/usr/bin/env bash
# fake gh: answers the calls the workflows make, from the environment of the test
[ -z "${FAKE_FAIL:-}" ] || exit 1
case "$*" in
  *"--jq .default_branch"*) echo "${FAKE_DEFAULT:-main}" ;;
  *"compare/"*) echo "${FAKE_COMPARE:-behind}" ;;
  *"actions/workflows/ci.yml/runs"*) cat "$FAKE_RUNS" ;;
  *"/commits/"*) all="$*"; sha="${all##*/commits/}"; sha="${sha%% *}"; f="${FAKE_ROWS:-/nonexistent}/$sha"; [ -f "$f" ] || exit 1; cat "$f" ;;
  *) echo "fake gh: unexpected call: $*" >&2; exit 9 ;;
esac
GH
  chmod +x "$tmp/bin/gh"
  extract "$wf/release.yml" release-gate "Default branch contains" "$tmp/gate.sh" || { bad "could not extract the release-gate script"; }
  run_gate() { # run_gate SCRIPT COMPARE RUNS-JSON [FAIL] : $rc
    printf '%s' "$3" >"$tmp/runs.json"
    rc=0
    PATH="$tmp/bin:$PATH" GH_TOKEN=x REPO=o/r SHA=0123abc FAKE_COMPARE="$2" FAKE_RUNS="$tmp/runs.json" FAKE_FAIL="${4:-}" bash "$1" >"$tmp/gateout" 2>&1 || rc=$?
  }
  gate_cases() { # gate_cases SCRIPT LABEL : $gatefail
    local s=$1 l=$2 okrun='{"workflow_runs":[{"conclusion":"success","head_branch":"main","event":"push"}]}'
    gatefail=0
    run_gate "$s" behind "$okrun"
    if [ "$rc" = 0 ]; then ok "$l: commit on main with a successful CI run passes"; else bad "$l: good case refused (exit $rc)"; gatefail=$((gatefail + 1)); fi
    run_gate "$s" identical '{"workflow_runs":[{"conclusion":"success","head_branch":"main","event":"workflow_dispatch"}]}'
    if [ "$rc" = 0 ]; then ok "$l: the tip of main with a manual successful run passes"; else bad "$l: tip case refused (exit $rc)"; gatefail=$((gatefail + 1)); fi
    run_gate "$s" diverged "$okrun"
    if [ "$rc" != 0 ]; then ok "$l: a commit that diverged from main is refused"; else bad "$l: diverged commit accepted"; gatefail=$((gatefail + 1)); fi
    run_gate "$s" ahead "$okrun"
    if [ "$rc" != 0 ]; then ok "$l: a commit ahead of main (never merged) is refused"; else bad "$l: commit ahead of main accepted"; gatefail=$((gatefail + 1)); fi
    run_gate "$s" behind '{"workflow_runs":[]}'
    if [ "$rc" != 0 ]; then ok "$l: no CI run for the commit is refused"; else bad "$l: no CI run accepted"; gatefail=$((gatefail + 1)); fi
    run_gate "$s" behind '{"workflow_runs":[{"conclusion":"failure","head_branch":"main","event":"push"},{"conclusion":"cancelled","head_branch":"main","event":"push"}]}'
    if [ "$rc" != 0 ]; then ok "$l: failed and cancelled CI runs are refused"; else bad "$l: failed CI run accepted"; gatefail=$((gatefail + 1)); fi
    run_gate "$s" behind '{"workflow_runs":[{"conclusion":"success","head_branch":"main","event":"pull_request"}]}'
    if [ "$rc" != 0 ]; then ok "$l: a pull-request run does not count as CI on main"; else bad "$l: pull-request run accepted"; gatefail=$((gatefail + 1)); fi
    run_gate "$s" behind '{"workflow_runs":[{"conclusion":"success","head_branch":"feature","event":"push"}]}'
    if [ "$rc" != 0 ]; then ok "$l: a successful run on another branch does not count"; else bad "$l: run on another branch accepted"; gatefail=$((gatefail + 1)); fi
    run_gate "$s" behind "$okrun" fail
    if [ "$rc" != 0 ]; then ok "$l: an API error stops the release (fail closed)"; else bad "$l: API error accepted"; gatefail=$((gatefail + 1)); fi
  }
  if [ -s "$tmp/gate.sh" ]; then
    gate_cases "$tmp/gate.sh" "release-gate"
    sed 's/identical | behind) ;;/*) ;;/' "$tmp/gate.sh" >"$tmp/gate-mut.sh"
    if cmp -s "$tmp/gate.sh" "$tmp/gate-mut.sh"; then bad "mutation of release-gate changed nothing"; else
      mutant gate_cases "$tmp/gate-mut.sh" "mutant that ignores the compare status"
      if [ "$gatefail" -ge 1 ]; then ok "the harness notices a gate that ignores the default branch"; else bad "the harness did NOT notice a gate that ignores the default branch"; fi
    fi
    sed 's/ and .event != "pull_request"//' "$tmp/gate.sh" >"$tmp/gate-mut2.sh"
    if cmp -s "$tmp/gate.sh" "$tmp/gate-mut2.sh"; then bad "second mutation of release-gate changed nothing"; else
      mutant gate_cases "$tmp/gate-mut2.sh" "mutant that counts pull-request runs"
      if [ "$gatefail" -ge 1 ]; then ok "the harness notices a gate that counts a pull-request run"; else bad "the harness did NOT notice a gate that counts a pull-request run"; fi
    fi
  fi

  # -- dco: the Dependabot exemption needs GitHub's verification, not an e-mail address -------------------
  extract "$wf/ci.yml" dco "Every non-merge commit" "$tmp/dco.sh" || { bad "could not extract the dco script"; }
  run_dco() { # run_dco SCRIPT MESSAGE AUTHOR-EMAIL ROW : $rc (ROW empty: the API has no answer)
    local r="$tmp/dr$RANDOM" base head
    mkdir -p "$r"
    git -C "$r" init -q
    printf 'x\n' >"$r/f"
    gitq "$r" add -A
    gitq "$r" commit -q -m base
    base=$(git -C "$r" rev-parse HEAD)
    printf 'y\n' >"$r/f"
    gitq "$r" add -A
    gitq "$r" commit -q -m "$2" --author "Someone <$3>"
    head=$(git -C "$r" rev-parse HEAD)
    find "$tmp/rows" -type f -delete
    if [ -n "$4" ]; then printf '%b' "$4" >"$tmp/rows/$head"; fi
    rc=0
    (cd "$r" && PATH="$tmp/bin:$PATH" GH_TOKEN=x REPO=o/r BASE_SHA="$base" HEAD_SHA="$head" FAKE_ROWS="$tmp/rows" bash "$1") >"$tmp/dcoout" 2>&1 || rc=$?
  }
  dco_cases() { # dco_cases SCRIPT LABEL : $dcofail
    local s=$1 l=$2 spoof='49699333+dependabot[bot]@users.noreply.github.com'
    dcofail=0
    run_dco "$s" $'fix\n\nSigned-off-by: Some One <one@example.com>' one@example.com ''
    if [ "$rc" = 0 ]; then ok "$l: a signed-off commit passes without asking the API"; else bad "$l: signed-off commit refused (exit $rc)"; dcofail=$((dcofail + 1)); fi
    run_dco "$s" 'no sign-off' one@example.com ''
    if [ "$rc" != 0 ]; then ok "$l: an unsigned commit is refused"; else bad "$l: unsigned commit accepted"; dcofail=$((dcofail + 1)); fi
    run_dco "$s" 'no sign-off' "$spoof" 'octocat\ttrue\tvalid\n'
    if [ "$rc" != 0 ]; then ok "$l: a commit written with Dependabot's e-mail but another committer is refused (spoof)"; else bad "$l: spoofed Dependabot e-mail accepted"; dcofail=$((dcofail + 1)); fi
    run_dco "$s" 'no sign-off' "$spoof" ''
    if [ "$rc" != 0 ]; then ok "$l: the Dependabot e-mail with no answer from the API is refused (fail closed)"; else bad "$l: Dependabot e-mail without API answer accepted"; dcofail=$((dcofail + 1)); fi
    run_dco "$s" 'bump' one@example.com 'dependabot[bot]\tfalse\tunsigned\n'
    if [ "$rc" != 0 ]; then ok "$l: a Dependabot commit that GitHub does not verify is refused"; else bad "$l: unverified Dependabot commit accepted"; dcofail=$((dcofail + 1)); fi
    run_dco "$s" 'bump' one@example.com 'dependabot[bot]\ttrue\tvalid\n'
    if [ "$rc" = 0 ]; then ok "$l: a commit committed by dependabot[bot] and verified by GitHub is exempt"; else bad "$l: genuine Dependabot commit refused (exit $rc)"; dcofail=$((dcofail + 1)); fi
  }
  if [ -s "$tmp/dco.sh" ]; then
    dco_cases "$tmp/dco.sh" "dco"
    fresh
    sed -i 's/^          for c in \$(git rev-list.*; do$/&\n            if [ "$(git show -s --format=%ae "$c")" = "49699333+dependabot[bot]@users.noreply.github.com" ]; then continue; fi/' "$case/ci.yml"
    if extract "$case/ci.yml" dco "Every non-merge commit" "$tmp/dco-mut.sh"; then
      mutant dco_cases "$tmp/dco-mut.sh" "mutant with the e-mail exemption"
      if [ "$dcofail" -ge 1 ]; then ok "the harness notices the spoofable e-mail exemption"; else bad "the harness did NOT notice the spoofable e-mail exemption"; fi
    else
      bad "could not extract the mutated dco script"
    fi
  fi

  # -- xsfx-pack.sh: no silent unpacked binary, no unverified packer ---------------------------------------
  pack="$here/xsfx-pack.sh"
  if [ -f "$pack" ]; then
    mkdir -p "$tmp/xs/src"
    printf '#!/usr/bin/env bash\n# fake packer: xsfx IN OUT --target T\nprintf "PACKED\\n" >"$2"\ncat "$1" >>"$2"\n: >"$MARK"\n' >"$tmp/xs/src/xsfx-x86_64-unknown-linux-musl"
    chmod +x "$tmp/xs/src/xsfx-x86_64-unknown-linux-musl"
    tar czf "$tmp/xs/xsfx.tar.gz" -C "$tmp/xs/src" xsfx-x86_64-unknown-linux-musl
    pin=$(sha256sum "$tmp/xs/xsfx.tar.gz" | cut -d' ' -f1)
    cat >"$tmp/bin/gh" <<'GH'
#!/usr/bin/env bash
# fake gh for xsfx-pack.sh: `gh release download TAG --repo R --pattern P --output FILE`
[ -z "${FAKE_FAIL:-}" ] || exit 1
out=""
while [ $# -gt 0 ]; do [ "$1" = --output ] && out=$2; shift; done
cp "$FAKE_TARBALL" "$out"
GH
    chmod +x "$tmp/bin/gh"
    run_pack() { # run_pack PIN [REPO] : $rc ; the asset starts as "BINARY"
      printf 'BINARY\n' >"$tmp/xs/asset"
      rm -f "$tmp/xs/mark"
      rc=0
      (cd "$tmp/xs" && PATH="$tmp/bin:$PATH" GH_TOKEN=x XSFX_REPO="${2-o/xsfx}" XSFX_VERSION=v0.2.0 XSFX_SHA256="$1" FAKE_TARBALL="$tmp/xs/xsfx.tar.gz" MARK="$tmp/xs/mark" bash "$pack" asset x86_64-unknown-linux-musl) >"$tmp/packout" 2>&1 || rc=$?
    }
    run_pack ""
    if [ "$rc" = 1 ] && [ "$(cat "$tmp/xs/asset")" = BINARY ] && [ ! -e "$tmp/xs/mark" ] && grep -q 'not pinned' "$tmp/packout"; then ok "xsfx-pack: no pin -> exit 1, the binary untouched, the packer never ran (fails closed)"; else bad "xsfx-pack without a pin (exit $rc)"; fi
    run_pack "$(printf '%064d' 0)"
    if [ "$rc" = 1 ] && [ "$(cat "$tmp/xs/asset")" = BINARY ] && [ ! -e "$tmp/xs/mark" ]; then ok "xsfx-pack: a wrong sha256 -> exit 1, the packer never ran"; else bad "xsfx-pack with a wrong pin (exit $rc)"; fi
    run_pack "NOT-A-HASH"
    if [ "$rc" = 1 ] && [ ! -e "$tmp/xs/mark" ]; then ok "xsfx-pack: a malformed pin -> exit 1"; else bad "xsfx-pack with a malformed pin (exit $rc)"; fi
    run_pack "$pin" ""
    if [ "$rc" = 1 ] && [ ! -e "$tmp/xs/mark" ]; then ok "xsfx-pack: no packer repository -> exit 1"; else bad "xsfx-pack without a repository (exit $rc)"; fi
    run_pack "$pin"
    if [ "$rc" = 0 ] && [ "$(head -n 1 "$tmp/xs/asset")" = PACKED ] && [ -e "$tmp/xs/mark" ]; then ok "xsfx-pack: the right sha256 -> the binary is packed"; else bad "xsfx-pack with the right pin (exit $rc)"; cat "$tmp/packout"; fi
    if bash -n "$pack"; then ok "bash -n xsfx-pack.sh"; else bad "bash -n xsfx-pack.sh"; fi
  else
    bad "xsfx-pack.sh is missing"
  fi
fi

printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" = 0 ]
