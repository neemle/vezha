#!/usr/bin/env bash
# Independent QA self-test of the public-repository content wave (VEZHA-59 M6 QA): the draft workflows, the overlay
# templates, the DCO text and the csharp_namespace removal. Offline, reads the repository only (no network, no export run).
#
#   test-public-content-qa.sh
#
# ok = must hold today (a regression is red, exit 1); GAP = a defect QA found and reported, not fixed here: the case states
# the behaviour that SHOULD hold; it is counted, not failed, until closed ("ok (gap closed)"); QA_STRICT=1 fails on a gap.
# Needs bash, grep, sed, awk, find.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail
export LC_ALL=C
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
wf="$root/ci/public-export/workflows"
rf="$root/ci/public-export/repo-files"

pass=0; fail=0; gaps=0
ok() { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; }
gap() {
  if [ "$2" = 0 ]; then pass=$((pass + 1)); printf '  ok    %s (gap closed)\n' "$1"
  else gaps=$((gaps + 1)); printf '  GAP   %s\n' "$1"; [ "${QA_STRICT:-0}" != 1 ] || fail=$((fail + 1)); fi
}
want() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

printf '[1] secrets and permissions of the public workflows\n'
# every ${{ secrets.X }} / ${{ vars.X }} reference of the drafts, except the default token
refs=$(grep -hoE '\$\{\{[^}]*(secrets|vars)\.[A-Za-z0-9_]+[^}]*\}\}' "$wf"/*.yml | grep -v 'secrets.GITHUB_TOKEN' || true)
want "the public workflow drafts reference no secret and no variable other than the default token" '[ -z "$refs" ]'
want "no signing secret, signing environment or signing job is named in ci/public-export (workflows or overlay files)" '! grep -rqiE "UPDATE_SIGNING_KEY|release-signing|^  sign[a-z-]*:|SIGNING_KEY|PRIVATE_KEY" "$root/ci/public-export" --include="*.yml" --include="*.md" --include="*.txt" --include="DCO"'
want "release.yml has no pull_request_target and no workflow_dispatch trigger (comments aside)" '! grep -v "^[[:space:]]*#" "$wf/release.yml" | grep -qE "^[[:space:]]*(pull_request_target|workflow_dispatch):"'
want "ci.yml has no pull_request_target trigger (comments aside)" '! grep -v "^[[:space:]]*#" "$wf/ci.yml" | grep -qE "^[[:space:]]*pull_request_target:"'
for f in "$wf"/*.yml; do
  b=$(basename "$f")
  unpinned=$(grep -E '^[[:space:]]*-?[[:space:]]*uses:' "$f" | grep -vE 'uses:[[:space:]]+[^@[:space:]]+@[0-9a-f]{40}([[:space:]]|$)' | grep -v 'uses: \./' || true)
  want "$b: every third-party action is pinned by a 40-hex commit SHA" '[ -z "$unpinned" ]'
  want "$b: a top-level permissions block exists and it is contents: read only" 'awk "/^permissions:/{p=1;next} p&&/^[^ #]/{exit} p&&/^  [a-z-]+:/{print}" "$f" | sort -u | grep -qx "  contents: read" && [ "$(awk "/^permissions:/{p=1;next} p&&/^[^ #]/{exit} p&&/^  [a-z-]+:/{print}" "$f" | wc -l)" = 1 ]'
  want "$b: persist-credentials is false on every checkout" '[ "$(grep -c "actions/checkout@" "$f")" = "$(grep -c "persist-credentials: false" "$f")" ]'
done
# the ONLY job with a write permission in release.yml is publish, and it sits behind the environment
writers=$(awk '/^  [a-z][a-z0-9-]*:[[:space:]]*$/{job=$1} /^    permissions:/{inp=1;next} inp&&/^      [a-z-]+: write/{print job" "$1} inp&&!/^      /{inp=0}' "$wf/release.yml" | sort -u)
want "release.yml: the only job-level write permission is contents: write of the publish job" '[ "$writers" = "publish: contents:" ]'
want "release.yml: the publish job sits behind the protected environment release" 'awk "/^  publish:/{p=1} p&&/environment: release/{f=1} END{exit !f}" "$wf/release.yml"'
want "release.yml: the publish job uploads no .sig file (the owner adds them by hand after signing offline)" '! awk "/^  publish:/{p=1} p" "$wf/release.yml" | grep -E "^[[:space:]]+bundle/.*\.sig" '
want "release.yml: publish stays a draft" 'awk "/^  publish:/{p=1} p&&/draft: true/{f=1} END{exit !f}" "$wf/release.yml"'
want "release.yml: the UNSIGNED-RELEASE marker is present (validator rule W18)" 'grep -q "^# UNSIGNED-RELEASE:" "$wf/release.yml"'
want "release.yml documents the manual signing step" 'grep -q "MANUAL SIGNING STEP" "$wf/release.yml"'

printf '[2] templates and overlay texts\n'
for f in "$rf/PULL_REQUEST_TEMPLATE.md" "$rf/ISSUE_TEMPLATE/bug_report.yml" "$rf/ISSUE_TEMPLATE/feature_request.yml" "$rf/ISSUE_TEMPLATE/config.yml" "$rf/DCO" "$rf/CONTRIBUTING.md"; do
  b=${f#"$rf"/}
  want "$b: no tracker id, tracker name, internal host or employee name" '! grep -qiE "VEZHA-[0-9]|TASK-[0-9]|BUG-[0-9]|leasevibe|umber\.tech|ratushnyi|pavel" "$f"'
  want "$b: no e-mail address other than the example.com placeholder" '[ -z "$(grep -oE "[A-Za-z0-9._-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}" "$f" | grep -v "@example\." | head -n 1)" ]'
  want "$b: no http(s) link other than developercertificate.org" '[ -z "$(grep -oE "https?://[^ )>\"]+" "$f" | grep -v "developercertificate.org" | head -n 1)" ]'
done
want "config.yml turns blank issues off" 'grep -qx "blank_issues_enabled: false" "$rf/ISSUE_TEMPLATE/config.yml"'
want "the PR template offers NONE, ADDITIVE and BREAKING (consumer impact)" 'grep -q "NONE" "$rf/PULL_REQUEST_TEMPLATE.md" && grep -q "ADDITIVE" "$rf/PULL_REQUEST_TEMPLATE.md" && grep -q "BREAKING" "$rf/PULL_REQUEST_TEMPLATE.md"'
want "every overlay.txt source exists" '[ -z "$(awk "!/^#/&&NF{print \$1}" "$root/ci/public-export/overlay.txt" | while read -r s; do [ -e "$root/$s" ] || echo "$s"; done)" ]'
want "the bug form has unique element ids and a required version field" '[ "$(grep -E "^    id: " "$rf/ISSUE_TEMPLATE/bug_report.yml" | sort | uniq -d | wc -l)" = 0 ] && grep -q "id: version" "$rf/ISSUE_TEMPLATE/bug_report.yml"'
want "the dropdown options that read as booleans are quoted (an unquoted No is the YAML boolean false)" '! grep -qE "^        - (No|Yes|On|Off|Null)[[:space:]]*$" "$rf/ISSUE_TEMPLATE/feature_request.yml"'

printf '[3] DCO text\n'
dco="$rf/DCO"
want "DCO: version 1.1 header, the 2004, 2006 Linux Foundation copyright line and the four clauses (a) to (d)" 'grep -q "^Version 1.1" "$dco" && grep -q "Copyright (C) 2004, 2006 The Linux Foundation and its contributors." "$dco" && for c in "(a) The contribution was created" "(b) The contribution is based upon previous work" "(c) The contribution was provided directly" "(d) I understand and agree"; do grep -qF "$c" "$dco" || exit 1; done'
norm=$(tr '\n' ' ' <"$dco" | tr -s ' ')
want "DCO clause (a) is the canonical text ('under the open source license indicated in the file')" 'grep -qF "right to submit it under the open source license indicated in the file; or" <<<"$norm"'
want "DCO clause (d) is the canonical text" 'grep -qF "is maintained indefinitely and may be redistributed consistent with this project or the open source license(s) involved." <<<"$norm"'
want "DCO clause (b) is the canonical text ('under the same open source license (unless I am permitted to submit under a different license)'; fixed in the QA-fix batch, finding N2)" 'grep -qF "under the same open source license (unless I am permitted to submit under a different license), as indicated in the file; or" <<<"$norm"'
# the canonical text of DCO 1.1 (developercertificate.org), embedded: the file must be byte for byte this text (no network)
dco_canonical() {
  cat <<'DCOEOF'
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
DCOEOF
}
dsha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum | cut -c1-64; else shasum -a 256 | cut -c1-64; fi; }
want "DCO is byte for byte the canonical Developer Certificate of Origin 1.1 (sha256 of the file equals the sha256 of the embedded canonical text)" '[ "$(dsha <"$dco")" = "$(dco_canonical | dsha)" ]'
want "the sha256 comparison is not vacuous: a one-word change of the canonical text gives another hash" '[ "$(dco_canonical | sed "s/same open source license/same license/" | dsha)" != "$(dco_canonical | dsha)" ]'

printf '[4] csharp_namespace and the proto tree\n'
want "no csharp_namespace option remains in proto/" '! grep -rq "csharp_namespace" "$root/proto"'
want "no remaining option of any kind at file level in proto/ (a file-level options block would change the descriptor)" '! grep -rqE "^option " "$root/proto"'
want "nothing outside the scrub tooling and the test notes reads Vezha.Proto (no consumer of the removed option)" '[ -z "$(grep -rl "Vezha\.Proto" "$root" --include="*.rs" --include="*.ts" --include="*.cs" --include="*.csproj" --include="*.toml" --include="*.json" --include="*.yml" --include="Dockerfile*" 2>/dev/null | grep -v -E "/(node_modules|target|\.claude)/" | head -n 1)" ]'

printf '\n%s ok, %s failed, %s open gaps (QA_STRICT=1 turns gaps into failures)\n' "$pass" "$fail" "$gaps"
[ "$fail" = 0 ]
