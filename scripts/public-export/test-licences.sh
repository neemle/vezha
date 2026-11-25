#!/usr/bin/env bash
# Self-test of the licence tooling (public export, licence tooling): feeds canned `cargo metadata` documents
# with planted licence problems to licence_report.py under the REAL policy
# (ci/public-export/licence-policy.toml) and checks every verdict and exit code. No cargo, no
# network, no registry.
#
#   test-licences.sh
#
# Needs bash and python3 >= 3.11 (tomllib); without it the test prints SKIP and exits 0 (run it in
# the vezha165-live:1 container). Scratch files live under mktemp and are removed on exit.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
policy="$root/ci/public-export/licence-policy.toml"
report="$here/licence_report.py"

if ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import tomllib' >/dev/null 2>&1; then
  echo "SKIP: python3 >= 3.11 is not available here (run in the vezha165-live:1 container)"
  exit 0
fi
python3 -I -B -c 'import ast, sys; ast.parse(open(sys.argv[1], encoding="utf-8").read())' "$report" ||
  { echo "licence_report.py does not parse" >&2; exit 1; }

tmp=$(mktemp -d)
trap "rm -rf '$tmp'" EXIT

pass=0
fail=0
ok() { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; }

# meta FILE "name|version|license-or-NONE|kind" ... : a metadata document with one workspace member
# (`ws`) that depends on every entry; kind = normal | build | dev | via (normal dep of a build-only crate)
meta() {
  local f=$1 pk="" nd="" ws_deps="" e name ver lic kind
  shift
  for e in "$@"; do
    IFS='|' read -r name ver lic kind <<<"$e"
    local licjson='"license":null'
    [ "$lic" = NONE ] || licjson="\"license\":\"$lic\""
    pk+="{\"name\":\"$name\",\"version\":\"$ver\",\"id\":\"$name $ver\",\"source\":\"registry+x\",$licjson,\"license_file\":null,\"repository\":\"https://example.com/$name\"},"
    case "$kind" in
      normal) ws_deps+="{\"pkg\":\"$name $ver\",\"dep_kinds\":[{\"kind\":null,\"target\":null}]}," ;;
      build) ws_deps+="{\"pkg\":\"$name $ver\",\"dep_kinds\":[{\"kind\":\"build\",\"target\":null}]}," ;;
      dev) ws_deps+="{\"pkg\":\"$name $ver\",\"dep_kinds\":[{\"kind\":\"dev\",\"target\":null}]}," ;;
    esac
    nd+="{\"id\":\"$name $ver\",\"deps\":[]},"
  done
  printf '{"packages":[%s{"name":"ws","version":"0.0.0","id":"ws 0.0.0","source":null,"license":"Apache-2.0","license_file":null,"repository":null}],' "$pk" >"$f"
  printf '"workspace_members":["ws 0.0.0"],"resolve":{"nodes":[%s{"id":"ws 0.0.0","deps":[%s]}]}}\n' "$nd" "${ws_deps%,}" >>"$f"
}

run() { # run NAME POLICY META [args] -> sets rc and out
  local pol=$2 m=$3
  shift 3
  rc=0
  out=$(python3 "$report" --policy "$pol" --metadata "$m" "$@" 2>&1) || rc=$?
}
expect_row() { # expect_row CRATE VERDICT
  if printf '%s\n' "$out" | grep -E "^$1 +[^ ]+ +(normal|build|dev) " | grep -qE " $2( |\$)"; then ok "$1 -> $2"; else bad "$1 should be $2"; printf '%s\n' "$out" | grep -E "^$1 " || true; fi
}
expect_rc() { if [ "$rc" = "$2" ]; then ok "$1 (exit $2)"; else bad "$1 (exit $rc, want $2)"; fi; }

printf '[licences] allowed licences pass\n'
meta "$tmp/m1.json" 'a-mit|1.0.0|MIT|normal' 'b-apache|1.0.0|Apache-2.0|normal' 'c-bsd3|1.0.0|BSD-3-Clause|normal' \
  'd-isc|1.0.0|ISC|normal' 'e-zlib|1.0.0|Zlib|normal' 'f-uni|1.0.0|Unicode-3.0|normal' 'g-legacy|1.0.0|MIT/Apache-2.0|normal' \
  'h-llvm|1.0.0|Apache-2.0 WITH LLVM-exception|normal' 'i-cc0|1.0.0|CC0-1.0|normal' 'j-par|1.0.0|(MIT OR Apache-2.0) AND Unicode-3.0|normal' \
  'k-dfs|1.0.0|Unicode-DFS-2016|normal' 'l-bsd2|1.0.0|BSD-2-Clause|normal'
run t1 "$policy" "$tmp/m1.json" --all
expect_rc "all-permissive graph passes" 0
for c in a-mit b-apache c-bsd3 d-isc e-zlib f-uni g-legacy h-llvm i-cc0 j-par k-dfs l-bsd2; do expect_row "$c" ALLOW; done

printf '[licences] planted copyleft, unknown and unparseable licences block\n'
for c in 'c-gpl|GPL-3.0-only' 'c-gpl2|GPL-2.0-or-later' 'c-gplplus|GPL-2.0+' 'd-lgpl|LGPL-2.1-only' 'e-agpl|AGPL-3.0-only' \
  'h-sspl|SSPL-1.0' 'i-busl|BUSL-1.1' 'o-and|MIT AND GPL-2.0-only' 'p-nc|CC-BY-NC-4.0'; do
  meta "$tmp/m2.json" 'good|1.0.0|MIT|normal' "${c%%|*}|1.0.0|${c#*|}|normal"
  run t2 "$policy" "$tmp/m2.json" --all
  expect_row "${c%%|*}" DENY
  expect_rc "${c#*|} blocks" 1
done
meta "$tmp/m3.json" 'f-none|1.0.0|NONE|normal'
run t3 "$policy" "$tmp/m3.json" --all
expect_row f-none UNKNOWN
expect_rc "a crate with no licence field blocks" 1
meta "$tmp/m4.json" 'g-prop|1.0.0|Proprietary-Thing|normal'
run t4 "$policy" "$tmp/m4.json" --all
expect_row g-prop UNKNOWN
expect_rc "an unlisted licence id blocks" 1
meta "$tmp/m5.json" 'q-bad|1.0.0|MIT OR (|normal'
run t5 "$policy" "$tmp/m5.json" --all
expect_row q-bad UNKNOWN
expect_rc "an unparseable expression blocks" 1

printf '[licences] OR picks the permissive branch, MPL carries its duty\n'
meta "$tmp/m6.json" 'b-dual|1.0.0|MIT OR Apache-2.0 OR LGPL-2.1-or-later|normal' 'm-mpl|1.0.0|MPL-2.0|normal' 'n-lgplor|1.0.0|LGPL-3.0-only OR GPL-3.0-only|normal'
run t6 "$policy" "$tmp/m6.json" --all
expect_row b-dual ALLOW
expect_row m-mpl OBLIGATION
expect_row n-lgplor DENY
expect_rc "a graph with an LGPL-only crate blocks" 1
if printf '%s\n' "$out" | grep -E '^b-dual ' | grep -q 'choose MIT'; then ok "b-dual resolves to MIT and says the LGPL branch is not taken"; else bad "b-dual choice note"; fi

printf '[licences] exceptions: scoped to one crate and one version\n'
meta "$tmp/m7.json" 'webpki-roots|1.0.12|CDLA-Permissive-2.0|normal'
run t7 "$policy" "$tmp/m7.json" --all
expect_row webpki-roots EXCEPTION
expect_rc "the reviewed CDLA crate passes through its exception" 0
meta "$tmp/m8.json" 'webpki-roots|1.0.13|CDLA-Permissive-2.0|normal'
run t8 "$policy" "$tmp/m8.json" --all
expect_row webpki-roots UNKNOWN
expect_rc "a new version of the excepted crate is reviewed again (blocks)" 1
meta "$tmp/m9.json" 'other-cdla|1.0.0|CDLA-Permissive-2.0|normal'
run t9 "$policy" "$tmp/m9.json" --all
expect_row other-cdla UNKNOWN
expect_rc "the same licence on another crate blocks (exceptions are per crate)" 1
if grep -q 'stale exception' <<<"$out"; then ok "exceptions that match nothing are reported as stale"; else bad "stale exceptions are not reported"; fi
run t9s "$policy" "$tmp/m1.json" --strict
expect_rc "--strict fails on stale exceptions" 1

printf '[licences] build-only and dev-only crates\n'
meta "$tmp/m10.json" 'bld-tool|1.0.0|GPL-3.0-only|build' 'a-mit|1.0.0|MIT|normal'
run t10 "$policy" "$tmp/m10.json" --all
expect_row bld-tool DENY
if printf '%s\n' "$out" | grep -E '^bld-tool ' | grep -q ' build '; then ok "bld-tool is classed build"; else bad "bld-tool class"; fi
expect_rc "a copyleft build dependency blocks" 1
meta "$tmp/m11.json" 'dev-only|1.0.0|GPL-3.0-only|dev' 'a-mit|1.0.0|MIT|normal'
run t11 "$policy" "$tmp/m11.json" --all
expect_row dev-only DENY
if printf '%s\n' "$out" | grep -E '^dev-only ' | grep -q ' dev '; then ok "dev-only is classed dev"; else bad "dev-only class"; fi
expect_rc "a copyleft dev-only crate is reported but does not block" 0
run t11s "$policy" "$tmp/m11.json" --strict
expect_rc "--strict makes the dev-only crate block" 1

printf '[licences] policy weakened by mistake is caught by the same fixtures\n'
sed -e 's/^    "GPL\*",$//' "$policy" >"$tmp/weak.toml"
meta "$tmp/m12.json" 'c-gpl|1.0.0|GPL-3.0-only|normal'
run t12 "$tmp/weak.toml" "$tmp/m12.json" --all
# without the deny glob the id is merely unlisted: still blocked (UNKNOWN), never allowed
expect_row c-gpl UNKNOWN
expect_rc "dropping GPL from the deny list still blocks it (not on the allow list)" 1

# the deny list wins over the allow list: a GPL id added to `allow` by mistake is still refused
sed -e 's/^    "ISC",$/    "ISC", "GPL-3.0-only",/' "$policy" >"$tmp/both.toml"
grep -q '"GPL-3.0-only"' "$tmp/both.toml" || { bad "fixture policy was not built"; }
run t12b "$tmp/both.toml" "$tmp/m12.json" --all
expect_row c-gpl DENY
expect_rc "a deny-listed licence that is also allow-listed is still refused" 1

printf '[licences] outputs: TSV and NOTICE skeleton\n'
run t13 "$policy" "$tmp/m6.json" --tsv "$tmp/out.tsv" --notice "$tmp/NOTICE" --manifest agent/Cargo.toml
if [ -s "$tmp/out.tsv" ] && grep -q '^m-mpl'"$(printf '\t')" "$tmp/out.tsv"; then ok "TSV has one row per crate"; else bad "TSV"; fi
if grep -q 'Components with a licence duty' "$tmp/NOTICE" && grep -q 'm-mpl 1.0.0' "$tmp/NOTICE" && grep -q '^\[MIT\]' "$tmp/NOTICE"; then ok "NOTICE lists the duty section and the crates by licence"; else bad "NOTICE skeleton"; fi
if grep -q 'COPYRIGHT HOLDER' "$tmp/NOTICE"; then ok "NOTICE leaves the copyright holder for the owner"; else bad "NOTICE copyright placeholder"; fi
printf '{"nothing":1}' >"$tmp/notmeta.json"
run t14 "$policy" "$tmp/notmeta.json"
expect_rc "input that is not cargo metadata exits 2" 2
run t15 "$tmp/does-not-exist.toml" "$tmp/m1.json"
expect_rc "a missing policy exits 2" 2

printf '[licences] wrapper (offline, saved metadata)\n'
rc=0
bash "$here/licences.sh" --metadata "$tmp/m1.json" --policy "$policy" --out-dir "$tmp/wrap" >"$tmp/wrap.out" 2>&1 || rc=$?
if [ "$rc" = 0 ] && [ -s "$tmp/wrap/NOTICE" ] && [ -s "$tmp/wrap/licences.tsv" ] && grep -q '^RESULT: PASS' "$tmp/wrap.out"; then ok "licences.sh --metadata passes and writes the outputs"; else bad "licences.sh --metadata (exit $rc)"; fi
rc=0
bash "$here/licences.sh" --metadata "$tmp/m2.json" --policy "$policy" >"$tmp/wrap2.out" 2>&1 || rc=$?
if [ "$rc" = 1 ]; then ok "licences.sh exits 1 on a denied licence"; else bad "licences.sh on a denied licence (exit $rc)"; fi

printf '[licences] QA run 8: survivors of the first mutation round\n'
# the wrapper forwards --strict (a dev-only copyleft crate fails only with it)
rc=0
bash "$here/licences.sh" --metadata "$tmp/m11.json" --policy "$policy" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 0 ]; then ok "licences.sh: a dev-only copyleft crate does not block"; else bad "licences.sh dev-only (exit $rc)"; fi
rc=0
bash "$here/licences.sh" --metadata "$tmp/m11.json" --policy "$policy" --strict >/dev/null 2>&1 || rc=$?
if [ "$rc" = 1 ]; then ok "licences.sh --strict is forwarded (dev-only copyleft blocks)"; else bad "licences.sh --strict not forwarded (exit $rc)"; fi
# an exception entry must carry a reason (the policy is refused otherwise)
printf '[policy]\nallow = ["MIT"]\ndeny = []\nunknown = "deny"\n\n[[exceptions]]\ncrate = "a-mit"\nversion = "1.0.0"\n' >"$tmp/noreason.toml"
run t16 "$tmp/noreason.toml" "$tmp/m1.json"
expect_rc "an [[exceptions]] entry without a reason is refused" 2

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" = 0 ]
