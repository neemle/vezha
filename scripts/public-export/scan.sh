#!/usr/bin/env bash
# Secret and identity scan of a public-export tree (VEZHA-58, slice S1).
#
#   scan.sh [options] DIR          scan the export tree DIR
#   scan.sh --selftest             plant a fixture for every rule and prove each one fires
#
# Options
#   --strict                 WARN findings fail the scan too (default: only FAIL findings fail)
#   -v, --verbose            also list every WARN finding (default: FAIL findings + the summary table)
#   --denylist FILE          owner pattern file, "RULE-ID  ERE" per line (default ci/public-export/denylist.patterns)
#   --exceptions FILE        reviewed exceptions, "RULE PATH LINE|* reason" (default ci/public-export/scan-exceptions.txt)
#   --git-identities REPO    also derive, from the history of REPO (at --rev, default HEAD), every author and
#                            committer e-mail address and the domain of each that is not a public mail
#                            provider or a placeholder, and fail on any occurrence in DIR
#   --rev REV                revision for --git-identities (default HEAD)
#
# OUTPUT NEVER CONTAINS A MATCHED VALUE. A finding is printed as "FAIL|WARN  rule-id  path[:line]" and
# nothing else; the derived identities and the owner denylist are used as pattern files and are never
# echoed. Exit 0 = no FAIL finding (and no WARN with --strict), 1 = findings, 2 = usage error.
#
# Rules (id: what) -- FAIL unless marked WARN
#   N01 env file / N02 key material / N03 geo database / N04 assistant config / N05 process document /
#   N06 internal directory (docs/, stack/) / N07 internal tree (backend, frontend, compose, realm ...) /
#   S01 file over 1 MB (WARN) / S02 symlink / S03 git metadata
#   C01 private key header / C02 Telegram bot token shape / C03 GitHub token / C04 AWS key id /
#   C05 chat, Google, payment and AI-provider token shapes / C06 JWT triple / C07 VEZHA_*PASSWORD|SECRET|
#   TOKEN|KEY assignment with a value / C08 credential-like name with a long quoted literal (WARN) /
#   C09 URL with user:password (WARN)
#   I01 personal org or image names / I02 vendor domain mention (WARN) / I03 vendor host other than the
#   documented default endpoint / I04 corporate-proxy CA injection / I05 private IP outside tests /
#   I06 e-mail address that is not a placeholder / I07 git author e-mail / I08 git author e-mail domain /
#   I09 AI-assistant attribution (WARN) / DENY-* owner denylist
#   R01 reference to an internal path or process file (WARN) / T01 tracker tag VEZHA-n, TASK-n, BUG-n (WARN)
#
# Needs bash, GNU grep, awk, sed, find. Runs in Git Bash and in the vezha165-live:1 container.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)

strict=0
verbose=0
selftest=0
dir=""
denylist="$root/ci/public-export/denylist.patterns"
exceptions="$root/ci/public-export/scan-exceptions.txt"
idrepo=""
rev=HEAD

die() { echo "scan.sh: $*" >&2; exit 2; }
usage() { sed -n '2,/^# Needs bash/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --strict) strict=1 ;;
    -v | --verbose) verbose=1 ;;
    --selftest) selftest=1 ;;
    --denylist) shift; [ $# -gt 0 ] || die "--denylist needs a file"; denylist=$1 ;;
    --exceptions) shift; [ $# -gt 0 ] || die "--exceptions needs a file"; exceptions=$1 ;;
    --git-identities) shift; [ $# -gt 0 ] || die "--git-identities needs a repository"; idrepo=$1 ;;
    --rev) shift; [ $# -gt 0 ] || die "--rev needs a revision"; rev=$1 ;;
    -h | --help) usage ;;
    -*) die "unknown option: $1" ;;
    *) [ -z "$dir" ] || die "one directory only"; dir=$1 ;;
  esac
  shift
done

# ---------------------------------------------------------------------------------------------------
# self-test: plants a fixture per rule in a scratch tree and runs this very script over it
# ---------------------------------------------------------------------------------------------------
rep() { # rep CHAR COUNT
  local out="" i
  for ((i = 0; i < $2; i++)); do out+=$1; done
  printf '%s' "$out"
}

run_selftest() {
  local tmp pass=0 fail=0 out rc
  tmp=$(mktemp -d)
  trap "rm -rf '$tmp'" EXIT
  local t="$tmp/tree"
  mkdir -p "$t"
  plant() { mkdir -p "$(dirname "$t/$1")"; printf '%s\n' "$2" >"$t/$1"; }
  ok() { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
  bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; }
  # expect RULE PATH: the report names that rule on that path
  expect() {
    # here-string, not a pipe: under pipefail `grep -q` that exits early makes printf die of SIGPIPE
    # and the check reads "no match" (observed as a random missing rule in 1 of 8 loaded runs)
    if grep -qE "^(FAIL|WARN)  $1  $2([: ]|\$)" <<<"$out"; then ok "$1 fires on $2"; else bad "$1 did NOT fire on $2"; fi
  }
  refute() {
    if grep -qE "^(FAIL|WARN)  $1  $2([: ]|\$)" <<<"$out"; then bad "$1 fired on $2 (it must not)"; else ok "$1 stays quiet on $2"; fi
  }

  # -- a clean tree passes (and a harmless doc, a placeholder e-mail, a test-only private IP stay quiet)
  local clean="$tmp/clean"
  mkdir -p "$clean/src" "$clean/tests"
  printf 'fn main() {}\n// reach us at someone@example.com\n' >"$clean/src/main.rs"
  printf 'let ip = "10.0.0.1";\n' >"$clean/tests/net_fixture.rs"
  printf '[package]\nname = "x"\n' >"$clean/Cargo.toml"
  rc=0
  out=$("$0" --denylist /nonexistent --exceptions /nonexistent "$clean" 2>&1) || rc=$?
  if [ "$rc" = 0 ] && grep -q '^RESULT: PASS' <<<"$out"; then ok "clean tree passes"; else bad "clean tree did not pass (rc=$rc)"; fi

  # -- tokens are assembled from pieces so that this file never contains a full token shape
  local tg gh aws jwt slack goog
  tg="123456789:$(rep A 35)"
  gh="gh""p_$(rep a 36)"
  aws="AK""IA$(rep B 16)"
  jwt="ey""J$(rep a 12).ey""J$(rep b 12).$(rep c 12)"
  slack="xo""xb-$(rep 1 12)-$(rep a 12)"
  goog="AI""za$(rep Z 35)"

  # names
  plant 'stack/stack.env' 'A=1'                    # N01 + N06
  plant 'cfg/prod.env' 'A=1'                       # N01
  plant 'cfg/.env.local' 'A=1'                     # N01
  plant 'certs/server.pem' 'x'                     # N02
  plant 'certs/server.key' 'x'                     # N02
  plant 'ssh/id_ed25519' 'x'                       # N02
  plant 'geo/GeoLite2-Country.mmdb' 'x'            # N03
  plant '.claude/settings.json' '{}'               # N04
  plant '.mcp.json' '{}'                           # N04
  plant 'CLAUDE.md' 'x'                            # N05
  plant 'sub/Agents.md' 'x'                        # N05 (case-insensitive)
  plant 'task.md' 'x'                              # N05
  plant 'docs/plan.md' 'x'                         # N06
  plant 'rust-backend/src/lib.rs' 'x'              # N07
  plant 'frontend/package.json' '{}'               # N07
  plant 'docker/geoip/readme.txt' 'x'              # N07
  plant 'docker-compose.yml' 'x'                   # N07
  plant 'Dockerfile.production' 'x'                # N07
  plant 'stack/vezha.drawio' 'x'                   # N07 (+ N06)
  plant '.git/HEAD' 'ref: refs/heads/main'         # S03
  head -c 1200000 /dev/zero | tr '\0' 'a' >"$t/big.dat"   # S01
  local haslink=0
  if ln -s /etc/hostname "$t/link-out" 2>/dev/null && [ -L "$t/link-out" ]; then haslink=1; fi  # S02

  # content
  plant 'src/c01.rs' "$(printf '%s\n' "let k = \"-----BEGIN RSA PRIVATE KEY-----\";")"
  plant 'src/c02.rs' "let t = \"$tg\";"
  plant 'src/c03.rs' "let t = \"$gh\";"
  plant 'src/c04.rs' "let t = \"$aws\";"
  plant 'src/c05a.rs' "let t = \"$slack\";"
  plant 'src/c05b.rs' "let t = \"$goog\";"
  plant 'src/c06.rs' "let t = \"$jwt\";"
  plant 'src/c07.sh' 'export VEZHA_POSTGRES_PASSWORD=Zq8wPzx41lKmnb'
  plant 'src/c08.rs' 'let api_key = "Zq8wPzx41lKmnbVc23";'
  plant 'src/c09.rs' 'let u = "postgres://svc:Zq8wPzx41@db.internal.lan/app";'
  plant 'src/i01.yml' 'image: ghcr.io/neemle/thing:1'
  plant 'src/i02.rs' 'const E: &str = "https://grpc.app.vezha.io";'
  plant 'src/i03.rs' 'const E: &str = "https://admin.vezha.io/x";'
  plant 'docker/Dockerfile.agent-x' 'COPY .docker-certs/ /tmp/certs/'
  plant 'src/i05.rs' 'let h = "192.168.4.17";'
  plant 'tests/i05_test_fixture.rs' 'let h = "192.168.4.17";'
  plant 'src/i06.rs' '// contact real.person@corp-employer.example'
  plant 'src/i06_ok.rs' '// contact someone@example.com, bot@users.noreply.github.com, url http://u:p@downloads.example.com/x'
  plant 'NOTE.txt' 'Co-Authored-By: Some Assistant <noreply@anthropic.com>'
  plant 'src/r01.md' 'see rust-backend/crates for the server'
  plant 'src/t01.rs' '// VEZHA-123 BUG-4 TASK-77'
  # owner denylist + derived git identities (a synthetic repository, never the real one)
  plant 'src/deny.rs' '// colleague: zebra-quokka-placeholder'
  printf 'DENY-TEST  zebra-quokka-[p]laceholder\nDENY-PATH  yak-[w]hisker-fixture\n# comment\n\n' >"$tmp/denylist"
  local gr="$tmp/identity-repo"
  mkdir -p "$gr"
  git -C "$gr" init -q
  git -C "$gr" config user.name Fixture
  git -C "$gr" config user.email fixture@example.com
  echo x >"$gr/f"
  git -C "$gr" add f
  GIT_AUTHOR_EMAIL='dev.person@acme-employer-fixture.example' GIT_COMMITTER_EMAIL='dev.person@acme-employer-fixture.example' \
    git -C "$gr" commit -q -m fixture
  GIT_AUTHOR_EMAIL='owner.person@gmail.com' GIT_COMMITTER_EMAIL='bot@users.noreply.github.com' \
    git -C "$gr" commit -q --allow-empty -m fixture2
  # a committer-only identity (the author is a placeholder): the committer address must be derived too
  GIT_AUTHOR_EMAIL='fixture@example.com' GIT_COMMITTER_EMAIL='ci.person@committer-only-fixture.example' \
    git -C "$gr" commit -q --allow-empty -m fixture3
  plant 'src/i07c.rs' '// ci.person@committer-only-fixture.example'
  # more shapes (QA run 8: mutants of these rules survived the first suite)
  plant 'src/i06_gmail.rs' '// contact stranger.person@gmail.com'                 # a public-provider address is still an address
  plant 'src/c07_key.sh' 'export VEZHA_API_KEY=Zq8wPzx41lKmnb'
  local asia
  asia="AS""IA$(rep B 16)"
  plant 'src/c04_asia.rs' "let t = \"$asia\";"
  plant 'certs/secret.gpg' 'x'                                                      # N02
  mkdir -p "$t/emptydir/docs"                                                       # N06 by a directory name alone
  plant 'src/i04_proxy.sh' '# works behind the corporate proxy'
  plant 'src/deny_case.rs' '// COLLEAGUE: ZEBRA-QUOKKA-PLACEHOLDER'
  plant 'src/yak-whisker-fixture.txt' 'x'                                           # DENY-PATH by path
  plant 'src/i07.rs' '// author dev.person@acme-employer-fixture.example'
  plant 'src/i08.rs' '// see https://git.acme-employer-fixture.example/team'
  plant 'src/i07b.rs' '// the owner owner.person@gmail.com'
  plant 'src/i08_gmail.rs' '// see https://gmail.com/help'

  printf '[scan self-test] planted tree scan\n'
  rc=0
  out=$("$0" -v --denylist "$tmp/denylist" --exceptions /nonexistent --git-identities "$gr" "$t" 2>&1) || rc=$?
  if [ "$rc" = 1 ]; then ok "planted tree exits 1"; else bad "planted tree exit code $rc (want 1)"; fi

  expect N01 'stack/stack.env'; expect N01 'cfg/prod.env'; expect N01 'cfg/\.env\.local'
  expect N02 'certs/server.pem'; expect N02 'certs/server.key'; expect N02 'ssh/id_ed25519'
  expect N03 'geo/GeoLite2-Country.mmdb'
  expect N04 '\.claude/settings.json'; expect N04 '\.mcp.json'
  expect N05 'CLAUDE.md'; expect N05 'sub/Agents.md'; expect N05 'task.md'
  expect N06 'docs/plan.md'; expect N06 'stack/stack.env'
  expect N07 'rust-backend/src/lib.rs'; expect N07 'frontend/package.json'; expect N07 'docker/geoip/readme.txt'
  expect N07 'docker-compose.yml'; expect N07 'Dockerfile.production'; expect N07 'stack/vezha.drawio'
  expect S03 '\.git/HEAD'
  expect S01 'big.dat'
  if [ "$haslink" = 1 ]; then expect S02 'link-out'; else printf '  skip  S02 (this host cannot create a symlink)\n'; fi
  expect C01 'src/c01.rs:1'; expect C02 'src/c02.rs:1'; expect C03 'src/c03.rs:1'; expect C04 'src/c04.rs:1'
  expect C05 'src/c05a.rs:1'; expect C05 'src/c05b.rs:1'; expect C06 'src/c06.rs:1'
  expect C07 'src/c07.sh:1'; expect C08 'src/c08.rs:1'; expect C09 'src/c09.rs:1'
  expect I01 'src/i01.yml:1'; expect I02 'src/i02.rs:1'; refute I03 'src/i02.rs'; expect I03 'src/i03.rs:1'
  expect I04 'docker/Dockerfile.agent-x:1'
  expect I05 'src/i05.rs:1'; refute I05 'tests/i05_test_fixture.rs'
  expect I06 'src/i06.rs:1'; refute I06 'src/i06_ok.rs'
  expect I07 'src/i07.rs:1'; expect I07 'src/i07b.rs:1'
  expect I08 'src/i08.rs:1'; refute I08 'src/i08_gmail.rs'; refute I07 'src/i06_ok.rs'
  expect I09 'NOTE.txt:1'
  expect I07 'src/i07c.rs:1'; expect I06 'src/i06_gmail.rs:1'; expect C07 'src/c07_key.sh:1'; expect C04 'src/c04_asia.rs:1'
  expect N02 'certs/secret\.gpg'; expect N06 'emptydir/docs'; expect I04 'src/i04_proxy.sh:1'
  expect DENY-TEST 'src/deny_case.rs:1'; expect DENY-PATH 'src/yak-whisker-fixture\.txt'
  expect R01 'src/r01.md:1'; expect T01 'src/t01.rs:1'
  expect DENY-TEST 'src/deny.rs:1'

  # no planted value may ever reach the output
  local leaked=0 v
  for v in "$tg" "$gh" "$aws" "$asia" "$jwt" "$slack" "$goog" 'Zq8wPzx41lKmnb' 'ci.person' 'committer-only-fixture' 'stranger.person' 'zebra-quokka' 'dev.person' 'acme-employer-fixture' \
    'owner.person' 'real.person' 'corp-employer' '192.168.4.17' 'BEGIN RSA'; do
    if grep -qF -- "$v" <<<"$out"; then leaked=1; fi
  done
  if [ "$leaked" = 0 ]; then ok "no planted value appears in the output"; else bad "a planted value LEAKED into the output"; fi

  # exceptions: a listed path+line is skipped and counted; another line is not
  printf 'C02 src/c02.rs 1 fixture, reviewed\nI01 src/i01.yml 99 wrong line, must not apply\n' >"$tmp/exc"
  out=$("$0" -v --denylist "$tmp/denylist" --exceptions "$tmp/exc" --git-identities "$gr" "$t" 2>&1) || true
  refute C02 'src/c02.rs'; expect I01 'src/i01.yml:1'
  if grep -qE '^C02 +(FAIL|WARN) +[0-9]+ +[0-9]+ +1 *$' <<<"$out"; then ok "excepted finding is counted in the summary"; else bad "summary does not show the exception"; fi

  # --rev: an identity that only appears in a LATER commit is not derived at an earlier revision
  mkdir -p "$tmp/late"
  printf '// ci.person@committer-only-fixture.example\n' >"$tmp/late/x.rs"
  out=$("$0" -v --denylist /nonexistent --exceptions /nonexistent --git-identities "$gr" --rev HEAD~1 "$tmp/late" 2>&1) || true
  refute I07 'x.rs'
  out=$("$0" -v --denylist /nonexistent --exceptions /nonexistent --git-identities "$gr" "$tmp/late" 2>&1) || true
  expect I07 'x.rs:1'

  # --strict: warnings alone fail
  local warn="$tmp/warn"
  mkdir -p "$warn"
  printf '// VEZHA-1\n' >"$warn/a.rs"
  rc=0; "$0" --denylist /nonexistent --exceptions /nonexistent "$warn" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 0 ]; then ok "WARN alone exits 0"; else bad "WARN alone exited $rc"; fi
  rc=0; "$0" --strict --denylist /nonexistent --exceptions /nonexistent "$warn" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 1 ]; then ok "WARN with --strict exits 1"; else bad "WARN with --strict exited $rc"; fi

  # fail-closed on a missing tree and on an unusable history
  rc=0; "$0" "$tmp/does-not-exist" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 2 ]; then ok "missing directory exits 2"; else bad "missing directory exited $rc"; fi
  mkdir -p "$tmp/not-a-repo"
  rc=0; "$0" --git-identities "$tmp/not-a-repo" "$clean" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 2 ]; then ok "unreadable history exits 2 (fail closed)"; else bad "unreadable history exited $rc"; fi

  # a history without any usable address must fail closed, not scan against an empty identity list
  local nr="$tmp/no-address-repo"
  mkdir -p "$nr"
  git -C "$nr" init -q
  echo x >"$nr/f"
  git -C "$nr" add f
  GIT_AUTHOR_NAME=n GIT_COMMITTER_NAME=n GIT_AUTHOR_EMAIL=nomail GIT_COMMITTER_EMAIL=nomail git -C "$nr" commit -q -m x
  rc=0; "$0" --denylist /nonexistent --exceptions /nonexistent --git-identities "$nr" "$clean" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 2 ]; then ok "a history with no address exits 2 (fail closed)"; else bad "a history with no address exited $rc"; fi

  printf '[scan self-test] %d passed, %d failed\n' "$pass" "$fail"
  [ "$fail" = 0 ]
}

if [ "$selftest" = 1 ]; then
  run_selftest
  exit $?
fi

[ -n "$dir" ] || usage
[ -d "$dir" ] || die "not a directory: $dir"
dir=$(cd "$dir" && pwd)

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
raw="$tmp/raw.tsv"
: >"$raw"

# ---------------------------------------------------------------------------------------------------
# collectors: every one appends "rule<TAB>sev<TAB>path<TAB>line" (line 0 = whole file), never a value
# ---------------------------------------------------------------------------------------------------
files="$tmp/files.txt"
(cd "$dir" && find . \( -type f -o -type l \) -print | sed 's#^\./##' | LC_ALL=C sort) >"$files"
dirs="$tmp/dirs.txt"
(cd "$dir" && find . -mindepth 1 -type d -print | sed 's#^\./##' | LC_ALL=C sort) >"$dirs"

name_rule() { # id sev ERE   (matched case-insensitively against every path and directory name)
  { cat "$files"; sed 's#$#/#' "$dirs"; } | { grep -Ei -e "$3" || true; } |
    awk -v r="$1" -v s="$2" '{ sub(/\/$/, ""); print r "\t" s "\t" $0 "\t0" }' >>"$raw"
}

content_rule() { # id sev ERE [line-exclude ERE] [path-exclude (lower-case awk ERE)] [1 = case-insensitive]
  local id=$1 sev=$2 ere=$3 exline=${4:-} pathex=${5:-} ic=${6:-0} fl=-rInE
  [ "$ic" = 1 ] && fl=-rInEi
  {
    (cd "$dir" && LC_ALL=C grep "$fl" -e "$ere" . 2>/dev/null) || true
  } | {
    if [ -n "$exline" ]; then LC_ALL=C grep -vE -e "^[^:]*:[0-9]+:.*($exline)" || true; else cat; fi
  } | sed -E 's#^\./##; s#^([^:]*):([0-9]+):.*#\1\t\2#' | {
    if [ -n "$pathex" ]; then awk -F'\t' -v p="$pathex" 'tolower($1) !~ p'; else cat; fi
  } | awk -F'\t' -v r="$id" -v s="$sev" 'NF >= 2 { print r "\t" s "\t" $1 "\t" $2 }' >>"$raw"
}

fixed_rule() { # id sev PATTERN-FILE   (grep -F -i -f; the file is never printed)
  [ -s "$3" ] || return 0
  {
    (cd "$dir" && LC_ALL=C grep -rInFi -f "$3" . 2>/dev/null) || true
  } | sed -E 's#^\./##; s#^([^:]*):([0-9]+):.*#\1\t\2#' |
    awk -F'\t' -v r="$1" -v s="$2" 'NF >= 2 { print r "\t" s "\t" $1 "\t" $2 }' >>"$raw"
}

email_rule() { # id sev   (every address-looking string, minus placeholders; -o output stays in the pipe)
  local fake='@(([a-z0-9.-]*\.)?example\.(com|org|net)|[a-z0-9.-]*\.invalid|localhost|[a-z0-9.-]*noreply\.github\.com|anthropic\.com)$|^(git|noreply|no-reply)@'
  {
    (cd "$dir" && LC_ALL=C grep -rInoE '[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b' . 2>/dev/null) || true
  } | {
    # ./path:line:match -> drop placeholders by the match part
    FAKE="$fake" awk '{ m = $0; sub(/^[^:]*:[0-9]+:/, "", m); if (tolower(m) !~ ENVIRON["FAKE"]) print }'
  } | sed -E 's#^\./##; s#^([^:]*):([0-9]+):.*#\1\t\2#' |
    awk -F'\t' -v r="$1" -v s="$2" 'NF >= 2 { print r "\t" s "\t" $1 "\t" $2 }' >>"$raw"
}

# -- names ------------------------------------------------------------------------------------------
name_rule N01 FAIL '(^|/)(\.env(\.[^/]*)?|[^/]*\.env)(/|$)'
name_rule N02 FAIL '\.(pem|key|p12|pfx|jks|keystore|kdbx|gpg)$|(^|/)id_(rsa|dsa|ecdsa|ed25519)'
name_rule N03 FAIL '\.mmdb$'
name_rule N04 FAIL '(^|/)\.claude(/|$)|(^|/)\.mcp\.json$|(^|/)\.leasevibe'
name_rule N05 FAIL '(^|/)(claude|agents|task)\.md$'
name_rule N06 FAIL '(^|/)(docs|stack)/'
name_rule N07 FAIL '^(rust-backend|frontend|agent-downloads)/|^docker/(geoip|keycloak)/|^tests/e2e/|(^|/)docker-compose[^/]*$|(^|/)Dockerfile\.(production|services|tests|assemble)$|\.drawio$|realm\.json$|cleanup-ghcr'
name_rule S03 FAIL '(^|/)\.git(/|$)'
# a path the owner denylist names (the same patterns are applied to contents below)
if [ -r "$denylist" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in '' | '#'*) continue ;; esac
    id=${line%%[[:space:]]*}
    pat=${line#"$id"}
    pat=${pat#"${pat%%[![:space:]]*}"}
    [ -n "$pat" ] || continue
    name_rule "DENY-${id#DENY-}" FAIL "$pat"
    content_rule "DENY-${id#DENY-}" FAIL "$pat" '' '' 1
  done <"$denylist"
fi
(cd "$dir" && find . -type f -size +1000k -print) | sed 's#^\./##' | awk '{ print "S01\tWARN\t" $0 "\t0" }' >>"$raw"
(cd "$dir" && find . -type l -print) | sed 's#^\./##' | awk '{ print "S02\tFAIL\t" $0 "\t0" }' >>"$raw"

# -- secrets by shape -------------------------------------------------------------------------------
content_rule C01 FAIL '-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY'
content_rule C02 FAIL '[0-9]{8,10}:[A-Za-z0-9_-]{35}([^A-Za-z0-9_-]|$)'
content_rule C03 FAIL '(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})'
content_rule C04 FAIL '(^|[^A-Za-z0-9])(AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}([^A-Za-z0-9]|$)'
content_rule C05 FAIL '(xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9a-zA-Z]{16,}|hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+|sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{40,})'
content_rule C06 FAIL 'eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}'
content_rule C07 FAIL 'VEZHA_[A-Z0-9_]*(PASSWORD|SECRET|TOKEN|PASS|KEY)[A-Z0-9_]*[[:space:]]*[=:][[:space:]]*["'"'"']?[A-Za-z0-9+/_.!@#%^&*-]{6,}'
content_rule C08 WARN '(password|passwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|token)[A-Za-z0-9_]*["'"'"']?[[:space:]]*[:=][[:space:]]*["'"'"'][A-Za-z0-9+/_=.-]{12,}["'"'"']' '' '' 1
content_rule C09 WARN '[a-z][a-z0-9+.-]*://[^/[:space:]:@]+:[^/[:space:]@]{3,}@[A-Za-z0-9.-]+'

# -- identity and infrastructure --------------------------------------------------------------------
content_rule I01 FAIL 'neemle|pg\.lite' '' '' 1
content_rule I02 WARN 'vezha\.io' '' '' 1
content_rule I03 FAIL '[A-Za-z0-9-]+\.vezha\.io' 'grpc\.app\.vezha\.io' '' 1
content_rule I04 FAIL '\.docker-certs|custom-ca\.crt|CARGO_HTTP_CHECK_REVOKE|corporate[ -]proxy' '' '' 1
content_rule I05 FAIL '(^|[^0-9.])(10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3})([^0-9]|$)' '' 'test|fixture'
email_rule I06 FAIL
content_rule I09 WARN 'Co-Authored-By|Generated with \[?Claude|claude\.ai/code' '' '' 1

# -- identities derived from the repository history (never printed) ---------------------------------
if [ -n "$idrepo" ]; then
  [ -d "$idrepo" ] || die "--git-identities: not a directory: $idrepo"
  all="$tmp/idents.txt"
  git -C "$idrepo" log --format='%ae%n%ce' "$rev" 2>/dev/null >"$all.raw" || die "--git-identities: cannot read the history of the given repository at $rev (fail closed)"
  tr 'A-Z' 'a-z' <"$all.raw" | tr -d '\r' | { grep -E '^[^@ ]+@[^@ ]+\.[a-z]+$' || true; } | LC_ALL=C sort -u >"$all"
  [ -s "$all" ] || die "--git-identities: the history at $rev has no author address (fail closed)"
  # placeholders and public mail providers are not identities
  fake='@(([a-z0-9.-]*\.)?example\.(com|org|net)|[a-z0-9.-]*\.invalid|localhost|[a-z0-9.-]*noreply\.github\.com|anthropic\.com)$|^(noreply|no-reply)@'
  { grep -vE "$fake" "$all" || true; } >"$tmp/id-emails.txt"
  awk -F@ '{ print $2 }' "$tmp/id-emails.txt" | LC_ALL=C sort -u |
    { grep -vE '^(gmail|googlemail|outlook|hotmail|live|yahoo|icloud|me|proton|protonmail|pm|gmx|web|mail|yandex|msn|aol)\.[a-z.]+$' || true; } >"$tmp/id-domains.txt"
  fixed_rule I07 FAIL "$tmp/id-emails.txt"
  fixed_rule I08 FAIL "$tmp/id-domains.txt"
  rm -f "$all" "$all.raw" "$tmp/id-emails.txt" "$tmp/id-domains.txt"
fi

# -- internal vocabulary ----------------------------------------------------------------------------
content_rule R01 WARN 'rust-backend/|stack\.env|stack/(stack|DEPLOY)|docker/(geoip|keycloak)|(^|[^A-Za-z])(task|claude|agents)\.md|\.claude/' '' '' 1
content_rule T01 WARN 'VEZHA-[0-9]+|TASK-[0-9]+|BUG-[0-9]+'

# ---------------------------------------------------------------------------------------------------
# exceptions, then the report
# ---------------------------------------------------------------------------------------------------
final="$tmp/final.tsv"
skipped="$tmp/skipped.tsv"
: >"$skipped"
if [ -r "$exceptions" ]; then
  awk -F'\t' -v exc="$exceptions" -v skipped="$skipped" '
    BEGIN {
      while ((getline l < exc) > 0) {
        if (l ~ /^[[:space:]]*(#|$)/) continue
        split(l, f, /[[:space:]]+/)
        if (f[1] != "" && f[2] != "") ex[f[1] SUBSEP f[2] SUBSEP f[3]] = 1
      }
    }
    {
      if (((($1 SUBSEP $3 SUBSEP $4) in ex) || (($1 SUBSEP $3 SUBSEP "*") in ex))) { print $1 "\t" $2 > skipped; next }
      print
    }' "$raw" >"$final"
else
  cp "$raw" "$final"
fi
LC_ALL=C sort -u -t "$(printf '\t')" -k1,1 -k3,3 -k4,4n "$final" -o "$final"

nfail=$(awk -F'\t' '$2 == "FAIL"' "$final" | wc -l | tr -d ' ')
nwarn=$(awk -F'\t' '$2 == "WARN"' "$final" | wc -l | tr -d ' ')
nskip=$(wc -l <"$skipped" | tr -d ' ')

printf 'scan: %s (%s files)\n' "$dir" "$(wc -l <"$files" | tr -d ' ')"
awk -F'\t' '$2 == "FAIL" { printf "FAIL  %s  %s%s\n", $1, $3, ($4 > 0 ? ":" $4 : "") }' "$final"
if [ "$verbose" = 1 ]; then
  awk -F'\t' '$2 == "WARN" { printf "WARN  %s  %s%s\n", $1, $3, ($4 > 0 ? ":" $4 : "") }' "$final"
fi
printf '\nSUMMARY (rule, severity, findings, files, excepted)\n'
awk -F'\t' -v skipped="$skipped" '
  BEGIN { while ((getline l < skipped) > 0) { split(l, f, "\t"); ex[f[1]]++; seen[f[1]] = f[2] } }
  { n[$1]++; sev[$1] = $2; key = $1 SUBSEP $3; if (!(key in fs)) { fs[key] = 1; nf[$1]++ } }
  END {
    for (r in ex) if (!(r in n)) { n[r] = 0; sev[r] = seen[r]; nf[r] = 0 }
    for (r in n) printf "%s %s %d %d %d\n", r, sev[r], n[r], nf[r], ex[r] + 0
  }' "$final" | LC_ALL=C sort | awk '{ printf "%-12s %-5s %6s %6s %6s\n", $1, $2, $3, $4, $5 }'
if [ "$nfail" = 0 ] && [ "$nwarn" = 0 ] && [ "$nskip" = 0 ]; then printf '(no findings)\n'; fi

rc=0
if [ "$nfail" -gt 0 ]; then rc=1; fi
if [ "$strict" = 1 ] && [ "$nwarn" -gt 0 ]; then rc=1; fi
if [ "$rc" = 0 ]; then
  printf '\nRESULT: PASS (%s FAIL, %s WARN, %s excepted)\n' "$nfail" "$nwarn" "$nskip"
else
  printf '\nRESULT: FAIL (%s FAIL, %s WARN%s, %s excepted)\n' "$nfail" "$nwarn" "$([ "$strict" = 1 ] && printf ' counted by --strict')" "$nskip"
fi
exit "$rc"
