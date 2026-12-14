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
#   --exceptions FILE        reviewed exceptions, "RULE PATH LINE hash=SHA256 reason" (default
#                            ci/public-export/scan-exceptions.txt). The hash is the sha256 of the exact line
#                            content (of the whole file for a line-0 name finding): when the line changes the
#                            exception stops applying. An entry without a valid hash= is IGNORED (and counted).
#   --suggest-exception      do not report: print, for every finding that has a hash-less entry in the
#                            exceptions file, the entry completed with hash=; for other FAIL findings print a
#                            template line. Paste what you have reviewed into the exceptions file.
#   --policy FILE            scan policy: git hosts allowed in `git@host` addresses, the binary allow-list
#                            (path + sha256) and the internal-topology words (default ci/public-export/scan-policy.txt)
#   --known FILE             ratchet of accepted findings, "RULE PATH COUNT" (default
#                            ci/public-export/known-findings.txt): up to COUNT findings of that rule in that
#                            file are reported as known and do not fail; ONE more fails the whole group
#   --require-denylist       fail (exit 1) when the owner denylist is missing, has no active pattern, or only a
#                            placeholder pattern (implied by --strict; export.sh passes it)
#   --allow-unfilled-denylist  accept an unfilled denylist (the banner is still printed)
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
#   N08 file name with a newline or tab / B01 file with a NUL byte that is not in the binary allow-list of the
#   policy (path + sha256); binary files are scanned for the secret shapes below as text anyway /
#   S01 file over 1 MB (WARN) / S02 symlink / S03 git metadata
#   C01 private key header / C02 Telegram bot token shape / C03 GitHub token / C04 AWS key id /
#   C05 chat, Google, payment and AI-provider token shapes / C06 JWT triple / C07 VEZHA_*PASSWORD|SECRET|
#   TOKEN|KEY assignment with a value / C08 credential-like name with a long quoted literal (WARN) /
#   C09 URL with user:password (WARN)
#   I01 personal org or image names / I02 vendor domain mention (WARN) / I03 vendor host other than the
#   documented default endpoint / I04 corporate-proxy CA injection / I05 private IP outside tests /
#   I06 e-mail address that is not a placeholder / I07 git author e-mail / I08 git author e-mail domain /
#   I09 AI-assistant attribution (WARN) / DENY-* owner denylist
#   R01 reference to an internal path or process file (WARN) / T01 tracker tag VEZHA-n, TASK-n, BUG-n (WARN) /
#   D01 unfixed-defect marker (FAIL) / D02 internal-topology word of the policy (WARN) / D03 TODO(owner) (WARN)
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
policy="$root/ci/public-export/scan-policy.txt"
known="$root/ci/public-export/known-findings.txt"
require_deny=0
allow_unfilled=0
suggest=0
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
    --policy) shift; [ $# -gt 0 ] || die "--policy needs a file"; policy=$1 ;;
    --known) shift; [ $# -gt 0 ] || die "--known needs a file"; known=$1 ;;
    --require-denylist) require_deny=1 ;;
    --allow-unfilled-denylist) allow_unfilled=1 ;;
    --suggest-exception) suggest=1 ;;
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
  # expectfail RULE PATH: the finding is reported with FAIL severity. `expect` accepts a WARN too, so a FAIL rule that was
  # downgraded to WARN would pass it (VEZHA-59 QA Q11: C01 and C07 as WARN survived the first self-test)
  expectfail() {
    if grep -qE "^FAIL  $1  $2([: ]|\$)" <<<"$out"; then ok "$1 is a FAIL on $2"; else bad "$1 is NOT a FAIL on $2 (downgraded to WARN?)"; fi
  }
  refute() {
    if grep -qE "^(FAIL|WARN)  $1  $2([: ]|\$)" <<<"$out"; then bad "$1 fired on $2 (it must not)"; else ok "$1 stays quiet on $2"; fi
  }
  # every run of this very script gets the fixture policy and no ratchet (the fixtures have their own)
  scan() { bash "$0" --policy "$tmp/policy" --known /nonexistent "$@"; }
  local abin_sha cbin_sha
  abin_sha=$(printf 'ok\0bin\n' | sha256sum | cut -d' ' -f1)
  cbin_sha=$(printf 'orig\0bin\n' | sha256sum | cut -d' ' -f1)
  {
    printf 'git-host git.project-fixture.test\n'
    printf 'binary bin/allowed.dat %s\n' "$abin_sha"
    printf 'binary bin/changed.dat %s\n' "$cbin_sha"
    printf 'topology \\bswarm-fixture\\b\ntopology \\breplicas\\b\n'
  } >"$tmp/policy"

  # -- a clean tree passes (and a harmless doc, a placeholder e-mail, a test-only private IP stay quiet)
  local clean="$tmp/clean"
  mkdir -p "$clean/src" "$clean/tests"
  printf 'fn main() {}\n// reach us at someone@example.com\n' >"$clean/src/main.rs"
  printf 'let ip = "10.0.0.1";\n' >"$clean/tests/net_fixture.rs"
  printf '[package]\nname = "x"\n' >"$clean/Cargo.toml"
  rc=0
  out=$(scan --denylist /nonexistent --exceptions /nonexistent "$clean" 2>&1) || rc=$?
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
  plant 'docker/Dockerfile.agent-y' 'RUN echo a corporate proxy; custom-ca.crt'
  plant 'docker/Dockerfile.agent-z' 'ENV CARGO_HTTP_CHECK_REVOKE=false'
  plant 'docker/Dockerfile.agent-ok' 'ARG CARGO_HTTP_CHECK_REVOKE=true
ENV CARGO_HTTP_CHECK_REVOKE=${CARGO_HTTP_CHECK_REVOKE}'
  plant 'src/i05.rs' 'let h = "192.168.4.17";'
  # VEZHA-59 QA Q11: one planted literal per alternative of I05 (a dropped 10/8 or 172.16/12 branch must not pass)
  plant 'src/i05_10.rs' 'let h = "10.20.30.40";'
  plant 'src/i05_172.rs' 'let h = "172.20.1.9";'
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

  # QA-fix batch: blind spots of the first version (a NUL byte, a colon in the path, one match hiding another)
  mkdir -p "$t/bin"
  printf 'ok\0bin\n' >"$t/bin/allowed.dat"                                         # in the policy, hash matches: quiet
  printf 'changed\0bin\n' >"$t/bin/changed.dat"                                     # in the policy, hash differs: B01
  printf 'x\0y\n' >"$t/bin/plain.dat"                                               # B01
  printf 'x\0\nlet t = "%s";\n' "$tg" >"$t/bin/secret.dat"                          # B01 + C02 on line 2 (a NUL file is scanned as text)
  { printf 'let t = "%s";\n' "$tg"; head -c 100000 /dev/zero | tr '\0' 'a'; printf '\n\0\n'; } >"$t/bin/late-nul.txt"  # NUL after 100 KB, secret in line 1
  plant 'src/with space.rs' "let t = \"$tg\";"                                      # a space in the path
  local hascolon=0 hasnl=0
  # file names that some file systems (NTFS) refuse: planted only where the host allows them
  try_plant() { ( printf '%s\n' "$2" >"$1" ) 2>/dev/null && [ -f "$1" ]; }
  mkdir -p "$t/colon"
  if try_plant "$t/colon/a:b.rs" "let t = \"$tg\";"; then hascolon=1; fi
  try_plant "$t/colon/c:12:d.rs" "let t = \"$tg\";" || true          # a path that looks like a path:line record
  if try_plant "$t/colon/nl"$'\n'"name.txt" x; then hasnl=1; fi
  plant 'src/i03b.rs' 'const A: &str = "https://grpc.app.vezha.io"; const B: &str = "https://admin.vezha.io/x";'   # the default endpoint must not mask the second host
  plant 'src/i03c.rs' 'const A: &str = "https://evil.grpc.app.vezha.io";'
  plant 'src/i06_git_ok.rs' '// clone git@git.project-fixture.test:team/repo.git'
  plant 'src/i06_git_bad.rs' '// clone git@gitlab.corp-employer.example:team/repo.git'
  plant 'src/i06_git_gh.rs' '// clone git@github.com:team/repo.git'                 # not a host of the fixture policy
  plant 'src/latest.rs' 'let h = "192.168.4.17";'                                    # `test` as a substring of a name is not a test path
  plant 'src/contest/x.rs' 'let h = "192.168.4.17";'
  plant 'src/my_fixtures/x.rs' 'let h = "192.168.4.17";'
  plant 'tests/deep/x.rs' 'let h = "192.168.4.17";'
  plant 'fixtures/x.rs' 'let h = "192.168.4.17";'
  plant 'src/net_tests.rs' 'let h = "192.168.4.17";'
  plant 'src/test_net.rs' 'let h = "192.168.4.17";'
  plant 'web/net.test.ts' 'let h = "192.168.4.17";'
  plant 'src/d01a.md' 'this endpoint is STILL VULNERABLE'
  plant 'src/d01b.rs' '// pinned_defect: the guard below'
  plant 'src/d01c.rs' '// the pinned-defect test'
  plant 'src/d01d.md' 'OWNER DECISION pending'
  plant 'src/d03.md' 'TODO(owner): choose the holder'
  plant 'src/d02.md' 'two replicas run as swarm-fixture services'
  plant '.netrc' 'x'; plant 'k/a.ppk' 'x'; plant 'k/credentials.json' '{}'; plant '.npmrc' 'x'; plant 'k/id_rsa_old' 'x'
  plant 'k/a.p12' 'x'; plant 'k/a.pfx' 'x'; plant 'k/a.keystore' 'x'; plant 'k/a.pem' 'x'

  printf '[scan self-test] planted tree scan\n'
  rc=0
  out=$(scan -v --denylist "$tmp/denylist" --exceptions /nonexistent --git-identities "$gr" "$t" 2>&1) || rc=$?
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
  expect I04 'docker/Dockerfile.agent-x:1'; expect I04 'docker/Dockerfile.agent-y:1'; expect I04 'docker/Dockerfile.agent-z:1'
  refute I04 'docker/Dockerfile.agent-ok'
  expect I05 'src/i05.rs:1'; refute I05 'tests/i05_test_fixture.rs'
  # VEZHA-59 QA Q7/Q11: every alternative of I05 fires, and the secret rules keep FAIL severity (a downgrade to WARN stays red here)
  expect I05 'src/i05_10\.rs:1'; expect I05 'src/i05_172\.rs:1'
  expectfail C01 'src/c01\.rs:1'; expectfail C02 'src/c02\.rs:1'; expectfail C03 'src/c03\.rs:1'; expectfail C04 'src/c04\.rs:1'
  expectfail C05 'src/c05a\.rs:1'; expectfail C06 'src/c06\.rs:1'; expectfail C07 'src/c07\.sh:1'; expectfail C07 'src/c07_key\.sh:1'
  expectfail I01 'src/i01\.yml:1'; expectfail I03 'src/i03\.rs:1'; expectfail I04 'docker/Dockerfile\.agent-x:1'
  expectfail I05 'src/i05\.rs:1'; expectfail I05 'src/i05_10\.rs:1'; expectfail I05 'src/i05_172\.rs:1'; expectfail I06 'src/i06\.rs:1'
  expect I06 'src/i06.rs:1'; refute I06 'src/i06_ok.rs'
  expect I07 'src/i07.rs:1'; expect I07 'src/i07b.rs:1'
  expect I08 'src/i08.rs:1'; refute I08 'src/i08_gmail.rs'; refute I07 'src/i06_ok.rs'
  expect I09 'NOTE.txt:1'
  expect I07 'src/i07c.rs:1'; expect I06 'src/i06_gmail.rs:1'; expect C07 'src/c07_key.sh:1'; expect C04 'src/c04_asia.rs:1'
  expect N02 'certs/secret\.gpg'; expect N06 'emptydir/docs'; expect I04 'src/i04_proxy.sh:1'
  expect DENY-TEST 'src/deny_case.rs:1'; expect DENY-PATH 'src/yak-whisker-fixture\.txt'
  expect R01 'src/r01.md:1'; expect T01 'src/t01.rs:1'
  expect DENY-TEST 'src/deny.rs:1'

  # QA-fix batch -- 1: a NUL byte hides nothing (B01 on the file, the secret shapes still run over it as text)
  expect B01 'bin/plain\.dat'; expect B01 'bin/secret\.dat'; expect B01 'bin/changed\.dat'; expect B01 'bin/late-nul\.txt'
  refute B01 'bin/allowed\.dat'
  expect C02 'bin/secret\.dat:2'; expect C02 'bin/late-nul\.txt:1'
  # 2: a path with a space or a colon keeps its findings (and the path:line shape of a path such as c:12:d.rs)
  expect C02 'src/with space\.rs:1'
  if [ "$hascolon" = 1 ]; then expect C02 'colon/a:b\.rs:1'; expect C02 'colon/c:12:d\.rs:1'; else printf '  skip  colon-in-path (this host cannot create such a file name)\n'; fi
  if [ "$hasnl" = 1 ]; then expect N08 'colon/nl\?name\.txt'; else printf '  skip  newline-in-name (this host cannot create such a file name)\n'; fi
  # 5: the default endpoint on the same line does not mask another host, and a longer host is not the endpoint
  expect I03 'src/i03b\.rs:1'; expect I03 'src/i03c\.rs:1'
  # 6: only the hosts of the policy are git remotes, any other git@ address is an address
  refute I06 'src/i06_git_ok\.rs'; expect I06 'src/i06_git_bad\.rs:1'; expect I06 'src/i06_git_gh\.rs:1'
  # 7: I05 skips whole test directory names and test file names only
  expect I05 'src/latest\.rs:1'; expect I05 'src/contest/x\.rs:1'; expect I05 'src/my_fixtures/x\.rs:1'
  refute I05 'tests/deep/x\.rs'; refute I05 'fixtures/x\.rs'; refute I05 'src/net_tests\.rs'; refute I05 'src/test_net\.rs'; refute I05 'web/net\.test\.ts'
  # 8: unfixed-defect markers (FAIL), owner TODO and topology words (WARN)
  expect D01 'src/d01a\.md:1'; expect D01 'src/d01b\.rs:1'; expect D01 'src/d01c\.rs:1'; expect D01 'src/d01d\.md:1'
  expect D03 'src/d03\.md:1'; expect D02 'src/d02\.md:1'
  # 10: more key-material names
  expect N02 '\.netrc'; expect N02 'k/a\.ppk'; expect N02 'k/credentials\.json'; expect N02 '\.npmrc'; expect N02 'k/id_rsa_old'
  expect N02 'k/a\.p12'; expect N02 'k/a\.pfx'; expect N02 'k/a\.keystore'; expect N02 'k/a\.pem'
  if grep -qE '^FAIL  (D01|B01)' <<<"$out" && grep -qE '^RESULT: FAIL' <<<"$out"; then ok "planted tree result line is FAIL"; else bad "planted tree result line"; fi

  # no planted value may ever reach the output
  local leaked=0 v
  for v in "$tg" "$gh" "$aws" "$asia" "$jwt" "$slack" "$goog" 'Zq8wPzx41lKmnb' 'ci.person' 'committer-only-fixture' 'stranger.person' 'zebra-quokka' 'dev.person' 'acme-employer-fixture' \
    'owner.person' 'real.person' 'corp-employer' '192.168.4.17' 'BEGIN RSA'; do
    if grep -qF -- "$v" <<<"$out"; then leaked=1; fi
  done
  if [ "$leaked" = 0 ]; then ok "no planted value appears in the output"; else bad "a planted value LEAKED into the output"; fi

  # exceptions: a listed path+line whose content hash still matches is skipped and counted; another line is not
  local h_c02 h_i05
  h_c02=$(printf '%s\n' "let t = \"$tg\";" | sha256sum | cut -d' ' -f1)
  h_i05=$(printf '%s\n' 'let h = "192.168.4.17";' | sha256sum | cut -d' ' -f1)
  printf 'C02 src/c02.rs 1 hash=%s fixture, reviewed\nI01 src/i01.yml 99 hash=%s wrong line, must not apply\nI05 src/i05.rs 1 hash=%s reviewed\n' "$h_c02" "$h_c02" "$h_i05" >"$tmp/exc"
  out=$(scan -v --denylist "$tmp/denylist" --exceptions "$tmp/exc" --git-identities "$gr" "$t" 2>&1) || true
  refute C02 'src/c02.rs'; expect I01 'src/i01.yml:1'; refute I05 'src/i05.rs'
  if grep -qE '^C02 +(FAIL|WARN) +[0-9]+ +[0-9]+ +1 +0 *$' <<<"$out"; then ok "excepted finding is counted in the summary"; else bad "summary does not show the exception"; fi
  # QA-fix batch -- 3: the exception is bound to the exact line: any change to it brings the finding back
  mkdir -p "$tmp/exc-tree"
  local ek="let k = \"-----BEGIN RSA PRIVATE KEY-----\";" h_ek
  printf '%s\n' "$ek" >"$tmp/exc-tree/key.rs"
  printf '%s\n' 'let h = "192.168.4.17";' >"$tmp/exc-tree/ip.rs"
  h_ek=$(printf '%s\n' "$ek" | sha256sum | cut -d' ' -f1)
  printf 'C01 key.rs 1 hash=%s marker string\nI05 ip.rs 1 hash=%s unit-test literal\n' "$h_ek" "$h_i05" >"$tmp/exc2"
  out=$(scan -v --denylist /nonexistent --exceptions "$tmp/exc2" "$tmp/exc-tree" 2>&1) || true
  refute C01 'key\.rs'; refute I05 'ip\.rs'
  # a second secret appended to the excepted line, and a private-key header planted on the excepted address line
  printf '%s\n' "$ek let t = \"$tg\";" >"$tmp/exc-tree/key.rs"
  printf '%s\n' 'let h = "192.168.4.17"; // -----BEGIN PRIVATE KEY-----' >"$tmp/exc-tree/ip.rs"
  out=$(scan -v --denylist /nonexistent --exceptions "$tmp/exc2" "$tmp/exc-tree" 2>&1) || true
  expect C01 'key\.rs:1'; expect C02 'key\.rs:1'; expect I05 'ip\.rs:1'; expect C01 'ip\.rs:1'
  if grep -q '^NOTE  excepted line changed' <<<"$out"; then ok "a changed excepted line is announced"; else bad "no note for a changed excepted line"; fi
  # a line that moved (same text, another line number) is not excepted either
  printf 'x\n%s\n' "$ek" >"$tmp/exc-tree/key.rs"
  out=$(scan -v --denylist /nonexistent --exceptions "$tmp/exc2" "$tmp/exc-tree" 2>&1) || true
  expect C01 'key\.rs:2'
  # an entry without hash= (the old format) and a wildcard line are ignored, and said so
  printf 'C01 key.rs 2 old entry without a hash\nC01 key.rs * wildcard\n' >"$tmp/exc3"
  out=$(scan -v --denylist /nonexistent --exceptions "$tmp/exc3" "$tmp/exc-tree" 2>&1) || true
  expect C01 'key\.rs:2'
  if grep -q '^NOTE  2 exception entries without a valid hash' <<<"$out"; then ok "hash-less exception entries are ignored and counted"; else bad "hash-less entries not announced"; fi
  # --suggest-exception completes the old entries with the hash of the line and never prints the line
  printf 'C02 src/c02.rs 1 fixture, reviewed\n' >"$tmp/exc4"
  out=$(scan --suggest-exception --denylist /nonexistent --exceptions "$tmp/exc4" "$t" 2>&1) || true
  if grep -qF "C02  src/c02.rs  1  hash=$h_c02  fixture, reviewed" <<<"$out"; then ok "--suggest-exception fills the hash of a hash-less entry"; else bad "--suggest-exception output"; fi
  if grep -qF -- "$tg" <<<"$out"; then bad "--suggest-exception printed a token"; else ok "--suggest-exception prints no value"; fi
  if grep -q 'TODO-reason' <<<"$out"; then ok "--suggest-exception templates a FAIL finding without an entry"; else bad "--suggest-exception template"; fi
  printf 'C01 src/c01.rs 1 hash=%s reviewed\n' "$h_c02" >"$tmp/exc5"
  out=$(scan -v --denylist "$tmp/denylist" --exceptions "$tmp/exc5" "$t" 2>&1) || true
  expect C01 'src/c01\.rs:1'   # the hash is that of another line: the entry does not apply

  # QA-fix batch -- 8: the ratchet: known findings up to the recorded count pass, one more fails the whole group
  mkdir -p "$tmp/rat"
  printf 'STILL VULNERABLE\nok\nSTILL VULNERABLE\nswarm-fixture\n' >"$tmp/rat/a.md"
  printf 'D01 a.md 2\nD02 a.md 1\n' >"$tmp/known-ok"
  rc=0; out=$(scan -v --strict --allow-unfilled-denylist --denylist /nonexistent --exceptions /nonexistent --known "$tmp/known-ok" "$tmp/rat" 2>&1) || rc=$?
  if [ "$rc" = 0 ] && grep -qE '^D01 +FAIL +0 +0 +0 +2 *$' <<<"$out"; then ok "findings up to the ratchet count are known and do not fail (--strict included)"; else bad "ratchet at the recorded count (rc=$rc)"; fi
  printf 'D01 a.md 1\nD02 a.md 1\n' >"$tmp/known-low"
  rc=0; out=$(scan -v --allow-unfilled-denylist --denylist /nonexistent --exceptions /nonexistent --known "$tmp/known-low" "$tmp/rat" 2>&1) || rc=$?
  if [ "$rc" = 1 ]; then ok "one finding over the ratchet fails"; else bad "ratchet exceeded: rc=$rc"; fi
  expect D01 'a\.md:1'; expect D01 'a\.md:3'
  if grep -q '^NOTE  ratchet exceeded: D01 a.md has 2' <<<"$out"; then ok "the exceeded ratchet is announced"; else bad "ratchet note"; fi
  printf 'D01 a.md 5\nD02 a.md 1\nD02 gone.md 3\n' >"$tmp/known-high"
  rc=0; out=$(scan -v --allow-unfilled-denylist --denylist /nonexistent --exceptions /nonexistent --known "$tmp/known-high" "$tmp/rat" 2>&1) || rc=$?
  if [ "$rc" = 0 ] && grep -q '^NOTE  ratchet can be lowered: D01 a.md now 2, accepted 5' <<<"$out" && grep -q '^NOTE  ratchet can be lowered: D02 gone.md now 0' <<<"$out"; then ok "a ratchet above the count passes and says it can be lowered"; else bad "ratchet lowering (rc=$rc)"; fi
  rc=0; scan --allow-unfilled-denylist --denylist /nonexistent --exceptions /nonexistent --known /nonexistent "$tmp/rat" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 1 ]; then ok "without a ratchet the same findings fail"; else bad "no ratchet: rc=$rc"; fi

  # --rev: an identity that only appears in a LATER commit is not derived at an earlier revision
  mkdir -p "$tmp/late"
  printf '// ci.person@committer-only-fixture.example\n' >"$tmp/late/x.rs"
  out=$(scan -v --denylist /nonexistent --exceptions /nonexistent --git-identities "$gr" --rev HEAD~1 "$tmp/late" 2>&1) || true
  refute I07 'x.rs'
  out=$(scan -v --denylist /nonexistent --exceptions /nonexistent --git-identities "$gr" "$tmp/late" 2>&1) || true
  expect I07 'x.rs:1'

  # --strict: warnings alone fail
  local warn="$tmp/warn"
  mkdir -p "$warn"
  printf '// VEZHA-1\n' >"$warn/a.rs"
  rc=0; scan --denylist /nonexistent --exceptions /nonexistent "$warn" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 0 ]; then ok "WARN alone exits 0"; else bad "WARN alone exited $rc"; fi
  rc=0; scan --strict --denylist /nonexistent --exceptions /nonexistent "$warn" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 1 ]; then ok "WARN with --strict exits 1"; else bad "WARN with --strict exited $rc"; fi

  # fail-closed on a missing tree and on an unusable history
  rc=0; scan "$tmp/does-not-exist" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 2 ]; then ok "missing directory exits 2"; else bad "missing directory exited $rc"; fi
  mkdir -p "$tmp/not-a-repo"
  rc=0; scan --git-identities "$tmp/not-a-repo" "$clean" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 2 ]; then ok "unreadable history exits 2 (fail closed)"; else bad "unreadable history exited $rc"; fi

  # a history without any usable address must fail closed, not scan against an empty identity list
  local nr="$tmp/no-address-repo"
  mkdir -p "$nr"
  git -C "$nr" init -q
  echo x >"$nr/f"
  git -C "$nr" add f
  GIT_AUTHOR_NAME=n GIT_COMMITTER_NAME=n GIT_AUTHOR_EMAIL=nomail GIT_COMMITTER_EMAIL=nomail git -C "$nr" commit -q -m x
  rc=0; scan --denylist /nonexistent --exceptions /nonexistent --git-identities "$nr" "$clean" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 2 ]; then ok "a history with no address exits 2 (fail closed)"; else bad "a history with no address exited $rc"; fi

  # QA-fix batch -- 4: an unfilled owner denylist is loud: banner always, exit 1 under --strict / --require-denylist
  printf '# comments only, the shipped placeholder state\n\n' >"$tmp/deny-comments"
  printf 'EMPLOYER  employer-placeholder-gmbh\n' >"$tmp/deny-placeholder"
  printf 'DENY-X  zebra-quokka-[p]laceholder\n' >"$tmp/deny-filled"
  local dn
  for dn in "/nonexistent" "$tmp/deny-comments" "$tmp/deny-placeholder"; do
    rc=0; out=$(scan --denylist "$dn" --exceptions /nonexistent "$clean" 2>&1) || rc=$?
    if [ "$rc" = 0 ] && grep -q '^!!! WARN: the owner denylist is UNFILLED' <<<"$out" && grep -q '^RESULT: PASS' <<<"$out"; then ok "unfilled denylist ($(basename "$dn")): banner, plain scan still exits 0"; else bad "unfilled denylist banner ($dn, rc=$rc)"; fi
    rc=0; out=$(scan --strict --denylist "$dn" --exceptions /nonexistent "$clean" 2>&1) || rc=$?
    if [ "$rc" = 1 ] && grep -q 'RESULT: FAIL.*denylist unfilled' <<<"$out"; then ok "unfilled denylist ($(basename "$dn")): --strict exits 1"; else bad "--strict with an unfilled denylist ($dn, rc=$rc)"; fi
    rc=0; scan --require-denylist --denylist "$dn" --exceptions /nonexistent "$clean" >/dev/null 2>&1 || rc=$?
    if [ "$rc" = 1 ]; then ok "unfilled denylist ($(basename "$dn")): --require-denylist exits 1"; else bad "--require-denylist with an unfilled denylist ($dn, rc=$rc)"; fi
    rc=0; out=$(scan --strict --allow-unfilled-denylist --denylist "$dn" --exceptions /nonexistent "$clean" 2>&1) || rc=$?
    if [ "$rc" = 0 ] && grep -q '^!!! WARN' <<<"$out"; then ok "unfilled denylist ($(basename "$dn")): --allow-unfilled-denylist accepts it (banner stays)"; else bad "--allow-unfilled-denylist ($dn, rc=$rc)"; fi
  done
  rc=0; out=$(scan --strict --require-denylist --denylist "$tmp/deny-filled" --exceptions /nonexistent "$clean" 2>&1) || rc=$?
  if [ "$rc" = 0 ] && ! grep -q 'UNFILLED' <<<"$out"; then ok "a filled denylist: no banner, --strict --require-denylist exits 0"; else bad "filled denylist (rc=$rc)"; fi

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
export LC_ALL=C

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
raw="$tmp/raw.tsv"
: >"$raw"
T=$(printf '\t')

# a file the scan cannot read is a file it cannot vouch for: fail closed
unreadable=$(cd "$dir" && find . -type f ! -readable -print 2>/dev/null | head -3) || true
[ -z "$unreadable" ] || die "unreadable file(s) in the tree, cannot scan (fail closed): $(printf '%s' "$unreadable" | tr '\n' ' ')"

# ---------------------------------------------------------------------------------------------------
# policy: git hosts allowed in git@host addresses, the binary allow-list, the internal-topology words
# ---------------------------------------------------------------------------------------------------
policy_values() { # KEY : the rest of every "KEY value" line
  [ -r "$policy" ] || return 0
  awk -v k="$1" '{ sub(/\r$/, "") } $1 == k { sub(/^[^[:space:]]+[[:space:]]+/, ""); sub(/[[:space:]]+$/, ""); if ($0 != "") print }' "$policy"
}
githosts=$(policy_values git-host | sed 's/\./\\./g' | paste -sd'|' -)
topology=$(policy_values topology | sed 's/.*/(&)/' | paste -sd'|' -)
binlist="$tmp/binlist.txt"
if [ -r "$policy" ]; then
  awk '{ sub(/\r$/, "") } $1 == "binary" && NF >= 3 { print $2 " " tolower($3) }' "$policy" >"$binlist"
else
  : >"$binlist"
  printf 'note: policy file not readable (%s): no git@ host is allowed, no binary file is allow-listed, rule D02 has no words\n' "$policy" >&2
fi

# ---------------------------------------------------------------------------------------------------
# is the owner denylist filled?  (missing, no active pattern, or only placeholder patterns = unfilled)
# ---------------------------------------------------------------------------------------------------
deny_state=ok
if [ ! -r "$denylist" ]; then
  deny_state="missing"
else
  counts=$(awk '!/^[[:space:]]*(#|$)/ { n++; if (tolower($0) ~ /placeholder/) ph++ } END { print n + 0, ph + 0 }' "$denylist")
  if [ "${counts% *}" = 0 ]; then deny_state="no active pattern"; elif [ "${counts% *}" = "${counts#* }" ]; then deny_state="only placeholder patterns"; fi
fi

# ---------------------------------------------------------------------------------------------------
# collectors: every one appends "rule<TAB>sev<TAB>path<TAB>line" (line 0 = whole file), never a value.
# grep runs with -a (a binary file is scanned as text: a NUL byte hides nothing) and -Z (the file name is
# ended by NUL, so a ':' in a path cannot shift the path:line fields).
# ---------------------------------------------------------------------------------------------------
files="$tmp/files.txt"
(cd "$dir" && find . \( -type f -o -type l \) -print | sed 's#^\./##' | sort) >"$files"
dirs="$tmp/dirs.txt"
(cd "$dir" && find . -mindepth 1 -type d -print | sed 's#^\./##' | sort) >"$dirs"

# stdin: grep -rnaZ output (./path NUL line:text); stdout: path TAB line
to_rows() {
  tr '\0' '\t' | sed -E "s#^\./##; s#^([^$T]*)$T([0-9]+):.*#\1$T\2#" | { grep -E "^[^$T]*$T[0-9]+\$" || true; }
}

name_rule() { # id sev ERE   (matched case-insensitively against every path and directory name)
  { cat "$files"; sed 's#$#/#' "$dirs"; } | { grep -Ei -e "$3" || true; } |
    awk -v r="$1" -v s="$2" '{ sub(/\/$/, ""); print r "\t" s "\t" $0 "\t0" }' >>"$raw"
}

content_rule() { # id sev ERE [path-exclude (lower-case awk ERE)] [1 = case-insensitive]
  local id=$1 sev=$2 ere=$3 pathex=${4:-} ic=${5:-0} fl=-rnEaZ
  [ "$ic" = 1 ] && fl=-rnEaiZ
  {
    (cd "$dir" && grep "$fl" -e "$ere" . 2>/dev/null) || true
  } | to_rows | {
    if [ -n "$pathex" ]; then PX="$pathex" awk -F'\t' 'tolower($1) !~ ENVIRON["PX"]'; else cat; fi
  } | awk -F'\t' -v r="$id" -v s="$sev" 'NF >= 2 { print r "\t" s "\t" $1 "\t" $2 }' >>"$raw"
}

# one finding per MATCH (grep -o): a match is dropped only when the match itself equals EXCLUDE (awk ERE on
# the lower-cased match), never because another thing sits on the same line
match_rule() { # id sev ERE [EXCLUDE] [1 = case-insensitive]
  local id=$1 sev=$2 ere=$3 ex=${4:-} ic=${5:-0} fl=-rnoEaZ
  [ "$ic" = 1 ] && fl=-rnoEaiZ
  {
    (cd "$dir" && grep "$fl" -e "$ere" . 2>/dev/null) || true
  } | tr '\0' '\t' | sed -E 's#^\./##' | EX="$ex" awk -F'\t' -v r="$id" -v s="$sev" '
    NF >= 2 {
      i = index($2, ":"); if (i == 0) next
      m = tolower(substr($2, i + 1))
      if (ENVIRON["EX"] != "" && m ~ ENVIRON["EX"]) next
      print r "\t" s "\t" $1 "\t" substr($2, 1, i - 1)
    }' >>"$raw"
}

fixed_rule() { # id sev PATTERN-FILE   (grep -F -i -f; the file is never printed)
  [ -s "$3" ] || return 0
  {
    (cd "$dir" && grep -rnFiaZ -f "$3" . 2>/dev/null) || true
  } | to_rows | awk -F'\t' -v r="$1" -v s="$2" 'NF >= 2 { print r "\t" s "\t" $1 "\t" $2 }' >>"$raw"
}

email_rule() { # id sev   (every address-looking string, minus placeholders and the policy's git hosts)
  local fake='@(([a-z0-9.-]*\.)?example\.(com|org|net)|[a-z0-9.-]*\.invalid|localhost|[a-z0-9.-]*noreply\.github\.com|anthropic\.com)$'
  [ -z "$githosts" ] || fake="$fake|^git@($githosts)\$"
  match_rule "$1" "$2" '[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b' "$fake"
}

# B01: a file with a NUL byte is invisible to a text scan; unless the policy lists it (path + sha256) it fails
bin_rule() {
  local probe="$tmp/nul.probe" listed="$tmp/nul.list" rc=0 p h
  printf 'a\0b\n' >"$probe"
  grep -qaP '\x00' "$probe" || die "grep -P is not usable here: the NUL-byte rule (B01) cannot run (fail closed)"
  (cd "$dir" && grep -rlaZP '\x00' . 2>/dev/null) >"$listed" || rc=$?
  [ "$rc" -le 1 ] || die "binary detection failed (grep exit $rc): fail closed"
  while IFS= read -r -d '' p; do
    p=${p#./}
    h=$(sha256sum <"$dir/$p" | cut -d' ' -f1)
    if grep -qxF -- "$p $h" "$binlist"; then continue; fi
    printf 'B01\tFAIL\t%s\t0\n' "$p"
  done <"$listed" >>"$raw"
}

# -- names ------------------------------------------------------------------------------------------
name_rule N01 FAIL '(^|/)(\.env(\.[^/]*)?|[^/]*\.env)(/|$)'
name_rule N02 FAIL '\.(pem|key|p12|pfx|jks|keystore|kdbx|gpg|ppk)$|(^|/)id_(rsa|dsa|ecdsa|ed25519)|(^|/)(\.netrc|\.npmrc|credentials\.json)$'
name_rule N03 FAIL '\.mmdb$'
name_rule N04 FAIL '(^|/)\.claude(/|$)|(^|/)\.mcp\.json$|(^|/)\.leasevibe'
name_rule N05 FAIL '(^|/)(claude|agents|task)\.md$'
name_rule N06 FAIL '(^|/)(docs|stack)/'
name_rule N07 FAIL '^(rust-backend|frontend|agent-downloads)/|^docker/(geoip|keycloak)/|^tests/e2e/|(^|/)docker-compose[^/]*$|(^|/)Dockerfile\.(production|services|tests|assemble)$|\.drawio$|realm\.json$|cleanup-ghcr'
name_rule S03 FAIL '(^|/)\.git(/|$)'
# a file name with a newline or a tab would break every path:line record: it never belongs in a public tree
(cd "$dir" && find . \( -name "*
*" -o -name "*$T*" \) -print0) | tr '\0\n\t' '\n??' | sed 's#^\./##' | awk 'NF { print "N08\tFAIL\t" $0 "\t0" }' >>"$raw"
bin_rule
# a path the owner denylist names (the same patterns are applied to contents below)
if [ -r "$denylist" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in '' | '#'*) continue ;; esac
    id=${line%%[[:space:]]*}
    pat=${line#"$id"}
    pat=${pat#"${pat%%[![:space:]]*}"}
    [ -n "$pat" ] || continue
    name_rule "DENY-${id#DENY-}" FAIL "$pat"
    content_rule "DENY-${id#DENY-}" FAIL "$pat" '' 1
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
content_rule C08 WARN '(password|passwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|token)[A-Za-z0-9_]*["'"'"']?[[:space:]]*[:=][[:space:]]*["'"'"'][A-Za-z0-9+/_=.-]{12,}["'"'"']' '' 1
content_rule C09 WARN '[a-z][a-z0-9+.-]*://[^/[:space:]:@]+:[^/[:space:]@]{3,}@[A-Za-z0-9.-]+'

# -- identity and infrastructure --------------------------------------------------------------------
content_rule I01 FAIL 'neemle|pg\.lite' '' 1
content_rule I02 WARN 'vezha\.io' '' 1
# per match: the documented default endpoint is the only vezha.io host that passes, and only as the whole host
match_rule I03 FAIL '([A-Za-z0-9-]+\.)+vezha\.io(\.[A-Za-z0-9-]+)*' '^grpc\.app\.vezha\.io$' 1
# The revocation variable is flagged only when it is switched OFF (assigned false, 0, no or off in an ENV, ARG
# or assignment); the safe default form `ARG CARGO_HTTP_CHECK_REVOKE=true` is allowed (VEZHA-58 B1).
content_rule I04 FAIL '\.docker-certs|custom-ca\.crt|corporate[ -]proxy|CARGO_HTTP_CHECK_REVOKE[[:space:]=]+["'"'"']?(false|0|no|off)([^A-Za-z0-9]|$)' '' 1
# a private address is a finding anywhere except in a test path: a whole `tests` or `fixtures` directory, a
# `*_tests.rs`, `test_*.rs` or `*.test.*` file name (a substring such as `latest` or `contest` does not count).
# KNOWN BLIND SPOT, decided (VEZHA-59 QA Q7): a REAL private address inside such a test path is not reported. The agent's
# tests carry RFC 1918 literals as endpoint-scheme inputs by the dozen (10.0.0.1, 192.168.1.10, 172.16.0.1); widening the
# rule to test paths would flood the scan with findings, each needing a hash-bound exception line. What covers the gap: the
# 7 reviewed I05 entries of scan-exceptions.txt (literals in non-test files), and the QA leak hunt over the 171 exported
# files (every IPv4 literal read: TEST-NET and RFC 1918 test inputs only, no real address).
# (test-export-standalone-qa.sh keeps the gap as a case: a *_tests.rs literal stays unreported.)
content_rule I05 FAIL '(^|[^0-9.])(10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3})([^0-9]|$)' '(^|/)(tests|fixtures)/|(^|/)[^/]*_tests\.rs$|(^|/)test_[^/]*\.rs$|(^|/)[^/]*\.test\.[^/]*$'
email_rule I06 FAIL
content_rule I09 WARN 'Co-Authored-By|Generated with \[?Claude|claude\.ai/code' '' 1

# -- identities derived from the repository history (never printed) ---------------------------------
if [ -n "$idrepo" ]; then
  [ -d "$idrepo" ] || die "--git-identities: not a directory: $idrepo"
  all="$tmp/idents.txt"
  git -C "$idrepo" log --format='%ae%n%ce' "$rev" 2>/dev/null >"$all.raw" || die "--git-identities: cannot read the history of the given repository at $rev (fail closed)"
  tr 'A-Z' 'a-z' <"$all.raw" | tr -d '\r' | { grep -E '^[^@ ]+@[^@ ]+\.[a-z]+$' || true; } | sort -u >"$all"
  [ -s "$all" ] || die "--git-identities: the history at $rev has no author address (fail closed)"
  # placeholders and public mail providers are not identities
  fake='@(([a-z0-9.-]*\.)?example\.(com|org|net)|[a-z0-9.-]*\.invalid|localhost|[a-z0-9.-]*noreply\.github\.com|anthropic\.com)$|^(noreply|no-reply)@'
  { grep -vE "$fake" "$all" || true; } >"$tmp/id-emails.txt"
  awk -F@ '{ print $2 }' "$tmp/id-emails.txt" | sort -u |
    { grep -vE '^(gmail|googlemail|outlook|hotmail|live|yahoo|icloud|me|proton|protonmail|pm|gmx|web|mail|yandex|msn|aol)\.[a-z.]+$' || true; } >"$tmp/id-domains.txt"
  fixed_rule I07 FAIL "$tmp/id-emails.txt"
  fixed_rule I08 FAIL "$tmp/id-domains.txt"
  rm -f "$all" "$all.raw" "$tmp/id-emails.txt" "$tmp/id-domains.txt"
fi

# -- internal vocabulary ----------------------------------------------------------------------------
content_rule R01 WARN 'rust-backend/|stack\.env|stack/(stack|DEPLOY)|docker/(geoip|keycloak)|(^|[^A-Za-z])(task|claude|agents)\.md|\.claude/' '' 1
content_rule T01 WARN 'VEZHA-[0-9]+|TASK-[0-9]+|BUG-[0-9]+'
# unfixed-defect markers and owner decisions are internal state of the project, not public documentation
content_rule D01 FAIL 'STILL VULNERABLE|pinned[_-]defect|OWNER DECISION' '' 1
# internal topology words of the policy (service layout, replica counts, internal host names)
[ -z "$topology" ] || content_rule D02 WARN "$topology" '' 1
content_rule D03 WARN 'TODO\(owner\)' '' 1

# ---------------------------------------------------------------------------------------------------
# helper: sha256 of the exact content an exception is bound to (the line; the whole file for line 0)
# ---------------------------------------------------------------------------------------------------
line_hash() { # path line
  local f="$dir/$1"
  if [ "$2" = 0 ]; then
    if [ -f "$f" ]; then sha256sum <"$f"; else printf '%s' "$1" | sha256sum; fi
  else
    sed -n "${2}p" "$f" | sha256sum
  fi | cut -d' ' -f1
}

raws="$tmp/raw.sorted.tsv"
sort -u -t "$T" -k1,1 -k3,3 -k4,4n "$raw" >"$raws"

# exception entries: valid ones (with hash=) and legacy ones (no hash=, ignored)
exc="$tmp/exc.tsv"
legacy="$tmp/exc-legacy.tsv"
: >"$exc"
: >"$legacy"
# The awk program that sorts the exceptions file into hash-bound entries and legacy ones. It must NOT use an interval expression
# (`[0-9a-f]{64}`): mawk 1.3.4, the default awk of Debian bookworm, has none and reads `{64}` as literal text, so the pattern
# never matched, EVERY hash-bound exception was read as a legacy (ignored) one and the 41 reviewed findings failed the export
# (S-RAW-0 QA finding 12). The length and character checks below are POSIX awk and mean the same in every awk. The preflight that
# follows feeds the program one valid line and REFUSES to go on when it does not come out as a hash-bound exception, so that no
# awk (or no later edit of the program) can silently ignore the list.
exc_awk='
    { sub(/\r$/, "") }
    /^[[:space:]]*(#|$)/ { next }
    {
      n = split($0, f, /[[:space:]]+/)
      if (n >= 4 && length(f[4]) == 69 && substr(f[4], 1, 5) == "hash=" && substr(f[4], 6) ~ /^[0-9a-f]+$/ && f[3] ~ /^[0-9]+$/) { print f[1] "\t" f[2] "\t" f[3] "\t" substr(f[4], 6) > exc; next }
      reason = $0
      for (i = 0; i < 3; i++) sub(/^[[:space:]]*[^[:space:]]+[[:space:]]*/, "", reason)
      print f[1] "\t" f[2] "\t" f[3] "\t" reason > legacy
    }'
preflight_hash=$(printf '%064d' 0)
preflight=$(printf 'C01  a/b  7  hash=%s  why\n' "$preflight_hash" | awk -v exc=/dev/stdout -v legacy=/dev/null "$exc_awk" 2>/dev/null || true)
if [ "$preflight" != "$(printf 'C01\ta/b\t7\t%s' "$preflight_hash")" ]; then
  echo "scan.sh: FAIL: the awk on PATH ($(awk -W version 2>&1 | head -n 1 || true)) does not read a hash-bound entry of the exceptions file as one, so every exception would be ignored silently and the reviewed findings would fail the export. Install gawk (or a POSIX awk) and run again." >&2
  exit 2
fi
if [ -r "$exceptions" ]; then
  awk -v exc="$exc" -v legacy="$legacy" "$exc_awk" "$exceptions"
fi

# --suggest-exception: complete the hash-less entries, template the other FAIL findings, report nothing else
if [ "$suggest" = 1 ]; then
  printf '# review every line (read the finding in the file), then paste it into the exceptions file\n'
  awk -F'\t' -v exc="$exc" -v legacy="$legacy" '
    BEGIN {
      while ((getline l < exc) > 0) { split(l, f, "\t"); valid[f[1] SUBSEP f[2] SUBSEP f[3]] = 1 }
      while ((getline l < legacy) > 0) { split(l, f, "\t"); reason = l; for (i = 0; i < 3; i++) sub(/^[^\t]*\t/, "", reason); leg[f[1] SUBSEP f[2] SUBSEP f[3]] = reason }
    }
    {
      k = $1 SUBSEP $3 SUBSEP $4; ks = $1 SUBSEP $3 SUBSEP "*"
      if (k in valid) next
      if (k in leg) print $1 "\t" $3 "\t" $4 "\t" leg[k]
      else if (ks in leg) print $1 "\t" $3 "\t" $4 "\t" leg[ks]
      else if ($2 == "FAIL") print $1 "\t" $3 "\t" $4 "\tTODO-reason: say why this is not a secret, without the value"
    }' "$raws" | while IFS="$T" read -r r p ln reason; do
    printf '%s  %s  %s  hash=%s  %s\n' "$r" "$p" "$ln" "$(line_hash "$p" "$ln")" "$reason"
  done
  exit 0
fi

# ---------------------------------------------------------------------------------------------------
# exceptions (bound to the exact line content), the ratchet, then the report
# ---------------------------------------------------------------------------------------------------
final="$tmp/final.tsv"
skipped="$tmp/skipped.tsv"
cand="$tmp/cand.tsv"
notes="$tmp/notes.txt"
: >"$skipped"
: >"$final"
: >"$notes"
awk -F'\t' -v exc="$exc" -v final="$final" -v cand="$cand" '
  BEGIN { while ((getline l < exc) > 0) { split(l, f, "\t"); ex[f[1] SUBSEP f[2] SUBSEP f[3]] = f[4] } }
  { k = $1 SUBSEP $3 SUBSEP $4; if (k in ex) print $0 "\t" ex[k] > cand; else print $0 > final }' "$raws"
if [ -s "$cand" ]; then
  while IFS="$T" read -r r s p ln want; do
    if [ "$(line_hash "$p" "$ln")" = "$want" ]; then
      printf '%s\t%s\n' "$r" "$s" >>"$skipped"
    else
      printf '%s\t%s\t%s\t%s\n' "$r" "$s" "$p" "$ln" >>"$final"
      printf 'excepted line changed, finding stays: %s %s:%s\n' "$r" "$p" "$ln" >>"$notes"
    fi
  done <"$cand"
fi
nlegacy=$(wc -l <"$legacy" | tr -d ' ')
[ "$nlegacy" = 0 ] || printf '%s exception entr%s without a valid hash= field IGNORED (their findings stay; run --suggest-exception)\n' "$nlegacy" "$([ "$nlegacy" = 1 ] && echo y || echo ies)" >>"$notes"
sort -u -t "$T" -k1,1 -k3,3 -k4,4n "$final" -o "$final"

# ratchet: findings accepted per rule and file (never more than the recorded count)
knownrows="$tmp/known.tsv"
final2="$tmp/final2.tsv"
: >"$knownrows"
: >"$final2"
if [ -r "$known" ]; then
  awk -F'\t' -v kf="$known" -v kout="$knownrows" -v notes="$notes" '
    BEGIN {
      while ((getline l < kf) > 0) {
        sub(/\r$/, "", l)
        if (l ~ /^[[:space:]]*(#|$)/) continue
        n = split(l, f, /[[:space:]]+/)
        if (n >= 3 && f[3] ~ /^[0-9]+$/) kn[f[1] SUBSEP f[2]] = f[3] + 0
      }
    }
    NR == FNR { cnt[$1 SUBSEP $3]++; next }
    {
      k = $1 SUBSEP $3
      if ((k in kn) && cnt[k] <= kn[k]) { print $1 "\t" $2 > kout; next }
      if (k in kn && !(k in said)) { said[k] = 1; split(k, kk, SUBSEP); print "ratchet exceeded: " kk[1] " " kk[2] " has " cnt[k] " finding lines, " kn[k] " accepted: all of them are reported" > notes }
      print
    }
    END {
      for (k in kn) if (cnt[k] + 0 < kn[k]) { split(k, kk, SUBSEP); print "ratchet can be lowered: " kk[1] " " kk[2] " now " cnt[k] + 0 ", accepted " kn[k] > notes }
    }' "$final" "$final" >"$final2"
else
  cp "$final" "$final2"
fi
final=$final2

nfail=$(awk -F'\t' '$2 == "FAIL"' "$final" | wc -l | tr -d ' ')
nwarn=$(awk -F'\t' '$2 == "WARN"' "$final" | wc -l | tr -d ' ')
nskip=$(wc -l <"$skipped" | tr -d ' ')
nknown=$(wc -l <"$knownrows" | tr -d ' ')

printf 'scan: %s (%s files)\n' "$dir" "$(wc -l <"$files" | tr -d ' ')"
if [ "$deny_state" != ok ]; then
  printf '!!! WARN: the owner denylist is UNFILLED (%s: %s): the DENY-* rules (employer, personal names) did NOT run.\n' "$denylist" "$deny_state"
  printf '!!! Fill it on the export machine; only %s accepts this state.\n' "--allow-unfilled-denylist"
fi
awk -F'\t' '$2 == "FAIL" { printf "FAIL  %s  %s%s\n", $1, $3, ($4 > 0 ? ":" $4 : "") }' "$final"
if [ "$verbose" = 1 ]; then
  awk -F'\t' '$2 == "WARN" { printf "WARN  %s  %s%s\n", $1, $3, ($4 > 0 ? ":" $4 : "") }' "$final"
fi
if [ -s "$notes" ]; then
  printf '\n'
  sed 's/^/NOTE  /' "$notes"
fi
printf '\nSUMMARY (rule, severity, findings, files, excepted, known)\n'
awk -F'\t' -v skipped="$skipped" -v knownf="$knownrows" '
  BEGIN {
    while ((getline l < skipped) > 0) { split(l, f, "\t"); ex[f[1]]++; seen[f[1]] = f[2] }
    while ((getline l < knownf) > 0) { split(l, f, "\t"); kn[f[1]]++; seen[f[1]] = f[2] }
  }
  { n[$1]++; sev[$1] = $2; key = $1 SUBSEP $3; if (!(key in fs)) { fs[key] = 1; nf[$1]++ } }
  END {
    for (r in ex) if (!(r in n)) { n[r] = 0; sev[r] = seen[r]; nf[r] = 0 }
    for (r in kn) if (!(r in n)) { n[r] = 0; sev[r] = seen[r]; nf[r] = 0 }
    for (r in n) printf "%s %s %d %d %d %d\n", r, sev[r], n[r], nf[r], ex[r] + 0, kn[r] + 0
  }' "$final" | sort | awk '{ printf "%-12s %-5s %6s %6s %6s %6s\n", $1, $2, $3, $4, $5, $6 }'
if [ "$nfail" = 0 ] && [ "$nwarn" = 0 ] && [ "$nskip" = 0 ] && [ "$nknown" = 0 ]; then printf '(no findings)\n'; fi

rc=0
why=""
if [ "$nfail" -gt 0 ]; then rc=1; fi
if [ "$strict" = 1 ] && [ "$nwarn" -gt 0 ]; then rc=1; why="$why, WARN counted by --strict"; fi
if [ "$deny_state" != ok ] && [ "$allow_unfilled" = 0 ] && { [ "$strict" = 1 ] || [ "$require_deny" = 1 ]; }; then
  rc=1; why="$why, denylist unfilled"
fi
if [ "$rc" = 0 ]; then
  printf '\nRESULT: PASS (%s FAIL, %s WARN, %s excepted, %s known)\n' "$nfail" "$nwarn" "$nskip" "$nknown"
else
  printf '\nRESULT: FAIL (%s FAIL, %s WARN, %s excepted, %s known%s)\n' "$nfail" "$nwarn" "$nskip" "$nknown" "$why"
fi
exit "$rc"
