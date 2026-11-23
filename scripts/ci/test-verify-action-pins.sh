#!/usr/bin/env bash
# Self-test of verify-action-pins.sh (VEZHA-245): how it READS the pins, and how it judges the answers
# of the GitHub API. No network and no real gh: a fake `gh` answers from a table (PATH|JQ|OUTPUT).
# The live check against upstream is the script itself, run by hand with a real gh.
#
#   test-verify-action-pins.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
script="$here/verify-action-pins.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# a failure is one line in $tmp/failed (verify runs in a pipeline subshell: a counter would be lost)

ok()  { echo "ok   $1"; }
bad() { echo "FAIL $1"; shift; [ "$#" -eq 0 ] || printf '     | %s\n' "$@"; echo x >> "$tmp/failed"; }
expect_eq() { # LABEL EXPECTED ACTUAL
  if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected: $2" "actual:   $3"; fi
}

S=11d5960a326750d5838078e36cf38b85af677262
T=$(printf '\t')

# --- parsing ------------------------------------------------------------------------------------
mkdir -p "$tmp/p"
cat > "$tmp/p/a.yml" <<EOF
jobs:
  j:
    steps:
      - uses: actions/checkout@$S # v4.4.0 (v4), 2026-07-16
      - name: x
        uses: "owner/repo/sub/dir@$S" # v1.2.3 (v1), 2025-01-02
      - uses: actions/checkout@$S # v4.4.0 (v4), 2026-07-16
      - uses: dtolnay/rust-toolchain@$S # master, 2026-11-15
      - uses: o/nocomment@$S
      - uses: actions/checkout@v4
      - uses: ./.github/actions/local
      - uses: docker://alpine@sha256:$(printf '%064d' 1)
      - uses: o/short@${S%?}
      # - uses: o/commented@$S # v9, 2020-01-01
      - run: echo 'uses: o/inrun@$S # v9'
EOF
out=$(bash "$script" --parse "$tmp/p/a.yml")
expect_eq "parse: a tag, a major and a date; a duplicate is listed once" \
  "actions/checkout${T}$S${T}v4.4.0${T}v4${T}2026-07-16" "$(printf '%s\n' "$out" | grep '^actions/checkout')"
expect_eq "parse: a quoted value with a sub path reads the repo, not the path" \
  "owner/repo${T}$S${T}v1.2.3${T}v1${T}2025-01-02" "$(printf '%s\n' "$out" | grep '^owner/repo')"
expect_eq "parse: a branch comment has no major (empty field written as -)" \
  "dtolnay/rust-toolchain${T}$S${T}master${T}-${T}2026-11-15" "$(printf '%s\n' "$out" | grep '^dtolnay')"
expect_eq "parse: a pin without a comment has empty tag, major and date" \
  "o/nocomment${T}$S${T}-${T}-${T}-" "$(printf '%s\n' "$out" | grep '^o/nocomment')"
expect_eq "parse: tags, local, docker, short SHA, comments and run text are not pins" \
  "4" "$(printf '%s\n' "$out" | wc -l | tr -d ' ')"
printf 'jobs:\r\n  j:\r\n    steps:\r\n      - uses: actions/checkout@%s # v4.4.0 (v4), 2026-07-16\r\n' "$S" > "$tmp/p/crlf.yml"
expect_eq "parse: CRLF line endings do not leak into the fields" \
  "actions/checkout${T}$S${T}v4.4.0${T}v4${T}2026-07-16" "$(bash "$script" --parse "$tmp/p/crlf.yml")"
# the real tree: every pin has a tag, a date and a 40-hex commit
if [ -d "$here/../../.github/workflows" ]; then
  real=$(cd "$here/../.." && bash "$script" --parse)
  n=$(printf '%s\n' "$real" | grep -c .)
  badrows=$(printf '%s\n' "$real" | awk -F'\t' 'length($2) != 40 || $2 ~ /[^0-9a-f]/ || $3 == "-" || $5 == "-" { print }')
  if [ "$n" -ge 1 ] && [ -z "$badrows" ]; then ok "parse: the $n distinct pins of the repository all have a 40-hex commit, a tag and a date"
  else bad "parse: a pin of the repository has no tag or date, or no pin was read" "$badrows"; fi
fi

# --- judging the answers of the API (fake gh) ---------------------------------------------------
mkdir -p "$tmp/bin" "$tmp/w/.github/workflows"
cat > "$tmp/bin/gh" <<'EOF'
#!/usr/bin/env bash
# fake gh: gh api PATH --jq EXPR  ->  the OUTPUT of the table line "PATH|EXPR|OUTPUT"; exit 1 when absent
[ "$1" = api ] || exit 2
p=$2; e=''; [ "${3:-}" = --jq ] && e=$4
while IFS= read -r line; do
  case "$line" in "$p|$e|"*) printf '%s\n' "${line#"$p|$e|"}"; exit 0 ;; esac
done < "$FAKE_TABLE"
exit 1
EOF
chmod +x "$tmp/bin/gh"
printf 'jobs:\n  j:\n    steps:\n      - uses: o/r@%s # v1.2.3 (v1), 2025-01-02\n' "$S" > "$tmp/w/.github/workflows/x.yml"
good_table() {
  cat <<EOF
repos/o/r/commits/$S|.sha|$S
repos/o/r/commits/$S|.commit.committer.date|2025-01-02T10:00:00Z
repos/o/r/git/ref/tags/v1.2.3|.object.type|commit
repos/o/r/git/ref/tags/v1.2.3|.object.sha|$S
repos/o/r/compare/v1.2.3...$S|.status|identical
repos/o/r/git/ref/tags/v1|.object.type|commit
repos/o/r/git/ref/tags/v1|.object.sha|$S
EOF
}
verify() { # LABEL EXPECTED_RC PATTERN  (table on stdin)
  cat > "$tmp/table"
  local out rc
  out=$(cd "$tmp/w" && PATH="$tmp/bin:$PATH" FAKE_TABLE="$tmp/table" bash "$script" 2>&1); rc=$?
  if [ "$rc" -ne "$2" ]; then bad "$1" "expected exit $2, got $rc" "$out"
  elif [ -n "$3" ] && ! printf '%s\n' "$out" | grep -Eq -- "$3"; then bad "$1" "the output does not match '$3'" "$out"
  else ok "$1"; fi
}
good_table | verify "verify: a pin that matches upstream passes" 0 'ok   o/r@.* tag v1.2.3, 2025-01-02 \(floating v1: still the same commit\)'
nines=9999999999999999999999999999999999999999
good_table | grep -v '/commits/.*|\.sha|' | verify "verify: a commit that does not exist fails" 1 'the commit does not exist'
good_table | sed "s#^\(repos/o/r/git/ref/tags/v1\.2\.3|\.object\.sha|\).*#\1$nines#" | verify "verify: a tag that points at another commit fails" 1 'points at 999999999999'
good_table | sed 's/|identical$/|diverged/' | verify "verify: a commit outside the tag history (fork network) fails" 1 'diverged.*fork-network'
good_table | sed 's/|identical$/|ahead/' | verify "verify: a commit AHEAD of the tag fails" 1 "is 'ahead'"
good_table | sed 's/2025-01-02T/2025-01-03T/' | verify "verify: a date that differs from the comment fails" 1 'committer date is 2025-01-03'
good_table | grep -v 'git/ref/tags/v1.2.3' | verify "verify: a comment tag that does not exist fails" 1 'neither a tag nor a branch'
good_table | sed "s#^\(repos/o/r/git/ref/tags/v1|\.object\.sha|\).*#\1$nines#" | verify "verify: a floating major that moved is reported, not a failure" 0 'floating v1: moved to 999999999999'
printf 'jobs:\n  j:\n    steps:\n      - uses: o/r@%s\n' "$S" > "$tmp/w/.github/workflows/x.yml"
good_table | verify "verify: a pin without a comment cannot be verified and fails" 1 'no tag or branch in the comment'
printf 'jobs:\n  j:\n    steps:\n      - uses: o/r@%s # master, 2025-01-02\n' "$S" > "$tmp/w/.github/workflows/x.yml"
{ good_table | grep -v 'git/ref/tags'; cat <<EOF
repos/o/r/git/ref/heads/master|.object.type|commit
repos/o/r/git/ref/heads/master|.object.sha|$(printf '%040d' 5)
repos/o/r/compare/master...$S|.status|behind
EOF
} | verify "verify: a branch pin that is an older commit of the branch passes" 0 'branch master'
{ good_table | grep -v 'git/ref/tags'; cat <<EOF
repos/o/r/git/ref/heads/master|.object.type|commit
repos/o/r/git/ref/heads/master|.object.sha|$(printf '%040d' 5)
repos/o/r/compare/master...$S|.status|diverged
EOF
} | verify "verify: a branch pin that is on no commit of the branch fails" 1 'diverged'
# no gh at all: exit 2 with a message, and --parse still works without it
mkdir -p "$tmp/tools"
for t in sed tr find sort; do ln -s "$(command -v "$t")" "$tmp/tools/$t"; done
out=$(cd "$tmp/w" && PATH="$tmp/tools" "$BASH" "$script" 2>&1); rc=$?
expect_eq "verify: no gh on PATH exits 2" "2" "$rc"
printf '%s\n' "$out" | grep -q 'gh (the GitHub CLI)' && ok "verify: the missing gh is named" || bad "verify: the missing gh is named" "$out"
out=$(cd "$tmp/w" && PATH="$tmp/tools" "$BASH" "$script" --parse 2>&1 | wc -l | tr -d ' ')
expect_eq "verify: --parse needs no gh" "1" "$out"
bash "$script" bogus >/dev/null 2>&1; expect_eq "verify: an unknown argument exits 2" "2" "$?"

failures=0
[ ! -f "$tmp/failed" ] || failures=$(wc -l < "$tmp/failed" | tr -d " ")
if [ "${failures:-0}" -ne 0 ]; then echo "test-verify-action-pins: $failures case(s) FAILED"; exit 1; fi
echo "test-verify-action-pins: all cases behave as expected"
