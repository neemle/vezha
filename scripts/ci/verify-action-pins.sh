#!/usr/bin/env bash
# Re-verify every pinned GitHub Action against UPSTREAM (VEZHA-245). Run by hand; NOT part of CI.
#
#   verify-action-pins.sh            check every pin under .github/ with the gh CLI (needs `gh auth login`)
#   verify-action-pins.sh --parse [FILE...]
#                                    only print the pins read from the files (no network, no gh):
#                                    repo<TAB>sha<TAB>tag<TAB>major<TAB>date, one line per distinct pin
#
# check-ci-guards.sh only proves that a `uses:` has the FORM of a 40-hex commit SHA. It cannot know
# that the SHA is the commit the trailing comment (`# v4.4.0 (v4), 2026-07-16`) names, nor that it is
# part of the upstream repository's own history. GitHub resolves a commit that exists only in a FORK of
# the action's repository for `uses: owner/repo@<that sha>`, so "the commit exists in OWNER/REPO" proves
# nothing on its own. For each distinct pin this script therefore checks, with `gh api`:
#   1. the commit exists (repos/O/R/commits/SHA) and its committer date is the date in the comment;
#   2. the tag (or branch) named first in the comment resolves, an annotated tag dereferenced, to
#      exactly that commit;
#   3. compare/<tag-or-branch>...SHA is `identical`, or `behind` for a branch (an older commit of the
#      branch); `diverged` or `ahead` is a commit outside that history: a fork-network commit.
# The floating major in the comment `(v4)` is reported (does it still point at the pinned commit?) but a
# moved major is not a failure: it is what Dependabot bumps.
# Exit: 0 every pin verified, 1 at least one pin failed, 2 usage error or gh missing.
set -u

parse_pins() {
  # stdin: lines of one file; prints "repo sha comment" per third-party uses: line pinned by a 40-hex SHA
  sed -nE "s/^[[:space:]]*(-[[:space:]]+)*uses:[[:space:]]*[\"']?([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)(\/[^@ ]*)?@([0-9a-f]{40})[\"']?[[:space:]]*(#[[:space:]]*(.*))?\$/\2 \4 \6/p" | tr -d '\r'
}

list_pins() {
  local f line repo sha comment tag major date
  for f in "$@"; do
    parse_pins < "$f" | while IFS= read -r line; do
      repo=${line%% *}; line=${line#* }
      sha=${line%% *}; comment=${line#"$sha"}; comment=${comment# }
      tag=${comment%%[ ,]*}
      major=''; date=''
      case "$comment" in *'('*')'*) major=${comment#*\(}; major=${major%%\)*} ;; esac
      date=$(printf '%s\n' "$comment" | sed -nE 's/.*([0-9]{4}-[0-9]{2}-[0-9]{2}).*/\1/p')
      # an empty field is written as "-": read with a tab IFS would otherwise swallow the empty field
      printf '%s\t%s\t%s\t%s\t%s\n' "$repo" "$sha" "${tag:--}" "${major:--}" "${date:--}"
    done
  done | sort -u
}

if [ "${1:-}" = "--parse" ]; then
  shift
  if [ "$#" -eq 0 ]; then
    set -- $(find .github \( -type f -o -type l \) \( -name '*.yml' -o -name '*.yaml' \) | sort)
  fi
  list_pins "$@"
  exit 0
fi
[ "$#" -eq 0 ] || { echo "usage: $0 [--parse [FILE...]]" >&2; exit 2; }
command -v gh >/dev/null 2>&1 || { echo "verify-action-pins: gh (the GitHub CLI) is not installed or not on PATH" >&2; exit 2; }

# the commit a tag or branch points to; an annotated tag is dereferenced; empty when it does not exist
resolve_ref() {
  local repo=$1 kind=$2 name=$3 t s n=0
  t=$(gh api "repos/$repo/git/ref/$kind/$name" --jq .object.type 2>/dev/null) || return 0
  s=$(gh api "repos/$repo/git/ref/$kind/$name" --jq .object.sha 2>/dev/null) || return 0
  while [ "$t" = tag ] && [ "$n" -lt 5 ]; do
    t=$(gh api "repos/$repo/git/tags/$s" --jq .object.type) || return 0
    s=$(gh api "repos/$repo/git/tags/$s" --jq .object.sha) || return 0
    n=$((n + 1))
  done
  printf '%s' "$s"
}

pins=$(list_pins $(find .github \( -type f -o -type l \) \( -name '*.yml' -o -name '*.yaml' \) | sort))
[ -n "$pins" ] || { echo "verify-action-pins: no pinned uses: found under .github" >&2; exit 1; }

failed=0
total=0
while IFS=$'\t' read -r repo sha tag major date; do
  total=$((total + 1))
  [ "$tag" != - ] || tag=''
  [ "$major" != - ] || major=''
  [ "$date" != - ] || date=''
  why=''
  got=$(gh api "repos/$repo/commits/$sha" --jq .sha 2>/dev/null) || got=''
  [ "$got" = "$sha" ] || why="$why; the commit does not exist in $repo"
  cdate=$(gh api "repos/$repo/commits/$sha" --jq '.commit.committer.date' 2>/dev/null) || cdate=''
  if [ -n "$date" ] && [ "${cdate%%T*}" != "$date" ]; then why="$why; committer date is ${cdate%%T*}, the comment says $date"; fi
  [ -n "$date" ] || why="$why; no date in the comment"
  kind=''; refsha=''
  if [ -z "$tag" ]; then
    why="$why; no tag or branch in the comment to check against"
  else
    refsha=$(resolve_ref "$repo" tags "$tag"); kind=tag
    if [ -z "$refsha" ]; then refsha=$(resolve_ref "$repo" heads "$tag"); kind=branch; fi
    if [ -z "$refsha" ]; then why="$why; $tag is neither a tag nor a branch of $repo"
    else
      status=$(gh api "repos/$repo/compare/$tag...$sha" --jq .status 2>/dev/null) || status=''
      case "$kind:$status" in
        tag:identical) ;;
        branch:identical|branch:behind) ;;
        *) why="$why; compare $tag...$sha is '${status:-unknown}' (a commit outside the history of $kind $tag: a fork-network commit?)" ;;
      esac
      if [ "$kind" = tag ] && [ "$refsha" != "$sha" ]; then why="$why; tag $tag points at ${refsha:0:12}, not at the pinned commit"; fi
    fi
  fi
  note=''
  if [ -n "$major" ]; then
    m=$(resolve_ref "$repo" tags "$major"); [ -n "$m" ] || m=$(resolve_ref "$repo" heads "$major")
    if [ -z "$m" ]; then note="floating $major: not found"
    elif [ "$m" = "$sha" ]; then note="floating $major: still the same commit"
    else note="floating $major: moved to ${m:0:12}"; fi
  fi
  if [ -n "$why" ]; then failed=$((failed + 1)); echo "FAIL $repo@${sha:0:12} ($tag)${why}"
  else echo "ok   $repo@${sha:0:12} $kind $tag, $date${note:+ ($note)}"; fi
done <<EOF
$pins
EOF
echo "verify-action-pins: $total distinct pin(s), $failed failed"
[ "$failed" -eq 0 ]
