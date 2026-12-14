#!/usr/bin/env bash
# qasraw0d-reset.sh: put /w back to the pristine copy (modified files copied back from /pristine, files that /pristine does not have removed by name,
# the index rebuilt from HEAD). `qasraw0d-plant-done.sh` (git add -A) is what makes a planted new file visible to `git ls-files`.
cd /w || exit 1
git read-tree HEAD
for f in $(git ls-files --others --exclude-standard | grep -v __pycache__); do rm -f "/w/$f"; done
for f in $(git diff --name-only); do
  if [ -e "/pristine/$f" ]; then cp "/pristine/$f" "/w/$f"; else rm -f "/w/$f"; fi
done
git status --short | grep -v __pycache__ || true
echo reset-done
