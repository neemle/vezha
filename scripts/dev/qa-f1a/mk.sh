#!/bin/bash
# mk.sh COMMIT DIR : lay out a fresh git-archive tree and touch every .rs file
set -e
c="$1"; d="$2"
mkdir -p "$d"
tar -xf "/arc/$c.tar" -C "$d"
find "$d" -name '*.rs' -exec touch {} +
echo "tree $c at $d: $(find "$d" -name '*.rs' | wc -l) rs files"
