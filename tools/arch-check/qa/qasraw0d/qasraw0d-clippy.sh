#!/usr/bin/env bash
# qasraw0d-clippy.sh TARGETDIR OUTFILE [cargo clippy args...]   (cwd must be the tree root; runs the guard's production flags)
set -u
tgt=$1; out=$2; shift 2
export CARGO_TERM_COLOR=never CLIPPY_CONF_DIR=${CLIPPY_CONF_DIR:-$PWD/ci/sql-lint} CARGO_TARGET_DIR=$tgt
cd "${QA_WS:-rust-backend}"
cargo clippy --locked "$@" --message-format=json -- -A clippy::all --force-warn clippy::disallowed_methods --force-warn clippy::disallowed_types --force-warn clippy::disallowed_macros --force-warn unsafe_code >"$out" 2>"$out.err"
echo "exit=$?"
tail -n 5 "$out.err"
