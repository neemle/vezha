#!/usr/bin/env bash
# The PROOF of the two `manual:` rows of ci/sql-lint/corpus.txt (VEZHA-29 S-RAW-12e, QF-5 of the S-RAW-12d QA; rulebook 803.9: a claim is proven by running it).
#
#   test-get-result-external-macros.sh
#
#   x01  a `macro_rules!` of ANOTHER crate that expands to a banned reader (`diesel_async::RunQueryDsl::get_result`)
#   x02  a function-like proc macro of ANOTHER crate that builds the call from a STRING (`format!(..).parse()`: no reader word in any source text)
#
# The corpus of check-sql-lint.sh is ONE file of the adapter, so it cannot hold a second crate. This script does what the S-RAW-12d QA did by hand and
# fails when the claim of the table stops being true: it copies rust-backend to a throw-away directory, adds the two crates and a test target of the
# adapter that uses them, runs clippy with EXACTLY the flags and the config of check-sql-lint.sh (`-A clippy::all --force-warn
# clippy::disallowed_methods ..`, CLIPPY_CONF_DIR=ci/sql-lint) and requires a report of `diesel_async::RunQueryDsl::get_result` whose expansion is
# `zz_x01!` and one whose expansion is `zz_x02!`. The text scan (tests/get_result_on_writes.rs) cannot see x02 (the word is built at run time of the
# compiler) and names x01's reader where the macro is defined; the compiler layer is the judge of both (ci/README.md, NOT PROVEN 6).
#
# Needs bash, python3, cargo with the pinned toolchain and the registry of rust-backend/Cargo.lock (about 3 to 10 minutes cold; CARGO_TARGET_DIR is
# honoured so that a warm target directory makes it a minute). It reads nothing outside the repository and writes nothing into it. Not a CI step
# (a by-hand proof, like the mutant runners); it is a guard path (scripts/ci/test-get-result-*: baseline-guard.sh).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
fail() { echo "test-get-result-external-macros: FAIL: $*" >&2; exit 1; }

tar -C "$root" --exclude=rust-backend/target -cf - rust-backend | tar -C "$work" -xf -
ws="$work/rust-backend"

# x01: the macro_rules! crate
mkdir -p "$ws/zz_x_macros/src" "$ws/zz_x_proc/src"
cat >"$ws/zz_x_macros/Cargo.toml" <<'TOML'
[package]
name = "zz_x_macros"
version = "0.0.0"
edition = "2024"
publish = false
TOML
cat >"$ws/zz_x_macros/src/lib.rs" <<'RS'
#[macro_export]
macro_rules! zz_x01 {
    ($q:expr, $c:expr) => {
        diesel_async::RunQueryDsl::get_result($q, $c)
    };
}
RS

# x02: the proc-macro crate; the call is built from a string, so no source text of any crate holds the reader's name whole
cat >"$ws/zz_x_proc/Cargo.toml" <<'TOML'
[package]
name = "zz_x_proc"
version = "0.0.0"
edition = "2024"
publish = false

[lib]
proc-macro = true
TOML
cat >"$ws/zz_x_proc/src/lib.rs" <<'RS'
use proc_macro::TokenStream;

#[proc_macro]
pub fn zz_x02(_input: TokenStream) -> TokenStream {
    let name = ["get", "result"].join("_");
    format!("diesel::delete(zz_x::table).returning(zz_x::id).{name}::<i64>(c)")
        .parse()
        .expect("the call parses")
}
RS

# the adapter's test target that uses them
adapter="$ws/crates/vezha-adapter-postgres"
cat >>"$adapter/Cargo.toml" <<'TOML'

[dev-dependencies.zz_x_macros]
path = "../../zz_x_macros"

[dev-dependencies.zz_x_proc]
path = "../../zz_x_proc"
TOML
cat >"$adapter/tests/zz_x_external.rs" <<'RS'
#![allow(dead_code, unused)]
use diesel::prelude::*;
use diesel_async::{AsyncPgConnection, RunQueryDsl};

diesel::table! {
    zz_x (id) {
        id -> BigInt,
    }
}

// x01: a macro_rules! of another crate
pub async fn x01_macro_rules_of_another_crate(c: &mut AsyncPgConnection) -> QueryResult<i64> {
    let r: QueryResult<i64> = zz_x_macros::zz_x01!(diesel::delete(zz_x::table).returning(zz_x::id), c).await;
    r
}

// x02: a function-like proc macro of another crate, the call built from a string
pub async fn x02_proc_macro_of_another_crate(c: &mut AsyncPgConnection) -> QueryResult<i64> {
    zz_x_proc::zz_x02!().await
}
RS

FLAGS=(-A clippy::all --force-warn clippy::disallowed_methods --force-warn clippy::disallowed_types --force-warn clippy::disallowed_macros --force-warn unsafe_code)
export CARGO_TERM_COLOR=never CLIPPY_CONF_DIR="$root/ci/sql-lint"
if ! (cd "$ws" && cargo clippy -p vezha-adapter-postgres --test zz_x_external --message-format=json -- "${FLAGS[@]}") >"$work/clippy.json" 2>"$work/clippy.err"; then
  tail -n 40 "$work/clippy.err" >&2
  fail "cargo clippy did not finish (a compile error in the throw-away crates, or the toolchain is not the pinned one)"
fi

cat >"$work/check.py" <<'PY'
import json
import sys

READER = "diesel_async::RunQueryDsl::get_result"


def macros_of(node, found):
    """every `macro_decl_name` below `node` (the expansion chain of a span)"""
    if isinstance(node, dict):
        name = node.get("macro_decl_name")
        if isinstance(name, str):
            found.add(name)
        for value in node.values():
            macros_of(value, found)
    elif isinstance(node, list):
        for value in node:
            macros_of(value, found)


reported = set()
reports = 0
with open(sys.argv[1], encoding="utf-8") as handle:
    for line in handle:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        message = event.get("message") if event.get("reason") == "compiler-message" else None
        if not message or (message.get("code") or {}).get("code") != "clippy::disallowed_methods" or READER not in message.get("message", ""):
            continue
        reports += 1
        here = set()
        macros_of(message.get("spans", []), here)
        macros_of(message.get("children", []), here)
        reported |= here
        primary = [f"{s['file_name']}:{s['line_start']}" for s in message.get("spans", []) if s.get("is_primary")]
        print(f"test-get-result-external-macros: report at {primary}, expansion chain {sorted(here)}")
expected = (("x01", "zz_x_macros::zz_x01!"), ("x02", "zz_x_proc::zz_x02!"))
missing = [shape for shape, macro in expected if macro not in reported]
for shape, macro in expected:
    print(f"test-get-result-external-macros: {shape}: {'REPORTED' if macro in reported else 'NOT REPORTED'} (expansion {macro}), {reports} report(s) of {READER} in all")
sys.exit(1 if missing else 0)
PY
python3 -I "$work/check.py" "$work/clippy.json" || fail "a macro of another crate is no longer reported by the compiler layer: the rows x01 / x02 of ci/sql-lint/corpus.txt are untrue"
echo "test-get-result-external-macros: OK (x01 and x02 are reported by the compiler layer)"
