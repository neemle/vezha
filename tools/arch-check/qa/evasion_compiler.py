#!/usr/bin/env python3
"""S-RAW-0c: the evasion campaign against the COMPILER guard (clippy `disallowed-*` of ci/sql-lint/clippy.toml, configured and run the
way scripts/ci/check-sql-lint.sh runs it: `CLIPPY_CONF_DIR=ci/sql-lint`, `--force-warn` of the three lints).

`evasion.py` (279 shapes) and `evasion2.py` (177) plant raw-SQL shapes as modules `c_<id>.rs` in a throw-away two-crate tree and say
which rule of the text scan reported each. This script takes THAT tree and judges every `crates/*/src/c_*.rs` module by the compiler:

  1. one cargo build of a scratch crate that depends on diesel 2.4.0, diesel-async 0.10.0 and tokio-postgres 0.7.18 (the versions of
     rust-backend/Cargo.lock, which seeds the scratch lock) yields the `.rmeta` files of the dependencies;
  2. every module is compiled ALONE by `clippy-driver` against them, behind a prelude of imports, so a shape that does not compile (an
     unresolved crate, a shape written for the scan only) cannot hide the others;
  3. the verdict is `FLAGGED` (clippy reported a listed path inside the module, the hits inside diesel's own macros excluded as
     check-sql-lint.sh excludes them), `CLEAN` (it compiles, nothing is reported) or `NOCOMPILE` (with the first error).

usage: python3 evasion_compiler.py <tree built by evasion.py or evasion2.py> <NEW work directory> <repo root> <CARGO_TARGET_DIR>

It never deletes anything (a work directory that exists is refused). Needs cargo, clippy-driver and a warm registry (or network).
"""
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys

PRELUDE = """#![allow(unused, dead_code, clippy::all, unexpected_cfgs, unused_imports, ambiguous_glob_reexports)]
use diesel::prelude::*;
use diesel::sql_types::*;
use diesel::connection::SimpleConnection;
use diesel::pg::{Pg, PgQueryBuilder};
use diesel::query_builder::{AstPass, QueryBuilder, QueryFragment};
use diesel_async::{AsyncPgConnection, AsyncPgConnection as Conn, SimpleAsyncConnection};
use tokio_postgres::Client as C;
use tokio_postgres::Client;
use tokio_postgres::{GenericClient, NoTls};
type Tx<'a> = tokio_postgres::Transaction<'a>;
"""
SCRATCH = """[package]
name = "scratch"
version = "0.0.0"
edition = "2024"

[workspace]

[dependencies]
diesel = { version = "=2.4.0", default-features = false, features = ["postgres_backend", "time", "uuid", "serde_json", "32-column-tables"] }
diesel-async = { version = "=0.10.0", default-features = false, features = ["postgres", "deadpool"] }
tokio-postgres = "=0.7.18"
# the crates the sink shapes name (process spawning, foreign functions, dlopen): they are NOT dependencies of the workspace, they are here
# only so that the shapes that use them compile and can be judged by the guard (`unsafe_code`, the process paths)
libc = "0.2"
libloading = "0.8"
nix = { version = "0.29", features = ["process"] }
tokio = { version = "1", features = ["process", "rt", "macros"] }
duct = "0.13"
xshell = "0.2"
"""
FLAGS = ["-A", "clippy::all", "--force-warn", "clippy::disallowed_methods", "--force-warn", "clippy::disallowed_types",
         "--force-warn", "clippy::disallowed_macros", "--force-warn", "unsafe_code"]
DIESEL_HOME = re.compile(r"[/\\]registry[/\\]src[/\\][^/\\]+[/\\]diesel(_derives)?-\d")


def main(tree, work, repo, target):
    if os.path.exists(work):
        sys.exit(f"{work} exists: give a NEW directory (this script never deletes anything)")
    os.makedirs(os.path.join(work, "scratch", "src"))
    with open(os.path.join(work, "scratch", "Cargo.toml"), "w") as fh:
        fh.write(SCRATCH)
    with open(os.path.join(work, "scratch", "src", "lib.rs"), "w") as fh:
        fh.write("pub fn f() {}\n")
    with open(os.path.join(repo, "rust-backend", "Cargo.lock")) as src, open(os.path.join(work, "scratch", "Cargo.lock"), "w") as dst:
        dst.write(src.read())
    env = dict(os.environ, CARGO_TARGET_DIR=target, CLIPPY_CONF_DIR=os.path.join(repo, "ci", "sql-lint"), CARGO_TERM_COLOR="never")
    r = subprocess.run(["cargo", "check", "--manifest-path", os.path.join(work, "scratch", "Cargo.toml"), "--message-format=json"],
                       capture_output=True, text=True, env=env)
    externs = {}
    dep_dirs = set()
    for line in r.stdout.splitlines():
        try:
            m = json.loads(line)
        except ValueError:
            continue
        if m.get("reason") == "compiler-artifact":
            name = m["target"]["name"].replace("-", "_")
            for f in m.get("filenames", []):
                dep_dirs.add(os.path.dirname(f))
                if f.endswith((".rmeta", ".rlib")) and name in ("diesel", "diesel_async", "tokio_postgres", "libc", "libloading", "nix", "tokio", "duct", "xshell"):
                    externs[name] = f
    if not {"diesel", "diesel_async", "tokio_postgres"} <= set(externs):
        sys.exit("the scratch build did not yield the three dependencies:\n" + r.stderr[-1500:])
    sysroot = subprocess.run(["rustc", "--print", "sysroot"], capture_output=True, text=True).stdout.strip()
    modules = []
    for base, _, names in os.walk(os.path.join(tree, "crates")):
        for name in sorted(names):
            if re.fullmatch(r"c_.*\.rs", name) and os.path.basename(base) == "src":
                modules.append(os.path.join(base, name))
    modules.sort()

    def judge(path):
        rel = os.path.relpath(path, tree).replace(os.sep, "/")
        d = os.path.join(work, "m", rel.replace("/", "_"))
        # the shape's neighbours come along: a hidden `#[path]` payload, an include! fragment and a `mod x;` of the shape are files of
        # the same directory (the crate's own lib.rs is replaced below by one that declares only this module)
        shutil.copytree(os.path.dirname(path), d, symlinks=True, ignore=shutil.ignore_patterns("lib.rs"))
        mod = os.path.basename(path)[:-3]
        body = open(path, encoding="utf-8", errors="replace").read()
        with open(os.path.join(d, f"{mod}.rs"), "w", encoding="utf-8") as fh:
            fh.write(PRELUDE + body)
        with open(os.path.join(d, "lib.rs"), "w") as fh:
            fh.write(f"mod {mod};\n")
        cmd = ["clippy-driver", "--sysroot", sysroot, "--edition", "2021", "--crate-type", "lib", "--crate-name", "shape",
               "--emit=metadata", "-o", os.path.join(d, "out.rmeta"), "--error-format=json", *sum((["-L", f"dependency={d}"] for d in sorted(dep_dirs)), []),
               *sum((["--extern", f"{n}={p}"] for n, p in externs.items()), []), *FLAGS, os.path.join(d, "lib.rs")]
        r = subprocess.run(cmd, capture_output=True, text=True, env=env)
        # a shape that defines a name the prelude imports (`type C = ..`): drop the prelude's import of that name and compile again
        for _ in range(4):
            clash = re.search(r"the name `(\w+)` is defined multiple times", r.stderr)
            if not clash:
                break
            text = open(os.path.join(d, f"{mod}.rs"), encoding="utf-8").read()
            text = re.sub(rf"^use [^\n]*\b{clash.group(1)}\b[^\n]*;\n", "", text, count=1, flags=re.M)
            open(os.path.join(d, f"{mod}.rs"), "w", encoding="utf-8").write(text)
            r = subprocess.run(cmd, capture_output=True, text=True, env=env)
        first_error = None
        hits = set()
        for line in r.stderr.splitlines():
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            code = (msg.get("code") or {}).get("code") or ""
            if msg.get("level") == "error" and first_error is None and not msg.get("message", "").startswith("aborting"):
                first_error = msg["message"] or (msg.get("rendered") or "").strip().splitlines()[0]
            elif code == "unsafe_code":
                # `--force-warn unsafe_code`: an `unsafe` block or an `unsafe extern` block, in any macro, under any spelling
                hits.add("rustc::unsafe_code")
            elif code.startswith("clippy::disallowed"):
                prim = [s for s in msg.get("spans", []) if s.get("is_primary")]
                exp = prim[0].get("expansion") if prim else None
                home = ((exp or {}).get("def_site_span") or {}).get("file_name", "")
                if exp and DIESEL_HOME.search(home):
                    continue
                hits.add(re.search(r"`([^`]+)`", msg["message"]).group(1))
        if first_error is not None and not first_error.strip():
            # an error whose message is empty (a proc macro that failed): show the rendered text of the first error instead
            for line in r.stderr.splitlines():
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if msg.get("level") == "error" and msg.get("rendered"):
                    first_error = " ".join(msg["rendered"].split())[:110]
                    break
        if first_error:
            return rel, f"NOCOMPILE {first_error[:110]}"
        if hits:
            return rel, f"FLAGGED {','.join(sorted(hits))}"
        return rel, "CLEAN"

    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
        for rel, verdict in pool.map(judge, modules):
            print(f"{rel} {verdict}")


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    main(*sys.argv[1:])
