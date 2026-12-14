#!/usr/bin/env python3
"""The fake `cargo clippy` output of scripts/ci/test-check-sql-lint.sh (VEZHA-29 S-RAW-0c). Standard library only.

  test_sql_lint_fake.py MODE REPO TARGET-DIR

MODE is canary-backend, canary-adapter, prod or all. It prints what `cargo clippy --message-format=json` would print for a build
that went the way the self-test wants, changed by the FAKE_* environment variables:

  FAKE_OMIT_PATH=<path>        the canary run does not report this path
  FAKE_NO_UNSAFE=1             the canary run does not report unsafe_code (the flag is not passed, or the canary has no unsafe)
  FAKE_EXTRA_SITE=<path> <file>  the production run reports one more site (a macro path is reported as a disallowed macro)
  FAKE_DROP_SITE=<path> <file>   the production run reports one site less
  FAKE_NO_FINISH=1             no `build-finished` message (a cut stream)
  FAKE_FAILED=1                `build-finished` with success=false
  FAKE_GARBAGE=1               a line that is not JSON
  FAKE_ERROR=1                 a compiler error message
  FAKE_CONFIG_REPORT=1         a disallowed-* report that is not a use (a config problem)
  FAKE_NO_ARTIFACT=1           no compiler-artifact message
  FAKE_EXPANSION=<file>        the production run reports one site of a user macro_rules! (an expansion defined in the repository)
  FAKE_DIESEL_EXPANSION=1      the production run reports one hit inside diesel's own table! (must be ignored)
  FAKE_CONFIG_UNREAD=1         the dep-info of the production run does not list ci/sql-lint/clippy.toml
  FAKE_UNCOMPILED=<file>       a tracked .rs file is missing from the dep-info of every target
  FAKE_DATA=<file>             the dep-info of the production run lists this extra non-.rs file
  FAKE_OUTSIDE=<repo path>     the dep-info of every target lists this .rs file of the repository outside rust-backend/ (a #[path] out of the workspace)
"""
import json
import os
import sys
import tomllib

mode, repo, target = sys.argv[1], sys.argv[2], sys.argv[3]
workspace = os.path.join(repo, "rust-backend")
out = []
# the knobs apply to one run only when FAKE_ONLY names it (`canary` is both canary runs, `prod`, `all`)
_only = os.environ.get("FAKE_ONLY", "")
if _only and not (mode == _only or (_only == "canary" and mode.startswith("canary"))):
    for _k in [k for k in os.environ if k.startswith("FAKE_") and k != "FAKE_ONLY"]:
        del os.environ[_k]


def emit(obj):
    out.append(json.dumps(obj))


def diag(kind, path, file, line, **extra):
    emit({"reason": "compiler-message", "package_id": "x", "target": {"name": "t"},
          "message": {"level": "warning", "code": {"code": f"clippy::disallowed_{kind}s", "explanation": None},
                      "message": f"use of a disallowed {kind} `{path}`",
                      "spans": [dict({"file_name": file, "line_start": line, "is_primary": True, "expansion": None}, **extra)],
                      "rendered": "x"}})


def unsafe_diag(file, line):
    emit({"reason": "compiler-message", "package_id": "x", "target": {"name": "t"},
          "message": {"level": "warning", "code": {"code": "unsafe_code", "explanation": None}, "message": "usage of an `unsafe` block",
                      "spans": [{"file_name": file, "line_start": line, "is_primary": True, "expansion": None}], "rendered": "x"}})


with open(os.path.join(repo, "ci", "sql-lint", "clippy.toml"), "rb") as handle:
    config = tomllib.load(handle)
paths = {"method": [e["path"] for e in config["disallowed-methods"]],
         "type": [e["path"] for e in config["disallowed-types"]],
         "macro": [e["path"] for e in config["disallowed-macros"]]}

if mode.startswith("canary"):
    omit = os.environ.get("FAKE_OMIT_PATH")
    n = 0
    for kind, lst in paths.items():
        for path in lst:
            n += 1
            if path == omit:
                continue
            diag(kind, path, "crates/x/tests/zz_sql_lint_canary.rs", n)
    if os.environ.get("FAKE_NO_UNSAFE") != "1":
        unsafe_diag("crates/x/tests/zz_sql_lint_canary.rs", 3)
    if os.environ.get("FAKE_CONFIG_REPORT"):
        emit({"reason": "compiler-message", "package_id": "x", "target": {"name": "t"},
              "message": {"level": "warning", "code": {"code": "clippy::disallowed_methods", "explanation": None},
                          "message": "error reading Clippy's configuration file", "spans": [], "rendered": "x"}})
elif mode == "prod":
    seen = 0
    drop = os.environ.get("FAKE_DROP_SITE", "")
    with open(os.path.join(repo, "ci", "baselines", "sql-lint.txt"), encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("#") or not line.strip():
                continue
            count, path, file = line.split()
            kind = "macro" if path in paths["macro"] else ("type" if path in paths["type"] else "method")
            n = int(count) - (1 if drop == f"{path} {file}" else 0)
            for i in range(n):
                seen += 1
                # the same site arrives twice (a lib and its unit-test build): it must be counted once
                for _ in range(2):
                    if path == "rustc::unsafe_code":
                        unsafe_diag(file.removeprefix("rust-backend/"), 10 + i)
                    else:
                        diag(kind, path, file.removeprefix("rust-backend/"), 10 + i)
    extra = os.environ.get("FAKE_EXTRA_SITE")
    if extra:
        path, file = extra.split()
        kind = "macro" if path in paths["macro"] else ("type" if path in paths["type"] else "method")
        diag(kind, path, file.removeprefix("rust-backend/"), 9999)
    if os.environ.get("FAKE_EXPANSION"):
        diag("method", "tokio_postgres::Client::query", os.environ["FAKE_EXPANSION"], 7,
             expansion={"macro_decl_name": "mine!", "span": {"file_name": os.environ["FAKE_EXPANSION"], "line_start": 3, "expansion": None},
                        "def_site_span": {"file_name": os.environ["FAKE_EXPANSION"], "line_start": 1, "text": [{"text": "macro_rules! mine {"}]}})
    if os.environ.get("FAKE_DIESEL_EXPANSION"):
        diag("method", "diesel::query_builder::AstPass::push_sql", "crates/vezha-adapter-postgres/src/schema.rs", 5,
             expansion={"macro_decl_name": "diesel::table!", "span": {"file_name": "crates/vezha-adapter-postgres/src/schema.rs", "line_start": 4, "expansion": None},
                        "def_site_span": {"file_name": "/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/diesel_derives-2.4.0/src/lib.rs",
                                          "line_start": 1507, "text": [{"text": "pub fn table_proc(input: TokenStream) -> TokenStream {"}]}})
    if os.environ.get("FAKE_CONFIG_REPORT"):
        emit({"reason": "compiler-message", "package_id": "x", "target": {"name": "t"},
              "message": {"level": "warning", "code": {"code": "clippy::disallowed_methods", "explanation": None},
                          "message": "error reading Clippy's configuration file", "spans": [], "rendered": "x"}})

# the targets of the fake workspace: one lib with its dep-info
if not os.environ.get("FAKE_NO_ARTIFACT"):
    deps = os.path.join(target, "debug", "deps")
    os.makedirs(deps, exist_ok=True)
    tracked = []
    for base, _, names in os.walk(workspace):
        for name in names:
            if name.endswith(".rs"):
                tracked.append(os.path.relpath(os.path.join(base, name), workspace).replace(os.sep, "/"))
    sources = [t for t in sorted(tracked) if t != os.environ.get("FAKE_UNCOMPILED", "")]
    listed = list(sources)
    if os.environ.get("FAKE_OUTSIDE"):
        listed.append("../" + os.environ["FAKE_OUTSIDE"])
    if mode == "prod" or mode.startswith("canary"):
        if not os.environ.get("FAKE_CONFIG_UNREAD"):
            listed.append("../ci/sql-lint/clippy.toml")
        listed.append("Cargo.toml")
        listed.append("crates/vezha-backend/src/swagger.json")
        if os.environ.get("FAKE_DATA"):
            listed.append(os.environ["FAKE_DATA"])
    stem = f"a-{mode}"
    with open(os.path.join(deps, stem + ".d"), "w", encoding="utf-8") as handle:
        handle.write(f"{deps}/{stem}.rmeta {deps}/lib{stem}.rmeta: " + " ".join(listed) + "\n")
    emit({"reason": "compiler-artifact", "package_id": "a", "manifest_path": os.path.join(workspace, "crates", "a", "Cargo.toml"),
          "target": {"name": "a", "kind": ["lib"]}, "filenames": [os.path.join(deps, f"lib{stem}.rmeta")], "fresh": True})
if os.environ.get("FAKE_GARBAGE"):
    out.insert(1, "this is not json")
if os.environ.get("FAKE_ERROR"):
    emit({"reason": "compiler-message", "package_id": "x", "target": {"name": "t"},
          "message": {"level": "error", "message": "boom", "code": None, "spans": [], "rendered": "error: boom"}})
if not os.environ.get("FAKE_NO_FINISH"):
    emit({"reason": "build-finished", "success": not os.environ.get("FAKE_FAILED")})
print("\n".join(out))
