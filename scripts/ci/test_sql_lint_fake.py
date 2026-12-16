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

S-RAW-0e (the production runs are made in several configurations; FAKE_CARGO_ARGS holds the arguments of the call, so the run is known):
  FAKE_EXTRA_SITE_RUN=<name>   FAKE_EXTRA_SITE applies to that run only (dev-gnu, release-gnu, dev-musl-x86_64, release-musl-x86_64,
                               dev-musl-aarch64, release-musl-aarch64); without it, to every production run
  FAKE_SITE_ONLY_IN=<name>     every pinned site is reported by that run only (the union of the runs is what is compared with the pin)
  FAKE_RC_RUN=<name>           that production run exits non-zero (see the wrapper cargo)
  The production runs also report every invocation of an allowed diesel macro that ci/baselines/sql-macros.txt pins (an ignored hit each):
  FAKE_MACRO_EXTRA=<key> <file>  one more invocation of an allowed macro (a new line of the pin)
  FAKE_MACRO_DROP=<key> <file>   one invocation less
  FAKE_MACRO_NESTED=1            one more hit inside the real nested chain of an operator macro (the outermost macro is infix_operator!)
  FAKE_MACRO_OUTER=<mode>        one more ignored hit whose expansion chain is: hidden (the outermost macro is diesel's __diesel_infix_operator!),
                                 user (the outermost macro is a macro_rules! of the repository), foreign (the outermost macro is another
                                 registry crate's), renamed (the spelling says table!, the definition is __diesel_infix_operator)
  FAKE_DATA_RUN=<name>         FAKE_DATA is in the dep-info of that production run only (an include_str! under cfg(not(debug_assertions)))
  FAKE_EXTERNAL_HIT=1          one report in a source outside the repository
  FAKE_KIND_MISMATCH=1         a disallowed_types report whose message says "disallowed method"
  FAKE_CONFIG_FILE_REPORT=1    a disallowed-* report on ci/sql-lint/clippy.toml itself
  FAKE_CANARY_FILE=<name>      the canary reports come from this file name instead of zz_sql_lint_canary.rs
S-RAW-12d (the evasion corpus, compiled by the adapter canary's run; the fake reports every shape as ci/sql-lint/corpus.txt says):
  FAKE_CORPUS_OMIT=<id>        that shape is not reported (a shape the compiler guard no longer sees)
  FAKE_CORPUS_EXTRA=<id>       a get_result is reported in that block (a control that is reported, a cfg shape that is compiled)
  FAKE_CORPUS_WRONG=<id>       another reader path is reported in that block
  FAKE_CORPUS_STRAY=1          a reader is reported outside every block of the corpus source
  FAKE_CORPUS_FILE=<name>      the corpus reports come from this file name instead of zz_sql_lint_corpus.rs
"""
import json
import os
import sys
import tomllib

mode, repo, target = sys.argv[1], sys.argv[2], sys.argv[3]
workspace = os.path.join(repo, "rust-backend")
out = []


def run_name(args):
    """The configuration of a production run from the arguments of the cargo call (the names of PROD_RUNS in check-sql-lint.sh)."""
    words = args.split()
    profile = "release" if "--release" in words else "dev"
    if "--target" in words:
        triple = words[words.index("--target") + 1]
        return f"{profile}-{triple.replace('-unknown-linux', '')}".replace("x86_64-musl", "musl-x86_64").replace("aarch64-musl", "musl-aarch64")
    return f"{profile}-gnu"


CARGO_ARGS = os.environ.get("FAKE_CARGO_ARGS", "")  # read before FAKE_ONLY removes the knobs that do not apply to this mode
RUN = run_name(CARGO_ARGS)
REGISTRY = "/cargo/registry/src/index.crates.io-1949cf8c6b5b557f"
OPERATORS = f"{REGISTRY}/diesel-2.4.0/src/expression/operators.rs"
DERIVES = f"{REGISTRY}/diesel_derives-2.4.0/src/lib.rs"
MACRO_DEFS = {
    "diesel_derives::table_proc": (DERIVES, "pub fn table_proc(input: TokenStream) -> TokenStream {"),
    "diesel_derives::define_sql_function": (DERIVES, "pub fn define_sql_function(input: TokenStream) -> TokenStream {"),
    "diesel::infix_operator": (OPERATORS, "macro_rules! infix_operator {"),
    "diesel::postfix_operator": (OPERATORS, "macro_rules! postfix_operator {"),
    "diesel::prefix_operator": (OPERATORS, "macro_rules! prefix_operator {"),
    "diesel::__diesel_infix_operator": (OPERATORS, "macro_rules! __diesel_infix_operator {"),
    "diesel::__diesel_operator_body": (OPERATORS, "macro_rules! __diesel_operator_body {"),
    "foreign::derive": (f"{REGISTRY}/serde_derive-1.0.229/src/lib.rs", "pub fn derive(input: TokenStream) -> TokenStream {"),
}


def level(name, def_file, def_text, site_file, site_line, outer=None):
    return {"macro_decl_name": name, "span": {"file_name": site_file, "line_start": site_line, "expansion": outer},
            "def_site_span": {"file_name": def_file, "line_start": 1, "text": [{"text": def_text}]}}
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
            diag(kind, path, "crates/x/tests/" + os.environ.get("FAKE_CANARY_FILE", "zz_sql_lint_canary.rs"), n)
    if os.environ.get("FAKE_NO_UNSAFE") != "1":
        unsafe_diag("crates/x/tests/" + os.environ.get("FAKE_CANARY_FILE", "zz_sql_lint_canary.rs"), 3)
    if mode == "canary-adapter" and "--test zz_sql_lint_corpus" in CARGO_ARGS:
        # S-RAW-12d: the evasion corpus compiled by the same run (only when the call names its test target, as cargo would need it to). Every shape of ci/sql-lint/corpus.txt is reported as its row says, in the
        # lines of its block of ci/sql-lint/corpus-adapter.rs.in (the line after its marker). The knobs: FAKE_CORPUS_OMIT=<id> reports nothing
        # for that shape, FAKE_CORPUS_EXTRA=<id> reports a get_result in that block, FAKE_CORPUS_WRONG=<id> reports another reader path there,
        # FAKE_CORPUS_STRAY=1 reports one outside every block (line 1), FAKE_CORPUS_FILE=<name> the file the corpus reports come from.
        corpus_rows = {}
        with open(os.path.join(repo, "ci", "sql-lint", "corpus.txt"), encoding="utf-8") as handle:
            for raw in handle:
                parts = raw.split("#", 1)[0].split()
                if len(parts) == 3:
                    corpus_rows[parts[0]] = parts[1]
        corpus_file = "crates/x/tests/" + os.environ.get("FAKE_CORPUS_FILE", "zz_sql_lint_corpus.rs")
        with open(os.path.join(repo, "ci", "sql-lint", "corpus-adapter.rs.in"), encoding="utf-8") as handle:
            for number, raw in enumerate(handle, 1):
                if not raw.startswith("// SHAPE "):
                    continue
                shape = raw.split()[2]
                compiler = corpus_rows.get(shape, "-")
                reported = compiler.removeprefix("test:") if (compiler != "-" and not compiler.startswith(("cfg:", "manual:"))) else None
                if shape == os.environ.get("FAKE_CORPUS_OMIT"):
                    reported = None
                if shape == os.environ.get("FAKE_CORPUS_EXTRA") and reported is None:
                    reported = "diesel_async::RunQueryDsl::get_result"
                if shape == os.environ.get("FAKE_CORPUS_WRONG"):
                    reported = "diesel_async::RunQueryDsl::load_stream" if reported != "diesel_async::RunQueryDsl::load_stream" else "diesel_async::RunQueryDsl::get_result"
                if reported:
                    diag("method", reported, corpus_file, number + 1)
        if os.environ.get("FAKE_CORPUS_STRAY"):
            diag("method", "diesel_async::RunQueryDsl::get_result", corpus_file, 1)
    if os.environ.get("FAKE_CONFIG_REPORT"):
        emit({"reason": "compiler-message", "package_id": "x", "target": {"name": "t"},
              "message": {"level": "warning", "code": {"code": "clippy::disallowed_methods", "explanation": None},
                          "message": "error reading Clippy's configuration file", "spans": [], "rendered": "x"}})
elif mode == "prod":
    seen = 0
    drop = os.environ.get("FAKE_DROP_SITE", "")
    only_in = os.environ.get("FAKE_SITE_ONLY_IN", "")
    with open(os.path.join(repo, "ci", "baselines", "sql-lint.txt"), encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("#") or not line.strip() or (only_in and only_in != RUN):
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
    if extra and os.environ.get("FAKE_EXTRA_SITE_RUN", RUN) == RUN:
        path, file = extra.split()
        kind = "macro" if path in paths["macro"] else ("type" if path in paths["type"] else "method")
        diag(kind, path, file.removeprefix("rust-backend/"), 9999)
    if os.environ.get("FAKE_EXPANSION"):
        # FAKE_EXPANSION_SITES=n: the macro is INVOKED n times; every hit has the span of the DEFINITION (same file and line), only the call
        # site of the invocation tells them apart (S-RAW-0e: n invocations are n sites)
        for number in range(int(os.environ.get("FAKE_EXPANSION_SITES", "1"))):
            diag("method", "tokio_postgres::Client::query", os.environ["FAKE_EXPANSION"], 7,
                 expansion={"macro_decl_name": "mine!", "span": {"file_name": os.environ["FAKE_EXPANSION"], "line_start": 3 + number, "expansion": None},
                            "def_site_span": {"file_name": os.environ["FAKE_EXPANSION"], "line_start": 1, "text": [{"text": "macro_rules! mine {"}]}})
    # S-RAW-0e: the ignored hits. Every invocation of an allowed diesel macro that ci/baselines/sql-macros.txt pins is one (or more) hit(s) whose
    # expansion chain ends at that macro; the compiler guard ignores them and compares the INVOCATIONS with the pin.
    macro_drop = os.environ.get("FAKE_MACRO_DROP", "")
    pinned_macros = []
    macros_pin = os.path.join(repo, "ci", "baselines", "sql-macros.txt")
    if os.path.exists(macros_pin):
        with open(macros_pin, encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("#") or not line.strip():
                    continue
                count, key, file = line.split()
                pinned_macros.append((int(count) - (1 if macro_drop == f"{key} {file}" else 0), key, file))
    if os.environ.get("FAKE_MACRO_EXTRA"):
        key, file = os.environ["FAKE_MACRO_EXTRA"].split()
        pinned_macros.append((1, key, file + "#extra"))
    site_counter = 0
    first_site = {}
    for count, key, file in pinned_macros:
        extra_site = file.endswith("#extra")
        file = file.removesuffix("#extra").removeprefix("rust-backend/")
        def_file, def_text = MACRO_DEFS[key]
        for i in range(count):
            site_counter += 1
            site_line = 5000 + site_counter if extra_site else 100 + site_counter
            first_site.setdefault(key, (file, site_line))
            diag("method", "diesel::query_builder::AstPass::push_sql", file, 20000 + site_line,
                 expansion=level("diesel::x!", def_file, def_text, file, site_line))
    if os.environ.get("FAKE_DIESEL_EXPANSION") and pinned_macros:
        # one more HIT inside an invocation that the pin already holds: ignored, no new invocation
        _, key, file = pinned_macros[0]
        file = file.removesuffix("#extra").removeprefix("rust-backend/")
        def_file, def_text = MACRO_DEFS[key]
        diag("method", "diesel::query_builder::AstPass::push_identifier", file, 40000,
             expansion=level("diesel::x!", def_file, def_text, file, 101))
    if os.environ.get("FAKE_MACRO_NESTED") and "diesel::infix_operator" in first_site:
        # the real chain of an operator macro: the code is produced by diesel's hidden __diesel_operator_body!, called from
        # __diesel_infix_operator!, called from infix_operator!, which the source invoked (an allowed outermost macro)
        file, site_line = first_site["diesel::infix_operator"]
        outermost = level("diesel::infix_operator!", *MACRO_DEFS["diesel::infix_operator"], file, site_line)
        chain = level("$crate::__diesel_operator_body!", *MACRO_DEFS["diesel::__diesel_operator_body"], file, site_line, outer=outermost)
        diag("method", "diesel::query_builder::AstPass::push_sql", file, 45000, expansion=chain)
    outer_mode = os.environ.get("FAKE_MACRO_OUTER")
    if outer_mode:
        file = "crates/vezha-adapter-postgres/src/clients.rs"
        inner_file, inner_text = MACRO_DEFS["diesel::__diesel_infix_operator"]
        if outer_mode == "hidden":
            chain = level("diesel::__diesel_infix_operator!", inner_file, inner_text, file, 30)
        elif outer_mode == "user":
            user = level("mine!", file, "macro_rules! mine {", file, 31)
            chain = level("$crate::__diesel_infix_operator!", inner_file, inner_text, file, 2, outer=user)
        elif outer_mode == "foreign":
            chain = level("serde::derive!", *MACRO_DEFS["foreign::derive"], file, 32)
        elif outer_mode == "inner-foreign":
            # the outermost macro IS on the list (table!), but the code that produced the hit is defined in another registry crate
            outermost = level("diesel::table!", *MACRO_DEFS["diesel_derives::table_proc"], file, 34)
            chain = level("serde::derive!", *MACRO_DEFS["foreign::derive"], file, 34, outer=outermost)
        elif outer_mode == "renamed":
            chain = level("table!", inner_file, inner_text, file, 33)  # spelled `table!`, defined as diesel's hidden operator macro
        else:
            sys.exit(f"unknown FAKE_MACRO_OUTER {outer_mode}")
        diag("method", "diesel::query_builder::AstPass::push_sql", file, 50000, expansion=chain)
    if os.environ.get("FAKE_EXTERNAL_HIT"):
        diag("method", "tokio_postgres::Client::query", "/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/other-1.0.0/src/lib.rs", 3)
    if os.environ.get("FAKE_KIND_MISMATCH"):
        emit({"reason": "compiler-message", "package_id": "x", "target": {"name": "t"},
              "message": {"level": "warning", "code": {"code": "clippy::disallowed_types", "explanation": None},
                          "message": "use of a disallowed method `tokio_postgres::Client::query`",
                          "spans": [{"file_name": "crates/x/src/lib.rs", "line_start": 1, "is_primary": True, "expansion": None}], "rendered": "x"}})
    if os.environ.get("FAKE_CONFIG_FILE_REPORT"):
        diag("method", "tokio_postgres::Client::query", "../ci/sql-lint/clippy.toml", 1)
    if os.environ.get("FAKE_CONFIG_REPORT"):
        emit({"reason": "compiler-message", "package_id": "x", "target": {"name": "t"},
              "message": {"level": "warning", "code": {"code": "clippy::disallowed_methods", "explanation": None},
                          "message": "error reading Clippy's configuration file", "spans": [], "rendered": "x"}})

# the targets of the fake workspace: one lib with its dep-info
if not os.environ.get("FAKE_NO_ARTIFACT"):
    # one dep-info directory per configuration of a production run (as cargo keeps one per profile and target): a run reads ITS dep-info
    deps = os.path.join(target + ("-" + RUN if mode == "prod" else ""), "debug", "deps")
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
        # S-RAW-0f: the migration files embed_migrations! reads (named in ci/sql-lint/compiled-data-allow.txt), as the real dep-info lists them
        allow = os.path.join(repo, "ci", "sql-lint", "compiled-data-allow.txt")
        if os.path.isfile(allow):
            with open(allow, encoding="utf-8") as handle:
                for line in handle:
                    entry = line.strip()
                    if entry.startswith("rust-backend/crates/vezha-adapter-postgres/migrations/"):
                        listed.append(entry[len("rust-backend/"):])
        if os.environ.get("FAKE_DATA") and os.environ.get("FAKE_DATA_RUN", RUN) == RUN:
            listed.append(os.environ["FAKE_DATA"])
    stem = f"a-{mode}"
    with open(os.path.join(deps, stem + ".d"), "w", encoding="utf-8") as handle:
        # rustc escapes a space of a path in the dep-info as `\ `
        handle.write(f"{deps}/{stem}.rmeta {deps}/lib{stem}.rmeta: " + " ".join(p.replace(" ", "\\ ") for p in listed) + "\n")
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
