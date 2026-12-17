#!/usr/bin/env python3
"""Helper of scripts/ci/check-sql-lint.sh (VEZHA-29 S-RAW-0c): the compiler-resolved raw-SQL guard. Standard library only.

The guard is clippy's `disallowed_methods` / `disallowed_types` / `disallowed_macros` over the paths of ci/sql-lint/clippy.toml,
resolved by the type system (an alias, a glob import, a UFCS call, a trait-qualified call, a method on a generic `G: GenericClient`,
a function used as a value and a macro expansion all resolve to the same definition). This file reads what clippy says; it never
looks at the source text. Commands (each prints its findings and exits 1, or exits 2 when its INPUT is unusable: fail closed):

  check-config CONFIG            the config is exactly the three REQUIRED lists (no path missing, none extra, every entry has a
                                 reason and allow-invalid = true)
  canary CONFIG JSON...          every REQUIRED path (but the NOT_CANARIED ones) is REPORTED by the canary run
  corpus TABLE SOURCE JSON...   the evasion corpus (S-RAW-12d): every shape of SOURCE (ci/sql-lint/corpus-adapter.rs.in) is reported by the
                                 compiler run with exactly the path of TABLE (ci/sql-lint/corpus.txt), or not reported when the table says so
  sites ROOT PREFIX ARCH JSON... > counted
                                 the production run reduced to `<count> <path> <file>`; the typed-binding macros of the files of
                                 settings.sql_library_files of ARCH (ci/arch/architecture.toml) are counted as zero (S-RAW-0d)
  library ROOT ARCH              every file of settings.sql_library_files exists, is tracked, is a binding module and holds typed
                                 declarations only (S-RAW-0d: the condition of that exemption)
  compiled ROOT JSON...          every tracked .rs of the workspace is compiled by some target, or allow-listed; the non-.rs files
                                 that production targets compile in are allow-listed
  inventory                      the pinned public entry points of the SQL crates that take SQL text
  cargo-config ROOT              no .cargo/config* of the tree can swallow, lower or redirect the lint
"""
import collections
import json
import os
import re
import subprocess
import sys

# ------------------------------------------------------------------------------------------------------------- the lists
# One copy of the three lists. ci/sql-lint/clippy.toml, the canaries (ci/sql-lint/canary-*.rs.in) and the self-test
# (scripts/ci/test-check-sql-lint.sh) are checked against it: a path removed from the toml alone is a failure here, a path removed
# here alone is a failure in check-config. The PR guard (baseline_guard.py, kind sql-config) refuses a toml that lost a path.
REQUIRED_METHODS = """
tokio_postgres::Client::prepare tokio_postgres::Client::prepare_typed tokio_postgres::Client::query tokio_postgres::Client::query_scalar
tokio_postgres::Client::query_one tokio_postgres::Client::query_one_scalar tokio_postgres::Client::query_opt
tokio_postgres::Client::query_opt_scalar tokio_postgres::Client::query_raw tokio_postgres::Client::query_typed
tokio_postgres::Client::query_typed_one tokio_postgres::Client::query_typed_opt tokio_postgres::Client::query_typed_raw
tokio_postgres::Client::execute tokio_postgres::Client::execute_typed tokio_postgres::Client::execute_raw
tokio_postgres::Client::copy_in tokio_postgres::Client::copy_out tokio_postgres::Client::simple_query
tokio_postgres::Client::simple_query_raw tokio_postgres::Client::batch_execute
tokio_postgres::Transaction::prepare tokio_postgres::Transaction::prepare_typed tokio_postgres::Transaction::query
tokio_postgres::Transaction::query_one tokio_postgres::Transaction::query_opt tokio_postgres::Transaction::query_raw
tokio_postgres::Transaction::query_typed tokio_postgres::Transaction::query_typed_one tokio_postgres::Transaction::query_typed_opt
tokio_postgres::Transaction::query_typed_raw tokio_postgres::Transaction::execute tokio_postgres::Transaction::execute_typed
tokio_postgres::Transaction::execute_raw tokio_postgres::Transaction::bind tokio_postgres::Transaction::bind_raw
tokio_postgres::Transaction::copy_in tokio_postgres::Transaction::copy_out tokio_postgres::Transaction::simple_query
tokio_postgres::Transaction::batch_execute tokio_postgres::Transaction::savepoint
tokio_postgres::GenericClient::execute tokio_postgres::GenericClient::execute_raw tokio_postgres::GenericClient::execute_typed
tokio_postgres::GenericClient::query tokio_postgres::GenericClient::query_one tokio_postgres::GenericClient::query_opt
tokio_postgres::GenericClient::query_raw tokio_postgres::GenericClient::query_typed tokio_postgres::GenericClient::query_typed_one
tokio_postgres::GenericClient::query_typed_opt tokio_postgres::GenericClient::query_typed_raw tokio_postgres::GenericClient::prepare
tokio_postgres::GenericClient::prepare_typed tokio_postgres::GenericClient::batch_execute tokio_postgres::GenericClient::simple_query
postgres_protocol::message::frontend::query postgres_protocol::message::frontend::parse
diesel::sql_query diesel::dsl::sql diesel::expression::SqlLiteral::sql diesel::expression::UncheckedBind::sql
diesel::query_builder::SqlQuery::sql diesel::query_builder::BoxedSqlQuery::sql diesel::query_builder::BoxedCloneSqlQuery::sql
diesel::query_builder::CollectedQuery::new diesel::query_builder::AstPass::push_sql diesel::query_builder::AstPass::push_identifier
diesel::query_builder::QueryBuilder::push_sql diesel::query_builder::QueryBuilder::push_identifier
diesel::connection::SimpleConnection::batch_execute diesel::connection::AnsiTransactionManager::begin_transaction_sql
diesel_async::SimpleAsyncConnection::batch_execute diesel_async::AnsiTransactionManager::begin_transaction_sql
diesel_async::RunQueryDsl::get_result diesel_async::RunQueryDsl::load_stream diesel_async::SaveChangesDsl::save_changes
diesel_async::UpdateAndFetchResults::update_and_fetch diesel::RunQueryDsl::get_result diesel::RunQueryDsl::load_iter
diesel::SaveChangesDsl::save_changes diesel::query_dsl::UpdateAndFetchResults::update_and_fetch
diesel_async::AsyncConnectionCore::load diesel::connection::LoadConnection::load
diesel_async::methods::LoadQuery::internal_load diesel::query_dsl::LoadQuery::internal_load
std::process::Command::new tokio::process::Command::new std::os::unix::process::CommandExt::exec nix::unistd::execv
nix::unistd::execve nix::unistd::execvp nix::unistd::execvpe nix::unistd::fexecve nix::unistd::execveat duct::cmd xshell::Shell::cmd
""".split()
REQUIRED_TYPES = """
diesel::expression::SqlLiteral diesel::expression::UncheckedBind diesel::query_builder::SqlQuery
diesel::query_builder::BoxedSqlQuery diesel::query_builder::BoxedCloneSqlQuery diesel::query_builder::CollectedQuery
""".split()
REQUIRED_MACROS = """
diesel::define_sql_function diesel::declare_sql_function diesel::infix_operator diesel::postfix_operator diesel::prefix_operator
diesel::__diesel_infix_operator diesel::__diesel_operator_body diesel::__diesel_operator_to_sql
diesel::__diesel_impl_allow_in_same_group_by_clause diesel::__diesel_with_dollar_sign diesel::__diesel_generate_ops_impls_if_numeric
diesel::__diesel_generate_ops_impls_if_date_time diesel::__diesel_generate_ops_impls_if_network
diesel::diesel_infix_operator diesel::diesel_postfix_operator diesel::diesel_prefix_operator
diesel::no_arg_sql_function_body diesel::no_arg_sql_function_body_except_to_sql
""".split()
# Paths the canary cannot name: the first two need a direct dependency on postgres-protocol (no crate of the workspace has one: the
# dependency-graph check of the arch gate would refuse it), the third needs a synchronous `diesel::Connection` (the build has none:
# diesel is built with `postgres_backend` only, no libpq). `inventory` checks that each of them still exists in the pinned source.
NOT_CANARIED = {
    "postgres_protocol::message::frontend::query": "postgres-protocol is not a direct dependency of any workspace crate",
    "postgres_protocol::message::frontend::parse": "postgres-protocol is not a direct dependency of any workspace crate",
    "diesel::connection::AnsiTransactionManager::begin_transaction_sql": "no synchronous diesel::Connection in the build (no libpq)",
    "tokio::process::Command::new": "the workspace builds tokio without its `process` feature",
    "nix::unistd::execv": "no workspace member depends on nix",
    "nix::unistd::execve": "no workspace member depends on nix",
    "nix::unistd::execvp": "no workspace member depends on nix",
    "nix::unistd::execvpe": "no workspace member depends on nix",
    "nix::unistd::fexecve": "no workspace member depends on nix",
    "nix::unistd::execveat": "no workspace member depends on nix",
    "duct::cmd": "no workspace member depends on duct",
    "xshell::Shell::cmd": "no workspace member depends on xshell",
}
# S-RAW-0e: the hidden macros of diesel that cannot be invoked stand-alone from a canary (they are the helper arms of another macro or are
# compiled only with a deprecation feature). `inventory` checks that each of them is still DEFINED in the pinned source of diesel (a rename
# after an upgrade would silently list a path that resolves to nothing); the direct use of `__diesel_infix_operator!` is canaried.
HIDDEN_DIESEL_MACROS = ("__diesel_operator_body", "__diesel_operator_to_sql", "__diesel_impl_allow_in_same_group_by_clause",
                        "__diesel_with_dollar_sign", "__diesel_generate_ops_impls_if_numeric", "__diesel_generate_ops_impls_if_date_time",
                        "__diesel_generate_ops_impls_if_network", "diesel_infix_operator", "diesel_postfix_operator", "diesel_prefix_operator",
                        "no_arg_sql_function_body", "no_arg_sql_function_body_except_to_sql")
for _name in HIDDEN_DIESEL_MACROS:
    NOT_CANARIED["diesel::" + _name] = "a hidden helper macro of diesel that has no stand-alone use (its definition is checked by `inventory`)"
KINDS = {"methods": REQUIRED_METHODS, "types": REQUIRED_TYPES, "macros": REQUIRED_MACROS}
LINT_KIND = {"clippy::disallowed_methods": "method", "clippy::disallowed_types": "type", "clippy::disallowed_macros": "macro"}
MESSAGE = re.compile(r"^use of a disallowed (method|type|macro) `([^`]+)`")
CANARY_FILE = "zz_sql_lint_canary.rs"
CORPUS_FILE = "zz_sql_lint_corpus.rs"
UNSAFE_PATH = "rustc::unsafe_code"
# diesel's OWN macros expand to calls of the listed functions (`table!` writes `push_identifier`): a hit whose innermost
# expansion is defined in the source tree of diesel is the macro's implementation and not a call of the code under review. The
# macros that carry caller-chosen text (`define_sql_function!`, the operator macros) are listed as macros and reported at the
# call site by their own entry.
DIESEL_MACRO_HOME = re.compile(r"[/\\]registry[/\\]src[/\\][^/\\]+[/\\]diesel(_derives)?-\d[^/\\]*[/\\]")
# S-RAW-0e (QA finding 2 of round 3): "defined in diesel" is not enough to ignore a hit. diesel's HIDDEN macros (`__diesel_infix_operator!`,
# `__diesel_operator_body!`, `__diesel_operator_to_sql!`, `diesel_infix_operator!` ..) splice any operator text and their expansion is
# defined in diesel too. A hit is ignored only when the macro that the SOURCE invoked (the OUTERMOST level of the expansion chain,
# named by its DEFINITION so that `use diesel::__diesel_infix_operator as table;` gains nothing) is on this CLOSED list, and the
# ignored hits are PINNED per (macro, file) as invocation sites (ci/baselines/sql-macros.txt): a new macro, a new file or one more
# invocation of an allowed macro is a diff the PR guard refuses without the owner's label. Any other hit is a site of the pin.
DIESEL_OUTER_ALLOW = (
    "diesel_derives::table_proc",  # `diesel::table!`: the column / table identifiers of a schema (push_identifier, push_sql)
    "diesel_derives::define_sql_function",  # `diesel::define_sql_function!`: a typed binding (counted by its own macro entry, library or pin)
    "diesel::infix_operator",  # the operator macros: their text is checked by `library` / the scan (settings.sql_operator_tokens)
    "diesel::postfix_operator",
    "diesel::prefix_operator",
)
DEF_NAME = re.compile(r"(?:macro_rules!\s+|\bfn\s+)([A-Za-z_][A-Za-z0-9_]*)")
DEF_CRATE = re.compile(r"[/\\]registry[/\\]src[/\\][^/\\]+[/\\](diesel(?:_derives)?)-\d[^/\\]*[/\\]")


def outer_key(outer):
    """`crate::definition-name` of the outermost macro of a hit, or None when it is not defined in diesel / diesel_derives."""
    if not outer:
        return None
    crate = DEF_CRATE.search(outer[0])
    name = DEF_NAME.search(outer[1])
    if not crate or not name:
        return None
    return f"{crate.group(1)}::{name.group(1)}"


def die(message, code=2):
    print(f"sql-lint: {message}", file=sys.stderr)
    sys.exit(code)


def fail(lines):
    for line in lines:
        print(f"sql-lint: FAIL: {line}", file=sys.stderr)
    sys.exit(1)


def read_toml(path):
    try:
        import tomllib
    except ImportError:  # python < 3.11: the CI image has 3.12, the rust image 3.11
        die("python >= 3.11 (tomllib) is required to read the config")
    try:
        with open(path, "rb") as handle:
            return tomllib.load(handle)
    except (OSError, ValueError) as error:
        die(f"{path}: cannot be read as TOML ({error})")


def cmd_check_config(argv):
    config = read_toml(argv[0])
    problems = []
    for kind, required in KINDS.items():
        entries = config.get(f"disallowed-{kind}")
        if not isinstance(entries, list) or not entries:
            problems.append(f"disallowed-{kind} is missing or empty")
            continue
        paths = []
        for entry in entries:
            path = entry.get("path") if isinstance(entry, dict) else None
            if not isinstance(path, str):
                problems.append(f"disallowed-{kind}: an entry without a string path: {entry!r}")
                continue
            paths.append(path)
            if entry.get("allow-invalid") is not True:
                problems.append(f"{path}: allow-invalid = true is required (a path of a crate a member does not link must not be an error; "
                                "the canary proves the path resolves where the crate is linked)")
            if not str(entry.get("reason", "")).strip():
                problems.append(f"{path}: no reason")
        for path in required:
            if path not in paths:
                problems.append(f"disallowed-{kind} does not list {path}")
        for path in sorted(set(paths) - set(required)):
            problems.append(f"disallowed-{kind} lists {path}, which this script does not require (add it to REQUIRED_* in sql_lint.py, the canary and the self-test)")
        for path in {p for p in paths if paths.count(p) > 1}:
            problems.append(f"disallowed-{kind} lists {path} twice")
    extra = sorted(k for k in config if k not in {f"disallowed-{k}" for k in KINDS})
    if extra:
        problems.append(f"keys that the guard does not know (a setting that changes what clippy reports): {extra}")
    if problems:
        fail(problems)
    print(f"sql-lint: config OK: {len(REQUIRED_METHODS)} methods, {len(REQUIRED_TYPES)} types, {len(REQUIRED_MACROS)} macros")


# ------------------------------------------------------------------------------------------------------ cargo JSON stream
class Run:
    """One `cargo clippy --message-format=json` stdout, read strictly."""

    def __init__(self, path):
        self.path = path
        self.messages = []
        self.artifacts = []
        self.finished = None
        self.errors = []
        try:
            handle = open(path, encoding="utf-8")
        except OSError as error:
            die(f"{path}: {error}")
        with handle:
            for number, line in enumerate(handle, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except ValueError:
                    die(f"{path}:{number}: not JSON (the output of cargo changed or the run was cut): {line[:120]}")
                reason = obj.get("reason") if isinstance(obj, dict) else None
                if reason == "compiler-message":
                    self.messages.append(obj)
                elif reason == "compiler-artifact":
                    self.artifacts.append(obj)
                elif reason == "build-finished":
                    self.finished = obj.get("success")
        if self.finished is not True:
            die(f"{path}: no `build-finished` with success=true (the compile failed, or the stream was cut): nothing can be concluded")
        if not self.artifacts:
            die(f"{path}: no compiler-artifact message at all: the run compiled nothing")
        for obj in self.messages:
            msg = obj["message"]
            if msg.get("level") in ("error", "error: internal compiler error"):
                self.errors.append(msg.get("rendered", msg.get("message", "?")))
        if self.errors:
            die(f"{path}: the compile reported errors:\n" + "\n".join(self.errors[:3]))

    def hits(self):
        """(kind, path, file, line, innermost_expansion_def, outermost_expansion) of every report; fails on anything it cannot read.

        `innermost_expansion_def` is (file, text) of the definition of the macro that produced the code (None outside a macro);
        `outermost_expansion` is (definition file, definition text, call-site file, call-site line) of the macro that the SOURCE invoked
        (the last level of the expansion chain), None outside a macro."""
        for obj in self.messages:
            msg = obj["message"]
            code = (msg.get("code") or {}).get("code") or ""
            if code == "unsafe_code":
                # rustc's own lint, run under --force-warn: an `unsafe` block, fn or `unsafe extern` block. A foreign function (libpq,
                # dlopen) cannot be called without one, in any macro, under any spelling: the compiler-resolved answer to "an extern
                # block the scan did not read". The legacy places are pinned in the baseline like the SQL calls.
                prim = [x for x in msg.get("spans", []) if x.get("is_primary")]
                if not prim:
                    die(f"{self.path}: an unsafe_code report without a primary span: {msg.get('message', '')[:120]}")
                inner, outer = expansion_ends(prim[0].get("expansion"))
                yield "unsafe", UNSAFE_PATH, prim[0]["file_name"], prim[0]["line_start"], inner, outer
                continue
            if not code.startswith("clippy::disallowed"):
                continue
            if code not in LINT_KIND:
                die(f"{self.path}: unknown lint {code}")
            m = MESSAGE.match(msg.get("message", ""))
            primaries = [s for s in msg.get("spans", []) if s.get("is_primary")]
            if not m or not primaries:
                # a config problem has no primary span in a source file (a path that clippy cannot parse, an unreadable clippy.toml)
                die(f"{self.path}: a {code} report that is not a use of a disallowed item (the config is not read as intended): "
                    f"{msg.get('message', '')[:200]}")
            span = primaries[0]
            if span["file_name"].replace("\\", "/").endswith("clippy.toml"):
                die(f"{self.path}: {code} reports on clippy.toml itself: {msg['message'][:200]}")
            if m.group(1) != LINT_KIND[code]:
                die(f"{self.path}: {code} says '{m.group(1)}': {msg['message'][:120]}")
            inner, outer = expansion_ends(span.get("expansion"))
            yield m.group(1), m.group(2), span["file_name"], span["line_start"], inner, outer


def def_text(span):
    return " ".join(t.get("text", "") for t in (span or {}).get("text", []))[:120]


def expansion_ends(expansion):
    """(innermost, outermost) of an expansion chain. The span of a hit carries the INNERMOST expansion; `expansion.span.expansion` is
    the next one out, and so on up to the macro that the source itself invoked (its `span` has no expansion). S-RAW-0e: the answer to
    "whose code is this" is the OUTERMOST macro, by its DEFINITION (a spelling can be renamed with `use .. as ..`)."""
    if not expansion:
        return None, None
    d = expansion.get("def_site_span") or {}
    inner = (d.get("file_name") or "", def_text(d)[:80])
    level, guard = expansion, 0
    while True:
        guard += 1
        nxt = (level.get("span") or {}).get("expansion")
        if not nxt or guard > 200:
            break
        level = nxt
    od = level.get("def_site_span") or {}
    site = level.get("span") or {}
    return inner, (od.get("file_name") or "", def_text(od), site.get("file_name") or "", site.get("line_start") or 0)


def repo_relative(name, root, target_hint=None):
    name = name.replace("\\", "/")
    if os.path.isabs(name):
        if name.startswith(root.rstrip("/") + "/"):
            return name[len(root.rstrip("/")) + 1:]
        return "<external>/" + name.rsplit("/", 1)[-1]
    return None


def cmd_canary(argv):
    config = read_toml(argv[0])
    reported = set()
    other_files = collections.Counter()
    for path in argv[1:]:
        run = Run(path)
        for kind, name, file, line, inner, outer in run.hits():
            if os.path.basename(file) == CANARY_FILE:
                reported.add(name)
            else:
                other_files[file] += 1
    wanted = set()
    for kind in KINDS:
        wanted |= {e["path"] for e in config.get(f"disallowed-{kind}", [])}
    wanted.add(UNSAFE_PATH)  # `--force-warn unsafe_code` is one of the guard's flags: the canary has an `unsafe` block and an `unsafe extern` block
    missing = sorted(wanted - reported - set(NOT_CANARIED))
    if missing:
        fail([f"the canary run did not report {p}: the path is not read from the config, no longer resolves "
              "(a renamed or moved item after an upgrade), or the canary does not use it" for p in missing])
    stale = sorted(set(NOT_CANARIED) - wanted)
    if stale:
        fail([f"NOT_CANARIED names {p}, which the config does not list" for p in stale])
    print(f"sql-lint: canary OK: {len(wanted) - len(NOT_CANARIED)} of {len(wanted)} listed paths reported from {CANARY_FILE} "
          f"({len(NOT_CANARIED)} cannot be named from a workspace crate: NOT_CANARIED says why; `inventory` pins the ones of the SQL crates)")


# S-RAW-12d: the class of the readers that leave an answer unread (the entries that follow `begin_transaction_sql` in the config): the corpus is about
# these paths and no other (a `table!` of the corpus is reported for `push_identifier`, which is not the corpus's business)
READER_NAMES = ("get_result", "load_stream", "load_iter", "save_changes", "update_and_fetch", "load", "internal_load")
READER_CLASS = frozenset(path for path in REQUIRED_METHODS if path.startswith("diesel") and path.rsplit("::", 1)[1] in READER_NAMES)
CORPUS_MARKER = re.compile(r"^// SHAPE (\S+)")
CORPUS_KINDS = ("cfg:", "test:", "manual:")
# S-RAW-12e (QF-5 of the S-RAW-12d QA): the words of the plain-tier text scan (tests/get_result_on_writes.rs READERS + READER_TRAITS). A corpus block that holds
# one in code is a shape the scan names; a block that holds none is quiet; a `control` holds none anywhere (not even in a comment). Kept in step with the scan by
# its own test (`the_readers_are_the_class_of_the_compiler_guard` compares the scan's lists with the toml; the self-test of this file compares these words)
CORPUS_TEXT_WORDS = ("get_result", "load_stream", "load_iter", "save_changes", "update_and_fetch", "internal_load", "AsyncConnectionCore", "LoadConnection")
# a `manual:` row names the script that proves it: under scripts/ci/ and named test-get-result-*.sh (a guard path: baseline-guard.sh `guard_specs`)
CORPUS_PROOF = re.compile(r"^scripts/ci/test-get-result-[A-Za-z0-9._-]+\.sh$")


def corpus_has_word(text):
    """The first of CORPUS_TEXT_WORDS that `text` holds as a whole identifier (a raw identifier `r#word` included), or None."""
    return next((w for w in CORPUS_TEXT_WORDS if re.search(rf"(?<![A-Za-z0-9_]){w}(?![A-Za-z0-9_])", text)), None)


def corpus_code(text):
    """`text` without its `//` comments (the corpus holds no `//` inside a string)."""
    return "\n".join(line.split("//", 1)[0] for line in text.splitlines())


def corpus_table(path):
    """{id: (kind, compiler path or None, text, proof or None)} of ci/sql-lint/corpus.txt; kind is one of path, none, cfg, test, manual."""
    rows = {}
    try:
        handle = open(path, encoding="utf-8")
    except OSError as error:
        die(f"{path}: {error}")
    with handle:
        for number, raw in enumerate(handle, 1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) != 3:
                die(f"{path}:{number}: a row is `<id> <compiler> <text>`, not {line!r}")
            shape, compiler, text = parts
            if text not in ("named", "quiet", "control"):
                die(f"{path}:{number}: the text column is `named`, `quiet` or `control`, not {text!r}")
            if (text == "control") != (compiler == "-" and text == "control"):
                die(f"{path}:{number}: a `control` row has `-` in the compiler column")
            if shape in rows:
                die(f"{path}:{number}: the shape {shape} is listed twice")
            if compiler == "-":
                rows[shape] = ("none", None, text, None)
            else:
                kind = next((k[:-1] for k in CORPUS_KINDS if compiler.startswith(k)), "path")
                target = compiler.split(":", 1)[1] if kind != "path" else compiler
                proof = None
                if kind == "manual":
                    target, _, proof = target.partition("@")
                    if not CORPUS_PROOF.match(proof):
                        die(f"{path}:{number}: a `manual:` row names its proof, `manual:<path>@scripts/ci/test-get-result-<name>.sh`, not {compiler!r}")
                if target not in READER_CLASS:
                    die(f"{path}:{number}: {target} is not a path of the reader class of the config")
                rows[shape] = (kind, target, text, proof)
    return rows


def corpus_blocks(path):
    """[(id, first line, last line)] of the `// SHAPE <id>` blocks of the corpus source."""
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError as error:
        die(f"{path}: {error}")
    marks = [(CORPUS_MARKER.match(l).group(1), n) for n, l in enumerate(lines, 1) if CORPUS_MARKER.match(l)]
    blocks = []
    for index, (shape, first) in enumerate(marks):
        last = marks[index + 1][1] - 1 if index + 1 < len(marks) else len(lines)
        blocks.append((shape, first, last))
    return blocks


def cmd_corpus(argv):
    if len(argv) < 3:
        die("usage: sql_lint.py corpus TABLE SOURCE JSON...")
    table = corpus_table(argv[0])
    blocks = corpus_blocks(argv[1])
    problems = []
    marked = [b[0] for b in blocks]
    for shape in sorted({m for m in marked if marked.count(m) > 1}):
        problems.append(f"the marker `// SHAPE {shape}` is in the corpus source twice")
    for shape in marked:
        if shape not in table:
            problems.append(f"{shape}: a block of the corpus source has no row in the table")
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(argv[0]))))  # <root>/ci/sql-lint/corpus.txt
    for shape, (kind, _, _, proof) in table.items():
        if kind != "manual" and shape not in marked:
            problems.append(f"{shape}: a row of the table has no block in the corpus source")
        if kind == "manual" and shape in marked:
            problems.append(f"{shape}: a `manual:` row has a block in the corpus source (it is measured by hand, not run)")
        if kind == "manual":
            # S-RAW-12e (QF-5): the proof of a hand-measured shape EXISTS and is about this shape (a made-up `manual:` row is a claim nobody runs)
            proof_path = os.path.join(root, proof)
            try:
                with open(proof_path, encoding="utf-8") as handle:
                    proof_text = handle.read()
            except OSError:
                problems.append(f"{shape}: the proof {proof} of this `manual:` row does not exist")
            else:
                if not re.search(rf"(?<![A-Za-z0-9_]){re.escape(shape)}(?![A-Za-z0-9_])", proof_text):
                    problems.append(f"{shape}: the proof {proof} of this `manual:` row does not name the shape")
    reported = collections.defaultdict(set)
    for path in argv[2:]:
        run = Run(path)
        for kind, name, file, line, inner, outer in run.hits():
            if os.path.basename(file) != CORPUS_FILE or name not in READER_CLASS:
                continue
            owner = next((b[0] for b in blocks if b[1] <= line <= b[2]), None)
            if owner is None:
                problems.append(f"{file}:{line}: a report of {name} outside every block of the corpus")
            else:
                reported[owner].add(name)
    # S-RAW-12d: a shape that NEITHER layer catches is a hole, not a row of a table: only a control (a shape that is not a trap) may be quiet in both
    # (S-RAW-12e: a `test:` shape is compiled by a test target only, which no production run does, so it is no compiler catch either)
    for shape, (kind, _, text, _) in table.items():
        if kind in ("none", "cfg", "test") and text == "quiet":
            problems.append(f"{shape}: NEITHER layer catches this shape (the compiler column is {kind}, the text column is quiet): close the hole, "
                            "do not record it")
    # S-RAW-12e (QF-5): a trap cannot be recorded as a control, and the text column cannot claim what the block does not hold
    source_lines = open(argv[1], encoding="utf-8").read().splitlines()
    for shape, first, last in blocks:
        if shape not in table:
            continue
        text = table[shape][2]
        block = "\n".join(source_lines[first:last])  # the lines after the marker
        if text == "control":
            held = corpus_has_word(block)
            if held:
                problems.append(f"{shape}: recorded as a control, and its block holds the reader word `{held}` (even in a comment): a shape that "
                                "names a reader is a shape, not a control")
        else:
            held = corpus_has_word(corpus_code(block))
            if text == "named" and not held:
                problems.append(f"{shape}: the table says the text scan names it, and its block holds no reader word in code")
            if text == "quiet" and held:
                problems.append(f"{shape}: the table says the text scan leaves it quiet, and its block holds the reader word `{held}` in code")
    caught = quiet = 0
    for shape, first, last in blocks:
        if shape not in table:
            continue
        kind, target, _, _ = table[shape]
        want = {target} if kind in ("path", "test") else set()
        got = reported.get(shape, set())
        if got != want:
            problems.append(f"{shape} (lines {first}-{last}): the compiler layer reports {sorted(got) or 'nothing'}, the table says "
                            f"{sorted(want) or 'nothing'} ({kind})")
        elif want:
            caught += 1
        else:
            quiet += 1
    if problems:
        fail(problems)
    manual = sum(1 for v in table.values() if v[0] == "manual")
    print(f"sql-lint: corpus OK: {len(blocks)} shapes compiled, {caught} reported as the table says, {quiet} quiet as the table says, "
          f"{manual} measured by hand (listed in the table, not run)")


LIBRARY_EXEMPT_MACROS = ("diesel::define_sql_function", "diesel::declare_sql_function", "diesel::infix_operator", "diesel::postfix_operator",
                         "diesel::prefix_operator")


def cmd_sites(argv):
    """sites ROOT PREFIX ARCH MACROS-OUT JSON... : the pin lines on stdout, the pinned ignored invocations in MACROS-OUT.

    Several JSON files are several RUNS of the same code under other configurations (the production profile, the musl targets: S-RAW-0e,
    QA finding 1): a site is the (path, file, line) of a report in ANY of them, counted once, so a call under `cfg(not(debug_assertions))`
    or `cfg(target_env = "musl")` is a site like any other."""
    root = argv[0]
    prefix = argv[1]  # the workspace directory relative to the repository root, e.g. rust-backend
    macros_out = argv[3]
    # S-RAW-0d: the typed-binding macros of the typed function library are counted as zero, and only there: a (macro, file) pair is
    # subtracted when the file is on settings.sql_library_files AND passes the declarations-only check (`library_files` fails the run
    # otherwise). Every other report of a library file (a call, a type, `unsafe`) stays in the count.
    library = set(library_files(root, argv[2]))
    counts = collections.Counter()
    ignored = 0
    exempt = collections.Counter()
    invocations = collections.defaultdict(set)  # (outermost definition, file) -> {call-site line}
    seen = set()
    for path in argv[4:]:
        run = Run(path)
        for kind, name, file, line, inner, outer in run.hits():
            # the same message arrives once per target that compiles the file (a lib and its unit-test build) and once per run; count the SITE once
            # S-RAW-0e (QA finding 5): and per INVOCATION: a hit in a macro_rules! body has the span of the DEFINITION, so five calls of a macro
            # that holds one raw call were one site; the call site of the outermost macro tells them apart
            key = (name, file, line, outer[2:] if outer else None)
            if key in seen:
                continue
            seen.add(key)
            okey = outer_key(outer)
            if inner and DIESEL_MACRO_HOME.search(inner[0]) and okey in DIESEL_OUTER_ALLOW:
                site = repo_relative(outer[2], root)
                if site is not None and site.startswith("<external>"):
                    die(f"{path}: the macro {okey} was invoked from a source outside the repository ({outer[2]}): {name}")
                invocations[(okey, site if site is not None else f"{prefix}/{outer[2].replace(chr(92), '/')}")].add(outer[3])
                ignored += 1
                continue
            absolute = repo_relative(file, root)  # an absolute path: generated code in an in-tree target directory, or a registry source
            if absolute is not None and absolute.startswith("<external>"):
                die(f"{path}: a hit in a source outside the repository ({file}): {name}")
            where = absolute if absolute is not None else f"{prefix}/{file.replace(chr(92), '/')}"
            if kind == "macro" and name in LIBRARY_EXEMPT_MACROS and where in library:
                exempt[(name, where)] += 1
                continue
            counts[(name, where)] += 1
    for (name, file), count in sorted(counts.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        print(f"{count} {name} {file}")
    with open(macros_out, "w", encoding="utf-8", newline="\n") as handle:
        for (okey, file), lines in sorted(invocations.items(), key=lambda kv: (kv[0][1], kv[0][0])):
            handle.write(f"{len(lines)} {okey} {file}\n")
    per_macro = collections.Counter()
    for (name, _), count in exempt.items():
        per_macro[name.rsplit("::", 1)[-1]] += count
    print(f"sql-lint: {sum(counts.values())} sites in {len(counts)} (path, file) groups; {ignored} hits inside diesel's own macros ignored "
          f"({sum(len(v) for v in invocations.values())} invocations of {len({k for k, _ in invocations})} allowed macros); "
          f"{sum(exempt.values())} typed bindings of {len({f for _, f in exempt})} library file(s) counted as zero "
          f"({', '.join(f'{n} {c}' for n, c in sorted(per_macro.items())) or 'none'})", file=sys.stderr)


def cmd_test_sites(argv):
    """Informational: the sites of test code (reported by the all-targets run, not by the production run)."""
    root, prefix, prod_json, all_json = argv
    prod = {(n, f, l) for one in prod_json.split(":") for _, n, f, l, _, _ in Run(one).hits()}
    seen, counts = set(), collections.Counter()
    for _, name, file, line, inner, outer in Run(all_json).hits():
        key = (name, file, line)
        if key in prod or key in seen or (inner and DIESEL_MACRO_HOME.search(inner[0])):
            continue
        seen.add(key)
        counts[name.split("::")[0]] += 1
    print("sql-lint: informational, test code (not part of the pin; owner question D2): "
          + (", ".join(f"{n} {c}" for n, c in sorted(counts.items())) or "none"))


# --------------------------------------------------------------------------------------------------------- compiled set
def parse_depinfo(path):
    try:
        text = open(path, encoding="utf-8").read()
    except OSError as error:
        die(f"{path}: {error}")
    files = set()
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        head, sep, rest = line.partition(": ")
        if not sep:
            continue
        # `a.rmeta a.d: dep dep\ with\ space dep` (the first line); the later `dep:` lines hold no new file
        for token in re.split(r"(?<!\\) ", rest):
            token = token.strip().replace("\\ ", " ")
            if token:
                files.add(token)
    return files


def compiled_from(run, workspace_dir):
    """The source files of every compiled workspace target of one run, from the dep-info that rustc wrote for it."""
    files = set()
    n = 0
    for art in run.artifacts:
        manifest = art.get("manifest_path", "")
        if not manifest.startswith(workspace_dir.rstrip("/") + "/"):
            continue
        for name in art.get("filenames", []):
            stem = os.path.basename(name)
            stem = re.sub(r"\.(rmeta|rlib|d|exe|pdb)$", "", stem)
            candidates = [stem, stem[3:]] if stem.startswith("lib") else [stem]
            for cand in candidates:
                dep = os.path.join(os.path.dirname(name), cand + ".d")
                if os.path.isfile(dep):
                    for f in parse_depinfo(dep):
                        files.add(os.path.normpath(os.path.join(workspace_dir, f)).replace("\\", "/"))
                    n += 1
                    break
            else:
                # a workspace target whose dep-info is missing is a target whose sources are unknown: fail closed
                die(f"no dep-info next to {name}: the sources of that target are unknown")
    return files, n


def cmd_compiled(argv):
    repo, workspace_rel, allow_rs, allow_data, prod_json, all_json, config_rel = argv[0], argv[1], argv[2], argv[3], argv[4], argv[5], argv[6]
    workspace_dir = os.path.join(repo, workspace_rel).replace("\\", "/")
    # S-RAW-0e: PROD is the colon-separated list of the production runs (dev, release, the musl targets): a non-.rs file that only ONE of them
    # compiles in (an include_str! under cfg(not(debug_assertions))) is a file a production target compiles in
    prod, n1 = set(), 0
    for one in prod_json.split(":"):
        files, n = compiled_from(Run(one), workspace_dir)
        prod |= files
        n1 += n
    every, n2 = compiled_from(Run(all_json), workspace_dir)
    if n1 == 0 or n2 == 0:
        die("no dep-info file was found for the compiled targets (cargo changed where it writes them, or the target directory was cleaned)")
    every |= prod
    tracked = subprocess.run(["git", "-C", repo, "ls-files", "-z", "--", workspace_rel], capture_output=True)
    if tracked.returncode != 0:
        die("git ls-files failed: " + tracked.stderr.decode(errors="replace").strip())
    tracked_files = [f for f in tracked.stdout.decode(errors="surrogateescape").split("\0") if f]

    def read_list(path):
        out = set()
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                line = line.split("#", 1)[0].strip()
                if line:
                    out.add(line)
        return out

    allowed_rs, allowed_data = read_list(allow_rs), read_list(allow_data)
    problems = []
    rs_tracked = {f for f in tracked_files if f.endswith(".rs") or f.endswith(".RS")}
    compiled_rel = {f[len(repo.rstrip("/")) + 1:] for f in every if f.startswith(repo.rstrip("/") + "/")}
    prod_rel = {f[len(repo.rstrip("/")) + 1:] for f in prod if f.startswith(repo.rstrip("/") + "/")}
    # a Rust file of the repository that a target of the workspace compiles in from OUTSIDE the workspace directory (`#[path = "../../agent/src/x.rs"]`,
    # `include!("../../../tools/x.rs")`): no tracked-file list of rust-backend contains it, and the scan exempts `agent/` and `tools/`
    for f in sorted(compiled_rel):
        if f.endswith(".rs") and not f.startswith(workspace_rel.rstrip("/") + "/"):
            problems.append(f"{f}: a Rust file outside {workspace_rel}/ that a target of the workspace compiles in (#[path], include!): its code is linted "
                            "but belongs to no crate's tracked list; move it into the workspace")
    for f in sorted(rs_tracked - compiled_rel):
        if f not in allowed_rs:
            problems.append(f"{f}: a tracked .rs file that no target of the workspace compiles (dead code, or code that a cfg / a path "
                            "hides from the compiler and so from the clippy guard): delete it, wire it in, or name it in ci/sql-lint/uncompiled-allow.txt")
    for f in sorted(allowed_rs - rs_tracked):
        problems.append(f"ci/sql-lint/uncompiled-allow.txt names {f}, which is not a tracked .rs file: remove the entry")
    for f in sorted(allowed_rs & compiled_rel):
        problems.append(f"ci/sql-lint/uncompiled-allow.txt names {f}, which IS compiled: remove the entry")
    # clippy writes the configuration file it READ into the dep-info of every target it checks (`tracked_path`): the proof, from the
    # compiler's own record, that the production run used ci/sql-lint/clippy.toml and not another file
    if config_rel not in prod_rel:
        problems.append(f"{config_rel} is not in the dep-info of the production run: clippy did not read the configuration (CLIPPY_CONF_DIR ignored or overridden)")
    for f in sorted(prod_rel):
        if f.endswith(".rs") or f == config_rel:
            continue
        if f not in allowed_data:
            problems.append(f"{f}: a file that is not a .rs and that a PRODUCTION target compiles in (include_str!, include_bytes!, "
                            "include!, #[path]): a SQL text or Rust code in a hidden fragment would not be read as source; name it in ci/sql-lint/compiled-data-allow.txt after review")
    for f in sorted(allowed_data - prod_rel):
        problems.append(f"ci/sql-lint/compiled-data-allow.txt names {f}, which no production target compiles in: remove the entry")
    if problems:
        fail(problems)
    print(f"sql-lint: compiled set OK: {len(rs_tracked)} tracked .rs files, {len(rs_tracked) - len(allowed_rs)} compiled by {n2} target(s), "
          f"{len(allowed_rs)} allow-listed; {len([f for f in prod_rel if not f.endswith('.rs')])} non-.rs files compiled into production, all allow-listed")


# ----------------------------------------------------------------------------------------------------------- inventory
SQL_PARAM_NAMES = {"sql", "query", "statement", "stmt", "sql_text", "identifier", "name", "text"}
SQL_PARAM_TYPE = re.compile(r"\bstr\b|String|ToStatement|AsRef<str>|Into<String>|\bT\b")
INVENTORY_PACKAGES = ("tokio-postgres", "diesel", "diesel-async", "postgres-protocol")


def split_top(s):
    out, depth, cur = [], 0, ""
    for i, c in enumerate(s):
        if c in "([{<":
            depth += 1
        elif c in ")]}>" and not (c == ">" and s[i - 1] == "-"):
            depth -= 1
        if c == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += c
    if cur.strip():
        out.append(cur)
    return out


def params_after(text, start):
    depth, i, buf = 0, start, []
    while i < len(text):
        c = text[i]
        if c in "([{" or (c == "<" and text[i - 1] not in "-="):
            depth += 1
        elif c in ")]}" or (c == ">" and text[i - 1] not in "-="):
            depth -= 1
            if depth == 0:
                break
        buf.append(c)
        i += 1
    return "".join(buf)[1:]


def sql_entry_points(root):
    found = set()
    for dirpath, _, names in os.walk(os.path.join(root, "src")):
        for name in names:
            if not name.endswith(".rs"):
                continue
            text = open(os.path.join(dirpath, name), encoding="utf-8", errors="replace").read()
            text = re.sub(r"//[^\n]*", "", text)
            for m in re.finditer(r"\bfn\s+(\w+)\s*(<[^(]*?>)?\s*\(", text):
                for param in split_top(params_after(text, m.end() - 1)):
                    if ":" not in param:
                        continue
                    pname, ptype = param.split(":", 1)
                    pname = re.sub(r"^\s*mut\s+", "", pname).strip()
                    if pname in SQL_PARAM_NAMES and SQL_PARAM_TYPE.search(ptype):
                        found.add(m.group(1))
    return found


def cmd_inventory(argv):
    lock, registry, inventory, config_path = argv[0], argv[1], argv[2], argv[3]
    versions = {}
    name = None
    for line in open(lock, encoding="utf-8"):
        m = re.match(r'name = "([^"]+)"', line)
        if m:
            name = m.group(1)
        m = re.match(r'version = "([^"]+)"', line)
        if m and name in INVENTORY_PACKAGES:
            versions.setdefault(name, []).append(m.group(1))
    config = read_toml(config_path)
    last_segments = collections.defaultdict(set)
    for kind in KINDS:
        for entry in config.get(f"disallowed-{kind}", []):
            parts = entry["path"].split("::")
            last_segments[parts[0]].add(parts[-1])
    pinned = collections.defaultdict(dict)
    for number, line in enumerate(open(inventory, encoding="utf-8"), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 2)
        if len(parts) != 3 or parts[2].split(":")[0] not in ("listed", "safe"):
            die(f"{inventory}:{number}: expected '<package> <fn> listed|safe:<why>'")
        pinned[parts[0]][parts[1]] = parts[2]
    problems = []
    for pkg in INVENTORY_PACKAGES:
        found_versions = versions.get(pkg)
        if not found_versions:
            continue  # not in this lock
        if len(found_versions) != 1:
            problems.append(f"{pkg}: {len(found_versions)} versions in the lock ({found_versions}): the inventory reads one")
            continue
        directory = None
        if os.path.isdir(registry):
            for index in sorted(os.listdir(registry)):
                candidate = os.path.join(registry, index, f"{pkg}-{found_versions[0]}")
                if os.path.isdir(candidate):
                    directory = candidate
                    break
        if directory is None:
            die(f"the source of {pkg} {found_versions[0]} is not in {registry}/*/: run cargo fetch first (a guard that cannot read the pinned source says nothing)")
        found = sql_entry_points(directory)
        if pkg == "diesel":
            defined = set()
            for dirpath, _, names in os.walk(os.path.join(directory, "src")):
                for fname in names:
                    if fname.endswith(".rs"):
                        with open(os.path.join(dirpath, fname), encoding="utf-8", errors="replace") as handle:
                            defined.update(re.findall(r"macro_rules!\s+([A-Za-z_][A-Za-z0-9_]*)", handle.read()))
            for macro in HIDDEN_DIESEL_MACROS:
                if macro not in defined:
                    problems.append(f"diesel {found_versions[0]}: the hidden macro `{macro}` listed in clippy.toml is no longer defined in the source "
                                    "(renamed or removed by an upgrade: the path resolves to nothing, so the entry guards nothing): update the lists")
        crate = pkg.replace("-", "_")
        known = set(pinned.get(pkg, {}))
        for fn in sorted(found - known):
            problems.append(f"{pkg} {found_versions[0]}: `{fn}` takes text that may be SQL and is NOT in ci/sql-lint/inventory.txt: review it, add it to "
                            f"clippy.toml when it runs or splices SQL, then pin it (`{pkg} {fn} listed` or `safe:<why>`)")
        for fn in sorted(known - found):
            problems.append(f"{pkg} {found_versions[0]}: inventory.txt pins `{fn}`, which the source no longer has: remove the line")
        for fn, status in sorted(pinned.get(pkg, {}).items()):
            if status == "listed" and fn not in last_segments.get(crate, set()):
                problems.append(f"{pkg}: `{fn}` is pinned `listed` but no path of clippy.toml for {crate} ends in it")
    for name in sorted(NOT_CANARIED):
        pkg = {"postgres_protocol": "postgres-protocol", "diesel": "diesel"}.get(name.split("::")[0])
        if pkg is None:
            continue  # a crate that is not a SQL crate of the inventory (nix, duct, tokio::process): nothing to pin there
        fn = name.split("::")[-1]
        if pkg == "diesel" and fn in HIDDEN_DIESEL_MACROS:
            continue  # a macro, not an entry point that takes text: its definition is checked above

        if fn not in pinned.get(pkg, {}):
            problems.append(f"{name} (not canaried) is not pinned in the inventory of {pkg}")
    if problems:
        fail(problems)
    print("sql-lint: inventory OK: " + ", ".join(f"{p} {versions[p][0]}: {len(pinned[p])} entry points" for p in INVENTORY_PACKAGES if p in versions))


# --------------------------------------------------------------------------------------------------------------- cargo config
SWALLOW = re.compile(r"^\s*\[?\s*(env|build|alias|patch|source|net|http|profile|unstable|credential|registries|registry|"
                     r"target\.[^\]]*\.(runner|rustflags|rustc-wrapper|rustc))\b|rustflags|rustc[-_]wrapper|rustc-workspace-wrapper|CLIPPY|cap-lints|\brustc\b\s*=", re.I)


def cmd_cargo_config(argv):
    root = argv[0]
    problems = []
    for base, _, names in os.walk(root):
        if os.path.basename(base) == ".cargo":
            for name in names:
                path = os.path.join(base, name)
                if name not in ("config", "config.toml"):
                    continue
                for number, line in enumerate(open(path, encoding="utf-8", errors="replace"), 1):
                    stripped = line.split("#", 1)[0]
                    if SWALLOW.search(stripped):
                        problems.append(f"{os.path.relpath(path, root)}:{number}: `{line.strip()}` can lower, redirect or swallow the lint "
                                        "(only [target.<triple>] linker settings are accepted beside the guard)")
        if ".git" in base.split(os.sep) or os.path.basename(base) == "target":
            continue
    for var in ("RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CLIPPY_ARGS",
                "CLIPPY_DISABLE_DOCS_LINKS", "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", "RUSTC"):
        if os.environ.get(var):
            problems.append(f"${var} is set in the environment of the guard: it can lower, redirect or swallow the lint")
    if problems:
        fail(problems)
    print("sql-lint: cargo configuration OK (no .cargo/config entry or environment variable that can hide a report)")


# ------------------------------------------------------------------------------------------------------- the typed library
# S-RAW-0d. The typed function library of the Postgres adapter (`functions.rs`, `catalog.rs`) is the ONE explicit home of the typed-binding
# macros (`define_sql_function!`, the operator macros). A binding is a Rust signature: the name is fixed in the source, no string reaches
# the store (owner decision 2026-12-13, D7 of the removal plan). The clippy guard lists those macros as disallowed so that a binding
# ANYWHERE ELSE is a site of the pin; in the library files they are counted as zero. The exemption is a list of exact files that lives in
# ci/arch/architecture.toml (`settings.sql_library_files`: the arch gate reads the same list and applies the same rule to the same files
# with a syntax tree; this is the second, independent reader), and a file is exempt only while it HOLDS NOTHING BUT DECLARATIONS:
#   * the file exists, is tracked, is named by `settings.sql_binding_globs` too;
#   * no free function with a body (a `fn main`, a helper that builds text), no `impl QueryFragment`, no `unsafe`, no `mod`,
#     `extern`, `static` or `macro_rules!`;
#   * no macro invocation but the typed declarations (`LIBRARY_MACROS`): no `format!`, `concat!`, `include_str!`, `write!`;
#   * no string literal anywhere but in an attribute that is not code (`sql_name`, `doc`, `diesel`, ..) or as the text of a typed
#     declaration; every `sql_name` is a plain lower-case identifier that is not on the deny-list of dangerous SQL functions, and every
#     operator text is one of `settings.sql_operator_tokens`.
# The methods of an `impl` / `trait` (the glue of the regex operators, `FromSql` of a marker type) may have a body: they hold no string,
# no macro, no `unsafe`, and every database sink in them is a site of the pin anyway (this exemption is of the MACROS only).
LIBRARY_MACROS = ("define_sql_function", "infix_operator", "postfix_operator", "prefix_operator", "table",
                  "allow_tables_to_appear_in_same_query", "joinable")
OPERATOR_MACROS = ("infix_operator", "postfix_operator", "prefix_operator")
ATTRIBUTE_WITH_TEXT = ("doc", "sql_name", "diesel", "cfg", "cfg_attr", "allow", "warn", "deny", "must_use", "deprecated", "derive")
# S-RAW-0e (QA finding 6): matched with `fullmatch`. The old `^..$` let `$` match BEFORE a final line feed, so the raw string
# `r"pg_reload_conf<LF>"` was a plain name here and the deny-list compared the whole text with an exact entry.
SQL_NAME = re.compile(r"[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)?")
STRING_START = re.compile(r'(br|cr|r|b|c)?(#*)"')
IDENT = re.compile(r"(?:r#)?[A-Za-z_][A-Za-z0-9_]*")
NUMBER = re.compile(r"[0-9][0-9A-Za-z_]*")
OPENERS = {"(": ")", "[": "]", "{": "}"}
# an identifier before `!` that is a keyword (`if !(a)`, `while !(b)`), not a macro name
KEYWORDS_BEFORE_NOT = {"if", "while", "return", "match", "in", "else", "as", "let", "mut", "move", "break", "yield", "await", "unsafe"}


class LexError(Exception):
    pass


def lex_rust(text):
    """[(kind, value, line)]: kinds id, str, char, num, punct, open, close. Comments are dropped (a `///` comment is a doc attribute)."""
    toks = []
    i, n, line = 0, len(text), 1
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c.isspace():
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            depth, i = 1, i + 2
            while i < n and depth:
                if text.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif text.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    line += text[i] == "\n"
                    i += 1
            if depth:
                raise LexError(f"line {line}: an unterminated block comment")
        else:
            m = STRING_START.match(text, i)
            if m and (m.group(1) in ("r", "br", "cr") or (not m.group(2))):
                prefix, hashes = m.group(1) or "", m.group(2)
                start_line, j = line, m.end()
                if prefix in ("r", "br", "cr"):
                    end = text.find('"' + hashes, j)
                    if end < 0:
                        raise LexError(f"line {line}: an unterminated raw string")
                    body, j = text[j:end], end + 1 + len(hashes)
                else:
                    while j < n and text[j] != '"':
                        j += 2 if text[j] == "\\" else 1
                    if j >= n:
                        raise LexError(f"line {line}: an unterminated string")
                    body, j = text[m.end():j], j + 1
                line += body.count("\n")
                toks.append(("str", body, start_line))
                i = j
                continue
            if c == "'":
                if text.startswith("'\\", i):
                    j = i + 3  # the escaped character itself may be a quote (`'\''`) or a backslash (`'\\'`)
                    while j < n and text[j] != "'":
                        j += 1
                    toks.append(("char", text[i:j + 1], line))
                    i = j + 1
                elif i + 2 < n and text[i + 2] == "'":
                    toks.append(("char", text[i:i + 3], line))
                    i += 3
                else:
                    m = IDENT.match(text, i + 1)
                    if not m:
                        raise LexError(f"line {line}: a quote that is neither a character nor a lifetime")
                    toks.append(("id", "'" + m.group(0), line))
                    i = m.end()
                continue
            m = IDENT.match(text, i)
            if m:
                toks.append(("id", m.group(0), line))
                i = m.end()
                continue
            m = NUMBER.match(text, i)
            if m:
                toks.append(("num", m.group(0), line))
                i = m.end()
                continue
            if c in OPENERS:
                toks.append(("open", c, line))
            elif c in OPENERS.values():
                toks.append(("close", c, line))
            else:
                toks.append(("punct", c, line))
            i += 1
    return toks


def pair_groups(toks):
    """match[i] = the index of the closing token of the group that opens at i (and the reverse); fails on unbalanced groups."""
    match, stack = {}, []
    for index, (kind, value, line) in enumerate(toks):
        if kind == "open":
            stack.append(index)
        elif kind == "close":
            if not stack or OPENERS[toks[stack[-1]][1]] != value:
                raise LexError(f"line {line}: an unbalanced '{value}'")
            opener = stack.pop()
            match[opener], match[index] = index, opener
    if stack:
        raise LexError(f"line {toks[stack[-1]][2]}: an unclosed '{toks[stack[-1]][1]}'")
    return match


def dangerous_name(name, dangerous):
    last = name.rsplit(".", 1)[-1].lower()
    for entry in dangerous:
        entry = entry.lower()
        if (last.startswith(entry[:-1]) if entry.endswith("*") else last == entry):
            return entry
    return None


def library_problems(text, operator_tokens, dangerous):
    """The reasons a source text is not a declarations-only library file; [] when it is one."""
    try:
        toks = lex_rust(text)
        match = pair_groups(toks)
    except LexError as error:
        return [f"cannot be read as Rust: {error}"]
    problems = []

    def problem(line, what):
        problems.append(f"line {line}: {what}")

    def text_of_declaration(value, line, what):
        if what == "name":
            if not SQL_NAME.fullmatch(value):
                problem(line, f"sql_name {value!r} is not a plain (schema-qualified) lower-case identifier: diesel splices it into the statement")
            elif dangerous_name(value, dangerous):
                problem(line, f"a binding of the SQL function {value!r}, which is on settings.sql_dangerous_functions")
        else:
            inner = value[1:] if value.startswith(" ") else value
            inner = inner[:-1] if inner.endswith(" ") else inner
            if inner not in operator_tokens:
                problem(line, f"the operator text {value!r} is not one of settings.sql_operator_tokens")

    def walk_macro(name, lo, hi):
        """The arguments of a typed-declaration macro: the only place a string may stand, and only as a plain name or an operator."""
        strings = 0
        index = lo
        while index < hi:
            kind, value, line = toks[index]
            if kind == "str":
                strings += 1
                if name in OPERATOR_MACROS:
                    if strings == 1:
                        text_of_declaration(value, line, "operator")
                    else:
                        problem(line, f"a second string literal in {name}!")
                elif index >= 2 and toks[index - 1][1] == "=" and toks[index - 2][1] == "sql_name":
                    text_of_declaration(value, line, "name")
                else:
                    problem(line, f"a string literal in {name}! that is not a `sql_name`")
            elif kind == "id" and value == "fn" and name == "define_sql_function" and index + 1 < hi and toks[index + 1][0] == "id":
                fname = toks[index + 1][1]
                if dangerous_name(fname, dangerous):
                    problem(line, f"a binding of the SQL function {fname!r}, which is on settings.sql_dangerous_functions")
            elif kind == "id" and value == "unsafe":
                problem(line, "`unsafe`")
            elif (kind == "id" and index + 2 < hi and toks[index + 1][1] == "!" and toks[index + 2][0] == "open"
                  and value not in KEYWORDS_BEFORE_NOT):
                problem(line, f"macro `{value}!` inside {name}!")
            index += 1

    def walk(lo, hi):
        index = lo
        while index < hi:
            kind, value, line = toks[index]
            if kind == "punct" and value == "#" and index + 1 < hi:
                nxt = index + 1
                if toks[nxt][1] == "!":
                    nxt += 1
                if nxt < hi and toks[nxt][1] == "[":
                    close = match[nxt]
                    first = toks[nxt + 1][1] if nxt + 1 < close else ""
                    for k in range(nxt + 1, close):
                        if toks[k][0] == "str":
                            if first not in ATTRIBUTE_WITH_TEXT:
                                problem(toks[k][2], f"a string literal in the attribute #[{first} ..]")
                            elif k >= 2 and toks[k - 1][1] == "=" and toks[k - 2][1] == "sql_name":
                                text_of_declaration(toks[k][1], toks[k][2], "name")
                    index = close + 1
                    continue
            if kind == "str":
                problem(line, "a string literal outside the typed declarations (the file holds declarations only)")
            elif kind == "id" and value == "unsafe":
                problem(line, "`unsafe`")
            elif kind == "id" and index + 2 < hi and toks[index + 1][1] == "!" and toks[index + 2][0] == "open" and value not in KEYWORDS_BEFORE_NOT:
                if value in LIBRARY_MACROS:
                    close = match[index + 2]
                    walk_macro(value, index + 3, close)
                    index = close + 1
                    continue
                problem(line, f"macro `{value}!` (the typed library invokes the typed-declaration macros and no other)")
            index += 1

    walk(0, len(toks))

    # S-RAW-0e (QA finding 6c): `use diesel::query_builder::QueryFragment as QF; impl QF<Pg> for X` is the same hand-written fragment.
    # Every name the file gives to `QueryFragment` is a name of it.
    qf_names = {"QueryFragment"}
    for number, (kind, value, line) in enumerate(toks):
        if kind == "id" and value == "QueryFragment" and number + 2 < len(toks) and toks[number + 1][1] == "as" and toks[number + 2][0] == "id":
            qf_names.add(toks[number + 2][1])

    # the items of the top level: what the token walk cannot see (a free function, a module, a hand-written query fragment)
    qualifiers = ("const", "async", "unsafe", "extern", "default", "safe")
    item_words = ("fn", "impl", "trait", "mod", "struct", "enum", "union")

    def keyword_at(index):
        """Skip the qualifiers of an item (`pub`, `const fn`, `unsafe impl`, `extern "C" fn`); (index of the keyword, its qualifiers)."""
        found = []
        while index < len(toks) and toks[index][0] == "id" and toks[index][1] in qualifiers:
            nxt = index + 1
            if nxt < len(toks) and toks[nxt][0] == "str":
                nxt += 1
            if nxt < len(toks) and toks[nxt][0] == "id" and toks[nxt][1] in qualifiers + item_words:
                found.append(toks[index][1])
                index = nxt
                continue
            break
        return index, found

    def end_of(index, stop_at_brace):
        """The index of the last token of the item that starts at `index`: the end of its first `{ .. }` group or its `;`."""
        j = index
        while j < len(toks):
            if toks[j][0] == "open" and toks[j][1] == "{" and stop_at_brace:
                return match[j]
            if toks[j][0] == "open":
                j = match[j] + 1
                continue
            if toks[j][1] == ";":
                return j
            j += 1
        return len(toks) - 1

    index = 0
    while index < len(toks):
        while index < len(toks) and toks[index][1] == "#":  # attributes of the item
            index += 1
            if index < len(toks) and toks[index][1] == "!":
                index += 1
            if index >= len(toks) or toks[index][1] != "[":
                break
            index = match[index] + 1
        if index >= len(toks):
            break
        start = index
        if toks[index][1] == "pub":
            index += 1
            if index < len(toks) and toks[index][1] == "(":
                index = match[index] + 1
        index, _ = keyword_at(index)
        if index >= len(toks):
            break
        kind, word, line = toks[index]
        if kind == "id" and word in item_words:
            end = end_of(index, True)
            if word == "fn":
                name = toks[index + 1][1] if index + 1 < len(toks) else "?"
                problem(line, f"a free function with a body (`fn {name}`): the file holds declarations only")
            elif word == "mod":
                problem(line, "a `mod`: the file holds declarations only")
            # (an `impl <QueryFragment> for ..` is judged below, by the pass over every `impl`, so that one in a const block is found too)
        elif kind == "id" and word in ("use", "type", "const"):
            end = end_of(index, False)
        elif kind == "id" and word == "static":
            problem(line, "a `static`: the file holds declarations only")
            end = end_of(index, False)
        elif kind == "id" and word == "extern":
            problem(line, "an `extern` item: the file holds declarations only")
            end = end_of(index, True)
        elif kind == "id" and word == "macro_rules":
            problem(line, "`macro_rules!`: the file holds declarations only")
            end = end_of(index, True)
        else:
            # a macro invocation `path ! group [;]`: its name is judged by the token walk; here only its extent is needed
            j = index
            while j < len(toks) and toks[j][0] == "id" or (j < len(toks) and toks[j][1] == ":"):
                j += 1
            if j + 1 < len(toks) and toks[j][1] == "!" and toks[j + 1][0] == "open":
                end = match[j + 1]
                if end + 1 < len(toks) and toks[end + 1][1] == ";":
                    end += 1
            else:
                # a shape this reader cannot place: refuse rather than skip (a token pattern it does not know may hide code)
                problem(line, f"an item the checker cannot place (it starts with {word!r}): the file holds declarations only")
                end = end_of(index, True)
        index = max(end, start) + 1
    # a function item nested in a body (an `fn name` inside the braces of another function)
    bodies = []
    for index, (kind, value, line) in enumerate(toks):
        if kind == "id" and value == "fn" and index + 1 < len(toks) and toks[index + 1][0] == "id":
            if any(opener < index < closer for opener, closer in bodies):
                problem(line, f"a function item (`fn {toks[index + 1][1]}`) nested in a body")
            j = index + 2  # the body of this function, if it has one: the first `{` before a `;`
            while j < len(toks) and toks[j][1] != ";" and not (toks[j][0] == "open" and toks[j][1] == "{"):
                j = match[j] + 1 if toks[j][0] == "open" else j + 1
            if j < len(toks) and toks[j][0] == "open" and toks[j][1] == "{":
                bodies.append((j, match[j]))

    # S-RAW-0e (QA finding 6b). The passes above judge the TOP level and the bodies of functions. A function item or an `impl QueryFragment`
    # inside the initialiser of a `const _: () = { .. }`, in a type-position block (`[u8; { fn f() .. }]`), or a `macro_rules!` anywhere
    # are items the top-level walk steps over (a `const` item is skipped to its `;`). Judged here by what ENCLOSES each token.
    enclosing = [-1] * len(toks)
    stack = []
    for index, (kind, value, line) in enumerate(toks):
        enclosing[index] = stack[-1] if stack else -1
        if kind == "open":
            stack.append(index)
        elif kind == "close":
            stack.pop()

    def head_words(opener):
        """The identifiers of the item head in front of a group: back from the opener to the previous `;`, `}` or the start of the
        enclosing group (groups `( .. )` and `[ .. ]` of the head, the attributes and the parameters, are stepped over)."""
        words, j = [], opener - 1
        while j >= 0 and j > enclosing[opener]:
            kind, value, _ = toks[j]
            if kind == "close" and value == "}" or (kind == "punct" and value == ";"):
                break
            if kind == "close":
                j = match[j] - 1
                continue
            if kind == "id":
                words.append(value)
            j -= 1
        return words

    for index, (kind, value, line) in enumerate(toks):
        if kind != "id":
            continue
        if value == "macro_rules" and index + 1 < len(toks) and toks[index + 1][1] == "!":
            problem(line, "`macro_rules!`: the file holds declarations only")
        if value == "fn" and index + 1 < len(toks) and toks[index + 1][0] == "id":
            parent = enclosing[index]
            if parent < 0:
                continue  # the top level: judged by the item walk above
            words = head_words(parent)
            ok = False
            if toks[parent][1] == "{" and ("impl" in words or "trait" in words) and "fn" not in words:
                ok = True  # a method of an impl / trait: glue code, holds no string, macro or unsafe (judged above) and sinks are sites anyway
            elif parent >= 2 and toks[parent - 1][1] == "!" and toks[parent - 2][1] in LIBRARY_MACROS:
                ok = True  # the signature of a typed declaration
            elif "fn" in words:
                ok = True  # nested in a function body: judged by the nested-function pass above
            if not ok:
                problem(line, f"a function item (`fn {toks[index + 1][1]}`) outside an impl / trait body and a typed declaration "
                              "(a const block or a type-position block hides it from the item walk)")
        if value == "impl":
            names = set()
            j = index + 1
            while j < len(toks) and not (toks[j][0] == "open" and toks[j][1] == "{") and toks[j][1] != ";" and toks[j][0] != "close":
                if toks[j][0] == "open":
                    j = match[j] + 1
                    continue
                if toks[j][0] == "id":
                    names.add(toks[j][1])
                j += 1
            if "for" in names and names & qf_names:
                problem(line, "`impl QueryFragment`: a hand-written query fragment writes SQL text")
    return sorted(set(problems), key=lambda p: (int(re.match(r"line (\d+)", p).group(1)) if p.startswith("line ") else 0, p))


def library_files(root, arch_toml):
    """The list of settings.sql_library_files after the structural checks; fails (exit 1) when a file is not a declarations-only
    library file. Returns (files, number of declarations-only files)."""
    config = read_toml(arch_toml)
    settings = config.get("settings")
    if not isinstance(settings, dict):
        die(f"{arch_toml}: no [settings] table")
    files = settings.get("sql_library_files", [])
    bindings = settings.get("sql_binding_globs", [])
    operators = settings.get("sql_operator_tokens", [])
    dangerous = settings.get("sql_dangerous_functions", [])
    if not all(isinstance(x, list) and all(isinstance(e, str) for e in x) for x in (files, bindings, operators, dangerous)):
        die(f"{arch_toml}: sql_library_files / sql_binding_globs / sql_operator_tokens / sql_dangerous_functions must be lists of strings")
    problems = []
    seen = set()
    for f in files:
        if f in seen:
            problems.append(f"settings.sql_library_files lists {f} twice")
            continue
        seen.add(f)
        shape_ok = (f.endswith(".rs") and not f.startswith("/") and "\\" not in f and not any(c in f for c in "*?")
                    and all(p not in ("", ".", "..") for p in f.split("/")) and "/" in f)
        if not shape_ok:
            problems.append(f"{f}: a library file is a concrete relative path of a .rs file (no glob, no '..')")
            continue
        if f not in bindings:
            problems.append(f"{f}: not named by settings.sql_binding_globs (a library file is a binding module first)")
        path = os.path.join(root, f)
        if not os.path.isfile(path):
            problems.append(f"{f}: settings.sql_library_files names a file that does not exist (a library file that is not there yet is not "
                            "authorised in advance: the change that creates the file adds it)")
            continue
        try:
            tracked = subprocess.run(["git", "-C", root, "ls-files", "--error-unmatch", "--", f], capture_output=True, text=True)
        except OSError as error:
            die(f"git cannot be run to check that {f} is tracked ({error})")
        if tracked.returncode != 0:
            problems.append(f"{f}: settings.sql_library_files names a file that git does not track")
            continue
        try:
            with open(path, encoding="utf-8") as handle:
                source = handle.read()
        except (OSError, UnicodeDecodeError) as error:
            die(f"{f}: cannot be read ({error})")
        for p in library_problems(source, operators, dangerous):
            problems.append(f"{f}: {p}")
    if problems:
        fail([f"the typed function library check failed (the exemption of the typed bindings from the pin is void): {p}" for p in problems])
    return files


# S-RAW-0e (QA finding 4 of round 3). The library was guarded by a BLOCKLIST of dangerous names; a binding of `ts_stat` (runs its text argument
# as SQL), `setval`, `pg_notify`, `pg_advisory_unlock_all` passed and was counted as zero. The library is now pinned BY BINDING: one line per
# declaration of every binding module (macro kind, Rust name, SQL name, arguments and result), ci/baselines/sql-library.txt, generated from the
# actual files by `check-sql-lint.sh --refresh` and compared for equality on every run. A new or changed binding is a diff of that file, which
# the PR guard refuses without the owner's label (kind sql-library of baseline_guard.py). The files are `settings.sql_binding_globs`, so the
# two bindings of tx.rs and channels.rs (counted in the pin of the compiler guard) are pinned by name as well.
BINDING_NAMES = ("define_sql_function", "sql_function", "infix_operator", "postfix_operator", "prefix_operator",
                 "__diesel_infix_operator", "__diesel_operator_body", "__diesel_operator_to_sql", "diesel_infix_operator",
                 "diesel_postfix_operator", "diesel_prefix_operator", "no_arg_sql_function", "no_arg_sql_function_body",
                 "no_arg_sql_function_body_except_to_sql")
FUNCTION_MACROS = ("define_sql_function", "sql_function")


def render_tokens(toks, lo, hi):
    parts = []
    for kind, value, _ in toks[lo:hi]:
        parts.append('"' + value.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r") + '"' if kind == "str" else value)
    return " ".join(parts)


def function_declarations(macro, toks, match, lo, hi):
    """The `fn` declarations of a define_sql_function! group (or of an `extern "SQL"` block): one line each."""
    out, attrs, index = [], [], lo
    while index < hi:
        kind, value, _ = toks[index]
        if kind == "punct" and value == "#" and index + 1 < hi and toks[index + 1][1] == "[":
            close = match[index + 1]
            if not (index + 2 < close and toks[index + 2][1] == "doc"):
                attrs.append(render_tokens(toks, index + 2, close))
            index = close + 1
            continue
        if kind == "id" and value == "fn" and index + 1 < hi and toks[index + 1][0] == "id":
            name = toks[index + 1][1]
            j = index + 2
            while j < hi and toks[j][1] != ";":
                j = match[j] + 1 if toks[j][0] == "open" else j + 1
            sql_name = name
            other = []
            for attr in attrs:
                found = re.fullmatch(r'sql_name = "(.*)"', attr)
                if found:
                    sql_name = found.group(1)
                else:
                    other.append(attr)
            out.append(f"{macro} | {name} | {sql_name} | {'; '.join(other)} | {render_tokens(toks, index + 2, j)}")
            attrs = []
            index = j
        index += 1
    return out


def binding_declarations(text):
    """Every typed declaration of a source text, canonical, in source order: `<macro> | <rust name> | <sql name> | <attributes> | <signature>`
    for a function, `<macro> | <tokens of the arguments>` for an operator or an unknown binding macro."""
    toks = lex_rust(text)
    match = pair_groups(toks)
    out = []
    for index, (kind, value, line) in enumerate(toks):
        if kind == "id" and value in BINDING_NAMES and index + 2 < len(toks) and toks[index + 1][1] == "!" and toks[index + 2][0] == "open":
            lo, hi = index + 3, match[index + 2]
            if value in FUNCTION_MACROS:
                out += function_declarations(value, toks, match, lo, hi)
            else:
                out.append(f"{value} | {render_tokens(toks, lo, hi)}")
        elif kind == "punct" and value == "#" and index + 1 < len(toks) and toks[index + 1][1] == "[":
            close = match[index + 1]
            if any(t[0] == "id" and t[1] == "declare_sql_function" for t in toks[index + 2:close]):
                # `#[declare_sql_function] extern "SQL" { fn .. }`
                j = close + 1
                while j < len(toks) and toks[j][1] == "#" and j + 1 < len(toks) and toks[j + 1][1] == "[":
                    j = match[j + 1] + 1
                if j < len(toks) and toks[j][1] == "extern":
                    while j < len(toks) and not (toks[j][0] == "open" and toks[j][1] == "{"):
                        j += 1
                    if j < len(toks):
                        out += function_declarations("declare_sql_function", toks, match, j + 1, match[j])
                        continue
                out.append(f"declare_sql_function | {render_tokens(toks, index + 2, close)}")
    return out


def glob_regex(pattern):
    out, index = "", 0
    while index < len(pattern):
        if pattern.startswith("**", index):
            out += ".*"
            index += 2
        elif pattern[index] == "*":
            out += "[^/]*"
            index += 1
        elif pattern[index] == "?":
            out += "[^/]"
            index += 1
        else:
            out += re.escape(pattern[index])
            index += 1
    return re.compile(out)


def binding_files(root, arch_toml):
    """The tracked files of settings.sql_binding_globs, sorted."""
    settings = read_toml(arch_toml).get("settings", {})
    globs = settings.get("sql_binding_globs", [])
    tracked = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True)
    if tracked.returncode != 0:
        die("git ls-files failed: " + tracked.stderr.decode(errors="replace").strip())
    names = [f for f in tracked.stdout.decode(errors="surrogateescape").split("\0") if f]
    regexes = [glob_regex(g) for g in globs]
    return sorted(f for f in names if any(r.fullmatch(f) for r in regexes))


def pinned_bindings(root, arch_toml):
    lines = []
    for f in binding_files(root, arch_toml):
        try:
            with open(os.path.join(root, f), encoding="utf-8") as handle:
                source = handle.read()
        except (OSError, UnicodeDecodeError) as error:
            die(f"{f}: cannot be read ({error})")
        try:
            declarations = binding_declarations(source)
        except LexError as error:
            fail([f"{f}: cannot be read as Rust: {error}: the bindings of the file cannot be pinned"])
        lines += [f"{f} | {d}" for d in declarations]
    return lines


LIBRARY_PIN_HEADER = """# The typed function library, pinned BY BINDING (VEZHA-29 S-RAW-0e): one line per declaration of every binding module
# (settings.sql_binding_globs of ci/arch/architecture.toml): '<file> | <macro> | <rust name> | <sql name> | <attributes> | <arguments and result>'
# (an operator: '<file> | <macro> | <tokens of the declaration>'). GENERATED by scripts/ci/check-sql-lint.sh --refresh from the files; the gate
# compares it for EQUALITY with what the files declare, and the PR guard refuses a line that is new or changed without the owner's label
# `baseline-accepted`. A new binding is the owner's decision (what the function does, not that it has a Rust signature)."""


def cmd_library(argv):
    """library ROOT ARCH-TOML [PIN [--write]]: every file of settings.sql_library_files exists and holds typed declarations only; with PIN,
    the declarations of every binding module equal the lines of PIN (--write: PIN is rewritten from the files)."""
    write = "--write" in argv
    args = [a for a in argv if a != "--write"]
    if len(args) not in (2, 3) or (write and len(args) != 3):
        die("usage: sql_lint.py library ROOT ARCH-TOML [PIN [--write]]")
    root, arch_toml = args[:2]
    files = library_files(root, arch_toml)
    print(f"sql-lint: library OK: {len(files)} file(s) hold typed declarations only ({', '.join(files) or 'none'})")
    if len(args) == 2:
        return
    actual = pinned_bindings(root, arch_toml)
    if write:
        with open(args[2], "w", encoding="utf-8", newline="\n") as handle:
            handle.write(LIBRARY_PIN_HEADER + "\n" + "".join(line + "\n" for line in sorted(actual)))
        print(f"sql-lint: wrote {args[2]}: {len(actual)} bindings")
        return
    try:
        with open(args[2], encoding="utf-8") as handle:
            pinned = [line.rstrip("\n") for line in handle if line.strip() and not line.startswith("#")]
    except OSError as error:
        fail([f"{args[2]} cannot be read ({error}): the library has no pin by binding name; create it with scripts/ci/check-sql-lint.sh --refresh"])
    extra = collections.Counter(actual) - collections.Counter(pinned)
    lost = collections.Counter(pinned) - collections.Counter(actual)
    if extra or lost:
        fail([f"the typed bindings of the files are not the pinned library ({os.path.basename(args[2])}): + declared but not pinned, - pinned but not declared"]
             + [f"  + {line}" for line in sorted(extra.elements())] + [f"  - {line}" for line in sorted(lost.elements())]
             + ["a new or changed binding is the owner's decision: review it, then scripts/ci/check-sql-lint.sh --refresh and commit the file "
                "(the PR guard refuses a line that is new without the label baseline-accepted)"])
    print(f"sql-lint: library pin OK: {len(actual)} bindings equal ci/baselines/sql-library.txt")



COMMANDS = {
    "check-config": cmd_check_config,
    "canary": cmd_canary,
    "corpus": cmd_corpus,
    "sites": cmd_sites,
    "library": cmd_library,
    "compiled": cmd_compiled,
    "inventory": cmd_inventory,
    "cargo-config": cmd_cargo_config,
    "test-sites": cmd_test_sites,
}


def main(argv):
    if len(argv) < 2 or argv[1] not in COMMANDS:
        die("usage: sql_lint.py " + "|".join(COMMANDS) + " ...")
    COMMANDS[argv[1]](argv[2:])


if __name__ == "__main__":
    main(sys.argv)
