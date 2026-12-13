#!/usr/bin/env python3
"""Helper of scripts/ci/check-sql-lint.sh (VEZHA-29 S-RAW-0c): the compiler-resolved raw-SQL guard. Standard library only.

The guard is clippy's `disallowed_methods` / `disallowed_types` / `disallowed_macros` over the paths of ci/sql-lint/clippy.toml,
resolved by the type system (an alias, a glob import, a UFCS call, a trait-qualified call, a method on a generic `G: GenericClient`,
a function used as a value and a macro expansion all resolve to the same definition). This file reads what clippy says; it never
looks at the source text. Commands (each prints its findings and exits 1, or exits 2 when its INPUT is unusable: fail closed):

  check-config CONFIG            the config is exactly the three REQUIRED lists (no path missing, none extra, every entry has a
                                 reason and allow-invalid = true)
  canary CONFIG JSON...          every REQUIRED path (but the NOT_CANARIED ones) is REPORTED by the canary run
  sites JSON... > counted        the production run reduced to `<count> <path> <file>`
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
std::process::Command::new tokio::process::Command::new std::os::unix::process::CommandExt::exec nix::unistd::execv
nix::unistd::execve nix::unistd::execvp nix::unistd::execvpe nix::unistd::fexecve nix::unistd::execveat duct::cmd xshell::Shell::cmd
""".split()
REQUIRED_TYPES = """
diesel::expression::SqlLiteral diesel::expression::UncheckedBind diesel::query_builder::SqlQuery
diesel::query_builder::BoxedSqlQuery diesel::query_builder::BoxedCloneSqlQuery diesel::query_builder::CollectedQuery
""".split()
REQUIRED_MACROS = """
diesel::define_sql_function diesel::declare_sql_function diesel::infix_operator diesel::postfix_operator diesel::prefix_operator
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
KINDS = {"methods": REQUIRED_METHODS, "types": REQUIRED_TYPES, "macros": REQUIRED_MACROS}
LINT_KIND = {"clippy::disallowed_methods": "method", "clippy::disallowed_types": "type", "clippy::disallowed_macros": "macro"}
MESSAGE = re.compile(r"^use of a disallowed (method|type|macro) `([^`]+)`")
CANARY_FILE = "zz_sql_lint_canary.rs"
UNSAFE_PATH = "rustc::unsafe_code"
# diesel's OWN macros expand to calls of the listed functions (`table!` writes `push_identifier`): a hit whose innermost
# expansion is defined in the source tree of diesel is the macro's implementation and not a call of the code under review. The
# macros that carry caller-chosen text (`define_sql_function!`, the operator macros) are listed as macros and reported at the
# call site by their own entry.
DIESEL_MACRO_HOME = re.compile(r"[/\\]registry[/\\]src[/\\][^/\\]+[/\\]diesel(_derives)?-\d[^/\\]*[/\\]")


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
        """(kind, path, file, line, innermost_expansion_def) of every disallowed-* report; fails on anything it cannot read."""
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
                exp = prim[0].get("expansion")
                inner = None
                if exp:
                    d = exp.get("def_site_span") or {}
                    inner = (d.get("file_name") or "", " ".join(t.get("text", "") for t in d.get("text", []))[:80])
                yield "unsafe", UNSAFE_PATH, prim[0]["file_name"], prim[0]["line_start"], inner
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
            expansion = span.get("expansion")
            inner = None
            if expansion:
                inner = expansion.get("def_site_span") or {}
                inner = (inner.get("file_name") or "", " ".join(t.get("text", "") for t in inner.get("text", []))[:80])
            yield m.group(1), m.group(2), span["file_name"], span["line_start"], inner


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
        for kind, name, file, line, inner in run.hits():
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


def cmd_sites(argv):
    root = argv[0]
    prefix = argv[1]  # the workspace directory relative to the repository root, e.g. rust-backend
    counts = collections.Counter()
    ignored = 0
    for path in argv[2:]:
        run = Run(path)
        seen = set()
        for kind, name, file, line, inner in run.hits():
            # the same message arrives once per target that compiles the file (a lib and its unit-test build); count the SITE once
            key = (name, file, line)
            if key in seen:
                continue
            seen.add(key)
            if inner and DIESEL_MACRO_HOME.search(inner[0]):
                ignored += 1
                continue
            absolute = repo_relative(file, root)  # an absolute path: generated code in an in-tree target directory, or a registry source
            if absolute is not None and absolute.startswith("<external>"):
                die(f"{path}: a hit in a source outside the repository ({file}): {name}")
            counts[(name, absolute if absolute is not None else f"{prefix}/{file.replace(chr(92), '/')}")] += 1
    for (name, file), count in sorted(counts.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        print(f"{count} {name} {file}")
    print(f"sql-lint: {sum(counts.values())} sites in {len(counts)} (path, file) groups; {ignored} hits inside diesel's own macros ignored", file=sys.stderr)


def cmd_test_sites(argv):
    """Informational: the sites of test code (reported by the all-targets run, not by the production run)."""
    root, prefix, prod_json, all_json = argv
    prod = {(n, f, l) for _, n, f, l, _ in Run(prod_json).hits()}
    seen, counts = set(), collections.Counter()
    for _, name, file, line, inner in Run(all_json).hits():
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
    prod, n1 = compiled_from(Run(prod_json), workspace_dir)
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


COMMANDS = {
    "check-config": cmd_check_config,
    "canary": cmd_canary,
    "sites": cmd_sites,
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
