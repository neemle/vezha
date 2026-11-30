#!/usr/bin/env bash
# The dependency rule of the NATS adapter crate (VEZHA-36 O1a; rulebook 201, 201.1; layer `adapters` of ci/arch/architecture.toml).
#
#   check-adapter-nats-deps.sh [--cargo-tree]
#
# rust-backend/crates/vezha-adapter-nats implements the EventBus port of vezha-application over async-nats. It is the ONE crate whose
# production code names the NATS client: since VEZHA-36 O1b the backend's call sites go through the port, and the backend keeps the
# client ONLY as a `[dev-dependencies]` entry (the in-process stub the tests run against is a server the REAL client talks to, the raw
# client of the real-NATS tests, the hand-made messages). This script is the closed list; the arch gate's `[[forbid]]` keeps the client
# out of the domain and application layers and cannot say "adapters except this crate", so the other crates are covered here.
#
# Default mode (static; no cargo; Python 3.11+ for tomllib; check-ci-guards.sh runs it in every Rust job):
#   1. every entry of EVERY dependency table of the manifest (`dependencies`, `build-dependencies`, `dev-dependencies`, the same under
#      `[target.<cfg>.*]`, the underscore spellings, a multi-line or dotted entry: the manifest is parsed, not grepped) is on the
#      allowed list: normal `async-nats async-trait bytes futures-util tokio tracing vezha-application vezha-domain`, dev additionally
#      `uuid`, build none. An entry that renames a package (the real name would be hidden), points at git / a registry or a path other
#      than the two sibling crates, or is `optional` is refused; every entry but the two siblings must inherit from
#      `[workspace.dependencies]` (`workspace = true`: the backend's versions and sources). The names that must never appear are listed with their reason (the
#      other integration clients, the ORM, the web frameworks, chrono, the C TLS stacks, and `hmac` / `sha2` / `rand`: the `VZN1`
#      envelope stays in the backend's `nats_auth` and reaches the adapter through the `Sealer` trait, a second copy of the MAC is a
#      second place to keep byte-identical);
#   2. FEATURES: `async-nats` is exactly the workspace entry (no `features`, no `default-features`, so the adapter links the client with
#      the very feature set the backend does), the workspace entry carries no `features` and keeps the defaults on; `tokio` may ask for
#      `time` in a normal table and `time macros rt test-util net io-util` in the dev table, `uuid` for `v4` (dev only), the
#      application crate for `test-support` (dev only); every other dependency asks for none. The effective set is checked, also when an
#      entry inherits from `[workspace.dependencies]`;
#   3. `[features]` of the crate: none (a feature that configures another crate switches it on in the production build);
#   4. no build script (`build =` key, `build.rs`), NO `[patch]` / `[replace]` at all in the workspace manifest, no `[source]` / `[patch]` /
#      `[replace]` / `[registries]` table in ANY `.cargo/config(.toml)` cargo can read from where it runs: the repository root,
#      rust-backend/ and each crate directory (QA of VEZHA-36 O1a: only rust-backend/.cargo was read);
#   5. no other workspace crate (`rust-backend/crates/*/Cargo.toml`) names `async-nats` in any table, under any name, except
#      `vezha-backend` and the adapter itself, and the backend names it in the top-level `[dev-dependencies]` ONLY (VEZHA-36 O1b: not in
#      `[dependencies]`, `[build-dependencies]` or a `[target.*]` table) with nothing but `{ workspace = true }`; and only `vezha-backend`
#      may name `vezha-adapter-nats` (an adapter never depends on another adapter, the application and the domain never on an adapter);
#   6. the SOURCE of the crate (`src/`, `tests/`, `benches/`, `examples/`, every `.rs` file): none of the envelope's constants (`VZN1`,
#      `vezha-nats-v1`) outside a comment line: a copy of the MAC code would hide in a hand-written implementation that no dependency
#      list shows (a trailing comment after code is code, and so is a doc test);
#   6b. the SOURCE of the backend (every .rs file of rust-backend/crates/vezha-backend, production and tests): no `extern crate async_nats`
#      (also with an alias, `#[macro_use]`, the raw identifier, a spelling split over lines or around a comment, one inside a macro body; a
#      comment or a string literal that merely says it is skipped): the backend has the client as a `[dev-dependencies]` entry, so that form
#      COMPILES under `cargo test` and fails the production build with E0463: no manifest rule sees it (F7 of the O1b QA);
#   7. Cargo.lock: the entry of vezha-adapter-nats lists only allowed dependencies; no package of the lock is one of the banned C / forbidden
#      crates (chrono, aws-lc-rs / aws-lc-sys, openssl, openssl-sys, native-tls: the lock-wide bans of audit-gate and the musl image); no
#      other WORKSPACE package of the lock depends on async-nats except `vezha-backend` and the adapter; every package of the lock comes
#      from the crates.io registry (a workspace member has no source); exactly ONE `async-nats` package (QA: a second was invisible).
#   Not a skip: a manifest named vezha-adapter-nats in another directory of rust-backend/crates (the adapter moved out of the path this
#   script reads) is a failure, the "no adapter crate" skip is for the partial copies of the other self-tests only (QA).
#   scripts/ci/test-adapter-nats-deps.sh is the self-test (planted evasions on a copy).
# --cargo-tree (needs cargo and the locked graph; for a local proof): the DIRECT dependencies of the crate (normal, build, dev, every
#   target) are the allowed ones; no banned crate is anywhere in the graph of the crate; and the features cargo RESOLVES for async-nats
#   in the adapter's graph are the very set it resolves in the backend's (nothing turns TLS or a second provider on).
# A tree that has no crates/vezha-adapter-nats (the partial copies of the other self-tests) is skipped.
# Exit status: 0 ok or skipped, 1 a violation, 2 the script cannot do its job.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

mode=static
case "${1:-}" in
  "") ;;
  --cargo-tree) mode=cargo-tree ;;
  *) echo "usage: $0 [--cargo-tree]" >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || { echo "usage: $0 [--cargo-tree]" >&2; exit 2; }

root=${NATS_ADAPTER_DEPS_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
manifest="$root/rust-backend/crates/vezha-adapter-nats/Cargo.toml"
lock="$root/rust-backend/Cargo.lock"

if [ ! -f "$manifest" ]; then
  # QA (VEZHA-36 O1a): the skip is for the partial copies of the other self-tests, which have no adapter crate AT ALL. A crate whose
  # package is still named vezha-adapter-nats but which lives in another directory is the adapter moved out of the path this
  # script reads (a rename of the directory used to turn the whole guard off): that is a failure, not a skip.
  for other in "$root"/rust-backend/crates/*/Cargo.toml; do
    [ -f "$other" ] || continue
    if grep -Eq "^[[:space:]]*name[[:space:]]*=[[:space:]]*[\"']vezha-adapter-nats[\"']" "$other"; then
      echo "check-adapter-nats-deps FAIL: ${other#"$root"/} is the package vezha-adapter-nats but the adapter is expected in rust-backend/crates/vezha-adapter-nats (the guard reads the manifest by its path: a moved crate would escape it)" >&2
      exit 1
    fi
  done
  echo "check-adapter-nats-deps: SKIPPED (no rust-backend/crates/vezha-adapter-nats in this tree)"
  exit 0
fi
[ -f "$lock" ] || { echo "check-adapter-nats-deps: $lock is missing" >&2; exit 2; }

if [ "$mode" = static ]; then
  command -v python3 >/dev/null 2>&1 || { echo "check-adapter-nats-deps: python3 (3.11+) is not on PATH" >&2; exit 2; }
  exec python3 -I - "$root" <<'PY'
import glob
import os
import re
import sys

try:
    import tomllib
except ImportError:  # pragma: no cover
    print("check-adapter-nats-deps: Python 3.11+ (tomllib) is required", file=sys.stderr)
    sys.exit(2)

root = sys.argv[1]
crate_dir = os.path.join(root, "rust-backend", "crates", "vezha-adapter-nats")
manifest_path = os.path.join(crate_dir, "Cargo.toml")
ws_path = os.path.join(root, "rust-backend", "Cargo.toml")
lock_path = os.path.join(root, "rust-backend", "Cargo.lock")

ME = "vezha-adapter-nats"
NORMAL = {"async-nats", "async-trait", "bytes", "futures-util", "tokio", "tracing", "vezha-application", "vezha-domain"}
DEV_EXTRA = {"uuid"}
SIBLING_PATHS = {"vezha-domain": "../vezha-domain", "vezha-application": "../vezha-application"}
# the features a MEMBER entry may ask for itself, per (table kind, crate); anything else asks for none
LOCAL_FEATURES = {
    ("normal", "tokio"): {"time"},
    ("dev", "tokio"): {"time", "macros", "rt", "test-util", "net", "io-util"},
    ("dev", "uuid"): {"v4"},
    ("dev", "vezha-application"): {"test-support"},
}
# only the backend (in [dev-dependencies] alone, since O1b) and the adapter may name the client; only the backend may name the adapter
CLIENT = "async-nats"
CLIENT_USERS = {"vezha-backend", ME}
ADAPTER_USERS = {"vezha-backend"}
ENVELOPE_CONSTANTS = ("VZN1", "vezha-nats-v1")
BANNED = {
    "hmac": "the VZN1 envelope MAC stays in the backend's nats_auth and reaches the adapter through the Sealer trait of vezha-application: no MAC code here",
    "sha2": "the VZN1 envelope MAC stays in the backend's nats_auth and reaches the adapter through the Sealer trait: no MAC code here",
    "rand": "nonces are the sealer's business (the backend's nats_auth), not the adapter's",
    "chrono": "banned on the lock (ci/baselines/banned-crates.txt): the time crate is the project's",
    "aws-lc-rs": "a C build in the musl image: the TLS provider is ring",
    "aws-lc-sys": "a C build in the musl image: the TLS provider is ring",
    "openssl": "a C dependency; the backend has no OpenSSL",
    "openssl-sys": "a C dependency; the backend has no OpenSSL",
    "native-tls": "a C dependency; TLS is rustls with ring",
    "diesel": "the ORM is the Postgres adapter's alone",
    "diesel-async": "the ORM is the Postgres adapter's alone",
    "deadpool": "the pool is the Postgres adapter's alone",
    "sqlx": "the ORM decision is diesel (VEZHA-35)",
    "sea-orm": "the ORM decision is diesel (VEZHA-35)",
    "tokio-postgres": "a database client belongs to the Postgres adapter",
    "postgres-types": "the driver's trait crate belongs to the domain exception E1 and the backend",
    "redis": "an integration client belongs to its own adapter",
    "lettre": "an integration client belongs to its own adapter",
    "reqwest": "an integration client belongs to its own adapter",
    "jsonwebtoken": "an integration client belongs to its own adapter",
    "axum": "an adapter implements an outbound port; it must not depend on the inbound frameworks",
    "tonic": "an adapter implements an outbound port; it must not depend on the inbound frameworks",
    "anyhow": "errors are the plain BusError of the port",
    "serde": "the payloads are opaque bytes here: the callers own their formats",
    "serde-json": "the payloads are opaque bytes here: the callers own their formats",
    "vezha-backend": "an adapter never depends on the backend",
    "vezha-adapter-postgres": "an adapter never depends on another adapter",
    "mock-agent": "a test double of the agent is not an adapter dependency",
}
LOCK_BANNED = {"chrono", "aws-lc-rs", "aws-lc-sys", "openssl", "openssl-sys", "native-tls"}

status = 0


def violation(msg):
    global status
    print("check-adapter-nats-deps FAIL: " + msg, file=sys.stderr)
    status = 1


def load(path):
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        print(f"check-adapter-nats-deps: cannot read {path}: {e}", file=sys.stderr)
        sys.exit(2)


def norm(name):
    return name.replace("_", "-").lower()


def dep_tables_scoped(doc):
    """(kind, table, in_target) for every dependency table of a manifest: top level (in_target False) and under [target.<cfg>] (True)."""
    scopes = [(doc, False)] + [(t, True) for t in (doc.get("target") or {}).values() if isinstance(t, dict)]
    for scope, in_target in scopes:
        for key, kind in (("dependencies", "normal"), ("build-dependencies", "build"), ("build_dependencies", "build"),
                          ("dev-dependencies", "dev"), ("dev_dependencies", "dev")):
            table = scope.get(key)
            if isinstance(table, dict):
                yield kind, table, in_target


def dep_tables(doc):
    """(kind, table) for every dependency table of a manifest: top level and under [target.<cfg>]."""
    for kind, table, _in_target in dep_tables_scoped(doc):
        yield kind, table


def effective(name, spec, ws_deps):
    """The entry as Cargo resolves it: (package, member features, workspace features, defaults_on, optional, source keys, path, renamed, member says default-features)."""
    local = spec if isinstance(spec, dict) else {"version": spec}
    inherited = bool(local.get("workspace"))
    ws = {}
    if inherited:
        w = ws_deps.get(name)
        ws = w if isinstance(w, dict) else ({"version": w} if w is not None else {})
        if name not in ws_deps:
            violation(f"'{name}' says workspace = true but [workspace.dependencies] has no such entry")
    package = local.get("package") or ws.get("package") or name
    member_features = set(local.get("features") or [])
    ws_features = set(ws.get("features") or [])
    says_default = "default-features" in local or "default_features" in local
    if inherited:
        defaults_on = ws.get("default-features", ws.get("default_features", True)) is not False or \
            local.get("default-features", local.get("default_features")) is True
    else:
        defaults_on = local.get("default-features", local.get("default_features", True)) is not False
    optional = bool(local.get("optional"))
    keys = {k for k in ("git", "registry", "registry-index") if k in local or k in ws}
    path = local.get("path") or ws.get("path")
    renamed = local.get("package") is not None or ws.get("package") is not None
    return package, member_features, ws_features, defaults_on, optional, keys, path, renamed, says_default, inherited


manifest = load(manifest_path)
ws_doc = load(ws_path) if os.path.isfile(ws_path) else {}
ws_deps = (ws_doc.get("workspace") or {}).get("dependencies") or {}

# 1 + 2. the dependency entries of the adapter
seen = set()
found_any = False
for kind, table in dep_tables(manifest):
    for name, spec in table.items():
        found_any = True
        package, member_features, ws_features, defaults_on, optional, keys, path, renamed, says_default, inherited = effective(name, spec, ws_deps)
        if renamed:
            violation(f"{name}: a dependency that renames its package ('{package}'): the real name would be hidden from this check")
        real = norm(package)
        seen.add(real)
        if real in BANNED:
            violation(f"{ME} depends on '{real}' in [{kind}-dependencies]: {BANNED[real]}")
            continue
        allowed = set() if kind == "build" else (NORMAL if kind == "normal" else NORMAL | DEV_EXTRA)
        if real not in allowed:
            violation(f"{ME} depends on '{real}' in [{kind}-dependencies] (allowed there: {' '.join(sorted(allowed)) or 'nothing'})")
        if keys:
            violation(f"{real}: a {'/'.join(sorted(keys))} source: only the registry and the two sibling crates are allowed")
        if path is not None and SIBLING_PATHS.get(real) != path:
            violation(f"{real}: path = '{path}': only the sibling crates vezha-domain and vezha-application (../<name>) may be path dependencies")
        if optional:
            violation(f"{real}: optional = true: a feature-gated dependency is not allowed")
        if real not in SIBLING_PATHS and not inherited:
            violation(f"{real}: the entry must be `{{ workspace = true .. }}`: the version and the source come from [workspace.dependencies], the backend's")
        if real == CLIENT:
            if member_features or ws_features:
                violation(f"{real}: features {sorted(member_features | ws_features)}: the adapter links the client with the feature set the backend does (the workspace entry as it is)")
            if says_default or not defaults_on:
                violation(f"{real}: a `default-features` key (or the defaults off): the feature set must be the workspace entry's, the backend's")
        else:
            extra = sorted(member_features - LOCAL_FEATURES.get((kind, real), set()))
            if extra:
                violation(f"{real}: the feature(s) {extra} are not allowed for it in [{kind}-dependencies]")
if not found_any:
    violation(f"no dependency found in {manifest_path}: the manifest reader is broken, not the crate")

# 2b. the workspace entry of the client carries no feature and keeps the defaults, whoever inherits it
for name, w in ws_deps.items():
    pkg = norm(w.get("package", name)) if isinstance(w, dict) else norm(name)
    if pkg == CLIENT and isinstance(w, dict):
        if w.get("features"):
            violation(f"[workspace.dependencies] {name} carries the feature(s) {sorted(w['features'])}: the client's feature set is the default one (ring), for the backend and the adapter alike")
        if w.get("default-features", w.get("default_features", True)) is False:
            violation(f"[workspace.dependencies] {name} turns the default features off: the adapter would drop the TLS provider and what the backend relies on")
        if "package" in w and norm(name) != CLIENT:
            violation(f"[workspace.dependencies] {name} is a rename of {CLIENT}")
    if isinstance(w, dict) and "package" in w and pkg in BANNED:
        violation(f"[workspace.dependencies] {name} is a rename of the banned crate '{pkg}'")

# 3. [features]
for fname, items in (manifest.get("features") or {}).items():
    violation(f"the [features] table of {ME} has '{fname}': the crate has no features (a feature that configures another crate switches it on in the production build)")

# 4. no build script, no patch, no source replacement
if (manifest.get("package") or {}).get("build") not in (None, False):
    violation("the manifest has a `build` key: the crate has no build script")
if os.path.exists(os.path.join(crate_dir, "build.rs")):
    violation("the adapter crate has a build.rs: it would run code at build time")
for table_name in ("patch", "replace"):
    if ws_doc.get(table_name):
        violation(f"[{table_name}] in rust-backend/Cargo.toml: no patch or replacement of any crate is allowed (the whole dependency tree is the crates.io registry's)")
# cargo reads `.cargo/config.toml` from the directory it runs in and every parent (CI runs it in rust-backend/, a developer in a crate
# directory or at the repository root): all of those places, not only rust-backend/.cargo (QA: a `[patch]` in the repository root's
# or in the adapter's own .cargo/config.toml was invisible)
cfg_dirs = [os.path.join(root, ".cargo"), os.path.join(root, "rust-backend", ".cargo")]
cfg_dirs += sorted(glob.glob(os.path.join(root, "rust-backend", "crates", "*", ".cargo")))
for cfg_dir in cfg_dirs:
    for cfg_name in ("config.toml", "config"):
        cfg_path = os.path.join(cfg_dir, cfg_name)
        if os.path.isfile(cfg_path):
            cfg = load(cfg_path)
            for key in ("source", "patch", "replace", "registries", "registry"):
                if key in cfg:
                    violation(f"{os.path.relpath(cfg_path, root)} has a [{key}] table: a source replacement or patch would change where the client's crates come from")
lib_table = manifest.get("lib") or {}
if lib_table.get("path") not in (None, "src/lib.rs"):
    violation(f"[lib] path = '{lib_table.get('path')}': the library root is src/lib.rs")
if manifest.get("bin"):
    violation("[[bin]] targets: the adapter is a library")

# 5. who may name the client, who may name the adapter
for other in sorted(glob.glob(os.path.join(root, "rust-backend", "crates", "*", "Cargo.toml"))):
    if os.path.abspath(other) == os.path.abspath(manifest_path):
        continue
    doc = load(other)
    label = os.path.relpath(other, root)
    crate_name = (doc.get("package") or {}).get("name", os.path.basename(os.path.dirname(other)))
    for kind, table, in_target in dep_tables_scoped(doc):
        for name, spec in table.items():
            package = effective(name, spec, ws_deps)[0]
            for candidate in {norm(name), norm(package)}:
                if candidate == CLIENT and crate_name not in CLIENT_USERS:
                    violation(f"{label} names '{candidate}' in [{kind}-dependencies]: only vezha-backend (in [dev-dependencies], since VEZHA-36 O1b) and {ME} may depend on the NATS client")
                if candidate == CLIENT and crate_name in CLIENT_USERS and dict(spec if isinstance(spec, dict) else {"version": spec}) != {"workspace": True}:
                    # the backend links the client with the feature set of the WORKSPACE entry (pinned above) and nothing of its own: a
                    # `features` / `default-features` / `optional` / `package` key on the backend's entry changes the binary with no change
                    # to the entry the pin reads
                    violation(f"{label} names '{candidate}' in [{kind}-dependencies] with more than `{{ workspace = true }}` (features, default-features, optional, a rename or a version of its own): the client's feature set is the workspace entry's alone")
                if candidate == CLIENT and crate_name == "vezha-backend" and kind != "dev":
                    # VEZHA-36 O1b: every publish, subscribe and request goes through the port, so the backend's PRODUCTION code names no NATS
                    # client at all. A `[dev-dependencies]` entry stays for the tests (the in-process stub is a server the REAL client talks
                    # to, the raw client of the real-NATS tests, the hand-made messages); `async-nats` anywhere else (normal, build, a
                    # `[target.*]` table) would let the production code name it again.
                    violation(f"{label} names '{candidate}' in [{kind}-dependencies]: since VEZHA-36 O1b the NATS client is the adapter's; the backend may name it only in [dev-dependencies] (its tests)")
                if candidate == CLIENT and crate_name == "vezha-backend" and kind == "dev" and in_target:
                    # the backend's entry is the top-level `[dev-dependencies]` one and no other table
                    violation(f"{label} names '{candidate}' in a [target.*] table ([{kind}-dependencies]): the backend may name it only in [dev-dependencies] at the top level (its tests), not in a [target.*] table")
                if candidate == ME and crate_name not in ADAPTER_USERS:
                    violation(f"{label} names '{candidate}' in [{kind}-dependencies]: only vezha-backend may depend on the NATS adapter (an adapter never depends on another adapter)")

# 6. the source: no copy of the envelope
for pattern in ("src/**/*.rs", "tests/**/*.rs", "benches/**/*.rs", "examples/**/*.rs"):
    for path in sorted(glob.glob(os.path.join(crate_dir, pattern), recursive=True)):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError as e:
            print(f"check-adapter-nats-deps: cannot read {path}: {e}", file=sys.stderr)
            sys.exit(2)
        # a comment (`//`, `///`, `//!`) may say what the envelope is called; code may not spell it
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("//"))
        for constant in ENVELOPE_CONSTANTS:
            if constant in code:
                violation(f"{os.path.relpath(path, root)} holds '{constant}': the envelope belongs to the backend's nats_auth (the Sealer trait is the interface), not to the adapter")

# 6b. (VEZHA-36 O1b integration, F7 of the O1b QA) the SOURCE of the backend never names the client with `extern crate`. The backend has
# `async-nats` as a `[dev-dependencies]` entry, which `cargo test` links, so `extern crate async_nats;` (also `extern crate async_nats as
# nats;`, `#[macro_use] extern crate ..`, the raw identifier, a spelling split over lines or with a comment between the words, one inside a
# `macro_rules!` body) would COMPILE under the test build while the production build fails with E0463: the manifest rules above cannot see
# it, and the release build in CI is the only other thing that would. The edition's `use` paths need no `extern crate`, so the ban covers
# EVERY .rs file of the backend crate (production, tests, build script) and costs nothing; comments and string literals are skipped first
# (a doc may say what the guard forbids, a test may print the text).
def rust_code_only(text):
    """`text` with the comments, string literals (plain, byte, raw with any number of #) and character literals replaced by one space."""
    out = []
    i, n = 0, len(text)

    def ident_char(c):
        return c.isalnum() or c == "_"

    while i < n:
        c = text[i]
        two = text[i:i + 2]
        if two == "//":
            j = text.find("\n", i)
            i = n if j < 0 else j
            out.append(" ")
        elif two == "/*":
            depth, i = 1, i + 2
            while i < n and depth:
                if text.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif text.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
            out.append(" ")
        elif c in "rb" and not (i and ident_char(text[i - 1])) and (
                text.startswith('"', i + 1) or text.startswith("r", i + 1) or text.startswith("#", i + 1) or text.startswith("'", i + 1)):
            # b"..", r"..", r#".."#, br"..", br#".."#, b'..'
            k = i + 1
            if c == "b" and text.startswith("r", k):
                k += 1
            raw = text[i:k].endswith("r")
            hashes = 0
            while raw and text.startswith("#", k + hashes):
                hashes += 1
            q = k + hashes
            if raw and text.startswith('"', q):
                end = text.find('"' + "#" * hashes, q + 1)
                i = n if end < 0 else end + 1 + hashes
                out.append(" ")
            elif not raw and text.startswith('"', q):
                i = q  # a plain byte string: let the string branch below take it
                out.append(" ")
                continue
            elif not raw and text.startswith("'", q):
                i = q  # a byte char: the char branch below takes it
                out.append(" ")
                continue
            else:
                out.append(c)  # an identifier that starts with r or b (`r#async_nats`, `break`, `bytes`)
                i += 1
        elif c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
            i += 1
            out.append(" ")
        elif c == "'":
            if text.startswith("\\", i + 1):
                end = text.find("'", i + 3)
                i = n if end < 0 else end + 1
                out.append(" ")
            elif i + 2 < n and text[i + 2] == "'":
                i += 3
                out.append(" ")
            else:
                out.append(c)  # a lifetime
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


EXTERN_CLIENT = re.compile(r"\bextern\s+crate\s+(?:r#)?async_nats\b")
backend_dir = os.path.join(root, "rust-backend", "crates", "vezha-backend")
for path in sorted(glob.glob(os.path.join(backend_dir, "**", "*.rs"), recursive=True)):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError as e:
        print(f"check-adapter-nats-deps: cannot read {path}: {e}", file=sys.stderr)
        sys.exit(2)
    if "extern" not in text:
        continue
    if EXTERN_CLIENT.search(rust_code_only(text)):
        violation(f"{os.path.relpath(path, root)} has `extern crate async_nats`: the backend names the NATS client only in [dev-dependencies] and through the adapter; the `extern crate` form compiles under `cargo test` and fails the production build (E0463), so no manifest rule sees it")

# 7. the lock
lock = load(lock_path)
packages = lock.get("package") or []
by_name = {}
for p in packages:
    by_name.setdefault(p["name"], []).append(p)
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
for p in packages:
    if "source" in p and p["source"] != CRATES_IO:
        violation(f"Cargo.lock: package '{p['name']}' {p.get('version', '')} comes from '{p['source']}': only the crates.io registry is allowed")
    if norm(p["name"]) in LOCK_BANNED:
        violation(f"Cargo.lock lists the banned crate '{p['name']}' {p.get('version', '')}: {BANNED.get(norm(p['name']), 'banned in the lock')}")
if len(by_name.get(CLIENT, [])) > 1:
    versions = ", ".join(sorted(p.get("version", "?") for p in by_name[CLIENT]))
    violation(f"Cargo.lock has {len(by_name[CLIENT])} packages named '{CLIENT}' ({versions}): the adapter and the backend link ONE NATS client (QA: a second one was invisible)")
adapter = by_name.get(ME)
if not adapter:
    violation(f"{lock_path} has no package {ME} (commit the Cargo.lock that lists it)")
else:
    allowed_lock = NORMAL | DEV_EXTRA
    for dep in adapter[0].get("dependencies") or []:
        dname = norm(dep.split(" ")[0])
        if dname not in allowed_lock:
            violation(f"Cargo.lock: {ME} depends on '{dname}' (allowed: {' '.join(sorted(allowed_lock))})")
for p in packages:
    if "source" in p:
        continue  # a registry package: not a workspace member
    for dep in p.get("dependencies") or []:
        dname = norm(dep.split(" ")[0])
        if dname == CLIENT and p["name"] not in CLIENT_USERS:
            violation(f"Cargo.lock: the workspace package '{p['name']}' depends on '{CLIENT}': only vezha-backend and {ME} may")
        if dname == ME and p["name"] not in ADAPTER_USERS:
            violation(f"Cargo.lock: the workspace package '{p['name']}' depends on '{ME}': only vezha-backend may")

if status == 0:
    deps = ", ".join(sorted(seen))
    print(f"check-adapter-nats-deps: OK: {ME} depends on: {deps} (async-nats at the workspace entry's feature set, the backend's); no MAC code or envelope constant; no banned crate in the lock; no other crate names the client or the adapter but the backend")
sys.exit(status)
PY
fi

# --cargo-tree
command -v cargo >/dev/null 2>&1 || { echo "check-adapter-nats-deps: cargo is not on PATH" >&2; exit 2; }
status=0
violation() {
  echo "check-adapter-nats-deps FAIL: $*" >&2
  status=1
}
allowed=" async-nats async-trait bytes futures-util tokio tracing vezha-application vezha-domain uuid "
banned="chrono aws-lc-rs aws-lc-sys openssl openssl-sys native-tls diesel diesel-async sqlx sea-orm tokio-postgres redis lettre reqwest axum tonic jsonwebtoken"
tree() { (cd "$root/rust-backend" && cargo tree --locked --target all "$@"); }
direct=$(tree -p vezha-adapter-nats -e normal,build,dev --prefix none --depth 1 | awk 'NR > 1 { print $1 }' | sort -u)
for name in $direct; do
  case "$allowed" in *" $name "*) ;; *) violation "cargo tree: vezha-adapter-nats depends directly on '$name' (allowed:$allowed)" ;; esac
done
all=$(tree -p vezha-adapter-nats -e normal,build,dev --prefix none | awk '{ print $1 }' | sort -u)
for name in $banned; do
  if printf '%s\n' "$all" | grep -qx "$name"; then violation "cargo tree: '$name' is in the graph of vezha-adapter-nats"; fi
done
features_of() { # features_of <package>: the features cargo resolves for async-nats when <package> is built alone
  tree -p "$1" -e features --prefix none | awk '$1 == "async-nats" && $2 == "feature" { f = $3; gsub(/"/, "", f); print f }' | sort -u | tr '\n' ' '
}
mine=$(features_of vezha-adapter-nats)
theirs=$(features_of vezha-backend)
[ -n "$mine" ] || violation "cargo tree: no resolved feature of async-nats for the adapter (the reader is broken, not the crate)"
[ "$mine" = "$theirs" ] || violation "cargo tree: async-nats resolves [${mine% }] for the adapter and [${theirs% }] for the backend: the sets must be equal"
if [ "$status" -eq 0 ]; then
  echo "check-adapter-nats-deps: OK (cargo tree): direct: $(printf '%s ' $direct); async-nats resolves the same features for the adapter and the backend; none of the banned crates is in the graph of the adapter"
fi
exit "$status"
