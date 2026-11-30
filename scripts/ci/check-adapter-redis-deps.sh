#!/usr/bin/env bash
# The dependency rule of the Redis adapter crate (VEZHA-36 O2; rulebook 201, 201.1; layer `adapters` of ci/arch/architecture.toml).
#
#   check-adapter-redis-deps.sh [--cargo-tree]
#
# rust-backend/crates/vezha-adapter-redis implements the CacheStore port of vezha-application over the `redis` client. It is the ONE crate
# whose production code names the Redis client: since VEZHA-36 O2b the backend's three call sites go through the port, and the backend
# keeps the client ONLY as a `[dev-dependencies]` entry (the oracle of the VEZHA-21 equivalence tests and the raw client of the real-Redis
# tests: rule 5 below). This script is the closed list; the arch gate's `[[forbid]]` keeps the client out of the
# domain and application layers and cannot say "adapters except this crate", so the other crates are covered here.
#
# Default mode (static; no cargo; Python 3.11+ for tomllib; check-ci-guards.sh runs it in every Rust job):
#   1. every entry of EVERY dependency table of the manifest (`dependencies`, `build-dependencies`, `dev-dependencies`, the same under
#      `[target.<cfg>.*]`, the underscore spellings, a multi-line or dotted entry: the manifest is parsed, not grepped) is on the
#      allowed list: normal `async-trait bytes redis tokio tracing uuid vezha-application`, dev the same, build none. An entry that renames
#      a package (the real name would be hidden), points at git / a registry or a path other than the one sibling crate, or is `optional` is
#      refused; every entry but the sibling must inherit from `[workspace.dependencies]` (`workspace = true`: the backend's versions and
#      sources). The names that must never appear are listed with their reason (the other integration clients, the ORM, the web
#      frameworks, chrono, the C TLS stacks, the MAC and random crates: a cache adapter seals nothing and generates nothing);
#   2. FEATURES: `redis` is exactly the workspace entry (no `features`, no `default-features`, so the adapter links the client with the
#      very feature set the backend does); the WORKSPACE entry itself is pinned to `tokio-comp` and `connection-manager` (a TLS feature
#      such as `tokio-native-tls-comp` or `tls-rustls` would pull a second TLS provider or OpenSSL into the backend and the adapter alike;
#      `cluster`, `sentinel`, `json`, `r2d2` ... are another port) with the defaults on; `tokio` may ask for `time` in a normal table and
#      `time macros rt test-util net io-util` in the dev table, `uuid` for `v4` (dev only), the application crate for `test-support` (dev
#      only); every other dependency asks for none. The effective set is checked, also when an entry inherits from `[workspace.dependencies]`;
#   3. `[features]` of the crate: none (a feature that configures another crate switches it on in the production build);
#   4. no build script (`build =` key, `build.rs`), NO `[patch]` / `[replace]` at all in the workspace manifest, no `[source]` / `[patch]` /
#      `[replace]` / `[registries]` table in ANY `.cargo/config(.toml)` cargo can read from where it runs: the repository root,
#      rust-backend/ and each crate directory;
#   5. no other workspace crate (`rust-backend/crates/*/Cargo.toml`) names `redis` in any table, under any name, except
#      `vezha-backend` and the adapter itself, and the backend names it in `[dev-dependencies]` ONLY (VEZHA-36 O2b: not in `[dependencies]`,
#      `[build-dependencies]` or a `[target.*]` table: its production code does not name the client), and its entry is EXACTLY `{ workspace = true }` (QA of O2: a
#      `features` / `default-features` / `optional` / rename there changes its binary without touching the pinned workspace entry); and only
#      `vezha-backend` may name `vezha-adapter-redis` (an adapter never depends on another adapter, the application and the domain never on an
#      adapter);
#   6. the SOURCE of the crate: (a) a key literal (`vezha:`) in the code of a production file other than `src/keys.rs` (the key families have ONE
#      spelling; the `*_tests.rs` files, `tests/`, comments are exempt); (b) a Redis command other than `SET` and `GET` (`redis::cmd("..")`
#      with another name, `redis::pipe`, `redis::Script`, `.subscribe`, `.psubscribe`, a `redis::cmd` with a name that is not a literal): the
#      port set is two commands, a third one is a port change decided in vezha-application first; the builder may be NAMED only as
#      `redis::cmd("..")` (QA of O2: `use redis::cmd as c`, `let f = redis::cmd`, `use redis as r`, `extern crate`, a glob `use redis::*` that
#      brings the typed traits in unnamed, a pub/sub or MONITOR connection are refused); a string literal that holds `vezha` or `hello-nonce`
#      (decoded: `\x3a`, `\u{..}`, a continuation, a prefix completed by `push_str`) outside keys.rs is a key spelled by another name; the lexer
#      reads `r#".."#`, `br#".."#` and `cr#".."#` as raw strings (`br#"a"b//"#; redis::cmd("DEL")` used to hide the command as a comment);
#      (c) `redis::cmd(` outside `src/cache.rs`;
#      (d) `include!` / `include_str!` / `include_bytes!` and a `#[path]` attribute in `src/` (a source this scan cannot see); (e) `unsafe`;
#   7. Cargo.lock: the entry of vezha-adapter-redis lists only allowed dependencies; no package of the lock is one of the banned C / forbidden
#      crates (chrono, aws-lc-rs / aws-lc-sys, openssl, openssl-sys, native-tls: the lock-wide bans of audit-gate and the musl image); no
#      other WORKSPACE package of the lock depends on redis except `vezha-backend` and the adapter; every package of the lock comes
#      from the crates.io registry (a workspace member has no source); exactly ONE `redis` package.
#   Not a skip: a manifest named vezha-adapter-redis in another directory of rust-backend/crates (the adapter moved out of the path this
#   script reads) is a failure, the "no adapter crate" skip is for the partial copies of the other self-tests only.
#   scripts/ci/test-adapter-redis-deps.sh is the self-test (planted evasions on a copy).
# --cargo-tree (needs cargo and the locked graph; for a local proof): the DIRECT dependencies of the crate (normal, build, dev, every
#   target) are the allowed ones; no banned crate is anywhere in the graph of the crate; and the features cargo RESOLVES for redis
#   in the adapter's graph are the very set it resolves in the backend's (nothing turns TLS or a second provider on).
# A tree that has no crates/vezha-adapter-redis (the partial copies of the other self-tests) is skipped.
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

root=${REDIS_ADAPTER_DEPS_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
manifest="$root/rust-backend/crates/vezha-adapter-redis/Cargo.toml"
lock="$root/rust-backend/Cargo.lock"

if [ ! -f "$manifest" ]; then
  # QA (VEZHA-36 O1a): the skip is for the partial copies of the other self-tests, which have no adapter crate AT ALL. A crate whose
  # package is still named vezha-adapter-redis but which lives in another directory is the adapter moved out of the path this
  # script reads (a rename of the directory used to turn the whole guard off): that is a failure, not a skip.
  for other in "$root"/rust-backend/crates/*/Cargo.toml; do
    [ -f "$other" ] || continue
    if grep -Eq "^[[:space:]]*name[[:space:]]*=[[:space:]]*[\"']vezha-adapter-redis[\"']" "$other"; then
      echo "check-adapter-redis-deps FAIL: ${other#"$root"/} is the package vezha-adapter-redis but the adapter is expected in rust-backend/crates/vezha-adapter-redis (the guard reads the manifest by its path: a moved crate would escape it)" >&2
      exit 1
    fi
  done
  echo "check-adapter-redis-deps: SKIPPED (no rust-backend/crates/vezha-adapter-redis in this tree)"
  exit 0
fi
[ -f "$lock" ] || { echo "check-adapter-redis-deps: $lock is missing" >&2; exit 2; }

if [ "$mode" = static ]; then
  command -v python3 >/dev/null 2>&1 || { echo "check-adapter-redis-deps: python3 (3.11+) is not on PATH" >&2; exit 2; }
  exec python3 -I - "$root" <<'PY'
import glob
import os
import re
import sys

try:
    import tomllib
except ImportError:  # pragma: no cover
    print("check-adapter-redis-deps: Python 3.11+ (tomllib) is required", file=sys.stderr)
    sys.exit(2)

root = sys.argv[1]
crate_dir = os.path.join(root, "rust-backend", "crates", "vezha-adapter-redis")
manifest_path = os.path.join(crate_dir, "Cargo.toml")
ws_path = os.path.join(root, "rust-backend", "Cargo.toml")
lock_path = os.path.join(root, "rust-backend", "Cargo.lock")

ME = "vezha-adapter-redis"
NORMAL = {"redis", "async-trait", "bytes", "tokio", "tracing", "uuid", "vezha-application"}
DEV_EXTRA = set()
SIBLING_PATHS = {"vezha-application": "../vezha-application"}
# the features a MEMBER entry may ask for itself, per (table kind, crate); anything else asks for none
LOCAL_FEATURES = {
    ("normal", "tokio"): {"time"},
    ("dev", "tokio"): {"time", "macros", "rt", "test-util", "net", "io-util"},
    ("dev", "uuid"): {"v4"},
    ("dev", "vezha-application"): {"test-support"},
}
# only the backend (in [dev-dependencies] alone, since O2b) and the adapter may name the client; only the backend may name the adapter
CLIENT = "redis"
CLIENT_USERS = {"vezha-backend", ME}
ADAPTER_USERS = {"vezha-backend"}
# the feature set of the workspace entry of the client: pinned (the backend's today). Anything else changes the TLS stack or adds a port.
CLIENT_FEATURES = {"tokio-comp", "connection-manager"}
# the commands of the port set: the whole of what the backend sends to Redis (TESTING.md, `## VEZHA-36 O2`, the census)
COMMANDS = {"SET", "GET"}
BANNED = {
    "hmac": "a cache adapter seals nothing: no MAC code here",
    "sha2": "the digest of a hello nonce is the CALLER's (nonce_cache); the adapter only spells it as hex",
    "rand": "a cache adapter generates nothing",
    "hex": "the key is spelled by the adapter's own hex_lower (keys.rs), pinned by tests",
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
    "async-nats": "an integration client belongs to its own adapter",
    "lettre": "an integration client belongs to its own adapter",
    "reqwest": "an integration client belongs to its own adapter",
    "jsonwebtoken": "an integration client belongs to its own adapter",
    "axum": "an adapter implements an outbound port; it must not depend on the inbound frameworks",
    "tonic": "an adapter implements an outbound port; it must not depend on the inbound frameworks",
    "anyhow": "errors are the plain CacheError of the port",
    "serde": "the values are opaque bytes here: the callers own their formats",
    "serde-json": "the values are opaque bytes here: the callers own their formats",
    "vezha-backend": "an adapter never depends on the backend",
    "vezha-domain": "the adapter reaches the domain through the application crate; it uses none of its types",
    "vezha-adapter-postgres": "an adapter never depends on another adapter",
    "vezha-adapter-nats": "an adapter never depends on another adapter",
    "mock-agent": "a test double of the agent is not an adapter dependency",
}
LOCK_BANNED = {"chrono", "aws-lc-rs", "aws-lc-sys", "openssl", "openssl-sys", "native-tls"}

status = 0


def violation(msg):
    global status
    print("check-adapter-redis-deps FAIL: " + msg, file=sys.stderr)
    status = 1


def load(path):
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        print(f"check-adapter-redis-deps: cannot read {path}: {e}", file=sys.stderr)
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
            violation(f"{real}: a {'/'.join(sorted(keys))} source: only the registry and the sibling crate are allowed")
        if path is not None and SIBLING_PATHS.get(real) != path:
            violation(f"{real}: path = '{path}': only the sibling crate vezha-application (../vezha-application) may be a path dependency")
        if optional:
            violation(f"{real}: optional = true: a feature-gated dependency is not allowed")
        if real not in SIBLING_PATHS and not inherited:
            violation(f"{real}: the entry must be `{{ workspace = true .. }}`: the version and the source come from [workspace.dependencies], the backend's")
        if real == CLIENT:
            if member_features:
                violation(f"{real}: features {sorted(member_features)}: the adapter links the client with the feature set the backend does (the workspace entry as it is; its own set is pinned below)")
            if says_default or not defaults_on:
                violation(f"{real}: a `default-features` key (or the defaults off): the feature set must be the workspace entry's, the backend's")
        else:
            extra = sorted(member_features - LOCAL_FEATURES.get((kind, real), set()))
            if extra:
                violation(f"{real}: the feature(s) {extra} are not allowed for it in [{kind}-dependencies]")
if not found_any:
    violation(f"no dependency found in {manifest_path}: the manifest reader is broken, not the crate")

# 2b. the workspace entry of the client carries EXACTLY the pinned features and keeps the defaults, whoever inherits it
for name, w in ws_deps.items():
    pkg = norm(w.get("package", name)) if isinstance(w, dict) else norm(name)
    if pkg == CLIENT:
        have = set(w.get("features") or []) if isinstance(w, dict) else set()
        if have != CLIENT_FEATURES:
            violation(f"[workspace.dependencies] {name} has the feature(s) {sorted(have)}: the client's feature set is pinned to {sorted(CLIENT_FEATURES)} for the backend and the adapter alike (a TLS or cluster feature is a decision of its own)")
    if pkg == CLIENT and isinstance(w, dict):
        if w.get("default-features", w.get("default_features", True)) is False:
            violation(f"[workspace.dependencies] {name} turns the default features off: the backend and the adapter would lose what they rely on")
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
                    violation(f"{label} names '{candidate}' in [{kind}-dependencies]: only vezha-backend (in [dev-dependencies], since VEZHA-36 O2b) and {ME} may depend on the Redis client")
                if candidate == CLIENT and crate_name in CLIENT_USERS and dict(spec if isinstance(spec, dict) else {"version": spec}) != {"workspace": True}:
                    # QA of O2: the backend links the client with the feature set of the WORKSPACE entry (pinned above) and nothing of its own: a
                    # `features` / `default-features` / `optional` / `package` key on the backend's entry changes the binary (a TLS stack, the
                    # cluster code) with no change to the entry the pin reads, and, when it pulls no new crate, to the lock
                    violation(f"{label} names '{candidate}' in [{kind}-dependencies] with more than `{{ workspace = true }}` (features, default-features, optional, a rename or a version of its own): the client's feature set is the workspace entry's alone")
                if candidate == CLIENT and crate_name == "vezha-backend" and kind != "dev":
                    # VEZHA-36 O2b: the three call sites go through the port, so the backend's PRODUCTION code names no Redis client at all.
                    # A `[dev-dependencies]` entry stays for the tests that need what the port does not offer (the retired alert window's
                    # HMGET / HSET / EXPIRE oracle, the raw client of the real-Redis tests); `redis` anywhere else (normal, build, a
                    # `[target.*]` table) would let the production code name it again.
                    violation(f"{label} names '{candidate}' in [{kind}-dependencies]: since VEZHA-36 O2b the Redis client is the adapter's; the backend may name it only in [dev-dependencies] (its tests)")
                if candidate == CLIENT and crate_name == "vezha-backend" and kind == "dev" and in_target:
                    # VEZHA-36 O2b QA F-G: the dev-only table under `[target.<cfg>]` passed (kind "dev" is true for both): the backend's
                    # entry is the top-level `[dev-dependencies]` one and no other table, so the rule is the same for every table
                    violation(f"{label} names '{candidate}' in a [target.*] table ([{kind}-dependencies]): the backend may name it only in [dev-dependencies] at the top level (its tests), not in a [target.*] table")
                if candidate == ME and crate_name not in ADAPTER_USERS:
                    violation(f"{label} names '{candidate}' in [{kind}-dependencies]: only vezha-backend may depend on the Redis adapter (an adapter never depends on another adapter)")

# 6. the source of the production files (src/, not the *_tests.rs files that lib.rs declares under #[cfg(test)])
def decode_escapes(text):
    """The value of an ordinary string literal's body as far as this scan needs it: \\xNN, \\u{..} and a backslash-newline continuation."""
    text = re.sub(r"\\\r?\n\s*", "", text)
    text = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), text)
    return re.sub(r"\\u\{([0-9a-fA-F_]{1,10})\}", lambda m: chr(int(m.group(1).replace("_", ""), 16)) if int(m.group(1).replace("_", ""), 16) < 0x110000 else "", text)


def strip_comments(src, literals=None):
    """The code with every comment (line, doc, block, nested) removed and the string and character literals kept as they are.
    `literals`, when given, collects the DECODED value of every string literal (QA of O2: a key spelled with an escape or split in two
    is a literal that holds `vezha` all the same). Raw strings and their byte / C forms (`r#".."#`, `br#".."#`, `cr#".."#`) are read as
    raw strings: before, `br#"a"b//"#` ended at its first quote and the rest of the line was dropped as a comment."""
    out = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        two = src[i:i + 2]
        if two == "//":
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if two == "/*":
            depth = 1
            i += 2
            while i < n and depth:
                if src[i:i + 2] == "/*":
                    depth += 1
                    i += 2
                elif src[i:i + 2] == "*/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            out.append(" ")
            continue
        if c in "rbc" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            m = re.match(r'(?:b|c)?r(#*)"', src[i:i + 80])
            if m:
                end = '"' + m.group(1)
                body_start = i + len(m.group(0))
                j = src.find(end, body_start)
                body_end = n if j < 0 else j
                j = n if j < 0 else j + len(end)
                if literals is not None:
                    literals.append(src[body_start:body_end])
                out.append(src[i:j])
                i = j
                continue
        if c == '"':
            j = i + 1
            while j < n:
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == '"':
                    j += 1
                    break
                j += 1
            if literals is not None:
                literals.append(decode_escapes(src[i + 1:j - 1] if j - 1 > i and src[j - 1] == '"' else src[i + 1:j]))
            out.append(src[i:j])
            i = j
            continue
        if c == "'":
            m = re.match(r"'(\\[^']*|[^\\'])'", src[i:i + 16])
            if m:
                out.append(m.group(0))
                i += len(m.group(0))
                continue
        out.append(c)
        i += 1
    return "".join(out)


FORBIDDEN_WORDS = (
    (r"\bAsyncCommands\b|\bCommands\b|\bJsonCommands\b|\bTypedCommands\b|\bAsyncTypedCommands\b", "the typed command traits hide a command from the scan below: use redis::cmd(\"SET\") / redis::cmd(\"GET\") in src/cache.rs"),
    (r"\bredis\s*::\s*pipe\b|\bPipeline\b|\bredis\s*::\s*transaction\b", "a pipeline or a transaction is not part of the port set"),
    (r"\bScript\b|\bScriptInvocation\b", "a script is not part of the port set"),
    (r"\bsubscribe\b|\bpsubscribe\b|\bPubSub\b|\binto_pubsub\b|\bget_async_pubsub\b|\bpublish\b", "pub/sub is not part of the port set (the bus is the NATS adapter's)"),
    (r"\bMonitor\b|\binto_monitor\b|\bget_async_monitor\b", "a MONITOR connection is not part of the port set (it streams every command of the server)"),
    (r"(?<![\w:])cmd\s*\(", "a bare `cmd(` (the builder imported by name) hides the command from the scan: write redis::cmd(\"..\")"),
    (r"\bCmd\b", "the `Cmd` type builds a command the scan below cannot read: use redis::cmd(\"..\")"),
    (r"\bsend_packed_command\b|\breq_packed_command\b|\breq_packed_commands\b", "a raw packed command hides the command from the scan"),
    (r"\binclude(?:_str|_bytes)?\s*!", "include! / include_str! / include_bytes! bring in a source this scan cannot see"),
    (r"#\s*!?\s*\[[^\]]*\bpath\s*=", "a #[path] attribute (or cfg_attr with path) brings in a source this scan cannot see"),
    (r"\bunsafe\b", "no unsafe code in the adapter"),
)

prod_files = []
for path in sorted(glob.glob(os.path.join(crate_dir, "src", "**", "*.rs"), recursive=True)):
    if os.path.basename(path).endswith("_tests.rs"):
        continue
    prod_files.append(path)
for path in prod_files:
    rel = os.path.relpath(path, root)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            literals = []
            code = strip_comments(f.read(), literals)
    except OSError as e:
        print(f"check-adapter-redis-deps: cannot read {path}: {e}", file=sys.stderr)
        sys.exit(2)
    base = os.path.relpath(path, os.path.join(crate_dir, "src")).replace(os.sep, "/")
    # (a) the key families have ONE spelling: the text `vezha:` anywhere in the code, and (QA of O2) any string literal that holds `vezha` or
    # `hello-nonce` once its escapes are decoded (`"vezha\x3a"`, a prefix literal that a `push_str(":..")` completes, a `concat!` part)
    if base != "keys.rs" and "vezha:" in code:
        violation(f"{rel} spells a key (`vezha:`): the key families belong to src/keys.rs alone")
    elif base != "keys.rs" and any(re.search(r"(?<![\w-])vezha(?![\w-])|hello-nonce", lit, re.I) for lit in literals):
        violation(f"{rel} has a string literal that holds `vezha` or `hello-nonce` (an escaped or split spelling of a key): the key families belong to src/keys.rs alone")
    # (b) + (c) the commands
    commands = re.findall(r"\bredis\s*::\s*cmd\s*\(\s*\"([A-Za-z_]+)\"\s*\)", code)
    every = len(re.findall(r"\bredis\s*::\s*cmd\s*\(", code))
    if every != len(commands):
        violation(f"{rel} builds a command whose name is not a string literal: the scan cannot read it")
    # QA of O2: the builder may be named ONLY as `redis::cmd("..")`: `use redis::cmd as c`, `let f = redis::cmd`, `use redis as r; r::cmd(..)` all
    # name it once more than the calls the scan above counts
    named = len(re.findall(r"\bcmd\b", code))
    if named != every:
        violation(f"{rel} names `cmd` {named} times but calls redis::cmd(..) {every}: the builder is renamed, imported by name or passed as a value (a command the scan cannot read)")
    for stmt in re.findall(r"\buse\s[^;]*;", code):
        if re.search(r"\bredis\b", stmt) and (re.search(r"\*", stmt) or re.search(r"\b(?:redis|self)\s+as\b", stmt)):
            violation(f"{rel}: `{' '.join(stmt.split())[:80]}`: a glob import of the client (it brings the typed command traits in without naming them) or a rename of the crate (`redis as r`) hides a command from this scan")
    if re.search(r"\bextern\s+crate\b", code):
        violation(f"{rel}: `extern crate` (a renamed client would hide a command from this scan)")
    for name in commands:
        if name.upper() not in COMMANDS:
            violation(f"{rel} sends the command {name}: the port set is {' and '.join(sorted(COMMANDS))} (a new command is a port change, decided in vezha-application first)")
    if every and base != "cache.rs":
        violation(f"{rel} builds a Redis command: the commands live in src/cache.rs alone")
    # (d) (e) and the other ways a command or a source can hide
    for pattern, why in FORBIDDEN_WORDS:
        if re.search(pattern, code):
            violation(f"{rel}: {why}")
    # a *_tests module declared without #[cfg(test)] would compile its (unscanned) code into the production crate
    for m in re.finditer(r"(#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*)?\b(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w*_tests)\s*;", code):
        if not m.group(1):
            violation(f"{rel}: the module {m.group(2)} is declared without #[cfg(test)]: its code would be compiled into the crate and skip this scan")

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
    violation(f"Cargo.lock has {len(by_name[CLIENT])} packages named '{CLIENT}' ({versions}): the adapter and the backend link ONE Redis client (a second one would be invisible)")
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
    print(f"check-adapter-redis-deps: OK: {ME} depends on: {deps} (redis at the workspace entry (tokio-comp, connection-manager), the backend's); the key families only in keys.rs, only SET and GET in cache.rs; no banned crate in the lock; no other crate names the client or the adapter but the backend")
sys.exit(status)
PY
fi

# --cargo-tree
command -v cargo >/dev/null 2>&1 || { echo "check-adapter-redis-deps: cargo is not on PATH" >&2; exit 2; }
status=0
violation() {
  echo "check-adapter-redis-deps FAIL: $*" >&2
  status=1
}
allowed=" redis async-trait bytes tokio tracing uuid vezha-application "
banned="chrono aws-lc-rs aws-lc-sys openssl openssl-sys native-tls diesel diesel-async sqlx sea-orm tokio-postgres async-nats lettre reqwest axum tonic jsonwebtoken"
tree() { (cd "$root/rust-backend" && cargo tree --locked --target all "$@"); }
direct=$(tree -p vezha-adapter-redis -e normal,build,dev --prefix none --depth 1 | awk 'NR > 1 { print $1 }' | sort -u)
for name in $direct; do
  case "$allowed" in *" $name "*) ;; *) violation "cargo tree: vezha-adapter-redis depends directly on '$name' (allowed:$allowed)" ;; esac
done
all=$(tree -p vezha-adapter-redis -e normal,build,dev --prefix none | awk '{ print $1 }' | sort -u)
for name in $banned; do
  if printf '%s\n' "$all" | grep -qx "$name"; then violation "cargo tree: '$name' is in the graph of vezha-adapter-redis"; fi
done
features_of() { # features_of <package>: the features cargo resolves for redis when <package> is built alone
  tree -p "$1" -e features --prefix none | awk '$1 == "redis" && $2 == "feature" { f = $3; gsub(/"/, "", f); print f }' | sort -u | tr '\n' ' '
}
mine=$(features_of vezha-adapter-redis)
theirs=$(features_of vezha-backend)
[ -n "$mine" ] || violation "cargo tree: no resolved feature of redis for the adapter (the reader is broken, not the crate)"
[ "$mine" = "$theirs" ] || violation "cargo tree: redis resolves [${mine% }] for the adapter and [${theirs% }] for the backend: the sets must be equal"
if [ "$status" -eq 0 ]; then
  echo "check-adapter-redis-deps: OK (cargo tree): direct: $(printf '%s ' $direct); redis resolves the same features for the adapter and the backend; none of the banned crates is in the graph of the adapter"
fi
exit "$status"
