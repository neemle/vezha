#!/usr/bin/env bash
# The dependency rule of the Postgres adapter crate (VEZHA-35 PG0b; rulebook 201, 201.1, 202.10; layer `adapters` of
# ci/arch/architecture.toml).
#
#   check-adapter-postgres-deps.sh [--cargo-tree]
#
# rust-backend/crates/vezha-adapter-postgres is the ONE crate that may name the ORM. Orchestrator decision of 2026-11-29
# (VEZHA-35, comments c00ebd9f and b6a4bc6b): diesel 2.4.x + diesel-async 0.10.x on deadpool 0.13, with exactly the feature
# sets the DSL coverage spike measured (rust-backend/TESTING.md, `## VEZHA-35 SP` and `## VEZHA-35 PG0b`): no chrono, no
# numeric / network-address mapping, no libpq (`pq-sys`), no TLS connector, no second client, no second ORM. This script
# is the closed list; the arch gate's `[[forbid]]` names the crates it knows, this one reads everything.
#
# Default mode (static; no cargo; Python 3.11+ for tomllib; check-ci-guards.sh runs it in every Rust job):
#   1. every entry of EVERY dependency table of the manifest (`dependencies`, `build-dependencies`, `dev-dependencies`, the
#      same under `[target.<cfg>.*]`, the underscore spellings, a multi-line or dotted entry: the manifest is parsed, not
#      grepped) is on the allowed list: normal `diesel diesel-async diesel_migrations deadpool tokio tracing vezha-domain vezha-application async-trait time uuid serde_json`,
#      dev the same (the double of the ports lives in vezha-application behind its `test-support` feature, a dev feature only), build none. An entry that renames a package (`package = ".."`: the real
#      name would be hidden), points at git / a registry or a path other than the two sibling crates, or is `optional`
#      (a feature-gated dependency) is refused. The names that must never appear are listed with their reason (chrono,
#      aws-lc-rs, openssl, native-tls, pq-sys, tokio-postgres as a DIRECT dependency, sqlx, sea-orm, ...);
#   2. `diesel`, `diesel-async` and `deadpool` carry EXACTLY the pinned feature sets with `default-features = false`, also
#      when the entry inherits from `[workspace.dependencies]` (the effective set is the union of the workspace entry's
#      features and the member's; a workspace entry with other features is refused whoever inherits it);
#   2c. (PG1 QA F-7) the other normal entries are pinned as well: `vezha-domain` and `tracing` carry no feature (not `postgres`,
#      `test-support`, `log`), `tokio` is the workspace entry's set plus `time` and `sync` and its own entry may declare nothing
#      but those two; `async-trait`, `time`, `uuid`, `serde_json`, `vezha-application` as before (see NORMAL_FEATURES below);
#   3. `[features]` of the crate: `default` is empty and no entry configures another crate (`diesel/chrono`,
#      `deadpool/rt_async-std_1`): such an entry switches a feature on in the production build and no dependency entry shows it;
#   4. no build script (`build =` key, `build.rs`) and NO `[patch]` / `[replace]` at all in the workspace manifest (a fork of the
#      ORM, of a crate under it such as the `diesel_derives` proc-macro, would sit under the pinned feature sets; the names on this
#      list get their own message), no `[source]` / `[patch]` / `[replace]` / `[registries]` table in rust-backend/.cargo/config.toml
#      (QA F1: VEZHA-35 PG0b QA);
#   5. no other workspace crate (`rust-backend/crates/*/Cargo.toml`) names diesel, diesel-async, deadpool or another
#      pool / ORM / client crate of this list in any table, under any name (the backend stays forbidden: it does not use them);
#   6. Cargo.lock: the entry of vezha-adapter-postgres lists only allowed dependencies; no package of the lock is one of
#      the banned crates (aws-lc-rs / aws-lc-sys, openssl, openssl-sys, native-tls, pq-sys, sqlx*, sea-orm*, sea-query*, rusqlite,
#      libsqlite3-sys, chrono: the last is also the arch gate's and audit-gate's ban); and no other WORKSPACE package of the lock
#      depends on diesel, diesel-async or deadpool; every package of the lock comes from the crates.io registry (no git, path or
#      other registry source; a workspace member has none: QA F1).
#   scripts/ci/test-adapter-postgres-deps.sh is the self-test (planted evasions on a copy).
# --cargo-tree (needs cargo and the locked graph; for a local proof): the DIRECT dependencies of the crate (normal, build,
#   dev, all targets) are the allowed ones; no banned crate is anywhere in the crate's or the backend's graph (every target,
#   dev included); and the features cargo RESOLVES for diesel, diesel-async and deadpool are exactly the expected sets (a
#   feature turned on by any path shows here only: chrono, numeric, network-address, postgres (libpq), r2d2 ...).
# A tree that has no crates/vezha-adapter-postgres (the partial copies of the other self-tests) is skipped.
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

root=${ADAPTER_DEPS_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
manifest="$root/rust-backend/crates/vezha-adapter-postgres/Cargo.toml"
lock="$root/rust-backend/Cargo.lock"

if [ ! -f "$manifest" ]; then
  echo "check-adapter-postgres-deps: SKIPPED (no rust-backend/crates/vezha-adapter-postgres in this tree)"
  exit 0
fi
[ -f "$lock" ] || { echo "check-adapter-postgres-deps: $lock is missing" >&2; exit 2; }

if [ "$mode" = static ]; then
  command -v python3 >/dev/null 2>&1 || { echo "check-adapter-postgres-deps: python3 (3.11+) is not on PATH" >&2; exit 2; }
  exec python3 -I - "$root" <<'PY'
import glob
import os
import sys

try:
    import tomllib
except ImportError:  # pragma: no cover
    print("check-adapter-postgres-deps: Python 3.11+ (tomllib) is required", file=sys.stderr)
    sys.exit(2)

root = sys.argv[1]
crate_dir = os.path.join(root, "rust-backend", "crates", "vezha-adapter-postgres")
manifest_path = os.path.join(crate_dir, "Cargo.toml")
ws_path = os.path.join(root, "rust-backend", "Cargo.toml")
lock_path = os.path.join(root, "rust-backend", "Cargo.lock")

# VEZHA-35 PG1: `async-trait` (the object-safe async port traits the repository implements), `time` and `uuid` (diesel's column
# mappings name them: `OffsetDateTime`, `Uuid`) and `serde_json` (the audit detail is a jsonb value) joined the normal list with
# the first repository; they carry no feature beyond the workspace entries (NORMAL_FEATURES): in particular no `v4` on `uuid` (a
# random source in the production build: ids come in as arguments) and no `preserve_order` / `arbitrary_precision` on `serde_json`.
NORMAL = {"diesel", "diesel-async", "diesel-migrations", "deadpool", "tokio", "tracing", "vezha-domain", "vezha-application",
          "async-trait", "time", "uuid", "serde-json"}
DEV_EXTRA = set()
# the features a NORMAL entry may carry (the effective set: the workspace entry's and the member's together)
#
# VEZHA-35 PG1 QA F-7 (closed at the PG1 integration): the three crates that were on the list since PG0b had no pin. `vezha-domain`
# carries NO feature in the adapter's normal table: `postgres` would pull the driver's trait crate (`postgres-types`, `bytes`) into
# the adapter (the domain's recorded exception E1 belongs to the backend until the adapter maps at the row boundary) and
# `test-support` would compile the domain's test helpers into production. `tracing` carries none (`log` would route every event
# through the `log` facade as well). `tokio`: the EFFECTIVE set is what the workspace entry gives (`macros`, `rt-multi-thread`,
# `signal`, `fs`: the backend's, inherited whole, an inheriting crate cannot drop them) plus the two the adapter itself asks for
# (`time`: the bounds and the gate's clock; `sync`: the gate's mutex); the adapter's OWN entry may add nothing else (LOCAL_FEATURES):
# `net`, `process` and a second runtime flavour are not what an adapter of the pool needs (the sockets are the driver's, behind
# diesel-async), and a change of the workspace entry shows here as an effective set that grew. The `v4` ban on `uuid` is a ban on the
# adapter's OWN normal table: the workspace turns the feature on through the backend anyway (the production binary has it).
NORMAL_FEATURES = {"async-trait": set(), "time": {"large-dates"}, "uuid": set(), "serde-json": set(), "vezha-application": set(),
                   "vezha-domain": set(), "tracing": set(),
                   "tokio": {"macros", "rt-multi-thread", "signal", "fs", "time", "sync"}}
# what an entry of the adapter's own manifest may declare itself (the rest of the effective set comes from the workspace entry)
LOCAL_FEATURES = {"tokio": {"time", "sync"}}
SIBLING_PATHS = {"vezha-domain": "../vezha-domain", "vezha-application": "../vezha-application"}
PINNED = {
    "diesel": {"postgres_backend", "time", "uuid", "serde_json", "32-column-tables"},
    # VEZHA-29 S-RAW-1 (the migration facility, rust-backend/TESTING.md `## VEZHA-29 S-RAW-1`): diesel-async gains the two features of the
    # migrator, `migrations` (it brings diesel_migrations) and `async-connection-wrapper` (the blocking harness over the async connection, driven on
    # a `spawn_blocking` thread); diesel_migrations carries NO feature of its own: its `postgres` feature would turn on diesel's libpq (`pq-sys`)
    "diesel-async": {"postgres", "deadpool", "migrations", "async-connection-wrapper"},
    "diesel-migrations": set(),
    "deadpool": {"managed", "rt_tokio_1"},
}
# only the adapter may name these (rule 5), whatever the table
ADAPTER_ONLY = {"diesel", "diesel-async", "diesel-migrations", "deadpool", "deadpool-runtime", "bb8", "mobc", "r2d2"}
BANNED = {
    "chrono": "banned on the lock (ci/baselines/banned-crates.txt, RUSTSEC-2026-0543): the diesel `chrono` feature must stay off; the `time` mapping is used",
    "aws-lc-rs": "a C build in the musl image: the TLS provider is ring",
    "aws-lc-sys": "a C build in the musl image: the TLS provider is ring",
    "openssl": "a C dependency; the backend has no OpenSSL",
    "openssl-sys": "a C dependency; the backend has no OpenSSL",
    "native-tls": "a C dependency; TLS is rustls with ring",
    "tokio-native-tls": "a C dependency; TLS is rustls with ring",
    "postgres-native-tls": "a C dependency; TLS is rustls with ring",
    "pq-sys": "libpq (a C dependency): diesel's `postgres` feature is off, the connection is tokio-postgres under diesel-async",
    "libpq": "libpq (a C dependency)",
    "tokio-postgres": "a second client: the connection is the one diesel-async owns; a direct edge would bypass the pool and the error mapping",
    "postgres": "a second client",
    "postgres-types": "the driver's trait crate belongs to the domain exception E1 and the backend, not to the adapter",
    "sqlx": "the ORM decision is diesel (VEZHA-35)",
    "sea-orm": "the ORM decision is diesel (VEZHA-35)",
    "sea-orm-migration": "the ORM decision is diesel (VEZHA-35)",
    "sea-query": "the ORM decision is diesel (VEZHA-35)",
    "rusqlite": "a second store",
    "bb8": "the pool is deadpool (the SP spike measured it)",
    "mobc": "the pool is deadpool",
    "r2d2": "the pool is deadpool",
    "deadpool-postgres": "a second client under the pool",
    "tokio-postgres-rustls": "TLS is decided in its own slice with its own dependency intake (PG0b: none, as the backend today)",
    "rustls": "TLS is decided in its own slice with its own dependency intake",
    "tokio-rustls": "TLS is decided in its own slice with its own dependency intake",
    "redis": "an integration client belongs to its own adapter",
    "async-nats": "an integration client belongs to its own adapter",
    "reqwest": "an integration client belongs to its own adapter",
    "lettre": "an integration client belongs to its own adapter",
    "axum": "an adapter implements an outbound port; it must not depend on the inbound frameworks",
    "tonic": "an adapter implements an outbound port; it must not depend on the inbound frameworks",
    "vezha-backend": "an adapter never depends on the backend",
}
# lock-wide bans (names only; prefixes below)
LOCK_BANNED = {"chrono", "aws-lc-rs", "aws-lc-sys", "openssl", "openssl-sys", "native-tls", "pq-sys", "rusqlite", "libsqlite3-sys",
               "tokio-native-tls", "postgres-native-tls", "tokio-postgres-rustls", "deadpool-postgres", "bb8", "mobc", "r2d2"}
LOCK_BANNED_PREFIX = ("sqlx", "sea-orm", "sea-query")

status = 0


def violation(msg):
    global status
    print("check-adapter-postgres-deps FAIL: " + msg, file=sys.stderr)
    status = 1


def load(path):
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        print(f"check-adapter-postgres-deps: cannot read {path}: {e}", file=sys.stderr)
        sys.exit(2)


def norm(name):
    return name.replace("_", "-").lower()


def dep_tables(doc):
    """(kind, table) for every dependency table of a manifest: top level and under [target.<cfg>]."""
    scopes = [doc] + [t for t in (doc.get("target") or {}).values() if isinstance(t, dict)]
    for scope in scopes:
        for key, kind in (("dependencies", "normal"), ("build-dependencies", "build"), ("build_dependencies", "build"),
                          ("dev-dependencies", "dev"), ("dev_dependencies", "dev")):
            table = scope.get(key)
            if isinstance(table, dict):
                yield kind, table


def effective(name, spec, ws_deps):
    """The entry as Cargo resolves it: (package, features, defaults_on, optional, source keys, path)."""
    local = spec if isinstance(spec, dict) else {"version": spec}
    inherited = bool(local.get("workspace"))
    ws = {}
    if inherited:
        w = ws_deps.get(name)
        ws = w if isinstance(w, dict) else ({"version": w} if w is not None else {})
        if name not in ws_deps:
            violation(f"'{name}' says workspace = true but [workspace.dependencies] has no such entry")
    package = local.get("package") or ws.get("package") or name
    features = set(ws.get("features") or []) | set(local.get("features") or [])
    if inherited:
        defaults_on = ws.get("default-features", ws.get("default_features", True)) is not False or \
            local.get("default-features", local.get("default_features")) is True
    else:
        defaults_on = local.get("default-features", local.get("default_features", True)) is not False
    optional = bool(local.get("optional"))
    keys = {k for k in ("git", "registry", "registry-index") if k in local or k in ws}
    path = local.get("path") or ws.get("path")
    return package, features, defaults_on, optional, keys, path, (local.get("package") is not None or ws.get("package") is not None)


manifest = load(manifest_path)
ws_doc = load(ws_path) if os.path.isfile(ws_path) else {}
ws_deps = (ws_doc.get("workspace") or {}).get("dependencies") or {}

# 1 + 2. the dependency entries of the adapter
seen = set()
found_any = False
for kind, table in dep_tables(manifest):
    for name, spec in table.items():
        found_any = True
        package, features, defaults_on, optional, keys, path, renamed = effective(name, spec, ws_deps)
        if renamed:
            violation(f"{name}: a dependency that renames its package ('{package}'): the real name would be hidden from this check")
        real = norm(package)
        seen.add(real)
        if real in BANNED:
            violation(f"vezha-adapter-postgres depends on '{real}' in [{kind}-dependencies]: {BANNED[real]}")
            continue
        allowed = set() if kind == "build" else (NORMAL if kind == "normal" else NORMAL | DEV_EXTRA)
        if real not in allowed:
            violation(f"vezha-adapter-postgres depends on '{real}' in [{kind}-dependencies] (allowed there: {' '.join(sorted(allowed)) or 'nothing'})")
        if keys:
            violation(f"{real}: a {'/'.join(sorted(keys))} source: only the registry and the two sibling crates are allowed")
        if path is not None and SIBLING_PATHS.get(real) != path:
            violation(f"{real}: path = '{path}': only the sibling crates vezha-domain and vezha-application (../<name>) may be path dependencies")
        if optional:
            violation(f"{real}: optional = true: a feature-gated dependency is not allowed (the feature sets are pinned)")
        if kind == "normal" and real in NORMAL_FEATURES and features - NORMAL_FEATURES[real]:
            extra = sorted(features - NORMAL_FEATURES[real])
            what = {"vezha-application": "the in-memory doubles of the ports would be compiled into the production binary",
                    "vezha-domain": "`postgres` pulls the driver's trait crate into the adapter and `test-support` the domain's test helpers into production",
                    "tracing": "`log` routes every event through the `log` facade as well",
                    "tokio": "a runtime feature the adapter does not need (`net`, `process`, ...) or a change of the workspace entry that was not reviewed here"
                    }.get(real, "a feature beyond the workspace entry changes what the production build pulls in")
            violation(f"{real} in [dependencies] carries the feature(s) {extra}: {what} (a dev-dependency may)")
        if kind == "normal":
            declared = set((spec.get("features") if isinstance(spec, dict) else None) or [])
            own_extra = sorted(declared - LOCAL_FEATURES.get(real, set()))
            if own_extra and real in NORMAL_FEATURES and not (features - NORMAL_FEATURES[real]):
                # (an effective set that is already outside the pin was reported above; this is the adapter's own entry asking
                # for a feature the workspace happens to provide: it must not depend on that)
                violation(f"{real} in [dependencies] asks for the feature(s) {own_extra} in the adapter's own entry (allowed there: {sorted(LOCAL_FEATURES.get(real, set())) or 'none'}): what the adapter needs it declares, what the workspace entry gives it is not a reason to take more")
        if real in PINNED:
            if defaults_on:
                violation(f"{real} must say `default-features = false` (the pinned feature set is the whole set)")
            if features != PINNED[real]:
                extra = sorted(features - PINNED[real])
                missing = sorted(PINNED[real] - features)
                violation(f"{real}: effective features differ from the pinned set {sorted(PINNED[real])} (extra: {extra}, missing: {missing})")
if not found_any:
    violation(f"no dependency found in {manifest_path}: the manifest reader is broken, not the crate")

# 2b. the workspace entries of the pinned crates carry no other feature, whoever inherits them
for name, w in ws_deps.items():
    n = norm(name)
    pkg = norm(w.get("package", name)) if isinstance(w, dict) else n
    if pkg in PINNED and isinstance(w, dict):
        extra = sorted(set(w.get("features") or []) - PINNED[pkg])
        if extra:
            violation(f"[workspace.dependencies] {name} carries the feature(s) {extra} outside the pinned set of {pkg} (an inheriting crate would get them)")
    if isinstance(w, dict) and "package" in w and pkg in (set(BANNED) & LOCK_BANNED):
        violation(f"[workspace.dependencies] {name} is a rename of the banned crate '{pkg}'")

# 3. [features]
features_table = manifest.get("features") or {}
if features_table.get("default"):
    violation(f"the feature 'default' of vezha-adapter-postgres is not empty: {features_table['default']}")
for fname, items in features_table.items():
    for item in items if isinstance(items, list) else []:
        if isinstance(item, str) and "/" in item:
            violation(f"the [features] table turns a feature of another crate on ('{item}' in '{fname}'): the feature sets are pinned in the dependency entries")
        if isinstance(item, str) and item.startswith("dep:"):
            violation(f"the [features] table names an optional dependency ('{item}'): optional dependencies are not allowed")

# 4. no build script, no patch of a crate of this list
if (manifest.get("package") or {}).get("build") not in (None, False):
    violation("the manifest has a `build` key: the crate has no build script")
if os.path.exists(os.path.join(crate_dir, "build.rs")):
    violation("the adapter crate has a build.rs: it would run code at build time")
watched = NORMAL | DEV_EXTRA | ADAPTER_ONLY | set(BANNED)
for table_name in ("patch", "replace"):
    patch = ws_doc.get(table_name) or {}
    entries = []
    if table_name == "patch":
        for registry in patch.values():
            if isinstance(registry, dict):
                entries += list(registry.items())
    else:
        entries += [(k.split(":")[0], v) for k, v in patch.items()]
    for name, spec in entries:
        pkg = norm(spec.get("package", name)) if isinstance(spec, dict) else norm(name)
        if norm(name) in watched or pkg in watched:
            violation(f"[{table_name}] in rust-backend/Cargo.toml redirects '{name}': a fork would sit under the pinned feature sets")
# 4b. (QA F1) NO [patch] / [replace] at all: the list above names only the crates this script knows, and a patch of a
# transitive crate under the ORM (diesel_derives is a proc-macro: it runs at build time; sqlstate, syn, postgres-protocol ...)
# would sit under the pinned feature sets unseen. A patch is an owner decision with its own review: it comes with an edit of
# this check.
for table_name in ("patch", "replace"):
    if ws_doc.get(table_name):
        violation(f"[{table_name}] in rust-backend/Cargo.toml: no patch or replacement of any crate is allowed (the whole dependency tree is the crates.io registry's)")
# 4c. (QA F1) a cargo configuration that rewrites sources or patches crates (rust-backend/.cargo/config.toml exists: the musl linker)
for cfg_name in ("config.toml", "config"):
    cfg_path = os.path.join(root, "rust-backend", ".cargo", cfg_name)
    if os.path.isfile(cfg_path):
        cfg = load(cfg_path)
        for key in ("source", "patch", "replace", "registries", "registry"):
            if key in cfg:
                violation(f"rust-backend/.cargo/{cfg_name} has a [{key}] table: a source replacement or patch would change where the ORM's crates come from")

# 5. no other workspace crate names the adapter-only crates
for other in sorted(glob.glob(os.path.join(root, "rust-backend", "crates", "*", "Cargo.toml"))):
    if os.path.abspath(other) == os.path.abspath(manifest_path):
        continue
    doc = load(other)
    label = os.path.relpath(other, root)
    for kind, table in dep_tables(doc):
        for name, spec in table.items():
            package = effective(name, spec, ws_deps)[0]
            for candidate in {norm(name), norm(package)}:
                if candidate in ADAPTER_ONLY:
                    violation(f"{label} names '{candidate}' in [{kind}-dependencies]: only vezha-adapter-postgres may depend on the ORM and its pool")

# 6. the lock
lock = load(lock_path)
packages = lock.get("package") or []
by_name = {}
for p in packages:
    by_name.setdefault(p["name"], []).append(p)
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
for p in packages:
    # (QA F1) every package of the lock is from the crates.io registry; a workspace member has no `source` at all
    if "source" in p and p["source"] != CRATES_IO:
        violation(f"Cargo.lock: package '{p['name']}' {p.get('version', '')} comes from '{p['source']}': only the crates.io registry is allowed")
for p in packages:
    name = p["name"]
    if norm(name) in LOCK_BANNED or norm(name).startswith(LOCK_BANNED_PREFIX):
        violation(f"Cargo.lock lists the banned crate '{name}' {p.get('version', '')}: {BANNED.get(norm(name), 'banned in the lock')}")
adapter = by_name.get("vezha-adapter-postgres")
if not adapter:
    violation(f"{lock_path} has no package vezha-adapter-postgres (commit the Cargo.lock that lists it)")
else:
    allowed_lock = NORMAL | DEV_EXTRA
    for dep in adapter[0].get("dependencies") or []:
        dname = norm(dep.split(" ")[0])
        if dname not in allowed_lock:
            violation(f"Cargo.lock: vezha-adapter-postgres depends on '{dname}' (allowed: {' '.join(sorted(allowed_lock))})")
for p in packages:
    if "source" in p or p["name"] == "vezha-adapter-postgres":
        continue  # a registry package, or the adapter itself
    for dep in p.get("dependencies") or []:
        dname = norm(dep.split(" ")[0])
        if dname in ADAPTER_ONLY:
            violation(f"Cargo.lock: the workspace package '{p['name']}' depends on '{dname}': only vezha-adapter-postgres may")

if status == 0:
    deps = ", ".join(sorted(seen))
    print(f"check-adapter-postgres-deps: OK: vezha-adapter-postgres depends on: {deps} (diesel, diesel-async, deadpool at their pinned feature sets, default-features off); no banned crate in the lock; no other workspace crate names the ORM or its pool")
sys.exit(status)
PY
fi

# --cargo-tree
command -v cargo >/dev/null 2>&1 || { echo "check-adapter-postgres-deps: cargo is not on PATH" >&2; exit 2; }
status=0
violation() {
  echo "check-adapter-postgres-deps FAIL: $*" >&2
  status=1
}
allowed=" diesel diesel-async diesel_migrations deadpool tokio tracing vezha-domain vezha-application async-trait time uuid serde_json "
banned="chrono aws-lc-rs aws-lc-sys openssl openssl-sys native-tls pq-sys tokio-postgres-rustls deadpool-postgres bb8 mobc r2d2 sqlx sea-orm sea-query rusqlite libsqlite3-sys"
tree() { (cd "$root/rust-backend" && cargo tree --locked --target all "$@"); }
# direct dependencies of the crate, every kind
direct=$(tree -p vezha-adapter-postgres -e normal,build,dev --prefix none --depth 1 | awk 'NR > 1 { print $1 }' | sort -u)
for name in $direct; do
  case "$allowed" in *" $name "*) ;; *) violation "cargo tree: vezha-adapter-postgres depends directly on '$name' (allowed:$allowed)" ;; esac
done
# no banned crate anywhere in the graph of the crate or of the backend
for scope in vezha-adapter-postgres vezha-backend; do
  all=$(tree -p "$scope" -e normal,build,dev --prefix none | awk '{ print $1 }' | sort -u)
  for name in $banned; do
    if printf '%s\n' "$all" | grep -qx "$name"; then violation "cargo tree: '$name' is in the graph of $scope"; fi
  done
done
# the features cargo RESOLVES for the three crates (a feature switched on by any path shows here)
resolved=$(tree -p vezha-adapter-postgres -e features --prefix none | sort -u)
expect_features() { # expect_features <crate> <space separated expected features>
  local crate=$1 want got
  want=$(printf '%s\n' $2 | sort -u | tr '\n' ' ')
  got=$(printf '%s\n' "$resolved" | awk -v c="$crate" '$1 == c && $2 == "feature" { f = $3; gsub(/"/, "", f); print f }' | sort -u | tr '\n' ' ')
  [ "$got" = "$want" ] || violation "cargo tree: $crate resolves the features [${got% }] for the adapter; expected [${want% }]"
}
expect_features diesel "32-column-tables i-implement-a-third-party-backend-and-opt-into-breaking-changes postgres_backend serde_json std time uuid"
expect_features diesel-async "async-connection-wrapper deadpool diesel_migrations migrations pool postgres tokio tokio-postgres"
# VEZHA-29 S-RAW-1: the migration crate resolves its empty default set only (a backend feature of it would bring libpq)
expect_features diesel_migrations "default"
expect_features deadpool "managed rt_tokio_1"
# F-7: the two crates whose features the adapter's graph must not grow. `vezha-domain` resolves only its (empty) default set for the
# adapter: `postgres` would bring the driver's trait crate, `test-support` the test helpers. `tracing` resolves its defaults and no
# `log`. (tokio is not pinned here: the driver under diesel-async asks tokio for `net` and `io-util` whatever the adapter says; the
# static check pins what the adapter's own entry may declare.)
expect_features vezha-domain "default"
expect_features tracing "attributes default std tracing-attributes"
if [ "$status" -eq 0 ]; then
  echo "check-adapter-postgres-deps: OK (cargo tree): direct: $(printf '%s ' $direct); resolved features of diesel, diesel-async and deadpool are the expected sets; none of the banned crates is in the graph of the adapter or the backend"
fi
exit "$status"
