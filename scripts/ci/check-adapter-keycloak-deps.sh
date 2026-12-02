#!/usr/bin/env bash
# The dependency rule of the Keycloak adapter crate (VEZHA-36 O3; rulebook 201, 201.1; layer `adapters` of ci/arch/architecture.toml).
#
#   check-adapter-keycloak-deps.sh [--cargo-tree]
#
# rust-backend/crates/vezha-adapter-keycloak implements the IdentityAdmin and TokenVerifier ports of vezha-application over reqwest (the
# HTTP exchanges with the identity provider) and jsonwebtoken (the local check of an access token). It is the ONE adapter crate that
# may name those two clients, next to the backend crate. Since VEZHA-36 O3b every HTTP exchange with the identity provider and the local
# check of a token are the adapter's: the backend keeps `reqwest` only for its Telegram and webhook clients (`notify.rs`) and
# `jsonwebtoken` ONLY as a dev-dependency (its OIDC stub and QA suites mint tokens); rule 5 below refuses `jsonwebtoken` in any other
# table of the backend (the ratchet moved one notch; the allowance for `reqwest` stays until the backend's last client of its own goes).
# This script is the closed list; the arch gate's `[[forbid]]` keeps the clients out of the domain
# and application layers and cannot say "adapters except this crate", so the other crates are covered here.
#
# Default mode (static; no cargo; Python 3.11+ for tomllib; check-ci-guards.sh runs it in every Rust job):
#   1. every entry of EVERY dependency table of the manifest (`dependencies`, `build-dependencies`, `dev-dependencies`, the same under
#      `[target.<cfg>.*]`, the underscore spellings, a multi-line or dotted entry: the manifest is parsed, not grepped) is on the
#      allowed list: normal `async-trait jsonwebtoken reqwest serde serde_json tokio tracing vezha-application vezha-domain`, dev
#      additionally `uuid`, build none. An entry that renames a package (the real name would be hidden), points at git / a registry or a
#      path other than the two sibling crates, or is `optional` is refused; every entry but the two siblings must inherit from
#      `[workspace.dependencies]` (`workspace = true`: the backend's versions and sources). The names that must never appear are listed
#      with their reason (the other integration clients, the ORM, the web frameworks, chrono, the C TLS stacks, a second HTTP / TLS stack
#      next to reqwest's: hyper, rustls, ring, url ...);
#   2. FEATURES: `reqwest` and `jsonwebtoken` are exactly the workspace entry (no `features`, no `default-features` key: the adapter
#      links each client with the very feature set the backend does); the workspace entries are PINNED here: reqwest is
#      `default-features = false` with exactly the features `json` and `rustls-tls` (the hold documented at the entry: its `rustls`
#      feature would move the TLS provider to aws-lc-rs, a C build in the musl image), jsonwebtoken keeps its defaults with exactly
#      `rust_crypto` (not `aws_lc_rs`); `tokio` may ask for `sync` in a normal table and `sync time macros rt rt-multi-thread net io-util`
#      in the dev table, `uuid` for `v4` (dev only), the application crate for `test-support` (dev only); every other dependency asks for
#      none. The effective set is checked, also when an entry inherits from `[workspace.dependencies]`;
#   3. `[features]` of the crate: none (a feature that configures another crate switches it on in the production build);
#   4. no build script (`build =` key, `build.rs`), NO `[patch]` / `[replace]` at all in the workspace manifest, no `[source]` / `[patch]` /
#      `[replace]` / `[registries]` table in ANY `.cargo/config(.toml)` cargo can read from where it runs: the repository root,
#      rust-backend/ and each crate directory;
#   5. no other workspace crate (`rust-backend/crates/*/Cargo.toml`) names `reqwest` or `jsonwebtoken` in any table, under any name,
#      except `vezha-backend` (see the ratchet above) and the adapter itself (and, for `reqwest` only, `vezha-adapter-notify-http`: VEZHA-208 S7a,
#      under its own guard check-adapter-notify-http-deps.sh); and only `vezha-backend` may name
#      `vezha-adapter-keycloak` (an adapter never depends on another adapter, the application and the domain never on an adapter);
#   6. the SOURCE of the crate (every `.rs` file of `src/`, `tests/`, `benches/`, `examples/`; a comment line is not code, a trailing
#      comment after code is): in `src/` nothing that turns a check off or lets a call leave the configured host: the reqwest `danger_*`
#      switches (certificate / hostname verification off), jsonwebtoken's `insecure_disable_signature_validation` and `validate_signature`,
#      the redirect policies that follow ANY host (`Policy::limited`, `Policy::default`), a print or a `dbg!` (a token or a secret on
#      stdout); `src/lib.rs` has `#![forbid(unsafe_code)]` on a line of its own; and the adapter has its own redirect rule (`Policy::custom`
#      in `src/`) that the client builder USES (a `.redirect(` call in `src/http.rs`: without it reqwest's default policy follows any host).
#      QA of O3 added what the first version let through: a use-alias, glob or brace import of the redirect policies, a second client
#      (`Client::new` / `Client::default` / `reqwest::get` / `ClientBuilder::` / a `Client::builder` outside http.rs), stdout / stderr by a
#      handle, a `#[path]` module or `include!` (code the scan does not read), and, in the production files (not `*_tests.rs`), a proxy or a
#      resolver of its own, `std::net` / `std::fs` / `std::process` / `std::env`, and every panic path (`unwrap`, `expect`, `panic!`);
#      `[lib] proc-macro` and a `[[test]]` / `[[bench]]` / `[[example]]` target that points outside its own directory are refused too;
#      and a client entry of the BACKEND (rule 5) that adds features or a `default-features` key: cargo unifies the features of one
#      package across the workspace, so they would reach the adapter's client (the static check; `--cargo-tree` proves the resolved sets);
#   7. Cargo.lock: the entry of vezha-adapter-keycloak lists only allowed dependencies; no package of the lock is one of the banned C /
#      forbidden crates (chrono, aws-lc-rs / aws-lc-sys, openssl, openssl-sys, native-tls: the lock-wide bans of audit-gate and the musl
#      image); no other WORKSPACE package of the lock depends on reqwest / jsonwebtoken except `vezha-backend` and the adapter, nor on the
#      adapter except the backend; every package of the lock comes from the crates.io registry (a workspace member has no source); exactly
#      ONE `reqwest` and ONE `jsonwebtoken` package (a second version of either is a second HTTP stack / key code).
#   Not a skip: a manifest named vezha-adapter-keycloak in another directory of rust-backend/crates (the adapter moved out of the path
#   this script reads) is a failure, the "no adapter crate" skip is for the partial copies of the other self-tests only.
#   scripts/ci/test-adapter-keycloak-deps.sh is the self-test (planted evasions on a copy).
# --cargo-tree (needs cargo and the locked graph; for a local proof): the DIRECT dependencies of the crate (normal, build, dev, every
#   target) are the allowed ones; no banned crate is anywhere in the graph of the crate; and the features cargo RESOLVES for reqwest and
#   jsonwebtoken in the adapter's graph are the very sets it resolves in the backend's (nothing turns TLS or a second provider on).
# A tree that has no crates/vezha-adapter-keycloak (the partial copies of the other self-tests) is skipped.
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

root=${KEYCLOAK_ADAPTER_DEPS_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
manifest="$root/rust-backend/crates/vezha-adapter-keycloak/Cargo.toml"
lock="$root/rust-backend/Cargo.lock"

if [ ! -f "$manifest" ]; then
  # The skip is for the partial copies of the other self-tests, which have no adapter crate AT ALL. A crate whose package is still named
  # vezha-adapter-keycloak but which lives in another directory is the adapter moved out of the path this script reads (a rename of the
  # directory used to turn the whole guard off): that is a failure, not a skip.
  for other in "$root"/rust-backend/crates/*/Cargo.toml; do
    [ -f "$other" ] || continue
    if grep -Eq "^[[:space:]]*name[[:space:]]*=[[:space:]]*[\"']vezha-adapter-keycloak[\"']" "$other"; then
      echo "check-adapter-keycloak-deps FAIL: ${other#"$root"/} is the package vezha-adapter-keycloak but the adapter is expected in rust-backend/crates/vezha-adapter-keycloak (the guard reads the manifest by its path: a moved crate would escape it)" >&2
      exit 1
    fi
  done
  echo "check-adapter-keycloak-deps: SKIPPED (no rust-backend/crates/vezha-adapter-keycloak in this tree)"
  exit 0
fi
[ -f "$lock" ] || { echo "check-adapter-keycloak-deps: $lock is missing" >&2; exit 2; }

if [ "$mode" = static ]; then
  command -v python3 >/dev/null 2>&1 || { echo "check-adapter-keycloak-deps: python3 (3.11+) is not on PATH" >&2; exit 2; }
  exec python3 -I - "$root" <<'PY'
import glob
import os
import re
import sys

try:
    import tomllib
except ImportError:  # pragma: no cover
    print("check-adapter-keycloak-deps: Python 3.11+ (tomllib) is required", file=sys.stderr)
    sys.exit(2)

root = sys.argv[1]
crate_dir = os.path.join(root, "rust-backend", "crates", "vezha-adapter-keycloak")
manifest_path = os.path.join(crate_dir, "Cargo.toml")
ws_path = os.path.join(root, "rust-backend", "Cargo.toml")
lock_path = os.path.join(root, "rust-backend", "Cargo.lock")

ME = "vezha-adapter-keycloak"
NORMAL = {"async-trait", "jsonwebtoken", "reqwest", "serde", "serde-json", "tokio", "tracing", "vezha-application", "vezha-domain"}
DEV_EXTRA = {"uuid"}
SIBLING_PATHS = {"vezha-domain": "../vezha-domain", "vezha-application": "../vezha-application"}
# the features a MEMBER entry may ask for itself, per (table kind, crate); anything else asks for none
LOCAL_FEATURES = {
    ("normal", "tokio"): {"sync"},
    ("dev", "tokio"): {"sync", "time", "macros", "rt", "rt-multi-thread", "net", "io-util"},
    ("dev", "uuid"): {"v4"},
    ("dev", "vezha-application"): {"test-support"},
}
# The two clients: the member entry is exactly the workspace entry; the workspace entry is PINNED (features, defaults).
# (features, defaults_on)
CLIENTS = {
    "reqwest": ({"json", "rustls-tls"}, False),
    "jsonwebtoken": ({"rust_crypto"}, True),
}
# only the backend (until O3b has moved the last call site) and the adapter may name a client; only the backend may name the adapter
CLIENT_USERS = {"vezha-backend", ME}
# VEZHA-208 S7a: the HTTP notification adapter is the third user of `reqwest` (and of `reqwest` only: `jsonwebtoken` stays the identity adapter's and the backend's),
# under its own guard (check-adapter-notify-http-deps.sh pins the client it builds and its feature set)
CLIENT_USERS_OF = {"reqwest": CLIENT_USERS | {"vezha-adapter-notify-http"}, "jsonwebtoken": CLIENT_USERS}
ADAPTER_USERS = {"vezha-backend"}
BANNED = {
    "chrono": "banned on the lock (ci/baselines/banned-crates.txt): the time crate is the project's",
    "aws-lc-rs": "a C build in the musl image: the TLS provider is ring",
    "aws-lc-sys": "a C build in the musl image: the TLS provider is ring",
    "openssl": "a C dependency; the backend has no OpenSSL",
    "openssl-sys": "a C dependency; the backend has no OpenSSL",
    "native-tls": "a C dependency; TLS is rustls with ring",
    "hyper-tls": "a C TLS stack next to reqwest's rustls",
    "diesel": "the ORM is the Postgres adapter's alone",
    "diesel-async": "the ORM is the Postgres adapter's alone",
    "deadpool": "the pool is the Postgres adapter's alone",
    "sqlx": "the ORM decision is diesel (VEZHA-35)",
    "sea-orm": "the ORM decision is diesel (VEZHA-35)",
    "tokio-postgres": "a database client belongs to the Postgres adapter",
    "postgres-types": "the driver's trait crate belongs to the domain exception E1 and the backend",
    "async-nats": "an integration client belongs to its own adapter",
    "redis": "an integration client belongs to its own adapter",
    "lettre": "an integration client belongs to its own adapter",
    "axum": "an adapter implements an outbound port; it must not depend on the inbound frameworks",
    "tonic": "an adapter implements an outbound port; it must not depend on the inbound frameworks",
    "anyhow": "errors are the typed IdentityError of the port",
    "hyper": "the HTTP stack is reqwest's: a direct hyper would be a second stack to keep in step",
    "hyper-util": "the HTTP stack is reqwest's: a direct hyper would be a second stack to keep in step",
    "rustls": "the TLS stack is reqwest's (rustls-tls, ring): a direct rustls would be a second one",
    "ring": "the TLS provider is reqwest's: no direct crypto crate here",
    "rustls-pemfile": "no certificate handling of its own: the trust roots are reqwest's",
    "webpki-roots": "the trust roots are reqwest's",
    "reqwest-middleware": "no retry or middleware layer: the reference code makes one attempt per call",
    "reqwest-retry": "no retry: the reference code makes one attempt per call",
    "url": "the URL type is reqwest::Url (a second version of the crate would parse a URL differently)",
    "percent-encoding": "the one path-segment encoder is the adapter's own (http.rs), pinned by its tests",
    "base64": "the key components are decoded by jsonwebtoken; no token handling of its own",
    "rsa": "no key code of its own: jsonwebtoken verifies",
    "hmac": "no MAC code here",
    "sha2": "no hash code here",
    "rand": "the adapter needs no randomness",
    "vezha-backend": "an adapter never depends on the backend",
    "vezha-adapter-postgres": "an adapter never depends on another adapter",
    "vezha-adapter-nats": "an adapter never depends on another adapter",
    "mock-agent": "a test double of the agent is not an adapter dependency",
}
LOCK_BANNED = {"chrono", "aws-lc-rs", "aws-lc-sys", "openssl", "openssl-sys", "native-tls"}
# code that turns a check off or lets a request leave the configured host (src/ only; a comment line is not code)
FORBIDDEN_CODE = [
    (re.compile(r"\bdanger_[a-z_]+"), "a reqwest `danger_*` switch: certificate or hostname verification must stay on"),
    (re.compile(r"insecure_disable_signature_validation"), "jsonwebtoken's switch that turns the signature check off"),
    (re.compile(r"\bvalidate_signature\b"), "the signature check of jsonwebtoken must stay on"),
    (re.compile(r"Policy\s*::\s*limited"), "a redirect policy that follows ANY host (SSRF, and a 307 re-sends the client secret): the adapter has its own rule (Policy::custom)"),
    (re.compile(r"Policy\s*::\s*default"), "the default redirect policy follows ANY host (SSRF): the adapter has its own rule (Policy::custom)"),
    (re.compile(r"\b(?:e?print(?:ln)?|dbg)\s*!"), "a print or dbg!: a token or a secret on stdout (log with tracing, never a body or a secret)"),
    # QA of O3: the ways round the names above (every one was planted on the first version of this guard and passed it)
    (re.compile(r"\bPolicy\s+as\b|\bredirect\s+as\b|\bredirect\s*::\s*\*|\bPolicy\s*::\s*\{|::\s*limited\s*\("), "a use-alias, glob or brace import of the redirect policies, or a `::limited(` call: the guard reads the names `Policy::limited` / `Policy::default`, an alias hides them"),
    (re.compile(r"\bClient\s*::\s*(?:new|default)\b|\breqwest\s*::\s*get\b|\bClientBuilder\s*::"), "a second HTTP client or a free `reqwest::get`: it has the DEFAULT redirect policy (any host); every call goes through the one client of http.rs"),
    (re.compile(r"\bstd(?:out|err)\b"), "stdout / stderr by a handle (`std::io::stdout().write_all`, `writeln!(stderr(), ..)`): the print rule above reads only the macros"),
    (re.compile(r"#\s*\[\s*path\s*=|\binclude(?:_str|_bytes)?\s*!"), "a `#[path]` module or an `include!`: code (or a literal) from a file this scan does not read"),
]
# the PRODUCTION files of src/ (not the `*_tests.rs` modules, compiled only under cfg(test)): nothing that opens a way out of the client
# (a proxy or a resolver of its own, a raw socket, a file, the process environment) and nothing that can put a value into a panic
# message (`unwrap`, `expect`, `panic!`: a token or a secret in a message of a Result that failed)
FORBIDDEN_PRODUCTION = [
    (re.compile(r"\.\s*proxy\s*\(|\bProxy\s*::"), "a proxy of its own: every exchange (the client secret, the admin bearer token) would go through it"),
    (re.compile(r"\.\s*resolve(?:_to_addrs)?\s*\(|\bdns_resolver\b"), "a resolver override: the provider's host name would be sent to another address"),
    (re.compile(r"\bstd\s*::\s*(?:net|fs|process|env)\b|\btokio\s*::\s*(?:net|fs|process)\b"), "a raw socket, a file, a process or the environment: the one way out of the adapter is the reqwest client"),
    (re.compile(r"\b(?:panic|unreachable|todo|unimplemented)\s*!|\.\s*(?:unwrap|expect)\s*\("), "a panic path (`unwrap` / `expect` / `panic!`): its message can carry a token or a secret"),
]
FORBID_UNSAFE = "#![forbid(unsafe_code)]"
REDIRECT_RULE = re.compile(r"Policy\s*::\s*custom")

status = 0


def violation(msg):
    global status
    print("check-adapter-keycloak-deps FAIL: " + msg, file=sys.stderr)
    status = 1


def load(path):
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        print(f"check-adapter-keycloak-deps: cannot read {path}: {e}", file=sys.stderr)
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
    """The entry as Cargo resolves it: (package, member features, workspace features, defaults_on, optional, source keys, path, renamed, member says default-features, inherited)."""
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
        if real in CLIENTS:
            if member_features:
                violation(f"{real}: the member entry asks for the feature(s) {sorted(member_features)}: it must be the workspace entry as it is")
            if says_default:
                violation(f"{real}: a `default-features` key: the feature set must be the workspace entry's, the backend's")
        else:
            extra = sorted(member_features - LOCAL_FEATURES.get((kind, real), set()))
            if extra:
                violation(f"{real}: the feature(s) {extra} are not allowed for it in [{kind}-dependencies]")
if not found_any:
    violation(f"no dependency found in {manifest_path}: the manifest reader is broken, not the crate")

# 2b. the workspace entries of the two clients are pinned, whoever inherits them
pinned_seen = set()
for name, w in ws_deps.items():
    pkg = norm(w.get("package", name)) if isinstance(w, dict) else norm(name)
    if pkg in CLIENTS:
        pinned_seen.add(pkg)
        want_features, want_defaults = CLIENTS[pkg]
        entry = w if isinstance(w, dict) else {"version": w}
        if "package" in entry and norm(name) != pkg:
            violation(f"[workspace.dependencies] {name} is a rename of {pkg}")
        got_features = set(entry.get("features") or [])
        if got_features != want_features:
            violation(f"[workspace.dependencies] {name} carries the feature(s) {sorted(got_features)}: the feature set of {pkg} is pinned to {sorted(want_features)} (the backend's and the adapter's alike: reqwest's `rustls` / `default-tls` would move the TLS provider to aws-lc-rs / a C stack, jsonwebtoken's `aws_lc_rs` likewise)")
        defaults_on = entry.get("default-features", entry.get("default_features", True)) is not False
        if defaults_on != want_defaults:
            violation(f"[workspace.dependencies] {name} has the default features {'on' if defaults_on else 'off'}: they are pinned {'on' if want_defaults else 'off'} for {pkg}")
    if isinstance(w, dict) and "package" in w and pkg in BANNED:
        violation(f"[workspace.dependencies] {name} is a rename of the banned crate '{pkg}'")
for pkg in CLIENTS:
    if ws_deps and pkg not in pinned_seen:
        violation(f"[workspace.dependencies] has no entry for {pkg}: its feature set cannot be pinned")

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
# directory or at the repository root): all of those places, not only rust-backend/.cargo
cfg_dirs = [os.path.join(root, ".cargo"), os.path.join(root, "rust-backend", ".cargo")]
cfg_dirs += sorted(glob.glob(os.path.join(root, "rust-backend", "crates", "*", ".cargo")))
for cfg_dir in cfg_dirs:
    for cfg_name in ("config.toml", "config"):
        cfg_path = os.path.join(cfg_dir, cfg_name)
        if os.path.isfile(cfg_path):
            cfg = load(cfg_path)
            for key in ("source", "patch", "replace", "registries", "registry"):
                if key in cfg:
                    violation(f"{os.path.relpath(cfg_path, root)} has a [{key}] table: a source replacement or patch would change where the clients' crates come from")
lib_table = manifest.get("lib") or {}
if lib_table.get("path") not in (None, "src/lib.rs"):
    violation(f"[lib] path = '{lib_table.get('path')}': the library root is src/lib.rs")
if manifest.get("bin"):
    violation("[[bin]] targets: the adapter is a library")
if lib_table.get("proc-macro") or lib_table.get("proc_macro"):
    violation("[lib] proc-macro = true: the adapter is not a procedural macro (it would run at the build time of whoever links it)")
# a test, bench or example target reads its code from where `path` says: only the directory of its kind (rule 6 scans those)
for section, directory in (("test", "tests"), ("bench", "benches"), ("example", "examples")):
    for target in manifest.get(section) or []:
        target_path = target.get("path")
        if target_path is not None and not (target_path.startswith(directory + "/") and ".." not in target_path.split("/")):
            violation(f"[[{section}]] path = '{target_path}': a {section} target reads its code from {directory}/ only (the source rule scans that directory)")

# 5. who may name the clients, who may name the adapter
for other in sorted(glob.glob(os.path.join(root, "rust-backend", "crates", "*", "Cargo.toml"))):
    if os.path.abspath(other) == os.path.abspath(manifest_path):
        continue
    doc = load(other)
    label = os.path.relpath(other, root)
    crate_name = (doc.get("package") or {}).get("name", os.path.basename(os.path.dirname(other)))
    for kind, table in dep_tables(doc):
        for name, spec in table.items():
            package, member_features, _wsf, _defaults, _opt, _keys, _path, _renamed, says_default, _inh = effective(name, spec, ws_deps)
            for candidate in {norm(name), norm(package)}:
                # QA of O3: cargo UNIFIES features across the workspace, so a backend entry that adds a feature to a client
                # (gzip, brotli, cookies, socks, hickory-dns, native-tls ..) changes the adapter's client too; the pinned
                # workspace entry is the only place the features of a client are set
                if candidate in CLIENTS and crate_name in CLIENT_USERS_OF[candidate] and crate_name != ME and (member_features or says_default):
                    violation(f"{label} gives '{candidate}' features or a default-features key of its own in [{kind}-dependencies] ({sorted(member_features)}): cargo unifies the features of one package across the workspace, so the adapter's client would get them too; the entry must be `{{ workspace = true }}` as it is")
                if candidate in CLIENTS and crate_name not in CLIENT_USERS_OF[candidate]:
                    violation(f"{label} names '{candidate}' in [{kind}-dependencies]: only vezha-backend and {ME} may depend on the identity provider clients (and the HTTP notification adapter on reqwest)")
                # VEZHA-36 O3b (the ratchet of the header, one notch): the local check of a token is the adapter's; the backend keeps
                # `jsonwebtoken` only as a DEV-dependency (its OIDC stub and QA suites MINT tokens with it) and may not name it in a normal
                # or build table again (that would be a second verifier next to the adapter's)
                if candidate == "jsonwebtoken" and crate_name == "vezha-backend" and kind != "dev":
                    violation(f"{label} names 'jsonwebtoken' in [{kind}-dependencies]: since VEZHA-36 O3b the local check of an access token is the adapter's; the backend may name it only in [dev-dependencies] (its tests mint tokens)")
                if candidate == ME and crate_name not in ADAPTER_USERS:
                    violation(f"{label} names '{candidate}' in [{kind}-dependencies]: only vezha-backend may depend on the Keycloak adapter (an adapter never depends on another adapter)")

# 6. the source
def code_of(text):
    # a comment (`//`, `///`, `//!`) may name anything; code may not spell the forbidden things (a trailing comment after code is code)
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("//"))


def read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError as e:
        print(f"check-adapter-keycloak-deps: cannot read {path}: {e}", file=sys.stderr)
        sys.exit(2)


src_files = sorted(glob.glob(os.path.join(crate_dir, "src", "**", "*.rs"), recursive=True))
redirect_rule_found = False
redirect_call_found = False
for path in src_files:
    code = code_of(read(path))
    rel = os.path.relpath(path, root)
    for pattern, why in FORBIDDEN_CODE:
        m = pattern.search(code)
        if m:
            violation(f"{rel} holds '{m.group(0)}': {why}")
    if not path.endswith("_tests.rs"):
        for pattern, why in FORBIDDEN_PRODUCTION:
            m = pattern.search(code)
            if m:
                violation(f"{rel} holds '{m.group(0)}': {why}")
    if os.path.basename(path) != "http.rs" and re.search(r"\bClient\s*::\s*builder\b", code):
        violation(f"{rel} builds a reqwest client (`Client::builder`): the one client, with the redirect rule, is built in src/http.rs")
    if REDIRECT_RULE.search(code):
        redirect_rule_found = True
    if os.path.basename(path) == "http.rs" and re.search(r"\.\s*redirect\s*\(", code):
        redirect_call_found = True
lib_rs = os.path.join(crate_dir, "src", "lib.rs")
if os.path.isfile(lib_rs):
    # the attribute must START a code line: `/* #![forbid(unsafe_code)] */` or a string that holds the text is not the attribute
    if not re.search(r"^\s*" + re.escape(FORBID_UNSAFE) + r"\s*$", code_of(read(lib_rs)), re.MULTILINE):
        violation(f"src/lib.rs has no {FORBID_UNSAFE} on a line of its own: the adapter has no unsafe code and says so")
else:
    violation("src/lib.rs is missing: the library root is src/lib.rs")
if not redirect_rule_found:
    violation("no `Policy::custom` in src/: the adapter must have its own redirect rule (same host only); the library's own policies follow any host")
if not redirect_call_found:
    violation("no `.redirect(` call in src/http.rs: a client built without it has reqwest's DEFAULT policy (ten redirects to ANY host), whatever `Policy::custom` text is elsewhere")
for pattern in ("tests/**/*.rs", "benches/**/*.rs", "examples/**/*.rs"):
    for path in sorted(glob.glob(os.path.join(crate_dir, pattern), recursive=True)):
        code = code_of(read(path))
        rel = os.path.relpath(path, root)
        for needle, why in ((r"\bdanger_[a-z_]+", "a reqwest `danger_*` switch"), (r"insecure_disable_signature_validation", "jsonwebtoken's signature switch")):
            m = re.search(needle, code)
            if m:
                violation(f"{rel} holds '{m.group(0)}': {why}: not even a test turns verification off (a test builds a key set it controls)")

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
for client in CLIENTS:
    if len(by_name.get(client, [])) > 1:
        versions = ", ".join(sorted(p.get("version", "?") for p in by_name[client]))
        violation(f"Cargo.lock has {len(by_name[client])} packages named '{client}' ({versions}): the adapter and the backend link ONE of each client")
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
        if dname in CLIENTS and p["name"] not in CLIENT_USERS_OF[dname]:
            violation(f"Cargo.lock: the workspace package '{p['name']}' depends on '{dname}': only vezha-backend and {ME} may")
        if dname == ME and p["name"] not in ADAPTER_USERS:
            violation(f"Cargo.lock: the workspace package '{p['name']}' depends on '{ME}': only vezha-backend may")

if status == 0:
    deps = ", ".join(sorted(seen))
    print(f"check-adapter-keycloak-deps: OK: {ME} depends on: {deps} (reqwest and jsonwebtoken at the workspace entries' pinned feature sets, the backend's); no TLS-off switch, no any-host redirect policy; no banned crate in the lock; no other crate names the clients or the adapter but the backend")
sys.exit(status)
PY
fi

# --cargo-tree
command -v cargo >/dev/null 2>&1 || { echo "check-adapter-keycloak-deps: cargo is not on PATH" >&2; exit 2; }
status=0
violation() {
  echo "check-adapter-keycloak-deps FAIL: $*" >&2
  status=1
}
allowed=" async-trait jsonwebtoken reqwest serde serde_json tokio tracing vezha-application vezha-domain uuid "
banned="chrono aws-lc-rs aws-lc-sys openssl openssl-sys native-tls hyper-tls diesel diesel-async sqlx sea-orm tokio-postgres redis lettre async-nats axum tonic"
tree() { (cd "$root/rust-backend" && cargo tree --locked --target all "$@"); }
direct=$(tree -p vezha-adapter-keycloak -e normal,build,dev --prefix none --depth 1 | awk 'NR > 1 { print $1 }' | sort -u)
for name in $direct; do
  case "$allowed" in *" $name "*) ;; *) violation "cargo tree: vezha-adapter-keycloak depends directly on '$name' (allowed:$allowed)" ;; esac
done
all=$(tree -p vezha-adapter-keycloak -e normal,build,dev --prefix none | awk '{ print $1 }' | sort -u)
for name in $banned; do
  if printf '%s\n' "$all" | grep -qx "$name"; then violation "cargo tree: '$name' is in the graph of vezha-adapter-keycloak"; fi
done
features_of() { # features_of <package> <crate>: the features cargo resolves for <crate> when <package> is built alone
  tree -p "$1" -e features --prefix none | awk -v c="$2" '$1 == c && $2 == "feature" { f = $3; gsub(/"/, "", f); print f }' | sort -u | tr '\n' ' '
}
for client in reqwest jsonwebtoken; do
  mine=$(features_of vezha-adapter-keycloak "$client")
  theirs=$(features_of vezha-backend "$client")
  [ -n "$mine" ] || violation "cargo tree: no resolved feature of $client for the adapter (the reader is broken, not the crate)"
  [ "$mine" = "$theirs" ] || violation "cargo tree: $client resolves [${mine% }] for the adapter and [${theirs% }] for the backend: the sets must be equal"
done
if [ "$status" -eq 0 ]; then
  echo "check-adapter-keycloak-deps: OK (cargo tree): direct: $(printf '%s ' $direct); reqwest and jsonwebtoken resolve the same features for the adapter and the backend; none of the banned crates is in the graph of the adapter"
fi
exit "$status"
