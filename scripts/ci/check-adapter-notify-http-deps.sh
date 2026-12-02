#!/usr/bin/env bash
# The dependency and safety rule of the HTTP notification adapter crate (VEZHA-208 S7a; rulebook 201, 201.1, 807.1; layer `adapters` of ci/arch/architecture.toml).
#
#   check-adapter-notify-http-deps.sh [--cargo-tree]
#
# rust-backend/crates/vezha-adapter-notify-http implements the NotificationChannel port of vezha-application for the fourteen HTTP destinations over ONE
# SSRF-hardened client. The client is the part that must not be weakened quietly: this script is the closed list of what the crate may depend on and the
# pinned shape of the client (no redirect, no environment proxy, the guarded resolver, https only), and it keeps the switch that loosens the address rules
# (`HttpPolicy::local_test`) inside test code. The arch gate's `[[forbid]]` keeps `reqwest` out of the domain and application layers and cannot say "adapters
# except these crates", so the other crates are covered here (and in check-adapter-keycloak-deps.sh, which allows this crate to name `reqwest` next to the backend).
#
# Default mode (static; no cargo; Python 3.11+ for tomllib; check-ci-guards.sh runs it in every Rust job):
#   1. every entry of EVERY dependency table of the manifest (`dependencies`, `build-dependencies`, `dev-dependencies`, the same under `[target.<cfg>.*]`, the
#      underscore spellings, a multi-line or dotted entry: the manifest is parsed, not grepped) is on the allowed list: normal `async-trait hex hmac reqwest
#      serde-json sha2 tokio tracing uuid vezha-application vezha-domain`, dev additionally `tracing-subscriber`, build none. An entry that renames a package, points
#      at git / a registry or a path other than the two sibling crates, or is `optional` is refused; every entry but the two siblings inherits from
#      `[workspace.dependencies]` (`workspace = true`). The names that must never appear are listed with their reason (the other integration clients, the ORM,
#      the web frameworks, chrono, the C TLS stacks, a second HTTP / TLS / URL crate, a regex engine);
#   2. FEATURES: `reqwest` is exactly the workspace entry (no `features`, no `default-features` in the member) and the workspace entry is the closed set
#      `json rustls-tls` with the defaults OFF (rustls with ring and the bundled roots: no native-tls, no hickory-dns resolver that would replace the guarded one,
#      no cookie store, no proxy-by-environment feature, no http2); `tokio` asks for `time net` in a normal table and `time macros rt rt-multi-thread net io-util sync`
#      in the dev table, the application crate for `test-support` (dev only); every other dependency asks for none;
#   3. `[features]` of the crate: none (a feature that loosens the client would switch it on in the production build);
#   4. no build script, no `[patch]` / `[replace]`, no `[source]` / `[patch]` / `[replace]` / `[registries]` table in any `.cargo/config(.toml)` cargo can read;
#   5. no other workspace crate names `reqwest` in any table but `vezha-backend`, `vezha-adapter-keycloak` and this crate; only `vezha-backend` may name this crate
#      (an adapter never depends on another adapter, the application and the domain never on an adapter);
#   6. the SOURCE of the crate, outside comment lines:
#      * the shape of the client (src/client.rs): exactly ONE `Client::builder()`, with `redirect::Policy::none()`, `.no_proxy()`, `.dns_resolver(`,
#        `.https_only(`, `.pool_max_idle_per_host(0)` and `.connect_timeout(`; no `danger_*` switch, no other redirect policy, no `.proxy(`, no `.resolve(` /
#        `.resolve_to_addrs(` (a pinned address skips the guarded resolver), no `Client::new` / `Client::default` / `reqwest::get` / `ClientBuilder::`;
#        `reqwest` is named in src/client.rs and src/resolver.rs only except for the `Url` type and the channel files' `reqwest::Url`;
#      * the address table lives in src/ssrf.rs only (the literal ranges are not repeated elsewhere);
#      * `HttpPolicy::local_test` (the loopback and http override) is named only in test code of this crate (modules declared under `#[cfg(test)]`) and in no
#        production source of any other crate; the `*_tests` / `tests` / `stub` modules of src/ are declared under `#[cfg(test)]`;
#      * the ONE `tracing` call of the crate (src/channels/mod.rs) names exactly `channel`, `class` and `detail`: never a URL, a header, a token or a reply body;
#      * `classify_error` is the only function that takes a `reqwest::Error` and it never formats it (the error text holds the URL);
#      * `HttpRequest` derives no `Debug` (it holds the destination URL and the credentials in its headers);
#      * no `unsafe`, no `#[path]` / `include!`, no conditional compilation but `#[cfg(test)]`, no environment, file or process access, no `println!` / `dbg!`,
#        no raw socket (`TcpStream` ...) and `tokio::net` only in src/resolver.rs (the system lookup);
#   7. Cargo.lock: the entry of vezha-adapter-notify-http lists only allowed dependencies; no package of the lock is one of the banned C crates; no other WORKSPACE
#      package depends on reqwest but the backend, keycloak and this crate, nor on this crate but the backend; every package comes from the crates.io registry;
#      exactly ONE `reqwest` package.
#   Not a skip: a manifest named vezha-adapter-notify-http in another directory of rust-backend/crates is a failure; the "no adapter crate" skip is for the partial copies
#   of the other self-tests only. scripts/ci/test-adapter-notify-http-deps.sh is the self-test (planted evasions on a copy).
# --cargo-tree (needs cargo and the locked graph; for a local proof): the DIRECT dependencies of the crate are the allowed ones; no banned crate is anywhere in the
#   graph; and the features cargo RESOLVES for reqwest in the adapter's graph are the very set it resolves in the backend's and contain none of the forbidden ones.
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

root=${NOTIFY_HTTP_ADAPTER_DEPS_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
manifest="$root/rust-backend/crates/vezha-adapter-notify-http/Cargo.toml"
lock="$root/rust-backend/Cargo.lock"

if [ ! -f "$manifest" ]; then
  for other in "$root"/rust-backend/crates/*/Cargo.toml; do
    [ -f "$other" ] || continue
    if grep -Eq "^[[:space:]]*name[[:space:]]*=[[:space:]]*[\"']vezha-adapter-notify-http[\"']" "$other"; then
      echo "check-adapter-notify-http-deps FAIL: ${other#"$root"/} is the package vezha-adapter-notify-http but the adapter is expected in rust-backend/crates/vezha-adapter-notify-http (the guard reads the manifest by its path: a moved crate would escape it)" >&2
      exit 1
    fi
  done
  echo "check-adapter-notify-http-deps: SKIPPED (no rust-backend/crates/vezha-adapter-notify-http in this tree)"
  exit 0
fi
[ -f "$lock" ] || { echo "check-adapter-notify-http-deps: $lock is missing" >&2; exit 2; }

if [ "$mode" = static ]; then
  command -v python3 >/dev/null 2>&1 || { echo "check-adapter-notify-http-deps: python3 (3.11+) is not on PATH" >&2; exit 2; }
  exec python3 -I - "$root" <<'PY'
import glob
import os
import re
import sys

try:
    import tomllib
except ImportError:  # pragma: no cover
    print("check-adapter-notify-http-deps: Python 3.11+ (tomllib) is required", file=sys.stderr)
    sys.exit(2)

root = sys.argv[1]
crate_dir = os.path.join(root, "rust-backend", "crates", "vezha-adapter-notify-http")
manifest_path = os.path.join(crate_dir, "Cargo.toml")
ws_path = os.path.join(root, "rust-backend", "Cargo.toml")
lock_path = os.path.join(root, "rust-backend", "Cargo.lock")

ME = "vezha-adapter-notify-http"
NORMAL = {"async-trait", "hex", "hmac", "reqwest", "serde-json", "sha2", "tokio", "tracing", "uuid", "vezha-application", "vezha-domain"}
DEV_EXTRA = {"tracing-subscriber"}
SIBLING_PATHS = {"vezha-domain": "../vezha-domain", "vezha-application": "../vezha-application"}
LOCAL_FEATURES = {
    ("normal", "tokio"): {"time", "net"},
    ("dev", "tokio"): {"time", "macros", "rt", "rt-multi-thread", "net", "io-util", "sync"},
    ("dev", "vezha-application"): {"test-support"},
}
CLIENT = "reqwest"
CLIENT_USERS = {"vezha-backend", "vezha-adapter-keycloak", ME}
ADAPTER_USERS = {"vezha-backend"}
CLIENT_FEATURES = {"json", "rustls-tls"}
BAD_FEATURES = {"aws_lc_rs", "aws-lc-rs", "fips", "native-tls", "native-tls-vendored", "default-tls", "rustls", "rustls-tls-native-roots", "rustls-tls-manual-roots",
                "boring-tls", "openssl", "rustls-native-certs", "rustls-platform-verifier", "hickory-dns", "trust-dns", "cookies", "http2", "socks", "stream",
                "blocking", "gzip", "brotli", "deflate", "zstd", "multipart", "charset", "macos-system-configuration", "http3"}
BANNED = {
    "chrono": "banned on the lock (ci/baselines/banned-crates.txt): the time crate is the project's",
    "aws-lc-rs": "a C build in the musl image: the TLS provider is ring",
    "aws-lc-sys": "a C build in the musl image: the TLS provider is ring",
    "openssl": "a C dependency; the backend has no OpenSSL",
    "openssl-sys": "a C dependency; the backend has no OpenSSL",
    "native-tls": "a C dependency; TLS is rustls with ring",
    "hyper-tls": "a C TLS stack next to reqwest's rustls",
    "boring": "a C dependency; TLS is rustls with ring",
    "boring-sys": "a C dependency; TLS is rustls with ring",
    "diesel": "the ORM is the Postgres adapter's alone",
    "diesel-async": "the ORM is the Postgres adapter's alone",
    "deadpool": "the pool is the Postgres adapter's alone",
    "sqlx": "the ORM decision is diesel (VEZHA-35)",
    "sea-orm": "the ORM decision is diesel (VEZHA-35)",
    "tokio-postgres": "a database client belongs to the Postgres adapter",
    "postgres-types": "the driver's trait crate belongs to the domain exception E1 and the backend",
    "async-nats": "an integration client belongs to its own adapter",
    "redis": "an integration client belongs to its own adapter",
    "lettre": "an integration client belongs to its own adapter (mail is the SMTP adapter's)",
    "jsonwebtoken": "an integration client belongs to its own adapter",
    "axum": "an adapter implements an outbound port; it must not depend on the inbound frameworks",
    "tonic": "an adapter implements an outbound port; it must not depend on the inbound frameworks",
    "anyhow": "errors are the plain ChannelError of the port",
    "thiserror": "errors are the plain ChannelError of the port",
    "serde": "the bodies are built as serde_json values: no derive here",
    "hyper": "the HTTP stack is reqwest's: a direct hyper would be a second stack to keep in step",
    "hyper-util": "the HTTP stack is reqwest's: a direct hyper would be a second stack to keep in step",
    "rustls": "the TLS stack is reqwest's (rustls-tls, ring): a direct rustls would be a second one",
    "ring": "the TLS provider is reqwest's: no direct crypto crate here (HMAC and SHA-256 are hmac and sha2)",
    "webpki-roots": "the trust roots are reqwest's",
    "rustls-pemfile": "no certificate handling of its own: the trust roots are reqwest's",
    "url": "the URL type is reqwest::Url (a second version of the crate would parse a URL differently: the address rules read the parsed host)",
    "ureq": "one HTTP client: reqwest",
    "isahc": "one HTTP client: reqwest",
    "surf": "one HTTP client: reqwest",
    "hickory-resolver": "name resolution is the guarded resolver of src/resolver.rs: a second resolver would be a way around the address check",
    "trust-dns-resolver": "name resolution is the guarded resolver of src/resolver.rs: a second resolver would be a way around the address check",
    "ipnet": "the networks of the operator's allow-list are `Cidr` of src/ssrf.rs: one parser",
    "regex": "no pattern matching of replies: the class comes from the status code",
    "reqwest-middleware": "no retry or middleware layer: one attempt per send, the worker retries",
    "reqwest-retry": "no retry: one attempt per send, the worker retries",
    "rand": "no randomness here (ids come in with the message)",
    "vezha-backend": "an adapter never depends on the backend",
    "vezha-adapter-postgres": "an adapter never depends on another adapter",
    "vezha-adapter-nats": "an adapter never depends on another adapter",
    "vezha-adapter-redis": "an adapter never depends on another adapter",
    "vezha-adapter-keycloak": "an adapter never depends on another adapter",
    "vezha-adapter-smtp": "an adapter never depends on another adapter",
    "mock-agent": "a test double of the agent is not an adapter dependency",
}
LOCK_BANNED = {"chrono", "aws-lc-rs", "aws-lc-sys", "openssl", "openssl-sys", "native-tls", "boring", "boring-sys"}
# what the source of the crate may not say (outside comment lines), with the reason
SOURCE_BANNED = [
    ("danger_accept_invalid", "certificate / host-name verification is never switched off"),
    ("danger_", "a reqwest `danger_*` switch: certificate or host-name verification must stay on"),
    ("Policy::limited", "no redirect is followed: the policy is `Policy::none()`"),
    ("Policy::custom", "no redirect is followed: the policy is `Policy::none()`"),
    ("Policy::default", "no redirect is followed: the policy is `Policy::none()`"),
    (".proxy(", "no proxy: a proxy does the connecting, and the address rules would judge the proxy instead of the destination"),
    (".resolve(", "a pinned address skips the guarded resolver"),
    (".resolve_to_addrs(", "a pinned address skips the guarded resolver"),
    # (`re:` entries are regular expressions: `HttpClient::new` is this crate's own type, `Client::new` is reqwest's)
    (r"re:(?<![A-Za-z0-9_])Client\s*::\s*(?:new|default)\b", "`Client::new` / `Client::default`: a second HTTP client has reqwest's default redirect and proxy behaviour: every call goes through the one client of src/client.rs"),
    ("reqwest::get", "a free `reqwest::get` has the default redirect and proxy behaviour"),
    ("ClientBuilder::", "the client is built with `Client::builder()` in src/client.rs only"),
    ("blocking::", "no blocking client"),
    ("add_root_certificate", "the trust roots are reqwest's bundled ones"),
    ("tls_built_in_root_certs", "the trust roots are reqwest's bundled ones"),
    ("min_tls_version", "the TLS version floor is reqwest's default"),
    ("use_native_tls", "no native-tls: TLS is rustls with ring"),
    ("use_rustls_tls", "the TLS provider is the feature set of the workspace entry"),
    ("http1_only", "the HTTP version is reqwest's"),
    ("interface(", "no binding of the client to a local interface"),
    ("local_address(", "no binding of the client to a local address"),
]
# a path that is a test file of THIS crate by name (a src/ file of that name must be declared under #[cfg(test)], rule 6)
TEST_PATH = re.compile(r"(^|/)(tests\.rs|stub\.rs|[^/]*_tests\.rs|tests|[^/]*_tests)(/|$)")
SWITCH = re.compile(r"\bHttpPolicy\s*::\s*local_test\b|\blocal_test\s*\(")
# the reviewed text of the ONE tracing call (string literals blanked, whitespace collapsed)
TRACING_CALL = 'channel = self.spec.kind(), class = error.kind.as_str(), detail = %error.detail, ""'

status = 0


def violation(msg):
    global status
    print("check-adapter-notify-http-deps FAIL: " + msg, file=sys.stderr)
    status = 1


def load(path):
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        print(f"check-adapter-notify-http-deps: cannot read {path}: {e}", file=sys.stderr)
        sys.exit(2)


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError as e:
        print(f"check-adapter-notify-http-deps: cannot read {path}: {e}", file=sys.stderr)
        sys.exit(2)


def norm(name):
    return name.replace("_", "-").lower()


def dep_tables(doc):
    scopes = [doc] + [t for t in (doc.get("target") or {}).values() if isinstance(t, dict)]
    for scope in scopes:
        for key, kind in (("dependencies", "normal"), ("build-dependencies", "build"), ("build_dependencies", "build"),
                          ("dev-dependencies", "dev"), ("dev_dependencies", "dev")):
            table = scope.get(key)
            if isinstance(table, dict):
                yield kind, table


def effective(name, spec, ws_deps):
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


def code_lines(text):
    return [line for line in text.splitlines() if not line.lstrip().startswith("//")]


def blank_strings(code):
    return re.sub(r'"(?:\\.|[^"\\])*"', '""', code)


def source_files(base):
    for pattern in ("src/**/*.rs", "tests/**/*.rs", "benches/**/*.rs", "examples/**/*.rs"):
        yield from sorted(glob.glob(os.path.join(base, pattern), recursive=True))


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
        bad = sorted((member_features | ws_features) & BAD_FEATURES)
        if bad and real != CLIENT:
            violation(f"{real}: the feature(s) {bad} bring a C TLS stack, a second crypto provider or a way around the client's rules")
        if real == CLIENT:
            if member_features:
                violation(f"{real}: features {sorted(member_features)} in the member entry: the adapter links the client with the feature set the backend does (the workspace entry as it is)")
            if says_default:
                violation(f"{real}: a `default-features` key in the member entry: the feature set must be the workspace entry's, the backend's")
        else:
            extra = sorted(member_features - LOCAL_FEATURES.get((kind, real), set()))
            if extra:
                violation(f"{real}: the feature(s) {extra} are not allowed for it in [{kind}-dependencies]")
if not found_any:
    violation(f"no dependency found in {manifest_path}: the manifest reader is broken, not the crate")

# 2b. the workspace entry of the client: the closed set with the defaults off
for name, w in ws_deps.items():
    pkg = norm(w.get("package", name)) if isinstance(w, dict) else norm(name)
    if isinstance(w, dict) and "package" in w and norm(name) != pkg and (pkg == CLIENT or pkg in BANNED):
        violation(f"[workspace.dependencies] {name} is a rename of '{pkg}': the real name would be hidden")
    if pkg == CLIENT:
        if not isinstance(w, dict):
            violation(f"[workspace.dependencies] {name} is a bare version: reqwest must say its features (the defaults pull native-tls)")
            continue
        if w.get("default-features", w.get("default_features", True)) is not False:
            violation(f"[workspace.dependencies] {name} keeps the default features: they are `default-tls` (a C TLS stack), not today's rustls with ring")
        got = set(w.get("features") or [])
        if got != CLIENT_FEATURES:
            violation(f"[workspace.dependencies] {name} has the features {sorted(got)}: the closed set is {sorted(CLIENT_FEATURES)} (rustls with ring and the bundled roots; no native-tls, hickory-dns, cookies, http2, socks, stream or blocking)")

# 3. [features]
for fname in (manifest.get("features") or {}):
    violation(f"the [features] table of {ME} has '{fname}': the crate has no features (a feature that loosens the client would switch it on in the production build)")

# 4. no build script, no patch, no source replacement
if (manifest.get("package") or {}).get("build") not in (None, False):
    violation("the manifest has a `build` key: the crate has no build script")
if os.path.exists(os.path.join(crate_dir, "build.rs")):
    violation("the adapter crate has a build.rs: it would run code at build time")
for table_name in ("patch", "replace"):
    if ws_doc.get(table_name):
        violation(f"[{table_name}] in rust-backend/Cargo.toml: no patch or replacement of any crate is allowed (the whole dependency tree is the crates.io registry's)")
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
if lib_table.get("proc-macro") or lib_table.get("proc_macro"):
    violation("[lib] proc-macro = true: the adapter is an ordinary library")
for target_kind, target_dir in (("test", "tests"), ("bench", "benches"), ("example", "examples")):
    for target in manifest.get(target_kind) or []:
        target_path = str((target or {}).get("path") or "").replace("\\", "/")
        if target_path and not target_path.startswith(target_dir + "/"):
            violation(f"[[{target_kind}]] path = '{target_path}': a {target_kind} target lives in {target_dir}/ (the source scan reads that directory only)")

# 5. who may name the client, who may name the adapter
for other in sorted(glob.glob(os.path.join(root, "rust-backend", "crates", "*", "Cargo.toml"))):
    if os.path.abspath(other) == os.path.abspath(manifest_path):
        continue
    doc = load(other)
    label = os.path.relpath(other, root)
    crate_name = (doc.get("package") or {}).get("name", os.path.basename(os.path.dirname(other)))
    for kind, table in dep_tables(doc):
        for name, spec in table.items():
            package = effective(name, spec, ws_deps)[0]
            for candidate in {norm(name), norm(package)}:
                if candidate == CLIENT and crate_name not in CLIENT_USERS:
                    violation(f"{label} names '{candidate}' in [{kind}-dependencies]: only {', '.join(sorted(CLIENT_USERS))} may depend on the HTTP client")
                if candidate == ME and crate_name not in ADAPTER_USERS:
                    violation(f"{label} names '{candidate}' in [{kind}-dependencies]: only vezha-backend may depend on the HTTP notification adapter (an adapter never depends on another adapter)")
            # cargo UNIFIES the features of a package across the workspace: another user's entry of the client is exactly `{ workspace = true }`
            if norm(package) == CLIENT and crate_name in CLIENT_USERS and crate_name != ME:
                local = spec if isinstance(spec, dict) else {"version": spec}
                if set(local) != {"workspace"} or local.get("workspace") is not True:
                    violation(f"{label} [{kind}-dependencies] {name}: the entry of the HTTP client is exactly `{{ workspace = true }}` (cargo unifies the features of one package across the workspace)")

# 6. the source of the crate
rel_of = lambda p: os.path.relpath(p, crate_dir).replace(os.sep, "/")
src_code = {}
for path in source_files(crate_dir):
    src_code[path] = "\n".join(code_lines(read_text(path)))

for path, code in src_code.items():
    rel = os.path.relpath(path, root)
    inner = rel_of(path)
    in_src = inner.startswith("src/")
    is_test_file = bool(TEST_PATH.search(inner))
    for needle, why in SOURCE_BANNED:
        # (`inner.resolve(name)` is the guarded resolver calling the system resolver it wraps: not the builder's `.resolve(host, addr)`)
        if needle == ".resolve(" and inner == "src/resolver.rs":
            continue
        hit = bool(re.search(needle[3:], code)) if needle.startswith("re:") else needle in code
        if hit:
            violation(f"{rel} says '{needle}': {why}")
    if re.search(r"\bunsafe\b", code):
        violation(f"{rel} says 'unsafe': the crate has no unsafe code")
    if re.search(r"\bsocket2\b|\bTcpStream\b|\bTcpListener\b|\bUdpSocket\b", code) and not is_test_file:
        violation(f"{rel} names a raw socket: the one way out of the adapter is the reqwest client")
    if not in_src:
        continue
    if re.search(r"#\s*\[\s*path\s*=", code) or re.search(r"\binclude\s*!", code):
        violation(f"{rel} has a `#[path = ..]` module or an `include!`: the code it brings in is outside the files this scan reads")
    if re.search(r"\bcfg!\s*\(|#\s*\[\s*cfg_attr\b|#\s*!?\s*\[\s*cfg\s*\((?!\s*test\s*\))", code):
        violation(f"{rel}: conditional compilation other than #[cfg(test)]: a build that differs from the tested one is how the client's rules are loosened quietly")
    # a `*_tests` / `tests` / `stub` module declared without #[cfg(test)] would compile its (unscanned: exempt as test files) code into the crate
    for m in re.finditer(r"(#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*)?(?:pub(?:\([^)]*\))?\s+)?\bmod\s+(\w*_tests|tests|stub)\s*;", code):
        if not m.group(1):
            violation(f"{rel}: the module {m.group(2)} is declared without #[cfg(test)]: it would be compiled into the crate and skip this scan as a test file")
    # QA (VEZHA-208 S7a): an INLINE module with a test-looking name (`mod x_tests { mod real; }`) loads `src/x_tests/real.rs`, which the file-name rule
    # above would exempt as a test file, into the production build
    for m in re.finditer(r"(#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*)?(?:pub(?:\([^)]*\))?\s+)?\bmod\s+(\w*_tests|tests|stub)\s*\{", code):
        if not m.group(1):
            violation(f"{rel}: the inline module {m.group(2)} is declared without #[cfg(test)]: the files under it would be compiled into the crate and skip this scan as test files")
    if is_test_file:
        continue
    # QA: an alias or a glob import hides the names the rules above look for (`use reqwest::redirect::Policy as P;` then `P::limited(5)`;
    # `use std::*;` then `process::Command`); the crate spells every name it uses
    if re.search(r"\breqwest\s*::[^;]*\bas\s+\w+", code):
        violation(f"{rel}: a `use reqwest::.. as ..` alias hides the client's names from the rules of this check (write the name as it is)")
    if re.search(r"\btype\s+\w+\s*=\s*(?:reqwest\s*::\s*)?Client(?:Builder)?\b", code):
        violation(f"{rel}: a type alias of the HTTP client hides `Client::builder()` from the one-client rule (the one client is built in src/client.rs by its own name)")
    if re.search(r"\buse\s+(?:::)?(?:std|core|tokio|reqwest)\s*::\s*(?:\*|\{[^}]*\*[^}]*\})", code) or re.search(r"\buse\s+(?:::)?(?:std|core|tokio|reqwest)\s*::[^;]*::\s*\*\s*;", code):
        violation(f"{rel}: a glob import of std / tokio / reqwest hides the names the rules of this check look for (name what is used)")
    for needle in ("std::env", "env::var", "std::fs", "std::process", "tokio::fs", "tokio::process", "std::io::stderr", "std::io::stdout", "stderr()", "stdout()"):
        if needle in code:
            violation(f"{rel} says '{needle}': the adapter reads no environment, file or process of its own and writes no stream of its own (the composition root passes the policy in)")
    if re.search(r"\buse\s+std::\{[^}]*\b(?:fs|env|process)\b", code):
        violation(f"{rel}: a brace import of std::fs / env / process hides the name this check looks for")
    if "tokio::net" in code and inner != "src/resolver.rs":
        violation(f"{rel} says 'tokio::net': the system name lookup is src/resolver.rs's alone")
    for needle in ("println!", "eprintln!", "dbg!", "print!", "eprint!"):
        if needle in code:
            violation(f"{rel} says '{needle}': the adapter logs through tracing, and the one call is pinned")
    if re.search(r"\b\w*span\s*!", code) or re.search(r"#\s*\[\s*(?:tracing\s*::\s*)?instrument\b", code):
        violation(f"{rel}: a tracing span or #[instrument]: their fields are logged (a URL, a token)")
    if re.search(r"\buse\s+tracing\b[^;]*(?:\bas\b|\*)", code):
        violation(f"{rel}: a renamed or glob import of tracing hides the macro calls from the tracing rule (write `tracing::warn!(..)`)")
    # (the address table) the literal ranges are src/ssrf.rs's alone
    if inner != "src/ssrf.rs" and re.search(r"\b169\s*,\s*254\b|\b127\s*,\s*0\s*,\s*0\b|is_loopback|is_private|is_link_local|\bIpv4Addr::new\b", code):
        violation(f"{rel} spells an address range or asks an address about itself: the address table is src/ssrf.rs's alone (one table, one place to review)")
    # HttpRequest holds the destination and the credentials
    if re.search(r"derive\s*\([^)]*\bDebug\b[^)]*\)\s*\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?struct\s+HttpRequest\b", code):
        violation(f"{rel}: HttpRequest derives Debug: it holds the destination URL and the credentials in its headers (the Debug is written by hand and prints names only)")

# the tracing calls: exactly one in src/, with the reviewed arguments
calls = []
for path, code in src_code.items():
    inner = rel_of(path)
    if not inner.startswith("src/") or TEST_PATH.search(inner):
        continue
    for call in re.finditer(r"\b(?:tracing\s*::\s*)?(?:trace|debug|info|warn|error|event)\s*!\s*\(", code):
        depth, i = 1, call.end()
        while i < len(code) and depth:
            depth += {"(": 1, ")": -1}.get(code[i], 0)
            i += 1
        args = re.sub(r"\s+", " ", blank_strings(code[call.end():i - 1])).strip()
        calls.append((inner, args))
if len(calls) != 1 or calls[0][0] != "src/channels/mod.rs" or calls[0][1] != TRACING_CALL:
    violation(f"the tracing calls of src/ are {calls}: exactly ONE is allowed, in src/channels/mod.rs, naming `{TRACING_CALL}` (a class word, the channel kind and the fixed detail: never a URL, a header, a token or a reply body)")

# the shape of the client
client_path = os.path.join(crate_dir, "src", "client.rs")
client = src_code.get(client_path, "")
if not client:
    violation("src/client.rs is missing: the one client of the crate is built there")
else:
    if len(re.findall(r"\bClient\s*::\s*builder\s*\(", "\n".join(c for p, c in src_code.items() if rel_of(p).startswith("src/") and not TEST_PATH.search(rel_of(p))))) != 1:
        violation("there is not exactly one `Client::builder()` in src/: the one client, with its rules, is built in src/client.rs")
    for pattern, why in (
        (r"\.\s*redirect\s*\(\s*(?:reqwest\s*::\s*)?redirect\s*::\s*Policy\s*::\s*none\s*\(\s*\)\s*\)", "`.redirect(reqwest::redirect::Policy::none())`: no redirect is followed (reqwest's default follows ten, to any host)"),
        (r"\.\s*no_proxy\s*\(\s*\)", "`.no_proxy()`: the environment's proxy would do the connecting and the address rules would judge the proxy"),
        (r"\.\s*dns_resolver\s*\(", "`.dns_resolver(..)`: the guarded resolver is the only way a name becomes an address"),
        (r"\.\s*https_only\s*\(", "`.https_only(..)`: the scheme rule of the client"),
        (r"\.\s*pool_max_idle_per_host\s*\(\s*0\s*\)", "`.pool_max_idle_per_host(0)`: one exchange, one connection"),
        (r"\.\s*connect_timeout\s*\(", "`.connect_timeout(..)`: the connect bound of the caller's limits"),
        (r"check_url\s*\(\s*&request\.url\s*,\s*&self\.policy", "`check_url(&request.url, &self.policy, ..)`: the URL rules run before every request"),
        (r"\.\s*timeout\s*\(\s*limits\.total_timeout\s*\)", "`.timeout(limits.total_timeout)`: the total bound of the caller's limits"),
        (r"tokio\s*::\s*time\s*::\s*timeout\s*\(\s*limits\.total_timeout", "`tokio::time::timeout(limits.total_timeout, ..)`: the total bound covers reading the body too"),
        (r"max_response_bytes\s*\(\s*\)", "the cap on the answer (`max_response_bytes`)"),
    ):
        if not re.search(pattern, client):
            violation(f"src/client.rs does not say {why}")
    # reqwest::Error is classified, never formatted
    taken = re.findall(r"\breqwest\s*::\s*Error\b", client)
    fn = re.search(r"fn\s+classify_error\s*\(\s*error\s*:\s*reqwest\s*::\s*Error\s*\)[^{]*\{", client)
    if len(taken) != 1 or not fn:
        violation("src/client.rs: `reqwest::Error` must be named exactly once, as the argument of `fn classify_error(error: reqwest::Error)`: its text holds the URL")
    else:
        depth, i = 1, fn.end()
        while i < len(client) and depth:
            depth += {"{": 1, "}": -1}.get(client[i], 0)
            i += 1
        body = client[fn.end():i - 1]
        if re.search(r"format!\s*\([^;]*\{\s*(?:error|e|source|current)\b|\berror\s*\.\s*(?:to_string|url|source)\s*\(|\{\s*error\s*(?::[^}]*)?\}|\.\s*without_url\b", body) or re.search(r"\bformat!\s*\(\s*\"[^\"]*\{[^}]*\}[^\"]*\"\s*,\s*(?:error|e)\b", body):
            violation("src/client.rs: classify_error formats or prints the reqwest error: its text holds the destination URL")
for path, code in src_code.items():
    inner = rel_of(path)
    if inner.startswith("src/") and not TEST_PATH.search(inner) and inner not in ("src/client.rs", "src/resolver.rs"):
        # the other files name reqwest only for the `Url` type
        for m in re.finditer(r"\breqwest\s*::\s*(\{[^}]*\}|\w+)", code):
            named = re.findall(r"\w+", m.group(1))
            if any(n != "Url" for n in named):
                violation(f"{os.path.relpath(path, root)} names reqwest::{m.group(1)}: only src/client.rs (the client) and src/resolver.rs (the resolver trait) use the client's API; every other file takes `reqwest::Url`")

# the switch that loosens the address rules: test code only, here and everywhere else
for path, code in src_code.items():
    inner = rel_of(path)
    if SWITCH.search(code) and not (TEST_PATH.search(inner)) and inner != "src/ssrf.rs":
        violation(f"{os.path.relpath(path, root)} names the local-test override (`HttpPolicy::local_test`): it widens http and loopback and is for test code only")
for other in sorted(glob.glob(os.path.join(root, "rust-backend", "crates", "*"))):
    if os.path.abspath(other) == os.path.abspath(crate_dir) or not os.path.isdir(other):
        continue
    other_src = {}
    for path in sorted(glob.glob(os.path.join(other, "src", "**", "*.rs"), recursive=True)):
        other_src[path] = "\n".join(code_lines(read_text(path)))
    decls = {}
    for declaring, text in other_src.items():
        for m in re.finditer(r"((?:#\s*\[[^\]]*\]\s*)*)(?:pub(?:\([^)]*\))?\s+)?\bmod\s+(\w+)\s*;", text):
            gate = bool(re.search(r"cfg\s*\(\s*test\s*\)", m.group(1))) and "path" not in m.group(1)
            decls.setdefault(m.group(2), []).append((declaring, gate))
    gated_memo = {}

    def gated(path):
        if path in gated_memo:
            return gated_memo[path]
        gated_memo[path] = False
        base = os.path.basename(path)
        name = os.path.basename(os.path.dirname(path)) if base == "mod.rs" else base[:-3]
        found = decls.get(name, [])
        gated_memo[path] = bool(found) and all(gate or (declaring != path and gated(declaring)) for declaring, gate in found)
        return gated_memo[path]

    for path in sorted(glob.glob(os.path.join(other, "**", "*.rs"), recursive=True)):
        rel_in = os.path.relpath(path, other).replace(os.sep, "/")
        if "/target/" in path.replace(os.sep, "/") or rel_in.startswith("target/"):
            continue
        if re.match(r"(tests|benches|examples)/", rel_in) or (path in other_src and gated(path)):
            continue
        if SWITCH.search("\n".join(code_lines(read_text(path)))):
            violation(f"{os.path.relpath(path, root)} names the local-test override (`HttpPolicy::local_test`): it widens http and loopback and is for test code only (a crate-level `tests/` file, or a module declared only under #[cfg(test)]); production wiring uses HttpPolicy::strict")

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
    violation(f"Cargo.lock has {len(by_name[CLIENT])} packages named '{CLIENT}' ({versions}): the adapters and the backend link ONE HTTP client")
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
            violation(f"Cargo.lock: the workspace package '{p['name']}' depends on '{CLIENT}': only {', '.join(sorted(CLIENT_USERS))} may (the HTTP client)")
        if dname == ME and p["name"] not in ADAPTER_USERS:
            violation(f"Cargo.lock: the workspace package '{p['name']}' depends on '{ME}': only vezha-backend may")

if status == 0:
    deps = ", ".join(sorted(seen))
    print(f"check-adapter-notify-http-deps: OK: {ME} depends on: {deps} (reqwest at the workspace entry's closed feature set: rustls + ring); the one client has no redirect, no proxy, the guarded resolver and https only; the local-test override is in test code only; no banned crate in the lock; no other crate names the client or the adapter but the allowed ones")
sys.exit(status)
PY
fi

# --cargo-tree
command -v cargo >/dev/null 2>&1 || { echo "check-adapter-notify-http-deps: cargo is not on PATH" >&2; exit 2; }
status=0
violation() {
  echo "check-adapter-notify-http-deps FAIL: $*" >&2
  status=1
}
allowed=" async-trait hex hmac reqwest serde_json sha2 tokio tracing uuid vezha-application vezha-domain tracing-subscriber "
banned="chrono aws-lc-rs aws-lc-sys openssl openssl-sys native-tls boring diesel diesel-async sqlx sea-orm tokio-postgres redis async-nats lettre axum tonic jsonwebtoken hickory-resolver trust-dns-resolver"
tree() { (cd "$root/rust-backend" && cargo tree --locked --target all "$@"); }
direct=$(tree -p vezha-adapter-notify-http -e normal,build,dev --prefix none --depth 1 | awk 'NR > 1 { print $1 }' | sort -u)
for name in $direct; do
  case "$allowed" in *" $name "*) ;; *) violation "cargo tree: vezha-adapter-notify-http depends directly on '$name' (allowed:$allowed)" ;; esac
done
all=$(tree -p vezha-adapter-notify-http -e normal,build,dev --prefix none | awk '{ print $1 }' | sort -u)
for name in $banned; do
  if printf '%s\n' "$all" | grep -qx "$name"; then violation "cargo tree: '$name' is in the graph of vezha-adapter-notify-http"; fi
done
features_of() { # features_of <package>: the features cargo resolves for reqwest when <package> is built alone
  tree -p "$1" -e features --prefix none | awk '$1 == "reqwest" && $2 == "feature" { f = $3; gsub(/"/, "", f); print f }' | sort -u | tr '\n' ' '
}
mine=$(features_of vezha-adapter-notify-http)
theirs=$(features_of vezha-backend)
[ -n "$mine" ] || violation "cargo tree: no resolved feature of reqwest for the adapter (the reader is broken, not the crate)"
[ "$mine" = "$theirs" ] || violation "cargo tree: reqwest resolves [${mine% }] for the adapter and [${theirs% }] for the backend: the sets must be equal"
for forbidden in native-tls default-tls hickory-dns trust-dns cookies http2 socks blocking aws-lc-rs rustls-native-certs; do
  case " $mine " in *" $forbidden "*) violation "cargo tree: reqwest resolves the feature '$forbidden' for the adapter" ;; esac
done
if [ "$status" -eq 0 ]; then
  echo "check-adapter-notify-http-deps: OK (cargo tree): direct: $(printf '%s ' $direct); reqwest resolves the same features for the adapter and the backend ([${mine% }]) and none of the forbidden ones; none of the banned crates is in the graph of the adapter"
fi
exit "$status"
