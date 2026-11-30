#!/usr/bin/env bash
# The dependency rule of the SMTP adapter crate (VEZHA-36 O4; rulebook 201, 201.1; layer `adapters` of ci/arch/architecture.toml).
#
#   check-adapter-smtp-deps.sh [--cargo-tree]
#
# rust-backend/crates/vezha-adapter-smtp implements the Mailer port of vezha-application over lettre. It is the ONE adapter crate that may name the
# mail client (the backend crate had the allowance until VEZHA-36 O4b: it sends no mail any more and the address parser it needed is the adapter's
# `parse_mailbox`, so the backend names no mail library and rule 5 below allows none but the adapter). This script is the closed list;
# the arch gate's `[[forbid]]` keeps the client out of the domain and application layers and cannot say "adapters except this crate", so the other
# crates are covered here.
#
# Default mode (static; no cargo; Python 3.11+ for tomllib; check-ci-guards.sh runs it in every Rust job):
#   1. every entry of EVERY dependency table of the manifest (`dependencies`, `build-dependencies`, `dev-dependencies`, the same under
#      `[target.<cfg>.*]`, the underscore spellings, a multi-line or dotted entry: the manifest is parsed, not grepped) is on the allowed list:
#      normal `async-trait lettre tokio tracing vezha-application vezha-domain`, dev additionally `rcgen rustls tokio-rustls` (the server side of
#      STARTTLS and its test CA), build none. An entry that renames a package (the real name would be hidden), points at git / a registry or a path
#      other than the two sibling crates, or is `optional` is refused; every entry but the two siblings must inherit from `[workspace.dependencies]`
#      (`workspace = true`: the backend's versions and sources). The names that must never appear are listed with their reason (the other
#      integration clients, the ORM, the web frameworks, chrono, the C TLS stacks, a second TLS or mail-address crate);
#   2. FEATURES: `lettre` is exactly the workspace entry (no `features`, no `default-features` in the member), and the workspace entry is the
#      closed set `tokio1-rustls-tls smtp-transport builder` with the defaults OFF: rustls with ring and the bundled webpki roots, the SMTP
#      client, the message builder; NO `native-tls` / `boring-tls` (a C TLS stack), no `pool` (a connection per send), no `hostname` (the EHLO
#      identity), no `tracing` (lettre would log the dialogue, the AUTH exchange included), no `file-transport` / `sendmail-transport` / `dkim` /
#      async-std. The test-only crates `rustls` / `tokio-rustls` are `default-features = false` with `ring` (their defaults pull aws-lc-rs, a C
#      build the lock bans) and `rcgen` takes no aws-lc feature; `tokio` may ask for `time` in a normal table and `time macros rt rt-multi-thread net
#      io-util sync` in the dev table, the application crate for `test-support` (dev only); every other dependency asks for none. The effective
#      set is checked, also when an entry inherits from `[workspace.dependencies]`;
#   3. `[features]` of the crate: none (a feature that configures another crate switches it on in the production build);
#   4. no build script (`build =` key, `build.rs`), NO `[patch]` / `[replace]` at all in the workspace manifest, no `[source]` / `[patch]` /
#      `[replace]` / `[registries]` table in ANY `.cargo/config(.toml)` cargo can read from where it runs: the repository root, rust-backend/ and
#      each crate directory;
#   5. no other workspace crate (`rust-backend/crates/*/Cargo.toml`) names `lettre` in any table, under any name, except the adapter itself (the backend
#      had the allowance until VEZHA-36 O4b, which exports the address parser from the adapter); and only `vezha-backend` may name `vezha-adapter-smtp` (an adapter never depends on another adapter,
#      the application and the domain never on an adapter);
#   6. the SOURCE of the crate (`src/`, `tests/`, `benches/`, `examples/`, every `.rs` file), outside the comment lines: nothing that turns the
#      security of the dialogue down or moves it from today's (a certificate or host-name check switched off, STARTTLS made optional or replaced by
#      implicit TLS, another authentication mechanism, a certificate store other than the default, a TLS version floor, a changed EHLO identity,
#      the connection URL parser); no lettre transport at all (`AsyncSmtpTransport`, `starttls_relay`, `builder_dangerous`: since O4b the dialogue is driven with
#      lettre's `AsyncSmtpConnection` in src/mailer.rs, whose shape is pinned: ONE `connect_tokio1` with `None, None` for the TLS parameters and the local address,
#      ONE `.starttls(` inside `if let Mode::StartTls(..) = mode`, `Mode::Plain` built once behind `is_loopback_host`, `.auth(` only with `DEFAULT_MECHANISMS`;
#      `ClientId` only as `ClientId::default()`); no `unsafe`; no environment, file
#      or process access in `src/` (the composition root passes the settings in); and every `tracing` call of `src/` names no field but `class`:
#      the adapter logs a word, never an address, a subject, a credential or a relay's text; the settings type has no derived `Debug` (it holds the
#      password); and no other crate's non-test source names `plaintext_loopback_for_tests` (the loopback switch that turns TLS off is for tests);
#   7. Cargo.lock: the entry of vezha-adapter-smtp lists only allowed dependencies; no package of the lock is one of the banned C / forbidden crates
#      (chrono, aws-lc-rs / aws-lc-sys, openssl, openssl-sys, native-tls, boring: the lock-wide bans of audit-gate and the musl image); no other
#      WORKSPACE package of the lock depends on lettre except the adapter; every package of the lock comes from the crates.io
#      registry (a workspace member has no source); exactly ONE `lettre` package.
#   Not a skip: a manifest named vezha-adapter-smtp in another directory of rust-backend/crates (the adapter moved out of the path this script reads)
#   is a failure, the "no adapter crate" skip is for the partial copies of the other self-tests only.
#   scripts/ci/test-adapter-smtp-deps.sh is the self-test (planted evasions on a copy).
# --cargo-tree (needs cargo and the locked graph; for a local proof): the DIRECT dependencies of the crate (normal, build, dev, every target) are the
#   allowed ones; no banned crate is anywhere in the graph of the crate; and the features cargo RESOLVES for lettre in the adapter's graph are the very
#   set it resolves in the backend's and contain none of the forbidden ones.
# A tree that has no crates/vezha-adapter-smtp (the partial copies of the other self-tests) is skipped.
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

root=${SMTP_ADAPTER_DEPS_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
manifest="$root/rust-backend/crates/vezha-adapter-smtp/Cargo.toml"
lock="$root/rust-backend/Cargo.lock"

if [ ! -f "$manifest" ]; then
  # the skip is for the partial copies of the other self-tests, which have no adapter crate AT ALL. A crate whose package is still named
  # vezha-adapter-smtp but which lives in another directory is the adapter moved out of the path this script reads (a rename of the directory used
  # to turn a whole guard off): that is a failure, not a skip.
  for other in "$root"/rust-backend/crates/*/Cargo.toml; do
    [ -f "$other" ] || continue
    if grep -Eq "^[[:space:]]*name[[:space:]]*=[[:space:]]*[\"']vezha-adapter-smtp[\"']" "$other"; then
      echo "check-adapter-smtp-deps FAIL: ${other#"$root"/} is the package vezha-adapter-smtp but the adapter is expected in rust-backend/crates/vezha-adapter-smtp (the guard reads the manifest by its path: a moved crate would escape it)" >&2
      exit 1
    fi
  done
  echo "check-adapter-smtp-deps: SKIPPED (no rust-backend/crates/vezha-adapter-smtp in this tree)"
  exit 0
fi
[ -f "$lock" ] || { echo "check-adapter-smtp-deps: $lock is missing" >&2; exit 2; }

if [ "$mode" = static ]; then
  command -v python3 >/dev/null 2>&1 || { echo "check-adapter-smtp-deps: python3 (3.11+) is not on PATH" >&2; exit 2; }
  exec python3 -I - "$root" <<'PY'
import glob
import os
import re
import sys

try:
    import tomllib
except ImportError:  # pragma: no cover
    print("check-adapter-smtp-deps: Python 3.11+ (tomllib) is required", file=sys.stderr)
    sys.exit(2)

root = sys.argv[1]
crate_dir = os.path.join(root, "rust-backend", "crates", "vezha-adapter-smtp")
manifest_path = os.path.join(crate_dir, "Cargo.toml")
ws_path = os.path.join(root, "rust-backend", "Cargo.toml")
lock_path = os.path.join(root, "rust-backend", "Cargo.lock")

ME = "vezha-adapter-smtp"
NORMAL = {"async-trait", "lettre", "tokio", "tracing", "vezha-application", "vezha-domain"}
DEV_EXTRA = {"rcgen", "rustls", "tokio-rustls"}
SIBLING_PATHS = {"vezha-domain": "../vezha-domain", "vezha-application": "../vezha-application"}
# the features a MEMBER entry may ask for itself, per (table kind, crate); anything else asks for none
LOCAL_FEATURES = {
    ("normal", "tokio"): {"time"},
    ("dev", "tokio"): {"time", "macros", "rt", "rt-multi-thread", "net", "io-util", "sync"},
    ("dev", "vezha-application"): {"test-support"},
}
# only the adapter may name the client (the backend named it until VEZHA-36 O4b, to parse an address: the parser is `vezha_adapter_smtp::parse_mailbox` now);
# only the backend may name the adapter
CLIENT = "lettre"
CLIENT_USERS = {ME}
ADAPTER_USERS = {"vezha-backend"}
# the closed feature set of the client, the defaults off: rustls (ring, bundled webpki roots), the SMTP client, the builder
CLIENT_FEATURES = {"tokio1-rustls-tls", "smtp-transport", "builder"}
# a feature of ANY dependency of the adapter that brings a C TLS stack or a second crypto provider
BAD_FEATURES = {"aws_lc_rs", "aws-lc-rs", "fips", "native-tls", "boring-tls", "openssl", "rustls-native-certs", "rustls-platform-verifier"}
# the test-only TLS crates: the workspace entry must keep the defaults off and ring on (the defaults of both are aws-lc-rs)
TLS_ENTRIES = {"rustls": {"ring", "std", "tls12"}, "tokio-rustls": {"ring", "tls12"}}
BANNED = {
    "chrono": "banned on the lock (ci/baselines/banned-crates.txt): the time crate is the project's",
    "aws-lc-rs": "a C build in the musl image: the TLS provider is ring",
    "aws-lc-sys": "a C build in the musl image: the TLS provider is ring",
    "openssl": "a C dependency; the backend has no OpenSSL",
    "openssl-sys": "a C dependency; the backend has no OpenSSL",
    "native-tls": "a C dependency; TLS is rustls with ring",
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
    "reqwest": "an integration client belongs to its own adapter",
    "jsonwebtoken": "an integration client belongs to its own adapter",
    "axum": "an adapter implements an outbound port; it must not depend on the inbound frameworks",
    "tonic": "an adapter implements an outbound port; it must not depend on the inbound frameworks",
    "anyhow": "errors are the plain MailError of the port",
    "serde": "a mail is three strings: nothing here is (de)serialised",
    "serde-json": "a mail is three strings: nothing here is (de)serialised",
    "email-address": "addresses are parsed by lettre's Mailbox, the parser the backend validates stored addresses with: one parser, not two",
    "idna": "addresses are parsed by lettre's Mailbox: one parser, not two",
    "regex": "no pattern matching of addresses or replies: the class comes from lettre's error kinds",
    "hmac": "no MAC code in a mail adapter",
    "sha2": "no hash code in a mail adapter",
    "rand": "no randomness in a mail adapter (the relay assigns the Message-ID)",
    "vezha-backend": "an adapter never depends on the backend",
    "vezha-adapter-postgres": "an adapter never depends on another adapter",
    "vezha-adapter-nats": "an adapter never depends on another adapter",
    "vezha-adapter-redis": "an adapter never depends on another adapter",
    "vezha-adapter-keycloak": "an adapter never depends on another adapter",
    "mock-agent": "a test double of the agent is not an adapter dependency",
}
LOCK_BANNED = {"chrono", "aws-lc-rs", "aws-lc-sys", "openssl", "openssl-sys", "native-tls", "boring", "boring-sys"}
# what the source of the crate may not say (outside comment lines), with the reason
SOURCE_BANNED = [
    ("dangerous_accept_invalid", "certificate / host-name verification is never switched off"),
    ("Opportunistic", "STARTTLS is REQUIRED: an opportunistic upgrade is a downgrade the relay (or a man in the middle) can force"),
    ("Tls::Wrapper", "implicit TLS is not today's mode (STARTTLS on the submission port)"),
    ("Tls::None", "TLS is never switched off by naming it (the loopback-for-tests mode is the one place a plain transport is built)"),
    ("CertificateStore", "the certificate store is the default one (the bundled webpki roots) plus the explicit extra roots"),
    ("set_min_tls_version", "the TLS version floor is lettre's default"),
    ("build_native", "no native-tls: TLS is rustls with ring"),
    ("build_boring", "no boring-tls: TLS is rustls with ring"),
    ("native_tls", "no native-tls: TLS is rustls with ring"),
    ("unencrypted_localhost", "no unencrypted transport"),
    ("from_url", "the relay is built from the settings, not from a connection URL string"),
    (".authentication(", "the mechanisms are lettre's default list (PLAIN, LOGIN)"),
    ("Xoauth2", "no XOAUTH2: the credentials are the configured user and password"),
    ("hello_name", "the EHLO identity is lettre's default, as today"),
    # (`ClientId` is judged by the rule below: it may be named only as `ClientId::default()` since O4b drives lettre's connection itself)
    ("allow_partial_recipients", "one recipient: a refused recipient fails the send"),
    # (VEZHA-36 O4b) the dialogue is driven with lettre's `AsyncSmtpConnection` in src/mailer.rs; a transport (`AsyncSmtpTransport`, `SmtpTransport`) is a second door
    # with a TLS mode of its own, and `starttls_relay` / `builder_dangerous` are the doors the transport had
    ("SmtpTransport", "the dialogue is driven with lettre's connection in src/mailer.rs; a transport is a second door with its own TLS mode"),
    ("starttls_relay(", "no transport: the connection is driven in src/mailer.rs (connect, STARTTLS required, auth, send)"),
    ("builder_dangerous", "no transport builder: the connection is driven in src/mailer.rs"),
    ("AsyncSmtpTransport::relay", "implicit TLS on port 465 is not today's mode"),
    ("::relay(", "implicit TLS on port 465 is not today's mode"),
]
LOOPBACK_SWITCH = "plaintext_loopback_for_tests"
# a path that is a test file of THIS crate (tracing rule exemption; a src/ file of that name must be declared under #[cfg(test)], rule 6); another crate's file is judged by its declaration (rule 6, the loopback switch)
TEST_PATH = re.compile(r"(^|/)(tests\.rs|[^/]*_tests\.rs|tests|[^/]*_tests)(/|$)")

status = 0


def violation(msg):
    global status
    print("check-adapter-smtp-deps FAIL: " + msg, file=sys.stderr)
    status = 1


def load(path):
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        print(f"check-adapter-smtp-deps: cannot read {path}: {e}", file=sys.stderr)
        sys.exit(2)


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError as e:
        print(f"check-adapter-smtp-deps: cannot read {path}: {e}", file=sys.stderr)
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


def code_lines(text):
    """The lines of a source file that are not whole-line comments (`//`, `///`, `//!`): a comment may name what code may not do."""
    return [line for line in text.splitlines() if not line.lstrip().startswith("//")]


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
        if bad:
            violation(f"{real}: the feature(s) {bad} bring a C TLS stack or a second crypto provider (the TLS provider is ring)")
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

# 2b. the workspace entries: the client is the closed set with the defaults off, the test-only TLS crates keep ring and no aws-lc
for name, w in ws_deps.items():
    pkg = norm(w.get("package", name)) if isinstance(w, dict) else norm(name)
    if isinstance(w, dict) and "package" in w and norm(name) != pkg:
        if pkg == CLIENT or pkg in TLS_ENTRIES or pkg == "rcgen" or pkg in BANNED:
            violation(f"[workspace.dependencies] {name} is a rename of '{pkg}': the real name would be hidden")
    if pkg == CLIENT:
        if not isinstance(w, dict):
            violation(f"[workspace.dependencies] {name} is a bare version: lettre must say its features (the defaults pull native-tls, a C TLS stack)")
            continue
        if w.get("default-features", w.get("default_features", True)) is not False:
            violation(f"[workspace.dependencies] {name} keeps the default features: they are `native-tls` and a pool, not today's rustls transport")
        got = set(w.get("features") or [])
        if got != CLIENT_FEATURES:
            violation(f"[workspace.dependencies] {name} has the features {sorted(got)}: the closed set is {sorted(CLIENT_FEATURES)} (rustls + ring + webpki roots, the SMTP client, the builder; no native-tls, pool, hostname, tracing, dkim, file or sendmail transport)")
    if pkg in TLS_ENTRIES:
        if not isinstance(w, dict) or w.get("default-features", w.get("default_features", True)) is not False:
            violation(f"[workspace.dependencies] {name} keeps the default features: its defaults pull aws-lc-rs, a C build the lock bans (use default-features = false with ring)")
        else:
            got = set(w.get("features") or [])
            if "ring" not in got or not got <= TLS_ENTRIES[pkg]:
                violation(f"[workspace.dependencies] {name} has the features {sorted(got)}: ring is required and the allowed set is {sorted(TLS_ENTRIES[pkg])}")
    if isinstance(w, dict) and (set(w.get("features") or []) & BAD_FEATURES) and pkg in ({CLIENT, "rcgen"} | set(TLS_ENTRIES)):
        violation(f"[workspace.dependencies] {name} carries the feature(s) {sorted(set(w['features']) & BAD_FEATURES)}: a C TLS stack or a second crypto provider")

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
# cargo reads `.cargo/config.toml` from the directory it runs in and every parent (CI runs it in rust-backend/, a developer in a crate directory
# or at the repository root): all of those places, not only rust-backend/.cargo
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
# (the QA of O4) a proc-macro library runs its code inside the compiler of every dependent; a [[test]] / [[bench]] / [[example]] whose path is
# outside its own directory is a source file the scan of tests/ benches/ examples/ below does not read
if lib_table.get("proc-macro") or lib_table.get("proc_macro"):
    violation("[lib] proc-macro = true: the adapter is an ordinary library (a proc-macro crate runs code in the compiler of every crate that uses it)")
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
                    violation(f"{label} names '{candidate}' in [{kind}-dependencies]: only {ME} may depend on the mail client (the backend names no mail library since VEZHA-36 O4b: its address parser is `vezha_adapter_smtp::parse_mailbox`)")
                if candidate == ME and crate_name not in ADAPTER_USERS:
                    violation(f"{label} names '{candidate}' in [{kind}-dependencies]: only vezha-backend may depend on the SMTP adapter (an adapter never depends on another adapter)")
            # (the QA of O4) cargo UNIFIES the features of a package across the workspace: a feature the BACKEND's entry adds (`pool`, `hostname`,
            # `native-tls`, `tracing`) is a feature of the very lettre the adapter links, though the adapter's own entry and the workspace entry are
            # the closed set. (Since O4b no crate but the adapter may name the client at all, so this holds the line should that ever be allowed again:
            # such an entry is exactly `{ workspace = true }`.)
            if norm(package) == CLIENT and crate_name in CLIENT_USERS and crate_name != ME:
                local = spec if isinstance(spec, dict) else {"version": spec}
                if set(local) != {"workspace"} or local.get("workspace") is not True:
                    violation(f"{label} [{kind}-dependencies] {name}: the entry of the mail client is exactly `{{ workspace = true }}` (cargo unifies the features of one package across the workspace: a `features` / `default-features` / `package` key here changes the lettre the adapter links)")

# 6. the source of the crate
for path in source_files(crate_dir):
    rel = os.path.relpath(path, root)
    text = read_text(path)
    lines = code_lines(text)
    code = "\n".join(lines)
    in_src = os.path.relpath(path, crate_dir).replace(os.sep, "/").startswith("src/")
    is_test_file = bool(TEST_PATH.search(os.path.relpath(path, crate_dir).replace(os.sep, "/")))
    for needle, why in SOURCE_BANNED:
        if needle in code:
            violation(f"{rel} says '{needle}': {why}")
    # (VEZHA-36 O4b QA) the connection is driven in src/mailer.rs ONLY, and the shape rule below reads that one file: a second place that connects
    # (plain, or with TLS parameters, or through the blocking `SmtpConnection`) or sends a finished message raw would be a second door that no
    # rule reads. `send_raw` is the call of the transport this crate no longer uses.
    if os.path.relpath(path, crate_dir).replace(os.sep, "/") != "src/mailer.rs" and re.search(r"\b(?:Async)?SmtpConnection\b|\bconnect_(?:tokio1|asyncstd1)\b|\bsend_raw\b", code):
        violation(f"{rel} names a lettre connection (`SmtpConnection`, `connect_tokio1`) or `send_raw`: the connection is driven in src/mailer.rs only, where its shape is pinned")
    # (VEZHA-36 O4b) `ClientId`: the EHLO identity is lettre's default (finding F2, an owner decision), so the type is named only to import it and to
    # write `ClientId::default()`; `ClientId::new`, a domain or an address literal is a decision somebody must see
    judged = re.sub(r"\buse\s+lettre::transport::smtp::extension::ClientId\s*;", "", code)
    judged = re.sub(r"\bClientId\s*::\s*default\s*\(\s*\)", "", judged)
    if re.search(r"\bClientId\b", judged):
        violation(f"{rel} says 'ClientId' other than as `ClientId::default()`: the EHLO identity is lettre's default, as today (an owner decision, finding F2)")
    if re.search(r"\bunsafe\b", code):
        violation(f"{rel} says 'unsafe': the crate has no unsafe code")
    # (the QA of O4) the transport mode spelled through an import that hides the name the list above looks for: `Tls as T` / `Tls::{self, Wrapper}` /
    # `None as Off` (then `T::None` is plaintext, `Wrapper(..)` implicit TLS), and the bare variant `Wrapper`
    for pattern, why in (
        (r"\bTls\s+as\s+\w+", "an alias of `Tls` hides `Tls::None` / `Tls::Wrapper` / `Tls::Opportunistic` from this check"),
        (r"\bTls\s*::\s*\{", "a brace import of `Tls` variants hides them from this check (`Tls::{self, Wrapper}`)"),
        (r"\bNone\s+as\s+\w+", "a renamed `None` import hides the plaintext variant `Tls::None`"),
        (r"\bWrapper\b", "implicit TLS (`Tls::Wrapper`) is not today's mode (STARTTLS on the submission port)"),
    ):
        if re.search(pattern, code):
            violation(f"{rel}: {why}")
    if in_src:
        # (the QA of O4) code the scan does not read: a module outside src/ (`#[path]`) or a file spliced in (`include!`)
        if re.search(r"#\s*\[\s*path\s*=", code) or re.search(r"\binclude\s*!", code):
            violation(f"{rel} has a `#[path = ..]` module or an `include!`: the code it brings in is outside the files this scan reads")
        for needle in ("std::env", "env::var", "std::fs", "std::process", "std::net", "tokio::fs", "tokio::net", "tokio::process", "std::io::stderr", "std::io::stdout", "stderr()", "stdout()"):
            if needle in code:
                violation(f"{rel} says '{needle}': the adapter reads no environment, file or socket of its own and writes no stream of its own (the composition root passes the settings in; lettre owns the socket)")
        if re.search(r"\buse\s+std::\{[^}]*\b(?:fs|env|process|net)\b", code):
            violation(f"{rel}: a brace import of std::fs / env / process / net hides the name this check looks for")
        for needle in ("println!", "eprintln!", "dbg!"):
            if needle in code:
                violation(f"{rel} says '{needle}': the adapter logs through tracing, and only a word (see the tracing rule)")
        # (the QA of O4) tracing through a door the macro scan below does not look at: a span (its fields are logged), `#[instrument]` (every
        # argument becomes a field: the `Mail`), an aliased or glob import of the macros (`use tracing::info as i; i!(to)`)
        if re.search(r"\b\w*span\s*!", code) or re.search(r"#\s*\[\s*(?:tracing\s*::\s*)?instrument\b", code):
            violation(f"{rel}: a tracing span or #[instrument]: their fields are logged and the adapter logs only the `class` word")
        if re.search(r"\buse\s+tracing\b[^;]*(?:\bas\b|\*)", code):
            violation(f"{rel}: a renamed or glob import of tracing hides the macro calls from the tracing rule (write `tracing::warn!(class = ..)`)")
        # (the QA of O4) the shape of the transport is the one place a build could quietly turn TLS off, and a `cfg` is how a build differs from
        # another: no conditional compilation but `#[cfg(test)]` (a debug-build plaintext path, an `any(..)` that is true on the builder), and
        # src/mailer.rs builds exactly TWO plain-capable transports (`builder_dangerous`: the extra-root path, which adds `.tls(Tls::Required)`,
        # and the loopback path) with exactly ONE `.tls(` call: a third one is a new mode, which a reviewer must see
        if re.search(r"\bcfg!\s*\(|#\s*\[\s*cfg_attr\b|#\s*!?\s*\[\s*cfg\s*\((?!\s*test\s*\))", code):
            violation(f"{rel}: conditional compilation other than #[cfg(test)]: a build that differs from the tested one (a debug-build plaintext path) is how TLS is turned off quietly")
        if os.path.relpath(path, crate_dir).replace(os.sep, "/") == "src/mailer.rs":
            # (VEZHA-36 O4b) the shape of the dialogue is the one place a build could quietly turn TLS off: ONE `connect_tokio1` whose TLS-parameters and local-address
            # arguments are the literal `None` (implicit TLS is not today's mode), ONE `.starttls(` inside `if let Mode::StartTls(..) = mode`, the plain mode
            # (`Mode::Plain`) built exactly once and only behind the loopback check, and `.auth(` always with lettre's default mechanisms
            shape_ok = True
            connects = list(re.finditer(r"\bconnect_tokio1\s*\(", code))
            if len(connects) != 1:
                shape_ok = False
            else:
                depth, i, args, cur = 1, connects[0].end(), [], ""
                while i < len(code) and depth:
                    ch = code[i]
                    depth += {"(": 1, ")": -1, "[": 1, "]": -1, "{": 1, "}": -1}.get(ch, 0)
                    if depth == 1 and ch == ",":
                        args.append(cur.strip())
                        cur = ""
                    elif depth:
                        cur += ch
                    i += 1
                if cur.strip():
                    args.append(cur.strip())
                if len(args) != 5 or args[3] != "None" or args[4] != "None":
                    shape_ok = False
            # (VEZHA-36 O4b QA) the STARTTLS call is the whole body of that `if let`, is AWAITED and its error is PROPAGATED (`.await?;`): a call whose error is swallowed
            # (`.await.ok()`, `let _ =`) or that is never polled (no `.await`) satisfied the older, shorter pattern and sends the credentials and the mail in clear
            if len(re.findall(r"\.\s*starttls\s*\(", code)) != 1 or not re.search(r"if\s+let\s+Mode::StartTls\s*\(\s*\w+\s*\)\s*=\s*mode\s*\{\s*\w+\s*\.\s*starttls\s*\([^;{}]*\)\s*\.\s*await\s*\?\s*;\s*\}", code):
                shape_ok = False
            if code.count("Mode::Plain") != 1 or not re.search(r"is_loopback_host\s*\([^)]*\)\s*\{\s*Ok\s*\(\s*Mode::Plain\s*\)", code):
                shape_ok = False
            for auth in re.finditer(r"\.\s*auth\s*\(", code):
                if not re.match(r"\s*DEFAULT_MECHANISMS\s*,", code[auth.end():]):
                    shape_ok = False
                # ... and the credentials' answer is propagated too (a swallowed login error sends the mail on an unauthenticated session)
                depth, i = 1, auth.end()
                while i < len(code) and depth:
                    depth += {"(": 1, ")": -1}.get(code[i], 0)
                    i += 1
                if not re.match(r"\s*\.\s*await\s*\?\s*;", code[i:]):
                    shape_ok = False
            # decision (a): the `accepted` flag is set the instant `send` has returned `Ok` (not before, not never), and the QUIT's grace is a few seconds
            if not re.search(r"\.\s*send\s*\(\s*envelope\s*,\s*bytes\s*\)\s*\.\s*await\s*\?\s*;\s*accepted\s*\.\s*store\s*\(\s*true\s*,", code):
                shape_ok = False
            grace = re.search(r"const\s+QUIT_GRACE\s*:\s*Duration\s*=\s*Duration::from_secs\s*\(\s*(\d+)\s*\)\s*;", code)
            if not grace or not 1 <= int(grace.group(1)) <= 5:
                shape_ok = False
            if not shape_ok:
                violation(f"{rel}: the transport shape changed: exactly one `connect_tokio1` with no TLS parameters and no local address (`None, None`), one `.starttls(` inside `if let Mode::StartTls(..) = mode`, `Mode::Plain` built once and only behind `is_loopback_host`, `.auth(` only with `DEFAULT_MECHANISMS`, the STARTTLS and AUTH calls awaited with their errors propagated (`.await?;`), `accepted` set right after `send(..).await?` and a QUIT grace of 1 to 5 seconds are the reviewed shape; a new mode of the relay is a decision (update this rule with the review)")
        # a `*_tests` / `tests` module declared without #[cfg(test)] would compile its (unscanned: they are exempt as test files) code into the crate
        for m in re.finditer(r"(#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*)?(?:pub(?:\([^)]*\))?\s+)?\bmod\s+(\w*_tests|tests)\s*;", code):
            if not m.group(1):
                violation(f"{rel}: the module {m.group(2)} is declared without #[cfg(test)]: it would be compiled into the crate and skip this scan as a test file")
    if in_src and not is_test_file:
        # every tracing call names no field but `class` (a word): the recipient, the sender, the subject, the body, the credentials and the text of
        # a relay are never logged. String literals are blanked first (the fixed message may say anything), then the identifiers read.
        for call in re.finditer(r"\b(?:tracing\s*::\s*)?(?:trace|debug|info|warn|error|event)\s*!\s*\(", code):
            depth, i = 1, call.end()
            while i < len(code) and depth:
                depth += {"(": 1, ")": -1}.get(code[i], 0)
                i += 1
            raw_args = code[call.end():i - 1]
            args = re.sub(r'"(?:\\.|[^"\\])*"', '""', raw_args)
            idents = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", args))
            # a variable captured inside the format string (`"{user}"`) is a field too
            for literal in re.findall(r'"((?:\\.|[^"\\])*)"', raw_args):
                idents |= set(re.findall(r"(?<!\{)\{([A-Za-z_][A-Za-z0-9_]*)", literal))
            extra = sorted(idents - {"class", "as_str"})
            if extra:
                violation(f"{rel}: a tracing call names {extra}: the adapter logs only the `class` word (never an address, a subject, a credential or a relay's text)")
    if in_src and re.search(r"derive\s*\([^)]*\bDebug\b[^)]*\)\s*\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?struct\s+SmtpSettings\b", code):
        violation(f"{rel}: SmtpSettings derives Debug: it holds the password (the Debug is written by hand and redacts it)")
# other crates: the loopback switch is for tests
for other in sorted(glob.glob(os.path.join(root, "rust-backend", "crates", "*"))):
    if os.path.abspath(other) == os.path.abspath(crate_dir) or not os.path.isdir(other):
        continue
    # (the QA of O4) a file counts as a TEST file for this rule when cargo builds it for tests only: a crate-level `tests/` / `benches/` /
    # `examples/` target, or a module of src/ that is declared ONLY under #[cfg(test)] (directly or through a declaring module that is itself so
    # declared), whatever its name. The name alone is no proof: `src/mail_tests.rs` declared without #[cfg(test)] is production code. (O4b: the
    # backend's test app builder, `characterization.rs`, is such a module, though its name says nothing.)
    src_files = {}
    for path in sorted(glob.glob(os.path.join(other, "src", "**", "*.rs"), recursive=True)):
        src_files[path] = "\n".join(code_lines(read_text(path)))
    decls = {}
    for declaring, text in src_files.items():
        for m in re.finditer(r"((?:#\s*\[[^\]]*\]\s*)*)(?:pub(?:\([^)]*\))?\s+)?\bmod\s+(\w+)\s*;", text):
            gate = bool(re.search(r"cfg\s*\(\s*test\s*\)", m.group(1))) and "path" not in m.group(1)
            decls.setdefault(m.group(2), []).append((declaring, gate))
    gated_memo = {}

    def gated(path):
        if path in gated_memo:
            return gated_memo[path]
        gated_memo[path] = False  # a cycle is not a proof
        base = os.path.basename(path)
        name = os.path.basename(os.path.dirname(path)) if base == "mod.rs" else base[:-3]
        found = decls.get(name, [])
        gated_memo[path] = bool(found) and all(gate or (declaring != path and gated(declaring)) for declaring, gate in found)
        return gated_memo[path]

    for path in sorted(glob.glob(os.path.join(other, "**", "*.rs"), recursive=True)):
        rel_in = os.path.relpath(path, other).replace(os.sep, "/")
        if "/target/" in path.replace(os.sep, "/") or rel_in.startswith("target/"):
            continue
        if re.match(r"(tests|benches|examples)/", rel_in) or (path in src_files and gated(path)):
            continue
        if LOOPBACK_SWITCH in "\n".join(code_lines(read_text(path))):
            violation(f"{os.path.relpath(path, root)} names {LOOPBACK_SWITCH}: the switch that turns TLS off is for test code (a crate-level `tests/` file, or a module declared only under #[cfg(test)]); production wiring uses SmtpSettings::new (STARTTLS required)")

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
    violation(f"Cargo.lock has {len(by_name[CLIENT])} packages named '{CLIENT}' ({versions}): the adapter and the backend link ONE mail client")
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
            violation(f"Cargo.lock: the workspace package '{p['name']}' depends on '{CLIENT}': only {ME} may (the mail client)")
        if dname == ME and p["name"] not in ADAPTER_USERS:
            violation(f"Cargo.lock: the workspace package '{p['name']}' depends on '{ME}': only vezha-backend may")

if status == 0:
    deps = ", ".join(sorted(seen))
    print(f"check-adapter-smtp-deps: OK: {ME} depends on: {deps} (lettre at the workspace entry's closed feature set: rustls + ring, no native-tls); no TLS switch-off in the source; no banned crate in the lock; no other crate names the client or the adapter but the backend")
sys.exit(status)
PY
fi

# --cargo-tree
command -v cargo >/dev/null 2>&1 || { echo "check-adapter-smtp-deps: cargo is not on PATH" >&2; exit 2; }
status=0
violation() {
  echo "check-adapter-smtp-deps FAIL: $*" >&2
  status=1
}
allowed=" async-trait lettre tokio tracing vezha-application vezha-domain rcgen rustls tokio-rustls "
banned="chrono aws-lc-rs aws-lc-sys openssl openssl-sys native-tls boring diesel diesel-async sqlx sea-orm tokio-postgres redis async-nats reqwest axum tonic jsonwebtoken"
tree() { (cd "$root/rust-backend" && cargo tree --locked --target all "$@"); }
direct=$(tree -p vezha-adapter-smtp -e normal,build,dev --prefix none --depth 1 | awk 'NR > 1 { print $1 }' | sort -u)
for name in $direct; do
  case "$allowed" in *" $name "*) ;; *) violation "cargo tree: vezha-adapter-smtp depends directly on '$name' (allowed:$allowed)" ;; esac
done
all=$(tree -p vezha-adapter-smtp -e normal,build,dev --prefix none | awk '{ print $1 }' | sort -u)
for name in $banned; do
  if printf '%s\n' "$all" | grep -qx "$name"; then violation "cargo tree: '$name' is in the graph of vezha-adapter-smtp"; fi
done
features_of() { # features_of <package>: the features cargo resolves for lettre when <package> is built alone
  tree -p "$1" -e features --prefix none | awk '$1 == "lettre" && $2 == "feature" { f = $3; gsub(/"/, "", f); print f }' | sort -u | tr '\n' ' '
}
mine=$(features_of vezha-adapter-smtp)
theirs=$(features_of vezha-backend)
[ -n "$mine" ] || violation "cargo tree: no resolved feature of lettre for the adapter (the reader is broken, not the crate)"
[ "$mine" = "$theirs" ] || violation "cargo tree: lettre resolves [${mine% }] for the adapter and [${theirs% }] for the backend: the sets must be equal"
for forbidden in native-tls boring-tls tracing pool hostname dkim file-transport sendmail-transport async-std1 aws-lc-rs rustls-native-certs; do
  case " $mine " in *" $forbidden "*) violation "cargo tree: lettre resolves the feature '$forbidden' for the adapter" ;; esac
done
if [ "$status" -eq 0 ]; then
  echo "check-adapter-smtp-deps: OK (cargo tree): direct: $(printf '%s ' $direct); lettre resolves the same features for the adapter and the backend ([${mine% }]) and none of the forbidden ones; none of the banned crates is in the graph of the adapter"
fi
exit "$status"
