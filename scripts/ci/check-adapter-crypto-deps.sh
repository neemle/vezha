#!/usr/bin/env bash
# The dependency and safety rule of the secret cipher crate (VEZHA-208 S7b-2; rulebook 201, 201.1, 804.1, 810.1; layer `adapters` of ci/arch/architecture.toml).
#
#   check-adapter-crypto-deps.sh [--cargo-tree]
#
# rust-backend/crates/vezha-adapter-crypto implements the SecretCipher port of vezha-application with AES-256-GCM and HKDF-SHA-256 from `ring`: the ONE crate of the
# workspace that does application-layer cryptography (rulebook 810.1). The arch gate's `[[forbid]]` keeps the cryptographic library out of the domain, application
# and backend layers; it cannot say "adapters except this one", so this script is the closed list for the other crates, AND it pins the SHAPE of the cryptography
# (the primitive, the nonce source, the key handling) so that a loosened rule is a red CI job and not a review comment. Every cipher change of the profile in
# rust-backend/TESTING.md (`## VEZHA-208 S7b-2`) is a change of this script too, on purpose.
#
# Default mode (static; no cargo; Python 3.11+ for tomllib; check-ci-guards.sh runs it in every Rust job):
#   1. every entry of EVERY dependency table of the manifest (normal, build, dev, the same under `[target.<cfg>.*]`, the underscore spellings, a multi-line or dotted entry: the
#      manifest is parsed, not grepped) is on the allowed list: normal `base64 ring vezha-application zeroize`, dev `vezha-application` (feature `test-support`), build none.
#      A renamed package, a git / registry / foreign path source, an `optional` entry, a version of its own instead of `{ workspace = true }` (except the sibling
#      crate) and any feature asked in the member entry (but `test-support` on the dev edge of the application) are refused. The names that must never appear are listed
#      with the reason (a second crypto library, a second random source, a runtime, logging, serialisation, the other adapters, the backend);
#   2. FEATURES of `ring`: the workspace entry is EXACTLY `{ version = "0.17", default-features = false, features = ["alloc"] }` (the defaults would add
#      `dev_urandom_fallback`, a silent fallback of the key and nonce source to /dev/urandom); `zeroize` carries no feature (`derive` would bring a proc-macro crate);
#   3. `[features]` of the crate: none; no build script; NO `[patch]` / `[replace]` in the workspace manifest, no `[source]` / `[patch]` / `[replace]` / `[registries]`
#      table in ANY `.cargo/config(.toml)` cargo can read from where it runs; the library root is src/lib.rs, no bin target, no proc-macro;
#   4. who may name what: no other workspace crate names `ring` (or another cryptographic library of the list) in any table; only `vezha-backend` may name
#      `vezha-adapter-crypto` (an adapter never depends on another adapter, the application and the domain never on an adapter);
#   5. the SOURCE of the crate (`src/`, `tests/`, every `.rs` file), outside comment lines:
#      * no `unsafe` and `#![forbid(unsafe_code)]` in src/lib.rs; no environment, file, process, socket or clock access (the composition root passes the key text in; time is
#        no source of entropy); no `println!` / `eprintln!` / `dbg!` and NO logging at all (`tracing`, `log`): a key, a plaintext, an envelope or a context must have no way
#        into a log line from here;
#      * the primitive: `AES_256_GCM` is the only AEAD named (no `CHACHA20_POLY1305`, no `AES_128_GCM`), `ring::aead` / `ring::hkdf` only in src/aead.rs, `ring::rand`
#        only in src/cipher.rs, `UnboundKey` / `LessSafeKey` / `Nonce` only in src/aead.rs; the nonce is the caller's argument of the primitive and comes from the one
#        `NonceSource` of src/cipher.rs, whose production implementation is `SystemRandom` (named once in the non-test source): no other source of random bytes
#        (`rand`, `getrandom`, `/dev/urandom`, a counter, a clock); the lengths are pinned (key 32, nonce 12, tag 16);
#      * the envelope: the version `vz1` and the additional data `vz1|<key id>|<context>` are built in src/envelope.rs from the version, the key id and the context,
#        and src/cipher.rs passes `aad(..)` to BOTH `seal` and `open`; an envelope longer than MAX_SEALED_BYTES is refused before it is parsed;
#      * the key material: `DataKey`, `KeyRing`, `Entry` and `AesGcmCipher` derive no `Debug`, `Clone`, `Copy`, `Serialize` or `PartialEq` (a key is never printed, copied
#        or compared by a derive); `Zeroizing` is used in src/aead.rs and src/keys.rs; the HKDF salt and info of the data key are the profile's text and the master key is
#        never used as the data key (`DataKey::new` is called with the derived buffer only);
#      * the test seam stays a seam: `NonceSource` and `with_nonces` are `pub(crate)`, never `pub`;
#   6. Cargo.lock: the entry of vezha-adapter-crypto lists only allowed dependencies; no package of the lock is a banned C or forbidden crate (chrono, aws-lc-rs / aws-lc-sys,
#      openssl, openssl-sys, native-tls, boring, and the other AEAD libraries); exactly ONE `ring` package; no other WORKSPACE package depends on `ring` or on this crate but
#      the backend (this crate only); every package of the lock comes from the crates.io registry.
#   Not a skip: a manifest named vezha-adapter-crypto in another directory of rust-backend/crates is a failure (a moved crate would escape the guard); the "no adapter crate"
#   skip is for the partial copies of the other self-tests only. scripts/ci/test-adapter-crypto-deps.sh is the self-test (planted evasions on a copy).
# --cargo-tree (needs cargo and the locked graph; for a local proof): the DIRECT dependencies of the crate are the allowed ones; no banned crate is anywhere in its graph;
#   and the features cargo RESOLVES for `ring` when the crate is built alone are exactly `alloc` (nothing the workspace entry did not ask for).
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

root=${CRYPTO_ADAPTER_DEPS_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
manifest="$root/rust-backend/crates/vezha-adapter-crypto/Cargo.toml"
lock="$root/rust-backend/Cargo.lock"

if [ ! -f "$manifest" ]; then
  for other in "$root"/rust-backend/crates/*/Cargo.toml; do
    [ -f "$other" ] || continue
    if grep -Eq "^[[:space:]]*name[[:space:]]*=[[:space:]]*[\"']vezha-adapter-crypto[\"']" "$other"; then
      echo "check-adapter-crypto-deps FAIL: ${other#"$root"/} is the package vezha-adapter-crypto but the adapter is expected in rust-backend/crates/vezha-adapter-crypto (the guard reads the manifest by its path: a moved crate would escape it)" >&2
      exit 1
    fi
  done
  echo "check-adapter-crypto-deps: SKIPPED (no rust-backend/crates/vezha-adapter-crypto in this tree)"
  exit 0
fi
[ -f "$lock" ] || { echo "check-adapter-crypto-deps: $lock is missing" >&2; exit 2; }

if [ "$mode" = static ]; then
  command -v python3 >/dev/null 2>&1 || { echo "check-adapter-crypto-deps: python3 (3.11+) is not on PATH" >&2; exit 2; }
  exec python3 -I - "$root" <<'PY'
import glob
import os
import re
import sys

try:
    import tomllib
except ImportError:  # pragma: no cover
    print("check-adapter-crypto-deps: Python 3.11+ (tomllib) is required", file=sys.stderr)
    sys.exit(2)

root = sys.argv[1]
crate_dir = os.path.join(root, "rust-backend", "crates", "vezha-adapter-crypto")
manifest_path = os.path.join(crate_dir, "Cargo.toml")
ws_path = os.path.join(root, "rust-backend", "Cargo.toml")
lock_path = os.path.join(root, "rust-backend", "Cargo.lock")

ME = "vezha-adapter-crypto"
NORMAL = {"base64", "ring", "vezha-application", "zeroize"}
DEV_EXTRA = set()
SIBLING_PATHS = {"vezha-application": "../vezha-application"}
LOCAL_FEATURES = {("dev", "vezha-application"): {"test-support"}}
ADAPTER_USERS = {"vezha-backend"}
CRYPTO = "ring"
RING_ENTRY = {"version": "0.17", "default-features": False, "features": ["alloc"]}
CRYPTO_LIBS = {"ring", "aes-gcm", "aes", "aead", "chacha20poly1305", "chacha20", "poly1305", "hkdf", "orion", "sodiumoxide", "libsodium-sys", "openssl", "openssl-sys",
               "boring", "boring-sys", "aws-lc-rs", "aws-lc-sys", "rust-crypto", "ring-compat", "cocoon", "magic-crypt", "sequoia-openpgp", "age", "rage"}
BANNED = {
    "chrono": "banned on the lock (ci/baselines/banned-crates.txt)",
    "aws-lc-rs": "a C build in the musl image: the crypto provider is ring",
    "aws-lc-sys": "a C build in the musl image: the crypto provider is ring",
    "openssl": "a C dependency; the backend has no OpenSSL",
    "openssl-sys": "a C dependency; the backend has no OpenSSL",
    "native-tls": "a C dependency",
    "boring": "a C dependency",
    "boring-sys": "a C dependency",
    "aes-gcm": "one cryptographic library: ring (a second AEAD crate is a second thing to audit and to keep in step)",
    "aes": "one cryptographic library: ring",
    "aead": "one cryptographic library: ring",
    "chacha20poly1305": "one cryptographic library: ring",
    "hkdf": "the key derivation is ring::hkdf",
    "sha2": "the hash inside the key derivation is ring's",
    "hmac": "no MAC of its own: the AEAD authenticates",
    "rand": "the one random source of the cipher is ring::rand::SystemRandom",
    "rand-core": "the one random source of the cipher is ring::rand::SystemRandom",
    "getrandom": "the one random source of the cipher is ring::rand::SystemRandom",
    "fastrand": "the one random source of the cipher is ring::rand::SystemRandom",
    "uuid": "no ids are made here",
    "tokio": "the cipher is synchronous: no runtime, no timer",
    "async-trait": "the port is synchronous",
    "tracing": "the crate has no logging at all: a key, a plaintext or a context must have no way into a log line from here",
    "log": "the crate has no logging at all",
    "serde": "no serialisation of anything here (a derive on a key type would print or store it)",
    "serde-json": "no serialisation of anything here",
    "anyhow": "the errors are the port's fixed SecretError and the ring's KeyConfigError",
    "thiserror": "the errors are the port's fixed SecretError and the ring's KeyConfigError",
    "hex": "the encodings are base64",
    "subtle": "the comparisons of tags are ring's",
    "secrecy": "the wiping is zeroize",
    "diesel": "the ORM is the Postgres adapter's alone",
    "sqlx": "the ORM decision is diesel (VEZHA-35)",
    "reqwest": "no network here",
    "axum": "an adapter implements an outbound port; it must not depend on the inbound frameworks",
    "tonic": "an adapter implements an outbound port; it must not depend on the inbound frameworks",
    "vezha-domain": "the cipher needs only the port of the application",
    "vezha-backend": "an adapter never depends on the backend",
    "vezha-adapter-postgres": "an adapter never depends on another adapter",
    "vezha-adapter-nats": "an adapter never depends on another adapter",
    "vezha-adapter-redis": "an adapter never depends on another adapter",
    "vezha-adapter-keycloak": "an adapter never depends on another adapter",
    "vezha-adapter-smtp": "an adapter never depends on another adapter",
    "vezha-adapter-notify-http": "an adapter never depends on another adapter",
    "mock-agent": "a test double of the agent is not an adapter dependency",
}
LOCK_BANNED = {"chrono", "aws-lc-rs", "aws-lc-sys", "openssl", "openssl-sys", "native-tls", "boring", "boring-sys", "aes-gcm", "chacha20poly1305", "aead"}
# what the source of the crate may not say (outside comment lines), with the reason
SOURCE_BANNED = [
    ("CHACHA20_POLY1305", "AES-256-GCM is the only AEAD of the profile"),
    ("AES_128_GCM", "AES-256-GCM is the only AEAD of the profile"),
    ("AES_128", "AES-256-GCM is the only AEAD of the profile"),
    ("/dev/urandom", "the random source is ring::rand::SystemRandom"),
    ("/dev/random", "the random source is ring::rand::SystemRandom"),
    ("getrandom", "the random source is ring::rand::SystemRandom"),
    ("SystemTime", "a clock is no source of entropy and the cipher has no use for time"),
    ("Instant", "a clock is no source of entropy and the cipher has no use for time"),
    ("std::time", "a clock is no source of entropy and the cipher has no use for time"),
    ("std::env", "the cipher reads no environment (the composition root passes the key text in)"),
    ("env::var", "the cipher reads no environment (the composition root passes the key text in)"),
    ("std::fs", "the cipher reads no file (the composition root passes the key text in)"),
    ("std::process", "the cipher runs no process"),
    ("std::net", "the cipher opens no socket"),
    ("println!", "the crate prints nothing"),
    ("eprintln!", "the crate prints nothing"),
    ("print!", "the crate prints nothing"),
    ("eprint!", "the crate prints nothing"),
    ("dbg!", "the crate prints nothing"),
    ("tracing::", "the crate has no logging at all"),
    ("log::", "the crate has no logging at all"),
    ("transmute", "no reinterpretation of key bytes"),
    ("mem::forget", "a key buffer must drop (and be wiped), not be forgotten"),
    ("ManuallyDrop", "a key buffer must drop (and be wiped)"),
    ("Box::leak", "a key buffer must drop (and be wiped)"),
    ("from_utf8_unchecked", "no unchecked text from decrypted bytes"),
]
TEST_PATH = re.compile(r"(^|/)(tests\.rs|[^/]*_tests\.rs|tests|[^/]*_tests)(/|$)")
KEY_TYPES = ("DataKey", "KeyRing", "Entry", "AesGcmCipher")

status = 0


def violation(msg):
    global status
    print("check-adapter-crypto-deps FAIL: " + msg, file=sys.stderr)
    status = 1


def load(path):
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        print(f"check-adapter-crypto-deps: cannot read {path}: {e}", file=sys.stderr)
        sys.exit(2)


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError as e:
        print(f"check-adapter-crypto-deps: cannot read {path}: {e}", file=sys.stderr)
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
    optional = bool(local.get("optional"))
    keys = {k for k in ("git", "registry", "registry-index") if k in local or k in ws}
    path = local.get("path") or ws.get("path")
    renamed = local.get("package") is not None or ws.get("package") is not None
    says_default = "default-features" in local or "default_features" in local
    return package, member_features, optional, keys, path, renamed, inherited, says_default


def code_lines(text):
    return [line for line in text.splitlines() if not line.lstrip().startswith("//")]


def source_files(base):
    for pattern in ("src/**/*.rs", "tests/**/*.rs", "benches/**/*.rs", "examples/**/*.rs"):
        yield from sorted(glob.glob(os.path.join(base, pattern), recursive=True))


manifest = load(manifest_path)
ws_doc = load(ws_path) if os.path.isfile(ws_path) else {}
ws_deps = (ws_doc.get("workspace") or {}).get("dependencies") or {}

# 1. the dependency entries of the crate
seen = set()
found_any = False
for kind, table in dep_tables(manifest):
    for name, spec in table.items():
        found_any = True
        package, member_features, optional, keys, path, renamed, inherited, says_default = effective(name, spec, ws_deps)
        if renamed:
            violation(f"{name}: a dependency that renames its package ('{package}'): the real name would be hidden from this check")
        real = norm(package)
        seen.add(real)
        if real in BANNED:
            violation(f"{ME} depends on '{real}' in [{kind}-dependencies]: {BANNED[real]}")
            continue
        allowed = set() if kind == "build" else (NORMAL if kind == "normal" else NORMAL | DEV_EXTRA | {"vezha-application"})
        if real not in allowed:
            violation(f"{ME} depends on '{real}' in [{kind}-dependencies] (allowed there: {' '.join(sorted(allowed)) or 'nothing'})")
        if keys:
            violation(f"{real}: a {'/'.join(sorted(keys))} source: only the registry and the sibling crate are allowed")
        if path is not None and SIBLING_PATHS.get(real) != path:
            violation(f"{real}: path = '{path}': only the sibling crate vezha-application (../<name>) may be a path dependency")
        if optional:
            violation(f"{real}: optional = true: a feature-gated dependency is not allowed")
        if real not in SIBLING_PATHS and not inherited:
            violation(f"{real}: the entry must be `{{ workspace = true }}`: the version and the source come from [workspace.dependencies], the backend's")
        if real not in SIBLING_PATHS and says_default:
            violation(f"{real}: a `default-features` key in the member entry: the feature set is the workspace entry's")
        extra = sorted(member_features - LOCAL_FEATURES.get((kind, real), set()))
        if extra:
            violation(f"{real}: the feature(s) {extra} are not allowed for it in [{kind}-dependencies]")
if not found_any:
    violation(f"no dependency found in {manifest_path}: the manifest reader is broken, not the crate")
for needed in ("ring", "zeroize", "vezha-application"):
    if needed not in seen:
        violation(f"{ME} does not depend on '{needed}': the crate is the cipher over ring, with its keys wiped, behind the application's port")

# 2. the workspace entries
for name, w in ws_deps.items():
    pkg = norm(w.get("package", name)) if isinstance(w, dict) else norm(name)
    if isinstance(w, dict) and "package" in w and norm(name) != pkg and (pkg in CRYPTO_LIBS or pkg in BANNED):
        violation(f"[workspace.dependencies] {name} is a rename of '{pkg}': the real name would be hidden")
    if pkg == CRYPTO:
        if not isinstance(w, dict):
            violation(f"[workspace.dependencies] {name} is a bare version: ring must say its features (the defaults add dev_urandom_fallback)")
            continue
        got = {"version": w.get("version"), "default-features": w.get("default-features", w.get("default_features", True)), "features": sorted(w.get("features") or [])}
        want = {"version": RING_ENTRY["version"], "default-features": False, "features": sorted(RING_ENTRY["features"])}
        if got != want or set(w) - {"version", "default-features", "default_features", "features"}:
            violation(f"[workspace.dependencies] {name} is {w}: it must be exactly {{ version = \"0.17\", default-features = false, features = [\"alloc\"] }} (the defaults add `dev_urandom_fallback`, a silent fallback of the key and nonce source to /dev/urandom)")
    if pkg == "zeroize" and isinstance(w, dict) and (w.get("features") or []):
        violation(f"[workspace.dependencies] {name} asks for the features {w.get('features')}: zeroize carries none here (`derive` would bring a proc-macro crate)")

# 3. [features], build script, patch, source replacement, targets
for fname in (manifest.get("features") or {}):
    violation(f"the [features] table of {ME} has '{fname}': the crate has no features (a feature that weakens the cipher would switch it on in the production build)")
if (manifest.get("package") or {}).get("build") not in (None, False):
    violation("the manifest has a `build` key: the crate has no build script")
if os.path.exists(os.path.join(crate_dir, "build.rs")):
    violation("the crate has a build.rs: it would run code at build time")
for table_name in ("patch", "replace"):
    if ws_doc.get(table_name):
        violation(f"[{table_name}] in rust-backend/Cargo.toml: no patch or replacement of any crate is allowed (the cryptographic library is the registry's, unmodified)")
cfg_dirs = [os.path.join(root, ".cargo"), os.path.join(root, "rust-backend", ".cargo")]
cfg_dirs += sorted(glob.glob(os.path.join(root, "rust-backend", "crates", "*", ".cargo")))
for cfg_dir in cfg_dirs:
    for cfg_name in ("config.toml", "config"):
        cfg_path = os.path.join(cfg_dir, cfg_name)
        if os.path.isfile(cfg_path):
            cfg = load(cfg_path)
            for key in ("source", "patch", "replace", "registries", "registry"):
                if key in cfg:
                    violation(f"{os.path.relpath(cfg_path, root)} has a [{key}] table: a source replacement or patch would change where the cryptographic library comes from")
lib_table = manifest.get("lib") or {}
if lib_table.get("path") not in (None, "src/lib.rs"):
    violation(f"[lib] path = '{lib_table.get('path')}': the library root is src/lib.rs")
if manifest.get("bin"):
    violation("[[bin]] targets: the crate is a library")
if lib_table.get("proc-macro") or lib_table.get("proc_macro"):
    violation("[lib] proc-macro = true: the crate is an ordinary library")
for target_kind, target_dir in (("test", "tests"), ("bench", "benches"), ("example", "examples")):
    for target in manifest.get(target_kind) or []:
        target_path = str((target or {}).get("path") or "").replace("\\", "/")
        if target_path and not target_path.startswith(target_dir + "/"):
            violation(f"[[{target_kind}]] path = '{target_path}': a {target_kind} target lives in {target_dir}/ (the source scan reads that directory only)")

# 4. who may name the cryptographic libraries, who may name the crate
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
                if candidate in CRYPTO_LIBS:
                    violation(f"{label} names the cryptographic library '{candidate}' in [{kind}-dependencies]: application-layer cryptography is the crate {ME}'s alone (the TLS stacks bring ring by themselves)")
                if candidate == ME and crate_name not in ADAPTER_USERS:
                    violation(f"{label} names '{candidate}' in [{kind}-dependencies]: only vezha-backend may depend on the cipher crate (an adapter never depends on another adapter)")

# 5. the source of the crate
rel_of = lambda p: os.path.relpath(p, crate_dir).replace(os.sep, "/")
src_code = {}
for path in source_files(crate_dir):
    src_code[path] = "\n".join(code_lines(read_text(path)))


def non_test(path):
    inner = rel_of(path)
    return inner.startswith("src/") and not TEST_PATH.search(inner)


def prod_code(inner):
    for path, code in src_code.items():
        if rel_of(path) == inner:
            return code
    return ""


lib_code = prod_code("src/lib.rs")
if not lib_code:
    violation("src/lib.rs is missing: the library root")
elif not re.search(r"#\s*!\s*\[\s*forbid\s*\(\s*unsafe_code\s*\)\s*\]", lib_code):
    violation("src/lib.rs does not say #![forbid(unsafe_code)]: the crate has no unsafe code")

for path, code in src_code.items():
    rel = os.path.relpath(path, root)
    inner = rel_of(path)
    is_test_file = bool(TEST_PATH.search(inner))
    if re.search(r"\bunsafe\b", code):
        violation(f"{rel} says 'unsafe': the crate has no unsafe code")
    if is_test_file:
        # tests may read the clock and the random source of the system, never print a key: the printing rules below still hold
        for needle in ("println!", "eprintln!", "dbg!"):
            if needle in code and inner.startswith("src/"):
                violation(f"{rel} says '{needle}': a test that prints can print a key or a secret")
        continue
    for needle, why in SOURCE_BANNED:
        if needle in code:
            violation(f"{rel} says '{needle}': {why}")
    if re.search(r"#\s*\[\s*path\s*=", code) or re.search(r"\binclude(?:_str|_bytes)?\s*!", code):
        violation(f"{rel} has a `#[path = ..]` module or an `include!`: the code it brings in is outside the files this scan reads")
    if re.search(r"\bcfg!\s*\(|#\s*\[\s*cfg_attr\b|#\s*!?\s*\[\s*cfg\s*\((?!\s*test\s*\))", code):
        violation(f"{rel}: conditional compilation other than #[cfg(test)]: a build that differs from the tested one is how the cipher is weakened quietly")
    for m in re.finditer(r"(#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*)?(?:pub(?:\([^)]*\))?\s+)?\bmod\s+(\w*_tests|tests)\s*(;|\{)", code):
        if not m.group(1):
            violation(f"{rel}: the module {m.group(2)} is declared without #[cfg(test)]: it would be compiled into the crate and skip this scan as a test file")
    if re.search(r"\buse\s+(?:::)?(?:std|core|ring)\s*::\s*(?:\*|\{[^}]*\*[^}]*\})", code) or re.search(r"\buse\s+(?:::)?(?:std|core|ring)\s*::[^;]*::\s*\*\s*;", code):
        violation(f"{rel}: a glob import of std / ring hides the names the rules of this check look for (name what is used)")
    if re.search(r"\bring\s*::[^;]*\bas\s+\w+", code):
        violation(f"{rel}: a `use ring::.. as ..` alias hides the cryptographic names from the rules of this check (write the name as it is)")
    # the type names of key material
    for type_name in KEY_TYPES:
        for m in re.finditer(r"((?:#\s*\[[^\]]*\]\s*)*)(?:pub(?:\([^)]*\))?\s+)?struct\s+" + type_name + r"\b", code):
            derives = " ".join(re.findall(r"derive\s*\(([^)]*)\)", m.group(1)))
            bad = sorted(set(re.findall(r"\b(Debug|Clone|Copy|Serialize|Deserialize|PartialEq|Eq|Hash|Default)\b", derives)))
            if bad:
                violation(f"{rel}: {type_name} derives {bad}: key material is never printed, copied, compared or serialised by a derive (the Debug of the ring and the cipher is written by hand and prints key ids only)")
    # the test seam stays a seam
    if re.search(r"\bpub\s+trait\s+NonceSource\b|\bpub\s+fn\s+with_nonces\b|\bpub\s+(?:\([^)]*\)\s*)?fn\s+with_nonce_source\b|\bpub\s+fn\s+with_seal_limit\b", code):
        violation(f"{rel}: NonceSource / with_nonces / with_seal_limit is `pub`: the seams that replace the random source and the usage limit are crate-private (a caller that supplies its own nonces is the way nonces repeat)")

# the primitives: where each may be named
ring_names = {
    "aead": (r"\bring\s*::\s*aead\b|\buse\s+ring\s*::\s*\{[^}]*\baead\b", {"src/aead.rs"}, "ring::aead"),
    "hkdf": (r"\bring\s*::\s*hkdf\b|\buse\s+ring\s*::\s*\{[^}]*\bhkdf\b", {"src/aead.rs"}, "ring::hkdf"),
    "rand": (r"\bring\s*::\s*rand\b|\buse\s+ring\s*::\s*\{[^}]*\brand\b", {"src/cipher.rs"}, "ring::rand"),
}
for key, (pattern, allowed_files, label) in ring_names.items():
    for path, code in src_code.items():
        if non_test(path) and re.search(pattern, code) and rel_of(path) not in allowed_files:
            violation(f"{os.path.relpath(path, root)} names {label}: it belongs to {' and '.join(sorted(allowed_files))} alone")
for path, code in src_code.items():
    if non_test(path) and rel_of(path) != "src/aead.rs" and re.search(r"\b(?:UnboundKey|LessSafeKey|SealingKey|OpeningKey|Nonce|NonceSequence)\b", code):
        violation(f"{os.path.relpath(path, root)} names a ring AEAD key or nonce type: the primitive is src/aead.rs's alone (everything else goes through `DataKey`)")
aead_code = prod_code("src/aead.rs")
cipher_code = prod_code("src/cipher.rs")
envelope_code = prod_code("src/envelope.rs")
keys_code = prod_code("src/keys.rs")
for inner, code in (("src/aead.rs", aead_code), ("src/cipher.rs", cipher_code), ("src/envelope.rs", envelope_code), ("src/keys.rs", keys_code)):
    if not code:
        violation(f"{inner} is missing: the crate has the primitive (aead.rs), the cipher (cipher.rs), the envelope (envelope.rs) and the key ring (keys.rs)")
if aead_code:
    if len(re.findall(r"\bAES_256_GCM\b", aead_code)) != 2 or not re.search(r"UnboundKey\s*::\s*new\s*\(\s*&AES_256_GCM\s*,", aead_code):
        violation("src/aead.rs must name AES_256_GCM exactly twice (the import and `UnboundKey::new(&AES_256_GCM, ..)`): the one AEAD of the profile")
    for pattern, why in (
        (r"pub\(crate\)\s+const\s+KEY_LEN\s*:\s*usize\s*=\s*32\s*;", "KEY_LEN = 32 (AES-256)"),
        (r"pub\(crate\)\s+const\s+TAG_BYTES\s*:\s*usize\s*=\s*16\s*;", "TAG_BYTES = 16 (the full 128-bit tag)"),
        (r"pub\(crate\)\s+const\s+NONCE_BYTES\s*:\s*usize\s*=\s*NONCE_LEN\s*;", "NONCE_BYTES = ring's NONCE_LEN (96 bits)"),
        (r"Nonce\s*::\s*assume_unique_for_key\s*\(\s*nonce\s*\)", "the nonce is the caller's argument (`Nonce::assume_unique_for_key(nonce)`), never made in the primitive"),
        (r"\bZeroizing\b", "Zeroizing buffers for the plaintext"),
        (r"hkdf\s*::\s*HKDF_SHA256", "HKDF-SHA-256"),
        (r"if\s+bytes\s*\.\s*len\s*\(\s*\)\s*!=\s*KEY_LEN\s*\{\s*return\s+None", "the key length check of DataKey::new"),
    ):
        if not re.search(pattern, aead_code):
            violation(f"src/aead.rs does not say {why}")
    if len(re.findall(r"\bNonce\s*::\s*assume_unique_for_key\b", aead_code)) != 2:
        violation("src/aead.rs: `Nonce::assume_unique_for_key` is named exactly twice (seal and open), both with the caller's nonce")
if cipher_code:
    if len(re.findall(r"\bSystemRandom\b", cipher_code)) != 3 or not re.search(r"struct\s+SystemNonces\s*\(\s*SystemRandom\s*\)", cipher_code):
        violation("src/cipher.rs must name SystemRandom exactly three times (the import, the production NonceSource `struct SystemNonces(SystemRandom)` and its construction): the one random source of the cipher")
    for pattern, why in (
        (r"trait\s+NonceSource\b", "the NonceSource seam"),
        (r"self\s*\.\s*nonces\s*\.\s*fill\s*\(\s*&mut\s+nonce\s*\)", "a fresh nonce from the source for EVERY seal"),
        (r"if\s+!\s*self\s*\.\s*nonces\s*\.\s*fill\s*\(\s*&mut\s+nonce\s*\)\s*\{\s*return\s+Err\s*\(\s*SecretError::Failed\s*\)", "a failing random source is a failed seal (fail closed)"),
        (r"\.seal\s*\(\s*nonce\s*,\s*&aad\s*\(\s*&primary\.id\s*,\s*context\s*\)", "the context and the key id in the additional data of every seal"),
        (r"\.open\s*\(\s*parsed\.nonce\s*,\s*&aad\s*\(\s*parsed\.key_id\s*,\s*context\s*\)", "the context and the key id in the additional data of every open"),
        (r"sealed\s*\.\s*len\s*\(\s*\)\s*>\s*MAX_SEALED_BYTES", "the size check of an envelope before it is parsed"),
        (r"plaintext\s*\.\s*len\s*\(\s*\)\s*>\s*MAX_SECRET_BYTES", "the size check of a secret"),
        (r"pub\s+const\s+SEALS_PER_KEY_PER_PROCESS\s*:\s*u64\s*=\s*1\s*<<\s*22\s*;", "the recorded usage limit SEALS_PER_KEY_PER_PROCESS = 2^22"),
        (r"if\s+self\s*\.\s*sealed\s*\.\s*load\s*\(\s*Ordering::Relaxed\s*\)\s*>=\s*self\s*\.\s*seal_limit\s*\{\s*return\s+Err\s*\(\s*SecretError::Failed\s*\)", "the refusal to seal past the usage limit"),
        (r"self\s*\.\s*keys\s*\.\s*primary\s*\(\s*\)", "the seal under the PRIMARY key"),
        (r"self\s*\.\s*keys\s*\.\s*get\s*\(\s*parsed\.key_id\s*\)", "the open under the key the envelope names"),
    ):
        if not re.search(pattern, cipher_code):
            violation(f"src/cipher.rs does not say {why}")
if envelope_code:
    for pattern, why in (
        (r'const\s+VERSION\s*:\s*&str\s*=\s*"vz1"\s*;', 'the version word "vz1"'),
        (r'format!\s*\(\s*"\{VERSION\}\|\{key_id\}\|\{context\}"\s*\)', "the additional data `vz1|<key id>|<context>`"),
        (r"URL_SAFE_NO_PAD", "the strict URL-safe base64 without padding"),
        (r"NONCE_BYTES\s*\+\s*TAG_BYTES", "the minimum length of a body (a nonce and a tag)"),
    ):
        if not re.search(pattern, envelope_code):
            violation(f"src/envelope.rs does not say {why}")
if keys_code:
    for pattern, why in (
        (r"hkdf_sha256\s*\(\s*&master\s*,\s*HKDF_SALT\s*,\s*&hkdf_info\s*\(\s*id\s*\)\s*,\s*&mut\s+\*derived\s*\)", "the data key derived from the master with HKDF (salt, info with the key id)"),
        (r"DataKey\s*::\s*new\s*\(\s*&\*derived\s*\)", "the data key made of the DERIVED bytes (the master is never the data key)"),
        (r"\bZeroizing\b", "Zeroizing buffers for the key material"),
        (r"MIN_DISTINCT_BYTES", "the weak-key check"),
        (r"DuplicateKey", "the duplicate-key check"),
    ):
        if not re.search(pattern, keys_code):
            violation(f"src/keys.rs does not say {why}")
    if len(re.findall(r"DataKey\s*::\s*new\s*\(", keys_code)) != 1:
        violation("src/keys.rs calls DataKey::new more than once: the one place a key is made is the derivation from the master")
    if re.search(r'const\s+HKDF_SALT\s*:\s*&\[u8\]\s*=\s*b"vezha/secret-cipher/v1/salt"\s*;', keys_code) is None:
        violation('src/keys.rs: HKDF_SALT is not b"vezha/secret-cipher/v1/salt" (the profile\'s text)')
    if re.search(r'format!\s*\(\s*"vezha/secret-cipher/v1/aes-256-gcm/\{key_id\}"\s*\)', keys_code) is None:
        violation("src/keys.rs: the HKDF info is not `vezha/secret-cipher/v1/aes-256-gcm/<key id>` (the profile's text)")

# 6. the lock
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
if len(by_name.get(CRYPTO, [])) != 1:
    versions = ", ".join(sorted(p.get("version", "?") for p in by_name.get(CRYPTO, []))) or "none"
    violation(f"Cargo.lock has {len(by_name.get(CRYPTO, []))} packages named '{CRYPTO}' ({versions}): the TLS stack and the cipher link ONE cryptographic library")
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
        if dname == CRYPTO and p["name"] != ME:
            violation(f"Cargo.lock: the workspace package '{p['name']}' depends on '{CRYPTO}': only {ME} may (application-layer cryptography)")
        if dname == ME and p["name"] not in ADAPTER_USERS:
            violation(f"Cargo.lock: the workspace package '{p['name']}' depends on '{ME}': only vezha-backend may")

if status == 0:
    deps = ", ".join(sorted(seen))
    print(f"check-adapter-crypto-deps: OK: {ME} depends on: {deps} (ring at the workspace entry's closed feature set: alloc); AES-256-GCM only, a fresh SystemRandom nonce per seal, the context and the key id in the additional data, keys derived with HKDF and wiped, no logging, no unsafe; one ring in the lock; no other crate names ring or the cipher but the backend")
sys.exit(status)
PY
fi

# --cargo-tree
command -v cargo >/dev/null 2>&1 || { echo "check-adapter-crypto-deps: cargo is not on PATH" >&2; exit 2; }
status=0
violation() {
  echo "check-adapter-crypto-deps FAIL: $*" >&2
  status=1
}
allowed=" base64 ring vezha-application zeroize "
# the graph WITHOUT the port crate subtree (vezha-application and below bring serde, uuid and the like for every adapter, and are guarded by their own script);
# `getrandom` is ring's own entropy backend (ring 0.17 links it for `SystemRandom`), the one randomness source this crate is allowed: the crate itself
# may not name it (the source scan and the direct-dependency list above)
banned="chrono aws-lc-rs aws-lc-sys openssl openssl-sys native-tls boring aes-gcm aes aead chacha20poly1305 hkdf rand tokio tracing serde diesel reqwest axum tonic"
tree() { (cd "$root/rust-backend" && cargo tree --locked --target all "$@"); }
direct=$(tree -p vezha-adapter-crypto -e normal,build,dev --prefix none --depth 1 | awk 'NR > 1 { print $1 }' | sort -u)
for name in $direct; do
  case "$allowed" in *" $name "*) ;; *) violation "cargo tree: vezha-adapter-crypto depends directly on '$name' (allowed:$allowed)" ;; esac
done
all=$(tree -p vezha-adapter-crypto -e normal,build --prefix none --prune vezha-application | awk '{ print $1 }' | sort -u)
for name in $banned; do
  if printf '%s\n' "$all" | grep -qx "$name"; then violation "cargo tree: '$name' is in the graph of vezha-adapter-crypto"; fi
done
features=$(tree -p vezha-adapter-crypto -e features --prefix none | awk '$1 == "ring" && $2 == "feature" { f = $3; gsub(/"/, "", f); print f }' | sort -u | tr '\n' ' ')
[ -n "$features" ] || violation "cargo tree: no resolved feature of ring for the crate (the reader is broken, not the crate)"
[ "$features" = "alloc " ] || violation "cargo tree: ring resolves [${features% }] for the crate: the set must be exactly [alloc]"
if [ "$status" -eq 0 ]; then
  echo "check-adapter-crypto-deps: OK (cargo tree): direct dependencies:$(printf ' %s' $direct); ring at the closed feature set [alloc]; no banned crate in the graph"
fi
exit "$status"
