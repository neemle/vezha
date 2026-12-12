//! What `join` and `reconnect` check before they put a secret on the wire or accept one from the
//! operator (VEZHA-23 fix batch, items 2 and 3).
//!
//! # The endpoint (item 2)
//!
//! The enrolment exchange carries the OTP, the bootstrap token and the server-generated private
//! key of the agent. Over plaintext HTTP/2 (`http://`) all three cross the network in clear, so
//! [`check_endpoint`] refuses a non-`https` endpoint unless the operator passes `--insecure-http`
//! (development only, with a loud warning). `http://` stays allowed without the flag for the three
//! loopback hosts `localhost`, `127.0.0.1` and `[::1]`, where nothing leaves the machine.
//!
//! VEZHA-61 slice B: the flag is now `--allow-insecure-transport` (`--insecure-http` stays as an
//! alias, one flag, not two), it is PERSISTED as `allow_insecure_transport` in `agent.toml`
//! ([`persisted_flag`]), and `run` refuses a plaintext endpoint unless it is set
//! ([`gate_run_transport`]), with no loopback exception there. QA-fix batch: at `run` the SCHEME
//! alone decides (the strict host parser below is for enrolment only), and an old `agent.toml`
//! with an `http://` endpoint and NO `allow_insecure_transport` key runs, with a loud WARN, for
//! one release (see the `run` section).
//!
//! The endpoint is parsed strictly, not by a prefix test: the host that counts is the one the
//! connection will go to, so userinfo (`http://localhost@evil.example/` connects to `evil.example`),
//! backslashes, control characters, a percent-encoded host or port (a `%` in the PATH, as in
//! `https://host/a%20b`, is accepted: it is never part of the connection target), a missing
//! scheme and every scheme but `http` / `https` are refused outright. The scheme is case-insensitive (`HTTPS://` is https).
//!
//! # The OTP (item 3)
//!
//! A command-line argument is visible to every local user in the process list and stays in the
//! shell history. The OTP is read from, in this order of precedence, one explicit source of
//! `--otp-stdin`, `--otp-file <path>` (a regular file the current user or root owns, mode 0600 on
//! Unix) or the deprecated `--otp <code>` (still works, with a warning that says why), and
//! otherwise from the environment variable `VEZHA_OTP`. Giving two explicit sources is an error
//! (silently preferring one would hide a mistake). The value is never logged.

use std::io::{BufRead, Read};
use std::net::Ipv6Addr;
use std::path::Path;

/// The environment variable the OTP is read from when no explicit source is given.
pub const OTP_ENV: &str = "VEZHA_OTP";

/// Longest OTP accepted, in bytes (the real code has 6 digits; this only bounds the read).
const OTP_MAX_LEN: usize = 128;

/// The hosts for which `http://` is allowed without `--insecure-http`: the connection cannot leave
/// the machine.
const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

/// What a checked endpoint turned out to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// `https://`
    Secure,
    /// `http://` to a loopback host: allowed, nothing leaves the machine.
    LoopbackPlaintext,
    /// `http://` to another host, allowed only because `--insecure-http` was given.
    PlaintextByFlag,
}

struct Parsed {
    https: bool,
    /// Lower-cased host, without brackets for an IPv6 literal.
    host: String,
}

fn parse(endpoint: &str) -> Result<Parsed, String> {
    if endpoint.is_empty() {
        return Err("is empty".to_string());
    }
    if endpoint
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err("contains a control character, whitespace or a backslash".to_string());
    }
    let Some((scheme, rest)) = endpoint.split_once("://") else {
        return Err("has no scheme: write it as https://host[:port]".to_string());
    };
    let https = match scheme.to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => false,
        _ => {
            return Err(
                "must start with https:// (or http:// with --allow-insecure-transport)".to_string(),
            )
        }
    };
    // `@` ANYWHERE is refused, not only in the authority: it is user information, or an attempt
    // to make a reader (or a weaker parser) see another host (`http://evil#@localhost`).
    if rest.contains('@') {
        return Err("contains user information (user@host), which is never valid here".to_string());
    }
    if rest.contains('#') {
        return Err("contains a fragment".to_string());
    }
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err("has no host".to_string());
    }
    // host and optional port
    let (host, port): (String, Option<&str>) = if let Some(inner) = authority.strip_prefix('[') {
        let Some((addr, after)) = inner.split_once(']') else {
            return Err("has an unterminated IPv6 literal".to_string());
        };
        let port = match after {
            "" => None,
            _ => match after.strip_prefix(':') {
                Some(p) => Some(p),
                None => return Err("has text after the IPv6 literal".to_string()),
            },
        };
        if addr.parse::<Ipv6Addr>().is_err() {
            return Err("has a malformed IPv6 literal".to_string());
        }
        (addr.to_ascii_lowercase(), port)
    } else {
        let (host, port) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        let host_ok = !host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && l.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            });
        if !host_ok {
            return Err("has a host that is not a plain ASCII name or address".to_string());
        }
        (host.to_ascii_lowercase(), port)
    };
    if let Some(p) = port {
        let ok = !p.is_empty()
            && p.len() <= 5
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u32>()
                .map(|n| (1..=65535).contains(&n))
                .unwrap_or(false);
        if !ok {
            return Err("has an invalid port".to_string());
        }
    }
    Ok(Parsed { https, host })
}

/// Checks one endpoint (`what` names it in the message: "enrolment endpoint", ...). The message
/// never repeats the endpoint (it may carry user information).
pub fn check_endpoint(
    what: &str,
    endpoint: &str,
    insecure_http: bool,
) -> Result<Transport, String> {
    let parsed = parse(endpoint).map_err(|e| format!("the {what} {e}"))?;
    if parsed.https {
        return Ok(Transport::Secure);
    }
    if LOOPBACK_HOSTS.contains(&parsed.host.as_str()) {
        return Ok(Transport::LoopbackPlaintext);
    }
    if insecure_http {
        return Ok(Transport::PlaintextByFlag);
    }
    Err(format!(
        "refusing the {what}: it is plain http://, so the OTP, the bootstrap token and the \
         private key of this agent would cross the network in clear. Use an https:// endpoint \
         (or, for a development setup only, pass --allow-insecure-transport, alias --insecure-http)."
    ))
}

/// Checks the enrolment endpoint and the ingress endpoint (the latter may be empty: the stream
/// then uses the enrolment host). Every endpoint is checked before anything is sent.
pub fn check_endpoints(
    endpoint: &str,
    ingress_endpoint: &str,
    insecure_http: bool,
) -> Result<Vec<Transport>, String> {
    let mut out = vec![check_endpoint(
        "enrolment endpoint",
        endpoint,
        insecure_http,
    )?];
    if !ingress_endpoint.is_empty() {
        out.push(check_endpoint(
            "ingress endpoint",
            ingress_endpoint,
            insecure_http,
        )?);
    }
    Ok(out)
}

/// The loud warning of `--allow-insecure-transport` (alias `--insecure-http`), logged when an
/// endpoint is plaintext only because of it.
pub const INSECURE_WARNING: &str = "--allow-insecure-transport (--insecure-http): this agent \
    talks to its server over plain http://. The OTP, the bootstrap token and the private key \
    travel in clear. Development only; never use it on a real network.";

/// Logged by `join` / `reconnect` when an endpoint is plain `http://` to a loopback host without
/// the flag: enrolment goes through (nothing leaves the machine), but the flag is not persisted,
/// so `run` will refuse the same endpoint (VEZHA-61 slice B).
pub const LOOPBACK_NOT_PERSISTED_WARNING: &str = "the endpoint is plain http:// (loopback): \
    enrolment proceeds, but `run` refuses plaintext transport unless allow_insecure_transport is \
    set. Re-run with --allow-insecure-transport, or set allow_insecure_transport = true in \
    agent.toml.";

/// `https://` in any letter case (the scheme is case-insensitive). The TLS decisions of the
/// channel builders use this instead of a case-sensitive prefix test: `HTTPS://host` is https.
pub fn is_https(url: &str) -> bool {
    url.get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

// -- `run` (VEZHA-61 slice B) -------------------------------------------------------------------
//
// At `run` the agent exchanges its identity proof, commands, terminal keystrokes and files with
// the server. Over plaintext `http://` all of it crosses the network in clear. So `run` FAILS
// CLOSED on an explicit `allow_insecure_transport = false`: a plain `http://` endpoint
// (`endpoint` or `ingress_endpoint` of `agent.toml`) is refused before any connection is made.
// There is no loopback special case at `run` (the flag is the explicit opt-in, for any host); the
// flag is written by `join` / `reconnect` (always, `true` or `false`) or by editing `agent.toml`.
//
// The three states of the key (`AgentConfig.allow_insecure_transport: Option<bool>`):
//   * `Some(true)`  - opted in: runs, with a WARN at every start (`RUN_INSECURE_WARNING`);
//   * `Some(false)` - explicit refusal: an `http://` endpoint is refused;
//   * `None`        - the key is ABSENT: a legacy `agent.toml`, written before the key existed.
//     Grace for ONE release (the agent must not drop off the fleet after a server-driven upgrade):
//     an `http://` endpoint runs with the LOUD `RUN_LEGACY_HTTP_WARNING` at every start, carrying
//     the log marker `LEGACY_HTTP_MARKER`. The grace is REMOVED in the next release: `None` then
//     means `false`. `join` / `reconnect` never leave the key absent, so only a pre-existing file
//     gets the grace; an agent that re-saves its config keeps the key absent (it is not written
//     when `None`).
//
// The strict host parser of enrolment is NOT applied at `run`: the scheme alone decides (`http`,
// `https`, anything else is refused), so a trailing-dot, IDN or otherwise odd `https://` endpoint
// that worked before keeps working. An empty endpoint, a non-http(s) scheme and a URL with
// nothing after `scheme://` are refused (with and without the key).

/// Where the key goes. Part of every refusal: appended at the END of the file it would land inside
/// the `[tls]` or `[proxy]` table and be silently ignored.
pub const KEY_PLACEMENT_HINT: &str =
    "Put the key at the top level of agent.toml, BEFORE the first \
    [section] header (a line added at the end of the file lands inside [tls] or [proxy] and is \
    ignored).";

/// The log marker (a stable token, greppable, also a structured field) of the legacy grace WARN.
pub const LEGACY_HTTP_MARKER: &str = "legacy_http_transport_grace";

/// Scheme of an endpoint at `run`: `Some(true)` = https, `Some(false)` = http (both any letter
/// case), `None` = anything else.
fn run_scheme(endpoint: &str) -> Option<bool> {
    if is_https(endpoint) {
        return Some(true);
    }
    endpoint
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        .then_some(false)
}

/// Checks one endpoint of `agent.toml` for `run`: the scheme alone decides (QA-fix batch). The
/// message never repeats the endpoint (it may carry user information). `allow_insecure_transport`
/// is the effective permission (explicit `true`, or the legacy grace of an absent key).
pub fn check_run_endpoint(
    what: &str,
    endpoint: &str,
    allow_insecure_transport: bool,
) -> Result<Transport, String> {
    let https = run_scheme(endpoint).ok_or_else(|| {
        format!("the {what} in agent.toml is empty or does not start with https:// or http://")
    })?;
    let rest = &endpoint[if https { 8 } else { 7 }..];
    if rest.is_empty() {
        return Err(format!(
            "the {what} in agent.toml has nothing after the scheme"
        ));
    }
    if https {
        return Ok(Transport::Secure);
    }
    if allow_insecure_transport {
        return Ok(Transport::PlaintextByFlag);
    }
    Err(format!(
        "refusing to start: the {what} in agent.toml is plain http://, so the identity proof, the \
         commands and the terminal sessions of this agent would cross the network in clear. Use an \
         https:// endpoint, or opt in explicitly with allow_insecure_transport = true in agent.toml \
         (enrol with --allow-insecure-transport to have it written). {KEY_PLACEMENT_HINT} \
         Nothing was sent."
    ))
}

/// Checks the endpoints `run` dials (`endpoint`, for the certificate renewal, and the ingress
/// endpoint, for the stream; the latter may be empty: the stream then uses `endpoint`). Pure: no
/// log, no I/O. Returns the transports in that order.
pub fn check_run_endpoints(
    endpoint: &str,
    ingress_endpoint: &str,
    allow_insecure_transport: bool,
) -> Result<Vec<Transport>, String> {
    let mut out = vec![check_run_endpoint(
        "endpoint",
        endpoint,
        allow_insecure_transport,
    )?];
    if !ingress_endpoint.is_empty() {
        out.push(check_run_endpoint(
            "ingress_endpoint",
            ingress_endpoint,
            allow_insecure_transport,
        )?);
    }
    Ok(out)
}

/// What `run` logs at EVERY start when `allow_insecure_transport` is true and an endpoint is plain
/// `http://`.
pub const RUN_INSECURE_WARNING: &str = "allow_insecure_transport is set and an endpoint in \
    agent.toml is plain http://: everything this agent exchanges with its server (identity proof, \
    commands, terminal sessions) crosses the network in clear. This transport is INSECURE; use \
    https:// and remove allow_insecure_transport.";

/// What `run` logs at every start when the flag is true but every endpoint is `https://`.
pub const RUN_STALE_FLAG_WARNING: &str = "allow_insecure_transport is set in agent.toml but every \
    endpoint is https://, so it has no effect; remove it so that a later http:// edit is refused.";

/// What `run` logs at EVERY start for a legacy `agent.toml` (the key is absent) with an `http://`
/// endpoint: it runs, for one release, and says what will happen.
pub const RUN_LEGACY_HTTP_WARNING: &str = "legacy_http_transport_grace: agent.toml has a plain \
    http:// endpoint and no allow_insecure_transport key, so this agent talks to its server in \
    clear (identity proof, commands, terminal sessions) and is allowed to run only as a grace for \
    configurations written before the key existed. This will be refused in a future release (the \
    next one); set allow_insecure_transport = true to keep it, or move to https. The key goes at \
    the top level of agent.toml, BEFORE the first [section] header.";

/// The start-up gate of `run`: refuses a plaintext endpoint on an explicit `false`, and logs the
/// WARN at every start for `Some(true)` (the opt-in) and for `None` (the legacy grace). `key` is
/// the value of `allow_insecure_transport` as the file states it.
pub fn gate_run_transport(
    endpoint: &str,
    ingress_endpoint: &str,
    key: Option<bool>,
) -> Result<(), String> {
    let transports = check_run_endpoints(endpoint, ingress_endpoint, key != Some(false))?;
    let plain = transports.contains(&Transport::PlaintextByFlag);
    match key {
        Some(true) if plain => tracing::warn!("{RUN_INSECURE_WARNING}"),
        Some(true) => tracing::warn!("{RUN_STALE_FLAG_WARNING}"),
        None if plain => {
            tracing::warn!(marker = LEGACY_HTTP_MARKER, "{RUN_LEGACY_HTTP_WARNING}")
        }
        _ => {}
    }
    Ok(())
}

/// The value `join` / `reconnect` persist as `allow_insecure_transport`: the operator's flag, and
/// only when an endpoint really is plain `http://` (an `https://` enrolment never writes a standing
/// opt-in). A loopback `http://` accepted without the flag does not persist it either.
pub fn persisted_flag(endpoint: &str, ingress_endpoint: &str, flag: bool) -> bool {
    flag && [endpoint, ingress_endpoint]
        .iter()
        .any(|e| !e.is_empty() && parse(e).is_ok_and(|p| !p.https))
}

/// The OTP. `Debug` never prints the value.
pub struct Otp(String);

impl Otp {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Otp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Otp(<redacted>)")
    }
}

/// Where the OTP came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtpVia {
    Stdin,
    File,
    Env,
    /// `--otp <code>`: deprecated, see [`DEPRECATED_FLAG_WARNING`].
    Flag,
}

/// Logged when the OTP came from `--otp`.
pub const DEPRECATED_FLAG_WARNING: &str = "--otp <code> is deprecated: a command-line argument is \
    visible to every local user in the process list and stays in the shell history. Set VEZHA_OTP, \
    or use --otp-stdin or --otp-file <path> (mode 0600) instead. The flag still works for now.";

/// The sources the operator named.
#[derive(Debug, Default, Clone)]
pub struct OtpSources<'a> {
    /// `--otp <code>`
    pub flag: Option<&'a str>,
    /// `--otp-stdin`
    pub stdin: bool,
    /// `--otp-file <path>`
    pub file: Option<&'a Path>,
    /// The value of `VEZHA_OTP`, if it is set (the caller reads the environment).
    pub env: Option<String>,
}

fn clean(raw: &str, source: &str) -> Result<Otp, String> {
    let v = raw.trim();
    if v.is_empty() {
        return Err(format!("the OTP from {source} is empty"));
    }
    if v.len() > OTP_MAX_LEN {
        return Err(format!(
            "the OTP from {source} is longer than {OTP_MAX_LEN} bytes"
        ));
    }
    if v.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!(
            "the OTP from {source} contains whitespace or a control character"
        ));
    }
    // VEZHA-23 QA F8: a one-time code is printable ASCII. A byte-order mark (Windows Notepad puts
    // one at the start of a file), a zero-width space or joiner, a non-breaking space and any other
    // non-ASCII character are invisible or look like a character they are not: refused here, with
    // a clear message, instead of a server-side "invalid OTP" with no hint.
    if !v.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "the OTP from {source} contains a character that is not printable ASCII (for \
             example a byte-order mark or a zero-width character that a text editor added); \
             retype it or save it as plain ASCII"
        ));
    }
    Ok(Otp(v.to_string()))
}

fn read_limited(r: &mut dyn Read) -> std::io::Result<String> {
    let mut buf = String::new();
    // one more byte than the limit, so that an over-long input is seen as over-long
    r.take(OTP_MAX_LEN as u64 + 2).read_to_string(&mut buf)?;
    Ok(buf)
}

/// Reads the OTP from a file: a regular file, owned by the current user or root, with no group or
/// other permission bit on Unix (the same rule as for any secret file). The checks are made on the
/// OPENED file, so a swap between the check and the read cannot change what is checked.
fn read_otp_file(path: &Path) -> Result<String, String> {
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("cannot open the OTP file: {}", e.kind()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot inspect the OTP file: {}", e.kind()))?;
    if !meta.is_file() {
        return Err("the OTP file is not a regular file".to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "the OTP file has mode {mode:04o}: other users could read the code. \
                 Make it private (chmod 600) and try again"
            ));
        }
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid && meta.uid() != 0 {
            return Err("the OTP file belongs to another user".to_string());
        }
    }
    read_limited(&mut file).map_err(|e| format!("cannot read the OTP file: {}", e.kind()))
}

/// Resolves the OTP from the sources (`stdin` is read only if `--otp-stdin` was given).
pub fn resolve_otp(
    sources: &OtpSources<'_>,
    stdin: &mut dyn BufRead,
) -> Result<(Otp, OtpVia), String> {
    let explicit = usize::from(sources.flag.is_some())
        + usize::from(sources.stdin)
        + usize::from(sources.file.is_some());
    if explicit > 1 {
        return Err("give the OTP by only one of --otp-stdin, --otp-file and --otp".to_string());
    }
    if sources.stdin {
        let mut line = String::new();
        // a line, at most the bound
        stdin
            .take(OTP_MAX_LEN as u64 + 2)
            .read_line(&mut line)
            .map_err(|e| format!("cannot read the OTP from stdin: {}", e.kind()))?;
        return clean(&line, "stdin").map(|o| (o, OtpVia::Stdin));
    }
    if let Some(path) = sources.file {
        let raw = read_otp_file(path)?;
        // the first line only (an editor may add a trailing newline, nothing else is expected)
        let first = raw.lines().next().unwrap_or("");
        return clean(first, "the OTP file").map(|o| (o, OtpVia::File));
    }
    if let Some(v) = sources.flag {
        return clean(v, "--otp").map(|o| (o, OtpVia::Flag));
    }
    match &sources.env {
        Some(v) if !v.trim().is_empty() => clean(v, OTP_ENV).map(|o| (o, OtpVia::Env)),
        _ => Err(format!(
            "no OTP given: set {OTP_ENV}, or use --otp-stdin or --otp-file <path>"
        )),
    }
}

/// Everything `join` and `reconnect` do before the first byte goes out: the endpoints are checked
/// (and the `--insecure-http` warning logged), then the OTP is resolved (and the deprecation
/// warning logged). Returns the OTP.
pub fn prepare(
    endpoint: &str,
    ingress_endpoint: &str,
    insecure_http: bool,
    sources: &OtpSources<'_>,
    stdin: &mut dyn BufRead,
) -> Result<Otp, String> {
    let transports = check_endpoints(endpoint, ingress_endpoint, insecure_http)?;
    if transports.contains(&Transport::PlaintextByFlag) {
        tracing::warn!("{INSECURE_WARNING}");
    } else if transports.contains(&Transport::LoopbackPlaintext) && !insecure_http {
        tracing::warn!("{LOOPBACK_NOT_PERSISTED_WARNING}");
    }
    let (otp, via) = resolve_otp(sources, stdin)?;
    if via == OtpVia::Flag {
        tracing::warn!("{DEPRECATED_FLAG_WARNING}");
    }
    Ok(otp)
}

#[cfg(test)]
mod run_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[derive(Clone)]
    struct LogBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl LogBuf {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    /// Captures this thread's log lines until the guard drops.
    fn capture_logs() -> (tracing::subscriber::DefaultGuard, LogBuf) {
        // the one global subscriber of the test process first (E-CONT-10: see process/docker_econt4_body_tests.rs)
        crate::config::install_global_log_capture();
        let buf = LogBuf(Default::default());
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        (tracing::subscriber::set_default(subscriber), buf)
    }

    fn verdict(endpoint: &str, insecure: bool) -> Result<Transport, String> {
        check_endpoint("enrolment endpoint", endpoint, insecure)
    }

    /// The accept / refuse matrix of item 2, without the flag. Planted failures (each makes the
    /// matrix red): accept every `http://`; a prefix test `starts_with("http://localhost")`;
    /// drop the userinfo check; compare the scheme case-sensitively.
    #[test]
    fn the_endpoint_matrix_without_the_flag() {
        // accepted
        for (e, t) in [
            ("https://grpc.app.vezha.io", Transport::Secure),
            ("https://grpc.app.vezha.io:443", Transport::Secure),
            ("https://grpc.app.vezha.io/", Transport::Secure),
            ("HTTPS://grpc.app.vezha.io", Transport::Secure),
            ("HtTpS://Grpc.App.Vezha.Io:8443/x?y=1", Transport::Secure),
            ("https://[2001:db8::1]:8443", Transport::Secure),
            ("https://10.0.0.5", Transport::Secure),
            ("http://localhost", Transport::LoopbackPlaintext),
            ("http://localhost:50051", Transport::LoopbackPlaintext),
            ("http://LOCALHOST:50051", Transport::LoopbackPlaintext),
            ("HTTP://localhost:50051", Transport::LoopbackPlaintext),
            ("http://127.0.0.1", Transport::LoopbackPlaintext),
            ("http://127.0.0.1:8080/", Transport::LoopbackPlaintext),
            ("http://[::1]", Transport::LoopbackPlaintext),
            ("http://[::1]:8080", Transport::LoopbackPlaintext),
        ] {
            assert_eq!(verdict(e, false), Ok(t), "{e}");
        }
        // refused as plaintext to a foreign host (the refusal names the flag)
        for e in [
            "http://grpc.app.vezha.io",
            "http://enrol.example:80",
            "HTTP://enrol.example",
            "http://10.0.0.5",
            "http://[2001:db8::1]",
            // look-alikes of the loopback names
            "http://localhost.evil.example",
            "http://127.0.0.1.evil.example",
            "http://localhost-evil.example",
            "http://notlocalhost",
            "http://127.0.0.2",
            "http://0.0.0.0",
            "http://127.1",
            "http://[::2]",
            "http://[::ffff:127.0.0.1]",
        ] {
            let err = verdict(e, false).unwrap_err();
            assert!(err.contains("--insecure-http"), "{e}: {err}");
        }
        // refused as malformed (userinfo and other tricks), https or http alike
        for e in [
            "https://x@evil.example",
            "https://user:pass@enrol.example",
            "http://localhost@evil.example",
            "http://127.0.0.1@evil.example",
            "http://localhost:80@evil.example",
            "http://evil.example#@localhost",
            "http://evil.example?@localhost",
            "http://@localhost",
            "https://@enrol.example",
            r"http://evil.example\@localhost",
            r"http://localhost\.evil.example",
            "http://local host",
            "http://localhost\n",
            " https://enrol.example",
            "https://enrol.example ",
            "https://enrol.exa\tmple",
            "https://enrol.example\u{0}",
            "http://%6c%6fcalhost",
            "https://enrol%2eexample",
            "http://localhost:abc",
            "http://localhost:",
            "http://localhost:0",
            "http://localhost:65536",
            "http://localhost:99999999",
            "http://[::1",
            "http://[::1]x",
            "http://[::1]:",
            "http://[localhost]",
            "http://",
            "https://",
            "https:///x",
            "https://.",
            "https://enrol..example",
            "https://enrol.example.:80x",
            "https://ёnrol.example",
            // no scheme, or another scheme
            "",
            "grpc.app.vezha.io",
            "grpc.app.vezha.io:443",
            "localhost:50051",
            "//grpc.app.vezha.io",
            "ftp://grpc.app.vezha.io",
            "ws://localhost",
            "wss://enrol.example",
            "grpc://enrol.example",
            "javascript://localhost",
            "https:enrol.example",
            "https:/enrol.example",
            "httpss://enrol.example",
        ] {
            let err = verdict(e, false);
            assert!(err.is_err(), "{e:?} was accepted: {err:?}");
            // and the flag does not rescue a malformed endpoint
            assert!(
                verdict(e, true).is_err(),
                "{e:?} was accepted with the flag"
            );
        }
    }

    /// With `--insecure-http` a plaintext endpoint to another host is allowed, and says so (so the
    /// caller can warn); https and loopback keep their verdicts.
    #[test]
    fn the_flag_allows_plaintext_to_a_foreign_host_and_says_so() {
        assert_eq!(
            verdict("http://enrol.example:50051", true),
            Ok(Transport::PlaintextByFlag)
        );
        assert_eq!(
            verdict("http://10.1.2.3", true),
            Ok(Transport::PlaintextByFlag)
        );
        assert_eq!(
            verdict("https://enrol.example", true),
            Ok(Transport::Secure)
        );
        assert_eq!(
            verdict("http://localhost", true),
            Ok(Transport::LoopbackPlaintext)
        );
    }

    /// The refusal text never repeats the endpoint (it could carry credentials).
    #[test]
    fn a_refusal_does_not_echo_the_endpoint() {
        for e in [
            "https://user:hunter2@enrol.example",
            "http://hunter2.example",
            "ftp://hunter2.example",
        ] {
            let err = verdict(e, false).unwrap_err();
            assert!(!err.contains("hunter2"), "{err}");
        }
    }

    #[test]
    fn both_endpoints_are_checked_and_an_empty_ingress_is_skipped() {
        assert!(check_endpoints("https://a.example", "https://b.example", false).is_ok());
        assert_eq!(
            check_endpoints("https://a.example", "", false)
                .unwrap()
                .len(),
            1
        );
        let err = check_endpoints("https://a.example", "http://b.example", false).unwrap_err();
        assert!(err.contains("ingress endpoint"), "{err}");
        let err = check_endpoints("http://a.example", "https://b.example", false).unwrap_err();
        assert!(err.contains("enrolment endpoint"), "{err}");
    }

    fn no_stdin() -> Cursor<Vec<u8>> {
        Cursor::new(Vec::new())
    }

    fn resolve(sources: &OtpSources<'_>, stdin: &str) -> Result<(String, OtpVia), String> {
        resolve_otp(sources, &mut Cursor::new(stdin.as_bytes().to_vec()))
            .map(|(o, v)| (o.expose().to_string(), v))
    }

    /// Every source gives the code, trimmed, and says where it came from. Planted failure: swap the
    /// precedence (env before the flag) or drop the trim.
    #[test]
    fn each_source_gives_the_otp_and_reports_where_it_came_from() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("otp");
        write_private(&file, "246810\n");
        assert_eq!(
            resolve(
                &OtpSources {
                    stdin: true,
                    ..Default::default()
                },
                "123456\r\n"
            ),
            Ok(("123456".to_string(), OtpVia::Stdin))
        );
        assert_eq!(
            resolve(
                &OtpSources {
                    file: Some(&file),
                    ..Default::default()
                },
                ""
            ),
            Ok(("246810".to_string(), OtpVia::File))
        );
        assert_eq!(
            resolve(
                &OtpSources {
                    env: Some(" 111222 ".into()),
                    ..Default::default()
                },
                ""
            ),
            Ok(("111222".to_string(), OtpVia::Env))
        );
        assert_eq!(
            resolve(
                &OtpSources {
                    flag: Some("333444"),
                    ..Default::default()
                },
                ""
            ),
            Ok(("333444".to_string(), OtpVia::Flag))
        );
        // an explicit source beats the environment
        assert_eq!(
            resolve(
                &OtpSources {
                    flag: Some("333444"),
                    env: Some("111222".into()),
                    ..Default::default()
                },
                ""
            ),
            Ok(("333444".to_string(), OtpVia::Flag))
        );
        assert_eq!(
            resolve(
                &OtpSources {
                    stdin: true,
                    env: Some("111222".into()),
                    ..Default::default()
                },
                "555666\n"
            ),
            Ok(("555666".to_string(), OtpVia::Stdin))
        );
    }

    /// Nothing given, or two explicit sources, is an error that names no value.
    #[test]
    fn no_source_and_two_sources_are_errors() {
        let err = resolve(&OtpSources::default(), "").unwrap_err();
        assert!(
            err.contains("VEZHA_OTP") && err.contains("--otp-stdin"),
            "{err}"
        );
        let err = resolve(
            &OtpSources {
                env: Some("   ".into()),
                ..Default::default()
            },
            "",
        )
        .unwrap_err();
        assert!(err.contains("no OTP given"), "{err}");
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("otp");
        write_private(&file, "246810\n");
        for s in [
            OtpSources {
                flag: Some("123456"),
                stdin: true,
                ..Default::default()
            },
            OtpSources {
                flag: Some("123456"),
                file: Some(&file),
                ..Default::default()
            },
            OtpSources {
                stdin: true,
                file: Some(&file),
                ..Default::default()
            },
        ] {
            let err = resolve(&s, "654321\n").unwrap_err();
            assert!(err.contains("only one"), "{err}");
            assert!(
                !err.contains("123456") && !err.contains("654321") && !err.contains("246810"),
                "{err}"
            );
        }
    }

    /// Bad values are refused without echoing them.
    #[test]
    fn an_empty_long_or_spaced_otp_is_refused_without_echo() {
        let long = "9".repeat(500);
        for (stdin, what) in [
            ("\n", "empty"),
            ("   \n", "blank"),
            ("12 34\n", "inner space"),
            ("12\t34\n", "tab"),
            (long.as_str(), "long"),
        ] {
            let err = resolve(
                &OtpSources {
                    stdin: true,
                    ..Default::default()
                },
                stdin,
            )
            .unwrap_err();
            assert!(
                !err.contains("12 34") && !err.contains("99999"),
                "{what}: {err}"
            );
        }
        let err = resolve(
            &OtpSources {
                flag: Some("12 34"),
                ..Default::default()
            },
            "",
        )
        .unwrap_err();
        assert!(!err.contains("12 34"), "{err}");
        // `--otp-stdin` with an empty stream
        assert!(resolve_otp(
            &OtpSources {
                stdin: true,
                ..Default::default()
            },
            &mut no_stdin()
        )
        .is_err());
    }

    /// `--otp-stdin` reads one line and nothing else (the rest of the stream stays unread).
    #[test]
    fn stdin_is_read_one_line_only() {
        let mut stdin = Cursor::new(b"123456\nrest".to_vec());
        let (otp, _) = resolve_otp(
            &OtpSources {
                stdin: true,
                ..Default::default()
            },
            &mut stdin,
        )
        .unwrap();
        assert_eq!(otp.expose(), "123456");
        let mut rest = String::new();
        stdin.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "rest");
    }

    #[cfg(unix)]
    fn write_private(path: &Path, content: &str) {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        f.write_all(content.as_bytes()).unwrap();
    }
    #[cfg(not(unix))]
    fn write_private(path: &Path, content: &str) {
        std::fs::write(path, content).unwrap();
    }

    /// The file rule: mode 0600 only (any group or other bit refuses, also read-only 0644 and
    /// 0640), a directory or a symlink-free missing file is refused, and the refusal does not echo
    /// the content. Planted failure: drop the `mode & 0o077` check.
    #[cfg(unix)]
    #[test]
    fn the_otp_file_must_be_private_and_regular() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("otp");
        write_private(&file, "246810\n");
        let sources = OtpSources {
            file: Some(&file),
            ..Default::default()
        };
        for mode in [0o600, 0o400] {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(resolve(&sources, "").unwrap().0, "246810", "{mode:o}");
        }
        for mode in [0o644, 0o640, 0o604, 0o660, 0o666, 0o700 | 0o001, 0o610] {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = resolve(&sources, "").unwrap_err();
            assert!(err.contains("chmod 600"), "{mode:o}: {err}");
            assert!(!err.contains("246810"), "{err}");
        }
        // a directory, a missing file
        let d = OtpSources {
            file: Some(dir.path()),
            ..Default::default()
        };
        assert!(resolve(&d, "").is_err());
        let missing = dir.path().join("nope");
        let m = OtpSources {
            file: Some(&missing),
            ..Default::default()
        };
        assert!(resolve(&m, "").unwrap_err().contains("cannot open"));
        // an empty file
        let empty = dir.path().join("empty");
        write_private(&empty, "\n");
        let e = OtpSources {
            file: Some(&empty),
            ..Default::default()
        };
        assert!(resolve(&e, "").unwrap_err().contains("empty"));
    }

    /// A symlink to a private file is followed (the checks are on the opened file); one to a
    /// world-readable file is refused.
    #[cfg(unix)]
    #[test]
    fn a_symlink_is_judged_by_the_file_it_points_to() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        write_private(&real, "246810\n");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let sources = OtpSources {
            file: Some(&link),
            ..Default::default()
        };
        assert_eq!(resolve(&sources, "").unwrap().0, "246810");
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(resolve(&sources, "").is_err());
    }

    /// The OTP never shows in `Debug`, and `prepare` refuses a bad endpoint BEFORE it reads stdin.
    #[test]
    fn debug_hides_the_otp_and_the_endpoint_is_checked_before_stdin_is_read() {
        let (otp, _) = resolve(
            &OtpSources {
                flag: Some("123456"),
                ..Default::default()
            },
            "",
        )
        .map(|(v, via)| (Otp(v), via))
        .unwrap();
        let dbg = format!("{otp:?}");
        assert!(!dbg.contains("123456") && dbg.contains("redacted"), "{dbg}");

        let mut stdin = Cursor::new(b"123456\n".to_vec());
        let err = prepare(
            "http://enrol.example",
            "https://enrol.example",
            false,
            &OtpSources {
                stdin: true,
                ..Default::default()
            },
            &mut stdin,
        )
        .unwrap_err();
        assert!(err.contains("--insecure-http"), "{err}");
        assert_eq!(
            stdin.position(),
            0,
            "stdin was read before the endpoint was refused"
        );
    }

    /// `prepare` logs the deprecation of `--otp` (with the reason) and the insecure warning, and
    /// neither log line contains the code. Planted failure: log the value; drop the warning.
    #[test]
    fn prepare_warns_about_the_flag_and_about_plaintext_and_never_logs_the_code() {
        let (guard, buf) = capture_logs();
        prepare(
            "http://enrol.example",
            "https://enrol.example",
            true,
            &OtpSources {
                flag: Some("987654"),
                ..Default::default()
            },
            &mut no_stdin(),
        )
        .unwrap();
        drop(guard);
        let log = buf.text();
        assert!(
            log.contains("deprecated") && log.contains("process list"),
            "{log}"
        );
        assert!(
            log.contains("--insecure-http") && log.contains("in clear"),
            "{log}"
        );
        assert!(!log.contains("987654"), "{log}");

        // the other sources log no deprecation
        let (guard, buf) = capture_logs();
        prepare(
            "https://enrol.example",
            "",
            false,
            &OtpSources {
                stdin: true,
                ..Default::default()
            },
            &mut Cursor::new(b"987654\n".to_vec()),
        )
        .unwrap();
        drop(guard);
        let log = buf.text();
        assert!(
            !log.contains("deprecated") && !log.contains("987654"),
            "{log}"
        );
    }
}
