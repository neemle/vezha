//! The configuration of the pool: what the backend's in-tree `PgPool` is configured with today (VEZHA-33, 214, 218,
//! 251), as a plain value the composition root builds from its own environment. This crate reads no environment
//! variable: `DB_POOL_MAX_SIZE` is parsed by [`resolve_max_size`] from the text the caller hands over.
//!
//! The connection string is the one the backend takes today (`ConnectionStrings__BusinessDb`, `BUSINESS_DB_CONNECTION`):
//! a `postgres://` / `postgresql://` URL as it is, or the .NET form `Host=..;Port=..;Database=..;Username=..;Password=..`,
//! which becomes a libpq key/value string with `sslmode=disable` (the backend has no TLS to its database; the
//! TLS decision of PG0b is in rust-backend/TESTING.md). The normalisation below is a copy of
//! `normalize_pg_connection_string` of the backend (bootstrap/config.rs) because an adapter may not depend on the
//! backend; the unit tests pin the same cases.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

/// A configuration that cannot be used. The text never holds a value of the connection string (a password may sit
/// in any segment): it names a key or a position (VEZHA-253).
#[derive(Clone, PartialEq, Eq)]
pub struct ConfigError(String, bool);

/// The text only, as the derived `Debug` printed it before the flag below existed (a bare `true` in the output of a refusal
/// that names its key and never the value would read like the value of `Encrypt=true`).
impl fmt::Debug for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ConfigError").field(&self.0).finish()
    }
}

impl ConfigError {
    fn new(text: impl Into<String>) -> Self {
        Self(text.into(), false)
    }

    /// Is this the refusal of a connection string that asks for TLS (this build cannot give it)? A caller that treats a
    /// malformed string and a TLS requirement differently (the optional metrics pool of the business API: F-3) asks.
    pub fn is_tls_refusal(&self) -> bool {
        self.1
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// How long a standard caller may wait for everything it needs (a free place, another caller's connect, its own):
/// the in-tree `DB_POOL_ACQUIRE_TIMEOUT` (VEZHA-33), one deadline, not two.
pub const DEFAULT_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long one connect (TCP, startup, authentication) may take: the in-tree `POSTGRES_CONNECT_TIMEOUT` (VEZHA-96).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The shorter bound of a caller that has not authenticated: the in-tree `UNAUTHENTICATED_CONNECT_TIMEOUT` (VEZHA-251).
pub const DEFAULT_UNAUTHENTICATED_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a connection lives: the in-tree `DB_POOL_MAX_LIFETIME`.
pub const DEFAULT_MAX_LIFETIME: Duration = Duration::from_secs(30 * 60);
/// The hold-off after a failed connect: the in-tree `RECONNECT_BACKOFF` (VEZHA-214, 3 s since VEZHA-251).
pub const DEFAULT_RECONNECT_BACKOFF: Duration = Duration::from_secs(3);
/// How long the liveness check of an idle connection may take before it is replaced (new here: the in-tree pool
/// found a dead idle connection through `is_closed()`, which a library pool cannot read; a stalled one is the case
/// of VEZHA-218). One second is generous for a `SELECT 1` on an open socket.
pub const DEFAULT_RECYCLE_TIMEOUT: Duration = Duration::from_secs(1);

/// How long data that was SENT may stay unacknowledged before the kernel closes the connection (`TCP_USER_TIMEOUT`, the connection
/// string's `tcp_user_timeout`): **10 s**, the connect bound ([`DEFAULT_CONNECT_TIMEOUT`]): a network that has not acknowledged a
/// statement for as long as the pool lets a connect try is a black hole, not a slow one, and the statement then ends with a closed
/// connection, which the port maps to a retryable error. It stays UNDER the 15 s `statement_timeout` of the repositories' pools (the
/// server-side bound cannot fire when the packets never arrive) and equals the session tick's 10 s bound. Without it the kernel gives
/// up after `tcp_retries2` retransmissions (about 15 minutes), and a request that landed on a connection used a moment before the hole
/// began waits for that, holding its place of the pool (VEZHA-35 PG2c-4 QA F-A).
pub const DEFAULT_TCP_USER_TIMEOUT: Duration = Duration::from_secs(10);
/// Seconds of silence after which the kernel probes an IDLE connection (`keepalives_idle`): 10 s. A statement that was sent and
/// ACKNOWLEDGED before a black hole began has no data in flight, so `tcp_user_timeout` never fires for it; the answer that never
/// comes is found by the probes (10 s idle, then [`DEFAULT_KEEPALIVE_RETRIES`] probes [`DEFAULT_KEEPALIVE_INTERVAL`] apart, at most
/// 25 s, and no later than `tcp_user_timeout` after the first probe).
pub const DEFAULT_KEEPALIVE_IDLE: Duration = Duration::from_secs(10);
/// Seconds between two keepalive probes (`keepalives_interval`): 5 s.
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
/// Unanswered keepalive probes after which the connection is dropped (`keepalives_retries`): 3.
pub const DEFAULT_KEEPALIVE_RETRIES: u32 = 3;

/// The kernel-level guard of a connection to the database: `tcp_user_timeout` and TCP keepalive (idle, interval, retries), sent in
/// the connection string the driver dials (whole seconds; no SQL, no environment variable). The pools' own bounds (acquire, connect,
/// recycle) are timers of THIS process; none of them ends a statement whose packets a network swallowed, so the guard is what gives
/// the connection, and the place of the pool it holds, back (VEZHA-35 PG2c-5, F-A of the PG2c-4 QA). A key the connection string
/// already sets is the operator's and is left as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketGuard {
    /// `tcp_user_timeout`: data sent and not acknowledged for this long closes the connection.
    pub tcp_user_timeout: Duration,
    /// `keepalives_idle`: an idle connection is probed after this long.
    pub keepalive_idle: Duration,
    /// `keepalives_interval`: the time between two probes.
    pub keepalive_interval: Duration,
    /// `keepalives_retries`: unanswered probes that drop the connection.
    pub keepalive_retries: u32,
}

impl SocketGuard {
    /// The production values ([`DEFAULT_TCP_USER_TIMEOUT`], [`DEFAULT_KEEPALIVE_IDLE`], [`DEFAULT_KEEPALIVE_INTERVAL`],
    /// [`DEFAULT_KEEPALIVE_RETRIES`]).
    pub const fn production() -> Self {
        Self {
            tcp_user_timeout: DEFAULT_TCP_USER_TIMEOUT,
            keepalive_idle: DEFAULT_KEEPALIVE_IDLE,
            keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
            keepalive_retries: DEFAULT_KEEPALIVE_RETRIES,
        }
    }

    /// The `(key, value)` pairs of the connection string, in whole seconds (a value below a second is one second: `0` means "the
    /// system default" to libpq and to the driver, which would remove the guard).
    pub fn parameters(&self) -> [(&'static str, u64); 4] {
        let seconds = |d: Duration| d.as_secs().max(1);
        [
            ("tcp_user_timeout", seconds(self.tcp_user_timeout)),
            ("keepalives_idle", seconds(self.keepalive_idle)),
            ("keepalives_interval", seconds(self.keepalive_interval)),
            (
                "keepalives_retries",
                u64::from(self.keepalive_retries.max(1)),
            ),
        ]
    }
}

/// The environment variable that overrides the size of every pool of the process (the in-tree name; the composition
/// root reads it and passes the text to [`resolve_max_size`]).
pub const DB_POOL_MAX_SIZE_ENV: &str = "DB_POOL_MAX_SIZE";

/// Everything a pool needs. `Debug` never prints the connection string.
#[derive(Clone)]
pub struct PgConfig {
    /// A libpq URL or key/value string, already normalised ([`normalize_connection_string`]).
    connection: String,
    /// At most this many connections are open at the same time (at least 1).
    pub max_size: usize,
    /// A connection older than this is replaced when it is next handed out.
    pub max_lifetime: Duration,
    /// The server-side `statement_timeout` of EVERY connection of the pool (sent in the startup packet, no SQL), or
    /// `None` (the in-tree default: no per-connection limit; the transactions set their own with
    /// [`crate::TxOptions`]).
    pub statement_timeout: Option<Duration>,
    /// The server-side `lock_timeout` of EVERY connection of the pool (sent in the startup packet with the `statement_timeout`, no
    /// SQL), or `None`: how long a statement may WAIT for a lock before the server ends it with SQLSTATE 55P03 (the port's
    /// `LockNotAvailable`, a 503 to retry). A pool that only READS sets it (VEZHA-35 PG2c-1b, PG2c-1 QA F-2): a read behind a table
    /// lock then ends in seconds, not at the statement bound, and the backend of a call that was dropped meanwhile does not wait for
    /// the lock for longer than this. A transaction's own `SET LOCAL lock_timeout` ([`crate::TxOptions`]) overrides it for its length.
    pub lock_timeout: Option<Duration>,
    /// The deadline of a standard caller (`CallerClass::Standard`): a free place and the connect that may follow it.
    pub acquire_timeout: Duration,
    /// The bound of ONE connect attempt, whoever makes it.
    pub connect_timeout: Duration,
    /// The deadline of a caller that has not authenticated (`CallerClass::Unauthenticated`).
    pub unauthenticated_timeout: Duration,
    /// How long the check of an idle connection may take.
    pub recycle_timeout: Duration,
    /// How long no new attempt is made after a connect FAILED.
    pub reconnect_backoff: Duration,
    /// The kernel-level guard of every connection (`tcp_user_timeout`, keepalive), or `None` (the bare default of `new`: the operating
    /// system's own, which gives up on a black hole after minutes). The production pools set it ([`SocketGuard::production`]).
    pub socket_guard: Option<SocketGuard>,
}

impl fmt::Debug for PgConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgConfig")
            .field("connection", &"<redacted>")
            .field("max_size", &self.max_size)
            .field("max_lifetime", &self.max_lifetime)
            .field("statement_timeout", &self.statement_timeout)
            .field("lock_timeout", &self.lock_timeout)
            .field("acquire_timeout", &self.acquire_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("unauthenticated_timeout", &self.unauthenticated_timeout)
            .field("recycle_timeout", &self.recycle_timeout)
            .field("reconnect_backoff", &self.reconnect_backoff)
            .field("socket_guard", &self.socket_guard)
            .finish()
    }
}

impl PgConfig {
    /// A configuration with the in-tree defaults. `connection` is the backend's connection string in either form;
    /// `max_size` below 1 is raised to 1 (a pool of zero connections would never hand one out).
    pub fn new(connection: &str, max_size: usize) -> Result<Self, ConfigError> {
        Ok(Self {
            connection: normalize_connection_string(connection)?,
            max_size: max_size.max(1),
            max_lifetime: DEFAULT_MAX_LIFETIME,
            statement_timeout: None,
            lock_timeout: None,
            acquire_timeout: DEFAULT_ACQUIRE_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            unauthenticated_timeout: DEFAULT_UNAUTHENTICATED_TIMEOUT,
            recycle_timeout: DEFAULT_RECYCLE_TIMEOUT,
            reconnect_backoff: DEFAULT_RECONNECT_BACKOFF,
            socket_guard: None,
        })
    }

    /// The same with the kernel-level guard of its connections (see [`SocketGuard`]).
    #[must_use]
    pub fn with_socket_guard(mut self, guard: SocketGuard) -> Self {
        self.socket_guard = Some(guard);
        self
    }

    /// The same with a per-connection `statement_timeout`.
    #[must_use]
    pub fn with_statement_timeout(mut self, limit: Duration) -> Self {
        self.statement_timeout = Some(limit);
        self
    }

    /// The same with a per-connection `lock_timeout` (see [`PgConfig::lock_timeout`]).
    #[must_use]
    pub fn with_lock_timeout(mut self, limit: Duration) -> Self {
        self.lock_timeout = Some(limit);
        self
    }

    /// The connection string the pool dials: the normalised one, with the `options` parameter that carries the
    /// per-connection `statement_timeout` and `lock_timeout` when there are any. A string that already sets `options` is
    /// refused (two settings of the same parameter would leave the winner to the driver). This is the SERVER-side half of what the pool
    /// dials and it has been so since PG0b (tests pin it string for string); the string the pool really dials is [`dial_url`], which
    /// adds the kernel-level [`SocketGuard`] to it.
    ///
    /// [`dial_url`]: Self::dial_url
    pub fn dial_string(&self) -> Result<String, ConfigError> {
        if self.statement_timeout.is_none() && self.lock_timeout.is_none() {
            return Ok(self.connection.clone());
        }
        with_server_settings(&self.connection, self.statement_timeout, self.lock_timeout)
    }

    /// The connection string the pool DIALS: [`dial_string`](Self::dial_string) and, with a [`SocketGuard`], `tcp_user_timeout` and the
    /// keepalive keys the connection string does not set itself (independent of `options`; VEZHA-35 PG2c-5). Without a guard it is
    /// `dial_string` exactly.
    pub fn dial_url(&self) -> Result<String, ConfigError> {
        let server_side = self.dial_string()?;
        Ok(match &self.socket_guard {
            Some(guard) => with_socket_guard(&server_side, guard),
            None => server_side,
        })
    }
}

/// `connection` with the guard's keys that it does not set itself: `&key=seconds` for a URL (`?` for the first parameter), ` key=seconds`
/// for a key/value string. An operator's own value (including `keepalives_idle=0` or a longer one) is left alone.
fn with_socket_guard(connection: &str, guard: &SocketGuard) -> String {
    let is_url = connection.starts_with("postgres://") || connection.starts_with("postgresql://");
    let mut dial = connection.to_string();
    for (key, seconds) in guard.parameters() {
        if has_parameter(&dial, key) {
            continue;
        }
        if is_url {
            let sep = if dial.contains('?') { '&' } else { '?' };
            dial.push_str(&format!("{sep}{key}={seconds}"));
        } else {
            dial.push_str(&format!(" {key}={seconds}"));
        }
    }
    dial
}

/// Is `key` a parameter of the URL (`?key=`, `&key=`) or of the key/value string (` key=`, or at the start)?
fn has_parameter(connection: &str, key: &str) -> bool {
    let lower = connection.to_ascii_lowercase();
    lower.contains(&format!("?{key}="))
        || lower.contains(&format!("&{key}="))
        || lower.starts_with(&format!("{key}="))
        || lower
            .split_whitespace()
            .any(|word| word.starts_with(&format!("{key}=")))
}

/// `DB_POOL_MAX_SIZE` as the in-tree pool reads it: no value (or an empty one) is the mode's default; a number of at
/// least 1 is used; anything else is the default again (the caller logs the unusable text, it is its variable).
pub fn resolve_max_size(mode_default: usize, env_value: Option<&str>) -> usize {
    match env_value.map(str::trim).filter(|value| !value.is_empty()) {
        None => mode_default,
        Some(value) => match value.parse::<usize>() {
            Ok(size) if size >= 1 => size,
            _ => mode_default,
        },
    }
}

/// `options='-c statement_timeout=<ms> -c lock_timeout=<ms>'` for a libpq key/value string,
/// `?options=-c%20statement_timeout%3D<ms>%20-c%20lock_timeout%3D<ms>` for a URL (the settings that are set, the statement bound
/// first). The values are in milliseconds, which is what the server's two timeouts take without a unit; a bound below a millisecond
/// is one millisecond, never 0 (0 means NO limit for both).
fn with_server_settings(
    connection: &str,
    statement: Option<Duration>,
    lock: Option<Duration>,
) -> Result<String, ConfigError> {
    if has_options_parameter(connection) {
        return Err(ConfigError::new(
            "the connection string already sets `options`; the per-connection statement_timeout and lock_timeout cannot be added to it",
        ));
    }
    let settings: Vec<(&str, u128)> = [("statement_timeout", statement), ("lock_timeout", lock)]
        .into_iter()
        .filter_map(|(name, limit)| limit.map(|limit| (name, limit.as_millis().max(1))))
        .collect();
    if connection.starts_with("postgres://") || connection.starts_with("postgresql://") {
        let sep = if connection.contains('?') { '&' } else { '?' };
        let options: Vec<String> = settings
            .iter()
            .map(|(name, ms)| format!("-c%20{name}%3D{ms}"))
            .collect();
        Ok(format!("{connection}{sep}options={}", options.join("%20")))
    } else {
        let options: Vec<String> = settings
            .iter()
            .map(|(name, ms)| format!("-c {name}={ms}"))
            .collect();
        Ok(format!("{connection} options='{}'", options.join(" ")))
    }
}

/// Is there an `options` parameter in a URL (`?options=`, `&options=`) or a key/value string (` options=`)?
fn has_options_parameter(connection: &str) -> bool {
    let lower = connection.to_ascii_lowercase();
    lower.contains("?options=")
        || lower.contains("&options=")
        || lower.starts_with("options=")
        || lower
            .split_whitespace()
            .any(|word| word.starts_with("options="))
}

/// The connection string of the backend as the driver wants it: a URL is kept, the .NET form is converted.
///
/// TLS (VEZHA-35 PG0b QA F2, closed in PG1): this adapter has no TLS to the database (`NoTls`, section 3 of the PG0b notes in
/// rust-backend/TESTING.md), so a connection string that REQUIRES TLS is refused here, loudly and at the start, instead of
/// being run in clear with the requirement dropped: `SSL Mode` = `Require` / `VerifyCA` / `VerifyFull`, `Encrypt` = true, the
/// certificate and key settings of a TLS client, and in the URL form `sslmode=require|verify-ca|verify-full`. `Disable`,
/// `Allow`, `Prefer` (which a libpq client runs in clear when the server has no TLS to offer), `Encrypt=false` and a
/// `Trust Server Certificate` that no TLS requirement goes with are accepted. The text names the KEY, never the value.
pub fn normalize_connection_string(raw: &str) -> Result<String, ConfigError> {
    if raw.starts_with("postgres://") || raw.starts_with("postgresql://") {
        refuse_tls_in_url(raw)?;
        return Ok(raw.to_string());
    }
    let kv = parse_dotnet_connection_string(raw)?;
    refuse_tls_requirement(&kv)?;
    let host = required(&kv, "host")?;
    let port = kv
        .get("port")
        .cloned()
        .unwrap_or_else(|| "5432".to_string());
    let dbname = kv
        .get("database")
        .or_else(|| kv.get("dbname"))
        .cloned()
        .ok_or_else(|| ConfigError::new("missing database in connection string"))?;
    let user = kv
        .get("username")
        .or_else(|| kv.get("user"))
        .cloned()
        .ok_or_else(|| ConfigError::new("missing username in connection string"))?;

    let mut parts = vec![
        format!("host={}", quote_value(&host)),
        format!("port={}", quote_value(&port)),
        format!("dbname={}", quote_value(&dbname)),
        format!("user={}", quote_value(&user)),
    ];
    if let Some(password) = kv.get("password") {
        parts.push(format!("password={}", quote_value(password)));
    }
    parts.push("sslmode=disable".to_string());
    Ok(parts.join(" "))
}

/// `Ok` when the connection string, in either form, asks for no TLS (see [`normalize_connection_string`]); the error names the
/// key, never the value. The backend's own normaliser of the `.NET` form (`bootstrap/config.rs`, which serves the pools that are
/// not behind this adapter yet, the metrics database) calls it so that the rule is one rule, not two.
pub fn refuse_tls_requirement_in(raw: &str) -> Result<(), ConfigError> {
    if raw.starts_with("postgres://") || raw.starts_with("postgresql://") {
        refuse_tls_in_url(raw)
    } else {
        refuse_tls_requirement(&parse_dotnet_connection_string(raw)?)
    }
}

/// What the connection string of a database that this adapter cannot give TLS to must not ask for.
fn tls_refusal(key: &str) -> ConfigError {
    let mut error = ConfigError::new(format!(
        "the connection string asks for TLS (`{key}`), which this build cannot give: the connection to the database is not \
         encrypted (no TLS connector, rust-backend/TESTING.md `VEZHA-35 PG0b`, section 3); remove it, or set `SSL Mode` to \
         `Disable`, only if a connection in clear is intended"
    ));
    error.1 = true;
    error
}

/// A key as the .NET providers spell it, compared without case, blanks, `_` and `-` (`SSL Mode`, `SslMode`, `ssl_mode`).
fn squashed(key: &str) -> String {
    key.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// The values of `SSL Mode` that ask for TLS, and the ones that do not.
fn ssl_mode_requires_tls(value: &str) -> Result<bool, ()> {
    match squashed(value).as_str() {
        "disable" | "allow" | "prefer" => Ok(false),
        "require" | "verifyca" | "verifyfull" => Ok(true),
        // a value this reader does not know could be a typo of `Require`: not run in clear on a guess
        _ => Err(()),
    }
}

/// `Encrypt` as the SQL-client style spells it: true / yes / 1 / strict ask for TLS.
fn encrypt_requires_tls(value: &str) -> Result<bool, ()> {
    match squashed(value).as_str() {
        "false" | "no" | "0" | "optional" => Ok(false),
        "true" | "yes" | "1" | "mandatory" | "strict" => Ok(true),
        _ => Err(()),
    }
}

/// A plain switch as the .NET providers spell it (`SSL=true`, `Use SSL Stream=yes`): true / yes / 1 / on ask for TLS.
fn switch_requires_tls(value: &str) -> Result<bool, ()> {
    match squashed(value).as_str() {
        "false" | "no" | "0" | "off" => Ok(false),
        "true" | "yes" | "1" | "on" => Ok(true),
        _ => Err(()),
    }
}

/// `Channel Binding` and `Gss Encryption Mode` (Npgsql 6 and later; libpq's `channel_binding` and `gssencmode` are the same
/// words): `Require` is a requirement of an encrypted or authenticated channel this build cannot give.
fn requirement_requires_tls(value: &str) -> Result<bool, ()> {
    match squashed(value).as_str() {
        "disable" | "prefer" => Ok(false),
        "require" => Ok(true),
        _ => Err(()),
    }
}

/// `SSL Negotiation` (Npgsql 9, libpq 17): `Direct` opens the connection with a TLS handshake, `Postgres` is the plain start.
fn negotiation_requires_tls(value: &str) -> Result<bool, ()> {
    match squashed(value).as_str() {
        "postgres" => Ok(false),
        "direct" => Ok(true),
        _ => Err(()),
    }
}

/// F2: the keys of the .NET form that ask for TLS are refused (see [`normalize_connection_string`]). F-6 (PG1 QA, closed at
/// the PG1 integration): so are the legacy and newer keys that ask for it without the word `Mode` (`SSL=true`,
/// `Use SSL Stream=true`, `Channel Binding=Require`, `SSL Negotiation=direct`, `Gss Encryption Mode=Require`); a value this
/// reader does not know is not run in clear on a guess, as for `SSL Mode`.
fn refuse_tls_requirement(kv: &BTreeMap<String, String>) -> Result<(), ConfigError> {
    for (key, value) in kv {
        match squashed(key).as_str() {
            "ssl" => match switch_requires_tls(value) {
                Ok(false) => {}
                Ok(true) | Err(()) => return Err(tls_refusal("SSL")),
            },
            "usesslstream" => match switch_requires_tls(value) {
                Ok(false) => {}
                Ok(true) | Err(()) => return Err(tls_refusal("Use SSL Stream")),
            },
            "channelbinding" => match requirement_requires_tls(value) {
                Ok(false) => {}
                Ok(true) | Err(()) => return Err(tls_refusal("Channel Binding")),
            },
            "gssencryptionmode" | "gssencmode" => match requirement_requires_tls(value) {
                Ok(false) => {}
                Ok(true) | Err(()) => return Err(tls_refusal("Gss Encryption Mode")),
            },
            "sslnegotiation" => match negotiation_requires_tls(value) {
                Ok(false) => {}
                Ok(true) | Err(()) => return Err(tls_refusal("SSL Negotiation")),
            },
            "sslmode" => match ssl_mode_requires_tls(value) {
                Ok(false) => {}
                Ok(true) | Err(()) => return Err(tls_refusal("SSL Mode")),
            },
            "encrypt" => match encrypt_requires_tls(value) {
                Ok(false) => {}
                Ok(true) | Err(()) => return Err(tls_refusal("Encrypt")),
            },
            // the material of a TLS client: nothing to give it to
            "sslcertificate"
            | "sslkey"
            | "sslpassword"
            | "rootcertificate"
            | "clientcertificate"
            | "clientcertificatekey"
            | "checkcertificaterevocation" => {
                return Err(tls_refusal(key));
            }
            _ => {}
        }
    }
    Ok(())
}

/// The URL form: `sslmode=require | verify-ca | verify-full` (or a value this reader does not know) in the query.
fn refuse_tls_in_url(url: &str) -> Result<(), ConfigError> {
    let Some((_, query)) = url.split_once('?') else {
        return Ok(());
    };
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        match squashed(key).as_str() {
            "sslmode" => match ssl_mode_requires_tls(value) {
                Ok(false) => {}
                Ok(true) | Err(()) => return Err(tls_refusal("sslmode")),
            },
            "sslcert" | "sslkey" | "sslrootcert" | "sslpassword" => return Err(tls_refusal(key)),
            _ => {}
        }
    }
    Ok(())
}

fn parse_dotnet_connection_string(raw: &str) -> Result<BTreeMap<String, String>, ConfigError> {
    let mut values = BTreeMap::new();
    for (index, segment) in raw.split(';').enumerate() {
        let part = segment.trim();
        if part.is_empty() {
            continue;
        }
        // the error names the POSITION of the segment (1-based, empty ones counted) and never a part of the
        // value: a password with a `;` in it splits into a segment that is a password fragment (VEZHA-253)
        let (key, value) = part.split_once('=').ok_or_else(|| {
            ConfigError::new(format!(
                "invalid connection string: segment {} has no `key=value` form",
                index + 1
            ))
        })?;
        values.insert(key.trim().to_lowercase(), value.trim().to_string());
    }
    Ok(values)
}

fn required(map: &BTreeMap<String, String>, key: &str) -> Result<String, ConfigError> {
    map.get(key)
        .cloned()
        .ok_or_else(|| ConfigError::new(format!("missing {key} in connection string")))
}

fn quote_value(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('\'', "\\'");
    format!("'{escaped}'")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_url_is_kept_as_it_is() {
        for url in [
            "postgres://u:p@h:5432/db",
            "postgresql://u@h/db?sslmode=disable",
        ] {
            assert_eq!(normalize_connection_string(url).unwrap(), url);
        }
    }

    #[test]
    fn the_dotnet_form_becomes_a_key_value_string_without_tls() {
        let got = normalize_connection_string(
            "Host=db.internal;Port=6543;Database=vezha;Username=app;Password=s3cret",
        )
        .unwrap();
        assert_eq!(
            got,
            "host='db.internal' port='6543' dbname='vezha' user='app' password='s3cret' sslmode=disable"
        );
        // the port defaults to 5432, `dbname` and `user` are accepted spellings, no password is fine
        let got = normalize_connection_string("host=h;dbname=d;user=u").unwrap();
        assert_eq!(
            got,
            "host='h' port='5432' dbname='d' user='u' sslmode=disable"
        );
    }

    #[test]
    fn a_quote_or_a_backslash_in_a_value_is_escaped() {
        let got =
            normalize_connection_string(r"Host=h;Database=d;Username=u;Password=a'b\c").unwrap();
        assert!(got.contains(r"password='a\'b\\c'"), "{got}");
    }

    #[test]
    fn a_missing_part_is_named_and_a_value_is_never_echoed() {
        for (raw, needle) in [
            ("Database=d;Username=u", "missing host"),
            ("Host=h;Username=u", "missing database"),
            ("Host=h;Database=d", "missing username"),
        ] {
            let e = normalize_connection_string(raw).unwrap_err().to_string();
            assert!(e.contains(needle), "{e}");
        }
        // a password with a `;` splits into a segment with no `=`: the error names the position, not the text
        let e =
            normalize_connection_string("Host=h;Database=d;Username=u;Password=ab;cd-secret-tail")
                .unwrap_err()
                .to_string();
        assert!(e.contains("segment 5"), "{e}");
        assert!(!e.contains("secret"), "{e}");
    }

    #[test]
    fn the_statement_timeout_goes_into_the_url_or_the_key_value_string() {
        let url = PgConfig::new("postgres://u@h/db", 2)
            .unwrap()
            .with_statement_timeout(Duration::from_millis(250))
            .dial_string()
            .unwrap();
        assert_eq!(
            url,
            "postgres://u@h/db?options=-c%20statement_timeout%3D250"
        );
        let url = PgConfig::new("postgres://u@h/db?sslmode=disable", 2)
            .unwrap()
            .with_statement_timeout(Duration::from_secs(15))
            .dial_string()
            .unwrap();
        assert_eq!(
            url,
            "postgres://u@h/db?sslmode=disable&options=-c%20statement_timeout%3D15000"
        );
        let kv = PgConfig::new("Host=h;Database=d;Username=u", 2)
            .unwrap()
            .with_statement_timeout(Duration::from_secs(1))
            .dial_string()
            .unwrap();
        assert!(kv.ends_with(" options='-c statement_timeout=1000'"), "{kv}");
        // no statement timeout: the string is untouched
        let plain = PgConfig::new("postgres://u@h/db", 2).unwrap();
        assert_eq!(plain.dial_string().unwrap(), "postgres://u@h/db");
    }

    #[test]
    fn a_connection_string_that_sets_options_refuses_the_statement_timeout() {
        for raw in [
            "postgres://u@h/db?options=-c%20work_mem%3D1MB",
            "postgres://u@h/db?sslmode=disable&options=x",
        ] {
            let c = PgConfig::new(raw, 1)
                .unwrap()
                .with_statement_timeout(Duration::from_secs(1));
            assert!(c.dial_string().is_err(), "{raw}");
        }
        // with no statement timeout it is the caller's string, used as it is
        let c = PgConfig::new("postgres://u@h/db?options=-c%20work_mem%3D1MB", 1).unwrap();
        assert!(c.dial_string().is_ok());
    }

    /// VEZHA-35 PG2c-1b (PG2c-1 QA F-2): the `lock_timeout` travels in the same `options` as the statement bound, in the startup packet.
    #[test]
    fn the_lock_timeout_goes_into_the_options_with_the_statement_timeout() {
        let both = |raw: &str| {
            PgConfig::new(raw, 2)
                .unwrap()
                .with_statement_timeout(Duration::from_secs(15))
                .with_lock_timeout(Duration::from_secs(2))
                .dial_string()
                .unwrap()
        };
        assert_eq!(
            both("postgres://u@h/db"),
            "postgres://u@h/db?options=-c%20statement_timeout%3D15000%20-c%20lock_timeout%3D2000"
        );
        assert_eq!(
            both("postgres://u@h/db?sslmode=disable"),
            "postgres://u@h/db?sslmode=disable&options=-c%20statement_timeout%3D15000%20-c%20lock_timeout%3D2000"
        );
        assert!(
            both("Host=h;Database=d;Username=u")
                .ends_with(" options='-c statement_timeout=15000 -c lock_timeout=2000'")
        );
        // the lock bound alone
        let only_lock = PgConfig::new("postgres://u@h/db", 2)
            .unwrap()
            .with_lock_timeout(Duration::from_millis(250))
            .dial_string()
            .unwrap();
        assert_eq!(
            only_lock,
            "postgres://u@h/db?options=-c%20lock_timeout%3D250"
        );
        let only_lock_kv = PgConfig::new("Host=h;Database=d;Username=u", 2)
            .unwrap()
            .with_lock_timeout(Duration::from_millis(250))
            .dial_string()
            .unwrap();
        assert!(
            only_lock_kv.ends_with(" options='-c lock_timeout=250'"),
            "{only_lock_kv}"
        );
        // a bound below a millisecond is one millisecond: `lock_timeout = 0` means NO limit
        let tiny = PgConfig::new("postgres://u@h/db", 1)
            .unwrap()
            .with_lock_timeout(Duration::from_micros(10))
            .dial_string()
            .unwrap();
        assert!(tiny.ends_with("lock_timeout%3D1"), "{tiny}");
        // a string that sets `options` refuses the lock bound as it refuses the statement bound
        for raw in [
            "postgres://u@h/db?options=-c%20work_mem%3D1MB",
            "postgres://u@h/db?sslmode=disable&options=x",
        ] {
            let c = PgConfig::new(raw, 1)
                .unwrap()
                .with_lock_timeout(Duration::from_secs(1));
            assert!(c.dial_string().is_err(), "{raw}");
        }
    }

    #[test]
    fn a_sub_millisecond_statement_timeout_is_one_millisecond_not_zero() {
        // `statement_timeout = 0` means NO limit: a limit that rounds down to it would remove the guard
        let url = PgConfig::new("postgres://u@h/db", 1)
            .unwrap()
            .with_statement_timeout(Duration::from_micros(10))
            .dial_string()
            .unwrap();
        assert!(url.ends_with("%3D1"), "{url}");
    }

    /// VEZHA-35 PG2c-5 (F-A of the PG2c-4 QA): the kernel-level guard travels in the connection string, as whole seconds, next to the
    /// `options` of the server-side bounds and independent of them; a pool without a guard dials the string it always did.
    #[test]
    fn the_socket_guard_goes_into_the_url_and_the_key_value_string() {
        let guard = SocketGuard::production();
        let guarded =
            "tcp_user_timeout=10&keepalives_idle=10&keepalives_interval=5&keepalives_retries=3";
        let url = PgConfig::new("postgres://u@h/db", 2)
            .unwrap()
            .with_socket_guard(guard)
            .dial_url()
            .unwrap();
        assert_eq!(url, format!("postgres://u@h/db?{guarded}"));
        let url = PgConfig::new("postgres://u@h/db?sslmode=disable", 2)
            .unwrap()
            .with_statement_timeout(Duration::from_secs(15))
            .with_lock_timeout(Duration::from_secs(2))
            .with_socket_guard(guard)
            .dial_url()
            .unwrap();
        assert_eq!(
            url,
            format!(
                "postgres://u@h/db?sslmode=disable&options=-c%20statement_timeout%3D15000%20-c%20lock_timeout%3D2000&{guarded}"
            )
        );
        let kv = PgConfig::new("Host=h;Database=d;Username=u", 2)
            .unwrap()
            .with_socket_guard(guard)
            .dial_url()
            .unwrap();
        assert!(
            kv.ends_with(
                " tcp_user_timeout=10 keepalives_idle=10 keepalives_interval=5 keepalives_retries=3"
            ),
            "{kv}"
        );
        // no guard: exactly the string of before
        let plain = PgConfig::new("postgres://u@h/db", 2).unwrap();
        assert_eq!(plain.socket_guard, None);
        assert_eq!(plain.dial_url().unwrap(), "postgres://u@h/db");
        assert_eq!(plain.dial_url().unwrap(), plain.dial_string().unwrap());
    }

    /// A key the connection string sets itself is the operator's: it is not added a second time (a repeated key would leave the winner
    /// to the driver) and it is not changed, whatever it says (`keepalives_idle=0`, a longer idle time, upper case).
    #[test]
    fn a_key_the_operator_sets_is_left_alone() {
        let guard = SocketGuard::production();
        let url = PgConfig::new("postgres://u@h/db?keepalives_idle=60&TCP_USER_TIMEOUT=0", 1)
            .unwrap()
            .with_socket_guard(guard)
            .dial_url()
            .unwrap();
        assert_eq!(
            url,
            "postgres://u@h/db?keepalives_idle=60&TCP_USER_TIMEOUT=0&keepalives_interval=5&keepalives_retries=3"
        );
        // (a libpq key/value string as the normaliser makes it from the .NET form: the function that adds the keys, directly)
        let kv = with_socket_guard(
            "host=h dbname=d user=u keepalives_retries=9 tcp_user_timeout=3",
            &guard,
        );
        assert!(
            kv.ends_with(" keepalives_idle=10 keepalives_interval=5"),
            "{kv}"
        );
        assert_eq!(kv.matches("keepalives_retries=").count(), 1, "{kv}");
        assert_eq!(kv.matches("tcp_user_timeout=").count(), 1, "{kv}");
        // `keepalives=0` (keepalive off) is a different key from `keepalives_idle`, and does not hide it
        let off = PgConfig::new("postgres://u@h/db?keepalives=0", 1)
            .unwrap()
            .with_socket_guard(guard)
            .dial_url()
            .unwrap();
        assert!(off.contains("&keepalives_idle=10"), "{off}");
    }

    /// The numbers are the owner's decision in ONE place and a test pins them: `tcp_user_timeout` is the connect bound (a network that has
    /// not acknowledged a statement for as long as a connect may try is a black hole) and under the repositories' 15 s statement bound;
    /// an idle connection behind a hole is found within `idle + retries x interval` (25 s); a value below a second is one second (`0`
    /// means "the default" to the driver and would remove the guard).
    #[test]
    fn the_production_guard_is_tied_to_the_pool_bounds() {
        let g = SocketGuard::production();
        assert_eq!(g.tcp_user_timeout, DEFAULT_CONNECT_TIMEOUT);
        assert!(g.tcp_user_timeout < Duration::from_secs(15));
        assert_eq!(g.keepalive_idle, Duration::from_secs(10));
        assert_eq!(g.keepalive_interval, Duration::from_secs(5));
        assert_eq!(g.keepalive_retries, 3);
        let worst = g.keepalive_idle + g.keepalive_interval * g.keepalive_retries;
        assert_eq!(worst, Duration::from_secs(25));
        let tiny = SocketGuard {
            tcp_user_timeout: Duration::from_millis(10),
            keepalive_idle: Duration::ZERO,
            keepalive_interval: Duration::from_millis(1),
            keepalive_retries: 0,
        };
        assert!(tiny.parameters().iter().all(|(_, seconds)| *seconds == 1));
    }

    #[test]
    fn the_defaults_are_the_in_tree_values() {
        let c = PgConfig::new("postgres://u@h/db", 0).unwrap();
        assert_eq!(c.max_size, 1, "a pool of zero connections is raised to one");
        assert_eq!(c.acquire_timeout, Duration::from_secs(5));
        assert_eq!(c.connect_timeout, Duration::from_secs(10));
        assert_eq!(c.unauthenticated_timeout, Duration::from_secs(2));
        assert_eq!(c.max_lifetime, Duration::from_secs(30 * 60));
        assert_eq!(c.reconnect_backoff, Duration::from_secs(3));
        assert_eq!(c.statement_timeout, None);
        assert_eq!(
            c.lock_timeout, None,
            "no lock bound unless a pool asks for it"
        );
    }

    #[test]
    fn debug_never_prints_the_connection_string() {
        let c = PgConfig::new("postgres://app:hunter2@h/db", 3).unwrap();
        let shown = format!("{c:?}");
        assert!(
            !shown.contains("hunter2") && !shown.contains("postgres://"),
            "{shown}"
        );
    }

    #[test]
    fn max_size_from_the_environment_text() {
        assert_eq!(resolve_max_size(10, None), 10);
        assert_eq!(resolve_max_size(10, Some("  ")), 10);
        assert_eq!(resolve_max_size(10, Some(" 7 ")), 7);
        assert_eq!(
            resolve_max_size(10, Some("0")),
            10,
            "zero would never hand a connection out"
        );
        assert_eq!(resolve_max_size(10, Some("many")), 10);
        assert_eq!(resolve_max_size(10, Some("-3")), 10);
    }

    /// F-3: the refusal of TLS is told apart from every other problem of a string (the metrics pool of the business API treats
    /// them differently), and its `Debug` is its text only (a bare `true` of the flag would read like the value of `Encrypt=true`).
    #[test]
    fn a_tls_refusal_is_told_apart_and_prints_no_flag() {
        for asks in [
            "Encrypt=true",
            "SSL Mode=Require",
            "SSL=true",
            "Channel Binding=Require",
        ] {
            let raw = format!("Host=h;Database=d;Username=u;{asks}");
            let refusal = normalize_connection_string(&raw).unwrap_err();
            assert!(refusal.is_tls_refusal(), "{asks}");
            assert!(
                refuse_tls_requirement_in(&raw)
                    .unwrap_err()
                    .is_tls_refusal(),
                "{asks}"
            );
            let shown = format!("{refusal:?}");
            assert!(shown.starts_with("ConfigError(\""), "{shown}");
            assert!(
                !shown.contains("true") && !shown.contains("false"),
                "{asks}: {shown}"
            );
        }
        for other in [
            "Host=h;Database=d;Username=u;nokeyvalue",
            "Database=d;Username=u",
            "Host=h;Username=u",
        ] {
            let error = normalize_connection_string(other).unwrap_err();
            assert!(!error.is_tls_refusal(), "{other}: {error}");
        }
        // the URL form
        let url = normalize_connection_string("postgres://u@h/d?sslmode=require").unwrap_err();
        assert!(url.is_tls_refusal());
    }
}
