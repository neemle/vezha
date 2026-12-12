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
//!
//! **What the operator should configure on the SERVER side (the owner recommendation of VEZHA-35 PG2c-8; the measurements are in
//! `rust-backend/TESTING.md`, `## VEZHA-35 PG2c-7` and `## VEZHA-35 PG2c-8`).** The pools send the server's dead-client detection in the
//! startup `options` of every connection ([`ServerKeepalive`]); the better place for it is the Postgres configuration of the stack, which
//! then holds for EVERY client of that server and for a connection string that sets `options` of its own (such a string keeps its own set
//! and the pools say so at the start: [`disabled_bounds`]). The configuration should list exactly these four settings and no other:
//! `tcp_keepalives_idle = 10`, `tcp_keepalives_interval = 5`, `tcp_keepalives_count = 3` (the three `tcp_keepalives_*`) and
//! `tcp_user_timeout = 30000` (milliseconds). Three things the operator must know: a pooler in front of the database (PgBouncer) refuses
//! startup `options` unless it is told to ignore them (`ignore_startup_parameters = options`, and its own server-side keepalive settings are
//! its own); the startup `options` parameter and `tcp_user_timeout` as a server setting need PostgreSQL 12 or newer (an older server
//! refuses every connection with `unrecognized configuration parameter`); and `tcp_user_timeout` on the server also ends a healthy but
//! SLOW reader (a `pg_dump` or `COPY .. TO STDOUT` piped to a consumer that stops reading for 30 s: F-1 of the PG2c-7 QA), which is why it
//! is a decision of the owner of the server and not a default of this crate.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use crate::conn_url;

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

/// How long a connection may stay without ANY answer from the database while something is waiting for one, before the kernel closes it
/// (`TCP_USER_TIMEOUT`, the connection string's `tcp_user_timeout`): **30 s** (VEZHA-35 PG2c-6, F-2 of the PG2c-5 QA; it was 10 s in
/// PG2c-5, and the kernel's own bound is `tcp_retries2`, about 15 minutes). A network that has been silent for that long is a black
/// hole, not a slow one, and the statement then ends with a closed connection, which the port maps to a retryable error.
///
/// Why 30 and not 10 (the measurements are in `## VEZHA-35 PG2c-6` of rust-backend/TESTING.md): once a user timeout is set the kernel
/// ignores the number of keepalive probes and closes the connection at the first probe timer that finds MORE than the user timeout of
/// silence with a probe outstanding. With a user timeout that is not above `keepalives_idle` that is the timer after probe 1, so ONE lost
/// probe ended a running statement at 15 s and a hole of 8 s that was healed at 8 s ended a statement in flight at 10.4 s. With 30 s a hole
/// of up to 12 s ends nothing (the retransmissions and the probes that come after it get through) and a hole that lasts ends the
/// statement at about 30 s. The value is deliberately ABOVE the connect bound ([`DEFAULT_CONNECT_TIMEOUT`], 10 s), the session tick's 10 s and
/// the repositories' 15 s `statement_timeout` (a server-side bound cannot fire when the packets never arrive; in a hole this is the one
/// that ends the statement). A caller with a deadline of its own is not made to wait for it: dropping its call closes the connection
/// (the pool condemns a connection that was under a statement); what waits is a call without one, and the place of the pool it holds.
pub const DEFAULT_TCP_USER_TIMEOUT: Duration = Duration::from_secs(30);
/// Seconds of silence after which the kernel probes a connection (`keepalives_idle`): 10 s. A statement that was sent and
/// ACKNOWLEDGED before a black hole began has no data in flight, so the retransmission timer never fires for it; the answer that never
/// comes is found by the probes: the first after 10 s of silence, then one every [`DEFAULT_KEEPALIVE_INTERVAL`], and the connection is
/// closed at the first probe timer that finds [`DEFAULT_TCP_USER_TIMEOUT`] of silence with a probe outstanding, that is about 30 s after
/// the last packet that arrived. The number of probes ([`DEFAULT_KEEPALIVE_RETRIES`]) is NOT what ends it where the kernel has the user
/// timeout (Linux), it only counts where it has not.
pub const DEFAULT_KEEPALIVE_IDLE: Duration = Duration::from_secs(10);
/// Seconds between two keepalive probes (`keepalives_interval`): 5 s.
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
/// Unanswered keepalive probes after which the connection is dropped (`keepalives_retries`): 3.
pub const DEFAULT_KEEPALIVE_RETRIES: u32 = 3;

/// The SERVER's half of the dead-client detection (VEZHA-35 PG2c-7, F-4 of the PG2c-6 QA): the server-side settings
/// `tcp_keepalives_idle`, `tcp_keepalives_interval`, `tcp_keepalives_count` and `tcp_user_timeout` of every connection of the pool, sent
/// in the startup `options` (`-c name=value`, no SQL). They are user-settable parameters: a plain role may set them for its own
/// session, no change of the server's configuration is needed.
///
/// Why: the client's kernel closes a connection a network has swallowed at 30 s ([`SocketGuard`]), but its RST dies in the same hole,
/// and the SERVER learns of the dead client only by its own keepalive, which is the operating system's default of two hours
/// (`tcp_keepalives_idle = 0`). A black hole of more than 30 s therefore left an ORPHAN backend for every connection of the pool: four
/// pools of 22 through a 45 s hole left 172 of 176 backends two hours after (the PG2c-6 QA, F-4), against a `max_connections` the
/// connection accounting sized for one backend per connection. With these settings the server closes a backend whose client does not
/// answer after the same four probes and 30 s as the client does.
///
/// A value of zero leaves its setting OUT of the options (the server's own default stays: "off", as `0` means for the server). The
/// settings are part of the same `options` parameter as the statement and lock bounds ([`PgConfig::dial_string`]); a connection string
/// that sets `options` itself is the operator's and gets none of them (the server-side bounds are refused for it, these are skipped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerKeepalive {
    /// `tcp_keepalives_idle`: the server probes a connection after this much silence.
    pub idle: Duration,
    /// `tcp_keepalives_interval`: the time between two probes.
    pub interval: Duration,
    /// `tcp_keepalives_count`: unanswered probes after which the connection is dropped.
    pub count: u32,
    /// `tcp_user_timeout`: data the server sent and nobody acknowledged for this long closes the connection.
    pub user_timeout: Duration,
}

impl ServerKeepalive {
    /// The production values: the same numbers as the client's guard ([`SocketGuard::production`]), so that both ends of a swallowed
    /// connection give it up at about the same time (30 s).
    pub const fn production() -> Self {
        Self {
            idle: DEFAULT_KEEPALIVE_IDLE,
            interval: DEFAULT_KEEPALIVE_INTERVAL,
            count: DEFAULT_KEEPALIVE_RETRIES,
            user_timeout: DEFAULT_TCP_USER_TIMEOUT,
        }
    }

    /// The `(name, value)` pairs of the `options`, in the units the server takes without a suffix (seconds, a count, milliseconds); a
    /// value that is not zero is never rounded down to zero (that would switch the setting off), and a zero is left out.
    pub fn settings(&self) -> Vec<(&'static str, u64)> {
        let seconds = |d: Duration| if d.is_zero() { 0 } else { d.as_secs().max(1) };
        let millis = |d: Duration| {
            if d.is_zero() {
                0
            } else {
                u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1)
            }
        };
        [
            ("tcp_keepalives_idle", seconds(self.idle)),
            ("tcp_keepalives_interval", seconds(self.interval)),
            ("tcp_keepalives_count", u64::from(self.count)),
            ("tcp_user_timeout", millis(self.user_timeout)),
        ]
        .into_iter()
        .filter(|(_, value)| *value != 0)
        .collect()
    }
}

/// The kernel-level guard of a connection to the database: `tcp_user_timeout` and TCP keepalive (idle, interval, retries), sent in
/// the connection string the driver dials (whole seconds; no SQL, no environment variable). The pools' own bounds (acquire, connect,
/// recycle) are timers of THIS process; none of them ends a statement whose packets a network swallowed, so the guard is what gives
/// the connection, and the place of the pool it holds, back (VEZHA-35 PG2c-5, F-A of the PG2c-4 QA). A key the connection string
/// already sets is the operator's and is left as it is.
///
/// Since PG2c-7 the guard also carries the SERVER's half ([`ServerKeepalive`], `server`): the production guard is the production
/// settings of both ends of the connection, so a pool that has a guard cannot forget the server side.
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
    /// The server's own detection of a dead client, sent in the startup `options` ([`ServerKeepalive`]), or `None`.
    pub server: Option<ServerKeepalive>,
}

impl SocketGuard {
    /// The production values ([`DEFAULT_TCP_USER_TIMEOUT`], [`DEFAULT_KEEPALIVE_IDLE`], [`DEFAULT_KEEPALIVE_INTERVAL`],
    /// [`DEFAULT_KEEPALIVE_RETRIES`], and the server's half, [`ServerKeepalive::production`]).
    pub const fn production() -> Self {
        Self {
            tcp_user_timeout: DEFAULT_TCP_USER_TIMEOUT,
            keepalive_idle: DEFAULT_KEEPALIVE_IDLE,
            keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
            keepalive_retries: DEFAULT_KEEPALIVE_RETRIES,
            server: Some(ServerKeepalive::production()),
        }
    }

    /// How many probes the kernel sends, and after how much silence it closes a connection that nobody answers, with these numbers
    /// (VEZHA-35 PG2c-6, F-2 of the PG2c-5 QA): a MODEL of what the kernel was MEASURED to do (`real_netfault_*`, on both address
    /// families), so that the numbers cannot be changed to a pair that makes the keepalive inert without a test going red. The probe
    /// timer fires at `idle`, `idle + interval`, `idle + 2 x interval`, ...; the first fires a probe, and with a user timeout the kernel
    /// closes the connection at the first LATER timer at which the silence is at least `tcp_user_timeout` (the count of probes does not
    /// matter then). So a user timeout not above `idle` closes at the timer after the first probe (`idle + interval`: 15 s with the
    /// numbers of PG2c-5, one lost probe), and the production 30 s closes at `idle + 4 x interval` = 30 s after four probes. Returns
    /// `(probes sent before the close, silence at the close)`.
    pub fn probes_and_silence_before_close(&self) -> (u64, Duration) {
        let [(_, user_timeout), (_, idle), (_, interval), _] = self.parameters();
        let later_timers = if user_timeout > idle {
            (user_timeout - idle).div_ceil(interval).max(1)
        } else {
            1
        };
        (
            later_timers,
            Duration::from_secs(idle + later_timers * interval),
        )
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
    /// The counters the pool's connections report to ([`PoolActivity`]), or `None`: the pool makes its own (`PgPool::activity`). A caller
    /// that builds the pool through another constructor (a repository set) and wants to read its counters hands them in
    /// ([`with_activity`](Self::with_activity)).
    pub activity: Option<std::sync::Arc<crate::activity::PoolActivity>>,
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
            activity: None,
        })
    }

    /// The same with the counters its connections report to (see [`PoolActivity`]).
    #[must_use]
    pub fn with_activity(
        mut self,
        activity: std::sync::Arc<crate::activity::PoolActivity>,
    ) -> Self {
        self.activity = Some(activity);
        self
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
    ///
    /// Since PG2c-7 the `options` also carry the SERVER's dead-client detection of the pool's [`SocketGuard`] ([`ServerKeepalive`]:
    /// `tcp_keepalives_idle`, `tcp_keepalives_interval`, `tcp_keepalives_count`, `tcp_user_timeout`), merged into the same parameter
    /// after the bounds. A string that sets `options` itself keeps them as they are: the bounds are refused for it (as before), the
    /// dead-client detection is skipped (the operator's `options` win, the pool still starts).
    pub fn dial_string(&self) -> Result<String, ConfigError> {
        let keepalive = self
            .socket_guard
            .and_then(|guard| guard.server)
            .map(|server| server.settings())
            .unwrap_or_default();
        if self.statement_timeout.is_none() && self.lock_timeout.is_none() && keepalive.is_empty() {
            return Ok(self.connection.clone());
        }
        with_server_settings(
            &self.connection,
            self.statement_timeout,
            self.lock_timeout,
            &keepalive,
        )
    }

    /// The bounds this pool would set that the operator's connection string disables (see [`disabled_bounds`]): names and causes, never a
    /// value. Empty for a string that leaves the pool's bounds alone. Not part of [`dial_url`](Self::dial_url): a string that sets `options`
    /// still builds a pool (a start that worked before the bounds existed must keep working); this is what the composition root says about it.
    pub fn disabled_bounds(&self) -> Vec<DisabledBound> {
        disabled_bounds(
            &self.connection,
            self.socket_guard.as_ref(),
            self.statement_timeout,
            self.lock_timeout,
        )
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

/// `connection` with the guard's keys that it does not set itself: `key=seconds` after a `?` or an `&` for a URL (see
/// [`push_url_parameter`]), ` key=seconds` for a key/value string. An operator's own value (including `keepalives_idle=0` or a longer
/// one) is left alone.
fn with_socket_guard(connection: &str, guard: &SocketGuard) -> String {
    let mut dial = connection.to_string();
    if conn_url::is_url(connection) {
        // a URL the driver cannot read is refused by the driver with or without the guard (and refused at the construction of the
        // configuration, `normalize_connection_string`): nothing is added to it
        let Ok(url) = conn_url::parse(connection) else {
            return dial;
        };
        let mut separator = url.separator();
        for (key, seconds) in guard.parameters() {
            if url.keys().any(|name| name.eq_ignore_ascii_case(key)) {
                continue;
            }
            dial.push_str(separator);
            dial.push_str(&format!("{key}={seconds}"));
            separator = "&";
        }
        return dial;
    }
    for (key, seconds) in guard.parameters() {
        if names_parameter(&dial, key) {
            continue;
        }
        dial.push_str(&format!(" {key}={seconds}"));
    }
    dial
}

/// Does the connection string SET the parameter `key`: a key of the query of a URL, a key of a libpq key/value string (a word before
/// its `=`, quoted values skipped)? The rule of the guard's keys, of `options`, and (through [`names_connection_parameter`]) of the
/// backend's own pool, which dials with the same guard: ONE rule, read like the driver reads the string, so that the text of a key inside
/// a VALUE (an application name, a password, a quoted value) is not a key and never makes the guard skip a setting (VEZHA-35 PG2c-6,
/// F-4 of the PG2c-5 QA).
///
/// A URL is read by the parser of [`conn_url`], which is the driver's own sequence (userinfo up to the first `@`, host, path, query; no
/// fragment) and decodes a key as the driver does (VEZHA-35 PG2c-7: a raw `?` or `#` in a password or a value no longer moves the
/// query, `keepalives%5Fidle` is the operator's `keepalives_idle`). The match is ASCII case-insensitive: an upper-case key is not a key
/// the driver knows, it refuses the string, with or without the guard.
fn names_parameter(connection: &str, key: &str) -> bool {
    parameter_keys(connection)
        .iter()
        .any(|name| name.eq_ignore_ascii_case(key))
}

/// The keys of the connection string (see [`names_parameter`]): decoded for a URL, as written for a key/value string.
fn parameter_keys(connection: &str) -> Vec<String> {
    parameter_pairs(connection)
        .into_iter()
        .map(|(key, _)| key)
        .collect()
}

/// The `(key, value)` pairs of the connection string, in order, read by the one rule of [`names_parameter`]: decoded for a URL (the value
/// lossily), the key as written and the value unquoted and unescaped for a libpq key/value string. A string the reader cannot read has no
/// pairs (the driver refuses it at the first dial). VEZHA-35 PG2c-8: the values are what [`disabled_bounds`] reads (a zero).
fn parameter_pairs(connection: &str) -> Vec<(String, String)> {
    if conn_url::is_url(connection) {
        return conn_url::parse(connection)
            .map(|url| url.pairs().to_vec())
            .unwrap_or_default();
    }
    // libpq key/value: `key = value` pairs separated by whitespace; a value is a run of non-blanks or `'...'` with `\` escapes
    let chars: Vec<char> = connection.chars().collect();
    let mut keys = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        while at < chars.len() && chars[at].is_whitespace() {
            at += 1;
        }
        let start = at;
        while at < chars.len() && chars[at] != '=' && !chars[at].is_whitespace() {
            at += 1;
        }
        if at == start {
            break;
        }
        let key: String = chars[start..at].iter().collect();
        while at < chars.len() && chars[at].is_whitespace() {
            at += 1;
        }
        if at >= chars.len() || chars[at] != '=' {
            // a word without `=` is no pair (the driver refuses the string); it is not a key either
            continue;
        }
        at += 1;
        while at < chars.len() && chars[at].is_whitespace() {
            at += 1;
        }
        let mut value = String::new();
        // `\x` is the character `x` (a quote, a backslash, a blank); a trailing lone `\` is dropped
        let mut take = |at: &mut usize| {
            if chars[*at] == '\\' {
                if let Some(next) = chars.get(*at + 1) {
                    value.push(*next);
                }
                *at += 2;
            } else {
                value.push(chars[*at]);
                *at += 1;
            }
        };
        if at < chars.len() && chars[at] == '\'' {
            at += 1;
            while at < chars.len() && chars[at] != '\'' {
                take(&mut at);
            }
            at += 1;
        } else {
            while at < chars.len() && !chars[at].is_whitespace() {
                take(&mut at);
            }
        }
        keys.push((key, value));
    }
    keys
}

/// [`names_parameter`] for another crate of the process: the backend's in-tree pool asks the same question of the same string with the
/// same rule as the adapter's pools do.
pub fn names_connection_parameter(connection: &str, key: &str) -> bool {
    names_parameter(connection, key)
}

/// Where a bound that the operator's connection string switched off would have been set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundSide {
    /// The SERVER's side: a startup `options` setting (`-c name=value`): the dead-client detection and the statement and lock bounds.
    Server,
    /// The CLIENT's side: a kernel socket option of the connection (`tcp_user_timeout`, the keepalive keys of the connection string).
    Client,
}

/// Why a bound is not in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundCause {
    /// The connection string sets `options` itself, and an operator's `options` replace the pool's whole set (a second `options`
    /// parameter would leave the winner to the driver): the bound is not in the operator's text.
    NotInOperatorOptions,
    /// The operator's own text sets it to zero, which every one of these settings reads as "off" (or "the system default").
    SetToZero,
}

/// One bound the pool would set that the operator's connection string disables (VEZHA-35 PG2c-8, F-4 / owner recommendation of the PG2c-7
/// QA: a string with its own `options` used to be accepted silently, and the connections lost the server's dead-client detection with no
/// line in the log). Holds names and causes only: **never a value, a host or any part of the string** (a password may be in any part).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisabledBound {
    /// The setting: `tcp_keepalives_idle`, `tcp_keepalives_interval`, `tcp_keepalives_count`, `tcp_user_timeout`, `statement_timeout`,
    /// `lock_timeout` on the server's side; `tcp_user_timeout`, `keepalives_idle`, `keepalives_interval`, `keepalives_retries`,
    /// `keepalives` on the client's.
    pub name: &'static str,
    pub side: BoundSide,
    pub cause: BoundCause,
}

impl fmt::Display for DisabledBound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let side = match self.side {
            BoundSide::Server => "server options",
            BoundSide::Client => "client socket",
        };
        let cause = match self.cause {
            BoundCause::NotInOperatorOptions => "the connection string sets its own `options`",
            BoundCause::SetToZero => "the connection string sets it to 0",
        };
        write!(f, "{} ({side}: {cause})", self.name)
    }
}

/// The bounds that `connection` DISABLES out of the ones the pool would set with `guard` (and, for a repositories' pool, the per-connection
/// `statement` and `lock` bounds): the SERVER's `options` (the string sets `options` itself, so the pool's are not sent, and the operator's
/// text does not set the name, or sets it to 0) and the CLIENT's kernel guard (a key of the string that sets one of the four to 0, or
/// `keepalives=0`). An operator who sets a name to a value other than zero has taken the bound into their own hands: it is not reported.
///
/// Pure, and independent of any logging: the composition root decides when and how often to say it (`pg_bounds_warning` of the backend).
/// The order is the server's settings in the order the pool sends them, then the client's.
pub fn disabled_bounds(
    connection: &str,
    guard: Option<&SocketGuard>,
    statement: Option<Duration>,
    lock: Option<Duration>,
) -> Vec<DisabledBound> {
    let pairs = parameter_pairs(connection);
    let mut found = Vec::new();
    // the server's half: only an operator's `options` can stand in the way (the pool adds its own parameter otherwise)
    let operator_options: Vec<&str> = pairs
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("options"))
        .map(|(_, value)| value.as_str())
        .collect();
    if !operator_options.is_empty() {
        let operator: Vec<(String, String)> = operator_options
            .iter()
            .flat_map(|text| options_settings(text))
            .collect();
        let mut wanted: Vec<&'static str> = Vec::new();
        if statement.is_some() {
            wanted.push("statement_timeout");
        }
        if lock.is_some() {
            wanted.push("lock_timeout");
        }
        wanted.extend(
            guard
                .and_then(|guard| guard.server)
                .map(|server| server.settings())
                .unwrap_or_default()
                .into_iter()
                .map(|(name, _)| name),
        );
        for name in wanted {
            // the last setting of a name wins, as on the server
            let cause = match operator.iter().rev().find(|(set, _)| set == name) {
                None => Some(BoundCause::NotInOperatorOptions),
                Some((_, value)) if is_zero_setting(value) => Some(BoundCause::SetToZero),
                Some(_) => None,
            };
            if let Some(cause) = cause {
                found.push(DisabledBound {
                    name,
                    side: BoundSide::Server,
                    cause,
                });
            }
        }
    }
    // the client's half: a key the operator set to zero (the pool leaves an operator's key alone, so the zero stands)
    let zero_value = |key: &str| {
        pairs
            .iter()
            .rev()
            .find(|(name, _)| name.eq_ignore_ascii_case(key))
            .is_some_and(|(_, value)| is_zero_setting(value))
    };
    let Some(guard) = guard else {
        return found;
    };
    for (key, _) in guard.parameters() {
        if zero_value(key) {
            found.push(DisabledBound {
                name: key,
                side: BoundSide::Client,
                cause: BoundCause::SetToZero,
            });
        }
    }
    // `keepalives=0` switches TCP keepalive off whatever the three keepalive keys say
    if zero_value("keepalives") {
        found.push(DisabledBound {
            name: "keepalives",
            side: BoundSide::Client,
            cause: BoundCause::SetToZero,
        });
    }
    found
}

/// A server setting's value that means "off" or "the default" (`0`, `0s`, `0ms`, `00`): a run of digits that are all zero, with or without
/// a unit. A value that is not a number is not zero (the operator wrote something; the server will say if it is wrong).
fn is_zero_setting(value: &str) -> bool {
    let digits: String = value
        .trim()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    // (`0.5` is not zero: the server refuses a fraction, it does not read it as an off switch)
    let fraction = value.trim()[digits.len()..].starts_with('.');
    !digits.is_empty() && !fraction && digits.chars().all(|c| c == '0')
}

/// The `(name, value)` settings of a startup `options` text as the server reads them: `-c name=value`, `-cname=value` and
/// `--name=value`, separated by blanks (a `\` makes the next character plain, so `\ ` is a blank inside a value). Names are lower case with
/// `-` read as `_`; anything else in the text (a flag, a word with no `=`) is ignored.
fn options_settings(text: &str) -> Vec<(String, String)> {
    // split at blanks that are not escaped, resolving the escapes
    let mut words: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                current.push(next);
                in_word = true;
            }
        } else if c.is_whitespace() {
            if in_word {
                words.push(std::mem::take(&mut current));
                in_word = false;
            }
        } else {
            current.push(c);
            in_word = true;
        }
    }
    if in_word {
        words.push(current);
    }
    let mut settings = Vec::new();
    let mut words = words.into_iter();
    while let Some(word) = words.next() {
        let assignment = if word == "-c" {
            words.next()
        } else if let Some(rest) = word.strip_prefix("-c") {
            Some(rest.to_string())
        } else {
            word.strip_prefix("--").map(str::to_string)
        };
        if let Some((name, value)) = assignment.as_deref().and_then(|a| a.split_once('=')) {
            settings.push((
                name.trim().to_ascii_lowercase().replace('-', "_"),
                value.trim().to_string(),
            ));
        }
    }
    settings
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
///
/// `keepalive` are the server-side dead-client settings ([`ServerKeepalive::settings`]), appended after the bounds in the same
/// parameter (the unit of a value is the server's: seconds, a count, milliseconds). A string that already sets `options` takes no
/// bound (an error, as since PG0b); with only `keepalive` to add it is returned as it is.
fn with_server_settings(
    connection: &str,
    statement: Option<Duration>,
    lock: Option<Duration>,
    keepalive: &[(&'static str, u64)],
) -> Result<String, ConfigError> {
    let url = if conn_url::is_url(connection) {
        match conn_url::parse(connection) {
            Ok(url) => Some(url),
            // a URL the driver cannot read is refused by the driver at the first dial, with or without the bounds: it is passed on
            // untouched (never dialled, so never dialled unbounded), exactly as before PG2c-7
            Err(_) => return Ok(connection.to_string()),
        }
    } else {
        None
    };
    if has_options_parameter(connection) {
        if statement.is_none() && lock.is_none() {
            return Ok(connection.to_string());
        }
        return Err(ConfigError::new(
            "the connection string already sets `options`; the per-connection statement_timeout and lock_timeout cannot be added to it",
        ));
    }
    let settings: Vec<(&str, u128)> = [("statement_timeout", statement), ("lock_timeout", lock)]
        .into_iter()
        .filter_map(|(name, limit)| limit.map(|limit| (name, limit.as_millis().max(1))))
        .chain(
            keepalive
                .iter()
                .map(|(name, value)| (*name, u128::from(*value))),
        )
        .collect();
    if let Some(url) = url {
        let options: Vec<String> = settings
            .iter()
            .map(|(name, value)| format!("-c%20{name}%3D{value}"))
            .collect();
        Ok(format!(
            "{connection}{}options={}",
            url.separator(),
            options.join("%20")
        ))
    } else {
        let options: Vec<String> = settings
            .iter()
            .map(|(name, ms)| format!("-c {name}={ms}"))
            .collect();
        Ok(format!("{connection} options='{}'", options.join(" ")))
    }
}

/// Is there an `options` parameter in a URL (`?options=`, `&options=`) or a key/value string (a key `options`): by the one rule of
/// [`names_parameter`] (the text `options=` inside a quoted password is not a key).
fn has_options_parameter(connection: &str) -> bool {
    names_parameter(connection, "options")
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

/// The URL form: `sslmode=require | verify-ca | verify-full` (or a value this reader does not know) in the query. The query is the
/// driver's (PG2c-7: [`conn_url`], not a split at the first `?`): a raw `?` in a password is not the start of one. A URL that has no
/// structure (a parameter without `=`, a garbled host literal) is not judged here: the driver refuses it at the first dial, so no TLS
/// requirement of it can be run in clear.
///
/// **`sslnegotiation` (VEZHA-35 PG2c-8, F-2 of the PG2c-7 QA)**: the only value this build can run is `postgres` (the plain start, then
/// the server's answer to the SSL request). `direct` opens the connection with a TLS handshake that this build has no connector for, and
/// the driver of this version ignores it and connects in clear, so a string that asks for it ran in clear with the requirement dropped.
/// It is refused HERE with a [`ConfigError::is_tls_refusal`] error that names the key, never the value, in every pool and before any
/// dial: see [`refuse_ssl_negotiation_in_url`]. The match is exact, as the driver's own (`postgres` and `direct`, lower case, no
/// blanks): a different spelling is a string the driver would refuse, and it is refused here first. A repeated key is refused if ANY of
/// its values is not `postgres` (the driver takes the last, so `postgres` then `direct` is `direct`).
fn refuse_tls_in_url(url: &str) -> Result<(), ConfigError> {
    let Ok(parsed) = conn_url::parse(url) else {
        return Ok(());
    };
    for (key, value) in parsed.pairs() {
        match squashed(key).as_str() {
            "sslmode" => match ssl_mode_requires_tls(value) {
                Ok(false) => {}
                Ok(true) | Err(()) => return Err(tls_refusal("sslmode")),
            },
            "sslnegotiation" => refuse_ssl_negotiation(value)?,
            "sslcert" | "sslkey" | "sslrootcert" | "sslpassword" => return Err(tls_refusal(key)),
            _ => {}
        }
    }
    Ok(())
}

/// The URL form's `sslnegotiation` alone (the rule of [`refuse_tls_requirement_in`] for that one key), for a pool that has no other URL
/// gate: the backend's in-tree normaliser returns a URL as it is, and a URL that asks for `sslnegotiation=direct` was connected IN CLEAR
/// by the driver (F-2 of the PG2c-7 QA). A string that is not a URL, or a URL this reader cannot read (the driver refuses it at the
/// first dial), is not judged here. `Err` names the key and never the value.
pub fn refuse_ssl_negotiation_in_url(raw: &str) -> Result<(), ConfigError> {
    if !conn_url::is_url(raw) {
        return Ok(());
    }
    let Ok(parsed) = conn_url::parse(raw) else {
        return Ok(());
    };
    for (key, value) in parsed.pairs() {
        if squashed(key) == "sslnegotiation" {
            refuse_ssl_negotiation(value)?;
        }
    }
    Ok(())
}

/// `Ok` for exactly `postgres`, the one negotiation this build can run; every other value (`direct`, another case, blanks, empty, text
/// the driver does not know) is the typed TLS refusal.
fn refuse_ssl_negotiation(value: &str) -> Result<(), ConfigError> {
    if value == "postgres" {
        Ok(())
    } else {
        Err(tls_refusal("sslnegotiation"))
    }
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

    /// The server-side dead-client settings of the production guard as they stand in the `options` of a URL (PG2c-7).
    const SERVER_OPTIONS: &str = "-c%20tcp_keepalives_idle%3D10%20-c%20tcp_keepalives_interval%3D5%20-c%20tcp_keepalives_count%3D3%20-c%20tcp_user_timeout%3D30000";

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
    ///
    /// VEZHA-35 PG2c-7 (F-4 of the PG2c-6 QA; rulebook 701.1, flipped): the production guard carries the SERVER's half too, so the
    /// string a guarded pool dials has `options` with the four server-side dead-client settings in front of the client's keys; the
    /// strings below are the PG2c-6 strings plus that parameter.
    #[test]
    fn the_socket_guard_goes_into_the_url_and_the_key_value_string() {
        let guard = SocketGuard::production();
        let guarded =
            "tcp_user_timeout=30&keepalives_idle=10&keepalives_interval=5&keepalives_retries=3";
        let url = PgConfig::new("postgres://u@h/db", 2)
            .unwrap()
            .with_socket_guard(guard)
            .dial_url()
            .unwrap();
        assert_eq!(
            url,
            format!("postgres://u@h/db?options={SERVER_OPTIONS}&{guarded}")
        );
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
                "postgres://u@h/db?sslmode=disable&options=-c%20statement_timeout%3D15000%20-c%20lock_timeout%3D2000%20{SERVER_OPTIONS}&{guarded}"
            )
        );
        let kv = PgConfig::new("Host=h;Database=d;Username=u", 2)
            .unwrap()
            .with_socket_guard(guard)
            .dial_url()
            .unwrap();
        assert!(
            kv.ends_with(
                " tcp_user_timeout=30 keepalives_idle=10 keepalives_interval=5 keepalives_retries=3"
            ),
            "{kv}"
        );
        assert!(
            kv.contains(
                " options='-c tcp_keepalives_idle=10 -c tcp_keepalives_interval=5 -c tcp_keepalives_count=3 -c tcp_user_timeout=30000' "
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
        // (PG2c-7: the server-side `options` of the guard come first, then the client's keys the operator did not set)
        assert_eq!(
            url,
            format!(
                "postgres://u@h/db?keepalives_idle=60&TCP_USER_TIMEOUT=0&options={SERVER_OPTIONS}&keepalives_interval=5&keepalives_retries=3"
            )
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

    /// F-1 of the PG2c-5 QA: the string the pool dials never has an empty parameter. A query that is empty (`...db?`, a template
    /// `...?${params}` with nothing in it) or ends in `&` gets its first key right after the `?` or the `&`; a string with no query
    /// gets a `?`, one with a query an `&`. Over the shapes, for the guard, for the server-side `options` of the repositories' pools
    /// (`dial_string`: the same separator rule, it had the same fault) and for both together. The driver's own verdict on each string
    /// is `tests/qa_pg2c5_dial_url.rs`.
    #[test]
    fn no_separator_follows_an_empty_query_or_a_trailing_ampersand() {
        let guard = SocketGuard::production();
        let keys =
            "tcp_user_timeout=30&keepalives_idle=10&keepalives_interval=5&keepalives_retries=3";
        let options = "options=-c%20statement_timeout%3D15000%20-c%20lock_timeout%3D2000";
        for (raw, query) in [
            ("postgres://u@h/db", ""),
            ("postgres://u@h/db?", ""),
            ("postgres://u@h/db?x=1", "x=1&"),
            ("postgres://u@h/db?x=1&", "x=1&"),
            ("postgres://u@h/db?sslmode=disable&", "sslmode=disable&"),
            ("postgresql://u@h/db?", ""),
            ("postgres://u@h", ""),
            ("postgres://u@h/?", ""),
        ] {
            let base = raw.trim_end_matches(['?', '&']);
            let base = base.split('?').next().unwrap_or(base);
            let config = || PgConfig::new(raw, 1).unwrap();
            // (PG2c-7: the guard now brings its server-side `options` too; the separator rule is the same for each parameter)
            assert_eq!(
                config().with_socket_guard(guard).dial_url().unwrap(),
                format!("{base}?{query}options={SERVER_OPTIONS}&{keys}"),
                "guard only: {raw}"
            );
            let bounded = || {
                config()
                    .with_statement_timeout(Duration::from_secs(15))
                    .with_lock_timeout(Duration::from_secs(2))
            };
            assert_eq!(
                bounded().dial_string().unwrap(),
                format!("{base}?{query}{options}"),
                "options only: {raw}"
            );
            assert_eq!(
                bounded().with_socket_guard(guard).dial_url().unwrap(),
                format!("{base}?{query}{options}%20{SERVER_OPTIONS}&{keys}"),
                "options and guard: {raw}"
            );
            for dial in [
                config().with_socket_guard(guard).dial_url().unwrap(),
                bounded().dial_string().unwrap(),
                bounded().with_socket_guard(guard).dial_url().unwrap(),
            ] {
                assert!(
                    !dial.contains("?&") && !dial.contains("&&") && !dial.ends_with(['?', '&']),
                    "an empty parameter in {dial}"
                );
            }
        }
    }

    /// F-4 of the PG2c-5 QA: the rule that finds the operator's own keys reads the string like the driver: a key of the query of a URL or
    /// of a key/value string. The TEXT of a key inside a value (an application name, a password, a quoted value, a `?` inside a query
    /// value) is not a key and never makes the guard skip a setting; an upper-case key counts as the operator's (the driver refuses it,
    /// with or without the guard) and a URL-encoded key is not recognised (the guard's value is added after it and wins).
    #[test]
    fn the_operators_keys_are_found_like_the_driver_finds_them() {
        let key = "keepalives_idle";
        for (text, set) in [
            ("postgres://u@h/db?keepalives_idle=60", true),
            ("postgres://u@h/db?a=1&keepalives_idle=60&b=2", true),
            ("postgresql://u@h/db?keepalives_idle=", true),
            ("postgres://u@h/db?KEEPALIVES_IDLE=60", true),
            ("postgres://u@h/db?keepalives_idle", false),
            ("postgres://u@h/db?keepalives_idle_x=60", false),
            (
                "postgres://u@h/db?application_name=keepalives_idle=5",
                false,
            ),
            (
                "postgres://u@h/db?application_name=x?keepalives_idle=5",
                false,
            ),
            (
                "postgres://u@h/db?application_name=x%26keepalives_idle=5",
                false,
            ),
            ("postgres://u:keepalives_idle=1@h/db", false),
            // PG2c-7 (rulebook 701.1, flipped): the driver DECODES a key, so `keepalives%5Fidle` is the operator's `keepalives_idle`;
            // it was `false` ("not recognised: the guard's value is added after it and wins") while the keys were cut by hand
            ("postgres://u@h/db?keepalives%5Fidle=60", true),
            ("host=h keepalives_idle=60", true),
            ("keepalives_idle=60 host=h", true),
            ("host=h keepalives_idle = 60", true),
            ("host=h KEEPALIVES_IDLE=60", true),
            ("host=h password='a keepalives_idle=1'", false),
            (
                "host=h password='it\\'s keepalives_idle=1 x' dbname=d",
                false,
            ),
            ("host=h password=a\\ keepalives_idle=1 dbname=d", false),
            ("host=h password='x' keepalives_idle=1", true),
            ("host=h application_name=keepalives_idle=1", false),
            ("", false),
        ] {
            assert_eq!(names_parameter(text, key), set, "{text}");
        }
        // the one rule serves `options` too: a password that says `options=` is not an `options` parameter
        assert!(has_options_parameter("host=h options='-c x=1'"));
        assert!(!has_options_parameter("host=h password='options=1'"));
        // and the guard's keys survive a password that holds the text of one
        let kv = PgConfig::new(
            "Host=h;Database=d;Username=u;Password=a keepalives_idle=1",
            1,
        )
        .unwrap()
        .with_statement_timeout(Duration::from_secs(15))
        .with_socket_guard(SocketGuard::production())
        .dial_url()
        .expect("a password with the text of an option is not an options parameter");
        assert!(kv.contains(" keepalives_idle=10"), "{kv}");
        assert!(
            kv.contains(" options='-c statement_timeout=15000 -c tcp_keepalives_idle=10 "),
            "{kv}"
        );
        assert!(kv.contains(" tcp_user_timeout=30"), "{kv}");
    }

    /// F-1 of the PG2c-6 QA (rulebook 701.1: the QA's characterisation of the corrupted strings is flipped to the correct ones): a raw `?`
    /// in the userinfo is a character of the password, the query starts after the host and the path, so the guard and the bounds go
    /// where the driver reads them, and the `options` TEXT inside the password is not an `options` parameter (the pool had no statement
    /// and lock bounds for `u:p?options=x@h`). The QA found 14,532 pool configurations of this shape on the unbounded fallback.
    #[test]
    fn a_raw_question_mark_in_the_password_does_not_move_the_query() {
        let guard = SocketGuard::production();
        let guarded =
            "tcp_user_timeout=30&keepalives_idle=10&keepalives_interval=5&keepalives_retries=3";
        for (raw, base) in [
            ("postgres://u:pa?ss@h/db", "postgres://u:pa?ss@h/db"),
            (
                "postgres://u:pa?ss@h:5432/db",
                "postgres://u:pa?ss@h:5432/db",
            ),
            ("postgres://u:pa?ss@h", "postgres://u:pa?ss@h"),
            (
                "postgres://u:p?options=x@h/db",
                "postgres://u:p?options=x@h/db",
            ),
            (
                "postgres://u:p?keepalives_idle=1@h/db",
                "postgres://u:p?keepalives_idle=1@h/db",
            ),
            (
                "postgres://u:a&b=c#d?e@[::1]:5432/db",
                "postgres://u:a&b=c#d?e@[::1]:5432/db",
            ),
        ] {
            let config = || PgConfig::new(raw, 1).unwrap();
            let bounded = || {
                config()
                    .with_statement_timeout(Duration::from_secs(15))
                    .with_lock_timeout(Duration::from_secs(2))
            };
            assert_eq!(
                config().with_socket_guard(guard).dial_url().unwrap(),
                format!("{base}?options={SERVER_OPTIONS}&{guarded}"),
                "guard: {raw}"
            );
            // the repositories' pool: bounded, NOT the unbounded fallback (`dial_string` does not say "sets options")
            assert_eq!(
                bounded().dial_string().unwrap(),
                format!("{base}?options=-c%20statement_timeout%3D15000%20-c%20lock_timeout%3D2000"),
                "bounds: {raw}"
            );
            assert_eq!(
                bounded().with_socket_guard(guard).dial_url().unwrap(),
                format!(
                    "{base}?options=-c%20statement_timeout%3D15000%20-c%20lock_timeout%3D2000%20{SERVER_OPTIONS}&{guarded}"
                ),
                "both: {raw}"
            );
        }
        // a real query behind such a password keeps its own keys, and the operator's `options` there is the operator's
        let with_query = PgConfig::new("postgres://u:p?x@h/db?application_name=a", 1)
            .unwrap()
            .with_socket_guard(guard)
            .dial_url()
            .unwrap();
        assert!(
            with_query.starts_with("postgres://u:p?x@h/db?application_name=a&options="),
            "{with_query}"
        );
        assert!(
            PgConfig::new("postgres://u:p@h/db?options=-c%20x%3D1", 1)
                .unwrap()
                .with_statement_timeout(Duration::from_secs(1))
                .dial_string()
                .is_err()
        );
    }

    /// F-2 of the PG2c-6 QA (a regression of PG2c-6, flipped): a query whose last VALUE ends in `?` is not an empty query; the guard is
    /// a new parameter after it (`&`), never a part of the value (`pa?tcp_user_timeout=30`).
    #[test]
    fn a_query_value_that_ends_in_a_question_mark_is_not_an_empty_query() {
        let guard = SocketGuard::production();
        let url = PgConfig::new("postgres://h/db?user=u&password=pa?", 1)
            .unwrap()
            .with_socket_guard(guard)
            .dial_url()
            .unwrap();
        assert_eq!(
            url,
            format!(
                "postgres://h/db?user=u&password=pa?&options={SERVER_OPTIONS}&tcp_user_timeout=30&keepalives_idle=10&keepalives_interval=5&keepalives_retries=3"
            )
        );
        // the genuinely empty query takes the parameter right after its `?`
        let empty = PgConfig::new("postgres://h/db?", 1)
            .unwrap()
            .with_socket_guard(guard)
            .dial_url()
            .unwrap();
        assert!(empty.starts_with("postgres://h/db?options="), "{empty}");
        // an `@` after the path moves the userinfo like the driver does, and the query that follows is found there
        let moved = PgConfig::new("postgres://h/db?password=a@b", 1)
            .unwrap()
            .with_socket_guard(guard)
            .dial_url()
            .unwrap();
        assert!(
            moved.starts_with("postgres://h/db?password=a@b?options="),
            "{moved}"
        );
    }

    /// F-3 of the PG2c-6 QA: the driver has no fragment (a `#` is a character of the value, so the key after it is a key) and decodes a
    /// key (`%6Fptions` is `options`). The `#` cut of PG2c-6 survived its plant `no_fragment_cut`: this test and
    /// `conn_url::tests::there_is_no_fragment` are the ones that kill it.
    #[test]
    fn a_hash_is_no_fragment_and_an_encoded_key_is_the_operators() {
        let guard = SocketGuard::production();
        // the operator's `keepalives_idle=5` stands after a `#` in an earlier value: it is the operator's, the guard leaves it
        let url = PgConfig::new(
            "postgres://u@h/db?application_name=a#b&keepalives_idle=5",
            1,
        )
        .unwrap()
        .with_socket_guard(guard)
        .dial_url()
        .unwrap();
        assert!(url.contains("keepalives_idle=5"), "{url}");
        assert_eq!(url.matches("keepalives_idle=").count(), 1, "{url}");
        assert!(names_parameter(
            "postgres://u@h/db?application_name=a#b&keepalives_idle=5",
            "keepalives_idle"
        ));
        assert!(names_parameter(
            "postgres://u@h/db?application_name=a#b&options=-c%20work_mem%3D1MB",
            "options"
        ));
        // an `options` the operator wrote, in the encoded spelling the driver decodes: the bounds are refused (the operator's `work_mem`
        // is not silently replaced), the guard alone keeps the operator's `options`
        let encoded = "postgres://u@h/db?%6Fptions=-c%20work_mem%3D1MB";
        assert!(has_options_parameter(encoded));
        assert!(
            PgConfig::new(encoded, 1)
                .unwrap()
                .with_statement_timeout(Duration::from_secs(15))
                .dial_string()
                .is_err()
        );
        assert_eq!(
            PgConfig::new(encoded, 1)
                .unwrap()
                .with_socket_guard(guard)
                .dial_string()
                .unwrap(),
            encoded,
            "the operator's options are used as they are"
        );
    }

    /// F-4 of the PG2c-6 QA, the string side: the server's dead-client settings go into `options` with the bounds (one parameter, the
    /// bounds first), in the server's units, and nowhere else; a pool without a guard sends none; a zero leaves its setting out.
    #[test]
    fn the_server_side_dead_client_detection_goes_into_the_options_with_the_bounds() {
        let production = ServerKeepalive::production();
        assert_eq!(
            production.settings(),
            vec![
                ("tcp_keepalives_idle", 10),
                ("tcp_keepalives_interval", 5),
                ("tcp_keepalives_count", 3),
                ("tcp_user_timeout", 30_000),
            ]
        );
        // the same numbers as the client's guard: both ends give a swallowed connection up together
        let guard = SocketGuard::production();
        assert_eq!(guard.server, Some(production));
        assert_eq!(production.idle, guard.keepalive_idle);
        assert_eq!(production.interval, guard.keepalive_interval);
        assert_eq!(production.count, guard.keepalive_retries);
        assert_eq!(production.user_timeout, guard.tcp_user_timeout);
        // a zero is "off": the setting is left out; a value below a unit is the unit, never zero
        let partly = ServerKeepalive {
            idle: Duration::ZERO,
            interval: Duration::from_millis(1),
            count: 0,
            user_timeout: Duration::from_micros(1),
        };
        assert_eq!(
            partly.settings(),
            vec![("tcp_keepalives_interval", 1), ("tcp_user_timeout", 1)]
        );
        let off = SocketGuard {
            server: Some(ServerKeepalive {
                idle: Duration::ZERO,
                interval: Duration::ZERO,
                count: 0,
                user_timeout: Duration::ZERO,
            }),
            ..guard
        };
        assert_eq!(
            PgConfig::new("postgres://u@h/db", 1)
                .unwrap()
                .with_socket_guard(off)
                .dial_string()
                .unwrap(),
            "postgres://u@h/db",
            "all four off: nothing is sent"
        );
        // no guard, no server-side detection (the bare pool of `new` is what it always was)
        assert_eq!(
            PgConfig::new("postgres://u@h/db", 1)
                .unwrap()
                .dial_string()
                .unwrap(),
            "postgres://u@h/db"
        );
        let no_server = SocketGuard {
            server: None,
            ..guard
        };
        assert_eq!(
            PgConfig::new("postgres://u@h/db", 1)
                .unwrap()
                .with_socket_guard(no_server)
                .dial_string()
                .unwrap(),
            "postgres://u@h/db"
        );
        // with the guard: only the dead-client detection, then with the bounds merged into the SAME parameter
        let only = PgConfig::new("postgres://u@h/db", 1)
            .unwrap()
            .with_socket_guard(guard)
            .dial_string()
            .unwrap();
        assert_eq!(only, format!("postgres://u@h/db?options={SERVER_OPTIONS}"));
        let merged = PgConfig::new("postgres://u@h/db", 1)
            .unwrap()
            .with_statement_timeout(Duration::from_secs(15))
            .with_lock_timeout(Duration::from_secs(2))
            .with_socket_guard(guard)
            .dial_string()
            .unwrap();
        assert_eq!(merged.matches("options=").count(), 1, "{merged}");
        assert_eq!(
            merged,
            format!(
                "postgres://u@h/db?options=-c%20statement_timeout%3D15000%20-c%20lock_timeout%3D2000%20{SERVER_OPTIONS}"
            )
        );
        // an operator's `options` is the operator's: the bounds are refused as ever, the dead-client detection is skipped, the pool starts
        let operators = "postgres://u@h/db?options=-c%20tcp_keepalives_idle%3D99";
        assert_eq!(
            PgConfig::new(operators, 1)
                .unwrap()
                .with_socket_guard(guard)
                .dial_string()
                .unwrap(),
            operators
        );
        assert!(
            PgConfig::new(operators, 1)
                .unwrap()
                .with_socket_guard(guard)
                .with_statement_timeout(Duration::from_secs(15))
                .dial_string()
                .is_err()
        );
        // the key/value form
        let kv = PgConfig::new("Host=h;Database=d;Username=u", 1)
            .unwrap()
            .with_statement_timeout(Duration::from_secs(15))
            .with_socket_guard(guard)
            .dial_string()
            .unwrap();
        assert!(
            kv.ends_with(" options='-c statement_timeout=15000 -c tcp_keepalives_idle=10 -c tcp_keepalives_interval=5 -c tcp_keepalives_count=3 -c tcp_user_timeout=30000'"),
            "{kv}"
        );
    }

    /// A URL the driver cannot read is passed on UNTOUCHED (the driver refuses it at the first dial, as before PG2c-7: the pools are lazy
    /// and a garbled string still builds a pool whose first call fails with the driver's text, which holds no part of the string), with
    /// the guard and the bounds on or off; a TLS requirement is still told apart, and a raw `?` in a password does not hide one or
    /// invent one (the parse of the TLS gate is the driver's too).
    #[test]
    fn a_url_the_driver_cannot_read_is_passed_on_untouched_and_the_tls_gate_reads_the_drivers_query()
     {
        for raw in [
            "postgres://u:secret@h/db?novalue",
            "postgres://u:secret@h/db?a=1&b",
            "postgres://u:secret@[::1/db",
            "postgres://u:secret@h/db?%ff=1",
        ] {
            let config = PgConfig::new(raw, 1).expect(raw);
            let bounded = config
                .clone()
                .with_statement_timeout(Duration::from_secs(15))
                .with_socket_guard(SocketGuard::production());
            assert_eq!(bounded.dial_string().unwrap(), raw);
            assert_eq!(bounded.dial_url().unwrap(), raw);
            assert!(!format!("{config:?}").contains("secret"));
        }
        // a `?sslmode=require` inside a password is the password's: no TLS requirement
        assert!(PgConfig::new("postgres://u:x?sslmode=require@h/db", 1).is_ok());
        // behind it, the real query counts
        assert!(
            PgConfig::new("postgres://u:x?a=b@h/db?sslmode=require", 1)
                .unwrap_err()
                .is_tls_refusal()
        );
        // an encoded key is the key the driver reads
        assert!(
            PgConfig::new("postgres://u@h/db?ssl%6Dode=require", 1)
                .unwrap_err()
                .is_tls_refusal()
        );
        assert!(PgConfig::new("postgres://u@h/db?application_name=a#b&sslmode=disable", 1).is_ok());
    }

    /// The model of what the kernel does with the numbers (see [`SocketGuard::probes_and_silence_before_close`]): the PG2c-5 pair closed
    /// at the first lost probe, 15 s; the production pair after four probes at 30 s; a user timeout below the idle time still waits for
    /// one probe.
    #[test]
    fn the_kernel_model_says_what_the_old_numbers_did_and_what_the_new_ones_do() {
        let pair = |user: u64, idle: u64, interval: u64| SocketGuard {
            tcp_user_timeout: Duration::from_secs(user),
            keepalive_idle: Duration::from_secs(idle),
            keepalive_interval: Duration::from_secs(interval),
            keepalive_retries: 3,
            server: None,
        };
        let model = |g: SocketGuard| g.probes_and_silence_before_close();
        assert_eq!(model(pair(10, 10, 5)), (1, Duration::from_secs(15)));
        assert_eq!(model(pair(30, 10, 5)), (4, Duration::from_secs(30)));
        assert_eq!(model(SocketGuard::production()), model(pair(30, 10, 5)));
        assert_eq!(model(pair(5, 10, 5)), (1, Duration::from_secs(15)));
        assert_eq!(model(pair(12, 10, 5)), (1, Duration::from_secs(15)));
        assert_eq!(model(pair(13, 10, 5)), (1, Duration::from_secs(15)));
        assert_eq!(model(pair(16, 10, 5)), (2, Duration::from_secs(20)));
        // the production guard must survive the loss of at least three probes in a row (a hole of up to 15 s after the first probe)
        assert!(
            SocketGuard::production()
                .probes_and_silence_before_close()
                .0
                >= 3
        );
    }

    /// The numbers are the owner's decision in ONE place and a test pins them (VEZHA-35 PG2c-6, F-2 of the PG2c-5 QA; the PG2c-5 version
    /// of this test pinned `tcp_user_timeout` = the 10 s connect bound and `worst = idle + retries x interval = 25 s`, which the kernel does
    /// not do: rulebook 701.1, flipped): `tcp_user_timeout` 30 s, idle 10 s, interval 5 s, count 3; the kernel closes a connection nobody
    /// answers after four probes and 30 s of silence, not after one probe and 15 s (the old pair); a value below a second is one second
    /// (`0` means "the default" to the driver and would remove the guard).
    #[test]
    fn the_production_guard_is_tied_to_the_pool_bounds() {
        let g = SocketGuard::production();
        assert_eq!(g.tcp_user_timeout, Duration::from_secs(30));
        assert_eq!(g.keepalive_idle, Duration::from_secs(10));
        assert_eq!(g.keepalive_interval, Duration::from_secs(5));
        assert_eq!(g.keepalive_retries, 3);
        assert_eq!(
            g.probes_and_silence_before_close(),
            (4, Duration::from_secs(30))
        );
        // above the connect bound (a connect that may try 10 s must not be cut by the kernel first) and above the repositories' 15 s
        // statement bound, which cannot fire when the packets never arrive
        assert!(g.tcp_user_timeout > DEFAULT_CONNECT_TIMEOUT * 2);
        assert!(g.tcp_user_timeout >= Duration::from_secs(15) * 2);
        let tiny = SocketGuard {
            tcp_user_timeout: Duration::from_millis(10),
            keepalive_idle: Duration::ZERO,
            keepalive_interval: Duration::from_millis(1),
            keepalive_retries: 0,
            server: None,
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

    /// VEZHA-35 PG2c-8 (F-2 of the PG2c-7 QA): `sslnegotiation` other than `postgres` in a URL is a typed TLS refusal, in every shape the
    /// driver's reader can see it: a key in any case or percent-encoded, a value in any case, with blanks (raw or encoded), empty,
    /// encoded, repeated in either order, alone or with an `sslmode` that would otherwise be fine.
    #[test]
    fn sslnegotiation_other_than_postgres_is_refused_in_every_spelling_of_a_url() {
        let refused = [
            "sslnegotiation=direct",
            "sslnegotiation=direct&sslmode=disable",
            "sslmode=prefer&sslnegotiation=direct",
            // value shapes: case, blanks, encoding, empty, an unknown word
            "sslnegotiation=Direct",
            "sslnegotiation=DIRECT",
            "sslnegotiation=dIrEcT",
            "sslnegotiation=direct%20",
            "sslnegotiation=%20direct",
            "sslnegotiation=%20postgres",
            "sslnegotiation=postgres%20",
            "sslnegotiation=postgres%0A",
            "sslnegotiation=%64irect",
            "sslnegotiation=%64%69%72%65%63%74",
            "sslnegotiation=%44IRECT",
            "sslnegotiation=",
            "sslnegotiation=%20",
            "sslnegotiation=Postgres",
            "sslnegotiation=POSTGRES",
            "sslnegotiation=postgres%00",
            "sslnegotiation=tls",
            // key shapes: case, encoding, separators the reader squashes
            "SSLNEGOTIATION=direct",
            "SslNegotiation=direct",
            "ssl%6Eegotiation=direct",
            "%73slnegotiation=direct",
            "ssl_negotiation=direct",
            "ssl-negotiation=direct",
            "%20sslnegotiation=direct",
            // repeated: ANY non-`postgres` value refuses (the driver takes the last)
            "sslnegotiation=postgres&sslnegotiation=direct",
            "sslnegotiation=direct&sslnegotiation=postgres",
            "sslnegotiation=postgres&sslmode=disable&sslnegotiation=Direct",
            // behind other parameters and a raw `?`, `#`, `@` in a value
            "application_name=a%3Fb&sslnegotiation=direct",
            "application_name=a#b&sslnegotiation=direct",
            "options=-c%20search_path%3Dx&sslnegotiation=direct",
        ];
        for query in refused {
            for scheme in ["postgres", "postgresql"] {
                let raw = format!("{scheme}://u:pw@h:5432/db?{query}");
                let error = normalize_connection_string(&raw).expect_err(&raw);
                assert!(error.is_tls_refusal(), "{raw}");
                assert!(error.to_string().contains("sslnegotiation"), "{raw}");
                // the PgConfig of every pool is built from the same string: refused at the construction
                assert!(PgConfig::new(&raw, 1).is_err(), "{raw}");
                // the rule that the backend's in-tree normaliser applies on its own
                assert!(
                    refuse_ssl_negotiation_in_url(&raw)
                        .expect_err(&raw)
                        .is_tls_refusal(),
                    "{raw}"
                );
                // nothing of the string is in the text: no value, no password
                let text = format!("{error} {error:?}");
                assert!(
                    !text.contains("pw") && !text.contains("direct") && !text.contains("Direct"),
                    "{raw}: {text}"
                );
            }
        }
    }

    /// The other side: `postgres` (the plain start) and strings that only look like the setting are not refused, and a string the reader
    /// cannot read is not judged (the driver refuses it at the first dial).
    #[test]
    fn sslnegotiation_postgres_and_lookalikes_are_accepted() {
        for raw in [
            "postgres://u@h/db?sslnegotiation=postgres",
            "postgres://u@h/db?sslnegotiation=postgres&sslmode=disable",
            "postgres://u@h/db?sslnegotiation=postgres&sslnegotiation=postgres",
            "postgres://u@h/db?ssl%6Eegotiation=postgres",
            "postgres://u@h/db",
            // text, not a key: a password, a path, the value of another key
            "postgres://u:sslnegotiation=direct@h/db",
            "postgres://u:p?sslnegotiation=direct@h/db",
            "postgres://u@h/sslnegotiation=direct",
            "postgres://u@h/db?application_name=sslnegotiation%3Ddirect",
            "postgres://u@h/db?application_name=sslnegotiation=direct",
            "postgres://u@h/db?options=-c%20sslnegotiation%3Ddirect",
            "postgres://u@h/db?x=1&y=sslnegotiation=direct",
            // a longer key is another key
            "postgres://u@h/db?sslnegotiations=direct",
            "postgres://u@h/db?xsslnegotiation=direct",
        ] {
            assert!(normalize_connection_string(raw).is_ok(), "{raw}");
            assert!(refuse_ssl_negotiation_in_url(raw).is_ok(), "{raw}");
            assert!(PgConfig::new(raw, 1).is_ok(), "{raw}");
        }
        // not a URL: the .NET form has its own rule (`SSL Negotiation`), the key/value form is not read as a URL
        assert!(refuse_ssl_negotiation_in_url("Host=h;Database=d;Username=u").is_ok());
        assert!(refuse_ssl_negotiation_in_url("host=h sslnegotiation=direct").is_ok());
        // a URL with no structure is the driver's to refuse
        for unreadable in [
            "postgres://u@h/db?sslnegotiation",
            "postgres://u@h/db?a=1&sslnegotiation",
            "postgres://[::1/db?sslnegotiation=direct",
        ] {
            assert!(
                refuse_ssl_negotiation_in_url(unreadable).is_ok(),
                "{unreadable}"
            );
        }
    }

    /// The .NET form keeps its own refusal of the same setting (a regression pin for the rule this one mirrors).
    #[test]
    fn the_dotnet_form_refuses_ssl_negotiation_direct_too() {
        for asks in ["SSL Negotiation=Direct", "SslNegotiation=direct"] {
            let raw = format!("Host=h;Database=d;Username=u;{asks}");
            assert!(
                normalize_connection_string(&raw)
                    .unwrap_err()
                    .is_tls_refusal()
            );
        }
        assert!(
            normalize_connection_string("Host=h;Database=d;Username=u;SSL Negotiation=Postgres")
                .is_ok()
        );
    }

    // ---- VEZHA-35 PG2c-8: the bounds an operator's connection string disables ----

    fn names(bounds: &[DisabledBound]) -> Vec<(&'static str, BoundSide, BoundCause)> {
        bounds.iter().map(|b| (b.name, b.side, b.cause)).collect()
    }

    const SERVER_NAMES: [&str; 4] = [
        "tcp_keepalives_idle",
        "tcp_keepalives_interval",
        "tcp_keepalives_count",
        "tcp_user_timeout",
    ];

    /// The reader on a string as it is (a libpq key/value string cannot be given to `PgConfig`, which rewrites the .NET form).
    fn direct(raw: &str) -> Vec<DisabledBound> {
        disabled_bounds(
            raw,
            Some(&SocketGuard::production()),
            Some(Duration::from_secs(15)),
            Some(Duration::from_secs(2)),
        )
    }

    fn bounded(raw: &str) -> PgConfig {
        PgConfig::new(raw, 1)
            .unwrap()
            .with_socket_guard(SocketGuard::production())
            .with_statement_timeout(Duration::from_secs(15))
            .with_lock_timeout(Duration::from_secs(2))
    }

    #[test]
    fn a_string_that_leaves_the_bounds_alone_disables_none() {
        for raw in [
            "postgres://u:pw@h/db",
            "postgres://u:pw@h/db?sslmode=disable&application_name=a",
            "postgres://u:pw@h/db?tcp_user_timeout=15&keepalives_idle=20",
            "Host=h;Database=d;Username=u",
        ] {
            assert!(bounded(raw).disabled_bounds().is_empty(), "{raw}");
        }
    }

    #[test]
    fn an_operators_options_disable_every_server_side_bound_the_pool_would_set_and_say_which() {
        for raw in [
            "postgres://u:pw@h/db?options=-c%20work_mem%3D1MB",
            "postgres://u:pw@h/db?sslmode=disable&options=x",
            "postgres://u:pw@h/db?%6Fptions=-c%20work_mem%3D1MB",
            "postgres://u:pw@h/db?OPTIONS=-c%20work_mem%3D1MB",
            "postgres://u:pw@h/db?options=",
        ] {
            let got = names(&bounded(raw).disabled_bounds());
            let mut expected = vec![
                (
                    "statement_timeout",
                    BoundSide::Server,
                    BoundCause::NotInOperatorOptions,
                ),
                (
                    "lock_timeout",
                    BoundSide::Server,
                    BoundCause::NotInOperatorOptions,
                ),
            ];
            expected.extend(
                SERVER_NAMES
                    .iter()
                    .map(|n| (*n, BoundSide::Server, BoundCause::NotInOperatorOptions)),
            );
            assert_eq!(got, expected, "{raw}");
        }
        // a pool with no lock bound does not report one; one with no guard has no dead-client detection to lose
        let favourites = PgConfig::new("postgres://u@h/db?options=x", 1)
            .unwrap()
            .with_socket_guard(SocketGuard::production())
            .with_statement_timeout(Duration::from_secs(15));
        assert_eq!(favourites.disabled_bounds().len(), 5);
        let bare = PgConfig::new("postgres://u@h/db?options=x", 1)
            .unwrap()
            .with_statement_timeout(Duration::from_secs(15));
        assert_eq!(
            names(&bare.disabled_bounds()),
            vec![(
                "statement_timeout",
                BoundSide::Server,
                BoundCause::NotInOperatorOptions
            )]
        );
        // a guard without the server's half (the client's kernel keys only) has nothing server-side to lose
        let mut no_server = SocketGuard::production();
        no_server.server = None;
        assert!(
            PgConfig::new("postgres://u@h/db?options=x", 1)
                .unwrap()
                .with_socket_guard(no_server)
                .disabled_bounds()
                .is_empty()
        );
        // the key/value form: a quoted `options`
        // (`PgConfig` rewrites the .NET form, which has no `options`; the reader itself reads a libpq string)
        assert_eq!(
            direct("host=h dbname=d user=u options='-c search_path=x'").len(),
            6
        );
        assert_eq!(
            direct(r"host=h options=-c\ tcp_keepalives_idle=3 dbname=d").len(),
            5
        );
    }

    #[test]
    fn a_setting_the_operator_makes_in_its_own_options_is_theirs_unless_it_is_zero() {
        let options = |text: &str| {
            let raw = format!(
                "postgres://u:pw@h/db?options={}",
                text.replace(' ', "%20").replace('=', "%3D")
            );
            names(&bounded(&raw).disabled_bounds())
        };
        let missing = |left: &[&str]| -> Vec<&'static str> {
            let mut all = vec!["statement_timeout", "lock_timeout"];
            all.extend(SERVER_NAMES);
            all.into_iter().filter(|n| !left.contains(n)).collect()
        };
        let only_names = |got: Vec<(&'static str, BoundSide, BoundCause)>| -> Vec<&'static str> {
            got.into_iter().map(|(n, _, _)| n).collect()
        };
        // set to something: in force, not reported (`-c name=v`, `-cname=v`, `--name=v`, a dash for an underscore, any case)
        assert_eq!(
            only_names(options(
                "-c tcp_keepalives_idle=10 -ctcp_keepalives_count=3 --tcp-user-timeout=30000 -c STATEMENT_TIMEOUT=5s"
            )),
            missing(&[
                "tcp_keepalives_idle",
                "tcp_keepalives_count",
                "tcp_user_timeout",
                "statement_timeout"
            ])
        );
        // every one of the six set: nothing is disabled
        assert!(
            options("-c statement_timeout=1 -c lock_timeout=1 -c tcp_keepalives_idle=1 -c tcp_keepalives_interval=1 -c tcp_keepalives_count=1 -c tcp_user_timeout=1")
                .is_empty()
        );
        // set to zero: disabled, with the other cause
        let got = options(
            "-c tcp_keepalives_idle=0 -c tcp_user_timeout=0ms -c statement_timeout=00 -c lock_timeout=2000 -c tcp_keepalives_interval=5 -c tcp_keepalives_count=3",
        );
        assert_eq!(
            got,
            vec![
                (
                    "statement_timeout",
                    BoundSide::Server,
                    BoundCause::SetToZero
                ),
                (
                    "tcp_keepalives_idle",
                    BoundSide::Server,
                    BoundCause::SetToZero
                ),
                ("tcp_user_timeout", BoundSide::Server, BoundCause::SetToZero),
            ]
        );
        // the last setting of a name wins, as on the server
        assert_eq!(
            only_names(options(
                "-c tcp_keepalives_idle=0 -c tcp_keepalives_idle=9 -c tcp_keepalives_interval=1 -c tcp_keepalives_count=1 -c tcp_user_timeout=1 -c statement_timeout=1 -c lock_timeout=1"
            )),
            Vec::<&str>::new()
        );
        assert_eq!(
            only_names(options(
                "-c tcp_keepalives_idle=9 -c tcp_keepalives_idle=0 -c tcp_keepalives_interval=1 -c tcp_keepalives_count=1 -c tcp_user_timeout=1 -c statement_timeout=1 -c lock_timeout=1"
            )),
            vec!["tcp_keepalives_idle"]
        );
        // a name that only looks like a setting (in a value, a prefix) is not one
        assert_eq!(
            only_names(options(
                "-c search_path=tcp_keepalives_idle=10 -c x_tcp_user_timeout=5"
            )),
            missing(&[])
        );
    }

    #[test]
    fn the_options_text_is_read_like_the_server_reads_it() {
        assert_eq!(
            options_settings(
                r"-c search_path=a\ b  -c tcp_keepalives_count=3 -ctcp_user_timeout=7 --Statement-Timeout=9 stray -c nopair -d"
            ),
            vec![
                ("search_path".to_string(), "a b".to_string()),
                ("tcp_keepalives_count".to_string(), "3".to_string()),
                ("tcp_user_timeout".to_string(), "7".to_string()),
                ("statement_timeout".to_string(), "9".to_string()),
            ]
        );
        assert!(options_settings("").is_empty());
        assert!(options_settings("   ").is_empty());
        assert!(options_settings(r"-c a=b\").len() == 1);
        for zero in ["0", "00", "0s", "0ms", " 0 ", "0 min"] {
            assert!(is_zero_setting(zero), "{zero:?}");
        }
        for nonzero in ["", "x", "10", "01", "0.5", "-0", "s0", "1000"] {
            assert!(!is_zero_setting(nonzero), "{nonzero:?}");
        }
    }

    #[test]
    fn a_key_the_operator_sets_to_zero_disables_the_clients_kernel_guard_and_says_which() {
        let client = |raw: &str| names(&direct(raw));
        let zero = |name: &'static str| (name, BoundSide::Client, BoundCause::SetToZero);
        assert_eq!(
            client("postgres://u:pw@h/db?tcp_user_timeout=0"),
            vec![zero("tcp_user_timeout")]
        );
        assert_eq!(
            client("postgres://u:pw@h/db?keepalives_idle=0&keepalives_interval=0"),
            vec![zero("keepalives_idle"), zero("keepalives_interval")]
        );
        assert_eq!(
            client("postgres://u:pw@h/db?keepalives_retries=0"),
            vec![zero("keepalives_retries")]
        );
        assert_eq!(
            client("postgres://u:pw@h/db?keepalives=0"),
            vec![zero("keepalives")]
        );
        // an encoded key, a repeated key (the last wins), a value of another number
        assert_eq!(
            client("postgres://u:pw@h/db?tcp%5Fuser%5Ftimeout=0"),
            vec![zero("tcp_user_timeout")]
        );
        assert_eq!(
            client("postgres://u:pw@h/db?tcp_user_timeout=0&tcp_user_timeout=5"),
            vec![]
        );
        assert_eq!(
            client("postgres://u:pw@h/db?tcp_user_timeout=5&tcp_user_timeout=0"),
            vec![zero("tcp_user_timeout")]
        );
        assert_eq!(
            client("postgres://u:pw@h/db?tcp_user_timeout=5&keepalives=1&keepalives_idle=100"),
            vec![]
        );
        // text that is not a key: a password, a value
        assert_eq!(client("postgres://u:tcp_user_timeout=0@h/db"), vec![]);
        assert_eq!(
            client("postgres://u@h/db?application_name=keepalives%3D0"),
            vec![]
        );
        // the key/value form, quoted or not
        assert_eq!(
            client("host=h dbname=d user=u keepalives=0 tcp_user_timeout='0'"),
            vec![zero("tcp_user_timeout"), zero("keepalives")]
        );
        assert_eq!(
            client("host=h dbname=d password='a b keepalives=0'"),
            vec![]
        );
        // both halves in one string, the server's first
        assert_eq!(
            client("postgres://u@h/db?options=x&keepalives=0")[..2],
            [
                (
                    "statement_timeout",
                    BoundSide::Server,
                    BoundCause::NotInOperatorOptions
                ),
                (
                    "lock_timeout",
                    BoundSide::Server,
                    BoundCause::NotInOperatorOptions
                ),
            ]
        );
        // a pool with no guard sets no kernel option, so a zero is the operator's own business
        let bare = PgConfig::new("postgres://u@h/db?tcp_user_timeout=0&keepalives=0", 1).unwrap();
        assert!(bare.disabled_bounds().is_empty());
    }

    #[test]
    fn the_description_of_a_disabled_bound_holds_a_name_and_a_cause_and_nothing_of_the_string() {
        let secret = "s3cr3t-Pa55";
        let raw = format!(
            "postgres://app:{secret}@db.internal:5432/vezha?options=-c%20search_path%3Dx&keepalives=0&application_name=x{secret}"
        );
        let bounds = bounded(&raw).disabled_bounds();
        assert!(!bounds.is_empty());
        for bound in &bounds {
            for text in [format!("{bound}"), format!("{bound:?}")] {
                for forbidden in [secret, "db.internal", "search_path", "5432", "vezha"] {
                    assert!(!text.contains(forbidden), "{text}");
                }
            }
        }
        let all: String = bounds.iter().map(|b| b.to_string()).collect();
        assert!(
            all.contains("tcp_keepalives_idle") && all.contains("keepalives (client socket"),
            "{all}"
        );
    }
}
