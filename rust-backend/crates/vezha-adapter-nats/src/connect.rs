//! The connect of the bus (VEZHA-36 O1b): the options the backend built by hand until now (credentials, the extra root certificate,
//! `require_tls`), the BOUND on the start (F1 of the Redis slice, for NATS) and the event callback that counts a slow consumer (F2).
//!
//! # What the backend did before O1b
//!
//! `connect_nats_with_backoff` made up to four attempts with `ConnectOptions::connect`, which fails at once on a refused port, after
//! the client's `connection_timeout` (5 s) on a blackholed address or a server that accepts and never answers, and slept 1, 2, 5 and 10
//! s after EACH attempt (the last pause included): the process did not start listening for 18 s against a refused port and for
//! 38 s against the two others (measured: `rust-backend/TESTING.md`, `## VEZHA-36 O1b`), and after the fourth failure it ran for its
//! whole life WITHOUT NATS (`None`: no relay, no evaluator, no notifications) although the server came up a minute later.
//!
//! # What it does now
//!
//! [`NatsEventBus::connect`] asks the client for `retry_on_initial_connect`: the call returns a handle at once and the client connects
//! (and reconnects, for ever: `max_reconnects(None)`) in a task of its own, with a pause schedule of 0, 250 ms, 500 ms, 1 s and then
//! 2 s between attempts (the client's default grows to 4 s). One attempt is bound by `attempt_timeout` (2 s: the TCP connect, the INFO
//! and the first PONG). The start-up waits for the FIRST outcome only: connected, or the first attempt failed (a refused port is at
//! once, a blackholed address or a mute server after `attempt_timeout`), at most [`ConnectPolicy::start_wait`] (the attempt bound plus
//! a margin), so the process starts within that bound whatever is at the other end and the bus recovers by itself when the server is
//! there. A publish or a request made while the client is not connected (`Pending` before the first connection, `Disconnected` after a
//! loss) is refused AT ONCE with `BusError::Down` and counted (F3 of the O1b QA; it used to be queued in the client's 2048 slots and
//! then to block, a request waited its whole deadline); a subscribe is still queued (the client re-establishes it when it reconnects,
//! and the listeners that start with NATS down must not give up) but waits at most `SUBSCRIBE_DOWN_BOUND` for room in the queue.
//!
//! What is NOT retried and is reported at once as an error: an address the client cannot parse, and credentials or TLS material it
//! cannot use (an unreadable `.creds` file). Those are configuration, not a server that is late.
//!
//! No secret is ever written to a log or to an error text: the URL is shown without its user info ([`strip_userinfo`]), a credentials
//! error names the FILE and the error KIND, never a value, and a failed attempt logs the kind of the error and not its text (the text
//! of an I/O, DNS or TLS error may quote the server URL).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tracing::{info, warn};
use vezha_domain::log_gate::AtomicGate;

/// How the bus authenticates itself to the server.
#[derive(Clone, PartialEq, Eq, Default)]
pub enum NatsCredentials {
    /// No credentials (the default deployment).
    #[default]
    None,
    /// `NATS_USER` and `NATS_PASSWORD`.
    UserPassword { user: String, password: String },
    /// `NATS_TOKEN`.
    Token(String),
    /// `NATS_CREDS_FILE`: a `.creds` file (JWT and NKey seed).
    CredsFile(PathBuf),
}

impl std::fmt::Debug for NatsCredentials {
    /// The form only, never a value.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            NatsCredentials::None => "NatsCredentials::None",
            NatsCredentials::UserPassword { .. } => "NatsCredentials::UserPassword(<redacted>)",
            NatsCredentials::Token(_) => "NatsCredentials::Token(<redacted>)",
            NatsCredentials::CredsFile(_) => "NatsCredentials::CredsFile(<path>)",
        })
    }
}

/// Where and how to connect. Its `Debug` never shows a secret.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct NatsConnect {
    /// The server URL, or several separated by commas. May carry user info (it is stripped from every log line).
    pub url: String,
    pub credentials: NatsCredentials,
    /// `NATS_TLS_CA_FILE`: an extra root certificate (PEM).
    pub tls_ca_file: Option<PathBuf>,
    /// TLS is required (`NATS_TLS_REQUIRED`, or a `tls://` URL).
    pub require_tls: bool,
}

impl std::fmt::Debug for NatsConnect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NatsConnect")
            .field("url", &strip_userinfo(&self.url))
            .field("credentials", &self.credentials)
            .field("tls_ca_file", &self.tls_ca_file)
            .field("require_tls", &self.require_tls)
            .finish()
    }
}

/// Why a bus could not be made. Both texts are safe to log: no secret, no value of a credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectError {
    /// Credentials or TLS material the client cannot use (the text names the file and the error kind).
    Unusable(String),
    /// An address the client cannot parse (the text is the error KIND only).
    Address(String),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::Unusable(text) => f.write_str(text),
            ConnectError::Address(kind) => write!(f, "the NATS address cannot be used: {kind}"),
        }
    }
}

impl std::error::Error for ConnectError {}

/// The bounds of the start-up. `Default` is what the backend runs with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectPolicy {
    /// One attempt (TCP connect, INFO, CONNECT / PING / PONG) ends after this long.
    pub attempt_timeout: Duration,
    /// The longest the start-up waits for the first outcome (the attempt bound plus a margin).
    pub start_wait: Duration,
    /// The pause before the second attempt; it doubles up to `max_pause`.
    pub first_pause: Duration,
    pub max_pause: Duration,
}

impl Default for ConnectPolicy {
    fn default() -> Self {
        Self {
            attempt_timeout: Duration::from_secs(2),
            start_wait: Duration::from_millis(2500),
            first_pause: Duration::from_millis(250),
            max_pause: Duration::from_secs(2),
        }
    }
}

impl ConnectPolicy {
    /// The pause before attempt number `attempts` (1 for the first: none; then `first_pause`, doubling, at most `max_pause`).
    pub fn pause_before(&self, attempts: usize) -> Duration {
        if attempts <= 1 {
            return Duration::ZERO;
        }
        let doublings = u32::try_from(attempts - 2).unwrap_or(u32::MAX).min(20);
        self.first_pause
            .saturating_mul(1u32 << doublings)
            .min(self.max_pause)
    }
}

/// At most one warn per this long about slow consumers (the rest is counted and reported in the next warn).
const SLOW_WARN_WINDOW_MS: u64 = 60_000;
/// At most one warn per this long about the publishes and requests refused because the bus is down (the rest is counted and reported in
/// the next warn): an outage of an hour with a telemetry sample a second would otherwise write 3600 lines.
const DOWN_WARN_WINDOW_MS: u64 = 60_000;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// What the connection's event callback sees and the bus reports: the slow consumers (F2), whether the client has connected, whether the
/// first attempt has failed, and (F3 of the O1b QA) the messages refused because the bus was down.
pub(crate) struct LinkStats {
    slow_consumers: AtomicU64,
    slow_gate: AtomicGate,
    dropped_down: AtomicU64,
    down_gate: AtomicGate,
    connected_once: AtomicBool,
    attempt_failed: AtomicBool,
}

impl LinkStats {
    pub(crate) fn new() -> Self {
        Self {
            slow_consumers: AtomicU64::new(0),
            slow_gate: AtomicGate::new(),
            dropped_down: AtomicU64::new(0),
            down_gate: AtomicGate::new(),
            connected_once: AtomicBool::new(false),
            attempt_failed: AtomicBool::new(false),
        }
    }

    pub(crate) fn slow_consumers(&self) -> u64 {
        self.slow_consumers.load(Ordering::Relaxed)
    }

    /// The event callback's work (also called by the unit tests with a made-up event).
    pub(crate) fn on_event(&self, event: &async_nats::Event) {
        match event {
            async_nats::Event::SlowConsumer(sid) => self.note_slow_consumer(*sid),
            async_nats::Event::Connected => self.connected_once.store(true, Ordering::Release),
            async_nats::Event::ClientError(_) => self.attempt_failed.store(true, Ordering::Release),
            _ => {}
        }
    }

    pub(crate) fn note_slow_consumer(&self, sid: u64) {
        self.slow_consumers.fetch_add(1, Ordering::Relaxed);
        if let Some(held_back) = self.slow_gate.admit(now_ms(), SLOW_WARN_WINDOW_MS) {
            warn!(
                subscription = sid,
                suppressed_since_last = held_back,
                "a NATS subscription is a slow consumer: its channel is full and the messages that did not fit were DROPPED (at most one such warn a minute; the count is vezha_nats_slow_consumer_total)"
            );
        }
    }

    pub(crate) fn dropped_down(&self) -> u64 {
        self.dropped_down.load(Ordering::Relaxed)
    }

    /// A publish or a request refused because the bus is not connected (nothing was queued): counted EVERY time, logged as ONE warn a
    /// minute with the number held back (`what` is a fixed word of the adapter, never a subject or a payload).
    pub(crate) fn note_dropped_down(&self, what: &'static str) {
        self.dropped_down.fetch_add(1, Ordering::Relaxed);
        if let Some(held_back) = self.down_gate.admit(now_ms(), DOWN_WARN_WINDOW_MS) {
            warn!(
                what,
                suppressed_since_last = held_back,
                "the NATS bus is not connected: a {what} was refused at once and NOT queued (at most one such warn a minute; the count is vezha_nats_publish_dropped_down_total)"
            );
        }
    }

    pub(crate) fn connected_once(&self) -> bool {
        self.connected_once.load(Ordering::Acquire)
    }

    pub(crate) fn attempt_failed(&self) -> bool {
        self.attempt_failed.load(Ordering::Acquire)
    }
}

impl NatsConnect {
    /// The client's options for this configuration, without the bounds of the policy. The error never contains a secret.
    pub(crate) async fn options(&self) -> Result<async_nats::ConnectOptions, ConnectError> {
        let mut options = match &self.credentials {
            NatsCredentials::None => async_nats::ConnectOptions::new(),
            NatsCredentials::UserPassword { user, password } => {
                async_nats::ConnectOptions::with_user_and_password(user.clone(), password.clone())
            }
            NatsCredentials::Token(token) => async_nats::ConnectOptions::with_token(token.clone()),
            NatsCredentials::CredsFile(path) => {
                async_nats::ConnectOptions::with_credentials_file(path)
                    .await
                    .map_err(|e| {
                        ConnectError::Unusable(format!(
                            "NATS_CREDS_FILE {} cannot be used: {}",
                            path.display(),
                            e.kind()
                        ))
                    })?
            }
        };
        if let Some(ca) = &self.tls_ca_file {
            options = options.add_root_certificates(ca.clone());
        }
        if self.require_tls {
            options = options.require_tls(true);
        }
        Ok(options)
    }
}

/// Connects as the policy says (see the module doc): returns a client that connects in the background, after the first outcome or
/// `policy.start_wait`, whichever comes first.
pub(crate) async fn connect_client(
    config: &NatsConnect,
    policy: ConnectPolicy,
    stats: Arc<LinkStats>,
    subscription_capacity: Option<usize>,
) -> Result<async_nats::Client, ConnectError> {
    let shown = strip_userinfo(&config.url);
    let callback_stats = stats.clone();
    let options = config
        .options()
        .await?
        .retry_on_initial_connect()
        .max_reconnects(None)
        .connection_timeout(policy.attempt_timeout)
        .reconnect_delay_callback(move |attempts| policy.pause_before(attempts))
        .event_callback(move |event| {
            let stats = callback_stats.clone();
            async move { stats.on_event(&event) }
        });
    // `None` (every production caller) leaves the client's own default (65 536 messages per subscription) untouched.
    let options = match subscription_capacity {
        Some(capacity) => options.subscription_capacity(capacity),
        None => options,
    };
    // The client gets the address WITHOUT its user info (O1b QA, F-DEBUG-LEAK): `async_nats::connector` logs `server = ?addr` at DEBUG
    // and TRACE, and the `Debug` of a `ServerAddr` is the `Debug` of its `Url`, user name and password included ("attempting
    // connection ... username: .., password: Some(..)"); an operator's `RUST_LOG=debug` would write the password of `NATS_URL` to the
    // log. The client (0.53) authenticates with the OPTIONS only and ignores the user info of an address (pinned by
    // `qa_o1b_trace_secrets::the_connect_the_server_sees_does_not_depend_on_the_user_info_of_the_url`), so nothing is lost by
    // taking it out here: there is nothing left to leak at any level, whatever `RUST_LOG` says.
    let client = options
        .connect(strip_userinfo(&config.url))
        .await
        // only the KIND: the error's text may quote the URL, user info included
        .map_err(|e| ConnectError::Address(e.kind().to_string()))?;
    // the first outcome: connected, or the first attempt failed, or the bound
    let started = tokio::time::Instant::now();
    loop {
        if stats.connected_once()
            || client.connection_state() == async_nats::connection::State::Connected
        {
            info!(url = %shown, "connected to NATS (auto-reconnecting)");
            return Ok(client);
        }
        if stats.attempt_failed() || started.elapsed() >= policy.start_wait {
            warn!(
                url = %shown,
                "NATS is not reachable yet; the process starts and the bus connects in the background (it retries with pauses of at most {} s)",
                policy.max_pause.as_secs()
            );
            return Ok(client);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The URL (or comma separated URL list) with the user info of each removed, for the logs.
pub fn strip_userinfo(url: &str) -> String {
    url.split(',')
        .map(|part| {
            let part = part.trim();
            let (scheme, rest) = match part.find("://") {
                Some(i) => (&part[..i + 3], &part[i + 3..]),
                None => ("", part),
            };
            // The user info ends at the LAST '@' of the part, wherever the '/', '?' or '#' that a careless password holds (base64
            // passwords contain '/' and '+') would have ended the authority: cutting at the authority left such a password in the
            // log (BERSERK QA of VEZHA-210). A NATS URL has no path or query, so nothing real is lost.
            match rest.rfind('@') {
                Some(at) => format!("{scheme}{}", &rest[at + 1..]),
                None => part.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}
