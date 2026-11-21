//! TEST-ONLY in-process Telegram Bot API stub (VEZHA-47).
//!
//! `notify.rs` talks to `https://api.telegram.org/bot<token>/...` (`sendMessage`
//! for notifications, `deleteWebhook` + `getUpdates` for the `/link <token>`
//! poller). The host is hard-coded: no configuration reaches it. So `notify.rs`
//! has ONE `#[cfg(test)]` seam, `telegram_api_base(bot_token)`: in a production
//! build it is the constant `https://api.telegram.org`; in a test build it
//! asks [`base_for`], which maps a bot token to the stub registered for it, and
//! anything unregistered to `http://127.0.0.1:9` (a closed loopback port), so a
//! test can never reach the real API. Keying by token (which is part of every
//! URL anyway) keeps tests that run in parallel apart.
//!
//! The stub records every request (method, path, query, body) and answers
//! according to [`TelegramMode`]; `getUpdates` answers from a queue of updates
//! and then holds the connection open (as the real long poll does), so the
//! poller does not spin.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use tokio::net::TcpListener;

/// How `sendMessage` (and every other method) answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TelegramMode {
    /// `200 {"ok":true,...}`.
    Ok,
    /// This status and body (e.g. `401 {"ok":false,"error_code":401,...}`).
    Fixed(u16, String),
    /// Accept the connection and close it without a response.
    Drop,
    /// Accept the request and never answer it (an hour), like a peer that
    /// stopped responding.
    Hang,
    /// Answer `200 {"ok":true,...}` after this long (a slow but working peer, VEZHA-134).
    Slow(Duration),
}

/// One request the stub received.
#[derive(Clone, Debug)]
pub(crate) struct TelegramCall {
    pub(crate) method: String,
    /// The path without the query, e.g. `/bot<token>/sendMessage`.
    pub(crate) path: String,
    pub(crate) query: String,
    pub(crate) body: String,
}

impl TelegramCall {
    pub(crate) fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or(serde_json::Value::Null)
    }
}

struct Inner {
    dropping: AtomicBool,
    mode: Mutex<TelegramMode>,
    calls: Mutex<Vec<TelegramCall>>,
    updates: Mutex<Vec<serde_json::Value>>,
    /// Requests being handled right now, and the most there ever were at once (VEZHA-134).
    in_flight: AtomicUsize,
    peak_in_flight: AtomicUsize,
}

/// Counts one request in flight for as long as it lives (hyper drops the handler when the
/// client closes the connection, which is how a timed-out request stops counting).
struct InFlightGuard(Arc<Inner>);

impl InFlightGuard {
    fn new(inner: &Arc<Inner>) -> InFlightGuard {
        let now = inner.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        inner.peak_in_flight.fetch_max(now, Ordering::SeqCst);
        InFlightGuard(inner.clone())
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(crate) struct TelegramStub {
    inner: Arc<Inner>,
    pub(crate) token: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TelegramStub {
    fn drop(&mut self) {
        registry().lock().unwrap().remove(&self.token);
        self.task.abort();
    }
}

fn registry() -> &'static Mutex<HashMap<String, String>> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    REGISTRY.get_or_init(Default::default)
}

/// The API base URL `notify.rs` must use for `bot_token` in a test build.
pub(crate) fn base_for(bot_token: &str) -> String {
    registry()
        .lock()
        .unwrap()
        .get(bot_token)
        .cloned()
        .unwrap_or_else(|| "http://127.0.0.1:9".to_string())
}

async fn handle(
    State(inner): State<Arc<Inner>>,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Response {
    let call = TelegramCall {
        method: method.to_string(),
        path: uri.path().to_string(),
        query: uri.query().unwrap_or("").to_string(),
        body: String::from_utf8_lossy(&body).into_owned(),
    };
    inner.calls.lock().unwrap().push(call.clone());
    let _in_flight = InFlightGuard::new(&inner);
    let mode = inner.mode.lock().unwrap().clone();
    match mode {
        // `Drop` is handled by the listener (connections are closed before a
        // request is read), so a request never gets here in that mode.
        TelegramMode::Drop => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        TelegramMode::Hang => {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            StatusCode::GATEWAY_TIMEOUT.into_response()
        }
        TelegramMode::Slow(delay) => {
            tokio::time::sleep(delay).await;
            (
                [("content-type", "application/json")],
                r#"{"ok":true,"result":true}"#,
            )
                .into_response()
        }
        TelegramMode::Fixed(status, text) => (
            StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            [("content-type", "application/json")],
            text,
        )
            .into_response(),
        TelegramMode::Ok => {
            if call.path.ends_with("/getUpdates") {
                let next = {
                    let mut updates = inner.updates.lock().unwrap();
                    (!updates.is_empty()).then(|| updates.remove(0))
                };
                match next {
                    Some(update) => (
                        [("content-type", "application/json")],
                        serde_json::json!({"ok": true, "result": [update]}).to_string(),
                    )
                        .into_response(),
                    None => {
                        // the long poll: nothing to report, hold the request
                        tokio::time::sleep(Duration::from_secs(3600)).await;
                        StatusCode::OK.into_response()
                    }
                }
            } else {
                (
                    [("content-type", "application/json")],
                    r#"{"ok":true,"result":true}"#,
                )
                    .into_response()
            }
        }
    }
}

/// A plain listener that closes every connection at once while the stub is in
/// [`TelegramMode::Drop`] (the pattern of `oidc_stub`).
struct StubListener {
    inner: TcpListener,
    state: Arc<Inner>,
}

impl axum::serve::Listener for StubListener {
    type Io = tokio::net::TcpStream;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (io, addr) = axum::serve::Listener::accept(&mut self.inner).await;
            if self.state.dropping.load(Ordering::SeqCst) {
                drop(io);
                continue;
            }
            return (io, addr);
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

impl TelegramStub {
    /// Starts the stub and registers it under a fresh bot token.
    pub(crate) async fn start() -> TelegramStub {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the Telegram stub on a loopback port");
        let port = listener.local_addr().unwrap().port();
        let inner = Arc::new(Inner {
            dropping: AtomicBool::new(false),
            mode: Mutex::new(TelegramMode::Ok),
            calls: Mutex::new(Vec::new()),
            updates: Mutex::new(Vec::new()),
            in_flight: AtomicUsize::new(0),
            peak_in_flight: AtomicUsize::new(0),
        });
        let router = Router::new().fallback(handle).with_state(inner.clone());
        let listener = StubListener {
            inner: listener,
            state: inner.clone(),
        };
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        // 123456:ABC-style, but unique per stub and obviously fake.
        let token = format!(
            "{}:TEST-{}",
            100_000 + u32::from(port),
            uuid::Uuid::new_v4().simple()
        );
        registry()
            .lock()
            .unwrap()
            .insert(token.clone(), format!("http://127.0.0.1:{port}"));
        TelegramStub { inner, token, task }
    }

    pub(crate) fn set_mode(&self, mode: TelegramMode) {
        self.inner
            .dropping
            .store(mode == TelegramMode::Drop, Ordering::SeqCst);
        *self.inner.mode.lock().unwrap() = mode;
    }

    /// Queues an update for the next `getUpdates`.
    pub(crate) fn push_update(&self, update: serde_json::Value) {
        self.inner.updates.lock().unwrap().push(update);
    }

    /// Requests being handled right now.
    pub(crate) fn in_flight(&self) -> usize {
        self.inner.in_flight.load(Ordering::SeqCst)
    }

    /// The most requests that were ever being handled at the same time.
    pub(crate) fn peak_in_flight(&self) -> usize {
        self.inner.peak_in_flight.load(Ordering::SeqCst)
    }

    pub(crate) fn calls(&self) -> Vec<TelegramCall> {
        self.inner.calls.lock().unwrap().clone()
    }

    /// The calls whose path ends with `/<method>`.
    pub(crate) fn calls_of(&self, method: &str) -> Vec<TelegramCall> {
        self.calls()
            .into_iter()
            .filter(|c| c.path.ends_with(&format!("/{method}")))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unregistered_tokens_never_reach_a_real_host() {
        assert_eq!(base_for("not-a-registered-token"), "http://127.0.0.1:9");
        let stub = TelegramStub::start().await;
        assert!(base_for(&stub.token).starts_with("http://127.0.0.1:"));
        let token = stub.token.clone();
        drop(stub);
        assert_eq!(base_for(&token), "http://127.0.0.1:9");
    }
}
