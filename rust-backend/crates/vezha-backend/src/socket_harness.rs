//! TEST-ONLY real-socket tier (VEZHA-48).
//!
//! The in-process harness (`http_harness`, `Router::oneshot`) cannot upgrade a
//! WebSocket and cannot read a streamed body. This module serves the SAME router
//! (`build_router`, through `TestApp`) with `axum::serve` on `127.0.0.1:0`, exactly
//! as `run_business_api` does, and talks to it over TCP:
//!
//! * [`SocketServer`] - the listener and the serving task (aborted on drop).
//! * [`http_request`] / [`sse_open`] - a small HTTP/1.1 client written here over
//!   `tokio::net::TcpStream` (no dependency): `Connection: close`, `Content-Length`
//!   and chunked bodies; [`SseStream`] yields one Server-Sent Event at a time.
//! * [`ws_connect`] / [`WsClient`] - a WebSocket client on `tokio-tungstenite`
//!   (dev-dependency; it is already in `Cargo.lock` because axum serves WebSockets
//!   with it). A refused handshake comes back as the plain HTTP response.
//!
//! A clean close (EOF) ends a body; a read error does not (VEZHA-157): it fails the test, and
//! only the `_tolerating_reset` readers, for a test that expects a reset, accept it.
//!
//! Robustness rules (the tests run in parallel, `--test-threads 8`): every socket
//! is an ephemeral port, every await is bounded by [`within`], which fails with a
//! readable message instead of hanging, and nothing sleeps to decide a result: an
//! ABSENCE (nothing was relayed) is proved by sending a marker afterwards and
//! reading only the marker.

use std::future::Future;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::http_harness::HttpResponse;

/// The default bound of one awaited step.
pub(crate) const STEP: Duration = Duration::from_secs(10);

/// Awaits `fut` for at most `limit`; a timeout panics with what was awaited, so
/// a hang shows up as a readable failure.
pub(crate) async fn within<T>(what: &str, limit: Duration, fut: impl Future<Output = T>) -> T {
    match tokio::time::timeout(limit, fut).await {
        Ok(value) => value,
        Err(_) => panic!("timed out after {limit:?} waiting for {what}"),
    }
}

// ---------------------------------------------------------------------------
// Progress-based waits (train 2 fix slice for VEZHA-156 / VEZHA-165 / VEZHA-166)
// ---------------------------------------------------------------------------
//
// A fixed bound (`STEP`, a 120 s `BULK`) is a statement about the SPEED of the host, and the
// work these waits cover (hundreds of one-by-one inserts, fifty racing joins over one
// connection) scales with the load of the host: a bound that is generous on a quiet machine
// failed three DB-tier tests on a loaded one (load average 20-70 on 24 cores) although the code
// under test was fine. A wait on DB or network WORK therefore does not fail because time passed;
// it fails when nothing has moved for a long time ([`NO_PROGRESS`]) or when it has run for an
// absurd time in total ([`PROGRESS_CAP`]), and the failure says what was observed. A wait whose
// subject is a duration (a timer the product owns, an ordering that must hold within a bound)
// keeps `within` and its fixed bound.

/// How long a progress-based wait may observe no change at all before it fails.
pub(crate) const NO_PROGRESS: Duration = Duration::from_secs(60);

/// The absolute cap of a progress-based wait, however steadily it progresses.
pub(crate) const PROGRESS_CAP: Duration = Duration::from_secs(600);

/// The bound of ONE awaited task of which no progress can be observed from outside (a single
/// join that is parked on a database lock, for example): the work takes milliseconds when the
/// host is quiet, so this is a hang detector, not a speed assertion. Use [`join_with_progress`]
/// or [`until_progress`] where the work has steps that can be seen.
pub(crate) const LOADED_STEP: Duration = Duration::from_secs(60);

/// How often [`until_progress`] observes.
const OBSERVE_EVERY: Duration = Duration::from_millis(25);

/// One observation of a progress-based wait.
pub(crate) enum Observed<T> {
    /// The awaited state is there.
    Done(T),
    /// Not yet; the text says what is seen NOW ("1200 of 1500 rows"). A change of the text since
    /// the previous observation counts as progress, and the last text goes into the failure.
    Pending(String),
}

/// What a progress-based wait has seen so far.
struct Watch {
    what: String,
    no_progress: Duration,
    cap: Duration,
    started: Instant,
    changed_at: Instant,
    changes: usize,
    first: String,
    last: String,
}

impl Watch {
    fn new(what: &str, no_progress: Duration, cap: Duration) -> Watch {
        let now = Instant::now();
        Watch {
            what: what.to_string(),
            no_progress,
            cap,
            started: now,
            changed_at: now,
            changes: 0,
            first: "(nothing observed)".to_string(),
            last: "(nothing observed)".to_string(),
        }
    }

    /// Records an observation; a different one than the last is progress.
    fn see(&mut self, seen: String) {
        if self.changes == 0 {
            self.first = seen.clone();
        }
        if self.changes == 0 || seen != self.last {
            self.changes += 1;
            self.changed_at = Instant::now();
        }
        self.last = seen;
    }

    /// How long the wait may still go on before the nearer of its two deadlines.
    fn left(&self) -> Duration {
        self.no_progress
            .saturating_sub(self.changed_at.elapsed())
            .min(self.cap.saturating_sub(self.started.elapsed()))
    }

    fn check(&self) {
        let stalled = self.changed_at.elapsed() >= self.no_progress;
        if !stalled && self.started.elapsed() < self.cap {
            return;
        }
        let why = if stalled {
            format!("no progress for {:?}", self.no_progress)
        } else {
            format!(
                "the cap of {:?} was reached while it was still progressing",
                self.cap
            )
        };
        panic!(
            "timed out after {:?} waiting for {}: {why}; progress observed: {} change(s), first \
             observation `{}`, last observation `{}`",
            self.started.elapsed(),
            self.what,
            self.changes,
            self.first,
            self.last
        );
    }
}

/// Observes `poll` until it is [`Observed::Done`]. Fails (panics, with the progress that was
/// observed) after `no_progress` without a change of the observation, or after `cap` in total.
/// A `poll` that itself hangs is cut at the same deadlines.
pub(crate) async fn until_progress<T, Fut>(
    what: &str,
    no_progress: Duration,
    cap: Duration,
    mut poll: impl FnMut() -> Fut,
) -> T
where
    Fut: Future<Output = Observed<T>>,
{
    let mut watch = Watch::new(what, no_progress, cap);
    loop {
        match tokio::time::timeout(watch.left(), poll()).await {
            Ok(Observed::Done(value)) => return value,
            Ok(Observed::Pending(seen)) => watch.see(seen),
            Err(_) => {}
        }
        watch.check();
        tokio::time::sleep(OBSERVE_EVERY).await;
    }
}

/// Awaits `fut` while `probe` (a text that says what is moving elsewhere: the calls that a
/// server has answered, the rows written) keeps changing. For ONE await whose own progress
/// cannot be seen but whose host is shared with other work of the same test (fifty joins over one
/// database connection are answered one after the other, so the last one waits for the other
/// forty-nine). Fails after `no_progress` without a change of the probe or after `cap` in total.
pub(crate) async fn await_with_progress<T>(
    what: &str,
    no_progress: Duration,
    cap: Duration,
    fut: impl Future<Output = T>,
    mut probe: impl FnMut() -> String,
) -> T {
    tokio::pin!(fut);
    let mut watch = Watch::new(what, no_progress, cap);
    watch.see(probe());
    loop {
        match tokio::time::timeout(PROBE_EVERY.min(watch.left()), &mut fut).await {
            Ok(value) => return value,
            Err(_) => {
                watch.see(probe());
                watch.check();
            }
        }
    }
}

/// How often [`await_with_progress`] looks at its probe while the future is pending.
const PROBE_EVERY: Duration = Duration::from_millis(250);

/// Awaits every task; each completion is progress. Returns the outputs in the order of `tasks`.
/// Fails after `no_progress` without a completion or after `cap` in total, saying how many of
/// the tasks had finished. A task that panicked fails at once with its panic.
pub(crate) async fn join_with_progress<T>(
    what: &str,
    tasks: Vec<JoinHandle<T>>,
    no_progress: Duration,
    cap: Duration,
) -> Vec<T> {
    let total = tasks.len();
    let mut watch = Watch::new(what, no_progress, cap);
    watch.see(format!("0 of {total} tasks finished"));
    let mut pending: futures_util::stream::FuturesUnordered<_> = tasks
        .into_iter()
        .enumerate()
        .map(|(index, task)| async move { (index, task.await) })
        .collect();
    let mut done: Vec<Option<T>> = (0..total).map(|_| None).collect();
    let mut finished = 0usize;
    while finished < total {
        match tokio::time::timeout(watch.left(), pending.next()).await {
            Ok(Some((index, output))) => {
                done[index] =
                    Some(output.unwrap_or_else(|e| panic!("{what}: task {index} failed: {e}")));
                finished += 1;
                watch.see(format!("{finished} of {total} tasks finished"));
            }
            Ok(None) => break,
            Err(_) => watch.check(),
        }
    }
    done.into_iter()
        .map(|d| d.expect("every task finished"))
        .collect()
}

/// The router served on a loopback port.
pub(crate) struct SocketServer {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl SocketServer {
    /// Binds `127.0.0.1:0` and serves `router` the way `run_business_api` does
    /// (`axum::serve(browser_listener(listener), router.into_make_service_with_connect_info())`:
    /// the browser sockets carry `TCP_NOTSENT_LOWAT`, VEZHA-241, and the TCP peer is known to the
    /// router, VEZHA-209).
    pub(crate) async fn start(router: Router) -> SocketServer {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let addr = listener.local_addr().expect("the bound address");
        let task = tokio::spawn(async move {
            let _ = axum::serve(
                crate::browser_socket::browser_listener(listener),
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        SocketServer { addr, task }
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for SocketServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// ---------------------------------------------------------------------------
// HTTP/1.1 client
// ---------------------------------------------------------------------------

enum BodyMode {
    Length(usize),
    Chunked,
    UntilClose,
}

/// The body of an open response, read piece by piece.
///
/// The end of a body is told apart from a failure of the connection (VEZHA-157): the server
/// closing the stream (`read` returns 0: a clean close, FIN) ends the body, and an I/O error
/// (a reset, an abort, any other failure of the socket) is NOT an end. [`BodyReader::next_piece`]
/// fails the test with a message that names the error; only a test that EXPECTS a reset reads
/// through [`BodyReader::next_piece_tolerating_reset`], which ends the body on a reset and keeps
/// the error for [`BodyReader::reset`].
pub(crate) struct BodyReader {
    stream: TcpStream,
    buf: Vec<u8>,
    mode: BodyMode,
    finished: bool,
    /// The text of the reset that ended the body, when it ended by one (only
    /// [`BodyReader::next_piece_tolerating_reset`] gets here).
    reset: Option<String>,
}

/// Is `error` the connection being torn down by the peer (as opposed to any other failure)?
fn is_reset(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset};
    matches!(
        error.kind(),
        ConnectionReset | ConnectionAborted | BrokenPipe
    )
}

impl BodyReader {
    /// `Ok(true)`: bytes were read; `Ok(false)`: the server closed the connection cleanly (EOF);
    /// `Err`: the read failed.
    async fn fill(&mut self) -> std::io::Result<bool> {
        let mut chunk = [0u8; 8192];
        match self.stream.read(&mut chunk).await? {
            0 => Ok(false),
            n => {
                self.buf.extend_from_slice(&chunk[..n]);
                Ok(true)
            }
        }
    }

    /// The text of the reset that ended this body, if it ended by one (see
    /// [`BodyReader::next_piece_tolerating_reset`]); `None` after a clean close or while open.
    pub(crate) fn reset(&self) -> Option<&str> {
        self.reset.as_deref()
    }

    /// The next piece of the decoded body; `None` at its end (the server closed the connection
    /// cleanly, or the framing says the body is complete). A read ERROR is not an end: it fails
    /// the test, because a test that expects a clean close must not pass on a reset.
    pub(crate) async fn next_piece(&mut self) -> Option<Vec<u8>> {
        match self.read_piece().await {
            Ok(piece) => piece,
            Err(error) => panic!(
                "reading the response body failed with an I/O error ({:?}: {error}), which is not \
                 a clean close of the connection; a test that expects the server to reset it reads \
                 through `next_piece_tolerating_reset`",
                error.kind()
            ),
        }
    }

    /// Like [`BodyReader::next_piece`], for a test that EXPECTS the connection to be reset: a
    /// reset or abort by the peer ends the body (and is kept for [`BodyReader::reset`]). Any other
    /// I/O error still fails the test.
    pub(crate) async fn next_piece_tolerating_reset(&mut self) -> Option<Vec<u8>> {
        match self.read_piece().await {
            Ok(piece) => piece,
            Err(error) if is_reset(&error) => {
                self.finished = true;
                self.reset = Some(format!("{:?}: {error}", error.kind()));
                None
            }
            Err(error) => panic!(
                "reading the response body failed with an I/O error ({:?}: {error}) that is not \
                 a reset",
                error.kind()
            ),
        }
    }

    async fn read_piece(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        if self.finished {
            return Ok(None);
        }
        match self.mode {
            BodyMode::UntilClose => {
                if self.buf.is_empty() && !self.fill().await? {
                    self.finished = true;
                    return Ok(None);
                }
                Ok(Some(std::mem::take(&mut self.buf)))
            }
            BodyMode::Length(remaining) => {
                if remaining == 0 {
                    self.finished = true;
                    return Ok(None);
                }
                if self.buf.is_empty() && !self.fill().await? {
                    self.finished = true;
                    return Ok(None);
                }
                let take = remaining.min(self.buf.len());
                let piece: Vec<u8> = self.buf.drain(..take).collect();
                self.mode = BodyMode::Length(remaining - take);
                Ok(Some(piece))
            }
            BodyMode::Chunked => loop {
                // "<hex size>[;ext]\r\n<data>\r\n"
                let Some(line_end) = find(&self.buf, b"\r\n") else {
                    if !self.fill().await? {
                        self.finished = true;
                        return Ok(None);
                    }
                    continue;
                };
                let size_text = String::from_utf8_lossy(&self.buf[..line_end]).into_owned();
                let size = usize::from_str_radix(size_text.split(';').next().unwrap().trim(), 16)
                    .unwrap_or_else(|_| panic!("bad chunk size line {size_text:?}"));
                if size == 0 {
                    self.finished = true;
                    return Ok(None);
                }
                let need = line_end + 2 + size + 2;
                while self.buf.len() < need {
                    if !self.fill().await? {
                        self.finished = true;
                        return Ok(None);
                    }
                }
                let piece = self.buf[line_end + 2..line_end + 2 + size].to_vec();
                self.buf.drain(..need);
                return Ok(Some(piece));
            },
        }
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Sends one request and returns the response head and a reader for the body.
async fn send_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> (HttpResponse, BodyReader) {
    let mut stream = within("the TCP connect", STEP, TcpStream::connect(addr))
        .await
        .expect("connect to the served router");
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        request.push_str(&format!("content-length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    let mut bytes = request.into_bytes();
    bytes.extend_from_slice(body);
    within("writing the request", STEP, stream.write_all(&bytes))
        .await
        .expect("write the request");

    let mut buf = Vec::new();
    let head_end = within("the response head", STEP, async {
        loop {
            if let Some(i) = find(&buf, b"\r\n\r\n") {
                return i;
            }
            let mut chunk = [0u8; 4096];
            let n = stream.read(&mut chunk).await.unwrap_or_else(|error| {
                panic!(
                    "reading the response head failed with an I/O error ({:?}: {error})",
                    error.kind()
                )
            });
            assert!(
                n > 0,
                "the server closed the connection before a response head"
            );
            buf.extend_from_slice(&chunk[..n]);
        }
    })
    .await;
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let rest = buf[head_end + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("a status line");
    let status: u16 = status_line
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("bad status line {status_line:?}"));
    let mut header_map = HeaderMap::new();
    for line in lines {
        let (name, value) = line.split_once(':').expect("a header line");
        header_map.append(
            HeaderName::from_bytes(name.trim().as_bytes()).expect("header name"),
            HeaderValue::from_str(value.trim()).expect("header value"),
        );
    }
    let mode = if header_map
        .get("transfer-encoding")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        BodyMode::Chunked
    } else if let Some(length) = header_map
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
    {
        BodyMode::Length(length)
    } else {
        BodyMode::UntilClose
    };
    let response = HttpResponse {
        status: StatusCode::from_u16(status).expect("a valid status"),
        headers: header_map,
        body: Bytes::new(),
    };
    (
        response,
        BodyReader {
            stream,
            buf: rest,
            mode,
            finished: false,
            reset: None,
        },
    )
}

/// One request/response over a loopback connection, the body read to its end
/// (bounded by [`STEP`] per piece, and 10 000 pieces).
pub(crate) async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> HttpResponse {
    let (mut response, mut reader) = send_request(addr, method, path, headers, body).await;
    let mut all = Vec::new();
    for _ in 0..10_000 {
        match within("a response body piece", STEP, reader.next_piece()).await {
            Some(piece) => all.extend_from_slice(&piece),
            None => break,
        }
    }
    response.body = Bytes::from(all);
    response
}

// ---------------------------------------------------------------------------
// Server-Sent Events
// ---------------------------------------------------------------------------

/// An open `text/event-stream` response.
pub(crate) struct SseStream {
    /// Status and headers (the body stays empty; events come from `next_event`).
    pub(crate) head: HttpResponse,
    reader: BodyReader,
    pending: String,
    ended: bool,
}

/// One event block of the stream: the lines between blank lines, as sent
/// (`data: ...`, `: comment`, `event: ...`).
pub(crate) type SseEvent = Vec<String>;

/// Opens a GET and returns as soon as the response head has arrived.
pub(crate) async fn sse_open(
    addr: SocketAddr,
    path: &str,
    headers: &[(String, String)],
) -> SseStream {
    let mut all = headers.to_vec();
    all.push(("accept".to_string(), "text/event-stream".to_string()));
    let (head, reader) = send_request(addr, "GET", path, &all, &[]).await;
    SseStream {
        head,
        reader,
        pending: String::new(),
        ended: false,
    }
}

impl SseStream {
    /// Did the server end the stream (as opposed to a read that timed out)?
    pub(crate) fn ended(&self) -> bool {
        self.ended
    }

    /// The text of the reset that ended the stream, if it ended by one (only the `_tolerating_reset`
    /// readers get there); `None` after a clean close or while open.
    pub(crate) fn reset(&self) -> Option<&str> {
        self.reader.reset()
    }

    /// The next event, or `None` when the stream ended (the server closed it cleanly) or `limit`
    /// passed without a complete event. A read ERROR (a reset, an abort) is not an end of the
    /// stream: it fails the test (VEZHA-157); a test that expects a reset uses
    /// [`SseStream::next_event_tolerating_reset`].
    pub(crate) async fn next_event(&mut self, limit: Duration) -> Option<SseEvent> {
        self.next_event_reading(limit, false).await
    }

    /// [`SseStream::next_event`] for a test that EXPECTS the server to reset the connection: the
    /// reset ends the stream (`ended()` is true, [`SseStream::reset`] says why). Any other I/O
    /// error still fails the test.
    pub(crate) async fn next_event_tolerating_reset(
        &mut self,
        limit: Duration,
    ) -> Option<SseEvent> {
        self.next_event_reading(limit, true).await
    }

    async fn next_event_reading(
        &mut self,
        limit: Duration,
        tolerate_reset: bool,
    ) -> Option<SseEvent> {
        let outcome = tokio::time::timeout(limit, async {
            loop {
                if let Some(i) = self.pending.find("\n\n") {
                    let block: String = self.pending.drain(..i + 2).collect();
                    return Some(
                        block
                            .trim_end_matches('\n')
                            .split('\n')
                            .map(str::to_string)
                            .collect::<Vec<_>>(),
                    );
                }
                let piece = if tolerate_reset {
                    self.reader.next_piece_tolerating_reset().await
                } else {
                    self.reader.next_piece().await
                };
                match piece {
                    Some(piece) => self
                        .pending
                        .push_str(&String::from_utf8_lossy(&piece).replace("\r\n", "\n")),
                    None => return None,
                }
            }
        })
        .await;
        match outcome {
            Ok(Some(event)) => Some(event),
            Ok(None) => {
                self.ended = true;
                None
            }
            Err(_) => None,
        }
    }

    /// The next event IF one can be read right now without waiting: for tests
    /// that run under a paused clock, where a timeout would not be wall time.
    /// `None` means nothing complete has arrived (or the stream ended, see
    /// [`SseStream::ended`]).
    pub(crate) async fn poll_event(&mut self) -> Option<SseEvent> {
        loop {
            if let Some(i) = self.pending.find("\n\n") {
                let block: String = self.pending.drain(..i + 2).collect();
                return Some(
                    block
                        .trim_end_matches('\n')
                        .split('\n')
                        .map(str::to_string)
                        .collect(),
                );
            }
            match futures_util::poll!(Box::pin(self.reader.next_piece())) {
                std::task::Poll::Ready(Some(piece)) => self
                    .pending
                    .push_str(&String::from_utf8_lossy(&piece).replace("\r\n", "\n")),
                std::task::Poll::Ready(None) => {
                    self.ended = true;
                    return None;
                }
                std::task::Poll::Pending => return None,
            }
        }
    }

    /// Like [`SseStream::next_event`] but a timeout or an end of stream panics.
    pub(crate) async fn expect_event(&mut self, what: &str, limit: Duration) -> SseEvent {
        match self.next_event(limit).await {
            Some(event) => event,
            None => panic!(
                "the event stream ended or went quiet within {limit:?} while waiting for {what}"
            ),
        }
    }

    /// The whole body of the response as plain bytes (for a non-stream answer,
    /// such as an error envelope).
    pub(crate) async fn read_body(mut self) -> HttpResponse {
        let mut all = self.pending.into_bytes();
        for _ in 0..10_000 {
            match within("a response body piece", STEP, self.reader.next_piece()).await {
                Some(piece) => all.extend_from_slice(&piece),
                None => break,
            }
        }
        self.head.body = Bytes::from(all);
        self.head
    }

    /// Reads events until the stream ends; panics when it does not end within
    /// `limit` per event, or after `max` events.
    pub(crate) async fn read_to_end(&mut self, limit: Duration, max: usize) -> Vec<SseEvent> {
        let mut events = Vec::new();
        for _ in 0..max {
            match self.next_event(limit).await {
                Some(event) => events.push(event),
                None => return events,
            }
        }
        panic!("the event stream did not end within {max} events");
    }

    /// [`SseStream::read_to_end`] for a test that EXPECTS the server to reset the connection (see
    /// [`SseStream::next_event_tolerating_reset`]).
    pub(crate) async fn read_to_end_tolerating_reset(
        &mut self,
        limit: Duration,
        max: usize,
    ) -> Vec<SseEvent> {
        let mut events = Vec::new();
        for _ in 0..max {
            match self.next_event_tolerating_reset(limit).await {
                Some(event) => events.push(event),
                None => return events,
            }
        }
        panic!("the event stream did not end within {max} events");
    }
}

// ---------------------------------------------------------------------------
// WebSocket
// ---------------------------------------------------------------------------

/// What came off a WebSocket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WsEvent {
    Binary(Vec<u8>),
    Text(String),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    /// A close frame: `(code, reason)`, or `None` for a frame without a body.
    Close(Option<(u16, String)>),
    /// The TCP stream ended with no close frame.
    Ended,
    /// A protocol or I/O error (text of the error).
    Error(String),
}

/// The result of the opening handshake.
pub(crate) enum WsOutcome {
    /// `101`: the open socket and the handshake response.
    Open(Box<WsClient>, HttpResponse),
    /// The server answered the handshake with a plain HTTP response.
    Refused(HttpResponse),
}

/// A connected WebSocket (the client side).
pub(crate) struct WsClient {
    socket: WebSocketStream<TcpStream>,
}

/// Opens a WebSocket to `path` with extra request headers (`Authorization`,
/// `Cookie`, `Origin`, `X-Forwarded-For`, ...). `Sec-WebSocket-Key` and the other
/// handshake headers are the client library's.
pub(crate) async fn ws_connect(
    addr: SocketAddr,
    path: &str,
    headers: &[(String, String)],
) -> WsOutcome {
    let stream = within("the TCP connect", STEP, TcpStream::connect(addr))
        .await
        .expect("connect to the served router");
    let mut request = format!("ws://{addr}{path}")
        .into_client_request()
        .expect("a WebSocket request");
    for (name, value) in headers {
        request.headers_mut().insert(
            HeaderName::from_bytes(name.as_bytes()).expect("header name"),
            HeaderValue::from_str(value).expect("header value"),
        );
    }
    match within(
        "the WebSocket handshake",
        STEP,
        tokio_tungstenite::client_async(request, stream),
    )
    .await
    {
        Ok((socket, response)) => {
            let head = HttpResponse {
                status: response.status(),
                headers: response.headers().clone(),
                body: Bytes::new(),
            };
            WsOutcome::Open(Box::new(WsClient { socket }), head)
        }
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
            let body = response.body().clone().unwrap_or_default();
            WsOutcome::Refused(HttpResponse {
                status: response.status(),
                headers: response.headers().clone(),
                body: Bytes::from(body),
            })
        }
        Err(other) => panic!("the WebSocket handshake failed without an HTTP answer: {other}"),
    }
}

impl WsClient {
    pub(crate) async fn send_binary(&mut self, data: &[u8]) {
        within(
            "sending a binary frame",
            STEP,
            self.socket.send(Message::Binary(data.to_vec().into())),
        )
        .await
        .expect("send a binary frame");
    }

    pub(crate) async fn send_text(&mut self, text: &str) {
        within(
            "sending a text frame",
            STEP,
            self.socket.send(Message::Text(text.to_string().into())),
        )
        .await
        .expect("send a text frame");
    }

    pub(crate) async fn send_ping(&mut self, data: &[u8]) {
        within(
            "sending a ping",
            STEP,
            self.socket.send(Message::Ping(data.to_vec().into())),
        )
        .await
        .expect("send a ping");
    }

    /// Sends a close frame (the server is expected to answer and end). `false`
    /// when the frame could not be sent because the socket was already over.
    pub(crate) async fn send_close(&mut self, code: u16, reason: &str) -> bool {
        let frame = CloseFrame {
            code: CloseCode::from(code),
            reason: reason.to_string().into(),
        };
        within(
            "sending a close frame",
            STEP,
            self.socket.send(Message::Close(Some(frame))),
        )
        .await
        .is_ok()
    }

    /// The next frame within `limit`, or `None` on a timeout (so a test can say
    /// "nothing arrived"; prefer a marker over a timeout for that).
    pub(crate) async fn next_event(&mut self, limit: Duration) -> Option<WsEvent> {
        let next = tokio::time::timeout(limit, self.socket.next()).await.ok()?;
        Some(match next {
            None => WsEvent::Ended,
            Some(Err(e)) => WsEvent::Error(e.to_string()),
            Some(Ok(Message::Binary(b))) => WsEvent::Binary(b.to_vec()),
            Some(Ok(Message::Text(t))) => WsEvent::Text(t.as_str().to_string()),
            Some(Ok(Message::Ping(b))) => WsEvent::Ping(b.to_vec()),
            Some(Ok(Message::Pong(b))) => WsEvent::Pong(b.to_vec()),
            Some(Ok(Message::Close(frame))) => {
                WsEvent::Close(frame.map(|f| (u16::from(f.code), f.reason.as_str().to_string())))
            }
            Some(Ok(Message::Frame(_))) => WsEvent::Error("a raw frame".to_string()),
        })
    }

    /// The next DATA frame (binary or text), skipping pings and pongs; panics on
    /// a timeout, a close or an error.
    pub(crate) async fn expect_data(&mut self, what: &str, limit: Duration) -> WsEvent {
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match self.next_event(left).await {
                Some(event @ (WsEvent::Binary(_) | WsEvent::Text(_))) => return event,
                Some(WsEvent::Ping(_) | WsEvent::Pong(_)) => continue,
                Some(other) => panic!("expected a data frame ({what}), got {other:?}"),
                None => panic!("timed out after {limit:?} waiting for a data frame ({what})"),
            }
        }
    }

    /// Reads frames until the socket is over (a close frame, the end of the
    /// stream or an error) and returns that last event, ignoring pings, pongs and
    /// data; panics on a timeout.
    pub(crate) async fn expect_end(&mut self, what: &str, limit: Duration) -> WsEvent {
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match self.next_event(left).await {
                Some(event @ (WsEvent::Close(_) | WsEvent::Ended | WsEvent::Error(_))) => {
                    return event;
                }
                Some(_) => continue,
                None => panic!("timed out after {limit:?} waiting for the socket to end ({what})"),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests of the harness itself
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_harness::TestApp;
    use axum::routing::get;

    /// A router with one chunked stream, one WebSocket echo and one JSON route,
    /// so the client code is tested without the backend.
    fn toy_router() -> Router {
        use axum::extract::ws::{Message as AxMessage, WebSocketUpgrade};
        use axum::response::sse::{Event, Sse};
        Router::new()
            .route("/plain", get(|| async { "plain body" }))
            .route(
                "/events",
                get(|| async {
                    let events = futures_util::stream::iter(vec![
                        Ok::<_, std::convert::Infallible>(Event::default().data("one")),
                        Ok(Event::default().comment("two")),
                        Ok(Event::default().event("named").data("three")),
                    ]);
                    Sse::new(events)
                }),
            )
            .route(
                "/echo",
                get(|ws: WebSocketUpgrade| async move {
                    ws.on_upgrade(|mut socket| async move {
                        while let Some(Ok(message)) = socket.recv().await {
                            match message {
                                AxMessage::Binary(b) => {
                                    let _ = socket.send(AxMessage::Binary(b)).await;
                                }
                                AxMessage::Text(t) => {
                                    let _ = socket.send(AxMessage::Text(t)).await;
                                }
                                // the loop ends when `recv` returns None, after the
                                // library has answered the close frame
                                _ => {}
                            }
                        }
                    })
                }),
            )
    }

    #[tokio::test]
    async fn the_http_client_reads_a_plain_and_a_chunked_response() {
        let server = SocketServer::start(toy_router()).await;
        let plain = http_request(server.addr(), "GET", "/plain", &[], &[]).await;
        assert_eq!(plain.status, StatusCode::OK);
        assert_eq!(plain.text(), "plain body");

        let mut sse = sse_open(server.addr(), "/events", &[]).await;
        assert_eq!(sse.head.status, StatusCode::OK);
        assert_eq!(sse.head.header("content-type"), Some("text/event-stream"));
        let events = sse.read_to_end(STEP, 10).await;
        assert_eq!(
            events,
            vec![
                vec!["data: one".to_string()],
                vec![": two".to_string()],
                vec!["event: named".to_string(), "data: three".to_string()],
            ]
        );
    }

    #[tokio::test]
    async fn the_websocket_client_sends_and_receives_binary_and_text_and_closes() {
        let server = SocketServer::start(toy_router()).await;
        let WsOutcome::Open(mut ws, head) = ws_connect(server.addr(), "/echo", &[]).await else {
            panic!("the handshake was refused");
        };
        assert_eq!(head.status, StatusCode::SWITCHING_PROTOCOLS);
        let bytes: Vec<u8> = (0..=255u8).collect();
        ws.send_binary(&bytes).await;
        assert_eq!(
            ws.expect_data("echo", STEP).await,
            WsEvent::Binary(bytes.clone())
        );
        ws.send_text("hello").await;
        assert_eq!(
            ws.expect_data("echo", STEP).await,
            WsEvent::Text("hello".to_string())
        );
        ws.send_close(1000, "bye").await;
        let end = ws.expect_end("the close handshake", STEP).await;
        assert!(matches!(end, WsEvent::Close(_) | WsEvent::Ended), "{end:?}");
    }

    #[tokio::test]
    async fn a_refused_websocket_handshake_is_the_plain_http_answer() {
        let server = SocketServer::start(toy_router()).await;
        let WsOutcome::Refused(response) = ws_connect(server.addr(), "/plain", &[]).await else {
            panic!("a route without an upgrade handler accepted a WebSocket");
        };
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.text(), "plain body");
    }

    #[tokio::test]
    async fn the_real_router_is_served_over_a_socket() {
        let app = TestApp::unconnected().await;
        let server = SocketServer::start(app.router.clone()).await;
        let response = http_request(server.addr(), "GET", "/healthz", &[], &[]).await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.text(), "ok");
    }

    /// A raw TCP server that answers ONE request with an event stream of one event (no length, no
    /// chunking: the body ends with the connection) and then closes the connection: with a FIN
    /// (`reset == false`) or with a RST (`reset == true`, `SO_LINGER` 0).
    async fn one_event_then_a_close(reset: bool) -> SocketAddr {
        answer_then_a_close(
            b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\ndata: one\n\n",
            reset,
        )
        .await
    }

    /// A raw TCP server that answers ONE request with exactly `answer` and then closes the
    /// connection with a FIN (`reset == false`) or a RST (`reset == true`, `SO_LINGER` 0).
    async fn answer_then_a_close(answer: &'static [u8], reset: bool) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("the bound address");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            // the whole request head is read first, so the close below has no unread data
            // behind it: a RST is then the linger, not a side effect of unread input
            let mut head = Vec::new();
            while find(&head, b"\r\n\r\n").is_none() {
                let mut chunk = [0u8; 1024];
                let n = stream.read(&mut chunk).await.expect("read the request");
                assert!(n > 0, "the client closed before its request was complete");
                head.extend_from_slice(&chunk[..n]);
            }
            stream.write_all(answer).await.expect("write the response");
            stream.flush().await.expect("flush");
            if reset {
                socket2::SockRef::from(&stream)
                    .set_linger(Some(Duration::ZERO))
                    .expect("SO_LINGER 0");
            }
            drop(stream);
        });
        addr
    }

    /// The panic text of `future`, which must panic.
    async fn panic_text<T>(future: impl Future<Output = T>) -> String {
        let outcome = std::panic::AssertUnwindSafe(future);
        let payload = futures_util::FutureExt::catch_unwind(outcome)
            .await
            .map(|_| ())
            .expect_err("must panic");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn a_clean_close_ends_the_stream_and_is_no_reset() {
        let addr = one_event_then_a_close(false).await;
        let mut sse = sse_open(addr, "/", &[]).await;
        let events = sse.read_to_end(STEP, 10).await;
        assert_eq!(events, vec![vec!["data: one".to_string()]]);
        assert!(sse.ended());
        assert_eq!(sse.reset(), None, "a FIN is not a reset");
    }

    #[tokio::test]
    async fn a_read_error_is_not_a_clean_close_and_fails_a_test_that_expects_one() {
        let addr = one_event_then_a_close(true).await;
        let mut sse = sse_open(addr, "/", &[]).await;
        // the event may be delivered before the reset is seen, or lost with it: either way the
        // strict reader must fail, with a message that says why (it used to end the stream)
        let text = panic_text(async {
            for _ in 0..3 {
                if sse.next_event(STEP).await.is_none() {
                    return;
                }
            }
        })
        .await;
        assert!(text.contains("I/O error"), "{text}");
        assert!(text.contains("not a clean close"), "{text}");
        assert!(text.contains("next_piece_tolerating_reset"), "{text}");
    }

    #[tokio::test]
    async fn a_test_that_expects_a_reset_reads_it_through_the_named_helper() {
        let addr = one_event_then_a_close(true).await;
        let mut sse = sse_open(addr, "/", &[]).await;
        // the event before the reset may or may not survive it
        let events = sse.read_to_end_tolerating_reset(STEP, 10).await;
        assert!(events.len() <= 1, "{events:?}");
        assert!(sse.ended());
        let reset = sse.reset().expect("the reset is kept");
        assert!(reset.contains("ConnectionReset"), "{reset}");
    }

    // VEZHA-157 QA: bodies that the framing says are NOT complete (10 of 100 declared bytes; a
    // chunk without the closing zero chunk) and that a RST cuts off. Only an error can end them,
    // so every strict reader must fail the test with the I/O error; before the fix `fill` turned
    // the error into an EOF and each of these read the cut-off body as a finished one.
    const SIZED_BODY_CUT_BY_A_RESET: &[u8] =
        b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\nconnection: close\r\n\r\n0123456789";
    const CHUNKED_BODY_CUT_BY_A_RESET: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n5\r\nhello\r\n";

    #[tokio::test]
    async fn http_request_fails_on_a_reset_inside_a_sized_body() {
        let addr = answer_then_a_close(SIZED_BODY_CUT_BY_A_RESET, true).await;
        let text = panic_text(http_request(addr, "GET", "/", &[], &[])).await;
        assert!(text.contains("I/O error"), "{text}");
    }

    #[tokio::test]
    async fn read_body_fails_on_a_reset_inside_a_chunked_body() {
        let addr = answer_then_a_close(CHUNKED_BODY_CUT_BY_A_RESET, true).await;
        let text = panic_text(async { sse_open(addr, "/", &[]).await.read_body().await }).await;
        assert!(text.contains("I/O error"), "{text}");
    }

    #[tokio::test]
    async fn poll_event_fails_on_a_reset_inside_a_chunked_body() {
        let addr = answer_then_a_close(CHUNKED_BODY_CUT_BY_A_RESET, true).await;
        let text = panic_text(async {
            let mut sse = sse_open(addr, "/", &[]).await;
            // `poll_event` never waits: the reset is seen by one of the polls (a loopback RST
            // arrives at once; the bound is generous, 5 s)
            for _ in 0..250 {
                sse.poll_event().await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(text.contains("I/O error"), "{text}");
        assert!(text.contains("not a clean close"), "{text}");
    }

    #[tokio::test]
    async fn the_named_helper_reads_a_reset_inside_a_chunked_body() {
        let addr = answer_then_a_close(CHUNKED_BODY_CUT_BY_A_RESET, true).await;
        let mut sse = sse_open(addr, "/", &[]).await;
        // "hello" is no event (no blank line), so nothing is read before the reset ends the stream
        let events = sse.read_to_end_tolerating_reset(STEP, 10).await;
        assert!(events.is_empty(), "{events:?}");
        assert!(sse.ended());
        let reset = sse.reset().expect("the reset is kept");
        assert!(reset.contains("ConnectionReset"), "{reset}");
    }

    #[tokio::test]
    async fn a_timeout_is_a_readable_failure_not_a_hang() {
        let outcome = std::panic::AssertUnwindSafe(within(
            "a future that never completes",
            Duration::from_millis(20),
            std::future::pending::<()>(),
        ));
        let result = futures_util::FutureExt::catch_unwind(outcome).await;
        let payload = result.expect_err("must panic");
        let text = payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(text.contains("a future that never completes"), "{text}");
    }
}
