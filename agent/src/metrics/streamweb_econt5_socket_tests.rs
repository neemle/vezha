//! The Stream Web poll lays a container's log out by its `Config.Tty` (VEZHA-208 E-CONT-5; tracker item T01), against a
//! fake engine on a unix socket: the real `StreamWebState` (`reconcile`, `poll_and_snapshot`), the real inspect, the
//! real log read, the real demux.
//!
//! * the flag travels from the inspect of a reconcile to the log read and the demux of every poll, and the poll never
//!   inspects: one inspect per container per reconcile, none per read (the engine counts the calls);
//! * a TTY log that starts with a line break, a CR LF, an ANSI escape, a non-ASCII character or a BOM is counted line
//!   for line; a framed log is read as frames (frames of 128 to 255-byte lines, a first header that looks like text);
//! * no flag (the inspect dropped, over its 1 MiB cap, or without `Config.Tty`): the first-byte rule decides and the
//!   agent says so ONCE per container; a known flag says nothing;
//! * the flag belongs to a container id: a recreated container (a new id under the same key) does not keep the old
//!   one's flag, a failed inspect of the same container does;
//! * the 8 MiB cap and its marker on a 12 MiB log of either kind.
//!
//! There is no clock: every limit is a number of bytes or a number of calls.

use std::time::Duration;

use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::timeout;

use crate::process::docker::{
    docker_logs_at, fetch_logs_since_for, inspect_container_for, log_command_inspects,
    log_reads_truncated, tty_of_inspect, InspectUse, LOG_READ_MAX,
};

/// What the fake engine answers to the inspect of a container.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Inspect {
    /// A normal answer with `Config.Tty` of this value.
    Tty(bool),
    /// A normal answer that does not say (no `Config.Tty`).
    NoFlag,
    /// The connection is dropped: the inspect fails.
    Drop,
    /// An answer over the 1 MiB cap (its `Config.Tty` is true, but it is never read).
    Huge,
}

/// One line a container wrote: when (unix seconds and the nanoseconds after them), on which stream (1 stdout, 2 stderr),
/// what.
#[derive(Clone)]
struct LogLine {
    ts: i64,
    ns: u32,
    stream: u8,
    text: String,
}

/// What the container's log holds.
#[derive(Clone)]
enum Content {
    /// Bytes served as they are for a request that asks for all of them (both streams, no `tail`, no timestamps): the
    /// fake cannot cut them by `since`, `tail` or stream, so a request that needs that is answered 400 ("not modelled")
    /// and the test fails loudly instead of passing by accident.
    Raw(Arc<Vec<u8>>),
    /// Lines with their times: the fake cuts them by `since`, `tail` and stream like the engine does and lays them out
    /// as frames (`tty` false) or as the plain text of a terminal (`tty` true).
    Lines { tty: bool, lines: Arc<Vec<LogLine>> },
    /// The answers of the log requests in order, whatever the query says (the last one stays): for the tests that need
    /// the exact bytes of each poll (a line cut in the middle) and look at the request to see where the poll read from.
    Answers(Arc<Mutex<Vec<Vec<u8>>>>),
    /// The engine accepts the log request and never answers it, never closes the connection (a hung log driver or
    /// proxy; E-CONT-7).
    Hang,
    /// The engine answers the log request with this status and the JSON `{"message": ...}` of an error, like the 501 of
    /// a log driver that cannot be read (E-CONT-7).
    Refused(u16, &'static str),
}

/// What the `Date` header of the fake engine says (E-CONT-7): every answer of the real engine has one (measured on
/// Docker 29.10.1), the clock of the engine is its own.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
enum DateMode {
    /// The engine's clock: the real time plus the skew of the engine.
    #[default]
    Clock,
    /// No `Date` header.
    Absent,
    /// A `Date` header that is not an HTTP date.
    Garbage,
    /// The engine's clock in the RFC 850 form (`Saturday, 12-Dec-26 03:05:43 GMT`; E-CONT-8).
    Rfc850,
    /// The engine's clock in the asctime form (`Sat Dec 12 03:05:43 2026`; E-CONT-8).
    Asctime,
    /// The header on the answer of the LIST only (a proxy that adds it to some answers; E-CONT-8).
    ListOnly,
    /// The header on the answers of the log reads only (E-CONT-8).
    LogsOnly,
    /// The header on every second answer of any kind, the first one (the list) included (E-CONT-8).
    EveryOther,
    /// The engine's clock on the answer of the LIST and a header that is not a date on the log reads (E-CONT-8).
    ListThenGarbage,
}

/// `http_date(secs)` in the RFC 850 form, `Sunday, 06-Nov-94 08:49:37 GMT`.
fn rfc850_date(secs: i64) -> String {
    let imf = http_date(secs);
    let (weekday, rest) = imf.split_once(", ").expect("an IMF date");
    let weekday = match weekday {
        "Mon" => "Monday",
        "Tue" => "Tuesday",
        "Wed" => "Wednesday",
        "Thu" => "Thursday",
        "Fri" => "Friday",
        "Sat" => "Saturday",
        _ => "Sunday",
    };
    let parts: Vec<&str> = rest.split(' ').collect();
    format!(
        "{weekday}, {}-{}-{} {} GMT",
        parts[0],
        parts[1],
        &parts[2][2..],
        parts[3]
    )
}

/// `http_date(secs)` in the asctime form, `Sun Nov  6 08:49:37 1994` (the day padded with a space).
fn asctime_date(secs: i64) -> String {
    let imf = http_date(secs);
    let (weekday, rest) = imf.split_once(", ").expect("an IMF date");
    let parts: Vec<&str> = rest.split(' ').collect();
    let day: u32 = parts[0].parse().expect("a day");
    format!("{weekday} {} {day:2} {} {}", parts[1], parts[3], parts[2])
}

/// An HTTP date (IMF-fixdate, `Sun, 06 Nov 1994 08:49:37 GMT`) of `secs` since the epoch, as Go writes it.
fn http_date(secs: i64) -> String {
    let (days, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
    // civil date from days since the epoch (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(month - 1) as usize];
    format!(
        "{weekday}, {day:02} {month} {year} {:02}:{:02}:{:02} GMT",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

#[derive(Clone)]
struct Cont {
    id: String,
    name: String,
    inspect: Inspect,
    content: Content,
}

#[derive(Default)]
struct Engine {
    containers: Vec<Cont>,
    /// The container ids of every inspect and every log read, in order.
    inspects: Vec<String>,
    logs: Vec<String>,
    /// The path and query of every log request, in order.
    log_requests: Vec<String>,
    /// The engine's clock is the real time plus this many seconds (E-CONT-7: a VM that runs ahead or behind) and
    /// what its `Date` header says about it.
    skew_secs: i64,
    date: DateMode,
    /// The engine reads `since` as whole seconds (its fraction is dropped); QA of E-CONT-7.
    since_whole: bool,
    /// A line over 16 KiB is laid out the way the real engine does it (measured on Docker 29.10.1): in pieces of 16 384
    /// bytes, EVERY piece with the stamp of the line in front of it (a frame each when framed), the line break after the
    /// last piece only (E-CONT-8).
    piece_long_lines: bool,
    /// The answers given so far (for `DateMode::EveryOther`).
    answers: u64,
}

/// The query of a request path as pairs.
fn query_of(path: &str) -> std::collections::HashMap<String, String> {
    path.split_once('?')
        .map(|(_, q)| {
            q.split('&')
                .filter_map(|kv| kv.split_once('='))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn message(status: u16, text: &str) -> (u16, Vec<u8>) {
    (
        status,
        serde_json::to_vec(&serde_json::json!({ "message": text })).unwrap(),
    )
}

/// The stamp the engine puts in front of a line for `timestamps=true`: RFC 3339, UTC, always nine digits of fraction
/// (`2006-01-02T15:04:05.000000000Z`).
fn engine_stamp(secs: i64, nanos: u32) -> String {
    let whole = crate::clock::to_rfc3339(crate::clock::from_unix(secs, 0).expect("an instant"));
    format!("{}.{nanos:09}Z", whole.trim_end_matches("+00:00"))
}

/// `since` as the REAL engine reads it (run8-agent-econt6-qa, measured on Docker 29.10.1): `secs` or `secs.fraction`, exact
/// to the nanosecond and inclusive (`since=<the stamp of a line>` returns that line and the later ones, one nanosecond
/// more leaves it out). A value that is not a number is read as 0 here (the engine answers 400).
fn parse_since(text: &str) -> (i64, u32) {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    let digits: String = fraction.chars().take(9).collect();
    (
        whole.parse().unwrap_or(0),
        format!("{digits:0<9}").parse().unwrap_or(0),
    )
}

/// The answer of `GET /containers/{id}/logs?...` the way the REAL engine gives it (Docker 29.9.3, API 1.56, measured by
/// the QA of E-CONT-4): `stdout` and `stderr` are false unless asked and at least one must be true; `tail=0` is NO lines
/// at all (not "no limit"), `tail=N` the last N lines, no `tail` all of them; `since` keeps the lines from that second
/// on; `timestamps=true` puts a time in front of each line.
fn log_answer(c: &Cont, path: &str, since_whole: bool, piece_long: bool) -> (u16, Vec<u8>) {
    let q = query_of(path);
    let on = |key: &str| q.get(key).is_some_and(|v| v == "true");
    let (stdout, stderr, timestamps) = (on("stdout"), on("stderr"), on("timestamps"));
    if !stdout && !stderr {
        return message(400, "you must choose at least one stream");
    }
    let tail = match q.get("tail").map(String::as_str) {
        None | Some("all") => None,
        Some(n) => match n.parse::<usize>() {
            Ok(n) => Some(n),
            Err(_) => return message(400, "invalid tail"),
        },
    };
    let mut since = q.get("since").map_or((0, 0), |s| parse_since(s));
    if since_whole {
        // an engine that ignores the fraction of `since` (QA of E-CONT-7: the failure mode of E-CONT-6 and of any engine
        // that reads whole seconds)
        since.1 = 0;
    }
    match &c.content {
        // a raw log has no times to put in front of its lines: with `timestamps=true` it is served as it is, i.e. WITHOUT
        // the stamps (the engine quirk the poll's fallback is for, VEZHA-208 E-CONT-6)
        Content::Raw(bytes) => match (tail, stdout && stderr) {
            (Some(0), _) => (200, Vec::new()),
            (Some(_), _) => message(400, "tail=N is not modelled for a raw log"),
            (None, true) => (200, bytes.as_ref().clone()),
            _ => message(400, "this request is not modelled for a raw log"),
        },
        Content::Hang => (200, Vec::new()), // never reached: `serve` holds the connection
        Content::Refused(status, text) => message(*status, text),
        Content::Answers(answers) => {
            let mut answers = answers.lock().unwrap();
            let next = if answers.len() > 1 {
                answers.remove(0)
            } else {
                answers[0].clone()
            };
            (200, next)
        }
        Content::Lines { tty, lines } => {
            let mut keep: Vec<&LogLine> = lines
                .iter()
                .filter(|l| (l.ts, l.ns) >= since)
                .filter(|l| (l.stream == 1 && stdout) || (l.stream == 2 && stderr))
                .collect();
            if let Some(n) = tail {
                keep.drain(..keep.len().saturating_sub(n));
            }
            let mut out = Vec::new();
            for l in keep {
                if piece_long && timestamps && l.text.len() > 16 * 1024 {
                    // the layout of the real engine for a line over its 16 KiB buffer: every piece carries the stamp
                    let stamp = engine_stamp(l.ts, l.ns);
                    let pieces: Vec<&[u8]> = l.text.as_bytes().chunks(16 * 1024).collect();
                    for (i, piece) in pieces.iter().enumerate() {
                        let mut data = format!("{stamp} ").into_bytes();
                        data.extend_from_slice(piece);
                        if i + 1 == pieces.len() {
                            data.push(b'\n');
                        }
                        if *tty {
                            out.extend_from_slice(&data);
                        } else {
                            out.extend(frame(l.stream, &data));
                        }
                    }
                    continue;
                }
                let text = if timestamps {
                    format!("{} {}\n", engine_stamp(l.ts, l.ns), l.text)
                } else {
                    format!("{}\n", l.text)
                };
                if *tty {
                    out.extend_from_slice(text.as_bytes());
                } else {
                    out.extend(frame(l.stream, text.as_bytes()));
                }
            }
            (200, out)
        }
    }
}

struct Fake {
    dir: tempfile::TempDir,
    engine: Arc<Mutex<Engine>>,
}

impl Fake {
    fn start(containers: Vec<Cont>) -> Self {
        let engine = Arc::new(Mutex::new(Engine {
            containers,
            ..Default::default()
        }));
        let dir = tempfile::tempdir().expect("a temporary directory");
        let listener = UnixListener::bind(dir.path().join("docker.sock")).expect("bind");
        let served = engine.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, served.clone()));
            }
        });
        Self { dir, engine }
    }

    fn socket(&self) -> String {
        self.dir.path().join("docker.sock").display().to_string()
    }

    fn set(&self, containers: Vec<Cont>) {
        self.engine.lock().unwrap().containers = containers;
    }

    fn inspects(&self) -> Vec<String> {
        self.engine.lock().unwrap().inspects.clone()
    }

    fn log_reads(&self) -> Vec<String> {
        self.engine.lock().unwrap().logs.clone()
    }

    fn log_requests(&self) -> Vec<String> {
        self.engine.lock().unwrap().log_requests.clone()
    }

    /// The engine's clock runs `secs` ahead of the real time (negative: behind), from now on.
    fn set_clock_skew(&self, secs: i64) {
        self.engine.lock().unwrap().skew_secs = secs;
    }

    /// From now on the engine ignores the fraction of `since` (QA of E-CONT-7).
    fn set_since_whole(&self, whole: bool) {
        self.engine.lock().unwrap().since_whole = whole;
    }

    /// From now on a line over 16 KiB is laid out in stamped pieces, as the real engine does (E-CONT-8).
    fn set_piece_long_lines(&self, on: bool) {
        self.engine.lock().unwrap().piece_long_lines = on;
    }

    /// What the `Date` header of the answers says from now on.
    fn set_date(&self, date: DateMode) {
        self.engine.lock().unwrap().date = date;
    }

    /// A plain GET (HTTP/1.0, the connection is closed after the answer): the status and the body.
    async fn get(&self, path: &str) -> (u16, Vec<u8>) {
        let mut stream = UnixStream::connect(self.socket()).await.expect("connect");
        let request = format!("GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await.unwrap();
        let at = answer
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("a header")
            + 4;
        let status = String::from_utf8_lossy(&answer[..at])
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .expect("a status");
        (status, answer.split_off(at))
    }
}

async fn serve(mut stream: UnixStream, engine: Arc<Mutex<Engine>>) {
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
    let mut hang = false;
    let date_header: String;
    let reply: Option<(u16, Vec<u8>)> = {
        let mut engine = engine.lock().unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        engine.answers += 1;
        let (is_list, is_log) = (path == "/containers/json", path.contains("/logs?"));
        let engine_now = now + engine.skew_secs;
        date_header = match engine.date {
            DateMode::Clock => format!("Date: {}\r\n", http_date(engine_now)),
            DateMode::Absent => String::new(),
            DateMode::Garbage => "Date: not a date\r\n".to_string(),
            DateMode::Rfc850 => format!("Date: {}\r\n", rfc850_date(engine_now)),
            DateMode::Asctime => format!("Date: {}\r\n", asctime_date(engine_now)),
            DateMode::ListOnly if is_list => format!("Date: {}\r\n", http_date(engine_now)),
            DateMode::LogsOnly if is_log => format!("Date: {}\r\n", http_date(engine_now)),
            DateMode::EveryOther if engine.answers % 2 == 1 => {
                format!("Date: {}\r\n", http_date(engine_now))
            }
            DateMode::ListThenGarbage if is_list => {
                format!("Date: {}\r\n", http_date(engine_now))
            }
            DateMode::ListThenGarbage if is_log => "Date: not a date\r\n".to_string(),
            DateMode::ListThenGarbage => String::new(),
            DateMode::ListOnly | DateMode::LogsOnly | DateMode::EveryOther => String::new(),
        };
        if path == "/containers/json" {
            let list: Vec<_> = engine
                .containers
                .iter()
                .map(|c| {
                    serde_json::json!({
                        "Id": c.id, "Image": "nginx:alpine",
                        "Names": [format!("/{}", c.name)], "Labels": {}
                    })
                })
                .collect();
            Some((200, serde_json::to_vec(&list).unwrap()))
        } else if let Some(rest) = path.strip_prefix("/containers/") {
            let (id, tail) = rest.split_once('/').unwrap_or((rest, ""));
            let found = engine.containers.iter().find(|c| c.id == id).cloned();
            match (found, tail.split('?').next().unwrap_or("")) {
                (Some(c), "json") => {
                    engine.inspects.push(id.to_string());
                    match c.inspect {
                        Inspect::Tty(tty) => Some((
                            200,
                            serde_json::to_vec(&serde_json::json!({
                                "Id": c.id, "Config": {"Tty": tty, "Cmd": [], "Env": []}, "Mounts": []
                            }))
                            .unwrap(),
                        )),
                        Inspect::NoFlag => Some((
                            200,
                            serde_json::to_vec(&serde_json::json!({
                                "Id": c.id, "Config": {"Cmd": [], "Env": []}, "Mounts": []
                            }))
                            .unwrap(),
                        )),
                        Inspect::Drop => None,
                        Inspect::Huge => Some((
                            200,
                            serde_json::to_vec(&serde_json::json!({
                                "Id": c.id, "Config": {"Tty": true},
                                "Pad": "x".repeat(1024 * 1024 + 1)
                            }))
                            .unwrap(),
                        )),
                    }
                }
                (Some(c), "logs") => {
                    engine.logs.push(id.to_string());
                    engine.log_requests.push(path.clone());
                    hang = matches!(c.content, Content::Hang);
                    Some(log_answer(
                        &c,
                        &path,
                        engine.since_whole,
                        engine.piece_long_lines,
                    ))
                }
                _ => Some((404, br#"{"message":"no such container"}"#.to_vec())),
            }
        } else {
            Some((404, br#"{"message":"page not found"}"#.to_vec()))
        }
    };
    let Some((status, body)) = reply else {
        return; // the connection is dropped
    };
    if hang {
        // accepted, never answered, never closed
        std::future::pending::<()>().await;
    }
    let head = format!(
        "HTTP/1.1 {status} X\r\n{date_header}Content-Length: {}\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    for piece in body.chunks(256 * 1024) {
        if stream.write_all(piece).await.is_err() {
            return;
        }
    }
    // let the client take the answer before the socket goes away
    while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
}

// ---- logs ---------------------------------------------------------------------------------------------------------------

/// One access-log line (the CLF the collector counts), 2xx, `n` in the address and the path.
fn clf(n: usize) -> String {
    format!(
        "10.0.{}.{} - - [10/Oct/2000:13:55:36 +0000] \"GET /p{n} HTTP/1.1\" 200 2326\n",
        n / 250,
        n % 250 + 1
    )
}

/// `clf(n)` padded with spaces before the line break to exactly `size` bytes (`size` at least `clf(n).len()`).
fn clf_of(n: usize, size: usize) -> String {
    let line = clf(n);
    let pad = size - line.len();
    format!("{}{}\n", line.trim_end(), " ".repeat(pad))
}

fn frame(stream: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![stream, 0, 0, 0];
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// `count` lines as a TTY writes them (plain text), behind `head`.
fn tty_log(head: &str, count: usize) -> Vec<u8> {
    let mut log = head.to_string();
    (0..count).for_each(|n| log.push_str(&clf(n)));
    log.into_bytes()
}

/// `count` lines of exactly `size` bytes as frames, one frame each (the stream alternates).
fn framed_log(count: usize, size: usize) -> Vec<u8> {
    (0..count)
        .flat_map(|n| frame(1 + (n % 2) as u8, clf_of(n, size).as_bytes()))
        .collect()
}

fn cont(id: &str, inspect: Inspect, log: Vec<u8>) -> Cont {
    Cont {
        id: id.to_string(),
        name: "web".to_string(),
        inspect,
        content: Content::Raw(Arc::new(log)),
    }
}

/// A container with a log of timed lines; `tty` is whether the engine lays it out as a terminal.
fn cont_lines(id: &str, inspect: Inspect, tty: bool, lines: Vec<LogLine>) -> Cont {
    Cont {
        id: id.to_string(),
        name: "web".to_string(),
        inspect,
        content: Content::Lines {
            tty,
            lines: Arc::new(lines),
        },
    }
}

/// `count` lines of the access log of the CLF the collector counts, written at `ts`.
fn clf_lines(count: usize, ts: i64) -> Vec<LogLine> {
    (0..count)
        .map(|n| LogLine {
            ts,
            ns: 0,
            stream: 1 + (n % 2) as u8,
            text: clf(n).trim_end().to_string(),
        })
        .collect()
}

const LINES: usize = 20;

struct Rig {
    fake: Fake,
    state: StreamWebState,
    snapshots: SnapshotCache,
}

impl Rig {
    fn new(containers: Vec<Cont>) -> Self {
        let fake = Fake::start(containers);
        let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
        let state = StreamWebState::on_socket(snapshots.clone(), &fake.socket());
        Self {
            fake,
            state,
            snapshots,
        }
    }

    async fn reconcile(&mut self) {
        timeout(Duration::from_secs(60), self.state.reconcile())
            .await
            .expect("a reconcile");
    }

    /// One poll; the 2xx count the collector made of the (single) container's log.
    async fn poll(&mut self) -> i64 {
        timeout(Duration::from_secs(60), self.state.poll_and_snapshot())
            .await
            .expect("a poll");
        let snapshots = self.snapshots.lock().unwrap();
        assert_eq!(snapshots.len(), 1, "one container is polled");
        snapshots[0].status_2xx
    }

    fn entry(&self) -> &ContainerEntry {
        self.state
            .containers
            .get("container:web")
            .expect("an entry")
    }
}

// ---- the flag decides ----------------------------------------------------------------------------------------------------

/// The report: a TTY container's log that starts with a line break, a CR LF, an ANSI escape, a non-ASCII character or a
/// BOM is counted line for line (the first-byte rule read it as frames and counted nothing).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tty_container_with_an_awkward_first_byte_is_counted_line_for_line() {
    for head in [
        "",
        "\n",
        "\r\n",
        "\u{1b}[0m",
        "\u{e9}",
        "\u{65e5}\u{672c}",
        "\u{feff}",
    ] {
        let mut rig = Rig::new(vec![cont(
            "tty0000000a",
            Inspect::Tty(true),
            tty_log(head, LINES),
        )]);
        rig.reconcile().await;
        assert_eq!(rig.entry().tty, Some(true));
        assert_eq!(rig.poll().await, LINES as i64, "{head:?}");
    }
}

/// The same logs when the inspect did not say (the first-byte rule decides): the ones the rule takes for frames are
/// lost. The rule as it was, kept as the fallback; it shows what the flag is for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_flag_the_first_byte_rule_still_decides() {
    for (head, read) in [
        ("", true),
        ("\n", false),
        ("\r\n", false),
        ("\u{e9}", false),
    ] {
        for inspect in [Inspect::NoFlag, Inspect::Drop, Inspect::Huge] {
            let mut rig = Rig::new(vec![cont("tty0000000b", inspect, tty_log(head, LINES))]);
            rig.reconcile().await;
            assert_eq!(rig.entry().tty, None, "{inspect:?}");
            let counted = rig.poll().await;
            assert_eq!(
                counted == LINES as i64,
                read,
                "{head:?} {inspect:?}: {counted}"
            );
        }
    }
}

/// A container without a TTY: the log is frames, whatever the sizes are. Lines of 100 to 300 bytes (frame sizes with
/// a byte over 0x7f among them), a first frame whose header looks like text (size 0x2041), and a stream that looks like
/// text (a header that starts with a letter) are counted line for line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_container_without_a_tty_is_read_as_frames() {
    let mut logs: Vec<(String, Vec<u8>)> = [100usize, 127, 128, 200, 255, 256, 300]
        .into_iter()
        .map(|size| (format!("lines of {size} bytes"), framed_log(LINES, size)))
        .collect();
    // one frame of exactly 0x2041 = 8 257 bytes: 0x01 0 0 0 0 0 0x20 0x41, the size bytes are printable
    let mut text_like = String::new();
    let mut n = 0;
    // lines while 200 bytes are left after the next one, then one line padded to the rest (at least 200 bytes)
    while text_like.len() + clf(n).len() + 200 <= 0x2041 {
        text_like.push_str(&clf(n));
        n += 1;
    }
    text_like.push_str(&clf_of(n, 0x2041 - text_like.len()));
    n += 1;
    assert_eq!(text_like.len(), 0x2041);
    let log = frame(1, text_like.as_bytes());
    assert_eq!(log[..8], [1, 0, 0, 0, 0, 0, 0x20, 0x41]);
    logs.push((format!("one frame of 0x2041 with {n} lines"), log));
    let lines_in_big_frame = n as i64;
    // a header that starts with a letter: the first byte is printable, the container has no TTY
    logs.push((
        "a header that starts with a letter".to_string(),
        frame(b'A', tty_log("", LINES).as_slice()),
    ));
    for (name, log) in logs {
        let expected = match name.as_str() {
            s if s.starts_with("one frame") => lines_in_big_frame,
            _ => LINES as i64,
        };
        let mut rig = Rig::new(vec![cont("framed00000a", Inspect::Tty(false), log)]);
        rig.reconcile().await;
        assert_eq!(rig.entry().tty, Some(false));
        assert_eq!(rig.poll().await, expected, "{name}");
    }
}

/// The flag is the authority both ways: a TTY container whose bytes look like frames is plain text (the lines are
/// glued to the header bytes, and still counted: one per line), and a framed container whose answer looks like text is
/// frames (the frame headers are not part of the lines).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_flag_wins_over_what_the_bytes_look_like() {
    // Tty = true and the answer is framed-looking: nothing is stripped, so the first line carries the header bytes
    let framed = framed_log(LINES, 100);
    let mut rig = Rig::new(vec![cont(
        "tty0000000c",
        Inspect::Tty(true),
        framed.clone(),
    )]);
    rig.reconcile().await;
    // 20 plain lines (each frame is one line) with a header glued to the front of each: `\S+` takes it for the address
    assert_eq!(rig.poll().await, LINES as i64);
    let lines = demux_docker_log_stream_for(&framed, Some(true));
    assert_eq!(lines.len(), LINES);
    assert!(lines[0].starts_with('\u{1}'), "the header is not stripped");

    // Tty = false and the answer is text-looking: frames (a header that starts with a letter)
    let text_like = frame(b'A', tty_log("", LINES).as_slice());
    let mut rig = Rig::new(vec![cont(
        "tty0000000e",
        Inspect::Tty(false),
        text_like.clone(),
    )]);
    rig.reconcile().await;
    assert_eq!(rig.poll().await, LINES as i64);
    let lines = demux_docker_log_stream_for(&text_like, Some(false));
    assert!(lines.iter().all(|l| l.starts_with("10.0.")), "{lines:?}");
}

// ---- no extra inspect --------------------------------------------------------------------------------------------------

/// One inspect per container per reconcile and none per log read: the flag is kept with the entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poll_makes_no_inspect() {
    let mut rig = Rig::new(vec![cont(
        "tty0000000d",
        Inspect::Tty(true),
        tty_log("\n", LINES),
    )]);
    rig.reconcile().await;
    assert_eq!(rig.fake.inspects(), ["tty0000000d"]);
    for _ in 0..5 {
        assert_eq!(rig.poll().await, LINES as i64);
    }
    assert_eq!(rig.fake.inspects().len(), 1, "no inspect for a log read");
    assert_eq!(rig.fake.log_reads().len(), 5);
    rig.reconcile().await;
    assert_eq!(
        rig.fake.inspects().len(),
        2,
        "one more for the next reconcile"
    );
    assert_eq!(rig.poll().await, LINES as i64);
    assert_eq!(rig.fake.inspects().len(), 2);
}

// ---- the fallback and its note -----------------------------------------------------------------------------------------

#[derive(Clone)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuf {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// Captures this thread's log lines until the guard drops (the tests that use it run on a current-thread runtime).
fn capture_logs() -> (tracing::subscriber::DefaultGuard, LogBuf) {
    // the one global subscriber of the test process first (E-CONT-10: a call site first reached by a thread without a
    // subscriber, while this capture is the only one alive, is cached as "nobody listens"; see docker_econt4_body_tests.rs)
    crate::config::install_global_log_capture();
    let buf = LogBuf(Default::default());
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    (tracing::subscriber::set_default(subscriber), buf)
}

const NOTE: &str = "container log layout decided by the first byte";

/// Inspect unavailable (dropped, over the cap, no `Config.Tty`): the container is still polled, by the first byte, and
/// the agent says which way it decided ONCE for the container however many polls follow; a container with a known flag
/// says nothing. The cap on the inspect is unchanged: the refusal is its own warning, once.
#[tokio::test(flavor = "current_thread")]
async fn the_fallback_is_noted_once_per_container_and_a_known_flag_is_quiet() {
    for (id, inspect) in [
        ("fallback000a", Inspect::Drop),
        ("fallback000b", Inspect::NoFlag),
        ("fallback000c", Inspect::Huge),
    ] {
        let (_guard, log) = capture_logs();
        let mut rig = Rig::new(vec![cont(id, inspect, tty_log("", LINES))]);
        rig.reconcile().await;
        for _ in 0..3 {
            assert_eq!(
                rig.poll().await,
                LINES as i64,
                "{inspect:?}: read by the first byte"
            );
        }
        let text = log.text();
        assert_eq!(text.matches(NOTE).count(), 1, "{inspect:?}: {text}");
        assert!(text.contains(&format!("container={id}")), "{text}");
        assert!(
            text.contains("framed=false"),
            "a plain start was read as plain: {text}"
        );
        assert_eq!(
            text.matches("container inspect refused").count(),
            usize::from(inspect == Inspect::Huge),
            "{inspect:?}: {text}"
        );
    }
    let (_guard, log) = capture_logs();
    let mut rig = Rig::new(vec![cont(
        "known000000",
        Inspect::Tty(true),
        tty_log("\n", LINES),
    )]);
    rig.reconcile().await;
    for _ in 0..3 {
        assert_eq!(rig.poll().await, LINES as i64);
    }
    assert!(!log.text().contains(NOTE), "{}", log.text());
    // (E-CONT-6: the stamp-less answer of a raw log has its own note, which names the container: not this one)
    assert!(
        !log.text().contains("container log layout"),
        "{}",
        log.text()
    );
}

// ---- the flag belongs to a container id --------------------------------------------------------------------------------

/// A container recreated under the same key (a new id) takes the flag of its own inspect, even when it differs, and does
/// not keep the old one's when its inspect fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recreated_container_does_not_keep_the_flag_of_the_old_one() {
    let first = cont("recreate0001", Inspect::Tty(true), tty_log("\n", LINES));
    let mut rig = Rig::new(vec![first]);
    rig.reconcile().await;
    assert_eq!(rig.entry().tty, Some(true));
    assert_eq!(rig.poll().await, LINES as i64);

    // recreated with a TTY off: frames now
    rig.fake.set(vec![cont(
        "recreate0002",
        Inspect::Tty(false),
        framed_log(LINES, 200),
    )]);
    rig.reconcile().await;
    assert_eq!(rig.entry().id, "recreate0002");
    assert_eq!(rig.entry().tty, Some(false));
    assert_eq!(rig.poll().await, LINES as i64);

    // recreated again, its inspect fails: the old flag (false) is NOT carried over; the first byte decides
    rig.fake.set(vec![cont(
        "recreate0003",
        Inspect::Drop,
        tty_log("", LINES),
    )]);
    rig.reconcile().await;
    assert_eq!(rig.entry().id, "recreate0003");
    assert_eq!(rig.entry().tty, None);
    assert_eq!(rig.poll().await, LINES as i64, "read by the first byte");

    // recreated with the TTY on, and it answers
    rig.fake.set(vec![cont(
        "recreate0004",
        Inspect::Tty(true),
        tty_log("\r\n", LINES),
    )]);
    rig.reconcile().await;
    assert_eq!(rig.entry().tty, Some(true));
    assert_eq!(rig.poll().await, LINES as i64);
}

/// The same container whose inspect fails once (a busy engine) keeps its flag: it cannot have changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_inspect_of_the_same_container_keeps_its_flag() {
    let mut rig = Rig::new(vec![cont(
        "samecont0001",
        Inspect::Tty(true),
        tty_log("\n", LINES),
    )]);
    rig.reconcile().await;
    assert_eq!(rig.entry().tty, Some(true));
    for inspect in [Inspect::Drop, Inspect::NoFlag, Inspect::Huge] {
        rig.fake
            .set(vec![cont("samecont0001", inspect, tty_log("\n", LINES))]);
        rig.reconcile().await;
        assert_eq!(rig.entry().tty, Some(true), "{inspect:?}");
        assert_eq!(
            rig.poll().await,
            LINES as i64,
            "{inspect:?}: still read as plain"
        );
    }
    // and a fresh answer replaces it
    rig.fake.set(vec![cont(
        "samecont0001",
        Inspect::Tty(false),
        framed_log(LINES, 100),
    )]);
    rig.reconcile().await;
    assert_eq!(rig.entry().tty, Some(false));
    assert_eq!(rig.poll().await, LINES as i64);
}

/// The rule that keeps the flag, over its whole domain.
#[test]
fn the_kept_flag_over_its_whole_domain() {
    for same_id in [true, false] {
        for kept in [None, Some(true), Some(false)] {
            for fresh in [None, Some(true), Some(false)] {
                let want = match (fresh, same_id) {
                    (Some(f), _) => Some(f),
                    (None, true) => kept,
                    (None, false) => None,
                };
                assert_eq!(
                    kept_tty(same_id, kept, fresh),
                    want,
                    "{same_id} {kept:?} {fresh:?}"
                );
            }
        }
    }
}

// ---- the 8 MiB cap on both kinds ---------------------------------------------------------------------------------------

/// A 12 MiB log of either kind is cut at the cap: the first 8 MiB as whole lines (frames), the marker as the last line,
/// the cut counted. A TTY log that starts with a line break is no longer cut as if it were frames.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_log_of_12_mib_is_cut_at_the_cap_on_both_kinds() {
    let line = clf_of(1, 120);
    let count = 12 * 1024 * 1024 / line.len() + 1;
    let tty: Vec<u8> = std::iter::once("\n".to_string())
        .chain(std::iter::repeat_n(line.clone(), count))
        .collect::<String>()
        .into_bytes();
    let framed: Vec<u8> = std::iter::repeat_n(frame(1, line.as_bytes()), count)
        .flatten()
        .collect();
    assert!(tty.len() > 12 * 1024 * 1024 && framed.len() > 12 * 1024 * 1024);
    for (name, log, tty_flag) in [("tty", tty, true), ("framed", framed, false)] {
        let fake = Fake::start(vec![cont("bigcap000001", Inspect::Tty(tty_flag), log)]);
        let before = log_reads_truncated();
        let answer = timeout(
            Duration::from_secs(120),
            fetch_logs_since_for(&fake.socket(), "bigcap000001", 0, Some(tty_flag)),
        )
        .await
        .expect("an answer")
        .expect("the poll");
        assert!(log_reads_truncated() > before, "{name}: the cut is counted");
        let lines = demux_docker_log_stream_for(&answer, Some(tty_flag));
        let (marker, kept) = lines.split_last().expect("lines");
        assert!(
            marker.starts_with("[vezha-agent: log read cut at 8388608 bytes"),
            "{name}: {marker}"
        );
        assert!(
            kept.iter().all(|l| l.trim_end() == line.trim_end()),
            "{name}: whole lines only"
        );
        // the first 8 MiB, whole: a TTY log is the line break and whole lines, a framed one is 8-byte headers and lines
        let whole = if tty_flag {
            (LOG_READ_MAX - 1) / line.len()
        } else {
            LOG_READ_MAX / (line.len() + 8)
        };
        assert_eq!(kept.len(), whole, "{name}");
        assert!(
            answer.len() <= LOG_READ_MAX + 136,
            "{name}: {}",
            answer.len()
        );
    }
}

// ---- the fake engine answers like the real one (F-QA4-1) -----------------------------------------------------------------

/// The fake engine is as strict as the real one about the query, so a request the real engine would answer with nothing
/// is answered with nothing here: `tail=0` is no lines (the poll used to ask for it and never got a line on a real
/// engine, because every fake served its body whatever the query said), `since` cuts, a request for no stream is 400.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_fake_engine_answers_the_query_like_the_real_one() {
    let mut lines = clf_lines(10, 1_000);
    lines.extend(clf_lines(5, 2_000));
    let fake = Fake::start(vec![
        cont_lines("honest00001", Inspect::Tty(false), false, lines),
        cont("honest00002", Inspect::Tty(true), tty_log("", 7)),
    ]);
    let base = "/containers/honest00001/logs?stdout=true&stderr=true&timestamps=false";
    let count = |body: &[u8]| {
        crate::process::docker::unframe(body)
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .count()
    };
    assert_eq!(count(&fake.get(base).await.1), 15, "no tail: all of it");
    assert_eq!(
        fake.get(&format!("{base}&tail=0")).await.1.len(),
        0,
        "tail=0: no lines at all"
    );
    assert_eq!(count(&fake.get(&format!("{base}&tail=4")).await.1), 4);
    assert_eq!(
        count(&fake.get(&format!("{base}&since=1500")).await.1),
        5,
        "since cuts"
    );
    assert_eq!(count(&fake.get(&format!("{base}&since=3000")).await.1), 0);
    let (status, _) = fake
        .get("/containers/honest00001/logs?stdout=false&stderr=false")
        .await;
    assert_eq!(status, 400, "no stream asked for");
    // a raw log: whole, or nothing for tail=0; what the fake cannot cut is refused, not served
    let raw = "/containers/honest00002/logs?stdout=true&stderr=true";
    assert!(!fake.get(raw).await.1.is_empty());
    assert_eq!(fake.get(&format!("{raw}&tail=0")).await.1.len(), 0);
    assert_eq!(fake.get(&format!("{raw}&tail=3")).await.0, 400);
    assert_eq!(
        fake.get("/containers/honest00002/logs?stdout=true").await.0,
        400
    );
}

/// The poll asks for the window (`since`) and for both streams and says what it wants of the timestamps, and asks for no
/// `tail` (a `tail=0` is no lines on a real engine).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_poll_asks_for_the_window_and_not_a_tail() {
    let mut rig = Rig::new(vec![cont(
        "window00001",
        Inspect::Tty(true),
        tty_log("", LINES),
    )]);
    rig.reconcile().await;
    assert_eq!(rig.poll().await, LINES as i64);
    let requests = rig.fake.log_requests();
    assert_eq!(requests.len(), 1);
    let q = query_of(&requests[0]);
    assert!(
        requests[0].starts_with("/containers/window00001/logs?"),
        "{requests:?}"
    );
    assert_eq!(q.get("stdout").map(String::as_str), Some("true"));
    assert_eq!(q.get("stderr").map(String::as_str), Some("true"));
    // E-CONT-6: the poll asks for the engine's stamps (the cursor is made of them); it was `false`
    assert_eq!(q.get("timestamps").map(String::as_str), Some("true"));
    let since: i64 = q["since"].parse().expect("a number");
    assert!(since > 0 && since <= now_unix_seconds(), "{since}");
    assert!(!q.contains_key("tail"), "no tail: {requests:?}");
    assert_eq!(q.len(), 4, "{requests:?}");
}

/// What the poll reads is what the engine holds for the window: the lines older than `since` are not read, the ones in
/// the window are, on both layouts and for a log that starts the awkward way. Through the honest fake, so a poll that
/// asked for `tail=0` would read nothing here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_poll_reads_the_window_of_a_timed_log_on_both_layouts() {
    let now = now_unix_seconds();
    for (tty, head) in [
        (false, ""),
        (true, ""),
        (true, "\u{1b}[0m"),
        (true, "\u{e9}"),
    ] {
        let mut lines = clf_lines(30, 1); // 30 lines of 1970: before any window
        let mut fresh = clf_lines(LINES, now + 5); // 20 lines at or after the cursor
        fresh[0].text = format!("{head}{}", fresh[0].text);
        lines.extend(fresh);
        let mut rig = Rig::new(vec![cont_lines(
            "window00002",
            Inspect::Tty(tty),
            tty,
            lines,
        )]);
        rig.reconcile().await;
        assert_eq!(rig.poll().await, LINES as i64, "tty {tty} head {head:?}");
    }
}

// ---- the log command (F-QA4-2) --------------------------------------------------------------------------------------------

fn text_lines(count: usize, width: usize) -> Vec<LogLine> {
    (0..count)
        .map(|n| LogLine {
            ts: 1,
            ns: 0,
            stream: 1 + (n % 2) as u8,
            text: format!("{n:05} {}", "x".repeat(width)),
        })
        .collect()
}

fn text_of(lines: &[LogLine]) -> String {
    lines.iter().map(|l| format!("{}\n", l.text)).collect()
}

/// The log command of a container WITHOUT a terminal returns the text of the log, not the frames: no header bytes, blank
/// lines and non-ASCII text intact, both streams in order; of a TTY container, the text as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_log_command_returns_the_text_and_not_the_frames() {
    let mut lines = text_lines(6, 100);
    lines[2].text = String::new(); // a blank line
    lines[3].text = "caf\u{e9} \u{65e5}\u{672c} \u{1f600}".to_string();
    for (tty, inspect) in [(false, Inspect::Tty(false)), (true, Inspect::Tty(true))] {
        let fake = Fake::start(vec![cont_lines("command0001", inspect, tty, lines.clone())]);
        let text = docker_logs_at(&fake.socket(), "command0001", 6)
            .await
            .expect("the log");
        assert_eq!(text, text_of(&lines), "tty {tty}");
        assert!(
            text.bytes().all(|b| b >= 0x20 || b == b'\n'),
            "no control bytes"
        );
        let request = &fake.log_requests()[0];
        assert!(
            request.contains("tail=6")
                && request.contains("stdout=true")
                && request.contains("stderr=true"),
            "{request}"
        );
    }
}

/// A TTY log that starts with an escape or a line break is returned whole by the command, and a framed log whose first
/// frame header looks like text is cut into its payloads (the flag, not the first byte, decides).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_log_command_follows_the_flag_and_not_the_first_byte() {
    let mut lines = text_lines(4, 60);
    lines[0].text = format!("\u{1b}[32m{}", lines[0].text);
    let fake = Fake::start(vec![cont_lines(
        "command0002",
        Inspect::Tty(true),
        true,
        lines.clone(),
    )]);
    assert_eq!(
        docker_logs_at(&fake.socket(), "command0002", 4)
            .await
            .unwrap(),
        text_of(&lines)
    );
    let mut blank = text_lines(4, 60);
    blank.insert(
        0,
        LogLine {
            ts: 1,
            ns: 0,
            stream: 1,
            text: String::new(),
        },
    );
    let fake = Fake::start(vec![cont_lines(
        "command0003",
        Inspect::Tty(true),
        true,
        blank.clone(),
    )]);
    assert_eq!(
        docker_logs_at(&fake.socket(), "command0003", 5)
            .await
            .unwrap(),
        text_of(&blank)
    );
    // a framed log whose first header is printable (size 0x2041, 'A' in the low byte): still frames
    let big = "A".repeat(0x2040);
    let framed = vec![LogLine {
        ts: 1,
        ns: 0,
        stream: 1,
        text: big.clone(),
    }];
    let fake = Fake::start(vec![cont_lines(
        "command0004",
        Inspect::Tty(false),
        false,
        framed,
    )]);
    assert_eq!(
        docker_logs_at(&fake.socket(), "command0004", 1)
            .await
            .unwrap(),
        format!("{big}\n")
    );
}

/// ONE inspect per command (counted), after the id was checked: a bad id is an error before any request. Without the
/// inspect (dropped, over the cap) the first byte decides and the command still answers, with its own warnings.
#[tokio::test(flavor = "current_thread")]
async fn the_log_command_makes_one_counted_inspect_and_falls_back_without_it() {
    let lines = text_lines(5, 80);
    let fake = Fake::start(vec![cont_lines(
        "command0005",
        Inspect::Tty(false),
        false,
        lines.clone(),
    )]);
    let before = log_command_inspects();
    for _ in 0..3 {
        assert_eq!(
            docker_logs_at(&fake.socket(), "command0005", 5)
                .await
                .unwrap(),
            text_of(&lines)
        );
    }
    assert_eq!(fake.inspects().len(), 3, "one inspect per command");
    assert!(log_command_inspects() >= before + 3);
    assert!(docker_logs_at(&fake.socket(), "../etc", 5).await.is_err());
    assert_eq!(fake.inspects().len(), 3, "a bad id makes no request");
    assert_eq!(fake.log_reads().len(), 3);

    for (id, inspect) in [
        ("command0006", Inspect::Drop),
        ("command0007", Inspect::NoFlag),
        ("command0008", Inspect::Huge),
    ] {
        let (_guard, log) = capture_logs();
        let fake = Fake::start(vec![cont_lines(id, inspect, false, lines.clone())]);
        for _ in 0..2 {
            assert_eq!(
                docker_logs_at(&fake.socket(), id, 5).await.unwrap(),
                text_of(&lines),
                "{inspect:?}: framed by the first byte"
            );
        }
        let text = log.text();
        assert_eq!(text.matches(NOTE).count(), 1, "{inspect:?}: {text}");
        assert_eq!(
            text.matches("container inspect refused").count(),
            usize::from(inspect == Inspect::Huge),
            "{text}"
        );
        if inspect == Inspect::Huge {
            assert!(
                text.contains("the layout of the log answer is decided by the first byte"),
                "{text}"
            );
            assert!(!text.contains("skipped"), "{text}");
        }
    }
}

/// An answer over the 8 MiB read cap is only the END of the log and may begin inside a frame: the command finds the
/// first whole frame and returns whole lines (no headers) after the 3 MiB notice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_log_command_answer_cut_at_the_front_starts_on_a_whole_line() {
    let width = 993; // 999 characters and a line break per line: frames of 1 008 bytes, 10 000 lines = 10 MB
    let lines = text_lines(10_000, width);
    let fake = Fake::start(vec![cont_lines(
        "command0009",
        Inspect::Tty(false),
        false,
        lines.clone(),
    )]);
    let text = timeout(
        Duration::from_secs(120),
        docker_logs_at(&fake.socket(), "command0009", 10_000),
    )
    .await
    .expect("an answer")
    .expect("the log");
    let mut it = text.lines();
    assert!(it
        .next()
        .unwrap()
        .starts_with("[vezha-agent: log output cut to its most recent"));
    let body: Vec<&str> = it.collect();
    assert!(body.len() > 2_000, "{} lines", body.len());
    let first: usize = body[0][..5].parse().expect("a line number");
    for (at, line) in body.iter().enumerate() {
        assert_eq!(*line, lines[first + at].text, "line {at}");
    }
    assert_eq!(
        first + body.len(),
        10_000,
        "the last line is the last of the log"
    );
    assert!(
        text.bytes().all(|b| b >= 0x20 || b == b'\n'),
        "no frame header in the text"
    );
}

// ---- the warning says what THIS caller does (F-QA4-4) -------------------------------------------------------------------

/// The refused inspect of the data collector is not "skipped": the container goes on, stdout-only, by the first byte.
/// The discovery loop's refusal says the same, and the same container refused by two callers is two warnings.
#[tokio::test(flavor = "current_thread")]
async fn the_refusal_names_what_the_stream_web_collector_does_with_the_container() {
    let (_guard, log) = capture_logs();
    let mut rig = Rig::new(vec![cont(
        "refusal00001",
        Inspect::Huge,
        tty_log("", LINES),
    )]);
    rig.reconcile().await;
    rig.reconcile().await;
    assert_eq!(rig.poll().await, LINES as i64, "the container is polled");
    let text = log.text();
    assert_eq!(
        text.matches("container inspect refused").count(),
        1,
        "{text}"
    );
    assert!(text.contains("container=refusal00001"), "{text}");
    assert!(
        text.contains("goes on as a stdout-only container"),
        "{text}"
    );
    assert!(!text.contains("skipped"), "{text}");
}

// ---- PROBE against a REAL engine (ignored) -------------------------------------------------------------------------------

/// PROBE (ignored: it needs the socket of a real engine and containers of its own): for each container id of
/// `ECONT5_IDS` (comma separated) on the engine socket `ECONT5_SOCK`: the container's `Config.Tty` from its inspect, the
/// poll's bytes (`fetch_logs_since_for` with the flag), the lines the collector reads with the flag and with the first
/// byte alone, and the text of the log command. It prints one line per container and asserts only that the poll is not
/// empty for a container that has output (the F-QA4-1 check on a real engine).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "probe: needs a real engine socket (ECONT5_SOCK) and containers (ECONT5_IDS)"]
async fn e5_real_engine_probe() {
    let sock = std::env::var("ECONT5_SOCK").expect("ECONT5_SOCK: the engine socket");
    let ids = std::env::var("ECONT5_IDS").expect("ECONT5_IDS: container ids, comma separated");
    for id in ids.split(',').filter(|i| !i.is_empty()) {
        let inspect = inspect_container_for(&sock, id, InspectUse::StreamWeb)
            .await
            .ok();
        let tty = inspect.as_ref().and_then(tty_of_inspect);
        let raw = fetch_logs_since_for(&sock, id, 0, tty)
            .await
            .expect("the poll");
        let with_flag = demux_docker_log_stream_for(&raw, tty);
        let by_first_byte = demux_docker_log_stream_for(&raw, None);
        let command = docker_logs_at(&sock, id, 1000).await.expect("the command");
        let controls = command
            .bytes()
            .filter(|b| *b < 0x20 && !matches!(*b, b'\n' | b'\r' | b'\t' | 0x1b))
            .count();
        println!(
            "PROBE {id}: Config.Tty {tty:?}, poll {} raw bytes, {} lines with the flag, {} by the first byte alone, command {} bytes, {controls} control bytes, starts {:?}",
            raw.len(),
            with_flag.len(),
            by_first_byte.len(),
            command.len(),
            command.chars().take(30).collect::<String>()
        );
        assert!(
            !raw.is_empty(),
            "{id}: the poll got nothing from a container that has output"
        );
    }
}

/// The cursor of the poll (VEZHA-208 E-CONT-6), against the same fake engine.
#[path = "streamweb_econt6_socket_tests.rs"]
mod econt6;

/// QA of E-CONT-5 and E-CONT-6 (run8-agent-econt6-qa): a model of a growing log, repros of the QA findings, real-engine
/// and memory probes.
#[path = "streamweb_econt6_qa_sock_tests.rs"]
mod econt6_qa;

/// The poll reads in pieces within its cycle, from the engine's clock, with timeouts and a status check (VEZHA-208
/// E-CONT-7), against the same fake engine.
#[path = "streamweb_econt7_socket_tests.rs"]
mod econt7;

/// QA of E-CONT-7 (run8-agent-econt7-qa): repros, pins and the probes of the real engine.
#[path = "streamweb_econt7_qa_sock_tests.rs"]
mod econt7_qa;

/// E-CONT-8: the oversize line, the missing socket, the shared deadlines, the HTTP date forms and the date of earlier
/// answers, against the same fake engine.
#[path = "streamweb_econt8_socket_tests.rs"]
mod econt8;

/// QA of E-CONT-8 (run8-agent-econt8-qa): the probes of the real engine and the pins of what the QA measured.
#[path = "streamweb_econt8_qa_sock_tests.rs"]
mod econt8_qa;

/// E-CONT-9: the order of the poll under hung containers, the start of a cursor by the engine's clock, the stale entries.
#[path = "streamweb_econt9_sock_tests.rs"]
mod econt9;

/// QA of E-CONT-9 (run8-agent-econt9-qa): the order of the poll under churn, slow engines and flapping containers, the start of a
/// cursor when the clocks disagree, the stale bounds at their edges; an engine of its own that can be slow.
#[path = "streamweb_econt9_qa_sock_tests.rs"]
mod econt9_qa;
