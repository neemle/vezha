//! S4a QA tests (an independent review of the text sources): what `tcp_text` writes to a socket, byte for
//! byte, in every path; who may receive a password; what a credential file must look like; how the text
//! reader behaves under a seeded flood of hostile answers; the thread bound of the name lookups; the bind
//! retry of the statsd listener on the real clock.
//!
//! The test of the command list is a DIFFERENTIAL one: `oracle` below is written from the two protocols'
//! documentation (Redis `INFO`, memcached `stats`) and not from `sources/tcp_text.rs`, and every command a
//! random generator can think of is judged by both.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use super::definition::Definition;
use super::emit::Emitter;
use super::net::{self, Lookups, NetError};
use super::sources::http_text::HttpTextSource;
use super::sources::statsd::StatsdSource;
use super::sources::tcp_text::{self, TcpTextSource};
use super::sources::text::{number, split_csv, TextEngine, TextFormat};
use super::sources::{Source, SourceError};
use super::testkit::*;

/// A bound on a test that has gone wrong, never a measure of how long something takes.
const EVENT: Duration = Duration::from_secs(120);

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

// ── a seeded generator ───────────────────────────────────────────────────────────────────────────

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }
}

fn flip_case(rng: &mut Rng, s: &str) -> String {
    s.chars()
        .map(|c| {
            if rng.chance(2) {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect()
}

// ── the oracle of the command list ───────────────────────────────────────────────────────────────

/// Every line a tcp_text command may hold, by the documentation of the two protocols: Redis `INFO` with
/// nothing or one section of the documented list, memcached `stats` with nothing or one of its read-only
/// sub-commands, `version`, `PING`, `QUIT`.
const ORACLE: &[(&str, &[&str])] = &[
    (
        "info",
        &[
            "server",
            "clients",
            "memory",
            "persistence",
            "stats",
            "replication",
            "cpu",
            "modules",
            "commandstats",
            "errorstats",
            "cluster",
            "keyspace",
            "latencystats",
            "all",
            "default",
            "everything",
        ],
    ),
    ("stats", &["settings", "items", "slabs", "sizes", "conns"]),
    ("version", &[]),
    ("ping", &[]),
    ("quit", &[]),
];

/// Words that must never be part of an accepted command: the state-changing and administrative verbs of
/// Redis and memcached and the arguments that turn a read into a write (`stats reset`).
const DANGEROUS: &[&str] = &[
    "flushall",
    "flushdb",
    "shutdown",
    "debug",
    "config",
    "slaveof",
    "replicaof",
    "eval",
    "evalsha",
    "script",
    "function",
    "module",
    "acl",
    "client",
    "save",
    "bgsave",
    "bgrewriteaof",
    "monitor",
    "sync",
    "psync",
    "failover",
    "migrate",
    "restore",
    "del",
    "set",
    "get",
    "unlink",
    "append",
    "incr",
    "decr",
    "rename",
    "keys",
    "scan",
    "select",
    "swapdb",
    "publish",
    "subscribe",
    "multi",
    "exec",
    "watch",
    "auth",
    "hello",
    "reset",
    "detail",
    "cachedump",
    "flush_all",
    "delete",
    "add",
    "replace",
    "prepend",
    "cas",
    "touch",
    "gat",
    "verbosity",
    "cache_memlimit",
    "lru",
    "lru_crawler",
    "slabs_reassign",
    "shutdown",
    "memory_purge",
    "wait",
    "sleep",
    "object",
    "dump",
    "move",
    "copy",
    "xadd",
    "lpush",
    "sadd",
    "zadd",
    "hset",
    "expire",
    "persist",
    "pfadd",
];

/// The lines of `command` when it is allowed, in their own spelling, else `None`.
fn oracle(command: &str) -> Option<Vec<String>> {
    let b = command.as_bytes();
    if b.is_empty() || b.len() > 64 {
        return None;
    }
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut i = 0;
    let mut ended_with_terminator = false;
    while i < b.len() {
        ended_with_terminator = false;
        match b[i] {
            b'\r' => {
                if b.get(i + 1) != Some(&b'\n') {
                    return None;
                }
                lines.push(std::mem::take(&mut cur));
                ended_with_terminator = true;
                i += 2;
                continue;
            }
            b'\n' => {
                lines.push(std::mem::take(&mut cur));
                ended_with_terminator = true;
            }
            c if c.is_ascii_alphanumeric() || c == b' ' => cur.push(c as char),
            _ => return None,
        }
        i += 1;
    }
    if !cur.is_empty() || !ended_with_terminator {
        lines.push(cur);
    }
    if lines.is_empty() || lines.len() > 4 {
        return None;
    }
    for line in &lines {
        let words: Vec<&str> = line.split(' ').collect();
        if words.len() > 2 || words.iter().any(|w| w.is_empty()) {
            return None;
        }
        let verb = words[0].to_ascii_lowercase();
        let (_, args) = ORACLE.iter().find(|(v, _)| *v == verb)?;
        if let Some(arg) = words.get(1) {
            if !args.contains(&arg.to_ascii_lowercase().as_str()) {
                return None;
            }
        }
    }
    Some(lines)
}

/// What a source writes for `lines`: each line and a CRLF.
fn wire_of(lines: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for l in lines {
        out.extend_from_slice(l.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// The allowed lines, one spelling each (26).
fn allowed_lines() -> Vec<String> {
    let mut out = Vec::new();
    for (verb, args) in ORACLE {
        out.push((*verb).to_string());
        for a in *args {
            out.push(format!("{verb} {a}"));
        }
    }
    out
}

const WORDS: &[&str] = &[
    "INFO",
    "info",
    "Info",
    "iNFo",
    "stats",
    "STATS",
    "version",
    "PING",
    "ping",
    "QUIT",
    "quit",
    "server",
    "clients",
    "memory",
    "persistence",
    "replication",
    "cpu",
    "modules",
    "commandstats",
    "errorstats",
    "cluster",
    "keyspace",
    "latencystats",
    "all",
    "default",
    "everything",
    "settings",
    "items",
    "slabs",
    "sizes",
    "conns",
    "reset",
    "detail",
    "on",
    "off",
    "cachedump",
    "FLUSHALL",
    "flushdb",
    "SHUTDOWN",
    "NOSAVE",
    "DEBUG",
    "SEGFAULT",
    "CONFIG",
    "SET",
    "GET",
    "dir",
    "slaveof",
    "REPLICAOF",
    "NO",
    "ONE",
    "EVAL",
    "KEYS",
    "DEL",
    "AUTH",
    "flush_all",
    "delete",
    "verbosity",
    "1",
    "0",
    "-1",
    "*",
    "*1",
    "$8",
    "+PING",
    "-ERR",
    "stat",
    "pin",
    "vers",
    "INF0",
    "1nfo",
    "infoo",
    "\u{130}NFO",
    "\u{ff29}NFO",
    "INFO\u{200b}",
    "\u{17f}tats",
    "\u{212a}",
    "INFO\0",
    "%0d%0a",
    "\\r\\n",
];

const SEPS: &[&str] = &[
    " ", " ", " ", " ", "\r\n", "\r\n", "\r\n", "\n", "\n", "\r", "\t", "\0", "\x0b", "\x0c", "  ",
    "\u{a0}", "\u{2028}", "\u{85}", ";", "|", "&&", "$", "\"", "'", "\\", "`", "\r\r\n", "\n\r",
    "\r\n\r\n", "\u{200b}", "", "\n\n",
];

fn gen_command(rng: &mut Rng) -> String {
    match rng.below(10) {
        // structured, near valid: up to five lines of verb [arg] with random case and line ends
        0..=4 => {
            let lines = 1 + rng.below(5);
            let mut out = String::new();
            for n in 0..lines {
                let (verb, args) = *rng.pick(ORACLE);
                out.push_str(&if rng.chance(3) {
                    flip_case(rng, verb)
                } else {
                    verb.to_string()
                });
                if !args.is_empty() && rng.below(3) > 0 {
                    out.push(' ');
                    let a = *rng.pick(args);
                    out.push_str(&if rng.chance(3) {
                        flip_case(rng, a)
                    } else {
                        a.to_string()
                    });
                }
                if rng.chance(12) {
                    out.push_str(rng.pick(WORDS));
                }
                if n + 1 < lines || rng.chance(2) {
                    out.push_str(rng.pick(&["\r\n", "\r\n", "\n", "\r\n", "\r", " ", ""]));
                }
            }
            out
        }
        // word soup
        5..=8 => {
            let n = 1 + rng.below(9);
            let mut out = String::new();
            for _ in 0..n {
                out.push_str(rng.pick(WORDS));
                out.push_str(rng.pick(SEPS));
            }
            out
        }
        // bytes
        _ => {
            let n = 1 + rng.below(70);
            (0..n)
                .map(|_| match rng.below(4) {
                    0 => char::from_u32(rng.below(0x250) as u32).unwrap_or('?'),
                    1 => (b'a' + rng.below(26) as u8) as char,
                    2 => *rng.pick(&[' ', '\r', '\n', '\t', '\0']),
                    _ => (rng.below(128) as u8) as char,
                })
                .collect()
        }
    }
}

fn tv(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

fn tcp_def(command: &str, until: Option<&str>) -> String {
    let until = until
        .map(|u| format!("until = {}\n", tv(u)))
        .unwrap_or_default();
    format!(
        "schema = 1\nid = \"qa\"\nname = \"QA\"\ninterval_secs = 10\nseries_budget = 50\n\n[source]\nkind = \"tcp_text\"\ncommand = {}\n{until}login = \"redis_auth\"\n\n[metrics.x]\nexpr = \"kv x\"\n",
        tv(command)
    )
}

fn assert_accepted_is_safe(command: &str, lines: &[String]) {
    let wire = wire_of(lines);
    assert!(
        wire.iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'\r' | b'\n')),
        "{command:?}: a byte outside the charset would be sent"
    );
    assert_eq!(
        wire.windows(2).filter(|w| *w == b"\r\n").count(),
        lines.len(),
        "{command:?}: a line end that is not the end of a line"
    );
    assert_eq!(
        wire.iter().filter(|b| **b == b'\n').count(),
        lines.len(),
        "{command:?}"
    );
    assert!(lines.len() <= 4 && wire.len() <= 64 + 4 * 2);
    for line in lines {
        for word in line.split(' ') {
            assert!(
                !DANGEROUS.contains(&word.to_ascii_lowercase().as_str()),
                "{command:?}: the dangerous word {word:?} is on the wire"
            );
        }
    }
}

#[test]
fn qa_the_command_list_agrees_with_an_independent_oracle_on_half_a_million_commands() {
    let cases: usize = std::env::var("QA_COMMAND_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(500_000);
    let mut rng = Rng(0x5ec0_4a11_d00d_0001);
    let (mut accepted, mut rejected, mut toml_checked) = (0usize, 0usize, 0usize);
    for n in 0..cases {
        let command = gen_command(&mut rng);
        let ours = tcp_text::parse_command(&command);
        let theirs = oracle(&command);
        match (&ours, &theirs) {
            (Ok(a), Some(b)) => {
                assert_eq!(a, b, "{command:?}");
                assert_accepted_is_safe(&command, a);
                accepted += 1;
            }
            (Err(_), None) => rejected += 1,
            (ours, theirs) => panic!("{command:?}: source says {ours:?}, oracle says {theirs:?}"),
        }
        assert_eq!(
            tcp_text::check_definition(&command, None).is_ok(),
            theirs.is_some(),
            "{command:?}"
        );
        // through the real door of a definition (a TOML document, escapes and all)
        if n % 17 == 0 {
            let verdict = Definition::from_toml(&tcp_def(&command, None));
            assert_eq!(
                verdict.is_ok(),
                theirs.is_some(),
                "{command:?}: {verdict:?}"
            );
            if let Err(e) = &verdict {
                // the refusal does not repeat the command
                let e = e.to_string();
                for word in ["FLUSHALL", "SHUTDOWN", "CONFIG", "flush_all"] {
                    assert!(!e.contains(word), "{e}");
                }
            }
            toml_checked += 1;
        }
    }
    assert!(
        accepted > cases / 20,
        "the generator reached the accepted side: {accepted}"
    );
    assert!(rejected > cases / 4, "and the refused side: {rejected}");
    eprintln!("qa command fuzz: {cases} commands, {accepted} accepted, {rejected} refused, {toml_checked} through a TOML definition");
}

#[test]
fn qa_every_allowed_line_in_every_combination_is_accepted_and_nothing_else_is() {
    // completeness: all of the 26 allowed lines, one to three of them, with every line end, in lower case
    // and in upper case, within 64 bytes, are accepted; a single other word makes each of them refused
    let lines = allowed_lines();
    assert_eq!(lines.len(), 26);
    let ends = ["\n", "\r\n"];
    let mut accepted = 0usize;
    for a in &lines {
        for b in std::iter::once(&String::new()).chain(lines.iter()) {
            for c in std::iter::once(&String::new()).chain(lines.iter()) {
                if b.is_empty() && !c.is_empty() {
                    continue;
                }
                for end in ends {
                    for upper in [false, true] {
                        let mut parts = vec![a.clone()];
                        if !b.is_empty() {
                            parts.push(b.clone());
                        }
                        if !c.is_empty() {
                            parts.push(c.clone());
                        }
                        let mut command = parts.join(end);
                        if upper {
                            command = command.to_ascii_uppercase();
                        }
                        let ok = tcp_text::parse_command(&command).is_ok();
                        assert_eq!(ok, command.len() <= 64, "{command:?}");
                        if ok {
                            accepted += 1;
                            // one hostile line after it is refused (two lines more than the list, or a fourth)
                            let poisoned = format!("{command}{end}FLUSHALL");
                            assert!(tcp_text::parse_command(&poisoned).is_err(), "{poisoned:?}");
                            let poisoned = format!("FLUSHALL{end}{command}");
                            assert!(tcp_text::parse_command(&poisoned).is_err(), "{poisoned:?}");
                        }
                    }
                }
            }
        }
    }
    assert!(accepted > 10_000, "{accepted}");
}

#[test]
fn qa_the_until_word_is_a_small_word_and_nothing_else() {
    let mut rng = Rng(0x0001_dead_beef);
    let mut seen_ok = 0;
    for _ in 0..50_000 {
        let n = rng.below(40);
        let word: String = (0..n)
            .map(|_| match rng.below(6) {
                0 => *rng.pick(&['_', '.', '-']),
                1 => (b'A' + rng.below(26) as u8) as char,
                2 => (b'0' + rng.below(10) as u8) as char,
                3 => *rng.pick(&[' ', '\r', '\n', '\0', '\t', ';', '"', '$', '|']),
                4 => char::from_u32(0x80 + rng.below(0x700) as u32).unwrap_or('?'),
                _ => (b'a' + rng.below(26) as u8) as char,
            })
            .collect();
        let shape_ok = !word.is_empty()
            && word.len() <= 32
            && word
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
        assert_eq!(
            tcp_text::check_definition("stats", Some(&word)).is_ok(),
            shape_ok,
            "{word:?}"
        );
        if shape_ok {
            seen_ok += 1;
        }
    }
    assert!(seen_ok > 100);
}

// ── a recording stub ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone)]
enum Mode {
    /// These bytes, then the end of the stream.
    Answer(Vec<u8>),
    /// These bytes, then the connection stays open until the client closes it (memcached).
    KeepOpen(Vec<u8>),
    /// Nothing, then the end of the stream.
    Close,
    /// Nothing at all, until the client goes away.
    Hang,
    /// Data without end.
    Endless,
    /// One byte every 10 ms.
    Dribble,
}

/// A server that records every byte every connection sent it, until the client closed (so that a byte the
/// client sent AFTER it had read its answer would be in the record), and counts the connections.
struct Rec {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    records: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    markers: AtomicUsize,
    handle: Option<std::thread::JoinHandle<()>>,
}

fn more(conn: &mut TcpStream, got: &mut Vec<u8>) -> bool {
    let mut buf = [0u8; 4096];
    match conn.read(&mut buf) {
        Ok(0) | Err(_) => false,
        Ok(n) => {
            got.extend_from_slice(&buf[..n]);
            true
        }
    }
}

fn serve(
    mut conn: TcpStream,
    mode: &Mode,
    auth_reply: Option<&[u8]>,
    stop: &AtomicBool,
) -> Vec<u8> {
    let _ = conn.set_read_timeout(Some(Duration::from_secs(60)));
    let mut got = Vec::new();
    let mut cmd_start = 0usize;
    if let Some(reply) = auth_reply {
        while !got.windows(2).any(|w| w == b"\r\n") {
            if !more(&mut conn, &mut got) {
                return got;
            }
        }
        let _ = conn.write_all(reply);
        if !reply.starts_with(b"+OK") {
            while more(&mut conn, &mut got) {}
            return got;
        }
        cmd_start = got.windows(2).position(|w| w == b"\r\n").unwrap() + 2;
    }
    while !(got.len() > cmd_start && got.ends_with(b"\r\n")) {
        if !more(&mut conn, &mut got) {
            return got;
        }
    }
    match mode {
        Mode::Answer(bytes) => {
            let _ = conn.write_all(bytes);
            let _ = conn.shutdown(Shutdown::Write);
            while more(&mut conn, &mut got) {}
        }
        Mode::KeepOpen(bytes) => {
            let _ = conn.write_all(bytes);
            while more(&mut conn, &mut got) {}
        }
        Mode::Close => {
            let _ = conn.shutdown(Shutdown::Write);
            while more(&mut conn, &mut got) {}
        }
        Mode::Hang => while more(&mut conn, &mut got) {},
        Mode::Endless => {
            let chunk = vec![b'x'; 65536];
            while !stop.load(Ordering::Acquire) && conn.write_all(&chunk).is_ok() {}
        }
        Mode::Dribble => {
            while !stop.load(Ordering::Acquire) && conn.write_all(b"a").is_ok() {
                std::thread::sleep(ms(10));
            }
        }
    }
    got
}

impl Rec {
    fn start(mode: Mode, auth_reply: Option<&'static [u8]>) -> Rec {
        Rec::start_on("127.0.0.1:0", mode, auth_reply).expect("bind")
    }

    fn start_on(bind: &str, mode: Mode, auth_reply: Option<&'static [u8]>) -> std::io::Result<Rec> {
        let listener = TcpListener::bind(bind)?;
        let addr = listener.local_addr()?;
        let accepted = Arc::new(AtomicUsize::new(0));
        let records = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (a, r, s) = (
            Arc::clone(&accepted),
            Arc::clone(&records),
            Arc::clone(&stop),
        );
        let handle = std::thread::spawn(move || {
            while !s.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok(_) if s.load(Ordering::Acquire) => break,
                    Ok((conn, _)) => {
                        a.fetch_add(1, Ordering::SeqCst);
                        let (mode, r, s) = (mode.clone(), Arc::clone(&r), Arc::clone(&s));
                        std::thread::spawn(move || {
                            let got = serve(conn, &mode, auth_reply, &s);
                            r.lock().unwrap().push(got);
                        });
                    }
                    Err(_) => std::thread::sleep(ms(5)),
                }
            }
        });
        Ok(Rec {
            addr,
            accepted,
            records,
            stop,
            markers: AtomicUsize::new(0),
            handle: Some(handle),
        })
    }

    fn target(&self) -> String {
        self.addr.to_string()
    }

    /// What the `expected` real connections sent, in the order they ended. A marker connection of our own
    /// goes last in the accept queue, so that when it has been accepted every earlier connection has.
    fn settle(&self, expected: usize) -> Vec<Vec<u8>> {
        drop(TcpStream::connect(self.addr).expect("marker"));
        let end = Instant::now() + EVENT;
        loop {
            if self.records.lock().unwrap().len() > expected {
                break;
            }
            assert!(Instant::now() < end, "the stub never saw the marker");
            std::thread::sleep(ms(2));
        }
        assert_eq!(
            self.accepted.load(Ordering::SeqCst),
            expected + 1,
            "the number of connections the source opened"
        );
        let mut records = self.records.lock().unwrap().clone();
        let at = records
            .iter()
            .position(|r| r.is_empty())
            .expect("the marker's record");
        records.remove(at);
        records
    }
}

impl Drop for Rec {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn class_of(src: &dyn Source) -> &'static str {
    let mut em = Emitter::new("qa", "inst", 50);
    match src.run(&mut em, Instant::now()) {
        Ok(()) => "",
        Err(SourceError(class)) => class,
    }
}

/// Run `f` on a thread and wait for it for as long as a test that has gone wrong could take.
fn comes_back<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(EVENT).expect("the call never came back")
}

const PW: &str = "qa-Canary_9f3a7c1e";

fn password_file(dir: &tempfile::TempDir, content: &str) -> String {
    let p = dir.path().join("pw");
    write_secret(&p, content.as_bytes());
    p.to_string_lossy().to_string()
}

fn source_for(command: &str, binding: &str) -> TcpTextSource {
    TcpTextSource::new(&plan(&tcp_def(command, None), binding)).unwrap()
}

#[test]
fn qa_every_allowed_command_is_written_byte_for_byte_once_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let pwfile = password_file(&dir, &format!("{PW}\n"));
    let mut rng = Rng(0x0b17_e500_0001);
    let singles = allowed_lines();
    let mut commands: Vec<String> = Vec::new();
    for line in &singles {
        for end in ["", "\n", "\r\n"] {
            commands.push(format!("{line}{end}"));
            commands.push(format!("{}{end}", line.to_ascii_uppercase()));
            commands.push(format!("{}{end}", flip_case(&mut rng, line)));
        }
    }
    while commands.len() < 420 {
        let c = gen_command(&mut rng);
        if oracle(&c).is_some() && !commands.contains(&c) {
            commands.push(c);
        }
    }
    for &(with_auth, user) in &[(false, None), (true, None), (true, Some("qa_user"))] {
        for command in &commands {
            let lines = oracle(command).expect("an allowed command");
            let stub = Rec::start(
                Mode::Answer(b"x: 1\r\n".to_vec()),
                with_auth.then_some(&b"+OK\r\n"[..]),
            );
            let binding = match (with_auth, user) {
                (false, _) => format!("target = \"{}\"", stub.target()),
                (true, None) => format!(
                    "target = \"{}\"\nauth = {{ kind = \"password\", password_file = \"{pwfile}\" }}",
                    stub.target()
                ),
                (true, Some(u)) => format!(
                    "target = \"{}\"\nauth = {{ kind = \"basic\", username = \"{u}\", password_file = \"{pwfile}\" }}",
                    stub.target()
                ),
            };
            let src = source_for(command, &binding);
            let class = class_of(&src);
            assert_eq!(class, "", "{command:?} auth={with_auth}");
            let mut expected = Vec::new();
            if with_auth {
                match user {
                    Some(u) => expected.extend_from_slice(format!("AUTH {u} {PW}\r\n").as_bytes()),
                    None => expected.extend_from_slice(format!("AUTH {PW}\r\n").as_bytes()),
                }
            }
            expected.extend_from_slice(&wire_of(&lines));
            let got = stub.settle(1);
            assert_eq!(
                got,
                vec![expected.clone()],
                "{command:?} auth={with_auth}: the bytes on the wire (text: {:?})",
                String::from_utf8_lossy(&got.concat())
            );
        }
    }
}

#[test]
fn qa_a_failing_run_opens_one_connection_sends_no_more_and_never_retries() {
    let dir = tempfile::tempdir().unwrap();
    let pwfile = password_file(&dir, &format!("{PW}\n"));
    let cmd = "INFO\r\nQUIT\r\n";
    let wire = b"INFO\r\nQUIT\r\n".to_vec();
    let auth_line = format!("AUTH {PW}\r\n").into_bytes();
    let with_auth = |t: &str| {
        format!(
            "target = \"{t}\"\ntimeout_secs = 1\nmax_response_bytes = 1024\nauth = {{ kind = \"password\", password_file = \"{pwfile}\" }}"
        )
    };
    let without =
        |t: &str| format!("target = \"{t}\"\ntimeout_secs = 1\nmax_response_bytes = 1024");
    // (what, mode, auth reply, auth configured, the class, what the stub must have received)
    #[allow(clippy::type_complexity)]
    let rows: Vec<(&str, Mode, Option<&'static [u8]>, bool, &str, Vec<u8>)> = vec![
        (
            "silent close",
            Mode::Close,
            None,
            false,
            "parse",
            wire.clone(),
        ),
        (
            "garbage",
            Mode::Answer(b"\x00\x01\x02 binary".to_vec()),
            None,
            false,
            "parse",
            wire.clone(),
        ),
        (
            "an error line",
            Mode::Answer(b"-ERR unknown command 'INFO'\r\n".to_vec()),
            None,
            false,
            "parse",
            wire.clone(),
        ),
        ("hang", Mode::Hang, None, false, "timeout", wire.clone()),
        (
            "dribble",
            Mode::Dribble,
            None,
            false,
            "timeout",
            wire.clone(),
        ),
        (
            "endless",
            Mode::Endless,
            None,
            false,
            "too_large",
            wire.clone(),
        ),
        (
            "login refused",
            Mode::Answer(b"x: 1\r\n".to_vec()),
            Some(&b"-ERR invalid password\r\n"[..]),
            true,
            "auth",
            auth_line.clone(),
        ),
        (
            "login answered with something else",
            Mode::Answer(b"x: 1\r\n".to_vec()),
            Some(&b"HTTP/1.1 200 OK\r\n"[..]),
            true,
            "auth",
            auth_line.clone(),
        ),
        (
            "login then hang",
            Mode::Hang,
            Some(&b"+OK\r\n"[..]),
            true,
            "timeout",
            [auth_line.clone(), wire.clone()].concat(),
        ),
    ];
    for (what, mode, reply, auth, class, received) in rows {
        let stub = Rec::start(mode, reply);
        let binding = if auth {
            with_auth(&stub.target())
        } else {
            without(&stub.target())
        };
        let src = source_for(cmd, &binding);
        let started = Instant::now();
        let got = comes_back(move || class_of(&src));
        let took = started.elapsed();
        assert_eq!(got, class, "{what}");
        assert!(
            took < Duration::from_secs(20),
            "{what}: a one second run took {took:?}"
        );
        let records = stub.settle(1);
        assert_eq!(records, vec![received], "{what}");
    }
    // nothing listens: no connection, the class says so
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let src = source_for(cmd, &without(&format!("127.0.0.1:{port}")));
    assert_eq!(comes_back(move || class_of(&src)), "connect");
}

#[test]
fn qa_the_password_goes_to_a_loopback_address_and_to_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let pwfile = password_file(&dir, &format!("{PW}\n"));
    let auth = format!("auth = {{ kind = \"password\", password_file = \"{pwfile}\" }}");
    let ok_reply = Mode::Answer(b"x: 1\r\n".to_vec());
    let stub = Rec::start(ok_reply.clone(), Some(&b"+OK\r\n"[..]));
    let port = stub.addr.port();
    let cmd = "INFO\r\nQUIT\r\n";
    let sent = [
        format!("AUTH {PW}\r\n").into_bytes(),
        b"INFO\r\nQUIT\r\n".to_vec(),
    ]
    .concat();
    let loop_v4: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    // a name a script resolves: (name, answer, the class, whether the stub is reached)
    let rows: Vec<(&str, Vec<SocketAddr>, &str, bool)> = vec![
        ("plain.test", vec![loop_v4], "", true),
        (
            "mixed.test",
            vec![
                format!("192.0.2.1:{port}").parse().unwrap(),
                format!("10.0.0.5:{port}").parse().unwrap(),
                loop_v4,
            ],
            "",
            true,
        ),
        (
            "127.0.0.1.evil.test",
            vec![format!("192.0.2.1:{port}").parse().unwrap()],
            "target",
            false,
        ),
        (
            "mapped.test",
            vec![format!("[::ffff:127.0.0.1]:{port}").parse().unwrap()],
            "target",
            false,
        ),
        (
            "linklocal.test",
            vec![format!("169.254.169.254:{port}").parse().unwrap()],
            "target",
            false,
        ),
        (
            "unspecified.test",
            vec![format!("0.0.0.0:{port}").parse().unwrap()],
            "target",
            false,
        ),
        (
            "v6any.test",
            vec![format!("[::]:{port}").parse().unwrap()],
            "target",
            false,
        ),
        ("empty.test", vec![], "connect", false),
    ];
    let mut reached = 0;
    for (name, answer, class, reaches) in rows {
        let src = source_for(cmd, &format!("target = \"{name}:{port}\"\n{auth}"))
            .with_lookups(Lookups::scripted(move |_, _| Ok(answer.clone())));
        assert_eq!(class_of(&src), class, "{name}");
        if reaches {
            reached += 1;
        }
        let records = stub.settle_partial(reached);
        let secret_seen = records.iter().filter(|r| !r.is_empty()).count();
        assert_eq!(
            secret_seen, reached,
            "{name}: the stub saw {secret_seen} real connections, expected {reached}"
        );
        if reaches {
            let last = records.iter().rev().find(|r| !r.is_empty());
            assert_eq!(last, Some(&sent), "{name}");
        }
    }
    // literal targets, no lookup at all
    for (target, class) in [
        (format!("[::ffff:127.0.0.1]:{port}"), "target"),
        (format!("0.0.0.0:{port}"), "target"),
        (format!("[::]:{port}"), "target"),
        (format!("127.0.0.1:{port}"), ""),
    ] {
        let src = source_for(cmd, &format!("target = \"{target}\"\n{auth}"));
        let got = class_of(&src);
        assert_eq!(got, class, "{target}");
        if class.is_empty() {
            reached += 1;
        }
        let records = stub.settle_partial(reached);
        assert_eq!(
            records.iter().filter(|r| !r.is_empty()).count(),
            reached,
            "{target}"
        );
    }
    // a name with several addresses: the next one is tried when the first does not answer, and no more than four are
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead: SocketAddr = free.local_addr().unwrap();
    drop(free);
    for (name, addrs, class) in [
        ("second.test", vec![dead, loop_v4], ""),
        (
            "fifth.test",
            vec![dead, dead, dead, dead, loop_v4],
            "connect",
        ),
    ] {
        let src = source_for(cmd, &format!("target = \"{name}:{port}\"\n{auth}"))
            .with_lookups(Lookups::scripted(move |_, _| Ok(addrs.clone())));
        assert_eq!(class_of(&src), class, "{name}");
        if class.is_empty() {
            reached += 1;
        }
        let records = stub.settle_partial(reached);
        assert_eq!(
            records.iter().filter(|r| !r.is_empty()).count(),
            reached,
            "{name}"
        );
    }
    // the odd spellings of an IPv4 address go to the system resolver; whatever it makes of them, the
    // password reaches a loopback address or nothing
    for spelling in [
        "2130706433",
        "0x7f000001",
        "127.1",
        "0177.0.0.1",
        "localhost",
    ] {
        let src = source_for(cmd, &format!("target = \"{spelling}:{port}\"\n{auth}"));
        let got = class_of(&src);
        eprintln!("qa loopback spelling {spelling}: {got:?}");
        assert!(
            ["", "connect", "target"].contains(&got),
            "{spelling}: {got}"
        );
        if got.is_empty() {
            reached += 1;
        }
        let records = stub.settle_partial(reached);
        for r in records.iter().filter(|r| !r.is_empty()) {
            assert_eq!(r, &sent, "{spelling}");
        }
    }
    // IPv6 loopback, where the container has one
    if let Ok(v6) = Rec::start_on("[::1]:0", ok_reply, Some(&b"+OK\r\n"[..])) {
        let src = source_for(cmd, &format!("target = \"{}\"\n{auth}", v6.target()));
        assert_eq!(class_of(&src), "");
        assert_eq!(v6.settle(1), vec![sent.clone()]);
    } else {
        eprintln!("qa: no IPv6 loopback here: the [::1] row was not run");
    }
    // and without a login nothing is filtered (the operator may point a plain line protocol anywhere)
    let src = source_for(
        cmd,
        &format!("target = \"anywhere.test:{port}\"\ntimeout_secs = 1"),
    )
    .with_lookups(Lookups::scripted(move |_, _| Ok(vec![loop_v4])));
    assert_eq!(class_of(&src), "");
}

impl Rec {
    /// Like `settle`, for a stub that is asked again and again: the `expected` real connections so far plus
    /// the markers of the earlier calls (each of which has an empty record).
    fn settle_partial(&self, expected: usize) -> Vec<Vec<u8>> {
        drop(TcpStream::connect(self.addr).expect("marker"));
        let markers_before = self.markers.fetch_add(1, Ordering::SeqCst) + 1;
        let end = Instant::now() + EVENT;
        loop {
            if self.records.lock().unwrap().len() >= expected + markers_before {
                break;
            }
            assert!(Instant::now() < end, "the stub never saw the marker");
            std::thread::sleep(ms(2));
        }
        self.records.lock().unwrap().clone()
    }
}

#[test]
fn qa_the_password_is_in_no_log_no_error_no_point_and_no_label() {
    let dir = tempfile::tempdir().unwrap();
    let pwfile = password_file(&dir, &format!("{PW}\n"));
    let bad_mode = {
        let p = dir.path().join("pw644");
        std::fs::write(&p, format!("{PW}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        p.to_string_lossy().to_string()
    };
    let spaced = {
        let p = dir.path().join("pwspace");
        write_secret(&p, format!("{PW} two\n").as_bytes());
        p.to_string_lossy().to_string()
    };
    let (_guard, logs) = capture_logs_at(tracing::Level::TRACE);
    let reflect = format!("-ERR unknown command 'AUTH {PW}'\r\n").into_bytes();
    let reflect: &'static [u8] = Box::leak(reflect.into_boxed_slice());
    let mut outputs = String::new();
    let scenarios: Vec<(&str, Mode, Option<&'static [u8]>, String)> = vec![
        (
            "ok",
            Mode::Answer(b"x: 7\r\n".to_vec()),
            Some(&b"+OK\r\n"[..]),
            pwfile.clone(),
        ),
        (
            "reflected",
            Mode::Answer(b"x: 7\r\n".to_vec()),
            Some(reflect),
            pwfile.clone(),
        ),
        (
            "the file the group can read",
            Mode::Answer(b"x: 7\r\n".to_vec()),
            Some(&b"+OK\r\n"[..]),
            bad_mode,
        ),
        (
            "a password with a blank",
            Mode::Answer(b"x: 7\r\n".to_vec()),
            Some(&b"+OK\r\n"[..]),
            spaced,
        ),
        (
            "an answer that echoes the line",
            Mode::Answer(format!("x: 7\r\nAUTH {PW}\r\n").into_bytes()),
            Some(&b"+OK\r\n"[..]),
            pwfile.clone(),
        ),
    ];
    for (what, mode, reply, file) in scenarios {
        let stub = Rec::start(mode, reply);
        let binding = format!(
            "target = \"{}\"\ntimeout_secs = 1\nauth = {{ kind = \"password\", password_file = \"{file}\" }}",
            stub.target()
        );
        let p = plan(&tcp_def("INFO\r\nQUIT\r\n", None), &binding);
        outputs.push_str(&format!("{p:?}\n"));
        let c = super::collector::DeclarativeCollector::new(&p).unwrap();
        // two runs: the second shows what a repeated failure logs
        for _ in 0..2 {
            let rows = run_once(&c);
            for (k, l, v) in &rows {
                outputs.push_str(&format!("{what}: {k} {{{l}}} {v}\n"));
            }
        }
        let src = TcpTextSource::new(&p).unwrap();
        outputs.push_str(&format!("{what}: class {:?}\n", class_of(&src)));
        drop(stub);
    }
    let text = logs.text();
    assert!(
        text.contains("credential file") || text.contains("auth"),
        "the refused file was logged: {text}"
    );
    for (where_, hay) in [("log", text.as_str()), ("outputs", outputs.as_str())] {
        assert!(!hay.contains(PW), "the password is in the {where_}");
        assert!(
            !hay.contains("9f3a7c1e"),
            "a piece of it is in the {where_}"
        );
    }
}

// ── credential files ─────────────────────────────────────────────────────────────────────────────

#[cfg(unix)]
#[test]
fn qa_credential_file_every_mode_from_0_to_7777() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("secret");
    std::fs::write(&p, b"pw-qa-1\n").unwrap();
    let path = p.to_string_lossy().to_string();
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    let (mut ok, mut refused) = (0, 0);
    for mode in 0u32..=0o7777 {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        let got = net::read_secret(&path);
        // a non-root owner without the read bit fails at open, before the mode is looked at
        let want = if !root && mode & 0o400 == 0 {
            Err(NetError("auth"))
        } else if mode & 0o077 != 0 {
            Err(NetError("auth_mode"))
        } else {
            Ok("pw-qa-1".to_string())
        };
        assert_eq!(got, want, "mode {mode:o}");
        if got.is_ok() {
            ok += 1;
        } else {
            refused += 1;
        }
    }
    assert!(ok >= 8 && refused > 4000, "{ok} {refused}");
    // links, and files that are not files
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&p, &link).unwrap();
    assert_eq!(
        net::read_secret(&link.to_string_lossy()),
        Err(NetError("auth_mode")),
        "a link to a file the others can read"
    );
    let hard = dir.path().join("hard");
    std::fs::hard_link(&p, &hard).unwrap();
    assert_eq!(
        net::read_secret(&hard.to_string_lossy()),
        Err(NetError("auth_mode")),
        "a hard link shares the mode"
    );
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        net::read_secret(&link.to_string_lossy()),
        Ok("pw-qa-1".to_string()),
        "a link to a private file is read"
    );
    let dangling = dir.path().join("dangling");
    std::os::unix::fs::symlink(dir.path().join("nothing"), &dangling).unwrap();
    assert_eq!(
        net::read_secret(&dangling.to_string_lossy()),
        Err(NetError("auth"))
    );
    assert_eq!(
        net::read_secret(&dir.path().to_string_lossy()),
        Err(NetError("auth"))
    );
    assert_eq!(net::read_secret("/dev/null"), Err(NetError("auth")));
    assert_eq!(net::read_secret("/dev/zero"), Err(NetError("auth")));
}

// ── the reader of the answer: shapes a server can take ───────────────────────────────────────────

#[test]
fn qa_the_answers_a_hostile_server_can_give_each_end_in_a_class_within_bounds() {
    let kv = |n: usize| -> Vec<u8> {
        let mut v = Vec::new();
        for i in 0..n {
            v.extend_from_slice(format!("k{i}: {i}\r\n").as_bytes());
        }
        v
    };
    let mut huge_line = vec![b'a'; 100 * 1024];
    huge_line.extend_from_slice(b"\r\nx: 5\r\n");
    let mut nul_after = b"x: 5\r\n".to_vec();
    nul_after.extend_from_slice(b"\0junk\r\n");
    let mut late = kv(25_000);
    late.extend_from_slice(b"x: 5\r\n");
    let rows: Vec<(&str, Mode, &str, Option<&str>)> = vec![
        (
            "a good answer",
            Mode::Answer(b"x: 5\r\n".to_vec()),
            "",
            None,
        ),
        (
            "a good answer in CRLF with a BOM",
            Mode::Answer(b"\xef\xbb\xbfx: 5\r\n".to_vec()),
            "parse",
            None,
        ),
        (
            "a NUL after a good line",
            Mode::Answer(nul_after),
            "parse",
            None,
        ),
        (
            "no line end at all",
            Mode::Answer(vec![b'a'; 1000]),
            "parse",
            None,
        ),
        (
            "a line of 100 KiB, then a good one",
            Mode::Answer(huge_line),
            "",
            None,
        ),
        (
            "the good line after 25 000 lines (the cap is 20 000)",
            Mode::Answer(late),
            "parse",
            None,
        ),
        (
            "a good line with no end of line",
            Mode::Answer(b"x: 5".to_vec()),
            "",
            None,
        ),
        (
            "8 MiB in one go",
            Mode::Answer(vec![b'x'; 8 * 1024 * 1024]),
            "too_large",
            None,
        ),
        ("data without end", Mode::Endless, "too_large", None),
        ("a byte every 10 ms", Mode::Dribble, "timeout", None),
        ("silence", Mode::Hang, "timeout", None),
        (
            "until END, never sent, connection open",
            Mode::KeepOpen(b"x: 5\r\n".to_vec()),
            "timeout",
            Some("END"),
        ),
        (
            "until END, sent",
            Mode::KeepOpen(b"x: 5\r\nEND\r\n".to_vec()),
            "",
            Some("END"),
        ),
        (
            "until END as part of a line",
            Mode::KeepOpen(b"x: 5\r\nTHE END\r\n".to_vec()),
            "timeout",
            Some("END"),
        ),
    ];
    for (what, mode, class, until) in rows {
        let stub = Rec::start(mode, None);
        let src = TcpTextSource::new(&plan(
            &tcp_def("INFO\r\nQUIT\r\n", until),
            &format!(
                "target = \"{}\"\ntimeout_secs = 1\nmax_response_bytes = 1048576",
                stub.target()
            ),
        ))
        .unwrap();
        let started = Instant::now();
        let got = comes_back(move || class_of(&src));
        assert_eq!(got, class, "{what}");
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "{what}: {:?}",
            started.elapsed()
        );
        let _ = stub.settle(1);
    }
}

// ── packs ────────────────────────────────────────────────────────────────────────────────────────

#[test]
fn qa_a_signed_pack_carries_a_tcp_text_command_of_the_list_or_it_is_rejected_whole() {
    use super::pack::format::{build_pack, verify_pack};
    use super::pack::policy::definitions_of;
    use super::pack_tests::{entries_of, keys_for, new_key};
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let mut rng = Rng(0x9ac4_0001);
    let mut ok = 0;
    for n in 0..600 {
        let command = if n < 200 {
            // the near misses first: every allowed line and one change to it
            let lines = allowed_lines();
            let line = rng.pick(&lines).clone();
            match rng.below(4) {
                0 => line,
                1 => format!("{line} x"),
                2 => format!("{line}\r\nFLUSHALL"),
                _ => format!("x{line}"),
            }
        } else {
            gen_command(&mut rng)
        };
        let id = format!("qa{n}");
        let text = tcp_def(&command, None).replace("id = \"qa\"", &format!("id = \"{id}\""));
        let good = tcp_def("INFO", None).replace("id = \"qa\"", "id = \"fine\"");
        let bytes = build_pack(
            &sk,
            "k1",
            "p",
            1,
            &entries_of(&[("fine", good), (id.as_str(), text)]),
        )
        .unwrap();
        let verdict = verify_pack(&bytes, &keys).and_then(|v| definitions_of(&v));
        assert_eq!(
            verdict.is_ok(),
            oracle(&command).is_some(),
            "{command:?}: {verdict:?}"
        );
        if verdict.is_ok() {
            ok += 1;
        }
    }
    assert!(ok > 30, "{ok}");
}

// ── the text reader under a seeded flood ─────────────────────────────────────────────────────────

const NUMS: &[&str] = &[
    "0",
    "1",
    "-1",
    "+5",
    "00012",
    "3.14",
    ".5",
    "5.",
    "1e3",
    "1E-3",
    "1e308",
    "1e309",
    "-1e309",
    "4.9e-324",
    "1e-400",
    "NaN",
    "nan",
    "inf",
    "-inf",
    "Infinity",
    "0x10",
    "1_000",
    "1,5",
    "9223372036854775807",
    "18446744073709551616",
    "99999999999999999999999999999999999999999999999999",
    "-0",
    "\u{663}",
    "\u{ff11}",
    "\u{202e}12",
    "12\u{202e}",
    "\u{200b}7",
    "1e",
    "e5",
    "--1",
    "+-1",
    "1.2.3",
    "",
    " ",
    "UP",
    "DOWN",
    "OPEN",
    "master",
    "slave",
    "ok",
];

const KEYS: &[&str] = &[
    "Active connections",
    "Total Accesses",
    "Total kBytes",
    "CPULoad",
    "Uptime",
    "BusyWorkers",
    "accepted conn",
    "listen queue",
    "connected_clients",
    "used_memory",
    "role",
    "master_link_status",
    "evicted_keys",
    "uptime",
    "x",
    "a b c",
    "__proto__",
    "key with = sign",
    "k:colon",
    "\u{202e}key",
    "#comment",
    "",
];

fn gen_answer(rng: &mut Rng, seps: &[&str]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let lines = rng.below(60);
    for _ in 0..lines {
        match rng.below(16) {
            0 => out.extend_from_slice(b"\r\n"),
            1 => out.push(rng.below(256) as u8),
            2 => out.extend(std::iter::repeat_n(
                b'a' + rng.below(26) as u8,
                if rng.chance(10) {
                    rng.below(20_000)
                } else {
                    rng.below(300)
                },
            )),
            3 => {
                // a csv row, sometimes quoted, sometimes broken
                let cells = rng.below(600);
                for i in 0..cells {
                    if i > 0 {
                        out.push(b',');
                    }
                    match rng.below(6) {
                        0 => out.extend_from_slice(b"\"a,b\""),
                        1 => out.extend_from_slice(b"\"unterminated"),
                        2 => out.extend_from_slice(rng.pick(NUMS).as_bytes()),
                        3 => out.extend_from_slice(b"\"\"\"\""),
                        _ => out.extend_from_slice(format!("c{}", rng.below(50)).as_bytes()),
                    }
                }
                out.extend_from_slice(b"\r\n");
            }
            4 => {
                out.extend_from_slice(b"# pxname,svname,qcur,scur,stot,status,type,hrsp_5xx\r\n");
            }
            5 => {
                out.extend_from_slice(b"STAT ");
                out.extend_from_slice(rng.pick(KEYS).as_bytes());
                out.push(b' ');
                out.extend_from_slice(rng.pick(NUMS).as_bytes());
                out.extend_from_slice(b"\r\n");
            }
            6 => {
                out.extend_from_slice(b"db");
                out.extend_from_slice(rng.pick(NUMS).as_bytes());
                out.extend_from_slice(b":keys=");
                out.extend_from_slice(rng.pick(NUMS).as_bytes());
                out.extend_from_slice(b",expires=0,avg_ttl=0\r\n");
            }
            _ => {
                out.extend_from_slice(rng.pick(KEYS).as_bytes());
                out.extend_from_slice(rng.pick(seps).as_bytes());
                if rng.chance(3) {
                    out.push(b' ');
                }
                out.extend_from_slice(rng.pick(NUMS).as_bytes());
                if rng.chance(4) {
                    out.extend_from_slice(b" extra words 12");
                }
                out.extend_from_slice(rng.pick(&[&b"\r\n"[..], b"\n", b"\r\n", b"\r", b""]));
            }
        }
    }
    if rng.chance(30) {
        out.truncate(rng.below(out.len() + 1));
    }
    if rng.chance(500) {
        out.push(0);
    }
    out
}

fn mutate(rng: &mut Rng, sample: &[u8]) -> Vec<u8> {
    let mut b = sample.to_vec();
    for _ in 0..1 + rng.below(5) {
        if b.is_empty() {
            break;
        }
        match rng.below(6) {
            0 => b.truncate(rng.below(b.len())),
            1 => {
                let i = rng.below(b.len());
                b[i] = rng.below(256) as u8;
            }
            2 => {
                let i = rng.below(b.len());
                let j = (i + rng.below(40)).min(b.len());
                b.drain(i..j);
            }
            3 => {
                let i = rng.below(b.len());
                let j = (i + 1 + rng.below(60)).min(b.len());
                let piece: Vec<u8> = b[i..j].to_vec();
                for _ in 0..rng.below(60) {
                    b.splice(i..i, piece.iter().copied());
                }
                b.truncate(1_500_000);
            }
            4 => {
                let i = rng.below(b.len() + 1);
                b.splice(i..i, rng.pick(NUMS).bytes());
            }
            _ => {
                let i = rng.below(b.len() + 1);
                b.splice(
                    i..i,
                    "\u{202e}\u{200b}\r\n\0\u{feff}".bytes().take(rng.below(10)),
                );
            }
        }
    }
    b
}

/// What every point of every run must satisfy, whatever the answer was.
fn check_run(label: &str, id: &str, budget: usize, em: Emitter) {
    let points = em.into_points();
    assert!(
        points.len() <= budget + 4,
        "{label}: {} points",
        points.len()
    );
    for p in &points {
        assert!(
            p.value.is_finite(),
            "{label}: {} = {}",
            p.metric_key,
            p.value
        );
        assert!(
            p.metric_key.starts_with(&format!("app.{id}.")) && p.metric_key.len() <= 256,
            "{label}: {}",
            p.metric_key
        );
        assert!(p.labels.len() <= 32, "{label}");
        assert_eq!(p.labels.get("instance").map(String::as_str), Some("inst"));
        for (k, v) in &p.labels {
            assert!(
                k.len() <= 128
                    && !k.is_empty()
                    && k.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "{label}: label name {k:?}"
            );
            assert!(
                v.len() <= 256 && !v.chars().any(char::is_control),
                "{label}: label value {v:?}"
            );
        }
    }
}

const ADHOC_BODY: &str = r#"
[metrics.a_kv]
expr = "kv Active connections"
[metrics.b_is]
expr = "kv role is master"
[metrics.c_col]
expr = "col 3 2"
[metrics.d_csv]
expr = "csv scur where svname=FRONTEND"
labels = ["pxname", "svname"]
[metrics.e_csv_is]
expr = "csv status where type=2 is UP"
labels = ["pxname"]
[metrics.f_re]
expr = 're (?m)^db(?P<db>\d+):keys=(?P<value>\d+)'
labels = ["db"]
[metrics.g_rate]
expr = "kv Total Accesses"
kind = "rate"
[metrics.h_counter]
expr = "kv used_memory"
kind = "counter"
[metrics.i_re_wide]
expr = 're (?P<name>[A-Za-z ]+)[:=](?P<value>-?[0-9.eE+]+)'
labels = ["name"]
aggregate = "max"
"#;

fn adhoc_definition(source: &str) -> String {
    format!(
        "schema = 1\nid = \"adhoc\"\nname = \"Ad hoc\"\nseries_budget = 40\n[source]\n{source}\n{ADHOC_BODY}"
    )
}

#[test]
fn qa_the_text_reader_survives_four_hundred_thousand_hostile_answers() {
    let per_engine: usize = std::env::var("QA_FUZZ_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(50_000);
    let mut total = 0usize;
    let mut worst = Duration::ZERO;
    let mut parse_failures = 0usize;
    let mut rng = Rng(0x7e47_f022_0001);
    // 1. the six definitions of the catalog over mutated samples and random answers
    let samples: Vec<(&str, &str, Vec<u8>)> = vec![
        (
            "nginx_status",
            "http",
            super::text_tests::NGINX.as_bytes().to_vec(),
        ),
        (
            "apache_status",
            "http",
            super::text_tests::APACHE.as_bytes().to_vec(),
        ),
        (
            "php_fpm_status",
            "http",
            super::text_tests::PHP_FPM.as_bytes().to_vec(),
        ),
        (
            "haproxy_stats",
            "http",
            super::text_tests::haproxy_csv().as_bytes().to_vec(),
        ),
        (
            "redis_info",
            "tcp",
            super::text_tests::REDIS.as_bytes().to_vec(),
        ),
        (
            "memcached_stats",
            "tcp",
            super::text_tests::MEMCACHED.as_bytes().to_vec(),
        ),
    ];
    for (id, kind, sample) in &samples {
        let text = super::catalog::BUILTIN
            .iter()
            .find(|(i, _)| i == id)
            .unwrap()
            .1;
        let binding = if *kind == "tcp" {
            "target = \"127.0.0.1:1\""
        } else {
            "target = \"http://127.0.0.1:1/x\""
        };
        let plan = try_plan("inst", text, binding).unwrap();
        let budget = plan.series_budget;
        let format = TextFormat::of(&plan.definition.source).unwrap().unwrap();
        let engine = TextEngine::new(&plan, format).unwrap();
        let t0 = Instant::now();
        for i in 0..per_engine {
            let body = if i % 3 == 0 {
                gen_answer(&mut rng, &[": ", ":", "=", " ", "\t"])
            } else {
                mutate(&mut rng, sample)
            };
            let mut em = Emitter::new(id, "inst", budget);
            let started = Instant::now();
            let result = engine.map(&body, &mut em, t0 + Duration::from_secs(i as u64));
            worst = worst.max(started.elapsed());
            match result {
                Ok(()) => {}
                Err(SourceError("parse")) => parse_failures += 1,
                Err(other) => panic!("{id}: {other:?}"),
            }
            check_run(id, id, budget, em);
            total += 1;
        }
    }
    // 2. an ad-hoc definition with every verb, in three formats
    for (n, source) in [
        "kind = \"http_text\"",
        "kind = \"http_text\"\nseparator = \"=\"\ndelimiter = \";\"",
        "kind = \"http_text\"\nseparator = \" \"\nline_prefix = \"STAT \"\ndelimiter = \"|\"",
    ]
    .iter()
    .enumerate()
    {
        let text = adhoc_definition(source);
        let plan = try_plan("inst", &text, "target = \"http://127.0.0.1:1/x\"").unwrap();
        let format = TextFormat::of(&plan.definition.source).unwrap().unwrap();
        let seps: &[&str] = match n {
            0 => &[": ", ":"],
            1 => &["=", " = "],
            _ => &[" ", "  "],
        };
        let engine = TextEngine::new(&plan, format).unwrap();
        let t0 = Instant::now();
        for i in 0..per_engine {
            let body = gen_answer(&mut rng, seps);
            let mut em = Emitter::new("adhoc", "inst", 40);
            let started = Instant::now();
            let result = engine.map(&body, &mut em, t0 + Duration::from_secs(i as u64));
            worst = worst.max(started.elapsed());
            match result {
                Ok(()) => {}
                Err(SourceError("parse")) => parse_failures += 1,
                Err(other) => panic!("adhoc: {other:?}"),
            }
            check_run("adhoc", "adhoc", 40, em);
            total += 1;
        }
    }
    eprintln!(
        "qa text fuzz: {total} answers, {parse_failures} of them the class parse, the slowest mapping {worst:?}"
    );
    assert!(total >= 6 * per_engine + 3 * per_engine);
    assert!(
        worst < Duration::from_secs(10),
        "one mapping took {worst:?}"
    );
}

#[test]
fn qa_the_number_reader_agrees_with_an_independent_grammar_on_three_hundred_thousand_tokens() {
    let re = regex::Regex::new(r"^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$").unwrap();
    let mut rng = Rng(0x004e_554d);
    let alphabet: Vec<char> = "0123456789.-+eE,; xXaInfNa_\u{663}\u{ff11}\u{202e}"
        .chars()
        .collect();
    let (mut some, mut none) = (0usize, 0usize);
    for _ in 0..300_000 {
        let n = rng.below(14);
        let tok: String = (0..n).map(|_| *rng.pick(&alphabet)).collect();
        let t = tok.trim_end_matches([',', ';']);
        let want = if !t.is_empty() && t.len() <= 40 && re.is_match(t) {
            t.parse::<f64>().ok().filter(|v| v.is_finite())
        } else {
            None
        };
        let got = number(&tok);
        match (got, want) {
            (Some(a), Some(b)) => assert_eq!(a.to_bits(), b.to_bits(), "{tok:?}"),
            (None, None) => {}
            _ => panic!("{tok:?}: reader {got:?}, grammar {want:?}"),
        }
        if got.is_some() {
            some += 1;
        } else {
            none += 1;
        }
    }
    assert!(some > 5_000 && none > 20_000, "{some} {none}");
    // the csv splitter: never more than 512 cells, never a panic, on any line
    for _ in 0..100_000 {
        let n = rng.below(3000);
        let line: String = (0..n)
            .map(|_| *rng.pick(&['a', ',', '"', ';', ' ', '\u{e9}', '\u{202e}', '|', '\t']))
            .collect();
        for d in [',', ';', '|', '\t'] {
            assert!(split_csv(&line, d).len() <= 512);
        }
    }
}

#[test]
fn qa_the_cost_gate_for_a_pack_refuses_its_pattern_in_the_build_the_agent_ships_as_too() {
    // the pattern the gate was written for: 25 s a MiB of letters in a release build, 98 ms for the 4 KiB probe
    let slow = super::pattern::compile(r"[a-z]{1000}{2,}x(?P<value>\d)").unwrap();
    assert!(
        !super::pattern::cost_is_acceptable(&slow),
        "the gate accepted a pattern that costs 25 s a MiB (it passed 3 of 3 runs of a release build before the limit was made build-dependent)"
    );
    for ok in [
        r"(?P<value>\d+)",
        r"(?m)^(?P<k>[A-Za-z ]+):\s*(?P<value>\d+)$",
        r"(?m)^db(?P<db>\d+):keys=(?P<value>\d+)",
        r"(?m)^Writing:\s*(?P<value>\d+)",
        r"(?m)^.*(?P<value>\d+).*$",
        r"(?i)(?:foo|bar|baz|qux){1,40}(?P<value>\d)",
        r"(?s)(?P<value>.{0,300}x\d)",
    ] {
        let re = super::pattern::compile(ok).unwrap();
        assert!(super::pattern::cost_is_acceptable(&re), "{ok}");
    }
}

fn text_engine(metrics: &str) -> TextEngine {
    let def = format!(
        "schema = 1\nid = \"ex\"\nname = \"E\"\nseries_budget = 100\n[source]\nkind = \"http_text\"\n{metrics}"
    );
    let p = plan(&def, "target = \"http://127.0.0.1:1/x\"");
    let f = TextFormat::of(&p.definition.source).unwrap().unwrap();
    TextEngine::new(&p, f).unwrap()
}

fn points_of(e: &TextEngine, body: &str) -> Vec<(String, String, f64)> {
    let mut em = Emitter::new("ex", "inst", 100);
    let _ = e.map(body.as_bytes(), &mut em, Instant::now());
    em.into_points().iter().map(row).collect()
}

#[test]
fn qa_small_exactnesses_of_the_text_reader() {
    // a `#` line is a comment even when it has the shape of `key: value`, and it comes first
    let e = text_engine("[metrics.a]\nexpr = \"kv Active connections\"\n");
    let rows = points_of(&e, "# Active connections: 99\nActive connections: 5\n");
    assert_eq!(value_of(&rows, "app.ex.a", ""), Some(5.0));
    // a `where` filter is an exact match of the cell, not a part of it
    let e = text_engine("[metrics.a]\nexpr = \"csv scur where svname=FRONTEND\"\n");
    let rows = points_of(&e, "# svname,scur\nFRONTEND,1\nFRONTEND2,2\nXFRONTEND,4\n");
    assert_eq!(value_of(&rows, "app.ex.a", ""), Some(1.0));
    // a named group that the metric does not list is not a label
    let e = text_engine(
        "[metrics.a]\nexpr = 're (?P<a>\\d)-(?P<b>\\d)-(?P<value>\\d)'\nlabels = [\"a\"]\n",
    );
    let rows = points_of(&e, "1-2-3\n");
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0].1.contains("a=1") && !rows[0].1.contains("b="),
        "{rows:?}"
    );
}

// ── labels and series ────────────────────────────────────────────────────────────────────────────

#[test]
fn qa_labels_from_a_stranger_are_cut_cleaned_and_counted_whatever_the_rows_say() {
    let text = "schema = 1\nid = \"lab\"\nname = \"L\"\nseries_budget = 50\n[source]\nkind = \"http_text\"\n[metrics.scur]\nexpr = \"csv scur\"\nlabels = [\"pxname\", \"svname\"]\n";
    let p = plan(text, "target = \"http://127.0.0.1:1/x\"");
    let format = TextFormat::of(&p.definition.source).unwrap().unwrap();
    let e = TextEngine::new(&p, format).unwrap();
    let mut body = String::from("# pxname,svname,scur\r\n");
    for i in 0..10_000 {
        body.push_str(&format!("px{i},sv{i},{i}\r\n"));
    }
    body.push_str(&format!(
        "\"{}\",\"\u{202e}rtl\u{200b}x\u{7}\",1\r\n",
        "L".repeat(5000)
    ));
    body.push_str("\"quo\"\"te\",\"new\nline\",2\r\n");
    let mut em = Emitter::new("lab", "inst", 50);
    assert_eq!(e.map(body.as_bytes(), &mut em, Instant::now()), Ok(()));
    assert!(
        em.dropped >= 9_900,
        "the overflow is counted: {}",
        em.dropped
    );
    check_run("lab", "lab", 50, em);
    // the header can set no label of its own: a header that names `instance`, `password`, `Authorization`
    for label in [
        "instance",
        "password",
        "Authorization",
        "header_x",
        "x_api_key",
        "le",
        "__name__",
    ] {
        let t = text.replace("\"pxname\", \"svname\"", &format!("\"{label}\""));
        let verdict = Definition::from_toml(&t);
        if label == "le" {
            assert!(verdict.is_ok(), "le is an ordinary name here");
        } else if label == "__name__" {
            // a name the schema allows (it is sanitised to a plain one by the emitter)
            let _ = verdict;
        } else {
            assert!(verdict.is_err(), "{label}: {verdict:?}");
        }
    }
    // 33 labels in a list, 17 labels on a metric
    let many: Vec<String> = (0..17).map(|i| format!("\"c{i}\"")).collect();
    let t = text.replace("\"pxname\", \"svname\"", &many.join(", "));
    assert!(Definition::from_toml(&t).is_err());
    // a re pattern with a secret-looking group as a label
    let t = "schema = 1\nid = \"lab\"\nname = \"L\"\n[source]\nkind = \"http_text\"\n[metrics.a]\nexpr = 're (?P<token>\\w+)=(?P<value>\\d+)'\nlabels = [\"token\"]\n";
    assert!(Definition::from_toml(t).is_err());
}

// ── the HTTP side of http_text ───────────────────────────────────────────────────────────────────

fn http_def() -> &'static str {
    "schema = 1\nid = \"qahttp\"\nname = \"QA\"\ninterval_secs = 10\nseries_budget = 50\n[source]\nkind = \"http_text\"\ndefault_path = \"/status\"\n[metrics.conns]\nexpr = \"kv Active connections\"\n"
}

fn http_src(binding: &str) -> HttpTextSource {
    HttpTextSource::new(&plan(http_def(), binding)).unwrap()
}

#[test]
fn qa_http_text_targets_redirects_caps_and_credentials() {
    // targets that are not an http(s) URL of an origin, or that carry credentials, are not collectors
    for bad in [
        "file:///etc/passwd",
        "ftp://127.0.0.1/x",
        "gopher://127.0.0.1/x",
        "javascript:alert(1)",
        "data:text/plain,hi",
        "http://user:pw@127.0.0.1/x",
        "http://:pw@127.0.0.1/x",
        "http://",
        "127.0.0.1:80/x",
        "//127.0.0.1/x",
        "http://[::1/x",
        "",
    ] {
        let verdict = try_plan("inst", http_def(), &format!("target = {}", tv(bad)));
        let built = verdict.and_then(|p| HttpTextSource::new(&p).map(|_| ()));
        assert!(built.is_err(), "{bad:?} was accepted");
    }
    // a redirect to another host, port, scheme or file is never followed
    let other = Stub::text("Active connections: 99\n");
    for location in [
        other.url("/x"),
        "http://169.254.169.254/latest/meta-data/".to_string(),
        "file:///etc/passwd".to_string(),
        "//evil.test/x".to_string(),
        "http://127.0.0.1.evil.test/x".to_string(),
    ] {
        let loc = location.clone();
        let bouncer = Stub::start(move |_| redirect(&loc));
        let src = http_src(&format!(
            "target = \"{}\"\ntimeout_secs = 1",
            bouncer.url("/status")
        ));
        assert_eq!(class_of(&src), "status", "{location}");
        assert_eq!(bouncer.hits(), 1, "{location}: followed more than once");
    }
    assert_eq!(other.hits(), 0, "a redirect reached another origin");
    // the same port under another NAME of the same machine is another origin: a redirect from 127.0.0.1 to
    // localhost is not followed (a token or a password would go to a host the operator did not name)
    let twin = Stub::start(|head| {
        let host = head
            .lines()
            .find_map(|l| {
                l.strip_prefix("host: ")
                    .or_else(|| l.strip_prefix("Host: "))
            })
            .unwrap_or("127.0.0.1:1")
            .trim()
            .to_string();
        redirect(&format!(
            "http://{}/x",
            host.replace("127.0.0.1", "localhost")
        ))
    });
    let src = http_src(&format!(
        "target = \"{}\"\ntimeout_secs = 1",
        twin.url("/status")
    ));
    assert_eq!(class_of(&src), "status");
    assert_eq!(
        twin.hits(),
        1,
        "a redirect to another name of the same port was followed"
    );
    // a loop on the same origin ends at the redirect limit
    let looper = Stub::start(|_| redirect("/status"));
    let src = http_src(&format!(
        "target = \"{}\"\ntimeout_secs = 1",
        looper.url("/status")
    ));
    let got = class_of(&src);
    assert!(["status", "redirect", "request"].contains(&got), "{got}");
    assert!(looper.hits() <= 5, "{}", looper.hits());
    // caps: a declared length over the cap is refused before a byte is read; a body of unknown length is cut
    let big = Stub::start(|_| {
        Reply::Bytes(
            b"HTTP/1.1 200 OK\r\nContent-Length: 104857600\r\nConnection: close\r\n\r\nActive connections: 1\n"
                .to_vec(),
        )
    });
    let src = http_src(&format!(
        "target = \"{}\"\ntimeout_secs = 1\nmax_response_bytes = 1024",
        big.url("/status")
    ));
    assert_eq!(class_of(&src), "too_large");
    let endless = Stub::start(|_| {
        Reply::Endless(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nActive connections: 1\n".to_vec(),
        )
    });
    let src = http_src(&format!(
        "target = \"{}\"\ntimeout_secs = 1\nmax_response_bytes = 4096",
        endless.url("/status")
    ));
    assert_eq!(comes_back(move || class_of(&src)), "too_large");
    // a body that claims to be compressed is read as it is, not inflated (no decompression feature)
    let gz = Stub::start(|_| {
        Reply::Bytes(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 12\r\nConnection: close\r\n\r\n\x1f\x8b\x08\x00garbage!"
                .to_vec(),
        )
    });
    let src = http_src(&format!("target = \"{}\"", gz.url("/status")));
    assert_eq!(class_of(&src), "parse");
    // statuses
    for (status, class) in [
        (200u16, ""),
        (204, "parse"),
        (301, "status"),
        (401, "status"),
        (404, "status"),
        (500, "status"),
        (503, "status"),
    ] {
        let s = Stub::start(move |_| {
            http(
                status,
                "text/plain",
                if status == 200 {
                    "Active connections: 3\n"
                } else {
                    ""
                },
            )
        });
        let src = http_src(&format!("target = \"{}\"", s.url("/status")));
        assert_eq!(class_of(&src), class, "{status}");
    }
    // the token never leaves the origin and is in no log or point, even when the page reflects it
    let dir = tempfile::tempdir().unwrap();
    let tokfile = dir.path().join("tok");
    write_secret(&tokfile, format!("{PW}\n").as_bytes());
    let (_guard, logs) = capture_logs_at(tracing::Level::TRACE);
    let reflector = Stub::start(|head| {
        http(
            200,
            "text/plain",
            &format!("Active connections: 4\nx-echo: {head}\n"),
        )
    });
    let c = collector(
        http_def(),
        &format!(
            "target = \"{}\"\nauth = {{ kind = \"bearer\", token_file = \"{}\" }}",
            reflector.url("/status"),
            tokfile.display()
        ),
    );
    let rows = run_once(&c);
    assert!(rows
        .iter()
        .any(|(k, _, v)| k == "app.qahttp.conns" && *v == 4.0));
    let dump = format!("{rows:?}{}", logs.text());
    assert!(!dump.contains(PW), "the token is in a log or a point");
    // a token is not sent in the clear to another machine (the plan is refused)
    let verdict = try_plan(
        "inst",
        http_def(),
        &format!(
            "target = \"http://203.0.113.9:8080/status\"\nauth = {{ kind = \"bearer\", token_file = \"{}\" }}",
            tokfile.display()
        ),
    )
    .and_then(|p| HttpTextSource::new(&p).map(|_| ()));
    assert!(
        verdict.is_err(),
        "a bearer token over plain http to another host was accepted"
    );
}

// ── F-8: the bound on name lookups, in numbers ───────────────────────────────────────────────────

#[test]
fn qa_a_hung_resolver_costs_four_threads_over_two_hundred_ticks_and_they_go_when_it_answers() {
    let gate = crate::ports::doubles::Gate::shut();
    let calls = Arc::new(AtomicUsize::new(0));
    let (g, c) = (Arc::clone(&gate), Arc::clone(&calls));
    let lookups = Lookups::scripted(move |_, _| {
        c.fetch_add(1, Ordering::SeqCst);
        g.pass();
        Err(std::io::Error::other("hung"))
    });
    for tick in 0..200 {
        let got = lookups.resolve("hung.test", 80, ms(5));
        assert_eq!(got, Err(NetError("timeout")), "tick {tick}");
    }
    assert!(gate.wait_for_runs(4, EVENT));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        4,
        "never a fifth lookup thread"
    );
    assert_eq!(lookups.in_flight(), 4);
    // through the two sources, the same instance: still four
    let url = reqwest::Url::parse("http://hung.test:9/x").unwrap();
    for _ in 0..20 {
        let r = net::get_with(
            &net::Request {
                url: &url,
                auth: None,
                timeout: ms(5),
                max_bytes: 1024,
                insecure: false,
                want_cert: false,
                read_body: true,
                accept: "*/*",
            },
            &lookups,
        );
        assert_eq!(r.map(|_| ()), Err(NetError("timeout")));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    gate.open();
    let end = Instant::now() + EVENT;
    while lookups.in_flight() > 0 {
        assert!(Instant::now() < end, "the threads did not finish");
        std::thread::sleep(ms(5));
    }
    // and the next lookup runs again
    let ok = Lookups::scripted(|_, p| Ok(vec![SocketAddr::from(([127, 0, 0, 1], p))]));
    for _ in 0..50 {
        assert_eq!(ok.resolve("x.test", 9, ms(500)).map(|a| a.len()), Ok(1));
    }
    assert_eq!(ok.in_flight(), 0);
}

// ── statsd on the real clock ─────────────────────────────────────────────────────────────────────

fn statsd_plan(listen: &str, extra: &str) -> super::binding::Plan {
    plan(STATSD_DEF, &format!("listen = \"{listen}\"\n{extra}"))
}

#[test]
fn qa_a_port_taken_then_freed_is_bound_by_a_later_run_after_about_a_second_of_real_time() {
    let taken = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap();
    let src = StatsdSource::new(&statsd_plan(&addr.to_string(), "")).unwrap();
    let t0 = Instant::now();
    src.start();
    assert!(src.local_addr().is_none());
    let mut em = Emitter::new("statsdapp", "inst", 50);
    assert_eq!(src.run(&mut em, Instant::now()).unwrap_err().0, "bind");
    drop(taken);
    // polled every 20 ms until it binds: not before the first backoff (1 s) is over
    let end = Instant::now() + EVENT;
    loop {
        let mut em = Emitter::new("statsdapp", "inst", 50);
        if src.run(&mut em, Instant::now()).is_ok() {
            break;
        }
        assert!(Instant::now() < end, "never bound");
        std::thread::sleep(ms(20));
    }
    let waited = t0.elapsed();
    assert!(
        waited >= ms(950),
        "bound after {waited:?}: before the backoff of a second"
    );
    // a working listener
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .send_to(b"app.queue:7|g", src.local_addr().unwrap())
        .unwrap();
    let end = Instant::now() + EVENT;
    while src.datagrams.load(Ordering::SeqCst) < 1 {
        assert!(Instant::now() < end);
        std::thread::sleep(ms(5));
    }
    src.stop();
    // thousands of runs against a port that stays taken try the bind only when it is due
    let taken = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap();
    let src = StatsdSource::new(&statsd_plan(&addr.to_string(), "")).unwrap();
    src.start();
    let t = Instant::now();
    for _ in 0..5000 {
        let mut em = Emitter::new("statsdapp", "inst", 50);
        assert_eq!(src.run(&mut em, Instant::now()).unwrap_err().0, "bind");
    }
    eprintln!("qa 5000 failing runs took {:?}", t.elapsed());
    src.stop();
}

#[test]
fn qa_stop_is_prompt_while_the_budget_has_the_listener_resting() {
    let src = StatsdSource::new(&statsd_plan("127.0.0.1:0", "max_packets_per_sec = 1")).unwrap();
    src.start();
    let addr = src.local_addr().unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    for _ in 0..200 {
        let _ = sender.send_to(b"app.hits:1|c", addr);
    }
    let end = Instant::now() + EVENT;
    while src.datagrams.load(Ordering::SeqCst) < 3 {
        assert!(Instant::now() < end);
        std::thread::sleep(ms(5));
    }
    let started = Instant::now();
    src.stop();
    let took = started.elapsed();
    assert!(took < Duration::from_secs(20), "stop took {took:?}");
    eprintln!("qa stop under a resting listener: {took:?}");
    // the budget of one a second parsed about one and dropped the rest as counted
    assert!(src.local_addr().is_none());
}

// ── probes (run by hand, release build) ──────────────────────────────────────────────────────────

/// Time one mapping of `body` by a text definition whose only metric is the pattern `re`, and tell whether a
/// pack would have accepted the pattern (the 100 ms probe of `pattern.rs`).
fn time_pattern(pattern: &str, body: &[u8]) -> (Duration, bool, bool) {
    let text = format!(
        "schema = 1\nid = \"rx\"\nname = \"R\"\nseries_budget = 50\n[source]\nkind = \"http_text\"\n[metrics.m]\nexpr = {}\n",
        tv(&format!("re {pattern}"))
    );
    let def = match Definition::from_toml(&text) {
        Ok(d) => d,
        Err(_) => return (Duration::ZERO, false, false),
    };
    let pack_ok = super::pack::policy::check_definition("rx.toml", &def, 1).is_ok();
    let p = plan(&text, "target = \"http://127.0.0.1:1/x\"");
    let format = TextFormat::of(&p.definition.source).unwrap().unwrap();
    let e = TextEngine::new(&p, format).unwrap();
    let mut em = Emitter::new("rx", "inst", 50);
    let started = Instant::now();
    let _ = e.map(body, &mut em, Instant::now());
    (started.elapsed(), pack_ok, true)
}

#[test]
#[ignore = "a probe: run by hand in a release build"]
fn qa_probe_regex_cost_per_mib() {
    let mib = 1024 * 1024;
    let letters: Vec<u8> = vec![b'a'; mib];
    let mixed: Vec<u8> = "a1 b2 ".repeat(mib / 6 + 1).bytes().take(mib).collect();
    let words: Vec<u8> = "Active connections: 12345\nserver accepts handled requests\n 1 2 3\n"
        .repeat(mib / 60 + 1)
        .bytes()
        .take(mib)
        .collect();
    let unicode: Vec<u8> =
        "\u{43f}\u{440}\u{438}\u{432}\u{435}\u{442} \u{65e5}\u{672c}\u{8a9e} 12 "
            .repeat(mib / 30 + 1)
            .bytes()
            .take(mib)
            .collect();
    let patterns = [
        r"(?P<value>\d+)",
        r"(?m)^(?P<k>[A-Za-z ]+):\s*(?P<value>\d+)$",
        r"[a-z]{1000}{2,}x(?P<value>\d)",
        r"(?:[a-z]{200}){1,3}x(?P<value>\d)",
        r"(?:[a-z]{100}|[0-9]{100}|\s{100}){1,4}x(?P<value>\d)",
        r"\p{L}{200}x(?P<value>\d)",
        r"(?i)(?:foo|bar|baz|qux|alpha|beta|gamma|delta|epsilon|zeta|eta|theta|iota|kappa|lambda|mu){1,40}(?P<value>\d)",
        r"(?P<value>[a-z]{400}\d)",
        r"(?s)(?P<value>.{0,300}x\d)",
        r"\b\w{1,60}\b\s*(?:\w{1,60}\s*){1,10}(?P<value>\d)",
        r"(?m)^.*(?P<value>\d+).*$",
    ];
    eprintln!(
        "qa regex cost, 1 MiB bodies, one mapping each (pack = a pack would accept the pattern)"
    );
    let mut worst_accepted_by_pack = Duration::ZERO;
    for pat in patterns {
        for (name, body) in [
            ("letters", &letters),
            ("mixed", &mixed),
            ("page", &words),
            ("unicode", &unicode),
        ] {
            let (t, pack_ok, compiled) = time_pattern(pat, body);
            if !compiled {
                eprintln!("  {pat:<60} {name:<8} refused by the definition");
                continue;
            }
            eprintln!("  {pat:<60} {name:<8} {t:>10.2?} pack={pack_ok}");
            if pack_ok {
                worst_accepted_by_pack = worst_accepted_by_pack.max(t);
            }
        }
    }
    eprintln!(
        "qa regex: the slowest MiB of a pattern a pack would accept: {worst_accepted_by_pack:?}"
    );
}

/// With `/etc/resolv.conf` naming a resolver that reads and never answers (a UDP socket on 127.0.0.1:53 that is
/// only read): 120 ticks of a lookup with a 300 ms timeout through the system resolver; the threads named
/// `vezha-lookup` of this process are counted after every tick. Run alone (`--ignored --exact`): other tests'
/// lookup threads would count too.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "a probe: needs a resolver that never answers"]
fn qa_probe_real_blackhole_resolver_threads() {
    fn lookup_threads() -> usize {
        std::fs::read_dir("/proc/self/task")
            .unwrap()
            .filter_map(|e| std::fs::read_to_string(e.unwrap().path().join("comm")).ok())
            .filter(|n| n.trim() == "vezha-lookup")
            .count()
    }
    let lookups = Lookups::system();
    let (mut worst, mut max_threads, mut timeouts) = (Duration::ZERO, 0, 0);
    let t0 = Instant::now();
    for _ in 0..120 {
        let t = Instant::now();
        let r = lookups.resolve("blackhole-probe.invalid", 80, ms(300));
        worst = worst.max(t.elapsed());
        if r == Err(NetError("timeout")) {
            timeouts += 1;
        }
        max_threads = max_threads.max(lookup_threads());
    }
    println!(
        "QA-BLACKHOLE 120 ticks of 300 ms in {:?}: {timeouts} timeouts, slowest tick {worst:?}, most lookup threads alive at once {max_threads}, in flight {}",
        t0.elapsed(),
        lookups.in_flight()
    );
    assert!(max_threads <= 4, "{max_threads}");
}

#[test]
#[ignore = "a probe: run by hand in a release build"]
fn qa_probe_text_mapping_of_a_one_mib_answer_by_each_verb() {
    let mib = 1024 * 1024;
    let mut kv = String::new();
    let mut i = 0;
    while kv.len() < mib {
        kv.push_str(&format!("key{i}: {i}\r\n"));
        i += 1;
    }
    let mut csv = String::from("# pxname,svname,scur,stot,status,type\r\n");
    let mut i = 0;
    while csv.len() < mib {
        csv.push_str(&format!("px{},sv{},{i},{i},UP,2\r\n", i % 50, i));
        i += 1;
    }
    let text = adhoc_definition("kind = \"http_text\"");
    let p = plan(&text, "target = \"http://127.0.0.1:1/x\"");
    let format = TextFormat::of(&p.definition.source).unwrap().unwrap();
    let e = TextEngine::new(&p, format).unwrap();
    for (name, body) in [("1 MiB of kv lines", &kv), ("1 MiB of csv rows", &csv)] {
        let mut em = Emitter::new("adhoc", "inst", 40);
        let started = Instant::now();
        let r = e.map(body.as_bytes(), &mut em, Instant::now());
        eprintln!("qa mapping {name}: {:?} in {:?}", r, started.elapsed());
    }
}
