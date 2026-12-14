//! VEZHA-34 D2 QA: what the policy read DOES, seen from outside: the answer, the log lines it writes and the number of
//! transactions it costs the database. The same file ran unchanged against the UNSPLIT functions (`4e83cf6a`, the
//! characterization commit) and against the split ones; the trace it prints (`--nocapture`) is identical apart from the
//! one known change of order (see `TESTING.md`, `## VEZHA-34 D2 QA and TL review`, finding Q3). The expected text below
//! is that trace, so a later change of a log line, of a level, of a field, of the order of the statements or of their
//! number fails here.
//!
//! The number counted is the number of transactions THE PROBE'S OWN SESSION commits (every statement of the probe
//! runs in its own transaction, so a statement costs a fixed number of them): what matters is that it does not
//! change. A statement that is added, dropped or repeated changes it.
//!
//! VEZHA-37 G1d QA (finding F-D2): the number used to be the difference of `pg_stat_database.xact_commit`, the commit
//! counter of the whole TEST DATABASE. That counter is process-global state: every other session of the database
//! (the pool of the world's app, the setup connections of `World::create` that the server closes some time after the
//! test dropped them, an autovacuum worker) adds to it, and the statistics of a backend reach the shared counter only
//! when that backend flushes them (a timer of up to 10 s), so a loaded run read 14 where the golden has 10 (2 failures
//! in 52 isolated runs on the G1d tip, 1 in 52 on main). The rule of the project: no test asserts an equality or a delta
//! on a process-global counter. The probe's session is now a connection of its own (`CountedSession`) whose byte
//! stream to the server is read by `CommitTally`: a transaction of that session is a `ReadyForQuery` message that
//! returns the session to idle after the work that preceded it did not fail, which is what the server counts in
//! `xact_commit` for that backend and for nobody else. Nothing another session does can reach the count, whatever the
//! load, and the golden is unchanged (the numbers are the ones the server counted).

use super::*;
use crate::auth_db_outage_tests::LogBuffer;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// What a session did, counted from the messages the server sent it.
#[derive(Default)]
struct Tally {
    /// A `ReadyForQuery` that ends a transaction which committed.
    commits: AtomicI64,
    /// A `ReadyForQuery` that ends a transaction which failed (an `ErrorResponse` came before it, or the transaction
    /// block was in the failed state): the server counts these as rollbacks, not as commits.
    rollbacks: AtomicI64,
}

/// Reads the backend messages of one connection as they pass (a 1 byte type, a 4 byte length that counts itself, the
/// payload) whatever the size of the reads, and feeds a [`Tally`]. Only two types matter: `E` (an error: the
/// transaction in progress is lost) and `Z` (`ReadyForQuery`, whose one payload byte is the transaction state: `I`
/// idle, `T` in a block, `E` in a failed block).
#[derive(Default)]
struct CommitTally {
    header: [u8; 5],
    have: usize,
    left: usize,
    kind: u8,
    first: Option<u8>,
    failed: bool,
    /// A message of real work (not a close, a notice or a parameter report) came since the last `ReadyForQuery`.
    worked: bool,
    last_state: u8,
}

impl CommitTally {
    fn feed(&mut self, mut bytes: &[u8], tally: &Tally) {
        while !bytes.is_empty() {
            if self.have < 5 {
                let take = (5 - self.have).min(bytes.len());
                self.header[self.have..self.have + take].copy_from_slice(&bytes[..take]);
                self.have += take;
                bytes = &bytes[take..];
                if self.have == 5 {
                    let length = u32::from_be_bytes([
                        self.header[1],
                        self.header[2],
                        self.header[3],
                        self.header[4],
                    ]) as usize;
                    self.kind = self.header[0];
                    self.left = length.saturating_sub(4);
                    self.first = None;
                    if self.left == 0 {
                        self.end_of_message(tally);
                    }
                }
            } else {
                let take = self.left.min(bytes.len());
                if self.first.is_none() && take > 0 {
                    self.first = Some(bytes[0]);
                }
                self.left -= take;
                bytes = &bytes[take..];
                if self.left == 0 {
                    self.end_of_message(tally);
                }
            }
        }
    }

    fn end_of_message(&mut self, tally: &Tally) {
        self.have = 0;
        match self.kind {
            b'E' => self.failed = true,
            b'Z' => {
                let state = self.first.unwrap_or(b'I');
                // a failed statement, or the end of a block that had failed, is a rollback
                if self.failed || self.last_state == b'E' {
                    tally.rollbacks.fetch_add(1, Ordering::SeqCst);
                } else if state == b'I' && self.worked {
                    tally.commits.fetch_add(1, Ordering::SeqCst);
                }
                self.failed = false;
                self.worked = false;
                self.last_state = state;
            }
            // `CloseComplete` (the answer to a statement that the client dropped), a notice and a parameter report
            // start no transaction: the server counts no commit for the `Sync` that follows them
            b'3' | b'N' | b'S' => {}
            // every other message answers work of the transaction: a parse, a bind, a command, a row
            _ => self.worked = true,
        }
    }
}

/// A stream whose reads are watched by a [`CommitTally`].
struct Counted<S> {
    inner: S,
    framer: CommitTally,
    tally: Arc<Tally>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            this.framer.feed(&buf.filled()[before..], &this.tally);
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A connection of its own to a test database, whose commits are counted by the connection itself (see the module
/// text): the session the probe runs on.
struct CountedSession {
    client: tokio_postgres::Client,
    tally: Arc<Tally>,
}

impl CountedSession {
    async fn connect(url: &str) -> CountedSession {
        let normalized = crate::bootstrap::config::normalize_pg_connection_string(url)
            .expect("a connection string");
        let config: tokio_postgres::Config = normalized.parse().expect("a connection string");
        let host = match config.get_hosts().first() {
            Some(tokio_postgres::config::Host::Tcp(host)) => host.clone(),
            other => panic!("the test database is reached over TCP, found {other:?}"),
        };
        let port = config.get_ports().first().copied().unwrap_or(5432);
        let socket = tokio::net::TcpStream::connect((host.as_str(), port))
            .await
            .expect("connect to the test database");
        let tally = Arc::new(Tally::default());
        let stream = Counted {
            inner: socket,
            framer: CommitTally::default(),
            tally: tally.clone(),
        };
        let (client, connection) = config
            .connect_raw(stream, tokio_postgres::NoTls)
            .await
            .expect("start the counted session");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        // the start-up ends with a `ReadyForQuery` too: not a transaction of the probe
        tally.commits.store(0, Ordering::SeqCst);
        tally.rollbacks.store(0, Ordering::SeqCst);
        CountedSession { client, tally }
    }

    /// The commits of this session so far. One statement of its own is sent first: the answers come back in order, so
    /// when it returns the server has answered everything the session sent before (the statements the probe's calls
    /// dropped and the server closes behind them included). That statement is a commit itself: read twice in a row,
    /// the difference is its cost (`Trace::overhead`).
    async fn commits(&self) -> i64 {
        self.client
            .simple_query("SELECT 1")
            .await
            .expect("the barrier of the session");
        self.tally.commits.load(Ordering::SeqCst)
    }
}

/// Replaces every id of the world by its name and drops the parts that change from run to run: the ids, and the
/// licence's expiry instant (`expires=Some(<unix seconds>)`), an absolute time that depends on the day the test
/// runs on (the licence of the world ends at the database's `CURRENT_DATE + 30`, reported as 23:59:59 UTC of that
/// day). It becomes `expires=Some(end of <offset>)` with the offset counted from the database's own today
/// (`end of +30d`), the same on every date. An instant that is not the end of a day is shown as
/// `today 00:00 + <n>s`, so a change of the time of day still fails the comparison.
fn normalise(world: &World, text: &str) -> String {
    let mut text = text.to_string();
    for (name, id) in &world.ids {
        text = text.replace(&id.to_string(), &format!("<{name}>"));
    }
    symbolic_expiries(world, &text)
}

fn symbolic_expiries(world: &World, text: &str) -> String {
    const OPEN: &str = "expires=Some(";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(OPEN) {
        let (before, after) = rest.split_at(at + OPEN.len());
        out.push_str(before);
        let digits = after
            .find(|c: char| !c.is_ascii_digit() && c != '-')
            .unwrap_or(after.len());
        let (number, tail) = after.split_at(digits);
        match number.parse::<i64>() {
            Ok(secs) => out.push_str(&symbolic_instant(world, secs)),
            Err(_) => out.push_str(number),
        }
        rest = tail;
    }
    out.push_str(rest);
    out
}

fn symbolic_instant(world: &World, secs: i64) -> String {
    let at = datetime::from_unix(secs, 0).expect("a supported instant");
    let day = datetime::test_support::day_of(at);
    if datetime::unix_secs(datetime::end_of_day(day)) == secs {
        return format!("end of {}", world.day_offset(day));
    }
    let midnight = datetime::unix_secs(datetime::end_of_day(world.today)) - 86_399;
    format!("today 00:00 + {}s", secs - midnight)
}

/// The probe of the policy read since VEZHA-29 S-RAW-7 (the statements moved behind the `AgentRuntime` port): the adapter's runtime on a
/// pool of its own, whose own counter of STATEMENTS STARTED (`PoolActivity`, counted by the adapter's connections, nobody else's) is what
/// `transactions:` shows. Every statement of the old probe ran in a transaction of its own, so for the statements that succeed the
/// number is the old number; a statement that FAILS used to be a rollback, not a commit, and is counted here (the scenarios with a failing
/// statement are the lines that moved: TESTING.md `## VEZHA-29 S-RAW-7`).
struct CountedRuntime {
    /// Named `client` so that the probes read as they did.
    client: vezha_adapter_postgres::PgAgentRuntime,
    activity: Arc<vezha_adapter_postgres::PoolActivity>,
}

impl CountedRuntime {
    async fn connect(url: &str) -> CountedRuntime {
        let config = crate::bootstrap::config::agent_pool_config(url, 4)
            .expect("the agent pool's configuration");
        let repositories = vezha_adapter_postgres::PgAgentRepositories::lazy(&config)
            .expect("the agent runtime");
        CountedRuntime {
            activity: repositories.pool().activity(),
            client: repositories.runtime,
        }
    }

    /// The statements this runtime's connections started so far.
    async fn commits(&self) -> i64 {
        self.activity.counts().statements as i64
    }
}

struct Trace {
    out: String,
    overhead: i64,
    /// The probe's own runtime: the statements it started are what `transactions:` shows.
    session: Arc<CountedRuntime>,
    /// Sort the lines of a scenario (the order of two lines is not what most scenarios pin).
    sorted: bool,
}

impl Trace {
    async fn run(
        &mut self,
        world: &World,
        label: &str,
        what: impl std::future::Future<Output = String>,
    ) {
        let buffer = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buffer.clone())
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        let before = self.session.commits().await;
        let answer = symbolic_expiries(world, &what.await);
        let after = self.session.commits().await;
        drop(guard);
        let mut lines: Vec<String> = normalise(world, &buffer.text())
            .lines()
            .filter(|l| l.contains("grpc_modes") && !l.contains("tokio_postgres"))
            .map(str::to_string)
            .collect();
        if self.sorted {
            lines.sort();
        }
        self.out.push_str(&format!(
            "== {label}\n   answer: {answer}\n   transactions: {}\n",
            after - before - self.overhead
        ));
        for line in lines {
            self.out.push_str(&format!("   log: {line}\n"));
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_policy_read_costs_the_same_statements_and_writes_the_same_log_lines() {
    let world = World::create().await;
    let reader = build_geoip(&geo_entries());
    // the probe runs on a session of its own, whose commits are counted by the connection (see the module text)
    let session = Arc::new(CountedRuntime::connect(test_db_url(&world)).await);
    // what two consecutive `commits()` cost by themselves (the barrier statement of the second read)
    let c0 = session.commits().await;
    let c1 = session.commits().await;
    let mut t = Trace {
        out: String::new(),
        overhead: c1 - c0,
        session: session.clone(),
        sorted: true,
    };
    let ip = |text: &str| -> Option<std::net::IpAddr> { Some(text.parse().expect("an address")) };
    let policy = |server: &'static str, addr: Option<&'static str>, with_db: bool| {
        let world = &world;
        let reader = &reader;
        let session = &session;
        async move {
            crate::grpc_modes::resolve_server_policy_probe(
                &session.client,
                world.id(server),
                addr.and_then(ip),
                with_db.then_some(reader),
            )
            .await
        }
    };

    t.run(
        &world,
        "an ordinary server, no geo rule, no database",
        policy("s_total", Some("198.51.100.7"), false),
    )
    .await;
    t.run(
        &world,
        "an ordinary server, no geo rule, with a database (not asked)",
        policy("s_total", Some("198.51.100.7"), true),
    )
    .await;
    t.run(
        &world,
        "an unknown level is counted and warned about once",
        policy("s_bogus", Some("198.51.100.7"), false),
    )
    .await;
    t.run(
        &world,
        "the same owner again: no second warning",
        policy("s_bogus", Some("198.51.100.7"), false),
    )
    .await;
    t.run(
        &world,
        "an owner who is blocked: no licence statement",
        policy("s_blocked_owner", Some("198.51.100.7"), false),
    )
    .await;
    t.run(
        &world,
        "no licence at all",
        policy("s_nolic", Some("198.51.100.7"), false),
    )
    .await;
    t.run(
        &world,
        "the owner's policy is Reject",
        policy("s_pinned_reject", Some("198.51.100.7"), false),
    )
    .await;
    t.run(&world, "an unknown server", policy_of_unknown(&session))
        .await;

    world
        .exec(&format!(
            "UPDATE servers SET ip_stick_mode = FALSE WHERE id = '{}'",
            world.id("s_pinned")
        ))
        .await;
    t.run(
        &world,
        "pinned, the mode is off, another address: ignored (IP_MISMATCH, logged)",
        policy("s_pinned", Some("198.51.100.7"), false),
    )
    .await;
    t.run(
        &world,
        "pinned, the mode is off, the pinned address",
        policy("s_pinned", Some("203.0.113.50"), false),
    )
    .await;
    world.exec("UPDATE servers SET ip_stick_mode = TRUE").await;

    world.seed_geo_rules().await;
    t.run(
        &world,
        "geo: a global block (RU), found",
        policy("s_total", Some("192.0.2.5"), true),
    )
    .await;
    t.run(
        &world,
        "geo: an owner block (Subdivision BY), found",
        policy("s_geo", Some("198.51.100.7"), true),
    )
    .await;
    t.run(
        &world,
        "geo: rules, the address is allowed",
        policy("s_total", Some("198.51.100.7"), true),
    )
    .await;
    t.run(
        &world,
        "geo: rules, the address is not in the database",
        policy("s_total", Some("10.1.2.3"), true),
    )
    .await;
    t.run(
        &world,
        "geo: rules, IPv6 against an IPv4 database",
        policy("s_total", Some("2001:db8::1"), true),
    )
    .await;
    t.run(
        &world,
        "geo: rules, no database",
        policy("s_total", Some("198.51.100.7"), false),
    )
    .await;
    t.run(
        &world,
        "geo: rules, no address",
        policy("s_total", None, true),
    )
    .await;
    t.run(
        &world,
        "geo: rules, an owner who is blocked (licence not read, geo still asked)",
        policy("s_blocked_owner", Some("192.0.2.5"), true),
    )
    .await;

    let days = |server: &'static str| {
        let world = &world;
        let session = &session;
        async move {
            let held = crate::grpc_modes::load_licence_of_server(&session.client, world.id(server))
                .await
                .map(|h| {
                    format!(
                        "days {} unknown {} winner {:?}",
                        h.days_for_metric(),
                        h.unknown_levels,
                        h.licence
                            .map(|l| (l.level.proto(), world.day_offset(l.expires_on)))
                    )
                })
                .unwrap_or_else(|e| format!("error {e}"));
            format!(
                "compute_license_days {} / {held}",
                crate::grpc_modes::compute_license_days(&session.client, world.id(server)).await
            )
        }
    };
    t.run(&world, "licence days: s_total", days("s_total"))
        .await;
    t.run(
        &world,
        "licence days: s_two (two assignments)",
        days("s_two"),
    )
    .await;
    t.run(&world, "licence days: s_nolic", days("s_nolic"))
        .await;

    // statements that fail
    world
        .exec("ALTER TABLE app_users RENAME COLUMN ip_mismatch_policy TO ip_mismatch_policy_x")
        .await;
    t.run(
        &world,
        // VEZHA-29 S-RAW-7 (the one deliberate change of behaviour of the move): the read of the owner's mismatch policy FAILS CLOSED with
        // the fixed status; it used to be read as `Allow` and the policy was complete (a gate that read "Allow" from a failed read)
        "the owner's IP policy cannot be read: the policy fails closed with the fixed status",
        policy("s_pinned_reject", Some("198.51.100.7"), false),
    )
    .await;
    // (put back, so that the scenarios that follow fail for their own statement and not for this one)
    world
        .exec("ALTER TABLE app_users RENAME COLUMN ip_mismatch_policy_x TO ip_mismatch_policy")
        .await;
    world.exec("DROP TABLE global_geo_blocks").await;
    t.run(
        &world,
        "geo: a block table is unreadable",
        policy("s_total", Some("198.51.100.7"), true),
    )
    .await;
    world
        .exec("DROP TABLE server_license_assignments CASCADE")
        .await;
    t.run(
        &world,
        "an owner who is blocked and no assignment table: the licence is not read, no error",
        policy("s_blocked_owner", Some("198.51.100.7"), false),
    )
    .await;
    t.run(
        &world,
        "an active owner and no assignment table: the policy fails closed with the fixed status",
        policy("s_total", Some("198.51.100.7"), false),
    )
    .await;

    // The ORDER of the lines of one read (not sorted), in a world whose owner has not been warned about yet: the
    // warning about a level nobody knows is written when the policy is decided, after the loaders (the GeoIP lookup
    // line is the loader's); before the split it was written while the licence was loaded, before the lookup. The
    // one visible change of the split (finding Q3 of the QA review); no line was added, dropped or changed.
    let world2 = World::create().await;
    world2.seed_geo_rules().await;
    let session2 = Arc::new(CountedRuntime::connect(test_db_url(&world2)).await);
    let mut ordered = Trace {
        out: String::new(),
        overhead: t.overhead,
        session: session2.clone(),
        sorted: false,
    };
    ordered
        .run(
            &world2,
            "the order of the lines: an unknown level, rules, an address in the database",
            crate::grpc_modes::resolve_server_policy_probe(
                &session2.client,
                world2.id("s_bogus"),
                ip("198.51.100.7"),
                Some(&reader),
            ),
        )
        .await;

    println!("{}\n=====\n{}", t.out, ordered.out);
    let golden = GOLDEN.replace("\r\n", "\n");
    let (expected, expected_order) = golden.split_once("=====\n").expect("the two sections");
    assert_eq!(t.out, expected, "the trace of the policy read changed");
    assert_eq!(
        ordered.out, expected_order,
        "the order of the lines changed"
    );
}

/// The connection string of the world's own database.
fn test_db_url(world: &World) -> &str {
    world
        .app
        .db
        .as_ref()
        .expect("a database-backed world")
        .url()
}

async fn policy_of_unknown(session: &CountedRuntime) -> String {
    crate::grpc_modes::resolve_server_policy_probe(
        &session.client,
        Uuid::nil(),
        Some("198.51.100.7".parse().expect("an address")),
        None,
    )
    .await
}

/// One backend message as the server writes it: the type byte, the length (which counts itself) and the payload.
fn backend_message(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut message = vec![kind];
    message.extend(((payload.len() + 4) as u32).to_be_bytes());
    message.extend(payload);
    message
}

/// The reader of the stream on synthetic server output, cut into reads of every size: a statement that returns rows
/// and commits, one that fails, a transaction block that commits, a failed block that is rolled back, messages with no
/// payload and payloads that contain the bytes of a header (`Z`, `E`).
#[test]
fn qa_the_commit_tally_counts_the_transactions_of_a_stream_whatever_the_size_of_the_reads() {
    let mut stream = Vec::new();
    // 1. a SELECT: row description, a row, the command tag, idle: one commit
    stream.extend(backend_message(
        b'T',
        b"\0\x01ZE\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
    ));
    stream.extend(backend_message(b'D', b"\0\x01\0\0\0\x01Z"));
    stream.extend(backend_message(b'C', b"SELECT 1\0"));
    stream.extend(backend_message(b'Z', b"I"));
    // 2. a statement that fails: an error whose text holds `Z` and `E`, idle: a rollback, no commit
    stream.extend(backend_message(
        b'E',
        b"SERROR\0C22012\0Mdivision by zero ZEZE\0\0",
    ));
    stream.extend(backend_message(b'Z', b"I"));
    // 3. a block that commits: BEGIN (in a block), a statement (in a block), COMMIT (idle): ONE commit
    stream.extend(backend_message(b'1', b""));
    stream.extend(backend_message(b'2', b""));
    stream.extend(backend_message(b'Z', b"T"));
    stream.extend(backend_message(b'N', b"SNOTICE\0Mnothing\0\0"));
    stream.extend(backend_message(b'Z', b"T"));
    stream.extend(backend_message(b'C', b"COMMIT\0"));
    stream.extend(backend_message(b'Z', b"I"));
    // 4. a block that fails and is rolled back: an error (failed block), another statement refused (failed block),
    //    ROLLBACK (idle): no commit at all
    stream.extend(backend_message(b'E', b"SERROR\0\0"));
    stream.extend(backend_message(b'Z', b"E"));
    stream.extend(backend_message(
        b'E',
        b"SERROR\0Mcurrent transaction is aborted\0\0",
    ));
    stream.extend(backend_message(b'Z', b"E"));
    stream.extend(backend_message(b'C', b"ROLLBACK\0"));
    stream.extend(backend_message(b'Z', b"I"));
    // 5. the answer to a statement the client dropped (`CloseComplete`) and a `Sync` with no work: the server counts
    //    no commit for it (the 3 of 15 that a first version of this counter over-counted)
    stream.extend(backend_message(b'3', b""));
    stream.extend(backend_message(b'Z', b"I"));
    // 6. one more commit
    stream.extend(backend_message(b'C', b"SELECT 1\0"));
    stream.extend(backend_message(b'Z', b"I"));
    for chunk in [1, 2, 3, 4, 5, 6, 7, 11, 64, stream.len()] {
        let tally = Tally::default();
        let mut reader = CommitTally::default();
        for piece in stream.chunks(chunk) {
            reader.feed(piece, &tally);
        }
        assert_eq!(
            tally.commits.load(Ordering::SeqCst),
            3,
            "commits, reads of {chunk} bytes"
        );
        assert_eq!(
            tally.rollbacks.load(Ordering::SeqCst),
            4,
            "rollbacks, reads of {chunk} bytes"
        );
    }
}

/// The counter against a real server, while another session of the same database commits as fast as it can: what the
/// counted session did is counted exactly and what the other one did is not, which a read of `pg_stat_database` cannot
/// promise (finding F-D2). One simple statement is one transaction; a statement with parameters is two (the server
/// prepares it, then runs it); a statement that fails commits nothing; a block commits once, at its `COMMIT`.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_session_counter_counts_its_own_transactions_and_nobody_elses() {
    let db = TestDb::create().await.expect("create the test database");
    let session = CountedSession::connect(db.url()).await;
    let other = connect_postgres(db.url(), "grpc-ingress-noise")
        .await
        .expect("connect to the test database");
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // (VEZHA-35 PG2c-1b: the noise session counts its own commits where the test can read them, so that the precondition is waited
    // for, not hoped for: the first form drove the noise for as long as the measurement took and asserted at the end that it had
    // committed five times, which a loaded host (the hosted db tier, 4 vCPUs, `committed only 2 times`) did not give it. The counter
    // is this session's own, not the process-global one and not `pg_stat_database`: nothing here asserts an equality or a delta on a
    // counter that anything else moves.)
    let committed = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let noise = {
        let stop = stop.clone();
        let committed = committed.clone();
        tokio::spawn(async move {
            let mut statements = 0_u64;
            while !stop.load(Ordering::SeqCst) {
                other
                    .simple_query("SELECT 1")
                    .await
                    .expect("the noise statement");
                statements += 1;
                committed.store(statements, Ordering::SeqCst);
                tokio::task::yield_now().await;
            }
            statements
        })
    };
    // the other session is demonstrably committing before the first measurement starts (bounded: a session that never commits is a
    // failure with a name, not a hang)
    let waited = std::time::Instant::now();
    while committed.load(Ordering::SeqCst) < 5 {
        assert!(
            waited.elapsed() < std::time::Duration::from_secs(120),
            "the other session did not commit five times in 120 s: the test has nothing to tell it apart from"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    // what a read costs by itself
    let c0 = session.commits().await;
    let c1 = session.commits().await;
    let read = c1 - c0;
    assert_eq!(read, 1, "the barrier is one statement, one transaction");
    let cost = |before: i64, after: i64| after - before - read;

    let before = session.commits().await;
    session
        .client
        .simple_query("SELECT 2")
        .await
        .expect("a simple statement");
    assert_eq!(
        cost(before, session.commits().await),
        1,
        "a simple statement"
    );

    let before = session.commits().await;
    session
        .client
        .query_one("SELECT $1::int4", &[&7_i32])
        .await
        .expect("a statement with a parameter");
    assert_eq!(
        cost(before, session.commits().await),
        2,
        "a statement with a parameter: prepared, then run"
    );

    let before = session.commits().await;
    session
        .client
        .simple_query("SELECT 1/0")
        .await
        .expect_err("division by zero");
    assert_eq!(
        cost(before, session.commits().await),
        0,
        "a statement that fails commits nothing"
    );

    let before = session.commits().await;
    session
        .client
        .batch_execute("BEGIN; SELECT 1; SELECT 2; COMMIT")
        .await
        .expect("a block");
    assert_eq!(
        cost(before, session.commits().await),
        1,
        "a block: one commit"
    );

    let before = session.commits().await;
    session.client.batch_execute("BEGIN").await.expect("begin");
    session
        .client
        .simple_query("SELECT 1/0")
        .await
        .expect_err("division by zero in a block");
    session
        .client
        .batch_execute("ROLLBACK")
        .await
        .expect("rollback");
    assert_eq!(
        cost(before, session.commits().await),
        0,
        "a block that failed and was rolled back commits nothing"
    );

    // ... and still committing after the last measurement: it ran through the whole of them (bounded as above)
    let seen = committed.load(Ordering::SeqCst);
    let waited = std::time::Instant::now();
    while committed.load(Ordering::SeqCst) < seen + 3 {
        assert!(
            waited.elapsed() < std::time::Duration::from_secs(120),
            "the other session stopped committing during the measurement"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    stop.store(true, Ordering::SeqCst);
    let noisy = noise.await.expect("the noise task");
    assert!(
        noisy >= 5,
        "the other session committed only {noisy} times during the measurement: it proves nothing"
    );
}

/// The trace recorded from the UNSPLIT functions and from the split ones (identical, one line apart in order: see the
/// module text): the sorted scenarios, a line `=====`, the ordered scenario.
const GOLDEN: &str = include_str!("qa_d34d2_trace_expected.txt");
