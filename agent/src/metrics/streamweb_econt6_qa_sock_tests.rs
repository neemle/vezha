//! QA of the Stream Web poll with its cursor (VEZHA-208 E-CONT-5 and E-CONT-6, run8-agent-econt6-qa; tracker item T01),
//! against the fake engine of the E-CONT-5 tests, plus probes for a REAL engine and the memory of a poll.
//!
//! * a model of the log (lines that grow between polls) through the real `StreamWebState` on both layouts: every poll
//!   delivers exactly the lines that are new;
//! * with the stamps on, the first-byte rule is right for a poll even when the flag is not known (the answer starts with
//!   the year, never with an escape or a line break), so an ANSI-first TTY log is counted without `Config.Tty`;
//! * the warned set at 10 000 containers (the one-WARN-per-container-per-cycle bound);
//! * ignored REPROS of the findings (F-QA6-1 .. F-QA6-4), each failing today on purpose: they are the acceptance test of
//!   a fix and are meant to be un-ignored by it (the way the QA of E-CONT-4 left its repros);
//! * ignored probes: `qa6_real_poll_probe` and `qa6_real_collector_probe` (a real engine), `qa6_memory_of_the_poll`.
//!
//! There is no wall-clock threshold. The clock is used to put lines a few seconds AHEAD of now, like the tests of E-CONT-6.

use super::*;

use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use crate::process::docker::{
    inspect_container_for, note_unstamped_poll, tty_of_inspect, InspectUse,
};

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

fn web(id: &str, tty: bool, lines: Vec<LogLine>) -> Cont {
    cont_lines(id, Inspect::Tty(tty), tty, lines)
}

/// `count` 2xx lines of the access log, strictly increasing stamps: 40 lines to a second, 20 ms apart, the first in the
/// second `first` (a few seconds ahead of the clock, under the cap of the cursor).
fn timed_log(first: i64, count: usize, rng: &mut Lcg) -> Vec<LogLine> {
    (0..count)
        .map(|i| LogLine {
            ts: first + (i / 40) as i64,
            ns: (i % 40) as u32 * 20_000_000 + 7,
            stream: 1 + rng.below(2) as u8,
            text: clf(i).trim_end().to_string(),
        })
        .collect()
}

// ---- the poll against a log that grows ---------------------------------------------------------------------------------

/// Whatever the sizes of the growth between two polls (nothing, one line, a second's worth) and on both layouts, a poll
/// delivers exactly the lines the previous polls had not, and a poll after the last line delivers nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa6_every_poll_delivers_exactly_the_new_lines_of_a_log_that_grows() {
    for tty in [false, true] {
        for seed in 0..10u64 {
            let mut rng = Lcg(seed + 1);
            let total = 30 + rng.below(120) as usize;
            let log = timed_log(now_unix_seconds() + 1, total, &mut rng);
            let mut rig = Rig::new(vec![web("model0000001", tty, Vec::new())]);
            rig.reconcile().await;
            let mut visible = 0usize;
            let mut polls = 0;
            while visible < total {
                let grown = (visible + rng.below(25) as usize).min(total);
                rig.fake
                    .set(vec![web("model0000001", tty, log[..grown].to_vec())]);
                let delivered = rig.poll().await;
                assert_eq!(
                    delivered,
                    (grown - visible) as i64,
                    "tty {tty} seed {seed} poll {polls}: {visible} -> {grown} lines"
                );
                visible = grown;
                polls += 1;
            }
            assert_eq!(rig.poll().await, 0, "tty {tty} seed {seed}: after the end");
        }
    }
}

// ---- the fake engine against the real one -----------------------------------------------------------------------------------

/// What the fake engine does with `since`, as measured on the real engine (Docker 29.10.1, API 1.57): `secs.nanos` is exact
/// and inclusive, a fraction counts, a whole second keeps the whole second, a future one gives no line, and a TTY
/// container answers plain text. (Differences that stay and do not matter to the poll, which sends an integer: the real
/// engine answers 400 to `since=abc` and reads `tail=abc` and `tail=-1` as "all", the fake reads a bad `since` as 0 and
/// refuses a bad `tail`; a real TTY container has no stderr stream, the fake serves the line's own stream.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa6_the_fake_engine_reads_since_like_the_real_one_to_the_nanosecond() {
    let t = 1_600_000_000_i64;
    let lines: Vec<LogLine> = [100u32, 200, 300]
        .iter()
        .map(|ns| LogLine {
            ts: t,
            ns: *ns,
            stream: 1,
            text: format!("at {ns}"),
        })
        .collect();
    let fake = Fake::start(vec![web("sincecheck01", true, lines)]);
    let ask = |since: String| {
        let path = format!(
            "/containers/sincecheck01/logs?stdout=true&stderr=true&timestamps=false&since={since}"
        );
        let fake = &fake;
        async move {
            let (status, body) = fake.get(&path).await;
            assert_eq!(status, 200);
            String::from_utf8(body).unwrap()
        }
    };
    assert_eq!(ask(format!("{t}")).await, "at 100\nat 200\nat 300\n");
    assert_eq!(
        ask(format!("{t}.000000100")).await,
        "at 100\nat 200\nat 300\n",
        "inclusive"
    );
    assert_eq!(
        ask(format!("{t}.000000101")).await,
        "at 200\nat 300\n",
        "one nanosecond more"
    );
    assert_eq!(ask(format!("{t}.000000200")).await, "at 200\nat 300\n");
    assert_eq!(ask(format!("{t}.000000301")).await, "");
    assert_eq!(ask(format!("{}", t + 1)).await, "", "the next second");
    assert_eq!(
        ask(format!("{t}.5")).await,
        "",
        "a fraction is half a second, not a nanosecond"
    );
}

/// An empty first answer moves the second to ask from to the second the read began in: not into the future (plant Q-M2,
/// `started_unix` + 3600, was not caught by any test: the next request would have asked from an hour ahead and the engine
/// would have returned nothing for an hour). The invariant is a comparison with the clock, not a threshold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa6_after_an_empty_first_answer_the_next_request_asks_from_the_second_of_the_read() {
    let mut rig = Rig::new(vec![web("emptyfirst01", false, Vec::new())]);
    rig.reconcile().await;
    let before = now_unix_seconds();
    assert_eq!(rig.poll().await, 0);
    assert_eq!(rig.poll().await, 0);
    let after = now_unix_seconds();
    let asked: Vec<i64> = rig
        .fake
        .log_requests()
        .iter()
        .map(|r| query_of(r)["since"].parse().expect("a number"))
        .collect();
    assert_eq!(asked.len(), 2);
    assert!(asked[0] < before, "the first poll starts a window behind");
    assert!(
        (before..=after).contains(&asked[1]),
        "the second asks from the second the first read began in: {} not in {before}..={after}",
        asked[1]
    );
}

// ---- the first-byte rule with stamps ---------------------------------------------------------------------------------------

/// F-QA4-5 only bit a poll whose answer started with an escape, a line break, a BOM or a tab: since the poll asks for
/// stamps (E-CONT-6) every answer starts with the year, so even with no `Config.Tty` (the inspect gave none) the first
/// byte rule is right for the poll: a TTY log whose first line is blank and whose second starts with an ANSI escape is
/// counted whole, and so is a framed one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa6_with_the_stamps_a_poll_without_the_flag_reads_an_ansi_first_tty_log() {
    for tty in [true, false] {
        let first = now_unix_seconds() + 1;
        let mut lines = vec![LogLine {
            ts: first,
            ns: 1,
            stream: 1,
            text: String::new(),
        }];
        lines.push(LogLine {
            ts: first,
            ns: 2,
            stream: 1,
            text: format!("\u{1b}[0m{}", clf(0).trim_end()),
        });
        lines.extend((1..LINES).map(|n| LogLine {
            ts: first,
            ns: 2 + n as u32,
            stream: 1,
            text: clf(n).trim_end().to_string(),
        }));
        let mut rig = Rig::new(vec![cont_lines(
            "noflag000001",
            Inspect::NoFlag,
            tty,
            lines,
        )]);
        rig.reconcile().await;
        assert_eq!(rig.entry().tty, None);
        assert_eq!(rig.poll().await, LINES as i64, "tty {tty}");
    }
}

// ---- the warned set -----------------------------------------------------------------------------------------------------------

/// `note_unstamped_poll` shares the bounded set with the fallback note and the refused-inspect warning. With exactly the
/// bound (1 024 containers) a container warns once however many cycles; with 10 000 the set never grows past the bound
/// and a container warns at most once per cycle (the count of calls is exact either way).
#[test]
fn qa6_the_unstamped_note_is_bounded_at_ten_thousand_containers() {
    let counter = AtomicU64::new(0);
    let set = std::sync::Mutex::new(std::collections::HashSet::<String>::new());
    let ids: Vec<String> = (0..1024).map(|n| format!("{n:064x}")).collect();
    let mut logged = Vec::new();
    for _ in 0..5 {
        logged.push(
            ids.iter()
                .filter(|id| note_unstamped_poll(id, 3, &counter, &set))
                .count(),
        );
    }
    assert_eq!(
        logged,
        [1024, 0, 0, 0, 0],
        "exactly the bound: once per container"
    );

    let counter = AtomicU64::new(0);
    let set = std::sync::Mutex::new(std::collections::HashSet::<String>::new());
    let ids: Vec<String> = (0..10_000).map(|n| format!("{n:064x}")).collect();
    let mut logged = Vec::new();
    for _ in 0..3 {
        logged.push(
            ids.iter()
                .filter(|id| note_unstamped_poll(id, 3, &counter, &set))
                .count(),
        );
        assert!(
            set.lock().unwrap().len() <= 1024,
            "the set grew past its bound"
        );
    }
    assert_eq!(
        counter.load(AtomicOrdering::Relaxed),
        30_000,
        "every poll is counted"
    );
    assert_eq!(logged[0], 10_000, "the first cycle: every container is new");
    for l in &logged {
        assert!(
            *l <= 10_000,
            "more than one WARN per container in a cycle: {l}"
        );
    }
    println!("QA6 10 000 containers, WARNs per cycle: {logged:?}");
}

// ---- repros of the findings (ignored, failing on purpose) ----------------------------------------------------------------

fn three_lines(ts: i64, ns: u32) -> Vec<LogLine> {
    (0..3)
        .map(|n| LogLine {
            ts,
            ns: ns + n,
            stream: 1,
            text: clf(n as usize).trim_end().to_string(),
        })
        .collect()
}

/// F-QA6-1: an engine whose clock runs ahead of the agent's by more than the 5 s lead. The lines it stamps are past the cap,
/// the cursor is held at the cap, and the next poll takes them again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa6_repro_lines_of_an_engine_clock_ahead_are_delivered_again() {
    // E-CONT-7 (F-QA6-1 FIXED, un-ignored, 701.1): the engine's clock is 20 s ahead and says so in its `Date` header,
    // which the repro did not model (the lines were 20 s ahead and the header said "now": that is a stamp from the
    // future, a different case, F-QA6-7)
    let mut rig = Rig::new(vec![web(
        "ahead0000001",
        false,
        three_lines(now_unix_seconds() + 20, 5),
    )]);
    rig.fake.set_clock_skew(20);
    rig.reconcile().await;
    assert_eq!(rig.poll().await, 3, "the first poll");
    assert_eq!(
        rig.poll().await,
        0,
        "the second poll: nothing new, nothing counted"
    );
}

/// F-QA6-2: an engine whose clock is BEHIND the agent's, and a container that has written nothing at its first poll: the
/// next request starts at the agent's second of that poll, the engine compares it with its own stamps and leaves out
/// everything stamped before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa6_repro_an_empty_first_poll_with_a_slow_engine_clock_loses_lines() {
    // E-CONT-7 (F-QA6-2 FIXED, un-ignored, 701.1): the engine's clock is 10 s behind and its `Date` says so
    let mut rig = Rig::new(vec![web("behind000001", false, Vec::new())]);
    rig.fake.set_clock_skew(-10);
    rig.reconcile().await;
    assert_eq!(rig.poll().await, 0, "nothing written yet");
    // written just now, stamped by an engine that is 10 s behind
    rig.fake.set(vec![web(
        "behind000001",
        false,
        three_lines(now_unix_seconds() - 10, 5),
    )]);
    assert_eq!(
        rig.poll().await,
        3,
        "the lines written after the first poll"
    );
}

/// F-QA6-3: a line appended to the log AFTER a line with a later stamp (two streams, two copiers) is dropped as seen by
/// the poll that took the later one as its cursor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "repro of F-QA6-3, ACCEPTED in E-CONT-7 (documented in TESTING.md, VEZHA-208 E-CONT-7): a line appended late with an earlier stamp than the cursor is lost"]
async fn qa6_repro_a_line_appended_late_with_an_earlier_stamp_is_lost() {
    let t = now_unix_seconds() + 1;
    let late = LogLine {
        ts: t,
        ns: 5_000_000,
        stream: 1,
        text: clf(0).trim_end().to_string(),
    };
    let early = LogLine {
        ts: t,
        ns: 1_000_000,
        stream: 2,
        text: clf(1).trim_end().to_string(),
    };
    let mut rig = Rig::new(vec![web("invert000001", false, vec![late.clone()])]);
    rig.reconcile().await;
    assert_eq!(rig.poll().await, 1);
    rig.fake
        .set(vec![web("invert000001", false, vec![late, early])]);
    assert_eq!(rig.poll().await, 1, "the line that came late");
}

/// F-QA6-4: a container renamed with `docker rename` keeps its id but gets a new key (the key of a container without
/// compose labels is its NAME): the new entry starts a window behind and the lines of that window are counted twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "repro of F-QA6-4, ACCEPTED in E-CONT-7 (documented in TESTING.md, VEZHA-208 E-CONT-7): a renamed container's last window is counted twice"]
async fn qa6_repro_a_renamed_container_is_not_replayed() {
    let log = three_lines(now_unix_seconds() - 5, 5);
    let mut rig = Rig::new(vec![web("rename000001", false, log.clone())]);
    rig.reconcile().await;
    assert_eq!(rig.poll().await, 3);
    let mut renamed = web("rename000001", false, log);
    renamed.name = "web-renamed".to_string();
    rig.fake.set(vec![renamed]);
    rig.reconcile().await;
    assert_eq!(rig.poll().await, 0, "the same container, the same lines");
}

/// FIXED in E-CONT-7 (un-ignored, 701.1: only the `#[ignore]` went): the poll asks `since` with the stamp of its cursor.
///
/// F-QA6-0 (HIGH, measured on a real engine): `since` is the WHOLE SECOND of the cursor, so each poll re-reads the lines of
/// that second that precede the cursor before it reaches a new one. When those alone are over the 8 MiB cap (one second
/// of more than about 60 000 lines of 100 bytes) the answer is cut inside lines that are all seen, no new line is ever
/// read again, and the cursor never moves: the container's stream is stalled for good, the lines written AFTER the burst
/// included (real engine: 300 015 lines written, 72 880 delivered, 0 of the 15 that followed). The fix the engine allows
/// is to ask `since` with the cursor's own stamp (`secs.nanos`, exact and inclusive: measured), which this fake honours.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa6_repro_a_second_with_more_than_the_cap_stalls_the_poll_for_good() {
    let t = 1_600_000_000_i64;
    let burst = 90_000usize; // about 14 MB with the stamps and frames: over the cap, all in ONE second
    let mut lines: Vec<LogLine> = (0..burst)
        .map(|n| LogLine {
            ts: t,
            ns: n as u32 * 10_000,
            stream: 1,
            text: clf_of(n % 5000, 120).trim_end().to_string(),
        })
        .collect();
    let mut rig = Rig::new(vec![web("burst0000001", false, lines.clone())]);
    rig.reconcile().await;
    // ask the first poll from the epoch: the lines are in 2020, whatever the clock says
    rig.state
        .containers
        .get_mut("container:web")
        .expect("an entry")
        .cursor
        .since_unix = 0;
    let mut delivered = 0;
    for _ in 0..8 {
        let got = rig.poll().await;
        if got == 0 {
            break;
        }
        delivered += got;
    }
    // the burst is over; one more line is written a few seconds later
    lines.push(LogLine {
        ts: t + 5,
        ns: 0,
        stream: 1,
        text: clf(1).trim_end().to_string(),
    });
    rig.fake.set(vec![web("burst0000001", false, lines)]);
    for _ in 0..4 {
        delivered += rig.poll().await;
    }
    assert_eq!(
        delivered,
        burst as i64 + 1,
        "every line of the burst and the one after it"
    );
}

/// F-QA6-5: a container replaced under the same key (a redeploy: a NEW id) has only lines of its own, none of which the
/// old container's cursor ever counted, yet the entry restarts at the moment of discovery (`since` = now), so the lines the
/// new container wrote between its start and the next reconcile (up to one cycle, 60 s) are never counted. A new KEY
/// starts a window behind for exactly this reason ("so the first cycle has data").
///
/// FIXED in E-CONT-10 (F-QA9-2; un-ignored, 701.1: only the `#[ignore]` and this line went): a re-created container starts at
/// its creation, one window back at the most, like a new key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa6_repro_a_recreated_container_keeps_its_own_first_lines() {
    let mut rig = Rig::new(vec![web(
        "old000000001",
        false,
        three_lines(now_unix_seconds() - 5, 5),
    )]);
    rig.reconcile().await;
    assert_eq!(rig.poll().await, 3);
    // the container is replaced: a new id, three lines of its own life, written 20 s ago
    rig.fake.set(vec![web(
        "new000000002",
        false,
        three_lines(now_unix_seconds() - 20, 9),
    )]);
    rig.reconcile().await;
    assert_eq!(rig.poll().await, 3, "the new container's own lines");
}

/// FIXED in E-CONT-7 (un-ignored, 701.1: only the `#[ignore]` went): every call of the poll has a timeout.
///
/// F-QA6-6: the engine client has no timeout, so an engine (or a proxy, or a log driver) that accepts the connection and
/// never answers holds `reconcile` for ever, and with it the whole collector thread (`block_on`: the `running` flag is
/// never looked at again). The clock is PAUSED: the 10 virtual minutes cost no real time.
#[tokio::test(start_paused = true)]
async fn qa6_repro_an_engine_that_never_answers_stalls_the_collector() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = dir.path().join("docker.sock");
    let listener = UnixListener::bind(&path).expect("bind");
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream); // accepted, never answered, never closed
        }
    });
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut state = StreamWebState::on_socket(snapshots, &path.display().to_string());
    let done = timeout(Duration::from_secs(600), state.reconcile()).await;
    assert!(
        done.is_ok(),
        "reconcile did not return in 10 (virtual) minutes"
    );
}

// ---- a REAL engine ---------------------------------------------------------------------------------------------------------------

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// A line for the report, tab separated: `hex` and the bytes of the line in hex when it is up to 4 096 bytes; else `long`,
/// the hex of its first and last 16 bytes and how many engine stamps are left inside it.
fn digest(line: &str) -> String {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    if line.len() <= 4096 {
        return format!("hex\t{}", hex(line.as_bytes()));
    }
    let stamps = regex::Regex::new(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{9}Z ").expect("a regex");
    let b = line.as_bytes();
    format!(
        "long\t{}\t{}\t{}",
        hex(&b[..16]),
        hex(&b[b.len() - 16..]),
        stamps.find_iter(line).count()
    )
}

/// PROBE (a real engine, `--ignored`): polls container `QA6_ID` on `QA6_SOCK` the way the collector does (the real request,
/// the real answer, the cursor), every `QA6_POLL_MS` (1 000) for `QA6_SECS` (15), and writes what it delivered, one line
/// per delivered line (`poll`, `length`, the line or its digest) and one `#poll` line per poll, to `QA6_OUT`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real engine: QA6_SOCK, QA6_ID, QA6_OUT"]
async fn qa6_real_poll_probe() {
    let (sock, id, out) = (env("QA6_SOCK"), env("QA6_ID"), env("QA6_OUT"));
    let (poll_ms, secs): (u64, u64) = (env_or("QA6_POLL_MS", 1000), env_or("QA6_SECS", 15));
    let first_window: i64 = env_or("QA6_WINDOW", 60);
    let inspect = inspect_container_for(&sock, &id, InspectUse::StreamWeb)
        .await
        .ok();
    let tty = inspect.as_ref().and_then(tty_of_inspect);
    let mut cursor = cursor::Cursor::starting_at(now_unix_seconds() - first_window);
    let mut report = String::new();
    let began = std::time::Instant::now();
    let mut polls = 0;
    while began.elapsed() < Duration::from_secs(secs) {
        polls += 1;
        let started = now_unix_seconds();
        let raw = fetch_logs_since_for(&sock, &id, cursor.request_since(), tty)
            .await
            .expect("the poll");
        let text = log_text_for(&raw, tty);
        let window = cursor::read_window(&text, cursor.at);
        let cap = cursor::cursor_cap(clock::now());
        let (next, fell_back) = cursor.after(&window, started, cap);
        for l in &window.lines {
            report.push_str(&format!("{polls}\t{}\t{}\n", l.len(), digest(l)));
        }
        report.push_str(&format!(
            "#poll {polls} tty={tty:?} raw={} lines={} stamped={} unstamped={} held_back={} fell_back={fell_back} since={} cursor={:?}\n",
            raw.len(),
            window.lines.len(),
            window.stamped,
            window.unstamped,
            window.held_back,
            cursor.request_since(),
            next.at.map(clock::to_rfc3339)
        ));
        cursor = next;
        tokio::time::sleep(Duration::from_millis(poll_ms)).await;
    }
    std::fs::write(out, report).expect("write the report");
}

/// PROBE (a real engine, `--ignored`): the LOG COMMAND (`docker_logs_at`, its one inspect for `Config.Tty`, the front cut at
/// the 8 MiB read cap and its resync, the 3 MiB cap of the answer) on container `QA6_ID`, `QA6_TAIL` (1 000) lines.
/// Prints `QA6L`: bytes, lines, control bytes, the distinct line lengths (the notice excluded), the first and the last
/// line, and how many inspects the command made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real engine: QA6_SOCK, QA6_ID"]
async fn qa6_real_log_command_probe() {
    let (sock, id) = (env("QA6_SOCK"), env("QA6_ID"));
    let tail: u32 = env_or("QA6_TAIL", 1000);
    let before = crate::process::docker::log_command_inspects();
    let text = docker_logs_at(&sock, &id, tail)
        .await
        .expect("the log command");
    let inspects = crate::process::docker::log_command_inspects() - before;
    let control = text
        .bytes()
        .filter(|b| *b < 0x20 && !matches!(*b, b'\n' | b'\r' | b'\t'))
        .count();
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| !l.starts_with("[vezha-agent:"))
        .collect();
    let mut lengths: Vec<usize> = lines.iter().map(|l| l.len()).collect();
    lengths.sort_unstable();
    lengths.dedup();
    let cut = |s: &str| s.chars().take(40).collect::<String>();
    println!(
        "QA6L bytes {} lines {} notice {} control_bytes {control} lengths {lengths:?} first {:?} last {:?} inspects {inspects}",
        text.len(),
        lines.len(),
        text.starts_with("[vezha-agent:"),
        lines.first().map(|l| cut(l)).unwrap_or_default(),
        lines.last().map(|l| cut(l)).unwrap_or_default(),
    );
}

/// PROBE (a real engine, `--ignored`): the whole collector (`reconcile` and `poll_and_snapshot` of the real
/// `StreamWebState`, the real list, inspect and log reads) every `QA6_POLL_MS` (1 000) for `QA6_SECS` (20). Containers whose
/// name contains `QA6_NAME` are printed per cycle (id, `Config.Tty`, the cursor, the count of that poll) and summed at
/// the end: `QA6C SUM name requests` is the number of lines the collector counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real engine: QA6_SOCK, QA6_NAME"]
async fn qa6_real_collector_probe() {
    let (sock, name) = (env("QA6_SOCK"), env("QA6_NAME"));
    let (poll_ms, secs): (u64, u64) = (env_or("QA6_POLL_MS", 1000), env_or("QA6_SECS", 20));
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut state = StreamWebState::on_socket(snapshots.clone(), &sock);
    let mut sums: std::collections::BTreeMap<String, i64> = Default::default();
    let began = std::time::Instant::now();
    let mut cycle = 0;
    while began.elapsed() < Duration::from_secs(secs) {
        cycle += 1;
        state.reconcile().await;
        state.poll_and_snapshot().await;
        let entries = snapshots.lock().unwrap().clone();
        for e in entries.iter().filter(|e| e.container_name.contains(&name)) {
            *sums.entry(e.container_name.clone()).or_default() += e.requests_per_min;
            let held = state.containers.get(&e.container_key);
            println!(
                "QA6C cycle {cycle} {} id {} tty {:?} cursor {:?} count {} (2xx {})",
                e.container_name,
                held.map(|h| h.id.chars().take(12).collect::<String>())
                    .unwrap_or_default(),
                held.and_then(|h| h.tty),
                held.and_then(|h| h.cursor.at).map(clock::to_rfc3339),
                e.requests_per_min,
                e.status_2xx
            );
        }
        tokio::time::sleep(Duration::from_millis(poll_ms)).await;
    }
    for (n, total) in sums {
        println!("QA6C SUM {n} {total}");
    }
}

// ---- the memory of a poll ----------------------------------------------------------------------------------------------------

fn peak_kib() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find(|l| l.starts_with("VmHWM:"));
    let kib = line.and_then(|l| l.split_whitespace().nth(1));
    kib.and_then(|n| n.parse().ok()).unwrap_or(0)
}

const MIB: usize = 1024 * 1024;

/// An engine that GENERATES its answers (nothing is held): the list holds one `nginx` container, its inspect says no TTY
/// and its log is `total` bytes of framed, stamped access-log lines of `line_bytes` bytes of text each, the stamps
/// rising by a microsecond a line.
struct GenEngine {
    dir: tempfile::TempDir,
}

impl GenEngine {
    fn start(total: usize, line_bytes: usize) -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let listener = UnixListener::bind(dir.path().join("docker.sock")).expect("bind");
        // one second for every answer: the stamps of a later answer must not be newer than the cursor of an earlier one
        let secs = now_unix_seconds() - 30;
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(Self::serve(stream, total, line_bytes, secs));
            }
        });
        Self { dir }
    }

    fn socket(&self) -> String {
        self.dir.path().join("docker.sock").display().to_string()
    }

    async fn serve(mut stream: UnixStream, total: usize, line_bytes: usize, secs: i64) {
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
        let small = if path == "/containers/json" {
            Some(
                serde_json::to_vec(&serde_json::json!([{
                    "Id": "gen000000001", "Image": "nginx:alpine", "Names": ["/web"], "Labels": {}
                }]))
                .unwrap(),
            )
        } else if path.ends_with("/json") {
            Some(
                serde_json::to_vec(&serde_json::json!({
                    "Id": "gen000000001", "Config": {"Tty": false, "Cmd": [], "Env": []}, "Mounts": []
                }))
                .unwrap(),
            )
        } else {
            None
        };
        if let Some(body) = small {
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
            return;
        }
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\n\r\n");
        if stream.write_all(head.as_bytes()).await.is_err() {
            return;
        }
        let (mut sent, mut n) = (0usize, 0usize);
        while sent < total {
            let mut chunk = Vec::with_capacity(64 * 1024);
            while chunk.len() < 64 * 1024 && sent + chunk.len() < total {
                let base = clf_of(n, line_bytes.max(clf(n).len()));
                let text = format!("{} {base}", engine_stamp(secs, 1000 + n as u32));
                chunk.extend(frame(1, text.as_bytes()));
                n += 1;
            }
            let chunk = &chunk[..chunk.len().min(total - sent)];
            if stream.write_all(chunk).await.is_err() {
                return;
            }
            sent += chunk.len();
        }
    }
}

/// The child: `reconcile` and two `poll_and_snapshot` of the real `StreamWebState` over a generated log of `QA6_LOG_MIB`
/// (192) MiB of lines of `QA6_LINE_BYTES` (100) bytes. The peak is the child's `VmHWM`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the child of a measurement: run only by it"]
async fn child_qa6_a_poll_of_a_huge_log() {
    let mib: usize = env_or("QA6_LOG_MIB", 192);
    let engine = GenEngine::start(mib * MIB, env_or("QA6_LINE_BYTES", 100));
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut state = StreamWebState::on_socket(snapshots.clone(), &engine.socket());
    state.reconcile().await;
    let before = peak_kib();
    let began = std::time::Instant::now();
    state.poll_and_snapshot().await;
    let first = peak_kib();
    let counted = snapshots
        .lock()
        .unwrap()
        .first()
        .map_or(-1, |e| e.requests_per_min);
    let ms = began.elapsed().as_millis();
    // the second poll reads the same 8 MiB again (the generator ignores `since`): every line is at or before the cursor
    state.poll_and_snapshot().await;
    let second = peak_kib();
    let counted2 = snapshots
        .lock()
        .unwrap()
        .first()
        .map_or(-1, |e| e.requests_per_min);
    println!(
        "QA6POLL {mib} {} {} {} {counted} {counted2} {ms}",
        before / 1024,
        first / 1024,
        second / 1024
    );
}

/// MEASUREMENT (run by hand): the peak memory of the whole poll (`reconcile`, the capped read, the unframe, the text, the
/// lines, the CLF parse) over a 192 MiB log, in a child process.
#[test]
#[ignore = "a QA measurement: run by hand with --ignored --nocapture; QA6_LINE_BYTES 100 / 200 / 255"]
fn qa6_memory_of_the_poll() {
    let exe = std::env::current_exe().expect("this binary");
    let path = module_path!()
        .split_once("::")
        .map(|(_, p)| p)
        .unwrap_or("");
    let output = std::process::Command::new(exe)
        .args([
            "--exact",
            &format!("{path}::child_qa6_a_poll_of_a_huge_log"),
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .output()
        .expect("run the child");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let line = text
        .lines()
        .find_map(|l| l.split_once("QA6POLL ").map(|(_, rest)| rest))
        .unwrap_or_else(|| panic!("the child printed no result: {text}"));
    let f: Vec<&str> = line.split_whitespace().collect();
    println!(
        "QA6 MEM the poll of a {} MiB log: VmHWM before {} MiB, after the first poll {} MiB, after the second {} MiB; counted {} then {}; first poll {} ms",
        f[0], f[1], f[2], f[3], f[4], f[5], f[6]
    );
}
