//! QA of VEZHA-208 E-CONT-8 (branch `run8-agent-econt8-qa`, cut from `run8-agent-econt8`): the probes that were run against a
//! REAL engine (Docker 29.10.1, containers `qaec8-*`) and the pins of what the QA measured.
//!
//! The probes are `#[ignore]`d and need a socket: `QAEC8_SOCK` and, per probe, `QAEC8_NAME` or `QAEC8_ID`. They run the real
//! functions of the poll (`fetch_log_piece`, `read_window_capped`, `StreamWebState::reconcile` and `poll_and_snapshot`).
//!
//! No wall-clock threshold anywhere: a test that needs time runs on a paused clock, or looks at counts.

use super::*;

use crate::process::docker::{engine_call_timeouts, fetch_log_piece, log_reads_refused};

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn mem_kib(field: &str) -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find(|l| l.starts_with(field))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

/// PROBE (a real engine, `--ignored`): the whole collector (`reconcile` and `poll_and_snapshot` of the real
/// `StreamWebState`) every `QAEC8_POLL_MS` for `QAEC8_SECS`, with the cycle budget `QAEC8_BUDGET_MS` (default the real 20 s).
/// Containers whose name contains `QAEC8_NAME` are printed per cycle (the counts of the four status classes written by the
/// QA's generator: line `n` has status 200, 301, 404, 500 by `n % 4`, so a duplicated or a missing line shows in a class), the
/// counters of this slice and the memory (VmRSS and VmHWM in KiB), and summed at the end. The cursor of every entry is printed
/// too (`entries`, `cursor`). Prints `QAEC8C ...`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real engine: QAEC8_SOCK, QAEC8_NAME"]
async fn qaec8_real_collector_probe() {
    let (sock, name) = (env("QAEC8_SOCK"), env("QAEC8_NAME"));
    let poll_ms: u64 = env_or("QAEC8_POLL_MS", 1000);
    let secs: u64 = env_or("QAEC8_SECS", 20);
    let reconcile_every: u64 = env_or("QAEC8_RECONCILE_EVERY", 1);
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut state = StreamWebState::on_socket(snapshots.clone(), &sock);
    state.catch_up_budget = Duration::from_millis(env_or("QAEC8_BUDGET_MS", 20_000));
    let mut sums: std::collections::BTreeMap<String, [i64; 5]> = Default::default();
    let began = std::time::Instant::now();
    let mut cycle = 0u64;
    while began.elapsed() < Duration::from_secs(secs) {
        cycle += 1;
        let t0 = std::time::Instant::now();
        if (cycle - 1).is_multiple_of(reconcile_every) {
            state.reconcile().await;
        }
        let t1 = std::time::Instant::now();
        state.poll_and_snapshot().await;
        let t2 = std::time::Instant::now();
        let entries = snapshots.lock().unwrap().clone();
        let cursors: Vec<String> = state
            .containers
            .values()
            .filter(|e| e.display_name.contains(&name))
            .map(|e| match e.cursor.at {
                Some(at) => format!(
                    "{}:{}.{:09}",
                    e.display_name,
                    clock::unix_secs(at),
                    clock::subsec_nanos(at)
                ),
                None => format!("{}:none", e.display_name),
            })
            .collect();
        let mine: Vec<_> = entries
            .iter()
            .filter(|e| e.container_name.contains(&name))
            .collect();
        for e in &mine {
            let s = sums.entry(e.container_name.clone()).or_default();
            s[0] += e.requests_per_min;
            s[1] += e.status_2xx;
            s[2] += e.status_3xx;
            s[3] += e.status_4xx;
            s[4] += e.status_5xx;
            println!(
                "QAEC8C cycle {cycle} {} count {} 2xx {} 3xx {} 4xx {} 5xx {} reconcile_ms {} poll_ms {} oversize {} cycles_cut {} past_cap {} refused {} timeouts {} behind {} rss_kib {} hwm_kib {} entries {} cursor {:?}",
                e.container_name,
                e.requests_per_min,
                e.status_2xx,
                e.status_3xx,
                e.status_4xx,
                e.status_5xx,
                (t1 - t0).as_millis(),
                (t2 - t1).as_millis(),
                log_oversize_steps(),
                log_cycles_cut(),
                log_lines_past_cap(),
                log_reads_refused(),
                engine_call_timeouts(),
                log_polls_behind(),
                mem_kib("VmRSS:"),
                mem_kib("VmHWM:"),
                state.containers.len(),
                cursors
            );
        }
        if mine.is_empty() {
            println!(
                "QAEC8C cycle {cycle} (nothing published) reconcile_ms {} poll_ms {} entries {} oversize {} cycles_cut {} timeouts {} cursor {:?}",
                (t1 - t0).as_millis(),
                (t2 - t1).as_millis(),
                state.containers.len(),
                log_oversize_steps(),
                log_cycles_cut(),
                engine_call_timeouts(),
                cursors
            );
        }
        tokio::time::sleep(Duration::from_millis(poll_ms)).await;
    }
    for (n, s) in sums {
        println!(
            "QAEC8C SUM {n} total {} 2xx {} 3xx {} 4xx {} 5xx {}",
            s[0], s[1], s[2], s[3], s[4]
        );
    }
}

/// PROBE (a real engine, `--ignored`): ONE log read as the poll makes it (`fetch_log_piece`, then `read_window_capped` over
/// the unframed text) of container `QAEC8_ID` from `QAEC8_SINCE` (`secs.nanos`, default 0.0), `QAEC8_TTY` (0 or 1). Prints
/// what the read delivered: the bytes, whether it was cut, and for every line of the window its length, its first 48 bytes, the
/// stamp and whether it is the cut marker. Prints `QAEC8W ...`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real engine: QAEC8_SOCK, QAEC8_ID"]
async fn qaec8_real_window_probe() {
    let (sock, id) = (env("QAEC8_SOCK"), env("QAEC8_ID"));
    let tty = env_or::<u8>("QAEC8_TTY", 0) == 1;
    let since = env_or::<String>("QAEC8_SINCE", "0.0".to_string());
    let (s, n) = since.split_once('.').unwrap_or((&since, "0"));
    let since = (s.parse::<i64>().unwrap(), n.parse::<u32>().unwrap());
    let before = mem_kib("VmHWM:");
    let piece = fetch_log_piece(&sock, &id, since, Some(tty))
        .await
        .expect("a log piece");
    println!(
        "QAEC8W piece bytes {} cut {} engine_secs {:?} hwm_before {before} hwm_after {}",
        piece.bytes.len(),
        piece.cut,
        piece.engine_secs,
        mem_kib("VmHWM:")
    );
    let text = log_text_for(&piece.bytes, Some(tty));
    let window = cursor::read_window_capped(&text, None, None);
    println!(
        "QAEC8W window lines {} stamped {} unstamped {} held_back {} newest {:?}",
        window.lines.len(),
        window.stamped,
        window.unstamped,
        window.held_back,
        window
            .newest
            .map(|t| (clock::unix_secs(t), clock::subsec_nanos(t)))
    );
    for (i, l) in window.lines.iter().enumerate() {
        println!(
            "QAEC8W line {i} len {} marker {} head {:?}",
            l.len(),
            l.starts_with(crate::process::docker::LOG_CUT_MARKER_PREFIX),
            &l[..l.len().min(48)]
        );
    }
}

// ---- F-QA8-1: fairness of the shared deadline ----------------------------------------------------------------------------------

/// `n` containers, the ones named in `hung` never answer a log read (a log driver that is stuck for that container only), the
/// others have one access line a second before the engine's now.
fn mixed_engine(n: usize, hung: &[String]) -> Vec<Cont> {
    let now = now_unix_seconds();
    (0..n)
        .map(|i| {
            let id = format!("qaec8c{i:07}");
            let name = format!("web{i}");
            let content = if hung.contains(&id) {
                Content::Hang
            } else {
                Content::Lines {
                    tty: false,
                    lines: Arc::new(vec![LogLine {
                        ts: now - 10,
                        ns: 5,
                        stream: 1,
                        text: clf(i).trim_end().to_string(),
                    }]),
                }
            };
            Cont {
                id,
                name,
                inspect: Inspect::Tty(false),
                content,
            }
        })
        .collect()
}

/// REPRO of F-QA8-1, the ACCEPTANCE test of its fix (VEZHA-208 E-CONT-9, 701.1: the `#[ignore]` is removed, nothing else of the
/// test changed): two containers whose log reads hang, FIRST in the order the poll goes through its containers (it was the
/// order of the map, the same in every cycle while the set does not change), ate the whole deadline (the first 30 s, the second
/// was cut at 45 s) and every healthy container behind them was never read, cycle after cycle: nothing of it was published and its
/// cursor never moved. Before E-CONT-8 they were read (the cycle was 60 s + N x 30 s long, but every container had its turn). Fixed
/// by the order of `visit_order`: the containers that timed out last time go last, the turn goes round.
#[tokio::test(start_paused = true)]
async fn qaec8_repro_healthy_containers_behind_two_hung_ones_are_never_read() {
    let n = 6usize;
    let fake = Fake::start(mixed_engine(n, &[]));
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut state = StreamWebState::on_socket(snapshots.clone(), &fake.socket());
    state.reconcile().await;
    assert_eq!(state.containers.len(), n);
    // the poll goes through the containers in the order of the map: the first two hang
    let order: Vec<String> = state.containers.values().map(|e| e.id.clone()).collect();
    let hung: Vec<String> = order[..2].to_vec();
    fake.set(mixed_engine(n, &hung));
    let mut read = std::collections::BTreeSet::new();
    for cycle in 1..=6 {
        state.reconcile().await;
        let began = tokio::time::Instant::now();
        state.poll_and_snapshot().await;
        let took = began.elapsed();
        let names: Vec<String> = snapshots
            .lock()
            .unwrap()
            .iter()
            .map(|e| e.container_name.clone())
            .collect();
        println!("QAEC8 cycle {cycle}: poll {took:?}, published {names:?}");
        read.extend(names);
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
    assert!(
        read.len() >= n - 2,
        "{} of the {} healthy containers were read in six cycles: {read:?}",
        read.len(),
        n - 2
    );
}

// ---- F-QA7-1 on the fake engine: what the dev's tests do not reach ----------------------------------------------------------------

fn big_line(ts: i64, ns: u32, bytes: usize) -> LogLine {
    LogLine {
        ts,
        ns,
        stream: 1,
        text: "b".repeat(bytes),
    }
}

fn access_line(ts: i64, ns: u32, n: usize) -> LogLine {
    LogLine {
        ts,
        ns,
        stream: 1,
        text: clf(n).trim_end().to_string(),
    }
}

/// A rig on one container laid out like the real engine does (pieces of 16 KiB, every piece with the stamp of the line), whose
/// cursor starts before `first`.
async fn oversize_rig(tty: bool, first: i64, lines: Vec<LogLine>) -> Rig {
    let mut rig = Rig::new(vec![cont_lines(
        "qaec8over0001",
        Inspect::Tty(tty),
        tty,
        lines,
    )]);
    rig.fake.set_piece_long_lines(true);
    rig.reconcile().await;
    rig.state
        .containers
        .get_mut("container:web")
        .unwrap()
        .cursor
        .since_unix = first - 1;
    rig
}

/// Polls until `expected` lines are counted (at most `max` polls); returns what was counted in all and the number of polls.
async fn poll_until(rig: &mut Rig, expected: i64, max: usize) -> (i64, usize) {
    let mut counted = 0;
    for polls in 1..=max {
        counted += rig.poll().await;
        if counted >= expected {
            return (counted, polls);
        }
    }
    (counted, max)
}

/// The step must not skip a REAL line: the line stamped TWO nanoseconds after the oversize line (and the ones after it, in
/// the same second) is delivered, once. Framed and TTY. (Plants: a step of 2 ns; no carry.)
#[tokio::test(flavor = "current_thread")]
async fn qaec8_the_line_two_nanoseconds_after_an_oversize_line_is_counted_once() {
    for tty in [false, true] {
        let first = now_unix_seconds() - 60;
        let lines = vec![
            access_line(first, 11, 0),
            big_line(first + 1, 22, 9 * 1024 * 1024),
            access_line(first + 1, 24, 1), // two nanoseconds after the long line
            access_line(first + 1, 25, 2),
            access_line(first + 2, 5, 3),
        ];
        let mut rig = oversize_rig(tty, first, lines).await;
        let (counted, polls) = poll_until(&mut rig, 4, 8).await;
        assert_eq!(
            counted, 4,
            "tty {tty}: every access line once ({polls} polls)"
        );
        // and nothing more is ever counted from this log
        for _ in 0..3 {
            assert_eq!(rig.poll().await, 0, "tty {tty}: nothing is read twice");
        }
    }
}

/// PIN (F-QA8-5, LOW): the step puts the cursor ONE nanosecond past the stamp, but the cursor is also the filter of what is
/// "seen" (a line stamped at or before it is dropped), so the line stamped EXACTLY one nanosecond after the oversize line
/// is dropped with it (the loss window is two instants, not one). The request itself (`since`) is right: the engine returns
/// the line, the filter drops it. Two lines 1 ns apart cannot happen on Linux: in this QA's measurement (5 000 lines written
/// by a tight shell loop on Docker 29.10.1) the closest two consecutive stamps were 1 197 ns apart, the median 1 718 ns.
/// A fix keeps the cursor at the stamp and sends `since` one nanosecond later.
#[tokio::test(flavor = "current_thread")]
async fn qaec8_pin_the_line_exactly_one_nanosecond_after_the_oversize_line_is_dropped() {
    for tty in [false, true] {
        let first = now_unix_seconds() - 60;
        let lines = vec![
            access_line(first, 11, 0),
            big_line(first + 1, 22, 9 * 1024 * 1024),
            access_line(first + 1, 23, 1), // exactly one nanosecond after the long line
            access_line(first + 2, 5, 2),
        ];
        let mut rig = oversize_rig(tty, first, lines).await;
        let (counted, _) = poll_until(&mut rig, 3, 8).await;
        assert_eq!(
            counted, 2,
            "tty {tty}: the line before and the one a second after; the line at +1 ns is dropped"
        );
    }
}

/// PIN of what E-CONT-8 documents ("a nanosecond tie"): a line that has EXACTLY the stamp of the oversize line is not
/// delivered (the cursor stands on that stamp: everything with a stamp at or before it is "seen"). The engine stamps every
/// line with its own clock, so a tie needs a clock that does not tick every nanosecond (a coarse host clock): not measured
/// on the real engine (Docker 29.10.1 on Linux).
#[tokio::test(flavor = "current_thread")]
async fn qaec8_pin_a_line_with_exactly_the_stamp_of_the_oversize_line_is_not_delivered() {
    let first = now_unix_seconds() - 60;
    let lines = vec![
        access_line(first, 11, 0),
        big_line(first + 1, 22, 9 * 1024 * 1024),
        access_line(first + 1, 22, 1), // the same stamp as the long line
        access_line(first + 2, 5, 2),
    ];
    let mut rig = oversize_rig(false, first, lines).await;
    let (counted, _) = poll_until(&mut rig, 3, 8).await;
    assert_eq!(
        counted, 2,
        "the line before, and the one after the tie; the tied line is not delivered"
    );
}

/// Several long lines in a row, and a long line as the FIRST line of a container's log (the cursor has no stamp yet): every
/// access line is counted once. The number of POLLS (cycles) it takes is printed and bounded: each long line costs one cycle
/// (its head is delivered and the step is taken in the same cycle, the read behind the step is the next cycle's), so n long
/// lines in a row hold the lines behind them for n cycles (60 s each in production): measured 4 polls for three framed, 5
/// for three on a TTY (the cursor line is stepped over first).
#[tokio::test(flavor = "current_thread")]
async fn qaec8_long_lines_in_a_row_and_as_the_first_line_of_the_log() {
    for tty in [false, true] {
        let first = now_unix_seconds() - 60;
        let mut lines = vec![access_line(first, 11, 0)];
        for i in 0..3 {
            lines.push(big_line(first + 1 + i, 22, 9 * 1024 * 1024));
        }
        for i in 0..5 {
            lines.push(access_line(first + 5 + i, 5, 1 + i as usize));
        }
        let mut rig = oversize_rig(tty, first, lines).await;
        let (counted, polls) = poll_until(&mut rig, 6, 12).await;
        println!("QAEC8 three long lines in a row, tty {tty}: counted {counted} in {polls} polls");
        assert_eq!(counted, 6, "tty {tty}");
        assert!(polls <= 5, "tty {tty}: {polls} polls for three long lines");
        for _ in 0..2 {
            assert_eq!(rig.poll().await, 0, "tty {tty}: nothing is read twice");
        }

        // the long line is the first thing the container ever wrote
        let mut lines = vec![big_line(first + 1, 22, 9 * 1024 * 1024)];
        for i in 0..5 {
            lines.push(access_line(first + 2 + i, 5, 1 + i as usize));
        }
        let mut rig = oversize_rig(tty, first, lines).await;
        let (counted, polls) = poll_until(&mut rig, 5, 8).await;
        println!("QAEC8 long line first, tty {tty}: counted {counted} in {polls} polls");
        assert_eq!(counted, 5, "tty {tty}: the long line first");
    }
}

/// The child: three long lines in a row framed, then the same TTY, each in a rig of its own; prints the value of
/// `log_oversize_steps()` after each (the counter is process-wide, so the parent runs this in a process of its own).
#[tokio::test(flavor = "current_thread")]
#[ignore = "the child of qaec8_the_oversize_steps_are_counted_exactly: run only by it"]
async fn child_qaec8_oversize_counts() {
    let mut seen = vec![log_oversize_steps()];
    for tty in [false, true] {
        let first = now_unix_seconds() - 60;
        let mut lines = vec![access_line(first, 11, 0)];
        for i in 0..3 {
            lines.push(big_line(first + 1 + i, 22, 9 * 1024 * 1024));
        }
        lines.push(access_line(first + 5, 5, 1));
        let mut rig = oversize_rig(tty, first, lines).await;
        let (counted, _) = poll_until(&mut rig, 2, 12).await;
        assert_eq!(counted, 2);
        for _ in 0..3 {
            rig.poll().await;
        }
        seen.push(log_oversize_steps());
    }
    println!("QAEC8COUNT {seen:?}");
}

/// The step counter, EXACT (a process of its own): three long lines in a row cost three steps framed; the TTY layout costs
/// four (the cursor line is stepped over first, because a TTY answer is cut back to its last line break; then each long
/// line: the dev's "2 steps" for one long line on a TTY). The counter counts STEPS (it is called "lines": a TTY long line
/// is two steps). (Plant: only the first step of a container is counted.)
#[test]
fn qaec8_the_oversize_steps_are_counted_exactly() {
    let exe = std::env::current_exe().expect("this binary");
    let path = module_path!()
        .split_once("::")
        .map(|(_, p)| p)
        .unwrap_or("");
    let output = std::process::Command::new(exe)
        .args([
            "--exact",
            &format!("{path}::child_qaec8_oversize_counts"),
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .output()
        .expect("run the child");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let line = text
        .lines()
        .find_map(|l| {
            l.split_once("QAEC8COUNT ")
                .map(|(_, rest)| rest.to_string())
        })
        .unwrap_or_else(|| panic!("the child printed no result: {text}"));
    assert_eq!(
        line, "[0, 3, 7]",
        "framed: 3 steps; TTY: 4 more (see the note)"
    );
}

/// The cap holds the answer back for ONE line only (the one long line is itself stamped a minute ahead of the engine's
/// clock): it is not an oversize line yet (the cursor cannot move past what the engine's clock has not reached): no step, no
/// warning, the cursor stays; the line is counted by `past_cap`. (Plant: the step is taken when at most one line is held back.)
#[tokio::test(flavor = "current_thread")]
async fn qaec8_one_long_line_held_by_the_cap_is_not_stepped_over() {
    let now = now_unix_seconds();
    let lines = vec![
        access_line(now - 10, 11, 0),
        big_line(now + 60, 22, 9 * 1024 * 1024),
    ];
    let mut rig = Rig::new(vec![cont_lines(
        "qaec8heldcap1",
        Inspect::Tty(false),
        false,
        lines,
    )]);
    rig.fake.set_piece_long_lines(true);
    rig.reconcile().await;
    let stamp = crate::clock::from_unix(now - 10, 11).expect("an instant");
    rig.state
        .containers
        .get_mut("container:web")
        .unwrap()
        .cursor
        .at = Some(stamp);
    let before = log_lines_past_cap();
    rig.poll().await;
    assert!(
        log_lines_past_cap() > before,
        "the long line is past the cap"
    );
    assert!(
        !rig.entry().oversize_warned,
        "a line the cap holds back is not an oversize line"
    );
    assert_eq!(
        rig.entry().cursor.at,
        Some(stamp),
        "the cursor did not move"
    );
}

// ---- F-QA7-4: every way a list can fail keeps the entries and the cursors --------------------------------------------------------

fn list_entry(i: usize, at: i64) -> ContainerEntry {
    let name = format!("web{i}");
    ContainerEntry {
        key: format!("container:{name}"),
        id: format!("qaec8list{i:05}"),
        server_type: "nginx".to_string(),
        format: LogFormat::Clf,
        display_name: name,
        bind_mount: None,
        cursor: cursor::Cursor {
            at: crate::clock::from_unix(at, 123),
            since_unix: at - 1,
        },
        tty: Some(false),
        lag_warned: None,
        cap_warned: None,
        oversize_warned: false,
    }
}

/// A listener that answers every connection with these bytes (nothing for an EOF) and closes it.
fn answering_engine(answer: Vec<u8>) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = dir.path().join("docker.sock");
    let listener = UnixListener::bind(&path).expect("bind");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let answer = answer.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(&answer).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    let socket = path.display().to_string();
    (dir, socket)
}

/// F-QA7-4, every shape of a failed list the QA could make a socket produce: EOF with no answer, garbage, a half head, a
/// body that stops short, a 500 with a JSON message, a 200 with `null`, a 200 with a JSON cut short, a 200 with an object
/// where a list is. In each the entries and the cursors are exactly what they were, and the poll that follows fails without a
/// panic. (Plant: a failure of one kind reads as an empty list.)
#[tokio::test(flavor = "current_thread")]
async fn qaec8_every_kind_of_failed_list_keeps_the_entries_and_the_cursors() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("eof", Vec::new()),
        ("garbage", b"\x00\x01 not http at all\r\n\r\n".to_vec()),
        ("half head", b"HTTP/1.1 200 OK\r\nContent-Le".to_vec()),
        (
            "short body",
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n[{\"Id\":".to_vec(),
        ),
        (
            "500 with a message",
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 20\r\n\r\n{\"message\":\"boom!\"}"
                .to_vec(),
        ),
        (
            "200 null",
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnull".to_vec(),
        ),
        (
            "200 json cut short",
            b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n[{\"Id\":\"".to_vec(),
        ),
        (
            "200 object",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
        ),
    ];
    for (what, answer) in cases {
        let (_dir, socket) = answering_engine(answer);
        let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
        let mut state = StreamWebState::on_socket(snapshots, &socket);
        let at = now_unix_seconds() - 5;
        for i in 0..3 {
            let e = list_entry(i, at);
            state.containers.insert(e.key.clone(), e);
        }
        let held = |state: &StreamWebState| {
            let mut v: Vec<_> = state
                .containers
                .values()
                .map(|e| (e.key.clone(), e.cursor))
                .collect();
            v.sort_by(|a, b| a.0.cmp(&b.0));
            v
        };
        let before = held(&state);
        for _ in 0..3 {
            state.reconcile().await;
            state.poll_and_snapshot().await;
        }
        assert_eq!(
            held(&state),
            before,
            "{what}: the entries and the cursors are untouched"
        );
    }
}

/// F-QA7-4 when the agent may not connect to the socket (permission denied): the same, the entries stay. Only meaningful for
/// a user that the permission bits bind (root is not bound: the test says so and passes).
#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn qaec8_a_socket_the_agent_may_not_use_keeps_the_entries() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: geteuid has no preconditions
    if unsafe { libc::geteuid() } == 0 {
        println!("QAEC8 skipped: root is not bound by the permission bits of a socket");
        return;
    }
    let first = now_unix_seconds() - 30;
    let mut rig = Rig::new(vec![cont_lines(
        "qaec8perm0001",
        Inspect::Tty(false),
        false,
        vec![access_line(first, 11, 0)],
    )]);
    rig.reconcile().await;
    assert_eq!(rig.state.containers.len(), 1);
    let socket = rig.fake.socket();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    for _ in 0..3 {
        rig.state.reconcile().await;
    }
    assert_eq!(
        rig.state.containers.len(),
        1,
        "a refused connect is a failed list"
    );
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).expect("chmod back");
}

// ---- F-QA7-5: an engine whose clock is far behind the agent's ----------------------------------------------------------------------

/// REPRO of F-QA8-2, the ACCEPTANCE test of its fix (VEZHA-208 E-CONT-9, 701.1: the `#[ignore]` is removed, nothing else of the
/// test changed): a container that is NEW to the collector started its cursor one window behind the AGENT's clock (`now - 60`),
/// which the engine compares with ITS clock. An engine more than a window behind the agent (`-60 s` and further) never returned
/// the lines the container wrote before the first read (the first answer is empty, the cursor then started at the engine's
/// `Date`): the first seconds of every container's log were lost. Measured on the real engine through the QA's rewriting proxy
/// (writer 20 lines/s, polls every 5 s): skew -10 s and up 600 of 600, -60 s 522, -300 s 524, -3600 s 541. The reconcile has the
/// engine's clock (the `Date` of the list) at the moment it creates the entry: it starts the cursor at that clock less one window.
#[tokio::test(flavor = "current_thread")]
async fn qaec8_repro_an_engine_far_behind_loses_the_first_lines_of_a_new_container() {
    let mut counted_by_skew = Vec::new();
    for skew in [0i64, -30, -90, -3600] {
        let engine_now = now_unix_seconds() + skew;
        let lines: Vec<LogLine> = (0..5)
            .map(|i| access_line(engine_now - 8 + i, 7, i as usize))
            .collect();
        let mut rig = Rig::new(vec![cont_lines(
            "qaec8skew0001",
            Inspect::Tty(false),
            false,
            lines,
        )]);
        rig.fake.set_clock_skew(skew);
        rig.reconcile().await; // a new container: its cursor starts as in production, nothing is set by hand
        let mut counted = 0;
        for _ in 0..3 {
            counted += rig.poll().await;
        }
        counted_by_skew.push((skew, counted));
    }
    println!("QAEC8 lines counted by engine skew: {counted_by_skew:?}");
    assert!(
        counted_by_skew.iter().all(|(_, n)| *n == 5),
        "every line counted whatever the skew: {counted_by_skew:?}"
    );
}

// ---- F-QA7-5: the HTTP date reader, the edges of the calendar ---------------------------------------------------------------------

use crate::process::docker::{parse_http_date, parse_http_date_at};

/// The edges of the calendar in all three forms: a leap day, the 32-bit boundary (2038-01-19T03:14:08Z), the first
/// and the last second of a century's year, the end of the range.
#[test]
fn qaec8_the_calendar_edges_read_the_same_in_every_form() {
    let cases: [(&str, &str, &str, i64); 5] = [
        (
            "Tue, 29 Feb 2028 12:00:00 GMT",
            "Tuesday, 29-Feb-28 12:00:00 GMT",
            "Tue Feb 29 12:00:00 2028",
            1_835_438_400,
        ),
        (
            "Tue, 19 Jan 2038 03:14:08 GMT",
            "Tuesday, 19-Jan-38 03:14:08 GMT",
            "Tue Jan 19 03:14:08 2038",
            2_147_483_648,
        ),
        (
            "Sat, 01 Jan 2000 00:00:00 GMT",
            "Saturday, 01-Jan-00 00:00:00 GMT",
            "Sat Jan  1 00:00:00 2000",
            946_684_800,
        ),
        (
            "Sun, 31 Dec 2000 23:59:59 GMT",
            "Sunday, 31-Dec-00 23:59:59 GMT",
            "Sun Dec 31 23:59:59 2000",
            978_307_199,
        ),
        (
            "Thu, 31 Dec 2099 23:59:59 GMT",
            "Thursday, 31-Dec-99 23:59:59 GMT",
            "Thu Dec 31 23:59:59 2099",
            4_102_444_799,
        ),
    ];
    for (imf, rfc850, asc, want) in cases {
        assert_eq!(parse_http_date(imf), Some(want), "{imf}");
        // E-CONT-9, 701.1 (F-QA8-5): the two-digit year is read against a clock; read at the very instant of the date, `99` is
        // 2099 (it was read as 20yy whatever the clock, so `parse_http_date` of 2099 held in 2026: it is 1999 now, no clock)
        assert_eq!(parse_http_date_at(rfc850, want), Some(want), "{rfc850}");
        assert_eq!(parse_http_date(asc), Some(want), "{asc}");
    }
    assert_eq!(
        parse_http_date("Fri, 31 Dec 2999 23:59:59 GMT"),
        Some(32_503_680_000 - 1)
    );
    assert_eq!(parse_http_date("Sat, 01 Jan 3000 00:00:00 GMT"), None);
    assert_eq!(parse_http_date("Fri, 31 Dec 1999 23:59:59 GMT"), None);
}

/// What the reader accepted beyond the RFC, which it no longer does (VEZHA-208 E-CONT-9, 701.1 of F-QA8-5: this was a PIN of
/// the lenient reading, its assertions are turned round and the test keeps its name): a day the month does not have (31 Feb)
/// was the next month's day, a `+` in front of a number was read, and the two-digit year was read as 20yy WHATEVER the year (`77`
/// was 2077, where RFC 9110 says a year that looks more than 50 years ahead is the past one). All three are "no clock" now (an
/// engine that writes IMF-fixdate never produced any of them).
#[test]
fn qaec8_pin_what_the_date_reader_accepts_beyond_the_rfc() {
    assert_eq!(parse_http_date("Sat, 31 Feb 2026 00:00:00 GMT"), None);
    assert_eq!(parse_http_date("Sunday, 06-Nov-+5 08:49:37 GMT"), None);
    assert_eq!(parse_http_date("Sat, 12 Dec +2026 03:05:43 GMT"), None);
    assert_eq!(
        parse_http_date_at("Monday, 01-Jan-77 00:00:00 GMT", 1_797_044_743),
        None,
        "the year 77 is 1977 (RFC 9110) when the current year is 2026: before the range of the reader"
    );
}
