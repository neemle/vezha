//! E-CONT-8 (VEZHA-208; tracker item T01): the fixes for the findings of the QA of E-CONT-7, against the fake engine of the
//! E-CONT-5 tests (the real `StreamWebState`, the real inspect, the real log read, the real demux). The fake reads `since`
//! as `secs.nanos` (exact, inclusive), puts the engine's stamp in front of every line, lays a line over 16 KiB out in
//! stamped pieces when asked (the layout measured on Docker 29.10.1), and sends a `Date` header in the form it is told to.
//!
//! * F-QA7-1: a log line that the read cap cuts is stepped over (the poll of the container does not stand still), counted
//!   and warned about once per container;
//! * F-QA7-4: a socket that is not there is a failed list: the entries and the cursors stay;
//! * F-QA7-3: the calls of one poll (and of one reconcile) share a deadline;
//! * F-QA7-5: the three HTTP date forms, and the `Date` of an earlier answer of the cycle when an answer has none.
//!
//! No wall-clock threshold anywhere: what takes time runs on a paused clock (virtual seconds), the rest looks at counts.

use super::*;

use crate::process::docker::{engine_call_timeouts, ENGINE_CALL_TIMEOUT};

const KEY: &str = "container:web";

/// The text of a 120-byte access-log line.
fn fat(n: usize) -> String {
    clf_of(n % 5000, 120).trim_end_matches('\n').to_string()
}

fn web(id: &str, tty: bool, lines: Vec<LogLine>) -> Cont {
    cont_lines(id, Inspect::Tty(tty), tty, lines)
}

/// `count` access-log lines, `per_sec` to a second from the second `first`, distinct stamps.
fn timed(first: i64, count: usize, per_sec: usize) -> Vec<LogLine> {
    let step = (1_000_000_000 / per_sec) as u32;
    (0..count)
        .map(|n| LogLine {
            ts: first + (n / per_sec) as i64,
            ns: (n % per_sec) as u32 * step + 7,
            stream: 1,
            text: fat(n),
        })
        .collect()
}

// ---- F-QA7-1: a line the read cap cuts ----------------------------------------------------------------------------------------

/// One access-log line the cursor has seen (`L0`), a line of `line_bytes` bytes behind it (a base64 blob, a dump: not an
/// access line), and `after` access-log lines a second apart after that. All stamps are before the engine's now.
fn oversize_log(first: i64, line_bytes: usize, after: usize) -> Vec<LogLine> {
    let mut lines = vec![
        LogLine {
            ts: first,
            ns: 11,
            stream: 1,
            text: fat(0),
        },
        LogLine {
            ts: first + 1,
            ns: 22,
            stream: 1,
            text: "a".repeat(line_bytes),
        },
    ];
    lines.extend((0..after).map(|i| LogLine {
        ts: first + 2 + i as i64,
        ns: 5,
        stream: 1,
        text: fat(i + 1),
    }));
    lines
}

/// The acceptance test of F-QA7-1 in the layout of the REAL engine: a line of 9 MiB is stored in pieces of 16 KiB, each
/// with the line's stamp, and the poll that reads from the cursor line gets the cursor line and the first 8 MiB of the long
/// one. Before this fix the cursor stood on the long line's stamp (framed) or before it (TTY), the next read came back cut
/// at the same place, and the 15 lines behind it were never read (measured on Docker 29.10.1: 0 of 15). Framed and TTY: the
/// access line before the long one and the 15 after it are counted once each, in a few polls.
#[tokio::test(flavor = "current_thread")]
async fn a_line_over_the_read_cap_is_stepped_over_and_the_lines_after_it_are_counted() {
    for tty in [false, true] {
        let (_guard, log) = capture_logs();
        let first = now_unix_seconds() - 60;
        let mut rig = Rig::new(vec![web(
            "oversize0001",
            tty,
            oversize_log(first, 9 * 1024 * 1024, 15),
        )]);
        rig.fake.set_piece_long_lines(true);
        rig.reconcile().await;
        rig.state.containers.get_mut(KEY).unwrap().cursor.since_unix = first - 1;
        let steps = log_lines_oversize();
        let mut counted = 0;
        for _ in 0..6 {
            counted += rig.poll().await;
        }
        assert_eq!(
            counted, 16,
            "tty {tty}: the line before the long one and the 15 after it, each once"
        );
        assert!(
            log_lines_oversize() > steps,
            "tty {tty}: the step is counted"
        );
        assert!(rig.entry().oversize_warned);
        assert_eq!(
            log.text().matches("longer than the read cap").count(),
            1,
            "tty {tty}: one warning per container however many steps: {}",
            log.text()
        );
    }
}

/// The cursor steps by ONE nanosecond: the next read starts at the first instant after the stamp, and a stamp at the very
/// end of a second goes to the next second. A cursor with no stamp has nothing to step. (Plant: the cursor is not stepped.)
#[test]
fn the_step_is_one_nanosecond_past_the_stamp() {
    let at = |s: i64, n: u32| crate::clock::from_unix(s, n).expect("an instant");
    let mut c = cursor::Cursor {
        at: Some(at(1_800_000_000, 5)),
        since_unix: 0,
    };
    assert!(c.step_past_stamp());
    assert_eq!(c.at, Some(at(1_800_000_000, 6)));
    c.at = Some(at(1_800_000_000, 0));
    assert!(c.step_past_stamp());
    assert_eq!(c.request_since_exact(), (1_800_000_000, 1));
    c.at = Some(at(1_800_000_000, 999_999_999));
    assert!(c.step_past_stamp());
    assert_eq!(c.at, Some(at(1_800_000_001, 0)));
    let mut none = cursor::Cursor::starting_at(7);
    assert!(!none.step_past_stamp(), "nothing to step over");
    assert_eq!(none, cursor::Cursor::starting_at(7));
}

/// A cut answer that made progress is not stepped over: a log with more than the cap of ordinary lines is read in pieces,
/// every line once, and no step is taken (the step is for an answer that moved nothing). (Plant: the step is taken for
/// every cut answer; the dev's cut-answer tests and this one go red.)
#[tokio::test(flavor = "current_thread")]
async fn a_cut_answer_that_moved_the_cursor_is_not_stepped_over() {
    // 160 000 lines of about 150 bytes with their stamps are over two reads of 8 MiB; 160 s of log, all before now
    let first = now_unix_seconds() - 200;
    let mut rig = Rig::new(vec![web(
        "pieces000001",
        false,
        timed(first, 160_000, 1000),
    )]);
    rig.reconcile().await;
    rig.state.containers.get_mut(KEY).unwrap().cursor.since_unix = first - 1;
    rig.state.catch_up_budget = Duration::from_secs(3600);
    let counted = rig.poll().await;
    assert_eq!(counted, 160_000);
    // (the counter is process-wide and other tests step; the flag is this container's own)
    assert!(
        !rig.entry().oversize_warned,
        "this container was never stepped over"
    );
}

/// A cut answer that moved nothing because the cap of the cursor holds it (every line is stamped far past the engine's
/// clock) is not an oversize line: no step, no count, no warning. (Plant: the step ignores what the cap holds back.)
#[tokio::test(flavor = "current_thread")]
async fn a_cut_answer_held_by_the_cap_of_the_cursor_is_not_an_oversize_line() {
    let (_guard, log) = capture_logs();
    let now = now_unix_seconds();
    // 80 000 lines (about 12 MB with the stamps) written a minute AHEAD of the engine's clock: all past the cap
    let mut rig = Rig::new(vec![web(
        "future000001",
        false,
        timed(now + 60, 80_000, 80_000),
    )]);
    rig.reconcile().await;
    let stamp = crate::clock::from_unix(now - 10, 0).expect("an instant");
    rig.state.containers.get_mut(KEY).unwrap().cursor.at = Some(stamp);
    let past_cap = log_lines_past_cap();
    rig.poll().await;
    assert!(
        log_lines_past_cap() > past_cap,
        "the lines are past the cap"
    );
    assert!(!rig.entry().oversize_warned, "{}", log.text());
    assert_eq!(
        rig.entry().cursor.at,
        Some(stamp),
        "the cursor did not move"
    );
}

// ---- F-QA7-4: a socket that is not there is a failed list ---------------------------------------------------------------------

/// An engine restart: `dockerd` removes its socket file while it is down. A reconcile that falls in that moment keeps the
/// entries and their cursors (it used to read "no containers" and drop them), and the first poll after the engine is back
/// counts only what was written since: nothing of the window is counted twice. (Plant: a missing socket reads as an empty
/// list.)
#[tokio::test(flavor = "current_thread")]
async fn an_engine_restart_with_the_socket_file_gone_loses_no_cursor_and_counts_nothing_twice() {
    let first = now_unix_seconds() - 30;
    let mut rig = Rig::new(vec![web("restart00001", false, timed(first, 40, 20))]);
    rig.reconcile().await;
    rig.state.containers.get_mut(KEY).unwrap().cursor.since_unix = first - 1;
    assert_eq!(rig.poll().await, 40);
    let cursor = rig.entry().cursor;

    // the engine stops: its socket file is gone
    let socket = rig.fake.socket();
    std::fs::remove_file(&socket).expect("remove the socket");
    for _ in 0..3 {
        rig.state.reconcile().await;
    }
    assert_eq!(rig.state.containers.len(), 1, "the entry stays");
    assert_eq!(rig.entry().cursor, cursor, "and so does its cursor");

    // the engine is back (the same engine, a new listener on the same path)
    let listener = UnixListener::bind(&socket).expect("bind again");
    let engine = rig.fake.engine.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(stream, engine.clone()));
        }
    });
    rig.reconcile().await;
    assert_eq!(rig.state.containers.len(), 1);
    assert_eq!(rig.entry().cursor, cursor);
    assert_eq!(rig.poll().await, 0, "the window is not read again");
}

/// A state with nothing in it and no socket stays empty (a host without Docker): the failed list is silent.
#[tokio::test(flavor = "current_thread")]
async fn a_host_without_an_engine_has_an_empty_state_and_no_fuss() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut state = StreamWebState::on_socket(
        snapshots.clone(),
        &dir.path().join("none.sock").display().to_string(),
    );
    for _ in 0..3 {
        state.reconcile().await;
        state.poll_and_snapshot().await;
    }
    assert!(state.containers.is_empty());
    assert!(snapshots.lock().unwrap().is_empty());
}

/// A socket path that is a plain file (a stale file, a wrong mount) is a failed list too: the connect is refused.
#[tokio::test(flavor = "current_thread")]
async fn a_socket_path_that_is_no_socket_keeps_the_entries() {
    let first = now_unix_seconds() - 30;
    let mut rig = Rig::new(vec![web("notsocket001", false, timed(first, 10, 10))]);
    rig.reconcile().await;
    assert_eq!(rig.state.containers.len(), 1);
    let dir = tempfile::tempdir().expect("a temporary directory");
    let file = dir.path().join("docker.sock");
    std::fs::write(&file, b"not a socket").expect("a file");
    rig.state.socket = file.display().to_string();
    rig.state.reconcile().await;
    assert_eq!(rig.state.containers.len(), 1);
}

// ---- F-QA7-3: the calls of a cycle share a deadline -----------------------------------------------------------------------

/// The connections an engine of this file has accepted.
type Accepted = Arc<std::sync::atomic::AtomicUsize>;

/// How many connections `accepted` holds, after the tasks that are ready have run (the accept loop of the engine is a task
/// of the same runtime).
async fn accepted_now(accepted: &Accepted) -> usize {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    accepted.load(std::sync::atomic::Ordering::SeqCst)
}

/// A listener that accepts every connection and never answers one.
fn hung_engine() -> (tempfile::TempDir, String, Accepted) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = dir.path().join("docker.sock");
    let listener = UnixListener::bind(&path).expect("bind");
    let accepted = Accepted::default();
    let count = accepted.clone();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            held.push(stream);
        }
    });
    let socket = path.display().to_string();
    (dir, socket, accepted)
}

/// An engine that answers the LIST at once (`n` nginx containers) and never answers anything else: every inspect hangs.
fn list_then_hang_engine(n: usize) -> (tempfile::TempDir, String, Accepted) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = dir.path().join("docker.sock");
    let listener = UnixListener::bind(&path).expect("bind");
    let accepted = Accepted::default();
    let count = accepted.clone();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut buf = [0u8; 1024];
            let got = stream.read(&mut buf).await.unwrap_or(0);
            if String::from_utf8_lossy(&buf[..got]).starts_with("GET /containers/json ") {
                let list: Vec<_> = (0..n)
                    .map(|i| {
                        serde_json::json!({
                            "Id": format!("listed{i:06}"), "Image": "nginx:alpine",
                            "Names": [format!("/web{i}")], "Labels": {}
                        })
                    })
                    .collect();
                let body = serde_json::to_vec(&list).unwrap();
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            }
            held.push(stream);
        }
    });
    let socket = path.display().to_string();
    (dir, socket, accepted)
}

fn hung_state(socket: &str, n: usize) -> (StreamWebState, SnapshotCache) {
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut state = StreamWebState::on_socket(snapshots.clone(), socket);
    for i in 0..n {
        let name = format!("hung{i}");
        state.containers.insert(
            format!("container:{name}"),
            ContainerEntry {
                key: format!("container:{name}"),
                id: format!("hung{i:08}"),
                server_type: "nginx".to_string(),
                format: LogFormat::Clf,
                display_name: name,
                bind_mount: None,
                cursor: cursor::Cursor::starting_at(0),
                tty: Some(false),
                lag_warned: None,
                cap_warned: None,
                oversize_warned: false,
            },
        );
    }
    (state, snapshots)
}

/// Several containers whose reads never answer cost the poll ONE bound, whatever their number: the first read ends at its
/// own call timeout, the second is cut by the deadline, the others are not started. The cursors are where they were and
/// nothing is published. (Plant: no shared deadline; the dev's per-call timeouts alone give 30 s per container: 4 containers
/// 120 s, 40 containers 1 200 s.)
#[tokio::test(start_paused = true)]
async fn the_reads_of_a_poll_share_one_deadline_however_many_containers_hang() {
    for n in [2usize, 4, 40] {
        let (_dir, socket, accepted) = hung_engine();
        let (mut state, snapshots) = hung_state(&socket, n);
        let began = tokio::time::Instant::now();
        state.poll_and_snapshot().await;
        assert_eq!(
            began.elapsed(),
            POLL_DEADLINE,
            "{n} hung containers: one deadline, not {n} timeouts"
        );
        assert_eq!(
            accepted_now(&accepted).await,
            2,
            "{n}: the first read, and the second that the deadline cut: the other reads were never started"
        );
        assert!(snapshots.lock().unwrap().is_empty());
        assert!(
            state
                .containers
                .values()
                .all(|e| e.cursor == cursor::Cursor::starting_at(0)),
            "{n}: a read that was cut left its cursor alone"
        );
    }
}

/// The deadline belongs to ONE poll: the next poll starts a new one (a cycle that was cut short does not shorten the
/// cycles after it).
#[tokio::test(start_paused = true)]
async fn each_poll_gets_a_deadline_of_its_own() {
    let (_dir, socket, _accepted) = hung_engine();
    let (mut state, _snapshots) = hung_state(&socket, 3);
    for _ in 0..3 {
        let began = tokio::time::Instant::now();
        state.poll_and_snapshot().await;
        assert_eq!(began.elapsed(), POLL_DEADLINE);
    }
}

/// The inspects of one reconcile share a deadline too: the list answers, every inspect hangs, and the reconcile ends at its
/// bound with every listed container in the state (an inspect that was cut reads as a failed one: `tty` unknown, no bind
/// mount). Six hung inspects cost one bound, not six timeouts. (Plant: no deadline in the reconcile: 180 s.)
#[tokio::test(start_paused = true)]
async fn the_inspects_of_a_reconcile_share_one_deadline() {
    let (_dir, socket, accepted) = list_then_hang_engine(6);
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut state = StreamWebState::on_socket(snapshots, &socket);
    let began = tokio::time::Instant::now();
    state.reconcile().await;
    assert_eq!(began.elapsed(), RECONCILE_DEADLINE);
    assert_eq!(state.containers.len(), 6, "every listed container is known");
    assert!(state.containers.values().all(|e| e.tty.is_none()));
    assert_eq!(
        accepted_now(&accepted).await,
        3,
        "the list, the first inspect and the second that the deadline cut: no inspect was started after it"
    );
}

/// A reconcile starts a cycle: the clock of the answers of the cycle before is forgotten, and the list of this one gives
/// its own. (Plant: the clock is not forgotten.)
#[tokio::test(flavor = "current_thread")]
async fn a_reconcile_starts_the_clock_of_its_cycle_afresh() {
    let first = now_unix_seconds() - 30;
    let mut rig = Rig::new(vec![web("clock0000001", false, timed(first, 10, 10))]);
    rig.fake.set_clock_skew(40);
    rig.reconcile().await;
    let engine_now = now_unix_seconds() + 40;
    let read = rig
        .state
        .engine_clock
        .reading(None)
        .expect("the list gave a clock");
    assert!(
        (engine_now - 2..=engine_now + 2).contains(&read),
        "{read} vs {engine_now}"
    );
    // the next list carries no header: the cycle has no clock until a log answer brings one
    rig.fake.set_date(DateMode::Absent);
    rig.reconcile().await;
    assert_eq!(rig.state.engine_clock.reading(None), None);
}

/// The counters, EXACT, in a process of their own (they are process-wide and the tests of this binary run in parallel): a
/// reconcile over a hung list (the call's own timeout: 1 timeout, no cut by the deadline), a poll over four hung
/// containers (the first read's own timeout: 1 more; the deadline cuts the cycle: 1 cut) and a reconcile with hung inspects
/// (the first inspect's own timeout; the deadline cuts the reconcile: 1 more cut). Printed as
/// `[timeouts, cycles cut]` after each step.
#[tokio::test(start_paused = true)]
#[ignore = "the child of econt8_the_timeouts_and_the_cuts_are_counted_exactly: run only by it"]
async fn child_econt8_counters() {
    let mut seen = vec![(engine_call_timeouts(), log_cycles_cut())];
    let (_dir, socket, _accepted) = hung_engine();
    let (mut state, _snapshots) = hung_state(&socket, 4);
    state.reconcile().await; // the list hangs: its own timeout
    seen.push((engine_call_timeouts(), log_cycles_cut()));
    state.poll_and_snapshot().await;
    seen.push((engine_call_timeouts(), log_cycles_cut()));
    let (_dir2, socket2, _accepted2) = list_then_hang_engine(4);
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut state2 = StreamWebState::on_socket(snapshots, &socket2);
    state2.reconcile().await;
    seen.push((engine_call_timeouts(), log_cycles_cut()));
    println!("ECONT8COUNT {seen:?}");
}

#[test]
fn econt8_the_timeouts_and_the_cuts_are_counted_exactly() {
    let exe = std::env::current_exe().expect("this binary");
    let path = module_path!()
        .split_once("::")
        .map(|(_, p)| p)
        .unwrap_or("");
    let output = std::process::Command::new(exe)
        .args([
            "--exact",
            &format!("{path}::child_econt8_counters"),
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
            l.split_once("ECONT8COUNT ")
                .map(|(_, rest)| rest.to_string())
        })
        .unwrap_or_else(|| panic!("the child printed no result: {text}"));
    // start; the hung list: 1 timeout, no cut; the poll: 1 more timeout and 1 cut; the hung inspects: 1 more timeout, 1 cut
    assert_eq!(line, "[(0, 0), (1, 0), (2, 1), (3, 2)]");
}

/// `until`: a call that answers before the deadline is not touched, one that does not is dropped AT the deadline, and a call
/// is not even started when the deadline is behind. (Plant: no pre-check; a deadline that is ignored.)
#[tokio::test(start_paused = true)]
async fn a_call_is_cut_at_its_deadline_and_not_started_after_it() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let past = tokio::time::Instant::now();
    tokio::time::advance(Duration::from_secs(1)).await;
    let started = Arc::new(AtomicBool::new(false));
    let flag = started.clone();
    let late = until(past, async move {
        flag.store(true, Ordering::SeqCst);
        1
    })
    .await;
    assert_eq!(late, None);
    assert!(
        !started.load(Ordering::SeqCst),
        "a call is not started after its deadline"
    );
    let soon = tokio::time::Instant::now() + Duration::from_secs(5);
    assert_eq!(until(soon, async { 7 }).await, Some(7));
    let began = tokio::time::Instant::now();
    assert_eq!(until(soon, std::future::pending::<u8>()).await, None);
    assert_eq!(began.elapsed(), Duration::from_secs(5));
}

#[test]
fn the_deadlines_are_over_one_call_timeout_and_the_catch_up_budget() {
    assert!(POLL_DEADLINE > ENGINE_CALL_TIMEOUT);
    assert!(RECONCILE_DEADLINE > ENGINE_CALL_TIMEOUT);
    assert!(POLL_DEADLINE > CATCH_UP_BUDGET);
}

// ---- F-QA7-5: the clock of the engine ---------------------------------------------------------------------------------------------

/// The engine clock carries the `Date` of an earlier answer forward by the time since, an own `Date` wins, a new cycle starts
/// without one. (Plants: the earlier answer is ignored; it is not carried forward.)
#[tokio::test(start_paused = true)]
async fn the_engine_clock_carries_an_earlier_date_forward_and_forgets_at_a_new_cycle() {
    let clock = EngineClock::default();
    assert_eq!(clock.reading(None), None, "no answer yet: no clock");
    assert_eq!(clock.reading(Some(1_000)), Some(1_000));
    assert_eq!(clock.reading(None), Some(1_000));
    tokio::time::advance(Duration::from_millis(7_500)).await;
    assert_eq!(
        clock.reading(None),
        Some(1_007),
        "7.5 s later the engine says 1007 (whole seconds)"
    );
    assert_eq!(clock.reading(Some(2_000)), Some(2_000), "an own date wins");
    tokio::time::advance(Duration::from_secs(3)).await;
    assert_eq!(clock.reading(None), Some(2_003));
    clock.forget();
    assert_eq!(clock.reading(None), None, "a new cycle starts without one");
}

/// What a poll counts of `lines` that the engine wrote in ITS near past, when its clock is `skew` seconds off the agent's and
/// its `Date` is as `date` says: the lines are `timed(engine_now - 10, 40, 20)`, four polls, a reconcile before them.
async fn counted_at(date: DateMode, skew: i64, tty: bool) -> i64 {
    let first = now_unix_seconds() + skew - 10;
    let mut rig = Rig::new(vec![web("skew00000001", tty, timed(first, 40, 20))]);
    rig.fake.set_clock_skew(skew);
    rig.fake.set_date(date);
    rig.reconcile().await;
    rig.state.containers.get_mut(KEY).unwrap().cursor.since_unix = first - 1;
    let mut counted = 0;
    for _ in 0..4 {
        counted += rig.poll().await;
    }
    counted
}

/// The three HTTP date forms give the same clock: an engine 30 s ahead of the agent, its lines (written 10 s before ITS now)
/// are 20 s ahead of the agent's cap; with the engine's clock every line is counted once. (Plant: the reader takes the
/// IMF-fixdate only: the RFC 850 and asctime rows count the lines again and again, ~180 %.)
#[tokio::test(flavor = "current_thread")]
async fn every_http_date_form_gives_the_engines_clock() {
    for date in [DateMode::Clock, DateMode::Rfc850, DateMode::Asctime] {
        for tty in [false, true] {
            assert_eq!(
                counted_at(date, 30, tty).await,
                40,
                "{date:?}, tty {tty}: every line once"
            );
        }
    }
}

/// A header that is on SOME answers only: the answers that lack it take the clock of an earlier answer of the cycle (the
/// list of the reconcile, or an earlier log read), so the cursor is not put back on the agent's clock. (Plant: the earlier
/// answers are ignored: the QA's 3 500 repeats of 1 900.)
#[tokio::test(flavor = "current_thread")]
async fn an_answer_without_a_date_takes_the_clock_of_an_earlier_answer_of_the_cycle() {
    for date in [
        DateMode::ListOnly,
        DateMode::LogsOnly,
        DateMode::EveryOther,
        DateMode::ListThenGarbage,
    ] {
        assert_eq!(
            counted_at(date, 30, false).await,
            40,
            "{date:?}: every line once"
        );
    }
}

/// The clock of an earlier answer serves the cursor the way the clock of the answer itself does: a far-future line does not
/// move the cursor (it stays below it, and the line itself comes again, counted), so a line written in the lead after the
/// poll is delivered. With the cursor held AT the cap instead (the rule of an unknown clock) the lead line is dropped.
/// (Plant: the cursor update takes the own `Date` of the answer only.)
#[tokio::test(flavor = "current_thread")]
async fn a_far_future_line_leaves_the_cursor_below_it_with_the_clock_of_an_earlier_answer() {
    let now = now_unix_seconds();
    let mut lines = timed(now - 30, 10, 10);
    lines.push(LogLine {
        ts: now + 3600,
        ns: 1,
        stream: 1,
        text: fat(900),
    });
    let mut rig = Rig::new(vec![web("lead00000001", false, lines.clone())]);
    rig.fake.set_date(DateMode::ListOnly);
    rig.reconcile().await;
    rig.state.containers.get_mut(KEY).unwrap().cursor.since_unix = now - 31;
    assert_eq!(rig.poll().await, 11, "ten lines and the far-future one");
    // a line written 3 s ahead of the clock (inside the lead), after the poll
    lines.insert(
        10,
        LogLine {
            ts: now + 3,
            ns: 5,
            stream: 1,
            text: fat(901),
        },
    );
    rig.fake.set(vec![web("lead00000001", false, lines)]);
    assert_eq!(
        rig.poll().await,
        2,
        "the line written in the lead, and the far-future line that comes again"
    );
}

/// The lag of a cycle is measured by the engine's clock even when the LAST answer of the cycle has no `Date`, from an earlier
/// answer: an engine 2 000 s ahead, a cycle that ends cut, the poll more than the hard bound behind by ITS clock, so it
/// jumps. (Plant: the lag takes the own `Date` of the answers only.)
#[tokio::test(flavor = "current_thread")]
async fn the_lag_is_measured_by_the_clock_of_an_earlier_answer_when_the_last_has_none() {
    let first = now_unix_seconds() - 100;
    let mut rig = Rig::new(vec![web(
        "lagclock0001",
        false,
        timed(first, 160_000, 1000),
    )]);
    rig.fake.set_clock_skew(2_000);
    rig.fake.set_date(DateMode::ListOnly);
    rig.reconcile().await;
    rig.state.containers.get_mut(KEY).unwrap().cursor.since_unix = first - 1;
    let (socket, clf_re) = (rig.state.socket.clone(), rig.state.clf_re.clone());
    let engine_clock = rig.state.engine_clock.clone();
    {
        let entry = rig.state.containers.get_mut(KEY).unwrap();
        let mut read = CycleRead::new(entry).with_clock(engine_clock);
        read.read_piece(&socket, &clf_re).await;
        read.read_piece(&socket, &clf_re).await;
        assert!(
            read.cut,
            "the cycle ends cut (160 000 lines are three pieces)"
        );
        read.finish().expect("an entry");
    }
    assert_eq!(
        rig.entry().cursor.at,
        None,
        "by the engine's clock the poll is far behind: it jumped"
    );
}

/// A header that is missing or garbled on EVERY answer leaves the agent's clock as the stand-in, with its old price (an
/// engine 30 s ahead repeats the lines it wrote past the agent's cap): nothing is lost, and the repeats are what the QA of
/// E-CONT-7 measured. Pinned so that a change is a decision.
#[tokio::test(flavor = "current_thread")]
async fn without_any_date_the_agents_clock_stands_in_with_its_old_price() {
    for date in [DateMode::Absent, DateMode::Garbage] {
        let counted = counted_at(date, 30, false).await;
        assert!(counted >= 40, "{date:?}: nothing lost ({counted})");
        assert!(counted > 40, "{date:?}: the old price: repeats ({counted})");
    }
}

/// The skew table of the QA of E-CONT-7 (-3600 s ... +3600 s) with the three date forms: 0 duplicated, 0 missing.
#[tokio::test(flavor = "current_thread")]
async fn the_skew_table_is_exact_in_every_date_form() {
    for skew in [-3600, -300, -60, -10, -4, 0, 4, 6, 10, 30, 60, 300, 3600] {
        for date in [DateMode::Clock, DateMode::Rfc850, DateMode::Asctime] {
            assert_eq!(
                counted_at(date, skew, false).await,
                40,
                "skew {skew} s, {date:?}: 0 duplicated, 0 missing"
            );
        }
    }
}
