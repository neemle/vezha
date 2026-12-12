//! QA of VEZHA-208 E-CONT-7 (branch `run8-agent-econt7-qa`, cut from `run8-agent-econt7`): repros of the findings, pins of
//! what the QA measured, and the probes that were run against a REAL engine (Docker 29.10.1, containers `qaec7-*`).
//!
//! The probes are `#[ignore]`d and need a socket: `QAEC7_SOCK` and, per probe, `QAEC7_ID` or `QAEC7_NAME`. They run the
//! real functions of the poll (`fetch_log_piece`, `read_window_capped`, `after_answer`, `CycleRead`, `StreamWebState`).
//!
//! No wall-clock threshold anywhere: a test that needs time runs on a paused clock, or looks at counts.

use super::*;

use crate::process::docker::LOG_CUT_MARKER_PREFIX;
use crate::process::docker::{
    engine_call_timeouts, fetch_log_piece, inspect_container_for, log_reads_refused,
    parse_http_date, tty_of_inspect, InspectUse,
};

const KEY: &str = "container:web";

fn entry_of(id: &str, name: &str) -> ContainerEntry {
    ContainerEntry {
        key: format!("container:{name}"),
        id: id.to_string(),
        server_type: "nginx".to_string(),
        format: LogFormat::Clf,
        display_name: name.to_string(),
        bind_mount: None,
        cursor: cursor::Cursor::starting_at(0),
        tty: Some(false),
        lag_warned: None,
        cap_warned: None,
        oversize_warned: false,
    }
}

/// `count` access-log lines of about 120 bytes, `per_sec` to a second from the second `first`, distinct stamps.
fn timed(first: i64, count: usize, per_sec: usize) -> Vec<LogLine> {
    let step = (1_000_000_000 / per_sec) as u32;
    (0..count)
        .map(|n| LogLine {
            ts: first + (n / per_sec) as i64,
            ns: (n % per_sec) as u32 * step + 7,
            stream: 1,
            text: clf_of(n % 5000, 120).trim_end_matches('\n').to_string(),
        })
        .collect()
}

// ---- the `Date` header: every form a proxy or an engine may send --------------------------------------------------------------

/// What `parse_http_date` reads and what it does not. Since E-CONT-8 the three forms HTTP names are read (the IMF-fixdate,
/// `Sat, 12 Dec 2026 03:05:43 GMT`, the one HTTP/1.1 requires and Go writes; RFC 850; asctime); every other form is
/// "no clock" and the agent's clock stands in (a fallback with the old price). The test pins both halves so that a change
/// of the reader is a decision (E-CONT-7 read the IMF-fixdate only: the other two were in the "not read" half).
#[test]
fn qaec7_the_date_header_forms_that_are_read_and_the_ones_that_are_not() {
    let t = 1_797_044_743_i64; // Sat, 12 Dec 2026 03:05:43 GMT
    assert_eq!(http_date(t), "Sat, 12 Dec 2026 03:05:43 GMT");
    // read
    for (text, want) in [
        ("Sat, 12 Dec 2026 03:05:43 GMT", Some(t)),
        ("  Sat, 12 Dec 2026 03:05:43 GMT  ", Some(t)), // trimmed
        ("Mon, 12 Dec 2026 03:05:43 GMT", Some(t)),     // the weekday is not checked
        ("Sat, 12 Dec 2026 03:05:60 GMT", Some(t + 17)), // a leap second is read as the next minute
        ("Sat, 2 Dec 2026 03:05:43 GMT", Some(t - 10 * 86_400)), // a day without its zero
        // E-CONT-8 (F-QA7-5): the other two forms HTTP names are read too (the decision this test was pinned for)
        ("Saturday, 12-Dec-26 03:05:43 GMT", Some(t)), // RFC 850
        ("Sat Dec 12 03:05:43 2026", Some(t)),         // asctime
    ] {
        assert_eq!(parse_http_date(text), want, "{text:?}");
    }
    // not read: the agent's clock stands in for each of them
    for text in [
        "",
        "yesterday-ish",
        "Sat, 12 Dec 2026 03:05:43 UTC", // a zone name other than GMT
        "Sat, 12 Dec 2026 03:05:43 +0000", // RFC 1123 with a numeric zone (RFC 5322 style)
        "Sat, 12 Dec 2026 03:05:43.250 GMT", // fractional seconds
        "sat, 12 dec 2026 03:05:43 gmt", // lower case
        "Sat,12 Dec 2026 03:05:43 GMT",  // no space after the comma
        "Sat, 12 Dec 2026  03:05:43 GMT", // two spaces
        "Sat, 12 Dec 1999 23:59:59 GMT", // a year before 2000
        "Sat, 12 Dec 3000 00:00:00 GMT", // a year from 3000
        "Sat, 12 Dec 2026 24:00:00 GMT",
        "Sat, 12 Dec 2026 03:05 GMT",
        "Sat, 12 Dec 2026 03:05:43 GMT, Sat, 12 Dec 2026 03:05:43 GMT", // two dates in one header
    ] {
        assert_eq!(parse_http_date(text), None, "{text:?}");
    }
}

/// The reader and the writer agree over the leap-year rules and the whole supported range (2000..2999), a second at a
/// time around the days that break a hand-made calendar.
#[test]
fn qaec7_the_date_reader_agrees_with_the_writer_across_the_calendar() {
    let mut checked = 0;
    // every 997th second of 2000..3000 plus the edges of every leap day and century
    let (from, to) = (946_684_800_i64, 32_503_679_999_i64);
    let mut t = from;
    while t <= to {
        assert_eq!(parse_http_date(&http_date(t)), Some(t), "{}", http_date(t));
        checked += 1;
        t += 997 * 601;
    }
    for day in [
        "2000-02-29",
        "2000-03-01",
        "2100-02-28",
        "2100-03-01",
        "2400-02-29",
        "2400-03-01",
        "2999-12-31",
        "2026-12-12",
    ] {
        let at = crate::clock::parse_rfc3339(&format!("{day}T00:00:00Z")).expect("a date");
        let base = crate::clock::unix_secs(at);
        for t in [base - 1, base, base + 1, base + 86_399] {
            if (from..=to).contains(&t) {
                assert_eq!(parse_http_date(&http_date(t)), Some(t), "{}", http_date(t));
                checked += 1;
            }
        }
    }
    assert!(checked > 10_000);
}

/// A `Date` that is missing from ONE answer of an engine whose clock is ahead (a proxy that adds it to some answers
/// only): that answer's cap is the agent's, and the cursor, which stood at the engine's time, goes BACK to the agent's
/// cap. The next poll repeats the lines of the skew (once; the next answer with a `Date` puts the cursor right again).
/// Pinned as measured: real engines send the header on every answer, so this is a note.
#[test]
fn qaec7_a_missing_date_on_one_answer_moves_the_cursor_back_by_the_skew() {
    let agent_now = crate::clock::now();
    let agent_secs = crate::clock::unix_secs(agent_now);
    let ahead = 30;
    let engine_secs = agent_secs + ahead;
    let stamp = crate::clock::from_unix(engine_secs, 5).expect("an instant");
    let cursor = cursor::Cursor {
        at: Some(stamp),
        since_unix: 0,
    };
    let none = cursor::Window::default();
    let (with_date, _) = cursor.after_answer(
        &none,
        agent_secs,
        cursor::cap_for(Some(engine_secs), agent_now),
        Some(engine_secs),
    );
    assert_eq!(
        with_date.at,
        Some(stamp),
        "with the header the cursor stays"
    );
    let (without, _) =
        cursor.after_answer(&none, agent_secs, cursor::cap_for(None, agent_now), None);
    let back = crate::clock::unix_secs(stamp) - crate::clock::unix_secs(without.at.unwrap());
    assert!(
        back >= ahead - cursor::CURSOR_LEAD_SECS - 1,
        "the cursor moved back by the skew minus the lead: {back} s"
    );
}

// ---- F-QA7-1: one line over the read cap ---------------------------------------------------------------------------------------

/// A log with ONE long line and `after` ordinary lines behind it, as a fake engine can serve it by `since`: the real engine
/// stores a line over 16 KiB in pieces and, with `timestamps=true`, puts the line's stamp in front of EVERY piece (measured
/// on 29.10.1: `qaec7-giant-*`); here the piece is a line of its own with the same stamp, which the cap and the cursor cannot
/// tell apart (all of them are at the cursor's stamp, none after it). The ordinary lines come a second later.
fn giant_line_log(secs: i64, pieces: usize, piece_bytes: usize, after: usize) -> Vec<LogLine> {
    let mut lines: Vec<LogLine> = (0..pieces)
        .map(|_| LogLine {
            ts: secs,
            ns: 123,
            stream: 1,
            text: "a".repeat(piece_bytes),
        })
        .collect();
    lines.extend((0..after).map(|i| LogLine {
        ts: secs + 1,
        ns: 100 + i as u32,
        stream: 1,
        text: clf(i).trim_end().to_string(),
    }));
    lines
}

/// REPRO (F-QA7-1): a log whose line (with the lines the cursor holds before it) is longer than the 8 MiB read cap stops
/// the poll of that container for good. The read of the next piece starts AT the cursor (inclusive: the cursor line comes
/// back), so a line that the cap cuts moves the cursor onto its own stamp and the next read returns the same line again,
/// cut at the same place, with nothing after it: no progress, every cycle re-reads 8 MiB, and the ordinary lines behind it
/// are never read. Before E-CONT-6 the poll skipped such a line with its window. Measured on the real engine (Docker
/// 29.10.1, framed and TTY): one line of 9 MiB, then 15 lines a second apart: 1 truncated line delivered, 0 of the 15,
/// in 27 polls. The suggested fix (step over the cursor's stamp by one nanosecond when a cut answer moved nothing) passes
/// this test on the copy of the QA.
#[tokio::test(flavor = "current_thread")]
async fn qaec7_repro_a_line_over_the_read_cap_stalls_the_poll_for_good() {
    for tty in [false, true] {
        let secs = now_unix_seconds() - 30;
        // 600 pieces of 16 000 bytes with the stamp of one line: 9.6 MB, over the 8 MiB read cap
        let mut rig = Rig::new(vec![cont_lines(
            "giant0000001",
            Inspect::Tty(tty),
            tty,
            giant_line_log(secs, 600, 16_000, 15),
        )]);
        rig.reconcile().await;
        rig.state.containers.get_mut(KEY).unwrap().cursor.since_unix = secs - 1;
        let mut counted = 0;
        for _ in 0..4 {
            counted += rig.poll().await;
        }
        assert_eq!(
            counted, 15,
            "tty {tty}: the 15 ordinary lines after the long line were never read (the poll stands still on it)"
        );
    }
}

// ---- F-QA7-2: an engine that ignores the fraction of `since` ---------------------------------------------------------------

/// An engine that reads `since` as whole seconds (the fraction dropped): the poll must not stall and must not repeat
/// anything, the lines of the cursor's second that come back are dropped by the strict-after rule. (Podman reads the
/// value through a float, which is exact to about 240 ns at this magnitude, and old engines that predate the fraction
/// may drop it: this is that class of engine.)
#[tokio::test(flavor = "current_thread")]
async fn qaec7_an_engine_that_ignores_the_nanoseconds_neither_stalls_nor_repeats() {
    for tty in [false, true] {
        let first = now_unix_seconds() - 100;
        let mut c = cont_lines(
            "trunc0000001",
            Inspect::Tty(tty),
            tty,
            timed(first, 2_400, 200),
        );
        c.name = "web".to_string();
        let mut rig = Rig::new(vec![c]);
        rig.fake.set_since_whole(true);
        rig.reconcile().await;
        rig.state.containers.get_mut(KEY).unwrap().cursor.since_unix = first - 1;
        let mut counted = 0;
        for _ in 0..5 {
            counted += rig.poll().await;
        }
        assert_eq!(counted, 2_400, "tty {tty}: every line once");
        // the requests carry whole seconds of the cursor's stamp, never an earlier second: no re-read of old seconds
        let sinces: Vec<String> = rig
            .fake
            .log_requests()
            .iter()
            .map(|r| query_of(r)["since"].clone())
            .collect();
        assert!(sinces.len() >= 5, "{sinces:?}");
    }
}

/// REPRO (F-QA7-2, only for an engine that drops the fraction): a second with more log than the read cap is re-read from
/// its start by every poll (the engine cannot start inside the second), the cap cuts inside lines that are all seen, and the
/// poll stands still: the F-QA6-0 failure mode, back for such an engine. The exact `since` of E-CONT-7 is what prevents it
/// on an engine that reads the fraction (Docker, measured; Podman to about 240 ns).
#[tokio::test(flavor = "current_thread")]
#[ignore = "repro of F-QA7-2 (QA of E-CONT-7): on an engine that drops the fraction of `since`, a second over the read cap stalls the poll"]
async fn qaec7_repro_a_second_over_the_cap_stalls_an_engine_that_drops_the_fraction() {
    let first = now_unix_seconds() - 100;
    // 100 000 lines of 120 bytes with their stamps are about 16 MB: over the cap, all in ONE second
    let mut c = cont_lines(
        "trunc0000002",
        Inspect::Tty(false),
        false,
        timed(first, 100_000, 100_000),
    );
    c.name = "web".to_string();
    let mut rig = Rig::new(vec![c]);
    rig.fake.set_since_whole(true);
    rig.reconcile().await;
    rig.state.catch_up_budget = Duration::from_secs(3600);
    rig.state.containers.get_mut(KEY).unwrap().cursor.since_unix = first - 1;
    let mut counted = 0;
    for _ in 0..4 {
        counted += rig.poll().await;
    }
    assert_eq!(counted, 100_000, "the poll stood still after {counted}");
}

// ---- F-QA7-3: hung calls add up -------------------------------------------------------------------------------------------------

/// A listener that accepts every connection and never answers one.
fn hung_engine() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = dir.path().join("docker.sock");
    let listener = UnixListener::bind(&path).expect("bind");
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    let socket = path.display().to_string();
    (dir, socket)
}

/// REPRO (F-QA7-3): the reads of a cycle are made one after the other, each with its own 30 s timeout, and nothing bounds
/// them together: N containers whose reads hang (an engine under load, a log driver that blocks) cost the cycle N x 30 s
/// (the reconcile before it: N inspects x 30 s more), during which the PREVIOUS cycle's snapshot stays published as if it
/// were current. The brief of the slice says "a hung log read of one container costs the cycle one timeout": true for one.
/// Virtual time (a paused clock).
#[tokio::test(start_paused = true)]
async fn qaec7_repro_the_timeouts_of_a_cycle_add_up_per_container() {
    let (_dir, socket) = hung_engine();
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut state = StreamWebState::on_socket(snapshots.clone(), &socket);
    for n in 0..10 {
        state.containers.insert(
            format!("container:hung{n}"),
            entry_of(&format!("hung{n:08}"), &format!("hung{n}")),
        );
    }
    let before = engine_call_timeouts();
    let began = tokio::time::Instant::now();
    state.poll_and_snapshot().await;
    let took = began.elapsed();
    let timeouts = engine_call_timeouts() - before;
    println!(
        "QAEC7 hung containers: 10, virtual seconds of one poll: {}, timeouts: {timeouts}",
        took.as_secs()
    );
    assert!(
        took <= Duration::from_secs(60),
        "one cycle over 10 hung containers took {} (virtual) seconds, {timeouts} timeouts",
        took.as_secs()
    );
}

/// What a cycle costs when every container's read hangs. E-CONT-7 pinned ten timeouts of 30 s one after the other (300
/// virtual seconds); since E-CONT-8 (F-QA7-3) the reads of the poll share `POLL_DEADLINE`: the first read ends at its own
/// timeout (30 s, counted as an engine timeout), the second is cut at the deadline (15 s later), the other eight are never
/// started, and nothing is published.
#[tokio::test(start_paused = true)]
async fn qaec7_ten_hung_reads_are_cut_by_the_deadline_of_the_poll() {
    let (_dir, socket) = hung_engine();
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut state = StreamWebState::on_socket(snapshots.clone(), &socket);
    for n in 0..10 {
        state.containers.insert(
            format!("container:hung{n}"),
            entry_of(&format!("hung{n:08}"), &format!("hung{n}")),
        );
    }
    let cuts = log_cycles_cut();
    let began = tokio::time::Instant::now();
    state.poll_and_snapshot().await;
    assert_eq!(
        began.elapsed(),
        POLL_DEADLINE,
        "the poll ends at its deadline"
    );
    assert!(log_cycles_cut() > cuts, "the cut is counted");
    assert!(snapshots.lock().unwrap().is_empty());
}

// ---- reconcile: a failed list keeps the entries ----------------------------------------------------------------------------------

/// A socket file that nobody listens on (an engine that is going down or not yet up, the file still there): every connect is
/// refused.
fn refusing_engine() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = dir.path().join("docker.sock");
    drop(std::os::unix::net::UnixListener::bind(&path).expect("bind")); // the file stays, the listener goes
    let socket = path.display().to_string();
    (dir, socket)
}

/// A list that keeps FAILING (the socket is there and refuses, or answers an error) keeps the entries it had and adds none:
/// the number of entries is bounded by what the state held at the first failure, however many cycles fail, and the first
/// good list brings the state back to the engine's (a removed container is dropped then).
#[tokio::test(flavor = "current_thread")]
async fn qaec7_a_failing_list_keeps_a_bounded_set_and_the_first_good_list_cleans_it() {
    let mut c1 = cont_lines(
        "stale0000001",
        Inspect::Tty(false),
        false,
        timed(now_unix_seconds() - 10, 50, 50),
    );
    c1.name = "web".to_string();
    let mut c2 = cont_lines(
        "stale0000002",
        Inspect::Tty(false),
        false,
        timed(now_unix_seconds() - 10, 50, 50),
    );
    c2.name = "gone".to_string();
    let mut rig = Rig::new(vec![c1.clone(), c2]);
    rig.reconcile().await;
    assert_eq!(rig.state.containers.len(), 2);
    let cursors: Vec<_> = {
        let mut v: Vec<_> = rig
            .state
            .containers
            .iter()
            .map(|(k, e)| (k.clone(), e.cursor))
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    };

    // the engine refuses every connection
    let (_dead, dead_socket) = refusing_engine();
    let live_socket = std::mem::replace(&mut rig.state.socket, dead_socket);
    for _ in 0..300 {
        rig.state.reconcile().await;
    }
    assert_eq!(rig.state.containers.len(), 2, "kept, not grown, not shrunk");
    let mut after: Vec<_> = rig
        .state
        .containers
        .iter()
        .map(|(k, e)| (k.clone(), e.cursor))
        .collect();
    after.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(cursors, after, "the cursors are the ones they were");

    // the engine is back, without the second container: one good list drops it
    rig.fake.set(vec![c1]);
    rig.state.socket = live_socket;
    rig.reconcile().await;
    assert_eq!(rig.state.containers.len(), 1);
    assert!(rig.state.containers.contains_key(KEY));
}

/// REPRO (F-QA7-4): the list of a reconcile treats a socket whose FILE is missing as "no containers" (`list_running_containers_at`
/// answers `Ok(vec![])` when `docker_socket_exists` is false, for hosts without Docker). `dockerd` removes its socket when it
/// stops and creates it when it is up again, so an engine restart (an upgrade, `systemctl restart docker`) is exactly a
/// moment with a missing file: a reconcile that falls in it reads an EMPTY list and drops every entry and its cursor, the
/// opposite of what the E-CONT-7 fix of a failed list is for. Each container then starts again one window behind at its next
/// listing, and the window it replays is counted twice. The fix: a missing socket is a failed list when the state is not empty.
#[tokio::test(flavor = "current_thread")]
async fn qaec7_repro_a_missing_socket_file_does_not_drop_the_entries() {
    let mut c1 = cont_lines(
        "stale0000011",
        Inspect::Tty(false),
        false,
        timed(now_unix_seconds() - 10, 50, 50),
    );
    c1.name = "web".to_string();
    let mut rig = Rig::new(vec![c1]);
    rig.reconcile().await;
    assert_eq!(rig.state.containers.len(), 1);
    std::fs::remove_file(rig.fake.socket()).expect("remove the socket");
    rig.state.reconcile().await;
    assert_eq!(
        rig.state.containers.len(),
        1,
        "the engine is restarting (its socket file is gone for a moment): the entry and its cursor must stay"
    );
}

/// Polls of a container the engine no longer has (the entry is stale because the list failed) are refused (404) and
/// counted by `log_reads_refused`, once per cycle per stale entry, and publish nothing: bounded by the entries, never by
/// the time the list keeps failing.
#[tokio::test(flavor = "current_thread")]
async fn qaec7_the_stale_entry_of_a_removed_container_publishes_nothing_and_is_counted() {
    let mut c = cont_lines(
        "stale0000003",
        Inspect::Tty(false),
        false,
        timed(now_unix_seconds() - 10, 50, 50),
    );
    c.name = "web".to_string();
    let mut rig = Rig::new(vec![c]);
    rig.reconcile().await;
    rig.fake.set(Vec::new()); // the container is removed; the entry stays (the list "keeps failing")
    let before = log_reads_refused();
    for _ in 0..5 {
        rig.state.poll_and_snapshot().await;
        assert!(rig.snapshots.lock().unwrap().is_empty());
    }
    assert_eq!(log_reads_refused() - before, 5);
    assert_eq!(rig.state.containers.len(), 1);
}

// ---- reconcile: a failed inspect --------------------------------------------------------------------------------------------------

/// A container with a bind-mounted log directory keeps the cursor of its DISCOVERY for as long as it is not polled (it
/// never is: the file tailer has it). One failed inspect of a reconcile makes it "no bind mount", and the next poll asks the
/// engine for the log from that old second: here a day old. Quantified: the whole history of the container since its
/// discovery is read in that one cycle (pieces, within the 20 s budget; whatever the budget leaves is a lag, past
/// 15 minutes a jump) and counted as ONE cycle of `requests_per_min`; the container is a bind-mounted one, so its
/// stdout is little (the error log), the cost is the read, not a double count of access lines.
#[tokio::test(flavor = "current_thread")]
async fn qaec7_a_failed_inspect_polls_a_bind_mounted_container_from_its_old_cursor() {
    let day_ago = now_unix_seconds() - 86_400;
    let mut c = cont_lines("bind00000001", Inspect::Drop, false, timed(day_ago, 120, 1));
    c.name = "web".to_string();
    let mut rig = Rig::new(vec![c]);
    // the entry as an earlier reconcile left it: a bind mount, the cursor of the day of its discovery
    let mut entry = entry_of("bind00000001", "web");
    entry.bind_mount = Some(PathBuf::from("/var/log/nginx"));
    entry.cursor = cursor::Cursor::starting_at(day_ago - 60);
    rig.state.containers.insert(KEY.to_string(), entry);
    // the inspect of this reconcile is dropped by the engine: no bind mount
    rig.reconcile().await;
    assert!(
        rig.entry().bind_mount.is_none(),
        "a failed inspect reads as no bind mount"
    );
    assert_eq!(
        rig.entry().cursor.since_unix,
        day_ago - 60,
        "and the cursor is a day old"
    );
    let counted = rig.poll().await;
    assert_eq!(
        counted, 120,
        "the whole day since the discovery in one cycle"
    );
    let since = query_of(&rig.fake.log_requests()[0])["since"].clone();
    assert_eq!(since, (day_ago - 60).to_string());
}

// ---- requests_per_min after a gap -----------------------------------------------------------------------------------------------

/// `requests_per_min` is the number of lines COUNTED in the cycle (documented). After ANY gap in the polling (an engine that
/// did not answer for some cycles, a call that took a timeout, a cycle that ran long) the next cycle counts the whole gap:
/// here five minutes of a steady 10 lines a second (600 a minute) show 3 000 as "requests per minute". The only consumer
/// of `StreamWebEntry` is the live Stream Web panel of the frontend (`requestsPerMin`, the error rate is a ratio and does
/// not change); the `web.*` metrics and alert rules read the file tailer's `WebStatsEntry`, not this. Pinned as measured.
#[tokio::test(flavor = "current_thread")]
async fn qaec7_the_cycle_after_a_gap_counts_the_whole_gap_as_one_minute() {
    let first = now_unix_seconds() - 300;
    let mut c = cont_lines(
        "gap000000001",
        Inspect::Tty(false),
        false,
        timed(first, 3_000, 10),
    );
    c.name = "web".to_string();
    let mut rig = Rig::new(vec![c]);
    rig.reconcile().await;
    rig.state.containers.get_mut(KEY).unwrap().cursor.since_unix = first - 1;
    let counted = rig.poll().await;
    assert_eq!(counted, 3_000);
    assert_eq!(
        rig.snapshots.lock().unwrap()[0].requests_per_min,
        3_000,
        "5 minutes at 600 a minute"
    );
}

// ---- the lag: the edges of its two bounds, the clock it is measured by, the counters --------------------------------------------

fn lagging_entry(since: i64) -> ContainerEntry {
    let mut entry = entry_of("lag000000001", "lag");
    entry.cursor = cursor::Cursor::starting_at(since);
    entry
}

/// The hard bound is EXCLUSIVE: a lag of exactly `MAX_LAG_SECS` stays (counted as behind, no jump), one second more jumps
/// to one window behind the engine's clock. (Plant: `>=`; survived the 24 plants of the slice.)
#[tokio::test(flavor = "current_thread")]
async fn qaec7_the_hard_bound_is_exclusive_and_the_jump_lands_one_window_behind() {
    let s = 1_000_000_i64;
    let mut entry = lagging_entry(s);
    note_lag(&mut entry, Some(s + MAX_LAG_SECS));
    assert_eq!(
        entry.cursor,
        cursor::Cursor::starting_at(s),
        "exactly at the bound: no jump"
    );
    note_lag(&mut entry, Some(s + MAX_LAG_SECS + 1));
    assert_eq!(
        entry.cursor,
        cursor::Cursor::starting_at(s + MAX_LAG_SECS + 1 - CYCLE_SECS as i64),
        "one second past it: one window behind the engine's clock"
    );
}

/// A lag of exactly one window is not a lag (nothing counted, nothing said); one second more is (WARN naming the
/// container, once). (Plant: `<` instead of `<=`.)
#[tokio::test(flavor = "current_thread")]
async fn qaec7_a_lag_of_exactly_one_window_says_nothing_and_one_second_more_says_so() {
    let (_guard, log) = capture_logs();
    let s = 1_000_000_i64;
    let mut entry = lagging_entry(s);
    note_lag(&mut entry, Some(s + CYCLE_SECS as i64));
    assert!(!log.text().contains("one window behind"), "{}", log.text());
    note_lag(&mut entry, Some(s + CYCLE_SECS as i64 + 1));
    assert_eq!(
        log.text().matches("more than one window behind").count(),
        1,
        "{}",
        log.text()
    );
    assert_eq!(
        entry.cursor,
        cursor::Cursor::starting_at(s),
        "no jump below the hard bound"
    );
}

/// The lag of a cycle is measured by the engine's clock at the LAST answer of the cycle (`engine_secs` is replaced by each
/// piece): the engine's clock moves between the pieces of a long cycle. Two pieces are read by hand, the engine's clock
/// jumps 2 000 s between them, and the cycle ends cut: with the clock of the last answer the lag is past the hard bound and
/// the poll jumps; with the clock of the first it would not. (Plant: the clock of the first piece is kept; survived.)
#[tokio::test(flavor = "current_thread")]
async fn qaec7_the_lag_is_measured_by_the_engines_clock_of_the_last_piece() {
    let first = now_unix_seconds() - 100;
    let mut rig = Rig::new(vec![cont_lines(
        "twoclocks001",
        Inspect::Tty(false),
        false,
        timed(first, 160_000, 1000),
    )]);
    rig.reconcile().await;
    rig.state.containers.get_mut(KEY).unwrap().cursor.since_unix = first - 1;
    let (socket, clf_re) = (rig.state.socket.clone(), rig.state.clf_re.clone());
    {
        let entry = rig.state.containers.get_mut(KEY).unwrap();
        let mut read = CycleRead::new(entry);
        read.read_piece(&socket, &clf_re).await;
        assert!(
            read.cut && read.more,
            "the first piece is cut and moved the cursor"
        );
        rig.fake.set_clock_skew(2_000);
        read.read_piece(&socket, &clf_re).await;
        assert!(
            read.cut,
            "the second piece is cut too (160 000 lines are four pieces)"
        );
        read.finish().expect("an entry");
    }
    assert_eq!(
        rig.entry().cursor.at,
        None,
        "the clock of the last answer put the lag past the bound: a jump"
    );
}

/// The counters, EXACT, in a process of their own (the counters are process-wide and the tests of this binary run in
/// parallel, so a delta of one test is not its own): the child walks one container through a lag of one window, one second
/// over it, the hard bound and one second over it, and prints what it counted.
#[tokio::test(flavor = "current_thread")]
#[ignore = "the child of qaec7_the_lag_counters_are_exact: run only by it"]
async fn child_qaec7_the_lag_counters() {
    let s = 1_000_000_i64;
    let mut entry = lagging_entry(s);
    let mut seen = Vec::new();
    for lag in [60, 61, MAX_LAG_SECS, MAX_LAG_SECS + 1] {
        note_lag(&mut entry, Some(s + lag));
        seen.push((log_polls_behind(), log_lag_skips(), log_lag_skipped_secs()));
    }
    println!("QAEC7LAG {seen:?}");
}

#[test]
fn qaec7_the_lag_counters_are_exact() {
    let exe = std::env::current_exe().expect("this binary");
    let path = module_path!()
        .split_once("::")
        .map(|(_, p)| p)
        .unwrap_or("");
    let output = std::process::Command::new(exe)
        .args([
            "--exact",
            &format!("{path}::child_qaec7_the_lag_counters"),
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .output()
        .expect("run the child");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let line = text
        .lines()
        .find_map(|l| l.split_once("QAEC7LAG ").map(|(_, rest)| rest.to_string()))
        .unwrap_or_else(|| panic!("the child printed no result: {text}"));
    // (behind, skips, skipped seconds) after each step: 60 s: nothing; 61: behind; the bound: behind; past it: behind, one
    // skip, and the lag less the window of seconds left out (901 - 60 = 841)
    assert_eq!(
        line,
        format!(
            "[(0, 0, 0), (1, 0, 0), (2, 0, 0), (3, 1, {})]",
            MAX_LAG_SECS + 1 - CYCLE_SECS as i64
        )
    );
}

/// Every kind of call that times out is counted, EXACT, in a process of its own: the list of a reconcile, an inspect, the
/// log command and the log read of the poll, one timeout each, on a paused clock. (Plant: only the log read is counted;
/// the slice's tests asserted `>` on the counter after the poll only.)
#[tokio::test(start_paused = true)]
#[ignore = "the child of qaec7_every_kind_of_call_that_times_out_is_counted: run only by it"]
async fn child_qaec7_timeouts() {
    let (_dir, socket) = hung_engine();
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut state = StreamWebState::on_socket(snapshots, &socket);
    let mut seen = vec![engine_call_timeouts()];
    state.reconcile().await; // the list
    seen.push(engine_call_timeouts());
    let _ = inspect_container_for(&socket, "hung00000001", InspectUse::StreamWeb).await;
    seen.push(engine_call_timeouts());
    let _ = crate::process::docker::docker_logs_at(&socket, "hung00000001", 10).await; // inspect, then the log read
    seen.push(engine_call_timeouts());
    state.containers.insert(
        "container:hung".to_string(),
        entry_of("hung00000001", "hung"),
    );
    state.poll_and_snapshot().await; // the log read of the poll
    seen.push(engine_call_timeouts());
    println!("QAEC7TO {seen:?}");
}

#[test]
fn qaec7_every_kind_of_call_that_times_out_is_counted() {
    let exe = std::env::current_exe().expect("this binary");
    let path = module_path!()
        .split_once("::")
        .map(|(_, p)| p)
        .unwrap_or("");
    let output = std::process::Command::new(exe)
        .args([
            "--exact",
            &format!("{path}::child_qaec7_timeouts"),
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .output()
        .expect("run the child");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let line = text
        .lines()
        .find_map(|l| l.split_once("QAEC7TO ").map(|(_, rest)| rest.to_string()))
        .unwrap_or_else(|| panic!("the child printed no result: {text}"));
    // 0; the list: 1; an inspect: 2; the log command (its own inspect and its log read: two calls): 4; the poll's log read: 5
    assert_eq!(line, "[0, 1, 2, 4, 5]");
}

// ---- the real engine -----------------------------------------------------------------------------------------------------------

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// The sequence number a probe writer put in a line: `GET /p<n> `.
fn seq_of(line: &str) -> Option<u64> {
    let at = line.find("GET /p")? + 6;
    let digits: String = line[at..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

/// PROBE (a real engine, `--ignored`): the poll CYCLE of one container as the collector makes it (the real
/// `fetch_log_piece`, `read_window_capped`, `after_answer`, in pieces while the answer was cut and moved the cursor, the
/// budget `QAEC7_BUDGET_MS`), every `QAEC7_POLL_MS` for `QAEC7_SECS`; it keeps the sequence number of every delivered line
/// (`GET /p<n> `, written by the container) and reports duplicates, gaps, inversions, the pieces per poll and the engine's
/// clock against the host's. Prints `QAEC7P ...`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real engine: QAEC7_SOCK, QAEC7_ID"]
async fn qaec7_real_pieces_probe() {
    let (sock, id) = (env("QAEC7_SOCK"), env("QAEC7_ID"));
    let poll_ms: u64 = env_or("QAEC7_POLL_MS", 1000);
    let secs: u64 = env_or("QAEC7_SECS", 15);
    let window: i64 = env_or("QAEC7_WINDOW", 60);
    let budget = Duration::from_millis(env_or("QAEC7_BUDGET_MS", 20_000));
    let phase: u64 = env_or("QAEC7_PHASE_MS", 0);
    let tty = inspect_container_for(&sock, &id, InspectUse::StreamWeb)
        .await
        .ok()
        .as_ref()
        .and_then(tty_of_inspect);
    let mut cursor = cursor::Cursor::starting_at(now_unix_seconds() - window);
    let (mut delivered, mut unnumbered, mut pieces_max, mut skew_min, mut skew_max) =
        (Vec::<u64>::new(), 0usize, 0usize, i64::MAX, i64::MIN);
    let (mut polls, mut past_cap, mut cuts, mut errors) = (0, 0, 0, 0);
    let stamp_shape =
        regex::Regex::new(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{9}Z ").expect("a regex");
    tokio::time::sleep(Duration::from_millis(phase)).await;
    let began = std::time::Instant::now();
    while began.elapsed() < Duration::from_secs(secs) {
        polls += 1;
        let cycle = tokio::time::Instant::now();
        let mut pieces = 0;
        loop {
            let started = now_unix_seconds();
            let piece = match fetch_log_piece(&sock, &id, cursor.request_since_exact(), tty).await {
                Ok(p) => p,
                Err(e) => {
                    errors += 1;
                    println!("QAEC7P error {e}");
                    break;
                }
            };
            pieces += 1;
            if let Some(es) = piece.engine_secs {
                let skew = es - now_unix_seconds();
                skew_min = skew_min.min(skew);
                skew_max = skew_max.max(skew);
            }
            let cap = cursor::cap_for(piece.engine_secs, clock::now());
            let text = log_text_for(&piece.bytes, tty);
            let w = cursor::read_window_capped(&text, cursor.at, Some(cap));
            past_cap += w.past_cap;
            let (next, _) = cursor.after_answer(&w, started, cap, piece.engine_secs);
            let progressed = next.at != cursor.at;
            cursor = next;
            for l in &w.lines {
                if l.len() > 4096 && !l.starts_with(LOG_CUT_MARKER_PREFIX) {
                    // a long line: its length and the engine stamps (this shape: 9-digit fraction and a Z) left inside it
                    let stamps = stamp_shape.find_iter(l).count();
                    println!(
                        "QAEC7L poll {polls} len {} stamps_inside {stamps} seq {:?}",
                        l.len(),
                        seq_of(l)
                    );
                }
                match seq_of(l) {
                    Some(n) => delivered.push(n),
                    None => unnumbered += 1,
                }
            }
            if piece.cut {
                cuts += 1;
            }
            if !(piece.cut && progressed) || cycle.elapsed() >= budget {
                break;
            }
        }
        pieces_max = pieces_max.max(pieces);
        tokio::time::sleep(Duration::from_millis(poll_ms)).await;
    }
    let total = delivered.len();
    let mut sorted = delivered.clone();
    sorted.sort_unstable();
    let mut dups = 0;
    for w in sorted.windows(2) {
        if w[0] == w[1] {
            dups += 1;
        }
    }
    sorted.dedup();
    let (lo, hi) = (
        sorted.first().copied().unwrap_or(0),
        sorted.last().copied().unwrap_or(0),
    );
    let missing = if sorted.is_empty() {
        0
    } else {
        (hi - lo + 1) as usize - sorted.len()
    };
    let inversions = delivered.windows(2).filter(|w| w[1] < w[0]).count();
    println!(
        "QAEC7P tty {tty:?} polls {polls} delivered {total} unique {} dups {dups} range {lo}..{hi} missing {missing} inversions {inversions} unnumbered {unnumbered} cuts {cuts} pieces_max {pieces_max} past_cap {past_cap} errors {errors} skew_s {skew_min}..{skew_max}",
        sorted.len()
    );
}

/// PROBE (a real engine, `--ignored`): the whole collector (`reconcile` and `poll_and_snapshot` of the real
/// `StreamWebState`) every `QAEC7_POLL_MS` for `QAEC7_SECS`, with the cycle budget `QAEC7_BUDGET_MS` (default the real
/// 20 s). Containers whose name contains `QAEC7_NAME` are printed per cycle (count, the cycle's wall milliseconds, the
/// counters of the lag, the cap, the refusals, the timeouts) and summed. `QAEC7_BACK` (seconds) starts a NEW container that
/// far behind (the real code starts one window, 60 s, behind).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real engine: QAEC7_SOCK, QAEC7_NAME"]
async fn qaec7_real_collector_probe() {
    let (sock, name) = (env("QAEC7_SOCK"), env("QAEC7_NAME"));
    let poll_ms: u64 = env_or("QAEC7_POLL_MS", 1000);
    let secs: u64 = env_or("QAEC7_SECS", 20);
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut state = StreamWebState::on_socket(snapshots.clone(), &sock);
    state.catch_up_budget = Duration::from_millis(env_or("QAEC7_BUDGET_MS", 20_000));
    let back: i64 = env_or("QAEC7_BACK", 0);
    let mut sums: std::collections::BTreeMap<String, i64> = Default::default();
    let mut firsts: std::collections::BTreeMap<String, u64> = Default::default();
    let began = std::time::Instant::now();
    let mut cycle = 0u64;
    while began.elapsed() < Duration::from_secs(secs) {
        cycle += 1;
        let t0 = std::time::Instant::now();
        state.reconcile().await;
        if back > 0 && cycle == 1 {
            for e in state.containers.values_mut() {
                e.cursor = cursor::Cursor::starting_at(now_unix_seconds() - back);
            }
        }
        let t1 = std::time::Instant::now();
        state.poll_and_snapshot().await;
        let t2 = std::time::Instant::now();
        let entries = snapshots.lock().unwrap().clone();
        for e in entries.iter().filter(|e| e.container_name.contains(&name)) {
            *sums.entry(e.container_name.clone()).or_default() += e.requests_per_min;
            if e.requests_per_min > 0 {
                firsts.entry(e.container_name.clone()).or_insert(cycle);
            }
            println!(
                "QAEC7C cycle {cycle} {} count {} 2xx {} reconcile_ms {} poll_ms {} behind {} skips {} skipped_s {} past_cap {} refused {} timeouts {} oversize {} cycles_cut {}",
                e.container_name,
                e.requests_per_min,
                e.status_2xx,
                (t1 - t0).as_millis(),
                (t2 - t1).as_millis(),
                log_polls_behind(),
                log_lag_skips(),
                log_lag_skipped_secs(),
                log_lines_past_cap(),
                log_reads_refused(),
                engine_call_timeouts(),
                log_oversize_steps(),
                log_cycles_cut()
            );
        }
        if entries
            .iter()
            .filter(|e| e.container_name.contains(&name))
            .count()
            == 0
        {
            println!(
                "QAEC7C cycle {cycle} (nothing published) reconcile_ms {} poll_ms {} entries {}",
                (t1 - t0).as_millis(),
                (t2 - t1).as_millis(),
                state.containers.len()
            );
        }
        tokio::time::sleep(Duration::from_millis(poll_ms)).await;
    }
    for (n, total) in sums {
        println!(
            "QAEC7C SUM {n} {total} first_cycle_with_data {:?}",
            firsts.get(&n)
        );
    }
}

// ---- the memory of a cycle of many pieces --------------------------------------------------------------------------------------

fn peak_kib() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find(|l| l.starts_with("VmHWM:"));
    let kib = line.and_then(|l| l.split_whitespace().nth(1));
    kib.and_then(|n| n.parse().ok()).unwrap_or(0)
}

const MIB: usize = 1024 * 1024;

/// An engine that GENERATES its log and, unlike the generator of the E-CONT-6 QA, READS `since` (`secs.nanos`, exact and
/// inclusive): the log is `lines` access-log lines of `line_bytes` bytes in ONE second, line `n` stamped `1000 + n` ns, so
/// the cursor's own stamp says where the next piece starts. Every answer carries a `Date`. Nothing is held in memory.
struct SinceEngine {
    dir: tempfile::TempDir,
    requests: Arc<std::sync::atomic::AtomicUsize>,
}

impl SinceEngine {
    fn start(lines: usize, line_bytes: usize) -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let listener = UnixListener::bind(dir.path().join("docker.sock")).expect("bind");
        let secs = now_unix_seconds() - 30;
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = requests.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(Self::serve(
                    stream,
                    lines,
                    line_bytes,
                    secs,
                    counted.clone(),
                ));
            }
        });
        Self { dir, requests }
    }

    fn socket(&self) -> String {
        self.dir.path().join("docker.sock").display().to_string()
    }

    async fn serve(
        mut stream: UnixStream,
        lines: usize,
        line_bytes: usize,
        secs: i64,
        requests: Arc<std::sync::atomic::AtomicUsize>,
    ) {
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
        let date = format!("Date: {}\r\n", http_date(now_unix_seconds()));
        let small = if path == "/containers/json" {
            Some(
                serde_json::to_vec(&serde_json::json!([{
                    "Id": "gen000000002", "Image": "nginx:alpine", "Names": ["/web"], "Labels": {}
                }]))
                .unwrap(),
            )
        } else if path.ends_with("/json") {
            Some(
                serde_json::to_vec(&serde_json::json!({
                    "Id": "gen000000002", "Config": {"Tty": false, "Cmd": [], "Env": []}, "Mounts": []
                }))
                .unwrap(),
            )
        } else {
            None
        };
        if let Some(body) = small {
            let head = format!(
                "HTTP/1.1 200 OK\r\n{date}Content-Length: {}\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
            return;
        }
        requests.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let start = query_of(&path)
            .get("since")
            .map(|s| parse_since(s))
            .map_or(0, |(s, ns)| {
                if s < secs {
                    0
                } else {
                    (ns as usize).saturating_sub(1000)
                }
            })
            .min(lines);
        let one = |n: usize| {
            let text = format!(
                "{} {}",
                engine_stamp(secs, 1000 + n as u32),
                clf_of(n, line_bytes.max(clf(n).len()))
            );
            frame(1, text.as_bytes())
        };
        let each = one(0).len();
        let total = (lines - start) * each;
        let head = format!("HTTP/1.1 200 OK\r\n{date}Content-Length: {total}\r\n\r\n");
        if stream.write_all(head.as_bytes()).await.is_err() {
            return;
        }
        let mut n = start;
        while n < lines {
            let mut chunk = Vec::with_capacity(64 * 1024);
            while chunk.len() < 64 * 1024 && n < lines {
                chunk.extend(one(n));
                n += 1;
            }
            if stream.write_all(&chunk).await.is_err() {
                return;
            }
        }
    }
}

/// The child: `reconcile` and one `poll_and_snapshot` (the budget `QAEC7_BUDGET_MS`, 3 600 000 by default: the whole log in
/// one cycle) over `QAEC7_LOG_MIB` (192) MiB of lines of `QAEC7_LINE_BYTES` (100) bytes. The peak is the child's `VmHWM`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the child of a measurement: run only by it"]
async fn child_qaec7_a_cycle_over_a_huge_log() {
    let mib: usize = env_or("QAEC7_LOG_MIB", 192);
    let line_bytes: usize = env_or("QAEC7_LINE_BYTES", 100);
    let one = 8 + 31 + line_bytes.max(clf(0).len());
    let engine = SinceEngine::start(mib * MIB / one, line_bytes);
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut state = StreamWebState::on_socket(snapshots.clone(), &engine.socket());
    state.catch_up_budget = Duration::from_millis(env_or("QAEC7_BUDGET_MS", 3_600_000));
    state.reconcile().await;
    let first_secs = now_unix_seconds() - 45;
    state
        .containers
        .get_mut(KEY)
        .expect("an entry")
        .cursor
        .since_unix = first_secs;
    let before = peak_kib();
    let began = std::time::Instant::now();
    state.poll_and_snapshot().await;
    let ms = began.elapsed().as_millis();
    let after = peak_kib();
    let counted = snapshots
        .lock()
        .unwrap()
        .first()
        .map_or(-1, |e| e.requests_per_min);
    println!(
        "QAEC7POLL {mib} {} {} {counted} {ms} {}",
        before / 1024,
        after / 1024,
        engine.requests.load(std::sync::atomic::Ordering::Relaxed)
    );
}

/// MEASUREMENT (run by hand): the peak memory of a whole CYCLE of pieces (every piece parsed and added before the next is
/// read) over a 192 MiB log, in a child process.
#[test]
#[ignore = "a QA measurement: run by hand with --ignored --nocapture; QAEC7_LINE_BYTES 100 / 200 / 255, QAEC7_BUDGET_MS"]
fn qaec7_memory_of_a_cycle_of_pieces() {
    let exe = std::env::current_exe().expect("this binary");
    let path = module_path!()
        .split_once("::")
        .map(|(_, p)| p)
        .unwrap_or("");
    let output = std::process::Command::new(exe)
        .args([
            "--exact",
            &format!("{path}::child_qaec7_a_cycle_over_a_huge_log"),
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .output()
        .expect("run the child");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let line = text
        .lines()
        .find_map(|l| l.split_once("QAEC7POLL ").map(|(_, rest)| rest))
        .unwrap_or_else(|| panic!("the child printed no result: {text}"));
    let f: Vec<&str> = line.split_whitespace().collect();
    println!(
        "QAEC7 MEM the cycle over a {} MiB log: VmHWM before {} MiB, after {} MiB; counted {}; {} ms; {} log requests",
        f[0], f[1], f[2], f[3], f[4], f[5]
    );
}
