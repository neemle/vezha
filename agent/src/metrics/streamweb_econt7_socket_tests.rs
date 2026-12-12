//! The Stream Web poll reads a window in pieces within its cycle, by the engine's clock, with a timeout on every call and
//! a look at the status (VEZHA-208 E-CONT-7; tracker item T01), against the fake engine of the E-CONT-5 tests: the real
//! `StreamWebState` (`reconcile`, `poll_and_snapshot`), the real inspect, the real log read, the real demux. The fake
//! reads `since` as `secs.nanos` (exact, inclusive) like the real engine, and every answer carries a `Date` header with
//! the engine's own clock (`Fake::set_clock_skew`, `Fake::set_date`).
//!
//! * a poll that is behind goes on in the same cycle while its budget lasts, and when the budget is spent the lag is
//!   counted and warned about once; past the hard bound the poll jumps ahead and says so;
//! * the cap and the starting second are the engine's clock: a skew in either direction costs nothing; without a usable
//!   `Date` the agent's clock decides, as before;
//! * what the cap costs is counted;
//! * a status other than 200 is never log text; a call that never gets an answer is dropped after its timeout.
//!
//! There is no wall-clock threshold: a budget of ZERO or of an hour (a number the cycle cannot reach), a paused clock for
//! the engine that never answers, one real-clock test with a shortened timeout whose assertions are about WHICH
//! containers were counted, never about how long anything took.

use super::*;

use crate::process::docker::{
    engine_call_timeouts, log_reads_refused, parse_http_date, set_call_timeout_for_test,
};

/// A container named `name` (its key is `container:{name}`).
fn named(id: &str, name: &str, tty: bool, lines: Vec<LogLine>) -> Cont {
    let mut c = cont_lines(id, Inspect::Tty(tty), tty, lines);
    c.name = name.to_string();
    c
}

/// The text of a 120-byte access-log line, WITH its padding (`clf_of` pads before the break, and a trim would cut it).
fn fat(n: usize) -> String {
    clf_of(n % 5000, 120).trim_end_matches('\n').to_string()
}

fn web(id: &str, tty: bool, lines: Vec<LogLine>) -> Cont {
    named(id, "web", tty, lines)
}

/// `count` 2xx lines of 120 bytes, `per_sec` to a second from the second `first`, distinct stamps.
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

fn three(ts: i64, ns: u32) -> Vec<LogLine> {
    (0..3)
        .map(|n| LogLine {
            ts,
            ns: ns + n,
            stream: 1,
            text: clf(n as usize).trim_end().to_string(),
        })
        .collect()
}

/// The `since` text of every log request the fake has seen.
fn since_texts(fake: &Fake) -> Vec<String> {
    fake.log_requests()
        .iter()
        .map(|r| query_of(r)["since"].clone())
        .collect()
}

impl Rig {
    /// One poll of every container; the entries it published, by container name.
    async fn poll_all(&mut self) -> Vec<(String, i64)> {
        timeout(Duration::from_secs(120), self.state.poll_and_snapshot())
            .await
            .expect("a poll");
        let mut out: Vec<(String, i64)> = self
            .snapshots
            .lock()
            .unwrap()
            .iter()
            .map(|s| (s.container_name.clone(), s.status_2xx))
            .collect();
        out.sort();
        out
    }

    /// Start the first poll at `secs` (the log of the test is behind the clock).
    fn start_at(&mut self, key: &str, secs: i64) {
        self.state
            .containers
            .get_mut(key)
            .expect("an entry")
            .cursor
            .since_unix = secs;
    }
}

// ---- F-QA6-9: a window over the cap, read in pieces within the cycle ------------------------------------------------------

/// With the budget of the cycle (an hour: more than a test can spend) the first poll reads every piece of a 25 MB window
/// (four reads of 8 MiB) and delivers it whole: not 8 MiB per cycle with a queue behind. `requests_per_min` is the number
/// of lines of the cycle, not a figure that saturates at what one read holds. (Plant: one piece per cycle.)
#[tokio::test]
async fn a_poll_with_budget_catches_up_within_one_cycle() {
    let (_guard, log) = capture_logs();
    let first = now_unix_seconds() - 300;
    let mut rig = Rig::new(vec![web(
        "catchup00001",
        false,
        timed(first, 160_000, 1000),
    )]);
    rig.state.catch_up_budget = Duration::from_secs(3600);
    rig.reconcile().await;
    rig.start_at(KEY, first - 1);
    assert_eq!(rig.poll().await, 160_000, "every line in the first cycle");
    assert_eq!(
        rig.snapshots.lock().unwrap()[0].requests_per_min,
        160_000,
        "the figure is the lines of the cycle, not what one read holds"
    );
    assert!(
        rig.fake.log_requests().len() >= 4,
        "the window is more than three reads: {}",
        rig.fake.log_requests().len()
    );
    assert_eq!(rig.poll().await, 0, "and the next cycle has nothing left");
    assert!(
        !log.text().contains("behind"),
        "a poll that caught up says nothing about a lag:\n{}",
        log.text()
    );
}

const KEY: &str = "container:web";

/// With no budget left (zero) a cycle reads each container once; the rest of the window is read from the cursor in the
/// next cycles, every line once, and the lag is counted every cycle and warned about ONCE naming the container (the
/// warning is rate-limited). (Plants: the budget is ignored and the cycle never stops reading; the warning is not rate
/// limited; the lag is not noted.)
#[tokio::test]
async fn a_poll_without_budget_goes_on_next_cycle_and_says_so_once() {
    let (_guard, log) = capture_logs();
    let first = now_unix_seconds() - 300;
    let mut rig = Rig::new(vec![web(
        "nobudget0001",
        false,
        timed(first, 160_000, 1000),
    )]);
    rig.state.catch_up_budget = Duration::ZERO;
    rig.reconcile().await;
    rig.start_at(KEY, first - 1);
    let behind = log_polls_behind();
    let (mut delivered, mut polls) = (0, 0);
    loop {
        let got = rig.poll().await;
        polls += 1;
        delivered += got;
        assert!(polls <= 10, "it must converge");
        if got == 0 {
            break;
        }
    }
    assert_eq!(delivered, 160_000, "every line once over the cycles");
    assert_eq!(
        rig.fake.log_requests().len(),
        polls,
        "one read per cycle: the budget was zero"
    );
    // pieces 1 to 3 end behind (the last piece is not cut and the empty cycle after it reads nothing)
    assert!(
        log_polls_behind() >= behind + 3,
        "the lag is counted every cycle"
    );
    let text = log.text();
    assert_eq!(
        text.matches("is more than one window behind").count(),
        1,
        "one warning in three cycles:\n{text}"
    );
    assert!(text.contains("web"), "it names the container:\n{text}");
}

/// The lag is measured by the ENGINE's clock: an engine whose clock is 10 minutes ahead stamps its lines in what is, for
/// the agent, the future; the poll that is 250 s behind THAT clock says so, and does not read the agent's clock (by which
/// it would be ahead of time, not behind). (Plant: the lag by the agent's clock only.)
#[tokio::test]
async fn the_lag_is_measured_by_the_engines_clock() {
    let (_guard, log) = capture_logs();
    let first = now_unix_seconds() + 600 - 300;
    let mut rig = Rig::new(vec![web(
        "lagskew00001",
        false,
        timed(first, 160_000, 1000),
    )]);
    rig.fake.set_clock_skew(600);
    rig.state.catch_up_budget = Duration::ZERO;
    rig.reconcile().await;
    rig.start_at(KEY, first - 1);
    assert!(rig.poll().await > 0);
    let text = log.text();
    assert_eq!(
        text.matches("is more than one window behind").count(),
        1,
        "{text}"
    );
}

/// A container that was already behind a bound of a quarter of an hour at the end of a cycle is moved to one window
/// behind the engine's clock: the lines in between are NOT counted, and it is counted and warned about each time.
/// (Plants: no skip; the skip is not counted.)
#[tokio::test]
async fn past_the_hard_bound_the_poll_jumps_ahead_and_says_so() {
    let (_guard, log) = capture_logs();
    let first = now_unix_seconds() - 2000;
    let mut rig = Rig::new(vec![web(
        "hardbound001",
        false,
        timed(first, 160_000, 1000),
    )]);
    rig.state.catch_up_budget = Duration::ZERO;
    rig.reconcile().await;
    rig.start_at(KEY, first - 1);
    let (skips, skipped) = (log_lag_skips(), log_lag_skipped_secs());
    let before = now_unix_seconds();
    let got = rig.poll().await;
    assert!(
        got > 0 && got < 160_000,
        "one piece was read and counted: {got}"
    );
    assert!(log_lag_skips() > skips);
    assert!(
        log_lag_skipped_secs() >= skipped + 900,
        "the seconds left out are counted"
    );
    let entry = rig.entry();
    assert_eq!(entry.cursor.at, None, "a fresh start");
    assert!(
        entry.cursor.since_unix >= before - 61,
        "one window behind the engine's clock: {} for {before}",
        entry.cursor.since_unix
    );
    let text = log.text();
    assert_eq!(text.matches("fell more than").count(), 1, "{text}");
    assert!(text.contains("web"), "{text}");
    // the next cycle asks from there: the old lines are not read
    assert_eq!(rig.poll().await, 0);
    let asked = since_texts(&rig.fake);
    assert!(
        parse_since(&asked[1]).0 >= before - 61,
        "the next request starts at the jump: {asked:?}"
    );
}

/// The passes go round the containers: with no budget every container still gets its first read, so a container that
/// writes a great deal cannot keep the others from theirs. (Plant: a container is read until it is caught up.)
#[tokio::test]
async fn every_container_is_read_once_whatever_the_budget() {
    let first = now_unix_seconds() - 300;
    let mut rig = Rig::new(vec![
        named("fairbig00001", "web-a", false, timed(first, 160_000, 1000)),
        named("fairsmall001", "web-b", false, timed(first, 10, 1000)),
    ]);
    rig.state.catch_up_budget = Duration::ZERO;
    rig.reconcile().await;
    rig.start_at("container:web-a", first - 1);
    rig.start_at("container:web-b", first - 1);
    let got = rig.poll_all().await;
    assert_eq!(
        got.iter().find(|(n, _)| n == "web-b").map(|(_, c)| *c),
        Some(10),
        "the small one was read whole: {got:?}"
    );
    let reads = rig.fake.log_reads();
    assert_eq!(reads.len(), 2, "one read each: {reads:?}");
    assert!(
        reads.contains(&"fairbig00001".to_string()) && reads.contains(&"fairsmall001".to_string())
    );
}

/// A cut answer that moves nothing (here: the same 9 MiB of seen lines, over the cap, every time) is not read again in
/// the cycle: the first read moved the cursor, the second found nothing new, and the cycle goes on. (Plant: `more` is
/// "was cut" alone: the cycle reads until its budget of an hour is spent, which is the test's 120 s bound.)
#[tokio::test]
async fn a_cut_answer_that_moves_nothing_is_not_read_again_in_the_cycle() {
    let t = now_unix_seconds() + 1;
    let answer: Vec<u8> = (0..60_000usize)
        .flat_map(|n| {
            let line = format!("{} {}\n", engine_stamp(t, n as u32 * 1000), fat(n));
            frame(1, line.as_bytes())
        })
        .collect();
    assert!(answer.len() > LOG_READ_MAX, "the answer is over the cap");
    let fake = Fake::start(vec![Cont {
        id: "stuckcut0001".into(),
        name: "web".into(),
        inspect: Inspect::Tty(false),
        content: Content::Answers(Arc::new(Mutex::new(vec![answer]))),
    }]);
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut rig = Rig {
        state: StreamWebState::on_socket(snapshots.clone(), &fake.socket()),
        snapshots,
        fake,
    };
    rig.state.catch_up_budget = Duration::from_secs(3600);
    rig.reconcile().await;
    rig.start_at(KEY, 0);
    let got = rig.poll().await;
    assert!(got > 0, "the first read delivered lines: {got}");
    assert_eq!(
        rig.fake.log_requests().len(),
        2,
        "the second read found nothing new and the cycle moved on"
    );
}

// ---- F-QA6-0: since with the stamp ---------------------------------------------------------------------------------------

/// The second request carries the stamp of the cursor as `secs.nanos` with nine digits. (Plant: the whole second.)
#[tokio::test]
async fn the_next_request_carries_the_stamp_of_the_cursor() {
    let t = now_unix_seconds() + 1;
    let mut rig = Rig::new(vec![web("sincestamp01", false, three(t, 100))]);
    rig.reconcile().await;
    assert_eq!(rig.poll().await, 3);
    assert_eq!(rig.poll().await, 0);
    let asked = since_texts(&rig.fake);
    assert!(
        !asked[0].contains('.'),
        "no cursor: the starting second: {asked:?}"
    );
    assert_eq!(asked[1], format!("{t}.000000102"), "{asked:?}");
}

// ---- F-QA6-1 / -2 / -7: the engine's clock --------------------------------------------------------------------------------

/// An engine whose clock is 30 s ahead says so in its `Date`; its lines are not "from the future" and nothing repeats,
/// poll after poll. (Plant: the cap from the agent's clock only.)
#[tokio::test]
async fn an_engine_clock_ahead_repeats_nothing() {
    let mut rig = Rig::new(vec![web(
        "aheadthirty1",
        false,
        three(now_unix_seconds() + 30, 5),
    )]);
    rig.fake.set_clock_skew(30);
    rig.reconcile().await;
    assert_eq!(rig.poll().await, 3);
    for _ in 0..3 {
        assert_eq!(rig.poll().await, 0);
    }
}

/// An engine whose clock is behind, with lines written before the first poll finds them and the lines of its later
/// seconds too.
#[tokio::test]
async fn an_engine_clock_behind_loses_nothing() {
    let behind = now_unix_seconds() - 120;
    let mut rig = Rig::new(vec![web("behindtwo001", false, Vec::new())]);
    rig.fake.set_clock_skew(-120);
    rig.reconcile().await;
    assert_eq!(rig.poll().await, 0, "nothing written yet");
    rig.fake
        .set(vec![web("behindtwo001", false, three(behind, 5))]);
    assert_eq!(
        rig.poll().await,
        3,
        "the lines written after the empty first poll"
    );
    assert_eq!(rig.poll().await, 0);
}

/// Without a usable `Date` (missing, or not an HTTP date) the cap is the agent's clock plus the lead, as before E-CONT-7:
/// an engine far ahead repeats the lines past it (the documented price of the fallback). The poll goes on and counts.
#[tokio::test]
async fn without_a_usable_date_the_agents_clock_is_the_cap_as_before() {
    for mode in [DateMode::Absent, DateMode::Garbage] {
        let mut rig = Rig::new(vec![web(
            "nodate000001",
            false,
            three(now_unix_seconds() + 30, 5),
        )]);
        rig.fake.set_date(mode);
        rig.fake.set_clock_skew(30);
        rig.reconcile().await;
        assert_eq!(rig.poll().await, 3, "{mode:?}");
        assert_eq!(
            rig.poll().await,
            3,
            "{mode:?}: the cursor is held at the agent's clock plus the lead and the lines come again"
        );
    }
}

/// A stamp far ahead of the engine's own clock (a clock stepped back, a bad stamp) does not take the lines written after
/// the previous poll with it (F-QA6-7: the cursor held AT the cap dropped them): they are delivered once. The far-future
/// line itself comes again with every poll, and it is COUNTED and warned about once per interval. (Plants: the cursor is
/// held at the cap again; the repeats are not counted.)
#[tokio::test]
async fn a_far_future_stamp_repeats_only_itself_and_is_counted() {
    let (_guard, log) = capture_logs();
    let now = now_unix_seconds();
    let before = LogLine {
        ts: now - 5,
        ns: 1,
        stream: 1,
        text: clf(0).trim_end().to_string(),
    };
    let bad = LogLine {
        ts: now + 10_000_000,
        ns: 1,
        stream: 1,
        text: clf(1).trim_end().to_string(),
    };
    let mut log0 = vec![before, bad];
    let mut rig = Rig::new(vec![web("capdrop00001", false, log0.clone())]);
    rig.reconcile().await;
    assert_eq!(rig.poll().await, 2, "both are new");
    // written after that poll, stamped under the cap (the engine's clock plus 5 s): the old hold at the cap lost them
    for (n, text) in [(2, 2), (3, 3)] {
        log0.push(LogLine {
            ts: now + 4,
            ns: n,
            stream: 1,
            text: clf(text).trim_end().to_string(),
        });
    }
    rig.fake.set(vec![web("capdrop00001", false, log0)]);
    let past = log_lines_past_cap();
    // the two lines written after the poll are delivered, and the bad line comes again
    assert_eq!(
        rig.poll().await,
        3,
        "the two new lines and the bad one again"
    );
    assert!(log_lines_past_cap() > past);
    let text = log.text();
    assert_eq!(text.matches("stamped more than").count(), 1, "{text}");
    assert!(text.contains("web"), "{text}");
    // the next cycle: only the bad line again, and the warning is not repeated inside its interval
    assert_eq!(rig.poll().await, 1, "the bad line again, nothing else");
    assert!(log_lines_past_cap() >= past + 2);
    assert_eq!(log.text().matches("stamped more than").count(), 1);
}

// ---- F-QA6-8: a status other than 200 -------------------------------------------------------------------------------------

/// The 501 of a log driver that cannot be read is not a line of the log, for a TTY container and for a framed one: the
/// poll counts nothing, publishes nothing for it, counts the refusal and warns once per container. (Plant: the status
/// is not looked at: the body is read as log text.)
#[tokio::test]
async fn a_refused_log_is_never_read_as_log_text() {
    for tty in [true, false] {
        let (_guard, log) = capture_logs();
        let id = if tty { "refusedtty01" } else { "refusedfram1" };
        let mut c = cont_lines(id, Inspect::Tty(tty), tty, Vec::new());
        c.content = Content::Refused(501, "configured logging driver does not support reading");
        let mut rig = Rig::new(vec![c]);
        rig.reconcile().await;
        let refused = log_reads_refused();
        for _ in 0..3 {
            assert!(
                rig.poll_all().await.is_empty(),
                "tty {tty}: nothing published for it"
            );
        }
        assert!(log_reads_refused() >= refused + 3, "tty {tty}: counted");
        let text = log.text();
        assert_eq!(
            text.matches("refused to give the log").count(),
            1,
            "tty {tty}: one warning per container:\n{text}"
        );
        assert!(
            text.contains("does not support reading") && text.contains(id),
            "{text}"
        );
        // the log command says what the engine said, as an error
        let error = docker_logs_at(&rig.fake.socket(), id, 100)
            .await
            .expect_err("an error, not text");
        let error = error.to_string();
        assert!(
            error.contains("501") && error.contains("does not support reading"),
            "tty {tty}: {error}"
        );
    }
}

// ---- F-QA6-6: timeouts ------------------------------------------------------------------------------------------------------------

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

/// The poll, the list of a reconcile, the log command and the inspect each give up on an engine that never answers
/// (virtual time: the clock is paused and the 30 s cost nothing), the timeouts are counted, and a list that timed out
/// leaves the entries and their cursors alone. (Plants: no timeout on the log read; a failed list drops every entry.)
#[tokio::test(start_paused = true)]
async fn an_engine_that_never_answers_is_given_up_on_by_every_call() {
    let (_dir, socket) = hung_engine();
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut state = StreamWebState::on_socket(snapshots.clone(), &socket);
    state.containers.insert(
        "container:hung".to_string(),
        entry_of("hung00000001", "hung"),
    );
    let cursor_before = state.containers["container:hung"].cursor;
    let timeouts = engine_call_timeouts();

    // the poll: the log read of the one container times out, nothing is published for it
    timeout(Duration::from_secs(600), state.poll_and_snapshot())
        .await
        .expect("the poll did not return in 10 (virtual) minutes");
    assert!(snapshots.lock().unwrap().is_empty());
    assert!(engine_call_timeouts() > timeouts, "counted");

    // the reconcile: the list times out and the state is kept
    timeout(Duration::from_secs(600), state.reconcile())
        .await
        .expect("the reconcile did not return in 10 (virtual) minutes");
    assert_eq!(state.containers.len(), 1, "a failed list keeps the entries");
    assert_eq!(state.containers["container:hung"].cursor, cursor_before);

    // the log command and an inspect
    let error = timeout(
        Duration::from_secs(600),
        docker_logs_at(&socket, "hung00000001", 10),
    )
    .await
    .expect("the log command did not return in 10 (virtual) minutes")
    .expect_err("an error");
    assert!(error.to_string().contains("did not answer"), "{error}");
    let inspected = timeout(
        Duration::from_secs(600),
        inspect_container_for(&socket, "hung00000001", InspectUse::StreamWeb),
    )
    .await
    .expect("the inspect did not return in 10 (virtual) minutes");
    assert!(inspected.is_err());
}

/// A call that was given up on does not leave its connection open: the engine sees the socket close (hyper ends the
/// connection of a request that is dropped). The test waits for the close, an event, and looks at no duration. It pins
/// the fact the poll relies on: an engine that never answers does not collect a task and a socket per call, for ever.
/// (A guard that ended the connection task by hand was written first; its planted removal changed nothing, as this
/// test shows, and it was taken out.)
#[tokio::test]
async fn a_call_given_up_on_closes_its_connection() {
    let _short = set_call_timeout_for_test(Duration::from_millis(200));
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = dir.path().join("docker.sock");
    let listener = UnixListener::bind(&path).expect("bind");
    let closed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = closed.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                // the request is read, never answered; the end of the connection is what is waited for
                while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            });
        }
    });
    let socket = path.display().to_string();
    let answer = inspect_container_for(&socket, "hungconn0001", InspectUse::StreamWeb).await;
    assert!(answer.is_err(), "no answer: the call is given up on");
    for _ in 0..1000 {
        if closed.load(std::sync::atomic::Ordering::SeqCst) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        closed.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the engine never saw the connection of the dropped call close"
    );
}

/// One container whose log read never gets an answer does not keep the others from being counted: its call times out
/// and the cycle goes on. (Real clock, the timeout shortened for this thread: the assertions are about which
/// containers were counted.)
#[tokio::test]
async fn a_hung_log_read_does_not_stall_the_other_containers() {
    let _short = set_call_timeout_for_test(Duration::from_millis(1500));
    let t = now_unix_seconds() + 1;
    let mut hung = named("hungread0001", "web-a", false, Vec::new());
    hung.content = Content::Hang;
    let mut rig = Rig::new(vec![
        hung,
        named("goodread0001", "web-b", false, three(t, 1)),
    ]);
    rig.reconcile().await;
    let timeouts = engine_call_timeouts();
    let got = rig.poll_all().await;
    assert_eq!(
        got,
        [("web-b".to_string(), 3)],
        "the good one was counted, the hung one published nothing"
    );
    assert!(engine_call_timeouts() > timeouts);
    // the next cycle: the good one is quiet, the hung one is tried again and given up on again
    let got = rig.poll_all().await;
    assert_eq!(got, [("web-b".to_string(), 0)]);
}

// ---- the totals of a window of pieces ---------------------------------------------------------------------------------------------

/// Pieces added one after the other are the same totals and offenders as the whole window added at once.
#[test]
fn a_window_added_in_pieces_is_the_same_as_added_whole() {
    let re = StreamWebState::on_socket(Arc::new(Mutex::new(Vec::new())), "unused").clf_re;
    let line = |n: usize, status: u16| {
        format!(
            "10.0.0.{} - - [10/Oct/2000:13:55:36 +0000] \"GET /p{n} HTTP/1.1\" {status} 5",
            n % 4
        )
    };
    let lines: Vec<String> = (0..400)
        .map(|n| line(n, [200u16, 404, 500, 301][n % 4]))
        .collect();
    let mut whole = WindowAcc::default();
    whole.add(&re, LogFormat::Clf, &lines);
    let mut pieces = WindowAcc::default();
    for piece in lines.chunks(37) {
        pieces.add(&re, LogFormat::Clf, piece);
    }
    let (a, a_off) = whole.finish();
    let (b, b_off) = pieces.finish();
    assert_eq!(
        (a.total, a.s2, a.s3, a.s4, a.s5),
        (b.total, b.s2, b.s3, b.s4, b.s5)
    );
    assert_eq!(a.total, 400);
    let key = |o: &Vec<(String, OffenderAgg)>| {
        let mut v: Vec<(String, u64, u64)> = o
            .iter()
            .map(|(ip, agg)| (ip.clone(), agg.count_4xx, agg.count_5xx))
            .collect();
        v.sort();
        v
    };
    assert_eq!(key(&a_off), key(&b_off));
    assert!(!key(&a_off).is_empty());
}

/// The offender map of a window is bounded: a flood of distinct addresses is counted in the totals but tracked only up to
/// the bound. (Plant: no bound.)
#[test]
fn the_offender_map_is_bounded_and_the_totals_are_not() {
    let re = StreamWebState::on_socket(Arc::new(Mutex::new(Vec::new())), "unused").clf_re;
    let n = OFFENDER_TRACK_MAX + 500;
    let lines: Vec<String> = (0..n)
        .map(|i| {
            format!(
                "10.{}.{}.{} - - [10/Oct/2000:13:55:36 +0000] \"GET / HTTP/1.1\" 404 5",
                i >> 16,
                (i >> 8) & 255,
                i & 255
            )
        })
        .collect();
    let mut acc = WindowAcc::default();
    acc.add(&re, LogFormat::Clf, &lines);
    assert_eq!(acc.stats.total, n as u64, "every line is counted");
    assert_eq!(acc.stats.s4, n as u64);
    assert_eq!(
        acc.per_ip.len(),
        OFFENDER_TRACK_MAX,
        "the tracked addresses stop at the bound"
    );
}

/// The warning interval: the first warning is due, then not until the interval has passed.
#[test]
fn a_warning_is_due_once_per_interval() {
    let t0 = tokio::time::Instant::now();
    assert!(warn_due(None, t0));
    assert!(!warn_due(Some(t0), t0));
    assert!(!warn_due(
        Some(t0),
        t0 + LAG_WARN_INTERVAL - Duration::from_secs(1)
    ));
    assert!(warn_due(Some(t0), t0 + LAG_WARN_INTERVAL));
}

// ---- the Date header -----------------------------------------------------------------------------------------------------------------

/// The fake's date writer and the agent's reader agree over a table of instants (leap days, century years, the end of a
/// year) and the reader refuses what is not an HTTP date.
#[test]
fn the_date_of_the_engine_is_read_back_exactly() {
    assert_eq!(
        parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
        None,
        "before 2000 is no clock"
    );
    assert_eq!(
        parse_http_date("Mon, 02 Jan 2006 15:04:05 GMT"),
        Some(1_136_214_245)
    );
    for secs in [
        946_684_800,   // 2000-01-01
        951_782_400,   // 2000-02-29
        1_709_164_800, // 2024-02-29
        1_735_689_599, // 2024-12-31 23:59:59
        1_735_689_600, // 2025-01-01
        1_767_225_599,
        4_107_542_400, // 2100-03-01 (2100 is no leap year)
        now_unix_seconds(),
    ] {
        assert_eq!(
            parse_http_date(&http_date(secs)),
            Some(secs),
            "{}",
            http_date(secs)
        );
    }
    for bad in [
        "",
        "not a date",
        "Mon, 02 Jan 2006 15:04:05 UTC",
        "Mon, 02 Foo 2006 15:04:05 GMT",
        "Mon, 02 Jan 2006 25:04:05 GMT",
        "Mon, 02 Jan 2006 15:04 GMT",
        "Mon, 02 Jan 2006 15:04:05 GMT extra",
        "Mon, 32 Jan 2006 15:04:05 GMT",
        "Mon, 02 Jan 1999 15:04:05 GMT",
    ] {
        assert_eq!(parse_http_date(bad), None, "{bad:?}");
    }
}
