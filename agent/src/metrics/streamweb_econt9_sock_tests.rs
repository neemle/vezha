//! VEZHA-208 E-CONT-9 (the fixes for the findings of the QA of E-CONT-8), against the fake engine on a unix socket and, for the
//! order of the poll, pure.
//!
//! * F-QA8-1: the order of a poll ([`visit_order`]): the containers that timed out last time go last, the turn goes round; the
//!   fake engine with containers whose log read hangs, on a paused clock: the healthy ones are read in every cycle, the hung
//!   ones are tried in turn;
//! * F-QA8-2: a new (or re-created) container starts at the ENGINE's clock, whatever its skew;
//! * F-QA8-4: entries are dropped after [`MAX_FAILED_LISTS`] failed lists in a row AND [`STALE_ENTRY_MAX_AGE`].
//!
//! The probe at the end is `#[ignore]`d and runs the real collector against a real engine (`ECONT9_SOCK`, `ECONT9_NAME`).
//! No wall-clock threshold anywhere: a test that needs time runs on a paused clock, or looks at counts.

use super::*;

use std::collections::BTreeSet;

// ---- F-QA8-1: the order of a poll, pure -----------------------------------------------------------------------------------

/// A rotation that resumes after `healthy` in the first group and after `hung` in the second.
fn resume(healthy: Option<&str>, hung: Option<&str>) -> Rotation {
    Rotation {
        healthy: healthy.map(str::to_string),
        hung: hung.map(str::to_string),
    }
}

/// The containers marked hung go last; inside each group the keys are in order, starting after the container the last poll
/// reached last in that group (the first key when there is none). (Plants: no rotation; the marked ones not last; the rotation
/// resumes AT the key it names and not after it.)
#[test]
fn econt9_the_order_puts_the_hung_last_and_resumes_after_the_last_reached() {
    // 0 = c, 1 = a (hung), 2 = b, 3 = d (hung)
    let marks = [("c", false), ("a", true), ("b", false), ("d", true)];
    let order = |h: Option<&str>, g: Option<&str>| visit_order(&marks, &resume(h, g));
    assert_eq!(order(None, None), [2, 0, 1, 3], "b c, then a d");
    assert_eq!(
        order(Some("b"), None),
        [0, 2, 1, 3],
        "after b: c b, then a d"
    );
    assert_eq!(
        order(None, Some("a")),
        [2, 0, 3, 1],
        "b c, then after a: d a"
    );
    assert_eq!(order(Some("b"), Some("a")), [0, 2, 3, 1]);
    assert_eq!(
        order(Some("c"), Some("d")),
        [2, 0, 1, 3],
        "past the last key of the group the turn goes round"
    );
    // a key that is no longer in the group (it left, or it changed group) leaves the place where it was
    assert_eq!(
        order(Some("bb"), None),
        [0, 2, 1, 3],
        "between b and c: c first"
    );
    assert_eq!(
        order(Some("a"), None),
        [2, 0, 1, 3],
        "before every key: the whole group, from b"
    );
    assert_eq!(order(Some("zzz"), Some("zzz")), [2, 0, 1, 3]);
    assert_eq!(
        visit_order(&[], &resume(Some("x"), Some("y"))),
        Vec::<usize>::new()
    );
    // one group only
    let healthy = [("y", false), ("x", false), ("z", false)];
    assert_eq!(visit_order(&healthy, &resume(None, None)), [1, 0, 2]);
    assert_eq!(visit_order(&healthy, &resume(Some("x"), None)), [0, 2, 1]);
    assert_eq!(visit_order(&healthy, &resume(Some("y"), None)), [2, 1, 0]);
    // the other group's place does not move this one
    assert_eq!(
        visit_order(&healthy, &resume(Some("x"), Some("y"))),
        [0, 2, 1]
    );
    let hung = [("y", true), ("x", true)];
    assert_eq!(visit_order(&hung, &resume(None, None)), [1, 0]);
    assert_eq!(visit_order(&hung, &resume(None, Some("x"))), [0, 1]);
    assert_eq!(
        visit_order(&hung, &resume(Some("x"), None)),
        [1, 0],
        "the healthy place does not move the hung group"
    );
}

/// A model of the poll: `k` reads fit the deadline, the order is the one `visit_order` gives, the first `k` containers of each
/// group are reached and the rotation resumes after the last of them. For every size of a group and every `k`, every container
/// is reached within `ceil(n / k)` polls, wherever the rotation starts (a place that is no key of the group included) and
/// whatever its keys are; and it goes on for ever (the polls after that reach everybody again within the same bound).
#[test]
fn econt9_every_container_is_reached_within_ceil_n_over_k_polls() {
    for n in 1..=9usize {
        let keys: Vec<String> = (0..n).map(|i| format!("k{i}")).collect();
        for k in 1..=n {
            for start in [
                None,
                Some("a"),
                Some("k0"),
                Some("k3x"),
                Some("k4"),
                Some("z"),
            ] {
                let mut rotation = resume(start, None);
                let mut last_reached = vec![0usize; n];
                for poll in 1..=(4 * n) {
                    let marks: Vec<(&str, bool)> =
                        keys.iter().map(|k| (k.as_str(), false)).collect();
                    let order = visit_order(&marks, &rotation);
                    assert_eq!(order.len(), n);
                    for i in &order[..k] {
                        last_reached[*i] = poll;
                    }
                    rotation.healthy = Some(keys[order[k - 1]].clone());
                    if poll >= n.div_ceil(k) {
                        for (i, at) in last_reached.iter().enumerate() {
                            assert!(
                                poll - at < n.div_ceil(k),
                                "n {n} k {k} from {start:?}: {} is {} polls without a read at poll {poll}",
                                keys[i],
                                poll - at
                            );
                        }
                    }
                }
            }
        }
    }
}

// ---- F-QA8-1: the fake engine, a paused clock -------------------------------------------------------------------------------------

fn line(ts: i64, n: usize) -> LogLine {
    LogLine {
        ts,
        ns: 7,
        stream: 1,
        text: clf(n).trim_end().to_string(),
    }
}

/// `n` containers `web0` ... (key `container:web{i}`, which is the order of the poll before any of them timed out); the ones
/// whose index is in `hung` never answer a log read, the others have one fresh access line.
fn engine_of(n: usize, hung: &[usize]) -> Vec<Cont> {
    let now = now_unix_seconds();
    (0..n)
        .map(|i| Cont {
            id: format!("econt9c{i:07}"),
            name: format!("web{i}"),
            inspect: Inspect::Tty(false),
            content: if hung.contains(&i) {
                Content::Hang
            } else {
                Content::Lines {
                    tty: false,
                    lines: Arc::new(vec![line(now - 5, i)]),
                }
            },
        })
        .collect()
}

/// The poll ended at its deadline on the paused clock (the timers run on whole milliseconds).
fn at_the_deadline(took: Duration) -> bool {
    (POLL_DEADLINE..=POLL_DEADLINE + Duration::from_millis(100)).contains(&took)
}

/// One cycle of the collector (reconcile, poll) on the paused clock: the names that were published, the log reads the engine
/// saw in it (container ids, in order) and how long the poll took.
async fn cycle(
    state: &mut StreamWebState,
    snapshots: &SnapshotCache,
    fake: &Fake,
) -> (BTreeSet<String>, Vec<String>, Duration) {
    let reads_before = fake.log_reads().len();
    state.reconcile().await;
    let began = tokio::time::Instant::now();
    state.poll_and_snapshot().await;
    let took = began.elapsed();
    let published = snapshots
        .lock()
        .unwrap()
        .iter()
        .map(|e| e.container_name.clone())
        .collect();
    let reads = fake.log_reads()[reads_before..].to_vec();
    tokio::time::sleep(Duration::from_secs(60)).await;
    (published, reads, took)
}

/// ACCEPTANCE of F-QA8-1: six containers, the first two in the order of the poll hang. The first cycle they hang in costs the
/// whole deadline (nothing is known about them yet); in every cycle after it the healthy four are read and publish, and the
/// two hung ones are still tried (each in every cycle: the first at its own 30 s timeout, the second until the deadline). The
/// cycles go on for more than a full turn of the six (a plain rotation alone starves the healthy ones in the cycle that starts
/// at the last container). (Plants: no rotation; rotation without the hung-last rule; the first-cycle rule the other way.)
#[tokio::test(start_paused = true)]
async fn econt9_healthy_containers_behind_two_hung_ones_are_read_in_every_cycle() {
    let n = 6usize;
    let fake = Fake::start(engine_of(n, &[]));
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut state = StreamWebState::on_socket(snapshots.clone(), &fake.socket());
    state.reconcile().await;
    assert_eq!(state.containers.len(), n);
    fake.set(engine_of(n, &[0, 1]));
    let healthy: BTreeSet<String> = (2..n).map(|i| format!("web{i}")).collect();
    let hung_ids: Vec<String> = (0..2).map(|i| format!("econt9c{i:07}")).collect();
    for round in 1..=9 {
        let (published, reads, took) = cycle(&mut state, &snapshots, &fake).await;
        println!("ECONT9 cycle {round}: poll {took:?}, published {published:?}, reads {reads:?}");
        if round == 1 {
            // nothing is known about the two yet: they are first in the order and take the deadline
            assert!(published.is_empty(), "{published:?}");
            assert!(at_the_deadline(took), "{took:?}");
            continue;
        }
        assert_eq!(
            published, healthy,
            "cycle {round}: every healthy container is read"
        );
        for id in &hung_ids {
            assert!(
                reads.contains(id),
                "cycle {round}: the hung {id} is still tried: {reads:?}"
            );
        }
        // E-CONT-10 (F-QA9-1): the first of the two is told hung in the first cycle (its own timeout), the second was cut by the
        // deadline after 15 s, which says nothing, so it is the first of cycle 2 and is told in it; from cycle 3 both are
        // marked and the hung ones are the last two reads of the cycle (in cycle 2 the second one is read first, then the
        // healthy ones, then the first one)
        if round >= 3 {
            assert_eq!(
                reads[reads.len() - 2..].iter().collect::<BTreeSet<_>>(),
                hung_ids.iter().collect::<BTreeSet<_>>(),
                "cycle {round}: the healthy ones came first: {reads:?}"
            );
        } else {
            assert_eq!(
                reads[0], hung_ids[1],
                "cycle 2: the one that was cut is first: {reads:?}"
            );
        }
        assert!(
            at_the_deadline(took),
            "the second hung read is cut by the deadline: {took:?}"
        );
    }
}

/// Three hung containers (more than a cycle can try: the first ends at its timeout, the second is cut by the deadline, the third
/// is not started): once they are all known to be hung, every one of them is tried in any three cycles in a row, and the healthy
/// ones are read in every cycle. (Plant: no rotation inside the group of the hung ones: the same two are tried for ever.)
#[tokio::test(start_paused = true)]
async fn econt9_the_hung_containers_are_tried_in_turn() {
    let n = 5usize;
    let fake = Fake::start(engine_of(n, &[]));
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut state = StreamWebState::on_socket(snapshots.clone(), &fake.socket());
    state.reconcile().await;
    fake.set(engine_of(n, &[0, 1, 2]));
    let healthy: BTreeSet<String> = (3..n).map(|i| format!("web{i}")).collect();
    let hung_ids: BTreeSet<String> = (0..3).map(|i| format!("econt9c{i:07}")).collect();
    let mut tried: Vec<BTreeSet<String>> = Vec::new();
    for round in 1..=12 {
        let (published, reads, _) = cycle(&mut state, &snapshots, &fake).await;
        println!("ECONT9 cycle {round}: published {published:?}, reads {reads:?}");
        // E-CONT-10 (F-QA9-1): one hung container is told per cycle (the first of the unmarked: its own timeout; the next is cut
        // by the deadline after 15 s and is the first of the next cycle), so the third is told in cycle 3 and the healthy
        // ones are read from it on (E-CONT-9 told two a cycle, by marking every read the deadline cut)
        if round >= 3 {
            assert_eq!(
                published, healthy,
                "cycle {round}: the healthy ones are read"
            );
        }
        tried.push(
            reads
                .into_iter()
                .filter(|id| hung_ids.contains(id))
                .collect(),
        );
        if round >= 3 {
            // the one that was not started in this cycle keeps its mark (it is still hung as far as anybody knows)
            let marked: BTreeSet<String> = state
                .timed_out_last
                .iter()
                .map(|k| k.replace("container:web", "econt9c000000"))
                .collect();
            assert_eq!(
                marked, hung_ids,
                "cycle {round}: every hung container is marked"
            );
        }
    }
    // from the third cycle on every container is marked: any three cycles in a row try all three
    for window in tried[2..].windows(3) {
        let all: BTreeSet<String> = window.iter().flatten().cloned().collect();
        assert_eq!(
            all, hung_ids,
            "three cycles in a row try every hung container: {window:?}"
        );
    }
}

/// A container that was not tried (the deadline came first) keeps its mark; one that answers loses it, and then goes back to the
/// front group: a container that hung for a cycle and recovers is read first again.
#[tokio::test(start_paused = true)]
async fn econt9_a_container_that_answers_again_goes_back_to_the_front() {
    let fake = Fake::start(engine_of(3, &[]));
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut state = StreamWebState::on_socket(snapshots.clone(), &fake.socket());
    state.reconcile().await;
    fake.set(engine_of(3, &[0]));
    let (published, _, _) = cycle(&mut state, &snapshots, &fake).await;
    assert_eq!(published.len(), 2, "web0 hangs first in the order: {published:?} (web1 and web2 follow it within the deadline)");
    assert!(
        state.timed_out_last.contains("container:web0"),
        "{:?}",
        state.timed_out_last
    );
    assert_eq!(state.timed_out_last.len(), 1);
    // it comes back
    fake.set(engine_of(3, &[]));
    let (published, reads, _) = cycle(&mut state, &snapshots, &fake).await;
    assert_eq!(published.len(), 3);
    assert_eq!(reads.len(), 3);
    assert!(
        state.timed_out_last.is_empty(),
        "{:?}",
        state.timed_out_last
    );
    // a container that is gone from the list takes its mark with it
    fake.set(engine_of(3, &[0]));
    cycle(&mut state, &snapshots, &fake).await;
    assert_eq!(state.timed_out_last.len(), 1);
    fake.set(engine_of(3, &[0])[1..].to_vec());
    cycle(&mut state, &snapshots, &fake).await;
    assert!(
        state.timed_out_last.is_empty(),
        "{:?}",
        state.timed_out_last
    );
}

// ---- F-QA8-2: the start of a container's cursor ----------------------------------------------------------------------------------

/// A new container starts one window behind the ENGINE's clock (the `Date` of the list), whatever the skew of the engine: a
/// container with five lines written in the seconds before the first read is counted 5 of 5, once, at every skew of the table of
/// the QA (-3600 ... +3600). (Plant: the cursor starts from the agent's clock.)
#[tokio::test(flavor = "current_thread")]
async fn econt9_a_new_container_starts_at_the_clock_of_the_engine_whatever_its_skew() {
    let mut rows = Vec::new();
    for skew in [
        -3600i64, -300, -90, -60, -30, -10, 0, 10, 30, 60, 90, 300, 3600,
    ] {
        let engine_now = now_unix_seconds() + skew;
        let lines: Vec<LogLine> = (0..5).map(|i| line(engine_now - 8 + i as i64, i)).collect();
        let mut rig = Rig::new(vec![cont_lines(
            "econt9skew0001",
            Inspect::Tty(false),
            false,
            lines,
        )]);
        rig.fake.set_clock_skew(skew);
        rig.reconcile().await;
        let since = rig.entry().cursor.since_unix;
        assert!(
            (engine_now - 60 - 1..=engine_now - 60 + 2).contains(&since),
            "skew {skew}: the cursor starts a window behind the engine's clock ({}), not {since}",
            engine_now - 60
        );
        let mut counted = 0;
        for _ in 0..3 {
            counted += rig.poll().await;
        }
        rows.push((skew, counted));
    }
    println!("ECONT9 counted of 5 by skew: {rows:?}");
    assert!(rows.iter().all(|(_, n)| *n == 5), "{rows:?}");
}

/// An engine whose answers carry no usable `Date` (the list included): the agent's clock stands in for the start, as before.
#[tokio::test(flavor = "current_thread")]
async fn econt9_without_a_date_the_cursor_starts_at_the_clock_of_the_agent() {
    for date in [DateMode::Absent, DateMode::Garbage] {
        let now = now_unix_seconds();
        let mut rig = Rig::new(vec![cont_lines(
            "econt9nodate01",
            Inspect::Tty(false),
            false,
            (0..5).map(|i| line(now - 8 + i as i64, i)).collect(),
        )]);
        rig.fake.set_date(date);
        rig.reconcile().await;
        let since = rig.entry().cursor.since_unix;
        assert!(
            (now - 61..=now - 58).contains(&since),
            "{date:?}: {since} (agent now {now})"
        );
        let mut counted = 0;
        for _ in 0..3 {
            counted += rig.poll().await;
        }
        assert_eq!(counted, 5, "{date:?}");
    }
}

/// A container that is re-created (a new id under the same key) starts at the engine's clock, not the agent's: the lines written
/// after the reconcile are read at any skew, and a line older than the window (here: the history) is not.
#[tokio::test(flavor = "current_thread")]
async fn econt9_a_recreated_container_starts_at_the_clock_of_the_engine() {
    for skew in [-3600i64, -90, 0, 90, 3600] {
        let engine_now = now_unix_seconds() + skew;
        let mut rig = Rig::new(vec![cont_lines(
            "econt9old00001",
            Inspect::Tty(false),
            false,
            vec![line(engine_now - 100, 0)],
        )]);
        rig.fake.set_clock_skew(skew);
        rig.reconcile().await;
        // the same key, a new id: its log holds one line from before (history) and three from the moment of its start
        rig.fake.set(vec![cont_lines(
            "econt9new00001",
            Inspect::Tty(false),
            false,
            vec![
                line(engine_now - 100, 1),
                line(engine_now + 1, 2),
                line(engine_now + 2, 3),
                line(engine_now + 3, 4),
            ],
        )]);
        rig.reconcile().await;
        assert_eq!(rig.entry().id, "econt9new00001");
        let since = rig.entry().cursor.since_unix;
        // E-CONT-10 (F-QA9-2): one window behind the engine's clock, like a new key (the fake's list has no `Created`); it
        // used to be the engine's now, which lost every line the new container wrote before the reconcile that found it. The
        // history of the OLD container (a line 100 s old) is still not counted: it is older than the window
        assert!(
            (engine_now - 61..=engine_now - 58).contains(&since),
            "skew {skew}: a re-created container starts one window behind the engine's now {engine_now}, not {since}"
        );
        let counted = rig.poll().await + rig.poll().await;
        assert_eq!(
            counted, 3,
            "skew {skew}: the three lines after the start, not the history"
        );
    }
}

// ---- F-QA8-4: stale entries ---------------------------------------------------------------------------------------------------------

/// A socket path with nothing behind it: every list fails with an error (the file is not there).
fn gone_socket(fake: &Fake) -> String {
    fake.socket().replace("docker.sock", "gone.sock")
}

fn stale_state(fake: &Fake, containers: usize) -> (StreamWebState, SnapshotCache) {
    fake.set(engine_of(containers, &[]));
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    (
        StreamWebState::on_socket(snapshots.clone(), &fake.socket()),
        snapshots,
    )
}

/// While the list keeps failing the entries stay, with their cursors, until BOTH bounds are passed: `MAX_FAILED_LISTS` failed
/// lists in a row and `STALE_ENTRY_MAX_AGE` since the last good one; then they are dropped and counted. (Plants: the entries are
/// never dropped; no age bound (they go at the Nth failure however quick); no count bound (they go at the age with one failure).)
#[tokio::test(start_paused = true)]
async fn econt9_stale_entries_are_dropped_after_the_failed_lists_and_the_age() {
    let fake = Fake::start(Vec::new());
    let (mut state, _snapshots) = stale_state(&fake, 3);
    state.reconcile().await;
    assert_eq!(state.containers.len(), 3);
    let kept: Vec<_> = {
        let mut v: Vec<_> = state
            .containers
            .values()
            .map(|e| (e.key.clone(), e.cursor))
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    };
    let dropped_before = log_stale_entries_dropped();
    state.socket = gone_socket(&fake);
    // one failed list a minute: MAX_FAILED_LISTS is passed after five minutes, the age after ten
    let mut failures = 0u64;
    let mut gone_at = None;
    while failures < 40 {
        tokio::time::sleep(Duration::from_secs(60)).await;
        state.reconcile().await;
        failures += 1;
        if state.containers.is_empty() {
            gone_at = Some(failures);
            break;
        }
        let now: Vec<_> = {
            let mut v: Vec<_> = state
                .containers
                .values()
                .map(|e| (e.key.clone(), e.cursor))
                .collect();
            v.sort_by(|a, b| a.0.cmp(&b.0));
            v
        };
        assert_eq!(
            now, kept,
            "failure {failures}: the entries and the cursors are untouched"
        );
    }
    let gone_at = gone_at.expect("the entries are dropped");
    // the first failure comes at 60 s: the age (600 s) is reached by the 10th
    assert_eq!(
        gone_at,
        STALE_ENTRY_MAX_AGE.as_secs() / 60,
        "dropped at the failure that passes the age, not before (the count bound was passed at {MAX_FAILED_LISTS})"
    );
    assert!(gone_at > u64::from(MAX_FAILED_LISTS));
    assert!(log_stale_entries_dropped() >= dropped_before + 3);
    assert!(state.timed_out_last.is_empty());
    // the engine is back: the containers are new, one window behind the engine's clock
    state.socket = fake.socket();
    state.reconcile().await;
    assert_eq!(state.containers.len(), 3);
    let now = now_unix_seconds();
    assert!(
        state
            .containers
            .values()
            .all(|e| e.cursor.at.is_none() && (now - 61..=now - 58).contains(&e.cursor.since_unix)),
        "new entries"
    );
}

/// Both bounds are needed: a run of failures that is quick (the count alone) and a long wait with ONE failed list (the age alone)
/// each keep the entries; a good list in between starts the count and the age again.
#[tokio::test(start_paused = true)]
async fn econt9_neither_bound_alone_drops_the_entries() {
    let fake = Fake::start(Vec::new());
    let (mut state, _snapshots) = stale_state(&fake, 2);
    state.reconcile().await;
    let live_socket = fake.socket();
    // the count alone: twenty failures in a row, two seconds apart (forty seconds since the good list)
    state.socket = gone_socket(&fake);
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        state.reconcile().await;
    }
    assert_eq!(
        state.containers.len(),
        2,
        "twenty quick failures: the age is not passed"
    );
    // a good list starts both again; the age alone: one failed list an hour later
    state.socket = live_socket.clone();
    state.reconcile().await;
    tokio::time::sleep(Duration::from_secs(3600)).await;
    state.socket = gone_socket(&fake);
    state.reconcile().await;
    assert_eq!(state.containers.len(), 2, "one failed list after an hour");
    // a good list again, an hour after the first one: ten quick failures are no age (the age is counted from THIS good list)
    state.socket = live_socket;
    state.reconcile().await;
    state.socket = gone_socket(&fake);
    for _ in 0..(2 * MAX_FAILED_LISTS) {
        tokio::time::sleep(Duration::from_secs(2)).await;
        state.reconcile().await;
    }
    assert_eq!(
        state.containers.len(),
        2,
        "quick failures an hour after the first good list"
    );
    // a good list once more, then the count one short of the bound, over a long time
    state.socket = fake.socket();
    state.reconcile().await;
    state.socket = gone_socket(&fake);
    for _ in 0..(MAX_FAILED_LISTS - 1) {
        tokio::time::sleep(Duration::from_secs(60 * 5)).await;
        state.reconcile().await;
    }
    assert_eq!(
        state.containers.len(),
        2,
        "{} failures since the good list: one short of the count, an age of {} s",
        MAX_FAILED_LISTS - 1,
        60 * 5 * (MAX_FAILED_LISTS - 1)
    );
    tokio::time::sleep(Duration::from_secs(60 * 5)).await;
    state.reconcile().await;
    assert!(state.containers.is_empty(), "the Nth failure after the age");
}

/// A good list in between resets the count and the age: four failures, a good list, four failures, a good list ...: nothing is
/// dropped however long it all took.
#[tokio::test(start_paused = true)]
async fn econt9_a_good_list_resets_the_failures() {
    let fake = Fake::start(Vec::new());
    let (mut state, _snapshots) = stale_state(&fake, 2);
    state.reconcile().await;
    for _ in 0..3 {
        state.socket = gone_socket(&fake);
        for _ in 0..(MAX_FAILED_LISTS - 1) {
            tokio::time::sleep(Duration::from_secs(200)).await;
            state.reconcile().await;
        }
        assert_eq!(state.containers.len(), 2);
        state.socket = fake.socket();
        state.reconcile().await;
        assert_eq!(state.containers.len(), 2);
    }
}

// ---- the probe against a real engine -------------------------------------------------------------------------------------------------

/// PROBE (a real engine, `--ignored`): the whole collector, `reconcile` and `poll_and_snapshot` of the real `StreamWebState`,
/// every `ECONT9_POLL_MS` for `ECONT9_SECS`. Per cycle it prints the names (containing `ECONT9_NAME`) that PUBLISHED, how long
/// the poll took, the counters of the deadline and the entries that are marked as timed out. Prints `ECONT9P ...`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real engine: ECONT9_SOCK, ECONT9_NAME"]
async fn econt9_real_probe() {
    let env = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let env_or = |name: &str, default: u64| {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let (sock, name) = (env("ECONT9_SOCK"), env("ECONT9_NAME"));
    let (poll_ms, secs) = (env_or("ECONT9_POLL_MS", 1000), env_or("ECONT9_SECS", 20));
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut state = StreamWebState::on_socket(snapshots.clone(), &sock);
    let began = std::time::Instant::now();
    let mut cycle = 0u64;
    let mut sums: std::collections::BTreeMap<String, i64> = Default::default();
    while began.elapsed() < Duration::from_secs(secs) {
        cycle += 1;
        let t0 = std::time::Instant::now();
        state.reconcile().await;
        let t1 = std::time::Instant::now();
        state.poll_and_snapshot().await;
        let t2 = std::time::Instant::now();
        let published: Vec<(String, i64)> = snapshots
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.container_name.contains(&name))
            .map(|e| (e.container_name.clone(), e.requests_per_min))
            .collect();
        for (n, c) in &published {
            *sums.entry(n.clone()).or_default() += c;
        }
        let mut marked: Vec<_> = state.timed_out_last.iter().cloned().collect();
        marked.sort();
        println!(
            "ECONT9P cycle {cycle} reconcile_ms {} poll_ms {} published {published:?} entries {} marked {marked:?} cycles_cut {} timeouts {} stale_dropped {}",
            (t1 - t0).as_millis(),
            (t2 - t1).as_millis(),
            state.containers.len(),
            log_cycles_cut(),
            crate::process::docker::engine_call_timeouts(),
            log_stale_entries_dropped(),
        );
        tokio::time::sleep(Duration::from_millis(poll_ms)).await;
    }
    for (n, total) in sums {
        println!("ECONT9P SUM {n} counted {total}");
    }
}
