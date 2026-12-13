//! VEZHA-208 E-CONT-10 (the fixes for the findings of the QA of E-CONT-9), against the engine and the rig of the QA of E-CONT-9
//! (`QEngine`, `Q`: a fake engine on a unix socket that can make a log read slow or hang, and the real `StreamWebState` run as the loop
//! of the collector runs it), on a PAUSED clock: the engine's time is the virtual time, nothing here measures wall-clock time and
//! every number printed (`ECONT10 ...`) is deterministic.
//!
//! * F-QA9-1: a slow engine (not hung) starves no container: only a read that hung (its OWN call timeout ran out) marks a
//!   container, the order resumes after the container the last poll reached, every container that does not hang is reached
//!   within `ceil(N / R)` polls, `R` being the number of reads that fit the deadline;
//! * F-QA9-2: a re-created container is read from its creation (a window back at the most);
//! * F-QA9-3: a container that comes back is tried within `h` polls (`h` hung ones, a rotation of its own that resumes after the last
//!   one reached; E-CONT-10 resumed after the last one tried: `ceil(h / 2)`, and starved a slow one behind a hung one, F-QA10-1).
//!
//! The first is also a property: over random mixes of hung, slow and answering containers (deterministic seeds) the longest stretch
//! of polls a container that answers goes unread is inside the bound.

use super::*;

/// The most reads of `latency` seconds that FINISH inside the deadline of a poll (a read that ends at the deadline is cut by it).
fn reads_per_poll(latency: u64) -> usize {
    ((POLL_DEADLINE.as_secs() - 1) / latency) as usize
}

/// The longest run of polls, from poll `from` on, in which `name` was not read (the run before its first read counts).
fn longest_unread(per_poll: &[BTreeSet<String>], name: &str, from: usize) -> usize {
    let (mut run, mut worst) = (0usize, 0usize);
    for read in &per_poll[from..] {
        if read.contains(name) {
            run = 0;
        } else {
            run += 1;
            worst = worst.max(run);
        }
    }
    worst
}

// ---- F-QA9-1: a slow engine ----------------------------------------------------------------------------------------------------

/// ACCEPTANCE of F-QA9-1 with the numbers of the QA: twelve containers, every log read takes `L` seconds (nothing hangs). A poll
/// reads `R = floor(44 / L)` of them (a read that ends at the 45 s deadline is cut by it), the order resumes after the last one
/// reached, so every container is read within `ceil(12 / R)` polls and the longest unread stretch is `ceil(12 / R) - 1`; and no
/// container is ever marked hung (E-CONT-9: at 4 s one container was never read, at 10 s eight were not, and the mark of the one
/// that the deadline cut never cleared). (Plants: every cut read marks; the order starts at a fixed place or at the number of the
/// poll instead of resuming.)
#[tokio::test(start_paused = true)]
async fn econt10_a_slow_engine_reaches_every_container_within_the_bound() {
    let n = 12usize;
    for l in [1u64, 3, 4, 5, 10, 15, 25] {
        let mut q = Q::start(answering(n));
        q.set_modes(&vec![Mode::Slow(l); n]);
        let (total, mut per_poll, mut per_cycle_count) = (40usize, Vec::new(), Vec::new());
        for _ in 0..total {
            let cy = q.cycle().await;
            q.idle().await;
            assert!(
                q.marked().is_empty(),
                "{l} s a read: nothing hung, nothing is marked ({:?})",
                q.marked()
            );
            per_cycle_count.push(cy.answered.len());
            per_poll.push(cy.answered);
        }
        let reach = reads_per_poll(l).min(n);
        let bound = n.div_ceil(reach);
        let worst = names(n)
            .iter()
            .map(|name| longest_unread(&per_poll, name, 0))
            .max()
            .unwrap();
        println!(
            "ECONT10 slow engine, {l} s a read, 12 containers: read per poll {:?}..., fits {reach}, every container within {bound} polls: longest unread stretch {worst}, marked 0",
            &per_cycle_count[..4]
        );
        assert!(
            worst < bound,
            "{l} s a read: a container went {worst} polls unread, the bound is {bound} polls (stretch {})",
            bound - 1
        );
    }
}

/// The two measured cases of the QA once more, as exact sequences: at 10 s a read the polls read web00..03, web04..07, web08..11 and
/// start over; at 4 s they read 11 and the one that was cut goes first. (The rotation RESUMES after the last container reached; the
/// container the deadline cut in flight is the first of the next poll.) Plants: the order starts at the first key every poll (the
/// first four forever), or a cut read marks the container hung.
#[tokio::test(start_paused = true)]
async fn econt10_the_order_resumes_after_the_last_container_reached() {
    let n = 12usize;
    let mut q = Q::start(answering(n));
    q.set_modes(&vec![Mode::Slow(10); n]);
    let want = |from: usize, count: usize| -> BTreeSet<String> {
        (from..from + count)
            .map(|i| names(n)[i % n].clone())
            .collect()
    };
    for (poll, from) in [0usize, 4, 8, 0, 4, 8, 0].into_iter().enumerate() {
        let cy = q.cycle().await;
        q.idle().await;
        assert_eq!(
            cy.answered,
            want(from, 4),
            "10 s a read, poll {}: four containers, in the order of the keys, from the one after the last reached ({:?})",
            poll + 1,
            cy.started
        );
        // the fifth read was started (at 40 s) and cut by the deadline (at 45 s): it is not reached, it is not marked, it is the next
        // poll's first
        assert_eq!(cy.started.len(), 5, "{:?}", cy.started);
        assert_eq!(cy.started[4], names(n)[(from + 4) % n]);
        assert_eq!(
            q.state.rotation.healthy.as_deref(),
            Some(format!("container:{}", names(n)[(from + 3) % n]).as_str()),
            "the rotation stands at the last container whose read came back"
        );
        assert!(q.marked().is_empty());
    }
    // 4 s a read: eleven in a poll (44 s), the twelfth is cut and first in the next
    let mut q = Q::start(answering(n));
    q.set_modes(&vec![Mode::Slow(4); n]);
    let first = q.cycle().await;
    q.idle().await;
    assert_eq!(first.answered, want(0, 11));
    let second = q.cycle().await;
    q.idle().await;
    assert_eq!(second.started[0], names(n)[11], "the cut one goes first");
    assert!(second.answered.contains(&names(n)[11]));
    assert_eq!(second.answered.len(), 11);
    assert!(q.marked().is_empty());
}

/// A read that the shared deadline cuts, after less than the call timeout, says nothing about the container: it is not marked,
/// it stays in the first group, it is not "reached" and it is the first read of the next poll. The second container's read takes 26 s, it
/// starts at 20 s and is cut at 45 s (it ran 25 s, under the 30 s timeout). (Plant: a cut read marks the container hung, as in
/// E-CONT-9: the mark is there after the first poll and the second poll puts it behind the others.)
#[tokio::test(start_paused = true)]
async fn econt10_a_read_cut_by_the_deadline_does_not_mark_the_container() {
    let born = now_unix_seconds();
    let mut q = Q::start(vec![
        qcont("web00", Mode::Slow(20), born),
        qcont("web01", Mode::Slow(26), born),
        qcont("web02", Mode::Slow(20), born),
    ]);
    let first = q.cycle().await;
    q.idle().await;
    assert_eq!(
        first.started,
        ["web00", "web01"],
        "the deadline cut the second"
    );
    assert_eq!(first.answered, BTreeSet::from(["web00".to_string()]));
    assert!(q.marked().is_empty(), "{:?}", q.marked());
    let second = q.cycle().await;
    q.idle().await;
    assert_eq!(
        second.started[0], "web01",
        "the cut read goes first in the next poll: {:?}",
        second.started
    );
    assert!(second.answered.contains("web01"), "{:?}", second.answered);
    assert!(q.marked().is_empty());
    // and the one that had no time at all is first in the poll after it
    let third = q.cycle().await;
    assert_eq!(third.started[0], "web02", "{:?}", third.started);
}

/// The other side: a container that really hangs IS marked (its own call timeout runs out), and the container that was cut
/// behind it is not (the deadline cuts it after 15 s, which could be a slow read). The second poll tells the second one. So `h`
/// unknown hung containers are told in `h` polls, one a poll (E-CONT-9 told two a poll and demoted every slow one with them).
#[tokio::test(start_paused = true)]
async fn econt10_one_hung_container_is_told_per_poll_and_the_cut_one_is_next() {
    let born = now_unix_seconds();
    let mut q = Q::start(vec![
        qcont("web00", Mode::Hang, born),
        qcont("web01", Mode::Hang, born),
        qcont("web02", Mode::Answer, born),
    ]);
    let first = q.cycle().await;
    q.idle().await;
    assert_eq!(
        first.started,
        ["web00", "web01"],
        "the deadline came in the second"
    );
    assert_eq!(q.marked(), BTreeSet::from(["web00".to_string()]));
    let second = q.cycle().await;
    q.idle().await;
    assert_eq!(second.started[0], "web01", "the cut one is first now");
    assert_eq!(
        q.marked(),
        BTreeSet::from(["web00".to_string(), "web01".to_string()])
    );
    assert_eq!(second.answered, BTreeSet::from(["web02".to_string()]));
    // from now on: the one that answers first, then the two (the first at its timeout, the second cut), each poll
    let third = q.cycle().await;
    assert_eq!(third.started[0], "web02");
    assert_eq!(third.answered, BTreeSet::from(["web02".to_string()]));
}

/// What `note_dropped` makes of a read that the deadline drops: hung only when it had been running for the call timeout (a timer
/// race between the call timeout and the deadline at the same instant must not turn a hung container into a slow one), not before.
/// Pure: the entry of a state, a read in flight since 31 s, 30 s and 29 s on the paused clock. (Plant: the length of the run is not
/// looked at.)
#[tokio::test(start_paused = true)]
async fn econt10_a_dropped_read_says_hung_only_after_the_call_timeout() {
    let mut q = Q::start(answering(1));
    q.state.reconcile().await;
    let timeout = crate::process::docker::call_timeout();
    for (ran, hung) in [
        (Duration::from_secs(31), Some(true)),
        (timeout, Some(true)),
        (timeout - Duration::from_secs(1), None),
        (Duration::from_millis(1), None),
    ] {
        let entry = q.state.containers.values_mut().next().unwrap();
        let mut read = CycleRead::new(entry);
        read.in_flight = Some(tokio::time::Instant::now() - ran);
        read.note_dropped();
        assert_eq!(read.verdict, hung, "dropped after {ran:?}");
        assert!(read.in_flight.is_none());
        assert!(!read.reached, "a dropped read has not come back");
    }
    // a read that was not in flight says nothing either
    let entry = q.state.containers.values_mut().next().unwrap();
    let mut read = CycleRead::new(entry);
    read.note_dropped();
    assert_eq!(read.verdict, None);
}

// ---- the order, pure ----------------------------------------------------------------------------------------------------------

/// The rule behind `Rotation::advance`: the next poll resumes after the last container REACHED of the group it was in at the start (a
/// read that came back, by an answer, an error or its own timeout); a read that the deadline cut in flight is not reached, tried or
/// not, and is first in the next poll. In the group of the hung ones a cut read is also a turn when it was the FIRST read of the group
/// (it had all the time that was left), not when it was cut behind another hung read; a group that had none keeps its place. Built on
/// real entries of a state, the flags set the way a poll sets them. (VEZHA-208 E-CONT-11, 701.1: until E-CONT-10 the hung group
/// resumed after the last container TRIED, cut or not, which is what this test pinned under the name `..._by_reached_and_tried`; with
/// two hung containers that left the cut one behind for ever, F-QA10-1, so the semantics it pinned is the defect.)
/// (Plants: the healthy place follows the tried ones, so a cut read counts as reached; the hung place follows the tried ones again;
/// the hung place follows the reached ones only.)
#[tokio::test(start_paused = true)]
async fn econt10_the_rotation_advances_by_the_turn_taken_in_both_groups() {
    let mut q = Q::start(answering(6));
    q.state.reconcile().await;
    // (key, in the hung group at the start, reached, tried), in the order of the visit
    let flags = [
        ("container:web00", false, true, true),
        ("container:web01", false, true, true),
        ("container:web02", false, false, true), // cut in flight: tried, not reached
        ("container:web03", true, true, true), // hung, ran into its own timeout: reached, where the hung rotation stands
        ("container:web04", true, false, true), // hung, tried and cut by the deadline: NOT reached, first in the next poll
        ("container:web05", true, false, false), // hung, not tried
    ];
    let mut entries: Vec<&mut ContainerEntry> = q.state.containers.values_mut().collect();
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    let mut reads: Vec<CycleRead<'_>> = entries
        .into_iter()
        .zip(flags)
        .map(|(entry, (key, marked, reached, tried))| {
            assert_eq!(entry.key, key);
            let mut read = CycleRead::new(entry).marked_before(marked);
            read.reached = reached;
            read.tried = tried;
            read
        })
        .collect();
    let mut rotation = Rotation::default();
    rotation.advance(&reads);
    assert_eq!(
        rotation,
        Rotation {
            healthy: Some("container:web01".into()),
            hung: Some("container:web03".into()),
        },
        "both places are the last REACHED (web02 and web04 were cut), not the last tried"
    );
    // a poll in which the only hung read was cut and it was the FIRST of its group (the healthy reads left it 5 s): it had its turn
    // with all the time that was left, so the place moves to it and the next hung container is first next poll
    for read in reads.iter_mut() {
        read.reached = false;
        read.tried = false;
    }
    reads[4].tried = true;
    rotation.advance(&reads);
    assert_eq!(rotation.hung.as_deref(), Some("container:web04"));
    // two hung reads, both cut (the first at the deadline's 5 s, the second not even started would be untried; here it was started):
    // the first one had its turn, the second did not: the place is the first (F-QA10-1: the one behind another hung read is first next)
    for read in reads.iter_mut() {
        read.tried = false;
    }
    reads[3].tried = true;
    reads[4].tried = true;
    rotation.advance(&reads);
    assert_eq!(
        rotation.hung.as_deref(),
        Some("container:web03"),
        "a cut read behind another hung read has not had its turn"
    );
    // nothing reached and nothing tried: the places stay
    for read in reads.iter_mut() {
        read.tried = false;
    }
    let before = rotation.clone();
    rotation.advance(&reads);
    assert_eq!(rotation, before);
}

/// `recreated_start`: the creation time of the container, never more than a window before the engine's clock and never after it; one
/// window back without one. (Plants: the engine's now; no cap.)
#[test]
fn econt10_the_start_of_a_recreated_container() {
    let now = 1_800_000_000i64;
    // created 10 s ago: from its creation (the lines it wrote since are all in the window)
    assert_eq!(recreated_start(now, Some(now - 10)), now - 10);
    // created at the edge, and a day ago: one window back, not a day (a bounded read)
    assert_eq!(recreated_start(now, Some(now - 60)), now - 60);
    assert_eq!(recreated_start(now, Some(now - 86_400)), now - 60);
    assert_eq!(recreated_start(now, Some(0)), now - 60);
    // created "after" the engine's clock (the clock disagrees with itself): says nothing, one window back like no `Created` at all
    // (E-CONT-11, F-QA10-4, 701.1: E-CONT-10 took it as now, which lost the lines written before the reconcile; the row pinned that)
    assert_eq!(recreated_start(now, Some(now + 500)), now - 60);
    assert_eq!(recreated_start(now, Some(now + 1)), now - 60);
    // created at the engine's now exactly: from now (not after it)
    assert_eq!(recreated_start(now, Some(now)), now);
    // no creation time (a list without `Created`, a null): a window back, like a new key
    assert_eq!(recreated_start(now, None), now - 60);
}

// ---- F-QA9-2: a container that is re-created ------------------------------------------------------------------------------------

/// The real thing of the finding on the fake engine: a container re-created (same name, new id) and a new key, both created right
/// after a reconcile and found by the next one a cycle later (a numbered line a second). The new key and the re-created container
/// count the SAME lines (E-CONT-9, real engine: 46 and 1; here 61 and 1). Then a container that has been writing for 300 s when its
/// replacement is found is read one window back, not 300 s (bounded). (Plants: the re-created start is the engine's now; the start is
/// not capped to the window.)
#[tokio::test(start_paused = true)]
async fn econt10_a_recreated_container_counts_the_lines_a_new_key_counts() {
    let born = now_unix_seconds();
    let mut q = Q::start(vec![qcont("web00", Mode::Answer, born)]);
    q.cycle().await;
    // right after the reconcile: the same name with a new id, and a new key; both start writing now
    let now = q.engine_now();
    q.with(|e| {
        e.conts = vec![
            QCont {
                id: "qa10idrecreated".into(),
                ..qcont("web00", Mode::Answer, now)
            },
            qcont("web01", Mode::Answer, now),
        ];
    });
    let before = q.counted["web00"];
    q.idle().await;
    q.cycle().await;
    let (recreated, new_key) = (q.counted["web00"] - before, q.counted["web01"]);
    println!("ECONT10 a re-created container counted {recreated} lines, a new key {new_key}");
    assert!(new_key >= 60, "a new key reads its first window: {new_key}");
    assert_eq!(
        recreated, new_key,
        "a re-created container counts what a new key counts"
    );

    // a container that has been writing for 300 s when its replacement is found: one window of it
    let long_ago = q.engine_now() - 300;
    q.with(|e| {
        e.conts = vec![
            QCont {
                id: "qa10idlongago".into(),
                ..qcont("web00", Mode::Answer, long_ago)
            },
            qcont("web01", Mode::Answer, now),
        ];
    });
    let before = q.counted["web00"];
    q.cycle().await;
    let counted = q.counted["web00"] - before;
    println!("ECONT10 a container re-created 300 s after its start counted {counted} lines at its first poll");
    assert!(
        (59..=62).contains(&counted),
        "one window of 300 s of log, not all of it: {counted}"
    );
}

// ---- F-QA9-3: a container that comes back --------------------------------------------------------------------------------------

/// `h` of 12 containers hung for good, one of them (every position in turn) answers again: how many polls until it is read. The hung
/// group has its own rotation that resumes after the last one that had its turn (E-CONT-11, F-QA10-1; 701.1: E-CONT-10 resumed after the last one
/// TRIED, two a poll, bound `ceil(h / 2)`, which this test pinned as `..._within_half_the_hung_ones`; the same rule left the container
/// the deadline cut behind for ever, so the semantics it pinned is the defect). The first of the order takes its own timeout and the
/// one the deadline cuts is first in the next poll, so a container that comes back is read within `h` polls (E-CONT-9: `h - 1`). The
/// healthy ones are read in every poll all the time. (Plants: the rotation of the hung group does not resume; the hung place follows
/// the tried ones again, which the acceptance test of F-QA10-1 catches as well.)
#[tokio::test(start_paused = true)]
async fn econt10_a_container_that_comes_back_is_read_within_the_hung_ones() {
    let n = 12usize;
    for h in [2usize, 3, 5, 10] {
        let hung: Vec<usize> = (0..h).map(|i| i * n / h).collect();
        let mut worst = 0usize;
        for back in &hung {
            let mut q = Q::start(answering(n));
            let mut modes = vec![Mode::Answer; n];
            q.cycle().await;
            q.idle().await;
            for i in &hung {
                modes[*i] = Mode::Hang;
            }
            q.set_modes(&modes);
            // settle: every hung one is told
            for _ in 0..(h + 2) {
                q.cycle().await;
                q.idle().await;
            }
            assert_eq!(q.marked().len(), h, "all {h} are marked");
            modes[*back] = Mode::Answer;
            q.set_modes(&modes);
            let healthy: BTreeSet<String> = (0..n)
                .filter(|i| !hung.contains(i))
                .map(|i| names(n)[i].clone())
                .collect();
            let mut polls = 0usize;
            loop {
                polls += 1;
                let cy = q.cycle().await;
                q.idle().await;
                assert!(healthy.is_subset(&cy.answered), "the healthy ones are read");
                if cy.answered.contains(&names(n)[*back]) {
                    break;
                }
                assert!(polls <= h, "h {h}: not read in {polls} polls");
            }
            worst = worst.max(polls);
            assert!(
                !q.marked().contains(&names(n)[*back]),
                "it answered: no mark"
            );
        }
        println!(
            "ECONT10 {h} of 12 hung, one answers again: read within {worst} polls (measured bound h - 1 = {}, stated bound h; E-CONT-10: ceil(h/2) = {})",
            h - 1,
            h.div_ceil(2)
        );
        assert!(worst < h, "h {h}: worst {worst}");
    }
}

/// Slow healthy containers and hung ones together (12 containers, two hung for good): after the hung ones are told, every healthy one is
/// read within `ceil(10 / R)` polls, `R` the reads that fit the deadline; the hung ones come last and are tried only when time is left
/// (at 4 s a read they are, at 10 s they are not: documented). The numbers are the rows of TESTING.md.
#[tokio::test(start_paused = true)]
async fn econt10_slow_healthy_containers_and_hung_ones_together() {
    let n = 12usize;
    let hung = [3usize, 8];
    for l in [1u64, 4, 10] {
        let mut q = Q::start(answering(n));
        let mut modes = vec![Mode::Slow(l); n];
        for i in hung {
            modes[i] = Mode::Hang;
        }
        q.set_modes(&modes);
        let healthy_n = n - hung.len();
        let reach = reads_per_poll(l).min(healthy_n);
        let bound = healthy_n.div_ceil(reach);
        let hung_names: BTreeSet<String> = hung.iter().map(|i| names(n)[*i].clone()).collect();
        let (total, mut per_poll, mut hung_tried) = (40usize, Vec::new(), 0usize);
        let mut settle = None;
        for poll in 0..total {
            let cy = q.cycle().await;
            q.idle().await;
            hung_tried += cy
                .started
                .iter()
                .filter(|s| hung_names.contains(*s))
                .count();
            per_poll.push(cy.answered);
            if settle.is_none() && q.marked() == hung_names {
                settle = Some(poll + 1);
            }
        }
        let settle = settle.expect("both hung containers are told");
        let worst = (0..n)
            .filter(|i| !hung.contains(i))
            .map(|i| longest_unread(&per_poll, &names(n)[i], settle))
            .max()
            .unwrap();
        println!(
            "ECONT10 12 containers, 2 hung, the rest {l} s a read: every healthy one within {bound} polls (longest unread stretch {worst} after the hung ones were told, in poll {settle}), the hung ones were tried {hung_tried} times in {total} polls"
        );
        assert!(worst < bound, "{l} s: stretch {worst}, bound {bound}");
        assert_eq!(q.marked().len(), 2);
    }
}

// ---- the property: bounded gap over random mixes ------------------------------------------------------------------------------

/// For 16 seeds (deterministic), three engines each (a fresh agent against twelve or fewer containers, each hung, answering at once or
/// slow with one latency per engine): once every hung container is marked (it takes a bounded number of polls: asserted), the longest
/// stretch of polls in which a container that answers goes unread is inside `ceil(A / R) - 1`, `A` being the containers that answer and
/// `R` the number of reads of the engine's latencies that fit the 45 s deadline (the worst case: the slowest first). The mixes include
/// hung containers placed anywhere in the order, a single slow latency of 1 to 14 s, and sizes from 4 to 14. No wall-clock time anywhere.
/// (Plants: a cut read marks; the order does not resume; the rotation is reset when the set of containers changes.)
#[tokio::test(start_paused = true)]
async fn econt10_bounded_gap_over_random_mixes_of_hung_slow_and_answering_containers() {
    let (mut engines, mut worst_ratio, mut polls_run) = (0u32, 0f64, 0u32);
    let mut rows: BTreeMap<u64, (usize, usize)> = BTreeMap::new();
    for seed in 1..=16u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        for _ in 0..3 {
            let n = 4 + rng.below(11) as usize;
            let latency = [1u64, 2, 4, 6, 10, 14][rng.below(6) as usize];
            let mut modes = Vec::new();
            for _ in 0..n {
                modes.push(match rng.below(100) {
                    0..=19 => Mode::Hang,
                    20..=44 => Mode::Answer,
                    _ => Mode::Slow(latency),
                });
            }
            let hung: Vec<usize> = (0..n).filter(|i| modes[*i] == Mode::Hang).collect();
            let answering_idx: Vec<usize> = (0..n).filter(|i| modes[*i] != Mode::Hang).collect();
            if answering_idx.is_empty() {
                continue;
            }
            // the reads that fit: the slowest ones first (the worst case for the count that fits)
            let mut slow_first: Vec<u64> = answering_idx
                .iter()
                .map(|i| match modes[*i] {
                    Mode::Slow(s) => s,
                    _ => 0,
                })
                .collect();
            slow_first.sort_unstable_by(|a, b| b.cmp(a));
            let (mut fit, mut sum) = (0usize, 0u64);
            for l in &slow_first {
                if sum + l >= POLL_DEADLINE.as_secs() {
                    break;
                }
                sum += l;
                fit += 1;
            }
            let fit = fit.max(1);
            let bound = answering_idx.len().div_ceil(fit);

            let mut q = Q::start(answering(n));
            q.set_modes(&modes);
            // every hung container is marked within the polls it takes the order to reach them all, one a poll
            let settle_cap = answering_idx.len().div_ceil(fit) + hung.len() + 1;
            let hung_names: BTreeSet<String> = hung.iter().map(|i| names(n)[*i].clone()).collect();
            let mut per_poll = Vec::new();
            let mut settled = None;
            let total = settle_cap + 3 * bound + 4;
            for poll in 0..total {
                let cy = q.cycle().await;
                q.idle().await;
                per_poll.push(cy.answered);
                if settled.is_none() && q.marked() == hung_names {
                    settled = Some(poll + 1);
                }
                polls_run += 1;
            }
            let settled = settled.unwrap_or_else(|| {
                panic!("seed {seed} n {n} {modes:?}: the hung containers are not all marked in {total} polls ({:?})", q.marked())
            });
            assert!(
                settled <= settle_cap,
                "seed {seed}: {settled} polls to mark {} hung ones, the cap is {settle_cap} ({modes:?})",
                hung.len()
            );
            let mut worst = 0usize;
            for i in &answering_idx {
                worst = worst.max(longest_unread(&per_poll, &names(n)[*i], settled));
            }
            assert!(
                worst < bound,
                "seed {seed} n {n} latency {latency}: a container that answers went {worst} polls unread after the hung ones were marked, the bound is {bound} (fit {fit} of {} answering) {modes:?}",
                answering_idx.len()
            );
            engines += 1;
            worst_ratio = worst_ratio.max((worst + 1) as f64 / bound as f64);
            let row = rows.entry(latency).or_default();
            row.0 += 1;
            row.1 = row.1.max(worst + 1);
        }
    }
    println!(
        "ECONT10 bounded gap: {engines} random engines, {polls_run} polls; the longest unread stretch was at most {:.0} % of the bound; by latency (engines, longest stretch + 1 of the bound): {rows:?}",
        worst_ratio * 100.0
    );
}

// ---- the rotation survives containers that come and go -----------------------------------------------------------------------------

/// The place of the rotation is a key, not an entry: a thirteenth container that comes and goes every poll (a redeploy loop, a
/// flapping health check) does not reset it. Twelve stable containers at 10 s a read plus one that is there in the even polls only: every
/// stable one is still read within `ceil(13 / 4) = 4` polls. (Plant: the rotation is reset when the set of containers changes: the first
/// four are read for ever.)
#[tokio::test(start_paused = true)]
async fn econt10_the_rotation_survives_containers_that_come_and_go() {
    let n = 12usize;
    let born = now_unix_seconds();
    let stable: Vec<QCont> = names(n)
        .iter()
        .map(|name| qcont(name, Mode::Slow(10), born))
        .collect();
    let mut q = Q::start(stable.clone());
    let mut per_poll = Vec::new();
    for poll in 0..48usize {
        let mut conts = stable.clone();
        if poll % 2 == 0 {
            conts.push(qcont("web99", Mode::Slow(10), born));
        }
        q.with(|e| e.conts = conts);
        let cy = q.cycle().await;
        q.idle().await;
        per_poll.push(cy.answered);
    }
    let worst = names(n)
        .iter()
        .map(|name| longest_unread(&per_poll, name, 0))
        .max()
        .unwrap();
    println!("ECONT10 12 stable containers at 10 s + one that comes and goes every poll: longest unread stretch {worst} (bound 3)");
    assert!(worst < 4, "{worst}");
    for name in names(n) {
        assert!(
            per_poll.iter().any(|p| p.contains(&name)),
            "{name} is never read"
        );
    }
}

// ---- E-CONT-11: the hung group when the healthy reads leave little time --------------------------------------------------------------

/// Two containers hung for good, ten that answer in `L` seconds (3 s and 4 s: the healthy reads take 30 s and 40 s of the 45 s deadline,
/// so a hung container only gets the 15 s or 5 s that are left and is cut by the deadline, before its own 30 s timeout; at 10 s the
/// fifth healthy read takes what the four leave and no hung container is tried at all, the documented F-QA9-3 limit); then ONE of the hung
/// ones comes back and answers at once (either of the two, in turn). It must be read within 2 polls: the two hung containers take
/// the first place of their group in turn, as in E-CONT-10. The first version of the fix of F-QA10-1 (the hung place follows the last
/// container REACHED and nothing else) failed this: the first hung container of the order is cut by the deadline every poll, never
/// reaches its own timeout, so the place never moves and the second one is never even tried; the real engine showed it (4 s a read, two
/// hung: one of them read once in 14 cycles). A cut read that was the FIRST read of its group is the container's turn (it had all the
/// time that was left); a cut read behind another hung one is not (F-QA10-1). (Plant: the place follows the reached ones only.)
#[tokio::test(start_paused = true)]
async fn econt11_a_hung_container_that_comes_back_is_read_when_the_time_left_is_short() {
    let n = 12usize;
    let hung = [3usize, 8];
    for l in [3u64, 4] {
        for back in hung {
            let mut q = Q::start(answering(n));
            let mut modes = vec![Mode::Slow(l); n];
            for i in hung {
                modes[i] = Mode::Hang;
            }
            q.set_modes(&modes);
            for _ in 0..6 {
                q.cycle().await;
                q.idle().await;
            }
            assert_eq!(q.marked().len(), 2, "both are told hung: {:?}", q.marked());
            modes[back] = Mode::Answer;
            q.set_modes(&modes);
            let mut polls = 0usize;
            let mut tried = BTreeSet::new();
            loop {
                polls += 1;
                let cy = q.cycle().await;
                q.idle().await;
                tried.extend(cy.started.iter().cloned());
                if cy.answered.contains(&names(n)[back]) {
                    break;
                }
                assert!(
                    polls <= 3,
                    "{l} s reads: {} came back and was not read in {polls} polls (started {:?})",
                    names(n)[back],
                    cy.started
                );
            }
            println!(
                "ECONT11 10 at {l} s + 2 hung, {} answers again: read in poll {polls}",
                names(n)[back]
            );
            assert!(polls <= 2, "{l} s, {back}: read in poll {polls}");
        }
    }
}
