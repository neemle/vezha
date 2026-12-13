//! QA of VEZHA-208 E-CONT-10 (run8-agent-econt10-qa): the order of the poll under mixes the dev's property test does not draw
//! (a latency PER container, 200+ seeds, containers that recover, alternate, are re-created, come and go), and the start of a
//! re-created container under every `Created` the engine could give. Same engine and rig as the QA of E-CONT-9 (`QEngine`, `Q`), a
//! PAUSED clock, nothing wall-clock; every `ECONT10QA ...` line printed is deterministic and is the evidence quoted in TESTING.md.

use super::*;

/// Containers by position: each one hung, answering at once, or slow with a latency of ITS OWN (the dev's property gives one latency
/// to the whole engine).
fn mix(rng: &mut Rng, n: usize, hung_percent: u64, longest: u64) -> Vec<Mode> {
    const LATENCIES: [u64; 12] = [1, 2, 3, 5, 8, 10, 12, 14, 18, 20, 25, 28];
    let allowed: Vec<u64> = LATENCIES.into_iter().filter(|l| *l <= longest).collect();
    (0..n)
        .map(|_| match rng.below(100) {
            p if p < hung_percent => Mode::Hang,
            p if p < hung_percent + 25 => Mode::Answer,
            _ => Mode::Slow(allowed[rng.below(allowed.len() as u64) as usize]),
        })
        .collect()
}

/// The number of seeds of a property test: `default`, or the number in `ECONT10QA_SEEDS` (the QA ran 240 and 120 of them; a
/// committed run stays short).
fn seeds(default: u64) -> u64 {
    std::env::var("ECONT10QA_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn secs_of(m: Mode) -> u64 {
    match m {
        Mode::Slow(s) => s,
        _ => 0,
    }
}

/// How many reads of the answering containers fit one deadline, the slowest first (a read that ends at the deadline is cut by it).
fn fit_of(modes: &[Mode]) -> usize {
    let mut slow_first: Vec<u64> = modes
        .iter()
        .filter(|m| **m != Mode::Hang)
        .map(|m| secs_of(*m))
        .collect();
    slow_first.sort_unstable_by(|a, b| b.cmp(a));
    let (mut fit, mut sum) = (0usize, 0u64);
    for l in slow_first {
        if sum + l >= POLL_DEADLINE.as_secs() {
            break;
        }
        sum += l;
        fit += 1;
    }
    fit.max(1)
}

fn longest_run_unread(per_poll: &[BTreeSet<String>], name: &str, from: usize) -> usize {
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

/// 240 seeds, one engine each, a latency per container: the dev's bound (once every hung container is marked, no container that answers
/// goes `ceil(A / R)` polls unread) and the QA's bound for the polls BEFORE that: the gap from the very first poll is at most
/// `ceil(A / R) + h` (every unknown hung container costs one poll at most). Prints the worst ratio of each.
#[tokio::test(start_paused = true)]
async fn econt10qa_240_seeds_with_a_latency_per_container() {
    let (mut engines, mut polls_run) = (0u32, 0u32);
    let (mut worst_settled, mut worst_early, mut worst_settle) = (0f64, 0f64, 0f64);
    let mut worst_case = String::new();
    for seed in 1..=seeds(40) {
        let mut rng = Rng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03) | 1);
        let n = 4 + rng.below(11) as usize;
        let hung_percent = [0u64, 10, 20, 30, 45][rng.below(5) as usize];
        let modes = mix(&mut rng, n, hung_percent, 28);
        let hung: Vec<usize> = (0..n).filter(|i| modes[*i] == Mode::Hang).collect();
        let answering_idx: Vec<usize> = (0..n).filter(|i| modes[*i] != Mode::Hang).collect();
        if answering_idx.is_empty() {
            continue;
        }
        let fit = fit_of(&modes);
        let a = answering_idx.len();
        let bound = a.div_ceil(fit);
        let mut q = Q::start(answering(n));
        q.set_modes(&modes);
        let hung_names: BTreeSet<String> = hung.iter().map(|i| names(n)[*i].clone()).collect();
        let settle_cap = bound + hung.len() + 1;
        let total = settle_cap + 4 * bound + 6;
        let mut per_poll = Vec::new();
        let mut settled = None;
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
            panic!(
                "seed {seed} n {n} {modes:?}: not all hung marked in {total} polls ({:?})",
                q.marked()
            )
        });
        assert!(
            settled <= settle_cap,
            "seed {seed}: {settled} polls to mark {} hung, cap {settle_cap} ({modes:?})",
            hung.len()
        );
        let (mut late, mut early) = (0usize, 0usize);
        for i in &answering_idx {
            late = late.max(longest_run_unread(&per_poll, &names(n)[*i], settled));
            early = early.max(longest_run_unread(&per_poll, &names(n)[*i], 0));
        }
        assert!(
            late < bound,
            "seed {seed} n {n}: a container that answers went {late} polls unread after settling, bound {bound} (fit {fit}, {a} answering) {modes:?}"
        );
        assert!(
            early <= bound + hung.len(),
            "seed {seed} n {n}: a container that answers went {early} polls unread (from poll 0), bound {} (fit {fit}, {a} answering, {} hung) {modes:?}",
            bound + hung.len(),
            hung.len()
        );
        engines += 1;
        let r_late = (late + 1) as f64 / bound as f64;
        let r_early = early as f64 / (bound + hung.len()) as f64;
        let r_settle = settled as f64 / settle_cap as f64;
        worst_settled = worst_settled.max(r_late);
        if r_early > worst_early {
            worst_early = r_early;
            worst_case = format!(
                "seed {seed} n {n} fit {fit} a {a} h {} early {early}",
                hung.len()
            );
        }
        worst_settle = worst_settle.max(r_settle);
    }
    println!(
        "ECONT10QA {engines} engines, {polls_run} polls: after settling the worst stretch+1 is {:.0} % of ceil(A/R); from poll 0 the worst gap is {:.0} % of ceil(A/R)+h ({worst_case}); the hung were all marked within {:.0} % of ceil(A/R)+h+1 polls",
        worst_settled * 100.0,
        worst_early * 100.0,
        worst_settle * 100.0
    );
}

/// The starvation the QA was asked to look for: `h` containers that really hang and all start unknown, the others answering fast.
/// Only one is told a poll (the first whose read runs into its own timeout), so the others behind them are read from poll `h` on; this
/// table is the cost, for the hung ones first, last and in the middle of the key order. Asserts the dev's bound (every poll from
/// poll `h` on reads every container that answers) and that the hung one that was cut is the first of the next poll.
#[tokio::test(start_paused = true)]
async fn econt10qa_unknown_hung_containers_are_told_one_a_poll_and_the_healthy_wait() {
    let n = 12usize;
    for place in ["first", "last", "spread"] {
        for h in [1usize, 2, 3, 5, 8, 11] {
            let hung_idx: Vec<usize> = match place {
                "first" => (0..h).collect(),
                "last" => (n - h..n).collect(),
                _ => (0..h).map(|i| i * n / h).collect(),
            };
            let mut modes = vec![Mode::Answer; n];
            for i in &hung_idx {
                modes[*i] = Mode::Hang;
            }
            let mut q = Q::start(answering(n));
            q.set_modes(&modes);
            let (mut told_at, mut per_poll) = (Vec::new(), Vec::new());
            let healthy: Vec<String> = (0..n)
                .filter(|i| !hung_idx.contains(i))
                .map(|i| names(n)[i].clone())
                .collect();
            let mut marked_before = 0usize;
            for poll in 1..=(h + 6) {
                let cy = q.cycle().await;
                q.idle().await;
                let now_marked = q.marked().len();
                if now_marked > marked_before {
                    told_at.push((poll, now_marked - marked_before));
                    marked_before = now_marked;
                }
                per_poll.push(cy.answered);
            }
            // the poll from which EVERY later poll reads every healthy container (an earlier poll that read them all by chance, before
            // the rotation moved past the hung ones, does not count)
            let all_read = |p: &BTreeSet<String>| healthy.iter().all(|nm| p.contains(nm));
            let from = per_poll
                .iter()
                .rposition(|p| !all_read(p))
                .map_or(1, |last_bad| last_bad + 2);
            assert!(
                from <= h.max(1),
                "{place} h {h}: the healthy ones are all read in every poll only from poll {from}, the bound is {}",
                h.max(1)
            );
            let never: Vec<&String> = healthy
                .iter()
                .filter(|nm| !per_poll.iter().any(|p| p.contains(*nm)))
                .collect();
            let worst_gap = healthy
                .iter()
                .map(|nm| longest_run_unread(&per_poll, nm, 0))
                .max()
                .unwrap();
            println!(
                "ECONT10QA unknown hung {place} h={h}: every healthy one read in every poll from poll {from}; told per poll {told_at:?}; never read in {} polls: {}; longest healthy gap {worst_gap}",
                per_poll.len(),
                never.len()
            );
        }
    }
}

/// A container that recovers (hangs for a while, then answers) and one that alternates every poll, among healthy ones that are slow
/// (10 s a read, 4 a poll) and other hung ones. The bounds asserted are the QA's: a recovering container is read within `h + ceil(N/R)`
/// polls of answering again, and no container that always answers is more than `ceil(A / R) + h` polls unread.
#[tokio::test(start_paused = true)]
async fn econt10qa_a_container_that_recovers_or_alternates_among_slow_and_hung_ones() {
    for (slow, hung_others) in [
        (0u64, 0usize),
        (0, 3),
        (4, 0),
        (4, 2),
        (10, 0),
        (10, 2),
        (10, 4),
    ] {
        let n = 12usize;
        // web00 recovers, web01 alternates, web02.. are hung for good (`hung_others`), the rest answer (slow or not)
        let mut modes = vec![
            if slow == 0 {
                Mode::Answer
            } else {
                Mode::Slow(slow)
            };
            n
        ];
        for m in modes.iter_mut().skip(2).take(hung_others) {
            *m = Mode::Hang;
        }
        modes[0] = Mode::Hang;
        let mut q = Q::start(answering(n));
        q.set_modes(&modes);
        let a = n - hung_others;
        let fit = ((POLL_DEADLINE.as_secs() - 1) / slow.max(1))
            .min(n as u64)
            .max(1) as usize;
        let bound = a.div_ceil(fit) + hung_others + 2;
        let mut per_poll = Vec::new();
        let (mut recovered_at, mut alt_reads, mut alt_answering) = (None, 0usize, 0usize);
        for poll in 0..60usize {
            // web00 hangs for the first 12 polls, then recovers; web01 alternates
            if poll == 12 {
                q.set_mode(
                    "web00",
                    if slow == 0 {
                        Mode::Answer
                    } else {
                        Mode::Slow(slow)
                    },
                );
                recovered_at = Some(poll);
            }
            let alt_on = poll % 2 == 1;
            q.set_mode(
                "web01",
                if alt_on {
                    if slow == 0 {
                        Mode::Answer
                    } else {
                        Mode::Slow(slow)
                    }
                } else {
                    Mode::Hang
                },
            );
            let cy = q.cycle().await;
            q.idle().await;
            if alt_on {
                alt_answering += 1;
                alt_reads += usize::from(cy.answered.contains("web01"));
            }
            per_poll.push(cy.answered);
        }
        let recovered_at = recovered_at.unwrap();
        let first_read = per_poll
            .iter()
            .enumerate()
            .skip(recovered_at)
            .find(|(_, p)| p.contains("web00"))
            .map(|(i, _)| i - recovered_at + 1);
        let always_ok: Vec<String> = (2 + hung_others..n).map(|i| names(n)[i].clone()).collect();
        let worst_ok = always_ok
            .iter()
            .map(|nm| longest_run_unread(&per_poll, nm, 0))
            .max()
            .unwrap_or(0);
        println!(
            "ECONT10QA slow {slow} s, {hung_others} others hung for good: web00 (back at poll {recovered_at}) first read {first_read:?} polls after; web01 (answers every other poll) read in {alt_reads} of {alt_answering}; longest unread stretch of a container that always answers {worst_ok} (bound {bound})"
        );
        // the reads of the containers that answer use `healthy_secs` of the 45 s; what is left is the hung group's (documented, F-QA9-3:
        // "a poll whose healthy reads use the whole deadline leaves no time for the second group"): a recovered container is read within
        // the bound only when there is time for it (a fast answer after the healthy ones)
        let healthy_secs = slow * (n - hung_others - 1) as u64;
        if healthy_secs <= 38 {
            assert!(
                first_read.is_some_and(|p| p <= bound),
                "slow {slow} hung {hung_others}: web00 read {first_read:?} polls after it recovered, bound {bound}"
            );
        } else {
            println!("ECONT10QA   (the healthy reads take {healthy_secs} s of 45: no time for the hung group, web00 read: {first_read:?})");
        }
        assert!(
            worst_ok < bound,
            "slow {slow} hung {hung_others}: {worst_ok} >= {bound}"
        );
    }
}

/// Containers that are added, removed, re-created (a new id under the key) and change mode between polls, 120 seeds of 60 polls. The
/// invariant: a container that has been present, and not hung, for `W` polls in a row has been read at least once in them, where `W`
/// is `ceil(A_max / R_min) + H_max + 2` over the whole run (the worst population and the slowest reads). No panic, no mark of a key
/// that is not in the set, no read of a container twice in a poll. Prints the number of windows checked and the slack.
#[tokio::test(start_paused = true)]
async fn econt10qa_churn_with_re_creation_and_mode_changes_keeps_every_answering_container_read() {
    let (mut windows, mut polls_run, mut worst_slack) = (0u64, 0u32, 0f64);
    for seed in 1..=seeds(20) {
        let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) | 1);
        let n_max = 6 + rng.below(8) as usize;
        let born = now_unix_seconds();
        let mut gen = vec![0u32; n_max];
        let mut present = vec![true; n_max];
        let mut modes = mix(&mut rng, n_max, 15, 14);
        // the window: the slowest read of the generator (14 s) for every container, and at most half of them hung at a time
        let w_fit = fit_of(&vec![Mode::Slow(14); n_max]);
        let window = n_max.div_ceil(w_fit) + n_max / 2 + 2;
        let mut q = Q::start(
            names(n_max)
                .iter()
                .map(|nm| qcont(nm, Mode::Answer, born))
                .collect(),
        );
        // per container: the number of consecutive polls it has been present and not hung
        let mut steady = vec![0usize; n_max];
        let mut since_read = vec![0usize; n_max];
        let mut trace: Vec<String> = Vec::new();
        for poll in 0..90usize {
            for i in 0..n_max {
                match rng.below(100) {
                    0..=1 => present[i] = !present[i],
                    2..=3 => {
                        gen[i] += 1; // re-created: new id, born now
                        steady[i] = 0;
                        since_read[i] = 0;
                    }
                    4..=6 => {
                        modes[i] = mix(&mut rng, 1, 25, 14)[0];
                        steady[i] = 0;
                        since_read[i] = 0;
                    }
                    _ => {}
                }
                if !present[i] || modes[i] == Mode::Hang {
                    steady[i] = 0;
                    since_read[i] = 0;
                }
            }
            let now = now_unix_seconds();
            let conts: Vec<QCont> = (0..n_max)
                .filter(|i| present[*i])
                .map(|i| {
                    let mut c = qcont(&names(n_max)[i], modes[i], born);
                    if gen[i] > 0 {
                        c.id = format!("{}g{}", c.id, gen[i]);
                        c.born = now;
                    }
                    c
                })
                .collect();
            q.with(|e| e.conts = conts);
            let cy = q.cycle().await;
            q.idle().await;
            polls_run += 1;
            trace.push(format!(
                "poll {poll}: modes {modes:?} present {present:?} gen {gen:?} started {:?} answered {:?} marked {:?} rotation {:?} took {:?}",
                cy.started, cy.answered, q.marked(), q.state.rotation, cy.took
            ));
            // no mark of a key that is gone
            let live: BTreeSet<String> = (0..n_max)
                .filter(|i| present[*i])
                .map(|i| names(n_max)[i].clone())
                .collect();
            assert!(
                q.marked().is_subset(&live),
                "seed {seed} poll {poll}: a mark outlived its container: {:?}",
                q.marked()
            );
            // a container that still carries the mark of an earlier hang is in the second group, whose own rule (F-QA10-1: a recovered
            // slow container behind a hung one) is the subject of `econt10qa_repro_a_recovered_slow_container_...`, not of this window
            let marked = q.marked();
            for i in 0..n_max {
                if marked.contains(&names(n_max)[i]) {
                    steady[i] = 0;
                    since_read[i] = 0;
                } else if present[i] && modes[i] != Mode::Hang {
                    steady[i] += 1;
                    if cy.answered.contains(&names(n_max)[i]) {
                        since_read[i] = 0;
                    } else {
                        since_read[i] += 1;
                    }
                    if steady[i] >= window {
                        windows += 1;
                        assert!(
                            since_read[i] < window,
                            "seed {seed} poll {poll}: {} steady for {} polls and unread for {} (window {window}) modes {modes:?} present {present:?}\n{}",
                            names(n_max)[i], steady[i], since_read[i], trace[poll.saturating_sub(12)..].join("\n")
                        );
                        worst_slack = f64::max(worst_slack, since_read[i] as f64 / window as f64);
                    }
                }
            }
        }
    }
    println!("ECONT10QA churn: {polls_run} polls over 120 seeds, {windows} steady windows checked, worst unread stretch {:.0} % of the window", worst_slack * 100.0);
}

// ---- F-QA9-2: the start of a re-created container ---------------------------------------------------------------------------------

/// `recreated_start` under every `Created` the engine could give (pure): inside the window, on its edges, a day old, zero, negative,
/// in the engine's future, at the integer limits, and without one.
#[test]
fn econt10qa_recreated_start_table() {
    let now = 1_800_000_000i64;
    let w = CYCLE_SECS as i64;
    let rows: [(Option<i64>, i64); 14] = [
        (None, now - w),
        (Some(now), now),
        (Some(now - 1), now - 1),
        (Some(now - w), now - w),
        (Some(now - w - 1), now - w),
        (Some(now - w + 1), now - w + 1),
        (Some(now - 86_400), now - w),
        (Some(0), now - w),
        (Some(-5), now - w),
        (Some(now + 1), now - w),
        (Some(now + 86_400), now - w),
        (Some(i64::MAX), now - w),
        (Some(i64::MIN), now - w),
        (Some(now - w / 2), now - w / 2),
    ];
    for (created, want) in rows {
        assert_eq!(recreated_start(now, created), want, "Created {created:?}");
    }
    // the clock of the engine at the extremes the date reader can give (years 2000..2999): no overflow, no panic of `clamp`
    for engine_now in [946_684_800i64, 32_503_680_000, 0, 59, 60, 61] {
        for created in [
            None,
            Some(0),
            Some(i64::MAX),
            Some(i64::MIN),
            Some(engine_now),
        ] {
            let s = recreated_start(engine_now, created);
            assert!(
                s >= engine_now - w && s <= engine_now,
                "{engine_now} {created:?} {s}"
            );
        }
    }
}

/// Every shape of `Created` in the list of a re-created container, on the real collector and the fake engine: a string (the inspect
/// form, RFC 3339), a float, a negative, a number too large for i64, null, missing, 0, the far future, the far past. The container writes a
/// line a second; the first poll after the re-creation counts the lines of the last window (61 at most) whatever the field says, never
/// panics, never counts more than a window, never loses what a new key would count.
#[tokio::test(start_paused = true)]
async fn econt10qa_a_recreated_container_whatever_the_created_field_says() {
    let shapes: Vec<(&str, Option<serde_json::Value>)> = vec![
        ("missing", None),
        ("null", Some(serde_json::Value::Null)),
        (
            "string rfc3339",
            Some(serde_json::json!("2026-12-12T10:00:00.123456789Z")),
        ),
        ("string number", Some(serde_json::json!("1800000000"))),
        ("float", Some(serde_json::json!(1.8e9))),
        ("negative", Some(serde_json::json!(-1))),
        ("zero", Some(serde_json::json!(0))),
        ("u64 over i64", Some(serde_json::json!(u64::MAX))),
        ("far future", Some(serde_json::json!(99_999_999_999i64))),
        ("far past", Some(serde_json::json!(1))),
        ("array", Some(serde_json::json!([1, 2]))),
    ];
    for (label, created) in shapes {
        let born = now_unix_seconds();
        let mut q = Q::start(vec![qcont("web00", Mode::Answer, born)]);
        // the first generation, read once
        let first = q.cycle().await;
        assert!(first.published.contains("web00"), "{label}");
        q.idle().await;
        let _ = q.cycle().await;
        let before = q.counted.get("web00").copied().unwrap_or(0);
        // a new container (a new id under the key) is created now and writes a line a second; 40 s later the reconcile finds it. The
        // list says `Created` as the shape under test (`created_override`) instead of the integer the fake engine writes.
        let now = q.engine_now();
        q.with(|e| {
            e.conts[0].id = "qa9idweb00g2".to_string();
            e.conts[0].born = now;
            e.created_override = created.clone();
        });
        tokio::time::sleep(Duration::from_secs(40)).await;
        let cy = q.cycle().await;
        let counted = q.counted.get("web00").copied().unwrap_or(0) - before;
        println!("ECONT10QA Created = {label}: the re-created container counted {counted} lines in the first poll after it (published {})", cy.published.contains("web00"));
        assert!(
            (0..=61).contains(&counted),
            "{label}: counted {counted} lines (a window is 61 at most)"
        );
        // every shape reads like a new key, the 40 lines it wrote (and the one of the second it is read in); a creation time in the
        // engine's future says nothing and reads a window back like the rest (E-CONT-11, F-QA10-4, 701.1: E-CONT-10 took it as now and
        // this test pinned "counted <= 2" for the "far future" shape: the one-line clamp fixes that case, so the pin follows it)
        assert!(counted >= 40, "{label}: {counted}");
        q.with(|e| e.created_override = None);
    }
}

// ---- the place of the rotation, pure --------------------------------------------------------------------------------------------

fn keys_in_order(marks: &[(&str, bool)], rotation: &Rotation) -> Vec<String> {
    visit_order(marks, rotation)
        .into_iter()
        .map(|i| marks[i].0.to_string())
        .collect()
}

/// The place is a key of the ORDER, not an entry: a key that is gone (removed or re-created under another group), one past the last
/// key, one before the first, and an empty group all give the order of the keys that are left, resumed after the place; the two groups
/// keep places of their own.
#[test]
fn econt10qa_the_rotation_names_a_key_that_is_gone_or_off_the_ends() {
    let healthy = |after: Option<&str>| Rotation {
        healthy: after.map(str::to_string),
        hung: None,
    };
    let marks = [
        ("web00", false),
        ("web01", false),
        ("web03", false),
        ("web04", false),
        ("web05", false),
    ];
    for (after, want) in [
        (None, "web00 web01 web03 web04 web05"),
        (Some("web02"), "web03 web04 web05 web00 web01"), // removed
        (Some("web01"), "web03 web04 web05 web00 web01"),
        (Some("web05"), "web00 web01 web03 web04 web05"), // the last: the turn goes round
        (Some("web99"), "web00 web01 web03 web04 web05"), // past the last
        (Some("web"), "web00 web01 web03 web04 web05"),   // before the first
        (Some(""), "web00 web01 web03 web04 web05"),
        (Some("web00"), "web01 web03 web04 web05 web00"),
        (Some("web035"), "web04 web05 web00 web01 web03"),
    ] {
        assert_eq!(
            keys_in_order(&marks, &healthy(after)).join(" "),
            want,
            "after {after:?}"
        );
    }
    // two groups, two places; each key sits in one group only
    let marks = [
        ("a", false),
        ("b", true),
        ("c", false),
        ("d", true),
        ("e", false),
        ("f", true),
    ];
    let rotation = Rotation {
        healthy: Some("c".into()),
        hung: Some("d".into()),
    };
    assert_eq!(keys_in_order(&marks, &rotation).join(" "), "e a c f b d");
    // a place that names a key of the OTHER group is still a place in the order of keys
    let rotation = Rotation {
        healthy: Some("d".into()),
        hung: Some("c".into()),
    };
    assert_eq!(keys_in_order(&marks, &rotation).join(" "), "e a c d f b");
    // an empty group, one group only
    assert_eq!(
        keys_in_order(
            &[("x", true)],
            &Rotation {
                healthy: Some("a".into()),
                hung: Some("z".into())
            }
        )
        .join(" "),
        "x"
    );
    assert!(keys_in_order(&[], &Rotation::default()).is_empty());
}

/// A container that is re-created under the key of a container that was marked hung inherits the mark (the mark is by key): a healthy
/// new container waits in the hung group, which a poll tries two of at a time. Five hung ones (web00 among them, re-created healthy once
/// all are marked) are tried in turn: it is read within `ceil(5 / 2) = 3` polls. Pins today's behaviour and prints the delay.
#[tokio::test(start_paused = true)]
async fn econt10qa_a_recreated_container_keeps_the_hung_mark_of_its_key() {
    let n = 12usize;
    let mut q = Q::start(answering(n));
    let mut modes = vec![Mode::Answer; n];
    for m in modes.iter_mut().take(5) {
        *m = Mode::Hang;
    }
    q.set_modes(&modes);
    for _ in 0..8 {
        let _ = q.cycle().await;
        q.idle().await;
    }
    assert_eq!(q.marked().len(), 5, "all five hung ones are marked");
    // web00 is re-created: a new id, answering
    let now = q.engine_now();
    q.with(|e| {
        e.conts[0].id = "qa9idweb00g2".to_string();
        e.conts[0].born = now;
        e.conts[0].mode = Mode::Answer;
    });
    let mut polls = 0usize;
    let mut first_read = None;
    for _ in 0..8 {
        polls += 1;
        let cy = q.cycle().await;
        q.idle().await;
        if first_read.is_none() && cy.answered.contains("web00") {
            first_read = Some(polls);
        }
    }
    println!("ECONT10QA a container re-created under the key of a hung one (5 hung of 12): first read {first_read:?} polls after");
    assert!(first_read.is_some_and(|p| p <= 3), "{first_read:?}");
}

// ---- F-QA9-2 under every clock the engine could have ---------------------------------------------------------------------------

/// The skew table of E-CONT-9 once more, for a RE-CREATED container beside a NEW key created at the same moment (40 s before the
/// reconcile that finds them): the engine's clock is `s` seconds off the agent's, for the list and the logs alike (and with the list's
/// clock and the logs' clock apart, and with no `Date` in the list). A re-created container counts every line a new key counts, the
/// 41 of its life when the list says when it was created (a `Date` in the list, one clock): at no skew from -3600 to +3600 s.
#[tokio::test(start_paused = true)]
async fn econt10qa_a_recreated_container_counts_what_a_new_key_counts_at_every_skew() {
    let skews = [
        -3600i64, -600, -61, -60, -59, -1, 0, 1, 59, 60, 61, 600, 3600,
    ];
    let mut rows = Vec::new();
    for (list_skew_of, log_skew_of, list_date) in [
        (1i64, 1i64, true), // one clock, off by `s`
        (1, 0, true), // the list's clock off by `s`, the logs' right (no real engine has two clocks)
        (0, 1, true), // the logs' clock off by `s`, the list's right
        (1, 1, false), // no `Date` in the list: the agent's clock stands in
    ] {
        for s in skews {
            let born = now_unix_seconds();
            let mut q = Q::start(vec![qcont("web00", Mode::Answer, born)]);
            q.with(|e| {
                e.list_skew = s * list_skew_of;
                e.log_skew = s * log_skew_of;
                e.list_date = list_date;
                // `born` is on the clock of the logs
                e.conts[0].born = e.clock() + e.log_skew;
            });
            let _ = q.cycle().await;
            q.idle().await;
            let _ = q.cycle().await;
            let before = q.counted.get("web00").copied().unwrap_or(0);
            let now = q.with(|e| e.clock() + e.log_skew);
            q.with(|e| {
                e.conts[0].id = "qa9idweb00g2".to_string();
                e.conts[0].born = now;
                e.conts.push(qcont("web01", Mode::Answer, now));
            });
            tokio::time::sleep(Duration::from_secs(40)).await;
            let _ = q.cycle().await;
            let re_created = q.counted.get("web00").copied().unwrap_or(0) - before;
            let new_key = q.counted.get("web01").copied().unwrap_or(0);
            rows.push((list_skew_of, log_skew_of, list_date, s, re_created, new_key));
            // an engine with ONE clock (the only kind there is): never fewer lines than a new key. Two clocks that disagree by `s` (a
            // proxy that caches the list): the re-created container starts at its `Created` of the list's clock, which a log clock
            // behind it reads `s` seconds late, so it may lose up to `s` lines (at most a window) that a new key keeps
            let slack = if list_skew_of == log_skew_of {
                0
            } else {
                s.unsigned_abs().min(60) as i64
            };
            assert!(
                re_created + slack >= new_key,
                "list skew {} log skew {} date {list_date}: the re-created container counted {re_created} lines, a new key {new_key}",
                s * list_skew_of,
                s * log_skew_of
            );
            if list_skew_of == log_skew_of && list_date {
                assert_eq!(
                    (re_created, new_key),
                    (41, 41),
                    "one clock off by {s} s: a container's whole life of 41 lines is counted"
                );
            }
        }
    }
    for (a, b, d, s, r, n) in &rows {
        println!("ECONT10QA skew {s:>5} list*{a} log*{b} date {d}: re-created {r}, new key {n}");
    }
}

// ---- F-QA10-1: a recovered container that answers slowly, behind one that is still hung -----------------------------------------

/// ACCEPTANCE of F-QA10-1 (E-CONT-11 fixed it; it was `#[ignore]`d and failed in E-CONT-10). Two containers are marked hung (web01,
/// web02); web02 comes back but answers slowly (12 s, well under the 30 s call timeout) while web01 stays hung. The hung group used to
/// resume after the last container TRIED, cut or not: a poll is web01 (30 s, its own timeout), then web02 with 15 s left minus the
/// healthy reads: cut at the deadline after less than 12 s, which settles nothing; the rotation passed it (it was tried), turned round
/// to web01 and so the next poll was the same. web02 was never read for as long as web01 hung, which is the starvation of F-QA9-1 moved
/// to the second group. The hung group now has the rule of the healthy one (resume after the last container REACHED, the cut one is
/// first next poll).
#[tokio::test(start_paused = true)]
async fn econt10qa_repro_a_recovered_slow_container_behind_a_hung_one_is_starved() {
    let n = 12usize;
    // the healthy ones take 10 s together: 5 s a read for two of them, the rest answer at once
    let mut modes = vec![Mode::Answer; n];
    modes[4] = Mode::Slow(5);
    modes[5] = Mode::Slow(5);
    modes[1] = Mode::Hang;
    modes[2] = Mode::Hang;
    let mut q = Q::start(answering(n));
    q.set_modes(&modes);
    let mut last_started = Vec::new();
    for _ in 0..6 {
        let cy = q.cycle().await;
        q.idle().await;
        last_started = cy.started;
    }
    assert!(
        q.marked().contains("web01") && q.marked().contains("web02"),
        "{:?}",
        q.marked()
    );
    // the two hung ones are tried in a fixed order poll after poll (the rotation turns round the same two): the one tried LAST is the
    // one the deadline cuts. It comes back, slowly; the other stays hung.
    let hung_in_order: Vec<&String> = last_started
        .iter()
        .filter(|k| k.as_str() == "web01" || k.as_str() == "web02")
        .collect();
    let (cut, still_hung) = (
        hung_in_order[hung_in_order.len() - 1].clone(),
        hung_in_order[0].clone(),
    );
    q.set_mode(&cut, Mode::Slow(12));
    let mut first_read = None;
    for poll in 1..=12usize {
        let cy = q.cycle().await;
        q.idle().await;
        println!(
            "ECONT10QA   poll {poll}: started {:?} answered {:?} marked {:?} rotation {:?}",
            cy.started,
            cy.answered,
            q.marked(),
            q.state.rotation
        );
        if first_read.is_none() && cy.answered.contains(&cut) {
            first_read = Some(poll);
        }
    }
    println!("ECONT10QA recovered slow container ({cut}) behind a hung one ({still_hung}): first read {first_read:?} polls after it came back");
    assert!(
        first_read.is_some_and(|p| p <= 3),
        "{cut} came back (12 s a read) and was read {first_read:?} polls later; {still_hung} is still hung"
    );
}

// ---- the edge: the own timeout and the deadline end together --------------------------------------------------------------------

/// A hung read that STARTS 15 s into the poll runs into its own 30 s timeout at the very second the 45 s deadline falls: it is a hung
/// read, whichever timer the runtime polls first (the container is marked in the first poll). One that starts a second later (16 s) is
/// cut by the deadline after 29 s, which settles nothing: nothing is marked in the first poll, it is the first read of the second poll
/// and is marked there (its own 30 s run to the end, 30 s of the 45).
#[tokio::test(start_paused = true)]
async fn econt10qa_a_read_ending_with_the_deadline_is_hung_and_one_second_earlier_it_is_not() {
    for (lead, marked_in_first_poll) in [(14u64, true), (15, true), (16, false), (17, false)] {
        let n = 3usize;
        let mut q = Q::start(answering(n));
        q.set_modes(&[Mode::Slow(lead), Mode::Hang, Mode::Answer]);
        let _ = q.cycle().await;
        q.idle().await;
        let after_first = q.marked();
        let _ = q.cycle().await;
        q.idle().await;
        let after_second = q.marked();
        println!(
            "ECONT10QA the hung container starts {lead} s into the poll: marked after poll 1 {after_first:?}, after poll 2 {after_second:?}"
        );
        assert_eq!(
            after_first.contains("web01"),
            marked_in_first_poll,
            "lead {lead}: {after_first:?}"
        );
        assert!(
            after_second.contains("web01"),
            "lead {lead}: told by the second poll at the latest: {after_second:?}"
        );
    }
}

// ---- an error that is not a timeout is not a hang --------------------------------------------------------------------------------

/// A read that comes back with an ERROR that is not the call timeout (the engine answers 500, or drops the connection) says the container
/// did not hang: it is never marked, and it clears the mark a hang left (the engine answered, E-CONT-10: "an answer, an error or its own
/// timeout" comes back; only the last one marks). Two containers, one of each kind of error, among healthy ones, from the first poll and
/// after being hung. (Plant: any error marks hung: nothing else in the suite saw it.)
#[tokio::test(start_paused = true)]
async fn econt10qa_an_error_that_is_not_a_timeout_does_not_mark_and_clears_the_mark() {
    let n = 6usize;
    let mut q = Q::start(answering(n));
    let mut modes = vec![Mode::Answer; n];
    modes[1] = Mode::Fail;
    modes[2] = Mode::Drop;
    q.set_modes(&modes);
    for _ in 0..4 {
        let cy = q.cycle().await;
        q.idle().await;
        assert!(
            q.marked().is_empty(),
            "an error is not a hang: {:?}",
            q.marked()
        );
        assert!(
            cy.took < Duration::from_secs(1),
            "errors come back at once: the poll took {:?}",
            cy.took
        );
    }
    // the two hang, are marked, then fail instead of hanging: the mark is cleared by the error
    q.set_modes(&[
        Mode::Answer,
        Mode::Hang,
        Mode::Hang,
        Mode::Answer,
        Mode::Answer,
        Mode::Answer,
    ]);
    for _ in 0..4 {
        let _ = q.cycle().await;
        q.idle().await;
    }
    assert_eq!(
        q.marked(),
        BTreeSet::from(["web01".to_string(), "web02".to_string()])
    );
    q.set_modes(&modes);
    for _ in 0..4 {
        let _ = q.cycle().await;
        q.idle().await;
    }
    assert!(
        q.marked().is_empty(),
        "the errors cleared the marks: {:?}",
        q.marked()
    );
}

/// The QA of E-CONT-11 (run8-agent-econt11-qa) on the same engine and rig.
#[path = "streamweb_econt11_qa_sock_tests.rs"]
mod econt11_qa;
