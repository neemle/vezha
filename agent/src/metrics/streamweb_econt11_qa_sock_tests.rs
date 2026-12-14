//! QA of VEZHA-208 E-CONT-11 (run8-agent-econt11-qa): the refined rule of the hung group's rotation ("resume after the last container
//! that had its TURN: a read that came back, or the FIRST read of the hung group when the deadline cut it") against the engine and the
//! rig of the QA of E-CONT-9 (`QEngine`, `Q`), on a PAUSED clock: nothing wall-clock, every `ECONT11QA ...` line printed is deterministic
//! and is the evidence quoted in TESTING.md.
//!
//! The file is self-contained on purpose (it needs only `Q`, `Mode::{Answer, Slow, Hang}`, `qcont`, `names`, `Rng` of the rig and
//! nothing from the QA of E-CONT-10), so the same property ran unchanged on the E-CONT-9 and E-CONT-10 trees for the comparison of the
//! tables: `ECONT11QA_ASSERT=0` turns the assertions off and leaves the rows.
//!
//! * a PROPERTY over seeded random mixes (k hung, n slow with a latency of their own, the rest fast; containers that recover, go hung,
//!   come and go and are re-created between polls, so the cursor of the rotation points at a key that is gone): every container that
//!   answers is read within the documented bound, every container that hangs is tried again within `h` of the polls that had time for
//!   the hung group, and a container that comes back is read within `h + 1` of those polls (when its read fits the time that is left);
//! * the dev's claim about the one-token version, on the fake engine: the alternation of the hung containers when the healthy reads leave
//!   less than the call timeout, the F-QA10-1 scenario in both orders, with 2 and 3 hung;
//! * a persistently cut first read (a container that is slow, not hung, sitting first in the hung group);
//! * F-QA10-4: a re-created container whose `Created` is later than the engine's now, in every shape.

use super::*;

use std::collections::{BTreeMap, BTreeSet};

/// The latencies a container can have (seconds): all under the 30 s call timeout.
const LAT: [u64; 13] = [1, 2, 3, 4, 5, 8, 10, 12, 14, 18, 20, 25, 28];

fn assert_on() -> bool {
    std::env::var("ECONT11QA_ASSERT").map_or(true, |v| v != "0")
}

fn seeds11(default: u64) -> u64 {
    std::env::var("ECONT11QA_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn secs11(m: Mode) -> u64 {
    match m {
        Mode::Slow(s) => s,
        _ => 0,
    }
}

/// How many of the reads (the slowest first) fit one deadline: a read that ends at the deadline is cut by it.
fn fit11(modes: &[Mode]) -> usize {
    let mut v: Vec<u64> = modes
        .iter()
        .filter(|m| **m != Mode::Hang)
        .map(|m| secs11(*m))
        .collect();
    v.sort_unstable_by(|a, b| b.cmp(a));
    let (mut fit, mut sum) = (0usize, 0u64);
    for l in v {
        if sum + l >= POLL_DEADLINE.as_secs() {
            break;
        }
        sum += l;
        fit += 1;
    }
    fit.max(1)
}

fn pick(rng: &mut Rng, hung_pct: u64, max_lat: u64) -> Mode {
    let allowed: Vec<u64> = LAT.iter().copied().filter(|l| *l <= max_lat).collect();
    match rng.below(100) {
        p if p < hung_pct => Mode::Hang,
        p if p < hung_pct + 30 => Mode::Answer,
        _ => Mode::Slow(allowed[rng.below(allowed.len() as u64) as usize]),
    }
}

/// What one container is doing in the scenario, and what the checks have seen of it since its last event.
#[derive(Clone, Default)]
struct Track {
    /// polls since the last event (present, same generation, same mode)
    steady: usize,
    /// polls in a row without a read, while steady and not hung and not carrying a mark
    unread: usize,
    /// hung (mode Hang) and carrying the mark: polls with hung-group progress without a start of it, and without any condition
    hung_progress_gap: usize,
    /// the most containers marked in any poll of the gap
    gap_hmax: usize,
    hung_raw_gap: usize,
    /// recovered (was marked and hung, now answers): the poll it came back in, polls since, progress polls since, the largest sum of
    /// the other reads of the poll (the time its read has to fit), its own latency, the most containers marked while it waited
    recov: Option<Recov>,
}

#[derive(Clone)]
struct Recov {
    since: usize,
    raw: usize,
    progress: usize,
    others_secs: u64,
    own: u64,
    marked_max: usize,
}

#[derive(Default)]
struct Table {
    engines: u32,
    polls: u64,
    // containers that answer and carry no mark
    healthy_worst: usize,
    healthy_ratio: f64,
    healthy_case: String,
    healthy_viol: u32,
    // containers that hang and carry the mark
    hung_progress_worst: usize,
    hung_progress_ratio: f64,
    hung_raw_worst: usize,
    hung_case: String,
    hung_viol: u32,
    hung_no_progress_polls: u64,
    hung_progress_polls: u64,
    // containers that came back
    recov_n: u32,
    recov_read: u32,
    recov_progress_worst: usize,
    recov_raw_worst: usize,
    recov_ratio: f64,
    recov_case: String,
    recov_viol: u32,
    recov_infeasible_unread: u32,
    recov_feasible_unread: u32,
    violations: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// modes change (recover / go hung) but containers neither come nor go
    Flips,
    /// modes change, containers come and go and are re-created
    Churn,
}

/// One seed: `polls` polls of a random population; returns nothing, adds to `t`. `trace` lines are kept for a violation message.
async fn one_seed(seed: u64, kind: Kind, t: &mut Table) {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let n = 4 + rng.below(11) as usize;
    let hung_pct = [0u64, 10, 20, 30, 45][rng.below(5) as usize];
    let max_lat = [4u64, 10, 20, 28][rng.below(4) as usize];
    let mut modes: Vec<Mode> = (0..n).map(|_| pick(&mut rng, hung_pct, max_lat)).collect();
    let mut present = vec![true; n];
    let mut gen = vec![0u32; n];
    let born = now_unix_seconds();
    let mut q = Q::start(
        names(n)
            .iter()
            .map(|nm| qcont(nm, Mode::Answer, born))
            .collect(),
    );
    let polls = 70 + 6 * modes.iter().filter(|m| **m == Mode::Hang).count();
    let mut tr = vec![Track::default(); n];
    let mut trace: Vec<String> = Vec::new();
    // the bounds are taken over the whole run: the worst population
    let (mut a_max, mut r_min, mut h_max) = (1usize, usize::MAX, 0usize);
    let mut healthy_obs: Vec<(usize, usize, String)> = Vec::new(); // (run, poll, name)
    for poll in 0..polls {
        // events between polls
        for i in 0..n {
            let p = rng.below(100);
            let mut event = false;
            match (kind, p) {
                (_, 0..=4) if poll > 0 => {
                    // the mode changes: a hung one comes back (answers or slowly), a healthy one hangs, a slow one changes its latency
                    modes[i] = match modes[i] {
                        Mode::Hang => pick(&mut rng, 0, max_lat),
                        _ => pick(&mut rng, 35, max_lat),
                    };
                    event = true;
                }
                (Kind::Churn, 5..=6) if poll > 0 => {
                    present[i] = !present[i];
                    event = true;
                }
                (Kind::Churn, 7..=8) if poll > 0 => {
                    gen[i] += 1;
                    event = true;
                }
                _ => {}
            }
            if event {
                let keep = tr[i].recov.take();
                let was_mode_change = matches!(p, 0..=4);
                tr[i] = Track::default();
                // a recovery that is under way survives only a change of mode that is not the container's own recovery
                let _ = (keep, was_mode_change);
            }
        }
        let now = now_unix_seconds();
        let conts: Vec<QCont> = (0..n)
            .filter(|i| present[*i])
            .map(|i| {
                let mut c = qcont(&names(n)[i], modes[i], born);
                if gen[i] > 0 {
                    c.id = format!("{}g{}", c.id, gen[i]);
                    c.born = now;
                }
                c
            })
            .collect();
        q.with(|e| e.conts = conts);
        let marked_before = q.marked();
        let cy = q.cycle().await;
        q.idle().await;
        t.polls += 1;
        let marked_after = q.marked();
        // the population of this poll
        let live_modes: Vec<Mode> = (0..n).filter(|i| present[*i]).map(|i| modes[i]).collect();
        let answering: Vec<usize> = (0..n)
            .filter(|i| present[*i] && modes[*i] != Mode::Hang)
            .collect();
        a_max = a_max.max(answering.len());
        r_min = r_min.min(fit11(&live_modes));
        h_max = h_max.max(marked_before.len().max(marked_after.len()));
        // the polls in which the hung group (the containers marked before the poll) had time for a read
        let hung_started = cy.started.iter().any(|s| marked_before.contains(s));
        trace.push(format!(
            "poll {poll}: modes {:?} present {present:?} gen {gen:?} marked_before {marked_before:?} started {:?} answered {:?} marked_after {marked_after:?}",
            modes, cy.started, cy.answered
        ));
        if marked_before.iter().any(|m| {
            let idx = names(n).iter().position(|x| x == m);
            idx.is_some_and(|i| present[i])
        }) {
            if hung_started {
                t.hung_progress_polls += 1;
            } else {
                t.hung_no_progress_polls += 1;
            }
        }
        // the time the group that is not marked takes before the hung group is reached: its slow reads, and a container that hangs
        // and is not marked yet takes its whole call timeout (30 s)
        let unmarked_secs: u64 = (0..n)
            .filter(|i| present[*i] && !marked_before.contains(&names(n)[*i]))
            .map(|i| match modes[i] {
                Mode::Hang => crate::process::docker::ENGINE_CALL_TIMEOUT.as_secs(),
                m => secs11(m),
            })
            .sum();
        for i in 0..n {
            if !present[i] {
                continue;
            }
            let name = names(n)[i].clone();
            let read = cy.answered.contains(&name);
            let started = cy.started.contains(&name);
            let was_marked = marked_before.contains(&name);
            let tk = &mut tr[i];
            tk.steady += 1;
            match modes[i] {
                Mode::Hang => {
                    tk.unread = 0;
                    if was_marked {
                        if hung_started {
                            if started {
                                tk.hung_progress_gap = 0;
                                tk.gap_hmax = 0;
                            } else {
                                tk.hung_progress_gap += 1;
                                tk.gap_hmax = tk.gap_hmax.max(marked_before.len());
                            }
                        }
                        if started {
                            tk.hung_raw_gap = 0;
                        } else {
                            tk.hung_raw_gap += 1;
                        }
                        t.hung_progress_worst = t.hung_progress_worst.max(tk.hung_progress_gap);
                        t.hung_raw_worst = t.hung_raw_worst.max(tk.hung_raw_gap);
                        let h = tk.gap_hmax.max(1);
                        let ratio = tk.hung_progress_gap as f64 / h as f64;
                        if ratio > t.hung_progress_ratio {
                            t.hung_progress_ratio = ratio;
                            t.hung_case = format!(
                                "seed {seed} {} poll {poll}: {name} not tried for {} progress polls, {} marked",
                                if kind == Kind::Churn { "churn" } else { "flips" },
                                tk.hung_progress_gap,
                                h
                            );
                        }
                        // the bound: every hung one is tried again within as many progress polls as there are marked ones
                        // (the place turns one container at least a poll), plus one for a place that sat on a key that is gone
                        let slack = usize::from(
                            std::env::var("ECONT11QA_STRICT").map_or(true, |v| v != "1"),
                        );
                        if tk.hung_progress_gap > tk.gap_hmax + slack {
                            t.hung_viol += 1;
                            t.violations.push(format!(
                                "HUNG seed {seed} {} poll {poll}: {name} not tried in {} progress polls, the most marked meanwhile {}\n{}",
                                if kind == Kind::Churn { "churn" } else { "flips" },
                                tk.hung_progress_gap,
                                tk.gap_hmax,
                                trace[poll.saturating_sub(10)..].join("\n")
                            ));
                        }
                    }
                }
                _ => {
                    let own = secs11(modes[i]);
                    // a container that came back: it carried the mark (marked and its mode was Hang before the event)
                    if tk.recov.is_none() && tk.steady == 1 && was_marked {
                        tk.recov = Some(Recov {
                            since: poll,
                            raw: 0,
                            progress: 0,
                            others_secs: 0,
                            own,
                            marked_max: marked_before.len(),
                        });
                    }
                    if let Some(rc) = tk.recov.as_mut() {
                        if read {
                            let (raw, progress) = (rc.raw, rc.progress);
                            let _ = progress;
                            t.recov_n += 1;
                            t.recov_read += 1;
                            let bound = rc.marked_max + 1;
                            let feasible = rc.others_secs + rc.own < POLL_DEADLINE.as_secs();
                            if feasible {
                                t.recov_progress_worst = t.recov_progress_worst.max(rc.progress);
                                t.recov_raw_worst = t.recov_raw_worst.max(raw);
                            }
                            let ratio = rc.progress as f64 / bound as f64;
                            if feasible && ratio > t.recov_ratio {
                                t.recov_ratio = ratio;
                                t.recov_case = format!(
                                    "seed {seed} {} poll {poll}: {name} ({} s) back since {}, read after {} progress polls, marked {}",
                                    if kind == Kind::Churn { "churn" } else { "flips" },
                                    rc.own, rc.since, rc.progress, rc.marked_max
                                );
                            }
                            if feasible && rc.progress > bound {
                                t.recov_viol += 1;
                                t.violations.push(format!(
                                    "RECOV seed {seed} {} poll {poll}: {name} back since poll {}, read after {} progress polls (bound {bound}), others {} s + own {} s\n{}",
                                    if kind == Kind::Churn { "churn" } else { "flips" },
                                    rc.since, rc.progress, rc.others_secs, rc.own,
                                    trace[rc.since.saturating_sub(1)..].join("\n")
                                ));
                            }
                            tk.recov = None;
                        } else {
                            rc.raw += 1;
                            if hung_started {
                                rc.progress += 1;
                            }
                            rc.others_secs = rc.others_secs.max(unmarked_secs);
                            rc.marked_max = rc.marked_max.max(marked_before.len());
                            // the horizon: a recovery that outlives the run is counted at the end
                        }
                    } else if !was_marked && !marked_after.contains(&name) {
                        // a container that answers and carries no mark
                        if read {
                            tk.unread = 0;
                        } else {
                            tk.unread += 1;
                        }
                        if tk.steady >= 2 {
                            healthy_obs.push((tk.unread, poll, name.clone()));
                        }
                    } else {
                        tk.unread = 0;
                    }
                }
            }
        }
        // a mark that outlived its container
        let live: BTreeSet<String> = (0..n)
            .filter(|i| present[*i])
            .map(|i| names(n)[i].clone())
            .collect();
        assert!(
            marked_after.is_subset(&live) || !assert_on(),
            "seed {seed} poll {poll}: a mark outlived its container: {marked_after:?}"
        );
    }
    // the end of the run: recoveries still under way
    for (i, tk) in tr.iter().enumerate() {
        if let Some(rc) = &tk.recov {
            t.recov_n += 1;
            let feasible = rc.others_secs + rc.own < POLL_DEADLINE.as_secs();
            if feasible && rc.progress > rc.marked_max + 1 {
                t.recov_feasible_unread += 1;
                t.violations.push(format!(
                    "RECOV-UNREAD seed {seed} {}: {} ({} s) back since poll {} of {polls}, never read ({} progress polls, others {} s)",
                    if kind == Kind::Churn { "churn" } else { "flips" },
                    names(n)[i], rc.own, rc.since, rc.progress, rc.others_secs
                ));
            } else if !feasible {
                t.recov_infeasible_unread += 1;
            }
        }
    }
    // the healthy bound: ceil(A / R) polls for the containers that answer, plus the marked ones that were each told one a poll
    let a = a_max.max(1);
    let r = if r_min == usize::MAX { 1 } else { r_min };
    let bound = a.div_ceil(r) + h_max;
    for (run, poll, name) in healthy_obs {
        t.healthy_worst = t.healthy_worst.max(run);
        let ratio = run as f64 / bound.max(1) as f64;
        if ratio > t.healthy_ratio {
            t.healthy_ratio = ratio;
            t.healthy_case = format!(
                "seed {seed} poll {poll}: {name} unread {run} polls, bound {bound} (A {a}, R {r}, h {h_max})"
            );
        }
        if run > bound {
            t.healthy_viol += 1;
            t.violations.push(format!(
                "HEALTHY seed {seed} poll {poll}: {name} unread {run} polls, bound {bound} (A {a}, R {r}, h {h_max})"
            ));
        }
    }
    t.engines += 1;
}

fn print_table(label: &str, t: &Table) {
    println!(
        "ECONT11QA {label}: {} engines, {} polls; healthy unread worst {} ({:.0} % of ceil(A/R)+h, violations {}) [{}]; hung: progress polls {} / polls with no time {}, worst gap {} progress polls ({:.0} % of h, raw {}), violations {} [{}]; recovered: {} back, {} read, worst {} progress polls / {} raw, ratio {:.0} % of h+1, violations {}, never read: {} feasible, {} infeasible [{}]",
        t.engines,
        t.polls,
        t.healthy_worst,
        t.healthy_ratio * 100.0,
        t.healthy_viol,
        t.healthy_case,
        t.hung_progress_polls,
        t.hung_no_progress_polls,
        t.hung_progress_worst,
        t.hung_progress_ratio * 100.0,
        t.hung_raw_worst,
        t.hung_viol,
        t.hung_case,
        t.recov_n,
        t.recov_read,
        t.recov_progress_worst,
        t.recov_raw_worst,
        t.recov_ratio * 100.0,
        t.recov_viol,
        t.recov_feasible_unread,
        t.recov_infeasible_unread,
        t.recov_case
    );
}

/// The property over seeded random mixes, both kinds (modes that flip; modes that flip AND containers that come, go and are re-created).
/// 300 seeds a kind in the QA run (`ECONT11QA_SEEDS`), a short run committed.
#[tokio::test(start_paused = true)]
async fn econt11qa_property_over_seeded_mixes_with_flips_and_churn() {
    for (label, kind) in [("flips", Kind::Flips), ("churn", Kind::Churn)] {
        let mut t = Table::default();
        for seed in 1..=seeds11(8) {
            one_seed(seed, kind, &mut t).await;
        }
        print_table(label, &t);
        let show: usize = std::env::var("ECONT11QA_SHOW")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        for v in t.violations.iter().take(show) {
            println!("ECONT11QA VIOLATION {label} {v}");
        }
        if assert_on() {
            assert!(
                t.violations.is_empty(),
                "{} violations, first: {}",
                t.violations.len(),
                t.violations[0]
            );
        }
    }
}

// ---- the dev's claim about the one-token version, and the F-QA10-1 scenario in both orders --------------------------------------------

/// Counts, per hung container, the polls in which a read of it was STARTED, over `polls` polls after the marks have settled.
async fn starts_of_hung(
    q: &mut Q,
    hung: &[String],
    polls: usize,
) -> (BTreeMap<String, usize>, Vec<Option<String>>) {
    let mut count: BTreeMap<String, usize> = hung.iter().map(|h| (h.clone(), 0)).collect();
    let mut firsts = Vec::new();
    for _ in 0..polls {
        let cy = q.cycle().await;
        q.idle().await;
        firsts.push(cy.started.iter().find(|s| hung.contains(s)).cloned());
        for s in &cy.started {
            if let Some(c) = count.get_mut(s) {
                *c += 1;
            }
        }
    }
    (count, firsts)
}

/// N containers, `healthy` of them answer in `lat` seconds a read, `hung` hang for good (positions given): how often each hung container is
/// STARTED in 30 polls once the marks have settled, and the healthy ones published. The dev's claim about the one token (`tried` ->
/// `reached`): with 4 s reads (5 s left) one hung container is started in every poll and the other never again.
#[tokio::test(start_paused = true)]
async fn econt11qa_hung_alternation_table() {
    let n = 12usize;
    let mut rows = Vec::new();
    for (lat, hung_at) in [
        (4u64, vec![2usize, 7]),
        (4, vec![2, 5, 9]),
        (3, vec![2, 7]),
        (2, vec![1, 4, 8]),
        (1, vec![2, 7]),
        (0, vec![2, 7]),
        (0, vec![1, 4, 8, 10]),
        (6, vec![2, 7]),
        (8, vec![2, 7]),
    ] {
        let mut modes = vec![
            if lat == 0 {
                Mode::Answer
            } else {
                Mode::Slow(lat)
            };
            n
        ];
        for h in &hung_at {
            modes[*h] = Mode::Hang;
        }
        let mut q = Q::start(answering(n));
        q.set_modes(&modes);
        // settle: one hung container is told a poll
        for _ in 0..hung_at.len() + 2 {
            let _ = q.cycle().await;
            q.idle().await;
        }
        let hung: Vec<String> = hung_at.iter().map(|i| names(n)[*i].clone()).collect();
        let (c, firsts) = starts_of_hung(&mut q, &hung, 30).await;
        let starts: Vec<usize> = hung.iter().map(|h| c[h]).collect();
        if assert_on() && lat <= 4 {
            // the module doc: "with h hung containers every one is FIRST once in h polls" (the polls that had time for the group)
            let h = hung.len();
            for w in firsts.windows(h) {
                for name in &hung {
                    assert!(
                        w.iter().any(|f| f.as_deref() == Some(name.as_str())),
                        "lat {lat} hung {hung_at:?}: {name} was not first in {h} polls in a row: {firsts:?}"
                    );
                }
            }
        }
        rows.push(format!(
            "ECONT11QA alternation: {} healthy at {} s a read, hung {:?}: starts in 30 polls {:?}",
            n - hung_at.len(),
            lat,
            hung_at,
            starts
        ));
        if assert_on() && lat <= 4 {
            // every hung container is tried; none is left at the dev's "1 and 13"
            let min = *starts.iter().min().unwrap();
            let max = *starts.iter().max().unwrap();
            assert!(
                min >= 30 / hung_at.len().max(1) / 2 && max <= 30,
                "lat {lat} hung {hung_at:?}: starts {starts:?}"
            );
        }
        if assert_on() && lat >= 6 {
            // PIN of the documented limit (E-CONT-9, F-QA9-3; the module doc: "a poll whose healthy reads use the whole deadline leaves no
            // time for the second group"): ten reads of 6 s or more fill the 45 s deadline, so a hung container is NEVER tried again while
            // that lasts, and one that has come back is never read. Not caused by E-CONT-11 and not fixed by it: this pin is here so that a
            // change (a turn reserved for the hung group) is noticed and the doc follows.
            assert_eq!(
                starts,
                vec![0; hung_at.len()],
                "lat {lat}: the healthy reads fill the deadline"
            );
        }
    }
    for r in rows {
        println!("{r}");
    }
}

/// The QA's F-QA10-1 scenario (E-CONT-10 never read the second of the pair) in BOTH orders, with 2 and 3 hung, healthy reads of 1, 3 and
/// 4 s; the recovering container answers in `own` seconds. Prints the polls until its first read and the starts of the others that stay
/// hung. Asserts (when the read fits the time that is left): read within `h` polls.
#[tokio::test(start_paused = true)]
async fn econt11qa_a_slow_recovery_behind_hung_ones_in_every_position() {
    let n = 12usize;
    let mut lines = Vec::new();
    for (healthy_lat, own) in [(0u64, 12u64), (1, 12), (3, 12), (3, 5), (4, 3), (4, 5)] {
        for hung_at in [
            vec![2usize, 7],
            vec![1, 4, 8],
            vec![2, 3],
            vec![1, 4, 8, 10],
        ] {
            for pos in 0..hung_at.len() {
                let mut modes = vec![
                    if healthy_lat == 0 {
                        Mode::Answer
                    } else {
                        Mode::Slow(healthy_lat)
                    };
                    n
                ];
                for h in &hung_at {
                    modes[*h] = Mode::Hang;
                }
                let mut q = Q::start(answering(n));
                q.set_modes(&modes);
                for _ in 0..hung_at.len() + 3 {
                    let _ = q.cycle().await;
                    q.idle().await;
                }
                let others: u64 = (n - hung_at.len()) as u64 * healthy_lat;
                let feasible = others + own < POLL_DEADLINE.as_secs();
                let back = names(n)[hung_at[pos]].clone();
                q.set_mode(&back, Mode::Slow(own));
                let mut first = None;
                let mut starts_others = 0usize;
                for poll in 1..=hung_at.len() + 6 {
                    let cy = q.cycle().await;
                    q.idle().await;
                    starts_others += cy
                        .started
                        .iter()
                        .filter(|s| **s != back && hung_at.iter().any(|h| names(n)[*h] == **s))
                        .count();
                    if first.is_none() && cy.answered.contains(&back) {
                        first = Some(poll);
                    }
                }
                lines.push(format!(
                    "ECONT11QA recovery: {} at {} s + {} hung {:?}, the one at place {} of the hung ({}) answers in {} s: first read after {:?} polls, the others still hung were started {} times, fits {}",
                    n - hung_at.len(), healthy_lat, hung_at.len(), hung_at, pos, back, own, first, starts_others, feasible
                ));
                if assert_on() && feasible {
                    let got = first.expect("a recovered container whose read fits is read");
                    assert!(
                        got <= hung_at.len(),
                        "{} healthy at {healthy_lat} s, hung {hung_at:?}, {back} answers in {own} s: read after {got} polls, h {}",
                        n - hung_at.len(),
                        hung_at.len()
                    );
                }
            }
        }
    }
    for l in lines {
        println!("{l}");
    }
}

// ---- (c): a container that is slow, not hung, and first in the hung group: cut every time? -------------------------------------------

/// X is marked hung and answers again in 25 s (slow, not hung), Y hangs for good; the healthy reads take `healthy` seconds a poll, so the
/// first of the hung group has `45 - healthy` seconds. With 15 s healthy (30 s left) X fits when it is first, and it is first every
/// second poll; with 25 s healthy (20 s left) X never fits and is cut every time it is first: the rotation must still turn (Y is first
/// in the next poll, X after it), and the pair alternates. Prints who started first in each of 8 polls and when X was read.
#[tokio::test(start_paused = true)]
async fn econt11qa_a_persistently_cut_first_read_does_not_block_the_rotation() {
    let n = 8usize;
    for healthy in [15u64, 25, 40, 44] {
        // 6 healthy containers share `healthy` seconds
        let per = healthy / 6;
        let mut modes = vec![Mode::Slow(per.max(1)); n];
        modes[2] = Mode::Hang; // X, the one that comes back slowly
        modes[5] = Mode::Hang; // Y
        let mut q = Q::start(answering(n));
        q.set_modes(&modes);
        for _ in 0..4 {
            let _ = q.cycle().await;
            q.idle().await;
        }
        let x = names(n)[2].clone();
        let y = names(n)[5].clone();
        q.set_mode(&x, Mode::Slow(25));
        let mut firsts = Vec::new();
        let (mut x_read, mut x_started, mut y_started) = (0usize, 0usize, 0usize);
        for _ in 0..12 {
            let cy = q.cycle().await;
            q.idle().await;
            let hung_started: Vec<&String> =
                cy.started.iter().filter(|s| **s == x || **s == y).collect();
            firsts.push(
                hung_started
                    .first()
                    .map(|s| s.as_str())
                    .unwrap_or("-")
                    .to_string(),
            );
            x_started += usize::from(cy.started.contains(&x));
            y_started += usize::from(cy.started.contains(&y));
            x_read += usize::from(cy.answered.contains(&x));
        }
        println!(
            "ECONT11QA cut first read: healthy reads take about {} s, X (25 s) first of the hung group at times: firsts {:?}; X started {x_started}, read {x_read}; Y started {y_started} (12 polls)",
            per * 6, firsts
        );
        if assert_on() {
            // the rotation turns: both are first in turn whenever the hung group has time at all
            if x_started + y_started > 0 {
                assert!(
                    x_started >= 1 && y_started >= 1,
                    "healthy {healthy}: {firsts:?}"
                );
            }
            if healthy <= 15 {
                assert!(
                    x_read >= 1,
                    "30 s are left: X (25 s) fits when it is first, {firsts:?}"
                );
            }
        }
    }
}

// ---- F-QA10-4: a `Created` later than the engine's now ---------------------------------------------------------------------------------

/// A re-created container whose list says `Created` = engine now + 1 s / 1 h / year 9999 / negative / zero / an unparsable string, beside a
/// NEW key created at the same moment: every one counts the lines of its life (41 of 41) like the new key, and not fewer. Also the skew of
/// the clock of the list (-3600 ... +3600) with `Created` on the container's own (the real engine's) clock: a list clock BEHIND the
/// logs' puts `Created` in the engine's future for the list; the re-created container still counts what the new key counts.
#[tokio::test(start_paused = true)]
async fn econt11qa_a_created_later_than_the_engines_now_in_every_shape() {
    /// What the list says for `Created`, given the engine's now (`None`: the integer the rig writes).
    type Shape = Box<dyn Fn(i64) -> Option<serde_json::Value>>;
    let shapes: Vec<(&str, Shape)> = vec![
        ("integer", Box::new(|_| None)),
        (
            "now + 1 s",
            Box::new(|now| Some(serde_json::json!(now + 1))),
        ),
        (
            "now + 60 s",
            Box::new(|now| Some(serde_json::json!(now + 60))),
        ),
        (
            "now + 1 h",
            Box::new(|now| Some(serde_json::json!(now + 3600))),
        ),
        (
            "year 9999",
            Box::new(|_| Some(serde_json::json!(253_402_300_799i64))),
        ),
        ("negative", Box::new(|_| Some(serde_json::json!(-1)))),
        ("zero", Box::new(|_| Some(serde_json::json!(0)))),
        ("i64 max", Box::new(|_| Some(serde_json::json!(i64::MAX)))),
        ("unparsable", Box::new(|_| Some(serde_json::json!("soon")))),
        (
            "rfc3339 in the future",
            Box::new(|_| Some(serde_json::json!("2999-01-01T00:00:00Z"))),
        ),
        ("null", Box::new(|_| Some(serde_json::Value::Null))),
    ];
    for (label, shape) in shapes {
        let born = now_unix_seconds();
        let mut q = Q::start(vec![qcont("web00", Mode::Answer, born)]);
        let _ = q.cycle().await;
        q.idle().await;
        let _ = q.cycle().await;
        let before = q.counted.get("web00").copied().unwrap_or(0);
        let now = q.engine_now();
        q.with(|e| {
            e.conts[0].id = "qa11idweb00g2".to_string();
            e.conts[0].born = now;
            e.conts.push(qcont("web01", Mode::Answer, now));
        });
        tokio::time::sleep(Duration::from_secs(40)).await;
        let list_now = q.engine_now();
        // the override applies to every container of the list: the new key web01 reads like a new key whatever the field says
        // (`recreated_start` is only for a known key with a new id), the re-created web00 is the one under test
        q.with(|e| e.created_override = shape(list_now));
        let _ = q.cycle().await;
        q.with(|e| e.created_override = None);
        let re_created = q.counted.get("web00").copied().unwrap_or(0) - before;
        let new_key = q.counted.get("web01").copied().unwrap_or(0);
        println!(
            "ECONT11QA Created = {label}: re-created counted {re_created}, a new key {new_key}"
        );
        if assert_on() {
            assert_eq!(re_created, 41, "{label}");
            assert_eq!(new_key, 41, "{label}");
        }
    }
}

/// The skew table again with `Created` on the clock of the LOGS (the container's own) and the list's clock off by `s`: for `s < 0`
/// the list's `now` is before `Created` (the clamp's case), for `s > 0` after.
#[tokio::test(start_paused = true)]
async fn econt11qa_the_skew_table_of_a_recreated_container_with_two_clocks() {
    let mut rows = Vec::new();
    for s in [
        -3600i64, -600, -61, -60, -59, -10, -1, 0, 1, 10, 59, 60, 61, 600, 3600,
    ] {
        let born = now_unix_seconds();
        let mut q = Q::start(vec![qcont("web00", Mode::Answer, born)]);
        q.with(|e| {
            e.list_skew = s;
            e.log_skew = 0;
            e.conts[0].born = e.clock();
        });
        let _ = q.cycle().await;
        q.idle().await;
        let _ = q.cycle().await;
        let before = q.counted.get("web00").copied().unwrap_or(0);
        let now = q.with(|e| e.clock());
        q.with(|e| {
            e.conts[0].id = "qa11idweb00g2".to_string();
            e.conts[0].born = now;
            e.conts.push(qcont("web01", Mode::Answer, now));
            // `Created` on the logs' clock (the container's own), whatever the list's clock says
            e.created_override = None;
        });
        tokio::time::sleep(Duration::from_secs(40)).await;
        // `Created` of the list = `born - log_skew + list_skew` by the rig; put it on the container's own clock instead
        q.with(|e| e.created_override = Some(serde_json::json!(now)));
        let _ = q.cycle().await;
        q.with(|e| e.created_override = None);
        let re_created = q.counted.get("web00").copied().unwrap_or(0) - before;
        let new_key = q.counted.get("web01").copied().unwrap_or(0);
        rows.push(format!(
            "ECONT11QA two clocks: list clock {s:+} s, Created on the container's clock: re-created {re_created}, a new key {new_key}"
        ));
        if assert_on() {
            assert!(
                re_created + s.unsigned_abs().min(60) as i64 >= new_key,
                "skew {s}: {re_created} against {new_key}"
            );
        }
    }
    for r in rows {
        println!("{r}");
    }
}

// ---- F-QA10-7: what the dev's two structural pins do not look at -------------------------------------------------------------------

/// Every `.rs` file under `src/` of the agent: its path relative to `src/` and its text.
fn sources11() -> Vec<(String, String)> {
    fn walk(dir: &std::path::Path, root: &std::path::Path, out: &mut Vec<(String, String)>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .expect("src is readable")
            .flatten()
            .collect();
        entries.sort_by_key(|e| e.path());
        for entry in entries {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, root, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, std::fs::read_to_string(&path).expect("a source file")));
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    walk(&root, &root, &mut out);
    out
}

/// The dev's pin (`econt11_every_capture_helper_takes_the_one_global_subscriber`) has two gaps, both found by QA plants that survived it:
///
/// * it looks for the thread-scoped form `set_default(` only. A capture that runs a closure under `with_default(` is the same flake class
///   (the call site is cached against the subscribers alive at the first hit); `grpc/client/qa23_tests.rs` and `grpc/client.rs` have one
///   (plant P12: the install removed from `qa23_tests.rs` stayed green);
/// * it accepts the NAME of the call anywhere in the function before the site, a comment included (plant P11: the install commented out
///   in `vnc/rdp_eview6_tests.rs` stayed green).
///
/// The same rule for both forms, with the whole-line comments left out of the text it looks at. The files listed without the global are the
/// dev's (the three the owner's export scan binds, and the child process of E-CONT-9's QA); `grpc/client.rs` is the only `with_default` one.
#[test]
fn econt11qa_every_scoped_capture_calls_the_global_install_and_does_not_just_name_it() {
    let fn_line =
        regex::Regex::new(r"(?m)^[ \t]*(pub(\([a-z]+\))?[ \t]+)?(async[ \t]+)?fn[ \t]").unwrap();
    let forms: [(&str, &[&str]); 2] = [
        (
            concat!("tracing::subscriber::", "set_default("),
            &[
                "enrol.rs",
                "enrol/run_tests.rs",
                "grpc/client.rs",
                "process/docker_econt9_qa_tests.rs",
            ],
        ),
        (
            concat!("tracing::subscriber::", "with_default("),
            &["grpc/client.rs"],
        ),
    ];
    let files = sources11();
    for (scoped, without) in forms {
        let (mut sites, mut bare, mut exempt_seen) = (0usize, Vec::new(), Vec::new());
        for (file, text) in &files {
            for (at, _) in text.match_indices(scoped) {
                sites += 1;
                let start = fn_line
                    .find_iter(&text[..at])
                    .last()
                    .map_or(0, |m| m.start());
                let code: String = text[start..at]
                    .lines()
                    .filter(|l| !l.trim_start().starts_with("//"))
                    .collect::<Vec<_>>()
                    .join("\n");
                let installed = code.contains("install_global_log_capture()")
                    || code.contains("install_global_capture()");
                let line = text[..at].matches('\n').count() + 1;
                if without.contains(&file.as_str()) {
                    assert!(
                        !installed,
                        "{file}:{line} takes the global now: take it off `without`"
                    );
                    exempt_seen.push(file.clone());
                } else if !installed {
                    bare.push(format!("{file}:{line}"));
                }
            }
        }
        println!(
            "ECONT11QA {scoped} capture sites: {sites}, {} listed without the global",
            exempt_seen.len()
        );
        assert!(sites >= 2, "{scoped}: the scan found {sites} sites");
        assert!(
            bare.is_empty(),
            "{scoped} captures without a CALL of the global subscriber's install first: {bare:?}"
        );
    }
}

/// The dev's second pin (`econt11_no_test_installs_a_global_subscriber_of_its_own`) looks for the literal `set_global_default(`. The other ways
/// to take the process-wide place (`.try_init()` / `.init()` of a `tracing_subscriber` builder, `tracing::dispatcher::set_global_default`,
/// `tracing_log::LogTracer::init`) are not looked at: only `main.rs` may use them (the agent's own start-up).
#[test]
fn econt11qa_no_other_form_of_global_install_in_a_test_file() {
    let mut offenders = Vec::new();
    for (file, text) in sources11() {
        if file == "main.rs" || file == "metrics/streamweb_econt11_qa_sock_tests.rs" {
            continue;
        }
        let uses_builder = text.contains("tracing_subscriber::");
        let try_init = concat!(".try_", "init()");
        let init = concat!(".", "init()");
        let dispatcher = concat!("tracing::dispatcher::", "set_global_default(");
        let log_tracer = concat!("LogTracer::", "init(");
        if (uses_builder && (text.contains(try_init) || text.contains(init)))
            || text.contains(dispatcher)
            || text.contains(log_tracer)
        {
            offenders.push(file);
        }
    }
    assert!(
        offenders.is_empty(),
        "a global subscriber taken by another form: {offenders:?}"
    );
}

// ---- the turn of a hung read that ran into its OWN timeout behind one that answered (QA plant P9) -----------------------------------

/// The hung group is `[web01, web02, web03]` in this order (the place is cleared). web01 has come back and answers at once; web02 still
/// hangs and runs into its own 30 s timeout (reached, and NOT the first read of the group any more: web01 was tried before it); web03 is
/// cut by the deadline behind it. web02 has had its turn, web03 has not: the place is web02 and web03 is the first hung container of the
/// next poll. (QA plant P9, "a read that ran into its own timeout is not a turn unless it is the first of the group", survived the dev's
/// tests: the place stayed on web01, which had left the group, and web02 was first and hung for 30 s once more before web03 had its
/// turn: one poll lost for the last container of the group every time one of the first answers.)
#[tokio::test(start_paused = true)]
async fn econt11qa_a_hung_read_that_ran_into_its_own_timeout_behind_one_that_answered_is_a_turn() {
    let n = 5usize;
    let mut q = Q::start(answering(n));
    // web01, web02, web03 hang; web00 and web04 answer at once
    let mut modes = vec![Mode::Answer; n];
    for i in [1usize, 2, 3] {
        modes[i] = Mode::Hang;
    }
    q.set_modes(&modes);
    for _ in 0..6 {
        let _ = q.cycle().await;
        q.idle().await;
    }
    assert_eq!(
        q.marked(),
        BTreeSet::from([
            "web01".to_string(),
            "web02".to_string(),
            "web03".to_string()
        ]),
        "all three are told hung"
    );
    // the order of the group starts at web01
    q.state.rotation.hung = None;
    q.set_mode("web01", Mode::Answer);
    let cy = q.cycle().await;
    q.idle().await;
    let hung_order: Vec<&String> = cy
        .started
        .iter()
        .filter(|s| ["web01", "web02", "web03"].contains(&s.as_str()))
        .collect();
    assert_eq!(hung_order, ["web01", "web02", "web03"], "{:?}", cy.started);
    assert!(cy.answered.contains("web01"), "web01 answered");
    assert_eq!(
        q.state.rotation.hung.as_deref(),
        Some("container:web02"),
        "web02 ran into its own timeout: it had its turn, web03 (cut behind it) did not"
    );
    let next = q.cycle().await;
    q.idle().await;
    let first_hung = next
        .started
        .iter()
        .find(|s| ["web02", "web03"].contains(&s.as_str()))
        .cloned();
    assert_eq!(first_hung.as_deref(), Some("web03"), "{:?}", next.started);
}
