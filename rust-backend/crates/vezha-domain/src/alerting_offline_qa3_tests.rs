//! VEZHA-208 E-INC-3, QA attack tests of the installation-wide cap of the mass-flip guard (QF-2) and of the watch's
//! database clock (QF-6) on top of the developer's `alerting_offline_einc3_tests` (rulebook 701.4). Pure: every second
//! is an argument, no test waits. The model test compares `OfflineWatch::plan_for` with a MODEL written from the
//! documented rules alone, in a different shape (it keeps no state: each pass is answered from the whole history of
//! the scenario), over a few thousand seeded random scenarios.
use super::alerting_offline::*;
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

const START: i64 = 1_000_000;
const PASS: i64 = 15;

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn stale(cluster: Uuid, base: u128, count: u128) -> Vec<StaleServer> {
    (0..count)
        .map(|n| StaleServer {
            server: id(base + n),
            cluster,
        })
        .collect()
}

/// Drives a watch pass by pass: `stale` is what is stale at the pass; the servers that open leave the stale list (the
/// evaluator gives them an incident, the scan stops reporting them as stale).
struct Run {
    watch: OfflineWatch,
    totals: HashMap<Uuid, usize>,
    installation: usize,
    stale: Vec<StaleServer>,
    now: i64,
}

impl Run {
    fn new(totals: &[(u128, usize)], stale: Vec<StaleServer>) -> Self {
        let totals: HashMap<Uuid, usize> = totals.iter().map(|(c, n)| (id(*c), *n)).collect();
        let installation = totals.values().sum();
        Self {
            watch: OfflineWatch::new(START),
            totals,
            installation,
            stale,
            now: START + 1_000,
        }
    }

    fn pass(&mut self, advance: i64) -> OfflinePlan {
        self.now += advance;
        let plan = self.watch.plan_for(
            self.now,
            Some(self.now),
            (&self.totals, self.installation),
            &self.stale,
        );
        let opened: HashSet<Uuid> = plan.open.iter().copied().collect();
        self.stale.retain(|s| !opened.contains(&s.server));
        plan
    }
}

#[test]
fn qa3_the_limit_formula_is_the_floor_of_a_quarter_and_never_below_five() {
    // the edges the review names: 19, 20 and 21 judgeable servers all have the floor of five; 24 is the first with six
    let model = |n: usize| 5usize.max(n / 4);
    for n in 0..=400usize {
        assert_eq!(mass_flip_limit(n), model(n), "servers: {n}");
    }
    assert_eq!(
        [19, 20, 21, 23, 24, 25, 100].map(mass_flip_limit),
        [5, 5, 5, 5, 6, 6, 25]
    );
    // no overflow panic at the top of the range (the product saturates: the limit is then huge, never wrong-small)
    assert!(mass_flip_limit(usize::MAX) >= usize::MAX / 100);
}

#[test]
fn qa3_one_cluster_of_19_20_or_21_holds_six_stale_servers_and_opens_five() {
    for total in [19usize, 20, 21] {
        let hold = |stale_count: u128| {
            let mut run = Run::new(&[(1, total)], stale(id(1), 100, stale_count));
            run.pass(0);
            let plan = run.pass(OFFLINE_CONFIRM_SECS);
            (plan.open.len(), plan.newly_held.len(), plan.newly_held_all)
        };
        assert_eq!(hold(5), (5, 0, None), "five of {total} open at once");
        assert_eq!(
            hold(6),
            (0, 1, None),
            "six of {total}: the cluster's own hold, the installation's rule adds nothing"
        );
    }
}

#[test]
fn qa3_uneven_clusters_one_big_and_many_small() {
    // a big cluster of 100 (limit 25) with 30 stale servers is held by its own rule; twelve one-server clusters whose
    // server is stale are 12 servers of an installation of 112 (limit 28): they open, the big cluster does not.
    let mut totals = vec![(1u128, 100usize)];
    let mut s = stale(id(1), 1_000, 30);
    for c in 0..12u128 {
        totals.push((10 + c, 1));
        s.extend(stale(id(10 + c), 50_000 + c, 1));
    }
    let mut run = Run::new(&totals, s);
    run.pass(0);
    let plan = run.pass(OFFLINE_CONFIRM_SECS);
    assert_eq!(plan.open.len(), 12, "the small clusters open: {plan:?}");
    assert_eq!(plan.newly_held, vec![(id(1), 30, 100)]);
    assert_eq!(plan.newly_held_all, None);
    // the big cluster's own grace passes and its servers open at once (not held a second time by the installation:
    // 30 > 28 would hold them again if the installation's rule counted them)
    let plan = run.pass(MASS_FLIP_GRACE_SECS);
    assert_eq!(plan.open.len(), 30, "{plan:?}");
    assert_eq!(plan.newly_held_all, None, "no second hold");
}

#[test]
fn qa3_many_small_clusters_with_one_big_cluster_below_its_floor_are_still_held_together() {
    // 30 clusters of 2 servers (60) + one cluster of 40: installation 100, limit 25. The big cluster has 5 stale (its
    // own floor: opens), 30 small clusters have 1 stale each: 35 servers within every cluster's limit, over 25.
    let mut totals = vec![(1u128, 40usize)];
    let mut s = stale(id(1), 1_000, 5);
    for c in 0..30u128 {
        totals.push((10 + c, 2));
        s.extend(stale(id(10 + c), 50_000 + c, 1));
    }
    let mut run = Run::new(&totals, s);
    run.pass(0);
    let plan = run.pass(OFFLINE_CONFIRM_SECS);
    assert!(plan.open.is_empty(), "35 > 25 are held together: {plan:?}");
    assert_eq!(plan.newly_held_all, Some((35, 100)));
    // three seconds before the grace: still held; at the grace: all 35 open
    let plan = run.pass(MASS_FLIP_GRACE_SECS - PASS);
    assert!(plan.open.is_empty() && plan.newly_held_all.is_none());
    let plan = run.pass(PASS);
    assert_eq!(plan.open.len(), 35, "{plan:?}");
}

#[test]
fn qa3_a_restart_during_the_hold_waits_again_and_never_opens_at_once() {
    // 8 clusters of 5 stale servers: held. The evaluator restarts at +90 s of the hold: its new watch knows nothing of
    // the hold, so it starts the wait again (2 sightings, then the hold, then the grace): NO pass opens before the
    // confirmation and the grace of the new process, whatever the age of the old hold was.
    let totals: Vec<(u128, usize)> = (0..8).map(|c| (10 + c, 5usize)).collect();
    let mut s = Vec::new();
    for c in 0..8u128 {
        s.extend(stale(id(10 + c), 1_000 * (c + 1), 5));
    }
    let mut old = Run::new(&totals, s.clone());
    old.pass(0);
    let held = old.pass(OFFLINE_CONFIRM_SECS);
    assert_eq!(held.newly_held_all, Some((40, 40)));
    old.pass(90);
    // the restart: a new process, its start on the database's clock = reading minus its age (here 60 s)
    let db_now = old.now + 10;
    let mut new = Run::new(&totals, s);
    new.watch = OfflineWatch::started_ago(db_now, 60);
    new.now = db_now;
    // the agents are alive and speak after the start (the presence is fresh), so the gate is open, but nothing has been
    // seen twice yet
    let mut opened_at = None;
    for pass in 0..40 {
        let plan = new.pass(if pass == 0 { 0 } else { PASS });
        if !plan.open.is_empty() {
            opened_at = Some(new.now - db_now);
            break;
        }
    }
    let opened_at = opened_at.expect("a real outage is reported");
    assert!(
        opened_at >= OFFLINE_CONFIRM_SECS + MASS_FLIP_GRACE_SECS,
        "a restart restarts the hold: opened {opened_at} s after the restart"
    );
}

#[test]
fn qa3_mixed_recovery_inside_the_hold() {
    // 8 clusters of 5 stale (40, cap 10): 25 recover during the hold, 15 stay stale (> 10): still held, the 25 are
    // not reported; 6 more recover (9 left <= 10): the hold ends and the 9 open at once (the number fell under the cap)
    let totals: Vec<(u128, usize)> = (0..8).map(|c| (10 + c, 5usize)).collect();
    let mut s = Vec::new();
    for c in 0..8u128 {
        s.extend(stale(id(10 + c), 1_000 * (c + 1), 5));
    }
    let mut run = Run::new(&totals, s);
    run.pass(0);
    assert_eq!(
        run.pass(OFFLINE_CONFIRM_SECS).newly_held_all,
        Some((40, 40))
    );
    run.stale.truncate(15);
    let plan = run.pass(PASS);
    assert!(plan.open.is_empty(), "15 > 10: {plan:?}");
    assert_eq!(plan.newly_held_all, None, "said once");
    run.stale.truncate(9);
    let plan = run.pass(PASS);
    assert_eq!(plan.open.len(), 9, "{plan:?}");
}

#[test]
fn qa3_an_hold_that_ended_is_a_new_hold_with_a_new_grace() {
    // 12 stale of 40 (cap 10) hold; they recover; later 12 other servers go stale: a NEW hold with its own announcement
    // and its own grace (the first one's clock is not reused)
    let totals: Vec<(u128, usize)> = (0..8).map(|c| (10 + c, 5usize)).collect();
    let make = |base: u128| -> Vec<StaleServer> {
        (0..12u128)
            .map(|n| StaleServer {
                server: id(base + n),
                cluster: id(10 + n % 8),
            })
            .collect()
    };
    let mut run = Run::new(&totals, make(1_000));
    run.pass(0);
    assert_eq!(
        run.pass(OFFLINE_CONFIRM_SECS).newly_held_all,
        Some((12, 40))
    );
    run.stale.clear();
    run.pass(PASS);
    run.stale = make(5_000);
    run.pass(PASS);
    let plan = run.pass(OFFLINE_CONFIRM_SECS);
    assert_eq!(
        plan.newly_held_all,
        Some((12, 40)),
        "announced again: {plan:?}"
    );
    assert!(plan.open.is_empty());
    let plan = run.pass(MASS_FLIP_GRACE_SECS - PASS);
    assert!(plan.open.is_empty(), "grace of the NEW hold: {plan:?}");
    assert_eq!(run.pass(PASS).open.len(), 12);
}

#[test]
fn qa3_the_skew_of_the_process_clock_cannot_move_the_start() {
    // QF-6 on the pure function: the start is the database's reading minus a duration, so only these two arguments
    // matter (the process's wall clock is not one), and `new(started)` and `started_ago` agree at every age
    let db_now = 5_000_000i64;
    let census = HashMap::new();
    for age in [0i64, 59, 60, 3_600] {
        let warming = |mut w: OfflineWatch, seen: i64| {
            w.plan_for(db_now, Some(seen), (&census, 0), &[]).warming_up
        };
        let start = db_now - age;
        assert!(!warming(OfflineWatch::started_ago(db_now, age), start));
        assert!(!warming(OfflineWatch::new(start), start));
        assert!(
            warming(OfflineWatch::started_ago(db_now, age), start - 1),
            "a beat one second before the start is not fresh (age {age})"
        );
        assert!(warming(OfflineWatch::new(start), start - 1));
    }
    // an age that is negative counts as none, and the start never overflows
    assert!(
        !OfflineWatch::started_ago(10, -5)
            .plan_for(10, Some(10), (&census, 0), &[])
            .warming_up
    );
    let _ = OfflineWatch::started_ago(i64::MIN, i64::MAX);
}

// ----------------------------------------------------------------------------------------------------------------
// The model: written from the documented rules, with no state kept between passes.
// ----------------------------------------------------------------------------------------------------------------

/// One pass of a scenario: the time, the stale servers (server, cluster), the totals, and whether the scan failed.
#[derive(Clone)]
struct Pass {
    now: i64,
    stale: Vec<(u128, u128)>,
    failed: bool,
}

struct Model<'a> {
    history: &'a [Pass],
    totals: &'a HashMap<u128, usize>,
    installation: usize,
}

impl Model<'_> {
    /// The time a server was first seen stale in the run of consecutive passes that ends at pass `k` (no failed scan in
    /// the run, the server on every list of it).
    fn first_sighting(&self, server: u128, k: usize) -> i64 {
        let mut first = self.history[k].now;
        for p in self.history[..k].iter().rev() {
            if p.failed || !p.stale.iter().any(|(s, _)| *s == server) {
                break;
            }
            first = p.now;
        }
        first
    }

    fn ready(&self, k: usize) -> Vec<(u128, u128)> {
        let p = &self.history[k];
        p.stale
            .iter()
            .copied()
            .filter(|(s, _)| p.now - self.first_sighting(*s, k) >= OFFLINE_CONFIRM_SECS)
            .collect()
    }

    fn limit(n: usize) -> usize {
        5usize.max(n / 4)
    }

    /// Is the cluster over its own limit at pass `j` (its ready servers)?
    fn cluster_over(&self, cluster: u128, j: usize) -> bool {
        let n = self.ready(j).iter().filter(|(_, c)| *c == cluster).count();
        n > Self::limit(self.totals.get(&cluster).copied().unwrap_or(0))
    }

    /// When the hold of the cluster that is over its limit at pass `k` began: the first pass of the unbroken run of
    /// passes (no failed scan) at which it was over.
    fn cluster_hold_start(&self, cluster: u128, k: usize) -> i64 {
        let mut start = self.history[k].now;
        for j in (0..k).rev() {
            if self.history[j].failed || !self.cluster_over(cluster, j) {
                break;
            }
            start = self.history[j].now;
        }
        start
    }

    /// The servers of the clusters that are not over their limit at pass `j`, plus nothing else (a cluster over its
    /// limit contributes none to the installation's rule).
    fn within(&self, j: usize) -> Vec<u128> {
        self.ready(j)
            .into_iter()
            .filter(|(_, c)| !self.cluster_over(*c, j))
            .map(|(s, _)| s)
            .collect()
    }

    fn installation_over(&self, j: usize) -> bool {
        self.within(j).len() > Self::limit(self.installation)
    }

    fn installation_hold_start(&self, k: usize) -> i64 {
        let mut start = self.history[k].now;
        for j in (0..k).rev() {
            if self.history[j].failed || !self.installation_over(j) {
                break;
            }
            start = self.history[j].now;
        }
        start
    }

    /// (the servers that open, the clusters whose hold began at this pass, whether the installation's hold began)
    fn answer(&self, k: usize) -> (Vec<u128>, Vec<u128>, bool) {
        let now = self.history[k].now;
        let mut open = Vec::new();
        let mut began = Vec::new();
        let ready = self.ready(k);
        let clusters: HashSet<u128> = ready.iter().map(|(_, c)| *c).collect();
        for cluster in clusters {
            if self.cluster_over(cluster, k) {
                let start = self.cluster_hold_start(cluster, k);
                if start == now {
                    began.push(cluster);
                }
                if now - start >= MASS_FLIP_GRACE_SECS {
                    open.extend(ready.iter().filter(|(_, c)| *c == cluster).map(|(s, _)| *s));
                }
            }
        }
        let within = self.within(k);
        let mut installation_began = false;
        if within.len() <= Self::limit(self.installation) {
            open.extend(within);
        } else {
            let start = self.installation_hold_start(k);
            installation_began = start == now;
            if now - start >= MASS_FLIP_GRACE_SECS {
                open.extend(within);
            }
        }
        open.sort_unstable();
        began.sort_unstable();
        (open, began, installation_began)
    }
}

/// xorshift64*, seeded: no dependency, the same scenarios on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn qa3_the_watch_agrees_with_the_model_over_random_scenarios() {
    let mut mismatches = Vec::new();
    // (installation holds begun, cluster holds begun, passes that opened something): the scenarios must exercise them
    let mut tally = (0usize, 0usize, 0usize);
    for seed in 1..=3_000u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let clusters = 1 + rng.below(9) as u128;
        let mut totals: HashMap<u128, usize> = HashMap::new();
        let mut servers: Vec<(u128, u128)> = Vec::new();
        for c in 0..clusters {
            let big = rng.below(4) == 0;
            let n = 1 + rng.below(if big { 60 } else { 12 }) as usize;
            totals.insert(10 + c, n);
            for k in 0..n as u128 {
                servers.push((1_000 * (c + 1) + k, 10 + c));
            }
        }
        let installation: usize = totals.values().sum();
        // each server is down from some pass to some pass (or never)
        let passes = 30 + rng.below(30) as usize;
        // half of the scenarios have WAVES: a few passes at which many servers go silent together (a network or a
        // database
        // blip, a real outage), some for long, some for a few passes: those are the ones that reach the holds
        let waves = [
            rng.below(passes as u64) as usize,
            rng.below(passes as u64) as usize,
            rng.below(passes as u64) as usize,
        ];
        let wavy = rng.below(2) == 0;
        let down: Vec<(usize, usize)> = servers
            .iter()
            .map(|_| {
                if wavy && rng.below(10) < 7 {
                    let from = waves[rng.below(3) as usize];
                    let span = if rng.below(2) == 0 { 6 } else { 25 };
                    (from, from + 1 + rng.below(span) as usize)
                } else if rng.below(3) == 0 {
                    let from = rng.below(passes as u64) as usize;
                    (from, from + 1 + rng.below(25) as usize)
                } else {
                    (usize::MAX, 0)
                }
            })
            .collect();
        let mut watch = OfflineWatch::new(START);
        let mut history: Vec<Pass> = Vec::new();
        let mut open_now: HashSet<u128> = HashSet::new();
        let census: HashMap<Uuid, usize> = totals.iter().map(|(c, n)| (id(*c), *n)).collect();
        let (mut model_open_total, mut real_open_total) = (0usize, 0usize);
        for k in 0..passes {
            let now = START + 1_000 + (k as i64) * PASS;
            let failed = rng.below(25) == 0;
            let list: Vec<(u128, u128)> = servers
                .iter()
                .zip(&down)
                .filter(|((s, _), (a, b))| k >= *a && k < *b && !open_now.contains(s))
                .map(|(sc, _)| *sc)
                .collect();
            history.push(Pass {
                now,
                stale: if failed { Vec::new() } else { list.clone() },
                failed,
            });
            if failed {
                watch.scan_failed();
                continue;
            }
            let real_stale: Vec<StaleServer> = list
                .iter()
                .map(|(s, c)| StaleServer {
                    server: id(*s),
                    cluster: id(*c),
                })
                .collect();
            let plan = if real_stale.is_empty() {
                watch.nothing_stale();
                OfflinePlan::default()
            } else {
                watch.plan_for(now, Some(now), (&census, installation), &real_stale)
            };
            let model = Model {
                history: &history,
                totals: &totals,
                installation,
            };
            let (m_open, m_began, m_inst) = if real_stale.is_empty() {
                (Vec::new(), Vec::new(), false)
            } else {
                model.answer(history.len() - 1)
            };
            let mut r_open: Vec<u128> = plan.open.iter().map(|u| u.as_u128()).collect();
            r_open.sort_unstable();
            let mut r_began: Vec<u128> = plan
                .newly_held
                .iter()
                .map(|(c, _, _)| c.as_u128())
                .collect();
            r_began.sort_unstable();
            if (m_open.clone(), m_began.clone(), m_inst)
                != (
                    r_open.clone(),
                    r_began.clone(),
                    plan.newly_held_all.is_some(),
                )
            {
                mismatches.push(format!(
                    "seed {seed} pass {k}: model open {} began {m_began:?} inst {m_inst}; \
                     watch open {} began {r_began:?} inst {:?}",
                    m_open.len(),
                    r_open.len(),
                    plan.newly_held_all
                ));
                break;
            }
            tally.0 += usize::from(m_inst);
            tally.1 += m_began.len();
            tally.2 += usize::from(!m_open.is_empty());
            model_open_total += m_open.len();
            real_open_total += r_open.len();
            open_now.extend(r_open);
        }
        assert_eq!(model_open_total, real_open_total);
    }
    assert!(
        mismatches.is_empty(),
        "{} scenarios differ, first: {:?}",
        mismatches.len(),
        &mismatches[..mismatches.len().min(5)]
    );
    eprintln!("qa3 model tally (installation holds, cluster holds, opening passes): {tally:?}");
    assert!(
        tally.0 >= 50 && tally.1 >= 50 && tally.2 >= 500,
        "the scenarios must exercise the holds (installation, cluster, openings): {tally:?}"
    );
}

// ----------------------------------------------------------------------------------------------------------------
// QF-5: the closing words, every combination against a table written the other way round (by the CASE, not by the rule)
// ----------------------------------------------------------------------------------------------------------------

#[test]
fn qa3_every_combination_of_the_closing_words_follows_the_documented_cases() {
    use super::alerting_incident::{MetricClose, RuleNow, group_close_reason, metric_close_reason};
    let mut seen = std::collections::HashSet::new();
    for stored in ["Warning", "Critical"] {
        for carried in [None, Some(50i64), Some(80), Some(95), Some(99)] {
            for (we, ce) in [(true, true), (true, false), (false, true), (false, false)] {
                for (wt, ct) in [(80, 95), (80, 99), (50, 95), (95, 80), (99, 99)] {
                    let rule = RuleNow {
                        warn_enabled: we,
                        warn_threshold: wt,
                        crit_enabled: ce,
                        crit_threshold: ct,
                    };
                    let got = metric_close_reason(stored, carried, Some(&rule));
                    // the documented cases, in the order a reader of the closing words meets them
                    let own = if stored == "Critical" {
                        (ce, i64::from(ct))
                    } else {
                        (we, i64::from(wt))
                    };
                    let want = if !own.0 {
                        MetricClose::Disabled {
                            severity: stored.to_string(),
                        }
                    } else if carried.is_some_and(|c| c != own.1) {
                        MetricClose::ThresholdEdited {
                            was: carried.unwrap_or_default(),
                        }
                    } else {
                        MetricClose::Returned
                    };
                    assert_eq!(got, want, "{stored} carried {carried:?} rule {rule:?}");
                    seen.insert(std::mem::discriminant(&got));
                    // a reason never says "returned" with a different threshold in the metadata
                    if let MetricClose::Returned = got {
                        assert!(carried.is_none_or(|c| c == own.1));
                    }
                    // the words follow the case: only `Returned` speaks of a metric that returned
                    let words = got.event_message() + &got.notice_text();
                    assert_eq!(
                        words.contains("returned to normal range")
                            || words.contains("Metric returned to normal range"),
                        matches!(got, MetricClose::Returned),
                        "{words}"
                    );
                }
            }
        }
        // no rule at all: the metric was never judged, whatever the incident carries
        for carried in [None, Some(80i64)] {
            let got = metric_close_reason(stored, carried, None);
            assert_eq!(got, MetricClose::RuleDeleted);
            assert!(!(got.event_message() + &got.notice_text()).contains("returned"));
        }
    }
    assert_eq!(
        seen.len(),
        3,
        "Returned, ThresholdEdited and Disabled were all reached"
    );
    for rules_left in [true, false] {
        let got = group_close_reason(rules_left);
        let words = got.event_message() + &got.notice_text();
        assert!(!words.contains("returned"), "{words}");
        assert_eq!(got == MetricClose::GroupCleared, rules_left);
    }
}

// ----------------------------------------------------------------------------------------------------------------
// QF-6: a step of the DATABASE's own clock
// ----------------------------------------------------------------------------------------------------------------

#[test]
fn qa_pin_a_database_clock_stepped_back_keeps_the_watch_warming_up_until_the_clock_catches_up() {
    // PINS a note (N-3 of the E-INC-3 review). The watch learned its start from one reading of the database's clock. If
    // that clock then steps BACK by an hour (an NTP correction, a restored VM), every `last_seen_at` stamped after
    // the step
    // is older than the watch's start: `newest >= started` is false, the first guard answers "warming up" and NOTHING
    // opens
    // until the clock has caught up with the start again (an hour here), however silent the agents are. It fails safe
    // (no
    // false alarm) and not open (a real outage in that hour is not reported). A fix has to change this test on purpose.
    let start = 5_000_000i64;
    let cluster = id(1);
    let totals: HashMap<Uuid, usize> = HashMap::from([(cluster, 10)]);
    let stale_servers = stale(cluster, 100, 1);
    let mut watch = OfflineWatch::new(start);
    // before the step: a pass at start + 1000 with a beat at start + 990 is past the gate, the server opens at the
    // second sighting
    let plan = watch.plan_for(
        start + 1_000,
        Some(start + 990),
        (&totals, 10),
        &stale_servers,
    );
    assert!(!plan.warming_up);
    // the clock steps back 3600 s: the pass reads start - 2600, the newest beat stamped by the stepped clock is start
    // - 2610
    for pass in 0..8 {
        let now = start - 2_600 + pass * PASS;
        let plan = watch.plan_for(now, Some(now - 10), (&totals, 10), &stale_servers);
        assert!(plan.warming_up, "pass {pass}: still warming up");
        assert!(plan.open.is_empty());
    }
    // the same pass once the stepped clock has passed the start again opens (after the two sightings)
    let late = start + 10;
    watch.plan_for(late, Some(late - 10), (&totals, 10), &stale_servers);
    let plan = watch.plan_for(
        late + OFFLINE_CONFIRM_SECS,
        Some(late + 20),
        (&totals, 10),
        &stale_servers,
    );
    assert_eq!(plan.open.len(), 1);
}
