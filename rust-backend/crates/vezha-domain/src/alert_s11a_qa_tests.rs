//! VEZHA-208 S11a, QA and TL review (the reviewer's own tests, written from the code of `6be09e6d` and of the tip, not
//! from the author's tests).
//!
//! 1. the DIFFERENTIAL: the old window (`alerting_window_s11a_qa_old.rs`, `alerting_window.rs` of `6be09e6d` verbatim,
//!    cut before its test modules) against the new `Series` / `Shard` under `Fixed`, on streams of one-second keys with
//!    holes, repeats, reordering, a seq that goes back or restarts at 0, new sessions, reconnects with a counter that
//!    starts again, non-finite values, every window length; then through `judge_message` (the evaluator's own
//!    function) with a window of the old shard against one of the new shard, on rules of both comparators;
//! 2. which keys can be `Learn` (the runner's policy for every catalog row and for keys the catalog does not know);
//! 3. the SAFETY of `Learn`: the staleness of an average per cadence (honest and adversarial), the flip and the
//!    starvation attacks, a model of the agent's loop under stalls, the seq limits, a change of cadence at run time,
//!    the latency of an alert on a ten-second key, memory and CPU;
//! 4. the catalog, the refusal and the pure semantics: properties of the reviewer's own.
//!
//! The big loops read `QA_S11A_STREAMS` (default: a size that runs in a few seconds in the plain tier).
use crate::alerting::{Comparator, EvaluatorRule, Severity, evaluate_threshold};
use crate::alerting_cadence::{CADENCES, Cadence, CadencePolicy, STEP_HISTORY};
use crate::alerting_catalog::*;
use crate::alerting_judge::{MetricPoint, judge_message};
use crate::alerting_window as new;
use crate::alerting_window_s11a_qa_old as old;
use std::collections::HashMap;
use uuid::Uuid;

// ---------------------------------------------------------------------------------------------------------------
// a seeded generator of the reviewer's own
// ---------------------------------------------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03)
    }
    fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn chance(&mut self, per_mille: u64) -> bool {
        self.below(1000) < per_mille
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

fn streams() -> u64 {
    std::env::var("QA_S11A_STREAMS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1500)
}

const SESSIONS: [&str; 4] = ["sess-a", "sess-b", "", "sess-\u{1F600}"];

/// One sample of a stream: (session, seq, value).
type Pt = (&'static str, u64, f64);

fn odd_value(rng: &mut Rng) -> f64 {
    match rng.below(10) {
        0 => f64::NAN,
        1 => f64::INFINITY,
        2 => f64::NEG_INFINITY,
        3 => -0.0,
        4 => f64::MAX,
        5 => f64::MIN_POSITIVE / 2.0,
        6 => 1e300,
        7 => -1e300,
        8 => f64::from_bits(1),
        _ => 0.1,
    }
}

/// A stream of a ONE-SECOND key as an agent and a network can make it: the counter goes up by one, with holes, repeats,
/// swapped neighbours, a step back, a restart at 0, a reconnect (a new session, whose counter starts at 0, at 1 or goes
/// on), the same session name restarting its counter, and the occasional non-finite value.
fn one_second_stream(rng: &mut Rng, n: usize, hostile: bool) -> Vec<Pt> {
    let mut out = Vec::with_capacity(n + 4);
    let mut session = *rng.pick(&SESSIONS);
    let mut seq: u64 = rng.below(3);
    let mut level = rng.unit() * 100.0;
    let loss = rng.below(80); // per mille of holes
    while out.len() < n {
        let mut v = level + (rng.unit() - 0.5) * 10.0;
        if rng.chance(8) {
            level = rng.unit() * 100.0;
        }
        if rng.chance(if hostile { 40 } else { 6 }) {
            v = odd_value(rng);
        }
        let r = rng.below(1000);
        let hole = loss;
        if r < 700 - hole.min(100) {
            seq = seq.saturating_add(1);
            out.push((session, seq, v));
        } else if r < 700 {
            seq = seq.saturating_add(2 + rng.below(8));
            out.push((session, seq, v));
        } else if r < 740 {
            out.push((session, seq, v)); // a repeat
        } else if r < 770 {
            // two neighbours arrive swapped
            out.push((session, seq.saturating_add(2), v));
            out.push((session, seq.saturating_add(1), v + 1.0));
            seq = seq.saturating_add(2);
        } else if r < 800 {
            seq = seq.saturating_sub(1 + rng.below(5));
            out.push((session, seq, v));
        } else if r < 815 {
            seq = 0;
            out.push((session, 0, v));
        } else if r < 850 {
            // the agent reconnects: a new session, the counter starts at 0 or at 1 or goes on
            session = *rng.pick(&SESSIONS);
            seq = match rng.below(3) {
                0 => 0,
                1 => 1,
                _ => seq.saturating_add(1),
            };
            out.push((session, seq, v));
        } else if r < 860 {
            // the same session restarts its counter at 1
            seq = 1;
            out.push((session, seq, v));
        } else if hostile && r < 900 {
            seq = *rng.pick(&[
                u64::MAX,
                u64::MAX - 1,
                u64::from(u32::MAX),
                u64::from(u32::MAX) + 1,
                65_536,
                100_000,
                1 << 40,
            ]);
            out.push((session, seq, v));
        } else {
            seq = seq.saturating_add(1);
            out.push((session, seq, v));
        }
    }
    out
}

fn bits(v: Option<f64>) -> Option<u64> {
    v.map(f64::to_bits)
}

const WINDOWS: [usize; 9] = [0, 1, 2, 3, 5, 10, 64, 1024, 5000];

fn same_series_state(o: &old::Series, n: &new::Series) -> Result<(), String> {
    if o.ring.len() != n.ring.len() {
        return Err("ring length".into());
    }
    if o.ring
        .iter()
        .zip(n.ring.iter())
        .any(|(a, b)| a.to_bits() != b.to_bits())
    {
        return Err("ring contents".into());
    }
    if o.sum.to_bits() != n.sum.to_bits() {
        return Err("sum".into());
    }
    if o.last_seq != n.last_seq
        || o.last_session != n.last_session
        || o.last_was_finite != n.last_was_finite
        || o.last_ms != n.last_ms
    {
        return Err("last".into());
    }
    if n.cadence != Cadence::new() {
        return Err("a Fixed series touched its cadence".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// 1a. Series: old against new Fixed
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn d1_a_fixed_series_is_the_old_series_on_every_stream() {
    let mut pushes = 0u64;
    let mut with_average = 0u64;
    for seed in 0..streams() {
        let mut rng = Rng::new(seed);
        let n = 150 + rng.below(250) as usize;
        let stream = one_second_stream(&mut rng, n, seed % 3 == 0);
        for &w in &WINDOWS {
            let mut o = old::Series::fresh(w);
            let mut a = new::Series::fresh(w);
            let mut b = new::Series::fresh(w);
            for (i, (s, seq, v)) in stream.iter().enumerate() {
                let now = i as i64 * 1000;
                let po = o.push(now, *v, s, *seq);
                let pa = a.push(now, *v, s, *seq);
                let pb = b.push_with(
                    now,
                    &new::Sample {
                        value: *v,
                        session_id: s,
                        seq: *seq,
                    },
                    CadencePolicy::Fixed,
                );
                assert_eq!(bits(po), bits(pa), "push: seed {seed} w {w} i {i}");
                assert_eq!(bits(po), bits(pb), "push_with: seed {seed} w {w} i {i}");
                if let Err(e) = same_series_state(&o, &a) {
                    panic!("state {e}: seed {seed} w {w} i {i}");
                }
                if let Err(e) = same_series_state(&o, &b) {
                    panic!("state (push_with) {e}: seed {seed} w {w} i {i}");
                }
                pushes += 1;
                with_average += u64::from(po.is_some());
            }
        }
    }
    eprintln!("d1: {pushes} pushes x 3 series compared, {with_average} with an average");
    assert!(
        with_average > pushes / 3,
        "the streams are not trivially empty"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// 1b. Shard: old against new (push and push_with Fixed), with cap, quota, sweeps, expiry and a clock that jumps
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn d2_a_fixed_shard_is_the_old_shard_on_every_stream() {
    let servers: Vec<Uuid> = (1..=4u128).map(Uuid::from_u128).collect();
    let keys = ["cpu.total_pct", "mem.free_pct", "x.unknown"];
    let dims = ["default", "core=0", "core=1"];
    let mut pushes = 0u64;
    let mut refused = 0u64;
    for seed in 0..streams() {
        let mut rng = Rng::new(seed ^ 0xABCD);
        let cap = 1 + rng.below(30) as usize;
        let quota = 1 + rng.below(10) as usize;
        let mut o = old::Shard::new(cap, quota, 0);
        let mut a = new::Shard::new(cap, quota, 0);
        let mut b = new::Shard::new(cap, quota, 0);
        // one stream per (server, key, dim); the shard is fed round robin with a clock of its own
        let mut sts: Vec<Vec<Pt>> = (0..servers.len() * keys.len() * dims.len())
            .map(|_| {
                let n = 60 + rng.below(80) as usize;
                let hostile = rng.chance(300);
                one_second_stream(&mut rng, n, hostile)
            })
            .collect();
        let mut pos = vec![0usize; sts.len()];
        let mut now: i64 = 0;
        let mut window = 1 + rng.below(12) as usize;
        for step in 0..400 {
            let idx = rng.below(sts.len() as u64) as usize;
            let p = pos[idx] % sts[idx].len();
            pos[idx] += 1;
            let (s, seq, v) = sts[idx][p];
            let si = idx / (keys.len() * dims.len());
            let ki = (idx / dims.len()) % keys.len();
            let di = idx % dims.len();
            now += match rng.below(100) {
                0..=2 => 601_000,
                3..=4 => 31_000,
                5..=6 => -40_000,
                7 => 60_000,
                _ => 1000,
            };
            if rng.chance(20) {
                window = *rng.pick(&[1usize, 3, 10, 64, 2000]);
            }
            let r = new::SeriesRef {
                server_id: servers[si],
                metric_key: keys[ki],
                dim_hash: dims[di],
            };
            let ro = old::SeriesRef {
                server_id: servers[si],
                metric_key: keys[ki],
                dim_hash: dims[di],
            };
            let so = old::Sample {
                value: v,
                session_id: s,
                seq,
            };
            let sn = new::Sample {
                value: v,
                session_id: s,
                seq,
            };
            let po = o.push(now, &ro, &so, window);
            let pa = a.push(now, &r, &sn, window);
            let pb = b.push_with(
                now,
                &r,
                &sn,
                new::WindowSpec {
                    size: window,
                    cadence: CadencePolicy::Fixed,
                },
            );
            for (tag, pn) in [("push", &pa), ("push_with", &pb)] {
                assert_eq!(
                    bits(po.average),
                    bits(pn.average),
                    "{tag} avg seed {seed} step {step}"
                );
                assert_eq!(
                    format!("{:?}", po.log),
                    format!("{:?}", pn.log),
                    "{tag} log seed {seed}"
                );
            }
            for (tag, sh) in [("a", &a), ("b", &b)] {
                assert_eq!(
                    o.series_count(),
                    sh.series_count(),
                    "{tag} count seed {seed}"
                );
                assert_eq!(
                    o.refused_total(),
                    sh.refused_total(),
                    "{tag} refused seed {seed}"
                );
                assert_eq!(
                    o.quota_refused_total(),
                    sh.quota_refused_total(),
                    "{tag} quota refused seed {seed}"
                );
                assert_eq!(
                    o.sample_count(),
                    sh.sample_count(),
                    "{tag} samples seed {seed}"
                );
                assert!(
                    sh.inconsistency().is_none(),
                    "{tag} {:?}",
                    sh.inconsistency()
                );
            }
            for sv in &servers {
                assert_eq!(o.series_of_server(*sv), a.series_of_server(*sv));
                assert_eq!(a.series_of_server(*sv), b.series_of_server(*sv));
            }
            let ro2 = old::SeriesRef {
                server_id: servers[si],
                metric_key: keys[ki],
                dim_hash: dims[di],
            };
            let so_samples: Vec<u64> = o.samples_of(&ro2).iter().map(|x| x.to_bits()).collect();
            let sa_samples: Vec<u64> = a.samples_of(&r).iter().map(|x| x.to_bits()).collect();
            assert_eq!(so_samples, sa_samples, "samples seed {seed} step {step}");
            pushes += 1;
            refused = o.refused_total();
        }
        sts.clear();
    }
    eprintln!("d2: {pushes} shard pushes compared; last refused_total {refused}");
}

// ---------------------------------------------------------------------------------------------------------------
// 1c. through the evaluator's own function: judge_message with a window of each shard
// ---------------------------------------------------------------------------------------------------------------

fn rule(rng: &mut Rng, key: &str, cluster: Uuid, n: u128) -> EvaluatorRule {
    let spelling = *rng.pick(&["above", "below", "above", "below", "ABOVE", ">", "Above"]);
    EvaluatorRule {
        id: Uuid::from_u128(n),
        user_id: Uuid::from_u128(1),
        cluster_id: cluster,
        metric_key: key.to_string(),
        dimension_filter_json: if rng.chance(150) {
            Some(r#"{"core":"0"}"#.to_string())
        } else if rng.chance(30) {
            Some("not json".to_string())
        } else {
            None
        },
        comparator: spelling.to_string(),
        warn_enabled: rng.chance(700),
        warn_threshold: rng.below(120) as i32 - 10,
        crit_enabled: rng.chance(700),
        crit_threshold: rng.below(120) as i32 - 10,
        cooldown_seconds: 300,
        channels_json: None,
        target_user_id: None,
        group_id: None,
    }
}

fn severity_of(s: Severity) -> u8 {
    match s {
        Severity::Warn => 1,
        Severity::Crit => 2,
    }
}

#[test]
fn d3_the_evaluator_function_gives_the_same_triggers_and_verdicts_with_the_old_and_the_new_window()
{
    let keys = [
        "cpu.total_pct",
        "mem.free_pct",
        "web.5xx_per_min",
        "license.days_until_expiry",
        "cpu.total",   // a key nobody lists
        "load.1m",     // ditto (the characterisation tests use it)
        "x.unknown.y", // ditto
    ];
    for k in keys {
        assert_eq!(
            cadence_policy_for(k, ALERT_CATALOG),
            CadencePolicy::Fixed,
            "{k} must be Fixed for the differential to be an identity"
        );
    }
    let server = Uuid::from_u128(77);
    let mut messages = 0u64;
    let mut triggers_seen = 0u64;
    for seed in 0..streams() {
        let mut rng = Rng::new(seed ^ 0x51AB);
        let cluster = Uuid::from_u128(5);
        let nrules = 1 + rng.below(6) as usize;
        let rules: Vec<EvaluatorRule> = (0..nrules)
            .map(|i| {
                let k = *rng.pick(&keys);
                rule(&mut rng, k, cluster, 100 + i as u128)
            })
            .collect();
        let stream = one_second_stream(&mut rng, 160, seed % 5 == 0);
        let mut o = old::Shard::new(20_000, 2000, 0);
        let mut nw = new::Shard::new(20_000, 2000, 0);
        let window = 10;
        for (i, (s, seq, v)) in stream.iter().enumerate() {
            let now = i as i64 * 1000;
            // a message: every key, the two cores of the cpu key
            let mut metrics = Vec::new();
            for k in keys {
                if rng.chance(900) {
                    let mut labels = HashMap::new();
                    if k == "cpu.total_pct" && rng.chance(500) {
                        labels.insert("core".to_string(), (rng.below(2)).to_string());
                    }
                    let value = if rng.chance(200) {
                        *v
                    } else {
                        (*v * 0.5).clamp(-1e6, 1e6)
                    };
                    metrics.push(MetricPoint {
                        metric_key: k.to_string(),
                        labels,
                        value,
                    });
                }
            }
            let mut malformed_o = Vec::new();
            let mut malformed_n = Vec::new();
            let (to, vo) = judge_message(
                &rules,
                &metrics,
                |m, dim| {
                    let dim = dim.to_string();
                    o.push(
                        now,
                        &old::SeriesRef {
                            server_id: server,
                            metric_key: &m.metric_key,
                            dim_hash: &dim,
                        },
                        &old::Sample {
                            value: m.value,
                            session_id: s,
                            seq: *seq,
                        },
                        window,
                    )
                    .average
                },
                |id| malformed_o.push(id),
            );
            let (tn, vn) = judge_message(
                &rules,
                &metrics,
                |m, dim| {
                    let dim = dim.to_string();
                    let spec = new::WindowSpec {
                        size: window,
                        cadence: cadence_policy_for(&m.metric_key, ALERT_CATALOG),
                    };
                    nw.push_with(
                        now,
                        &new::SeriesRef {
                            server_id: server,
                            metric_key: &m.metric_key,
                            dim_hash: &dim,
                        },
                        &new::Sample {
                            value: m.value,
                            session_id: s,
                            seq: *seq,
                        },
                        spec,
                    )
                    .average
                },
                |id| malformed_n.push(id),
            );
            assert_eq!(
                malformed_o, malformed_n,
                "malformed filter calls, seed {seed} i {i}"
            );
            let norm = |t: &HashMap<Uuid, crate::alerting::RuleTrigger>| {
                let mut v: Vec<(Uuid, u8, u64, String)> = t
                    .iter()
                    .map(|(id, t)| {
                        (
                            *id,
                            severity_of(t.severity),
                            t.avg_value.to_bits(),
                            t.dim_hash.clone(),
                        )
                    })
                    .collect();
                v.sort();
                v
            };
            assert_eq!(norm(&to), norm(&tn), "triggers seed {seed} i {i}");
            let normv = |v: &crate::alerting_judge::Verdicts| {
                let mut out: Vec<(Uuid, Vec<String>, Vec<String>)> = v
                    .rules()
                    .iter()
                    .map(|(id, rv)| {
                        let mut b: Vec<String> = rv.breaching().iter().cloned().collect();
                        let mut c: Vec<String> = rv.clear().iter().cloned().collect();
                        b.sort();
                        c.sort();
                        (*id, b, c)
                    })
                    .collect();
                out.sort();
                out
            };
            assert_eq!(normv(&vo), normv(&vn), "verdicts seed {seed} i {i}");
            messages += 1;
            triggers_seen += to.len() as u64;
        }
    }
    eprintln!("d3: {messages} messages, {triggers_seen} triggers, all identical");
    assert!(
        triggers_seen > 100,
        "the rules must fire sometimes for the test to mean anything"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// 2. who can be Learn
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn p1_no_one_second_key_can_learn_and_every_slow_or_opt_in_key_does() {
    let (mut learn, mut fixed) = (0, 0);
    for row in ALERT_CATALOG {
        let p = cadence_policy_for(row.key, ALERT_CATALOG);
        match row.class {
            DefaultClass::Always => {
                assert_eq!(p, CadencePolicy::Fixed, "{}", row.key);
                fixed += 1;
            }
            _ => {
                assert_eq!(p, CadencePolicy::Learn { start: 10 }, "{}", row.key);
                learn += 1;
            }
        }
    }
    assert_eq!((learn, fixed), (85, 44));
    // the keys the old tests and the mock agent use, and arbitrary text, stay Fixed
    for k in [
        "",
        "cpu.total",
        "mem.used",
        "load.1m",
        "x",
        "app",
        "app.",
        "application.x",
        "APP.x.y",
        " app.x.y",
        "xapp.x.y",
        "web.requests",
        "proc.cpu",
        "discovery.x",
    ] {
        assert_eq!(
            cadence_policy_for(k, ALERT_CATALOG),
            CadencePolicy::Fixed,
            "{k:?}"
        );
    }
    // QA of S11a: the declarative namespace learns
    for k in ["app.nginx.requests", "app.a.b", "app.x"] {
        assert_eq!(
            cadence_policy_for(k, ALERT_CATALOG),
            CadencePolicy::Learn { start: 10 },
            "{k}"
        );
    }
    // an explicit row beats the prefix
    let table = [CatalogKey {
        key: "app.x.y",
        class: DefaultClass::Always,
        alertable: true,
    }];
    assert_eq!(cadence_policy_for("app.x.y", &table), CadencePolicy::Fixed);
}

// ---------------------------------------------------------------------------------------------------------------
// 3. the safety of Learn
// ---------------------------------------------------------------------------------------------------------------

/// A series under test with the seq of every push kept (so the steps inside its ring can be read).
struct Probe {
    series: new::Series,
    seqs: Vec<u64>,
    policy: CadencePolicy,
    session: &'static str,
}

impl Probe {
    fn new(window: usize, policy: CadencePolicy) -> Self {
        Probe {
            series: new::Series::fresh(window),
            seqs: Vec::new(),
            policy,
            session: "s",
        }
    }
    fn push(&mut self, seq: u64, v: f64) -> Option<f64> {
        let r = self.series.push_with(
            0,
            &new::Sample {
                value: v,
                session_id: self.session,
                seq,
            },
            self.policy,
        );
        self.seqs.push(seq);
        if self.seqs.len() > 4096 {
            self.seqs.drain(..2048);
        }
        r
    }
    /// The seq of the samples that are in the ring now, oldest first.
    fn ring_seqs(&self) -> &[u64] {
        let n = self.series.ring.len();
        &self.seqs[self.seqs.len() - n..]
    }
    fn span(&self) -> u64 {
        let s = self.ring_seqs();
        s.last().unwrap() - s.first().unwrap()
    }
    fn steps_in_ring(&self) -> Vec<u64> {
        self.ring_seqs().windows(2).map(|w| w[1] - w[0]).collect()
    }
}

/// Every step inside a ring of a learning series is a member of the cadence set, whatever the stream was.
#[test]
fn l1_inside_a_learning_ring_every_step_is_a_cadence_and_the_span_is_bounded() {
    let alphabet: [u64; 15] = [1, 2, 3, 5, 7, 8, 9, 10, 11, 15, 20, 30, 40, 60, 181];
    let mut max_span_by_window: HashMap<usize, u64> = HashMap::new();
    let mut mixed_rings = 0u64;
    for seed in 0..streams() * 4 {
        let mut rng = Rng::new(seed ^ 0x77);
        let window = *rng.pick(&[3usize, 5, 10, 30]);
        let start = *rng.pick(&[1u16, 10, 30, 60, 7]);
        let mut p = Probe::new(window, CadencePolicy::Learn { start });
        let mut seq = 1u64;
        let mut run_step = *rng.pick(&alphabet);
        for _ in 0..400 {
            if rng.chance(120) {
                run_step = *rng.pick(&alphabet);
            }
            seq += if rng.chance(30) {
                *rng.pick(&alphabet)
            } else {
                run_step
            };
            p.push(seq, rng.unit());
            let steps = p.steps_in_ring();
            for s in &steps {
                assert!(
                    CADENCES.contains(&(*s as u16)) && *s <= 60,
                    "seed {seed}: step {s} inside a ring"
                );
            }
            assert!(p.span() <= (window as u64 - 1) * 60);
            if steps.windows(2).any(|w| w[0] != w[1]) {
                mixed_rings += 1;
            }
            let e = max_span_by_window.entry(window).or_default();
            *e = (*e).max(p.span());
        }
    }
    eprintln!(
        "l1: max span seen by window {max_span_by_window:?}; rings with two different steps: {mixed_rings}"
    );
}

/// The staleness table: how old the OLDEST sample of the window is, at the newest sample, in seconds.
#[test]
fn l2_the_staleness_table_honest_and_adversarial() {
    let window = 10u64;
    eprintln!(
        "l2: window of {window} samples; oldest sample age in seconds when the window is full"
    );
    for &c in &CADENCES {
        let mut p = Probe::new(window as usize, CadencePolicy::Learn { start: c });
        let mut seq = 1;
        for _ in 0..40 {
            seq += u64::from(c);
            p.push(seq, 1.0);
        }
        assert_eq!(p.ring_seqs().len() as u64, window);
        assert_eq!(p.span(), (window - 1) * u64::from(c));
        eprintln!(
            "l2: honest cadence {c:>2}: oldest sample {} s old",
            p.span()
        );
    }
    // adversarial: the largest span a hostile pattern reaches for a ring that mixes steps, found by search
    let mut best_mixed = 0u64;
    let mut best_any = 0u64;
    for seed in 0..streams() * 8 {
        let mut rng = Rng::new(seed ^ 0x1234);
        let mut p = Probe::new(window as usize, CadencePolicy::Learn { start: 10 });
        let mut seq = 1;
        let mut run = *rng.pick(&[1u64, 2, 5, 10, 15, 30, 60]);
        for _ in 0..300 {
            if rng.chance(150) {
                run = *rng.pick(&[1u64, 2, 5, 10, 15, 30, 60, 3, 7, 20]);
            }
            seq += run;
            p.push(seq, 1.0);
            let steps = p.steps_in_ring();
            best_any = best_any.max(p.span());
            if steps.windows(2).any(|w| w[0] != w[1]) {
                best_mixed = best_mixed.max(p.span());
            }
        }
    }
    eprintln!(
        "l2: adversarial search (window 10, start 10): widest ring {best_any} s, widest ring with MIXED steps {best_mixed} s"
    );
    assert!(best_any <= (window - 1) * 60);
}

/// A hand-built mixed ring: the history [10, 5, 5, 10, 10] and then a step of 5 flips the median to 5 and the very
/// step continues the window (a ring of steps 10, 10, 5).
#[test]
fn l3_the_median_can_flip_on_the_step_that_continues_the_window_a_mixed_ring_exists_and_is_bounded()
{
    let mut p = Probe::new(10, CadencePolicy::Learn { start: 10 });
    let mut seq = 100;
    p.push(seq, 1.0);
    // steps: 10 (continues), 5 (restart), 5 (restart), 10, 10 (continue), then 5 continues by a flip
    let steps = [10u64, 5, 5, 10, 10, 5];
    let mut continued = Vec::new();
    for s in steps {
        seq += s;
        let before = p.series.ring.len();
        p.push(seq, 1.0);
        continued.push(p.series.ring.len() > before);
    }
    eprintln!(
        "l3: continued = {continued:?}, ring steps {:?}",
        p.steps_in_ring()
    );
    // the third step (the second 5) already makes the median 5: [10, 5, 5] -> 5, and that very step continues
    assert_eq!(continued, vec![true, false, true, true, true, true]);
    let steps = p.steps_in_ring();
    assert!(
        steps.windows(2).any(|w| w[0] != w[1]),
        "a ring of mixed steps: {steps:?}"
    );
}

/// Alternating steps (a hostile or broken agent): no window, no average, as a one-second key with a hole every second
/// step never had one either.
#[test]
fn l4_alternating_steps_starve_the_window_and_nothing_else() {
    for (a, b) in [(10u64, 5u64), (10, 9), (10, 11), (10, 20), (1, 2)] {
        let mut p = Probe::new(10, CadencePolicy::Learn { start: a as u16 });
        let mut seq = 1;
        let mut averages = 0;
        for i in 0..400 {
            seq += if i % 2 == 0 { a } else { b };
            averages += u64::from(p.push(seq, 1.0).is_some());
            assert!(p.series.ring.len() <= 10);
        }
        eprintln!(
            "l4: steps {a},{b} alternating: {averages} averages in 400 pushes (cadence {})",
            p.series.cadence.current()
        );
    }
}

/// A model of the agent's loop (`sampling.rs`: one `seq` per loop iteration, a `Delay` interval so that a slow collect
/// makes the iteration longer; `ports/scheduler.rs`: a slow collector is due on a grid of WALL-CLOCK periods). A stall
/// of the host moves the wall clock and not the seq, so a ten-second collector can run at a seq step of 9, 8, ...
/// This is a MODEL of that reading, not a measurement of the agent.
fn slow_key_seqs_under_stalls(
    rng: &mut Rng,
    ticks: u64,
    stall_per_mille: u64,
    stall_max: u64,
) -> Vec<u64> {
    let period = 10.0f64;
    let mut wall = 0.0f64;
    let mut next_due = 3.0f64; // the jitter of the first run
    let mut out = Vec::new();
    for seq in 1..=ticks {
        wall += 1.0;
        if rng.chance(stall_per_mille) {
            wall += 1.0 + rng.below(stall_max) as f64;
        }
        // `Scheduler::due`: due when its grid point is at most EARLY_SLACK ahead; its next point is the first one past that
        if next_due <= wall + 0.25 {
            out.push(seq);
            next_due += period;
            while next_due <= wall + 0.25 {
                next_due += period;
            }
        }
    }
    out
}

#[test]
fn l5_a_stalling_host_starves_a_ten_second_key_the_model_of_the_agent_loop() {
    eprintln!(
        "l5: model, 10 s key, window 10 (warm-up 3), 40,000 ticks; share of pushes that return an average"
    );
    let mut shares = Vec::new();
    for &(stall, label) in &[
        (0u64, "no stalls"),
        (5, "0.5% of ticks stall 2-3 s"),
        (20, "2%"),
        (50, "5%"),
        (150, "15%"),
    ] {
        let mut rng = Rng::new(4242 + stall);
        let seqs = slow_key_seqs_under_stalls(&mut rng, 40_000, stall, 2);
        let mut p = Probe::new(10, CadencePolicy::Learn { start: 10 });
        let (mut avg, mut n) = (0u64, 0u64);
        let mut off_grid = 0u64;
        let mut last = None;
        for s in &seqs {
            if let Some(l) = last {
                if s - l != 10 {
                    off_grid += 1;
                }
            }
            last = Some(*s);
            avg += u64::from(p.push(*s, 1.0).is_some());
            n += 1;
        }
        let share = avg as f64 / n as f64;
        eprintln!(
            "l5: {label:<28} pushes {n:>5}, steps not 10: {off_grid:>4}, with average {avg:>5} = {:.1}%",
            share * 100.0
        );
        shares.push(share);
    }
    assert!(
        shares[0] > 0.99,
        "no stalls: the window is complete (got {})",
        shares[0]
    );
}

/// The window of a rule is N SAMPLES of its key: the age of what it averages is N cadences.
#[test]
fn l6_a_change_of_cadence_at_run_time_is_relearned_in_three_steps() {
    eprintln!(
        "l6: pushes (after the switch) until the first average, and the windows restarted on the way"
    );
    for &(from, to) in &[
        (10u16, 1u16),
        (1, 10),
        (10, 30),
        (30, 10),
        (10, 60),
        (60, 10),
        (10, 5),
        (5, 2),
    ] {
        let mut p = Probe::new(10, CadencePolicy::Learn { start: from });
        let mut seq = 1u64;
        for _ in 0..30 {
            seq += u64::from(from);
            p.push(seq, 1.0);
        }
        assert!(p.push(seq + u64::from(from), 1.0).is_some());
        seq += u64::from(from);
        let (mut first, mut restarts, mut n) = (None, 0, 0);
        for i in 1..=40 {
            seq += u64::from(to);
            let before = p.series.ring.len();
            let a = p.push(seq, 1.0);
            n = i;
            if p.series.ring.len() <= before && before > 0 {
                restarts += 1;
            }
            if a.is_some() && first.is_none() {
                first = Some(i);
                break;
            }
        }
        eprintln!(
            "l6: {from:>2} -> {to:>2} s: first average on push {first:?} ({} s after the switch), restarts {restarts}, ran {n}",
            first.unwrap_or(0) * u64::from(to)
        );
        assert!(first.is_some_and(|f| f <= 6));
        assert_eq!(p.series.cadence.current(), u64::from(to));
    }
}

#[test]
fn l7_the_seq_limits_do_not_panic_and_restart_the_window() {
    let mut p = Probe::new(10, CadencePolicy::Learn { start: 10 });
    let last = u64::MAX;
    p.push(last - 20, 1.0);
    p.push(last - 10, 1.0);
    p.push(last, 1.0);
    assert!(p.series.ring.len() == 3);
    // a counter at the top: no successor, no panic
    assert!(p.push(last, 1.0).is_none() || p.series.ring.len() == 1);
    assert_eq!(p.series.ring.len(), 1);
    p.push(0, 1.0);
    p.push(1, 1.0);
    // a jump of 2^40: a long absence, the cadence is kept
    let before = p.series.cadence.current();
    p.push(1 << 40, 1.0);
    p.push((1 << 40) + 10, 1.0);
    p.push((1 << 40) + 20, 1.0);
    assert_eq!(p.series.cadence.current(), before);
    assert_eq!(p.series.ring.len(), 3);
    // a step of exactly u16::MAX + 1 and u64::MAX - 1 as a step
    let mut c = Cadence::starting_at(10);
    assert!(!c.observe(u64::from(u16::MAX) + 1));
    assert!(!c.observe(u64::MAX - 1));
    assert_eq!(c.known_steps(), 0);
    // zero step is not a forward step
    let mut q = Probe::new(10, CadencePolicy::Learn { start: 10 });
    q.push(100, 1.0);
    q.push(100, 2.0);
    assert_eq!(q.series.ring.len(), 1);
    assert_eq!(q.series.cadence.known_steps(), 0);
}

/// Time to fire on a ten-second key (window 10, the default) for a step breach, by the number of samples above the
/// threshold the average needs.
#[test]
fn l8_latency_of_an_alert_on_a_ten_second_key() {
    eprintln!(
        "l8: threshold 80, quiet value 0, breach value B, window 10: seconds from the first breaching SAMPLE to the first average >= 80"
    );
    for (c, label) in [(1u64, "1 s key (Fixed)"), (10, "10 s key (Learn 10)")] {
        for b in [90.0, 100.0, 160.0, 400.0, 800.0] {
            let policy = if c == 1 {
                CadencePolicy::Fixed
            } else {
                CadencePolicy::Learn { start: 10 }
            };
            let mut p = Probe::new(10, policy);
            let mut seq = 1;
            for _ in 0..20 {
                seq += c;
                p.push(seq, 0.0);
            }
            let mut fired = None;
            for k in 0..12u64 {
                seq += c;
                if let Some(avg) = p.push(seq, b) {
                    if avg >= 80.0 {
                        fired = Some(k * c);
                        break;
                    }
                }
            }
            eprintln!(
                "l8: {label:<20} B {b:>5}: fires {fired:?} s after the first breaching sample (+ up to {c} s for it to be taken)"
            );
        }
        // cold start: the first average
        let mut p = Probe::new(
            10,
            if c == 1 {
                CadencePolicy::Fixed
            } else {
                CadencePolicy::Learn { start: 10 }
            },
        );
        let mut seq = 1;
        let mut first = None;
        for i in 1..=5u64 {
            seq += c;
            if p.push(seq, 1.0).is_some() && first.is_none() {
                first = Some(i);
            }
        }
        eprintln!(
            "l8: {c} s key cold start: first average on push {first:?} = {} s",
            (first.unwrap() - 1) * c
        );
        assert_eq!(first, Some(3));
    }
}

#[test]
fn l9_memory_per_series_and_sizes() {
    eprintln!(
        "l9: size_of Series old {} new {}; Cadence {}; 20,000 series add {} KiB",
        std::mem::size_of::<old::Series>(),
        std::mem::size_of::<new::Series>(),
        std::mem::size_of::<Cadence>(),
        20_000 * (std::mem::size_of::<new::Series>() - std::mem::size_of::<old::Series>()) / 1024
    );
    assert_eq!(std::mem::size_of::<Cadence>(), 14);
    assert!(std::mem::size_of::<new::Series>() <= std::mem::size_of::<old::Series>() + 16);
    assert_eq!(STEP_HISTORY, 5);
}

/// Memory with 20,000 learning series (the cluster cap), each with a full ring, hostile cadence states.
#[test]
fn l10_twenty_thousand_learning_series_keep_the_bounds() {
    let mut shard = new::Shard::new(20_000, 20_000, 0);
    let server = Uuid::from_u128(9);
    let spec = new::WindowSpec {
        size: 10,
        cadence: CadencePolicy::Learn { start: 10 },
    };
    for round in 0..14u64 {
        for i in 0..20_050u32 {
            let dim = format!("d{i}");
            let seq = 1 + round * 10 + u64::from(i % 3);
            let _ = shard.push_with(
                round as i64 * 1000,
                &new::SeriesRef {
                    server_id: server,
                    metric_key: "load.avg_1m",
                    dim_hash: &dim,
                },
                &new::Sample {
                    value: f64::from(i),
                    session_id: "s",
                    seq,
                },
                spec,
            );
        }
    }
    assert_eq!(shard.series_count(), 20_000);
    assert!(shard.sample_count() <= 20_000 * 10);
    assert!(shard.refused_total() > 0);
    assert!(shard.inconsistency().is_none());
}

/// CPU per push in a release build (run it with `--release --ignored`): Fixed against Learn.
#[test]
#[ignore = "a benchmark: cargo test --release -p vezha-domain --lib l11 -- --ignored --nocapture"]
fn l11_pushes_per_second_fixed_against_learn() {
    let n: u64 = 5_000_000;
    for (label, policy, step) in [
        ("old (verbatim)", None, 1u64),
        ("Fixed, step 1", Some(CadencePolicy::Fixed), 1),
        (
            "Learn{10}, step 10",
            Some(CadencePolicy::Learn { start: 10 }),
            10,
        ),
        (
            "Learn{10}, step 1 (restart each push)",
            Some(CadencePolicy::Learn { start: 10 }),
            1,
        ),
    ] {
        let t = std::time::Instant::now();
        let mut acc = 0.0f64;
        match policy {
            None => {
                let mut s = old::Series::fresh(10);
                for i in 1..=n {
                    if let Some(a) = s.push(0, (i % 100) as f64, "session-0123456789", i * step) {
                        acc += a;
                    }
                }
            }
            Some(pol) => {
                let mut s = new::Series::fresh(10);
                for i in 1..=n {
                    let smp = new::Sample {
                        value: (i % 100) as f64,
                        session_id: "session-0123456789",
                        seq: i * step,
                    };
                    if let Some(a) = s.push_with(0, &smp, pol) {
                        acc += a;
                    }
                }
            }
        }
        let secs = t.elapsed().as_secs_f64();
        eprintln!(
            "l11: {label:<40} {:>6.1} M pushes/s (acc {acc:.0})",
            n as f64 / secs / 1e6
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 4. catalog and refusal
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn c1_the_catalog_is_well_formed() {
    let mut seen = std::collections::HashSet::new();
    let mut counts = [0, 0, 0];
    for row in ALERT_CATALOG {
        assert!(seen.insert(row.key), "duplicate {}", row.key);
        assert!(!row.key.is_empty() && row.key.trim() == row.key);
        assert!(
            !row.key.chars().any(|c| c.is_ascii_uppercase()),
            "{}",
            row.key
        );
        assert_eq!(
            row.alertable,
            row.class == DefaultClass::Always,
            "{}",
            row.key
        );
        counts[match row.class {
            DefaultClass::Always => 0,
            DefaultClass::Slow => 1,
            DefaultClass::OptIn => 2,
        }] += 1;
        assert!(!is_declarative_key(row.key), "{}", row.key);
    }
    assert_eq!(counts, [44, 66, 19]);
    assert_eq!(ALERT_CATALOG.len(), 129);
}

#[test]
fn c2_the_update_rule_looks_at_the_key_only_when_it_changes() {
    use crate::alert_rule::validate_alert_rule_metric as v;
    // create: stored None
    assert!(v(Some("cpu.total_pct"), None).is_ok());
    assert_eq!(
        v(Some("load.avg_1m"), None),
        Err(KeyRefusal::NotAlertable(DefaultClass::Slow))
    );
    assert_eq!(
        v(Some("psi.full_pct"), None),
        Err(KeyRefusal::NotAlertable(DefaultClass::OptIn))
    );
    assert!(v(Some("whatever.unknown"), None).is_ok());
    assert!(v(Some("app.nginx.requests"), None).is_ok());
    // update: the same key as stored is never looked at, even a slow one; a request without a key neither
    assert!(v(Some("load.avg_1m"), Some("load.avg_1m")).is_ok());
    assert!(v(None, Some("load.avg_1m")).is_ok());
    // a CHANGE to a slow key is refused, to an alertable one is accepted, from a slow one to an alertable one too
    assert!(v(Some("load.avg_5m"), Some("load.avg_1m")).is_err());
    assert!(v(Some("cpu.total_pct"), Some("load.avg_1m")).is_ok());
    assert!(v(Some("load.avg_1m"), Some("cpu.total_pct")).is_err());
    // lookalikes are not the key: the match is exact
    for k in [
        "Load.avg_1m",
        "load.avg_1m ",
        " load.avg_1m",
        "load.avg_1m\0",
        "LOAD.AVG_1M",
    ] {
        assert!(
            v(Some(k), None).is_ok(),
            "{k:?} is an unknown key and is allowed (it matches no metric either)"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 5. the pure semantics
// ---------------------------------------------------------------------------------------------------------------

use crate::alert_semantics::*;

fn plain_rule(comparator: &str, warn: Option<i32>, crit: Option<i32>) -> EvaluatorRule {
    EvaluatorRule {
        id: Uuid::from_u128(1),
        user_id: Uuid::from_u128(2),
        cluster_id: Uuid::from_u128(3),
        metric_key: "k".into(),
        dimension_filter_json: None,
        comparator: comparator.into(),
        warn_enabled: warn.is_some(),
        warn_threshold: warn.unwrap_or(0),
        crit_enabled: crit.is_some(),
        crit_threshold: crit.unwrap_or(0),
        cooldown_seconds: 300,
        channels_json: None,
        target_user_id: None,
        group_id: None,
    }
}

fn neighbours(t: f64) -> Vec<f64> {
    let b = t.to_bits();
    let mut v = vec![
        t,
        f64::from_bits(b.wrapping_add(1)),
        f64::from_bits(b.wrapping_sub(1)),
        t + 0.5,
        t - 0.5,
    ];
    v.extend([
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::MAX,
        f64::MIN,
        0.0,
        -0.0,
        f64::MIN_POSITIVE / 4.0,
    ]);
    v
}

#[test]
fn s1_an_integral_rule_is_judged_as_evaluate_threshold_judges_it() {
    let edges = [
        i32::MIN,
        i32::MIN + 1,
        -1,
        0,
        1,
        79,
        80,
        100,
        i32::MAX - 1,
        i32::MAX,
    ];
    let mut compared = 0u64;
    for seed in 0..streams() * 4 {
        let mut rng = Rng::new(seed ^ 0x5151);
        let cmp = *rng.pick(&["above", "below", "ABOVE", "", "gt", "lt"]);
        let pick = |rng: &mut Rng| -> Option<i32> {
            match rng.below(4) {
                0 => None,
                1 => Some(*rng.pick(&edges)),
                _ => Some(rng.below(200) as i32 - 50),
            }
        };
        let (w, c) = (pick(&mut rng), pick(&mut rng));
        let mut r = plain_rule(cmp, w, c);
        // the stored threshold of a switched-off level is not looked at
        if w.is_none() {
            r.warn_threshold = *rng.pick(&edges);
        }
        if c.is_none() {
            r.crit_threshold = *rng.pick(&edges);
        }
        let sem = RuleSemantics::of_rule(&r, &RuleExtras::default());
        let mut avgs = vec![];
        for t in [r.warn_threshold, r.crit_threshold] {
            avgs.extend(neighbours(f64::from(t)));
        }
        for avg in avgs {
            let old = evaluate_threshold(&r, avg);
            let new = sem.judge(avg);
            let expect = match old {
                Some(s) => Judgement::Breach(s),
                None => Judgement::Clear,
            };
            assert_eq!(new, expect, "rule {cmp} w {w:?} c {c:?} avg {avg:e}");
            compared += 1;
        }
    }
    eprintln!("s1: {compared} judgements identical to evaluate_threshold");
}

#[test]
fn s2_hysteresis_edges() {
    let mut r = plain_rule("above", Some(80), Some(90));
    let ex = |clear: f64| RuleExtras {
        clear_threshold: Some(clear),
        ..Default::default()
    };
    let sem = RuleSemantics::of_rule(&r, &ex(70.0));
    assert_eq!(sem.judge(95.0), Judgement::Breach(Severity::Crit));
    assert_eq!(sem.judge(80.0), Judgement::Breach(Severity::Warn));
    assert_eq!(sem.judge(79.999), Judgement::Hold);
    assert_eq!(
        sem.judge(70.0),
        Judgement::Hold,
        "equal to the clear value is still held"
    );
    assert_eq!(sem.judge(69.999), Judgement::Clear);
    // a clear value equal to the innermost threshold: no hold band at all
    let eq = RuleSemantics::of_rule(&r, &ex(80.0));
    assert_eq!(eq.judge(79.9999), Judgement::Clear);
    // below rule
    r.comparator = "below".into();
    r.warn_threshold = 20;
    r.crit_threshold = 10;
    let sem = RuleSemantics::of_rule(&r, &ex(30.0));
    assert_eq!(sem.judge(20.0), Judgement::Breach(Severity::Warn));
    assert_eq!(sem.judge(20.001), Judgement::Hold);
    assert_eq!(sem.judge(30.0), Judgement::Hold);
    assert_eq!(sem.judge(30.001), Judgement::Clear);
    // validation: the wrong side
    let above = plain_rule("above", Some(80), None);
    assert_eq!(
        validate_rule_extras(&above, &ex(80.5)).err(),
        Some(SemanticsError::ClearOnWrongSide)
    );
    assert!(validate_rule_extras(&above, &ex(80.0)).is_ok());
    assert!(validate_rule_extras(&above, &ex(-5.0)).is_ok());
    let below = plain_rule("below", None, Some(10));
    assert_eq!(
        validate_rule_extras(&below, &ex(9.5)).err(),
        Some(SemanticsError::ClearOnWrongSide)
    );
    // no level on, unknown comparator
    let none = plain_rule("above", None, None);
    assert_eq!(
        validate_rule_extras(&none, &ex(1.0)).err(),
        Some(SemanticsError::ClearWithoutLevel)
    );
    let weird = plain_rule("sideways", Some(1), None);
    assert_eq!(
        validate_rule_extras(&weird, &ex(1.0)).err(),
        Some(SemanticsError::ClearWithoutLevel)
    );
    // the clear value is checked against the innermost level of two: the WARNING level
    let two = plain_rule("above", Some(80), Some(90));
    assert_eq!(
        validate_rule_extras(&two, &ex(85.0)).err(),
        Some(SemanticsError::ClearOnWrongSide)
    );
}

#[test]
fn s3_hysteresis_never_flaps_more_than_the_rule_without_it() {
    for seed in 0..streams() * 2 {
        let mut rng = Rng::new(seed ^ 0x99);
        let thr = 50.0;
        let mut r = plain_rule("above", Some(50), None);
        r.comparator = "above".into();
        let clear = 40.0 + rng.unit() * 10.0;
        let with = RuleSemantics::of_rule(
            &r,
            &RuleExtras {
                clear_threshold: Some(clear),
                ..Default::default()
            },
        );
        let without = RuleSemantics::of_rule(&r, &RuleExtras::default());
        let flips = |sem: &RuleSemantics, xs: &[f64]| {
            let mut open = false;
            let mut flips = 0;
            for x in xs {
                match sem.judge(*x) {
                    Judgement::Breach(_) => open = true,
                    Judgement::Clear if open => {
                        open = false;
                        flips += 1;
                    }
                    _ => {}
                }
            }
            flips
        };
        let xs: Vec<f64> = (0..400).map(|_| thr + (rng.unit() - 0.5) * 16.0).collect();
        assert!(flips(&with, &xs) <= flips(&without, &xs), "seed {seed}");
    }
}

#[test]
fn s4_validation_of_the_numbers() {
    let above = plain_rule("above", Some(1), None);
    let w = |x: f64| RuleExtras {
        warn_threshold: Some(x),
        ..Default::default()
    };
    for bad in [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        1.0e15 * 1.0000001,
        -1.0e15 * 1.0000001,
        f64::MAX,
    ] {
        assert_eq!(
            validate_rule_extras(&above, &w(bad)).err(),
            Some(SemanticsError::ThresholdInvalid),
            "{bad:e}"
        );
    }
    for ok in [
        0.0,
        -0.0,
        1.0e15,
        -1.0e15,
        f64::MIN_POSITIVE,
        f64::from_bits(1),
        0.1,
        -0.5,
    ] {
        assert!(validate_rule_extras(&above, &w(ok)).is_ok(), "{ok:e}");
    }
    // a threshold in the extras of a level that is off is not looked at (but is validated as a field)
    let off = plain_rule("above", None, Some(5));
    let e = RuleExtras {
        warn_threshold: Some(1.0e20),
        ..Default::default()
    };
    assert_eq!(
        validate_rule_extras(&off, &e).err(),
        Some(SemanticsError::ThresholdInvalid)
    );
    // the order check on fractions
    let both = plain_rule("above", Some(1), Some(2));
    let e = RuleExtras {
        warn_threshold: Some(2.0),
        crit_threshold: Some(2.0),
        ..Default::default()
    };
    assert_eq!(
        validate_rule_extras(&both, &e).err(),
        Some(SemanticsError::WarningUnreachable)
    );
    let e = RuleExtras {
        warn_threshold: Some(1.5),
        crit_threshold: Some(1.6),
        ..Default::default()
    };
    assert!(validate_rule_extras(&both, &e).is_ok());
    // windows and no-data bounds
    for (n, ok) in [
        (0u32, false),
        (1, true),
        (1024, true),
        (1025, false),
        (u32::MAX, false),
    ] {
        let e = RuleExtras {
            window_samples: Some(n),
            ..Default::default()
        };
        assert_eq!(e.validate_fields().is_ok(), ok, "window {n}");
    }
    for (n, ok) in [
        (0u32, false),
        (29, false),
        (30, true),
        (600, true),
        (601, false),
        (u32::MAX, false),
    ] {
        let e = RuleExtras {
            no_data_seconds: Some(n),
            ..Default::default()
        };
        assert_eq!(e.validate_fields().is_ok(), ok, "no data {n}");
    }
    assert_eq!(effective_window(None), 10);
    assert_eq!(effective_window(Some(0)), 1);
    assert_eq!(effective_window(Some(u32::MAX)), 1024);
}

#[test]
fn s5_the_stored_json_form() {
    let ok = |t: &str| RuleExtras::parse(Some(t));
    assert_eq!(ok("").unwrap(), RuleExtras::default());
    assert_eq!(ok("   ").unwrap(), RuleExtras::default());
    assert_eq!(RuleExtras::parse(None).unwrap(), RuleExtras::default());
    assert_eq!(ok("{}").unwrap(), RuleExtras::default());
    assert_eq!(
        ok(r#"{"warnThreshold":1.5}"#).unwrap().warn_threshold,
        Some(1.5)
    );
    // a missing field is the default; null is the default
    assert_eq!(
        ok(r#"{"warnThreshold":null}"#).unwrap().warn_threshold,
        None
    );
    for bad in [
        "[]",
        "null",
        "1",
        "\"x\"",
        "{",
        "{} x",
        "{\"warnThreshold\":\"1\"}",
        "{\"windowSamples\":5.5}",
        "{\"windowSamples\":-1}",
        "{\"windowSamples\":1e3}",
        "{\"warnThreshold\":1e999}",
        "{\"warnThreshold\":NaN}",
        "\u{feff}{}",
        "{\"warnThreshold\":1,\"warnThreshold\":2}",
    ] {
        assert_eq!(ok(bad).err(), Some(SemanticsError::Malformed), "{bad:?}");
    }
    // FORWARD COMPATIBILITY: a field a later release adds makes the text of this release Malformed
    let future = ok(r#"{"warnThreshold":1.5,"evaluationMode":"avg"}"#);
    eprintln!("s5: unknown field (a later release) -> {future:?}");
    assert_eq!(future.err(), Some(SemanticsError::Malformed));
    // the size bound
    let pad = " ".repeat(EXTRAS_MAX_BYTES - 2);
    assert!(ok(&format!("{{{pad}}}")).is_ok());
    assert_eq!(
        ok(&format!("{{ {pad}}}")).err(),
        Some(SemanticsError::Malformed)
    );
    // a round trip drops absent fields
    let e = RuleExtras {
        warn_threshold: Some(0.1),
        no_data_seconds: Some(60),
        ..Default::default()
    };
    let text = serde_json::to_string(&e).unwrap();
    assert_eq!(text, r#"{"warnThreshold":0.1,"noDataSeconds":60}"#);
    assert_eq!(RuleExtras::parse(Some(&text)).unwrap(), e);
    // no text ever panics
    let mut rng = Rng::new(7);
    let alphabet = b"{}[]\":,. -0123456789eEnulltrfsabwNdCT\\\xc3\xa9";
    for _ in 0..streams() * 20 {
        let n = rng.below(40) as usize;
        let bytes: Vec<u8> = (0..n)
            .map(|_| alphabet[rng.below(alphabet.len() as u64) as usize])
            .collect();
        if let Ok(t) = std::str::from_utf8(&bytes) {
            let _ = RuleExtras::parse(Some(t));
        }
    }
}

#[test]
fn s6_tail_average_properties() {
    for seed in 0..streams() {
        let mut rng = Rng::new(seed ^ 0xAA);
        let w = *rng.pick(&[1usize, 3, 10, 40]);
        let mut s = new::Series::fresh(w);
        let mut seq = 0u64;
        for _ in 0..100 {
            seq += 1;
            let _ = s.push(0, (rng.unit() * 100.0).round(), "s", seq);
            let len = s.ring.len();
            let vals: Vec<f64> = s.ring.iter().copied().collect();
            for k in 0..=(len + 3) {
                let got = s.tail_average(k);
                let k_eff = if k == 0 || k > len { len } else { k };
                if len < k.min(3) || len == 0 {
                    assert_eq!(got, None, "k {k} len {len}");
                    continue;
                }
                let naive = vals[len - k_eff..].iter().sum::<f64>() / k_eff as f64;
                let g = got.unwrap();
                assert!(
                    (g - naive).abs() <= 1e-9 * naive.abs().max(1.0),
                    "k {k} len {len}: {g} vs {naive}"
                );
            }
            if len == w && w >= 3 {
                assert_eq!(
                    bits(s.tail_average(w)),
                    bits(s.tail_average(w + 1)),
                    "a window past the ring is the whole ring"
                );
            }
        }
    }
    // N = 0 on a ring of ONE sample: no warm-up at all (min(0, 3) = 0): reported, see the finding
    let mut one = new::Series::fresh(10);
    let _ = one.push(0, 5.0, "s", 1);
    eprintln!(
        "s6: tail_average(0) on 1 sample = {:?}; tail_average(1) = {:?}; tail_average(3) = {:?}",
        one.tail_average(0),
        one.tail_average(1),
        one.tail_average(3)
    );
}

fn ndi(now: i64, last: Option<i64>, conn: Option<i64>, cad: u64) -> NoDataInput {
    NoDataInput {
        now_secs: now,
        last_sample_secs: last,
        connected_since_secs: conn,
        cadence_ticks: cad,
    }
}

#[test]
fn n1_no_data_decisions() {
    use NoDataVerdict::*;
    assert_eq!(
        judge_no_data(None, &ndi(1000, Some(0), Some(0), 1)),
        Disabled
    );
    assert_eq!(
        judge_no_data(Some(60), &ndi(1000, Some(0), None, 1)),
        AgentDisconnected
    );
    assert_eq!(
        judge_no_data(Some(60), &ndi(1000, None, Some(0), 1)),
        NeverSeen
    );
    // the boundary: silent == period fires
    assert_eq!(
        judge_no_data(Some(60), &ndi(159, Some(100), Some(0), 1)),
        Waiting
    );
    assert_eq!(
        judge_no_data(Some(60), &ndi(160, Some(100), Some(0), 1)),
        Fire { silent_secs: 60 }
    );
    // the period is raised to three cadences: a rule of 30 s on a 60 s key fires only after 180 s
    assert_eq!(
        judge_no_data(Some(30), &ndi(279, Some(100), Some(0), 60)),
        Waiting
    );
    assert_eq!(
        judge_no_data(Some(30), &ndi(280, Some(100), Some(0), 60)),
        Fire { silent_secs: 180 }
    );
    assert_eq!(no_data_period_secs(30, 10), 30);
    assert_eq!(no_data_period_secs(30, 0), 30);
    assert_eq!(no_data_period_secs(30, u64::MAX), u64::MAX);
    // the first sample after a reconnect: the last sample is older than the connection: counted from the connection
    assert_eq!(
        judge_no_data(Some(60), &ndi(1050, Some(100), Some(1000), 1)),
        Waiting
    );
    assert_eq!(
        judge_no_data(Some(60), &ndi(1060, Some(100), Some(1000), 1)),
        Fire { silent_secs: 60 }
    );
    // a clock that goes backwards, and the extremes
    assert_eq!(
        judge_no_data(Some(60), &ndi(50, Some(100), Some(0), 1)),
        Waiting
    );
    for (n, l, c) in [
        (i64::MIN, Some(i64::MAX), Some(i64::MAX)),
        (i64::MAX, Some(i64::MIN), Some(i64::MIN)),
        (i64::MAX, Some(0), Some(i64::MIN)),
        (0, Some(i64::MIN), Some(i64::MAX)),
    ] {
        let _ = judge_no_data(Some(60), &ndi(n, l, c, u64::MAX));
    }
    assert!(matches!(
        judge_no_data(Some(60), &ndi(i64::MAX, Some(0), Some(0), 1)),
        Fire { .. }
    ));
}

#[test]
fn n2_no_data_is_monotonic_in_time_and_in_the_period() {
    for seed in 0..streams() * 4 {
        let mut rng = Rng::new(seed ^ 0xDD);
        let last = rng.below(10_000) as i64;
        let conn = rng.below(10_000) as i64;
        let cad = *rng.pick(&[1u64, 2, 5, 10, 30, 60]);
        let cfg = 30 + rng.below(571) as u32;
        let mut fired = false;
        for dt in 0..1500i64 {
            let v = judge_no_data(
                Some(cfg),
                &ndi(last.max(conn) + dt, Some(last), Some(conn), cad),
            );
            let f = matches!(v, NoDataVerdict::Fire { .. });
            assert!(
                !(fired && !f),
                "once fired, silence keeps firing (seed {seed}, dt {dt})"
            );
            fired |= f;
            if let NoDataVerdict::Fire { silent_secs } = v {
                assert!(silent_secs >= no_data_period_secs(cfg, cad));
                assert_eq!(silent_secs as i64, dt);
            }
        }
        // a longer period never fires earlier
        let at = |c: u32| {
            (0..1500i64).find(|dt| {
                matches!(
                    judge_no_data(
                        Some(c),
                        &ndi(last.max(conn) + dt, Some(last), Some(conn), cad)
                    ),
                    NoDataVerdict::Fire { .. }
                )
            })
        };
        if let (Some(a), Some(b)) = (at(cfg), at(cfg.saturating_add(17).min(600))) {
            assert!(a <= b);
        }
    }
}

#[test]
fn n3_comparator_parse_is_the_one_the_semantics_use() {
    assert_eq!(Comparator::parse("above"), Some(Comparator::Above));
    assert_eq!(Comparator::parse("ABOVE"), None);
    // the same text judged by both
    let r = plain_rule("ABOVE", Some(1), None);
    assert_eq!(
        RuleSemantics::of_rule(&r, &RuleExtras::default()).judge(10.0),
        Judgement::Clear
    );
    assert_eq!(evaluate_threshold(&r, 10.0), None);
    let _: HashMap<(), ()> = HashMap::new();
}

/// Plant C15 of the QA (`forget_steps` that leaves the write pointer where it was) survived the author's tests: after the
/// evidence is dropped the new steps must be read back as the NEWEST steps, whatever slot the pointer stood at.
#[test]
fn l12_after_the_evidence_is_dropped_a_new_rhythm_is_learned_in_three_steps_from_any_write_position()
 {
    for lead in 0..=7u64 {
        for via in ["new session", "long absence"] {
            let mut p = Probe::new(10, CadencePolicy::Learn { start: 10 });
            let mut seq = 1;
            p.push(seq, 1.0);
            for _ in 0..lead {
                seq += 10;
                p.push(seq, 1.0);
            }
            if via == "new session" {
                p.session = "other";
                seq = 1;
            } else {
                seq += 40; // longer than three cadences and no cadence itself: the evidence is dropped
            }
            p.push(seq, 1.0);
            for _ in 0..3 {
                seq += 5;
                p.push(seq, 1.0);
            }
            assert_eq!(p.series.cadence.current(), 5, "lead {lead}, {via}");
        }
    }
}

/// Pre-existing and unchanged by S11a (the old series does the same): two finite samples whose sum overflows leave the
/// running sum at infinity for as long as the ring holds ANY sample; the average is then infinite although every value in
/// the ring is small. Recorded so that nobody mistakes it for a defect of the new window.
#[test]
fn l13_a_running_sum_that_overflowed_stays_infinite_in_the_old_series_and_the_new_one() {
    let mut o = old::Series::fresh(2);
    let mut n = new::Series::fresh(2);
    let mut last = (None, None);
    for (i, v) in [1e308, 1e308, 1.0, 1.0, 1.0].into_iter().enumerate() {
        let seq = i as u64 + 1;
        last = (o.push(0, v, "s", seq), n.push(0, v, "s", seq));
        assert_eq!(bits(last.0), bits(last.1));
    }
    assert_eq!(n.ring.iter().copied().collect::<Vec<_>>(), vec![1.0, 1.0]);
    assert_eq!(
        last.1,
        Some(f64::INFINITY),
        "the ring holds [1, 1] and the average is infinite"
    );
}
