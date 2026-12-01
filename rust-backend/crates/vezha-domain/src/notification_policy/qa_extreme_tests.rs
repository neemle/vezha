//! QA of S9a: extreme numbers and size. The streams use the edges of every number a policy or an event carries (the
//! `i64` and `i32` limits, `u32::MAX` minutes and repeats, a weekday of 255, a start minute of 65 535); they run under
//! the debug profile (overflow checks on) and the release profile (off), and the digest of everything the engine
//! answered (printed with `QA_S9A_DIGEST` set) is the same in both, so no result depends on a wrapped sum. The
//! measurement of the cost of an evaluation on thousands of alerts runs only with `QA_S9A_MEASURE` set, in release.
use super::qa_props_tests::{Rng, uuid};
use super::*;
use std::collections::BTreeMap;

const BIG: [i64; 9] = [
    i64::MIN,
    i64::MIN + 1,
    -1,
    0,
    59,
    60,
    i64::MAX / 2,
    i64::MAX - 1,
    i64::MAX,
];

fn targets(rng: &mut Rng, base: u128) -> Vec<Target> {
    (0..=rng.below(2))
        .map(|i| Target::Channel(uuid(base + u128::from(i))))
        .collect()
}

fn extreme_route(rng: &mut Rng, index: u128) -> Route {
    let mut route = Route::new(uuid(1000 + index), targets(rng, index * 100));
    route.priority = rng.pick(&[i32::MIN, 0, i32::MAX]);
    route.steps = (0..rng.below(4))
        .map(|i| EscalationStep {
            delay_secs: rng.pick(&BIG),
            targets: targets(rng, index * 100 + 10 + u128::from(i)),
        })
        .collect();
    route.repeat = (rng.below(2) == 0).then(|| Repeat {
        every_secs: rng.pick(&BIG),
        max_repeats: rng.pick(&[0, 1, 5, u32::MAX]),
    });
    route.grouping = (rng.below(3) == 0).then(|| Grouping {
        group_by: vec!["team".to_string()],
        wait_secs: rng.pick(&BIG),
    });
    route
}

fn extreme_silence(rng: &mut Rng, n: u128) -> Silence {
    let window = WeeklyWindow {
        weekday: rng.pick(&[0, 6, 7, 255]),
        start_minute: rng.pick(&[0, 1_439, 1_440, u16::MAX]),
        duration_minutes: rng.pick(&[0, 1, 10_080, u32::MAX]),
    };
    Silence {
        id: uuid(5000 + n),
        creator: uuid(9),
        created_at: rng.pick(&BIG),
        comment: String::new(),
        scope: Scope::default(),
        start: rng.pick(&BIG),
        end: rng.pick(&BIG),
        recurrence: (rng.below(2) == 0).then(|| Recurrence {
            utc_offset_secs: rng.pick(&[i32::MIN, i32::MAX, 0, -64_800, 64_801]),
            windows: vec![window],
        }),
    }
}

fn extreme_policy(rng: &mut Rng) -> PolicySet {
    let routes = (1..=1 + rng.below(3)).map(|i| extreme_route(rng, u128::from(i)));
    let mut policy = PolicySet::routed(routes.collect());
    policy.silences = (0..rng.below(3))
        .map(|n| extreme_silence(rng, u128::from(n)))
        .collect();
    policy.flap = (rng.below(2) == 0).then(|| FlapConfig {
        window_secs: rng.pick(&BIG),
        max_transitions: rng.pick(&[0, 1, 2, u32::MAX]),
    });
    policy
}

fn key(index: u128) -> AlertKey {
    AlertKey {
        cluster: uuid(1),
        server: uuid(2),
        rule: uuid(index),
        dim: String::new(),
    }
}

fn extreme_event(rng: &mut Rng) -> Event {
    let key = key(1 + u128::from(rng.below(3)));
    let severity = rng.pick(&[Severity::Warning, Severity::Critical]);
    let labels = BTreeMap::from([("team".to_string(), "a".to_string())]);
    match rng.below(10) {
        0..=4 => Event::Breach(Alert {
            key,
            severity,
            labels,
            flapping: rng.below(8) == 0,
        }),
        5 | 6 => Event::Clear(key),
        7 => Event::Ack {
            key,
            by: AckSource::Channel(uuid(3)),
        },
        _ => Event::Tick,
    }
}

fn digest(hash: u64, text: &str) -> u64 {
    text.bytes().fold(hash, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

fn extreme_stream(seed: u64) -> u64 {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let policy = extreme_policy(&mut rng);
    let mut state = PolicyState::default();
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for _ in 0..40 {
        let now = if rng.below(3) == 0 {
            rng.pick(&BIG)
        } else {
            1_700_000_000 + rng.below(100_000) as i64
        };
        let event = extreme_event(&mut rng);
        let copied = evaluate(&policy, &state, &event, now);
        let (outcome, next) = evaluate_owned(&policy, state, &event, now);
        assert_eq!((&outcome, &next), (&copied.0, &copied.1), "seed {seed}");
        assert!(
            outcome.next_wakeup.is_none_or(|at| at > now),
            "seed {seed}: {outcome:?} at {now}"
        );
        let stored = serde_json::to_string(&next).unwrap();
        assert_eq!(
            serde_json::from_str::<PolicyState>(&stored).unwrap(),
            next,
            "seed {seed}"
        );
        hash = digest(digest(hash, &format!("{outcome:?}")), &stored);
        state = next;
    }
    hash
}

fn all_streams() -> u64 {
    (1..=600u64).fold(0, |hash, seed| {
        digest(hash, &extreme_stream(seed).to_string())
    })
}

#[test]
fn extreme_numbers_never_panic_keep_wake_ups_ahead_and_round_trip_through_json() {
    let hash = all_streams();
    if std::env::var("QA_S9A_DIGEST").is_ok() {
        eprintln!(
            "QA-DIGEST {hash:016x} overflow_checks={}",
            cfg!(debug_assertions)
        );
    }
}

fn open_many(policy: &PolicySet, count: u128) -> PolicyState {
    let mut state = PolicyState::default();
    for index in 0..count {
        let labels = BTreeMap::from([("team".to_string(), (index % 50).to_string())]);
        let alert = Alert {
            key: AlertKey {
                cluster: uuid(1),
                server: uuid(2 + index % 200),
                rule: uuid(10 + index),
                dim: String::new(),
            },
            severity: Severity::Warning,
            labels,
            flapping: false,
        };
        state = evaluate_owned(policy, state, &Event::Breach(alert), 1_000 + index as i64).1;
    }
    state
}

fn busy_policy(routes: u128) -> PolicySet {
    let route = |n: u128| {
        let mut route = Route::new(uuid(1000 + n), vec![Target::Channel(uuid(n))]);
        route.priority = n as i32;
        route.continue_matching = true;
        route.steps = vec![EscalationStep {
            delay_secs: 300,
            targets: vec![Target::Channel(uuid(n + 5_000))],
        }];
        route
    };
    PolicySet::routed((0..routes).map(route).collect())
}

fn timed<T>(name: &str, work: impl FnOnce() -> T) -> T {
    let started = std::time::Instant::now();
    let value = work();
    eprintln!("QA-MEASURE {name}: {:?}", started.elapsed());
    value
}

#[test]
fn the_cost_of_an_evaluation_on_thousands_of_alerts_is_measured_on_request() {
    if std::env::var("QA_S9A_MEASURE").is_err() {
        let policy = busy_policy(3);
        assert_eq!(open_many(&policy, 300).alerts.len(), 300);
        return;
    }
    let policy = busy_policy(3);
    for count in [500, 1_000, 2_000, 4_000] {
        timed(&format!("open {count} alerts, 3 routes (owned)"), || {
            open_many(&policy, count)
        });
    }
    let state = timed("open 10000 alerts, 3 routes (owned)", || {
        open_many(&policy, 10_000)
    });
    measure_one_event_and_storage(&policy, &state);
    let mut many = busy_policy(5_000);
    many.routes.iter_mut().enumerate().for_each(|(n, route)| {
        route.continue_matching = false;
        route.scope.rule = Some(uuid(10 + n as u128));
    });
    timed("open 1000 alerts, 5000 routes, one matches", || {
        open_many(&many, 1_000)
    });
}

fn measure_one_event_and_storage(policy: &PolicySet, state: &PolicyState) {
    let event = Event::Breach(Alert {
        key: AlertKey {
            cluster: uuid(1),
            server: uuid(2),
            rule: uuid(10),
            dim: String::new(),
        },
        severity: Severity::Warning,
        labels: BTreeMap::new(),
        flapping: false,
    });
    timed("one evaluate (clones the state), 10000 alerts", || {
        evaluate(policy, state, &event, 11_001)
    });
    timed("one evaluate_owned (and the clone), 10000 alerts", || {
        evaluate_owned(policy, state.clone(), &event, 11_001)
    });
    let text = timed("serialise 10000 alerts", || {
        serde_json::to_string(state).unwrap()
    });
    eprintln!("QA-MEASURE json bytes: {}", text.len());
    timed("deserialise 10000 alerts", || {
        serde_json::from_str::<PolicyState>(&text).unwrap()
    });
}
