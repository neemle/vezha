//! VEZHA-26 R4a-3 QA (F4b): the bridge's progress stamp and the heartbeat that reads it, attacked
//! beyond the slice's own tests. A child module of `heartbeat`, so that the slot's lock can be
//! poisoned and read from inside. Paused clock only; nothing here starts a bridge.
//!
//! * the slot's lock poisoned: a poisoned slot is not wedged, and `set` / `clear` on it neither
//!   panic nor take effect (the mutant "a poisoned lock counts as wedged" survived the slice);
//! * stamps from many threads with arbitrary instants never move the age backwards and end at the
//!   newest instant;
//! * a randomised schedule of stamps, set and clear, run against the real heartbeat on the paused
//!   clock, compared beat by beat with an oracle written from the rule alone ("beat unless a
//!   bridge is running whose last stamp is more than 45 s before the tick");
//! * the real 20 ms tick pattern for ten minutes keeps a healthy bridge's session beating.

use super::*;

const EVERY: Duration = Duration::from_secs(15);

async fn settle() {
    for _ in 0..6 {
        tokio::task::yield_now().await;
    }
}

async fn pass(d: Duration) {
    tokio::time::advance(d).await;
    settle().await;
}

fn beats(rx: &mut mpsc::Receiver<AgentToServer>) -> usize {
    let mut n = 0;
    while let Ok(msg) = rx.try_recv() {
        if let Some(agent_to_server::Payload::VncData(v)) = msg.payload {
            if v.action == i32::from(VncAction::Frame) && v.data.is_empty() {
                n += 1;
            }
        }
    }
    n
}

fn watched(slot: &Arc<BridgeSlot>) -> (mpsc::Receiver<AgentToServer>, CancellationToken) {
    let (tx, rx) = mpsc::channel(8192);
    let cancel = CancellationToken::new();
    drop(spawn_watching(
        tx,
        "s".to_owned(),
        EVERY,
        cancel.clone(),
        slot.clone(),
    ));
    (rx, cancel)
}

/// Poison the lock of `slot` the way a panic of a thread that holds it would.
fn poison(slot: &Arc<BridgeSlot>) {
    let victim = slot.clone();
    let joined = std::thread::spawn(move || {
        let _held = victim.0.lock().unwrap();
        panic!("a thread died holding the slot's lock");
    })
    .join();
    assert!(joined.is_err());
    assert!(slot.0.lock().is_err(), "the lock is poisoned");
}

#[tokio::test(start_paused = true)]
async fn a_poisoned_slot_is_not_wedged_and_set_and_clear_on_it_do_nothing() {
    let slot = Arc::new(BridgeSlot::default());
    slot.set(BridgeStamp::new());
    let far = Instant::now() + Duration::from_secs(100_000);
    assert!(slot.wedged_at(far), "an old stamp, before the poison");
    poison(&slot);
    assert!(
        !slot.wedged_at(far),
        "a poisoned slot must not silence the heartbeat for ever"
    );
    slot.set(BridgeStamp::new()); // no panic
    slot.clear(); // no panic
    assert!(!slot.wedged_at(far));
    // and the heartbeat over it beats for ten minutes
    let (mut rx, cancel) = watched(&slot);
    settle().await;
    let mut total = 0;
    for _ in 0..40 {
        pass(EVERY).await;
        total += beats(&mut rx);
    }
    assert_eq!(total, 40);
    cancel.cancel();
}

#[tokio::test(start_paused = true)]
async fn stamps_from_many_threads_with_arbitrary_instants_end_at_the_newest() {
    let t0 = Instant::now();
    let stamp = BridgeStamp::new();
    let newest_ms = 987_654u64;
    let mut workers = Vec::new();
    for w in 0..8u64 {
        let stamp = stamp.clone();
        workers.push(std::thread::spawn(move || {
            let mut rng = w * 7919 + 13;
            let mut seen_age = Duration::MAX;
            for i in 0..20_000u64 {
                rng = rng
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let ms = (rng >> 33) % 900_000;
                // the one thread of the newest instant stamps it among the others
                let ms = if w == 3 && i == 10_000 { newest_ms } else { ms };
                stamp.stamp_at(t0 + Duration::from_millis(ms));
                // the age at a fixed instant can only go down, whatever the writers do
                let age = stamp.age_at(t0 + Duration::from_secs(2_000));
                assert!(age <= seen_age, "the age went up: {seen_age:?} -> {age:?}");
                seen_age = age;
            }
        }));
    }
    for w in workers {
        w.join().expect("a stamper panicked");
    }
    // the newest instant of all (larger than every random one) is where the stamp ended
    assert_eq!(
        stamp.age_at(t0 + Duration::from_secs(2_000)),
        Duration::from_millis(2_000_000 - newest_ms)
    );
}

#[tokio::test(start_paused = true)]
async fn the_stamp_has_millisecond_resolution_not_whole_seconds() {
    // a stamp at 10.9 s is wedged one millisecond after 55.9 s, not after 55 s or 56 s
    let t0 = Instant::now();
    let stamp = BridgeStamp::new();
    let slot = BridgeSlot::default();
    slot.set(stamp.clone());
    stamp.stamp_at(t0 + Duration::from_millis(10_900));
    assert!(!slot.wedged_at(t0 + Duration::from_millis(55_900)));
    assert!(slot.wedged_at(t0 + Duration::from_millis(55_901)));
    assert_eq!(
        stamp.age_at(t0 + Duration::from_millis(12_345)),
        Duration::from_millis(1_445)
    );
}

#[tokio::test(start_paused = true)]
async fn a_bridge_that_ticks_every_20_ms_keeps_its_session_beating_for_ten_minutes() {
    // the real pattern: a stamp every 20 ms (here 30 000 of them, one per 20 ms of virtual time),
    // the beat every 15 s: all 40 beats, never one skipped
    let slot = Arc::new(BridgeSlot::default());
    let stamp = BridgeStamp::new();
    slot.set(stamp.clone());
    let (mut rx, cancel) = watched(&slot);
    settle().await;
    let mut total = 0;
    for _ in 0..30_000 {
        pass(Duration::from_millis(20)).await;
        stamp.stamp();
        total += beats(&mut rx);
    }
    assert_eq!(total, 40);
    cancel.cancel();
}

#[tokio::test(start_paused = true)]
async fn a_bridge_that_stamps_every_45_seconds_exactly_is_never_silenced() {
    // the slowest healthy bridge: a stamp at second 0, 45, 90 ...; every tick (15 s) sees a stamp
    // that is at most 45 s old, which is not older than 45 s: an hour, all 240 beats. One second
    // more between the stamps and the same loop is silenced (the second half).
    for (gap, expected) in [(45u64, 240usize), (46, 0)] {
        let slot = Arc::new(BridgeSlot::default());
        let stamp = BridgeStamp::new();
        slot.set(stamp.clone());
        let (mut rx, cancel) = watched(&slot);
        settle().await;
        let mut total = 0;
        for second in 0..3_600u64 {
            if second % gap == 0 {
                stamp.stamp();
            }
            pass(Duration::from_secs(1)).await;
            total += beats(&mut rx);
        }
        if expected == 240 {
            assert_eq!(total, 240, "gap {gap}");
        } else {
            // some ticks fall more than 45 s after the last stamp: silenced, and not all of them
            assert!(total > 0 && total < 240, "gap {gap}: {total} beats");
        }
        cancel.cancel();
    }
}

#[derive(Clone, Copy)]
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn chance(&mut self, per_thousand: u64) -> bool {
        self.next() % 1000 < per_thousand
    }
}

#[tokio::test(start_paused = true)]
async fn the_heartbeat_follows_the_rule_beat_by_beat_over_random_schedules() {
    // The oracle is the rule alone: at the tick at second T (a multiple of 15) the session beats
    // unless a bridge is running whose last stamp is MORE than 45 s before T. Events happen at whole
    // seconds, before the clock is moved on by one second.
    let mut silenced_in_all = 0usize;
    for seed in 1..=12u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let slot = Arc::new(BridgeSlot::default());
        let (mut rx, cancel) = watched(&slot);
        settle().await;
        let mut stamp: Option<Arc<BridgeStamp>> = None;
        let mut last_stamp: u64 = 0; // second of the last stamp of the running bridge
        let mut expected = 0usize;
        let mut got = 0usize;
        let mut silent_ticks = 0usize;
        // a stamp rate (per thousand per second) that leaves long gaps now and then
        let rate = [10, 30, 100][(seed % 3) as usize];
        for second in 0..1_800u64 {
            // events at `second`
            if rng.chance(15) {
                // a bridge starts (a fresh stamp) or ends
                if stamp.is_some() && rng.chance(500) {
                    slot.clear();
                    stamp = None;
                } else {
                    let fresh = BridgeStamp::new();
                    slot.set(fresh.clone());
                    stamp = Some(fresh);
                    last_stamp = second;
                }
            } else if rng.chance(rate) {
                if let Some(s) = &stamp {
                    s.stamp();
                    last_stamp = second;
                }
            }
            pass(Duration::from_secs(1)).await;
            let now = second + 1;
            got += beats(&mut rx);
            if now % 15 == 0 {
                let wedged = stamp.is_some() && now - last_stamp > 45;
                if wedged {
                    silent_ticks += 1;
                } else {
                    expected += 1;
                }
            }
        }
        assert_eq!(got, expected, "seed {seed}");
        silenced_in_all += silent_ticks;
        cancel.cancel();
    }
    // the schedules really did silence it, and not all the time
    assert!(silenced_in_all > 40, "silenced ticks: {silenced_in_all}");
}
