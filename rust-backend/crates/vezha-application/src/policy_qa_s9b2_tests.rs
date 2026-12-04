//! QA of S9b-2 (VEZHA-208), F-7 from outside: the wait of the backoff over a grid of bounds, retries and draws that
//! includes every edge of `u64` and `usize`. Nothing here sleeps: the pause is the recording double.

use std::sync::Arc;

use crate::policy_backoff::Backoff;
use crate::testing::{RecordingPause, ScriptedJitter, block_on};

const BASES: [u64; 7] = [0, 1, 100, 1_999, 2_000, 2_001, u64::MAX];
const CAPS: [u64; 6] = [0, 1, 100, 2_000, 1 << 40, u64::MAX];
const RETRIES: [usize; 9] = [0, 1, 2, 3, 10, 62, 63, 64, usize::MAX];
const DRAWS: [u64; 6] = [0, 1, 99, 100, 1_000_000, u64::MAX];

fn backoff_of(
    draw: u64,
    base: u64,
    cap: u64,
) -> (Backoff, Arc<RecordingPause>, Arc<ScriptedJitter>) {
    let pause = Arc::new(RecordingPause::default());
    let jitter = Arc::new(ScriptedJitter::always(draw));
    let backoff = Backoff::new(pause.clone(), jitter.clone()).with_bounds(base, cap);
    (backoff, pause, jitter)
}

#[test]
fn a_delay_never_exceeds_its_ceiling_which_never_exceeds_the_cap_whatever_the_draw() {
    for (base, cap) in BASES
        .iter()
        .flat_map(|b| CAPS.iter().map(move |c| (*b, *c)))
    {
        for draw in DRAWS {
            let (backoff, _, _) = backoff_of(draw, base, cap);
            for retry in RETRIES {
                let (ceiling, delay) = (backoff.ceiling_ms(retry), backoff.delay_ms(retry));
                assert!(ceiling <= cap, "ceiling {ceiling} over cap {cap}");
                assert!(
                    delay <= ceiling,
                    "delay {delay} over ceiling {ceiling} ({base} {cap} {draw} {retry})"
                );
            }
        }
    }
}

#[test]
fn the_ceiling_never_falls_as_the_retries_go_on_and_a_zero_base_stays_zero_below_64_retries() {
    for (base, cap) in BASES
        .iter()
        .flat_map(|b| CAPS.iter().map(move |c| (*b, *c)))
    {
        let (backoff, _, _) = backoff_of(0, base, cap);
        let ceilings: Vec<u64> = RETRIES.iter().map(|r| backoff.ceiling_ms(*r)).collect();
        assert!(
            ceilings.windows(2).all(|w| w[0] <= w[1]),
            "{base} {cap}: {ceilings:?}"
        );
        if base == 0 {
            let reachable = &ceilings[..7];
            assert!(reachable.iter().all(|c| *c == 0), "{ceilings:?}");
        }
    }
}

#[test]
fn the_jitter_is_asked_for_a_bound_of_at_least_one_and_a_wait_sleeps_only_a_positive_delay() {
    for (base, cap) in BASES
        .iter()
        .flat_map(|b| CAPS.iter().map(move |c| (*b, *c)))
    {
        let (backoff, pause, jitter) = backoff_of(u64::MAX, base, cap);
        for retry in RETRIES {
            block_on(backoff.wait(retry));
        }
        assert!(
            jitter.bounds().iter().all(|bound| *bound >= 1),
            "{:?}",
            jitter.bounds()
        );
        let positive = RETRIES
            .iter()
            .filter(|r| backoff.ceiling_ms(**r) > 0)
            .count();
        assert_eq!(pause.delays().len(), positive, "{base} {cap}");
    }
}

#[test]
fn the_worst_wait_of_the_defaults_over_four_retries_is_one_and_a_half_seconds() {
    let pause = Arc::new(RecordingPause::default());
    let backoff = Backoff::new(pause.clone(), Arc::new(ScriptedJitter::always(u64::MAX)));
    for retry in 0..4 {
        block_on(backoff.wait(retry));
    }
    assert_eq!(pause.millis(), [100, 200, 400, 800]);
    assert_eq!(pause.millis().iter().sum::<u64>(), 1_500);
}

#[test]
fn a_base_above_the_cap_is_the_cap_from_the_first_retry() {
    let (backoff, _, _) = backoff_of(u64::MAX, 5_000, 2_000);
    assert_eq!(backoff.ceiling_ms(0), 2_000);
    assert_eq!(backoff.delay_ms(0), 2_000);
}
