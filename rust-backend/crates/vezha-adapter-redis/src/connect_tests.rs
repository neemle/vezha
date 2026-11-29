//! The address forms, the redaction of what is logged, the pauses of the background connect (on paused time: no real sleep) and the
//! start-up of a cache over an address where nothing answers (the sockets of the F1 measurement are in `tests/startup_o2b.rs`).

use std::fmt::Write as _;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::time::Instant;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};
use vezha_application::{CacheError, CacheStore};

use crate::cache::RedisCache;
use crate::connect::{ATTEMPT_MARGIN, ConnectPolicy, is_logged, keep_trying, redacted, redis_url};

#[test]
fn a_bare_address_gets_the_scheme_and_a_url_is_left_alone() {
    for (addr, url) in [
        ("redis:6379", "redis://redis:6379"),
        ("127.0.0.1:6379", "redis://127.0.0.1:6379"),
        ("redis://cache:6380", "redis://cache:6380"),
        ("redis://:pw@cache:6380/2", "redis://:pw@cache:6380/2"),
        (":pw@cache:6379", "redis://:pw@cache:6379"),
        // today's rule is a plain prefix test: another scheme is not understood and is wrapped, as before
        ("rediss://cache:6380", "redis://rediss://cache:6380"),
        ("", "redis://"),
    ] {
        assert_eq!(redis_url(addr), url, "{addr:?}");
    }
}

#[test]
fn what_is_logged_has_no_userinfo_and_no_query() {
    for (addr, shown) in [
        ("redis:6379", "redis:6379"),
        ("redis://cache:6379", "redis://cache:6379"),
        ("redis://cache:6379/2", "redis://cache:6379/2"),
        ("redis://user:SECRETPW@cache:6379", "redis://cache:6379"),
        ("redis://:SECRETPW@cache:6379/1", "redis://cache:6379/1"),
        (":SECRETPW@cache:6379", "cache:6379"),
        ("user:SECRETPW@cache:6379", "cache:6379"),
        (
            "redis://cache:6379/1?password=SECRETPW&x=1",
            "redis://cache:6379/1",
        ),
        ("redis://cache:6379?pass=SECRETPW", "redis://cache:6379"),
        ("redis://cache:6379/#SECRETPW", "redis://cache:6379/"),
        // an unescaped `@` or `/` in the password: everything before the LAST `@` goes
        ("redis://u:pa@ss@cache:6379", "redis://cache:6379"),
        ("redis://u:pa/ss@cache:6379", "redis://cache:6379"),
        ("redis://u:p@ss/word@cache:6379/3", "redis://cache:6379/3"),
        ("", ""),
    ] {
        let out = redacted(addr);
        assert_eq!(out, shown, "{addr:?}");
        assert!(!out.contains("SECRETPW"), "{out}");
    }
}

// ----------------------------------------------------------------------------------------------------- the policy

#[test]
fn the_default_policy_is_an_attempt_of_two_seconds_pauses_of_a_quarter_to_two_seconds_and_no_retries_of_the_manager()
 {
    let policy = ConnectPolicy::default();
    assert_eq!(policy.attempt_timeout, Duration::from_secs(2));
    assert_eq!(policy.first_pause, Duration::from_millis(250));
    assert_eq!(policy.max_pause, Duration::from_secs(2));
    assert_eq!(policy.reconnect_retries, 0);
    assert_eq!(policy.reconnect_max_delay, Duration::from_secs(2));
    assert_eq!(ATTEMPT_MARGIN, Duration::from_millis(500));
}

#[test]
fn the_pause_doubles_from_the_first_and_stops_at_the_maximum() {
    let policy = ConnectPolicy::default();
    let ms = |failures| policy.pause_after(failures).as_millis();
    assert_eq!(
        (1..=8).map(ms).collect::<Vec<_>>(),
        vec![250, 500, 1000, 2000, 2000, 2000, 2000, 2000]
    );
    // no overflow, however long Redis has been down
    assert_eq!(ms(0), 250);
    assert_eq!(ms(64), 2000);
    assert_eq!(ms(u64::MAX), 2000);
    let tiny = ConnectPolicy {
        first_pause: Duration::from_millis(1),
        max_pause: Duration::from_secs(3600),
        ..ConnectPolicy::default()
    };
    assert_eq!(tiny.pause_after(11), Duration::from_millis(1024));
    assert_eq!(tiny.pause_after(u64::MAX), Duration::from_secs(3600));
}

#[test]
fn a_line_is_logged_for_the_first_second_fourth_eighth_failure_and_so_on() {
    let logged: Vec<u64> = (1..=70).filter(|n| is_logged(*n)).collect();
    assert_eq!(logged, vec![1, 2, 4, 8, 16, 32, 64]);
}

// ------------------------------------------------------------------------------------------------ the loop

#[tokio::test(start_paused = true)]
async fn the_loop_waits_the_first_pause_before_its_first_attempt() {
    let started = Instant::now();
    let policy = ConnectPolicy::default();
    let got = keep_trying(
        &policy,
        1,
        || async { Ok::<_, &str>("connected") },
        || true,
        |_: &&str, _, _| panic!("no failure"),
    )
    .await;
    assert_eq!(got, Some("connected"));
    assert_eq!(started.elapsed(), Duration::from_millis(250));
}

#[tokio::test(start_paused = true)]
async fn the_loop_keeps_going_for_ever_with_growing_pauses_until_an_attempt_works() {
    let started = Instant::now();
    let policy = ConnectPolicy::default();
    let mut attempts = 0u32;
    let mut said = Vec::new();
    let got = keep_trying(
        &policy,
        1,
        || {
            attempts += 1;
            let n = attempts;
            async move { if n < 10 { Err("down") } else { Ok(n) } }
        },
        || true,
        |error: &&str, failures, pause| said.push((error.to_string(), failures, pause.as_millis())),
    )
    .await;
    assert_eq!(got, Some(10));
    // the caller made failure 1; the loop made 2..=10 (nine failed attempts, the ninth of them was attempt 9, then attempt 10 works)
    assert_eq!(said.len(), 9);
    assert_eq!(
        said.iter()
            .map(|(_, failures, _)| *failures)
            .collect::<Vec<_>>(),
        (2..=10).collect::<Vec<_>>()
    );
    assert_eq!(
        said.iter().map(|(_, _, pause)| *pause).collect::<Vec<_>>(),
        vec![500, 1000, 2000, 2000, 2000, 2000, 2000, 2000, 2000]
    );
    // 250 + 500 + 1000 + 2000 x 7 before the tenth attempt: the pause before attempt k is `pause_after(k)`
    assert_eq!(
        started.elapsed(),
        Duration::from_millis(250 + 500 + 1000 + 2000 * 7)
    );
}

#[tokio::test(start_paused = true)]
async fn the_loop_ends_when_nobody_wants_the_connection_any_more() {
    let policy = ConnectPolicy::default();
    let mut attempts = 0u32;
    let mut asked = 0u32;
    let got: Option<()> = keep_trying(
        &policy,
        1,
        || {
            attempts += 1;
            async { Err::<(), _>("down") }
        },
        || {
            asked += 1;
            asked <= 3
        },
        |_: &&str, _, _| {},
    )
    .await;
    assert_eq!(got, None);
    assert_eq!(attempts, 3, "no attempt is made once the cache is dropped");
}

// ---------------------------------------------------------------------------------------------- the start-up

#[tokio::test(start_paused = true)]
async fn an_address_the_client_cannot_parse_is_none_at_once_without_a_pause() {
    let started = Instant::now();
    let got = RedisCache::connect("redis://cache:notaport").await;
    assert!(got.is_none());
    assert_eq!(started.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn nothing_listening_returns_a_cache_that_says_unavailable_at_once_and_keeps_trying() {
    let started = Instant::now();
    let cache = RedisCache::connect("127.0.0.1:1")
        .await
        .expect("a cache, not connected");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "a refused attempt returns at once: {:?}",
        started.elapsed()
    );
    assert!(!cache.is_connected());
    let before = Instant::now();
    for _ in 0..3 {
        match cache.latest_telemetry(uuid::Uuid::nil()).await {
            Err(CacheError::Unavailable(text)) => assert_eq!(text, "not connected"),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(
        before.elapsed(),
        Duration::ZERO,
        "a call on a cache with no connection waits for nothing"
    );
    // it is still trying: after a minute of (virtual) time it has made attempts and is still not connected
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(!cache.is_connected());
}

#[tokio::test(start_paused = true)]
async fn the_task_of_a_dropped_cache_ends() {
    let cache = RedisCache::connect("127.0.0.1:1").await.expect("a cache");
    let clone = cache.clone();
    drop(cache);
    // a clone keeps the link alive, the loop goes on
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(!clone.is_connected());
    drop(clone);
    // nothing to assert but that the runtime ends the test without a pending task that holds the link: the loop reads
    // `wanted()` before every attempt (pinned by `the_loop_ends_when_nobody_wants_the_connection_any_more`)
    tokio::time::sleep(Duration::from_secs(5)).await;
}

/// A subscriber that keeps every event as one line of text.
struct Capture(Arc<Mutex<String>>);

struct Line<'a>(&'a mut String);

impl Visit for Line<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let _ = write!(self.0, "{}={:?} ", field.name(), value);
    }
}

impl Subscriber for Capture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut line = String::new();
        let _ = write!(line, "{} ", event.metadata().level());
        event.record(&mut Line(&mut line));
        let mut all = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        all.push_str(&line);
        all.push('\n');
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

#[tokio::test(start_paused = true)]
async fn the_log_names_the_address_without_its_secrets() {
    // ONE capture for the whole test binary, installed globally: a per-thread `set_default` loses events when another test thread
    // registers the same call sites first (tracing's interest cache), which made this test flaky in a full run
    static LOG: OnceLock<Arc<Mutex<String>>> = OnceLock::new();
    let log = LOG
        .get_or_init(|| {
            let log = Arc::new(Mutex::new(String::new()));
            let _ = tracing::subscriber::set_global_default(Capture(log.clone()));
            log
        })
        .clone();
    // a host of its own (127.0.0.77, marker-host.invalid) so that the lines of this test are told from the other tests' lines
    let cache = RedisCache::connect("redis://operator:SECRETPW@127.0.0.77:1/0?password=SECRETQ")
        .await
        .expect("a cache");
    let bad = RedisCache::connect("redis://operator:SECRETPW@marker-host.invalid:notaport").await;
    assert!(bad.is_none());
    // the background loop writes its lines at the 2nd, 4th, 8th failure: let it run for a while (virtual time)
    tokio::time::sleep(Duration::from_secs(30)).await;
    let text: String = log
        .lock()
        .unwrap()
        .lines()
        .filter(|l| l.contains("127.0.0.77") || l.contains("marker-host.invalid"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        text.contains("Redis connect failed; the cache answers `unavailable` and keeps trying in the background"),
        "{text}"
    );
    assert!(
        text.contains("Redis connect failed; retrying in the background"),
        "{text}"
    );
    assert!(text.contains("Redis address is not usable"), "{text}");
    assert!(text.contains("redis://127.0.0.77:1/0"), "{text}");
    assert!(
        !text.contains("exhausted"),
        "the loop never gives up: {text}"
    );
    for secret in ["SECRETPW", "SECRETQ", "operator"] {
        assert!(!text.contains(secret), "the log holds {secret}: {text}");
    }
    // a dozen lines at most for a long outage: the lines of the background loop are those of the power-of-two failures
    let retrying = text
        .lines()
        .filter(|l| l.contains("retrying in the background"))
        .count();
    assert!((2..=8).contains(&retrying), "{retrying} lines: {text}");
    assert!(!cache.is_connected());
}
