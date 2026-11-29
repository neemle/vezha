//! The address forms, the redaction of what is logged and the start-up retry loop (on paused time: no real sleep).

use std::fmt::Write as _;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::time::Instant;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

use crate::cache::RedisCache;
use crate::connect::{CONNECT_BACKOFF_SECS, ConnectPolicy, redacted, redis_url, retry};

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

#[test]
fn the_start_up_pauses_are_one_two_five_and_ten_seconds() {
    assert_eq!(CONNECT_BACKOFF_SECS, [1, 2, 5, 10]);
    assert_eq!(
        CONNECT_BACKOFF_SECS.iter().sum::<u64>(),
        18,
        "about 18 s in all"
    );
}

fn pauses() -> Vec<Duration> {
    CONNECT_BACKOFF_SECS.map(Duration::from_secs).to_vec()
}

#[tokio::test(start_paused = true)]
async fn a_first_attempt_that_works_costs_no_pause() {
    let started = Instant::now();
    let mut attempts = 0u32;
    let mut failures = 0u32;
    let got = retry(
        &pauses(),
        async || {
            attempts += 1;
            Ok::<_, &str>("connected")
        },
        |_, _| failures += 1,
    )
    .await;
    assert_eq!(got, Some("connected"));
    assert_eq!((attempts, failures), (1, 0));
    assert_eq!(started.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn a_connect_that_comes_up_on_the_third_attempt_waited_one_and_two_seconds() {
    let started = Instant::now();
    let mut attempts = 0u32;
    let mut said = Vec::new();
    let got = retry(
        &pauses(),
        async || {
            attempts += 1;
            if attempts < 3 {
                Err("down")
            } else {
                Ok(attempts)
            }
        },
        |error: &&str, pause| said.push((error.to_string(), pause.as_secs())),
    )
    .await;
    assert_eq!(got, Some(3));
    assert_eq!(attempts, 3);
    assert_eq!(said, vec![("down".to_string(), 1), ("down".to_string(), 2)]);
    assert_eq!(started.elapsed(), Duration::from_secs(3));
}

#[tokio::test(start_paused = true)]
async fn four_failures_end_in_none_after_eighteen_seconds_pause_after_the_last_included() {
    let started = Instant::now();
    let mut attempts = 0u32;
    let mut said = Vec::new();
    let got: Option<()> = retry(
        &pauses(),
        async || {
            attempts += 1;
            Err("down")
        },
        |_: &&str, pause| said.push(pause.as_secs()),
    )
    .await;
    assert_eq!(got, None);
    assert_eq!(attempts, 4, "one attempt per pause");
    assert_eq!(said, vec![1, 2, 5, 10]);
    assert_eq!(
        started.elapsed(),
        Duration::from_secs(18),
        "the loop of connect_redis_at sleeps after the last failure too"
    );
}

#[tokio::test(start_paused = true)]
async fn no_pauses_means_no_attempt() {
    let mut attempts = 0u32;
    let got: Option<()> = retry(
        &[],
        async || {
            attempts += 1;
            Err::<(), _>("never")
        },
        |_: &&str, _| {},
    )
    .await;
    assert_eq!(got, None);
    assert_eq!(attempts, 0);
}

#[tokio::test(start_paused = true)]
async fn an_address_the_client_cannot_parse_is_none_at_once_without_a_pause() {
    let started = Instant::now();
    let got = RedisCache::connect_with("redis://cache:notaport", &pauses()).await;
    assert!(got.is_none());
    assert_eq!(started.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn nothing_listening_is_none_after_every_pause_and_every_bounded_attempt() {
    // the client retries a refused connection inside the attempt for minutes (see the module doc of connect.rs): the bound ends it
    let started = Instant::now();
    let policy = ConnectPolicy {
        backoff: vec![Duration::from_secs(1), Duration::from_secs(2)],
        attempt_timeout: Some(Duration::from_secs(5)),
    };
    let got = RedisCache::connect_with_policy("127.0.0.1:1", &policy).await;
    assert!(got.is_none());
    let took = started.elapsed();
    assert!(
        took >= Duration::from_secs(13) && took < Duration::from_secs(14),
        "two attempts of 5 s and the pauses of 1 s and 2 s: {took:?}"
    );
}

#[test]
fn the_policy_of_the_backend_is_the_four_pauses_and_no_bound_on_an_attempt() {
    let policy = ConnectPolicy::backend();
    assert_eq!(
        policy.backoff,
        vec![
            Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_secs(5),
            Duration::from_secs(10)
        ]
    );
    assert_eq!(policy.attempt_timeout, None, "today's call has no bound");
    assert_eq!(
        policy
            .with_attempt_timeout(Duration::from_secs(7))
            .attempt_timeout,
        Some(Duration::from_secs(7))
    );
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
    let policy = ConnectPolicy {
        backoff: vec![Duration::from_secs(1)],
        attempt_timeout: Some(Duration::from_secs(2)),
    };
    // a host of its own (127.0.0.77, marker-host.invalid) so that the lines of this test are told from the other tests' lines
    let got = RedisCache::connect_with_policy(
        "redis://operator:SECRETPW@127.0.0.77:1/0?password=SECRETQ",
        &policy,
    )
    .await;
    assert!(got.is_none());
    let bad = RedisCache::connect_with_policy(
        "redis://operator:SECRETPW@marker-host.invalid:notaport",
        &policy,
    )
    .await;
    assert!(bad.is_none());
    let text: String = log
        .lock()
        .unwrap()
        .lines()
        .filter(|l| l.contains("127.0.0.77") || l.contains("marker-host.invalid"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(text.contains("Redis connect failed; retrying"), "{text}");
    assert!(text.contains("Redis connect exhausted retries"), "{text}");
    assert!(text.contains("Redis address is not usable"), "{text}");
    assert!(text.contains("redis://127.0.0.77:1/0"), "{text}");
    for secret in ["SECRETPW", "SECRETQ", "operator"] {
        assert!(!text.contains(secret), "the log holds {secret}: {text}");
    }
    assert!(
        text.contains("the attempt did not finish within its bound"),
        "{text}"
    );
}
