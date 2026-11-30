//! The parts of `connect.rs` that need no server: the pause schedule, the slow-consumer event (counted every time, logged once a
//! minute), the flags the start-up reads, what a configuration shows and what an unusable one says. The start-up against real sockets is
//! `tests/startup_o1b.rs`; against a real server, `tests/real_nats_startup.rs`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::connect::{
    ConnectError, ConnectPolicy, LinkStats, NatsConnect, NatsCredentials, strip_userinfo,
};

#[test]
fn the_default_policy_is_two_seconds_an_attempt_and_the_pauses_of_the_start_up() {
    let policy = ConnectPolicy::default();
    assert_eq!(policy.attempt_timeout, Duration::from_secs(2));
    assert_eq!(policy.start_wait, Duration::from_millis(2500));
    assert!(
        policy.start_wait > policy.attempt_timeout,
        "the start waits for one whole attempt and a margin"
    );
    assert_eq!(policy.first_pause, Duration::from_millis(250));
    assert_eq!(policy.max_pause, Duration::from_secs(2));
}

#[test]
fn the_pause_before_an_attempt_is_none_then_250_500_1000_ms_then_two_seconds_for_ever() {
    let policy = ConnectPolicy::default();
    let ms = |attempts: usize| policy.pause_before(attempts).as_millis();
    assert_eq!(ms(0), 0, "no attempt yet");
    assert_eq!(ms(1), 0, "the first attempt is immediate");
    assert_eq!(ms(2), 250);
    assert_eq!(ms(3), 500);
    assert_eq!(ms(4), 1000);
    assert_eq!(ms(5), 2000);
    assert_eq!(ms(6), 2000);
    assert_eq!(ms(1000), 2000);
    assert_eq!(ms(usize::MAX), 2000, "no overflow at any count");
}

/// Counts the WARN events of the thread it is set on.
struct CountWarns(Arc<AtomicUsize>);

impl tracing::Subscriber for CountWarns {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        if *event.metadata().level() == tracing::Level::WARN {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[test]
fn a_slow_consumer_event_is_counted_every_time_and_logged_once_in_the_window() {
    let warns = Arc::new(AtomicUsize::new(0));
    let _guard = tracing::subscriber::set_default(CountWarns(warns.clone()));
    let stats = LinkStats::new();
    assert_eq!(stats.slow_consumers(), 0);
    for sid in 0..50u64 {
        stats.on_event(&async_nats::Event::SlowConsumer(sid % 3));
    }
    assert_eq!(stats.slow_consumers(), 50, "every event is counted");
    assert_eq!(
        warns.load(Ordering::SeqCst),
        1,
        "one warn for the 50 events (at most one a minute, the rest is held back)"
    );
}

/// F3 of the O1b QA (VEZHA-36 O1b integration): the publishes and requests a bus refuses while it is down are counted EVERY time and
/// the outage is ONE warn a minute (an hour of one telemetry sample a second would be 3600 lines). Only this test reaches the callsite
/// of that warn in this binary, so the thread-local capture is not exposed to the callsite-interest race of `tracing` that made the same
/// assertion flaky in an integration test file with several tests that refuse (`tests/failfast_o1b.rs`).
#[test]
fn a_refused_message_is_counted_every_time_and_logged_once_in_the_window() {
    let warns = Arc::new(AtomicUsize::new(0));
    let _guard = tracing::subscriber::set_default(CountWarns(warns.clone()));
    let stats = LinkStats::new();
    assert_eq!(stats.dropped_down(), 0);
    for n in 0..1000 {
        stats.note_dropped_down(if n % 2 == 0 { "publish" } else { "request" });
    }
    assert_eq!(stats.dropped_down(), 1000, "every refusal is counted");
    assert_eq!(
        warns.load(Ordering::SeqCst),
        1,
        "one warn for the 1000 refusals (at most one a minute, the rest is held back and reported in the next one)"
    );
    // the slow-consumer series is another counter
    assert_eq!(stats.slow_consumers(), 0);
}

#[test]
fn the_other_events_count_nothing_and_say_nothing_and_set_the_flags_the_start_up_reads() {
    let warns = Arc::new(AtomicUsize::new(0));
    let _guard = tracing::subscriber::set_default(CountWarns(warns.clone()));
    let stats = LinkStats::new();
    assert!(!stats.connected_once());
    stats.on_event(&async_nats::Event::Disconnected);
    stats.on_event(&async_nats::Event::Draining);
    stats.on_event(&async_nats::Event::LameDuckMode);
    assert!(!stats.connected_once());
    assert_eq!(stats.slow_consumers(), 0);
    stats.on_event(&async_nats::Event::Connected);
    assert!(stats.connected_once());
    assert_eq!(warns.load(Ordering::SeqCst), 0);
}

#[test]
fn a_failed_attempt_is_what_ends_the_wait_of_the_start_up() {
    let stats = LinkStats::new();
    assert!(!stats.attempt_failed());
    stats.on_event(&async_nats::Event::ClientError(
        async_nats::ClientError::Other("x".to_string()),
    ));
    assert!(stats.attempt_failed());
    assert!(!stats.connected_once());
    assert_eq!(stats.slow_consumers(), 0);
}

#[test]
fn what_a_configuration_shows_never_holds_a_secret() {
    let config = NatsConnect {
        url: "nats://svc:p%40ss/w0rd+x@nats.internal:4222".to_string(),
        credentials: NatsCredentials::UserPassword {
            user: "svc".to_string(),
            password: "p@ss/w0rd+x".to_string(),
        },
        tls_ca_file: None,
        require_tls: false,
    };
    let shown = format!("{config:?}");
    for secret in ["p@ss", "p%40ss", "w0rd", "svc:"] {
        assert!(!shown.contains(secret), "{secret} leaked into {shown}");
    }
    assert!(shown.contains("nats.internal:4222"));
    assert!(shown.contains("UserPassword(<redacted>)"));
    let token = format!("{:?}", NatsCredentials::Token("s3cr3t-token".to_string()));
    assert!(!token.contains("s3cr3t"));
    let creds = format!(
        "{:?}",
        NatsCredentials::CredsFile("/run/secrets/nats.creds".into())
    );
    assert!(
        !creds.contains("nats.creds"),
        "the file name is not shown either"
    );
}

#[test]
fn the_url_is_shown_without_its_user_info_even_when_the_password_holds_slashes() {
    assert_eq!(
        strip_userinfo("nats://user:pa/ss+word@host:4222"),
        "nats://host:4222"
    );
    assert_eq!(
        strip_userinfo("nats://a:b@h1:4222, tls://c:d@h2:4223"),
        "nats://h1:4222,tls://h2:4223"
    );
    assert_eq!(strip_userinfo("host:4222"), "host:4222");
}

#[tokio::test]
async fn an_unreadable_creds_file_is_an_error_that_names_the_file_and_the_kind_and_no_secret() {
    let config = NatsConnect {
        url: "nats://127.0.0.1:1".to_string(),
        credentials: NatsCredentials::CredsFile("/nonexistent/vezha-o1b.creds".into()),
        ..NatsConnect::default()
    };
    let error = config.options().await.expect_err("the file does not exist");
    let ConnectError::Unusable(text) = &error else {
        panic!("{error:?}")
    };
    assert!(
        text.starts_with("NATS_CREDS_FILE /nonexistent/vezha-o1b.creds cannot be used: "),
        "{text}"
    );
    assert_eq!(&error.to_string(), text);
}
