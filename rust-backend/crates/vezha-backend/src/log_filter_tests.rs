//! The log filter (VEZHA-207): `RUST_LOG=debug` and `trace` (or nothing) cannot make
//! `tokio_postgres` log the parameters of a statement or `tungstenite` log a frame, and
//! `RUST_LOG` cannot lift the pin with a directive of its own.
//!
//! Two kinds of case. The BEHAVIOURAL ones build the very subscriber `init_tracing` builds
//! (`fmt` with the filter), emit events under the targets the libraries use, and read what was
//! written: the proof that the secret is not in the log, not that a string looks right. Each
//! such test emits from its OWN call sites (the `emit_probes!` macro expands in the test), so no
//! other test thread decides their cached interest (see `capture_warnings` in
//! `enrolment_otp_tests`). The TEXT ones pin the directive list and the parser.

use crate::enrolment_otp_tests::LogBuffer;
use crate::log_filter::{
    PAYLOAD_LOG_LEVEL, PAYLOAD_LOG_TARGETS, env_filter, pinned_directives, strip_pinned_directives,
};

/// A statement parameter and a terminal line that must never reach a log.
const PARAMETER_SECRET: &str = "INSERT-PARAMETER-SECRET-7f3a";
const TERMINAL_SECRET: &str = "TERMINAL-TEXT-SECRET-91bc";

/// Emits the events the two libraries emit, at the levels they emit them, plus one of our own
/// at `debug` (the control: the filter still lets the application's verbose events through).
macro_rules! emit_probes {
    () => {
        tracing::debug!(
            target: "tokio_postgres::query",
            "executing statement with parameters: [\"{PARAMETER_SECRET}\"]"
        );
        tracing::debug!(
            target: "tokio_postgres::prepare",
            "preparing query s0: INSERT INTO audit_log VALUES ($1)"
        );
        tracing::trace!(target: "tokio_postgres::connection", "poll_write: done");
        tracing::trace!(
            target: "tungstenite::protocol",
            "Received message Text(\"{TERMINAL_SECRET}\")"
        );
        tracing::trace!(
            target: "tungstenite::protocol::frame",
            "received frame {TERMINAL_SECRET}"
        );
        tracing::debug!(target: "tungstenite::protocol", "Received close frame: None");
        tracing::trace!(
            target: "async_nats::connection",
            "read operation completed op=Message {{ sid: 1, payload: b\"{TERMINAL_SECRET}\" }}"
        );
        tracing::debug!(
            target: "async_nats::connector",
            "attempting connection server=ServerAddr(Url {{ password: Some(\"{PARAMETER_SECRET}\") }})"
        );
        tracing::debug!(target: "vezha_backend::probe", "application debug line");
        tracing::trace!(target: "vezha_backend::probe", "application trace line");
        tracing::info!(target: "tokio_postgres", "connection established");
        tracing::info!(target: "tungstenite", "handshake done");
        tracing::info!(target: "async_nats", "connected successfully");
    };
}

/// The subscriber `init_tracing` builds, writing into a buffer instead of stderr.
fn subscriber_for(rust_log: Option<&str>) -> (tracing::Dispatch, LogBuffer) {
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(env_filter(rust_log))
        .with_writer(buffer.clone())
        .with_ansi(false)
        .without_time()
        .finish();
    (tracing::Dispatch::new(subscriber), buffer)
}

/// What was logged, and that the secrets are not in it.
fn assert_no_payload(text: &str, what: &str) {
    assert!(
        !text.contains(PARAMETER_SECRET),
        "{what}: a statement parameter reached the log:\n{text}"
    );
    assert!(
        !text.contains(TERMINAL_SECRET),
        "{what}: terminal text reached the log:\n{text}"
    );
    assert!(
        !text.contains("executing statement") && !text.contains("received frame"),
        "{what}: a payload line of a pinned target reached the log:\n{text}"
    );
}

/// The `info` lines of the pinned targets are kept (the pin lowers nothing below `info`).
fn assert_info_kept(text: &str, what: &str) {
    assert!(
        text.contains("connection established")
            && text.contains("handshake done")
            && text.contains("connected successfully"),
        "{what}: the info events of the pinned targets are kept:\n{text}"
    );
}

#[test]
fn rust_log_debug_does_not_log_insert_parameters_or_terminal_text() {
    let (subscriber, buffer) = subscriber_for(Some("debug"));
    tracing::dispatcher::with_default(&subscriber, || {
        emit_probes!();
    });
    let text = buffer.text();
    assert_no_payload(&text, "RUST_LOG=debug");
    assert_info_kept(&text, "RUST_LOG=debug");
    assert!(
        text.contains("application debug line"),
        "RUST_LOG=debug still shows the application's debug events:\n{text}"
    );
}

#[test]
fn rust_log_trace_does_not_log_insert_parameters_or_terminal_text() {
    let (subscriber, buffer) = subscriber_for(Some("trace"));
    tracing::dispatcher::with_default(&subscriber, || {
        emit_probes!();
    });
    let text = buffer.text();
    assert_no_payload(&text, "RUST_LOG=trace");
    assert_info_kept(&text, "RUST_LOG=trace");
    assert!(
        text.contains("application trace line"),
        "RUST_LOG=trace still shows the application's trace events:\n{text}"
    );
}

#[test]
fn an_unset_rust_log_logs_no_payload_and_keeps_the_info_default() {
    let (subscriber, buffer) = subscriber_for(None);
    tracing::dispatcher::with_default(&subscriber, || {
        emit_probes!();
    });
    let text = buffer.text();
    assert_no_payload(&text, "RUST_LOG unset");
    assert_info_kept(&text, "RUST_LOG unset");
    assert!(
        !text.contains("application debug line"),
        "unset is `info`: the application's debug events stay off:\n{text}"
    );
}

#[test]
fn a_user_directive_for_a_pinned_target_does_not_win() {
    for rust_log in [
        "tokio_postgres=trace,tungstenite=trace",
        "trace,tokio_postgres=trace,tungstenite=debug",
        "info,tokio_postgres=debug",
    ] {
        let (subscriber, buffer) = subscriber_for(Some(rust_log));
        tracing::dispatcher::with_default(&subscriber, || {
            emit_probes!();
        });
        assert_no_payload(&buffer.text(), rust_log);
    }
}

#[test]
fn a_more_specific_user_directive_below_a_pinned_target_does_not_win_either() {
    // `EnvFilter` ranks the longer target above `tokio_postgres=info`: without the strip this
    // one would turn the parameter log back on
    for rust_log in [
        "tokio_postgres::query=debug",
        "debug,tokio_postgres::query=trace,tungstenite::protocol=trace",
        "tungstenite::protocol::frame=trace",
        "tokio_postgres::query[{x=1,y=2}]=debug",
    ] {
        let (subscriber, buffer) = subscriber_for(Some(rust_log));
        tracing::dispatcher::with_default(&subscriber, || {
            emit_probes!();
        });
        assert_no_payload(&buffer.text(), rust_log);
    }
}

#[test]
fn an_invalid_rust_log_falls_back_to_info_with_the_pin() {
    let (subscriber, buffer) = subscriber_for(Some("tokio_postgres=nonsense,,=="));
    tracing::dispatcher::with_default(&subscriber, || {
        emit_probes!();
    });
    let text = buffer.text();
    assert_no_payload(&text, "invalid RUST_LOG");
    assert_info_kept(&text, "invalid RUST_LOG");
    assert!(!text.contains("application debug line"), "{text}");
}

#[test]
fn the_directives_are_always_present_in_the_filter() {
    for rust_log in [
        None,
        Some("debug"),
        Some("trace"),
        Some("warn"),
        Some("tokio_postgres=trace"),
        Some("tokio_postgres::query=trace,tungstenite::protocol=trace"),
        Some("not a directive"),
    ] {
        let text = env_filter(rust_log).to_string();
        for target in PAYLOAD_LOG_TARGETS {
            let pinned = format!("{target}={PAYLOAD_LOG_LEVEL}");
            assert!(
                text.split(',').any(|d| d == pinned),
                "{rust_log:?}: `{pinned}` is in the filter `{text}`"
            );
            let below = format!("{target}::");
            let own = format!("{target}=");
            assert!(
                !text
                    .split(',')
                    .any(|d| d.starts_with(&below) || (d.starts_with(&own) && d != pinned)),
                "{rust_log:?}: no other directive for `{target}` in `{text}`"
            );
        }
    }
}

#[test]
fn the_pin_is_tokio_postgres_tungstenite_and_async_nats_at_info() {
    assert_eq!(
        PAYLOAD_LOG_TARGETS,
        ["tokio_postgres", "tungstenite", "async_nats"]
    );
    assert_eq!(PAYLOAD_LOG_LEVEL, "info");
    let texts: Vec<String> = pinned_directives().iter().map(|d| d.to_string()).collect();
    assert_eq!(
        texts,
        ["tokio_postgres=info", "tungstenite=info", "async_nats=info"]
    );
}

/// VEZHA-36 O1b QA, with the REAL client: at `trace` the `async_nats` connection logs every message it reads with its payload
/// (`read operation completed op=Message { .. payload: b".." }`), and its connector logs the server address at `debug`. The
/// subscriber is the one `init_tracing` builds (`env_filter` over `fmt`); a real client talks to the in-process server of the
/// tests, a terminal line arrives on a subscription, and no `RUST_LOG` may bring it into the log.
#[tokio::test]
async fn the_real_nats_client_logs_no_payload_whatever_rust_log_says() {
    for rust_log in [
        "trace",
        "debug",
        "async_nats=trace",
        "async_nats::connection=trace",
        "async_nats::connection=trace,async_nats::connector=trace",
        "async_nats:=trace",
        "trace,async_nats[handler]=trace",
    ] {
        let stub = crate::nats_stub::NatsStub::start().await;
        let (subscriber, buffer) = subscriber_for(Some(rust_log));
        let _guard = tracing::dispatcher::set_default(&subscriber);
        let client = async_nats::connect(stub.url()).await.expect("the stub");
        let mut sub = client.subscribe("probe.terminal").await.expect("subscribe");
        crate::nats_stub::sync(&crate::nats_stub::bus_of(&client), &stub).await;
        stub.inject("probe.terminal", TERMINAL_SECRET.as_bytes());
        let message = tokio::time::timeout(std::time::Duration::from_secs(5), {
            use futures_util::StreamExt;
            sub.next()
        })
        .await
        .expect("the message arrives")
        .expect("a message");
        assert_eq!(message.payload.as_ref(), TERMINAL_SECRET.as_bytes());
        let text = buffer.text();
        assert!(
            !text.contains(TERMINAL_SECRET),
            "RUST_LOG={rust_log}: the payload of a NATS message reached the log:\n{text}"
        );
        assert!(
            !text.contains("read operation completed"),
            "RUST_LOG={rust_log}: a trace line of the client reached the log:\n{text}"
        );
    }
}

#[test]
fn the_strip_removes_only_pinned_targets_and_what_is_below_them() {
    assert_eq!(strip_pinned_directives("debug"), "debug");
    assert_eq!(
        strip_pinned_directives("debug,tokio_postgres=trace,vezha_backend=trace"),
        "debug,vezha_backend=trace"
    );
    assert_eq!(
        strip_pinned_directives("tokio_postgres::query=debug, tungstenite::protocol::frame=trace"),
        ""
    );
    // a bare target (no level) enables everything of it: stripped too
    assert_eq!(strip_pinned_directives("warn,tokio_postgres"), "warn");
    // a span filter with a comma inside is one directive
    assert_eq!(
        strip_pinned_directives("tokio_postgres::query[{a=1,b=2}]=trace,info"),
        "info"
    );
    // a target that only STARTS with the name is another crate and stays
    assert_eq!(
        strip_pinned_directives("tokio_postgres_rustls=trace,tungstenite_extras=debug"),
        "tokio_postgres_rustls=trace,tungstenite_extras=debug"
    );
}

// ---- VEZHA-207 QA: two ways around the pin found with the real libraries ----

#[test]
fn a_target_that_is_a_longer_prefix_of_the_pinned_events_does_not_win() {
    // `EnvFilter` matches a target as a prefix of the event's target and ranks the longer one
    // first: `tokio_postgres:` is a prefix of `tokio_postgres::query` and longer than the pin
    for rust_log in [
        "tokio_postgres:=trace",
        "tungstenite:=trace",
        "tokio_postgres:=trace,tungstenite:=trace",
        "debug,tokio_postgres:=debug",
        "tungstenite:protocol=trace",
    ] {
        let (subscriber, buffer) = subscriber_for(Some(rust_log));
        tracing::dispatcher::with_default(&subscriber, || {
            emit_probes!();
        });
        assert_no_payload(&buffer.text(), rust_log);
    }
}

#[test]
fn a_span_scoped_user_directive_does_not_win() {
    // a directive with a span filter enables EVERY event inside a matching span, whatever the
    // target of the event: the span is the application's, the events the libraries'
    for rust_log in [
        "[handler]=trace",
        "[handler]=debug,trace",
        "trace,[handler]=trace",
        "vezha_backend[handler]=trace",
        "vezha_backend::log_filter_tests[handler]=trace",
        "[handler]",
        "tokio[handler]=trace",
        "[handler{x=1}]=trace",
        "[{x}]=trace",
    ] {
        let (subscriber, buffer) = subscriber_for(Some(rust_log));
        tracing::dispatcher::with_default(&subscriber, || {
            let span = tracing::info_span!("handler", x = 1);
            let _entered = span.enter();
            emit_probes!();
        });
        assert_no_payload(&buffer.text(), rust_log);
    }
}

#[test]
fn the_strip_handles_the_edge_cases_of_directive_syntax() {
    // a colon after the name: a longer prefix of the pinned events
    assert_eq!(
        strip_pinned_directives("tokio_postgres:=trace,info"),
        "info"
    );
    assert_eq!(strip_pinned_directives("tungstenite:protocol=trace"), "");
    // a span or field filter goes whatever its target; a comma inside it does not split
    assert_eq!(
        strip_pinned_directives("info,[handler{a=1,b=2}]=trace,debug"),
        "info,debug"
    );
    assert_eq!(
        strip_pinned_directives("warn,vezha_backend[handler]=trace"),
        "warn"
    );
    assert_eq!(strip_pinned_directives("[{x}]=trace"), "");
    // what stays: the global level (with or without a target), shorter prefixes, other crates
    assert_eq!(strip_pinned_directives("=debug"), "=debug");
    assert_eq!(strip_pinned_directives("tokio=trace"), "tokio=trace");
    assert_eq!(strip_pinned_directives("tung=trace"), "tung=trace");
    assert_eq!(
        strip_pinned_directives("tokio_postgres_extra=debug,tungstenite_x=trace"),
        "tokio_postgres_extra=debug,tungstenite_x=trace"
    );
    // targets are case-sensitive in `EnvFilter`: another target, which no event has
    assert_eq!(
        strip_pinned_directives("TOKIO_POSTGRES=trace"),
        "TOKIO_POSTGRES=trace"
    );
    // whitespace is not valid for `EnvFilter` (the whole value falls back to `info` before the
    // strip), and the strip still names the target after trimming it
    assert_eq!(
        strip_pinned_directives("tokio_postgres =trace,info"),
        "info"
    );
}

#[test]
fn odd_spellings_of_a_pinned_target_do_not_lift_the_pin() {
    // TL review (VEZHA-207): spellings a hurried operator or someone with control of the
    // environment might try. Whether `EnvFilter` rejects the whole text (fallback `info`), reads
    // another target (case, hyphen, a path no event has) or reads the pinned one, no secret may
    // be logged and the info events of the pinned targets stay.
    for rust_log in [
        "TOKIO_POSTGRES=trace",
        "tokio_postgres=trace,",
        ",tokio_postgres=trace",
        "tokio_postgres = trace",
        "tokio-postgres=trace",
        "tokio_postgres::query::=trace",
        "tokio_postgres/x=trace",
        "crate::tokio_postgres=trace",
        "tokio_postgres{field=x}=trace",
        "tokio_postgres=trace;",
        "tungstenite{x}=trace",
        "{x=1}=trace",
        "tokio_postgres::=trace,tungstenite::=trace",
        "tokio_postgres=trace,tungstenite=trace,tokio_postgres:=trace",
        "trace,tokio_postgres=trace,tungstenite=trace",
    ] {
        let (subscriber, buffer) = subscriber_for(Some(rust_log));
        tracing::dispatcher::with_default(&subscriber, || {
            let span = tracing::info_span!("handler", x = 1);
            let _entered = span.enter();
            emit_probes!();
        });
        let text = buffer.text();
        assert_no_payload(&text, rust_log);
        assert_info_kept(&text, rust_log);
    }
}
