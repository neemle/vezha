//! VEZHA-61 slice B: every channel the RUNNING agent builds refuses a plaintext `http://`
//! endpoint unless `allow_insecure_transport` is set, before a socket is opened. The dial paths of
//! `run`: the stream channel (`build_channel`, reached through `run_stream`) and the two
//! enrolment-service calls of the certificate renewal (`EnrollmentApi::mint_cert` and
//! `::acknowledge`). The probe is a real listener that nobody serves: "refused before any
//! connection" is `accept()` finding nothing, and the positive controls prove that the same
//! listener does see a connection when the dial is allowed.
//!
//! Planted failures (each makes a test below red): drop the `check_run_transport` call from
//! `build_channel`; drop it from one of the two `EnrollmentApi` methods; make the guard ignore the
//! flag; keep the case-sensitive `https://` prefix test in `stream_tls`.

use std::time::Duration;

use super::super::client::EnrollmentApi;
use super::super::proto::{AcknowledgeIdentityRotationRequest, MintCertRequest};
use super::super::renewal::{HelloSecret, RenewalApi};
use super::{build_channel, run_stream, stream_tls};
use crate::config::AgentConfig;

/// The probe `run_stream` is given (these tests are refused before any collector runs).
fn host_probe() -> std::sync::Arc<dyn crate::ports::platform::PlatformProbe> {
    std::sync::Arc::new(crate::ports::doubles::ScriptedProbe::default())
}

struct Probe {
    listener: std::net::TcpListener,
    port: u16,
}

impl Probe {
    fn new() -> Probe {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        Probe { listener, port }
    }

    /// Connections the listener has accepted so far.
    fn accepted(&self) -> usize {
        let mut n = 0;
        while self.listener.accept().is_ok() {
            n += 1;
        }
        n
    }

    /// Waits (bounded) for the first connection.
    async fn first_connection(&self) -> usize {
        for _ in 0..100 {
            let n = self.accepted();
            if n > 0 {
                return n;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        0
    }
}

fn config(endpoint: &str, ingress: &str, flag: bool) -> AgentConfig {
    let mut cfg = AgentConfig::new_for_join(endpoint);
    cfg.server_id = "srv-1".to_string();
    cfg.ingress_endpoint = ingress.to_string();
    cfg.allow_insecure_transport = Some(flag);
    cfg
}

/// A refused dial answers at once. If the guard were missing, the dial would go to a socket that
/// never answers (or to an unroutable address) and hang: the bound turns that into a failure.
async fn bound<F: std::future::Future>(dial: F) -> F::Output {
    match tokio::time::timeout(Duration::from_secs(5), dial).await {
        Ok(out) => out,
        Err(_) => panic!("the dial was not refused (it was attempted and is hanging)"),
    }
}

fn refusal(e: Box<dyn std::error::Error>) -> String {
    e.to_string()
}

/// `build_channel` and `run_stream` (which dials the ingress endpoint, or the enrolment endpoint
/// when there is no ingress endpoint) on a plaintext URL without the flag: an error that names the
/// key, zero connections.
#[tokio::test]
async fn the_stream_channel_refuses_plain_http_without_the_flag_before_any_connection() {
    let probe = Probe::new();
    let url = format!("http://127.0.0.1:{}", probe.port);
    let upper = format!("HTTP://127.0.0.1:{}", probe.port);
    let mixed = format!("hTTp://127.0.0.1:{}/x", probe.port);
    for (endpoint, ingress) in [
        (url.as_str(), ""),
        (upper.as_str(), ""),
        (mixed.as_str(), ""),
        ("https://e.example", url.as_str()),
        (url.as_str(), "https://i.example"),
        (url.as_str(), url.as_str()),
    ] {
        let cfg = config(endpoint, ingress, false);
        let dialled = if ingress.is_empty() {
            endpoint
        } else {
            ingress
        };
        let err = refusal(
            bound(build_channel(&cfg, dialled))
                .await
                .err()
                .unwrap_or_else(|| panic!("{endpoint} {ingress}: dialled")),
        );
        assert!(
            err.contains("allow_insecure_transport"),
            "{endpoint} {ingress}: {err}"
        );
        let err = bound(run_stream(&cfg, HelloSecret::Current, host_probe()))
            .await
            .err()
            .unwrap_or_else(|| panic!("{endpoint} {ingress}: streamed"));
        assert!(
            err.to_string().contains("allow_insecure_transport"),
            "{endpoint} {ingress}: {err}"
        );
    }
    assert_eq!(probe.accepted(), 0, "a plaintext endpoint was dialled");
}

/// Not a usable URL (a foreign scheme, no scheme, a leading space, empty): refused with and
/// without the flag, zero connections.
#[tokio::test]
async fn weird_urls_are_refused_even_with_the_flag() {
    let probe = Probe::new();
    let host = format!("127.0.0.1:{}", probe.port);
    let weird = [
        format!("ws://{host}"),
        format!("wss://{host}"),
        format!("ftp://{host}"),
        host.clone(),
        format!("//{host}"),
        format!(" http://{host}"),
        String::new(),
    ];
    for flag in [false, true] {
        for e in &weird {
            let cfg = config(e, "", flag);
            assert!(
                bound(build_channel(&cfg, e)).await.is_err(),
                "{e:?} flag={flag}: dialled"
            );
            // An EMPTY ingress endpoint is legal (the stream then dials `endpoint`, here a real
            // https host whose DNS lookup is not bounded by this test: it was the flake of this
            // test), so it is not a slot row.
            if e.is_empty() {
                continue;
            }
            let cfg = config("https://e.example", e, flag);
            assert!(
                bound(run_stream(&cfg, HelloSecret::Current, host_probe()))
                    .await
                    .is_err(),
                "{e:?} flag={flag}"
            );
        }
    }
    assert_eq!(probe.accepted(), 0, "a malformed endpoint was dialled");
}

/// Positive control, and the flag itself: with `allow_insecure_transport` the same plaintext URL
/// IS dialled (the listener sees the connection), loopback or not by name, in either letter case
/// of the scheme.
#[tokio::test]
async fn with_the_flag_the_plain_http_endpoint_is_dialled() {
    for base in ["http://127.0.0.1", "HTTP://127.0.0.1", "http://localhost"] {
        let probe = Probe::new();
        let url = format!("{base}:{}", probe.port);
        let cfg = config(&url, "", true);
        // the listener never answers: the attempt may hang, the dial is what is observed
        let _ = tokio::time::timeout(Duration::from_millis(1500), build_channel(&cfg, &url)).await;
        assert!(
            probe.first_connection().await > 0,
            "{url}: nothing was dialled"
        );
    }
}

/// QA-fix finding 1: a legacy config (the key ABSENT) keeps dialling its `http://` endpoint (the
/// grace), both dial paths; an explicit `false` does not (`plain_http_is_not_dialled_...` above).
#[tokio::test]
async fn an_absent_key_is_the_legacy_grace_and_still_dials_plain_http() {
    let probe = Probe::new();
    let url = format!("http://127.0.0.1:{}", probe.port);
    let mut cfg = config(&url, "", false);
    cfg.allow_insecure_transport = None;
    assert_eq!(cfg.check_run_transport(), Ok(()));
    let _ = tokio::time::timeout(Duration::from_millis(1500), build_channel(&cfg, &url)).await;
    assert!(probe.first_connection().await > 0, "nothing was dialled");
    let api = EnrollmentApi { config: &cfg };
    // The renewal half. What is asserted, whichever way the call ends (the listener never answers,
    // so it normally hangs until the timeout): (1) it is NOT the guard's refusal
    // (`FailedPrecondition`), and (2) the listener SAW a new connection. A call that neither
    // dials nor refuses (it returns early for another reason, or times out without a socket)
    // fails the second assertion: before, the test asserted nothing when the call timed out.
    let _ = probe.accepted(); // what the first half dialled is not the renewal's
    let status = tokio::time::timeout(
        Duration::from_millis(1500),
        api.mint_cert(MintCertRequest::default()),
    )
    .await;
    match &status {
        Ok(Err(status)) => {
            assert_ne!(status.code(), tonic::Code::FailedPrecondition, "{status}");
        }
        Ok(Ok(_)) => panic!("a listener that nobody serves answered mint_cert"),
        Err(_elapsed) => {} // hanging on the unanswered listener: it dialled; checked below
    }
    assert!(
        probe.first_connection().await > 0,
        "mint_cert neither dialled the legacy http:// endpoint nor was refused: {status:?}"
    );
}

/// An https endpoint is not the guard's business: the dial goes on (and fails on the closed port,
/// with the transport's error, not the guard's), with the flag off, in any letter case.
#[tokio::test]
async fn https_is_not_stopped_by_the_guard() {
    for url in [
        "https://127.0.0.1:1",
        "HTTPS://127.0.0.1:1",
        "hTtPs://127.0.0.1:1/x",
    ] {
        let cfg = config(url, "", false);
        let err = refusal(
            build_channel(&cfg, url)
                .await
                .err()
                .unwrap_or_else(|| panic!("{url}: connected to a closed port")),
        );
        assert!(!err.contains("allow_insecure_transport"), "{url}: {err}");
    }
}

/// The renewal's two enrolment-service calls (the other `run` dial path): refused before any
/// connection, with the key named.
#[tokio::test]
async fn the_renewal_calls_refuse_plain_http_without_the_flag() {
    let probe = Probe::new();
    let url = format!("http://127.0.0.1:{}", probe.port);
    for (endpoint, ingress) in [(url.as_str(), ""), ("https://e.example", url.as_str())] {
        let cfg = config(endpoint, ingress, false);
        let api = EnrollmentApi { config: &cfg };
        let status = bound(api.mint_cert(MintCertRequest::default()))
            .await
            .expect_err("mint_cert dialled");
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert!(
            status.message().contains("allow_insecure_transport"),
            "{status}"
        );
        let status = bound(api.acknowledge(AcknowledgeIdentityRotationRequest::default()))
            .await
            .expect_err("acknowledge dialled");
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert!(
            status.message().contains("allow_insecure_transport"),
            "{status}"
        );
    }
    assert_eq!(
        probe.accepted(),
        0,
        "the renewal dialled a plaintext endpoint"
    );
}

/// Positive control for the renewal path: with the flag the call reaches the listener.
#[tokio::test]
async fn the_renewal_calls_dial_with_the_flag() {
    let probe = Probe::new();
    let url = format!("http://127.0.0.1:{}", probe.port);
    let cfg = config(&url, "", true);
    let api = EnrollmentApi { config: &cfg };
    let _ = tokio::time::timeout(
        Duration::from_millis(1500),
        api.mint_cert(MintCertRequest::default()),
    )
    .await;
    assert!(probe.first_connection().await > 0, "nothing was dialled");
}

/// IPv6 literals and the loopback names are not special at `run`: refused without the flag (no
/// listener needed, the refusal comes before any socket).
#[tokio::test]
async fn ipv6_and_loopback_names_are_refused_without_the_flag() {
    for url in [
        "http://[::1]:50051",
        "http://[2001:db8::1]:50051",
        "http://localhost:50051",
        "http://LOCALHOST",
        "http://127.0.0.1",
        "http://10.0.0.5:50051",
        "http://203.0.113.5:50051",
        "http://grpc.app.vezha.io",
    ] {
        let cfg = config(url, "", false);
        let err = refusal(
            bound(build_channel(&cfg, url))
                .await
                .err()
                .unwrap_or_else(|| panic!("{url}: dialled")),
        );
        assert!(err.contains("allow_insecure_transport"), "{url}: {err}");
    }
}

/// `https://` in any letter case gets the TLS config (the prefix test was case-sensitive: with
/// `HTTPS://` and no credentials the channel had no TLS and could not connect at all).
#[test]
fn the_tls_decision_follows_the_scheme_in_any_letter_case() {
    for url in ["https://h:1", "HTTPS://h:1", "HtTpS://h:1"] {
        assert!(stream_tls(url, None, None).is_some(), "{url}");
    }
    for url in ["http://h:1", "HTTP://h:1", "ws://h:1", ""] {
        assert!(stream_tls(url, None, None).is_none(), "{url}");
    }
}

fn creds() -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    Some((b"cert".to_vec(), b"key".to_vec(), b"ca".to_vec()))
}

/// The channel must get a TLS config exactly when tonic 0.14 needs one for an `https://`
/// endpoint, whatever happened to the custom CA file (unreadable = `None`). It lives in this
/// `*_tests.rs` file and not inline in `stream.rs`, so the private address it uses as input is
/// outside the public-export scan (rule I05 skips test files) and needs no line-bound exception.
#[test]
fn stream_tls_decision_matrix() {
    for custom in [None, Some(b"custom".to_vec())] {
        assert!(stream_tls("https://vezha.example", creds(), custom.clone()).is_some());
        assert!(stream_tls("http://10.0.0.1:50051", creds(), custom).is_some());
    }
    assert!(stream_tls("https://vezha.example", None, None).is_some());
    assert!(stream_tls("http://10.0.0.1:50051", None, None).is_none());
}
