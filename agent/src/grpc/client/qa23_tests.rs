//! VEZHA-23 QA (independent): findings E and J (the redaction of gRPC trailers in the log) had no
//! test; `join_refusal_log_has_hint_and_keeps_the_original_line` checks the OTP hint lines only.

use super::log_grpc_status_safely;

/// Runs `f` under a subscriber that writes the log lines into a buffer and returns them.
fn captured_log(f: impl FnOnce()) -> String {
    use std::sync::{Arc, Mutex};
    #[derive(Clone)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    // the one global subscriber of the test process first (E-CONT-10: see process/docker_econt4_body_tests.rs)
    crate::config::install_global_log_capture();
    let buf = Buf(Arc::new(Mutex::new(Vec::new())));
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    let bytes = buf.0.lock().unwrap().clone();
    String::from_utf8(bytes).unwrap()
}

/// A trailer outside the whitelist never reaches the log with its value, a whitelisted one does,
/// a binary one prints only its length. Planted failure: log every header (the pre-E code), or add
/// `x-echoed-otp` to `SAFE_GRPC_TRAILERS`.
#[test]
fn a_trailer_outside_the_whitelist_is_logged_without_its_value() {
    use tonic::metadata::MetadataValue;
    let mut status = tonic::Status::not_found("[0x000C0002] Invalid or expired OTP");
    let md = status.metadata_mut();
    md.insert("x-echoed-otp", "493021".parse().unwrap());
    md.insert(
        "authorization",
        "Bearer bootstrap-token-SECRET".parse().unwrap(),
    );
    md.insert("x-request-id", "req-42".parse().unwrap());
    md.insert("x-details", "details-SECRET".parse().unwrap());
    md.insert_bin(
        "x-blob-bin",
        MetadataValue::from_bytes(b"binary-SECRET-bytes"),
    );

    let log = captured_log(|| log_grpc_status_safely("JoinWithOtp RPC failed", &status));

    for secret in [
        "493021",
        "bootstrap-token-SECRET",
        "details-SECRET",
        "binary-SECRET",
    ] {
        assert!(
            !log.contains(secret),
            "{secret} leaked into the log:\n{log}"
        );
    }
    assert!(log.contains("x-echoed-otp=<redacted>"), "{log}");
    assert!(log.contains("authorization=<redacted>"), "{log}");
    assert!(
        log.contains("header: x-request-id=req-42"),
        "the whitelisted header is kept: {log}"
    );
    // only a length is printed for a binary trailer (the encoded length: 19 bytes are 26 in base64)
    assert!(log.contains("x-blob-bin=<binary "), "{log}");
}

/// The status MESSAGE is logged verbatim: it is cloud-controlled text, outside the redaction (the
/// reconciliation notes it). This pins the limit of E: a hostile server can still put a string in
/// the message and the agent logs it, so the claim "E fixes the echo" holds for trailers only.
#[test]
fn pinned_limit_the_status_message_itself_is_logged_verbatim() {
    let status = tonic::Status::not_found("echoed secret 493021");
    let log = captured_log(|| log_grpc_status_safely("JoinWithOtp RPC failed", &status));
    assert!(log.contains("message=echoed secret 493021"), "{log}");
}
