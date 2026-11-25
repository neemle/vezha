//! VEZHA-178 / VEZHA-181, INDEPENDENT QA ROUND 2 (agent side; rust-backend/TESTING.md `##
//! VEZHA-178 / VEZHA-181 QA round 2 (independent)`): the survivors of the mutation run against the
//! integrated agent (n1 the 7-day renewal threshold) and the crash, clock and upgrade scenarios
//! that code reading could not settle. Nothing here changes production code.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use tonic::{Code, Status};

use super::*;

const NOW: i64 = 1_800_000_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A backend that answers what it is told for the acknowledgement and refuses every renewal like a
/// backend that does not know the call.
struct Scripted {
    ack: Mutex<Option<Result<AcknowledgeIdentityRotationResponse, Status>>>,
    mint: Mutex<Option<Result<MintCertResponse, Status>>>,
    calls: Mutex<u32>,
}

impl Scripted {
    fn new(
        ack: Option<Result<AcknowledgeIdentityRotationResponse, Status>>,
        mint: Option<Result<MintCertResponse, Status>>,
    ) -> Self {
        Self {
            ack: Mutex::new(ack),
            mint: Mutex::new(mint),
            calls: Mutex::new(0),
        }
    }
}

impl RenewalApi for Scripted {
    async fn mint_cert(&self, _request: MintCertRequest) -> Result<MintCertResponse, Status> {
        *self.calls.lock().unwrap() += 1;
        self.mint
            .lock()
            .unwrap()
            .take()
            .unwrap_or_else(|| Err(Status::unavailable("nothing scripted")))
    }

    async fn acknowledge(
        &self,
        _request: AcknowledgeIdentityRotationRequest,
    ) -> Result<AcknowledgeIdentityRotationResponse, Status> {
        *self.calls.lock().unwrap() += 1;
        self.ack
            .lock()
            .unwrap()
            .take()
            .unwrap_or_else(|| Err(Status::unavailable("nothing scripted")))
    }
}

fn agent_dir(current: &[u8], pending: Option<(&[u8], i64)>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("identity.secret"), hex(current)).unwrap();
    if let Some((secret, expires_at)) = pending {
        std::fs::write(
            dir.path().join("identity.pending"),
            format!("{}\n{expires_at}\n", hex(secret)),
        )
        .unwrap();
    }
    dir
}

fn files(dir: &tempfile::TempDir) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    names
}

const S1: [u8; 32] = [0x11; 32];
const S2: [u8; 32] = [0x22; 32];
const SERVER: &str = "5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f";

/// FINDING (pinned, medium-low): the acknowledgement WAS applied by the server (S2 is now its
/// CURRENT secret and S1 is retired) and its answer was lost; the agent then stays away for longer
/// than the pending secret's expiry plus the 10 minute grace (a laptop that went to sleep as it
/// renewed). On the next start `acknowledge_pending` forgets the pending file WITHOUT a call
/// (`forgettable_at`), BEFORE the Hello's fallback could use it, and the Hello signed with S1 is
/// refused for ever: the agent is locked out until an administrator issues a reconnect OTP. The
/// expiry of a pending secret is when the SERVER stops accepting it AS PENDING; a secret the server
/// has promoted does not expire, and the agent cannot tell the two apart. A fix keeps the pending
/// file until a Hello with the CURRENT secret has been admitted (then S1 is still the server's), or
/// tries one Hello with the pending secret before forgetting it. This test flips when that is done.
#[tokio::test]
async fn pinned_defect_an_acknowledgement_applied_with_its_answer_lost_and_a_day_offline_locks_the_agent_out(
) {
    let dir = agent_dir(&S1, Some((&S2, NOW + 24 * 3_600)));
    // a day and eleven minutes later: the agent starts, and the attempt begins with the ack check
    let later = NOW + 24 * 3_600 + 11 * 60;
    let api = Scripted::new(None, None);
    let outcome = acknowledge_pending(&api, dir.path(), SERVER, later)
        .await
        .expect("the expired pending secret is dropped without a call");
    assert_eq!(outcome, AckOutcome::Discarded);
    assert_eq!(*api.calls.lock().unwrap(), 0, "no call was made");
    assert!(
        crate::tls::load_pending_identity_from(dir.path()).is_none(),
        "S2, which the server holds as CURRENT, is forgotten"
    );
    // the Hello: S1 is refused (the server's current secret is S2); nothing is left to fall back to
    let tried = std::sync::atomic::AtomicU32::new(0);
    let result: Result<(), Box<dyn std::error::Error>> =
        with_pending_fallback(dir.path(), later, |secret| {
            tried.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                secret,
                HelloSecret::Current,
                "there is no pending secret to try"
            );
            async { Err(Box::new(IdentityRefused) as Box<dyn std::error::Error>) }
        })
        .await;
    assert!(result.unwrap_err().is::<IdentityRefused>());
    assert_eq!(tried.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(
        crate::tls::load_identity_secret_from(dir.path()),
        Some(S1.to_vec())
    );
}

/// The same loss with the agent's clock ahead of the server's by an hour: the agent forgets a
/// pending secret the server still accepts (23 h 30 min into its 24 h). The grace is 10 minutes,
/// so a skew beyond it makes the forgetting early (pinned together with the finding above).
#[test]
fn an_agent_clock_more_than_the_grace_ahead_forgets_a_pending_secret_the_server_still_accepts() {
    let pending = crate::tls::PendingIdentity {
        secret: S2.to_vec(),
        expires_at: NOW + 24 * 3_600,
    };
    let server_time = NOW + 23 * 3_600 + 1_800;
    assert!(
        pending.usable_at(server_time),
        "the server still accepts it"
    );
    let skewed = server_time + 3_600;
    assert!(
        pending.forgettable_at(skewed),
        "an agent whose clock is an hour ahead would drop it"
    );
    // within the grace it does not
    assert!(!pending.forgettable_at(NOW + 24 * 3_600 + 9 * 60));
}

/// The pending secret's expiry arithmetic at the edges: the extremes of the clock never overflow
/// and never forget or use a secret by accident.
#[test]
fn the_expiry_arithmetic_holds_at_the_edges_of_the_clock() {
    let at = |expires_at: i64| crate::tls::PendingIdentity {
        secret: S2.to_vec(),
        expires_at,
    };
    for now in [i64::MIN, -1, 0, NOW, i64::MAX] {
        let never = at(i64::MAX);
        assert!(
            !never.forgettable_at(now),
            "no expiry is never forgotten ({now})"
        );
        let long_gone = at(i64::MIN);
        assert!(now == i64::MIN || !long_gone.usable_at(now), "{now}");
    }
    let exact = at(NOW);
    assert!(
        exact.usable_at(NOW) && !exact.usable_at(NOW + 1),
        "usable up to the second"
    );
    assert!(
        !exact.forgettable_at(NOW + crate::tls::PENDING_FORGET_GRACE_SECS)
            && exact.forgettable_at(NOW + crate::tls::PENDING_FORGET_GRACE_SECS + 1),
        "forgotten only past the grace"
    );
    // a clock that jumps BACK never forgets
    assert!(!exact.forgettable_at(NOW - 86_400));
}

/// Crash windows by truncation: every prefix of a pending file, and of a current secret file, is
/// read without a panic. FINDING (pinned, info): a prefix that is an even number of hex digits is
/// ACCEPTED as a (shorter) secret: the file carries no length check, so a torn write that the
/// atomic rename makes impossible on a sound file system would not be noticed here. An odd prefix,
/// an empty file and a lone newline are refused.
#[test]
fn pinned_defect_a_truncated_secret_file_is_read_as_a_shorter_secret() {
    let full = format!("{}\n{}\n", hex(&S2), NOW + 24 * 3_600);
    let mut shorter = 0;
    for cut in 0..=full.len() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("identity.pending"), &full.as_bytes()[..cut]).unwrap();
        std::fs::write(dir.path().join("identity.secret"), &full.as_bytes()[..cut]).unwrap();
        let pending = crate::tls::load_pending_identity_from(dir.path());
        let _ = crate::tls::load_identity_secret_from(dir.path());
        if let Some(pending) = pending {
            assert!(!pending.secret.is_empty());
            if pending.secret.len() < 32 {
                shorter += 1;
            }
        } else {
            assert!(
                cut == 0 || cut % 2 == 1 || cut == 1,
                "an even prefix {cut} was refused"
            );
        }
    }
    assert!(shorter > 0, "short secrets are accepted (the finding)");
}

/// A pending file with a corrupt first or second line is never a panic: an undecodable secret is
/// no pending secret, an unreadable expiry falls back to the file's age plus 24 h.
#[test]
fn corrupt_pending_files_are_ignored_or_given_the_default_lifetime() {
    let cases: Vec<(&str, String)> = vec![
        ("empty", String::new()),
        ("newline", "\n".to_string()),
        ("not hex", "zz\n1\n".to_string()),
        ("odd", "abc\n1\n".to_string()),
        ("crlf", format!("{}\r\n{}\r\n", hex(&S2), NOW)),
        ("binary", "\u{0}\u{1}\u{2}\n".to_string()),
        ("huge", "ab".repeat(100_000)),
    ];
    for (label, content) in cases {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("identity.pending"), content).unwrap();
        let loaded = crate::tls::load_pending_identity_from(dir.path());
        if label == "crlf" {
            assert_eq!(loaded.map(|p| p.expires_at), Some(NOW), "trim handles CR");
        }
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("identity.pending"),
        format!("{}\nsoon\n", hex(&S2)),
    )
    .unwrap();
    let loaded = crate::tls::load_pending_identity_from(dir.path()).expect("a secret");
    let age = crate::clock::unix_now();
    assert!(
        (loaded.expires_at - (age + 24 * 3_600)).abs() < 120,
        "an unreadable expiry is the file's age plus 24 h"
    );
}

/// UPGRADE PATHS. A new agent against a backend that does not know the acknowledgement
/// (`Unimplemented`) or does not accept the renewal (the old backend answers `Unauthenticated`):
/// nothing is written, nothing is forgotten, the errors come back for the pacing to see, and the
/// pacing keeps the retries to one acknowledgement per 5 minutes and one renewal per 15.
#[tokio::test]
async fn a_backend_without_the_rpc_or_the_renewal_costs_the_agent_nothing_and_no_retry_loop() {
    let dir = agent_dir(&S1, Some((&S2, NOW + 24 * 3_600)));
    let before = files(&dir);
    let api = Scripted::new(Some(Err(Status::unimplemented("unknown method"))), None);
    let err = acknowledge_pending(&api, dir.path(), SERVER, NOW + 60)
        .await
        .expect_err("an old backend cannot acknowledge");
    assert!(
        matches!(err, RenewalError::Server(Code::Unimplemented, _)),
        "{err:?}"
    );
    assert_eq!(files(&dir), before, "no file was touched");
    assert_eq!(
        crate::tls::load_identity_secret_from(dir.path()),
        Some(S1.to_vec())
    );
    assert!(crate::tls::load_pending_identity_from(dir.path()).is_some());

    let old = Scripted::new(
        None,
        Some(Err(Status::unauthenticated(
            "[0x000C0004] Invalid bootstrap token",
        ))),
    );
    let plain = agent_dir(&S1, None);
    let before = files(&plain);
    let err = renew(&old, plain.path(), SERVER, NOW)
        .await
        .expect_err("an old backend refuses a proof-only request");
    assert!(
        matches!(err, RenewalError::Server(Code::Unauthenticated, _)),
        "{err:?}"
    );
    assert_eq!(files(&plain), before, "a failed renewal writes nothing");

    // the pacing: 5 minutes for the acknowledgement, 15 for the renewal
    let start = Instant::now();
    let mut ack = Backoff::with_delay(RETRY_ACK_AFTER_FAILURE);
    ack.failed(start);
    assert!(!ack.allows(start + Duration::from_secs(299)));
    assert!(ack.allows(start + Duration::from_secs(300)));
    let mut mint = Backoff::new();
    mint.failed(start);
    assert!(!mint.allows(start + Duration::from_secs(899)));
    assert!(mint.allows(start + Duration::from_secs(900)));
}

/// The 15 minute backoff against the 30 day certificate: the renewal starts 7 days before expiry,
/// so a renewal that fails every time still gets about 672 attempts inside the window (one per 15
/// minutes), 4 refusals an hour from this agent. FINDING (info): the backend's per-peer limit is 20
/// refusals per 10 minutes by default, and a refused renewal counts against the caller's address,
/// so a fleet of more than about 130 agents behind one address that all fail (a clock fault, a
/// rolled-back backend) can by itself throttle that address's renewals and acknowledgements until
/// the cause is fixed.
#[test]
fn the_backoff_gives_the_renewal_hundreds_of_attempts_inside_its_seven_day_window() {
    let start = Instant::now();
    let mut backoff = Backoff::new();
    let (mut attempts, mut minute) = (0u32, 0u64);
    while minute <= 7 * 24 * 60 {
        let at = start + Duration::from_secs(minute * 60);
        if backoff.allows(at) {
            backoff.failed(at);
            attempts += 1;
        }
        minute += 1;
    }
    assert!(
        (672..=673).contains(&attempts),
        "{attempts} attempts in 7 days"
    );
    // and the window itself: a certificate 7 days from expiry or less is renewed, 30 days is not
    let in_days = |days: i64| prost_types::Timestamp {
        seconds: crate::clock::unix_now() + days * 86_400 - 3_600,
        nanos: 0,
    };
    assert!(
        crate::tls::needs_renewal(&in_days(7)),
        "7 days left (an hour short): renew"
    );
    assert!(
        crate::tls::needs_renewal(&in_days(5)),
        "5 days left: renew (kills n1)"
    );
    assert!(crate::tls::needs_renewal(&in_days(1)));
    assert!(
        !crate::tls::needs_renewal(&in_days(9)),
        "9 days left: not yet"
    );
    assert!(
        !crate::tls::needs_renewal(&in_days(30)),
        "a fresh 30 day certificate"
    );
}
