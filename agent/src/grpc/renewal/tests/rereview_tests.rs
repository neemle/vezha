//! VEZHA-178 / VEZHA-181, the TL re-review batch (`run5-identity-fix2`): no deletion of the pending
//! secret at its expiry, and the pacing of `renewal_check` (the production function behind
//! `stream::try_renew_cert`). Uses the model of the parent module.

use super::*;

/// THE RESIDUAL LOCKOUT WINDOW (TL re-review): the server promoted the new secret (the
/// acknowledgement was applied, its answer lost) and the agent was away, or its clock is wrong,
/// until past the pending secret's expiry. The agent used to delete the pending secret at the
/// expiry and was locked out for good. Now the expired file stays, the acknowledgement is not
/// attempted, and the one fallback Hello with it is admitted: the agent ends with the new secret.
#[tokio::test]
async fn an_expired_pending_secret_the_server_promoted_still_lets_the_agent_in() {
    let backend = FakeBackend::with(&S1);
    let dir = agent_dir(&S1);
    backend.model().lose_ack_answer = true;
    renew(&backend, dir.path(), SERVER, NOW).await.unwrap();
    let new = vec![1u8; 32];
    assert_eq!(backend.model().current, new, "the server promoted");
    assert_eq!(local_current(&dir), S1, "the agent has not heard");

    // a week later, far past the expiry and the grace
    let later = NOW + 7 * 86_400;
    let outcome = acknowledge_pending(&backend, dir.path(), SERVER, later)
        .await
        .unwrap();
    assert_eq!(outcome, AckOutcome::Expired);
    assert_eq!(
        local_pending(&dir),
        Some(new.clone()),
        "not deleted at the expiry"
    );

    let mut attempts = 0;
    with_pending_fallback(dir.path(), |secret| {
        attempts += 1;
        let result = backend.connect(&dir, secret);
        async move { result }
    })
    .await
    .expect("the agent authenticates with the expired pending secret");
    assert_eq!(attempts, 2);
    assert_eq!(
        backend.model().hellos,
        vec![(S1.to_vec(), false), (new.clone(), true)]
    );
    assert_eq!(local_current(&dir), new);
    assert_eq!(local_pending(&dir), None);
}

/// A Hello with the CURRENT secret that was admitted deletes the pending file when, and only when,
/// the pending secret has expired (expiry plus grace): a live one is still to be acknowledged.
#[test]
fn an_admitted_current_hello_removes_an_expired_pending_secret_and_only_that() {
    let dir = agent_dir(&S1);
    // nothing pending: nothing happens
    note_admitted_with_current(dir.path(), NOW);
    assert_eq!(local_current(&dir), S1);

    write_pending(&dir, &[0x44; 32], NOW + 100);
    note_admitted_with_current(dir.path(), NOW);
    assert_eq!(local_pending(&dir), Some(vec![0x44; 32]), "live: kept");
    note_admitted_with_current(
        dir.path(),
        NOW + 100 + crate::tls::PENDING_FORGET_GRACE_SECS,
    );
    assert_eq!(
        local_pending(&dir),
        Some(vec![0x44; 32]),
        "expired, inside the grace: kept"
    );
    note_admitted_with_current(
        dir.path(),
        NOW + 100 + crate::tls::PENDING_FORGET_GRACE_SECS + 1,
    );
    assert_eq!(
        local_pending(&dir),
        None,
        "expired and the current Hello admitted: dropped"
    );
    assert_eq!(local_current(&dir), S1, "the current secret stays");
}

/// A certificate meta file whose expiry is `days` from the real clock (what `needs_renewal` reads).
fn write_cert_meta(dir: &tempfile::TempDir, days: i64) {
    let not_after = crate::clock::unix_now() + days * 86_400;
    std::fs::write(
        dir.path().join("cert_meta.json"),
        format!(r#"{{"not_after_seconds":{not_after},"not_after_nanos":0,"serial":"0a1b2c"}}"#),
    )
    .unwrap();
}

fn paced() -> (Mutex<Backoff>, Mutex<Backoff>) {
    (
        Mutex::new(Backoff::with_delay(RETRY_ACK_AFTER_FAILURE)),
        Mutex::new(Backoff::new()),
    )
}

/// `ACK_BACKOFF` gates the acknowledgement of the renewal check: a pending secret whose
/// acknowledgement failed is not acknowledged again at every reconnect, but once the delay has
/// passed, and a success clears the pacing. (The process's own pacing state is what
/// `stream::try_renew_cert` hands to `renewal_check`.)
#[tokio::test]
async fn the_ack_backoff_gates_the_acknowledgement_of_the_renewal_check() {
    let backend = FakeBackend::with(&S1);
    let dir = agent_dir(&S1);
    write_cert_meta(&dir, 30);
    write_pending(&dir, &[1u8; 32], NOW + 86_400);
    {
        let mut m = backend.model();
        m.pending = Some(vec![1u8; 32]);
        m.ack_unreachable = true;
    }
    let (ack_backoff, renew_backoff) = paced();
    let start = Instant::now();
    let check = |at: Instant| {
        let (backend, dir) = (&backend, &dir);
        let (a, r) = (&ack_backoff, &renew_backoff);
        async move {
            renewal_check(backend, dir.path(), SERVER, NOW, at, a, r)
                .await
                .expect("the check itself does not fail here")
        }
    };

    check(start).await;
    assert_eq!(backend.model().ack_calls, 1, "the first attempt is made");
    check(start + Duration::from_secs(60)).await;
    check(start + RETRY_ACK_AFTER_FAILURE - Duration::from_secs(1)).await;
    assert_eq!(
        backend.model().ack_calls,
        1,
        "a failed acknowledgement is not repeated at every reconnect"
    );
    check(start + RETRY_ACK_AFTER_FAILURE).await;
    assert_eq!(
        backend.model().ack_calls,
        2,
        "after the delay it is tried again"
    );

    backend.model().ack_unreachable = false;
    check(start + RETRY_ACK_AFTER_FAILURE * 2).await;
    assert_eq!(backend.model().ack_calls, 3);
    assert_eq!(
        local_current(&dir),
        vec![1u8; 32],
        "acknowledged and promoted"
    );
    assert_eq!(local_pending(&dir), None);
    assert!(
        ack_backoff.lock().unwrap().allows(start),
        "a success clears the pacing"
    );
}

/// The pacing of the renewal itself, and of the acknowledgement that a successful renewal could
/// not complete: the next acknowledgement waits the ack delay, the next renewal (after a failure)
/// the renewal delay.
#[tokio::test]
async fn the_renewal_check_paces_a_failed_renewal_and_the_ack_of_a_renewal_that_could_not_finish() {
    let backend = FakeBackend::with(&S1);
    let dir = agent_dir(&S1);
    write_cert_meta(&dir, 1); // within 7 days of expiry: a renewal is due
    let (ack_backoff, renew_backoff) = paced();
    let start = Instant::now();

    // the renewal fails: the error is returned, and the next 15 minutes make no call
    backend.model().mint_unreachable = true;
    renewal_check(
        &backend,
        dir.path(),
        SERVER,
        NOW,
        start,
        &ack_backoff,
        &renew_backoff,
    )
    .await
    .expect_err("the renewal failed");
    assert_eq!(backend.model().mint_calls, 1);
    renewal_check(
        &backend,
        dir.path(),
        SERVER,
        NOW,
        start + RETRY_AFTER_FAILURE - Duration::from_secs(1),
        &ack_backoff,
        &renew_backoff,
    )
    .await
    .expect("paced: no call");
    assert_eq!(backend.model().mint_calls, 1);

    // after the delay the renewal is made; its own acknowledgement cannot reach the server
    {
        let mut m = backend.model();
        m.mint_unreachable = false;
        m.ack_unreachable = true;
    }
    let t1 = start + RETRY_AFTER_FAILURE;
    renewal_check(
        &backend,
        dir.path(),
        SERVER,
        NOW,
        t1,
        &ack_backoff,
        &renew_backoff,
    )
    .await
    .expect("renewed");
    assert_eq!(backend.model().mint_calls, 2);
    assert_eq!(
        backend.model().ack_calls,
        1,
        "the renewal's own acknowledgement"
    );
    assert_eq!(local_pending(&dir), Some(vec![1u8; 32]));
    // (the stored certificate's expiry is the model's, in the tests' own clock: put a far one back
    // so that the check below is about the acknowledgement only)
    write_cert_meta(&dir, 30);
    // the next check, soon after, does not acknowledge again
    renewal_check(
        &backend,
        dir.path(),
        SERVER,
        NOW,
        t1 + Duration::from_secs(30),
        &ack_backoff,
        &renew_backoff,
    )
    .await
    .unwrap();
    assert_eq!(
        backend.model().ack_calls,
        1,
        "the ack pacing was set by the renewal that could not finish"
    );
}
