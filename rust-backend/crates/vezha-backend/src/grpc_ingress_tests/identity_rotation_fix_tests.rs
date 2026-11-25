//! VEZHA-178 / VEZHA-181, the fixes of the TL review (database tier, over the real Enrollment and
//! AgentControl servers). What each test pins, and the planted failure that makes it fail, is in
//! `rust-backend/TESTING.md`, `## VEZHA-178 / VEZHA-181 TL review fixes`.
//!
//! No test here asserts equality or a delta on a process-global counter (the other tests of the
//! process move them): the counters are only checked to have moved at least as far as this test
//! moved them.

use super::identity_rotation_tests::*;
use super::*;

use crate::grpc_modes::identity_rotation as rotation;

/// Runs `call` while a driver changes the database at the point `gate` was armed for: the call
/// reaches the point (after its proof was checked, before the statement that stores its
/// consequence), `change` runs, and the call goes on.
async fn with_change_at_the_gate<T>(
    world: &World,
    gate: rotation::race_hook::Armed,
    change_sql: String,
    call: impl std::future::Future<Output = T>,
) -> T {
    let driver = async {
        gate.reached.notified().await;
        world.exec(&change_sql).await;
        gate.release.notify_one();
    };
    let (answer, ()) = within("the call and the change at its gate", STEP, async {
        tokio::join!(call, driver)
    })
    .await;
    answer
}

/// F2: a renewal whose proof was verified against S1 must not stage a pending secret over a
/// current secret that changed since (a promotion, an admin's reconnect OTP): the stage statement
/// is a compare-and-set on the current secret. Planted failure: the statement without
/// `AND identity_secret = $2` stages over S2, the renewal is ANSWERED, and this test fails.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_proof_verified_against_a_secret_that_changed_before_the_stage_does_not_stage_over_the_new_one()
 {
    let rig = rig().await;
    let server = rig.server();
    let s2 = "42".repeat(32);
    let gate = rotation::race_hook::arm(server, rotation::race_hook::BEFORE_STAGE);
    let before = rotation::counters();

    let result = with_change_at_the_gate(
        &rig.world,
        gate,
        format!("UPDATE servers SET identity_secret = decode('{s2}', 'hex') WHERE id = '{server}'"),
        rig.client.mint_cert(renewal(server, SECRET_HEX)),
    )
    .await;
    let status = result.expect_err("the proof was made with a secret that is no longer current");
    assert_eq!(status_text(&status), REFUSAL);
    let (current, pending, _) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), pending.as_str()),
        (s2.as_str(), ""),
        "nothing was staged over the newer current secret"
    );
    assert!(
        rotation_rows(&rig.world, server).await.is_empty(),
        "no AgentCertRenew row: the stage did not happen"
    );
    assert!(rotation::counters().refused_renewals > before.refused_renewals);
    // the holder of S2 renews as usual afterwards
    let renewed = rig
        .client
        .mint_cert(renewal(server, &s2))
        .await
        .expect("the new current secret renews");
    assert!(renewed.identity_secret_pending);
}

/// F2, the statement itself: the stage statement refuses a current secret that is not the row's,
/// and stages (once) for the row's own.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_stage_statement_stages_only_for_the_current_secret_it_is_given() {
    let rig = rig().await;
    let server = rig.server();
    let fresh = vec![0x5a_u8; 32];
    let stale = hex::decode("42".repeat(32)).unwrap();
    let current = hex::decode(SECRET_HEX).unwrap();
    let stage = |secret: Vec<u8>| {
        let db = &rig.world.db;
        let fresh = fresh.clone();
        async move {
            db.query_opt(
                rotation::STAGE_PENDING_SQL,
                &[&server, &secret.as_slice(), &fresh.as_slice(), &3600.0_f64],
            )
            .await
            .expect("the statement runs")
            .is_some()
        }
    };
    assert!(
        !stage(stale).await,
        "a secret that is not the row's current one stages nothing"
    );
    assert_eq!(secrets(&rig.world, server).await.1, "");
    assert!(rotation_rows(&rig.world, server).await.is_empty());
    assert!(stage(current).await, "the row's own current secret stages");
    assert_eq!(secrets(&rig.world, server).await.1, hex::encode(&fresh));
    assert_eq!(
        actions(&rotation_rows(&rig.world, server).await),
        ["AgentCertRenew"]
    );
}

/// F2: an acknowledgement whose proof was verified against the pending secret P1 must not promote
/// when the pending secret changed since (it expired and a renewal issued P2): the promote
/// statement is a compare-and-set on the pending secret. Planted failure: the statement without
/// `AND pending_identity_secret = $2` promotes P2, which the agent never proved.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_pending_secret_replaced_between_the_proof_and_the_promotion_is_not_promoted() {
    let rig = rig().await;
    let server = rig.server();
    let p1 = rig.renew(SECRET_HEX).await.identity_secret_hex;
    let p2 = "77".repeat(32);

    // by an acknowledgement
    let gate = rotation::race_hook::arm(server, rotation::race_hook::BEFORE_PROMOTE);
    let result = with_change_at_the_gate(
        &rig.world,
        gate,
        format!(
            "UPDATE servers SET pending_identity_secret = decode('{p2}', 'hex'), \
                                pending_identity_expires_at = now() + interval '1 hour' \
             WHERE id = '{server}'"
        ),
        rig.client.acknowledge_identity_rotation(ack(server, &p1)),
    )
    .await;
    let status = result.expect_err("the secret that was proven is no longer the pending one");
    assert_eq!(status_text(&status), REFUSAL);
    let (current, pending, _) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), pending.as_str()),
        (SECRET_HEX, p2.as_str()),
        "nothing was promoted, the other pending secret stands"
    );
    assert!(
        !actions(&rotation_rows(&rig.world, server).await).contains(&"AgentIdentityPromote"),
        "no promotion row"
    );

    // by a Hello signed with the pending secret (the same statement, the other caller)
    rig.world
        .exec(&format!(
            "UPDATE servers SET pending_identity_secret = decode('{p1}', 'hex'), \
                                pending_identity_expires_at = now() + interval '1 hour' \
             WHERE id = '{server}'"
        ))
        .await;
    let gate = rotation::race_hook::arm(server, rotation::race_hook::BEFORE_PROMOTE);
    let admitted = with_change_at_the_gate(
        &rig.world,
        gate,
        format!(
            "UPDATE servers SET pending_identity_secret = decode('{p2}', 'hex') \
             WHERE id = '{server}'"
        ),
        hello_admitted(&rig.world, &rig.ingress, server, &p1),
    )
    .await;
    assert!(
        !admitted,
        "a Hello proven with a pending secret that was replaced is refused"
    );
    let (current, pending, _) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), pending.as_str()),
        (SECRET_HEX, p2.as_str())
    );
}

/// Final integration (a survivor of the mutation sample, B05: the promote statement without its
/// `pending_identity_expires_at > now()` guard). A pending secret that EXPIRES between the proof
/// (checked against a live one) and the promotion is not promoted, by an acknowledgement or by a
/// Hello: the old secret stays the current one and no `AgentIdentityPromote` row is written.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_pending_secret_that_expires_between_the_proof_and_the_promotion_is_not_promoted() {
    let rig = rig().await;
    let server = rig.server();
    let p1 = rig.renew(SECRET_HEX).await.identity_secret_hex;
    let expire = format!(
        "UPDATE servers SET pending_identity_expires_at = now() - interval '1 second' \
         WHERE id = '{server}'"
    );

    // by an acknowledgement
    let gate = rotation::race_hook::arm(server, rotation::race_hook::BEFORE_PROMOTE);
    let result = with_change_at_the_gate(
        &rig.world,
        gate,
        expire.clone(),
        rig.client.acknowledge_identity_rotation(ack(server, &p1)),
    )
    .await;
    let status = result.expect_err("the pending secret expired before it was promoted");
    assert_eq!(status_text(&status), REFUSAL);
    let (current, _, _) = secrets(&rig.world, server).await;
    assert_eq!(current, SECRET_HEX, "nothing was promoted");
    assert!(
        !actions(&rotation_rows(&rig.world, server).await).contains(&"AgentIdentityPromote"),
        "no promotion row"
    );

    // by a Hello signed with the pending secret (the same statement, the other caller)
    rig.world
        .exec(&format!(
            "UPDATE servers SET pending_identity_secret = decode('{p1}', 'hex'), \
                                pending_identity_expires_at = now() + interval '1 hour' \
             WHERE id = '{server}'"
        ))
        .await;
    let gate = rotation::race_hook::arm(server, rotation::race_hook::BEFORE_PROMOTE);
    let admitted = with_change_at_the_gate(
        &rig.world,
        gate,
        expire,
        hello_admitted(&rig.world, &rig.ingress, server, &p1),
    )
    .await;
    assert!(
        !admitted,
        "a Hello proven with a pending secret that expired meanwhile is refused"
    );
    let (current, _, _) = secrets(&rig.world, server).await;
    assert_eq!(current, SECRET_HEX, "still nothing promoted");
}

/// F2, the statement itself: the promote statement promotes only the pending secret it is given.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_promote_statement_promotes_only_the_pending_secret_it_is_given() {
    let rig = rig().await;
    let server = rig.server();
    let pending = rig.renew(SECRET_HEX).await.identity_secret_hex;
    let other = hex::decode("77".repeat(32)).unwrap();
    let theirs = hex::decode(&pending).unwrap();
    let promote = |secret: Vec<u8>| {
        let db = &rig.world.db;
        async move {
            db.query_one(
                rotation::PROMOTE_SQL,
                &[&server, &secret.as_slice(), &"ack"],
            )
            .await
            .expect("the statement runs")
            .get::<_, i64>("written")
        }
    };
    assert_eq!(promote(other).await, 0, "a secret that is not pending");
    let (current, still_pending, _) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), still_pending.as_str()),
        (SECRET_HEX, pending.as_str())
    );
    assert_eq!(promote(theirs).await, 1, "the pending secret");
    let (current, still_pending, _) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), still_pending.as_str()),
        (pending.as_str(), "")
    );
}

/// F3: a Hello whose session id is a purpose label and which is signed with the PENDING secret is
/// refused, and promotes NOTHING (the guard `!reserved` of the pending branch). The proof is a
/// valid Hello proof under the pending secret, so the label alone is what refuses it. Planted
/// failure: without `&& !reserved` on the pending branch the Hello is admitted and the pending
/// secret is promoted.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_hello_under_a_purpose_label_signed_with_the_pending_secret_is_refused_and_promotes_nothing()
 {
    let rig = rig().await;
    let server = rig.server();
    let pending = rig.renew(SECRET_HEX).await.identity_secret_hex;

    for purpose in [rotation::MINT_PURPOSE, rotation::ACK_PURPOSE] {
        let mut hello = default_hello(server);
        hello.session_id = purpose.to_string();
        let mut stream = rig
            .ingress
            .open_stream(
                Some(hello_message(sign_hello(
                    hello,
                    &pending,
                    &fresh_nonce(),
                    now(),
                ))),
                &[],
            )
            .await
            .expect("open");
        let welcome = stream.welcome().await;
        assert_eq!(
            welcome.admission,
            grpc::AdmissionStatus::Rejected as i32,
            "{purpose}"
        );
        assert_eq!(
            welcome.rejection_message, UNIFORM_IDENTITY_REFUSAL,
            "{purpose}"
        );
        let (current, still_pending, live) = secrets(&rig.world, server).await;
        assert_eq!(
            (current.as_str(), still_pending.as_str(), live),
            (SECRET_HEX, pending.as_str(), true),
            "{purpose}: nothing was promoted"
        );
    }
    assert!(
        !actions(&rotation_rows(&rig.world, server).await).contains(&"AgentIdentityPromote"),
        "no promotion row"
    );
    // the control: an ordinary session id with the same secret promotes it
    assert!(rig.admitted(&pending).await);
    let (current, still_pending, _) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), still_pending.as_str()),
        (pending.as_str(), "")
    );
}

/// F4 through the real servers: the proof of a Hello is no proof of a renewal or an
/// acknowledgement, a renewal's proof is no Hello's, and the shapes the review asked for (a nonce
/// of exactly 32 lowercase hex characters, no `|` in a session id) are refused in every call with
/// the one answer of its kind, changing nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_hello_proof_is_no_mint_proof_a_mint_proof_is_no_hello_proof_and_odd_shapes_are_refused()
{
    let rig = rig().await;
    let server = rig.server();
    let ts = now();

    // a Hello's proof (the same key, purpose label and nonce) played as a renewal / acknowledgement
    let nonce = fresh_nonce();
    for purpose in [rotation::MINT_PURPOSE, rotation::ACK_PURPOSE] {
        let hello_made = hello_proof(SECRET_HEX, server, purpose, &nonce, ts);
        let mut as_mint = renewal_at(server, SECRET_HEX, &fresh_nonce(), ts);
        as_mint.identity_nonce_hex = nonce.clone();
        as_mint.identity_hmac_hex = hello_made.clone();
        let status = rig
            .client
            .mint_cert(as_mint)
            .await
            .expect_err("a Hello proof");
        assert_eq!(status_text(&status), REFUSAL, "{purpose} as a renewal");
        let mut as_ack = ack_at(server, SECRET_HEX, &fresh_nonce(), ts);
        as_ack.identity_nonce_hex = nonce.clone();
        as_ack.identity_hmac_hex = hello_made;
        let status = rig
            .client
            .acknowledge_identity_rotation(as_ack)
            .await
            .expect_err("a Hello proof");
        assert_eq!(
            status_text(&status),
            REFUSAL,
            "{purpose} as an acknowledgement"
        );
    }
    // an enrolment proof played as a Hello (an ordinary session id; the proof is for the
    // enrolment prefix, so the Hello's payload does not match)
    let mut hello = default_hello(server);
    let session = hello.session_id.clone();
    let nonce = fresh_nonce();
    hello.identity_nonce_hex = nonce.clone();
    hello.identity_timestamp = ts;
    hello.identity_hmac_hex = proof(SECRET_HEX, server, &session, &nonce, ts);
    let mut stream = rig
        .ingress
        .open_stream(Some(hello_message(hello)), &[])
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    assert_eq!(welcome.admission, grpc::AdmissionStatus::Rejected as i32);
    assert_eq!(welcome.rejection_message, UNIFORM_IDENTITY_REFUSAL);

    // shapes: signed correctly over the odd text, refused for the text alone
    let upper = "AB".repeat(16);
    let separator = format!("{}|{}", "cd".repeat(7), "cd".repeat(8));
    for (label, odd_nonce) in [
        ("an upper case nonce", upper.clone()),
        ("a nonce of 31 characters", "a".repeat(31)),
        ("a nonce of 33 characters", "a".repeat(33)),
        ("a nonce with a separator", separator.clone()),
    ] {
        let mut renewal = renewal_at(server, SECRET_HEX, &odd_nonce, ts);
        renewal.identity_hmac_hex =
            proof(SECRET_HEX, server, rotation::MINT_PURPOSE, &odd_nonce, ts);
        let status = rig.client.mint_cert(renewal).await.expect_err(label);
        assert_eq!(status_text(&status), REFUSAL, "{label}");
        let mut acknowledgement = ack_at(server, SECRET_HEX, &odd_nonce, ts);
        acknowledgement.identity_hmac_hex =
            proof(SECRET_HEX, server, rotation::ACK_PURPOSE, &odd_nonce, ts);
        let status = rig
            .client
            .acknowledge_identity_rotation(acknowledgement)
            .await
            .expect_err(label);
        assert_eq!(status_text(&status), REFUSAL, "{label} (acknowledgement)");
        // and a Hello with that nonce, signed correctly over it
        let mut hello = default_hello(server);
        hello.identity_nonce_hex = odd_nonce.clone();
        hello.identity_timestamp = ts;
        hello.identity_hmac_hex =
            hello_proof(SECRET_HEX, server, &hello.session_id, &odd_nonce, ts);
        let mut stream = rig
            .ingress
            .open_stream(Some(hello_message(hello)), &[])
            .await
            .expect("open");
        let welcome = stream.welcome().await;
        assert_eq!(
            welcome.admission,
            grpc::AdmissionStatus::Rejected as i32,
            "a Hello with {label}"
        );
    }
    // a separator in the session id of a Hello, signed correctly over it
    let mut hello = default_hello(server);
    hello.session_id = "a|b".to_string();
    let nonce = fresh_nonce();
    hello.identity_nonce_hex = nonce.clone();
    hello.identity_timestamp = ts;
    hello.identity_hmac_hex = hello_proof(SECRET_HEX, server, "a|b", &nonce, ts);
    let mut stream = rig
        .ingress
        .open_stream(Some(hello_message(hello)), &[])
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    assert_eq!(
        welcome.admission,
        grpc::AdmissionStatus::Rejected as i32,
        "a session id with the separator"
    );
    assert_eq!(welcome.rejection_message, UNIFORM_IDENTITY_REFUSAL);

    // none of it changed anything, and the real thing still works
    let (current, pending, _) = secrets(&rig.world, server).await;
    assert_eq!((current.as_str(), pending.as_str()), (SECRET_HEX, ""));
    assert!(rotation_rows(&rig.world, server).await.is_empty());
    assert!(rig.admitted(SECRET_HEX).await);
    assert!(rig.renew(SECRET_HEX).await.identity_secret_pending);
}

// ---------------------------------------------------------------------------
// F5: the sweeper
// ---------------------------------------------------------------------------

/// Gives each of `names` an expired pending secret.
async fn expire_pending_of(rig: &Rig, names: &[&str]) -> Vec<Uuid> {
    let mut ids = Vec::new();
    for (n, name) in names.iter().enumerate() {
        let id = rig.world.id(name);
        rig.world
            .exec(&format!(
                "UPDATE servers SET pending_identity_secret = decode('{}', 'hex'), \
                                    pending_identity_expires_at = now() - interval '1 hour' \
                 WHERE id = '{id}'",
                format!("{:02x}", n + 1).repeat(32)
            ))
            .await;
        ids.push(id);
    }
    ids
}

const SIX: [&str; 6] = [
    "s_total",
    "s_bogus",
    "s_nolic",
    "s_expired",
    "s_ends_today",
    "s_not_started",
];

async fn expire_rows(world: &World, ids: &[Uuid]) -> Vec<Uuid> {
    let mut rows: Vec<Uuid> = world
        .db
        .query(
            "SELECT resource_id FROM audit_log WHERE action = 'AgentIdentityExpire' \
             AND resource_id = ANY($1) ORDER BY resource_id",
            &[&ids.to_vec()],
        )
        .await
        .expect("read the audit rows")
        .iter()
        .map(|row| row.get("resource_id"))
        .collect();
    rows.sort();
    rows
}

async fn pending_count(world: &World, ids: &[Uuid]) -> i64 {
    world
        .db
        .query_one(
            "SELECT count(*) FROM servers WHERE id = ANY($1) \
             AND pending_identity_secret IS NOT NULL",
            &[&ids.to_vec()],
        )
        .await
        .expect("count")
        .get(0)
}

/// F5: the sweep is ONE bounded batch: with a batch of 4 and six due servers it clears four, then
/// two, then none, and every cleared server has exactly one audit row (written by the same
/// statement). Planted failure: a sweep that ignores its limit clears all six at once.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_sweep_is_a_bounded_set_based_batch_with_one_audit_row_per_server() {
    let rig = rig().await;
    let ids = expire_pending_of(&rig, &SIX).await;
    let live = rig.world.id("s_secret");
    rig.world
        .exec(&format!(
            "UPDATE servers SET pending_identity_secret = decode('{}', 'hex'), \
                                pending_identity_expires_at = now() + interval '1 hour' \
             WHERE id = '{live}'",
            "99".repeat(32)
        ))
        .await;

    assert_eq!(rotation::sweep_expired(&rig.world.db, 4).await.unwrap(), 4);
    assert_eq!(
        pending_count(&rig.world, &ids).await,
        2,
        "four were cleared"
    );
    assert_eq!(expire_rows(&rig.world, &ids).await.len(), 4);
    assert_eq!(rotation::sweep_expired(&rig.world.db, 4).await.unwrap(), 2);
    assert_eq!(pending_count(&rig.world, &ids).await, 0);
    assert_eq!(
        rotation::sweep_expired(&rig.world.db, 4).await.unwrap(),
        0,
        "nothing left to do"
    );
    let rows = expire_rows(&rig.world, &ids).await;
    let mut expected = ids.clone();
    expected.sort();
    assert_eq!(
        rows, expected,
        "one AgentIdentityExpire row per server, no duplicate"
    );
    assert_eq!(
        secrets(&rig.world, live).await.1,
        "99".repeat(32),
        "a live pending secret is not touched"
    );
    // the metadata names ids and flags only
    let metadata: String = rig
        .world
        .text(&format!(
            "SELECT metadata::text FROM audit_log WHERE action = 'AgentIdentityExpire' \
             AND resource_id = '{}'",
            ids[0]
        ))
        .await;
    assert!(!metadata.contains("0101"), "{metadata}");
}

/// F5: two replicas of the enrollment mode sweep at once: every due server is expired exactly once
/// and has exactly one audit row (idempotent under concurrency).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_replicas_sweeping_at_once_expire_every_server_exactly_once() {
    let rig = rig().await;
    let ids = expire_pending_of(&rig, &SIX).await;
    let replica = Enrollment::start(&rig.world.app.state).await;
    let (a, b) = within("two concurrent sweeps", STEP, async {
        tokio::join!(
            rotation::sweep_tick(rig._enrollment.runtime()),
            rotation::sweep_tick(replica.runtime())
        )
    })
    .await;
    let (a, b) = (a.expect("replica A"), b.expect("replica B"));
    assert_eq!(a + b, 6, "{a} + {b}: every server once");
    assert_eq!(pending_count(&rig.world, &ids).await, 0);
    let mut expected = ids.clone();
    expected.sort();
    assert_eq!(
        expire_rows(&rig.world, &ids).await,
        expected,
        "one audit row per server"
    );
}

/// F5: a row another replica holds (locked) is skipped, not waited for: the sweep clears the rest
/// at once and the held row is cleared by the next sweep. Planted failure: without `SKIP LOCKED`
/// the sweep waits for the lock and the call below times out.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_row_another_replica_holds_is_skipped_and_cleared_by_the_next_sweep() {
    let rig = rig().await;
    let ids = expire_pending_of(&rig, &SIX).await;
    let held = ids[0];
    // another replica's sweep, mid-way: it holds the row
    rig.world.exec("BEGIN").await;
    rig.world
        .exec(&format!(
            "SELECT id FROM servers WHERE id = '{held}' FOR UPDATE"
        ))
        .await;

    let cleared = within(
        "a sweep next to a held row (it must not wait for the lock)",
        Duration::from_secs(8),
        rotation::sweep_tick(rig._enrollment.runtime()),
    )
    .await
    .expect("the sweep");
    assert_eq!(cleared, 5, "everything but the held row");
    rig.world.exec("COMMIT").await;
    assert_eq!(
        pending_count(&rig.world, &ids).await,
        1,
        "the held row waits"
    );
    assert_eq!(
        rotation::sweep_tick(rig._enrollment.runtime())
            .await
            .expect("the next sweep"),
        1
    );
    assert_eq!(pending_count(&rig.world, &ids).await, 0);
    assert_eq!(expire_rows(&rig.world, &ids).await.len(), 6, "one row each");
}

/// TL re-review: the CLUSTER filter of the sweep (`FOR KEY SHARE SKIP LOCKED` on the server's
/// cluster row, taken before the server's own row lock). A cluster row that another transaction
/// holds (a cluster deletion in flight) makes its servers skipped, not waited for: the sweep clears
/// the servers of the other clusters at once and writes no audit row for the skipped ones, and the
/// next sweep, after the lock is gone, clears them with one audit row each. Planted failure:
/// the filter line deleted from `SWEEP_SQL`: the sweep takes the server rows, its audit insert
/// then waits for the cluster row (the foreign-key check) and the call below times out.
/// (No assertion on a process-global counter: the cleared numbers are the sweep's own return.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_whose_cluster_row_is_locked_is_skipped_by_the_sweep_and_swept_by_the_next_one() {
    let rig = rig().await;
    let ids = expire_pending_of(&rig, &SIX).await;
    let held = ids[0];
    let cluster: Uuid = rig
        .world
        .db
        .query_one("SELECT cluster_id FROM servers WHERE id = $1", &[&held])
        .await
        .expect("the cluster of the server")
        .get(0);
    let in_cluster: i64 = rig
        .world
        .db
        .query_one(
            "SELECT count(*) FROM servers WHERE id = ANY($1) AND cluster_id = $2",
            &[&ids, &cluster],
        )
        .await
        .expect("count")
        .get(0);
    assert!(in_cluster >= 1);
    let others = 6 - in_cluster;

    // another transaction holds the cluster row (what a deletion of the cluster does first)
    rig.world.exec("BEGIN").await;
    rig.world
        .exec(&format!(
            "SELECT id FROM clusters WHERE id = '{cluster}' FOR UPDATE"
        ))
        .await;
    let cleared = within(
        "a sweep next to a locked cluster row (it must skip, not wait)",
        Duration::from_secs(8),
        rotation::sweep_tick(rig._enrollment.runtime()),
    )
    .await
    .expect("the sweep");
    assert_eq!(
        i64::try_from(cleared).unwrap(),
        others,
        "the servers of the other clusters only"
    );
    assert_eq!(
        expire_rows(&rig.world, &[held]).await.len(),
        0,
        "no audit row for a skipped server"
    );
    rig.world.exec("COMMIT").await;
    assert_eq!(
        pending_count(&rig.world, &ids).await,
        in_cluster,
        "the skipped servers wait"
    );

    let next = rotation::sweep_tick(rig._enrollment.runtime())
        .await
        .expect("the next sweep");
    assert_eq!(i64::try_from(next).unwrap(), in_cluster);
    assert_eq!(pending_count(&rig.world, &ids).await, 0);
    let mut expected = ids.clone();
    expected.sort();
    assert_eq!(
        expire_rows(&rig.world, &ids).await,
        expected,
        "one audit row per server, the skipped ones from the next sweep"
    );
}

// ---------------------------------------------------------------------------
// F7: the shared replay layer fails closed for the two enrolment calls
// ---------------------------------------------------------------------------

/// F7: while the shared replay layer errors, a renewal and an acknowledgement are refused (a
/// replayed renewal proof returns a private key and the live pending secret), change nothing, and
/// are answered with their own retryable `Unavailable`; the Hello still fails open (unchanged);
/// with a healthy layer both calls work and write their key. Planted failure: the enrolment calls
/// on the Hello's fail-open `admit` answer the renewal and this test fails.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_shared_replay_layer_refuses_a_renewal_and_an_acknowledgement_but_not_a_hello() {
    let world = World::create().await;
    let server = world.id("s_secret");
    let stub = crate::redis_stub::RedisStub::start().await;
    stub.error_sets();
    let redis = crate::connect_redis_at(stub.url())
        .await
        .expect("a Redis connection to the stub");
    let enrollment = Enrollment::start_with_redis(&world.app.state, redis).await;
    let client = enrollment.client().await;

    // a renewal
    let status = client
        .mint_cert(renewal(server, SECRET_HEX))
        .await
        .expect_err("the shared layer cannot say whether this proof was used");
    assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
    assert!(status.message().contains("0x000C001B"), "{status:?}");
    assert!(
        !status.message().contains(SECRET_HEX),
        "nothing of the request is echoed"
    );
    let (current, pending, _) = secrets(&world, server).await;
    assert_eq!((current.as_str(), pending.as_str()), (SECRET_HEX, ""));
    assert!(rotation_rows(&world, server).await.is_empty());
    assert!(
        stub.commands().iter().any(|c| c == "SET"),
        "the shared layer was asked"
    );

    // an acknowledgement of a pending secret that exists
    let staged = "33".repeat(32);
    world
        .exec(&format!(
            "UPDATE servers SET pending_identity_secret = decode('{staged}', 'hex'), \
                                pending_identity_expires_at = now() + interval '1 hour' \
             WHERE id = '{server}'"
        ))
        .await;
    let status = client
        .acknowledge_identity_rotation(ack(server, &staged))
        .await
        .expect_err("fails closed");
    assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
    let (current, pending, _) = secrets(&world, server).await;
    assert_eq!(
        (current.as_str(), pending.as_str()),
        (SECRET_HEX, staged.as_str()),
        "nothing was promoted"
    );
    assert!(rotation_rows(&world, server).await.is_empty());

    // the Hello is unchanged: it fails OPEN on the same failing layer
    let replica = replica_on(&world, &stub).await;
    let hello = signed_hello(&world, "s_secret", SECRET_HEX, &nonce_of(1), now());
    assert_eq!(answer_to(&replica, hello).await.0, ADMITTED);

    // a healthy layer: both calls work, and the shared layer holds their keys
    let healthy = crate::redis_stub::RedisStub::start().await;
    let redis = crate::connect_redis_at(healthy.url())
        .await
        .expect("a Redis connection to the healthy stub");
    let enrollment = Enrollment::start_with_redis(&world.app.state, redis).await;
    let client = enrollment.client().await;
    let acknowledged = client
        .acknowledge_identity_rotation(ack(server, &staged))
        .await
        .expect("an acknowledgement with a healthy layer");
    assert!(acknowledged.promoted);
    let renewed = client
        .mint_cert(renewal(server, &staged))
        .await
        .expect("a renewal with a healthy layer");
    assert!(renewed.identity_secret_pending);
    assert_eq!(healthy.nx_keys().len(), 2, "both proofs were remembered");
}
