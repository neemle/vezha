//! VEZHA-178 / VEZHA-181: the renewal of an agent's certificate by proof of its identity secret,
//! and the two-phase rotation of that secret (database tier, over the real Enrollment and
//! AgentControl servers). The behaviour is described in `grpc_modes/identity_rotation.rs`; the
//! decisions and their refinements are in `rust-backend/TESTING.md`, `## VEZHA-178 / VEZHA-181`.
//!
//! Every test that has a planted failure names it in TESTING.md (the table "planted failures").
//! No test here asserts equality or a delta on a process-global counter: the other tests of the
//! process move them (a CI flake class), so the counters are only checked to have moved at least
//! as far as this test moved them.

use super::*;

use crate::grpc_modes::identity_rotation as rotation;

/// The refusal every unauthorised renewal or acknowledgement gets, byte for byte.
pub(super) const REFUSAL: &str = "Unauthenticated [0x000C001A] identity verification failed (check the server id, the identity secret and the clock, or re-enrol the agent)";
/// What an enrolment `MintCert` says of a token that cannot be used (unchanged).
const OLD_REFUSAL: &str = "Unauthenticated [0x000C0004] Invalid bootstrap token";

pub(super) fn now() -> i64 {
    datetime::unix_now()
}

pub(super) fn fresh_nonce() -> String {
    Uuid::new_v4().simple().to_string()
}

/// The proof of an ENROLMENT call (`identity_mint_v1|...`, VEZHA-178 TL F4), computed here from
/// the documented format (not by the backend's code), with `purpose` in the session slot.
pub(super) fn proof(
    secret_hex: &str,
    server: impl ToString,
    purpose: &str,
    nonce: &str,
    ts: i64,
) -> String {
    prefixed_proof("identity_mint_v1", secret_hex, server, purpose, nonce, ts)
}

/// The proof of a HELLO (`identity_v1|...`) over the same fields: what a Hello with `session`
/// in its session slot carries. It is no proof of an enrolment call, and the other way round.
pub(super) fn hello_proof(
    secret_hex: &str,
    server: impl ToString,
    session: &str,
    nonce: &str,
    ts: i64,
) -> String {
    prefixed_proof("identity_v1", secret_hex, server, session, nonce, ts)
}

fn prefixed_proof(
    prefix: &str,
    secret_hex: &str,
    server: impl ToString,
    slot: &str,
    nonce: &str,
    ts: i64,
) -> String {
    use hmac::{Hmac, Mac};
    let key = hex::decode(secret_hex).expect("a hex secret");
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&key).expect("an HMAC key");
    mac.update(format!("{prefix}|{}|{slot}|{nonce}|{ts}", server.to_string()).as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub(super) fn renewal(server: impl ToString, secret_hex: &str) -> grpc::MintCertRequest {
    renewal_at(server, secret_hex, &fresh_nonce(), now())
}

pub(super) fn renewal_at(
    server: impl ToString,
    secret_hex: &str,
    nonce: &str,
    ts: i64,
) -> grpc::MintCertRequest {
    grpc::MintCertRequest {
        bootstrap_token: String::new(),
        server_id: server.to_string(),
        identity_hmac_hex: proof(
            secret_hex,
            server.to_string(),
            rotation::MINT_PURPOSE,
            nonce,
            ts,
        ),
        identity_nonce_hex: nonce.to_string(),
        identity_timestamp: ts,
    }
}

pub(super) fn ack(
    server: impl ToString,
    secret_hex: &str,
) -> grpc::AcknowledgeIdentityRotationRequest {
    ack_at(server, secret_hex, &fresh_nonce(), now())
}

pub(super) fn ack_at(
    server: impl ToString,
    secret_hex: &str,
    nonce: &str,
    ts: i64,
) -> grpc::AcknowledgeIdentityRotationRequest {
    grpc::AcknowledgeIdentityRotationRequest {
        server_id: server.to_string(),
        identity_hmac_hex: proof(
            secret_hex,
            server.to_string(),
            rotation::ACK_PURPOSE,
            nonce,
            ts,
        ),
        identity_nonce_hex: nonce.to_string(),
        identity_timestamp: ts,
    }
}

/// `(current, pending, pending is live)` of a server row, as hex ("" for NULL).
pub(super) async fn secrets(world: &World, server: Uuid) -> (String, String, bool) {
    let row = world
        .db
        .query_one(
            "SELECT COALESCE(encode(identity_secret, 'hex'), '') AS current, \
                    COALESCE(encode(pending_identity_secret, 'hex'), '') AS pending, \
                    COALESCE(pending_identity_expires_at > now(), FALSE) AS live \
             FROM servers WHERE id = $1",
            &[&server],
        )
        .await
        .expect("read the secrets");
    (row.get("current"), row.get("pending"), row.get("live"))
}

/// Ages the pending secret of `server` so that it has expired.
pub(super) async fn expire_pending(world: &World, server: Uuid) {
    world
        .exec(&format!(
            "UPDATE servers SET pending_identity_expires_at = now() - interval '1 second' \
             WHERE id = '{server}' AND pending_identity_secret IS NOT NULL"
        ))
        .await;
}

/// `action|metadata` of the audit rows of the rotation, oldest first.
pub(super) async fn rotation_rows(world: &World, server: Uuid) -> Vec<(String, String)> {
    world
        .db
        .query(
            "SELECT action, COALESCE(metadata::text, '') AS metadata FROM audit_log \
             WHERE resource_id = $1 AND action IN \
               ('AgentCertRenew', 'AgentIdentityPromote', 'AgentIdentityExpire') \
             ORDER BY created_at, id",
            &[&server],
        )
        .await
        .expect("read the audit rows")
        .iter()
        .map(|row| (row.get("action"), row.get("metadata")))
        .collect()
}

pub(super) fn actions(rows: &[(String, String)]) -> Vec<&str> {
    rows.iter().map(|(a, _)| a.as_str()).collect()
}

/// Whether a Hello signed with `secret_hex` is admitted (and then ends the stream).
pub(super) async fn hello_admitted(
    world: &World,
    ingress: &Ingress,
    server: Uuid,
    secret_hex: &str,
) -> bool {
    let mut stream = ingress
        .open_stream(
            Some(hello_message(sign_hello(
                default_hello(server),
                secret_hex,
                &fresh_nonce(),
                now(),
            ))),
            &[],
        )
        .await
        .expect("open the stream");
    let admitted = stream.welcome().await.admission == grpc::AdmissionStatus::Admitted as i32;
    if admitted {
        let hub = world.app.state.agent_hub.clone();
        wait_online(&hub, server).await;
        drop(stream);
        wait_offline(&hub, server).await;
    }
    admitted
}

pub(super) struct Rig {
    pub(super) world: World,
    pub(super) _enrollment: Enrollment,
    pub(super) client: EnrollmentClient,
    pub(super) ingress: Ingress,
}

pub(super) async fn rig() -> Rig {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let ingress = Ingress::start(&world.app.state).await;
    Rig {
        world,
        _enrollment: enrollment,
        client,
        ingress,
    }
}

impl Rig {
    /// The server `s_secret` (identity secret `SECRET_HEX`, as if it had been minted).
    pub(super) fn server(&self) -> Uuid {
        self.world.id("s_secret")
    }

    pub(super) async fn renew(&self, secret_hex: &str) -> grpc::MintCertResponse {
        self.client
            .mint_cert(renewal(self.server(), secret_hex))
            .await
            .expect("a renewal")
    }

    pub(super) async fn admitted(&self, secret_hex: &str) -> bool {
        hello_admitted(&self.world, &self.ingress, self.server(), secret_hex).await
    }
}

// ---------------------------------------------------------------------------
// the behaviours
// ---------------------------------------------------------------------------

/// A renewal by proof of the current secret answers a certificate and a PENDING secret; the
/// current secret is untouched, the pending one is stored beside it, the audit row says so.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_renewal_by_proof_of_the_current_secret_stages_a_pending_secret_and_keeps_the_old_one_valid()
 {
    let rig = rig().await;
    let server = rig.server();
    let before = rotation::counters();

    let minted = rig.renew(SECRET_HEX).await;
    assert!(minted.identity_secret_pending);
    assert_eq!(minted.identity_secret_hex.len(), 64);
    assert_ne!(minted.identity_secret_hex, SECRET_HEX);
    assert!(!minted.client_cert_pem.is_empty() && !minted.client_key_pem.is_empty());
    let expires = minted
        .identity_pending_expires_at
        .expect("an expiry")
        .seconds;
    let in_24h = now() + 24 * 3600;
    assert!(
        (in_24h - 60..=in_24h + 60).contains(&expires),
        "the pending secret lives 24 h: {expires} vs {in_24h}"
    );

    let (current, pending, live) = secrets(&rig.world, server).await;
    assert_eq!(
        current, SECRET_HEX,
        "the old secret is still the current one"
    );
    assert_eq!(pending, minted.identity_secret_hex);
    assert!(live);
    assert!(
        rig.admitted(SECRET_HEX).await,
        "the old secret still authenticates"
    );

    let rows = rotation_rows(&rig.world, server).await;
    assert_eq!(actions(&rows), ["AgentCertRenew"], "{rows:?}");
    for leak in [SECRET_HEX, minted.identity_secret_hex.as_str()] {
        assert!(!rows[0].1.contains(leak), "a secret is in the audit row");
    }
    assert!(rotation::counters().staged > before.staged);
}

/// THE REPORTED CASE (VEZHA-181): the answer of a renewal is lost. The server promoted nothing,
/// the agent (which never got the new secret) still authenticates with the old one, and its retry
/// is answered with the SAME pending secret (one pending secret, not a second one).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_lost_renewal_answer_promotes_nothing_and_the_retry_gets_the_same_pending_secret() {
    let rig = rig().await;
    let server = rig.server();

    // the answer is "lost": the caller drops it
    let lost = rig.renew(SECRET_HEX).await;
    drop(lost.clone());
    let (current, pending, _) = secrets(&rig.world, server).await;
    assert_eq!(current, SECRET_HEX, "nothing was promoted");
    assert_eq!(pending, lost.identity_secret_hex);
    assert!(
        rig.admitted(SECRET_HEX).await,
        "the agent that never got the answer still authenticates"
    );

    // the retry (a new proof, after the answer was lost)
    let retried = rig.renew(SECRET_HEX).await;
    assert_eq!(
        retried.identity_secret_hex, lost.identity_secret_hex,
        "the retry gets the same pending secret"
    );
    assert_eq!(
        retried.identity_pending_expires_at, lost.identity_pending_expires_at,
        "and the same expiry: a retry does not extend an unacknowledged secret"
    );
    let (current, pending, _) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), pending.as_str()),
        (SECRET_HEX, retried.identity_secret_hex.as_str())
    );
    // the second answer is then acknowledged: the whole exchange completes after the loss
    let promoted = rig
        .client
        .acknowledge_identity_rotation(ack(server, &retried.identity_secret_hex))
        .await
        .expect("the acknowledgement");
    assert!(promoted.promoted);
    assert!(rig.admitted(&retried.identity_secret_hex).await);
}

/// The first Hello signed with the pending secret is its acknowledgement: it promotes it and the
/// old secret is retired.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_first_hello_signed_with_the_pending_secret_promotes_it_and_retires_the_old_one() {
    let rig = rig().await;
    let server = rig.server();
    let new = rig.renew(SECRET_HEX).await.identity_secret_hex;
    let before = rotation::counters();

    assert!(rig.admitted(&new).await, "the pending secret authenticates");
    let (current, pending, _) = secrets(&rig.world, server).await;
    assert_eq!((current.as_str(), pending.as_str()), (new.as_str(), ""));
    assert!(
        !rig.admitted(SECRET_HEX).await,
        "the old secret is retired after the promotion"
    );
    assert!(rig.admitted(&new).await);
    let rows = rotation_rows(&rig.world, server).await;
    assert_eq!(
        actions(&rows),
        ["AgentCertRenew", "AgentIdentityPromote"],
        "{rows:?}"
    );
    assert!(rows[1].1.contains("\"via\": \"hello\""), "{}", rows[1].1);
    assert!(rotation::counters().promoted_by_hello > before.promoted_by_hello);
}

/// An unacknowledged pending secret expires: it no longer authenticates, an acknowledgement of it
/// is refused, the old secret stands, the audit says so, and the next renewal issues a new one.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_unacknowledged_pending_secret_expires_and_the_old_secret_stays_valid() {
    let rig = rig().await;
    let server = rig.server();
    let first = rig.renew(SECRET_HEX).await.identity_secret_hex;

    expire_pending(&rig.world, server).await;
    assert!(
        !rig.admitted(&first).await,
        "an expired pending secret authenticates nothing"
    );
    let status = rig
        .client
        .acknowledge_identity_rotation(ack(server, &first))
        .await
        .expect_err("an expired pending secret cannot be acknowledged");
    assert_eq!(status_text(&status), REFUSAL);
    assert!(
        rig.admitted(SECRET_HEX).await,
        "the old secret is untouched"
    );
    let (current, _, _) = secrets(&rig.world, server).await;
    assert_eq!(current, SECRET_HEX);

    // the next renewal replaces it (the expired one goes first, with its audit row)
    let second = rig.renew(SECRET_HEX).await.identity_secret_hex;
    assert_ne!(second, first, "a new pending secret, not the expired one");
    let rows = rotation_rows(&rig.world, server).await;
    assert_eq!(
        actions(&rows),
        ["AgentCertRenew", "AgentIdentityExpire", "AgentCertRenew"],
        "{rows:?}"
    );
    for (_, metadata) in &rows {
        for leak in [first.as_str(), second.as_str(), SECRET_HEX] {
            assert!(!metadata.contains(leak));
        }
    }
}

/// The sweeper's statement expires what nobody asked about (and only that).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_sweep_expires_the_expired_pending_secrets_and_only_those() {
    let rig = rig().await;
    let stale = rig.world.id("s_secret");
    let live = rig.world.id("s_secret_pinned");
    rig.world
        .exec(&format!(
            "UPDATE servers SET pending_identity_secret = decode('{}', 'hex'), \
                                pending_identity_expires_at = now() + interval '1 hour' \
             WHERE id = '{live}'; \
             UPDATE servers SET pending_identity_secret = decode('{}', 'hex'), \
                                pending_identity_expires_at = now() - interval '1 hour' \
             WHERE id = '{stale}'",
            "11".repeat(32),
            "22".repeat(32)
        ))
        .await;
    let before = rotation::counters();

    let cleared = rotation::sweep_expired(&rig.world.db, 200)
        .await
        .expect("the sweep");
    assert!(cleared >= 1);
    assert_eq!(
        secrets(&rig.world, stale).await.1,
        "",
        "the expired one went"
    );
    assert_eq!(
        secrets(&rig.world, live).await.1,
        "11".repeat(32),
        "the live one stays"
    );
    let rows = rotation_rows(&rig.world, stale).await;
    assert_eq!(actions(&rows), ["AgentIdentityExpire"], "{rows:?}");
    assert!(rotation::counters().expired > before.expired);
    assert!(rotation_rows(&rig.world, live).await.is_empty());
    // a second sweep finds nothing to do for it
    assert!(!rotation::expire_server(&rig.world.db, stale).await.unwrap());
}

/// A proof is good once: the same proof again is refused, for a renewal and for an
/// acknowledgement, with the answer of any wrong proof.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_replayed_proof_is_refused_for_a_renewal_and_for_an_acknowledgement() {
    let rig = rig().await;
    let server = rig.server();
    let nonce = fresh_nonce();
    let ts = now();

    rig.client
        .mint_cert(renewal_at(server, SECRET_HEX, &nonce, ts))
        .await
        .expect("the first use");
    let pending = secrets(&rig.world, server).await.1;
    let status = rig
        .client
        .mint_cert(renewal_at(server, SECRET_HEX, &nonce, ts))
        .await
        .expect_err("the same proof again");
    assert_eq!(status_text(&status), REFUSAL);

    let ack_nonce = fresh_nonce();
    rig.client
        .acknowledge_identity_rotation(ack_at(server, &pending, &ack_nonce, ts))
        .await
        .expect("the first acknowledgement");
    let status = rig
        .client
        .acknowledge_identity_rotation(ack_at(server, &pending, &ack_nonce, ts))
        .await
        .expect_err("the same acknowledgement again");
    assert_eq!(status_text(&status), REFUSAL);
}

/// Every way of not being authorised gets the SAME answer, byte for byte, and changes nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn wrong_secret_wrong_server_cross_server_stale_and_foreign_purpose_proofs_get_one_answer() {
    let rig = rig().await;
    let server = rig.server();
    let other = rig.world.id("s_secret_pinned");
    let wrong = "ab".repeat(32);
    let stale = now() - 3600;
    let nonce = fresh_nonce();
    let ts = now();
    let hello_proof = hello_proof(SECRET_HEX, server, &Uuid::new_v4().to_string(), &nonce, ts);

    let mut cross = renewal(server, SECRET_HEX);
    cross.identity_hmac_hex = proof(
        SECRET_HEX,
        other,
        rotation::MINT_PURPOSE,
        &cross.identity_nonce_hex,
        cross.identity_timestamp,
    );
    let mut hello_as_mint = renewal_at(server, SECRET_HEX, &nonce, ts);
    hello_as_mint.identity_hmac_hex = hello_proof;
    let mut ack_as_mint = renewal_at(server, SECRET_HEX, &fresh_nonce(), ts);
    ack_as_mint.identity_hmac_hex = proof(
        SECRET_HEX,
        server,
        rotation::ACK_PURPOSE,
        &ack_as_mint.identity_nonce_hex,
        ts,
    );
    let mut garbage = renewal(server, SECRET_HEX);
    garbage.identity_hmac_hex = "not hex at all".to_string();
    let mut oversize = renewal(server, SECRET_HEX);
    oversize.identity_nonce_hex = "a".repeat(10_000);
    let mut no_proof = renewal(server, SECRET_HEX);
    no_proof.identity_hmac_hex.clear();

    let cases: Vec<(&str, grpc::MintCertRequest)> = vec![
        ("wrong secret", renewal(server, &wrong)),
        ("a proof made for another server's id (cross-server)", cross),
        ("an unknown server id", renewal(Uuid::new_v4(), SECRET_HEX)),
        (
            "a stale timestamp",
            renewal_at(server, SECRET_HEX, &fresh_nonce(), stale),
        ),
        (
            "a timestamp from the future",
            renewal_at(server, SECRET_HEX, &fresh_nonce(), now() + 3600),
        ),
        (
            "a Hello's proof (a session id, no purpose label)",
            hello_as_mint,
        ),
        (
            "an acknowledgement's proof played as a renewal",
            ack_as_mint,
        ),
        ("a proof that is not hex", garbage),
        ("a nonce of 10 000 characters", oversize),
        ("no proof", no_proof),
    ];
    let mut answers = Vec::new();
    for (label, request) in cases {
        let status = rig.client.mint_cert(request).await.expect_err(label);
        assert_eq!(status_text(&status), REFUSAL, "{label}");
        answers.push(status_text(&status));
    }
    assert!(answers.windows(2).all(|w| w[0] == w[1]));
    // none of it changed anything
    let (current, pending, _) = secrets(&rig.world, server).await;
    assert_eq!((current.as_str(), pending.as_str()), (SECRET_HEX, ""));
    assert!(rotation_rows(&rig.world, server).await.is_empty());

    // the same for acknowledgements: a proof of the OLD secret while a rotation is pending, a
    // renewal proof played as an acknowledgement, another server's secret, nothing pending
    let new = rig.renew(SECRET_HEX).await.identity_secret_hex;
    let mut mint_as_ack = ack(server, &new);
    mint_as_ack.identity_hmac_hex = proof(
        &new,
        server,
        rotation::MINT_PURPOSE,
        &mint_as_ack.identity_nonce_hex,
        mint_as_ack.identity_timestamp,
    );
    let ack_cases: Vec<(&str, grpc::AcknowledgeIdentityRotationRequest)> = vec![
        (
            "an acknowledgement proven with the OLD secret while a rotation is pending",
            ack(server, SECRET_HEX),
        ),
        (
            "an acknowledgement proven with a wrong secret",
            ack(server, &wrong),
        ),
        (
            "a renewal's proof played as an acknowledgement",
            mint_as_ack,
        ),
        ("an unknown server", ack(Uuid::new_v4(), &new)),
        (
            "a stale acknowledgement",
            ack_at(server, &new, &fresh_nonce(), stale),
        ),
    ];
    for (label, request) in ack_cases {
        let status = rig
            .client
            .acknowledge_identity_rotation(request)
            .await
            .expect_err(label);
        assert_eq!(status_text(&status), REFUSAL, "{label}");
    }
    let (current, pending, _) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), pending.as_str()),
        (SECRET_HEX, new.as_str()),
        "the refusals promoted nothing"
    );
}

/// A Hello whose session id is one of the purpose labels is refused: a captured renewal proof
/// cannot be played as a Hello.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_hello_whose_session_id_is_a_purpose_label_is_refused_even_with_a_valid_proof() {
    let rig = rig().await;
    let server = rig.server();
    for purpose in [rotation::MINT_PURPOSE, rotation::ACK_PURPOSE] {
        let mut hello = default_hello(server);
        hello.session_id = purpose.to_string();
        let mut stream = rig
            .ingress
            .open_stream(
                Some(hello_message(sign_hello(
                    hello,
                    SECRET_HEX,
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
    }
    assert!(
        rig.admitted(SECRET_HEX).await,
        "an ordinary Hello of the same secret is admitted"
    );
}

/// Renewals that race leave ONE pending secret: every caller is told the same one. Acknowledgements
/// that race promote once.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_renewals_leave_one_pending_secret_and_concurrent_acknowledgements_promote_once()
{
    let rig = rig().await;
    let server = rig.server();
    let racers: Vec<_> = (0..8)
        .map(|_| {
            let client = rig.client.clone();
            let request = renewal(server, SECRET_HEX);
            tokio::spawn(async move { client.mint_cert(request).await })
        })
        .collect();
    let mut answers = Vec::new();
    for racer in join_with_progress("a renewal racer", racers, NO_PROGRESS, PROGRESS_CAP).await {
        answers.push(racer.expect("every concurrent renewal is answered"));
    }
    let new = answers[0].identity_secret_hex.clone();
    assert!(
        answers.iter().all(|a| a.identity_secret_hex == new),
        "one pending secret for all"
    );
    let (current, pending, _) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), pending.as_str()),
        (SECRET_HEX, new.as_str())
    );
    let rows = rotation_rows(&rig.world, server).await;
    assert_eq!(
        rows.len(),
        8,
        "one AgentCertRenew row per renewal: {rows:?}"
    );
    assert_eq!(
        rows.iter()
            .filter(|(_, m)| m.contains("\"reissued\": false"))
            .count(),
        1,
        "exactly one of them issued the secret, the others re-told it"
    );

    let racers: Vec<_> = (0..4)
        .map(|_| {
            let client = rig.client.clone();
            let request = ack(server, &new);
            tokio::spawn(async move { client.acknowledge_identity_rotation(request).await })
        })
        .collect();
    for racer in join_with_progress(
        "an acknowledgement racer",
        racers,
        NO_PROGRESS,
        PROGRESS_CAP,
    )
    .await
    {
        assert!(racer.expect("answered").promoted);
    }
    let (current, pending, _) = secrets(&rig.world, server).await;
    assert_eq!((current.as_str(), pending.as_str()), (new.as_str(), ""));
    let promotions = rotation_rows(&rig.world, server)
        .await
        .iter()
        .filter(|(a, _)| a == "AgentIdentityPromote")
        .count();
    assert_eq!(promotions, 1, "promoted exactly once");
}

/// A legacy server (identity secret NULL, seen before) has nothing to prove with: a renewal is
/// refused like any wrong proof and creates no secret; its first secret comes from an admin's
/// reconnect OTP (unchanged), after which it can renew.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_legacy_server_without_a_secret_cannot_renew_and_gains_its_first_secret_only_from_a_reconnect_otp()
 {
    let rig = rig().await;
    let legacy = rig.world.id("s_total");
    assert_eq!(
        secrets(&rig.world, legacy).await.0,
        "",
        "no secret: a legacy server"
    );
    // a bare id still opens it (VEZHA-158 slice B is owner-gated): the transitional rule
    assert!(
        hello_admitted_without_proof(&rig, legacy).await,
        "the legacy admission is unchanged"
    );

    for (label, request) in [
        ("a proof keyed with a guess", renewal(legacy, SECRET_HEX)),
        ("a proof keyed with the empty secret", {
            let mut r = renewal(legacy, SECRET_HEX);
            r.identity_hmac_hex = String::new();
            r
        }),
    ] {
        let status = rig.client.mint_cert(request).await.expect_err(label);
        assert_eq!(status_text(&status), REFUSAL, "{label}");
    }
    let (current, pending, _) = secrets(&rig.world, legacy).await;
    assert_eq!(
        (current.as_str(), pending.as_str()),
        ("", ""),
        "no secret was created"
    );
    assert!(rotation_rows(&rig.world, legacy).await.is_empty());

    // the way in: an admin's reconnect OTP, then MintCert with the token (current at once)
    let otp = rig.world.http_reconnect_otp("c_main", legacy).await;
    let token = rig
        .client
        .reconnect_with_otp(reconnect_request(legacy, &otp))
        .await
        .expect("the reconnect OTP")
        .bootstrap_token;
    let first = rig
        .client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: token,
            ..Default::default()
        })
        .await
        .expect("the first secret");
    assert!(
        !first.identity_secret_pending,
        "an enrolment's secret is current at once"
    );
    let (current, pending, _) = secrets(&rig.world, legacy).await;
    assert_eq!(
        (current.as_str(), pending.as_str()),
        (first.identity_secret_hex.as_str(), "")
    );
    // and now it can renew
    let renewed = rig
        .client
        .mint_cert(renewal(legacy, &first.identity_secret_hex))
        .await
        .expect("a renewal with the first secret");
    assert!(renewed.identity_secret_pending);
}

async fn hello_admitted_without_proof(rig: &Rig, server: Uuid) -> bool {
    let mut stream = rig
        .ingress
        .open_stream(Some(hello_message(default_hello(server))), &[])
        .await
        .expect("open");
    let admitted = stream.welcome().await.admission == grpc::AdmissionStatus::Admitted as i32;
    if admitted {
        let hub = rig.world.app.state.agent_hub.clone();
        wait_online(&hub, server).await;
        drop(stream);
        wait_offline(&hub, server).await;
    }
    admitted
}

/// Backward compatibility: the request shape of every deployed agent (a bootstrap token and
/// nothing else) is answered exactly as before, and nothing of the new fields changes it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_old_request_shape_is_answered_as_before_and_an_enrolment_clears_a_pending_rotation() {
    let rig = rig().await;
    let server = rig.server();
    // an empty request, a token that was never issued, a malformed one: the old refusal
    for token in [
        "",
        "garbage",
        &format!("{server}:{}", Uuid::new_v4().simple()),
    ] {
        let status = rig
            .client
            .mint_cert(grpc::MintCertRequest {
                bootstrap_token: token.to_string(),
                ..Default::default()
            })
            .await
            .expect_err("no such token");
        assert_eq!(status_text(&status), OLD_REFUSAL, "token {token:?}");
    }
    // the bytes an old agent sends (field 1 only) decode to a request that is not a renewal
    let old_bytes = {
        use prost::Message;
        grpc::MintCertRequest {
            bootstrap_token: "tok".to_string(),
            ..Default::default()
        }
        .encode_to_vec()
    };
    assert_eq!(
        old_bytes,
        [&[0x0a, 3][..], b"tok"].concat(),
        "field 1 and nothing else on the wire"
    );

    // a pending rotation, then an admin reconnect: the enrolment mint replaces the secret AT ONCE
    // and clears the pending one (the old agent's lock-out recovery is unchanged)
    let staged = rig.renew(SECRET_HEX).await.identity_secret_hex;
    let otp = rig.world.http_reconnect_otp("c_main", server).await;
    let token = rig
        .client
        .reconnect_with_otp(reconnect_request(server, &otp))
        .await
        .expect("reconnect")
        .bootstrap_token;
    let minted = rig
        .client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: token,
            ..Default::default()
        })
        .await
        .expect("an old-shape mint");
    assert!(!minted.identity_secret_pending);
    assert!(minted.identity_pending_expires_at.is_none());
    let (current, pending, _) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), pending.as_str()),
        (minted.identity_secret_hex.as_str(), "")
    );
    assert!(
        !rig.admitted(&staged).await,
        "the pending secret of the old rotation is void"
    );
    assert!(!rig.admitted(SECRET_HEX).await);
    assert!(rig.admitted(&minted.identity_secret_hex).await);

    // a token AND proof fields: the token path wins and ignores the proof
    let otp = rig.world.http_reconnect_otp("c_main", server).await;
    let token = rig
        .client
        .reconnect_with_otp(reconnect_request(server, &otp))
        .await
        .expect("reconnect")
        .bootstrap_token;
    let mut both = renewal(server, &minted.identity_secret_hex);
    both.bootstrap_token = token;
    let answer = rig.client.mint_cert(both).await.expect("the token path");
    assert!(
        !answer.identity_secret_pending,
        "an enrolment, not a renewal"
    );
}

/// The owner gate: an owner that may not run agents gets the answer of a wrong proof, and
/// nothing is staged.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_owner_that_may_not_run_agents_cannot_renew_or_acknowledge() {
    let rig = rig().await;
    let blocked = rig.world.id("s_blocked_owner");
    rig.world
        .exec(&format!(
            "UPDATE servers SET identity_secret = decode('{SECRET_HEX}', 'hex') WHERE id = '{blocked}'"
        ))
        .await;
    let status = rig
        .client
        .mint_cert(renewal(blocked, SECRET_HEX))
        .await
        .expect_err("a blocked owner");
    assert_eq!(status_text(&status), REFUSAL);
    assert_eq!(secrets(&rig.world, blocked).await.1, "");
    // a pending secret that exists (staged while the owner was fine) cannot be acknowledged
    rig.world
        .exec(&format!(
            "UPDATE servers SET pending_identity_secret = decode('{}', 'hex'), \
                                pending_identity_expires_at = now() + interval '1 hour' \
             WHERE id = '{blocked}'",
            "33".repeat(32)
        ))
        .await;
    let status = rig
        .client
        .acknowledge_identity_rotation(ack(blocked, &"33".repeat(32)))
        .await
        .expect_err("a blocked owner");
    assert_eq!(status_text(&status), REFUSAL);
    assert_eq!(
        secrets(&rig.world, blocked).await.0,
        SECRET_HEX,
        "nothing was promoted"
    );
}

/// A peer that keeps sending bad proofs is throttled before anything is looked at, and the answer
/// is the one of every refusal (the right proof of a throttled peer is refused too).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_peer_that_keeps_sending_bad_proofs_is_throttled_with_the_same_answer() {
    let world = World::create().await;
    let guard = Arc::new(crate::grpc_modes::EnrolmentGuard::new(
        crate::grpc_modes::EnrolmentLimits {
            lock_cooldown_seconds: 60,
            peer_failure_limit: 3,
            peer_window_seconds: 600,
        },
        0,
    ));
    let enrollment = Enrollment::start_with_guard(&world.app.state, guard.clone()).await;
    let client = enrollment.client().await;
    let server = world.id("s_secret");
    for _ in 0..3 {
        let status = client
            .mint_cert(renewal(server, &"ab".repeat(32)))
            .await
            .expect_err("a bad proof");
        assert_eq!(status_text(&status), REFUSAL);
    }
    let status = client
        .mint_cert(renewal(server, SECRET_HEX))
        .await
        .expect_err("the right proof of a throttled peer");
    assert_eq!(status_text(&status), REFUSAL);
    assert_eq!(secrets(&world, server).await.1, "", "nothing was staged");
    // after the window the right proof works
    guard.advance_clock(Duration::from_secs(601));
    client
        .mint_cert(renewal(server, SECRET_HEX))
        .await
        .expect("the window passed");
}

/// No secret, proof or nonce is in a log line or an audit row of the whole exchange.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn no_secret_proof_or_nonce_reaches_a_log_line_or_an_audit_row() {
    // the process-wide capture of every warning (a capture scoped to the thread loses events when
    // other tests reach the same call site at the same time: VEZHA-165's flake analysis). The
    // refusals and the expiry are logged at warn / info with the server id and fixed words only; the
    // capture sees the warnings, and the needles are random per test, so the whole buffer is read.
    let warnings = crate::enrolment_otp_tests::capture_warnings();

    let rig = rig().await;
    let server = rig.server();

    let mut needles: Vec<String> = vec![SECRET_HEX.to_string()];
    // a renewal, a refused one, a replay, an acknowledgement, a promotion by Hello, an expiry
    let nonce = fresh_nonce();
    let ts = now();
    let first = renewal_at(server, SECRET_HEX, &nonce, ts);
    needles.extend([first.identity_hmac_hex.clone(), nonce.clone()]);
    let pending = rig
        .client
        .mint_cert(first.clone())
        .await
        .expect("a renewal")
        .identity_secret_hex;
    needles.push(pending.clone());
    let wrong = renewal(server, &"ab".repeat(32));
    needles.extend([
        "ab".repeat(32),
        wrong.identity_hmac_hex.clone(),
        wrong.identity_nonce_hex.clone(),
    ]);
    let _ = rig.client.mint_cert(wrong).await.expect_err("wrong");
    let _ = rig.client.mint_cert(first).await.expect_err("replay");
    let ack_request = ack(server, &pending);
    needles.extend([
        ack_request.identity_hmac_hex.clone(),
        ack_request.identity_nonce_hex.clone(),
    ]);
    rig.client
        .acknowledge_identity_rotation(ack_request)
        .await
        .expect("ack");
    let again = rig.renew(&pending).await.identity_secret_hex;
    needles.push(again.clone());
    assert!(rig.admitted(&again).await, "promoted by the Hello");
    let third = rig.renew(&again).await.identity_secret_hex;
    needles.push(third);
    expire_pending(&rig.world, server).await;
    let _ = rotation::sweep_expired(&rig.world.db, 200).await;

    let log = warnings.text();
    let mine = log
        .lines()
        .filter(|line| line.contains(&server.to_string()))
        .count();
    assert!(
        mine >= 2,
        "the two refusals (a wrong proof, a replay) log a warning that names the server: {log}"
    );
    let rows = rotation_rows(&rig.world, server).await;
    let audit: String = rows.iter().map(|(a, m)| format!("{a} {m}\n")).collect();
    for needle in &needles {
        assert!(
            !log.contains(needle.as_str()),
            "a secret, proof or nonce is in a log line"
        );
        assert!(
            !audit.contains(needle.as_str()),
            "a secret, proof or nonce is in an audit row"
        );
    }
}

// ---------------------------------------------------------------------------
// the matrix and the headline test (called from `grpc_ingress_tests.rs`)
// ---------------------------------------------------------------------------

/// What a server row holds, with the secrets named by the test (never printed).
async fn describe(world: &World, server: Uuid, names: &[(&str, &str)]) -> String {
    let (current, pending, live) = secrets(world, server).await;
    let name = |hex: &str| -> String {
        if hex.is_empty() {
            return "none".to_string();
        }
        names
            .iter()
            .find(|(h, _)| *h == hex)
            .map_or("other".to_string(), |(_, n)| (*n).to_string())
    };
    let expiry = match (pending.is_empty(), live) {
        (true, _) => "",
        (false, true) => " (live)",
        (false, false) => " (expired)",
    };
    format!(
        "current {}, pending {}{expiry}",
        name(&current),
        name(&pending)
    )
}

pub(super) async fn renewal_matrix() {
    let rig = rig().await;
    let world = &rig.world;
    let server = rig.server();
    let legacy = world.id("s_total");
    let wrong = "ab".repeat(32);
    let mut rows: Vec<String> = Vec::new();
    let mut names: Vec<(String, &str)> = vec![(SECRET_HEX.to_string(), "S1")];

    macro_rules! row {
        ($label:expr, $target:expr, $call:expr) => {{
            let label: &str = $label;
            let before = describe(
                world,
                $target,
                &names
                    .iter()
                    .map(|(h, n)| (h.as_str(), *n))
                    .collect::<Vec<_>>(),
            )
            .await;
            let outcome = $call;
            let after = describe(
                world,
                $target,
                &names
                    .iter()
                    .map(|(h, n)| (h.as_str(), *n))
                    .collect::<Vec<_>>(),
            )
            .await;
            rows.push(format!(
                "{label}\n  -> {outcome}\n  db: {before}  =>  {after}"
            ));
        }};
    }
    fn mint_outcome(r: &Result<grpc::MintCertResponse, tonic::Status>) -> String {
        match r {
            Ok(m) => format!(
                "OK cert+key+ca, validity {}s, identity secret {} hex chars, pending={}, pending expiry in {} h",
                m.not_after.as_ref().unwrap().seconds - m.not_before.as_ref().unwrap().seconds,
                m.identity_secret_hex.len(),
                m.identity_secret_pending,
                (m.identity_pending_expires_at
                    .as_ref()
                    .map_or(0, |t| t.seconds)
                    - datetime::unix_now()
                    + 1800)
                    / 3600,
            ),
            Err(status) => status_text(status),
        }
    }
    fn ack_outcome(r: &Result<grpc::AcknowledgeIdentityRotationResponse, tonic::Status>) -> String {
        match r {
            Ok(a) => format!("OK promoted={}", a.promoted),
            Err(status) => status_text(status),
        }
    }

    // --- renewals -----------------------------------------------------------------------
    let first_nonce = fresh_nonce();
    let first_ts = now();
    let r = rig
        .client
        .mint_cert(renewal_at(server, SECRET_HEX, &first_nonce, first_ts))
        .await;
    let s2 = r.as_ref().expect("a renewal").identity_secret_hex.clone();
    names.push((s2.clone(), "S2"));
    rows.push(format!(
        "renewal: no token, a proof of the current secret S1\n  -> {}\n  db: current S1, pending none  =>  {}",
        mint_outcome(&r),
        describe(world, server, &names.iter().map(|(h, n)| (h.as_str(), *n)).collect::<Vec<_>>()).await
    ));
    row!(
        "the same renewal again with a new proof (the first answer was lost): the same pending secret",
        server,
        {
            let r = rig.client.mint_cert(renewal(server, SECRET_HEX)).await;
            assert_eq!(r.as_ref().unwrap().identity_secret_hex, s2);
            mint_outcome(&r)
        }
    );
    row!("the very same proof again (replay)", server, {
        status_text(
            &rig.client
                .mint_cert(renewal_at(server, SECRET_HEX, &first_nonce, first_ts))
                .await
                .expect_err("replay"),
        )
    });
    row!("a proof keyed with a wrong secret", server, {
        status_text(
            &rig.client
                .mint_cert(renewal(server, &wrong))
                .await
                .expect_err("wrong"),
        )
    });
    row!(
        "a proof made for ANOTHER server's id (cross-server)",
        server,
        {
            let other = world.id("s_secret_pinned");
            let mut request = renewal(server, SECRET_HEX);
            request.identity_hmac_hex = proof(
                SECRET_HEX,
                other,
                rotation::MINT_PURPOSE,
                &request.identity_nonce_hex,
                request.identity_timestamp,
            );
            status_text(
                &rig.client
                    .mint_cert(request)
                    .await
                    .expect_err("cross-server"),
            )
        }
    );
    row!("an unknown server id", server, {
        status_text(
            &rig.client
                .mint_cert(renewal(Uuid::new_v4(), SECRET_HEX))
                .await
                .expect_err("unknown"),
        )
    });
    row!("a stale proof (one hour old)", server, {
        status_text(
            &rig.client
                .mint_cert(renewal_at(server, SECRET_HEX, &fresh_nonce(), now() - 3600))
                .await
                .expect_err("stale"),
        )
    });
    row!("no proof at all (a server id only)", server, {
        let request = grpc::MintCertRequest {
            server_id: server.to_string(),
            ..Default::default()
        };
        status_text(&rig.client.mint_cert(request).await.expect_err("no proof"))
    });
    row!(
        "a Hello's proof (a session id instead of the purpose label)",
        server,
        {
            let mut request = renewal(server, SECRET_HEX);
            request.identity_hmac_hex = proof(
                SECRET_HEX,
                server,
                &Uuid::new_v4().to_string(),
                &request.identity_nonce_hex,
                request.identity_timestamp,
            );
            status_text(
                &rig.client
                    .mint_cert(request)
                    .await
                    .expect_err("hello proof"),
            )
        }
    );
    row!("a server id that is not a UUID", server, {
        let request = grpc::MintCertRequest {
            server_id: "nope".to_string(),
            identity_hmac_hex: "00".to_string(),
            identity_nonce_hex: "00".to_string(),
            identity_timestamp: now(),
            ..Default::default()
        };
        status_text(&rig.client.mint_cert(request).await.expect_err("not a uuid"))
    });
    row!(
        "a legacy server (no identity secret, seen before): nothing to prove with",
        legacy,
        {
            status_text(
                &rig.client
                    .mint_cert(renewal(legacy, SECRET_HEX))
                    .await
                    .expect_err("legacy"),
            )
        }
    );

    // --- acknowledgements ---------------------------------------------------------------
    row!(
        "acknowledgement proven with the OLD secret S1 while S2 is pending",
        server,
        {
            ack_outcome(
                &rig.client
                    .acknowledge_identity_rotation(ack(server, SECRET_HEX))
                    .await,
            )
        }
    );
    row!("acknowledgement proven with a wrong secret", server, {
        ack_outcome(
            &rig.client
                .acknowledge_identity_rotation(ack(server, &wrong))
                .await,
        )
    });
    row!(
        "acknowledgement proven with the NEW secret S2: promoted, S1 retired",
        server,
        {
            ack_outcome(
                &rig.client
                    .acknowledge_identity_rotation(ack(server, &s2))
                    .await,
            )
        }
    );
    row!(
        "the same acknowledgement retried (its answer was lost): idempotent",
        server,
        {
            ack_outcome(
                &rig.client
                    .acknowledge_identity_rotation(ack(server, &s2))
                    .await,
            )
        }
    );
    row!("renewal proven with the retired secret S1", server, {
        status_text(
            &rig.client
                .mint_cert(renewal(server, SECRET_HEX))
                .await
                .expect_err("retired"),
        )
    });
    row!(
        "acknowledgement proven with the retired secret S1",
        server,
        {
            ack_outcome(
                &rig.client
                    .acknowledge_identity_rotation(ack(server, SECRET_HEX))
                    .await,
            )
        }
    );

    // --- expiry -------------------------------------------------------------------------
    let r = rig.client.mint_cert(renewal(server, &s2)).await;
    let s3 = r
        .as_ref()
        .expect("a renewal with S2")
        .identity_secret_hex
        .clone();
    names.push((s3.clone(), "S3"));
    rows.push(format!(
        "renewal proven with S2 (now current)\n  -> {}\n  db: current S2, pending none  =>  {}",
        mint_outcome(&r),
        describe(
            world,
            server,
            &names
                .iter()
                .map(|(h, n)| (h.as_str(), *n))
                .collect::<Vec<_>>()
        )
        .await
    ));
    expire_pending(world, server).await;
    row!(
        "acknowledgement of S3 after its 24 h passed (aged in the database)",
        server,
        {
            ack_outcome(
                &rig.client
                    .acknowledge_identity_rotation(ack(server, &s3))
                    .await,
            )
        }
    );
    row!(
        "renewal proven with S2 after S3 expired: S3 is cleared, a new pending secret is issued",
        server,
        {
            let r = rig.client.mint_cert(renewal(server, &s2)).await;
            let s4 = r.as_ref().unwrap().identity_secret_hex.clone();
            assert_ne!(s4, s3);
            names.push((s4, "S4"));
            mint_outcome(&r)
        }
    );
    rows.push(format!(
        "audit rows of the server, oldest first: {}",
        rotation_rows(world, server)
            .await
            .iter()
            .map(|(a, _)| a.clone())
            .collect::<Vec<_>>()
            .join(", ")
    ));

    let text = format!(
        "gRPC Enrollment/MintCert (renewal by proof) and Enrollment/AcknowledgeIdentityRotation on the real\n\
         server (loopback). Database: the ingress world; the server is `s_secret` (identity secret S1).\n\
         A renewal is a MintCert with no bootstrap token and a proof of the CURRENT identity secret (the\n\
         Hello's proof, the purpose label `mint_cert_v1` in the session slot); the new secret is PENDING\n\
         until acknowledged (`mint_ack_v1`, proven with the new secret) or first used in a Hello.\n\
         `db:` is the server row before => after; secrets are named S1.. by the test, never printed.\n\n{}",
        rows.join("\n\n")
    );
    record("enrollment_mint_renewal_matrix", &world.norm().text(&text));
}

pub(super) async fn acknowledged_rotation_retires_the_old_secret() {
    let rig = rig().await;
    let server = rig.server();
    let new = rig.renew(SECRET_HEX).await.identity_secret_hex;
    // before the acknowledgement both secrets authenticate (and the Hello with the new one would
    // promote it, so only the old one is tried here)
    assert!(rig.admitted(SECRET_HEX).await);
    let promoted = rig
        .client
        .acknowledge_identity_rotation(ack(server, &new))
        .await
        .expect("acknowledge");
    assert!(promoted.promoted);
    let before = rotation::counters();
    assert!(
        !rig.admitted(SECRET_HEX).await,
        "the old secret fails after the promotion"
    );
    assert!(rig.admitted(&new).await, "the new secret authenticates");
    assert!(rotation::counters().promoted_by_ack >= before.promoted_by_ack);
    let rows = rotation_rows(&rig.world, server).await;
    assert_eq!(
        actions(&rows),
        ["AgentCertRenew", "AgentIdentityPromote"],
        "{rows:?}"
    );
    assert!(rows[1].1.contains("\"via\": \"ack\""), "{}", rows[1].1);
}
