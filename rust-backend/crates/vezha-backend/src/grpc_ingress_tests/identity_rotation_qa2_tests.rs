//! VEZHA-178 / VEZHA-181, INDEPENDENT QA ROUND 2 (branch run5-identity-qa2): tests added after the
//! mutation run against the INTEGRATED tree (rust-backend/TESTING.md `## VEZHA-178 / VEZHA-181 QA
//! round 2 (independent)`) and the exploratory runs. Each test names the mutant(s) it kills (the
//! names of `mutate_backend2.py`) or the finding it pins. Nothing here changes production code, no
//! test asserts equality or a delta on a process-global counter (only lower bounds, on a number of
//! operations far above what the other tests of the process do at the same time), and the two
//! timing measurements assert nothing about time (they print; the sample count is `QA2_SAMPLES`,
//! 200 by default, 10 000 for the report).

use super::identity_rotation_tests::{
    REFUSAL, ack, ack_at, expire_pending, fresh_nonce, hello_proof, now, proof, renewal,
    renewal_at, rig, rotation_rows, secrets,
};
use super::*;

use crate::grpc_modes::identity_rotation as rotation;

const STAGED_BY_SQL: &str = "33";

fn samples() -> usize {
    std::env::var("QA2_SAMPLES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200)
}

/// A rig whose enrolment guard never throttles (the matrices make dozens of refused calls from one
/// peer).
async fn lenient_rig() -> super::identity_rotation_tests::Rig {
    let world = World::create().await;
    let guard = Arc::new(crate::grpc_modes::EnrolmentGuard::new(
        crate::grpc_modes::EnrolmentLimits {
            lock_cooldown_seconds: 60,
            peer_failure_limit: 1_000_000,
            peer_window_seconds: 600,
        },
        0,
    ));
    let enrollment = Enrollment::start_with_guard(&world.app.state, guard).await;
    let client = enrollment.client().await;
    let ingress = Ingress::start(&world.app.state).await;
    super::identity_rotation_tests::Rig {
        world,
        _enrollment: enrollment,
        client,
        ingress,
    }
}

async fn set_pending(world: &World, server: Uuid, secret_hex: &str, interval: &str) {
    world
        .exec(&format!(
            "UPDATE servers SET pending_identity_secret = decode('{secret_hex}', 'hex'), \
                                pending_identity_expires_at = now() + interval '{interval}' \
             WHERE id = '{server}'"
        ))
        .await;
}

async fn expiry_in_seconds(world: &World, server: Uuid) -> f64 {
    world
        .db
        .query_one(
            "SELECT COALESCE(extract(epoch FROM pending_identity_expires_at - now()), -1)::float8 \
             FROM servers WHERE id = $1",
            &[&server],
        )
        .await
        .expect("read the expiry")
        .get(0)
}

// ---------------------------------------------------------------------------------------------
// survivors of the mutation run, each killed here
// ---------------------------------------------------------------------------------------------

/// Kills st_keep_expired (the stage keeps an expired pending secret): the pending secret expires
/// BETWEEN the lazy expiry at the start of a renewal and its stage statement (the `race_hook`
/// point), so only the stage statement's own `expires > now()` stops it from answering the
/// expired secret again.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_pending_secret_that_expires_during_a_renewal_is_replaced_and_never_reissued() {
    let rig = rig().await;
    let server = rig.server();
    let first = rig.renew(SECRET_HEX).await.identity_secret_hex;
    let gate = rotation::race_hook::arm(server, rotation::race_hook::BEFORE_STAGE);
    let call = rig.client.mint_cert(renewal(server, SECRET_HEX));
    let driver = async {
        gate.reached.notified().await;
        expire_pending(&rig.world, server).await;
        gate.release.notify_one();
    };
    let (answer, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(call, driver)
    })
    .await
    .expect("the call and its driver finish");
    let answer = answer.expect("a renewal");
    assert_ne!(
        answer.identity_secret_hex, first,
        "the secret that expired during the call must not be handed out again"
    );
    let (current, pending, live) = secrets(&rig.world, server).await;
    assert_eq!(current, SECRET_HEX);
    assert_eq!(pending, answer.identity_secret_hex);
    assert!(live, "the new pending secret is live");
}

/// Kills st_ttl_extend and tt1: a pending secret lives 24 hours from its FIRST issue (a retry of a
/// lost answer does not renew its life: otherwise a renewal every 23 hours keeps one pending
/// secret alive for ever), and the first issue is 24 hours, not 25.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_pending_secret_lives_24_hours_from_its_first_issue_and_a_retry_does_not_extend_it() {
    let rig = rig().await;
    let server = rig.server();
    let first = rig.renew(SECRET_HEX).await;
    let left = expiry_in_seconds(&rig.world, server).await;
    assert!(
        (86_400.0 - 15.0..=86_400.0).contains(&left),
        "a new pending secret lives 24 h, not {left} s"
    );
    let answered = first
        .identity_pending_expires_at
        .expect("the answer says when the pending secret expires")
        .seconds;
    assert!(
        (answered - (now() + 86_400)).abs() <= 15,
        "the answer carries the stored expiry"
    );
    // ten minutes left; the retry must keep them
    set_pending(&rig.world, server, &first.identity_secret_hex, "10 minutes").await;
    let retry = rig.renew(SECRET_HEX).await;
    assert_eq!(retry.identity_secret_hex, first.identity_secret_hex);
    let left = expiry_in_seconds(&rig.world, server).await;
    assert!(
        left <= 600.0 && left > 500.0,
        "a retry keeps the expiry ({left} s left)"
    );
    let answered = retry.identity_pending_expires_at.unwrap().seconds;
    assert!((answered - (now() + 600)).abs() <= 15, "{answered}");
}

/// Kills th2 (the acknowledgement does not ask the per-peer throttle): the same shape as the
/// renewal's throttle test. The right proof of a throttled peer is refused with the one answer and
/// promotes nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_acknowledgement_from_a_throttled_peer_is_refused_without_being_looked_at() {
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
    let staged = STAGED_BY_SQL.repeat(32);
    set_pending(&world, server, &staged, "1 hour").await;
    for _ in 0..3 {
        let status = client
            .acknowledge_identity_rotation(ack(server, &"ab".repeat(32)))
            .await
            .expect_err("a bad proof");
        assert_eq!(status_text(&status), REFUSAL);
    }
    let status = client
        .acknowledge_identity_rotation(ack(server, &staged))
        .await
        .expect_err("the right proof of a throttled peer");
    assert_eq!(status_text(&status), REFUSAL);
    let (current, pending, _) = secrets(&world, server).await;
    assert_eq!(
        (current.as_str(), pending.as_str()),
        (SECRET_HEX, staged.as_str()),
        "nothing was promoted"
    );
    guard.advance_clock(Duration::from_secs(601));
    let done = client
        .acknowledge_identity_rotation(ack(server, &staged))
        .await
        .expect("the window passed");
    assert!(done.promoted);
}

/// Kills lg1 (a legacy NULL-secret server is checked against an EMPTY key): a proof made with the
/// empty key, the one key a careless `unwrap_or_default()` would use, gets the one answer from both
/// calls, and the server gains nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_proof_made_with_an_empty_key_opens_nothing_on_any_kind_of_server() {
    let rig = lenient_rig().await;
    for name in ["s_total", "s_secret", "s_secret_pinned"] {
        let server = rig.world.id(name);
        let (nonce, ts) = (fresh_nonce(), now());
        let mint = grpc::MintCertRequest {
            bootstrap_token: String::new(),
            server_id: server.to_string(),
            identity_hmac_hex: proof("", server, rotation::MINT_PURPOSE, &nonce, ts),
            identity_nonce_hex: nonce.clone(),
            identity_timestamp: ts,
        };
        let status = rig.client.mint_cert(mint).await.expect_err(name);
        assert_eq!(status_text(&status), REFUSAL, "mint {name}");
        let (nonce, ts) = (fresh_nonce(), now());
        let acknowledge = grpc::AcknowledgeIdentityRotationRequest {
            server_id: server.to_string(),
            identity_hmac_hex: proof("", server, rotation::ACK_PURPOSE, &nonce, ts),
            identity_nonce_hex: nonce,
            identity_timestamp: ts,
        };
        let status = rig
            .client
            .acknowledge_identity_rotation(acknowledge)
            .await
            .expect_err(name);
        assert_eq!(status_text(&status), REFUSAL, "ack {name}");
        let (_, pending, _) = secrets(&rig.world, server).await;
        assert_eq!(pending, "", "{name} staged nothing");
    }
    let (legacy_current, _, _) = secrets(&rig.world, rig.world.id("s_total")).await;
    assert_eq!(legacy_current, "", "the legacy server gained no secret");
}

/// Kills ak2 (the retried acknowledgement of a rotation that already happened is refused): the
/// answer of a lost acknowledgement is `promoted: true` again, with no second audit row, and an
/// acknowledgement proven with the RETIRED secret is refused.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_retried_acknowledgement_after_the_promotion_is_answered_again_and_the_old_secret_is_refused()
 {
    let rig = lenient_rig().await;
    let server = rig.world.id("s_secret");
    let new = rig
        .client
        .mint_cert(renewal(server, SECRET_HEX))
        .await
        .expect("a renewal")
        .identity_secret_hex;
    assert!(
        rig.client
            .acknowledge_identity_rotation(ack(server, &new))
            .await
            .expect("the acknowledgement")
            .promoted
    );
    let again = rig
        .client
        .acknowledge_identity_rotation(ack(server, &new))
        .await
        .expect("the retried acknowledgement of a promotion whose answer was lost");
    assert!(again.promoted);
    let rows = rotation_rows(&rig.world, server).await;
    let promotions = rows
        .iter()
        .filter(|(action, _)| action == "AgentIdentityPromote")
        .count();
    assert_eq!(promotions, 1, "promoted once: {rows:?}");
    let status = rig
        .client
        .acknowledge_identity_rotation(ack(server, SECRET_HEX))
        .await
        .expect_err("the retired secret proves nothing");
    assert_eq!(status_text(&status), REFUSAL);
}

/// Kills cn1 (staged and reissued swapped) and cn4 (the lazy expiry is not counted). Only lower
/// bounds on the deltas, over 24 operations of each kind: the other tests of the process move the
/// same counters by a handful at the same moment, never by 24 of one kind inside this test's
/// second.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_staged_reissued_and_expired_counters_count_what_they_are_named_for() {
    const N: u64 = 24;
    let rig = lenient_rig().await;
    let server = rig.world.id("s_secret");
    let before = rotation::counters();
    // N stagings, each after the previous pending secret expired (the lazy expiry counts too)
    for _ in 0..N {
        rig.client
            .mint_cert(renewal(server, SECRET_HEX))
            .await
            .expect("a renewal");
        expire_pending(&rig.world, server).await;
    }
    let mid = rotation::counters();
    assert!(
        mid.staged >= before.staged + N,
        "staged moved by {}",
        mid.staged - before.staged
    );
    assert!(
        mid.expired >= before.expired + (N - 1),
        "expired moved by {}",
        mid.expired - before.expired
    );
    // N reissues of one live pending secret
    rig.client
        .mint_cert(renewal(server, SECRET_HEX))
        .await
        .expect("a renewal");
    let start = rotation::counters();
    for _ in 0..N {
        rig.client
            .mint_cert(renewal(server, SECRET_HEX))
            .await
            .expect("a retry");
    }
    let end = rotation::counters();
    assert!(
        end.reissued >= start.reissued + N,
        "reissued moved by {}",
        end.reissued - start.reissued
    );
}

/// Kills sw_clusterlock: a server whose cluster row is locked by a deletion in progress is
/// SKIPPED by the sweep (it does not wait behind the lock: the audit insert's foreign-key check
/// would), and is cleared by the next sweep once the lock is gone.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_sweep_skips_a_server_whose_cluster_is_being_deleted_and_never_waits_for_it() {
    let rig = lenient_rig().await;
    let server = rig.world.id("s_secret");
    set_pending(&rig.world, server, &STAGED_BY_SQL.repeat(32), "1 hour").await;
    expire_pending(&rig.world, server).await;
    // a second connection plays the deletion of the cluster: it holds the row lock
    let url = std::env::var("VEZHA_TEST_DATABASE_URL").expect("the test database");
    let row = rig
        .world
        .db
        .query_one(
            "SELECT cluster_id, current_database()::text FROM servers WHERE id = $1",
            &[&server],
        )
        .await
        .expect("the cluster of the server");
    let cluster: Uuid = row.get(0);
    let database: String = row.get(1);
    let (base, _) = url.rsplit_once('/').expect("a database URL");
    let (client, connection) =
        tokio_postgres::connect(&format!("{base}/{database}"), tokio_postgres::NoTls)
            .await
            .expect("a second connection");
    tokio::spawn(connection);
    client.batch_execute("BEGIN").await.expect("begin");
    client
        .execute(
            "SELECT id FROM clusters WHERE id = $1 FOR UPDATE",
            &[&cluster],
        )
        .await
        .expect("lock the cluster row");
    let swept = tokio::time::timeout(
        Duration::from_secs(8),
        rotation::sweep_expired(&rig.world.db, 200),
    )
    .await
    .expect("the sweep must not wait for the cluster's lock")
    .expect("the sweep");
    assert_eq!(swept, 0, "the locked cluster's server is skipped");
    assert_eq!(
        secrets(&rig.world, server).await.1,
        STAGED_BY_SQL.repeat(32)
    );
    client.batch_execute("ROLLBACK").await.expect("rollback");
    let swept = rotation::sweep_expired(&rig.world.db, 200)
        .await
        .expect("the next sweep");
    assert!(swept >= 1, "cleared once the lock is gone");
    assert_eq!(secrets(&rig.world, server).await.1, "");
}

// ---------------------------------------------------------------------------------------------
// exploratory: enumeration and takeover with nothing but a server id
// ---------------------------------------------------------------------------------------------

/// The answer of a refusal as one string. The HTTP `date` header is left out: it is the transport's
/// wall clock to the second (not part of the status), so two refusals that straddle a second
/// boundary would differ for no reason of the server's logic (a flake found by the final
/// integration's 12 runs beside 24 busy loops); every other metadata entry is compared.
fn answer_of(status: &tonic::Status) -> String {
    let mut metadata: Vec<String> = status
        .metadata()
        .iter()
        .filter(|entry| {
            !matches!(entry, tonic::metadata::KeyAndValueRef::Ascii(k, _) if k.as_str() == "date")
        })
        .map(|entry| match entry {
            tonic::metadata::KeyAndValueRef::Ascii(k, v) => {
                format!("{}={}", k.as_str(), v.to_str().unwrap_or("?"))
            }
            tonic::metadata::KeyAndValueRef::Binary(k, _) => format!("{}=<bin>", k.as_str()),
        })
        .collect();
    metadata.sort();
    format!(
        "{:?} | {} | {:?} | {}",
        status.code(),
        status.message(),
        status.details(),
        metadata.join(",")
    )
}

/// Every way an outsider (a server id, nothing else) can be refused by `MintCert` and
/// `AcknowledgeIdentityRotation` gives byte-identical answers: status code, message, details and
/// every metadata entry, over the ids of every kind of server (unknown, nil, legacy, with a secret,
/// with a LIVE pending secret, an owner that may not run agents) and the proofs an outsider or a
/// stale insider can make (none, garbage, wrong key, the retired secret, the pending secret on a
/// renewal, the current secret on an acknowledgement while a rotation is pending, a Hello's proof).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_refusal_for_a_caller_that_knows_only_a_server_id_is_one_answer_down_to_the_metadata()
{
    let rig = lenient_rig().await;
    let pending_server = rig.world.id("s_secret");
    let staged = STAGED_BY_SQL.repeat(32);
    set_pending(&rig.world, pending_server, &staged, "1 hour").await;
    let retired = "11".repeat(32);
    let kinds: Vec<(&str, Uuid)> = vec![
        ("unknown", Uuid::new_v4()),
        ("nil", Uuid::nil()),
        ("legacy", rig.world.id("s_total")),
        ("with a live pending secret", pending_server),
        ("owner blocked", rig.world.id("s_blocked_owner")),
        ("owner deleted", rig.world.id("s_deleted_owner")),
    ];
    let mut seen: Vec<(String, String)> = Vec::new();
    for (label, id) in &kinds {
        let at = now();
        let n = fresh_nonce();
        let mints: Vec<(&str, grpc::MintCertRequest)> = vec![
            (
                "bare",
                grpc::MintCertRequest {
                    server_id: id.to_string(),
                    ..Default::default()
                },
            ),
            ("retired key", renewal(id, &retired)),
            ("pending key as current", renewal(id, &staged)),
            (
                "a Hello's proof",
                grpc::MintCertRequest {
                    bootstrap_token: String::new(),
                    server_id: id.to_string(),
                    identity_hmac_hex: hello_proof(SECRET_HEX, id, rotation::MINT_PURPOSE, &n, at),
                    identity_nonce_hex: n.clone(),
                    identity_timestamp: at,
                },
            ),
            (
                "stale timestamp",
                renewal_at(id, SECRET_HEX, &fresh_nonce(), at - 100_000),
            ),
        ];
        for (shape, request) in mints {
            let status = rig.client.mint_cert(request).await.expect_err(label);
            seen.push((format!("mint {label} / {shape}"), answer_of(&status)));
        }
        let acks: Vec<(&str, grpc::AcknowledgeIdentityRotationRequest)> = vec![
            ("retired key", ack(id, &retired)),
            (
                "current key while a rotation is pending",
                ack(id, SECRET_HEX),
            ),
            ("stale", ack_at(id, &staged, &fresh_nonce(), at + 100_000)),
        ];
        for (shape, request) in acks {
            let status = rig
                .client
                .acknowledge_identity_rotation(request)
                .await
                .expect_err(label);
            seen.push((format!("ack {label} / {shape}"), answer_of(&status)));
        }
    }
    let first = seen[0].1.clone();
    assert!(
        first.starts_with("Unauthenticated | [0x000C001A]"),
        "{first}"
    );
    for (what, answer) in &seen {
        assert_eq!(answer, &first, "{what}");
    }
    // nothing was staged or promoted by any of it
    let (current, pending, _) = secrets(&rig.world, pending_server).await;
    assert_eq!(
        (current.as_str(), pending.as_str()),
        (SECRET_HEX, staged.as_str())
    );
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    sorted[((sorted.len() - 1) as f64 * p) as usize]
}

/// `P(a < b)` for a random pair (the area under the ROC curve of telling the groups apart by time:
/// 0.5 means indistinguishable).
fn auc(a: &[f64], b: &[f64]) -> f64 {
    let mut b_sorted = b.to_vec();
    b_sorted.sort_by(|x, y| x.partial_cmp(y).unwrap());
    let mut wins = 0.0;
    for x in a {
        let below = b_sorted.partition_point(|y| y < x) as f64;
        let upto = b_sorted.partition_point(|y| y <= x) as f64;
        wins += (b_sorted.len() as f64 - upto) + 0.5 * (upto - below);
    }
    wins / (a.len() as f64 * b_sorted.len() as f64)
}

fn describe(label: &str, micros: &mut [f64]) -> String {
    micros.sort_by(|x, y| x.partial_cmp(y).unwrap());
    let mean = micros.iter().sum::<f64>() / micros.len() as f64;
    format!(
        "{label}: n={} mean={mean:.1}us p10={:.1} median={:.1} p90={:.1}",
        micros.len(),
        percentile(micros, 0.1),
        percentile(micros, 0.5),
        percentile(micros, 0.9)
    )
}

/// MEASUREMENT (prints; the sample count is `QA2_SAMPLES`): the time of the refusal of a renewal
/// for an unknown id, a legacy id and an id with a secret and a wrong proof, over the real gRPC
/// path, interleaved. The deterministic part is asserted: the same work is done (one MAC) and the
/// answers are identical.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn measurement_the_refusal_of_a_renewal_takes_the_same_time_for_every_kind_of_id() {
    let rig = lenient_rig().await;
    let ids = [
        ("unknown", Uuid::new_v4()),
        ("legacy", rig.world.id("s_total")),
        ("with a secret", rig.world.id("s_secret")),
    ];
    let n = samples();
    let mut times: Vec<Vec<f64>> = vec![Vec::with_capacity(n); ids.len()];
    for round in 0..(n + 20) {
        for (i, (_, id)) in ids.iter().enumerate() {
            let request = renewal(id, &"ee".repeat(32));
            let started = std::time::Instant::now();
            let status = rig.client.mint_cert(request).await.expect_err("refused");
            let took = started.elapsed().as_secs_f64() * 1e6;
            assert_eq!(status_text(&status), REFUSAL);
            if round >= 20 {
                times[i].push(took);
            }
        }
    }
    let mut report = String::new();
    for (i, (label, _)) in ids.iter().enumerate() {
        report.push_str(&describe(label, &mut times[i].clone()));
        report.push('\n');
    }
    report.push_str(&format!(
        "AUC unknown<legacy={:.3} unknown<secret={:.3} legacy<secret={:.3}",
        auc(&times[0], &times[1]),
        auc(&times[0], &times[2]),
        auc(&times[1], &times[2])
    ));
    println!(
        "QA2 TIMING renewal refusal ({} samples per kind)\n{report}",
        n
    );
}

/// FINDING (pinned, low): the Hello of a server with a LIVE pending secret that does not prove the
/// current secret is checked a second time against the pending one, so a refused Hello does TWO MAC
/// computations on such a server and ONE on every other (unknown, legacy, no pending). The work
/// tells an outsider that a rotation is in flight (a renewal happened within 24 h). The test pins
/// the work (the deterministic cause) and measures the time (prints). If the integrator makes the
/// second check constant-work (a dummy key when nothing is pending) this test flips to `macs == 1`.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn pinned_leak_a_refused_hello_does_one_more_mac_on_a_server_with_a_live_pending_secret() {
    let world = World::create().await;
    let with_pending = world.id("s_secret");
    let without = world.id("s_secret_pinned");
    set_pending(&world, with_pending, &STAGED_BY_SQL.repeat(32), "1 hour").await;
    let wrong = |id: Uuid| {
        let mut hello = default_hello(id);
        hello.session_id = Uuid::new_v4().to_string();
        sign_hello(hello, &"ee".repeat(32), &fresh_nonce(), now())
    };
    let work_of = |hello: grpc::Hello| {
        let db = &world.db;
        async move {
            crate::grpc_modes::proof_work::take();
            let verdict = crate::grpc_modes::verify_hello_identity(
                db,
                hello.server_id.parse().unwrap(),
                &hello,
                crate::grpc_modes::LegacyHelloPolicy::Admit,
            )
            .await
            .expect("the check");
            assert!(matches!(
                verdict,
                crate::grpc_modes::HelloIdentity::Refused(_)
            ));
            crate::grpc_modes::proof_work::take().macs
        }
    };
    let on_pending = work_of(wrong(with_pending)).await;
    let on_plain = work_of(wrong(without)).await;
    let on_unknown = work_of(wrong(Uuid::new_v4())).await;
    assert_eq!(
        on_plain, on_unknown,
        "no pending: the work of an unknown id"
    );
    assert_eq!(
        (on_pending, on_plain),
        (2, 1),
        "the pending check is a second computation (a finding, see TESTING.md)"
    );
    // the time, interleaved
    let n = samples();
    let (mut a, mut b) = (Vec::with_capacity(n), Vec::with_capacity(n));
    for round in 0..(n + 50) {
        for (which, id) in [(0, with_pending), (1, without)] {
            let hello = wrong(id);
            let started = std::time::Instant::now();
            let _ = crate::grpc_modes::verify_hello_identity(
                &world.db,
                id,
                &hello,
                crate::grpc_modes::LegacyHelloPolicy::Admit,
            )
            .await
            .expect("the check");
            let took = started.elapsed().as_secs_f64() * 1e6;
            if round >= 50 {
                if which == 0 {
                    a.push(took)
                } else {
                    b.push(took)
                }
            }
        }
    }
    let line_a = describe("live pending", &mut a.clone());
    let line_b = describe("no pending  ", &mut b.clone());
    println!(
        "QA2 TIMING pending-rotation Hello, in process (a debug build; one extra HMAC-SHA256)\n{line_a}\n{line_b}\nAUC(pending<plain)={:.3}",
        auc(&a, &b)
    );
}

// ---------------------------------------------------------------------------------------------
// exploratory: the whole proof matrix (family x secret x endpoint)
// ---------------------------------------------------------------------------------------------

/// A Hello whose session slot, nonce and MAC are the test's.
async fn hello_is_admitted(rig: &super::identity_rotation_tests::Rig, hello: grpc::Hello) -> bool {
    let server: Uuid = hello.server_id.parse().unwrap();
    let mut stream = rig
        .ingress
        .open_stream(Some(hello_message(hello)), &[])
        .await
        .expect("open the stream");
    let admitted = stream.welcome().await.admission == grpc::AdmissionStatus::Admitted as i32;
    if admitted {
        let hub = rig.world.app.state.agent_hub.clone();
        wait_online(&hub, server).await;
        drop(stream);
        wait_offline(&hub, server).await;
    }
    admitted
}

/// Which of the proofs are accepted where. The server holds CURRENT = `SECRET_HEX` and a live
/// PENDING secret; every call is made with a fresh nonce on a freshly reset server row. Four
/// families of proof (the renewal's `identity_mint_v1`/mint label, the acknowledgement's
/// `identity_mint_v1`/ack label, a Hello's `identity_v1` with a purpose label as its session id,
/// a Hello's `identity_v1` with a real session id) x three secrets (current, pending, retired) x
/// three endpoints (renewal, acknowledgement, Hello): 36 cells, and exactly four are accepted:
/// the renewal with (mint, current), the acknowledgement with (ack, pending), the Hello with
/// (session, current) and the Hello with (session, pending).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_proof_matrix_accepts_exactly_the_four_intended_cells_of_thirty_six() {
    let rig = lenient_rig().await;
    let server = rig.world.id("s_secret");
    let pending = STAGED_BY_SQL.repeat(32);
    let retired = "11".repeat(32);
    let reset = || async {
        rig.world
            .exec(&format!(
                "UPDATE servers SET identity_secret = decode('{SECRET_HEX}', 'hex'), \
                                    last_seen_at = now() \
                 WHERE id = '{server}'"
            ))
            .await;
        set_pending(&rig.world, server, &pending, "1 hour").await;
    };
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Family {
        MintLabel,
        AckLabel,
        HelloUnderMintLabel,
        HelloUnderSession,
    }
    let mut accepted: Vec<String> = Vec::new();
    for family in [
        Family::MintLabel,
        Family::AckLabel,
        Family::HelloUnderMintLabel,
        Family::HelloUnderSession,
    ] {
        for (secret_name, secret) in [
            ("current", SECRET_HEX),
            ("pending", pending.as_str()),
            ("retired", retired.as_str()),
        ] {
            let (nonce, ts) = (fresh_nonce(), now());
            let session = Uuid::new_v4().to_string();
            let mac = match family {
                Family::MintLabel => proof(secret, server, rotation::MINT_PURPOSE, &nonce, ts),
                Family::AckLabel => proof(secret, server, rotation::ACK_PURPOSE, &nonce, ts),
                Family::HelloUnderMintLabel => {
                    hello_proof(secret, server, rotation::MINT_PURPOSE, &nonce, ts)
                }
                Family::HelloUnderSession => hello_proof(secret, server, &session, &nonce, ts),
            };
            // endpoint 1: the renewal
            reset().await;
            let request = grpc::MintCertRequest {
                bootstrap_token: String::new(),
                server_id: server.to_string(),
                identity_hmac_hex: mac.clone(),
                identity_nonce_hex: nonce.clone(),
                identity_timestamp: ts,
            };
            if rig.client.mint_cert(request).await.is_ok() {
                accepted.push(format!("renewal <- {family:?} / {secret_name}"));
            }
            // endpoint 2: the acknowledgement
            reset().await;
            let request = grpc::AcknowledgeIdentityRotationRequest {
                server_id: server.to_string(),
                identity_hmac_hex: mac.clone(),
                identity_nonce_hex: nonce.clone(),
                identity_timestamp: ts,
            };
            if rig
                .client
                .acknowledge_identity_rotation(request)
                .await
                .is_ok()
            {
                accepted.push(format!("ack <- {family:?} / {secret_name}"));
            }
            // endpoint 3: the Hello (the nonce is a fresh one: the two calls above remembered this
            // one, a Hello has its own replay memory key space only per server, so use a new proof)
            reset().await;
            let (nonce, ts) = (fresh_nonce(), now());
            let (slot, mac) = match family {
                Family::MintLabel => (
                    rotation::MINT_PURPOSE.to_string(),
                    proof(secret, server, rotation::MINT_PURPOSE, &nonce, ts),
                ),
                Family::AckLabel => (
                    rotation::ACK_PURPOSE.to_string(),
                    proof(secret, server, rotation::ACK_PURPOSE, &nonce, ts),
                ),
                Family::HelloUnderMintLabel => (
                    rotation::MINT_PURPOSE.to_string(),
                    hello_proof(secret, server, rotation::MINT_PURPOSE, &nonce, ts),
                ),
                Family::HelloUnderSession => (
                    session.clone(),
                    hello_proof(secret, server, &session, &nonce, ts),
                ),
            };
            let mut hello = default_hello(server);
            hello.session_id = slot;
            hello.identity_hmac_hex = mac;
            hello.identity_nonce_hex = nonce;
            hello.identity_timestamp = ts;
            if hello_is_admitted(&rig, hello).await {
                accepted.push(format!("hello <- {family:?} / {secret_name}"));
            }
        }
    }
    accepted.sort();
    assert_eq!(
        accepted,
        vec![
            "ack <- AckLabel / pending".to_string(),
            "hello <- HelloUnderSession / current".to_string(),
            "hello <- HelloUnderSession / pending".to_string(),
            "renewal <- MintLabel / current".to_string(),
        ]
    );
}

// ---------------------------------------------------------------------------------------------
// exploratory: random interleavings against a model of the real agent's state machine
// ---------------------------------------------------------------------------------------------

struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// The agent's two secret files, as the real agent keeps them (`renewal.rs`): the current secret it
/// signs a Hello with, and the pending one it keeps until the server acknowledges it or a Hello
/// signed with it is admitted.
struct AgentModel {
    current: String,
    pending: Option<String>,
}

/// Renewal x acknowledgement x Hello (with the pending fallback) x admin reconnect x expiry x
/// sweeper on ONE server, in random order and with lost answers, against a model of the real
/// agent. The invariant after every step is the headline of VEZHA-181: the agent can still
/// authenticate (the secret it signs with is the server's current one, or the server's live
/// pending one, or, if the server promoted unseen, the agent's pending one is the server's
/// current one). Three seeds, 40 steps each; the failing seed and step are in the message.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn random_interleavings_never_lock_the_modelled_agent_out_and_never_resurrect_a_retired_secret()
 {
    let rig = lenient_rig().await;
    let server = rig.world.id("s_secret");
    for seed in [7u64, 1_000_003, 424_242_424_242] {
        let mut rng = Xorshift(seed);
        rig.world
            .exec(&format!(
                "UPDATE servers SET identity_secret = decode('{SECRET_HEX}', 'hex'), \
                                    pending_identity_secret = NULL, \
                                    pending_identity_expires_at = NULL, last_seen_at = now() \
                 WHERE id = '{server}'"
            ))
            .await;
        let mut agent = AgentModel {
            current: SECRET_HEX.to_string(),
            pending: None,
        };
        let mut retired: Vec<String> = Vec::new();
        for step in 0..40 {
            let op = rng.below(7);
            let lose = rng.below(3) == 0;
            let context = format!("seed {seed} step {step} op {op} lose {lose}");
            match op {
                // the agent renews
                0 | 1 => {
                    if let Ok(answer) = rig.client.mint_cert(renewal(server, &agent.current)).await
                        && !lose
                        && answer.identity_secret_pending
                    {
                        agent.pending = Some(answer.identity_secret_hex);
                    }
                }
                // the agent acknowledges
                2 | 3 => {
                    if let Some(pending) = agent.pending.clone() {
                        let answer = rig
                            .client
                            .acknowledge_identity_rotation(ack(server, &pending))
                            .await;
                        if matches!(&answer, Ok(a) if a.promoted) && !lose {
                            retired.push(std::mem::replace(&mut agent.current, pending));
                            agent.pending = None;
                        }
                    }
                }
                // the agent connects: the current secret, then the pending one
                4 => {
                    let mut hello = default_hello(server);
                    hello.session_id = Uuid::new_v4().to_string();
                    let first = sign_hello(hello.clone(), &agent.current, &fresh_nonce(), now());
                    if !hello_is_admitted(&rig, first).await
                        && let Some(pending) = agent.pending.clone()
                    {
                        let second = sign_hello(hello, &pending, &fresh_nonce(), now());
                        if hello_is_admitted(&rig, second).await {
                            retired.push(std::mem::replace(&mut agent.current, pending));
                            agent.pending = None;
                        }
                    }
                }
                // time passes on the server: the pending secret expires (the agent keeps its copy:
                // its own forgetting rule is pinned by the agent's tests)
                5 => expire_pending(&rig.world, server).await,
                // the sweeper, or an administrator's reconnect (a new current secret, delivered)
                _ => {
                    if rng.below(2) == 0 {
                        let _ = rotation::sweep_expired(&rig.world.db, 200).await;
                    } else {
                        let fresh = format!("{:064x}", rng.next());
                        rig.world
                            .exec(&format!(
                                "UPDATE servers SET identity_secret = decode('{fresh}', 'hex'), \
                                    pending_identity_secret = NULL, \
                                    pending_identity_expires_at = NULL \
                                 WHERE id = '{server}'"
                            ))
                            .await;
                        retired.push(std::mem::replace(&mut agent.current, fresh));
                        agent.pending = None;
                    }
                }
            }
            let (current, pending, live) = secrets(&rig.world, server).await;
            let can_sign_current = agent.current == current;
            let can_sign_pending = live && agent.pending.as_deref() == Some(pending.as_str());
            let promoted_unseen = agent.pending.as_deref() == Some(current.as_str());
            assert!(
                can_sign_current || can_sign_pending || promoted_unseen,
                "LOCKED OUT: {context}"
            );
            assert!(
                !retired.contains(&current),
                "a retired secret is the server's current one again: {context}"
            );
            assert!(
                pending.is_empty() || pending != current,
                "the pending secret equals the current one: {context}"
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// exploratory: no secret in any log line, audit row or error of a full exchange
// ---------------------------------------------------------------------------------------------

/// The whole exchange (renewal, refusals of every kind, replay, acknowledgement, promotion by
/// Hello, expiry, sweep) with the secrets, the proofs and the nonces as needles: none is in a
/// captured log line, in ANY column of ANY row of `audit_log` for the server, or in the text of any
/// error status (code, message, details, metadata).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn no_secret_proof_or_nonce_is_in_any_log_audit_row_or_error_of_the_whole_exchange() {
    let warnings = crate::enrolment_otp_tests::capture_warnings();
    let rig = lenient_rig().await;
    let server = rig.world.id("s_secret");
    let mut needles: Vec<String> = vec![SECRET_HEX.to_string()];
    let mut errors: Vec<String> = Vec::new();
    let first = renewal(server, SECRET_HEX);
    needles.extend([
        first.identity_hmac_hex.clone(),
        first.identity_nonce_hex.clone(),
    ]);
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
    errors.push(answer_of(
        &rig.client.mint_cert(wrong).await.expect_err("wrong"),
    ));
    errors.push(answer_of(
        &rig.client.mint_cert(first).await.expect_err("replay"),
    ));
    let bad_ack = ack(server, &"cd".repeat(32));
    needles.extend(["cd".repeat(32), bad_ack.identity_hmac_hex.clone()]);
    errors.push(answer_of(
        &rig.client
            .acknowledge_identity_rotation(bad_ack)
            .await
            .expect_err("bad ack"),
    ));
    let good_ack = ack(server, &pending);
    needles.extend([
        good_ack.identity_hmac_hex.clone(),
        good_ack.identity_nonce_hex.clone(),
    ]);
    rig.client
        .acknowledge_identity_rotation(good_ack)
        .await
        .expect("ack");
    let again = rig
        .client
        .mint_cert(renewal(server, &pending))
        .await
        .expect("renew")
        .identity_secret_hex;
    needles.push(again.clone());
    assert!(
        hello_is_admitted(&rig, {
            let mut h = default_hello(server);
            h.session_id = Uuid::new_v4().to_string();
            sign_hello(h, &again, &fresh_nonce(), now())
        })
        .await,
        "promoted by the Hello"
    );
    expire_pending(&rig.world, server).await;
    let _ = rotation::sweep_expired(&rig.world.db, 200).await;
    let log = warnings.text();
    let audit: String = rig
        .world
        .db
        .query(
            "SELECT audit_log::text FROM audit_log WHERE resource_id = $1 OR actor_id = $1",
            &[&server],
        )
        .await
        .expect("read the audit rows")
        .iter()
        .map(|row| row.get::<_, String>(0))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!audit.is_empty(), "the exchange left audit rows");
    let errors = errors.join("\n");
    for needle in &needles {
        assert!(!log.contains(needle.as_str()), "a needle is in a log line");
        assert!(
            !audit.contains(needle.as_str()),
            "a needle is in an audit row"
        );
        assert!(!errors.contains(needle.as_str()), "a needle is in an error");
    }
}

// ---------------------------------------------------------------------------------------------
// more survivors, killed
// ---------------------------------------------------------------------------------------------

/// Kills hp5 (a Hello that proves the PENDING secret is not remembered): the Hello that promotes a
/// pending secret is single use like every other proof. Played again after the first connection
/// ended (the secret is now the CURRENT one, so the proof would verify as a plain Hello) it is
/// refused.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_hello_signed_with_the_pending_secret_is_single_use_after_it_promoted() {
    let rig = lenient_rig().await;
    let server = rig.world.id("s_secret");
    let pending = STAGED_BY_SQL.repeat(32);
    set_pending(&rig.world, server, &pending, "1 hour").await;
    let mut hello = default_hello(server);
    hello.session_id = Uuid::new_v4().to_string();
    let signed = sign_hello(hello, &pending, &fresh_nonce(), now());
    assert!(
        hello_is_admitted(&rig, signed.clone()).await,
        "the first Hello promotes"
    );
    let (current, pending_now, _) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), pending_now.as_str()),
        (pending.as_str(), "")
    );
    assert!(
        !hello_is_admitted(&rig, signed).await,
        "the captured Hello is refused when played again"
    );
}

/// Kills cmp1 (the proof is compared with `==`): no functional test can tell a constant-time
/// comparison from `==` (the mutant is equivalent in every answer), so the one place the proof is
/// compared is pinned in the source, as `hello_refusal_tests` pins the number of its calls.
#[test]
fn the_proof_is_compared_in_one_place_and_in_constant_time() {
    let source = crate::source_corpus::GRPC_MODES;
    let body = source
        .split("fn identity_compare(")
        .nth(1)
        .expect("identity_compare exists")
        .split("\n}\n")
        .next()
        .expect("its body");
    assert!(
        body.contains("crate::constant_time_eq(expected, provided)"),
        "{body}"
    );
    assert!(
        !body.contains("expected == provided") && !body.contains("provided == expected"),
        "a short-circuiting comparison of the proof: {body}"
    );
}
