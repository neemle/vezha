//! VEZHA-178 / VEZHA-181, INDEPENDENT QA (branch run5-identity-qa): tests added after mutating
//! the implementation (rust-backend/TESTING.md `## VEZHA-178 / VEZHA-181 QA (independent)`). Each
//! test names the mutant(s) it kills in its doc comment. They reuse the rig of
//! `identity_rotation_tests` and add nothing to the production code.
//!
//! No test here asserts equality or a delta on a process-global counter.

use super::identity_rotation_tests::{
    REFUSAL, Rig, ack, ack_at, actions, expire_pending, fresh_nonce, hello_admitted, now, proof,
    renewal, renewal_at, rig, rotation_rows, secrets,
};
use super::*;

use crate::grpc_modes::identity_rotation as rotation;

/// HMAC-SHA256 of an arbitrary payload under a hex secret (a proof of a SHAPE the real scheme does
/// not have, to see that the verifier refuses it).
fn mac_over(secret_hex: &str, payload: &str) -> String {
    use hmac::{Hmac, Mac};
    let key = hex::decode(secret_hex).expect("a hex secret");
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&key).expect("an HMAC key");
    mac.update(payload.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

fn assert_refused<T>(result: Result<T, tonic::Status>, label: &str) {
    match result {
        Ok(_) => panic!("{label}: was accepted"),
        Err(status) => assert_eq!(status_text(&status), REFUSAL, "{label}"),
    }
}

fn mint_with(server: impl ToString, nonce: &str, ts: i64, mac: String) -> grpc::MintCertRequest {
    grpc::MintCertRequest {
        bootstrap_token: String::new(),
        server_id: server.to_string(),
        identity_hmac_hex: mac,
        identity_nonce_hex: nonce.to_string(),
        identity_timestamp: ts,
    }
}

fn ack_with(
    server: impl ToString,
    nonce: &str,
    ts: i64,
    mac: String,
) -> grpc::AcknowledgeIdentityRotationRequest {
    grpc::AcknowledgeIdentityRotationRequest {
        server_id: server.to_string(),
        identity_hmac_hex: mac,
        identity_nonce_hex: nonce.to_string(),
        identity_timestamp: ts,
    }
}

async fn hello_outcome(rig: &Rig, server: Uuid, secret_hex: &str) -> bool {
    hello_admitted(&rig.world, &rig.ingress, server, secret_hex).await
}

/// MUTANT b2 (the server id is not bound into the MAC): a proof computed over a payload that
/// leaves the server id out is refused by a renewal and by an acknowledgement, and so is a proof
/// made for ANOTHER server that holds the very same secret (`s_secret` and `s_secret_pinned`
/// share `SECRET_HEX`).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_proof_that_does_not_bind_this_servers_id_is_refused_by_both_calls() {
    let rig = rig().await;
    let server = rig.server();
    let other = rig.world.id("s_secret_pinned");
    let (nonce, ts) = (fresh_nonce(), now());

    let no_id = mac_over(
        SECRET_HEX,
        &format!("identity_mint_v1||{}|{nonce}|{ts}", rotation::MINT_PURPOSE),
    );
    assert_refused(
        rig.client
            .mint_cert(mint_with(server, &nonce, ts, no_id))
            .await,
        "a renewal proof without the server id",
    );
    let other_id = proof(SECRET_HEX, other, rotation::MINT_PURPOSE, &nonce, ts);
    assert_refused(
        rig.client
            .mint_cert(mint_with(server, &nonce, ts, other_id))
            .await,
        "a renewal proof made for the other server (same secret)",
    );
    // the other server really is a server of the same secret: its own proof is good
    rig.client
        .mint_cert(renewal(other, SECRET_HEX))
        .await
        .expect("the other server renews with its own proof");

    // the acknowledgement: stage a pending secret on `server`, then play bad proofs
    let pending = rig.renew(SECRET_HEX).await.identity_secret_hex;
    let (nonce, ts) = (fresh_nonce(), now());
    let no_id = mac_over(
        &pending,
        &format!("identity_mint_v1||{}|{nonce}|{ts}", rotation::ACK_PURPOSE),
    );
    assert_refused(
        rig.client
            .acknowledge_identity_rotation(ack_with(server, &nonce, ts, no_id))
            .await,
        "an acknowledgement without the server id",
    );
    let other_id = proof(&pending, other, rotation::ACK_PURPOSE, &nonce, ts);
    assert_refused(
        rig.client
            .acknowledge_identity_rotation(ack_with(server, &nonce, ts, other_id))
            .await,
        "an acknowledgement made for another server id",
    );
    let (current, still_pending, _) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), still_pending.as_str()),
        (SECRET_HEX, pending.as_str()),
        "nothing was promoted"
    );
}

/// MUTANTS b3 / b4 (window widened by a second / removed): the edges of the +-120 s window, for a
/// renewal and for an acknowledgement, and the extreme timestamps (no overflow, no panic).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_proof_window_is_120_seconds_each_way_and_extreme_timestamps_are_refused() {
    let rig = rig().await;
    let server = rig.server();
    // the clock only moves forward while a request is in flight: 121 s in the past is outside
    // the window whenever it is judged
    assert_refused(
        rig.client
            .mint_cert(renewal_at(server, SECRET_HEX, &fresh_nonce(), now() - 121))
            .await,
        "121 s in the past",
    );
    assert_refused(
        rig.client
            .mint_cert(renewal_at(server, SECRET_HEX, &fresh_nonce(), now() + 125))
            .await,
        "125 s in the future",
    );
    for (label, ts) in [
        ("i64::MAX", i64::MAX),
        ("i64::MIN", i64::MIN),
        ("-1", -1),
        ("u32::MAX", i64::from(u32::MAX)),
        ("the year 3000", 32_503_680_000),
    ] {
        assert_refused(
            rig.client
                .mint_cert(renewal_at(server, SECRET_HEX, &fresh_nonce(), ts))
                .await,
            label,
        );
    }
    // inside the window, both directions
    for ts in [now() - 100, now() + 100] {
        rig.client
            .mint_cert(renewal_at(server, SECRET_HEX, &fresh_nonce(), ts))
            .await
            .expect("a proof inside the window");
    }
    // the same edges for the acknowledgement
    let pending = secrets(&rig.world, server).await.1;
    assert_refused(
        rig.client
            .acknowledge_identity_rotation(ack_at(server, &pending, &fresh_nonce(), now() - 121))
            .await,
        "an acknowledgement 121 s in the past",
    );
    assert_refused(
        rig.client
            .acknowledge_identity_rotation(ack_at(server, &pending, &fresh_nonce(), i64::MAX))
            .await,
        "an acknowledgement at i64::MAX",
    );
    rig.client
        .acknowledge_identity_rotation(ack_at(server, &pending, &fresh_nonce(), now() - 100))
        .await
        .expect("an acknowledgement inside the window");
}

/// MUTANT b7b (the replay memory is keyed without the server): the same nonce and timestamp used
/// by two different servers (each with a valid proof of its own) are both accepted; the same
/// nonce again for the same server is refused, and so is it when the server id is spelled
/// differently (upper case, braces, without hyphens: one UUID, one memory), and when the MAC's hex
/// is written in capitals (the same bytes).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_replay_memory_is_per_server_and_per_uuid_not_per_spelling() {
    let rig = rig().await;
    let server = rig.server();
    let other = rig.world.id("s_secret_pinned");
    let (nonce, ts) = (fresh_nonce(), now());

    rig.client
        .mint_cert(renewal_at(server, SECRET_HEX, &nonce, ts))
        .await
        .expect("the first server");
    rig.client
        .mint_cert(renewal_at(other, SECRET_HEX, &nonce, ts))
        .await
        .expect("the same nonce and time for ANOTHER server is not a replay");

    let canonical = renewal_at(server, SECRET_HEX, &nonce, ts);
    let mut spellings = vec![
        ("upper case", server.to_string().to_uppercase()),
        ("without hyphens", server.simple().to_string()),
        ("braced", format!("{{{server}}}")),
        ("urn", format!("urn:uuid:{server}")),
    ];
    spellings.push(("upper case hex MAC", String::new()));
    for (label, spelled) in spellings {
        let mut request = canonical.clone();
        if label == "upper case hex MAC" {
            request.identity_hmac_hex = request.identity_hmac_hex.to_uppercase();
        } else {
            request.server_id = spelled;
        }
        assert_refused(rig.client.mint_cert(request).await, label);
    }
}

/// MUTANT h1 (a Hello signed with the OLD secret promotes the pending one) and s4b (a Hello with a
/// bad proof promotes): while a rotation is pending, neither a Hello with the old secret nor one
/// with garbage changes anything; the pending secret's own Hello promotes it, once.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn only_a_hello_with_the_pending_secret_promotes_it() {
    let rig = rig().await;
    let server = rig.server();
    let pending = rig.renew(SECRET_HEX).await.identity_secret_hex;

    assert!(
        hello_outcome(&rig, server, SECRET_HEX).await,
        "the old secret"
    );
    let (current, still_pending, live) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), still_pending.as_str(), live),
        (SECRET_HEX, pending.as_str(), true),
        "a Hello with the old secret promoted nothing"
    );
    assert!(
        !hello_outcome(&rig, server, &"cd".repeat(32)).await,
        "garbage is refused"
    );
    let (current, still_pending, live) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), still_pending.as_str(), live),
        (SECRET_HEX, pending.as_str(), true),
        "a Hello with garbage promoted nothing"
    );
    let rows = rotation_rows(&rig.world, server).await;
    assert_eq!(actions(&rows), ["AgentCertRenew"], "{rows:?}");

    assert!(
        hello_outcome(&rig, server, &pending).await,
        "the pending secret"
    );
    let (current, still_pending, _) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), still_pending.as_str()),
        (pending.as_str(), "")
    );
    let rows = rotation_rows(&rig.world, server).await;
    assert_eq!(
        actions(&rows),
        ["AgentCertRenew", "AgentIdentityPromote"],
        "exactly one promotion: {rows:?}"
    );
}

/// MUTANTS s4 (promotion without a proof), b1 (a renewal accepts an acknowledgement's purpose),
/// g-purpose (an acknowledgement accepts the renewal's purpose): foreign purposes in BOTH
/// directions, with the old secret AND the pending one, change nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn purposes_are_not_interchangeable_in_either_direction_with_either_secret() {
    let rig = rig().await;
    let server = rig.server();
    let pending = rig.renew(SECRET_HEX).await.identity_secret_hex;

    for (label, secret) in [("old", SECRET_HEX), ("pending", pending.as_str())] {
        let (nonce, ts) = (fresh_nonce(), now());
        let ack_purpose = proof(secret, server, rotation::ACK_PURPOSE, &nonce, ts);
        assert_refused(
            rig.client
                .mint_cert(mint_with(server, &nonce, ts, ack_purpose))
                .await,
            &format!("a renewal with an acknowledgement's proof ({label})"),
        );
        let (nonce, ts) = (fresh_nonce(), now());
        let mint_purpose = proof(secret, server, rotation::MINT_PURPOSE, &nonce, ts);
        assert_refused(
            rig.client
                .acknowledge_identity_rotation(ack_with(server, &nonce, ts, mint_purpose))
                .await,
            &format!("an acknowledgement with a renewal's proof ({label})"),
        );
        // a Hello-style proof (a session id in the slot) is no acknowledgement either
        let (nonce, ts) = (fresh_nonce(), now());
        let hello_style = proof(secret, server, &Uuid::new_v4().to_string(), &nonce, ts);
        assert_refused(
            rig.client
                .acknowledge_identity_rotation(ack_with(server, &nonce, ts, hello_style))
                .await,
            &format!("an acknowledgement with a Hello's proof ({label})"),
        );
    }
    // an acknowledgement with the right secret but NO proof fields at all
    assert_refused(
        rig.client
            .acknowledge_identity_rotation(ack_with(server, "", 0, String::new()))
            .await,
        "an acknowledgement with only a server id",
    );
    let (current, still_pending, _) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), still_pending.as_str()),
        (SECRET_HEX, pending.as_str()),
        "nothing was promoted"
    );
    // and the honest acknowledgement still works afterwards
    assert!(
        rig.client
            .acknowledge_identity_rotation(ack(server, &pending))
            .await
            .expect("the honest acknowledgement")
            .promoted
    );
}

/// MUTANT l1 (a NULL-secret server gets a secret): a legacy server, whatever it sends (a bare id,
/// a proof keyed with an empty key, a proof keyed with a guess, an acknowledgement), is refused
/// with the one answer, and its row still has NO secret and NO pending secret afterwards.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_legacy_server_never_gains_a_secret_from_a_renewal_or_an_acknowledgement() {
    let rig = rig().await;
    let legacy = rig.world.id("s_total");
    let (nonce, ts) = (fresh_nonce(), now());
    let empty_key = {
        use hmac::{Hmac, Mac};
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&[]).expect("an empty key");
        mac.update(
            format!(
                "identity_mint_v1|{legacy}|{}|{nonce}|{ts}",
                rotation::MINT_PURPOSE
            )
            .as_bytes(),
        );
        hex::encode(mac.finalize().into_bytes())
    };
    assert_refused(
        rig.client
            .mint_cert(mint_with(legacy, &nonce, ts, empty_key))
            .await,
        "a proof keyed with an empty key",
    );
    assert_refused(
        rig.client
            .mint_cert(grpc::MintCertRequest {
                server_id: legacy.to_string(),
                ..Default::default()
            })
            .await,
        "a bare server id",
    );
    assert_refused(
        rig.client.mint_cert(renewal(legacy, SECRET_HEX)).await,
        "a proof keyed with a guess",
    );
    assert_refused(
        rig.client
            .acknowledge_identity_rotation(ack(legacy, SECRET_HEX))
            .await,
        "an acknowledgement",
    );
    let (current, pending, _) = secrets(&rig.world, legacy).await;
    assert_eq!((current.as_str(), pending.as_str()), ("", ""));
    assert!(rotation_rows(&rig.world, legacy).await.is_empty());
}

/// The refusal is the SAME on every path an outsider can reach with only a server id: the same
/// code, text, binary details and metadata for an unknown id, a legacy server, a server with a
/// secret, a server whose owner may not run agents, with no proof / a garbage proof, for a
/// renewal and for an acknowledgement (an enumeration probe: nothing in the answer tells the
/// kinds of server apart).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn nothing_in_a_refusal_tells_the_kinds_of_server_apart() {
    let rig = rig().await;
    let kinds: Vec<(&str, Uuid)> = vec![
        ("unknown", Uuid::new_v4()),
        ("nil", Uuid::nil()),
        ("legacy", rig.world.id("s_total")),
        ("with a secret", rig.server()),
        ("with a secret, other", rig.world.id("s_secret_pinned")),
        ("owner blocked", rig.world.id("s_blocked_owner")),
        ("owner deleted", rig.world.id("s_deleted_owner")),
    ];
    let mut seen: Vec<(String, String)> = Vec::new();
    for (label, id) in &kinds {
        for (shape, request) in [
            (
                "bare id",
                grpc::MintCertRequest {
                    server_id: id.to_string(),
                    ..Default::default()
                },
            ),
            (
                "garbage proof",
                mint_with(id, &fresh_nonce(), now(), "zz".to_string()),
            ),
            ("wrong key", renewal(id, &"ee".repeat(32))),
        ] {
            let status = rig.client.mint_cert(request).await.expect_err(label);
            seen.push((
                format!("mint {label} / {shape}"),
                format!(
                    "{} | {:?} | {:?}",
                    status_text(&status),
                    status.details(),
                    status.metadata().len()
                ),
            ));
        }
        for (shape, request) in [
            ("bare id", ack_with(id, "", 0, String::new())),
            (
                "garbage proof",
                ack_with(id, &fresh_nonce(), now(), "zz".to_string()),
            ),
            ("wrong key", ack(id, &"ee".repeat(32))),
        ] {
            let status = rig
                .client
                .acknowledge_identity_rotation(request)
                .await
                .expect_err(label);
            seen.push((
                format!("ack {label} / {shape}"),
                format!(
                    "{} | {:?} | {:?}",
                    status_text(&status),
                    status.details(),
                    status.metadata().len()
                ),
            ));
        }
    }
    let first = seen[0].1.clone();
    for (what, answer) in &seen {
        assert_eq!(answer, &first, "{what}");
    }
    assert!(first.starts_with(REFUSAL), "{first}");
}

/// Charset and size abuse of the proof fields: a nonce with `|`, a nonce with non-hex text, a
/// huge MAC, a huge nonce and a server id of 100 000 characters never panic and never get past the
/// proof; a nonce that is not 32 lowercase hex is refused even when properly keyed (VEZHA-178 TL F4;
/// it used to be judged by the MAC alone), and a well-formed one is judged by the MAC.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn odd_proof_fields_are_judged_by_the_mac_and_never_crash_the_handler() {
    let rig = rig().await;
    let server = rig.server();
    for (label, nonce) in [
        ("a pipe in the nonce", "aa|bb"),
        ("a non-hex nonce", "not-hex-at-all"),
        ("a nonce of a NUL and a newline", "a\u{0}b\nc"),
        ("a multi-byte nonce", "\u{1F980}\u{1F980}"),
    ] {
        // wrong key: refused
        let wrong = proof(
            &"ab".repeat(32),
            server,
            rotation::MINT_PURPOSE,
            nonce,
            now(),
        );
        assert_refused(
            rig.client
                .mint_cert(mint_with(server, nonce, now(), wrong))
                .await,
            label,
        );
        // the right key: FLIPPED by VEZHA-178 TL F4 (see TESTING.md `## VEZHA-178 / VEZHA-181
        // integration`). Before: the MAC is over the text as sent, so it was accepted (the nonce was
        // an opaque string). Now a nonce that is not exactly 32 lowercase hex is refused before the
        // MAC counts, with the one answer, whoever signed it
        assert_refused(
            rig.client
                .mint_cert(renewal_at(server, SECRET_HEX, nonce, now()))
                .await,
            label,
        );
    }
    // the same fields in the shape the agent sends are judged by the MAC (accepted with the right key)
    rig.client
        .mint_cert(renewal_at(server, SECRET_HEX, &fresh_nonce(), now()))
        .await
        .expect("a well-formed nonce signed with the right key");
    let mut huge_mac = renewal(server, SECRET_HEX);
    huge_mac.identity_hmac_hex = "ab".repeat(500_000);
    assert_refused(rig.client.mint_cert(huge_mac).await, "a 1 MB MAC");
    let mut huge_nonce = renewal(server, SECRET_HEX);
    huge_nonce.identity_nonce_hex = "ab".repeat(500_000);
    assert_refused(rig.client.mint_cert(huge_nonce).await, "a 1 MB nonce");
    let status = rig
        .client
        .mint_cert(mint_with(
            "a".repeat(100_000),
            &fresh_nonce(),
            now(),
            "ab".repeat(32),
        ))
        .await
        .expect_err("a server id of 100 000 characters");
    assert!(
        status_text(&status).contains("invalid server_id"),
        "{}",
        status_text(&status)
    );
}

/// The 24 h boundary, made short: a pending secret whose expiry is `now() + 2 s` works until the
/// second passes and not after: the acknowledgement and the Hello of that secret are refused with
/// the usual answers, the old secret stands, and the next renewal writes the `AgentIdentityExpire`
/// row BEFORE its `AgentCertRenew` row and issues a DIFFERENT secret. (MUTANTS s5a / s5b / s5c: the
/// expiry ignored by the loader, the Hello select, the promote; i1: no lazy expiry.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_pending_secret_stops_working_at_its_expiry_second_and_the_next_renewal_audits_it() {
    let rig = rig().await;
    let server = rig.server();
    let first = rig.renew(SECRET_HEX).await.identity_secret_hex;
    rig.world
        .exec(&format!(
            "UPDATE servers SET pending_identity_expires_at = now() + interval '2 seconds' \
             WHERE id = '{server}'"
        ))
        .await;
    let (_, _, live) = secrets(&rig.world, server).await;
    assert!(live, "two seconds left");

    tokio::time::sleep(Duration::from_millis(2600)).await;
    let (_, stored, live) = secrets(&rig.world, server).await;
    assert!(!live, "expired");
    assert_eq!(stored, first, "still stored, not yet swept");
    assert_refused(
        rig.client
            .acknowledge_identity_rotation(ack(server, &first))
            .await,
        "an acknowledgement of an expired pending secret",
    );
    assert!(!hello_outcome(&rig, server, &first).await, "its Hello");
    let (current, stored, _) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), stored.as_str()),
        (SECRET_HEX, first.as_str()),
        "the refusals changed nothing (the pending secret is only dead, not cleared)"
    );
    assert!(
        hello_outcome(&rig, server, SECRET_HEX).await,
        "the old secret"
    );

    let second = rig.renew(SECRET_HEX).await.identity_secret_hex;
    assert_ne!(second, first, "an expired pending secret is not re-issued");
    let rows = rotation_rows(&rig.world, server).await;
    assert_eq!(
        actions(&rows),
        ["AgentCertRenew", "AgentIdentityExpire", "AgentCertRenew"],
        "{rows:?}"
    );
}

/// MUTANT s8 (the compare-and-set on the current secret removed from the stage statement): a renewal
/// whose proof was checked against secret A, while the current secret becomes B before the stage
/// (an admin reconnect between the two), is refused and stages NOTHING. The race is made
/// deterministic with a row lock: the stage UPDATE waits for it while the checks (plain SELECTs)
/// do not.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_renewal_that_loses_a_race_with_a_change_of_the_current_secret_stages_nothing() {
    let rig = rig().await;
    let server = rig.server();
    let replacement = "11".repeat(32);
    rig.world
        .exec(&format!(
            "BEGIN; SELECT 1 FROM servers WHERE id = '{server}' FOR UPDATE;"
        ))
        .await;
    let renew = rig.client.mint_cert(renewal(server, SECRET_HEX));
    let change = async {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        rig.world
            .exec(&format!(
                "UPDATE servers SET identity_secret = decode('{replacement}', 'hex') \
                 WHERE id = '{server}'; COMMIT;"
            ))
            .await;
    };
    let (result, ()) = tokio::join!(renew, change);
    assert_refused(
        result,
        "a renewal proven with a secret that is no longer the current one",
    );
    let (current, pending, _) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), pending.as_str()),
        (replacement.as_str(), ""),
        "nothing was staged for the secret that replaced it"
    );
    assert!(rotation_rows(&rig.world, server).await.is_empty());
}

/// MUTANT s11 (the promotion not compare-and-set on the pending secret): a Hello proven with
/// pending secret P, while the pending secret becomes P2 before the promotion, is refused, and
/// the current secret stays the old one (P2 was never shown to this caller).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_hello_that_loses_a_race_with_a_replacement_of_the_pending_secret_promotes_nothing() {
    let rig = rig().await;
    let server = rig.server();
    let pending = rig.renew(SECRET_HEX).await.identity_secret_hex;
    let replacement = "22".repeat(32);
    rig.world
        .exec(&format!(
            "BEGIN; SELECT 1 FROM servers WHERE id = '{server}' FOR UPDATE;"
        ))
        .await;
    let hello = hello_outcome(&rig, server, &pending);
    let change = async {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        rig.world
            .exec(&format!(
                "UPDATE servers SET pending_identity_secret = decode('{replacement}', 'hex') \
                 WHERE id = '{server}'; COMMIT;"
            ))
            .await;
    };
    let (admitted, ()) = tokio::join!(hello, change);
    let (current, stored, _) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), stored.as_str()),
        (SECRET_HEX, replacement.as_str()),
        "the secret the caller proved was replaced, so nothing was promoted (admitted={admitted})"
    );
    assert!(
        !admitted,
        "a Hello proven with a secret that was replaced is not admitted"
    );
}

/// Direct calls of the promotion and the expiry (pub(crate) API): an EXPIRED pending secret is not
/// promoted and `promote` says false (MUTANT p2: the fallback answers true for anything); a
/// pending secret that is not the one asked about is not promoted; a live one is, once, and a
/// second call says true without a second audit row; `expire_server` clears only an expired one.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn promote_and_expire_called_directly_respect_the_expiry_and_the_secret_asked_about() {
    let rig = rig().await;
    let server = rig.server();
    let pending_hex = rig.renew(SECRET_HEX).await.identity_secret_hex;
    let pending = hex::decode(&pending_hex).expect("hex");
    let client = &rig.world.db;

    assert!(
        !rotation::promote(client, server, &[7u8; 32], rotation::Via::Ack)
            .await
            .expect("promote"),
        "a secret that is neither pending nor current"
    );
    assert!(
        !rotation::expire_server(client, server)
            .await
            .expect("expire"),
        "a live pending secret is not expired"
    );
    expire_pending(&rig.world, server).await;
    assert!(
        !rotation::promote(client, server, &pending, rotation::Via::Hello)
            .await
            .expect("promote"),
        "an expired pending secret is not promoted"
    );
    let (current, stored, _) = secrets(&rig.world, server).await;
    assert_eq!(
        (current.as_str(), stored.as_str()),
        (SECRET_HEX, pending_hex.as_str())
    );
    assert!(
        rotation::expire_server(client, server)
            .await
            .expect("expire")
    );
    assert!(
        !rotation::expire_server(client, server)
            .await
            .expect("expire again")
    );
    let (_, stored, _) = secrets(&rig.world, server).await;
    assert_eq!(stored, "");

    // a live one: promoted once, then idempotent
    let again = rig.renew(SECRET_HEX).await.identity_secret_hex;
    let again = hex::decode(again).expect("hex");
    assert!(
        rotation::promote(client, server, &again, rotation::Via::Ack)
            .await
            .expect("promote")
    );
    assert!(
        rotation::promote(client, server, &again, rotation::Via::Ack)
            .await
            .expect("promote")
    );
    let rows = rotation_rows(&rig.world, server).await;
    let promotions = actions(&rows)
        .iter()
        .filter(|a| **a == "AgentIdentityPromote")
        .count();
    assert_eq!(promotions, 1, "{rows:?}");
}

/// Interleavings on ONE server (renew x acknowledge x Hello x an admin's replacement of the
/// secret, 6 workers, random order): whatever happens, (a) the stored current secret is always
/// one that was handed to a caller (the original, one of the pending secrets a renewal answered,
/// or the admin's), (b) a live pending secret is always one a renewal answered, (c) the row never
/// has a NULL current secret, and (d) the stored current secret still authenticates at the end:
/// there is no state in which nobody can authenticate.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn random_interleavings_never_leave_a_secret_nobody_was_given() {
    use std::sync::Mutex;
    let rig = rig().await;
    let server = rig.server();
    let known: Mutex<Vec<String>> = Mutex::new(vec![SECRET_HEX.to_string()]);
    let admin_secret = "77".repeat(32);
    let pick = |salt: usize| -> String {
        let k = known.lock().unwrap();
        k[(salt.wrapping_mul(2_654_435_761) >> 7) % k.len()].clone()
    };
    let worker = |id: usize| {
        let (rig, known, admin_secret) = (&rig, &known, &admin_secret);
        let pick = &pick;
        async move {
            for step in 0..12usize {
                match (id * 7 + step * 5 + step / 3) % 5 {
                    0 | 1 => {
                        if let Ok(r) = rig
                            .client
                            .mint_cert(renewal(server, &pick(id + step)))
                            .await
                        {
                            known.lock().unwrap().push(r.identity_secret_hex);
                        }
                    }
                    2 => {
                        let _ = rig
                            .client
                            .acknowledge_identity_rotation(ack(server, &pick(id * 3 + step)))
                            .await;
                    }
                    3 => {
                        let _ = hello_outcome(rig, server, &pick(id * 5 + step)).await;
                    }
                    _ => {
                        if id == 0 && step % 4 == 0 {
                            // what the enrolment mint of an admin's reconnect does to the row
                            rig.world
                                .exec(&format!(
                                    "UPDATE servers SET identity_secret = decode('{admin_secret}', 'hex'), \
                                       pending_identity_secret = NULL, pending_identity_expires_at = NULL \
                                     WHERE id = '{server}'"
                                ))
                                .await;
                            known.lock().unwrap().push(admin_secret.clone());
                        }
                    }
                }
            }
        }
    };
    futures_util::future::join_all((0..6).map(worker)).await;

    let (current, pending, live) = secrets(&rig.world, server).await;
    let known = known.lock().unwrap().clone();
    assert!(!current.is_empty(), "the current secret is never NULL");
    assert!(
        known.contains(&current),
        "the current secret was handed to nobody: {current}"
    );
    if live {
        assert!(
            known.contains(&pending),
            "a live pending secret nobody was given: {pending}"
        );
    }
    assert!(
        hello_outcome(&rig, server, &current).await,
        "the stored current secret must authenticate"
    );
}
