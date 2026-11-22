//! VEZHA-167: the join and reconnect redemptions also consume the unified `otps` row, and a
//! successful JoinWithOtp, ReconnectWithOtp and MintCert each write ONE `audit_log` row
//! (database tier, over the real Enrollment and AgentControl servers).
//!
//! * `AgentEnrolled` (JoinWithOtp), `AgentReconnected` (ReconnectWithOtp) and `AgentCertMinted`
//!   (MintCert): actor type `Agent`, the SERVER as the actor (`audit_log.actor_id` is NOT NULL),
//!   the server's cluster, resource `Server` with the server's id, and a metadata of exactly
//!   the two ids. The text of the row is checked for the OTP code, the bootstrap token and the
//!   identity secret: none of them is in it.
//! * the row is written by the SAME statement as the redemption (the claim, the store of the
//!   secret), so it exists if and only if that happened: a refused attempt, and a call whose
//!   statement fails (a planted fault on `audit_log`), write none and leave the codes and the
//!   secret as they were.
//! * the hello of an enrolled agent writes no row (the ticket's scope is the three calls above).
//!
//! The finding row of `enrollment_persisted_rows` (VEZHA-49: "audit 0, unified row stays") is
//! the other half of this change: it is re-recorded in `grpc_ingress_tests`.

use super::*;

/// The three actions of this change (the web route's `JoinOtpGenerate` row is not one of them).
const ENROLMENT_ACTIONS: &str = "('AgentEnrolled', 'AgentReconnected', 'AgentCertMinted')";

/// One `audit_log` row of the three actions, as stored.
#[derive(Debug)]
struct AuditRow {
    action: String,
    actor_type: String,
    actor_id: Uuid,
    cluster_id: Uuid,
    resource_type: String,
    resource_id: Option<Uuid>,
    metadata: String,
    ip: Option<String>,
}

/// Every row of the three actions, oldest first.
async fn enrolment_rows(world: &World) -> Vec<AuditRow> {
    world
        .db
        .query(
            &format!(
                "SELECT action, actor_type, actor_id, cluster_id, resource_type, resource_id, \
                        COALESCE(metadata::text, '') AS metadata, ip \
                 FROM audit_log WHERE action IN {ENROLMENT_ACTIONS} \
                 ORDER BY created_at, action"
            ),
            &[],
        )
        .await
        .expect("read the enrolment audit rows")
        .iter()
        .map(|row| AuditRow {
            action: row.get("action"),
            actor_type: row.get("actor_type"),
            actor_id: row.get("actor_id"),
            cluster_id: row.get("cluster_id"),
            resource_type: row.get("resource_type"),
            resource_id: row.get("resource_id"),
            metadata: row.get("metadata"),
            ip: row.get("ip"),
        })
        .collect()
}

/// The actions of the rows, in order.
fn actions(rows: &[AuditRow]) -> Vec<&str> {
    rows.iter().map(|row| row.action.as_str()).collect()
}

/// The row is what it must be: the action, the server as the actor and the resource, the
/// cluster, no address, and a metadata of exactly `{serverId, clusterId}`. `secrets` are the
/// strings that must not be anywhere in the row (the OTP code, the token, the identity secret).
fn assert_row(row: &AuditRow, action: &str, server: Uuid, cluster: Uuid, secrets: &[&str]) {
    assert_eq!(row.action, action, "{row:?}");
    assert_eq!(row.actor_type, "Agent", "{row:?}");
    assert_eq!(row.actor_id, server, "the server is the actor: {row:?}");
    assert_eq!(row.cluster_id, cluster, "{row:?}");
    assert_eq!(row.resource_type, "Server", "{row:?}");
    assert_eq!(row.resource_id, Some(server), "{row:?}");
    assert_eq!(row.ip, None, "{row:?}");
    let metadata: serde_json::Value = serde_json::from_str(&row.metadata).expect("JSON metadata");
    assert_eq!(
        metadata,
        serde_json::json!({"serverId": server.to_string(), "clusterId": cluster.to_string()}),
        "ids only: {row:?}"
    );
    let whole = format!("{row:?}");
    for secret in secrets {
        assert!(
            secret.len() >= 6 && !whole.contains(secret),
            "`{secret}` is in the audit row: {whole}"
        );
    }
}

/// How many unified `otps` rows of `(otp_type, subject)` there are (0 or 1).
async fn unified(world: &World, otp_type: &str, subject: Uuid) -> i64 {
    world
        .count(&format!(
            "SELECT count(*) FROM otps WHERE otp_type = '{otp_type}' AND subject_id = '{subject}'"
        ))
        .await
}

/// The whole unified table but for the rows of `except`, as text, in a fixed order: what a
/// redemption must leave alone.
async fn other_otps(world: &World, except: &[(&str, Uuid)]) -> Vec<String> {
    let skip = except
        .iter()
        .map(|(t, s)| format!("(otp_type = '{t}' AND subject_id = '{s}')"))
        .collect::<Vec<_>>()
        .join(" OR ");
    let skip = if skip.is_empty() {
        "FALSE".to_string()
    } else {
        skip
    };
    world
        .db
        .query(
            &format!(
                "SELECT concat_ws('|', otp_type, subject_id, otp, expires_at, attempts) AS line \
                 FROM otps WHERE NOT ({skip}) ORDER BY otp_type, subject_id"
            ),
            &[],
        )
        .await
        .expect("read the unified otps")
        .iter()
        .map(|row| row.get::<_, String>("line"))
        .collect()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_full_enrolment_consumes_the_unified_code_and_writes_one_audit_row_per_step() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let main = world.id("c_main");
    let owner = world.id("owner");
    assert!(enrolment_rows(&world).await.is_empty(), "nothing before");

    // --- the web route writes both rows of the join code ----------------------------------
    let otp = world.http_join_otp("c_main").await;
    assert_eq!(unified(&world, "cluster_join", main).await, 1);
    let before = probe(&world, main, owner).await;
    assert_eq!(before.join_otps, 1);

    // --- JoinWithOtp: both rows gone, one `AgentEnrolled` row ------------------------------
    let join = client
        .join_with_otp(join_request(main, &otp))
        .await
        .expect("join with the OTP");
    let server: Uuid = join.server_id.parse().expect("a server id");
    let token = join.bootstrap_token.clone();
    let token_secret_part = token.rsplit(':').next().expect("a token").to_string();
    let after_join = probe(&world, main, owner).await;
    assert_eq!(after_join.join_otps, 0, "the legacy row is spent");
    assert_eq!(after_join.unified_otps, 0, "the unified row is spent too");
    let rows = enrolment_rows(&world).await;
    assert_eq!(actions(&rows), ["AgentEnrolled"], "{rows:?}");
    assert_row(
        &rows[0],
        "AgentEnrolled",
        server,
        main,
        &[&otp, &token, &token_secret_part],
    );

    // --- MintCert: one `AgentCertMinted` row, no secret in it ------------------------------
    let mint = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: token.clone(),
        })
        .await
        .expect("mint the certificate");
    let secret = mint.identity_secret_hex.clone();
    let rows = enrolment_rows(&world).await;
    assert_eq!(
        actions(&rows),
        ["AgentEnrolled", "AgentCertMinted"],
        "{rows:?}"
    );
    let leaks = [
        otp.as_str(),
        token.as_str(),
        token_secret_part.as_str(),
        secret.as_str(),
    ];
    assert_row(&rows[0], "AgentEnrolled", server, main, &leaks);
    assert_row(&rows[1], "AgentCertMinted", server, main, &leaks);

    // --- the agent's hello: admitted, and it writes no row of the three ---------------------
    let signed = sign_hello(
        default_hello(server),
        &secret,
        "00112233445566778899aabbccddeeff",
        datetime::unix_now(),
    );
    let agent = FakeAgent::connect_as(&ingress, signed, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    drop(agent);
    wait_offline(&hub, server).await;
    assert_eq!(
        enrolment_rows(&world).await.len(),
        2,
        "the hello writes none"
    );

    // the whole enrolment: no code of the cluster or of its servers is left in either table
    let end = probe(&world, main, owner).await;
    assert_eq!(
        (end.join_otps, end.reconnect_otps, end.unified_otps),
        (0, 0, 0)
    );

    // --- ReconnectWithOtp: both rows gone, one `AgentReconnected` row ------------------------
    let reconnect_otp = world.http_reconnect_otp("c_main", server).await;
    assert_eq!(unified(&world, "server_reconnect", server).await, 1);
    let reconnect = client
        .reconnect_with_otp(reconnect_request(server, &reconnect_otp))
        .await
        .expect("the reconnect OTP of the web route");
    assert_eq!(unified(&world, "server_reconnect", server).await, 0);
    let end = probe(&world, main, owner).await;
    assert_eq!((end.reconnect_otps, end.unified_otps), (0, 0));
    let rows = enrolment_rows(&world).await;
    assert_eq!(
        actions(&rows),
        ["AgentEnrolled", "AgentCertMinted", "AgentReconnected"],
        "{rows:?}"
    );
    assert_row(
        &rows[2],
        "AgentReconnected",
        server,
        main,
        &[&reconnect_otp, &reconnect.bootstrap_token],
    );

    // --- the second MintCert: one more row, one per mint ------------------------------------
    let again = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: reconnect.bootstrap_token.clone(),
        })
        .await
        .expect("mint again");
    let rows = enrolment_rows(&world).await;
    assert_eq!(
        actions(&rows),
        [
            "AgentEnrolled",
            "AgentCertMinted",
            "AgentReconnected",
            "AgentCertMinted"
        ],
        "{rows:?}"
    );
    let all_secrets = [
        otp.as_str(),
        token.as_str(),
        secret.as_str(),
        reconnect_otp.as_str(),
        reconnect.bootstrap_token.as_str(),
        again.identity_secret_hex.as_str(),
    ];
    for row in &rows {
        let action = row.action.clone();
        assert_row(row, &action, server, main, &all_secrets);
    }
    // the text of the whole table, not only the three actions: no secret anywhere in the log
    let everything = world
        .text("SELECT COALESCE(string_agg(a::text, E'\\n'), '') FROM audit_log a")
        .await;
    for leaked in [
        &secret,
        &again.identity_secret_hex,
        &reconnect.bootstrap_token,
    ] {
        assert!(
            !everything.contains(leaked.as_str()),
            "{leaked} is in audit_log"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_redemption_deletes_only_its_own_unified_row() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let other_cluster = world.id("c_other");
    let total = world.id("s_total");
    let s_other = world.id("s_other");

    // a join code for c_main and unrelated rows: another cluster's join code, another
    // server's reconnect code, and rows that share the SUBJECT but not the TYPE
    world.seed_join_otp("c_main", "111111", FUTURE).await;
    world.seed_join_otp("c_other", "222222", FUTURE).await;
    world.seed_reconnect_otp("s_other", "333333", FUTURE).await;
    world
        .exec(&format!(
            "INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES \
               ('server_reconnect', '{main}', '444444', {FUTURE}), \
               ('cluster_join', '{total}', '555555', {FUTURE}), \
               ('email_verify', '{main}', '666666', {FUTURE})"
        ))
        .await;
    let this = [("cluster_join", main)];
    let untouched = other_otps(&world, &this).await;
    assert_eq!(untouched.len(), 5, "{untouched:?}");

    client
        .join_with_otp(join_request(main, "111111"))
        .await
        .expect("the join");
    assert_eq!(unified(&world, "cluster_join", main).await, 0);
    assert_eq!(
        other_otps(&world, &this).await,
        untouched,
        "the join took no other unified row"
    );
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM cluster_join_otps WHERE cluster_id = '{other_cluster}'"
            ))
            .await,
        1,
        "nor another cluster's legacy row"
    );

    // the reconnect of s_total, with a code of its own and the same set of bystanders
    world.seed_reconnect_otp("s_total", "777777", FUTURE).await;
    let this = [("server_reconnect", total)];
    let untouched = other_otps(&world, &this).await;
    client
        .reconnect_with_otp(reconnect_request(total, "777777"))
        .await
        .expect("the reconnect");
    assert_eq!(unified(&world, "server_reconnect", total).await, 0);
    assert_eq!(
        other_otps(&world, &this).await,
        untouched,
        "the reconnect took no other unified row"
    );
    assert_eq!(unified(&world, "server_reconnect", s_other).await, 1);
    assert_eq!(unified(&world, "server_reconnect", main).await, 1);
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM server_reconnect_otps WHERE server_id = '{s_other}'"
            ))
            .await,
        1,
        "nor another server's legacy row"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refused_attempt_writes_no_audit_row_and_leaves_the_unified_row() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let total = world.id("s_total");

    // --- join: a wrong code, an expired code, a code of another cluster ----------------------
    world.seed_join_otp("c_main", "123456", FUTURE).await;
    world.seed_join_otp("c_other", "654321", FUTURE).await;
    let snapshot = other_otps(&world, &[]).await;
    let wrong = client
        .join_with_otp(join_request(main, "000000"))
        .await
        .expect_err("a wrong code");
    assert_eq!(status_text(&wrong), JOIN_REFUSAL);
    let foreign = client
        .join_with_otp(join_request(main, "654321"))
        .await
        .expect_err("the code of another cluster");
    assert_eq!(status_text(&foreign), JOIN_REFUSAL);
    world
        .seed_join_otp("c_main", "123456", "NOW() - interval '1 minute'")
        .await;
    let expired = client
        .join_with_otp(join_request(main, "123456"))
        .await
        .expect_err("an expired code");
    assert_eq!(status_text(&expired), JOIN_REFUSAL);
    assert_eq!(unified(&world, "cluster_join", main).await, 1);
    assert_eq!(
        unified(&world, "cluster_join", world.id("c_other")).await,
        1
    );
    assert!(
        enrolment_rows(&world).await.is_empty(),
        "no row for a refusal"
    );
    assert_eq!(
        world
            .count("SELECT count(*) FROM servers WHERE name = 'joiner-01'")
            .await,
        0
    );
    // the unified rows are exactly as seeded (the expired one was re-seeded: compare the other)
    let c_other_line = format!("cluster_join|{}|654321", world.id("c_other"));
    assert!(
        other_otps(&world, &[("cluster_join", main)])
            .await
            .iter()
            .any(|line| line.starts_with(&c_other_line)),
        "{snapshot:?}"
    );

    // --- reconnect: a wrong code, an expired code, a server that does not exist ---------------
    world.seed_reconnect_otp("s_total", "135790", FUTURE).await;
    let wrong = client
        .reconnect_with_otp(reconnect_request(total, "000000"))
        .await
        .expect_err("a wrong code");
    assert_eq!(status_text(&wrong), RECONNECT_REFUSAL);
    let nobody = client
        .reconnect_with_otp(reconnect_request(Uuid::new_v4(), "135790"))
        .await
        .expect_err("a server that does not exist");
    assert_eq!(status_text(&nobody), RECONNECT_REFUSAL);
    world
        .seed_reconnect_otp("s_total", "135790", "NOW() - interval '1 minute'")
        .await;
    let expired = client
        .reconnect_with_otp(reconnect_request(total, "135790"))
        .await
        .expect_err("an expired code");
    assert_eq!(status_text(&expired), RECONNECT_REFUSAL);
    assert_eq!(unified(&world, "server_reconnect", total).await, 1);
    assert!(
        enrolment_rows(&world).await.is_empty(),
        "no row for a refusal"
    );

    // --- mint: a token nobody issued, one that names a server that is gone ---------------------
    let secrets_before = world
        .count("SELECT count(*) FROM servers WHERE identity_secret IS NOT NULL")
        .await;
    let unknown = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: format!("{total}:{}", Uuid::new_v4().simple()),
        })
        .await
        .expect_err("a token nobody issued");
    assert_eq!(unknown.code(), tonic::Code::Unauthenticated);
    world.seed_join_otp("c_main", "246810", FUTURE).await;
    let join = client
        .join_with_otp(join_request(main, "246810"))
        .await
        .expect("a join, for its token");
    let gone: Uuid = join.server_id.parse().unwrap();
    world
        .exec(&format!("DELETE FROM servers WHERE id = '{gone}'"))
        .await;
    let refused = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: join.bootstrap_token,
        })
        .await
        .expect_err("a token of a server that does not exist");
    assert_eq!(refused.code(), tonic::Code::NotFound, "{refused:?}");
    assert_eq!(
        actions(&enrolment_rows(&world).await),
        ["AgentEnrolled"],
        "the join's row only: no row for the refused mint"
    );
    assert_eq!(
        world
            .count("SELECT count(*) FROM servers WHERE identity_secret IS NOT NULL")
            .await,
        secrets_before,
        "no secret was stored"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_call_whose_audit_row_cannot_be_written_changes_nothing() {
    // The row and the redemption are ONE statement: when the row cannot be written (a trigger
    // that raises an error on `audit_log`), the code is NOT spent (the legacy and the unified
    // row stay, no server is made), the secret is NOT stored and the token comes back; once the
    // fault is gone the same code and the same token work, once, with one row each.
    let world = World::create().await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    let total = world.id("s_total");

    // --- join ----------------------------------------------------------------------------------
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let before = probe(&world, main, owner).await;
    plant_fault(&world, "audit_log", "INSERT", STATEMENT_ERROR).await;
    let status = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect_err("the row cannot be written");
    assert_eq!(status_text(&status), DB_FAILURE);
    let after = probe(&world, main, owner).await;
    assert_eq!(after.servers, before.servers, "no server");
    assert_eq!(
        (after.join_otps, after.unified_otps),
        (1, 1),
        "the code is not spent"
    );
    assert!(enrolment_rows(&world).await.is_empty());
    remove_fault(&world, "audit_log").await;
    world.exec("DROP SEQUENCE IF EXISTS fault_fired").await;
    let join = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect("the unspent code joins");
    let server: Uuid = join.server_id.parse().unwrap();
    assert_eq!(actions(&enrolment_rows(&world).await), ["AgentEnrolled"]);

    // --- mint: the secret is not stored, the token comes back ---------------------------------
    plant_fault(&world, "audit_log", "INSERT", STATEMENT_ERROR).await;
    let status = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: join.bootstrap_token.clone(),
        })
        .await
        .expect_err("the row cannot be written");
    assert_eq!(status.code(), tonic::Code::Internal, "{status:?}");
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM servers WHERE id = '{server}' AND identity_secret IS NOT NULL"
            ))
            .await,
        0,
        "the secret was not stored"
    );
    assert_eq!(actions(&enrolment_rows(&world).await), ["AgentEnrolled"]);
    remove_fault(&world, "audit_log").await;
    world.exec("DROP SEQUENCE IF EXISTS fault_fired").await;
    client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: join.bootstrap_token.clone(),
        })
        .await
        .expect("the token that came back mints");
    assert_eq!(
        actions(&enrolment_rows(&world).await),
        ["AgentEnrolled", "AgentCertMinted"]
    );

    // --- reconnect ------------------------------------------------------------------------------
    world.seed_reconnect_otp("s_total", "999999", FUTURE).await;
    plant_fault(&world, "audit_log", "INSERT", STATEMENT_ERROR).await;
    let status = client
        .reconnect_with_otp(reconnect_request(total, "999999"))
        .await
        .expect_err("the row cannot be written");
    assert_eq!(status_text(&status), DB_FAILURE);
    assert_eq!(unified(&world, "server_reconnect", total).await, 1);
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM server_reconnect_otps WHERE server_id = '{total}'"
            ))
            .await,
        1,
        "the code is not spent"
    );
    assert_eq!(enrolment_rows(&world).await.len(), 2);
    remove_fault(&world, "audit_log").await;
    client
        .reconnect_with_otp(reconnect_request(total, "999999"))
        .await
        .expect("the unspent code reconnects");
    assert_eq!(unified(&world, "server_reconnect", total).await, 0);
    assert_eq!(
        actions(&enrolment_rows(&world).await),
        ["AgentEnrolled", "AgentCertMinted", "AgentReconnected"]
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_mint_whose_secret_cannot_be_stored_writes_no_audit_row() {
    // the secret's column is gone: the statement fails, so there is no row to read the audit
    // from, and the call answers the persist failure with the token given back
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    world.seed_join_otp("c_main", "246810", FUTURE).await;
    let join = client
        .join_with_otp(join_request(world.id("c_main"), "246810"))
        .await
        .expect("a join, for its token");
    world
        .exec("ALTER TABLE servers RENAME COLUMN identity_secret TO identity_secret_gone")
        .await;
    let status = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: join.bootstrap_token,
        })
        .await
        .expect_err("the secret cannot be stored");
    assert_eq!(status.code(), tonic::Code::Internal, "{status:?}");
    assert_eq!(
        actions(&enrolment_rows(&world).await),
        ["AgentEnrolled"],
        "the join's row only: no row for the mint"
    );
}
