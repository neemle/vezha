//! VEZHA-167: the join and reconnect redemptions also consume the unified `otps` row, and a
//! successful JoinWithOtp, ReconnectWithOtp and MintCert each write ONE `audit_log` row
//! (database tier, over the real Enrollment and AgentControl servers).
//!
//! * `AgentEnroll` (JoinWithOtp), `AgentReconnect` (ReconnectWithOtp) and `AgentCertMint`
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
const ENROLMENT_ACTIONS: &str = "('AgentEnroll', 'AgentReconnect', 'AgentCertMint')";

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

    // --- JoinWithOtp: both rows gone, one `AgentEnroll` row ------------------------------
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
    assert_eq!(actions(&rows), ["AgentEnroll"], "{rows:?}");
    assert_row(
        &rows[0],
        "AgentEnroll",
        server,
        main,
        &[&otp, &token, &token_secret_part],
    );

    // --- MintCert: one `AgentCertMint` row, no secret in it ------------------------------
    let mint = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: token.clone(),
            ..Default::default()
        })
        .await
        .expect("mint the certificate");
    let secret = mint.identity_secret_hex.clone();
    let rows = enrolment_rows(&world).await;
    assert_eq!(actions(&rows), ["AgentEnroll", "AgentCertMint"], "{rows:?}");
    let leaks = [
        otp.as_str(),
        token.as_str(),
        token_secret_part.as_str(),
        secret.as_str(),
    ];
    assert_row(&rows[0], "AgentEnroll", server, main, &leaks);
    assert_row(&rows[1], "AgentCertMint", server, main, &leaks);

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

    // --- ReconnectWithOtp: both rows gone, one `AgentReconnect` row ------------------------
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
        ["AgentEnroll", "AgentCertMint", "AgentReconnect"],
        "{rows:?}"
    );
    assert_row(
        &rows[2],
        "AgentReconnect",
        server,
        main,
        &[&reconnect_otp, &reconnect.bootstrap_token],
    );

    // --- the second MintCert: one more row, one per mint ------------------------------------
    let again = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: reconnect.bootstrap_token.clone(),
            ..Default::default()
        })
        .await
        .expect("mint again");
    let rows = enrolment_rows(&world).await;
    assert_eq!(
        actions(&rows),
        [
            "AgentEnroll",
            "AgentCertMint",
            "AgentReconnect",
            "AgentCertMint"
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
            ..Default::default()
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
            ..Default::default()
        })
        .await
        .expect_err("a token of a server that does not exist");
    // VEZHA-168: the token row went with the server (the cascade), so the refusal is the one of
    // any token that cannot be used, not the server lookup's `NotFound`
    assert_eq!(refused.code(), tonic::Code::Unauthenticated, "{refused:?}");
    assert_eq!(
        actions(&enrolment_rows(&world).await),
        ["AgentEnroll"],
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
    assert_eq!(actions(&enrolment_rows(&world).await), ["AgentEnroll"]);

    // --- mint: the secret is not stored, the token comes back ---------------------------------
    plant_fault(&world, "audit_log", "INSERT", STATEMENT_ERROR).await;
    let status = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: join.bootstrap_token.clone(),
            ..Default::default()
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
    assert_eq!(actions(&enrolment_rows(&world).await), ["AgentEnroll"]);
    remove_fault(&world, "audit_log").await;
    world.exec("DROP SEQUENCE IF EXISTS fault_fired").await;
    client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: join.bootstrap_token.clone(),
            ..Default::default()
        })
        .await
        .expect("the token that came back mints");
    assert_eq!(
        actions(&enrolment_rows(&world).await),
        ["AgentEnroll", "AgentCertMint"]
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
        ["AgentEnroll", "AgentCertMint", "AgentReconnect"]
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
            ..Default::default()
        })
        .await
        .expect_err("the secret cannot be stored");
    assert_eq!(status.code(), tonic::Code::Internal, "{status:?}");
    assert_eq!(
        actions(&enrolment_rows(&world).await),
        ["AgentEnroll"],
        "the join's row only: no row for the mint"
    );
}

// ---------------------------------------------------------------------------
// VEZHA-167 QA
// ---------------------------------------------------------------------------

/// Every `audit_log` row of the whole table as text (all columns, so an address, a user agent or
/// any other column would show), for the search of a secret.
async fn whole_audit_log(world: &World) -> String {
    world
        .text("SELECT COALESCE(string_agg(a::text, E'\\n'), '') FROM audit_log a")
        .await
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_join_that_lost_its_code_to_a_new_mint_deletes_no_unified_row_and_writes_no_row() {
    // The unified delete is conditioned on the CLAIM of the code, not on the cluster: a join
    // that compared the old code and then found the stored code replaced (the web route minted a
    // new one: both rows) claims nothing, so the NEW unified row stays and no audit row is
    // written. (A data-modifying CTE runs whether or not it is referenced: this proves that the
    // `claimed` subquery is what keeps it from running.)
    let world = World::create().await;
    let url = world.app.db.as_ref().unwrap().url().to_string();
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let before = probe(&world, main, owner).await;
    let locker = connect_postgres(&url, "qa167-code-row-locker")
        .await
        .expect("a lock connection");
    locker
        .batch_execute(&format!(
            "BEGIN; SELECT 1 FROM cluster_join_otps WHERE cluster_id = '{main}' FOR KEY SHARE;"
        ))
        .await
        .expect("lock the code's row");
    let join = {
        let client = client.clone();
        tokio::spawn(async move { client.join_with_otp(join_request(main, "222222")).await })
    };
    wait_for_the_redeem_to_wait(&world).await;
    locker
        .batch_execute(&format!(
            "UPDATE cluster_join_otps SET otp = '333333' WHERE cluster_id = '{main}'; \
             UPDATE otps SET otp = '333333' WHERE otp_type = 'cluster_join' AND subject_id = '{main}'; \
             COMMIT"
        ))
        .await
        .expect("a new code is minted while the join waits");
    let refused = within("the held join", LOADED_STEP, join)
        .await
        .expect("task")
        .expect_err("the stored code is not the one that was compared");
    assert_eq!(status_text(&refused), JOIN_REFUSAL);
    let after = probe(&world, main, owner).await;
    assert_eq!(after.servers, before.servers, "no server");
    assert_eq!(
        (after.join_otps, after.unified_otps),
        (1, 1),
        "both rows kept"
    );
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM otps WHERE otp_type = 'cluster_join' \
                 AND subject_id = '{main}' AND otp = '333333'"
            ))
            .await,
        1,
        "the new code's unified row is the one that stays"
    );
    assert!(enrolment_rows(&world).await.is_empty(), "no audit row");
    // the new code works, once, and takes both rows with it
    let joined = client
        .join_with_otp(join_request(main, "333333"))
        .await
        .expect("the new code joins");
    let server: Uuid = joined.server_id.parse().unwrap();
    let end = probe(&world, main, owner).await;
    assert_eq!((end.join_otps, end.unified_otps), (0, 0));
    let rows = enrolment_rows(&world).await;
    assert_eq!(actions(&rows), ["AgentEnroll"], "{rows:?}");
    assert_row(&rows[0], "AgentEnroll", server, main, &["222222", "333333"]);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn parallel_joins_with_one_code_make_one_server_and_one_audit_row() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let before = probe(&world, main, owner).await;
    let calls: Vec<_> = (0..8)
        .map(|_| {
            let client = client.clone();
            tokio::spawn(async move { client.join_with_otp(join_request(main, "222222")).await })
        })
        .collect();
    let mut won = Vec::new();
    for call in calls {
        match within("a parallel join", LOADED_STEP, call)
            .await
            .expect("task")
        {
            Ok(response) => won.push(response),
            Err(status) => assert_eq!(status_text(&status), JOIN_REFUSAL),
        }
    }
    assert_eq!(won.len(), 1, "exactly one join wins the code");
    let server: Uuid = won[0].server_id.parse().unwrap();
    let after = probe(&world, main, owner).await;
    assert_eq!(after.servers - before.servers, 1, "one server");
    assert_eq!((after.join_otps, after.unified_otps), (0, 0));
    let rows = enrolment_rows(&world).await;
    assert_eq!(actions(&rows), ["AgentEnroll"], "one audit row: {rows:?}");
    assert_row(&rows[0], "AgentEnroll", server, main, &["222222"]);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn parallel_reconnects_with_one_code_write_one_row_per_success() {
    // The reconnect redemption is not claim-gated (before VEZHA-167 too: the legacy row was
    // deleted by an unconditional DELETE after a check that only compared), so several parallel
    // reconnects with one code can ALL succeed, each with its own bootstrap token. What this
    // pins: the audit rows are the successes (one each, never more, never fewer), both code rows
    // are gone, and no row appears for a refusal.
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    let total = world.id("s_total");
    world.seed_reconnect_otp("s_total", "135790", FUTURE).await;
    let calls: Vec<_> = (0..6)
        .map(|_| {
            let client = client.clone();
            tokio::spawn(async move {
                client
                    .reconnect_with_otp(reconnect_request(total, "135790"))
                    .await
            })
        })
        .collect();
    let mut tokens = Vec::new();
    for call in calls {
        match within("a parallel reconnect", LOADED_STEP, call)
            .await
            .expect("task")
        {
            Ok(response) => tokens.push(response.bootstrap_token),
            Err(status) => assert_eq!(status_text(&status), RECONNECT_REFUSAL),
        }
    }
    assert!(!tokens.is_empty(), "at least one reconnect succeeds");
    let rows = enrolment_rows(&world).await;
    assert_eq!(rows.len(), tokens.len(), "one row per success: {rows:?}");
    for row in &rows {
        assert_row(row, "AgentReconnect", total, main, &["135790"]);
    }
    let end = probe(&world, main, owner).await;
    assert_eq!(
        (
            end.reconnect_otps,
            unified(&world, "server_reconnect", total).await
        ),
        (0, 0)
    );
    let log = whole_audit_log(&world).await;
    for token in &tokens {
        assert!(!log.contains(token.as_str()), "a token is in audit_log");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_audit_table_that_rejects_the_row_by_constraint_answers_the_uniform_failure() {
    // Not only a planted trigger: a CHECK constraint and a NOT NULL column that the insert does
    // not fill (what a later schema change could do) fail the redemption with the ONE database
    // failure text of every other failing statement: nothing in the answer names the audit log,
    // the constraint or the column, so it is no new oracle; and nothing is spent or stored.
    let world = World::create().await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    let total = world.id("s_total");
    for (add, drop) in [
        (
            "ALTER TABLE audit_log ADD CONSTRAINT qa167_never CHECK (actor_type <> 'Agent') NOT VALID",
            "ALTER TABLE audit_log DROP CONSTRAINT qa167_never",
        ),
        (
            "ALTER TABLE audit_log ADD COLUMN qa167_required TEXT NOT NULL DEFAULT 'x'; \
             ALTER TABLE audit_log ALTER COLUMN qa167_required DROP DEFAULT",
            "ALTER TABLE audit_log DROP COLUMN qa167_required",
        ),
    ] {
        world.seed_join_otp("c_main", "222222", FUTURE).await;
        world.seed_reconnect_otp("s_total", "999999", FUTURE).await;
        let before = probe(&world, main, owner).await;
        world.exec(add).await;
        let join = client
            .join_with_otp(join_request(main, "222222"))
            .await
            .expect_err("the row is rejected");
        assert_eq!(status_text(&join), DB_FAILURE, "{add}");
        let reconnect = client
            .reconnect_with_otp(reconnect_request(total, "999999"))
            .await
            .expect_err("the row is rejected");
        assert_eq!(status_text(&reconnect), DB_FAILURE, "{add}");
        for text in [status_text(&join), status_text(&reconnect)] {
            let text = text.to_lowercase();
            assert!(
                !["audit", "constraint", "violat", "qa167", "null"]
                    .iter()
                    .any(|word| text.contains(word)),
                "{text}"
            );
        }
        let after = probe(&world, main, owner).await;
        assert_eq!(after.servers, before.servers, "no server");
        assert_eq!(
            (
                after.join_otps,
                unified(&world, "cluster_join", main).await,
                after.reconnect_otps
            ),
            (1, 1, 1),
            "no code is spent"
        );
        assert_eq!(
            unified(&world, "server_reconnect", total).await,
            1,
            "the unified reconnect row stays"
        );
        world.exec(drop).await;
        assert!(enrolment_rows(&world).await.is_empty());
        // the same codes work once the table accepts the rows again
        client
            .join_with_otp(join_request(main, "222222"))
            .await
            .expect("the unspent join code works");
        client
            .reconnect_with_otp(reconnect_request(total, "999999"))
            .await
            .expect("the unspent reconnect code works");
        assert_eq!(enrolment_rows(&world).await.len(), 2);
        world
            .exec("DELETE FROM audit_log WHERE action IN ('AgentEnroll', 'AgentReconnect')")
            .await;
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_mint_audit_failure_by_constraint_gives_the_token_back_and_stores_no_secret() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    world.seed_join_otp("c_main", "246810", FUTURE).await;
    let join = client
        .join_with_otp(join_request(world.id("c_main"), "246810"))
        .await
        .expect("a join, for its token");
    let server: Uuid = join.server_id.parse().unwrap();
    world
        .exec("ALTER TABLE audit_log ADD CONSTRAINT qa167_never CHECK (actor_type <> 'Agent') NOT VALID")
        .await;
    let status = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: join.bootstrap_token.clone(),
            ..Default::default()
        })
        .await
        .expect_err("the row is rejected");
    assert_eq!(status.code(), tonic::Code::Internal);
    assert_eq!(status.message(), "[0x000C0012] persist identity secret");
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM servers WHERE id = '{server}' AND identity_secret IS NOT NULL"
            ))
            .await,
        0,
        "no secret stored"
    );
    world
        .exec("ALTER TABLE audit_log DROP CONSTRAINT qa167_never")
        .await;
    // the token came back (VEZHA-252): the same token mints once the table accepts the row
    let minted = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: join.bootstrap_token.clone(),
            ..Default::default()
        })
        .await
        .expect("the returned token mints");
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM servers WHERE id = '{server}' AND identity_secret IS NOT NULL"
            ))
            .await,
        1
    );
    let rows = enrolment_rows(&world).await;
    assert_eq!(actions(&rows), ["AgentEnroll", "AgentCertMint"], "{rows:?}");
    assert!(
        !whole_audit_log(&world)
            .await
            .contains(&minted.identity_secret_hex)
    );
}

/// One statement of the backend whose text starts with `prefix` waits for a lock (the pair of
/// `wait_for_the_redeem_to_wait`, for the reconnect and the mint statements).
async fn wait_for_a_statement_to_wait(world: &World, prefix: &str) {
    until_progress(
        "the statement to wait for a lock",
        NO_PROGRESS,
        PROGRESS_CAP,
        || async move {
            let waiting = world
                .count(&format!(
                    "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
                     AND wait_event_type = 'Lock' AND query LIKE '{prefix}%'"
                ))
                .await;
            if waiting == 1 {
                Observed::Done(())
            } else {
                Observed::Pending(format!("{waiting} statement(s) waiting for a lock"))
            }
        },
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_reconnect_that_meets_a_cluster_deletion_takes_the_cluster_lock_first_and_no_cycle_forms()
{
    // The audit row of the reconnect has a foreign key to the cluster, so the statement needs the
    // cluster's row; a deletion of the cluster holds it (FOR UPDATE) and then cascades to the
    // server and its reconnect code. If the statement took the code's row first and the cluster's
    // second, the two would wait for each other and Postgres would end the cycle after 1 s by
    // aborting one of them (the join's redeem had this, VEZHA-166 TL). The statement locks the
    // cluster FIRST, like the deletion does.
    let world = World::create().await;
    let url = world.app.db.as_ref().unwrap().url().to_string();
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let total = world.id("s_total");
    world.seed_reconnect_otp("s_total", "999999", FUTURE).await;
    let deleter = connect_postgres(&url, "qa167-cluster-deleter")
        .await
        .expect("connection");
    deleter
        .batch_execute(&format!(
            "BEGIN; SELECT 1 FROM clusters WHERE id = '{main}' FOR UPDATE;"
        ))
        .await
        .expect("the deletion holds the cluster row");
    let reconnect = {
        let client = client.clone();
        tokio::spawn(async move {
            client
                .reconnect_with_otp(reconnect_request(total, "999999"))
                .await
        })
    };
    wait_for_a_statement_to_wait(&world, "WITH consumed AS").await;
    let started = std::time::Instant::now();
    within(
        "the cascade of the deletion",
        STEP,
        deleter.batch_execute(&format!(
            "DELETE FROM server_reconnect_otps WHERE server_id = '{total}'"
        )),
    )
    .await
    .expect("the cascade is not a deadlock victim");
    assert!(
        started.elapsed() < Duration::from_millis(800),
        "the cascade did not wait for a lock cycle to be broken ({:?})",
        started.elapsed()
    );
    deleter
        .batch_execute("ROLLBACK")
        .await
        .expect("end of the deletion");
    within("the reconnect", LOADED_STEP, reconnect)
        .await
        .expect("task")
        .expect("the reconnect succeeds once the deletion ended");
    assert_eq!(enrolment_rows(&world).await.len(), 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_mint_that_meets_a_cluster_deletion_takes_the_cluster_lock_first_and_no_cycle_forms() {
    // The same for the store of the identity secret: its audit row needs the cluster's row, the
    // deletion's cascade needs the server's row.
    let world = World::create().await;
    let url = world.app.db.as_ref().unwrap().url().to_string();
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    world.seed_join_otp("c_main", "246810", FUTURE).await;
    let join = client
        .join_with_otp(join_request(main, "246810"))
        .await
        .expect("a join, for its token");
    let server: Uuid = join.server_id.parse().unwrap();
    let deleter = connect_postgres(&url, "qa167-cluster-deleter")
        .await
        .expect("connection");
    deleter
        .batch_execute(&format!(
            "BEGIN; SELECT 1 FROM clusters WHERE id = '{main}' FOR UPDATE;"
        ))
        .await
        .expect("the deletion holds the cluster row");
    let mint = {
        let client = client.clone();
        let token = join.bootstrap_token.clone();
        tokio::spawn(async move {
            client
                .mint_cert(grpc::MintCertRequest {
                    bootstrap_token: token,
                    ..Default::default()
                })
                .await
        })
    };
    wait_for_a_statement_to_wait(&world, "WITH upd AS").await;
    let started = std::time::Instant::now();
    within(
        "the cascade of the deletion",
        STEP,
        deleter.batch_execute(&format!("DELETE FROM servers WHERE id = '{server}'")),
    )
    .await
    .expect("the cascade is not a deadlock victim");
    assert!(
        started.elapsed() < Duration::from_millis(800),
        "the cascade did not wait for a lock cycle to be broken ({:?})",
        started.elapsed()
    );
    deleter
        .batch_execute("ROLLBACK")
        .await
        .expect("end of the deletion");
    within("the mint", LOADED_STEP, mint)
        .await
        .expect("task")
        .expect("the mint succeeds once the deletion ended");
    assert_eq!(
        actions(&enrolment_rows(&world).await),
        ["AgentEnroll", "AgentCertMint"]
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_reconnect_that_meets_a_server_deletion_forms_no_lock_cycle() {
    // `DELETE_SERVER_SQL` (VEZHA-68) locks the server's row, deletes the server's `server_reconnect`
    // row of the unified `otps` table, and only at the end of the statement does the cascade
    // reach the per-table code: unified row first, per-table row second. The reconnect redemption
    // deletes both codes too. The executor runs the data-modifying steps that nothing reads in the
    // REVERSE order of their definition, so `spent_unified` (before `consumed` in the text) takes
    // the unified row first and the per-table row second, the order of the deletion; if the two
    // were swapped, the two statements would wait for each other and Postgres would end the cycle
    // after 1 s by aborting one of them (VEZHA-167 TL: planted by swapping the two steps of
    // `CONSUME_RECONNECT_OTP_SQL`). The test plays the deletion's steps one by one.
    let world = World::create().await;
    let url = world.app.db.as_ref().unwrap().url().to_string();
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let total = world.id("s_total");
    world.seed_reconnect_otp("s_total", "999999", FUTURE).await;
    let deleter = connect_postgres(&url, "tl167-server-deleter")
        .await
        .expect("connection");
    // the steps of the deletion, in the order of its statement, up to the cascade
    deleter
        .batch_execute(&format!(
            "BEGIN; SELECT 1 FROM servers WHERE id = '{total}' FOR UPDATE; \
             DELETE FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = '{total}';"
        ))
        .await
        .expect("the deletion holds the server row and the unified code");
    let reconnect = {
        let client = client.clone();
        tokio::spawn(async move {
            client
                .reconnect_with_otp(reconnect_request(total, "999999"))
                .await
        })
    };
    wait_for_a_statement_to_wait(&world, "WITH consumed AS").await;
    let started = std::time::Instant::now();
    within(
        "the cascade of the deletion",
        STEP,
        deleter.batch_execute(&format!(
            "DELETE FROM server_reconnect_otps WHERE server_id = '{total}'"
        )),
    )
    .await
    .expect("the cascade is not a deadlock victim");
    assert!(
        started.elapsed() < Duration::from_millis(800),
        "the cascade did not wait for a lock cycle to be broken ({:?})",
        started.elapsed()
    );
    deleter
        .batch_execute(&format!("DELETE FROM servers WHERE id = '{total}'; COMMIT"))
        .await
        .expect("end of the deletion");
    // the reconnect decided (its snapshot) before the deletion committed, so it ends as a
    // redemption of a server that is just gone (its row, if any, names that server): the point
    // is that it ends and that nothing waited for a broken cycle
    let _ = within("the reconnect", LOADED_STEP, reconnect)
        .await
        .expect("task");
    assert!(enrolment_rows(&world).await.len() <= 1);
}
