//! VEZHA-29 S-RAW-3: the contract suite of the MCP store port (`vezha_application::testing::port_contract_mcp_store`), the same text
//! that runs against the in-memory double in the application crate, run against the REAL adapter (`PgMcpStore`) on a database of its own
//! (the baseline schema, `common::favorites_db`). A double and an adapter that disagree on one line of it are a bug in one of them.
//! Database tier (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`).
//!
//! Then the adapter's own facts that the port does not express:
//!
//! * the units are ATOMIC: a mint, a revoke, a revoke-all and a change of settings whose AUDIT row cannot be written (a planted trigger on
//!   `audit_log`) change nothing and fail at `Step::Audit`; a unit whose later statement fails takes its audit row with it;
//! * a read that GATES access never turns a failure into an answer: with the sessions of its pool killed under it, every answer of
//!   `find_token_by_hash`, `load_call_facts`, `is_explicit_owner` and `explicit_role` is the true one or an error, never another answer;
//! * the per-cluster lock: sixteen concurrent mints under a cap of five store exactly five.
//!
//! (The text and the plans of the statements are `mcp_store_plans.rs`.)
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use common::mcp_db::RealMcpFixture;
use diesel_async::SimpleAsyncConnection;
use uuid::Uuid;
use vezha_adapter_postgres::PgMcpStore;
use vezha_application::RepoError;
use vezha_application::mcp_store::{
    AdminAuditRow, AuditRow, McpStore, MintOutcome, MintToken, NewToken, SettingsVerdict, Step,
    TokenBrief,
};
use vezha_application::testing::{McpFixture, McpServerSpec, port_contract_mcp_store};

async fn world(db: &FavoritesDb) -> (Arc<PgMcpStore>, RealMcpFixture) {
    let store = Arc::new(PgMcpStore::new(db.pool(8)));
    let fixture = RealMcpFixture::connect(db.url()).await;
    (store, fixture)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_postgres_adapter_passes_the_mcp_store_contract() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fixture) = world(&db).await;
    port_contract_mcp_store(store.as_ref(), &fixture).await;
}

fn row(cluster: Uuid, actor: Uuid, action: &str, resource: Option<Uuid>) -> AdminAuditRow {
    AdminAuditRow {
        cluster_id: cluster,
        actor_id: actor,
        action: action.to_string(),
        resource_type: "McpToken".to_string(),
        resource_id: resource,
        metadata_json: r#"{"k":"v"}"#.to_string(),
        ip: None,
    }
}

fn token(cluster: Uuid, user: Uuid, n: u8) -> NewToken {
    NewToken {
        id: Uuid::new_v4(),
        cluster_id: cluster,
        created_by: user,
        name: format!("t{n}"),
        prefix: format!("vzm_{n}"),
        hash: vec![n; 32],
        ttl_secs: 3600,
    }
}

async fn plant(db: &FavoritesDb, sql: &str) {
    let mut probe = db.connection().await;
    probe.batch_execute(sql).await.expect("plant");
}

const FAIL_AUDIT: &str = "CREATE FUNCTION sraw3_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted' USING ERRCODE = 'P0001'; END $$; \
     CREATE TRIGGER sraw3_fail_audit BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION sraw3_fail();";

/// The audit row is part of the unit (VEZHA-25 A4: "the row and the change commit together or not at all"): a row that cannot be written
/// stops the mint, the revoke, the revoke-all and the change of settings, each at `Step::Audit`, and leaves everything as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_unit_whose_audit_row_cannot_be_written_changes_nothing() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let server = fx.server(cluster, &McpServerSpec::named("web-01")).await;
    // a live token to revoke, minted before the plant
    let live = token(cluster, owner, 1);
    let audit = row(cluster, owner, "McpTokenCreate", Some(live.id));
    assert!(matches!(
        store
            .mint_token(MintToken {
                token: &live,
                servers: &[server],
                max_active: 20,
                audit: &audit
            })
            .await
            .unwrap(),
        MintOutcome::Minted(_)
    ));
    plant(&db, FAIL_AUDIT).await;

    // the mint
    let refused = token(cluster, owner, 2);
    let failed = store
        .mint_token(MintToken {
            token: &refused,
            servers: &[server],
            max_active: 20,
            audit: &row(cluster, owner, "McpTokenCreate", Some(refused.id)),
        })
        .await
        .expect_err("the mint went through without its audit row");
    assert_eq!(failed.step, Step::Audit, "{failed}");
    assert!(
        store
            .find_token_by_hash(&refused.hash)
            .await
            .unwrap()
            .is_none(),
        "the token of a mint whose audit row failed is stored"
    );
    assert_eq!(
        store.list_grants(cluster).await.unwrap().len(),
        1,
        "a grant was stored"
    );

    // the revoke
    let failed = store
        .revoke_token(cluster, live.id, owner, "r", &|_: &TokenBrief| {
            row(cluster, owner, "McpTokenRevoke", Some(live.id))
        })
        .await
        .expect_err("the revoke went through without its audit row");
    assert_eq!(failed.step, Step::Audit);
    assert!(
        !store
            .find_token_by_hash(&live.hash)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );

    // the revoke-all
    let failed = store
        .revoke_all_tokens(cluster, owner, "r", &|_: &[Uuid]| {
            row(cluster, owner, "McpRevokeAll", Some(cluster))
        })
        .await
        .expect_err("the revoke-all went through without its audit row");
    assert_eq!(failed.step, Step::Audit);
    assert!(
        !store
            .find_token_by_hash(&live.hash)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );

    // the change of settings: the verdict said apply, the audit row failed: no settings row
    let failed = store
        .change_server_settings(cluster, server, "mcp_fs_v1", &|_: &_| {
            SettingsVerdict::Apply {
                audits: vec![row(cluster, owner, "McpServerModeSet", Some(server))],
                mode: "read".to_string(),
                full_for_secs: None,
                roots_json: Some("[\"/a\"]".to_string()),
                updated_by: owner,
            }
        })
        .await
        .expect_err("the change went through without its audit row");
    assert_eq!(failed.step, Step::Audit);
    let settings = store
        .server_mcp(cluster, server, "mcp_fs_v1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (settings.mode.as_str(), settings.roots_json.as_str()),
        ("off", "[]")
    );
}

/// The converse: the audit row is written, a LATER statement of the unit fails, and the row goes with it (a planted trigger refuses the
/// token insert, the revoke update, the settings upsert).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_unit_whose_change_fails_takes_its_audit_row_with_it() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let server = fx.server(cluster, &McpServerSpec::named("web-01")).await;
    let live = token(cluster, owner, 1);
    store
        .mint_token(MintToken {
            token: &live,
            servers: &[server],
            max_active: 20,
            audit: &row(cluster, owner, "McpTokenCreate", Some(live.id)),
        })
        .await
        .unwrap();
    let rows_before = fx.audit(cluster).await.len();
    plant(
        &db,
        "CREATE FUNCTION sraw3_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted' USING ERRCODE = 'P0001'; END $$; \
         CREATE TRIGGER sraw3_fail_tokens BEFORE INSERT OR UPDATE ON mcp_tokens FOR EACH ROW EXECUTE FUNCTION sraw3_fail(); \
         CREATE TRIGGER sraw3_fail_settings BEFORE INSERT OR UPDATE ON server_mcp_settings FOR EACH ROW EXECUTE FUNCTION sraw3_fail();",
    )
    .await;
    let second = token(cluster, owner, 2);
    let failed = store
        .mint_token(MintToken {
            token: &second,
            servers: &[server],
            max_active: 20,
            audit: &row(cluster, owner, "McpTokenCreate", Some(second.id)),
        })
        .await
        .expect_err("the token insert was refused");
    assert_eq!(failed.step, Step::InsertToken, "{failed}");
    let failed = store
        .revoke_token(cluster, live.id, owner, "r", &|_: &TokenBrief| {
            row(cluster, owner, "McpTokenRevoke", Some(live.id))
        })
        .await
        .expect_err("the revoke was refused");
    assert_eq!(failed.step, Step::Revoke, "{failed}");
    let failed = store
        .revoke_all_tokens(cluster, owner, "r", &|_: &[Uuid]| {
            row(cluster, owner, "McpRevokeAll", Some(cluster))
        })
        .await
        .expect_err("the revoke-all was refused");
    assert_eq!(failed.step, Step::RevokeAll, "{failed}");
    let failed = store
        .change_server_settings(cluster, server, "mcp_fs_v1", &|_: &_| {
            SettingsVerdict::Apply {
                audits: vec![row(cluster, owner, "McpServerModeSet", Some(server))],
                mode: "read".to_string(),
                full_for_secs: None,
                roots_json: None,
                updated_by: owner,
            }
        })
        .await
        .expect_err("the settings write was refused");
    assert_eq!(failed.step, Step::WriteSettings, "{failed}");
    assert_eq!(
        fx.audit(cluster).await.len(),
        rows_before,
        "the audit rows of the units that failed stayed"
    );
    assert!(
        !store
            .find_token_by_hash(&live.hash)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
}

/// Two mints race for the last place under the cap: the per-cluster advisory lock makes one of them the loser (`LimitReached`), whoever
/// calls first, and the cap is never passed (`concurrent_mints_cannot_pass_the_cap` of the backend, on the port).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_mints_cannot_pass_the_cap() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let server = fx.server(cluster, &McpServerSpec::named("web-01")).await;
    let mut tasks = Vec::new();
    for n in 0..16u8 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            let new = token(cluster, owner, n + 1);
            store
                .mint_token(MintToken {
                    token: &new,
                    servers: &[server],
                    max_active: 5,
                    audit: &row(cluster, owner, "McpTokenCreate", Some(new.id)),
                })
                .await
        }));
    }
    let mut minted = 0;
    let mut refused = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(MintOutcome::Minted(_)) => minted += 1,
            Ok(MintOutcome::LimitReached) => refused += 1,
            other => panic!("a mint under contention was {other:?}"),
        }
    }
    assert_eq!(
        (minted, refused),
        (5, 11),
        "the cap of 5 under 16 concurrent mints"
    );
    assert_eq!(store.list_tokens(cluster).await.unwrap().len(), 5);
}

/// A read that GATES access is never read as an answer out of a failure: the sessions of the pool are killed under a crowd of calls, and
/// every answer is the true one or an error, never another answer (`None` for a token that exists, `false` for an owner, `None` for a role).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failed_gate_read_is_an_error_and_never_an_answer() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fx = RealMcpFixture::connect(db.url()).await;
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let server = fx.server(cluster, &McpServerSpec::named("web-01")).await;
    let setup = PgMcpStore::new(db.pool(2));
    let live = token(cluster, owner, 1);
    setup
        .mint_token(MintToken {
            token: &live,
            servers: &[server],
            max_active: 20,
            audit: &row(cluster, owner, "McpTokenCreate", Some(live.id)),
        })
        .await
        .unwrap();
    let truth = setup
        .load_call_facts(live.id, server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(truth.explicit_role.as_deref(), Some("Owner"));

    // the store under attack: a pool of its own, whose sessions are terminated every few milliseconds
    let victim = Arc::new(PgMcpStore::new(db.pool(4)));
    let stop = Arc::new(AtomicBool::new(false));
    let killer = {
        let stop = stop.clone();
        let mut probe = db.connection().await;
        tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                let _ = probe
                    .batch_execute(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                          WHERE datname = current_database() AND pid <> pg_backend_pid() \
                            AND application_name = ''",
                    )
                    .await;
                tokio::time::sleep(Duration::from_millis(7)).await;
            }
        })
    };
    let mut workers = Vec::new();
    for _ in 0..6 {
        let (victim, truth, hash) = (victim.clone(), truth.clone(), live.hash.clone());
        let live_id = live.id;
        workers.push(tokio::spawn(async move {
            let (mut answers, mut errors) = (0u32, 0u32);
            for _ in 0..120 {
                match victim.find_token_by_hash(&hash).await {
                    Ok(Some(row)) => {
                        assert_eq!(row.id, live_id);
                        answers += 1;
                    }
                    Ok(None) => panic!("a failed token lookup was read as no token"),
                    Err(_) => errors += 1,
                }
                match victim.load_call_facts(live_id, server).await {
                    Ok(Some(facts)) => {
                        assert_eq!(facts, truth, "an answer that is not the true one");
                        answers += 1;
                    }
                    Ok(None) => panic!("a failed facts read was read as a token that is gone"),
                    Err(_) => errors += 1,
                }
                match victim.is_explicit_owner(cluster, owner).await {
                    Ok(true) => answers += 1,
                    Ok(false) => panic!("a failed owner read was read as no owner"),
                    Err(_) => errors += 1,
                }
                match victim.explicit_role(cluster, owner).await {
                    Ok(Some(role)) => {
                        assert_eq!(role, "Owner");
                        answers += 1;
                    }
                    Ok(None) => panic!("a failed role read was read as no role"),
                    Err(_) => errors += 1,
                }
            }
            (answers, errors)
        }));
    }
    let (mut answers, mut errors) = (0, 0);
    for worker in workers {
        let (a, e) = worker
            .await
            .expect("a worker never panics: no wrong answer was seen");
        answers += a;
        errors += e;
    }
    stop.store(true, Ordering::SeqCst);
    killer.await.unwrap();
    assert!(
        errors > 0,
        "the sessions were never killed under a call: the hammer proved nothing ({answers} answers)"
    );
    assert!(answers > 0, "no call was ever answered");
    // and when the attack is over the store answers again
    let mut recovered = false;
    for _ in 0..20 {
        if matches!(victim.find_token_by_hash(&live.hash).await, Ok(Some(_))) {
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(recovered, "the store did not recover after the attack");
    eprintln!("mcp gate hammer: {answers} answers, {errors} errors, no wrong answer");
}

/// A statement that fails is the PORT's error with nothing of the statement in it (a missing table: the class of the failure, the table
/// is a name from the schema), and a failing read of the decision is never `Ok(None)`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_missing_table_is_an_error_of_every_read_and_never_an_empty_answer() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let server = fx.server(cluster, &McpServerSpec::named("web-01")).await;
    let live = token(cluster, owner, 1);
    store
        .mint_token(MintToken {
            token: &live,
            servers: &[server],
            max_active: 20,
            audit: &row(cluster, owner, "McpTokenCreate", Some(live.id)),
        })
        .await
        .unwrap();
    plant(&db, "ALTER TABLE mcp_token_grants RENAME TO qa_grants_gone").await;
    let facts = store.load_call_facts(live.id, server).await;
    assert!(matches!(facts, Err(RepoError::Internal(_))), "{facts:?}");
    assert!(store.list_grants(cluster).await.is_err());
    assert!(store.list_grant_rows(live.id, 10).await.is_err());
    plant(&db, "ALTER TABLE qa_grants_gone RENAME TO mcp_token_grants; ALTER TABLE mcp_tokens RENAME TO qa_tokens_gone").await;
    assert!(store.find_token_by_hash(&live.hash).await.is_err());
    assert!(store.load_call_facts(live.id, server).await.is_err());
    assert!(store.list_tokens(cluster).await.is_err());
    assert!(store.touch_token(live.id, None).await.is_err());
    let minted = store
        .mint_token(MintToken {
            token: &token(cluster, owner, 9),
            servers: &[server],
            max_active: 20,
            audit: &row(cluster, owner, "McpTokenCreate", None),
        })
        .await
        .expect_err("a mint without the table");
    assert_eq!(minted.step, Step::CountActive, "{minted}");
}

/// The advisory locks of the units are the locks the statements of before the move took (`hashtextextended('mcp_tokens:' || $1::UUID::TEXT, 0)`
/// and `'mcp_server:'`): a replica that still runs the old code and one that runs this code exclude each other during a rolling deploy.
/// A probe session takes the lock by the OLD text and holds it; a unit of the store for the same cluster (or server) must WAIT behind it
/// (seen in `pg_locks`, no clock) and complete after the probe commits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_unit_waits_behind_the_lock_the_old_statement_took() {
    use diesel::QueryableByName;
    use diesel::sql_types::Text;
    use diesel_async::RunQueryDsl;
    #[derive(QueryableByName)]
    struct One {
        #[diesel(sql_type = Text)]
        text: String,
    }

    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let server = fx.server(cluster, &McpServerSpec::named("web-01")).await;
    for (what, id) in [("mcp_tokens", cluster), ("mcp_server", server)] {
        let mut probe = db.connection().await;
        probe
            .batch_execute(&format!(
                "BEGIN; SELECT pg_advisory_xact_lock(hashtextextended('{what}:' || '{id}'::UUID::TEXT, 0))"
            ))
            .await
            .expect("the probe takes the old lock");
        let unit = {
            let store = store.clone();
            tokio::spawn(async move {
                if what == "mcp_tokens" {
                    let new = token(cluster, owner, 77);
                    store
                        .mint_token(MintToken {
                            token: &new,
                            servers: &[server],
                            max_active: 20,
                            audit: &row(cluster, owner, "McpTokenCreate", Some(new.id)),
                        })
                        .await
                        .map(|_| ())
                } else {
                    store
                        .change_server_settings(cluster, server, "mcp_fs_v1", &|_: &_| {
                            SettingsVerdict::Refuse
                        })
                        .await
                        .map(|_| ())
                }
            })
        };
        // the unit is waiting for the lock: an advisory lock that is not granted
        let mut observer = db.connection().await;
        let mut waiting = false;
        for _ in 0..200 {
            let rows: Vec<One> = diesel::sql_query(
                "SELECT count(*)::text AS text FROM pg_locks WHERE locktype = 'advisory' AND NOT granted",
            )
            .load(&mut observer)
            .await
            .unwrap();
            if rows[0].text != "0" {
                waiting = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            waiting,
            "the unit of {what} did not wait for the lock the old statement took"
        );
        assert!(
            !unit.is_finished(),
            "the unit of {what} ran under the old lock"
        );
        probe.batch_execute("COMMIT").await.unwrap();
        unit.await
            .unwrap()
            .expect("the unit completes once the lock is free");
    }
}

const DEFER_AUDIT: &str = "CREATE FUNCTION s12b_raise() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted at the commit' USING ERRCODE = 'P0001'; END $$; \
     CREATE CONSTRAINT TRIGGER s12b_defer_audit AFTER INSERT OR UPDATE ON audit_log DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION s12b_raise();";

/// VEZHA-29 S-RAW-12b (finding F-1 of the S-RAW-12 QA): the write-ahead audit row of an MCP call is an AUTOCOMMIT `INSERT .. RETURNING id`.
/// diesel-async's `get_result` takes the first row and drops the stream, so a COMMIT the server refuses AFTER that row was answered
/// `Ok(id)` for a row that was never stored, and the call was performed with no audit row. A DEFERRED constraint trigger that raises fires
/// at the COMMIT, after the row went out: the insert must be an ERROR and the table must hold nothing; the same statement without the
/// trigger answers an id and stores the row (the control), and the finish of a row (an `UPDATE`, read by its row count) is an error too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_write_ahead_audit_row_is_an_error_when_the_commit_refuses_it() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, fx) = world(&db).await;
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let metadata = r#"{"status":"started","tool":"read_file"}"#;
    let call = AuditRow {
        cluster_id: cluster,
        actor_id: owner,
        action: "McpCall",
        resource_type: "Cluster",
        resource_id: Some(cluster),
        status: "started",
        metadata_json: metadata,
        ip: None,
    };
    // the control: without the trigger the row is stored and its id is answered
    let id = store
        .insert_audit_row(&call)
        .await
        .expect("a row with no trigger");
    assert_eq!(fx.audit(cluster).await.len(), 1, "the control row");

    plant(&db, DEFER_AUDIT).await;
    let refused = store.insert_audit_row(&call).await;
    assert!(
        refused.is_err(),
        "an audit row the server rolled back at its COMMIT was answered {refused:?}: the call would run with no audit row"
    );
    assert_eq!(
        fx.audit(cluster).await.len(),
        1,
        "the refused row was stored (or the control row went)"
    );
    // the finish of a row: an UPDATE read by its row count, refused at the COMMIT too, and the row stays as it was
    let finished = store.finish_audit_row(id, "ok", r#"{"status":"ok"}"#).await;
    assert!(
        finished.is_err(),
        "the finish of a row the server refused at its COMMIT answered {finished:?}"
    );
    let rows = fx.audit(cluster).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].status.as_deref(),
        Some("started"),
        "the refused finish changed the row"
    );
}
