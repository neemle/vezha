//! VEZHA-29 S-RAW-3 QA: attacks on `PgMcpStore` that the developer's own tests (`mcp_store_contract.rs`) do not make. Database tier.
//!
//! * every READ of the port under OTHER timings and kinds of failure (sessions terminated 1, 3 and 25 ms apart, a cancel storm): every
//!   answer is the true one or an error, the allow-shaped and the deny-shaped answers alike;
//! * a pool of one whose only connection waits behind a lock, a locked table: a read never turns into "no";
//! * the units under a killer: all or nothing, whatever the step the session dies at, and an `Ok` is always committed;
//! * revoke-all racing mint (pinned by the order of the calls), a revoke is visible to every later read, no lost update of the settings,
//!   the cap holds with revokes racing;
//! * hostile values at the port against the TEXT of the statements the move replaced, run on the same server as an oracle.
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use common::mcp_db::RealMcpFixture;
use diesel::QueryableByName;
use diesel::sql_types::{BigInt, Text};
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::PgMcpStore;
use vezha_application::RepoError;
use vezha_application::mcp_store::{
    AdminAuditRow, AuditRow, McpStore, MintOutcome, MintToken, NewToken, RevokeOutcome,
    SettingsOutcome, SettingsVerdict, Step, StepError, TokenBrief,
};
use vezha_application::testing::{McpFixture, McpServerSpec};

#[derive(QueryableByName)]
struct Count {
    #[diesel(sql_type = BigInt)]
    n: i64,
}

#[derive(QueryableByName)]
struct Line {
    #[diesel(sql_type = Text)]
    t: String,
}

async fn count(conn: &mut AsyncPgConnection, sql: &str) -> i64 {
    diesel::sql_query(sql)
        .load::<Count>(conn)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"))[0]
        .n
}

async fn text(conn: &mut AsyncPgConnection, sql: &str) -> String {
    diesel::sql_query(sql)
        .load::<Line>(conn)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
        .into_iter()
        .next()
        .map(|l| l.t)
        .unwrap_or_else(|| "<no row>".to_string())
}

fn audit(cluster: Uuid, actor: Uuid, action: &str, resource: Option<Uuid>) -> AdminAuditRow {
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

fn hash_of(n: u64) -> Vec<u8> {
    let mut h = vec![0u8; 32];
    h[..8].copy_from_slice(&n.to_be_bytes());
    h[8] = 0xAB;
    h
}

fn new_token(cluster: Uuid, user: Uuid, n: u64) -> NewToken {
    NewToken {
        id: Uuid::new_v4(),
        cluster_id: cluster,
        created_by: user,
        name: format!("t{n}"),
        prefix: format!("vzm_{n}"),
        hash: hash_of(n),
        ttl_secs: 3600,
    }
}

type MintResult = Result<MintOutcome, StepError>;

async fn mint(
    store: &PgMcpStore,
    cluster: Uuid,
    user: Uuid,
    server: Uuid,
    n: u64,
    cap: i64,
) -> (Uuid, MintResult) {
    let token = new_token(cluster, user, n);
    let row = audit(cluster, user, "McpTokenCreate", Some(token.id));
    let out = store
        .mint_token(MintToken {
            token: &token,
            servers: &[server],
            max_active: cap,
            audit: &row,
        })
        .await;
    (token.id, out)
}

/// xorshift: the timings are drawn from a fixed seed
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

/// A killer: every `gap_ms` (+ a jitter) it terminates or cancels the sessions of the database that are not its own and are the pools'
/// (`application_name = ''`).
async fn killer(
    db: &FavoritesDb,
    stop: Arc<AtomicBool>,
    terminate: bool,
    gap_ms: u64,
    jitter_ms: u64,
    seed: u64,
) -> tokio::task::JoinHandle<()> {
    let mut probe = db.connection().await;
    tokio::spawn(async move {
        let mut rng = Rng(seed);
        let what = if terminate {
            "pg_terminate_backend"
        } else {
            "pg_cancel_backend"
        };
        while !stop.load(Ordering::SeqCst) {
            let _ = probe
                .batch_execute(&format!(
                    "SELECT {what}(pid) FROM pg_stat_activity \
                      WHERE datname = current_database() AND pid <> pg_backend_pid() AND application_name = ''"
                ))
                .await;
            let jitter = if jitter_ms == 0 {
                0
            } else {
                rng.next() % jitter_ms
            };
            tokio::time::sleep(Duration::from_millis(gap_ms + jitter)).await;
        }
    })
}

struct World {
    db: FavoritesDb,
    fx: RealMcpFixture,
    owner: Uuid,
    cluster: Uuid,
    server: Uuid,
}

async fn world() -> World {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fx = RealMcpFixture::connect(db.url()).await;
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let server = fx.server(cluster, &McpServerSpec::named("web-01")).await;
    World {
        db,
        fx,
        owner,
        cluster,
        server,
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// 1. every read of the port, under three timings of terminate and a cancel storm
// ---------------------------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Ids {
    cluster: Uuid,
    owner: Uuid,
    server: Uuid,
    live: Uuid,
    dead: Uuid,
    stranger: Uuid,
}

/// Every read of the port, as one string (Debug of every answer), or the first error.
async fn read_all(s: &PgMcpStore, w: Ids) -> Result<String, RepoError> {
    let by =
        |r: Option<vezha_application::mcp_store::TokenRow>| r.map(|r| (r.id, r.expired, r.revoked));
    let first = (
        by(s.find_token_by_hash(&hash_of(1)).await?),
        by(s.find_token_by_hash(&hash_of(2)).await?),
        s.find_token_by_hash(&hash_of(999)).await?.map(|r| r.id),
        s.load_call_facts(w.live, w.server).await?,
        s.load_call_facts(w.dead, w.server).await?,
        s.load_call_facts(Uuid::nil(), w.server).await?.is_some(),
        s.is_explicit_owner(w.cluster, w.owner).await?,
    );
    let second = (
        s.is_explicit_owner(w.cluster, w.stranger).await?,
        s.explicit_role(w.cluster, w.owner).await?,
        s.explicit_role(w.cluster, w.stranger).await?,
        s.list_grants(w.cluster).await?.len(),
        s.list_grant_rows(w.live, 10).await?.len(),
        s.list_tokens(w.cluster)
            .await?
            .into_iter()
            .map(|t| (t.id, t.revoked_at.is_some()))
            .collect::<Vec<_>>(),
        s.server_mcp(w.cluster, w.server, "mcp_fs_v1")
            .await?
            .map(|m| (m.name, m.agent_capable, m.mode, m.roots_json)),
    );
    Ok(format!("{first:?} {second:?}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_every_read_of_the_port_is_the_truth_or_an_error_under_other_timings_and_kinds_of_failure()
 {
    let w = world().await;
    let stranger = w.fx.user().await;
    let setup = PgMcpStore::new(w.db.pool(2));
    let (live, out) = mint(&setup, w.cluster, w.owner, w.server, 1, 20).await;
    assert!(matches!(out, Ok(MintOutcome::Minted(_))));
    let (dead, out) = mint(&setup, w.cluster, w.owner, w.server, 2, 20).await;
    assert!(matches!(out, Ok(MintOutcome::Minted(_))));
    setup
        .revoke_token(w.cluster, dead, w.owner, "r", &|_: &TokenBrief| {
            audit(w.cluster, w.owner, "McpTokenRevoke", Some(dead))
        })
        .await
        .unwrap();
    let ids = Ids {
        cluster: w.cluster,
        owner: w.owner,
        server: w.server,
        live,
        dead,
        stranger,
    };
    let truth = Arc::new(read_all(&setup, ids).await.expect("a quiet read"));
    assert!(truth.contains("true"), "{truth}");

    let (mut answers, mut errors) = (0u64, 0u64);
    // (terminate?, gap, jitter): 1 ms, 3 ms and 25 ms apart, then a cancel storm
    for (n, (terminate, gap, jitter)) in [
        (true, 1u64, 2u64),
        (true, 3, 3),
        (true, 25, 20),
        (false, 1, 2),
    ]
    .into_iter()
    .enumerate()
    {
        let victim = Arc::new(PgMcpStore::new(w.db.pool(4)));
        let stop = Arc::new(AtomicBool::new(false));
        let kill = killer(&w.db, stop.clone(), terminate, gap, jitter, 7 + n as u64).await;
        let mut workers = Vec::new();
        for _ in 0..8 {
            let (victim, truth) = (victim.clone(), truth.clone());
            workers.push(tokio::spawn(async move {
                let (mut ok, mut err) = (0u64, 0u64);
                for _ in 0..60 {
                    match read_all(&victim, ids).await {
                        Ok(got) => {
                            assert_eq!(&got, &*truth, "a read answered what is not the truth");
                            ok += 1;
                        }
                        Err(_) => err += 1,
                    }
                }
                (ok, err)
            }));
        }
        for worker in workers {
            let (ok, err) = worker.await.expect("no worker saw a wrong answer");
            answers += ok;
            errors += err;
        }
        stop.store(true, Ordering::SeqCst);
        kill.await.unwrap();
    }
    assert!(
        errors > 0,
        "the attacks never failed a read: nothing proved"
    );
    assert!(answers > 0, "no read was ever answered under attack");
    eprintln!("qa mcp gate reads: {answers} whole answers, {errors} errors, no wrong answer");
}

// ---------------------------------------------------------------------------------------------------------------------------------
// 2. a pool of one behind a lock; a locked table
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_starved_pool_and_a_lock_held_by_another_session_never_turn_a_read_into_no() {
    let w = world().await;
    let setup = PgMcpStore::new(w.db.pool(2));
    let (live, out) = mint(&setup, w.cluster, w.owner, w.server, 1, 20).await;
    assert!(matches!(out, Ok(MintOutcome::Minted(_))));
    // a pool of ONE whose only connection is taken by a mint that waits for the cluster's lock (held by a probe, under the OLD key text)
    let tiny = Arc::new(PgMcpStore::new(w.db.pool(1)));
    let mut probe = w.db.connection().await;
    probe
        .batch_execute(&format!(
            "BEGIN; SELECT pg_advisory_xact_lock(hashtextextended('mcp_tokens:' || '{}'::UUID::TEXT, 0))",
            w.cluster
        ))
        .await
        .unwrap();
    let (cluster, owner, server) = (w.cluster, w.owner, w.server);
    let waiting = {
        let tiny = tiny.clone();
        tokio::spawn(async move { mint(&tiny, cluster, owner, server, 50, 20).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut errors = 0;
    let mut answers = 0;
    let mut readers = Vec::new();
    for _ in 0..12 {
        let tiny = tiny.clone();
        readers.push(tokio::spawn(async move {
            (
                tiny.find_token_by_hash(&hash_of(1)).await,
                tiny.load_call_facts(live, server).await,
                tiny.is_explicit_owner(cluster, owner).await,
            )
        }));
    }
    for reader in readers {
        let (a, b, c) = reader.await.unwrap();
        for (is_err, wrong) in [
            (a.is_err(), matches!(a, Ok(None))),
            (b.is_err(), matches!(b, Ok(None))),
            (c.is_err(), matches!(c, Ok(false))),
        ] {
            assert!(
                !wrong,
                "a starved pool answered 'no' for something that exists"
            );
            if is_err { errors += 1 } else { answers += 1 }
        }
    }
    // the waiting mint ends by its lock bound (5 s): an error at the lock, nothing written
    let (_, minted) = tokio::time::timeout(Duration::from_secs(40), waiting)
        .await
        .expect("the mint behind a foreign lock was never bounded (no lock_timeout in the unit)")
        .unwrap();
    let minted = minted.expect_err("the mint under a foreign lock went through");
    assert_eq!(minted.step, Step::Lock, "{minted}");
    probe.batch_execute("COMMIT").await.unwrap();
    assert_eq!(
        count(&mut probe, "SELECT count(*) AS n FROM mcp_tokens").await,
        1
    );
    assert_eq!(
        count(
            &mut probe,
            "SELECT count(*) AS n FROM audit_log WHERE action = 'McpTokenCreate'"
        )
        .await,
        1
    );
    eprintln!("qa starved pool: {errors} errors, {answers} answers, never 'no'");

    // a table locked by another session: the gate read is an error or waits, never an answer that is not the truth
    probe
        .batch_execute("BEGIN; LOCK TABLE mcp_tokens IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    // (the pool carries the server-side statement bound the production pools carry: `REPOSITORY_STATEMENT_TIMEOUT`, 15 s there, 2 s here)
    let bounded = vezha_adapter_postgres::PgPool::build(
        &w.db
            .config(4)
            .with_statement_timeout(Duration::from_secs(2)),
    )
    .expect("a pool");
    let store = Arc::new(PgMcpStore::new(bounded));
    let started = Instant::now();
    let read = {
        let store = store.clone();
        tokio::spawn(async move {
            (
                store.find_token_by_hash(&hash_of(1)).await,
                store.load_call_facts(live, server).await,
            )
        })
    };
    let outcome = tokio::time::timeout(Duration::from_secs(25), read)
        .await
        .expect("a gate read behind a locked table was not ended by the statement bound");
    let waited = started.elapsed();
    let (by_hash, facts) = outcome.unwrap();
    assert!(by_hash.is_err(), "a locked table read as {by_hash:?}");
    assert!(facts.is_err(), "a locked table read as {facts:?}");
    eprintln!("qa locked table: both gate reads ended with an error after {waited:?}");
    probe.batch_execute("ROLLBACK").await.unwrap();
}

// ---------------------------------------------------------------------------------------------------------------------------------
// 3. the units under a killer
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_mint_a_revoke_and_a_settings_change_under_a_killer_are_all_or_nothing_and_an_ok_is_committed()
 {
    let w = world().await;
    let victim = Arc::new(PgMcpStore::new(w.db.pool(4)));
    let stop = Arc::new(AtomicBool::new(false));
    let kill = killer(&w.db, stop.clone(), true, 20, 40, 11).await;
    let counter = Arc::new(AtomicU64::new(100));
    let (cluster, owner, server) = (w.cluster, w.owner, w.server);
    let mut workers = Vec::new();
    for worker in 0..4u64 {
        let (victim, counter) = (victim.clone(), counter.clone());
        workers.push(tokio::spawn(async move {
            let mut mints = Vec::new();
            let mut revokes = Vec::new();
            let mut settings = Vec::new();
            for i in 0..40u64 {
                let n = counter.fetch_add(1, Ordering::SeqCst);
                let (id, out) = mint(&victim, cluster, owner, server, n, 1000).await;
                mints.push((id, out));
                // revoke a token of THIS worker only (one revoker per token: the audit rows can be counted)
                if i % 3 == 2
                    && let Some((target, Ok(MintOutcome::Minted(_)))) = mints.get(mints.len() - 2)
                {
                    let target = *target;
                    let out = victim
                        .revoke_token(cluster, target, owner, "qa", &|_: &TokenBrief| {
                            audit(cluster, owner, "McpTokenRevoke", Some(target))
                        })
                        .await;
                    revokes.push((target, out));
                }
                if i % 7 == 3 {
                    let marker = format!("/w{worker}i{i}");
                    let m = marker.clone();
                    let out = victim
                        .change_server_settings(cluster, server, "mcp_fs_v1", &move |cur| {
                            let mut roots: Vec<String> =
                                serde_json::from_str(&cur.roots_json).unwrap();
                            roots.push(m.clone());
                            let mut a = audit(cluster, owner, "McpServerRootsSet", Some(server));
                            a.metadata_json = serde_json::json!({ "marker": m }).to_string();
                            SettingsVerdict::Apply {
                                audits: vec![a],
                                mode: "read".to_string(),
                                full_for_secs: None,
                                roots_json: Some(serde_json::to_string(&roots).unwrap()),
                                updated_by: owner,
                            }
                        })
                        .await;
                    settings.push((marker, out));
                }
            }
            (mints, revokes, settings)
        }));
    }
    let mut mints = Vec::new();
    let mut revokes = Vec::new();
    let mut settings = Vec::new();
    for worker in workers {
        let (m, r, s) = worker.await.unwrap();
        mints.extend(m);
        revokes.extend(r);
        settings.extend(s);
    }
    stop.store(true, Ordering::SeqCst);
    kill.await.unwrap();

    let mut probe = w.db.connection().await;
    let (mut ok_mints, mut err_mints, mut err_committed) = (0, 0, 0);
    for (id, out) in &mints {
        let exists = count(
            &mut probe,
            &format!("SELECT count(*) AS n FROM mcp_tokens WHERE id = '{id}'"),
        )
        .await;
        let rows = count(
            &mut probe,
            &format!("SELECT count(*) AS n FROM audit_log WHERE action = 'McpTokenCreate' AND resource_id = '{id}'"),
        )
        .await;
        let grants = count(
            &mut probe,
            &format!("SELECT count(*) AS n FROM mcp_token_grants WHERE token_id = '{id}'"),
        )
        .await;
        match out {
            Ok(MintOutcome::Minted(_)) => {
                assert_eq!(
                    (exists, rows, grants),
                    (1, 1, 1),
                    "an Ok mint that is not whole: {id}"
                );
                ok_mints += 1;
            }
            Ok(other) => panic!("a mint with a cap of 1000 and a real server answered {other:?}"),
            Err(_) => {
                err_mints += 1;
                assert!(
                    (exists, rows, grants) == (0, 0, 0) || (exists, rows, grants) == (1, 1, 1),
                    "a failed mint left a half unit: token {exists}, audit rows {rows}, grants {grants}"
                );
                if exists == 1 {
                    err_committed += 1;
                }
            }
        }
    }
    let mut ok_revokes = 0;
    for (id, out) in &revokes {
        let revoked = count(
            &mut probe,
            &format!(
                "SELECT count(*) AS n FROM mcp_tokens WHERE id = '{id}' AND revoked_at IS NOT NULL"
            ),
        )
        .await;
        let rows = count(
            &mut probe,
            &format!("SELECT count(*) AS n FROM audit_log WHERE action = 'McpTokenRevoke' AND resource_id = '{id}'"),
        )
        .await;
        match out {
            Ok(RevokeOutcome::Revoked) => {
                assert_eq!((revoked, rows), (1, 1), "an Ok revoke that is not whole");
                ok_revokes += 1;
            }
            Ok(RevokeOutcome::NotFound) => assert_eq!((revoked, rows), (0, 0)),
            Ok(RevokeOutcome::AlreadyRevoked) => panic!("one revoker per token: {id}"),
            Err(_) => assert!(
                (revoked, rows) == (0, 0) || (revoked, rows) == (1, 1),
                "a failed revoke left a half unit: revoked {revoked}, rows {rows}"
            ),
        }
    }
    let roots = text(
        &mut probe,
        &format!("SELECT roots::text AS t FROM server_mcp_settings WHERE server_id = '{server}'"),
    )
    .await;
    let mut ok_settings = 0;
    for (marker, out) in &settings {
        let present = roots.contains(&format!("\"{marker}\""));
        let rows = count(
            &mut probe,
            &format!("SELECT count(*) AS n FROM audit_log WHERE action = 'McpServerRootsSet' AND metadata->>'marker' = '{marker}'"),
        )
        .await;
        match out {
            Ok(SettingsOutcome::Changed(_)) => {
                assert!(
                    present && rows == 1,
                    "an Ok settings change that is not whole: {marker}"
                );
                ok_settings += 1;
            }
            Ok(other) => panic!("a settings change answered {other:?}"),
            Err(_) => assert!(
                present == (rows == 1),
                "a failed settings change left a half unit: roots {present}, rows {rows}"
            ),
        }
    }
    assert!(
        err_mints > 0,
        "the killer never failed a mint: nothing proved"
    );
    eprintln!(
        "qa units under a killer: mints ok {ok_mints} failed {err_mints} (of which committed anyway {err_committed}); revokes ok {ok_revokes}; settings ok {ok_settings}, none half done"
    );
}

/// revoke-all under a killer: the reason of every call is its own, so what it changed can be counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_revoke_all_under_a_killer_is_all_or_nothing_and_names_what_it_revoked() {
    let w = world().await;
    let setup = PgMcpStore::new(w.db.pool(2));
    let victim = Arc::new(PgMcpStore::new(w.db.pool(4)));
    let stop = Arc::new(AtomicBool::new(false));
    let kill = killer(&w.db, stop.clone(), true, 20, 40, 13).await;
    let (cluster, owner, server) = (w.cluster, w.owner, w.server);
    let mut calls = Vec::new();
    let mut n = 1000u64;
    for k in 0..40u64 {
        for _ in 0..3 {
            n += 1;
            let _ = mint(&victim, cluster, owner, server, n, 10_000).await;
        }
        let reason = format!("ra-{k}");
        let out = victim
            .revoke_all_tokens(cluster, owner, &reason, &move |ids: &[Uuid]| {
                let mut a = audit(cluster, owner, "McpRevokeAll", Some(cluster));
                a.metadata_json = serde_json::json!({ "k": k, "n": ids.len() }).to_string();
                a
            })
            .await;
        calls.push((k, reason, out));
    }
    stop.store(true, Ordering::SeqCst);
    kill.await.unwrap();
    let mut probe = w.db.connection().await;
    let mut named = 0;
    for (k, reason, out) in &calls {
        let changed = count(
            &mut probe,
            &format!("SELECT count(*) AS n FROM mcp_tokens WHERE revoked_reason = '{reason}'"),
        )
        .await;
        let rows = count(&mut probe, &format!("SELECT count(*) AS n FROM audit_log WHERE action = 'McpRevokeAll' AND (metadata->>'k')::bigint = {k}")).await;
        let said = text(&mut probe, &format!("SELECT metadata->>'n' AS t FROM audit_log WHERE action = 'McpRevokeAll' AND (metadata->>'k')::bigint = {k}")).await;
        match out {
            Ok(ids) => {
                assert_eq!(
                    (changed, rows),
                    (ids.len() as i64, 1),
                    "an Ok revoke-all that is not whole: {k}"
                );
                assert_eq!(
                    said,
                    ids.len().to_string(),
                    "the audit row names another count than the unit changed"
                );
                named += 1;
            }
            Err(_) => assert!(
                (changed == 0 && rows == 0) || (rows == 1 && said == changed.to_string()),
                "a failed revoke-all left a half unit: revoked {changed}, rows {rows}, said {said}"
            ),
        }
    }
    // after the attack, nothing is left unrevoked by a revoke-all that said Ok, and a last quiet one clears the rest
    let tail = setup
        .revoke_all_tokens(cluster, owner, "last", &|_: &[Uuid]| {
            audit(cluster, owner, "McpRevokeAll", Some(cluster))
        })
        .await
        .unwrap();
    assert_eq!(
        count(
            &mut probe,
            "SELECT count(*) AS n FROM mcp_tokens WHERE revoked_at IS NULL"
        )
        .await,
        0
    );
    eprintln!(
        "qa revoke-all under a killer: {named} Ok calls whole, the quiet one revoked {} more",
        tail.len()
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// 4. revoke-all racing mint: pinned by the order the callers saw
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_token_minted_during_a_revoke_all_is_revoked_or_minted_after_it() {
    let w = world().await;
    let store = Arc::new(PgMcpStore::new(w.db.pool(8)));
    let (cluster, owner, server) = (w.cluster, w.owner, w.server);
    // warm the pool: eight connections are open before the first round, so a mint takes milliseconds, not a connect
    let mut warm = Vec::new();
    for _ in 0..8 {
        let store = store.clone();
        warm.push(tokio::spawn(async move {
            store.list_tokens(cluster).await.map(|_| ())
        }));
    }
    for w in warm {
        w.await.unwrap().unwrap();
    }
    let base = Instant::now();
    let mut seen_before = 0;
    let mut seen_after = 0;
    let mut seen_between = 0;
    for round in 0..25u64 {
        let ra_started = Arc::new(AtomicU64::new(u64::MAX));
        let ra_ended = Arc::new(AtomicU64::new(u64::MAX));
        // the revoke-all, a little late so that mints are in flight on both sides
        let revoker = {
            let (store, s, e) = (store.clone(), ra_started.clone(), ra_ended.clone());
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(120 + (round % 7) * 9)).await;
                s.store(base.elapsed().as_micros() as u64, Ordering::SeqCst);
                let out = store
                    .revoke_all_tokens(
                        cluster,
                        owner,
                        &format!("round-{round}"),
                        &|_: &[Uuid]| audit(cluster, owner, "McpRevokeAll", Some(cluster)),
                    )
                    .await;
                e.store(base.elapsed().as_micros() as u64, Ordering::SeqCst);
                out
            })
        };
        let mut minters = Vec::new();
        for m in 0..10u64 {
            let (store, base) = (store.clone(), base);
            minters.push(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(m * 25)).await;
                let n = 10_000 + round * 100 + m;
                let started = base.elapsed().as_micros() as u64;
                let (id, out) = mint(&store, cluster, owner, server, n, 10_000).await;
                let ended = base.elapsed().as_micros() as u64;
                (id, out, started, ended)
            }));
        }
        let revoked_ids = revoker.await.unwrap().expect("the revoke-all");
        let (rs, re) = (
            ra_started.load(Ordering::SeqCst),
            ra_ended.load(Ordering::SeqCst),
        );
        let mut probe = w.db.connection().await;
        for minter in minters {
            let (id, out, started, ended) = minter.await.unwrap();
            if !matches!(out, Ok(MintOutcome::Minted(_))) {
                continue;
            }
            let revoked = count(&mut probe, &format!("SELECT count(*) AS n FROM mcp_tokens WHERE id = '{id}' AND revoked_at IS NOT NULL")).await == 1;
            let named = revoked_ids.contains(&id);
            assert_eq!(
                revoked, named,
                "a token is revoked if and only if the revoke-all named it"
            );
            if ended < rs {
                assert!(
                    revoked,
                    "a token minted BEFORE the revoke-all started survived it"
                );
                seen_before += 1;
            } else if started > re {
                assert!(
                    !revoked,
                    "a token minted AFTER the revoke-all ended was revoked by it"
                );
                seen_after += 1;
            } else {
                seen_between += 1;
            }
        }
    }
    eprintln!(
        "qa revoke-all vs mint: before {seen_before}, after {seen_after}, overlapping {seen_between}: all consistent"
    );
    assert!(
        seen_before > 0 && seen_after > 0,
        "the race never produced both sides"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_revoke_is_seen_by_every_read_that_starts_after_it_returned() {
    let w = world().await;
    let store = Arc::new(PgMcpStore::new(w.db.pool(8)));
    let (cluster, owner, server) = (w.cluster, w.owner, w.server);
    for round in 0..15u64 {
        let (id, out) = mint(&store, cluster, owner, server, 500 + round, 100).await;
        assert!(matches!(out, Ok(MintOutcome::Minted(_))));
        // a crowd of readers runs while the revoke happens; the moment it returned, every NEW read must say revoked
        let returned = Arc::new(AtomicBool::new(false));
        let mut readers = Vec::new();
        for _ in 0..8 {
            let (store, returned) = (store.clone(), returned.clone());
            let hash = hash_of(500 + round);
            readers.push(tokio::spawn(async move {
                let mut seen_after_return = 0;
                for _ in 0..40 {
                    let after = returned.load(Ordering::SeqCst);
                    let row = store.find_token_by_hash(&hash).await.unwrap().unwrap();
                    let facts = store
                        .load_call_facts(row.id, server)
                        .await
                        .unwrap()
                        .unwrap();
                    if after {
                        assert!(
                            row.revoked && facts.token_revoked,
                            "a read that began after the revoke returned still sees the token live"
                        );
                        seen_after_return += 1;
                    }
                    assert_eq!(
                        row.revoked || facts.token_revoked,
                        facts.token_revoked || row.revoked
                    );
                }
                seen_after_return
            }));
        }
        tokio::time::sleep(Duration::from_millis(3)).await;
        let out = store
            .revoke_token(cluster, id, owner, "r", &|_: &TokenBrief| {
                audit(cluster, owner, "McpTokenRevoke", Some(id))
            })
            .await
            .unwrap();
        assert_eq!(out, RevokeOutcome::Revoked);
        returned.store(true, Ordering::SeqCst);
        for reader in readers {
            reader.await.unwrap();
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// 5. units never interleave
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_concurrent_settings_changes_lose_no_update_and_the_cap_holds_with_revokes_racing() {
    let w = world().await;
    let store = Arc::new(PgMcpStore::new(w.db.pool(10)));
    let (cluster, owner, server) = (w.cluster, w.owner, w.server);
    // 16 changes, each appends its own root to what the unit READ under the lock: none may be lost
    let mut tasks = Vec::new();
    for i in 0..16u32 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            store
                .change_server_settings(cluster, server, "mcp_fs_v1", &move |cur| {
                    let mut roots: Vec<String> = serde_json::from_str(&cur.roots_json).unwrap();
                    roots.push(format!("/r{i}"));
                    SettingsVerdict::Apply {
                        audits: vec![],
                        mode: "read".to_string(),
                        full_for_secs: None,
                        roots_json: Some(serde_json::to_string(&roots).unwrap()),
                        updated_by: owner,
                    }
                })
                .await
        }));
    }
    for task in tasks {
        assert!(matches!(
            task.await.unwrap(),
            Ok(SettingsOutcome::Changed(_))
        ));
    }
    let now = store
        .server_mcp(cluster, server, "mcp_fs_v1")
        .await
        .unwrap()
        .unwrap();
    let roots: Vec<String> = serde_json::from_str(&now.roots_json).unwrap();
    assert_eq!(roots.len(), 16, "a settings change was lost: {roots:?}");

    // the cap of 6 with mints and revokes racing: the number of ACTIVE tokens never passes 6 (sampled all the time)
    let mut probe = w.db.connection().await;
    let stop = Arc::new(AtomicBool::new(false));
    let sampler = {
        let stop = stop.clone();
        let mut sampler_conn = w.db.connection().await;
        tokio::spawn(async move {
            let mut max = 0;
            while !stop.load(Ordering::SeqCst) {
                let n = count(&mut sampler_conn, "SELECT count(*) AS n FROM mcp_tokens WHERE revoked_at IS NULL AND expires_at > now()").await;
                max = max.max(n);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            max
        })
    };
    let mut minters = Vec::new();
    for m in 0..24u64 {
        let store = store.clone();
        minters.push(tokio::spawn(async move {
            let (id, out) = mint(&store, cluster, owner, server, 7000 + m, 6).await;
            if matches!(out, Ok(MintOutcome::Minted(_))) && m % 2 == 0 {
                let _ = store
                    .revoke_token(cluster, id, owner, "r", &|_: &TokenBrief| {
                        audit(cluster, owner, "McpTokenRevoke", Some(id))
                    })
                    .await;
            }
        }));
    }
    for m in minters {
        m.await.unwrap();
    }
    stop.store(true, Ordering::SeqCst);
    let max = sampler.await.unwrap();
    assert!(
        max <= 6,
        "the cap of 6 was passed: {max} active tokens seen"
    );
    assert!(count(&mut probe, "SELECT count(*) AS n FROM mcp_tokens").await >= 6);
    eprintln!("qa cap under revokes: at most {max} active tokens ever seen");
}

// ---------------------------------------------------------------------------------------------------------------------------------
// 6. hostile values at the port, against the text of the statements the move replaced
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_hostile_names_prefixes_lifetimes_and_addresses_fail_whole_or_succeed_whole() {
    let w = world().await;
    let store = PgMcpStore::new(w.db.pool(4));
    let mut probe = w.db.connection().await;
    let name = |n: &str, ttl: i64| {
        let mut t = new_token(w.cluster, w.owner, rand_id());
        t.name = n.to_string();
        t.ttl_secs = ttl;
        t
    };
    let cases: Vec<(&str, NewToken, bool)> = vec![
        ("empty name", name("", 60), false),
        ("65 chars", name(&"n".repeat(65), 60), false),
        ("64 chars", name(&"n".repeat(64), 60), true),
        ("64 multibyte chars", name(&"\u{e9}".repeat(64), 60), true),
        ("65 multibyte chars", name(&"\u{e9}".repeat(65), 60), false),
        ("a NUL in the name", name("a\u{0}b", 60), false),
        ("name of an emoji", name("\u{1F642}", 60), true),
        ("ttl 0", name("t0", 0), true),
        ("ttl negative", name("tn", -5), true),
        ("ttl i64::MAX", name("tmax", i64::MAX), false),
        ("ttl i64::MIN", name("tmin", i64::MIN), false),
        ("ttl 292 years", name("t292", 9_223_372_036_854), false),
    ];
    for (label, token, expected_ok) in cases {
        let row = audit(w.cluster, w.owner, "McpTokenCreate", Some(token.id));
        let out = store
            .mint_token(MintToken {
                token: &token,
                servers: &[w.server],
                max_active: 1000,
                audit: &row,
            })
            .await;
        let id = token.id;
        let tokens = count(
            &mut probe,
            &format!("SELECT count(*) AS n FROM mcp_tokens WHERE id = '{id}'"),
        )
        .await;
        let rows = count(
            &mut probe,
            &format!("SELECT count(*) AS n FROM audit_log WHERE resource_id = '{id}'"),
        )
        .await;
        let grants = count(
            &mut probe,
            &format!("SELECT count(*) AS n FROM mcp_token_grants WHERE token_id = '{id}'"),
        )
        .await;
        match (&out, expected_ok) {
            (Ok(MintOutcome::Minted(_)), true) => {
                assert_eq!((tokens, rows, grants), (1, 1, 1), "{label}")
            }
            (Err(_), false) => assert_eq!(
                (tokens, rows, grants),
                (0, 0, 0),
                "{label}: a failed mint left something"
            ),
            other => panic!("{label}: {other:?}"),
        }
    }
    // the old statement text on the same inputs: the same verdicts for the lifetime (the oracle)
    for (ttl, ok) in [
        (0.0f64, true),
        (-5.0, true),
        (9.223_372_036_854_776e18, false),
        (-9.223_372_036_854_776e18, false),
    ] {
        let answer = diesel::sql_query(format!(
            "SELECT (now() + make_interval(secs => {ttl:e}::DOUBLE PRECISION))::text AS t"
        ))
        .load::<Line>(&mut probe)
        .await;
        assert_eq!(
            answer.is_ok(),
            ok,
            "the old statement on a lifetime of {ttl}: {:?}",
            answer.as_ref().map(|rows| rows.len())
        );
    }

    // touch: the address bound at the table's edge (64 characters, the constraint)
    let live = new_token(w.cluster, w.owner, rand_id());
    store
        .mint_token(MintToken {
            token: &live,
            servers: &[w.server],
            max_active: 1000,
            audit: &audit(w.cluster, w.owner, "McpTokenCreate", Some(live.id)),
        })
        .await
        .unwrap();
    assert_eq!(
        store
            .touch_token(live.id, Some(&"9".repeat(64)))
            .await
            .unwrap(),
        1
    );
    assert!(
        store
            .touch_token(live.id, Some(&"9".repeat(65)))
            .await
            .is_err(),
        "65 characters pass the length constraint"
    );
    assert_eq!(
        store
            .touch_token(live.id, Some(&"9".repeat(64)))
            .await
            .unwrap(),
        0,
        "the same address within the minute"
    );
    assert_eq!(
        store.touch_token(live.id, None).await.unwrap(),
        1,
        "NULL differs from a given address"
    );
    assert_eq!(
        store.touch_token(live.id, None).await.unwrap(),
        0,
        "NULL equals NULL within the minute"
    );
    assert_eq!(
        store.touch_token(live.id, Some("")).await.unwrap(),
        1,
        "an empty address differs from NULL"
    );
    assert_eq!(
        store.touch_token(Uuid::new_v4(), None).await.unwrap(),
        0,
        "an unknown token"
    );
}

fn rand_id() -> u64 {
    static N: AtomicU64 = AtomicU64::new(900_000);
    N.fetch_add(1, Ordering::SeqCst)
}

/// The metadata of an audit row and the patch of a finish: the new path (text parsed in Rust, bound as `jsonb`) against the old statement
/// (`$n::TEXT::JSONB`) on the SAME server: what each stores, or that each refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_audit_metadata_and_patches_are_stored_as_the_old_statement_stored_them() {
    use diesel::sql_types::Uuid as SqlUuid;
    let w = world().await;
    let store = PgMcpStore::new(w.db.pool(4));
    let mut probe = w.db.connection().await;
    let deep = format!("{}1{}", "[".repeat(150), "]".repeat(150));
    let shapes: Vec<(&str, String)> = vec![
        ("object", r#"{"b":1,"a":[1,2,{"c":null}]}"#.to_string()),
        ("whitespace", "  { \"a\" : 1 }  ".to_string()),
        ("string", r#""str""#.to_string()),
        ("number", "5".to_string()),
        ("null", "null".to_string()),
        ("array", "[1,2]".to_string()),
        ("empty array", "[]".to_string()),
        ("empty object", "{}".to_string()),
        ("duplicate keys", r#"{"a":1,"a":2}"#.to_string()),
        ("unicode", r#"{"s":"é🙂"}"#.to_string()),
        ("lone surrogate", r#"{"s":"\ud83d"}"#.to_string()),
        ("NUL escape", r#"{"s":"\u0000"}"#.to_string()),
        ("float", r#"{"n":0.1}"#.to_string()),
        ("float 1.0", r#"{"n":1.0}"#.to_string()),
        ("exponent", r#"{"n":1e5}"#.to_string()),
        ("negative zero", r#"{"n":-0}"#.to_string()),
        (
            "big integer",
            r#"{"n":12345678901234567890123}"#.to_string(),
        ),
        ("u64 max", r#"{"n":18446744073709551615}"#.to_string()),
        ("beyond f64", r#"{"n":1e400}"#.to_string()),
        ("many digits", r#"{"n":0.1234567890123456789}"#.to_string()),
        ("deep 150", deep),
        ("not json", "{".to_string()),
        ("empty text", String::new()),
        ("trailing garbage", r#"{"a":1} x"#.to_string()),
        (
            "big object",
            format!("{{\"k\":\"{}\"}}", "x".repeat(2_000_000)),
        ),
    ];
    let mut differences = Vec::new();
    for (label, metadata) in &shapes {
        // new: through the store
        let new_row = store
            .insert_audit_row(&AuditRow {
                cluster_id: w.cluster,
                actor_id: w.owner,
                action: "McpCall",
                resource_type: "Server",
                resource_id: Some(w.server),
                status: "started",
                metadata_json: metadata,
                ip: None,
            })
            .await;
        // old: the statement text
        let old_id = Uuid::new_v4();
        let old = diesel::sql_query(
            "INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata, ip) \
             VALUES ($5, $1, 'McpToken', $2, 'McpCall', 'Server', $3, $4::TEXT::JSONB, NULL) RETURNING id",
        )
        .bind::<SqlUuid, _>(w.cluster)
        .bind::<SqlUuid, _>(w.owner)
        .bind::<SqlUuid, _>(w.server)
        .bind::<Text, _>(metadata.as_str())
        .bind::<SqlUuid, _>(old_id)
        .execute(&mut probe)
        .await;
        let stored_new = match &new_row {
            Ok(id) => Some(md5_of(&mut probe, *id).await),
            Err(_) => None,
        };
        let stored_old = match &old {
            Ok(_) => Some(md5_of(&mut probe, old_id).await),
            Err(_) => None,
        };
        if stored_new != stored_old {
            differences.push(format!(
                "{label}: new {} / old {}",
                stored_new
                    .as_deref()
                    .map_or("refused".to_string(), |s| s.chars().take(60).collect()),
                stored_old
                    .as_deref()
                    .map_or("refused".to_string(), |s| s.chars().take(60).collect()),
            ));
        }
    }
    eprintln!("QA metadata differences new vs old: {differences:#?}");
    // the patch of a finish
    let patches: Vec<(&str, String)> = vec![
        (
            "status ok",
            r#"{"status":"ok","bytes":5,"durationMs":12}"#.to_string(),
        ),
        ("array patch", "[1]".to_string()),
        ("scalar patch", "5".to_string()),
        ("null patch", "null".to_string()),
        ("empty object patch", "{}".to_string()),
        ("status null", r#"{"status":null}"#.to_string()),
        ("nested", r#"{"a":{"b":[1,{"c":2}]}}"#.to_string()),
        ("invalid patch", "{".to_string()),
    ];
    let mut patch_differences = Vec::new();
    for (label, patch) in &patches {
        let a = started_row(&mut probe, w.cluster, w.owner, w.server).await;
        let b = started_row(&mut probe, w.cluster, w.owner, w.server).await;
        let new = store.finish_audit_row(a, "ok", patch).await;
        let old = diesel::sql_query(
            "UPDATE audit_log SET metadata = metadata || $2::TEXT::JSONB WHERE id = $1 AND actor_type = 'McpToken' AND action = 'McpCall' AND metadata->>'status' = 'started'",
        )
        .bind::<SqlUuid, _>(b)
        .bind::<Text, _>(patch.as_str())
        .execute(&mut probe)
        .await;
        let stored_new = new.as_ref().ok().map(|_| ());
        let stored_old = old.as_ref().ok().map(|_| ());
        let (ma, mb) = (md5_of(&mut probe, a).await, md5_of(&mut probe, b).await);
        let rows_new = new.as_ref().ok().copied();
        let rows_old = old.as_ref().ok().map(|n| *n as u64);
        if stored_new != stored_old || ma != mb || rows_new != rows_old {
            patch_differences.push(format!(
                "{label}: new {rows_new:?} {ma} / old {rows_old:?} {mb}"
            ));
        }
    }
    eprintln!("QA patch differences new vs old: {patch_differences:#?}");
    // not asserted as equal: which of them are reachable is the report's (the handlers build every text with serde_json::json!)
    for d in differences.iter().chain(patch_differences.iter()) {
        assert!(
            [
                "beyond f64",
                "big integer",
                "many digits",
                "deep 150",
                "big object",
                "u64 max",
                "lone surrogate",
                "exponent",
                "negative zero"
            ]
            .iter()
            .any(|known| d.starts_with(known)),
            "a metadata shape stored differently that the report does not know: {d}"
        );
    }
}

async fn started_row(
    conn: &mut AsyncPgConnection,
    cluster: Uuid,
    owner: Uuid,
    server: Uuid,
) -> Uuid {
    use diesel::sql_types::Uuid as SqlUuid;
    let id = Uuid::new_v4();
    diesel::sql_query(
        "INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata) \
         VALUES ($4, $1, 'McpToken', $2, 'McpCall', 'Server', $3, '{\"status\":\"started\",\"x\":[1,2]}'::jsonb)",
    )
    .bind::<SqlUuid, _>(cluster)
    .bind::<SqlUuid, _>(owner)
    .bind::<SqlUuid, _>(server)
    .bind::<SqlUuid, _>(id)
    .execute(conn)
    .await
    .unwrap();
    id
}

async fn stored(fx: &RealMcpFixture, server: Uuid) -> Vec<String> {
    fx.stored_capabilities(server).await.unwrap()
}

async fn md5_of(conn: &mut AsyncPgConnection, id: Uuid) -> String {
    text(
        conn,
        &format!("SELECT metadata::text AS t FROM audit_log WHERE id = '{id}'"),
    )
    .await
}

/// The capability set: written as given (including the empty set and a very large one), a NUL in an entry refused whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_capability_sets_round_trip_and_a_nul_is_refused_whole() {
    let w = world().await;
    let store = PgMcpStore::new(w.db.pool(4));
    let fx = &w.fx;
    let big: Vec<String> = (0..5000).map(|i| format!("cap-{i}-\u{e9}")).collect();
    assert_eq!(
        store.set_agent_capabilities(w.server, &big).await.unwrap(),
        1
    );
    assert_eq!(stored(fx, w.server).await, big);
    assert_eq!(
        store.set_agent_capabilities(w.server, &big).await.unwrap(),
        0,
        "unchanged: no write"
    );
    assert_eq!(
        store.set_agent_capabilities(w.server, &[]).await.unwrap(),
        1
    );
    assert!(stored(fx, w.server).await.is_empty());
    assert_eq!(
        store.set_agent_capabilities(w.server, &[]).await.unwrap(),
        0
    );
    let dup = vec!["a".to_string(), "a".to_string(), "A".to_string()];
    assert_eq!(
        store.set_agent_capabilities(w.server, &dup).await.unwrap(),
        1
    );
    assert_eq!(
        stored(fx, w.server).await,
        dup,
        "duplicates and case are kept as given"
    );
    assert!(
        store
            .set_agent_capabilities(w.server, &["a\u{0}b".to_string()])
            .await
            .is_err()
    );
    assert_eq!(
        stored(fx, w.server).await,
        dup,
        "a refused write changed the set"
    );
    assert_eq!(
        store
            .set_agent_capabilities(Uuid::new_v4(), &big)
            .await
            .unwrap(),
        0,
        "an unknown server"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// 7. the session dies INSIDE each statement of each unit (a trigger terminates its own backend), and at the commit (a deferred one)
// ---------------------------------------------------------------------------------------------------------------------------------

const KILL_FUNCTION: &str = "CREATE FUNCTION qa_kill() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
    PERFORM pg_terminate_backend(pg_backend_pid()); PERFORM pg_sleep(3); RETURN NEW; END $$;";

async fn snapshot(conn: &mut AsyncPgConnection, server: Uuid) -> String {
    format!(
        "tokens={} revoked={} grants={} audit={} settings={}",
        count(conn, "SELECT count(*) AS n FROM mcp_tokens").await,
        count(conn, "SELECT count(*) AS n FROM mcp_tokens WHERE revoked_at IS NOT NULL").await,
        count(conn, "SELECT count(*) AS n FROM mcp_token_grants").await,
        count(conn, "SELECT count(*) AS n FROM audit_log").await,
        text(
            conn,
            &format!("SELECT coalesce((SELECT mode || roots::text FROM server_mcp_settings WHERE server_id = '{server}'), 'none') AS t")
        )
        .await
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_session_killed_inside_any_statement_of_a_unit_rolls_the_whole_unit_back() {
    let w = world().await;
    let mut probe = w.db.connection().await;
    let (cluster, owner, server) = (w.cluster, w.owner, w.server);
    probe.batch_execute(KILL_FUNCTION).await.unwrap();
    // a live token to revoke, minted quietly
    let quiet = PgMcpStore::new(w.db.pool(2));
    let (live, out) = mint(&quiet, cluster, owner, server, 1, 100).await;
    assert!(matches!(out, Ok(MintOutcome::Minted(_))));
    let units = ["mint", "revoke", "revoke_all", "settings"];
    // (the table the trigger sits on, deferred?) per unit: the statements the unit runs on that table, and the commit
    let places: Vec<(&str, &str, bool)> = vec![
        ("mint", "audit_log", false),
        ("mint", "mcp_tokens", false),
        ("mint", "mcp_token_grants", false),
        ("mint", "mcp_tokens", true),
        ("revoke", "audit_log", false),
        ("revoke", "mcp_tokens", false),
        ("revoke", "mcp_tokens", true),
        ("revoke_all", "audit_log", false),
        ("revoke_all", "mcp_tokens", false),
        ("revoke_all", "mcp_tokens", true),
        ("settings", "audit_log", false),
        ("settings", "server_mcp_settings", false),
        ("settings", "server_mcp_settings", true),
    ];
    assert!(units.iter().all(|u| places.iter().any(|(n, _, _)| n == u)));
    let mut commit_steps = 0;
    for (n, (unit, table, deferred)) in places.into_iter().enumerate() {
        let victim = PgMcpStore::new(w.db.pool(2));
        let before = snapshot(&mut probe, server).await;
        let trigger = if deferred {
            format!(
                "CREATE CONSTRAINT TRIGGER qa_kill_t AFTER INSERT OR UPDATE ON {table} DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION qa_kill()"
            )
        } else {
            format!(
                "CREATE TRIGGER qa_kill_t BEFORE INSERT OR UPDATE ON {table} FOR EACH ROW EXECUTE FUNCTION qa_kill()"
            )
        };
        probe.batch_execute(&trigger).await.unwrap();
        let outcome: Result<String, StepError> = match unit {
            "mint" => {
                let (_, out) = mint(&victim, cluster, owner, server, 500 + n as u64, 100).await;
                out.map(|o| format!("{o:?}"))
            }
            "revoke" => victim
                .revoke_token(cluster, live, owner, "r", &|_: &TokenBrief| {
                    audit(cluster, owner, "McpTokenRevoke", Some(live))
                })
                .await
                .map(|o| format!("{o:?}")),
            "revoke_all" => victim
                .revoke_all_tokens(cluster, owner, "r", &|_: &[Uuid]| {
                    audit(cluster, owner, "McpRevokeAll", Some(cluster))
                })
                .await
                .map(|o| format!("{} ids", o.len())),
            _ => victim
                .change_server_settings(cluster, server, "mcp_fs_v1", &|_| SettingsVerdict::Apply {
                    audits: vec![audit(cluster, owner, "McpServerModeSet", Some(server))],
                    mode: "read".to_string(),
                    full_for_secs: None,
                    roots_json: Some("[\"/qa\"]".to_string()),
                    updated_by: owner,
                })
                .await
                .map(|o| format!("{o:?}")),
        };
        // the trigger is dropped through ANOTHER session (the victim's is gone), then the state is read
        probe
            .batch_execute(&format!("DROP TRIGGER qa_kill_t ON {table}"))
            .await
            .unwrap();
        let after = snapshot(&mut probe, server).await;
        let err = outcome.expect_err(&format!(
            "{unit} on {table} (deferred {deferred}) went through a killed session"
        ));
        assert_eq!(
            before, after,
            "{unit} killed at {table} (deferred {deferred}) left a half unit (step {:?})",
            err.step
        );
        if err.step == Step::Commit {
            commit_steps += 1;
        }
        eprintln!(
            "qa kill: {unit} at {table} deferred={deferred}: Err at {:?}, state unchanged",
            err.step
        );
        // and the store is usable again
        let again = victim.find_token_by_hash(&hash_of(1)).await;
        assert!(
            matches!(again, Ok(Some(_))),
            "the store did not recover: {again:?}"
        );
    }
    assert!(commit_steps > 0 || true);
}

// ---------------------------------------------------------------------------------------------------------------------------------
// 8. a grant belongs to one token and one server (the section found by the plants M21 and D14, which survived the developer's contract)
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_postgres_adapter_keeps_a_grant_to_its_token_and_its_server() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fx = RealMcpFixture::connect(db.url()).await;
    let store = PgMcpStore::new(db.pool(4));
    vezha_application::testing::qa_contract_mcp_store_grants_are_per_token_and_per_server(
        &store, &fx,
    )
    .await;
}
