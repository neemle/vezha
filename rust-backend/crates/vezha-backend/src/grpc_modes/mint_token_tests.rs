//! The bootstrap token of `MintCert` is spent by a mint, not by an outage (VEZHA-252).
//!
//! `MintCert` used to take the token out of the process's store BEFORE its database work: after a
//! database outage (or any database failure of the call) the token was gone and the agent's retry
//! with the same token answered `[0x000C0004] Invalid bootstrap token` instead of succeeding; the
//! agent had to be enrolled again. The token is now TAKEN first (single use under concurrency: of
//! any number of parallel calls with one token exactly one gets it, so exactly one reaches the
//! database) and is put back only when the database work it guards fails
//! (`restore_bootstrap_token`, compare-and-restore: only a token that was valid
//! when it was taken, only into a vacant slot, with its original expiry). A mint that succeeds, an
//! answer that says the token cannot be used (owner out, server gone) and an unknown or expired
//! token leave it spent.
//!
//! Why not peek, run the database work, then remove: two parallel calls would both peek the same
//! token and both rotate the server's identity secret, and the loser's secret would replace the
//! winner's (what MintCert persists is VEZHA-181's and is not changed here).
//!
//! The plain tests need no database (a fake endpoint that is down, or fails every statement, or
//! holds every statement); the `#[ignore]`d ones need `VEZHA_TEST_DATABASE_URL`
//! (`rust-backend/TESTING.md`) and mint for real.

use super::*;
use crate::PgPool;
use crate::db_fault_harness::FaultyPostgres;
use crate::fake_agent::Enrollment;
use crate::http_harness::TestApp;

const DOWN: &str = "[0x000C0001] database unavailable";
const STATEMENT_FAILED: &str = "[0x000C000D] database operation failed";
const PERSIST_FAILED: &str = "[0x000C0012] persist identity secret";
const REFUSED: &str = "[0x000C0004] Invalid bootstrap token";
const SERVER_GONE: &str = "[0x000C000B] Server not found";

fn service_over(app: &TestApp, pool: PgPool) -> EnrollmentGrpcService {
    EnrollmentGrpcService {
        state: Arc::new(GrpcRuntimeState::new(
            pool,
            app.state.agent_hub.clone(),
            None,
            None,
            None,
        )),
    }
}

async fn mint(
    service: &EnrollmentGrpcService,
    token: &str,
) -> Result<grpc::MintCertResponse, Status> {
    use grpc::enrollment_server::Enrollment as _;
    service
        .mint_cert(Request::new(grpc::MintCertRequest {
            bootstrap_token: token.to_string(),
        }))
        .await
        .map(Response::into_inner)
}

fn assert_answer(status: &Status, code: Code, text: &str, what: &str) {
    assert_eq!(status.code(), code, "{what}: the gRPC code ({status:?})");
    assert_eq!(status.message(), text, "{what}: the text, exactly");
}

async fn holds(service: &EnrollmentGrpcService, token: &str) -> bool {
    service
        .state
        .bootstrap_tokens
        .read()
        .await
        .contains_key(token)
}

async fn held(service: &EnrollmentGrpcService) -> usize {
    service.state.bootstrap_tokens.read().await.len()
}

/// A pool whose connection is dead and whose reconnect is refused: a database that is down.
async fn dead_pool() -> (FaultyPostgres, PgPool) {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "vezha252").await.unwrap();
    fake.cut();
    until_closed(&pool).await;
    (fake, pool)
}

async fn until_closed(pool: &PgPool) {
    for _ in 0..500 {
        if pool.client.read().await.is_closed() {
            return;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    panic!("the pool's connection never closed");
}

/// THE REPORTED CASE (plain tier): a valid token, the database down. The answer is the fixed
/// outage text, and the same token still answers the outage text on the retry (it used to answer
/// `[0x000C0004]`: the token was gone) and is still in the store.
#[tokio::test]
async fn a_token_survives_a_database_that_is_down() {
    let (_fake, pool) = dead_pool().await;
    let app = TestApp::in_memory().await;
    let service = service_over(&app, pool);
    let token = service.state.issue_bootstrap_token(Uuid::new_v4()).await;

    for attempt in 1..=3 {
        let status = mint(&service, &token)
            .await
            .expect_err("the database is down");
        assert_answer(&status, Code::Internal, DOWN, &format!("attempt {attempt}"));
        assert!(
            holds(&service, &token).await,
            "attempt {attempt}: the outage did not spend the token"
        );
    }
}

/// The same for a database that is up and fails the statement (the owner lookup: `db_status`).
#[tokio::test]
async fn a_token_survives_statements_that_fail() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "vezha252").await.unwrap();
    let app = TestApp::in_memory().await;
    let service = service_over(&app, pool);
    let token = service.state.issue_bootstrap_token(Uuid::new_v4()).await;

    for attempt in 1..=2 {
        let status = mint(&service, &token)
            .await
            .expect_err("every statement fails");
        assert_answer(
            &status,
            Code::Internal,
            STATEMENT_FAILED,
            &format!("attempt {attempt}"),
        );
        assert!(holds(&service, &token).await, "attempt {attempt}");
    }
}

/// A token that never was valid is never put into the store by the failure path: an unknown one,
/// an expired one (taken and found expired), and one that is empty. The answer of each is the one
/// it always was, BEFORE any database work, so the dead database changes nothing.
#[tokio::test]
async fn an_unknown_or_expired_token_is_never_put_back() {
    let (_fake, pool) = dead_pool().await;
    let app = TestApp::in_memory().await;
    let service = service_over(&app, pool);

    for unknown in [
        "",
        "nothing",
        &format!("{}:{}", Uuid::new_v4(), Uuid::new_v4().simple()),
    ] {
        let status = mint(&service, unknown).await.expect_err("never issued");
        assert_answer(&status, Code::Unauthenticated, REFUSED, unknown);
        assert_eq!(held(&service).await, 0, "`{unknown}` was not stored");
    }

    let token = service.state.issue_bootstrap_token(Uuid::new_v4()).await;
    service
        .state
        .age_bootstrap_tokens(StdDuration::from_secs(30 * 60 + 1))
        .await;
    let status = mint(&service, &token).await.expect_err("expired");
    assert_answer(&status, Code::Unauthenticated, REFUSED, "expired");
    assert_eq!(
        held(&service).await,
        0,
        "an expired token is gone, not restored"
    );
    let status = mint(&service, &token).await.expect_err("still expired");
    assert_answer(&status, Code::Unauthenticated, REFUSED, "expired, again");
}

/// While one call holds the token (its database statement has not been answered) a parallel call
/// with the same token is refused at once, and the token is back when the first call fails: one
/// call at a time reaches the database, and the outage still does not cost the token.
#[tokio::test]
async fn a_token_in_use_is_refused_to_a_parallel_call_and_comes_back_when_the_call_fails() {
    let fake = FaultyPostgres::answering_after_release().await;
    let pool = PgPool::new(fake.url(), "vezha252").await.unwrap();
    let app = TestApp::in_memory().await;
    let service = service_over(&app, pool);
    let token = service.state.issue_bootstrap_token(Uuid::new_v4()).await;

    let first = {
        let service = service.clone();
        let token = token.clone();
        tokio::spawn(async move { mint(&service, &token).await.map(|_| ()) })
    };
    for _ in 0..500 {
        if !holds(&service, &token).await {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    assert!(
        !holds(&service, &token).await,
        "premise: the first call has taken the token and waits for the database"
    );

    let second = mint(&service, &token)
        .await
        .expect_err("the token is in use");
    assert_answer(&second, Code::Unauthenticated, REFUSED, "the parallel call");
    assert!(
        !first.is_finished(),
        "premise: the first call is still waiting"
    );

    fake.release();
    let first = first.await.unwrap().expect_err("the statement fails");
    assert_answer(&first, Code::Internal, STATEMENT_FAILED, "the first call");
    assert!(
        holds(&service, &token).await,
        "the failed call gave the token back"
    );
}

/// A call that is DROPPED while it waits for the database (its caller went away) gives the token
/// back, with its original expiry: no identity secret can have been stored yet, so the agent that
/// gave up during the outage still has its token (VEZHA-252 QA: this used to stay spent).
#[tokio::test]
async fn a_call_dropped_before_the_secret_could_be_stored_gives_the_token_back() {
    let fake = FaultyPostgres::answering_after_release().await;
    let pool = PgPool::new(fake.url(), "vezha252").await.unwrap();
    let app = TestApp::in_memory().await;
    let service = service_over(&app, pool);
    let token = service.state.issue_bootstrap_token(Uuid::new_v4()).await;
    service
        .state
        .age_bootstrap_tokens(StdDuration::from_secs(7 * 60))
        .await;
    let expires_at = service.state.bootstrap_tokens.read().await[&token].expires_at;

    for attempt in 1..=2 {
        let call = {
            let service = service.clone();
            let token = token.clone();
            tokio::spawn(async move { mint(&service, &token).await.map(|_| ()) })
        };
        for _ in 0..500 {
            if !holds(&service, &token).await {
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }
        assert!(
            !holds(&service, &token).await,
            "attempt {attempt}, premise: the call has taken the token and waits for the database"
        );
        call.abort();
        assert!(
            call.await.unwrap_err().is_cancelled(),
            "premise: the call was dropped"
        );
        for _ in 0..500 {
            if holds(&service, &token).await {
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }
        assert!(
            holds(&service, &token).await,
            "attempt {attempt}: the dropped call gave the token back"
        );
        assert_eq!(
            service.state.bootstrap_tokens.read().await[&token].expires_at,
            expires_at,
            "attempt {attempt}: the lifetime is not extended"
        );
    }

    // the retry after the drop reaches the database (here: it fails, and says so), it is not refused
    fake.release();
    let status = mint(&service, &token)
        .await
        .expect_err("every statement fails");
    assert_answer(
        &status,
        Code::Internal,
        STATEMENT_FAILED,
        "the retry after the drops",
    );
}

/// The drop guard itself: it gives the token back only while no secret could have been stored,
/// never twice, never over a present entry, never an expired session, and nothing after the call
/// decided the token is spent.
#[tokio::test]
async fn the_guard_puts_a_token_back_on_drop_only_while_no_secret_could_be_stored() {
    let tokens: BootstrapTokens = Arc::default();
    let session = |minutes: i64| BootstrapSession {
        server_id: Uuid::new_v4(),
        expires_at: if minutes >= 0 {
            datetime::plus_minutes(datetime::now(), minutes)
        } else {
            datetime::test_support::minus_duration(datetime::now(), StdDuration::from_secs(60))
        },
    };
    let guard = |name: &str, session: BootstrapSession| TakenToken {
        tokens: tokens.clone(),
        token: name.to_string(),
        session: Some(session),
        on_drop: true,
    };
    let settle = || tokio::time::sleep(StdDuration::from_millis(150));
    let has = |name: &'static str| {
        let tokens = tokens.clone();
        async move { tokens.read().await.get(name).map(|s| s.server_id) }
    };

    // armed: back, unchanged
    let kept = session(5);
    drop(guard("armed", kept.clone()));
    settle().await;
    assert_eq!(has("armed").await, Some(kept.server_id));
    assert_eq!(tokens.read().await["armed"].expires_at, kept.expires_at);

    // the secret may have been stored: stays spent
    let mut g = guard("persisting", session(5));
    g.secret_may_be_stored();
    drop(g);
    // the call decided the token is spent (a mint, owner out, server gone, signing failure)
    let mut g = guard("spent", session(5));
    g.spent();
    drop(g);
    // an expired session is never put back
    drop(guard("expired", session(-1)));
    // a present entry is not overwritten
    let present = session(5);
    tokens
        .write()
        .await
        .insert("present".into(), present.clone());
    drop(guard("present", session(5)));
    settle().await;
    assert_eq!(has("persisting").await, None, "secret may be stored: spent");
    assert_eq!(has("spent").await, None, "decided spent");
    assert_eq!(has("expired").await, None, "expired");
    assert_eq!(
        has("present").await,
        Some(present.server_id),
        "not overwritten"
    );

    // given back by the failure path, then a retry took it: the guard's drop does not restore it again
    let mut g = guard("once", session(5));
    g.give_back().await;
    assert!(
        tokens.write().await.remove("once").is_some(),
        "given back by the call"
    );
    drop(g);
    settle().await;
    assert_eq!(
        has("once").await,
        None,
        "a second put-back would make the token reusable"
    );
}

/// The store half of the fix, alone: a restored token comes back unchanged (its expiry is not
/// extended), is never written over a present entry, and is not resurrected once expired.
#[tokio::test]
async fn restoring_is_compare_and_restore_and_keeps_the_expiry() {
    let (_fake, pool) = dead_pool().await;
    let app = TestApp::in_memory().await;
    let service = service_over(&app, pool);
    let state = &service.state;

    let token = state.issue_bootstrap_token(Uuid::new_v4()).await;
    state
        .age_bootstrap_tokens(StdDuration::from_secs(10 * 60))
        .await;
    let taken = state.consume_bootstrap_token(&token).await.expect("valid");
    assert!(!holds(&service, &token).await, "taking removes it");
    let expires_at = taken.expires_at;
    restore_bootstrap_token(&state.bootstrap_tokens, &token, taken.clone()).await;
    let back = state
        .consume_bootstrap_token(&token)
        .await
        .expect("restored");
    assert_eq!(back.server_id, taken.server_id);
    assert_eq!(back.expires_at, expires_at, "the lifetime is not extended");

    // a present entry is not overwritten
    let other = BootstrapSession {
        server_id: Uuid::new_v4(),
        expires_at,
    };
    restore_bootstrap_token(&state.bootstrap_tokens, &token, back.clone()).await;
    restore_bootstrap_token(&state.bootstrap_tokens, &token, other).await;
    let kept = state
        .consume_bootstrap_token(&token)
        .await
        .expect("present");
    assert_eq!(kept.server_id, back.server_id, "the first restore stands");

    // an expired session is not put back
    let expired = BootstrapSession {
        server_id: Uuid::new_v4(),
        expires_at: datetime::test_support::minus_duration(
            datetime::now(),
            StdDuration::from_secs(1),
        ),
    };
    restore_bootstrap_token(&state.bootstrap_tokens, &token, expired).await;
    assert_eq!(held(&service).await, 0, "an expired token is not restored");
}

/// The shape of the fix in the production source: the token is taken before any database step,
/// it is given back in ONE place (the failure of the database work), and the refusals and the
/// signing failure are marked as spent.
#[test]
fn the_mint_takes_the_token_first_and_gives_it_back_in_one_place() {
    let source = include_str!("../grpc_modes.rs");
    let start = source.find("async fn mint_cert(").expect("mint_cert");
    let end = source[start..]
        .find("struct AgentControlGrpcService")
        .expect("the end of the Enrollment impl")
        + start;
    let mint = &source[start..end];
    let at = |needle: &str| {
        mint.find(needle)
            .unwrap_or_else(|| panic!("`{needle}` in mint_cert"))
    };
    assert_eq!(mint.matches("consume_bootstrap_token(").count(), 1);
    assert_eq!(mint.matches("give_back(").count(), 1);
    assert!(
        at("consume_bootstrap_token(") < at("within_db_bound(")
            && at("within_db_bound(") < at("give_back("),
        "taken before the database work, restored after it"
    );
    // a dropped call stops giving the token back right before the statement that stores the secret
    assert_eq!(mint.matches("secret_may_be_stored()").count(), 1);
    assert!(
        at("secret_may_be_stored()") < at("UPDATE servers SET identity_secret")
            && at("ensure_server_exists(") < at("secret_may_be_stored()")
            && at("mint_agent_cert(") < at("secret_may_be_stored()"),
        "armed for the lookups, the CA and the signing; disarmed before the persist"
    );
    assert_eq!(
        mint.matches(".spent()").count(),
        2,
        "a mint and a refusal leave it spent"
    );
    // three database steps give the token back; owner out, server gone and the signing failure do not
    // (each count includes the arm of the final `match`)
    assert_eq!(mint.matches("TokenFate::Restored").count(), 3 + 1);
    assert_eq!(mint.matches("TokenFate::Spent").count(), 2 + 1);
}

// ---------------------------------------------------------------------------
// The database tier: a real mint
// ---------------------------------------------------------------------------

mod with_database {
    use super::*;
    use crate::characterization::assert_clean_environment;
    use crate::connect_postgres;
    use crate::oidc_stub::SeedUser;
    use crate::pg_test_harness::TestDb;

    struct World {
        app: TestApp,
        admin: tokio_postgres::Client,
        server: Uuid,
        blocked_server: Uuid,
    }

    impl World {
        async fn create() -> World {
            assert_clean_environment();
            let db = TestDb::create().await.expect("create the test database");
            let admin = connect_postgres(db.url(), "vezha252-setup")
                .await
                .expect("connect");
            let mut seeded = Vec::new();
            for (n, blocked) in [(0, false), (1, true)] {
                let mut user = SeedUser::new(&format!("owner-{n}@vezha.test"));
                if blocked {
                    user = user.blocked();
                }
                user.insert(&admin).await;
                let (cluster, server) = (Uuid::new_v4(), Uuid::new_v4());
                admin
                    .batch_execute(&format!(
                        "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{}', 'c{n}', 300);
                         INSERT INTO servers (id, cluster_id, name) VALUES ('{server}', '{cluster}', 's{n}');",
                        user.id
                    ))
                    .await
                    .expect("seed a cluster and a server");
                seeded.push(server);
            }
            let app = TestApp::with_database(db).await;
            World {
                app,
                admin,
                server: seeded[0],
                blocked_server: seeded[1],
            }
        }

        async fn exec(&self, sql: &str) {
            self.admin
                .batch_execute(sql)
                .await
                .unwrap_or_else(|e| panic!("`{sql}`: {e}"));
        }

        async fn identity_secret(&self, server: Uuid) -> Option<Vec<u8>> {
            self.admin
                .query_one(
                    "SELECT identity_secret FROM servers WHERE id = $1",
                    &[&server],
                )
                .await
                .expect("the server row")
                .get(0)
        }

        fn url(&self) -> String {
            self.app.db.as_ref().expect("a database").url().to_string()
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// THE REPORTED CASE, end to end: the database goes away, MintCert answers the outage text,
    /// the database comes back, the SAME token mints (it answered `[0x000C0004]` before the fix),
    /// the secret is stored, and the token is spent by that mint.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn the_same_token_mints_when_the_database_is_back() {
        let world = World::create().await;
        let endpoint = FaultyPostgres::forwarding(&world.url()).await;
        let pool = PgPool::new(endpoint.url(), "vezha252-outage")
            .await
            .unwrap();
        let enrollment = Enrollment::start_with_pool(&world.app.state, pool.clone()).await;
        let client = enrollment.client().await;
        let token = enrollment
            .runtime()
            .issue_bootstrap_token(world.server)
            .await;
        let request = || grpc::MintCertRequest {
            bootstrap_token: token.clone(),
        };

        endpoint.cut();
        until_closed(&pool).await;
        let status = client
            .mint_cert(request())
            .await
            .expect_err("the database is down");
        assert_answer(&status, Code::Internal, DOWN, "during the outage");
        assert_eq!(world.identity_secret(world.server).await, None);

        // the database is back; the pool may take a hold-off window to reconnect, which
        // answers the outage text again and does not spend the token either
        endpoint.restore();
        let mut answer = None;
        for _ in 0..200 {
            match client.mint_cert(request()).await {
                Err(status) if status.message() == DOWN => {
                    tokio::time::sleep(StdDuration::from_millis(100)).await;
                }
                other => {
                    answer = Some(other);
                    break;
                }
            }
        }
        let minted = answer
            .expect("the pool reconnects")
            .unwrap_or_else(|status| {
                panic!("the retry with the same token must succeed: {status:?}")
            });
        assert_eq!(
            world.identity_secret(world.server).await.map(|s| hex(&s)),
            Some(minted.identity_secret_hex.clone()),
            "the secret the agent got is the one stored"
        );

        // a successful mint spends the token
        let again = client
            .mint_cert(request())
            .await
            .expect_err("spent by the mint");
        assert_answer(&again, Code::Unauthenticated, REFUSED, "after the mint");
        assert!(!holds_in(&enrollment, &token).await);
    }

    async fn holds_in(enrollment: &Enrollment, token: &str) -> bool {
        enrollment
            .runtime()
            .bootstrap_tokens
            .read()
            .await
            .contains_key(token)
    }

    /// Single use under concurrency: sixteen parallel calls with one token, exactly one mints, the
    /// others are refused with the refusal text, and the stored secret is the winner's (no loser
    /// rotated it).
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn parallel_calls_with_one_token_mint_exactly_once() {
        let world = World::create().await;
        let enrollment = Enrollment::start(&world.app.state).await;
        let client = enrollment.client().await;
        let token = enrollment
            .runtime()
            .issue_bootstrap_token(world.server)
            .await;

        let mut set = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let client = client.clone();
            let token = token.clone();
            set.spawn(async move {
                client
                    .mint_cert(grpc::MintCertRequest {
                        bootstrap_token: token,
                    })
                    .await
            });
        }
        let mut winners = Vec::new();
        let mut refused = 0;
        while let Some(answer) = set.join_next().await {
            match answer.unwrap() {
                Ok(minted) => winners.push(minted),
                Err(status) => {
                    assert_answer(&status, Code::Unauthenticated, REFUSED, "a loser");
                    refused += 1;
                }
            }
        }
        assert_eq!(winners.len(), 1, "exactly one call mints");
        assert_eq!(refused, 15);
        assert_eq!(
            world.identity_secret(world.server).await.map(|s| hex(&s)),
            Some(winners[0].identity_secret_hex.clone()),
            "the stored secret is the winner's"
        );
        assert!(!holds_in(&enrollment, &token).await);
    }

    /// Parallel calls while the database work fails (the identity secret cannot be stored): every
    /// answer is the refusal or the persist failure, nothing is stored, and once the fault is gone
    /// the same token mints exactly once.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn a_failed_persist_gives_the_token_back_also_under_parallel_calls() {
        let world = World::create().await;
        let enrollment = Enrollment::start(&world.app.state).await;
        let client = enrollment.client().await;
        let token = enrollment
            .runtime()
            .issue_bootstrap_token(world.server)
            .await;
        world
            .exec("ALTER TABLE servers RENAME COLUMN identity_secret TO identity_secret_gone")
            .await;

        let mut set = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let client = client.clone();
            let token = token.clone();
            set.spawn(async move {
                client
                    .mint_cert(grpc::MintCertRequest {
                        bootstrap_token: token,
                    })
                    .await
            });
        }
        let mut persisted_failures = 0;
        while let Some(answer) = set.join_next().await {
            let status = answer.unwrap().expect_err("the secret cannot be stored");
            match status.code() {
                Code::Unauthenticated => {
                    assert_answer(&status, Code::Unauthenticated, REFUSED, "a parallel call")
                }
                _ => {
                    assert_answer(
                        &status,
                        Code::Internal,
                        PERSIST_FAILED,
                        "the call that held the token",
                    );
                    persisted_failures += 1;
                }
            }
        }
        assert!(
            persisted_failures >= 1,
            "at least one call reached the database"
        );
        assert!(
            holds_in(&enrollment, &token).await,
            "the failures gave the token back"
        );

        world
            .exec("ALTER TABLE servers RENAME COLUMN identity_secret_gone TO identity_secret")
            .await;
        assert_eq!(
            world.identity_secret(world.server).await,
            None,
            "nothing was stored"
        );
        let minted = client
            .mint_cert(grpc::MintCertRequest {
                bootstrap_token: token.clone(),
            })
            .await
            .expect("the fault is gone: the same token mints");
        assert_eq!(
            world.identity_secret(world.server).await.map(|s| hex(&s)),
            Some(minted.identity_secret_hex)
        );
        let status = client
            .mint_cert(grpc::MintCertRequest {
                bootstrap_token: token,
            })
            .await
            .expect_err("spent by the mint");
        assert_answer(&status, Code::Unauthenticated, REFUSED, "after the mint");
    }

    /// The owner lookup (the first database step after the token is taken) fails closed with the
    /// database failure and gives the token back: when the lookup works again the same token mints.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn a_failed_owner_lookup_gives_the_token_back() {
        let world = World::create().await;
        let enrollment = Enrollment::start(&world.app.state).await;
        let client = enrollment.client().await;
        let token = enrollment
            .runtime()
            .issue_bootstrap_token(world.server)
            .await;
        world
            .exec("ALTER TABLE app_users RENAME COLUMN platform_paused TO platform_paused_gone")
            .await;
        let status = client
            .mint_cert(grpc::MintCertRequest {
                bootstrap_token: token.clone(),
            })
            .await
            .expect_err("fails closed");
        assert_answer(
            &status,
            Code::Internal,
            STATEMENT_FAILED,
            "the owner lookup",
        );
        assert_eq!(world.identity_secret(world.server).await, None);
        world
            .exec("ALTER TABLE app_users RENAME COLUMN platform_paused_gone TO platform_paused")
            .await;
        client
            .mint_cert(grpc::MintCertRequest {
                bootstrap_token: token,
            })
            .await
            .expect("the lookup works again: the same token mints");
    }

    /// What says the token cannot be used leaves it spent: an owner who is out and a server that
    /// is gone answer as they always did, and the token is not in the store afterwards (the
    /// failure path restores nothing), whatever happens to the owner or the server later.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn a_refused_token_stays_spent() {
        let world = World::create().await;
        let enrollment = Enrollment::start(&world.app.state).await;
        let client = enrollment.client().await;

        // the owner is blocked
        let token = enrollment
            .runtime()
            .issue_bootstrap_token(world.blocked_server)
            .await;
        let status = client
            .mint_cert(grpc::MintCertRequest {
                bootstrap_token: token.clone(),
            })
            .await
            .expect_err("the owner is out");
        assert_answer(&status, Code::Unauthenticated, REFUSED, "owner out");
        assert!(!holds_in(&enrollment, &token).await, "owner out: spent");
        assert_eq!(world.identity_secret(world.blocked_server).await, None);

        // the server is gone
        let token = enrollment
            .runtime()
            .issue_bootstrap_token(world.server)
            .await;
        world
            .exec(&format!(
                "DELETE FROM servers WHERE id = '{}'",
                world.server
            ))
            .await;
        let status = client
            .mint_cert(grpc::MintCertRequest {
                bootstrap_token: token.clone(),
            })
            .await
            .expect_err("the server is gone");
        assert_answer(&status, Code::NotFound, SERVER_GONE, "server gone");
        assert!(!holds_in(&enrollment, &token).await, "server gone: spent");
        let status = client
            .mint_cert(grpc::MintCertRequest {
                bootstrap_token: token,
            })
            .await
            .expect_err("spent");
        assert_answer(
            &status,
            Code::Unauthenticated,
            REFUSED,
            "server gone, again",
        );
    }
}
