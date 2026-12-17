//! The bootstrap token of `MintCert`: spent by a mint, not by an outage (VEZHA-252), and kept in
//! the database, not in the process (VEZHA-168).
//!
//! `MintCert` used to take the token out of the process's store BEFORE its database work: after a
//! database outage (or any database failure of the call) the token was gone and the agent's retry
//! with the same token answered `[0x000C0004] Invalid bootstrap token` instead of succeeding; the
//! agent had to be enrolled again. The token is TAKEN first (single use under concurrency: of
//! any number of parallel calls with one token exactly one gets it, so exactly one reaches the
//! rest of the database work) and is put back only when the database work it guards fails
//! (`restore_bootstrap_token`, compare-and-restore: only a token that was valid when it was
//! taken, only when its row is absent, with its original expiry). A mint that succeeds, an answer
//! that says the token cannot be used (owner out, server gone) and an unknown or expired token
//! leave it spent.
//!
//! VEZHA-168: the token is a row of `bootstrap_tokens` (its SHA-256, the server, an expiry on the
//! DATABASE's clock) taken by ONE `DELETE ... RETURNING`, so it is valid on any replica and across
//! a restart. The take is itself a database statement, so a database that is down or failing
//! answers the fixed text BEFORE the token is touched: the plain tests below pin that (a fake
//! endpoint that is down, or fails every statement, or holds every statement) and the form check
//! that needs no database; every test that needs a token that exists, and the give-back after
//! the take, is in the database tier (`#[ignore]`d, `VEZHA_TEST_DATABASE_URL`,
//! `rust-backend/TESTING.md`).
//!
//! Why not peek, run the database work, then remove: two parallel calls would both peek the same
//! token and both rotate the server's identity secret, and the loser's secret would replace the
//! winner's (what MintCert persists is VEZHA-181's and is not changed here).

use super::*;
use crate::PgPool;
use crate::db_fault_harness::FaultyPostgres;
use crate::fake_agent::Enrollment;
use crate::http_harness::TestApp;

const DOWN: &str = "[0x000C0001] database unavailable";
const STATEMENT_FAILED: &str = "[0x000C000D] database operation failed";
const PERSIST_FAILED: &str = "[0x000C0012] persist identity secret";
const REFUSED: &str = "[0x000C0004] Invalid bootstrap token";

fn service_over(app: &TestApp, pool: PgPool) -> EnrollmentGrpcService {
    let runtime = crate::bootstrap::config::open_agent_runtime(&pool.conn_str, 4)
        .expect("the agent runtime over the pool's database");
    EnrollmentGrpcService {
        state: Arc::new(
            GrpcRuntimeState::new(
                pool,
                app.state.agent_hub.clone(),
                None,
                crate::redis_stub::disabled_cache(),
                None,
            )
            // (VEZHA-29 S-RAW-7: the bootstrap tokens and the CA are the agent runtime's, over the SAME database as the pool of the test)
            .with_agent_runtime(runtime),
        ),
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
            ..Default::default()
        }))
        .await
        .map(Response::into_inner)
}

fn assert_answer(status: &Status, code: Code, text: &str, what: &str) {
    assert_eq!(status.code(), code, "{what}: the gRPC code ({status:?})");
    assert_eq!(status.message(), text, "{what}: the text, exactly");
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
        if pool.all_connections_closed() {
            return;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    panic!("the pool's connection never closed");
}

/// THE REPORTED CASE (plain tier): a token, the database down. The take is a database statement,
/// so it fails first: the answer is the fixed outage text, every time, and nothing of the token
/// is touched (the database tier proves the same token mints when the database is back:
/// `the_same_token_mints_when_the_database_is_back`).
#[tokio::test]
async fn a_mint_on_a_database_that_is_down_answers_the_outage_text_every_time() {
    let (_fake, pool) = dead_pool().await;
    let app = TestApp::unconnected().await;
    let service = service_over(&app, pool);
    let token = unissued_bootstrap_token();

    for attempt in 1..=3 {
        let status = mint(&service, &token)
            .await
            .expect_err("the database is down");
        assert_answer(&status, Code::Internal, DOWN, &format!("attempt {attempt}"));
    }
}

/// The same for a database that is up and fails the statement (the take).
#[tokio::test]
async fn a_mint_whose_take_statement_fails_answers_the_fixed_failure_text() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "vezha252").await.unwrap();
    let app = TestApp::unconnected().await;
    // (VEZHA-29 S-RAW-7: the take is the agent runtime's statement; a live connection whose statements all fail is a runtime whose calls
    // all fail with a statement error: the adapter's own connect would not survive an endpoint that answers every statement with an error)
    let failing = Arc::new(vezha_application::testing::InMemoryAgentRuntime::new(
        Arc::new(vezha_application::testing::ManualClock::at_unix(
            1_798_761_600,
        )),
    ));
    failing.fail_with(Some(vezha_application::RepoError::Internal(
        "SQLSTATE 22012".to_string(),
    )));
    let service = EnrollmentGrpcService {
        state: Arc::new(
            (*service_over(&app, pool).state)
                .clone()
                .with_agent_runtime(failing),
        ),
    };
    let token = unissued_bootstrap_token();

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
    }
}

/// A token that is not of the form the issue makes (`<server id>:<secret>`) cannot be valid and is
/// refused with the refusal text BEFORE any database work, so the dead database changes nothing
/// (VEZHA-168: the take is keyed by the server id the token names).
#[tokio::test]
async fn a_token_that_is_not_of_the_issued_form_is_refused_without_the_database() {
    let (_fake, pool) = dead_pool().await;
    let app = TestApp::unconnected().await;
    let service = service_over(&app, pool);

    for malformed in [
        "",
        "nothing",
        ":",
        "no-uuid-here:abc",
        &Uuid::new_v4().to_string(),
    ] {
        let status = mint(&service, malformed).await.expect_err("never issued");
        assert_answer(&status, Code::Unauthenticated, REFUSED, malformed);
    }
    // a well-formed token that was never issued needs the database to be told so
    let status = mint(&service, &unissued_bootstrap_token())
        .await
        .expect_err("the database is down");
    assert_answer(&status, Code::Internal, DOWN, "a well-formed token");
}

/// VEZHA-37 G1k QA (the dev's survivor N-07: a hash that trims its input survived the whole database
/// tier, because every issued token is `<server id>:<simple uuid>` and no test presented a token with
/// whitespace): the hash is the SHA-256 of the EXACT bytes presented. A token with whitespace around
/// it (or a NUL, or in another case) is another token and must hash to another value, so that it
/// cannot be taken as the issued one; the two vectors pin the digest itself.
#[test]
fn qa_g1k_the_token_hash_is_the_sha256_of_the_exact_bytes_presented() {
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
    assert_eq!(
        hex(&bootstrap_token_hash("abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(&bootstrap_token_hash("")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    let token = unissued_bootstrap_token();
    let exact = bootstrap_token_hash(&token);
    assert_eq!(exact.len(), 32);
    for (what, presented) in [
        ("a trailing space", format!("{token} ")),
        ("a leading space", format!(" {token}")),
        ("a trailing newline", format!("{token}\n")),
        ("a trailing CRLF", format!("{token}\r\n")),
        ("a leading tab", format!("\t{token}")),
        ("a trailing no-break space", format!("{token}\u{a0}")),
        ("a trailing ideographic space", format!("{token}\u{3000}")),
        ("a trailing NUL", format!("{token}\0")),
        ("upper case", token.to_uppercase()),
    ] {
        assert_ne!(
            bootstrap_token_hash(&presented),
            exact,
            "{what}: another token must not hash to the issued one"
        );
    }
}

/// The same from the other end (VEZHA-37 G1k QA, N-07): the form check does not trim either. A token
/// whose SERVER part carries whitespace is not of the issued form and is refused before any database
/// work (a dead database must not change the answer), while a well-formed one needs the database.
#[tokio::test]
async fn qa_g1k_a_token_with_whitespace_around_its_server_id_is_refused_without_the_database() {
    let (_fake, pool) = dead_pool().await;
    let app = TestApp::unconnected().await;
    let service = service_over(&app, pool);
    let token = unissued_bootstrap_token();
    let (server, secret) = token.split_once(':').expect("the form");
    for (what, presented) in [
        ("a leading space", format!(" {token}")),
        ("a leading newline", format!("\n{token}")),
        ("a leading no-break space", format!("\u{a0}{token}")),
        ("a space before the colon", format!("{server} :{secret}")),
        ("a tab before the colon", format!("{server}\t:{secret}")),
    ] {
        let status = mint(&service, &presented).await.expect_err(what);
        assert_answer(&status, Code::Unauthenticated, REFUSED, what);
    }
    let status = mint(&service, &token)
        .await
        .expect_err("the database is down");
    assert_answer(&status, Code::Internal, DOWN, "the well-formed token");
}

/// The statements, in the production source (VEZHA-29 S-RAW-7: they are the `AgentRuntime` port's): ONE statement takes (`DELETE ...
/// RETURNING`, keyed by the hash and the server, on the database clock), the issue is ONE unit (the cleanup of the server's expired rows and
/// the insert), the row carries the hash and never the token, and the in-process map is gone (VEZHA-168).
#[test]
fn the_token_is_stored_as_a_hash_and_taken_by_one_statement() {
    let source = crate::source_corpus::GRPC_MODES;
    let body = |from: &str, to: &str| {
        let start = source.find(from).unwrap_or_else(|| panic!("`{from}`"));
        let end = source[start..].find(to).unwrap_or_else(|| panic!("`{to}`")) + start;
        &source[start..end]
    };
    let issue = body(
        "async fn issue_bootstrap_token(",
        "pub(crate) async fn age_bootstrap_tokens",
    );
    assert!(issue.contains("bootstrap_token_hash(&token)"), "hashes");
    assert!(
        issue.contains(".issue_bootstrap_token(hash, server_id, BOOTSTRAP_TOKEN_TTL_MINUTES)"),
        "hands the hash, never the token, to the port"
    );
    assert!(!issue.contains(".execute("), "no statement of its own");
    let take = body(
        "async fn consume_bootstrap_token(",
        "async fn restore_bootstrap_token(",
    );
    assert!(take.contains(".take_bootstrap_token(hash, server_id)"));
    assert!(!take.contains("query_opt(") && !take.contains("DELETE FROM"));
    assert!(
        !source.contains("bootstrap_tokens: Arc<RwLock<HashMap"),
        "the in-memory map is not a second source of truth"
    );
    // the statements, in the adapter: the take is ONE `DELETE .. RETURNING` keyed by the hash and the server on the database clock; the issue
    // is one transaction (the cleanup, then the insert) with the interval a bound parameter
    let adapter =
        &include_str!("../../../vezha-adapter-postgres/src/agent_runtime.rs").replace("\r\n", "\n");
    let take_statement = &adapter[adapter.find("macro_rules! take_query").expect("the take")..];
    let take_statement = &take_statement[..take_statement.find("\n}\n").expect("its end")];
    assert!(take_statement.contains("bootstrap_tokens::token_hash.eq($hash)"));
    assert!(take_statement.contains("bootstrap_tokens::server_id.eq($server)"));
    assert!(take_statement.contains("bootstrap_tokens::expires_at.gt(clock!())"));
    assert!(take_statement.contains(".returning("));
    let issue_unit = &adapter[adapter.find("async fn issue(").expect("the issue")..];
    let issue_unit = &issue_unit[..issue_unit.find("\n}\n").expect("its end")];
    assert_eq!(
        issue_unit.matches("conn.transaction").count(),
        1,
        "one unit"
    );
    assert!(
        issue_unit
            .find("expires_at.le(clock!())")
            .expect("the cleanup")
            < issue_unit
                .find("insert_into(bootstrap_tokens::table)")
                .expect("the insert"),
        "the cleanup of the expired rows first, then the insert"
    );
    assert!(
        issue_unit.contains("clock!() + minutes(ttl)"),
        "the database clock"
    );
}

/// The shape of the fix in the production source: the token is taken before any database step of
/// the mint, it is given back in ONE place (the failure of the database work), and the refusals
/// and the signing failure are marked as spent.
#[test]
fn the_mint_takes_the_token_first_and_gives_it_back_in_one_place() {
    let source = crate::source_corpus::GRPC_MODES;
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
// The database tier: a real mint, real rows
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

        /// A runtime state of its own (its own pool, hub and caches) on the same database: a
        /// second replica, or the same process after a restart.
        async fn service(&self, name: &str) -> EnrollmentGrpcService {
            let pool = PgPool::new(&self.url(), name).await.expect("a pool");
            service_over(&self.app, pool)
        }

        /// Whether the table holds the row of this token (by its hash).
        async fn has_row(&self, token: &str) -> bool {
            self.admin
                .query_one(
                    "SELECT count(*) FROM bootstrap_tokens WHERE token_hash = $1",
                    &[&bootstrap_token_hash(token)],
                )
                .await
                .expect("count")
                .get::<_, i64>(0)
                == 1
        }

        async fn rows(&self) -> i64 {
            self.admin
                .query_one("SELECT count(*) FROM bootstrap_tokens", &[])
                .await
                .expect("count")
                .get(0)
        }

        async fn expires_at(&self, token: &str) -> Option<Timestamp> {
            self.admin
                .query_opt(
                    "SELECT expires_at FROM bootstrap_tokens WHERE token_hash = $1",
                    &[&bootstrap_token_hash(token)],
                )
                .await
                .expect("the row")
                .map(|row| row.get(0))
        }

        /// A row seeded directly, with any expiry (SQL text, on the database's clock).
        async fn seed_row(&self, token: &str, server: Uuid, expires_at_sql: &str) {
            self.admin
                .execute(
                    &format!(
                        "INSERT INTO bootstrap_tokens (token_hash, server_id, expires_at) \
                         VALUES ($1, $2, {expires_at_sql})"
                    ),
                    &[&bootstrap_token_hash(token), &server],
                )
                .await
                .expect("seed a token row");
        }
    }

    async fn holds_in(world: &World, token: &str) -> bool {
        world.has_row(token).await
    }

    /// Polls until the row of `token` is present (a put-back runs on a task), or five seconds.
    async fn until_row(world: &World, token: &str) -> bool {
        for _ in 0..250 {
            if world.has_row(token).await {
                return true;
            }
            tokio::time::sleep(StdDuration::from_millis(20)).await;
        }
        false
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn guard(
        service: &EnrollmentGrpcService,
        token: &str,
        session: BootstrapSession,
    ) -> TakenToken {
        TakenToken {
            state: (*service.state).clone(),
            token: token.to_string(),
            session: Some(session),
            on_drop: true,
        }
    }

    async fn issue(service: &EnrollmentGrpcService, server: Uuid) -> String {
        service
            .state
            .issue_bootstrap_token(server)
            .await
            .expect("issue a token")
    }

    async fn take(service: &EnrollmentGrpcService, token: &str) -> Option<BootstrapSession> {
        service
            .state
            .consume_bootstrap_token(token)
            .await
            .expect("the take statement")
    }

    // -- VEZHA-168: the token is a row ---------------------------------------------------------

    /// THE REPORTED CASE of VEZHA-168: a token issued by one runtime state is accepted exactly once
    /// by ANOTHER state object on the same database (a second replica, or the process after a
    /// restart); a second use fails on either state.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn a_token_issued_by_one_state_is_accepted_once_by_another_state_on_the_same_database() {
        let world = World::create().await;
        let (first, second) = (
            world.service("replica-1").await,
            world.service("replica-2").await,
        );
        let token = issue(&first, world.server).await;
        assert!(world.has_row(&token).await);

        let minted = mint(&second, &token)
            .await
            .expect("the other state accepts the token");
        assert_eq!(
            world.identity_secret(world.server).await.map(|s| hex(&s)),
            Some(minted.identity_secret_hex)
        );
        assert!(!world.has_row(&token).await, "a mint spends the row");
        for (name, service) in [("issuer", &first), ("other", &second)] {
            let status = mint(service, &token).await.expect_err("single use");
            assert_answer(&status, Code::Unauthenticated, REFUSED, name);
        }
    }

    /// A token for another server, a wrong token and a token of nobody are refused and touch no
    /// row: the take is keyed by the hash AND the server.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn a_wrong_token_and_another_servers_token_are_refused_and_touch_no_row() {
        let world = World::create().await;
        let service = world.service("replica").await;
        let token = issue(&service, world.server).await;
        let other = issue(&service, world.blocked_server).await;
        assert_eq!(world.rows().await, 2);

        // the right secret behind the OTHER server's id, a wrong secret, a never-issued token
        let secret = token.split_once(':').expect("form").1;
        let swapped = format!("{}:{secret}", world.blocked_server);
        let wrong_secret = format!("{}:{}", world.server, Uuid::new_v4().as_simple());
        for (what, presented) in [
            ("the secret under another server id", swapped),
            ("a wrong secret", wrong_secret),
            ("a token nobody issued", unissued_bootstrap_token()),
        ] {
            let status = mint(&service, &presented).await.expect_err(what);
            assert_answer(&status, Code::Unauthenticated, REFUSED, what);
        }
        assert_eq!(world.rows().await, 2, "no row was taken");
        assert!(world.has_row(&token).await && world.has_row(&other).await);

        // a row whose `server_id` column is another server's: the hash alone does not take it
        let forged = format!("{}:{}", world.server, Uuid::new_v4().as_simple());
        world
            .seed_row(
                &forged,
                world.blocked_server,
                "now() + interval '10 minutes'",
            )
            .await;
        assert!(
            take(&service, &forged).await.is_none(),
            "the server must match too"
        );
        assert!(world.has_row(&forged).await);

        // the right token still works
        mint(&service, &token).await.expect("the right token mints");
    }

    /// VEZHA-37 G1k QA (N-07): the token is taken by the hash of the EXACT bytes presented, through the
    /// real `MintCert` path. The issued token with whitespace around it is not the issued token: refused
    /// with the refusal text, no row taken, and the exact token still mints afterwards.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn qa_g1k_a_token_presented_with_whitespace_is_not_the_issued_token_and_spends_nothing() {
        let world = World::create().await;
        let service = world.service("replica").await;
        let token = issue(&service, world.server).await;
        assert_eq!(world.rows().await, 1);

        for (what, presented) in [
            ("a trailing space", format!("{token} ")),
            ("a trailing newline", format!("{token}\n")),
            ("a trailing CRLF", format!("{token}\r\n")),
            ("a leading space", format!(" {token}")),
            ("a trailing tab", format!("{token}\t")),
            ("a trailing no-break space", format!("{token}\u{a0}")),
            ("upper case", token.to_uppercase()),
        ] {
            let status = mint(&service, &presented).await.expect_err(what);
            assert_answer(&status, Code::Unauthenticated, REFUSED, what);
            assert!(
                world.has_row(&token).await,
                "{what}: the issued token's row is untouched"
            );
            assert!(
                take(&service, &presented).await.is_none(),
                "{what}: the take"
            );
        }
        assert_eq!(world.rows().await, 1, "nothing was taken");
        mint(&service, &token)
            .await
            .expect("the exact token still mints");
    }

    /// Expiry is the DATABASE's clock: a row whose `expires_at` is in the past (seeded) is refused
    /// by every state and not taken as a valid token; the token ages out 30 minutes after the
    /// issue; the issue sets that lifetime.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn an_expired_token_is_refused_by_the_database_clock() {
        let world = World::create().await;
        let service = world.service("replica").await;

        let expired = format!("{}:{}", world.server, Uuid::new_v4().as_simple());
        world
            .seed_row(&expired, world.server, "now() - interval '1 second'")
            .await;
        let status = mint(&service, &expired).await.expect_err("expired");
        assert_answer(
            &status,
            Code::Unauthenticated,
            REFUSED,
            "seeded in the past",
        );
        assert_eq!(
            world.identity_secret(world.server).await,
            None,
            "nothing minted"
        );

        // the lifetime of an issued token: thirty minutes on the database clock
        let token = issue(&service, world.server).await;
        let lifetime: f64 = world
            .admin
            .query_one(
                "SELECT extract(epoch FROM expires_at - now())::float8 FROM bootstrap_tokens \
                 WHERE token_hash = $1",
                &[&bootstrap_token_hash(&token)],
            )
            .await
            .expect("row")
            .get(0);
        assert!(
            (29.0 * 60.0..=30.0 * 60.0).contains(&lifetime),
            "30 minutes from the issue, got {lifetime} s"
        );
        service
            .state
            .age_bootstrap_tokens(StdDuration::from_secs(30 * 60 + 1))
            .await;
        let status = mint(&service, &token).await.expect_err("aged out");
        assert_answer(&status, Code::Unauthenticated, REFUSED, "aged 30 minutes");
        assert_eq!(world.identity_secret(world.server).await, None);
    }

    /// ONLY the hash is stored: the row's hash is the SHA-256 of the token, and the token appears
    /// in no column of the table.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn only_the_hash_of_a_token_is_stored() {
        let world = World::create().await;
        let service = world.service("replica").await;
        let token = issue(&service, world.server).await;
        let (secret_part, row_text): (String, String) = {
            let row = world
                .admin
                .query_one("SELECT t::text, t::text FROM bootstrap_tokens t", &[])
                .await
                .expect("the one row");
            (
                token.split_once(':').expect("form").1.to_string(),
                row.get(0),
            )
        };
        assert!(!row_text.contains(&token), "the token is not in the row");
        assert!(!row_text.contains(&secret_part), "nor is its secret part");
        let hash: Vec<u8> = world
            .admin
            .query_one("SELECT token_hash FROM bootstrap_tokens", &[])
            .await
            .expect("row")
            .get(0);
        assert_eq!(hash.len(), 32, "a SHA-256");
        assert_eq!(hash, bootstrap_token_hash(&token));
        let columns: Vec<String> = world
            .admin
            .query(
                "SELECT column_name FROM information_schema.columns \
                 WHERE table_name = 'bootstrap_tokens' ORDER BY ordinal_position",
                &[],
            )
            .await
            .expect("columns")
            .iter()
            .map(|r| r.get(0))
            .collect();
        assert_eq!(
            columns,
            ["token_hash", "server_id", "expires_at", "created_at"]
        );
    }

    /// Deleting a server removes its tokens (the cascade) and only its own: the other servers'
    /// tokens are untouched and still mint.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn deleting_a_server_cascades_its_tokens_and_touches_no_other() {
        let world = World::create().await;
        let service = world.service("replica").await;
        let (a1, a2) = (
            issue(&service, world.server).await,
            issue(&service, world.server).await,
        );
        let b = issue(&service, world.blocked_server).await;
        assert_eq!(world.rows().await, 3);

        world
            .exec(&format!(
                "DELETE FROM servers WHERE id = '{}'",
                world.server
            ))
            .await;
        assert!(
            !world.has_row(&a1).await && !world.has_row(&a2).await,
            "cascaded"
        );
        assert!(
            world.has_row(&b).await,
            "another server's token is untouched"
        );
        assert_eq!(world.rows().await, 1);
        for token in [&a1, &a2] {
            let status = mint(&service, token).await.expect_err("server deleted");
            assert_answer(
                &status,
                Code::Unauthenticated,
                REFUSED,
                "a deleted server's token",
            );
        }
    }

    /// The issue deletes THIS server's expired rows (in the same statement) and no other row.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn issuing_cleans_only_the_servers_own_expired_rows() {
        let world = World::create().await;
        let service = world.service("replica").await;
        let (old_own, old_other, live_own) = (
            format!("{}:old", world.server),
            format!("{}:old", world.blocked_server),
            format!("{}:live", world.server),
        );
        world
            .seed_row(&old_own, world.server, "now() - interval '1 minute'")
            .await;
        world
            .seed_row(
                &old_other,
                world.blocked_server,
                "now() - interval '1 minute'",
            )
            .await;
        world
            .seed_row(&live_own, world.server, "now() + interval '5 minutes'")
            .await;

        let fresh = issue(&service, world.server).await;
        assert!(
            !world.has_row(&old_own).await,
            "this server's expired row is gone"
        );
        assert!(world.has_row(&old_other).await, "another server's is left");
        assert!(world.has_row(&live_own).await, "a live token is left");
        assert!(world.has_row(&fresh).await);
    }

    // -- VEZHA-252: the give-back, on the table -------------------------------------------------

    /// The restore: a taken token comes back with its ORIGINAL expiry (not extended), a row that
    /// is present is never overwritten, and an expired session is not resurrected.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn restoring_is_compare_and_restore_and_keeps_the_expiry() {
        let world = World::create().await;
        let service = world.service("replica").await;
        let state = &service.state;

        let token = issue(&service, world.server).await;
        state
            .age_bootstrap_tokens(StdDuration::from_secs(10 * 60))
            .await;
        let before = world.expires_at(&token).await.expect("row");
        let taken = take(&service, &token).await.expect("valid");
        assert!(!world.has_row(&token).await, "taking removes the row");
        assert_eq!(
            taken.expires_at, before,
            "the take returns the stored expiry"
        );
        state.restore_bootstrap_token(&token, &taken).await;
        assert_eq!(
            world.expires_at(&token).await,
            Some(before),
            "the lifetime is not extended"
        );

        // a present row is not overwritten
        let other = BootstrapSession {
            server_id: world.blocked_server,
            expires_at: datetime::plus_minutes(datetime::now(), 25),
        };
        state.restore_bootstrap_token(&token, &other).await;
        assert_eq!(
            world.expires_at(&token).await,
            Some(before),
            "the first restore stands"
        );
        let kept = take(&service, &token).await.expect("present");
        assert_eq!(kept.server_id, world.server, "not overwritten");

        // an expired session is not put back
        let expired = BootstrapSession {
            server_id: world.server,
            expires_at: datetime::test_support::minus_duration(
                datetime::now(),
                StdDuration::from_secs(1),
            ),
        };
        state.restore_bootstrap_token(&token, &expired).await;
        assert!(
            !world.has_row(&token).await,
            "an expired token is not restored"
        );
        assert_eq!(world.rows().await, 0);
    }

    /// The drop guard itself: it gives the token back only while no secret could have been stored,
    /// never twice, never over a present row, never an expired session, and nothing after the call
    /// decided the token is spent.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn the_guard_puts_a_token_back_on_drop_only_while_no_secret_could_be_stored() {
        let world = World::create().await;
        let service = world.service("replica").await;
        let taken = |token: String| {
            let service = service.clone();
            async move { take(&service, &token).await.expect("valid") }
        };

        // armed: back, unchanged
        let armed = issue(&service, world.server).await;
        let session = taken(armed.clone()).await;
        let expires_at = session.expires_at;
        assert!(!world.has_row(&armed).await);
        drop(guard(&service, &armed, session));
        assert!(until_row(&world, &armed).await, "armed: back");
        assert_eq!(
            world.expires_at(&armed).await,
            Some(expires_at),
            "unchanged"
        );

        // the secret may have been stored: stays spent
        let persisting = issue(&service, world.server).await;
        let mut g = guard(&service, &persisting, taken(persisting.clone()).await);
        g.secret_may_be_stored();
        drop(g);
        // the call decided the token is spent (a mint, owner out, server gone, signing failure)
        let spent = issue(&service, world.server).await;
        let mut g = guard(&service, &spent, taken(spent.clone()).await);
        g.spent();
        drop(g);
        // an expired session is never put back
        let expired = issue(&service, world.server).await;
        let mut session = taken(expired.clone()).await;
        session.expires_at =
            datetime::test_support::minus_duration(datetime::now(), StdDuration::from_secs(60));
        drop(guard(&service, &expired, session));
        // a present row is not overwritten
        let present = issue(&service, world.server).await;
        let session = taken(present.clone()).await;
        world
            .seed_row(
                &present,
                world.blocked_server,
                "now() + interval '5 minutes'",
            )
            .await;
        let seeded = world.expires_at(&present).await;
        drop(guard(&service, &present, session));
        tokio::time::sleep(StdDuration::from_millis(500)).await;
        assert!(
            !world.has_row(&persisting).await,
            "secret may be stored: spent"
        );
        assert!(!world.has_row(&spent).await, "decided spent");
        assert!(!world.has_row(&expired).await, "expired");
        assert_eq!(world.expires_at(&present).await, seeded, "not overwritten");

        // given back by the failure path, then a retry took it: the guard's drop does not restore it again
        let once = issue(&service, world.server).await;
        let mut g = guard(&service, &once, taken(once.clone()).await);
        g.give_back().await;
        assert!(world.has_row(&once).await, "given back by the call");
        assert!(take(&service, &once).await.is_some(), "a retry took it");
        drop(g);
        tokio::time::sleep(StdDuration::from_millis(500)).await;
        assert!(
            !world.has_row(&once).await,
            "a second put-back would make the token reusable"
        );
    }

    /// While one call holds the token (its owner lookup is blocked) a parallel call with the same
    /// token is refused at once, and the token is back when the first call fails: one call at a
    /// time reaches the database work, and the failure still does not cost the token. The first
    /// call is held by a lock on `app_users`, and made to fail by renaming the column its lookup
    /// reads while it waits.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn a_token_in_use_is_refused_to_a_parallel_call_and_comes_back_when_the_call_fails() {
        let world = World::create().await;
        let service = world.service("replica").await;
        let token = issue(&service, world.server).await;

        world
            .exec(
                "BEGIN; ALTER TABLE app_users RENAME COLUMN platform_paused TO platform_paused_gone;",
            )
            .await;
        let first = {
            let service = service.clone();
            let token = token.clone();
            tokio::spawn(async move { mint(&service, &token).await.map(|_| ()) })
        };
        for _ in 0..500 {
            if !world.has_row(&token).await {
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }
        assert!(
            !world.has_row(&token).await,
            "premise: the first call has taken the token and waits for the database"
        );

        // the parallel call comes from ANOTHER state (a second replica): one runtime state has
        // one shared request connection, and the first call's blocked statement holds it
        let replica = world.service("replica-2").await;
        let second = mint(&replica, &token)
            .await
            .expect_err("the token is in use");
        assert_answer(&second, Code::Unauthenticated, REFUSED, "the parallel call");
        assert!(
            !first.is_finished(),
            "premise: the first call is still waiting"
        );

        world.exec("COMMIT").await;
        let first = first.await.unwrap().expect_err("the lookup fails");
        assert_answer(&first, Code::Internal, STATEMENT_FAILED, "the first call");
        assert!(
            until_row(&world, &token).await,
            "the failed call gave the token back"
        );
        world
            .exec("ALTER TABLE app_users RENAME COLUMN platform_paused_gone TO platform_paused")
            .await;
        mint(&service, &token).await.expect("the same token mints");
    }

    /// A call that is DROPPED while it waits for the database (its caller went away) gives the
    /// token back, with its original expiry: no identity secret can have been stored yet, so the
    /// agent that gave up still has its token (VEZHA-252 QA: this used to stay spent).
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn a_call_dropped_before_the_secret_could_be_stored_gives_the_token_back() {
        let world = World::create().await;
        let service = world.service("replica").await;
        let token = issue(&service, world.server).await;
        service
            .state
            .age_bootstrap_tokens(StdDuration::from_secs(7 * 60))
            .await;
        let expires_at = world.expires_at(&token).await.expect("row");

        for attempt in 1..=2 {
            world
                .exec("BEGIN; LOCK TABLE app_users IN ACCESS EXCLUSIVE MODE;")
                .await;
            let call = {
                let service = service.clone();
                let token = token.clone();
                tokio::spawn(async move { mint(&service, &token).await.map(|_| ()) })
            };
            for _ in 0..500 {
                if !world.has_row(&token).await {
                    break;
                }
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
            assert!(
                !world.has_row(&token).await,
                "attempt {attempt}, premise: the call has taken the token and waits for the database"
            );
            call.abort();
            assert!(
                call.await.unwrap_err().is_cancelled(),
                "premise: the call was dropped"
            );
            world.exec("ROLLBACK").await;
            assert!(
                until_row(&world, &token).await,
                "attempt {attempt}: the dropped call gave the token back"
            );
            assert_eq!(
                world.expires_at(&token).await,
                Some(expires_at),
                "attempt {attempt}: the lifetime is not extended"
            );
        }

        // the retry after the drops mints
        mint(&service, &token)
            .await
            .expect("the token is still good");
        assert!(!world.has_row(&token).await);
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
            .await
            .expect("issue a token");
        let request = || grpc::MintCertRequest {
            bootstrap_token: token.clone(),
            ..Default::default()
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
        assert!(!holds_in(&world, &token).await);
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
            .await
            .expect("issue a token");

        let mut set = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let client = client.clone();
            let token = token.clone();
            set.spawn(async move {
                client
                    .mint_cert(grpc::MintCertRequest {
                        bootstrap_token: token,
                        ..Default::default()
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
        assert!(!holds_in(&world, &token).await);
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
            .await
            .expect("issue a token");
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
                        ..Default::default()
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
            holds_in(&world, &token).await,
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
                ..Default::default()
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
                ..Default::default()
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
            .await
            .expect("issue a token");
        world
            .exec("ALTER TABLE app_users RENAME COLUMN platform_paused TO platform_paused_gone")
            .await;
        let status = client
            .mint_cert(grpc::MintCertRequest {
                bootstrap_token: token.clone(),
                ..Default::default()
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
                ..Default::default()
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
            .await
            .expect("issue a token");
        let status = client
            .mint_cert(grpc::MintCertRequest {
                bootstrap_token: token.clone(),
                ..Default::default()
            })
            .await
            .expect_err("the owner is out");
        assert_answer(&status, Code::Unauthenticated, REFUSED, "owner out");
        assert!(!holds_in(&world, &token).await, "owner out: spent");
        assert_eq!(world.identity_secret(world.blocked_server).await, None);

        // the server is gone
        let token = enrollment
            .runtime()
            .issue_bootstrap_token(world.server)
            .await
            .expect("issue a token");
        world
            .exec(&format!(
                "DELETE FROM servers WHERE id = '{}'",
                world.server
            ))
            .await;
        // VEZHA-168: the token row went with the server (the cascade), so the answer is the
        // refusal of any token that cannot be used, not the lookup's `NotFound` (that branch is
        // left for a server deleted between the take and the lookup)
        assert!(
            !holds_in(&world, &token).await,
            "server gone: the cascade removed it"
        );
        let status = client
            .mint_cert(grpc::MintCertRequest {
                bootstrap_token: token.clone(),
                ..Default::default()
            })
            .await
            .expect_err("the server is gone");
        assert_answer(&status, Code::Unauthenticated, REFUSED, "server gone");
        let status = client
            .mint_cert(grpc::MintCertRequest {
                bootstrap_token: token,
                ..Default::default()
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

    // -- VEZHA-168 QA: what the first pass did not pin ---------------------------------------

    /// Single use across INDEPENDENT connections: twenty takes of one token on five state objects
    /// (five pools, five connections: the way replicas meet) at once, exactly one gets it.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn twenty_parallel_takes_of_one_token_on_five_states_give_it_to_exactly_one() {
        let world = World::create().await;
        let issuer = world.service("issuer").await;
        let token = issue(&issuer, world.server).await;
        let mut states = Vec::new();
        for n in 0..5 {
            states.push(world.service(&format!("replica-{n}")).await);
        }
        let mut set = tokio::task::JoinSet::new();
        for n in 0..20 {
            let service = states[n % 5].clone();
            let token = token.clone();
            set.spawn(async move { take(&service, &token).await.is_some() });
        }
        let mut winners = 0;
        while let Some(won) = set.join_next().await {
            if won.expect("a take task") {
                winners += 1;
            }
        }
        assert_eq!(winners, 1, "exactly one of twenty takes wins");
        assert!(!world.has_row(&token).await, "and the row is gone");
    }

    /// The same end to end: parallel `MintCert` calls with one token on TWO state objects (two
    /// connections), exactly one mints and the stored secret is the winner's.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn parallel_mints_on_two_states_mint_exactly_once() {
        let world = World::create().await;
        let (first, second) = (
            world.service("replica-1").await,
            world.service("replica-2").await,
        );
        let token = issue(&first, world.server).await;
        let mut set = tokio::task::JoinSet::new();
        for n in 0..12 {
            let service = if n % 2 == 0 { &first } else { &second }.clone();
            let token = token.clone();
            set.spawn(async move { mint(&service, &token).await });
        }
        let (mut winners, mut refused) = (Vec::new(), 0);
        while let Some(answer) = set.join_next().await {
            match answer.expect("a mint task") {
                Ok(minted) => winners.push(minted),
                Err(status) => {
                    assert_answer(&status, Code::Unauthenticated, REFUSED, "a loser");
                    refused += 1;
                }
            }
        }
        assert_eq!(winners.len(), 1, "exactly one mint across both states");
        assert_eq!(refused, 11);
        assert_eq!(
            world.identity_secret(world.server).await.map(|s| hex(&s)),
            Some(winners[0].identity_secret_hex.clone()),
            "the stored secret is the winner's"
        );
    }

    /// The production deletion statements take the tokens with them: a server's deletion
    /// (`DELETE_SERVER_SQL`, VEZHA-68) and a cluster's (`DELETE_CLUSTER_SQL`, which cascades to its
    /// servers); a deletion that races issues and takes never fails a take.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn the_production_server_and_cluster_deletions_take_the_tokens_with_them() {
        let world = World::create().await;
        let service = world.service("replica").await;
        let (a, b) = (
            issue(&service, world.server).await,
            issue(&service, world.blocked_server).await,
        );
        assert_eq!(world.rows().await, 2);

        world
            .admin
            .execute(crate::DELETE_SERVER_SQL, &[&world.blocked_server])
            .await
            .expect("the production server deletion");
        assert!(!world.has_row(&b).await, "the server deletion cascaded");
        assert!(world.has_row(&a).await, "another server's token stays");

        let cluster: Uuid = world
            .admin
            .query_one(
                "SELECT cluster_id FROM servers WHERE id = $1",
                &[&world.server],
            )
            .await
            .expect("the server's cluster")
            .get(0);
        world
            .admin
            .execute(crate::DELETE_CLUSTER_SQL, &[&cluster])
            .await
            .expect("the production cluster deletion");
        assert_eq!(world.rows().await, 0, "the cluster deletion cascaded");
        assert!(take(&service, &a).await.is_none());

        // a deletion that meets a stream of issues and takes: nothing hangs, no take fails, and no
        // row of the deleted server is left
        let world = World::create().await;
        let victim = world.server;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker = {
            let service = world.service("worker").await;
            let stop = stop.clone();
            tokio::spawn(async move {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    if let Ok(token) = service.state.issue_bootstrap_token(victim).await {
                        service
                            .state
                            .consume_bootstrap_token(&token)
                            .await
                            .expect("a take never fails because of a deletion");
                    }
                }
            })
        };
        tokio::time::sleep(StdDuration::from_millis(300)).await;
        world
            .admin
            .execute(crate::DELETE_SERVER_SQL, &[&victim])
            .await
            .expect("the deletion meets the stream");
        tokio::time::sleep(StdDuration::from_millis(300)).await;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        tokio::time::timeout(StdDuration::from_secs(20), worker)
            .await
            .expect("the stream ends: no lock cycle")
            .expect("the worker");
        let left: i64 = world
            .admin
            .query_one(
                "SELECT count(*) FROM bootstrap_tokens WHERE server_id = $1",
                &[&victim],
            )
            .await
            .expect("count")
            .get(0);
        assert_eq!(left, 0, "no token of the deleted server is left");
    }

    /// A session that expired while its call was running is not put back, however recently the
    /// take happened (the restore compares with the DATABASE's clock at the moment it runs); one
    /// that is still live comes back with the same expiry.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn a_restore_racing_with_the_expiry_never_resurrects_the_token() {
        let world = World::create().await;
        let service = world.service("replica").await;

        let racing = format!("{}:{}", world.server, Uuid::new_v4().as_simple());
        world
            .seed_row(&racing, world.server, "now() + interval '1 second'")
            .await;
        let session = take(&service, &racing).await.expect("valid when taken");
        tokio::time::sleep(StdDuration::from_millis(1500)).await;
        service
            .state
            .restore_bootstrap_token(&racing, &session)
            .await;
        assert!(
            !world.has_row(&racing).await,
            "it expired while the call ran: not resurrected"
        );

        let live = format!("{}:{}", world.server, Uuid::new_v4().as_simple());
        world
            .seed_row(&live, world.server, "now() + interval '30 seconds'")
            .await;
        let session = take(&service, &live).await.expect("valid");
        service.state.restore_bootstrap_token(&live, &session).await;
        assert_eq!(
            world.expires_at(&live).await,
            Some(session.expires_at),
            "a live one comes back with its own expiry"
        );
    }

    /// The startup script is idempotent for the new table: it runs twice over a database that
    /// holds tokens and keeps them; on a database that has the other tables but not this one (an
    /// upgrade) it creates the table, its index and the cascading foreign key.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn the_startup_schema_creates_the_table_idempotently_and_on_an_existing_database() {
        let world = World::create().await;
        let service = world.service("replica").await;
        let token = issue(&service, world.server).await;
        world.exec(crate::BUSINESS_SCHEMA_SQL).await;
        world.exec(crate::BUSINESS_SCHEMA_SQL).await;
        assert!(world.has_row(&token).await, "a second run keeps the rows");

        async fn shape(world: &World) -> (String, i64) {
            let rule: String = world
                .admin
                .query_one(
                    "SELECT confdeltype::text FROM pg_constraint \
                     WHERE conrelid = 'bootstrap_tokens'::regclass AND contype = 'f'",
                    &[],
                )
                .await
                .expect("the foreign key")
                .get(0);
            let index: i64 = world
                .admin
                .query_one(
                    "SELECT count(*) FROM pg_indexes WHERE tablename = 'bootstrap_tokens' \
                     AND indexdef LIKE '%(server_id)%'",
                    &[],
                )
                .await
                .expect("the index")
                .get(0);
            (rule, index)
        }
        assert_eq!(shape(&world).await, ("c".to_string(), 1));

        // an upgrade: every other table exists, this one does not
        world.exec("DROP TABLE bootstrap_tokens").await;
        world.exec(crate::BUSINESS_SCHEMA_SQL).await;
        assert_eq!(shape(&world).await, ("c".to_string(), 1));
        assert_eq!(world.rows().await, 0);
        let token = issue(&service, world.server).await;
        assert!(
            take(&service, &token).await.is_some(),
            "usable after the upgrade"
        );
    }

    /// The branch the cascade left: a server deleted AFTER the token was taken and BEFORE the
    /// server lookup (the owner lookup is held by a lock on `app_users` while the server goes). The
    /// answer is the lookup's `NotFound`, the token stays spent (the give-back would need a row for a
    /// server that is gone and is not attempted for a refusal), and no row is left.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn a_server_deleted_between_the_take_and_the_lookup_answers_not_found_and_stays_spent() {
        let world = World::create().await;
        let service = world.service("replica").await;
        let token = issue(&service, world.server).await;

        world
            .exec("BEGIN; LOCK TABLE app_users IN ACCESS EXCLUSIVE MODE;")
            .await;
        let call = {
            let service = service.clone();
            let token = token.clone();
            tokio::spawn(async move { mint(&service, &token).await.map(|_| ()) })
        };
        let mut taken = false;
        for _ in 0..500 {
            if !world.has_row(&token).await {
                taken = true;
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }
        assert!(
            taken,
            "the call took the token and waits on the owner lookup"
        );
        world
            .admin
            .execute(crate::DELETE_SERVER_SQL, &[&world.server])
            .await
            .expect("the server goes while the call waits");
        world.exec("COMMIT").await;

        let status = call
            .await
            .expect("the mint task")
            .expect_err("the server is gone");
        assert_answer(
            &status,
            Code::NotFound,
            "[0x000C000B] Server not found",
            "deleted between the take and the lookup",
        );
        tokio::time::sleep(StdDuration::from_millis(300)).await;
        assert_eq!(world.rows().await, 0, "the token stays spent");
        let status = mint(&service, &token).await.expect_err("spent");
        assert_answer(&status, Code::Unauthenticated, REFUSED, "the retry");
    }
}
