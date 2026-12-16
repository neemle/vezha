//! VEZHA-33 F1 QA: tests that run UNCHANGED on the base tree (4ee7e7f3) and on the F1 tip, so that
//! one list of observed answers is compared side by side (they use only what both trees have:
//! `TestDb`, `TestApp::with_database`, `AuthFixture`, `connect_postgres`).
//!
//! * `db_the_role_and_customer_routes_answer_as_they_did_before_the_users_left_the_store`: the
//!   peer-admin guard, the self-demotion refusal, unknown and deleted targets, block / unblock /
//!   delete of a customer and the very next request of the affected user, with the Keycloak admin
//!   calls and the final rows; every line is asserted against the recorded answers of the base.
//! * `db_statements_per_authenticated_request_are_counted_on_the_wire`: a counting proxy in front
//!   of the database counts the statements (the `Bind` messages of the extended protocol) one
//!   authenticated request costs (printed as `QA-CMP`, asserted equal to the base's count).

use super::http_harness::{TestRequest, next_client_ip};
use super::oidc_stub::*;
use super::pg_test_harness::TestDb;
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrder};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn sql_rows(url: &str, query: &str) -> Vec<String> {
    let client = connect_postgres(url, "qa-cmp-probe").await.unwrap();
    client
        .query(query, &[])
        .await
        .unwrap()
        .iter()
        .map(|row| row.get::<_, String>(0))
        .collect()
}

async fn call(
    app: &TestApp,
    method: &str,
    route: &str,
    token: &str,
    body: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let mut request = TestRequest::new(method, route)
        .bearer(token)
        .client_ip(&next_client_ip());
    if let Some(body) = body {
        request = request.json_body(body);
    }
    let response = app.fetch(request).await;
    (response.status, response.json())
}

fn line(step: &str, answer: &(StatusCode, serde_json::Value), keycloak_calls: usize) -> String {
    format!(
        "{step}: {} {} kc={keycloak_calls}",
        answer.0.as_u16(),
        answer.1["code"].as_str().unwrap_or("-")
    )
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_role_and_customer_routes_answer_as_they_did_before_the_users_left_the_store() {
    let db = TestDb::create().await.expect("create the test database");
    let fx = AuthFixture::seed(&db).await;
    let url = db.url().to_string();
    // a second platform admin (the peer) and a plain user the tests promote
    let peer = SeedUser::new("peer@vezha.test").platform_admin();
    let promoted = SeedUser::new("promoted@vezha.test");
    {
        let client = connect_postgres(&url, "qa-cmp-seed").await.unwrap();
        peer.insert(&client).await;
        promoted.insert(&client).await;
    }
    let app = TestApp::with_database(db).await;
    let admin = app.stub.mint(&fx.platform_admin.token_spec().admin());
    let viewer = app.stub.mint(&fx.viewer.token_spec());
    let promoted_token = app.stub.mint(&promoted.token_spec());
    let calls = || app.stub.admin_calls().len();
    let role = |id: Uuid, on: bool| {
        (
            format!("/api/platform-admin/users/{id}/role"),
            format!("{{\"isPlatformAdmin\":{on}}}"),
        )
    };
    let mut seen: Vec<String> = Vec::new();

    // the users exist in the database but have made no request in this process (a restart)
    let (route, body) = role(peer.id, false);
    let a = call(&app, "PUT", &route, &admin, Some(&body)).await;
    seen.push(line("1 demote a peer admin", &a, calls()));
    let (route, body) = role(peer.id, true);
    let a = call(&app, "PUT", &route, &admin, Some(&body)).await;
    seen.push(line("2 promote a peer admin", &a, calls()));
    let (route, body) = role(fx.platform_admin.id, false);
    let a = call(&app, "PUT", &route, &admin, Some(&body)).await;
    seen.push(line("3 demote yourself", &a, calls()));
    let (route, body) = role(promoted.id, true);
    let a = call(&app, "PUT", &route, &admin, Some(&body)).await;
    seen.push(line("4 promote a plain user", &a, calls()));
    let (route, body) = role(promoted.id, false);
    let a = call(&app, "PUT", &route, &admin, Some(&body)).await;
    seen.push(line("5 demote the now-admin", &a, calls()));
    // out of band demotion in SQL, then the same promotion again
    connect_postgres(&url, "qa-cmp-sql")
        .await
        .unwrap()
        .batch_execute("UPDATE app_users SET is_admin = FALSE WHERE email = 'promoted@vezha.test'")
        .await
        .unwrap();
    let (route, body) = role(promoted.id, false);
    let a = call(&app, "PUT", &route, &admin, Some(&body)).await;
    seen.push(line("6 demote after a demotion in SQL", &a, calls()));
    let (route, body) = role(fx.deleted.id, true);
    let a = call(&app, "PUT", &route, &admin, Some(&body)).await;
    seen.push(line("7 a deleted target", &a, calls()));
    let (route, body) = role(Uuid::new_v4(), true);
    let a = call(&app, "PUT", &route, &admin, Some(&body)).await;
    seen.push(line("8 an unknown target", &a, calls()));
    // the token of `promoted` carries no admin role: its next request demotes the row again
    let a = call(&app, "GET", "/api/auth/me", &promoted_token, None).await;
    seen.push(line(
        "9 me of a promoted-in-keycloak-only user",
        &a,
        calls(),
    ));
    let route = format!("/api/platform-admin/customers/{}/block", peer.id);
    let a = call(&app, "POST", &route, &admin, None).await;
    seen.push(line("10 block a peer admin", &a, calls()));
    let route = format!("/api/platform-admin/customers/{}/block", fx.viewer.id);
    let a = call(&app, "POST", &route, &admin, None).await;
    seen.push(line("11 block a viewer", &a, calls()));
    let a = call(&app, "GET", "/api/auth/me", &viewer, None).await;
    seen.push(line("12 me of the blocked viewer", &a, calls()));
    let route = format!("/api/platform-admin/customers/{}/unblock", fx.viewer.id);
    let a = call(&app, "POST", &route, &admin, None).await;
    seen.push(line("13 unblock the viewer", &a, calls()));
    let a = call(&app, "GET", "/api/clusters", &viewer, None).await;
    seen.push(line("14 a route of the unblocked viewer", &a, calls()));
    let route = format!("/api/platform-admin/customers/{}", fx.viewer.id);
    let a = call(&app, "DELETE", &route, &admin, None).await;
    seen.push(line("15 delete the viewer", &a, calls()));
    let a = call(&app, "GET", "/api/auth/me", &viewer, None).await;
    seen.push(line("16 me of the deleted viewer", &a, calls()));
    let a = call(&app, "GET", "/api/clusters", &viewer, None).await;
    seen.push(line("17 a route of the deleted viewer", &a, calls()));
    let a = call(&app, "GET", "/api/auth/me", &admin, None).await;
    seen.push(line("18 me of the admin", &a, calls()));

    let rows = sql_rows(
        &url,
        "SELECT email || ' admin=' || is_admin || ' blocked=' || (blocked_at IS NOT NULL) \
         || ' deleted=' || (deleted_at IS NOT NULL) FROM app_users ORDER BY email",
    )
    .await;
    for row in &rows {
        seen.push(format!("row {row}"));
    }
    for entry in &seen {
        eprintln!("QA-CMP {entry}");
    }
    let expected: &[&str] = &EXPECTED_ROLE_SCENARIO;
    assert_eq!(
        seen.iter().map(String::as_str).collect::<Vec<_>>(),
        expected,
        "the answers differ from the recorded ones of the base tree 4ee7e7f3"
    );
}

/// What the F1 tip answers; the base tree (4ee7e7f3) answered the same, line for line, ONCE
/// excepted: step 6 ("demote after a demotion in SQL") was `403 0x00080042` there (the peer-admin
/// guard fell through to the in-memory copy that still said "admin" after the row had been
/// demoted out of band, so the demotion was refused and no Keycloak call was made) and is
/// `200` here (the row is the only authority; Keycloak is called), which also moves the counter
/// `kc=` by 3 from that step on. This is declared behaviour change (1) of the F1 section.
const EXPECTED_ROLE_SCENARIO: [&str; 28] = [
    "1 demote a peer admin: 403 0x00080042 kc=0",
    "2 promote a peer admin: 403 0x00080042 kc=0",
    "3 demote yourself: 400 0x0008001D kc=0",
    "4 promote a plain user: 200 - kc=3",
    "5 demote the now-admin: 403 0x00080042 kc=3",
    "6 demote after a demotion in SQL: 200 - kc=6",
    "7 a deleted target: 404 0x0008001E kc=6",
    "8 an unknown target: 404 0x0008001E kc=6",
    "9 me of a promoted-in-keycloak-only user: 200 - kc=6",
    "10 block a peer admin: 403 0x00080042 kc=6",
    "11 block a viewer: 204 - kc=8",
    "12 me of the blocked viewer: 403 0x00010017 kc=8",
    "13 unblock the viewer: 204 - kc=10",
    "14 a route of the unblocked viewer: 200 - kc=10",
    "15 delete the viewer: 204 - kc=12",
    "16 me of the deleted viewer: 403 0x00010016 kc=12",
    "17 a route of the deleted viewer: 403 0x00010016 kc=12",
    "18 me of the admin: 200 - kc=12",
    "row blocked@vezha.test admin=false blocked=true deleted=false",
    "row cluster-admin@vezha.test admin=false blocked=false deleted=false",
    "row deleted@vezha.test admin=false blocked=false deleted=true",
    "row manager@vezha.test admin=false blocked=false deleted=false",
    "row outsider@vezha.test admin=false blocked=false deleted=false",
    "row owner@vezha.test admin=false blocked=false deleted=false",
    "row peer@vezha.test admin=true blocked=false deleted=false",
    "row promoted@vezha.test admin=false blocked=false deleted=false",
    "row root@vezha.test admin=true blocked=false deleted=false",
    "row viewer@vezha.test admin=false blocked=false deleted=true",
];

// ---------------------------------------------------------------------------
// the statements one authenticated request costs, counted on the wire
// ---------------------------------------------------------------------------

/// A TCP relay in front of the database that counts the statements the pool sends: a `Bind`
/// message (`B`) is one execution of a prepared statement, a `Query` (`Q`) one simple statement.
struct CountingProxy {
    url: String,
    statements: Arc<AtomicUsize>,
    _acceptor: tokio::task::JoinHandle<()>,
}

impl CountingProxy {
    async fn start(database_url: &str) -> CountingProxy {
        let (scheme, rest) = database_url.split_once("://").expect("a url");
        let (authority, path) = match rest.find('/') {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, ""),
        };
        let (userinfo, upstream) = match authority.rfind('@') {
            Some(at) => (&authority[..=at], &authority[at + 1..]),
            None => ("", authority),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("{scheme}://{userinfo}{addr}{path}");
        let statements = Arc::new(AtomicUsize::new(0));
        let counter = statements.clone();
        let upstream = upstream.to_string();
        let acceptor = tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    return;
                };
                let Ok(server) = tokio::net::TcpStream::connect(&upstream).await else {
                    continue;
                };
                let (mut client_read, mut client_write) = client.into_split();
                let (mut server_read, mut server_write) = server.into_split();
                let counter = counter.clone();
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut server_read, &mut client_write).await;
                });
                tokio::spawn(async move {
                    let mut pending: Vec<u8> = Vec::new();
                    let mut started = false;
                    let mut chunk = [0u8; 16 * 1024];
                    loop {
                        let Ok(n) = client_read.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        pending.extend_from_slice(&chunk[..n]);
                        loop {
                            if !started {
                                if pending.len() < 8 {
                                    break;
                                }
                                let len =
                                    u32::from_be_bytes(pending[0..4].try_into().unwrap()) as usize;
                                let code = u32::from_be_bytes(pending[4..8].try_into().unwrap());
                                if pending.len() < len {
                                    break;
                                }
                                // an SSL or cancel request is followed by another untyped packet
                                started = !(code == 80877103 || code == 80877102);
                                pending.drain(..len);
                            } else {
                                if pending.len() < 5 {
                                    break;
                                }
                                let len =
                                    u32::from_be_bytes(pending[1..5].try_into().unwrap()) as usize;
                                if pending.len() < 1 + len {
                                    break;
                                }
                                if pending[0] == b'B' || pending[0] == b'Q' {
                                    counter.fetch_add(1, AtomicOrder::SeqCst);
                                }
                                pending.drain(..1 + len);
                            }
                        }
                        if server_write.write_all(&chunk[..n]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        CountingProxy {
            url,
            statements,
            _acceptor: acceptor,
        }
    }

    fn count(&self) -> usize {
        self.statements.load(AtomicOrder::SeqCst)
    }
}

/// The statements per authenticated request: the first request of a user (provisioning), a
/// request of a known user, `GET /api/auth/me`, an admin request and a request of a blocked user.
/// The count is read from the wire, so it is the real number of round trips of the pool; the
/// numbers are printed (`QA-CMP`) and asserted against what the base tree measured.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_statements_per_authenticated_request_are_counted_on_the_wire() {
    let db = TestDb::create().await.expect("create the test database");
    let fx = AuthFixture::seed(&db).await;
    let proxy = CountingProxy::start(db.url()).await;
    let app = TestApp::builder()
        .database_through(db, &proxy.url)
        .build()
        .await;
    let viewer = app.stub.mint(&fx.viewer.token_spec());
    let admin = app.stub.mint(&fx.platform_admin.token_spec().admin());
    let blocked = app.stub.mint(&fx.blocked.token_spec());
    let fresh = app.stub.mint(&TokenSpec::user("first-time@vezha.test"));
    // warm the pool's connections and the key cache: the statements of the start are not counted
    for _ in 0..3 {
        call(&app, "GET", "/api/auth/me", &viewer, None).await;
    }
    // VEZHA-29 S-RAW-11 (701.1; the property and every number below are unchanged): the first request of a new user writes its account
    // through the accounts port, on a connection of the favourites pool, which no request of a KNOWN user ever opens (the lookups are on the
    // account pool). That connection is new at the first first-sign-in of a process and its session setup is two more statements on the wire
    // (6 instead of 4 measured for the line below, once per connection and never per request); the old tree's write ran on a warm in-tree
    // connection. One first request of ANOTHER person warms it, so the line below is what it always was: the four statements of a first
    // sign-in.
    let warming = app.stub.mint(&TokenSpec::user("warming-up@vezha.test"));
    call(&app, "GET", "/api/auth/me", &warming, None).await;
    let mut seen: Vec<String> = Vec::new();
    for (what, route, token, runs) in [
        ("me (known user)", "/api/auth/me", &viewer, 10usize),
        ("clusters (known user)", "/api/clusters", &viewer, 10),
        (
            "admin route (admin)",
            "/api/platform-admin/servers/disk-usage",
            &admin,
            10,
        ),
        ("me (blocked user, refused)", "/api/auth/me", &blocked, 10),
        (
            "me (first request of a new user)",
            "/api/auth/me",
            &fresh,
            1,
        ),
        ("me (the same new user, again)", "/api/auth/me", &fresh, 10),
    ] {
        let before = proxy.count();
        for _ in 0..runs {
            call(&app, "GET", route, token, None).await;
        }
        let used = proxy.count() - before;
        seen.push(format!("{what}: {used} statements in {runs} request(s)"));
    }
    for entry in &seen {
        eprintln!("QA-CMP {entry}");
    }
    let expected: &[&str] = &EXPECTED_STATEMENTS;
    assert_eq!(
        seen.iter().map(String::as_str).collect::<Vec<_>>(),
        expected,
        "the statement counts differ from the base tree's"
    );
}

/// The base tree (4ee7e7f3) measured 20 / 30 / 20 / 20 / 4 / 20 on the lines below. VEZHA-35 PG2c-3
/// moved the account standing (`owner_standing::read_user`, one statement on the in-tree pool) to the
/// directory pool behind the access port: the statement is the same one, and the adapter's verified
/// recycle (`SELECT 1` on every checkout of a pooled connection, `vezha-adapter-postgres`) adds ONE
/// round trip per request that makes ONE directory checkout (the account read): `me` = the user by
/// e-mail + the recycle + the standing = 3 (the clusters list = 4: its own query besides). Every line
/// was the base's plus one per request. VEZHA-29 S-RAW-2c (the S-RAW-13 QA's finding on the per-checkout
/// check): a connection handed out within the last 5 s is no longer verified by a round trip, so the
/// lines are the BASE TREE's again, 20 / 30 / 20 / 20 / 4 / 20 (the first request of a new user pays its
/// four, its connections being new): the typed path no longer sends a statement the old path did not.
///
/// VEZHA-29 S-RAW-11b (701.1): the first request of a new user is 7, was 4. Its legacy read (F-1 of the S-RAW-11 QA) is a transaction of its
/// own now, on the favourites pool, with a server-side statement bound: `BEGIN`, the `SET LOCAL`, the read (an undefined table fails in the
/// parse and sends no statement), `ROLLBACK`: three statements more, ONCE per person on the first request that finds no account, and none on
/// any request of a known user (every other line is the base's, unchanged).
const EXPECTED_STATEMENTS: [&str; 6] = [
    "me (known user): 20 statements in 10 request(s)",
    "clusters (known user): 30 statements in 10 request(s)",
    "admin route (admin): 20 statements in 10 request(s)",
    "me (blocked user, refused): 20 statements in 10 request(s)",
    "me (first request of a new user): 7 statements in 1 request(s)",
    "me (the same new user, again): 20 statements in 10 request(s)",
];
