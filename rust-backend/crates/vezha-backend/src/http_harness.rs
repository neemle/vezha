//! TEST-ONLY in-process HTTP harness (VEZHA-44).
//!
//! `TestApp` was born in `oidc_stub` (VEZHA-43) and lives here now, generalised
//! for the characterization suites; `oidc_stub` re-exports it, so VEZHA-43's
//! tests (`TestApp::on_database()`, `app.request(method, path, token)`,
//! `app.request_with_headers(..)`, `app.state`, `app.db`) are untouched.
//!
//! It drives the REAL `build_app_state_from` + `build_router` with
//! `Router::oneshot`: no socket, but the whole stack (global layers, extractors,
//! handlers) runs for real.
//!
//! # Facts about the production stack that the harness is built around
//! (all read from `main.rs` and confirmed by the suite)
//!
//! * **Client IP.** The `client_ip` layer resolves it (VEZHA-209): with
//!   `TRUSTED_PROXY_COUNT` N the Nth entry from the RIGHT of `X-Forwarded-For`,
//!   else the TCP peer (`ConnectInfo`, which `oneshot` carries none of unless a
//!   test adds the extension); `X-Real-IP` is not read. The production default
//!   is 0; the harness sets 1 (one proxy: the one entry the harness sends is the
//!   client), and a test can choose its own with `config_value`.
//! * **Auth rate limit.** `enforce_auth_rate_limit` is a PROCESS-GLOBAL static
//!   (`AUTH_RATE_LIMIT`): one request per 5 s per `(route label, client IP)`,
//!   for `login`, `refresh` and `register` (VEZHA-64: `refresh-cookie`, `oidc-exchange` and `logout` are
//!   counted too, 20 per window). It FAILS CLOSED (VEZHA-64: the shared `unknown` bucket)
//!   when no client IP can be extracted. The limiter runs AFTER the `Json`
//!   extractor, so a request that is rejected for a malformed body does not
//!   use up the window. Because the static is shared by every test thread, two
//!   tests that call `login` with the same IP would see 429s depending on
//!   scheduling. Hence: every `TestApp` gets its own default
//!   `X-Forwarded-For` (`10.x.y.z`, from a process-wide counter), and a test
//!   that shares one `TestApp` across many requests overrides the IP per
//!   request with [`next_client_ip`]. A test that WANTS the limiter sends two
//!   requests with the same IP.
//! * **CSRF.** The only global layer is `csrf_guard` (there is NO CORS layer
//!   and no global security-header layer in `build_router`; security headers
//!   are added by the SPA file server only). The guard acts when ALL hold:
//!   the method is POST/PUT/PATCH/DELETE, the path is `/api` or below it (segment boundary, VEZHA-64), the path
//!   is not one of the seven exempt `/api/auth/*` routes, the request has NO
//!   `Authorization` header, and its `Cookie` header HAS a cookie named exactly
//!   `auth_token` (a non-empty value; VEZHA-64). It then requires a non-empty `X-CSRF-Token` header equal
//!   (constant time) to the `csrf_token` cookie, else 403 `0x00010027`. It does
//!   not look at whether the cookie holds a valid token. Bearer requests and
//!   cookie-less requests pass. [`TestRequest::csrf`] sets both halves.
//! * **Environment.** Three process-environment switches change responses and
//!   are not touched by the harness (parallel tests must not set env vars):
//!   `INSECURE_DEV_COOKIES` (drops `Secure` from cookies),
//!   `ALLOW_SELF_SERVE_REGISTRATION` (enables register) and
//!   `PROMETHEUS_BEARER_TOKEN` (static scrape token). The characterization
//!   suite asserts they are unset instead of silently snapshotting a
//!   developer's environment.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use tower::ServiceExt;

use crate::oidc_stub::{CLIENT_ID, MovableClock, OidcStub};
use crate::pg_test_harness::TestDb;
// The only coupling to `main.rs`: when VEZHA-37 splits it, repoint this one
// block (the router and state builders and the gRPC hub).
use crate::{
    AppConfig, AppState, PgPool, assemble_app_state, build_app_state_with_clock, build_router,
    grpc_modes,
};

/// What the router answered: status, ALL headers, raw body bytes.
#[derive(Debug, Clone)]
pub(crate) struct HttpResponse {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Bytes,
}

impl HttpResponse {
    /// The body as text (lossy UTF-8).
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// The body parsed as JSON, or a JSON string holding the text when it is
    /// not JSON (the shape the VEZHA-43 helper always had).
    pub(crate) fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|_| serde_json::Value::String(self.text()))
    }

    /// First value of header `name` (case-insensitive), if present and text.
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// Is the body declared `text/plain` (what the framework writes for an extractor rejection;
    /// every `ApiError` is `application/json`)?
    pub(crate) fn is_plain_text(&self) -> bool {
        self.header("content-type")
            .is_some_and(|value| value.starts_with("text/plain"))
    }

    /// The question the VEZHA-94 / VEZHA-64 layers ask of a response ("is this a framework
    /// extractor refusal?", `auth_first`), asked of this answer: the ONE definition, not a copy.
    pub(crate) fn is_framework_text_refusal(&self) -> bool {
        crate::auth_first::is_framework_text_refusal_of(self.status, self.header("content-type"))
    }

    /// The answer carries the VEZHA-64 envelope of an extractor refusal (a 4xx with one of the
    /// codes of `auth_first::rejection_envelope`).
    pub(crate) fn is_rejection_envelope(&self) -> bool {
        let text = self.text();
        self.status.is_client_error()
            && [
                StatusCode::BAD_REQUEST,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                StatusCode::UNPROCESSABLE_ENTITY,
            ]
            .into_iter()
            .filter_map(crate::auth_first::rejection_envelope)
            .any(|(code, _)| text.contains(&format!("0x{code:08X}")))
    }

    /// Every value of header `name`, in order (e.g. several `Set-Cookie`).
    pub(crate) fn header_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect()
    }
}

/// The warm-up of an app's repositories' pools (VEZHA-35 PG2c-9, F-6 of the PG2c-8 QA), for the harness only: one cheap read on each of
/// the four lazy pools (the account pool, the directory pool, the favourites pool, the notification pool), repeated while a pool refuses
/// it, until each has served one, bounded by [`WARM_UP_BOUND`]. Returns how many reads were refused on the way (0 on a healthy host).
///
/// Why: the adapter's pools are lazy, and the FIRST checkout of each is bounded at 3 s (the directory pool's acquire bound, the account's
/// own). A first connect that takes longer than that (a stall of the database's backend start or of the host: the PG2c-8 QA's lab, 60
/// fresh adapter sets, median 6.4 ms, p90 7.2 ms, and a deterministic stall of 3.1 s or more) refuses the FIRST account read of the
/// request, a 503 `0x00010028` "account status temporarily unavailable", and holds the pool off for 1 s (3 s for the others). The
/// characterization test of the streaming routes builds a fresh app for each of its 23 `own_db()` cases and its snapshot says `501`, so a
/// stall in one of those connects was a red test that did not depend on anything the test is about (the dev's two reds of the PG2c-8 db run
/// were two of the 23). The harness takes the first connect out of the request: each pool has served a read before the test's first
/// request. The reads are on the nil id, they change nothing and find nothing.
///
/// What this is NOT: a change of the product. The production start still leaves the pools lazy and the first checkout still has the 3 s
/// bound; whether the process should warm them at start (as `open_business_pool` warms the in-tree pool) is the owner's decision, with a
/// recommendation in `rust-backend/TESTING.md`, `## VEZHA-35 PG2c-9`.
pub(crate) async fn warm_adapter_pools(state: &AppState) -> usize {
    let nil = uuid::Uuid::nil();
    let deadline = std::time::Instant::now() + WARM_UP_BOUND;
    let mut refused = 0;
    until_served(deadline, &mut refused, move || {
        state.ports.cluster_access.account_standing(nil)
    })
    .await;
    until_served(deadline, &mut refused, move || {
        state.ports.cluster_access.owner(nil)
    })
    .await;
    until_served(deadline, &mut refused, move || {
        state.ports.favorites.list(nil)
    })
    .await;
    until_served(deadline, &mut refused, move || state.channels.list(nil)).await;
    refused
}

/// How long the harness's warm-up keeps asking a pool that refuses (a stall of one connect is over in a few seconds; a database that is
/// not there at all does not hold a test up for longer than this).
const WARM_UP_BOUND: std::time::Duration = std::time::Duration::from_secs(60);

/// Calls `read` until it answers (any answer: the nil id finds nothing), pausing a moment after a refusal (the pool's hold-off after a
/// failed connect is 1 to 3 s; the pause is not a measurement, the pool decides), until `deadline`.
pub(crate) async fn until_served<F, Fut, T, E>(
    deadline: std::time::Instant,
    refused: &mut usize,
    mut read: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, E>>,
{
    loop {
        if read().await.is_ok() {
            return;
        }
        *refused += 1;
        if std::time::Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
}

static NEXT_CLIENT_IP: AtomicU32 = AtomicU32::new(1);

/// A client IP never handed out before in this process (`10.0.0.1`,
/// `10.0.0.2`, ...). See the module comment for why requests need distinct IPs.
pub(crate) fn next_client_ip() -> String {
    loop {
        let n = NEXT_CLIENT_IP.fetch_add(1, Ordering::SeqCst);
        let ip = client_ip_of(n);
        if !PLANTED_ADDRESSES.contains(&ip.as_str()) {
            return ip;
        }
    }
}

/// The address of the `n`-th request of the process.
fn client_ip_of(n: u32) -> String {
    format!("10.{}.{}.{}", (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff)
}

/// The addresses the audit differentials PLANT in their seeded rows (`10.1.1.1`, `10.1.1.2`, `10.2.2.2`, `sraw13_audit_xdiff` and
/// `sraw13_qa_xdiff2`): the counter reaches them after 65,793, 65,794 and 131,586 requests of ONE process, and a request that was
/// handed `10.1.1.2` wrote a row that the differential's scrub then read as the planted one (S-RAW-13c QA: the db tier's
/// `qa_sraw13_the_extended_differential_is_byte_identical_...` failed once on exactly that line, `ip="10.1.1.2"` against `ip="<ip>"`,
/// and passed alone). A client address is never one of them.
const PLANTED_ADDRESSES: [&str; 3] = ["10.1.1.1", "10.1.1.2", "10.2.2.2"];

#[derive(Debug, Clone)]
enum ClientIp {
    /// The `TestApp`'s own default IP.
    AppDefault,
    /// Exactly this value in `X-Forwarded-For`.
    Fixed(String),
    /// No client-IP header at all (the limiter then fails open).
    Absent,
}

/// A request under construction. Plain data: the app fills in the default
/// client IP when it sends it.
#[derive(Debug, Clone)]
pub(crate) struct TestRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    cookies: Vec<(String, String)>,
    body: Vec<u8>,
    client_ip: ClientIp,
}

impl TestRequest {
    pub(crate) fn new(method: &str, path: &str) -> Self {
        Self {
            method: method.to_string(),
            path: path.to_string(),
            headers: Vec::new(),
            cookies: Vec::new(),
            body: Vec::new(),
            client_ip: ClientIp::AppDefault,
        }
    }

    /// Adds a raw header (a repeated name is sent twice).
    pub(crate) fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    /// `Authorization: Bearer <token>`.
    pub(crate) fn bearer(self, token: &str) -> Self {
        self.header("authorization", &format!("Bearer {token}"))
    }

    /// Adds `name=value` to the (single, merged) `Cookie` header.
    pub(crate) fn cookie(mut self, name: &str, value: &str) -> Self {
        self.cookies.push((name.to_string(), value.to_string()));
        self
    }

    /// Both halves of the CSRF synchroniser: the `csrf_token` cookie and the
    /// `X-CSRF-Token` header carry `token`.
    pub(crate) fn csrf(self, token: &str) -> Self {
        self.cookie("csrf_token", token)
            .header("x-csrf-token", token)
    }

    /// A body with an explicit content type.
    pub(crate) fn body(mut self, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self.header("content-type", content_type)
    }

    /// A JSON body (`Content-Type: application/json`).
    pub(crate) fn json_body(self, json: &str) -> Self {
        self.body("application/json", json.as_bytes().to_vec())
    }

    /// A body with NO `Content-Type` header at all.
    pub(crate) fn body_without_content_type(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// A bearer token from a client IP nobody used before (`.bearer(token)` and
    /// `.client_ip(&next_client_ip())`, the pair the tests of the auth layers wrote out 35 times).
    pub(crate) fn bearer_fresh(self, token: &str) -> Self {
        self.bearer(token).client_ip(&next_client_ip())
    }

    /// Overrides the client IP (`X-Forwarded-For`).
    pub(crate) fn client_ip(mut self, ip: &str) -> Self {
        self.client_ip = ClientIp::Fixed(ip.to_string());
        self
    }

    /// Sends no client-IP header at all.
    pub(crate) fn no_client_ip(mut self) -> Self {
        self.client_ip = ClientIp::Absent;
        self
    }

    /// (VEZHA-48) The request as plain data for the real-socket tier
    /// (`socket_harness`): `(method, path, headers, body)` with the same
    /// headers `into_http` would send (the merged `Cookie`, the client IP).
    pub(crate) fn into_wire(
        self,
        app_ip: &str,
    ) -> (String, String, Vec<(String, String)>, Vec<u8>) {
        let mut headers = self.headers;
        if !self.cookies.is_empty() {
            let joined = self
                .cookies
                .iter()
                .map(|(n, v)| format!("{n}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            headers.push(("cookie".to_string(), joined));
        }
        match &self.client_ip {
            ClientIp::AppDefault => {
                headers.push(("x-forwarded-for".to_string(), app_ip.to_string()))
            }
            ClientIp::Fixed(ip) => headers.push(("x-forwarded-for".to_string(), ip.clone())),
            ClientIp::Absent => {}
        }
        (self.method, self.path, headers, self.body)
    }

    fn into_http(self, app_ip: &str) -> Request<Body> {
        let mut builder = Request::builder()
            .method(self.method.as_str())
            .uri(self.path.as_str());
        for (name, value) in &self.headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        if !self.cookies.is_empty() {
            let joined = self
                .cookies
                .iter()
                .map(|(n, v)| format!("{n}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            builder = builder.header("cookie", joined);
        }
        match &self.client_ip {
            ClientIp::AppDefault => builder = builder.header("x-forwarded-for", app_ip),
            ClientIp::Fixed(ip) => builder = builder.header("x-forwarded-for", ip.as_str()),
            ClientIp::Absent => {}
        }
        builder.body(Body::from(self.body)).expect("build request")
    }
}

/// One in-process instance of the real HTTP stack under test: the production
/// `build_app_state_from` + `build_router`, with the OIDC stub behind it.
pub(crate) struct TestApp {
    pub(crate) router: Router,
    pub(crate) state: Arc<AppState>,
    pub(crate) stub: OidcStub,
    /// The clock the identity adapter's key-set cache reads its ages from (VEZHA-36 O3b): a test ages the cache past its lifetime
    /// and its failure back-off with `clock.expire_key_set()` instead of reaching into the cache.
    pub(crate) clock: Arc<MovableClock>,
    /// This app's default `X-Forwarded-For`; distinct per app (see module
    /// comment).
    pub(crate) client_ip: String,
    /// Held so the disposable database lives as long as the app; declared
    /// last so it is dropped after the state (and its pool).
    pub(crate) db: Option<TestDb>,
    /// (VEZHA-45) The metrics database stand-in, when the test configured one.
    #[allow(dead_code)] // held only to keep the database alive
    pub(crate) metrics_db: Option<TestDb>,
}

/// Options for [`TestApp`]. A build is over a database (`database`, `database_through`,
/// `database_url_of`), or over a pool of its own (`business_pool`), or, with neither, over
/// `PgPool::unconnected()`: there is no in-memory store of any kind (VEZHA-33 F2).
pub(crate) struct TestAppBuilder {
    db: Option<TestDb>,
    metrics_db: Option<TestDb>,
    web_root: PathBuf,
    expose_swagger: bool,
    agent_binary_dir: Option<PathBuf>,
    /// (VEZHA-46) extra `AppConfig` lookup entries; they win over the defaults.
    config_values: Vec<(String, String)>,
    /// (VEZHA-96) The business pool connects here instead of to `db`
    /// (a `db_fault_harness::FaultyPostgres` in front of it).
    business_db_url: Option<String>,
    /// (VEZHA-33 F2) A business pool the test brings: the state is assembled around it and no
    /// database is prepared (`assemble_app_state`).
    business_pool: Option<PgPool>,
    /// (integration 9) The pool the start warmed is cooled back to ONE connection once the app is
    /// built: the fault-injection tests (`database_through`) were written for a one-connection pool.
    cold_pool: bool,
    /// (VEZHA-29 S-RAW-13e) A decorator of the audit port, applied to the assembled state before the router is built from it: a test
    /// that counts the calls the router makes to the port (`qac_the_unauthorised_never_reach_the_gate_..`) counts REQUESTS, not seconds.
    audit_wrap: Option<AuditWrap>,
}

/// What [`TestAppBuilder::wrap_audit_port`] takes.
type AuditWrap =
    Box<dyn FnOnce(Arc<dyn vezha_application::AuditLog>) -> Arc<dyn vezha_application::AuditLog>>;

impl TestAppBuilder {
    /// (VEZHA-29 S-RAW-13e) The audit port of the app is `wrap(the port of the composition root)`.
    pub(crate) fn wrap_audit_port(
        mut self,
        wrap: impl FnOnce(Arc<dyn vezha_application::AuditLog>) -> Arc<dyn vezha_application::AuditLog>
        + 'static,
    ) -> Self {
        self.audit_wrap = Some(Box::new(wrap));
        self
    }

    /// (VEZHA-33 F2) The business pool of the app is `pool`: a fault endpoint's, one that never
    /// connects (`PgPool::unconnected`), any. The start-up (schema, legacy-user sync) does not
    /// run: there is no database behind it unless the pool has one, and then the test seeded it.
    pub(crate) fn business_pool(mut self, pool: PgPool) -> Self {
        self.business_pool = Some(pool);
        self
    }

    /// (VEZHA-46) Gives the production configuration reader one more setting
    /// (e.g. `KEYCLOAK_ADMIN_PASSWORD`), as the process environment would.
    pub(crate) fn config_value(mut self, key: &str, value: &str) -> Self {
        self.config_values
            .push((key.to_string(), value.to_string()));
        self
    }

    /// Back the app with `db` (already seeded by the caller if needed).
    pub(crate) fn database(mut self, db: TestDb) -> Self {
        self.db = Some(db);
        self
    }

    /// (VEZHA-96) Back the app with `db` but let its business pool connect to
    /// `url`, the address of a `FaultyPostgres::forwarding(db.url())`. The
    /// endpoint must be up while the app is built (start-up hydrates the store).
    pub(crate) fn database_through(mut self, db: TestDb, url: &str) -> Self {
        self.db = Some(db);
        self.business_db_url = Some(url.to_string());
        self.cold_pool = true;
        self
    }

    /// (VEZHA-33 D1) Start ANOTHER instance on the database another app of the test already owns
    /// (`url` is that app's `db.url()`): a restart, or a second replica. The new app does not own
    /// the database, so the first one must outlive it.
    pub(crate) fn database_url_of(mut self, url: &str) -> Self {
        self.business_db_url = Some(url.to_string());
        self
    }

    /// (VEZHA-45) Point the metrics pool at `db`. Production uses TimescaleDB
    /// there; the tests use a plain Postgres database that holds tables of the
    /// same names and columns (hypertable and continuous aggregate are
    /// storage features, the handlers only run plain SQL against them).
    pub(crate) fn metrics_database(mut self, db: TestDb) -> Self {
        self.metrics_db = Some(db);
        self
    }

    /// (VEZHA-45) Directory the agent binaries are checksummed from at start
    /// (production: the fixed `/app/downloads`; the upgrade route needs a
    /// binary there).
    pub(crate) fn agent_binary_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.agent_binary_dir = Some(dir.into());
        self
    }

    /// Directory the SPA fallback serves from (default `.`, the crate dir,
    /// which holds no `index.html`).
    pub(crate) fn web_root(mut self, dir: impl Into<PathBuf>) -> Self {
        self.web_root = dir.into();
        self
    }

    /// `build_router(.., expose_swagger)`; the default `false` is what the
    /// VEZHA-43 tests always used.
    pub(crate) fn expose_swagger(mut self, expose: bool) -> Self {
        self.expose_swagger = expose;
        self
    }

    pub(crate) async fn build(self) -> TestApp {
        let stub = OidcStub::start().await;
        let extra = self.config_values;
        let mut config = AppConfig::from_lookup(&|key: &str| {
            if let Some((_, value)) = extra.iter().find(|(name, _)| name == key) {
                return Some(value.clone());
            }
            match key {
                "OIDC_ISSUER_URL" => Some(stub.issuer().to_string()),
                "OIDC_CLIENT_ID" => Some(CLIENT_ID.to_string()),
                "KEYCLOAK_ADMIN" => Some("stub-admin".to_string()),
                // The harness plays ONE reverse proxy that puts the client address in
                // X-Forwarded-For (VEZHA-209); the production default is 0.
                "TRUSTED_PROXY_COUNT" => Some("1".to_string()),
                _ => None,
            }
        })
        .expect("test app config");
        config.business_db_url = self
            .business_db_url
            .or_else(|| self.db.as_ref().map(|db| db.url().to_string()));
        config.metrics_db_url = self.metrics_db.as_ref().map(|db| db.url().to_string());
        if let Some(dir) = self.agent_binary_dir {
            config.agent_binary_dir = dir;
        }
        // The production assembly path, same as `run_business_api` (a test that brings its own
        // pool gets the assembly without the database start-up).
        // With neither a database nor a pool the app is built over `PgPool::unconnected()` (the
        // tests of what the router decides before its first database access).
        let business_pool = match (self.business_pool, &config.business_db_url) {
            (Some(pool), _) => Some(pool),
            (None, None) => Some(PgPool::unconnected()),
            (None, Some(_)) => None,
        };
        let repository_url = config.business_db_url.clone();
        let clock = MovableClock::new();
        let state = match business_pool {
            Some(pool) => {
                assemble_app_state(
                    config,
                    self.web_root,
                    grpc_modes::AgentHub::new(),
                    pool,
                    clock.clone(),
                )
                .await
            }
            None => {
                build_app_state_with_clock(
                    config,
                    self.web_root,
                    grpc_modes::AgentHub::new(),
                    clock.clone(),
                )
                .await
            }
        }
        .expect("build the real AppState");
        let state = if self.cold_pool {
            state.business_db.cool_to(1);
            // the fault-injection tests cut a database and bring it back and ask for the decision of the very next request: the repositories'
            // pools (the account read and the gate reads of every request, VEZHA-35 PG2c-3) have no hold-off after a failed connect here, as
            // the in-tree pool's is ZERO in a test build (`pg_pool::RECONNECT_BACKOFF`; 3 s in the product, on every pool)
            repositories_without_hold_off(state, repository_url.as_deref())
        } else {
            state
        };
        let state = match self.audit_wrap {
            Some(wrap) => {
                let mut owned = (*state).clone();
                owned.ports = Arc::new(vezha_application::Ports {
                    audit_log: wrap(owned.ports.audit_log.clone()),
                    ..(*owned.ports).clone()
                });
                Arc::new(owned)
            }
            None => state,
        };
        let router = build_router(state.clone(), self.expose_swagger);
        TestApp {
            router,
            state,
            stub,
            clock,
            client_ip: next_client_ip(),
            db: self.db,
            metrics_db: self.metrics_db,
        }
    }
}

/// The state of a fault-injection app (`database_through`) with the repositories' pools (the directory and the favourites) built over the
/// same endpoint WITHOUT the hold-off after a failed connect (VEZHA-35 PG2c-3). The product's hold-off is 3 s on every pool; the in-tree
/// pool's is ZERO in a test build (`pg_pool::RECONNECT_BACKOFF`), and the tests that cut a database and bring it back ask for the
/// decision of the very next request, which now reads the account through the directory pool. The wiring tests (`unconnected()`) keep
/// the product's: they pin the hold-off itself.
fn repositories_without_hold_off(state: Arc<AppState>, url: Option<&str>) -> Arc<AppState> {
    let Some(url) = url else {
        return state;
    };
    let size = state.business_db.stats().max_size;
    let mut directory = crate::bootstrap::config::repository_pool_config(url, size)
        .expect("the directory pool's configuration");
    directory.reconnect_backoff = std::time::Duration::ZERO;
    let mut favorites = crate::bootstrap::config::favorites_pool_config(url, size)
        .expect("the favourites pool's configuration");
    favorites.reconnect_backoff = std::time::Duration::ZERO;
    // (PG2c-4: the account standing's pool of its own, as the composition root builds it)
    let mut account = crate::bootstrap::config::account_pool_config(url, size)
        .expect("the account pool's configuration");
    account.reconnect_backoff = std::time::Duration::ZERO;
    // VEZHA-35 PG2c-4 (the F-1 of the PG2c-3 QA): the repositories' pools keep the PRODUCT'S acquire (3 s) and connect (10 s) bounds, as
    // `repository_pool_config` builds them. PG2c-3 gave them the in-tree pool's 60 s here, so that "the bound under test is the tick's";
    // that made every fault-injection test run a configuration the product does not (a tick in a black hole is refused by the directory
    // pool after 3 s as an unanswered read, which is what regressed the first ordinary request after the heal, F-1, and no test saw it).
    // Every test that cuts or black-holes a database (the tick-bound tests included: they passed with the product's bounds) runs them; the
    // hold-off alone is removed here, for the reason above.
    // (VEZHA-29 S-RAW-13b: the audit log's pool of its own, as the composition root builds it)
    let mut audit = crate::bootstrap::config::audit_pool_config(url, size)
        .expect("the audit pool's configuration");
    audit.reconnect_backoff = std::time::Duration::ZERO;
    let audit = vezha_adapter_postgres::PgAuditRepositories::lazy(&audit).expect("the audit pool");
    let repositories =
        vezha_adapter_postgres::PgRepositories::lazy(&directory, &favorites, &account)
            .expect("the repositories");
    // (VEZHA-29 S-RAW-7: the agent runtime's pool of its own, as the composition root builds it)
    let mut agent = crate::bootstrap::config::agent_pool_config(url, size)
        .expect("the agent pool's configuration");
    agent.reconnect_backoff = std::time::Duration::ZERO;
    let agent =
        vezha_adapter_postgres::PgAgentRepositories::lazy(&agent).expect("the agent runtime");
    let mut owned = (*state).clone();
    owned.ports = Arc::new(vezha_application::Ports {
        favorites: Arc::new(repositories.favorites),
        clusters: Arc::new(repositories.clusters),
        cluster_access: Arc::new(repositories.access),
        audit_log: Arc::new(audit.audit),
        mcp_store: Arc::new(repositories.mcp),
        personal_channels: Arc::new(repositories.personal_channels),
        mail_guard: Arc::new(repositories.mail_guard),
        server_registry: Arc::new(repositories.servers),
        agent_runtime: Arc::new(agent.runtime),
        // VEZHA-29 S-RAW-11: the user lookup of EVERY request and the licence units, on the same pools without the hold-off
        accounts: Arc::new(repositories.accounts),
        licences: Arc::new(repositories.licences),
        ..(*owned.ports).clone()
    });
    Arc::new(owned)
}

impl TestApp {
    pub(crate) fn builder() -> TestAppBuilder {
        TestAppBuilder {
            db: None,
            metrics_db: None,
            web_root: PathBuf::from("."),
            expose_swagger: false,
            agent_binary_dir: None,
            config_values: Vec::new(),
            business_db_url: None,
            business_pool: None,
            cold_pool: false,
            audit_wrap: None,
        }
    }

    /// The real router and state over `pool` (VEZHA-33 F2): the pool of a test that needs a
    /// database that fails in a way of its own (`db_fault_harness::FaultyPostgres`), where the app
    /// is only the rest of the process around it.
    pub(crate) async fn over_pool(pool: PgPool) -> TestApp {
        Self::builder().business_pool(pool).build().await
    }

    /// The real router and state over a pool with no database behind it (`PgPool::unconnected`):
    /// everything decided before the first database access answers as in production; a request
    /// that needs the database gets the pool's 503 `0x00090001`. Plain tier (no Postgres).
    pub(crate) async fn unconnected() -> TestApp {
        Self::over_pool(PgPool::unconnected()).await
    }

    /// Backed by `db` (already seeded by the caller if needed).
    pub(crate) async fn with_database(db: TestDb) -> TestApp {
        Self::builder().database(db).build().await
    }

    /// An app on a fresh database that has the schema and no rows (VEZHA-33 F1): where the tests
    /// that only need a signed-in user live (there is no in-memory store of any kind). The first
    /// request of a token provisions its user, as in production. Database tier (`#[ignore]`).
    pub(crate) async fn on_database() -> TestApp {
        let db = TestDb::create().await.expect("create the test database");
        Self::with_database(db).await
    }

    /// The e-mails of the `app_users` rows, sorted (a probe connection).
    pub(crate) async fn stored_user_emails(&self) -> Vec<String> {
        let client = crate::connect_postgres(
            self.db.as_ref().expect("a database-backed app").url(),
            "harness-users-probe",
        )
        .await
        .expect("connect the probe");
        let mut emails: Vec<String> = client
            .query("SELECT email FROM app_users", &[])
            .await
            .expect("probe query")
            .iter()
            .map(|row| row.get::<_, String>(0))
            .collect();
        emails.sort();
        emails
    }

    /// Sends `request` as it is (no client-IP header is added) and collects
    /// the whole response.
    pub(crate) async fn send(&self, request: Request<Body>) -> HttpResponse {
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("router is infallible");
        let (parts, body) = response.into_parts();
        let body = axum::body::to_bytes(body, 4 * 1024 * 1024)
            .await
            .expect("read response body");
        HttpResponse {
            status: parts.status,
            headers: parts.headers,
            body,
        }
    }

    /// Sends a [`TestRequest`] and returns the response as the router made it, its body NOT read:
    /// a streaming body (and whatever it owns, such as a download permit) lives until the caller
    /// drops it.
    pub(crate) async fn open(&self, request: TestRequest) -> axum::http::Response<Body> {
        self.router
            .clone()
            .oneshot(request.into_http(&self.client_ip))
            .await
            .expect("router is infallible")
    }

    /// Sends a [`TestRequest`], adding this app's default client IP unless
    /// the request chose its own.
    pub(crate) async fn fetch(&self, request: TestRequest) -> HttpResponse {
        self.send(request.into_http(&self.client_ip)).await
    }

    /// `method path` with an optional bearer token; returns status and the
    /// body (parsed JSON, or a JSON string when the body is not JSON). Thin
    /// wrapper kept for VEZHA-43's tests.
    pub(crate) async fn request(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let authorization = token.map(|t| format!("Bearer {t}"));
        let headers: Vec<(&str, &str)> = authorization
            .as_deref()
            .map(|value| vec![("authorization", value)])
            .unwrap_or_default();
        self.request_with_headers(method, path, &headers).await
    }

    /// Like [`TestApp::request`] with arbitrary raw request headers.
    pub(crate) async fn request_with_headers(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, serde_json::Value) {
        let mut request = TestRequest::new(method, path);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = self.fetch(request).await;
        (response.status, response.json())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_ips_are_distinct() {
        let a = next_client_ip();
        let b = next_client_ip();
        assert_ne!(a, b);
        assert!(a.starts_with("10.") && b.starts_with("10."));
    }

    /// S-RAW-13c QA: the planted addresses of the audit differentials sit at known positions of the counter; a client address is never one.
    #[test]
    fn a_client_address_is_never_one_the_differentials_plant() {
        assert_eq!(client_ip_of(65_793), "10.1.1.1");
        assert_eq!(client_ip_of(65_794), "10.1.1.2");
        assert_eq!(client_ip_of(131_586), "10.2.2.2");
        for planted in PLANTED_ADDRESSES {
            let found = (1..200_000u32)
                .filter(|n| client_ip_of(*n) == planted)
                .count();
            assert_eq!(
                found, 1,
                "{planted} is on the counter exactly once, which `next_client_ip` skips"
            );
        }
        // 100,000 addresses are handed out on a private counter the way `next_client_ip` does: none is planted
        let handed: Vec<String> = (1..200_000u32)
            .map(client_ip_of)
            .filter(|ip| !PLANTED_ADDRESSES.contains(&ip.as_str()))
            .collect();
        assert_eq!(handed.len(), 199_999 - 3);
        // and `next_client_ip` is the function that skips them (a source pin: the counter is shared by every test of the process, so a test
        // cannot move it back to the planted positions)
        let source = include_str!("http_harness.rs");
        let body = source
            .split("pub(crate) fn next_client_ip() -> String {")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("next_client_ip");
        assert!(body.contains("!PLANTED_ADDRESSES.contains(&ip.as_str())"));
    }

    #[test]
    fn test_request_merges_cookies_and_sets_csrf_halves() {
        let request = TestRequest::new("POST", "/x")
            .cookie("auth_token", "t")
            .csrf("c")
            .into_http("10.9.9.9");
        let headers = request.headers();
        assert_eq!(headers["cookie"], "auth_token=t; csrf_token=c");
        assert_eq!(headers["x-csrf-token"], "c");
        assert_eq!(headers["x-forwarded-for"], "10.9.9.9");
    }

    #[test]
    fn client_ip_can_be_overridden_or_omitted() {
        let fixed = TestRequest::new("GET", "/")
            .client_ip("1.2.3.4")
            .into_http("10.9.9.9");
        assert_eq!(fixed.headers()["x-forwarded-for"], "1.2.3.4");
        let none = TestRequest::new("GET", "/")
            .no_client_ip()
            .into_http("10.9.9.9");
        assert!(none.headers().get("x-forwarded-for").is_none());
    }

    #[tokio::test]
    async fn fetch_returns_status_headers_and_body() {
        let app = TestApp::unconnected().await;
        let response = app.fetch(TestRequest::new("GET", "/healthz")).await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.text(), "ok");
        assert_eq!(
            response.header("content-type"),
            Some("text/plain; charset=utf-8")
        );
    }
}
