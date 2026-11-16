//! Reusable case runner for the HTTP characterization suites (extracted from
//! suite 1 in VEZHA-45; the suites themselves are VEZHA-44, VEZHA-45 and the
//! ones after them).
//!
//! A *suite* ([`Suite`]) is a description: a name (= the directory under
//! `snapshots/`), an in-scope predicate over the route inventory, a table of
//! cases, the routes and behaviours it deliberately does NOT cover, and the
//! pinned (questionable) behaviour table. [`run_suite`] executes the cases of
//! one tier against the real `build_router` (through `TestApp`), renders each
//! response, and compares it with `snapshots/<suite>/<case>.snap`.
//!
//! # Behaviour worth knowing
//!
//! * **Failures are aggregated.** Every selected case runs; a mismatch, a
//!   missing snapshot and even a PANIC inside a case (a failed assertion in a
//!   probe, an unwrap) are collected and reported together, so one run shows
//!   the whole damage instead of the first symptom.
//! * **`VEZHA_CASE=<substring>`** restricts a run to the cases whose name
//!   contains the substring (read once, by [`case_filter`]). The guards are
//!   not affected. A filter that matches nothing in a tier simply runs
//!   nothing there; the count of selected cases is printed.
//! * **Tiers.** [`Tier::Memory`] cases need no database and run in every
//!   `cargo test`; [`Tier::Database`] cases need `VEZHA_TEST_DATABASE_URL`
//!   and are `#[ignore]`d at the test-function level.
//! * **Actors.** [`Who`] names whose token a request carries (and whom the
//!   identity-provider stub issues tokens for). The VEZHA-43 `AuthFixture`
//!   users are `User` (= the outsider), `Admin` (platform admin), `Blocked`
//!   and `Deleted`; the cluster-role actors `Owner`, `ClusterAdmin`,
//!   `Manager`, `Viewer` and `Outsider` map onto the other fixture users.
//!
//! # Shared guards
//!
//! The guard functions at the bottom (`assert_*`) are called by one `#[test]`
//! per suite: unique and snapshot-safe case names, no orphan `.snap` files,
//! and the in-scope route coverage guard against [`inventory_routes`] - the
//! ONLY adapter between the characterization suites and the route inventory
//! (`route_inventory_tests`), so the route-table refactor (VEZHA-37) repoints
//! one function.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use futures_util::future::LocalBoxFuture;
use futures_util::FutureExt;
use uuid::Uuid;

use crate::http_harness::{next_client_ip, TestApp, TestRequest};
use crate::is_truthy_env_flag;
use crate::oidc_stub::{AuthFixture, TokenMode, TokenSpec, UserinfoMode};
use crate::pg_test_harness::TestDb;
use crate::snapshot::{recorded_names, snapshots_dir, verify_snapshot, BodyView, SnapCase};

// ---------------------------------------------------------------------------
// Suite description
// ---------------------------------------------------------------------------

/// Builds the database fixture of a suite inside a fresh `TestDb`.
pub(crate) type SeedFn = for<'a> fn(&'a TestDb) -> LocalBoxFuture<'a, Fixture>;

/// A `(what, reason)` table (uncovered routes / behaviours, pinned items).
pub(crate) type Table = &'static [(&'static str, &'static str)];

/// What a suite is. All fields are plain data / fn pointers so a suite is a
/// `static`.
pub(crate) struct Suite {
    /// Snapshot directory name (`snapshots/<name>/`).
    pub(crate) name: &'static str,
    /// Is the route (path as in the inventory, `""` for the fallback) in this
    /// suite's scope? The path alone decides: every method of a path belongs
    /// to the same suite.
    pub(crate) in_scope: fn(&str) -> bool,
    /// Every case of the suite, memory and database tier together.
    pub(crate) cases: fn() -> Vec<Case>,
    /// Builds the database fixture for [`Tier::Database`] cases.
    pub(crate) seed: SeedFn,
    /// The line recorded as `> database: ...` in every database case.
    pub(crate) db_note: &'static str,
    /// In-scope routes that no case covers: `("METHOD path", reason)`.
    pub(crate) uncovered_routes: Table,
    /// Branches of covered routes that are deliberately not characterised.
    pub(crate) uncovered_behaviours: Table,
    /// Pinned behaviour that looks wrong: snapshots record it as is.
    pub(crate) pinned: Table,
    /// Snapshots written by dedicated tests rather than by the case table.
    pub(crate) extra_snapshots: &'static [&'static str],
}

/// What a database fixture offers the runner: the VEZHA-43 users, and named
/// ids usable as `{name}` in paths and request bodies.
pub(crate) struct Fixture {
    pub(crate) auth: AuthFixture,
    /// `{name}` -> id. Looked up when a path or body contains `{name}`.
    pub(crate) ids: Vec<(String, Uuid)>,
    /// When true, snapshots show these ids as `<name>` instead of the
    /// numbered `<uuid-N>`.
    pub(crate) label_ids: bool,
}

impl Fixture {
    /// The VEZHA-43 fixture alone: no named ids, numbered placeholders.
    pub(crate) fn auth_only(auth: AuthFixture) -> Fixture {
        Fixture {
            auth,
            ids: Vec::new(),
            label_ids: false,
        }
    }

    /// Replaces every `{name}` of a path / body template with the id.
    pub(crate) fn resolve(&self, template: &str) -> String {
        let mut out = template.to_string();
        for (name, id) in &self.ids {
            out = out.replace(&format!("{{{name}}}"), &id.to_string());
        }
        out
    }

    /// `(uuid, label)` pairs for the normaliser; empty unless `label_ids`.
    pub(crate) fn labels(&self) -> Vec<(String, String)> {
        if !self.label_ids {
            return Vec::new();
        }
        self.ids
            .iter()
            .map(|(name, id)| (id.to_string(), name.clone()))
            .collect()
    }
}

/// The seed function of suites that only need the VEZHA-43 fixture.
pub(crate) fn seed_auth_fixture(db: &TestDb) -> LocalBoxFuture<'_, Fixture> {
    Box::pin(async move { Fixture::auth_only(AuthFixture::seed(db).await) })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Tier {
    /// No database.
    Memory,
    /// Needs the disposable Postgres.
    Database,
}

// ---------------------------------------------------------------------------
// The case DSL
// ---------------------------------------------------------------------------

/// Whose token a request carries, or the IdP issues. Everything except `User`
/// and `Admin` exists only with a database.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Who {
    /// In memory: a plain user. With a database: the fixture's outsider.
    User,
    /// A platform admin (`platform-admin` realm role).
    Admin,
    Blocked,
    Deleted,
    /// `clusters.owner_id` of the fixture cluster.
    Owner,
    /// `cluster_members.role = 'Admin'`.
    ClusterAdmin,
    /// `cluster_members.role = 'Manager'`.
    Manager,
    /// `cluster_members.role = 'Viewer'`.
    Viewer,
    /// A user with no relation to the fixture cluster.
    Outsider,
}

impl Who {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Who::User => "valid user",
            Who::Admin => "valid platform admin",
            Who::Blocked => "blocked user",
            Who::Deleted => "deleted user",
            Who::Owner => "cluster owner",
            Who::ClusterAdmin => "cluster Admin member",
            Who::Manager => "cluster Manager member",
            Who::Viewer => "cluster Viewer member",
            Who::Outsider => "user outside the cluster",
        }
    }
}

/// How the request presents credentials.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Creds {
    None,
    Bearer,
    BadBearer,
    ExpiredBearer,
    BasicScheme,
    Cookie,
    CookieCsrf,
    CookieMismatchedCsrf,
    BearerAndCookie,
    UnrelatedCookie,
    RefreshCookie,
}

/// How the OIDC stub behaves for the case.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Idp {
    /// Strict userinfo; `/token` answers 400 `invalid_grant`.
    Default,
    /// `/token` issues tokens for the case's `who`.
    IssueTokens,
    /// `/token` answers this status and body.
    TokenFixed(u16, &'static str),
    /// userinfo answers this status and body (whatever the token).
    UserinfoFixed(u16, &'static str),
    /// `/token` issues tokens, but userinfo answers this status and body.
    IssueTokensUserinfoFixed(u16, &'static str),
    /// The stub drops every connection it accepts (`OidcStub::drop_connections`).
    Down,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Env {
    /// Plain in-memory app, swagger off, web root `.`.
    Plain,
    /// `expose_swagger = true`.
    Swagger,
    /// Web root = temp dir with index.html, a hashed asset and a plain asset.
    SpaFiles,
    /// Web root = empty temp dir.
    SpaEmpty,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Body {
    None,
    Json(&'static str),
    JsonWithoutContentType(&'static str),
}

/// Which database a [`Tier::Database`] case runs against.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Db {
    /// No database (memory tier).
    None,
    /// One fixture database shared by every `Shared` case of the run: only
    /// for cases that do not change it.
    Shared,
}

#[derive(Clone)]
pub(crate) struct Case {
    pub(crate) name: &'static str,
    pub(crate) method: &'static str,
    pub(crate) path: &'static str,
    pub(crate) creds: Creds,
    pub(crate) who: Who,
    pub(crate) body: Body,
    pub(crate) idp: Idp,
    pub(crate) env: Env,
    pub(crate) db: Db,
    pub(crate) view: BodyView,
    /// Skipped (loudly) when the machine has `/app/downloads`.
    pub(crate) needs_no_app_downloads: bool,
    pub(crate) covers: Vec<&'static str>,
}

pub(crate) fn case(name: &'static str, method: &'static str, path: &'static str) -> Case {
    Case {
        name,
        method,
        path,
        creds: Creds::None,
        who: Who::User,
        body: Body::None,
        idp: Idp::Default,
        env: Env::Plain,
        db: Db::None,
        view: BodyView::Full,
        needs_no_app_downloads: false,
        covers: Vec::new(),
    }
}

impl Case {
    pub(crate) fn creds(mut self, creds: Creds) -> Self {
        self.creds = creds;
        self
    }
    pub(crate) fn who(mut self, who: Who) -> Self {
        self.who = who;
        self
    }
    pub(crate) fn json(mut self, body: &'static str) -> Self {
        self.body = Body::Json(body);
        self
    }
    pub(crate) fn json_without_content_type(mut self, body: &'static str) -> Self {
        self.body = Body::JsonWithoutContentType(body);
        self
    }
    pub(crate) fn idp(mut self, idp: Idp) -> Self {
        self.idp = idp;
        self
    }
    pub(crate) fn env(mut self, env: Env) -> Self {
        self.env = env;
        self
    }
    pub(crate) fn shared_db(mut self) -> Self {
        self.db = Db::Shared;
        self
    }
    pub(crate) fn digest(mut self) -> Self {
        self.view = BodyView::Digest;
        self
    }
    pub(crate) fn needs_no_app_downloads(mut self) -> Self {
        self.needs_no_app_downloads = true;
        self
    }
    pub(crate) fn covers(mut self, keys: &[&'static str]) -> Self {
        self.covers.extend_from_slice(keys);
        self
    }

    pub(crate) fn tier(&self) -> Tier {
        match self.db {
            Db::None => Tier::Memory,
            Db::Shared => Tier::Database,
        }
    }
}

// ---------------------------------------------------------------------------
// Environment, filter
// ---------------------------------------------------------------------------

/// The process environment must not carry the switches that change responses
/// (see the `http_harness` module comment); otherwise the snapshots would
/// silently describe a developer's shell.
pub(crate) fn assert_clean_environment() {
    // The two boolean flags are parsed by production with `is_truthy_env_flag`
    // (1/true/yes/on), so `0`/`false` leave the defaults in place and are
    // accepted here too; the bearer token matters whenever it is non-empty.
    for var in ["INSECURE_DEV_COOKIES", "ALLOW_SELF_SERVE_REGISTRATION"] {
        let value = std::env::var(var).unwrap_or_default();
        assert!(
            !is_truthy_env_flag(&value),
            "{var} is enabled in the test process environment; the HTTP snapshots describe the \
             production defaults - unset it (or set it to 0/false) before running these tests"
        );
    }
    let token = std::env::var("PROMETHEUS_BEARER_TOKEN").unwrap_or_default();
    assert!(
        token.trim().is_empty(),
        "PROMETHEUS_BEARER_TOKEN is set in the test process environment; the HTTP snapshots \
         describe the production defaults - unset it before running these tests"
    );
}

#[test]
fn the_environment_switches_that_change_responses_are_unset() {
    assert_clean_environment();
}

/// The `VEZHA_CASE` substring filter, read from the environment once.
pub(crate) fn case_filter() -> Option<&'static str> {
    static FILTER: OnceLock<Option<String>> = OnceLock::new();
    FILTER
        .get_or_init(|| {
            std::env::var("VEZHA_CASE")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        })
        .as_deref()
}

/// Does `name` pass the `VEZHA_CASE` filter (always, when there is none)?
pub(crate) fn selected_by_filter(name: &str, filter: Option<&str>) -> bool {
    filter.is_none_or(|substring| name.contains(substring))
}

// ---------------------------------------------------------------------------
// Running a case
// ---------------------------------------------------------------------------

/// Temp web roots (our own directories under the OS temp, removed on drop).
struct WebRoots {
    files: PathBuf,
    empty: PathBuf,
}

impl WebRoots {
    fn create() -> WebRoots {
        let base = std::env::temp_dir().join(format!("vezha-web-{}", Uuid::new_v4().simple()));
        let files = base.join("files");
        let empty = base.join("empty");
        std::fs::create_dir_all(files.join("assets")).unwrap();
        std::fs::create_dir_all(&empty).unwrap();
        std::fs::write(
            files.join("index.html"),
            "<!doctype html><title>vezha-test</title>\n",
        )
        .unwrap();
        std::fs::write(files.join("main-3BWOMYVS.js"), "console.log('main');\n").unwrap();
        std::fs::write(
            files.join("logo.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"/>\n",
        )
        .unwrap();
        WebRoots { files, empty }
    }

    fn base(&self) -> &Path {
        self.files.parent().unwrap()
    }
}

impl Drop for WebRoots {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.base());
    }
}

fn token_spec(who: Who, fixture: Option<&Fixture>) -> TokenSpec {
    let Some(f) = fixture.map(|f| &f.auth) else {
        return match who {
            Who::User => TokenSpec::user("user@vezha.test"),
            Who::Admin => TokenSpec::user("admin@vezha.test").admin(),
            other => panic!("{other:?} needs a database"),
        };
    };
    match who {
        Who::User | Who::Outsider => f.outsider.token_spec(),
        Who::Admin => f.platform_admin.token_spec().admin(),
        Who::Blocked => f.blocked.token_spec(),
        Who::Deleted => f.deleted.token_spec(),
        Who::Owner => f.owner.token_spec(),
        Who::ClusterAdmin => f.cluster_admin.token_spec(),
        Who::Manager => f.manager.token_spec(),
        Who::Viewer => f.viewer.token_spec(),
    }
}

fn describe_creds(case: &Case) -> Option<String> {
    let who = case.who.label();
    Some(match case.creds {
        Creds::None => return None,
        Creds::Bearer => format!("auth: bearer token of a {who}"),
        Creds::BadBearer => "auth: bearer token `not-a-jwt`".to_string(),
        Creds::ExpiredBearer => format!("auth: bearer token of a {who}, expired an hour ago"),
        Creds::BasicScheme => "auth: Authorization header with the Basic scheme".to_string(),
        Creds::Cookie => format!("auth: auth_token cookie of a {who}, no CSRF token"),
        Creds::CookieCsrf => {
            format!("auth: auth_token cookie of a {who}, X-CSRF-Token header equal to the csrf_token cookie")
        }
        Creds::CookieMismatchedCsrf => {
            format!("auth: auth_token cookie of a {who}, X-CSRF-Token header different from the csrf_token cookie")
        }
        Creds::BearerAndCookie => {
            format!("auth: bearer token and auth_token cookie of a {who}, no CSRF token")
        }
        Creds::UnrelatedCookie => "auth: only an unrelated cookie (theme=dark)".to_string(),
        Creds::RefreshCookie => "auth: auth_refresh_token cookie".to_string(),
    })
}

fn describe_idp(case: &Case) -> Option<String> {
    let who = case.who.label();
    Some(match case.idp {
        Idp::Default => return None,
        Idp::IssueTokens => format!("idp: /token issues tokens for a {who}"),
        Idp::TokenFixed(status, body) => format!("idp: /token answers {status} {body:?}"),
        Idp::UserinfoFixed(status, body) => format!("idp: userinfo answers {status} {body:?}"),
        Idp::IssueTokensUserinfoFixed(status, body) => {
            format!("idp: /token issues tokens for a {who}, userinfo answers {status} {body:?}")
        }
        Idp::Down => "idp: unreachable (connections are accepted, then closed without a response)"
            .to_string(),
    })
}

fn snap_notes(suite: &Suite, case: &Case) -> Vec<String> {
    let mut notes = Vec::new();
    notes.extend(describe_creds(case));
    notes.extend(describe_idp(case));
    if matches!(case.body, Body::JsonWithoutContentType(_)) {
        notes.push("no Content-Type header".to_string());
    }
    match case.env {
        Env::Plain => {}
        Env::Swagger => notes.push("router: expose_swagger = true".to_string()),
        Env::SpaFiles => notes.push(
            "web root: a directory with index.html, main-3BWOMYVS.js and logo.svg".to_string(),
        ),
        Env::SpaEmpty => notes.push("web root: an empty directory".to_string()),
    }
    if case.db != Db::None {
        notes.push(suite.db_note.to_string());
    }
    notes
}

async fn configure_idp(app: &TestApp, case: &Case, fixture: Option<&Fixture>) {
    // Back to the defaults first: a shared app serves many cases.
    app.stub.set_userinfo_mode(UserinfoMode::Strict);
    app.stub.set_token_mode(TokenMode::Fixed {
        status: 400,
        body: r#"{"error":"invalid_grant"}"#.to_string(),
    });
    let issue = || TokenMode::Issue(token_spec(case.who, fixture));
    match case.idp {
        Idp::Default => {}
        Idp::IssueTokens => app.stub.set_token_mode(issue()),
        Idp::TokenFixed(status, body) => app.stub.set_token_mode(TokenMode::Fixed {
            status,
            body: body.to_string(),
        }),
        Idp::UserinfoFixed(status, body) => app
            .stub
            .set_userinfo_mode(UserinfoMode::Fixed { status, body }),
        Idp::IssueTokensUserinfoFixed(status, body) => {
            app.stub.set_token_mode(issue());
            app.stub
                .set_userinfo_mode(UserinfoMode::Fixed { status, body });
        }
        Idp::Down => app.stub.drop_connections(),
    }
}

fn resolve(fixture: Option<&Fixture>, template: &str) -> String {
    match fixture {
        Some(f) => f.resolve(template),
        None => template.to_string(),
    }
}

fn build_request(case: &Case, app: &TestApp, fixture: Option<&Fixture>) -> TestRequest {
    let mut request =
        TestRequest::new(case.method, &resolve(fixture, case.path)).client_ip(&next_client_ip());
    let token = || {
        let spec = token_spec(case.who, fixture);
        app.stub.mint(&spec)
    };
    request = match case.creds {
        Creds::None => request,
        Creds::Bearer => request.bearer(&token()),
        Creds::BadBearer => request.bearer("not-a-jwt"),
        Creds::ExpiredBearer => {
            request.bearer(&app.stub.mint(&token_spec(case.who, fixture).expired()))
        }
        Creds::BasicScheme => request.header("authorization", "Basic dTpw"),
        Creds::Cookie => request.cookie("auth_token", &token()),
        Creds::CookieCsrf => request.cookie("auth_token", &token()).csrf("csrf-value-1"),
        Creds::CookieMismatchedCsrf => request
            .cookie("auth_token", &token())
            .cookie("csrf_token", "csrf-value-1")
            .header("x-csrf-token", "csrf-value-2"),
        Creds::BearerAndCookie => request.bearer(&token()).cookie("auth_token", &token()),
        Creds::UnrelatedCookie => request.cookie("theme", "dark"),
        Creds::RefreshCookie => request.cookie("auth_refresh_token", "refresh-cookie-value-1"),
    };
    request = match case.body {
        Body::None => request,
        Body::Json(body) => request.json_body(&resolve(fixture, body)),
        Body::JsonWithoutContentType(body) => {
            request.body_without_content_type(resolve(fixture, body).into_bytes())
        }
    };
    request
}

pub(crate) fn app_downloads_exists() -> bool {
    Path::new("/app/downloads").exists()
}

/// Sends the case through `app` and returns the rendered snapshot text.
async fn execute(suite: &Suite, case: &Case, app: &TestApp, fixture: Option<&Fixture>) -> String {
    configure_idp(app, case, fixture).await;
    let request = build_request(case, app, fixture);
    let response = app.fetch(request).await;
    let body = match case.body {
        Body::Json(b) | Body::JsonWithoutContentType(b) => Some(b),
        Body::None => None,
    };
    let snap = SnapCase {
        method: case.method,
        path: case.path,
        notes: snap_notes(suite, case),
        request_body: body,
    };
    let names = fixture.map(Fixture::labels).unwrap_or_default();
    crate::snapshot::render_named(&snap, &response, case.view, &names)
}

/// Runs `fut` (which renders the case), compares the result with the
/// snapshot, and turns a mismatch OR a panic into an `Err` message.
async fn check<F: Future<Output = String>>(
    suite: &Suite,
    name: &str,
    fut: F,
) -> Result<(), String> {
    match std::panic::AssertUnwindSafe(fut).catch_unwind().await {
        Ok(rendered) => verify_snapshot(suite.name, name, &rendered),
        Err(payload) => Err(format!(
            "case `{name}` panicked: {}",
            panic_message(payload.as_ref())
        )),
    }
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_string()
    } else {
        "<non-text panic payload>".to_string()
    }
}

fn finish(suite: &Suite, tier: Tier, failures: Vec<String>, ran: usize) {
    eprintln!(
        "characterization suite `{}` {tier:?} tier: {ran} case(s) run{}",
        suite.name,
        case_filter()
            .map(|f| format!(" (VEZHA_CASE=`{f}`)"))
            .unwrap_or_default()
    );
    assert!(
        failures.is_empty(),
        "{} of {ran} snapshot cases failed:\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}

/// Executes every case of `tier` (honouring `VEZHA_CASE`), aggregates all
/// failures and fails once at the end.
pub(crate) async fn run_suite(suite: &Suite, tier: Tier) {
    assert_clean_environment();
    let filter = case_filter();
    let cases: Vec<Case> = (suite.cases)()
        .into_iter()
        .filter(|c| c.tier() == tier && selected_by_filter(c.name, filter))
        .collect();
    let mut failures = Vec::new();
    let mut ran = 0;

    match tier {
        Tier::Memory => {
            if cases.is_empty() {
                return finish(suite, tier, failures, ran);
            }
            let roots = WebRoots::create();
            for case in &cases {
                if case.needs_no_app_downloads && app_downloads_exists() {
                    eprintln!(
                        "SKIPPED {}: /app/downloads exists on this machine",
                        case.name
                    );
                    continue;
                }
                let mut builder = TestApp::builder();
                match case.env {
                    Env::Plain => {}
                    Env::Swagger => builder = builder.expose_swagger(true),
                    Env::SpaFiles => builder = builder.web_root(&roots.files),
                    Env::SpaEmpty => builder = builder.web_root(&roots.empty),
                }
                let app = builder.build().await;
                ran += 1;
                if let Err(message) =
                    check(suite, case.name, execute(suite, case, &app, None)).await
                {
                    failures.push(message);
                }
            }
        }
        Tier::Database => {
            if cases.is_empty() {
                return finish(suite, tier, failures, ran);
            }
            let db = TestDb::create().await.expect("create the test database");
            let fixture = (suite.seed)(&db).await;
            let app = TestApp::with_database(db).await;
            for case in &cases {
                ran += 1;
                if let Err(message) =
                    check(suite, case.name, execute(suite, case, &app, Some(&fixture))).await
                {
                    failures.push(message);
                }
            }
        }
    }
    finish(suite, tier, failures, ran);
}

// ---------------------------------------------------------------------------
// The route inventory adapter and the shared guards
// ---------------------------------------------------------------------------

/// `(METHOD, path)` of every registration in the router inventory; the
/// fallback is `("FALLBACK", "")`. THE adapter to the route inventory: the
/// suites call nothing else of `route_inventory_tests`.
pub(crate) fn inventory_routes() -> Vec<(String, String)> {
    const METHODS: [&str; 6] = ["get", "post", "put", "delete", "patch", "any"];
    let mut routes = Vec::new();
    for line in crate::route_inventory_tests::inventory().lines() {
        if let Some(rest) = line.strip_prefix("route ") {
            let (path, handlers) = rest.split_once(" => ").expect("route line shape");
            for part in handlers.split(',') {
                let method = part
                    .split_once(':')
                    .map(|(method, _)| method)
                    .filter(|method| METHODS.contains(method));
                if let Some(method) = method {
                    routes.push((method.to_ascii_uppercase(), path.to_string()));
                }
            }
        } else if line.starts_with("fallback ") {
            routes.push(("FALLBACK".to_string(), String::new()));
        }
    }
    routes
}

/// `"METHOD path"`, or `"FALLBACK"`.
pub(crate) fn route_key(method: &str, path: &str) -> String {
    if method == "FALLBACK" {
        "FALLBACK".to_string()
    } else {
        format!("{method} {path}")
    }
}

fn covered_keys(suite: &Suite) -> Vec<&'static str> {
    (suite.cases)().into_iter().flat_map(|c| c.covers).collect()
}

fn all_snapshot_names(suite: &Suite) -> Vec<String> {
    let mut names: Vec<String> = (suite.cases)().iter().map(|c| c.name.to_string()).collect();
    names.extend(suite.extra_snapshots.iter().map(|s| s.to_string()));
    names
}

/// Every in-scope `(METHOD, path)` is named by some case's `covers` or listed
/// in `uncovered_routes` with a reason; nothing stale in either direction.
pub(crate) fn assert_in_scope_routes_covered_or_listed(suite: &Suite) {
    let covered = covered_keys(suite);
    let listed: Vec<&str> = suite.uncovered_routes.iter().map(|(k, _)| *k).collect();
    let inventory = inventory_routes();

    let mut missing = Vec::new();
    for (method, path) in &inventory {
        let key = route_key(method, path);
        if (suite.in_scope)(path)
            && !covered.contains(&key.as_str())
            && !listed.contains(&key.as_str())
        {
            missing.push(key);
        }
    }
    assert!(
        missing.is_empty(),
        "in-scope routes with no case and no uncovered_routes entry: {missing:?}"
    );

    let known: Vec<String> = inventory.iter().map(|(m, p)| route_key(m, p)).collect();
    for key in covered.iter().chain(listed.iter()) {
        assert!(
            known.iter().any(|k| k == key),
            "`{key}` is named by a case or by uncovered_routes but is not in the route inventory"
        );
    }
    for key in &covered {
        let path = key.split_once(' ').map(|(_, p)| p).unwrap_or("");
        assert!(
            (suite.in_scope)(path),
            "`{key}` is covered by suite `{}` but is outside its scope",
            suite.name
        );
    }
    for key in &listed {
        assert!(
            !covered.contains(key),
            "`{key}` is listed as uncovered but a case covers it"
        );
    }
}

/// Case names are unique and made of `[a-z0-9_]`.
pub(crate) fn assert_case_names_unique_and_snapshot_safe(suite: &Suite) {
    let mut names = all_snapshot_names(suite);
    let total = names.len();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), total, "duplicate case names");
    for name in names {
        assert!(
            name.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
            "{name}"
        );
    }
}

/// Every `.snap` file under the suite's directory belongs to a case.
pub(crate) fn assert_no_orphan_snapshots(suite: &Suite) {
    let expected = all_snapshot_names(suite);
    let orphans: Vec<String> = recorded_names(&snapshots_dir(), suite.name)
        .into_iter()
        .filter(|name| !expected.contains(name))
        .collect();
    assert!(
        orphans.is_empty(),
        "snapshot files with no case (delete them, or restore the case): {orphans:?}"
    );
}

/// Every uncovered / pinned entry carries a real reason.
pub(crate) fn assert_reasons_documented(suite: &Suite) {
    for (what, why) in suite
        .uncovered_behaviours
        .iter()
        .chain(suite.uncovered_routes)
        .chain(suite.pinned)
    {
        assert!(
            !what.is_empty() && why.len() > 20,
            "`{what}` needs a real reason"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_case_filter_is_a_substring_match() {
        assert!(selected_by_filter("login_ok", None));
        assert!(selected_by_filter("login_ok", Some("login")));
        assert!(selected_by_filter("login_ok", Some("gin_o")));
        assert!(!selected_by_filter("login_ok", Some("logout")));
        assert!(!selected_by_filter("login_ok", Some("LOGIN")));
    }

    #[test]
    fn a_fixture_resolves_named_ids_and_labels_them_only_on_request() {
        let id = Uuid::new_v4();
        let mut fixture = Fixture {
            auth: dummy_auth(),
            ids: vec![("cluster".to_string(), id)],
            label_ids: false,
        };
        assert_eq!(
            fixture.resolve("/api/clusters/{cluster}/x/{unknown}"),
            format!("/api/clusters/{id}/x/{{unknown}}")
        );
        assert!(fixture.labels().is_empty());
        fixture.label_ids = true;
        assert_eq!(
            fixture.labels(),
            vec![(id.to_string(), "cluster".to_string())]
        );
    }

    fn dummy_auth() -> AuthFixture {
        use crate::oidc_stub::SeedUser;
        AuthFixture {
            platform_admin: SeedUser::new("a@x.test"),
            owner: SeedUser::new("b@x.test"),
            cluster_admin: SeedUser::new("c@x.test"),
            manager: SeedUser::new("d@x.test"),
            viewer: SeedUser::new("e@x.test"),
            outsider: SeedUser::new("f@x.test"),
            blocked: SeedUser::new("g@x.test"),
            deleted: SeedUser::new("h@x.test"),
            cluster_id: Uuid::new_v4(),
        }
    }
}
