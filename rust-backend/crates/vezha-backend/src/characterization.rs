//! Reusable case runner for the HTTP characterization suites (extracted from
//! suite 1 in VEZHA-45; the suites themselves are VEZHA-44, VEZHA-45 and the
//! ones after them).
//!
//! A *suite* ([`Suite`]) is a description: a name (= the directory under
//! `snapshots/`), an in-scope predicate over the route inventory, a table of
//! cases and of matrices, the routes and behaviours it deliberately does NOT
//! cover, and the pinned (questionable) behaviour table. [`run_suite`]
//! executes the cases of one tier against the real `build_router` (through
//! `TestApp`), renders each response, and compares it with
//! `snapshots/<suite>/<case>.snap`.
//!
//! # Behaviour worth knowing
//!
//! * **Failures are aggregated.** Every selected case runs; a mismatch, a
//!   missing snapshot and even a PANIC inside a case (a failed assertion in a
//!   probe, an unwrap) are collected and reported together, so one run shows
//!   the whole damage instead of the first symptom.
//! * **`VEZHA_CASE=<substring>`** restricts a run to the cases (and matrices)
//!   whose name contains the substring (read once, by [`case_filter`]). The
//!   guards are not affected. A filter that matches nothing in a tier simply
//!   runs nothing there; the count of selected cases is printed.
//! * **Tiers.** [`Tier::Memory`] cases need no database and run in every
//!   `cargo test`; [`Tier::Database`] cases need `VEZHA_TEST_DATABASE_URL`
//!   and are `#[ignore]`d at the test-function level.
//! * **Databases.** A database case is [`Db::Shared`] (one fixture database
//!   per run, for cases that do not change it) or [`Db::Own`] (a fresh clone
//!   of the template, seeded with the fixture, for every case - clones are
//!   cheap). Cases are therefore order-independent. Shared cases of one
//!   environment run one after the other (they toggle the stub identity
//!   provider of a shared app); every other unit runs concurrently
//!   ([`CONCURRENCY`] at a time), which only overlaps database waits.
//! * **Actors.** [`Who`] names whose token a request carries (and whom the
//!   identity-provider stub issues tokens for). The VEZHA-43 `AuthFixture`
//!   users are `User` (= the outsider), `Admin` (platform admin), `Blocked`
//!   and `Deleted`; the cluster-role actors `Owner`, `ClusterAdmin`,
//!   `Manager`, `Viewer` and `Outsider` map onto the other fixture users.
//! * **Fixture ids.** A fixture ([`Fixture`]) names ids; `{name}` in a case
//!   path, body or probe SQL is replaced by the id, the snapshot keeps the
//!   symbolic template, and a fixture with labels makes responses show
//!   `<label>` instead of `<uuid-N>`.
//! * **Probes.** A case may list `(label, SQL)` count queries; they run on a
//!   separate connection before and after the HTTP call and the snapshot
//!   records `before -> after` (multi-step writes run without a transaction,
//!   so what they leave behind is part of the behaviour).
//!   A probe SQL that starts with [`METRICS_PROBE`] (`@metrics `) runs against
//!   the metrics database stand-in (`Env::Metrics`) instead (VEZHA-46).
//! * **Keycloak admin API (VEZHA-46).** The stub serves the admin endpoints the
//!   customer block / unblock / delete routes call and records the calls.
//!   `Case::kc(AdminMode)` sets how it behaves and makes the snapshot list the
//!   calls the backend made; `Matrix::with_kc_calls` adds a call count to every
//!   matrix row.
//! * **Matrices.** A [`Matrix`] runs routes x actors and records one compact
//!   status table (`matrix_<name>.snap`).
//!
//! # Shared guards
//!
//! The guard functions at the bottom (`assert_*`) are called by one `#[test]`
//! per suite: unique and snapshot-safe case names, no orphan `.snap` files,
//! and the in-scope route coverage guard against [`inventory_routes`] - the
//! ONLY adapter between the characterization suites and the route inventory
//! (`route_inventory_tests`), so the route-table refactor (VEZHA-37) repoints
//! one function. A suite with `strict_coverage` also gets its route coverage
//! derived from its cases and matrices (method + path shape) and must show a
//! success AND a denial in its recorded snapshots for every in-scope route.
//! `every_route_has_exactly_one_owner` ties the suites and the deferred
//! groups together.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::OnceLock;

use futures_util::FutureExt;
use futures_util::future::LocalBoxFuture;
use futures_util::stream::{self, StreamExt};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::fake_agent::{self, AgentScript, FakeAgent, Ingress, Received};
use crate::http_harness::{HttpResponse, TestApp, TestRequest, next_client_ip};
use crate::is_truthy_env_flag;
use crate::mail_stub::{MailMode, SmtpStub};
use crate::nats_stub::NatsStub;
use crate::oidc_stub::{
    ADMIN_ACCESS_TOKEN, AdminCall, AdminMode, AuthFixture, TokenMode, TokenSpec, UserinfoMode,
};
use crate::pg_test_harness::TestDb;
use crate::snapshot::{
    BodyView, Normalizer, SnapCase, recorded_names, render_named, snapshots_dir, verify_snapshot,
};
use crate::socket_harness::{self, STEP, SocketServer, WsEvent, WsOutcome};

/// How many independent units (own-database cases, shared-database lanes)
/// run at the same time. The runtime is single-threaded; this overlaps the
/// waits for the database, it does not need more cores.
pub(crate) const CONCURRENCY: usize = 6;

// ---------------------------------------------------------------------------
// Suite description
// ---------------------------------------------------------------------------

/// Builds the database fixture of a suite inside a fresh `TestDb`.
pub(crate) type SeedFn = for<'a> fn(&'a TestDb) -> LocalBoxFuture<'a, Fixture>;

/// Fills the metrics database stand-in (`Env::Metrics`) for a fixture.
pub(crate) type MetricsSeedFn = for<'a> fn(&'a TestDb, &'a Fixture) -> LocalBoxFuture<'a, ()>;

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
    /// Every matrix of the suite.
    pub(crate) matrices: fn() -> Vec<Matrix>,
    /// Builds the database fixture for [`Tier::Database`] work.
    pub(crate) seed: SeedFn,
    /// Fills the metrics stand-in for `Env::Metrics`; `None` when unused.
    pub(crate) seed_metrics: Option<MetricsSeedFn>,
    /// What the metrics stand-in holds, as the tail of the note
    /// `metrics database: a plain-Postgres stand-in for TimescaleDB with ...`
    /// (VEZHA-46: suites seed different samples). Unused without `seed_metrics`.
    pub(crate) metrics_note: &'static str,
    /// The line recorded as `> database: ...` in every database case.
    pub(crate) db_note: &'static str,
    /// Derive route coverage from the cases and matrices (method + path
    /// shape) instead of explicit `covers`, and require a success and a denial
    /// snapshot for every in-scope route.
    pub(crate) strict_coverage: bool,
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
/// ids usable as `{name}` in paths, request bodies and probe SQL.
pub(crate) struct Fixture {
    pub(crate) auth: AuthFixture,
    /// `{name}` -> id.
    pub(crate) ids: Vec<(String, Uuid)>,
    /// `(id, label)`: snapshots show these ids as `<label>` instead of the
    /// numbered `<uuid-N>`. Empty = numbered placeholders only.
    pub(crate) labels: Vec<(Uuid, String)>,
}

impl Fixture {
    /// The VEZHA-43 fixture alone: no named ids, numbered placeholders.
    pub(crate) fn auth_only(auth: AuthFixture) -> Fixture {
        Fixture {
            auth,
            ids: Vec::new(),
            labels: Vec::new(),
        }
    }

    /// The id named `name`; panics on a typo (a fixture is code, not input).
    pub(crate) fn id(&self, name: &str) -> Uuid {
        self.ids
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, id)| *id)
            .unwrap_or_else(|| panic!("the fixture has no id named `{name}`"))
    }

    /// Replaces every `{name}` of a path / body / SQL template with the id.
    pub(crate) fn resolve(&self, template: &str) -> String {
        let mut out = template.to_string();
        for (name, id) in &self.ids {
            out = out.replace(&format!("{{{name}}}"), &id.to_string());
        }
        out
    }

    /// `(uuid, label)` pairs for the normaliser.
    pub(crate) fn name_pairs(&self) -> Vec<(String, String)> {
        self.labels
            .iter()
            .map(|(id, label)| (id.to_string(), label.clone()))
            .collect()
    }
}

/// With no fixture a `{name}` placeholder (`name` = lower-case letters,
/// digits and underscores, so JSON braces are left alone) still has to become
/// a path: the all-zero UUID (no such row exists, so the answer is "unknown
/// id").
fn resolve_without_fixture(template: &str) -> String {
    let mut out = String::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        let after = &rest[start + 1..];
        let end = after.find('}');
        let placeholder = end.is_some_and(|end| {
            end > 0
                && after[..end]
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        });
        match (placeholder, end) {
            (true, Some(end)) => {
                out.push_str(&rest[..start]);
                out.push_str("00000000-0000-0000-0000-000000000000");
                rest = &after[end + 1..];
            }
            _ => {
                out.push_str(&rest[..=start]);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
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

    /// The short name used in matrix rows.
    pub(crate) fn short(self) -> &'static str {
        match self {
            Who::User => "plain user",
            Who::Admin => "platform admin",
            Who::Blocked => "blocked",
            Who::Deleted => "deleted",
            Who::Owner => "owner",
            Who::ClusterAdmin => "Admin",
            Who::Manager => "Manager",
            Who::Viewer => "Viewer",
            Who::Outsider => "outsider",
        }
    }
}

/// A matrix column: no token at all, or the token of a [`Who`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Actor {
    Anonymous,
    As(Who),
}

impl Actor {
    fn label(self) -> &'static str {
        match self {
            Actor::Anonymous => "anonymous",
            Actor::As(who) => who.short(),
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

/// The application environment a case runs in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Env {
    /// Plain app, swagger off, web root `.`, no agent binaries, no metrics
    /// database.
    Plain,
    /// `expose_swagger = true`.
    Swagger,
    /// Web root = temp dir with index.html, a hashed asset and a plain asset.
    SpaFiles,
    /// Web root = empty temp dir.
    SpaEmpty,
    /// A Linux agent binary is installed (the upgrade route checksums it) but
    /// no agent is connected.
    AgentOffline,
    /// As `AgentOffline`, and the agent of the fixture's `server_id` is
    /// connected to the hub (a channel the test holds).
    AgentOnline,
    /// (VEZHA-225) As `AgentOnline`, but `PUBLIC_BASE_URL` is not set: the upgrade is refused.
    AgentOnlineNoPublicBase,
    /// (VEZHA-225) As `AgentOnline`, but `PUBLIC_BASE_URL` is not set and
    /// `INSECURE_DEV_UPGRADE_URL_FROM_HEADERS` is on: the old header-built URL.
    AgentOnlineDevHeaders,
    /// The metrics pool points at a plain-Postgres stand-in for TimescaleDB,
    /// filled by the suite's `seed_metrics`.
    Metrics,
    /// (VEZHA-47) SMTP is configured (`SMTP_HOST` / `SMTP_PORT` /
    /// `SMTP_USER` / `SMTP_PASS` / `SMTP_FROM`) and points at an in-process
    /// SMTP server in this mode (`mail_stub`). The snapshot lists the
    /// messages the backend delivered.
    Mail(MailMode),
    /// (VEZHA-47) `NATS_URL` points at an in-process NATS server (`nats_stub`)
    /// that answers every agent command (`vezha.cmd.*`) the way `AgentReply`
    /// says, while NO agent is connected to the hub: the backend's NATS relay
    /// (the path an agent on the ingress node takes). The snapshot lists the
    /// commands the backend relayed.
    Nats(AgentReply),
    /// (VEZHA-48) The agent of the fixture's `server_id` is connected to the hub
    /// THROUGH THE REAL INGRESS gRPC SERVER (`fake_agent`: hello / welcome, then
    /// commands answered by the script, tunnel bytes and telemetry both ways),
    /// and the hub already holds its first telemetry sample (2 services, 1
    /// container). Database tier only. The snapshot lists what the agent received.
    Agent(AgentScript),
}

/// How a case reaches the router (VEZHA-48).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Transport {
    /// `Router::oneshot` in process (suites 1-4): no socket, no upgrade, no
    /// streaming.
    InProcess,
    /// Plain HTTP/1.1 over a loopback TCP connection to the SAME router served by
    /// `axum::serve` (`socket_harness`).
    Socket,
    /// A WebSocket handshake over the loopback socket. A refused handshake is
    /// recorded as the HTTP answer it is. After a `101` the case reads `frames`
    /// data frames, proves with a ping whether the server keeps the socket open,
    /// closes from the client side and records the server's side of the close;
    /// with `stop = Some(command type)` it also waits until the fake agent has
    /// been told to stop the session.
    ///
    /// With `server_closes` the case expects the server to end the socket by itself
    /// right after the upgrade (no agent, nothing to relay) and records how: it
    /// sends no ping, so the answer does not depend on timing.
    WebSocket {
        frames: usize,
        stop: Option<i32>,
        server_closes: bool,
    },
    /// A Server-Sent Events GET: the case reads up to `events` events (fewer if the
    /// stream ends first) and drops the connection. A non-stream answer (an error
    /// envelope) is recorded as the response body.
    Sse { events: usize },
    /// Only the handshake: the response head of a refused one, or the `101`; the
    /// socket is dropped at once. What a matrix cell over a WebSocket route uses.
    WebSocketHead,
}

/// How the NATS stub answers an agent command (`Env::Nats`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum AgentReply {
    /// `success` with the JSON output `{"stub":true,"commandType":<n>}`.
    Json,
    /// `success: false`, error `watch not found on the agent`.
    Failure,
    /// `success` with the output `this is not json`.
    NotJson,
    /// `success` with an empty output.
    Empty,
    /// `success` with the output `{"ok":false,"error":"watch not found"}`: how the real
    /// agent refuses a directory-integrity command (it sets `success` for every one).
    Refused,
    /// `success` with the output `{"error":"from snapshot not found: baseline"}`: the
    /// other refusal shape of the real agent (diff start), with no `ok` at all.
    ErrorOnly,
    /// (VEZHA-211) Never answers: the backend ends the call with its own 30 s timeout (504
    /// `0x000D0015`), a call whose outcome on the host is unknown.
    Silent,
    /// (VEZHA-211) Answers with bytes that are no command result envelope at all (500
    /// `0x00FF000D`): the command was sent, so its outcome is unknown too.
    BadEnvelope,
    /// (VEZHA-211) `success` with the replies of the real agent that say nothing changed: the
    /// watch delete (command 26) `{"ok":true,"note":"watch did not exist"}`, the snapshot run
    /// (33) `{"ok":true,"started":false,"busy":true}`, the forensic delete (23)
    /// `{"ok":true,"note":"report not found"}`, and plain `{"ok":true}` for every other command.
    NoOp,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Body {
    None,
    Json(&'static str),
    JsonWithoutContentType(&'static str),
}

/// Which database a case runs against.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Db {
    /// No database (memory tier).
    None,
    /// One fixture database shared by every `Shared` case of the run: only
    /// for cases that do not change it.
    Shared,
    /// A fresh fixture database for this case alone.
    Own,
}

/// `(label, SQL returning one count)`. A SQL text that starts with
/// [`METRICS_PROBE`] runs against the metrics database stand-in
/// (`Env::Metrics`) instead of the business database.
pub(crate) type Probe = (&'static str, &'static str);

/// Prefix of a probe SQL that targets the metrics database stand-in.
pub(crate) const METRICS_PROBE: &str = "@metrics ";

#[derive(Clone)]
pub(crate) struct Case {
    pub(crate) name: &'static str,
    pub(crate) method: &'static str,
    pub(crate) path: &'static str,
    pub(crate) creds: Creds,
    pub(crate) who: Who,
    pub(crate) body: Body,
    pub(crate) headers: Vec<(&'static str, &'static str)>,
    pub(crate) idp: Idp,
    /// (VEZHA-46) `Some(mode)`: the Keycloak ADMIN API of the stub behaves
    /// this way and the snapshot lists the admin calls the backend made
    /// (`None`: calls are not recorded in the snapshot).
    pub(crate) kc: Option<AdminMode>,
    pub(crate) env: Env,
    /// (VEZHA-48) How the request reaches the router.
    pub(crate) transport: Transport,
    pub(crate) db: Db,
    pub(crate) probes: Vec<Probe>,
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
        headers: Vec::new(),
        idp: Idp::Default,
        kc: None,
        env: Env::Plain,
        transport: Transport::InProcess,
        db: Db::None,
        probes: Vec::new(),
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
    /// The usual shorthand: a bearer token of `who`.
    pub(crate) fn bearer_of(self, who: Who) -> Self {
        self.creds(Creds::Bearer).who(who)
    }
    pub(crate) fn json(mut self, body: &'static str) -> Self {
        self.body = Body::Json(body);
        self
    }
    pub(crate) fn json_without_content_type(mut self, body: &'static str) -> Self {
        self.body = Body::JsonWithoutContentType(body);
        self
    }
    pub(crate) fn header(mut self, name: &'static str, value: &'static str) -> Self {
        self.headers.push((name, value));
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
    /// (VEZHA-48) Plain HTTP over a real loopback socket.
    pub(crate) fn over_socket(mut self) -> Self {
        self.transport = Transport::Socket;
        self
    }
    /// (VEZHA-48) A WebSocket handshake; read `frames` data frames, then close.
    pub(crate) fn websocket(mut self, frames: usize) -> Self {
        self.transport = Transport::WebSocket {
            frames,
            stop: None,
            server_closes: false,
        };
        self
    }
    /// (VEZHA-48) A WebSocket the server is expected to close right after the
    /// upgrade (an offline agent).
    pub(crate) fn websocket_closed_by_server(mut self) -> Self {
        self.transport = Transport::WebSocket {
            frames: 0,
            stop: None,
            server_closes: true,
        };
        self
    }
    /// (VEZHA-48) As [`Case::websocket`], and wait until the fake agent received
    /// the stop command `stop` (the backend ends a tunnel session with one).
    pub(crate) fn websocket_until_stop(mut self, frames: usize, stop: i32) -> Self {
        self.transport = Transport::WebSocket {
            frames,
            stop: Some(stop),
            server_closes: false,
        };
        self
    }
    /// (VEZHA-48) A Server-Sent Events stream: read up to `events` events.
    pub(crate) fn sse(mut self, events: usize) -> Self {
        self.transport = Transport::Sse { events };
        self
    }
    /// (VEZHA-46) Set the behaviour of the stub's Keycloak admin API and
    /// record the admin calls the backend makes in the snapshot.
    pub(crate) fn kc(mut self, mode: AdminMode) -> Self {
        self.kc = Some(mode);
        self
    }
    pub(crate) fn shared_db(mut self) -> Self {
        self.db = Db::Shared;
        self
    }
    /// A fresh fixture database for this case (it changes the database).
    pub(crate) fn own_db(mut self) -> Self {
        self.db = Db::Own;
        self
    }
    /// Records `label: before -> after` for a count query around the call.
    pub(crate) fn probe(mut self, label: &'static str, sql: &'static str) -> Self {
        self.probes.push((label, sql));
        self
    }
    pub(crate) fn probes(mut self, probes: &[Probe]) -> Self {
        self.probes.extend_from_slice(probes);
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
            Db::Shared | Db::Own => Tier::Database,
        }
    }
}

/// Routes x actors, recorded as one table. See [`matrix`].
#[derive(Clone)]
pub(crate) struct Matrix {
    /// Snapshot name WITHOUT the `matrix_` prefix.
    pub(crate) name: &'static str,
    pub(crate) actors: &'static [Actor],
    pub(crate) db: Db,
    pub(crate) env: Env,
    /// (VEZHA-48) How every cell reaches the router (a row shows the status the
    /// handshake / response head gave).
    pub(crate) transport: Transport,
    /// (VEZHA-46) Show, in every row, how many calls the backend made to the
    /// stub's Keycloak admin API.
    pub(crate) kc_calls: bool,
    pub(crate) routes: Vec<MatrixRoute>,
}

#[derive(Clone)]
pub(crate) struct MatrixRoute {
    pub(crate) method: &'static str,
    pub(crate) path: &'static str,
    pub(crate) body: Option<&'static str>,
    pub(crate) headers: Vec<(&'static str, &'static str)>,
    pub(crate) probes: Vec<Probe>,
}

/// A matrix of `actors` over the routes added with [`Matrix::route`]. `db`
/// says how the cells get their application: a fresh in-memory app per cell
/// (`None`), one shared fixture database per matrix (`Shared`: the routes only
/// read) or a fresh fixture database per cell (`Own`: the routes write).
pub(crate) fn matrix(name: &'static str, actors: &'static [Actor], db: Db) -> Matrix {
    Matrix {
        name,
        actors,
        db,
        env: Env::Plain,
        transport: Transport::InProcess,
        kc_calls: false,
        routes: Vec::new(),
    }
}

impl Matrix {
    pub(crate) fn env(mut self, env: Env) -> Self {
        self.env = env;
        self
    }
    /// (VEZHA-48) Every cell goes over `transport` (see [`Transport`]).
    pub(crate) fn transport(mut self, transport: Transport) -> Self {
        self.transport = transport;
        self
    }
    /// (VEZHA-46) Add `| kc calls: N` to every row (the number of requests
    /// the cell made to the Keycloak admin API).
    pub(crate) fn with_kc_calls(mut self) -> Self {
        self.kc_calls = true;
        self
    }
    pub(crate) fn route(mut self, method: &'static str, path: &'static str) -> Self {
        self.routes.push(MatrixRoute {
            method,
            path,
            body: None,
            headers: Vec::new(),
            probes: Vec::new(),
        });
        self
    }
    /// A route with a JSON request body.
    pub(crate) fn route_with(
        mut self,
        method: &'static str,
        path: &'static str,
        body: &'static str,
    ) -> Self {
        self = self.route(method, path);
        self.routes.last_mut().expect("just pushed").body = Some(body);
        self
    }
    /// Count probe on the last route (own-database matrices only).
    pub(crate) fn probe(mut self, label: &'static str, sql: &'static str) -> Self {
        assert!(
            self.db == Db::Own,
            "probes only make sense when every cell has its own database"
        );
        self.routes
            .last_mut()
            .expect("add a route first")
            .probes
            .push((label, sql));
        self
    }

    pub(crate) fn tier(&self) -> Tier {
        match self.db {
            Db::None => Tier::Memory,
            Db::Shared | Db::Own => Tier::Database,
        }
    }

    /// The snapshot name.
    pub(crate) fn snapshot_name(&self) -> String {
        format!("matrix_{}", self.name)
    }
}

// ---------------------------------------------------------------------------
// Environment, filter
// ---------------------------------------------------------------------------

/// The process environment must not carry the switches that change responses
/// (see the `http_harness` module comment); otherwise the snapshots would
/// silently describe a developer's shell.
pub(crate) fn assert_clean_environment() {
    let problems = environment_problems(&|name| std::env::var(name).ok());
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// What is wrong with the environment `lookup` describes (one message per
/// offending variable); pure, so it is unit-tested without touching the
/// process environment.
///
/// The two boolean flags are parsed by production with `is_truthy_env_flag`
/// (1/true/yes/on), so `0`/`false` leave the defaults in place and are accepted
/// too; the bearer token and the retention override matter whenever they are
/// non-blank. `VEZHA_TIMESCALE_RETENTION_DAYS` (VEZHA-46) is the one variable the
/// platform admin handlers read at request time (`disk-usage` reports it as
/// `retentionDays`; the snapshots assume the default 7); every other
/// `env::var` in `main.rs` is read at start-up, by code these suites do not
/// run, or by routes of other suites.
fn environment_problems(lookup: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
    let mut problems = Vec::new();
    for var in ["INSECURE_DEV_COOKIES", "ALLOW_SELF_SERVE_REGISTRATION"] {
        let value = lookup(var).unwrap_or_default();
        if is_truthy_env_flag(&value) {
            problems.push(format!(
                "{var} is enabled in the test process environment; the HTTP snapshots describe the \
                 production defaults - unset it (or set it to 0/false) before running these tests"
            ));
        }
    }
    for var in ["PROMETHEUS_BEARER_TOKEN", "VEZHA_TIMESCALE_RETENTION_DAYS"] {
        if !lookup(var).unwrap_or_default().trim().is_empty() {
            problems.push(format!(
                "{var} is set in the test process environment; the HTTP snapshots describe the \
                 production defaults - unset it before running these tests"
            ));
        }
    }
    problems
}

#[test]
fn the_environment_switches_that_change_responses_are_unset() {
    assert_clean_environment();
}

#[test]
fn the_environment_check_names_every_variable_that_changes_a_response() {
    let env = |pairs: &'static [(&'static str, &'static str)]| {
        move |name: &str| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_string())
        }
    };
    assert!(environment_problems(&env(&[])).is_empty());
    // false-ish and blank values leave the defaults in place
    assert!(
        environment_problems(&env(&[
            ("INSECURE_DEV_COOKIES", "0"),
            ("ALLOW_SELF_SERVE_REGISTRATION", "false"),
            ("PROMETHEUS_BEARER_TOKEN", "  "),
            ("VEZHA_TIMESCALE_RETENTION_DAYS", ""),
        ]))
        .is_empty()
    );
    for (name, value) in [
        ("INSECURE_DEV_COOKIES", "1"),
        ("ALLOW_SELF_SERVE_REGISTRATION", "true"),
        ("PROMETHEUS_BEARER_TOKEN", "t"),
        ("VEZHA_TIMESCALE_RETENTION_DAYS", "30"),
    ] {
        let problems = environment_problems(&|key| (key == name).then(|| value.to_string()));
        assert_eq!(problems.len(), 1, "{name}: {problems:?}");
        assert!(problems[0].starts_with(name), "{problems:?}");
    }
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
// Test directories and application building
// ---------------------------------------------------------------------------

/// The content of the fake Linux agent binary of `Env::AgentOffline/Online`.
pub(crate) const FAKE_AGENT_BINARY: &[u8] = b"vezha test agent binary (not executable)\n";

/// `PUBLIC_BASE_URL` of `Env::AgentOffline/Online` (VEZHA-225).
pub(crate) const PUBLIC_BASE_URL: &str = "https://public.vezha.test";

/// File name production looks for when the agent reports `os = linux`.
pub(crate) const LINUX_AGENT_FILE: &str = "vezha-agent-linux-musl-x86_64";

/// Temp directories (our own, under the OS temp, removed on drop).
pub(crate) struct TestDirs {
    files: PathBuf,
    empty: PathBuf,
    agents: PathBuf,
}

impl TestDirs {
    pub(crate) fn create() -> TestDirs {
        let base = std::env::temp_dir().join(format!("vezha-web-{}", Uuid::new_v4().simple()));
        let files = base.join("files");
        let empty = base.join("empty");
        let agents = base.join("agents");
        std::fs::create_dir_all(files.join("assets")).unwrap();
        std::fs::create_dir_all(&empty).unwrap();
        std::fs::create_dir_all(&agents).unwrap();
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
        std::fs::write(agents.join(LINUX_AGENT_FILE), FAKE_AGENT_BINARY).unwrap();
        TestDirs {
            files,
            empty,
            agents,
        }
    }

    /// The agent binary directory of `Env::AgentOffline/Online` (VEZHA-74: a test writes the
    /// `.sig` sidecar, or removes the binary, here).
    pub(crate) fn agents_dir(&self) -> &Path {
        &self.agents
    }

    fn base(&self) -> &Path {
        self.files.parent().unwrap()
    }
}

impl Drop for TestDirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.base());
    }
}

type AgentRx = mpsc::Receiver<Result<crate::proto::v1::ServerToAgent, tonic::Status>>;

/// One application under test: the app, its fixture (database tier), and the
/// held end of the fake agent connection when the env asks for one.
pub(crate) struct Built {
    pub(crate) app: TestApp,
    pub(crate) fixture: Option<Fixture>,
    /// What the hub sends to the fake agent (`Env::AgentOnline`).
    pub(crate) agent_rx: Option<AgentRx>,
    /// (VEZHA-47) The SMTP server of `Env::Mail`.
    pub(crate) mail: Option<SmtpStub>,
    /// (VEZHA-47) The NATS server of `Env::Nats`.
    pub(crate) nats: Option<NatsStub>,
    /// (VEZHA-48) The fake agent of `Env::Agent`, connected through the real
    /// ingress gRPC server below. Declared before it so it is dropped first.
    pub(crate) agent: Option<FakeAgent>,
    pub(crate) ingress: Option<Ingress>,
    /// (VEZHA-48) The router served on a loopback port, started on first use by
    /// a case or matrix cell that goes over a real socket.
    socket: tokio::sync::OnceCell<SocketServer>,
}

impl Built {
    /// The router on a loopback socket (started on first use).
    pub(crate) async fn socket(&self) -> &SocketServer {
        self.socket
            .get_or_init(|| SocketServer::start(self.app.router.clone()))
            .await
    }
}

/// The in-process servers an environment needs, started before the app so
/// that their addresses can go into its configuration.
#[derive(Default)]
struct Stubs {
    mail: Option<SmtpStub>,
    nats: Option<NatsStub>,
}

async fn start_stubs(env: Env) -> Stubs {
    let mut stubs = Stubs::default();
    match env {
        Env::Mail(mode) => {
            let mail = SmtpStub::start().await;
            mail.set_mode(mode);
            stubs.mail = Some(mail);
        }
        Env::Nats(reply) => {
            let nats = NatsStub::start().await;
            nats.respond("vezha.cmd.", move |request| {
                let command_type = request.json()["command_type"].clone();
                let (success, output, error) = match reply {
                    AgentReply::Silent => return None,
                    AgentReply::BadEnvelope => return Some(b"this is not an envelope".to_vec()),
                    AgentReply::NoOp => (
                        true,
                        match command_type.as_i64() {
                            Some(26) => {
                                serde_json::json!({"ok": true, "note": "watch did not exist"})
                            }
                            Some(23) => serde_json::json!({"ok": true, "note": "report not found"}),
                            Some(33) => {
                                serde_json::json!({"ok": true, "started": false, "busy": true})
                            }
                            _ => serde_json::json!({"ok": true}),
                        }
                        .to_string(),
                        "",
                    ),
                    AgentReply::Json => (
                        true,
                        serde_json::json!({"stub": true, "commandType": command_type}).to_string(),
                        "",
                    ),
                    AgentReply::Failure => (false, String::new(), "watch not found on the agent"),
                    AgentReply::NotJson => (true, "this is not json".to_string(), ""),
                    AgentReply::Empty => (true, String::new(), ""),
                    AgentReply::Refused => (
                        true,
                        serde_json::json!({"ok": false, "error": "watch not found"}).to_string(),
                        "",
                    ),
                    AgentReply::ErrorOnly => (
                        true,
                        serde_json::json!({"error": "from snapshot not found: baseline"})
                            .to_string(),
                        "",
                    ),
                };
                Some(
                    serde_json::json!({"success": success, "output": output, "error": error})
                        .to_string()
                        .into_bytes(),
                )
            });
            stubs.nats = Some(nats);
        }
        _ => {}
    }
    stubs
}

fn builder_for(env: Env, dirs: &TestDirs, stubs: &Stubs) -> crate::http_harness::TestAppBuilder {
    let builder = TestApp::builder();
    match env {
        Env::Plain | Env::Metrics | Env::Agent(_) => builder,
        Env::Swagger => builder.expose_swagger(true),
        Env::SpaFiles => builder.web_root(&dirs.files),
        Env::SpaEmpty => builder.web_root(&dirs.empty),
        // The public base URL the agents download their upgrade from (VEZHA-225): a host that no
        // header of any case names, so a snapshot shows that the configuration decided.
        Env::AgentOffline | Env::AgentOnline => builder
            .agent_binary_dir(&dirs.agents)
            .config_value("PUBLIC_BASE_URL", PUBLIC_BASE_URL),
        Env::AgentOnlineNoPublicBase => builder.agent_binary_dir(&dirs.agents),
        Env::AgentOnlineDevHeaders => builder
            .agent_binary_dir(&dirs.agents)
            .config_value("INSECURE_DEV_UPGRADE_URL_FROM_HEADERS", "1"),
        Env::Mail(_) => {
            let mail = stubs.mail.as_ref().expect("the mail stub was started");
            builder
                .config_value("SMTP_HOST", mail.host())
                .config_value("SMTP_PORT", &mail.port().to_string())
                .config_value("SMTP_USER", MAIL_USER)
                .config_value("SMTP_PASS", MAIL_PASS)
                .config_value("SMTP_FROM", MAIL_FROM)
        }
        Env::Nats(_) => {
            let nats = stubs.nats.as_ref().expect("the NATS stub was started");
            builder.config_value("NATS_URL", &nats.url())
        }
    }
}

/// The SMTP identity the `Env::Mail` app is configured with (placeholders;
/// the stub records what the backend logs in with).
pub(crate) const MAIL_USER: &str = "smtp-user-placeholder";
pub(crate) const MAIL_PASS: &str = "smtp-pass-placeholder";
pub(crate) const MAIL_FROM: &str = "Vezha <vezha@alerts.test>";

pub(crate) async fn build_memory_app(env: Env, dirs: &TestDirs) -> Built {
    assert!(
        !matches!(env, Env::Agent(_)),
        "Env::Agent needs the database tier: the agent is admitted against the servers table"
    );
    let stubs = start_stubs(env).await;
    Built {
        app: builder_for(env, dirs, &stubs).build().await,
        fixture: None,
        agent_rx: None,
        mail: stubs.mail,
        nats: stubs.nats,
        agent: None,
        ingress: None,
        socket: Default::default(),
    }
}

/// A fresh `TestDb` seeded by the suite, an app on top of it, and whatever
/// the env adds (agent binary and connection, metrics stand-in).
pub(crate) async fn build_database_app(suite: &Suite, env: Env, dirs: &TestDirs) -> Built {
    build_database_app_in_zone(suite, env, dirs, None).await
}

/// `build_database_app` whose BUSINESS pool connects through a `FaultyPostgres::forwarding`
/// endpoint (VEZHA-218 QA): a test can drop every packet to the database (`blackhole`) under the
/// real router, the real sockets and the fake agent. Everything else (the fixture, the probe
/// connections of the tests) talks to the real database directly. Only `Env::Plain` and
/// `Env::Agent(_)` are supported (the others need stubs this helper does not start).
pub(crate) async fn build_database_app_behind_faults(
    suite: &Suite,
    env: Env,
    dirs: &TestDirs,
) -> (
    Built,
    std::sync::Arc<crate::db_fault_harness::FaultyPostgres>,
) {
    // (`Env::Metrics`, VEZHA-220: the metrics stand-in is reached directly; only the business
    // pool is behind the faults)
    assert!(
        matches!(env, Env::Plain | Env::Metrics | Env::Agent(_)),
        "{env:?} is not supported behind a fault endpoint"
    );
    let db = TestDb::create().await.expect("create the test database");
    let fixture = (suite.seed)(&db).await;
    let endpoint =
        std::sync::Arc::new(crate::db_fault_harness::FaultyPostgres::forwarding(db.url()).await);
    let stubs = start_stubs(env).await;
    let mut builder = builder_for(env, dirs, &stubs).database_through(db, endpoint.url());
    if env == Env::Metrics {
        let seed = suite
            .seed_metrics
            .expect("Env::Metrics needs the suite to provide seed_metrics");
        let metrics_db = TestDb::create_empty()
            .await
            .expect("create the metrics stand-in database");
        seed(&metrics_db, &fixture).await;
        builder = builder.metrics_database(metrics_db);
    }
    let app = builder.build().await;
    let (mut ingress, mut agent) = (None, None);
    if let Env::Agent(script) = env {
        let (i, a) =
            fake_agent::connect_with_telemetry(&app.state, fixture.id("server_id"), script).await;
        (ingress, agent) = (Some(i), Some(a));
    }
    let built = Built {
        app,
        fixture: Some(fixture),
        agent_rx: None,
        mail: stubs.mail,
        nats: stubs.nats,
        agent,
        ingress,
        socket: Default::default(),
    };
    (built, endpoint)
}

/// `build_database_app` on a database whose time zone is `zone` (`ALTER DATABASE .. SET
/// timezone`, so the app's pool and every probe connection get it; the database is this test's
/// own, nothing leaks). `None` leaves the zone of the server, as before. The seed runs BEFORE
/// the zone is set and in the server's zone, so a fixture date made from `CURRENT_DATE` is the
/// server's: the licence-label tests of the web API write the dates they need over HTTP.
pub(crate) async fn build_database_app_in_zone(
    suite: &Suite,
    env: Env,
    dirs: &TestDirs,
    zone: Option<&str>,
) -> Built {
    let db = TestDb::create().await.expect("create the test database");
    let fixture = (suite.seed)(&db).await;
    if let Some(zone) = zone {
        let admin = crate::connect_postgres(db.url(), "characterization-zone")
            .await
            .expect("connect to set the database time zone");
        admin
            .batch_execute(&format!(
                "ALTER DATABASE \"{}\" SET timezone TO '{zone}'",
                db.name()
            ))
            .await
            .expect("set the database time zone");
    }
    let stubs = start_stubs(env).await;
    let mut builder = builder_for(env, dirs, &stubs).database(db);
    if env == Env::Metrics {
        let seed = suite
            .seed_metrics
            .expect("Env::Metrics needs the suite to provide seed_metrics");
        let metrics_db = TestDb::create_empty()
            .await
            .expect("create the metrics stand-in database");
        seed(&metrics_db, &fixture).await;
        builder = builder.metrics_database(metrics_db);
    }
    let app = builder.build().await;
    let mut agent_rx = None;
    if matches!(
        env,
        Env::AgentOnline | Env::AgentOnlineNoPublicBase | Env::AgentOnlineDevHeaders
    ) {
        let (tx, rx) = mpsc::channel(8);
        app.state
            .agent_hub
            .register(fixture.id("server_id"), tx)
            .await;
        agent_rx = Some(rx);
    }
    let (mut ingress, mut agent) = (None, None);
    if let Env::Agent(script) = env {
        let (i, a) =
            fake_agent::connect_with_telemetry(&app.state, fixture.id("server_id"), script).await;
        (ingress, agent) = (Some(i), Some(a));
    }
    Built {
        app,
        fixture: Some(fixture),
        agent_rx,
        mail: stubs.mail,
        nats: stubs.nats,
        agent,
        ingress,
        socket: Default::default(),
    }
}

// ---------------------------------------------------------------------------
// Running a case
// ---------------------------------------------------------------------------

/// The token the identity provider issues for `who` (the fixture's user, or
/// the in-memory defaults without a fixture).
pub(crate) fn token_spec(who: Who, fixture: Option<&Fixture>) -> TokenSpec {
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
            format!(
                "auth: auth_token cookie of a {who}, X-CSRF-Token header equal to the csrf_token cookie"
            )
        }
        Creds::CookieMismatchedCsrf => {
            format!(
                "auth: auth_token cookie of a {who}, X-CSRF-Token header different from the csrf_token cookie"
            )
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

fn describe_kc(case: &Case) -> Option<String> {
    Some(match case.kc? {
        AdminMode::Ok => "keycloak admin API: answers normally (token 200, user calls 204)".to_string(),
        AdminMode::TokenStatus(status) => {
            format!("keycloak admin API: the admin token endpoint answers {status}")
        }
        AdminMode::UsersStatus(status) => format!(
            "keycloak admin API: the admin token endpoint works, user calls answer {status}"
        ),
        AdminMode::Unreachable => {
            "keycloak admin API: unreachable after the caller was authenticated (connections are accepted, then closed without a response)"
                .to_string()
        }
    })
}

/// The admin calls the stub recorded, as snapshot text (ids shown as the
/// fixture's labels).
fn render_admin_calls(calls: &[AdminCall], names: &[(String, String)]) -> String {
    let mut n = Normalizer::with_names(names);
    let mut out = String::from("\nkeycloak admin API calls the backend made:\n");
    if calls.is_empty() {
        out.push_str("  (none)\n");
    }
    for (index, call) in calls.iter().enumerate() {
        out.push_str(&format!(
            "  {}. {} {}\n",
            index + 1,
            call.method,
            n.text(&call.path)
        ));
        match call.authorization.as_deref() {
            None => {}
            Some(value) if value == format!("Bearer {ADMIN_ACCESS_TOKEN}") => {
                out.push_str("       authorization: Bearer <the admin token the stub issued>\n");
            }
            Some(value) => out.push_str(&format!("       authorization: {}\n", n.text(value))),
        }
        if !call.body.is_empty() {
            out.push_str(&format!("       body: {}\n", n.text(&call.body)));
        }
    }
    out
}

/// Notes describing the environment (shared by cases and matrices).
fn env_notes(suite: &Suite, env: Env) -> Vec<String> {
    match env {
        Env::Plain => Vec::new(),
        Env::Swagger => vec!["router: expose_swagger = true".to_string()],
        Env::SpaFiles => {
            vec!["web root: a directory with index.html, main-3BWOMYVS.js and logo.svg".to_string()]
        }
        Env::SpaEmpty => vec!["web root: an empty directory".to_string()],
        Env::AgentOffline => {
            vec!["agent: a Linux agent binary is installed, no agent is connected".to_string()]
        }
        Env::AgentOnline => vec![
            "agent: a Linux agent binary is installed and the agent of server web-01 is connected"
                .to_string(),
        ],
        Env::AgentOnlineNoPublicBase => vec![
            "agent: a Linux agent binary is installed and the agent of server web-01 is connected; PUBLIC_BASE_URL is not set"
                .to_string(),
        ],
        Env::AgentOnlineDevHeaders => vec![
            "agent: a Linux agent binary is installed and the agent of server web-01 is connected; PUBLIC_BASE_URL is not set, INSECURE_DEV_UPGRADE_URL_FROM_HEADERS is on"
                .to_string(),
        ],
        Env::Metrics => vec![format!(
            "metrics database: a plain-Postgres stand-in for TimescaleDB with {}",
            suite.metrics_note
        )],
        Env::Mail(mode) => vec![format!(
            "smtp: SMTP_HOST / SMTP_PORT point at an in-process SMTP server that {}",
            match mode {
                MailMode::Accept => "accepts the message",
                MailMode::RefuseRecipient => "refuses the recipient (550)",
                MailMode::RefuseRecipientQuoting => {
                    "refuses the recipient (550, three lines that quote the address)"
                }
                MailMode::RefuseMessage => "refuses the message after DATA (554)",
                MailMode::RefuseLogin => "refuses the login (535)",
                MailMode::TryLater => "answers the recipient with a temporary failure (451)",
                MailMode::Drop => "closes the connection without a greeting",
                MailMode::Hang => "accepts the connection and never answers",
            }
        )],
        Env::Nats(reply) => vec![format!(
            "agent relay: NATS_URL points at an in-process NATS server that answers every agent command (vezha.cmd.*) with {}; no agent is connected to the hub",
            match reply {
                AgentReply::Json => "success and a JSON output",
                AgentReply::Failure => "success=false and an error text",
                AgentReply::NotJson => "success and an output that is not JSON",
                AgentReply::Empty => "success and an empty output",
                AgentReply::Refused => "success and the output {\"ok\":false,\"error\":...}",
                AgentReply::ErrorOnly => "success and the output {\"error\":...}",
                AgentReply::Silent => "no answer at all",
                AgentReply::BadEnvelope => "bytes that are not a command result",
                AgentReply::NoOp => "success and the no-op outputs of the real agent",
            }
        )],
        Env::Agent(script) => vec![format!(
            "agent: the agent of server web-01 is connected to the hub through the real ingress gRPC server and {}; the hub holds its telemetry sample (2 services, 1 container)",
            match script {
                AgentScript::Obliging =>
                    "answers every command with success and `agent output for command <type>`",
                AgentScript::Failing =>
                    "answers every command with success=false and `agent refused command <type>`",
                AgentScript::Json =>
                    "answers every command with success and the JSON output `{\"stub\":true,\"commandType\":<type>}`",
                AgentScript::Silent => "never answers a command",
                AgentScript::Secret =>
                    "answers every command with success and a log line that carries a secret",
            }
        )],
    }
}

/// What the stubs of `built` have recorded so far: the mail messages, the SMTP
/// connections and the relayed agent commands; a case renders the part made
/// during its own call.
fn stub_marks(built: &Built) -> StubMarks {
    StubMarks {
        messages: built.mail.as_ref().map_or(0, |m| m.messages().len()),
        connections: built.mail.as_ref().map_or(0, |m| m.connections().len()),
        commands: built
            .nats
            .as_ref()
            .map_or(0, |n| n.published_on("vezha.cmd.").len()),
    }
}

/// Positions in the stubs' logs, taken before a call.
#[derive(Clone, Copy, Default)]
struct StubMarks {
    messages: usize,
    connections: usize,
    commands: usize,
}

/// Replaces every run of exactly six digits (a verification code, random per
/// run) with a placeholder.
fn mask_six_digit_codes(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            out.push_str(if i - start == 6 {
                "<6-digit code>"
            } else {
                &text[start..i]
            });
        } else {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// The stub effects of one call as snapshot text: the mail delivered and the
/// agent commands relayed over NATS since `since`.
fn render_stub_effects(built: &Built, since: StubMarks, names: &[(String, String)]) -> String {
    let mut n = Normalizer::with_names(names);
    let mut out = String::new();
    if let Some(mail) = &built.mail {
        let messages = mail.messages();
        out.push_str("\nsmtp messages the backend delivered:\n");
        if messages.len() <= since.messages {
            out.push_str("  (none)\n");
        }
        for (index, message) in messages.iter().skip(since.messages).enumerate() {
            out.push_str(&format!(
                "  {}. from <{}> to {:?}\n       From: {}\n       To: {}\n       Subject: {}\n       body: {:?}\n",
                index + 1,
                message.mail_from,
                message.rcpt_to,
                message.header("from").unwrap_or_default(),
                message.header("to").unwrap_or_default(),
                message.header("subject").unwrap_or_default(),
                mask_six_digit_codes(&message.body()),
            ));
        }
        let logins: Vec<String> = mail
            .connections()
            .iter()
            .skip(since.connections)
            .map(|c| match &c.login {
                Some((user, pass)) => format!(
                    "logged in as {}/{}",
                    if user == MAIL_USER {
                        "<configured user>"
                    } else {
                        "<other user>"
                    },
                    if pass == MAIL_PASS {
                        "<configured password>"
                    } else {
                        "<other password>"
                    },
                ),
                None => "no login".to_string(),
            })
            .collect();
        if !logins.is_empty() {
            out.push_str(&format!("  smtp connections: {}\n", logins.join("; ")));
        }
    }
    if let Some(nats) = &built.nats {
        let commands = nats.published_on("vezha.cmd.");
        out.push_str("\nagent commands the backend relayed over NATS:\n");
        if commands.len() <= since.commands {
            out.push_str("  (none)\n");
        }
        for (index, command) in commands.iter().skip(since.commands).enumerate() {
            out.push_str(&format!(
                "  {}. subject {} {}\n",
                index + 1,
                n.text(&command.subject),
                n.text(&command.text()),
            ));
        }
    }
    out
}

fn snap_notes(suite: &Suite, case: &Case) -> Vec<String> {
    let mut notes = Vec::new();
    notes.extend(describe_creds(case));
    notes.extend(describe_idp(case));
    notes.extend(describe_kc(case));
    for (name, value) in &case.headers {
        notes.push(format!("header: {name}: {value}"));
    }
    if matches!(case.body, Body::JsonWithoutContentType(_)) {
        notes.push("no Content-Type header".to_string());
    }
    notes.extend(env_notes(suite, case.env));
    if case.db != Db::None {
        notes.push(suite.db_note.to_string());
    }
    notes.extend(transport_note(case.transport));
    notes
}

/// The note that says a request went over a real socket (VEZHA-48).
fn transport_note(transport: Transport) -> Option<String> {
    Some(match transport {
        Transport::InProcess => return None,
        Transport::Socket => {
            "transport: plain HTTP over a loopback socket (the router served by axum::serve)".to_string()
        }
        Transport::WebSocket { .. } | Transport::WebSocketHead => {
            "transport: WebSocket handshake over a loopback socket (the router served by axum::serve)"
                .to_string()
        }
        Transport::Sse { .. } => {
            "transport: Server-Sent Events over a loopback socket (the router served by axum::serve)"
                .to_string()
        }
    })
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
    // (VEZHA-46) the Keycloak admin API: normal unless the case says otherwise,
    // and no calls remembered from an earlier case of a shared app.
    app.stub.clear_admin_calls();
    app.stub.set_admin_mode(case.kc.unwrap_or(AdminMode::Ok));
}

fn resolve(fixture: Option<&Fixture>, template: &str) -> String {
    match fixture {
        Some(f) => f.resolve(template),
        None => resolve_without_fixture(template),
    }
}

fn build_request(case: &Case, app: &TestApp, fixture: Option<&Fixture>) -> TestRequest {
    let mut request =
        TestRequest::new(case.method, &resolve(fixture, case.path)).client_ip(&next_client_ip());
    for (name, value) in &case.headers {
        request = request.header(name, value);
    }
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

/// Runs the probe queries and returns their counts.
async fn probe_counts(app: &TestApp, fixture: Option<&Fixture>, probes: &[Probe]) -> Vec<i64> {
    if probes.is_empty() {
        return Vec::new();
    }
    let business = app.db.as_ref().expect("probes need a database");
    let business_client = crate::connect_postgres(business.url(), "characterization-probe")
        .await
        .expect("connect the probe");
    // (VEZHA-46) connected on first use: only `@metrics` probes need it
    let mut metrics_client = None;
    let mut counts = Vec::new();
    for (label, sql) in probes {
        let sql = resolve(fixture, sql);
        let client = match sql.strip_prefix(METRICS_PROBE) {
            Some(_) => {
                if metrics_client.is_none() {
                    let metrics = app
                        .metrics_db
                        .as_ref()
                        .expect("an `@metrics` probe needs Env::Metrics");
                    metrics_client = Some(
                        crate::connect_postgres(metrics.url(), "characterization-metrics-probe")
                            .await
                            .expect("connect the metrics probe"),
                    );
                }
                metrics_client.as_ref().expect("just connected")
            }
            None => &business_client,
        };
        let sql = sql.strip_prefix(METRICS_PROBE).unwrap_or(&sql).to_string();
        let row = client
            .query_one(sql.as_str(), &[])
            .await
            .unwrap_or_else(|e| panic!("probe `{label}` failed: {e}\n{sql}"));
        counts.push(row.get::<_, i64>(0));
    }
    counts
}

/// What a request that went over a real socket adds to the response: the text
/// of what the client saw after the head (SSE events, WebSocket frames).
struct Delivered {
    response: HttpResponse,
    extra: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A WebSocket frame as snapshot text.
fn describe_ws_event(n: &mut Normalizer, event: &WsEvent) -> String {
    match event {
        WsEvent::Text(text) => match serde_json::from_str::<serde_json::Value>(text) {
            Ok(value) => format!("text frame, JSON: {}", n.json(&value)),
            Err(_) => format!("text frame: {}", n.text(text)),
        },
        WsEvent::Binary(bytes) => match std::str::from_utf8(bytes) {
            Ok(text) if !text.is_empty() => {
                format!("binary frame, {} bytes: {:?}", bytes.len(), n.text(text))
            }
            _ => format!("binary frame, {} bytes: {}", bytes.len(), hex(bytes)),
        },
        WsEvent::Ping(b) => format!("ping, {} bytes", b.len()),
        WsEvent::Pong(b) => format!("pong, {} bytes", b.len()),
        WsEvent::Close(Some((code, reason))) => {
            format!("close frame, code {code}, reason {reason:?}")
        }
        WsEvent::Close(None) => "close frame without a code".to_string(),
        // an EOF and a reset are the same fact (the other side dropped the TCP
        // connection without a closing handshake); their wording differs per OS
        WsEvent::Ended | WsEvent::Error(_) => {
            "the connection was dropped without a close frame (EOF or reset)".to_string()
        }
    }
}

/// Sends `request` to the router the way `transport` says. Over a socket the
/// router is the one `axum::serve` serves on a loopback port (`Built::socket`).
async fn deliver(
    built: &Built,
    request: TestRequest,
    transport: Transport,
    agent_mark: usize,
    names: &[(String, String)],
) -> Delivered {
    if transport == Transport::InProcess {
        return Delivered {
            response: built.app.fetch(request).await,
            extra: String::new(),
        };
    }
    let addr = built.socket().await.addr();
    let (method, path, headers, body) = request.into_wire(&built.app.client_ip);
    let mut n = Normalizer::with_names(names);
    match transport {
        Transport::InProcess => unreachable!("handled above"),
        Transport::Socket => Delivered {
            response: socket_harness::http_request(addr, &method, &path, &headers, &body).await,
            extra: String::new(),
        },
        Transport::Sse { events } => {
            let mut sse = socket_harness::sse_open(addr, &path, &headers).await;
            let is_stream = sse
                .head
                .header("content-type")
                .is_some_and(|ct| ct.starts_with("text/event-stream"));
            if !is_stream {
                return Delivered {
                    response: sse.read_body().await,
                    extra: String::new(),
                };
            }
            let mut extra = format!("\nserver-sent events the client read (at most {events}):\n");
            let mut read = 0;
            for index in 1..=events {
                match sse.next_event(STEP).await {
                    Some(event) => {
                        read += 1;
                        extra.push_str(&format!("  {index}.\n"));
                        for line in event {
                            let shown = match line.strip_prefix("data: ") {
                                Some(json) => match serde_json::from_str::<serde_json::Value>(json)
                                {
                                    Ok(value) => format!("data (JSON): {}", n.json(&value)),
                                    Err(_) => format!("data: {}", n.text(json)),
                                },
                                None => n.text(&line),
                            };
                            extra.push_str(&format!("       {shown}\n"));
                        }
                    }
                    None => {
                        if sse.ended() {
                            extra.push_str(&format!("  {index}. (the server ended the stream)\n"));
                        } else {
                            extra.push_str(&format!(
                                "  {index}. (nothing within {} s)\n",
                                STEP.as_secs()
                            ));
                        }
                        break;
                    }
                }
            }
            if read == 0 && events == 0 {
                extra.push_str("  (none requested)\n");
            }
            Delivered {
                response: sse.head,
                extra,
            }
        }
        Transport::WebSocketHead => match socket_harness::ws_connect(addr, &path, &headers).await {
            WsOutcome::Refused(response) => Delivered {
                response,
                extra: String::new(),
            },
            WsOutcome::Open(_ws, head) => Delivered {
                response: head,
                extra: String::new(),
            },
        },
        Transport::WebSocket {
            frames,
            stop,
            server_closes,
        } => {
            match socket_harness::ws_connect(addr, &path, &headers).await {
                WsOutcome::Refused(response) => Delivered {
                    response,
                    extra: String::new(),
                },
                WsOutcome::Open(mut ws, head) => {
                    let mut extra = String::from(
                        "\nwebsocket, as the client saw it:\n  handshake: 101, Upgrade: websocket, Sec-WebSocket-Accept verified by the client\n",
                    );
                    let mut over = false;
                    if server_closes {
                        // no ping: it would race the server's own close
                        loop {
                            match ws.next_event(STEP).await {
                                Some(WsEvent::Ping(_) | WsEvent::Pong(_)) => continue,
                                Some(other) => {
                                    extra.push_str(&format!(
                                        "  the server ended the socket by itself: {}\n",
                                        describe_ws_event(&mut n, &other)
                                    ));
                                }
                                None => extra.push_str(
                                    "  the server did not end the socket within the limit\n",
                                ),
                            }
                            break;
                        }
                        over = true;
                    }
                    for index in 1..=frames {
                        match ws.next_event(STEP).await {
                            Some(event @ (WsEvent::Text(_) | WsEvent::Binary(_))) => {
                                extra.push_str(&format!(
                                    "  frame {index}: {}\n",
                                    describe_ws_event(&mut n, &event)
                                ));
                            }
                            Some(WsEvent::Ping(_) | WsEvent::Pong(_)) => {}
                            Some(other) => {
                                extra.push_str(&format!(
                                    "  frame {index}: {}\n",
                                    describe_ws_event(&mut n, &other)
                                ));
                                over = true;
                                break;
                            }
                            None => {
                                extra.push_str(&format!(
                                    "  frame {index}: nothing within {} s\n",
                                    STEP.as_secs()
                                ));
                                break;
                            }
                        }
                    }
                    if !over {
                        // A ping proves, without a sleep, whether the server still
                        // serves the socket: it answers with a pong, or the socket
                        // is already over (the server closed it on its own).
                        ws.send_ping(b"probe").await;
                        loop {
                            match ws.next_event(STEP).await {
                                Some(WsEvent::Pong(_)) => {
                                    extra.push_str("  after the upgrade: the server kept the socket open (it answered a ping)\n");
                                    break;
                                }
                                Some(WsEvent::Ping(_) | WsEvent::Text(_) | WsEvent::Binary(_)) => {
                                    continue;
                                }
                                Some(other) => {
                                    extra.push_str(&format!(
                                        "  after the upgrade the server closed the socket itself: {}\n",
                                        describe_ws_event(&mut n, &other)
                                    ));
                                    over = true;
                                    break;
                                }
                                None => {
                                    extra.push_str("  the server neither answered a ping nor closed the socket within the limit\n");
                                    over = true;
                                    break;
                                }
                            }
                        }
                    }
                    if !over {
                        ws.send_close(1000, "case done").await;
                        let end = ws.expect_end("the server's side of the close", STEP).await;
                        extra.push_str(&format!(
                            "  the client sent close 1000 \"case done\"; the server then: {}\n",
                            describe_ws_event(&mut n, &end)
                        ));
                    }
                    if let (Some(stop), Some(agent)) = (stop, built.agent.as_ref()) {
                        agent
                            .wait_for("the stop command at the agent", agent_mark, STEP, |r| {
                                matches!(r, Received::Command { command_type, .. } if *command_type == stop)
                                    .then_some(())
                            })
                            .await;
                    }
                    Delivered {
                        response: head,
                        extra,
                    }
                }
            }
        }
    }
}

/// What the fake agent received since `mark` (commands and tunnel data; config
/// and policy updates arrive on timers and are not part of a call's effect).
fn render_agent_effects(agent: &FakeAgent, mark: usize, names: &[(String, String)]) -> String {
    let mut n = Normalizer::with_names(names);
    let mut out =
        String::from("\nmessages the agent received over its gRPC stream during the call:\n");
    let mut any = false;
    for received in agent.received_since(mark) {
        let line = match received {
            Received::Command {
                command_type,
                params,
                ..
            } => format!(
                "command {command_type} {}",
                n.text(&serde_json::to_string(&params).expect("params serialise"))
            ),
            Received::TerminalData {
                session_id,
                data,
                action,
            } => format!(
                "terminal data session {} action {action}: {}",
                n.text(&session_id),
                hex(&data)
            ),
            Received::VncData {
                session_id,
                data,
                action,
            } => format!(
                "vnc data session {} action {action}: {}",
                n.text(&session_id),
                hex(&data)
            ),
            Received::ConfigUpdate { .. }
            | Received::PolicyUpdate
            | Received::SessionEvicted(_) => continue,
        };
        any = true;
        out.push_str(&format!("  {line}\n"));
    }
    if !any {
        out.push_str("  (none)\n");
    }
    out
}

/// Sends the case through `app` and returns the rendered snapshot text.
async fn execute(suite: &Suite, case: &Case, built: &Built) -> String {
    let app = &built.app;
    let fixture = built.fixture.as_ref();
    configure_idp(app, case, fixture).await;
    let before = probe_counts(app, fixture, &case.probes).await;
    let marks = stub_marks(built);
    let agent_mark = built.agent.as_ref().map_or(0, FakeAgent::mark);
    let request = build_request(case, app, fixture);
    let names = fixture.map(Fixture::name_pairs).unwrap_or_default();
    let Delivered {
        response,
        extra: transport_extra,
    } = deliver(built, request, case.transport, agent_mark, &names).await;
    let after = probe_counts(app, fixture, &case.probes).await;
    let body = match case.body {
        Body::Json(b) | Body::JsonWithoutContentType(b) => Some(b),
        Body::None => None,
    };
    let snap = SnapCase {
        method: case.method,
        path: case.path,
        notes: snap_notes(suite, case)
            .iter()
            .map(|note| match fixture {
                Some(f) => f.resolve(note),
                None => note.clone(),
            })
            .collect(),
        request_body: body,
    };
    let mut rendered = render_named(&snap, &response, case.view, &names);
    rendered.push_str(&transport_extra);
    if !case.probes.is_empty() {
        rendered.push_str("\ndatabase rows, before -> after the call:\n");
        for ((label, _), (b, a)) in case.probes.iter().zip(before.iter().zip(after.iter())) {
            rendered.push_str(&format!("  {label}: {b} -> {a}\n"));
        }
    }
    if case.kc.is_some() {
        rendered.push_str(&render_admin_calls(&app.stub.admin_calls(), &names));
    }
    rendered.push_str(&render_stub_effects(built, marks, &names));
    if let Some(agent) = &built.agent {
        rendered.push_str(&render_agent_effects(agent, agent_mark, &names));
    }
    rendered
}

// ---------------------------------------------------------------------------
// Running a matrix
// ---------------------------------------------------------------------------

fn cell_case(route: &MatrixRoute, actor: Actor) -> Case {
    let mut cell = case("matrix_cell", route.method, route.path);
    if let Actor::As(who) = actor {
        cell = cell.bearer_of(who);
    }
    if let Some(body) = route.body {
        cell = cell.json(body);
    }
    for (name, value) in &route.headers {
        cell = cell.header(name, value);
    }
    cell
}

/// `status code message` of one response, normalised.
fn outcome_text(n: &mut Normalizer, response: &HttpResponse) -> String {
    let status = response.status.as_u16();
    let json = response.json();
    match (json.get("code"), json.get("error")) {
        (Some(code), Some(error)) => format!(
            "{status} {} {}",
            code.as_str().unwrap_or(""),
            n.text(error.as_str().unwrap_or(""))
        ),
        _ => {
            let text = response.text();
            let first = text.lines().next().unwrap_or("").trim();
            if first.is_empty() || response.status.is_success() {
                status.to_string()
            } else {
                format!("{status} text: {}", n.text(first))
            }
        }
    }
}

async fn run_cell(
    route: &MatrixRoute,
    actor: Actor,
    built: &Built,
    transport: Transport,
) -> (HttpResponse, Vec<(String, i64, i64)>, (usize, usize)) {
    let fixture = built.fixture.as_ref();
    let cell = cell_case(route, actor);
    let before = probe_counts(&built.app, fixture, &route.probes).await;
    let marks = stub_marks(built);
    configure_idp(&built.app, &cell, fixture).await;
    let names = fixture.map(Fixture::name_pairs).unwrap_or_default();
    // (VEZHA-48) a matrix cell over a socket records the head only: the status
    // of the response, or the 101 of the handshake
    let head_only = match transport {
        Transport::WebSocket { .. } | Transport::WebSocketHead => Transport::WebSocketHead,
        Transport::Sse { .. } => Transport::Sse { events: 0 },
        other => other,
    };
    let response = deliver(
        built,
        build_request(&cell, &built.app, fixture),
        head_only,
        0,
        &names,
    )
    .await
    .response;
    let after = probe_counts(&built.app, fixture, &route.probes).await;
    let after_marks = stub_marks(built);
    let deltas = route
        .probes
        .iter()
        .zip(before.into_iter().zip(after))
        .map(|((label, _), (b, a))| (label.to_string(), b, a))
        .collect();
    (
        response,
        deltas,
        (
            after_marks.messages - marks.messages,
            after_marks.commands - marks.commands,
        ),
    )
}

/// One matrix row for `actor` against the app of `built`.
async fn matrix_row(
    route: &MatrixRoute,
    actor: Actor,
    built: &Built,
    kc_calls: bool,
    transport: Transport,
) -> String {
    let (response, deltas, (mails, commands)) = run_cell(route, actor, built, transport).await;
    // Every cell is normalised on its own, with ITS fixture's labels (an own
    // database has fresh ids per cell), so cells read alike.
    let names = built
        .fixture
        .as_ref()
        .map(Fixture::name_pairs)
        .unwrap_or_default();
    let text = outcome_text(&mut Normalizer::with_names(&names), &response);
    let mut line = row(actor, &text, &route.probes, &deltas);
    if kc_calls {
        line.pop();
        line.push_str(&format!(
            " | kc calls: {}\n",
            built.app.stub.admin_calls().len()
        ));
    }
    // (VEZHA-47) what the cell sent to the mail / agent stubs of its env
    if built.mail.is_some() {
        line.pop();
        line.push_str(&format!(" | mails delivered: {mails}\n"));
    }
    if built.nats.is_some() {
        line.pop();
        line.push_str(&format!(" | agent commands relayed: {commands}\n"));
    }
    line
}

/// Drops an application and its database off the async threads: removing a
/// database waits for the server (a few hundred milliseconds), and doing that
/// on the runtime thread would stop every other case from making progress.
async fn retire(built: Built) {
    let _ = tokio::task::spawn_blocking(move || drop(built)).await;
}

async fn render_matrix(
    suite: &Suite,
    matrix: &Matrix,
    dirs: &TestDirs,
    shared: &SharedApps,
) -> String {
    let mut out = format!("matrix: {}\n", matrix.name);
    match matrix.db {
        Db::None => out.push_str("> every cell runs on a fresh in-memory app (no database)\n"),
        Db::Shared => {
            out.push_str(
                "> every cell reads one shared fixture database; the routes do not change it\n",
            );
        }
        Db::Own => {
            out.push_str("> every cell runs on its own fresh copy of the fixture database\n")
        }
    }
    if matrix.db != Db::None {
        out.push_str(&format!("> {}\n", suite.db_note));
    }
    for note in env_notes(suite, matrix.env) {
        out.push_str(&format!("> {note}\n"));
    }
    if let Some(note) = transport_note(matrix.transport) {
        out.push_str(&format!("> {note}\n"));
    }

    for route in &matrix.routes {
        let mut block = format!("\n{} {}\n", route.method, route.path);
        if let Some(body) = route.body {
            block.push_str(&format!("> body: {body}\n"));
        }
        for (name, value) in &route.headers {
            block.push_str(&format!("> header: {name}: {value}\n"));
        }
        for actor in matrix.actors {
            let line = match matrix.db {
                Db::Shared => {
                    let built = shared.get(suite, matrix.env, dirs).await;
                    matrix_row(route, *actor, &built, matrix.kc_calls, matrix.transport).await
                }
                Db::None | Db::Own => {
                    let built = if matrix.db == Db::None {
                        build_memory_app(matrix.env, dirs).await
                    } else {
                        build_database_app(suite, matrix.env, dirs).await
                    };
                    let line =
                        matrix_row(route, *actor, &built, matrix.kc_calls, matrix.transport).await;
                    retire(built).await;
                    line
                }
            };
            block.push_str(&line);
        }
        out.push_str(&block);
    }
    out
}

fn row(actor: Actor, text: &str, probes: &[Probe], deltas: &[(String, i64, i64)]) -> String {
    let mut line = format!("  {:<15} {text}", actor.label());
    if !probes.is_empty() {
        let changed: Vec<String> = deltas
            .iter()
            .filter(|(_, b, a)| b != a)
            .map(|(label, b, a)| format!("{label} {b}->{a}"))
            .collect();
        if changed.is_empty() {
            line.push_str(" | db: unchanged");
        } else {
            line.push_str(&format!(" | db: {}", changed.join(", ")));
        }
    }
    line.push('\n');
    line
}

// ---------------------------------------------------------------------------
// Running a suite
// ---------------------------------------------------------------------------

/// The apps shared by `Db::Shared` work, one per environment, built on first
/// use.
struct SharedApps {
    cells: RefCell<BTreeMap<String, Rc<tokio::sync::OnceCell<Rc<Built>>>>>,
}

impl SharedApps {
    fn new() -> SharedApps {
        SharedApps {
            cells: Default::default(),
        }
    }

    async fn get(&self, suite: &Suite, env: Env, dirs: &TestDirs) -> Rc<Built> {
        let cell = self
            .cells
            .borrow_mut()
            .entry(format!("{env:?}"))
            .or_default()
            .clone();
        cell.get_or_init(|| async { Rc::new(build_database_app(suite, env, dirs).await) })
            .await
            .clone()
    }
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
    if ran == 0 && case_filter().is_some() {
        // Not a failure (the filter may select cases of the other tier only),
        // but a typo must not look like a green run: say so on stderr.
        eprintln!(
            "WARNING: VEZHA_CASE matched no case in the {tier:?} tier of suite `{}`; \
             if it matches none in the other tier either, nothing was checked",
            suite.name
        );
    }
    assert!(
        failures.is_empty(),
        "{} of {ran} snapshot cases failed:\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}

/// One schedulable piece of work.
enum Work<'a> {
    Case(&'a Case),
    Matrix(&'a Matrix),
}

impl Work<'_> {
    fn shared_env(&self) -> Option<Env> {
        match self {
            Work::Case(c) if c.db == Db::Shared => Some(c.env),
            Work::Matrix(m) if m.db == Db::Shared => Some(m.env),
            _ => None,
        }
    }
}

async fn run_work(
    suite: &Suite,
    work: &Work<'_>,
    dirs: &TestDirs,
    shared: &SharedApps,
) -> Result<(), String> {
    match work {
        Work::Case(case) => {
            if case.needs_no_app_downloads && app_downloads_exists() {
                eprintln!(
                    "SKIPPED {}: /app/downloads exists on this machine",
                    case.name
                );
                return Ok(());
            }
            let fut = async {
                match case.db {
                    Db::None => {
                        let built = build_memory_app(case.env, dirs).await;
                        execute(suite, case, &built).await
                    }
                    Db::Shared => {
                        let built = shared.get(suite, case.env, dirs).await;
                        execute(suite, case, &built).await
                    }
                    Db::Own => {
                        let built = build_database_app(suite, case.env, dirs).await;
                        let rendered = execute(suite, case, &built).await;
                        retire(built).await;
                        rendered
                    }
                }
            };
            check(suite, case.name, fut).await
        }
        Work::Matrix(matrix) => {
            let name = matrix.snapshot_name();
            check(suite, &name, render_matrix(suite, matrix, dirs, shared)).await
        }
    }
}

/// Executes every case and matrix of `tier` (honouring `VEZHA_CASE`),
/// aggregates all failures and fails once at the end.
pub(crate) async fn run_suite(suite: &Suite, tier: Tier) {
    assert_clean_environment();
    let filter = case_filter();
    let cases: Vec<Case> = (suite.cases)()
        .into_iter()
        .filter(|c| c.tier() == tier && selected_by_filter(c.name, filter))
        .collect();
    let matrices: Vec<Matrix> = (suite.matrices)()
        .into_iter()
        .filter(|m| m.tier() == tier && selected_by_filter(&m.snapshot_name(), filter))
        .collect();
    let total = cases.len() + matrices.len();
    if total == 0 {
        return finish(suite, tier, Vec::new(), 0);
    }

    let dirs = TestDirs::create();
    let shared = SharedApps::new();
    let items: Vec<Work<'_>> = cases
        .iter()
        .map(Work::Case)
        .chain(matrices.iter().map(Work::Matrix))
        .collect();

    // Lanes: all shared-database work of one environment runs in order on
    // one app; every other item is a lane of its own.
    let mut lanes: Vec<Vec<&Work<'_>>> = Vec::new();
    let mut shared_lane: BTreeMap<String, usize> = BTreeMap::new();
    for item in &items {
        match item.shared_env() {
            Some(env) => {
                let index = *shared_lane.entry(format!("{env:?}")).or_insert_with(|| {
                    lanes.push(Vec::new());
                    lanes.len() - 1
                });
                lanes[index].push(item);
            }
            None => lanes.push(vec![item]),
        }
    }

    let (dirs_ref, shared_ref) = (&dirs, &shared);
    let results: Vec<Vec<Result<(), String>>> = stream::iter(lanes.iter())
        .map(move |lane| async move {
            let mut results = Vec::new();
            for work in lane {
                results.push(run_work(suite, work, dirs_ref, shared_ref).await);
            }
            results
        })
        .buffer_unordered(CONCURRENCY)
        .collect()
        .await;

    let mut failures: Vec<String> = results
        .into_iter()
        .flatten()
        .filter_map(Result::err)
        .collect();
    // Concurrent completion order is not stable; report in a stable order.
    failures.sort();
    finish(suite, tier, failures, total);
}

// ---------------------------------------------------------------------------
// Helpers for the dedicated (non-snapshot) tests of a suite
// ---------------------------------------------------------------------------

/// One read route against `actors`, every cell on one shared fixture
/// database (the route only reads). (VEZHA-47: moved here from the suites.)
pub(crate) fn read_matrix(
    actors: &'static [Actor],
    name: &'static str,
    path: &'static str,
) -> Matrix {
    matrix(name, actors, Db::Shared).route("GET", path)
}

/// One write route against `actors`, every cell on its own copy of the
/// fixture database; `probes` are the `before -> after` counts of the row.
pub(crate) fn write_matrix(
    actors: &'static [Actor],
    name: &'static str,
    method: &'static str,
    path: &'static str,
    body: Option<&'static str>,
    probes: &[Probe],
) -> Matrix {
    let mut m = matrix(name, actors, Db::Own);
    m = match body {
        Some(body) => m.route_with(method, path, body),
        None => m.route(method, path),
    };
    for (label, sql) in probes {
        m = m.probe(label, sql);
    }
    m
}

/// A request as `who` (`None` = no token) against the app of `built`; `{name}`
/// in the path and body are fixture ids. (VEZHA-47: moved here from the suites.)
pub(crate) async fn call(
    built: &Built,
    who: Option<Who>,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> HttpResponse {
    let fixture = built.fixture.as_ref().expect("a database app");
    let mut request = TestRequest::new(method, &fixture.resolve(path)).client_ip(&next_client_ip());
    if let Some(who) = who {
        request = request.bearer(&built.app.stub.mint(&token_spec(who, Some(fixture))));
    }
    if let Some(body) = body {
        request = request.json_body(&fixture.resolve(body));
    }
    built.app.fetch(request).await
}

/// `SELECT` of one text column, one row, on a probe connection.
pub(crate) async fn scalar(built: &Built, sql: &str) -> String {
    let fixture = built.fixture.as_ref().expect("a database app");
    let client = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "characterization-scalar-probe",
    )
    .await
    .expect("connect the probe");
    client
        .query_one(fixture.resolve(sql).as_str(), &[])
        .await
        .expect("probe query")
        .get::<_, String>(0)
}

/// The `code` of an error envelope, if the body has one.
pub(crate) fn code_of(response: &HttpResponse) -> Option<String> {
    response.json()["code"].as_str().map(str::to_string)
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

/// A path with every `{param}` segment reduced to `{}`: the identity of a
/// route independent of how its parameters are named.
pub(crate) fn path_shape(path: &str) -> String {
    path.split('/')
        .map(|segment| {
            if segment.starts_with('{') && segment.ends_with('}') {
                "{}"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// The inventory key (`"METHOD inventory-path"`) a request `method path`
/// exercises, if it is a registered route.
fn inventory_key_for(inventory: &[(String, String)], method: &str, path: &str) -> Option<String> {
    // (VEZHA-48) a query string is not part of the route
    let path = path.split('?').next().unwrap_or(path);
    let shape = path_shape(path);
    if let Some((m, p)) = inventory
        .iter()
        .find(|(m, p)| m == method && path_shape(p) == shape)
    {
        return Some(route_key(m, p));
    }
    // (VEZHA-48) A request with a concrete value where the route has a
    // parameter (`/services/nginx.service/restart` for `/services/{}/{}`):
    // the route that matches with the fewest parameters. Literal segments must
    // still be equal, so a route cannot be claimed by a path of another shape.
    let requested: Vec<&str> = path.split('/').collect();
    inventory
        .iter()
        .filter(|(m, p)| m == method && p.split('/').count() == requested.len())
        .filter(|(_, p)| {
            p.split('/').zip(&requested).all(|(route, got)| {
                (route.starts_with('{') && route.ends_with('}')) || route == *got
            })
        })
        .min_by_key(|(_, p)| p.split('/').filter(|s| s.starts_with('{')).count())
        .map(|(m, p)| route_key(m, p))
}

/// Every route key a suite covers: explicit `covers`, and, with
/// `strict_coverage`, the routes its cases and matrices call.
fn covered_keys(suite: &Suite) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    let cases = (suite.cases)();
    for case in &cases {
        keys.extend(case.covers.iter().map(|k| k.to_string()));
    }
    if suite.strict_coverage {
        let inventory = inventory_routes();
        for case in &cases {
            keys.extend(inventory_key_for(&inventory, case.method, case.path));
        }
        for matrix in (suite.matrices)() {
            for route in &matrix.routes {
                keys.extend(inventory_key_for(&inventory, route.method, route.path));
            }
        }
    }
    keys.sort();
    keys.dedup();
    keys
}

fn all_snapshot_names(suite: &Suite) -> Vec<String> {
    let mut names: Vec<String> = (suite.cases)().iter().map(|c| c.name.to_string()).collect();
    names.extend((suite.matrices)().iter().map(Matrix::snapshot_name));
    names.extend(suite.extra_snapshots.iter().map(|s| s.to_string()));
    names
}

/// Every in-scope `(METHOD, path)` is named by some case's `covers` (or, with
/// `strict_coverage`, called by a case or matrix) or listed in
/// `uncovered_routes` with a reason; nothing stale in either direction.
pub(crate) fn assert_in_scope_routes_covered_or_listed(suite: &Suite) {
    let covered = covered_keys(suite);
    let listed: Vec<&str> = suite.uncovered_routes.iter().map(|(k, _)| *k).collect();
    let inventory = inventory_routes();

    let mut missing = Vec::new();
    for (method, path) in &inventory {
        let key = route_key(method, path);
        if (suite.in_scope)(path) && !covered.contains(&key) && !listed.contains(&key.as_str()) {
            missing.push(key);
        }
    }
    assert!(
        missing.is_empty(),
        "in-scope routes with no case and no uncovered_routes entry: {missing:?}"
    );

    let known: Vec<String> = inventory.iter().map(|(m, p)| route_key(m, p)).collect();
    for key in covered
        .iter()
        .map(String::as_str)
        .chain(listed.iter().copied())
    {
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
            !covered.iter().any(|k| k == key),
            "`{key}` is listed as uncovered but a case covers it"
        );
    }
}

/// Case and matrix names are unique and made of `[a-z0-9_]`.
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

/// Every `.snap` file under the suite's directory belongs to a case or matrix.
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

/// The other direction: every case, matrix and extra snapshot HAS its file.
/// Runs without a database, so a snapshot of a database case that was deleted
/// (or never committed) is caught by a plain `cargo test`.
pub(crate) fn assert_every_case_has_a_recorded_snapshot(suite: &Suite) {
    let recorded = recorded_names(&snapshots_dir(), suite.name);
    let missing: Vec<String> = all_snapshot_names(suite)
        .into_iter()
        .filter(|name| !recorded.contains(name))
        .collect();
    assert!(
        missing.is_empty(),
        "cases without a recorded snapshot file (record with VEZHA_UPDATE_SNAPSHOTS=1, review, commit): {missing:?}"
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

/// `(route key, status)` pairs recorded in a case's snapshot file: the first
/// `NNN reason` line.
fn case_outcomes(suite: &Suite, case: &Case, inventory: &[(String, String)]) -> Vec<(String, u16)> {
    let Some(key) = inventory_key_for(inventory, case.method, case.path) else {
        return Vec::new();
    };
    let Ok(text) = std::fs::read_to_string(
        snapshots_dir()
            .join(suite.name)
            .join(format!("{}.snap", case.name)),
    ) else {
        return Vec::new();
    };
    text.lines()
        .find_map(|line| {
            let status = line.get(..3)?.parse::<u16>().ok()?;
            (line.len() > 3 && line.as_bytes()[3] == b' ' && (100..600).contains(&status))
                .then_some(status)
        })
        .map(|status| vec![(key, status)])
        .unwrap_or_default()
}

/// `(route key, status)` pairs recorded in a matrix snapshot: a route header
/// line starts a block, indented rows carry `<actor> <status> ...`.
fn matrix_outcomes(
    suite: &Suite,
    matrix: &Matrix,
    inventory: &[(String, String)],
) -> Vec<(String, u16)> {
    let Ok(text) = std::fs::read_to_string(
        snapshots_dir()
            .join(suite.name)
            .join(format!("{}.snap", matrix.snapshot_name())),
    ) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        match (route_header(line), &current) {
            (Some((method, path)), _) => current = inventory_key_for(inventory, method, path),
            (None, Some(key)) if line.starts_with("  ") => {
                let status = line
                    .split_whitespace()
                    .find_map(|token| token.parse::<u16>().ok().filter(|s| (100..600).contains(s)));
                out.extend(status.map(|status| (key.clone(), status)));
            }
            _ => {}
        }
    }
    out
}

/// `("METHOD", "/path")` when `line` is the header line of a matrix route
/// block (`GET /api/...`).
fn route_header(line: &str) -> Option<(&str, &str)> {
    let (method, path) = line.split_once(' ')?;
    (path.starts_with('/') && method.chars().all(|c| c.is_ascii_uppercase()))
        .then_some((method, path))
}

/// With `strict_coverage`: every in-scope route (not listed as uncovered) has
/// a recorded success and a recorded denial (401 or 403), whether from a case
/// or from a matrix cell.
pub(crate) fn assert_every_route_has_a_success_and_a_denial(suite: &Suite) {
    if !suite.strict_coverage {
        return;
    }
    let inventory = inventory_routes();
    let mut outcomes: BTreeMap<String, Vec<u16>> = BTreeMap::new();
    for case in (suite.cases)() {
        for (key, status) in case_outcomes(suite, &case, &inventory) {
            outcomes.entry(key).or_default().push(status);
        }
    }
    for matrix in (suite.matrices)() {
        for (key, status) in matrix_outcomes(suite, &matrix, &inventory) {
            outcomes.entry(key).or_default().push(status);
        }
    }
    let listed: Vec<&str> = suite.uncovered_routes.iter().map(|(k, _)| *k).collect();
    let mut problems = Vec::new();
    for (method, path) in &inventory {
        let key = route_key(method, path);
        if !(suite.in_scope)(path) || listed.contains(&key.as_str()) {
            continue;
        }
        let statuses = outcomes.get(&key).cloned().unwrap_or_default();
        // (VEZHA-48) 101 is the success of a WebSocket route
        if !statuses.iter().any(|s| (200..300).contains(s) || *s == 101) {
            problems.push(format!(
                "{key}: no recorded success (2xx); recorded {statuses:?}"
            ));
        }
        if !statuses.iter().any(|s| *s == 401 || *s == 403) {
            problems.push(format!(
                "{key}: no recorded denial (401/403); recorded {statuses:?}"
            ));
        }
    }
    assert!(
        problems.is_empty(),
        "routes without a recorded success and denial snapshot:\n{}",
        problems.join("\n")
    );
}

/// `(actor label, status)` of one row of a matrix snapshot
/// (`  <label padded to 15> <status> ...`, see [`row`]).
fn matrix_row_outcome(line: &str) -> Option<(&str, u16)> {
    let body = line.strip_prefix("  ")?;
    let label = body.get(..15)?.trim();
    let status = body
        .get(15..)?
        .split_whitespace()
        .next()?
        .parse::<u16>()
        .ok()
        .filter(|s| (100..600).contains(s))?;
    (!label.is_empty()).then_some((label, status))
}

/// With a database tier (VEZHA-46, a hole QA found): every in-scope route (not
/// listed as uncovered) has a recorded denial (401 / 403) that comes from the
/// DATABASE tier and from an authenticated caller - a database case that sends
/// a token, or a non-anonymous cell of a matrix that runs on a database. The
/// anonymous in-memory sweep alone proves nothing about the role checks that
/// run against real users, so it does not satisfy this guard.
pub(crate) fn assert_every_route_has_a_database_tier_denial(suite: &Suite) {
    let inventory = inventory_routes();
    let mut denied: Vec<String> = Vec::new();
    for case in (suite.cases)() {
        if case.tier() == Tier::Database && case.creds != Creds::None {
            for (key, status) in case_outcomes(suite, &case, &inventory) {
                if status == 401 || status == 403 {
                    denied.push(key);
                }
            }
        }
    }
    for matrix in (suite.matrices)() {
        if matrix.tier() != Tier::Database {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(
            snapshots_dir()
                .join(suite.name)
                .join(format!("{}.snap", matrix.snapshot_name())),
        ) else {
            continue;
        };
        let mut current: Option<String> = None;
        for line in text.lines() {
            if let Some((method, path)) = route_header(line) {
                current = inventory_key_for(&inventory, method, path);
            } else if let (Some(key), Some((label, status))) = (&current, matrix_row_outcome(line))
            {
                if label != Actor::Anonymous.label() && (status == 401 || status == 403) {
                    denied.push(key.clone());
                }
            }
        }
    }
    let listed: Vec<&str> = suite.uncovered_routes.iter().map(|(k, _)| *k).collect();
    let mut problems = Vec::new();
    for (method, path) in &inventory {
        let key = route_key(method, path);
        if (suite.in_scope)(path) && !listed.contains(&key.as_str()) && !denied.contains(&key) {
            problems.push(key);
        }
    }
    assert!(
        problems.is_empty(),
        "routes with no recorded database-tier denial of an authenticated caller (a 401/403 from a \
         database case with a token or a non-anonymous matrix cell):\n{}",
        problems.join("\n")
    );
}

// ---------------------------------------------------------------------------
// Ownership of the route inventory across suites
// ---------------------------------------------------------------------------

/// Decides from a route path whether the route belongs to a group.
pub(crate) type PathPredicate = fn(&str) -> bool;

/// Route groups that no suite covers yet, named after the suite that will.
/// A route that matches none of these and no suite's scope fails
/// `every_route_has_exactly_one_owner`, so a new route cannot slip through.
///
/// (VEZHA-48) The dashboard WebSocket and the server sub-resources that talk to
/// the agent or stream (live telemetry, the historical-metrics stream, services,
/// docker, terminal, vnc) moved to the streaming suite; what is left is the
/// prometheus scrape endpoints.
pub(crate) const DEFERRED_GROUPS: &[(&str, PathPredicate)] =
    &[("prometheus scrape endpoints", |p| {
        p.starts_with("/api/prometheus/")
    })];

#[cfg(test)]
mod tests {
    use super::*;

    /// The suites that exist, by name and scope.
    fn suites() -> Vec<&'static Suite> {
        vec![
            &crate::http_characterization_tests::SUITE,
            &crate::http_characterization_clusters_tests::SUITE,
            &crate::http_characterization_admin_tests::SUITE,
            &crate::http_characterization_alerts_tests::SUITE,
            &crate::http_characterization_streaming_tests::SUITE,
        ]
    }

    #[test]
    fn every_route_has_exactly_one_owner() {
        let mut problems = Vec::new();
        for (method, path) in inventory_routes() {
            let mut owners: Vec<String> = suites()
                .into_iter()
                .filter(|s| (s.in_scope)(&path))
                .map(|s| format!("suite {}", s.name))
                .collect();
            owners.extend(
                DEFERRED_GROUPS
                    .iter()
                    .filter(|(_, matches)| matches(&path))
                    .map(|(name, _)| format!("deferred: {name}")),
            );
            if owners.len() != 1 {
                problems.push(format!("{} -> {owners:?}", route_key(&method, &path)));
            }
        }
        assert!(
            problems.is_empty(),
            "every route must belong to exactly one suite or deferred group:\n{}",
            problems.join("\n")
        );
    }

    #[test]
    fn matrix_rows_are_read_by_their_fixed_width_label() {
        assert_eq!(
            matrix_row_outcome("  platform admin  204 | db: blocked users 1->2"),
            Some(("platform admin", 204))
        );
        assert_eq!(
            matrix_row_outcome("  anonymous       401 0x00010023 missing bearer token"),
            Some(("anonymous", 401))
        );
        assert_eq!(
            matrix_row_outcome("  Viewer          403 0x00080038 platform admin role is required"),
            Some(("Viewer", 403))
        );
        // headers, notes and body lines are not rows
        assert_eq!(matrix_row_outcome("POST /api/x"), None);
        assert_eq!(matrix_row_outcome("> body: {\"a\":1}"), None);
        assert_eq!(matrix_row_outcome("  outsider        no status here"), None);
    }

    #[test]
    fn the_case_filter_is_a_substring_match() {
        assert!(selected_by_filter("login_ok", None));
        assert!(selected_by_filter("login_ok", Some("login")));
        assert!(selected_by_filter("login_ok", Some("gin_o")));
        assert!(!selected_by_filter("login_ok", Some("logout")));
        assert!(!selected_by_filter("login_ok", Some("LOGIN")));
    }

    #[test]
    fn a_fixture_resolves_named_ids_and_labels_them() {
        let id = Uuid::new_v4();
        let fixture = Fixture {
            auth: dummy_auth(),
            ids: vec![("cluster_id".to_string(), id)],
            labels: vec![(id, "cluster-a".to_string())],
        };
        assert_eq!(
            fixture.resolve("/api/clusters/{cluster_id}/x/{unknown}"),
            format!("/api/clusters/{id}/x/{{unknown}}")
        );
        assert_eq!(fixture.id("cluster_id"), id);
        assert_eq!(
            fixture.name_pairs(),
            vec![(id.to_string(), "cluster-a".to_string())]
        );
    }

    #[test]
    fn placeholders_without_a_fixture_become_the_nil_uuid() {
        assert_eq!(
            resolve_without_fixture("/api/clusters/{cluster_id}/servers/{server_id}?x={y}"),
            "/api/clusters/00000000-0000-0000-0000-000000000000/servers/00000000-0000-0000-0000-000000000000?x=00000000-0000-0000-0000-000000000000"
        );
        assert_eq!(resolve_without_fixture("/api/clusters"), "/api/clusters");
        assert_eq!(resolve_without_fixture("/a/{open"), "/a/{open");
        // JSON braces are not placeholders
        assert_eq!(
            resolve_without_fixture(r#"{"role":"Manager"}"#),
            r#"{"role":"Manager"}"#
        );
        assert_eq!(
            resolve_without_fixture(r#"{"licenseId":"{license_id}"}"#),
            r#"{"licenseId":"00000000-0000-0000-0000-000000000000"}"#
        );
    }

    #[test]
    fn path_shapes_ignore_parameter_names_but_not_literal_segments() {
        assert_eq!(
            path_shape("/api/clusters/{cluster_id}/servers/{server_id}"),
            path_shape("/api/clusters/{x}/servers/{y}")
        );
        assert_ne!(
            path_shape("/api/clusters/{id}/servers/generate-otp"),
            path_shape("/api/clusters/{id}/servers/{server_id}")
        );
    }

    #[test]
    fn the_only_deferred_group_left_is_prometheus() {
        let deferred: Vec<&str> = DEFERRED_GROUPS.iter().map(|(name, _)| *name).collect();
        assert_eq!(deferred, vec!["prometheus scrape endpoints"]);
        let (_, matches) = DEFERRED_GROUPS[0];
        assert!(matches("/api/prometheus/user/{user_id}"));
        assert!(!matches(
            "/api/clusters/{cluster_id}/servers/{server_id}/terminal"
        ));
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
