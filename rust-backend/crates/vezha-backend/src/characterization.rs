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
//! * **Tiers.** [`Tier::Plain`] cases need no database and run in every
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

use crate::PgPool;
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
    /// No database behind the app (a pool that never connects: `PgPool::unconnected`).
    Plain,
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
    /// (BERSERK stage 2, round 2) As `AgentOffline` (the agent binary is installed, no agent is
    /// connected to the hub) with `NATS_URL` pointing at an in-process NATS server that answers
    /// nothing: the upgrade route hands the command to NATS, and the test reads what was published.
    NatsAgentBinary,
    /// (VEZHA-151 stage 2) As `NatsAgentBinary`, but the NATS server announces a `max_payload` of
    /// 16 bytes: the real client refuses every publish, so the relay (`0x000D000B`) and the
    /// upgrade's own publish fail on every route.
    NatsPayloadCap,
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
    /// (VEZHA-211) Answers with bytes that are no command result envelope at all (502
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
    /// No database: the app is built over a pool that never connects (plain tier).
    Unconnected,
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
        db: Db::Unconnected,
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
            Db::Unconnected => Tier::Plain,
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
/// says how the cells get their application: a fresh app over a pool that never connects per cell
/// (`Unconnected`), one shared fixture database per matrix (`Shared`: the routes only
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
            Db::Unconnected => Tier::Plain,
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
/// non-blank. `VEZHA_TIMESCALE_RETENTION_DAYS` (VEZHA-46) was the one variable the
/// platform admin handlers read at request time; since VEZHA-2 S3 `disk-usage` shows the
/// schema's own 7 days and ignores it, and it stays in this list so a stale shell
/// variable is noticed (and so `backend-tests.sh`, which rejects it, stays in step); every other
/// `env::var` in `main.rs` is read at start-up, by code these suites do not
/// run, or by routes of other suites.
fn environment_problems(lookup: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
    let mut problems = Vec::new();
    for var in [
        "INSECURE_DEV_COOKIES",
        "ALLOW_SELF_SERVE_REGISTRATION",
        "STORAGE_HEALTH_INCLUDE_SYSTEM_JOBS",
    ] {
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
            ("STORAGE_HEALTH_INCLUDE_SYSTEM_JOBS", "0"),
            ("PROMETHEUS_BEARER_TOKEN", "  "),
            ("VEZHA_TIMESCALE_RETENTION_DAYS", ""),
        ]))
        .is_empty()
    );
    for (name, value) in [
        ("INSECURE_DEV_COOKIES", "1"),
        ("ALLOW_SELF_SERVE_REGISTRATION", "true"),
        ("STORAGE_HEALTH_INCLUDE_SYSTEM_JOBS", "1"),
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
    /// Runs `sql` (`{name}` ids of the fixture resolved) on a probe connection of the test's own
    /// database; `label` is the connection's application name, so a stuck probe is found in
    /// `pg_stat_activity`. A statement that fails panics with the statement and the error. The
    /// one owner of what six suites had written out (BERSERK run 1, stage 3, T1).
    pub(crate) async fn exec_sql(&self, label: &str, sql: &str) {
        let fixture = self.fixture.as_ref().expect("a database app");
        let client =
            crate::connect_postgres(self.app.db.as_ref().expect("a database").url(), label)
                .await
                .expect("connect the probe");
        client
            .batch_execute(fixture.resolve(sql).as_str())
            .await
            .unwrap_or_else(|e| panic!("`{sql}`: {e}"));
    }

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
        Env::NatsAgentBinary => {
            stubs.nats = Some(NatsStub::start().await);
        }
        Env::NatsPayloadCap => {
            stubs.nats = Some(NatsStub::start_with_max_payload(16).await);
        }
        _ => {}
    }
    stubs
}

fn builder_for(env: Env, dirs: &TestDirs, stubs: &Stubs) -> crate::http_harness::TestAppBuilder {
    // VEZHA-22 QA (run 8): the characterization suites drive more state-changing requests from one
    // user in a minute than the production default of `STATE_CHANGE_RATE_PER_MIN` (240) allows
    // (`every_byte_value_inside_an_id_and_a_service_name_is_judged_over_http` sends 512 POSTs as the
    // Owner and got 429 for the 241st). The limit is pinned by `abuse_limits_tests` on its own apps;
    // here it is raised, not switched off, so the layer still runs.
    let builder = TestApp::builder().config_value("STATE_CHANGE_RATE_PER_MIN", "1000000");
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
        Env::NatsAgentBinary | Env::NatsPayloadCap => {
            let nats = stubs.nats.as_ref().expect("the NATS stub was started");
            builder
                .agent_binary_dir(&dirs.agents)
                .config_value("PUBLIC_BASE_URL", PUBLIC_BASE_URL)
                .config_value("NATS_URL", &nats.url())
        }
    }
}

/// The SMTP identity the `Env::Mail` app is configured with (placeholders;
/// the stub records what the backend logs in with).
pub(crate) const MAIL_USER: &str = "smtp-user-placeholder";
pub(crate) const MAIL_PASS: &str = "smtp-pass-placeholder";
pub(crate) const MAIL_FROM: &str = "Vezha <vezha@alerts.test>";

pub(crate) async fn build_unconnected_app(env: Env, dirs: &TestDirs) -> Built {
    assert!(
        !matches!(env, Env::Agent(_)),
        "Env::Agent needs the database tier: the agent is admitted against the servers table"
    );
    let stubs = start_stubs(env).await;
    Built {
        app: builder_for(env, dirs, &stubs)
            .business_pool(PgPool::unconnected())
            .build()
            .await,
        fixture: None,
        agent_rx: None,
        mail: stubs.mail,
        nats: stubs.nats,
        agent: None,
        ingress: None,
        socket: Default::default(),
    }
}

/// An app on a database that has the schema and NO seed (VEZHA-33 F1): the home of the tests that
/// need a signed-in user and nothing else, which used to run on the in-memory store (gone, VEZHA-33 F2). A user is
/// provisioned by its first request, as in production.
pub(crate) async fn build_unseeded_database_app(env: Env, dirs: &TestDirs) -> Built {
    assert!(
        !matches!(env, Env::Agent(_)),
        "Env::Agent needs the seeded database tier"
    );
    let db = TestDb::create().await.expect("create the test database");
    let stubs = start_stubs(env).await;
    Built {
        app: builder_for(env, dirs, &stubs).database(db).build().await,
        fixture: None,
        agent_rx: None,
        mail: stubs.mail,
        nats: stubs.nats,
        agent: None,
        ingress: None,
        socket: Default::default(),
    }
}

/// The e-mails of the `app_users` rows of a database app, sorted (a probe connection; works on an
/// unseeded app too).
pub(crate) async fn stored_user_emails(built: &Built) -> Vec<String> {
    let client = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "characterization-users-probe",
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
    // VEZHA-35 PG2c-9 (F-6 of the PG2c-8 QA): the repositories' pools are lazy and the first checkout of each is bounded at 3 s, so a
    // connect that stalls makes the FIRST request of an app a 503 `0x00010028` that no test is about (the streaming snapshot test builds
    // 23 fresh apps): each pool serves one read before the test's first request
    crate::http_harness::warm_adapter_pools(&app.state).await;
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

/// `build_database_app` for `Env::Plain` whose audit port is `wrap(the port of the composition root)` (VEZHA-29 S-RAW-13e: a test counts the
/// calls the router makes to the port). Its own function and not a parameter of [`build_database_app_in_zone`], whose source a pin reads
/// (`the_characterization_builder_warms_the_adapter_pools_before_it_hands_the_app_out`); it warms the pools the same way.
pub(crate) async fn build_database_app_wrapping_audit(
    suite: &Suite,
    dirs: &TestDirs,
    wrap: impl FnOnce(
        std::sync::Arc<dyn vezha_application::AuditLog>,
    ) -> std::sync::Arc<dyn vezha_application::AuditLog>
    + 'static,
) -> Built {
    let db = TestDb::create().await.expect("create the test database");
    let fixture = (suite.seed)(&db).await;
    let stubs = start_stubs(Env::Plain).await;
    let app = builder_for(Env::Plain, dirs, &stubs)
        .database(db)
        .wrap_audit_port(wrap)
        .build()
        .await;
    crate::http_harness::warm_adapter_pools(&app.state).await;
    Built {
        app,
        fixture: Some(fixture),
        agent_rx: None,
        mail: stubs.mail,
        nats: stubs.nats,
        agent: None,
        ingress: None,
        socket: Default::default(),
    }
}

// ---------------------------------------------------------------------------
// Running a case
// ---------------------------------------------------------------------------

/// The token the identity provider issues for `who` (the fixture's user, or
/// the defaults without a fixture).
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
        AdminMode::RoleMappingStatus(status) => format!(
            "keycloak admin API: the admin token endpoint and the role lookup work, role-mapping calls answer {status}"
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
                MailMode::StallAtQuit => "takes the message and never answers the QUIT",
                MailMode::SilentAfterData => "takes the message and never answers the end of the data",
            }
        )],
        Env::NatsPayloadCap => vec![
            "agent relay: the agent binary is installed, NATS_URL points at an in-process NATS server that announces a max_payload of 16 bytes (every publish is refused by the client), no agent is connected to the hub".to_string(),
        ],
        Env::NatsAgentBinary => vec![
            "agent relay: the agent binary is installed, NATS_URL points at an in-process NATS server that answers nothing, no agent is connected to the hub".to_string(),
        ],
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
                AgentScript::Fs(_) =>
                    "answers the MCP file commands from an in-memory tree (VEZHA-25 A5)",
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
    if case.db != Db::Unconnected {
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
        Db::Unconnected => out
            .push_str("> every cell runs on a fresh app over a pool with no database behind it\n"),
        Db::Shared => {
            out.push_str(
                "> every cell reads one shared fixture database; the routes do not change it\n",
            );
        }
        Db::Own => {
            out.push_str("> every cell runs on its own fresh copy of the fixture database\n")
        }
    }
    if matrix.db != Db::Unconnected {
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
                Db::Unconnected | Db::Own => {
                    let built = if matrix.db == Db::Unconnected {
                        build_unconnected_app(matrix.env, dirs).await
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
    // (VEZHA-78 QA) a tier that ran nothing, with no filter to explain it, is a
    // green run that checked nothing (a table that lost its cases, a tier
    // selection that broke): refuse it.
    assert!(
        ran > 0 || case_filter().is_some(),
        "suite `{}` {tier:?} tier ran no case at all and no VEZHA_CASE filter is set: an empty run proves nothing",
        suite.name
    );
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
                    Db::Unconnected => {
                        let built = build_unconnected_app(case.env, dirs).await;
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
    let (all_cases, all_matrices) = ((suite.cases)(), (suite.matrices)());
    // (VEZHA-78 F4) judged on the whole table, not on the filtered selection
    let mut all_cases = all_cases;
    promote_writes_to_own_databases(&mut all_cases);
    let sharing = shared_write_matrix_problems(suite.name, &all_matrices, SHARED_WRITE_MATRICES);
    assert!(
        sharing.is_empty(),
        "suite `{}`: a write shares a database:\n{}",
        suite.name,
        sharing.join("\n")
    );
    let cases: Vec<Case> = all_cases
        .into_iter()
        .filter(|c| c.tier() == tier && selected_by_filter(c.name, filter))
        .collect();
    let matrices: Vec<Matrix> = all_matrices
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

    let lanes = plan_lanes(&items);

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

    finish(suite, tier, collect_failures(results), total);
}

/// Lanes: all shared-database work of one environment runs in order on one
/// app; every other item is a lane of its own. (VEZHA-78: extracted from
/// [`run_suite`] so that it can be tested.)
fn plan_lanes<'w, 'a>(items: &'w [Work<'a>]) -> Vec<Vec<&'w Work<'a>>> {
    let mut lanes: Vec<Vec<&Work<'_>>> = Vec::new();
    let mut shared_lane: BTreeMap<String, usize> = BTreeMap::new();
    for item in items {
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
    lanes
}

/// Every failure of every lane, in a stable order (concurrent completion order
/// is not stable). (VEZHA-78: extracted from [`run_suite`].)
fn collect_failures(results: Vec<Vec<Result<(), String>>>) -> Vec<String> {
    let mut failures: Vec<String> = results
        .into_iter()
        .flatten()
        .filter_map(Result::err)
        .collect();
    failures.sort();
    failures
}

/// (VEZHA-78 F4) A request that can write never shares a database. A shared
/// database is built once per run and every shared case reads it, so a write
/// (even one that is EXPECTED to be refused: a regression that let it through
/// would be the very case that matters) would leak into every case after it
/// and make their snapshots depend on the order. Suite 2 enforced this for its
/// own table; this is the rule for every suite.
///
/// "Can write" is every method except GET. `run_suite` moves such a CASE to its
/// own database ([`promote_writes_to_own_databases`]; a case snapshot does not
/// say which database it ran on, so no snapshot changes), and refuses a MATRIX
/// that has a write route on the shared database unless it is listed in
/// [`SHARED_WRITE_MATRICES`] ([`shared_write_matrix_problems`]; the snapshot of
/// a matrix names its database in the header, so moving one is a re-recording).
fn promote_writes_to_own_databases(cases: &mut [Case]) -> usize {
    let mut promoted = 0;
    for case in cases {
        if case.db == Db::Shared && request_can_write(case.method, case.path) {
            case.db = Db::Own;
            promoted += 1;
        }
    }
    promoted
}

/// (VEZHA-78 QA) Can a request to `path` with `method` write? Every method but
/// GET can. The four GET routes that write are the ones that audit what they
/// do: a container log read (one `ContainerLogsRead` row per allowed read,
/// VEZHA-217) and the three tunnels, WebSockets opened by a GET (the open and
/// close rows of the terminal, VNC and docker exec). The rule "a write never
/// shares a database" is judged by this function, so those four are not
/// mistaken for reads. A query string is not part of the route.
fn request_can_write(method: &str, path: &str) -> bool {
    if method != "GET" {
        return true;
    }
    let path = path.split('?').next().unwrap_or(path);
    let in_container = path.contains("/docker/containers/");
    path.ends_with("/terminal")
        || path.ends_with("/vnc")
        || (in_container && (path.ends_with("/logs") || path.ends_with("/exec")))
}

/// `(suite, matrix, reason)`: matrices that still have a write route on the
/// SHARED database. Found by VEZHA-78 F4 and left as they are because the
/// header of their snapshot says `every cell reads one shared fixture database;
/// the routes do not change it`, and VEZHA-78 changes no snapshot. Each is a
/// real hazard (an allowed call leaves an audit row, a denied one would write
/// if the role check regressed) for the follow-up that moves it to `Db::Own`
/// and re-records the header. `every_shared_write_matrix_is_listed_and_every_listed_one_is_real`
/// keeps the list from growing or going stale.
pub(crate) const SHARED_WRITE_MATRICES: &[(&str, &str, &str)] = &[
    ("alerts", "post_forensic_report", SHARED_HEADER_REASON),
    ("alerts", "delete_forensic_report", SHARED_HEADER_REASON),
    ("alerts", "post_integrity_watch", SHARED_HEADER_REASON),
    ("alerts", "put_integrity_watch", SHARED_HEADER_REASON),
    ("alerts", "delete_integrity_watch", SHARED_HEADER_REASON),
    (
        "alerts",
        "post_integrity_reset_baseline",
        SHARED_HEADER_REASON,
    ),
    ("alerts", "post_integrity_run_now", SHARED_HEADER_REASON),
    ("alerts", "post_integrity_diff", SHARED_HEADER_REASON),
    ("alerts", "delete_integrity_diff", SHARED_HEADER_REASON),
    ("streaming", "post_control_service", SHARED_HEADER_REASON),
    ("streaming", "post_control_container", SHARED_HEADER_REASON),
    ("streaming", "post_prune_images", SHARED_HEADER_REASON),
    (
        "streaming",
        "get_container_logs",
        "a GET that writes: every allowed read (platform admin, owner, Admin: three cells) leaves one ContainerLogsRead audit row (VEZHA-217) on the shared database, while its snapshot header says the routes do not change it; moving it to Db::Own re-records the file (VEZHA-78 QA found it: the F4 rule looked at the method only)",
    ),
    (
        "streaming",
        "get_container_logs_without_an_agent",
        "the same route on a server whose agent is offline: no read is answered, so no row is written today, but the route is the audited one and a regression that let a caller through would write; moving it to Db::Own re-records the file",
    ),
];

const SHARED_HEADER_REASON: &str = "a write matrix on the shared database; its snapshot header says the database is shared and unchanged, so moving it to Db::Own re-records the file (VEZHA-78 changes no snapshot)";

/// What is wrong with the matrices of `suite` against the exemption list
/// `exempt`: a write route on the shared database that is not listed, and a
/// listed matrix that no longer exists or no longer has one (stale).
fn shared_write_matrix_problems(
    suite: &str,
    matrices: &[Matrix],
    exempt: &[(&str, &str, &str)],
) -> Vec<String> {
    let mut problems = Vec::new();
    let writes_on_shared = |m: &Matrix| {
        m.db == Db::Shared
            && m.routes
                .iter()
                .any(|route| request_can_write(route.method, route.path))
    };
    for matrix in matrices.iter().filter(|m| writes_on_shared(m)) {
        let listed = exempt
            .iter()
            .any(|(s, name, _)| *s == suite && *name == matrix.name);
        if !listed {
            let writes: Vec<String> = matrix
                .routes
                .iter()
                .filter(|route| request_can_write(route.method, route.path))
                .map(|route| format!("{} {}", route.method, route.path))
                .collect();
            problems.push(format!(
                "matrix `{}` has {} on the SHARED database: a write matrix needs Db::Own (`write_matrix`)",
                matrix.name,
                writes.join(", ")
            ));
        }
    }
    for (_, name, _) in exempt.iter().filter(|(s, _, _)| *s == suite) {
        if !matrices
            .iter()
            .any(|m| m.name == *name && writes_on_shared(m))
        {
            problems.push(format!(
                "SHARED_WRITE_MATRICES lists `{suite}` / `{name}`, which is not a write matrix on the shared database (any more): delete the entry"
            ));
        }
    }
    problems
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

/// `(status, code, error text)` of an error envelope; `-` for a field the body does not have
/// (BERSERK run 2 stage 3: written once here, it was `answer` in `qa151` and `text_of` in `qa198`).
pub(crate) fn status_code_text(
    response: &HttpResponse,
) -> (axum::http::StatusCode, String, String) {
    let json = response.json();
    (
        response.status,
        json["code"].as_str().unwrap_or("-").to_string(),
        json["error"].as_str().unwrap_or("-").to_string(),
    )
}

/// The number of rows of `audit_log` (a probe connection): what a refusal must leave unchanged.
pub(crate) async fn audit_log_rows(built: &Built) -> usize {
    scalar(built, "SELECT count(*)::text FROM audit_log")
        .await
        .parse()
        .expect("a count")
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

/// The names a `pinned` entry's first element points at (VEZHA-78 F6): the
/// entry is `"name / name (a remark) / prefix_*_suffix / a vs b"`: parenthesised
/// remarks are dropped, `" / "` and `" vs "` separate names, and a piece that
/// names no test (`code reading`, `the dedicated tests named under Proof`,
/// `dedicated test`) is not a name. A piece that is not shaped like a name (it
/// has spaces, capitals, ...) is prose and is kept: [`pinned_name_problems`]
/// skips it, because it points at nothing that could be looked up.
fn pinned_names(what: &str) -> Vec<String> {
    let mut plain = String::new();
    let mut depth = 0usize;
    for c in what.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => plain.push(c),
            _ => {}
        }
    }
    plain
        .split(" / ")
        .flat_map(|piece| piece.split(" vs "))
        .map(|piece| piece.trim().to_string())
        .filter(|piece| {
            !piece.is_empty()
                && !piece.starts_with("code reading")
                && !piece.starts_with("the dedicated tests")
                && !piece.starts_with("dedicated test")
        })
        .collect()
}

/// `*` matches any run of characters (including none); nothing else is special.
fn glob_matches(pattern: &str, name: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    let (first, rest) = parts.split_first().expect("split yields one part at least");
    let Some(mut tail) = name.strip_prefix(first) else {
        return false;
    };
    let Some((last, middle)) = rest.split_last() else {
        return tail.is_empty();
    };
    for part in middle {
        match tail.find(part) {
            Some(at) => tail = &tail[at + part.len()..],
            None => return false,
        }
    }
    tail.ends_with(last)
}

/// A name as a test, case or snapshot is named: `[a-z0-9_*]`, with `::` paths.
fn is_name_shaped(piece: &str) -> bool {
    !piece.is_empty()
        && piece
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '*' | ':'))
}

/// What is wrong with the names of a `pinned` table (VEZHA-78 F6): a plain name
/// that `exists` does not know (a `module::path` is looked up by its last
/// segment), a pattern for which `pattern_exists` finds nothing. A pinned
/// entry that points at a renamed or deleted test or snapshot is a pin nobody
/// can find. Prose pieces (`code reading`, `the XFF rotation case`) are not
/// looked up.
fn pinned_name_problems(
    pinned: Table,
    exists: &dyn Fn(&str) -> bool,
    pattern_exists: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    let mut problems = Vec::new();
    for (what, _) in pinned {
        for name in pinned_names(what).iter().filter(|n| is_name_shaped(n)) {
            let last = name.rsplit("::").next().unwrap_or(name);
            if name.contains('*') {
                if !pattern_exists(name) {
                    problems.push(format!(
                        "pinned pattern `{name}` matches no case, snapshot or test function"
                    ));
                }
            } else if !exists(last) {
                problems.push(format!(
                    "pinned name `{name}` is neither a case, a snapshot nor a test function"
                ));
            }
        }
    }
    problems
}

/// Every `fn <name>` and `mod <name>` that appears in a source file of this
/// crate, and every `name => ...` arm of a test-generating macro, read once.
fn source_fn_names() -> &'static std::collections::HashSet<String> {
    static NAMES: OnceLock<std::collections::HashSet<String>> = OnceLock::new();
    NAMES.get_or_init(|| {
        fn walk(dir: &Path, names: &mut std::collections::HashSet<String>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, names);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let Ok(text) = std::fs::read_to_string(&path) else {
                        continue;
                    };
                    for line in text.lines() {
                        // a test generated by a macro: `name_of_the_test => (args),`
                        let head: String = line
                            .trim_start()
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                            .collect();
                        if !head.is_empty()
                            && line.trim_start()[head.len()..]
                                .trim_start()
                                .starts_with("=>")
                        {
                            names.insert(head);
                        }
                        for keyword in ["fn ", "mod "] {
                            let mut rest = line;
                            while let Some(at) = rest.find(keyword) {
                                let after = &rest[at + keyword.len()..];
                                let name: String = after
                                    .chars()
                                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                                    .collect();
                                if !name.is_empty() {
                                    names.insert(name);
                                }
                                rest = after;
                            }
                        }
                    }
                }
            }
        }
        let mut names = std::collections::HashSet::new();
        walk(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut names,
        );
        names
    })
}

/// (VEZHA-78 F6) Every name in the suite's `pinned` table exists: as a case, a
/// matrix, a snapshot of the suite or a test function (or module) of this crate.
pub(crate) fn assert_pinned_names_exist(suite: &Suite) {
    let mut snapshot_names = all_snapshot_names(suite);
    snapshot_names.extend(recorded_names(&snapshots_dir(), suite.name));
    let exists =
        |name: &str| snapshot_names.iter().any(|n| n == name) || source_fn_names().contains(name);
    let pattern_exists = |pattern: &str| {
        snapshot_names.iter().any(|n| glob_matches(pattern, n))
            || source_fn_names().iter().any(|n| glob_matches(pattern, n))
    };
    let problems = pinned_name_problems(suite.pinned, &exists, &pattern_exists);
    assert!(
        problems.is_empty(),
        "suite `{}` pins names that do not exist:\n{}",
        suite.name,
        problems.join("\n")
    );
}

/// Who produced a recorded status, for the guards that ask for a role denial
/// (VEZHA-78 F5): a 401 of an anonymous or broken credential, or the 403 of a
/// blocked or deleted account, says nothing about the role checks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Caller {
    /// No credentials at all.
    Anonymous,
    /// Credentials the server cannot accept: a malformed, expired or wrong
    /// scheme token, a cookie that is not the access cookie, a CSRF mismatch.
    BrokenCredentials,
    /// A valid token of a blocked or deleted account: refused for its state.
    AccountState,
    /// A valid token of a user who is judged by the role / membership checks.
    Authenticated,
}

impl Caller {
    fn of_case(case: &Case) -> Caller {
        match case.creds {
            Creds::None => Caller::Anonymous,
            Creds::BadBearer
            | Creds::ExpiredBearer
            | Creds::BasicScheme
            | Creds::CookieMismatchedCsrf
            | Creds::UnrelatedCookie
            | Creds::RefreshCookie => Caller::BrokenCredentials,
            Creds::Bearer | Creds::Cookie | Creds::CookieCsrf | Creds::BearerAndCookie => {
                Caller::of_actor(Actor::As(case.who))
            }
        }
    }

    fn of_actor(actor: Actor) -> Caller {
        match actor {
            Actor::Anonymous => Caller::Anonymous,
            Actor::As(Who::Blocked | Who::Deleted) => Caller::AccountState,
            Actor::As(_) => Caller::Authenticated,
        }
    }

    /// The caller a matrix row label stands for (labels are `Who::short`).
    fn of_row_label(label: &str) -> Option<Caller> {
        if label == Actor::Anonymous.label() {
            return Some(Caller::Anonymous);
        }
        ALL_WHO
            .iter()
            .find(|who| who.short() == label)
            .map(|who| Caller::of_actor(Actor::As(*who)))
    }
}

/// Every [`Who`], to read a matrix row label back.
const ALL_WHO: [Who; 9] = [
    Who::User,
    Who::Admin,
    Who::Blocked,
    Who::Deleted,
    Who::Owner,
    Who::ClusterAdmin,
    Who::Manager,
    Who::Viewer,
    Who::Outsider,
];

/// One recorded status of a route: `(route key, status, who got it)`.
type Outcome = (String, u16, Caller);

/// `(route key, status, caller)` recorded in a case's snapshot file: the first
/// `NNN reason` line.
fn case_outcomes(suite: &Suite, case: &Case, inventory: &[(String, String)]) -> Vec<Outcome> {
    let Ok(text) = std::fs::read_to_string(
        snapshots_dir()
            .join(suite.name)
            .join(format!("{}.snap", case.name)),
    ) else {
        return Vec::new();
    };
    case_outcomes_from_text(case, inventory, &text)
}

/// [`case_outcomes`] over the text of the snapshot.
fn case_outcomes_from_text(
    case: &Case,
    inventory: &[(String, String)],
    text: &str,
) -> Vec<Outcome> {
    let Some(key) = inventory_key_for(inventory, case.method, case.path) else {
        return Vec::new();
    };
    text.lines()
        .find_map(|line| {
            let status = line.get(..3)?.parse::<u16>().ok()?;
            (line.len() > 3 && line.as_bytes()[3] == b' ' && (100..600).contains(&status))
                .then_some(status)
        })
        .map(|status| vec![(key, status, Caller::of_case(case))])
        .unwrap_or_default()
}

/// `(route key, status, caller)` recorded in a matrix snapshot: a route header
/// line starts a block, indented rows carry `<actor> <status> ...`.
fn matrix_outcomes(suite: &Suite, matrix: &Matrix, inventory: &[(String, String)]) -> Vec<Outcome> {
    let Ok(text) = std::fs::read_to_string(
        snapshots_dir()
            .join(suite.name)
            .join(format!("{}.snap", matrix.snapshot_name())),
    ) else {
        return Vec::new();
    };
    matrix_outcomes_from_text(inventory, &text)
}

/// [`matrix_outcomes`] over the text of the snapshot. A row whose label is not
/// a known actor is still counted (as `BrokenCredentials`, which no guard
/// accepts as a role denial) so that a renamed label cannot satisfy a guard.
fn matrix_outcomes_from_text(inventory: &[(String, String)], text: &str) -> Vec<Outcome> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        match (route_header(line), &current) {
            (Some((method, path)), _) => current = inventory_key_for(inventory, method, path),
            (None, Some(key)) if line.starts_with("  ") => {
                if let Some((label, status)) = matrix_row_outcome(line) {
                    let caller = Caller::of_row_label(label).unwrap_or(Caller::BrokenCredentials);
                    out.push((key.clone(), status, caller));
                }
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

/// `(suite, route key, reason)`: routes that any signed-in user may call, so
/// there is no role to be denied (found by VEZHA-78 F5: the old guard was
/// satisfied by their anonymous 401 or by a blocked account's 403, which prove
/// nothing about a role). They still need a recorded success and the anonymous
/// 401; the guard fails when one of them gains a recorded role denial (the
/// entry is then stale) so the list can only shrink.
pub(crate) const SIGNED_IN_USER_ROUTES: &[(&str, &str, &str)] = &[
    (
        "clusters_servers",
        "GET /api/clusters",
        "lists the clusters the CALLER can see (own, member, admin): any signed-in user may call it and an outsider gets an empty list, not a refusal",
    ),
    (
        "clusters_servers",
        "POST /api/clusters",
        "any signed-in user may create a cluster of their own: there is no role to hold first, and the handler checks no licence and validates nothing (an empty name and a negative threshold are accepted); the only refusals are the body extractor's and the account state's, not a role",
    ),
    (
        "alerts",
        "GET /api/alert-rules",
        "the alert rules of the CALLER's own clusters: any signed-in user may call it, the answer is filtered by membership, not refused",
    ),
    (
        "alerts",
        "POST /api/notifications/channels",
        "a notification channel belongs to the CALLER: any signed-in user may create their own, the refusals are validation answers (VEZHA-126 / VEZHA-127 pin them)",
    ),
    (
        "alerts",
        "GET /api/notifications/channels",
        "lists the CALLER's own notification channels: any signed-in user may call it",
    ),
    (
        "alerts",
        "POST /api/notifications/telegram/link",
        "starts a Telegram link for the CALLER's own account: any signed-in user may call it",
    ),
];

/// (VEZHA-198) Routes that have NO possible success today, as `(suite, route key, why)`: still
/// required to record a role denial, but not a 2xx. Delete the entry when the route can succeed.
const NO_SUCCESS_ROUTES: &[(&str, &str, &str)] = &[(
    "streaming",
    "POST /api/clusters/{cluster_id}/servers/{server_id}/services/{service_name}/{action}",
    "the agent has no service control (proto commands 1, 10, 11), so a caller who passes the role gate gets the fixed 501 (0x00030030); the 501, the Viewer and outsider denials and the role matrix are recorded",
)];

/// (VEZHA-78 F5) A recorded refusal that proves a ROLE check: 403 or 404 (the
/// API answers an outsider 404 on purpose) to a caller who is signed in and in
/// good standing. A 401 (anonymous, broken credentials) or the 403 of a blocked
/// or deleted account is a different check and does not count.
fn is_role_denial(status: u16, caller: Caller) -> bool {
    caller == Caller::Authenticated && (status == 403 || status == 404)
}

/// With `strict_coverage`: every in-scope route (not listed as uncovered) has
/// a recorded success and a recorded role denial (403 or 404 of a signed-in
/// caller in good standing, see [`is_role_denial`]), whether from a case or
/// from a matrix cell.
pub(crate) fn assert_every_route_has_a_success_and_a_denial(suite: &Suite) {
    if !suite.strict_coverage {
        return;
    }
    let inventory = inventory_routes();
    let mut outcomes: BTreeMap<String, Vec<(u16, Caller)>> = BTreeMap::new();
    for case in (suite.cases)() {
        for (key, status, caller) in case_outcomes(suite, &case, &inventory) {
            outcomes.entry(key).or_default().push((status, caller));
        }
    }
    for matrix in (suite.matrices)() {
        for (key, status, caller) in matrix_outcomes(suite, &matrix, &inventory) {
            outcomes.entry(key).or_default().push((status, caller));
        }
    }
    let listed: Vec<&str> = suite.uncovered_routes.iter().map(|(k, _)| *k).collect();
    let open: Vec<&str> = SIGNED_IN_USER_ROUTES
        .iter()
        .filter(|(name, _, _)| *name == suite.name)
        .map(|(_, key, _)| *key)
        .collect();
    let mut problems =
        success_and_denial_problems(&inventory, &outcomes, &listed, &open, suite.in_scope);
    // VEZHA-198: a route that cannot succeed today is exempt from the success half only
    problems.retain(|problem| {
        !NO_SUCCESS_ROUTES.iter().any(|(name, key, _)| {
            *name == suite.name && problem.starts_with(&format!("{key}: no recorded success"))
        })
    });
    assert!(
        problems.is_empty(),
        "routes without a recorded success and role denial snapshot:\n{}",
        problems.join("\n")
    );
}

/// The decision of [`assert_every_route_has_a_success_and_a_denial`], on data:
/// every in-scope route that is not listed has a recorded success (2xx, or the
/// 101 of a WebSocket) and a recorded ROLE denial ([`is_role_denial`], VEZHA-78
/// F5: until then any 401 or 403 counted, so an anonymous 401 alone satisfied
/// it for a route whose role check was never recorded).
///
/// `open` are the routes of the suite that any signed-in user may call
/// ([`SIGNED_IN_USER_ROUTES`]): they need the success, but have no role to be
/// denied; an entry that is not an in-scope route, or that has a recorded role
/// denial after all, is stale and reported.
fn success_and_denial_problems(
    inventory: &[(String, String)],
    outcomes: &BTreeMap<String, Vec<(u16, Caller)>>,
    listed: &[&str],
    open: &[&str],
    in_scope: fn(&str) -> bool,
) -> Vec<String> {
    let mut problems = Vec::new();
    for key in open {
        let known = inventory
            .iter()
            .any(|(method, path)| in_scope(path) && route_key(method, path) == *key);
        let denied = outcomes
            .get(*key)
            .is_some_and(|recorded| recorded.iter().any(|(s, c)| is_role_denial(*s, *c)));
        if !known || denied || listed.contains(key) {
            problems.push(format!(
                "SIGNED_IN_USER_ROUTES lists `{key}`, which is not an in-scope covered route without a role denial (any more): delete the entry"
            ));
        }
    }
    for (method, path) in inventory {
        let key = route_key(method, path);
        if !in_scope(path) || listed.contains(&key.as_str()) {
            continue;
        }
        let recorded = outcomes.get(&key).cloned().unwrap_or_default();
        // (VEZHA-48) 101 is the success of a WebSocket route
        if !recorded
            .iter()
            .any(|(s, _)| (200..300).contains(s) || *s == 101)
        {
            problems.push(format!(
                "{key}: no recorded success (2xx); recorded {recorded:?}"
            ));
        }
        if !recorded.iter().any(|(s, c)| is_role_denial(*s, *c)) && !open.contains(&key.as_str()) {
            problems.push(format!(
                "{key}: no recorded role denial (403 or 404 to a signed-in caller that is not blocked or deleted); recorded {recorded:?}"
            ));
        }
    }
    problems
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
/// anonymous sweep over a pool with no database alone proves nothing about the role checks that
/// run against real users, so it does not satisfy this guard.
pub(crate) fn assert_every_route_has_a_database_tier_denial(suite: &Suite) {
    let inventory = inventory_routes();
    let mut denied: Vec<String> = Vec::new();
    for case in (suite.cases)() {
        if case.tier() == Tier::Database && case.creds != Creds::None {
            for (key, status, _) in case_outcomes(suite, &case, &inventory) {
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
pub(crate) const DEFERRED_GROUPS: &[(&str, PathPredicate)] = &[
    ("prometheus scrape endpoints", |p| {
        p.starts_with("/api/prometheus/")
    }),
    // (VEZHA-25) the administration routes of MCP (A4) have a suite of their own, `mcp_admin_tests` (the
    // Owner / Admin matrix, the audit, the validation and the tenant isolation need a world of their own,
    // not the matrix of this runner); the `/mcp` endpoint is still the stub of A3 (404 while MCP is off, 501
    // once it is on) until A5, and `mcp_routes_tests` pins what it answers meanwhile
    (
        "MCP routes (VEZHA-25: the administration is mcp_admin_tests, the protocol endpoint is the stub of A5)",
        |p| p == "/mcp" || p.ends_with("/mcp") || p.contains("/mcp/"),
    ),
    // (VEZHA-208 S7b-2) the notification channels of a cluster have a suite of their own, `http_characterization_alerts_tests::s7b2_channels`
    // (the role x route matrix, the tenancy, the secrets, the limits, the legacy routes unchanged: they need a world of their own, a stub
    // destination and a cipher, not the snapshot matrix of this runner)
    // (S7d-1) the same family gained the catalog of the kinds (`/notification-channel-kinds`) and the cluster-wide history
    // (`/notification-deliveries`): `s7b2_channels::s7d1` walks them with the same worlds
    (
        "cluster notification channels (VEZHA-208 S7b-2: s7b2_channels)",
        |p| {
            p.contains("/notification-channel")
                || (p.starts_with("/api/clusters/") && p.ends_with("/notification-deliveries"))
        },
    ),
];

/// (VEZHA-78 F9) The text between the parenthesis that follows `marker` and its
/// closing one (nested parentheses, quotes of `DEFAULT ''` and `NOW()` included).
fn parenthesised_after<'a>(sql: &'a str, marker: &str) -> Option<&'a str> {
    let start = sql.find(marker)? + marker.len();
    let mut depth = 1usize;
    for (offset, c) in sql[start..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&sql[start..start + offset]);
                }
            }
            _ => {}
        }
    }
    None
}

/// Splits at the commas that are not inside parentheses.
fn split_top_level(list: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let (mut depth, mut current) = (0usize, String::new());
    for c in list.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(std::mem::take(&mut current));
                continue;
            }
            _ => {}
        }
        current.push(c);
    }
    parts.push(current);
    parts
        .into_iter()
        .map(|part| part.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|part| !part.is_empty())
        .collect()
}

/// The column definitions of every `CREATE TABLE [IF NOT EXISTS] <table> (...)`
/// in `sql`, one list per statement, whitespace collapsed and lower-cased.
fn table_definitions(sql: &str, table: &str) -> Vec<Vec<String>> {
    let mut found = Vec::new();
    for marker in [
        format!("CREATE TABLE IF NOT EXISTS {table} ("),
        format!("CREATE TABLE {table} ("),
    ] {
        let mut rest = sql;
        while let Some(at) = rest.find(&marker) {
            let from = &rest[at..];
            if let Some(body) = parenthesised_after(from, &marker) {
                found.push(
                    split_top_level(body)
                        .into_iter()
                        .map(|d| d.to_lowercase())
                        .collect(),
                );
            }
            rest = &rest[at + marker.len()..];
        }
    }
    found
}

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
    fn the_deferred_groups_left_are_prometheus_and_the_mcp_stubs() {
        let deferred: Vec<&str> = DEFERRED_GROUPS.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            deferred,
            vec![
                "prometheus scrape endpoints",
                "MCP routes (VEZHA-25: the administration is mcp_admin_tests, the protocol endpoint is the stub of A5)",
                "cluster notification channels (VEZHA-208 S7b-2: s7b2_channels)"
            ]
        );
        let (_, matches) = DEFERRED_GROUPS[0];
        assert!(matches("/api/prometheus/user/{user_id}"));
        assert!(!matches(
            "/api/clusters/{cluster_id}/servers/{server_id}/terminal"
        ));
        let (_, mcp) = DEFERRED_GROUPS[1];
        for path in [
            "/mcp",
            "/api/clusters/{cluster_id}/mcp/tokens",
            "/api/clusters/{cluster_id}/mcp/tokens/{token_id}",
            "/api/clusters/{cluster_id}/mcp/revoke-all",
            "/api/clusters/{cluster_id}/servers/{server_id}/mcp",
            "/api/clusters/{cluster_id}/servers/{server_id}/mcp/probe",
        ] {
            assert!(mcp(path), "{path}");
        }
        for path in [
            "/api/clusters/{cluster_id}/members",
            "/api/clusters/{cluster_id}/servers/{server_id}/terminal",
            "/api/prometheus/user/{user_id}",
            "/mcpx",
        ] {
            assert!(!mcp(path), "{path}");
        }
    }

    // ---- VEZHA-78 F6: the runner's own logic ------------------------------

    fn inventory() -> Vec<(String, String)> {
        vec![
            ("GET".to_string(), "/api/things/{thing_id}".to_string()),
            ("DELETE".to_string(), "/api/things/{thing_id}".to_string()),
            ("GET".to_string(), "/api/other".to_string()),
        ]
    }

    #[test]
    fn panic_messages_are_read_from_strings_str_and_anything_else() {
        let from_string: Box<dyn std::any::Any + Send> = Box::new(String::from("owned text"));
        let from_str: Box<dyn std::any::Any + Send> = Box::new("static text");
        let other: Box<dyn std::any::Any + Send> = Box::new(7_u8);
        assert_eq!(panic_message(from_string.as_ref()), "owned text");
        assert_eq!(panic_message(from_str.as_ref()), "static text");
        assert_eq!(panic_message(other.as_ref()), "<non-text panic payload>");
    }

    #[tokio::test]
    async fn a_panic_inside_a_case_becomes_a_failure_naming_the_case() {
        let suite = &crate::http_characterization_tests::SUITE;
        // `check` must not compare with a snapshot when the case panicked, so
        // no snapshot of any suite is read or written here.
        let formatted = check(suite, "boom", async {
            let value = 3;
            assert_eq!(value, 4, "probe count");
            String::new()
        })
        .await
        .unwrap_err();
        assert!(
            formatted
                .starts_with("case `boom` panicked: assertion `left == right` failed: probe count"),
            "{formatted}"
        );
        let literal = check(suite, "static", async { panic!("plain literal") }).await;
        assert_eq!(
            literal,
            Err("case `static` panicked: plain literal".to_string())
        );
        let odd = check(suite, "odd", async { std::panic::panic_any(5_u32) }).await;
        assert_eq!(
            odd,
            Err("case `odd` panicked: <non-text panic payload>".to_string())
        );
    }

    #[test]
    fn failures_of_every_lane_are_collected_and_sorted() {
        let results = vec![
            vec![Ok(()), Err("case `zeta` differs".to_string())],
            vec![Err("case `alpha` panicked: x".to_string())],
            vec![Ok(())],
            vec![],
            vec![
                Err("case `mid` has no snapshot".to_string()),
                Ok(()),
                Err("case `alpha` panicked: x".to_string()),
            ],
        ];
        assert_eq!(
            collect_failures(results),
            vec![
                "case `alpha` panicked: x".to_string(),
                "case `alpha` panicked: x".to_string(),
                "case `mid` has no snapshot".to_string(),
                "case `zeta` differs".to_string(),
            ]
        );
        assert!(collect_failures(vec![vec![Ok(())], vec![]]).is_empty());
        assert!(collect_failures(Vec::new()).is_empty());
    }

    #[test]
    fn finish_fails_once_with_the_count_and_every_failure() {
        let suite = &crate::http_characterization_tests::SUITE;
        finish(suite, Tier::Plain, Vec::new(), 3);
        // (VEZHA-78 QA) a run of no case is green only when a VEZHA_CASE filter explains it
        let empty = std::panic::catch_unwind(|| finish(suite, Tier::Database, Vec::new(), 0));
        if case_filter().is_none() {
            let payload = empty.expect_err("an empty run with no filter must fail");
            let text = panic_message(payload.as_ref());
            assert!(text.contains("ran no case at all"), "{text}");
        } else {
            assert!(empty.is_ok());
        }
        let payload = std::panic::catch_unwind(|| {
            finish(
                suite,
                Tier::Plain,
                vec!["first problem".to_string(), "second problem".to_string()],
                5,
            )
        })
        .expect_err("a failure must fail the run");
        let text = panic_message(payload.as_ref());
        assert!(
            text.starts_with("2 of 5 snapshot cases failed:\n\nfirst problem\n\nsecond problem"),
            "{text}"
        );
    }

    #[test]
    fn lanes_keep_shared_database_work_of_one_environment_in_order_and_run_the_rest_alone() {
        let a = case("a", "GET", "/x").shared_db();
        let c = case("c", "GET", "/x").own_db();
        let b = case("b", "GET", "/x").shared_db();
        let d = case("d", "GET", "/x").shared_db().env(Env::Metrics);
        let e = case("e", "GET", "/x");
        let m = matrix("m", &[Actor::Anonymous], Db::Shared).route("GET", "/x");
        let items = vec![
            Work::Case(&a),
            Work::Case(&c),
            Work::Case(&b),
            Work::Case(&d),
            Work::Case(&e),
            Work::Matrix(&m),
        ];
        let describe = |work: &&Work<'_>| match work {
            Work::Case(case) => case.name.to_string(),
            Work::Matrix(matrix) => matrix.name.to_string(),
        };
        let lanes: Vec<Vec<String>> = plan_lanes(&items)
            .iter()
            .map(|lane| lane.iter().map(describe).collect())
            .collect();
        assert_eq!(
            lanes,
            vec![
                vec!["a", "b", "m"], // Plain, shared: one app, in order, matrix included
                vec!["c"],           // own database: its own lane
                vec!["d"],           // shared but another environment
                vec!["e"],           // no database
            ]
        );
    }

    #[test]
    fn a_case_outcome_is_the_first_status_line_of_its_snapshot() {
        let inv = inventory();
        let snapshot = "GET /api/things/{thing_id}\n> auth: bearer token\n\n403 0x00080038 role is required\n\nbody text\n200 not the status\n";
        let viewer = case("c", "GET", "/api/things/{thing_id}").bearer_of(Who::Viewer);
        assert_eq!(
            case_outcomes_from_text(&viewer, &inv, snapshot),
            vec![(
                "GET /api/things/{thing_id}".to_string(),
                403,
                Caller::Authenticated
            )]
        );
        // a query string is not part of the route; a concrete id still finds it
        let query = case(
            "c",
            "GET",
            "/api/things/00000000-0000-0000-0000-000000000001?x=1",
        );
        assert_eq!(
            case_outcomes_from_text(&query, &inv, "204 No Content\n"),
            vec![(
                "GET /api/things/{thing_id}".to_string(),
                204,
                Caller::Anonymous
            )]
        );
        // not a status: too few digits, too many, out of range, no space after
        for text in ["99 x\n", "2000 x\n", "600 x\n", "403\n", "no status\n", ""] {
            assert!(
                case_outcomes_from_text(&viewer, &inv, text).is_empty(),
                "{text:?}"
            );
        }
        // a request that is no route of the inventory records nothing
        let stray = case("c", "POST", "/api/things/{thing_id}");
        assert!(case_outcomes_from_text(&stray, &inv, "200 ok\n").is_empty());
    }

    #[test]
    fn the_caller_of_a_case_follows_its_credentials_and_actor() {
        let base = || case("c", "GET", "/api/other");
        assert_eq!(Caller::of_case(&base()), Caller::Anonymous);
        assert_eq!(Caller::of_case(&base().who(Who::Admin)), Caller::Anonymous);
        assert_eq!(
            Caller::of_case(&base().bearer_of(Who::Manager)),
            Caller::Authenticated
        );
        assert_eq!(
            Caller::of_case(&base().creds(Creds::CookieCsrf).who(Who::Viewer)),
            Caller::Authenticated
        );
        assert_eq!(
            Caller::of_case(&base().bearer_of(Who::Blocked)),
            Caller::AccountState
        );
        assert_eq!(
            Caller::of_case(&base().bearer_of(Who::Deleted)),
            Caller::AccountState
        );
        for creds in [
            Creds::BadBearer,
            Creds::ExpiredBearer,
            Creds::BasicScheme,
            Creds::CookieMismatchedCsrf,
            Creds::UnrelatedCookie,
            Creds::RefreshCookie,
        ] {
            assert_eq!(
                Caller::of_case(&base().creds(creds).who(Who::Admin)),
                Caller::BrokenCredentials,
                "{creds:?}"
            );
        }
    }

    #[test]
    fn every_actor_label_of_a_matrix_row_is_read_back() {
        // adding a `Who` variant breaks this match, and so ALL_WHO is updated
        fn index(who: Who) -> usize {
            match who {
                Who::User => 0,
                Who::Admin => 1,
                Who::Blocked => 2,
                Who::Deleted => 3,
                Who::Owner => 4,
                Who::ClusterAdmin => 5,
                Who::Manager => 6,
                Who::Viewer => 7,
                Who::Outsider => 8,
            }
        }
        for (position, who) in ALL_WHO.iter().enumerate() {
            assert_eq!(index(*who), position);
            assert_eq!(
                Caller::of_row_label(who.short()),
                Some(Caller::of_actor(Actor::As(*who)))
            );
        }
        assert_eq!(Caller::of_row_label("anonymous"), Some(Caller::Anonymous));
        assert_eq!(Caller::of_row_label("somebody else"), None);
    }

    #[test]
    fn matrix_outcomes_are_the_rows_under_each_known_route_header() {
        let inv = inventory();
        let snapshot = "\
matrix: things
> every cell runs on its own fresh copy of the fixture database
  orphan row      403 rows before any header are not a route's

DELETE /api/things/{thing_id}
> body: {\"a\":1}
  anonymous       401 0x00010023 missing bearer token | db: unchanged
  platform admin  204 | db: things 1->0
  Viewer          403 0x00080038 role | db: unchanged
  blocked         403 0x00010017 account has been blocked
  ghost           403 an actor label nobody knows

GET /api/not-in-the-inventory
  Viewer          200 rows of a route that is not registered are dropped

GET /api/other
  outsider        404 not found
";
        let key = |m: &str, p: &str| route_key(m, p);
        assert_eq!(
            matrix_outcomes_from_text(&inv, snapshot),
            vec![
                (
                    key("DELETE", "/api/things/{thing_id}"),
                    401,
                    Caller::Anonymous
                ),
                (
                    key("DELETE", "/api/things/{thing_id}"),
                    204,
                    Caller::Authenticated
                ),
                (
                    key("DELETE", "/api/things/{thing_id}"),
                    403,
                    Caller::Authenticated
                ),
                (
                    key("DELETE", "/api/things/{thing_id}"),
                    403,
                    Caller::AccountState
                ),
                (
                    key("DELETE", "/api/things/{thing_id}"),
                    403,
                    Caller::BrokenCredentials
                ),
                (key("GET", "/api/other"), 404, Caller::Authenticated),
            ]
        );
    }

    #[test]
    fn a_route_header_is_an_upper_case_method_and_an_absolute_path() {
        assert_eq!(
            route_header("GET /api/things/{thing_id}"),
            Some(("GET", "/api/things/{thing_id}"))
        );
        assert_eq!(route_header("DELETE /a"), Some(("DELETE", "/a")));
        assert_eq!(
            route_header("GET /a?x=1 tail"),
            Some(("GET", "/a?x=1 tail"))
        );
        for not_a_header in [
            "get /api/x",
            "GET api/x",
            "GET",
            "",
            "matrix: things",
            "> body: {\"a\": 1}",
            "  anonymous       401 0x00010023 missing bearer token",
            "> header: x-a: /b",
            "Viewer 403 /x",
        ] {
            assert_eq!(route_header(not_a_header), None, "{not_a_header:?}");
        }
    }

    // ---- VEZHA-78 F5: the success + role denial guard, on data --------------

    #[test]
    fn only_a_signed_in_caller_in_good_standing_gets_a_role_denial() {
        for status in [403, 404] {
            assert!(is_role_denial(status, Caller::Authenticated));
            for caller in [
                Caller::Anonymous,
                Caller::BrokenCredentials,
                Caller::AccountState,
            ] {
                assert!(!is_role_denial(status, caller), "{status} {caller:?}");
            }
        }
        for status in [200, 201, 204, 400, 401, 409, 500] {
            assert!(!is_role_denial(status, Caller::Authenticated), "{status}");
        }
    }

    fn denial_problems_with(
        recorded: Vec<(u16, Caller)>,
        listed: &[&str],
        open: &[&str],
    ) -> Vec<String> {
        let inv = vec![
            ("GET".to_string(), "/api/in".to_string()),
            ("GET".to_string(), "/elsewhere".to_string()),
        ];
        let mut outcomes = BTreeMap::new();
        outcomes.insert("GET /api/in".to_string(), recorded);
        success_and_denial_problems(&inv, &outcomes, listed, open, |p| p.starts_with("/api"))
    }

    fn denial_problems(recorded: Vec<(u16, Caller)>, listed: &[&str]) -> Vec<String> {
        denial_problems_with(recorded, listed, &[])
    }

    #[test]
    fn the_guard_wants_a_success_and_a_role_denial_per_route() {
        use Caller::*;
        // the planted failure of F5: a 401 and a blocked 403 are not enough
        let weak = denial_problems(
            vec![
                (200, Authenticated),
                (401, Anonymous),
                (403, AccountState),
                (401, BrokenCredentials),
            ],
            &[],
        );
        assert_eq!(weak.len(), 1, "{weak:?}");
        assert!(
            weak[0].starts_with("GET /api/in: no recorded role denial"),
            "{weak:?}"
        );
        assert!(denial_problems(vec![(200, Authenticated), (403, Authenticated)], &[]).is_empty());
        assert!(denial_problems(vec![(101, Authenticated), (404, Authenticated)], &[]).is_empty());
        // no success: only the denial is there
        let no_success = denial_problems(vec![(403, Authenticated), (401, Anonymous)], &[]);
        assert_eq!(no_success.len(), 1, "{no_success:?}");
        assert!(
            no_success[0].contains("no recorded success"),
            "{no_success:?}"
        );
        // nothing recorded: both problems
        assert_eq!(denial_problems(Vec::new(), &[]).len(), 2);
        // a listed route is not judged; a route out of scope never is
        assert!(denial_problems(Vec::new(), &["GET /api/in"]).is_empty());
    }

    #[test]
    fn a_route_any_signed_in_user_may_call_needs_a_success_but_no_denial_and_goes_stale() {
        use Caller::*;
        let open = ["GET /api/in"];
        // success + the anonymous 401 is all such a route can show
        assert!(
            denial_problems_with(vec![(200, Authenticated), (401, Anonymous)], &[], &open)
                .is_empty()
        );
        // it still needs its success
        let no_success = denial_problems_with(vec![(401, Anonymous)], &[], &open);
        assert_eq!(no_success.len(), 1, "{no_success:?}");
        assert!(
            no_success[0].contains("no recorded success"),
            "{no_success:?}"
        );
        // a recorded role denial makes the entry stale
        let stale =
            denial_problems_with(vec![(200, Authenticated), (403, Authenticated)], &[], &open);
        assert_eq!(stale.len(), 1, "{stale:?}");
        assert!(stale[0].contains("delete the entry"), "{stale:?}");
        // so does an entry for a route that is not in scope / not in the inventory
        let wrong = denial_problems_with(
            vec![(200, Authenticated), (403, Authenticated)],
            &[],
            &["GET /elsewhere", "GET /api/missing"],
        );
        assert_eq!(wrong.len(), 2, "{wrong:?}");
        assert!(
            wrong.iter().all(|p| p.contains("delete the entry")),
            "{wrong:?}"
        );
    }

    #[test]
    fn the_signed_in_user_routes_name_a_suite_and_a_reason() {
        for (suite, key, why) in SIGNED_IN_USER_ROUTES {
            assert!(
                suites().iter().any(|s| s.name == *suite) && key.contains(' ') && why.len() > 40,
                "`{suite}` / `{key}` needs a real suite, a route key and a reason"
            );
        }
    }

    // ---- VEZHA-78 F4: a write never shares a database -----------------------

    #[test]
    fn a_write_case_on_a_shared_database_moves_to_its_own_and_a_read_does_not() {
        let mut cases = vec![
            case("read_shared", "GET", "/x").shared_db(),
            case("write_own", "POST", "/x").own_db(),
            case("write_memory", "DELETE", "/x"),
            case("write_shared", "PUT", "/x").shared_db(),
            case("patch_shared", "PATCH", "/x").shared_db(),
            case("post_shared_env", "POST", "/x")
                .shared_db()
                .env(Env::Metrics),
        ];
        assert_eq!(promote_writes_to_own_databases(&mut cases), 3);
        let dbs: Vec<Db> = cases.iter().map(|c| c.db).collect();
        assert_eq!(
            dbs,
            vec![
                Db::Shared,
                Db::Own,
                Db::Unconnected,
                Db::Own,
                Db::Own,
                Db::Own
            ]
        );
        // nothing left to move
        assert_eq!(promote_writes_to_own_databases(&mut cases), 0);
    }

    #[test]
    fn a_get_that_audits_is_a_write_and_a_plain_get_is_not() {
        // (VEZHA-78 QA) the container log read and the three tunnels write audit rows
        for path in [
            "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/logs",
            "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/logs?tail=5",
            "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/exec",
            "/api/clusters/{cluster_id}/servers/{server_id}/terminal",
            "/api/clusters/{cluster_id}/servers/{server_id}/vnc",
        ] {
            assert!(request_can_write("GET", path), "{path}");
        }
        for path in [
            "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers",
            "/api/clusters/{cluster_id}/servers/{server_id}/services",
            "/api/clusters/{cluster_id}/audit",
            "/api/clusters/{cluster_id}/servers/{server_id}/logs",
            "/api/clusters/{cluster_id}/servers/{server_id}",
        ] {
            assert!(!request_can_write("GET", path), "{path}");
        }
        assert!(request_can_write("POST", "/api/clusters"));
        assert!(request_can_write("DELETE", "/x"));
        // a shared case of such a GET moves to its own database, a plain GET stays
        let logs =
            "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/logs";
        let mut cases = vec![
            case("logs", "GET", logs).shared_db(),
            case(
                "services",
                "GET",
                "/api/clusters/{cluster_id}/servers/{server_id}/services",
            )
            .shared_db(),
        ];
        assert_eq!(promote_writes_to_own_databases(&mut cases), 1);
        assert_eq!(cases[0].db, Db::Own);
        assert_eq!(cases[1].db, Db::Shared);
        // and a shared matrix of the route must be listed
        let matrices =
            vec![matrix("logs_matrix", &[Actor::Anonymous], Db::Shared).route("GET", logs)];
        let problems = shared_write_matrix_problems("s", &matrices, &[]);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("GET /api/clusters"), "{problems:?}");
    }

    #[test]
    fn a_write_matrix_on_the_shared_database_must_be_listed_and_a_stale_entry_is_named() {
        let matrices = vec![
            matrix("reads", &[Actor::Anonymous], Db::Shared).route("GET", "/x"),
            matrix("writes_own", &[Actor::Anonymous], Db::Own).route("POST", "/x"),
            matrix("mixed_shared", &[Actor::Anonymous], Db::Shared)
                .route("GET", "/x")
                .route("DELETE", "/y")
                .route("POST", "/z"),
            matrix("listed_shared", &[Actor::Anonymous], Db::Shared).route("PUT", "/w"),
        ];
        let exempt: &[(&str, &str, &str)] = &[
            ("s", "listed_shared", "why"),
            ("other_suite", "mixed_shared", "belongs to another suite"),
            ("s", "writes_own", "stale: it is on its own database"),
            ("s", "gone", "stale: no such matrix"),
        ];
        let problems = shared_write_matrix_problems("s", &matrices, exempt);
        assert_eq!(problems.len(), 3, "{problems:?}");
        assert!(
            problems[0].contains("`mixed_shared` has DELETE /y, POST /z on the SHARED database"),
            "{problems:?}"
        );
        assert!(problems[1].contains("`s` / `writes_own`"), "{problems:?}");
        assert!(problems[2].contains("`s` / `gone`"), "{problems:?}");
        assert!(shared_write_matrix_problems("s", &matrices[..2], &[]).is_empty());
    }

    #[test]
    fn every_shared_write_matrix_is_listed_and_every_listed_one_is_real() {
        let mut all = Vec::new();
        for suite in suites() {
            all.extend(
                shared_write_matrix_problems(
                    suite.name,
                    &(suite.matrices)(),
                    SHARED_WRITE_MATRICES,
                )
                .into_iter()
                .map(|p| format!("{}: {p}", suite.name)),
            );
        }
        for (suite, matrix, why) in SHARED_WRITE_MATRICES {
            assert!(
                suites().iter().any(|s| s.name == *suite) && !matrix.is_empty() && why.len() > 40,
                "`{suite}` / `{matrix}` needs a real suite and reason"
            );
        }
        assert!(all.is_empty(), "{}", all.join("\n"));
    }

    // ---- VEZHA-78 F9: the metrics stand-in against the real schema ----------

    #[test]
    fn table_definitions_are_read_from_a_create_table_statement() {
        let sql = "CREATE TABLE t (a TEXT NOT NULL,\n  b TIMESTAMPTZ NOT NULL DEFAULT NOW(),\n  c TEXT DEFAULT '');\nCREATE TABLE t_1m (x INT);\nCREATE TABLE IF NOT EXISTS t (z BIGINT)";
        // the `IF NOT EXISTS` form is read first, then the plain one
        assert_eq!(
            table_definitions(sql, "t"),
            vec![
                vec!["z bigint".to_string()],
                vec![
                    "a text not null".to_string(),
                    "b timestamptz not null default now()".to_string(),
                    "c text default ''".to_string()
                ],
            ]
        );
        assert_eq!(
            table_definitions(sql, "t_1m"),
            vec![vec!["x int".to_string()]]
        );
        assert!(table_definitions(sql, "missing").is_empty());
        assert_eq!(split_top_level("a(b, c), d , e"), vec!["a(b, c)", "d", "e"]);
    }

    /// The stand-in copies: every place that creates `metric_samples` itself
    /// instead of running `METRICS_SCHEMA_SQL`.
    const STAND_IN_FILES: [&str; 5] = [
        "alert_pipeline.rs",
        "cluster_fixture.rs",
        "vacuum_route_tests.rs",
        "http_characterization_admin_tests.rs",
        "storage_health_tests.rs",
    ];

    #[test]
    fn the_metrics_stand_in_tables_have_the_columns_of_the_real_schema() {
        let real = table_definitions(crate::METRICS_SCHEMA_SQL, "metric_samples");
        assert_eq!(
            real.len(),
            1,
            "METRICS_SCHEMA_SQL creates metric_samples once"
        );
        let real = &real[0];
        assert_eq!(real.len(), 5, "{real:?}");
        // the continuous aggregate: its select list names the columns of the 1-minute table
        let cagg = crate::METRICS_SCHEMA_SQL
            .split("CREATE MATERIALIZED VIEW IF NOT EXISTS metric_samples_1m")
            .nth(1)
            .expect("the schema creates the 1-minute aggregate");
        let select = cagg
            .split("SELECT")
            .nth(1)
            .and_then(|rest| rest.split("FROM metric_samples").next())
            .expect("the aggregate has a select list");
        let real_1m: Vec<String> = split_top_level(select)
            .into_iter()
            .map(|item| {
                item.rsplit_once(" AS ")
                    .map_or(item.clone(), |(_, name)| name.to_string())
            })
            .collect();
        assert_eq!(
            real_1m,
            [
                "bucket",
                "server_id",
                "metric_key",
                "labels_json",
                "avg_val",
                "min_val",
                "max_val",
                "sample_count"
            ]
        );

        let (mut raw_copies, mut minute_copies) = (0, 0);
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for file in STAND_IN_FILES {
            let text = std::fs::read_to_string(src.join(file)).expect("read a stand-in file");
            for copy in table_definitions(&text, "metric_samples") {
                raw_copies += 1;
                assert_eq!(
                    &copy, real,
                    "the stand-in `metric_samples` of {file} drifted from METRICS_SCHEMA_SQL"
                );
            }
            for copy in table_definitions(&text, "metric_samples_1m") {
                minute_copies += 1;
                let names: Vec<&str> = copy
                    .iter()
                    .map(|d| d.split(' ').next().unwrap_or(""))
                    .collect();
                assert_eq!(
                    names, real_1m,
                    "the stand-in `metric_samples_1m` of {file} drifted from the aggregate in METRICS_SCHEMA_SQL"
                );
            }
        }
        // a rename of the statement must not turn this guard into a no-op
        assert!(
            // (5 before VEZHA-33 F1 deleted the one in `clear_metrics_without_a_business_database...`)
            raw_copies >= 4 && minute_copies >= 1,
            "found {raw_copies} raw and {minute_copies} 1-minute stand-ins"
        );
    }

    #[test]
    fn a_stand_in_that_lost_a_column_is_not_equal_to_the_real_table() {
        // the planted drift: the same table without `labels_json`
        let drifted = "CREATE TABLE metric_samples (server_id TEXT NOT NULL, metric_key TEXT NOT NULL, metric_value DOUBLE PRECISION NOT NULL, recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW())";
        let real = table_definitions(crate::METRICS_SCHEMA_SQL, "metric_samples");
        assert_ne!(table_definitions(drifted, "metric_samples")[0], real[0]);
        // and a retyped one
        let retyped = format!(
            "{}, labels_json JSONB NOT NULL DEFAULT '')",
            drifted.strip_suffix(')').expect("ends with a parenthesis")
        );
        assert_ne!(table_definitions(&retyped, "metric_samples")[0], real[0]);
    }

    // ---- VEZHA-78 F6: the names of the pinned table -------------------------

    #[test]
    fn pinned_names_are_split_at_slashes_and_lose_their_remarks() {
        assert_eq!(
            pinned_names(
                "a_test (dedicated test; was b_test) / matrix_x / login_* (email vs IdP identity) / the dedicated tests named under Proof"
            ),
            vec!["a_test", "matrix_x", "login_*"]
        );
        assert_eq!(pinned_names("code reading"), Vec::<String>::new());
        assert_eq!(pinned_names("x (a (nested) remark) / y"), vec!["x", "y"]);
        assert_eq!(
            pinned_names("dedicated test, no snapshot"),
            Vec::<String>::new()
        );
        assert_eq!(pinned_names("a vs b / c"), vec!["a", "b", "c"]);
        // prose is kept, and is not name-shaped
        let prose = pinned_names("login_rate_limited / the XFF rotation case");
        assert_eq!(prose, vec!["login_rate_limited", "the XFF rotation case"]);
        assert!(is_name_shaped("alert_eval::tests::a_b1"));
        assert!(is_name_shaped("login_*"));
        assert!(!is_name_shaped("the XFF rotation case"));
        assert!(!is_name_shaped("0x00020014, 0x0002002B"));
        assert!(!is_name_shaped(""));
    }

    #[test]
    fn a_glob_matches_with_stars_only() {
        assert!(glob_matches("login_*", "login_ok"));
        assert!(glob_matches("login_*", "login_"));
        assert!(!glob_matches("login_*", "logout"));
        assert!(glob_matches("a_*_z", "a_b_c_z"));
        assert!(!glob_matches("a_*_z", "a_z"));
        assert!(glob_matches("a*b*c", "axxbyyc"));
        assert!(!glob_matches("a*b*c", "axxcyyb"));
        assert!(glob_matches("*", "anything"));
        assert!(glob_matches("exact", "exact"));
        assert!(!glob_matches("exact", "exactly"));
        assert!(glob_matches("a*a", "aa"));
        assert!(!glob_matches("a*a", "a"));
    }

    #[test]
    fn a_pinned_name_that_does_not_exist_is_reported() {
        let snapshots = ["login_ok", "login_denied", "a_test_fn", "a_module"];
        let exists = |name: &str| snapshots.contains(&name);
        let pattern_exists = |pattern: &str| snapshots.iter().any(|n| glob_matches(pattern, n));
        let good: Table = &[
            ("login_ok / a_test_fn (dedicated)", "x"),
            ("login_* (remark)", "x"),
            ("some::path::to::a_test_fn / a_module", "x"),
            ("code reading", "x"),
            (
                "the XFF rotation case / extractor error cases (400/415/422)",
                "x",
            ),
            ("login_ok vs login_denied", "x"),
        ];
        let problems = pinned_name_problems(good, &exists, &pattern_exists);
        assert!(problems.is_empty(), "{problems:?}");
        // the planted failures: a renamed test, a pattern that matches nothing,
        // a path whose last segment is gone, a name behind a `vs`
        let planted: Table = &[
            ("login_ok / renamed_test", "x"),
            ("logout_*", "x"),
            ("some::path::gone_fn", "x"),
            ("login_ok vs login_okk", "x"),
        ];
        let problems = pinned_name_problems(planted, &exists, &pattern_exists);
        assert_eq!(problems.len(), 4, "{problems:?}");
        assert!(problems[0].contains("`renamed_test`"), "{problems:?}");
        assert!(
            problems[1].contains("`logout_*` matches no"),
            "{problems:?}"
        );
        assert!(
            problems[2].contains("`some::path::gone_fn`"),
            "{problems:?}"
        );
        assert!(problems[3].contains("`login_okk`"), "{problems:?}");
    }

    #[test]
    fn the_source_scan_finds_this_very_test() {
        assert!(source_fn_names().contains("the_source_scan_finds_this_very_test"));
        assert!(source_fn_names().contains("run_suite"));
        assert!(!source_fn_names().contains("no_such_function_anywhere_in_the_crate"));
    }

    #[test]
    fn every_pinned_name_of_every_suite_exists() {
        let failed: Vec<String> = suites()
            .into_iter()
            .filter_map(|suite| {
                std::panic::catch_unwind(|| assert_pinned_names_exist(suite))
                    .err()
                    .map(|payload| panic_message(payload.as_ref()))
            })
            .collect();
        assert!(failed.is_empty(), "{}", failed.join("\n"));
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
