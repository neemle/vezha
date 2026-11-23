# Testing the backend against a real Postgres

Most backend tests need no database and run with a plain `cargo test`. The tests
that do need one are marked `#[ignore]` and run only on request, against a
**disposable** Postgres server that you start with one command. (VEZHA-42)

CI runs both tiers since VEZHA-50 / VEZHA-54; see "6. CI" at the end of this file.

## 1. Start a disposable Postgres (one command)

From the repository root:

```powershell
# Windows
scripts\test-db.ps1 start
```

```bash
# Linux / Git Bash (macOS: works, but the readiness read is unbounded without `timeout`)
scripts/test-db.sh start
```

`start` creates the container `vezha-test-db` if it does not exist (or starts it if
it is stopped, or says so if it is already running), waits until the server accepts
connections, and prints the line to use:

```
$env:VEZHA_TEST_DATABASE_URL = 'postgres://postgres@127.0.0.1:54330/postgres'   # ps1
export VEZHA_TEST_DATABASE_URL=postgres://postgres@127.0.0.1:54330/postgres     # sh
```

| Action   | Effect                                                                         |
|----------|--------------------------------------------------------------------------------|
| `start`  | create / start the container, wait for readiness, print the URL                |
| `stop`   | `docker stop vezha-test-db` (the container and its data are kept)              |
| `status` | container state, whether it accepts connections (exit 0 = ready, 1 = running but not ready yet, 3 = not up) |
| `url`    | print only the URL                                                             |

Notes:

- The port is published on **127.0.0.1 only**, with `trust` authentication (no
  password). Do not publish it anywhere else.
- The readiness check is a Postgres protocol handshake from the script itself (the
  image has no `psql`, no shell, no `pg_isready` - see section 5), so the host needs
  no Postgres client tools.
- If port 54330 is taken, set `VEZHA_TEST_DB_PORT` before the first `start`; the URL
  that is printed follows. An existing container keeps the port it was created with.
- The scripts never remove the container. For a clean slate run `docker rm
  vezha-test-db` yourself after `stop`.
- The Docker CLI is looked up on `PATH`; on Windows the scripts also try
  `C:\Program Files\Docker\Docker\resources\bin`.

## 2. Run the database tests

```powershell
$env:VEZHA_TEST_DATABASE_URL = 'postgres://postgres@127.0.0.1:54330/postgres'
cd rust-backend
cargo test -p vezha-backend -- --ignored --test-threads 8
```

**The server needs `max_connections` of at least 100** (VEZHA-238; Postgres's own default, and what
`scripts/ci/start-postgres.sh`, `scripts/test-db.sh` and `scripts/test-db.ps1` pass explicitly as
`-c max_connections=100`, so no run depends on a default). The tier peaks at about 60 open connections
at 8 threads (the six forty-connection race tests of VEZHA-102, VEZHA-165 and VEZHA-201 hold 40 each,
one at a time, see `BULK_CONNECTIONS`). The harness reads `SHOW max_connections` once per process, when
the first test database is created, and below the need (`pg_test_harness::REQUIRED_MAX_CONNECTIONS`)
every `TestDb::create` fails at once with the same message (`the disposable Postgres allows only
max_connections=48, but the database test tier needs at least 100 ...`, with the fix) instead of
`FATAL: sorry, too many clients already` in whichever test connects next. The forty-connection tests
stay at forty (they are the evidence that the attempt limits hold under 40 concurrent connections;
halving them would only move the cliff). Another server: `postgres -c max_connections=100` or
`max_connections = 100` in `postgresql.conf`, and a restart. A container made by an older
`test-db` script has the default, 100, and needs nothing. (The need is checked against
`max_connections` itself: the test connections are the superuser's, which may also use the
`superuser_reserved_connections` slots; replication slots, WAL senders and autovacuum workers
do not count against it. A server that is so small that it refuses even the admin session of a
creation, before the check can run, answers with `FATAL: sorry, too many clients already`; the
harness adds the same pointer to that error: `the disposable Postgres has no free connection ...`.
In a run at `max_connections=20`, 15 of the 309 tests met this instead of the refusal text.) The official `postgres:18` fallback of section 4 starts with the same
default, 100; add `-c max_connections=100` after the image name there too if you want it explicit.

`scripts/ci/test-db-capacity.sh [CAP]` (QA of VEZHA-238) proves the refusal against a REAL server
with too few connections: it starts the pinned pg.lite with `-c max_connections=CAP` (default 20,
or uses `VEZHA_LOWCAP_DATABASE_URL`), runs `backend-tests.sh db` and checks that the tier fails
fast, with exactly one distinct refusal message, no bare `FATAL: sorry, too many clients already` (one that lacks the harness's pointer), no
`LEAKED DATABASE` line, one closing message from the gate and no database or template left on the
server. It is not in the CI workflow (it needs a second Postgres); run it when the harness or the
gate changes. The pieces that need no server are plain tests in `pg_test_harness.rs`: the leak line
reaches the raw stderr of a passing test (a child run of the test binary), and the gate script
`backend-tests.sh` reacts to the leak line and to the refusal in a canned log (a fake `cargo`).

`--test-threads 1` works too. Without `--ignored` they are skipped, and
`cargo test` stays green with no server. Without `VEZHA_TEST_DATABASE_URL` an
`--ignored` run fails with a message that points here.

`VEZHA_TEST_DATABASE_URL` is an **admin** URL (`postgres://` form, naming a database
such as `postgres`; the role needs `CREATEDB`). It is used only to find the server
and to create/drop databases; tests never run against that database itself.

**Loopback guard (VEZHA-101).** The harness creates and drops databases, so before it
creates anything it refuses a `VEZHA_TEST_DATABASE_URL` whose host is not loopback
(`127.0.0.1` / any `127.x.x.x`, `localhost` in any case, `::1` / `[::1]`), or that cannot
be parsed, or that carries a `host=` / `hostaddr=` query parameter (it would override the
host). The refusal is one message that names the variable and the override and does NOT
show the URL (it can carry a password), not even its host. `localhost.evil.com` and
`127.0.0.1.evil.com` are refused: the check is on the parsed host, not a prefix. The URL
is read twice and must pass both readings: as a textbook URL (authority, userinfo cut at
the last `@`) AND the way the Postgres client (`tokio_postgres::Config`) really reads it,
which cuts the userinfo at the FIRST `@` of the whole string, accepts a comma-separated
host list and percent-decodes parameter names; so `127.0.0.1#@evil.com`,
`localhost/db?x=a@evil.com`, `localhost:5432,evil.com:5432` and `?%68ost=evil.com` are
refused (a password containing a raw `@` must be percent-encoded as `%40`). The string
must also start with `postgres://` or `postgresql://` (lower case): the connect path
reads any other string as a `;`-separated .NET-style connection string, a third reading
in which a later `host=` wins, so the guard refuses everything else. The guard
sits in `admin_url_from_env`, which `TestDb::create` and `create_empty` call first, and
in `TestDb::create_from_template`, which takes the URL as an argument; a new creator
that takes an admin URL from somewhere else must call `refuse_non_loopback` itself. A
disposable server that is legitimately NOT on loopback (a container name or bridge IP on
a Docker network, a CI service host) needs the explicit override
`VEZHA_TEST_DATABASE_ALLOW_REMOTE=1` next to `VEZHA_TEST_DATABASE_URL`; any other value
keeps the guard on. Never set it for a server that holds data you want to keep. The
guard is the pure function `pg_test_harness::loopback_problem`, unit-tested in the plain
tier without a database.

**Create-licence start date (VEZHA-101).** A licence created without `startDate` (the
field absent or `null`) starts on the day after the database's today; the case
`a_licence_without_a_start_date_starts_tomorrow_in_utc` (DB tier, database in UTC) pins
that to tomorrow in UTC and accepts either side of a UTC midnight. It has no snapshot.
The fixed `2030-01-01` of the admin suite's `LICENSE_BODY` stays: the body and the label
`users on Level360 until 2030` are recorded in four existing snapshots, so a relative
date would change them. The ticket's old item about a negative or absurd licence duration
panicking the handler is obsolete: VEZHA-130 and VEZHA-79 fixed it (the duration is
validated before any arithmetic, and the tests there pin the answers).

Use a superuser (the scripts' `postgres`) on a shared server: the template is owned
by whichever role built it, and a role that is only `CREATEDB` can clone it but then
gets `permission denied` on the cloned tables.

Two smoke tests (`parallel_isolation_a` / `_b`) wait up to 2.5 s for each other so
they overlap; with `--test-threads 1` they cannot overlap and still pass. The
deterministic isolation proof is `two_simultaneous_databases_are_independent`.

The admin URL must be a direct, session-level connection and always name the same
database (the scripts use `/postgres`): the template is built under a session
advisory lock, which is per database and would not survive a transaction-mode
pooler such as pgbouncer.

The template name hashes `BUSINESS_SCHEMA_SQL` only. If schema management moves to
a port or ORM migrations (the hexagonal refactor), repoint `business_template_name`
and the `apply_migration` call in `TestDb::create` at the new fingerprint and apply
function; until then, DDL added outside that constant would not change the hash.

A test process that is killed (not just failing) leaves its `vezha_t_*` clones
behind; nothing sweeps them automatically. See the stale-database section below.

### Auth tests (VEZHA-43)

`src/oidc_stub.rs` (test-only) is an in-process OIDC stub - JWKS plus userinfo on
`127.0.0.1:0`, a token minter and a `TestApp` that drives the real `build_router`
with `tower::ServiceExt::oneshot` - and `src/auth_tests.rs` uses it. Tests that need
no database (the verifier, and the router in in-memory mode) run in every
`cargo test`; the ones that seed users run under `--ignored` like the rest. The
header of `oidc_stub.rs` states which checks read token claims and which read the
database. The embedded RSA keys are TEST ONLY, generated for this purpose (a
secret scanner such as gitleaks would flag the PEM blocks: allowlist the file if
one is introduced). The production HTTP client honours proxy environment
variables, so behind a corporate proxy run these tests with `NO_PROXY=127.0.0.1`.
Still not covered after VEZHA-44: the IdP admin endpoint that creates a Keycloak
user for self-serve registration (the block / unblock / delete calls are
covered since VEZHA-46, see below) and the userinfo-trust behaviour of VEZHA-55 (an owner note, see "VEZHA-55
BERSERK: auth hardening" at the end; the fail-open blocked check on a DB error was fixed by VEZHA-96, the in-memory one
and the `aud` check by VEZHA-55).

### Database faults and the status lookup (VEZHA-96)

`src/db_fault_harness.rs` (test-only) is a TCP endpoint in the test process that a
`PgPool` connects to instead of the database. `FaultyPostgres::forwarding(url)` relays to
the real disposable Postgres and can be `cut()` (live connections closed, new ones accepted
and closed: the database is down) and `restore()`d, so a test can assert recovery on the
SAME pool; `blackhole()` (VEZHA-218) is the other way a database goes away: nothing is refused
or closed, every byte of every connection (live and new) is read and dropped, so a statement is
never answered and the socket looks open, and `restore()` relays NEW connections again while the
swallowed ones stay dead; `answering_every_query_with_an_error()` is a fake server that needs no database
(it lets a client connect and fails every statement), used by the plain tier, and
`never_answering_a_query()` is the same fake that connects and swallows every statement.
`TestAppBuilder::database_through(db, url)` points the business pool at such an endpoint, and
`OidcStub::on_jwks_request(hook)` runs a hook in the middle of an authenticated request: the
JWKS is fetched by `verify_admin_role` (an `AdminVerdict` since VEZHA-213), after the user row is loaded and before the status
check, so it is the one deterministic place to break the database between the two lookups
(clear `OidcConfig::jwks_cache.fetched_at` to make the next request fetch it again). The tests
are in `src/auth_db_outage_tests.rs`; its header says which route shows the bug in an HTTP
answer and why.

The rule they pin (`reject_if_blocked_or_deleted`): no business database (in-memory mode) =
the in-memory store answers (VEZHA-55; it used to pass without a lookup), a user it does not hold is the same 503; a pool whose `get()` or query fails = 503 `0x00010028`, the same body for
every user and route, the cause in a warn log, healthy users refused too; a lookup that
succeeds = 403 `0x00010016` / `0x00010017` or pass. The session watchdog keeps an
open session through a tick that gets the 503 (it only closes on the 403 codes; since VEZHA-139
the gate behind the status check follows the same rule, see "Session watchdog" below). The routes
that hand out tokens (`login`, `oidc-exchange`, `refresh`, `refresh-cookie`) check the status
after the identity provider has issued them: in that 503 they set no cookie and return no
token, for a blocked and for an active account (the single-use code or refresh token is
already spent at the IdP, as it was when the first lookup failed).

The admin role sync when the JWKS cannot be used (VEZHA-213, `src/auth_admin_sync_tests.rs`).
`verify_admin_role` answers an `AdminVerdict`, not a bool: `Admin` (verified, role present),
`NotAdmin` (a decision: a verified token without the role, or a failed authentication: no `kid`,
a `kid` the fetched key set does not publish, a bad signature, expired, wrong issuer) and
`Unknown` (the JWKS endpoint could not be fetched or parsed, or answered a key set with no usable
RSA key such as `{"keys":[]}`: the token was never checked; a NON-empty set that merely lacks the
token's `kid` stays a `NotAdmin` decision).
`ensure_oidc_user_db` / `ensure_oidc_user_in_memory` write `app_users.is_admin` only for a
decision; on `Unknown` the request is not elevated (`AuthContext.is_admin` and `/api/auth/me`
say false) and the stored flag is left alone, in either direction. The cache is not touched by a
failed fetch. One warn per minute per config (`WarnThrottle`) names the cause, never the token.
`OidcStub::set_jwks_mode(JwksMode::Status(n) | Garbage | Body(&str))` switches the stub's JWKS endpoint to
failing while userinfo keeps working: the state of a backend whose hourly cache expired during a
key-set outage (clear `OidcConfig::jwks_cache.fetched_at` to make the next request fetch). A
userinfo failure never reaches the verifier: the request is refused with 401 first.

`connect_postgres` gives up after 10 s (`POSTGRES_CONNECT_TIMEOUT`: the TCP connect, the
handshake and the authentication together), so a database that drops packets or accepts
and never answers fails the pool's reconnect with 503 `0x00090001` (VEZHA-214; it was a 500) instead of holding the
request for the operating system's connect timeout. Two plain tests in `db_fault_harness.rs`
pin it (a silent listener fails within a short bound; a refused connection still fails at
once).

### Session watchdog (VEZHA-139)

A terminal / VNC / docker-exec tunnel or a live-telemetry SSE stream is authorised once, at
its upgrade, and then re-checked every `WS_REAUTH_INTERVAL` (60 s; the production constant, a
test moves the clock). One tick (`session_tick`) asks, in this order: the account status
(`reject_if_blocked_or_deleted`: 403 blocked / deleted ends the session, 503 keeps it, VEZHA-96),
then the SAME gate the route used at the upgrade (`SessionRecheck`): the Admin gate
`verify_server_admin_access` for the three tunnels, the membership gate `verify_server_access`
for the SSE stream, nothing more for the dashboard socket (`SessionRecheck::PlatformAdmin`: its only
gate is the platform-admin flag, see the next paragraph but one). A 403 or 404 ends the session (a WebSocket is dropped with no close
frame, an SSE body simply ends, no final event); any other answer (a failed lookup, a 500, a 503)
keeps it and logs a warn. How many such ticks in a row are kept is bounded for a NON-administrator
since VEZHA-214 (`SESSION_UNANSWERED_TICK_LIMIT`, default 5, 0 = no bound, start-up refuses a value
above 1440; an answered tick resets the count; see "The outage grace" below); a tick that gets no
answer at all is bounded in time, see below. A demotion below Admin
ends a tunnel and does not end an SSE stream (membership only; it does redact the command lines of an Admin-level stream from the next event, VEZHA-215). `LookupFailure` is how the one
gate ladder tells the two worlds apart: a request gate folds a failed membership lookup into "no
access" (`Deny`, as always), the watchdog asks with `Surface` and gets a 500 it can keep. Without
a business database the same gates read the in-memory store.

*The platform-admin flag (VEZHA-219).* A session captured with `AuthContext::is_admin` is held by the
platform-admin flag, wholly (the dashboard socket) or in part (a tunnel or a live-telemetry stream of a
server of a cluster the user is not in: the gates let `is_admin` through). It used to outlive the flag:
the tick asked the status and the gate with the `AuthContext` captured at the upgrade, so a platform admin
demoted but not blocked kept the dashboard and every root tunnel until they closed it (reproduced on the
integration tip `a3e051f` by the four real-socket tests below, all red there). The tick now reads the STORED
`app_users.is_admin` in the same statement as the status (`read_account_standing`; the in-memory mode reads
the store's user): the dashboard ends at the next tick once the flag is not true; a tunnel or stream is asked
its gate AGAIN as a non-admin (`current_authority`), so a user who is also the Owner or a member of the
cluster keeps what the cluster gives (an Owner passes the Admin gate, a Viewer does not) and anyone else is
refused and ends; a session captured WITHOUT the flag never reads it (a flag set later gives it nothing); a
user with no stored row holds no platform authority. A tick that cannot get an answer keeps the session as
for any other revocation (503, `SESSION_TICK_TIMEOUT`). No extra query: the flag rides on the status
statement. **The bound, stated plainly:** the stored flag is written only by the demotion route
(`update_user_role`, at once) and by an authenticated request of THAT user whose token's admin verdict is a
decision (`ensure_oidc_user_db` / `ensure_oidc_user_in_memory`, VEZHA-213: an `Unknown` verdict writes
nothing, nor does a token without `realm_access.roles`, see the TL decision below), so a platform admin whose role is withdrawn only in the identity provider, and who makes no further
request, keeps their sessions until the flag is written; and the identity provider stays the authority of the
flag (VEZHA-84: the route now changes the role in Keycloak first; a token issued before the change still carries the old role, so that request
undoes the flag until the token is refreshed, pinned in `http_characterization_admin_tests.rs`). Proof: `ws_platform_admin_recheck_tests.rs`
(the table on both storage paths, the real watchdog on a paused clock, a blackholed database), and in
`http_characterization_streaming_tests.rs`: `a_platform_admin_demoted_through_the_route_loses_the_dashboard_and_the_tunnels_of_a_foreign_cluster_at_the_next_tick`,
`a_platform_admin_whose_next_request_carries_no_admin_role_loses_the_dashboard_and_the_tunnels_at_the_next_tick`,
`a_cluster_owner_who_is_also_a_platform_admin_keeps_the_terminal_when_demoted_and_loses_the_dashboard`,
`sse_live_telemetry_of_a_demoted_platform_admin_ends_at_the_next_tick`,
`a_platform_admin_whose_token_cannot_be_verified_keeps_the_dashboard_and_the_tunnels`.
QA additions: a failed write of the flag is a failed request (`ensure_oidc_user_db` returns the error): nothing
is elevated, nothing is demoted, the open sessions go on until the write succeeds
(`a_failed_write_of_the_stored_flag_ends_nothing_and_elevates_nobody`); a demotion that the admin's own next
request undoes before the tick ends nothing (`a_demotion_undone_by_the_next_request_of_the_admin_before_the_tick_ends_nothing`,
`*_a_demotion_undone_before_the_tick_ends_nothing`); a crowd of sessions of one demoted admin all ends at one
tick (`*_every_session_of_one_demoted_admin_ends_at_the_same_tick`); a grant holder keeps tunnel and stream
(`db_a_demoted_platform_admin_holding_a_grant_keeps_the_tunnel_and_the_stream`). Not in scope and by design: the
static `PROMETHEUS_BEARER_TOKEN` (a synthetic admin with no stored row) is accepted by the scrape routes only,
none of which is a session; every WebSocket and SSE route authenticates through `require_user_from_token`, so
that token is refused at the upgrade (401, checked on the real stack).

*TL decision on the QA minor: who may write the stored flag.* The flag follows the last request of the
user whose token carries a DECISION, whatever client sent it, and the QA found the hole in that: a token of the
same user from a narrower-scope client (a CLI or service client of the realm whose scope leaves the realm roles
out) has no `realm_access.roles` at all, was read as "not an admin" (`NotAdmin`) and demoted the stored flag, so
the dashboard and tunnels only the flag held would end at the next tick, until a request with the role wrote it
back. Now a token that carries NO `realm_access.roles` claim is `AdminVerdict::NoClaim`: not elevated for its
own request (fail closed, as ever), and not a decision, so nothing is written (`decided()` is `None`, like
`Unknown`); it neither demotes a stored admin nor promotes anyone, and a first login through it creates an
ordinary user. Only a token that carries the role list may write the flag: with `platform-admin` in it, promote;
a list that is there and lacks it, demote (`verifier_is_silent_for_a_token_without_the_realm_role_claim`,
`app_in_memory_a_token_without_the_realm_role_claim_neither_demotes_nor_promotes`,
`db_a_token_without_the_realm_role_claim_neither_demotes_nor_promotes`, and on real sockets
`a_token_without_the_realm_role_claim_does_not_end_the_sockets_of_a_platform_admin`: the silent token leaves the
dashboard and the tunnels open through two ticks, the role-list token then ends them). Keycloak always puts
`realm_access.roles` (at least the default roles) into a token of a client with the realm-roles scope, so a real
withdrawal at the identity provider still arrives as a role list without the role and still demotes. **The
residual, stated plainly:** a client whose scope FILTERS the role out but keeps `realm_access` (a role list that is
present and lacks `platform-admin`) is indistinguishable from a real withdrawal and still demotes; that is the
identity provider's mapping, to be fixed there (give such clients the same role scope or no realm roles at all).
The other `NotAdmin` causes of VEZHA-213 (bad signature, expired, wrong issuer, no `kid`, a `kid` the key set does
not publish) are unchanged: a token the userinfo endpoint accepted and our own check refused still writes
`false`.

The HISTORICAL-metrics SSE stream (`stream_historical_metrics`, one query per hour of history) is
cut by the same watchdog (VEZHA-220), with the Admin gate it is let in by
(`require_server_cluster_admin_db`; `SessionRecheck::RemoteControl` repeats its decision, pinned for
every kind of caller by `db_the_historical_gate_and_the_recheck_that_cuts_its_stream_agree`), so a
member removed, blocked, deleted or demoted below Admin while a long history streams is cut at the
next tick: the body ends with no further chunk and no `done` event (a client can tell a cut history
from a finished one). The tick is a separate future of the body (polled with the stream by `take_until`, not spawned: it is dropped with the body when the client leaves), never per chunk, and reads the
business pool while the chunks are read on the metrics pool: a long history never holds the
connection a tick needs. A tick that gets no answer keeps the stream, as for the live stream. The
tests (`sse_historical_stream_*` in `http_characterization_streaming_tests.rs`) make the history 200
hours long and HOLD it half way with a gate in the metrics stand-in (`metric_samples_1m` becomes a
view that waits at a gate the test opens), so they can change the rows behind a half delivered
stream and jump the clock past a tick.

The watchdog cancels the relay future, which therefore never reaches its tail. Two things used
to be lost with it and are kept by construction (VEZHA-139 QA): the STOP command of the session
(`AgentStopOnDrop`, armed after the start and disarmed after the normal stop: the agent no
longer keeps the shell, the desktop capture or the exec process of a revoked user; local stream
and NATS), and the `TerminalClose` audit row (the watchdog wraps only the relay in `ws_terminal`,
the audit rows around it run in any case). Proof: `tunnel_watchdog_stops_the_agent_side_session_and_closes_the_audit_trail`
(local) and the stop messages asserted at the end of `tunnel_watchdog_ends_a_nats_tunnel_of_a_member_removed_from_the_cluster`.
The other half, that a NORMAL end sends the stop exactly once (the stop that ends the relay disarms
the guard, or the same stop goes out a second time from its `Drop`), is counted in the client-close
tests of the three local tunnels and in `tunnels_to_an_agent_on_another_node_ride_nats_with_the_same_framing`.

The decision is a table in `src/ws_session_recheck_tests.rs` (every user kind against every
change: removal, demotion, promotion, deleted server, moved server, blocked, deleted, grant
withdrawn, on the store and on Postgres with and without the legacy grants table; the answers of
the gate that are not refusals; a gate table that cannot be read keeps the session; the real
watchdog on a paused clock; an outage then a revocation). The wiring is proved end to end in the
streaming suite (`tunnel_watchdog_*`, `sse_live_telemetry_*`: real sockets, rows changed behind
an open session, the clock jumped past one tick). A test that asserts a session is STILL open
waits a bounded real time after the tick (`tick_and_settle`): the jump of the clock returns before
the watchdog's queries have, so without the wait such a test proves nothing (a mutation that
made the SSE gate an Admin gate survived the first version of the stream test). Query cost of
one tick per open session: platform admin 2, Owner 4, Admin member 6, grant holder 7 (SSE: 2, 3,
4); all primary-key or two-column lookups on one pooled connection.

#### A tick that gets no answer (VEZHA-218)

A database that REFUSES a connection fails a tick at once; one whose packets are DROPPED (a
firewall, a dead route, a failed-over node) fails nothing: the socket stays open and a statement
is never answered. Before VEZHA-218 such a tick waited for the operating system on the pool's one
shared connection (minutes), the watchdog loop waited with it, and a revoked session outlived its
revocation (reproduced: through `FaultyPostgres::blackhole` a tick was still waiting after 25 s,
and a revoked tunnel was still open 15 virtual minutes later and after the network healed). Now
`session_tick` is `session_tick_within(SESSION_TICK_TIMEOUT)` = 10 s (shorter than the 60 s
interval) around the whole tick, connection acquisition included; expiry is a 503: the session is
kept, one warning per stalled connection (not per open session), the next tick asks again. The
cancelled tick leaves the shared connection behind a request that may never be answered, so
`PgPool::mark_stalled` condemns it and the next `get()` replaces it (an answered connection, even
with an error, is never replaced; a refusal is not a stall): the first tick after the network is
back asks on a fresh connection and closes a revoked session. The pool hands out a share of its
connection (`PgConn`, an `Arc`), not a read guard of a lock, so the replacement never waits for
the application's own statements that are stuck on the old connection (with a guard held for the
length of a statement, one stuck HTTP request would hold the revoked session open). The 10 s bound is the 10 s connect
bound of `POSTGRES_CONNECT_TIMEOUT`: a reconnect the database does not answer is cut by the
earlier of the two. The number of such ticks in a row is bounded for a non-administrator by
VEZHA-214 (see "The outage grace" below).

**The outage grace (VEZHA-214; the owner has not decided: the conservative default, changeable).**
The watchdog counts the CONSECUTIVE ticks of a session that could not ask the database (the account
status unreadable, a failed lookup in the gate, the tick's own 10 s bound run out). At
`SESSION_UNANSWERED_TICK_LIMIT` (environment variable, default 5 = about 5 minutes of outage) the
session of a NON-administrator ends with a warn line (setting, user, count); an answered tick resets
the count. `0` turns the bound off (the behaviour before VEZHA-214), a value above 1440 stops the
start-up. Administrators are exempt (their tunnels are the repair terminals of the outage), decided
from what the session already holds and never from a query that could fail in the outage
(`SessionRecheck::holds_admin_authority`): the dashboard socket, every tunnel and the historical
stream (the Admin gate admits platform admins, cluster Owners, Admins and grant holders only), a
platform admin's live stream, and a live stream that shows full command lines (re-read at each tick);
a Manager's or Viewer's live stream is not exempt. The exemption is the authority of the upgrade, as the last tick
that could ask left it: a demotion during an outage applies at the first tick that can ask, and a
platform admin whose flag an answered tick found withdrawn (a Viewer or Manager member who was
only a platform admin by the flag, whose stream the membership keeps) is an ordinary member for the
count from then on (`TickOutcome::admin_withdrawn`; an Owner or Admin member keeps the cluster's own
exemption). The live-telemetry stream
(VEZHA-139) and the historical stream (VEZHA-220) run the same watchdog, so both get the bound.
Tests: `src/session_grace_tests.rs` (the counting table, the setting's bounds, the configuration,
who is exempt, the real watchdog on a cut database),
`ws_platform_admin_recheck_tests` (QA: the withdrawn-flag report of a tick and the exemption that
ends with it, also against the real Postgres) and, against the real Postgres,
`ws_session_recheck_tests::db_unanswered_ticks_end_a_members_session_at_the_limit_an_answer_resets_and_admins_stay`.

Tests, all in `src/ws_session_recheck_tests.rs`: plain tier on `FaultyPostgres::never_answering_a_query`
(`a_tick_that_gets_no_answer_gives_up_within_its_bound_and_keeps_every_kind_of_session`,
`the_tick_bound_is_named_and_a_refused_connection_does_not_wait_for_it`,
`a_connection_that_stalled_a_tick_is_replaced_and_one_that_answered_is_kept`,
`a_statement_stuck_on_a_stalled_connection_does_not_hold_back_its_replacement`,
`sessions_that_wait_on_the_same_stalled_connection_log_one_warning`,
`the_watchdog_gives_up_on_a_tick_nobody_answers_and_asks_again_at_the_next`: both wrappers, paused
clock, production bounds); database tier through a blackholing proxy
(`db_a_blackhole_cannot_hold_a_removed_admins_tunnel_past_the_first_tick_that_can_ask`, the same
for the stream, `db_a_cancelled_tick_then_the_heal_ends_the_removed_session_on_a_new_connection`
on the same pool); the endpoint itself in `db_fault_harness.rs`.

QA of VEZHA-218 (same file, plus the streaming suite): a tick condemns the connection it ASKED,
not the one the pool holds when it gives up (`TICK_CONNECTION`, a task-local that `PgPool::get`
fills inside the tick; `mark_stalled(asked)` is a `fetch_max`, so a late report about a replaced
connection neither condemns its replacement nor takes a newer condemnation back). Plain tier
(`FaultyPostgres::never_answering_a_query`, `answering_after_release`, `refuse_new_connections`):
`a_report_about_a_replaced_connection_does_not_condemn_its_replacement`,
`a_tick_that_gives_up_on_a_replaced_connection_leaves_the_new_one_alone`,
`callers_that_find_the_connection_lost_share_one_reconnect` (32 callers, one reconnect),
`a_failed_reconnect_leaves_the_pool_usable_and_the_next_get_recovers`,
`many_sessions_on_one_stalled_connection_cost_one_reconnect_and_one_warning_per_round` (24
sessions),
`an_answer_just_inside_the_bound_is_not_a_stall_and_none_just_after_it_is` (the production bound,
a paused clock: an answer at 9 s keeps the connection, none at 11 s condemns it). Database tier
(`characterization::build_database_app_behind_faults`: the real router, real sockets and the fake
agent behind a `FaultyPostgres::forwarding` endpoint):
`db_a_blackhole_cannot_hold_the_real_sessions_of_removed_users_past_the_first_tick_that_can_ask`
(a removed Admin's terminal WebSocket, a blocked member's live-telemetry SSE stream and a blocked
platform admin's dashboard WebSocket, an ordinary request stuck on the dead connection and one
after the heal) and
`db_a_statement_in_flight_does_not_keep_a_revoked_session_past_the_second_tick_and_is_not_cancelled`
(a table lock holds an ordinary request in flight on the shared connection: the tick behind it
gives up, the next one ends the session on the new connection, the request completes after the
lock is released).

Decisions of the TL review of VEZHA-218 (what the design does NOT do, on purpose):

- A connection a tick gave up on is condemned even if it is still open, and when the replacement
  cannot be made (the database refuses, or does not answer) every caller gets the pool's error
  (`0x00090001`, an HTTP 503 "database temporarily unavailable" with `Retry-After`; a 500 before VEZHA-214) instead of the old connection. A condemned connection is suspect by
  definition: a statement on it may never be answered (the very case that condemns), and a caller
  answered with that error at once is better served than one that hangs on a dead socket for as long as
  the operating system takes. Callers that queue on a reconnect that FAILS share its failure
  (`PoolHealth::connect_failures`, `callers_that_wait_for_a_reconnect_that_fails_share_its_failure`):
  against a database that does not answer an attempt lasts the 10 s connect bound, and attempts made
  one after the other would serve the last caller minutes late.
- The 10 s bound also discards a slow answer that would have come: a tick that takes longer than
  10 s keeps the session, so a database that is merely very slow (every tick over 10 s) keeps a
  revoked session open for as long as it stays that slow, where the late answer used to close it.
  On a healthy database a tick takes milliseconds, so this is an outage case, bounded for a
  non-administrator by the outage grace of VEZHA-214.
- The tick re-check covers the terminal, VNC and docker-exec WebSockets, the live-telemetry SSE
  stream, the HISTORICAL-metrics SSE stream (VEZHA-220: it used to have no watchdog at all) and
  the admin dashboard socket.
- Only session ticks condemn a connection. With no open session, an ordinary request behind a dead
  socket still waits for the operating system (as before VEZHA-218; a session tick is the only
  caller that gives up on a statement).

#### What a revoked user sees, and when (VEZHA-221)

- **Latency: up to 60 s while the database answers; during a database outage until the next tick
  that can read the status.** A revocation (removed from the cluster, blocked, deleted, demoted below
  Admin for a tunnel, server deleted; VEZHA-139, 218, 219, 220) takes effect at the NEXT watchdog
  tick, so the session lives up to `WS_REAUTH_INTERVAL` (60 s) after the change in the database while
  the database answers. While ticks get no answer a non-administrator's session ends after
  `SESSION_UNANSWERED_TICK_LIMIT` ticks in a row (5 by default), an administrator's stays until a tick
  can read the status (VEZHA-214). A new upgrade or request is refused at once; only the session that
  was already open waits for its tick.
- **No signal on the wire (known limit).** The backend ends a tunnel by dropping its socket (no close
  frame, so the browser reports a plain 1006) and ends an SSE body without a final event. A final
  "access revoked" close frame or event was considered and NOT added: the socket is moved into the
  session future that the watchdog drops (`run_ws_with_session_watchdog`), so a frame needs the relay
  of three tunnel kinds restructured to hand the socket back, and the SSE stream ends through
  `take_until`, which has no place for a last event. That is not tiny, so it stays a documented limit.
  Swagger does not describe it (it is generally stale).
- **So the browser asks (frontend, `core/services/access-probe.ts`).** After a socket of the terminal,
  VNC or docker exec ends, `WebSocketService.connectReconnecting` (option `accessProbeUrl`) sends ONE
  authenticated `GET /api/clusters/{cluster}/servers/{server}` before the next reconnect, at most once
  per 15 s while upgrades keep failing and never while one is in flight. That route runs the
  membership gate of the live-telemetry stream (and `require_user`, which refuses a blocked or
  deleted account), so a 403 or 404 WITH A JSON BODY (the backend's `ApiError`; an HTML 403/404 of a
  proxy is no verdict) means access was revoked: the socket stops for good and the page says so
  (`accessRevoked.*` in the i18n files, `en` and `uk`; other languages fall back to `en`). A network
  error, a timeout (5 s) or 5xx is no verdict and the bounded, jittered 0.5 s to 5 s reconnect
  ladder goes on. A 401 (the idle access cookie had expired, the refresh runs only with the next
  reconnect) is no verdict either, but arms ONE more probe right after that refresh, without waiting
  out the 15 s; a second 401 does not chain. Only a socket that delivered a frame lifts the 15 s gap
  (a server that accepts and closes at once must not cost one probe per cycle). After the revoked
  state there is no reconnect button: the user reloads the page once access is back (the banner
  says so). The container list, process list, service list, web stats and stream web do the same
  once per page when their `EventSource` ends CLOSED (shared `ClosedStreamExplainer` in
  `core/services/closed-stream-explainer.ts`), before choosing between the revoked card and the
  licence error (a probe that does not say revoked keeps the licence message). Known limit
  (pre-existing): if the SSE was refused with 401 (an idle tab whose access cookie expired and was not
  refreshed), the probe answers 401 too, no verdict, and these pages show the licence error; reloading
  the page fixes it.
- **Limit of the probe.** The tunnels use the Admin gate and the probe the membership gate, so a user
  who was only DEMOTED to Manager or Viewer still reads the server: the probe says "accessible", the
  terminal keeps reconnecting with the ladder (the upgrade is refused 403 each time) and shows the
  old "[disconnected, reconnecting...]". A probe of the Admin gate itself would need a cheap GET behind
  `verify_server_admin_access`; the only one today (container logs) round-trips to the agent. The
  integrity page has a licence error but no `EventSource`, so it has nothing to explain.

### HTTP characterization suites (VEZHA-44, VEZHA-45, VEZHA-46)

Pin what the router answers today (status, selected headers, body) as
reviewable text files, so a refactor that changes a response fails a test with a
readable diff. Parts (all test-only, `cfg(test)`):

| File | What |
|------|------|
| `src/http_harness.rs` | `TestApp` (moved from `oidc_stub.rs`, which re-exports it), `TestRequest`, `HttpResponse`; documents the client-IP, rate-limit and CSRF facts the harness is built around. Builder options for suite 2: a metrics database stand-in and an agent binary directory |
| `src/snapshot.rs` | `Normalizer` (UUIDs, timestamps, dates, JWTs, opaque tokens, the stub origin -> placeholders; secret-named keys such as `otp`; ids a fixture NAMED -> `<label>`; keys sorted; header allowlist; cookie values dropped), `render` / `render_named`, line diff, `check_snapshot` / `verify_snapshot` / `assert_snapshot` |
| `src/characterization.rs` | the reusable runner: case DSL (`Case`, `case()`, `Who` actors incl. the cluster roles, `Creds`, `Idp`, `Env`, `Db`), `Matrix`, `Suite` (a suite as data), `run_suite`, the shared guards, `inventory_routes()` (the ONLY adapter to the route inventory), the deferred route groups |
| `src/http_characterization_tests.rs` | suite 1, `health_auth`: health/infra + `/api/auth/*`; its header lists the route groups, what is deliberately not covered |
| `src/http_characterization_clusters_tests.rs` | suite 2, `clusters_servers`: cluster and server management; its header states the in-scope predicate, `UNCOVERED_BEHAVIOURS` the branches that cannot run, `PINNED_QUESTIONABLE` what looks wrong; dedicated tests for the licence rules of VEZHA-73 and, since VEZHA-138, for the audit-log role gate (Owner and Admin only: the ladder on both storage paths, a denied read runs no audit query, a grant holder) and, since VEZHA-197, for the Admin role of the join and reconnect OTP routes (both storage paths, nothing written by a refusal, the role of the server's own cluster) |
| `src/http_characterization_admin_tests.rs` | suite 3, `platform_admin`: the 31 request/response routes under `/api/platform-admin/*` (the dashboard WebSocket is owned by suite 5, `streaming`); its own database world (`seed`: the suite-2 fixture plus a second platform admin, geo blocks, paused / cancelled / deleted licences, a fourth server and assignments that exercise every licence filter, customers whose list orderings differ per column), 223 cases and 33 matrices, the Keycloak admin-call cases, dedicated tests for what a snapshot cannot express; `UNCOVERED_BEHAVIOURS` (TimescaleDB, service-account Keycloak client ...) and `PINNED_QUESTIONABLE` |
| `src/http_characterization_alerts_tests.rs` | suite 4, `alerts` (VEZHA-47): the 41 routes of alert rules and groups, process favorites, incidents, notification channels (and the email / Telegram verification flows), and the forensic-report and directory-integrity proxies to the agent; its own database world (`seed`: the suite-2 fixture plus rules, groups, favorites, incidents of every state, channels, two stored email codes), 272 cases and 43 matrices, dedicated tests (incident lifecycle on the production code path, the email code flow, the poller's link flow, the verify-otp attempt limit of VEZHA-102: five guesses per code, then 429 `0x00060018` (the same for the right code as for a wrong one) until a new send-otp, exact under 40 concurrent connections, the abuse caps of VEZHA-201: 20 database tests and 2 plain tests, see "Email verification abuse caps" below, ...); `UNCOVERED_BEHAVIOURS` and `PINNED_QUESTIONABLE` |
| `src/http_characterization_streaming_tests.rs` | suite 5, `streaming` (VEZHA-48): the 12 routes that need an agent in the hub, a real WebSocket upgrade or a streamed body (live-telemetry and historical-metrics-stream SSE, services, docker, the terminal / VNC / docker-exec tunnels, the platform-admin dashboard socket); 146 snapshots (133 cases, 13 matrices), 181 dedicated tests for what a snapshot cannot say (bytes, directions, closes, timings; counted as the 191 tests of the file (`--list`, measured at the TRAIN 1 gate of 403d8c2) less its two snapshot tiers and eight structural guards, and including the dedicated tests of the suite-4 integrity and forensic routes, see "Suite 5" below), `UNCOVERED_BEHAVIOURS` and `PINNED_QUESTIONABLE`; see "Suite 5" below |
| `src/grpc_ingress_tests.rs` | suite 6, `grpc` (VEZHA-49): the gRPC services `Enrollment` (JoinWithOtp, ReconnectWithOtp, MintCert) and `AgentControl` (AgentStream) on the real servers over loopback, with the raw fake agent; 20 snapshots (160 matrix rows), 58 tests (50 need the database), a method inventory guard, `UNCOVERED_BEHAVIOURS` and `PINNED_QUESTIONABLE`; see "Suite 6" below |
| `src/socket_harness.rs` | the real-socket tier: the same router served by `axum::serve` on `127.0.0.1:0`, an HTTP/1.1 client, an SSE reader and a WebSocket client; see "The real-socket tier" |
| `src/fake_agent.rs` | an agent that connects to the REAL ingress gRPC server and registers with the hub exactly as a real one; see "The fake agent" |
| `src/agent_hub_tests.rs` | (VEZHA-153) the ownership rule of the agent hub's registrations, no database and no sockets, 79 tests in every `cargo test` (14 of VEZHA-153, 24 of VEZHA-175 (see "Evicting a replaced stream"), 7 of its TL review (the streams the breaker refused are told when the owner ends) and 6 of its QA (the viewer counts of a server survive an eviction and the next viewer reaches the new stream, a storm of 1000 registrations, 50 servers replaced at once, two servers swapping ids, three stalled agents evicted in a row, the breaker memory for 100 000 servers), 12 of VEZHA-199 on the tunnels of a stream, 5 of its QA and 11 of its TL review, see "Closing the tunnels of an ended stream"): `register` returns a generation, a stream's cleanup `deregister_if_current` removes the registration and the telemetry only while the registration is still that stream's (an old stream ending after the agent reconnected changes nothing; every order of three overlapping streams; every one of the 2520 interleavings of four streams checked against a reference model; the old stream ending before the new one registers; another server's generation), the replaced registration's sender is released, two tests that a send waiting for room in one agent's full channel (a command, a config update) does not stall the other servers of the hub, and three stress tests on a multi-thread runtime, no sleeps, each under one 60 s timeout so that a deadlock fails instead of hanging (stale cleanups against a newer registration, a cleanup racing the registration that replaces it, many streams registering and ending at once). The same scenario through the real ingress is `a_reconnecting_agent_stays_online_when_its_old_stream_ends` and its two neighbours in suite 5; they wait for `AgentHub::stream_cleanups` (a `cfg(test)` counter of finished stream cleanups), because the cleanup of a replaced stream changes nothing a test could otherwise observe |
| `src/mail_stub.rs`, `src/nats_stub.rs`, `src/redis_stub.rs`, `src/telegram_stub.rs` | in-process stand-ins for the outbound dependencies (SMTP, NATS, Redis, the Telegram Bot API), see "Outbound stubs" below |
| `src/alert_pipeline.rs` | runs the REAL alert evaluator worker (`alert_eval::run`) on the NATS and Redis stubs, so a test can play "an agent reported telemetry" |
| `src/telemetry_ingest.rs`, `src/telemetry_ingest/tests.rs`, `src/grpc_ingress_tests/telemetry_ingest_tests.rs` | (VEZHA-172) the ingress validation of agent telemetry and its tests: the pure rules (`filter_metrics`, `SequenceGuard`, `TokenBucket` with an injected clock) as plain unit tests, and the same rules through the real stream, hub, NATS stub, alert evaluator and metrics database (database tier); see "Telemetry validation at the ingress" |
| `src/grpc_modes/agent_frames.rs`, `src/grpc_modes/agent_frames_tests.rs`, `src/grpc_ingress_tests/agent_frames_tests.rs`, `src/grpc_modes/agent_frames_tests/qa.rs`, `src/grpc_ingress_tests/agent_frames_tests/qa.rs`, `src/grpc_modes/policy_loop_bound_tests.rs` | (VEZHA-173) the frames of the agent stream that nothing consumes (counted), the bounded `last_seen_at` refresh of a stream and the status of an unreadable message: the rules against a pool on a fake database (plain tier) and the refresh through the real stream with a trigger counting the statements (database tier); see "What the agent stream does with each frame" |
| `src/alert_eval/tests.rs`, `src/notify/tests.rs` | unit and database-level characterization of the alert evaluator and of the notification worker / Telegram poller (child modules, so they reach the private functions) |
| `src/channel_config.rs`, `src/channel_config_tests.rs`, `src/channel_config_route_tests.rs`, `src/channel_config_qa_tests.rs` | (VEZHA-127) what a notification channel may be created with: the pure validation (type in any case, Email address, Telegram `chat_id`, the 8 KiB cap), its unit tests, and the route tests (plain tier and database tier, a mixed-case channel through send-otp); see "Notification channel validation" |
| `src/enrolment_otp_tests.rs` | the attempt limit of the join and reconnect codes below the Enrollment service (VEZHA-165): the constant, the constant-time comparison (a source check that the enrolment path calls `constant_time_eq`, and one that the helper has no early exit besides its length check), the attempt statement taken from 40 separate connections at once (exactly five are given the code), the same while the mint statement keeps resetting the row, and the `warn!` (subject and count, never a code); see "Join and reconnect code attempt limit" |
| `src/grpc_modes/db_outage_tests.rs` | (VEZHA-182, child module of `grpc_modes` so it reaches `db()`, `ca()` and the bootstrap token) what the unauthenticated gRPC paths answer when the business database cannot be reached, 9 tests in every `cargo test`, no database: on a pool whose connection is dead and whose reconnect is refused (`FaultyPostgres::cut`), `db()` and `ca()`, the three Enrollment methods and the AgentControl handshake over the REAL servers answer exactly `[0x000C0001] database unavailable` (gRPC code `Internal`, none of `ApiError`, `status:`, `code:`, `message:`, `host`, `port`, `Connection refused`, `Error {`, braces) and never the transient text the join retries on; the error is in the server log (once, at ERROR, read from the process-wide capture by a span marker); the sibling `db_status` (a live connection whose statements fail) keeps its fixed text and logs the database error; the CA initialisation site (`[0x000C0010]`) on a connection whose statements fail; a source scan of the production part of `grpc_modes.rs` (and, without any allowance, of every other production module `main.rs` declares) fails on any use of a `Status` constructor (`Status::<constructor>(..)`, the constructor as a function, `from_error`, `with_details`) whose text is not one plain string literal (allowed, as the exact call: `parse_uuid`'s field name only; the `0x000C0007` entry was removed by VEZHA-176), with a self-test of the scan (QA: char literals, concatenations, function-path forms, a widened allowed call) and a pin of the body of `db()`; see "Database unavailable on the unauthenticated gRPC paths" |
| `src/admin_server_licence_tests.rs` | (VEZHA-100) the licence `GET /api/platform-admin/servers` shows as a server's active one, 10 database-tier tests (one of them asks the list and the agent handshake loader about the same rows) and one plain test of the wait that keeps them clear of the database midnight, with dates relative to the database's `CURRENT_DATE`: a future (2099) assignment, a licence not yet started, an expired, paused, cancelled, deleted or deactivated one is not shown; a started one is shown with its level text, id and days remaining; the start-day boundary; past plus future assignment; see "Platform-admin server list: the active licence" |
| `src/cluster_fixture.rs` | the database world of suite 2 (9 users, clusters A/B/C, servers, licences, OTPs, incidents, invitations, audit rows) and the metrics stand-in |
| `src/licence_resolver.rs`, `src/licence_resolver_tests.rs` | the pure resolver of the licence an agent is told at the handshake (VEZHA-162): paused, not-yet-active, expired and unknown-level assignments do not licence, the highest level wins (ties: latest expiry), the expiry is the winner's; the date is an argument (the database's `CURRENT_DATE`). 27 plain tests (state table, level order, ties, every date boundary, unknown levels, clock, input order, and since VEZHA-100 the agreement of the server list with the check); the handshake and policy-refresh tests through a real database are `the_handshake_tells_the_licence_the_resolver_decides` and `a_licence_paused_while_the_agent_is_connected_stops_it_at_the_next_policy_refresh` in `grpc_ingress_tests.rs` |
| `snapshots/<suite>/<case>.snap`, `matrix_<name>.snap` | the recorded responses and role matrices |

Licence level spellings and the HTTP copies of the licence rules (VEZHA-162, QA round). One level parser
(`licence_resolver::parse_level_text`) serves the resolver and the HTTP validator `is_valid_license_level`:
`360`/`Level360`, `720`/`Level720` and `Total` entitle (the two spellings of a level are the same level; the
resolver tells `360`/`720`/`Total`, the bare form the UI compares), `Free` is known and entitles to nothing, any
other text is unknown and licenses nothing. The set `create_license` and `update_user_license` accept is
unchanged (`Total`, `Level360`, `Level720`, `Free`; the bare `360`/`720` are stored by the server-issue route,
which validates nothing, and by the UI). The agent handshake, the 30 s refresh, the licence-days metrics
(`compute_license_days`, the alert evaluator's `license.days_until_expiry`: nearest end among licences that
licence the server) and the HTTP effective level (the level shown in the server list and detail and the Total
gate `require_total_license`) all load the assignments with `grpc_modes::load_licence_of_server`. The admin
server list's licence subqueries were NOT swapped by that ticket (owner decision); VEZHA-100 has since made the
list judge the active licence by the entitlement check's predicate (see "Platform-admin server list: the active
licence", below), without ranking levels. The licence labels (`license_is_active_today!`) are still not swapped.
Read-only SQL for the owner to count the licence rows per level spelling in production (run it
on the business database yourself; nothing here runs it):

```sql
-- live licence rows per spelling, and how many of them are assigned to a server today
SELECT l.level,
       COUNT(*)                                                   AS live_licences,
       COUNT(*) FILTER (WHERE EXISTS (
           SELECT 1 FROM server_license_assignments sla
           WHERE sla.license_id = l.id AND sla.deactivated_at IS NULL)) AS assigned_to_a_server,
       COUNT(*) FILTER (WHERE l.paused_at IS NOT NULL)            AS paused
FROM licenses l
WHERE l.deleted_at IS NULL AND l.is_active AND l.end_date >= CURRENT_DATE
GROUP BY l.level
ORDER BY live_licences DESC;
-- any level outside {360,720,Total,Level360,Level720,Free} licenses nothing:
SELECT l.level, COUNT(*) FROM licenses l
WHERE l.level NOT IN ('360','720','Total','Level360','Level720','Free') GROUP BY l.level;
```

Behaviour changes of the Total gate (VEZHA-162, TL review; security-relevant, answers flip both ways on the
forensics and integrity routes behind `require_total_license`): a Total an admin PAUSED is now refused (403
`0x000D0032`, was 200); a Total whose assignment activates in the future is refused (403, was 200); an OLD Total
beside a NEWER 360 is admitted (200, was 403, because the newest row used to win whatever its level); a 360 alone
is still refused. The level shown in the server list and detail follows the same loader (`Level720` is shown as
`720`; a paused, not-yet-active or unknown-level licence shows no level). HTTP-level proof:
`the_total_gate_of_the_forensics_routes_follows_the_licence_the_handshake_resolves` in
`http_characterization_streaming_tests.rs`. The text of the 403 and the swagger are unchanged. The licence is
resolved only for an owner who may run agents (VEZHA-163: `resolve_server_policy` skips it for an owner who is out).
The licence-days metric (`compute_license_days`, `license.days_until_expiry`) still counts to the NEAREST end among
licences that licence the server; VEZHA-172's removal of any agent-supplied `license.*` metric stays in front of the
shared loader in `alert_eval::inject_license_metric`, and the stored value is the database's.

Owner decisions left open by VEZHA-162 (nothing here decides them): (1) whether the licence-days metric should
follow the WINNER's expiry, as the Welcome does, instead of the nearest end; (2) the admin server-list subqueries
still ignore start/end dates on purpose (the admin UI marks days <= 0 as danger and lists expired licences with
negative days) and were not swapped; (3) a `deactivated_at` set to a FUTURE date still deactivates at once (as
before; the resolver keeps it, a test row pins it); (4) widening `create_license` and `update_user_license` to
accept the bare `360`/`720` the server-issue route and the UI store is a contract change and was not made; (5)
`server_license_assignments` has no index on `server_id`: the licence query scans it (the old query did too, so it
is not worse); an index needs a migration and is out of scope here. The mode an unlicensed server gets is the
existing Ignore with reason `LicenseExpired` (the agent reads only the ingest mode).

```powershell
cd rust-backend
cargo test -p vezha-backend http_characterization          # compare (no database)
cargo test -p vezha-backend -- --ignored http_characterization   # + database cases (VEZHA_TEST_DATABASE_URL)
$env:VEZHA_CASE = 'delete_server'                          # only cases / matrices whose name contains this
$env:VEZHA_UPDATE_SNAPSHOTS = '1'                          # record / accept a change ...
cargo test -p vezha-backend http_characterization          # ... then unset it and READ the git diff
```

How the runner behaves (details in the `characterization.rs` header):

- `VEZHA_CASE=<substring>` runs only the cases and matrices (a matrix is named
  `matrix_<name>`) whose name contains the substring; the variable is read once.
  The guards ignore it. Combine it with the update switch to re-record one case.
- Every selected case runs and ALL failures are reported together; a panic inside
  a case (a failed probe, an unwrap) is caught and reported like a mismatch.
- Database cases are `Db::Shared` (read-only: one fixture database per run) or
  `Db::Own` (a fresh clone of the template, seeded with the fixture, per case).
  A write request never shares a database, even when it is expected to be denied.
  Cases are order-independent and run concurrently (6 at a time; the runtime is
  single-threaded, this only overlaps database waits). The suite 2 database tier
  takes about 30-37 s on Windows (more under CPU load); suite 3 adds about 45-50 s
  (about 300 database clones: every write matrix cell has its own); suite 4 adds
  about 40 s alone (about 450 clones, plus the stubs); suite 5 adds about 16 s for
  its snapshot tier and runs its 181 dedicated tests beside it (the longest wait in
  any of them is the 15 s SSE keep-alive). The whole `--ignored` run (all suites
  and the other database tests, `--test-threads 8`) is about 110-120 s on the
  Windows development machine (977 measured at the train-4 gate of e62bd37, 1288 plain + 977 `--ignored`; 901 measured at the train-3 gate of 9d477b2, 1167 plain + 901 `--ignored`; 751 measured at the train-2 gate of d2e46ee, 1053 plain + 751 `--ignored`; 527 measured at the TRAIN 1 gate of 403d8c2, 755 plain + 527 `--ignored` = 1282 listed; 393 since the 2 database tests of the VEZHA-219 TL review (`db_a_token_without_the_realm_role_claim_neither_demotes_nor_promotes` and the real-socket `a_token_without_the_realm_role_claim_does_not_end_the_sockets_of_a_platform_admin`: a token with no `realm_access.roles` writes nothing); 391 since the 5 database tests of the VEZHA-219 QA (2 real-socket tests in `http_characterization_streaming_tests.rs`: a failed write of the stored flag ends nothing and elevates nobody, a demotion undone by the next request of the admin before the tick ends nothing; 3 in `ws_platform_admin_recheck_tests.rs`: a demotion undone before the tick, every session of one demoted admin ends at the same tick, a demoted platform admin holding an access grant keeps the tunnel and the stream); 386 since the 9 database tests of VEZHA-219 (5 real-socket tests in `http_characterization_streaming_tests.rs`: a platform admin demoted through the route loses the dashboard and the tunnels of a foreign cluster at the next tick, the same for a verified request without the role, a cluster Owner who is also a platform admin keeps the terminal and loses the dashboard, the live-telemetry stream of a demoted platform admin ends, an unverifiable token demotes nobody; 4 in `ws_platform_admin_recheck_tests.rs`: the flag table, a session captured without the flag, a user with no row, a blackholed database); 377 since the 8 database tests of the VEZHA-220 QA in `http_characterization_streaming_tests.rs` (a platform admin who is no member is kept across ticks with the whole history and cut when blocked; a history over before its first tick reaches a removed member whole, and the first tick comes a full interval after the start, not before; a tick at the last chunk keeps the whole history or leaves no `done`; two members, only the removed one is cut while both flow; removed and added again between ticks, and not revived after a cut; a client that leaves leaves no tick and no task behind); 369 since the 10 database tests of VEZHA-220 (`http_characterization_streaming_tests.rs`: a long historical stream held half way ends at the next tick when the member is removed, blocked, deleted, demoted to Manager or to Viewer, or when the server is deleted or moves to a cluster of no access; a member who keeps access gets the identical whole history across ticks and changes to other users, on the same business connection; a tick nobody answers keeps the stream and the first one that can ask ends it. `ws_session_recheck_tests.rs`: the route's Admin gate and the recheck that cuts its stream agree for every caller of the table); 359 since the 8 database tests of VEZHA-241 (dev 3 and QA 4 in `grpc_ingress_tests.rs` and `http_characterization_streaming_tests.rs`: a tunnel consumer stalled past the bound is closed and its agent carries on, the end of a stream stuck on its stalled consumer is cleaned up at the bound, a slow consumer that keeps reading keeps its tunnel, a terminal/VNC/docker-exec whose browser stops reading is closed at the bound and stopped once, a browser that keeps reading gets every frame once in order; TL 1: the steady-reader route test of the QA repro of D1); 351 since the 8 database tests of VEZHA-209 (dev 4: the audit rows of a server write, of an acknowledgement and of the terminal open and close store the trusted address and nothing the caller wrote; QA 3: the proxy entry kept whatever bytes and internal headers the handshake carries, the command rows, the socket peer without a trusted proxy; TL 1 in `client_ip_tests/tl.rs`: the audit row keeps the full IPv6 address the throttle keys on its /64); 343 since the 3 database tests of VEZHA-225 and its QA (forged host headers never reach the download URL the agent is sent, without a public base URL the upgrade is refused and the agent is sent nothing, only a caller who may upgrade hears about the missing base URL); 340 since the 2 real-router tests of the VEZHA-218 QA in `http_characterization_streaming_tests.rs` (a removed Admin's terminal, a blocked member's stream and a blocked platform admin's dashboard behind a blackholed database; a statement in flight on the shared connection); 338 since the 3 blackhole tests of VEZHA-218 in `ws_session_recheck_tests.rs` (a removed Admin's tunnel and a removed member's stream through a network that drops packets, and a cancelled tick then the heal on the same pool); 335 since the 2 TL database tests of VEZHA-213 in `auth_admin_sync_tests.rs` (a key set with no usable key never demotes a stored admin, a non-empty one that lacks the kid still does); 333 since the 7 database tests of VEZHA-213 and its QA in `auth_admin_sync_tests.rs` (a JWKS failure never demotes a stored admin, whatever the token claims, the whole life of one flag, an unverifiable first login, a userinfo failure, an unverified stored admin gets the outsider's answer on every route, a burst of requests during an outage never writes the flag); 326 since the creator test of the VEZHA-238 TL review in `pg_test_harness.rs` (`both_creators_refuse_a_server_with_fewer_connections_than_asked_and_make_nothing`: both creators obey the capacity verdict, with a need of the test's own); 325 since the sweep-wiring test of the VEZHA-238 TL review in `pg_test_harness.rs` (`a_cleanup_that_works_sweeps_the_databases_an_earlier_cleanup_could_not_remove`: the guard's own cleanup sweeps the process-wide list); 324 since the two capacity tests of the VEZHA-238 QA in `pg_test_harness.rs`: `a_real_server_with_fewer_connections_than_asked_is_refused_alike_to_every_caller`, `a_failed_read_of_max_connections_is_an_error_of_its_own_and_is_not_remembered`; 322 since the two cleanup tests of VEZHA-238 in `pg_test_harness.rs`: `removing_a_database_twice_or_one_that_never_existed_is_harmless`, `a_database_a_cleanup_could_not_remove_is_removed_by_the_next_sweep`; 320 since the TL test of VEZHA-231 in `grpc_ingress_tests.rs` (a connection lost in the cluster lookup after the counted code is one error and no retry); 319 since the 8 QA tests of VEZHA-231 in `grpc_ingress_tests.rs` (the attempt counter after a retry for a join and a reconnect, the failing server insert, the failing trial licence, a reconnect that dies in the redeem, parallel requests with a failing or a dying redeem, what the caller can tell, a lost answer through a relay); 311 since the enrolment-retry tests of VEZHA-231: 6 in `grpc_ingress_tests.rs` (a statement error and a constraint error after the server record are one error and one server, a connection lost after it is not retried and the pool recovers, a statement error in the code check is not retried, a connection that dies again on the retry is retried once only, the reconnect redeem takes one attempt); 305 since the licence-label test of the VEZHA-180 TL review: `the_licence_labels_of_the_web_api_follow_the_database_date_in_every_zone`, and the default-start test of `datetime_tests.rs` now runs in four zones; 304 since the atomicity test of the VEZHA-180 QA: `the_trial_licence_and_its_assignment_are_written_together_or_not_at_all`; 303 since the licence-clock tests of VEZHA-180: 3 more in `grpc_ingress_tests.rs` (a fresh enrolment and the day boundary in four database time zones, the policy refresh in two) and 1 in `alert_eval/tests.rs`; 299 tests since the call-cancelled test of the VEZHA-175 TL review; 298 since its refused-streams test (the refused streams are told to reconnect when the owner ends); 297 since the eviction tests of VEZHA-175: 2 more in `http_characterization_streaming_tests.rs` (the new stream untouched while the old one is evicted; the old sessions stopped before the notice, sockets closed), 4 in `grpc_ingress_tests.rs` (two live processes and the flap breaker, an unevicted older stream cannot publish, an evicted stream stuck on a stalled consumer, concurrent duplicates); 291 since the race test of the VEZHA-199 QA: 1 more in `http_characterization_streaming_tests.rs`; 290 since the tunnel tests of VEZHA-199: 6 more in `http_characterization_streaming_tests.rs` (tunnels of an ended stream close, tunnels of a newer stream stay); 284 since the TL review of VEZHA-201: 7 more in `http_characterization_alerts_tests.rs` (the +tag folding, the per-user daily cap, the stored code removed with its channel, the mail log by domain); 277 since the QA of VEZHA-201: 7 more in `http_characterization_alerts_tests.rs`; 270 since the email-verification abuse caps of VEZHA-201: 20 in `http_characterization_alerts_tests.rs`; 250 since the enrolment-code attempt limit of VEZHA-165: 8 in `grpc_ingress_tests.rs`, 3 in `enrolment_otp_tests.rs`; 239 since the whole-database refusal test of the VEZHA-197 QA, 238 since the OTP role tests of VEZHA-197, 232 since the id, service-name and tail tests of VEZHA-196, 226 since the agent-stop test of the VEZHA-139 QA, 225 since the session re-check tests of VEZHA-139, 203 since the container-logs role tests of VEZHA-141, 201 since the token-route test of the VEZHA-96 tech lead review, 200 since the missing-row test of the VEZHA-96 QA, 199 since the fail-closed status lookup of VEZHA-96, 198 since its pins, 193 since the refused-reply audit test of the VEZHA-104 tech lead review, 192 since the integrity and forensic role-gate and audit tests of VEZHA-104, 188 since their allowed-caller pins, 186 since the audit-log role tests of VEZHA-138, 183 since the re-arm race test of the VEZHA-102 tech lead review, 182 since the verify-otp attempt limit of VEZHA-102, 175 since its first pins, 173 since the VEZHA-153 reconnect tests, 171 since the role-gate tests of the VEZHA-137 QA, 169 since the service-control role tests of VEZHA-137, 167 since the licence-ownership tests of VEZHA-73,
  162 since the date-time tests of VEZHA-52 phase 3, 152 before: the suites' tiers, suite 4's and suite
  5's dedicated tests, suite 6's 50 database tests (about 9 s on their own at 8
  threads), the evaluator tests, the notification worker tests and the 10 database
  tests of `datetime_tests.rs`; 127-129 s
  measured at 8 threads, about the same at 16);
  the plain `cargo test` suite (1288 measured at the train-4 gate of e62bd37 after its gate fix, 1286 + the 2 VEZHA-144 inventory tests that the fix repaired; 1167 measured at the train-3 gate of 9d477b2; 1053 measured at the train-2 gate of d2e46ee; 755 measured at the TRAIN 1 gate of 403d8c2; 500 since the 2 plain tests of the VEZHA-219 TL review (`verifier_is_silent_for_a_token_without_the_realm_role_claim` and `app_in_memory_a_token_without_the_realm_role_claim_neither_demotes_nor_promotes`); 498 since the 3 plain tests of the VEZHA-219 QA in `ws_platform_admin_recheck_tests.rs` (the truth table of `current_authority`, a demotion undone before the tick, every session of one demoted admin ends at the same tick, on the in-memory store); 495 since the 5 plain tests of VEZHA-219 in `ws_platform_admin_recheck_tests.rs` (the flag table, a session captured without the flag and a user the store does not know, on the in-memory store; the real watchdog on a paused clock; a tick nobody answers keeps a platform admin's sessions); 490 since the source pin of the production connect bound in `db_fault_harness.rs` (VEZHA-228 QA: a test process connects with a 300 s bound so that a loaded database tier never meets its own, and the pin keeps the 10 s of a production build); 489 since the 26 plain tests of VEZHA-241 (dev 7 and QA 9 in `agent_hub_tests.rs`: the bound of a tunnel send, a stalled tunnel closed alone and its session stopped, a consumer reading inside each bound, the stop per tunnel kind, serial cost; TL 10: 7 in `tunnel_relay_tests.rs` (the real relay behind the real listener over loopback TCP: steady readers at 30, 50 and 100 frames/s, a browser that reads nothing, stalled tunnels closed together, the close frame, source pins), 1 in `browser_socket.rs` (the accepted socket carries `TCP_NOTSENT_LOWAT`), 2 in `agent_hub_tests.rs`); 463 since the 32 plain tests of VEZHA-209 (dev 18: the client-address rule with its unit and router tests; QA 10 in `client_ip_tests/qa.rs`: a byte outside plain text cannot hide the proxy entry, address forms, sixteen hops, cost bound, the real serve path with connect info, the internal header in every spelling, HTTP/2, the throttle over a real socket; TL 4 in `client_ip_tests/tl.rs`: the IPv6 /64 throttle key, rotation inside a /64, the no-peer warning, the production-without-a-count advice); 431 since the 20 plain tests of VEZHA-225 (dev 9: the public base URL and its start-up reading, the container-id validation of the NATS tunnel consumer; QA 5: URL spellings, production flag, header-read pin, the logged id; TL 6 in `agent_download_tests.rs`: the binary download streamed in chunks with its length and never read whole, the `.sfx` preference and the 404 cases, source pins against a whole-file read, the start-up checksums read in chunks, the start-up warning for a plain-`http` `PUBLIC_BASE_URL` in production); 411 since the shared-failure test of the VEZHA-218 TL review in `ws_session_recheck_tests.rs` (callers that wait for a reconnect that fails share its failure); 410 since the 6 QA tests of VEZHA-218 in `ws_session_recheck_tests.rs` (stale reports, one reconnect for many callers, a failed reconnect then the heal, one warning for 24 sessions, an answer just inside the bound); 404 since the 7 tests of VEZHA-218: 6 in `ws_session_recheck_tests.rs` (a tick nobody answers gives up within its bound for every kind of session, the bound constant and the refused connection, a stalled connection is replaced and an answered one kept, a statement stuck on the old connection does not hold its replacement back, one warning per stalled connection, the real watchdog on a silent database) and 1 in `db_fault_harness.rs` (the blackholed endpoint); 397 tests since the TL test of VEZHA-213 in `auth_admin_sync_tests.rs` (key sets with no usable key are Unknown and leave the cache alone); 396 tests since the 16 plain tests of VEZHA-213 and its QA in `auth_admin_sync_tests.rs` (the verdict of each error class, the JWKS cache after a failed fetch, the one warning and its throttle, the in-memory store through the router, a stale cache, a key set without the kid, concurrent verifications, the dashboard socket, every bodiless platform-admin route, the exchange and refresh-cookie answers); 380 tests since the five QA tests of VEZHA-238 in `pg_test_harness.rs` (an unreachable server is a connection error and no capacity message; a server with no free connection is explained; the leak line survives the capture of a passing test, with its child test; the gate script on canned logs); 375 since the five harness tests of VEZHA-238 in `pg_test_harness.rs`: the refusal of a server with too few connections, the pin of the two creators' capacity check, the pin of the scripts' `-c max_connections=100`, the retry helper, the cleanup that cannot connect; 370 tests since the 4 QA tests of VEZHA-231 in `grpc_modes/enrolment_retry_tests.rs` (the pool's refusal is answered at once, a closed connection whose reconnect fails, the SQLSTATEs of connecting and of the protocol, nothing of the class in the Display or the wire form); 366 since the 7 tests of VEZHA-231 in `grpc_modes/enrolment_retry_tests.rs` (the classifier against real driver errors, the retry policy with a counting step, a pin on where the retry sits); 359 since the scanner test of the VEZHA-180 QA (`the_pin_of_the_licence_paths_sees_code_and_only_code`: the source pin now blanks comments and literals, cuts the inline test module and looks for the identifiers `today`, `tomorrow`, `now_utc`, `unix_now`); 358 since the source pin of the licence paths of VEZHA-180; 357 tests since the TL review of VEZHA-182 (one more in `grpc_modes/db_outage_tests.rs`: the reconnect failure logs the connection error chain and never the connection string); 356 since the QA of VEZHA-182 (two more in `grpc_modes/db_outage_tests.rs`: the CA initialisation answer, the scan of the other production modules); 354 since the database-outage tests of VEZHA-182: 8 in `grpc_modes/db_outage_tests.rs`; 346 since the 7 tests of the VEZHA-175 TL review in `agent_hub_tests.rs`; 339 since the 6 QA tests of VEZHA-175 in `agent_hub_tests.rs`; 333 since the 24 tests of VEZHA-175 in `agent_hub_tests.rs` (the eviction, the stops before the notice, a full channel and a stalled agent that reads again within the bound, the telemetry guard with its race run one step at a time, the flap breaker, two stress tests, a source pin); 309 since the source pin of the start-command call sites of the VEZHA-199 TL review, 308 since the flag-before-close test of it, 307 since the first 9 tests of it in `agent_hub_tests.rs` (a registration closes the tunnels of the stream it replaces; a tunnel command goes to its own stream), 303 since the first 5 of them, 298 since the 12 tunnel tests of VEZHA-199 in `agent_hub_tests.rs` and the 5 of its QA (a stalled consumer, a guard and a panic, 50 servers), 281 before them, 276 before the five plain tests of VEZHA-201, its QA and its TL review) about 4 s.
- Under CPU load the in-memory tier used to fail on its `/metrics` cases (`health_auth/metrics_with_admin_token`,
  `_with_user_token`, and `_with_garbage_token` with `0x0001001D` in place of `0x0001001E`): 3 runs of 5 of the
  whole plain tier under 48 busy loops, on the base too (VEZHA-182 TL review). The cause is not the cases: the suite
  runs its 88 apps and identity-provider stubs on ONE thread, a request to the stub waits for the CPU among all of
  them, and the production bound of one call to the identity provider (the HTTP client built by
  `OidcConfig`, 10 s) turned a slow loopback answer into a transport error, which the code answers as `0x0001001D`
  (`reqwest` `TimedOut`, seen by a diagnostic print). `OIDC_HTTP_TIMEOUT` is 10 s in the binary and 300 s in a test
  process (`cfg(test)`): no test models an identity provider that never answers (`drop_connections` closes at once).
  The test `agent_hub_tests::a_receiver_that_reads_its_channel_closed_always_finds_the_flag_set` has its own 60 s
  starvation guard and still fires when the process gets a few percent of one CPU (`docker run --cpus 4` plus 48
  busy loops; not seen at 48 busy loops without a quota); the guard measures starvation of the process, not only
  a deadlock.
- Timing under load (VEZHA-228). The same overload (48 busy loops, two suites at once) failed a few more tests
  that read the state of a system in motion at a fixed moment, and each now observes the event instead:
  the end of a terminal round of `terminals_opened_every_few_milliseconds_...` (the relay tasks of the terminals
  register, start and close on their own, so the hub's tunnels, the open sockets and the shells the new stream
  was told to start are read again until they agree on two observations in a row, 30 s at most, and the hub's
  own part is pinned without time: the sweeps run inside `register` and the cleanup, so right after the
  cleanup the registry holds no more tunnels than the new stream starts in the end; a terminal closed although
  the new stream started its shell, or a shell started twice, now fails the round), the 300 rate rows of
  `telemetry_acceptance` (bounded by progress: 20 s without a new row, 180 s in all), the cadence of the
  dashboard (arrival to arrival over three intervals; a snapshot that cannot have been built before the new user
  was inserted must show the user, the bound being taken from before the handshake so that the reading of a snapshot does not enter it), the evaluator's rows in the incident test, the 59.5 s and 299 s inside
  edges of the cooldown tests in `alert_eval/tests.rs` (`World::inside_the_edge` repeats a check that took
  longer than its margin and found the incident outside), and the connect bound of `connect_postgres`, which
  is 10 s in the binary and 300 s in a test process (`cfg(test)`, pinned by the source in
  `db_fault_harness.rs` as the production value is no longer reachable from a test).
- Progress-based waits (train 2 fix slice for VEZHA-156 / 165 / 166). A wait on DB or network WORK is not a
  fixed bound: `socket_harness` has `until_progress` (observe a state; the text it reports changing is the
  progress), `join_with_progress` (every finished task is progress) and `await_with_progress` (one await,
  watching a probe), which fail after `NO_PROGRESS` (60 s) without a change or after `PROGRESS_CAP` (10 min) in
  total and say what they saw; `LOADED_STEP` (60 s) is the hang detector for ONE task whose work cannot be
  seen. They serve `wait_for_count` of the streaming suite (one probe connection per wait, not one per 25 ms
  poll), the joins of `race_joins` and `joins_held_at_the_write`, the calls of `EnrollmentClient` (a call
  waits while its server keeps answering calls: the last of 50 racing joins waits for the other 49) and the
  telemetry waits of the ingress suite. A wait whose subject IS a duration keeps `within`. The terminal audit
  order test sends the close while a backlog is queued that the product's own drain can write: the relay
  waits `TERMINAL_AUDIT_DRAIN_LIMIT` (30 s) for the queued rows at the end of a session and DROPS the rest
  (counted, logged), so 1500 rows queued at the close are lost on a host whose inserts take more than 20 ms
  each; the test now closes when the rows still to write fit in half of the drain limit at the rate seen so far.
- A case can list `probe(label, SQL)` count queries; they run on their own
  connection before and after the call and the snapshot records
  `label: before -> after`. This is how the multi-step writes that run without a
  transaction (server delete, cluster delete, member removal, licence
  assignment, and since suite 3 the platform admin writes) are pinned. A probe
  whose SQL starts with `@metrics ` runs against the metrics stand-in
  (`Env::Metrics`) instead of the business database.
- `{name}` in a case path, body or probe SQL is replaced by a fixture id (the
  names match the route parameter names: `{cluster_id}`, `{server_id}`,
  `{user_id}` = the Viewer, `{invitation_id}`, plus `{empty_cluster_id}`,
  `{other_server_id}`, ...). The snapshot keeps the symbolic path and shows ids
  in responses as `<owner>`, `<cluster-a>`, `<server-web>`.
- A matrix (`matrix_<route>.snap`) runs one route against the actors anonymous /
  platform admin / owner / Admin / Manager / Viewer / outsider / blocked /
  deleted: one line each with status, error code and message; in write matrices
  also `| db: <what changed>`. In-memory sweeps list every route against an
  anonymous and a plain user.
- Identity provider outages: `OidcStub::drop_connections()` (accept, then close
  at once) replaces stopping the stub; a refused loopback connect costs about
  2 s per attempt on Windows. Only NEW connections are dropped.
- The Keycloak ADMIN API (VEZHA-46): the stub also serves the master realm's
  token endpoint and `PUT|DELETE /admin/realms/{realm}/users/{id}` and records
  every call (`OidcStub::admin_calls()`: method, path, bearer, body). The
  backend's admin client reaches it through the issuer URL the test
  configuration already gives it (admin-user password grant; the
  service-account grant is not exercised). `case.kc(AdminMode::..)` sets the
  stub's behaviour (`Ok`, `TokenStatus(n)`, `UsersStatus(n)`, `RoleMappingStatus(n)` (VEZHA-84: the role lookup works, `POST|DELETE users/{id}/role-mappings/realm` answers n), `Unreachable` =
  the provider vanishes once the caller is authenticated; it assumes the first
  request of a fresh app) and makes the snapshot list the calls ("(none)" when
  a denied request must not reach Keycloak); a matrix built with
  `with_kc_calls()` shows `| kc calls: N` in every row.
- A suite names what its metrics stand-in holds (`Suite::metrics_note`); suite 3
  keeps ONE server's samples because `disk-usage` groups by server id in hash
  order and ids are random per run, so two servers would make its snapshot
  flip. `licenseDaysRemaining` (end date - today) is normalised to `"<days>"`.
- Guards (plain `cargo test`): every in-scope route is covered or listed as
  uncovered with a reason; suite 2 (`strict_coverage`) derives coverage from the
  cases and matrices it runs and requires a recorded success AND denial per
  route by reading the snapshot files; every case has a recorded file and every
  file a case; every inventory route belongs to exactly one suite or deferred
  group.
- Not covered in suite 2 and why: the legacy `cluster_access_grants` branch, the
  NATS relay of the upgrade route, the licence log with rows, TimescaleDB storage
  features; the full list is `UNCOVERED_BEHAVIOURS`. No in-scope handler calls
  Keycloak, SMTP or Redis (an invitation only inserts a row), so no stub for
  them was needed; the metrics database is a plain-Postgres stand-in.
- Suite 3 extras (QA round): a second guard requires, per route, a recorded
  401/403 from the DATABASE tier and from an authenticated caller (a case with a
  token or a non-anonymous matrix cell), because the anonymous in-memory sweep
  alone proves nothing about role checks; `assert_clean_environment` also rejects
  `VEZHA_TIMESCALE_RETENTION_DAYS` (the one variable the admin handlers read at
  request time) and is unit-tested through the pure `environment_problems`;
  `TestApp::builder().config_value(key, value)` feeds the production config
  reader one more setting (used to assert that `KEYCLOAK_ADMIN_PASSWORD` reaches
  the admin token request, with a placeholder asserted in code, never snapshotted).
- Suite 3 (`platform_admin`): every route has a recorded success and denial
  (anonymous 401, plain user / cluster roles / blocked / deleted 403, in
  matrices and cases) and `matrix_memory_*` sweeps run in the plain `cargo test`.
  Customer block / unblock / delete record the Keycloak calls and the failure
  paths (what stays behind in the database when Keycloak answers 500, refuses the
  admin token or is unreachable). TimescaleDB-dependent routes (disk usage,
  clear-metrics, vacuum-metrics) are recorded against the plain-Postgres
  stand-in and listed in `UNCOVERED_BEHAVIOURS` (needs the extension, VEZHA-31).
  `POST servers/{id}/clear-metrics` (VEZHA-90) answers like the sibling server routes: a
  malformed id is `400 invalid uuid` (0x00FF0006) and an unknown server `404 server not
  found` (0x0008003E; 0x0008003F without a database), both after the admin check and before
  any DELETE; a successful clear is a 204 and writes one `ServerMetricsClear` audit row
  (actor, caller address, the server, no metrics data; best-effort like every audit row).
  The snapshot `clear_metrics_invalid_uuid` replaced `clear_metrics_accepts_any_text_as_a_server_id`;
  the database tests `clear_metrics_*` and `clearing_an_existing_server_*` prove "no DELETE"
  with a sentinel row and a statement trigger that raises on any DELETE of `metric_samples`.
  The QA tests add: every spelling the UUID parser takes (simple, upper-case, braced, urn) clears
  and audits the canonical id; the row is read back through `GET /api/clusters/{id}/audit` by the
  cluster owner although the platform admin is no member of that cluster; and without a business
  database a server of the in-memory store is cleared (204, no audit row) and only it. Orphaned
  samples of a deleted server can no longer be cleared through this route (404).

  VEZHA-82 (slice A), THE AUDIT OF THE SERVER-SCOPED PLATFORM-ADMIN WRITES. Every successful write
  of a platform admin that changes ONE server's state writes exactly one `audit_log` row under the
  server's own cluster (the cluster stored on the server's row; `resource_type` `Server`,
  `resource_id` the server, the admin as the actor, the caller's address, metadata of ids and fixed
  values only), in the same ONE statement as the write (a data-modifying CTE, the shape of the alert
  writes of VEZHA-106: no `BEGIN` on the shared connection, the row exists if and only if the write
  changed a row, and a failing audit insert fails the write with the 500 and nothing written).
  Nothing is written for a refused, unknown, invalid or failed call (refusals are logged by
  `log_role_refusal`, VEZHA-226, never as rows). The routes and their actions (enumerated from the
  platform-admin handlers; the other `require_admin` handlers change a customer, a user, a licence
  by id or the platform, not one server): `PUT servers/{id}/block` `ServerBlock` (metadata `{}`);
  `PUT servers/{id}/unblock` `ServerUnblock` (`{}`); `PUT servers/{id}/ip-stick-mode`
  `ServerIpStickModeSet` (`{"enabled": <bool>}`); `POST servers/{id}/issue-license` `LicenseIssue`
  (`license_id`, `level`, `assignment_id`); `POST /api/clusters/{c}/servers/{id}/license-assignments`
  `LicenseAssign` (`license_id`, `assignment_id`; written by the attach of EVERY caller since
  VEZHA-194: see the VEZHA-194 paragraph below, VEZHA-82 wrote it only for a platform admin);
  `POST servers/{id}/clear-metrics`
  `ServerMetricsClear` (VEZHA-90, a best-effort row of `audit_server_write`, unchanged). A repeated
  block of a blocked server is a successful write and writes a row each time. The actions are
  free text in the column and the list route returns them verbatim: no enum, whitelist or filter
  needed a change, the swagger file documents no action enum (digest unchanged), and the frontend's
  audit list keeps its colour map with a default for any other action. Snapshots: `issue_license_ok`
  and `block_server_ok` record `audit_log rows 3 -> 4` (deliberately re-recorded, only that line);
  the tests are in `http_characterization_admin_tests/vezha82.rs`
  (`block_and_unblock_write_one_row_each_under_the_servers_cluster`,
  `the_ip_stick_mode_write_leaves_one_row_with_the_new_value_only`,
  `the_issue_leaves_one_row_naming_the_licence_its_level_and_the_assignment`,
  `every_successful_attach_leaves_one_row` (VEZHA-194, was
  `a_platform_admin_attach_leaves_one_row_and_an_owner_or_admin_attach_none`),
  `refused_unknown_invalid_and_failed_calls_leave_no_row`,
  `a_failing_audit_insert_fails_the_write_and_nothing_is_written`, and the plain
  `each_server_write_is_one_statement_with_its_audit_row_in_it`).

  OWNER NOTE (VEZHA-82 slice B and VEZHA-194 item 2): the platform-level admin writes that have no
  cluster stay unaudited: customer block / unblock / delete, create licence (and pause / unpause /
  cancel / delete of a licence by id, user licence / pause / ip-policy, geo blocks) and the role
  change. `audit_log.cluster_id` is NOT NULL, so recording them needs an owner design choice: a
  separate platform audit table, or a nullable `cluster_id` (a migration, and the cluster audit
  list would then have to exclude those rows). Of VEZHA-194 item 2 the `LicenseAssign` row of a
  platform admin's attach was done here; the row for the attach of a cluster owner or Admin was
  added by VEZHA-194 (below), and a row for a REFUSED attach is settled as none (a refusal is a
  log line, VEZHA-226).

  VEZHA-82 QA notes (owner notes, no change made). (1) A platform admin also passes the gates of
  the cluster-scoped server routes (`PUT .../servers/{id}`, `.../pause`, `DELETE .../servers/{id}`,
  `.../upgrade`, `.../services/{name}/{action}`): those writes are unaudited for EVERY caller (owner,
  Admin and platform admin alike; `the_cluster_pause_route_writes_no_row_for_anyone` pins the
  pause), a general audit-coverage gap that is not specific to platform admins and was left alone
  (the terminal, VNC, exec, container, integrity and reconnect-code writes are audited for a
  platform admin through their existing rows, the admin as the actor). (2) The platform-level
  licence writes by id (pause / unpause / cancel / delete) change what the servers a licence is
  attached to may do, yet have no cluster of their own; slice B should decide whether they also
  leave one row per affected server's cluster. (3) The audit list shows a cluster's owner and Admins
  the platform admin's e-mail and address as the actor and `ip` of these rows (the list returns
  them for every row); that is the point of the audit, but it is a disclosure to customers to have
  decided. (4) A block of an already blocked server (and an unblock of one that is not) is a
  successful write and leaves a row, the metadata does not say whether the state changed: truthful
  about the admin's action, noisy by one row per retry; recording the previous value in the
  metadata would settle it. (5) `servers.cluster_id` is NOT NULL (pinned by
  `a_server_always_has_a_cluster_so_the_audit_row_never_meets_a_null`), so the audit CTEs never
  meet a NULL; the audit list has no `action` filter (`?action=` is ignored, pinned by
  `the_audit_list_returns_the_new_actions_and_ignores_an_action_filter`).

  VEZHA-82 TL decisions on the QA notes. (a) Repeated block / unblock: kept as is (a row per
  successful write, metadata unchanged). Recording the previous value in the statement would need
  the old row read under a row lock (`FOR UPDATE`) to be right under concurrent writers; that is
  not cheap or safe enough for a pinned audit shape, and the row is truthful about the admin's
  action. (b) The attach of an owner or Admin stayed unaudited in this slice (it covered platform-admin
  writes); VEZHA-194 later audited it (see the VEZHA-194 paragraph). (c) A failing audit insert fails the write with the 500
  and writes nothing: kept (the convention of VEZHA-106, atomic; the best-effort
  `audit_server_write` of the agent-command rows is the other convention and stays for those). The
  insert cannot realistically violate a constraint here (the actor has no foreign key, the cluster
  is the server's own, NOT NULL and the target of the cluster foreign key, the address is a parsed
  `IpAddr` or NULL). (d) Disclosure: accepted, consistent
  with the existing list. The audit list already returns the actor's e-mail and the address of
  every row of a cluster to its owners and Admins, including the rows whose actor is a platform
  admin (`ServerMetricsClear` since VEZHA-90; the terminal, VNC, exec, container, integrity and
  reconnect-code rows), so the new rows reveal nothing the list does not already show. Masking
  platform-admin actors as a generic 'Platform administrator' would change the list route for
  every such row: a product decision for the owner (with slice B), not made here.

  VEZHA-194 (follow-ups of the licence attach, VEZHA-73): EVERY successful `POST
  /api/clusters/{c}/servers/{id}/license-assignments` (cluster owner, cluster Admin and platform
  admin alike) writes exactly one `LicenseAssign` audit row, in the same ONE statement as the
  attach (`ASSIGN_LICENSE_SQL`: the `audit` CTE of VEZHA-82 lost its platform-admin-only gate
  `WHERE $4::uuid IS NOT NULL`, and the handler always binds the caller as the actor, `$4`). The row
  is under the server's cluster, `resource_type` `Server`, `resource_id` the server, the caller as
  the actor, metadata of the licence id and the assignment id only. REFUSALS WRITE NO ROW, settled:
  a refused attach (403 role, 404 unknown or foreign licence, 404 unknown server, 400 malformed
  id, 401) is a log line (`log_role_refusal`, VEZHA-226), never a row, and nothing was written for
  it either. A failing audit insert fails the attach with the 500 and changes nothing (the
  current assignment stays active, no new assignment), for an owner and an Admin as for a platform
  admin. The VEZHA-67 tests (parallel attaches, the failure triggers, the one-statement pin) and the
  other VEZHA-82 tests are unchanged and green; the one VEZHA-82 test that pinned the owner / Admin
  attach as unaudited was renamed and flipped DELIBERATELY: `a_platform_admin_attach_leaves_one_row_and_an_owner_or_admin_attach_none`
  became `every_successful_attach_leaves_one_row` (owner, Admin and platform admin: one row each,
  the actor is the caller). New tests in `http_characterization_admin_tests/vezha82.rs`:
  `refused_unknown_invalid_and_failed_calls_leave_no_row` now also covers an unknown server (404),
  a malformed licence id and a malformed server id (400) for an owner, an Admin and a platform
  admin; `a_failing_audit_insert_fails_the_write_and_nothing_is_written` now also fails the owner's
  and the Admin's attach with the 500 and nothing written; the plain tests
  `the_attach_statement_audits_every_caller_not_only_a_platform_admin` and
  `swagger_documents_the_routed_license_assignments_path_and_its_answers`. No characterization
  snapshot recorded an audit count for an attach (the assign cases record the assignment counts
  only), so none changed for the audit. SWAGGER: the only license-assignments entry was
  `/api/servers/{server_id}/license-assignments`, a path nothing routes; it is now
  `/api/clusters/{cluster_id}/servers/{server_id}/license-assignments` (GET and POST, with the
  `clusterId` parameter) and the POST documents the 201 and the answers of the route: 400
  (`0x00FF0006` malformed id, `0x00080037` no database, malformed JSON), 401, 403 (`0x00FF0005`
  member below Admin, `0x00FF0004` no access), 404 (`0x00080039` licence not found, the same answer
  for an unknown and a foreign licence; `0x00FF0003` unknown server or a server of another
  cluster), 422 (a body without `licenseId`, no code) and 500, and the audit row. The
  `swagger_spec` digest was re-recorded DELIBERATELY, once, from the real file: 98086 bytes,
  `50019738...3d4d` became 100566 bytes (CR-stripped, LF-normalised), sha256
  `531cf66c6796879742f04b98d6752e5b9759da9dc0652c3e51e99ac54b909be6`
  (`tr -d '\r' < src/swagger.json | wc -c` / `sha256sum`). There is no general
  route-versus-swagger inventory test (most of swagger.json lists other paths than the router
  serves, a wider cleanup nobody owns); the plain test above pins this one entry against
  `route_inventory.snap` and the handler.

  VEZHA-194 item 1, OWNER DECISION, NOT CHANGED: a platform admin still passes the licence-ownership
  check of VEZHA-73 (`if auth.is_admin { return Ok(()) }` in `require_license_of_cluster_owner_db`)
  and may attach any customer's licence to any server. `issue-license` always issues to the
  cluster's owner and no UI uses the cross-attach path, so the owner decides: remove the exemption
  (the platform-admin 201 snapshots would flip to 404) or keep it, now with the mandatory audit row
  above and still without a stated reason. Until then the exemption is kept and every use of it is
  audited.

  VEZHA-194 QA. Two more tests in `http_characterization_admin_tests/vezha82.rs`:
  `the_attach_answers_the_documented_refusals_and_leaves_no_row` (no token 401 `0x00010023`, a
  blocked or deleted account 403 `0x00010017` / `0x00010016`, a body the extractor refuses for an
  owner, an Admin and a platform admin: truncated JSON 400, `{}` / a number / `null` as `licenseId`
  422, no body at all 415, each WITHOUT a `code`; a path cluster that is not the server's, or no
  uuid, 404 `0x00FF0003`: nothing changes, no `LicenseAssign` row) and
  `parallel_attaches_leave_one_audit_row_per_created_assignment` (three rounds of twelve parallel
  attaches by an owner, an Admin and a platform admin, one unknown licence in four: exactly one row
  per 201, none for the 404s, the actors are the callers answered 201, every row names an existing
  assignment of that server and licence, every assignment but the fixture's has its row, one
  active assignment). Owner notes, no change made: (a) the swagger entry names the codes of the
  route and its helpers; the answers every authenticated route shares (403 `0x00010016` /
  `0x00010017` for a deleted or blocked account, 503 when the account status cannot be read, the
  401 codes of a bad token, 415 for a body without a JSON content type) are not listed in any entry
  of `swagger.json` (none mentions `0x00010017`), so they are not listed here either: a documented
  cross-cutting section would be a separate swagger change. (b) The old unrouted path
  `/api/servers/{server_id}/license-assignments` was a documentation error only: the frontend
  (`server.service.ts`, `basePath(clusterId, serverId)`) and every test already used the routed
  cluster path; the same unrouted `/api/servers/...` shape is still the path of 11 other entries of
  `swagger.json` (the router has no `/api/servers/` route at all). (c) MERGING VEZHA-194 WITH VEZHA-234: both change `swagger.json` and re-record
  the `swagger_spec` pin. `swagger.json` itself merges without a conflict (VEZHA-194 edits the
  license-assignments entry near line 887, VEZHA-234 one sentence of the send-otp 429 description
  near line 1154, about 250 lines apart; `git merge-tree` of `vezha194-dev` and `vezha234-dev`
  reports a conflict in exactly one file), but `snapshots/health_auth/swagger_spec.snap` conflicts
  on its ONE digest line (both sides changed `<body not recorded: ...>`). Resolution: take either
  side of that line, then on the MERGED tree run, once,
  `VEZHA_UPDATE_SNAPSHOTS=1 VEZHA_CASE=swagger_spec cargo test -p vezha-backend http_characterization`
  and read the diff (it must be that one line). The merged file measured with
  `git show <merge-tree>:...swagger.json | tr -d '\r' | wc -c` is 100751 bytes (100566 of
  VEZHA-194 + 185 of VEZHA-234 over 98086), sha256
  `77007a05ba15c09d9203703e42efdc8c359c90554d1b4cf170c16faa8dccb383`; the recorded line must show
  exactly these (an independent check of the re-record). Never take one side's digest as the
  result: neither side's pin describes the merged file. DONE by the TL merge (VEZHA-194 with
  VEZHA-234 on main): the conflict in `swagger_spec.snap` was taken from one side, the case was
  re-recorded once on the merged tree, the diff was exactly that one digest line, and the pin is now
  100751 bytes (CR-stripped, LF-normalised), sha256
  `77007a05ba15c09d9203703e42efdc8c359c90554d1b4cf170c16faa8dccb383`, equal to the figures
  computed independently from the merged `swagger.json` with `tr -d '\r' | wc -c` and `sha256sum`.
  The later merge of VEZHA-86 (`ccb84bcb`, licence delete / pause / cancel in other functions of
  `main.rs`, swagger untouched) left the pin unchanged; the licence tests of 86 and 194 were run
  together on the merged tree.

  `GET /api/platform-admin/dashboard` is a WebSocket upgrade, not SSE: the
  in-process router has no upgrade state (it answers 426 whatever the token), so
  its authentication cannot be reached in-process; the 400 / 426 it does give
  are asserted in a plain test, and the route is owned by suite 5 (VEZHA-48),
  which records its 401 / 403, its snapshots and the `?token=` query over a real
  loopback socket. The suite's questionable behaviour (a licence duration that panics the
  handler, Keycloak calls after the database write, no audit rows, ...) is
  `PINNED_QUESTIONABLE`. A block of an already blocked customer keeps the time of
  the first block (VEZHA-89: the block statement is `SET blocked_at =
  COALESCE(blocked_at, NOW())`, one statement, so two concurrent blocks cannot
  disagree; the case `block_customer_keeps_blocked_at_of_a_blocked_customer`
  pins that the fixture user's 2025-01-01 survives, 1 -> 1, with the same 204 and
  the same Keycloak calls as a first block). Dedicated database tests in
  `http_characterization_admin_tests.rs` prove the rest: the same 204, no audit
  row and the original `blockedAt` in the customer list after two blocks; a block of a
  never-blocked customer sets now, an unblock clears the column and the next block
  sets a new time; four concurrent blocks leave one time; a block held at the row
  lock keeps the time another session committed while it waited (the race without
  luck: a block that read first and wrote after, or wrote unconditionally, fails it);
  and the owner gate of VEZHA-163 still refuses an owner blocked twice. QA added: a
  repeated block meets a failing Keycloak (token 500 / 401, user call 500 / 404) with the
  same answer, headers and calls as a first block and keeps the first time; a block of a
  deleted customer is the 404 with no Keycloak call and leaves its `blocked_at` alone;
  a block that waited at the row lock for a rival that deleted the customer answers 404
  (no Keycloak call), one that waited for an unblock sets a NEW time, and an unblock that
  waited for a block clears it; blocks racing unblocks leave the row blocked with a recent
  time or clear, never half; and a plain-tier test reads the SQL text of the block and
  unblock handlers (conditional, `deleted_at IS NULL`, written before Keycloak is asked).
- Cancelling a licence (VEZHA-98): `PUT licenses/{id}/cancel` is ONE conditional statement,
  `UPDATE licenses SET cancelled_at = NOW(), ... WHERE id = $1 AND deleted_at IS NULL AND
  cancelled_at IS NULL RETURNING ...`, with no read before it; only when it matches no row does
  the handler look the id up, to tell the 404 (unknown or deleted) from the 409 (already
  cancelled), and the licence's assignments are deactivated only by the cancel that won. A second
  cancel, concurrent or not, therefore keeps the time, reason and comment of the first, and the
  answers are those pinned before the ticket (200 with the licence, 409 `0x00080009`, 404
  `0x00080008`; no audit row is written, first or repeated), so no VEZHA-46 snapshot changed (the
  case `cancel_license_that_is_already_cancelled` already pinned the 409 and the kept reason: the
  overwrite was reachable only by two cancels in flight together, which a request/response
  snapshot cannot express). Database-tier tests at the end of
  `http_characterization_admin_tests.rs` prove the rest: a repeated cancel keeps the first
  reason and time and touches nothing again; four concurrent cancels with four reasons leave
  exactly one 200 and the winner's reason; a cancel held at the row lock (waiting in
  `pg_stat_activity`, as in VEZHA-89's block test) keeps the cancellation another session
  committed while it waited, and deactivates no assignment (the race without luck: a cancel that
  read first and wrote after, or wrote unconditionally, fails it); an unknown id, a deleted
  licence and a never-cancelled licence answer as before; and the VEZHA-162 resolver still reads
  a cancelled licence as not licensing the server (after one, a repeated and four concurrent
  cancels). The same lock-held method proves the delete race (a cancel waiting at the row lock
  while another session soft-deletes the licence answers the 404 and neither cancels the licence
  nor deactivates its assignment), and a licence that was cancelled and then deleted answers the
  404, not the 409. A NUL byte in the reason or comment (Postgres refuses it when the UPDATE is
  bound, before the WHERE) keeps the 404 / 409 that the lookup before the write gave for an
  unknown, deleted or cancelled licence (a small lookup runs first on that input only; a licence
  still to be cancelled stays the 500 it always was). VEZHA-86 (the licence lifecycle columns that no route keeps consistent) is a
  separate ticket and is untouched.
- The four user PUTs (VEZHA-87): `PUT users/{id}/license|pause|ip-policy|role` are each ONE
  statement, `UPDATE app_users SET ... WHERE id = $1 AND deleted_at IS NULL RETURNING <the whole row
  with blocked_at and deleted_at>`; the answer is built from the returned row and the in-memory user
  entry by a blind insert of that returned row (OWNER NOTE, two cache races left open on purpose:
  the cache write comes AFTER the UPDATE's commit, so (a) a PUT that committed just before a
  customer delete can insert its row after the delete evicted the entry and bring the tombstone back
  into the in-memory cache, and (b) two concurrent PUTs can write the cache in the reverse of their
  commit order and leave the older row cached. The database is right in both cases; the cache is
  corrected by the next write to that user or a restart, and a deleted account is still refused by
  the in-memory handlers and filtered out of the lists. The VEZHA-87 QA closed both with a helper that
  re-read the row while holding the STORE WRITE LOCK across one database round trip; the TL review
  dropped it: the pool is ONE shared connection with no statement timeout, so a statement queued
  behind a stalled one (a network that drops packets) would hold the lock of the whole in-memory
  store, which every authenticated request takes, for as long as the stall lasts, a freeze the
  blind insert cannot cause. A safe fix needs a version of the row (a column or a generation
  counter in the store) so the check can be made without the lock held across I/O: a ticket of
  its own. Measured: the admin snapshot case took the same time with and without the helper
  within load noise, so it was no hang, only a slow case on a busy host). The test
  `the_legacy_mirror_follows_an_active_account...`
  shows `ensure_legacy_user_row`, which re-reads the user without the `deleted_at` filter, is never
  reached for an account that was already deleted: the guarded UPDATE answers 404 first; one deleted
  in the few statements between is mirrored with the data it had, and the legacy tables have no
  tombstone column to resurrect). A blocked account's answer shows its real `blockedAt` (the instant the customer
  list shows), a deleted account is not modified and gets the route's own "user not found" 404
  (0x00080016 / 0x00080018 / 0x0008001B / 0x0008001E; without a database 0x00080017 / 0x00080019 /
  0x0008001C / 0x0008001F), the same as an id that never existed, and no cache entry is written for
  it. Two VEZHA-46 snapshots changed on purpose and nothing else: the case
  `update_user_license_of_a_deleted_user_still_works` (200, the tombstone edited) is now
  `update_user_license_of_a_deleted_user_is_not_found` (404), and `update_user_role_promotes_a_blocked_user`
  shows the blocked user's `blockedAt` instead of null; the matching `PINNED_QUESTIONABLE` entry is gone.
  Dedicated tests at the end of `http_characterization_admin_tests.rs` prove the rest for all four
  routes: a blocked account's answer and cache entry carry the stored `blockedAt`; a deleted account
  answers the unknown-user 404, keeps its row and gets no cache entry; an active account is updated
  and its cache entry is the answer; a PUT held at the row lock (waiting in `pg_stat_activity`, as in
  VEZHA-89's block test) answers and caches the block another session committed while it waited, and
  one that waited for a rival that deleted the account answers 404 and writes neither the row nor the
  cache; and, without a database, a blocked user in the store shows its `blockedAt` and a deleted one
  is the 404 (plain tier). Left alone, each a ticket of its own: the role PUT's lack of lasting effect
  (VEZHA-84), `platformPaused` never being read (VEZHA-91), VEZHA-88.
- The pool connection of the customer block / unblock / delete handlers (VEZHA-97). What
  `_pool_guard` was: not a semaphore permit and not a checkout. `PgPool` owns ONE shared
  connection (`Arc<tokio_postgres::Client>` behind an `RwLock`; there is no connection count and
  no queue), and `pool.get()` returns a `PgConn`, a clone of that `Arc` that "holds no lock of
  the pool, only a share of the connection" (its own doc). The handlers bound it to `_pool_guard`
  and let it live to the end of the function, across the admin-token call and the user call (10 s
  client timeout each, so up to 20 s). Nothing else could wait on it: no other handler, no
  VEZHA-251 caller class and not the VEZHA-214 hold-off / outage contract looks at who holds a
  `PgConn`; any number of requests use the one connection at the same time (the driver pipelines
  them), and the handlers ran no transaction. So the held guard blocked no other request. Its one
  effect was a leak of lifetime: a connection the pool had replaced meanwhile (reconnect after an
  outage, the stalled-connection condemnation) stayed open, with its backend, for as long as
  Keycloak took to answer. It also did not serialise the handler against itself (two blocks of
  one customer ran their UPDATEs side by side, ordered by the row lock the UPDATE takes, as
  VEZHA-89's tests pin), so no explicit serialisation was added: the base behaviour never
  depended on one. Now each handler takes the connection in a block around its one UPDATE and
  gives it back before the first Keycloak call; nothing after Keycloak needs the database
  (delete's eviction is the in-memory store), so there is no second acquisition. The order of
  effects (UPDATE, then the token call, then the user call), the one-statement UPDATEs, the
  answers and every Keycloak failure mode are unchanged: no VEZHA-46 snapshot changed.
  The stub (`oidc_stub.rs`) gained `hold_admin_call(AdminHoldPoint::Token | User)`: the call is
  recorded and then parked, unanswered, until the returned `AdminHold` is released (or dropped,
  so a failing test cannot leave a handler parked); the test waits for the call to ARRIVE, no
  sleep decides anything. The database-tier tests of `http_characterization_admin_tests.rs`
  (`a_block_parked_in_keycloak_...`, `an_unblock_parked_in_keycloak_...`,
  `a_delete_parked_in_keycloak_...`, each for the token call and the user call) park the call
  and prove, while it is parked: the row is already written and the Keycloak calls so far are
  the handler's; the customer list (another request that needs the database) is served within
  3 s; and the connection the pool replaces on `force_reconnect` is released at once (a weak
  reference to it dies; a handler that kept its `PgConn` keeps it alive, which is the
  observable of "pinned"). After the release the answer, the row and the call sequence are those
  of an unparked call. The plain test
  `the_customer_handlers_give_the_connection_back_before_the_first_keycloak_call` reads the
  three handlers' source: one `pool.get()`, in a scope that has closed before the first Keycloak
  call, and no `_pool_guard` binding. Caveat that is not proven here: whether a slow Keycloak
  ever delayed another request in production (it could not, by the reading above); the change
  removes the pinned connection, nothing more. VEZHA-88 (the only guard on block / delete
  is "not yourself") is a separate ticket and is untouched.
  QA of VEZHA-97: the finding above was checked against the pool code independently
  (`PgPool`, `PgConn`, `get_as`, `force_reconnect_as`, `mark_stalled`, `usable_connection`):
  there is no `Drop` for `PgConn`, no count of holders anywhere (nothing reads
  `Arc::strong_count`), `install()` swaps the `Arc` under a write lock that no `PgConn` holds, and
  the VEZHA-251 hold-off / class bounds look at attempts and failures, never at holders. So the
  ticket's premise (a pinned connection starving other requests) did not hold, and the one
  defect the held clone did cause is the lifetime leak described above, which the database tests
  show on the unfixed tree (the three parked-call tests fail there on the replaced-connection
  check, the same run passes with the change). Not changed by this ticket and left as it is:
  `sync_keycloak_users_once` keeps its own connection across a loop of up to one Keycloak call
  per customer (a background sync, not a request handler, and outside the three handlers of the
  ticket). The Keycloak failure modes the corpus did not cover for the three handlers now have
  a case each (unblock: the admin credentials refused, the user unknown to Keycloak, Keycloak
  unreachable; delete: the admin credentials refused); their snapshots were recorded on the tree
  BEFORE the connection change and are unchanged by it. A Keycloak call that never answers
  was compared once by hand, outside the suite: a test build gives the client a 300 s bound
  (`OIDC_HTTP_TIMEOUT`), so a test of the 10 s production timeout would cost five minutes per
  case; the answers (status 500, `application/json`, the codes `0x00010001` for the token call
  and `0x0001000B` for the user call of block and unblock, `0x0001000D` for that of delete) and the
  Keycloak calls were identical before and after the change.
  Decision of the tech lead of VEZHA-97: the ticket's acceptance text assumed a defect (a pinned
  pooled connection starving other requests) that does not exist, so the ticket is closed as
  "tidy-up + pinned": the connection is given back before the Keycloak calls, the tests above pin
  that, and there was no behavioural defect to fix. `sync_keycloak_users_once` stays an owner note.
- Issuing a licence to a server (VEZHA-85): `POST servers/{id}/issue-license` refuses before it
  writes: a level outside the create route's set (`Total`, `Level360`, `Level720`, `Free`, the
  same `is_valid_license_level`) is a 400 `0x00080040`, an end date before the start date a 400
  `0x00080041` (the same day stays a 0-month licence, as the create route's 0 months does; the
  badly formed dates keep `0x00080035` / `0x00080036`, an unknown server its 404 first). The
  writes are ONE statement (`ISSUE_LICENSE_SQL`, a `WITH` in the manner of `redeem_join_otp_sql`:
  the activation of ingestion, which locks the server's row, the deactivation of the server's
  current assignments with `deactivated_at = CURRENT_DATE`, the licence insert and the
  assignment insert; the response row is read from the same statement), so the shared single
  connection never sees a half-done issue and no `BEGIN` is used. The server therefore ends with
  exactly one active assignment, the new licence's. The audit table is not written, today and
  before. Three VEZHA-46 snapshots changed (the defects they pinned): `issue_license_ok`
  (active assignments of web-01 `2 -> 3` became `2 -> 1`, the response is unchanged),
  `issue_license_accepts_an_unknown_level` became `issue_license_refuses_an_unknown_level` (201 ->
  400, licences `8 -> 8`) and `issue_license_end_before_start_gets_zero_months` became
  `issue_license_refuses_an_end_before_the_start` (201 -> 400, `8 -> 8`); the new case
  `issue_license_of_one_day_is_a_zero_month_licence` pins the boundary, and the matrix, the
  ignored-server and the date-arithmetic snapshots did not change. Tests at the end of
  `http_characterization_admin_tests.rs` prove the rest: every refused level and date leaves the
  licences, assignments, ingest mode and audit rows byte for byte as they were; every valid level
  still issues; a repeated issue leaves one active assignment each time and keeps the replaced
  ones (deactivated today); four concurrent issues for two servers leave one active assignment
  each and one assignment per licence; a trigger raising on the assignment insert leaves no
  licence and changes nothing else; the VEZHA-162 resolver sees the new licence and no longer the
  replaced one; a non-admin gets the same bytes whatever the body; and a plain-tier test reads
  that the issue is one statement run once, after the refusals.
  VEZHA-85 QA added three DB tests and recorded what the statement does NOT do (owner
  decisions, nothing below is changed): (1) TWO BACKEND REPLICAS. The statement is atomic and,
  on one backend's shared connection, serial; two sessions are not: READ COMMITTED takes the
  snapshot when a statement starts, the second waits on the server row the first locked, and
  when it goes on it still does not see the first's new assignment, so BOTH stay active. An
  advisory lock inside the statement (`pg_advisory_xact_lock` in the first step) was tried and
  changes nothing (the snapshot is older than the lock; the test below stayed green with it).
  Closing it needs a lock taken BEFORE the statement (a second statement: on the shared
  connection that is a session lock that a cancelled request would leak) or a database
  guarantee: a partial unique index on `server_license_assignments (server_id) WHERE
  deactivated_at IS NULL` (a migration, which also needs the servers that already hold two,
  VEZHA-86, cleaned first; the loser would then get a 500 and nothing written).
  `a_second_session_that_waited_for_the_server_row_leaves_two_active_assignments_a_known_gap`
  pins it with two sessions, deterministically (the first runs the route's statement in an open
  transaction, the route waits on the row, the first commits) and flips when a guard lands.
  (2) A FUTURE START DATE. The issue deactivates, today, EVERY assignment of the server that is
  not deactivated (the ones in force AND the ones still pending, which is what
  `assign_license_to_server` does and says), and the new assignment activates on the licence's
  start date. A start date in the future therefore leaves the server with NO licence until that
  day, and an ignored server is switched to 'Active' anyway (both as `assign_license_to_server`
  leaves a gap; before this ticket the issue kept the old assignment, which was the double
  active one). Options for the owner: (a) keep this (the new licence replaces the old at once,
  simple, what the pin `a_future_start_replaces_every_current_and_pending_assignment_today`
  records); (b) deactivate the old assignments only when the start date is today or past, and
  otherwise keep them until the start (then the server holds two non-deactivated assignments
  for a while and `deactivated_at IS NULL` no longer means "the one"); (c) set the old
  assignments' `deactivated_at` to the start date (needs the resolver to read the date:
  `licence_resolver::in_force` only asks whether it is set). (3) DURATION. The request has no
  `durationMonths` (it is computed from the two dates), so the create route's `0x0008003A`
  ("durationMonths must be between 0 and 1200") does not apply as worded, and `0x0008003B` ("end
  date is out of range") is about start + duration: dates more than 1200 months apart (up to
  `9999-12-31`, 95759 months) are still accepted, as before; a cap would need its own code and
  wording. `the_issue_writes_one_audit_row_and_touches_no_other_server_or_licence` pins the rest
  (one audit row since VEZHA-82, no other server, licence or assignment touched).
- `POST .../license-assignments` (VEZHA-67, `assign_license_to_server`). The route used to
  deactivate the server's current assignments and then insert the new one in two statements: a
  platform admin, who is exempt from the licence-ownership rule of VEZHA-73, could post an unknown
  licence id, the insert failed with a 500 and the server was left with no active assignment
  (`ACTIVE 1 -> 0`). It is now ONE statement (`ASSIGN_LICENSE_SQL`, a `WITH` in the manner of
  `ISSUE_LICENSE_SQL`, no `BEGIN` on the shared connection): the new assignment is inserted FROM
  the licence's row, so an unknown id inserts nothing and answers 404 `0x00080039` "license not
  found" (the answer owners and Admins already got) with nothing written, and the current
  assignments are closed only when the insert produced its row; a failure of either step undoes
  the other. Response and swagger are unchanged. The snapshot case
  `assign_unknown_license_as_platform_admin_fails_after_deactivating_the_current_one` (500, ACTIVE
  `1 -> 0`) became `assign_unknown_license_as_platform_admin_is_not_found_and_keeps_the_current_one`
  (404 `0x00080039`, ACTIVE `1 -> 1`). Tests: the plain test
  `the_assignment_is_one_statement_and_the_handler_has_no_second_write`; the database tests
  `a_platform_admin_with_an_unknown_licence_is_not_found_and_changes_nothing` and
  `a_failing_insert_or_a_failing_close_leaves_the_current_assignment_active` (a trigger raising on
  the insert, then one raising on the close, for an owner, an Admin and a platform admin: the 500,
  every assignment row byte for byte as before; with the triggers gone the call works). NOT fixed
  here, recorded for the owners (no code, no audit rows: VEZHA-82 / VEZHA-194): (1) THE RACE
  ACROSS REPLICAS. Like the issue, the statement is atomic but two backend sessions are not
  serialised: both can insert and both new assignments stay active. Closing it needs a partial
  unique index on `server_license_assignments (server_id) WHERE deactivated_at IS NULL`, a
  migration that first needs the servers that already hold two active assignments cleaned
  (VEZHA-86); the loser would then get a 500 and nothing written. (2) THE DATE GAP (CLOSED by VEZHA-76, berserk run 1: the new
  assignment now starts on `CURRENT_DATE`, see "Licence assignment: no gap day (VEZHA-76)"; the
  text of this note and of the QA tests below describes the state before it).
  VEZHA-67 QA added three database tests in `http_characterization_clusters_tests.rs`:
  `the_one_statement_keeps_the_dates_history_and_other_servers_of_the_old_route` (the same licence
  again, a pending row closed, closed history rows and every other server's rows byte for byte as
  before, a server with no assignment, a licence that starts in the future or has ended: the new
  row always activates on the database's tomorrow and the licence is not written),
  `malformed_and_unknown_ids_write_nothing` (bad licence or server ids, an unknown server, for
  an owner, an Admin and a platform admin) and
  `parallel_assignments_to_one_server_leave_one_active_assignment` (eight parallel calls, valid
  and unknown ids mixed, four rounds: one active row each time, one new row per 201, none for the
  404). Inside ONE backend the parallel calls are serialised by the one connection, and the one
  statement is atomic on it, so a parallel attach in one process never leaves two active rows
  (with the old two statements, the closes and inserts of parallel calls could interleave); the
  gap above is only between sessions (replicas). Recorded for the owners, unchanged by this
  slice (the route never had such a condition): a PAUSED, CANCELLED or SOFT-DELETED licence of
  the right customer is accepted and attached (201), for an owner, an Admin and a platform admin
  alike.
- Suite 4 (`alerts`, VEZHA-47): see the next section.

- A missing snapshot FAILS (it never records itself); files are rewritten only
  when `VEZHA_UPDATE_SNAPSHOTS` is exactly `1`. A mismatch prints a line diff
  that names the file.
- Snapshots must not contain ports, hosts, paths, times or random ids: the
  normaliser handles the known classes; if a new volatile value appears in a
  response, extend `Normalizer` (with a unit test) instead of snapshotting it.
- The auth rate limit (`enforce_auth_rate_limit`) is a process-global static
  keyed by the first `X-Forwarded-For` entry. Every `TestApp` therefore sends
  its own distinct client IP by default; share one app across many requests
  only with `next_client_ip()` per request.
- One test fails when `INSECURE_DEV_COOKIES` or `ALLOW_SELF_SERVE_REGISTRATION`
  is enabled (1/true/yes/on, the same parsing as production; `0`/`false` are fine)
  or `PROMETHEUS_BEARER_TOKEN` is non-empty in the process environment (they
  change responses; the snapshots describe the defaults).
- Bash form of the update flow: `VEZHA_UPDATE_SNAPSHOTS=1 cargo test -p
  vezha-backend http_characterization`. Two different switches exist:
  `VEZHA_UPDATE_SNAPSHOTS` (this suite, `snapshots/`) and `VEZHA_UPDATE_SNAPSHOT`
  (singular; the transitional route inventory, `src/route_inventory.snap`).
- CI (VEZHA-50/54, done: `scripts/ci/backend-tests.sh`, section 6) asserts
  `VEZHA_UPDATE_SNAPSHOTS` is unset, and runs
  `git diff --exit-code -- '*.snap'` after the tests, because update mode makes
  every comparison pass. The snapshot directory is located with
  `CARGO_MANIFEST_DIR` at compile time, so run the tests from the same checkout
  they were built in.
- Pinned behaviour that looks wrong is listed in `PINNED_QUESTIONABLE` in the
  suite file (suite 1: tracked as VEZHA-64, auth items VEZHA-55; suite 2: listed
  in the VEZHA-45 report for tracking, VEZHA-65..76; suite 3: VEZHA-79..100;
  suite 4: VEZHA-102..135 and VEZHA-94; suite 5: VEZHA-137..156; each entry ends with its tracker id). The follow-ups of the VEZHA-44 TL review
  are done in VEZHA-45: the case runner is its own module, the 4 s Windows
  refused-connection cases use the stub's drop mode, `inventory_routes()` stays
  the only adapter to the route inventory so VEZHA-37 can repoint it, and
  `VEZHA_CASE` exists. Suites 3 (platform admin, VEZHA-46) and 4 (alerts,
  incidents, notifications, integrity, forensic; VEZHA-47) and 5 (streaming,
  tunnels, services, docker, dashboard socket; VEZHA-48) are done; the only
  group left in `DEFERRED_GROUPS` is the prometheus scrape endpoints.
- Same proxy caveat as the auth tests: `NO_PROXY=127.0.0.1` behind a corporate
  proxy.

### Platform-admin server list: the active licence (VEZHA-100)

Defect (found by the dev round of VEZHA-46, pinned by its snapshot, re-proved on the tip of the train before
the fix): `GET /api/platform-admin/servers` took a server's active licence from three subqueries that picked the
newest assignment that was not deactivated, whose licence was `is_active` and not deleted, WITHOUT looking at the
assignment's `activates_at`, the licence's own `start_date` / `end_date` or its `paused_at`. A licence assigned
from 2099 was listed as the active one with its level, id and days remaining (app-01 in the fixture showed
`Level360`), and so were an expired and a paused licence.

Fix: the three subqueries are gone; the list loads the assignments of the listed servers in ONE statement (newest
activation first, with the database's own `CURRENT_DATE`, the day the agent handshake judges by, VEZHA-180) and the
active one is the first that `licence_resolver::first_in_force` accepts. That function is a one-liner over
`licence_resolver::in_force`, the predicate of the entitlement check (`resolve_effective_licence`, the handshake and the
30 s refresh): licence not paused / deleted / cancelled, assignment not deactivated, `activates_at <= today`, licence
`start_date <= today <= end_date`. There is ONE definition, not a second SQL; the plain tests prove the list and the
check agree on every way of not being in force. Response shape, field names and the swagger document are unchanged
(no new field: a server with only a future assignment shows `activeLicenseLevel`, `activeLicenseId` and
`licenseDaysRemaining` as null, like one with no assignment). No migration.

Not changed on purpose, so that a server that holds a currently valid licence is listed byte for byte as before: the
level is shown as stored (`Level360`, not the canonical `360`), of several licences in force the NEWEST activation is
shown (the entitlement check ranks levels, the highest wins) and an in-force licence of level `Free` or of an unknown text
is still shown (the check licenses nothing for them). Pinned by tests, owner notes below.

Pin (VEZHA-46), reviewed line by line: TWO snapshots changed and nothing else (the dev round re-recorded only the
first by hand and wrote "the filtered variants are unchanged"; the QA run of `database_cases_match_their_snapshots`
found that `list_servers_filtered_by_owner` also lists app-01 and failed on the same three lines: 1 of 236 cases,
the other 235 matched; the second file was edited by hand with the same three lines and the case re-run).

| snapshot / case | field | before | after | why |
|---|---|---|---|---|
| `platform_admin/list_servers_as_platform_admin` (app-01, assignment from 2099-01-01) | `activeLicenseId` | `<license-360>` | `null` | the assignment has not started |
| same | `activeLicenseLevel` | `Level360` | `null` | same |
| same | `licenseDaysRemaining` | `<days>` | `null` | same |
| `platform_admin/list_servers_filtered_by_owner` (QA: the same app-01 row) | the same three fields | `<license-360>`, `Level360`, `<days>` | `null`, `null`, `null` | same |

web-01 (valid Total plus a newer assignment of a deleted licence: still Total), db-01 (cancelled licence), b-01
(deactivated assignment) and every other row, and the other filtered variants, are byte-identical. The matching
`PINNED_QUESTIONABLE` entry is gone and the fixture comment says app-01 shows none.

New tests. Plain tier (`licence_resolver_tests.rs`, 4, and the midnight wait rule in `admin_server_licence_tests.rs`, 1): the list and the check agree on each of eight ways of not
being in force (assignment from tomorrow, from 2099, licence not started, ended yesterday, paused, deleted,
cancelled, deactivated); `first_in_force` takes the first in force in the given order (future skipped; of two in force
the newest, not the higher level); the start-day boundary (the day before no, the day itself yes) equals the check's;
a `Free` / unknown level in force is listed although the check licenses nothing. Database tier
(`admin_server_licence_tests.rs`, 10 (the nine of the dev round, then the agreement test of QA below), every date relative to the database's `CURRENT_DATE`, so the clock is the
database's and the boundary is exact): assignment from 2099 not active; a started assignment shows its level text, its
licence id and `end_date - today` days; expired not active and a licence that ends today still active (0 days); one past
and one future assignment shows the past one although the future one is the newest; an assignment that activates today
is shown and one that activates tomorrow is not; a licence whose own `start_date` is in the future is not shown; a
paused, cancelled, deleted and deactivated one is not shown; of two in force the newest is shown, a `Free` one is shown;
no assignment and an empty list are unchanged. Planted failure: removing `a.activates_at <= now` from `in_force` fails
the 2099, the past-and-future, the boundary and the plain activation tests (see the ticket report).

Owner notes (found while reading the siblings; NOT changed here, VEZHA-86 / VEZHA-76 and the dashboard tickets own them):
- `GET /api/platform-admin/clusters` counts `activeLicenseCount` as the owner's licences with `is_active` and no
  `deleted_at`: a paused, not yet started or expired licence still counts (the same family as VEZHA-86). Its
  `servers[].activeLicenseLevel` / `activeLicenseId` were always null; VEZHA-93 shows the same licence as this list.
- The admin dashboard's `serversByLicense` reads `app_users.license_level` (the legacy per-user column), not the
  assignments: it is not the flaw above but it does not follow the entitlement check either (VEZHA-149 area).
- The list ranks by newest activation and shows `Free` / unknown levels while the handshake ranks by level and licenses
  nothing for them; aligning the list with the handshake's winner (and the canonical spelling) would change the payload
  of servers that hold a valid licence today and is an owner decision.
- `grpc_modes::load_licence_of_server` and the list's loader select the same assignment columns twice (the
  list needs the licence id, which `LicenceOfServer` does not carry); one loader returning the rows is a refactor for
  when `grpc_modes.rs` is free.
- The customer-facing readers (`effective_license_level` in the cluster server list and detail, the Total gate) already
  use the entitlement check: no flaw found. The licence list's `isActive` and the assignment list's `isPending` labels
  already judge by the database's date.

QA of VEZHA-100. One clock: the list's loader, the handshake's `load_licence_of_server` and the old subqueries all
judge by the database's own `CURRENT_DATE` read in the statement that loads the assignments (`activates_at`,
`deactivated_at`, `start_date` and `end_date` are all `DATE` columns, so there is no date-to-timestamp comparison at
the boundary); no code of the list or the check reads the application clock. The two statements of the list (servers,
then the assignments of the listed servers) are not one snapshot: a licence change between them shows the server with
the newer licence state, harmless. Ties on the same `activates_at` are ordered by `created_at DESC, id` like the
handshake's loader (the old subqueries left a tie to the planner). Differential against the tip on one world (18
servers: valid 360 / Total / bare 720, none, two in force, Free, unknown level, cancelled, deleted, deactivated,
assignment today, ends today: byte-identical; changed: 2099, assignment from tomorrow, licence not started, and also
the expired licence (days remaining -1) and the paused one, which the shared predicate rightly stops listing) and a
list of 1000 servers with three assignments each: about 0.1 s against about 1.2 s for the three subqueries on a loaded
host. QA tests: `the_list_and_the_agent_handshake_agree_on_the_same_database_rows` asks the list and
`load_licence_of_server` about the same database rows (thirteen kinds, boundaries today and tomorrow for the
assignment, the licence start and the licence end) and requires the same yes or no; the database tests now wait for
the new day when fewer than two minutes remain to the database's midnight (a run that crossed midnight saw every
relative date one day older: days remaining 39 for 40, a licence "ending today" expired), with a plain test of the
wait rule.

### Platform-admin read models: what they carry (VEZHA-93)

The ticket (found by VEZHA-46) said the admin read models carry fields that never hold data and asked to "populate or
remove". The slice's decision: POPULATE a field where exactly one authoritative source already exists on the tip, leave a
field whose semantics nobody defined and record an owner decision; no field was removed (the frontend model declares them
all). Step 0 re-read each field on the tip with the recorded real-route snapshots (the DB tier of suite 2: the
fixture's rows are known) before changing anything:

| Route | Field | Value on the tip | Source used now | Result |
|---|---|---|---|---|
| `GET /platform-admin/users` | `blockedAt` | absent | the user row's `blocked_at`, the instant the user-update answers (`admin_user_to_response`) and the customer list carry (same `to_rfc3339`) | ADDED (additive): the blocked fixture user shows its 2025-01-01 instant, the others `null` |
| same | `deletedAt` | absent | none: a deleted user is not listed (`deleted_at IS NULL`, unchanged) | not added (it could only be `null`); `PUT` answers keep theirs |
| same | `isInGracePeriod` | always `false` | none live (see owner decision 1) | left |
| same | `effectiveLicenseLevel` | always equals `licenseLevel` | none live (see owner decision 1) | left |
| `GET /platform-admin/clusters` `servers[]` | `activeLicenseLevel`, `activeLicenseId` | always `null` | `listed_licences_of_servers` (VEZHA-100: `first_in_force`, the entitlement check's predicate, the level as stored, one statement for all listed servers) | POPULATED: web-01 shows `Total` and its licence id; db-01, b-01, app-01 stay `null` |
| same | `lastSeenAt` | already mapped since VEZHA-173 (web-01 shows `<ts>`, the never-heard servers `null`) | `servers.last_seen_at` | regression only (the old note in `PINNED_QUESTIONABLE` that the snapshots show null was stale) |
| `GET /platform-admin/servers` | `activeSshSession`, `activeVncSession` | constants `false` | `AgentHub::live_session_counts_of(server)` (VEZHA-149): `terminals > 0`, `vnc > 0`, this node only, in both the database and the in-memory path | POPULATED |
| `GET /platform-admin/customers` | `activeSshSessions`, `activeVncSessions` | constant `0` (`0::BIGINT` in the statement) | would be the sum of the hub's per-node counts over the customer's servers | left, not named by the acceptance (see "left" below) |

Pin rows re-recorded (every diff line reviewed; nothing else of any snapshot moved):

| Snapshot | Row | Before | After | Why |
|---|---|---|---|---|
| `platform_admin/list_users_as_platform_admin` | every user row | no `blockedAt` | `"blockedAt": null` | the field is carried |
| same | `blocked` | no `blockedAt` | `"blockedAt": "<ts>"` | the fixture's blocked user |
| `platform_admin/list_users_in_memory_lists_the_caller_only` | the caller's row | no `blockedAt` | `"blockedAt": null` | same |
| `platform_admin/list_clusters_as_platform_admin` | web-01 | `activeLicenseId` / `activeLicenseLevel` `null` | `<license-total>` / `Total` | the active licence is shown |
| `platform_admin/list_clusters_filtered_by_an_owner_with_inactive_licences` (the owner of web-01) | web-01 | same | same | same |

`list_clusters_filtered_by_owner` (another owner whose only server has a deactivated assignment), `list_clusters_in_memory`,
every other row of the two cluster snapshots above and the server-list snapshots (no case there has a session) are
byte-identical.

Owner decisions (recorded, nothing decided here):

1. `GET /platform-admin/users`' `isInGracePeriod` and `effectiveLicenseLevel` (each is declared in the frontend model,
   read by no component). The only definition in the project is SDD-001 of the design archive (spec 10.1): a customer is
   in a 30-day grace period after `created_at` and its effective level is `Total` during it, the stored level after.
   The live backend never implemented it: entitlement is decided per SERVER by `licence_resolver` (VEZHA-162), every
   gate and the agent handshake use that, and SDD-033 gave each enrolled server its own 30-day `Total` licence, which is
   what replaced the customer grace; there is no customer-level resolver to reuse. Populating the fields from SDD-001
   would show the admin a level that gates nothing (a second definition next to the per-server one). Options: (a) keep
   the two fields as they are (constant `false` / the stored level) and document them as legacy; (b) derive
   `effectiveLicenseLevel` as the highest level among the customer's servers' active licences (a new definition) and drop
   `isInGracePeriod`; (c) implement SDD-001 literally (30 days from `created_at`) and make the gates agree, a behaviour
   change for every new customer; (d) remove both fields from the DTO and the frontend model (a contract change). Until
   decided: (a), unchanged.
2. The customer list's `activeSshSessions` / `activeVncSessions` (constant `0`). The hub counts live sessions per server
   on this node only; a customer's count would be the sum over the customer's servers on this node, which is a per-node
   figure like the dashboard's. Whether to show it, and whether a multi-node deployment needs a shared count, is not
   decided.
3. `activeSshSession` / `activeVncSession` of the server list are per node (a session whose browser socket is on
   another backend node of a multi-node deployment shows on that node's answer only, as the dashboard counters do);
   a docker-exec session is in neither flag.

New tests (database tier unless marked): `http_characterization_admin_tests`:
`the_user_list_shows_blocked_at_like_the_customer_list_and_the_user_updates` (blocked user shows the instant of the
customer list and of a user-update answer, unblocked users `null`, a deleted user not listed, a block shows at once and
an unblock takes it off), `the_cluster_list_shows_each_servers_active_licence_the_server_list_shows_and_its_last_seen_at`
(the cluster list and the server list agree for every server; a paused, an expired and a not-yet-started licence is not
shown although assigned; an active `Level360` shows in its stored spelling; `lastSeenAt` is the stored instant, `null`
when never heard); `http_characterization_streaming_tests`:
`the_platform_admin_server_list_shows_the_live_terminal_and_vnc_sessions_of_a_server` (a registered fake agent with a
terminal tunnel shows `activeSshSession` only, a VNC session `activeVncSession`, a close takes the flag off, no other
server shows one); plain tier, `live_session_count_tests`:
`the_server_list_flags_follow_the_live_sessions_of_each_server` (terminal, VNC, docker-exec, a NATS-relayed session,
all closed). The existing plain test `the_admin_server_summary_carries_last_seen_at_when_the_server_has_one` stays.

QA of VEZHA-93 (independent): one test added, `http_characterization_admin_tests`:
`the_cluster_list_shows_the_newest_licence_in_force_when_a_server_holds_two` (database tier). The dev's world held at most
one licence in force per server, so a cluster list that picked the HIGHEST level instead of the first in force (the newest
activation, the server list's rule) was not caught: a planted failure of exactly that passed the dev's cluster test and
fails this one. Findings left to the owner (nothing here changes behaviour):

* The two lists show the licence the server list has shown since VEZHA-100, the newest activation in force. The level the
  agent is told (`try_effective_license_level`, `resolve_effective_licence`) is the HIGHEST in force. When a server holds
  two licences in force at once, "active licence" of the admin lists and the effective level can differ.
* `activeSshSession` / `activeVncSession` count the sessions whose browser socket is on the node that answers (the hub's
  `tunnel_senders` plus the NATS-relayed `remote_sessions` of that node); a session whose browser socket is on another node
  shows there only, so behind a load balancer the flag can be a false `false`, never a stale `true`. The admin servers page
  loads once (no refresh) and renders a bare check mark for `true`, so it is a snapshot of the moment the page loaded.
* `AgentHub::live_session_counts_of` takes the registry read lock and the relay mutex once PER ROW and scans every tunnel
  each time (cost rows x tunnels): negligible at today's sizes; a per-server map from one scan would make a page of
  thousands of rows linear. Not redesigned.
* Swagger: `GET /platform-admin/servers` (the list that carries the session flags) has no path entry at all, and
  `AdminUserResponse` (used for `GET /platform-admin/users`) omits `email`, `licenseExpiresAt`, `isInGracePeriod`,
  `effectiveLicenseLevel` and, on the PUT answers, `deletedAt`; both were so before VEZHA-93.
* `getUsers()` of the frontend platform-admin service is not called by any component, so no screen renders the user list's
  `blockedAt` (the customer list screen reads its own `blockedAt`).
* SDD-001 (spec 10.1, archived design) DOES define the grace period and the effective level (30 days from `created_at` is
  `Total`; admin DTO carries `IsInGracePeriod` and `EffectiveLicenseLevel`). It is a definition nobody implemented and the
  live entitlement moved to the per-server resolver, so the dev's "no live definition" is right and "no definition anywhere"
  would not be: the owner decision above stands (options a to d).

`grpc_modes::AgentHub::live_session_counts_of` was compiled for tests only (`#[cfg(test)]`); the one line is removed so
the server list can call it (its body and semantics are untouched): a deliberate, minimal touch of `grpc_modes.rs`,
kept in its own commit. `swagger.json` documents `blockedAt` on `AdminUserResponse` and the meaning of the three
nullable fields of `AdminServerSummaryResponse`; the `swagger_spec` pin is re-recorded in one line (length and SHA-256
of the CR-stripped file); other branches in flight re-record the same line, the TL reconciles.

### The metrics vacuum: one at a time, bounded, not back to back (VEZHA-83)

What `VACUUM FULL metric_samples` does: it REWRITES the table into new files and takes an ACCESS
EXCLUSIVE lock on it for as long as that takes, so the agents' ingest writes and every chart read
wait. On a TimescaleDB hypertable it works chunk by chunk (not observable on the plain-Postgres
stand-in, VEZHA-31). The route used to spawn one per call on the shared metrics connection and
drop the result; since VEZHA-83 (`vacuum_gate.rs`, the tests in `vacuum_gate_tests.rs` and
`vacuum_route_tests.rs`):

- **First call**: 202, no body, as before; the run happens in a spawned task. Authorisation is
  unchanged (401 without a bearer, `0x00080038` 403 for a non-admin, the 500 `0x00080029` without
  a metrics database); the gate is looked at only after those.
- **Second answer, while a run is in flight**: `409` with `0x0008003C` ("a metrics vacuum is
  already running"); nothing is spawned. The claim is an RAII permit owned by the task: success,
  failure, timeout, a panic and an abort all give it back.
- **Third answer, right after a run**: `429` with `0x0008003D` ("a metrics vacuum ran recently"),
  until `VACUUM_MIN_INTERVAL` (30 minutes) has passed on the gate's clock, counted from the END of
  the previous run, whatever its outcome (a failed or timed-out run starts the interval too). The
  429 carries no `Retry-After` (only the 503 of the outage contract has one).
- **Bound**: the statement runs with `statement_timeout = VACUUM_RUN_LIMIT` (10 minutes) and
  `lock_timeout = VACUUM_LOCK_WAIT_LIMIT` (30 seconds: an ACCESS EXCLUSIVE request that queues
  behind a long reader would otherwise stall every later reader and ingest write for the whole run
  limit); the task as a whole is dropped after `VACUUM_RUN_LIMIT + VACUUM_GRACE` (20 s) as the
  backstop for a connection that stops answering. A database cancel is a "timed out" outcome, a
  lock timeout or any other error a "failed" one.
- **Connection**: the pool of the metrics database is ONE shared connection, and a server runs one
  statement at a time per connection, so a long `VACUUM FULL` on it would queue every other metrics
  statement (charts, scrapes, the health of the dashboard) behind it for its whole duration. The run
  therefore opens a connection of its own (10 s connect bound), runs the statement outside any
  transaction (`VACUUM` cannot run inside one) and closes it; it costs one extra connection for
  the duration of a run, at most one at a time. `vacuum_route_tests` shows the shared connection
  answering `SELECT 1` while a run waits on a lock.
- **Outcome**: logged (info with `elapsed_ms` on success; warn with the cause on failure or
  timeout; error when the task ended without an outcome) and counted (`VacuumGate::counts`:
  started, completed, failed, timed out, aborted, refused while running, refused too soon; the
  running values are in every log line). The counters are not in the `/metrics` scrape (that
  would change the recorded snapshot of that route); exposing them is an owner decision.
- The state is process memory: two backend replicas could run two vacuums at once.
- **The run's connection is the pool's connection string, the pool's way**: the same
  `connect_postgres_within` (same `NoTls`, same normalisation, so the same `sslmode` behaviour) with
  the pool's own `conn_str`, so whatever reaches the pool reaches the run. A connect failure is
  logged with the driver's text (`failed to connect to metrics-vacuum database: ...`), which carries
  neither the connection string nor the password (tested for refused, unresolvable and both
  spellings of the string); the connection string is not logged anywhere on this path. The session
  settings are `SET` on that connection only (before the statement, outside a transaction); a test
  shows the shared pool's `statement_timeout` / `lock_timeout` unchanged during and after a run and
  the run's backend closed when it ends.
- **A cooling metrics pool (VEZHA-214) does not change the answer**: the route never asks the pool,
  so with the pool in its hold-off the answer is still the 202 it always was; the run makes ONE
  connect attempt of its own (10 s bound), logs its failure, and starts the interval like any other
  ended run, so a loop of calls during an outage costs one attempt per 30 minutes, not one per call.
  Without a metrics database the route is still the 500 `0x00080029` and the gate is not touched.

Owner notes (not implemented here): a run that ends by a failure holds the retry back for the whole
interval (30 minutes), including a failure that held no lock at all (the connect failed during an
outage): the interval protects the table from back-to-back
exclusive-lock waits, and a failed run may have queued such a request for up to the 30 s lock wait,
so it is counted the same as a completed run; the price is that an administrator must wait out the
interval after a transient connect failure (restart of the backend clears it). Whether a failure
before the statement started should be exempt is the owner's decision; the tech lead review left it
as it is, because the same interval is what keeps a loop of calls during an outage (the cooling
pool above) to one connect attempt per interval, and exempting a connect failure would trade that
for an attempt per call (and change what the cooling-pool test pins). The tokio backstop drops the
client, but the driver keeps the socket until the statement in flight is answered and the server
does not look at a closed client while a statement runs: only `statement_timeout` cancels the
statement on the server (the backstop frees the permit, not the database), and a
cancel from outside (`pg_cancel_backend`, SQLSTATE 57014) is counted as a timeout too.

Owner note (not implemented here): the real fix is a maintenance strategy that does not lock the
table: a plain `VACUUM` (no rewrite, no exclusive lock), `pg_repack`, or the TimescaleDB compression
policy that the retention work (BUG-004, BUG-005) already relies on. Which one, and whether this
endpoint should remain, is the owner's decision. The numbers above are constants in
`vacuum_gate.rs` and may be changed there. `POST servers/{id}/clear-metrics` still starts a plain
`VACUUM metric_samples` on the shared connection, ungated (a plain `VACUUM` takes no exclusive lock,
but it does occupy the shared connection while it runs).

### Suite 4: alerts, incidents, notifications, integrity, forensic (VEZHA-47)

`src/http_characterization_alerts_tests.rs`, snapshots under `snapshots/alerts/`
(272 cases, 43 matrices; the memory tier is 31 cases and the two "every route"
sweeps, the rest needs the database). It follows the suite 3 conventions
(a named database world, probes with `rows before -> after`, one matrix per
route over anonymous / platform admin / owner / Admin / Manager / Viewer /
outsider / blocked / deleted, the route-coverage and success-and-denial guards,
`UNCOVERED_BEHAVIOURS` and `PINNED_QUESTIONABLE`, each pinned entry ending with its tracker id).

- **Route ownership.** The suite owns `/api/alert-rules`, the cluster alert
  rules / groups / process favorites / incidents, `/api/notifications/*`, and
  the `web-stats/forensic-report*` and `integrity/*` routes of a server. The
  `deferred_alerts` group and the notifications group are gone from
  `DEFERRED_GROUPS`, and `deferred_agent_facing` no longer matches `web-stats`
  or `integrity` (the route-owner guard keeps exactly one owner per route).
  The agent connected to THIS node through the hub is recorded by suite 5 as
  dedicated tests (it must not re-own these routes), see `UNCOVERED_BEHAVIOURS`
  and "Suite 5". The dedicated tests of the integrity and forensic routes (role gates,
  audit rows, timeouts) are in the suite-5 file too, not in this one (VEZHA-211).
- **The agent proxies.** With no agent and no NATS they answer 502 (`Env::Plain`
  cases). `Env::Nats(reply)` points `NATS_URL` at the NATS stub, which answers
  every `vezha.cmd.*` request like an agent on another node would (success with
  JSON, failure, non-JSON output, empty output); the snapshot lists the command
  type and parameters each route relayed, and matrix rows show
  `agent commands relayed: N` (a denied caller relays 0).
- **Input of the integrity proxies is exact before it is published (VEZHA-128).** The
  checks are the pure helpers of `src/integrity_input.rs` (unit tests in
  `src/integrity_input_tests.rs`), called by the handlers after the sign-in, role and
  licence gates and before the agent command is built, so a refused request relays 0
  commands and writes no audit row. A snapshot stamp (diff start) is `baseline` or exactly
  what the agent writes, `YYYYMMDDTHHMMSSZ` of a month, day, hour, minute and second that
  exist (400 `0x000D0045`; a wrong length keeps `0x000D0044`). The watched directory (create
  and update) is not the filesystem root however it is spelled (`/`, `//`, `/./`, `/..`,
  `/a/..`: 400 `0x000D0048`, the next free code of the family); any other directory is passed on
  exactly as written (`/etc/../var` included). The diff status, fetch and delete routes check
  the watch id of their path like every other watch route (`0x000D0035` / `0x000D0036`; it is
  still not sent to the agent). A pattern is one pattern: a newline, a carriage return, a tab
  or any other control character is refused (400 `0x000D0049`; NUL keeps `0x000D0046`),
  because the agent splits what it receives at every newline. Four snapshots were re-recorded
  as refusals (`integrity_diff_start_refuses_a_malformed_stamp_made_of_the_allowed_letters`,
  `integrity_watch_create_refuses_the_filesystem_root`,
  `integrity_diff_fetch_refuses_an_invalid_watch_id`,
  `integrity_watch_create_pattern_with_a_newline_is_refused`); the database tests are
  `the_integrity_proxies_refuse_malformed_input_and_publish_nothing` and
  `the_integrity_input_checks_run_after_the_authentication_the_role_and_the_licence_gates`.
  QA of the ticket added: the root of a Windows drive (`C:\`, `c:/`, `C:\a\..`, both
  separators; the agent runs on Windows hosts, where such a path is an absolute watch root) is
  the filesystem root too (`0x000D0048`; `C:\inetpub` still passes); a path holding any
  control character is refused with the code a NUL or newline always had (`0x000D0042`); a
  display name holding one is refused (400 `0x000D004A`, the next free code); the database
  tests are `the_integrity_proxies_refuse_the_root_of_a_windows_drive_and_publish_nothing`,
  `the_integrity_proxies_refuse_a_control_character_in_the_path_and_publish_nothing` and
  `the_integrity_proxies_refuse_a_control_character_in_the_name_and_publish_nothing`.
  Known and left as they are (record, not fixed here): the agent also splits a pattern at a
  comma (`parse_pattern_list`: `a,b` becomes two patterns and `{a,b}` becomes two broken ones
  that the agent refuses as an invalid pattern), drops a pattern that starts with `#` and trims
  blanks around each, so the backend cannot make a comma safe without refusing patterns it
  accepts today (the fix belongs to the agent); `validate_report_id` answers `invalid
  report_id` for a watch id too (the other watch routes' snapshots pin that text) and is
  looser than the agent's `is_safe_uuid` (a watch id of the diff routes is never sent to the
  agent); the display name has no length limit; a percent-encoded spelling of a root (`%2F`) is
  a plain name for the backend and the agent alike (neither decodes), so it is not a root.
- **The integrity routes have their own licence gate (VEZHA-129).** **ORCHESTRATOR DEFAULT, pending an
  owner veto** (the owner answered "no preference" to the question, so the orchestrator decided; it is
  recorded here and reversible). Before: the twelve integrity routes (watch list, create, get, update,
  delete, baseline reset, snapshot list, run-now, diff start, status, fetch, delete) called
  `require_total_license`, the gate written for the web forensics routes, so a caller without the Total
  licence read `Web log forensics requires the Total license` (403 `0x000D0032`) about directory
  integrity, and a platform admin was refused like anybody else, unlike every other route that has an
  admin override (`auth.is_admin`, e.g. `require_license_of_cluster_owner_db`). Now: they call
  `require_integrity_license(&state, server_id, &auth)`: (1) a platform admin is exempt (the licence is
  not even read, so a licence-lookup outage 503 `0x000D0047` cannot reach a platform admin on these
  routes either); (2) everybody else is judged by the same check as before
  (`require_total_license_or_refuse`, the loader and resolver of VEZHA-162, the 503 of VEZHA-214) and
  refused with `Directory integrity monitoring requires the Total license`; (3) the CODE stays
  `0x000D0032`: nothing reads the text (the integrity page decides on its own from the server's
  `effectiveLicenseLevel` and shows its own `integrity.licenseRequired` page; only a 403 that reaches the
  page anyway, for instance a licence that lapsed after the page loaded, shows the server text through the
  page's generic error line, now the integrity one), no document pins a different code, and the
  forensics gate shares the code, so a separate integrity code would only be a second number for the same
  refusal. Order is
  unchanged (sign-in, membership, ROLE, then the licence, then the id and body checks, then the send).
  **UNCHANGED on purpose:** the four forensic routes (`forensic_start` / `_status` / `_fetch` /
  `_delete`) keep their text AND their refusal of a platform admin; the decision names the integrity
  routes only. That leaves one visible asymmetry (a platform admin passes the integrity licence gate
  and not the forensics one), listed as an owner note: extending the exemption to the four forensic
  handlers is the same one-line change per handler (`require_integrity_license` with a forensics text),
  and is not done here. The VEZHA-104 / VEZHA-211 audit rows are untouched: an accepted integrity write
  by a platform admin still writes its row (`IntegritySnapshotRun` etc., actor the admin, under the
  cluster of the server). Swagger: the 403 descriptions name the code `0x000D0032` only and are
  unchanged, so the pin is unchanged (100751 B, sha256
  `77007a05ba15c09d9203703e42efdc8c359c90554d1b4cf170c16faa8dccb383`); they do not say that a platform
  admin is exempt (nor do they for any other admin override).
  **How to revert** (back to the shared gate, text and no exemption): in the twelve `integrity_*`
  handlers of `main.rs` call `require_total_license(&state, server_id)` instead of
  `require_integrity_license(&state, server_id, &auth)`, re-record the snapshots below, set the integrity
  rows of the two matrices in `http_characterization_streaming_tests.rs` back to the forensic text and
  to a refused platform admin (`is_integrity_route` becomes `false` for every route), and delete the
  plain test `the_integrity_handlers_use_the_integrity_licence_gate_and_the_forensic_ones_keep_theirs`.
  To keep the new text but refuse a platform admin: delete the `auth.is_admin` early return of
  `require_integrity_license` and flip the platform-admin cells back the same way. **Snapshots:** one
  re-recorded, two added, none else (the platform-admin cell of the FORENSIC routes did not change):
  `integrity_watch_list_on_a_server_without_a_total_licence_talks_about_web_logs` was RE-RECORDED under
  the name `integrity_watch_list_on_a_server_without_a_total_licence` (same 403 `0x000D0032`, the new
  text; reason: the text); ADDED `integrity_watch_list_as_a_platform_admin_skips_the_total_licence`
  (200, the watch list command 34 relayed on a server without a Total licence) and
  `integrity_snapshot_run_now_as_a_platform_admin_skips_the_total_licence_and_is_audited` (200,
  command 33 relayed, `audit_log rows 3 -> 4`); UNCHANGED, same bytes:
  `forensic_start_on_a_server_without_a_total_licence` and
  `forensic_start_as_a_platform_admin_still_needs_the_total_licence`. Tests (suite 5, DB): the three
  matrices `integrity_write_routes_refuse_a_viewer_and_send_the_agent_nothing` and the read-route one
  now check the TEXT per feature and the platform-admin cell per route kind on server db-01 (no Total
  licence and no agent connected there: the platform admin on the seven integrity writes and the five
  integrity reads is past the licence gate and meets the 502 `0x000D0011` of a server without an agent,
  nothing sent, no audit row; on the two forensic writes and two forensic reads it is still the 403
  `0x000D0032` with the forensics text); the accepted case (200, the command relayed, the audit row)
  is pinned by the two added snapshots, which run on the in-process NATS that answers for any server;
  plain: `the_integrity_handlers_use_the_integrity_licence_gate_and_the_forensic_ones_keep_theirs`
  (every handler calls its own gate, after the role gate and before anything is validated or sent).
  QA additions (VEZHA-129): plain `the_platform_admin_exemption_is_only_the_request_claim_and_only_on_the_integrity_gate`
  (the exemption is exactly `if auth.is_admin { return Ok(()) }` in `require_integrity_license`, ahead of the licence
  read; the shared check and the forensics gate never read the caller); DB
  `integrity_licence_exemption_needs_a_verified_admin_claim_and_an_account_in_good_standing` (suite 5: on db-01, over
  the twelve integrity routes, a cluster Owner whose STORED `is_admin` flag is set but whose token has no verified admin
  claim, or plain roles, is refused with the integrity licence text; a BLOCKED or DELETED platform admin with a valid
  admin token is refused for the account, `0x00010017` / `0x00010016`, never reaching the licence gate; no agent
  command, no audit row).
  **TL review (VEZHA-129), decisions and OWNER NOTES.** (a) Consistent with the other gates: the only
  licence-LEVEL gate in the backend is this Total check; the service / container control, prune and
  terminal routes have role gates only (a platform admin passes them through `verify_server_role`), and
  the one other licence rule (`require_license_of_cluster_owner_db`, VEZHA-73) exempts a platform admin
  with the same `auth.is_admin`. So exempting a platform admin from the integrity licence gate matches
  every other gate that distinguishes one; the exemption reads the verified request claim, as `my-role`
  does (`isPlatformAdmin` is `auth.is_admin`), never the stored flag (pinned by the QA tests).
  (b) The four forensic routes were NOT given the exemption: the decision names the integrity routes, the
  forensics refusal of a platform admin is pinned on purpose (`forensic_start_as_a_platform_admin_still_needs_the_total_licence`),
  and changing it moves that snapshot, two matrix cells and the web-stats page. OWNER NOTE: the asymmetry
  (a platform admin passes the integrity licence gate and not the forensics one) is real; closing it is the
  same early return in `require_total_license` plus the snapshot and the matrix cells flipped, and should
  be one decision for both features. (c) Frontend, NOT changed (OWNER NOTE): the integrity page
  (`IntegrityComponent.bootstrap`) and the server page (`ServerDetailComponent.onGatedAction`) judge the
  licence from `effectiveLicenseLevel === 'Total'` for EVERYONE, and so do the processes, terminal, VNC,
  services, containers and web-stats entries; a platform admin on a non-Total server therefore still meets
  the licence-required modal or page, and the backend exemption helps API callers only. The page does know
  the role (`ClusterService.getMyRole` returns `isPlatformAdmin`, loaded in parallel with the server, so a
  client-side exemption needs the page to wait for it) but a change confined to the integrity page would
  leave its entry in the server page and every sibling feature gated differently for the same person; it
  is a UI policy ("a platform admin sees every feature") for the owner to set across all of them. (d)
  Swagger, NOT changed (OWNER NOTE): the twelve integrity 403 descriptions say `no Total licence
  (0x000D0032)` and do not mention the exemption (nor does any other route that has an admin override);
  the document is pinned byte for byte (100751 B), so a wording change is a deliberate re-pin, not a
  by-the-way edit. (e) This section's claim that the licence is not read for a platform admin is the
  intended cost of the exemption: a server whose licence cannot be read still lets a platform admin
  through on these twelve routes.
- **Mail.** `Env::Mail(mode)` configures `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` /
  `SMTP_PASS` / `SMTP_FROM` (the production configuration) for the SMTP stub in
  `Accept`, `RefuseRecipient`, `RefuseMessage`, `RefuseLogin` or `Drop` mode; the
  snapshot lists the messages delivered (envelope, `From` / `To` / `Subject`, the
  body with the six-digit code masked) and whether the backend logged in with the
  configured credentials.
- **Evaluator and notification worker** (`src/alert_eval/tests.rs`,
  `src/notify/tests.rs`): the pure rules (`evaluate_threshold`, dimension filters,
  the dimension hash, the Redis window against the Redis stub) run in every
  `cargo test`; `fire_incident`, groups, auto-resolve, the license metric, rule
  caching, the whole `evaluate`, the dispatcher and the Telegram poller run under
  `--ignored`. An end-to-end test in the suite file
  (`an_incident_starts_is_acknowledged_and_resolves_on_the_production_code_path`)
  creates a rule through the API, plays telemetry into the real `alert_eval::run`
  (NATS and Redis stubs, metrics stand-in), reads the incident through the API,
  acknowledges it, and lets the evaluator resolve it.
- **Incident visibility (VEZHA-123).** The incident list and the three by-id reads (the incident,
  its events, its metric samples) apply ONE predicate (`src/incident_visibility.rs`: a Viewer sees
  the global incidents, a Manager the global ones and those of the rules that target them
  (VEZHA-122, the next entry), an Admin, the Owner and a platform admin everything). An incident the list hides from a caller
  answers a by-id read like an unknown id: 404, the route's own code (`0x00040005`, `0x0004000B`,
  `0x00040012`), the same bytes, after the 401 / 403 of the access checks. The Viewer rows of
  `matrix_get_incident`, `matrix_get_incident_events` and `matrix_get_incident_metrics` and the
  case `get_incident_as_viewer_of_a_non_global_incident_is_not_found` pin that (they pinned the
  bypass before); dedicated database tests in the suite file compare the list with the three
  reads for every role (`every_incident_the_list_returns_is_readable_by_id_and_every_hidden_one_is_not`)
  and the hidden answer with the unknown-id answer byte for byte. The Manager's filter used to
  join on the cluster, not on the incident's rule (one rule targeting the Manager showed them
  every non-global incident of the cluster); VEZHA-122 replaced it, in that one place, by the
  rule of the next entry, so the list and the by-id reads changed together. QA added: the list is compared page by page (sizes 1..100, page 0, one
  past the end, the default window) with the three queries it replaced, kept verbatim in the suite
  file, for every role over the fixture plus edge incidents (no server, a dangling server, a server
  of another cluster, global ones, a deleted rule, a rule group, another cluster's global one) with
  the Manager targeted by a rule of the cluster, by none, and by a rule of another cluster only
  (`the_incident_list_is_what_the_three_queries_it_replaced_returned_for_every_role_and_page`);
  the by-id reads follow the list on the same data. A holder of the legacy `cluster_access_grants`
  table (access, no member role) is refused by the list (403 `0x00040002`) and now by the three
  reads too (403 `0x00040007` / `0x0004000D` / `0x00040014`, the bytes of a caller without access,
  for a global, a hidden and an unknown incident): they used to read the global incidents as a
  Viewer. Without a database the list and the reads stay unfiltered alike (and the metrics read
  needs a database). Not equalised: a hidden id costs about five queries and an unknown one a
  single query (a timing difference); the 403 an outsider gets for an incident of a cluster it
  cannot access, against the 404 of an unknown id, is the access check that runs first, a larger
  existence signal than the timing one (owner decision).
- **What a Manager sees of the incidents of a cluster (VEZHA-122).** The data model decides it.
  An alert rule (`alert_rules`) belongs to ONE cluster, has an optional `target_user_id` (the
  member the rule is for; the frontend rule form has one "for" member selector) and an optional
  `group_id`, and has NO server filter: it is evaluated on the telemetry of EVERY server of its
  cluster (`dimension_filter_json` narrows by metric label, not by server). An incident
  (`incidents`) has NO `rule_id` column: the evaluator stores the rule that opened it as
  `metadata_json.rule_id` (a rule incident, `fire_incident`) or the AND-group as
  `metadata_json.group_id` (a group incident, `fire_group_incident`; it has no single rule), plus
  the `server_id` it fired for. So a rule reaches a server only through the incidents it opened,
  and the join is on the incident's rule, never on the cluster. The rule: **a Manager sees the
  global incidents of the cluster and the non-global ones that a rule of THIS cluster whose
  `target_user_id` is the Manager opened**, that is (a) `metadata_json.rule_id` is the id of such
  a rule, or (b) `metadata_json.group_id` is the `group_id` of such a rule (a group incident is
  shown to a Manager that a member rule of the group targets: the group itself has no target, but
  the member rule the Manager is for is one of the conditions that fired it). The incident's
  `server_id` is not consulted (the rule covers every server of its cluster, and an incident
  stays the rule's when its server is gone). Everything else is hidden from a Manager unless it
  is global: no `metadata_json`, metadata that is not JSON or not an object, neither key, or a
  key that is not the id of a rule of this cluster that targets the Manager (a deleted rule; a
  deleted group, since deleting a group detaches its rules; a rule of another cluster; a rule
  that targets someone else or nobody; a rule the Manager only CREATED) is a dangling reference
  and hides the incident. The decision follows the rule as it is NOW: re-targeting or deleting a
  rule hides its incidents from the Manager at once, and targeting a Manager shows them the
  incidents the rule already opened. Metadata text is tested with `pg_input_is_valid` before it
  is cast, so one malformed row hides itself and cannot fail the list (PostgreSQL 16 or later;
  the pinned image is 18). The predicate is `IncidentVisibility::ManagerScope` in
  `src/incident_visibility.rs`, the only place; Viewer, Admin, Owner and platform admin are
  unchanged. Owner note, not changed here: a Manager targeted by one rule sees that rule's
  incidents on every server of the cluster, which is the rule's own reach. (A Manager could
  still acknowledge any non-global incident of the cluster by id; fixed by VEZHA-124, below.)

  QA of VEZHA-122 (text only; the first two are owner notes, not changed here):
  - *Group incidents, the alternative.* A group (`alert_rule_groups`) has no target column, the
    frontend group form has none (`CreateAlertRuleGroupDto`: name, cooldown, channels), and the
    evaluator notifies a group's incident to the group's CREATOR (`NotifyTo::group`), not to the
    members' targets; a rule that is a member of a group never fires on its own (`fire_incident` is
    skipped for a rule with a `group_id`). So the only place a Manager can be "for" a group
    incident is the `target_user_id` of a member rule, which is the reading kept here. The
    alternative is "a group incident follows the group's creator": a Manager who created a group
    would see its incidents (they are the one notified), a Manager targeted by a member rule would
    not. Not chosen: it would show a group incident to whoever created the group, while a rule
    incident is not shown to the creator of its rule either (the rule above); changing it is one
    more branch in `IncidentVisibility::condition` (`alert_rule_groups.user_id`).
  - *Notified is not visible.* A rule with no target notifies its creator (`NotifyTo::recipient`),
    and a group incident its creator, but the rule above shows a Manager only what a rule that
    TARGETS them opened: a Manager who created an untargeted rule (or a group) is mailed a link to
    an incident that answers 404 to them. This follows the ticket's rule ("hidden unless global");
    whether the creator should see it is an owner decision.
  - *Cost.* Every metadata value is read once per incident (two `->>` of one parse each) and the
    rules that target the caller are read once into a hash (`hashed SubPlan`, one loop): an
    uncorrelated `(cluster, id text) IN (SELECT ...)`, not a correlated `EXISTS`. The first version
    (a correlated `EXISTS` over `alert_rules`, the shape the pre-VEZHA-122 predicate also had in
    its own way) re-scanned the rules and re-parsed the JSON for every (incident, rule) pair.
    Measured on a disposable PostgreSQL 18.6, one cluster, 6,000 incidents (+3,000 of another
    cluster), 400 rules (41 target the Manager), `EXPLAIN (ANALYZE)` of the count and of the page:
    before this ticket (cluster join) 2.4 s each, VEZHA-122 as first written 3.5 s each (the list
    request 3.1 s median against 0.06 s for an Admin), now 0.054 s each (request 0.17 s). At
    60,000 incidents and 2,000 rules (201 target the Manager): 0.27 s each (request 0.6 s; an Admin
    0.07 s): linear in the cluster's incidents, as the Admin's count is, plus one JSON read each.
    No index: the cost is the per-row JSON read, not a missing access path, and an expression index
    would need a schema change for a cost that stays linear. A test pins the plan shape
    (`the_manager_condition_probes_a_hash_of_the_targeting_rules_and_never_rescans_them_per_incident`).
  - *PostgreSQL 16 or later.* `pg_input_is_valid` exists from 16 on; on 15 or older the Manager
    list and the three by-id reads would answer 500 (unknown function). Every environment in the
    repository is 18: the CI/test image `neemle/pg.lite:18` (18.6, `scripts/ci/start-postgres.sh`,
    `scripts/test-db.sh`), `docker-compose.yml` (`postgres:18`, `timescale/timescaledb:latest-pg18`)
    and `stack/stack.yml` (`postgres:18-alpine`). A deployment on an older server must be upgraded
    first.
  - *Edges kept.* Ids are compared as text, exactly as the evaluator writes them (lower-case,
    `Uuid::to_string`): metadata that spells an id in upper case, nests it, or puts a rule id in
    the group slot (or the reverse) follows nothing. The in-memory fallback (no database) never
    filtered by role and still does not. `alert_eval.rs` `resolve_stale_incidents` still casts
    `metadata_json::JSONB` without the validity guard: one row whose metadata is not JSON (the
    evaluator itself writes none; `unwrap_or_default` of its own serialisation would write an empty
    text) fails that query for the whole server on every telemetry batch; left alone as outside this
    ticket (`alert_eval.rs` is out of its scope).
- **Acknowledging an incident (VEZHA-124).** `POST .../incidents/{id}/acknowledge` (database
  only) answers, in this order: 404 `0x00040016` unknown cluster, 403 `0x00040017` no access,
  404 `0x00040018` unknown incident (or one of another cluster), 403 `0x00040019` a Viewer,
  403 `0x0004001A` a Manager of a global incident (the role gates), then the visibility of the
  list: an incident the list hides from the caller (a non-global incident that no rule of the
  cluster targeting the Manager opened, VEZHA-122; Admin, Owner and platform admin see all)
  answers as an unknown id, 404 `0x00040018`, the same bytes (`ensure_incident_visible`, the
  predicate of the list and the by-id reads). The write is ONE statement, `ACKNOWLEDGE_INCIDENT_SQL`
  (a `WITH` of the guarded `UPDATE ... WHERE acknowledged_at IS NULL` and the event and audit
  inserts that read from it; no transaction, the precedent is `ISSUE_LICENSE_SQL`), so the first
  acknowledge sets the acknowledger and time and writes exactly one incident event (kind
  `Acknowledged`, the evaluator's PascalCase naming next to `AlertTriggered`,
  `GroupAlertTriggered` and `AutoResolved`; the message is `Acknowledged by <user id>`) and one
  `AcknowledgeIncident` audit row; every later call (the same or another user, sequential or
  parallel, from one backend or several) answers the same 200 body (the first acknowledger and
  time) and writes nothing. The events route lists the new event after the evaluator's, with the
  existing four fields; an incident acknowledged before this change has no event and gets none.
  No NATS message is published: no event kind of the evaluator is published by the event (the
  evaluator publishes `vezha.incident.started` / `resolved` itself). Notes, not changed here:
  - *Owner decision: an ENDED incident is still acknowledged.* An incident is ended when
    `ended_at` is set (the evaluator's `AutoResolved` sets it and `resolve_stale_incidents` marks
    nothing else; there is no status column), whichever user or evaluator ended it. The web UI's
    incident list shows the Acknowledge button on every unacknowledged incident, ended ones
    included (`isNew`), and its click handler has no error branch, so a refusal (a new 409) would
    be a button that does nothing on every click. The answer is kept as it was (200, the end
    untouched); refusing it needs the button hidden for an ended incident first (frontend) and
    then one guard `AND ended_at IS NULL` plus a code in the statement.
  - *The audit row is now part of the statement.* It used to be written by a second statement
    whose failure was only counted (`audit_write_failures`); now a failing audit insert fails the
    acknowledge with the 500 of a database error and acknowledges nothing (nothing writes to
    `audit_log` that can fail here: no foreign key but the cluster the handler just read).
  - *Role gates before the incident's existence for a Viewer.* The incident is loaded before the
    Viewer gate, so a Viewer gets 403 for an incident id that exists (hidden or not) and 404 for
    one that does not: an id probe, as before (ids are random UUIDs). Closing it means moving the
    Viewer gate before the load, which changes the unknown-id answer of a Viewer.
  - *The visibility check and the write are two statements*, as the by-id reads and their
    answer are: a Manager de-targeted between them still acknowledges that one incident.
  Planted failures (run once, not kept): the visibility call removed fails the three
  Manager tests (`a_manager_acknowledges_what_a_rule_of_theirs_opened...`,
  `the_manager_acknowledges_exactly_the_incidents_the_list_shows_them` and the plain
  `the_acknowledge_is_one_statement...`); the audit insert reading from the incident instead of
  from `acked` (an unconditional row) fails the second-acknowledge, both parallel tests and the
  plain test.

  QA of VEZHA-124 (three tests, text only otherwise; the first is an owner note, not changed here):
  - *The audit failure policy differs from VEZHA-214.* Every other audit row of the backend is
    written by `write_audit_log`, whose failure is only counted and never fails the call; the
    acknowledge is now the one route whose audit row is part of an atomic statement, so a failing
    audit insert answers 500 `0x00FF0002` (the database's text is not shown) and acknowledges
    nothing (no event, no row, the caller can retry), and the failure is logged by `db_error` but
    not counted in `audit_write_failures`. The alternative (the audit row from a second statement)
    cannot give "exactly one audit row" without a transaction, which the shared connection does not
    allow. Pinned by `a_failing_audit_insert_fails_the_acknowledge_and_acknowledges_nothing`.
  - *The hidden answer is the unknown-id answer in every header*, not only the content type that
    `wire_bytes` compares: `a_hidden_incident_answers_the_acknowledge_with_every_header_of_an_unknown_id`.
  - *An ended incident acknowledged later lists its event after the `AutoResolved` one* (the events
    route orders by `created_at`) and keeps its end:
    `acknowledging_an_ended_incident_lists_its_event_after_the_resolution`.
  - *Planted failures of the QA* (run once, not kept): the event insert not reading from `acked`
    fails the second-acknowledge test, both parallel tests and the events-route test; the
    visibility check moved AFTER the write fails only
    `a_manager_acknowledges_what_a_rule_of_theirs_opened...` (its `a refusal writes nothing`
    assertion; the by-id consistency test checks the answer, not the footprint).
- **The server of an incident (VEZHA-120).** The incident object has ONE server field pair,
  `serverId` and `serverName` (the events and metrics routes answer no server field; the frontend
  reads `serverName` and falls back to `serverId`, `incident.model.ts`). Before this ticket the
  same incident was named three ways: the list (`list_incidents_by_cluster`) resolved `serverName`
  as `COALESCE(alias, hostname, name)` (so `web-01.example.test`, and `""` for a server whose alias
  is the empty string), `GET .../incidents/{id}` as `COALESCE(NULLIF(alias, ''), name)`
  (`web-01`), and the acknowledge answer never resolved it (`null`; since VEZHA-124 it re-reads
  the incident, the name was simply not looked up). Now the three routes read the incident through
  ONE select, `INCIDENT_WITH_SERVER_NAME_SQL` in `main.rs` (a scalar subquery on `servers`, so the
  list also lost its second query), and map the row with ONE function,
  `incident_response_from_row`. The value is **the alias unless it is empty, else the server's
  name**, which is what the by-id read answered, what the evaluator's incident messages call the
  server (`alert_eval.rs`) and what the frontend shows for a server everywhere
  (`alias || name || hostname`; `name` is `NOT NULL`, so the hostname is never reached); `null`
  only when the server row does not exist (an incident outlives its server only through the
  database: the server-delete route removes the incidents of the server), the same on every
  route (it already was: list, GET and acknowledge all answered `null` there). `serverId` is the
  incident's `server_id` as before, so a deleted server keeps its id. No field was added or
  renamed, the field order is the one pinned, and authorisation, visibility and status codes are
  unchanged. Not changed here (out of scope or not an incident object): the in-memory fallback
  (no database; no route creates an incident there, `serverName` stays `null`), and the
  evaluator's notification text, which names a server that no longer exists by its id.
  Snapshots re-recorded (every line reviewed; before -> after): the list snapshots
  (`list_incidents_as_owner_shows_all_newest_first`, `..._as_a_platform_admin_is_an_admin_view`,
  `..._second_page`, `..._page_size_is_clamped_to_one`, `..._page_size_is_clamped_to_one_hundred`,
  `..._page_zero_and_negative_become_page_one`): `serverName` `web-01.example.test` -> `web-01`;
  `list_incidents_of_an_empty_cluster`: `""` -> `cache-01`; the five acknowledge snapshots
  (`acknowledge_incident_ok`, `..._by_the_cluster_admin`, `..._by_a_platform_admin`,
  `..._that_has_ended_is_accepted`, `..._twice_keeps_the_first_acknowledger_and_audits_once`):
  `null` -> `web-01` (four) and `null` -> `primary db` (the ended incident, whose server has an
  alias). Every other incident snapshot is unchanged (the by-id reads already answered the
  canonical value). One more pin changed: the list assertion `serverName` of the lifecycle test
  `an_incident_starts_is_acknowledged_and_resolves_on_the_production_code_path`
  (`web-01.example.test` -> `web-01`). Planted failures (run once, not kept, in a separate copy of the tree): the
  list reverted to `COALESCE(alias, hostname, name)` and the acknowledge answer reverted to the
  unresolved `null` both fail the dedicated test, which names every route and role that disagrees. The dedicated test
  `the_same_incident_names_its_server_alike_on_the_list_the_read_and_the_acknowledge_for_every_role`
  reads the same incidents (a server whose hostname differs from its name, one with an alias, a
  global incident, an incident of a deleted server, a Manager's own rule, a server with an empty
  alias) through the list, the by-id read and the acknowledge as the Owner, a cluster Admin, a
  platform admin, a Manager and a Viewer (what a role may not see answers as before) and demands
  the identical pair everywhere, `null` for the deleted server on every route, and no server key
  in the events and metrics answers. The `PINNED_QUESTIONABLE` entry of the alerts suite now
  says FIXED.
  QA of VEZHA-120 (owner notes, nothing changed for them): (1) planted failures, one at a time in a
  separate copy: the by-id read reverted to `COALESCE(alias, hostname, name)`, the acknowledge
  re-read dropping the name, the list back on a second query with the old `COALESCE`: each fails
  the dedicated test and names exactly the routes that were planted. (2) The scalar subquery is
  keyed on `servers.id` (the primary key): `EXPLAIN ANALYZE` on 200,000 incidents and 2,000 servers
  shows one `servers_pkey` index scan per row (no sequential scan of `servers`), 0.8 ms for a page
  of 100 and 5.7 ms for a page of 1000. The select is evaluated for the rows an `OFFSET` skips
  too, so a very deep page (offset 50,000) costs about 175 ms instead of about 11 ms (the old
  second query only named the 100 rows of the page); the list has no offset cap (`pagination.rs`),
  only the page size is capped at 100. Left as is; selecting the page first and naming only its
  rows would keep the cost flat. (3) The subquery has no cluster predicate (`servers.id =
  incidents.server_id` only, as the old list and by-id read): an incident row that names a server
  of ANOTHER cluster would answer that server's name. No route can write such a row
  (`alert_eval.rs` takes the server from the telemetry of the same cluster, no FK
  `incidents.server_id -> servers.id` exists, no route moves a server between clusters), so it is
  reachable by hand-written data only. Adding `AND s.cluster_id = incidents.cluster_id` would
  answer `null` there. Owner decision. (4) An alias of only white space is not empty to
  `NULLIF(alias, '')`, so it would be shown as is (the old by-id read and the evaluator's
  notification do the same); the server update route trims the alias and stores none for an
  empty result (`sanitize_label_text`), so only a row written before VEZHA-169 or by hand can
  hold one.
- **Dimension filters (VEZHA-109).** `dimensionFilterJson` is a JSON object of string keys
  to string values. POST and PUT of an alert rule answer 400 `0x0005001F` for anything the
  evaluator would not parse and for a repeated key, an empty or whitespace-padded key, an
  empty or whitespace-only value, a control character, more than 16 keys, a key over 128
  bytes, a value over 1024 bytes or text over 4096 bytes (on POST the check runs after the token
  and before any lookup, so a caller without access to the cluster gets the same 400; on PUT it
  runs after the 404 and 403 gates, like every other body check of VEZHA-107, so only the rule's
  owner and a platform admin are told). The
  evaluator selects NOTHING with a stored filter that does not parse (it used to select
  everything) and logs `alert rule has a malformed dimension filter` once per rule id and
  process, with the `rule_id` and never the filter or a label value; a rule fixed and then
  broken again under the same id is not logged a second time until the process restarts. Rules
  stored before the fix go quiet; the owner finds them with this read-only query (PostgreSQL
  16 or later; it lists a rule whose filter is not a JSON object of strings, and also one
  that holds a `\u0000` escape, which PostgreSQL cannot store as `jsonb` but the evaluator
  reads):
  ```sql
  SELECT id, cluster_id, user_id, metric_key, dimension_filter_json
  FROM alert_rules
  WHERE dimension_filter_json IS NOT NULL
    AND CASE
          WHEN NOT pg_input_is_valid(dimension_filter_json, 'jsonb') THEN true
          WHEN jsonb_typeof(dimension_filter_json::jsonb) <> 'object' THEN true
          ELSE EXISTS (SELECT 1 FROM jsonb_each(dimension_filter_json::jsonb) AS e
                       WHERE jsonb_typeof(e.value) <> 'string')
        END;
  ```
  The tests that read the log use the process-wide capture of `enrolment_otp_tests`
  (`capture_warnings`) and look only at the lines that name their own rule id: a capture
  scoped to the thread (`set_default`) loses events when another test reaches the same
  `warn!` at the same time and failed 5 runs in 12 (VEZHA-165).
- **Rule input checks (VEZHA-107).** POST and PUT of an alert rule answer 400 `0x00050020` for
  a comparator the evaluator does not know (the list is `alert_eval::Comparator`, the one the
  evaluator itself matches on: `Above`, `above`, `Below`, `below`, exact), `0x00050021` for a
  `cooldownSeconds` outside 1 to 86400 (1 to 59 are accepted and fire as 60 s) and `0x00050022`
  for a level that is switched on without a threshold in the request (an explicit 0 is a
  threshold; on PUT only a level that is stored as off and is switched on needs one). The texts
  name the field and never echo the input. Order: POST checks the token, then the body (dimension
  filter, comparator, cooldown, thresholds), then the cluster; PUT checks the token, the rule
  id, the 404, the 403 and only then the same body checks, before the first field is written
  (both stores: `alert_rule_validation_tests.rs`, in memory in every `cargo test`, the database
  copies under `--ignored`). Rules stored before the checks are not re-validated. Not checked:
  the order of the warning and critical thresholds (VEZHA-115: since then refused with
  `0x00050025`, see "Alert evaluator: sequence 0, the dimension hash, the order of the
  thresholds") and the `cooldownSeconds` of an
  alert rule GROUP (any integer is stored, the evaluator clamps it to 60 s).
- **Rule references (VEZHA-108).** POST and PUT of an alert rule answer 400 `0x00050023` for a
  `groupId` that is not a group of the rule's cluster (the group is looked up in
  `alert_rule_groups` by id AND cluster: a group of another cluster and one that does not exist
  get the same code and the same bytes, so the answer never tells whether a group id exists in a
  cluster that is not the caller's) and `0x00050024` for a `targetUserId` who is not a member of
  that cluster: the dispatch's own check (`alert_eval::target_may_be_notified`, shared, not
  copied: owner, `cluster_members` row, holder of a `cluster_access_grants` row, platform admin).
  PUT checks against the cluster of the STORED rule (the cluster in the path is ignored, as
  before) and checks `targetUserId` the same way (since VEZHA-119 it also stores it). The group is
  checked before the target. Order: the 401 / 404 / 403 gates and the older body checks
  (`0x0005001F`, `0x00050020` to `0x00050022`) come first, then the uuid parse (`0x00FF0006`, an
  empty string is no uuid, as before), then these checks, then the write. Absent and `null`
  references are not looked at. The in-memory store has no groups, so every group id is
  unknown there. Tests: `alert_rule_reference_tests.rs` (in memory in every `cargo test`, the
  database copies under `--ignored`) and the four re-recorded cases of the alerts suite.
  **Rules stored before the check are not touched and are not re-validated.** A rule whose
  `group_id` names a group row that does not exist still NEVER FIRES (the evaluator skips every
  rule that has a group id on its standalone path and the group evaluation drops a group it
  cannot load), and nothing reports it; a rule with a group of ANOTHER cluster is still
  evaluated as a member of that group (the group's name, cooldown and channels, in the rule's
  cluster); a rule whose target is no longer or never was a member still raises its incident
  but notifies nobody (VEZHA-132). An operator finds them with these read-only queries:
  ```sql
  -- rules whose group row is missing (never fire) or belongs to another cluster
  SELECT r.id AS rule_id, r.cluster_id, r.group_id,
         CASE WHEN g.id IS NULL THEN 'group row missing: never fires'
              ELSE 'group of another cluster' END AS problem
    FROM alert_rules r LEFT JOIN alert_rule_groups g ON g.id = r.group_id
   WHERE r.group_id IS NOT NULL AND (g.id IS NULL OR g.cluster_id <> r.cluster_id);

  -- rules whose target is not (or no longer) of the cluster: nobody is notified
  -- (add the last NOT EXISTS only where the optional table cluster_access_grants exists)
  SELECT r.id AS rule_id, r.cluster_id, r.target_user_id
    FROM alert_rules r
   WHERE r.target_user_id IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM clusters c WHERE c.id = r.cluster_id AND c.owner_id = r.target_user_id)
     AND NOT EXISTS (SELECT 1 FROM cluster_members m WHERE m.cluster_id = r.cluster_id AND m.user_id = r.target_user_id)
     AND NOT EXISTS (SELECT 1 FROM app_users u WHERE u.id = r.target_user_id AND u.is_admin)
     AND NOT EXISTS (SELECT 1 FROM cluster_access_grants a WHERE a.cluster_id = r.cluster_id AND a.user_id = r.target_user_id);
  ```
  Repair is the owner's: edit the rule (a PUT that names a good group), or delete it. A PUT
  whose `groupId` EQUALS the one the rule already stores is not checked (decided at TL review of
  VEZHA-108: the edit form re-sends the stored group on every save and the PUT could not detach it (VEZHA-119 does),
  so a rule stored with a foreign or dangling group would otherwise never be
  editable from the UI); any other group is checked as on create, and an unchanged group does
  not excuse a bad `targetUserId`. Test:
  `database_an_unchanged_stored_group_is_not_checked_again_on_update`. Frontend, not changed
  here: the group dropdown lists the groups of all the user's clusters, not of the chosen one, so
  picking another cluster's group now answers 400 `0x00050023`.
- **Rule group write responses (VEZHA-118).** POST and PUT of an alert rule group answer with the
  group's rules nested exactly as GET (single and list) nests them: the same
  `AlertRuleResponse` DTO, oldest rule first (`created_at`), every rule of the group for every
  caller who may read it (GET never filtered the nested rules by caller, and neither does a write).
  Before, both answered `rules: []` whatever the group held (found by the snapshots of
  VEZHA-47). A new group still answers `[]`, because it has none. All four answers read the
  rules through one function (`load_alert_rule_group_rules`), run AFTER the write on the
  connection that wrote: the pool shares one connection and no handler runs a transaction, so a
  single statement cannot hold both, and the read cannot see anything older than the write
  because it is sent on the same connection once the write has completed. Every other field,
  the status and the headers are as before, and the refusals (401, 404, 403, validation) come
  first, unchanged, with no `rules` in them. The in-memory store keeps no groups (POST answers
  500 `0x00050016`, GET / PUT / DELETE of one answer 404), so there is nothing to nest there.
  Tests: five re-recorded database-tier cases of the alerts suite, the PUTs on the group that
  holds two rules (`update_group_ok_by_its_creator_answers_with_its_rules`, formerly
  `update_group_ok_by_its_creator_and_drops_the_rules_from_the_answer`,
  `update_group_by_the_cluster_owner_is_accepted`, `update_group_by_a_platform_admin_is_accepted`,
  `update_group_null_clears_the_channels` (renamed by VEZHA-119), `update_group_empty_body_changes_nothing`: their
  nested rules are byte for byte those of `get_group_ok_with_its_rules`; `create_group_ok` is
  unchanged, a new group has none), and four database tests
  in the alerts suite that compare the write answer with the GET bytes for every role
  (`a_new_group_answers_no_rules_and_the_same_bytes_as_its_get`,
  `a_put_of_a_group_with_two_rules_answers_those_rules_in_the_order_and_bytes_get_nests_them`,
  `every_put_answers_what_get_answers_for_each_group_and_each_caller_who_may_write`,
  `rules_made_through_the_api_show_in_the_put_answer_and_a_refused_write_carries_none`). The
  swagger document already says the group answer has `rules` and is unchanged. The frontend
  ignores the write answers (it reloads the list), so nothing there changed. QA (VEZHA-118):
  the PUT gate is the group's creator, the cluster owner or a platform admin, and it never looks
  at the cluster membership of the creator, while GET refuses a caller without access to the
  cluster (`0x00050015`). A creator who has left the cluster therefore must not read the nested
  rules (other users' rules, their targets and channels) through the PUT answer: `update_alert_rule_group`
  decides it before the write with the gate GET uses (`has_cluster_access_db`) and answers
  `rules: []` to such a caller, exactly what the route answered before this ticket (test
  `a_put_by_the_creator_of_a_group_who_left_the_cluster_answers_no_rules`). Whether that PUT
  should be allowed at all is an owner decision, not made here (it is the VEZHA-119 neighbourhood:
  DELETE and PUT of a group also ignore the cluster id of the path). A write whose rules cannot be
  read (the statement fails after the write was stored) answers 500; the write stays (no
  transaction), so a retried POST stores a second group, as it always could when the read of the
  created row failed; a retried PUT is idempotent (test
  `a_write_whose_rules_cannot_be_read_answers_500_after_the_write_was_stored`). The list route
  sends the same one rules statement per group as before (the text is unchanged; the N+1 is the
  existing shape), and the rules of a group are ordered by `created_at` alone, so rules with an
  equal `created_at` have no defined order (the same for GET, the list and the writes).
- **Clearing a reference on PUT (VEZHA-119).** PUT of an alert rule or of a rule group read its
  body as plain `Option<T>`, so an explicit `null` and an absent field were the same "keep the
  stored value": a rule could leave its group only by the group being deleted, `channelsJson`
  (rule and group) could never be emptied (the group's UPDATE was `COALESCE($4, channels_json)`),
  and the `targetUserId` of a rule update was checked (VEZHA-108) and then dropped.
  *Step 0 on the tip (0e3b9b3), real routes over a disposable Postgres:* five of the new
  database tests failed with the stored value unchanged (`groupId: null` left the group, the
  PUT of another member answered the old target, `channelsJson: null` left the channels of a
  rule and of a group); the three that guard what must not move passed. The decision per field:

  | field | absent | `null` | text / value |
  |---|---|---|---|
  | rule `groupId` | keeps | detaches the rule | a group of the rule's cluster (`0x00050023` otherwise), as on create; the unchanged stored group is not looked at (VEZHA-108) |
  | rule `targetUserId` | keeps | clears the target (the rule's creator is notified, as for a rule created without one) | a member of the rule's cluster (`0x00050024` otherwise, the very answer create gives), now STORED |
  | rule `channelsJson` | keeps | clears (NULL) | blank text clears too; any other text (an empty list `[]` too) is stored as sent, as on create |
  | group `channelsJson` | keeps | clears (NULL) | as the rule's |
  | group `name`, `cooldownSeconds` | keep | keep (NOT NULL columns) | as before |

  An empty text for an id is still no uuid (`0x00FF0006`), as before. **One mechanism:** the
  tree had no double-option helper (the server alias uses "empty text clears", which would turn
  `groupId: ""` from a 400 into a clear), so there is ONE small `present_or_null` serde helper
  and `Option<Option<T>>` fields (`Some(None)` is the explicit null); the clearing text rule of
  `channelsJson` is one function (`channels_json_change`). A refused request still applies
  nothing, a clear included; the gates and the older body checks come first, unchanged. The
  in-memory store follows the same rule (it has no groups). A full object that equals the stored
  rule changes nothing (the stored row is byte for byte the same; test below).

  **Decision, `targetUserId` of a rule GROUP.** The ticket named the group; the field that was
  silently dropped is the RULE's. A group has no target (the table has no such column, create
  takes no such field and no answer carries one), so there is nothing to honour or to refuse
  and the same body field is ignored by create and by update alike: a test pins that the stored
  group, the PUT answer and the GET answer are unaffected. Making a group target someone would
  be a new feature (a column, the dispatch, the UI), not a bug fix; if the owner wants
  `targetUserId` on a group refused instead, it is one more check in `update_alert_rule_group`
  and in create (a new code is then the owner's call).

  **Owner notes.** (1) The web form used to send `groupId: this.formState.groupId || undefined`
  and `channelsJson: ... : undefined` on an edit, so an emptied group or a deselected channel list
  was an ABSENT field and kept the old value. The QA of this ticket changed the edit (and only
  the edit) in `alert-rule-list.component.ts` to send `null` for an emptied group and an emptied
  channel selection (the DTO fields `UpdateAlertRuleDto.groupId` / `channelsJson` and
  `UpdateAlertRuleGroupDto.channelsJson` are typed `string | null`; the create DTO and the
  create call are unchanged); the form never sends `targetUserId` on an edit, and the group form
  has no channel field. A side effect to know: a rule whose stored `channelsJson` the form cannot
  read (not a JSON list) shows no selection, so saving it from the form now clears it (before, it
  was kept). (2) A cleared `channelsJson` is "no selection", which the dispatch reads as
  EVERY verified channel of the recipient (`parse_channel_selection`: NULL, blank, `[]` and
  `null` are all `All`), not "no channel": there is still no way to say "notify nobody". (3)
  A `targetUserId` that is a member today is stored; a target who later leaves the cluster
  makes the rule notify nobody (VEZHA-132) and, because an update always checks a non-null
  target, a form that re-sent that stale target would be refused `0x00050024` (the form does
  not send it today). (4) `dimensionFilterJson` has the same "cannot be cleared" shape; it was
  not in the ticket and is left as it was. (5) `swagger.json` documents the new meaning of
  `null` and the stored target; the `swagger_spec` pin was re-recorded deliberately by running
  the suite with `VEZHA_UPDATE_SNAPSHOTS=1` and checked against the real file: 97296 bytes
  after CR stripping (`tr -d '\r'`) and LF normalisation, sha256
  `8a00b15449ad50c47cb9de73c11df604c672752e43cc6e6279f4f142dd2c0157` (was 96797 bytes,
  `3f443434...`).

  Pins re-recorded (each diff line reviewed):

  | row | before | after | why |
  |---|---|---|---|
  | `update_alert_rule_cannot_change_the_target_user_or_clear_the_group` (renamed `update_alert_rule_null_clears_the_target_user_and_the_group`), body `{"groupId":null,"targetUserId":null}` | answer `groupId` and `targetUserId` unchanged; rules attached to a group 3 -> 3, rules targeting the manager 1 -> 1 | answer both `null`; 3 -> 2 and 1 -> 0 | the pin recorded the defect |
  | `update_group_cannot_clear_the_channels` (renamed `update_group_null_clears_the_channels`), body `{"channelsJson":null}` | `channelsJson: "[\"email\"]"` kept | `channelsJson: null`; the nested rules are unchanged | the pin recorded the defect |
  | `swagger_spec` | 96797 bytes, `3f443434...` | 97296 bytes, `8a00b154...` | descriptions of `channelsJson`, `groupId`, `targetUserId` and the 400 text of PUT alert rule |
  | the pin text of the alerts suite for these two cases and the VEZHA-108 sentence | "cannot clear" | FIXED by VEZHA-119 | text only |

  Tests: `alert_rule_clear_tests.rs` (4 plain: the request reading of rule and group, the
  clearing rule, the in-memory store; 8 database tests: `database_put_rule_group_id_absent_keeps_and_null_detaches`,
  `database_put_rule_channels_json_absent_keeps_null_and_blank_clear`,
  `database_put_rule_target_user_id_is_stored_checked_and_cleared_by_null`,
  `database_put_rule_one_request_clears_all_three_and_edits_another_field`,
  `database_put_rule_a_full_object_changes_only_what_it_sets`,
  `database_put_rule_a_refused_request_clears_nothing_and_new_values_are_checked`,
  `database_put_group_channels_json_absent_keeps_null_and_blank_clear`,
  `database_put_group_has_no_target_user_id_and_one_in_the_body_changes_nothing`); in
  `alert_rule_reference_tests.rs` the loop that expected `{"groupId":null,"targetUserId":null}`
  to keep the references no longer lists it (that body clears now). Planted failure (the helper
  reading `null` as absent again): 8 of the 12 new tests fail, among them the plain ones.
  QA added two database tests to the same file:
  `database_put_wrong_types_and_repeated_keys_apply_nothing_and_required_nulls_keep`
  (a field of another type or a repeated key is refused as a whole and applies nothing, for the
  rule and the group; a `null` of `metricKey`, `comparator`, `cooldownSeconds`, `warnEnabled`,
  `critEnabled` or `dimensionFilterJson` keeps the stored row byte for byte) and
  `database_put_group_a_refused_caller_or_unknown_group_clears_nothing` (a Manager who neither
  created the group nor owns the cluster gets 403 `0x0005001B`, an unknown group 404, and the
  stored group is the same row). Frontend: four specs in
  `alert-rule-list.component.spec.ts` (an emptied group and channel selection are sent as `null`
  on an edit, a kept one is sent as the value, `targetUserId` is never sent on an edit, the
  create DTO still leaves the empty ones out).

- **Shared helpers.** `call`, `scalar`, `code_of` and the read / write matrix
  builders moved from suites 2 and 3 into `characterization.rs` (suites 1-3
  snapshots are byte-identical); the suites keep thin wrappers only where they
  fix an actor set.
- **Boundaries.** Time constants are pinned half a second either side (cooldown
  clamp 59.5 / 60.5 s, rule cache 29.5 / 30.5 s, the email resend guard 8.5 / 7.5
  minutes to expiry, code and link-token lifetimes within 10 s of 10 / 15 minutes);
  `UNCOVERED_BEHAVIOURS` lists what a smaller change would still not show and the
  one equivalent mutation (rows per metric INSERT).
- Run just the suite: `cargo test -p vezha-backend -- --ignored
  http_characterization_alerts` (add `--include-ignored` for both tiers);
  `VEZHA_CASE=send_otp` re-runs the cases whose name contains it.

### Suite 5: server operations, tunnels, streams (VEZHA-48)

`src/http_characterization_streaming_tests.rs`, snapshots under
`snapshots/streaming/` (133 cases, 13 matrices; 21 cases run without a database,
the rest and every matrix need it). It follows the suite 3 / 4 conventions and
adds two things the earlier suites could not do: requests over a real socket, and
an agent that is really connected to the hub.

- **Route ownership.** 12 routes, everything `DEFERRED_GROUPS` held except the
  prometheus endpoints: live-telemetry and historical-metrics-stream (SSE),
  services (list, control), docker (containers list / control / logs, image prune),
  the terminal, VNC and docker-exec WebSockets, and the platform-admin dashboard
  WebSocket. The server routes suite 2 already recorded (get / update / delete /
  pause / upgrade / reconnect-otp / license-assignments / license-log /
  metrics-range / historical-metrics) and the forensic / integrity proxies
  (suite 4) are not re-owned: their snapshots and matrices stay in suite 4 (`snapshots/alerts/`), but
  the DEDICATED tests of those routes (the role gates of VEZHA-104, 211 and 216, the audit rows, the
  timeouts, the relay) are in the suite-5 file, `http_characterization_streaming_tests.rs`, because
  they need what only that file has: the fake agent connected to the hub, the paused clock and the NATS
  stub's reply modes. Look there, not in `http_characterization_alerts_tests.rs`, for the tests named
  `integrity_*`. The guards accept `101` as the success of a
  WebSocket route, and a case path may carry a concrete value where the route has a
  parameter (`/services/nginx.service/restart`).
- **Execution modes** (`characterization::Transport`, set per case with
  `.over_socket()`, `.websocket(frames)`, `.websocket_closed_by_server()`,
  `.websocket_until_stop(frames, command)`, `.sse(events)`, per matrix with
  `.transport(..)`). A WebSocket case records the handshake (a refused one is
  simply the HTTP answer, 401 / 403 / 404 ...), the frames the client read, whether
  the server kept the socket open (a ping answered by a pong proves it, no sleep),
  and the server's side of a client close; an SSE case records the events it read
  and whether the server ended the stream. A matrix cell over a WebSocket or SSE
  route shows the status of the handshake / response head (`101`, `200`, `403 ...`).
- **`Env::Agent(script)`.** The agent of web-01 is connected through the real
  ingress gRPC server and the hub holds its first telemetry sample (2 services, 1
  container). `AgentScript::Obliging` answers every command with success and
  `agent output for command <type>`, `Failing` with success=false, `Json` with
  `{"stub":true,"commandType":n}`, `Silent` never. The snapshot lists the commands
  and tunnel data the agent received during the call (session ids as `<uuid-N>`).
- **What the dedicated tests assert** (`tunnel_*`, `sse_*`, ...): bytes relayed
  UNCHANGED in both directions (every byte value, 100 KB blobs, an RFB handshake and
  a pointer event, ordered bursts) for the terminal, VNC and docker exec; the
  action codes (1 data, 2 resize / VNC input); resize JSON as text or binary; text
  frames that are dropped (terminal) or forwarded as input (VNC); session isolation
  between two sockets, data for a stranger's session and from ANOTHER AGENT being
  dropped; close semantics (client close -> stop command with the same session id,
  close audit row; the server answers a close by dropping the connection; the agent
  going away leaves the socket open until the next keystroke; an `exited`
  notification does not close); the 60 s session watchdog: what a tick ends (blocked,
  deleted, removed from the cluster, demoted below Admin for a tunnel, a deleted or moved
  server, a withdrawn grant) and what it keeps (an authorised Owner, Admin, platform admin or
  grant holder across many ticks, a demoted member's SSE stream, an outage), for all three
  tunnels, over NATS and for the SSE stream, see "Session watchdog" above (VEZHA-139);
  revocation between two ticks; the terminal audit (typed secrets and who may read them, the cluster of the
  path); the `?token=` query on every stream; the dashboard cadence and its counts (the live terminal and
  VNC counts come from the hub's tunnel registry since VEZHA-149, see "Dashboard session counts");
  SSE: first event after 1 s, a new sample 1 s later, the on-demand collector
  config updates the hub pushes (and the 5 s debounce), the historical stream's
  chunks / done / end, the error event of a failed chunk (VEZHA-150) and the 15 s keep-alive; the hub
  path of the forensic / integrity proxies with a live agent and the 30 s command
  timeout (504 0x000D0013); the tunnels to an agent on ANOTHER node over NATS.
- **Added in the QA round:** two streams for one server (the old one ending
  deregistered the new one until VEZHA-153; since then it leaves it alone, see
  `a_reconnecting_agent_stays_online_when_its_old_stream_ends`), the terminal audit parser (backspace, Ctrl+C, escape
  sequences; since VEZHA-156 a pasted block is split into one row per line, an ESC before Enter ends
  the line, a line over 8 KiB is cut into marked rows, and one writer task per session keeps the rows
  in typing order and before the `TerminalClose` row, also when the watchdog ends the session; every
  queued row is counted when it cannot be written, and the drain at the end of a session is bounded,
  see `fail_silent_tests`) and the whole open / close audit
  row, the dashboard's session counts (the 24 h window of audit rows, rows 2 h and 30 h old, was the
  pin of the defect found here and is gone since VEZHA-149: `the_dashboard_ignores_terminal_audit_rows`
  now says an open row with no tunnel counts for nothing), the 1 s first event and
  the 5 s collector-stop debounce (a lower bound of 4.5 s plus the step cap), the web-stats viewer flags,
  the NATS relay of the service / container / logs / prune commands and of the
  terminal's typed-line audit, and a server whose first metric sample is 30 s into a
  minute (`server-late`, the one server the suite adds to the fixture).
- **Historical stream chunk range (VEZHA-154).** The chunks read `bucket >= chunk_start AND
  bucket < chunk_end` from the 1-minute aggregate, whose buckets are stamped with their START, so the
  grid is laid out on the scale of the buckets: it starts at the coarse bucket (the chunk query's
  `intervalMinutes` expression) of the oldest sample and ends at the end of the minute of the newest
  one. Before, it started and ended at the exact sample times: the bucket of a first sample taken
  mid-minute was dropped, a one-sample server got one empty-ranged chunk, a bucket stamped exactly
  at the newest sample was dropped, and with `intervalMinutes` above 1 a coarse bucket could be cut
  in two and sent twice. The seed is hour-aligned, which hid all of it, so each DB test
  (`sse_historical_stream_includes_the_minute_of_a_first_sample_taken_mid_minute`,
  `..._of_a_server_with_one_sample_streams_that_point_and_no_empty_chunk`, `..._of_one_sample_on_a_minute_boundary_...`,
  `..._of_two_samples_in_one_minute_is_one_bucket_of_both`, `..._includes_the_last_bucket_partial_or_on_the_minute`,
  `..._chunks_are_contiguous_across_a_chunk_boundary`, `..._never_splits_a_coarse_bucket_across_chunks`) gives
  server-b its own raw samples at fixed non-aligned instants and the buckets the aggregate would hold
  for them; `the_history_chunks_are_contiguous_hourly_and_cover_the_range_exactly` is the planner
  alone. Snapshots re-recorded (one line each): `historical_stream_first_sample_mid_minute_keeps_that_minutes_bucket`
  (the 7.0 bucket at :00 is now there) and `historical_stream_server_with_one_sample_streams_that_one_point`
  (db-01 now has its one 1-minute bucket in the stand-in and the single chunk carries it).
  QA of VEZHA-154 added: the buckets and the chunk grid are taken in UTC whatever the time zone of
  the database session is (`sse_historical_stream_buckets_do_not_depend_on_the_database_time_zone`
  sets the zone of the metrics database to Australia/Lord_Howe, whose 30-minute change of daylight time
  cut a 60-minute bucket between two chunks and sent it twice, to America/New_York and to Asia/Kolkata,
  and requires the UTC result); an interval outside 1..=60 is clamped and 7 is a 7-minute grid
  (`..._clamps_the_interval_and_keeps_every_bucket_once`); one stream plans at most 100 days of hourly
  chunks, from the newest end (`HISTORY_MAX_CHUNKS`; `..._of_a_very_old_sparse_history_is_bounded` and the
  plain `the_history_chunks_are_bounded_and_keep_the_newest_hours`; before it a sample 400 days back
  streamed 9600 chunks, 9599 of them empty, for about 20 s). The stand-in is plain Postgres: the
  production aggregate stamps a bucket with `time_bucket('1 minute', recorded_at)`, which on a
  timestamptz is the same UTC minute `date_trunc('minute')` gives, but TimescaleDB itself (real-time
  union of the aggregate with the raw table, refresh lag, compression) is not exercised (VEZHA-31).
  The admin disk usage reports an instant of the raw samples and feeds no bucket query.
  `metrics-range` (VEZHA-20) reports the span of the 1-minute aggregate (MIN and MAX bucket of
  `metric_samples_1m`), extended by the freshest raw sample, and the historical view calls it to bound its
  range picker; DB tests in the clusters suite (`the_metrics_range_of_a_server_with_30_days_of_buckets_...`,
  `a_server_with_no_metrics_has_no_range`, `raw_samples_newer_than_the_newest_bucket_...`,
  `a_server_with_raw_samples_and_no_bucket_yet_...`, `a_server_of_another_cluster_through_this_path_...`)
  seed the buckets and the raw samples they need.

  VEZHA-31 (dropping TimescaleDB) would supersede the `metric_samples_1m` source of `metrics-range`: the
  aggregate is a TimescaleDB continuous aggregate, and without it the range would have to be read from
  whatever table replaces it.

  **Owner note (VEZHA-20 QA found it, the TL review FIXED it).** `historical-metrics-stream` used to plan
  its hourly chunks from `MIN`/`MAX(recorded_at)` of the RAW `metric_samples` (kept 7 days) and only then
  read the buckets of `metric_samples_1m` inside those chunks, and it did not read `from`/`to`: the picker
  offers the whole span of the aggregate (up to 90 days), but a preset or custom day older than the oldest
  raw sample was never streamed. Now `metrics-range` and the stream take their span from ONE query
  (`METRICS_RANGE_SQL` / `load_metrics_range`: `MIN`/`MAX(bucket)` of `metric_samples_1m` extended by the
  raw samples, per server), and the stream clamps it by the optional `from` / `to` query parameters
  (`plan_history_stream`): RFC 3339 (`Z` or an offset, fractions allowed) or a UTC time without an offset,
  the formats of `historical-metrics`, with its semantics (the buckets with `from <= bucket <= to`, so the
  first coarse bucket holds only the minutes from `from` on); absent or empty = the whole available range as
  before; outside the range = clamped to it; a value that is no instant = 400 `0x000E0006` "invalid
  datetime" (the next free code of the 0x000E family), read AFTER the cluster gate (another cluster's path is
  refused like an unknown server whatever the query holds); `from` after `to`, or a window wholly outside
  the range = an EMPTY stream (the `done` event alone, 0 of 0), the way `historical-metrics` answers an empty
  window with an empty list. The events are byte for byte what they were; the route is not in
  `swagger.json`, so the pin is unchanged. The streaming tier's seed (`seed_metrics` of
  `http_characterization_streaming_tests.rs`) deletes the shared fixture's buckets of 2026-01-01 (suite 2's
  data, next to raw samples of today): planned from the aggregate they would stretch every stream to the
  `HISTORY_MAX_CHUNKS` bound and make the snapshots depend on the date. A history of 30 days of buckets
  with 7 days of raw samples is pinned by `sse_historical_stream_delivers_the_buckets_older_than_the_raw_window`
  (planned stream: 697 chunks for 29 days and 8 minutes; 2160 at most in production, 90 days).
  `sse_historical_stream_honours_from_and_to`, `sse_historical_stream_refuses_an_invalid_from_or_to_and_keeps_its_gate`
  and the plain `the_history_plan_is_the_available_range_clamped_by_the_window` pin the window. The history
  view sends `from` / `to` as `Date.toISOString()` and keeps its own cut of the buckets as a safety net.
  QA also pinned that the query of `metrics-range` is per server on both tables
  (`rows_of_other_servers_never_widen_or_fill_the_range_of_this_one`) and made the view ask for the range
  again when the server changes under it (a late answer of the server left behind is dropped) and stop
  listening when it is destroyed.

- **Historical stream: a failed chunk ends the stream (VEZHA-150).** Found by VEZHA-48: a chunk whose
  query failed was logged and sent as an EMPTY chunk (`metrics: []`), the next chunks and `done` followed,
  and the history view drew a silent gap. Now a chunk that cannot be read (its query fails, or the metrics
  pool has no connection: a database outage) ENDS the stream with an SSE event NAMED `error`, data
  `{"error": "failed to read historical metrics", "code": "0x000E0005"}` (the fixed text and the body of an
  API error: no database text, no SQL; 0x000E0005 is the next free code of the 0x000E family, none of the
  `vezha*` branches uses it), and nothing follows it: no later chunk and no `done`, the same shape as a
  stream the session watchdog cut. The cause is logged at error level through `error_chain` (severity,
  message, SQLSTATE; never the query's parameters or the DETAIL). The event is NAMED because a browser's
  EventSource delivers a named `error` event to `onerror`, the handler the history view already has for a
  stream that ends without `done` (it keeps the partial chart and shows the "incomplete" notice, or
  "Failed to load historical metrics." when nothing was drawn); an unnamed event would reach `onmessage`
  and be read as a chunk. So no frontend change was needed. **`done.chunk` decision: kept** at
  `chunk` = `totalChunks` (4 of 4). Evidence: `historical-view.component.ts` reads `chunk` of data
  events only (progress = `(chunk + 1) / totalChunks`) and ends on `done` without reading `chunk` (it sets
  the progress to 100), so no client treats it as the index of the last chunk or relies on it being
  `totalChunks`; a history with no data is `chunk` 0 of 0, which "the last index" (total - 1) cannot
  express; and the success path of the VEZHA-154 stream stays byte for byte what it was (the
  `historical_stream_owner_four_hourly_chunks_then_done` snapshot is unchanged). The swagger spec has no
  entry for the stream route, so it did not change. Snapshots: none re-recorded (the swallowed error was
  pinned by a test, not by a snapshot; the empty chunks 3 and 4 of the healthy snapshot are real empty
  hours). Tests: `sse_historical_stream_ends_with_an_error_event_when_{the_first,a_middle,the_last}_chunk_fails`
  (a view over `metric_samples_1m` raises a planted error at the chunk query number N; also pins the
  chunks before it, nothing after it, the log), `..._with_a_vanished_aggregate_is_one_error_event` (the
  old swallow test, now with a real undefined-table error), `..._ends_with_the_error_event_when_the_metrics_database_goes_away`
  (the database stops accepting connections and its sessions are terminated while a chunk query is held:
  the same event, no hang), `..._when_healthy_is_unnamed_data_events_then_done_with_no_error`; the 2400-chunk
  cap stays pinned by `..._of_a_very_old_sparse_history_is_bounded`. The `pool.get()` branch (the pool
  has no connection BETWEEN two chunks) shares the one error arm with the failed query; the dev round
  left it untested and the TL review pinned it (see the TL round below).
  **QA round (VEZHA-150).** (1) The wire: `..._wire_bytes_of_a_failed_chunk_end_with_exactly_one_error_event`
  reads the BODY as bytes (not as parsed events) for a failure at the first, second and third of three
  chunks: the bytes of the healthy chunks before it, then exactly `event: error\ndata: {...}\n\n`, no `id:`,
  no `retry:` (a `retry:` would change the browser's reconnect delay), nothing after it; and
  `..._wire_bytes_of_a_healthy_history_are_unchanged` pins the body of a healthy stream (no history, one
  chunk, three chunks with an empty one, 26 chunks) byte for byte: it was first run against the integration
  tip WITHOUT this ticket's change and passed there with the same expected text, so the healthy stream is
  byte-identical to before. Planted: a `retry:` on the error event and a `done` after it each fail the
  failed-chunk test (the second also the dev test of the last chunk). (2) The browser, checked in a real
  browser (the Browser pane, a stub server writing the same bytes): an `event: error` block reaches
  `EventSource.onerror` as a `MessageEvent` carrying the data, with the source still open (readyState 1), so
  the history view's `onerror` (which calls `close()`) stops it and the server saw ONE request in 7 s; a stream
  that merely ends WITHOUT closing the source is reconnected by the browser (3 requests in 7 s), which is why
  the component's `close()` in `onerror` and on `done` matters: both exist, so a failed history is neither
  replayed nor looped (no frontend change, no frontend test run).
  **TL round (VEZHA-150).** The `pool.get()` failure between two chunks is pinned by
  `sse_historical_stream_ends_with_the_error_event_when_the_pool_fails_between_chunks`: the gap itself
  cannot be held, but the state that decides it can be made before it. With chunk query 3 of a long history
  held at the gate, the test condemns the pool's one connection (`PgPool::mark_stalled`, what a caller that
  gave up on a silent database does) and makes the metrics database refuse new connections
  (`ALLOW_CONNECTIONS false`, no `pg_terminate_backend`, so the held query is not cut); the held query
  finishes on its old connection and chunk 3 is delivered, the `get()` of chunk 4 must reconnect and cannot
  (the pool answers 503 0x00090001 to it), and the stream ends with the same ONE error event, no fourth chunk
  and no `done`; the log has the pool's line (`historical stream chunk: no metrics connection`), not the
  query failure line, and no server id.
- **Container logs (VEZHA-141).** `GET .../docker/containers/{id}/logs` needs the Admin or
  Owner role (`verify_server_container_logs_access`, 403 `0x000B000C`; the ladder of the terminal,
  VNC and docker exec gate `0x000B0009`, with its own text because that one names remote-control
  sessions). Snapshots: `container_logs_{viewer,manager}_is_denied`, `container_logs_as_{cluster,platform}_admin`,
  `matrix_get_container_logs` (Manager and Viewer rows) and `matrix_get_container_logs_without_an_agent`
  (a Viewer or Manager on a server whose agent is offline gets the 403, not the 502). Dedicated tests:
  `container_logs_need_the_admin_role_and_a_denied_caller_sends_the_agent_nothing` (local stream) and
  `container_logs_refuse_a_manager_or_viewer_before_anything_is_published_to_an_agent_on_another_node`
  (NATS relay); the in-memory path is `server_role_gate_tests`.
- **Audit rows of the sensitive allowed container actions (VEZHA-217, policy of VEZHA-142).** Until
  now only the terminal (`TerminalOpen` / `TerminalCommand` / `TerminalClose`) and the nine integrity and
  forensic writes (VEZHA-104) wrote an audit row. Now one metadata-only row, through `audit_server_write`
  (Server resource, the server's own cluster, client IP), is written by: a container log read
  (`ContainerLogsRead`: `{"container_id": <capped at 128 characters>, "tail": <number>}`, NEVER the log
  content), a container control (`ContainerStart` / `ContainerStop` / `ContainerRestart`:
  `{"container_id"}`) and an image prune (`DockerImagesPrune`: `{}`), each only AFTER the agent answered
  with `success: true`; and by a VNC or docker exec session (`VncOpen` / `VncClose`: `{}`; `DockerExecOpen` /
  `DockerExecClose`: `{"container_id"}`), written around the session and only when an agent can be reached
  (the local hub, or a NATS client to relay: otherwise the socket closes at once and no session ran). A
  refused caller (the gate returns first), an agent that failed (`success: false`, a 502, a 504) and an offline agent
  write nothing, and a failing audit insert is only logged, so the call itself is never failed by it.
  NOT audited, deliberately: the forensic and integrity READ routes (VEZHA-216; the VEZHA-142 policy
  asks for the actions that change or open a host, and the one scope note on the tracker lists service and
  container control, prune, logs, VNC and docker exec; a read audit for those is a policy question for the
  owner, not decided here) and SERVICE control (start / stop / restart of a service: same family as the
  container control, outside this ticket's list, still open; WRITTEN since VEZHA-142, see the section
  "Audit rows of the remote actions: the map (VEZHA-142)" below). The session rows do not wait for the agent
  to confirm the start (it is a stream, not a reply): a start refused by the agent still leaves an open and
  a close row. Dedicated tests (suite 5): `container_log_reads_leave_one_metadata_only_audit_row_and_never_the_log_content`
  (the fake agent `AgentScript::Secret` answers with a log line carrying a password and a token, which
  appear in no column of any audit row), `container_control_and_prune_leave_one_metadata_only_audit_row_each`,
  `container_actions_write_no_audit_row_for_a_denied_caller_or_an_agent_that_failed`,
  `a_failing_audit_write_never_fails_the_container_log_read_control_or_prune` (a trigger on `audit_log` that
  raises on every insert), `vnc_and_docker_exec_sessions_leave_an_open_and_a_close_row_without_what_is_typed`
  and the plain `the_container_id_of_an_audit_row_is_capped_at_128_characters`. Snapshots: the allowed
  container cases of suite 5 now read `audit_log rows 3 -> 4` (own database each, they change it), the VNC and
  docker exec cases probe the open row only (the close row follows the stop and would race the probe).
  Swagger: the container, terminal and VNC routes are documented at their real path
  (`/api/clusters/{cluster_id}/servers/{server_id}/...`) with the 403 of their gate (`0x000B000A`,
  `0x000B000C`, `0x000B0009`); the spec is pinned by the digest snapshot `health_auth/swagger_spec`
  (re-recorded with `VEZHA_UPDATE_SNAPSHOTS=1`, the only snapshot of it that changed) and the plain test
  `swagger_documents_the_gated_server_routes_at_their_real_paths_with_their_403_codes` ties paths, codes and
  texts to `main.rs`. `0x000B000B` and `0x000B000D` are not documented: the integrity and forensic routes are
  not in the spec at all.
  **The audit log gate stays as it is (part 4 of the ticket, decision: not moved onto `verify_server_role`).**
  `get_audit_by_cluster` is a CLUSTER route (`/api/clusters/{cluster_id}/audit`): it loads the cluster
  itself (404 `0x00070001`), checks access with `has_cluster_access_db` (403 `0x00070002`) and the rank with
  `get_caller_cluster_role_db` (403 `0x00070005`), and its in-memory branch answers with its own codes
  (`0x00070003` / `0x00070004` / `0x00070006`). `verify_server_role` takes a SERVER id (membership of the
  server's cluster, 404 for an unknown server, `0x00030022` for an outsider): there is no server in the
  path, and moving the gate would change the code, the text and the status of every denial of the audit
  route (an unknown cluster, an outsider), which the suite 2 snapshots pin. There is no cluster-level
  helper to move it onto; one would be new code and a behaviour decision, not a refactor.
  **QA of VEZHA-217 (judgements and extra tests).** The address of every new row is the one
  `client_ip::stamp_client_ip` resolved (VEZHA-209: the TCP peer, or the entry the trusted proxy appended),
  never a client-written `X-Forwarded-For` entry (the note that the audit IP is client-controlled is stale:
  `the_audit_rows_of_container_actions_carry_the_actor_and_the_trusted_address_never_a_forged_one`). SERVICE
  control was left without a row by this ticket because the agent has no service-control arm (VEZHA-198);
  VEZHA-142 gave it one, written only when the agent answers `success: true`, so no row is claimed for a
  command that never ran (section "Audit rows of the remote actions" below). A session whose start the agent refuses leaves an open and a close row: that pair is an
  honest record of the attempt (who tried to open a VNC or exec session, and when) and costs one pair per
  attempt; it is kept. One row per log read, control or prune and two per tunnel session is unbounded for an
  Admin (the audit retention is VEZHA-206); a refused caller never writes (`a_caller_the_gate_refuses_cannot_make_the_container_routes_write_audit_rows_however_often_it_tries`).
  The open row of a VNC or exec session is awaited before the session starts (the terminal does the same),
  so a slow audit insert delays the start by its duration. Other QA tests: an offline agent writes no row
  (`vnc_and_docker_exec_with_no_agent_to_reach_write_no_audit_row`), a failing audit table does not stop a
  session (`a_failing_audit_table_does_not_stop_a_vnc_or_docker_exec_session_from_starting_relaying_or_ending`),
  the 128-character id is recorded whole (`the_longest_valid_container_id_is_recorded_whole_and_one_character_more_is_refused_without_a_row`)
  and the audit ROUTE shows only the allowed actions with metadata and never the log secret
  (`the_audit_route_shows_only_the_allowed_container_actions_with_metadata_and_never_the_log_secret`).
- **Integrity and forensic READ routes (VEZHA-216).** The seven read routes (forensic report status
  and chunk: agent commands 21 and 22; watch list and get: 34 and 24; snapshot list: 28; diff status
  and chunk: 30 and 31) need the Manager role or higher (`verify_server_forensics_read_access`, through
  `verify_server_role`, 403 `0x000B000D`, text "Manager, Admin or Owner role required to read integrity
  watches, snapshots, diffs and forensic reports on a server"; `0x000B000B` is the write gate and its
  text says "change integrity watches or run forensic scans", so the read gate has its own code, which
  was unused repo-wide). Order as for the writes (VEZHA-104): sign-in, membership (an outsider still gets
  `0x00030022`, an unknown server a 404), role, THEN the Total licence (`0x000D0032`), then the id; a
  refused caller sends nothing to the agent, over the local gRPC stream or the NATS relay. Platform admin
  and Owner (and an owner-equivalent grant holder) pass as everywhere. **Manager, not Admin** (decision,
  evidence in the agent): no reply carries file contents or credentials. Commands 21 / 22 return the
  web access-log analysis (`ips[]`: client IP, request counts, status mix, first / last seen; `reports[]`:
  method and URL path per IP with the query string stripped; the access-log file paths), command 31 the
  diff of two snapshots (`added` / `changed` / `deleted` with path, size and SHA-256 hash), commands 34 / 24
  the watch configuration (watched directory, include / exclude globs, counts, sizes), 28 snapshot metadata
  (timestamp, file count, size), 21 / 30 only progress. That is sensitive (client IPs and URLs, a map of
  the host's files) but of the kind a Manager already produces: the Manager can create watches and
  start and delete scans and diffs (VEZHA-104), so a read gate above Manager would let it start a report
  it cannot read. Container logs, which commonly carry credentials, stay Admin (VEZHA-141). Snapshots:
  the Viewer row of the seven `matrix_get_*` matrices of suite 4 (`forensic_report`, `forensic_chunk`,
  `integrity_watches`, `integrity_watch`, `integrity_snapshots`, `integrity_diff`, `integrity_diff_chunk`)
  now reads `403 0x000B000D ... agent commands relayed: 0`; no other snapshot changed, and the route
  inventory and swagger are unchanged (same routes and handlers, no integrity route in the swagger).
  Dedicated tests (suite 5): `integrity_read_routes_reach_the_agent_for_a_manager_an_admin_the_owner_and_a_platform_admin`
  (command and parameters per route), `integrity_read_routes_are_relayed_for_a_manager_to_an_agent_on_another_node`,
  `integrity_read_routes_refuse_a_viewer_and_send_the_agent_nothing` (gRPC fake agent: the denied callers, the
  text, a malformed id, the licence order, another cluster, an unknown server) and
  `integrity_read_routes_refuse_a_viewer_before_anything_is_published_to_an_agent_on_another_node` (NATS);
  the in-memory path and the ladder (a table over Owner, Admin, Manager, Viewer, unknown roles, platform
  admin, grant holder) are in `server_role_gate_tests`, with
  `the_forensics_read_gate_refuses_a_viewer_with_its_own_code_and_text`. QA added (suite 5, DB):
  `integrity_read_routes_follow_a_role_change_on_the_next_request` (promote, demote, unknown role, removal:
  the role is read per request, nothing sent for a refused call),
  `integrity_read_routes_give_a_role_in_another_cluster_no_weight` (a Manager of cluster-b, the cluster named in
  the path), `integrity_read_routes_refuse_every_credential_that_is_no_manager_identity` (garbage, expired,
  static, Basic, no token: 401; a Viewer's `auth_token` cookie: the role refusal) and
  `integrity_read_routes_give_a_viewer_the_same_answer_whatever_the_ids_and_the_query_say`; and, plain, in
  `server_role_gate_tests`, `every_handler_that_sends_an_agent_command_calls_the_gate_of_its_command_first`
  (a source sweep of main.rs: every handler that sends an agent command is classified by command number and
  calls its gate, after `require_user`, before the send; a new command number or a second way to put a command
  on the wire fails it). A query string the extractor cannot parse (`offset=abc`) is a 400 for every caller
  before any gate runs; it carries no data. The frontend: the integrity page asks for the watch list on open
  for every member of a Total-licence server, so a Viewer gets this 403 on load; it shows "Manager role
  required" (`integrity.component.spec.ts`) and reads the error body `{ error, code }` through
  `getApiErrorMessage`. The write controls of the page follow the next entry (VEZHA-211).
- **Integrity and forensic WRITE routes: who may blind the monitoring, what is audited (VEZHA-211).**
  Two decisions of the product owner are recorded here as DEFAULTS, taken so that the work could go
  on and open to being changed: (1) **separation of duties.** Watch UPDATE, watch DELETE and baseline
  RESET need Admin or Owner (`verify_server_integrity_admin_access`, through `verify_server_role`, 403
  `0x000B000E`, text "Admin or Owner role required to change or delete integrity watches or reset the
  baseline"; `0x000B0009` is the remote-control gate, `0x000B000C` the container-logs gate, `0x000B000A`,
  `0x000B000B` and `0x000B000D` the Manager gates, so this one has its own). They are the three that
  can switch file-integrity monitoring off: an update with `excludes` of `**` watches nothing, which is
  a delete; a delete takes the snapshots and the baseline with it; a reset wipes every snapshot so far,
  so an earlier tampering is no longer a difference. Order as everywhere (sign-in, membership, role,
  THEN the Total licence, the id, the send): a Manager, a Viewer and an outsider get their refusal
  before the licence and before the id is read, a platform admin and an owner-equivalent grant holder
  pass, and a refused caller sends nothing to the agent over the local stream or the NATS relay. A
  **Manager keeps** watch create, snapshot run-now, diff start and delete, forensic start and delete
  (`verify_server_forensics_write_access`, `0x000B000B`): they only add monitoring or remove temporary
  derived files the agent reaps itself. **To change the decision** call
  `verify_server_forensics_write_access` instead of `verify_server_integrity_admin_access` in
  `integrity_watch_update`, `integrity_watch_delete` and `integrity_reset_baseline` (and change the Admin
  rows of `INTEGRITY_WRITES`, the three snapshots and the sweep's `overrides`/classes in
  `server_role_gate_tests.rs`, and `canAdminister` in `integrity.component.ts`). (2) **Offender IPs and
  diff reads** (the live-telemetry web-stats, forensic status and chunk, integrity diff status and
  chunk): already decided by VEZHA-216 (Manager), nothing was added. Tests (suite 5, DB):
  `a_manager_cannot_update_or_delete_a_watch_or_reset_a_baseline_but_keeps_the_other_six_writes` (the
  decision in one place: refusal, text, nothing sent, no audit row; Admin, Owner and platform admin keep
  all nine), and the existing `integrity_write_routes_*` tests, now per route (`admin_only`): the denied
  callers with the role code of the route, the licence and malformed-request order, the relay;
  in `server_role_gate_tests`: the six-gate ladder table on both storage paths,
  `the_integrity_admin_gate_refuses_a_manager_with_its_own_code_and_text` and the sweep of agent-command
  handlers (command 25 is sent by the create and the update, which differ in their gate: the update is
  listed as an override; a handler may call its own gate and no other). Snapshots: the Manager and Viewer
  rows of `matrix_put_integrity_watch`, `matrix_delete_integrity_watch` and
  `matrix_post_integrity_reset_baseline` (`403 0x000B000E ... agent commands relayed: 0`); no other
  snapshot changed except the swagger pin below.
  **Audit (VEZHA-142 policy).** The nine routes write one row per call through
  `run_agent_json_command_audited`: (a) the agent accepted the command and changed something: the row
  of VEZHA-104 (action, server, cluster of the server, the address, small metadata of ids and paths);
  (b) the command WAS SENT and the call ended with an UNKNOWN outcome, a 30 s timeout (504 `0x000D0013`
  local stream, `0x000D0015` relay) or an unparsable reply (500 `0x000D0034` for an output that is not
  JSON, `0x00FF000D` for a relay reply that is no command result): the SAME action and metadata plus
  `"outcome": "unknown"` and `"reason"` of `timeout` or `unparsable_reply`, never the agent's text or
  the parse error (the convention: a row WITHOUT `outcome` is a success, so no row changed; the field
  is metadata only, there is no column for it); (c) no row when the command never left (no agent: 502
  `0x000D0011`, a failed publish), when the agent said `success: false` (500 `0x000D0033`) or refused
  inside a success (`{"ok": false, ...}`, a bare `error`), and, a decision recorded here, when the agent
  answered that nothing changed: a watch delete `{"ok": true, "note": "watch did not exist"}`, a
  forensic delete `{"ok": true, "note": "report not found"}` (added by the QA: same kind of reply) and a
  snapshot run `{"ok": true, "started": false, "busy": true}` (the diff delete answers a plain
  `{"ok": true}` whether the report existed or not, so it cannot be told and is audited). Why not audited as no-ops: an audit row is
  the record of an action on the host, those two replies are accepted but nothing happened, the policy
  already leaves out a refusal and an agent failure for the same reason, a row "watch deleted" for a
  watch that was not there would mislead whoever reads it, and the caller gets the note in the reply it
  is shown; to record them instead, drop the `agent_reply_changed_nothing` condition and give the row
  `"outcome": "noop"`. **Refused callers are NOT recorded** (a role or membership 403 stops before
  anything is sent; whether to audit attempts at all stays with VEZHA-142). The 500 `0x000D0008` is
  shared by two hub errors: `Send to agent failed` (the command never left: no row) and `Command
  waiter dropped` (the command was sent: the row, `"reason": "reply_lost"`, told apart by the hub's
  text, which is a constant of `grpc_modes.rs` used on both sides; the client sees the same code and
  text as before). The relay's 502 `0x000D0014` (the reply subscription closed after the publish) is
  `reply_lost` too. An agent that disconnects while a command is out drops the waiter of its stream at
  once (VEZHA-248; before, the waiter stayed registered and the call ended in the 30 s 504 with the
  `timeout` row): the call ends in the 500 `0x000D0008` `Command waiter dropped` and leaves the
  `reply_lost` row (`an_agent_that_disconnects_mid_command_answers_at_once_with_the_waiter_dropped_500`).
  Tests (suite 5, DB):
  `integrity_writes_that_time_out_on_the_local_stream_leave_an_outcome_unknown_row` and
  `..._on_the_nats_relay_...` (the 30 s timer is moved by hand: 29 s must not end the call, 31 s must),
  `integrity_writes_with_an_unparsable_agent_reply_leave_an_outcome_unknown_row` (both shapes),
  `integrity_writes_that_certainly_did_not_run_leave_no_row` and
  `integrity_writes_the_agent_reports_as_no_ops_leave_no_row`; plain, in `server_role_gate_tests`:
  `only_a_timeout_or_an_unparsable_reply_is_an_unknown_outcome` and
  `the_agent_replies_that_changed_nothing_are_the_two_the_agent_sends`. The fake-agent replies
  `AgentReply::{Silent, BadEnvelope, NoOp}` of `characterization.rs` exist for them.
  **Frontend.** The integrity page reads `my-role` and hides, mirroring the gates exactly: update,
  delete and reset below Admin; create, snapshot now and diff below Manager (a platform admin passes);
  nothing is offered while the role loads or when it cannot be read. The web-stats error report is hidden
  below Manager and its failure toast shows the API's `{ error, code }` text (`web-stats.component.spec.ts`,
  `integrity.component.roles.spec.ts`). The lists are the shared ones of `core/utils/server-roles.ts`
  (`SERVER_ADMIN_ROLES`, `SERVER_MANAGER_ROLES`, `roleAllows`). The integrity page does not pass the
  grant-holder flag: a legacy access-grant holder (no `cluster_members` row; the backend ranks one as
  Owner, and the `cluster_access_grants` table has no migration, only legacy deployments have it) sees
  no write controls there, while the backend would let them through: stricter, deliberate, the server
  stays the authority. **Swagger:** the nine routes are documented with their 403 codes
  and checked against the router and the gates by
  `the_swagger_entries_of_the_nine_integrity_writes_match_the_router_and_the_gates`; the pin is
  re-recorded (the seven read routes are still undocumented).
- **Process command lines on the live-telemetry stream (VEZHA-215).** A command line routinely
  carries credentials (`--password=...`), so `GET .../servers/{id}/live-telemetry` sends the full
  `processEntries[].cmdline` only to an Owner, an Admin, a platform admin and a grant holder (the
  ladder of the container-logs gate: `caller_sees_full_command_lines` asks `server_role_allows_with`
  for rank <= 2, `FULL_COMMAND_LINE_MIN_ROLE`). A Manager or Viewer gets the entry with `cmdline` =
  its executable path (the process name when the agent knew no executable): redacted, not dropped,
  same DTO, `exe`, `name`, `user` and the numbers unchanged. The flag is a bool down
  `build_sse_event` -> `build_telemetry_dto` -> `convert_process_entry`; the hub's one shared sample
  is never touched, so every stream redacts for its own caller. A role change MID-STREAM: the flag is
  taken at stream start; a stream that started with full lines asks the role again at the existing
  60 s watchdog tick (`SessionRecheck::ServerAccess { full_command_lines }`, the ladder cost of the
  Admin gate) and drops to redacted lines from its next event when the caller is no longer an Admin
  (the stream is NOT closed: membership is all it needs); it never goes the other way (a promotion
  shows at the next stream), and a tick that cannot answer leaves the flag as it is (a demoted Admin
  keeps full lines up to 60 s while the database answers; during a database outage until the next
  tick that can read the status, such a stream being an administrator's and so exempt from the
  unanswered-tick limit of VEZHA-214; redacting on a failed
  lookup was rejected: every blip would take the lines from every Admin until the next stream). The
  platform-admin half of the caller is the STORED flag the tick already reads with the account status
  (VEZHA-219, `current_authority`: no extra query, and a token that gave no verdict, `Unknown` or
  `NoClaim`, never lowered that flag, so it cannot lower this path either). The fake agent's
  sample now carries three processes (`fake_agent::sample_process_entries`: nginx, a backup job with
  `--password=S3CR3T-CMDLINE-VALUE`, a kernel thread with no executable), so the live-telemetry
  snapshots of a stream that asks for the processes show `processEntries` (since VEZHA-152 only
  such a stream does, see the next entry): `live_telemetry_command_lines_as_{viewer,manager,cluster_admin,owner,platform_admin}`
  are the five roles side by side, on `?includeProcesses=true`. Dedicated tests: `telemetry_redaction_tests.rs` (plain: the
  builder, the shared sample, every section combination, the DTO keys, the level),
  `live_telemetry_command_lines_are_for_admin_owner_and_platform_admin_only` (real tables),
  `live_telemetry_redaction_is_per_stream_and_leaves_the_shared_sample_alone`,
  `live_telemetry_a_demoted_admin_loses_the_command_lines_at_the_next_tick` (demotion and promotion),
  and the `full command lines` rows of `server_role_gate_tests` (both storage paths, with and without
  the grants table). No other route carries process entries: historical / snapshot / services /
  containers read other fields, NATS carries metrics only (labels hold the executable path of a
  process group, never its arguments) and Redis holds the raw sample for the other nodes' streams,
  which redact the same way when they build their event.
  *Favourites (VEZHA-215).* The Processes page saves a favourite in `process_favorites`, which is
  shared by the cluster and listed to every member (`GET .../process-favorites`), and used to save the
  command line (`cmdline || exe || name`): an Admin's favourite carried the arguments, secrets
  included, to every member. The page now saves `exe || name` (the agent matches a favourite on the
  executable only; `process-list.component.spec.ts`). Rows saved before that stay in the table:
  `list_process_favorites` shows a reader below Admin (`FULL_COMMAND_LINE_MIN_ROLE`, the ladder of
  `get_caller_cluster_role_db`: Owner, Admin, platform admin and grant holder see it as stored) only
  the first word of a pattern that looks like a command line WITH arguments
  (`favorite_pattern_carries_arguments`: an absolute path followed by anything, or a later word
  that is an option, an assignment, an address or a URL); titles such as `nginx: master` are left
  alone because alert rules are keyed by the pattern. A HEURISTIC with a stated limit: a secret
  passed as a bare positional argument (`login hunter2`) is not recognised, and a Manager who builds
  an alert rule on a shortened pattern watches the executable, not the full pattern. The POST
  duplicate check (409) still answers for an exact stored pattern, so a member can confirm a guess
  of a whole stored command line one request at a time (and leaves a row on a miss): not changed.
  The rows themselves are cleaned by a REVIEWED, NOT YET RUN statement (`stack/DEPLOY.md`,
  "Process favourites saved with a command line"): changing stored data is the owner's decision
  (no direct database mutation outside migrations).
  Tests: `a_favourite_pattern_with_arguments_is_shown_below_admin_as_its_executable` (plain table),
  `a_favourite_stored_with_a_command_line_is_shown_whole_to_admins_and_as_its_executable_to_the_rest`
  (the route against the real tables, five callers).
- **Process sections of the live-telemetry stream follow `includeProcesses` (VEZHA-152).**
  `GET .../servers/{id}/live-telemetry` always put `processGroups` and `processEntries` in every
  event, with the process data of the sample, whatever `includeProcesses` said (the flag only
  registered the viewer so the agent's process collector was switched on; the VEZHA-48 snapshots
  showed the keys, and since VEZHA-215 the fake agent's three processes showed the data too).
  `build_telemetry_dto` now gates both on the flag (`TelemetrySections.processes`) exactly as it
  gates services and containers. *Shape decision: the keys are ABSENT, not empty arrays,* when the
  stream did not ask: the DTO fields are `Option` with `skip_serializing_if` like every other
  optional section, so the whole family behaves one way, and an empty array would still tell a
  client "the server has no processes" when it was never asked. The only consumer, the Processes
  page (`process-list.component.ts`), opens `?includeProcesses=true` and already guards
  `if (data.processEntries)`; the live view, the containers page and the historical view read other
  fields, so no frontend change was needed. When the stream DID ask, the two keys are always there
  (an empty array for a sample without processes: the key answers the flag, not the data) and the
  event is byte for byte what it was (same names, order, values; the VEZHA-215 redaction is
  unchanged). The flags are fixed when the stream opens (the SSE route has no subscribe message),
  so a stream cannot be toggled; two streams of one server each follow their own flag. Nothing else
  in the event changed (the freshness rules and the per-node counters are other code). Snapshots
  re-recorded because they pinned the defect (the body lost the two keys, the request is as
  before): `live_telemetry_viewer_first_two_events`,
  `live_telemetry_default_flags_omit_services_and_containers`,
  `live_telemetry_authenticated_by_the_auth_cookie`, `live_telemetry_ignores_the_cluster_of_the_path`;
  the five `live_telemetry_command_lines_as_*` cases now ask `?includeProcesses=true` (the body is
  the one recorded before, the request line changed), so they still pin the redaction. Tests:
  `telemetry_redaction_tests.rs` (plain: no key and no datum for any combination of the other flags
  and either level, the rest of the event unchanged and in the same order; the byte-exact event of
  a stream that asked; empty arrays for an empty sample),
  `live_telemetry_without_include_processes_has_neither_process_key_nor_process_data_for_any_role`
  and `live_telemetry_streams_of_one_server_follow_their_own_include_processes_flag` (real
  tables, a sample with a process group and three entries). A change that puts the sections back
  into every event fails all of them.
- **Container id, service name and `tail` (VEZHA-196).** The id of `.../docker/containers/{id}/...`
  (control, logs and exec), the service name of `.../services/{name}/{action}` and the `tail` of the
  logs route are checked AFTER the role and membership check of each route and before anything goes
  to the agent (local stream or NATS): a container id must match `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`
  (400 `0x00030027`; for exec this is a 400 answer to the handshake, before the upgrade), a service
  name `^[A-Za-z0-9_][A-Za-z0-9:_.@\\-]{0,255}$` (400 `0x00030028`), `tail` a whole number from 0 to
  10000 (400 `0x00030029`; absent stays 1000). Before the fix the id was percent-decoded and put
  into the agent's Docker API URL, so `web%2Fjson%3Fx%3D` read a container's environment and
  `web%2Fpause%3Fx%3D` turned a restart into a pause. Snapshots (flipped on purpose, they pinned the
  bug as `*_decoded_and_unchecked` / `*_unvalidated` until VEZHA-196):
  `control_service_name_with_shell_metacharacters_is_refused_with_a_400`,
  `control_container_id_with_a_space_and_an_option_is_refused_with_a_400`,
  `container_logs_tail_that_is_not_a_number_is_refused_with_a_400`,
  `container_exec_container_id_with_a_space_and_an_option_is_refused_with_a_400`. Dedicated tests (DB tier):
  `container_ids_outside_the_docker_charset_are_a_400_on_logs_and_control_and_never_reach_the_agent`,
  `service_names_that_are_not_a_unit_name_are_a_400_and_never_reach_the_agent`,
  `container_logs_tail_must_be_a_whole_number_up_to_10000_and_anything_else_is_a_400`,
  `container_exec_refuses_a_bad_container_id_at_the_handshake_and_starts_a_good_one`,
  `the_role_and_the_membership_are_decided_before_the_id_the_service_name_and_tail_are_checked`
  (a Viewer, Manager, outsider, blocked or deleted caller and an unknown server keep their 403 / 404 /
  401 for a hostile id) and `a_bad_id_name_or_tail_is_refused_before_anything_is_published_to_an_agent_on_another_node`
  (NATS); the rule itself is the plain-tier `docker_input_tests.rs`, whose table is the same, value for
  value, as `CASES` in the agent's `process/docker_input.rs`, plus
  `every_ascii_character_is_judged_by_the_charset_not_only_the_characters_the_tables_list` (QA of
  VEZHA-196: every ASCII character, first and after a letter, so a rule that also lets through a
  `$` or `*` nobody listed is caught; the agent has the same test). The agent checks again (id, action and
  the cap of `tail` before a Docker path is built, the id and a `--` before `docker exec`): its tests
  are in `agent/src/process/docker_input.rs` and `agent/src/process/docker_tests.rs` (a fake Docker
  socket that records every request; `cargo test` in `agent/`, not part of the backend floors).
  **What the agent does with each command (VEZHA-140, read from `agent/src/grpc/stream.rs`,
  `process/docker.rs`, `process/docker_input.rs` and `terminal/`; no shell string is built from any
  of these values).** Service restart / start / stop (commands 1 / 10 / 11): the agent's `match` on the
  command type has NO arm for them, they fall to `_ => {}`: nothing runs and no `CommandResult` is
  sent, so the backend's call times out (pinned; VEZHA-198). The agent calls `systemctl` and `launchctl`
  to LIST services (`process/services.rs`), to read the boot target (`systemctl get-default`) and, with
  the fixed name of its OWN unit, to install or remove itself (`service/`), never with a name the backend
  sent; the service-name rule therefore protects no execution today and guards the day an arm is added, which must pass the
  name as ONE argv element after `--` and never through a shell. Container start / stop / restart
  (12 / 13 / 14): `docker_action(id, action)` checks the id and the action again, then sends
  `POST /containers/{id}/{action}` over the Docker socket (no CLI, no shell). Container logs (15):
  `docker_logs(id, tail)` checks the id again and refuses a `tail` above 10000, then sends
  `GET /containers/{id}/logs?stdout=true&stderr=true&tail=N`; a `tail` the agent cannot parse as a
  number becomes 1000. Docker exec start (16): the id is checked, then the argument list
  `exec -it -- <id> /bin/sh` is handed to a PTY, after the program `docker` (`podman` when that is
  installed), as separate arguments (no shell string; an id that starts with `-` can never be an
  option); the privileged / host-namespace refusal of the agent (`container_runs_with_dangerous_privs`,
  which runs `docker inspect` on the already checked id) comes after that check. Docker exec stop (17): closes the
  session by the session id the backend generated (a UUID, never a caller value). Image prune (18):
  takes no parameter and sends `POST /images/prune`. The exec COMMAND TEXT typed in the session is not
  validated anywhere, on purpose: exec is a feature of the Admin and Owner roles (the terminal does the
  same); only the container id is checked.
  **Decisions of the VEZHA-140 review (text only, no code change).** The container id / name limit
  is 128 characters, looser than the 64 the ticket first suggested: it is accepted on purpose,
  because the agent applies the same limit (`docker_input.rs`), the audit row caps the id at the
  same 128 (above) and a 129th character is refused with `0x00030027`; a real Docker id is 64
  hex characters and a name is shorter, so the margin lets nothing through that Docker would take
  differently. NOT proven: a LONE byte 0x80..0xFF (percent-encoded, not valid UTF-8 on its own) is
  only shown to be a 4xx with nothing sent (the router or the validator refuses it; the HTTP byte
  sweep `every_byte_value_inside_an_id_and_a_service_name_is_judged_over_http` asserts no more
  than that); which of the two refuses it, and with which code, is not pinned. The same
  characters as a valid pair (U+0080..U+00FF) are judged by the unit test
  `the_length_edges_the_latin1_range_and_every_tail_up_to_the_cap_are_judged`.
- **Join and reconnect OTPs (VEZHA-197).** `POST .../servers/generate-otp` (enrol a new server)
  and `POST .../servers/{id}/reconnect-otp` (take a server record over and rotate its identity secret)
  need the cluster Admin or Owner role (`OTP_MINT_MIN_ROLE`, the ONE constant of both routes and both
  storage paths; platform admins pass and grant holders rank as Owner unless a member row says otherwise). Manager and Viewer get a 403 after
  authentication, existence and membership (an outsider keeps `0x0003000C` / `0x00030011`, an unknown
  cluster or server its 404) and before any code is generated: `0x0003002A` (join) and `0x0003002C`
  (reconnect) on the database path, `0x0003002B` and `0x0003002D` in memory; the role is the caller's role
  in the cluster of the SERVER (the reconnect route ignores the `{cluster_id}` of its path). Until
  VEZHA-197 any member, a Viewer included, got a live code. Snapshots (flipped on purpose; they pinned
  the hole as `*_as_viewer_is_allowed`): `generate_join_otp_as_viewer_is_denied`,
  `generate_reconnect_otp_as_viewer_is_denied` and the Manager and Viewer rows of `matrix_post_generate_otp`
  and `matrix_post_reconnect_otp`. Dedicated tests (DB tier, in `http_characterization_clusters_tests.rs`):
  `the_join_and_reconnect_otp_routes_need_the_admin_role_on_the_database` (every actor on both routes; a refusal
  leaves the three OTP tables and the in-process store byte for byte as they were),
  `a_refused_otp_call_creates_no_row_where_there_was_none`,
  `the_otp_role_is_the_callers_role_in_the_servers_own_cluster_not_the_one_in_the_path`,
  `a_grant_holder_mints_otps_unless_a_member_row_says_otherwise`,
  `the_otp_role_check_comes_after_authentication_existence_and_membership`,
  `a_refused_otp_call_writes_nothing_to_any_table` (added by the QA: a hash of EVERY table of the
  schema before and after a refused Viewer / Manager call; a side effect before the gate that is not an
  OTP, such as an audit row, passed the three-table check), and in
  `grpc_ingress_tests.rs` `the_otps_a_cluster_admin_mints_still_enrol_and_reconnect_and_a_viewer_or_manager_mints_none`
  (an Admin's and a platform admin's join OTP enrols a server through the enrollment service, an Admin's
  reconnect OTP reconnects it and rotates the secret, a Viewer and a Manager leave no row). Plain tier:
  `the_join_and_reconnect_otp_routes_need_the_admin_role_without_a_business_database` and
  `the_in_memory_otp_role_check_comes_after_authentication_and_existence` (the in-memory store as the
  database path does), and `the_otp_minimum_role_is_admin_on_the_ladder_and_unknown_roles_are_refused` in
  `server_role_gate_tests.rs` (the constant, the ladder, the refusal text). Whether Manager should keep the
  right is the owner's call (`PINNED_QUESTIONABLE`): it is a change of the constant and of the Manager
  rows and dedicated tests above.
- **The unified `otps` row of a join / reconnect mint (VEZHA-229, part 2) and the open owner decision about
  pre-VEZHA-197 codes (part 1).** Both mint routes write the code twice: to the legacy table that enrolment
  reads (`cluster_join_otps`, `server_reconnect_otps`; `grpc_modes.rs` `take_attempt_sql`) and to the unified
  `otps` row. That second statement was `let _ =`: a failure left the legacy row fresh, the unified row stale
  and no trace. Readers of `otps` for these two types, found by grep over `rust-backend/`, `stack/`, `agent/`,
  `frontend/`: only the start-up hydration in `main.rs` (`SELECT ... FROM otps` into `store.otps`; nothing
  in production code consults that map for these types, the other `store.otps` uses are `remove`s and the
  `email_verify` type), plus the fixture, the characterization snapshots and tests. Because a reader exists the
  write is KEPT (no snapshot changes) and its failure is logged: one `warn` per failed mint with the subject
  (`cluster_id` / `server_id`) and the database error (`error_chain`, every cause of the chain: the `Display` of the driver error alone is only `db error`, and the `Display` of a `DbError` appends its `DETAIL` and `HINT` lines, which carry the failing row or key of a constraint failure: `error_chain` therefore writes a `DbError` as severity, message, SQLSTATE and the constraint NAME (when there is one) on one line and never its detail, hint, context or column: found by the QA of VEZHA-229 with a real unique violation, the SQLSTATE and constraint name kept by the TL), never the code or its
  expiry; the mint still answers 200, since the code enrolment reads is stored. Tests, in
  `http_characterization_clusters_tests.rs`: DB tier
  `a_join_otp_whose_unified_row_fails_is_still_minted_and_the_failure_is_logged_without_the_code` and
  `a_reconnect_otp_whose_unified_row_fails_is_still_minted_and_the_failure_is_logged_without_the_code` (a
  trigger refuses the unified row: 200, the legacy row holds the new code and enrolment accepts it while the old
  one is refused, exactly one warning that names the subject and the trigger's message and no code, nothing more
  once the trigger is dropped; they use the process-wide warning capture of `enrolment_otp_tests`), plain tier
  `the_unified_otps_row_of_a_join_or_reconnect_mint_is_logged_when_it_fails_and_never_swallowed` and
  `every_insert_into_otps_in_production_code_has_its_result_handled` (source pins), `the_error_chain_of_a_warning_names_every_cause_in_order` (the helper). Not rate limited: a mint is
  an authenticated Admin or Owner call, one warning per call (as the neighbouring housekeeping warning of the
  channel delete); the start-up hydration still ignores a failed read of `otps` (`if let Ok`), out of scope. Found by the QA with a real CHECK constraint on `cluster_join_otps` and FIXED by the TL in this item (the user's rule: what review finds is fixed in the ticket's scope): a failed LEGACY statement (the real mint, answered 500) goes through `db_error`, which logged the driver error with `{:?}`, and the Debug form carries the DETAIL (`Failing row contains (<cluster>, <code>, ...)`). `db_error` (about 190 statements) and the other log sites of a `tokio_postgres` error that printed the Debug form (`db_status` of the gRPC paths, the identity-secret write, the CA initialisation (its anyhow chain holds the driver error), the server lookup of the socket paths, the membership lookup, the account-status lookup, the connection task) now log `error_chain` (severity, message, SQLSTATE, constraint name; never the detail), and the client-visible answers did not change (the fixed texts of VEZHA-182; no snapshot changed). Pinned by `a_failed_statement_is_logged_without_the_detail_of_the_database_error` (plain, a fake server that sends a detail, a hint and a context), `the_log_sites_of_a_database_error_use_error_chain_and_never_the_debug_form` (plain, source pin) and, with a real CHECK on each legacy table, `a_check_failure_of_the_legacy_row_of_a_join_otp_is_logged_without_the_failing_row` and its reconnect twin (DB). Still logged with the plain `%e` (only `db error`, no detail; the diagnostic value is lost, not a leak) at many `warn!(%e, ...)` sites of `main.rs`, `alert_eval.rs` and `notify.rs`: a candidate to route through `error_chain` one day. A SQL message itself can carry a value in rare cases (`invalid input syntax for type uuid: "<value>"` of a text cast inside a statement); the helper keeps messages.

  **Open owner decision (part 1, NOT done, no code or migration ships for it).** A join or reconnect code that a
  Viewer or Manager minted before the VEZHA-197 deploy stays valid for up to 10 minutes after it was minted (the
  enrolment checks `expires_at > now` on the legacy tables), so the window closes by itself 10 minutes after the
  last replica of the old build stopped serving. If the owner wants it closed at once, the proposal is ONE run,
  not a startup statement (the schema SQL of `main.rs` runs on EVERY start and replica: a `DELETE` there would
  destroy valid codes at every restart; the project has no versioned migration runner, so the one-off must be
  applied as a reviewed migration step by whoever holds the database superuser role):
  ```sql
  BEGIN;
  DELETE FROM cluster_join_otps;
  DELETE FROM server_reconnect_otps;
  DELETE FROM otps WHERE otp_type IN ('cluster_join', 'server_reconnect');
  COMMIT;
  ```
  When: after EVERY `business-api` replica (the only mode that serves the mint routes; `enrollment` only checks codes) is on the VEZHA-197 build, because an old replica
  keeps minting codes for any member; the order is: finish the update, run the statements, done (the in-memory
  copy of these codes in a running replica is never consulted by enrolment, so no restart is needed). Cost:
  nothing records who minted a code, so every code that is still valid is deleted, an Admin's or Owner's
  included: any code minted in the last 10 minutes must be re-minted (rows older than that are expired and their
  loss changes nothing; `... WHERE expires_at > now()` would delete only the live ones with the same effect).
  Check before and after with `SELECT count(*) FROM cluster_join_otps WHERE expires_at > now()` (and the same on
  `server_reconnect_otps`). This is the owner's decision and the text is the whole of it: the item changed
  nothing under `stack/`, so the operator guide `stack/DEPLOY.md` does not carry it; if the owner decides to run it, the
  same statements, the same preconditions (every `business-api` replica on the new image first) and the
  warning not to put it in a start-up script or an init container (it would delete the live codes at every
  restart) belong in the update steps of that guide, as a separate change.

  **After the merge into the VEZHA-239 tip (TL review, second pass).** `error_chain` exists ONCE (the one
  documented before `db_error`, introduced by VEZHA-239 from this item's first TL branch; the byte-identical
  copy of this branch was dropped in the merge) and `db_error`, `db_status` and the other database-error log
  sites (`connect_postgres_within`, `read_account_standing`, `get_server_cluster_id`, the membership lookup,
  `ensure_ca_credentials`, the identity-secret persist) all log through it (the log sites of a statement's database error that this item and VEZHA-239 touch use no
  `Debug` form; pinned by `the_log_sites_of_a_database_error_use_error_chain_and_never_the_debug_form`, and the
  chain is one line whatever a cause says). The QA's Low finding (a failed LEGACY insert went through `db_error`, which logged
  the `Debug` form with the `DETAIL`) is therefore fixed on the merged tree, and is pinned by the QA's real
  unique/check-violation tests and by `a_failed_statement_is_logged_without_the_detail_of_the_database_error`.
  Remaining `Debug` log sites (not touched, outside this item): the pool-checkout failures (`grpc: business
  database unavailable`, `policy loop: db unavailable`, `alert_eval`, `notify`), which hold a connection error
  and not a statement's `DbError`, and the `Status` of `policy refresh failed` (the fixed-text status of
  `db_status`). Residual to know: the MESSAGE of a database error (which `error_chain` does log) can quote a
  rejected literal for a parse failure such as 22P02; the unified `otps` statement binds typed parameters, so
  that cannot arise on it.
- **Email verification abuse caps (VEZHA-201).** VEZHA-102 limits the guesses at ONE emailed code (five);
  nothing limited the codes, channels or addresses one member could use, so the platform could be made to
  mail a third party's address again and again (every channel every two minutes) and the 6-digit codes
  could be walked across codes and channels (a hit sets `verified`, which gates incident mail). Three caps,
  each ONE named constant in `main.rs` (the numbers are the ticket's examples): (1) per DESTINATION
  ADDRESS, across channels and users, `EMAIL_VERIFY_SENDS_PER_ADDRESS_PER_HOUR` = 3 and `..._PER_DAY` = 10
  send-otp mails (sliding windows) -> 429 `0x00060019`; (2) per USER, `EMAIL_UNVERIFIED_CHANNELS_PER_USER`
  = 10 unverified Email channels (verified and non-Email channels are not counted) -> 429 `0x0006001A` on
  `POST /api/notifications/channels`; (3) per CHANNEL, `EMAIL_VERIFY_LIFETIME_FAILURES` = 25 failed
  verifications across all its codes, then `EMAIL_VERIFY_LOCK_SECONDS` = 24 h without verification -> 429
  `0x0006001B` for `verify-otp` (the same answer for the right code and a wrong one, no per-code attempt
  spent) AND for `send-otp` (a locked channel is not mailed). A success zeroes the count and the lock; a
  lock that has run out starts a new period at one. Why not `0x00060018` for the lock: that answer tells
  the caller to request a new code, which send-otp refuses while the lock runs. The TL review added a
  fourth cap, because the three cannot bound distinct addresses (the QA mailed 1,500 of them from one
  account) or spellings no key can fold: (4) per USER, `EMAIL_VERIFY_SENDS_PER_USER_PER_DAY` = 30
  verification mails a day whatever the addresses -> 429 `0x0006001C` (a new table
  `email_verification_user_sends`, the same upsert and rules as the address log; the user's allowance is
  taken first and given back, exactly one entry, when the address cap then refuses the send). No answer
  carries the address or a count.
  Design: cap 1 is ONE upsert on `email_verification_sends` (one row per address, key = SHA-256 of the
  MAILBOX the mail goes to, parsed with the parser `send_email` uses, lower-cased, trimmed and FOLDED
  (`canonical_mailbox`: a display name in front of the address is not another address, the QA of VEZHA-201
  found that keying the raw text left the cap open to anyone; the TL review folds the quotes of a quoted
  local part, a `+tag`, and for Gmail alone the dots and the `googlemail.com` alias, because the QA measured
  40 mails in 5 s to one mailbox under fresh `victim+N@` spellings; the key only, the stored address and the
  recipient are untouched; the Unicode spelling of a domain is folded to its punycode form, VEZHA-236 below;
  dots elsewhere, `-tag` and sub-domain addressing stay apart, see `PINNED_QUESTIONABLE`), the
  `WHERE` of its `ON CONFLICT DO UPDATE` checks both windows on the locked, latest version of the row,
  so exactly the allowance gets through under any number of connections or replicas
  (`forty_connections_record_exactly_three_sends_to_one_address`, the daily twin, and a two-replica live
  run); the same statement drops the send times older than a day, and every send deletes the rows of
  addresses idle for a day (retention: the table holds the addresses mailed in the last day, a hash
  and at most ten timestamps each). A send counts when it is ATTEMPTED, before the mail is handed to SMTP
  (a failed delivery is not given back, and VEZHA-103 keeps that decision when it moves the storing of the code
  to after the mail: see "send-otp: mail first, store after"); sends refused by the resend guard or an earlier check are not attempts. Cap 2 is one
  `INSERT ... SELECT ... WHERE count < N` (exact within a backend process, whose requests share one
  database connection) plus a second statement that counts again and takes the new row back when the
  count is above N, so two replicas racing cannot leave more than N (the price: two simultaneous
  creates of different replicas may both be turned away); `insert_notification_channel` keeps the column
  variants the handler had (`config_json` / `config`, with or without `created_at`, `verified`). Cap 3 is
  ONE `UPDATE notification_channels SET verify_failures ..., verify_locked_until ... WHERE id = $1 AND
  (locked_until IS NULL OR locked_until <= now) RETURNING`, taken AFTER the per-code attempt (an expired or
  missing code is not compared and costs no lifetime attempt) and BEFORE the comparison. The state is two
  columns on `notification_channels` and the `email_verification_sends` table, added by the start-up
  schema script only (`ADD COLUMN IF NOT EXISTS`, `CREATE TABLE IF NOT EXISTS`; tested on an existing
  database with rows, twice). The clock is a parameter of the two statements, so the windows and the lock
  expire in tests without waiting. The disposable Postgres allows 100 connections (set explicitly, and checked by the harness: section 2, VEZHA-238) and the tier runs eight
  tests at a time, so the tests that open 16 to 40 connections at once (the attempt races of VEZHA-102,
  VEZHA-165 and VEZHA-201) take turns through `pg_test_harness::BULK_CONNECTIONS`; without it
  `FATAL: sorry, too many clients already` hit whichever test connected next (seen while planting
  failures). Limits that stay (`PINNED_QUESTIONABLE`): the resend guard is still
  in memory per replica; a third party can use up an address's allowance and keep its real owner from
  verifying it for up to a day (no override is built: an admin/owner reset of the address row is the
  proposal); accounts themselves are not limited. Tests: `a_fourth_verification_mail_to_one_address_...`,
  `the_address_cap_spans_channels_users_and_spelling_but_not_other_addresses`,
  `a_mail_the_smtp_server_refuses_still_counts_against_the_address`,
  `a_send_the_resend_guard_refuses_does_not_count_against_the_address`,
  `twenty_parallel_sends_to_one_address_let_exactly_three_through`,
  `the_address_window_slides_by_the_hour_and_by_the_day`, `the_address_key_ignores_case_and_surrounding_blanks_and_other_mailboxes_stay_apart`,
  `forty_connections_record_exactly_three_sends_to_one_address`,
  `forty_connections_record_exactly_one_send_when_nine_of_ten_daily_sends_are_used`,
  `the_send_log_holds_hashes_one_row_per_address_and_forgets_idle_addresses`,
  `the_eleventh_unverified_email_channel_of_a_user_is_refused`, `twenty_parallel_creates_fill_the_unverified_cap_exactly`,
  `forty_connections_creating_channels_never_leave_more_than_ten`,
  `twenty_five_wrong_guesses_across_codes_lock_the_channel_for_a_day`,
  `the_right_code_after_24_failures_verifies_and_resets_the_count`,
  `the_lock_lasts_until_its_end_and_an_expired_lock_starts_a_new_period`,
  `the_right_code_after_the_lock_has_run_out_verifies_and_clears_the_count`,
  `an_expired_code_costs_no_lifetime_attempt`, `forty_connections_are_given_exactly_25_lifetime_attempts`,
  `the_schema_script_adds_the_verification_cap_state_to_an_existing_database` (database tier) and
  `the_send_log_key_is_the_hash_of_the_trimmed_lower_cased_address`, `the_verification_caps_are_the_agreed_numbers`
  (plain). QA additions: `the_send_log_key_is_the_mailbox_not_the_text_it_was_typed_in` (plain),
  `display_name_spellings_of_one_mailbox_share_one_address_cap`,
  `the_window_edges_are_exact_a_backwards_clock_frees_nothing_and_the_row_stays_bounded`,
  `another_users_channel_can_neither_be_locked_nor_mailed`,
  `every_table_shape_the_insert_has_always_accepted_still_takes_a_channel` (the eight column variants),
  `the_per_user_cap_counts_only_the_users_own_channels_even_at_the_same_address` and
  `two_creates_that_both_pass_the_guard_are_repaired_by_taking_back_their_own_rows` (the repair step, forced
  with a slow trigger: the 40-connection test cannot promise it runs) and
  `five_parallel_guesses_with_one_lifetime_attempt_left_compare_exactly_one` (the lock decision inside the
  statement, through the route) (database tier). TL review additions:
  `the_send_log_key_folds_case_display_names_quotes_plus_tags_and_gmail_dots_only` (plain) and
  `plus_tag_quoted_and_display_name_spellings_of_one_mailbox_share_one_address_cap`,
  `a_user_is_mailed_for_at_most_the_daily_cap_of_codes_whatever_the_addresses`,
  `a_send_the_address_cap_refuses_is_given_back_to_the_users_daily_allowance`,
  `forty_parallel_sends_to_distinct_addresses_let_exactly_the_daily_cap_through` and
  `the_user_window_slides_by_the_day_and_a_refund_takes_back_exactly_one_send` and
  `deleting_a_channel_takes_its_stored_code_with_it` (database tier; the delete route used to leave an
  orphaned `otps` row behind every channel), `the_mail_log_names_the_recipients_domain_only` (plain) and
  `a_failed_verification_mail_is_logged_by_domain_not_by_address` (database tier, read from the
  process-wide log capture of `enrolment_otp_tests.rs`; `send_email` logged every recipient address).
  No recorded snapshot changed (no existing case reaches a cap); the refusals are pinned by these tests.

  **Cap key: IDN spellings folded, provider aliases left to the owner (VEZHA-236).** `lettre` validates a
  Unicode domain with IDNA but keeps the text as written (`Address::domain()` of `a@bücher.example` is the
  Unicode text), so `a@bücher.example` and `a@xn--bcher-kva.example` used to be two keys. `canonical_mailbox`
  now takes the domain through `fold_domain`: a domain with a non-ASCII character is converted with
  `idna::domain_to_ascii` (the `idna` 1.1.0 already in `Cargo.lock` through lettre and url; a direct edge
  of the backend crate, no new package), so the two spellings, other case, decomposed or full-width
  forms hash the same; an all-ASCII domain is only lower-cased, exactly as before, so no stored key
  changes (the digests are pinned from the base code in
  `the_send_log_keys_of_ascii_addresses_are_unchanged_by_the_idn_folding`; the folding in
  `the_send_log_key_folds_the_unicode_and_punycode_spellings_of_a_domain`; the refusals and the no-panic
  cases in `the_send_log_key_of_an_invalid_idn_domain_is_the_old_one_and_never_panics`, all plain). A
  trailing dot is refused by the `Mailbox` parser and keyed as the text, as before. OWNER DECISION, not
  done: dots on non-Gmail Google Workspace domains, `-tag` addressing and sub-domain addressing
  (`a@mail.example` against `a@example`) are the provider's own rules and stay separate keys, bounded by
  the per-user daily cap of 30; folding them would over-block real mailboxes (`a-b` and `a` are two people
  at most providers). QA (VEZHA-236): the ASCII keys were also compared with the base code on a
  wider table (`the_send_log_keys_of_a_wide_ascii_table_are_the_base_keys`: 47 texts, digests captured by
  running `fac34ccb`, among them underscores, empty labels, IP literals, 63/64-byte labels, a 253-byte
  domain and 130 labels; the dev's twelve do not reach an underscore domain, a planted `_` to `-` in the
  ASCII path passes them and fails this one). `fold_domain` uses the same `idna::domain_to_ascii` as
  `lettre`'s own domain check (`Address::check_domain`), so an address `lettre` refuses is never folded
  (its key is the base key). What UTS 46 maps onto a plain ASCII domain (`a@ⓐ.example`, a full-width or
  ligature letter, a soft hyphen) is that ASCII domain for the cap
  (`the_send_log_key_treats_a_domain_uts46_maps_to_ascii_as_that_domain`): the cap only gets stronger, and a
  Unicode spelling of a victim's domain spends the victim's allowance exactly as the ASCII address does, so
  it gives no new reach; the digraph `ǆ` and the German `ß` are letters of their own and stay apart from
  `dz` and `ss`. The cross-user and cross-channel cap is pinned through the route in
  `unicode_and_punycode_spellings_share_one_allowance_across_users_and_channels`. The `idna = "1"` edge
  enables no feature the tree did not already have (`cargo tree -e features -i idna`: alloc,
  compiled_data, default, std, before and after), and the advisory set of `audit-gate.sh backend` is the
  same on the base and this lockfile. Merge note: the edit sits in `canonical_mailbox`/`fold_domain`
  (about line 9630 of `main.rs`) and in the VEZHA-201 paragraph of this file; the `Retry-After` code of
  VEZHA-214/234 is in `ApiError` (about line 22700 on `vezha234-dev`), far from it; `git merge-tree`
  of the two branches is clean.
- **Join and reconnect code attempt limit (VEZHA-165).** The codes the two routes above mint are
  redeemed through the Enrollment service (`grpc_modes.rs`): `JoinWithOtp` against
  `cluster_join_otps` (one row per cluster) and `ReconnectWithOtp` against `server_reconnect_otps` (one
  row per server). Until VEZHA-165 the validators SELECTed the row and compared with `==`, with no
  counter: 600 wrong join guesses and 300 wrong reconnect guesses all got the ordinary refusal and the
  right code still worked. Now every stored code takes `ENROLMENT_OTP_MAX_ATTEMPTS` (5, the number of
  the emailed channel code of VEZHA-102; the owner has not confirmed it, one constant in `grpc_modes.rs`)
  guesses. The attempt is taken by ONE statement, `UPDATE ... SET attempts = attempts + 1 WHERE <row> AND
  expires_at > now AND attempts < N RETURNING otp, attempts`, so however many guesses arrive in parallel
  (connections, replicas: the counter lives in the database) exactly N are compared, and a code that is
  used up, expired or unknown returns no row and is refused BEFORE any comparison; a locked code
  refuses even the right one until the mint routes store a NEW code, whose upsert resets `attempts` to 0
  (and the unified `otps` row too). The comparison is `constant_time_eq` (the VEZHA-102 helper). The
  refusal is the SAME for a wrong, expired, unknown and locked code (`0x000C0002` join, `0x000C0003`
  reconnect, `Invalid or expired OTP`): no oracle. The guess that uses a code up logs ONE `warn!` (kind,
  cluster or server id, the count; never a code). A guess at a cluster or server that has no code writes
  nothing. The column comes from the schema script that every mode runs at start
  (`ALTER TABLE ... ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0`; there is no migration
  framework); the in-memory hydration of the legacy tables at start still reads three columns and
  nothing in enrolment reads the in-memory copy. A closed or reset database connection is retried ONCE
  and only in the code check (`retry_once_if_closed` around the attempt statement, VEZHA-231): the
  statement that died took no attempt, so the retry counts the request once. Nothing after a counted
  right code is run again, whatever the error (a retry of the whole request used to take a second
  attempt and, after the server row was created, made a SECOND server). A connection that dies after the
  database applied the attempt statement but before the answer arrived cannot be told from one that died
  before it: its retry takes a second attempt (a known, accepted cost). Rolling deploy: an OLD business-api replica that
  mints over a locked row does not reset the count, so a code it mints stays locked until every replica
  runs the new build (a re-mint then fixes it); an OLD enrollment replica beside a new one takes any
  number of uncounted guesses and accepts the right code on a locked row, so the lock is only as strong
  as the share of new-build enrollment replicas (`stack/DEPLOY.md`, "Updating"). Tests (DB tier, `grpc_ingress_tests.rs`):
  `five_wrong_guesses_lock_a_join_and_a_reconnect_code_and_the_right_code_is_then_refused` (was
  `otp_guessing_has_no_attempt_limit_and_the_right_code_still_works_afterwards`, flipped on purpose: the
  600 and 300 guesses stay, the right code is refused), `the_right_code_still_redeems_up_to_the_fifth_attempt_and_is_then_consumed`,
  `twenty_four_parallel_wrong_guesses_count_exactly_five_and_the_right_code_stays_locked`,
  `an_expired_code_costs_no_attempt_and_an_unknown_subject_counts_nothing_and_creates_no_row`,
  `a_new_mint_resets_the_count_and_unlocks_a_locked_cluster_or_server` (through the real mint routes),
  `the_locked_code_is_refused_exactly_like_a_wrong_an_expired_and_an_unknown_one` (status, message, details
  and metadata), `one_codes_lock_does_not_touch_another_clusters_or_servers_code`,
  `a_wrong_guess_whose_connection_dies_is_retried_and_counted_once`,
  `the_schema_script_adds_the_attempts_column_to_existing_enrolment_code_tables`; the takeover test of
  VEZHA-179 is now `a_held_reconnect_otp_takes_over_an_enrolled_server_and_locks_the_real_agent_out` (the
  41-guess window is refused, a code that is HELD still takes the server over). `enrolment_otp_tests.rs`
  (plain: `the_limit_is_five_the_same_number_as_the_emailed_channel_code`,
  `the_helper_that_compares_the_codes_is_the_constant_time_one`; DB:
  `forty_attempts_from_forty_connections_are_given_the_code_to_compare_exactly_five_times`,
  `a_code_is_never_given_out_more_than_five_times_while_a_mint_keeps_resetting_it`,
  `the_warning_for_a_used_up_code_names_the_subject_and_never_a_code`). No snapshot changed: every
  matrix row seeds its own code. What is left open is in `PINNED_QUESTIONABLE` (the lock is per code, so
  anyone who knows a cluster id can lock the outstanding code: a denial of enrolment; no per-IP limit; the
  codes are still 6 digits; the lock is not distinguishable from a wrong code).
- **Enrolment code lock-out: cooldown and per-peer limit (VEZHA-230).** Under VEZHA-165 a used-up code
  stayed locked until a new one was minted, so anyone who knew a cluster or server id (every cluster
  member, anyone who sees the join command, the agent host) could keep every fresh mint locked: a denial
  of enrolment, no takeover. Two rules, both in `grpc_modes.rs` and `enrolment_guard.rs` (the numbers
  are DEFAULTS that the owner may change, by environment variable, see `stack/DEPLOY.md`):
  1. **The lock expires.** `ENROLMENT_LOCK_COOLDOWN_SECONDS` (default **60**; 1 to 86 400, anything else
     stops the start). The code remembers the time of its last counted guess (`last_attempt_at`, a new
     NULLable column of both tables, added by the schema script like `attempts`: additive, no default,
     no data to fill; a mint clears it; a used-up row with NULL, locked by an older build, counts as
     expired). The attempt statement is still ONE `UPDATE`: a row with `attempts >= 5` is returned only
     when `last_attempt_at + cooldown <= now`, and then the count starts again at 1 (`CASE WHEN attempts
     >= 5 THEN 1 ELSE attempts + 1`; SET reads the row as it was, and a second guess at the same instant
     re-checks the new row under READ COMMITTED, so exactly five are ever compared per lock). A refused
     guess writes nothing, so hammering a locked code does not renew the lock. The right code during
     the lock is refused with the answer of a wrong one (no lock-state leak). The clock is the
     application's (`datetime::now()` read once per request and passed in, as for `expires_at`), so the
     tests inject timestamps and move the clock of the server's guard; nothing sleeps.
  2. **A peer that keeps failing is stopped before any code is touched.** `ENROLMENT_PEER_FAILURE_LIMIT`
     (default **20**; 0 = no per-peer limit) failures per `ENROLMENT_PEER_FAILURE_WINDOW_SECONDS`
     (default **600**, fixed window) per client address; an IPv6 client is its /64 (`client_ip::throttle_key`,
     the key of the VEZHA-209 login throttle). Every refusal of a join or reconnect request counts as a
     failure (wrong, expired, unknown id, locked): scanning ids is not free. A success counts nothing.
     Once a peer has used its failures the request is answered with the same refusal BEFORE the database
     is asked, so its guesses take nothing from any code and cannot burn the five guesses of the
     legitimate one. The table is process memory (one replica, one table, like the login throttle),
     capped at 10 000 peers: expired entries are swept once per window and when the table is full, then
     the oldest tenth is dropped; a flood of addresses only costs its neighbours their count, a new
     peer is never refused for the table being full.
  **Who the peer is** is `ClientIpPolicy` of VEZHA-209 (`TRUSTED_PROXY_COUNT`, now also read by
  `MODE=enrollment`; the stack passes it only if `stack.yml` is edited, see DEPLOY.md). With N >= 1 it
  is the Nth entry from the right of `X-Forwarded-For` (gRPC metadata), never what the client wrote to
  the left; when that entry cannot be found (no header, fewer entries than N, not an address: a count
  above the real number of hops, or a call that never passed the proxy) there is no key and no
  per-peer limit for that request (rate limited warning), never the proxy's address as a key (QA of
  VEZHA-230). With 0 it is the TCP peer, but behind a proxy that is the PROXY and every caller shares it:
  a shared bucket would let ONE attacker use up the allowance of everybody, which is worse than no
  limit. So with `TRUSTED_PROXY_COUNT` unset a request that carries `X-Forwarded-For` (a proxy is
  evidently in front) is not limited per peer at all and nothing is tracked for it (rate limited
  warning, and one at start); only the per-code cooldown protects the codes. The cost: on a deployment
  that really is direct, a caller that adds its own `X-Forwarded-For` header is not limited per peer
  either. The production stack does not set the count for `enrollment` in the files of this repository,
  so until the owner wires it (two commented lines, DEPLOY.md) production has the cooldown only.
  **Arithmetic** (6-digit codes: 900 000 values, a code lives 10 minutes, an attacker who knows only
  the id; distinct guesses, no re-sends):

  | | compared guesses per mint | probability a mint is guessed |
  |---|---|---|
  | VEZHA-165 (lock until re-mint) | 5 | 5 / 900 000 = **5.6e-6** |
  | cooldown 60 s (this ticket) | 5 x ceil(600 / 60) = 50 | 50 / 900 000 = **5.6e-5** (10x) |
  | cooldown 60 s, ONE address, limit 20 per 10 min | 20 (4 bursts of 5; refused guesses count too, so no more), at most 40 when its window straddles | 20 / 900 000 = **2.2e-5** (at most 4.4e-5) |
  | k addresses | min(50, 20 k) | 3 addresses reach the 50 of the cooldown alone |

  The cooldown trades a permanent lock for roughly ten times the chance per mint (the owner may raise
  it: 300 s gives 5 x 2 = 10 guesses per mint, 1.1e-5, twice today's). Denial: one address can keep a code locked for at most four
  cooldowns (4 x 60 s = 240 s, 40 % of its life) per window and is then stopped for the rest of the
  window, so the code is open for the other 60 % and an Admin can also re-mint; three addresses can still
  keep a code locked for its whole life. That and the 6-digit space are the structural problem
  (longer codes, binding the code to the agent: VEZHA-179, VEZHA-233); this ticket does not claim
  them. Tests (`enrolment_lockout_tests.rs`, plus the changed callers in `enrolment_otp_tests.rs` and
  `grpc_modes/enrolment_retry_tests.rs`; `Enrollment::start` in `fake_agent.rs` keeps the VEZHA-165
  behaviour for the older tests, a day's cooldown and no peer limit): plain, the defaults and the
  environment (names, ranges, errors), the peer table (limit, window, no extension while stopped, cap,
  sweep, 0 = off), the peer key (TCP peer, proxy count 0 and 1 and 2, forged left entries, IPv6 /64,
  IPv4-mapped, header with count 0 = no key and one warning per ten minutes), and source pins (the
  peer is asked before the code check and counted after it outside the retry; one `UPDATE`, no read;
  the mint clears the timestamp); DB, the statement with injected timestamps for both kinds (5 wrong
  lock, the right code refused at +6, +30, +64 s and accepted at +65 s, count starts at 1; 50 compared
  guesses per ten minutes; hammering does not extend; a NULL-timestamp lock is expired; a mint clears
  both columns; an expired code is never given), forty connections at the instant a lock ends (exactly
  five given, counts 1 to 5), the schema script, and through the real Enrollment server: the ticket's
  steps (the lock ends by itself, same answer during it), a flooding peer stopped at its 21st request
  with the code, its count and its timestamp untouched while another peer enrols at once, a peer limit
  below the code's own (3: the flood leaves two attempts, the right code enrols with no waiting), the
  peer behind the proxy (not the proxy's address; rotating the left entry or taking a new address in
  one /64 gives no fresh allowance), and count 0 behind a proxy (nothing tracked, cooldown holds).
  Planted failures (each makes at least one test fail; recorded in the ticket report): the cooldown
  never expires, a throttled peer's guesses still burn the code, the peer key is the proxy's address, the
  counter is read and written in two statements, the peer table is unbounded.
  **Known limits, accepted (TL of VEZHA-230).** (1) Timing: a wrong guess against an OPEN code takes about
  three times as long as the refusal of a locked, expired or missing code (the counted write: roughly
  4 ms against 1.5 ms on the test host), so a caller can tell that an unexpired, unlocked code exists
  for an id; this predates the ticket (VEZHA-165 had it) and gives no help in guessing the code (the three
  refused cases are one class); not changed, a uniform delay would only cost every refusal latency.
  (2) Every refusal, locked ones included, counts against the peer: the cost of the scan of ids
  is the point of the limit, and an agent's join is one-shot, so a legitimate peer rarely sees 20.
  (3) The peer limit is checked, then recorded, so a burst of parallel requests from one peer can
  overshoot it by the burst size; the code's own five guesses stay exact (one `UPDATE`). (4) After 10 000
  distinct addresses the oldest windows are dropped, a throttled attacker's too (only the
  many-addresses attacker, whom the ticket excludes). (5) The table is per replica, and the clock of a
  replica shifts a lock by its skew.
- **Time.** No test sleeps to decide a result. The 504 and the watchdog jump the
  tokio clock (`tokio::time::pause` / `advance`, the dev-dependency feature
  `test-util`; the clock is resumed at once so real database I/O is not starved);
  the first-event test pauses it for the whole check and polls the stream by hand,
  because under a paused clock a timeout is not wall time; the keep-alive waits the
  real 15 s, and the collector-stop debounce is checked as a lower bound on the
  real time it took (at least 4.5 s). Absence is proved with a marker (send one
  more message and read only it), never with a timeout.
- **Metrics.** `seed_metrics` aligns three hours of history to the hour so the
  minute the suite runs at does not matter (four hourly chunks, buckets at :07, :08,
  :13 and :40 in the first, so the `intervalMinutes` clamps to 1 and 60 and the
  default 5 give different outputs, and a clamp to 30 or 2 would too).
  The TimescaleDB gap (VEZHA-31) is listed in `UNCOVERED_BEHAVIOURS`.
- Run just the suite: `cargo test -p vezha-backend -- --ignored
  http_characterization_streaming` (the dedicated tests are in the same module;
  `--include-ignored` adds the in-memory tier). Run one dedicated test by name, for
  example `cargo test -p vezha-backend -- --ignored tunnel_vnc`.

### Audit rows of the remote actions: the map (VEZHA-142)

VEZHA-48 found that only the terminal left an audit row. VEZHA-104 / 211 gave the nine integrity and
forensic writes theirs, VEZHA-217 the container control, the image prune, the container log read, VNC
and docker exec; VEZHA-142 reconciled the list and added the last one, **service control**
(`control_service`). Every row goes through `audit_server_write` (`write_audit_log_on_pool`): resource
`Server`, `resource_id` the server, the server's OWN cluster (the value the role gate returned, never the
path's), the caller as actor, the client address (`client_ip::stamp_client_ip`: the TCP peer, or the entry
the trusted proxy appended; never a client-written `X-Forwarded-For` entry, VEZHA-209), small JSON metadata
that is ids and names only.

**Route to audit-action map** (the handler is the function of `main.rs`; the plain test
`remote_action_audit_tests` reads this table from the source and from this document):

| Route (under `/api/clusters/{cluster_id}/servers/{server_id}`) | Handler | Audit action(s) | Metadata | Written when |
| --- | --- | --- | --- | --- |
| `POST services/{name}/{action}` | `control_service` | `ServiceStart`, `ServiceStop`, `ServiceRestart` | `{"service_name"}` | the agent answered `success: true` |
| `POST docker/containers/{id}/{action}` | `control_container` | `ContainerStart`, `ContainerStop`, `ContainerRestart` | `{"container_id"}` | the agent answered `success: true` |
| `POST docker/images/prune` | `prune_docker_images` | `DockerImagesPrune` | `{}` | the agent answered `success: true` |
| `GET docker/containers/{id}/logs` | `get_container_logs` | `ContainerLogsRead` | `{"container_id","tail"}` | the agent answered `success: true` |
| `GET vnc` (WebSocket) | `ws_vnc` | `VncOpen`, `VncClose` | `{}` | an agent can be reached |
| `GET docker/containers/{id}/exec` (WebSocket) | `ws_docker_exec` | `DockerExecOpen`, `DockerExecClose` | `{"container_id"}` | an agent can be reached |
| `GET terminal` (WebSocket) | `ws_terminal` | `TerminalOpen`, `TerminalClose` (and `TerminalCommand` per typed line, VEZHA-138) | its own | always, after the gate |
| the nine integrity / forensic writes | `forensic_start`, `forensic_delete`, `integrity_watch_create`, `integrity_watch_update`, `integrity_watch_delete`, `integrity_reset_baseline`, `integrity_snapshot_run_now`, `integrity_diff_start`, `integrity_diff_delete` | `ForensicReportStart`, `ForensicReportDelete`, `IntegrityWatchCreate`, `IntegrityWatchUpdate`, `IntegrityWatchDelete`, `IntegrityBaselineReset`, `IntegritySnapshotRun`, `IntegrityDiffStart`, `IntegrityDiffDelete` | ids and paths (VEZHA-104) | accepted, plus `outcome: unknown` rows (VEZHA-211) |

**On the explicit allow-list (reach an agent, write no row):** the seven reads (`forensic_status`,
`forensic_fetch`, `integrity_watch_list`, `integrity_watch_get`, `integrity_snapshot_list`,
`integrity_diff_status`, `integrity_diff_fetch`: nothing changes on the host) and `upgrade_agent`
(fire-and-forget, 202: the route sends with `fire_command` and returns without waiting, so at request
time there is no accepted signal; the agent does answer later with a `CommandResult` after it has
verified the download, `agent/src/grpc/stream.rs`, but nothing reads it; an Admin-only action
that replaces the agent binary, so it is the one real gap the guard lists: see the TL owner notes below).

**What writes nothing (tests per route, suite 5 database tier).** A denied caller (role, membership,
blocked or deleted user, anonymous: the gate returns first), an unknown server or a server named under
another cluster's path, a refused name, id or action (400), the agent's own service (403), an agent that
answered `success: false` (a refused or failed operation: a 200 with `success: false`), an agent that is
not connected (502) and an agent that never answers (504, see below). The integrity writes keep their own
refusal rule (`{"ok": false}` or a bare `{"error"}` inside a success reply writes nothing, VEZHA-104). The
metadata never carries the user-typed command text, the container log, the agent's output or its error
text (the `Secret` fake agent answers with a canary line and the tests search every column of `audit_log`
for it). Tests: `service_control_leaves_one_metadata_only_audit_row_each`,
`service_control_writes_no_audit_row_for_a_refusal_an_unknown_server_or_an_agent_that_failed`,
`the_audited_remote_actions_write_no_audit_row_for_an_unknown_server`,
`a_remote_action_that_times_out_writes_no_audit_row`, plus the VEZHA-217 tests for the container routes and
the sessions; plain tier: the source guard `every_remote_action_handler_writes_an_audit_row_or_is_on_the_allow_list`
(a handler that reaches an agent and is on neither table fails), `every_audited_handler_writes_its_actions_and_only_after_the_agent_accepted`
(the row is behind `if result.0.success`, after a `?`-propagated send, after the gate, once per call, never
carries `output` / `error`), `the_route_to_audit_action_map_of_testing_md_names_every_action_and_the_allow_list`
and `the_service_name_of_an_audit_row_is_capped_at_256_characters`. The four allowed service snapshots
(`control_service_{restart_as_owner,start_as_cluster_admin,stop_as_platform_admin,manager_can_restart_a_service}`)
moved to their own database (each changes `audit_log`), and the one that probes it,
`control_service_restart_as_owner`, now reads `audit_log rows 3 -> 4`, the only snapshot re-recorded; no
response changed and the swagger spec is untouched (it lists no audit action).

**Failed-audit rule (the same as VEZHA-104 / 217, stated once).** The helper `audit_server_write` only logs
and counts (`audit_write_failures`, `record_audit_write_failure`) a failing insert: the action the caller
asked for is never failed by it and the 200 / the reply is unchanged; the price is that a row can be
missing when the audit table is broken, and the gap is not silent (ERROR log, counter). This differs from the
alert / group / favourite writes of VEZHA-106, whose row is part of the statement (a failing insert fails
the write). Test: `a_failing_audit_write_never_fails_service_control` (a trigger that raises on every insert,
then repaired: nothing was recorded while broken, a row again afterwards), next to
`a_failing_audit_write_never_fails_the_container_log_read_control_or_prune` and the session variant.

**Owner notes (decisions left open, nothing here is decided for the owner).**
- **Container log reads ARE audited (`ContainerLogsRead`), against the text of VEZHA-142.** The ticket
  asked for them to stay unaudited ("read, not an administrative change"); VEZHA-217 had already
  integrated the row (metadata `{container_id, tail}`, never the log), with tests and snapshots, because
  logs commonly carry credentials and the read is Admin-only. This ticket kept the integrated behaviour
  and did not remove it; removing it is one `if` in `get_container_logs` plus the VEZHA-217 tests, owner's call.
- **Service control cannot write a row today.** The agent has no arm for commands 1 / 10 / 11 (VEZHA-198,
  see the table of what the agent does with each command above), so against the real agent every call is a
  504 and no row appears. The row is written the day the agent answers `success: true`, which is what the
  fake agent of the tests does.
- **504 and unparsable replies are NOT recorded for these routes.** A timeout (504 `0x000D0013`,
  `0x000D0015`) or an unparsable NATS reply (`0x00FF000D`) means the command may or may not have run.
  The integrity writes record such a call as `outcome: unknown` (VEZHA-211); service control, container
  control and prune do not, so an operator who sees a 504 cannot find it in the audit log. Pinned by
  `a_remote_action_that_times_out_writes_no_audit_row`. Reason for not extending VEZHA-211 here: the
  service route would write an unknown row for every click, since its command never runs; for the docker
  routes it is a one-wrapper change (`run_agent_json_command_audited` has the shape) if the owner wants it.
- **The client address is the trusted one.** The `X-Forwarded-For` trust question of the VEZHA-104 scope
  note is closed by VEZHA-209 (the rightmost entry of the trusted proxy, or the TCP peer; a forged
  left-hand entry is never recorded, `the_audit_rows_of_container_actions_carry_the_actor_and_the_trusted_address_never_a_forged_one`);
  the rows of service control use the same helper, so the same rule.
- **Sessions are recorded on attempt.** `VncOpen` / `DockerExecOpen` are written once an agent can be reached,
  before the agent confirms the start (a stream has no reply), so a start the agent refuses still leaves an
  open and a close row (VEZHA-217, kept).
- **`upgrade_agent` is unaudited** (see the allow-list above).
- Rows per call are unbounded for an Admin (retention is VEZHA-206).

**QA additions (VEZHA-142 QA).**
- The inventory guard reads source text, so it is proven on planted source, not only on `main.rs`:
  `the_sweep_finds_a_new_handler_however_it_reaches_the_agent` plants handlers that reach the agent
  through `agent_hub.send_command`, `fire_command_on_tunnel`, the NATS relay sender, a `pub(crate)` /
  `pub` signature, a name that began like a sender (`run_terminal_...`: the sender exemption is by exact name
  now, not by prefix) and an `impl` block, and each is a finding. The first version of the guard (sender
  markers `execute_agent_command(`, `run_agent_json_command*(`, `.fire_command(`, the three session runners; a
  name-prefix exemption; `fn` / `async fn` at column zero only) was defeated by a planted
  `state.agent_hub.send_command(..)` handler (green). `only_main_rs_and_the_hub_module_touch_the_agent_hub`
  closes the other hole: a handler in a new production module is outside `main.rs`, so only `main.rs`
  and `grpc_modes` (the hub) may name the hub. What the guard still cannot see: a handler that reaches
  the agent only through a NEW sender function it calls (the sender itself is then flagged, and is to be
  added to `INFRASTRUCTURE` and its call to `REACHES_AN_AGENT`, or its callers go unswept), and an audit row that is written but whose condition
  is wrong in a way no textual check can tell (that is the database tier's job).
- The service control row follows the agent's `success` flag only, over the local stream
  and over the NATS relay (`service_control_over_the_nats_relay_writes_its_row_only_for_a_success`). A reply
  of `success: true` that carries an error text, or an output of `{"ok": false}`, writes a row: the
  integrity writes would call that a refusal (`agent_reply_accepted`), these four routes do not read the
  text. The real agent never sends that mix (every failure is `success: false` with an error text, `agent/src/grpc/stream.rs`),
  so nothing is lost today; if a future agent answers in the integrity style on these commands,
  use `agent_reply_accepted` here too.
- A container start or stop the Docker API answers with 304 (already started, already stopped) is
  `success: true` at the agent (`docker_post` accepts 304), so it leaves a row although nothing
  changed; the integrity writes skip an answered no-op (VEZHA-211). Kept: it is an honest record of an
  accepted attempt.
- The OpenAPI text of the service control route does not mention the audit row (the sibling container
  and integrity routes do) and the route is listed there without the cluster segment. Left as it is: the
  swagger spec is pinned (100751 bytes) and this ticket does not change a contract.
- Name edge cases: `the_audited_service_name_is_the_validated_name_whole_and_a_refused_name_writes_nothing`
  (256 characters recorded whole; 257 / 600 characters, non-ASCII, a right-to-left override, NUL, a line
  feed, a space, a leading `-` and `/` are refused with 400 before anything is sent or written). The 256
  character cap of `audit_service_name` is therefore a second line of defence that no request can reach.

**TL review (VEZHA-142 TL).** Verdict of the review: the `control_service` row is right (after the agent
answered `success: true`, behind the `?`-propagated send, once per call, the server's own cluster from
the role gate, the caller as actor, the stamped client address, `{service_name}` only, a failing insert
is logged and counted and never fails the call, as in the sibling routes). Decisions on the questions
the QA left open (an owner can overrule each; nothing was changed in production beyond `control_service`):
- **`ContainerLogsRead` stays.** The ticket text ("logs stay unaudited") predates VEZHA-217. Container
  logs commonly carry credentials and personal data, which is why VEZHA-141 made the read Admin-only; a
  read of that data by an Admin is exactly what an audit trail is for, the row is metadata only (id and
  tail, never the log, canary-tested), and removing it would undo an integrated, tested behaviour of
  another ticket. The text of VEZHA-142 should be amended to say logs ARE audited.
- **504 / unparsable replies on the docker routes: NOT done in this ticket, and recommended as a follow-up.**
  The ticket names service control as its only production change, and recording `outcome: unknown` for
  `control_container` / `prune_docker_images` changes VEZHA-217 behaviour that
  `a_remote_action_that_times_out_writes_no_audit_row` pins (so it needs its own tests, its own DB-tier
  run and an owner decision on the metadata shape). It is a real gap, not a theoretical one: a container
  stop or restart can outlast the 30 s wait (Docker's own stop grace plus the start), so a 504 for a
  container that was in fact restarted leaves no row. Do it for the two writes only (control, prune), by
  the shape of `run_agent_json_command_audited` / `unknown_outcome_reason`; not for the log read (a read)
  and not for service control while the agent has no arm for it (`_ => {}` in `agent/src/grpc/stream.rs`:
  every call is a 504, an `unknown` row per click would describe a command that never ran).
- **`upgrade_agent` stays on the allow-list for this ticket, but it is a real gap and a follow-up is
  recommended.** The route replaces the agent binary of a host (Admin-only). Reasons it was not added
  here: it is outside the ticket's stated production change, it needs a new audit action, a changed
  snapshot (`upgrade_agent_as_owner` and the upgrade cases of the clusters suite) and a full database
  tier run, and what is recorded would be the dispatch, not the upgrade (the 202 does not wait). What
  makes the gap smaller than "arbitrary code": the caller cannot choose the binary or the URL (VEZHA-225:
  the base URL is configuration), and the agent checks the sha256 and the Ed25519 signature before it
  swaps itself. The shape of the follow-up: one row `AgentUpgrade` with `{target_version}` after the
  dispatch (`fire_command` or the relay publish returned `Ok`), written with `audit_server_write` under
  `server.cluster_id`, moved from `ALLOWED_WITHOUT_ROW` to `AUDITED`. A correction to the earlier text:
  the agent DOES answer the command (a `CommandResult` after the verification); the route just does not
  wait for it.
- **A container start / stop answered by Docker with 304 writes a row, and a `success: true` carrying an
  error text writes a row: kept** (as the QA noted: the real agent never mixes them, and the row says
  "an accepted attempt").
- **Service control is dead code against the real agent today** (no arm for commands 1 / 10 / 11, every
  call is a 504 and writes nothing). The row is proven against the fake agent and over the NATS relay
  only; it will first appear in production the day the agent gets the arm. Reading the plain guard
  `every_audited_handler_writes_its_actions_and_only_after_the_agent_accepted`: the checks are textual
  (the guard condition, the order, the `?`, one write, no `output` / `error`); they were exercised with
  planted mutations (a row written whatever the agent said, an action name changed, an unaudited new
  handler: each fails the plain tier or the database tier).
- **The fake agent connect waits are load-robust now.** `service_control_leaves_one_metadata_only_audit_row_each`
  timed out once at 10 s waiting for the fake agent's stream inside a 358 s suite run on a loaded host.
  The waits of `FakeAgent::connect_on` (client ready, stream open, welcome) and of
  `connect_with_telemetry` (first telemetry in the hub) used the fixed 10 s `STEP`; they are database
  and network work that scales with the load, so they use `LOADED_STEP` (60 s, a hang detector) as the
  other load-sensitive waits of the harness (`fake_agent.rs`). No product code is involved.

### Server sub-resource routes and the cluster of the path (VEZHA-145)

Until VEZHA-145 every route of `/api/clusters/{cluster_id}/servers/{server_id}/...` bound the path's
cluster id and ignored it (VEZHA-69): the server id alone decided, authorisation already used the
server's own cluster (so no caller gained access), and the audit rows already went under the owning
cluster (the terminal since VEZHA-138, the other routes through `audit_server_write` since VEZHA-217).
What was wrong was the URL: a server answered under any cluster id. Now a route of this family acts
on the cluster that OWNS the server and refuses a path naming any other cluster id (a cluster the
caller is a member of, one the caller is not a member of, one that does not exist, text that is no
UUID: the platform admin too) with exactly the answer of an unknown server id of that route (status,
code, text, headers; the lookup comes before membership and role, as for an unknown id, so the answer
is no oracle for a server of a cluster the caller cannot see; sign-in is still decided first). A
refused request starts, publishes, audits and changes nothing. Valid requests (the path names the
owning cluster) are byte-identical.

One comparison, `path_cluster_owns_server`, used by all of them: `lookup_server_cluster` (behind
`get_server_cluster_id`, which now delegates to it with no path, and `require_server_in_path_cluster`,
called right after sign-in by the 26 handlers that gate through the `verify_server_*` family: the
three tunnels, live telemetry, services, containers, the docker prune, the forensic and integrity
proxies), `require_server_cluster_admin_db` (a `path_cluster` argument; `None` on the prometheus route,
which has no cluster in its path) for update, pause, delete, upgrade, licence assignments and log,
metrics-range and both historical routes, and the two handlers that load the server row themselves
(`get_server`, `generate_reconnect_otp`, database and in-memory branches). The unknown-server answer
of each route is kept: the 404 codes are 0x00030024 (the `verify_server_*` family and the tunnels),
0x00FF0003, 0x00030005 (get), 0x0003000F (reconnect-otp), and the in-memory twins.

Tests (database tier, `http_characterization_streaming_tests.rs`):
`tunnel_{terminal,vnc,docker_exec}_follows_the_cluster_of_the_server_not_the_one_of_the_path` (every
wrong path refused like an unknown server for a member of A and C, a member of A only, a member of B
only, the platform admin, a Viewer and a Manager whose role would otherwise be refused; the
anonymous 401 first; a member of B only on the right path gets the 403 membership answer; nothing
sent to the agent, no audit row; the right path opens and its open, close and terminal-command rows
go under cluster A and none under B or C),
`container_control_through_the_path_of_another_cluster_is_refused_like_an_unknown_server`,
`every_server_route_through_the_path_of_another_cluster_is_refused_like_an_unknown_server` (the 35
method and route pairs of the family that answer as plain HTTP, each against the unknown-server
answer of the same route with its own body; the world is unchanged afterwards: servers, name,
pause flag, licence assignments, OTP rows, audit rows, nothing sent to the agent),
`read_routes_keep_their_answers_on_the_right_path_and_refuse_every_other` and the unit test
`the_path_cluster_owns_the_server_only_when_it_is_the_same_uuid`.

Pins that changed (every line reviewed; before -> after, why: they pinned the defect): suite 2
`get_server_through_another_clusters_path_is_refused_like_an_unknown_server` (was
`get_server_access_follows_the_servers_cluster_not_the_path`: 200 -> 404 0x00030005, the path of C
for a server of A) and `delete_server_through_another_clusters_path_is_refused_like_an_unknown_server`
(was `..._works_if_the_servers_cluster_allows_it`: 204 and the server and its dependents gone -> 404
0x00FF0003 and nothing deleted); suite 4
`integrity_watch_list_through_another_clusters_path_is_refused_like_an_unknown_server` (was
`..._is_accepted`: 200 -> 404 0x00030024); suite 5
`live_telemetry_through_another_clusters_path_is_refused_like_an_unknown_server`,
`historical_stream_through_another_clusters_path_is_refused_like_an_unknown_server` and
`services_through_another_clusters_path_are_refused_like_an_unknown_server` (were `..._ignore[s]_the_cluster_of_the_path`:
200 -> 404 0x00030024), and suite 5 `terminal_invalid_cluster_id_is_refused_like_an_unknown_server` (a
malformed cluster id in the terminal path: 400 0x00FF0006 -> 404 0x00030024, the answer of an unknown
server; the case was named `terminal_invalid_cluster_id_is_a_400_after_authorisation` and was
renamed in QA together with its snapshot file). Fixtures that reached a server of cluster B through the path of A to test
something else now use B's own path (`get_server_of_a_cluster_the_caller_cannot_access_is_denied`,
`integrity_watch_list_of_a_server_of_another_cluster_is_denied`, `HISTORY_OF_B01`, the four "a server
of another cluster" steps of the integrity and forensic role tests): the answers are unchanged.
`the_otp_role_is_the_callers_role_in_the_servers_own_cluster_not_the_one_in_the_path` keeps its
three role assertions on the right paths and adds the three wrong paths as the 404. The old test
`tunnel_terminal_audits_under_the_cluster_of_the_server_not_the_one_of_the_path` (which opened the
terminal through the paths of B and C and asserted the rows landed in A) is replaced by the three
`tunnel_*_follows_the_cluster_of_the_server...` tests: the audit half of its claim is kept on the
right path. Counts in this file are NOT updated here (owner task at the gate).

Owner notes (further family members, NOT changed here; the alert rule, alert group, incident and
process-favourite routes were fixed by VEZHA-121, see the section after this one): the
agent-facing routes under `/api/clusters/{cluster_id}/...` still ignore the
path cluster (VEZHA-121 was a separate ticket). The platform-admin routes
(`/api/platform-admin/servers/{server_id}/...`) and `/api/prometheus/server/{server_id}` have no
cluster in the path and are not part of the family. `GET /api/clusters/{cluster_id}/servers` and
`.../servers/generate-otp` use the path cluster as the subject already.

QA of VEZHA-145 (vezha145-qa, on the integration tip e97382d): the route census of the router is
38 method and route pairs under `/api/clusters/{cluster_id}/servers/{server_id}/...` (the 35 of the
matrix plus the three WebSocket tunnels terminal, vnc and docker exec, which have their own tests),
each covered by `path_cluster_owns_server` through the 12 REST handlers that carry it (get, update,
delete, pause, upgrade, reconnect-otp, licence assignments get and post, licence log, metrics-range,
historical-metrics and its stream) and the 26 handlers behind `require_server_in_path_cluster`; no
route takes both ids and was missed (`generate-otp` and the list have no server id). Differential on
a build of the tip and a build of the branch (the same 492 exchanges through the real router: the
right path for ten callers over 35 routes, an unknown server, a malformed server id, then a wrong
cluster path and another cluster's server): every answer on the right path, for an unknown server and
for a malformed server id is byte-identical (status, headers, body, ids and times masked); the only 70
answers that differ are the wrong-path ones (35 routes by two ways in), each 404 with the code of the
route's unknown-server answer (0x00030024, 0x00FF0003, 0x00030005, 0x0003000F). The snapshot cases
(clusters, alerts, streaming; each alone, normal mode, on the merged tree) and the two integrity role
tests edited blind pass. QA tests: `the_path_cluster_is_compared_as_a_uuid_and_other_spellings_are_refused`
(an upper-case spelling of the owning cluster is the owner; an encoded leading or trailing space and
the server's own id in place of the cluster answer like an unknown server; a member of B only through
B's path gets the same bytes for web-01 as for an id nobody has: no existence oracle) and, in the plain
tier, `in_memory_server_routes_refuse_the_path_of_another_cluster_like_an_unknown_server` (the
in-memory twins of get and reconnect-otp, a platform admin included). The stale case name of the
terminal pin was renamed with its snapshot (see above). Planted failures (separate build, never the
real binary): `path_cluster_owns_server` always true fails every new test (all three tunnels, container
control, the matrix, the read routes, the OTP role test, the spelling test; the unit test and the
in-memory test too); the check removed from `integrity_diff_fetch` alone fails the matrix on that
route, removed from `list_containers` alone it fails the matrix and the read-route test.

Owner notes of the QA: (1) a platform admin asking through a wrong cluster path is refused like any
caller (the ticket: act on the owning cluster); an admin screen that links a server through a cluster
that is not its own would now show "not found". (2) The frontend always builds these URLs from the
server's own `clusterId` (server detail, live view, terminal) or from the cluster whose list it is
showing, and its access probe (`GET /api/clusters/{c}/servers/{s}`) reads a 404 with a JSON body as
"access revoked": no frontend code or test depends on the terminal's old 400, but a future link that
passes another cluster id would be reported as revoked access. (3) Cost: the 26 handlers behind
`require_server_in_path_cluster` now run one primary-key lookup (with its pool checkout) before the
role gate, which repeats it through `get_server_cluster_id`; once per request or per tunnel or stream
open, never per frame or per tick (the session watchdog passes no path). Passing the cluster the
helper returned to the gate would save it and was left alone (the gate signatures are called
directly by `role_refusal_log_tests`). (4) Servers never change cluster in production code (only
tests move one with SQL), so the lookup and the later role lookup cannot disagree. (5) The path
cluster is parsed and then compared, so the other spellings `Uuid::parse_str` accepts (upper case,
no hyphens, braces, `urn:uuid:`) name the owner too.

### Alert, incident, favourite and rule-group routes and the cluster of the path (VEZHA-121)

Found by the snapshots of VEZHA-47; STEP 0 of this ticket proved it on the tip (`0e3b9b3`) with real-route
database cases (member of A only, then member of both, object in B, through the path of A): every id-addressed
route below looked the object up by its own id and ignored `{cluster_id}`. Evidence (the three new database
tests failed on the tip with 121, 113 and 10 wrong rows; the matrix is 10 routes x 6 callers):
a member of both clusters read the incident, its events and its metrics, read, renamed and deleted the group,
changed and deleted the rule and deleted the favourite of B through the path of A (200 / 204, and the
objects changed); a platform admin did the same; a member of A only was answered 403 for B's incident,
rule, group or favourite (and an unknown id 404), which tells whether the object exists (an oracle); the
creator of a rule, group or favourite who has no access to the cluster could still change and delete
it (the second defect of the ticket, proven with the Viewer of A as the creator of B's objects). Only
`POST .../incidents/{id}/acknowledge` was already bound (the id is looked up with `AND cluster_id = $2`):
it gets regression cases only (no wrong row on the tip), and `members/{user_id}` and
`invitations/{invitation_id}` already carry the cluster in their SQL.

**What changed.** ONE helper, `require_object_in_path_cluster(path_cluster, object_cluster, unknown)`, the
comparison of VEZHA-145 generalised (`path_cluster_owns`; `path_cluster_owns_server` is now a one-line call
of it, so there is one comparison): an object whose cluster is not the path's answers with `unknown()`, the
route's OWN not-found answer, so the status, code and text are those of an unknown id, for every caller
and before membership is looked at. It runs right after the object is loaded on `PUT` and `DELETE`
alert-rules (database and in-memory store), `GET` incident, events and metrics (database; `GET` incident and
events also in memory), `GET`, `PUT` and `DELETE` alert-rule-groups and `DELETE` process-favorites. A path id
that is no UUID is refused the same way (it used to be ignored). For the write routes that gate on the
creator (rule, group, favourite) the gate now also needs the caller to have access to the object's
cluster (`require_cluster_access_db` for the rules, `has_cluster_access_db` where the cluster owner is
already loaded: groups, favourites), with the route's own existing 403 (`0x00050006`, `0x0005000A`,
`0x00050008`, `0x0005000C`, `0x0005001B`, `0x0005001E`, `0x000F0009`); the platform admin and the cluster owner
pass as before. No error code is new, none changed meaning. No migration, no swagger change (no documented
response changed: `swagger_spec` unchanged and passing).

**Decisions (owner notes).** (1) The platform admin has no override through a wrong path: a path that is
not the object's cluster answers 404 for an admin too ("every role"); an admin acts on the object through its
own cluster's path, as everywhere else. (2) The creator who left the cluster: `PUT` of a group by such a
creator used to be allowed and answered `rules: []` (VEZHA-118 QA, which left "should that PUT be allowed
at all" to the owner); it is now refused 403 `0x0005001B` before anything is written, like the other four
routes, and the VEZHA-118 `rules: []` guard (`may_read_rules`) is gone because nobody reaches the write
without access. Reverting the choice is the removal of the five access checks (three `has_cluster_access_db`
lines and `require_cluster_access_db`), nothing else. (3) A caller with no access to the PATH cluster who asks
for an object that IS in it is still told the route's own 403 (as before); the 404 is only for an object of
another cluster, which is the only thing that cannot be an oracle by construction. (4) The body
`clusterId` of the create routes is still ignored (`create_alert_rule_ignores_the_cluster_id_of_the_body`,
unchanged): the create routes take the cluster from the path and were not part of this ticket.
(5) `GET .../incidents/{id}/metrics` has no in-memory path (500 `0x00040011` without a database), as before.

**Pins (snapshots of the alerts suite; every diff line reviewed; exactly these nine files changed, all
renamed because the old names said "accepted" / "denied"; nothing else moved).**

| Row (old name -> new name) | Before | After | Why |
|---|---|---|---|
| `update_alert_rule_through_another_clusters_path_is_accepted` -> `..._is_refused_like_an_unknown_rule` | 200, rule changed | 404 `0x00050005` "alert rule not found" | the rule is not B's |
| `delete_alert_rule_through_another_clusters_path_is_accepted` -> `..._is_refused_like_an_unknown_rule` | 204, alert rules 5 -> 4 | 404 `0x00050009`, 5 -> 5 | same |
| `delete_favorite_through_another_clusters_path_is_accepted` -> `..._is_refused_like_an_unknown_favorite` | 204, favourites 4 -> 3 | 404 `0x000F0008`, 4 -> 4 | same |
| `get_group_through_another_clusters_path_is_accepted` -> `..._is_refused_like_an_unknown_group` | 200 with the group and its rules | 404 `0x00050014` "group not found" | same |
| `get_incident_through_another_clusters_path_is_accepted` -> `..._is_refused_like_an_unknown_incident` | 200 with the incident | 404 `0x00040005` "incident not found" | same |
| `get_group_of_another_cluster_is_denied` -> `get_group_of_another_cluster_is_refused_like_an_unknown_group` | 403 `0x00050015` "cluster access denied" | 404 `0x00050014` | the oracle: B's group told apart from an unknown id |
| `get_incident_of_another_cluster_is_denied` -> `..._is_refused_like_an_unknown_incident` | 403 `0x00040007` | 404 `0x00040005` | same |
| `get_incident_events_of_another_cluster_is_denied` -> `..._is_refused_like_an_unknown_incident` | 403 `0x0004000D` | 404 `0x0004000B` | same |
| `get_incident_metrics_of_another_cluster_is_denied` -> `..._is_refused_like_an_unknown_incident` | 403 `0x00040014` | 404 `0x00040012` | same |

The two "not covered / pinned" entries of the suite that described this (the path ignored; the user who left the
cluster) now say FIXED. Other tests that exercised the old behaviour: `a_put_by_the_creator_of_a_group_who_left_the_cluster_answers_no_rules`
(VEZHA-118) became `a_put_by_the_creator_of_a_group_who_left_the_cluster_is_denied_and_writes_nothing` (403
`0x0005001B`, no write, the owner still reads the group with both rules), and three tests of VEZHA-108 in
`alert_rule_reference_tests` used the path of another cluster to prove that references are checked against
the STORED rule's cluster (`database_an_update_is_checked_against_the_cluster_of_the_stored_rule`,
`database_an_update_checks_the_target_against_the_stored_rules_cluster`,
`database_a_platform_admin_updating_someone_elses_rule_is_checked_like_anyone`): they now run the reference
checks on the rule's own path and assert the other path is the 404 `0x00050005`.

**Tests** (`src/http_characterization_alerts_tests/vezha121.rs`, a child module of the alerts suite):
database tier (`#[ignore]`d), +3: `an_object_of_another_cluster_answers_like_an_unknown_id_on_every_route_for_every_role`
(10 routes x 6 callers: owner, cluster Admin, Manager, Viewer, outsider, platform admin; the answer for B's
object is byte for byte the answer for an unknown id, nothing is written, 404 for everybody who has a seat
in A), `a_member_of_both_clusters_is_refused_the_object_of_b_through_the_path_of_a` (the same matrix with the
callers also members of B and the creators of B's objects, then the same callers through B's own path:
unchanged, 200 / 204) and `the_creator_of_an_object_who_has_no_access_to_its_cluster_is_refused_by_the_route`
(five routes, the route's own 403, nothing written, the platform admin still succeeds). Plain tier, +2 (+1 more from QA, below):
`the_path_cluster_is_compared_as_a_uuid_and_anything_else_is_not_the_cluster` (upper case equals, nil id,
garbage, empty and padded spellings do not; `path_cluster_owns_server` is the same comparison) and
`in_memory_a_rule_of_another_cluster_is_not_found_through_this_path` (the in-memory store: PUT and DELETE
through B's path equal the unknown id, `0x00050007` / `0x0005000B`, nothing changed; the in-memory
`GET` incident and events carry the same one-line check; the in-memory store has no way to create an
incident through the API, so the QA test `in_memory_an_incident_of_another_cluster_is_not_found_through_this_path`
puts one into the store directly and proves both: through B's path the incident and its events answer
the unknown id's status, code, text and headers, through A's path 200). QA (VEZHA-121) also made the matrix
compare the response HEADERS of B's object and of the unknown id (the dev's matrix compared status and
body only), through the helper `stable_headers` (the clock and a request id left out). Counts in this file
and in the baselines are NOT updated here (owner task at the gate). Checks on the final tree: the alerts
snapshot case alone in normal mode, the related database tests (alerts file, incident visibility, rule
references, rule validation, role refusals, clusters suite, route inventory, swagger), the plain tier
of the same filters, `cargo fmt --check`, the clippy gate (156 findings in 24 groups, as on the tip, below
the baseline 171 / 26). Planted failures (copy of the tree, never the real binary): the comparison always
true fails 6 of the 8 tests that name this ticket or were edited for it (the matrix, the dual-member
matrix, the in-memory test, the unit test and the two edited reference tests); the five access checks
removed fail the creator test and the VEZHA-118 follow-up.

### Cross-cluster matrix: what is covered where, and the stale acceptance text (VEZHA-77)

VEZHA-77 was opened from the VEZHA-45 review as a cross-cluster matrix (cluster A's owner, Admin, Viewer and
the platform admin against a server of cluster B through A's path and the reverse, with the expectation
"403 for the cluster actors, 2xx for the platform admin") plus a `path_variants` option of the runner. That
acceptance text is STALE and was not implemented: VEZHA-145 and VEZHA-121 made every route that names an
object of another cluster through the path of the wrong cluster answer exactly like an unknown object of
that route (404, the route's own unknown-object code and text), before membership and role, for EVERY caller
including the platform admin (the 403 of the old text now exists only on the object's OWN path for a caller
who is no member: `0x00030007 server access denied`). A cluster actor is therefore not met with 403, and the
platform admin does not get a 2xx, through a foreign path. `path_variants` is not needed (each family has its
own helper tests). VEZHA-77 delivered the test-only remainder in
`src/http_characterization_clusters_tests/vezha77.rs` (7 database tests, 0 snapshots, no production, snapshot
or swagger change; the seventh was added by QA):

| Part of the original matrix | Covered by |
| --- | --- |
| the eight server routes of the text (GET / PUT / DELETE server, pause, reconnect-otp, license-assignments GET and POST, license-log, metrics-range, historical-metrics), owner / Admin / Viewer / platform admin, B's path with A's server AND A's path with B's server | `the_ticket_text_is_stale_every_server_route_through_the_wrong_path_is_an_unknown_server_for_everyone` (answer equal to the unknown server's, nothing written, minted or audited; the owner of B through his own path with A's server; the same caller on A's own path is 403 `0x00030007`), and VEZHA-145's `every_server_route_through_the_path_of_another_cluster_is_refused_like_an_unknown_server` (streaming suite, also terminal / VNC / exec / live and historical streams / services / docker) |
| alert rules, rule groups, incidents, favourites | VEZHA-121 (`http_characterization_alerts_tests/vezha121.rs`, `*_through_another_clusters_path_is_refused_like_an_unknown_*`) |
| invitation routes with another cluster's id (list, role change, cancel) | `an_invitation_of_one_cluster_is_not_reachable_through_the_path_of_another` (owner, Admin, Manager, Viewer, outsider and platform admin, through B and through C whose members mirror A's; the single case `update_invitation_of_another_cluster_is_not_found` of suite 2 is extended, not duplicated) |
| member routes with another cluster's id (list, add, role change, remove) | `a_member_of_one_cluster_is_not_reachable_through_the_path_of_another` (the target is a member of A ALONE), and `a_member_of_two_clusters_is_changed_in_the_path_cluster_only_and_a_grant_is_an_owner_of_that_cluster_alone` (the target is a member of A AND C: a role change or removal through C's path moves C's row only, so a path-cluster filter missing from the SQL of the write itself, not only from the lookup, shows; the add of an EXISTING user, the member branch of `add_member`, lands in the path's cluster only; the holder of a `cluster_access_grants` row on B is an owner-equivalent of B and has no standing in A or C) |
| effective level for an expired licence, a licence on servers of two clusters, a licence of another customer | `an_expired_licence_gives_no_level_to_any_viewer_and_the_other_licence_of_the_server_counts`, `one_licence_on_servers_of_two_clusters_is_the_level_of_both_and_each_assignment_stands_alone`, `a_licence_of_another_customer_attached_by_sql_is_honoured_by_every_reader_today` (the VEZHA-71 tests pin the write answers for one licence state at a time; `admin_server_licence_tests.rs` the platform-admin list; the resolver itself `licence_resolver_tests.rs`) |

What the member and invitation tests pin. These routes take the cluster from the PATH only (there is no second
object that could name another cluster), so "another cluster's id in the path" means the cluster that is acted
on; the answer depends on the caller's standing in THAT cluster, never in the cluster the object belongs to.
For an object of cluster A (a member of A alone, A's invitation) reached through the path of B or C: a caller
with no standing there gets `404 cluster not found` (`0x00020028` / `0x0002001C` / `0x00020041` / `0x00020046`
for the PUT and DELETE of members and invitations, `0x0002003D` the invitation list, `0x00020012` the add) and
`403 cluster access denied` `0x0002003A` for the member LIST (the one route that answers 403, not 404, to a
non-member); a Manager or Viewer of C gets the role refusal (`0x00020029` / `0x0002001D` / `0x00020042` /
`0x00020047` / `0x0002003E` / `0x00020013`); the owner and the Admin of C and the platform admin (through B
too, as an Owner-equivalent) get `404 member not found` / `invitation not found` (`0x0002002C`, `0x0002001F`,
`0x00020044`, `0x00020048`) or, for the two lists, the PATH cluster's own rows only, and for the add an
invitation row that belongs to the path's cluster alone. Every cell proves that no member or invitation row of
A moved, that a refusal wrote nothing anywhere, and the same calls through A's own path work (positive
controls). The platform admin is NOT answered like an unknown object here: the member and invitation routes
are not an "object of another cluster" family, the platform admin is an Owner-equivalent of every cluster and
sees the cluster-level 404 of "no such member / invitation in this cluster".

Owner notes (pinned, NOT changed; VEZHA-195 owns the production-data question): (1) a licence of ANOTHER
customer attached by direct SQL (`license-foreign`, Level720 of `other-owner`, on a server of the owner of A) is
honoured by every reader: GET server and the server list tell `720`, the platform-admin server list tells it
as the active licence, and the agent handshake judges the same rows (one loader, `load_licence_of_server`).
The ownership rule of VEZHA-73 lives in the assign ROUTE only (the owner is refused with `0x00080039`); no
reader compares `licenses.customer_id` with the cluster's owner, so a row written around the route (a
migration, a script, SQL) licenses the server at that level. A licence of the owner of A assigned to a server
of cluster B (another customer's cluster) is honoured the same way. (1a) The state is not only reachable by
SQL: a PLATFORM ADMIN may attach a licence of another customer through the assign route itself (the rule is
skipped for `auth.is_admin`, pinned by `a_platform_admin_may_attach_a_licence_of_another_customer`, with the
product question already written there). A cluster owner or Admin cannot create it through the API. QA read
every writer of `server_license_assignments` / `licenses` / `servers.cluster_id` / `clusters.owner_id`: the
assign route (above); `issue-license` (the licence is created for the cluster's owner, so consistent by
construction); the agent join (the trial licence is created for the cluster's owner and assigned in the same
statement); the licence cancel / delete / pause routes (only end or pause licences). There is NO server move,
cluster transfer or owner change route (nothing writes `servers.cluster_id` or `clusters.owner_id` after
creation), and deleting a customer is a soft delete of `app_users` that leaves licences and assignments as they
are; none can produce the state. So the exposure is a platform admin's attach or a row written outside the API,
not an authorisation hole for cluster actors; the handshake and the readers honour it because the check is
write-side only. A reader-side comparison (`customer_id = cluster owner`) would hide, not fix, such a row, and
would turn a licence given deliberately by a platform admin into "no licence", so it belongs to the VEZHA-195
decision. (2) the platform-admin server list tells the level as the row stores it (`Level720`, field
`activeLicenseLevel`), while GET server and the list of a cluster tell the bare form (`720`, field
`effectiveLicenseLevel`, BUG-002): two different fields with two spellings. The frontend never mixes them:
`admin-servers.component.html` shows `activeLicenseLevel` raw in a tag (so the admin sees `Level720`), and the
server list / detail / integrity / web-stats components compare `effectiveLicenseLevel` with `'720'` and
`'Total'`; a cosmetic inconsistency, not a parsing hazard. The tests pin both; a product decision on (1) or (2)
flips them on purpose.

Planted failures (QA, a copy of the source in a separate target directory, each route or resolver changed alone
and the seven tests run; the mutation is only a SQL condition replaced by a constant truth, or the resolver
predicate): the cluster filter removed from `UPDATE cluster_invitations` fails the invitation test; the same
from the cancel (`DELETE FROM cluster_invitations`) and from the invitation list fails it too; the filter removed
from the target lookup of the member removal fails the member test and the two-cluster test; the filter removed
from the `DELETE FROM cluster_members` of the removal alone (lookup intact) fails ONLY the two-cluster test (the
A-alone test cannot see it: the lookup refuses first); the filter removed from the `UPDATE cluster_members` of the
role change fails both member tests; the standing check of `add_member` replaced by an Owner default and the
access check of the member list removed fail the member test; the resolver ignoring the licence end date fails
the expired-licence and the two-clusters tests; the path-cluster comparison of the server routes always true fails
the stale-text test (dev).

### Suite 6: gRPC ingress, enrollment and agent control (VEZHA-49)

`src/grpc_ingress_tests.rs`, snapshots under `snapshots/grpc/` (20 files, 160
matrix rows), 56 tests: 6 run in every `cargo test` (the method inventory guard,
the snapshot-files guard, the pinned / uncovered documentation guard, the
environment guard, the GeoIP builder, the VEZHA-153 reference guard), 50 need the
database. Not a route suite: it drives the REAL gRPC servers
(`run_enrollment_server`, `run_ingress_server`) over loopback, no production
change. Dedicated tests write their snapshots through `record()`, which goes
through the runner's `Normalizer` and `snapshot::verify_snapshot`
(`VEZHA_UPDATE_SNAPSHOTS=1` updates, as in the HTTP suites) and refuses text that
contains a certificate, a key, the test identity secret or a port.

- **Its own database world** (`World::create`): 9 users (owner, owners with the
  Reject / Ignore IP policy, blocked, deleted, platform-paused, two with geo
  blocks), 9 clusters, 28 servers (every licence state, paused, ingest Ignore,
  pinned IP, one with an identity secret), geo block rows. The only dates in
  snapshots are offsets from the database's today (`+30d`), loopback is `<peer>`.
- **Enrollment** (`enrollment_*`): the join matrix (22 rows), the reconnect matrix
  (15), the mint matrix (11), what an attacker learns from the error messages
  (`enrollment_error_oracle`: wrong code, unknown cluster / server, expired code
  all answer alike), the persisted rows (server, trial licence, consumed legacy
  OTP row, the unified `otps` row consumed with it, the join and mint audit rows: VEZHA-167), the attempt limit of the
  join and reconnect codes (VEZHA-165, see below), the free trial once per customer (VEZHA-164, see below), two joins with one OTP
  (forced deterministically with two replicas held at their first write by a
  table lock, and the unforced race checked for consistency only), bootstrap
  tokens per process, malformed messages. The web API routes (`generate-otp`,
  `reconnect-otp`) produce the codes in the end-to-end tests.
- **The certificate** (`the_minted_certificate_verifies_against_the_internal_ca_...`):
  the CA row is created by the first mint; the certificate is checked by
  `rustls-webpki` (chain to the CA as the only trust anchor, client-auth usage
  required, refused as a server certificate, refused before `not_before` and after
  `not_after`, refused against a CA of the same name with another key) and by a
  small DER reader in the test (version 3, subject CN = the server id, SPIFFE URI
  SAN, issuer = CA subject, no basic constraints, key usage digitalSignature +
  keyEncipherment, extended key usage clientAuth only, ecdsa-with-SHA256, 30 days,
  16-byte serial equal to the response, the response window equal to the
  certificate's; the CA: self-signed, CA = true, keyCertSign + cRLSign, 10 years);
  the returned private key matches the certificate's public key; a second mint
  reuses the CA and rotates key, serial and identity secret. The snapshot
  (`enrollment_certificate`) records the structure only: no PEM, key, serial or
  time. Notes: `webpki` does NOT check keyUsage (only the extended key usage), so
  the keyUsage bits rest on the DER reader alone; the CA is created by the first
  mint a moment before the leaf, so the row one hour BEFORE the leaf's window is also
  before the CA's window (it shows only that the chain is refused outside validity),
  while the row one hour AFTER it is inside the CA's 10 years and isolates the leaf;
  the CA has no path length constraint and the leaf's SAN is exactly one URI (no
  DNS, IP or e-mail name). Two dev-dependencies, `rustls-webpki` (feature `ring`)
  and `rustls-pki-types`, are already in the NORMAL dependency graph, but only
  transitively (async-nats, reqwest, lettre; the same versions and features), so no
  crate is added to the tree; the direct edge of this package is dev-only and only
  its dependency list in `Cargo.lock` grows.
- **The handshake matrices** (`handshake_*`, one row per Hello variant, 99 rows):
  which server (empty, malformed, unknown, nil, upper case, simple, URN, braced),
  what the hello records, IP (peer, `x-forwarded-for`, the agent's public IP,
  pinned IP, the owner's mismatch policy, `ip_stick_mode`), owner and server state,
  every licence state (18 rows), the identity proof (18 rows including the +-120 s
  window at +-115 / 125 s), the first message (11 rows: no payload, a telemetry
  sample, not protobuf, over 4 MiB, a second hello), geo blocks (21 rows over a
  MaxMind database BUILT BY THE TEST from the format specification: continent,
  country, subdivision, city levels, the global `Ingress` / `Total` / `Business`
  block types, no database, an unreadable block table), the ~30 s policy refresh on
  the paused clock (pinned only between 26 s and 35 s; its geo recheck is NOT
  exercised: that ingress has no GeoIP reader, TL review of VEZHA-49). The mTLS question is answered by `transport_security`: the
  ingress is plain h2c, no client certificate is requested or checked, and no
  forwarded-certificate header is read.
- **Telemetry** (`telemetry_acceptance`): the ingress gets a NATS client, the real
  alert evaluator runs on the same NATS stub (`alert_pipeline::Pipeline`) and
  writes `metric_samples` into a plain-Postgres metrics database, so a sample is
  followed hub -> NATS -> database; out of order and replayed sequence numbers
  (dropped, VEZHA-172), a NaN (dropped alone), an agent-sent `license.days_until_expiry`
  (dropped), 300 samples back to back (the burst is let through, the rest dropped),
  a server told to Ignore. `frames_matrix`: every
  other frame an agent can send, and the two fatal malformed ones.
- **Telemetry validation at the ingress** (VEZHA-172; `src/telemetry_ingest.rs`, `telemetry_ingest/tests.rs`,
  `grpc_ingress_tests/telemetry_ingest_tests.rs`). Before the hub holds a sample, `screen_telemetry` (called by
  the stream's read loop, `run_agent_loop`) applies four rules, in this order, with the state of THAT stream
  (`StreamIngest`: a reconnect is a new stream and starts fresh):
  - **Rate** (`TokenBucket`): `RATE_PER_SECOND` = 5 sustained, `BURST` = 30, constants in `telemetry_ingest.rs`
    only; the real agent sends one sample a second. The clock is an argument (`try_take(now)`), so the unit tests
    build their own timeline and the stream tests jump the paused tokio clock (`jump_clock`).
  - **Sequence** (`SequenceGuard`): within a stream the number must increase; a repeat is a duplicate, a lower
    number a replay, a gap is accepted, the first frame of a stream is accepted whatever its number (the agent
    starts again at 1 after a reconnect; a number rejected does not move the expectation).
  - **Values** (`filter_metrics`): NaN, +Inf and -Inf are dropped per METRIC, the rest of the sample goes on.
  - **Reserved names** (`is_reserved_metric_key`): `license` / `licence` and everything under `license.` /
    `licence.`, trimmed and ASCII case-insensitive, are dropped; `licensed.users`, `license_total` and
    `my.license.x` are not in the namespace and pass. The backend's own `license.days_until_expiry` is added
    AFTER the filter (the hub's cached value in `handle_agent_message`, the evaluator's in `inject_license_metric`).
  A frame that fails is dropped whole and the stream is never closed. Counts are in `TelemetryIngestCounters`
  (process-lifetime, per hub; tests read them with `AgentHub::telemetry_ingest_stats`), the log line is counts
  only (no metric name, no value), one per 10 s per stream. The body-supplied server id of a sample stays ignored
  (`the_body_supplied_server_id_stays_ignored_next_to_the_new_checks`).
  - **Shape and size** (QA follow-up of VEZHA-172): the metrics of a sample are cut to `MAX_METRICS_PER_SAMPLE`
    (10 000, first kept) and to `NATS_METRICS_BUDGET_BYTES` (900 000 bytes of metric JSON, so that the NATS message
    stays under the 1 MiB `max_payload`; the agent puts system metrics first and web metrics last, so the web tail is
    what is cut: `over_the_budget_the_web_metrics_are_cut_and_the_system_metrics_survive`), a metric key is at most `MAX_METRIC_KEY_BYTES` and has no control character (a NUL makes
    the single `INSERT` of the sample fail in Postgres), a label set has at most `MAX_LABELS` labels within
    `MAX_LABEL_KEY_BYTES` / `MAX_LABEL_VALUE_BYTES`; `filter_lists` cuts every other list (process groups, process
    entries, services, containers, web statistics, stream web) to `MAX_LIST_ENTRIES`, drops an entry that has a
    non-finite number (a NaN would be `null` in the live JSON), drops a process group with a bad id or labels and
    filters the metrics of a group. The constants say what a real agent sends and are generous (a 512-core host
    with 500 virtual hosts is not touched: `the_largest_realistic_host_is_not_touched`).
  - **One licence row**: the evaluator removes any `license.*` metric of a NATS message before it adds its own, so
    one stored sample has one `license.days_until_expiry` row (the hub's cached copy used to make a second).
  What is left open is the last `PINNED_QUESTIONABLE` entry of VEZHA-172 (the unauthenticated NATS subject, VEZHA-210;
  the evaluator's per-metric window restarting after a dropped frame, kept on purpose; the NATS `max_payload`
  of 1 MiB, a deployment setting that `stack/stack.yml` does not carry, which the 900 000 byte budget relies on, owner note).
- **What the agent stream does with each frame** (VEZHA-173; `src/grpc_modes/agent_frames.rs`,
  `src/grpc_modes/agent_frames_tests.rs` (plain tier), `src/grpc_ingress_tests/agent_frames_tests.rs` (database tier),
  `frames_matrix`). Read from `proto/vezha/v1/agent_control.proto`, `agent/src/grpc/stream.rs`, `agent/src/events`,
  `agent/src/terminal`, `agent/src/vnc` and the stream handler (`run_agent_loop`, `handle_agent_message`). The
  application has NO heartbeat of its own besides the one below (the transport's keep-alive is an HTTP/2 PING).

  | Frame (`AgentToServer` payload) | What the agent sends, and when | What the backend does with it |
  |---|---|---|
  | `Hello` (1) | once, first | admission, policy, `servers` row (version, arch, IP, GUI, `last_seen_at`); a SECOND hello on the stream is counted (`repeated_hellos`), logged at warn (one line a second for the process) and dropped |
  | `TelemetrySample` (2) | every 1 s while the server is admitted as ACTIVE; none in IGNORE | ingress screening (VEZHA-172), then hub, Redis, NATS; an ACCEPTED sample also refreshes `servers.last_seen_at` (bounded, below) |
  | `HeartbeatEvent` (3) | every 10 s in IGNORE mode only (nothing in ACTIVE: the telemetry is the sign of life) | refreshes `servers.last_seen_at` (bounded, below); counted (`heartbeats`); stores nothing |
  | `UserSessionEvent` (4) | when the 5 s poll sees a login or logout (Linux only; macOS and Windows polls are stubs) | counted (`user_session_events`), one debug line a second for the process, no field of the frame logged; NOT stored: no table, route or view of the product holds login events (the specification asks for them, and for `removable_storage_change` incidents; adding the store is a separate ticket: it needs a migration) |
  | `RemovableStorageEvent` (5) | when the 5 s poll sees a mount or unmount (Linux only) | counted (`removable_storage_events`), as above; NOT stored |
  | `CommandResult` (6) | one per command it was sent | delivered to the waiting command, only if it came from the server the command was sent to; a result nobody waits for (timed out, never sent) is counted (`unmatched_command_results`); one from another server is dropped, counted (`wrong_server_command_results`) and logged at warn at most once a second (QA of VEZHA-173: it was a line per frame) |
  | `TerminalData` (8) | output of a terminal session | NATS relay (only for a session recorded for this agent, VEZHA-174) and the tunnel of the session on this node; a frame naming no session is counted (`unrouted_tunnel_frames`); one naming ANOTHER server's session is dropped, counted (`wrong_server_tunnel_frames`) and logged at most once a second |
  | `VncData` (7) | JPEG frames of a VNC session | as `TerminalData` |
  | no payload | never | counted (`empty_frames`), logged at warn, dropped |
  | an unreadable message (not protobuf, cut off by the agent's own end of the call, over the 4 MiB limit) | never (a broken peer) | the stream ENDS with the fixed status `Internal "[0x000C0018] agent message could not be read"`, counted (`unreadable_frames`); the log has the gRPC code only (no decoder text, no peer bytes) |
  | a connection that fails under the stream (a reset, a broken pipe, an unanswered keep-alive) | whenever an agent goes away | NOT an unreadable message (QA of VEZHA-173): told apart by the transport error that tonic's status carries as its source (the decoder's statuses carry none), counted apart (`connection_failures`), logged at warn as the gRPC code only; the stream ends with NO status, as it always did (the agent is gone) |

  The handler's `match` over the payload has no catch-all arm (a test pins it): a frame kind added to the proto
  must be decided, and the ones nothing uses are counted, never dropped without a counter. The counters live in the
  hub (`AgentFrameCounters`; process lifetime, read by tests as `agent_frame_stats()`).

  Message size limits of the agent services (VEZHA-148; named constants in `grpc_modes.rs`, with their reasoning):

  | Service and direction | Limit | Why |
  |---|---|---|
  | AgentControl, agent to backend (decode) `AGENT_STREAM_MAX_DECODING_MESSAGE_SIZE` | 4 MiB (the value tonic applied silently before) | the largest message a capped agent sends is under 3 MiB (forensic and integrity chunks: 2 MiB read, base64, 2.67 MiB; docker logs: the agent cuts its answer to 3 MiB; terminal 4 KiB; VNC frame 50 to 150 KB; telemetry bounded by TOPN). The limit binds before authentication (the hello is read under it), so it is not raised: each unauthenticated stream can make the hub buffer this much |
  | AgentControl, backend to agent (encode) `AGENT_STREAM_MAX_ENCODING_MESSAGE_SIZE` | 4 MiB | every deployed agent decodes 4 MiB at most (tonic's default); the backend sends nothing near it on purpose. The one free-size message, a terminal or VNC frame from a browser (axum accepts 64 MiB), is refused by the hub before it is queued (`TUNNEL_FRAME_MAX_BYTES`, 4 MiB less 4 KiB of envelope; the sender gets an error and its tunnel session ends as for any failed send) so a frame the agent cannot read no longer ends the agent's stream; tonic's encode limit is the backstop |
  | Enrollment, request (decode) `ENROLLMENT_MAX_DECODING_MESSAGE_SIZE` and response (encode) `ENROLLMENT_MAX_ENCODING_MESSAGE_SIZE` | 1 MiB each (was 4 MiB decode, no encode limit) | unauthenticated unary calls: a request is a code, a UUID and four short texts (cut to 253 bytes and fewer); the largest response is the certificate answer (a few KB). An over-limit request is `OutOfRange` with the fixed text `[0x000C0017]` |

  A message over the decode limit cannot be survived (tonic 0.12): the length is checked when the 5-byte frame
  header is read, before any of the body is buffered, the read fails with `OutOfRange`, and `Streaming` yields that
  error once and then ends (the framing of the call is lost). So the defined outcome is the end of THAT stream with
  the fixed status above, counted as `unreadable_frames`, one warn line with the gRPC code only, and the cleanup of
  any stream end (registration and sample removed, ingress slot returned, tunnel sessions swept; other agents are
  untouched); the agent reconnects after its fixed 5 s. An in-flight command of that stream is not failed at once
  (VEZHA-248 is not in this build): it ends at its own 30 s bound, as for any other end of a stream. Old and new
  agents: the wire format is unchanged. The agent change of VEZHA-148 cuts a docker log answer (`DOCKER_LOGS_MAX_OUTPUT_BYTES`,
  3 MiB, the most recent bytes, a one-line notice first) because `tail` caps the number of lines, not their length;
  a NEW agent therefore stays under the 4 MiB of every backend, old or new; an OLD agent against the new backend
  behaves as before (a log answer over 4 MiB ends its stream with the fixed status and it reconnects). Tests:
  `grpc_modes/message_limits_tests.rs` (plain: the values, the build of the services, the hub's frame check) and
  `grpc_ingress_tests/message_limits_tests.rs` (database tier: a message of exactly the limit passes, one byte more is
  the defined refusal with the cleanup and a reconnect, the encode limit, the Enrollment limit); the agent's are in
  `agent/src/process/docker_logs_cap_tests.rs`.

  VEZHA-148 QA (text only; the code reading behind it): (1) Census: the backend builds exactly two gRPC servers
  (`tonic::transport::Server::builder()` twice in `grpc_modes.rs`): `AgentControl` (4 MiB both ways) and `Enrollment`
  (1 MiB both ways); `proto/vezha/v1/live_view.proto` defines a `LiveView` service that no mode of the backend serves
  (the `live-view` mode name is a process profile only), so no service is left on tonic's defaults. The mock-agent
  crate and the fake agent are clients. (2) The frame check (`check_tunnel_frame_size`) sits in `send_terminal_data`
  and `send_vnc_data`, the two functions every terminal, VNC and docker-exec frame goes through: the local WebSocket
  relay, the resize frames, and the NATS path (`handle_nats_tunnel` -> `dispatch_tunnel_action`, run by the node that
  holds the agent's stream, so a browser on another node cannot get a frame past it; pinned by
  `a_nats_relayed_frame_over_the_cap_is_dropped_before_queueing`). The envelope allowance
  (4 KiB) is about 80 times the real envelope (a UUID session id, three tags and lengths: under 60 bytes), and a
  test measures it with `encoded_len`. TL DECISION (a): a frame refused on the NATS path, or a
  resize frame refused on the WebSocket path, is dropped and the session stays open (those two callers ignore the
  error; only a data frame ends the session); QA found that the `warn!` of `check_tunnel_frame_size` was one line per
  frame there (with the stack's NATS, `max_payload` 1 MiB, not set by `stack.yml`, a NATS frame cannot reach the cap
  at all, but on the WebSocket path a 4 MiB+ text frame that parses as a resize command qualified for an Admin/Owner
  session); the TL put it behind the process-wide `WarnThrottle` of VEZHA-213 (`TUNNEL_FRAME_REFUSED_WARN`, one line
  per 60 s window with `similar_refusals_held_back`, as `owner_gate` does), the refusal itself is never throttled;
  pinned by `the_refusal_warning_of_the_frame_check_is_rate_limited` and
  `every_frame_over_the_cap_is_refused_whatever_the_warning_throttle_said`. OWNER NOTES (none changed here): (b) the check counts the frame bytes only, not the session id:
  on the NATS path the id is a subject token the browser node chose (up to about 4 000 bytes within NATS's default
  control line), which stays inside the 4 KiB allowance, but a deployment that raised both `max_payload` and
  `max_control_line` could build a message over 4 MiB and end the agent's stream (the encode limit is the backstop);
  (c) `docker_get` in the agent still collects the whole Docker answer before the 3 MiB cut (agent memory is not
  bounded for a huge log; the cut protects the stream, not the agent's memory).

  `servers.last_seen_at` while an agent is connected (the online count of the cluster statistics falls back to it
  when the metrics database cannot answer): one statement at most per 30 s per STREAM (`LAST_SEEN_REFRESH_INTERVAL`,
  the first one 30 s after the stream began, the hello having written it), started by the first accepted telemetry
  sample or heartbeat after the window, on the runtime's clock (tests move it with `jump_clock` or
  `tokio::time::advance`). It never runs inline: the read loop spawns a detached task that runs
  `UPDATE servers SET last_seen_at = NOW() WHERE id = $1` under `LAST_SEEN_UPDATE_BOUND` (1 s). It respects the pool
  (VEZHA-214): nothing is tried while the pool is in its hold-off after a failed reconnect
  (`last_seen_skipped_cooling`), and it never reconnects (a pool without a usable connection is skipped,
  `last_seen_skipped_unavailable`: the stream's policy loop, every 30 s, is what reconnects the pool); a statement
  that fails or is not answered in time is counted (`last_seen_failed`) and logged (one line a second for the
  process) and not retried before the next window. The statements counted by a trigger on `servers` (not by the
  code under test) are the proof of the bound in `many_frames_make_few_statements`.

  QA of VEZHA-173 added a bound for the PROCESS: every refresh is a statement on the one connection the business
  pool holds (shared with the hello, the policy loops and the telemetry persistence), and the windows of agents that
  reconnected together after a restart end together, so at most `LAST_SEEN_MAX_IN_FLIGHT` (8) refresh statements
  are in flight at once for all streams (`last_seen_deferred_busy` counts a refresh put off; its stream asks again
  with the next frame, a heartbeat comes every 10 s). The proof:
  `many_streams_on_one_pool_never_have_more_refreshes_in_flight_than_the_process_allows` (200 streams, one pool, a
  database that never answers: the peak in flight is the allowance and the database sees at most that many
  statements) and `several_streams_make_one_statement_each_per_window` (four streams, the trigger counts exactly
  one statement per stream per window). A stream that ends while its refresh is in flight leaves nothing behind
  (`a_stream_that_ends_during_its_refresh_leaves_nothing_in_flight`: the detached task is given up at its 1 s bound
  and gives its slot back); a refused hello and a blocked owner's stream are never refreshed
  (`a_refused_stream_is_never_refreshed`, `a_stream_whose_owner_is_blocked_gets_no_refresh_once_it_is_cut`). An owner
  blocked while the agent is connected is cut at the next policy refresh (30 s, VEZHA-163); a frame read in those at
  most 30 s may still refresh `last_seen_at` once: harmless, recorded.

  OWNER NOTE (VEZHA-173): `clusters.offline_threshold_seconds` is not validated anywhere (the create route defaults
  it to 120 and the update route takes any integer, a negative one or 0 included), and the cluster statistics'
  fallback counts a server online when `last_seen_at` is newer than that many seconds. The refresh is every
  30 s per stream (plus up to a 10 s heartbeat interval before the frame that starts it, and the 1 s bound), so a
  threshold below about 60 s makes every server flap offline between refreshes; 120 s (the default) is four windows.
  A lower bound at the create and update routes (for example 60) is an owner decision, not made here (it changes
  an API answer). The online count normally comes from `metric_samples`, so an agent told to IGNORE (no telemetry)
  counts as offline there whatever `last_seen_at` says: also not touched.

  TL of VEZHA-173 closed QA's leftover (the policy loop's database queries had no time bound): the stream's cleanup
  waits for the loop (`policy_task.await`), so a database that swallows every statement kept an agent that had left
  registered. The two database steps of a 30 s tick (the connection and the policy statement, then the licence days)
  now run under `within_db_bound_on` (the body of the VEZHA-251 enrolment bound, `within_db_bound`, now shared) with
  the runtime's own limit (`db_call_limit`, 15 s in production): out of time the TICK ends, nothing of it is cached or
  sent, the connection that did not answer is condemned (so the next tick reconnects) and the stream goes on. The
  hub-side steps of the tick (`set_license_days`, `push_collection_config`, the send to the agent) are not database
  steps and are not under it. The proof is in `src/grpc_modes/policy_loop_bound_tests.rs` (plain tier, fake database).
- **Commands, tunnels, relay** (`command_round_trip`, `tunnel_data`, `nats_relay`):
  success, an agent error, 104 params, odd command types, 20 at once, the 30 s
  timeout on the paused clock, a late result, a result from another agent
  (dropped), a duplicate, a 2 MiB output; terminal / VNC bytes unchanged (3 MiB,
  order, scoping by server); the NATS relay (`vezha.cmd.*`, `vezha.tunnel.*`,
  `vezha.config.*`, `vezha.tunnel-out.*`).
- **Who may feed a tunnel session over NATS** (VEZHA-174; `src/grpc_modes/tunnel_out_ownership_tests.rs`,
  plain tier, the NATS stub; `a_tunnel_out_message_naming_another_agent_is_not_relayed_to_the_browser` in
  `http_characterization_streaming_tests.rs`, database tier; the `nats_relay` snapshot of this suite). A tunnel
  whose browser socket is on ANOTHER node than the agent's stream rides `vezha.tunnel-out.<session>.<kind>.<server id>`.
  What is checked, and where:
  - **Publisher** (the node with the agent's stream): the ingress records the session of every
    `vezha.tunnel.<server>.to-agent.<session>.start-terminal|start-vnc|start-docker-exec` it handles for that
    server (`AgentHub::record_nats_session`, forgotten by the stop, swept when the stream ends or is replaced) and
    `relay_tunnel_to_nats` publishes a `TerminalData` / `VncData` only if the session is recorded for the agent that
    sent it (`route_agent_tunnel_frame`). A frame for another agent's session, for a session nobody opened, for one
    that was stopped, or for an id that is no session id (dots, wildcards, spaces) is dropped before NATS, counted
    and logged without its payload. A session of the hub's own browser socket is the hub path's business as before
    (it checks the owner itself) and publishes nothing. A start for a session already recorded for another server
    starts nothing. The consumer of NATS never had an ownership record: it only knew the session id (a UUID the
    browser node chose and subscribed to), so the owner is carried in the subject (the one extra token; the
    `<session>.>` subscription already matches it, so no resubscription and no change of the old subject's meaning).
  - **Consumer** (the node with the browser socket; both relay loops of `main.rs`, through `AgentHub::admit_tunnel_out`):
    it knows which server it opened the session for and drops (counted, logged without payload, not counted as traffic
    for the silence watchdog) a message that names another server or whose subject has another shape. A subject WITHOUT
    an owner (`vezha.tunnel-out.<session>.<kind>`, an ingress node of the previous version) is still relayed, so a
    rolling upgrade keeps working, unless `VEZHA_TUNNEL_OUT_REQUIRE_OWNER=1` is set (switch it on once every ingress
    node is upgraded); the existing `tunnels_to_an_agent_on_another_node_ride_nats_with_the_same_framing` injects that
    old form and still passes.
  - **Covered:** two agents, a session of one named by the other (dropped, counted); the normal relay of terminal, VNC
    and docker exec for two agents at once with the exact subjects and bytes; stop and stream end; a stop of another
    agent; hostile ids; the two ends agree on the subject; the consumer table (owner, other owner, every malformed
    shape, the legacy form with the switch off and on); a hand-published message naming another agent, a malformed
    subject and a non-id owner through the real routes of the terminal loop and of the VNC loop; source pins that both
    loops ask the gate and the publisher asks the registry. Planted failures that fail them: the check removed or
    comparing the wrong id on each side, the gate removed in either loop, the sweep removed.
  - **Not covered, still possible:** NATS has no authentication (VEZHA-210). Anything that can publish on it can name
    any owner in a subject, start a session for any server (and so have its frames published), or send commands and
    tunnel input; the owner in the subject is as forgeable as any other part of an unauthenticated message, and the
    legacy subject without an owner is relayed unless the switch is on. This change closes the case where an AGENT (an
    authenticated gRPC stream) names a session that is not its own, and gives the consumer a record to refuse a
    frame of the wrong agent. The generation of a tunnel frame and a duplicate identity (VEZHA-249) are not part of
    it: a session is swept with the stream generation it was started on, but a frame carries no generation. The
    counters are in-process (the running total is in every refusal's log line); they are not exported on `/metrics`
    (the ingress mode serves none).
  - **Bounds** (QA and TL of VEZHA-174; `tunnel_out_qa_tests.rs`): a refusal logs at most one warn line per second
    per kind (`RefusalLogGate`; the line says how many it held back, the counters count every refusal), so a
    hostile agent cannot write a line per frame. The record is capped at 512 sessions per server
    (`NATS_SESSIONS_PER_SERVER_MAX`): a browser node that crashes without a stop, or a start flood, can hold at most
    that many entries per agent until a stop or the stream's end; a start beyond the cap is refused (counted, logged,
    not forwarded to the agent), a repeated start of a recorded pair and the sessions of other agents are not
    affected, a stop frees a slot. `VEZHA_TUNNEL_OUT_REQUIRE_OWNER` accepts only `1` and `true`. The switch is
    documented for operators in `stack/DEPLOY.md` ("Tunnel ownership over NATS"; commented lines in `stack.env` /
    `stack.yml`, production unchanged). A real multi-node run with a real NATS server was not made: the QA run used
    an in-process NATS stub with the real client.
- **The end of an agent's stream, told to the browser node** (VEZHA-240; `src/grpc_modes/tunnel_closed_tests.rs`,
  plain tier, the NATS stub; `a_relayed_tunnel_closes_when_the_agents_stream_on_the_other_node_ends`,
  `a_replaced_stream_closes_the_old_relayed_tunnel_and_not_the_new_one`,
  `only_a_closed_message_of_the_sessions_owner_closes_a_relayed_tunnel` and
  `a_live_relayed_tunnel_stays_open_when_another_agents_stream_ends` in `http_characterization_streaming_tests.rs`,
  and `the_ingress_tells_the_browser_node_when_the_stream_of_a_relayed_session_ends` in `grpc_ingress_tests.rs`,
  database tier). Before, a tunnel relayed over NATS (the browser socket on one node, the agent's stream on another)
  stayed open and dead after the agent's stream ended: the ingress node's sweep (VEZHA-199) only knows tunnels whose
  socket is in ITS hub, and the browser node reads nothing from the subject but payload frames, so its relay gave up
  only after the silence watchdog had re-subscribed six times (209 s measured with a real NATS server). Now the
  sweep that forgets a stream's recorded NATS sessions (stream end or replacement; `close_tunnels_where`) also
  publishes one EMPTY message per removed session on `vezha.tunnel-out.<session>.closed.<server id>`
  (`AgentHub::publish_closed`: best effort, after every hub lock is released and the sessions are forgotten, by a
  DETACHED task, so neither the stream's cleanup nor a registration that replaces a stream, and with it the agent's
  Welcome, ever waits for NATS; the task publishes at most the 512 sessions of the cap within a 2 s bound and logs a
  batch it gave up; the stream task passes the NATS client through `register_relaying` /
  `deregister_relaying`, the plain `register` / `deregister_if_current` publish nothing). A REPLACED stream
  closes only sessions of OLDER generations; the end of an already replaced stream closes nothing of the newer one.
  Both relay loops of `main.rs` ask `AgentHub::classify_tunnel_out`: only a message that `admit_tunnel_out` accepted
  (so it names the session's server) AND whose kind is `closed` ends the relay, with a normal close frame (1000, a
  short reason) and the same cleanup as a stop (the stop message goes out as it does when the user closes the
  socket); it is never forwarded as a payload. A `closed` from another owner is refused by the owner gate like any
  frame (counted, logged); a `closed` that names NO owner is ALWAYS ignored, with `VEZHA_TUNNEL_OUT_REQUIRE_OWNER`
  off or on (an owner-less frame is still relayed for a rolling upgrade, but closing is destructive and an older
  node never publishes `closed`). Sessions of the hub path (browser socket on the same node) are unaffected: they
  end through their channel as before and nothing is published for them; idle LIVE terminals stay open (the end of
  another agent's stream or the passing of time closes nothing; the agent's own heartbeats keep the silence watchdog
  quiet).
  - **Rolling upgrade:** a NEW ingress node with an OLD browser node: the old node subscribes to
    `vezha.tunnel-out.<session>.>`, receives the `closed` message with the data frames and forwards its (empty) body
    to the browser as ONE empty binary frame, which a terminal, VNC or exec client takes as nothing (the plain test
    `a_browser_node_of_the_previous_version_gets_one_empty_frame` checks the body of what a subscription of the old
    shape receives; that a real xterm / noVNC client takes an empty frame as a no-op was not driven), and after that the
    tunnel behaves as before (the silence watchdog gives up after about 209 s). A new browser node with an old ingress
    node never receives `closed`. No migration, no configuration, no change of any subject the old nodes use.
  - **Not covered, still possible:** the message is best effort. A publish that fails (NATS down at that moment, the
    client buffer full for 2 s), a node that dies without running the stream task's cleanup, or a browser node that
    is disconnected from NATS when it is published leaves the old behaviour (the silence watchdog). A `closed` that
    arrives before a late data frame of the same session is not reordered with it; a data frame after it reaches a
    relay that has already left its loop and is dropped. Authentication of NATS is still VEZHA-210: anything that can
    publish can name the owner and close a session of that server (the owner gate is the one of the data frames).
    A genuine `closed` arrives after the agent's stream is gone, so the stop the browser node then sends (the cleanup is
    the one of a user closing the socket) reaches nobody; a FORGED owner-correct `closed` closes the victim's tunnel and,
    through that stop, stops the agent's shell, the capability forging the stop message itself already gives
    (`after_a_closed_message_the_browser_node_stops_the_session_once_and_a_second_closed_is_harmless` pins the stop).
  - **Empty frames, read in the SPA (QA):** the terminal and the exec component skip a zero-length message
    (`byteLength > 0` before `write`; the agent's own heartbeat is such a frame) and the VNC component returns on one
    (`onSocketMessage`), so the one empty frame an older browser node forwards changes nothing on screen. The SPA's
    reconnecting socket counts it as received data once for its stale watchdog.
  - **QA cases** (`src/grpc_modes/tunnel_closed_tests/qa.rs`, and in the database tier
    `the_late_end_of_an_unevicted_older_stream_closes_no_session_of_the_newer_stream`: the flap breaker keeps the older
    stream open so its cleanup runs AFTER the newer stream started a session; `an_idle_live_relayed_tunnel_stays_open_across_three_heartbeats`):
    every kind of session through a replacement, a reused session id, stopped sessions, the hub path next to the relayed
    one, a wedged NATS (the cleanup and a replacing registration do not wait for it at all, the detached batch is
    bounded by 2 s; QA found the first version awaited the publish inline, up to 2 s), a failing publish (the rest of the
    cleanup runs; a failed publish is logged), and that no hub lock is held while the messages wait for NATS.
- **Idle and keep-alive** (paused clock, no sleeping decides a result): an agent
  silent for an hour stays registered; behind a TCP forwarder that swallows every
  byte (`Blackhole`) the server drops the agent only after the h2 keep-alive
  (15 s ping, 20 s timeout); 40 connections with no hello and 40 rejected streams
  stay open for an hour. The few real-time waits (300 ms) only assert an ABSENCE
  (a stalled consumer, an unanswered malformed NATS request); what makes them mean
  something is a completion that follows.
- **The method inventory guard** reads `proto/vezha/v1/{enrollment,agent_control}.proto`
  with `include_str!`: every `rpc` of the two services must be in `COVERED_METHODS`
  (with test names that must exist in the file) or in `UNCOVERED_BEHAVIOURS`, and
  the table may not name a method the protos do not have. `method_inventory` calls
  every method on both real servers (each service is on its own port, the other
  answers `Unimplemented`).
- **Fake agent additions** (`fake_agent.rs`): `Enrollment` / `EnrollmentClient`
  (the three methods and raw calls), `Ingress::start_with` (a GeoIP reader, a NATS
  client), `OpenStream` (a raw `AgentStream`: any hello, any bytes, half-close,
  poll without a timeout), `FakeAgent::connect_as` / `connect_on`, `sign_hello`
  (the real agent's HMAC), `default_hello`. No production file changed (see the cfg(test) seam below).
- **Time zone and time-dependent rows**: the ingress compares licence dates with the
  database's `CURRENT_DATE` (its session time zone) and, since VEZHA-180, the trial
  licence (made by the join's one redeem statement, `redeem_join_otp`, VEZHA-166: start `CURRENT_DATE`, end `CURRENT_DATE + 30`,
  assignment `CURRENT_DATE`) and the licence-days metric (`compute_license_days`, and the
  evaluator's `inject_license_metric`: `MIN(end_date) - CURRENT_DATE` in SQL) are made by the
  database too, so the licence results no longer depend on the database's zone. Before it the
  trial and the day count came from the UTC date (`datetime::today()`): with a database behind UTC
  a fresh agent was told to Ignore under its trial (the licence started "tomorrow") and the days
  were 31, ahead of UTC they were 29. `World::create` still sets `ALTER DATABASE ... SET
  timezone TO 'UTC'` on each clone before anything connects, whatever the zone of the server
  (the local test Postgres runs in Europe/Paris), so the snapshots (dates as offsets from the
  database's today) are recorded the same everywhere. The zone-dependent behaviour has its own
  tests, which build the world in each zone with `World::create_in_zone` (an `ALTER DATABASE`
  before anything connects; the alert evaluator test uses `SET TIME ZONE` on its connection):
  `a_fresh_enrolment_is_active_under_its_trial_in_every_database_time_zone` and
  `the_licence_check_and_the_day_count_agree_at_the_day_boundary_in_every_zone` run in
  `LICENCE_ZONES` (UTC, Europe/Paris, Etc/GMT+12, Pacific/Kiritimati: whatever the hour of the run
  at least one of them shows another calendar day than UTC, and the tests assert that one does),
  `the_database_time_zone_decides_which_licences_count_today` picks the zone from the hour (a day
  behind UTC before 12:00 UTC, a day ahead after it), `a_fresh_agent_keeps_its_trial_through_the_policy_refresh_in_zones_a_day_apart_from_utc`
  drives the 30 s refresh, `the_license_metric_counts_whole_days_on_the_database_calendar_in_every_time_zone`
  (`alert_eval/tests.rs`) the evaluator's metric, and the plain
  `the_licence_paths_take_their_dates_from_the_database_not_from_the_application_clock` keeps
  the identifiers `today`, `tomorrow` and `now_utc` out of the production code of `grpc_modes.rs` and
  `alert_eval.rs` (comments, literals and the inline test module are not scanned), and
  `the_trial_licence_and_its_assignment_are_written_together_or_not_at_all` shows that the trial's licence and
  assignment are one statement. To run the WHOLE database tier in
  another zone, set the server's default zone (`ALTER SYSTEM SET timezone TO 'Etc/GMT+12'` and
  `SELECT pg_reload_conf()` on the disposable Postgres, or start it with `-c timezone=...`): the tier
  must stay green in any zone (checked for Etc/GMT+12 and Pacific/Kiritimati at the VEZHA-180 fix). The hours in which a
  database BEHIND UTC shows another day than UTC are the first 12 of every UTC day; to exercise them at any other
  time, run the test binary with the application's clock moved (libfaketime, `FAKETIME=+12h`, NOT applied to
  Postgres): the OTP-expiry and token tests that compare the database's `NOW()` with the application's clock fail
  under such a shift whatever the code does (41 of 291 on the base, 37 of 295 on the fix at VEZHA-180), so compare the
  failing SETS of two builds, not the count (under the shift `handshake_policy_refresh`, `telemetry_acceptance` and
  `an_agent_enrols_with_a_web_otp_connects_with_its_secret_and_loses_it_on_a_reconnect` fail on the base and pass with the fix:
  they fail on the base only because of the licence date). A cleaner way to see the licence tests at any hour of the day
  (VEZHA-180 QA): run a Debian `postgres` (the disposable pg.lite is one static executable and cannot be preloaded) AND the
  test binary with the SAME libfaketime offset (`FAKETIME="<seconds>s"` against the real clock, computed once for both), so the
  application's UTC date and the database's `CURRENT_DATE` come from one clock that says the hour you want; then nothing
  that compares the database's `NOW()` with the application clock fails, and the four zone tests are red on the unfixed code at
  every hour (the policy-refresh test too since the QA made it compare the telemetry's days with the database's own count; the
  evaluator test of the old licence metric stays green on the unfixed code, because it runs in the server's own zone). The `is_active` / `is_pending` labels of the web API's licence
  responses (the licence list, create, pause, unpause, cancel and issue routes, the two assignment
  lists and the assign route) are made by the database too since the TL review of VEZHA-180
  (`license_is_active_today!()` / `assignment_is_pending_today!()` in `main.rs`: `start_date <= CURRENT_DATE AND
  end_date >= CURRENT_DATE ...`, `activates_at > CURRENT_DATE`), and so are the default start of `create_license`
  and the activation day of `assign_license_to_server` (`CURRENT_DATE + 1`); before it a trial made on the
  database's day showed as `isPending`/not `isActive` until UTC midnight when the database was AHEAD of UTC (observed
  live at Pacific/Kiritimati and Europe/Paris at 23:00-24:00 UTC). They are tested in `datetime_tests.rs` in `LICENCE_ZONES`
  with `build_database_app_in_zone` (`the_licence_labels_of_the_web_api_follow_the_database_date_in_every_zone`,
  `the_default_licence_start_is_the_databases_tomorrow_in_every_zone`); `datetime::today()`, `tomorrow()` and
  `days_between` are `#[cfg(test)]`, so production code cannot take a date from the application's clock at all. Still
  UTC, by design: `resolve_license` reports the end of a licence as 23:59:59 UTC of its
  end date (the agent ignores it). Dates are seeded
  relative to the database's today (UTC in this suite), so a run that straddles
  UTC midnight can still flip the `ends today` row. The identity window rows use
  +-115 / 125 s from the moment of the call, so they hold for a call that takes
  under 5 s (the +-120 s edge itself is listed in `UNCOVERED_BEHAVIOURS`).
- **One test seam in production code, `cfg(test)` only**: `GrpcRuntimeState::
  age_bootstrap_tokens` (in `grpc_modes.rs`, not compiled outside tests, no
  production caller) moves a bootstrap token's stored expiry nearer so the
  30-minute lifetime can be tested. Everything else in this suite is test code.
- **Method inventory guard note**: a new `rpc` in the protos fails the BUILD first
  (E0046, the generated server trait gets a method the service lacks), so the
  guard's new-method branch is effectively unreachable; what works is its table
  check (every covering test exists, nothing is claimed for a method the protos lack).
- Run just the suite: `cargo test -p vezha-backend grpc_ingress_tests -- --include-ignored`
  (about 9 s, 43 tests); one test by name as usual.
- `PINNED_QUESTIONABLE` lists 23 findings with severity guess, proof level (test,
  snapshot, code reading) and tracker id (VEZHA-158 .. 181).

### Database unavailable on the unauthenticated gRPC paths (VEZHA-182)

`GrpcRuntimeState::db()` is the first database access of every Enrollment method
(`JoinWithOtp`, `ReconnectWithOtp`, `MintCert`) and of the AgentControl handshake, all of which
run before any identity is proved. When the pool could not hand out a connection it answered
`[0x000C0001] database unavailable: <Debug of the error>`; the error is the pool's `ApiError`
(`PgPool::get` logs the real cause and returns a fixed `0x00090001` error), so the caller saw
`ApiError { status: 500, code: 589825, message: "database temporarily unavailable" }`: the shape
of an internal type, the internal error code and the inner message (not the host and port the
tracker item feared; the pool never passes those on). Now the answer is the fixed text
`[0x000C0001] database unavailable` (code and meaning kept, gRPC code still `Internal`) and the
error is logged by `db()` itself (`error!`, "grpc: business database unavailable"), the pattern
`db_status` already used for a failing statement (`[0x000C000D] database operation failed`).
A database that is down is not retried (`is_transient_closed` reads the marker `db_status` puts on
a status, not its text; VEZHA-231, section "Enrolment retry" below).

The tests are in `src/grpc_modes/db_outage_tests.rs` (plain tier, no database): the pool is
dead (`FaultyPostgres::cut`, then the reconnect is refused) and the REAL Enrollment and ingress
servers answer over loopback; the answer is compared exactly and against a list of fragments of an
internal error. The log is read from the process-wide capture of `enrolment_otp_tests.rs` (a
thread-scoped capture loses events under load, see VEZHA-165) by a span with a UUID marker; the
server task of a gRPC call is outside the test's span, so the log is checked on `db()` and
`db_status` called directly, and the wire answer through the servers. (The source scan described
in the next two paragraphs, its allow-list and its self-test were REMOVED by VEZHA-253: a clippy
`disallowed_methods` guard replaced them, see "Fixed gRPC answers" below. The text is kept as the
history of the rule.) A source scan of the production part of `grpc_modes.rs` fails on any use of a `Status` constructor whose text is
not one plain string literal (also a concatenation, `.map_err(Status::internal)`,
`Status::from_error(e)`, a call the scan cannot read); it allows one call exactly as it is
written: `parse_uuid` (the NAME of a request field, a constant). (It allowed a second one, the
`0x000C0007` "failed to read first message" answer that interpolated the decode error of the first
message, until VEZHA-176 made it one fixed text: see "Hello refusals" below.) The same rule, with no allowance, is applied to every other production module
that `main.rs` declares (QA of VEZHA-182: `Status` is built nowhere else today). The CA
initialisation site (`[0x000C0010]`) is tested on a live connection whose statements fail;
the persist-secret (`0x000C0012`) and the cert-minting (`0x000C0011`) sites need a database that
fails after the server lookup succeeded and are pinned only by the scan (`0x000C0012` was
proved once by hand, against a real database with a failing trigger). No recorded
snapshot changed: no existing case could make `db()` fail.

How to add a reviewed exception to the scan: a `Status` text that must name a value (a validation
error naming a request field, say) is added to `ALLOWED_DYNAMIC` as the exact call, with a comment
that says what can reach the text and why that is safe, and the count asserted next to it is raised
in the same commit; the scan ignores whitespace, so `cargo fmt` never invalidates an entry, and any
other change of the text does. An entry whose call no longer exists fails the test (the allowance
does not outlive its code: VEZHA-176 deleted the `0x000C0007` entry that way). The rule is strict
on purpose: the cost of an entry is one reviewed line, the cost of a missed leak is an internal
error in front of an unauthenticated caller; a narrower scan (only `{e}`-like names) would miss
`{payload:?}`, a value bound to another name, and `to_string()` before the `format!`.

What the operator sees (TL review): the answer is fixed, so the log is the only place the cause
can be. `PgPool::get` (the reconnect) and `force_reconnect` used to log only the top-level
context (`failed to connect to reconnect database`); they now log the whole chain (`{e:#}`):
`failed to connect to reconnect database: error connecting to server: <cause>` (connection
refused, a refused password, a missing database; the server's own `FATAL` text). The chain of a
connect error carries the driver's and the server's messages and never the connection string
or the password (the password is only ever in the string the driver parses); a test pins it with a
password-bearing string in both accepted spellings, and the log of a real run was grepped for the
password and the host. The connection-string NORMALISER is the one place whose error text echoes
a piece of the string (`invalid connection string segment: <segment>`); it is deterministic, so it
can fail only on a string that was never accepted (start-up), never on a reconnect (VEZHA-253 made
it name the position of the segment, not its text: see the next section).

### Fixed gRPC answers (clippy), the connection-string error, the hub starvation test (VEZHA-253)

Three independent parts, delivered in this order.

**The normaliser names a position, never a segment.** `Password=ab;cd` splits at the `;` of the
password; the segment `cd` is a password fragment, and `invalid connection string segment: cd`
went to the start-up log (`service startup failed`). The error is now `invalid connection string:
segment <n> has no `key=value` form`, `<n>` being the 1-based position among all `;`-separated
segments (empty ones count, so the position matches the raw string). The other errors of the
normaliser (`missing host|database|username in connection string`) name a key, a constant of the
code. `connection_string_tests.rs` asserts the EXACT text of the error (`{e}`, `{e:#}`, and the
start of `{e:?}`), of the connect path's whole chain and of the log line, for passwords with `;`,
`=`, both quotes, a backslash, a space and unicode; the positions; and that valid strings (both
spellings, aliases, trimming, a password with `=`, quotes and unicode) normalise byte-identically.
No test needs a database or reads the environment. The URL spellings (`postgres://`) are passed
to the driver untouched and are not the normaliser's. The QA of VEZHA-253 ran the real driver
(tokio-postgres 0.7.18) against malformed values of both spellings with a password in the string:
its parse errors name an option (`port`, `sslmode`, `host`, `connect_timeout`) or a position, never
a value; the one word of the string it echoes is the NAME of an unknown option of a URL query
(`unknown option `x``), which is the operator's query and never the userinfo. Two tests pin the
exact chain of each case (a driver that starts to echo a value fails them), and one pins the
CRLF / quoted-semicolon positions of the plain split.

**The hub flag-before-close test under a starved machine.**
`agent_hub_tests::a_receiver_that_reads_its_channel_closed_always_finds_the_flag_set` runs at most
1000 rounds (was 3000) and at least 200 (was 300; the dev's first value, 100, was raised by the QA
of VEZHA-253) before its 20 s wall-clock budget ends it, and its
bound is `STRESS_TIMEOUT` (60 s) times `max(1, 8 / available CPUs)` (a cgroup quota counts: 4 CPUs
give 120 s). No sleep was added. The planted failure (`close_tunnels_where` storing the flag AFTER the
sender is dropped, the old order) is caught in 149 of 1000 rounds on a quiet run (about 15 %); the
QA measured 30 to 310 of 1000 (3 % to 31 %) in 20 runs on a shared host, all 20 caught. At the
lowest rate a run of all 1000 rounds misses it with a probability below 1e-13 and a run cut at 200
rounds (a starved machine) below 0.3 % (100 rounds would miss it 5 % of the time). Under `--cpus=4` with 48 busy loops the
planted test failed on its assertion (not on the bound) in 3 of 3 runs. The unplanted base did not
fail alone under that load (it ran into its 25 s budget); the failure the ticket describes needs the
rest of the suite running beside it, which was not reproduced here.

**A formatted gRPC answer is rejected by the clippy gate, and `fixed(..)` cannot take one.**
`rust-backend/clippy.toml` lists every text-taking constructor of `tonic::Status` in
`disallowed-methods` (`new`, `ok`, the sixteen code constructors, `from_error`, `try_from_error`,
`with_details*`, `with_metadata`), and the only call left is `crate::fixed_status::fixed(code,
&'static str)` (`#[expect(clippy::disallowed_methods)]` on its one `Status::new`): a text built at
run time does not type-check. Sites migrated: 29 in production (27 in `grpc_modes.rs`, 2 in
`ingress_guard.rs`) and 17 in tests (49 sites with the 3 below), all with the same code and the same
literal, so every wire answer is byte-identical (`Status::internal(t)` is `Status::new(Code::Internal, t)`);
`parse_uuid` took the whole literal as a `&'static str` instead of formatting the field name into
it (`[0x000C000C] invalid cluster_id` and `... invalid server_id`, unchanged). Two test doubles
that build a status from an error on purpose (the fake agent's decoder: 1 site; a test of the
transport's own statuses: 2 sites) carry `#[expect(clippy::disallowed_methods, reason = ..)]`. The source scan of
`db_outage_tests.rs` (and its allow-list, and its self-test) was removed; the source pins that read
the text of `db()` and of the throttled-OTP answers now look for `fixed(Code::.., "..")`. A formatted
constructor reintroduced in production is a new `clippy::disallowed_methods` group, which the clippy
gate rejects against the baseline. The guard covers what clippy lints (every workspace member, all
targets); `Status::from(io::Error)` and the other `From` conversions are not constructors of a
text and stay allowed. The guard lives only in the clippy gate: a plain `cargo build` / `cargo
test` accepts a formatted `Status::internal(format!(..))` (the removed scan ran under `cargo
test`), and a bare `#[allow(clippy::disallowed_methods)]` bypasses it (the one in
`crates/mock-agent/src/main.rs`, on tonic's generated client, is the only one). Also not banned:
`Status::from(io::Error)` and `Status::from(h2::Error)`, which put the error's text on the wire
(no caller uses them today): an owner decision whether to ban them or wrap them.

### Hello replay memory (VEZHA-159)

The agent's hello proves its identity with `HMAC(secret, identity_v1|server|session|nonce|timestamp)`
and the server accepts the timestamp within +-120 s of its clock. Before VEZHA-159 the nonce was
never remembered: a captured hello was a valid credential for the whole window, after the agent's
connection ended and on a second connection while the first was live. Now `resolve_admission`
calls `ReplayGuard::admit(server, nonce, timestamp)` right after the proof VERIFIED
(`HelloIdentity::Proven`; a server with no secret has no proof and remembers nothing), and a
second hello with the same `(server id, nonce)` is refused with the answer of a wrong proof (the
refusal of `resolve_admission`, whatever text it has at the time: a replay must not be
distinguishable from a wrong proof).

* The local cache (`src/nonce_cache.rs`, `NonceCache`): one `Mutex`, check and insert in one step, so
  of two identical hellos at the same moment exactly one is admitted. An entry lives until
  `timestamp + 120 s + 30 s` (not `arrival + 150 s`: a proof dated 100 s ahead is accepted for 220 s).
  Bounds: 200 000 entries in all (MEASURED with a counting allocator, VEZHA-159 QA: 136 bytes an
  entry over 1 000 servers, about 27 MB; 326 bytes an entry in the worst shape, one nonce for each of
  200 000 servers, about 65 MB), 512 per server (an agent that reconnects every 5 s
  holds about 30); the nonce is stored as a 16 byte digest whatever its length; entries are ordered
  by expiry too, so a purge costs what it removes and an eviction O(log n) (only a server at its own
  cap scans its own 512); expired entries are purged at every insert, a full cache drops the entry that
  expires first and counts it (`evicted_live`, one log line per doubling): that nonce can be
  replayed once more inside its own window, nothing else is weakened. Only VERIFIED proofs are
  remembered: a flood of invalid hellos cannot fill it or burn a nonce before its owner uses it.
  The clock is injected (`NonceCache::with_clock`), the window edges are unit tests with no sleeping.
  The clock is the wall clock of the proof's window (`datetime::unix_now`): an entry is kept until an
  ABSOLUTE second, so a clock stepped back neither frees an entry early nor makes it immortal; a clock
  stepped forward and back again (a glitch of more than 150 s) forgets entries that a replay could
  then use inside the window (not defended: it needs a wall-clock glitch and a held capture).
  RESTART: the local memory is per process and empty after a restart, so a capture inside the window
  is admitted once more by a restarted ingress unless Redis holds it (pinned by
  `after_a_restart_only_the_redis_layer_still_refuses_the_capture`). The production stack gives
  `MODE=ingress` a Redis (`REDIS_CONNECTION`), so there the shared layer is the one that covers
  replicas and restarts, as long as Redis keeps its keys (a Redis that is flushed or restarted
  without its data loses them: the same window).
* The shared layer (same file, `ReplayGuard`): when the ingress has a Redis connection the pair is
  also written with `SET vezha:hello-nonce:<server>:<digest> 1 NX EX <seconds left>`, bounded to
  500 ms; a `nil` answer is a replay MADE ON ANOTHER REPLICA and is refused. It FAILS OPEN: an
  error or a timeout admits the hello (the local cache still holds for this replica), counts
  `redis_fail_open`, logs (one line per doubling) and pauses the Redis layer for 5 s, so a dead
  Redis costs one bound, not one per hello. Without Redis (`redis_conn` is `None`) the protection
  is per process: a capture replayed to a different replica of the ingress inside the window is
  admitted once there.
* What a legitimate agent does: `run_stream` (agent `grpc/stream.rs`) builds a new session id and
  calls `sign_hello_identity`, which draws 16 random bytes, for EVERY attempt, and sends the hello
  once per stream; the retry loop `run_agent_loop` calls `run_stream` again, so a reconnect after a
  transport failure is a new hello with a new nonce, never the same one. A hello that was remembered
  and then lost (the answer never arrived) is not retried as it was.
* A captured hello of a LIVE connection cannot be used even once: the second connection is refused
  and the first keeps its registration and its commands (`a_captured_hello_cannot_open_a_second_connection_while_the_first_is_live`).

Tests: `nonce_cache_tests` (pure cache, every `cargo test`: replay at once and at the window edges,
different nonce, same nonce on another server, the nonce compared as sent, the memory measured from
the hello's timestamp, 100 000 distinct verified nonces held at the per-server cap, 300 000 over
600 servers held at the global cap, 32 threads on one pair: one wins), and in the database tier
`a_captured_hello_is_refused_after_the_first_connection_ended`,
`a_captured_hello_cannot_open_a_second_connection_while_the_first_is_live`,
`of_two_identical_hellos_at_the_same_moment_exactly_one_is_admitted`,
`a_flood_of_hellos_with_an_invalid_proof_leaves_the_nonce_memory_empty`, the Redis layer
(`a_replay_made_on_another_replica_is_refused_through_redis`,
`a_redis_that_fails_or_hangs_does_not_stop_a_hello`), and the `handshake_identity_matrix` /
`handshake_matrix` rows. QA (VEZHA-159) added: the cost of an insert at a full cache against a small
one, the measured memory (counting allocator), a megabyte nonce kept as a digest (the cache itself; the ingress now caps the field, see the TL note below), clock steps, nonce
texts that differ in case, whitespace or Unicode form, 100 rounds of 16 threads on one pair, the Redis
key, the TTL (the seconds left, never 0), local-new/Redis-seen and local-seen/Redis-untouched, a Redis
error and the pause (`nonce_cache_tests`); and in the database tier `a_replay_in_another_spelling_of_the_same_hello_is_still_refused`
(upper-case HMAC, upper-case/simple/braced/URN server id),
`of_four_identical_hellos_in_flight_exactly_one_is_admitted_in_a_hundred_rounds`,
`after_a_restart_only_the_redis_layer_still_refuses_the_capture`,
`a_hello_field_over_the_cap_is_refused_like_a_wrong_proof_and_leaves_no_trace` (TL: replaced the QA test of a remembered megabyte nonce); in the agent
`two_signings_of_the_same_inputs_have_different_nonces_and_proofs` (two real signings differ).

#### Owner / protocol decision, NOT implemented here: the MAC does not cover the other fields

The proof covers server id, session id, nonce and timestamp. `agent_public_ip` (which decides the
geo check and the recorded `last_ip`), `agent_version`, `hostname`, `os`, `os_version`, `arch`,
`proxy_*`, `local_ips` and `has_gui` are asserted by the client and not signed: whoever can alter a
hello on its way can change them and the proof still verifies. With the replay memory a CAPTURED hello
can no longer be used to carry other values (its nonce is spent), so what is left is an on-path
attacker who holds the original back and sends an altered copy first. Closing it needs the agent and
the proto, so it is an owner decision. Proposal (versioned MAC, v1 stays until the fleet moved):

1. Proto: one new field in `Hello`, `uint32 identity_mac_version` (absent / 0 = v1, today's format).
2. v2 input: `HMAC-SHA256(k2, "identity_v2" || lp(server_id) || lp(session_id) || lp(nonce_hex) ||
   be64(timestamp) || lp(agent_version) || lp(hostname) || lp(os) || lp(os_version) || lp(arch) ||
   u8(proxy_in_use) || lp(proxy_type) || lp(agent_public_ip) || u32(len(local_ips)) || lp(each ip) ||
   u8(has_gui))`, `lp(x) = be32(len(x)) || x` (length-prefixed, so no two different field lists make
   the same bytes), `k2 = HMAC-SHA256(identity_secret, "vezha-hello-mac-v2")` (a key of its own: the
   v1 and v2 formats never share a key).
3. Order: (a) the server learns v2 and accepts both, counting every v1 acceptance per server (log
   and counter), (b) the agent release that sends v2, (c) when the counter shows no v1 from agents
   that are still in use, the owner sets a minimum (`VEZHA_HELLO_MAC_MIN_VERSION=2`) and v1 is
   refused. Downgrade protection meanwhile: once a server has been seen sending v2 (a column
   `servers.identity_mac_version_seen`, written by a migration, never by hand) a v1 hello for it is
   refused, so an attacker cannot strip the new field.
4. The nonce memory stays and is the same for both versions (the key is the nonce).

QA review of the proposal (VEZHA-159): the construction is sound (a key of its own, a tag, length
prefixes, a count before the repeated field). What it still needs before it is built:

* The order of step 3 is right and the ticket text ("agent update first") is wrong: an agent that
  sends v2 to a server that does not know it is refused, so the server goes first. During the
  server rollout a replica that is still old refuses a v2 hello: the agent must learn that the server
  understands v2 (a `supported_mac_versions` in `Welcome`, kept per endpoint) and send v1 until it
  has seen it, or fall back to v1 once after an identity refusal; the proposal has neither.
* The sticky `identity_mac_version_seen` has no way back: an agent rolled back to an old binary, or
  reinstalled from an old installer, is refused for ever. Say who resets it and how (an audited owner
  action; no direct database edit is allowed). Write it once per server (compare before writing), not
  per hello.
* `VEZHA_HELLO_MAC_MIN_VERSION` is a per-process environment value: two replicas with different values
  disagree; read it from one place and fail closed when it is unparsable.
* Signing the public IP protects it in transit only. A compromised agent holds the secret and can
  still sign any address, so the geo decision should rest on the peer address the ingress observed,
  not on the field.
* A field added to `Hello` later is unsigned again unless something fails: build the MAC input by
  destructuring `grpc::Hello` without `..` (a new field does not compile until it is covered), and keep
  one golden vector file that the agent (prost 0.14) and the backend (prost 0.13) both check, because
  the two implement the format separately.
* The v1 payload joins its fields with `|` and does not escape them (a session id containing `|`
  could be re-split into another nonce with the same proof). The agent's session id is a UUID, so it
  cannot be used against a real agent, and v2's length prefixes remove it; until then do not accept a
  `|` in `session_id` or the nonce (a one line check, after VEZHA-176 has landed). TL decision:
  recorded only, not added here (it changes which hellos a holder of the secret may send, and v2
  removes it for good).

TL review (VEZHA-159): the order of the checks of a hello on the merged tree is the identity proof
(`verify_hello_identity`, one query, the same work for an unknown id) -> the replay memory
(`ReplayGuard::admit`, only for `HelloIdentity::Proven`, refused with `identity_refusal()` and the log
cause `Replayed`) -> the owner gate (VEZHA-163) -> the writes. The replay check is BEFORE the owner
gate, so a replayed capture is told what a wrong proof is told and never learns "cluster disabled";
an unproven hello never touches the memory. The 500 ms Redis step runs inside the hello deadline
(VEZHA-170) and uses only the Redis connection (not the Postgres pool of VEZHA-251; the pooled
connection the admission already holds is kept for at most that bound). One addition to QA's leftovers:
the MAC runs over the session id and the nonce BEFORE the proof is verified, both strings of the peer
(up to the 4 MiB message limit, 166 ms of HMAC in a debug build for each unauthenticated hello).
`IDENTITY_FIELD_MAX_BYTES` (256 bytes; a real agent sends a 36 byte UUID, 32 hex characters of nonce
and 64 of HMAC, so the margin is 4x to 8x) caps the session id, the nonce and the proof: a hello over
it is refused without the MAC, with the uniform identity refusal (cause `FieldTooLong` in the log),
for a known and for an unknown id alike, and never reaches the memory. A holder of the secret that
sent a longer nonce (no agent does) is refused. Tests:
`a_hello_field_over_the_cap_is_refused_like_a_wrong_proof_and_leaves_no_trace` (database tier) and
`the_cap_on_the_identity_fields_leaves_every_real_agent_far_below_it` (every `cargo test`).

### Agent text is stored bounded and clean (VEZHA-169)

The text an agent sends about itself is client-supplied. What is stored: the join request's
`hostname` (the server's `name` and `hostname`) and `os`, the hello's `agent_version` and `arch`
(`hostname`, `os_version`, `proxy_type`, `local_ips` of the hello are not stored). One sanitiser,
`hello_text::sanitize_hello_text`, runs where the text becomes stored values: in `JoinWithOtp` once
the code is accepted, and in `resolve_admission` once the identity HMAC is verified (the HMAC covers
the raw `session_id`, nonce and timestamp, so nothing is sanitised before it). Limits in bytes:
hostname 253, agent_version 64, os and arch 128. Dropped: control characters (NUL, tab, newlines,
DEL, C1), the bidi controls (U+061C, U+200E/F, U+202A..E, U+2066..9), U+2028/9 and U+FEFF; the
value is trimmed and cut at a character boundary; markup is kept as inert text (the UI escapes it).
The hello and the join are never refused for their text; a hostname with nothing left is `unknown`,
a version with nothing left is NULL, an arch with nothing left keeps its old value. Existing rows
are not rewritten. Tests: `hello_text_tests` (unit), `grpc_ingress_tests::hello_text_db_tests`
(database tier, the limits written as literal numbers), and the two snapshot rows that pinned the
unbounded behaviour in `grpc/enrollment_join_matrix` and `grpc/handshake_matrix`. Frontend: an
nz-modal string `nzContent` is rendered as HTML, so `server-list` escapes the name, hostname and
agent version it puts there (spec `modals that name a server escape what the agent sent`).

QA additions: (1) a string `nzContent` of `modal.confirm` (and a string `nzTitle` of a modal, and the
string of a `message`) is rendered with `[innerHTML]` by ng-zorro 21, so every server-, cluster-,
user- or agent-supplied value put into one goes through the ONE helper
`frontend/src/app/core/utils/escape-html.ts` (spec `escape-html.spec.ts`; the five private copies are
gone): `cluster-list`, `cluster-detail`, `admin-customers` (e-mail, also as the `{{email}}` parameter of
the translated confirmations), `channel-list` (channel type) and the agent-reported error of the
container and service actions now escape, each with a spec. Angular's own sanitiser still strips
scripts and event handlers from `[innerHTML]`, so the leak was markup injection, not script
execution; the escape makes the text show as typed. (2) The `PUT .../servers/{id}` rename is bounded
by the same sanitiser (name and alias, 253 bytes, cut never refused; snapshot cases
`update_server_oversized_name_and_alias_are_cut_to_253_bytes` and
`update_server_name_and_alias_lose_control_and_bidi_characters`). (3) Test
`the_text_an_agent_sends_is_never_written_to_the_log` captures the process-wide warning log
(`enrolment_otp_tests::capture_warnings`) over a join and a hello that carry a distinctive dirty text
on the accepted and the refused paths and asserts no line holds it (the refused hello is the positive
control: its line is there). Not covered: a value echoed at info or debug level (the capture is
warn and up).

TL additions: (1) `PUT .../servers/{id}` with `"alias":""` (or an alias that is empty once cleaned)
now clears the alias: the `alias = NULL` statement has three placeholders and the call bound four
parameters, so it answered 500 (VEZHA-66, pinned until now); the snapshot
`update_server_empty_alias_clears_it` flipped to 200 with `"alias": null`, the pin is gone from
`PINNED_QUESTIONABLE`, and the test
`an_empty_alias_clears_the_alias_and_the_other_fields_of_the_same_call_still_apply` reads the row back.
(2) The sanitiser also drops the invisible format characters that make one name read as another:
U+00AD, U+034F, U+115F, U+1160, U+17B4, U+17B5, U+180E, U+200B..U+200D, U+2060..U+206F, U+3164,
U+FFA0 and the tag characters U+E0000..U+E007F; every one has a test. The variation selectors
U+FE00..U+FE0F (emoji presentation) are kept. A zero width joiner is dropped from the agent's text
(a hostname is an ASCII DNS name) and kept in the admin's name and alias only between two emoji
(`sanitize_label_text`), so family and profession emoji survive a rename. Known cost: a zero width
non-joiner in a Persian or Indic name is dropped too, and a subdivision flag shows as the plain
black flag. Not covered: other blank-looking code points (U+2800 braille blank, the spaces of
U+2000..U+200A inside a name are kept), and confusable letters of other scripts.

### Server alias on `PUT .../servers/{id}`: one rule, pinned per value (VEZHA-66)

The ticket (found by the VEZHA-45 characterization suite) said `{"alias":""}` answered 500: the
`alias = NULL` statement had three placeholders and the call bound four parameters. Step 0 on the tip
found the defect already fixed by VEZHA-169 (commit `b6492559`): `update_server` runs two explicit
statements, one that sets `alias = NULL` (placeholders `$1..$3`, three parameters) and one that does
`alias = COALESCE($4, alias)` (four parameters); no value is concatenated into SQL. VEZHA-66 therefore
adds no production change, only the regression matrix
`the_alias_of_a_server_put_follows_one_rule_for_every_value_and_every_role_that_may_write` (database
tier, `http_characterization_clusters_tests`), which runs every value below as the owner, a cluster
Admin and a platform admin and checks the exact status, the DTO, the stored value read back from
`servers.alias`, the rest of the row unchanged, the by-id read and the list showing the same alias,
and the name an incident of the server shows (VEZHA-120: the alias unless empty, else the name).

| body | answer | stored | DTO `alias` | name an incident shows |
| --- | --- | --- | --- | --- |
| `{"alias":""}` | 200 | NULL | `null` | the server's name |
| `{"alias":"   \t  "}` (only whitespace) | 200 | NULL | `null` | the server's name |
| `{"alias":null}` | 200 | kept | the old alias | the old alias |
| `{}` (absent) | 200 | kept | the old alias | the old alias |
| `{"alias":"frontend"}` | 200 | `frontend` | `"frontend"` | `frontend` |
| `{"alias":"  Front End  "}` | 200 | `Front End` (trimmed) | `"Front End"` | `Front End` |
| 300 characters | 200 | the first 253 bytes (cut, never refused) | the same | the same |

Decisions: `alias` is an `Option<String>`, so an explicit `null` reads as "not sent", exactly like an
absent key: it keeps the alias (an empty string clears it). Whitespace, and text that is empty once the
control, bidi and invisible format characters are dropped (`sanitize_label_text`, VEZHA-169), count as
empty. The same matrix refuses a Manager, a Viewer, an outsider and a caller with no token (403
`0x00FF0005` / `0x00FF0005` / `0x00FF0004`, 401 `0x00010023`) and answers 404 `0x00FF0003` for a path
cluster that does not own the server (owner, Admin and platform admin alike), each leaving the alias
alone. Snapshot: `clusters_servers/update_server_empty_alias_clears_it` flipped from 500 to 200 with
`"alias": null` under VEZHA-169 (the pin is gone from `PINNED_QUESTIONABLE`); nothing flips here. No
swagger text changed.

VEZHA-71 (text only, no counts): `PUT .../servers/{id}` and `PUT .../servers/{id}/pause` answer the
representation `GET .../servers/{id}` gives, built by one mapper (`server_response_db`: the row, the
effective licence level of the one resolver, the web-discovery flags of the latest sample). Their
`UPDATE ... RETURNING` lists now carry `last_ip`, `last_seen_at` and `has_gui`, so the in-memory
cache row written after the call keeps them too. The additive fields are the only change of the
snapshots `clusters_servers/update_server_as_owner` and `pause_server_as_owner` (`lastIp`
`203.0.113.10`, `hasGui` `false`, `effectiveLicenseLevel` `Total`) and of the three other PUT cases
that answer web-01 (`update_server_empty_body_changes_nothing`,
`update_server_name_and_alias_lose_control_and_bidi_characters`,
`update_server_oversized_name_and_alias_are_cut_to_253_bytes`), re-recorded deliberately (the diff
is those three lines per file and nothing else); the `PINNED_QUESTIONABLE` entry of the first two is
gone. Two database tests pin it (PUT and pause equal the GET for owner, cluster Admin and platform
admin, on a server that has the fields and one that has none; the cache row keeps them). The frontend replaces its server state with the PUT answer
(`server-detail.component.ts`, alias save) and ignores the pause answer (reloads the list), so
the change only restores what that state lost. No swagger text changed.

VEZHA-71 QA (text only, no counts): two more database tests (their helper
`assert_writes_equal_get_vezha71` compares the whole answer of six writes by three callers with
a GET made after each): the answers follow the GET for every state of the
licence the resolver judges (expired, paused, deleted, switched off, assignment deactivated,
unknown level, the `Level720` spelling told as `720`) and when the licence lookup fails (the
answers say null, not an error, as the GET does); and for the web-discovery flags of the latest
telemetry sample (no sample: absent, not `false`; a sample without discovery: absent; a sample
with it: the GET's four flags). The flags are the one thing PUT and pause answer beyond the three
named fields; they are additive and the frontend ignores unknown keys, so that is harmless.
`server_response_db` is called before the store write lock is taken and holds no lock of its own
across an await (the telemetry read takes the hub's `latest_telemetry` lock and, without a
sample, Redis), so there is no lock-ordering risk. Owner notes, not fixed here: `swagger.json`
(`Server`) already listed `lastIp` and `effectiveLicenseLevel` and still does not list `hasGui`
or the four web-discovery flags for any of GET, PUT and pause (a documentation gap that predates
this change); the in-memory (no database) twins of GET, PUT and pause are unchanged and still
answer neither the licence level nor the discovery flags.

QA additions (text only, no counts): `update_server` runs ONE statement per call, chosen by the
body, never two in a row: the set-null statement (`$1..$3`) when the alias is to be cleared, the
`COALESCE($4, alias)` statement otherwise, so there is no half-applied update to worry about (a
single statement is atomic). A static census of every `execute` / `query*` call with literal (or
`concat!`) SQL in the backend counted the highest `$n` of the text against the parameters of the
call and found no mismatch; the dynamic builders (the alert rule `UPDATE`, whose `= NULL` clauses
bind nothing) are index-driven. `a_multibyte_or_dirty_alias_is_cut_on_a_character_boundary_and_cleaned_never_refused`
(database tier) puts 300 characters of 2-, 3- and 4-byte text and the two byte-boundary edge cases
(the 253rd byte inside a character, exactly 253 bytes) and reads the stored value and its
`octet_length` back (never above 253 bytes, never a split character), shows that a NUL, a bidi
override and invisible characters are dropped from the middle of an alias, and that an alias made
only of dropped characters clears like `""`.
`the_alias_of_a_server_put_follows_the_same_rule_in_the_in_memory_twin` (plain) applies the value
table to the in-memory branch for the owner, a member Admin and a platform admin and checks that a
Manager and an outsider are refused. Known and left alone: a `name` that is only whitespace or
invisible text is stored as `""` (VEZHA-169 open point; the ticket is about the alias).

### Server delete and cluster delete: one statement, no otps row left behind (VEZHA-68)

`delete_server` used to run six separate statements (the ids of the server's incidents, their events, the
incidents, two best-effort deletes of legacy tables, the server) and `delete_cluster` a check and one
`DELETE`; neither removed the server's `server_reconnect` or the cluster's `cluster_join` row of the unified
`otps` table (`otps` is polymorphic, `(otp_type, subject_id)`, so no foreign key can point at it), and a
failure halfway left the server half deleted. Each is now ONE statement, a `WITH ... DELETE` in the manner of
`ISSUE_LICENSE_SQL` (no `BEGIN`: the pool's one connection is shared by every task and a transaction would
capture the statements of others). `DELETE_SERVER_SQL` removes the events of the server's incidents, the
incidents, the server's `server_reconnect` code and the server's row, in the order the handler always used;
`DELETE_CLUSTER_SQL` removes the cluster's `cluster_join` code and the cluster's row. An error at any step, a
cascade step included, undoes the others: nothing is deleted. The guards, the 404 / 403 answers, the 409 of a
cluster that still has servers, the 204 and the cleanup of the in-process store are unchanged; the swagger
file is unchanged. The two best-effort deletes of `enrollment_otps` and `server_certificates` are not part of it: the
tables exist nowhere in this repository's schema and a missing table would fail the one statement (the guarded
best-effort delete that remains for databases built by the old .NET migrations is described under LEGACY TABLE
below). The
snapshots `clusters_servers/delete_server_as_owner_cascades_to_its_dependents` and
`delete_cluster_as_owner_cascades_to_its_dependents` flipped on purpose (the unified `otps` probe went
`1 -> 1` to `1 -> 0`, nothing else changed) and their `PINNED_QUESTIONABLE` entry is now the record of the fix.
Tests: the plain test `server_and_cluster_delete_are_one_statement_each_and_the_handlers_have_no_second_write`;
the database tests `a_server_delete_removes_its_reconnect_code_and_leaves_every_other_row` and
`a_cluster_delete_removes_its_join_code_and_leaves_every_other_row` (the same subject under another type,
other subjects and an unknown type survive, the refused calls write nothing) and
`a_failing_step_of_a_server_or_cluster_delete_leaves_nothing_deleted` (a trigger raising on each table of the
statement and on a cascade table in turn: the 500 and every table byte for byte as before; without the
triggers the calls work).

QA of VEZHA-68 (`a_delete_that_meets_a_running_delete_of_the_same_row_waits_and_then_deletes_nothing`,
`two_deletes_of_one_server_or_one_cluster_at_once_never_end_in_a_500`): a server or a cluster that is gone
between the guard and the statement (or taken by a delete that is still running) makes the statement delete 0 rows
and no error (the second statement waits for the row lock of the first, then finds nothing), so the handler answers
the 204 it always answered; two deletes at once end as one 204 and one 204 or 404, never a 500. Known and left alone
(as before VEZHA-68): `incidents.server_id` has no foreign key, so an incident row inserted for the server by another
task after the statement's snapshot stays behind (the old handler's separate statements had the same window).

LEGACY TABLE (VEZHA-68; QA found the risk, TL closed it): the legacy tables `enrollment_otps` and
`server_certificates` do not exist in this repository's schema script (`BUSINESS_SCHEMA_SQL`), the agent or the
`stack/` files, but the retired .NET codebase (`src/Vezha.Infrastructure/Data/Migrations/20240101000000_InitialCreate.cs`,
removed by commit 51b9617a, and the Rust schema script of the same time used `CREATE TABLE IF NOT EXISTS` and
`ADD COLUMN IF NOT EXISTS`) created them, which is why the old handler deleted from them with the errors ignored. A
database that was created by those migrations and never rebuilt still holds them (the code still carries fallbacks
for other tables of that schema: `cluster_access_grants`, `customers`, `users`; whether production was ever built
that way cannot be read from the repository, so the safe course was taken). `server_certificates.server_id` has
`ON DELETE CASCADE`, so it is harmless. `enrollment_otps.server_id` is a plain foreign key to `servers` (no ON
DELETE action) and `enrollment_otps.cluster_id` cascades: on such a database a server that still has an
`enrollment_otps` row whose `server_id` is set would FAIL the one statement (a 500, nothing deleted). So
`delete_server` calls `delete_legacy_enrollment_otps` before the statement: a probe
(`to_regclass('enrollment_otps') IS NOT NULL`) and, only when the table is there,
`DELETE FROM enrollment_otps WHERE server_id = $1`, best effort (an error is logged and ignored, as the old handler
ignored it) and OUTSIDE the one statement (a missing table cannot be part of it). The all-or-nothing guarantee
therefore covers every table this repository's schema owns; the legacy table is the one documented exception (the
Rust code never reads it, so losing one of its rows when the statement then fails changes nothing). On a Rust-only
database the cost is one probe. The test `a_server_delete_on_a_database_with_the_legacy_enrollment_otps_table_still_works`
creates both legacy tables in the old shape, proves that the one statement alone is refused by the foreign key, then
that the route deletes the server and only that server's legacy rows. Optional read-only check of production:
`SELECT to_regclass('public.enrollment_otps'), to_regclass('public.server_certificates');`.

### Join redeem: one statement spends the code and makes the server (VEZHA-166)

`JoinWithOtp` used to check the code, insert the server, delete the code and issue the trial licence as
separate statements, so two joins with one code could both pass the check and both make a server.
`redeem_join_otp` (grpc_modes.rs) is ONE statement: a CTE whose `DELETE ... RETURNING` claims the stored code
(cluster, code text, the expiry the check used), then the server, its trial licence and the licence's
assignment are inserted FROM the claim. Concurrent redeems queue on the code's row and the later ones find it
gone and write nothing (one connection, several, several replicas); no transaction is opened (the pool's one
connection is shared by every task). All or nothing by construction: an error or a killed connection at any
step undoes the claim too (no server, no licence, the code unspent), and nothing is retried after a closed
connection (VEZHA-231). A join that lost the race, or whose code was replaced or expired since the check, gets
the refusal of a used code and counts as a failure of its peer (VEZHA-165/230). The statement locks the
cluster's row (`FOR KEY SHARE`) before the code's, the order of a cluster deletion, so the two never form a
lock cycle (the first version took the code first and Postgres ended the cycle after 1 s by aborting the
join). The statement has a variant without the five `servers` columns the schema script adds (a hand-altered
database only), atomic and race-proof as well. The server's `hostname` and `os` are the VEZHA-169 sanitised
values. Known and recorded: the owner is read before the code check, not inside the statement (a window of
milliseconds); a commit whose answer is lost leaves the server with its licence unreachable, and the retry is
refused as a used code (as before). Tests: DB tier in `grpc_ingress_tests.rs` (deterministic interleaving with
a table lock, five replicas, eight concurrent joins, lost race counted, replaced or expired code, failure
injected at each insert, QA stress tests with `VEZHA166_QA_ROUNDS`, killed connection, unique violation,
legacy columns, the cluster-deletion lock order) and `grpc_ingress_tests/hello_text_db_tests.rs` (the
sanitised os and hostname reach the redeem).

### The free trial: once per customer, for one server (VEZHA-164)

**Decision (an ORCHESTRATOR DEFAULT pending the owner's veto; the owner answered "no preference" to the
question, so this is reversible and nobody has confirmed it).** Before: every `JoinWithOtp` minted a
30-day Total licence for the cluster owner and assigned it, with no limit on servers per cluster or
licences per owner, and a deleted server left its licence behind: enrolling, deleting and enrolling
again was an unlimited supply of free Total licences (13 in the test of VEZHA-49). Now:

* the trial is **per customer** (the cluster's owner) and minted **at most once**: a join mints it only
  when the owner has no licence marked `is_trial`, past or present, in any state (a trial of a deleted
  server, or a soft-deleted trial, counts);
* it is **bound to one server**: it is assigned to the first server only, and the attach statement of
  the web route (`ASSIGN_LICENSE_SQL`) refuses to put a trial on a second server while another server
  holds it (answered like an unknown licence);
* every later join of the customer creates the server (and its `AgentEnroll` audit row) and **no
  licence**: the server is unlicensed until an Admin issues a licence, like any server without one;
* deleting the server that holds the trial gives **no new trial** (the licence row stays);
* a reconnect join is not a join and is unaffected; two customers each get their own trial.

**Enforced in the redeem statement.** `redeem_join_otp_sql` (the single `WITH` statement of VEZHA-166)
inserts the licence `FROM new_server WHERE NOT EXISTS (SELECT 1 FROM licenses WHERE customer_id = owner
AND is_trial) ON CONFLICT DO NOTHING`; the assignment follows the licence, the audit row is written
from the server alone (a join without a trial is still a join) and the statement returns
`(server_id, license_id, assignment_id)` with the last two NULL when no trial was minted. The step reads
and inserts licence rows only: it takes no lock on the cluster or the code, so the lock order pinned by
VEZHA-167 (the cluster's `FOR KEY SHARE` before the code's row) is untouched.

**Schema change (the idempotent start-up SQL, `BUSINESS_SCHEMA_SQL`, no data touched):**

```sql
ALTER TABLE licenses ADD COLUMN IF NOT EXISTS is_trial BOOLEAN NOT NULL DEFAULT FALSE;
CREATE UNIQUE INDEX IF NOT EXISTS idx_licenses_one_trial_per_customer ON licenses (customer_id) WHERE is_trial;
```

The partial unique index is the race backstop: of two joins of one customer that race, both see no trial
in their snapshot, the second one's licence insert meets the first one's row and `ON CONFLICT DO NOTHING`
makes it mint nothing; its server is created without a trial and nothing fails
(`the_loser_of_a_trial_race_enrols_without_a_trial_and_never_errors` holds the first trial uncommitted,
`parallel_first_joins_of_one_customer_mint_exactly_one_trial` runs eight joins of one customer over four
connections, three rounds).

**Old trials are NOT marked.** No rule tells a trial minted by the join before the column existed from an
admin's licence with exactly the same fields (Total, one month, 30 days, created by the customer), so no
existing row is touched (`is_trial` defaults to FALSE) and nothing is guessed. Consequence: a customer
whose trials were minted before this change can still get ONE more trial on its next join (that one is
marked), after which the rule holds. Existing trials stay as they are.

**DEPLOY IMPACT (owner note).** (1) Servers that join after the customer's first no longer get a licence,
so since the VEZHA-160 ingest gate their telemetry is neither stored nor published until an Admin
licenses them (they are admitted, registered and visible, and the agent is told it is unlicensed).
Customers who enrolled several servers and relied on each one's free trial will see that at their next
enrolment. (2) A customer who deletes its servers and enrols again gets no new trial. (3) The
`licenses` table gets one column and one index at the next start-up (a brief lock for the `ALTER`; with
`DEFAULT FALSE` no table rewrite). If the index cannot be created (a start-up racing another one) a
warning is logged and the statement's `NOT EXISTS` still limits the trial, only the race backstop is
missing until the next start-up.

**How to revert (if the owner vetoes).** Restore the licence insert of `redeem_join_otp_sql` to
`SELECT ... FROM new_server` with no `WHERE NOT EXISTS` / `ON CONFLICT` / `is_trial`, the audit `FROM
claimed, new_server, new_assignment` and the final `SELECT id FROM new_assignment`, and drop the guard
of `ASSIGN_LICENSE_SQL`. Then `DROP INDEX idx_licenses_one_trial_per_customer` by hand (the column may
stay: it is inert). To change the rule instead (a trial per server, or a limit of N), change the
`NOT EXISTS` predicate and the index together; the index is per customer by design.

Tests (all in `grpc_ingress_tests.rs`, database tier): `a_customer_gets_one_free_trial_only_whatever_the_joins_and_the_deletions`
(first join 30-day Total trial assigned to that server, eleven more joins mint nothing and are audited,
every server and the trial deleted and still none, a second customer gets its own, a reconnect mints
none), `parallel_first_joins_of_one_customer_mint_exactly_one_trial`,
`the_loser_of_a_trial_race_enrols_without_a_trial_and_never_errors` (also: the index refuses a second
trial of one customer, an admin's licence is never limited) and
`a_trial_licence_cannot_be_attached_to_a_second_server_while_the_first_holds_it`.
**Pins flipped by this change:** `every_join_issues_a_free_thirty_day_total_licence_and_nothing_limits_the_servers`
(13 free licences, replaced by the first of the tests above; its row of the findings table is now LOW
with what is left), plus the per-join licence expectations of the tests that join one owner more than
once (listed in the commit message).

#### BERSERK stage 2: coverage and planted failures of the trial rule (VEZHA-164)

Stage 2 of BERSERK RUN 1 (group 2). The written surface is `redeem_join_otp_sql` and the
trial-log lines of `redeem_join_otp` (the schema script and `ASSIGN_LICENSE_SQL` are SQL text:
line coverage cannot see them, the planted failures below are their measure). Measured with
`cargo-llvm-cov` 0.9.2 (source-based, the 1.100.0 toolchain's `llvm-cov`; stable rustc has no
branch instrumentation here, so BRANCHES ARE NOT MEASURED: LLVM region coverage is the nearest
proxy and is reported instead) over the test binary of the DB tier, filtered to the ticket's
tests plus the existing redeem fault tests:

| | lines | regions | functions |
|---|---|---|---|
| before this stage | 16/16 | 17/21 | 2/2 |
| after | 16/16 | 17/21 | 2/2 |

The four uncovered regions are not on a branch of the trial rule (not analysed one by one). The
number did not move because the first run's tests already walked every written line; the owed
part of this ticket was never line coverage but the planted failures and the missing sites:

* Added (`grpc_ingress_tests/berserk_s2g2_tests.rs`, DB tier): `an_owner_with_an_old_unmarked_trial_gets_one_more_marked_trial_and_then_none`
  (old-trial path: pins the documented hole), `the_legacy_column_variant_mints_at_most_one_trial_per_customer`
  (`full_columns = false`), `without_the_unique_index_the_statement_alone_mints_one_trial_and_the_startup_restores_the_index`,
  `the_startup_script_survives_two_marked_trials_of_one_customer_and_the_join_adds_none` (the
  `EXCEPTION` branch of the index `DO` block, measured by behaviour: it finishes, no row changes,
  the index stays absent, the join mints no third trial). And over the real route
  (`berserk_s2g2_tests.rs`): `a_trial_licence_is_refused_to_a_second_server_over_the_route_while_the_first_holds_it`
  (owner, cluster Admin, platform admin: 404 `0x00080039`, no assignment row, no audit row; the
  holder itself may take it again; an unmarked licence is never held back; a closed holder frees it).
* Planted failures (throwaway build with `S2G2_MUT` run-time switches, nothing committed; each
  mutation was made, the named tests went red, the mutation was removed):
  `164_attach` (the trial clause removed from `ASSIGN_LICENSE_SQL`, at the route's call site) -> the
  new route test red, while the existing `a_trial_licence_cannot_be_attached_to_a_second_server_while_the_first_holds_it`
  stayed GREEN (it runs the constant itself, not the route: the owed "no HTTP route test" was a real gap);
  `164_notexists` (`WHERE NOT EXISTS` removed from the licence insert) -> ONLY the two new
  index-less tests red (every older test stays green: with the unique index in place `ON CONFLICT
  DO NOTHING` does the same job, the clause matters only when the index is missing);
  `164_noconflict` (`ON CONFLICT DO NOTHING` removed) -> `parallel_first_joins_of_one_customer_mint_exactly_one_trial`
  and `the_loser_of_a_trial_race_enrols_without_a_trial_and_never_errors` red;
  `164_unmarked` (`is_trial` written FALSE) -> six tests red (the old one-trial test, both race
  tests, three new); static: `CREATE INDEX` instead of `CREATE UNIQUE INDEX` -> both race tests and
  the two new index tests red.
* No production change. Finding: the `NOT EXISTS` is redundant with the index while the index
  exists (defence in depth, kept); only the new tests can tell it from nothing.
* STILL OWES: the whole DB tier and the other join-heavy files (ingest_mode, hello_text, retry)
  were not re-run by this stage; the forced-race test still sleeps 800 ms; the start-up lock and
  duration of the new column and index are unmeasured; the audit-from-the-server-alone clause is
  not mutated; branch coverage proper needs a nightly `-Cinstrument-coverage` branch mode.

### Enrolment: the spent code leaves both tables, three calls write an audit row (VEZHA-167)

The web routes write a join or reconnect code to its legacy table AND to the unified `otps` table; the
redemption used to delete only the legacy row, so a spent code stayed in `otps`. Now the same single statement
deletes the unified row too (`otp_type = 'cluster_join'` and the cluster, or `'server_reconnect'` and the server;
no other row is matched, no transaction is opened), and each successful `JoinWithOtp`, `ReconnectWithOtp` and
`MintCert` writes ONE `audit_log` row in that statement (`AgentEnroll`, `AgentReconnect`, `AgentCertMint`):
actor type `Agent` with the server as the actor (`actor_id` is NOT NULL), the server's cluster, resource `Server`,
and a metadata of exactly `{serverId, clusterId}`, never a code, a token or a secret. The row is read FROM the
claim, the assignment or the updated server row, so it exists if and only if the redemption (or the store of the
identity secret) happened: a refused attempt writes none, and a failing audit insert fails the statement (the code
stays unspent, the secret is not stored and the token comes back, the policy of the audit CTEs of VEZHA-106). The
agent's hello writes no row. The audit list route shows the rows as they are (the frontend colours unknown actions
by default, so no label map changed). Tests: `grpc_ingress_tests/enrolment_audit_tests.rs` (a full enrolment, the
unrelated codes that survive, refusals that write nothing, a planted fault on `audit_log` for each call, a mint whose
secret cannot be stored) and the re-recorded `enrollment_persisted_rows`, `enrollment_join_matrix` and
`enrollment_reconnect_matrix` snapshots.

QA (VEZHA-167). Three findings were settled on the branch. (1) The action names are `AgentEnroll`,
`AgentReconnect` and `AgentCertMint` (the first version had them in the past tense): every action that was
already written is an imperative or a bare noun (`TerminalOpen`, `JoinOtpGenerate`, `ReconnectOtpGenerate`,
`ServerMetricsClear`, `CreateAlertRule`, `AcknowledgeIncident`), none is a past tense, and the names of rows
that exist cannot be changed cheaply later. (2) The audit row's foreign key needs the cluster's row, which a
cluster deletion locks first before it cascades to the servers and the codes; the reconnect and the mint took
the code's (or the server's) row first and the cluster's second, so a deletion of the cluster that met one of
them waited for a lock cycle that Postgres ended after 1 s by aborting one of the two (found by
`a_reconnect_that_meets_a_cluster_deletion_takes_the_cluster_lock_first_and_no_cycle_forms` and its mint pair;
the join's claim already locked the cluster first). The reconnect's two deletes and the mint's update now lock
the cluster's row first (`FOR KEY SHARE` in an uncorrelated sub-select, the trick of the join's claim). (3) An
audit table that rejects the row (a trigger, a CHECK constraint, a NOT NULL column the insert does not fill)
answers the one generic database failure and nothing is spent or stored
(`an_audit_table_that_rejects_the_row_by_constraint_answers_the_uniform_failure`,
`a_mint_audit_failure_by_constraint_gives_the_token_back_and_stores_no_secret`). The unified delete is tied to
the claim (`a_join_that_lost_its_code_to_a_new_mint_deletes_no_unified_row_and_writes_no_row`) and eight
parallel joins with one code make one server and one row. Owner notes: the reconnect redemption is NOT
claim-gated, and it was not before this ticket (the check only compares; the legacy row was deleted by an
unconditional `DELETE` afterwards), so parallel reconnects with one code can all succeed, each with its own
bootstrap token and its own `AgentReconnect` row (the rows are the successes:
`parallel_reconnects_with_one_code_write_one_row_per_success`); making the reconnect claim-gated like the join
is a separate change. The agent's hello writes no row.

TL review (VEZHA-167). The lock order of the three statements was checked against the deletions of VEZHA-68:
cluster, then server, then codes everywhere; a cluster deletion locks the cluster first (the main `DELETE`
runs before its unused CTE), a server deletion locks the server, deletes the unified `server_reconnect` row and
reaches the per-table code only by cascade at the end of its statement. The reconnect's two deletes take the
unified row first and the per-table row second (the executor runs unused data-modifying steps in the REVERSE of
their order in the text, so `spent_unified`, written second, runs first), so a reconnect that meets a server
deletion forms no cycle: `a_reconnect_that_meets_a_server_deletion_forms_no_lock_cycle` plays the deletion's
steps one by one and fails when the two steps are swapped (planted). The audit insert inside the redemption's
statement is accepted as the policy: the agent sees the one fixed database failure, a wrong or expired code is
refused before any write, and an enrolment that cannot be recorded is not made (the same choice as the audit
CTEs of the web writes, VEZHA-106). Planted failures run on a copy: the claim condition removed from
`spent_unified`, and the three audit inserts writing nothing, each fail the tests named for them.

### Owner standing: the agent side refuses an owner who is out (VEZHA-163)

`JoinWithOtp`, `ReconnectWithOtp`, `MintCert`, the agent hello and the 30 s refresh of a live stream used to
ignore the account of the cluster's owner, so a blocked, deleted or paused customer's servers could still
enrol (each join also minted a 30-day trial licence), reconnect and stream. `owner_standing.rs` holds the ONE
statement over `app_users` (`deleted_at`, `blocked_at`, `platform_paused`) and the ONE classification
(deleted, then blocked, then paused, then missing); the HTTP side's `read_account_standing` calls it and
behaved as before (403 `0x00010016` deleted, 403 `0x00010017` blocked, `platform_paused` ignored; since VEZHA-91 it refuses a paused non-admin too, see "A paused user is refused by the HTTP API"), and the
agent side lets only an `Active` owner through. Nothing is cached: an owner who is restored passes the next
call with no manual step, the refused code unspent.

Where the gate sits (each a single early call, `grpc_modes.rs`): the join and the reconnect inside the code-check
closure BEFORE the attempt is taken (so after VEZHA-166 the gate only reads, and the redeem keeps its own lock
order); the hello after the identity proof and before the `UPDATE servers` write; `MintCert` after the token is
spent and before anything is signed; the live stream's refresh through the owner columns of the policy
statement it already runs (no second query, `owner_` prefixed columns). The answers reveal no owner state: the
join and the reconnect answer exactly like a wrong code (`[0x000C0002]` / `[0x000C0003]`, byte for byte), the
hello answers `CLUSTER_DISABLED` ("Cluster disabled", the same for every state), `MintCert` answers like an
unknown token (`[0x000C0004]`). A failing owner lookup fails closed (`[0x000C000D]`); on a live stream a failed
refresh keeps the stream (a blip of the database must not drop every agent), while a new stream's hello still
fails closed. The one warning per refusal is rate limited (the `WarnThrottle` of VEZHA-213, one line per 60 s
with the count held back).

**Owner decision (recorded, not changed): a user-level pause is now a full cut-off for agents.** Spec BR-014 gives
`app_users.platform_paused` no meaning; `PUT /api/platform-admin/users/{id}/pause` sets it and nothing read it
before this change (no UI control, no HTTP route looks at it). The "pause means ingest only" behaviour is the
PER-SERVER `servers.platform_paused` (ingest IGNORE with reason PLATFORM_PAUSED, the agent stays connected),
which this change does not touch. The agent side now treats a paused OWNER like a blocked one: join, reconnect,
mint, hello and the live stream are refused. (The HTTP side let a paused user in until VEZHA-91, see "A paused user is refused by the HTTP API".) If the owner wants a
user-level pause to be ingest only, or not to count, it is a one-line change of `OwnerState::may_run_agents`.

Recorded and left: (1) a refusal for the owner counts as a failed code guess of the peer (VEZHA-165/230): after
the owner is restored the peer may stay throttled for up to 600 s from its first failure. It was kept on purpose:
counting is what bounds the unauthenticated database work per peer (an uncounted refusal would let one peer
flood the owner lookup of a blocked owner's cluster without limit), and the harm is bounded by the code's own
life, because a blocked owner cannot mint a new code on the HTTP side and an old code lives 10 minutes; the
refused answer is byte-identical either way. (2) The owner is read before the code check and not inside the
redeem statement: an owner blocked in the milliseconds between the two still completes that one join; the
hello and the 30 s refresh stop that agent. (3) A live stream is cut at the next 30 s refresh, so up to 30 s of
frames can still arrive after a block. (4) A fielded agent whose owner is out retries every 5 s without backoff
(about 3 queries per 5 s per agent). Tests: `src/owner_gate_tests.rs` (database tier and plain: every state for
join, reconnect, hello, mint and the live stream, nothing consumed or created on refusal, restored owner, fail
closed, byte-identical refusals, a join race, source pins); four snapshots of suite 6 (`enrollment_join_matrix`,
`enrollment_reconnect_matrix`, `handshake_matrix`, `enrollment_mint_matrix`) were re-recorded.

### A paused user is refused by the HTTP API (VEZHA-91)

**Decision: an orchestrator default of berserk run 1 (rulebook 0.22), PENDING THE OWNER'S VETO.** Until VEZHA-91
`PUT /api/platform-admin/users/{id}/pause` stored `app_users.platform_paused` and the HTTP request path never read it
(the VEZHA-46 characterization pinned "a paused user still gets 200"; the agent side has refused a paused OWNER since
VEZHA-163). The meaning chosen: a paused user is REFUSED by the HTTP API like a blocked account, with its own code.

| What | Answer |
|---|---|
| a paused non-admin, any authenticated route (the REST routes and the dashboard, terminal, VNC, docker-exec and SSE sockets, all behind `require_user_from_token`) | 403 `0x00010029` `account has been paused`, the same text for every user and route |
| `GET /api/auth/me` | 200 (`require_user_allowing_paused`), so that the frontend can show the paused state; blocked and deleted are still refused there |
| sign-in family: login, code exchange, refresh (cookie and body) | pass for a paused user (`reject_if_blocked_or_deleted`, `PausedRule::Allow`): a paused user must still be able to sign in to reach `/me` |
| a platform admin with the flag | never refused by it (the STORED `is_admin` of the same `app_users` row, read in the same statement as the standing) |
| an open WebSocket / SSE session of a user paused mid-session | ended at the next 60 s watchdog tick, like a blocked one (`ask_the_session_gates` asks `PausedRule::Refuse`) |
| precedence | deleted, then blocked, then paused (the shared `owner_standing` classification) |
| unpause (`PUT .../pause` with `false`) | takes effect on the user's next request: the standing is read by id on every request, there is no cache |
| gRPC / agent paths | unchanged by this decision (checked by reading: they use `owner_standing` on the OWNER of a cluster, which has refused a paused owner since VEZHA-163; no gRPC path reads the user's flag through `read_account_standing`) |
| swagger | unchanged: the document names the account refusals nowhere (the blocked and deleted 403s `0x00010017` / `0x00010016` are not in it either, only route-specific 403 texts are), so the paused one follows them; not re-recorded (pin 100751 B, sha256 `77007a05ba15c09d9203703e42efdc8c359c90554d1b4cf170c16faa8dccb383`) |

Where: `read_account_standing(state, user_id, PausedRule)` in `main.rs`; the code `0x00010029` (next
free code of the auth family, listed in `NOT_A_ROLE_GATE` of `role_refusal_log_tests.rs`) and `ACCOUNT_PAUSED_MESSAGE`. The paused check is a third arm next to the deleted and
blocked ones; no new query. In the in-memory (no business database) mode there is no standing lookup, so nothing is
refused there (as for blocked and deleted).

**Pins flipped deliberately** (VEZHA-46, `http_characterization_admin_tests.rs`): the dedicated test
`a_paused_user_can_still_use_the_api` is now
`a_paused_user_is_refused_except_for_the_identity_read_and_an_unpaused_one_is_let_in_again`; the `PINNED_QUESTIONABLE`
entry "a paused user is not refused" is removed (it is no longer a questionable pin). No snapshot row changed: the
snapshots pin the admin's PUT answer and no case calls a route as a paused user. New database-tier tests in the same
file: `a_platform_admin_with_the_pause_flag_is_not_refused` and `a_blocked_paused_user_still_reads_as_blocked`.

**How to revert** (if the owner vetoes): in `read_account_standing` delete the `PlatformPaused if paused == Refuse`
arm (or make `require_user_from_token` call `reject_if_blocked_or_deleted` again, which is `PausedRule::Allow`), delete
`reject_if_blocked_deleted_or_paused`, `require_user_allowing_paused` (use `require_user` in `auth_me`) and the message
constant, the `NOT_A_ROLE_GATE` line, and flip the three database tests back (the first to "a paused user still gets 200", the other two removed).
If the owner wants a different meaning (for example a pause that only stops ingest), the single switch is the
`PausedRule` each caller passes; the agent side's `OwnerState::may_run_agents` is independent.

#### BERSERK stage 2 (VEZHA-91): coverage, owed tests, planted failures

Stage 2 of berserk run 1, group 1 (a dev agent; tests only, **no production change**; findings in the agent's report,
no tickets). The tests of stage 2 for VEZHA-91, 88, 84, 146 and 80 live in
`http_characterization_admin_tests/s2_vezha{91,88,84,146,80}.rs` and `http_characterization_streaming_tests/berserk_s2_g1.rs`.

**How coverage was measured (rulebook 702.1).** `cargo-llvm-cov 0.9.2` (source-based, `llvm-tools-preview`, rustc
1.100.0) in the container; the "before" run is the whole plain tier of `vezha-backend` (1530 tests) plus 431 DB tests
filtered to the suites that touch these surfaces (`http_characterization_admin_tests`, `..._streaming_tests`,
`ws_session_recheck_tests`, `ws_platform_admin_recheck_tests`, `terminal_audit_tests`, `server_role_gate_tests`,
`auth_tests`, `auth_db_outage_tests`, `platform_admin_`, `owner_gate_tests`, `role_refusal`, `live_session_count_tests`,
`ws_origin_tests`, `auth_admin_sync`, `auth_first`); the "after" run adds the new tests. Each ticket's written surface is
the set of whole functions named in its section (every copy, closure and async body), taken from the JSON export: `lines`
are the instrumented lines of those functions, `regions` the code regions (stable rustc has no branch coverage: every
`if` / `match` arm / `?` / `&&` operand is a region, so regions stand in for branches), `functions` the source functions
(copies merged; a region or function counts as covered when any instantiation ran). The helper script is not committed.

**VEZHA-91 surface**: `read_account_standing`, `in_memory_account_standing`, `reject_if_blocked_deleted_or_paused`,
`reject_if_blocked_or_deleted`, `require_user_allowing_paused`, `require_user_from_token`, `auth_me`.
**Before and after are the same**: lines 100/106, regions 121/131, functions 17/18. The stage-1 tests (the in-memory
decision table of `auth_db_outage_tests`, the three tests of the admin suite) already ran every line that can be reached;
what the debt asked for was ASSERTIONS the measurement cannot see (the table on the database path, the watchdog, the
sockets, the sign-in family), which the planted failures below prove. The 6 uncovered lines are the defensive 404 of `auth_me` (the
store lacks a user that has just been authenticated: a race only) and the arguments of the two `warn!` calls of the
503 paths of `read_account_standing`.

Tests added (`s2_vezha91.rs`, `berserk_s2_g1.rs`; all DB tier):

| Test | What it pins |
|---|---|
| `the_database_standing_follows_the_decision_table_of_the_paused_rule` | the table of `auth_db_outage_tests` on the database path: 9 standings (active, blocked, deleted, both, paused, paused admin, blocked+paused, deleted+paused, blocked admin) x both rules and both wrappers, the fixed text of the paused refusal, a missing row is no verdict |
| `a_standing_that_cannot_be_read_refuses_with_the_fixed_503_under_either_rule` | the standing statement failing (column renamed in the test's own database): 503 `0x00010028` under both rules and both wrappers |
| `the_identity_read_refuses_a_deleted_user_and_deleted_wins_over_paused` | `GET /api/auth/me` of a deleted user (and deleted+paused) is `0x00010016`; a paused-only user reads its identity |
| `the_watchdog_ends_the_session_of_a_user_paused_mid_session_and_keeps_an_admin` | `session_tick`: a paused owner's tunnel and stream end, an unpause keeps them, a paused platform admin keeps its dashboard and tunnel |
| `the_sign_in_family_lets_a_paused_user_in_and_the_next_request_is_refused` | login, code exchange, refresh and refresh-cookie answer 200 with cookies for a paused user; the next ordinary request is `0x00010029`, `/api/auth/me` is 200 |
| `a_paused_user_is_refused_on_every_authenticated_route_but_the_identity_read` | every route of the router inventory as the paused owner: each route that answers 401 anonymously and looks at the bearer answers `0x00010029` (or the extractor's 400/415/422 for a malformed body), `/api/auth/me` is the one 200; at least 60 routes are asserted |
| `a_paused_user_is_refused_before_every_socket_upgrade_and_an_admin_with_the_flag_is_not` (streaming) | dashboard, terminal, VNC and docker-exec handshakes and the SSE stream answer `0x00010029` for a paused owner; a paused platform admin still opens its dashboard; the unpaused owner's terminal opens again |

Planted failures (the production line changed on purpose, a test went red, the line restored): `GET /api/auth/me`
through `require_user` (paused refused there too) -> `the_identity_read_refuses_a_deleted_user...`,
`the_sign_in_family_lets_a_paused_user_in...`, `a_paused_user_is_refused_on_every_authenticated_route...`; the watchdog
asking `PausedRule::Allow` -> `the_watchdog_ends_the_session_of_a_user_paused_mid_session...`; the in-memory paused arm
disabled -> `auth_db_outage_tests::in_memory_standing_comes_from_the_store...` and `::in_memory_mode_refuses_blocked_deleted_and_paused_users_through_the_router`
(stage-1 tests; the in-memory path is pinned there). The two planted failures the debt comment named, run together in one
build with the VNC-gate removal of VEZHA-146 and the reorder of VEZHA-80: the paused arm of the database standing never
fires (`if false && ...`) and `require_user_from_token` reverted to the sign-in rule -> red:
`the_database_standing_follows_the_decision_table...`, `the_watchdog_ends_the_session...`,
`the_sign_in_family_lets_a_paused_user_in...`, `a_paused_user_is_refused_on_every_authenticated_route...` and
`berserk_s2_g1::a_paused_user_is_refused_before_every_socket_upgrade...` (the red tests are those of the two mutations
together; they were not run one at a time). The admin exemption (`!standing.is_admin`) was NOT mutated on its own: it is
asserted by the `paused admin` row of the table and by `a_platform_admin_with_the_pause_flag_is_not_refused` (stage 1),
without a run proving that the table row alone goes red.

**Still owes**: the arguments of the two `warn!` calls (lines 5872-5874 and 5888-5889 of `main.rs`: their closures run,
only the argument expressions are reported uncovered, also with a global capture subscriber installed; not explained) and
the defensive 404 named above, so 100% of lines and regions of the surface is NOT reached; the frontend cannot show the paused state (`AuthMeResponse` has no `platformPaused`: follow-up inside this
ticket's settlement); `require_user_allowing_paused` still duplicates the body of `require_user_from_token` (drift, not
unified); no QA/TL review; TESTING.md headline counts are not updated.

### A platform admin cannot block, delete or re-role another platform admin (VEZHA-88)

**Decision: an orchestrator default of berserk run 1 (rulebook 0.22), PENDING THE OWNER'S VETO.** Until VEZHA-88 the
only guard on `POST customers/{id}/block`, `DELETE customers/{id}` and `PUT users/{id}/role` was "not yourself" (VEZHA-46
pinned that any platform admin can block, delete or demote another one). The meaning chosen:

| What | Answer |
|---|---|
| block, delete, or any role change (demote OR re-promote) of ANOTHER platform admin | 403 `0x00080042` `cannot block, delete or change the role of another platform admin`; nothing changes (no row, no Keycloak call) |
| self-block, self-delete | unchanged: 400 `0x00080020` / `0x00080025` (checked first) |
| self-demotion | unchanged: 400 `0x0008001D`; re-promoting yourself stays 200 (no change of state) |
| unblock of another platform admin | allowed (recovery of an admin blocked before this change, or by the identity provider's side) |
| block, delete, role change of a NON-admin (and promoting one) | unchanged |
| unknown or deleted target | unchanged 404 (the guard treats an absent target as "not an admin") |
| an account that is a platform admin only through the stored flag | cannot be demoted from the API at all (refused as above); only the identity provider's claim can change it (VEZHA-84: the next request of that user syncs the flag from the verified claim) |

Where: `target_is_platform_admin(state, target)` and `refuse_if_target_is_platform_admin` in `main.rs` (one helper, three
callers), the constants `PEER_ADMIN_REFUSED_CODE` / `PEER_ADMIN_REFUSED_TEXT`. "Is a platform admin" = the STORED flag
(`app_users.is_admin`, read by id) OR the in-memory mirror of it; the target's token claim is not available to another
admin's request, it reaches the stored flag when the target's own request syncs it (VEZHA-213). A database that cannot answer is an
error (fail closed, never "not an admin"). The three UPDATE statements also carry the condition themselves
(`is_admin = FALSE`; for the role route `is_admin = FALSE OR id = <caller>`), so an admin promoted between the check and
the write is not changed; the no-row path re-asks the helper to choose 403 or 404.
Swagger: unchanged (the document lists no per-route errors for these routes; pin 100751 B, sha256
`77007a05ba15c09d9203703e42efdc8c359c90554d1b4cf170c16faa8dccb383`).

**Pins flipped deliberately** (VEZHA-46, `http_characterization_admin_tests.rs`, snapshots `platform_admin/`): renamed and
re-recorded `block_another_platform_admin_is_allowed` -> `..._is_refused` (204 -> 403, blocked users 1 -> 1, no Keycloak
call), `delete_another_platform_admin_is_allowed` -> `..._is_refused` (204 -> 403, deleted users 1 -> 1, no Keycloak call),
`update_user_role_demotes_another_platform_admin` -> `..._is_refused` (200 -> 403, admins 2 -> 2); new
`update_user_role_re_promoting_another_platform_admin_is_refused` and `unblock_another_platform_admin_is_allowed`; the
`PINNED_QUESTIONABLE` row naming the three old cases is reworded to the new decision. No other snapshot row moved
(the matrices target non-admin users).

**How to revert** (if the owner vetoes): delete the three `refuse_if_target_is_platform_admin` calls (block, delete,
role), the `is_admin = FALSE` / `(is_admin = FALSE OR id = $3)` conditions and the no-row re-check in the same handlers
(keep `$3` out of the parameter list), delete the helper pair and the two constants, flip the three refused snapshots back
(rename to `..._is_allowed`, re-record with `VEZHA_UPDATE_SNAPSHOTS=1 VEZHA_CASE=another_platform_admin`), delete the two
new cases, and restore the `PINNED_QUESTIONABLE` text. If the owner wants a narrower rule (for example "never the LAST admin"),
the single switch is the helper: count `app_users WHERE is_admin` there instead of reading the target's flag.

#### BERSERK stage 2 (VEZHA-88): coverage, owed tests, planted failures

Stage 2 of berserk run 1, group 1 (tests only; no production change). Surface: `target_is_platform_admin`,
`refuse_if_target_is_platform_admin` and the guard lines inside the three handlers (the `refuse_if_target...` calls,
the `AND is_admin = FALSE` clauses and the `0x00080042` answers). **Before**: lines 38/40, regions 55/69, functions
6/7. **After**: lines 40/40, regions 66/69, functions 7/7.

Tests added (`http_characterization_admin_tests/s2_vezha88.rs`):

| Test | Tier | What it pins |
|---|---|---|
| `in_memory_a_peer_admin_is_refused_on_block_delete_and_role_and_nothing_reaches_keycloak` | plain | the in-memory path: role (both directions), block and delete of a peer admin are 403 `0x00080042` with the fixed text and no Keycloak call; a non-admin target keeps its `DB required` answers (block, unblock, delete); the self-actions keep their 400s |
| `the_peer_admin_check_reads_the_row_and_the_mirror_and_fails_closed` | DB | the stored flag and its in-memory mirror each decide "admin"; a deleted user is nobody's peer; an unknown one is not an admin; a failed read of the role (column renamed in the test's own database) is an ERROR, never "not an admin" |
| `a_promotion_between_the_check_and_the_write_is_refused_and_the_row_stays` | DB | the race branch for block, delete and role (also VEZHA-80 / VEZHA-84): a promotion that lands while the Keycloak call is parked is caught by the `AND is_admin = FALSE` clause, the handler asks the guard again and answers 403, the row is not blocked / deleted / re-roled |
| `a_refused_admin_carries_on_and_a_stale_admin_flag_decides_until_the_next_sync` | DB | a refused block / delete leaves the peer untouched and signed in; the documented residue: an IdP-only admin not yet synced into `app_users.is_admin` CAN still be blocked (204), one whose claim synced the flag is refused |

Planted failures: the in-memory mirror check disabled -> `in_memory_a_peer_admin_is_refused...`; the read error treated
as "not an admin" (`.unwrap_or(None)`) -> `the_peer_admin_check_reads_the_row_and_the_mirror_and_fails_closed`; the
`AND is_admin = FALSE` removed from the block UPDATE -> `a_promotion_between_the_check_and_the_write_is_refused...`.

**Still owes**: no source pin for the `AND is_admin = FALSE` lines (the race test is the behavioural proof for block,
delete and role); 3 uncovered regions (`pool.get().await?` error arms); "last admin" is still not handled (the switch is
named above); the unused `_by_token` argument of the streaming tests is drift; the code `0x00080042` collision check
against parallel branches belongs to the merge; frontend not checked.

### The cluster of a deleted customer is refused to its members (VEZHA-81)

**Decision: an orchestrator default of berserk run 1 (rulebook 0.22), PENDING THE OWNER'S VETO.** `DELETE
/api/platform-admin/customers/{id}` is a tombstone (`app_users.deleted_at`): the owner's clusters, servers, licences,
assignments, members and OTPs all stay (VEZHA-46 pinned clusters 3 -> 3, servers 3 -> 3) and, until VEZHA-81, the
members of such a cluster kept using it under an owner who could no longer sign in. The meaning chosen: deleting a
customer BLOCKS ACCESS to what it owned; it does not cascade.

| What | Answer |
|---|---|
| a member (Admin, Manager, Viewer), a legacy grant holder, or the (deleted) owner itself, of a cluster whose OWNER is deleted | as if they had no membership: the route's own non-member answer (same status, code, text and content type as an outsider's; nothing says why), on every cluster-scoped route family (clusters, servers, alerts, members, invitations, incidents, audit, streams, process favorites) and on the `/api/prometheus` list |
| a platform admin | unchanged: full access (inspection, licence work) |
| a BLOCKED or platform-paused owner | unchanged (blocked stays as today; only `Deleted` hides a cluster) |
| agents and servers of such a cluster | already refused by `owner_standing` since VEZHA-163 (join, reconnect, hello, the 30 s refresh of a live stream): verified by reading `grpc_modes.rs`, no change there |
| rows | nothing is deleted, changed or transferred: the access change writes nothing (the delete snapshot rows stay clusters 3 -> 3, servers 3 -> 3) |
| restore | clearing `deleted_at` restores the access with the very next request (no cache of ours; the reads are per request) |

Where (ONE rule, central): `OwnerState::hides_cluster_from_members` in `owner_standing.rs` (true for `Deleted` only); its
three forms are the readers the membership helpers share: `owner_standing::cluster_hidden_from_caller(client, cluster, is_admin)`
(database), `cluster_owner_hidden_in_store` (in-memory store, `main.rs`) and the SQL macro
`owner_standing::cluster_visible_to_members_sql!("$n")` (statements that have `clusters` as `c`; `$n` is the caller's
admin flag, the exemption). `get_caller_cluster_role_db` reads the owner's standing in the SAME statement as the owner id
(one query, as before) and returns `None` for everybody but a platform admin; `get_caller_cluster_role_mem`,
`has_cluster_access_db`, `has_cluster_access`, `get_member_role_db`, `has_cluster_membership_with` (every `verify_server_*`
gate and the WebSocket watchdog), `list_clusters`, `get_cluster`, `update_cluster` (the Admin-member branch),
`get_cluster_my_role` and the prometheus list ask it too. A failed standing read is an error under `Surface` and "no
access" under `Deny` (fail closed). No route has a copy of the condition.

**Pins flipped deliberately:** VEZHA-46 `a_deleted_customers_clusters_stay_usable_for_their_members` (a Viewer got 200 and 2
servers from the deleted owner's cluster) became `a_deleted_customers_clusters_are_refused_to_their_members_and_kept_for_a_platform_admin`
(every member role gets the outsider's answer on 14 route families, the cluster is gone from the member's `GET clusters`,
the platform admin still gets 200 on all of them, the rows are counted before and after, a restore brings the members
back, a blocked owner changes nothing); the `PINNED_QUESTIONABLE` row of `delete_customer_that_owns_clusters_leaves_them_behind`
is reworded. No snapshot row moved (the delete case shows rows, which do not change). Swagger unchanged: pin 100751 B,
sha256 `77007a05ba15c09d9203703e42efdc8c359c90554d1b4cf170c16faa8dccb383`. The VEZHA-45 snapshots use a live owner, so none
of them shows the old behaviour.

**Proof:** `cluster_owner_deleted_tests.rs` (plain: the rule, the in-memory path through five owner states, and the SOURCE GUARD
`cluster_access_is_decided_only_by_the_central_helpers`: every function of `main.rs` that reads membership is on a list, the
deciders must ask the owner's standing, and `every_cluster_route_handler_reaches_the_central_resolver` walks the route
inventory; database: every helper for Admin / Manager / Viewer / grant holder / platform admin / outsider / the owner across
active, blocked, deleted, restored, deleted again, with and without the grants table, rows counted, and the SQL form against the Rust form).
A planted mutation (`if owner_hides_cluster && false`) fails the database helper test and the HTTP test.

**Owner notes (NOT done here):** NO cascade and NO ownership transfer: a deleted customer's clusters, servers and licences
stay as rows, reachable only by a platform admin; whether a delete should instead cascade, transfer the cluster to a
member, or refuse while the customer owns a cluster is the owner's decision (VEZHA-81 asked for it). Notifications and
alert evaluation of such a cluster are untouched (`alert_eval::target_may_be_notified` is the recipient rule, not a
caller's access); an invitation to such a cluster can still be accepted (the member row is added and then refused like
any other); there is no restore route (the platform admin's customer routes cannot clear `deleted_at`): a restore is a
schema-level change by an operator.

**How to revert** (if the owner vetoes): make `OwnerState::hides_cluster_from_members` return `false` (every helper
follows: the macro, the Rust reads and the in-memory path all ask the one rule) and flip the two tests
(`a_deleted_customers_clusters_are_refused_...` back to the old pin, `cluster_owner_deleted_tests.rs` deleted); to remove
the code as well, delete the owner-standing reads from the helpers named above and the SQL macro uses, and restore the
old `PINNED_QUESTIONABLE` text. No data or schema migration is involved either way.

#### BERSERK stage 2: coverage and planted failures of the deleted-owner rule (VEZHA-81)

Stage 2 of BERSERK RUN 1 (group 2). Written surface: the lines the ticket added in
`owner_standing.rs` (the rule, the SQL macro, `cluster_hidden_from_caller`) and its hunks of
`main.rs` (`list_clusters`, `get_cluster`, `update_cluster`, the prometheus user list,
`get_cluster_my_role`, `has_cluster_access_db`, `get_member_role_db`, the in-memory store helpers,
`get_caller_cluster_role_db`/`_mem`, `has_cluster_membership_with`): 141 instrumented lines.
Method as under VEZHA-164 (lines and LLVM regions, branches not measured); filter: the clusters
suite, `cluster_owner_deleted_tests`, the admin HTTP test, `ws_session_recheck_tests`, the
session/outage fault tests and the new tests (211 + 22 tests, all green).

| | lines | regions | functions |
|---|---|---|---|
| before this stage | 124/141 (87.9%) | 159/201 (79.1%) | 18/26 |
| after | 132/141 (93.6%) | 170/201 (84.6%) | 19/26 |

What is still uncovered is only the `map_err` closures of the statements that read the owner's
standing or the membership (`update_cluster` 2, `get_cluster_my_role`, `has_cluster_access_db`,
`get_member_role_db`, `get_caller_cluster_role_db` 3): each needs a fault planted on that one
statement (the same fault harness as the redeem tests). The 100% floor is NOT reached; those nine
lines are owed (listed under STILL OWES). The functions column counts closure instances: the
seven uncalled ones are those closures.

* Added (`berserk_s2g2_tests.rs`, DB tier unless noted): `a_deleted_owners_cluster_refuses_the_write_routes_of_its_members_and_writes_nothing`
  (12 write routes: member add / change / remove, invitation, generate-otp, server PUT / pause,
  reconnect-otp, rule / group / favorite create, licence assign: a cluster Admin and a Manager get
  the outsider's bytes after the delete, and nothing is written; the control shows the same
  routes work for the cluster Admin before), `a_grant_holder_of_a_deleted_owners_cluster_is_refused_like_an_outsider_over_http`
  (the grants table created, 10 routes, the holder works before the delete and reads the
  outsider's answer after, restore brings it back at once), `a_deleted_owners_servers_leave_the_prometheus_scrape_of_a_member`
  (the macro of the prometheus user list, with the metrics stand-in; the platform admin keeps
  them), and the plain-tier `in_memory_the_rule_routes_and_my_role_follow_the_ownership_and_deleted_owner_rules`
  (in-memory HTTP: my-role `0x00020038`, the list; shared with VEZHA-125).
* Planted failures (throwaway run-time switches in a build that is not committed; each mutation
  was made, the named tests went red, it was removed): `81_has_access` (`has_cluster_access_db`)
  -> 5 tests red (the helper tests, the admin HTTP test, both new HTTP tests); `81_member_role`
  (`get_member_role_db`) -> 3; `81_central` (`get_caller_cluster_role_db`) -> 6 (including
  `ws_session_recheck_tests::db_the_historical_gate_and_the_recheck_that_cuts_its_stream_agree`);
  `81_membership` (`has_cluster_membership_with`, the websocket watchdog's and `verify_server_*`'s
  gate) -> 4 tests (the 2 helper DB tests and the 2 `ws_session_recheck_tests` case tables); `81_rule` (`hides_cluster_from_members`
  false) -> 9; `81_my_role` -> ONE test (the admin HTTP test); `81_update` (`update_cluster`'s
  Admin-member branch) -> ONE test (the same); `81_admin_exempt` (a platform admin no longer
  exempt) -> ONE test (the same); `81_mem` (`cluster_owner_hidden_in_store`) -> ONE test (the
  existing in-memory helper test; the new in-memory HTTP test was written after that build and was
  not run against this mutant). Static mutation of the SQL macro (the NOT EXISTS body made FALSE)
  -> the admin HTTP test, both resolver DB tests, the new holder and prometheus tests and
  `the_sql_form_of_the_rule_names_the_same_mark_and_takes_the_admin_exemption` red. So four
  helpers are single points: one test stands between each of them and a silent regression.
* The slow test `role_refusal_qa_tests::ten_thousand_probes_of_one_route_log_a_bounded_number_of_lines`:
  RE-RUN AND CAUSE. Unmodified, on a host that was not quiet (load average 9 to 14 on 24 cores:
  other agents were running), it was still running after 6 minutes and was stopped. The cause is
  the test, not the rule: `call` mints a token for every request and `jsonwebtoken` with the
  `rust_crypto` feature signs RS256 (RSA-2048) in pure Rust, about a tenth of a second per
  signature in a debug build, so the 10 000 probes spent their time signing (the same cost shows in
  the new write-route test: about 70 requests take seconds). The probed route reads the owner's
  standing in the statement that already read the owner, so VEZHA-81 added no round trip to it.
  Changed (test only, `role_refusal_qa_tests.rs`): the token is minted once and the loop issues the
  requests through `TestApp::fetch`. Result on the same non-quiet host (load average 9 to 11):
  PASSES in 69.5 s, `10 000 probes in 69.1s: 20 lines, 8713 reported suppressed, 1267 pending`
  (20 + 8713 + 1267 = 10 000, the bound holds), about 7 ms per request. A quiet-host figure is
  still to be taken (the host was never quiet during this stage).
* No production change.
* STILL OWES: the nine uncovered error-closure lines above (fault tests, one per statement);
  GET `/api/alert-rules` still lists a member's own rules of a deleted owner's cluster (owner
  decision, untouched); streaming / websocket routes with a deleted owner are tested at helper
  level only (the watchdog's gate is mutated above, the routes' own wiring is not); the OTP mint
  and rule/favorite writes are covered by the new write-route test, not by a per-route matrix;
  no cache test for "restore works at once" beyond the one request after the update; the
  `get_cluster_my_role` / `update_cluster` inline owner and member reads remain next to
  `get_caller_cluster_role_db` (drift); mutants for the invitation accept path and for
  `alert_eval::target_may_be_notified` (by design untouched) were not made.

### The platform-admin role is driven in Keycloak (VEZHA-84)

**Decision: an orchestrator default of berserk run 1 (rulebook 0.22), PENDING THE OWNER'S VETO.** The platform-admin role
is owned by the identity provider: the `platform-admin` realm role in the token's `realm_access.roles` is verified at
every request and overwrites `app_users.is_admin` (VEZHA-213). Until VEZHA-84 `PUT /api/platform-admin/users/{id}/role`
stored the flag only, answered 200, and the target's next request undid it (the promoted user stayed 403; VEZHA-46 pinned
it). The route must not pretend, so it now drives Keycloak.

**Which branch, and why (branch A, "drive Keycloak").** Evidence: the admin client (`get_keycloak_admin_token`,
`keycloak_set_user_enabled`, `keycloak_delete_user`) had no role-mapping call, but adding it is small (one function,
`keycloak_set_platform_admin_role`: `GET /admin/realms/{realm}/roles/platform-admin` for the role's id, then `POST`
(grant) or `DELETE` (remove) `/admin/realms/{realm}/users/{id}/role-mappings/realm`), the user id is the `app_users.id`
(the Keycloak `sub`, as block / unblock / delete already use it), and it is fully testable against the existing OIDC /
Keycloak stub (two routes and one `AdminMode` variant added to `oidc_stub.rs`). The role name is the literal that
`verify_admin_role` already reads (`platform-admin`; it is NOT configurable by an env today, so no new env was added;
`PLATFORM_ADMIN_REALM_ROLE` is the one constant of the new code).

| What | Answer |
|---|---|
| self-demotion | unchanged: 400 `0x0008001D` (first, no Keycloak call) |
| another platform admin, either way | unchanged (VEZHA-88): 403 `0x00080042`, no Keycloak call, nothing stored |
| unknown or deleted user | unchanged 404 (`0x0008001E`, in memory `0x0008001F`), checked BEFORE Keycloak is asked anything |
| grant / remove succeeds in Keycloak | the flag is stored, 200 with the user (as before) |
| Keycloak fails (token endpoint 500/401 or unreachable: `0x00010001` / `0x00010002`; role lookup, role mapping, unknown user in Keycloak, answer without an id: 500 `0x00010030`..`0x00010035`, text `identity provider unavailable` / `failed to update user in identity provider`) | the existing identity-provider failure answer (500); NOTHING is stored (no database-first state, unlike block / unblock / delete, VEZHA-80) |
| a Keycloak 404 for the user | a failure here (block / unblock / delete treat it as success because the Vezha side is authoritative there; the role is not Vezha's to hold) |
| re-promoting yourself | unchanged 200, but now needs Keycloak to answer (the grant is idempotent there) |

Concurrency: role changes in one process are serialised (`ROLE_CHANGE_LOCK`) so the VEZHA-88 check, the Keycloak calls and
the store are one step against another role change; the UPDATE keeps its own `(is_admin = FALSE OR id = <caller>)`
condition. The connection is not held across the Keycloak calls (VEZHA-97 style). Response bodies of Keycloak are not
logged. Both storage paths (database and in memory) drive Keycloak: the in-memory path syncs the flag from the claim too.

**The residue, stated plainly:** the token claim stays the truth. An access token issued BEFORE the change still carries
the old claim, so the target's requests with it flip the stored flag back (a promoted user stays 403) until the token is
refreshed (the access token lifetime of the realm). `a_token_issued_before_a_role_change_still_decides_until_it_is_refreshed`
pins that; `a_role_change_is_made_in_keycloak_and_a_failure_there_stores_nothing` shows a token issued after the change
keeping the flag. Not covered here: a role change made in Keycloak's own console (it syncs at the user's next request, as
before), and a failure between the Keycloak call and the store (Keycloak is then ahead; the flag follows at the user's next
request).

Swagger / proto: unchanged (the document lists no per-route errors for the route; pin 100751 B, sha256
`77007a05ba15c09d9203703e42efdc8c359c90554d1b4cf170c16faa8dccb383`).

**Pins flipped deliberately** (VEZHA-46, `http_characterization_admin_tests.rs`, snapshots `platform_admin/`):
`a_role_change_is_overwritten_by_the_next_request_of_that_user` (the misleading success) is renamed
`a_token_issued_before_a_role_change_still_decides_until_it_is_refreshed` (same observation, now the stated residue) and
`a_role_change_is_made_in_keycloak_and_a_failure_there_stores_nothing` is new; the `PINNED_QUESTIONABLE` row "looks like a
bug" is reworded to the residue; every `update_user_role_*` case now sets `.kc(AdminMode::Ok)` so its snapshot shows the
Keycloak calls (token, role lookup, role mapping for the success cases; none for the refusals): `update_user_role_promotes_a_user`,
`..._promotes_a_blocked_user`, `..._re_promoting_yourself_is_accepted` (calls added); `..._demotes_another_platform_admin_is_refused`,
`..._re_promoting_another_platform_admin_is_refused`, `..._cannot_demote_yourself`, `..._unknown_user`,
`..._as_cluster_owner_is_denied` (header line and "(none)" calls added, the answers unchanged); new cases
`update_user_role_removes_the_role_of_a_user` and six `update_user_role_keycloak_*_and_nothing_is_stored` failure cases.

**How to revert** (if the owner vetoes driving Keycloak; the alternative is branch B, a fixed answer "the platform-admin role
is managed by the identity provider" for every call): drop the existence read, the `ROLE_CHANGE_LOCK` and the two Keycloak
lines from `update_user_role` (the stores stay as they were), delete `keycloak_set_platform_admin_role` and
`PLATFORM_ADMIN_REALM_ROLE`, remove the `.kc(...)` of the role cases and the new failure cases, re-record the snapshots, rename
the dedicated test back and restore the `PINNED_QUESTIONABLE` text. The two stub routes and `AdminMode::RoleMappingStatus` are
harmless to leave.

#### BERSERK stage 2 (VEZHA-84): coverage, owed tests, planted failures

Stage 2 of berserk run 1, group 1 (tests only; no production change). Surface: `keycloak_set_platform_admin_role`
and `update_user_role` (whole functions). **Before**: lines 121/144, regions 121/166, functions 7/13. **After**:
lines 137/144, regions 143/166, functions 10/13.

Tests added (`http_characterization_admin_tests/s2_vezha84.rs`; all plain tier, no database needed). The role calls are
driven against a one-shot local HTTP server (`one_shot`), because the identity-provider stub cannot answer a malformed
body or drop a connection at a chosen call:

| Test | What it pins |
|---|---|
| `every_failure_of_the_role_calls_has_its_own_code_and_text` | `0x00010030..35` by what failed (lookup transport / status / not JSON / no id, mapping transport / status), grant and removal, always 500 with the fixed texts; the log names what failed and never a response body |
| `the_role_is_granted_with_a_post_and_removed_with_a_delete_of_the_looked_up_mapping` | the two calls, both with the admin bearer, the second a POST (grant) or DELETE (remove) of `[{id, name}]` with the id of the lookup |
| `the_admin_token_uses_the_service_account_grant_when_one_is_configured` | the debt "service-account grant untested": client-credentials to the realm's token endpoint, the password grant to the master realm without service credentials |
| `in_memory_the_role_is_changed_in_keycloak_first_and_a_failure_stores_nothing` | the in-memory success (promote, demote), a Keycloak failure stores nothing, an unknown user is 404 `0x0008001F` before any Keycloak call |
| `role_changes_are_serialised_one_after_the_other` | `ROLE_CHANGE_LOCK`: with the first change parked in its token call, a second change on another user makes no Keycloak call; after the release both complete |

Planted failures: a grant that is always a POST -> `the_role_is_granted_with_a_post...`,
`in_memory_the_role_is_changed...`; the Keycloak result ignored (`.await.ok()`) ->
`in_memory_the_role_is_changed_in_keycloak_first...`; the lock removed -> `role_changes_are_serialised...`; a changed
code (`0x00010032` -> `0x00010033`) -> `every_failure_of_the_role_calls...`.

**Still owes**: 23 uncovered regions: the `pool.get().await?` and `db_error` arms of the database path, and the arguments
of `error!` calls in the role calls (reported uncovered although the log lines are emitted: the test reads them from
the capture; the reason is not explained); the second in-memory 404 `0x0008001F` (the user disappears between the check
and the store, a race); a role change made in Keycloak's console and the multi-process lock stay untested by design;
`verify_admin_role` still has its own `platform-admin` literal (unify at settlement); frontend/docs outside this file
still unchecked.

### Customer block / unblock / delete ask Keycloak first (VEZHA-80)

**Decision: an orchestrator default of berserk run 1 (rulebook 0.22), PENDING THE OWNER'S VETO.** Block, unblock and delete
of a customer used to UPDATE `app_users` first and call Keycloak after (no transaction, no compensation). When Keycloak failed
the answer was a 500 and the row was already changed; a retried delete answered 404, so the Keycloak account of a tombstoned
customer could never be removed through the API (VEZHA-46 pinned it). They now run IDENTITY PROVIDER FIRST, DATABASE SECOND,
the order VEZHA-84 uses for the role.

| What | Answer |
|---|---|
| guards: yourself (400 `0x00080020` / `0x00080025`), another platform admin (403 `0x00080042`, VEZHA-88, block and delete), unknown or deleted customer (404 `0x00080022` / `0x00080024` / `0x00080027`) | unchanged, in front, NO Keycloak call (a plain read decides the 404; the connection is given back before Keycloak, VEZHA-97) |
| Keycloak succeeds (a Keycloak 404 for the user still counts as success) | the row is written (`blocked_at` / cleared / `deleted_at`), 204, same final rows, same two Keycloak calls (token, then `PUT enabled` / `DELETE`) |
| Keycloak fails (token endpoint 500/401, user call 500, unreachable: `0x00010001` / `0x00010002`, `0x0001000C` (block / unblock), `0x0001000E` (delete) ...) | the existing identity-provider failure answer (500, same codes), and NOTHING in the database changes: a retry works, and a failed delete can be retried until it completes (no 404 on the retry) |
| no business database | unchanged: 500 `DB required` before anything else (these three routes have no in-memory path; the in-memory store is only evicted after a delete, which now also happens after the Keycloak call and the row) |

Concurrency: the three handlers take a per-customer in-process lock (`CUSTOMER_ACTION_LOCKS`, `lock_customer_action`, the
pattern of `ROLE_CHANGE_LOCK` but one lock per customer id, dropped from the map when nobody holds or waits for it) before
the guards, so two calls on one customer cannot interleave between the Keycloak call and the write: two deletes at once are a
204 and a 404 that made no Keycloak call. Other customers are not held up.

**The residue, stated plainly:** there is still no transaction across the two systems. If the process dies (or the write
fails) between the Keycloak call and the UPDATE, Keycloak is AHEAD of the database (the user disabled / enabled / deleted
there, the row unchanged): the next try of the same operation brings the database along (Keycloak answers success again, or
404, which counts as success). The lock is per process: two backend replicas can still interleave (unchanged from before, and
the statements are idempotent). The write keeps its own conditions (`deleted_at IS NULL`, `is_admin = FALSE` for block and
delete): an admin promotion that lands between the read and the write (outside this lock) gives the 403 / 404 AFTER Keycloak
was asked. Response bodies of Keycloak are not logged (unchanged).

Swagger / proto: unchanged (pin 100751 B, sha256 `77007a05ba15c09d9203703e42efdc8c359c90554d1b4cf170c16faa8dccb383`).

**Pins flipped deliberately** (`http_characterization_admin_tests.rs`, snapshots `platform_admin/`): the database lines of the
twelve failure snapshots no longer show the row changed ("blocked users 1 -> 2" etc. are now "1 -> 1"; the Keycloak calls and
the answers are unchanged). Block: `block_customer_keycloak_token_endpoint_fails_and_the_row_stays_unblocked` (token 500),
`block_customer_keycloak_refuses_the_admin_credentials` (token 401),
`block_customer_keycloak_user_call_fails_and_the_row_stays_unblocked` (user call 500), `block_customer_keycloak_is_unreachable`.
Unblock: `unblock_customer_keycloak_token_endpoint_fails` (500), `unblock_customer_keycloak_refuses_the_admin_credentials` (401),
`unblock_customer_keycloak_user_call_fails_and_the_row_stays_blocked` (500), `unblock_customer_keycloak_is_unreachable`.
Delete: `delete_customer_keycloak_token_endpoint_fails_and_the_row_stays_live` (500),
`delete_customer_keycloak_refuses_the_admin_credentials` (401), `delete_customer_keycloak_user_call_fails_and_the_row_stays_live`
(500), `delete_customer_keycloak_is_unreachable`. Five of these cases were renamed (their old names said "after the row is
blocked / tombstoned / unblocked"). The `*_does_not_know_the_user` snapshots (Keycloak 404) are unchanged. The `PINNED_QUESTIONABLE`
row "looks like a bug" is rewritten to the residue. The VEZHA-97 tests changed with the order: the plain-tier scan now requires
the handler's one `pool.get()` AFTER the Keycloak call (and the lock before it), and the three parked-call tests assert the row
is NOT yet written while Keycloak is parked and written after the release. Two older VEZHA-89 tests also pinned the old order and
flipped: `a_repeated_block_meets_a_failing_keycloak_like_a_first_block_and_keeps_the_first_time` (the first block of the other
customer is now NOT written when Keycloak fails; it is written after a Keycloak 404) and case (a) of
`a_block_and_the_writer_it_waits_for_leave_a_coherent_row` (a customer deleted between the read and the write by an outside
session is now the 404 AFTER the two Keycloak calls, no longer before them; the row is not blocked). `AdminMode` changes in
`oidc_stub.rs`: `set_admin_mode` to anything but `Unreachable` makes the stub accept connections again (a retry after an
unreachable provider on the same app). New tests:
`a_customer_action_that_fails_in_keycloak_changes_nothing_and_its_retry_completes` (3 operations x 4 failure modes, then the
retry; a delete then answers 404), `a_keycloak_404_still_lets_the_database_follow_for_block_unblock_and_delete`,
`the_customer_action_guards_make_no_keycloak_call`, `two_deletes_of_one_customer_at_once_call_keycloak_once` (database tier) and
`the_customer_action_lock_is_per_customer_and_cleans_up` (plain tier).

**How to revert** (if the owner vetoes the order): in `admin_block_customer`, `admin_unblock_customer` and
`admin_delete_customer` move the UPDATE block back in front of `get_keycloak_admin_token` (and drop `customer_is_actionable`,
`lock_customer_action`, `CUSTOMER_ACTION_LOCKS`, `CustomerActionGuard`), restore the three-line `PINNED_QUESTIONABLE` text of
VEZHA-80 and the VEZHA-97 scan / parked-test assertions, re-record the twelve failure snapshots, rename the five cases back and
delete the five new tests above.

#### BERSERK stage 2 (VEZHA-80): coverage, owed tests, planted failures

Stage 2 of berserk run 1, group 1 (tests only; no production change). Surface: `lock_customer_action`,
`CustomerActionGuard::drop`, `customer_is_actionable`, `admin_block_customer`, `admin_unblock_customer`,
`admin_delete_customer` (whole functions; the peer-admin lines inside them are also counted under VEZHA-88).
**Before**: lines 153/161, regions 183/220, functions 11/17. **After**: lines 157/161, regions 200/220, functions 14/17.

Tests added (`http_characterization_admin_tests/s2_vezha80.rs`; the promotion-between-read-and-write race of block and
delete is `s2_vezha88::a_promotion_between_the_check_and_the_write_is_refused_and_the_row_stays`):

| Test | Tier | What it pins |
|---|---|---|
| `a_block_and_an_unblock_of_one_customer_run_one_after_the_other` | DB | the per-target lock: with the block parked in its Keycloak token call the unblock of the same customer makes no Keycloak call and does not finish; after the release the Keycloak order is disable, enable and the row ends unblocked |
| `a_database_write_that_fails_after_keycloak_answered_changes_nothing_and_the_retry_completes` | DB | block, unblock and delete with the WRITE refused by a constraint in the test's own database: a 5xx, Keycloak was asked first, the row is as it was, the retry (constraint dropped) answers 204 and writes |
| `the_lock_entry_of_a_customer_stays_while_another_caller_waits_and_goes_when_nobody_does` | plain | the `Arc::strong_count <= 3` clean-up: with a waiter queued the map entry stays (a third caller meets the same lock and waits), after the last user it goes |

Planted failures: the guard drop always removes the entry (`if true`) -> `the_lock_entry_of_a_customer_stays...`; the
block takes no lock -> `a_block_and_an_unblock_of_one_customer_run_one_after_the_other`.

The reorder (the block writes the row BEFORE it asks Keycloak), run in a later build together with mutations of VEZHA-91
and VEZHA-146, turned red the stage-1 `a_customer_action_that_fails_in_keycloak_changes_nothing_and_its_retry_completes`,
`a_database_write_that_fails_after_keycloak_answered_changes_nothing_and_the_retry_completes` (its "Keycloak was asked
first" assertion) and `a_promotion_between_the_check_and_the_write_is_refused_and_the_row_stays`; only the BLOCK handler
was reordered (unblock and delete are not covered by a reorder run).

**Still owes**: regions still uncovered are the `pool.get().await?` error arms and the read failure of `customer_is_actionable`
(`failed to read customer for ...`, needs a fault on a READ; a renamed column would break the admin's own sign-in; the
`DB required` arms of block, unblock and delete are pinned by the in-memory test of VEZHA-88); multi-replica case (the
lock is per process) untested by design; TL to confirm the `strong_count <= 3` clean-up (now pinned by the test above, not reviewed).

### The hub enforces the ingest mode (VEZHA-160)

The ingest mode (Active / Ignore, with the reasons licence expired, platform paused, geo blocked) used to be
only TOLD to the agent, in the Welcome and in every 30 s PolicyUpdate; the hub stored and published whatever
the stream sent. Now the hub records, per stream (`ingest_gate.rs`, bound to the stream's generation in the
hub), the same value it tells: the Welcome's at the hello and each PolicyUpdate's at the refresh
(`run_policy_loop` records it just before it sends the update). While the mode is not Active the telemetry of
that stream is dropped in `handle_agent_message`, before `store_telemetry` and before any Redis / NATS publish
(so it never reaches the alert evaluator or the metrics database either), and
`vezha_telemetry_ingest_mode_dropped_total{reason}` counts it (`reason` is `license_expired`, `platform_paused`,
`geo_blocked`, or `ignore_mode` for the server's own Ignore setting; the first reason the policy lists names
it). Heartbeats, events and command results of the stream are not touched. The stream stays open and is stored
again at the first refresh that says Active, with no reconnect. An Active stream is unchanged, and the metric
has no series until the first drop. A sample the ingress rules of VEZHA-172 already refuse is counted there,
not here.

Spec BR-013 / BR-014 already say the telemetry of an ignored server is dropped, so this needed no owner
decision. **Consequence to know: the telemetry of a server whose licence expired, that is paused, geo-blocked
or set to Ignore is no longer stored server-side** (the hub, Redis, NATS and the metrics database), where
before only a cooperating agent stopped sending it; the last sample the hub held before the mode changed stays
as the server's latest until the stream ends. Enforcement follows the 30 s refresh (the hello's value counts
until the first one).

Out of scope, recorded and left to the owner's policy decision: `IP_MISMATCH_REJECTED` is still never produced
(the owner's IP mismatch policy Reject / Ignore, and the server's pinned IP, are only told to the agent), and
`ip_stick_mode` is still never read; `IgnoreReason IP_MISMATCH` stays unused. Admission and commands are not
gated by the ingest mode. Tests: `src/grpc_ingress_tests/ingest_mode_tests.rs` (database tier: an Ignore stream
stores and publishes nothing and counts, the control Active stream moves no counter, one stream dropped under
two reasons and stored again after the refresh that says Active), `src/ingest_gate.rs` (plain: the mode and
reason mapping), `handshake_policy_refresh` (re-recorded: the paused stream's telemetry is dropped and stored
again after the resume).

QA of VEZHA-160 (owner notes and what was added). What the hub drops is exactly what it already tells:
`resolve_server_policy` says Ignore for a server with NO licence in force (reason licence expired, which
covers "never licensed", "ends yesterday", "assignment not begun" and "assignment deactivated"), so such a
server's telemetry is no longer stored either; a joined server is not in that state, because
`JoinWithOtp` issues the 30-day Total trial in the same statement as the server (proved end to end by
`a_freshly_joined_server_is_stored_from_its_first_sample`). **Owner decision, CLOSED for the user route by VEZHA-76
(berserk run 1, an orchestrator default, see "Licence assignment: no gap day (VEZHA-76)"):** the
user route that assigns a licence to a server (`assign_license_to_server`) deactivated the server's current
assignments with `deactivated_at = CURRENT_DATE` and activated the new one on `CURRENT_DATE + 1`, so a server that was
re-licensed that way was told Ignore (licence reason) for the day; the new one now activates on `CURRENT_DATE` and that
Ignore gap no longer exists for it. STILL OPEN: the server-issue route does the same release with the start date of its
request, so a future start leaves the same gap. Since VEZHA-160 the hub holds the agent to the ingest mode instead of
trusting it (the agent already stopped on it).
The last sample the hub held before the mode changed stays as the server's latest until the stream ends (a
refresh that says Ignore does not clear it). QA added: the gate of a stream is
never replaced by the gate of an OLDER generation (`register_relaying` awaits after it hands the generation
out, so the task of an older stream could bind its gate after the newer stream had bound its own, leaving
the newer stream with no gate, read as Active whatever its policy said); `ingest_gate_binding_tests.rs`
(plain: bind order, superseded stream, removal, no leak) and, in `ingest_mode_tests.rs` (database tier), the
no-licence server that is stored after a licence is assigned, the freshly joined server, and the reconnect
that starts from the mode of its own Welcome.

On deploy (TL review of VEZHA-160). No owner switch (feature flag) was added, on purpose: the agent of this
repository already stops sending telemetry when it is told Ignore (`agent/src/grpc/stream.rs`), so for a
current agent the hub now only holds it to what it already does; the change bites an agent that does not
comply (an old build, a modified or hostile one), which is what the slice is for. **What an owner will see on
the first deploy: every server whose licence is not in force that day (never licensed, which is typically a
server enrolled before the join issued a trial; ended; not begun; deactivated; owner not allowed to run
agents) has its telemetry no longer stored, from the first frame of a stream that starts after the new hub is
up (the Welcome's value) and, on a stream that stays connected, from its next 30 s refresh.** It no longer
reaches the hub's latest sample, Redis, NATS, the alert evaluator or the metrics database; heartbeats and
events still arrive, so the server still shows as connected. The last sample before the change stays as its
latest until the stream ends. Before deploying, list the servers that have no licence in force and are
expected to be monitored (the licence resolver's date test, `licence_resolver.rs`) and licence them; to undo
the enforcement the previous hub has to be redeployed.

### Hello refusals: one fixed text, one uniform answer (VEZHA-176)

Two things an unauthenticated peer used to be told by the AgentControl handshake.

1. A first message that cannot be decoded (not protobuf, truncated, over the 4 MiB limit, the wrong
   type) was answered `[0x000C0007] failed to read first message: <Debug of the tonic status>`: the
   decoder's words, the size it found, the limit, `details: []`, `metadata: MetadataMap {..}`. It is
   now `[0x000C0007] failed to read first message` (gRPC `Internal`, no details), whatever the
   shape. The cause goes to the server log (`WARN`, "the first message could not be read", field
   `grpc_code`) and nothing the peer sent: the decoder's own text holds values the peer chose, so
   only the gRPC code is logged. The scan of `db_outage_tests.rs` no longer has an entry for it.
2. A hello that does not prove an identity used to be refused with `SERVER_NOT_FOUND` and one of
   two texts (`Server not found` for an unknown id, `Identity proof required` for a server with a
   secret and a missing, stale or wrong proof), so "does this id exist, and is it enrolled?" was
   answerable. Now an unknown id, a missing proof, a stale or future timestamp, a proof that is
   not hex and a wrong HMAC are ONE Welcome, byte for byte: `REJECTED`, reason `INVALID_CERT`,
   text `[0x000C0016] identity verification failed (check the server id, the identity secret and
   the clock, or re-enrol the agent)`. The reason: of the four reasons the proto has it is the
   only one that does not say "no such server" and it is true of every case (the proof failed);
   the real agent (`agent/src/grpc/stream.rs`) does not branch on the reason, it logs
   `{reason:?} - {message}` and its reconnect loop retries, so what makes the answer actionable for
   an agent with a stale secret is the text (server id, secret, clock, re-enrol). The cause is
   logged (`WARN`, "rejecting Hello: identity not proven", fields `server_id` and `cause`, a fixed
   word); never a value of the hello. Still as before: `Invalid server_id` (not a UUID: nothing
   about existence), and the refusals AFTER a successful identity check (owner, licence, policy)
   are Welcome fields and Statuses that this change does not touch. A server WITHOUT a secret
   (legacy) is still admitted without a proof (TASK-039-A, pinned by `handshake_identity_matrix`
   and listed in `PINNED_QUESTIONABLE`): it is not a refusal, so there is no answer to make
   uniform, and a peer can still tell an admitted legacy id from the rest.

Timing: the id lookup and the secret lookup are now ONE query (`verify_hello_identity`; the former
`server_exists` query for every hello is gone, which was the larger difference between an unknown
id and a known one), and `check_identity_proof` computes the HMAC and compares with
`constant_time_eq` on EVERY branch with no early exit; an unknown id is checked against a fixed
dummy key (`UNKNOWN_SERVER_PROOF_KEY`), then refused whatever the result. No sleeps. The cause
reported is chosen after the work, in a fixed order. `now - timestamp` became `abs_diff` (a
timestamp of `i64::MIN` made the old subtraction overflow: a panic in a debug build).

Tests: `src/grpc_modes/hello_refusal_tests.rs` (plain tier: the decode shapes over the real ingress
server, the log without peer bytes, the causes, the uniform Welcome, a source scan that no branch
returns early, a COUNT of the proof work per branch, and a timing smoke test);
`every_identity_refusal_is_the_same_welcome_on_the_wire` and
`the_real_cause_of_an_identity_refusal_is_logged_with_the_server_id_only` in `grpc_ingress_tests.rs`
(DB tier). Re-recorded snapshots: `handshake_identity_matrix`, `handshake_matrix`,
`handshake_first_message_matrix`, and the header text of `handshake_licence_matrix`.

QA additions (VEZHA-176 QA):

* The structural guard counts instead of reading: `identity_mac` and `identity_compare` are the one
  place the proof's MAC is computed and compared, and a test seam (`grpc_modes::proof_work`, per
  thread, compiled only in tests) counts the calls and remembers the key.
  `every_branch_of_the_identity_check_computes_one_mac_and_makes_one_comparison` asserts, for 16
  branches (good proof,
  wrong, stale, future, `i64::MIN`/`MAX`, no fields, not hex, empty, truncated, huge fields, and
  the unknown-id variants), exactly one MAC under the caller's key and one comparison. The planted
  "HMAC skipped for an unknown id" used to pass the source scan (the call was still in the function);
  it now fails this test with `macs: 0`.
  `the_lookup_computes_the_proof_under_the_right_key_for_every_state_of_a_server` (DB tier) does
  the same for `verify_hello_identity` against the real
  database: the dummy key for an id that is not a server, the stored secret for a server with one,
  nothing for a server without one.
* The timing smoke test keeps taking rounds (at least 15, at most 400) until the fastest round of
  every case sits inside its band, so load only delays it and a branch that really does less work
  (0.2x to 0.5x) never gets inside. 20 runs under 8 busy loops: all green, 15 rounds each.
* `the_whole_wire_envelope_of_every_identity_refusal_is_the_same_and_as_fast` (DB tier): headers,
  Welcome bytes, the end of the stream and the trailers are the same for 10 refusals including
  hellos with 3.5 MiB of fields and a timestamp at `i64::MAX`; the median latency of an unknown id,
  a wrong proof, a stale proof and a hello without proof are within 0.95x to 1.0x on the real wire.
* `a_server_id_that_is_not_a_uuid_gets_one_answer_and_never_reaches_the_log` (DB tier): NUL,
  non-ASCII, an ANSI escape with a forged log line, a megabyte: one answer, none of it in the log.
* `a_mid_stream_read_failure_is_one_clean_log_line` (DB tier): the `?err` of `run_agent_loop` is
  tonic's `Debug` of the status; its text is the decoder's words with the message type and numbers,
  escaped by `Debug`, never a string the peer chose: one line, no control character.
* `an_unreadable_enrolment_request_gets_one_fixed_text_and_nothing_of_the_decoder` (plain tier):
  tonic decodes the request of a UNARY Enrollment method before the handler and answered with its
  own words (`failed to decode Protobuf message: JoinWithOtpRequest.otp: invalid string value`, `decoded
  message length too large: found N bytes, the limit is: 4194304 bytes`). A layer on the enrolment
  server (`scrub_decode_status`) keeps the gRPC code and sets `[0x000C0017] request could not be
  read`; our handlers' own texts are untouched
  (`the_decode_text_layer_leaves_the_texts_of_the_handlers_alone`, DB tier).

What an unauthenticated peer can still learn (not changed here): a hello for an id that is NOT a
UUID gets `Invalid server_id` (the format only); a hello for a server WITHOUT an identity secret is
ADMITTED (TASK-039-A, VEZHA-158), a hello for any other id (unknown, or a server with a secret and
no valid proof) is the uniform refusal. So the one oracle left is "this id is an existing server
with no secret", which is also what lets that id be taken over; it does not tell an unknown id from
an enrolled server any more. The other spellings of a UUID the parser accepts (simple, braced, URN,
upper case) reach the same server and give the same answer.

TL review (VEZHA-176 TL, merged onto the tip with VEZHA-163 and VEZHA-170):

* The refusal is the answer for EVERY identity failure and sits BEFORE the owner gate of VEZHA-163
  in `resolve_admission` (identity proof, then `server_owner_may_run_agents`, then the writes), so a
  blocked owner is told `CLUSTER_DISABLED` only after a proven (or legacy) identity and an unproven
  hello never reaches the gate. The owner-state refusals of join and reconnect are answers of the
  handlers (wrong-code text) and are not touched by the decode layer, which only rewrites a status
  that starts with tonic's own words. The admission deadline of VEZHA-170 wraps `resolve_admission`
  from outside: the proof counters of `grpc_modes::proof_work` are per thread and read inside the
  call, so the deadline does not change them.
* The one log line a stranger could repeat for free, a hello for an id that is not a server, is
  bounded by the `WarnThrottle` of VEZHA-213 (`log_identity_refusal`: one line per 60 s for the
  process, `similar_refusals_held_back` says how many it swallowed). The refusals of a real server
  keep one line each: the operator reads from them which agent has the wrong secret or clock, and
  they existed before this ticket. In a test process the window is zero (the suites share one log);
  `the_log_line_of_an_unknown_id_is_throttled_and_the_lines_of_real_servers_are_not` tests the
  throttle with its own throttle and window.
* The oracle that remains, a server WITHOUT an identity secret is admitted by its id alone, is
  VEZHA-158 and is recorded here only. Error codes `0x000C0007` (reused, one call site),
  `0x000C0016` and `0x000C0017` are unique on the merged tree (`0x000C0013` to `0x000C0015` belong
  to VEZHA-170).

### Hello of a server without an identity secret: slice A, and the owner note for slice B (VEZHA-158)

Slice A (this change, `verify_hello_identity`): a hello for a server whose `identity_secret` IS NULL
and that was NEVER seen (`servers.last_seen_at IS NULL`) is refused with the uniform
`identity_refusal()` (the one answer of VEZHA-176: no new oracle). It is checked like an unknown id
(the same single query, one MAC under the fixed dummy key, one comparison), and only the log tells
it apart: cause `no identity secret and never seen (enrolment not completed)`
(`IdentityCause::NoSecretNeverSeen`, bounded by the same `WarnThrottle` as the unknown-id line; no
proof, nonce or secret in the line). A NULL-secret server that HAS been seen keeps
`HelloIdentity::Legacy`; a server that completed MintCert has a secret and connects with its proof.
So the takeover by a bare UUID is closed for a server that never finished its enrolment
(JoinWithOtp done, MintCert not), and stays open for a legacy server in service until slice B.

The never-seen marker is `last_seen_at`, not `agent_version`: verified by grep that nothing sets
`servers.last_seen_at` before the first hello. Its only writers are the hello itself
(`resolve_admission`, AFTER `verify_hello_identity`) and the presence refresh of a stream that
already passed the identity check (`agent_frames.rs`); JoinWithOtp, MintCert, the reconnect OTP and
the migrations never write it (the column is added NULL).

Test seed: the world of `grpc_ingress_tests` stamps `last_seen_at` (2000-01-01) on every seeded
server WITHOUT a secret (a legacy server in service), so the hello tests that use a
bare id keep their admission; `reset_server_row` resets to the same marker (not NULL) and the
"stamped" reads count a row as stamped only when `last_seen_at` is after 2001. Tests:
`a_server_without_a_secret_that_was_never_seen_is_refused_like_a_wrong_proof` (never-seen row refused
with the answer of a wrong proof and of an unknown id, also with proof fields, nothing registered or
written, the log line with the distinct cause and without proof/nonce/secret; seen row admitted; the
production enrolment: JoinWithOtp alone refused, MintCert completed connects with its proof and a
bare id is refused),
`the_lookup_computes_the_proof_under_the_right_key_for_every_state_of_a_server` (the never-seen
row: `NoSecretNeverSeen`, one MAC under the dummy key; the seen row: `Legacy`, no MAC),
`a_legacy_server_id_alone_takes_over_the_commands` (the seen legacy server, still pinned) and, in
the plain tier,
`the_never_seen_no_secret_refusal_has_its_own_logged_cause_and_is_throttled`.

QA (VEZHA-158 QA) re-checked the marker over the whole tree (the backend, the REST routes, the
telemetry ingest, the enrolment and reconnect paths, the migrations and the seeds): the only
writers of `servers.last_seen_at` are the admitted hello and the presence refresh, as above; the
column and the hello's write of it arrived together (2026-04-14), and the identity secret later
(2026-05-01). The reconnect OTP does not say hello (`ReconnectWithOtp` and `MintCert` never call
`verify_hello_identity`), so it is the way back for every row this slice refuses (tested by
`a_never_seen_server_without_a_secret_is_recovered_by_a_reconnect_otp`, for a joined row whose
MintCert never completed and for a legacy row that never connected); the agent saves its config
only after MintCert (`agent/src/main.rs`, `Join`), so a joined row without a secret is not a
working agent that gets locked out. The residual lockout is a legacy server that has NOT connected
since 2026-04-14 (no `last_seen_at`) and has no secret: from the deploy of this slice its hello is
refused until a reconnect OTP is redeemed. OWNER, READ-ONLY, in production, the rows this slice
newly refuses:

    SELECT count(*) FROM servers WHERE identity_secret IS NULL AND last_seen_at IS NULL;

(each one that runs an agent needs a reconnect OTP, or the owner accepts that it stays cut off;
the count also includes rows that never ran an agent at all, such as an abandoned enrolment, which
need nothing; the query of slice B below counts these and the legacy servers in service together).
TL verdict (VEZHA-158 TL): slice A is safe to deploy without the owner's switch and without waiting
for this count. Every legacy server that is in service has said hello since 2026-04-14 (a backend
restart makes every agent say hello again), so it is stamped and keeps `Legacy`; only a server that
has been silent for months and has no secret is cut off, and it has the way back above. The count is
worth running before the deploy so that an operator expects the few rows it shows, but nothing in
it blocks the slice. Also QA-added, same answer shape:
`a_never_seen_server_without_a_secret_answers_and_costs_like_an_unknown_id_for_every_hello_shape`
(ten hello shapes, bare, wrong, missing, malformed, oversized, stale and future proof fields: the
answer and the proof work equal those for an id that is not a server). A test that says hello with
a bare id for a server it seeds itself must seed `last_seen_at` too (`fake_agent.rs`
`app_with_server` did not and failed; fixed).

OWNER NOTE, slice B (NOT part of this change; needs the owner): reject EVERY hello of a NULL-secret
server (remove `HelloIdentity::Legacy`) and backfill the secrets by a reconnect OTP (the agent's
reconnect path runs MintCert, which writes the secret) before the cut. It cannot be decided by an
agent, because it depends on production data that agents must not touch. Before anything is done
the OWNER runs, READ-ONLY, in production:

    SELECT count(*) FROM servers WHERE identity_secret IS NULL;

If the count is 0 the cutover is free. If it is not, each of those servers needs a reconnect OTP
issued and redeemed (or the owner accepts that it is cut off), and the cutover is then an env
switch (default off) or a dated one, so that an operator can turn it on after the backfill and
back off. Out of scope here: the MintCert renewal that cannot work (VEZHA-178) and client
certificates (VEZHA-177).

### Enrolment retry: only after a closed connection, only in the code check (VEZHA-231)

`JoinWithOtp` and `ReconnectWithOtp` used to run the WHOLE request a second time whenever it failed
with `is_transient_closed`, which compared the text of `db_status`: one fixed text for EVERY database
failure (VEZHA-182), so it matched any of them. A join whose DELETE of the code failed after
the server row was created (a constraint, a statement error, a dying connection) therefore validated the
same code again and created a SECOND server (reproduced on `e41b61e` with a trigger on the redeem's
table: 2 servers, the DELETE ran twice, 2 attempts on a reconnect code); a retry after a counted right
code always took a second attempt.

The rule now: (1) the class is decided where the error is typed. `db_status` marks the status it builds
with `LostConnection` (in the status's in-process `source`, which tonic never serialises: the text, the
code, the metadata and the details are exactly those of VEZHA-182, and a test compares the wire headers
of a marked and an unmarked status) when the driver's error is `is_closed()`, an I/O error of kind
`ConnectionReset`, `ConnectionAborted`, `BrokenPipe` or `UnexpectedEof` is anywhere in its source chain, or
the server itself ends the session (SQLSTATE `57P01` admin_shutdown, `57P02` crash_shutdown, `08003`,
`08006`; NOT `57014` query_canceled or `08P01`). `is_transient_closed` reads that marker and the gRPC
code, never the text. (2) `retry_once_if_closed` runs a step again once, after one `force_reconnect`, and
only after such a failure. The pool's own refusal (the database is down: `0x000C0001`), a refused
connect, a constraint, a statement error and the second failure of a closed connection are answered
as they are. (3) Only the code check is wrapped (one statement that takes the attempt, so a statement
that never ran took none): nothing after a counted right code, the redeem included, is ever
run again, whatever the error was. That makes "one error and one server" true by construction and keeps
the atomic per-code counters of VEZHA-165/201 exact: a retry takes at most the attempt the killed
statement did not.

Tests: plain tier `grpc_modes/enrolment_retry_tests.rs` (the marker is set on a real closed connection,
on a connect that is dropped by the peer, and not on a statement error, the bare text, a refused connect or
the pool's refusal; the source-chain walk and the SQLSTATE list are unit-tested; a counting step proves
one retry, one reconnect, no third run and no retry for any other failure; a source pin keeps the retry
before everything that writes and `force_reconnect` in one place). DB tier `grpc_ingress_tests.rs`, faults
planted in the real database with a trigger on the redeem's table that counts its firings in a
sequence (a sequence is not rolled back, so the count is how often the statement ran) and raises, or
terminates its own backend (since VEZHA-166 the redeem is ONE statement, so a failure leaves no server and the
code unspent; before it left the server): a statement error and a foreign-key violation on the DELETE
give one error and run the redeem once; a backend terminated in the DELETE gives one error and the code stays stored,
and the pool recovers for the next request; a statement error in the check runs it once; a check
whose connection dies twice runs twice, not three times; a failing reconnect redeem takes one attempt.
The two killed-connection tests of VEZHA-165 are unchanged and stay green (the retry of the check). A
backend killed with `pg_terminate_backend` reaches the driver as a server error with SQLSTATE `57P01`,
NOT as `Closed`, so the SQLSTATE list is what keeps that retry (without it both killed-connection tests
fail). Proved once by hand on the real binary (`MODE=enrollment` over a disposable pg.lite, a hand-framed
gRPC call with `curl --http2-prior-knowledge`, the same triggers): on `e41b61e` a refused DELETE of the code
after the server record left 2 servers (the DELETE ran twice, 2 attempts), and a terminated backend in the
DELETE left 2; with this change 1 and 1, the next request reconnects and succeeds, and the caller's answer
(`grpc-status: 13`, `[0x000C000D] database operation failed`) is identical on both builds.
Not exact: a connection that died after the database applied the attempt statement but before the answer
arrived cannot be told from one that died before it, so its retry takes a second attempt (as before this
change). A trigger cannot plant that (a backend that is terminated inside the statement rolls it back), so the
QA test `an_attempt_whose_answer_was_lost_after_it_was_applied_is_run_again_once_and_the_join_makes_one_server`
puts a TCP relay (`LossyRelay`, in `grpc_ingress_tests.rs`) between the pool and the database that forwards the
statement and drops the connection instead of relaying the answer: a wrong code then takes two attempts for
the one request, a right code is redeemed at `attempts = 2`, and neither makes a second server.

QA additions (VEZHA-231 QA), all on the same seam: the attempt counter after a retry is read from a
`redeem_log` trigger (the code's row is gone after the redeem, so the trigger records its `attempts` at the
DELETE): a right code whose check lost its connection once is redeemed at `attempts = 1`, for a join and for a
reconnect; the write of the server record (`servers` trigger) and the trial licence (`licenses` trigger) are
never run again after a statement error or a terminated backend (a failing trial only logs: the join still
answers); four parallel requests with the right code and a failing redeem make four servers, one per request,
and three parallel requests on a connection that every redeem terminates never leave a hostname with two
servers; a client gets the same code, text, details and metadata whether the database refused a statement or the
connection died (in the redeem and in the check). Plain tier: the pool's refusal (a dead database) is answered
at once with its own text and exactly one connect attempt, a closed connection whose forced reconnect fails ends
with the refusal of the second run (two runs, no third), the SQLSTATEs of connecting and of the protocol (08000,
08001, 08004, 08007, 08P01, 53300, 57P03, 28xxx, 25P0x, 40001) are not a lost connection, and nothing of the
class is in the Display of the status, its wire form, or the status a client builds from it.

TL decisions (VEZHA-231 TL review). (1) The read of the cluster (`fetch_cluster_info`) after the code is
counted is NOT retried either, although a SELECT is safe to run twice: the rule "only the code check is
wrapped" is one line that a source pin keeps, a lost connection in the milliseconds between the two
statements is a race (`PgPool::get` checks `is_closed` first), and the old "transparent" success of that case
was never free (the whole-request retry took a second attempt of the right code, which at the fifth attempt
is a refusal). The test `a_connection_lost_in_the_cluster_lookup_after_the_counted_code_is_one_error_and_no_retry`
(the relay loses the lookup's answer) pins it: one error, no server, the code stored and counted once; the
agent's own re-run is its second attempt and makes the one server. The same holds for the server insert
(a one-shot `join` that the user re-runs). (2) `57P04` (database_dropped) and `57P05`
(idle_session_timeout) are not classified: a dropped database fails the same way again, and nothing in the
deployment sets `idle_session_timeout`; if it ever does, add `57P05` to `is_connection_loss_sqlstate` and its
negative test. (3) A right code that is the LAST allowed attempt (the fifth) and whose answer is lost is
locked on the retry (the retried check finds `attempts >= 5`): the same lock-out as before this change, bounded
by one lost answer per code.

### Agent ingress: hello deadline, linger and per-peer stream limits (VEZHA-170)

`src/ingress_guard.rs` (module comment) and `AgentControlGrpcService::agent_stream`. Before it, a stream that never
said hello and a stream whose hello was rejected were held for ever (40 of 40 still open after an hour of stream time;
the old pinned test `connections_that_never_authenticate_are_never_timed_out_and_not_limited`, now
`forty_silent_connections_and_forty_rejected_streams_are_all_closed_after_an_hour`). Now: `HELLO_TIMEOUT` 10 s
(`DEADLINE_EXCEEDED`), `REJECT_LINGER` 3 s (the rejected `Welcome` is delivered, then the stream ends cleanly),
`MAX_UNAUTHENTICATED_STREAMS_PER_PEER` 32 and `MAX_STREAMS_PER_PEER` 512 admitted streams, the excess refused with
`RESOURCE_EXHAUSTED`. The peer is `ClientIpPolicy::limit_key` (the trusted-proxy rule of VEZHA-209 / VEZHA-230: with
`TRUSTED_PROXY_COUNT` 0 behind a proxy, or with the client entry missing, a caller has NO per-peer limit; the deadline and
the linger apply to everybody). The total limit is checked when the hello is admitted and lets through a hello for a server
that is online (the agent reconnecting over its own stale stream replaces it, `AgentHub` eviction unchanged).

- No database, in every `cargo test`: `ingress_guard_tests.rs` (the limits, the permit given back on every way out including
  a panic, two peers do not share a limit, the numbers, the environment, the peer key for every proxy count).
- Database tier, `grpc_ingress_tests.rs`, on the paused clock (`jump_clock`; a test waits for `IngressGuard::stats` to show
  the stream is held before it moves the clock, because the hello clock starts when the handler does): the silent
  connection at 9 s and 11 s, the rejected stream's reason and close, 40 + 40 after an hour with the limits off, the
  unauthenticated limit and its slots coming back, rejected streams counting while they linger, the per-peer and
  trusted-proxy cases, the total limit, the reconnect over a stale stream at the limit, and every exit path leaving the
  counters at zero.
- Planted failures that these catch (run once, not kept): no deadline, the unauthenticated limit off, the total limit off, a
  rejected stream held for ever, a permit not released on the hello-timeout path, the reject path and the registered path.
- QA additions (`qa_*` in `grpc_ingress_tests.rs`, `src/raw_h2.rs`): `raw_h2` is a hand-written h2c client (preface, SETTINGS,
  HPACK literals, DATA frames), so a test decides WHEN every byte of the call leaves. The hello deadline is ONE instant for the
  whole handshake: a valid hello dribbled one byte per second is cut at about 10 s (the deadline is not reset per byte or per
  frame), half a hello then silence is cut, and the admission (the pooled connection and the queries behind the hello) is under
  the same deadline (a database that does not answer ends the stream with `DEADLINE_EXCEEDED`, `[0x000C0013] hello not admitted
  in time`, instead of holding the slot). A valid hello followed by no traffic stays registered (the h2 keep-alive's job). Every
  kind of rejected hello (unknown server, not a UUID, identity proof missing, bad HMAC) is delivered and then closed. A client
  with `INITIAL_WINDOW_SIZE` 0 (cannot be written to) gives its slot back at the linger bound. IPv6 clients of one /64 share a
  limit and an IPv4-mapped address is the IPv4 address. A thousand connections of every exit leave the counters and the table
  empty. The key risk is pinned in both directions: with the DEFAULT limits and `TRUSTED_PROXY_COUNT` unset behind a proxy
  (every call carries `X-Forwarded-For`) 40 silent calls of one attacker do not use up any allowance of the agents behind the
  same proxy; with the count set the attacker is limited to 32 and the others are not; and the residual case (count 0 and NO
  `X-Forwarded-For`, so the TCP peer is the same for everybody) is pinned as it is: 32 silent calls lock the peer's other calls
  out for the 10 s of the deadline.
- Embedded gRPC (`start_embedded_grpc`, the `business-api` process that also serves the agent stream) reads the same
  `INGRESS_MAX_UNAUTHENTICATED_STREAMS_PER_PEER` / `INGRESS_MAX_STREAMS_PER_PEER` overrides (a bad value stops the start) and takes
  the peer rule from the HTTP API's `TRUSTED_PROXY_COUNT`; only that wiring is not covered by a test of its own (the parsing is,
  in `ingress_guard_tests.rs`).
- OWNER ACTION (production; `stack/` is an owner-only area and this ticket does NOT change it): set
  `VEZHA_TRUSTED_PROXY_COUNT=1` and uncomment the line on the ingress service, otherwise only the hello deadline and the
  linger apply; per-peer limits are inactive without it. The exact change for `stack/stack.yml`, in the `environment:` of the
  `ingress` service (after `NATS_URL: ${VEZHA_NATS_URL}`), as the dev wrote it (commented out, the same form as the
  `business-api` and `enrollment` lines; uncomment together with `VEZHA_TRUSTED_PROXY_COUNT` in `stack/stack.env`):

  ```yaml
        # VEZHA-170: the ingress closes a stream that sends no hello within 10 s and a rejected stream
        # within 3 s, and limits the streams of one client address (32 not yet admitted, 512
        # admitted; INGRESS_MAX_UNAUTHENTICATED_STREAMS_PER_PEER / INGRESS_MAX_STREAMS_PER_PEER
        # change them, 0 = no limit). The per-address limits need TRUSTED_PROXY_COUNT here: without it
        # a call that comes through Traefik is not limited per address (only the 10 s deadline
        # applies). Uncomment together with VEZHA_TRUSTED_PROXY_COUNT in stack.env.
        # TRUSTED_PROXY_COUNT: ${VEZHA_TRUSTED_PROXY_COUNT}
  ```

  The text for `stack/DEPLOY.md`: in the trusted-proxy paragraph, replace "The `ingress` gRPC service is not covered by this
  setting; it reads the forwarded header on its own (geo-blocking of agents)." by "The `ingress` gRPC service reads the
  forwarded header on its own for geo-blocking of agents (unchanged), and reads `TRUSTED_PROXY_COUNT` for the per-address stream
  limits below (VEZHA-170).", and add this subsection after it:

  > ### Agent ingress: hello deadline and per-address stream limits (VEZHA-170)
  >
  > The `ingress` service no longer holds a stream that says nothing or whose hello was rejected:
  >
  > - a stream that has not sent its hello within **10 s** is ended with `DEADLINE_EXCEEDED`;
  > - a stream whose hello was **rejected** gets its `Welcome` with the reason and is closed within **3 s**;
  > - one client address may have at most **32** streams that are not admitted yet (waiting for the hello, being admitted,
  >   lingering after a rejection) and at most **512** admitted streams; the excess is refused at once with
  >   `RESOURCE_EXHAUSTED`. An agent that reconnects while the server still holds its old stream replaces that stream and is
  >   not counted against the limit. An IPv6 client counts as its /64.
  >
  > | Variable | Default | Description |
  > |---|---|---|
  > | `INGRESS_MAX_UNAUTHENTICATED_STREAMS_PER_PEER` | `32` | Streams of one client address that have not been admitted yet. `0` = no limit. Whole number 0-1000000. |
  > | `INGRESS_MAX_STREAMS_PER_PEER` | `512` | Admitted streams of one client address (raise it when more than 512 agents share one address, for example behind one NAT). `0` = no limit. |
  >
  > The two limits need `TRUSTED_PROXY_COUNT` on the `ingress` service (uncomment the line in the `ingress` `environment:` of
  > `stack.yml`). Without it, behind Traefik, a call that carries `X-Forwarded-For` cannot be told apart from the others (every
  > client has Traefik's address) and is **not limited per address**: only the 10 s hello deadline and the 3 s linger protect the
  > ingress. The service logs that at start and, at most every 10 minutes, while it happens. A value that is not a whole number
  > in range stops the service at start.

  Choose the count with care: a count higher than the real number of hops leaves a call with no entry to key on (no per-peer
  limit); a count lower than the real number keys every client on the proxy in front of Traefik (one shared limit). Traefik facing
  the clients directly = 1; a CDN in front that Traefik trusts = 2. Until the owner does this only the 10 s hello deadline and
  the 3 s linger apply.

### Role refusals: logged, not audited (VEZHA-226)

No role gate used to leave a trace of a refusal (VEZHA-137, 138, 141, 104, 197, 211, 217): a Viewer
probing the routes above its role got a 403 and nothing else was recorded; only the licence-owner check
(`require_license_of_cluster_owner_db`) logged a `warn!`. Now every ROLE refusal of a cluster or server
gate goes through ONE helper, `log_role_refusal` (built into `refuse_role`, which returns the unchanged
`ApiError::forbidden(code, text)`): a `warn!` with the stable text `role gate refused the request` and the
fields `user_id`, `resource_kind` (`cluster` or `server`), `resource_id`, `required_role`, `caller_role`
(`Owner`, `Admin`, `Manager`, `Viewer`, `none`, `none_or_unrecognised` where the gate folds a caller
with no role into the lowest rank, or `unknown` where the gate never looked it up), `code` (`0x000B0009`)
and `suppressed_since_last_line`. The ids are the ones the gate holds (the cluster of the route, the
server of the route); NEVER a body, a query, a header, an e-mail, a token or any free text of the caller,
and since the licence-owner refusal went through the helper its line no longer carries the licence id,
which is a request input. No response changed: status, code and text of every refusal are the ones
before, and every snapshot is unchanged.

**Suppression.** A probing user makes one line per request. The helper caps identical lines at
`ROLE_REFUSAL_LOG_BURST` (10) per (user, resource id, code) per `ROLE_REFUSAL_LOG_WINDOW` (60 s) and
counts the rest; the first line of the next window carries the count in `suppressed_since_last_line`.
The table holds at most `ROLE_REFUSAL_LOG_MAX_KEYS` (4096) keys, drops expired ones when full, and when
it is full of live keys it logs without counting: the limiter is never the reason a refusal is lost.
Not proven / accepted: the counter of a key that sees no further refusal is never reported, and the table
is per process (several backend processes each cap on their own).

**Inventory** (the table in the sweep, `ROLE_SITES` in `role_refusal_log_tests.rs`, is the same list by
code and handler). `Twin` is the code of the in-memory path (no business database), the second code of
a pair.

| Gate | Route group | Minimum role | Refusal code (database / in memory) |
| --- | --- | --- | --- |
| `verify_server_admin_access` | terminal, VNC and docker exec tunnels (and the watchdog's re-check) | Admin | 403 `0x000B0009` |
| `verify_server_container_logs_access` | container logs read | Admin | 403 `0x000B000C` |
| `verify_server_manager_access` | service and container control, image prune | Manager | 403 `0x000B000A` |
| `verify_server_forensics_write_access` | integrity watch create, snapshot run, diff start / delete, forensic report start / delete | Manager | 403 `0x000B000B` |
| `verify_server_integrity_admin_access` | integrity watch update / delete, baseline reset | Admin | 403 `0x000B000E` |
| `verify_server_forensics_read_access` | the seven integrity / forensic reads | Manager | 403 `0x000B000D` |
| the same six, outsider branch | every route above, caller with no access to the server's cluster | member | 403 `0x00030022` (logged with `caller_role=none`) |
| `generate_join_otp` | `POST .../servers/generate-otp` | Admin (`OTP_MINT_MIN_ROLE`) | 403 `0x0003002A` / `0x0003002B` |
| `generate_reconnect_otp` | `POST .../servers/{id}/reconnect-otp` | Admin | 403 `0x0003002C` / `0x0003002D` |
| `get_audit_by_cluster` | `GET /api/clusters/{id}/audit` | Admin | 403 `0x00070005` / `0x00070006` |
| `acknowledge_incident` | `POST .../incidents/{id}/acknowledge` (database only) | Manager (Admin for a global incident) | 403 `0x00040019`, `0x0004001A` |
| `create_alert_rule`, `create_alert_rule_group`, `create_process_favorite` (VEZHA-105) | `POST .../alert-rules`, `POST .../alert-rule-groups`, `POST .../process-favorites` | Manager (`CLUSTER_OBJECT_CREATE_MIN_ROLE`) | 403 `0x00050002` / `0x00050004` (rule), `0x00050018` (group, database only), `0x000F0005` (favorite, database only); the outsider gets the same code and a line with `caller_role=none` |
| `update_cluster` | `PUT /api/clusters/{id}` | Admin (database), Owner (memory) | 403 `0x00020008` / `0x0002000A` |
| `delete_cluster` | `DELETE /api/clusters/{id}` | Owner | 403 `0x0002000C` / `0x0002000F` |
| `add_cluster_member` | `POST .../members` | Admin; a role above the caller's own | 403 `0x00020013`, `0x00020014` / `0x00020018`, `0x00020019` |
| `remove_cluster_member` | `DELETE .../members/{user}` | Admin; not the owner; not an equal or higher role | 403 `0x0002001D`, `0x0002001E`, `0x00020020` / `0x00020022`, `0x00020024`, `0x00020026` |
| `update_member_role` | `PUT .../members/{user}` | Admin; not the owner's role; not above the caller's own | 403 `0x00020029`, `0x0002002A`, `0x0002002B` / `0x0002002F`, `0x00020031`, `0x00020032` |
| `list_cluster_invitations`, `update_cluster_invitation`, `cancel_cluster_invitation` | `.../invitations` | Admin; not above the caller's own | 403 `0x0002003E`; `0x00020042`, `0x00020043`; `0x00020047` (database only) |
| `require_server_cluster_admin_db` (and the in-memory copies in `update_server`, `pause_server`, `delete_server`, `upgrade_agent`) | server update, pause, delete, upgrade, licence assign / list, the Prometheus server route | Admin | 403 `0x00FF0004` (no role), `0x00FF0005` / `0x00030017`..`0x00030018`, `0x0003001A`..`0x0003001B`, `0x0003001D`..`0x0003001E`, `0x000D0003`..`0x000D0004` |
| `require_license_of_cluster_owner_db` | licence attach (an Admin who passed the role) | the licence is the cluster owner's | 404 `0x00080039` (logged through `log_role_refusal`, `required_role=rule:license_of_cluster_owner`) |

`required_role` is a role name, or `rule:<name>` for a hierarchy rule that is not a minimum role
(`grant_not_above_own`, `owner_is_not_removable`, `target_below_caller`, `owner_role_is_fixed`,
`license_of_cluster_owner`). The grant-holder paths are not separate gates: a grant holder ranks as Owner
in `get_caller_cluster_role_db` and `server_role_rank_with`, so it never refuses; a Viewer member who
also holds a grant stays a Viewer and is logged as one. There is no `verify_cluster_role` function; the
cluster-level gates are the inline comparisons above.

**Not a role gate, therefore not logged here** (the sweep lists every such code with its reason,
`NOT_A_ROLE_GATE`): the membership refusals (`cluster access denied`, `server access denied`,
`incident access denied`, ... of a caller with no access: about 40 codes), the ownership of an alert
rule, a rule group, a channel or a favorite, the platform-administrator role (`require_admin`,
`0x00080038`, and the dashboard stream, `0x0008000B`), the account state, the licence plan and the
refusal to control the agent's own service. Follow-ups for the owner: the platform-admin and the
membership refusals are the same probe signal and can use the same helper; they were left out because
the ticket scopes the helper to cluster and server ROLES and the membership routes are about 40 sites.

**Audit rows: the decision.** A refusal is a log line and never an `audit_log` row: a row per refusal
would let a user who probes in a loop fill the audit table of a cluster that others read (it is paged,
and the cluster Admin reads it). A SUCCESSFUL OTP mint was not audited by VEZHA-211 or VEZHA-217 (they
cover the integrity / forensic writes, container actions, VNC, exec and the terminal), so it is now,
by the same convention: `JoinOtpGenerate` (resource type `Cluster`, the cluster) and
`ReconnectOtpGenerate` (resource type `Server`, the server, under the cluster of the server), the
actor, the client IP, NO metadata and never the code, written after the code is stored and never
failing the mint (a failed write is counted and logged at ERROR like every audit row); nothing with no
business database. The swagger entries of the two OTP routes do not mention the rows yet (a documented
change that the owner decides).

**Tests** (`src/role_refusal_log_tests.rs`). Database tier: the six server gates called directly as
Viewer, Manager, an outsider, an owner, an Admin and a platform admin (one line per refusal, none for a
pass or an unknown server); every cluster-level gate the database path can reach, over the router, with
a sentinel in each body that must not reach the log, and the answer of each probe checked; the audit rows
of an OTP mint and none for a refusal. Plain tier: the line and the burst cap, the limiter with an
injectable clock, and the sweep, which scans `main.rs` for any `ApiError::forbidden` that is neither
classified nor the helper's own, any inventory code that is not refused through the helper in the named
handler, any handler that asks for the caller's cluster role and neither refuses through the helper nor is
listed as reading it only, and a 403 built by hand. The in-memory twins (the second code of each pair) are
proved by the sweep only, not by a run.

**QA of the ticket** (`src/role_refusal_corpus_tests.rs`, `src/role_refusal_qa_tests.rs`). The corpus
replays about 450 requests (every role gate of the inventory as no token, an outsider, Viewer, Manager,
cluster Admin, Owner and platform admin, plus the same routes on a cluster and a server that do not exist)
and, with `VEZHA_QA_DUMP=<file>`, writes status, ALL headers and body of each answer with ids numbered by
first appearance; the file compiles on the commit before VEZHA-226, and a `diff` of the two dumps (with the
two things that are random per run, timestamps and OTP codes, replaced) is empty: logging a refusal changes
no byte. The QA tests then pin: exactly one line per role refusal of the corpus and none for any other
answer (the burst cap excepted), no part of a request (query, body, headers, user agent, referer, cookie,
e-mail, client address) in any log line, 32 threads on one key counting exactly (the burst logged, every
other refusal counted), a table that never grows past its cap nor loses a line for 100 000 distinct keys,
10 000 probes of one route logging at most the burst per window with lines + reported + pending equal to the
probes, a failing audit table never stopping an OTP mint (the convention of `write_audit_log`, VEZHA-214: the
row is counted and logged at ERROR, the code is stored and returned; there is no audit-or-refuse rule for the
mints, the sensitive allowed actions of VEZHA-211 and VEZHA-217 follow the same one), the audit API listing the
mint rows (newest first, actor as an e-mail, client address, no metadata, never the code), and a second
sweep for a 403 spelled in a way the first cannot see (`(StatusCode::FORBIDDEN, Json(..))`,
`from_u16(403)`, `.status(403)`): every such line of `main.rs` is listed with its reason. Known, accepted: a
table full of live keys scans its 4096 entries once per new key (about 140 microseconds in a debug build); a
refusal of a membership gate (the outsider of a cluster route) is not logged, a server route's outsider is.

**TL review of the ticket.** The terminal-audit order test of VEZHA-156
(`tunnel_terminal_audit_rows_keep_typing_order_across_frames_and_precede_the_close_row`) failed twice in 21 solo
runs of the QA branch and once in 16 alternating solo runs of the integration tip WITHOUT this branch (the branch:
0 of 16 in the same alternation), each time at the 30 s `TERMINAL_AUDIT_DRAIN_LIMIT` on a machine shared with other
builds: it is load-sensitive and the change touches nothing on its path (a passing gate runs the same queries as before,
the OTP mint is not part of it). Recorded, not fixed here (the VEZHA-156 order test belongs to its own slice).
`ten_thousand_probes_of_one_route_log_a_bounded_number_of_lines` makes 10 000 sequential requests and takes minutes on
a loaded machine (its burst bound scales with the elapsed windows); it is short on an idle runner. Follow-up for the
owner, not implemented: the membership refusals and `require_admin` (about 40 sites) can use `log_role_refusal` with
the same sweep classification.

### Viewer is read-only for alert rules, groups and favorites (VEZHA-105)

**Decision: an ORCHESTRATOR DEFAULT, pending the product owner's veto** (the owner answered "no preference"
to the question the VEZHA-47 matrices raised). A cluster Viewer is READ-ONLY. `POST .../alert-rules`,
`POST .../alert-rule-groups` and `POST .../process-favorites` need the cluster role **Manager or higher**
(Manager, Admin, Owner), or a platform admin (and a legacy access-grant holder, who ranks as Owner on every
gate, `get_caller_cluster_role_db`). Before, any member could create all three, a Viewer included (the
Viewer cannot acknowledge an incident, change a server or read the integrity data, so "Viewer" read as
read-only everywhere but here).

**The answer.** A Viewer is refused with the family's own 403: `0x00050002` (rule, database), `0x00050004`
(rule, in memory), `0x00050018` (group), `0x000F0005` (favorite), the text `cluster access denied`. That is
the answer an outsider already had, so the two are the SAME bytes (nothing about the role or the resource;
the first sentence of the ticket asked for "the route family's existing role-refusal code, fixed text"; no
new code was invented). Status, code, text and order of the checks are otherwise unchanged: sign-in first
(401), then the body checks of the rule (400, before any lookup, VEZHA-107 / VEZHA-109: a Viewer with a
malformed filter still gets that 400, the `matrix_post_alert_rule_with_a_malformed_filter` Viewer cell is
unchanged), an unknown cluster (404), then the role (403). Reads (`GET` lists and a group), update and delete
are NOT changed: update and delete are decided by ownership (VEZHA-121, VEZHA-125, which owns that model), so
a Viewer still edits and deletes the rules, groups and favorites it created earlier.

**The helper.** The gate is the inline pattern of every other cluster-level role gate (there is no
`verify_cluster_role`; see the inventory above): `get_caller_cluster_role_db` (`get_caller_cluster_role_mem`
for the rule's in-memory path) + `cluster_role_rank` + `refuse_role`, which logs the refusal once as a
role refusal (VEZHA-226: one bounded `warn!` with `required_role=Manager`, `caller_role=Viewer`, the cluster
id and the code). The server-level `verify_server_manager_access` family is keyed by a server and cannot be
used on these cluster routes; the comparison is `caller_may_create_cluster_objects` over the one constant
`CLUSTER_OBJECT_CREATE_MIN_ROLE`. What changed in the log: the OUTSIDER of these three routes is now
logged too (`caller_role=none`), because the outsider and the Viewer share one code and one site; the
membership refusals of the other routes remain unlogged (their codes stay in `NOT_A_ROLE_GATE`). The four
codes moved from `NOT_A_ROLE_GATE` to `ROLE_SITES` (46 sites now), `0x00050004` is an in-memory twin, and
`cluster_probes()` has four new probes (Viewer on each route, the outsider on the rule route).

**How to revert** (if the owner vetoes): in `main.rs` change `CLUSTER_OBJECT_CREATE_MIN_ROLE` from `"Manager"`
to `"Viewer"` (the lowest rank, every member passes; the three handlers need no other change), flip the tests
that expect the refusal (`create_*_as_viewer_is_denied`, the Viewer cells of the three matrices, the four
probes of `role_refusal_log_tests.rs`, `http_characterization_alerts_tests::vezha105`, the Viewer creators
that the ticket replaced by a Manager in four tests), and add `'Viewer'` to `ALERT_OBJECT_CREATE_ROLES` in
`frontend/src/app/core/utils/server-roles.ts`.

**Snapshots re-recorded: ONLY these Viewer cells (each: before -> after, reason).** The cluster-A fixture,
the other cells of every matrix, and every other snapshot of every suite are byte for byte unchanged (the
rest of the alerts, admin, clusters, streaming and base suites were run in record mode and wrote nothing).

| Snapshot | Cell | Before | After | Reason |
| --- | --- | --- | --- | --- |
| `matrix_post_alert_rule` | Viewer | `201 \| db: alert rules 5->6` | `403 0x00050002 cluster access denied \| db: unchanged` | the Viewer is refused |
| `matrix_post_alert_rule_group` | Viewer | `201 \| db: alert rule groups 3->4` | `403 0x00050018 cluster access denied \| db: unchanged` | the same |
| `matrix_post_process_favorite` | Viewer | `201 \| db: process favorites 4->5` | `403 0x000F0005 cluster access denied \| db: unchanged` | the same |
| `create_alert_rule_as_viewer_is_accepted` -> `create_alert_rule_as_viewer_is_denied` | the case | 201, rules of cluster A 3 -> 4 | 403 `0x00050002`, 3 -> 3 | the Viewer's own dedicated case of the matrix; renamed because its name stated the old behaviour |
| `create_group_as_viewer_is_accepted` -> `create_group_as_viewer_is_denied` | the case | 201, groups 3 -> 4 | 403 `0x00050018`, 3 -> 3 | the same |
| `create_favorite_as_viewer_is_accepted` -> `create_favorite_as_viewer_is_denied` | the case | 201, favorites 4 -> 5 | 403 `0x000F0005`, 4 -> 4 | the same |

Not changed: the Manager, Admin, Owner and platform-admin cells (201 as before), the outsider, blocked and
deleted cells, the in-memory matrix (its plain user is not a member), and `matrix_post_alert_rule_with_a_malformed_filter`
(the 400 of the body check comes before the role). Four existing tests used a Viewer only as a second
creator and now use a Manager (or the cluster Admin) with the same purpose: `a_new_group_answers_no_rules_and_the_same_bytes_as_its_get`,
`forty_concurrent_creates_of_one_favourite_leave_exactly_one_row`, `the_same_favourite_created_at_once_in_two_clusters_is_kept_once_in_each`
and `a_very_long_command_line_is_stored_once_and_never_blocks_the_start_up`; the Viewer stays a READER in
the first.

**Tests** (`src/http_characterization_alerts_tests/vezha105.rs`, `role_refusal_log_tests.rs`). Database tier:
a Viewer is refused on the three routes with the outsider's exact bytes and nothing is written (rows, audit);
Manager, cluster Admin, Owner and a platform admin create all three (12 creates, 12 audit rows); a Viewer
still reads the three lists and still edits and deletes its own rule. Plain tier: the ladder of the gate and
a scan that each handler uses the one constant and `refuse_role` (and no bare membership check). The
role-refusal probes check the log line (once, `required_role=Manager`, `caller_role=Viewer`/`none`), the
sweep checks the inventory, and the corpus test checks one line per refusal. Frontend:
`alert-rule-list.component.spec.ts` (8 tests: the create buttons and the cluster choice follow the role).

**Frontend.** `alert-rule-list.component` already loads `my-role` per cluster, so the rule and group create
actions are gated by it: the two header buttons are hidden when every cluster of the caller is read-only for
them, the cluster choice of the two create forms lists only the clusters where the caller may create, and the
`Add rule` button of a group is hidden for a Viewer of the group's cluster. A platform admin, and a caller whose
`my-role` ANSWERED with no role or FAILED (a legacy grant holder), are NOT hidden: the backend decides. While
`my-role` has not answered the actions are hidden too (TL: see "TL review" below; the dev and QA showed them until
the answer, so a Viewer saw them flash).
`process-list.component` (the "Add favorite" action on the process list) did not load the caller's role: a
Viewer still saw the action and got `License 720+ required` for the 403 (a wrong message: the one 403 of that
route is the role refusal). Fixed in QA: the component loads `my-role` of its cluster (`myRole`,
`isPlatformAdmin`), `canAddFavorite()` hides "Add favorite" (flat and tree view) for a Viewer (a platform admin,
a failed lookup and a caller with no member role are not hidden: the backend decides; before the answer it is
hidden, TL), and the 403 now says
`Adding a favorite needs the Manager role or higher`. Removing a favorite is not gated.

**QA additions (VEZHA-105 QA).** `http_characterization_alerts_tests/vezha105_qa.rs`: (plain, a RUN of the
in-memory twin) `in_memory_the_rule_create_needs_manager_and_answers_0x00050004`: Viewer, a member with an
unrecognised role text (`Superuser`), a lower-case `manager` and an outsider get the same 403 bytes
`0x00050004`, nothing is stored; a Manager, a member Admin, a platform admin and the owner get 201; the 400
of a malformed filter and the 404 of an unknown cluster come first. (DB) a member whose stored role is not a
rung of the ladder (`Superuser`, `manager`, `MANAGER`, `Manager ` with a trailing space, the empty text) is
refused with the outsider's bytes (role text is matched exactly, case-sensitively: that is the ladder of
every other gate), the same member with `Manager` creates, and a legacy access-grant holder (ranked Owner)
still creates all three; (DB) the 400 of a body the rule handler rejects before any lookup and the 404 of an
unknown cluster come before the Viewer's 403, with the same bytes for the Viewer and the outsider.
A missed test: `alert_rule_reference_tests::database_the_gates_and_the_older_checks_come_before_the_references`
(a database-tier test outside the filters the dev ran) POSTed a rule with a foreign group as a Viewer and
expected the 400 `0x00050023`; a Viewer now gets the 403 `0x00050002` first. It now asks as a Manager for
the 400 and asserts the Viewer's 403 (the gate comes before the references). Frontend: `process-list.component.spec.ts` (7 tests: the role signal, the rendered button in the flat and the
tree view, the 403 message) and one rendered test of the group's `Add rule` button in
`alert-rule-list.component.spec.ts`.

**TL review (VEZHA-105 TL).** (1) The threshold: Manager is consistent with the neighbouring routes: Manager is the
floor of incident acknowledgement and of the integrity/forensics reads and of the creation of watches and scans,
Admin is the floor of the cluster configuration, members, servers and OTPs; a rule, a group and a favourite
are the same kind of write as the first group (they change what the cluster monitors and who is paged), not
of the second. A Viewer keeps every read and the edit and delete of what it created earlier (ownership), so a
downgraded member is not locked out of its own rules; if the owner wants that closed too, it is a gate on
`update_*` / `delete_*` (VEZHA-121 / VEZHA-125), not a change of this constant. (2) The shared 403: the Viewer and the
outsider get the same bytes. A Viewer who is told "cluster access denied" learns nothing it did not know (it can
list the cluster's rules, so it knows it is a member); an outsider learns nothing about membership. The only
difference between the two is the server log (`caller_role=Viewer` / `none`), which is the intent of VEZHA-226.
An oracle between "not a member" and "Viewer" would need two different answers, and none exists. (3) The log: the
outsider of these routes is now logged as a role refusal (it shares the code with the Viewer), only for a cluster
that exists (an unknown cluster is still the 404 before the gate), through the same keyed limiter as every other
gate, so the flood bound of VEZHA-226 holds (the flood tests of `role_refusal_log_tests` ran in the plain tier;
the corpus and sweep tests cover the four new codes). (4) Frontend flicker: the dev and QA showed the create
actions until `my-role` answered, so a Viewer saw them flash and could click them in that window (the backend
403 is the safety net, the message was already a role message). The server-detail page of the same product
already hides its admin controls until the role is known, and shows them to a caller whose `my-role` failed (the
legacy grant holder). The same rule now applies here: `alert-rule-list.component` keeps `rolesSettled` (the
clusters whose `my-role` answered, with a role, with none or with an error) and offers the create actions of a
cluster only for a platform admin, a Manager or higher, or a settled cluster without a member role;
`process-list.component` treats the not-yet-known role (`undefined`) as hidden and a failed lookup as `null` (left
to the server). Specs: the alert list offers nothing while `my-role` never answers (a `NEVER` observable), and
leaves a `role: null` answer and a failed lookup to the server; the process list does not offer Add favorite
before the answer. Cost: a Manager sees the header buttons a request later (one `my-role` round trip).
Owner notes: (a) `isPlatformAdmin` in `alert-rule-list` is global (any cluster's `my-role` says so), as the
backend's `auth.is_admin` is global; (b) the create forms of the alert list list only the clusters where the caller
may create, so a Viewer-only user with no cluster chosen sees no button at all and no explanation (a tooltip or a
read-only hint would be a product decision); (c) the frontend tests, the production build (`ng build --configuration production`) ran on `node:24` (the CI
version): 76 files, 1090 tests; there is no `lint` target in `angular.json`, CI runs none.

**TL runs and mutations (VEZHA-105 TL).** Plain tier 1483 passed (floor 1288); the whole database tier ONCE
(`--ignored --test-threads 8`, 1119 tests, the 10 000-probe flood test included) ran on the QA backend, which the TL
did not change; fmt clean; clippy 154 warnings in 24 groups (limit 155 / 24); swagger 100751 bytes, sha256
77007a05... (unchanged). Planted mutations, each on a throw-away copy: (1) `CLUSTER_OBJECT_CREATE_MIN_ROLE` set to
`"Viewer"`: `the_ladder_of_the_gate_and_its_three_handlers_are_pinned` and
`in_memory_the_rule_create_needs_manager_and_answers_0x00050004` fail; (2) the favourite handler's gate loosened to
"any member": the ladder/scan test fails (plain) and `a_viewer_is_refused_the_three_creates...` and
`an_unrecognised_member_role_is_refused...` fail (database); (3) frontend: `canCreateIn` returning `true` before
`my-role` answers: the new "offers nothing until my-role has answered" spec fails.

**Not verified.** The live product was not exercised. Swagger is unchanged (100751 bytes, sha256 77007a05...).

### Ownership of alert rules, groups and favorites (VEZHA-125)

**Decision: an ORCHESTRATOR DEFAULT, pending the product owner's veto** (BERSERK run, rulebook 0.22; the
question was raised by the VEZHA-47 matrices and had no owner answer). ONE ownership model for the update
and delete routes of alert rules, rule groups and process favorites: the item's **CREATOR**, a cluster
**Admin**, the cluster **Owner** (an access-grant holder ranks as Owner on every gate, `get_caller_cluster_role_db`)
and a **platform admin** may update and delete it. Every other member (another Manager, a Viewer) is refused
with the family's own existing 403 (`0x00050006` / `0x00050008` rule update, `0x0005000A` / `0x0005000C` rule
delete, `0x0005001B` group update, `0x0005001E` group delete, `0x000F0009` favorite delete; the `...08` / `...0C`
are the in-memory twins), a non-member exactly as before (the same 403; a creator who has LEFT the cluster is
a non-member and is refused too, VEZHA-121). Not found, other-cluster path and the rest of each route are
unchanged. Creation is unchanged (VEZHA-105: Manager or higher). A favorite has no update route, so the
model governs five handlers.

**What it replaced (the reconcile).** Rule: creator or platform admin only (the cluster Admin and even the
cluster Owner were refused for someone else's rule). Group and favorite: creator, cluster Owner
(`clusters.owner_id`) or platform admin (the cluster Admin refused). The Admin, who can acknowledge any
incident, had less power over groups than a Viewer has over their own.

**The helper.** One pure comparison, `caller_may_modify_cluster_object(caller_rank, is_creator)`, over the
constant `CLUSTER_OBJECT_MODIFY_ANY_MIN_ROLE = "Admin"`, fed by the caller's cluster rank
(`get_caller_cluster_role_db`, `get_caller_cluster_role_mem` for the in-memory rule routes); the five handlers
call `require_may_modify_cluster_object_db` (the database ones) or the comparison (the in-memory ones) with the
route's own 403 and no hand-written ownership expression remains (`vezha125::every_update_and_delete_route_decides_through_the_one_helper`
scans for them). It fails closed: no role found, or an unknown role text, is refused unless the caller is the
creator (and a creator without a role row is refused: no access). The replaced `require_cluster_access_db` was
removed (no caller left). The group and favorite metadata selects no longer join `clusters` (the owner id
was their only use of it). The ownership 403 is NOT logged as a role refusal (the codes stay in `NOT_A_ROLE_GATE`
as "ownership", as before): the inventory is unchanged.

**How to revert** (if the owner vetoes): `git revert` the VEZHA-125 commit(s): that restores the per-resource
rules above together with the old snapshot cells. Softer: set `CLUSTER_OBJECT_MODIFY_ANY_MIN_ROLE` to `"Owner"`
(the model without the Admin: creator, Owner, platform admin; the five Admin cells below and the four
`..._by_the_cluster_admin_is_accepted` cases flip back to denied).

**Snapshots re-recorded: ONLY these cells (each: before -> after, reason).**

| Snapshot | Cell | Before | After | Reason |
| --- | --- | --- | --- | --- |
| `matrix_put_alert_rule` | Admin | `403 0x00050006` | `200` | cluster Admin updates another user's rule |
| `matrix_delete_alert_rule` | Admin | `403 0x0005000A`, db unchanged | `204`, alert rules 5->4 | the same, delete |
| `matrix_put_alert_rule_group` | Admin | `403 0x0005001B` | `200`, groups renamed 0->1 | the same, group |
| `matrix_delete_alert_rule_group` | Admin | `403 0x0005001E` | `204` | the same |
| `matrix_delete_process_favorite` | Admin | `403 0x000F0009` | `204`, favorites 4->3 | the same |
| `matrix_put_alert_rule_with_a_malformed_filter` | Admin | `403 0x00050006` | `400 0x0005001F` | the Admin now passes the ownership check, so the body validation (VEZHA-107) is what answers |
| `update_alert_rule_of_another_user_is_denied_even_for_the_cluster_admin` -> `update_alert_rule_of_another_user_by_the_cluster_admin_is_accepted` | the case | 403 | 200 | renamed because the answer flipped |
| `delete_alert_rule_of_another_user_is_denied_even_for_the_cluster_admin` -> `delete_alert_rule_of_another_user_by_the_cluster_admin_is_accepted` | the case | 403 | 204 | the same |
| `update_group_by_the_cluster_admin_is_denied` -> `update_group_by_the_cluster_admin_is_accepted` | the case | 403 | 200 | the same |
| `delete_group_by_the_cluster_admin_is_denied` -> `delete_group_by_the_cluster_admin_is_accepted` | the case | 403 | 204 | the same |

New cases (new snapshots, nothing re-recorded): `update_alert_rule_of_a_member_by_the_cluster_owner_is_accepted`,
`delete_alert_rule_of_a_member_by_the_cluster_owner_is_accepted` (the Owner on a rule they did not create: 403
before), `update_alert_rule_of_another_user_by_a_manager_is_denied`, `delete_alert_rule_of_another_user_by_a_manager_is_denied`,
`update_group_by_a_viewer_who_is_not_its_creator_is_denied`, `delete_group_by_a_viewer_who_is_not_its_creator_is_denied`,
`delete_favorite_of_a_member_by_the_cluster_admin_is_accepted`. The `PINNED_QUESTIONABLE` entry of the five
old cases is now a FIXED entry. Every other matrix cell and snapshot is byte for byte unchanged (the Owner of the
rule routes is the fixture's creator of the matrix rule, so its cell did not move).

**Tests.** `src/http_characterization_alerts_tests/vezha125.rs` (plain tier: the truth table of the rule, the
scan that the five handlers use the one helper) plus the snapshots above (database tier).

**Owed (BERSERK settlement).** A database test of the grant holder (Owner-equivalent) and of the creator who is
also a Viewer deleting a Manager's item; a test that the refused routes write no audit row; the frontend does
not hide the edit and delete buttons of other users' rules, groups and favorites from a Manager or Viewer
(the backend now answers 403; the buttons were not changed); the Swagger text of the five routes does not
state the model (pin unchanged: 100751 bytes).

#### BERSERK stage 2: coverage and planted failures of the ownership rule (VEZHA-125)

Stage 2 of BERSERK RUN 1 (group 2). Written surface: the ownership helper, its database wrapper
and the five handlers' ownership lines (`update_alert_rule`, `delete_alert_rule`,
`update_alert_rule_group`, `delete_alert_rule_group`, `delete_process_favorite`, database and
in-memory paths): 56 instrumented lines. Method as under VEZHA-164 (lines and LLVM regions,
branches not measured); filter: the alerts suite's database cases, `vezha125`, `vezha121` (the
cross-cluster 404 closures live there), the new tests (`http_characterization_alerts_tests`,
`berserk_s2g2_tests`).

| | lines | regions | functions |
|---|---|---|---|
| before this stage | 51/56 (91.1%) | 154/175 (88.0%) | 27/30 |
| after | 53/56 (94.6%) | 158/175 (90.3%) | 27/30 |

The two lines that moved are the in-memory twins' 403 refusals (`0x00050008`, `0x0005000C`), only
source-scanned before (without `vezha121` in the filter the first measurement read 43/56 and
49/56). The three that remain are the `map_err` closures of the statements that load a group or a
favorite (`update_alert_rule_group`, `delete_alert_rule_group`, `delete_process_favorite`): each
needs a fault on that one statement. The 100% floor is NOT reached; those lines are owed. The
three uncalled "functions" are the same closures.

* Added (`http_characterization_alerts_tests/berserk_s2g2.rs`, DB tier): `every_cell_of_the_delete_rule_for_an_item_a_manager_created`
  (rule, group, favorite: a Viewer and a non-member are refused with the family's code and the
  item stays and no audit row is written; the creator, a cluster Admin, the Owner and a platform
  admin delete it), `an_access_grant_holder_ranks_as_an_owner_for_the_items_of_others` (the
  outsider is refused, then holds a grant and may delete all three), `a_manager_who_is_not_the_creator_is_refused_for_the_viewers_items_and_nothing_is_written`
  (the world's Viewer-made rule and favorite: another Manager refused, the Admin allowed),
  `the_update_routes_follow_the_same_rule_for_a_rule_and_a_group_of_a_manager` (PUT: refused cells
  leave the row byte-identical by `md5(row)`, allowed cells write). And in `berserk_s2g2_tests.rs`
  the in-memory HTTP test shared with VEZHA-81 (non-member and Viewer-member refused with
  `0x00050008` / `0x0005000C`, platform admin and owner allowed).
* Planted failures (throwaway run-time switches, removed): `125_none` (a non-member passes) ->
  the grant, delete-cell and update tests, `vezha125::the_rule_is_creator_admin_owner_and_nothing_else`
  and the alerts snapshot cases red; `125_creator` (the creator loses the right to own items) -> the
  delete-cell and update tests, the truth table and the snapshot cases red; `125_owner_only` (the
  constant raised to `Owner`: a cluster Admin refused) -> the four new DB tests, the truth table and
  the snapshot cases red; `125_any` (everyone with a role may modify) -> the four new DB tests, the
  truth table and the snapshot cases red; `125_skip` (the helper's database wrapper lets every call
  through) -> the four new DB tests and the snapshot cases red (the truth table stays green: it
  tests the pure function); `125_grant` (an access-grant holder no longer ranks as an Owner in
  `get_caller_cluster_role_db`) -> ONLY `an_access_grant_holder_ranks_as_an_owner_for_the_items_of_others`
  red: nothing before this stage could see that regression.
* No production change.
* STILL OWES: the three error-closure lines above; the frontend still shows edit and delete
  buttons for others' items to a Manager or Viewer (now a 403); swagger text does not describe
  the ownership model; the in-memory twins are tested through rules only (no group or favorite
  routes exist in memory); the audit side of an ALLOWED delete is not asserted per family; the
  full alerts DB suite in compare mode on this tree was run only as the filtered cases above.

### Dashboard session counts (VEZHA-149)

`activeTerminalSessions` and `activeVncSessions` of the platform-admin dashboard WebSocket (the payload,
its field names and the 3 s cadence are unchanged) are the number of live sessions of that kind in the
hub's tunnel registry (`AgentHub::live_session_counts`: one `tunnel_senders` entry per session, the kind
read from the stop command it registered with, 9 terminal, 4 VNC, 17 docker exec) plus the sessions
relayed over NATS whose browser socket is on this node (`AgentHub::track_remote_session`, a guard held by
`run_terminal_nats_with_audit` and `run_tunnel_via_nats` until the relay ends, however it ends). A docker-exec
session is counted by neither field (it never was). Found by VEZHA-48 and fixed here: `activeVncSessions`
was the constant 0, and the terminal count paired a `TerminalClose` audit row with EVERY earlier `TerminalOpen`
row of the same user and server, so closing one of two concurrent terminals made both stop counting; a
session that died without a close row counted for 24 h. Reproduced on the tip first: the VEZHA-48 test over
the dashboard WebSocket passed on the unfixed code BECAUSE it asserted the defect (VNC open, count 0; two
terminals, one closed, count 0 with one still open).

- No database, in every `cargo test`, `src/live_session_count_tests.rs`: two terminals of one server close
  one (2, 1, 0); a VNC session counted while open and not as a terminal; docker-exec and unclassified tunnels
  in the registry and in neither field; the counts per server and in total; an ended stream and a replaced
  stream (the generation sweep) take their sessions off the count, a late drop of the old guards subtracts
  nothing, and the sessions of the new stream and of other servers stay; a tunnel opened with no stream
  registered is not counted; every one of the 24 orders of closing 3 terminals and a VNC session shows exactly
  the open ones after each close; a storm of 12 tasks opening and closing three kinds on three servers
  (the counts equal the registry at the points where every task stands still, 0 and 0 at the end); the
  NATS-relayed guard counts until it is dropped, also when its task panics or is aborted; the kind table; a
  source pin (both snapshot builders read the hub, none reads `audit_log` or has a constant field, both NATS
  relays record their session).
- Database tier (`--ignored`), `http_characterization_streaming_tests.rs`: over the real dashboard
  WebSocket, two terminals and a VNC session read (2, 1), closing one terminal reads (1, 1), the VNC session
  (1, 0), the last terminal (0, 0), and no snapshot in between shows any other pair
  (`the_dashboard_counts_live_sessions_from_the_tunnel_registry`); the agent's stream ending with a terminal
  and a VNC session open reads (0, 0) (`the_dashboard_drops_the_sessions_of_an_ended_agent_stream`);
  audit rows of a terminal that was never closed count for nothing (`the_dashboard_ignores_terminal_audit_rows`,
  re-recorded, and renamed from `the_dashboard_counts_terminal_opens_of_the_last_24_hours_only`).
- Planted failures (each caught): a close that resets the count of its server and kind, and a kind that is
  not counted (VNC), both fail the plain tests above and the database tier.
- What stays: the counts are per backend node (a second business-api replica counts its own browser sockets
  only; before, the audit log made them cluster-wide but wrong). A session is counted by the node its
  browser socket is on (a registry entry when the agent's stream is on that node too, the NATS guard when it
  is on another), never by the node that only holds the agent's stream for it (`nats_sessions` is not counted),
  so no session is counted twice, but a dashboard WebSocket served by one replica of a multi-node deployment
  shows only that replica's browser sessions: an owner who runs several replicas behind one balancer sees a
  per-replica number, and a cluster-wide total would need a shared store or a NATS count request (not built).
  A count can also trail a close by a moment: the entry is removed when the relay function returns (after the
  bounded audit drain), and by a spawned task when the registry lock is contended. The per-server `activeSshSession` /
  `activeVncSession` flags of the platform-admin server rows and the per-customer `activeSshSessions` /
  `activeVncSessions` of the customer list are still the constants `false` and 0 (those handlers are not part
  of this slice; the hub has the per-server count, `live_session_counts_of`).

### The dashboard WebSocket takes no token in the URL (VEZHA-143, also VEZHA-99)

`GET /api/platform-admin/dashboard` used to accept the access token as `?token=`, although the terminal / VNC /
docker-exec tunnels and the SSE streams had dropped it (TASK-039-D) and answer 401 to it. Found by VEZHA-48 over a
real loopback socket, and the observed confirmation of VEZHA-99 (found by reading the code): one fix covers both.
The dashboard now reads its credential with `extract_bearer_token`, the function every tunnel and stream already
uses (the `Authorization: Bearer` header, else the `auth_token` cookie), and no longer reads the query string at
all (`DashboardTokenQuery` and `extract_dashboard_token` are gone; the `token` query parameter is removed from the
route's entry in `swagger.json`). The frontend needed no change: `WebSocketService.buildUrl` has built URLs without a
token since TASK-039-D and the browser sends the `auth_token` cookie on the same-origin upgrade.

* A request whose token is only in the query is a request with no credential: 401, code `0x0008000A`, text
  `missing bearer token` (the dashboard's own answer to no credential, recorded by `dashboard_anonymous`; the
  tunnels answer 401 with their own codes and the text `missing token`), nothing upgraded. That holds for a valid
  platform admin's token, a non-admin's, a garbage, a blank and an expired one, and the answer carries no token.
* The header or the cookie of a valid platform admin is let in (first snapshot read); a non-admin gets 403
  `0x0008000B`, an invalid or expired token 401; a valid admin token in the query rescues no invalid header or
  cookie, and a garbage token in the query does not refuse a valid header.
* Proof, over a real loopback socket (database tier):
  `the_token_query_parameter_is_ignored_by_the_streams_the_tunnels_and_the_dashboard` (the refusal, equal to the
  anonymous answer, no echo) and
  `the_dashboard_takes_the_header_or_cookie_credential_of_the_tunnels_and_a_query_token_never_decides` (the
  accepted and refused credentials). The first was red on a build of the previous tip (the query token upgraded) and
  green on the fix; the snapshots needed no re-recording (the refusal answer was already the pinned one).
* The token never reaches a log line: the dashboard handler does not touch the query. There is NO request-line
  logger in the process (no tower-http trace layer; the only `request.uri().path()` is in `csrf_guard`, which reads
  the path to decide and logs nothing), so the first version of this sentence ("the code that logs a request line
  logs the path") named code that does not exist. QA proved the outcome instead:
  `a_token_in_the_query_of_the_dashboard_upgrade_reaches_no_log_line` captures every level (TRACE) of every crate on
  the test thread during two query-token upgrades (a platform admin's token and a non-admin's) and asserts neither
  the token nor any 16-character-or-longer segment of it appears (a canary line proves the capture is attached);
  planted failure: a `warn!` of the request URI in the handler fails it. The access log of the reverse proxy in
  front of the process (outside this repository, `stack/` configures none) is a different log: a client that still
  sends `?token=` would have it recorded there.
* Owner notes (not changed here, outside the dashboard socket): the `token` field of `LiveTelemetryQuery`,
  `HistoricalMetricsStreamQuery` and `StreamingTokenQuery` is deserialised and then ignored by
  `extract_streaming_token` (dead, harmless); `swagger.json` still documents `?token=` ("Authenticate via ?token=
  query parameter" and a `token` query parameter) on the live-telemetry SSE stream and the docker-exec, terminal
  and VNC tunnels, which refuse it: the documentation is stale for those four routes (fixing it re-records the
  `swagger_spec` pin). No other handler reads a credential from the query string (every `Query<..>` extractor of
  `main.rs` was read; the other two `HashMap` queries read only `tail` and `from` / `to`); the frontend builds no
  `?token=` URL (`WebSocketService.buildUrl`, the `EventSource` calls) and nothing in `scripts/`, `tests/`, `ci/`,
  `stack/`, `docker/` or `agent/` uses `?token=` against the backend.

### WebSocket handshakes check the Origin (VEZHA-144)

Found by VEZHA-48 (snapshot `terminal_accepts_a_foreign_origin`, 101 for `Origin: https://evil.example` with a valid
bearer token): no upgrade handler looked at `Origin`, the header a browser puts on every WebSocket handshake and
the only thing that tells a page of another site (cross-site WebSocket hijacking) from the application's own page.

**Census of the upgrade routes** (every `WebSocketUpgrade` of `main.rs`: four; the SSE streams are plain GETs and
not in scope; the agent's gRPC stream is HTTP/2, no browser):

| route | handler | credential it reads | surface real? | an arbitrary Origin with valid credentials, before the fix |
|---|---|---|---|---|
| `GET /api/platform-admin/dashboard` | `stream_admin_dashboard` | `Authorization: Bearer` header, else the `auth_token` cookie (VEZHA-143; no query) | only through the cookie | 101 (proved below) |
| `GET /api/clusters/{id}/servers/{id}/terminal` | `ws_terminal` | header, else the cookie (`extract_streaming_token`, the query token is ignored since TASK-039-D) | only through the cookie | 101 (the VEZHA-48 snapshot) |
| `GET .../servers/{id}/vnc` | `ws_vnc` | same | only through the cookie | 101 |
| `GET .../docker/containers/{id}/exec` | `ws_docker_exec` | same | only through the cookie | 101 |

A header carrier (`Authorization`) cannot be set by a page of another site on a WebSocket (the browser API takes no
headers), so the surface exists only where the credential is the cookie, and the frontend sends the cookie. The
cookie mode (`set_auth_cookies`): `auth_token` is `HttpOnly; SameSite=Strict; Path=/`, with `Secure` unless
`INSECURE_DEV_COOKIES=1` (which drops `Secure` only; `SameSite` stays Strict in both modes). A browser does not send a
`SameSite=Strict` cookie on a request started from another site, WebSocket handshakes included, so in a modern browser
the surface was NOT an open hole: it was the defence in depth that was missing (same-SITE pages, such as a sibling
subdomain, and browsers that predate SameSite are the cases the Origin check adds). Severity LOW, as filed.

**The fix.** One helper, `require_allowed_ws_origin` (rule: `ws_origin_allowed`), is the FIRST statement of the four
handlers: before the credential is read, so nothing from another site learns anything about a token, and before any
audit row, hub entry or start command. A request WITH an `Origin` header must be, whole and normalised, one of:

* the origin of `PUBLIC_BASE_URL` (`AppState::public_base_url`, already validated and normalised by
  `parse_public_base_url`, which is also what normalises the header, so there is no second parser: lower-case host,
  default port dropped, scheme `http` or `https`, nothing but scheme, host and port);
* when `PUBLIC_BASE_URL` is NOT set (it is optional, and `stack/stack.yml` ships it commented out): `http(s)://` + the
  request's own `Host` header, i.e. same origin (a browser of another site cannot forge `Host`);
* only with `INSECURE_DEV_COOKIES` (and not under `PRODUCTION`, as `INSECURE_DEV_UPGRADE_URL_FROM_HEADERS`): the origins
  of the frontend dev server, `http://localhost:4200` and `http://127.0.0.1:4200` (`ng serve`, port 4200, proxying
  `/api` with `ws: true`, which keeps the browser's `Origin`).

A mismatch is `403`, code `0x000B0004` (grepped over the tree and over `git log --all --branches='vezha*' -G`: unused;
module `0x000B`, next to the three `missing token` codes), body `{"code":"0x000B0004","error":"WebSocket origin is not
allowed"}`: a fixed text that never echoes the `Origin`. Refused: `Origin: null`, an empty value, several `Origin`
headers (even equal ones), a value that is not visible ASCII, and anything that is not exactly `scheme://host[:port]`
(a path, a trailing slash, user info, a query or fragment, white space, `https:/host`, `https:///host`). NO `Origin`
header is allowed, as before: browsers always send one on a WebSocket handshake, so such a request is an agent, curl or
a test, not a page of another site. Valid traffic (right origin or none) is byte-identical: the rows below changed
nothing for it. Not touched: auth carriers (VEZHA-143), tunnel and session logic (VEZHA-147 / 148), cookies, CORS (the
backend has none: plain HTTP routes are unchanged), and the migrations.

**Owner notes** (nothing in `stack/` was edited):

* A deployment that sets `PUBLIC_BASE_URL` (`VEZHA_PUBLIC_BASE_URL`, `stack/DEPLOY.md`, "Agent upgrades") decides the
  allowed origin by it. One that does not is checked against the `Host` header of the handshake: that works behind
  Traefik, which forwards `Host` unchanged, and behind the frontend's nginx for a site on the default port
  (`proxy_set_header Host $host`, which drops the port). A site on a NON-default port behind that nginx, or any proxy
  that rewrites `Host`, must set `PUBLIC_BASE_URL` (for example `https://app.vezha.io:8443`), or its browsers get
  `0x000B0004` on the dashboard and the tunnels. The first thing to check on a `0x000B0004` from a real browser is
  that the setting and the address bar agree (scheme, host, port).
* `INSECURE_DEV_COOKIES=1` is a development flag: in production it must stay unset, as before.

**Pins** (the one snapshot that recorded the defect moved):

| pin | before | after |
|---|---|---|
| `snapshots/streaming/terminal_accepts_a_foreign_origin.snap` (VEZHA-48), renamed `terminal_refuses_a_foreign_origin` | 101, the session ran (own database, open and close rows) | 403 `0x000B0004`, nothing started (shared database, no agent message) |
| `PINNED_QUESTIONABLE` entry of the same case | SEVERITY LOW, open | SEVERITY NONE, FIXED by VEZHA-144 |
| `swagger_spec` digest (`snapshots/health_auth/swagger_spec.snap`) | 97296 bytes, `8a00b154...0157` | 98086 bytes, `50019738...3d4d`: the 403 of the dashboard and the three tunnels name `0x000B0004` |

The digest was re-recorded once, deliberately, from the real file: `tr -d '\r' < src/swagger.json | wc -c` and
`| sha256sum` (the length and hash after CR removal, which is what the snapshot normalisation records), and the file
was edited by hand in the same commit. No other snapshot moved: no other case sends an `Origin`.

**Tests** (`src/ws_origin_tests.rs`; the matrix is every upgrade route against: no Origin, the right origin, a
foreign one, `null`, an empty one, suffix and prefix lookalikes, an upper-case host, the default port spelled out,
another port, http for https, a trailing slash, user info, the dev origins, two `Origin` headers in three orders, a
non-ASCII value):

* `rule_*` (pure, no database): the rule for a configured base, without a base (the `Host` fallback) and in dev mode.
* `config_*`: `INSECURE_DEV_COOKIES` sets the dev origins and `PRODUCTION` clears them; the base is the normalised
  `PUBLIC_BASE_URL`.
* `routes_*` (real socket, in-memory app, no credential): all four routes, exact status, code and body; the Origin is
  read BEFORE the credential (a foreign origin with a bad token is the 403 of the origin; the same token from the
  right origin is the route's own 401); the dev origins are refused whatever else is configured when the dev flag is
  off or `PRODUCTION` is set.
* `db_*` (`#[ignore]`, real socket, the cluster fixture, a fake agent connected): VALID credentials (a platform admin
  for the dashboard, the Owner for the tunnels) in the header and in the cookie: every refusal is the same 403 and the
  audit-row count and the hub's tunnel registry are unchanged afterwards; the rows that pass open the socket (101).

The requests are written by hand over TCP (the tungstenite client of `socket_harness` cannot send two `Origin`
headers, a non-ASCII value or a chosen `Host`).

**QA of VEZHA-144.**

* *The `Host` fallback (no `PUBLIC_BASE_URL`) is kept, with this residual risk.* The check compares the `Origin` with
  the request's own `Host`; it never decides that the `Host` is the right one. DNS rebinding (an attacker domain that
  resolves to the server) therefore passes it: the page at `attacker.example` sends `Origin: http://attacker.example`
  and `Host: attacker.example`, which match. What stops that attack is not this check: the auth cookies are host-only
  (no `Domain` attribute, `set_auth_cookies`), so the browser does not send the `auth_token` of the real host to the
  rebound name, and the page has no bearer token; the handshake reaches the route's own 401. What the check does add
  over `SameSite=Strict`: a page of the same SITE but another ORIGIN (a sibling subdomain, another port of the same
  host) is refused, because its `Origin` differs from the `Host` it is sent to. Removing the fallback would 403 every
  browser of the default stack (`stack/stack.yml` ships `PUBLIC_BASE_URL` commented out; the frontend opens a same-origin
  `ws(s)://window.location.host` socket), so it stays. **Owner note:** a production deployment should set
  `PUBLIC_BASE_URL`; the allowed origin is then fixed by configuration and no longer depends on the `Host` header that
  the proxy forwards (Traefik forwards it unchanged, the frontend nginx forwards `$host`, which has no port, as
  `frontend/nginx.conf` shows). The fallback tries both schemes: behind a TLS-terminating proxy the browser's `https`
  origin matches a plain-http hop, and `X-Forwarded-Host` / `X-Forwarded-Proto` / `Forwarded` are not read.
* *Canonical spelling.* The URL parser accepts spellings a browser never sends and reads them as the configured origin
  (`https://app%2eexample.com`, `https://host:`, `https://host:0443`, `http://127.1:4200`, `http://2130706433:4200`, an
  IPv6 address written long). The rule now also requires the header to BE the normalised origin (any case; the default
  port may be spelled out): no browser is affected, and "exact on the normalised origin" is no longer lenient. The
  tests `rule_qa_*` pin the spellings; `routes_qa_*` pin the wire: the case of the header name, duplicates in any case,
  NUL / bare CR / bare LF / DEL in the value (hyper answers 400 or the rule 403, never an upgrade), a 60 KB value,
  a request that is not an upgrade (the extractor answers first, the same bytes with or without an `Origin`), a plain
  HTTP route (ignores `Origin`), and the proxy headers.
* Not an oracle: the `Origin` is read before the credential only after the route's extractors (the path, the query and
  the `WebSocketUpgrade` itself), which answer a malformed path or a request that is no upgrade first; none of them
  has a side effect.
* A `PUBLIC_BASE_URL` written with a Unicode host is stored as punycode, which is what a browser sends; a trailing dot
  is another host (`https://app.example.com.` is refused unless the request itself was sent to the dotted name).
* Not proven: HTTP/2 (extended CONNECT) handshakes, which carry the authority in `:authority` and no `Host` header
  (without `PUBLIC_BASE_URL` the fallback would refuse them: fail closed; the frontend nginx speaks HTTP/1.1 to the
  backend), and a real browser.

### The real-socket tier (`src/socket_harness.rs`, VEZHA-48)

`Router::oneshot` cannot upgrade a WebSocket or read a stream. `SocketServer::start`
serves the same `build_router` router with `axum::serve` on `127.0.0.1:0` (the way
`run_business_api` does; one server per app, started on first use by
`Built::socket()`), and the module has a small HTTP/1.1 client over
`tokio::net::TcpStream` (`Connection: close`, content-length and chunked bodies, an
SSE event reader) and a WebSocket client on `tokio-tungstenite`. That crate is the
ONE new dev-dependency: it is already in `Cargo.lock` at the same version (axum's
`ws` feature serves with it) with the `handshake` feature axum enables, so the
dependency tree gains no crate. `tokio`'s `test-util` feature is declared as a
dev-dependency feature (a feature, not a crate); it is ALREADY enabled in the normal
build graph by another dependency, so the line only records that the tests rely on
it. Every await is bounded by `within(what, limit,
future)`, which panics with what was awaited instead of hanging; ports are ephemeral.

#### A clean close is not a reset; two barriers (VEZHA-157)

The body reader of the harness used to count a read ERROR as the end of the body (`Ok(0) | Err(_)`), so a stream
that the server tore down with a reset passed every test that expects it to END. `BodyReader::next_piece`,
`SseStream::next_event`, `read_to_end`, `poll_event`, `read_body` and `http_request` now fail with the I/O error
(its kind and text, and "not a clean close") when a read fails; EOF (the server's FIN) and the framing's own end are
the only ends. A test that really expects a reset reads through `next_piece_tolerating_reset`,
`SseStream::next_event_tolerating_reset` or `read_to_end_tolerating_reset` (a reset, an abort or a broken pipe ends
the body and is kept for `reset()`; any other error still fails). No test of the tree uses the tolerant helpers
(none expects a reset); they are proved by the harness's own tests
(`a_clean_close_ends_the_stream_and_is_no_reset`,
`a_read_error_is_not_a_clean_close_and_fails_a_test_that_expects_one`,
`a_test_that_expects_a_reset_reads_it_through_the_named_helper`, a raw server that closes with a FIN or with
`SO_LINGER` 0); the second of them fails when `fill` is mutated back to `unwrap_or(0)` (an error as EOF). A server
that resets only AFTER a complete chunked body was delivered is not seen by any test: the framing already says the
body is over. QA of VEZHA-157 added raw-server tests for the framings the first three tests do not reach: a RST inside
a sized body (`http_request_fails_on_a_reset_inside_a_sized_body`) and inside a chunked one
(`read_body_fails_on_a_reset_inside_a_chunked_body`, `poll_event_fails_on_a_reset_inside_a_chunked_body`,
`the_named_helper_reads_a_reset_inside_a_chunked_body`); each fails when `fill` is mutated back to an error counted
as EOF. The harness sets no socket read timeout (every wait is a `tokio::time::timeout` or `within`, so a timeout is
never an I/O error of the reader) and does not retry `Interrupted` (tokio's non-blocking read does not return it in
practice; a retry in `fill` would be the place if it ever shows up).

The proofs that another agent's tunnel frame is dropped (`tunnel_terminal_drops_data_for_another_session_or_from_another_agent`,
`tunnel_vnc_client_close_stops_the_session_and_another_agents_frames_are_dropped`) put the injected frame and the real
marker on two gRPC streams, which nothing orders. The barrier is a command round trip through the other agent's
stream (`the_other_agents_tunnel_frame_was_handled_and_dropped`: the backend reads one stream in order) and the
hub's own counter of frames for a session of another server, which must have grown by exactly one. The "a session
that is still authorised is never closed" watchdog test (`tunnel_watchdog_never_closes_a_session_that_is_still_authorised`)
has a marker for the LAST extra tick: the Owner's terminal on db-01, opened before the first tick and revoked just
before the fourth, must end (a watchdog that stopped after its first tick used to keep every keeper open and the test
green).

Not done here, recorded: the 14 900-line streaming test file is not split; `SocketServer` is not folded into the
stub helper of VEZHA-136 (`src/stub_net.rs`), on purpose, now that VEZHA-136 has landed: it has no accept loop of its
own (it is `axum::serve(browser_listener(listener), router.into_make_service_with_connect_info())`, the way
`run_business_api` serves, with the `TCP_NOTSENT_LOWAT` tap of VEZHA-241 and the peer address of VEZHA-209), while
`stub_net::serve_http` serves a bare router with neither, so folding it would change what the characterization suites
run against; the `Ingress::start` port race (bind, release, rebind) fails loudly
and is not fixed (it needs a signature change in production or a `cfg(test)` copy of the server builder); the fake
agent has no low-level function that opens a stream with an arbitrary `Hello` and returns the raw inbound stream
(`an_unknown_server_is_not_admitted` still builds it by hand); the two unpinned observations (a `TerminalOpen`
audit row is written when the agent is offline and the socket closes at once; the server answers a client `Close`
by dropping the connection with no close frame) stay with VEZHA-142 / VEZHA-147. A body that ends by FIN in the
middle of a chunk or before its declared length is still read as an end (EOF), not as an error.

### The fake agent (`src/fake_agent.rs`, VEZHA-48 and VEZHA-49)

A real agent connects over gRPC (`AgentControl.AgentStream`), says `Hello`, gets a
`Welcome`, and the hub then routes commands and tunnel bytes to it. `Ingress::start`
runs the REAL ingress server (`grpc_modes::run_ingress_server`, as `MODE=ingress`
does) on a loopback port over the hub and database of a `TestApp`; `FakeAgent` is a
tonic client for the stream. The production build generates only the server half of
the proto, so the client is `tonic::client::Grpc::streaming` with a `ProstCodec`
(no production change, no generated client). The hub registration, admission against
the `servers` table, `deliver_command_result` and `deliver_tunnel_data` are the
production ones; the fake agent logs everything the hub sends it (`received()`,
`mark()`, `wait_for`) and can send telemetry, terminal and VNC data, and end its
stream (`disconnect`) so the backend deregisters it. Known harness limit:
`run_ingress_server` takes an address, not a listener, so `Ingress::start` picks a
free loopback port by binding and releasing one and then rebinds it (retried up to 8
times when the server ends at once); another process could take the port in between.
No flake was seen at 2, 8 or 16 test threads. When this harness was added
(VEZHA-49) nothing in `main.rs` or `grpc_modes.rs` changed; the only edits outside test files
were the two dev-dependency lines in `Cargo.toml` and the `#[cfg(test)] mod` lines in `main.rs`.
Since VEZHA-153, `grpc_modes.rs` also holds the generation ownership of hub registrations and one
`cfg(test)` counter (`AgentHub::stream_cleanups`).
Since VEZHA-199 it also records, for every browser tunnel (terminal, VNC, docker exec), the generation of
the agent stream the tunnel was opened on (`TunnelEntry`, `AgentHub::register_tunnel_guarded`), closes the
tunnels of a generation when that stream's cleanup runs (`deregister_if_current`, owner of the
registration or not; the sender is dropped, so the relay loop of the browser socket ends and the socket
is dropped without a close frame, as the watchdog does) and has one more `cfg(test)` accessor
(`AgentHub::tunnel_count`) and a `cfg(test)` scheduling point (`yield_now`) in `register_tunnel_guarded`,
between reading the generation and inserting the entry, which gives the stress test a window to catch a
read and an insert split across two lock holds (without it that planted failure survived 40 of 40 runs,
with it it fails 40 of 40); `deliver_tunnel_data` is `pub(crate)` for the hub tests. The TL review added
two more `cfg(test)` accessors, `AgentHub::current_generation` and `AgentHub::hold_tunnel_registry` (holds
the registry's read lock so a test parks every writer of it and runs the steps of a race one at a time).
Since VEZHA-175 a registration also evicts the stream it replaces (`SessionEvicted`, the stops of its
sessions, a cancel token for its read loop), the telemetry store is guarded by the generation and a
per-server flap breaker limits evictions (see "Evicting a replaced stream"); `register` returns a
`StreamRegistration`, `register_tunnel_guarded` became test-only (the tunnels register through
`register_tunnel_with_stop`), and the fake ingress can be given a Redis connection (`IngressOptions::redis`).

#### Closing the tunnels of an ended stream (VEZHA-199)

The real agent stops every session when its gRPC stream ends (`terminal_mgr.stop_all()`), and the stream
that replaces it ignores the session ids it never ran. Until VEZHA-199 the browser socket of such a tunnel
stayed open and dead (before VEZHA-153 the server went offline and the next keystroke closed it by
accident). Now:

- **Lock order of the hub:** `tunnel_senders` -> `connections` -> `latest_telemetry`, nothing the other way
  round. `register_tunnel_guarded` holds the `tunnel_senders` write lock, reads the generation under the
  `connections` read lock and inserts, as one step; `deregister_if_current` takes `connections` and then
  `latest_telemetry`, releases both, and only then takes `tunnel_senders` for the sweep of its generation.
  So an entry can never be added to a generation after that generation's sweep. The sweep takes the write lock, so no reader may hold the lock across a wait: `deliver_tunnel_data` clones the sender and releases the read lock before it waits for room in a full channel (VEZHA-199 QA; before, one browser that stopped reading held the end of every agent's stream, and every other agent's tunnel frames, behind its pending send).
- **A stalled consumer is cut off at a bound, a slow one is not** (VEZHA-241, with the TL review):
  `deliver_tunnel_data` runs on the stream task of the agent that produced the frame, so after the
  clone-and-release above a browser that stopped reading no longer froze the registry or another agent, but it
  still held ITS OWN agent (telemetry, command results and the cleanup at the end of its stream waited behind
  the frame that found no room in the 8 MiB channel).
  *The policy.* A consumer that is slow but READING keeps its tunnel however long a flood lasts (the 8 MiB
  channel absorbs bursts, then the agent is held back: the backpressure a `cat bigfile` needs); only one that
  STOPS reading is closed. "Stops reading" is measured as: the channel is full and no frame was taken out of it
  for `TUNNEL_SEND_TIMEOUT` (5 s, a working policy of the orchestrator of VEZHA-241, the owner may change the
  constant; `AgentHub::set_tunnel_send_timeout` lowers it per hub in tests). A dead browser is found when its
  buffers are full (the channel's 8 MiB plus the kernel's) plus one bound.
  *The mechanism.* A frame takes `try_send`, and only a full channel waits, at most the bound. At the bound
  THAT tunnel is closed: the entry is removed (only if it is still the entry the send was made on: a session id
  registered again, or a tunnel the end of its stream already swept, is left alone), the flag of its guard is
  set (the relay then sends no second stop), the hub queues the stop command of the session's kind to the stream
  that runs it (`try_send`, then the bounded spawned send of the eviction path), the frame that found no room
  is dropped, one `warn` is logged, and the stream task goes on.
  *What "no room for the bound" has to mean (D1 of the QA, fixed in the TL review).* Room appears when the
  relay's `socket.send` of an earlier frame completes, and Linux reports a socket writable again only after
  about HALF of its send buffer (4 MiB at most) drained: a steady reader under 400 KB/s kept one frame waiting
  for tens of seconds and was cut off (30 frames/s of 4 KiB at 5.7 s, 100 frames/s at 18.7 s on the real stack).
  The listener of the business API (`browser_socket.rs`, `BrowserListener`) therefore sets `TCP_NOTSENT_LOWAT`
  (32 KiB) on every accepted socket (Linux; the WebSocket upgrade happens inside hyper, the socket is not
  reachable from the handler): the socket is writable only while fewer bytes than that are queued and not yet
  sent, and again as soon as the backlog is half of it. The relay's send then completes about once per frame
  the network takes, so the wait for room tracks the browser's reading to within the chunks the reader itself
  works in (a client that reads the socket in 64 KiB pieces frees a slot every 64 KiB / its rate): MEASURED on the real stack (release
  binaries, loopback, a client that reads 64 KiB pieces, the 5 s bound, a `yes` flood, the final binary): 30, 50, 70, 100 and
  150 frames/s of 4 KiB (85 to 355 KB/s as the client counted them) kept their sessions for 60 s each (before: 30
  and 50 were stopped at 5.7 s and 10.2 s); 20 frames/s (72 KB/s) kept it for 45 s, 15 frames/s (30 KB/s) was
  stopped at 35.7 s, 10 and 5 frames/s (28 and 18 KB/s) at 10.2 s and 5.4 s (with a lowat of 128 KiB 20 frames/s
  was stopped once at 31.8 s and 15 once at 8.5 s: the samples are noisy). So the floor under a SUSTAINED flood is some tens of KB/s (about the
  client's chunk divided by the bound, and a client stack that opens its window in larger chunks has a higher
  one); a bound of 10 s would halve it. Options weighed and
  rejected: counting bytes at the socket (the kernel signals writability as coarsely as it does, so a counting
  wrapper sees nothing finer), `TCP_INFO` acked bytes (Linux only as well, and the socket is unreachable the
  same way), a smaller `SO_SNDBUF` (stops the autotuning and caps the throughput of a fast link), a much longer
  bound (a dead browser found later, and the cost of D2 per stalled tunnel grows), dropping or coalescing the
  frames of a full channel (a terminal needs every byte: it changes the semantics). On other systems (the
  Windows and macOS development machines) the option is not set and the kernel's own behaviour remains.
  *D2, the serial cost.* Every stalled tunnel of an agent used to cost its stream one bound in turn (4 stalled
  browsers: 16 s before the agent's other traffic moved; real stack, seconds until a probe terminal of the agent
  answered, before: N=2 10.6 and 10.8, N=3 11.1, N=4 6.1, 20.2 and 21.0; after: N=2 5.6, 5.9 and 10.3, N=3 5.8, N=4
  5.1, 5.5, 5.8, 6.0 and 6.2). The frame that waited now also closes the OTHER
  tunnels of the same stream that held frames when the wait began and had none taken by its end: this task is
  the only sender into any of them and it was right here, so a channel that holds as much as it did has not had
  a frame read for the whole bound, which is the very test the frame that waited failed. An idle tunnel
  (nothing queued) and a consumer that took a frame in the wait are kept. Making the stream task never wait
  (a `try_send` and a timer per tunnel in a side task) was rejected: it needs somewhere to put the frames of a
  slow reader, and any bound on that place closes a slow-but-reading consumer under a flood, which is the
  policy it must not; the wait is also the only backpressure the agent has (one gRPC stream carries all its
  tunnels, so a slow reader slows its agent's other tunnels to its pace, which is not new). What stays: a tunnel
  that is not yet stalled when the first one is found (its kernel buffers and its channel are still filling, because
  the stream task cannot deliver to it while it waits) costs its own bound afterwards, so the worst case is still
  N bounds when the stalled tunnels fill one after another (one sample of nine: N=2 at 10.3 s).
  *D4, telling the browser.* The relay of the three local kinds sends through `relay_send`, which races
  `socket.send` against `TunnelGuard::stalled` (woken by the hub when it closes a tunnel for a stall): a relay
  stuck in a send to a browser whose window is closed used to stay, with its socket, until the browser read
  again (the QA saw no exit for 70 s). It now ends, offers the socket a close frame (1013, "the session was
  closed: its output was not being read") for one second and drops it. A browser that really stopped reading
  has a full socket and sees the end of the connection when it reads again; one that was cut off while still
  reading gets the frame.
  *D5, a metric.* Not added to `/metrics`: it is four gauges pinned by four snapshots and read by scrapers; a
  counter there belongs to a decision about that surface. The record is the `warn` ("tunnel closed: its consumer
  did not read for the whole bound while its channel was full", one per tunnel, the session id and the server id,
  never a byte of the payload) and, since VEZHA-171, a process counter of the hub (`stalled_closed` among the
  `TunnelRelayCounters`, one per tunnel actually removed; the running total is the `total` field of that line,
  the same convention as the refusals of VEZHA-174; `tunnel_relay_stats()` reads it in tests).
  `a_stalled_tunnel_consumer_freezes_only_its_own_agent` stays as the proof that a stall SHORTER than the bound
  still holds its agent (telemetry and a command result), and now also that nothing is cut off before it. The
  real-socket tests of the policy are `tunnel_relay_tests.rs` (the real relay behind the real listener over
  loopback TCP, no database: steady readers at 30, 50 and 100 frames/s, a browser that reads nothing, three
  stalled tunnels of one agent, the close frame, and the source pins).
  *The NATS publish of the agent loop (VEZHA-171 QA).* The loop also awaits `nats.publish` for the telemetry it
  accepts and for the frames of a NATS-relayed session; the client's queue holds 2048 commands, so a connection
  that is down or wedged for long would hold EVERY agent's loop (the client is shared), not one tunnel's. Each
  of those publishes is bounded by `NATS_PUBLISH_BOUND` (2 s, `AgentHub::publish_to_nats_bounded`): the message is
  dropped (counted in `nats_publish_dropped`, one warn with the running total) and the NATS publishes of the loops
  pause (dropped and counted, no wait) for one bound; after the pause ONE publish probes (the others stay skipped
  while it waits): a probe the server takes ends the pause, one that times out doubles it (1, 2, 4 bounds, then 4),
  so a wedged NATS costs a loop one bound in five at most, not one bound per message, and a NATS that recovered
  loses the messages of one pause (a short blip: one bound = 2 s), not of the longest one. (The first QA cut
  paused for a fixed 4 bounds = 8 s whatever happened; the TL changed it.) The telemetry is stored whatever NATS
  does; a frame of a NATS-relayed session that was dropped is lost to that browser (core NATS is at-most-once
  anyway). The telemetry `SET` into Redis, awaited in the same loop right before the NATS publish, has the same
  bound and pause apart (`REDIS_PUBLISH_BOUND`, `redis_publish_dropped`): the connection manager of the redis
  crate (0.27) has no response timeout, so a Redis that took the command and never answered would have held the
  loop for good; a Redis that answers an error is not a wedge (the warn, no pause). Tests:
  `grpc_modes/tunnel_closed_tests/publish_bound.rs` (the wedged client of the VEZHA-240 QA: four commands of room,
  the fifth publish waits; paused-clock tests of the pause growth and the probe; a Redis stub that never answers
  a `SET`, `RedisStub::stall_sets`) and
  `a_wedged_nats_connection_does_not_hold_the_agents_inbound_loop` (database tier, the real ingress). The
  browser-node side (`run_terminal_nats_with_audit`, `socket.send`) blocks only that session's task: the NATS
  client drops the messages of a subscription whose queue is full (a slow consumer) and never waits for it.
  A companion tunnel is judged by a lower bar than the one that waited: it needs ONE frame queued and none taken
  in the whole bound, not a full channel, so a healthy terminal whose browser stalls for the whole bound while a
  sibling stalls too is closed with it (`a_healthy_bursty_tunnel_beside_a_stalled_one_...` pins the healthy case:
  a reader that takes frames inside the bound is kept).
- **What closes what:** the end of stream G closes exactly the tunnels recorded with G (the three kinds,
  as many as there are, whether or not G still owned the registration), after the bytes already queued.
  Tunnels of a newer generation are untouched, so are tunnels of other servers. A tunnel opened while no
  stream is registered (the stream ended between `is_online` and the registration) is not recorded and
  reads closed at once; its start command is not sent.
  **A registration closes the tunnels of the stream it replaces** (VEZHA-199 TL): a replaced stream is
  superseded (the agent opened a newer one, so it stopped the old one's sessions; commands and keystrokes
  route to the newer stream), so `register` sweeps the tunnels of the server recorded with an OLDER
  generation, after releasing `connections` (lock order), without waiting for the old stream to be noticed
  dead (a half-open peer: the h2 keep-alive, 34.2 s measured). Tunnels recorded with the new generation
  (opened after the insert, before the sweep: `tunnel_senders` is held while the generation is read) stay.
- **The relay and the agent:** when the hub closed the tunnel (`TunnelGuard::agent_stream_ended`) the relay
  sends no stop command (the agent stopped its sessions with the stream, and the stop would go to a newer
  stream that never ran the session); the audit `TerminalClose` row is still written by the normal exit
  path of `ws_terminal`. What the user sees afterwards: the frontend's own "[disconnected, reconnecting...]"
  and a fresh terminal on the new stream. The START command of a tunnel goes to the stream the tunnel was
  recorded on, or to nobody (`AgentHub::fire_command_on_tunnel`, VEZHA-199 TL): a newer stream that registered
  between the registration of the tunnel and the command no longer gets a shell started for a tunnel that is
  closed (an orphaned shell until that stream ended). The generation is compared under the lock the sender
  is taken from, not through the flag, which the sweep sets only after the newer registration is visible.
- **Not covered, by design:** a tunnel relayed over NATS (the browser on another node than the agent's
  stream) cannot be told that the stream ended without a new subject or message (a wire change): it keeps
  its old behaviour and is listed in `PINNED_QUESTIONABLE` of suite 5 with the follow-up. The explicit
  eviction of an old stream (VEZHA-175) and the full-channel send timeouts (VEZHA-171, VEZHA-200) are not
  part of this change.
- **The ordering seam of the tunnel steps (VEZHA-247):** the 200-round race test above meets the orderings of the
  generation/start logic by chance (CPU load) and did not notice a planted `==` -> `>=` in the generation filter of
  `fire_command_on_tunnel`. `AgentHub::gate_tunnel_step(TunnelStep)` (`cfg(test)`, compiled out of every other build:
  the field, the gate type and the three call sites are all `#[cfg(test)]`, there is no `cfg(not(test))` branch) parks
  the hub once at `BeforeGenerationRead` or `AfterGenerationRead` (in `register_tunnel_with_stop`, under the registry's
  write lock) or at `BeforeStartSend` (in `fire_command_on_tunnel`, after the generation matched and the sender was
  taken, nothing sent). 4 tests in `agent_hub_tests.rs` run the steps of each race one at a time with no sleep (a
  newer stream registering between the generation read and the insert; a start in flight when a newer stream
  registers; a tunnel recorded on the newer generation before the sweep; the old stream's cleanup against the newer
  registration, in both orders). The late arrivals the race test logs (`VEZHA-247 late:` lines, a count with
  p50/p90/p99/max at the end) were all tunnels of the NEW generation registering late, never a leftover of the old one.
- **Open point, the agent side of a start that lands behind the stop (VEZHA-247 TL):** a start in flight when a newer
  stream registers is sent with a clone of the OLD stream's sender, so it is queued on the old stream after that
  stream's stops and after `SessionEvicted` (never on the newer stream: tested). The real agent
  (`agent/src/grpc/stream.rs`) handles one message at a time and returns at `SessionEvicted` (`stop_all`), so in the
  normal replacement it never reads that start: no shell. It would start one only when the replacement was NOT an
  eviction (the flap breaker refused it: more than 3 evictions of one server in 60 s, i.e. two live processes with one
  server id): the old stream stays open, `TerminalStart` runs `TerminalManager::start_session` after the stop was a
  no-op, and the `AgentStopOnDrop` of the relay sends its stop with `fire_command` to the CURRENT stream, never the
  old one. The shell then has no tunnel and no reader (nothing can type into it or see it) and lives until the 30 min
  idle reaper or the end of that stream. A hub-side guard would be a compensating stop sent on the same sender after a
  start that was sent to a tunnel closed meanwhile (the guard would need its own stop command); it was not added
  (a change of the hot send path for a misconfigured-fleet edge, no product change in this ticket). Owner/follow-up note,
  not covered by a test.
- **The command waiters end with their stream (VEZHA-248):** `AgentHub::send_command` registered its waiter keyed by
  server id only, and nothing removed it when the stream the command went to ended, was evicted or was replaced, so
  the caller (and the route behind it) waited the whole 30 s for a result that could not come. Each waiter now records
  the generation of the stream it was sent to (read under the same `connections` read lock as the sender, so the entry
  is inserted atomically with respect to a registration), and `register_relaying` (the replaced generation: evicted
  or, when the flap breaker refuses, left open) and `deregister_relaying` (the ending generation, owner or not) drop
  the senders of exactly that (server, generation) with `AgentHub::fail_command_waiters`, after `connections` is
  released (lock order `connections` -> `command_waiters`, never the other way). The caller gets the existing
  `Command waiter dropped` (`COMMAND_WAITER_DROPPED`, 500 `0x000D0008` like before): no new code, no new text, the
  HTTP shape of the routes is unchanged. A waiter of a NEWER generation of the same server is never touched by the
  old stream's end (generation compare, not server id). A result that arrives after the drop finds no entry and is
  the existing counted "nobody waits for it" frame (`unmatched_command_results`, no log line); one for a live waiter is
  delivered as before; the 30 s timeout stays for a stream that is alive and silent. Not changed: the hub's
  generation/sweep logic, the live session counts, the tunnel registry and frames, the NATS relay, the routes.
  `fire_command` and the tunnel start/stop commands have no waiter and are not affected.
  `grpc_modes/command_waiter_tests.rs` (plain, no database, no sleeps: a real hub, a fake agent stream and the PAUSED
  tokio clock, so a hub that still left the waiter to its 30 s timer fails the 1 s bound in virtual time at once):
  the round trip, the end, the eviction, the replacement the breaker does not evict, the old stream's end against a
  newer stream's waiter (both orders), twelve waiters of one stream and another server's waiter, the late result, the
  30 s timeout, a server with no stream, a closed channel, and a stress test of callers racing registrations and ends.
  Every test checks the waiter map is empty afterwards. On the base commit six of the twelve fail (end, eviction,
  replacement, late result, old end vs new waiter, many waiters) and six pass (the unchanged behaviour).
  Owner note: a command that went to a stream that is REPLACED but not evicted (the flap breaker refused: two live
  processes with one server id) fails at once too, although that old stream is still open and could in theory
  answer (on the base such a late result was still delivered while the caller waited). The agent that replaced it
  owns the server and the hub no longer routes to the old stream (it already closed that stream's tunnels and
  refuses its telemetry), and the caller is told at once that the way back is lost, which is all a 30 s wait would
  have told it unless the old process happened to answer. The route does not retry: an integrity or forensic write
  leaves its `reply_lost` row, so the outcome is recorded as unknown. Say so if the old behaviour is wanted for that
  case (the change would be to sweep in `register_relaying` only when the verdict is an eviction: the stream's own end
  still drops its waiters).
  QA of VEZHA-248 added three plain tests: the lock discipline (while the registry of the waiters is held, the sender
  stopped at its insert still holds the `connections` read lock that gave it the generation, so no registration can
  replace the stream and sweep the old generation in between); a cancelled caller (its future dropped, as for an HTTP
  client that went away; the entry is left by `await_result`, which is not new) loses its entry with its late result
  or with the end of its stream; and a command that waits for a registration is sent to AND recorded for the new
  stream, so the sweep of the replaced generation cannot take it. Owner notes (not changed here): on the NATS relay (`handle_nats_command`) a
  dropped waiter reaches the HTTP node as the reply `success: false` with the text `Command waiter dropped` (as every
  hub error already did there: the base answered `Command timed out` the same way), so a forensic or integrity write
  through the relay that loses its stream leaves no `reply_lost` row on that path (the HTTP node maps the reply to
  the agent's own `success: false`, `0x000D0033`, which is unaudited).
- **Tests:** 12 in `agent_hub_tests.rs` (every end order of three streams, the reference model over random
  lives of streams and tunnels, two stress tests: tunnels opened while streams register and end, and stale
  cleanups against a newer stream's tunnel) and 6 in suite 5 (all three kinds on the old stream, on the new
  stream, the old stream ending before the new one registers, three overlapping reconnects, the plain end,
  the race through the whole path); the QA added 5 hub tests and the 200-round race test, the TL review 5
  hub tests (the registration's sweep: at once, first registration, the sweep that must leave a tunnel
  recorded with the new registration (steps of the race run one at a time by holding the registry),
  a registration not held by a stalled consumer, a stress test over exactly-when-replaced) and rewrote
  three suite-5 tests whose old tunnels now close at the registration;
  the lock-order stress tests and the two race tests that hold the registry are bounded by
  `bounded` (60 s), so an inversion fails instead of hanging the run;
  **planted failures that survive, by design:** the sweep at a stream end for a cleanup that does NOT
  own the registration is redundant since a registration sweeps the generations it replaces (planted
  failure "sweep only when the cleanup owned it": equivalent in every observable behaviour, the end-of-stream
  sweep stays as defense in depth, which is what the ticket text asks for); a plain `fire_command` in
  one of the three start-command call sites of `main.rs` is caught only by the source pin
  `the_three_tunnel_kinds_start_their_session_through_fire_command_on_tunnel`, not by behaviour (the window is
  the time between two statements);
  `tunnel_terminal_closes_when_the_agent_goes_away` and
  `tunnel_an_oversized_agent_message_tears_the_agent_connection_down` were flipped (they pinned the dead
  tunnel).

#### A dead tunnel closes, an exited session closes (VEZHA-147)

Two defects of the browser socket of a tunnel (terminal, VNC, docker exec), both found by VEZHA-48:

- **(A) The agent side is gone.** Verified on the tip before the change (`grpc_modes/tunnel_end_tests.rs`,
  plain, real relays over loopback): a LOCAL tunnel already ended with the agent's stream (VEZHA-199) but the
  socket was dropped with no close frame (the browser reports a plain 1006); the NATS-relayed tunnel already
  closed with a normal frame (VEZHA-240). Now the local relays (`run_terminal_local_with_audit`,
  `relay_local_loop`, so VNC and docker exec too) tell the browser with the same close frame as the relayed
  ones (`tell_browser_agent_gone`: code 1000, the fixed reason `the agent's connection ended`, bounded to 1 s
  like the stall notice, and only when the hub closed the channel; a user close, a send failure and a stall
  are unchanged). The hub's registry entry and the live session count are released by the existing guards
  (`TunnelGuard`, `RemoteSessionGuard`), once; there is no new counter.
- **(B) The agent reports the session over.** The proto frame is `TerminalData.action = EXITED (4)` for a
  terminal and a docker exec, `VncData.action = STOPPED (4)` for VNC (a VNC `ERROR` is only a notice: the agent
  keeps the session, so it stays traffic; `STARTED` stays an empty traffic frame). The frame carries NO exit
  code, only `data`: empty for a shell that ended, the text `Failed to start terminal: ...` when the shell could
  not start. Until VEZHA-147 the hub dropped the action, relayed the data (an EMPTY message for the usual
  frame) and left the socket open. Now `handle_agent_message` relays the data only when there is some, then ends
  the session (`AgentHub::end_session_of_agent`, the one hook in `grpc_modes.rs`; it is there because the action
  is read nowhere else and the registry entry lives there): a local entry is removed with its
  `stream_ended` flag set first (the relay then reads the queued bytes, a closed channel, sends the close frame
  above and sends NO stop to an agent that ended the session itself); a NATS-relayed session of that agent leaves
  the record and its browser node is told with an `ended` message (the shape of the VEZHA-240 `closed`
  message, with its own reason, see the TL decision below), published AFTER the payload.
  Only the agent the session was opened for can end it. The audit rows of a terminal are written around the
  relay exactly as before (the relay returns, `TerminalClose` follows); the hub's generation and sweep logic and
  the size limits are untouched.
- **Proof:** `grpc_modes/tunnel_end_tests.rs` (11 plain tests: A local, A by replacement, A relayed, B with and
  without a payload local and relayed, a foreign agent's or an unknown session's frame closes nothing, traffic
  frames unchanged, user close unchanged: one stop, no frame from the server), and the database-tier
  `tunnel_terminal_an_exited_notification_relays_its_payload_and_closes_the_socket` and
  `tunnel_terminal_closes_when_the_agent_goes_away` (both flipped: they pinned the empty frame, the open
  socket and the missing close frame). Planted failure: the exited frame ignored again fails the B tests.
- **Not done:** a relayed session whose agent node dies without publishing anything still ends only through
  the silence watchdog of the browser node (about 209 s); the exit code of the shell is not in the frame.
- **QA of VEZHA-147 (owner notes and extra proof).** Extra plain tests in `grpc_modes/tunnel_end_tests.rs`: the
  exited frame racing the user's close (15 rounds per kind: nothing left, at most one stop, never two), a storm of
  exited frames (every one twice, at once, 24 sessions of three kinds: the counts go 8/8/8 to 0/8/0 to 0/0/0,
  never negative, the other kind untouched and still relaying, no stop), and a repeated exited frame of a relayed
  session (one `ended` message, no `closed`, the late frame is not published, both nodes hold nothing). Database tier:
  `tunnel_terminal_audit_rows_are_the_same_whichever_side_ends_the_session` (four sessions ended by the user, by
  an exited frame with and without a payload and by the end of the stream: one open, one command and one close
  row each, the rows identical but for their time). Decisions for the owner, none of them a defect of this
  change: (1) the BROWSER does not look at the close code: any close of a tunnel socket (1000 as well as the old
  1006) reconnects with a new session after the `[disconnected, reconnecting ...]` note, and a successful open
  resets the back-off, so a shell that ends at once (an `exit` typed, or `Failed to start terminal: ...`) now
  reopens a new shell about every 0.25 to 0.5 s (plus the access probe) for as long as the tab is open (it used to stay open and dead); every
  reopen writes a `TerminalOpen` and a `TerminalClose` row. Whether a close with 1000 should stop the
  reconnect (and the terminal show `[the session ended]`) is a frontend decision. (2) On the NATS path the
  browser node still publishes a `stop-*` after the `closed` message and the agent's node forwards it, so an agent
  that ended the session itself gets one redundant stop (a no-op in the agent); the local path sends none.
  (3) The frame's kind is not checked: an exited frame of a terminal naming a VNC session of the SAME agent ends
  that session (the data frames never checked it either).
- **TL decision (VEZHA-147): a shell that exits must not respawn, an agent restart must reconnect.** Decision
  (1) of the QA note above was decided in this ticket, because closing the socket correctly turned a dead tab
  into a respawn loop (the frontend reopens after every close and a successful open resets its back-off).
  Options considered: (a) stop the reconnect on any close with code 1000: refused, the stream-end close (an
  agent restart) is also 1000 and MUST reconnect, and the code is the same for both; (b) a new close code (a
  4000-range code) for the session end: refused, proxies and the browser handle application codes unevenly and
  the reason text is already the fixed, visible discriminator; (c) the frontend counts quick re-ends and gives
  up: refused, it still opens and audits a few shells and guesses; (d) chosen: the two ends carry DIFFERENT fixed
  reasons and the frontend stops only on the session one. Backend: a session the agent reported over closes with
  code 1000 and the reason `the session ended` (`SESSION_ENDED_CLOSE_REASON`); the end of the agent's stream
  keeps `the agent's connection ended` (both bounded to 1 s as before). Locally the second hub flag is
  `StallSignal::session_over` (the struct every holder of the entry already shares), set by
  `end_session_of_agent` together with `stream_ended`, read only by the relay through
  `TunnelGuard::agent_ended_session`; the generation, sweep and live-count logic do not read it. On NATS the
  node of the agent publishes the new message `vezha.tunnel-out.<session>.ended.<server id>` (empty body,
  `TUNNEL_OUT_ENDED_KIND`, after the payload) instead of `closed` for a session end, and
  `classify_tunnel_out` answers `TunnelOutVerdict::Ended`, which needs the owner token exactly as `closed`
  does. Wire compatibility between nodes of different versions: an old browser node has no kind `ended`, takes
  the message for one empty payload frame (what a `closed` was before VEZHA-240: a no-op for the clients) and
  keeps the pre-change behaviour for a session end (the socket stays until the silence watchdog, about 209 s);
  an old agent node publishes `closed` for everything, which a new browser node ends with the stream-end reason
  (reconnect). Neither mix produces a loop or a wrong close. Frontend (`websocket.service.ts`):
  `connectReconnecting` stops for good, without a probe or a retry, when the close is exactly 1000 with the
  reason `the session ended` and calls the new `onSessionEnded` (terminal and docker exec print
  `[session ended]` and keep the scrollback; VNC shows the disconnected state); every other close (the stream-end
  reason, 1006, the stale watchdog's `stale`, any other text or code) still reconnects. Proof: backend plain
  `a_session_end_and_a_stream_end_close_with_distinct_reasons_on_the_local_and_the_nats_path` (the pair for the
  three kinds, locally and relayed, with the `ended` and `closed` subjects), `an_ended_message_needs_the_sessions_owner_like_a_closed_one`,
  and the B tests of `tunnel_end_tests.rs` now assert the new reason (the A tests the old one); frontend
  `websocket.session-ended.spec.ts` (no new socket and no probe after a session end, a shell that exits at once
  does not respawn over three rounds, six kinds of other closes still reconnect, an agent restart reconnects and
  the reconnected session may still end for good) and one case in `terminal.reconnect.spec.ts`. Owner notes
  (text only, nothing changed): the silence watchdog of about 209 s still ends a relayed tunnel whose agent node
  dies without publishing anything (the reconnect then follows, as for any non-session close); a browser that
  does not read can leave the relay inside `socket.send` of the close frame (the 1 s bound ends the send, the
  rest of the queue is not flushed), the same as the stall notice of VEZHA-241.

#### Evicting a replaced stream (VEZHA-175, spec BR-022)

Until VEZHA-175 a registration that replaced a live one only dropped the hub's sender of the old
stream: the old stream was never told (`SessionEvicted` is in the proto and was never sent), stayed open
and was still read, its telemetry overwrote the newer stream's sample and was published to Redis and
NATS, and its agent kept the shells of the tunnels the hub had closed. Now `AgentHub::register` returns a
`StreamRegistration { generation, cancel }` and, when it replaces a live registration:

- **Tells the old stream, bounded.** The stop command of every session whose tunnel the registration
  closes (terminal 9, VNC 4, docker exec 17: `register_tunnel_with_stop`, pinned at the three call sites in
  `main.rs` by `the_three_tunnel_kinds_register_with_the_stop_command_of_their_session`) and then ONE
  `SessionEvicted` with the static reason `replaced by a newer connection with the same server identity`
  (`SESSION_EVICTED_REASON`, no ids) are queued with `try_send`, in that order, BEFORE the hub's sender of
  the old stream is dropped: the old stream's channel ends after the notice. A full channel (an agent that
  stopped reading) hands the rest to a spawned task that waits at most `EVICTION_SEND_TIMEOUT` (5 s) and then
  drops it and its sender clone, so `register` never waits for the old stream and no hub lock is held while
  anything is sent. A closed channel takes nothing. The NEW stream is sent nothing.
- **Cancels the old stream's read loop** (`StreamRegistration::cancel`, selected in `run_agent_loop`
  while waiting for a message AND while handling one, so a handler stuck on a stalled tunnel consumer does not
  keep an evicted stream alive; the policy loop's send selects on its cancel too). The cleanup of the cancelled
  stream still runs and, holding the old generation, leaves the newer registration alone
  (`deregister_if_current`).
- **Guards the sample and the publishes by the generation** (VEZHA-200 part 1): `store_telemetry(sid,
  generation, sample)` checks the generation and writes under one hold of the `connections` read lock (then
  `latest_telemetry`: the lock order) and returns whether it stored; `handle_agent_message` publishes to
  Redis and NATS only when it did. A replaced stream's late sample, the sample of a duplicate the breaker did
  not evict, and a sample of a stream that has ended (it would stay for ever) are all refused. (Part 2 of
  VEZHA-200, bounded sends to a stuck agent, is VEZHA-241 and not part of this.)
- **Flap breaker** (`EVICTION_FLAP_MAX` = 3 evictions per server within `EVICTION_FLAP_WINDOW` = 60 s, in the
  hub, per server id): the REAL agent answers `SessionEvicted` by returning `Ok(())` and sleeping a FIXED 5 s
  before it reconnects (`agent/src/grpc/stream.rs`, `run_agent_loop`), and fielded agents cannot be changed, so
  two live processes with one server id (a cloned machine, a server without an identity secret) would evict
  each other every ~5 s for ever. The fourth replacement within the window is NOT an eviction: the newer
  registration owns the hub entry, the older stream is neither told nor cancelled (it stays connected; the
  sessions of its closed tunnels are still stopped), its telemetry is refused, a `warn!` names the server, the
  count and the window (no secrets). A refusal is not recorded, so a quiet window resets the breaker (a sliding
  window: an eviction expires exactly one window after it). Memory: a `VecDeque` of at most three times per
  server in a leaf `std` mutex, a server forgotten once all its times expired (swept at most once per window, on
  a registration). A server with a stream registered for the first time, or after the previous stream ended,
  uses none of its allowance.
- **Lock order** is unchanged: `tunnel_senders` -> `connections` -> `latest_telemetry`. `register` releases
  `connections`, then takes the breaker mutex (a leaf: nothing is awaited or locked inside), then the
  `tunnel_senders` write lock for the sweep, then sends with no lock held; `store_telemetry` takes
  `connections` (read) then `latest_telemetry`, the same pair as `deregister_if_current`.
- **Not done, by design:** no stack of registrations (it would route commands into a black hole for up to
  ~35 s until the keep-alive ended a half-open stream), and no cross-node eviction: the hub is per ingress
  node, so one server id connected to two ingress nodes keeps both streams and both publish to Redis and NATS
  (last write wins). A command already sent to an evicted stream whose result never comes back times out
  after 30 s as before.
- **The breaker's fallback does not leave the server half-down** (TL review). The streams the breaker did not
  evict stay open, refused and never told. The hub remembers them (`EvictionLog::refused`, weak senders, in the
  same leaf mutex, removed by the stream's own cleanup, pruned of dead streams on every refusal and sweep: at
  most one entry per open stream). When the stream that OWNS the server ends (`deregister_if_current` removed
  the registration) it sends each of them `SessionEvicted` with its own static reason
  (`SESSION_EVICTED_OWNER_ENDED_REASON`: `the connection that held this server identity ended: reconnect to
  take it over`) and cancels its loop; the real agent then reconnects after its fixed 5 s as a FIRST
  registration, which costs the breaker nothing. Before, the surviving live agent was never routable again
  until its process restarted (measured: permanent; with the breaker off it recovered in 2 s). Tests: the
  seven hub tests starting at `when_the_owning_stream_ends_the_streams_the_breaker_refused_are_told_and_cancelled`
  and `the_streams_the_breaker_refused_are_told_to_reconnect_when_the_owning_stream_ends` in
  `grpc_ingress_tests.rs`.
- **A cancelled call leaves no registration behind** (TL review, QA minor 3). `agent_stream` made the
  registration in the handler future and tonic drops that future when the client resets the call: dropped
  after the map insert (the sweep of the tunnels is an await), it left a registration with a dead channel (the
  server showed online and every command failed, until the agent's next registration). The registration is now
  made inside the task that owns the stream's whole life (the handler waits for it on a oneshot, so the
  response still comes after the registration, as before); the task reads the reset stream, ends and runs the
  cleanup. Test: `a_call_cancelled_while_its_registration_is_being_made_leaves_no_registration_behind` (the
  call is parked in `register` behind a held tunnel registry, reset by the client, then released; it failed
  before the change: the registration stayed for ever).
- **Hub test seams** (`cfg(test)`): `AgentHub::new_with_flap_limit` (the breaker off or tuned),
  `eviction_log_len`, `eviction_log_entries`, a scheduling point (`yield_now`) between the generation check
  and the write of `store_telemetry`, inside the critical section, which gives the stress test a window to
  catch a check and a write split across two lock holds, and `gate_stores` / `ungate_stores`, which park a
  store at that point so that `a_registration_waits_for_a_store_that_has_passed_its_generation_check` runs the
  steps of the race one at a time (the stress test alone let the planted failure "check and write under two
  lock holds" survive).
- **Tests:** 24 plain in `agent_hub_tests.rs` (exactly one notice and a closed channel, nothing for the first
  registration or after an end or for another server, the stops before the notice with their own command
  types, only the replaced stream's own sessions, a gone channel, the cleanup of an evicted stream, a full
  channel (registration and hub not stalled, the notice delivered within the bound, dropped after it with the
  sender released: paused clock), the generation guard, the late-store stress test, the breaker (fourth
  replacement refused, refused eviction still stops sessions, the sliding edge at 59.9 s / 60.0 s, per server,
  not used by first registrations, bounded memory), two stress tests (everything at once with the breaker off,
  and with it on) and the call-site pin), the 4-stream reference model extended with who must have been told
  (2520 interleavings), 4 DB tests in `grpc_ingress_tests.rs` (the real ingress: the flipped
  `a_second_stream_for_one_server_evicts_the_first`, which keeps the `duplicate_connection` snapshot name and
  records the new behaviour, `two_live_processes_with_one_server_id_stop_evicting_each_other_after_three_evictions`
  with the quiet minute on the paused clock, `an_unevicted_older_stream_neither_overwrites_the_sample_nor_publishes_to_redis_or_nats`
  (the Redis stub now counts `SET`s), `an_evicted_stream_stuck_on_a_stalled_tunnel_consumer_still_ends_and_cleans_up`,
  `concurrent_duplicate_connections_and_stream_ends_leave_nothing_behind`) and 2 in suite 5 (the new stream
  online and told nothing throughout; the old sessions stopped before the notice and the sockets closed). Existing
  suite-5 tests of the reconnect scenarios were adapted: the cleanup of the old stream now runs by itself
  at the registration, so they read `AgentHub::stream_cleanups` before the newer stream connects.
  The snapshot `grpc/duplicate_connection.snap` is the only one that changed (4 lines replaced by 6).

### gRPC suite follow-ups: the policy refresh period and geo recheck, the stream direction, the free port (VEZHA-183)

Test-only leftovers of the VEZHA-49 review. No production file changed, no cfg(test) seam was added
(`grpc_modes.rs`, the proto files and `stack/`, `ci/`, `scripts/ci/` are untouched; the swagger pin is
unchanged).

- **Reconciled first.** Item 3 was written against `duplicate_connection_and_reconnect`, which
  VEZHA-175 renamed (`a_second_stream_for_one_server_evicts_the_first`, same snapshot name
  `duplicate_connection`); the multi-condition assert was still there. Items 1, 2, 4 and 5 were all
  still open (VEZHA-158/160/168 touched none of them).
- **1. Geo recheck in the 30 s loop** (`grpc_ingress_tests/policy_refresh_tests.rs`,
  `the_policy_refresh_rereads_the_geo_blocks_for_the_ip_the_hello_reported`, DB tier). The ingress has a
  GeoIP reader built by the test (`build_geoip`); the agent reports a DE address (the loopback peer is RU,
  which the seed blocks globally). A refresh with nothing changed says Active (the loop looks up the
  IP of the hello, not the peer's); a global `Country DE / Ingress` block inserted after the hello makes
  the next refresh say Ignore with `GeoBlocked`, the hub drops the stream's telemetry under the
  `GeoBlocked` counter, and after the block is deleted the next refresh says Active and the same stream
  is stored again. Planted: the policy loop's `geoip` replaced by `None` fails it at the Ignore check.
- **2. The period, exactly** (`the_policy_refresh_period_is_exactly_30_seconds`, DB tier). The paused
  clock stops at 29 s of a period (nothing is sent, waited for 200 ms of real time so the database reads
  of a refresh would have arrived) and takes the 30th second (the refresh must arrive, and within 700 ms of
  real time from the welcome), twice in a row. Planted `30 -> 29` fails at "a message after 29 s"; planted
  `30 -> 31` still sends the refresh, but only after the resumed clock has run the missing second in real
  time (it arrives about 1.0 s after the welcome, three attempts in a row), which the 700 ms bound refuses.
  The ticket's own "+2 s" would NOT catch 31 (the timer fires at 31 on the jump), so the exact second is
  taken instead. Both checks are only true while less than a second of real time has passed since the
  policy loop started (the paused clock keeps running in real time once resumed), so an attempt that is
  slower than 700 ms from the welcome is thrown away and repeated on a new stream (3 times, then the test
  fails with a message that names both causes: a slow machine, or a period longer than 30 s) instead of
  being judged. It is a dedicated test, so **no snapshot label changed**:
  `handshake_policy_refresh` keeps its 25 s / 35 s / 65 s / 95 s labels (its 25 s + 10 s jumps still
  accept any period from 26 to 35 s; this test is the pin), and its text still says the geo recheck is
  not exercised there, which stays true.
- **3. `a_second_stream_for_one_server_evicts_the_first`:** `assert!(admitted_second && old_commands == 0 &&
  new_still_open)` is three asserts with a message each (and `routed_to_new` has one). Same coverage.
- **4. Stream direction in the inventory guard** (`RpcShape`, `rpc_shape`, `shape_violations`).
  `rpcs_of` now reads whether the REQUEST and the RESPONSE of an rpc stream, instead of `rest.contains("(stream ")`
  (true for either side). `every_rpc_of_the_enrollment_and_agent_control_services_is_covered_or_listed`
  asserts the shapes (three unary Enrollment methods, `AgentStream` bidirectional);
  `the_stream_direction_of_an_rpc_is_read_from_its_line` pins the reader (spacing, `streamer.Req` is not the
  keyword); a line the reader cannot parse panics instead of reading as unary; and
  `a_planted_change_of_direction_in_the_protos_is_caught_by_the_guard` plants four changes in the proto text
  (MintCert client-streaming, JoinWithOtp server-streaming, AgentStream server-only, AgentStream
  client-only): each is reported against its own method. The old check let the last two through
  (`AgentStream` was still "the one that streams"). Planted on a copy with a modified proto file read by
  the guard (MintCert made client-streaming): the guard fails. `live_view.proto` (a server-streaming
  `Subscribe`) is out of scope of this suite, which covers the Enrollment and AgentControl services only.
- **5. `start_on_free_port`** (`fake_agent.rs`). The servers take an address, so the port is still
  picked by binding and releasing a listener (a listener cannot be handed over without changing
  `run_ingress_server` / `run_enrollment_server`, which are production signatures), but the start is no
  longer "a TCP connect succeeds" (a foreign listener answers that too). The server is run with a
  `Shutdown` future that reports its first poll, and tonic binds the address BEFORE it first polls that
  future (`Server::serve_with_shutdown`, tonic 0.12), so the report means THIS server holds the port; a
  server whose bind failed ends without it and the attempt is repeated on a new port (8 attempts).
  Plain tests: `a_port_held_by_a_foreign_listener_is_not_counted_as_ours` (the foreign port is picked first,
  the returned one is the second), `a_free_port_is_returned_with_a_server_that_listens_on_it`,
  `eight_foreign_ports_in_a_row_fail_the_start_with_a_message`. The "uncovered" note in
  `http_characterization_streaming_tests.rs` was updated.
  QA (VEZHA-183): the tonic claim was read in the vendored `tonic-0.12.3` (`Server::serve_with_shutdown`
  builds `TcpIncoming::new(addr)`, a synchronous `std::net::TcpListener::bind` + listen, and only then
  awaits the server loop whose `select!` first polls the stop future), for both `run_ingress_server` and
  `run_enrollment_server`, so the first poll implies a held port and a failed bind never polls. Added
  `servers_started_at_once_each_hold_their_own_port` (24 concurrent starts: distinct ports, each
  answering); it is a stress guard, not a pin of the race (the kernel rarely hands one released port to
  two pickers at once), the foreign-listener test above is the pin.
- **Owner notes (not done, by design).**
  - *Splitting `grpc_ingress_tests.rs` (about 14 000 lines):* not done, it conflicts with every parallel
    gRPC ticket. New tests of this ticket went into a submodule (`policy_refresh_tests.rs`) to add no
    conflict. Do the split (enrollment, handshake, telemetry, transport) when the board is quiet; the
    `THIS_FILE` guards (`COVERED_METHODS` checks `async fn <name>(` in the main file only) must then
    read the submodules too.
  - *Stale clone databases:* not swept. A clone name `vezha_t_<uuid>` carries no creation time, so
    "older than N hours" cannot be told from the name, and a sweep at the start of a run would drop the
    clones of a run in progress on a shared server. The safe cleanup is the whole disposable container
    (see "Stale databases" above).
  - *nextest partitioning:* not done; the DB tier is about 130 s locally (2 to 4 min expected on a CI runner
    with a tmpfs Postgres), partition only past about 5 min.
  - CI notes of the ticket for VEZHA-50 (already in section 6): `NO_PROXY=127.0.0.1`, a Postgres superuser URL,
    `VEZHA_UPDATE_SNAPSHOTS`, `VEZHA_TOPN_DEFAULT` and `VEZHA_PROCESS_ENTRY_LIMIT` unset.
  - The exact-period test depends on real time being short between the welcome and the 29 s check (see
    item 2); on a machine so loaded that three attempts in a row take more than 700 ms the test fails
    with that message and is not a finding about the period.
- **TL review (VEZHA-183).** The ticket's commits touch no production file (`git diff a4144b91 <ticket tip>
  --stat`: TESTING.md, `fake_agent.rs` (cfg(test) and the test helpers), `grpc_ingress_tests.rs`,
  `policy_refresh_tests.rs` and one note string).
  - *`FRESH` = 700 ms kept.* Measured (4 CPUs, 8 test threads, the whole `grpc_ingress_tests` suite alongside,
    once with a compile running too): the 29 s check comes at 201 to 202 ms of real time (the 200 ms `ABSENCE`),
    the refresh at 30 s arrives 4 to 31 ms later, and the second period ends at 412 to 443 ms. So 400 ms of the
    budget are the two fixed absence waits and the variable part (the database reads of a refresh) is 12 to 31 ms
    against 290 ms of room: a host about 10 times slower still fits, and all three attempts must be slower to
    fail. A period of 31 s delivers its refresh 1.004 to 1.007 s after the welcome in every attempt (3 of 3), so
    the bound has about 300 ms of room on that side too; 850 ms would buy 150 ms of headroom and cost half of that
    margin. `ABSENCE` must not be cut instead (a refresh slower than `ABSENCE` after an early timer would let a
    29 s period pass as silent). Not changed. One residual: a stall of more than about 600 ms of the test thread
    between the start of the policy loop and the test reading the welcome is not counted by `began` and could fire
    the 60 s tick at the second 29 s check (a spurious failure, never a false pass).
  - *Geo test.* Each `World::create` is its own clone of the template database (`TestDb`, dropped on success,
    error and panic), so the `global_geo_blocks` row of `the_policy_refresh_rereads_the_geo_blocks_for_the_ip_the_hello_reported`
    lives in a database nobody else reads, and the test deletes it itself before its last check. The three refreshes
    land on the ticks at 30, 60 and 90 s of the interval (burst catch-up): each jump takes exactly one.
  - *`start_on_free_port`* waits for the bind signal with `LOADED_STEP` (a hang detector, like the other waits of
    the fake agent since VEZHA-142), not `STEP`.
  - *Mutations (TL, on throw-away copies, all caught):* policy loop `geoip` -> `None` (the geo test fails at the
    Ignore check); interval 31 s (the period test: three attempts of 1.004 to 1.007 s each, then the slow-machine
    panic); interval 29 s ("a message after 29 s of the period"); `rpc_shape` reading the request for the server
    side (`the_stream_direction_of_an_rpc_is_read_from_its_line` and
    `a_planted_change_of_direction_in_the_protos_is_caught_by_the_guard` fail); `start_on_port_from` counting a
    server whose bind failed as ready (`a_port_held_by_a_foreign_listener_is_not_counted_as_ours` and
    `eight_foreign_ports_in_a_row_fail_the_start_with_a_message` fail).

### Caller classes of the pool and its cooldown (VEZHA-251)

`PgPool::get` is `get_as(CallerClass::Standard)`; the four unauthenticated gRPC entry points
(`JoinWithOtp`, `ReconnectWithOtp`, `MintCert`, the hello admission) and the enrolment retry's
forced reconnect go through `GrpcRuntimeState::db()` and `force_reconnect_as` with
`CallerClass::Unauthenticated`, which is the only place a class other than the standard one is
asked for (a source pin in `grpc_modes/pool_cooldown_tests.rs` keeps it so; every HTTP handler,
`/api/health` included, stays standard). The class decides how long a caller waits for a
reconnect, its own or another caller's: the standard class has `POSTGRES_CONNECT_TIMEOUT`, the
unauthenticated one the shorter `UNAUTHENTICATED_CONNECT_TIMEOUT`. After a failed reconnect
`RECONNECT_BACKOFF` turns callers away at once, without queueing and without an attempt, and the
first caller after it tries for everybody; the pool and `db()` each log one `ERROR` per window,
the next one with `held_back=N`, never a connection string. The failure of an attempt that
stopped at the SHORT bound is held against the unauthenticated class only (a database that needs
longer than that is slow, not gone, and an unauthenticated flood must not be able to keep the
window open against authenticated requests); a failure that does not depend on the bound (a
refusal, a closed connection, the standard class's own timeout) holds every class off. A
forced reconnect that finds the connection already replaced by the caller it waited for makes no
attempt of its own. The test builds keep a zero window and a 300 s bound; the tests that need
the bounds make a pool with `with_reconnect_limits` and a clock they move by hand, and the
production values are pinned by source checks. The tests are in `grpc_modes/pool_cooldown_tests.rs`
(the dev's cases and the QA's: class isolation, queued waiters, cancellation, many waiters) and
`pool_backoff_tests.rs`; none needs a database.

Two limits of this design are known and accepted (VEZHA-251 TL):

* A database that needs longer than `UNAUTHENTICATED_CONNECT_TIMEOUT` (2 s) per connect, combined
  with a pool connection that is closed, keeps the unauthenticated paths (agent hello, join,
  reconnect, mint) unavailable until any standard caller reconnects the pool: their own attempts
  stop at 2 s and are held against their class for `RECONNECT_BACKOFF`, while a standard caller
  (the 60 s watchdog tick, any HTTP request, `alert_eval`) waits the whole 10 s, succeeds, and
  replaces the connection for everybody.
* The connect bounds say nothing once a connection exists. The database part of the three
  unauthenticated enrolment calls is therefore bounded as a whole
  (`GrpcRuntimeState::within_db_bound`, `ENROLMENT_DB_CALL_TIMEOUT`, 15 s; the hello admission has
  its own deadline): a connection that is up, answered its startup and swallows every statement
  ends such a call with the fixed `Internal` text and is not handed out again (`mark_stalled`).
  A server-side `SET statement_timeout` was NOT used: the pool connection is the one shared by every
  HTTP handler, audit export and report, so a number for them is a product decision, and a server
  that has stopped answering never enforces it. The authenticated HTTP paths still have no
  statement bound of their own (the session tick has one, VEZHA-218): left to the owner (a statement bound for the shared
  connection, with the longest legitimate statement measured first).
  The tests are the last four of `pool_cooldown_tests.rs`, over `FaultyPostgres::never_answering_a_query`.

### MintCert: the bootstrap token is spent by a mint, not by an outage (VEZHA-252)

`MintCert` took the token out of the process's store before its database work, so after an outage
the agent's retry with the same token answered `[0x000C0004] Invalid bootstrap token` instead of
succeeding and the agent had to be enrolled again (found by the VEZHA-182 QA). The token is now
TAKEN first (`consume_bootstrap_token`, one write lock: of any number of parallel calls with one
token exactly one gets it, so exactly one reaches the database) and is put back
(`restore_bootstrap_token`, compare-and-restore: a vacant slot only, the session unchanged so the
30 minutes are not extended, nothing when it has expired meanwhile) when, and only when, the
database work it guards fails: the database being down or timing out (`[0x000C0001]`), the owner
or server lookup failing (`[0x000C000D]`), the CA seeding failing (`[0x000C0010]`) or the identity
secret not being stored (`[0x000C0012]`). It stays spent after a mint that succeeded, after the
answers that say the token cannot be used (the owner is out, `[0x000C0004]`; the server is gone,
`[0x000C000B]`) and after a signing failure (`[0x000C0011]`: nothing is stored, a retry cannot
differ). An unknown or expired token never was in the store when the failure path could run, so
nothing restores it. The texts and codes of every answer are unchanged and there is no new code.

Decisions for the owner:

* Take-then-restore, not peek-then-remove. With a peek, two parallel calls with one token would
  both pass the check, both rotate `servers.identity_secret`, and the loser's secret would replace
  the winner's (what MintCert stores and when is VEZHA-181's and was not touched). With a take,
  the second call is refused while the first is at the database (`[0x000C0004]`, as for any
  token); if the first fails, the token is back for the retry.
* A call that is DROPPED before it answers (its caller cancelled or the connection went) gives the
  token back too, but only while no identity secret could have been stored (QA): a small drop guard
  (`TakenToken`) puts the token back, with the same compare-and-restore, when the call is dropped
  during the owner/server lookups, the CA seeding or the signing, and is cleared right before the
  statement that stores the secret. A call dropped at or after that statement leaves the token
  spent: whether the secret was stored is not known then (a statement the caller no longer waits
  for may still commit), and the agent enrols again as before. The put-back runs on a task, so a
  retry that arrives within microseconds of the drop can still answer `[0x000C0004]`. A signing
  failure leaves the token spent on purpose: the signing is local and deterministic, and the CA is
  cached for the life of the process, so a retry could not differ.
* The store is still the process's memory (VEZHA-168, not touched). With several replicas
  nothing changes: a token is valid only on the replica that issued it, a mint that reaches
  another replica is refused (`[0x000C0004]`) without touching the issuing replica's copy, and an
  outage on the issuing replica now leaves its copy usable instead of burning it. A restart still
  forgets every token.

The tests are `grpc_modes/mint_token_tests.rs`: plain (a dead endpoint, an endpoint that fails
every statement, one that holds every statement) for the survival of the token, the refusal of a
parallel call while one holds the token, never restoring an unknown or expired token, and the
compare-and-restore store half plus a source pin; and the database tests (`#[ignore]`, through
`FaultyPostgres::forwarding` and column renames as planted faults) for the reported case end to
end, sixteen parallel calls with one token (one winner, the stored secret is the winner's), a
failing persist / owner lookup giving the token back, and a refused token staying spent. QA added
two plain tests for the drop guard: a call aborted while it waits for the database gives the token
back with its expiry (twice, then the retry reaches the database), and the guard's own rules (back
on drop only while no secret could have been stored, never twice, never over a present entry, never
expired, nothing after a decided spend); the source pin also fixes where the guard is cleared (right
before the statement that stores the secret).

### MintCert: bootstrap tokens are rows, not process memory (VEZHA-168)

The bootstrap token used to live in a map in the memory of the Enrollment process that issued it
(found by VEZHA-49): `JoinWithOtp` has already spent the OTP and created the server when the token
is handed out, so a `MintCert` that reached another replica, or came after a restart, was refused
(`[0x000C0004]`) and left an orphan server and a spent code. The token is now a row of the table
`bootstrap_tokens` (created idempotently with the other tables at startup: `token_hash BYTEA`
primary key, `server_id` with `ON DELETE CASCADE`, `expires_at`, `created_at`):

* ONLY the SHA-256 of the token is stored, never the token (a database read, a backup or a replica
  yields nothing that can be presented). The token is still `<server id>:<128 random bits>`; a token
  that does not have that form is refused without touching the database.
* The issue is ONE statement: the insert, with `expires_at = now() + 30 minutes` on the DATABASE
  clock (the lifetime is unchanged), and the deletion of that server's expired rows. The take is ONE
  statement: `DELETE ... WHERE token_hash = $1 AND server_id = $2 AND expires_at > now() RETURNING`
  (single use across any number of replicas, the expiry on the database clock). An expired row is
  not taken and stays until the server's next issue or the cascade of its deletion. No `BEGIN` on
  the shared connection, as for the other enrolment statements.
* The VEZHA-252 give-back keeps its rules and is now ONE statement too: the row is inserted again
  with its ORIGINAL `expires_at` (the lifetime is not extended), only while that is still in the
  future by the database clock, never over a row that is present (`ON CONFLICT DO NOTHING`), still
  best effort: when the database is still down the token stays spent, as before. A call dropped at
  or after the statement that stores the identity secret leaves the token spent, as before.
* DECISION: the in-memory map is REMOVED, not kept as a cache. A cache would be a second source of
  truth that can say "valid" for a token another replica has already taken; the take is one keyed
  statement on the table, and the mint already makes three more. The test seam `age_bootstrap_tokens`
  now rewrites the stored `expires_at`. (This supersedes the VEZHA-252 note above that the store is
  the process's memory.)
* What changes for a caller: `JoinWithOtp` and `ReconnectWithOtp` answer the fixed database failure
  text (`[0x000C000D]`, or `[0x000C0001]` when there is no connection) when the token cannot be
  stored (after the OTP was redeemed, as any failure of a later step of those calls is); a `MintCert`
  for a server that was deleted after the token was issued answers `[0x000C0004]` (the cascade took
  the token) instead of `[0x000C000B]`, which is left for a server deleted between the take and the
  lookup; a `MintCert` on a database that is down answers the outage text from the take itself.

The tests are in `grpc_modes/mint_token_tests.rs` (the database tier is `#[ignore]`d): a token
issued by one state object is accepted once by another on the same database, a second use fails on
both; a wrong token, the secret under another server's id and a row whose server differs are refused
and touch no row; an expired token (seeded in the past, and aged by 30 minutes) is refused; only the
hash is stored; a server's deletion cascades its tokens and no other; the issue cleans only its own
server's expired rows; the restore and the drop guard on the table; the in-flight and dropped calls
end to end (held by a lock on `app_users`); plain tests for the database that is down or failing
and for the malformed form, and two source pins. The old pin
`a_bootstrap_token_is_valid_only_in_the_process_that_issued_it` of `grpc_ingress_tests.rs` is
flipped deliberately: `a_bootstrap_token_is_valid_across_replicas_and_restarts`.

**QA of VEZHA-168 (added tests and owner notes).** Added to the database tier of `mint_token_tests.rs`:
twenty parallel takes of one token on five state objects (five connections) give it to exactly one;
parallel `MintCert` calls on two state objects mint exactly once and the stored secret is the winner's;
the production `DELETE_SERVER_SQL` and `DELETE_CLUSTER_SQL` take the tokens with them and a deletion
that meets a stream of issues and takes leaves no token and fails no take; a restore of a session that
expired while its call ran is not resurrected (a live one comes back with its own expiry); a server
deleted between the take and the lookup (the branch the cascade left) answers `NotFound
[0x000C000B]` and leaves the token spent; the startup
script runs twice over a database that holds tokens and keeps them, and on a database that lacks the
table (an upgrade) it creates the table, the `server_id` index and the cascading foreign key.
Owner notes (nothing here changes a behaviour):

* *The deleted-server answer is not an oracle.* Before, a `MintCert` with a valid token for a deleted
  server answered `NotFound [0x000C000B]`, a different text from every other refusal, to the holder of
  the token; now it answers `[0x000C0004]`, the text of a wrong, expired or used token. A token that
  names a server that never existed, a wrong secret under a real server id, an expired one and a used
  one all take the same path (one `DELETE` that returns no row) and the same answer, so the change
  removes a distinguishing answer and adds none. A token that is not of the form `<uuid>:<secret>`
  is refused without the database, which tells only that the string is malformed (the same as an
  invalid UUID in the other methods), never whether a server exists.
* *The secret and the hash.* The secret is a v4 UUID (122 random bits from the OS generator) behind the
  server id, so a plain SHA-256 needs no salt, and the lookup is a primary-key probe on the hash of
  what was presented: the application compares no secret and a timing difference tells nothing about
  the stored token. (The agent inventing its own token in the renewal is VEZHA-178/252 and not
  changed here.)
* *A failing issue after the redemption.* `JoinWithOtp` and `ReconnectWithOtp` store the token after
  the statement that spends the code (and, for a join, creates the server). If that second statement
  fails (the database goes away, or stalls past the bound, in the milliseconds between the two) the
  caller gets the fixed database failure with the code spent (and, for a join, an orphan server that
  never connects); the agent needs a new code. The token insert could be moved into the redemption
  statements (the audit row of VEZHA-167 is), and was not: the reconnect statement is ordered by
  lock-order pins (`FOR KEY SHARE` on the cluster before the code's row, a server deletion in
  between: VEZHA-167 QA) and a new insert with a foreign key to `servers` joins that order; the
  window is one statement, and a response that is lost after the statement commits (the caller
  gone, the connection cut) has the same effect and no statement can remove it. If the owner
  wants the window gone anyway, the change is a CTE per redemption plus a planted-failure test that
  makes the token insert fail and asserts the code unspent.
* *`MintCert` has no per-peer failure limit, and now a guess costs a statement.* A well-formed but
  wrong token used to be a map lookup; it is one `DELETE` by primary key on the shared request
  connection (one keyed statement, bounded by the 15 s call bound). The 122-bit secret cannot
  be guessed; the cost is a flood. The join and reconnect calls already cost statements per guess
  and have the per-peer limit (VEZHA-230); a limit for `MintCert` is not part of this ticket.
* *Per-process state that is left.* The hub, the hello nonce memory (VEZHA-159) and the per-peer
  failure counters of the enrolment guard (VEZHA-230: the lock-out of a code is in the database, the
  per-peer count is per process) are in memory and per replica: with N enrolment replicas a peer gets
  N times the failures. None of them holds a bootstrap token.
* *Growth.* Rows are removed by a take, by the next issue for the same server (its expired rows) and
  by the cascade. What stays is one row per issued-and-never-used token of a server that never gets
  another issue (a join that was never followed by its mint), until that server is deleted: at most
  the number of such servers, each of which has its own row in `servers` already, and no more than
  the number of reconnect codes issued for one server inside 30 minutes while it is live. No
  sweeper is needed.
* *A well-formed token on a database that is down* answers the outage text (the take needs the
  database); before it was refused with `[0x000C0004]` without the database. A malformed token still
  does not touch the database.
* *Lock order between an issue and a server deletion (TL review, from analysis, not reproduced).*
  `issue_bootstrap_token` deletes the server's expired token rows and then takes `KEY SHARE` on the
  server row through the foreign key of its insert; a concurrent server or cluster deletion locks the
  server row first and then needs the same token rows (the cascade). That is an inversion, but only
  while the server has an expired token row at that moment, and Postgres resolves it by aborting one of
  the two statements (a fixed database failure for the issue, or a deletion that fails as a whole and
  can be repeated); nothing hangs and nothing is left half done. The QA probe of a deletion racing a
  stream of issues and takes saw no cycle. If the owner wants it closed, lock the server row first
  (`SELECT ... FOR KEY SHARE` in a CTE that feeds both the cleanup and the insert), with a test that
  holds an expired row and deletes the server in parallel.

### Outbound stubs (VEZHA-47)

Nothing may leave the test process. Each outbound dependency reachable from the
HTTP routes or the workers has an in-process stand-in on `127.0.0.1:0`:

| Stub | Replaces | How the backend reaches it | What the tests assert |
|------|----------|----------------------------|-----------------------|
| `mail_stub::SmtpStub` | the SMTP relay of `send_email` | `SMTP_HOST` / `SMTP_PORT` through `TestApp::builder().config_value(..)` (production configuration) plus ONE `#[cfg(test)]` seam in `send_email`: lettre's `builder_dangerous` (no TLS) for loopback hosts only, instead of `starttls_relay` | envelope, headers and body of every message, the AUTH exchange, and the failure answers (550, 554, 535, a dropped connection) as lettre reports them |
| `nats_stub::NatsStub` | NATS | `NATS_URL` (production configuration) | every `PUB` (the relayed `vezha.cmd.*` command, `vezha.incident.*`, `vezha.notification.request`), request / reply for the agent relay, injected telemetry |
| `redis_stub::RedisStub` | Redis | `connect_redis_at(url)` | the evaluator's window hash (`HMGET` / `HSET` / `EXPIRE`) |
| `telegram_stub::TelegramStub` | `api.telegram.org` | the host is hard-coded: ONE `#[cfg(test)]` seam in `notify.rs` (`telegram_api_base`) maps a bot token to the stub, an unregistered token to a closed loopback port | method, path, query and JSON body of `sendMessage` / `deleteWebhook` / `getUpdates`, 4xx / 5xx / dropped connections |

The two seams change nothing in a production build (`cargo check` without
`cfg(test)` compiles the original calls). What they leave untested is listed in
`UNCOVERED_BEHAVIOURS`: the STARTTLS handshake and certificate validation of the
real SMTP transport, and the real Telegram API. The NATS stub never times a
request out (the backend waits 30 s), so a test must register a responder for a
request it provokes. `flush` on a NATS client only empties the client's buffer;
tests that read what the evaluator published publish a marker and wait for it.

(VEZHA-136) The five stubs (SMTP, NATS, Redis, Telegram and the OIDC stub) share ONE
listener implementation, `src/stub_net.rs`: `bind_loopback` (an ephemeral `127.0.0.1`
port), `accept_loop` (the raw protocol stubs), `serve_http` (an axum router that closes a
new connection at once while the stub's `dropping` flag is set; used by the Telegram and
OIDC stubs) and `StubTask` (aborts the server task when the stub is dropped). The NATS
stub's `dropping` flag was never set, so it and its read were removed; a test that needs
a NATS server that refuses connections would add a `dropping` check to `accept_loop`
(the pattern of `serve_http`). The suite-4 assertions the VEZHA-47 TL review found too loose are in
`http_characterization_alerts_tests/vezha136.rs` (the Telegram link response `expiresAt`
within [now + 14m50s, now + 15m]; the acknowledge audit row read back; the two-character
drive path `C:`, which the route refuses with `0x000D0043` as it always did).

(VEZHA-136 TL, owner note; no production change in that slice) `validate_watch_path`
(`main.rs`) accepts a path that starts with `/`, or whose second byte is `:` and whose
length is at least 3. So `C:` (a drive with no path) is refused with `0x000D0043`, which is
the intended behaviour and is pinned, but `C:x` (a drive-relative path with a name, equally
not absolute on Windows, and not a root for `integrity_input::is_filesystem_root`) is
ACCEPTED, as is any `<byte>:<anything>`, for example `1:x`. The two are not consistent:
both name a place relative to the current directory of drive C. The owner decides whether
the route should also refuse a drive letter that is not followed by `/` or `\`; until then
the VEZHA-136 test stays at the two-character forms and nothing pins `C:x` either way.

### Notification delivery bounds (VEZHA-134)

The notification worker (`src/notify.rs`) delivers concurrently and every delivery is
bounded: one `reqwest` client built at worker start (connect 5 s, total 15 s), the SMTP
connect timeout (5 s), and an outer `tokio::time::timeout` of 20 s around the whole delivery
(lettre's `timeout` covers only the TCP connect, so a relay that accepts and goes silent is
cut by the outer guard alone; `send-otp` gets the same 20 s bound through `send_email`). At
most 8 deliveries run at once (`NOTIFY_MAX_IN_FLIGHT`); a permit is taken before the task is
spawned, so a flood waits in the NATS client's buffer, which drops on overflow without a log
line or a counter. A hung delivery therefore costs one permit for at most one bound and the
deliveries behind it go on. Order is not guaranteed: deliveries START in arrival order but
finish independently, so a "Resolved" notice can overtake the "Alert" of the same incident
when the Alert's relay is slow (a per-destination queue would bring the stall back and is a
redesign, not done). Retry and the dead letter: see the VEZHA-116 section below (a failed
delivery is retried when the failure is transient). The
worker counts `delivered`, `failed` (a delivery task that panicked counts here) and
`timed_out` in process only; failures are logged with the chat id or the recipient's domain,
never an address or a bot token (the `reqwest` error text carries the token in its URL, so
the URL is stripped and the token scrubbed). The log codes `0x00060001`..`0x00060004` in
this file are log-only and reuse codes of the alert routes.

Test builds use 300 s bounds (the convention of `OIDC_HTTP_TIMEOUT`); the bounds are tested
through `run_with`, `telegram_poll_with` and `send_email_bounded` with short limits of their
own. `MailMode::Hang` and `TelegramMode::Hang` / `Slow` model a peer that never answers or
answers late; both stubs count requests or connections in flight and their peak.

Not covered: the connect timeout against a blackholed host (the test seam refuses
non-loopback hosts), real STARTTLS and Telegram TLS.

The notifier has NO deduplication and NO rate limit of its own: every notification request
becomes one delivery. Since the alert cooldown became per rule and dimension (VEZHA-110), a
server with several rules or dimensions can raise more incidents, and so more mails and
Telegram messages, than before; the 8-in-flight bound limits the load on the relays, not the
number of messages a recipient receives.

### Notification retry, dead letter and the incident link host (VEZHA-116)

STEP 0 (on the tip 0e3b9b3, before any change): both defects were present. (A) With the
VEZHA-47 stubs a Telegram 500 followed by a working stub was never retried: a probe test
(`telegram 500, then Ok after the first call, expects the delivery to be counted`) failed with
`delivered 0, left 0 right 1`, and the existing pins `a_delivery_that_fails_is_logged_and_never_retried`
(database) and `a_refused_delivery_is_a_failure_and_not_a_timeout_and_is_never_retried` passed
(one attempt, no dead letter). (B) The message assertion of
`firing_an_incident_writes_the_row_the_event_the_snapshots_and_the_messages` passed against the
literal `https://app.vezha.io`, which was written in three places of `alert_eval.rs` (the alert, the
group alert and the resolved notice). Neither defect was recorded by a snapshot.

**Retry** (`notify/retry.rs`; the worker is `notify.rs`). A delivery is at most 3 attempts (the first
and two retries), waiting 1 s and then 4 s (the series is 1/4/16 s; 16 s would be the wait of a
fourth attempt). TRANSIENT, retried: a transport error (refused, reset, dropped, never made), a
timeout (the HTTP bound, the SMTP connect bound, the 20 s outer bound of ONE attempt), a Telegram
5xx, a Telegram 429 (the wait is the larger of the series and the `retry_after` of the body or the
`Retry-After` header, never more than 30 s), an SMTP 4xx reply. PERMANENT, not retried: a Telegram
4xx other than 429 (a chat that does not exist, a bot that was blocked or removed, a bad token), an
SMTP 5xx reply (an unknown mailbox 550, a refused login 535, a refused message 554), a TLS or client
error of the mail transport, an address / sender / relay setting that cannot be built into a message.
(A channel that was removed or never verified is not a failure of the worker: the evaluator does not
publish for it, 126/127/132.) The mail classes come from lettre's own error predicates
(`send_email_classified` in `main.rs`; `send_email_within` is the same call with the failure it always
returned). The wait goes through an injected `Sleeper`, so no test sleeps.

**Non-blocking and bounded.** The evaluator never waits: it publishes one request per channel and
moves on (the worker is a separate process). In the worker a delivery that fails transiently gives its
slot (`NOTIFY_MAX_IN_FLIGHT` = 8) back while it waits and queues for one again, so the deliveries
behind it go on; the waiting deliveries are bounded by their own semaphore (`MAX_RETRYING` = 32), and
a transient failure that finds it full is dead-lettered at once (a warn line says so) instead of
queuing, so an outage cannot pile up tasks. Attempts of one delivery are sequential and end at the
first success, so a delivery that worked is never sent again. `run` in a TEST process has
`RetryPolicy::NONE` (the older suites were written for one attempt); the retry is tested through
`run_with_deps` with the production policy and a recording sleeper.

**A retry is not a new send for the caps / the mail guards (VEZHA-103/201/235).** Those count the
verification mails of the `send-otp` route (`verification_mail_guard`, called by the route before it
mails); the worker's mail path calls `send_email_classified` directly and never names them (pinned by
`a_retry_is_not_a_new_send_for_the_caps_and_the_mail_guards`, a source pin of `notify.rs` and
`retry.rs`). Whether an alert notifies at all (cooldown, dispatch skips, 132) is decided by the
evaluator before the request is published; one request is one delivery however many attempts it takes.
The attempts are NOT separate sends from the recipient's point of view either: only one can succeed.

**Dead letter: storage decision.** No existing table fits: `audit_log` needs a cluster and an actor
(NOT NULL) and is a user-action trail, `incident_events` is the incident's timeline (and the request
does not always name an incident), `notification_channels` is configuration. A NEW table
`notification_dead_letters` is added to `BUSINESS_SCHEMA_SQL` with `CREATE TABLE IF NOT EXISTS`
(idempotent; the DO block of VEZHA-135/92 exists to guard a UNIQUE index over data that may hold
duplicates, and there is no such index here): `id BIGSERIAL`, `channel_id UUID NULL`, `incident_id UUID
NULL`, `kind`, `channel_type`, `attempts INTEGER`, `error_class`, `created_at`. No foreign key, so a
record outlives its channel and incident. It holds NO message text, address, chat id, bot token or
error text (the class is one of nine fixed words: `timeout`, `network`, `server_error`,
`rate_limited`, `smtp_transient`, `client_error`, `smtp_permanent`, `smtp_setup`,
`invalid_request`). A row is written when a delivery ENDS failed: the last attempt failed, or the
failure is permanent (attempts 1), or the waiting set was full. BOUND: the newest 1000 rows
(`DEAD_LETTER_MAX_ROWS`); every insert prunes the older ones in the same call, so growth is bounded
without a job. A structured `warn` line (`[0x00060030]`, a log-only code) carries the same fields.
Reading the table is by SQL (`SELECT * FROM notification_dead_letters ORDER BY id DESC`); there is no
route (routes and swagger are unchanged), and a dead letter is a record, not a redelivery queue.

**Limits, read from the code.** The NATS request of the evaluator carries no channel id, incident id
or kind (and the `qa133_lifecycle` golden pins its shape), so the worker reads them from what it has:
the incident id from the `Incident ID:` line of the body (the Telegram formatter reads the same
line), the kind from the subject (`Alert`, `Alert Group`, `Resolved`, else `other`), and the channel
id by looking the channel up with the request's owner, type and configuration (`NULL` when the channel
has been deleted since, the oldest one when a user has two identical channels). Adding the ids to the
request would be exact but changes the published JSON and that golden: left as a TL / owner choice.
Core NATS is not persistent: a request published while the worker is down is lost (code reading only).
The dead-letter write is one extra pooled connection at the end of a failed delivery.

**QA of VEZHA-116 (decisions and what stays).** DECISION parse versus ids: the worker keeps PARSING
the `Incident ID:` line (the golden stays), because the incident id is used for ONE thing, the
`incident_id` column of a record that no route reads, so a wrong value can mislead an operator but
cannot grant, hide or change anything; the parse takes the LAST such line, which is the evaluator's own
(every text a user controls, the server and the group name, comes before it, the link after it is built
from ids), so a name that carries a line break and a forged `Incident ID:` line cannot name another
incident (`a_user_text_cannot_put_another_incident_into_the_dead_letter`). Ids in the request would be
exact and are the better long-term shape, with one golden re-recorded and the same change in the
consumer; not needed for this ticket. DUPLICATES: a retry follows an attempt that FAILED as the worker
saw it, and the worker cannot see everything: a relay that accepted the message and dropped the
connection (or answered after the 20 s outer bound), or a Telegram request that timed out client side
after Telegram had processed it, makes the retry a second copy. At-least-once on the transient classes
is the price of not losing the notification; at most 3 copies. A relay that stays silent costs 20 s per
attempt (3 attempts and the 1 s and 4 s waits: about 65 s) before the delivery is dead-lettered.
SHUTDOWN: when the worker's subscription ends, the deliveries in flight get one attempt bound (20 s);
a delivery still waiting in a backoff then is dropped with its task (no permit leaks, pinned by
`a_delivery_dropped_while_it_waits_gives_back_its_slot_and_its_place_in_the_waiting_set`), and leaves NO
dead letter and no log line: the same loss as a request published while the worker is down. A TLS
handshake that is cut by the peer is classed `smtp_setup` (permanent) by lettre's predicates, so it is
not retried. A Telegram status that is not 2xx, 429 or 5xx (including 408 and 3xx) is permanent. The
dead letter table is pruned by id on every insert (`OFFSET 1000`, the primary key): two inserts that
race (two worker processes) can leave it above 1000 rows by the number of racing inserts until the next
one, never more. The first start of several services after an upgrade runs `CREATE TABLE IF NOT EXISTS`
in each of them; like every other table of the schema it is not under an advisory lock, a service whose
statement loses the race fails its start and is restarted by the stack (code reading only). The mail stub has a 451 mode now
(`MailMode::TryLater`), so the SMTP 4xx class is proven on lettre's own error type. OWNER: leaving
`INCIDENT_LINK_BASE_URL: ${VEZHA_INCIDENT_LINK_BASE_URL}` uncommented with the variable unset or empty
is safe (a blank value is the default).

**The incident link host.** `INCIDENT_LINK_BASE_URL` (the name in `stack.env` is
`VEZHA_INCIDENT_LINK_BASE_URL`, like `PUBLIC_BASE_URL` / `VEZHA_PUBLIC_BASE_URL`), read by the alert
evaluator process at start (`notify/incident_link.rs`, `run_aux_mode`) with the same lookup function
and the same parser as `PUBLIC_BASE_URL` (`parse_public_base_url`: `http(s)://host[:port]`, no user
info, path, query or fragment; one trailing slash is removed). `AppConfig` is the configuration of the
business API (it needs the OIDC settings), which the evaluator process does not have, so the value is
not a field of it. DEFAULT (unset or blank): `https://app.vezha.io`, so the links are byte for byte what
they were. A value that is not a base URL stops the evaluator's start with a line that names the
variable (a value with an `@` is not echoed). Not related to `PUBLIC_BASE_URL` (the agents' download
base), which stays what it was: reusing it would have changed the links of every deployment that sets
it. A link is `<base>/clusters/<cluster>/incidents/<incident>`.

OWNER TEXT (stack/ is owner-only, NOT edited here). `stack/stack.env`:

    # Host of the "View incident" link in alert mails and Telegram messages. Unset: https://app.vezha.io.
    # A base URL only (http(s)://host[:port], no path). Uncomment together with the INCIDENT_LINK_BASE_URL
    # line of the alert-evaluator service in stack.yml.
    # VEZHA_INCIDENT_LINK_BASE_URL=https://app.example.org

`stack/stack.yml`, in the `environment:` of the ALERT EVALUATOR service (the one that runs the
evaluator mode; not the notification worker, which only sends what it is given):

    # INCIDENT_LINK_BASE_URL: ${VEZHA_INCIDENT_LINK_BASE_URL}

and one row in the settings table of `stack/DEPLOY.md`: `VEZHA_INCIDENT_LINK_BASE_URL` | host of the
incident link in notifications | default `https://app.vezha.io`. A dead-letter query for the runbook:
`SELECT created_at, kind, channel_type, attempts, error_class, channel_id, incident_id FROM
notification_dead_letters ORDER BY id DESC LIMIT 50;`.

Tests (`notify/retry_tests.rs`, `alert_eval/tests/dev116.rs`): the policy and the series, the transient
/ permanent table, 429 and `retry_after`, a failing stub then success on the second attempt delivers
exactly once (Telegram and mail), the exhausted case (3 attempts, waits 1 s and 4 s, one failure), a
permanent failure not retried (Telegram 400/401/403/404, mail 550/535/554), the timeout case, a waiting
delivery does not hold its slot, the waiting set is bounded, the source pin of the caps, the default
host byte for byte, a configured host (spellings, no double slash), invalid values refused, the host in
the real alert message, a source pin that the evaluator writes no host of its own; database tests:
exactly one dead letter without a secret (row and log), a permanent failure's dead letter with no
address in it, no dead letter after a retry that worked, a deleted channel's `NULL`, the 1000-row
bound, the idempotent schema script and the column list. The `PINNED_QUESTIONABLE` entry of suite 4
(alerts) is now a FIXED entry. No snapshot moved (none recorded the defects).

### Who an incident is sent to (VEZHA-132)

What the evaluator (`alert_eval.rs`: `fire_incident`, `fire_group_incident`, the resolved notice of
`resolve_stale_incidents`, all through `send_notification_requests`) does with a rule's
`channels_json` and `target_user_id`. What the routes store, read before writing this: the rule
routes store `channelsJson` as free text with NO validation (the swagger says only `string`), and
the frontend rule form writes `JSON.stringify(channelIds)`, a JSON array of NOTIFICATION CHANNEL IDS
(uuid strings) picked from the CREATOR's own channels (`GET /api/notifications/channels` lists only
the caller's); it omits the field when nothing is picked. `targetUserId` is the cluster member the
rule is FOR (offered to cluster Admins at creation; since VEZHA-108 the routes refuse a target who is not a member of the cluster, see the rule references bullet of section 2).
A group (`alert_rule_groups`) has a `channels_json` of the same shape and no target.
`notification_channels` holds `id`, `user_id` (the owner), `type`, `config_json` (the address) and
`verified`.

Before this change both functions sent to every verified channel of `rule.user_id` (the creator)
and ignored both fields: the evaluator did not even load `target_user_id`. Now:

1. The RECIPIENT is `target_user_id` when the rule has one, else the creator. A group has no target
   and notifies its creator. The resolved notice follows the rule the same way.
2. The SELECTION is read from `channels_json`:
   * absent, empty or blank text, JSON `null` and `[]` are NO selection: every verified channel of
     the recipient (unchanged).
   * a JSON array of strings with at least one uuid is a selection: each distinct uuid names one
     channel, and entries that are not strings or not uuids are ignored and counted
     (`invalid_entries`).
   * anything that cannot be a list of channel ids is an UNUSABLE selection (malformed JSON, a JSON
     value that is not an array, an array with a non-string element, a non-empty array that holds no
     uuid at all, such as the `["email"]` / `["telegram"]` type names older fixtures wrote): it is
     treated as NO selection, counted (`invalid_selection`) and logged. The alternative, skipping,
     would silence the alert of a rule whose value could never have named a channel; falling back
     still delivers only to the recipient's own verified channels, so nobody else is reached.
3. A listed channel is USED only when it exists, belongs to the recipient and is verified. Otherwise
   it is skipped and counted: `unknown` (no such channel, the owner deleted it), `foreign` (it
   belongs to someone else than the recipient: NEVER used, whatever the list says, so a rule cannot
   make the platform write to a stranger's address by naming the channel's id), `unverified`.
   A channel is never replaced by another one of the recipient's: a list that matches nothing
   notifies nobody.
4. Consequence to know: a rule created by member A for member B whose list names A's channels
   (which is all the form can offer, it lists the creator's own channels) matches nothing of B's:
   those are `foreign` for the recipient B, so the rule notifies nobody until the list is cleared or
   names B's channels. This is the safety rule, not an oversight.
5. A dispatch that ends with no channel to use (the recipient has none verified, or the selection
   matched nothing) is NOT an error: it is a warning line `no usable notification channel` and a
   count, the incident is already stored and still raised.
6. Counting is a log line naming the rule or group id, the recipient's user id and the counts, and
   the process-wide counters of `alert_eval::DISPATCH_SKIPS`; no address, no chat id, no channel
   configuration is ever in a log line or fetched for a channel the recipient does not own (the
   query returns `config_json` for the recipient's rows only).
7. A request published to `vezha.notification.request` carries `user_id` = the recipient (it was
   the creator).

QA of VEZHA-132 added and decided the following (tests in `alert_eval/tests/qa132.rs`):

8. An EXPLICIT target must still be of the cluster (its owner, a `cluster_members` row, a holder of
   a `cluster_access_grants` row (that table is optional, an absent table is no grant) or a platform
   admin: the people `has_cluster_access_db` lets in). The routes check this at creation since
   VEZHA-108, but a member can be removed afterwards (and rules stored earlier were never checked); a removed member's channels would otherwise
   keep receiving the cluster's incidents. A target outside the cluster gets NOTHING: no channel is
   read, nobody else is notified in its place (not the creator), the incident is still raised, and
   the dispatch is counted (`DISPATCH_SKIPS.non_member`) and logged (`the rule's target is not a
   member of the cluster`, rule id, recipient id and cluster id only). A failed membership query
   sends nothing (a warning). A rule WITHOUT a target is unchanged: the creator is notified even if
   the creator has since left the cluster (not changed here; the owner decides whether that is a
   leak too).
9. A `channels_json` longer than 64 KiB (after trimming) is not parsed: it is an unusable value.
   The routes store the text unchecked, and parsing builds the whole tree first. A list of the 256
   ids that are looked up is about 10 KB, so no real selection is near the cap. One incident makes
   at most 256 requests when a list is given (and, as before, one per verified channel when none
   is).
10. What the frontend writes today: `JSON.stringify(channelIds)`, ids picked from the caller's own
    channels, omitted when none is picked; it never writes `["email"]`. Such type names exist only
    in old fixtures and API clients: they are unusable values and fall back to the recipient's own
    verified channels (item 2). That reaches only the recipient, never a stranger, but it is wider
    than a rule that meant "email only". The owner may prefer skipping; the test of the fallback
    pins the current choice.
11. A group has no target in the routes (the request has no such field) and notifies its creator
    through the group's own `channels_json`; the `target_user_id` of the rules that belong to a
    group is not used by the group incident (the group incident is one notice for the group, not
    one per rule).
12. The Resolved notice reads the rule WHEN IT RESOLVES: the incident does not keep a copy of the
    recipient or the selection, so a `channelsJson` edited between the alert and the resolution
    sends the Resolved notice to the edited selection (`targetUserId` cannot be edited). A rule
    deleted before the resolution sends no Resolved notice.

Owner notes (decided at the TL review, none is changed in this slice):

13. PRODUCT GAP, frontend: the rule form lists only the CREATOR's own channels, so a rule that
    targets another member and ticks a channel names a channel the recipient does not own: it is
    `foreign` (item 3) and the rule now notifies nobody (before this change it notified the creator
    whatever was ticked). The safe ways today are a rule without a target, or a target and an empty
    list (every verified channel of the target). The follow-up is a frontend/API change: when a
    target is chosen the form must offer the target's channels (which needs an endpoint that lists
    another member's channels without their addresses) or hide the channel picker. It is not done
    here because it needs a new endpoint and frontend tests, which this slice does not run.
14. LEAK, unchanged: a rule WITHOUT a target keeps notifying its creator through the creator's
    verified channels even after the creator left the cluster (item 8), as the no-selection
    behaviour had to stay unchanged. The owner decides whether the dispatch should also require the
    creator to be of the cluster (the check of item 8 already exists and could be applied to the
    creator too).
15. BEHAVIOUR CHANGE, legacy data: a rule whose target is not a cluster member used to notify the
    creator and now notifies nobody (item 8); a rule whose list names only the creator's channels
    while it targets another member notifies nobody (item 13).

The pure resolution is `parse_channel_selection` and `resolve_recipient_channels` (unit-tested with
no database); the database tier tests fire real incidents and read what reached the NATS stub.

### Alert evaluator: auto-resolve and indeterminate evaluations (VEZHA-133)

The failure (found by the QA of VEZHA-47 from the code, reproduced as one scenario by VEZHA-133,
`alert_eval/tests/dev133.rs::an_agent_reconnect_does_not_close_an_incident_that_still_breaches`):

1. A rule `cpu.total Above 80`, cooldown 300 s, and a metric that keeps breaching (99). Its
   incident has been open for more than 300 s.
2. The agent reconnects: a new session. The sliding window (`update_window_and_get_avg`) starts
   over and reports no average for the first two samples of the new session (it needs three; a
   gap in the sequence restarts it the same way).
3. On those two messages no rule triggers, although the metric is still at 99. The auto-resolve
   (`resolve_stale_incidents`) used to ask only "is this rule among the triggers of the CURRENT
   message?", so it closed the incident on the first message of the new session: an `AutoResolved`
   event, `vezha.incident.resolved`, and a "Resolved: cpu.total" notice to every channel of the
   recipient.
4. On the third message the window is warm, the rule breaches, the old incident is past its
   cooldown, and another incident opens with a new alert. Open, close, open again: the flapping
   the operator saw, with a notice each time. A message that simply carries no sample of the
   metric did the same.

The rule now: an incident is auto-resolved only when this message POSITIVELY found its condition
clear (`Verdicts`, built by `evaluate` from the same average that decides the triggers). A series
(rule, dimension) is

* clear: the window reported an average, the rule's metric and dimension filter matched, and the
  average is under every enabled threshold;
* breaching: evaluated and at or past a threshold;
* indeterminate: everything else (no average yet: the first two samples of a session, or after a
  gap; no sample of the metric or of the dimension in the message, which is also what a sample
  dropped by ingest screening looks like; the filter does not match). Indeterminate resolves
  nothing.

An incident of a rule with a `dim_hash` in its metadata (VEZHA-110) is resolved when ITS dimension
is clear: another label set of the rule breaching does not keep it open, and another being clear
does not close it. An incident from before VEZHA-110 (no `dim_hash`) needs the whole rule clear.
What does not change: the delay (the incident must be older than the rule's cooldown; since VEZHA-113 that is the effective cooldown, see its section below),
what a resolve does (event, snapshots, NATS, notice: byte for byte), and the incidents
that have no rule to evaluate (a deleted rule's, a group incident stored before VEZHA-111, one
with unreadable metadata): they are closed as before (VEZHA-113). A group incident written since
VEZHA-111 is decided by its group's condition instead, see the VEZHA-111 section below.

Consequences, by design: an incident whose series is never evaluated again (a mount that no
longer reports, a rule whose metric or filter was edited) stays open until the series reports
clear; and an open incident older than its cooldown still lets the next warm message open another
one while the metric breaches (the steady-state behaviour, unchanged).

QA of VEZHA-133 (`alert_eval/tests/qa133.rs`): the branches of the verdict in `evaluate`, each pinned:
window `None` (first two samples of a session, after a gap) and no sample of the metric or the
dimension: no entry; the rule's metric differs, the dimension filter selects nothing or does not
parse (VEZHA-109): no entry (the rule is skipped before the verdict is recorded); an average
at or past a threshold (at-or-past, so exactly the threshold breaches), for `Above` and `Below`:
breaching; an average clear of every enabled threshold, or a rule with no enabled threshold: clear
(it cannot breach, so its incident closes); a sample ingest drops (a non-finite value) never reaches
the evaluator, so it is the same as no sample. One message's verdicts only resolve the incidents of
that message's server. A multi-dimension recovery sends one "Resolved" notice per incident and
channel and one `vezha.incident.resolved` per incident, none twice, none missing.

OWNER NOTE, stuck open (decided not to bound it here): an incident whose series is never evaluated
again (a mount that no longer reports, a rule edited to another metric or filter, an unparseable
dimension filter) stays open until the series reports clear or somebody closes it by hand. Before
VEZHA-133 every such incident was closed by the first message after its cooldown, whether or not
the metric had recovered. A bound needs a "last evaluated" fact per incident, and there is none:
the age of the incident cannot be it (an incident older than the bound would be closed by the first
two samples after a reconnect, the very flapping this ticket removes), and a new column or table is
out of scope. The only state that exists is the Redis window of the series (`win:...`, EXPIRE
600 s): an incident with no verdict, past its cooldown, whose window key is gone has not been
sampled for ten minutes. A bound built on it (distinct event text, a decision whether the closing
sends a notice) is a design decision for the owner, with one Redis lookup per unresolved incident
and message. Also: an incident from before VEZHA-110 (no `dim_hash`) is closed when the rule was
evaluated on at least one label set and none breaches, even if its own label set was not reported.

TL decisions of VEZHA-133 (text only, no code): (1) the legacy rule above stays as it is: the
incidents it concerns pre-date VEZHA-110 and die out, and "the whole rule is clear" is the
conservative reading of a missing dimension (a breaching label set of the rule keeps them open).
(2) The one theoretical way an indeterminate evaluation is recorded as clear is a rule whose stored
comparator does not parse (`Comparator::parse` is `None`, `evaluate_threshold` answers "no breach",
so the verdict is clear and the incident closes). The API validates the comparator (create and update), so no
rule is given one now, and a rule stored with one before that check never fired, so it has no
incident to close; treating it as indeterminate would only leave an incident open for ever, so the
code is left as it is. (3) A stale "clear" cannot undo a newer breach: a message's verdicts and
its triggers come from the same average, and the incident is closed by the message that found it
clear; two messages of one server evaluated at the same time are as exposed as before this ticket
(the close is `UPDATE incidents SET ended_at = NOW() WHERE id = $1`, with no `ended_at IS NULL`
guard: unchanged, and not made worse by the verdicts).

### Alert evaluator: the worst breach of a rule's label sets wins (VEZHA-112)

A rule over a dimensioned metric (per mount, per interface) is evaluated once per label set. The
evaluator keeps ONE breach per rule and message (`triggers` is keyed by rule id), so when several
label sets of one rule breach in the same message the choice between them decides the incident's
level, its value (`avg_value` in the metadata, the event text and the NATS message) and its
dimension (`dim_hash`, so also the cooldown key). VEZHA-47 pinned that the LAST breaching label
set won, which reported a critical value as a warning whenever a warning label set came later;
reversing the order of the metrics reversed the answer. The rule is now an explicit maximum
(`is_worse_breach`, applied by `keep_worst_breach`), independent of the iteration order:

1. the higher severity (critical over warning), whatever the distances;
2. at equal severity, the larger breach distance: how far the average is past the threshold of
   the level it reached (`|avg - threshold|`, for `Above` and `Below` alike);
3. at an exact tie, the smaller dimension hash (`compute_dim_hash`, a string comparison), so the
   same label set is reported in every order.

A breach is replaced only by a strictly worse one. Single-label-set behaviour, the cooldown (per
rule and dimension, VEZHA-110) and the auto-resolve are unchanged; a group incident takes the
worst severity of its rules' triggers, so it now sees the worst label set of a rule too.

Tests: `src/alert_eval/tests/worst112.rs` (plain: the fold in every order of up to three label
sets, severity before distance, `Below`, the exact tie, the single breach, the fold per rule;
database tier: the same through `evaluate` with the incident row, metadata, event and NATS
message checked, and a group). The VEZHA-47 pin
`a_rule_matching_several_label_sets_reports_the_worst_breaching_one_not_the_last` was re-recorded
from Warning at 85 to Critical at 99 (the only value that pinned last-wins). Its entry in
`PINNED_QUESTIONABLE` of `http_characterization_alerts_tests.rs` was rewritten to say FIXED (QA).

QA of VEZHA-112 (`src/alert_eval/tests/qa112.rs`), what the fold does at its edges and over
several evaluations:

- `Severity` has two levels (`Warn`, `Crit`); there is no info or unknown level to rank.
- The breach distance is only ever compared at equal severity, and `triggers` holds the breaches
  of ONE rule, so both distances are past the same threshold of the same metric: percent and
  bytes never meet. Thresholds are `i32` and exact in `f64`; negative thresholds and values order
  the same way (`Above` and `Below` alike).
- A NaN average is no breach (`evaluate_threshold` answers `None`), so NaN never reaches the
  fold; an infinite average is a breach of infinite distance (it wins, two of them tie on the
  hash). The order uses `f64::total_cmp`, so it is total and antisymmetric even for a NaN
  distance that could only come from a future caller. Telemetry ingest already drops a metric
  whose value is not finite (`filter_metrics` in `telemetry_ingest`), so an
  infinite average can only come from a window sum that overflows `f64`.
- Two label sets that tie on severity, distance and dimension hash (the same label set twice in
  a message, or a `compute_dim_hash` collision, VEZHA-115) are one to the fold: the first one
  held stays.
- OWNER NOTE, behaviour consequences of the worst-wins rule, not defects and not redesigned here:
  1. The cooldown is per rule and label set (VEZHA-110) and the reported label set is the worst
     one, so when the worst label set ALTERNATES between evaluations each of them opens its own
     incident (the first is still open) and then stays silent for its own cooldown: the incidents
     are bounded by the number of label sets per cooldown, not one per evaluation, so the
     alternation does not flap. A later different worst label set does open a new incident.
  2. One incident per rule and message means a breaching label set that is never the worst gets
     no incident while a worse one keeps being the worst, even after the worse one's incident is
     inside its cooldown: a warning next to a critical label set is not reported until the
     critical one stops breaching (before VEZHA-112 the LATER label set was reported and the
     critical one was the hidden one). Reporting every breaching label set, or the next worst
     one while the worst is in its cooldown, would be a change to how `evaluate` fires incidents
     (one per label set) and is a product decision.
  3. A group incident carries no value and no dimension: it takes the worst severity of its
     rules' worst breaches, so a group whose rule has a critical and a later warning label set
     is now Critical (was Warning). Its metadata is only the group id, it publishes no
     `vezha.incident.started`, and its notification names the severity.
  4. Auto-resolve (VEZHA-113) only asks whether the rule has ANY breach in the message, so it is
     unchanged: with the worst label set quiet and another still breaching, the incident of the
     first stays open.
- Single-label-set evaluations were compared between the tip and this branch with the same
  inputs (incident rows, events, NATS messages, snapshots, the resolve path, a group): identical
  (a temporary differential test, not kept).

### Alert evaluator: sequence 0, the dimension hash, the order of the thresholds (VEZHA-115)

Three defects found by VEZHA-47, each verified on the integration tip first.

**(A) Sequence 0 (fixed).** The window of a metric (`win:{cluster}:{server}:{metric}:{dim_hash}`, a
Redis hash) keeps the session id and the sequence of the last sample and starts over when the next
sample is not its direct successor. The test was `stored_seq > 0 && seq != stored_seq + 1`, so
while the STORED sequence was 0 no gap was ever seen: a stream that kept sending seq 0 filled the
window with duplicates and was evaluated on them (the pin `sequence_zero_never_counts_as_a_gap`
pinned exactly that), and 0 followed by 5 went on. A seq 0 AFTER a run (5..7, then 0) was already a
restart on the tip (0 is not 8): the report of the ticket (a gap not seen after 5..7) is not
reproducible, the defect is the stored-0 half. The protocol (`TelemetrySample.seq`): a counter per
session; the real agent starts at 1 and adds one per tick, the mock agent numbers from 0, so a seq
of 0 is a restart marker, never a normal value in the middle of a run. Rule now
(`alert_eval::window_continues`): the window goes on only for the same session AND `seq != 0` AND
`seq == stored + 1` (checked: a stored `u64::MAX` has no successor and restarts the window, where
`stored_seq + 1` panicked in a debug build). So: seq 0 first begins a window and 1 continues it
(the mock agent's 0, 1, 2 keeps its window); seq 0 after a run restarts it; seq 0 repeated
restarts it every time, so a stream that does not number its samples is never evaluated (it was
evaluated on duplicates); a gap after a stored 0 restarts it. A restart reports no average until
the window holds three samples, which is INDETERMINATE for the verdict model of VEZHA-133: it
fires nothing and resolves nothing (`dev115.rs`: an open incident stays open through the restart
and closes only when the three samples of the new run are clear). Consequence to know: an agent
that never sets `seq` (the proto3 default is 0) would raise no alert and close none; the shipped
agent and the mock agent both number their samples. This is not new for the gRPC path (VEZHA-115
QA): the ingress (`telemetry_ingest::SequenceGuard`) accepts the first number of a stream and drops
every later sample whose number is equal or lower, so an always-0 stream already reached the
evaluator once per stream; only a publisher on the unauthenticated NATS subject can still feed the
evaluator repeated numbers. A reconnect is a new session id (and the real agent counts from 1
again), so it restarts the window on the session test alone.

**(B) The dimension hash (NOT changed: OWNER DECISION).** `compute_dim_hash` is `default` for no
labels, otherwise the first 8 bytes of SHA-256 of `k=v,k=v` (keys sorted) as 16 hex characters:
64 bits. The value is stored: it is a part of the Redis window key AND the `dim_hash` in the
metadata of every incident the evaluator opened since VEZHA-110 (matching of resolve, cooldown,
the cooldown lock name), so a different value orphans both: an open incident whose `dim_hash` no
longer appears in any message is never resolved by its dimension and a second one opens beside
it; every window warms up again (three samples, indeterminate meanwhile). Changing it needs a
compatible path, which exists only as a change of seven call sites (verdict sets, `may_resolve`,
`incident_holds_cooldown`, the lock name, the window key, the tie-break of the worst breach, the
metadata of new incidents) and is not made here.
*Quantified risk.* A collision needs two label sets of the SAME metric on the SAME server (the
window key has cluster, server and metric; verdicts, cooldown and incidents are per message,
server and rule). By the birthday bound the chance of at least one collision among n label sets is
about n^2 / 2^65: n = 100: 2.7e-16; 1 000: 2.7e-14; 10 000: 2.7e-12; 100 000: 2.7e-10; 1 000 000
(far more than one host has mounts, interfaces or containers): 2.7e-8. (VEZHA-115 QA: the first
draft of these figures was half of the formula's value, 1.4e-8 for a million; the verdict is
unchanged.) The test
`the_dimension_hash_is_sixty_four_bits_of_sha256_or_default_and_a_wider_one_is_an_owner_decision`
hashes 100 000 label sets with no collision and pins the 16-hex-character format. The effect of
a collision would be one shared window and one shared incident for two label sets of one host.
*A second, deterministic collision* is not about the width: the input has no escaping, so
`{a: "1,b=2"}` and `{a: "1", b: "2"}` hash alike (pinned by
`crafted_label_values_can_collide_in_the_dimension_hash`). It needs a label key set that the
agent does not emit for one metric (the agent emits one fixed key set per metric, e.g. `mount`),
so it can only be produced by an agent that sends crafted labels, and it only merges that agent's
own series on its own server.
*Options for the owner:* (1) keep, the risk above is negligible (recommended); (2) widen to 128
bits (32 hex characters whose first 16 are today's value, so a stored `dim_hash` is a prefix of the
new one and legacy incidents can match by prefix; new incidents and windows use the wide value;
the one-off cost is that every window restarts once at the deploy); (3) escape `,`, `=` and `\` in
keys and values (every label set without those characters hashes exactly as today; sets with them
change value and their open incidents are orphaned once). Neither is a migration of stored rows;
both need the call sites above and tests.

**(C) The order of the thresholds (fixed for new input).** The evaluator tests critical first and
both comparisons include the threshold (`>=` for `Above`, `<=` for `Below`), so a warning
threshold that is not strictly inside the critical one can never be reported: with `Above`, warn
over crit or EQUAL to it makes every average that reaches warn already critical. POST and PUT of an
alert rule therefore answer 400 `0x00050025` (the next free code of the alert module after
`0x00050024`; text fixed, repeats nothing: "warnThreshold must be below critThreshold for an Above
rule and above critThreshold for a Below rule when both levels are enabled") when BOTH levels are on
and warn >= crit (`Above`) or warn <= crit (`Below`); equal values are refused (the warning level
would be unreachable exactly as when reversed; the sweep test in the evaluator tests proves it for
both comparators and both spellings). A level that is off is not looked at (its stored threshold is
ignored by the evaluator); a comparator the evaluator does not know has no order (0x00050020
refuses it first when it is in the request). On POST the check runs after the older body checks
(0x0005001F, 0x00050020..22) and before the cluster lookup and the references (0x00050023..24), so
the order of the gates is unchanged (the token first, then the body, then the cluster). On PUT it
runs after the 401 / 404 / 403 gates and the older checks, on the rule AS IT WILL BE STORED (an
absent field keeps its stored value). Valid rules are accepted and stored exactly as before.
**Rules stored misordered are untouched** (no migration; the evaluator is unchanged, the pin
`the_critical_branch_is_checked_first_even_when_the_thresholds_are_misordered` stays): a PUT that
leaves comparator, thresholds and switches as stored (the edit form re-sends every field) is not
refused, so such a rule stays editable in its other fields; any change that leaves the pair
misordered is refused. Read-only SQL for the operator that lists them:

```sql
SELECT id, cluster_id, metric_key, comparator, warn_threshold, crit_threshold
FROM alert_rules
WHERE warn_enabled AND crit_enabled
  AND ((comparator IN ('Above', 'above') AND warn_threshold >= crit_threshold)
    OR (comparator IN ('Below', 'below') AND warn_threshold <= crit_threshold))
ORDER BY cluster_id, created_at;
```

Tests: `alert_eval::tests` (`window_continues`, the Redis stub cases, the hash format, the sweep),
`alert_eval::tests::dev115` (database), `alert_rule_validation_tests::threshold_order` (in memory
in every `cargo test`, the database copies under `--ignored`). `swagger.json` documents the new
400 on both routes; the `swagger_spec` digest snapshot is re-recorded for that one change.

### Alert evaluator: the rule cache (VEZHA-114)

Found by VEZHA-47, verified on the integration tip first (STEP 0, commit "VEZHA-114 STEP 0", two
database tests that passed because they asserted the defective behaviour): the evaluator kept ONE
slot `(cluster, fetched_at, rules)` with a 30 s TTL. (A) a rule edit, a deletion or a disable was
not seen until the TTL ran out (the deleted rule kept firing, the edited threshold was not used);
(B) two clusters evaluated in turn evicted each other, so every switch reloaded the rules from
the database.

**Now** (`alert_eval/rule_cache.rs`, one `RuleCache` per process, `rule_cache::global()`):

* a map per cluster, bounded: **at most 256 clusters** (`RULE_CACHE_MAX_CLUSTERS`). A cluster that
  is not in the map arrives at the bound: the entries past their TTL go first; if the map is still
  full, the entry with the **oldest fetch time** goes (ties: the smaller cluster id). It is FIFO by
  fetch, not LRU: a hit does not refresh an entry, so no cluster can hold its place for longer than
  the TTL. Memory is at most 256 rule lists;
* the TTL is unchanged (30 s, `RULE_CACHE_TTL_MS`) and is the upper bound of the staleness of
  every entry. An entry stamped in the future (the clock stepped back) counts as expired. The
  stamp is the START of the load, never later than the data it holds;
* **invalidation**: the write handlers drop the entry of THEIR cluster after the write
  (`alert_eval::invalidate_cached_rules`): `create_alert_rule` (the cluster of the rule),
  `update_alert_rule` (the cluster of the STORED rule, not the one in the path, so it holds when
  VEZHA-121 binds the path), `delete_alert_rule` (the delete now reads `cluster_id` with the owner),
  `create_alert_rule_group`, `update_alert_rule_group`, `delete_alert_rule_group` (called after the
  detach of the rules and again after the delete, also when the second statement fails). There is
  no separate "enable" route: enabling and disabling a level is a `PUT`;
* locking: a plain `std::sync::Mutex`, taken only inside the synchronous `lookup`, `install` and
  `invalidate`, never across an await or a database call (`the_lock_is_not_held_across_an_await`
  makes the future `Send`, which a held `MutexGuard` would forbid). A miss is reloaded outside the
  lock and installed afterwards. Two reloads of one cluster at once both finish; the entry is
  replaced whole, and a load that began EARLIER never overwrites one that began later. A load
  that was in flight when an invalidation of ITS cluster happened is answered to its caller but
  NOT installed (each load holds a ticket, an invalidation voids the tickets of its cluster only),
  so a read that began before a write cannot put the pre-write rules back; the invalidation of
  another cluster does not touch it. (A first version used one counter for all clusters; under
  parallel tests the writes of other clusters kept starving the install of a load.)

**Across processes (QA, VEZHA-114).** The local invalidation reaches the cache of THIS process
only, and in the shipped topology (`stack/stack.yml`) the evaluator is its OWN service
(`MODE=alert-evaluator`) while the API is `MODE=business-api`: the API's cache holds no entry, so
the dev version left the evaluator seeing an edit after up to 30 s. QA closed that gap with the
infrastructure already in the tree (no new dependency, no migration, no `stack/` change):

* the handlers call `alert_eval::announce_rules_changed(state.nats_client.as_ref(), cluster)`
  instead of the bare `invalidate_cached_rules`: it invalidates this process (the primary path,
  unchanged) and then publishes the cluster id as text on the NATS subject
  `vezha.alert_rules.changed` (`RULES_CHANGED_SUBJECT`, the style of `vezha.incident.started`).
  The publish is best effort (bounded to 2 s): a failure or timeout is logged without the payload and never fails the write;
  with no NATS client (in-memory runs, no `NATS_URL`) nothing is published and the local
  invalidation is all there is;
* `alert_eval::run` starts a watcher (`watch_rule_changes`) that subscribes to the subject (the
  retry/backoff of the telemetry subscription; it subscribes again when the stream ends; async-nats
  replays the subscription on reconnect) and drops the announced cluster's entry from the cache of
  the evaluator process. A payload that is not a cluster id is ignored; the watcher is aborted
  when `run` ends; the invalidation voids the loads of that cluster in flight, as a local one does;
* env: `business-api` and `alert-evaluator` both already get `NATS_URL` in `stack/stack.yml`;
  nothing is needed beyond it (the owner decides about `stack/`: no change is required);
* the announcement is published AFTER the write has committed (autocommit statements, no
  transaction in these handlers), so a reload that follows the message reads the new rows.
  Core NATS is at-most-once: a message lost while the evaluator is disconnected leaves the old
  entry for up to the 30 s TTL, which stays the upper bound. The cluster delete handler announces
  too (its rules and groups go by `ON DELETE CASCADE`).

Not hooked: SQL run outside the API (a user removed by SQL, whose rules cascade); the TTL covers
it. A second API node that does not run the evaluator holds no entry; one that does is told by
the same message.

QA also fixed a defect of the dev version: an entry stamped in the future (the clock stepped back)
was not served, but it also blocked the install of the load that replaced it (the install refused
any held entry that had been fetched "later"), so the cluster stayed uncached until the clock
caught up. A held entry that is not fresh never blocks an install now
(`after_the_clock_stepped_back_the_cluster_is_cached_again_by_the_next_load`). The cache does not
bound the size of ONE rule list (256 clusters x every rule of the cluster); no route caps the
number of rules of a cluster, so that product is bounded by the data, not by the cache.

Tests: `alert_eval::rule_cache::tests` (no database, in every `cargo test`: injected clock and a
counting loader; alternation costs one load per cluster; the TTL edge 29.999 s / 30 s; the bound and
the oldest-first rule; expired entries first; invalidation of A leaves B; a load racing with an
invalidation is not installed; concurrent reloads; a failed load caches nothing),
`alert_eval::tests::dev114` (database: the real `load_rules` behind an injected clock and a count,
the real routes for create / edit / disable / enable / delete of a rule and create / update /
delete of a group each seen at once through the cache of the process, invalidation of one
cluster leaving the other, and the evaluator opening an incident with an edited threshold at
once after the hook and not before), `alert_eval::tests::rules_are_cached_per_cluster_and_a_write_that_was_not_announced_waits_for_the_ttl`
(the old single-slot pin, rewritten), and `alert_eval::tests::qa114` (no database: the
announcement publishes the cluster id once on the subject; without NATS it is the local
invalidation only; a watcher on a second client of the NATS stub drops exactly the announced
cluster and ignores a payload that is not an id; dropping the watcher ends its task).

### Alert evaluator: one effective cooldown, one lifetime for an incident with no rule (VEZHA-113)

`alert_eval.rs` had two definitions of "the cooldown". Firing (`fire_incident`, `fire_group_incident`)
clamped the configured value to at least 60 s, auto-resolve (`resolve_stale_incidents`) compared the
incident's age with the RAW `cooldown_seconds` of the rule: a rule with a 10 s cooldown closed its
incident after 10 s although it could fire again only after 60 s. The incident of a rule that had been
deleted closed after a literal 300 in two places of the resolve query. Both are one rule now:

| Name | What | Value |
| --- | --- | --- |
| `effective_cooldown_secs(configured)` | THE window of a rule or group: the configured cooldown, at least `MIN_COOLDOWN_SECS`. Used by firing, by the window of the copied metric snapshots (`copy_metric_snapshots`) and by auto-resolve | `max(configured, 60)` |
| `MIN_COOLDOWN_SECS` | the one minimum (it was `.max(60)` in three places) | 60 s |
| `resolve_window_secs(rule_cooldown)` / `is_past_resolve_window(age, rule_cooldown)` | how old an open incident must be before auto-resolve may close it (strictly past, as before): `effective_cooldown_secs` of its rule, `ORPHAN_GRACE_SECS` when there is no rule | |
| `ORPHAN_GRACE_SECS` | the lifetime of an incident that has no rule to ask | 300 s |

**Decision on the orphan lifetime: keep 300 s, as the named constant `ORPHAN_GRACE_SECS`** (not "close at the
next evaluation"). "No rule" in the resolve query (`LEFT JOIN alert_rules` on the `rule_id` of the metadata)
is not only a deleted rule: it is also every GROUP incident (VEZHA-111: its metadata carries only the
`group_id`, so the join finds no rule; the pin `a_group_incident_is_auto_resolved_after_the_default_cooldown_even_while_it_still_triggers`
stays) and an incident whose metadata is missing or unreadable. Closing those at the next evaluation would
shorten the life of every group incident from 300 s to one message, which is a change of valid traffic and
of group incidents (VEZHA-111's area), and telling a deleted rule from a group incident would mean reading
the group metadata. The grace is never shorter than the minimum window of a rule (a compile-time
assertion next to the constant: `ORPHAN_GRACE_SECS >= MIN_COOLDOWN_SECS`). The reason on the event stays the one fixed
`AutoResolved` message, `Metric returned to normal range`. Owner note: a deleted rule's incident, and a
group incident, still closes 300 s after it started whatever the metric does; changing that is a product
decision for the group incidents (it needs the group's own cooldown to be read in the resolve query).

What changed for traffic: only a rule with a stored cooldown BELOW 60 s (the API accepts 1 .. 86400 s,
VEZHA-107): its incident now stays open for 60 s instead of its raw value. A cooldown of 60 s or more with
a rule present closes at exactly the same age as before (the strict comparison is kept; the age is now taken
from the database clock in the same statement, `EXTRACT(EPOCH FROM NOW() - started_at)`, and compared in Rust
instead of in the `WHERE`). `ORPHAN_GRACE_SECS` is the old literal. The firing window and the snapshot window
are unchanged.

Tests (no test sleeps; the age of an incident is set on the database clock and the edges are placed 20 s
either side of the window): `alert_eval::tests::dev113`. Plain (4): `the_effective_cooldown_is_what_is_configured_and_at_least_sixty_seconds`,
`auto_resolve_uses_the_effective_cooldown_of_the_rule_for_10_60_and_600_seconds`,
`an_incident_with_no_rule_follows_the_orphan_grace_of_300_seconds`,
`firing_and_auto_resolve_ask_the_same_function_for_the_window_of_a_rule`. Database (2):
`firing_and_auto_resolve_hold_the_same_window_for_cooldowns_of_10_60_and_600_seconds` (fires, resolves and
fires again through `fire_incident` and `resolve_stale_incidents` for the three cooldowns),
`an_incident_with_no_rule_closes_after_the_orphan_grace_whatever_the_metric_does` (deleted rule, group
incident, no metadata: 280 s open, 320 s closed). On the tip, before the fix, the first database test failed
at cooldown 10 (the 40 s old incident was closed while firing was still held back) and the second passed (it
pins the 300 s). Two tests changed in place: `stale_incidents_are_closed_only_when_old_enough_and_no_longer_triggering`
(the 40 s old incident of a 30 s rule now stays open, a 70 s old one closes) and the lifecycle test of suite 4
`an_incident_starts_is_acknowledged_and_resolves_on_the_production_code_path` (a 1 s rule: it slept 1.3 s and
now sets the incident's age to 70 s instead, since a 1 s cooldown is a 60 s window). The `PINNED_QUESTIONABLE`
entry of suite 4 that pinned the defect now says FIXED and states the decision; no snapshot recorded it, so none
was re-recorded. Planted failure: with the raw cooldown restored in `resolve_window_secs`, five tests fail (the
three pure tests that compare the windows, the database test, and the stale-incidents test).

QA of VEZHA-113 (`alert_eval::tests::qa113`, 6 more tests, 3 plain and 3 database, no sleeps). Both defects were
reproduced on an export of the tip before the fix (a 40 s old incident of a 10 s rule was closed while firing was still
held back; a deleted rule's incident stayed open at 280 s and closed at 320 s). The tests: a differential against the
window the resolve query used to compute (every cooldown of 60 s or more, 60 .. `i32::MAX`, and the orphan: the same
window and the same strict edge; the only windows that moved are the stored cooldowns below 60 s, to 60 s);
ages that cannot be trusted (NaN, negative: clock skew) never close an incident; the old predicate
(`started_at < NOW() - make_interval(..)`) and the new one (`EXTRACT(EPOCH FROM NOW() - started_at) > window`) agree
in ONE statement at 1 s inside, exactly on and 1 s past the window up to `i32::MAX`; an incident with a NULL
`started_at` or one in the future stays open, for a rule and for the orphan path; a stored cooldown of 0, a negative
one or `i32::MAX` resolves on the clamped window (the column has no CHECK); and a scan of `alert_eval.rs` (comments
excluded) that allows no raw `.max(60)`, no second `60`, only the three known `300` (the orphan grace and the two
`unwrap_or(300)` that mirror the column DEFAULT 300 of an unreadable row) and that makes `fire_incident`,
`fire_group_incident`, `copy_metric_snapshots` and `resolve_window_secs` name `effective_cooldown_secs`. Planted
failures, each in a separate source copy and target directory: the raw cooldown restored in `resolve_window_secs` fails
7 tests (4 plain, 3 database); the orphan treated as the minimum window (60 s) fails 3; the strict comparison flipped
to `>=` at the edge fails 3 plain tests (the database tests keep a 20 s margin on purpose, the edge is the pure
tests'); the group clamp written back as a raw `.max(60)` fails the scan. Owner notes: (1) a group incident still
closes 300 s after it started whatever the group's own cooldown is (a group with a cooldown of 600 s is closed at
300 s while firing stays held back for 600 s): the same inconsistency as the fixed one, left for groups because the
resolve query does not read `alert_rule_groups`; (2) an incident whose `metadata_json` is not valid JSON makes the
`::JSONB` cast of the resolve query fail, so no incident of that server is auto-resolved until it is fixed; the join
expression is the one of before this ticket, so this is not a regression; (3) the resolve query now returns every
open MetricAlert incident of the server on each message instead of only the stale ones (the index
`idx_incidents_cooldown_window` covers `(cluster_id, server_id, type)`, the rows scanned are the same as before).
Measured on a disposable Postgres with ONE server holding N young open incidents (the old and the new statement
timed one after the other): N = 100: 9.7 ms old (0 rows), 5.9 ms new (100 rows); N = 1 000: 11.9 / 13.9 ms;
N = 10 000: 61 / 87 ms; N = 50 000: 424 / 741 ms. One incident per rule and dimension per server is what the
evaluator opens, so tens to a few hundreds in practice: the extra cost is a few milliseconds per message.

### Alert evaluator: the incident of an alert-rule group (VEZHA-111)

A group incident (`fire_group_incident`) was the poor relation of a rule incident. Proven on the base (VEZHA-113's
branch) by tests of the real evaluator path before anything was changed (`alert_eval::tests::dev111`, the same tests
that pass now, with the one line that names the signature of `evaluate_groups` adjusted; and the production-path test
of the alerts suite):

| | Defect | On the base | Now |
| --- | --- | --- | --- |
| A | the auto-resolve join finds no rule, so the group incident closes after the orphan grace (300 s) whatever the GROUP's cooldown is and although every rule still breaches | present: a 600 s group's incident, both rules breaching, was closed at 301 s (and a 300 s and a 60 s group's too); a 10 s group (window 60 s) was not closed at 80 s with a rule clear | open while the group still triggers at any age; closes on the group's own `effective_cooldown_secs` once a rule of it is evaluated and clear |
| B | no `vezha.incident.started` | present: 1 publish for a rule incident, none for the group's | one, same subject and keys |
| C | the notification names the server by id | present: `Server <uuid>: all conditions ...` | by alias, else name (`server_display_name`, the canonical name of the incident DTO, VEZHA-120) |
| D | the metrics route answers `[]` (the ticket had it from reading the code) | CONFIRMED by the real-route test of the alerts suite on the base: the incident carries no metric key and no sample was ever copied, so `GET .../incidents/{id}/metrics` answers `[]` (the test waits 10 s for samples and reports the answer) | the evaluator copies the samples of the group's metrics, the route answers them |

What the ticket said about "no metadata" is only half true: the base stored `{"group_id": ...}` (VEZHA-110). What it
lacked was everything the resolve join, the condition and the snapshots need.

**The change** (`alert_eval.rs`; no route, SQL of the incident list, DTO, rule cache, dimension hash, group CRUD or
notify worker is touched; no migration; swagger unchanged because no response changed):

* The metadata of a group incident is `{"group_id", "rule_ids", "metric_keys"}`: the group (the cooldown key and the
  join to `alert_rule_groups`), the rules whose breach opened it (its condition) and their distinct metrics (sorted).
  `GroupIncidentRef::parse` reads it back; the presence of `rule_ids` is what marks an incident as written by VEZHA-111.
* One publisher and one name function, shared with the rule path: `publish_incident_started` (the subject and the
  eight keys `incident_id, cluster_id, server_id, user_id, metric_key, severity, avg_value, threshold`, byte for byte
  what `fire_incident` published; for a group `user_id` is the group's creator and `metric_key`, `avg_value` and
  `threshold` are those of the WORST breaching rule, `is_worse_breach`), `server_display_name` (also used by the
  resolved notice, so the third inline copy of the alias/name SQL is gone), `threshold_of`, `copy_metric_snapshots`
  (through `copy_group_snapshots`, one call per metric of the group, at firing and, as for a rule, after the
  resolution). The insert of a group incident that fails now returns, as the rule path does (it used to go on and
  notify about an incident that was not stored).
* Auto-resolve: the resolve query also joins `alert_rule_groups` on `metadata_json.group_id` (same cluster). For an
  incident written by VEZHA-111 the window is `resolve_window_secs(group cooldown)`, i.e. `effective_cooldown_secs`, the
  ONE function of VEZHA-113 (minimum 60 s); and it closes only when its AND-condition is positively false
  (`group_condition_is_clear`): at least one of its `rule_ids` that still belongs to the group is evaluated on the
  message and clear (`Verdicts::group_is_clear`, the VEZHA-133 rule: no verdict, or every rule breaching, keeps it
  open). When no rule of the incident is left (rules deleted or detached, the group deleted) there is no condition to
  be indeterminate about and it closes once past its window (the group's, or `ORPHAN_GRACE_SECS` when the group row is
  gone too). `ORPHAN_GRACE_SECS` (300 s) is unchanged for the incident of a deleted rule, one without readable
  metadata and one stored before this ticket.

**Decisions.** (1) Older stored group incidents keep the orphan behaviour (300 s, verdicts ignored): they carry the
group id alone, and without `rule_ids` they are not read as VEZHA-111 incidents, so nothing about them changes and
nothing is backfilled (no direct database mutation outside a migration). That behaviour is a pin now, made on a
fixture row (`a_group_incident_stored_before_vezha_111_...`, `..._keeps_the_orphan_grace_whatever_its_group_cooldown`).
(2) The condition is the rules that opened the incident, not the current members of the group: a rule added to the
group later does not decide it, a rule that left it no longer counts. (3) `incident.started` for a group carries
the worst rule's metric, average and threshold so that the payload has the same shape and a consumer of it needs no
change; there is no consumer in this repository (the notify worker reads `vezha.notification.request`, which is
unchanged in subject and shape; only the text of the group notice changed, the server name instead of its id). (4)
Not done: a "Resolved" notice for a group incident (a rule incident sends one; the group never did): a product
decision, outside the ticket. (5) The metrics route is not changed: its metrics-database path needs a single
`metric_key`, which a group has not; it answers the copied snapshots, the path a rule incident's route also falls back
to.

**Pins that recorded the defect, re-recorded deliberately** (nothing else moved; no HTTP snapshot records an incident
the evaluator wrote, so no snapshot file and no swagger digest changed):

| Pin | Before | After | Why |
| --- | --- | --- | --- |
| `a_group_incident_stores_only_its_group_id` (plain), now `a_group_incident_stores_its_group_its_rules_and_their_metrics` | `{"group_id":"g"}` | `{"group_id":"g","rule_ids":[..],"metric_keys":[..]}` | the metadata the resolve condition, the snapshots and the marker need |
| `a_group_fires_only_when_every_rule_of_it_triggered_and_reports_the_worst_severity` (metadata, notice, publish) | group id alone; `Server <uuid>:`; no `incident.started` | the three fields; `Server <name>:`; one `incident.started` | defects A (metadata), C and B |
| `a_group_incident_is_auto_resolved_after_the_default_cooldown_even_while_it_still_triggers`, now `a_group_incident_stored_before_vezha_111_is_still_auto_resolved_after_300_seconds_even_while_it_still_triggers` | every group incident closed at 301 s while it still triggered | only a row stored before VEZHA-111 (fixture: its metadata set to the group id alone) does | decision 1; the behaviour for new incidents is `dev111` |
| `a_group_has_its_own_cooldown_and_silences_neither_a_rule_nor_another_group` (stored metadata) | the group id alone | group id, rule ids, metrics | defect A (metadata); the cooldown behaviour it tests is unchanged |
| `qa112::a_group_incident_names_only_the_group_whatever_the_order_of_the_rules_label_sets` (metadata, publish) | `{"group_id"}` alone; no `incident.started` | the three fields; one `incident.started` at the level of the incident | defects A and B |
| `dev133::group_incidents_and_incidents_of_a_deleted_rule_are_closed_as_before`, now `a_group_incident_waits_for_a_message_that_evaluates_its_group_and_a_deleted_rules_is_closed_as_before` | two closed on a message that evaluated nothing (the first of a new session) | one closed (the deleted rule's); the group incident stays open | a group incident now needs its condition evaluated |
| `PINNED_QUESTIONABLE` entry of the alerts suite (data of `http_characterization_alerts_tests.rs`) | the defect, with "its metrics route answers [] is code reading" | FIXED text, with what stays and the tests that prove it | entry stays in the table as the history of the fix |

Signature only (no assertion changed): the calls of `evaluate_groups` (it takes the metrics database now) and
`fire_group_incident` (it takes the triggers of the rules and the metrics database) in the evaluator tests.

**Tests.** `alert_eval::tests::dev111` (5 database tests, the STEP 0 tests: stays open while the rules breach at any
age and for a 600 / 300 / 60 s group; closes on the group's own window (10 s is raised to 60, 60, 600) once a rule is
clear and not before; an unevaluated message closes nothing; one `incident.started` in the shape of a rule incident,
none more inside the cooldown; the server named like the DTO's `serverName`, alias and name) and
`alert_eval::tests::dev111_parts` (4 plain: the metadata read back and what is not a VEZHA-111 group incident, `group_is_clear`,
a source scan that makes `fire_incident` and `fire_group_incident` both go through the one publisher, the one name
function, the notice sender and the cooldown function and allows the subject and the alias SQL once each; 4 database: the
orphan grace of an old row whatever its group's cooldown, rules or group gone, the samples copied at firing and after the
resolution, a failed insert publishes and notifies nothing), plus
`an_alert_rule_group_incident_is_published_named_resolved_and_shown_on_the_production_code_path` in the alerts suite
(a 600 s group and two rules through the API, the real evaluator: the incident, its `serverName`, its metrics route (D),
its metadata, one `started`, 301 s with both rules breaching: still open and no second incident, closed by the
group's 600 s once the load is clear). The suite-4 characterization counts and the baselines are not edited here.

**Owner notes.** (1) Incidents stored before this change are not backfilled (decision 1): an old group incident that is
still open keeps the orphan behaviour until it closes; the open ones are at most as old as the last message of their
server (resolve runs on the telemetry of the incident's server). Read-only SQL that lists them:
`SELECT id, cluster_id, server_id, started_at FROM incidents WHERE ended_at IS NULL AND type = 'MetricAlert' AND
metadata_json LIKE '%"group_id"%' AND metadata_json NOT LIKE '%"rule_ids"%';`. (2) The "a group closes at 300 s whatever
its cooldown" owner note of VEZHA-113 is closed by this ticket for new incidents. (3) A group incident has no
"Resolved" notice (decision 4).

**QA (VEZHA-111).** `alert_eval::tests::qa111` (7 database tests) adds the edges of the condition: a rule that left
the group (moved to another group, or detached) no longer decides the incident (the rule that stayed does); the group's
cooldown edited while the incident is open is the window from then on (lowered: closes, raised: stays); a group id of
another cluster or a value that is not a uuid in the metadata lends no cooldown (orphan grace); NULL, a JSON scalar,
an array and `{}` are orphans; a flapping rule opens no second incident inside the window, and one after it while the
first is still open (PINNED, as for a rule incident: the cooldown is a repeat interval, the old incident closes on the
next clear message); an empty breach list opens nothing; a server name with a newline, markdown and braces is carried
as plain text in the notice and a NaN average is published as `null` without a panic. Owner notes from QA: (4) a group
that keeps breaching after its window opens a new incident every window while the older ones stay open, until a rule
is clear (one message then closes them all that are past their window); the same repeat as for a rule incident. (5)
Pre-existing (a defect of VEZHA-110, pinned by its QA as `qa110::pinned_one_incident_with_unreadable_metadata_...`):
metadata that is not JSON (an incident made through the API can carry any text) made the resolve query fail on the bare
`::JSONB` cast, so nothing of that server auto-resolved, group incidents included. FIXED by the TL of this ticket, see
the next paragraph.

**TL (VEZHA-111): the unreadable-metadata defect, fixed in scope.** It directly defeated the goal of this ticket (a
group incident closing by its own cooldown: one incident with text that is not JSON stopped the auto-resolve of the whole
server). The resolve query now reads the metadata once through a lateral `CASE WHEN pg_input_is_valid(i.metadata_json,
'jsonb') THEN i.metadata_json::JSONB END` (the guard `incident_visibility` already uses; PostgreSQL 16 or later, the
production and test databases are 18), and both joins (`alert_rules` on `rule_id`, `alert_rule_groups` on `group_id`)
read that value. A row that is not JSON joins nothing: it is an ORPHAN (`ORPHAN_GRACE_SECS`, 300 s, whatever any verdict
says), the same rule as for metadata that is JSON but holds no rule or group; the other incidents of the server are
resolved as if it were not there. Valid traffic is unchanged (the same join, the same columns). Pin flipped deliberately:

| Pin | Before | After | Why |
| --- | --- | --- | --- |
| `qa110::pinned_one_incident_with_unreadable_metadata_stops_the_auto_resolve_of_its_server`, now `qa110::one_incident_with_unreadable_metadata_no_longer_stops_the_auto_resolve_of_its_server` | the query failed on the unreadable row: 0 incidents closed, the readable stale one stayed open too | 2 closed: the readable one by its rule, the unreadable one as an orphan (an hour old) | the defect, fixed; the bad row follows the orphan rule |

Tests (`alert_eval::tests::tl111`): 2 database (six kinds of non-JSON text, a group incident past its 600 s window, a rule
incident and the bad rows: all close together; and the bad row 20 s inside / past the orphan grace stays / closes while
a group still breaching stays open and a group incident is not given the bad row's 300 s) and 1 plain (the source of the
resolve query keeps the guard and has no bare `i.metadata_json::JSONB ->>`). Planted: the bare cast restored in a separate
source copy and target directory is caught by the database tests and the flipped pin. Not covered: JSON nested so deep that
PostgreSQL's own stack limit, not the syntax, rejects it (a hard error that `pg_input_is_valid` does not soften); the API
bounds the size of the text.
One more edge, left as it is (an owner note): the membership read of a group incident
(`group_condition_is_clear`, `alert_rules WHERE group_id AND id = ANY(rule_ids)`) is not scoped to the incident's
cluster, so an incident made through the API with the id of a group of ANOTHER cluster and real rule ids of it would
never be found clear and stays open until closed by hand (it can only keep ITS OWN incident open: the verdicts of this
server never hold a foreign rule, so it cannot close anything wrongly). Scoping the read is a one-clause change.

### Retry-After of the per-address and per-user verification-mail caps (VEZHA-234)

The 429 `0x00060019` (per address: 3 an hour, 10 a day) and the 429 `0x0006001C` (per user: 30 a day) of
`send-otp` carry a `Retry-After` header: the seconds until the OLDEST send the tripped window counts leaves
it, rounded up, at least 1; when both windows are full, the larger wait (`send_log_retry_after_secs`). The
number comes from the same statement as the decision: `reserve_in_send_log` reads, in a CTE of the upsert (the
log as it stood when the statement began), the count and the oldest send of each window, so there is no second
query; the upsert's own `WHERE` still decides. The body and the codes are unchanged, no other answer gets the
header, and `ApiError` carries the wait as an optional field (`with_retry_after`; its `Debug` text is unchanged
without one). The frontend already shows a retry time for these codes when the header is present
(`channel-list.component.ts`: "Try again after ..."); VEZHA-234 added specs for the two codes. Tests: the plain
`a_send_cap_refusal_carries_the_wait_it_was_given` and
`the_wait_of_a_refused_send_is_the_rounded_up_seconds_to_the_oldest_send_leaving_its_window`; database tier:
`a_refused_address_send_reports_the_exact_wait_of_the_window_that_tripped` and
`a_refused_user_send_reports_the_exact_wait_of_the_window_that_tripped` (the statement takes `now`, so the
waits are exact), and, through the route with a seeded log (the route reads the system clock, so the answer is
checked against the seeded wait less the whole seconds elapsed between two clock readings around the request,
see the QA notes below),
`the_address_cap_answers_with_retry_after_for_the_hour_the_day_and_both`,
`the_user_cap_answers_with_retry_after_for_the_day_and_for_both_windows` and
`the_other_answers_of_the_verification_routes_carry_no_retry_after`. The 429 of `send-otp` in `swagger.json` says so, so the pin of `snapshots/health_auth/swagger_spec.snap` moved
deliberately (`VEZHA_UPDATE_SNAPSHOTS=1 VEZHA_CASE=swagger_spec`) from 98086 bytes, `50019738...3d4d`, to 98271
bytes, `8b627daf...cc58`; no other snapshot records these answers. A wait can be off only where a concurrent send
won between the statement's snapshot and its upsert (then the shorter of the windows' oldest sends is
reported, never more than the truth).

Not done here (the owner decides, ticket VEZHA-234): options 1, 2 and 4 of the ticket stay open. Option 1
(auto-verify, or exempt from the caps, the Email channel equal to the account's own login e-mail when the identity
provider asserts `email_verified`) and the handling of `email_verified` generally, and option 4 (a per-(user,
address) sub-cap) are policy decisions. Option 2 (an audited platform-admin reset of an address's row in
`email_verification_sends`) depends on the audit helper of VEZHA-82 and is not built; until it is, an address whose
allowance a third party used up is open to its owner again only when the window ends, which the header now says.

QA of VEZHA-234 (independent check of the above; findings, tests added, notes for the owner):

- The number was re-derived from the limiter's definitions: a send counts while `t > now - window` (strict), so it
  leaves the window at `t + window`; the wait is that instant minus `now`, rounded up to whole seconds, at least
  1. `now` is the app clock that also stamped the rows (`verification_mail.now()`, the clock of the decision and
  of the rows alike; the database clock is not read), so the rows and the wait share a clock. A row exactly a window
  old is not counted, and a send is admitted at `now + wait` and refused a millisecond earlier
  (`a_send_is_admitted_exactly_when_the_reported_wait_has_passed`, added by QA, covers the hour, the day, both and
  the user log). The per-user cap has the same value (30) for both windows, so when both are full the day's wait is
  the larger; with several replicas whose clocks differ, a wait is computed by the replica that answers from rows
  another replica stamped (the cap itself has the same property; the header can then be off by the skew).
- One statement, one snapshot: the counts and oldest sends are read from the log as it stood at the start of the
  statement, the upsert's `WHERE` decides on the latest committed row. A concurrent send can therefore make the
  reported wait too SHORT (the fallback reports the shorter of the windows' oldest sends, the client asks again and
  is told the rest), never too long, and it cannot admit an extra send. The test
  `forty_connections_refused_at_the_cap_report_the_true_wait_and_admit_exactly_one` (added by QA) sends from 40
  connections at once to an address with one place left (hour window, then day window): exactly one is admitted
  and all 39 refusals report the oldest send's wait; the VEZHA-201 race tests pass unchanged.
- The route-level tests no longer use a fixed 2 s tolerance (it fails when a loaded host stalls between seeding
  the log and the request): the log is seeded at a whole second, the clock is read before and after the request,
  and the header must be `expected - floor(elapsed)` for an elapsed time between the two readings
  (`assert_wait`).
- Headers: `ApiError::into_response` inserts (never appends) the header, so a response never carries two; the
  wait set by `with_retry_after` takes precedence, the VEZHA-235 guard codes and the transient 503s keep their
  values, and no other 429 producer of the app attaches a wait. The header is read by the browser because the
  frontend is served from the same origin as the API (nginx proxies `/api/`, the dev server proxies it, and the
  application has no CORS layer): if the API were ever served cross-origin, `Retry-After` would have to be listed
  in `Access-Control-Expose-Headers` for this and for the VEZHA-235 guard codes alike. The frontend shows the end of
  the wait as a date and time ("Try again after <date time>"), not as a duration.
- Merge with VEZHA-194, which also edits `swagger.json` and re-records the swagger pin: the `swagger.json` hunks
  do not overlap (VEZHA-234 changes the `send-otp` 429 description, around line 1154; VEZHA-194 the licence
  assignment paths, around lines 887 to 909) and merge cleanly, but the pin line of
  `snapshots/health_auth/swagger_spec.snap` (line 7, `<body not recorded: ...>`) is changed by both and WILL
  conflict, and each pin is wrong for the merged document. Whichever lands second re-records the pin on top
  (`VEZHA_UPDATE_SNAPSHOTS=1 VEZHA_CASE=swagger_spec`); with both changes the served document is 100751 bytes,
  `77007a05...b383` (computed by QA from a merge of the two `swagger.json` files). The `TESTING.md` hunks of the two
  tickets are in different places and merge cleanly; the historical table of pins in this file (the row that lists
  98086 bytes) is a record of an earlier change and is not updated by either.

### Verification mail: registration paths, mail senders and the platform-wide limits (VEZHA-235)

VEZHA-201 bounds one ACCOUNT (30 verification mails a day on its behalf, 3 an hour and 10 a day to one address). Accounts
are cheap, so N accounts were N x 30 mails a day from the platform's own SMTP identity (reproduced on the tip: three
accounts, one client address, one victim domain, 90 of 90 `send-otp` mails delivered). How accounts come to exist and
what mails the platform sends (read from `main.rs`, `notify.rs` and `stack/vezha-realm.json`, read-only):

| Path | What it does | Gate today |
| --- | --- | --- |
| Keycloak self-registration (the realm file has `registrationAllowed: true`) | the visitor registers at Keycloak, signs in, and `oidc_exchange` -> `ensure_oidc_user_for_access_token` creates the `app_users` row at the first sign-in | Keycloak only. The realm file sets no `verifyEmail`, no captcha, no brute-force or registration rate limit and no `smtpServer`: an account needs no confirmed mailbox. OWNER-SIDE (realm file, not changed here) |
| `POST /api/auth/register` | creates the Keycloak user through the admin API, then signs in | off unless `ALLOW_SELF_SERVE_REGISTRATION` is truthy (403 `0x00010012`); 1 request per 5 s per client address (`enforce_auth_rate_limit`, the `client_ip` policy); no mail verification, no captcha |
| cluster invitation (`POST .../members`) | writes a `cluster_invitations` row for an address that has no account yet; sends NO mail; the invited person registers by one of the paths above | needs a cluster Admin |

| Mail sender | Recipient | Trigger | Bound |
| --- | --- | --- | --- |
| `send_channel_otp` (`POST /api/notifications/channels/{id}/send-otp`) | any address a signed-in member typed into one of its Email channels (a THIRD PARTY's address) | the member | the VEZHA-201 caps (per user 30 a day `0x0006001C`, per address 3 an hour and 10 a day `0x00060019`, unverified channels per user 10 `0x0006001A`, lifetime failures per channel `0x0006001B`, the 2-minute resend guard `0x0006000F`) and the three limits below |
| the notification worker (`notify.rs`, `send_email_within`) | the VERIFIED Email channels of a rule's creator (an address that passed the code above) | an incident | the 8-in-flight bound and the 20 s delivery bound (VEZHA-134); no rate limit |
| Keycloak's own mails (verify e-mail, reset password) | the account's address | the visitor | none configured in the realm file (no `smtpServer`), so Keycloak sends none; if the owner sets one, it is ANOTHER sender with its own limits |

The only path where an attacker chooses the recipient is `send-otp`, so the limits are on it. Three additive limits
(`src/verification_mail_guard.rs`, module comment), checked after the existing cooldown and lock checks, before the code is
stored and before anything is sent, cheapest first: per source, per recipient domain, global. A request one of them refuses
takes nothing from the others and nothing from the per-user allowance (taken after them); what they took is given back when
the per-user or the per-address cap then refuses the request. Each refusal is a 429 with a fixed text (no digit, no
address, no count) and `Retry-After: 3600`; the 429 codes are in `swagger.json` (`0x0006001D`..`0x0006001F`) and the swagger
consistency tests.

| Limit | Default | Setting (0 = off) | Where counted | Code |
| --- | --- | --- | --- | --- |
| per client address: requests an hour (fixed window from the first request) | 20 | `VERIFICATION_MAIL_PER_IP_PER_HOUR` | memory, per process, at most 10,000 entries | `0x0006001D` |
| per recipient domain: mails a day (fixed window from the first mail; `googlemail.com` is `gmail.com`, a sub-domain is another domain) | 50 | `VERIFICATION_MAIL_PER_DOMAIN_PER_DAY` | memory, per process, at most 10,000 entries | `0x0006001E` |
| global: verification mails the platform sends in a UTC day | 2000 | `VERIFICATION_MAIL_DAILY_CEILING` | database, one counter row per UTC day (`email_verification_daily_total`, the rows of the last week), one statement checks and counts, so every replica agrees | `0x0006001F` |

The settings are read at start like `TRUSTED_PROXY_COUNT`: unset or blank is the default, a whole number from 0 to 1,000,000
is taken, anything else stops the start. The client address is `ClientIpPolicy::limit_key` (the rule of the enrolment-code
limit, VEZHA-230, and the ingress stream limits, VEZHA-170): the TCP peer, or the `TRUSTED_PROXY_COUNT`th entry of
`X-Forwarded-For` counted from the right, an IPv6 caller as its /64; a header value the caller wrote is never a key. A caller
that cannot be told apart (`TRUSTED_PROXY_COUNT` 0 behind a proxy, or the proxy's entry missing) has NO per-source limit and
that is logged once per ten minutes; the domain, user and global limits still apply. One warning per window of a limit when
it trips (the limit, the user id and, for the domain, the domain; never an address or a count); the process counters
(`refused` per limit, `indistinct`) are in the guard and the log line, not in `/metrics`. The clock of every decision is
`VerificationMailGuard::now` (a test moves it with `advance_clock_for_test`).

Tests: `verification_mail_guard_tests.rs` (no database: the settings and a typo stopping the start, the windows, the bounded
tables, the source key for every proxy count and a forged header, the domain key, the 429s and `Retry-After`, the day start,
the warn-once rule, the swagger codes) and, in `http_characterization_alerts_tests.rs` (database tier): the three-accounts
case, the forged-header and IPv6 source cases, the ceiling and its UTC midnight rollover, twenty parallel sends against a
ceiling of fifteen, the victim-domain case, the give-back when the address or the user cap refuses, a normal user, all limits
off, the schema script and the week of rows. Planted failures that these catch (run once, not kept): no ceiling, the source
keyed by the first (forgeable) `X-Forwarded-For` entry, an unbounded table.

Not covered, and owner-side: the in-memory limits are per process (R replicas give an attacker R times the source and domain
budgets; the ceiling and the per-user and per-address caps are shared); the windows are fixed, not sliding (a burst of up to
twice the limit across a window edge); a large public provider's domain (`gmail.com`) is ONE domain for the whole platform,
so 50 a day is the platform's total for it at the default (raise the setting where many members use one); the per-domain
key does not fold sub-domains, Unicode or punycode spellings (the ceiling and the per-user cap bound those); accounts
themselves are still free to create: the real fix is at registration (Keycloak: verify the e-mail before the account may sign
in, a captcha and registration rate limits, or turn self-registration off where it is not needed, and the SMTP provider's own
sending limits); one account can still hold the whole ceiling for a day (a denial of verification mail to everybody else until
00:00 UTC; the per-source budget and the per-user cap bound how fast), which is the price of a ceiling.

QA of VEZHA-235 (read this before relying on the per-source budget). (1) OWNER ACTION, the per-source budget is INERT in
the production stack as it is checked in: `stack/stack.env` has `VEZHA_TRUSTED_PROXY_COUNT` commented out and the
`TRUSTED_PROXY_COUNT` line of the business-api service in `stack/stack.yml` is commented out, so behind Traefik every
request carries `X-Forwarded-For` while the count is 0; `ClientIpPolicy::limit_key` then says the caller cannot be told
apart and the budget is skipped (one warning per ten minutes names it, and the business-api start logs one information line,
`VerificationMailLimits::startup_note`, when the budget is on and the count is 0). The same holds for a deployment that really is
direct: a caller that adds an `X-Forwarded-For` header of its own is not limited per source (the rule of the enrolment limit,
VEZHA-230, taken over on purpose). Until the owner sets `VEZHA_TRUSTED_PROXY_COUNT=1` (one proxy, Traefik) in both places the
protection in production is the per-domain budget, the per-user cap and the global ceiling. (2) Fixed in the QA: an entry
that a refused request took and gave back stayed in the table at zero, so a caller whose requests were all refused later
(its per-user cap used up, the address cap, the ceiling) could fill a table of 10,000 keys at no cost and evict a victim
domain's window; an emptied window is now dropped (`WindowTable::give_back`), and only requests that are let through add
entries. What is left, bounded: with the ceiling off, a caller can still evict the oldest windows with 10,000 mails really
sent (the per-user cap of 30 a day per account and the other limits bound the rate; with the default ceiling of 2000 a day
it cannot fill the table in a day). (3) Pinned decisions: a mail the SMTP server refuses or that times out KEEPS its slot in
the ceiling, the source and the domain budget (an attempt counts, like the VEZHA-201 caps); when the database cannot answer
the ceiling's statement the request is REFUSED with the ordinary `0x00FF0002` and what the in-memory limits took is given
back (fail closed, no hang). (4) Not folded, owner note: an internationalised domain written in Unicode and in punycode are
two keys of the domain budget, as is a sub-domain of a victim domain; the ceiling and the user cap bound those.

### Duplicate process favorites: one per cluster and pattern (VEZHA-135)

`POST /api/clusters/{id}/process-favorites` used to check for a duplicate with a SELECT and then
INSERT, with no unique constraint, so concurrent requests could store the same pattern twice. The key
of a duplicate is the **cluster and the command-line pattern, byte for byte, whoever saved it**
(`NGINX: MASTER` and `nginx: master` are still two favorites; another cluster is not blocked). The
start-up script (`BUSINESS_SCHEMA_SQL`, the only schema mechanism: there are no migration files) now
adds `idx_process_favorites_cluster_pattern`, a UNIQUE index on `(cluster_id, md5(cmdline_pattern))` (the MD5 of the pattern, see below), and
the route inserts with `ON CONFLICT DO NOTHING` and refuses the request that inserted nothing with the
answer it always gave a duplicate (409, `0x000F0006`, `duplicate cmdline pattern`).

**The start-up never fails on existing duplicates and never deletes anything.** The index is created
inside a `DO` block that catches the unique violation: a database that already holds the same pattern
twice in one cluster logs a `WARNING: VEZHA-135: idx_process_favorites_cluster_pattern was NOT created
...` (a server notice: it is in the Postgres log, and the backend's own connection logs it too), skips
the index and changes no row. Until the index exists the route still refuses a sequential duplicate
(its SELECT stays) but concurrent creates can duplicate again. The script is idempotent: every start
retries the index, so after the cleanup below a restart creates it.

**Operator SQL** (run it yourself, by hand, against the business database; nothing deletes
automatically). First find the duplicates, then look at them, then keep the oldest row of each group:

```sql
-- 1. which (cluster, pattern) pairs are stored more than once, and how often
SELECT cluster_id, cmdline_pattern, count(*) AS stored
FROM process_favorites GROUP BY cluster_id, cmdline_pattern HAVING count(*) > 1
ORDER BY cluster_id, cmdline_pattern;

-- 2. (optional) the rows of those groups, to decide which one to keep
SELECT * FROM process_favorites f
WHERE (f.cluster_id, f.cmdline_pattern) IN
      (SELECT cluster_id, cmdline_pattern FROM process_favorites
       GROUP BY cluster_id, cmdline_pattern HAVING count(*) > 1)
ORDER BY f.cluster_id, f.cmdline_pattern, f.created_at, f.id;

-- 3. remove every row except the oldest of its group (then restart the backend: the index is created)
DELETE FROM process_favorites f
USING process_favorites keep
WHERE f.cluster_id = keep.cluster_id AND f.cmdline_pattern = keep.cmdline_pattern
  AND (f.created_at, f.id) > (keep.created_at, keep.id);
```

**Tests** (`src/http_characterization_alerts_tests.rs`, the end of the file). Database tier:
`forty_concurrent_creates_of_one_favourite_leave_exactly_one_row` (five rounds of forty concurrent
creates by two members: one 201, thirty-nine identical 409s, one row; the key is per cluster and
pattern, not per user) and
`the_favourites_index_is_idempotent_and_duplicates_skip_it_with_a_warning` (the script run twice;
pre-existing duplicates: start-up does not fail, one WARNING, no index, no row deleted, the route
still refuses a sequential duplicate; the statements above clean it, and the next start-up creates the
index and the database refuses a duplicate insert). Plain tier:
`testing_md_carries_the_operator_sql_for_duplicate_favorites` pins that statements 1 and 3 above are
the ones the tests run. QA (VEZHA-135) added to the database tier
`a_very_long_command_line_is_stored_once_and_never_blocks_the_start_up` (a 6000-byte pattern is created
once, a burst of a 9000-byte one leaves one row, and a database that already holds a long favourite gets
the index without a failure or a warning) and
`the_same_favourite_created_at_once_in_two_clusters_is_kept_once_in_each` (thirty concurrent creates of
one pattern in two clusters by three callers: two 201, twenty-eight identical 409s, one row per cluster).

**Why the index is on the MD5 of the pattern (QA).** The column has no length limit and a btree entry
cannot exceed about 2.7 kB: a unique index on the raw pattern answered 500 to a create of a long
command line (a Java class path) that used to be accepted, and in a database that already held one the
`CREATE INDEX` failed with a class-54 error, which is not a unique violation, so the start-up stopped.
Owner notes: two patterns count as one when their MD5 is equal, which for patterns nobody crafted is
the same as being equal (a deliberately crafted MD5 collision of two patterns in one cluster would be
refused as a duplicate, no data at risk); the check stays case-sensitive as the snapshot pins it; the
duplicate SELECT of the route has no index (a sequential scan of the favourites, as before).

### Audit rows for the writes of alert rules, rule groups and process favorites (VEZHA-106)

Before: `audit_log` stayed N -> N on every create, update and delete of an alert rule, a rule group
and a process favorite (only the acknowledge wrote a row; the fixture's `CreateAlertRule` action was
never written). Now each **successful** write leaves **exactly one** row, written by the **same
single statement** as the write (a data-modifying CTE whose `audit_log` insert reads `FROM` the
write's `RETURNING`, the shape of `ACKNOWLEDGE_INCIDENT_SQL`, VEZHA-124): the row exists if and only
if the write changed a row. Nothing is written for a refusal (401/403), an unknown id or cluster
(404), an id of another cluster, a validation failure (400), a duplicate favorite (409, the
`ON CONFLICT DO NOTHING` inserts nothing), a lost race or an update that changes nothing (a PUT of a
rule with no field runs no statement; a PUT of a group with no name, cooldown or channels key writes
no row).

| route | action | resource type | detail (`metadata`) |
|---|---|---|---|
| POST alert-rules | `CreateAlertRule` (the existing one) | `AlertRule` | `{"metric": <metricKey, 64 chars>}` |
| PUT alert-rules/{id} | `UpdateAlertRule` | `AlertRule` | the same |
| DELETE alert-rules/{id} | `DeleteAlertRule` | `AlertRule` | the same |
| POST / PUT / DELETE alert-rule-groups | `CreateAlertRuleGroup` / `UpdateAlertRuleGroup` / `DeleteAlertRuleGroup` | `AlertRuleGroup` | `{"name": <name, 64 chars>}` |
| POST / DELETE process-favorites | `CreateProcessFavorite` / `DeleteProcessFavorite` | `ProcessFavorite` | `{"name": <displayName, 64 chars>}` |

The row carries the cluster **stored on the written row** (never the path's), the actor (the
caller), the object as `resource_id` and the client address (`extract_client_ip`, as the
acknowledge). The detail is fixed and bounded: no channel config, threshold, dimension filter,
command-line pattern (it can hold a secret, VEZHA-215) or any other body field.

**The action is free text.** `audit_log.action` is a `TEXT` column with no CHECK constraint, no enum
exists in the backend, the audit list route returns it verbatim and has no action filter, and the
swagger `AuditResponse.items` is an untyped object, so the new values needed **no migration and no
swagger change** (`swagger_spec` was not re-recorded). Old rows stay readable. The only place that
listed actions is the frontend audit list (`actionColor` and the detail cell), updated with the
new values.

**Failure policy (the acknowledge's, and why).** The write and its row are one statement because the
pool shares one connection and runs no transactions: a second statement could not give "exactly one
row" atomically (a crash between the two, or a failing audit insert after the write, would leave a
write without a row). Consequence, the same as for the acknowledge: a failing audit insert fails the
statement, the caller gets the 500 of the write (`0x00FF0002`) and **nothing is written** (a retry is
safe); it is not counted in `audit_write_failures` (that counter belongs to the helper-based rows).
The group delete detaches its rules in a first statement (not audited, as before) and audits the
DELETE.

**Channels are NOT audited (owner note, decision).** `audit_log.cluster_id` is `NOT NULL` with a
foreign key to `clusters`, and a notification channel belongs to a **user** (VEZHA-126/127), not to a
cluster; the code has no pattern for a cluster-less audit row (every writer passes a cluster) and a
cluster id must never be invented. Options for the owner: (1) leave channels unaudited (now); (2) add
a user-level audit table (migration through `BUSINESS_SCHEMA_SQL`, a new list route and UI); (3)
make `audit_log.cluster_id` nullable and write `NULL` for user-level rows (migration; the list route
filters by cluster, so such rows would need a user-scoped list, and the platform-admin audit
queries would have to treat them); (4) write a row in every cluster the user belongs to (noisy, and
wrong for a user in none).

**Pins.** The three cases that recorded the defect are re-recorded by hand-editing the one probe line
each (the harness prints the line, every other byte is unchanged):

| snapshot | before | after | why |
|---|---|---|---|
| `alerts/create_alert_rule_ok` | `audit_log rows: 3 -> 3` | `3 -> 4` | a created rule leaves a `CreateAlertRule` row |
| `alerts/create_group_ok` | `audit_log rows: 3 -> 3` | `3 -> 4` | a created group leaves a `CreateAlertRuleGroup` row |
| `alerts/create_favorite_ok` | `audit_log rows: 3 -> 3` | `3 -> 4` | a created favorite leaves a `CreateProcessFavorite` row |
| `an_incident_starts_is_acknowledged_and_resolves_on_the_production_code_path` (assertion, not a snapshot) | total `audit_log` rows `4` ("no row for the rule") | `5`, and `CreateAlertRule` rows `2` (the fixture's and this test's rule) | the test creates its rule through the real route, which now audits; the incident and its resolution are still not audited |

`create_alert_rule_malformed_dimension_filter_is_rejected` stays `3 -> 3` (a refused write). The
PINNED entry "none of the writes ... leaves an audit row" is split: channels and link tokens stay
pinned as unaudited (above), rules, groups and favorites carry the FIXED text. The update and delete
cases record no audit probe, so their snapshots did not move.

Tests: `http_characterization_alerts_tests::vezha106` (database tier: the eight writes with action,
cluster, actor, target and detail; the object of another cluster written by a platform admin; a
bounded detail; 25 refused, unknown, invalid or foreign calls and a duplicate leave the footprint
unchanged; an empty update; a failing audit insert and a failing write leave nothing; parallel deletes
leave one row; the audit list shows the new actions next to the old rows) and a plain source guard
that each of the eight statements is one `WITH` statement whose audit row reads from the write.

**QA (VEZHA-106).** The branch was merged with the integration tip (`aabe0c46`: VEZHA-114, 116, 119,
121, 248, 250, 252 ...). One real conflict, the end of `delete_alert_rule_group`: the tip's
announce-after-each-statement shape (announce after the detach, even when it failed, announce after
the delete) was kept and the audited `DELETE_ALERT_RULE_GROUP_SQL` put in the place of the plain
DELETE. The other seven handlers merged without a conflict and were re-read: each keeps VEZHA-121's
cluster binding and access checks BEFORE the audited statement (a refusal never reaches it) and
VEZHA-114's `announce_rules_changed` AFTER it. The VEZHA-114 census guard
(`every_function_of_main_that_writes_rules_groups_or_a_cluster_announces_the_change`) scans the
text of each function of `main.rs` for the writer SQL; since the statements are top-level constants
the handlers no longer hold that text, so the guard also knows the names of the statement constants
(`CREATE_ALERT_RULE_SQL`, `alert_rule_update_sql(`, ...), no longer counts the text of a `const`
into the function above it, and skips the builder of the update statement; the census stays 7.
Added `http_characterization_alerts_tests::vezha106_qa`: multibyte (two-byte, four-byte) and hostile
(quote, backslash, line break, markup, SQL) names are cut by characters in the row (`left()` counts
characters, no panic, no split character) and come back as the same text, as valid JSON, through the
audit list; a NUL fails the write whole; a creator who has left the cluster is refused on
update and delete and leaves no row; a group update whose keys are all `null` writes no row; the
group delete audits once, and when its audit insert fails the first statement's detach stays
(the group and the row do not exist, a retry completes the delete with one row); eight parallel
creates of one favourite leave one row. Owner notes: (1) the group delete is two statements
(unaudited detach, audited delete): a failure between them leaves the rules detached and no row, a
retry is safe; the delete's row stands for the detach, the detached rules get none. (2) The row is
written when the UPDATE changes a row, also when the new value equals the old one (a PUT that
re-sends the stored values writes a row; a PUT with no field does not). (3) The detail of a
favourite is its display name (up to 64 characters), free text that the Admin and Owner of the
cluster see in the audit list; the command-line pattern is never in a row. (4) A cluster delete
cascades to its rules, groups, favourites and to its own audit rows (`audit_log.cluster_id` is
`ON DELETE CASCADE`), so a row for those cascaded deletes could not survive and none is written; the
in-memory (no database) store has no audit trail at all, its rule writes are unaudited by design,
as is the acknowledge.

### Platform-admin constraint violations, geo codes and unknown ids (VEZHA-92)

Found by VEZHA-46. Step 0 re-verified every item on the integration tip (`e97382d`) with a real-route
database-tier test before anything was changed (`src/platform_admin_constraint_tests.rs`, run against a
tip build for the red side):

| item | on the tip | now |
| --- | --- | --- |
| (a) `POST /licenses` for an unknown customer | 500 `0x00FF0002` "failed to create license" (foreign key) | 400 `0x00080092` "customer for license was not found" |
| (b) duplicate GLOBAL geo block | 500 `0x00FF0002` "failed to create global geo block" (unique index) | 409 `0x00080093` "geo block already exists" |
| (c) duplicate PER-USER geo block | accepted (201 twice; no constraint, no check) | 409 `0x00080093`, the same answer as (b) |
| (d) geo codes | any text accepted, including `""`, `zz!`, `Germany`, `de` (stored, never matched) | 400 `0x00080094` "invalid geo block code" unless the ingress can match it |
| (e) unknown ids | see the table below | unchanged except the licence create of (a) |

**Error mapping.** Only two SQLSTATEs are an answer of the caller's: 23505 (unique violation) and 23503
(foreign key violation), and the foreign key of a licence only when it is the one of `customer_id`
(`licenses_customer_id_fkey`; the other, `created_by_user_id`, is the calling admin and stays a 500).
Every other database error, and the same SQLSTATE of any other constraint, is still the 500 of
`db_error`. The texts are fixed: no input, no constraint name. `create_geo_block_by_user` checks the user
first (400 `0x0008000D`, unchanged); the user vanishing between that check and the insert (23503) answers
the same `0x0008000D`. The new codes were taken from a block unlikely to clash with branches in flight
(the platform-admin module's next free code on the tip is `0x00080042`, and other branches are taking
those): **`0x00080092`, `0x00080093`, `0x00080094`** (`0x00080095` was taken by VEZHA-86 for the 409 of pausing a cancelled licence; `0x00080096` and up are free for follow-ups).

**Geo codes (d).** The ingress (`grpc_modes::matches_geo`) compares the stored code with the GeoIP
database value EXACTLY (case-sensitive) and the admin UI sends upper-case ISO codes only, so a code is
**refused, not normalised** (a `de` is never silently stored as `DE`). By level: `Continent` is one of
`AF AN AS EU NA OC SA`; `Country` is two upper-case ASCII letters (ISO 3166-1 alpha-2); `Region` is one to
three upper-case ASCII letters or digits (ISO 3166-2 subdivision part); `City` is an English name of 1 to 128
characters with no control character and no space at either end. The level and the block type are still
checked first, with their own answers. Rows saved earlier are not touched. Not changed (reported):
`matches_geo` reads the level word `Subdivision` while the API accepts `Region`, so a `Region` block can
never match whatever its code.

**Per-user uniqueness (c).** The key is the customer, the level and the code, byte for byte. As for VEZHA-135
(see above) the start-up script adds `idx_geo_blocks_customer_level_code`, a UNIQUE index on
`(customer_id, level, md5(code))`, inside a `DO` block that catches the unique violation: the start-up never
fails and deletes nothing; a database that already holds a block twice logs `WARNING: VEZHA-92:
idx_geo_blocks_customer_level_code was NOT created ...`, skips the index and changes no row; every start
retries it. The route inserts with `ON CONFLICT DO NOTHING` after a SELECT (which still answers the
sequential duplicate while the index is missing) and answers the 409 when nothing was inserted. The index is
on the MD5 of the code because the column has no length limit and a btree entry cannot exceed about 2.7 kB
(the lesson of VEZHA-135's QA); two codes count as one only when their MD5 is equal. Operator SQL (run it by
hand against the business database; nothing deletes automatically):

```sql
-- 1. which (customer, level, code) triples are stored more than once, and how often
SELECT customer_id, level, code, count(*) AS stored
FROM geo_blocks GROUP BY customer_id, level, code HAVING count(*) > 1
ORDER BY customer_id, level, code;

-- 2. remove every row except the oldest of its group (then restart the backend: the index is created)
DELETE FROM geo_blocks g
USING geo_blocks keep
WHERE g.customer_id = keep.customer_id AND g.level = keep.level AND g.code = keep.code
  AND (g.created_at, g.id) > (keep.created_at, keep.id);
```

The global table already had `UNIQUE (level, code, block_type)`; it is unchanged (the codes it takes are now
bounded by the rule above, so the raw-text key cannot meet a long value from the API any more). Without a
business database (the in-memory dev fallback, VEZHA-95) the geo code rule applies, duplicates are not
detected (not touched).

**Unknown ids, route by route** (a well-formed uuid that names nothing; the ONE test
`the_unknown_id_table_of_the_platform_admin_routes` sends all of these, and
`the_unknown_id_table_covers_every_platform_admin_route_that_takes_an_id` fails when a route with an id is
added without a row). Before and after are the same except the first row:

| route | answer | notes |
| --- | --- | --- |
| `POST licenses` (body `customerId`) | 500 `0x00FF0002` before, **400 `0x00080092` now** | accidental 500: fixed (a) |
| `POST geo-blocks/by-user` (body `userId`) | 400 `0x0008000D` | deliberate, explicit check with its own code: kept (OWNER DECISION 1) |
| `PUT users/{id}/license`, `pause`, `ip-policy`, `role` | 404 `0x00080016` / `18` / `1B` / `1E` | VEZHA-87, not touched |
| `POST customers/{id}/block`, `unblock`; `DELETE customers/{id}` | 404 `0x00080022` / `24` / `27` | |
| `PUT licenses/{id}/pause`, `unpause`, `cancel`; `DELETE licenses/{id}` | 404 `0x0008002E` / `30` / `08` / `32` | |
| `DELETE geo-blocks/{id}`, `DELETE global-geo-blocks/{id}` | 404 `0x0008000F` / `13` | DELETE answers 404 for an unknown id on every route: there is no 204 for an unknown id anywhere |
| `PUT servers/{id}/block`, `unblock`, `ip-stick-mode`; `POST servers/{id}/issue-license`, `clear-metrics` | 404 `0x00080003` / `03` / `05` / `34` / `3E` | server sub-resource routes: VEZHA-145, listed not changed |
| `GET customers/{id}/licenses`, `GET geo-blocks/user/{id}`, `GET servers/{id}/license-assignments` | 200 `[]` | list of what belongs to an unknown parent (OWNER DECISION 2) |

An invalid (not a uuid) id is the 400 `invalid uuid` everywhere (pinned by the existing snapshots).

**OWNER DECISIONS (not changed by VEZHA-92).** (1) A reference to an unknown user in a request BODY is a 400
(`geo-blocks/by-user`, and now the licence create) while an unknown id in the PATH is a 404: whether the body
case should also be a 404 is a naming choice that would change a pinned, deliberate code. (2) The three LIST
routes answer 200 `[]` for an unknown parent id (customer licences, geo blocks of a user, server licence
assignments) where their siblings answer 404: not an accident of a 500 or a 400, so kept; answering 404
would stop an admin screen from rendering an empty list for an account that was just deleted. (3)
`DELETE geo-blocks/{id}` takes the block's id alone, whichever customer owns it, and a deleted user can still
be given a geo block (both pinned since VEZHA-46, untouched).

**Tests.** Database tier (`src/platform_admin_constraint_tests.rs`): the licence 400, the global 409, the
per-user 409 (sequential, and forty concurrent creates five times over leave one row), the index (idempotent
script, a 6000-character code does not break it, pre-existing duplicates start without failing with one
WARNING and no deleted row, the operator SQL cleans them, the next start creates the index and the database
refuses the duplicate), the geo-code table on both routes, and the unknown-id table;
`src/platform_admin_error_mapping_tests.rs`: the mapping on real database errors (only 23505, and 23503 of
`customer_id`, are answers; NOT NULL, malformed values, the other foreign key and a primary-key duplicate of a
licence stay 500) and the geo rule without a database. Plain tier:
`testing_md_carries_the_operator_sql_for_duplicate_geo_blocks` pins that the two statements above are the ones
the tests run. The snapshots of the platform-admin suite changed only where they pinned the defect: five cases
renamed and re-recorded (`create_license_for_an_unknown_customer_is_a_bad_request`,
`create_global_geo_block_duplicate_is_a_conflict`, `create_geo_block_duplicate_is_a_conflict`,
`create_geo_block_empty_code_is_a_bad_request`, `create_global_geo_block_total_type_and_a_city`), three
added (`create_geo_block_invalid_code`, `create_global_geo_block_invalid_code`,
`create_global_geo_block_empty_code_is_a_bad_request`), and the `swagger_spec` pin re-recorded from the
merged `swagger.json` (two documented routes gained their 4xx entries; recorded by the tech lead on the
merged tree from the CR-stripped, LF-normalised file, not from a test run: 96328 bytes, sha256
`c998a692...`, the swagger.json of the integration tip plus exactly this ticket's lines).

**QA addendum (VEZHA-92).** The foreign-key race the dev reported as not reproduced is now pinned end to
end (`src/platform_admin_race_qa_tests.rs`, database tier): a second session holds the user's `app_users`
row `FOR UPDATE`, the handler's INSERT queues behind the foreign key check (the test waits until the
statement is queued in `pg_stat_activity`), the second session deletes the user and commits, and the held
INSERT fails with 23503 on the real driver path. `POST geo-blocks/by-user` then answers the 400 `0x0008000D`
"user for geo block was not found" (the answer of its own check), and `POST licenses` the 400 `0x00080092`;
nothing is written by either. Notes for the owner, none changed here: (1) the licence mapping reads the
constraint NAME `licenses_customer_id_fkey` that PostgreSQL gave the inline `REFERENCES`; a database whose
`licenses` table carries that constraint under another name would answer the 500 again (the safe direction;
`a_licence_insert_maps_only_the_customer_foreign_key` fails if the schema script ever renames it), and the
name was not compared with a production database; (2) `swagger.json` documents no `global-geo-blocks`
route at all, so the new 400/409 of `POST global-geo-blocks` have no documented entry to join; (3)
`geo_blocks.customer_id` is NOT NULL and the global blocks live in their own table with their own raw
`UNIQUE (level, code, block_type)`, so the NULL-customer case of the per-user index does not exist.

### Licence duration: every boundary through the route (VEZHA-79)

Found by VEZHA-46 (suite 3): `POST /api/platform-admin/licenses` cast `durationMonths` with `as u32` and
the month addition panicked for -1, `i32::MIN`, 4000000 and `i32::MAX`. Step 0 on the tip
(`09ce9f71`) read `create_license`, `src/license_duration.rs` and the pin, and ran every boundary through
the real route: **the defect was already fixed by VEZHA-130** (the range, its 400 `0x0008003A`, the end date
past the last supported date `0x0008003B`, and `datetime::add_months`, which returns `None` instead of
panicking), so the duration needed no handler change (the only handler changes of VEZHA-79 are the
start-date mappings below), no swagger and no snapshot. What it adds is the proof of
every boundary in one database-tier test, `every_boundary_of_a_licence_duration_is_answered_and_none_panics`
(`src/http_characterization_admin_tests.rs`), each request run under `catch_unwind` so a panic would fail
the test by name.

| `durationMonths` | answer (tip, unchanged) |
| --- | --- |
| -1, `i32::MIN`, 1201, 1202, 4000000, `i32::MAX` | 400 `0x0008003A` "durationMonths must be between 0 and 1200", one fixed text, the value is never echoed |
| 0, 1, 1199, 1200 (with starts on the 29th to 31st, leap years) | 201; the stored row and the answer agree; the end date equals the one Postgres computes for the same month addition |
| past the `i32` range (2147483648, -2147483649, `i64::MIN`/`MAX`, `u64::MAX`), fractions (`1.5`, `12.0`, `1e30`), string, `""`, `null`, `true`, array, object, field absent | 422 text/plain from the body extractor (it names the value; not in the `{code,error}` envelope, see the pin), before the handler and so before authentication |
| -1 with no token / as a cluster owner | 401 / 403 (the duration is never looked at); -1 with an invalid level is still `0x0008002A`; 1201 for an unknown customer is `0x0008003A` (checked before the database); 12 for an unknown customer is still `0x00080092` |

No refusal writes a row (the licence count is read before and after), and the accepted ones add exactly one
row each. Decision: the range stays 0 to 1200 months (VEZHA-130: 0 is kept because it always was valid and
the licence-label tests rely on it; the frontend offers 1 to 24, 1200 is the longest the fixtures use), and
the code stays `0x0008003A` (nothing new was allocated). The `PINNED_QUESTIONABLE` row for
`create_license_zero_months_ends_the_day_it_starts` already recorded the VEZHA-130 behaviour, no snapshot
recorded the panic, so nothing was re-recorded. Planted failure: the `as u32` cast restored in place of the
range check is caught by the new test (and by VEZHA-130's own).

QA of VEZHA-79 probed the other input of the end-date arithmetic, the start date, and found one defect
the duration range does not cover: a `startDate` earlier than the first date Postgres can store (24
November 4714 BC; the facade accepts years down to -262143) passed the checks and the `INSERT` failed
with SQLSTATE 22008, a **500** `0x00FF0002` "failed to create license". It is now the 400
`0x0008002C` "invalid start_date" of any other start date that is not valid (`license_insert_error`
maps 22008; nothing is written). The test `every_start_date_form_of_a_licence_is_answered_without_a_panic_or_a_500`
covers the start date forms (absent, `null`, the far past, 4714 BC and the day before it, the first and
last supported years, text that is not a date, a non-string), every level (`Total`, `Level360`,
`Level720`, `Free`) with 0 and 1200 months, the last supported start (`+262142-12-31`: 0 months fits,
1 month is `0x0008003B`), and the default start (read back from the answer, so no clock dependence); it
also pins that the extractor's 422 comes before authentication.

The sibling route `POST /api/platform-admin/servers/{server_id}/issue-license` (VEZHA-85) parses its dates
with the same reader and writes them in the one statement `ISSUE_LICENSE_SQL`; the TL review of VEZHA-79
probed it and it had the same 500 for a start before 4714 BC (it does not share `license_insert_error`).
`issue_license_error` now maps 22008 to that route's own 400 `0x00080035` "invalid start_date" (the end date
is never before the start date, so a date out of range is always the start date; the statement is one, so
nothing is written), pinned by
`a_start_date_before_4714_bc_is_refused_by_the_issue_route_and_nothing_is_written` (both ids of the
fixture, `catch_unwind`, the state of licences, assignments, ingest mode and audit unchanged, the first
storable day still issued). The response shape is unchanged and the swagger text of that route lists only
its 201 (not touched). Left alone: the 422 text/plain of the body extractor before authentication (the
VEZHA-94 family).

### VEZHA-86: defaults chosen for the licence lifecycle

VEZHA-46 found that the state of a licence is kept consistently by no route. The ticket is the minimal
slice with three DEFAULTS chosen by the TL, recorded here for the owner to overrule (a different rule is a
small change of one statement each, with the snapshots below re-recorded). Defaults chosen: **(1)** deleting a
licence deactivates its server assignments exactly as cancel does (`deactivated_at = CURRENT_DATE` on those
not yet deactivated), in the SAME single statement (`DELETE_LICENSE_SQL`, a `WITH`; no `BEGIN` on the shared
connection); the licence's `is_active` is left as it was. The server's effective level is unchanged by it
(the resolver already ignored a deleted licence). **(2)** Pausing a CANCELLED licence is the 409
`0x00080095` "license is cancelled and cannot be paused" (new, unique; the next free code of the
platform-admin module after VEZHA-92's `0x00080092` to `0x00080094`); an unknown or a DELETED licence keeps
the 404 `0x0008002E` (cancel also answers a deleted licence 404, so a deleted licence is "not found" on
both routes, not a 409), and pausing a licence that is already paused is unchanged: the 404 `0x0008002E`
"not found or already paused" with the first pause's time and reason left alone (idempotent in what it
writes, not a 200). Pause still does not deactivate the assignments, and resume / un-pause, cancel, issue and
assign are untouched. **(3)** `activeLicenseCount` of `GET /api/platform-admin/clusters` (both copies of the
SQL: with and without `ownerId`) counts only the OWNER's licences that are `is_active` and not paused, not
cancelled and not deleted (the entitlement check's "in force" of `licence_resolver::in_force` without its dates, which stay
out of a count of rows); it is still the owner's count repeated on every cluster of that owner.

Snapshots re-recorded on purpose: `platform_admin/delete_license_ok_deactivates_its_server_assignment`
(was `..._leaves_its_server_assignment_active`: active assignments of web 2 -> 1),
`platform_admin/pause_license_that_is_cancelled_is_a_conflict` (was `..._is_accepted`: 200 -> 409, paused
licences 1 -> 1), `platform_admin/list_clusters_as_platform_admin` and, because it is the same SQL,
`platform_admin/list_clusters_filtered_by_an_owner_with_inactive_licences` (the owner's count 3 -> 2: the
paused licence no longer counts). Dedicated tests (`src/http_characterization_admin_tests.rs`):
`the_licence_delete_is_one_statement_that_also_deactivates_the_assignments`,
`deleting_a_licence_deactivates_its_assignments_and_only_those`,
`a_failing_deactivation_leaves_the_licence_not_deleted` (a trigger on the assignment update: 500, nothing
deleted),
`deleting_a_licence_does_not_change_the_effective_level_of_its_server`,
`a_cancelled_licence_cannot_be_paused_and_the_other_answers_are_unchanged`,
`the_cluster_list_counts_only_the_licences_in_force`. `swagger.json` lists only the 200 of the pause route
(no error code per route is documented there), so it is unchanged.

**QA of VEZHA-86 (owner notes, tests added).** Added tests: a licence assigned in several clusters with a
pending and an already deactivated assignment (`deleting_a_licence_assigned_to_several_servers_...`: all
not-yet-deactivated ones are deactivated today, the old date of the deactivated one is kept, no other
assignment is touched), a pause held at the row lock while a cancel commits
(`a_pause_held_at_the_row_lock_while_the_licence_is_cancelled_answers_409_and_pauses_nothing`: the guard is in
the same UPDATE, so there is no gap between check and write), the count with a licence cancelled but still
`is_active` (`the_cluster_count_does_not_rely_on_is_active_for_cancelled_licences`), the HTTP server views
(`the_server_views_do_not_change_with_the_deactivation_the_delete_adds`), and the plain shape test now pins the
WHERE of both steps of `DELETE_LICENSE_SQL`. Findings, for the owner, none a defect of this ticket:
(a) `activeLicenseCount` reads `is_active` and the three timestamps but NO dates and no assignment state, while
the entitlement check (`licence_resolver::in_force`) also needs the assignment not deactivated and the
licence started and not ended: an EXPIRED licence (`end_date` in the past) that is still `is_active` is counted
(it was before this ticket; the licence list's `isActiveToday` would say false). The ticket's predicate
("not paused, not cancelled, not deleted") was kept; counting only licences valid today is a one-line
change (`start_date <= CURRENT_DATE AND end_date >= CURRENT_DATE`) the owner may want, with snapshots
re-recorded. (b) `cancelled_at IS NULL` is redundant with `is_active` for rows written by cancel (it sets
`is_active = false`) and matters for rows cancelled by hand or by an older version (tested). (c) Other
licence counts: the customer list's `licenseCount` counts every NOT DELETED licence of the customer
(paused and cancelled ones included): a total, not an "active" figure, left as it is; no other SQL counts
licences by `is_active`, `paused_at` or `cancelled_at`. (d) Unlike cancel (an UPDATE and then a second
statement for the assignments, so a failure between them leaves a cancelled licence with active
assignments), the delete is one statement; cancel was not changed by this ticket. (e) A concurrent pause and
cancel end sane: if the cancel commits first the pause is the 409; if the pause commits first the cancel
(which does not look at `paused_at`) still succeeds and the licence is both paused and cancelled, which a
later pause answers 409 and the resolver ignores. (f) The ticket text said a DELETED licence pause is a 409;
the TL default (404 `0x0008002E`, as cancel answers a deleted licence) was kept and is tested.

**TL review decisions on the two owner points.** (a) Expired licences stay counted: the ticket names the
predicate ("not paused, cancelled or deleted"), the count never looked at dates, and what an "active licence"
means for an expired but not cancelled one is a product choice, not a defect; the owner overrules it by adding `start_date <= CURRENT_DATE AND end_date >=
CURRENT_DATE` to both copies of the count and re-recording the two cluster snapshots (the fixture's
licences all end in 2099, so no snapshot changes with the date). (b) `cancel_license` stays two statements:
the ticket says not to change cancel; making it one statement (the `WITH` shape of `DELETE_LICENSE_SQL`) is
a separate, small follow-up if the owner wants a failure between the two to be impossible.

### Log filter and the Audit button: payloads out of the log, the button for those who may read (VEZHA-207)

`RUST_LOG=debug` made `tokio_postgres` log every statement with its bound parameters (an `INSERT` of an
audit row, a session or a password hash) and `RUST_LOG=trace` made `tungstenite` log every WebSocket
message and frame (the terminal bytes of a browser session travel in them). `src/log_filter.rs` now
builds the filter of `init_tracing`: `RUST_LOG` as before (unset or invalid: `info`), with
`tokio_postgres=info` and `tungstenite=info` ALWAYS added. **Precedence: ours wins.** A directive of
`RUST_LOG` for either target or for a module below it (`tokio_postgres::query=debug`, which `EnvFilter`
would rank above ours) is dropped from the user's text first, so reading a payload takes a code change,
not an environment variable. The other crates that log at `debug` and `trace` were read and carry no
payload (`tokio_tungstenite`, `h2`, `hyper`, `tonic`, `async_nats` core, `postgres_protocol`); a new
dependency that does goes into `PAYLOAD_LOG_TARGETS`. The cases are in `src/log_filter_tests.rs` (plain
tier): the subscriber `init_tracing` builds is run over events of the two libraries' targets and
the log is read for the secret (`RUST_LOG=debug`, `trace`, unset, a user directive for the same target,
a more specific one, an invalid value), plus the directive list and the parser. No route, swagger or
snapshot changed.

In the frontend the Audit buttons of the cluster page and of the dashboard cards are shown only to a caller
the backend lets read the audit (`get_audit_by_cluster`: Owner and Admin, a platform admin, a legacy grant
holder; `AUDIT_READ_ROLES` in `core/utils/server-roles.ts`, `my-role` as for the OTP buttons of VEZHA-227),
and the audit list shows the server's own 403 text ("Admin or Owner role required to read the audit log")
instead of an empty status text.

QA of the filter (VEZHA-207), run with the real libraries (a real `tungstenite` WebSocket round trip and a real
`tokio_postgres` `SELECT $1` against a disposable Postgres, under about 55 `RUST_LOG` values, the old and the
new filter side by side) found two ways around the pin, both closed in `log_filter.rs` with a test each in
`log_filter_tests.rs`: (1) `RUST_LOG=tokio_postgres:=trace` (and `tungstenite:=trace`): `EnvFilter` matches a
directive's target as a PREFIX of the event's target and ranks the longer one first, and `tokio_postgres:` is a
prefix of every event of the crate and longer than the pin, so it won; the strip now removes the name plus a
colon too. (2) A directive with a span filter, `RUST_LOG=[handler]=trace` or `my_crate[handler]=trace`: its
target is matched against the SPAN, and every event inside an entered matching span is then enabled at its
level whatever the event's target is, so the libraries logged their payloads again when called under an
application span (the backend opens no such span in production code today, a request layer or `#[instrument]`
would); every directive with a `[...]` part is now dropped. Left as they are, for the owner: `RUST_LOG=off` or
`warn` still lets the `info` and above events of the two pinned targets through (the pin is a floor as well as
a ceiling; those libraries log no payload at `info`); `NATS_URL` is logged at `info` and `warn` as it is
(`connected to NATS`, `NATS connect failed`), so a password put in the URL when the NATS authentication below
is done would reach the log: log the host and port only then; the host agent (`agent/`) builds its own filter
from `RUST_LOG` and links neither `tokio_postgres` nor `tungstenite`, and the `mock-agent` dev tool logs
`?welcome` at `info`; in the dashboard the new `my-role` request goes once per cluster card beside the
`stats` request that was already there (no cache, no limit on concurrent requests; fine for tens of
clusters, to be bounded if a user ever has hundreds).

Still open, not part of this change: NATS has no authentication and no TLS in `stack/stack.yml`, so the
terminal bytes (`vezha.tunnel.<server>.to-agent.<session>.terminal-data`) cross it in plaintext (an owner
decision), and the claim about an S3 audit export in the README and DEPLOY is not corrected yet.

### Prometheus exposition escaping (VEZHA-72)

Both scrape routes (`GET /api/prometheus/user/{id}` and `/server/{id}`) write their text through the
helpers of `src/prom_text.rs`: a label value escapes backslash, double quote and line feed; `# HELP` text
escapes backslash and line feed (so a metric key never reaches a HELP line raw); label names and metric
names are sanitised to the format's grammar (`[a-zA-Z_][a-zA-Z0-9_]*` and `[a-zA-Z_:][a-zA-Z0-9_:]*`, a
character outside it becomes `_`, a leading digit gets a `_` in front). `src/prom_text_tests.rs` pins the
helpers in the plain tier and, with a database, both routes with a metric key, label keys, label values
and a server alias that hold a backslash, a quote and a line feed, checked with a small line grammar
instead of a snapshot (every non-comment line is `name{label="value",...} number integer`, no line
feed inside a quoted value, the escaped values decode back to what was stored, no label name repeated
or starting with `__`). The labels an agent sends go through `agent_label_pairs`: a label whose
sanitised name is `server_id`, `server` or `cluster` (the route's own labels), repeats an earlier
one (`a-b` and `a.b`: the first in key order wins) or starts with `__` (reserved by Prometheus, for
instance `__name__`) is left out, because a sample with a repeated label name makes Prometheus fail
the whole scrape, so one tenant's label would hide every other metric of the user's scrape. Not done:
two different metric keys that sanitise to the same exposed name (`a.b` and `a-b`, as before) are
written as one family with one `# HELP` (the first key); with the same labels their samples are
duplicates and Prometheus keeps one of them. The user route also still orders its samples by server
before metric key, so one family is not contiguous when a user has several servers (parsers accept
it).

Owner note (VEZHA-72 item 1, no code change): `grpc_modes.rs` decodes the lookup with
`maxminddb::geoip2::City`, while the database the image ships (`docker/geoip/GeoLite2-Country.mmdb`) is a
Country database, so for a shipped database the subdivision and city rules of a geo block cannot match
(continent and country rules do). Which one is meant (ship GeoLite2-City, or decode `geoip2::Country` and
drop the subdivision and city levels) is the owner's choice and is open; nothing here depends on it.

### Backend on tonic 0.14 / prost 0.14 (VEZHA-192)

**What changed.** The backend workspace moved from tonic 0.12.3 / prost 0.13.5 to tonic 0.14.9 / prost 0.14.6 (the
agent crate is on its own tonic 0.14 and was not touched; `agent/`, `stack/`, `proto/`, `ci/` and `ci/baselines/` are
unchanged). The prepared candidate (branch `vezha52-p2-candidate-backend-tonic014`, commit 4f88e917, built on an old
base) was RE-APPLIED on the tip, not merged: the crate manifests, the two `build.rs` (`tonic-build` ->
`tonic-prost-build`), `tonic_prost::ProstCodec` in the test-only fake agent, and the two test-only
`allow(clippy::large_enum_variant)` are the candidate's. Two more edits were needed because the tip has code the
candidate never saw: `tonic::body::BoxBody` is private in 0.14, the `ScrubDecodeStatus` layer of the Enrollment service
(VEZHA-176 QA) now names `tonic::body::Body`; and `Status::into_http` needs its body type spelled in two tests
(`into_http::<()>()`). The tip already had async-nats 0.53, which the candidate also bumped.

**The text of `tonic::Status` (the reason the bump was held).** There was nothing left to map: VEZHA-176 had already
replaced the answer to an unreadable first message by one fixed text (`[0x000C0007] failed to read first message`,
the cause in the server log as its gRPC code only), VEZHA-182 did the same for the database and VEZHA-253 made it
structural (`clippy.toml` denies every text-taking `tonic::Status` constructor; `fixed(code, &'static str)` is the only
one left). Checked for 0.14.9: its `Status` has exactly the constructors `clippy.toml` already denies
(`new`, `ok`, the 17 code constructors, `from_error`, `try_from_error`, `with_details`, `with_metadata`,
`with_details_and_metadata`), no new one. What this ticket added: `upstream_text_guard_tests.rs` (plain tier), a source
guard over the production code of `grpc_modes.rs`, `grpc_modes/agent_frames.rs`, `fixed_status.rs` and
`hello_text.rs`: no `from_error`, `try_from_error`, `with_details`, `with_metadata`; the refusal text of a Welcome
(`rejected_welcome`, `rejected_welcome_with`) is a literal or a constant; and `read_first_message` does nothing with
the failed status but log `cause.code()` (no `format!`, no `.message()`, no `{:?}`, no details or metadata) and answers
with the one fixed text. Planted failures: `planted_the_old_debug_text_in_the_first_message_read_is_found` (the old
`Status::internal(format!("...: {cause:?}"))` restored in the source text is refused) and
`planted_a_status_made_from_an_error_and_a_run_time_refusal_text_are_found`; the same plant was also made in the real
file and run (see the report of the ticket). The matrix side is the existing
`an_undecodable_first_message_gets_one_fixed_text_and_nothing_of_the_decoder` (VEZHA-176) whose list of forbidden
words now also holds `code:` and `Internal error` (tonic 0.14 spells the `Display` of a status
`code: 'Internal error', message: "..."`, 0.12 spelled it `status: Internal, message: ...`).

One behaviour that DID change and is not client-visible: tonic 0.14 puts the in-process `source` of a status into its
`Display` and `Debug` (`..., source: LostConnection`). `grpc_modes::enrolment_retry_tests::nothing_of_the_class_is_in_the_display_or_the_wire_form_of_a_closed_connection_status`
compared the `Display` of two statuses; it now compares the message and keeps the wire-form checks (the response
headers and the status a client rebuilds from them have no source). Why it still matters: any code that formatted a
status into an answer would now also print the source's name.

**The 3 rows of `grpc/handshake_first_message_matrix` (per-row review).** The candidate changed the text of these rows
because it still returned tonic's text. On the tip they are the fixed text, so on 0.14 nothing is re-recorded: the
snapshot file is byte-identical (`git diff --stat` on `rust-backend/crates/vezha-backend/snapshots` is empty after the
DB run). Row by row, each reviewed against the 0.14 behaviour:

1. *first message is not protobuf* (`ff ff ff ff 0f`): the decoder fails (0.14: an invalid wire type); the answer is
   `STATUS Internal [0x000C0007] failed to read first message`: fixed text, code Internal as before, no decoder words.
2. *first message is a truncated hello*: an unexpected end of the message; the same status and the same text.
3. *first message over the 4 MiB decode limit (a 5 MiB hello)*: tonic's length check (`OutOfRange`, "decoded message
   length too large", unchanged in 0.14); the handler maps every read failure to the same one status, so the row is the
   same text and code (Internal) as the other two, as recorded before.

No other snapshot changed (`git status` on the snapshot directory is clean after the DB runs listed below).

**Wire compatibility with the deployed agents.** The agent crate cannot be built inside the backend workspace, so the
bytes are pinned instead. `crates/vezha-backend/wire_fixtures/*.frame.hex` (15 files, a gRPC frame each: one byte of
compression flag, four bytes of big-endian length, the protobuf message) were RECORDED ON THE TIP BEFORE THE BUMP
(tonic 0.12.3 / prost 0.13.5, commit 783aaf97) and are committed:

* requests of the agent: `agent_hello`, `agent_telemetry`, `agent_heartbeat`, `agent_command_result`,
  `enrol_join_with_otp_request`, `enrol_reconnect_with_otp_request`, `enrol_mint_cert_request`;
* responses of the backend: `server_welcome_admitted` (every field of the Welcome and a metric config),
  `server_welcome_rejected`, `server_command`, `server_session_evicted`, `enrol_join_with_otp_response`,
  `enrol_reconnect_with_otp_response`, `enrol_mint_cert_response`;
* `server_welcome_to_unknown_server_wire`: the DATA bytes the REAL ingress wrote to a raw HTTP/2 socket for the
  recorded hello (the uniform refusal Welcome, which holds no date and no random value).

Tests (all unchanged between the 0.12 run that recorded and the 0.14 run that compares):
`wire_compat_tests::the_encoded_frames_are_the_recorded_bytes` (plain: every message encodes, with the 5-byte prefix,
to the recorded frame, and the recorded frame reads back as the typed message),
`wire_compat_tests::requests_encoded_by_the_old_build_are_read_by_the_server` (plain: the recorded requests, sent as
raw message bytes to the real ingress and Enrollment servers, are READ: the hello reaches the database layer, the
others get the not-a-hello status, the Enrollment requests are not turned away by the decode scrub), and, in the DB
tier, `grpc_ingress_tests::a_recorded_hello_frame_gets_the_recorded_welcome_frame_from_the_real_server` (the recorded
hello frame written byte for byte to the socket by `raw_h2`, no tonic client; the response frame must equal the
recorded one). Re-recording (never needed after the bump; only when a message changes on purpose):
`VEZHA_WIRE_FIXTURES_RECORD=1 cargo test -p vezha-backend wire_compat` and the same with `recorded_hello_frame --
--ignored`. Not proved here: a real agent binary on the old tonic against a 0.14 server (the earlier smoke test of
VEZHA-52 phase 2 did this against the candidate build).

**Cargo.lock.** `cargo fetch` after the manifest edit resolved 14 packages and changed nothing else (no blanket
`cargo update`): `tonic` 0.12.3 -> 0.14.9, `tonic-build` 0.12.3 -> 0.14.9 (now only behind `tonic-prost-build`), `prost`, `prost-build`, `prost-derive`, `prost-types` 0.13.5 -> 0.14.6, `petgraph` 0.7.1 ->
0.8.3, `hashbrown` 0.12.3 -> 0.15.5 (via petgraph); added `tonic-prost` 0.14.9, `tonic-prost-build` 0.14.9,
`prettyplease` 0.3.0, `pulldown-cmark` 0.13.6, `pulldown-cmark-to-cmark` 22.0.3, `foldhash` 0.1.5; removed `axum` 0.7.9,
`axum-core` 0.4.5, `matchit` 0.7.3, `tower` 0.4.13, `async-stream` and `async-stream-impl` 0.3.6, `indexmap` 1.9.3 (all
of them dependencies of tonic 0.12 only). `uuid` stays at 1.23.1 (the hold-back of VEZHA-189 is untouched).

**Audit delta** (`scripts/ci/audit-gate.sh`, advisory database of the day of the run; `ci/baselines` not touched):
backend BEFORE the bump (tip a4144b91): 1 entry, RUSTSEC-2026-0592 `url` (stack overflow in `Url::origin()` on nested
`blob:` URLs, published after the baselines were taken, so the gate was already red on the tip: baseline 0). backend
AFTER the bump: the same 1 entry, nothing new and nothing removed (no advisory was open on tonic 0.12 and none is
on 0.14; the crates that left the tree, axum 0.7, tower 0.4, indexmap 1, matchit 0.7, async-stream, had none either).
The banned-crates check (chrono) passes. The agent lockfile is untouched; its gate shows 14 entries against a baseline of 4
(nine `heapless` unsound entries RUSTSEC-2026-0574..0582 and the same `url` one, all published after the baseline), which is
the state of the tip and not a result of this change. Owner: `url` needs a lockfile update to a fixed release in both lockfiles; it is not part of
this ticket (a blanket `cargo update` would also release the `uuid` hold-back).

**Owner notes (not done here).** enigo 0.6 (agent, branch `vezha52-p2-candidate-enigo06`) needs a test matrix on real
Windows, macOS, X11 and Wayland hosts. reqwest 0.13 needs a decision on the TLS provider (aws-lc-rs is a C build;
ring) and on the trust store (the operating system's against the bundled webpki roots: a runtime image without a CA
bundle would stop trusting the IdP, Telegram and the agent upgrade server). The `ci/README.md` entry "Held-back
dependency update: backend tonic 0.12 / prost 0.13" and the comment next to `tonic` in `rust-backend/Cargo.toml`
describe the state before this ticket; the Cargo.toml comment is rewritten here, the README entry is in `ci/` and is
left for the owner (this ticket does not edit `ci/`).

**Results** (Docker image `vezha165-live:1`, rust 1.100.0, disposable pg.lite with `max_connections=100`):
plain tier `cargo test --workspace --locked` 1369 passed, 0 failed (floor 1288; this ticket adds 6 plain tests: 2 in
`wire_compat_tests`, 4 in `upstream_text_guard_tests`); DB tier, the whole of `grpc_ingress_tests::`,
`grpc_modes::`, `fake_agent::` and `http_characterization_streaming_tests::` (`--ignored --test-threads 8`): 435 passed,
0 failed, among them `handshake_first_message_matrix` with NO snapshot change and the new wire test; the swagger
snapshot (`http_characterization_tests::`, 100751 bytes, sha256 77007a05...) passes unchanged, no route changed;
`fmt --check` clean; clippy gate: 154 in 24 groups on the bumped tree, the same as on the tip plus this ticket's
tests before the bump (154 in 24; the orchestrator's number for the tip, 155 in 24, is within the bound). The whole DB tier (22 min) was not run.
Planted failure in the real source (the old `Status::internal(format!("...: {cause:?}"))` put back into
`read_first_message`): `the_first_message_read_answers_with_one_fixed_text_and_logs_only_the_code` fails with
"read_first_message uses `format!`" and `hello_refusal_tests::an_undecodable_first_message_gets_one_fixed_text_and_nothing_of_the_decoder`
fails on the wire; clippy (`disallowed_methods`) would refuse the constructor as well.

**QA of VEZHA-192.** (1) The fixtures were run against the real 0.12 / 0.13 build (commit 783aaf97, Cargo.lock
tonic 0.12.3 / prost 0.13.5): the three wire tests pass there, and re-recording on that build (`VEZHA_WIRE_FIXTURES_RECORD=1`)
rewrote the 15 committed files byte for byte; `git diff 783aaf97 14f78bcb -- wire_fixtures` is empty. The plain
tests only READ the files; the record mode needs `VEZHA_WIRE_FIXTURES_RECORD=1`, which no workflow, script or
Dockerfile sets. (2) Ten more fixtures, recorded on the 0.12 build, cover the messages the first set did not (every
other `AgentToServer` / `ServerToAgent` payload and every message nested in a telemetry sample): `agent_user_session_event`,
`agent_removable_storage_event`, `agent_vnc_data`, `agent_terminal_data`, `agent_telemetry_full`, `server_welcome_full`,
`server_policy_update`, `server_config_update`, `server_vnc_data`, `server_terminal_data`. `wire_compat_edge_tests.rs`
adds what prost never writes but the format allows (unknown fields of every wire type and a group, fields out of order,
repeated enums packed / unpacked / mixed, map entries with the value first, a duplicate key, no value, padded and
10-byte varints, a duplicated oneof) as hand-assembled bytes, read by the decoders and sent to the real ingress and
Enrollment servers, and the scrub of every kind of unreadable Enrollment request on all three methods.
`every_fixture_file_is_used_by_a_test` fails when a fixture file is left over or missing. (3) `grpc_wire_probe_tests.rs`
(raw `h2` client, dev-dependency; `raw_h2` now records the server's SETTINGS and WINDOW_UPDATE) printed 31 observations
(`PROBE name => ...`, run with `--nocapture`) on the 0.12 build and on the 0.14 build: all are identical except that
0.12 adds `content-length: 0` to a Trailers-Only answer and sends no `content-type` with the `Timeout expired`
status of a `grpc-timeout`, which 0.14 does send. Neither version enforces `te: trailers`, accepts a request
with `application/json` as a call (answer: gRPC 13), answers a compressed message with 12 (`gzip` / `zstd`, "isn't
supported") or 13 (flag set, no `grpc-encoding`), and `grpc-accept-encoding: identity` is announced; the h2 settings
are INITIAL_WINDOW_SIZE 4 MiB + connection window 8 MiB on the ingress, 1 MiB on Enrollment, in both. Owner note: the
tonic texts of those compression answers ("Content is compressed with `gzip` which isn't supported", "protocol error:
received message with compressed-flag but no grpc-encoding was specified") and `Missing request message.` /
`Unexpected EOF decoding stream.` / `Timeout expired` reach an unauthenticated caller unscrubbed on both servers, in
both versions (the scrub of Enrollment covers decode errors and the size limit only); they name no code path of ours.

**TL review of VEZHA-192** (merged with the tip 8ec741de: VEZHA-77, 168, 142, 94, 183).

* *Merge.* One textual conflict, this file (both sides kept); `main.rs`, `fake_agent.rs` and `grpc_ingress_tests.rs`
  merged without conflict and keep both intents (the 183 readiness proof of `start_on_free_port` relies on tonic
  binding the address before it first polls the stop future: still so in 0.14.9, `serve_with_shutdown` binds, then
  `serve_internal` polls the signal). `Cargo.lock` did not change on the tip, so it is the QA's lock as it was; the
  package diff against the tip is the tonic / prost family and the packages named in "Cargo.lock" above, nothing
  else (`h2` and `tonic-prost` appear only as new entries of the `vezha-backend` dependency list; `hyper`, `h2`, `tower`
  0.5 and `axum` 0.8 keep their versions). `policy_refresh_tests`
  (VEZHA-183) and the VEZHA-94 / 142 tests compile against tonic 0.14 unchanged.
* *Production behaviour.* The production diff is the manifests, the two `build.rs`, one type name in the Enrollment
  scrub layer (`BoxBody` -> `Body`) and the `mod` lines. Read against the sources of tonic 0.12.3 and 0.14.9: the
  server defaults that matter are the same (`tcp_nodelay` on, `accept_http1` off, keep-alive timeout 20 s, no
  concurrency limit, no timeout, no compression feature, decode limit 4 MiB / encode unlimited unless set, and both
  are set here); the status texts tonic itself produces are the same set (new in 0.14: `client cancelled`, a client
  text); the log events of the server path are the same (trace and debug only). One behaviour DOES change and is
  pinned now: on the stop signal tonic 0.14 drops the listen socket at once and drains the open connections; 0.12 kept
  the port bound until the drain was over (a new client completed the TCP handshake and then waited). Open calls
  finish in both. `grpc_wire_probe_tests::a_stopped_server_closes_its_listener_at_once_and_lets_the_open_call_finish`
  (plain tier) holds the 0.14 behaviour; planted: the Enrollment server given a signal that never fires fails it
  ("still accepts new connections"). An agent that loses its stream reconnects either way (the agent's
  `reconnect_loop`; the refusal case itself was not exercised with a real agent); a rolling restart now sees a refusal
  instead of a hang. VEZHA-192 FIX (flake): the test used to send the stop signal right after `send_request`, which
  only queues the HEADERS; under load the server answered with a GOAWAY below the id of the call, refused it, and the
  later `send_data` failed with `InactiveStreamId` (14 of 30 runs on a 4-CPU cpuset, 9 of 30 with six CPU burners
  added). The test now sends two PINGs (the second after the first answer) before the signal: the server reads the
  frames of a connection in order, so the second answer proves it has seen the call. After the change: 0 failures in
  60 runs under the same load; the planted never-stopping Enrollment server still fails it.
* *Unscrubbed tonic texts (QA's note), decision: not scrubbed here.* The texts are constants of the library
  (`Content is compressed with <encoding> which isn't supported` echoes the caller's own header value back to the
  caller; the others hold no value at all), name no message type, field, size or code path of ours, and are the
  same in 0.12; what VEZHA-176 scrubbed was the text that DID describe the build (the decoder's message and field
  names, the size limit). A generic scrub ("replace every status whose text does not start with `[0x`") would change
  the answer a deployed agent gets on the wire, in a dependency bump, with no owner decision behind it, and `Timeout
  expired` / `Missing request message.` would then be hidden from an operator debugging a client. Owner note: if
  the policy is "an unauthenticated caller reads no tonic text at all", it is one more branch in
  `scrub_decode_status` plus a wrapper of the ingress service (the same `ScrubDecodeStatus`, made generic over the
  service), tested by the probe table of the QA.
* *Deployed agents.* `agent/Cargo.lock` is on tonic 0.14.9 / prost 0.14.6 / h2 0.4.20 (since VEZHA-52 phase 2,
  commit e94457e3, 2026-11-18); agents built before that are on tonic 0.11 / 0.12 and prost 0.12 / 0.13. Judgement:
  the agent side of the new backend is the same code as the agent side of the OLD backend's peer for every agent
  built from now on (both ends on 0.14), and the fixtures recorded on 0.12 / 0.13 prove the bytes for the older
  agents; the one wire difference the raw probe found (no `content-length: 0` on a Trailers-Only error, `content-type`
  on the `Timeout expired` answer) is not something a gRPC client reads. The earlier real-binary run of
  VEZHA-52 phase 2 (an agent on 0.14 and one on 0.11, each enrolled and streamed against a 0.14 backend) is the only
  evidence with real agent binaries and was made on the candidate branch, not on this tree: NOT repeated here.
* *Build and delivery.* The two `build.rs` set `PROTOC` from `protoc-bin-vendored` (unchanged), so the backend needs
  no system `protoc`: `Dockerfile.production` / `Dockerfile.services` / `Dockerfile.tests` install none and need
  none; `tonic-prost-build` adds only pure-Rust build crates (`prettyplease`, `pulldown-cmark`,
  `pulldown-cmark-to-cmark`, `petgraph` 0.8). The CI jobs that install `protoc` (`ci.yml`, `release.yml`) are the
  agent's. One stale line: `Dockerfile.production` says "build.rs invokes tonic_build" (it is `tonic_prost_build`
  now); a comment, left for the owner (root Dockerfiles are not edited here). `ci/README.md` "Held-back dependency
  update: backend tonic 0.12 / prost 0.13" describes the old state (owner, `ci/` is not edited here).
* *Clippy policy.* tonic 0.14 boxes `Status` (8 bytes, `struct Status(Box<StatusInner>)`), so
  `large-error-threshold = 177` in `clippy.toml` and its canary no longer have a `Status` to tolerate; the value is kept
  (the agent's is the same) and the comment of `clippy.toml` now says so. Owner decision (already named in `ci/README.md`):
  go back to the default 128 and drop both canaries, or keep 177.
* *Audit delta* (`cargo audit` 0.23.0, the advisory database of the day, both lockfiles scanned, tip 8ec741de and this
  tree): both show exactly RUSTSEC-2026-0592 `url` 2.5.8 and nothing else (no yanked crate, no other warning). New:
  none; removed: none. `scripts/ci/audit-gate.sh backend` fails against the baseline 0 on that one entry, on the tip as
  well. `ci/baselines` untouched.
* *Corrected here:* the removed `matchit` was 0.7.3 (the dev text said 0.7.1); the line is fixed above and QA's
  correction sentence is gone.
* *Results on the merged tree* (Docker `vezha165-live:1`, rust 1.100.0, pg.lite `max_connections=100`):
  plain tier `cargo test --workspace --locked` 1415 passed, 0 failed (floor 1288), plus the new test of this review
  (1416); the WHOLE DB tier `cargo test -p vezha-backend --locked -- --ignored --test-threads 8` 1098 passed, 0
  failed, 0 ignored (floor 977; 725 s); snapshot directory and `route_inventory.snap` byte-identical to the tree
  (no snapshot re-recorded, among them `grpc/handshake_first_message_matrix`); swagger 100751 bytes, sha256
  77007a05...b383, unchanged; fmt clean; clippy gate 154 in 24 groups (bound 155 / 24), nothing new.
* *Planted mutations on a copy* (all caught, each restored): the ingress connection window 8 MiB -> 4 MiB
  (`the_servers_announce_the_http2_settings_the_agent_was_built_against`); the Enrollment decode scrub never matching
  (`enrollment_reads_unknown_fields_and_scrubs_every_kind_of_unreadable_request` and
  `hello_refusal_tests::an_unreadable_enrolment_request_gets_one_fixed_text_and_nothing_of_the_decoder`); the Enrollment
  decode limit 1 MiB -> 4 MiB (`message_limits_tests::the_limits_are_the_documented_values`; a pin of the constant, the
  behaviour tests of the limit are in the DB tier, which was not run against this plant); one flipped hex digit in
  `server_welcome_full.frame.hex` (`the_encoded_frames_are_the_recorded_bytes`); the Enrollment server never stopping
  (the new stop test).

### A stuck agent, a replaced stream and the drop guard of the stream task (VEZHA-200)

What the ticket asked for, and where it stood on the tip when it was done (VEZHA-175, VEZHA-160 and
VEZHA-249 had landed first):

- **Part 1, a replaced stream writes telemetry and publishes: already closed by VEZHA-175**, nothing
  was added to the code. `run_agent_loop` and `handle_agent_message` carry the stream's generation;
  `AgentHub::store_telemetry` takes the `connections` READ lock, checks the generation, and writes
  under `latest_telemetry` (the lock order) in one hold, and returns whether it stored; the Redis `SET`
  and the NATS publish happen only when it did. The VEZHA-160 ingest gate (a paused, ignored or
  unlicensed stream neither stores nor publishes) and the VEZHA-249 generation check of the tunnel
  frames sit in front of or beside it and do not overlap. Pinned by
  `agent_hub_tests` (the store of an old generation after a newer registration: `false`, the sample
  unchanged; the race stress and the parked store of VEZHA-175) and, over real sockets with the Redis
  and NATS stubs, `grpc_ingress_tests::an_unevicted_older_stream_neither_overwrites_the_sample_nor_publishes_to_redis_or_nats`.
  Left as it is, on purpose (the ticket says best effort, no new lock): the publish happens AFTER the
  store, with no hub lock held, so a stream replaced in the instant between its own store and its own
  publish still publishes that ONE sample. It stores nothing and publishes nothing after it.
- **Part 2, a send to a stuck agent waits for ever: closed here.** Every send into an agent's
  outbound channel by a caller that is not the agent's own stream (an HTTP command and its result, a
  keystroke, a VNC event, the start of a tunnel, a collection-config push, the policy loop's push) goes
  through `AgentHub::send_bounded`: `try_send` (all a healthy agent ever costs, no timer), and when the
  channel is full a wait for ONE free slot of at most `AGENT_SEND_TIMEOUT`. A slot that frees means the
  agent is reading, so the message goes in and the stream stays; a wait that times out looks at
  `Registration::progress` (how many waiting sends got in): when another caller got in during the bound
  the agent is only slower than this caller's place in the queue and the wait starts again, and only a
  whole bound in which no send got in fails the caller with `AGENT_STUCK_ERROR` and drops THAT stream
  (`evict_stuck_stream`: the loop's token is cancelled, and the registration, sample, tunnels, command
  waiters and the refused-stream settling go by the same generation-checked removal as the stream's own
  cleanup, `end_registration`, with the node's NATS client so the `closed` of a relayed session is still
  published). Later callers then find nobody registered and fail at once.
- **Part 3, a panicking stream task leaks its registration: closed here.** The task that owns a
  stream's life makes a `StreamCleanup` guard right after `register_relaying`, before anything that can
  fail. The normal end calls `cleanup.run()`; if the task unwinds (or is dropped) the guard's `Drop`
  hands the same cleanup to a new task on the runtime. The guard owns what the end of the stream always
  did, in the same order: `deregister_relaying`, `unbind_ingest_gate`, and the stream's slot in the
  ingress guard (`StreamPermit`) goes back last. The policy loop's token is a `drop_guard` of the task,
  so the loop ends with it. Without a runtime (shutdown) the guard does nothing.

Decisions to record (all are working policy of this ticket, the owner may change them):

- `AGENT_SEND_TIMEOUT` is **30 s**. The wait is for one free slot, not for the backlog (the channel
  holds 2048 messages), so a healthy agent never comes near it. It is three times the agent's own h2
  keep-alive timeout, the same as the wait for a command's result, and six times a tunnel consumer's
  bound (`TUNNEL_SEND_TIMEOUT`: that one waits on a browser, this one on the agent itself, and a
  wrongly evicted agent costs its sessions and a reconnect). A slow agent that is READING is never
  dropped however long a flood lasts.
- The failure reuses the existing answers: the error text is `AGENT_STUCK_ERROR` ("Agent not
  connected: ..."), which `execute_agent_command_local` maps to the existing 502 `0x000D0012`; the other
  callers answer 502 with the message as they do for "not connected". The route inventory and the
  swagger document are unchanged (100751 bytes, sha256 `77007a05...ccd8383`).
- Lock order is unchanged: `connections` (read, released; the NATS client of the
  stream's own task is cloned out of the registration there, QA), then `end_registration` takes `connections` write -> `latest_telemetry` -> (released)
  `command_waiters` -> `tunnel_senders` -> `nats_sessions`, exactly as `deregister_relaying` does. No
  send waits while a hub lock is held.
- Double cleanup is idempotent by generation: the dropped stream's own cleanup runs after the drop and
  finds another generation or nothing (`stream_cleanups` counts the stream tasks' cleanups only, once
  each, `end_registration` does not count). The in-flight command waiters of the dropped stream are
  failed at once by the existing `fail_command_waiters` sweep of that removal (VEZHA-248 is separate and
  was not widened).
- What the agent does next is its own: the real agent notices when its h2 stream ends or when it reads
  again, and registers again after its fixed 5 s as a first registration.
- Unbounded sends left on purpose: the welcome of a fresh channel (`send_welcome`), and
  `notify_replaced_stream` (already bounded by `EVICTION_SEND_TIMEOUT`). A source pin
  (`agent_send_tests::no_caller_waits_unbounded_for_room_in_an_agents_channel`) fails on a new
  unbounded `.send(Ok(` or `tx.send(message)`; since the TL review a second pin lists every sending line (below).

Tests (the old session's work, merged onto the tip and corrected; see the commit message):

- `agent_send_tests.rs` (plain tier, no database, paused clock, TESTING rules of VEZHA-228): 27 tests (26 before the TL review; the text said 27, a miscount).
  Each of the seven kinds of send fails at the bound and drops its stream (the registration, sample,
  tunnel and the cancelled loop), later calls fail at once, many callers fail together at one bound, a
  slow agent that keeps reading is never dropped however many callers queue, a reader that frees a slot
  just inside the bound keeps its stream, the drop of a stuck stream leaves the stream that replaced
  it alone, its own cleanup afterwards changes nothing and the agent registers again, a caller dropped
  while it waits sends and drops nothing, a stuck agent does not stall other servers; the drop guard:
  a panic still deregisters (registration, sample, tunnels), an old stream's panic leaves the newer
  registration, the normal end runs the cleanup once, a guard dropped early runs it exactly once, no
  runtime does nothing, the slot of the stream goes back last on the normal end and on a panic
  (`the_slot_of_the_stream_goes_back_last_on_the_normal_end_and_on_a_panic`, new in this merge); four
  source pins.
- `grpc_ingress_tests.rs` (database tier, real h2 stream, `FakeAgent::stop_reading`): an agent that
  stops reading fails its caller at the bound and loses its stream and registers again; a slow agent
  that reads again inside the bound keeps its stream; a panic in the stream task still deregisters.
- `http_characterization_streaming_tests.rs` (database tier): the service-restart route answers the
  existing 502 `0x000D0012` at the bound for a stuck agent, then `0x000D0011` for the next call.
- Existing tests that follow the code: `tunnel_closed_tests` and `owner_gate_tests` source pins now name
  the guard and `send_policy_update`; `command_waiter_tests` builds a `Registration` with `progress`;
  `policy_loop_bound_tests` passes a generation to `run_policy_loop`.

Planted failures (each in a copy, none committed): the eviction call of `send_bounded` removed (9 of the
`agent_send_tests` fail: the stream is not dropped; in the database tier
`an_agent_that_stops_reading_fails_its_caller_at_the_bound_and_loses_its_stream` fails); the drop guard's
`Drop` that does not run the cleanup (4 plain tests fail, and
`grpc_ingress_tests::a_panic_in_the_stream_task_still_deregisters_the_agent` times out); the `progress` check
ignored so that a slow reading agent is evicted
(`a_slow_agent_that_keeps_reading_is_never_dropped_however_many_callers_queue`); the eviction not
generation-checked (`the_drop_of_a_stuck_stream_leaves_the_stream_that_replaced_it_alone`); part 1, the
generation check of `store_telemetry` removed (4 `agent_hub_tests` fail: the replaced stream's store is
reported stored and overwrites the newer sample). A planted copy is re-synced with `touch` on the file, or
cargo keeps the planted build (the restored file is older than the build).

Environment note: `grpc_wire_probe_tests::a_stopped_server_closes_its_listener_at_once_and_lets_the_open_call_finish`
(VEZHA-192) failed with `InactiveStreamId` in three runs in the Docker image, also on the untouched tip 8bb82bd7, and
passed in the last full runs: a load-dependent flake, not of this ticket. Not verified here: a real agent binary against
the 30 s bound.

QA of VEZHA-200 (two defects fixed, five cases added):

- **The drop of a stuck stream published its `closed` messages with the hub's `nats_for_config`**, which only
  `run_business_api` sets: the INGRESS node (`run_ingress_mode`), the one that holds the agents' streams, never
  does, so there the swept NATS sessions of a dropped stuck stream were forgotten without a `closed` message and
  the stream's own cleanup (which runs after, with the real client) found nothing left to tell: the browser
  node waited for its silence watchdog (about 209 s). `Registration` now keeps the NATS client the stream's task
  registered with (`register_relaying`) and `evict_stuck_stream` uses that one. Pinned by
  `tunnel_closed_tests::stuck_eviction` (both wirings: the ingress hub with no config client, and the
  business-api hub with one; `closed` exactly once after the drop AND the stream's own cleanup, twice).
- **`push_collection_config` held the `cluster_collectors` READ guard across its send.** With the bound that
  is up to 30 s (before it, for ever) in which `set_cluster_collectors` (written by EVERY server's policy loop)
  waited, and every later reader (every other server's config push) waited behind that writer. The map is read
  into a clone now. Pinned by `agent_send_qa_tests::a_config_push_to_a_stuck_agent_does_not_hold_the_cluster_collectors_lock`.
- `agent_send_qa_tests` (plain tier): that test; the ingress slot count over 120 mixed cycles (a stuck stream
  dropped by its caller, a stuck stream ended first, replaced, guard dropped, panicked) returns to its baseline
  with no peer entry left; the drop of a stuck stream racing its own cleanup and the agent's next registration
  (multi-thread, 150 rounds, 3 callers each) never takes the newer registration down and nothing hangs.
- Known and left (recorded, not changed): a caller that took the sender just before the drop still waits its
  own bound (at most twice `AGENT_SEND_TIMEOUT` in all, because the stream's channel stays full while the h2
  stream is held open by the stuck agent); a command relayed over NATS (`execute_command_via_nats` waits 30 s for
  the reply) times out at the same instant the ingress node's send bound fires, so the browser node's caller sees
  the 504 `0x000D0015` and not the 502; the drop is only reached after the 2048-message channel is full (an idle
  stuck agent is found by its next flood, not by the clock); the h2 stream of a dropped stuck agent stays open on
  the server until the agent reads or its connection dies (the DB test shows it ends on `start_reading`), while its
  ingress slot is already back.

TL review of VEZHA-200 (release owner; the code was read against the agent's own read loop, `agent/src/grpc/stream.rs`,
and the tonic 0.14.9 / hyper 1.12.0 / h2 0.4.20 sources of the lockfile). No defect in the change itself; one pin
widened. Decisions and owner notes:

- **The 30 s threshold is safe for a healthy, busy agent, and the evidence is stronger than the comment says.** The
  channel is not the first buffer: the server's h2 send window to an agent is the agent's `initial_stream_window_size`
  (4 MiB per stream, 8 MiB per connection, `build_channel`), and the agent returns window as its read loop polls the
  stream. An agent that stops reading therefore first absorbs about 4 MiB of messages in h2 (some tens of thousands of
  keystroke- or mouse-sized messages) before hyper stops polling the response body and the 2048-slot channel starts to
  fill; only then does the 30 s clock of `send_bounded` start, and it restarts for as long as any send gets in. A
  healthy agent is also not slow to read: the command arms of `serve_messages` that do real work (docker actions, the
  integrity scans) run in `tokio::spawn` / `spawn_blocking`, so a long-running command does not stop the loop. What
  CAN stop it is a synchronous PTY write (`PtySession::write`, `write_all` on the master: a paste into a program that
  does not read its stdin fills the tty buffer and blocks) or an `.await` on the agent's own 2048-slot outbound queue
  (`VncManager::start_session` sends its `Started` notice inline); an agent
  in either state for 30 s AFTER 4 MiB and 2048 messages have piled up is wedged, not busy, and dropping its
  registration (it shows offline, callers fail at once) is the truthful answer. At 60 mouse events of 60 bytes per
  second that is about 20 minutes of wedge before the clock starts. Kept at 30 s.
- **The h2 stream of a dropped stuck agent (owner note, no code change).** It cannot be reset from the service in
  tonic 0.14: a handler gets no handle to the h2 stream (the server builder has connection-level options only,
  `max_connection_age` among them, which would cut healthy agents too), and hyper 1.12 does not poll the response body
  while a chunk waits for send capacity (`PipeToSendStream`), so ending or failing the body stream is not seen until
  the agent reads. Draining the channel on the drop is not possible from outside either (the receiver is owned by the
  body). What is left behind until the agent reads or its connection dies: up to 4 MiB in h2 and the 2048 queued
  messages (a tunnel frame may be up to `TUNNEL_FRAME_MAX_BYTES`, so the worst case is large; as before this ticket),
  and, when the agent reads again, those queued messages are delivered, stale keystrokes and VNC events of sessions the
  hub has already closed among them, before the end of the stream (no stop was queued for it, its channel is full) and
  the agent's `stop_all` on the end. Proposal for the owner (a ticket of its own): hand the response body a small
  struct that owns the ingress slot and an "abandoned" token, so the per-peer limit counts the leftover until hyper
  drops the body, and the body, when polled, drops what is queued instead of delivering it; this changes the slot
  accounting that `ingress_guard.rs` and the VEZHA-153 tests pin, which is why it is not done here.
- **Policy loop (owner note, minor).** `push_collection_config` in `run_policy_loop` is awaited without a select on
  the loop's cancel, so a loop that is already inside a bounded send to a stuck channel ends up to one bound (30 s)
  after the stream's end was decided, and the stream task (which awaits the loop before it returns the ingress slot)
  is held up by the same time. The registration is gone at once (the eviction removes it itself); only the slot
  comes back later. Not changed.
- **504 over NATS is accepted.** The browser node's caller times out at 30 s (`0x000D0015`) at the same moment as the
  ingress node's bound, and the drop happens all the same, so the next call gets 502 (`0x000D0014`); the 504 is the
  honest answer for a call whose outcome on the host is unknown (`characterization.rs`), and a 502 would need the
  bounds to differ, which gains nothing.
- **Callers of `increment_viewers` and of the NATS config relay** wait up to the bound in `push_collection_config` for
  a stuck agent (before: for ever), once; the relay loop of that server is delayed by the same time. Accepted.
- **Pin widened (the only code change of this review).** `no_caller_waits_unbounded_for_room_in_an_agents_channel`
  counted `.send(Ok(` and `tx.send(message)`, so a new `.send(Err(..))`, a send under another variable name, a
  `reserve()` or a `blocking_send` passed it. `every_send_that_can_wait_in_the_hub_is_on_the_known_list` lists every
  production line of `grpc_modes.rs` that sends, waits for room or reserves, and fails on any line not on its list of
  six (two oneshots, the welcome, `notify_replaced_stream`'s task, `send_bounded`, the tunnel delivery). Note that
  `production_source()` of `agent_send_tests.rs` cuts at `mod tests`, which `grpc_modes.rs` does not have, so it reads the
  whole file (the inline test modules too): stricter than its comment says, never weaker.
- **Two gaps in the dev/QA tests, found by planting and closed** (`grpc_modes/stream_cleanup_order_tests.rs`, plain
  tier, three tests): a copy in which `CleanupParts::run` gave the ingress slot back BEFORE the registration was removed
  passed every `agent_send` test (`the_slot_of_the_stream_goes_back_last_...` only reads the end state), and a copy in
  which the guard no longer called `unbind_ingest_gate` passed them too (a leak of one `ingest_gates` entry per stream
  end; the VEZHA-160 tests unbind by hand). Now: the normal end and the drop guard of a panicked task each leave
  `ingest_gates` empty, and the slot is still counted while the registration's removal is held up behind a parked
  `store_telemetry` (the `connections` read lock), and gone after.
- Planted by the TL review (copy, none kept): a timed-out waiter that ignores the progress counter (1 test fails), the
  drop guard that does not run the cleanup (4), the eviction that does not cancel the loop (the stuck-send tests), the
  default bound of 300 s (1), a full channel answered with `Ok` (the stuck-send tests and the QA lock test), the slot
  first (the new test), the gate not unbound (2 new tests), an unbounded `tx.send(Err(..))` added (only the new pin
  fails; the old one passes).

### Authentication before extractor errors (VEZHA-94)

Before: every authenticated handler authenticates INSIDE its body (`require_user` / `require_admin` /
`require_prometheus_auth` / the token read of the four streaming routes) and takes its `Json`, `Query`,
`Path` and `WebSocketUpgrade` extractors as arguments. axum runs extractors before the body, so an
anonymous request with a body or query that does not fit got the extractor's text/plain 400 / 422
(`missing field `clusterId``, `page: invalid digit`, `Invalid URL`...) instead of the 401 of a
well-formed anonymous request: the shape of the admin and cluster APIs was readable without a credential.

**The choice: one layer, `src/auth_first.rs`** (`authenticate_before_extractor_errors`, the innermost
`.layer` of `build_router`, one line in `route_inventory.snap`). The alternatives were (a) reorder
arguments or wrap every extractor in a `Result` and map after `require_*` in ~110 handlers (invasive, and
nothing app-wide stops the next handler from doing it the old way), and (b) a layer that authenticates
EVERY request before the handler (a second OIDC userinfo call on every good request; the credential
check is not a header read, it asks the identity provider and the database). The layer instead lets the
request run and acts ONLY on an answer that is an extractor refusal (status 400 / 413 / 415 / 422 / 426
with a `text/plain` body; every `ApiError` is JSON) on a route that needs a credential:

- no valid credential: the answer becomes the one the route's own handler gives a well-formed
  anonymous request, byte for byte, by calling the SAME functions (`require_user`,
  `require_prometheus_auth`, `require_user_from_token`, `require_allowed_ws_origin`): 401 `0x00010023`
  `missing bearer token` (every `require_user` / `require_admin` route), `0x000A0001` (Prometheus),
  `0x0008000A` (admin dashboard), `0x000E0001` (historical stream), `0x000E0004` (live telemetry),
  `0x000B0001` / `0x000B0002` / `0x000B0003` (terminal / VNC / exec: `missing token`), the 401 of an
  invalid token as the credential check words it, and on the four upgrade routes the 403 `0x000B0004`
  of a foreign `Origin` first (VEZHA-144);
- a valid credential: the extractor's own answer stays, unchanged (the authentication ran a second time,
  only for a request an extractor refused, never for a good one). A credential that is refused for another
  reason than being no credential (a blocked or deleted account 403, a database that cannot answer 503)
  also keeps the extractor's answer: only a 401 replaces it.

Not touched: public routes (`/healthz`, `/api/health`, `/api/downloads/*`, `/api/auth/*`
except `/api/auth/me`, Swagger, the SPA): their extractor refusals are their own gate and stay (login
`{}` is still a text/plain 422). `/metrics` is NOT public (its handler asks for the Prometheus credential,
`require_prometheus_auth`) but is not gated by the layer either: it is outside `/api` and takes no extractor
(`State` and `HeaderMap` only), so there is no extractor refusal to answer; the test files list it with the
public routes only because of that. A `Query` or `Json` added to `serve_metrics` must add a `Gate::Prometheus`
arm for `/metrics` in `Gate::of` and take it out of the test lists. The refusals of the WebSocket upgrade extractor itself (`Connection
header did not include 'upgrade'`, 426 ...) stay on the four upgrade routes: they are the protocol's
answer, name nothing of the API, and `ws_origin_tests` / `http_characterization_admin_tests` pin that a
request that is no handshake is answered by the upgrade extractor before the Origin and the token (the
`Origin` is no oracle). A bad PATH id on those routes is refused by the `Path` extractor before the upgrade
one and does become the 401 (or the Origin 403).

**Tests** (`src/auth_first_tests.rs`, plain tier, in-memory app + OIDC stub, 9 tests; DB tier: one
assertion changed): the list of routes comes from the router inventory (`characterization::inventory_routes`)
minus a public list written in the test, so a NEW route is tested as an authenticated one until someone
lists it as public. For each of the 115 authenticated routes, with a valid and with a non-UUID id in every
path parameter, it sends 6 (GET) or 12 (other methods) inputs (as is, five bad queries, and for non-GET six bodies: truncated
JSON, `{}`, `[]`, wrong types, `text/plain`, no content type): 2148 requests anonymous (all must be the
route's 401, the exact `{code, error}` JSON per family, written out in the test and cross-checked with the
well-formed anonymous rows the streaming and `matrix_memory_anonymous_*` snapshots already pin), the same
with two invalid tokens (the 401 of `GET /api/auth/me` with the same token), an expired token, the foreign
Origin on the upgrade routes, and for two valid tokens (user, admin) never a 401 and at least 300
extractor refusals still visible, plus three exact texts (`POST /api/clusters` missing `name`, admin
`GET /api/platform-admin/customers?page=-1`, a plain user's `POST /api/platform-admin/licenses {}`), plus
the public routes (login / register / refresh / oidc-exchange `{}` still a 422 text/plain). Unit tests pin
the gate table and the refusal shape. The well-formed anonymous baseline cannot be taken from the router
in-process for the same request (the layer is on every request, and the upgrade routes cannot upgrade
without a socket), so it is the written table; the well-formed 401s over a real socket are the DB-tier
`*_anonymous` streaming snapshots and `ws_origin_tests`.

**Planted failures** (on a copy, each run of `cargo test auth_first`): the layer removed from `build_router`
(= the behaviour before this ticket: an extractor before the authentication; 4 of the 9 tests fail: the
anonymous matrix, the invalid-token matrix, the expired token, the foreign Origin); the Prometheus family
dropped from the gate table (4 fail: the matrices, the gate table, the inventory cross-check); 422 dropped from
the refusal statuses (4 fail: the matrices, the expired token, the refusal-shape test).

**Snapshot rows re-recorded** (only anonymous rows; every one was a text/plain 4xx naming a field, now the
401 `0x00010023` `missing bearer token`):
`alerts/create_alert_rule_bad_body_is_rejected_before_authentication` (POST alert-rules `{}`, was 422 naming
`clusterId`), `alerts/forensic_start_bad_body_is_rejected_before_authentication` (POST forensic-report
`{"days":-1}`), `alerts/list_incidents_bad_page_is_rejected_before_authentication` (`?page=abc`, was 400),
`clusters_servers/create_cluster_bad_body_is_rejected_before_authentication` (POST clusters `{}`),
`platform_admin/ip_stick_mode_bad_body_is_rejected_before_authentication` (PUT ip-stick-mode `{}`). The case
names are kept (the old name now reads as the ticket title). Also `route_inventory.snap` (one new layer line)
and the DB-tier assertion in `every_boundary_of_a_licence_duration_is_answered_and_none_panics` (the
anonymous 422 is the 401 now). The snapshots of authenticated callers (`*_rejected_by_the_extractor`,
`list_customers_invalid_page_is_rejected_by_the_extractor`, ...) are unchanged. The Swagger pin does not
change (no route and no documented answer changed: 100751 bytes, sha256 77007a05...).

**Owner notes (no change here):**
1. A signed-in user who is NOT a platform admin still reads the extractor's message on an admin route
   (`POST /api/platform-admin/licenses {}` is a 422 naming the field, not the 403 of the role gate), because
   the role is checked inside the handler, after its extractors. The ticket's scope is the anonymous caller
   (AC 2 also says an authenticated caller keeps today's 4xx); making the 422 a 403 for a non-admin would be
   a role check in the layer, which needs the path-to-role mapping the handlers own today.
2. The layer decides "extractor refusal" by shape (refusal status + `text/plain`). A new handler that
   turns a rejection into its OWN JSON error BEFORE it authenticates would not be caught by the layer; the
   inventory test, which sends malformed input to every authenticated route, is what catches it.
3. The customer list (`GET /api/platform-admin/customers`) still silently ignores an unparsable `from` /
   `to` (VEZHA-193 owns that), an unknown `sortField` / `sortOrder` (falls back to creation time /
   descending) and clamps `pageSize` (to 200) without saying so; `page=abc` / `page=-1` are the extractor's
   400. All of it is pinned by `list_customers_invalid_dates_are_ignored`,
   `list_customers_unknown_sort_field_falls_back_to_creation_time`,
   `list_customers_page_size_is_clamped_to_200` and left as it is: a 400 for each would be a visible
   contract change owned by the list's ticket, not by this one.

**QA of VEZHA-94 (`src/auth_first_qa_tests.rs`, 10 plain tests + 2 `db_*`).** One defect found and fixed: on the four
upgrade routes the layer read the refusal body with a 256-byte limit and, when the read failed (the `Path`
refusal repeats the offending segment, so `GET .../servers/<300 characters>/terminal` is longer), put an EMPTY
body back; a caller with a VALID token got a 400 with no text. The body is now read whole and put back
(`to_bytes(body, usize::MAX)`; it is the in-memory text of a rejection). The developer's matrix skipped the
upgrade routes for valid tokens, so it did not see it; `a_long_extractor_text_on_an_upgrade_route_is_not_cut_for_a_valid_token`
fails on the old code. Also driven, all green, none found a bypass: sixteen presentations of the credential
(`Bearer` with nothing, `Bearer ` with an empty token, lower-case `bearer`, `Basic`, two `Authorization` headers
in both orders, the `auth_token` cookie valid / garbage / empty, a token only in the query or in another header)
against the answer of the SAME request with a well-formed body (the layer must say what the handler says);
`?token=a&token=b`, which is the only way to make the QUERY extractor of the four streaming routes refuse (the
matrix's bad queries carry no `token` key and unknown keys are ignored); 8 methods (HEAD, OPTIONS, TRACE, PATCH ...)
x 2 ids x 8 inputs on every authenticated path (no anonymous plain-text refusal except the fixed upgrade ones);
odd paths (trailing and double slash, upper case, percent-encoding, dot segments); a 3 MiB body with four content
types, sized and chunked (413 with a valid token, 401 anonymous); the identity provider failing (userinfo 500 / 502 /
503: the same 401 as the handler gives a good request; an unusable key set: the extractor's text stays); the
foreign / `null` / repeated Origin; and the count of questions to the identity provider (below).
DB tier: a blocked or deleted account keeps the extractor's text (and its own 403 for a good request), and a
refused token provisions nobody.
Planted failures of QA, each caught: wrong code in the Terminal gate (the anonymous matrix), 422 dropped from the
statuses (5 tests), an always-replacing layer (the authenticated matrix), "any refusal status replaces" instead of
"only a 401" (the DB test of a blocked account), the old 256-byte read (the long-text test).

**QA owner notes (VEZHA-94):**
1. Cost. The credential check is a call to the identity provider's userinfo endpoint (plus our database), not a
   header read. A request with no credential at all never reaches it (0 calls; pinned). A request with ANY bearer
   token or `auth_token` cookie that also fits no extractor now makes exactly ONE call, as a well-formed one always
   did; before VEZHA-94 a malformed request with a garbage token made none. So an anonymous flood of malformed
   requests with a random token costs the same as one of well-formed requests (nothing new is reachable), but the
   cheap class is gone. A per-client limit on failed credentials would be a separate ticket (the login routes have
   one, the authenticated routes none). A request an extractor does not refuse makes ONE call, not two (pinned).
2. Side effect. Authenticating a valid token of a user the store has not seen creates its `app_users` row, so a
   first request that is malformed now provisions the user (before: nothing). Same as a well-formed first request;
   pinned by `db_a_valid_token_of_a_new_user_is_provisioned_by_a_malformed_request_too`.
3. During an identity-provider outage a caller with a good token and a malformed body gets the 401 of the userinfo
   family (`0x0001001D` / `0x0001001F`), not its 4xx; that is what its well-formed request gets, so it is consistent,
   but it is a change for that caller. A database outage keeps the extractor's text (the layer only answers a 401).
4. The five re-recorded snapshot cases and several tests keep the name `..._is_rejected_before_authentication`, which
   is now the opposite of what they pin. Renaming changes the snapshot file names; left to the owner.
5. `Request method must be `GET`` (405, `MethodNotGet`) is in the layer's list of upgrade texts but 405 is not in its
   status list, so that entry is never consulted; harmless (a 405 is left alone either way).
6. An anonymous caller can still make the server buffer up to 2 MiB of a well-formed JSON body before the 401 (the
   `Json` extractor runs first); not part of this ticket.

**TL review of VEZHA-94 (security lead).** The layer calls the SAME functions as the handlers (`require_user`,
`require_prometheus_auth`, `extract_bearer_token` + `require_user_from_token` for the four stream routes, whose
`extract_streaming_token` ignores the query token, and `require_allowed_ws_origin`), only a 401 replaces an
answer, and the layer sits innermost: the CSRF guard and the client-address layer (the only other layers; the
router has no CORS, body-limit, tracing, request-id or rate-limit layer, the limits are in the handlers and the 2 MiB
body limit is the extractors') run outside it, so a cookie caller with no CSRF token gets the CSRF 403 before any
extractor, as before. One defect found and fixed:

- **The layer did not give the origin check the `Host`.** It copied three headers (`Authorization`, `Cookie`,
  `Origin`) into the map it asks. With no `PUBLIC_BASE_URL` (the `Host` fallback of VEZHA-144) `ws_origin_allowed`
  compares the `Origin` with the request's `Host`, found none and refused: a malformed handshake from the
  application's OWN origin got 403 `0x000B0004` instead of the 401 of the route (anonymous) or instead of the
  extractor's text (valid token). Not a leak and not an authentication bypass (the answer was a refusal either way),
  but the layer said something the handler does not. The layer now keeps the whole header map
  (`credentials_of` is `headers.clone()`: reference-counted values, no byte copied), so what the shared functions read is,
  by construction, what the handler gives them, and a header a check starts to read later cannot be forgotten. (A
  filtered copy that added `header::HOST` failed `no_production_code_but_the_dev_flag_path_reads_a_host_from_a_request_header`,
  which counts the production reads of `Host`: the whole-map copy needs no new read.) Pinned by
  `a_same_origin_upgrade_is_not_taken_for_a_foreign_one_by_the_layer` (terminal, VNC, exec; anonymous 401, valid
  token keeps the text, foreign `Origin` still 403).

Decisions on the QA owner notes: **2 (a malformed first request provisions the user): accepted, no change.** The token
was just validated by the identity provider, the row is what the caller's very next well-formed request creates, nothing
is granted that the token does not grant, and a "validate without provisioning" path would be a second implementation of
the credential check (the layer's whole safety is that it is NOT one). **3 (identity provider down: a good token with a
malformed body gets the 401 of the userinfo family): accepted, no change.** It is what the same caller's well-formed request
gets in that outage, so the answer does not depend on the body; separating "invalid" from "could not be checked" would need a
change in `fetch_oidc_profile`, which maps a transport error to a 401 for every route (a different ticket). **1, 6**
(cost): the cost of a token is the cost of a well-formed request with it; the 2 MiB buffering is the extractor's, before the
layer. **4 (stale `..._is_rejected_before_authentication` names): left as an owner note, not renamed.** A rename is five
snapshot file renames plus the keys in the `PINNED_QUESTIONABLE` tables of three suites, in a branch that other tickets
(VEZHA-77, VEZHA-168) merge into; the cost is a misleading name, the risk is merge churn in files the other trains edit.
**5** (the dead `Request method must be GET` entry) is harmless and left. **7** stays an owner note.

The public list of the test (`is_public` in `auth_first_tests.rs` and `auth_first_qa_tests.rs`) was checked route by
route against the handlers: `/healthz`, `/api/health`, `/api/downloads/*` and the `/api/auth/*` routes except `/api/auth/me`
need no credential (`logout` and `refresh-cookie` have no body or query extractor; `login`, `register`, `refresh`,
`oidc-exchange` are credential-less by design); `/metrics` is the one entry that is wrongly called public (see "Not touched"
above: it asks for the Prometheus credential but has no extractor, so nothing is hidden today). The static
`PROMETHEUS_BEARER_TOKEN` path of the layer is the handler's own function but cannot be driven in-process (the variable is
process-global and the characterization suites require it unset), so it is not pinned by a test.

TL runs: plain tier 1382 passed (the one failure of a loaded run, `notify::tests::a_flood_behind_a_hung_relay...`,
is the known load flake), 1390 after the merge of the VEZHA-142 tip; the WHOLE database tier (`--ignored --test-threads 8`)
1088 passed, 0 failed, 1250 s; fmt clean; clippy 154 in 24 groups (baseline 171 in 26, not refreshed); the Swagger snapshot
unchanged (100751 bytes, sha256 77007a05...). Planted mutations on a copy, each caught: the layer keeps no `Host`
(`a_same_origin_upgrade_is_not_taken_for_a_foreign_one_by_the_layer`); `/api/platform-admin/customers` public for the layer
(the anonymous and invalid-token matrices, the inventory test, the credential-shapes test, the method sweep); fail-open on any
present token (the invalid-token matrix, the expired token, the three QA tests); `/api/platform-admin/users` public (only
the gate table and the inventory cross-check fail: that route has no extractor, so no matrix request can tell, which is
correct).

### Characterization runner hardening (VEZHA-78)

Test-only carry-over of the VEZHA-45 TL review (F2..F13), reconciled item by item against the tree of
`1df60c21` (the ticket is from 2026-11-16; most of the suites it plans for exist since). No production,
route, snapshot, proto or swagger change (swagger pin 100751 B, sha256 `77007a05...ccd8cb383`, unchanged);
no test renamed or removed; no floor raised (plain 1288, DB tier 977).

| Item | Status |
|------|--------|
| F2 DB tier in CI | ALREADY DONE (VEZHA-50 / VEZHA-54): `.github/workflows/ci.yml` job `test-backend` starts the disposable Postgres and runs `scripts/ci/backend-tests.sh` (plain tier `cargo test --workspace`, then `cargo test -p vezha-backend -- --ignored --test-threads 8` with `VEZHA_TEST_DATABASE_URL`, a floor per tier, the snapshot drift check); `ci/README.md` documents it. |
| F3 split `characterization.rs` into a directory | DEFERRED, see below. |
| F4 a write never shares a database | DONE: `run_suite` enforces it for every suite. |
| F5 success + denial guard | DONE: needs a 403/404 from a signed-in caller in good standing. |
| F6 unit tests of the runner, `PINNED_QUESTIONABLE` guard | DONE (two stale pinned names found and fixed in suite 4). |
| F8 rank-versus-target matrix | DONE in part, part ALREADY DONE (see below). |
| F9 probe SQL catalogue, stand-in DDL drift test | drift test DONE; the catalogue DEFERRED. |
| F10 concurrent Own-database cells | MEASURED only (numbers below); nothing changed, as the ticket says. |
| F13 explicit imports instead of `use super::*` | DONE for the five files (the two `mod tests` globs and one `oidc_stub::*` glob kept, see below). |

**F4.** The rule was suite 3's alone (the platform-admin suite; the ticket text says suite 2) (`database_cases()` flipped every non-GET `Db::Shared` case to `Db::Own`).
Now `characterization::promote_writes_to_own_databases` does it for every suite inside `run_suite`: 51 cases
(plus the 23 audit-writing GET cases found by QA, see the QA notes below) of suites 1, 4 and 5 (`db_login_*`, `db_refresh_*`, `db_oidc_exchange_*`, the integrity / forensic cases of
suite 4 and the service, container and image-prune control cases of suite 5) were non-GET cases on the shared
database; they now get their own. A case snapshot does not name its database, so nothing was re-recorded, and
the DB tier of all five suites passes. A MATRIX is different: its snapshot header says `every cell reads one
shared fixture database; the routes do not change it`, so moving a write matrix to `Db::Own` re-records the
file, which this ticket does not do. Fourteen matrices (twelve found by the dev, plus the two container-log matrices of
suite 5 found by QA) still have a write route on the shared database
(suite 4: `post_forensic_report`, `delete_forensic_report`, `post_integrity_watch`, `put_integrity_watch`,
`delete_integrity_watch`, `post_integrity_reset_baseline`, `post_integrity_run_now`, `post_integrity_diff`,
`delete_integrity_diff`; suite 5: `post_control_service`, `post_control_container`, `post_prune_images`, `get_container_logs`, `get_container_logs_without_an_agent`). They
are listed in `SHARED_WRITE_MATRICES` with the reason; `run_suite` refuses a write matrix that is not on the
list, and the plain test `every_shared_write_matrix_is_listed_and_every_listed_one_is_real` fails for an entry
that is stale, so the list can only shrink. **Owner note:** an allowed call of those matrices (the owner's cell)
writes an audit row into the database the other cells share; the answers recorded today do not depend on it,
but a regression that let a denied cell through would leak into the cells after it. The follow-up is
`write_matrix` + a re-recorded header for each of the fourteen.

**F5.** Before, any 401 or 403 satisfied the denial half of `assert_every_route_has_a_success_and_a_denial`, so
the 401 of the anonymous sweep or the 403 of a blocked account was enough for a route whose ROLE check was never
recorded. Now the denial must be a 403 or 404 recorded for a signed-in caller in good standing (a case with a
valid token whose actor is not `Blocked` / `Deleted`, or a matrix row of an actor other than `anonymous`,
`blocked`, `deleted`; a bad, expired, wrong-scheme or CSRF-mismatched credential is not a signed-in caller).
Six routes fail the new rule because they have no role to deny: any signed-in user may call them (`GET` and
`POST /api/clusters` in suite 2; `GET /api/alert-rules`, `GET` and `POST /api/notifications/channels` and
`POST /api/notifications/telegram/link` in suite 4). They are listed in `SIGNED_IN_USER_ROUTES` with a reason;
they still need their success, and an entry goes stale (and fails the guard) when one of them gains a recorded
role denial, so the list can only shrink. The database-tier guard
(`assert_every_route_has_a_database_tier_denial`) is unchanged: it still accepts a 401 / 403 of any signed-in
token, a blocked or deleted account included. **Owner note:** tightening it the same way is the natural next step.

**F6.** `characterization::tests` now has plain tests for the runner's own logic, none of which needs a database
or reads a snapshot: the panic path (`check` turns a panicking case into `case `x` panicked: <message>`, for a
`String`, a `&str` and a non-text payload), `collect_failures` (every lane, sorted) and `finish` (one failure with
the count and every message), `plan_lanes` (shared-database work of one environment in order on one app, the rest
alone), `case_outcomes` / `matrix_outcomes` (now `..._from_text`, so a test can feed them a snapshot), `route_header`,
the caller classes of F5 and the pure decision of the guard. `run_suite` itself only calls the extracted functions
(`plan_lanes`, `collect_failures`). New guard `assert_pinned_names_exist` (test
`every_pinned_name_of_every_suite_exists`): every name in the first element of a `PINNED_QUESTIONABLE` entry must be
a case, matrix, snapshot, test function or macro-generated test of this crate (`a / b`, `a vs b`, `*` patterns and
`module::path::name` are read; parenthesised remarks and prose are not looked up). It found two stale names, fixed
in `http_characterization_alerts_tests.rs`: `alert_eval::tests::rules_are_cached_for_thirty_seconds_for_one_cluster_at_a_time`
is now `rules_are_cached_per_cluster_and_a_write_that_was_not_announced_waits_for_the_ttl`, and
`notify::tests::one_peer_that_never_answers_stalls_every_later_notification` is now
`one_peer_that_never_answers_does_not_stall_the_notifications_behind_it`. **Owner note:** the second pinned entry
describes a problem VEZHA-134 fixed (the text now starts with FIXED, the old description is kept); the same is
probably true of other entries whose proof test was renamed with its fix and whose text nobody re-read.

**F8.** The rank checks of a member change were already covered by dedicated cases (VEZHA-45 / VEZHA-65:
`remove_member_equal_rank_is_denied`, `remove_member_the_owner_cannot_be_removed`,
`remove_member_a_viewer_cannot_leave`, `remove_member_an_admin_can_remove_itself`,
`remove_member_as_platform_admin_removes_an_admin`, `update_member_role_admin_demotes_another_admin`,
`update_member_role_of_the_owner_is_denied`) and the role gate by `matrix_put_member` / `matrix_delete_member`
(callers against ONE target, a Viewer). What was missing is the other dimension in one place; two new matrices
(`matrix_put_member_by_target_rank`, `matrix_delete_member_by_target_rank`, suite 2, database tier, an own database per cell) run
the platform admin, the owner, an Admin and a Manager against the owner, an Admin (the caller's own row), a SECOND Admin (the fixture's blocked user, a peer; target only), a Manager and a Viewer of cluster A (five targets, since QA), with
the member count (DELETE) or the Manager count (PUT) as the probe. Two new snapshot files, no existing one changed. Read the `{admin_user_id}` rows as an Admin acting on ITSELF (the self exception of `remove_cluster_member`) and the `{blocked_user_id}` rows as the peer: PUT demotes it (200, no target-rank check), DELETE refuses an Admin (403 `0x00020020`) and allows the owner and the platform admin.

**F9.** The probe SQL catalogue is DEFERRED: about 280 `probe(...)` call sites in seven files, each with its own
`{name}` placeholders, would be one very large mechanical change with no behaviour to prove it against except
the 1,100 snapshots; it is not needed by suites 4-6. The drift test is done:
`the_metrics_stand_in_tables_have_the_columns_of_the_real_schema` reads every stand-in `CREATE TABLE metric_samples` of
`alert_pipeline.rs`, `cluster_fixture.rs`, `vacuum_route_tests.rs` and `http_characterization_admin_tests.rs` (two) from the
source and compares the column definitions with `METRICS_SCHEMA_SQL`, and the 1-minute stand-in's columns with the select
list of the continuous aggregate; it fails when fewer than five raw copies and one 1-minute copy are found, so renaming the
statement cannot turn it into a no-op.

**F10 (measured, nothing changed).** The Own-database cells of the matrices are run one after the other inside a matrix
(`render_matrix`), matrices and own-database cases run `CONCURRENCY` (6) at a time. Own-database matrix cells in the
snapshots: suite 2 144, suite 3 176 (`platform_admin`), suite 4 153, suite 5 27 (500 cells; suite 1 has no
Own matrix). Measured: the recording run of the two F8 matrices (32 Own cells, `VEZHA_CASE` filter, one process, a
warm template) took 19.7 s, so one Own cell costs about 0.6 s (an app build and a database clone, the HTTP call
itself is milliseconds); the five `database_cases_match_their_snapshots` tests together, in one process, took 150 s
on this host. Running the cells of ONE matrix concurrently would therefore save at
most the sequential cell time of the longest matrix (9 to 16 cells, 5 to 10 s), not the tier: the tier is bound by the
number of matrices and cases, which `CONCURRENCY` already overlaps six at a time. No change made; a concurrent
variant would need every cell to be independent of the matrix's stub state (`configure_idp` is per app, so an Own
cell is), which holds today, and its output would have to be re-ordered by actor: worth doing only if the DB tier
becomes the bottleneck of the gate (it is about 20 min of a train gate today, bound by the biggest suites).

**F13.** `use super::*;` is gone from `oidc_stub.rs`, `pg_test_harness.rs`, `http_characterization_tests.rs`,
`auth_tests.rs` and `app_config_tests.rs`; each now names what it uses (`crate::...` for the items of `main.rs`, so the
hexagonal refactor of VEZHA-37 has an explicit list per file to repoint). Kept on purpose: the `use super::*;` of the two
`mod tests` inside `oidc_stub.rs` and `pg_test_harness.rs` (they import their own file's items, not the crate root), and
`use super::oidc_stub::*;` of `auth_tests.rs` (a glob of the stub, not of the crate root).

**F3 (DEFERRED).** `characterization.rs` is still one file (now about 4,500 lines with the new tests). Snapshot file
names come from case names (`snapshots/<suite>/<case>.snap`), not from module paths, so a split is safe for the snapshots;
what is not mechanical is the rest: the file has about ten sections that share private items (`Built`, `Stubs`, `TestDirs`,
`SharedApps`, `Work`, the renderers), every one of which would need a visibility change and an import, and the two
`characterization::the_environment_...` tests and the `characterization::tests::...` module must stay at their paths because
TESTING.md and the floors name them. That is a refactor with its own review, not the git mv + re-export the ticket allows,
and it is not needed by suites 4-6 (all of which exist). Proposal for the owner: do it in the VEZHA-37 hexagonal branch,
where the imports are rewritten anyway; the sections to cut along are `dsl` (Suite .. Matrix), `app` (TestDirs .. Built,
build_*), `exec` (render_*, deliver, Work, run_suite), `matrix`, `guards` (assert_*), `inventory`.

**Verification (branch `vezha78-dev` on the integration tip `1df60c21`).** Plain tier 1480 passed, 0 failed (1455 at the
tip: 25 new plain tests; floor 1288). Whole DB tier `--ignored --test-threads 8`: 1114 passed, 0 failed, 0 leaked
databases, 621 s (floor 977; the two F8 matrices run inside the existing `database_cases_match_their_snapshots`, so the
DB count is unchanged). `cargo fmt --check` clean; clippy gate: 154 warnings in 24 groups (budget 155 / 24, baseline
not refreshed). Planted failures, each run on a throw-away copy of the source and each failing exactly the guard
named: F5 a route with only an anonymous 401 (the `GET /api/clusters` entry of `SIGNED_IN_USER_ROUTES` removed:
`every_route_has_a_recorded_success_and_denial` of suite 2 fails; the OLD rule restored: `only_a_signed_in_caller_in_good_standing_gets_a_role_denial`
and `the_guard_wants_a_success_and_a_role_denial_per_route` fail); F4 an unlisted write matrix on the shared database (an entry of
`SHARED_WRITE_MATRICES` removed), a stale entry added, and the case promotion disabled (each fails
`every_shared_write_matrix_is_listed_and_every_listed_one_is_real` or `a_write_case_on_a_shared_database_moves_to_its_own_and_a_read_does_not`);
F6 a pinned name renamed (`every_pinned_name_of_every_suite_exists`), `collect_failures` without the sort and a lenient
`route_header` (`failures_of_every_lane_are_collected_and_sorted`, `a_route_header_is_an_upper_case_method_and_an_absolute_path`);
F9 a stand-in `metric_samples` without `labels_json` (`the_metrics_stand_in_tables_have_the_columns_of_the_real_schema`).
Not verified: the new guards were not run against a Windows host (the runs are Linux, in the pinned toolchain image).

**QA of VEZHA-78 (branch `vezha78-qa`).** Re-verified: no production, route, proto, swagger (pin unchanged) or existing
snapshot change; every changed source file is a `#[cfg(test)]` module; the test list of `1df60c21` against the branch
(`cargo test -- --list` and `--ignored --list`) differs by additions only (25 plain tests, none removed or renamed). Four
findings, fixed here:

1. **F4 looked at the method only, and four GET routes write.** A container log read writes one `ContainerLogsRead` audit
   row per allowed read (VEZHA-217) and the terminal, VNC and docker exec tunnels, opened by a GET, write open and close
   rows. `request_can_write` now judges the rule "a write never shares a database": 23 GET cases of suite 5 that sat on the
   shared database move to their own (a case snapshot does not name its database: none changed), and the matrices
   `get_container_logs` and `get_container_logs_without_an_agent`, which run on the shared database while their snapshot header
   says the routes do not change it (the three allowed cells of the first leave an audit row behind), are listed in
   `SHARED_WRITE_MATRICES` with the reason (14 entries now; moving them re-records two headers: the same follow-up).
   Test `a_get_that_audits_is_a_write_and_a_plain_get_is_not`. The other GET handlers were read: none writes (the
   forensic, integrity, services, containers, audit, stats, live-telemetry and `auth/me` GETs call no audit or insert).
2. **`finish` accepted a tier that ran no case.** With no `VEZHA_CASE` filter, `run_suite` over an empty selection was green
   and checked nothing (a table that lost its cases, a broken tier selection). `finish` now fails it (`ran no case at all`);
   a filter that selects nothing is still only a warning. The unit test `finish_fails_once_with_the_count_and_every_failure`
   pins both.
3. **The reason of `POST /api/clusters` in `SIGNED_IN_USER_ROUTES` was partly false** (it named a licence check and
   validation: the handler has neither, an empty name and a negative threshold are accepted, see the snapshots). Text
   corrected; the other five reasons were checked against their handlers (`require_user` only, no role gate).
4. **F8 matrices had no peer cell.** The Admin x Admin cell was an Admin acting on itself. The fixture's blocked user is a second
   Admin member of cluster A, so `{blocked_user_id}` is now a fifth target of both rank matrices (the two snapshots of this
   ticket re-recorded, no older snapshot touched): an Admin demoting a peer Admin by PUT is a 200 (`update_member_role`
   has no target-rank check, the pinned disagreement of suite 2) and removing one by DELETE is the 403 `0x00020020`.

Planted on a throw-away copy, each caught by exactly the named test: `collect_failures` sorted backwards
(`failures_of_every_lane_are_collected_and_sorted`), the panic path swallowing the failure
(`a_panic_inside_a_case_becomes_a_failure_naming_the_case`), `finish` never failing
(`finish_fails_once_with_the_count_and_every_failure`), `finish` accepting an empty run (the same test), an extra column in
the stand-in `metric_samples` of `alert_pipeline.rs` (`the_metrics_stand_in_tables_have_the_columns_of_the_real_schema`),
the `GET /api/clusters` entry of `SIGNED_IN_USER_ROUTES` removed (the guard of suite 2 names the route: its 401s and blocked 403s
do not count) and a stale entry for a route that has a role denial (`every_route_has_a_recorded_success_and_denial`), the
method-only F4 rule restored (`a_get_that_audits_is_a_write_and_a_plain_get_is_not`). Stale pins: an independent scan of the
112 `PINNED_QUESTIONABLE` entries (328 names, `fn` / `mod` / macro arms / snapshot names) found none beyond the two fixed by F6.

**TL of VEZHA-78 (branch `vezha78-tl`).** Re-verified on the integration tip `1df60c21`: every changed Rust hunk sits in a
`#[cfg(test)]` module (`main.rs` declares `characterization`, `oidc_stub`, `pg_test_harness`, `auth_tests`, `app_config_tests`
and the `http_characterization_*` files under `#[cfg(test)]`); the test list (`--list` and `--ignored --list`) of `1df60c21`
against the tip differs by additions only: plain 2569 -> 2595 (26 new, 0 removed or renamed; the dev count of 25 plus QA's
`a_get_that_audits_is_a_write_and_a_plain_get_is_not`), ignored 1114 -> 1114. Plain tier 1481 passed, 0 failed. Swagger pin
unchanged (100751 B, sha256 `77007a05...ccd8cb383`). Cost of the F4 rule, measured: the five `database_cases_match_their_snapshots`
tests (the only tests that run the cases and matrices) took 175 s on the `1df60c21` binary and 178 s on the tip (both run at the same time
on two disposable Postgres servers of the same host), i.e. +3 s (about 2 %) for 74 more cases with their own database; `CONCURRENCY` (6)
and the harness's capacity gate bound the databases and connections alive at once, so the `max_connections=100` budget is not
widened. The two rank matrices were read cell by cell against `update_member_role` and `remove_cluster_member` (Owner 1, Admin 2,
Manager 3, Viewer 4; platform admin and owner are rank 1): every cell follows the handlers. The empty-run guard of `finish` is skipped
whenever `VEZHA_CASE` is set (a local filtered run stays green and still prints the existing `WARNING: VEZHA_CASE matched no case`).
Corrections made by TL: the dev's F4 and F8 paragraphs above still said twelve matrices / 51 cases and an Admin x Admin cell that is
"ITSELF" only; they now say fourteen / 51 + 23 and describe the five targets.

Owner notes (TL):
1. `request_can_write` is a hand-kept list of route suffixes (`/terminal`, `/vnc`, container `/logs` and `/exec`). A new audited GET
   (a new tunnel, a new audited read) is not seen by the F4 rule until someone adds it, and it then shares a database silently.
   The natural follow-up is a test that reads the audit-writing handlers (or the audit event names) and fails when a GET route
   that writes is not recognised.
2. `matrix_put_member_by_target_rank` uses the body `{"role":"Manager"}`, so no Admin or owner cell can reach the rule `cannot assign role
   higher than own` (`0x0002002B`): it is a dead branch (`Owner` is not a valid role to grant), pinned in suite 2. The matrix is
   therefore a record that PUT has NO target-rank check (an Admin demotes a peer Admin, DELETE refuses it), not a test of the grant rule.
3. The 14 write matrices in `SHARED_WRITE_MATRICES` remain the real risk of the shared-database design: the follow-up (`write_matrix` and
   a re-recorded header each) is cheap (about 0.6 s per cell) and should be one ticket.
4. The new `source_fn_names` scan reads every `.rs` file of `src` at run time (`CARGO_MANIFEST_DIR`): it needs the source tree next
   to the test binary, as the snapshot tests already do; a test run from an installed binary without the tree would fail it.

## 3. Writing a test that needs a database

The harness is `crates/vezha-backend/src/pg_test_harness.rs` (test-only):

```rust
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn my_test() {
    let db = crate::pg_test_harness::TestDb::create().await.unwrap();
    let client = crate::connect_postgres(db.url(), "my-test").await.unwrap();
    // ... db has the full production business schema; nobody else sees it ...
} // `db` is dropped here: the database is removed (also on a panic)
```

- `TestDb::create()` - an isolated copy of the production business schema.
- `TestDb::create_empty()` - an empty database, for code that applies the schema
  itself (used by `app_state_from_explicit_config_builds_against_a_supplied_database`).
- `.url()` / `.name()` - connection URL and database name (`vezha_t_<uuid>`).

### send-otp: mail first, store after (VEZHA-103)

`POST /api/notifications/channels/{id}/send-otp` used to store the code (the `otps` row and the in-memory copy that the
2-minute resend guard reads) BEFORE it mailed it (VEZHA-47 pinned that, found with the SMTP stub in its refusing modes). A
mail the relay refused (550, 554, 535), a dropped connection, a timeout or a stored address that does not parse therefore left
a valid code nobody received, blocked the next try for two minutes (400 `0x0006000F`) and answered with the relay's own reply
text. Step 0 of the ticket re-proved it on the integration tip (VEZHA-201, 235 and 127 had not touched the order): the
dedicated test `a_refused_mail_leaves_a_stored_code_and_blocks_the_next_send_for_two_minutes` and the four refusing snapshots
passed on the tip, i.e. the defect was there.

- **Order**: `send_channel_otp` now generates the code, MAILS it, and only after the relay accepted the mail writes the row and
  the in-memory copy. Nothing is written before the mail goes out, so a failed delivery needs no rollback (the pool shares ONE
  connection and has no transactions to roll back in): no usable code, no resend guard, the user asks again at once. A code is
  valid only once stored, so a code is never valid unless the relay accepted its mail.
- **The window the other way round** (stated, not hidden): the relay accepted the mail and storing the code then fails (the
  database errors, or the client goes away and the request is dropped between the two steps). The user holds a code that is
  not stored, which verifies nothing (`verify-otp` reads the stored code only); the answer is the usual 500, the guard is not
  started and asking again mails a new code. The unsafe direction (a valid code nobody received) cannot happen.
- **A send in flight**: the stored-code guard cannot see a send that is still being mailed, so a per-channel in-flight slot
  (`OtpSendSlot`, in memory, released on every exit including a dropped request) refuses a second send for the channel meanwhile
  with the guard's own answer (400 `0x0006000F`). It is taken before the guard is read (QA: a request that had read the guard while nothing was stored and took the slot only after the send ahead of it had stored its code and given the slot back would have mailed a second code) and before the caps, so the refused request takes nothing from them. It is given back only when the function ends, after the row and the in-memory copy are written. A relay that hangs holds the channel for the 20 s dialogue bound (a retry meanwhile gets the guard's own 400).
  Like the guard it is per process: another replica does not see it (the caps are in the database and still bound it).
- **Caps (decision)**: unchanged. A send counts when it is ATTEMPTED (`reserve_email_verify_send`, the user, and the VEZHA-235
  platform limits), so a FAILED delivery is not given back: a relay that refuses or stalls must not be a free way to probe or use
  the platform's mail limits. The retry that is no longer blocked is paid for like any other attempt (three refused sends to one
  address in an hour end in the address cap's 429). Nothing was weakened.
- **The answer**: a mail failure keeps its status and code (500, `0x00FF0008..0x00FF000C`) and carries the fixed text
  `failed to send the verification email, try again later`: no SMTP reply, relay host, address or timeout figure. The reply goes
  to the server log once (`send_email_within` / `send_email_bounded`, recipient DOMAIN only, scrubbed of the address); the
  failures that happen before any network are logged by `send_verification_email`. The notification worker is unchanged (it
  calls `send_email_within` and logs the text).
- **Tests** (all in `src/http_characterization_alerts_tests.rs`, database tier; the stub's `refused_messages()` hands a test the
  message a 554 relay was offered): `a_refused_mail_leaves_no_code_and_does_not_block_the_next_send` (550, 554, 535 and a dropped
  connection: fixed answer without any relay word, no row and no memory copy, the code of the refused 554 mail verifies nothing,
  an immediate retry succeeds with the usual row shape and verifies, both attempts counted against the address),
  `a_mail_accepted_but_not_stored_leaves_a_code_that_verifies_nothing_and_no_guard`,
  `a_send_that_is_still_in_the_mail_blocks_a_second_one_and_a_dropped_one_leaves_nothing`,
  `failed_deliveries_retried_at_once_run_into_the_address_cap`, plus the VEZHA-201/235 tests that a refused mail still counts.
  QA added `qa_a_failed_mail_leaves_no_relay_text_in_the_headers_or_the_log_and_frees_the_slot` (every refusing mode and a silent relay cut at
  its dialogue bound: nothing of the relay in the body OR the headers, one log line naming the domain only, no code in it, slot free,
  retry verifies), `qa_a_failed_resend_keeps_the_earlier_code_and_a_good_one_replaces_it` (the earlier stored code and its guess count
  survive a failed resend; one row per channel, a good send replaces it; the guard after a success still blocks) and
  `qa_the_slot_is_held_until_the_code_is_stored` (slot still taken while the INSERT runs and while the in-memory copy waits).
  Not testable here: two replicas (each has its own slot and guard; both mail, the last row written wins in `otps`, which `verify-otp`
  reads, so only the later code verifies; the database caps count both), and the nanosecond race between reading the guard and taking
  the slot on a multi-threaded runtime (closed by taking the slot first; no hook to pause between the two).
- **Snapshots re-recorded** (every diff line reviewed; the successful send and every other send-otp case are byte-identical):
  `send_otp_when_the_recipient_is_refused`, `..._the_message_is_refused`, `..._the_login_is_refused`,
  `..._the_mail_server_drops_the_connection` (the answer's text now the fixed one, stored codes 2 -> 3 now 2 -> 2) and
  `send_otp_to_an_address_that_does_not_parse_still_stores_the_code`, renamed `send_otp_to_an_address_that_does_not_parse_stores_no_code`
  (same two changes; the code `0x00FF0009` is kept). `swagger.json` is unchanged: it documents the codes `0x00FF0008..C`, not the text.

### Notification channel validation (VEZHA-127)

`POST /api/notifications/channels` used to store whatever `configJson` it was sent (VEZHA-47 pinned it). The decision is
now one pure module, `src/channel_config.rs` (`validate_new_channel`), called by `create_notification_channel` before
anything is stored, so the database path and the in-memory path give the same answers. Tests: `src/channel_config_tests.rs`
(plain unit tests of the module), `src/channel_config_route_tests.rs` (the real router: plain tier without a database, and
database tier for the stored rows and the end-to-end channel), and the VEZHA-47 snapshots of `snapshots/alerts/create_channel_*`.

- **Type**: matched in any ASCII letter case and STORED as `Email` / `Telegram`. The ticket text said "lowercase", but every
  consumer compares with the capitalised spelling (the INSERT's cap `$3::text <> 'Email'`, `send_channel_otp`,
  `notify::prepare`, the frontend list), so that is the canonical one; storing lowercase would have broken them. An unknown type
  keeps `0x00060001` and is decided FIRST, whatever else is wrong with the body. This is the only change to a valid request: a
  mixed-case type is answered and stored as the canonical spelling. Channels already stored are not touched (no migration).
- **Email**: from the `email` field the address must have an `@` and a `.` (as before), contain no control character, and be
  readable by the mailbox parser of the sender (`verification_mail_guard::recipient_domain_key`, shared with the VEZHA-235 domain
  budget, plus the untrimmed `lettre::message::Mailbox` call `send_email` makes; no second parser): refused with `0x00060002`,
  text unchanged. From a raw `configJson` the same rule applies to the string field `email` of a JSON object: refused with the
  new `0x00060022`. No address or config at all is still `0x00060003`.
- **Telegram**: `configJson` must be a JSON object whose `chat_id` is an integer that fits an `i64` and is not 0 (what
  `notify::resolve_telegram_chat_id` reads and the bot's `/link` writes); a string, a float, `null`, a missing field, an empty
  config or a number past `i64` is refused with the new `0x00060023`. The bot token is the platform's, never a channel field.
- **Unknown fields** in either config are kept, as they always were (both consumers read their one key and ignore the rest).
  A valid raw config is stored byte for byte; only the Email config built from the `email` field is the `{"email":"<address>"}`
  the route has always built.
- **Size**: `configJson` is capped at 8 KiB (8192 bytes of UTF-8; `MAX_CONFIG_JSON_BYTES`): `0x00060021` above it, exactly
  8192 passes. The cap also binds a `configJson` sent next to an `email` (not stored, but not waved through) and the config built
  from a very long address.
- **Codes**: `0x00060021` too large, `0x00060022` invalid Email config, `0x00060023` invalid Telegram config. The next free code
  of the module was `0x00060020`, which `verification_mail_guard_tests` uses as a sample of an unlisted 429 code, so the new
  codes start at `0x00060021`. The refusal texts are fixed: neither the answer nor any log line repeats the submitted address,
  config or token (tests read the process-wide warning capture for a unique marker). The extractor's own 422 for a wrongly
  typed JSON field (`email: 5`) is outside this module and still names the offending value type.
- **Authorisation** is unchanged and first (no token is a 401 whatever the body).
- **Snapshots re-recorded** (every diff line reviewed; the other `create_channel_*` snapshots are byte-identical):
  `create_channel_email_from_a_raw_config_is_not_validated` (200 stored `{"email":`) is now
  `create_channel_email_from_a_malformed_raw_config_is_refused` (400 `0x00060022`, no row);
  `create_channel_type_is_case_sensitive` (400 `0x00060001`) is now
  `create_channel_type_is_matched_in_any_case_and_stored_canonical` (200, `"type": "Email"`, one row more); four cases are new
  (a valid raw Email config stored as typed, a control character in the address, a Telegram config without a chat id, a text
  chat id). The oversize and the stored-row tests are dedicated tests (an 8 KiB body does not belong in a snapshot). `swagger.json` documents only the 200 of this route, so its responses are unchanged (QA: the request schema is corrected, see below).
- **QA findings (VEZHA-127)**. Every consumer of the channel type compares with the capitalised spelling (the INSERT's cap, the
  count after it, `send_channel_otp`, `notify::prepare`, the frontend list and form, the bot's `/link` insert); the deviation
  from the ticket text is right. Tests: `src/channel_config_qa_tests.rs` (a differential of `is_mailable_address` against the
  message `send_email` builds, over a corpus of about 190 addresses: nothing accepted is a sender failure, and nothing the sender
  reads and the old `@`-and-`.` check accepted is refused except an address with a control character; the cap on the BUILT
  config; the body limit; Telegram ids at the route; legacy rows listed and met by send-otp; memory path against database path)
  and two tests in `src/notify/tests.rs` (legacy rows reach the worker without a panic; what the route accepts is what the
  worker reads, both ways). Observed and left as it is: the body limit is axum's 2 MiB default (a 5 MiB body is a 413 from the
  extractor, before any parse, and also before authorisation, as for every route); the extractor's 422 for a wrongly typed field
  quotes a scalar of the wrong type (`integer `5``) but never a string, array or object; the sender takes a non-ASCII address
  (IDN domain, non-ASCII local part) that a relay without SMTPUTF8 refuses at send time (a property of the relay, not of the
  text), and a leading no-break space or a zero-width character is part of what the sender reads, so they stay accepted;
  `recipient_domain_key` (VEZHA-235) lower-cases the domain but does not fold Unicode spellings of it (`a@Ａ.test`) into the
  sender's punycode form. `swagger.json`: the request schema of this route (type in any case, `email`, `displayName`,
  `configJson` limits and the 400 codes; `configJson` is not required) and the lower-case response enum, both wrong before, are
  corrected; the `swagger_spec` digest snapshot is re-recorded for that one change.
- **Tech lead decisions (VEZHA-127)**. (1) `recipient_domain_key` is NOT changed here: a Unicode spelling of a domain
  (`a@Ａ.test`) and its punycode form are two keys of the VEZHA-235 per-domain budget, so a member can spread mail to one
  domain over both spellings (a bypass that exists today, bounded by the platform ceiling and the per-user cap). Folding the
  key with the same IDNA normalisation the mailbox parse applies would change VEZHA-235's keys for existing inputs and needs
  its own test of the bypass; it belongs to a ticket on the budget, not to the channel validation (the two share only the
  parser). (2) A leading no-break space, zero-width characters and a bidi override in an address stay accepted (the sender reads
  them; refusing them is a policy of its own). (3) The deviation from the ticket text (the type is stored as `Email` /
  `Telegram`, not lower case) is accepted: every consumer compares with the capitalised spelling.

### Notification channel ownership: one answer (VEZHA-126)

VEZHA-47 pinned that the four routes that take a channel id disagreed about a channel that belongs to someone else. They
now share ONE decision, `require_channel_owner` (and `owned_channel_row` for a loaded row) in `main.rs`: a channel that
exists but is not the caller's is answered exactly like an id no channel has, by every caller that is not its owner, so the
answer is no oracle for whether a channel id exists. The route keeps its OWN code for "no such channel" (existing codes are
unchanged), the text is `channel not found` everywhere, and the 401 for a missing token is still first. Validation, order,
caps and the SMTP / database checks that come before the lookup are untouched (send-otp still answers 500 `0x00060009` before
it looks at the channel, for an unknown id and a foreign one alike).

| Route | Unknown id, and now a channel of someone else | Before, for a channel of someone else |
|---|---|---|
| `DELETE /api/notifications/channels/{id}` | 404 `0x00060005` (memory path `0x00060007`) | 403 `0x00060006` (memory path `0x00060008`) `channel delete denied`, platform admin: 204 |
| `PUT .../{id}/display-name` | 404 `0x00060015` (memory path `0x00060016`) | 404 `0x00060015` for everybody, the platform admin included (the UPDATE already carried `AND user_id`); memory path `0x00060017` |
| `POST .../{id}/send-otp` | 404 `0x0006000B` | 403 `0x0006000C` `channel access denied`, platform admin too |
| `POST .../{id}/verify-otp` | 404 `0x00060012` | 403 `0x00060013` `channel access denied`, platform admin too |

Callers measured before and after (step 0 of the ticket, the real routes on the database tier): owner, the other members of
the owner's cluster (Admin, Manager, Viewer), a user with no relation to the cluster, a platform admin, no token. Before:
display-name already gave every non-owner the unknown-id answer; delete, send-otp and verify-otp gave every non-owner 403,
and only delete let the platform admin through. After: every non-owner gets the unknown-id answer on all four routes, except
the platform admin on DELETE, who deletes the channel (204) exactly as before. The owner's answers are unchanged (the owner
rows of the VEZHA-47 matrices are byte-identical). The frontend has no branch for 403 / 404 on these routes (only 400
`0x0006000F` / `0x00060014`, 429 `0x00060018` / `0x0006001B` get their own text; any other error shows the server's message),
and only a channel's owner reaches them from the UI, so no screen changes.

- **Tests.** `src/http_characterization_alerts_tests.rs`: `a_channel_of_someone_else_is_answered_like_an_unknown_id_on_every_channel_route`
  (per route and per non-owner caller the answer for a foreign channel equals the answer for an unknown id in status, every
  header and every body byte; a refusal leaves the channels, names, stored codes, failure counts and the send log as they were
  and mails nothing); `the_owner_is_answered_as_before_and_only_delete_keeps_the_platform_admin_override` (the owner's four
  successes, a member's delete removes nothing, the platform admin's delete removes the channel and an unknown id stays 404
  for it); `without_a_database_a_channel_of_someone_else_answers_like_an_unknown_id` (plain tier: the in-memory path). The
  four codes of the old 403s (`0x00060006`, `0x00060008`, `0x0006000C`, `0x00060013`) left `NOT_A_ROLE_GATE` (nothing builds
  them any more), and the scan of `tests::swagger_documents_exactly_the_codes_the_email_otp_handlers_return` reads the
  not-found code a handler passes to `owned_channel_row` as the 404 it returns. Two existing tests that asserted the old 403
  now assert 404 (`another_users_channel_can_neither_be_locked_nor_mailed`, the foreign-channel steps of the per-user cap and
  of the delete-removes-the-stored-code tests) and `one_channels_lockout_does_not_touch_another_channels_code` asserts 404
  `0x00060012` for the stranger's guesses.
- **Re-recorded, every diff line reviewed** (the other channel snapshots are byte-identical): `matrix_delete_notification_channel`
  (Admin, Manager, Viewer, outsider: 403 `0x00060006` -> 404 `0x00060005 channel not found`; platform admin 204 and owner 204
  unchanged), `matrix_post_send_otp` (platform admin, Admin, Manager, Viewer, outsider: 403 `0x0006000C` -> 404 `0x0006000B`),
  `matrix_post_verify_otp` (platform admin, owner of the cluster, Admin, Manager, outsider: 403 `0x00060013` -> 404 `0x00060012`; the
  channel is the Viewer's), and four cases that carried the old answer in their name, renamed with their answer:
  `delete_channel_of_another_user_is_denied` -> `..._is_not_found`, `send_otp_for_another_users_channel_is_denied` ->
  `..._is_not_found`, `send_otp_by_a_platform_admin_is_denied_too` -> `send_otp_by_a_platform_admin_is_not_found`,
  `verify_otp_for_another_users_channel_is_denied` -> `..._is_not_found` (403 -> 404, same database effects: none). The
  `PINNED_QUESTIONABLE` entry of VEZHA-126 is now a FIXED entry. `swagger.json`: the 403 entries of send-otp and verify-otp are
  gone and their 404 text says "or a channel of another user (the same answer for both)"; the `swagger_spec` digest of
  `snapshots/health_auth/swagger_spec.snap` is re-recorded deliberately: the length (after removing CR) and sha256 of the real
  `src/swagger.json` (`tr -d '\r' < src/swagger.json | wc -c` and `| sha256sum`), then the test confirms it against the served
  body. Other branches re-record the same line; whoever merges takes the digest of the merged file.
- **OWNER DECISION, not implemented: the platform-admin override.** Today ONLY delete lets a platform admin act on someone
  else's channel; send-otp, verify-otp and display-name do not, and still do not (the admin gets the unknown-id answer there).
  Options: (a) keep as is (delete-only override: an admin can remove any channel, e.g. to clean up abuse, but cannot act as
  the user); (b) drop the override from delete as well, so a platform admin has no power over a user's channels (the
  strictest, and the only way no route differs for an admin; an admin who must remove a channel would need a platform-admin
  route of its own, which would be audited); (c) extend it to send-otp / verify-otp / display-name (rejected by the ticket: an
  admin mailing a verification code to a user's address, or verifying one on the user's behalf, is a privacy and authority
  expansion, and a channel verified by an admin would be a channel the user never proved they control). Option (a) is what
  ships.
- **Observed, not changed here.** The platform admin's delete answers 204 while the same caller gets the unknown-id answer on
  the other three routes, so an admin can still tell a channel id exists by trying delete (it deletes it): that is the
  override of option (a), not a leak to a non-admin.

**QA of VEZHA-126** (independent; branch `vezha126-qa`, the merge of the integration tip with VEZHA-117 / 100 / 103 / 118):

- **Merge.** `main.rs`, the alerts tests, the snapshots and `swagger.json` merged without a conflict: the ownership line of
  `send_channel_otp` (`owned_channel_row`) sits directly after the row load and BEFORE VEZHA-103's send slot, the resend guard
  and every cap, so a foreign channel never reaches the slot or a cap (proved below); the four renamed 126 snapshots and
  VEZHA-103's renamed send-otp snapshots are different files and co-exist (the snapshot case passes on the merged tree).
  Only this file conflicted at the first merge (both blocks kept); the second merge (tip 7ad6096, VEZHA-115) conflicted only in
  the `swagger_spec` pin. `swagger_spec` was re-recorded from the merged `src/swagger.json` (`tr -d '\r' < src/swagger.json | wc -c`
  = 95528 and `| sha256sum` = `2da9104f...4897`): the tip's pin is 95744 B (`9e4daae4...`) and the merged file differs from the tip by
  exactly the dev's change (`git diff <tip> -- src/swagger.json`: the two 403 lines and two 404 lines of send-otp and verify-otp,
  -216 B); the first merge's value was 94981 B / `07856aa3...6520` on the 32e67c1 tip.
- **Census.** The routes that take a channel id are exactly four (`the_routes_that_take_a_channel_id_are_exactly_the_four_the_ownership_tests_walk`,
  plain: the inventory against `CHANNEL_ID_ROUTES`, and no other route has `channel` in its path); create and list take none.
- **Order of checks and oracles.** 401 first for send-otp and delete; for the two routes that take a JSON body (display-name,
  verify-otp) the body extractor runs before authentication, so a malformed body is the extractor's 4xx for a foreign channel and
  an unknown id alike (nothing about ownership is read before it). A well-formed body then gets the route's 404 for both. SMTP
  not configured (500 `0x00060009`) and no database come before the lookup for both. `a_foreign_channel_is_no_oracle_through_a_bad_body_a_held_slot_or_the_caps`
  compares 9 bodies (malformed, wrong types, `null`, empty, well-formed) for both routes and every non-owner caller byte for byte.
- **Slot and caps.** A foreign send-otp takes neither the channel's send slot, the user's allowance, the address's, the platform
  ceiling nor the per-source / per-domain budgets, and mails nobody: 35 foreign sends (more than every cap) leave the
  per-user logs, the address log, the ceiling counters, the guard's tracked keys and refusal counters at zero, and the owner's and
  the viewer's own sends then succeed. A slot held by the owner's request in flight does not show through a foreign answer
  (the owner gets the guard's 400 `0x0006000F`, every non-owner the unknown-id 404): an ownership check after the slot would
  have made the slot an existence oracle.
- **Platform admin.** Delete: 204 as before; the stored verification code of the channel goes with it (the foreign user's code
  is removed, as for the owner's own delete, and no other channel's code); no mail; no audit row (delete writes none for anybody,
  so nothing is hidden by the override); a second delete of the same id is the unknown-id 404 `0x00060005`
  (`the_platform_admin_delete_of_a_foreign_channel_removes_only_its_code`). Display-name: owner-only (the UPDATE carries
  `AND user_id`), so the cluster Admin and the platform admin get the unknown-id 404 `0x00060015`, as before.
- **Frontend.** No component or service branches on 403 / 404 for the four routes (grep of `frontend/src`: the channel list
  maps 400 `0x0006000F`, 400 `0x00060014`, 429 `0x00060018` / `0x0006001B` and shows the server's text otherwise; the 403 branch
  of `auth.service.ts` is the profile load, not these routes). The text a stale UI would now show for a foreign id is
  `channel not found`.
- **Planted failures** (a separate target, one binary, switched by an environment variable, never committed): delete answering
  403 for a non-owner (3 of the 4 DB tests fail), display-name answering 403 for a foreign channel (the matrix test and the
  new oracle test fail), send-otp keeping the platform-admin override (both fail), the helper letting the platform admin
  through everywhere (both fail) and the helper letting every caller through (all four fail). With no plant the four pass.
- **Not changed, owner notes.** (1) `swagger.json` documents no 403 or 404 for delete and display-name at all (it never did): the
  uniform answer of those two is not in the contract; adding the entries is a one-line swagger change plus a `swagger_spec`
  re-record, left to the next swagger change. (2) Delete is check-then-delete (two statements, no `AND user_id`): a channel's
  owner never changes, so there is no window in which the check can be wrong; a concurrent delete answers 204 for both.
  (3) Timing: a foreign channel and an unknown id take the same statements on all four routes except display-name, whose
  unknown / foreign refusal comes from the UPDATE itself; no timing test was made.

#### The display name given at create is stored (VEZHA-117)

`POST /api/notifications/channels` used to echo the `displayName` it was sent in its answer and drop it: the INSERT of
`insert_notification_channel` had no `display_name` column, so the row and the next list had NULL and only `PUT .../display-name`
stored a name (VEZHA-47 pinned it as `channels with a display name: 2 -> 2`). The same INSERT (no extra statement) now stores
it; the column is added to the statement the way `verified` and `created_at` are, only when the table has it (every shape the
INSERT has always accepted still takes a channel), and it is the start-up script's `display_name TEXT NULL` (no migration).

- **Validation is PUT display-name's, which is the extractor's alone**: the name must be a JSON string (a number, boolean, array
  or object is the extractor's 422, before authorisation, as for PUT); there is no length, trim or character rule in either
  route, so none was added to create: a name with blanks or a control character is stored as sent, and so is an empty one
  (`""`: the answer already showed `""`, the row and the list now hold it, as PUT stores it). `null` or an absent field means no
  name: NULL in the row, `null` in the answer and the list, as before. A NUL character (`\u0000`) cannot be stored by Postgres
  TEXT and is refused by both routes alike (the same status and code, a database error rather than a validation answer) (`an_invalid_display_name_is_refused_like_put_and_nothing_is_stored`).
- **Unchanged**: the answer's shape (the stored value is the one bound, shown by the answer, the row and the list), authorisation
  first, the VEZHA-127 validation order and codes (`0x00060001..03`, `0x00060021..23`, all decided before the display name is
  looked at), the per-user cap of unverified Email channels (a turned-away channel leaves no name behind), the in-memory path (it
  already stored the name). `swagger.json` documents the field as `displayName` (nullable string) in both request and answer and
  says nothing about storing it, so it is unchanged.
- **Snapshot re-recorded** (one line, reviewed): `create_channel_email_builds_the_config_from_the_address` shows
  `channels with a display name: 2 -> 3` (was `2 -> 2`); its status, headers and body are byte-identical, and so is every other
  snapshot. The `PINNED_QUESTIONABLE` entry that pinned the defect now reads FIXED.
- **Tests** (`src/channel_config_route_tests.rs`): `a_display_name_given_at_create_is_stored_and_listed` and
  `an_invalid_display_name_is_refused_like_put_and_nothing_is_stored` (database tier), and
  `the_in_memory_store_lists_the_display_name_given_at_create` (plain). Planted failure (the INSERT without the `display_name`
  column, which is also what the tip did): the first test fails at the row (NULL for the sent name), the second fails at the
  NUL name (create answers 200 where PUT refuses), and the snapshot case shows `2 -> 2` against the recorded `2 -> 3`; the
  in-memory test passes either way, because that path never used the INSERT.

**QA of VEZHA-117** (independent; branch `vezha117-qa`):

- **Reproduction on the tip**: the tip's `main.rs` with the three new tests and the re-recorded snapshot fails exactly where
  the defect is (the row holds NULL for the sent name; the NUL create answers 200 where PUT refuses; the snapshot shows
  `2 -> 2` against `2 -> 3`) and the branch passes them.
- **Added** (two database-tier tests, each with a planted failure of the INSERT without the `display_name` column):
  `the_display_name_is_stored_in_every_table_shape_that_has_the_column` (`http_characterization_alerts_tests.rs`: the eight
  table shapes of `every_table_shape_the_insert_has_always_accepted_still_takes_a_channel` all lack `display_name`, so they never
  exercised the new column; this one runs sixteen shapes, with and without it, and checks the placeholder numbering: the name
  lands in the column when there is one, a missing column is no error, the cap, always the last placeholder, still turns the
  eleventh channel away and a turned-away channel leaves no row and no name) and
  `a_nul_name_leaves_no_row_and_odd_names_round_trip_on_create_and_put` (`channel_config_route_tests.rs`: a NUL character
  is `500` with the fixed code `0x00FF0002` on create and on PUT, the answer does not repeat the name, create stores no row and
  uses up no cap slot, PUT keeps the old name; a 100 kB name, emoji, right-to-left and combining characters, CR/LF and markup
  are stored and listed back byte for byte by both routes).
- **Injection safety of the dynamic INSERT**: the only interpolated pieces are constant column names (`display_name`,
  `verified`, `created_at`, the config column) and the placeholder numbers computed from the length of the parameter list; the
  name itself is always a bound parameter (`$n::text`).
- **Consumers of the stored name** (read, nothing changed): the list route and PUT answer it as JSON; `notify.rs` and the alert
  evaluation never read `notification_channels.display_name` (their channel query selects id, user, type, verified and
  config only), so no mail subject, mail body or Telegram message prints it: a stored name is not an injection vector there.
  The Angular channel list prints it as an interpolation (`{{ channel.displayName || channel.type }}`, escaped by Angular) and in
  the alert-rule picker as an `nzLabel` text: `''` and `null` render alike (`||`). The create form sends the alias untrimmed
  and with no length limit (the edit dialog trims): **owner note** a whitespace-only alias typed at create is now stored (it
  used to be dropped) and shows a blank card title; trimming it in the form would be the one-line fix (frontend, not part of
  this ticket). **Owner note** there is still no length limit on a display name beyond the 2 MiB request body (a 100 kB name
  round-trips).

### How the template / clone scheme works

1. A **template database** `vezha_tpl_<hash>` is built once per server. `<hash>` is
   FNV-1a (64 bit, implemented in the harness so it is stable across runs) of
   `BUSINESS_SCHEMA_SQL`, so **a schema change produces a new template**
   automatically. The schema is applied through `apply_migration`, the function the
   `migrate` command uses in production, then the database is marked
   `IS_TEMPLATE true`. That flag is set last, so it also means "build finished".
2. Each test gets `CREATE DATABASE vezha_t_<uuid> TEMPLATE vezha_tpl_<hash>`: a
   file-level copy, so no schema is run per test.
3. Template build **and** clone creation run under one session-level
   `pg_advisory_lock`, so parallel tests and parallel test *processes* build the
   template exactly once and never clone concurrently (a concurrent clone can fail
   with "source database is being accessed by other users"; serialising is
   deterministic where a retry loop would only make the race rarer). A holder that
   dies releases the lock with its connection.
4. A template that exists but is not marked (a previous run died half way) is
   dropped and rebuilt under the lock.
5. When a `TestDb` is dropped - after success, an error or a panic - its database is
   removed on a separate thread with its own runtime (`DROP DATABASE ... WITH
   (FORCE)`, so open connections do not block it). The removal is idempotent (a
   database that is already gone is a success) and retried: the connection and the
   statement up to 5 times, pausing 0.25 s, 0.5 s, ... between attempts (VEZHA-238).
   A database that could not be removed after all attempts is written to the raw
   stderr (it survives the capture of a passing test) as `pg_test_harness: LEAKED
   DATABASE <name>: ... Remove it by hand: DROP DATABASE <name> WITH (FORCE);`, is
   remembered, and is retried by the next cleanup that works in the same process.
   `scripts/ci/backend-tests.sh` fails the database tier when its log holds that line.

The smoke tests in `pg_test_harness.rs` prove: two tests running in parallel see
only their own rows, the database is gone after a panicking test, and the template is
built exactly once under concurrent first use.

### Stale databases

Databases are only left behind when a test process is killed hard (`kill -9`, power
loss, closing the terminal mid-run) or when the server cannot be reached for the whole
retry window of the cleanup (the `LEAKED DATABASE` line above). Find them:

```sql
SELECT datname FROM pg_database WHERE datname LIKE 'vezha\_t\_%' ORDER BY datname;  -- leftovers
SELECT datname, datistemplate FROM pg_database WHERE datname LIKE 'vezha\_tpl\_%';  -- templates
```

(Escape the underscores: `vezha_t_%` unescaped would also match `vezha_tpl_...`.)
Remove a leftover with `DROP DATABASE <name> WITH (FORCE);`. An old template (from
before a schema change) needs `ALTER DATABASE <name> IS_TEMPLATE false;` first. Or
simply remove the whole container (`docker rm vezha-test-db`). To remove every leftover
test database at once (never while a test run is using the server):

```sql
SELECT format('DROP DATABASE %I WITH (FORCE)', datname) FROM pg_database
 WHERE datname ~ '^vezha_t_[0-9a-f]{32}$' \gexec
```

A leftover never poisons the next run: the names are fresh UUIDs, and a half-built template
(never marked complete) is dropped and rebuilt by the next run. Only the disk is held until it
is removed. Nothing sweeps leftovers of an earlier process: the in-process sweep of
`pg_test_harness.rs` only repairs the leaks of its own run (VEZHA-238 QA).

## 4. Image: tag, digest, fallback

| Item     | Value                                                                                   |
|----------|-----------------------------------------------------------------------------------------|
| Image    | `neemle/pg.lite:18`                                                                     |
| Digest   | `sha256:a35ad90536c2666dd382c780ff51fcb3ff5d45be926ea2e1b868dbeb72159193` (pinned in both scripts) |
| Contents | PostgreSQL 18.6 as one static executable (Alpine/musl, `FROM scratch`, ~7 MB), built 2026-11-09 |
| Auth     | refuses to start without `POSTGRES_PASSWORD` or `POSTGRES_HOST_AUTH_METHOD=trust`; the scripts use `trust` |

To move to a newer build, pull the tag, read the new digest from `docker image ls
--digests neemle/pg.lite`, update the digest in both scripts and in this table.

**Fallback: `postgres:18`** (the official image) if pg.lite is unavailable or a test
ever needs an extension. It needs the same `POSTGRES_HOST_AUTH_METHOD=trust` (or a
`POSTGRES_PASSWORD`, then put it in the URL) and, unlike pg.lite, **can load
extensions** (it ships `contrib`, so `pg_trgm`, `pgcrypto`, ... are available):

```bash
docker run -d --name vezha-test-db -p 127.0.0.1:54330:5432 \
  -e POSTGRES_HOST_AUTH_METHOD=trust postgres:18
```

(Fallback not exercised in VEZHA-42; the harness itself was also run against a
native PostgreSQL 18.6 on Windows.) The TimescaleDB extension used by the metrics
database is in neither image; the harness covers the business schema only, which
needs no extension.

## 5. Finding: pg.lite cannot load extensions

Verified on 2026-11-16 against the running container (`neemle/pg.lite:18`,
`PostgreSQL 18.6 on x86_64-pc-linux-musl, compiled by gcc (Alpine 15.2.0) 15.2.0`),
trust auth, user `postgres`:

- `docker exec` can run nothing but the server binary: `docker exec <c> sh`,
  `psql` and `ls` all fail with `exec: "..." executable file not found in $PATH`.
  The container filesystem (`docker export`) holds only
  `/usr/local/pgsql/bin/postgres` (plus empty mount-point directories).
  Entrypoint is `/usr/local/pgsql/bin/postgres --launcher`.
- `SELECT count(*) FROM pg_available_extensions` returns `1`: only `plpgsql 1.0`.
  `pg_ls_dir('/usr/local/pgsql/share/extension')` lists exactly
  `plpgsql--1.0.sql` and `plpgsql.control` (the share files seem to be embedded in the
  binary rather than on disk; `pg_ls_dir('/usr/local/pgsql/lib')` returns no rows;
  `dynamic_library_path` is `$libdir`).
- Every other extension is refused:

  ```
  CREATE EXTENSION pg_trgm;       ERROR: extension "pg_trgm" is not available
  CREATE EXTENSION pgcrypto;      ERROR: extension "pgcrypto" is not available
  CREATE EXTENSION timescaledb;   ERROR: extension "timescaledb" is not available
      (SQLSTATE 0A000; HINT: The extension must first be installed on the system
       where PostgreSQL is running.)
  ```

Consequence: pg.lite is fine for the business schema (plain Postgres SQL, no
extensions), but any test that needs an extension must use the `postgres:18` fallback
above, or a TimescaleDB image for the metrics database.

## 6. CI (VEZHA-50, VEZHA-54)

`.github/workflows/ci.yml` runs this document's requirements for real; the logic is in
`scripts/ci/` and is described, with how to run it locally and in a container, in
[`ci/README.md`](../ci/README.md).

| Job | Steps |
|-----|-------|
| `test-backend` | pinned toolchain (`ci/RUST_VERSION`) -> `scripts/ci/backend-tests.sh plain` (`cargo test --workspace`) -> `scripts/ci/start-postgres.sh` (the digest-pinned pg.lite container of section 4, trust auth, `127.0.0.1:54330` only) -> `scripts/ci/wait-for-tcp.sh 127.0.0.1 54330 60 --postgres` (TCP + protocol handshake, bounded, never hangs) -> `scripts/ci/backend-tests.sh db` (`cargo test -p vezha-backend -- --ignored --test-threads 8`, `VEZHA_TEST_DATABASE_URL` set to the container, `NO_PROXY=127.0.0.1`) -> the container is stopped (its log is printed on failure) |
| `lint-rust` | `cargo fmt --all --check` (backend, strict), the agent against `ci/baselines/fmt-agent.txt`, `cargo clippy --all-targets` of backend and agent against `ci/baselines/clippy-*.txt` |
| `audit-rust` | `cargo audit` of both lockfiles against `ci/baselines/audit-*.txt` |

What `backend-tests.sh` enforces beyond running the tests (the points of this document):

- fails at once if `VEZHA_UPDATE_SNAPSHOTS`, `VEZHA_UPDATE_SNAPSHOT`, `VEZHA_CASE`,
  `VEZHA_TOPN_DEFAULT`, `VEZHA_PROCESS_ENTRY_LIMIT`, `INSECURE_DEV_COOKIES`,
  `ALLOW_SELF_SERVE_REGISTRATION`, `PROMETHEUS_BEARER_TOKEN` or
  `VEZHA_TIMESCALE_RETENTION_DAYS` is set;
- admin URL = the superuser `postgres` of the throw-away container, always the same
  database (`/postgres`), plain `cargo test` (no nextest), `--test-threads 8`;
- a tier is green only if it ran tests: the `test result:` lines must exist and the summed
  passed count must reach the floor in `ci/baselines/test-floor.txt` (plain 755, DB tier 527 at the TRAIN 1 gate of 403d8c2; plain 1053, DB tier 751 at the train-2 gate of d2e46ee; plain 1167, DB tier 901 at the train-3 gate of 9d477b2; plain 1288, DB tier 977, agent 147 at the train-4 gate of e62bd37, the floors now committed;
  higher never fails, the script prints the line to raise it to), so a run that compiles the
  tests out (`#![cfg(not(test))]`) or filters everything away fails (the VEZHA-54 failure class);
- each tier is bounded by `timeout` (`VEZHA_CI_PLAIN_TIMEOUT` 1200 s / `VEZHA_CI_DB_TIMEOUT` 2400 s; the database tier timed out at 1200 s on the hosted run of 1794e329 with every test but the 10 000-probe one of VEZHA-226 finished):
  a Postgres that accepts connections and never answers fails with "TIMED OUT", it does not hang;
- after the tests: `git diff --exit-code -- '*.snap'` and no untracked `.snap` file. A run
  in update mode (or a test that rewrites a snapshot) therefore fails even though every
  comparison passed.

Current numbers (train-4 gate, e62bd37, idle host): the DB tier is 977 tests in about 556 s (the gate's wall time for the tier) and the plain tier is 1288 tests in about 20 s of test time. The train-2 gate (d2e46ee) measured the DB tier at 751 tests in about 488 s of test
time, about 188 s of it the single test
`role_refusal_qa_tests::ten_thousand_probes_of_one_route_log_a_bounded_number_of_lines` (about 189 s
when run alone on an idle host); the plain tier was 1053 tests in about 18 s of test time.

Owner decision left open by the train-4 gate (recorded, nothing decided here): the audit gate also reports RUSTSEC-2026-0592 (`url` 2.5.8, stack overflow in `Url::origin()` on
nested `blob:` URLs), in the backend and in the agent. Both `Cargo.lock` files are unchanged since the train-3 gate, so the
advisory database refreshed on 2026-11-22. Owner decision: bump `url` or accept the advisory (an entry in `ci/baselines/audit-*.txt`
with its reason).

Historical numbers from the verification of VEZHA-50 (clean `rust:1.93` Linux container, Postgres
container on a Docker network, 24-core development machine; a hosted runner will differ):
plain tier 205 tests (152 ignored), DB tier 152 tests, DB tier test time about 90 s
(86-96 s over five runs; compile not included). These are the counts of that day, not today's.

Re-verified for VEZHA-52 (Rust 1.100.0 and the semver-compatible `cargo update`, clean
`rust:1.100.0` container, same setup): plain tier 205 passed, DB tier 152 passed (90 s of test
time), snapshots byte-identical. `uuid` is held at 1.23.1 in `rust-backend/Cargo.lock`: 1.29
reports the invalid-character position 0-based, which changes the recorded text of the
`streaming/*_invalid_server_id` snapshots (decision: VEZHA-189; the reason is next to `uuid` in
`rust-backend/Cargo.toml` and in `ci/README.md`).

Re-verified for VEZHA-52 phase 3 (chrono replaced by `time` behind `datetime.rs`; the same container
setup): plain tier 233 passed, DB tier 162 passed (109 s of test time), snapshots byte-identical.

VEZHA-74 (agent upgrade route, text only, no counts): the Ed25519 signature sidecar is read with
`tokio::fs` from `AppState::agent_binary_dir` (the directory the binary and its checksum come from),
no longer from the literal `/app/downloads`; an unreadable sidecar is logged and sent as an empty
signature as before. A missing agent binary answers 503 with the new code `0x000D0017` (it was a 500
`0x000D0006`), without `Retry-After` (listed in `NOT_TRANSIENT_503_CODES`, like `0x000D0016`), and
the unsupported-OS message names the stored os and arch in plain text (`os=freebsd arch=unknown`, no
`Some("..")` / `None`). Both flips are deliberate: `clusters_servers/upgrade_agent_binary_not_installed`
and `clusters_servers/upgrade_agent_unsupported_os` were re-recorded (nothing else changed), their
`PINNED_QUESTIONABLE` entry and the sidecar `UNCOVERED_BEHAVIOURS` entry are gone. New database tests
in `http_characterization_clusters_tests.rs`: the sidecar of a non-default directory is sent (and
trimmed) with the binary of the same directory, an unreadable sidecar is sent as an empty signature,
a missing binary is the 503 with its own code and nothing is sent to the agent, the unsupported-OS
text has no debug syntax; the plain-tier test of the 503 hints covers the new code. Not changed:
the unauthenticated download route still serves from the fixed directory (VEZHA-64 item 8), and an
agent still accepts an unsigned update (VEZHA-61). No swagger text changed.

VEZHA-74 QA (text only): two plain tests in `agent_download_tests.rs` pin what the DB tests cannot
reach. The os and arch of a server are strings the agent reported, and the only path the upgrade
builds from them is the fixed name `agent_binary_filename_for` returns (one of
`AGENT_BINARY_FILENAMES`, joined to the one agent binary directory, for the binary, its checksum and
its `.sig` alike), so a hostile spelling (`../..`, slashes, NUL, very long, unicode) names no
binary and cannot leave the directory; a source pin keeps the handler on `tokio::fs`, on
`state.agent_binary_dir`, and free of `{:?}`. Owner notes, not changed here: the sidecar is read
whole with no size limit (an operator-owned file next to the binary, as before), and the
unsupported-OS message echoes the stored os/arch verbatim, however long (only a cluster admin sees
it).

Backend formatting is strict: run `cd rust-backend && cargo fmt --all` before committing (the
tree was formatted once in the `style(backend): rustfmt baseline` commit). clippy and audit
are compared with committed baselines (`ci/README.md` explains how to refresh them).
`Dockerfile.tests` (musl, plain tier only) is no longer built by `ci.yml`; its final stage now
depends on the test stage, so building it runs the tests (VEZHA-54), and `release.yml` and the
docker-compose `test` profile still use it.

VEZHA-87 FIX (test only): the wait of the lock-held tests for the handler's statement to queue in `pg_stat_activity` (`put_held_at_the_row_lock` and the other helpers of that shape in `http_characterization_admin_tests.rs` and `platform_admin_race_qa_tests.rs`) is `pg_test_harness::wait_for_a_queued_statement`: it polls every 25 ms up to 90 s (`QUEUED_STATEMENT_DEADLINE`) instead of 200 fixed polls (about 10 s, too short for a loaded hosted runner), counts only the test's own database (another test running the same statement no longer hides the waiter), and on failure says how long it waited and how many statements with that prefix it saw. The rival always releases the lock before the assert.

### VEZHA-146 BERSERK: terminal, VNC and docker exec refuse a paused or unlicensed server

**Status of the decision: an ORCHESTRATOR DEFAULT, pending the owner's veto** (BERSERK run 1,
rulebook 0.22). The business rule was never confirmed by the owner. Before this change the three
remote-control upgrade routes (`.../terminal`, `.../vnc`, `.../docker/containers/{id}/exec`) checked
the caller's role only (VEZHA-48 pinned that: the paused, unlicensed db-01 got a working terminal).

What the default does. After the Origin, token, path-cluster and Admin role gates (and, for exec,
the container-id check, so a bad id keeps its 400) and BEFORE the WebSocket upgrade,
`require_remote_session_allowed` (main.rs) answers:

| answer | when |
|---|---|
| 403 `0x000B000F` "Remote-control sessions are not available on a paused server" | `servers.platform_paused` is true (answered first) |
| 403 `0x000B0010` "An active license is required for remote-control sessions on this server" | no licence in force (`try_effective_license_level` is `None`: the one resolver of the agent handshake; a paused, deleted, expired or not-yet-active licence does not count) |
| 503 `0x000B0011` | the paused flag or the licence could not be read (fails closed, never an open session) |

A refused attempt starts nothing, registers nothing and writes no `TerminalOpen` / `VncOpen` /
`DockerExecOpen` audit row (it is a plain handshake answer, like the role refusal). A licensed,
unpaused server behaves as before. NOT exempt: a platform admin passes the role gate as before and
this gate like everyone else (the Total gate of the forensics routes has no exemption either); any
level of licence passes (360, 720, Total), only "no licence" (Free) is refused. With no business
database (dev and tests only) the licence is not enforced, as in `require_total_license`; the
in-memory store's paused flag still is. The codes are in `NOT_A_ROLE_GATE`
(`role_refusal_log_tests.rs`): they are about the server's state, not the caller's role.

Reconciliation note. The ticket text said to reuse "the licence check the service/container control
routes use" and "the existing paused-server refusal". On this branch NEITHER exists: `control_service`,
`control_container` and the prune route check the role only, and the only licence gate of the
remote-action family is the Total gate of the forensics routes (`require_total_license`, 403
`0x000D0032`, text about web log forensics, so unusable here). The gate is therefore new, built on the
resolver and the stored flag the agent handshake already uses; the service / container control and
prune routes are NOT changed by this ticket.

Pins flipped on purpose (`http_characterization_streaming_tests.rs`):
`tunnel_terminal_needs_no_licence_and_ignores_a_paused_server` (VEZHA-48) became
`tunnels_refuse_a_paused_or_unlicensed_server_before_any_session_or_audit_row` (all three routes,
three callers including the platform admin, the three states, no audit open row, and the licensed
unpaused terminal still working); its `PINNED_QUESTIONABLE` entry now says FIXED and lists what is
still open; the watchdog tests that open a terminal on the paused, unlicensed db-01 now first call
`license_db_server`. No snapshot file changed (the matrices run on web-01, which is licensed and
unpaused). Swagger is NOT changed (pin 100751 bytes, sha256 `77007a05...b383`): the document does not
yet name the two new 403s or the 503.

How to REVERT if the owner vetoes: delete the three `require_remote_session_allowed(&state,
server_id).await?;` calls (in `ws_terminal`, `ws_vnc`, `ws_docker_exec`), then the function, its
constant `ERR_REMOTE_SESSION_GATE_UNAVAILABLE` and the two entries in `NOT_A_ROLE_GATE`; restore the
test and the `PINNED_QUESTIONABLE` entry of VEZHA-48 (`git revert` of the VEZHA-146 commit does all
of it), and remove this section.

Still open (not done by this ticket): a session that is already open when the server is paused or
its licence lapses is NOT ended (the watchdog re-checks the role gate only); an ingest mode of
`Ignore` on its own does not refuse; service / container control and prune are not gated.

#### BERSERK stage 2 (VEZHA-146): coverage, owed tests, planted failures

Stage 2 of berserk run 1, group 1 (a dev agent, tests only; no production change). **Measurement** (the method is
described once, under VEZHA-91 below): the surface is `require_remote_session_allowed` (all copies, closures and async
bodies). **Before** (the stage-1 tests: the DB suites named under VEZHA-91, 431 DB tests, plus the plain tier 1530):
lines 24/43, regions 21/45, functions 2/3. **After**: lines 43/43, regions 40/45, functions 3/3.

Tests added (`http_characterization_admin_tests/s2_vezha146.rs`, `http_characterization_streaming_tests/berserk_s2_g1.rs`):

| Test | Tier | What it pins |
|---|---|---|
| `in_memory_a_paused_server_is_refused_an_unpaused_one_passes_and_an_unknown_one_is_404` | plain | the in-memory paused branch, the 404 `0x00030025` |
| `the_unavailable_code_is_the_documented_one` | plain | `ERR_REMOTE_SESSION_GATE_UNAVAILABLE` is `0x000B0011` |
| `the_gate_decides_paused_first_then_licence_and_an_unknown_server_is_404` | DB | the gate called directly: paused+unlicensed answers paused, unpaused+unlicensed `0x000B0010`, licensed passes, licensed+paused paused, an ended licence is no licence, an unknown server 404 `0x00030024` |
| `a_gate_that_cannot_read_the_flag_or_the_licence_answers_503_and_never_passes` | DB | fault injection in the test's own database (a renamed table / column): both lookups answer the fixed 503 for a server that would pass |
| `the_three_tunnels_open_on_a_licensed_unpaused_server_and_a_platform_admin_is_gated_too` | DB | VNC and docker exec success (the stage-1 test pins the terminal only); once web-01 is paused Owner, cluster Admin and platform admin are refused `0x000B000F` on all three routes |
| `a_bad_container_id_keeps_its_400_on_a_paused_unlicensed_server_and_a_wrong_cluster_its_404` | DB | call-site ordering: a bad container id answers its 400 before the gate; a Viewer gets the role refusal, not the gate's text |

Planted failures (the production line was changed on purpose, the test went red, the line was restored):
paused arm of the in-memory gate disabled -> `in_memory_a_paused_server_is_refused...`; paused refusal of the database
gate disabled (`if false && paused`) -> `the_gate_decides_paused_first...`, `the_three_tunnels_open...`, `a_bad_container_id...`;
a failed licence lookup answers `Ok` instead of the 503 -> `a_gate_that_cannot_read...`; docker exec asks the gate before
`validate_container_id` -> `a_bad_container_id_keeps_its_400...`.

**Still owes**: the 5 uncovered regions are the `pool.get().await?` error arm of the gate and the arguments of the two
`warn!` calls of the 503 paths (reported uncovered even with a captured log; not explained); no test that an open session
is ended when the server is paused later (BEHAVIOUR OPEN, see above); swagger text, frontend codes and the platform-admin
exemption question are the owner's. (The gate call removed from the VNC route, run in a later build together with the
mutations of VEZHA-91 and VEZHA-80, turned `the_three_tunnels_open_on_a_licensed_unpaused_server_and_a_platform_admin_is_gated_too` red.)

### Licence assignment: no gap day (VEZHA-76)

**Status of the decision: an ORCHESTRATOR DEFAULT, pending the owner's veto** (BERSERK run 1, rulebook 0.22). The
owner never confirmed the date rule of `POST /api/clusters/{cluster_id}/servers/{server_id}/license-assignments`
(`assign_license_to_server`, `ASSIGN_LICENSE_SQL`). Before this change the statement closed the server's current
assignments with `deactivated_at = CURRENT_DATE` and inserted the new one with `activates_at = CURRENT_DATE + 1`.

What the resolver does (read first, `licence_resolver.rs`): an assignment is out of force as soon as
`deactivated_at IS NOT NULL` (the column is read as a boolean, the date in it is never compared), and a new one is in force
when `activates_at <= today`, today being the database's `CURRENT_DATE`. So the old assignment stopped licensing the
server the moment it was closed and the new one started a day later: the server had NO licence in force for the rest of
that day (the handshake told the agent Ignore with the reason LicenseExpired; since VEZHA-160 the hub holds a stream to
it), and the platform-admin server list showed no active licence.

The default chosen: **the new assignment activates on the database's today.**

| What | Before | Now |
|---|---|---|
| `server_license_assignments.activates_at` of the new row | `CURRENT_DATE + 1` | `CURRENT_DATE` |
| `deactivated_at` of the old rows | `CURRENT_DATE` | `CURRENT_DATE` (unchanged: the resolver reads it as "out of force from now", so the old one is out today, the new one is in today: exactly one in force, no gap day, no overlap day) |
| response `activatesAt` / `isPending` | tomorrow / `true` | today / `false` |
| first assignment (no previous) | in force from tomorrow | in force from today |
| the same licence again | old row closed, new row from tomorrow | old row closed, new row from today |
| ownership checks (VEZHA-73), platform-admin override, audit row (VEZHA-82/194), one statement (VEZHA-67) | | unchanged |
| the server-issue route (`issue_license_to_server`) | closes the old ones with `CURRENT_DATE`, new one from the licence's start date | unchanged (a future start date still leaves a gap: STILL OPEN) |
| swagger | | unchanged (pin 100751 B, sha256 `77007a05ba15c09d9203703e42efdc8c359c90554d1b4cf170c16faa8dccb383`) |

The VEZHA-160 consequence is CLOSED for this route: a server re-licensed through the web API is no longer told Ignore
for the day (the next policy refresh, at most 30 s later, tells the agent the new licence).

Where: `ASSIGN_LICENSE_SQL` in `main.rs`, the one `CURRENT_DATE` of its `new_assignment` step (and its doc comment).

**Pins flipped deliberately** (all pins that showed the gap): in `http_characterization_clusters_tests.rs`,
`the_one_statement_keeps_the_dates_history_and_other_servers_of_the_old_route` (the new row's `activatesAt` is today in
the four places it was tomorrow, `isPending` `true` -> `false` twice, the "closed pending row" lookup now reads
`activates_at = CURRENT_DATE`); in `datetime_tests.rs`, `check_licence_labels_in` (the assignment made from the web:
`activatesAt` today, `isPending` false, in every zone); the snapshots `clusters_servers/assign_license_as_owner.snap` and
`clusters_servers/assign_a_licence_of_another_customer_as_platform_admin_is_accepted.snap` (`isPending` `true` ->
`false`; `activatesAt` is normalised to `<date>`, so the date itself is pinned by the database tests). The snapshot probe
"ACTIVE assignments of server web" counts pending rows too and still reads 1 -> 1.

**New tests** (`http_characterization_clusters_tests.rs`): plain tier
`the_new_assignment_activates_today_and_the_old_ones_close_today` (source pin of the statement); database tier
`a_reassignment_leaves_exactly_one_licence_in_force_today_and_tomorrow` (A -> B -> A -> B by an owner, an Admin and a
platform admin: after each, exactly one assignment in force on `CURRENT_DATE` and on `CURRENT_DATE + 1`, and the
resolver (`load_licence_of_server`, judged by the database's date) returns the new licence's level and expiry at once;
database dates only, no wall clock) and `a_first_assignment_and_the_same_licence_again_leave_one_licence_in_force` (no
previous assignment, the same licence twice, a foreign licence still refused).

**How to revert** (if the owner vetoes): in `ASSIGN_LICENSE_SQL` put `CURRENT_DATE + 1` back in the `new_assignment`
insert (the one-day gap returns), flip the pins and the two snapshots above back (tomorrow, `isPending` true), delete
the two database tests and the plain source pin, and remove this section (`git revert` of the VEZHA-76 commit does all
of it). If the owner wants the gap closed differently (for example keep the old assignment in force until the new one
begins), the new assignment would keep `CURRENT_DATE + 1` and the release would have to be deferred, which needs an
`ends_at` column or a scheduled release: a migration, not done here.

**Owing** (berserk, settled by the orchestrator): a test for the midnight rollover itself (the database tests read the
date and would fail only if it moved during the call, like their siblings); a planted failure of the new tests; the same
fix for the server-issue route with a future start date.

#### BERSERK stage 2: coverage and planted failures of the assignment date (VEZHA-76)

Stage 2 of BERSERK RUN 1 (group 2). The change is one token of `ASSIGN_LICENSE_SQL` (a constant:
no line of it is instrumented), so the measured surface is the assign handler that runs it and
the measure that matters is the planted failures. Method as under VEZHA-164 (lines and LLVM
regions, branches not measured):

| | lines | regions | functions |
|---|---|---|---|
| before this stage | 24/24 | 50/51 | 6/6 |
| after | 24/24 | 50/51 | 6/6 |

* Added (`berserk_s2g2_tests.rs`, DB tier): `a_licence_assigned_today_licenses_from_today_by_its_own_start_and_end_dates`
  (the expiry side the first run owed: a licence whose last valid day is today licenses at once
  and the resolver reports today as the expiry; one that ended yesterday or starts tomorrow is
  assigned with 201 and licenses nothing; one that starts today licenses at once; the row is
  written with the database's `CURRENT_DATE`, the previous one is closed, nothing else is left
  open) and `issuing_a_licence_that_starts_later_still_leaves_the_server_unlicensed_until_its_start_day`
  (pins what `issue_license_to_server` does TODAY: the new assignment begins on the licence's start
  day, so a future start is a gap: an owner note kept visible, not a wish; the test changes with
  the statement if the owner closes the gap).
* Planted failures (throwaway run-time switches, removed): `76_plus1` (`CURRENT_DATE + 1` back in
  `new_assignment`) -> `a_first_assignment_and_the_same_licence_again_leave_one_licence_in_force`,
  `a_reassignment_leaves_exactly_one_licence_in_force_today_and_tomorrow`,
  `the_one_statement_keeps_the_dates_history_and_other_servers_of_the_old_route` and the new
  `a_licence_assigned_today_...` red (the plain source pin was not exercised: the mutation was
  made at the route's call site, the constant stayed as written). `76_closetomorrow` (the old
  assignment closed with `CURRENT_DATE + 1`) -> ONLY `the_one_statement_keeps_the_dates_...` red: a
  single point (the resolver reads `deactivated_at IS NOT NULL` with no date comparison, so the
  other tests cannot see the date).
* No production change.
* STILL OWES: a midnight-rollover guard (the new tests read the database's date in separate
  statements: a run that crosses the database's midnight can flake); the other DB suites that call
  the assign route for status codes (`vezha77`, `vezha82`, role-refusal) were not re-run; whether a
  UI or report that shows `deactivated_at` as an end date now reads "ends today" is unchecked;
  the cross-replica race (two sessions can leave two open assignments) is unchanged; one LLVM
  region of the handler is uncovered and was not analysed.

### VEZHA-75 BERSERK: `onlineServers` of the cluster stats is the connected, unpaused agents

**Status of the decision: an ORCHESTRATOR DEFAULT, pending the owner's veto** (BERSERK run 1, rulebook 0.22). The
owner never confirmed what "online" means for the cluster stats.

What the default does. `GET /api/clusters/{id}/stats` (`get_cluster_stats`, main.rs) counts in `onlineServers` the
servers of the cluster whose agent stream is registered in the hub right now (`AgentHub::is_online`, the notion the
`agent connected` checks of the service and container routes use) AND whose `servers.platform_paused` is false. A
paused server never counts, connected or not. The answer does not look at the metrics database or at `last_seen_at`
and does not depend on whether a metrics database exists: the same hub state gives the same answer in both modes.
`totalServers`, `activeIncidents` and `unacknowledgedIncidents` are unchanged. The in-memory store has no stats route
(`no database`, 500 `0x0004001B`), so there is no third path.

Before this change: with a metrics database the count was the distinct servers with a metric sample newer than the
cluster's `offline_threshold_seconds` (db-01, paused and ingest-ignored, counted: 2); without one, or when that query
failed, it was the servers whose `last_seen_at` was newer than the threshold (1). The two answers differed for the same
cluster, and a paused server counted. `offline_threshold_seconds` no longer plays a part in this count (it stays a stored cluster
setting; this change does not touch other readers of it).

Pins flipped on purpose: the snapshots `stats_as_viewer` (1 -> 0) and
`stats_counts_servers_online_from_the_metrics_database` (2 -> 0) in `snapshots/clusters_servers/`: no agent is
connected in the characterization matrix, so both read 0; the `PINNED_QUESTIONABLE` entry of VEZHA-75 in
`http_characterization_clusters_tests.rs` now says FIXED and keeps only the metrics-routes owner note. New tests there:
`online_servers_is_the_connected_unpaused_agents_with_or_without_a_metrics_database` (nothing connected, connected,
paused-and-connected, connected in another cluster, un-paused, paused while connected, disconnected; run in both modes
and compared) and `the_other_stats_fields_do_not_depend_on_the_connected_agents`. Swagger is NOT changed (pin 100751
bytes, sha256 `77007a05...b383`): the document only says `integer` for the field.

Owner note, NOT changed: with a business database but no metrics database the metrics routes (`metrics-range`,
`historical-metrics`) keep answering 200 with an empty body instead of a clear error. That answer is pinned and left as
it is until the owner decides; the metrics routes with a metrics database are untouched.

Not changed on purpose: the platform-admin dashboard snapshot (`build_admin_dashboard_snapshot_db`, the `dashboard`
stream) has its own `onlineServers`: distinct servers with a metric sample in the last 120 s from the metrics database,
and a constant 0 without one and in memory. It is another route and another count (platform wide, not per cluster) and
still has the metrics-database dependence this ticket removed from the cluster stats; the streaming snapshot
`dashboard_with_a_metrics_database_counts_online_servers` pins it. Whether it should adopt the same definition is
open.

How to REVERT if the owner vetoes: restore the block that `git show <VEZHA-75 commit>` replaced in `get_cluster_stats`
(the metric-sample count with the `last_seen_at` fallback), set the two snapshots back to 2 and 1, restore the
`PINNED_QUESTIONABLE` entry, delete the two tests and this section (`git revert` of the VEZHA-75 commit does all of it).
If the owner wants a different definition (for example "a stream registered OR a sample within the threshold"), only the
loop in `get_cluster_stats` and the expected series of the first test change.

**Owing** (berserk, settled by the orchestrator): a planted failure of the new tests (the old code fails the first one
at the first reading, 0 expected against 1 or 2, but it was not run); a test of the metrics database being unreachable
(the answer no longer reads it, so none is needed, but none proves it); the platform-admin dashboard decision above.

#### BERSERK stage 2: coverage and planted failures of the online count (VEZHA-75)

Stage 2 of BERSERK RUN 1 (group 2). Written surface: the online-count block of `get_cluster_stats`
(9 instrumented lines). Method as under VEZHA-164 (lines and LLVM regions, branches not measured).

| | lines | regions | functions |
|---|---|---|---|
| before this stage | 8/9 | 11/15 | 1/2 |
| after (measured) | 8/9 | 11/15 | 1/2 |

The uncovered line is the `map_err` closure of the server-list statement. The test added for it
(`stats_are_a_500_and_never_a_made_up_count_when_the_server_list_cannot_be_read`, DB tier: the
column the list reads is renamed, the route answers 500 with the fixed database text, no
`onlineServers`, no SQL) was written AFTER the coverage run and was not re-measured: the line
count above is the measured one, 9/9 is expected, not claimed.

* Planted failures (throwaway run-time switches, removed): `75_paused` (a paused server counted)
  -> `online_servers_is_the_connected_unpaused_agents_with_or_without_a_metrics_database` red;
  `75_never` (always 0) and `75_always` (every unpaused server counted, connected or not) -> that
  test and `the_other_stats_fields_do_not_depend_on_the_connected_agents` red. The owed plant
  against the OLD metric-based code was not made (the old code was not restored): the three
  mutants above stand for "the hub is the only source" and "a pause removes the server".
* No production change.
* STILL OWES: stats with the metrics database down; the platform-admin dashboard snapshot's own
  `onlineServers` (decision); the swagger text of the field; the metrics and streaming suites
  outside the filters were not re-run.

### VEZHA-70 BERSERK: cluster invitations are accepted at sign-in, duplicates are refused

**Decision, an ORCHESTRATOR DEFAULT of the berserk run, PENDING THE OWNER'S VETO** (rulebook 0.22; reversible, see "How
to revert"): the invitation feature is **unfinished, not removed**, so it is implemented. Before this change an invitation
(`POST /api/clusters/{id}/members` with an address that has no account) was stored and then lived for ever: nothing turned
it into a membership, and the same invitation could be stored again and again (the duplicate code `0x00020016` could not
fire, the table had no unique index).

**Acceptance** (`accept_pending_invitations` and `ACCEPT_PENDING_INVITATIONS_SQL` in `main.rs`, called by
`ensure_oidc_user_db`; BERSERK stage 2 moved the call: it runs at PROVISIONING (a user created by the request, whichever
request it is) and at SIGN-IN (the four routes that hand out tokens: `/api/auth/login`, `/oidc-exchange`, `/refresh`,
`/refresh-cookie`), not on every authenticated request any more, see "BERSERK stage 2" below):

* **The `email_verified` rule (security).** Only when the identity provider asserts `email_verified = true` for the token
  (userinfo claim `email_verified`: the JSON boolean `true`, or the string `"true"` which some providers send; read by
  `deserialize_email_verified`). An absent, `false`, `null`, numeric, array or any other value is **not verified: nothing
  is accepted, nothing fails, the invitation stays pending** and is taken at the first later SIGN-IN that carries a
  verified claim. Without this rule anybody who registers an address they do not own would inherit that address's
  invitations. In the in-memory mode (no database) there are no invitations.
* **Who.** The match is the token's e-mail, lower-cased, against `lower(cluster_invitations.email)`. A **blocked or
  deleted** account never accepts (checked in Rust and again inside the statement). Only the grantable roles `Admin`,
  `Manager`, `Viewer` are accepted, so no invitation can ever create an Owner (an invitation row that records any other
  role is left alone, pending).
* **One statement, idempotent.** A single data-modifying CTE: `me` (the live account) -> `pending` (one row per cluster)
  -> `granted` (`INSERT INTO cluster_members ... ON CONFLICT (cluster_id, user_id) DO UPDATE`, the role becomes the
  HIGHER of the existing and the invited one, never a downgrade; Owner 1, Admin 2, Manager 3, Viewer 4) -> `consumed`
  (the matching invitations are DELETED: the table has no state column, so "consumed" means removed). All or nothing, and
  safe against parallel sign-ins (the `(cluster_id, user_id)` key makes the second accept an update of the same row).
* **It never fails the sign-in.** Any database error is logged at `warn` with the user id and the SQLSTATE only (never the
  address, never the server's message) and the sign-in goes on; the invitation stays pending.
* The accepted memberships are mirrored into `store.cluster_members` (as `add_cluster_member` does).

**Duplicates.** `idx_cluster_invitations_cluster_email`, a UNIQUE index on `(cluster_id, lower(email))`, is created in
`BUSINESS_SCHEMA_SQL` (idempotent) AFTER the one data fix of this change: a `DO` block that first deletes, from
`cluster_invitations`, every row that repeats a `(cluster_id, lower(email))` of an OLDER row (the oldest `created_at`, then
the lowest `id`, is kept; because the index is on `lower(email)` the dedupe covers case variants too, otherwise the index
could not be built), then creates the index. The block runs inside an `EXCEPTION WHEN OTHERS` handler: if anything fails
(for example another start-up creating the index at the same moment) the block rolls back as a whole, a `WARNING` is
raised and the start-up goes on, so **it never fails the start-up**; a second run finds nothing to delete. A plain index
`idx_cluster_invitations_email (lower(email))` keeps the lookup of the acceptance statement cheap (it runs at
provisioning and at sign-in, not on every request). No other data is changed. The route already turned a unique violation (23505) into
`409 0x00020016 "invitation already pending for this email"`; with the index it now fires (same cluster, the address in
any case, any role). Inviting an address that already has an account still adds the member directly (as before); the same
address may be invited into another cluster.

The "cannot grant a role higher than own" branches `0x00020014`, `0x0002002B`, `0x00020043` are unchanged and still
unreachable (owner note: kept, not deleted here).

**Pins flipped deliberately** (`http_characterization_clusters_tests.rs`): (1) the `PINNED_QUESTIONABLE` entry
`an_invitation_is_never_accepted_when_the_invited_person_signs_in` is removed, and its test of the same name (which
pinned "no membership appeared, the invitation is still pending") is replaced by
`a_pending_invitation_becomes_a_membership_at_the_first_verified_sign_in` in `http_characterization_clusters_tests/vezha70.rs`;
(2) in the dead-branches entry `0x00020016` leaves the unreachable list; (3) the case
`add_member_duplicate_invitation_is_accepted` is renamed `add_member_duplicate_invitation_is_a_conflict` and its snapshot
`snapshots/clusters_servers/add_member_duplicate_invitation_is_a_conflict.snap` now records `409 0x00020016` and
`invitations of cluster A: 1 -> 1` (was `200 {"invited": true}` and `1 -> 2`); (4) the "70 (invitations)" mention in the
tracker comment of that list. The OIDC stub (`oidc_stub.rs`) gained `TokenSpec::email_verified(bool)` /
`email_verified_raw(Value)` (the default token carries NO claim, i.e. unverified) and echoes the claim from userinfo. No
swagger, proto, route or response shape changed.

**New tests** (`vezha70.rs`): plain `the_email_verified_claim_is_true_only_for_a_true_assertion`; database tier
`a_pending_invitation_becomes_a_membership_at_the_first_verified_sign_in`,
`an_email_the_provider_does_not_assert_as_verified_accepts_nothing` (absent, false, null, "false", 1, [true]; then the
string "true" accepts), `an_existing_membership_keeps_the_higher_role_and_the_email_matches_in_any_case` (upper-case
address; no downgrade; upgrade; an Owner invitation is never turned into anything), `a_blocked_or_deleted_user_never_accepts`,
`parallel_first_sign_ins_accept_once` (8 parallel first sign-ins, 3 clusters, one row each),
`a_failing_acceptance_never_fails_the_sign_in` (planted failure: a `NOT VALID` check constraint that refuses the insert;
the sign-in answers 200 and the invitation stays; after the constraint is dropped the next request accepts),
`a_duplicate_pending_invitation_is_refused_in_any_case`,
`the_startup_schema_dedupes_keeping_the_oldest_and_is_idempotent` (drops the index, plants duplicates in three cases, runs
`BUSINESS_SCHEMA_SQL` twice: the oldest stays, the index exists, no failure).

**How to revert** (if the owner vetoes): in `ensure_oidc_user_db` remove the two `accept_pending_invitations` calls (and
the function, the SQL constant, `OidcUserSync::accepted_invitations`, the `email_verified` claim field and its
deserializer); remove the `DO` block of VEZHA-70 and the two indexes from `BUSINESS_SCHEMA_SQL` (an existing database
keeps the two indexes until `DROP INDEX idx_cluster_invitations_cluster_email, idx_cluster_invitations_email;` is run by
hand, and the DELETED duplicate rows are not restored: the dedupe is a one-way data fix); put the `PINNED_QUESTIONABLE`
entry, the old test, the old case name and its snapshot back; remove `vezha70.rs` and this section. `git revert` of the
VEZHA-70 commit does the code and tests; the index and the deleted duplicates need the manual statement above on a
database that already started with the change.

**Owing** (berserk, settled by the orchestrator): see the dev report of the run (untested branches, the owner's veto).

#### VEZHA-70 BERSERK stage 2 (coverage and the owed tests)

**The per-request cost is gone (production change, the debt item).** `ensure_oidc_user_for_access_token` takes an
`InvitationAcceptance`: `AtSignIn` for the four token routes (login, code exchange, refresh, refresh by cookie),
`Skip` for the ordinary authenticated request (`require_user_from_token`, `require_user_allowing_paused`).
`ensure_oidc_user_db` accepts, for an EXISTING user, only on `AtSignIn`; a user PROVISIONED by the request (a new one, or
one taken from the legacy tables) takes the invitations whichever request created it. Effect: one statement less on every
authenticated request; the statement runs at most once per token lifetime (the SPA refreshes about every 5 minutes) per
user. Behaviour that changed on purpose: an existing person who is invited while signed in sees the membership at the
next token refresh, not at the next request (at most one access-token lifetime later). The swagger is unchanged (no
route, no shape). To revert: pass `AtSignIn` at the two request sites (or drop the `acceptance` test in
`ensure_oidc_user_db`).

**Coverage of the written surface** (llvm-cov source based, `cargo llvm-cov test` over the tests whose names match
`vezha70 auth_ nats_auth jwks audience in_memory_standing in_memory_mode keyed nats_keyed`, the DB cases included, 4
threads; the surface = the lines `git blame` attributes to the two VEZHA-70 commits `ba07ac98` and `62f7c5a4`: 47
instrumented lines). Regions stand for branches (stable `llvm-cov` has no branch counters). Before (stage 1 tree
`7286d2dd`): lines 43/47 (91.5%), regions 37/42 (88.1%), functions 6/7. After (this change, same surface): lines 42/46
(91.3%), regions 33/38 (86.8%), functions 6/7; the written surface PLUS the move (`5bf5859a`) is lines 74/78 (94.9%),
regions 72/81 (88.9%), functions 6/7. The percentages did not rise because the uncovered remainder is the argument lines of
the `warn!` of the failing acceptance (`sqlstate = err.code()...` and the closure inside it): the log-capture test
`a_failing_acceptance_never_fails_the_sign_in` asserts the line (user id, SQLSTATE 23514, no address, no server message)
and passes, yet the report shows those argument lines (and the closure) uncovered; the cause is not found in the time of
the stage (it looks like an instrumentation artefact of the `tracing` macro and was not proven). The 100% floor of
rulebook 702.1 is therefore NOT claimed.

**Tests added** (`http_characterization_clusters_tests/vezha70.rs`, database tier): `an_ordinary_request_accepts_nothing_and_every_token_route_accepts`
(three ordinary requests of an existing user take nothing; each of the four token routes takes the invitation; the
membership is live for the next request), `a_sign_in_without_a_verified_email_leaves_the_invitation_for_a_verified_one`
(all four routes, unverified), `a_legacy_user_provisioned_at_a_request_takes_the_invitation` (the legacy-table path, the
tables are made in the test's own database); the log-capture assertion of `a_failing_acceptance_never_fails_the_sign_in`
(warn without the address); the existing tests keep their behaviour, their helper `sign_in` is now a real sign-in (the
refresh route) and `request_with` is the former bearer request (provisioning). All 11 `vezha70` tests green.

**Planted failures (production mutated, test red, mutation reverted):** (1) `ensure_oidc_user_db` accepts whatever the
kind (the old per-request behaviour): `an_ordinary_request_accepts_nothing_and_every_token_route_accepts` fails at the
"takes nothing" assertion. (2) the existing user never accepts at sign-in (the `AtSignIn` test made false): nine of the
`vezha70` database tests fail, among them `an_ordinary_request_accepts_nothing_and_every_token_route_accepts`,
`a_sign_in_without_a_verified_email_leaves_the_invitation_for_a_verified_one` and
`an_email_the_provider_does_not_assert_as_verified_accepts_nothing`. (3) the provisioning path does not accept (the
brand-new and the legacy user): `a_pending_invitation_becomes_a_membership_at_the_first_verified_sign_in`,
`a_legacy_user_provisioned_at_a_request_takes_the_invitation` and `parallel_first_sign_ins_accept_once` fail.

**STILL OWING (VEZHA-70):** the `WARNING` branch of the start-up `DO` block (a concurrent start-up) has no test; the
in-memory path has no invitations (nothing to test); the argument lines of the failing-acceptance `warn!` show uncovered
(see above, unexplained); `exec_vezha71/sql` helper drift between `vezha70.rs` and `vezha77.rs` is untouched; the
dedupe stays one-way (reverting the code leaves both indexes); the 100% floor is not reached; no QA/TL review.

### VEZHA-55 BERSERK: auth hardening (fail-closed standing, audience, JWKS lifetime, userinfo trust)

**Status of the four decisions: ORCHESTRATOR DEFAULTS, pending the owner's veto** (BERSERK run 1, rulebook 0.22; the
owner never decided the four items of the ticket). Each is reversible; the way back is stated per item.

| # | Decision | Before | Now | How to revert |
|---|---|---|---|---|
| 1 | `reject_if_blocked_or_deleted` (and `reject_if_blocked_deleted_or_paused`, `require_user_allowing_paused`, the watchdog read: all go through `read_account_standing`) fails CLOSED | a DB error was already a 503 `0x00010028` since VEZHA-96; the in-memory mode (no business DB) passed whoever the user was | the in-memory mode asks the store (`in_memory_account_standing`): deleted 403 `0x00010016`, blocked 403 `0x00010017`, platform-paused non-admin 403 `0x00010029` under `PausedRule::Refuse` (the same codes as the database); a user the store does not hold gets the fixed 503 `0x00010028` ("account status temporarily unavailable", no cause in the body) | make the no-database branch of `read_account_standing` pass again (before VEZHA-55 it returned `AccountRow::NoDatabase`, which passed) |
| 2 | `verify_admin_role` validates the audience when `OIDC_AUDIENCE` is set | `aud` was never looked at | with `OIDC_AUDIENCE=a,b` (comma-separated, blanks dropped) a token elevates only when `aud` (a string, or a list holding it) is one of them OR `azp` is one of them; a token for none gets `AdminVerdict::NoClaim` (not elevated, NOTHING written: a token of another client of the realm must not demote a stored admin); a bad signature is still `NotAdmin`; it never grants authentication (the userinfo endpoint still decides that). Unset: nothing changes, and ONE warn at startup says the audience is not checked | unset `OIDC_AUDIENCE` |
| 3 | JWKS cache lifetime | `JWKS_CACHE_TTL` = 1 h | default 300 s, `OIDC_JWKS_TTL_SECONDS` clamps to 60..3600 (an unparsable value = the default, with a warn); an unknown kid still forces a refetch, but at most `JWKS_UNKNOWN_KID_BURST` (8) times per `JWKS_UNKNOWN_KID_WINDOW` (60 s) per process; past it the token is `Unknown` (not elevated, nothing written) with no call to the IdP; a stale or never-fetched cache is still refetched on every request that needs it (unchanged) | `OIDC_JWKS_TTL_SECONDS=3600` restores the old lifetime; the burst is a constant (raise it) |
| 4 | Authentication delegated to the userinfo endpoint | the IdP's answer is trusted for identity | UNCHANGED, documented (the owner note below) | n/a |

**New environment variables (not added to `stack/`, which is owner-only; the owner adds them to `stack.env` if wanted):**
`OIDC_AUDIENCE` (optional, comma-separated; unset = audience not checked) and `OIDC_JWKS_TTL_SECONDS` (optional, whole
seconds, default 300, clamped to 60..3600). Both are read by `OidcSettings::from_lookup`. With both unset the only changes
of behaviour are the 300 s lifetime (was 1 h), the unknown-kid budget, and decision 1.

**Owner note, decision 4 (userinfo trust):** `fetch_oidc_profile` asks the IdP's userinfo endpoint who the bearer is; a
401/403 from it is a 401, and whatever it vouches for is authenticated as an ordinary user. So the IdP is TRUSTED for
identity (e-mail, subject, name): if the userinfo endpoint is compromised or answers for a token it should not, that
person is signed in as an ordinary user. Only the admin role is verified locally (signature against the cached JWKS,
issuer, expiry, role, and the audience when configured); the local verifier can deny admin, never grant authentication.
The test `app_verifier_denies_admin_even_if_the_idp_vouches_for_a_forged_token` pins this. Moving authentication to local
validation (decode the token for identity too) is a design change and is not done here.

**Pins changed on purpose:**

| Pin | Where | Was | Now |
|---|---|---|---|
| `no_business_database_means_no_status_lookup` | `auth_db_outage_tests.rs` | the in-memory check passed for any user (fail open) | `in_memory_standing_comes_from_the_store_and_fails_closed_without_it` (+ `in_memory_mode_refuses_blocked_deleted_and_paused_users_through_the_router`) |
| `verifier_keeps_trusting_a_cached_key_after_it_is_withdrawn` | `auth_tests.rs` | a withdrawn key kept verifying for up to 1 h | `verifier_stops_trusting_a_withdrawn_key_once_the_cache_lifetime_is_over`: still verifies at 299 s, gone after 301 s (the cache's injectable clock, `JwksClock::advance`; nothing sleeps) |

New tests: `jwks_ttl_setting_is_clamped_and_defaults`, `jwks_cache_obeys_the_configured_lifetime`,
`unknown_kid_flood_is_rate_limited_and_a_rotation_still_works_later`, `audience_unset_checks_nothing`,
`audience_set_elevates_only_a_matching_aud_or_azp` (all in `auth_tests.rs`). `TokenSpec::aud` / `azp` in `oidc_stub.rs`
set or (with `Value::Null`) omit the claims. The swagger is unchanged (pin 100751 B, sha256
`77007a05ba15c09d9203703e42efdc8c359c90554d1b4cf170c16faa8dccb383`): no documented answer changed (the in-memory 503 is the
same fixed answer the database mode already documents).

**Owing** (berserk, settled by the orchestrator): a router-level test of `OIDC_AUDIENCE` (admin route 403 for a wrong
audience, 200 for a right one, `/api/auth/me` for both); a log-capture test of the single startup warn and of the unparsable
`OIDC_JWKS_TTL_SECONDS` warn; a test of the watchdog in the in-memory mode with a user the store does not hold (503, kept
until the unanswered-tick limit); a planted failure for each new test; the unknown-kid refusal says "JWKS unavailable" in
the (throttled) admin-unverified warn, wording not refined; comments elsewhere that still say "hourly" (the `OidcConfig`
cache field, the module header of `auth_admin_sync_tests.rs`).

#### VEZHA-55 BERSERK stage 2 (coverage and the owed tests)

**Coverage of the written surface** (llvm-cov source based, the filter set of the VEZHA-70 stage-2 note; the surface = the
239 lines of `main.rs` that `git blame` attributes to `08c1f743` and `fadcf1c2`: 122 instrumented lines, 143 regions, 18
functions). Before (`7286d2dd`): lines 119/122 (97.5%), regions 140/143 (97.9%), functions 18/18. After: lines 119/122
(97.5%), regions 140/143 (97.9%), functions 18/18. The unit tests of the dev run already walked every function of the
surface; what this stage adds is the ROUTER level, the logs and the planted failures, which a line count does not show. The
three lines still reported uncovered are the message lines of two `warn!` macros (the startup "OIDC_AUDIENCE is not set"
and the in-memory standing refusal) that the new log-capture tests assert and pass (the same artefact as in VEZHA-70: the
report marks the argument lines of a `tracing` macro; not proven). The 100% floor of rulebook 702.1 is therefore not
claimed.

**Tests added** (`src/auth_audience_tests.rs`, plain tier, no database; green):
`the_admin_route_follows_the_configured_audience` (the real router, in-memory mode: `GET /api/platform-admin/users` is 200 for
an `aud` string, an `aud` list and an `azp` alone, 403 `0x00080038` for another client's token, for no `aud`/`azp` and for a
list without a match; `/api/auth/me` says the same; an ordinary route answers in every case: the audience never decides
authentication), `a_token_of_another_client_never_demotes_a_stored_administrator` (a wrong-audience token is not elevated
for its request and does not write the stored flag: the next right-audience token is an administrator again and the store
mirror still says so),
`the_startup_warns_once_that_the_audience_is_not_checked_and_only_then` (log capture: one warn when unset or blank, none
when set), `an_unparsable_jwks_lifetime_is_the_default_and_is_logged` (log capture: `abc`, `1.5`, `-5`, `3600s` default +
one warn; empty is silent; `120` is silent),
`the_in_memory_standing_that_cannot_answer_is_logged_and_refused` (log capture: the user id, the fixed 503).

**Planted failures** (production mutated in a scratch copy, tests red, mutation not kept): `token_audience_matches` always
true: `auth_audience_tests::the_admin_route_follows_the_configured_audience`,
`auth_tests::audience_set_elevates_only_a_matching_aud_or_azp` and
`a_token_of_another_client_never_demotes_a_stored_administrator` (the last one proved too weak at first: a later right token
re-wrote the flag; it now reads the stored flag BEFORE that token); a wrong audience answering `NotAdmin` instead of
`NoClaim` (a demotion): `a_token_of_another_client_never_demotes_a_stored_administrator` fails at the stored flag; the
startup warn removed: `the_startup_warns_once_that_the_audience_is_not_checked_and_only_then` fails.

**STILL OWING (VEZHA-55):** an in-memory watchdog test for an unknown user; a DB-tier test of fail-closed standing with a
dead pool (the VEZHA-96 tests cover it); an unknown-kid refusal with a failed refetch inside the window; the wording of the
unknown-kid refusal; the stale "hourly expiry" header of `auth_admin_sync_tests.rs`; the burst constant (8 per 60 s); no
QA/TL review.

### VEZHA-210 BERSERK: NATS command and tunnel messages are signed, the NATS connection takes credentials and TLS

**Status: ORCHESTRATOR DEFAULT, pending the owner's veto** (BERSERK run 1, rulebook 0.22). The ticket asked for NATS
authentication, per-subject permissions, TLS and optional message signing. The NATS server configuration and `stack/`
are owner-only, so this run does the CODE half: signed messages (the application's own trust boundary, which holds
whatever the server does) and the client side of credentials and TLS. The server half is OWNER WORK, listed below.

**What changed (code: `nats_auth.rs` and the publish and handle sites).** Every message on the command and tunnel subjects
travels in an envelope, and the receivers verify it:

| Direction | Subjects | Signed by | Verified by |
|---|---|---|---|
| business API to ingress | `vezha.cmd.<server>`, `vezha.tunnel.<server>.to-agent.<session>.<kind>` (start, stop, data, resize), `vezha.config.<server>` | `execute_command_via_nats`, the agent upgrade publish, the terminal / VNC / docker-exec relays of `main.rs`, `push_collection_config` | `handle_nats_command`, `handle_nats_tunnel` (so `dispatch_tunnel_action`), `run_nats_config_sub` |
| ingress to business API | the reply on the command inbox, `vezha.tunnel-out.<session>.<kind>.<server>` (stream data and the `closed` / `ended` events) | `handle_nats_command`, `relay_tunnel_to_nats`, `publish_closed_batch` | `execute_command_via_nats`, the two `tunnel-out` loops of `main.rs` |

Envelope: `"VZN1" | timestamp u64 BE (ms) | nonce 16 random bytes | mac 32 | payload` (60 bytes of overhead),
`mac = HMAC-SHA256(NATS_MESSAGE_KEY, "vezha-nats-v1\0" | len(subject) u32 BE | subject | timestamp | nonce | payload)`.
The subject is inside the MAC, so a message cannot be moved to another agent, session or direction.

Verification, in this order, the first failure drops the message (ONE warn per 60 s with the count of those suppressed,
naming the reason and a cut subject, never the payload or the key): a complete envelope with the magic (`unsigned`); the
MAC verifies, constant time (`Mac::verify_slice`) (`bad signature`: wrong key, altered payload, subject, timestamp or
nonce); the timestamp is within 60 s of the receiver's clock, either side (`stale`); the nonce was not seen (`replayed`).
Only a message whose MAC VERIFIED reaches the replay memory, so forged traffic evicts nothing. The memory holds at most
16 384 nonces; when it is full the oldest is evicted AND its timestamp becomes a low-water mark: a message dated at or
before it is refused as stale. A full memory therefore never accepts a replay, at the price of refusing an old message
under overload. Sender timestamps are strictly increasing per process. A forged or unsigned reply on a command inbox does
not end the wait: the sender goes on waiting (up to the same 30 s) for the real answer.

Not changed: the 30 s command timeout, the NATS publish bounds, the tunnel frame limits (the envelope adds 60 bytes to
a message: a frame within 60 bytes of the NATS server's `max_payload` (1 MiB by default) would now exceed it, so the owner
checks the server's limit), the VEZHA-174 session ownership checks, the VEZHA-200/249 generation checks and `closed`
events (they run AFTER verification, on the payload). `vezha.telemetry.accepted` and the alert and notification subjects are
not command or tunnel subjects and stay unsigned (owing, below). The swagger and the proto are unchanged (pin 100751 B,
sha256 `77007a05ba15c09d9203703e42efdc8c359c90554d1b4cf170c16faa8dccb383`). No crate was added (`hmac`, `sha2`, `rand`,
`base64` and `hex` were direct dependencies already; `Cargo.lock` is unchanged).

**New environment variables** (read through `AppConfig` / `NatsSettings::from_lookup`; none is added to `stack/`):

| Variable | Default | Meaning |
|---|---|---|
| `NATS_MESSAGE_KEY` | unset | the shared secret of the signed messages, at least 32 bytes after decoding, hex (preferred when all characters are hex digits) or base64 (standard or URL-safe, padded or not). The SAME value on every backend (business API, ingress, ...). Unset: behaviour unchanged and ONE startup warn says NATS messages are not authenticated. Set: the receivers fail closed (an unsigned message is dropped). A short or undecodable key fails the startup (the error never repeats the value) |
| `NATS_REQUIRE_SIGNED` | false | `true` or `1` makes a missing `NATS_MESSAGE_KEY` a startup failure ("NATS_REQUIRE_SIGNED is on but NATS_MESSAGE_KEY is not set"); an unrecognised value is an error (a typo must not switch it off) |
| `NATS_USER` and `NATS_PASSWORD` | unset | user and password for the NATS server (both or neither) |
| `NATS_TOKEN` | unset | a token |
| `NATS_CREDS_FILE` | unset | a `.creds` file (JWT and nkey) |
| `NATS_TLS_CA_FILE` | unset | an extra root certificate (PEM) the server certificate is checked against |
| `NATS_TLS_REQUIRED` | false | `true` requires TLS; a `tls://` scheme in `NATS_URL` requires it too |

At most one of user and password, token, creds file (more than one is a startup error). Credentials never appear in a log
line, in an error or in a `Debug` of the settings; the logged `NATS_URL` has its user info stripped (this closes the
"NATS_URL with credentials would be logged" owner note), also in the connect failure and retry lines.

**Mixed deployments.** All backends must agree: a node with the key drops the plain messages of a node without it, and a
node without the key does not understand the signed ones. Roll out in two steps: deploy with the key unset (nothing
changes), then set the key on all nodes together.

**OWNER WORK (NOT done here: `stack/`, the NATS server configuration and DEPLOY.md are owner-only):**
1. NATS server authentication: a user (or NKey or creds) per service: business API, ingress, alert evaluator, notifications.
2. Per-subject permissions on the server: only the business-API user may PUBLISH `vezha.cmd.>`, `vezha.config.>` and
   `vezha.tunnel.>` and SUBSCRIBE `vezha.tunnel-out.>`; only the ingress user may SUBSCRIBE `vezha.cmd.>`, `vezha.config.>`,
   `vezha.tunnel.>` and PUBLISH `vezha.tunnel-out.>` and `_INBOX.>`; the alert evaluator and the notification users only
   their own subjects (`vezha.telemetry.accepted`, `vezha.incident.*`, `vezha.notification.*`, the rules-changed subject).
3. TLS on the NATS port (server certificate, a CA the backends trust through `NATS_TLS_CA_FILE`), then `tls://` URLs.
4. `stack.yml`, `stack.env` and `DEPLOY.md`: generate `NATS_MESSAGE_KEY` (for example 32 random bytes in hex) as a secret
   shared by the backends, the per-service NATS credentials, the TLS files and the matching environment; check that the
   server's `max_payload` leaves room for the 60 byte envelope.
5. Decide whether `NATS_REQUIRE_SIGNED=true` is set in production once the key is rolled out (recommended).

**How to revert.** Unset `NATS_MESSAGE_KEY` everywhere: nothing is signed or checked, the wire is the pre-VEZHA-210 one,
and one startup warn says so. To remove the code: delete `nats_auth.rs`, its two test files and the module lines, and put
back the direct `nats.publish(...)` calls and the unverified payload reads at the sites (grep `nats_auth::`).

**Tests** (`nats_auth_tests.rs`, `grpc_modes/nats_auth_handler_tests.rs`): sign and verify round trip (an empty payload
too), unsigned and truncated, wrong key, every byte of the envelope and the payload altered, altered subject, stale and
future timestamps with the inclusive window edges, replay, the bounded replay memory and the low-water mark, forged traffic
not touching the memory, monotonic timestamps, settings (hex, base64, short and invalid key, require-signed, credentials
exclusivity, TLS by scheme or flag, user info stripping, `Debug` without secrets, an unreadable creds file); with the NATS
stub: a signed tunnel message and a signed command reach the hub and the reply is signed for the inbox; unsigned, wrongly
signed, moved to another subject, stale and replayed messages do not; with no key a plain message works as before.

**Owing** (berserk, settled by the orchestrator): a planted failure for each new test (none planted: for example a verify
that skips the MAC, the freshness check or the replay memory, a handler that skips `open_with`, a publish site that skips the
seal); a test through the real publish sites (`execute_command_via_nats` with a key against the stub responder, the two
`tunnel-out` loops dropping a forged frame, `push_collection_config`, `relay_tunnel_to_nats`, `publish_closed_batch`): the key
is process-wide there and no test calls `nats_auth::install`, so the `_with` handlers are what is covered; a test of the
connect options against a server that requires credentials or TLS (the stub models neither) and of `NATS_TLS_CA_FILE` with a
real certificate; log-capture tests of the single startup warn and of the bounded rejection warn (one per 60 s, no payload);
`AppConfig` tests for the new field; the unsigned `vezha.telemetry.accepted`, `vezha.incident.*`,
`vezha.notification.request` and rules-changed subjects (a forged telemetry sample is still possible; the server's
per-subject permissions are the fix); `connect_nats()` of the alert and notification workers installs the same process-wide
authentication, but those two workers neither sign nor verify anything; `NatsSettings.url` repeats `AppConfig.nats_url` (a
duplicate); a key rotation story (one key, no key id).

#### VEZHA-210 BERSERK stage 2 (coverage and the owed tests)

**How a keyed test works.** `nats_auth::install` is a process-wide `OnceLock`, and hundreds of tests use the publish and
receive sites without a key, so no test may install one in the shared process. A keyed test is therefore a PAIR: the parent
(a normal test) starts this very test binary again, filtered by `--exact` to one `child::` test, with
`VEZHA_NATS_KEYED_CHILD=1`; the child installs the key the way production does (`install` from `NatsSettings::from_lookup`
with `NATS_MESSAGE_KEY`) and drives the REAL site against the NATS stub; the parent asserts the child ran exactly one test and
passed. A `child::` test run outside a parent returns at once. Files: `src/nats_keyed_tests.rs` (the runner, the execution
and install/startup children, the settings, `AppConfig`, log and connect tests) and
`src/grpc_modes/tunnel_closed_tests/keyed.rs` (relay, closed messages, config push and subscriber). No production code was
changed for this (no test seam).

**Coverage of the written surface** (llvm-cov source based, the same filter set as VEZHA-70 above, child processes
included; the surface = lines of `nats_auth.rs` plus the lines `git blame` attributes to `d4cd1f8e` in `main.rs` and
`grpc_modes.rs`: 462 instrumented lines, 601 regions, 61 functions). Before (`7286d2dd`): lines 299/462 (64.7%), regions
350/601 (58.2%), functions 42/61. After: lines 390/462 (84.4%), regions 465/601 (77.4%), functions 56/61 (measured before the handler-wrapper test below
was added: the two wrapper functions were among the five uncovered, so the final figure is a little higher and was not
re-measured). The 100% floor of
rulebook 702.1 is NOT reached; the remainder is listed under "STILL OWING".

**Tests added** (plain tier, all green): `keyed_execute_command_signs_the_request_and_ignores_forged_replies` (the request
is an envelope the agent side verifies; an unsigned reply, a reply signed with another key and a reply signed for another
subject are each refused and counted while the wait goes on; the genuine reply is the answer),
`keyed_install_signs_and_verifies_process_wide_and_the_first_install_wins` (`publish` and `publish_with_reply` sign, the
subject is bound, `open` verifies and refuses a replay and an unsigned message, a second `install` changes nothing),
`keyed_install_without_a_key_warns_once_and_leaves_messages_unsigned` (log capture: ONE warn however many installs),
`require_signed_without_a_key_stops_the_startup_end_to_end` (`NATS_REQUIRE_SIGNED=true` in the environment of a child:
`load_nats_settings`, `connect_nats` and `build_app_state` all refuse, nothing is installed),
`install_refuses_require_signed_without_a_key_and_installs_nothing`,
`the_rejection_warn_is_one_line_and_carries_neither_payload_nor_key` (log capture: one warn for five drops, reason and
subject cut at 80 characters, no payload, no key),
`the_app_config_carries_the_nats_settings_and_hides_the_secrets` (the `AppConfig` nats field, the `Debug` of settings,
credentials and `NatsAuth`, bad settings without echoing the value),
`the_connection_takes_each_credential_form_and_logs_no_secret` (`connect_nats_at` with none, user and password, token; TLS
options; an unusable creds file disables the relay and the log holds neither the URL's password nor a secret),
`keyed_relayed_frames_and_closed_messages_are_signed` (`relay_tunnel_to_nats`, `publish_closed_batch`),
`keyed_config_push_is_signed` (`push_collection_config`),
`keyed_config_subscriber_drops_a_forged_push_and_takes_a_signed_one` (`run_nats_config_sub`: unsigned and wrongly signed
pushes cache nothing, the signed one is cached),
`keyed_handler_wrappers_read_the_installed_key` (`handle_nats_tunnel` and `handle_nats_command`, the production entry points,
pass the process-wide key: unsigned does nothing, signed is served, the answer is signed for its inbox; planted: the tunnel
wrapper passing `None` makes it fail at the unsigned message). Gates of the stage (container, toolchain 1.100.0): fmt
clean, clippy 153 warnings in 24 groups (gate OK, ceiling 155/24), plain tier 1553 passed / 0 failed (floor 1490), the DB
subset `vezha70 auth_ http_characterization_clusters oidc` 118 passed / 0 failed, swagger pin unchanged.

**Planted failures** (production code mutated in a scratch copy, the named tests red, the mutation not kept): verify skips
the MAC: `nats_auth_tests::{a_wrong_key_is_refused, an_altered_payload_subject_timestamp_nonce_or_tag_is_refused,
forged_messages_do_not_touch_the_replay_memory, unsigned_and_truncated_messages_are_refused}` and
`keyed_execute_command_...`; verify skips the freshness check:
`a_stale_or_future_timestamp_is_refused_and_the_window_edges_are_inclusive`; verify skips the replay memory:
`a_replayed_message_is_refused_inside_the_window`, `the_replay_memory_is_bounded_...`; `open_with` lets a failed message
through: `open_with_a_key_drops_an_unsigned_message_and_counts_it`, `keyed_execute_command_...`,
`keyed_install_signs_and_verifies_...`, `keyed_config_subscriber_...`; `relay_tunnel_to_nats` publishing unsigned:
`keyed_relayed_frames_and_closed_messages_are_signed`; `push_collection_config` publishing unsigned:
`keyed_config_push_is_signed`; the config subscriber skipping `open`: `keyed_config_subscriber_...`. `seal_with` returning the
plain payload (no site signs): `keyed_install_signs_and_verifies_process_wide_and_the_first_install_wins` and
`keyed_relayed_frames_and_closed_messages_are_signed` fail; `publish_closed_batch` publishing unsigned (alone):
`keyed_relayed_frames_and_closed_messages_are_signed` fails at the closed message.

**STILL OWING (VEZHA-210):** the two `tunnel-out` relay loops (`run_terminal_nats_with_audit`, `relay_nats_loop`) dropping a
forged frame (database tier, needs a keyed child of the streaming suite: not written in the time of the stage); the agent upgrade publish
(`vezha.cmd.<server>` in the upgrade handler) with a key; the error branches of `execute_command_via_nats` (subscribe,
flush, publish failure, closed subscription, the 30 s timeout); the concurrent-warn branches of `note_rejection` (a lost
`compare_exchange`: not deterministic); the `Debug` arm of a creds-file credential in the settings; connect options against
a server that requires credentials or TLS (the stub models neither) and `NATS_TLS_CA_FILE` with a real certificate; the
macro argument lines of the startup `info!`; the unsigned subjects, the worker `connect_nats()` and the key rotation
(owner work, unchanged); no QA/TL review.
