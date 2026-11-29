# vezha-backend: source map

One binary, eight `MODE` values (`main()` in `main.rs` reads `MODE` and dispatches to `bootstrap/`). Since the
VEZHA-37 split `main.rs` is the composition root plus its inline tests; the business API lives in the
directories below. Every moved item is `pub(crate)` and reachable through `crate::*` (`compat.rs`, see below).

## Domain to file

| Domain | Where |
|---|---|
| start-up, `MODE` dispatch, `AppConfig`, `build_app_state`, aux modes, utility commands | `bootstrap/` (`modes.rs`, `config.rs`, `business_api.rs`, `enrolment_ingress.rs`, `utility.rs`, `schema.rs` = the business schema SQL) |
| `AppState`, `OidcConfig`; `AppState::ports` (`Arc<vezha_application::Ports>`, built in ONE place: `unwired_ports()`, the real clock and every other port not wired until O1..O5) and `BackendClock` | `app_state.rs` |
| the outbound ports (`AgentGateway`, `EventBus`, `CacheStore`, `IdentityAdmin` / `TokenVerifier`, `Mailer`, `Clock`), `Ports`, the in-memory doubles and the contract suites `port_contract_<port>` (feature `test-support`, dev-dependencies only) | the crate `crates/vezha-application` (VEZHA-36 O0; layer `application`; deps: `vezha-domain`, `async-trait`, `bytes`, `uuid`, pinned by `scripts/ci/check-application-deps.sh`). Nothing in this crate calls a port yet; the adapters (O1..O5) replace the placeholders |
| the cache port over Redis: `RedisCache` (`SET .. EX`, `GET`, `SET .. NX EX` over a `ConnectionManager`), the key families `vezha:telemetry:{server}` / `vezha:hello-nonce:{server}:{hex}`, the start-up connect with its backoff, `DisabledCache` | the crate `crates/vezha-adapter-redis` (VEZHA-36 O2; layer `adapters`; deps: `vezha-application`, `redis` (the backend's entry and features), `async-trait`, `bytes`, `tokio` (time), `tracing`, `uuid`, pinned by `scripts/ci/check-adapter-redis-deps.sh`). Nothing links it yet: `redis_conn` (`AppState`, `GrpcRuntimeState`), `publish_telemetry_to_redis`, `read_telemetry_from_redis` and `ReplayGuard::admit_inner` still call the client (O2b moves them; the acceptance list is in TESTING.md `## VEZHA-36 O2`) |
| the entities as plain data: `User`, `Cluster`, `Server`, `AlertRule` (the stored rule, 15 columns), `Incident`, `NotificationChannel`, `GeoBlock`, `GlobalGeoBlock` (D5) | `vezha_domain::entities` (`crates/vezha-domain/src/entities.rs`): fields only, the one derive is `Clone`, no serde, no row mapping. The row mappers (`user_from_row` and its siblings) stay in `http/dto/convert.rs`; the production files import the entities directly, `compat.rs` re-exports them for the test modules only. The evaluator's 14-column slice of a rule is `vezha_domain::alerting::EvaluatorRule` (was `alerting::AlertRule`: one name, one home) |
| router and the layers (`csrf_guard`, client IP, refusal log) | `http/router.rs`, `http/middleware.rs` |
| login, OIDC exchange, JWKS, admin role check; cookies, CSRF, auth helpers | `http/auth.rs`, `http/auth_support.rs` |
| clusters, members, invitations | `http/clusters.rs` |
| alert rules, groups, incidents (evaluation itself: `alert_eval.rs`, outside the family) | `http/alerts.rs` |
| notification channels, OTP; audit read | `http/notifications.rs`, `http/audit.rs` |
| platform admin (lists; geo-blocks, customers, vacuum) | `http/platform_admin_lists.rs`, `http/platform_admin_ops.rs` |
| servers, cluster role, pause, delete; licences; process favorites | `http/servers.rs`, `http/licences.rs`, `http/favorites.rs` |
| historical metrics, live telemetry (SSE), server operations (integrity, upgrades, containers) | `http/metrics_routes.rs`, `http/telemetry_live.rs`, `http/server_ops.rs` |
| WebSocket tunnels (terminal, VNC, docker exec), the dashboard socket | `http/ws.rs`, `http/ws_terminal.rs` |
| the session watchdog (the 60 s re-check of a long-lived session) | `http/ws_session.rs` |
| access gates (`verify_server_access`, ownership, roles) | `http/access.rs` |
| health, web root, downloads, metrics export, swagger | `http/health_docs.rs` |
| request / response structs by domain; row converters | `http/dto/` (`convert.rs` = the row-to-entity converters) |
| error type and helpers shared by the handlers | `http/api_error.rs`, `http/support.rs` |
| the identity-provider facades (thin delegates to `state.ports`: `get_keycloak_admin_token`, `create_keycloak_user`, `exchange_oidc_token`, `fetch_oidc_profile`, `verify_admin_role` ... and the ONE `(step, kind)` -> `ApiError` mapping `identity_api_error`) and the mail client (interim home until VEZHA-36 O4) | `integration/` (`keycloak.rs`, `mail.rs`), `http/auth_support.rs` |
| the identity provider adapter: `KeycloakIdentity` implements `IdentityAdmin` + `TokenVerifier` (admin REST API, token endpoint, userinfo, the key-set cache and `verify_admin_role`), the URLs and settings (`KeycloakSettings` / `KeycloakConfig`) | the crate `crates/vezha-adapter-keycloak` (VEZHA-36 O3; layer `adapters`; deps: `vezha-application`, `vezha-domain`, `reqwest`, `jsonwebtoken`, `async-trait`, `serde`, `serde_json`, `tokio`, `tracing`, pinned by `scripts/ci/check-adapter-keycloak-deps.sh`; tests against a real Keycloak: `scripts/ci/adapter-keycloak-tests.sh`). Since VEZHA-36 O3b the composition root (`bootstrap/config.rs`, `build_oidc_with_clock`) builds ONE `KeycloakIdentity` and holds it as BOTH identity ports of `AppState::ports`; the facades above and the session watchdog (`idp_standing`, through `IdentityAdmin::user_account`) call the ports; `OidcConfig` keeps only what the handlers read; `reqwest` stays for Telegram, `jsonwebtoken` is a dev-dependency (the OIDC stub mints tokens with it) |
| MCP access to managed servers (VEZHA-25 A3 to A5): tokens, per-call authorisation, audit, limits, the REST administration (`mcp/admin.rs`, A4), the `/mcp` protocol and the read tools (A5); SQL only in `mcp/repo.rs`, module map in `mcp/mod.rs` | `mcp/` (its tests are `mcp_*_tests.rs`, outside the corpus) |
| gRPC ingress, the agent hub, enrolment | `grpc_modes.rs` and `grpc_modes/` (being split, VEZHA-37 G1: the policy cluster is out (G1b) and so is the enrolment and identity cluster (G1c); the NATS dispatch, `GrpcRuntimeState`, the two gRPC services and `AgentHub` are still in the root). The enrolment and identity cluster is `grpc_modes/enrolment.rs` (VEZHA-37 G1c): the owner gate (`owner_gate` and its welcomes), the enrolment and reconnect codes (`EnrolmentOtp`, `validate_join_otp`, `validate_reconnect_otp`, `redeem_join_otp`, `consume_reconnect_otp`), and the hello's identity (`verify_hello_identity`, `check_identity_proof`, `ProofKind`, `LegacyHelloPolicy`, `identity_refusal`); the root takes it up with ONE glob, `pub(crate) use enrolment::*;` (it carries each name at the narrower of its own visibility and `pub(crate)`: only what the crate read before is `pub(crate)`, what the root, `identity_rotation.rs`, `policy.rs` and the tests read is `pub(super)`); its log events carry the target `vezha_backend::grpc_modes::enrolment`. The policy of a server is `grpc_modes/policy.rs` (VEZHA-37 G1b): the loaders (`load_policy_facts`, `load_geo_facts` + `lookup_geo_place`, `load_licence_facts`: the SQL and the GeoIP lookup), `resolve_hello_policy` / `resolve_server_policy`, the 30 s refresh of a live stream (`run_policy_loop`, `send_policy_update`), the pin step of the address (`settle_hello_pin`, `write_pin`) and `compute_license_days`; the pure decisions are in `vezha_domain::policy` (VEZHA-34 D2); the wire numbers of the decision are mapped in `grpc_modes/policy_wire.rs` (`wire_ingest_mode`, `wire_ignore_reason`, `wire_ip_mismatch_policy`); the waiter of a hub command (an entry that goes away with the future of `send_command`, VEZHA-25 hardening TL-V25-03) is `grpc_modes/command_waiter_guard.rs`; `grpc_modes/policy_probes.rs` is test-only (the probes of the characterization tests) and is declared at the END of `grpc_modes.rs`, with the other test modules (the source scans cut the file at the first test module) |
| pure rules and values: `datetime` (`Timestamp`, `Day`), `hello_text`, `integrity_input`, `licence_resolver`, `license_duration`, `log_gate`, `pagination`, `audit_command`, `policy` (the server policy, the geo check, the licence of a server, the licence-days metric) | the crate `crates/vezha-domain` (VEZHA-34 D1, D2; deps: `time`, and behind the feature `postgres` `postgres-types` + `bytes`, exception E1). `compat.rs` re-exports the modules (`policy` is imported directly as `vezha_domain::policy` by `grpc_modes.rs`); `datetime.rs` here is the facade that adds the clock (`now`, `unix_now`) the domain does not read |
| the pure alerting rules: the threshold decision (`evaluate_threshold`, `Comparator`), the worst-breach order, the cooldown and resolve windows, the cooldown lock name (`alerting`, D3a); the judgement of one telemetry message (`judge_message`, `Verdicts`, `MetricPoint`, the readers of an incident's `metadata_json`: `alerting_judge`), the dimension hash and filter (`compute_dim_hash`, `matches_dimension_filter`, `validate_dimension_filter`: `alerting_filter`), the evaluator window as a pure state machine (`Shard` with its cap, quota, idle sweeps and the decision of the two refusal log lines, `Series`, `window_continues`, the constants, `PresenceTracker`: `alerting_window`) (D3a2, D3b-W) | `vezha_domain::alerting`, `alerting_judge`, `alerting_filter`, `alerting_window` (VEZHA-34 D3a, D3a2), named directly by `alert_eval.rs`, `alert_window.rs` and `http/alerts.rs` (no `compat.rs` entry; the dependencies D3a2 added to the closed list: `serde`, `serde_json` with `alloc` only, `sha2`, pinned by `scripts/ci/check-domain-deps.sh`). The domain does not log: `matches_dimension_filter` and `judge_message` take the logger of a filter that does not parse as a parameter, and `alert_eval.rs` passes `note_malformed_filter`. `alert_eval.rs` keeps the database, NATS and logging parts; `alert_window.rs` (layer `application`) keeps the cluster map with its locks, the clock, the idle sweeper and the two refusal `warn!` lines, which it logs from the `RefusalLog` the shard returns (`Shard::admit` no longer logs); the NATS presence watch is `alert_window/presence_watch.rs` (layer `adapters`) (`rust-backend/TESTING.md`, `## VEZHA-34 D3a2`, `## VEZHA-34 D3b-W (alert_window step B)`) |
| the role ladder and who sees what (`cluster_role_rank`, `is_valid_cluster_role`, `OwnerState` / `OwnerStanding`, `IncidentVisibility::for_role`: `access`), the licence levels the admin API takes and the decision of the Total gate over loaded facts (`is_valid_license_level`, `decide_total_gate`: `licensing`), the simple input rules (ingest mode, geo level and code, IP policy, global block type, container id, service name, `tail`, watch path, snapshot stamp, report id, each refusal a plain `ValidationError`: `validation`), the pure IP-stick rules (`is_mismatch`, `pin_wanted`, `mismatch_after_pin`: `ip_stick`) and the address parser they read (`client_address`) (D4) | `vezha_domain::access`, `licensing`, `validation`, `ip_stick`, `client_address` (VEZHA-34 D4), named directly by the http modules, `grpc_modes.rs`, `mcp/` and `client_ip.rs`; the `compat.rs` entry only keeps the names the tests use. The domain returns a plain enum and the HTTP layer maps each variant to the same `ApiError` (`impl From<ValidationError> for ApiError`, `http/api_error.rs`); `validate_*` here are the thin wrappers under their old names. `owner_standing.rs`, `incident_visibility.rs` and `ip_stick.rs` keep the SQL (the statements that read the account marks, the incident condition, the pin) and `require_total_license_or_refuse` keeps the pool read. `core::net` (the value types only) is allowed in the domain, `std::net` stays banned (`scripts/ci/check-domain-deps.sh`) (`rust-backend/TESTING.md`, `## VEZHA-34 D4`) |
| the pure alerting rules: the threshold decision (`evaluate_threshold`, `Comparator`), the worst-breach order, the cooldown and resolve windows, the cooldown lock name (`alerting`, D3a); the judgement of one telemetry message (`judge_message`, `Verdicts`, `MetricPoint`, the readers of an incident's `metadata_json`: `alerting_judge`), the dimension hash and filter (`compute_dim_hash`, `matches_dimension_filter`, `validate_dimension_filter`: `alerting_filter`), the pure part of the evaluator window (`Series`, `window_continues`, the constants, `PresenceTracker`: `alerting_window`) (D3a2) | `vezha_domain::alerting`, `alerting_judge`, `alerting_filter`, `alerting_window` (VEZHA-34 D3a, D3a2), named directly by `alert_eval.rs`, `alert_window.rs` and `http/alerts.rs` (no `compat.rs` entry; the dependencies D3a2 added to the closed list: `serde`, `serde_json` with `alloc` only, `sha2`, pinned by `scripts/ci/check-domain-deps.sh`). The domain does not log: `matches_dimension_filter` and `judge_message` take the logger of a filter that does not parse as a parameter, and `alert_eval.rs` passes `note_malformed_filter`. `alert_eval.rs` keeps the database, NATS and logging parts; `alert_window.rs` keeps the shard (the cap and quota decision with its two `warn!`), the cluster map, the clock, the sweeper and the NATS watch (step B, not done) (`rust-backend/TESTING.md`, `## VEZHA-34 D3a2`) |
| the input rules of an alert-rule create / update: the cooldown bounds, `validate_alert_rule_input`, the order of the thresholds (`validate_alert_rule_threshold_order`, `AlertThresholds`), the plain-data views of a create / update request and of the stored rule; the refusal is the plain enum `AlertRuleError` (D3b) | `vezha_domain::alert_rule` (VEZHA-34 D3b), named directly by `http/alerts.rs` (the three `*Fields` conversions from the DTOs and the one mapping `alert_rule_refusal` from `AlertRuleError` to the code and text of the 400 are there; the DTOs stay in `http/dto/alerts.rs`; the old test paths `crate::AlertRuleInput`, `AlertLevelInput`, `AlertThresholds` and the cooldown bounds are `compat.rs` entries) (`rust-backend/TESTING.md`, `## VEZHA-34 D3b`) |
| old paths (`crate::name`) | `compat.rs`: `pub(crate) use` facades, to become test-only (VEZHA-37 F1) |

## Source scans and the corpus

Many tests assert the SHAPE of production code by reading its text. They read `crate::source_corpus::MAIN`
(`source_corpus.rs`), the concatenation `build.rs` writes of `app_state.rs`, `compat.rs`, `bootstrap/`,
`http/`, `integration/`, `mcp/` and `main.rs` (last), with `pub(crate) ` removed at the start of a line. A new
file in one of those directories is in the corpus without an edit. A NEW production module (a `mod x;` in
`main.rs`) must be decided in `source_corpus.rs` (`a_new_production_module_is_a_decision_about_the_corpus`).

### The `grpc_modes` corpus (VEZHA-37 G1a)

The scans of the gRPC ingress code read `crate::source_corpus::GRPC_MODES` and its siblings, never an
`include_str!` of `grpc_modes.rs` (`no_scan_reads_a_file_of_the_grpc_modes_tree_except_through_the_corpus` fails
on one). `build.rs` (`module_tree_corpus`) finds the files the way the compiler does, from the `mod x;`
declarations of `grpc_modes.rs` and, recursively, of each child; a `#[cfg(test)]` above a declaration makes the
file (and everything below it) a TEST file. Nothing is listed by hand and nothing is rewritten: the text is the
files on disk (LF endings, a final newline), the root first, then the production children sorted by path.

| name | what |
|---|---|
| `GRPC_MODES` | the root and every production child, whole files (what an `include_str!("grpc_modes.rs")` gave, plus the children) |
| `GRPC_MODES_PRODUCTION` | the same files, each cut at ITS OWN first `#[cfg(test)]` module: the production code of the tree |
| `grpc_modes_files()` | one `CorpusFile { path, kind, text, production }` per file (test files and orphans listed, without text): the file boundaries |
| `grpc_modes_production_files()`, `grpc_modes_file(path)` | `(path, production)` pairs for a scan that names the file in its message; one file's text, loud when it is not a production file |

A test module must stand at the END of a file: `no_file_of_the_grpc_modes_tree_declares_a_test_module_above_production_code`
fails when production code follows a `#[cfg(test)] mod` (inline or declared, any visibility) in the root or in a
production child, because every cut at "the first test module" would hide that code. There is no exception
(VEZHA-37 G1b moved the inline `#[cfg(test)] pub(crate) mod proof_work` seam, which stood in the middle of the
root, to the end of it): a test module with a visibility that production code follows fails the same guard.

To cut a cluster out of `grpc_modes.rs` (rust-backend/TESTING.md, `## VEZHA-37 G1a`, has the scan table):

1. Move the items to `grpc_modes/<name>.rs` and declare `mod <name>;` with the other production modules at the
   top of `grpc_modes.rs` (above its test modules), the cluster's own tests as `#[cfg(test)] mod <name>_tests;` at
   the END of the new file or of `grpc_modes.rs`. Nothing to register: the corpus, the scans, the guards and the
   arch layer map (`grpc_modes/**`, layer `backend`) take the new file up. The mover and its verifier are
   `scripts/dev/move-region.py` (`move --src grpc_modes.rs --to grpc_modes/<name>.rs --first-item A --last-item B
   --compat "" --header "use super::*;"`, then `verify --before <old src> --after <new src>`: the items of the
   two trees must be the same multiset but for the visibility). The child starts with `use super::*;` (it sees
   the root's private items and imports, and the root's private methods of `AgentHub`). Give an item the
   narrowest visibility that works: private when only the new file names it, `pub(super)` for the root and its
   test children, `pub(crate)` only for what already was (the mover writes `pub(crate)` everywhere: narrow it).
   The ROOT reaches the moved items through `mod <name>;` and named imports (`use <name>::{..};`; a name the
   rest of the crate reaches as `crate::grpc_modes::x` is `pub(crate) use`; a name only tests use is
   `#[cfg(test)] use`, so that a production build has no unused import; a cluster that the root, its siblings and ~40 test names read, such as `enrolment.rs` (G1c), is reached by ONE `pub(crate) use <name>::*;` instead: a glob carries each name at the narrower of its own visibility and the `use`'s, so give the items the narrowest visibility the compiler accepts; a name read in production through `crate::grpc_modes::x` must stay in a production import, never `#[cfg(test)]`; a glob has the lowest precedence, so an item or a named import of the same name anywhere else in the tree would shadow the child's function WITHOUT an error (`qa_no_name_the_root_takes_from_a_child_by_a_glob_is_defined_or_imported_elsewhere_in_the_tree` fails on it); mover: `--force-kind` when the range holds a `mod` or an `other` item, and the visibility of the nameless `other` item by hand). The test children of the root keep
   working through `use super::*;`.
2. A scan finds the moved code by its text. The ones that anchor on `fn name(` follow; the ones that anchor on a
   visibility or on the start of a line (`pub(crate) async fn compute_license_days(`,
   `\nasync fn publish_telemetry_to_redis(`) need the anchor adjusted in the same slice (the list is in TESTING.md).
3. Gates: `grpc_modes.rs` falls in the arch `file-size` baseline and its findings move to the new file's groups
   (`arch-gate.sh --refresh --allow-increase`, its own `baseline:` commit, per-rule sums equal), the clippy
   baseline is keyed by file too (`clippy-gate.sh --refresh backend`), the test floors do not move.

## Rules for a new file

* One domain per file, at most 2000 lines of production code (the size rule of VEZHA-39, ratcheted by
  `ci/arch`); a handler file holds its handlers, its row mapping stays in `http/dto/convert.rs`.
* Keep an item private unless a sibling or a test needs it (the split made everything `pub(crate)`; narrowing
  is part of F1).
* `use crate::*;` is the current import style of the family; F1 replaces it with explicit imports.
