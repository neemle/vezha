# vezha-backend: source map

One binary, eight `MODE` values (`main()` in `main.rs` reads `MODE` and dispatches to `bootstrap/`). Since the
VEZHA-37 split `main.rs` is the composition root plus its inline tests; the business API lives in the
directories below. Every moved item is `pub(crate)` and reachable through `crate::*` (`compat.rs`, see below).

## Domain to file

| Domain | Where |
|---|---|
| start-up, `MODE` dispatch, `AppConfig`, `build_app_state`, aux modes, utility commands | `bootstrap/` (`modes.rs`, `config.rs`, `business_api.rs`, `enrolment_ingress.rs`, `utility.rs`, `schema.rs` = the business schema SQL) |
| `AppState`, the entities, `OidcConfig`; `AppState::ports` (`Arc<vezha_application::Ports>`, built in ONE place: `unwired_ports()`, the real clock and every other port not wired until O1..O5) and `BackendClock` | `app_state.rs` |
| the outbound ports (`AgentGateway`, `EventBus`, `CacheStore`, `IdentityAdmin` / `TokenVerifier`, `Mailer`, `Clock`), `Ports`, the in-memory doubles and the contract suites `port_contract_<port>` (feature `test-support`, dev-dependencies only) | the crate `crates/vezha-application` (VEZHA-36 O0; layer `application`; deps: `vezha-domain`, `async-trait`, `bytes`, `uuid`, pinned by `scripts/ci/check-application-deps.sh`). Nothing in this crate calls a port yet; the adapters (O1..O5) replace the placeholders |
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
| outbound clients (interim home until VEZHA-36) | `integration/` (`keycloak.rs`, `mail.rs`) |
| MCP access to managed servers (VEZHA-25 A3 to A5): tokens, per-call authorisation, audit, limits, the REST administration (`mcp/admin.rs`, A4), the `/mcp` protocol and the read tools (A5); SQL only in `mcp/repo.rs`, module map in `mcp/mod.rs` | `mcp/` (its tests are `mcp_*_tests.rs`, outside the corpus) |
| gRPC ingress, the agent hub, enrolment | `grpc_modes.rs` and `grpc_modes/` (not split yet: VEZHA-37 G1). The policy of a server is split into loaders here (`load_policy_facts`, `load_geo_facts` + `lookup_geo_place`, `load_licence_facts`: the SQL and the GeoIP lookup) and the pure decisions in `vezha_domain::policy` (VEZHA-34 D2); the wire numbers of the decision are mapped in `grpc_modes/policy_wire.rs` (`wire_ingest_mode`, `wire_ignore_reason`, `wire_ip_mismatch_policy`); the waiter of a hub command (an entry that goes away with the future of `send_command`, VEZHA-25 hardening TL-V25-03) is `grpc_modes/command_waiter_guard.rs`; `grpc_modes/policy_probes.rs` is test-only (the probes of the characterization tests) and is declared at the END of `grpc_modes.rs`, with the other test modules (the source scans cut the file at the first test module) |
| pure rules and values: `datetime` (`Timestamp`, `Day`), `hello_text`, `integrity_input`, `licence_resolver`, `license_duration`, `log_gate`, `pagination`, `audit_command`, `policy` (the server policy, the geo check, the licence of a server, the licence-days metric) | the crate `crates/vezha-domain` (VEZHA-34 D1, D2; deps: `time`, and behind the feature `postgres` `postgres-types` + `bytes`, exception E1). `compat.rs` re-exports the modules (`policy` is imported directly as `vezha_domain::policy` by `grpc_modes.rs`); `datetime.rs` here is the facade that adds the clock (`now`, `unix_now`) the domain does not read |
| the pure alerting rules: the threshold decision (`evaluate_threshold`, `Comparator`), the worst-breach order, the cooldown and resolve windows, the cooldown lock name (`alerting`, D3a); the judgement of one telemetry message (`judge_message`, `Verdicts`, `MetricPoint`, the readers of an incident's `metadata_json`: `alerting_judge`), the dimension hash and filter (`compute_dim_hash`, `matches_dimension_filter`, `validate_dimension_filter`: `alerting_filter`), the evaluator window as a pure state machine (`Shard` with its cap, quota, idle sweeps and the decision of the two refusal log lines, `Series`, `window_continues`, the constants, `PresenceTracker`: `alerting_window`) (D3a2, D3b-W) | `vezha_domain::alerting`, `alerting_judge`, `alerting_filter`, `alerting_window` (VEZHA-34 D3a, D3a2), named directly by `alert_eval.rs`, `alert_window.rs` and `http/alerts.rs` (no `compat.rs` entry; the dependencies D3a2 added to the closed list: `serde`, `serde_json` with `alloc` only, `sha2`, pinned by `scripts/ci/check-domain-deps.sh`). The domain does not log: `matches_dimension_filter` and `judge_message` take the logger of a filter that does not parse as a parameter, and `alert_eval.rs` passes `note_malformed_filter`. `alert_eval.rs` keeps the database, NATS and logging parts; `alert_window.rs` (layer `application`) keeps the cluster map with its locks, the clock, the idle sweeper and the two refusal `warn!` lines, which it logs from the `RefusalLog` the shard returns (`Shard::admit` no longer logs); the NATS presence watch is `alert_window/presence_watch.rs` (layer `adapters`) (`rust-backend/TESTING.md`, `## VEZHA-34 D3a2`, `## VEZHA-34 D3b-W (alert_window step B)`) |
| old paths (`crate::name`) | `compat.rs`: `pub(crate) use` facades, to become test-only (VEZHA-37 F1) |

## Source scans and the corpus

Many tests assert the SHAPE of production code by reading its text. They read `crate::source_corpus::MAIN`
(`source_corpus.rs`), the concatenation `build.rs` writes of `app_state.rs`, `compat.rs`, `bootstrap/`,
`http/`, `integration/`, `mcp/` and `main.rs` (last), with `pub(crate) ` removed at the start of a line. A new
file in one of those directories is in the corpus without an edit. A NEW production module (a `mod x;` in
`main.rs`) must be decided in `source_corpus.rs` (`a_new_production_module_is_a_decision_about_the_corpus`).

## Rules for a new file

* One domain per file, at most 2000 lines of production code (the size rule of VEZHA-39, ratcheted by
  `ci/arch`); a handler file holds its handlers, its row mapping stays in `http/dto/convert.rs`.
* Keep an item private unless a sibling or a test needs it (the split made everything `pub(crate)`; narrowing
  is part of F1).
* `use crate::*;` is the current import style of the family; F1 replaces it with explicit imports.
