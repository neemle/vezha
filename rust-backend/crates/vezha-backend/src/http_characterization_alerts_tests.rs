//! HTTP characterization suite 4: alerts, incidents, notifications, integrity,
//! forensic (VEZHA-47).
//!
//! Pins what the business-api router answers TODAY for alert rules and groups,
//! process favorites, incidents, notification channels (and the email / Telegram
//! verification flows) and the two Total-plan proxies to the agent (web
//! forensic report, directory integrity) - status, selected headers, body,
//! error code and, for writes, the rows left behind - so that the refactor
//! (VEZHA-30/37) fails a test with a readable diff. Nothing here says the
//! behaviour is right: what looks wrong is left alone and listed in
//! [`PINNED_QUESTIONABLE`]. The case DSL, the runner and the guards are
//! `characterization`; the database world is [`seed`] (the cluster fixture of
//! suite 2 plus rules, groups, favorites, incidents of every state and
//! notification channels).
//!
//! # Scope (the in-scope predicate is [`in_scope`]; 41 routes)
//!
//! * `GET /api/alert-rules`; cluster `alert-rules` (POST / GET, PUT / DELETE by
//!   id); `alert-rule-groups` (POST / GET, GET / PUT / DELETE by id);
//!   `process-favorites` (POST / GET, DELETE by id)
//! * incidents: list, get, acknowledge, events, metrics
//! * `/api/notifications/*`: channels (create, list, delete, display name),
//!   Telegram link, email `send-otp` and `verify-otp`
//! * `servers/{id}/web-stats/forensic-report*` (start, status, chunk, delete)
//!   and `servers/{id}/integrity/*` (watches list / create / get / update /
//!   delete, reset-baseline, snapshots, run-now, diff start / status / chunk /
//!   delete)
//!
//! # What is recorded
//!
//! * **Cases** (`snapshots/alerts/<case>.snap`): one request, status, headers,
//!   body; writes record `rows before -> after` of the tables they touch.
//!   `Env::Mail(mode)` cases also list the messages an in-process SMTP server
//!   received (recipient, headers, body with the code masked), `Env::Nats(reply)`
//!   cases list the agent commands relayed over an in-process NATS server.
//! * **Matrices** (`matrix_<route>.snap`): every route against anonymous /
//!   platform admin / cluster owner / Admin / Manager / Viewer / outsider /
//!   blocked / deleted. Read routes share one database; write routes run every
//!   cell on its own copy and show which cells changed it; the agent proxies
//!   show how many commands each cell relayed (denied cells relay none).
//! * Every route has a recorded success and a denial (guards).
//!
//! # The agent proxies and the NATS relay
//!
//! `forensic_*` and `integrity_*` are thin proxies: they authorise, check the
//! Total licence, validate the ids, and hand a command to the agent. With no
//! agent connected to the hub and no NATS they answer 502 `Agent not connected`;
//! that is what `Env::Plain` cases record. The production relay for an agent
//! that is connected to ANOTHER node is a NATS request on
//! `vezha.cmd.<server id>` answered on an inbox; `Env::Nats(reply)` points the
//! backend at an in-process NATS server that answers it, which records the
//! success paths, the exact command and parameters each route builds, and the
//! mapping of an agent failure / non-JSON output. What stays with the
//! streaming suites (VEZHA-48 records it with a fake agent, VEZHA-49 the real
//! agent's answers) is the agent connected to THIS node through
//! the hub (a gRPC stream) and its timeouts: see [`UNCOVERED_BEHAVIOURS`].
//!
//! # Outbound dependencies
//!
//! Nothing leaves the test process. SMTP (`SMTP_HOST` / `SMTP_PORT`, production
//! configuration) and NATS (`NATS_URL`) are pointed at in-process servers
//! (`mail_stub`, `nats_stub`). The Telegram Bot API host is hard-coded in
//! `notify.rs`; it is covered by the `notify` unit tests through a
//! `#[cfg(test)]` seam (`telegram_stub`), because no route of this suite calls
//! it (the Telegram link route only stores a token).

use axum::http::StatusCode;
use futures_util::future::LocalBoxFuture;
use uuid::Uuid;

use super::characterization::{
    Actor, AgentReply, Built, Case, Db, Env, Fixture, Matrix, Suite, TestDirs, Tier, Who,
    assert_case_names_unique_and_snapshot_safe, assert_clean_environment,
    assert_every_case_has_a_recorded_snapshot, assert_every_route_has_a_database_tier_denial,
    assert_every_route_has_a_success_and_a_denial, assert_in_scope_routes_covered_or_listed,
    assert_no_orphan_snapshots, assert_reasons_documented, build_database_app, build_memory_app,
    call, case, code_of, matrix, read_matrix as shared_read_matrix, run_suite, scalar, token_spec,
    write_matrix as own_write_matrix,
};
use super::cluster_fixture;
use super::connect_postgres;
use super::http_harness::{HttpResponse, TestApp, TestRequest, next_client_ip};
use super::mail_stub::MailMode;
use super::oidc_stub::TokenSpec;
use super::pg_test_harness::TestDb;

mod berserk_s2g2;
mod qa_vezha125;
mod qa_vezha33;
mod vezha105;
mod vezha105_qa;
mod vezha106;
mod vezha106_qa;
mod vezha121;
mod vezha125;
mod vezha136;

const SUITE_NAME: &str = "alerts";

/// In-scope routes that no case covers, as `("METHOD path", reason)`.
const UNCOVERED_ROUTES: &[(&str, &str)] = &[];

/// Branches of covered routes that are deliberately NOT characterised, with the
/// reason. Documentation only (nothing can enumerate branches).
const UNCOVERED_BEHAVIOURS: &[(&str, &str)] = &[
    (
        "assertions known to be too loose (TL review of VEZHA-47, mutations survived): POST notifications/telegram/link response `expiresAt` (normalised to <ts>; only the database expiry is read), the audit row's resource_type / resource_id / ip written by acknowledge (only the action is counted), the integrity watch path check for a two-character Windows-style root such as `C:`",
        "FIXED by VEZHA-136 (found by an independent mutation spot check): the three assertions are `http_characterization_alerts_tests::vezha136` (the link response `expiresAt` within [now + 14m50s, now + 15m]; the acknowledge audit row read back: actor, cluster, resource_type, resource_id, ip; the two-character drive path `C:` refused 0x000D0043 by create and update), each shown to fail under a planted mutation",
    ),
    (
        "forensic_* / integrity_*: an agent connected to THIS node through the hub (the gRPC stream)",
        "recorded here: no agent (502 0x000D0011) and the NATS relay answered by a stub (the path of an agent on another node). Recorded by the streaming suite (suite 5, VEZHA-48) as dedicated tests, because the route owner stays this suite and its snapshots are unchanged: `execute_agent_command_local` with a fake agent connected through the real ingress gRPC stream (a JSON answer for forensic start and the integrity watch list with the exact command and parameters the agent received, an agent that answers success=false, an agent that vanished before the call) and the 30 s timeout (504 0x000D0013, by moving a paused clock; shown on the service command that shares `execute_agent_command_local`). STILL not recorded: the hub's own 'not connected' 502 0x000D0012 (a race between `is_online` and the send) and what a REAL agent answers (VEZHA-49)",
    ),
    (
        "the NATS relay timeout and failure answers (504 0x000D0015 after 30 s, 502 0x000D0014 when the reply stream closes, 502 0x000D0009 / 0x000D000A / 0x000D000B on subscribe / flush / publish errors)",
        "the 30 s timeout is a fixed constant of `execute_command_via_nats`; waiting for it would make a test 30 s long, and the error branches need a NATS server that fails in the middle of a request, which the stub does not model",
    ),
    (
        "an agent that answers a forensic or integrity command with its real output",
        "the stub answers `{\"stub\":true,\"commandType\":n}`, so the HTTP layer's verbatim forwarding is recorded but not the agent's documents (watch lists, diff chunks, base64 report chunks), which are the agent's contract (VEZHA-49)",
    ),
    (
        "send_email: the STARTTLS upgrade, certificate validation and the `SMTP relay error` branch (500 0x00FF000B)",
        "production uses `starttls_relay` (TLS required, system roots). A test cannot make a test CA trusted, so a `#[cfg(test)]` seam in `send_email` swaps in lettre's no-TLS builder for loopback hosts only (`mail_stub::checked_host`). Everything else is the production transport: message building, AUTH, MAIL / RCPT / DATA and the error text; the TLS part is not exercised",
    ),
    (
        "send-otp / verify-otp across a restart or a second backend replica",
        "the code is stored in `otps` and in the in-memory store. `send-otp` reads the MEMORY for its resend guard (hydrated from `otps` at start-up, which the fixture's stored code relies on), so a second replica does not see a code another replica sent; `verify-otp` has read the table since VEZHA-102 (the attempt count has to be taken in one statement on the row, which `forty_attempts_from_forty_connections_are_given_the_code_to_compare_exactly_five_times` runs from forty connections at once), so the limit holds across replicas, but two replicas are not modelled end to end by the snapshot suites and neither is a restart: the count survives one only because it lives in the table. The VEZHA-201 caps (per address, per user, lifetime failures) live in the database as well: their statements are run from forty separate connections by the dedicated tests, and a two-replica live run (not part of this suite) showed three of forty parallel sends and ten of sixty parallel creates going through",
    ),
    (
        "Telegram: the real Bot API (rate limit 429 with retry_after, messages over 4096 characters, a revoked token)",
        "no HTTP route calls Telegram (the link route only stores a token); `notify` does, through a hard-coded host that a `#[cfg(test)]` seam redirects to `telegram_stub`. The unit tests pin the calls and the 4xx / 5xx / dropped-connection handling of OUR code; what Telegram itself does is not modelled",
    ),
    (
        "alert_eval::run: re-subscription after the NATS stream ends, the server-to-cluster cache sweep (10 000 entries / hourly), a business or metrics database that is unavailable",
        "the loop is covered end to end (subscribe, telemetry in, incident out, resolution) by `an_incident_starts_is_acknowledged_and_resolves_on_the_production_code_path`; the recovery branches need a NATS server that goes away and comes back, a cache with 10 000 servers and a database that fails per call",
    ),
    (
        "alert_eval: the Redis connection failing (update_window_and_get_avg returns Err and the whole message is skipped)",
        "the Redis stub always answers; the error path needs fault injection",
    ),
    (
        "incident listing: concurrency (an acknowledge racing another), and a membership removed after the token was issued",
        "single requests only; the acknowledge UPDATE is guarded by `acknowledged_at IS NULL`, so a race keeps the first acknowledger, which `acknowledge_incident_twice_keeps_the_first_acknowledger_and_audits_once` shows sequentially; VEZHA-124 adds the parallel tests of the route and of the statement (one acknowledger, one event, one audit row)",
    ),
    (
        "alert rules of a user who has since left the cluster",
        "FIXED by VEZHA-121: update / delete of a rule, of a group and of a favourite check the creator (the cluster owner for groups and favourites, or the platform admin) AND that the caller has access to the object's cluster, so a creator who has left refuses with the route's own 403. Removing a member through the API is suite 2; the cases here seed the state in SQL (`the_creator_of_an_object_who_has_no_access_to_its_cluster_is_refused_by_the_route`, `a_put_by_the_creator_of_a_group_who_left_the_cluster_is_denied_and_writes_nothing`)",
    ),
    (
        "alert_eval::write_metrics: the batch size (MAX_ROWS_PER_BATCH = 8000 rows per INSERT)",
        "an EQUIVALENT mutation as far as any result goes: 8000 or 9000 rows per statement both stay under the 65 535-parameter limit (4 per row) and write the same rows, so no assertion on the outcome can tell them apart; only the number of statements differs, and counting statements would test the implementation, not the behaviour. A 16 384-row message (the real limit) is not exercised either",
    ),
    (
        "the rule cache TTL beyond the 0.5 s either side of 30 s, and the 2-minute resend guard beyond 0.5 minute either side",
        "boundaries are pinned to 29.5 s / 30.5 s (rule cache) and 8.5 / 7.5 minutes to expiry (resend guard); a mutation of the constant by less than that (30 -> 30.4) would survive, and tighter margins make the tests depend on scheduling",
    ),
    (
        "calls to Keycloak, Redis, Prometheus",
        "none of the routes of this suite calls them; SMTP, NATS and (through the notification worker) Telegram are the only outbound dependencies and all three are stubbed",
    ),
];

/// Pinned behaviour that looks wrong. Snapshots record it as is; changing it is
/// a deliberate decision. Each entry names the snapshots that show it.
const PINNED_QUESTIONABLE: &[(&str, &str)] = &[
    // ---- looks like a security or integrity problem -------------------------
    (
        "a_fourth_verification_mail_to_one_address_within_an_hour_is_refused_and_mails_nobody / the_eleventh_unverified_email_channel_of_a_user_is_refused / twenty_five_wrong_guesses_across_codes_lock_the_channel_for_a_day (dedicated tests; was a_new_send_otp_resets_the_count_but_a_lockout_does_not_skip_the_resend_guard)",
        "SEVERITY LOW, residual after VEZHA-201 (the QA of VEZHA-201 raised it to MEDIUM because the plus-tag spellings and distinct addresses were unbounded, measured live; the TL review closed both: a +tag is folded in the cap key and a per-user daily send cap bounds the rest; before the fix: 25 channels at one address were about 9.5 % a day against the 6-digit code, every channel mailed the address owner a code every two minutes, and a hit sets `verified`, which gates incident mail). Now send-otp is capped per destination ADDRESS (3 an hour and 10 a day across channels and users: 429 0x00060019, one atomic upsert, a SHA-256 key of the lower-cased, trimmed address), unverified Email channels per USER (10: 429 0x0006001A), verification mails per USER (30 a day whatever the addresses: 429 0x0006001C, the same atomic upsert in its own table, given back when the address cap then refuses the send) and failed verifications per CHANNEL over its lifetime (25, then a 24 h lock: 429 0x0006001B, send-otp does not mail a locked channel either). What is left, by design: (1) the bound on guesses is per address and per account, not per person: at most 10 codes of 5 guesses a day against one mailbox (50 of 900 000, about 0.006 % a day, 2 % over a year of daily attempts), and at most 30 codes of 5 guesses a day from one account across all addresses (150, about 0.017 % a day), because accounts themselves are not limited (self-service registration, where enabled, makes the account count the attacker's to choose); (2) the cap works against the address's real owner too: whoever uses an address's three sends an hour (or ten a day) keeps its owner from verifying it for up to the window (an hour, or a day), and deleting and re-adding a channel does not give the sends back (a typo costs only the typo address); an owner or platform-admin reset of an address's row (`DELETE FROM email_verification_sends WHERE address_hash = ...`) is the proposed override and is NOT built; (3) the address is the MAILBOX the mail goes to, parsed with the parser `send_email` uses and folded for the KEY only (`canonical_mailbox`): lower case, a display name in front of it (`Name <a@x.test>`: fixed by the QA of VEZHA-201, it was open to anyone), the quotes of a quoted local part, a `+tag` (fixed by the TL review: the QA measured 40 codes mailed to one mailbox under 40 plus-tags in 5 s from one account), and for Gmail alone the dots and the `googlemail.com` alias. What is still another address to the cap, because its meaning belongs to the provider: dots elsewhere (Google Workspace domains), `-tag` and sub-domain addressing, and any other alias a mail provider offers (the Unicode and the punycode spelling of a domain are ONE address since VEZHA-236: `fold_domain` takes the Unicode spelling to its punycode form in the key); one mailbox can still be reached under those spellings, each with its own allowance and its own guessing target; folding them is a product decision; (4) the 2-minute resend guard itself is still the in-memory one of VEZHA-102, per replica; the caps are in the database and do not depend on it; (5) the lifetime lock belongs to the CHANNEL, so deleting a locked channel and adding the address again starts a new channel with a new count (that is a way round the lock, and also the way out for an owner who mistyped 25 times; there is no self-service unlock), which is why the bound that matters is the per-address one of (1), not the channel's 25; (6) the in-memory store (no database) has no send-otp or verify-otp at all; (7) distinct addresses are bounded per ACCOUNT only: before the TL review one member could add, send to and delete channels at about 14 distinct addresses a second (measured, one sequential client, 1,500 mails) and the platform mailed every one of them; now an account is mailed for 30 codes a day, but N accounts are N times that, so the platform's SMTP identity was usable as a spam relay by anyone who can register accounts (VEZHA-235 bounds the total: a global daily ceiling, a per-source and a per-recipient-domain budget in `verification_mail_guard`; registration itself is still the owner's to harden); each send leaves a log row of about 330 bytes (kept for a day); deleting a channel now removes its stored code (the TL review: the delete route used to leave an orphaned `otps` row of about 186 bytes behind every channel; rows orphaned before that are not cleaned up, nothing here mutates existing data); (8) the mail log names the recipient's DOMAIN only since the TL review (`send_email` used to write every address, a third party's among them, with `%to`); the alert-notification worker still logs the address of a failed alert mail (`notify.rs`, the verified address of the channel's own owner, outside this ticket). Proof: the dedicated tests named here and the other VEZHA-201 tests (VEZHA-201)",
    ),
    (
        "a_refused_mail_leaves_no_code_and_does_not_block_the_next_send (dedicated test, was a_refused_mail_leaves_a_stored_code_and_blocks_the_next_send_for_two_minutes) / send_otp_when_the_recipient_is_refused / send_otp_when_the_message_is_refused / send_otp_when_the_login_is_refused / send_otp_when_the_mail_server_drops_the_connection / send_otp_to_an_address_that_does_not_parse_stores_no_code (was send_otp_to_an_address_that_does_not_parse_still_stores_the_code)",
        "FIXED by VEZHA-103 (the five snapshots were re-recorded: two lines each, the answer's text and the stored-code row count 2 -> 3 became 2 -> 2): send-otp wrote the code (otps table and memory) and started the 2-minute resend guard BEFORE it sent the mail, so a mail the SMTP server refused (550, 554, 535), a dropped connection or a stored address that does not parse left a valid code nobody received, blocked the next try for two minutes ('verification code already sent, please wait') and answered with the SMTP server's own reply text (`failed to send email: permanent error (550): 5.1.1 no such mailbox`). Now the mail goes first and the code is stored after the relay accepted it: a failed delivery stores nothing and starts no guard, the retry is allowed at once, and the 500 keeps its code (0x00FF000C, 0x00FF0009 for an address that does not parse) with the fixed text `failed to send the verification email, try again later` (the reply goes to the server log only, scrubbed of the address, with the recipient's domain). A failed delivery still COUNTS against the VEZHA-201/235 caps (decision: a send counts when it is attempted; the retry is paid for like any other). STILL TRUE, the window the other way round: a mail the relay accepted whose code is then not stored (the database fails, or the client goes away between the two steps) leaves the user a code that does not verify, and asking again mails a new one; the unsafe direction (a valid code nobody received) cannot happen. The resend guard is memory-only and per replica, so a send in flight on one replica is not seen by another (the caps are in the database and still bound it). Proven by the dedicated tests of VEZHA-103 and the snapshots (VEZHA-103)",
    ),
    (
        "matrix_post_integrity_watch / matrix_put_integrity_watch / matrix_delete_integrity_watch / matrix_post_integrity_reset_baseline / matrix_post_integrity_run_now / matrix_post_integrity_diff / matrix_delete_integrity_diff / matrix_post_forensic_report / matrix_delete_forensic_report",
        "SEVERITY LOW (a product question, not a defect of the fix). The nine WRITE routes of the integrity and forensic proxies (watch create / update / delete, reset-baseline, run-now, diff start / delete, forensic start / delete) need the Manager role or higher (`verify_server_forensics_write_access`, 0x000B000B; a Viewer is refused after sign-in and membership and before the licence check, the body and the agent: VEZHA-104, which was a MEDIUM bug: any member, a Viewer included, could change watches on the customer's host and start a 30-day log scan), EXCEPT the three that can blind file-integrity monitoring: watch update (an update with excludes `**` is a delete), watch delete and baseline reset need Admin or Owner (`verify_server_integrity_admin_access`, 0x000B000E, its own text; the Manager gets the 403 there, the Viewer gets it too, and nothing is sent to the agent: VEZHA-211). That split is a DEFAULT of the product owner (separation of duties: whoever creates watches and runs snapshots cannot also switch the monitoring off), documented in TESTING.md and reverted by changing the helper of three handlers; Manager keeps create, snapshot run, diff start / delete and forensic start / delete, as for service and container control (VEZHA-137), because those only add monitoring or remove temporary derived files the agent reaps itself. An allowed, successful call now leaves one audit row, unless the agent reports in its reply that it refused (`ok: false` with an `error`, or a bare `error`; the agent sends those as a success, so the reply is passed through but nothing is recorded) (IntegrityWatchCreate / IntegrityWatchUpdate / IntegrityWatchDelete / IntegrityBaselineReset / IntegritySnapshotRun / IntegrityDiffStart / IntegrityDiffDelete / ForensicReportStart / ForensicReportDelete: `audit_log rows 3 -> 4` in the owner's cases); a denied call writes none, like every refusal of this API. The READ routes (list, get, status, snapshots, chunks) were left membership-only by VEZHA-104 and are gated by the next entry (VEZHA-216). Proof: the matrices and the dedicated tests of suite 5 (VEZHA-104)",
    ),
    (
        "matrix_get_forensic_report / matrix_get_forensic_chunk / matrix_get_integrity_watches / matrix_get_integrity_watch / matrix_get_integrity_snapshots / matrix_get_integrity_diff / matrix_get_integrity_diff_chunk",
        "SEVERITY LOW (a product question, not a defect of the fix). The seven READ routes of the integrity and forensic proxies (forensic report status and chunk, watch list and get, snapshot list, diff status and chunk; agent commands 21, 22, 34, 24, 28, 30, 31) need the Manager role or higher (`verify_server_forensics_read_access`, 403 0x000B000D; a Viewer is refused after sign-in and membership and before the licence check, the id and the agent: VEZHA-216, which was a MEDIUM bug: any member, a Viewer included, read the web access-log analysis with client IPs and URL paths, the watch configuration, snapshot metadata and the file-level diffs, paths, sizes and SHA-256 hashes). Manager, not Admin, on purpose: the replies hold no file contents and no credentials (agent/src/integrity.rs, agent/src/metrics/webstats.rs), and a Manager can already create watches and start scans and diffs (VEZHA-104), so it must be able to read back what it started; container logs, which commonly carry credentials, need Admin (VEZHA-141). The matrices show the Viewer with 403 0x000B000D and a Manager, Admin and Owner with 200. Proof: the matrices and the dedicated tests of suite 5 (VEZHA-216)",
    ),
    (
        "create_alert_rule_as_viewer_is_denied / create_group_as_viewer_is_denied / create_favorite_as_viewer_is_denied / matrix_post_alert_rule / matrix_post_alert_rule_group / matrix_post_process_favorite",
        "FIXED by VEZHA-105 (this entry used to pin that creating alert rules, rule groups and process favorites needed cluster access only, so a Viewer, read-only everywhere else, could create all three; the cases were `create_*_as_viewer_is_accepted` and the Viewer cells of the three matrices). ORCHESTRATOR DEFAULT pending the owner's veto (the owner answered 'no preference'): a cluster Viewer is READ-ONLY. The three POSTs need the cluster role Manager or higher (Manager, Admin, Owner) or a platform admin; a Viewer gets the 403 an outsider already got (0x00050002 rule, 0x00050018 group, 0x000F0005 favorite, `cluster access denied`: one answer, the same bytes, nothing about the role), logged once as a role refusal (VEZHA-226), nothing written, no audit row. The one line that reverts it is `CLUSTER_OBJECT_CREATE_MIN_ROLE` in main.rs (TESTING.md). Reads stay open to every member; update and delete are NOT changed (ownership, VEZHA-121 / VEZHA-125). Proven by the three `create_*_as_viewer_is_denied` cases, the Viewer cells of matrix_post_alert_rule / matrix_post_alert_rule_group / matrix_post_process_favorite and `http_characterization_alerts_tests::vezha105`",
    ),
    (
        "create_channel_email_builds_the_config_from_the_address / telegram_link_ok_stores_a_token_for_the_caller",
        "channels and link tokens are NOT audited (audit_log rows 3 -> 3 in each): audit_log.cluster_id is NOT NULL and a notification channel belongs to a USER, not to a cluster, so a row would need a cluster id the write does not have (VEZHA-106 decided not to invent one; the options are in TESTING.md as an owner note). Rules, groups and favorites ARE audited since VEZHA-106: see the next entry",
    ),
    (
        "create_alert_rule_ok / create_group_ok / create_favorite_ok",
        "FIXED by VEZHA-106 (these three cases used to pin `audit_log rows 3 -> 3`: the fixture's audit table contains a 'CreateAlertRule' action that no handler wrote; only the acknowledge wrote a row): every successful create, update and delete of an alert rule, a rule group and a process favorite now writes exactly one audit row in the same statement as the write (CreateAlertRule / UpdateAlertRule / DeleteAlertRule, the same three for the group, CreateProcessFavorite / DeleteProcessFavorite), carrying the object's stored cluster, the actor, the target id and a detail cut to 64 characters; refused, unknown, invalid, duplicate and failed writes leave none. The three snapshots record `3 -> 4`. Proof: http_characterization_alerts_tests::vezha106 (the whole matrix, the failure policy, the audit list)",
    ),
    // ---- silently dead or wrong alerts -------------------------------------
    (
        "create_alert_rule_defaults / create_alert_rule_unknown_comparator_is_rejected / alert_eval::tests::only_four_spellings_of_the_comparator_mean_anything / alert_eval::tests::the_critical_branch_is_checked_first_even_when_the_thresholds_are_misordered",
        "FIXED for new input by VEZHA-107: POST and PUT alert-rules now answer 400 for a comparator the evaluator does not know (0x00050020; the list is the evaluator's own constant), a cooldown outside 1 .. 86400 s (0x00050021) and a level that is enabled without a threshold in the request (0x00050022; an explicit 0 is a threshold, a level that is already on keeps its stored one). What stays, by design: (1) rules stored before the fix are not re-validated, so a stored rule with a comparator like '>' (the fixture's own rule uses it) or a cooldown of 0 still never fires or still clamps to 60 s, silently: the evaluator is unchanged and only accepts `Above` / `above` / `Below` / `below`; (2) a cooldown of 1 .. 59 is accepted but behaves as 60 at firing (and, since VEZHA-113, auto-resolve waits the same 60 s: one effective cooldown); (3) warn / crit ordering: refused by VEZHA-115 for new input (0x00050025), a rule stored with a reversed pair is untouched and still reports critical early (crit is checked first). Proven by the snapshots, the dedicated route tests of alert_rule_validation_tests and the evaluator test (VEZHA-107)",
    ),
    (
        "create_alert_rule_refuses_a_group_of_another_cluster / create_alert_rule_refuses_a_group_that_does_not_exist / update_alert_rule_refuses_a_group_of_another_cluster / alert_eval::tests::a_group_whose_row_is_missing_never_fires_and_neither_do_its_rules / create_alert_rule_refuses_a_target_user_outside_the_cluster",
        "FIXED for new input by VEZHA-108 (this entry used to pin the gaps: a rule accepted any groupId, a group of ANOTHER cluster or one that does not exist, and any targetUserId): POST and PUT alert-rules now answer 400 0x00050023 for a groupId that is not a group of the rule's cluster (one answer, the same bytes, for a group of another cluster and for one that does not exist) and 400 0x00050024 for a targetUserId who is not a member of the cluster (owner, member, access-grant holder or platform admin: the dispatch's own check, VEZHA-132), checked after the 401/403/404 gates and the older body checks, before anything is written; PUT checks the target the same way and, since VEZHA-119, stores it. A rule STORED before the check with such a reference is untouched: the evaluator skips every rule that has a group_id on its standalone path, so a rule whose group row does not exist still never fires and nothing reports it (TESTING.md has the read-only SQL that finds them)",
    ),
    (
        "alert_eval::tests::a_group_incident_stored_before_vezha_111_is_still_auto_resolved_after_300_seconds_even_while_it_still_triggers / alert_eval::tests::a_group_fires_only_when_every_rule_of_it_triggered_and_reports_the_worst_severity / alert_eval::tests::dev111 / an_alert_rule_group_incident_is_published_named_resolved_and_shown_on_the_production_code_path",
        "FIXED for new incidents by VEZHA-111 (this entry used to pin: a group incident was created without a rule id or a metric key, its metadata only the group id, so the auto-resolve query found no rule and closed it 300 s after it started (the orphan grace) whatever the group's own cooldown was and although every rule of the group still breached, and the next telemetry opened a new incident (flapping every ~5 minutes); it published no `vezha.incident.started`; its notification named the server by id; and its metrics route answered `[]`, which the ticket had from code reading and the real-route test proves: it left no samples and had no metric key to look up). A group incident now stores its group id, the rules whose breach opened it and their metrics, publishes `vezha.incident.started` through the same function as a rule incident, names the server by alias or name (the canonical name of the incident DTO), copies the samples of its metrics (so the metrics route answers them), and auto-resolves by its GROUP's own cooldown through `effective_cooldown_secs` and only when its AND-condition is positively false (a rule of it evaluated and clear): never while every rule still breaches, never on a message that evaluated nothing. What stays, by decision: an incident ALREADY STORED before VEZHA-111 (metadata the group id alone) keeps the orphan grace of 300 s and the behaviour above (no backfill, no direct database change outside a migration); a group incident whose rules were all deleted or detached, or whose group was deleted (300 s, the group row being gone), closes once past its window without a verdict. Proven by `alert_eval::tests::dev111`, `dev111_parts` and the production-path test of this suite (VEZHA-111)",
    ),
    (
        "alert_eval::tests::a_rule_matching_several_label_sets_reports_the_worst_breaching_one_not_the_last",
        "FIXED by VEZHA-112 (this entry used to pin last-wins: with `/` at 99 critical and `/data` at 85 warning the incident was a Warning at 85). A rule without a dimension filter that matches several label sets of one metric (disk mounts, cores) still raises ONE incident per message, but it is now the WORST breach: highest severity, then the largest distance past the threshold of the level reached, then the smaller dimension hash (`is_worse_breach`), whatever the order of the metrics. What stays, by design: (1) only that one label set is reported in a message, so a label set that breaches but is never the worst gets no incident of its own while a worse one of the rule keeps being worst (a warning next to a critical one is not alerted until the critical one stops breaching); (2) the cooldown stays per rule and label set, so when the worst label set alternates between evaluations each of them opens one incident and then stays silent for its own cooldown; (3) two label sets that collide in `dim_hash` share one cooldown key (VEZHA-115). Proven by the evaluator tests (VEZHA-112)",
    ),
    (
        "alert_eval::tests::a_cooldown_under_sixty_seconds_is_raised_to_sixty_and_other_incident_types_do_not_count / alert_eval::tests::stale_incidents_are_closed_only_when_old_enough_and_no_longer_triggering",
        "FIXED by VEZHA-113 (this entry used to pin: firing clamped the cooldown to at least 60 s but auto-resolve used the rule's raw cooldown_seconds, so a rule with a 30 s cooldown had its incident closed after 30 s, before the guard that prevents a duplicate had expired): firing, the metric snapshots and auto-resolve all take the window from ONE function (`effective_cooldown_secs`, the configured cooldown, at least 60 s). What stays, by decision: an incident with no rule to ask (a deleted rule, a group incident, unreadable metadata) is closed 300 s after it started whatever the metric does; the 300 s is the named constant `ORPHAN_GRACE_SECS`, kept because group incidents take the same road (VEZHA-111 owns their metadata). Proven by `alert_eval::tests::dev113` and the evaluator tests above",
    ),
    (
        "alert_eval::tests::rules_are_cached_per_cluster_and_a_write_that_was_not_announced_waits_for_the_ttl",
        "the rule cache holds one cluster at a time for 30 s: a rule created, edited or deleted through the API is not seen by the evaluator for up to 30 s, and telemetry of servers from two clusters evicts each other's rules on every alternate message. Proven by the evaluator test (VEZHA-114)",
    ),
    (
        "alert_eval::tests::crafted_label_values_can_collide_in_the_dimension_hash / alert_eval::tests::the_dimension_hash_is_sixty_four_bits_of_sha256_or_default_and_a_wider_one_is_an_owner_decision / alert_eval::tests::the_critical_branch_is_checked_first_even_when_the_thresholds_are_misordered",
        "small quirks of the window, after VEZHA-115: the dimension hash is the first 8 bytes (64 bits) of sha256 of `k=v,k=v` without escaping, so {a: \"1,b=2\"} and {a: \"1\", b: \"2\"} share one window; the stored value is the key of the Redis windows and the `dim_hash` of every stored incident, so a wider or escaped hash would orphan both and is left as an OWNER DECISION (numbers and options in TESTING.md, VEZHA-115). FIXED by VEZHA-115: a sequence of 0 is a restart marker (it used to hide every gap after a stored 0) and POST / PUT refuse a pair of thresholds in which the warning level can never be reported (0x00050025); a rule STORED misordered is untouched and the critical branch is still checked first for it",
    ),
    (
        "notify::retry_tests::a_telegram_500_then_success_is_delivered_exactly_once_after_a_one_second_wait / notify::retry_tests::an_exhausted_delivery_writes_exactly_one_dead_letter_without_a_secret / alert_eval::tests::dev116::a_configured_link_host_is_in_the_message_of_every_channel_of_an_alert / alert_eval::tests::firing_an_incident_writes_the_row_the_event_the_snapshots_and_the_messages",
        "FIXED by VEZHA-116 (this entry used to pin that the notification worker had no retry, no dead letter and no feedback, so a refused mail or a Telegram 500 was logged once and the notification lost, and that the incident link in every message was the fixed host `https://app.vezha.io`; no snapshot recorded either, the pins were the notify test and the evaluator message assertion). A transient failure (a transport error, a timeout, a Telegram 5xx or 429, an SMTP 4xx) is now retried, 3 attempts in all waiting 1 s and 4 s; a permanent one is not; a delivery that ends failed leaves one bounded row in `notification_dead_letters` (channel, incident, kind, attempts, error class, time; no text, address or token). The link host is `INCIDENT_LINK_BASE_URL`, default `https://app.vezha.io` (the default message is unchanged, the assertion above is the pin). What stays: the requests travel as core-NATS publishes with no persistence, so one published while the worker is down is lost (CODE READING ONLY), and a dead letter is a record, not a redelivery queue (VEZHA-116)",
    ),
    // ---- the API says one thing and stores another ---------------------------
    (
        "create_channel_email_builds_the_config_from_the_address",
        "FIXED by VEZHA-117 (this entry used to pin that POST notifications/channels echoed `displayName` in its answer but never stored it: the probe showed channels with a display name 2 -> 2 and the next list showed null): the same INSERT now stores it, so the probe shows 2 -> 3, the answer shows the stored value and the list shows the same. The display name has exactly the rules of PUT display-name, which are the JSON extractor's alone: a string (a number, boolean, array or object is refused with the extractor's 422; `null` or an absent field means no name and stays NULL), with no length, trim or character rule, so an empty name is stored as `\"\"`, as PUT stores it. Unchanged: the answer's shape, authorisation first, the VEZHA-127 validation order and codes, the per-user cap. Proven by the snapshot and the tests in channel_config_route_tests (VEZHA-117)",
    ),
    (
        "update_alert_rule_null_clears_the_target_user_and_the_group / update_group_null_clears_the_channels",
        "FIXED by VEZHA-119 (these two cases used to pin the defect under the names `update_alert_rule_cannot_change_the_target_user_or_clear_the_group` and `update_group_cannot_clear_the_channels`: `groupId: null` and an absent groupId were the same, so a rule could leave a group only by the group being deleted; the `targetUserId` of a rule update was checked and dropped; a group's channelsJson could not be cleared, COALESCE kept the old value): PUT of a rule or a group now tells an ABSENT field (keep) from an explicit `null` (clear) for `groupId`, `channelsJson` and the rule's `targetUserId`, and a rule update STORES a `targetUserId` that passed create's check (0x00050024). The probes show rules attached to a group 3 -> 2 and rules targeting the manager 1 -> 0; the group answer shows `channelsJson: null`. What stays: a blank `channelsJson` text clears like `null`; an empty text is still no uuid for an id; a rule GROUP has no target user (no column, no field on create), so a `targetUserId` in a group body is not a field. Proven by the snapshots and alert_rule_clear_tests (VEZHA-119)",
    ),
    (
        "get_incident_names_the_server_by_its_name_not_its_hostname / list_incidents_as_owner_shows_all_newest_first / acknowledge_incident_ok / acknowledge_incident_twice_keeps_the_first_acknowledger_and_audits_once / the_same_incident_names_its_server_alike_on_the_list_the_read_and_the_acknowledge_for_every_role (dedicated test)",
        "FIXED by VEZHA-120 (the snapshots were re-recorded, see TESTING.md). An incident's server was named three ways: the list used alias, else hostname (`web-01.example.test`), else name (an EMPTY alias was kept as `\"\"`, list_incidents_of_an_empty_cluster); GET incident used alias (when not empty), else name (`web-01`); the acknowledge answer had `serverName: null`. Now ONE select (`INCIDENT_WITH_SERVER_NAME_SQL`) feeds all three: alias unless empty, else name, `null` only when the server row does not exist. Proven by the snapshots and the dedicated differential test of every route and role (VEZHA-120)",
    ),
    (
        "update_alert_rule_through_another_clusters_path_is_refused_like_an_unknown_rule / delete_alert_rule_through_another_clusters_path_is_refused_like_an_unknown_rule / delete_favorite_through_another_clusters_path_is_refused_like_an_unknown_favorite / get_group_through_another_clusters_path_is_refused_like_an_unknown_group / get_incident_through_another_clusters_path_is_refused_like_an_unknown_incident / integrity_watch_list_through_another_clusters_path_is_refused_like_an_unknown_server / acknowledge_incident_of_another_cluster_by_this_path_is_not_found",
        "FIXED by VEZHA-121 (the cases were re-recorded under new names: 200 / 204 -> 404 on the path of another cluster; the three `..._of_another_cluster_is_denied` incident and group reads 403 -> 404 and were renamed `..._is_refused_like_an_unknown_...` too; the integrity case was fixed by VEZHA-145). The {cluster_id} of the alert rule, rule group, process favourite and incident routes was ignored (access was decided from the object's own cluster, so nothing leaked, but a member of both clusters read, changed or deleted the object of B through the path of A, and a caller refused for B was told 403, which says the object exists); only acknowledge bound the incident to the path. Now ONE helper (`require_object_in_path_cluster`, the comparison of VEZHA-145's `path_cluster_owns_server`) makes an object of another cluster answer exactly like an unknown id of the route (its own 404 code and text), for every caller, before membership is looked at. The body `clusterId` that create requires is still ignored (create_alert_rule_ignores_the_cluster_id_of_the_body, unchanged: a separate decision). Proven by the snapshots and the matrix tests of `vezha121` (VEZHA-121)",
    ),
    // ---- roles are applied unevenly -----------------------------------------
    (
        "acknowledge_incident_by_a_manager_of_a_hidden_incident_is_not_found / acknowledge_incident_twice_keeps_the_first_acknowledger_and_audits_once / acknowledge_incident_that_has_ended_is_accepted / an_incident_starts_is_acknowledged_and_resolves_on_the_production_code_path (dedicated test)",
        "VEZHA-124 fixed three of the four defects the first snapshots pinned: a Manager acknowledges only the non-global incidents the list shows them (an incident no rule of theirs opened answers as an unknown id, 404 `0x00040018`; the role gates still answer first), acknowledging an already acknowledged incident answers the same 200 with the FIRST acknowledger and writes no audit row and no event (audit rows 1 -> 1, acknowledged incidents 1 -> 1), and the acknowledgement is recorded as an incident event of the kind `Acknowledged` (events 0 -> 1). The fourth is an OWNER DECISION kept as it was: an ended incident (`ended_at` set, the evaluator's only mark) can still be acknowledged, because the web UI offers the button on it and has no error branch for a refusal. Proven by the snapshots, the lifecycle test and the dedicated tests of VEZHA-124",
    ),
    (
        "update_group_by_the_cluster_admin_is_accepted / delete_group_by_the_cluster_admin_is_accepted / update_alert_rule_of_another_user_by_the_cluster_admin_is_accepted / delete_alert_rule_of_another_user_by_the_cluster_admin_is_accepted / delete_favorite_of_a_member_by_a_manager_is_denied / delete_favorite_of_a_member_by_the_cluster_owner / update_group_by_the_cluster_owner_is_accepted",
        "FIXED by VEZHA-125 (the four `..._is_denied` Admin cases were re-recorded under new names, 403 -> 200 / 204; the Admin cells of matrix_put_alert_rule, matrix_delete_alert_rule, matrix_put_alert_rule_group, matrix_delete_alert_rule_group and matrix_delete_process_favorite and the owner cell of the rule routes on a member's rule changed too): ownership was applied differently per object (a cluster Admin could not edit or delete anyone else's group, rule or favorite; the cluster OWNER could edit or delete anyone's group and favorite but not anyone's rule). ORCHESTRATOR DEFAULT pending the owner's veto: ONE rule for rules, groups and favorites (`caller_may_modify_cluster_object`, one helper for the five update/delete routes; a favorite has no update route): the item's CREATOR, a cluster Admin, the cluster Owner and a platform admin may update and delete it; another Manager or Viewer is refused with the route's own 403, a non-member as before. The one constant that tunes it is `CLUSTER_OBJECT_MODIFY_ANY_MIN_ROLE` in main.rs (the value `Owner` drops the Admin; the old per-resource rules come back only by reverting the VEZHA-125 commit; TESTING.md). Proven by the snapshots, the matrices and the `..._by_a_manager_is_denied` / `..._by_a_viewer_who_is_not_its_creator_is_denied` / `..._by_the_cluster_owner_is_accepted` cases",
    ),
    (
        "delete_channel_by_a_platform_admin_is_accepted / update_display_name_of_another_users_channel_is_not_found / update_display_name_by_a_platform_admin_is_not_found / delete_channel_of_another_user_is_not_found / send_otp_for_another_users_channel_is_not_found / send_otp_by_a_platform_admin_is_not_found / verify_otp_for_another_users_channel_is_not_found",
        "FIXED by VEZHA-126 (the cases `delete_channel_of_another_user_is_denied`, `send_otp_for_another_users_channel_is_denied`, `send_otp_by_a_platform_admin_is_denied_too` and `verify_otp_for_another_users_channel_is_denied` were re-recorded under new names, 403 -> 404): the four channel routes disagreed about other people's channels (delete 403 with a platform-admin override, display-name 404, send-otp / verify-otp 403 with no override). Now one helper (`require_channel_owner`) answers a channel that exists but belongs to someone else exactly like an unknown id (the route's own 404 code, the same text), for every caller that is not the owner; only delete keeps its platform-admin override. STILL OPEN as an OWNER DECISION: whether a platform admin may send a verification mail or verify a code for a user's channel (see TESTING.md). Proven by the snapshots and the VEZHA-126 tests",
    ),
    // ---- validation and shape ----------------------------------------------
    (
        "create_channel_email_from_a_malformed_raw_config_is_refused / create_channel_email_from_a_valid_raw_config_is_stored_as_typed / create_channel_email_with_a_control_character_in_the_address_is_refused / create_channel_telegram_without_a_chat_id_is_refused / create_channel_telegram_with_a_text_chat_id_is_refused / create_channel_type_is_matched_in_any_case_and_stored_canonical / create_channel_telegram_with_any_chat_id_is_accepted_unverified / create_channel_email_without_a_dot_in_the_domain_is_rejected / send_otp_for_a_telegram_channel / send_otp_for_a_channel_without_an_address_in_its_config",
        "FIXED by VEZHA-127 (the old cases `create_channel_email_from_a_raw_config_is_not_validated` and `create_channel_type_is_case_sensitive` were re-recorded under new names, 200 -> 400 and 400 -> 200): channel creation stored whatever `configJson` was sent. Now the type is matched in any ASCII letter case and stored as `Email` / `Telegram` (the spelling every consumer compares with); an Email config (the `email` field or a raw `{\"email\":...}` object) needs an address the mailbox parser of the sender reads, with an '@' and a '.' and no control character (0x00060002 from the field, 0x00060022 from a raw config; `{\"email\":` is refused and stores nothing); a Telegram config needs a JSON object with a non-zero integer `chat_id` (0x00060023: `{\"anything\":true}` and a text id are refused); `configJson` is capped at 8 KiB (0x00060021; one more byte is refused, tests in channel_config_route_tests). Fields the consumers do not read are kept, and a valid config is stored byte for byte. STILL TRUE: a Telegram channel created through the API stays unverified and send-otp refuses it ('OTP verification only for Email channels'), so it never receives anything (the bot's /link command is the only way to a verified one: CODE READING, exercised from the other side by the notify tests); a stored config without an address still fails send-otp with 'no email in channel config' (channels stored before VEZHA-127 are not touched). Proven by the snapshots and the channel_config tests (VEZHA-127)",
    ),
    (
        "integrity_diff_start_refuses_a_malformed_stamp_made_of_the_allowed_letters / integrity_watch_create_refuses_the_filesystem_root / integrity_diff_fetch_refuses_an_invalid_watch_id / integrity_watch_create_pattern_with_a_newline_is_refused / a_watch_path_of_4096_bytes_is_accepted_and_one_more_byte_is_not (dedicated test) / integrity_watch_create_accepts_a_windows_path",
        "FIXED by VEZHA-128 (the first four cases were re-recorded as refusals: 200 with a relayed command -> 400 and no command): validation of what is forwarded to the agent was shape-only, and is now exact before anything is published. A snapshot stamp was any 16 characters of digits, T and Z (`TTTTTTTTTTTTTTTT`); it is now `baseline` or `YYYYMMDDTHHMMSSZ` of a date and time that exist (0x000D0045; wrong length stays 0x000D0044). The watch root `/` was accepted; `/` and what normalises to it (`//`, `/./`, `/a/..`) answer 400 0x000D0048, every other root is passed on as written. The diff status / fetch / delete routes did not validate the watch id (only the report id); they now answer 0x000D0035 / 0x000D0036 like the other watch routes. An include / exclude pattern containing a newline was silently split in two on the agent (patterns travel newline-joined); a newline, CR, tab or any other control character now answers 400 0x000D0049 (NUL keeps 0x000D0046). QA: the root of a Windows drive (`C:\\`, `c:/`) is refused like `/` (0x000D0048), and a control character in the path (0x000D0042) or in the name (0x000D004A) is refused. STILL OPEN: the first path byte is the only absoluteness test (`C:` anything is a Windows path), and the agent also splits a pattern at a comma. Proof: the snapshots and the tests `the_integrity_proxies_refuse_malformed_input_and_publish_nothing` / `the_integrity_input_checks_run_after_the_authentication_the_role_and_the_licence_gates` (VEZHA-128)",
    ),
    (
        "integrity_watch_list_on_a_server_without_a_total_licence / integrity_watch_list_as_a_platform_admin_skips_the_total_licence / integrity_snapshot_run_now_as_a_platform_admin_skips_the_total_licence_and_is_audited / forensic_start_as_a_platform_admin_still_needs_the_total_licence",
        "FIXED by VEZHA-129 (the case `integrity_watch_list_on_a_server_without_a_total_licence_talks_about_web_logs` was re-recorded under the new name, same 403 0x000D0032, new text): the twelve integrity routes shared the licence gate of the web forensics routes, so a caller without the Total licence read `Web log forensics requires the Total license` about directory integrity, and a platform admin was refused like anybody else (every other route with an admin override lets the platform admin through). Now the integrity routes have their own gate (`require_integrity_license`): the same check, the text `Directory integrity monitoring requires the Total license` (same code 0x000D0032: no client reads the text, and forensics shares the code), and a platform admin is exempt (the licence is not even read; the command reaches the agent and an accepted write leaves its audit row as before: the run-now case shows `audit_log rows 3 -> 4`). An ORCHESTRATOR DEFAULT pending an owner veto (the owner answered `no preference`), see TESTING.md. UNCHANGED on purpose: the four forensic routes keep their text AND their refusal of a platform admin (`forensic_start_as_a_platform_admin_still_needs_the_total_licence`, same bytes as before). Proven by the snapshots and the matrices of suite 5 (VEZHA-129)",
    ),
    (
        "create_alert_rule_bad_body_is_rejected_before_authentication / forensic_start_bad_body_is_rejected_before_authentication / list_incidents_bad_page_is_rejected_before_authentication / create_alert_rule_missing_fields_is_rejected_by_the_extractor / list_incidents_page_must_be_a_number",
        "for a caller WITH a credential the refusals of the body and query extractors are text/plain, not the `{code,error}` envelope; FIXED for the anonymous caller by VEZHA-94 (layer auth_first.rs: the *_before_authentication snapshots are 401 now); a required body `clusterId` is demanded by the extractor although the handler never uses it (also pinned for suite 3). Proven by the snapshots (VEZHA-94)",
    ),
    (
        "matrix_memory_plain_user_every_route / create_group_in_memory_needs_a_database / create_favorite_in_memory_needs_a_database / acknowledge_incident_in_memory_needs_a_database / get_incident_metrics_in_memory_needs_a_database / verify_otp_in_memory_needs_a_database / send_otp_without_smtp_is_refused_before_anything_else / telegram_link_in_memory_hands_out_a_token_it_never_stores / create_channel_in_memory_works_without_a_database",
        "without a business database (a development fallback) groups, favorites, acknowledge, incident metrics and the code check answer 'DB required' / 'no database' as 500 (or 404 for reads and updates), the list routes answer [] , channel creation WORKS in memory only, and the Telegram link route hands out a token that is stored nowhere (it can never be redeemed). Send-otp checks the SMTP configuration before it looks at the channel, so an unconfigured server answers 500 0x00060009 even for a channel that does not exist. Proven by the snapshots (VEZHA-131)",
    ),
    (
        "alert_eval::tests::a_still_breaching_incident_stays_open_while_the_window_is_warming_up_after_a_reconnect",
        "FIXED by VEZHA-133 (this entry used to pin the flapping: auto-resolve closed an incident when the CURRENT message did not trigger its rule, so on the first two messages of a new agent session, when the window has no average yet, a metric still far past the threshold closed an incident older than the rule's cooldown, and it was reopened when the window was warm). An incident is now auto-resolved only when this message POSITIVELY found its condition clear (`Verdicts`): the series was evaluated and is under every enabled threshold. An evaluation that is indeterminate (the window reports no average: a new session or a gap in the sequence; the message carries no sample of the metric or of the dimension, which is also what ingest screening leaves; the rule's dimension filter does not match) resolves nothing. What stays, by design: (1) an incident whose series is never evaluated again (the rule's metric or filter was edited, a mount that no longer reports) is not auto-resolved; (2) a group incident, and an incident of a deleted rule or with no readable metadata, has no rule to evaluate and is closed as before (VEZHA-111, VEZHA-113); (3) an open incident older than its cooldown still lets the next warm message open another one, as in steady state; (4) a rule with several label sets resolves per label set: a label set that is clear closes its own incident while another label set of the rule still breaches. Proven by the evaluator tests in `alert_eval/tests/dev133.rs` (VEZHA-133)",
    ),
    (
        "notify::tests::one_peer_that_never_answers_does_not_stall_the_notifications_behind_it",
        "FIXED by VEZHA-134 (the proof test was renamed from `..._stalls_every_later_notification`, this entry kept its old name until VEZHA-78 F6 found it): the dispatcher handles one request at a time and its HTTP client is `reqwest::Client::new()` with no timeout: a Telegram request that is never answered holds up every notification behind it, mail included (proven here for 1.5 s of observation; that no timeout ever fires is CODE READING ONLY) (VEZHA-134)",
    ),
    (
        "create_favorite_the_same_pattern_in_another_case_is_accepted / create_favorite_duplicate_pattern_is_a_conflict",
        "the duplicate check of POST process-favorites compares the pattern byte for byte: `NGINX: MASTER` is accepted next to `nginx: master` (proven by the snapshot). Its race (a read followed by an insert, so two concurrent requests could both pass) is closed since VEZHA-135: a unique index on (cluster, pattern) and an insert that does nothing on a conflict (the concurrent case is forty_concurrent_creates_of_one_favourite_leave_exactly_one_row); a database that already holds duplicates starts without the index and with a warning (VEZHA-135)",
    ),
];

/// Snapshots written by dedicated tests rather than by the case table: none.
const EXTRA_SNAPSHOTS: &[&str] = &[];

pub(crate) static SUITE: Suite = Suite {
    name: SUITE_NAME,
    in_scope,
    cases,
    matrices,
    seed,
    seed_metrics: Some(seed_metrics),
    metrics_note: "recent cpu.total samples for both servers of cluster A (10 and 30 for web-01, 5 for db-01) and two older ones for web-01 (20 and 40, 125 s and 170 s before incident-cpu started)",
    db_note: "database: disposable Postgres with the cluster fixture (9 users, clusters A/B/C, servers web-01/db-01/b-01) plus the alerts additions (rules, groups, favorites, incidents of every state, notification channels, two stored email codes)",
    strict_coverage: true,
    uncovered_routes: UNCOVERED_ROUTES,
    uncovered_behaviours: UNCOVERED_BEHAVIOURS,
    pinned: PINNED_QUESTIONABLE,
    extra_snapshots: EXTRA_SNAPSHOTS,
};

/// The in-scope predicate: alert rules / groups, process favorites, incidents,
/// notifications, and the forensic / integrity proxies under a server.
fn in_scope(path: &str) -> bool {
    if path == "/api/alert-rules" || path.starts_with("/api/notifications/") {
        return true;
    }
    let Some(rest) = path.strip_prefix("/api/clusters/") else {
        return false;
    };
    let segments: Vec<&str> = rest.split('/').skip(1).collect();
    matches!(
        segments.as_slice(),
        [
            "alert-rules" | "alert-rule-groups" | "process-favorites" | "incidents",
            ..
        ] | ["servers", _, "web-stats" | "integrity", ..]
    )
}

#[test]
fn the_in_scope_predicate_selects_the_alert_notification_and_agent_proxy_routes() {
    for path in [
        "/api/alert-rules",
        "/api/clusters/{cluster_id}/alert-rules",
        "/api/clusters/{cluster_id}/alert-rules/{rule_id}",
        "/api/clusters/{cluster_id}/alert-rule-groups/{group_id}",
        "/api/clusters/{cluster_id}/process-favorites/{favorite_id}",
        "/api/clusters/{cluster_id}/incidents/{incident_id}/acknowledge",
        "/api/notifications/channels/{channel_id}/verify-otp",
        "/api/notifications/telegram/link",
        "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report/{report_id}/chunk",
        "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches",
    ] {
        assert!(in_scope(path), "{path}");
    }
    for path in [
        "/api/clusters",
        "/api/clusters/{cluster_id}/stats",
        "/api/clusters/{cluster_id}/audit",
        "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers",
        "/api/clusters/{cluster_id}/servers/{server_id}/live-telemetry",
        "/api/clusters/{cluster_id}/servers/{server_id}/terminal",
        "/api/clusters/{cluster_id}/servers/{server_id}/license-log",
        "/api/platform-admin/users",
        "/api/notifications",
        "",
    ] {
        assert!(!in_scope(path), "{path}");
    }
}

#[test]
fn in_scope_routes_are_covered_or_listed() {
    assert_in_scope_routes_covered_or_listed(&SUITE);
}

#[test]
fn every_route_has_a_recorded_success_and_denial() {
    assert_every_route_has_a_success_and_a_denial(&SUITE);
}

#[test]
fn every_route_has_a_recorded_database_tier_denial_of_an_authenticated_caller() {
    assert_every_route_has_a_database_tier_denial(&SUITE);
}

#[test]
fn case_names_are_unique_and_snapshot_safe() {
    assert_case_names_unique_and_snapshot_safe(&SUITE);
}

#[test]
fn every_recorded_snapshot_belongs_to_a_case_or_matrix() {
    assert_no_orphan_snapshots(&SUITE);
}

#[test]
fn every_case_and_matrix_has_a_recorded_snapshot() {
    assert_every_case_has_a_recorded_snapshot(&SUITE);
}

#[test]
fn uncovered_and_pinned_entries_are_documented_with_a_reason() {
    assert_reasons_documented(&SUITE);
}

#[tokio::test]
async fn in_memory_cases_match_their_snapshots() {
    run_suite(&SUITE, Tier::Memory).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_cases_match_their_snapshots() {
    run_suite(&SUITE, Tier::Database).await;
}

// ---------------------------------------------------------------------------
// The database world
// ---------------------------------------------------------------------------

/// `(id name for `{...}` templates, label shown in snapshots)` added to the
/// cluster fixture's names.
const NAMED: &[(&str, &str)] = &[
    ("rule_id", "rule-owner"),
    ("manager_rule_id", "rule-manager"),
    ("viewer_rule_id", "rule-viewer"),
    ("foreign_rule_id", "rule-foreign"),
    ("group_id", "group-manager"),
    ("owner_group_id", "group-owner"),
    ("foreign_group_id", "group-foreign"),
    ("favorite_id", "favorite-owner"),
    ("viewer_favorite_id", "favorite-viewer"),
    ("foreign_favorite_id", "favorite-foreign"),
    ("acked_incident_id", "incident-acked"),
    ("resolved_incident_id", "incident-resolved"),
    ("meta_incident_id", "incident-cpu"),
    ("foreign_incident_id", "incident-foreign"),
    ("owner_channel_id", "channel-owner-email"),
    ("owner_unverified_channel_id", "channel-owner-unverified"),
    ("owner_telegram_channel_id", "channel-owner-telegram"),
    ("owner_no_address_channel_id", "channel-owner-no-address"),
    ("owner_bad_address_channel_id", "channel-owner-bad-address"),
    ("viewer_channel_id", "channel-viewer"),
    ("foreign_channel_id", "channel-foreign"),
    ("empty_alias_server_id", "server-cache"),
    ("empty_alias_incident_id", "incident-cache"),
    ("watch_id", "watch-1"),
    ("report_id", "report-1"),
];

/// The extra rows; `@name@` is replaced by the id of that name. Every ordering
/// column is made explicit, so list orders never depend on ties.
const ALERTS_WORLD_SQL: &str = "
UPDATE incidents SET created_at = NOW() - interval '5 hours' WHERE id = '@incident_id@';
UPDATE incidents SET created_at = NOW() - interval '4 hours' WHERE id = '@cluster_incident_id@';
UPDATE incidents SET created_at = NOW() - interval '30 hours' WHERE id = '@empty_incident_id@';
UPDATE incident_events SET created_at = NOW() - interval '1 hour' WHERE incident_id = '@incident_id@';
UPDATE alert_rules SET created_at = NOW() - interval '1 hour';
UPDATE process_favorites SET created_at = NOW() - interval '1 hour';

INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds, channels_json, created_at) VALUES
  ('@group_id@', '@manager_user_id@', '@cluster_id@', 'cpu and memory', 600, '[\"email\"]', NOW() - interval '6 hours'),
  ('@owner_group_id@', '@owner_user_id@', '@cluster_id@', 'owner group', 300, NULL, NOW() - interval '5 hours'),
  ('@foreign_group_id@', '@other_owner_user_id@', '@other_cluster_id@', 'foreign group', 300, NULL, NOW() - interval '4 hours');

INSERT INTO alert_rules (id, user_id, cluster_id, metric_key, dimension_filter_json, comparator, warn_enabled,
                         warn_threshold, crit_enabled, crit_threshold, cooldown_seconds, channels_json,
                         target_user_id, group_id, created_at) VALUES
  ('@rule_id@', '@owner_user_id@', '@cluster_id@', 'cpu.total', '{\"core\":\"all\"}', 'Above', true, 80, true, 95,
   300, '[\"email\"]', NULL, '@group_id@', NOW() - interval '10 hours'),
  ('@manager_rule_id@', '@manager_user_id@', '@cluster_id@', 'mem.used_pct', NULL, 'Below', true, 20, false, 0,
   120, NULL, '@manager_user_id@', '@group_id@', NOW() - interval '9 hours'),
  ('@viewer_rule_id@', '@user_id@', '@cluster_id@', 'disk.used_pct', NULL, 'Above', true, 90, true, 98,
   300, NULL, NULL, NULL, NOW() - interval '8 hours'),
  ('@foreign_rule_id@', '@other_owner_user_id@', '@other_cluster_id@', 'cpu.total', NULL, 'Above', true, 85, false, 0,
   300, NULL, NULL, '@foreign_group_id@', NOW() - interval '7 hours');

INSERT INTO process_favorites (id, user_id, cluster_id, cmdline_pattern, display_name, created_at) VALUES
  ('@favorite_id@', '@owner_user_id@', '@cluster_id@', 'nginx: master', 'nginx', NOW() - interval '3 hours'),
  ('@viewer_favorite_id@', '@user_id@', '@cluster_id@', 'postgres', 'postgres', NOW() - interval '2 hours'),
  ('@foreign_favorite_id@', '@other_owner_user_id@', '@other_cluster_id@', 'redis', 'redis', NOW() - interval '1 hour');

-- incidents of every state: acknowledged + ended, ended only, running with the
-- metadata the evaluator writes (so the metrics route finds its rule), and one
-- of another cluster.
INSERT INTO incidents (id, cluster_id, title, server_id, type, severity, is_global, started_at, ended_at,
                       acknowledged_at, acknowledged_by, metadata_json, created_at) VALUES
  ('@acked_incident_id@', '@cluster_id@', 'Memory pressure on web-01', '@server_id@', 'MetricAlert', 'Warning', false,
   NOW() - interval '3 hours', NOW() - interval '2 hours', NOW() - interval '150 minutes', '@admin_user_id@', NULL,
   NOW() - interval '3 hours'),
  ('@resolved_incident_id@', '@cluster_id@', 'Disk almost full on db-01', '@db_server_id@', 'MetricAlert', 'Critical', false,
   NOW() - interval '6 hours', NOW() - interval '5 hours', NULL, NULL,
   '{\"rule_id\":\"@viewer_rule_id@\",\"metric_key\":\"disk.used_pct\",\"avg_value\":97.5,\"threshold\":90}',
   NOW() - interval '6 hours'),
  ('@meta_incident_id@', '@cluster_id@', 'cpu.total Critical threshold breached', '@server_id@', 'MetricAlert', 'Critical', false,
   NOW() - interval '9 minutes', NULL, NULL, NULL,
   '{\"rule_id\":\"@rule_id@\",\"metric_key\":\"cpu.total\",\"avg_value\":97.5,\"threshold\":95}',
   NOW() - interval '9 minutes'),
  ('@foreign_incident_id@', '@other_cluster_id@', 'Foreign incident', '@other_server_id@', 'MetricAlert', 'Warning', false,
   NOW() - interval '1 hour', NULL, NULL, NULL, NULL, NOW() - interval '1 hour');
INSERT INTO incident_events (id, incident_id, event_type, message, created_at) VALUES
  (gen_random_uuid(), '@meta_incident_id@', 'AlertTriggered',
   'Metric cpu.total Critical threshold breached: avg=97.50, threshold=95', NOW() - interval '9 minutes'),
  (gen_random_uuid(), '@acked_incident_id@', 'AlertTriggered',
   'Metric mem.used_pct Warning threshold breached: avg=91.00, threshold=90', NOW() - interval '3 hours'),
  (gen_random_uuid(), '@acked_incident_id@', 'AutoResolved', 'Metric returned to normal range', NOW() - interval '2 hours');

-- a second stored metric snapshot for the base incident (the fallback of the
-- metrics route is ordered by time), and a server whose alias is the EMPTY
-- string, with an incident (cluster C, which has no other server)
INSERT INTO incident_metric_snapshots (incident_id, server_id, metric_key, metric_value, recorded_at) VALUES
  ('@incident_id@', '@server_id@', 'cpu.total', 91.0, NOW() - interval '55 minutes');
INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode, alias,
                     ip_stick_mode, agent_version, arch, created_at) VALUES
  ('@empty_alias_server_id@', '@empty_cluster_id@', 'cache-01', 'cache-01.example.test', 'linux', '', false, 'Active',
   '', true, '0.8.30', 'x86_64', NOW() - interval '1 day');
INSERT INTO incidents (id, cluster_id, title, server_id, type, severity, is_global, started_at, created_at) VALUES
  ('@empty_alias_incident_id@', '@empty_cluster_id@', 'Cache is slow', '@empty_alias_server_id@', 'MetricAlert', 'Warning',
   false, NOW() - interval '2 hours', NOW() - interval '2 hours');

-- Notification channels: the owner's (verified email with a display name, an
-- unverified email, a verified Telegram chat, an email with no address in its
-- config, an email whose address does not parse), the viewer's (unverified, with
-- a stored code TEST-CODE), and another user's.
INSERT INTO notification_channels (id, user_id, type, config_json, display_name, verified, created_at) VALUES
  ('@owner_channel_id@', '@owner_user_id@', 'Email', '{\"email\":\"owner@vezha.test\"}', 'Primary', true, NOW() - interval '10 hours'),
  ('@owner_unverified_channel_id@', '@owner_user_id@', 'Email', '{\"email\":\"owner-alt@vezha.test\"}', NULL, false, NOW() - interval '9 hours'),
  ('@owner_telegram_channel_id@', '@owner_user_id@', 'Telegram', '{\"chat_id\":424242}', 'Phone', true, NOW() - interval '8 hours'),
  ('@owner_no_address_channel_id@', '@owner_user_id@', 'Email', '{\"mail\":\"typo@vezha.test\"}', NULL, false, NOW() - interval '7 hours'),
  ('@owner_bad_address_channel_id@', '@owner_user_id@', 'Email', '{\"email\":\"not an address\"}', NULL, false, NOW() - interval '6 hours'),
  ('@viewer_channel_id@', '@user_id@', 'Email', '{\"email\":\"viewer@vezha.test\"}', NULL, false, NOW() - interval '5 hours'),
  ('@foreign_channel_id@', '@other_owner_user_id@', 'Email', '{\"email\":\"other@vezha.test\"}', NULL, true, NOW() - interval '4 hours');
INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES
  ('email_verify', '@viewer_channel_id@', 'TEST-CODE', NOW() + interval '10 minutes'),
  ('email_verify', '@owner_no_address_channel_id@', '999999', NOW() - interval '1 minute');
";

/// The metrics stand-in of suite 2 plus two older cpu samples of web-01 that
/// sit 125 s and 170 s before `incident-cpu` started: the metrics route reads
/// from half the rule's 300 s cooldown before the start (150 s), so the first
/// is inside the range and the second is outside it.
fn seed_metrics<'a>(db: &'a TestDb, fixture: &'a Fixture) -> LocalBoxFuture<'a, ()> {
    Box::pin(async move {
        cluster_fixture::seed_metrics(db, fixture).await;
        let client = connect_postgres(db.url(), "alerts-metrics-stand-in")
            .await
            .expect("connect to the metrics stand-in");
        client
            .execute(
                "INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) VALUES
                   ($1, 'cpu.total', 20, NOW() - interval '665 seconds'),
                   ($1, 'cpu.total', 40, NOW() - interval '710 seconds')",
                &[&fixture.id("server_id").to_string()],
            )
            .await
            .expect("seed the older samples");
    })
}

/// The cluster fixture of suite 2 plus the rows above.
fn seed(db: &TestDb) -> LocalBoxFuture<'_, Fixture> {
    Box::pin(async move {
        let mut fixture = cluster_fixture::seed(db).await;
        let client = connect_postgres(db.url(), "alerts-fixture")
            .await
            .expect("connect to the test database");
        for (name, label) in NAMED {
            let id = Uuid::new_v4();
            fixture.ids.push(((*name).to_string(), id));
            fixture.labels.push((id, (*label).to_string()));
        }
        let mut sql = ALERTS_WORLD_SQL.to_string();
        for (name, id) in &fixture.ids {
            sql = sql.replace(&format!("@{name}@"), &id.to_string());
        }
        assert!(!sql.contains("_id@"), "an id placeholder was not replaced");
        client
            .batch_execute(&sql)
            .await
            .expect("seed the alerts fixture");
        fixture
    })
}

// ---------------------------------------------------------------------------
// Routes, bodies and probes
// ---------------------------------------------------------------------------

const MY_RULES: &str = "/api/alert-rules";
const RULES: &str = "/api/clusters/{cluster_id}/alert-rules";
const RULE: &str = "/api/clusters/{cluster_id}/alert-rules/{rule_id}";
const GROUPS: &str = "/api/clusters/{cluster_id}/alert-rule-groups";
const GROUP: &str = "/api/clusters/{cluster_id}/alert-rule-groups/{group_id}";
const FAVORITES: &str = "/api/clusters/{cluster_id}/process-favorites";
const FAVORITE: &str = "/api/clusters/{cluster_id}/process-favorites/{viewer_favorite_id}";
const INCIDENTS: &str = "/api/clusters/{cluster_id}/incidents";
const INCIDENT: &str = "/api/clusters/{cluster_id}/incidents/{incident_id}";
const ACKNOWLEDGE: &str = "/api/clusters/{cluster_id}/incidents/{incident_id}/acknowledge";
const EVENTS: &str = "/api/clusters/{cluster_id}/incidents/{incident_id}/events";
const METRICS: &str = "/api/clusters/{cluster_id}/incidents/{meta_incident_id}/metrics";
const CHANNELS: &str = "/api/notifications/channels";
const CHANNEL: &str = "/api/notifications/channels/{owner_channel_id}";
const DISPLAY_NAME: &str = "/api/notifications/channels/{owner_channel_id}/display-name";
const TELEGRAM_LINK: &str = "/api/notifications/telegram/link";
const SEND_OTP: &str = "/api/notifications/channels/{owner_unverified_channel_id}/send-otp";
const VERIFY_OTP: &str = "/api/notifications/channels/{viewer_channel_id}/verify-otp";

const FORENSIC: &str = "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report";
const FORENSIC_REPORT: &str =
    "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report/{report_id}";
const FORENSIC_CHUNK: &str =
    "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report/{report_id}/chunk";
const WATCHES: &str = "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches";
const WATCH: &str = "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}";
const RESET_BASELINE: &str =
    "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}/reset-baseline";
const SNAPSHOTS: &str =
    "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}/snapshots";
const RUN_NOW: &str =
    "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}/snapshots/run-now";
const DIFF: &str =
    "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}/diff";
const DIFF_REPORT: &str =
    "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}/diff/{report_id}";
const DIFF_CHUNK: &str = "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}/diff/{report_id}/chunk";

const RULE_BODY: &str = r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","dimensionFilterJson":"{\"core\":\"all\"}","comparator":"Above","warnEnabled":true,"warnThreshold":70,"critEnabled":true,"critThreshold":90,"cooldownSeconds":600,"channelsJson":"[\"email\"]"}"#;
/// VEZHA-109: a filter that is not a JSON object of strings (the `key=value` spelling).
const MALFORMED_FILTER_RULE_BODY: &str = r#"{"clusterId":"{cluster_id}","metricKey":"disk.used_pct","dimensionFilterJson":"mount=/","comparator":"Above","warnEnabled":true,"warnThreshold":80,"critEnabled":false}"#;
const MALFORMED_FILTER_UPDATE_BODY: &str = r#"{"dimensionFilterJson":"mount=/"}"#;
const VALID_FILTER_UPDATE_BODY: &str = r#"{"dimensionFilterJson":"{\"mount\":\"/data\"}"}"#;
const MINIMAL_RULE_BODY: &str = r#"{"clusterId":"{cluster_id}","metricKey":"load.1m","comparator":"Above","warnEnabled":true,"warnThreshold":0,"critEnabled":false}"#;
const UPDATE_RULE_BODY: &str =
    r#"{"warnThreshold":65,"critEnabled":false,"cooldownSeconds":900,"comparator":"Below"}"#;
const GROUP_BODY: &str = r#"{"clusterId":"{cluster_id}","name":"disk and load","cooldownSeconds":120,"channelsJson":"[\"email\"]"}"#;
const UPDATE_GROUP_BODY: &str = r#"{"name":"renamed group","cooldownSeconds":45}"#;
const FAVORITE_BODY: &str =
    r#"{"clusterId":"{cluster_id}","cmdlinePattern":"redis-server","displayName":"redis"}"#;
const EMAIL_CHANNEL_BODY: &str =
    r#"{"type":"Email","email":"new-address@vezha.test","displayName":"Night shift"}"#;
const DISPLAY_NAME_BODY: &str = r#"{"displayName":"Renamed"}"#;
const VERIFY_BODY: &str = r#"{"otp":"TEST-CODE"}"#;
const WATCH_BODY: &str = r#"{"path":"/etc/nginx","name":"nginx config","includes":["**/*.conf"],"excludes":["*.bak","cache/**"]}"#;
const DIFF_BODY: &str = r#"{"fromTs":"baseline","toTs":"20260422T040000Z"}"#;
const FORENSIC_BODY: &str = r#"{"days":14}"#;

const P_RULES_A: (&str, &str) = (
    "alert rules of cluster A",
    "SELECT count(*) FROM alert_rules WHERE cluster_id = '{cluster_id}'",
);
const P_RULES: (&str, &str) = ("alert rules", "SELECT count(*) FROM alert_rules");
const P_GROUPS: (&str, &str) = (
    "alert rule groups",
    "SELECT count(*) FROM alert_rule_groups",
);
const P_GROUPED_RULES: (&str, &str) = (
    "rules attached to a group",
    "SELECT count(*) FROM alert_rules WHERE group_id IS NOT NULL",
);
const P_MALFORMED_FILTER_RULES: (&str, &str) = (
    "rules with the malformed filter `mount=/`",
    "SELECT count(*) FROM alert_rules WHERE dimension_filter_json = 'mount=/'",
);
const P_VALID_FILTER_RULES: (&str, &str) = (
    "rules with the filter {\"mount\":\"/data\"}",
    "SELECT count(*) FROM alert_rules WHERE dimension_filter_json = '{\"mount\":\"/data\"}'",
);
const P_FAVORITES: (&str, &str) = (
    "process favorites",
    "SELECT count(*) FROM process_favorites",
);
const P_ACKED: (&str, &str) = (
    "acknowledged incidents",
    "SELECT count(*) FROM incidents WHERE acknowledged_at IS NOT NULL",
);
const P_AUDIT: (&str, &str) = ("audit_log rows", "SELECT count(*) FROM audit_log");
const P_AUDIT_ACK: (&str, &str) = (
    "audit rows AcknowledgeIncident",
    "SELECT count(*) FROM audit_log WHERE action = 'AcknowledgeIncident'",
);
const P_EVENTS_ACK: (&str, &str) = (
    "incident events Acknowledged",
    "SELECT count(*) FROM incident_events WHERE event_type = 'Acknowledged'",
);
const P_CHANNELS: (&str, &str) = (
    "notification channels",
    "SELECT count(*) FROM notification_channels",
);
const P_VERIFIED: (&str, &str) = (
    "verified channels",
    "SELECT count(*) FROM notification_channels WHERE verified",
);
const P_NAMED: (&str, &str) = (
    "channels with a display name",
    "SELECT count(*) FROM notification_channels WHERE display_name IS NOT NULL",
);
const P_LINK_TOKENS: (&str, &str) = (
    "telegram link tokens",
    "SELECT count(*) FROM telegram_link_tokens",
);
const P_EMAIL_CODES: (&str, &str) = (
    "stored email verification codes",
    "SELECT count(*) FROM otps WHERE otp_type = 'email_verify'",
);

/// The probe set of the agent proxies: they touch no table of ours, and the
/// audit log is what a write route of this kind would be expected to feed.
const AUDIT_ONLY: &[(&str, &str)] = &[P_AUDIT];

const ACTORS: &[Actor] = &[
    Actor::Anonymous,
    Actor::As(Who::Admin),
    Actor::As(Who::Owner),
    Actor::As(Who::ClusterAdmin),
    Actor::As(Who::Manager),
    Actor::As(Who::Viewer),
    Actor::As(Who::Outsider),
    Actor::As(Who::Blocked),
    Actor::As(Who::Deleted),
];

const ANONYMOUS_ONLY: &[Actor] = &[Actor::Anonymous];
const MEMORY_USER_ONLY: &[Actor] = &[Actor::As(Who::User)];

/// Every in-scope route with a body that gets past the extractor, for the two
/// in-memory sweeps.
const ALL_ROUTES: &[(&str, &str, Option<&str>)] = &[
    ("GET", MY_RULES, None),
    ("POST", RULES, Some(RULE_BODY)),
    ("GET", RULES, None),
    ("PUT", RULE, Some(UPDATE_RULE_BODY)),
    ("DELETE", RULE, None),
    ("POST", GROUPS, Some(GROUP_BODY)),
    ("GET", GROUPS, None),
    ("GET", GROUP, None),
    ("PUT", GROUP, Some(UPDATE_GROUP_BODY)),
    ("DELETE", GROUP, None),
    ("POST", FAVORITES, Some(FAVORITE_BODY)),
    ("GET", FAVORITES, None),
    ("DELETE", FAVORITE, None),
    ("GET", INCIDENTS, None),
    ("GET", INCIDENT, None),
    ("POST", ACKNOWLEDGE, None),
    ("GET", EVENTS, None),
    ("GET", METRICS, None),
    ("POST", CHANNELS, Some(EMAIL_CHANNEL_BODY)),
    ("GET", CHANNELS, None),
    ("DELETE", CHANNEL, None),
    ("PUT", DISPLAY_NAME, Some(DISPLAY_NAME_BODY)),
    ("POST", TELEGRAM_LINK, None),
    ("POST", SEND_OTP, None),
    ("POST", VERIFY_OTP, Some(VERIFY_BODY)),
    ("POST", FORENSIC, Some(FORENSIC_BODY)),
    ("GET", FORENSIC_REPORT, None),
    ("DELETE", FORENSIC_REPORT, None),
    ("GET", FORENSIC_CHUNK, None),
    ("GET", WATCHES, None),
    ("POST", WATCHES, Some(WATCH_BODY)),
    ("GET", WATCH, None),
    ("PUT", WATCH, Some(WATCH_BODY)),
    ("DELETE", WATCH, None),
    ("POST", RESET_BASELINE, None),
    ("GET", SNAPSHOTS, None),
    ("POST", RUN_NOW, None),
    ("POST", DIFF, Some(DIFF_BODY)),
    ("GET", DIFF_REPORT, None),
    ("DELETE", DIFF_REPORT, None),
    ("GET", DIFF_CHUNK, None),
];

// ---------------------------------------------------------------------------
// The case table
// ---------------------------------------------------------------------------

fn cases() -> Vec<Case> {
    let mut all = memory_cases();
    all.extend(rule_cases());
    all.extend(group_cases());
    all.extend(favorite_cases());
    all.extend(incident_cases());
    all.extend(channel_cases());
    all.extend(otp_cases());
    all.extend(proxy_cases());
    all
}

/// Cases that need no database: they run in every `cargo test`. Without a
/// business database the stores are in memory; most routes then answer "not
/// found" because no cluster exists, and the group / favorite / incident-write
/// routes say a database is required.
fn memory_cases() -> Vec<Case> {
    let user = Who::User;
    vec![
        case("list_my_alert_rules_in_memory", "GET", MY_RULES).bearer_of(user),
        case("list_my_alert_rules_without_token", "GET", MY_RULES),
        case("create_alert_rule_in_memory_unknown_cluster", "POST", RULES)
            .bearer_of(user)
            .json(RULE_BODY),
        // VEZHA-109: on create the filter is checked before any lookup, so the answer is 400 even
        // here; on update it runs after the 404 / 403 gates (VEZHA-107 TL): see the update case below
        case(
            "create_alert_rule_in_memory_malformed_dimension_filter_is_rejected",
            "POST",
            RULES,
        )
        .bearer_of(user)
        .json(MALFORMED_FILTER_RULE_BODY),
        case(
            "list_cluster_alert_rules_in_memory_unknown_cluster",
            "GET",
            RULES,
        )
        .bearer_of(user),
        case("update_alert_rule_in_memory_unknown_rule", "PUT", RULE)
            .bearer_of(user)
            .json(UPDATE_RULE_BODY),
        case(
            "update_alert_rule_in_memory_malformed_dimension_filter_unknown_rule_is_not_found",
            "PUT",
            RULE,
        )
        .bearer_of(user)
        .json(MALFORMED_FILTER_UPDATE_BODY),
        case("delete_alert_rule_in_memory_unknown_rule", "DELETE", RULE).bearer_of(user),
        case("list_groups_in_memory_is_empty", "GET", GROUPS).bearer_of(user),
        case("get_group_in_memory_is_not_found", "GET", GROUP).bearer_of(user),
        case("create_group_in_memory_needs_a_database", "POST", GROUPS)
            .bearer_of(user)
            .json(GROUP_BODY),
        case("update_group_in_memory_is_not_found", "PUT", GROUP)
            .bearer_of(user)
            .json(UPDATE_GROUP_BODY),
        case("delete_group_in_memory_is_not_found", "DELETE", GROUP).bearer_of(user),
        case("list_favorites_in_memory_is_empty", "GET", FAVORITES).bearer_of(user),
        case(
            "create_favorite_in_memory_needs_a_database",
            "POST",
            FAVORITES,
        )
        .bearer_of(user)
        .json(FAVORITE_BODY),
        case("delete_favorite_in_memory_is_not_found", "DELETE", FAVORITE).bearer_of(user),
        case("list_incidents_in_memory_unknown_cluster", "GET", INCIDENTS).bearer_of(user),
        case("get_incident_in_memory_is_not_found", "GET", INCIDENT).bearer_of(user),
        case("get_incident_events_in_memory_is_not_found", "GET", EVENTS).bearer_of(user),
        case(
            "get_incident_metrics_in_memory_needs_a_database",
            "GET",
            METRICS,
        )
        .bearer_of(user),
        case(
            "acknowledge_incident_in_memory_needs_a_database",
            "POST",
            ACKNOWLEDGE,
        )
        .bearer_of(user),
        case(
            "create_channel_in_memory_works_without_a_database",
            "POST",
            CHANNELS,
        )
        .bearer_of(user)
        .json(EMAIL_CHANNEL_BODY),
        case("list_channels_in_memory_is_empty", "GET", CHANNELS).bearer_of(user),
        case("delete_channel_in_memory_is_not_found", "DELETE", CHANNEL).bearer_of(user),
        case(
            "update_display_name_in_memory_is_not_found",
            "PUT",
            DISPLAY_NAME,
        )
        .bearer_of(user)
        .json(DISPLAY_NAME_BODY),
        case(
            "telegram_link_in_memory_hands_out_a_token_it_never_stores",
            "POST",
            TELEGRAM_LINK,
        )
        .bearer_of(user),
        case(
            "send_otp_without_smtp_is_refused_before_anything_else",
            "POST",
            SEND_OTP,
        )
        .bearer_of(user),
        case("verify_otp_in_memory_needs_a_database", "POST", VERIFY_OTP)
            .bearer_of(user)
            .json(VERIFY_BODY),
        case(
            "forensic_start_in_memory_server_not_found",
            "POST",
            FORENSIC,
        )
        .bearer_of(user)
        .json(FORENSIC_BODY),
        case(
            "integrity_watch_list_in_memory_server_not_found",
            "GET",
            WATCHES,
        )
        .bearer_of(user),
        // extractors run before authentication: no token at all
        case(
            "create_alert_rule_bad_body_is_rejected_before_authentication",
            "POST",
            RULES,
        )
        .json("{}"),
        case(
            "forensic_start_bad_body_is_rejected_before_authentication",
            "POST",
            FORENSIC,
        )
        .json(r#"{"days":-1}"#),
        case(
            "list_incidents_bad_page_is_rejected_before_authentication",
            "GET",
            "/api/clusters/{cluster_id}/incidents?page=abc",
        ),
    ]
}

fn rule_cases() -> Vec<Case> {
    use Who::*;
    vec![
        // ---- GET /api/alert-rules ----------------------------------------
        case("list_my_alert_rules_as_owner", "GET", MY_RULES)
            .bearer_of(Owner)
            .shared_db(),
        case("list_my_alert_rules_as_viewer_shows_only_their_own", "GET", MY_RULES)
            .bearer_of(Viewer)
            .shared_db(),
        case("list_my_alert_rules_as_platform_admin_is_not_everything", "GET", MY_RULES)
            .bearer_of(Admin)
            .shared_db(),
        case("list_my_alert_rules_as_outsider_is_empty", "GET", MY_RULES)
            .bearer_of(Outsider)
            .shared_db(),
        // ---- GET cluster alert-rules --------------------------------------
        case("list_cluster_alert_rules_as_owner", "GET", RULES)
            .bearer_of(Owner)
            .shared_db(),
        case("list_cluster_alert_rules_as_viewer_sees_every_members_rules", "GET", RULES)
            .bearer_of(Viewer)
            .shared_db(),
        case("list_cluster_alert_rules_of_another_cluster_as_a_platform_admin", "GET",
            "/api/clusters/{other_cluster_id}/alert-rules")
            .bearer_of(Admin)
            .shared_db(),
        case("list_cluster_alert_rules_as_outsider_is_denied", "GET", RULES)
            .bearer_of(Outsider)
            .shared_db(),
        case("list_cluster_alert_rules_unknown_cluster", "GET",
            "/api/clusters/00000000-0000-0000-0000-000000000000/alert-rules")
            .bearer_of(Owner)
            .shared_db(),
        case("list_cluster_alert_rules_invalid_cluster_id", "GET",
            "/api/clusters/not-a-uuid/alert-rules")
            .bearer_of(Owner)
            .shared_db(),
        // ---- POST cluster alert-rules --------------------------------------
        case("create_alert_rule_ok", "POST", RULES)
            .bearer_of(Owner)
            .json(RULE_BODY)
            .own_db()
            .probes(&[P_RULES_A, P_AUDIT]),
        case("create_alert_rule_defaults", "POST", RULES)
            .bearer_of(Owner)
            .json(MINIMAL_RULE_BODY)
            .own_db()
            .probe(P_RULES_A.0, P_RULES_A.1),
        case("create_alert_rule_as_viewer_is_denied", "POST", RULES)
            .bearer_of(Viewer)
            .json(RULE_BODY)
            .own_db()
            .probe(P_RULES_A.0, P_RULES_A.1),
        case("create_alert_rule_as_outsider_is_denied", "POST", RULES)
            .bearer_of(Outsider)
            .json(RULE_BODY)
            .own_db()
            .probe(P_RULES.0, P_RULES.1),
        case("create_alert_rule_unknown_cluster", "POST",
            "/api/clusters/00000000-0000-0000-0000-000000000000/alert-rules")
            .bearer_of(Owner)
            .json(RULE_BODY)
            .own_db(),
        // VEZHA-107: the comparator, the cooldown and an enabled level's threshold are validated
        case("create_alert_rule_unknown_comparator_is_rejected", "POST", RULES)
            .bearer_of(Owner)
            .json(r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":">=","warnEnabled":true,"warnThreshold":80,"critEnabled":false}"#)
            .own_db()
            .probe(P_RULES_A.0, P_RULES_A.1),
        case("create_alert_rule_zero_cooldown_is_rejected", "POST", RULES)
            .bearer_of(Owner)
            .json(r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":80,"critEnabled":false,"cooldownSeconds":0}"#)
            .own_db()
            .probe(P_RULES_A.0, P_RULES_A.1),
        case("create_alert_rule_negative_cooldown_is_rejected", "POST", RULES)
            .bearer_of(Owner)
            .json(r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":80,"critEnabled":false,"cooldownSeconds":-5}"#)
            .own_db()
            .probe(P_RULES_A.0, P_RULES_A.1),
        case("create_alert_rule_cooldown_over_a_day_is_rejected", "POST", RULES)
            .bearer_of(Owner)
            .json(r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":80,"critEnabled":false,"cooldownSeconds":86401}"#)
            .own_db()
            .probe(P_RULES_A.0, P_RULES_A.1),
        case("create_alert_rule_enabled_warning_without_a_threshold_is_rejected", "POST", RULES)
            .bearer_of(Owner)
            .json(r#"{"clusterId":"{cluster_id}","metricKey":"load.1m","comparator":"Above","warnEnabled":true,"critEnabled":false}"#)
            .own_db()
            .probe(P_RULES_A.0, P_RULES_A.1),
        case("create_alert_rule_enabled_critical_without_a_threshold_is_rejected", "POST", RULES)
            .bearer_of(Owner)
            .json(r#"{"clusterId":"{cluster_id}","metricKey":"load.1m","comparator":"Above","warnEnabled":false,"critEnabled":true}"#)
            .own_db()
            .probe(P_RULES_A.0, P_RULES_A.1),
        case("create_alert_rule_accepts_the_bounds_of_the_cooldown_and_a_zero_threshold", "POST", RULES)
            .bearer_of(Owner)
            .json(r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"below","warnEnabled":true,"warnThreshold":0,"critEnabled":true,"critThreshold":-5,"cooldownSeconds":86400}"#)
            .own_db()
            .probe(P_RULES_A.0, P_RULES_A.1),
        case("create_alert_rule_refuses_a_group_of_another_cluster", "POST", RULES)
            .bearer_of(Owner)
            .json(r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":80,"critEnabled":false,"groupId":"{foreign_group_id}"}"#)
            .own_db()
            .probe("rules in groups", "SELECT count(*) FROM alert_rules WHERE group_id = '{foreign_group_id}'"),
        case("create_alert_rule_refuses_a_group_that_does_not_exist", "POST", RULES)
            .bearer_of(Owner)
            .json(r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":80,"critEnabled":false,"groupId":"00000000-0000-0000-0000-000000000000"}"#)
            .own_db()
            .probe(P_RULES_A.0, P_RULES_A.1),
        case("create_alert_rule_refuses_a_target_user_outside_the_cluster", "POST", RULES)
            .bearer_of(Owner)
            .json(r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":80,"critEnabled":false,"targetUserId":"{outsider_user_id}"}"#)
            .own_db()
            .probe(P_RULES_A.0, P_RULES_A.1),
        case("create_alert_rule_ignores_the_cluster_id_of_the_body", "POST", RULES)
            .bearer_of(Owner)
            .json(r#"{"clusterId":"{other_cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":80,"critEnabled":false}"#)
            .own_db()
            .probes(&[P_RULES_A, (
                "alert rules of cluster B",
                "SELECT count(*) FROM alert_rules WHERE cluster_id = '{other_cluster_id}'",
            )]),
        case("create_alert_rule_malformed_dimension_filter_is_rejected", "POST", RULES)
            .bearer_of(Owner)
            .json(MALFORMED_FILTER_RULE_BODY)
            .own_db()
            .probes(&[P_RULES_A, P_AUDIT, P_MALFORMED_FILTER_RULES]),
        case("create_alert_rule_invalid_target_user_id", "POST", RULES)
            .bearer_of(Owner)
            .json(r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":80,"critEnabled":false,"targetUserId":"nobody"}"#)
            .own_db(),
        case("create_alert_rule_invalid_group_id", "POST", RULES)
            .bearer_of(Owner)
            .json(r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":80,"critEnabled":false,"groupId":"nope"}"#)
            .own_db(),
        case("create_alert_rule_missing_fields_is_rejected_by_the_extractor", "POST", RULES)
            .bearer_of(Owner)
            .json(r#"{"metricKey":"cpu.total"}"#)
            .own_db(),
        case("create_alert_rule_a_fractional_threshold_is_rejected_by_the_extractor", "POST", RULES)
            .bearer_of(Owner)
            .json(r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":80.5,"critEnabled":false}"#)
            .own_db(),
        // ---- PUT cluster alert-rules/{id} ----------------------------------
        case("update_alert_rule_ok", "PUT", RULE)
            .bearer_of(Owner)
            .json(UPDATE_RULE_BODY)
            .own_db()
            .probes(&[P_RULES]),
        case("update_alert_rule_malformed_dimension_filter_is_rejected", "PUT", RULE)
            .bearer_of(Owner)
            .json(MALFORMED_FILTER_UPDATE_BODY)
            .own_db()
            .probes(&[P_MALFORMED_FILTER_RULES, P_VALID_FILTER_RULES]),
        case("update_alert_rule_valid_dimension_filter_is_accepted", "PUT", RULE)
            .bearer_of(Owner)
            .json(VALID_FILTER_UPDATE_BODY)
            .own_db()
            .probes(&[P_MALFORMED_FILTER_RULES, P_VALID_FILTER_RULES]),
        case("update_alert_rule_empty_body_changes_nothing", "PUT", RULE)
            .bearer_of(Owner)
            .json("{}")
            .own_db(),
        case("update_alert_rule_null_clears_the_target_user_and_the_group", "PUT",
            "/api/clusters/{cluster_id}/alert-rules/{manager_rule_id}")
            .bearer_of(Manager)
            .json(r#"{"targetUserId":null,"groupId":null}"#)
            .own_db()
            .probes(&[
                P_GROUPED_RULES,
                ("rules targeting the manager", "SELECT count(*) FROM alert_rules WHERE target_user_id = '{manager_user_id}'"),
            ]),
        case("update_alert_rule_by_a_platform_admin_is_accepted", "PUT", RULE)
            .bearer_of(Admin)
            .json(UPDATE_RULE_BODY)
            .own_db(),
        case("update_alert_rule_of_another_user_by_the_cluster_admin_is_accepted", "PUT", RULE)
            .bearer_of(ClusterAdmin)
            .json(UPDATE_RULE_BODY)
            .own_db(),
        case("update_alert_rule_of_a_member_by_the_cluster_owner_is_accepted", "PUT",
            "/api/clusters/{cluster_id}/alert-rules/{manager_rule_id}")
            .bearer_of(Owner)
            .json(UPDATE_RULE_BODY)
            .own_db(),
        case("update_alert_rule_of_another_user_by_a_manager_is_denied", "PUT", RULE)
            .bearer_of(Manager)
            .json(UPDATE_RULE_BODY)
            .own_db(),
        case("update_alert_rule_through_another_clusters_path_is_refused_like_an_unknown_rule", "PUT",
            "/api/clusters/{other_cluster_id}/alert-rules/{rule_id}")
            .bearer_of(Owner)
            .json(UPDATE_RULE_BODY)
            .own_db(),
        case("update_alert_rule_refuses_a_group_of_another_cluster", "PUT", RULE)
            .bearer_of(Owner)
            .json(r#"{"groupId":"{foreign_group_id}"}"#)
            .own_db()
            .probe(P_GROUPED_RULES.0, P_GROUPED_RULES.1),
        case("update_alert_rule_unknown_rule", "PUT",
            "/api/clusters/{cluster_id}/alert-rules/00000000-0000-0000-0000-000000000000")
            .bearer_of(Owner)
            .json(UPDATE_RULE_BODY)
            .own_db(),
        case("update_alert_rule_invalid_rule_id", "PUT",
            "/api/clusters/{cluster_id}/alert-rules/not-a-uuid")
            .bearer_of(Owner)
            .json(UPDATE_RULE_BODY)
            .own_db(),
        case("update_alert_rule_invalid_group_id", "PUT", RULE)
            .bearer_of(Owner)
            .json(r#"{"groupId":"nope"}"#)
            .own_db(),
        // VEZHA-107: the same checks as the create route, on the request merged with the rule
        case("update_alert_rule_unknown_comparator_is_rejected", "PUT", RULE)
            .bearer_of(Owner)
            .json(r#"{"metricKey":"mem.used_pct","comparator":">"}"#)
            .own_db()
            .probes(&[P_RULES]),
        case("update_alert_rule_zero_cooldown_is_rejected", "PUT", RULE)
            .bearer_of(Owner)
            .json(r#"{"cooldownSeconds":0}"#)
            .own_db()
            .probes(&[P_RULES]),
        case("update_alert_rule_cooldown_over_a_day_is_rejected", "PUT", RULE)
            .bearer_of(Owner)
            .json(r#"{"cooldownSeconds":86401}"#)
            .own_db()
            .probes(&[P_RULES]),
        case("update_alert_rule_enabling_a_level_without_a_threshold_is_rejected", "PUT",
            "/api/clusters/{cluster_id}/alert-rules/{manager_rule_id}")
            .bearer_of(Manager)
            .json(r#"{"critEnabled":true}"#)
            .own_db(),
        case("update_alert_rule_enabling_a_level_with_a_zero_threshold_is_accepted", "PUT",
            "/api/clusters/{cluster_id}/alert-rules/{manager_rule_id}")
            .bearer_of(Manager)
            .json(r#"{"critEnabled":true,"critThreshold":0}"#)
            .own_db(),
        case("update_alert_rule_repeating_enabled_on_an_enabled_level_is_accepted", "PUT", RULE)
            .bearer_of(Owner)
            .json(r#"{"warnEnabled":true,"critEnabled":true}"#)
            .own_db(),
        // ---- DELETE cluster alert-rules/{id} --------------------------------
        case("delete_alert_rule_ok", "DELETE", RULE)
            .bearer_of(Owner)
            .own_db()
            .probes(&[P_RULES, P_GROUPED_RULES]),
        case("delete_alert_rule_by_a_platform_admin_is_accepted", "DELETE", RULE)
            .bearer_of(Admin)
            .own_db()
            .probe(P_RULES.0, P_RULES.1),
        case("delete_alert_rule_of_another_user_by_the_cluster_admin_is_accepted", "DELETE", RULE)
            .bearer_of(ClusterAdmin)
            .own_db()
            .probe(P_RULES.0, P_RULES.1),
        case("delete_alert_rule_of_a_member_by_the_cluster_owner_is_accepted", "DELETE",
            "/api/clusters/{cluster_id}/alert-rules/{manager_rule_id}")
            .bearer_of(Owner)
            .own_db()
            .probe(P_RULES.0, P_RULES.1),
        case("delete_alert_rule_of_another_user_by_a_manager_is_denied", "DELETE", RULE)
            .bearer_of(Manager)
            .own_db()
            .probe(P_RULES.0, P_RULES.1),
        case("delete_alert_rule_through_another_clusters_path_is_refused_like_an_unknown_rule", "DELETE",
            "/api/clusters/{other_cluster_id}/alert-rules/{rule_id}")
            .bearer_of(Owner)
            .own_db()
            .probe(P_RULES.0, P_RULES.1),
        case("delete_alert_rule_unknown_rule", "DELETE",
            "/api/clusters/{cluster_id}/alert-rules/00000000-0000-0000-0000-000000000000")
            .bearer_of(Owner)
            .own_db(),
        case("delete_alert_rule_invalid_rule_id", "DELETE",
            "/api/clusters/{cluster_id}/alert-rules/not-a-uuid")
            .bearer_of(Owner)
            .own_db(),
    ]
}

fn group_cases() -> Vec<Case> {
    use Who::*;
    vec![
        // ---- GET groups --------------------------------------------------
        case(
            "list_groups_as_owner_nests_the_rules_of_each",
            "GET",
            GROUPS,
        )
        .bearer_of(Owner)
        .shared_db(),
        case("list_groups_as_viewer", "GET", GROUPS)
            .bearer_of(Viewer)
            .shared_db(),
        case("list_groups_as_outsider_is_denied", "GET", GROUPS)
            .bearer_of(Outsider)
            .shared_db(),
        case(
            "list_groups_unknown_cluster",
            "GET",
            "/api/clusters/00000000-0000-0000-0000-000000000000/alert-rule-groups",
        )
        .bearer_of(Owner)
        .shared_db(),
        // ---- GET group ---------------------------------------------------
        case("get_group_ok_with_its_rules", "GET", GROUP)
            .bearer_of(Owner)
            .shared_db(),
        case("get_group_as_viewer", "GET", GROUP)
            .bearer_of(Viewer)
            .shared_db(),
        case(
            "get_group_of_another_cluster_is_refused_like_an_unknown_group",
            "GET",
            "/api/clusters/{cluster_id}/alert-rule-groups/{foreign_group_id}",
        )
        .bearer_of(Owner)
        .shared_db(),
        case(
            "get_group_through_another_clusters_path_is_refused_like_an_unknown_group",
            "GET",
            "/api/clusters/{other_cluster_id}/alert-rule-groups/{group_id}",
        )
        .bearer_of(Owner)
        .shared_db(),
        case(
            "get_group_unknown_group",
            "GET",
            "/api/clusters/{cluster_id}/alert-rule-groups/00000000-0000-0000-0000-000000000000",
        )
        .bearer_of(Owner)
        .shared_db(),
        case(
            "get_group_invalid_group_id",
            "GET",
            "/api/clusters/{cluster_id}/alert-rule-groups/not-a-uuid",
        )
        .bearer_of(Owner)
        .shared_db(),
        // ---- POST groups -------------------------------------------------
        case("create_group_ok", "POST", GROUPS)
            .bearer_of(Owner)
            .json(GROUP_BODY)
            .own_db()
            .probes(&[P_GROUPS, P_AUDIT]),
        case("create_group_defaults", "POST", GROUPS)
            .bearer_of(Owner)
            .json(r#"{"clusterId":"{cluster_id}","name":"defaults"}"#)
            .own_db(),
        case("create_group_as_viewer_is_denied", "POST", GROUPS)
            .bearer_of(Viewer)
            .json(GROUP_BODY)
            .own_db()
            .probe(P_GROUPS.0, P_GROUPS.1),
        case(
            "create_group_accepts_an_empty_name_and_a_negative_cooldown",
            "POST",
            GROUPS,
        )
        .bearer_of(Owner)
        .json(r#"{"clusterId":"{cluster_id}","name":"","cooldownSeconds":-1}"#)
        .own_db(),
        case("create_group_as_outsider_is_denied", "POST", GROUPS)
            .bearer_of(Outsider)
            .json(GROUP_BODY)
            .own_db()
            .probe(P_GROUPS.0, P_GROUPS.1),
        case(
            "create_group_unknown_cluster",
            "POST",
            "/api/clusters/00000000-0000-0000-0000-000000000000/alert-rule-groups",
        )
        .bearer_of(Owner)
        .json(GROUP_BODY)
        .own_db(),
        case(
            "create_group_missing_name_is_rejected_by_the_extractor",
            "POST",
            GROUPS,
        )
        .bearer_of(Owner)
        .json(r#"{"clusterId":"{cluster_id}"}"#)
        .own_db(),
        // ---- PUT group ---------------------------------------------------
        case(
            "update_group_ok_by_its_creator_answers_with_its_rules",
            "PUT",
            GROUP,
        )
        .bearer_of(Manager)
        .json(UPDATE_GROUP_BODY)
        .own_db(),
        case(
            "update_group_by_the_cluster_owner_is_accepted",
            "PUT",
            GROUP,
        )
        .bearer_of(Owner)
        .json(UPDATE_GROUP_BODY)
        .own_db(),
        case(
            "update_group_by_the_cluster_admin_is_accepted",
            "PUT",
            GROUP,
        )
        .bearer_of(ClusterAdmin)
        .json(UPDATE_GROUP_BODY)
        .own_db(),
        case(
            "update_group_by_a_viewer_who_is_not_its_creator_is_denied",
            "PUT",
            GROUP,
        )
        .bearer_of(Viewer)
        .json(UPDATE_GROUP_BODY)
        .own_db(),
        case("update_group_by_a_platform_admin_is_accepted", "PUT", GROUP)
            .bearer_of(Admin)
            .json(UPDATE_GROUP_BODY)
            .own_db(),
        case("update_group_null_clears_the_channels", "PUT", GROUP)
            .bearer_of(Manager)
            .json(r#"{"channelsJson":null}"#)
            .own_db(),
        case("update_group_empty_body_changes_nothing", "PUT", GROUP)
            .bearer_of(Manager)
            .json("{}")
            .own_db(),
        case(
            "update_group_unknown_group",
            "PUT",
            "/api/clusters/{cluster_id}/alert-rule-groups/00000000-0000-0000-0000-000000000000",
        )
        .bearer_of(Owner)
        .json(UPDATE_GROUP_BODY)
        .own_db(),
        // ---- DELETE group ------------------------------------------------
        case("delete_group_ok_detaches_its_rules", "DELETE", GROUP)
            .bearer_of(Manager)
            .own_db()
            .probes(&[P_GROUPS, P_GROUPED_RULES, P_RULES]),
        case(
            "delete_group_by_the_cluster_owner_is_accepted",
            "DELETE",
            GROUP,
        )
        .bearer_of(Owner)
        .own_db()
        .probe(P_GROUPS.0, P_GROUPS.1),
        case(
            "delete_group_by_the_cluster_admin_is_accepted",
            "DELETE",
            GROUP,
        )
        .bearer_of(ClusterAdmin)
        .own_db()
        .probes(&[P_GROUPS, P_GROUPED_RULES]),
        case(
            "delete_group_by_a_viewer_who_is_not_its_creator_is_denied",
            "DELETE",
            GROUP,
        )
        .bearer_of(Viewer)
        .own_db()
        .probes(&[P_GROUPS, P_GROUPED_RULES]),
        case(
            "delete_group_unknown_group",
            "DELETE",
            "/api/clusters/{cluster_id}/alert-rule-groups/00000000-0000-0000-0000-000000000000",
        )
        .bearer_of(Owner)
        .own_db(),
    ]
}

fn favorite_cases() -> Vec<Case> {
    use Who::*;
    vec![
        case("list_favorites_as_viewer_shows_every_members_favorites", "GET", FAVORITES)
            .bearer_of(Viewer)
            .shared_db(),
        case("list_favorites_as_outsider_is_denied", "GET", FAVORITES)
            .bearer_of(Outsider)
            .shared_db(),
        case("list_favorites_unknown_cluster", "GET",
            "/api/clusters/00000000-0000-0000-0000-000000000000/process-favorites")
            .bearer_of(Owner)
            .shared_db(),
        case("create_favorite_ok", "POST", FAVORITES)
            .bearer_of(Owner)
            .json(FAVORITE_BODY)
            .own_db()
            .probes(&[P_FAVORITES, P_AUDIT]),
        case("create_favorite_as_viewer_is_denied", "POST", FAVORITES)
            .bearer_of(Viewer)
            .json(FAVORITE_BODY)
            .own_db()
            .probe(P_FAVORITES.0, P_FAVORITES.1),
        case("create_favorite_duplicate_pattern_is_a_conflict", "POST", FAVORITES)
            .bearer_of(Owner)
            .json(r#"{"clusterId":"{cluster_id}","cmdlinePattern":"nginx: master","displayName":"again"}"#)
            .own_db()
            .probe(P_FAVORITES.0, P_FAVORITES.1),
        case("create_favorite_the_same_pattern_in_another_cluster_is_accepted", "POST",
            "/api/clusters/{other_cluster_id}/process-favorites")
            .bearer_of(Admin)
            .json(r#"{"clusterId":"{other_cluster_id}","cmdlinePattern":"nginx: master","displayName":"nginx"}"#)
            .own_db(),
        case("create_favorite_the_same_pattern_in_another_case_is_accepted", "POST", FAVORITES)
            .bearer_of(Owner)
            .json(r#"{"clusterId":"{cluster_id}","cmdlinePattern":"NGINX: MASTER","displayName":"nginx again"}"#)
            .own_db()
            .probe(P_FAVORITES.0, P_FAVORITES.1),
        case("create_favorite_accepts_an_empty_pattern", "POST", FAVORITES)
            .bearer_of(Owner)
            .json(r#"{"clusterId":"{cluster_id}","cmdlinePattern":"","displayName":""}"#)
            .own_db(),
        case("create_favorite_as_outsider_is_denied", "POST", FAVORITES)
            .bearer_of(Outsider)
            .json(FAVORITE_BODY)
            .own_db()
            .probe(P_FAVORITES.0, P_FAVORITES.1),
        case("create_favorite_unknown_cluster", "POST",
            "/api/clusters/00000000-0000-0000-0000-000000000000/process-favorites")
            .bearer_of(Owner)
            .json(FAVORITE_BODY)
            .own_db(),
        case("delete_favorite_by_its_creator", "DELETE", FAVORITE)
            .bearer_of(Viewer)
            .own_db()
            .probe(P_FAVORITES.0, P_FAVORITES.1),
        case("delete_favorite_of_a_member_by_the_cluster_owner", "DELETE", FAVORITE)
            .bearer_of(Owner)
            .own_db()
            .probe(P_FAVORITES.0, P_FAVORITES.1),
        case("delete_favorite_of_a_member_by_the_cluster_admin_is_accepted", "DELETE", FAVORITE)
            .bearer_of(ClusterAdmin)
            .own_db()
            .probe(P_FAVORITES.0, P_FAVORITES.1),
        case("delete_favorite_of_a_member_by_a_manager_is_denied", "DELETE", FAVORITE)
            .bearer_of(Manager)
            .own_db()
            .probe(P_FAVORITES.0, P_FAVORITES.1),
        case("delete_favorite_by_a_platform_admin_is_accepted", "DELETE", FAVORITE)
            .bearer_of(Admin)
            .own_db()
            .probe(P_FAVORITES.0, P_FAVORITES.1),
        case("delete_favorite_through_another_clusters_path_is_refused_like_an_unknown_favorite", "DELETE",
            "/api/clusters/{other_cluster_id}/process-favorites/{viewer_favorite_id}")
            .bearer_of(Viewer)
            .own_db()
            .probe(P_FAVORITES.0, P_FAVORITES.1),
        case("delete_favorite_unknown_favorite", "DELETE",
            "/api/clusters/{cluster_id}/process-favorites/00000000-0000-0000-0000-000000000000")
            .bearer_of(Owner)
            .own_db(),
        case("delete_favorite_invalid_favorite_id", "DELETE",
            "/api/clusters/{cluster_id}/process-favorites/not-a-uuid")
            .bearer_of(Owner)
            .own_db(),
    ]
}

fn incident_cases() -> Vec<Case> {
    use Who::*;
    vec![
        // ---- GET incidents -----------------------------------------------
        case("list_incidents_as_owner_shows_all_newest_first", "GET", INCIDENTS)
            .bearer_of(Owner)
            .shared_db(),
        case("list_incidents_as_viewer_shows_only_global_ones", "GET", INCIDENTS)
            .bearer_of(Viewer)
            .shared_db(),
        case("list_incidents_as_manager_whose_rule_opened_none_shows_only_the_global_ones", "GET", INCIDENTS)
            .bearer_of(Manager)
            .shared_db(),
        case("list_incidents_as_a_platform_admin_is_an_admin_view", "GET", INCIDENTS)
            .bearer_of(Admin)
            .shared_db(),
        case("list_incidents_second_page", "GET", "/api/clusters/{cluster_id}/incidents?page=2&pageSize=2")
            .bearer_of(Owner)
            .shared_db(),
        case("list_incidents_page_size_is_clamped_to_one", "GET", "/api/clusters/{cluster_id}/incidents?pageSize=0")
            .bearer_of(Owner)
            .shared_db(),
        case("list_incidents_page_size_is_clamped_to_one_hundred", "GET", "/api/clusters/{cluster_id}/incidents?pageSize=1000")
            .bearer_of(Owner)
            .shared_db(),
        case("list_incidents_page_zero_and_negative_become_page_one", "GET", "/api/clusters/{cluster_id}/incidents?page=-3&pageSize=1")
            .bearer_of(Owner)
            .shared_db(),
        case("list_incidents_a_page_past_the_end_is_empty", "GET", "/api/clusters/{cluster_id}/incidents?page=9")
            .bearer_of(Owner)
            .shared_db(),
        case("list_incidents_of_an_empty_cluster", "GET", "/api/clusters/{empty_cluster_id}/incidents")
            .bearer_of(Owner)
            .shared_db(),
        case("list_incidents_page_must_be_a_number", "GET", "/api/clusters/{cluster_id}/incidents?page=abc")
            .bearer_of(Owner)
            .shared_db(),
        case("list_incidents_as_outsider_is_denied", "GET", INCIDENTS)
            .bearer_of(Outsider)
            .shared_db(),
        case("list_incidents_unknown_cluster", "GET",
            "/api/clusters/00000000-0000-0000-0000-000000000000/incidents")
            .bearer_of(Owner)
            .shared_db(),
        // ---- GET incident ------------------------------------------------
        case("get_incident_ok", "GET", INCIDENT)
            .bearer_of(Owner)
            .shared_db(),
        case("get_incident_names_the_server_by_its_name_not_its_hostname", "GET",
            "/api/clusters/{cluster_id}/incidents/{meta_incident_id}")
            .bearer_of(Owner)
            .shared_db(),
        case("get_incident_of_a_server_with_an_alias", "GET",
            "/api/clusters/{cluster_id}/incidents/{resolved_incident_id}")
            .bearer_of(Owner)
            .shared_db(),
        case("get_incident_of_a_server_with_an_empty_alias_uses_its_name", "GET",
            "/api/clusters/{empty_cluster_id}/incidents/{empty_alias_incident_id}")
            .bearer_of(Owner)
            .shared_db(),
        case("get_incident_cluster_wide_has_no_server", "GET",
            "/api/clusters/{cluster_id}/incidents/{cluster_incident_id}")
            .bearer_of(Owner)
            .shared_db(),
        case("get_incident_acknowledged_and_ended", "GET",
            "/api/clusters/{cluster_id}/incidents/{acked_incident_id}")
            .bearer_of(Owner)
            .shared_db(),
        case("get_incident_as_viewer_of_a_non_global_incident_is_not_found", "GET", INCIDENT)
            .bearer_of(Viewer)
            .shared_db(),
        case("get_incident_through_another_clusters_path_is_refused_like_an_unknown_incident", "GET",
            "/api/clusters/{other_cluster_id}/incidents/{incident_id}")
            .bearer_of(Owner)
            .shared_db(),
        case("get_incident_of_another_cluster_is_refused_like_an_unknown_incident", "GET",
            "/api/clusters/{cluster_id}/incidents/{foreign_incident_id}")
            .bearer_of(Owner)
            .shared_db(),
        case("get_incident_unknown_incident", "GET",
            "/api/clusters/{cluster_id}/incidents/00000000-0000-0000-0000-000000000000")
            .bearer_of(Owner)
            .shared_db(),
        case("get_incident_invalid_incident_id", "GET",
            "/api/clusters/{cluster_id}/incidents/not-a-uuid")
            .bearer_of(Owner)
            .shared_db(),
        // ---- GET events --------------------------------------------------
        case("get_incident_events_ok", "GET", EVENTS)
            .bearer_of(Owner)
            .shared_db(),
        case("get_incident_events_in_order", "GET",
            "/api/clusters/{cluster_id}/incidents/{acked_incident_id}/events")
            .bearer_of(Owner)
            .shared_db(),
        case("get_incident_events_of_an_incident_without_events", "GET",
            "/api/clusters/{cluster_id}/incidents/{cluster_incident_id}/events")
            .bearer_of(Viewer)
            .shared_db(),
        case("get_incident_events_of_another_cluster_is_refused_like_an_unknown_incident", "GET",
            "/api/clusters/{cluster_id}/incidents/{foreign_incident_id}/events")
            .bearer_of(Owner)
            .shared_db(),
        case("get_incident_events_unknown_incident", "GET",
            "/api/clusters/{cluster_id}/incidents/00000000-0000-0000-0000-000000000000/events")
            .bearer_of(Owner)
            .shared_db(),
        // ---- GET metrics -------------------------------------------------
        case("get_incident_metrics_from_the_metrics_database", "GET", METRICS)
            .bearer_of(Owner)
            .env(Env::Metrics)
            .shared_db(),
        case("get_incident_metrics_falls_back_to_the_stored_snapshots", "GET", METRICS)
            .bearer_of(Owner)
            .shared_db(),
        case("get_incident_metrics_without_metadata_uses_the_stored_snapshots", "GET", "/api/clusters/{cluster_id}/incidents/{incident_id}/metrics")
            .bearer_of(Owner)
            .env(Env::Metrics)
            .shared_db(),
        case("get_incident_metrics_of_an_incident_without_any", "GET",
            "/api/clusters/{cluster_id}/incidents/{cluster_incident_id}/metrics")
            .bearer_of(Viewer)
            .shared_db(),
        case("get_incident_metrics_of_another_cluster_is_refused_like_an_unknown_incident", "GET",
            "/api/clusters/{cluster_id}/incidents/{foreign_incident_id}/metrics")
            .bearer_of(Owner)
            .shared_db(),
        case("get_incident_metrics_unknown_incident", "GET",
            "/api/clusters/{cluster_id}/incidents/00000000-0000-0000-0000-000000000000/metrics")
            .bearer_of(Owner)
            .shared_db(),
        // ---- POST acknowledge --------------------------------------------
        case("acknowledge_incident_ok", "POST", ACKNOWLEDGE)
            .bearer_of(Owner)
            .own_db()
            .probes(&[P_ACKED, P_AUDIT_ACK, P_EVENTS_ACK, P_AUDIT]),
        case("acknowledge_incident_by_the_cluster_admin", "POST", ACKNOWLEDGE)
            .bearer_of(ClusterAdmin)
            .own_db(),
        case("acknowledge_incident_by_a_manager_of_a_hidden_incident_is_not_found", "POST", ACKNOWLEDGE)
            .bearer_of(Manager)
            .own_db()
            .probes(&[P_ACKED, P_AUDIT_ACK, P_EVENTS_ACK]),
        case("acknowledge_incident_by_a_manager_of_a_global_incident_is_denied", "POST",
            "/api/clusters/{cluster_id}/incidents/{cluster_incident_id}/acknowledge")
            .bearer_of(Manager)
            .own_db()
            .probes(&[P_ACKED]),
        case("acknowledge_incident_by_a_viewer_is_denied", "POST", ACKNOWLEDGE)
            .bearer_of(Viewer)
            .own_db()
            .probes(&[P_ACKED, P_AUDIT_ACK]),
        case("acknowledge_incident_by_an_outsider_is_denied", "POST", ACKNOWLEDGE)
            .bearer_of(Outsider)
            .own_db()
            .probe(P_ACKED.0, P_ACKED.1),
        case("acknowledge_incident_by_a_platform_admin", "POST", ACKNOWLEDGE)
            .bearer_of(Admin)
            .own_db(),
        case("acknowledge_incident_twice_keeps_the_first_acknowledger_and_audits_once", "POST",
            "/api/clusters/{cluster_id}/incidents/{acked_incident_id}/acknowledge")
            .bearer_of(Owner)
            .own_db()
            .probes(&[P_ACKED, P_AUDIT_ACK, P_EVENTS_ACK]),
        case("acknowledge_incident_that_has_ended_is_accepted", "POST",
            "/api/clusters/{cluster_id}/incidents/{resolved_incident_id}/acknowledge")
            .bearer_of(Owner)
            .own_db()
            .probe(P_ACKED.0, P_ACKED.1),
        case("acknowledge_incident_of_another_cluster_by_this_path_is_not_found", "POST",
            "/api/clusters/{cluster_id}/incidents/{foreign_incident_id}/acknowledge")
            .bearer_of(Owner)
            .own_db(),
        case("acknowledge_incident_unknown_cluster", "POST",
            "/api/clusters/00000000-0000-0000-0000-000000000000/incidents/{incident_id}/acknowledge")
            .bearer_of(Owner)
            .own_db(),
        case("acknowledge_incident_unknown_incident", "POST",
            "/api/clusters/{cluster_id}/incidents/00000000-0000-0000-0000-000000000000/acknowledge")
            .bearer_of(Owner)
            .own_db(),
        case("acknowledge_incident_invalid_incident_id", "POST",
            "/api/clusters/{cluster_id}/incidents/not-a-uuid/acknowledge")
            .bearer_of(Owner)
            .own_db(),
    ]
}

fn channel_cases() -> Vec<Case> {
    use Who::*;
    vec![
        // ---- GET channels ------------------------------------------------
        case("list_channels_as_owner", "GET", CHANNELS)
            .bearer_of(Owner)
            .shared_db(),
        case(
            "list_channels_as_viewer_shows_only_their_own",
            "GET",
            CHANNELS,
        )
        .bearer_of(Viewer)
        .shared_db(),
        case("list_channels_as_platform_admin_is_empty", "GET", CHANNELS)
            .bearer_of(Admin)
            .shared_db(),
        // ---- POST channels -----------------------------------------------
        case(
            "create_channel_email_builds_the_config_from_the_address",
            "POST",
            CHANNELS,
        )
        .bearer_of(Owner)
        .json(EMAIL_CHANNEL_BODY)
        .own_db()
        .probes(&[P_CHANNELS, P_NAMED, P_VERIFIED]),
        // VEZHA-127: was `create_channel_email_from_a_raw_config_is_not_validated` (200, the
        // truncated config was stored); a raw config is now validated like the address field
        case(
            "create_channel_email_from_a_malformed_raw_config_is_refused",
            "POST",
            CHANNELS,
        )
        .bearer_of(Owner)
        .json(r#"{"type":"Email","configJson":"{\"email\":"}"#)
        .own_db()
        .probe(P_CHANNELS.0, P_CHANNELS.1),
        case(
            "create_channel_email_from_a_valid_raw_config_is_stored_as_typed",
            "POST",
            CHANNELS,
        )
        .bearer_of(Owner)
        .json(r#"{"type":"Email","configJson":"{ \"email\": \"raw@vezha.test\", \"label\": \"x\" }"}"#)
        .own_db()
        .probe(P_CHANNELS.0, P_CHANNELS.1),
        case(
            "create_channel_email_with_a_control_character_in_the_address_is_refused",
            "POST",
            CHANNELS,
        )
        .bearer_of(Owner)
        .json(r#"{"type":"Email","email":"a@vezha.test\r\nBcc: v@vezha.test"}"#)
        .own_db()
        .probe(P_CHANNELS.0, P_CHANNELS.1),
        case(
            "create_channel_telegram_without_a_chat_id_is_refused",
            "POST",
            CHANNELS,
        )
        .bearer_of(Owner)
        .json(r#"{"type":"Telegram","configJson":"{\"anything\":true}"}"#)
        .own_db()
        .probe(P_CHANNELS.0, P_CHANNELS.1),
        case(
            "create_channel_telegram_with_a_text_chat_id_is_refused",
            "POST",
            CHANNELS,
        )
        .bearer_of(Owner)
        .json(r#"{"type":"Telegram","configJson":"{\"chat_id\":\"12345\"}"}"#)
        .own_db(),
        case(
            "create_channel_email_without_an_address_or_config",
            "POST",
            CHANNELS,
        )
        .bearer_of(Owner)
        .json(r#"{"type":"Email"}"#)
        .own_db(),
        case("create_channel_email_invalid_address", "POST", CHANNELS)
            .bearer_of(Owner)
            .json(r#"{"type":"Email","email":"not-an-address"}"#)
            .own_db(),
        case(
            "create_channel_email_without_a_dot_in_the_domain_is_rejected",
            "POST",
            CHANNELS,
        )
        .bearer_of(Owner)
        .json(r#"{"type":"Email","email":"ops@localhost"}"#)
        .own_db(),
        case(
            "create_channel_telegram_with_any_chat_id_is_accepted_unverified",
            "POST",
            CHANNELS,
        )
        .bearer_of(Owner)
        .json(r#"{"type":"Telegram","configJson":"{\"chat_id\":1}"}"#)
        .own_db()
        .probes(&[P_CHANNELS, P_VERIFIED]),
        case("create_channel_unsupported_type", "POST", CHANNELS)
            .bearer_of(Owner)
            .json(r#"{"type":"Webhook","configJson":"{\"url\":\"http://x\"}"}"#)
            .own_db()
            .probe(P_CHANNELS.0, P_CHANNELS.1),
        // VEZHA-127: was `create_channel_type_is_case_sensitive` (400 0x00060001)
        case(
            "create_channel_type_is_matched_in_any_case_and_stored_canonical",
            "POST",
            CHANNELS,
        )
        .bearer_of(Owner)
        .json(r#"{"type":"email","email":"a@vezha.test"}"#)
        .own_db()
        .probe(P_CHANNELS.0, P_CHANNELS.1),
        case(
            "create_channel_missing_type_is_rejected_by_the_extractor",
            "POST",
            CHANNELS,
        )
        .bearer_of(Owner)
        .json(r#"{"email":"a@vezha.test"}"#)
        .own_db(),
        // ---- DELETE channel ----------------------------------------------
        case("delete_channel_ok", "DELETE", CHANNEL)
            .bearer_of(Owner)
            .own_db()
            .probe(P_CHANNELS.0, P_CHANNELS.1),
        case(
            "delete_channel_by_a_platform_admin_is_accepted",
            "DELETE",
            CHANNEL,
        )
        .bearer_of(Admin)
        .own_db()
        .probe(P_CHANNELS.0, P_CHANNELS.1),
        case(
            "delete_channel_of_another_user_is_not_found",
            "DELETE",
            CHANNEL,
        )
        .bearer_of(Outsider)
        .own_db()
        .probe(P_CHANNELS.0, P_CHANNELS.1),
        case(
            "delete_channel_unknown_channel",
            "DELETE",
            "/api/notifications/channels/00000000-0000-0000-0000-000000000000",
        )
        .bearer_of(Owner)
        .own_db(),
        case(
            "delete_channel_invalid_channel_id",
            "DELETE",
            "/api/notifications/channels/not-a-uuid",
        )
        .bearer_of(Owner)
        .own_db(),
        // ---- PUT display-name --------------------------------------------
        case("update_display_name_ok", "PUT", DISPLAY_NAME)
            .bearer_of(Owner)
            .json(DISPLAY_NAME_BODY)
            .own_db()
            .probe(P_NAMED.0, P_NAMED.1),
        case(
            "update_display_name_accepts_an_empty_name",
            "PUT",
            DISPLAY_NAME,
        )
        .bearer_of(Owner)
        .json(r#"{"displayName":""}"#)
        .own_db(),
        case(
            "update_display_name_of_another_users_channel_is_not_found",
            "PUT",
            DISPLAY_NAME,
        )
        .bearer_of(Outsider)
        .json(DISPLAY_NAME_BODY)
        .own_db()
        .probe(P_NAMED.0, P_NAMED.1),
        case(
            "update_display_name_by_a_platform_admin_is_not_found",
            "PUT",
            DISPLAY_NAME,
        )
        .bearer_of(Admin)
        .json(DISPLAY_NAME_BODY)
        .own_db(),
        case(
            "update_display_name_missing_field_is_rejected_by_the_extractor",
            "PUT",
            DISPLAY_NAME,
        )
        .bearer_of(Owner)
        .json("{}")
        .own_db(),
        // ---- POST telegram link ------------------------------------------
        case(
            "telegram_link_ok_stores_a_token_for_the_caller",
            "POST",
            TELEGRAM_LINK,
        )
        .bearer_of(Owner)
        .own_db()
        .probe(P_LINK_TOKENS.0, P_LINK_TOKENS.1),
        case("telegram_link_for_a_viewer", "POST", TELEGRAM_LINK)
            .bearer_of(Viewer)
            .own_db()
            .probe(P_LINK_TOKENS.0, P_LINK_TOKENS.1),
    ]
}

fn otp_cases() -> Vec<Case> {
    use Who::*;
    let accept = Env::Mail(MailMode::Accept);
    vec![
        // ---- POST send-otp -----------------------------------------------
        case(
            "send_otp_ok_mails_the_code_to_the_channel_address",
            "POST",
            SEND_OTP,
        )
        .bearer_of(Owner)
        .env(accept)
        .own_db()
        .probes(&[P_EMAIL_CODES]),
        case("send_otp_without_smtp_configured", "POST", SEND_OTP)
            .bearer_of(Owner)
            .own_db()
            .probes(&[P_EMAIL_CODES]),
        case(
            "send_otp_too_soon_after_a_stored_code",
            "POST",
            "/api/notifications/channels/{viewer_channel_id}/send-otp",
        )
        .bearer_of(Viewer)
        .env(accept)
        .own_db()
        .probes(&[P_EMAIL_CODES]),
        case(
            "send_otp_for_an_already_verified_channel",
            "POST",
            "/api/notifications/channels/{owner_channel_id}/send-otp",
        )
        .bearer_of(Owner)
        .env(accept)
        .own_db(),
        case(
            "send_otp_for_a_telegram_channel",
            "POST",
            "/api/notifications/channels/{owner_telegram_channel_id}/send-otp",
        )
        .bearer_of(Owner)
        .env(accept)
        .own_db(),
        case(
            "send_otp_for_a_channel_without_an_address_in_its_config",
            "POST",
            "/api/notifications/channels/{owner_no_address_channel_id}/send-otp",
        )
        .bearer_of(Owner)
        .env(accept)
        .own_db()
        .probes(&[P_EMAIL_CODES]),
        case(
            "send_otp_to_an_address_that_does_not_parse_stores_no_code",
            "POST",
            "/api/notifications/channels/{owner_bad_address_channel_id}/send-otp",
        )
        .bearer_of(Owner)
        .env(accept)
        .own_db()
        .probes(&[P_EMAIL_CODES]),
        case(
            "send_otp_for_another_users_channel_is_not_found",
            "POST",
            SEND_OTP,
        )
        .bearer_of(Outsider)
        .env(accept)
        .own_db()
        .probes(&[P_EMAIL_CODES]),
        case(
            "send_otp_by_a_platform_admin_is_not_found",
            "POST",
            SEND_OTP,
        )
        .bearer_of(Admin)
        .env(accept)
        .own_db(),
        case(
            "send_otp_unknown_channel",
            "POST",
            "/api/notifications/channels/00000000-0000-0000-0000-000000000000/send-otp",
        )
        .bearer_of(Owner)
        .env(accept)
        .own_db(),
        case("send_otp_when_the_recipient_is_refused", "POST", SEND_OTP)
            .bearer_of(Owner)
            .env(Env::Mail(MailMode::RefuseRecipient))
            .own_db()
            .probes(&[P_EMAIL_CODES]),
        case("send_otp_when_the_message_is_refused", "POST", SEND_OTP)
            .bearer_of(Owner)
            .env(Env::Mail(MailMode::RefuseMessage))
            .own_db()
            .probes(&[P_EMAIL_CODES]),
        case("send_otp_when_the_login_is_refused", "POST", SEND_OTP)
            .bearer_of(Owner)
            .env(Env::Mail(MailMode::RefuseLogin))
            .own_db()
            .probes(&[P_EMAIL_CODES]),
        case(
            "send_otp_when_the_mail_server_drops_the_connection",
            "POST",
            SEND_OTP,
        )
        .bearer_of(Owner)
        .env(Env::Mail(MailMode::Drop))
        .own_db()
        .probes(&[P_EMAIL_CODES]),
        // ---- POST verify-otp ---------------------------------------------
        case(
            "verify_otp_ok_marks_the_channel_verified_and_consumes_the_code",
            "POST",
            VERIFY_OTP,
        )
        .bearer_of(Viewer)
        .json(VERIFY_BODY)
        .own_db()
        .probes(&[P_VERIFIED, P_EMAIL_CODES]),
        case("verify_otp_wrong_code", "POST", VERIFY_OTP)
            .bearer_of(Viewer)
            .json(r#"{"otp":"000000"}"#)
            .own_db()
            .probes(&[P_VERIFIED, P_EMAIL_CODES]),
        case(
            "verify_otp_a_prefix_of_the_code_is_not_enough",
            "POST",
            VERIFY_OTP,
        )
        .bearer_of(Viewer)
        .json(r#"{"otp":"TEST"}"#)
        .own_db()
        .probes(&[P_VERIFIED, P_EMAIL_CODES]),
        case(
            "verify_otp_a_longer_text_that_starts_with_the_code_is_not_enough",
            "POST",
            VERIFY_OTP,
        )
        .bearer_of(Viewer)
        .json(r#"{"otp":"TEST-CODE-and-more"}"#)
        .own_db()
        .probes(&[P_VERIFIED, P_EMAIL_CODES]),
        case("verify_otp_an_empty_code_is_refused", "POST", VERIFY_OTP)
            .bearer_of(Viewer)
            .json(r#"{"otp":""}"#)
            .own_db()
            .probes(&[P_VERIFIED, P_EMAIL_CODES]),
        case(
            "verify_otp_with_no_code_issued",
            "POST",
            "/api/notifications/channels/{owner_unverified_channel_id}/verify-otp",
        )
        .bearer_of(Owner)
        .json(VERIFY_BODY)
        .own_db()
        .probes(&[P_VERIFIED]),
        case(
            "verify_otp_with_an_expired_code",
            "POST",
            "/api/notifications/channels/{owner_no_address_channel_id}/verify-otp",
        )
        .bearer_of(Owner)
        .json(r#"{"otp":"999999"}"#)
        .own_db()
        .probes(&[P_VERIFIED, P_EMAIL_CODES]),
        case(
            "verify_otp_for_another_users_channel_is_not_found",
            "POST",
            VERIFY_OTP,
        )
        .bearer_of(Outsider)
        .json(VERIFY_BODY)
        .own_db()
        .probes(&[P_VERIFIED, P_EMAIL_CODES]),
        case(
            "verify_otp_unknown_channel",
            "POST",
            "/api/notifications/channels/00000000-0000-0000-0000-000000000000/verify-otp",
        )
        .bearer_of(Owner)
        .json(VERIFY_BODY)
        .own_db(),
        case(
            "verify_otp_missing_code_is_rejected_by_the_extractor",
            "POST",
            VERIFY_OTP,
        )
        .bearer_of(Viewer)
        .json("{}")
        .own_db(),
    ]
}

/// The forensic report and directory integrity proxies. Their license gate is
/// the Total plan: server web-01 has one, db-01 and b-01 do not.
fn proxy_cases() -> Vec<Case> {
    use Who::*;
    let relay = |reply| Env::Nats(reply);
    let json = relay(AgentReply::Json);
    let none = AUDIT_ONLY;
    vec![
        // ---- no agent: what the HTTP layer answers ------------------------
        case("forensic_start_without_an_agent_is_bad_gateway", "POST", FORENSIC)
            .bearer_of(Owner)
            .json(FORENSIC_BODY)
            .shared_db(),
        case("integrity_watch_list_without_an_agent_is_bad_gateway", "GET", WATCHES)
            .bearer_of(Owner)
            .shared_db(),
        case("integrity_watch_create_without_an_agent_is_bad_gateway", "POST", WATCHES)
            .bearer_of(Owner)
            .json(WATCH_BODY)
            .own_db()
            .probes(none),
        case("integrity_diff_start_without_an_agent_is_bad_gateway", "POST", DIFF)
            .bearer_of(Owner)
            .json(DIFF_BODY)
            .shared_db(),
        // ---- the licence gate and the access checks -----------------------
        case("forensic_start_on_a_server_without_a_total_licence", "POST",
            "/api/clusters/{cluster_id}/servers/{db_server_id}/web-stats/forensic-report")
            .bearer_of(Owner)
            .json(FORENSIC_BODY)
            .env(json)
            .shared_db(),
        case("integrity_watch_list_on_a_server_without_a_total_licence", "GET",
            "/api/clusters/{cluster_id}/servers/{db_server_id}/integrity/watches")
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        case("integrity_watch_list_as_a_platform_admin_skips_the_total_licence", "GET",
            "/api/clusters/{cluster_id}/servers/{db_server_id}/integrity/watches")
            .bearer_of(Admin)
            .env(json)
            .shared_db(),
        case("integrity_snapshot_run_now_as_a_platform_admin_skips_the_total_licence_and_is_audited", "POST",
            "/api/clusters/{cluster_id}/servers/{db_server_id}/integrity/watches/{watch_id}/snapshots/run-now")
            .bearer_of(Admin)
            .env(json)
            .own_db()
            .probes(none),
        case("forensic_start_as_a_platform_admin_still_needs_the_total_licence", "POST",
            "/api/clusters/{cluster_id}/servers/{db_server_id}/web-stats/forensic-report")
            .bearer_of(Admin)
            .json(FORENSIC_BODY)
            .env(json)
            .shared_db(),
        case("integrity_watch_list_of_a_server_of_another_cluster_is_denied", "GET",
            "/api/clusters/{other_cluster_id}/servers/{other_server_id}/integrity/watches")
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        case("integrity_watch_list_unknown_server", "GET",
            "/api/clusters/{cluster_id}/servers/00000000-0000-0000-0000-000000000000/integrity/watches")
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        case("integrity_watch_list_through_another_clusters_path_is_refused_like_an_unknown_server", "GET",
            "/api/clusters/{other_cluster_id}/servers/{server_id}/integrity/watches")
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        // ---- forensic report ----------------------------------------------
        case("forensic_start_relays_the_scan_with_the_requested_days", "POST", FORENSIC)
            .bearer_of(Owner)
            .json(FORENSIC_BODY)
            .env(json)
            .own_db()
            .probes(none),
        case("forensic_start_defaults_to_seven_days", "POST", FORENSIC)
            .bearer_of(Owner)
            .json("{}")
            .env(json)
            .shared_db(),
        case("forensic_start_clamps_the_days_to_the_range_one_to_thirty", "POST", FORENSIC)
            .bearer_of(Owner)
            .json(r#"{"days":99}"#)
            .env(json)
            .shared_db(),
        case("forensic_start_zero_days_become_one", "POST", FORENSIC)
            .bearer_of(Owner)
            .json(r#"{"days":0}"#)
            .env(json)
            .shared_db(),
        case("forensic_start_negative_days_are_rejected_by_the_extractor", "POST", FORENSIC)
            .bearer_of(Owner)
            .json(r#"{"days":-1}"#)
            .env(json)
            .shared_db(),
        case("forensic_start_without_a_body_is_rejected_by_the_extractor", "POST", FORENSIC)
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        case("forensic_status_relays_the_report_id", "GET", FORENSIC_REPORT)
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        case("forensic_status_invalid_report_id", "GET",
            "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report/..%2Fetc%2Fpasswd")
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        case("forensic_status_report_id_too_long", "GET",
            "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        case("forensic_fetch_defaults_to_the_first_256_kib", "GET", FORENSIC_CHUNK)
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        case("forensic_fetch_relays_offset_and_clamped_max_bytes", "GET",
            "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report/{report_id}/chunk?offset=262144&maxBytes=99999999")
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        case("forensic_fetch_zero_max_bytes_becomes_one", "GET",
            "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report/{report_id}/chunk?maxBytes=0")
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        case("forensic_fetch_a_negative_offset_is_rejected_by_the_extractor", "GET",
            "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report/{report_id}/chunk?offset=-1")
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        case("forensic_delete_relays_the_report_id", "DELETE", FORENSIC_REPORT)
            .bearer_of(Owner)
            .env(json)
            .own_db()
            .probes(none),
        // ---- integrity watches --------------------------------------------
        case("integrity_watch_list_relays_command_34", "GET", WATCHES)
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        case("integrity_watch_create_relays_the_patterns_joined_by_newlines", "POST", WATCHES)
            .bearer_of(Owner)
            .json(WATCH_BODY)
            .env(json)
            .own_db()
            .probes(none),
        case("integrity_watch_create_two_includes_are_joined_by_a_newline", "POST", WATCHES)
            .bearer_of(Owner)
            .json(r#"{"path":"/etc","includes":["**/*.conf","**/*.inc"]}"#)
            .env(json)
            .shared_db(),
        case("integrity_watch_create_as_viewer_is_denied", "POST", WATCHES)
            .bearer_of(Viewer)
            .json(WATCH_BODY)
            .env(json)
            .shared_db(),
        case("integrity_watch_create_minimal_body", "POST", WATCHES)
            .bearer_of(Owner)
            .json(r#"{"path":"/var/www"}"#)
            .env(json)
            .shared_db(),
        case("integrity_watch_create_accepts_a_windows_path", "POST", WATCHES)
            .bearer_of(Owner)
            .json(r#"{"path":"C:\\inetpub"}"#)
            .env(json)
            .shared_db(),
        case("integrity_watch_create_refuses_the_filesystem_root", "POST", WATCHES)
            .bearer_of(Owner)
            .json(r#"{"path":"/"}"#)
            .env(json)
            .shared_db(),
        case("integrity_watch_create_empty_path", "POST", WATCHES)
            .bearer_of(Owner)
            .json(r#"{"path":""}"#)
            .env(json)
            .shared_db(),
        case("integrity_watch_create_relative_path", "POST", WATCHES)
            .bearer_of(Owner)
            .json(r#"{"path":"etc/nginx"}"#)
            .env(json)
            .shared_db(),
        case("integrity_watch_create_path_with_a_newline", "POST", WATCHES)
            .bearer_of(Owner)
            .json(r#"{"path":"/etc\nnginx"}"#)
            .env(json)
            .shared_db(),
        case("integrity_watch_create_pattern_with_a_nul", "POST", WATCHES)
            .bearer_of(Owner)
            .json(r#"{"path":"/etc","includes":["a\u0000b"]}"#)
            .env(json)
            .shared_db(),
        case("integrity_watch_create_pattern_with_a_newline_is_refused", "POST", WATCHES)
            .bearer_of(Owner)
            .json(r#"{"path":"/etc","excludes":["a\nb"]}"#)
            .env(json)
            .shared_db(),
        case("integrity_watch_create_missing_path_is_rejected_by_the_extractor", "POST", WATCHES)
            .bearer_of(Owner)
            .json("{}")
            .env(json)
            .shared_db(),
        case("integrity_watch_get_relays_the_watch_id", "GET", WATCH)
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        case("integrity_watch_get_invalid_watch_id", "GET",
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/a%20b")
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        case("integrity_watch_update_relays_the_watch_id_with_the_new_settings", "PUT", WATCH)
            .bearer_of(Owner)
            .json(WATCH_BODY)
            .env(json)
            .own_db()
            .probes(none),
        case("integrity_watch_delete_relays_command_26", "DELETE", WATCH)
            .bearer_of(Owner)
            .env(json)
            .own_db()
            .probes(none),
        case("integrity_reset_baseline_relays_command_27", "POST", RESET_BASELINE)
            .bearer_of(Owner)
            .env(json)
            .own_db()
            .probes(none),
        case("integrity_snapshot_list_relays_command_28", "GET", SNAPSHOTS)
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        case("integrity_snapshot_run_now_relays_command_33", "POST", RUN_NOW)
            .bearer_of(Owner)
            .env(json)
            .own_db()
            .probes(none),
        // ---- integrity diff -----------------------------------------------
        case("integrity_diff_start_relays_the_two_stamps", "POST", DIFF)
            .bearer_of(Owner)
            .json(DIFF_BODY)
            .env(json)
            .own_db()
            .probes(none),
        case("integrity_diff_start_accepts_two_baselines", "POST", DIFF)
            .bearer_of(Owner)
            .json(r#"{"fromTs":"baseline","toTs":"baseline"}"#)
            .env(json)
            .shared_db(),
        case("integrity_diff_start_refuses_a_malformed_stamp_made_of_the_allowed_letters", "POST", DIFF)
            .bearer_of(Owner)
            .json(r#"{"fromTs":"TTTTTTTTTTTTTTTT","toTs":"ZZZZZZZZZZZZZZZZ"}"#)
            .env(json)
            .shared_db(),
        case("integrity_diff_start_stamp_of_the_wrong_length", "POST", DIFF)
            .bearer_of(Owner)
            .json(r#"{"fromTs":"2026-04-22","toTs":"baseline"}"#)
            .env(json)
            .shared_db(),
        case("integrity_diff_start_stamp_with_other_characters", "POST", DIFF)
            .bearer_of(Owner)
            .json(r#"{"fromTs":"baseline","toTs":"20260422t040000z"}"#)
            .env(json)
            .shared_db(),
        case("integrity_diff_start_missing_stamp_is_rejected_by_the_extractor", "POST", DIFF)
            .bearer_of(Owner)
            .json(r#"{"fromTs":"baseline"}"#)
            .env(json)
            .shared_db(),
        case("integrity_diff_status_relays_the_report_id_not_the_watch", "GET", DIFF_REPORT)
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        case("integrity_diff_fetch_relays_offset_and_max_bytes", "GET",
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}/diff/{report_id}/chunk?offset=10&maxBytes=4096")
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        case("integrity_diff_fetch_defaults_to_the_first_256_kib", "GET", DIFF_CHUNK)
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        case("integrity_diff_fetch_refuses_an_invalid_watch_id", "GET",
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/a%20b/diff/{report_id}/chunk")
            .bearer_of(Owner)
            .env(json)
            .shared_db(),
        case("integrity_diff_delete_relays_command_32", "DELETE", DIFF_REPORT)
            .bearer_of(Owner)
            .env(json)
            .own_db()
            .probes(none),
        // ---- what the agent says -------------------------------------------
        case("agent_failure_is_a_500_with_the_agents_error_text", "GET", WATCH)
            .bearer_of(Owner)
            .env(relay(AgentReply::Failure))
            .shared_db(),
        case("agent_output_that_is_not_json_is_a_502", "GET", WATCHES)
            .bearer_of(Owner)
            .env(relay(AgentReply::NotJson))
            .shared_db(),
        case("agent_empty_output_is_an_empty_object", "GET", WATCHES)
            .bearer_of(Owner)
            .env(relay(AgentReply::Empty))
            .shared_db(),
    ]
}

// ---------------------------------------------------------------------------
// The matrices
// ---------------------------------------------------------------------------

fn matrices() -> Vec<Matrix> {
    let mut sweep_anonymous = matrix("memory_anonymous_every_route", ANONYMOUS_ONLY, Db::None);
    let mut sweep_user = matrix("memory_plain_user_every_route", MEMORY_USER_ONLY, Db::None);
    for (method, path, body) in ALL_ROUTES {
        match body {
            Some(body) => {
                sweep_anonymous = sweep_anonymous.route_with(method, path, body);
                sweep_user = sweep_user.route_with(method, path, body);
            }
            None => {
                sweep_anonymous = sweep_anonymous.route(method, path);
                sweep_user = sweep_user.route(method, path);
            }
        }
    }
    let mut all = vec![sweep_anonymous, sweep_user];
    all.extend(read_matrices());
    all.extend(proxy_matrices());
    all.extend(write_matrices());
    all
}

fn read_matrix(name: &'static str, path: &'static str) -> Matrix {
    shared_read_matrix(ACTORS, name, path)
}

fn read_matrices() -> Vec<Matrix> {
    vec![
        read_matrix("get_my_alert_rules", MY_RULES),
        read_matrix("get_alert_rules", RULES),
        read_matrix("get_alert_rule_groups", GROUPS),
        read_matrix("get_alert_rule_group", GROUP),
        read_matrix("get_process_favorites", FAVORITES),
        read_matrix("get_incidents", INCIDENTS),
        read_matrix("get_incident", INCIDENT),
        read_matrix("get_incident_events", EVENTS),
        read_matrix("get_incident_metrics", METRICS).env(Env::Metrics),
        read_matrix("get_notification_channels", CHANNELS),
    ]
}

/// The agent proxies: nothing is written, so one shared database per matrix;
/// the NATS stub answers every command, and a row shows how many commands the
/// cell relayed (a denied caller relays none).
fn proxy_matrix(
    name: &'static str,
    method: &'static str,
    path: &'static str,
    body: Option<&'static str>,
) -> Matrix {
    let m = matrix(name, ACTORS, Db::Shared).env(Env::Nats(AgentReply::Json));
    match body {
        Some(body) => m.route_with(method, path, body),
        None => m.route(method, path),
    }
}

fn proxy_matrices() -> Vec<Matrix> {
    vec![
        proxy_matrix(
            "post_forensic_report",
            "POST",
            FORENSIC,
            Some(FORENSIC_BODY),
        ),
        proxy_matrix("get_forensic_report", "GET", FORENSIC_REPORT, None),
        proxy_matrix("delete_forensic_report", "DELETE", FORENSIC_REPORT, None),
        proxy_matrix("get_forensic_chunk", "GET", FORENSIC_CHUNK, None),
        proxy_matrix("get_integrity_watches", "GET", WATCHES, None),
        proxy_matrix("post_integrity_watch", "POST", WATCHES, Some(WATCH_BODY)),
        proxy_matrix("get_integrity_watch", "GET", WATCH, None),
        proxy_matrix("put_integrity_watch", "PUT", WATCH, Some(WATCH_BODY)),
        proxy_matrix("delete_integrity_watch", "DELETE", WATCH, None),
        proxy_matrix(
            "post_integrity_reset_baseline",
            "POST",
            RESET_BASELINE,
            None,
        ),
        proxy_matrix("get_integrity_snapshots", "GET", SNAPSHOTS, None),
        proxy_matrix("post_integrity_run_now", "POST", RUN_NOW, None),
        proxy_matrix("post_integrity_diff", "POST", DIFF, Some(DIFF_BODY)),
        proxy_matrix("get_integrity_diff", "GET", DIFF_REPORT, None),
        proxy_matrix("delete_integrity_diff", "DELETE", DIFF_REPORT, None),
        proxy_matrix("get_integrity_diff_chunk", "GET", DIFF_CHUNK, None),
    ]
}

fn write_matrix(
    name: &'static str,
    method: &'static str,
    path: &'static str,
    body: Option<&'static str>,
    probes: &[(&'static str, &'static str)],
) -> Matrix {
    own_write_matrix(ACTORS, name, method, path, body, probes)
}

/// Own database per cell: the routes write, and the row shows which cells did.
fn write_matrices() -> Vec<Matrix> {
    vec![
        write_matrix(
            "post_alert_rule",
            "POST",
            RULES,
            Some(RULE_BODY),
            &[P_RULES],
        ),
        write_matrix(
            "put_alert_rule",
            "PUT",
            RULE,
            Some(UPDATE_RULE_BODY),
            &[(
                "rules with warn threshold 65",
                "SELECT count(*) FROM alert_rules WHERE warn_threshold = 65",
            )],
        ),
        // VEZHA-109 QA: on create the filter check comes after the token and before every lookup,
        // so a caller without a token, a blocked or a deleted user is refused as before, and
        // everyone else (an outsider of the cluster included) is told only that the filter is
        // malformed
        write_matrix(
            "post_alert_rule_with_a_malformed_filter",
            "POST",
            RULES,
            Some(MALFORMED_FILTER_RULE_BODY),
            &[P_RULES, P_MALFORMED_FILTER_RULES],
        ),
        // VEZHA-107 TL: on update the filter check runs after the 404 and 403 gates with the other
        // body checks, so only the owner and a platform admin of the rule are told about it
        write_matrix(
            "put_alert_rule_with_a_malformed_filter",
            "PUT",
            RULE,
            Some(MALFORMED_FILTER_UPDATE_BODY),
            &[P_MALFORMED_FILTER_RULES, P_VALID_FILTER_RULES],
        ),
        write_matrix("delete_alert_rule", "DELETE", RULE, None, &[P_RULES]),
        write_matrix(
            "post_alert_rule_group",
            "POST",
            GROUPS,
            Some(GROUP_BODY),
            &[P_GROUPS],
        ),
        write_matrix(
            "put_alert_rule_group",
            "PUT",
            GROUP,
            Some(UPDATE_GROUP_BODY),
            &[(
                "groups renamed",
                "SELECT count(*) FROM alert_rule_groups WHERE name = 'renamed group'",
            )],
        ),
        write_matrix(
            "delete_alert_rule_group",
            "DELETE",
            GROUP,
            None,
            &[P_GROUPS, P_GROUPED_RULES],
        ),
        write_matrix(
            "post_process_favorite",
            "POST",
            FAVORITES,
            Some(FAVORITE_BODY),
            &[P_FAVORITES],
        ),
        write_matrix(
            "delete_process_favorite",
            "DELETE",
            FAVORITE,
            None,
            &[P_FAVORITES],
        ),
        write_matrix(
            "post_acknowledge_incident",
            "POST",
            ACKNOWLEDGE,
            None,
            &[P_ACKED, P_AUDIT_ACK],
        ),
        write_matrix(
            "post_notification_channel",
            "POST",
            CHANNELS,
            Some(EMAIL_CHANNEL_BODY),
            &[P_CHANNELS],
        ),
        write_matrix(
            "delete_notification_channel",
            "DELETE",
            CHANNEL,
            None,
            &[P_CHANNELS],
        ),
        write_matrix(
            "put_channel_display_name",
            "PUT",
            DISPLAY_NAME,
            Some(DISPLAY_NAME_BODY),
            &[(
                "channels named Renamed",
                "SELECT count(*) FROM notification_channels WHERE display_name = 'Renamed'",
            )],
        ),
        write_matrix(
            "post_telegram_link",
            "POST",
            TELEGRAM_LINK,
            None,
            &[P_LINK_TOKENS],
        ),
        write_matrix("post_send_otp", "POST", SEND_OTP, None, &[P_EMAIL_CODES])
            .env(Env::Mail(MailMode::Accept)),
        write_matrix(
            "post_verify_otp",
            "POST",
            VERIFY_OTP,
            Some(VERIFY_BODY),
            &[P_VERIFIED, P_EMAIL_CODES],
        ),
    ]
}

// ---------------------------------------------------------------------------
// Behaviour that a snapshot cannot express (database tier, each on its own
// fixture database)
// ---------------------------------------------------------------------------

/// Runs `sql` on a probe connection of the app's business database.
async fn run_sql(built: &Built, sql: &str) {
    built.exec_sql("alerts-suite-probe", sql).await;
}

/// The six digits after `code is: ` in the body of the message the SMTP stub
/// received last.
fn emailed_code(built: &Built) -> String {
    let messages = built.mail.as_ref().expect("a mail env").messages();
    let body = messages.last().expect("a message was delivered").body();
    let start = body.find("code is: ").expect("the code line") + "code is: ".len();
    body[start..start + 6].to_string()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_code_that_was_mailed_verifies_the_channel_exactly_once() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    let send = call(&built, Some(Who::Owner), "POST", SEND_OTP, None).await;
    assert_eq!(send.status, StatusCode::OK, "{}", send.text());
    let code = emailed_code(&built);
    assert_eq!(code.len(), 6);
    assert!(
        code.chars().all(|c| c.is_ascii_digit()) && !code.starts_with('0'),
        "{code}"
    );

    let verify_path = "/api/notifications/channels/{owner_unverified_channel_id}/verify-otp";
    let wrong = call(
        &built,
        Some(Who::Owner),
        "POST",
        verify_path,
        Some(r#"{"otp":"000000"}"#),
    )
    .await;
    assert_eq!(
        (wrong.status, code_of(&wrong).as_deref()),
        (StatusCode::BAD_REQUEST, Some("0x00060014"))
    );
    let body = format!(r#"{{"otp":"{code}"}}"#);
    let ok = call(&built, Some(Who::Owner), "POST", verify_path, Some(&body)).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    assert_eq!(ok.json()["verified"], true);
    assert_eq!(
        scalar(
            &built,
            "SELECT verified::text FROM notification_channels WHERE id = '{owner_unverified_channel_id}'"
        )
        .await,
        "true"
    );
    // consumed: the same code does not verify again
    let again = call(&built, Some(Who::Owner), "POST", verify_path, Some(&body)).await;
    assert_eq!(
        (again.status, code_of(&again).as_deref()),
        (StatusCode::BAD_REQUEST, Some("0x00060014"))
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM otps WHERE otp_type = 'email_verify' AND subject_id = '{owner_unverified_channel_id}'"
        )
        .await,
        "0"
    );
    // and a verified channel cannot be sent a code any more
    let resend = call(&built, Some(Who::Owner), "POST", SEND_OTP, None).await;
    assert_eq!(code_of(&resend).as_deref(), Some("0x0006000E"));
}

/// The answer to a mail that could not be sent (VEZHA-103): what a caller is told, whatever the
/// relay said.
const MAIL_FAILURE_ANSWER: &str = "failed to send the verification email, try again later";

const OWNER_VERIFY_OTP: &str =
    "/api/notifications/channels/{owner_unverified_channel_id}/verify-otp";

/// Rows of the owner's unverified channel in `otps`, and whether the in-memory copy (the resend
/// guard reads it) holds a code for it.
async fn stored_codes_of_the_owner_channel(built: &Built) -> (String, bool) {
    let rows = scalar(
        built,
        "SELECT count(*)::text FROM otps WHERE otp_type = 'email_verify' AND subject_id = '{owner_unverified_channel_id}'",
    )
    .await;
    let channel = fid(built, "owner_unverified_channel_id");
    let in_memory = built
        .app
        .state
        .store
        .read()
        .await
        .otps
        .contains_key(&("email_verify".to_string(), channel));
    (rows, in_memory)
}

/// A send-otp of the owner's channel that has reached the SMTP stub and is still waiting for it
/// (`MailMode::Hang`): the returned future is parked in the middle of the SMTP dialogue. Dropping
/// it is the client giving up.
async fn send_parked_in_the_mail(
    built: &Built,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = HttpResponse> + '_>> {
    let mut attempt: std::pin::Pin<Box<dyn std::future::Future<Output = HttpResponse> + '_>> =
        Box::pin(call(built, Some(Who::Owner), "POST", SEND_OTP, None));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        tokio::select! {
            _ = &mut attempt => panic!("a silent relay answered"),
            _ = tokio::time::sleep(std::time::Duration::from_millis(20)) => {
                if !built.mail.as_ref().unwrap().connections().is_empty() {
                    return attempt;
                }
                assert!(std::time::Instant::now() < deadline, "the send never reached the relay");
            }
        }
    }
}

/// VEZHA-103: a mail the relay refuses (550, 554, 535) or drops leaves NO code (neither the row
/// nor the in-memory copy that the resend guard reads), the answer carries a fixed text and none
/// of what the relay said, a retry is not blocked, and the code of the refused mail (read from the
/// message the stub was offered, 554) verifies nothing. The failed attempt still counts against
/// the address (decision) and the retry that follows works and is byte-for-byte the usual send.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refused_mail_leaves_no_code_and_does_not_block_the_next_send() {
    assert_clean_environment();
    for (mode, relay_words) in [
        (
            MailMode::RefuseRecipient,
            &["550", "5.1.1", "no such mailbox", "permanent"][..],
        ),
        (
            MailMode::RefuseMessage,
            &["554", "5.3.0", "transaction failed", "permanent"][..],
        ),
        (
            MailMode::RefuseLogin,
            &["535", "5.7.8", "authentication", "permanent"][..],
        ),
        (MailMode::Drop, &["incomplete", "response error"][..]),
    ] {
        let built = build_database_app(&SUITE, Env::Mail(mode), &TestDirs::create()).await;
        let mail = built.mail.as_ref().unwrap();
        let first = call(&built, Some(Who::Owner), "POST", SEND_OTP, None).await;
        assert_eq!(
            (first.status, code_of(&first).as_deref()),
            (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00FF000C")),
            "{mode:?}: {}",
            first.text()
        );
        assert_eq!(
            first.json()["error"].as_str(),
            Some(MAIL_FAILURE_ANSWER),
            "{mode:?}: {}",
            first.text()
        );
        let shown = first.text().to_lowercase();
        for word in relay_words
            .iter()
            .copied()
            .chain(["127.0.0.1", "localhost", "@", "smtp"])
        {
            assert!(
                !shown.contains(word),
                "{mode:?}: the answer carries `{word}`: {shown}"
            );
        }
        assert!(
            mail.messages().is_empty(),
            "{mode:?}: nothing was delivered"
        );
        assert_eq!(
            stored_codes_of_the_owner_channel(&built).await,
            ("0".to_string(), false),
            "{mode:?}: a code nobody received is stored"
        );
        if mode == MailMode::RefuseMessage {
            // the code the relay was offered and refused: it must verify nothing
            let offered = mail.refused_messages();
            assert_eq!(offered.len(), 1);
            let body = offered[0].body();
            let at = body.find("code is: ").expect("the code line") + "code is: ".len();
            let code = &body[at..at + 6];
            let answer = call(
                &built,
                Some(Who::Owner),
                "POST",
                OWNER_VERIFY_OTP,
                Some(&format!(r#"{{"otp":"{code}"}}"#)),
            )
            .await;
            assert_eq!(
                (answer.status, code_of(&answer).as_deref()),
                (StatusCode::BAD_REQUEST, Some("0x00060014")),
                "the code of a refused mail verified the channel: {}",
                answer.text()
            );
            assert_eq!(
                scalar(
                    &built,
                    "SELECT verified::text FROM notification_channels WHERE id = '{owner_unverified_channel_id}'"
                )
                .await,
                "false"
            );
        }

        // the relay recovers; the user asks again at once: not blocked, an ordinary send
        mail.set_mode(MailMode::Accept);
        let retry = call(&built, Some(Who::Owner), "POST", SEND_OTP, None).await;
        assert_eq!(retry.status, StatusCode::OK, "{mode:?}: {}", retry.text());
        assert_eq!(retry.json()["message"], "Verification code sent");
        assert_eq!(mail.messages().len(), 1, "{mode:?}");
        assert_eq!(
            stored_codes_of_the_owner_channel(&built).await,
            ("1".to_string(), true),
            "{mode:?}"
        );
        assert_eq!(
            scalar(
                &built,
                "SELECT (attempts = 0 AND expires_at > now() + interval '9 minutes' \
                 AND expires_at <= now() + interval '10 minutes')::text \
                 FROM otps WHERE otp_type = 'email_verify' AND subject_id = '{owner_unverified_channel_id}'"
            )
            .await,
            "true",
            "{mode:?}: the stored row has its usual shape"
        );
        // both attempts count against the address: the failed one is not given back
        assert_eq!(
            scalar(
                &built,
                "SELECT cardinality(sent_at)::text FROM email_verification_sends"
            )
            .await,
            "2",
            "{mode:?}"
        );
        // and the code that was mailed is the one that verifies
        let code = emailed_code(&built);
        let ok = call(
            &built,
            Some(Who::Owner),
            "POST",
            OWNER_VERIFY_OTP,
            Some(&format!(r#"{{"otp":"{code}"}}"#)),
        )
        .await;
        assert_eq!(ok.status, StatusCode::OK, "{mode:?}: {}", ok.text());
    }
}

/// VEZHA-103: the window the other way round. The relay accepted the mail and storing the code then
/// fails (a trigger that refuses the INSERT stands for the database failing): the answer is a 500,
/// no code is stored, the resend guard is not started, so the user asks again at once and the new
/// mail verifies; the code of the first mail, which was never stored, verifies nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_mail_accepted_but_not_stored_leaves_a_code_that_verifies_nothing_and_no_guard() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    run_sql(
        &built,
        "CREATE FUNCTION refuse_otp_insert() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'otps refuses the insert'; END $$; \
         CREATE TRIGGER refuse_otp_insert BEFORE INSERT ON otps \
         FOR EACH ROW EXECUTE FUNCTION refuse_otp_insert();",
    )
    .await;
    let first = call(&built, Some(Who::Owner), "POST", SEND_OTP, None).await;
    assert_eq!(
        first.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        first.text()
    );
    let mail = built.mail.as_ref().unwrap();
    assert_eq!(mail.messages().len(), 1, "the relay accepted the mail");
    let unstored = emailed_code(&built);
    assert_eq!(
        stored_codes_of_the_owner_channel(&built).await,
        ("0".to_string(), false)
    );
    let answer = call(
        &built,
        Some(Who::Owner),
        "POST",
        OWNER_VERIFY_OTP,
        Some(&format!(r#"{{"otp":"{unstored}"}}"#)),
    )
    .await;
    assert_eq!(
        (answer.status, code_of(&answer).as_deref()),
        (StatusCode::BAD_REQUEST, Some("0x00060014")),
        "{}",
        answer.text()
    );

    run_sql(
        &built,
        "DROP TRIGGER refuse_otp_insert ON otps; DROP FUNCTION refuse_otp_insert();",
    )
    .await;
    let retry = call(&built, Some(Who::Owner), "POST", SEND_OTP, None).await;
    assert_eq!(retry.status, StatusCode::OK, "{}", retry.text());
    assert_eq!(mail.messages().len(), 2);
    let stored = emailed_code(&built);
    let ok = call(
        &built,
        Some(Who::Owner),
        "POST",
        OWNER_VERIFY_OTP,
        Some(&format!(r#"{{"otp":"{stored}"}}"#)),
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
}

/// VEZHA-103: the code is stored only after the mail, so while a send is on its way (a slow relay)
/// the stored-code guard cannot see it: a second send for the channel is refused with the guard's
/// own answer (400 `0x0006000F`), reaches the relay no more, and takes nothing from the caps. When
/// the first request is dropped (the client gives up) nothing is stored, the slot is free again and
/// the next send goes through.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_send_that_is_still_in_the_mail_blocks_a_second_one_and_a_dropped_one_leaves_nothing() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Hang), &TestDirs::create()).await;
    let mail = built.mail.as_ref().unwrap();
    let parked = send_parked_in_the_mail(&built).await;
    assert_eq!(mail.connections().len(), 1);

    let second = call(&built, Some(Who::Owner), "POST", SEND_OTP, None).await;
    assert_eq!(
        (second.status, code_of(&second).as_deref()),
        (StatusCode::BAD_REQUEST, Some("0x0006000F")),
        "{}",
        second.text()
    );
    assert_eq!(
        mail.connections().len(),
        1,
        "the second send never reached the relay"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT cardinality(sent_at)::text FROM email_verification_sends"
        )
        .await,
        "1",
        "the refused second send took nothing from the address cap"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT cardinality(sent_at)::text FROM email_verification_user_sends"
        )
        .await,
        "1",
        "nor from the user's"
    );

    drop(parked);
    assert!(
        built
            .app
            .state
            .otp_sends_in_flight
            .lock()
            .unwrap()
            .is_empty(),
        "a dropped request keeps its slot"
    );
    assert_eq!(
        stored_codes_of_the_owner_channel(&built).await,
        ("0".to_string(), false)
    );
    mail.set_mode(MailMode::Accept);
    let again = call(&built, Some(Who::Owner), "POST", SEND_OTP, None).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
    assert_eq!(
        stored_codes_of_the_owner_channel(&built).await,
        ("1".to_string(), true)
    );
}

/// VEZHA-103: the caps are not weakened by the retry that is no longer blocked. A relay that
/// refuses every mail: the fourth attempt on one address in an hour is the address cap's 429, not
/// another try at the relay, and the platform-wide counters kept every failed attempt.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn failed_deliveries_retried_at_once_run_into_the_address_cap() {
    assert_clean_environment();
    let built = build_database_app(
        &SUITE,
        Env::Mail(MailMode::RefuseRecipient),
        &TestDirs::create(),
    )
    .await;
    let mail = built.mail.as_ref().unwrap();
    for n in 1..=3 {
        let sent = call(&built, Some(Who::Owner), "POST", SEND_OTP, None).await;
        assert_eq!(
            (sent.status, code_of(&sent).as_deref()),
            (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00FF000C")),
            "attempt {n}: {}",
            sent.text()
        );
    }
    let connections = mail.connections().len();
    let fourth = call(&built, Some(Who::Owner), "POST", SEND_OTP, None).await;
    assert!(is_address_capped(&fourth), "{}", fourth.text());
    assert_eq!(
        mail.connections().len(),
        connections,
        "the capped send never reached the relay"
    );
    assert_eq!(
        stored_codes_of_the_owner_channel(&built).await,
        ("0".to_string(), false)
    );
}

/// Every header of a response, names and values, as one lower-case text.
fn all_headers_lowercase(response: &HttpResponse) -> String {
    response
        .headers
        .iter()
        .map(|(name, value)| format!("{}: {}", name, String::from_utf8_lossy(value.as_bytes())))
        .collect::<Vec<_>>()
        .join("\n")
        .to_lowercase()
}

/// VEZHA-103 (QA): what the failed mail leaves anywhere a caller or an operator could read it.
/// For every refusing relay and for a silent one cut at its dialogue bound: the 500 carries the
/// fixed text in the body AND nothing of the relay, the host, the stored address in the headers;
/// the log has ONE line for the failure (the domain, never the local part, never the code), the
/// in-flight slot is free afterwards, no code is stored and the retry is an ordinary send.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_failed_mail_leaves_no_relay_text_in_the_headers_or_the_log_and_frees_the_slot() {
    assert_clean_environment();
    let logs = crate::enrolment_otp_tests::capture_warnings();
    for (mode, relay_words) in [
        (
            MailMode::RefuseRecipient,
            &["550", "5.1.1", "no such mailbox", "permanent"][..],
        ),
        (
            MailMode::RefuseMessage,
            &["554", "5.3.0", "transaction failed", "permanent"][..],
        ),
        (
            MailMode::RefuseLogin,
            &["535", "5.7.8", "authentication", "permanent"][..],
        ),
        (MailMode::Drop, &["incomplete", "response error"][..]),
        (MailMode::Hang, &["timed out", "timeout"][..]),
    ] {
        let built = build_database_app(&SUITE, Env::Mail(mode), &TestDirs::create()).await;
        let mail = built.mail.as_ref().unwrap();
        // a recipient of its own: the log lines of this test are the ones that name its domain
        let domain = format!("qa103-{}.example", Uuid::new_v4().simple());
        let local = format!("Owner{}", Uuid::new_v4().simple());
        run_sql(
            &built,
            &format!(
                "UPDATE notification_channels SET config_json = \
                 json_build_object('email', '{local}@{domain}')::text \
                 WHERE id = '{{owner_unverified_channel_id}}'"
            ),
        )
        .await;
        let failed = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            crate::TEST_SMTP_DIALOGUE_TIMEOUT.scope(
                std::time::Duration::from_millis(if mode == MailMode::Hang { 500 } else { 60_000 }),
                call(&built, Some(Who::Owner), "POST", SEND_OTP, None),
            ),
        )
        .await
        .expect("a silent relay is cut at the dialogue bound");
        assert_eq!(
            (failed.status, code_of(&failed).as_deref()),
            (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00FF000C")),
            "{mode:?}: {}",
            failed.text()
        );
        assert_eq!(
            failed.json()["error"].as_str(),
            Some(MAIL_FAILURE_ANSWER),
            "{mode:?}"
        );
        let everything =
            format!("{}\n{}", all_headers_lowercase(&failed), failed.text()).to_lowercase();
        for word in relay_words.iter().copied().chain([
            "127.0.0.1",
            "localhost",
            "@",
            &local.to_lowercase(),
            &domain,
            "stub",
        ]) {
            assert!(
                !everything.contains(word),
                "{mode:?}: the response carries `{word}`: {everything}"
            );
        }
        assert!(
            built
                .app
                .state
                .otp_sends_in_flight
                .lock()
                .unwrap()
                .is_empty(),
            "{mode:?}: the slot of a failed send is still taken"
        );
        assert_eq!(
            stored_codes_of_the_owner_channel(&built).await,
            ("0".to_string(), false),
            "{mode:?}"
        );
        // the log: one line for this failure, naming the domain only
        let text = logs.text();
        let ours: Vec<&str> = text.lines().filter(|l| l.contains(&domain)).collect();
        assert_eq!(ours.len(), 1, "{mode:?}: one failure, one line: {ours:?}");
        assert!(
            ours[0].contains("ERROR") && ours[0].contains("failed to send email"),
            "{mode:?}: {}",
            ours[0]
        );
        assert!(
            !text.to_lowercase().contains(&local.to_lowercase()),
            "{mode:?}: the local part reached the log"
        );
        if mode == MailMode::RefuseMessage {
            let offered = mail.refused_messages();
            let body = offered[0].body();
            let at = body.find("code is: ").unwrap() + "code is: ".len();
            let code = &body[at..at + 6];
            assert!(!ours[0].contains(code), "the offered code is in the log");
        }
        // the retry is not blocked and is the ordinary send
        mail.set_mode(MailMode::Accept);
        let retry = call(&built, Some(Who::Owner), "POST", SEND_OTP, None).await;
        assert_eq!(retry.status, StatusCode::OK, "{mode:?}: {}", retry.text());
        let code = emailed_code(&built);
        let ok = verify_with(&built, Who::Owner, OWNER_VERIFY, &code).await;
        assert_eq!(ok.status, StatusCode::OK, "{mode:?}: {}", ok.text());
    }
}

/// VEZHA-103 (QA): the mail goes first, so an EARLIER code is still the stored one when a later
/// send fails (the user received it): the failed send replaces nothing, resets no guess counter,
/// and the earlier code still verifies; a send that succeeds replaces it (one row per channel,
/// `ON CONFLICT`), after which the earlier code verifies nothing. The resend guard still blocks a
/// second send within two minutes of a SUCCESSFUL one.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_failed_resend_keeps_the_earlier_code_and_a_good_one_replaces_it() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    let mail = built.mail.as_ref().unwrap();
    let channel = fid(&built, "owner_unverified_channel_id");
    let first = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    let earlier = emailed_code(&built);
    // the guard after a success: refused, no mail, nothing counted
    let too_soon = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
    assert_eq!(
        (too_soon.status, code_of(&too_soon).as_deref()),
        (StatusCode::BAD_REQUEST, Some("0x0006000F"))
    );
    assert_eq!(mails(&built), 1);
    // two wrong guesses, then two minutes pass and the relay refuses the next mail
    let wrong = if earlier == "000001" {
        "000002"
    } else {
        "000001"
    };
    for _ in 0..2 {
        let answer = verify_with(&built, Who::Owner, OWNER_VERIFY, wrong).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.text());
    }
    skip_resend_guard(&built, channel).await;
    mail.set_mode(MailMode::RefuseMessage);
    let failed = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        failed.text()
    );
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT otp || ' ' || attempts::text FROM otps WHERE {OWNER_CODE_ROW}")
        )
        .await,
        format!("{earlier} 2"),
        "the failed send replaced the stored code or reset its guesses"
    );
    assert_eq!(
        built
            .app
            .state
            .store
            .read()
            .await
            .otps
            .get(&("email_verify".to_string(), channel))
            .map(|record| record.otp.clone()),
        Some(earlier.clone())
    );
    // a good send replaces it: one row, new code, guesses reset, the earlier code verifies nothing
    mail.set_mode(MailMode::Accept);
    let good = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
    assert_eq!(good.status, StatusCode::OK, "{}", good.text());
    let later = emailed_code(&built);
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text || ' ' || attempts::text FROM otps WHERE {OWNER_CODE_ROW} GROUP BY attempts"
            )
        )
        .await,
        "1 0"
    );
    if later != earlier {
        let old = verify_with(&built, Who::Owner, OWNER_VERIFY, &earlier).await;
        assert_eq!(old.status, StatusCode::BAD_REQUEST, "{}", old.text());
    }
    let ok = verify_with(&built, Who::Owner, OWNER_VERIFY, &later).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
}

/// VEZHA-103 (QA): the slot is held until the code is STORED, not only until the relay answered:
/// the INSERT is slowed by a trigger and, with the in-memory store held by the test (the write of
/// the in-memory copy, the last step, cannot run), the channel is still in flight once the row is
/// there; it is free again when the request is done. (A second request cannot be used to see
/// this: the pool's one connection answers it only after the INSERT.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_slot_is_held_until_the_code_is_stored() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    let mail = built.mail.as_ref().unwrap();
    let channel = fid(&built, "owner_unverified_channel_id");
    run_sql(
        &built,
        "CREATE FUNCTION slow_otp_insert() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN PERFORM pg_sleep(1.5); RETURN NEW; END $$; \
         CREATE TRIGGER slow_otp_insert BEFORE INSERT ON otps \
         FOR EACH ROW EXECUTE FUNCTION slow_otp_insert();",
    )
    .await;
    let send = call(&built, Some(Who::Owner), "POST", SEND_OTP, None);
    let probe = async {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while mail.messages().is_empty() {
            assert!(
                std::time::Instant::now() < deadline,
                "the mail never arrived"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        // the mail is accepted; the INSERT is sleeping: take the in-memory store before it ends
        let held = built.app.state.store.write().await;
        assert!(
            built
                .app
                .state
                .otp_sends_in_flight
                .lock()
                .unwrap()
                .contains(&channel),
            "the slot was given back before the store"
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let rows = scalar(
                &built,
                "SELECT count(*)::text FROM otps WHERE otp_type = 'email_verify' AND subject_id = '{owner_unverified_channel_id}'",
            )
            .await;
            if rows == "1" {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the row never arrived"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            built
                .app
                .state
                .otp_sends_in_flight
                .lock()
                .unwrap()
                .contains(&channel),
            "the slot was given back after the row but before the in-memory copy"
        );
        drop(held);
    };
    let (sent, ()) = tokio::join!(send, probe);
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text());
    assert!(
        built
            .app
            .state
            .otp_sends_in_flight
            .lock()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        stored_codes_of_the_owner_channel(&built).await,
        ("1".to_string(), true)
    );
}

/// (VEZHA-102) The number of guesses a stored code has taken (a probe on its row).
async fn attempts_of(built: &Built, row: &str) -> String {
    scalar(
        built,
        &format!("SELECT attempts::text FROM otps WHERE {row}"),
    )
    .await
}

const OWNER_VERIFY: &str = "/api/notifications/channels/{owner_unverified_channel_id}/verify-otp";
const OWNER_CODE_ROW: &str =
    "otp_type = 'email_verify' AND subject_id = '{owner_unverified_channel_id}'";

async fn verify_with(built: &Built, who: Who, path: &str, code: &str) -> HttpResponse {
    let body = format!(r#"{{"otp":"{code}"}}"#);
    call(built, Some(who), "POST", path, Some(&body)).await
}

/// (VEZHA-102) Was: `a_verification_code_can_be_guessed_without_any_attempt_limit`, which
/// pinned that forty wrong guesses followed by the right code verified the channel. A code now
/// takes five guesses; after that it is used up, and the right code does not verify. The first
/// five wrong guesses are answered like any wrong code; the sixth and every later one is
/// answered "too many attempts" (429), and that answer is byte for byte the same for the right
/// code as for a wrong one, so it does not say whether the code was right.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_wrong_guesses_use_the_code_up_and_the_right_one_no_longer_verifies() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    // the viewer's channel has the stored code TEST-CODE
    let mut wrong_answer = None;
    let mut lockout_answer = None;
    for (n, guess) in (100_000..100_040u32).enumerate() {
        let response = verify_with(&built, Who::Viewer, VERIFY_OTP, &guess.to_string()).await;
        if n < 5 {
            assert!(is_refused_code(&response), "guess {guess}");
            wrong_answer.get_or_insert(response.text());
        } else {
            assert!(
                is_locked_out(&response),
                "guess {guess}: {}",
                response.text()
            );
            let first = lockout_answer.get_or_insert(response.text());
            assert_eq!(&response.text(), first, "guess {guess}");
        }
    }
    assert_ne!(
        lockout_answer, wrong_answer,
        "the lock-out is told apart from a wrong code"
    );
    assert_eq!(
        attempts_of(&built, VIEWER_CODE_ROW).await,
        "5",
        "only five of the forty guesses were counted; the rest never reached the comparison"
    );
    let right = verify_with(&built, Who::Viewer, VERIFY_OTP, "TEST-CODE").await;
    assert!(
        is_locked_out(&right),
        "the code was used up: {}",
        right.text()
    );
    assert_eq!(
        Some(right.text()),
        lockout_answer,
        "after the limit the right code is answered byte for byte like a wrong one"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT verified::text FROM notification_channels WHERE id = '{viewer_channel_id}'"
        )
        .await,
        "false"
    );
    assert_eq!(attempts_of(&built, VIEWER_CODE_ROW).await, "5");
}

/// The boundary: guesses 1 to 4 are refused and counted, the fifth is refused and counted and
/// uses the code up, the sixth (even with the right code) is refused ("too many attempts") and
/// not counted.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_fifth_wrong_guess_uses_the_code_up_and_a_sixth_with_the_right_code_is_refused() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for (n, guess) in ["000001", "000002", "000003", "000004", "000005"]
        .iter()
        .enumerate()
    {
        let response = verify_with(&built, Who::Viewer, VERIFY_OTP, guess).await;
        assert!(is_refused_code(&response), "{guess}: {}", response.text());
        assert_eq!(
            attempts_of(&built, VIEWER_CODE_ROW).await,
            (n + 1).to_string()
        );
    }
    let sixth = verify_with(&built, Who::Viewer, VERIFY_OTP, "TEST-CODE").await;
    assert!(is_locked_out(&sixth), "{}", sixth.text());
    assert_eq!(attempts_of(&built, VIEWER_CODE_ROW).await, "5");
    assert_eq!(
        scalar(
            &built,
            "SELECT verified::text FROM notification_channels WHERE id = '{viewer_channel_id}'"
        )
        .await,
        "false",
        "the channel stays unverified"
    );
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT count(*)::text FROM otps WHERE {VIEWER_CODE_ROW}")
        )
        .await,
        "1",
        "the used-up code stays stored (the resend guard reads it)"
    );
}

/// A new `send-otp` stores a fresh code with a count of zero, so the user can verify after a
/// lock-out; but the lock-out does not let anyone ask for a new code before the existing
/// two-minute resend guard allows it, which bounds the guesses to five per code and per
/// guard period (and each new code is mailed to the owner).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_new_send_otp_resets_the_count_but_a_lockout_does_not_skip_the_resend_guard() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    let channel = built
        .fixture
        .as_ref()
        .unwrap()
        .id("owner_unverified_channel_id");
    let send = call(&built, Some(Who::Owner), "POST", SEND_OTP, None).await;
    assert_eq!(send.status, StatusCode::OK, "{}", send.text());
    let first_code = emailed_code(&built);

    for guess in ["000001", "000002", "000003", "000004", "000005"] {
        let wrong = verify_with(&built, Who::Owner, OWNER_VERIFY, guess).await;
        assert!(is_refused_code(&wrong), "{}", wrong.text());
    }
    let locked = verify_with(&built, Who::Owner, OWNER_VERIFY, &first_code).await;
    assert!(
        is_locked_out(&locked),
        "the mailed code is used up: {}",
        locked.text()
    );
    assert_eq!(attempts_of(&built, OWNER_CODE_ROW).await, "5");

    // the lock-out does not shorten the resend guard
    let too_soon = call(&built, Some(Who::Owner), "POST", SEND_OTP, None).await;
    assert_eq!(
        (too_soon.status, code_of(&too_soon).as_deref()),
        (StatusCode::BAD_REQUEST, Some("0x0006000F")),
        "{}",
        too_soon.text()
    );
    assert_eq!(built.mail.as_ref().unwrap().messages().len(), 1);

    // two minutes later (the guard reads the in-memory expiry, `now < expiry - 8 min`)
    built
        .app
        .state
        .store
        .write()
        .await
        .otps
        .get_mut(&("email_verify".to_string(), channel))
        .expect("the code is in memory")
        .expires_at = crate::datetime::plus_seconds(crate::datetime::now(), 450);
    let resend = call(&built, Some(Who::Owner), "POST", SEND_OTP, None).await;
    assert_eq!(resend.status, StatusCode::OK, "{}", resend.text());
    assert_eq!(built.mail.as_ref().unwrap().messages().len(), 2);
    assert_eq!(
        attempts_of(&built, OWNER_CODE_ROW).await,
        "0",
        "a fresh code starts with a fresh count"
    );
    let second_code = emailed_code(&built);
    let wrong = verify_with(&built, Who::Owner, OWNER_VERIFY, "000006").await;
    assert!(is_refused_code(&wrong), "{}", wrong.text());
    assert_eq!(attempts_of(&built, OWNER_CODE_ROW).await, "1");
    let right = verify_with(&built, Who::Owner, OWNER_VERIFY, &second_code).await;
    assert_eq!(right.status, StatusCode::OK, "{}", right.text());
    assert_eq!(
        scalar(
            &built,
            "SELECT verified::text FROM notification_channels WHERE id = '{owner_unverified_channel_id}'"
        )
        .await,
        "true"
    );
}

/// An expired code is refused whatever is sent and costs no attempt (nothing is counted on
/// it), and a code that expires after two guesses is refused with the count where it was. A
/// used-up code that then runs out of time is answered like any expired code again (not "too
/// many attempts"), so the lock-out answer is only ever given for a code that is still valid.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_expired_code_is_refused_and_costs_no_attempt() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let expired_row = "otp_type = 'email_verify' AND subject_id = '{owner_no_address_channel_id}'";
    let expired = verify_with(
        &built,
        Who::Owner,
        "/api/notifications/channels/{owner_no_address_channel_id}/verify-otp",
        "999999",
    )
    .await;
    assert!(is_refused_code(&expired), "{}", expired.text());
    assert_eq!(attempts_of(&built, expired_row).await, "0");

    for guess in ["000001", "000002"] {
        let wrong = verify_with(&built, Who::Viewer, VERIFY_OTP, guess).await;
        assert!(is_refused_code(&wrong), "{}", wrong.text());
    }
    expire_viewer_code(&built).await;
    let late = verify_with(&built, Who::Viewer, VERIFY_OTP, "TEST-CODE").await;
    assert!(is_refused_code(&late), "{}", late.text());
    assert_eq!(attempts_of(&built, VIEWER_CODE_ROW).await, "2");

    // used up first, expired afterwards
    run_sql(
        &built,
        &format!("UPDATE otps SET expires_at = NOW() + interval '10 minutes', attempts = 5 WHERE {VIEWER_CODE_ROW}"),
    )
    .await;
    let locked = verify_with(&built, Who::Viewer, VERIFY_OTP, "TEST-CODE").await;
    assert!(is_locked_out(&locked), "{}", locked.text());
    expire_viewer_code(&built).await;
    let expired_after = verify_with(&built, Who::Viewer, VERIFY_OTP, "TEST-CODE").await;
    assert!(is_refused_code(&expired_after), "{}", expired_after.text());
    assert_eq!(attempts_of(&built, VIEWER_CODE_ROW).await, "5");
}

/// Twenty guesses in flight at once through the route, then the right code: five are counted
/// and answered like a wrong code, the other fifteen are refused without being compared ("too
/// many attempts"), and the right code stays locked out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn twenty_parallel_wrong_guesses_count_exactly_five_and_the_right_code_stays_locked() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let guesses: Vec<String> = (0..20).map(|n| format!("{:06}", 100_000 + n)).collect();
    let answers = futures_util::future::join_all(
        guesses
            .iter()
            .map(|guess| verify_with(&built, Who::Viewer, VERIFY_OTP, guess)),
    )
    .await;
    for (guess, answer) in guesses.iter().zip(&answers) {
        assert!(
            is_refused_code(answer) || is_locked_out(answer),
            "{guess}: {}",
            answer.text()
        );
    }
    assert_eq!(
        answers.iter().filter(|a| is_refused_code(a)).count(),
        5,
        "exactly five guesses were compared"
    );
    assert_eq!(attempts_of(&built, VIEWER_CODE_ROW).await, "5");
    let right = verify_with(&built, Who::Viewer, VERIFY_OTP, "TEST-CODE").await;
    assert!(is_locked_out(&right), "{}", right.text());
    assert_eq!(attempts_of(&built, VIEWER_CODE_ROW).await, "5");
    assert_eq!(
        scalar(
            &built,
            "SELECT verified::text FROM notification_channels WHERE id = '{viewer_channel_id}'"
        )
        .await,
        "false"
    );
}

/// The route above reaches the database over ONE shared connection, which would serialise
/// even a read-then-write. This runs the attempt itself from forty separate connections at
/// once (what another backend replica, or a connection pool, would do): exactly five of them
/// are given the code to compare, the other thirty-five are told it is used up, and the count
/// is five.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_attempts_from_forty_connections_are_given_the_code_to_compare_exactly_five_times() {
    assert_clean_environment();
    let _turn = super::pg_test_harness::BULK_CONNECTIONS.lock().await;
    let db = TestDb::create().await.expect("create the test database");
    let channel = Uuid::new_v4();
    let admin = connect_postgres(db.url(), "attempt-race-setup")
        .await
        .expect("connect");
    admin
        .execute(
            "INSERT INTO otps (otp_type, subject_id, otp, expires_at) \
             VALUES ('email_verify', $1, '123456', NOW() + interval '10 minutes')",
            &[&channel],
        )
        .await
        .expect("insert the code");
    let mut clients = Vec::new();
    for n in 0..40 {
        clients.push(
            connect_postgres(db.url(), &format!("attempt-race-{n}"))
                .await
                .expect("connect"),
        );
    }
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(clients.len()));
    let tasks: Vec<_> = clients
        .into_iter()
        .map(|client| {
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                super::take_email_verify_attempt(&client, channel)
                    .await
                    .map_err(|err| format!("{err:?}"))
            })
        })
        .collect();
    let (mut given, mut used_up, mut no_code) = (0, 0, 0);
    for task in tasks {
        match task.await.unwrap().expect("the statement runs") {
            super::VerifyAttempt::Compare(..) => given += 1,
            super::VerifyAttempt::UsedUp => used_up += 1,
            super::VerifyAttempt::NoCode => no_code += 1,
        }
    }
    assert_eq!(given, 5, "the limit is exact, not approximate");
    assert_eq!(
        (used_up, no_code),
        (35, 0),
        "the rest are told the code is used up, not that there is none"
    );
    let count: i32 = admin
        .query_one(
            "SELECT attempts FROM otps WHERE otp_type = 'email_verify' AND subject_id = $1",
            &[&channel],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 5);
}

/// `send-otp` re-arms the row (`attempts = 0`, a new code) while guesses are being taken on it:
/// under READ COMMITTED a guess that waited on the row lock must re-check `attempts < 5` against
/// the re-armed row, and the code it is given must be the code of the row it counted on. Sixty
/// re-arms (each with its own code, using the statement of `send_channel_otp`) race sixteen
/// connections that take attempts in a loop; no code may ever be handed out for comparison more
/// than five times, and the last code, with nothing left to reset it, exactly five.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_code_is_never_given_out_more_than_five_times_while_send_otp_keeps_resetting_it() {
    assert_clean_environment();
    let _turn = super::pg_test_harness::BULK_CONNECTIONS.lock().await;
    let db = TestDb::create().await.expect("create the test database");
    let channel = Uuid::new_v4();
    let admin = connect_postgres(db.url(), "rearm-race-setup")
        .await
        .expect("connect");
    async fn rearm(admin: &tokio_postgres::Client, channel: Uuid, code: String) {
        admin
            .execute(
                "INSERT INTO otps (otp_type, subject_id, otp, expires_at) \
                 VALUES ('email_verify', $1, $2, NOW() + interval '10 minutes') \
                 ON CONFLICT (otp_type, subject_id) DO UPDATE \
                 SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0",
                &[&channel, &code],
            )
            .await
            .expect("store the code");
    }
    rearm(&admin, channel, "epoch-0".to_string()).await;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut guessers = Vec::new();
    for n in 0..16 {
        let client = connect_postgres(db.url(), &format!("rearm-race-{n}"))
            .await
            .expect("connect");
        let stop = stop.clone();
        guessers.push(tokio::spawn(async move {
            let mut given = Vec::new();
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                if let super::VerifyAttempt::Compare(code, _) =
                    super::take_email_verify_attempt(&client, channel)
                        .await
                        .expect("the statement runs")
                {
                    given.push(code);
                }
            }
            given
        }));
    }
    for epoch in 1..=60 {
        tokio::time::sleep(std::time::Duration::from_millis(3)).await;
        rearm(&admin, channel, format!("epoch-{epoch}")).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let mut per_code = std::collections::HashMap::<String, usize>::new();
    for guesser in guessers {
        for code in guesser.await.unwrap() {
            *per_code.entry(code).or_default() += 1;
        }
    }
    let worst = per_code.iter().max_by_key(|(_, n)| **n).unwrap();
    assert!(*worst.1 <= 5, "{} was given out {} times", worst.0, worst.1);
    assert_eq!(per_code.get("epoch-60"), Some(&5));
    assert!(
        per_code.values().sum::<usize>() > 5,
        "the re-arms handed out more codes than one lock-out allows: {per_code:?}"
    );
}

/// Another member's channel has its own code and its own count: guesses at (and a lock-out of)
/// the viewer's channel change nothing for the owner's, and a stranger's guesses at the viewer's
/// channel are refused before any attempt is taken.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn one_channels_lockout_does_not_touch_another_channels_code() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(
        &built,
        "INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES \
         ('email_verify', '{owner_unverified_channel_id}', '123456', NOW() + interval '10 minutes')",
    )
    .await;

    for guess in ["000001", "000002", "000003"] {
        let stranger = verify_with(&built, Who::Outsider, VERIFY_OTP, guess).await;
        assert_eq!(
            (stranger.status, code_of(&stranger).as_deref()),
            (StatusCode::NOT_FOUND, Some("0x00060012"))
        );
    }
    assert_eq!(
        attempts_of(&built, VIEWER_CODE_ROW).await,
        "0",
        "a refused stranger takes no attempt"
    );

    for guess in ["000001", "000002", "000003", "000004", "000005"] {
        let wrong = verify_with(&built, Who::Viewer, VERIFY_OTP, guess).await;
        assert!(is_refused_code(&wrong), "{}", wrong.text());
    }
    let locked = verify_with(&built, Who::Viewer, VERIFY_OTP, "TEST-CODE").await;
    assert!(is_locked_out(&locked), "{}", locked.text());

    assert_eq!(attempts_of(&built, OWNER_CODE_ROW).await, "0");
    let owner = verify_with(&built, Who::Owner, OWNER_VERIFY, "123456").await;
    assert_eq!(owner.status, StatusCode::OK, "{}", owner.text());
    assert_eq!(owner.json()["verified"], true);
}

/// The `attempts` column reaches a database that already has the `otps` table: the schema
/// script is what runs at every start (there is no migration framework), and it must add the
/// column to an existing table with rows in it, and be safe to run again.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_schema_script_adds_the_attempts_column_to_an_existing_otps_table() {
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let client = connect_postgres(db.url(), "schema-probe")
        .await
        .expect("connect");
    client
        .batch_execute("ALTER TABLE otps DROP COLUMN attempts")
        .await
        .expect("an older table has no such column");
    client
        .batch_execute(
            "INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES \
             ('email_verify', '00000000-0000-4000-8000-000000000042', '123456', NOW() + interval '1 minute')",
        )
        .await
        .expect("a row from before the change");
    for _ in 0..2 {
        client
            .batch_execute(super::BUSINESS_SCHEMA_SQL)
            .await
            .expect("the start-up script runs on the existing database, twice");
    }
    let row = client
        .query_one(
            "SELECT attempts, (SELECT is_nullable FROM information_schema.columns \
             WHERE table_name = 'otps' AND column_name = 'attempts') FROM otps",
            &[],
        )
        .await
        .expect("the old row is still there");
    assert_eq!(
        row.get::<_, i32>(0),
        0,
        "an old code starts with no guesses"
    );
    assert_eq!(row.get::<_, String>(1), "NO");
}

/// The answer of verify-otp to a code that does not verify (wrong, expired, or missing).
fn is_refused_code(response: &HttpResponse) -> bool {
    (response.status, code_of(response).as_deref()) == (StatusCode::BAD_REQUEST, Some("0x00060014"))
}

/// The answer of verify-otp once a valid code's attempts are used up (VEZHA-102).
fn is_locked_out(response: &HttpResponse) -> bool {
    (response.status, code_of(response).as_deref())
        == (StatusCode::TOO_MANY_REQUESTS, Some("0x00060018"))
}

/// The viewer's channel and its stored code `TEST-CODE` (not expired) are in the fixture.
const VIEWER_CODE_ROW: &str = "otp_type = 'email_verify' AND subject_id = '{viewer_channel_id}'";

/// Lets the viewer channel's stored code run out of time, in the table and in the in-memory
/// store (the unfixed handler reads the store, which is hydrated once at start-up).
async fn expire_viewer_code(built: &Built) {
    run_sql(
        built,
        &format!(
            "UPDATE otps SET expires_at = NOW() - interval '1 second' WHERE {VIEWER_CODE_ROW}"
        ),
    )
    .await;
    let channel = built.fixture.as_ref().unwrap().id("viewer_channel_id");
    let mut store = built.app.state.store.write().await;
    let record = store
        .otps
        .get_mut(&("email_verify".to_string(), channel))
        .expect("the fixture's code is in memory");
    record.expires_at = crate::datetime::plus_seconds(crate::datetime::now(), -1);
}

/// (VEZHA-102) The limit must not get in the way of a user who mistypes: a few wrong codes
/// followed by the right one still verify, and verifying consumes the code.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_right_code_still_verifies_after_four_wrong_guesses_and_is_then_consumed() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for guess in ["000001", "000002", "000003", "000004"] {
        let body = format!(r#"{{"otp":"{guess}"}}"#);
        let wrong = call(&built, Some(Who::Viewer), "POST", VERIFY_OTP, Some(&body)).await;
        assert!(is_refused_code(&wrong), "{guess}: {}", wrong.text());
    }
    let right = call(
        &built,
        Some(Who::Viewer),
        "POST",
        VERIFY_OTP,
        Some(VERIFY_BODY),
    )
    .await;
    assert_eq!(right.status, StatusCode::OK, "{}", right.text());
    assert_eq!(right.json()["verified"], true);
    assert_eq!(
        scalar(
            &built,
            "SELECT verified::text FROM notification_channels WHERE id = '{viewer_channel_id}'"
        )
        .await,
        "true"
    );
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT count(*)::text FROM otps WHERE {VIEWER_CODE_ROW}")
        )
        .await,
        "0",
        "a verified channel keeps no code and no count"
    );
    let again = call(
        &built,
        Some(Who::Viewer),
        "POST",
        VERIFY_OTP,
        Some(VERIFY_BODY),
    )
    .await;
    assert!(is_refused_code(&again), "{}", again.text());
}

/// A code that runs out of time between guesses stops verifying, whatever was guessed before.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_code_that_expires_between_guesses_no_longer_verifies() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let wrong = call(
        &built,
        Some(Who::Viewer),
        "POST",
        VERIFY_OTP,
        Some(r#"{"otp":"000000"}"#),
    )
    .await;
    assert!(is_refused_code(&wrong), "{}", wrong.text());
    expire_viewer_code(&built).await;
    let late = call(
        &built,
        Some(Who::Viewer),
        "POST",
        VERIFY_OTP,
        Some(VERIFY_BODY),
    )
    .await;
    assert!(is_refused_code(&late), "{}", late.text());
    assert_eq!(
        scalar(
            &built,
            "SELECT verified::text FROM notification_channels WHERE id = '{viewer_channel_id}'"
        )
        .await,
        "false"
    );
}

/// Without a business database verify-otp has no code to compare with and no way to count
/// attempts: every attempt gets the same refusal, however often it is repeated, so the
/// in-memory fallback offers no path that a guesser could walk. (A plain-tier test.)
#[tokio::test]
async fn without_a_database_no_verify_attempt_is_ever_accepted() {
    assert_clean_environment();
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("user@vezha.test"));
    let path = "/api/notifications/channels/00000000-0000-4000-8000-000000000001/verify-otp";
    for guess in 0..12u32 {
        let body = format!(r#"{{"otp":"{:06}"}}"#, 100_000 + guess);
        let response = app
            .fetch(
                TestRequest::new("POST", path)
                    .bearer(&token)
                    .client_ip(&next_client_ip())
                    .json_body(&body),
            )
            .await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00060011")),
            "attempt {guess}: {}",
            response.text()
        );
    }
}

// ---------------------------------------------------------------------------
// VEZHA-201: caps on the abuse of email verification (per destination address, per user's
// unverified channels, lifetime failures per channel)
// ---------------------------------------------------------------------------

/// 429 `0x00060019`: the destination address has had its mails for the hour or the day.
fn is_address_capped(response: &HttpResponse) -> bool {
    (response.status, code_of(response).as_deref())
        == (StatusCode::TOO_MANY_REQUESTS, Some("0x00060019"))
}

/// 429 `0x0006001A`: the user has too many unverified email channels.
fn is_channel_capped(response: &HttpResponse) -> bool {
    (response.status, code_of(response).as_deref())
        == (StatusCode::TOO_MANY_REQUESTS, Some("0x0006001A"))
}

/// 429 `0x0006001B`: the channel's verification is locked (lifetime failures).
fn is_channel_locked(response: &HttpResponse) -> bool {
    (response.status, code_of(response).as_deref())
        == (StatusCode::TOO_MANY_REQUESTS, Some("0x0006001B"))
}

/// A refusal of the caps names neither the address nor a count: no digit in the message (the
/// code is a separate field), and nothing of the address anywhere in the body.
fn assert_refusal_says_nothing_about_addresses_or_counts(
    response: &HttpResponse,
    address_part: &str,
) {
    let message = response.json()["error"]
        .as_str()
        .expect("an error message")
        .to_string();
    assert!(
        !message.chars().any(|c| c.is_ascii_digit()),
        "the message carries a count: {message}"
    );
    let body = response.text().to_lowercase();
    assert!(
        !body.contains(address_part) && !body.contains("vezha.test") && !body.contains('@'),
        "the answer carries (part of) an address: {body}"
    );
}

fn fid(built: &Built, name: &str) -> Uuid {
    built.fixture.as_ref().unwrap().id(name)
}

fn mails(built: &Built) -> usize {
    built.mail.as_ref().expect("a mail env").messages().len()
}

/// Lets the 2-minute resend guard of `channel` pass: the guard reads the in-memory expiry of the
/// stored code (`now < expiry - 8 min`), so a code that expires in 450 s was sent 2.5 minutes ago.
/// A channel that was never sent a code has no entry and needs nothing.
async fn skip_resend_guard(built: &Built, channel: Uuid) {
    let mut store = built.app.state.store.write().await;
    if let Some(record) = store.otps.get_mut(&("email_verify".to_string(), channel)) {
        record.expires_at = crate::datetime::plus_seconds(crate::datetime::now(), 450);
    }
}

async fn send_to(built: &Built, who: Who, channel: &str) -> HttpResponse {
    call(
        built,
        Some(who),
        "POST",
        &format!("/api/notifications/channels/{channel}/send-otp"),
        None,
    )
    .await
}

fn channel_uuid(n: u32) -> String {
    format!("00000000-0000-4000-8000-{n:012}")
}

/// An unverified Email channel straight into the table (not through the route, so the per-user
/// cap does not get in the way of a test of the per-address cap). `user` is a fixture name.
async fn add_email_channel(built: &Built, n: u32, user: &str, address: &str) {
    run_sql(
        built,
        &format!(
            "INSERT INTO notification_channels (id, user_id, type, config_json, verified) VALUES \
             ('{}', '{{{user}}}', 'Email', '{{\"email\":\"{address}\"}}', false)",
            channel_uuid(n)
        ),
    )
    .await;
}

async fn unverified_email_channels(built: &Built, user: &str) -> String {
    scalar(
        built,
        &format!(
            "SELECT count(*)::text FROM notification_channels \
             WHERE user_id = '{{{user}}}' AND type = 'Email' AND NOT verified"
        ),
    )
    .await
}

// ---- cap 1: per destination address ----------------------------------------------------

/// Three mails an hour to one address: the fourth is refused (429 `0x00060019`), nobody is mailed,
/// no new code is stored, and the answer says nothing about the address or the counts. Each of the
/// first three passes the 2-minute resend guard (skipped here), so it is the address cap that
/// decides.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_fourth_verification_mail_to_one_address_within_an_hour_is_refused_and_mails_nobody() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    let channel = fid(&built, "owner_unverified_channel_id");
    for n in 1..=3 {
        skip_resend_guard(&built, channel).await;
        let sent = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
        assert_eq!(sent.status, StatusCode::OK, "send {n}: {}", sent.text());
    }
    assert_eq!(mails(&built), 3);
    let stored = scalar(
        &built,
        &format!("SELECT otp FROM otps WHERE {OWNER_CODE_ROW}"),
    )
    .await;

    skip_resend_guard(&built, channel).await;
    let refused = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
    assert!(is_address_capped(&refused), "{}", refused.text());
    assert_refusal_says_nothing_about_addresses_or_counts(&refused, "owner-alt");
    assert_eq!(mails(&built), 3, "the fourth send mailed nobody");
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT otp FROM otps WHERE {OWNER_CODE_ROW}")
        )
        .await,
        stored,
        "the refused send stored no new code"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT cardinality(sent_at)::text FROM email_verification_sends"
        )
        .await,
        "3",
        "a refused send is not recorded"
    );
}

/// The cap belongs to the ADDRESS: three channels of two users and three spellings of one address
/// (case only) share it; a dotted local part outside Gmail is another address, and so is any
/// different address.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_address_cap_spans_channels_users_and_spelling_but_not_other_addresses() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    run_sql(
        &built,
        "UPDATE notification_channels SET config_json = '{\"email\":\"Shared@Vezha.Test\"}' \
         WHERE id = '{owner_unverified_channel_id}'",
    )
    .await;
    run_sql(
        &built,
        "UPDATE notification_channels SET config_json = '{\"email\":\"SHARED@vezha.test\"}' \
         WHERE id = '{viewer_channel_id}'",
    )
    .await;
    add_email_channel(&built, 1, "owner_user_id", "shared@VEZHA.test").await;
    // the viewer's channel belongs to ANOTHER user and has a stored code (a resend guard to pass)
    skip_resend_guard(&built, fid(&built, "viewer_channel_id")).await;

    let first = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
    let second = send_to(&built, Who::Viewer, "{viewer_channel_id}").await;
    let third = send_to(&built, Who::Owner, &channel_uuid(1)).await;
    for (n, sent) in [&first, &second, &third].into_iter().enumerate() {
        assert_eq!(
            sent.status,
            StatusCode::OK,
            "send {}: {}",
            n + 1,
            sent.text()
        );
    }
    // the fourth, through any of the channels, by anyone
    skip_resend_guard(&built, fid(&built, "viewer_channel_id")).await;
    let fourth = send_to(&built, Who::Viewer, "{viewer_channel_id}").await;
    assert!(is_address_capped(&fourth), "{}", fourth.text());
    skip_resend_guard(&built, fid(&built, "owner_unverified_channel_id")).await;
    let fifth = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
    assert!(is_address_capped(&fifth), "{}", fifth.text());
    assert_eq!(mails(&built), 3);

    // other addresses are not touched: a dotted local part (dots count outside Gmail) and a
    // different mailbox (a +tag is the same mailbox since the TL review, see the tests of the folding)
    for (n, address) in [(3, "sha.red@vezha.test"), (4, "someone-else@vezha.test")] {
        add_email_channel(&built, n, "owner_user_id", address).await;
        let sent = send_to(&built, Who::Owner, &channel_uuid(n)).await;
        assert_eq!(sent.status, StatusCode::OK, "{address}: {}", sent.text());
    }
    assert_eq!(mails(&built), 5);
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM email_verification_sends"
        )
        .await,
        "3",
        "three distinct addresses, one row each"
    );
}

/// A send counts when it is ATTEMPTED (decision of VEZHA-201, kept by VEZHA-103 which moved the
/// storing of the code to after the mail): a mail the SMTP server refuses is not given back.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_mail_the_smtp_server_refuses_still_counts_against_the_address() {
    assert_clean_environment();
    let built = build_database_app(
        &SUITE,
        Env::Mail(MailMode::RefuseRecipient),
        &TestDirs::create(),
    )
    .await;
    let channel = fid(&built, "owner_unverified_channel_id");
    for n in 1..=3 {
        skip_resend_guard(&built, channel).await;
        let sent = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
        assert_eq!(
            (sent.status, code_of(&sent).as_deref()),
            (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00FF000C")),
            "attempt {n}: {}",
            sent.text()
        );
    }
    skip_resend_guard(&built, channel).await;
    let fourth = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
    assert!(is_address_capped(&fourth), "{}", fourth.text());
    assert!(mails(&built) == 0, "no mail was ever delivered");
}

/// A send that the resend guard (or any earlier check) refuses is not an attempt: it neither mails
/// nor counts.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_send_the_resend_guard_refuses_does_not_count_against_the_address() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    let first = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    for _ in 0..5 {
        let too_soon = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
        assert_eq!(code_of(&too_soon).as_deref(), Some("0x0006000F"));
    }
    assert_eq!(
        scalar(
            &built,
            "SELECT cardinality(sent_at)::text FROM email_verification_sends"
        )
        .await,
        "1"
    );
}

/// Twenty channels of one address, one send each, all at once: exactly three go through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn twenty_parallel_sends_to_one_address_let_exactly_three_through() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    for n in 1..=20 {
        add_email_channel(&built, n, "owner_user_id", "burst@vezha.test").await;
    }
    let ids: Vec<String> = (1..=20).map(channel_uuid).collect();
    let answers =
        futures_util::future::join_all(ids.iter().map(|id| send_to(&built, Who::Owner, id))).await;
    let sent = answers
        .iter()
        .filter(|a| a.status == StatusCode::OK)
        .count();
    let capped = answers.iter().filter(|a| is_address_capped(a)).count();
    assert_eq!(
        (sent, capped),
        (3, 17),
        "{:?}",
        answers.iter().map(|a| a.text()).collect::<Vec<_>>()
    );
    assert_eq!(mails(&built), 3);
    assert_eq!(
        scalar(
            &built,
            "SELECT cardinality(sent_at)::text FROM email_verification_sends"
        )
        .await,
        "3"
    );
}

async fn raw_client(db: &TestDb, label: &str) -> tokio_postgres::Client {
    connect_postgres(db.url(), label)
        .await
        .expect("connect a probe")
}

/// `true` when the send was recorded.
async fn reserve_at(
    client: &tokio_postgres::Client,
    address: &str,
    now: crate::datetime::Timestamp,
) -> bool {
    matches!(
        super::reserve_email_verify_send(client, address, now)
            .await
            .map_err(|err| format!("{err:?}"))
            .expect("the statement runs"),
        super::SendReservation::Reserved
    )
}

/// The window slides (it is not a fixed hour or day): by the hour (three, then one more as the
/// oldest slides out) and by the day (ten, refused with the hour empty, then allowed again once the
/// first three are a day old). The clock is a parameter of the statement, so nothing waits.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_address_window_slides_by_the_hour_and_by_the_day() {
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let client = raw_client(&db, "window-slide").await;
    let t0 = crate::datetime::now();
    let at = |seconds: i64| crate::datetime::plus_seconds(t0, seconds);

    let hourly = "hourly@vezha.test";
    for seconds in [0, 600, 1200] {
        assert!(reserve_at(&client, hourly, at(seconds)).await, "{seconds}");
    }
    assert!(
        !reserve_at(&client, hourly, at(3599)).await,
        "the first send is still inside the hour"
    );
    assert!(
        reserve_at(&client, hourly, at(3601)).await,
        "the first has slid out, two remain: one more fits"
    );
    assert!(
        !reserve_at(&client, hourly, at(3602)).await,
        "600, 1200 and 3601 are inside the hour"
    );
    assert!(
        reserve_at(&client, hourly, at(4801)).await,
        "600 and 1200 have slid out too"
    );

    let daily = "daily@vezha.test";
    let hours = |h: i64| h * 3600;
    for (h, sends) in [(0, 3), (2, 3), (4, 3), (6, 1)] {
        for _ in 0..sends {
            assert!(reserve_at(&client, daily, at(hours(h))).await, "hour {h}");
        }
    }
    assert!(
        !reserve_at(&client, daily, at(hours(8))).await,
        "ten in a day: refused although the last hour is empty"
    );
    assert!(
        !reserve_at(&client, daily, at(hours(24) - 1)).await,
        "the first three are not yet a day old"
    );
    assert!(
        reserve_at(&client, daily, at(hours(24) + 1)).await,
        "the first three have slid out: seven in the day"
    );
    assert!(reserve_at(&client, daily, at(hours(24) + 2)).await);
    assert!(reserve_at(&client, daily, at(hours(24) + 3)).await);
    assert!(
        !reserve_at(&client, daily, at(hours(24) + 4)).await,
        "three in the last hour (and ten in the day)"
    );
}

/// The cap is on the address as typed with its case and surrounding blanks removed, and nothing
/// more, however it arrives.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_address_key_ignores_case_and_surrounding_blanks_and_other_mailboxes_stay_apart() {
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let client = raw_client(&db, "address-spelling").await;
    let now = crate::datetime::now();
    for spelling in [
        " Mixed@Vezha.Test ",
        "MIXED@VEZHA.TEST",
        "\tmixed@vezha.test\n",
    ] {
        assert!(reserve_at(&client, spelling, now).await, "{spelling:?}");
    }
    for spelling in ["mixed@vezha.test", "MiXeD@vezha.test", "  MIXED@vezha.test"] {
        assert!(
            !reserve_at(&client, spelling, now).await,
            "{spelling:?} is the same address"
        );
    }
    for other in [
        "mi.xed@vezha.test",
        "mixed@vezha.test.example",
        "mixed2@vezha.test",
    ] {
        assert!(reserve_at(&client, other, now).await, "{other:?}");
    }
}

/// Forty connections (what replicas and a pool would be) send to one address at once: exactly the
/// hourly allowance is recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_connections_record_exactly_three_sends_to_one_address() {
    assert_clean_environment();
    let _turn = super::pg_test_harness::BULK_CONNECTIONS.lock().await;
    let db = TestDb::create().await.expect("create the test database");
    let admin = raw_client(&db, "send-race-setup").await;
    let mut clients = Vec::new();
    for n in 0..40 {
        clients.push(raw_client(&db, &format!("send-race-{n}")).await);
    }
    let now = crate::datetime::now();
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(clients.len()));
    let tasks: Vec<_> = clients
        .into_iter()
        .map(|client| {
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                reserve_at(&client, "race@vezha.test", now).await
            })
        })
        .collect();
    let mut reserved = 0;
    for task in tasks {
        reserved += usize::from(task.await.unwrap());
    }
    assert_eq!(reserved, 3, "the hourly cap is exact, not approximate");
    let recorded: i32 = admin
        .query_one(
            "SELECT cardinality(sent_at) FROM email_verification_sends",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(recorded, 3);
}

/// The DAILY cap is exact under parallel sends too: nine sends spread over the last hours of the
/// day are on the books (never more than three in an hour), the hour is empty, forty connections
/// send at once: only the tenth of the day goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_connections_record_exactly_one_send_when_nine_of_ten_daily_sends_are_used() {
    assert_clean_environment();
    let _turn = super::pg_test_harness::BULK_CONNECTIONS.lock().await;
    let db = TestDb::create().await.expect("create the test database");
    let admin = raw_client(&db, "daily-race-setup").await;
    let now = crate::datetime::now();
    for hours_ago in [10, 8, 6] {
        for _ in 0..3 {
            assert!(
                reserve_at(
                    &admin,
                    "daily-race@vezha.test",
                    crate::datetime::plus_seconds(now, -hours_ago * 3600)
                )
                .await
            );
        }
    }
    let mut clients = Vec::new();
    for n in 0..40 {
        clients.push(raw_client(&db, &format!("daily-race-{n}")).await);
    }
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(clients.len()));
    let tasks: Vec<_> = clients
        .into_iter()
        .map(|client| {
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                reserve_at(&client, "daily-race@vezha.test", now).await
            })
        })
        .collect();
    let mut reserved = 0;
    for task in tasks {
        reserved += usize::from(task.await.unwrap());
    }
    assert_eq!(reserved, 1);
    let recorded: i32 = admin
        .query_one(
            "SELECT cardinality(sent_at) FROM email_verification_sends",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(recorded, 10);
}

/// The send log holds a hash of the address and nothing else about it, one row per address, with
/// at most a day of send times; an address nobody has mailed for a day is forgotten by the next
/// send to anyone (so the table cannot grow without bound).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_send_log_holds_hashes_one_row_per_address_and_forgets_idle_addresses() {
    use sha2::Digest;
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let client = raw_client(&db, "retention").await;
    let t0 = crate::datetime::now();
    let at = |seconds: i64| crate::datetime::plus_seconds(t0, seconds);

    assert!(reserve_at(&client, "First.Idle@vezha.test", at(0)).await);
    assert!(reserve_at(&client, "second.idle@vezha.test", at(60)).await);
    let hashes: Vec<String> = client
        .query(
            "SELECT address_hash FROM email_verification_sends ORDER BY 1",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    let mut expected = vec![
        hex::encode(sha2::Sha256::digest(b"first.idle@vezha.test")),
        hex::encode(sha2::Sha256::digest(b"second.idle@vezha.test")),
    ];
    expected.sort();
    assert_eq!(
        hashes, expected,
        "the key is the SHA-256 of the lower-cased address"
    );
    assert!(
        hashes.iter().all(|h| !h.contains('@') && h.len() == 64),
        "no address is stored"
    );

    // a day and an hour later a send to a third address deletes both idle rows
    assert!(reserve_at(&client, "third@vezha.test", at(25 * 3600)).await);
    let left: Vec<String> = client
        .query("SELECT address_hash FROM email_verification_sends", &[])
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(
        left,
        vec![hex::encode(sha2::Sha256::digest(b"third@vezha.test"))],
        "the two idle addresses are forgotten"
    );

    // a busy address keeps one row with at most a day of send times (here every three hours for
    // five days: eight in a day)
    for n in 0..40 {
        assert!(
            reserve_at(&client, "busy@vezha.test", at(26 * 3600 + n * 3 * 3600)).await,
            "send {n}"
        );
    }
    let (rows, longest): (i64, i32) = {
        let row = client
            .query_one(
                "SELECT count(*), max(cardinality(sent_at)) FROM email_verification_sends \
                 WHERE address_hash = $1",
                &[&hex::encode(sha2::Sha256::digest(b"busy@vezha.test"))],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };
    assert_eq!((rows, longest), (1, 8), "one row, a day of send times");
}

// ---- VEZHA-234: the Retry-After of the per-address and the per-user send caps ------------------

/// The seconds a refused reservation reports, `None` when the send was recorded.
fn wait_of(result: Result<super::SendReservation, super::ApiError>) -> Option<u64> {
    match result
        .map_err(|err| format!("{err:?}"))
        .expect("the statement runs")
    {
        super::SendReservation::Reserved => None,
        super::SendReservation::Refused { retry_after_secs } => Some(retry_after_secs),
    }
}

/// An instant on a whole second: Postgres keeps microseconds, so a whole second cannot be
/// rounded and every expected wait below is exact.
fn whole_second_now() -> crate::datetime::Timestamp {
    crate::datetime::from_unix(crate::datetime::unix_secs(crate::datetime::now()), 0)
        .expect("an instant")
}

/// Records one send per entry of `seconds` (offsets from `t0`) for `address`; each must be admitted.
async fn fill_address(
    client: &tokio_postgres::Client,
    address: &str,
    t0: crate::datetime::Timestamp,
    seconds: &[i64],
) {
    for second in seconds {
        let now = crate::datetime::plus_seconds(t0, *second);
        assert_eq!(
            wait_of(super::reserve_email_verify_send(client, address, now).await),
            None,
            "{address} at {second}"
        );
    }
}

/// `n` sends of the same offsets, for the lists below.
fn times(second: i64, n: usize) -> Vec<i64> {
    vec![second; n]
}

/// Per ADDRESS, at a clock the test fixes (the statement takes `now`): the wait is the seconds until
/// the OLDEST send the tripped window counts leaves it, rounded UP, at least 1, EXACT; the hour
/// window, the day window, and both (the larger wait wins, whichever window it is).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refused_address_send_reports_the_exact_wait_of_the_window_that_tripped() {
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let client = raw_client(&db, "address-retry-after").await;
    let t0 = whole_second_now();
    let at = |seconds: i64| crate::datetime::plus_seconds(t0, seconds);
    let refused = |address: &'static str, now: crate::datetime::Timestamp| {
        let client = &client;
        async move { wait_of(super::reserve_email_verify_send(client, address, now).await) }
    };
    let hours = |h: i64| h * 3600;

    // the hour window: three sends, the oldest at 0 leaves at 3600
    let hourly = "hour-wait@vezha.test";
    fill_address(&client, hourly, t0, &[0, 600, 1200]).await;
    assert_eq!(refused(hourly, at(1800)).await, Some(1800));
    assert_eq!(refused(hourly, at(3000)).await, Some(600));
    assert_eq!(refused(hourly, at(3599)).await, Some(1), "one second left");
    // rounded up: a millisecond short of 1800 s left is 1800 s, a millisecond over is 1801 s
    let ms = crate::datetime::test_support::minus_millis;
    assert_eq!(refused(hourly, ms(at(1801), 999)).await, Some(1800));
    assert_eq!(refused(hourly, ms(at(1800), 1)).await, Some(1801));
    // a refusal recorded nothing: the same wait again
    assert_eq!(refused(hourly, at(1800)).await, Some(1800));

    // the day window alone (the hour is empty): ten sends, the oldest at 0 leaves at 24 h
    let daily = "day-wait@vezha.test";
    let mut day = times(0, 3);
    day.extend(times(hours(2), 3));
    day.extend(times(hours(4), 3));
    day.push(hours(6));
    fill_address(&client, daily, t0, &day).await;
    assert_eq!(refused(daily, at(hours(8))).await, Some(16 * 3600));
    assert_eq!(
        refused(daily, at(hours(6) + 60)).await,
        Some(86_400 - 21_660)
    );
    assert_eq!(refused(daily, at(hours(24) - 1)).await, Some(1));

    // both tripped, the DAY wait is the larger: ten in the day, three in the last hour (the oldest
    // of them at 19 h 55 min): the hour frees a place in 3300 s at 20 h, the day in 14400 s
    let both_day = "both-day-wait@vezha.test";
    let mut sends = times(0, 3);
    sends.extend(times(hours(2), 3));
    sends.push(hours(4));
    sends.extend([71_700, 71_760, 71_820]);
    fill_address(&client, both_day, t0, &sends).await;
    assert_eq!(refused(both_day, at(72_000)).await, Some(14_400));

    // both tripped, the HOUR wait is the larger: the oldest send of the day is 82900 s old at the
    // refusal (leaves in 3500 s), the oldest of the hour 90 s old (leaves in 3510 s)
    let both_hour = "both-hour-wait@vezha.test";
    let mut sends = times(0, 3);
    sends.extend(times(hours(2), 3));
    sends.push(hours(4));
    sends.extend([82_810, 82_820, 82_830]);
    fill_address(&client, both_hour, t0, &sends).await;
    assert_eq!(refused(both_hour, at(82_900)).await, Some(3510));
}

/// Per USER (30 a day, and the same 30 for the hour): the day window decides because it holds the
/// hour's sends too, and the wait is exact like the address's. The hour window alone cannot be
/// the shorter answer: when both are full the larger wait is the day's.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refused_user_send_reports_the_exact_wait_of_the_window_that_tripped() {
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let client = raw_client(&db, "user-retry-after").await;
    let t0 = whole_second_now();
    let at = |seconds: i64| crate::datetime::plus_seconds(t0, seconds);
    let reserve = |user: Uuid, now: crate::datetime::Timestamp| {
        let client = &client;
        async move { wait_of(super::reserve_user_verify_send(client, user, now).await) }
    };
    let cap = super::EMAIL_VERIFY_SENDS_PER_USER_PER_DAY;
    assert_eq!(cap, 30);

    // thirty sends in the first half hour: at 2000 s both windows are full, the hour frees a place
    // in 1600 s and the day in 84400 s: the larger
    let burst = Uuid::new_v4();
    for k in 0..cap {
        assert_eq!(reserve(burst, at(k * 60)).await, None, "send {k}");
    }
    assert_eq!(reserve(burst, at(2000)).await, Some(84_400));
    // an hour on, the hour window holds 29: only the day is full, the wait is the day's
    assert_eq!(reserve(burst, at(3600)).await, Some(82_800));
    assert_eq!(reserve(burst, at(86_399)).await, Some(1));

    // thirty sends 40 minutes apart (the last at 69600 s): at 72000 s the hour holds one, the day
    // all thirty, and the oldest leaves in 14400 s
    let spread = Uuid::new_v4();
    for k in 0..cap {
        assert_eq!(reserve(spread, at(k * 2400)).await, None, "send {k}");
    }
    assert_eq!(reserve(spread, at(72_000)).await, Some(14_400));
    // another user's log is another row: it is not refused at all
    assert_eq!(reserve(Uuid::new_v4(), at(72_000)).await, None);
}

/// Where the clock cannot be fixed (the route reads the system clock): the log is SEEDED with sends
/// whose ages are exact at a WHOLE-second instant `seeded`, so the wait the route computes at its own
/// instant `t` is exactly `expected - floor(t - seeded)` (whole seconds, rounded up). The test reads
/// the clock before and after the request (`t` lies between), so the header must lie in
/// `[expected - floor(after - seeded), expected - floor(before - seeded)]` however slowly a loaded
/// host runs the request (VEZHA-234 QA: a fixed 2 s tolerance fails when the host stalls longer).
fn assert_wait(
    response: &HttpResponse,
    expected: u64,
    seeded: crate::datetime::Timestamp,
    before: crate::datetime::Timestamp,
    after: crate::datetime::Timestamp,
) {
    let wait =
        retry_after_of(response).unwrap_or_else(|| panic!("no Retry-After: {}", response.text()));
    let whole = |t: crate::datetime::Timestamp| {
        u64::try_from(crate::datetime::millis_between(t, seeded).div_euclid(1000)).unwrap_or(0)
    };
    let (low, high) = (
        expected.saturating_sub(whole(after)),
        expected.saturating_sub(whole(before)),
    );
    assert!(
        (low.max(1)..=high.max(1)).contains(&wait),
        "Retry-After {wait}, expected {expected} less the whole seconds since the seeding ({low}..={high}): {}",
        response.text()
    );
}

/// The send-otp answer of `channel` with the clock read before and after it.
async fn timed_send(
    built: &Built,
    channel: &str,
) -> (
    HttpResponse,
    crate::datetime::Timestamp,
    crate::datetime::Timestamp,
) {
    let before = built.app.state.verification_mail.now();
    let response = send_to(built, Who::Owner, channel).await;
    let after = built.app.state.verification_mail.now();
    (response, before, after)
}

/// Seeds `table` (a send log) with one row for `key_sql`, holding a send per entry of `ages` (seconds
/// before the instant returned: a whole second of the app's own clock).
async fn seed_sends(
    built: &Built,
    table: &str,
    key_column: &str,
    key_sql: &str,
    ages: &[i64],
) -> crate::datetime::Timestamp {
    let now = crate::datetime::from_unix(
        crate::datetime::unix_secs(built.app.state.verification_mail.now()),
        0,
    )
    .expect("an instant");
    let stamp = |age: i64| {
        format!(
            "'{}'::timestamptz",
            crate::datetime::to_rfc3339(crate::datetime::plus_seconds(now, -age))
        )
    };
    let all: Vec<String> = ages.iter().map(|age| stamp(*age)).collect();
    let newest = ages.iter().min().copied().unwrap_or(0);
    run_sql(
        built,
        &format!(
            "INSERT INTO {table} ({key_column}, sent_at, last_sent_at) \
             VALUES ({key_sql}, ARRAY[{}]::timestamptz[], {})",
            all.join(", "),
            stamp(newest)
        ),
    )
    .await;
    now
}

async fn seed_address_sends(
    built: &Built,
    address: &str,
    ages: &[i64],
) -> crate::datetime::Timestamp {
    let key = format!("'{}'", super::email_verify_address_key(address));
    seed_sends(
        built,
        "email_verification_sends",
        "address_hash",
        &key,
        ages,
    )
    .await
}

async fn seed_owner_sends(built: &Built, ages: &[i64]) -> crate::datetime::Timestamp {
    seed_sends(
        built,
        "email_verification_user_sends",
        "user_id",
        "'{owner_user_id}'",
        ages,
    )
    .await
}

const ADDRESS_CAP_TEXT: &str =
    "too many verification codes requested for this address, try again later";
const USER_CAP_TEXT: &str = "too many verification codes requested, try again later";

/// Through the route, per ADDRESS: the 429 `0x00060019` carries `Retry-After` for the hour window,
/// the day window, and both (the larger), the JSON body and the code are what they were, nobody is
/// mailed and nothing is recorded.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_address_cap_answers_with_retry_after_for_the_hour_the_day_and_both() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    let cases: [(&str, Vec<i64>, u64); 4] = [
        // hour window: the oldest of the three is 3000 s old
        ("hour@vezha.test", vec![3000, 2000, 1000], 600),
        // day window: ten sends, the oldest 80000 s old, the hour empty
        (
            "day@vezha.test",
            vec![
                80_000, 80_000, 80_000, 40_000, 40_000, 40_000, 20_000, 20_000, 20_000, 10_000,
            ],
            6400,
        ),
        // both, the day larger (the hour's oldest 300 s old: 3300 s; the day's 80000 s old: 6400 s)
        (
            "both-day@vezha.test",
            vec![
                80_000, 80_000, 80_000, 40_000, 40_000, 40_000, 20_000, 300, 200, 100,
            ],
            6400,
        ),
        // both, the hour larger (the day's oldest 86000 s old: 400 s; the hour's: 3300 s)
        (
            "both-hour@vezha.test",
            vec![
                86_000, 86_000, 86_000, 40_000, 40_000, 40_000, 20_000, 300, 200, 100,
            ],
            3300,
        ),
    ];
    for (n, (address, ages, expected)) in cases.iter().enumerate() {
        let n = n as u32 + 1;
        add_email_channel(&built, n, "owner_user_id", address).await;
        let seeded = seed_address_sends(&built, address, ages).await;
        let (refused, before, after) = timed_send(&built, &channel_uuid(n)).await;
        assert!(is_address_capped(&refused), "{address}: {}", refused.text());
        assert_wait(&refused, *expected, seeded, before, after);
        assert_eq!(
            refused.json(),
            serde_json::json!({"error": ADDRESS_CAP_TEXT, "code": "0x00060019"}),
            "{address}: the body is unchanged"
        );
    }
    assert_eq!(mails(&built), 0, "nobody was mailed");
    assert_eq!(
        scalar(
            &built,
            "SELECT sum(cardinality(sent_at))::text FROM email_verification_sends"
        )
        .await,
        "33",
        "a refused send recorded nothing: the seeded 3 + 10 + 10 + 10 are all there is"
    );
}

/// Through the route, per USER: the 429 `0x0006001C` carries `Retry-After`, the body and the code
/// are what they were, the address is neither mailed nor recorded.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_user_cap_answers_with_retry_after_for_the_day_and_for_both_windows() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    add_email_channel(&built, 1, "owner_user_id", "user-cap@vezha.test").await;

    // day window only: thirty sends 1000 s apart, the oldest 50000 s old, the hour empty
    let spread: Vec<i64> = (0..30).map(|k| 50_000 - k * 1000).collect();
    let seeded = seed_owner_sends(&built, &spread).await;
    let (refused, before, after) = timed_send(&built, &channel_uuid(1)).await;
    assert!(is_user_capped(&refused), "{}", refused.text());
    assert_wait(&refused, 36_400, seeded, before, after);
    assert_eq!(
        refused.json(),
        serde_json::json!({"error": USER_CAP_TEXT, "code": "0x0006001C"}),
        "the body is unchanged"
    );

    // both windows full (thirty sends in the last hour, the oldest 3000 s old): the hour would free
    // a place in 600 s, the day in 83400 s: the larger
    run_sql(&built, "DELETE FROM email_verification_user_sends").await;
    let burst: Vec<i64> = (0..30).map(|k| 3000 - k * 100).collect();
    let seeded = seed_owner_sends(&built, &burst).await;
    skip_resend_guard(&built, Uuid::parse_str(&channel_uuid(1)).unwrap()).await;
    let (refused, before, after) = timed_send(&built, &channel_uuid(1)).await;
    assert!(is_user_capped(&refused), "{}", refused.text());
    assert_wait(&refused, 83_400, seeded, before, after);

    assert_eq!(mails(&built), 0, "nobody was mailed");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM email_verification_sends"
        )
        .await,
        "0",
        "nothing was recorded for the address"
    );
}

/// Nothing else gets the header: a successful send, the resend guard (400), the channel lock
/// (429 `0x0006001B`) and the unverified-channels cap (429 `0x0006001A`) answer as they did.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_other_answers_of_the_verification_routes_carry_no_retry_after() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;

    let sent = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text());
    assert_eq!(retry_after_of(&sent), None);
    let too_soon = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
    assert_eq!(code_of(&too_soon).as_deref(), Some("0x0006000F"));
    assert_eq!(retry_after_of(&too_soon), None);

    run_sql(
        &built,
        "UPDATE notification_channels SET verify_locked_until = NOW() + interval '1 hour' \
         WHERE id = '{owner_unverified_channel_id}'",
    )
    .await;
    let locked = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
    assert!(is_channel_locked(&locked), "{}", locked.text());
    assert_eq!(retry_after_of(&locked), None);

    for n in 1..=7 {
        add_email_channel(&built, n, "owner_user_id", &format!("filler{n}@vezha.test")).await;
    }
    let capped = call(
        &built,
        Some(Who::Owner),
        "POST",
        CHANNELS,
        Some(EMAIL_CHANNEL_BODY),
    )
    .await;
    assert!(is_channel_capped(&capped), "{}", capped.text());
    assert_eq!(retry_after_of(&capped), None);
}

/// VEZHA-234 QA: the number IS the moment. A refused send that is told to wait `W` s is admitted at
/// `now + W` (the oldest counted send has left the window: a send exactly a window old no longer
/// counts), and is still refused a millisecond earlier (then the wait is the 1 s minimum). The
/// hour window, the day window, both (the hour the larger) and the user's log.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_send_is_admitted_exactly_when_the_reported_wait_has_passed() {
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let client = raw_client(&db, "retry-after-moment").await;
    let t0 = whole_second_now();
    let at = |seconds: i64| crate::datetime::plus_seconds(t0, seconds);
    let ms = crate::datetime::test_support::minus_millis;
    let hours = |h: i64| h * 3600;

    let address_cases: [(&str, Vec<i64>, i64, u64); 3] = [
        ("moment-hour@vezha.test", vec![0, 600, 1200], 1800, 1800),
        (
            "moment-day@vezha.test",
            vec![0, 0, 0, 7200, 7200, 7200, 14_400, 14_400, 14_400, 21_600],
            hours(8),
            57_600,
        ),
        (
            "moment-both@vezha.test",
            vec![0, 0, 0, 7200, 7200, 7200, 14_400, 82_810, 82_820, 82_830],
            82_900,
            3510,
        ),
    ];
    for (address, sends, refused_at, expected) in address_cases {
        fill_address(&client, address, t0, &sends).await;
        let now = at(refused_at);
        let wait = wait_of(super::reserve_email_verify_send(&client, address, now).await);
        assert_eq!(wait, Some(expected), "{address}");
        let moment = crate::datetime::plus_seconds(now, expected as i64);
        assert_eq!(
            wait_of(super::reserve_email_verify_send(&client, address, ms(moment, 1)).await),
            Some(1),
            "{address}: a millisecond early is refused, one second to go"
        );
        assert_eq!(
            wait_of(super::reserve_email_verify_send(&client, address, moment).await),
            None,
            "{address}: admitted at the moment the wait ends"
        );
    }

    let user = Uuid::new_v4();
    for k in 0..30 {
        let reserved = super::reserve_user_verify_send(&client, user, at(k * 60)).await;
        assert_eq!(wait_of(reserved), None, "send {k}");
    }
    let now = at(2000);
    assert_eq!(
        wait_of(super::reserve_user_verify_send(&client, user, now).await),
        Some(84_400)
    );
    let moment = crate::datetime::plus_seconds(now, 84_400);
    assert_eq!(
        wait_of(super::reserve_user_verify_send(&client, user, ms(moment, 1)).await),
        Some(1)
    );
    assert_eq!(
        wait_of(super::reserve_user_verify_send(&client, user, moment).await),
        None
    );
}

/// VEZHA-234 QA: the concurrency claim. Forty connections send at once to an address that has room
/// for ONE more send: exactly one is admitted (the cap is not weakened by the CTE) and every
/// refusal reports a wait that is the truth or less (never more): here the oldest send of the
/// full window, whether the statement's snapshot saw the winner (window full) or not (the
/// fallback: the shorter of the windows' oldest sends). Hour window, then day window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_connections_refused_at_the_cap_report_the_true_wait_and_admit_exactly_one() {
    assert_clean_environment();
    let _turn = super::pg_test_harness::BULK_CONNECTIONS.lock().await;
    let db = TestDb::create().await.expect("create the test database");
    let admin = raw_client(&db, "wait-race-setup").await;
    let mut clients = Vec::new();
    for n in 0..40 {
        clients.push(raw_client(&db, &format!("wait-race-{n}")).await);
    }
    let t0 = whole_second_now();
    // (address, earlier sends, the instant of the race, the wait of every refusal)
    let cases: [(&'static str, Vec<i64>, i64, u64); 2] = [
        // hour: two of three used, the oldest 3000 s old at the race: 600 s (the day's: 83400 s)
        ("wait-race-hour@vezha.test", vec![0, 2000], 3000, 600),
        // day: nine of ten used, the hour empty, the oldest 28800 s old: 57600 s
        (
            "wait-race-day@vezha.test",
            vec![0, 0, 0, 7200, 7200, 7200, 14_400, 14_400, 14_400],
            28_800,
            57_600,
        ),
    ];
    for (address, earlier, race_at, expected) in cases {
        fill_address(&admin, address, t0, &earlier).await;
        let now = crate::datetime::plus_seconds(t0, race_at);
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(clients.len()));
        let tasks: Vec<_> = clients
            .drain(..)
            .map(|client| {
                let barrier = barrier.clone();
                tokio::spawn(async move {
                    barrier.wait().await;
                    let answer =
                        wait_of(super::reserve_email_verify_send(&client, address, now).await);
                    (client, answer)
                })
            })
            .collect();
        let mut admitted = 0;
        let mut waits = Vec::new();
        for task in tasks {
            let (client, answer) = task.await.unwrap();
            clients.push(client);
            match answer {
                None => admitted += 1,
                Some(wait) => waits.push(wait),
            }
        }
        assert_eq!(admitted, 1, "{address}: the cap is exact");
        assert_eq!(waits.len(), 39, "{address}");
        assert!(
            waits.iter().all(|wait| *wait == expected),
            "{address}: every refusal says {expected} s: {waits:?}"
        );
    }
}

// ---- cap 2: unverified email channels per user -------------------------------------------

/// The owner has three unverified email channels in the fixture: seven more are accepted (ten),
/// the eleventh is refused (429 `0x0006001A`) and stores nothing. Verified and non-email channels
/// are not counted (a Telegram channel is still accepted at the cap, and verifying one frees a
/// place), and another user is not affected.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_eleventh_unverified_email_channel_of_a_user_is_refused() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    assert_eq!(
        unverified_email_channels(&built, "owner_user_id").await,
        "3"
    );
    for n in 4..=10 {
        let created = call(
            &built,
            Some(Who::Owner),
            "POST",
            CHANNELS,
            Some(EMAIL_CHANNEL_BODY),
        )
        .await;
        assert_eq!(
            created.status,
            StatusCode::OK,
            "channel {n}: {}",
            created.text()
        );
    }
    assert_eq!(
        unverified_email_channels(&built, "owner_user_id").await,
        "10"
    );
    let refused = call(
        &built,
        Some(Who::Owner),
        "POST",
        CHANNELS,
        Some(EMAIL_CHANNEL_BODY),
    )
    .await;
    assert!(is_channel_capped(&refused), "{}", refused.text());
    assert_refusal_says_nothing_about_addresses_or_counts(&refused, "new-address");
    assert_eq!(
        unverified_email_channels(&built, "owner_user_id").await,
        "10"
    );
    let total = scalar(&built, "SELECT count(*)::text FROM notification_channels").await;

    // not counted: a Telegram channel (unverified too), and a verified email channel
    let telegram = call(
        &built,
        Some(Who::Owner),
        "POST",
        CHANNELS,
        Some(r#"{"type":"Telegram","configJson":"{\"chat_id\":1}"}"#),
    )
    .await;
    assert_eq!(telegram.status, StatusCode::OK, "{}", telegram.text());
    assert_eq!(
        unverified_email_channels(&built, "owner_user_id").await,
        "10"
    );
    run_sql(
        &built,
        "UPDATE notification_channels SET verified = true WHERE id = '{owner_bad_address_channel_id}'",
    )
    .await;
    assert_eq!(
        unverified_email_channels(&built, "owner_user_id").await,
        "9"
    );
    let again = call(
        &built,
        Some(Who::Owner),
        "POST",
        CHANNELS,
        Some(EMAIL_CHANNEL_BODY),
    )
    .await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
    let full_again = call(
        &built,
        Some(Who::Owner),
        "POST",
        CHANNELS,
        Some(EMAIL_CHANNEL_BODY),
    )
    .await;
    assert!(is_channel_capped(&full_again), "{}", full_again.text());
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM notification_channels").await,
        (total.parse::<i64>().unwrap() + 2).to_string(),
        "the Telegram channel and the email channel after the verification; nothing else"
    );

    // the cap is per user: the viewer (one unverified email channel) is unaffected
    let other = call(
        &built,
        Some(Who::Viewer),
        "POST",
        CHANNELS,
        Some(EMAIL_CHANNEL_BODY),
    )
    .await;
    assert_eq!(other.status, StatusCode::OK, "{}", other.text());
}

/// Twenty creates at once by a user with one unverified channel: exactly nine are accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn twenty_parallel_creates_fill_the_unverified_cap_exactly() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    assert_eq!(unverified_email_channels(&built, "user_id").await, "1");
    let answers = futures_util::future::join_all((0..20).map(|_| {
        call(
            &built,
            Some(Who::Viewer),
            "POST",
            CHANNELS,
            Some(EMAIL_CHANNEL_BODY),
        )
    }))
    .await;
    let created = answers
        .iter()
        .filter(|a| a.status == StatusCode::OK)
        .count();
    let capped = answers.iter().filter(|a| is_channel_capped(a)).count();
    assert_eq!(
        (created, capped),
        (9, 11),
        "{:?}",
        answers.iter().map(|a| a.text()).collect::<Vec<_>>()
    );
    assert_eq!(unverified_email_channels(&built, "user_id").await, "10");
}

fn email_channel_of(user: Uuid, n: u32) -> super::NotificationChannel {
    super::NotificationChannel {
        id: Uuid::new_v4(),
        user_id: user,
        channel_type: "Email".to_string(),
        config_json: format!(r#"{{"email":"racer{n}@vezha.test"}}"#),
        display_name: None,
        verified: false,
        created_at: crate::datetime::now(),
    }
}

/// Forty separate connections create channels for one user at once (what two replicas would do):
/// the statement can let several through at the same moment, but a second statement counts again and
/// takes the new rows back, so the user never keeps more than ten, every `Created` is a row that is
/// still there, and the member who was turned away can simply retry up to the cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_connections_creating_channels_never_leave_more_than_ten() {
    assert_clean_environment();
    let _turn = super::pg_test_harness::BULK_CONNECTIONS.lock().await;
    let db = TestDb::create().await.expect("create the test database");
    let admin = raw_client(&db, "create-race-setup").await;
    let user = Uuid::new_v4();
    admin
        .execute(
            "INSERT INTO app_users (id, email, password, name, is_admin) \
             VALUES ($1, 'racer@vezha.test', 'x', 'racer', false)",
            &[&user],
        )
        .await
        .expect("a user");
    // eight already exist (a verified one and a Telegram one are not counted)
    for n in 0..8 {
        let channel = email_channel_of(user, 100 + n);
        assert!(matches!(
            super::insert_notification_channel(&admin, &channel).await,
            Ok(super::ChannelInsert::Created)
        ));
    }
    admin
        .batch_execute(&format!(
            "INSERT INTO notification_channels (id, user_id, type, config_json, verified) VALUES \
             (gen_random_uuid(), '{user}', 'Email', '{{\"email\":\"v@vezha.test\"}}', true), \
             (gen_random_uuid(), '{user}', 'Telegram', '{{\"chat_id\":1}}', false)"
        ))
        .await
        .expect("a verified and a Telegram channel");

    let mut clients = Vec::new();
    for n in 0..40 {
        clients.push(raw_client(&db, &format!("create-race-{n}")).await);
    }
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(clients.len()));
    let tasks: Vec<_> = clients
        .into_iter()
        .enumerate()
        .map(|(n, client)| {
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                let channel = email_channel_of(user, n as u32);
                let outcome = super::insert_notification_channel(&client, &channel)
                    .await
                    .map_err(|err| format!("{err:?}"))
                    .expect("the statements run");
                (channel.id, matches!(outcome, super::ChannelInsert::Created))
            })
        })
        .collect();
    let mut created = Vec::new();
    for task in tasks {
        let (id, ok) = task.await.unwrap();
        if ok {
            created.push(id);
        }
    }
    let count = |sql: &'static str| {
        let admin = &admin;
        async move { admin.query_one(sql, &[]).await.unwrap().get::<_, i64>(0) }
    };
    let unverified =
        count("SELECT count(*) FROM notification_channels WHERE type = 'Email' AND NOT verified")
            .await;
    assert!(unverified <= 10, "{unverified} unverified email channels");
    assert_eq!(
        unverified,
        8 + created.len() as i64,
        "every Created is a row that is still there, and nothing else was left behind"
    );
    // the ones turned away can retry: sequentially the cap fills to exactly ten
    let mut n = 1000;
    while count("SELECT count(*) FROM notification_channels WHERE type = 'Email' AND NOT verified")
        .await
        < 10
    {
        let channel = email_channel_of(user, n);
        n += 1;
        assert!(matches!(
            super::insert_notification_channel(&admin, &channel).await,
            Ok(super::ChannelInsert::Created)
        ));
    }
    assert!(matches!(
        super::insert_notification_channel(&admin, &email_channel_of(user, n)).await,
        Ok(super::ChannelInsert::CapReached)
    ));
}

// ---- cap 3: lifetime failures per channel ------------------------------------------------

/// A fresh stored code `TEST-CODE` (count zero) for the viewer's channel, as a new `send-otp`
/// would store it; the lifetime counter lives on the channel and does not reset with it.
async fn rearm_viewer_code(built: &Built) {
    run_sql(
        built,
        "INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES \
         ('email_verify', '{viewer_channel_id}', 'TEST-CODE', NOW() + interval '10 minutes') \
         ON CONFLICT (otp_type, subject_id) DO UPDATE \
         SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0",
    )
    .await;
}

/// `n` wrong guesses at the viewer's channel spread over fresh codes (five guesses a code, the
/// per-code limit of VEZHA-102), each answered like any wrong code.
async fn wrong_guesses_across_codes(built: &Built, n: usize) {
    for i in 0..n {
        if i % 5 == 0 {
            rearm_viewer_code(built).await;
        }
        let guess = format!("{:06}", 100_000 + i);
        let response = verify_with(built, Who::Viewer, VERIFY_OTP, &guess).await;
        assert!(is_refused_code(&response), "guess {i}: {}", response.text());
    }
}

async fn viewer_channel_column(built: &Built, expression: &str) -> String {
    scalar(
        built,
        &format!(
            "SELECT ({expression})::text FROM notification_channels WHERE id = '{{viewer_channel_id}}'"
        ),
    )
    .await
}

/// VEZHA-102 stops at five guesses per code, but a new code resets that count: 25 wrong guesses
/// across five codes lock the channel's verification for 24 hours. A locked channel answers the
/// right code like a wrong one (429 `0x0006001B`, no count and no address in it), spends no
/// per-code attempt, is not mailed by send-otp (and a refused send is not recorded), and does not
/// touch another channel.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn twenty_five_wrong_guesses_across_codes_lock_the_channel_for_a_day() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    wrong_guesses_across_codes(&built, 24).await;
    // the 25th failure is compared and answered like any wrong code, and starts the lock
    let twenty_fifth = verify_with(&built, Who::Viewer, VERIFY_OTP, "000000").await;
    assert!(is_refused_code(&twenty_fifth), "{}", twenty_fifth.text());

    // a fresh code, the RIGHT one, and a wrong one: the same refusal, nothing spent or compared
    rearm_viewer_code(&built).await;
    let right = verify_with(&built, Who::Viewer, VERIFY_OTP, "TEST-CODE").await;
    assert!(is_channel_locked(&right), "{}", right.text());
    assert_refusal_says_nothing_about_addresses_or_counts(&right, "viewer");
    assert_eq!(viewer_channel_column(&built, "verify_failures").await, "25");
    assert_eq!(
        viewer_channel_column(
            &built,
            "verify_locked_until - now() > interval '23 hours 59 minutes' \
             AND verify_locked_until - now() <= interval '24 hours'"
        )
        .await,
        "true",
        "locked for 24 hours"
    );
    let wrong = verify_with(&built, Who::Viewer, VERIFY_OTP, "000000").await;
    assert!(is_channel_locked(&wrong), "{}", wrong.text());
    assert_eq!(
        wrong.text(),
        right.text(),
        "the right code is not told apart"
    );
    assert_eq!(viewer_channel_column(&built, "verify_failures").await, "25");
    assert_eq!(viewer_channel_column(&built, "verified").await, "false");
    assert_eq!(attempts_of(&built, VIEWER_CODE_ROW).await, "0");

    // send-otp does not mail a locked channel, and records nothing
    let sent = send_to(&built, Who::Viewer, "{viewer_channel_id}").await;
    assert!(is_channel_locked(&sent), "{}", sent.text());
    assert_refusal_says_nothing_about_addresses_or_counts(&sent, "viewer");
    skip_resend_guard(&built, fid(&built, "viewer_channel_id")).await;
    let sent_again = send_to(&built, Who::Viewer, "{viewer_channel_id}").await;
    assert!(is_channel_locked(&sent_again), "{}", sent_again.text());
    assert_eq!(mails(&built), 0, "a locked channel is never mailed");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM email_verification_sends"
        )
        .await,
        "0"
    );

    // another channel (the owner's, with its own code) is not affected
    run_sql(
        &built,
        "INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES \
         ('email_verify', '{owner_unverified_channel_id}', '123456', NOW() + interval '10 minutes')",
    )
    .await;
    let owner = verify_with(&built, Who::Owner, OWNER_VERIFY, "123456").await;
    assert_eq!(owner.status, StatusCode::OK, "{}", owner.text());
}

/// 24 failures and then the right code: the channel verifies (at-the-limit passes), and the count
/// and the lock are cleared, so the next failures start from zero.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_right_code_after_24_failures_verifies_and_resets_the_count() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    wrong_guesses_across_codes(&built, 24).await;
    rearm_viewer_code(&built).await;
    let right = verify_with(&built, Who::Viewer, VERIFY_OTP, "TEST-CODE").await;
    assert_eq!(right.status, StatusCode::OK, "{}", right.text());
    assert_eq!(viewer_channel_column(&built, "verified").await, "true");
    assert_eq!(viewer_channel_column(&built, "verify_failures").await, "0");
    assert_eq!(
        viewer_channel_column(&built, "verify_locked_until IS NULL").await,
        "true"
    );
}

/// A lock that is still running (a minute left) refuses; one that has run out lets the next
/// attempt be compared and starts a new period at one, not at 25.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_lock_lasts_until_its_end_and_an_expired_lock_starts_a_new_period() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    wrong_guesses_across_codes(&built, 25).await;
    run_sql(
        &built,
        "UPDATE notification_channels SET verify_locked_until = NOW() + interval '1 minute' \
         WHERE id = '{viewer_channel_id}'",
    )
    .await;
    rearm_viewer_code(&built).await;
    let still = verify_with(&built, Who::Viewer, VERIFY_OTP, "TEST-CODE").await;
    assert!(is_channel_locked(&still), "{}", still.text());

    run_sql(
        &built,
        "UPDATE notification_channels SET verify_locked_until = NOW() - interval '1 second' \
         WHERE id = '{viewer_channel_id}'",
    )
    .await;
    // the lock has run out: a wrong code is compared again (and counts as the FIRST of a new period)
    let wrong = verify_with(&built, Who::Viewer, VERIFY_OTP, "000000").await;
    assert!(is_refused_code(&wrong), "{}", wrong.text());
    assert_eq!(viewer_channel_column(&built, "verify_failures").await, "1");
    assert_eq!(
        viewer_channel_column(&built, "verify_locked_until IS NULL").await,
        "true"
    );
    // and send-otp mails again (the resend guard of the fixture's code has to pass)
    skip_resend_guard(&built, fid(&built, "viewer_channel_id")).await;
    let sent = send_to(&built, Who::Viewer, "{viewer_channel_id}").await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text());
    assert_eq!(mails(&built), 1);
}

/// After the lock has run out the RIGHT code verifies the channel and clears everything.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_right_code_after_the_lock_has_run_out_verifies_and_clears_the_count() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    wrong_guesses_across_codes(&built, 25).await;
    run_sql(
        &built,
        "UPDATE notification_channels SET verify_locked_until = NOW() - interval '1 second' \
         WHERE id = '{viewer_channel_id}'",
    )
    .await;
    rearm_viewer_code(&built).await;
    let right = verify_with(&built, Who::Viewer, VERIFY_OTP, "TEST-CODE").await;
    assert_eq!(right.status, StatusCode::OK, "{}", right.text());
    assert_eq!(viewer_channel_column(&built, "verify_failures").await, "0");
    assert_eq!(
        viewer_channel_column(&built, "verify_locked_until IS NULL").await,
        "true"
    );
}

/// Expired or missing codes are not compared and so cost no lifetime attempt.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_expired_code_costs_no_lifetime_attempt() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for _ in 0..30 {
        let expired = verify_with(
            &built,
            Who::Owner,
            "/api/notifications/channels/{owner_no_address_channel_id}/verify-otp",
            "999999",
        )
        .await;
        assert!(is_refused_code(&expired), "{}", expired.text());
        let none = verify_with(&built, Who::Owner, OWNER_VERIFY, "999999").await;
        assert!(is_refused_code(&none), "{}", none.text());
    }
    assert_eq!(
        scalar(
            &built,
            "SELECT sum(verify_failures)::text FROM notification_channels \
             WHERE id IN ('{owner_no_address_channel_id}', '{owner_unverified_channel_id}')"
        )
        .await,
        "0"
    );
}

/// Forty connections take the lifetime attempts of one channel at once: exactly 25 are given the
/// code to compare, the other 15 find the channel locked, and the lock is decided by the 25th.
/// The clock is a parameter: just before the 24 hours are over the channel is still locked, just
/// after, the next attempt starts a new period at one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_connections_are_given_exactly_25_lifetime_attempts() {
    assert_clean_environment();
    let _turn = super::pg_test_harness::BULK_CONNECTIONS.lock().await;
    let db = TestDb::create().await.expect("create the test database");
    let admin = raw_client(&db, "lifetime-race-setup").await;
    let user = Uuid::new_v4();
    let channel = Uuid::new_v4();
    admin
        .execute(
            "INSERT INTO app_users (id, email, password, name, is_admin) \
             VALUES ($1, 'lock@vezha.test', 'x', 'lock', false)",
            &[&user],
        )
        .await
        .expect("a user");
    admin
        .execute(
            "INSERT INTO notification_channels (id, user_id, type, config_json) \
             VALUES ($1, $2, 'Email', '{\"email\":\"lock@vezha.test\"}')",
            &[&channel, &user],
        )
        .await
        .expect("a channel");
    let mut clients = Vec::new();
    for n in 0..40 {
        clients.push(raw_client(&db, &format!("lifetime-race-{n}")).await);
    }
    let now = crate::datetime::now();
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(clients.len()));
    let tasks: Vec<_> = clients
        .into_iter()
        .map(|client| {
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                super::take_lifetime_verify_attempt(&client, channel, now)
                    .await
                    .map_err(|err| format!("{err:?}"))
                    .expect("the statement runs")
            })
        })
        .collect();
    let (mut taken, mut locked) = (Vec::new(), 0);
    for task in tasks {
        match task.await.unwrap() {
            super::LifetimeAttempt::Taken(n) => taken.push(n),
            super::LifetimeAttempt::Locked => locked += 1,
        }
    }
    taken.sort();
    assert_eq!(
        taken,
        (1..=25).collect::<Vec<i32>>(),
        "25 attempts, each with its own place in the count"
    );
    assert_eq!(locked, 15);
    let row = admin
        .query_one(
            "SELECT verify_failures, verify_locked_until IS NOT NULL FROM notification_channels WHERE id = $1",
            &[&channel],
        )
        .await
        .unwrap();
    assert_eq!((row.get::<_, i32>(0), row.get::<_, bool>(1)), (25, true));

    let at = |seconds: i64| crate::datetime::plus_seconds(now, seconds);
    assert!(matches!(
        super::take_lifetime_verify_attempt(&admin, channel, at(24 * 3600 - 1)).await,
        Ok(super::LifetimeAttempt::Locked)
    ));
    assert!(matches!(
        super::take_lifetime_verify_attempt(&admin, channel, at(24 * 3600 + 1)).await,
        Ok(super::LifetimeAttempt::Taken(1))
    ));
    let row = admin
        .query_one(
            "SELECT verify_failures, verify_locked_until IS NULL FROM notification_channels WHERE id = $1",
            &[&channel],
        )
        .await
        .unwrap();
    assert_eq!(
        (row.get::<_, i32>(0), row.get::<_, bool>(1)),
        (1, true),
        "a new period: one failure, no lock"
    );
}

/// The new state reaches a database that already has the tables: the start-up script (there is
/// no migration framework) adds the two channel columns and creates the send log on an existing
/// database with rows in it, and is safe to run again.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_schema_script_adds_the_verification_cap_state_to_an_existing_database() {
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let client = raw_client(&db, "schema-probe-201").await;
    client
        .batch_execute(
            "ALTER TABLE notification_channels DROP COLUMN verify_failures; \
             ALTER TABLE notification_channels DROP COLUMN verify_locked_until; \
             DROP TABLE email_verification_sends; \
             DROP TABLE email_verification_user_sends",
        )
        .await
        .expect("an older database has none of it");
    client
        .batch_execute(
            "INSERT INTO app_users (id, email, password, name, is_admin) \
             VALUES ('00000000-0000-4000-8000-0000000000a1', 'old@vezha.test', 'x', 'old', false); \
             INSERT INTO notification_channels (id, user_id, type, config_json, verified) VALUES \
             ('00000000-0000-4000-8000-0000000000c1', '00000000-0000-4000-8000-0000000000a1', 'Email', \
              '{\"email\":\"old@vezha.test\"}', false)",
        )
        .await
        .expect("a channel from before the change");
    for _ in 0..2 {
        client
            .batch_execute(super::BUSINESS_SCHEMA_SQL)
            .await
            .expect("the start-up script runs on the existing database, twice");
    }
    let row = client
        .query_one(
            "SELECT verify_failures, verify_locked_until IS NULL, \
             (SELECT is_nullable FROM information_schema.columns \
              WHERE table_name = 'notification_channels' AND column_name = 'verify_failures'), \
             (SELECT count(*) FROM email_verification_sends), \
             (SELECT count(*) FROM email_verification_user_sends) FROM notification_channels",
            &[],
        )
        .await
        .expect("the old channel is still there");
    assert_eq!(
        row.get::<_, i32>(0),
        0,
        "an old channel starts with no failures"
    );
    assert!(row.get::<_, bool>(1), "and no lock");
    assert_eq!(row.get::<_, String>(2), "NO");
    assert_eq!(row.get::<_, i64>(3), 0);
    assert_eq!(row.get::<_, i64>(4), 0, "the per-user send log exists too");
}

/// The key of the send log (a plain test): case and surrounding blanks are removed and nothing
/// more; the key is a SHA-256 hex digest, not the address.
#[test]
fn the_send_log_key_is_the_hash_of_the_trimmed_lower_cased_address() {
    use sha2::Digest;
    let key = super::email_verify_address_key;
    assert_eq!(key(" Person@Vezha.TEST\t"), key("person@vezha.test"));
    assert_eq!(
        key("person@vezha.test"),
        hex::encode(sha2::Sha256::digest(b"person@vezha.test"))
    );
    assert_eq!(key("person@vezha.test").len(), 64);
    assert!(!key("person@vezha.test").contains("person"));
    // dots are significant outside Gmail (see the TL test of the folding rules below), and a
    // different domain or a trailing dot is another address
    assert_ne!(key("pe.rson@vezha.test"), key("person@vezha.test"));
    assert_ne!(key("person@vezha.test"), key("person@vezha.test."));
}

/// The caps are product parameters (one constant each): the numbers the ticket gave, and in an
/// order that makes sense (an hour never allows more than a day).
#[test]
fn the_verification_caps_are_the_agreed_numbers() {
    assert_eq!(super::EMAIL_VERIFY_SENDS_PER_ADDRESS_PER_HOUR, 3);
    assert_eq!(super::EMAIL_VERIFY_SENDS_PER_ADDRESS_PER_DAY, 10);
    assert_eq!(super::EMAIL_UNVERIFIED_CHANNELS_PER_USER, 10);
    assert_eq!(super::EMAIL_VERIFY_LIFETIME_FAILURES, 25);
    assert_eq!(super::EMAIL_VERIFY_LOCK_SECONDS, 24 * 60 * 60);
    assert_eq!(super::EMAIL_VERIFY_SENDS_PER_USER_PER_DAY, 30);
    // checked when this compiles: an hour never allows more than a day, and a user's day allows
    // at least what ONE address gets (or a single address could never be used up)
    const _: () = assert!(
        super::EMAIL_VERIFY_SENDS_PER_ADDRESS_PER_HOUR
            <= super::EMAIL_VERIFY_SENDS_PER_ADDRESS_PER_DAY
    );
    const _: () = assert!(
        super::EMAIL_VERIFY_SENDS_PER_ADDRESS_PER_DAY <= super::EMAIL_VERIFY_SENDS_PER_USER_PER_DAY
    );
}

// ---- VEZHA-201 independent QA additions ---------------------------------------------------

/// QA: the key is the MAILBOX the mail goes to, not the text typed into the channel. The channel
/// route only wants an `@` and a `.`, and `send_email` parses the stored text as a mailbox, so a
/// display name in front of the address is another spelling of the same mailbox (found live: three
/// mails an hour was no cap at all for anyone who wrote `A <x@y>`, `B <x@y>`, ...).
#[test]
fn the_send_log_key_is_the_mailbox_not_the_text_it_was_typed_in() {
    let key = super::email_verify_address_key;
    let plain = key("person@vezha.test");
    assert_eq!(key("Friend <person@vezha.test>"), plain);
    assert_eq!(key("Another Friend <PERSON@Vezha.TEST>"), plain);
    assert_eq!(key("  <person@vezha.test>\n"), plain);
    assert_eq!(key("\"Doe, Jane\" <person@vezha.test>"), plain);
    // a different mailbox is a different address (a +tag is folded since the TL review)
    assert_eq!(key("Friend <person+1@vezha.test>"), plain);
    assert_ne!(key("Friend <other@vezha.test>"), plain);
    // text that is not a mailbox is never mailed: keyed as it stands, never the same as a mailbox
    assert_eq!(key("not an address"), key("  NOT AN ADDRESS "));
    assert_ne!(key("not an address"), plain);
}

/// QA: every display-name spelling of one mailbox shares the mailbox's three mails an hour, and all
/// of them are mailed to that one mailbox (the live exploit of the key defect).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn display_name_spellings_of_one_mailbox_share_one_address_cap() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    let spellings = [
        "shared@vezha.test",
        "Friend <shared@vezha.test>",
        "Another Friend <SHARED@Vezha.Test>",
        "Third <shared@vezha.test>",
        "Fourth <shared@vezha.test>",
    ];
    for (n, address) in spellings.iter().enumerate() {
        add_email_channel(&built, n as u32 + 1, "owner_user_id", address).await;
    }
    let mut answers = Vec::new();
    for n in 1..=spellings.len() as u32 {
        answers.push(send_to(&built, Who::Owner, &channel_uuid(n)).await);
    }
    let sent = answers
        .iter()
        .filter(|a| a.status == StatusCode::OK)
        .count();
    let capped = answers.iter().filter(|a| is_address_capped(a)).count();
    assert_eq!(
        (sent, capped),
        (3, 2),
        "{:?}",
        answers.iter().map(|a| a.text()).collect::<Vec<_>>()
    );
    let delivered = built.mail.as_ref().expect("a mail env").messages();
    assert_eq!(delivered.len(), 3);
    assert!(
        delivered.iter().all(|m| m
            .rcpt_to
            .iter()
            .all(|r| r.to_lowercase().contains("shared@vezha.test"))),
        "every mail went to the one mailbox: {:?}",
        delivered
            .iter()
            .map(|m| m.rcpt_to.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM email_verification_sends"
        )
        .await,
        "1",
        "one mailbox, one row"
    );
}

/// TL review: the key folds what costs nothing to fold and cannot be a different mailbox for the
/// purpose of this cap: case, blanks, a display name, the quotes of a quoted local part, a `+tag`
/// (the key only: the stored address and the mail's recipient are untouched, and over-blocking one
/// verification mail is harmless), and, for Gmail alone, the dots of the local part and the
/// `googlemail.com` alias. Everything else stays apart: another local part, another domain, dots
/// outside Gmail (their meaning is the provider's), a tag that is the whole local part.
#[test]
fn the_send_log_key_folds_case_display_names_quotes_plus_tags_and_gmail_dots_only() {
    let key = super::email_verify_address_key;
    let plain = key("victim@vezha.test");
    for same in [
        "victim+1@vezha.test",
        "victim+2@vezha.test",
        "VICTIM+Anything.At-All@Vezha.TEST",
        "victim+@vezha.test",
        "victim+a+b@vezha.test",
        "Name <victim+7@vezha.test>",
        "\"Doe, Jane\" <Victim+x@VEZHA.test>",
        " <victim+3@vezha.test>\n",
        "\"victim\"@vezha.test",
        "\"victim+9\"@vezha.test",
        "Name <\"victim\"@vezha.test>",
    ] {
        assert_eq!(key(same), plain, "{same:?} is the same mailbox");
    }
    for other in [
        "victim2@vezha.test",
        "vic.tim@vezha.test",
        "victi@vezha.test",
        "+victim@vezha.test",
        "victim@vezha.test.example",
        "victim@other.test",
        "\"vic tim\"@vezha.test",
        "\"a\\\"b\"@vezha.test",
        "victim-1@vezha.test",
    ] {
        assert_ne!(key(other), plain, "{other:?} is another mailbox");
    }
    // a plus-sign local part of its own is not folded into the empty mailbox of every domain
    assert_ne!(key("+a@vezha.test"), key("+b@vezha.test"));
    // Gmail: dots, tags and the alias fold; elsewhere the dots do not
    let gmail = key("person@gmail.com");
    for same in [
        "pe.rson@gmail.com",
        "p.e.r.s.o.n+tag@gmail.com",
        "Person@GMail.com",
        "person@googlemail.com",
        "pe.rson+x@GoogleMail.com",
        "N <pe.rson@gmail.com>",
    ] {
        assert_eq!(key(same), gmail, "{same:?} is the same Gmail mailbox");
    }
    assert_ne!(key("pe.rson@gmail.com.test"), gmail);
    assert_ne!(key("pe.rson@notgmail.com"), key("person@notgmail.com"));
    assert_ne!(key("person2@gmail.com"), gmail);
    // text that is no mailbox is never mailed: kept as it stands, never folded into a mailbox
    assert_ne!(key("victim+1"), plain);
    assert_eq!(key("not an address"), key(" NOT an Address "));
}

/// VEZHA-236: the keys of ASCII addresses are byte for byte the keys the code had BEFORE the IDN
/// folding (the expected digests were captured from the base code, and are the SHA-256 of the
/// folded text), so every hash already stored in `email_verification_sends` stays valid. A
/// trailing dot, a plus tag, Gmail dots, a sub-domain and `xn--` labels (valid or not) are
/// exactly as they were.
#[test]
fn the_send_log_keys_of_ascii_addresses_are_unchanged_by_the_idn_folding() {
    let key = super::email_verify_address_key;
    for (address, expected) in [
        (
            "person@vezha.test",
            "99b7da6d3352423d902cb4f612e1d3d4b4dc3503c3133446caa1aa2599ee8c39",
        ),
        (
            " Person+Tag@VEZHA.Test\t",
            "99b7da6d3352423d902cb4f612e1d3d4b4dc3503c3133446caa1aa2599ee8c39",
        ),
        (
            "victim@vezha.test",
            "f2935e12d9363e6bcfb5b28de750e0bad9f7828d0a34125c8131e2888234c9d4",
        ),
        (
            "pe.rson@vezha.test",
            "5d8c83a3a5396351a6962c3b0925ac3b1d6e10457411e9092dfe68c165c836a4",
        ),
        (
            "a@sub.vezha.test",
            "57997aece392d124e2a3ab6cf3c7d677ec79124af6b48423c2d058d358198900",
        ),
        (
            "a@x.test.",
            "09e0eb7f359dea78846b996d87ec71d7b9e86ebb11280de1cd6dc7282d3ad188",
        ),
        (
            "a@gmail.com",
            "75f4499b59200d38f057e967e297590ab2ebaad09283ddcb3e66ffb1f1a9f395",
        ),
        (
            "A.b@GoogleMail.com",
            "86ca2ad27318696b41cfc650acfad97bb32194c43e119e465a16359ea74c7105",
        ),
        (
            "a@xn--bcher-kva.example",
            "ef83345aeee63349b2221a7e1975c381d7a61548502fcbd0cdb06eaca1a15801",
        ),
        (
            "A@XN--BCHER-KVA.Example",
            "ef83345aeee63349b2221a7e1975c381d7a61548502fcbd0cdb06eaca1a15801",
        ),
        (
            "a@xn--bcher-kva.example.",
            "6f5008cfbb7fc53d579c8abc73132350e9c7416432d4455795e6740731d808f4",
        ),
        // an `xn--` label that is not valid punycode is ASCII: kept as it stands (never folded
        // into another domain, never a panic)
        (
            "a@xn--bcher.example",
            "eeea5729454ce223cd8659023f6424a11a66e4a71bf8a7ee93eff956919beeb0",
        ),
    ] {
        assert_eq!(key(address), expected, "{address:?}");
    }
}

/// VEZHA-236 QA: a wider table than the dev's twelve, every digest captured by RUNNING the BASE code
/// (`fac34ccb`, before the IDN folding) on the same text: plus tags, quoted and unquotable local
/// parts, display names, brackets, IP-literal and single-label domains, underscores, hyphens and
/// empty labels, trailing dots, texts that are no mailbox, the Gmail alias, 63/64-byte labels, a
/// 253-byte domain and 130 labels. Whether `Mailbox` accepts a text or refuses it, the key is the
/// base key.
#[test]
fn the_send_log_keys_of_a_wide_ascii_table_are_the_base_keys() {
    let key = super::email_verify_address_key;
    let l63 = "a".repeat(63);
    let l64 = "a".repeat(64);
    let dom253 = format!("{l63}.{l63}.{l63}.{}", "a".repeat(61));
    let many = vec!["a"; 130].join(".");
    let wide: Vec<(String, &str)> = vec![
        (
            format!("a@{l63}.example"),
            "82d21a29b6f5bdda3147ac02e4840060c040a331fde6d93a90ef0595122ebc32",
        ),
        (
            format!("A@{}.EXAMPLE", l63.to_uppercase()),
            "82d21a29b6f5bdda3147ac02e4840060c040a331fde6d93a90ef0595122ebc32",
        ),
        (
            format!("a@{l64}.example"),
            "308ca6dca98ffea33fe40e9e0bd671c8fe85c2d3f36d09dd1778462deb885f1e",
        ),
        (
            format!("a@{dom253}"),
            "272711c51aa4eeaefba0a63237045a90a2297fb1be0932b3a2bb5f7614d9b546",
        ),
        (
            format!("a@{many}"),
            "2e382e25ca904799b50bd8a2e1e51c46f825a2c75160440a4ef3323f5c473e9e",
        ),
    ];
    for (address, expected) in &wide {
        assert_eq!(key(address), *expected, "{:.40}...", address);
    }
    for (address, expected) in [
        (
            "a.b.c+tag@gmail.com",
            "48ddb93f0b30c475423fe177832912c5bcdce3cc72872f8051627967ef278e08",
        ),
        (
            "a@xn--bcher.example",
            "eeea5729454ce223cd8659023f6424a11a66e4a71bf8a7ee93eff956919beeb0",
        ),
        (
            "a@xn--.example",
            "cbd58dc0237e570be0d319698b1b3ba8fa16a52146b1592de89e692bf1b1dad0",
        ),
        (
            "Name <a@x.test>",
            "15a8717ffa4f3d4ff3fc98af10a028e44990c856478514d4b87a5cacc544ea08",
        ),
        (
            "\"Name Q\" <A@X.TEST>",
            "15a8717ffa4f3d4ff3fc98af10a028e44990c856478514d4b87a5cacc544ea08",
        ),
        (
            "\"a\"@x.test",
            "15a8717ffa4f3d4ff3fc98af10a028e44990c856478514d4b87a5cacc544ea08",
        ),
        (
            "\"a b\"@x.test",
            "a2f418fcf4cdec024dff14ea49175bc0dd1b96d492a8c5aa190f1e86a0c16d73",
        ),
        (
            "\"a+b\"@x.test",
            "15a8717ffa4f3d4ff3fc98af10a028e44990c856478514d4b87a5cacc544ea08",
        ),
        (
            "\"a\\\"b\"@x.test",
            "6a4c8599606661a294162e9f0fd9a79c44e76d6d6d9f9126a773337986ff4571",
        ),
        (
            "+a@x.test",
            "f4f452ca34d44b03df260bde40bfaa2483bb4f8fa137a4bb260f70a5f1c5caa6",
        ),
        (
            "a+@x.test",
            "15a8717ffa4f3d4ff3fc98af10a028e44990c856478514d4b87a5cacc544ea08",
        ),
        (
            "a@[127.0.0.1]",
            "a39e1b246d90095f7e8269bf4bf6e20f96f3abe29cdbaf69c0bb7d51867daf39",
        ),
        (
            "A@[IPv6:::1]",
            "7c2024aa6abde9ee7b00235a46ef754eef54b68668b8fd1727e4f136b564524f",
        ),
        (
            "a@localhost",
            "9d3fd119004615d0dbda17baef620540c62501962cf444388b775773a589117f",
        ),
        (
            "A@LOCALHOST",
            "9d3fd119004615d0dbda17baef620540c62501962cf444388b775773a589117f",
        ),
        (
            "a@b",
            "7508d8b5018ea640b85269861a101203f0c26900555268e930025dac844b0f35",
        ),
        (
            "a@x_y.test",
            "12619616d20ae797e7dd3d63c05719e5c514b252c959079cccefcdd2f057d230",
        ),
        (
            "a@-x.test",
            "9929ea9e92a5f11569cb25e681cf5980394a875d6ab608e5ba65112bd5936039",
        ),
        (
            "a@x-.test",
            "aa784d2d4318c4ec9c31e4400181b79c0fce80f713ccfd96a9a87c12b598234a",
        ),
        (
            "a@x..test",
            "883219e63d24508d25283a9e5dfc5a7aa49b7cc158230012ee9a83b6571c628b",
        ),
        (
            "a@.x.test",
            "839b88961b0c335b3a68503e9d405ddeb16a5ba7ab0c8b40ccd6570cf0fd8c4b",
        ),
        (
            "a@x.test..",
            "35eabcbb160d00a5e7caef69a6a86376f854bf4bb45667084909c27acea4d0e3",
        ),
        (
            "  a@x.test  ",
            "15a8717ffa4f3d4ff3fc98af10a028e44990c856478514d4b87a5cacc544ea08",
        ),
        (
            "a\n@x.test",
            "32ed8c249e40e5280eeca16bbadcd01b68a1bf8c82e34ff520e4a166912c107c",
        ),
        (
            "a@x.test\n",
            "15a8717ffa4f3d4ff3fc98af10a028e44990c856478514d4b87a5cacc544ea08",
        ),
        (
            "",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            "not an address",
            "f8121aab13d54c46a7450875d829bad124290ef43721080fa35b8111c19a4a9d",
        ),
        (
            "a@@x.test",
            "c8f2259507553ba0db7e4792118b4831afed338566d971e68b3aec38938fcd8f",
        ),
        (
            "a b@x.test",
            "a2f418fcf4cdec024dff14ea49175bc0dd1b96d492a8c5aa190f1e86a0c16d73",
        ),
        (
            "a(comment)@x.test",
            "ab45e7594f8c27b92cab8033565b77cb8e5f35abfbb68fb01dec670e7e52236d",
        ),
        (
            "<a@x.test>",
            "15a8717ffa4f3d4ff3fc98af10a028e44990c856478514d4b87a5cacc544ea08",
        ),
        (
            "Name<a@x.test>",
            "15a8717ffa4f3d4ff3fc98af10a028e44990c856478514d4b87a5cacc544ea08",
        ),
        (
            "a@x.test, b@y.test",
            "8faa625df1f75a510638c20ac1fc5bc75d3c054778fd10acd40cc4242fc8b0b5",
        ),
        (
            "a.b@GMAIL.COM",
            "86ca2ad27318696b41cfc650acfad97bb32194c43e119e465a16359ea74c7105",
        ),
        (
            "a@GOOGLEMAIL.COM.",
            "2991596043f5b29115a7b5f5b10e51a649f0c799170f3e5704137b2a5490468c",
        ),
        (
            "a@mail.example",
            "a0b4729af601ef5e56bbd00a479759829f3e075f83254384d29838d0df35cbf6",
        ),
        (
            "a@example",
            "c7a46d9b72b6ae7a7ad6a56a62deccc546365354d351f7489718ac82530dbcc8",
        ),
        (
            "a-b@example.com",
            "29728d50f93d4ebec7874d4c93696269865821c12271a95df859ec64776636d0",
        ),
        (
            "a@1.2.3.4",
            "6ce0863f71ed3062073577fc39d034fc65d73b731b6c326c8457b37539a671e8",
        ),
        (
            "a@0x7f.1",
            "c0b49fc45a2b53bba534558e5c0f9fd6b315f7a27dc0d53d89cc07621931d936",
        ),
        (
            "a@xn--a-ecp.ru",
            "adc006d5e780e2a519ef970c9582c048686a7e9286d50d1b235881294859213d",
        ),
        (
            "a@xn--80ak6aa92e.com",
            "223f9b81e4a5e5972f7463423043f1e2878994082578e261dfba530fe66eda72",
        ),
    ] {
        assert_eq!(key(address), expected, "{address:?}");
    }
}

/// VEZHA-236 QA: what UTS 46 maps is ONE domain for the cap, and the cap only gets stronger by it:
/// a circled, full-width or ligature spelling of a plain domain (the mapping is the one lettre
/// validates the address with, `idna::domain_to_ascii`) shares that domain's allowance, so a
/// Unicode spelling gives an attacker no more than the plain ASCII address does, and spelling a
/// victim's domain that way spends the victim's cap exactly as the ASCII address would. Gmail's
/// dot and alias folding apply to the folded domain. Whatever the parser refuses is not folded
/// (its keys are the base keys, see the tests above).
#[test]
fn the_send_log_key_treats_a_domain_uts46_maps_to_ascii_as_that_domain() {
    let key = super::email_verify_address_key;
    for (mapped, plain) in [
        ("a@\u{24d0}.example", "a@a.example"),
        ("a@\u{ff21}.example", "a@a.example"),
        ("a@\u{fb01}.example", "a@fi.example"),
        ("a@\u{2167}.example", "a@viii.example"),
        // the digraph dz (U+01C6) is a letter of its own in UTS 46 (valid, not mapped): only its
        // capital form folds into it, and it is not the two letters d and z
        ("a@\u{1c4}.example", "a@\u{1c6}.example"),
        ("a@x\u{ad}.example", "a@x.example"),
        // the folded domain is a Gmail domain: the dots and the alias fold as for ASCII
        ("a.b@\u{ff47}mail.com", "ab@gmail.com"),
        ("A.B@\u{ff47}oogle\u{ff4d}ail.com", "ab@gmail.com"),
    ] {
        assert_eq!(key(mapped), key(plain), "{mapped:?} is {plain:?}");
    }
    // the Greek final sigma and the German sharp s stay themselves (non-transitional), and fold with
    // their own punycode, not with the ASCII look-alike
    assert_ne!(key("a@fa\u{df}.de"), key("a@fass.de"));
    assert_ne!(key("a@\u{1c6}.example"), key("a@dz.example"));
    assert_ne!(
        key("a@\u{3b2}\u{3ac}\u{3c2}.gr"),
        key("a@\u{3b2}\u{3ac}\u{3c3}.gr")
    );
    // a homoglyph (Cyrillic a) is another domain, folded to its punycode
    assert_ne!(key("a@\u{430}pple.com"), key("a@apple.com"));
    assert_eq!(key("a@\u{430}pple.com"), key("a@xn--pple-43d.com"));
}

/// VEZHA-236: the Unicode and the punycode spelling of one domain are ONE address for the cap (the
/// QA of VEZHA-201 found them as two keys: lettre validates an IDN domain but keeps the text as
/// written). Case, composed and decomposed forms, full-width characters and a display name or a
/// +tag around it fold the same way; another domain, another local part and the dotted spelling stay
/// apart.
#[test]
fn the_send_log_key_folds_the_unicode_and_punycode_spellings_of_a_domain() {
    let key = super::email_verify_address_key;
    let punycode = key("a@xn--bcher-kva.example");
    for same in [
        "a@b\u{fc}cher.example",
        "A@B\u{dc}CHER.Example",
        "a@bu\u{308}cher.example",
        "Name <a+tag@b\u{fc}cher.example>",
        "\"a\"@b\u{fc}cher.example",
        " a@b\u{fc}cher.example\n",
        "a@B\u{fc}cher.EXAMPLE",
        "a@xn--bcher-KVA.example",
        // full-width letters and the ideographic full stop are the same domain to UTS 46
        "a@b\u{fc}cher\u{3002}example",
        "a@\u{ff42}\u{fc}cher.example",
    ] {
        assert_eq!(key(same), punycode, "{same:?} is the same domain");
    }
    // the very same key as the ASCII text of the folded mailbox (nothing else is hashed)
    {
        use sha2::Digest;
        assert_eq!(
            punycode,
            hex::encode(sha2::Sha256::digest(b"a@xn--bcher-kva.example"))
        );
    }
    // the German sharp s is kept (non-transitional processing), and folds with its punycode form
    assert_eq!(
        key("a@fa\u{df}.de"),
        key("a@xn--fa-hia.de"),
        "sharp s is its own letter"
    );
    assert_ne!(key("a@fa\u{df}.de"), key("a@fass.de"));
    // a trailing dot: the mailbox parser refuses it (`InvalidInput`), so such a text is never
    // mailed and is keyed as it stands (the lower-cased text, as before): another address than
    // the dotless domain, in either spelling, and not folded (nothing to protect: no mail goes out)
    {
        use sha2::Digest;
        assert!(
            "a@b\u{fc}cher.example."
                .parse::<lettre::message::Mailbox>()
                .is_err()
        );
        assert_eq!(
            key("a@B\u{dc}cher.example."),
            hex::encode(sha2::Sha256::digest("a@b\u{fc}cher.example.".as_bytes()))
        );
        assert_ne!(key("a@b\u{fc}cher.example."), punycode);
        assert_ne!(key("a@xn--bcher-kva.example."), punycode);
    }
    // everything else stays apart
    for other in [
        "b@b\u{fc}cher.example",
        "a@b\u{fc}cher.example.test",
        "a@sub.b\u{fc}cher.example",
        "a@bucher.example",
        "a@b\u{fc}cher.example2",
        "a@b\u{f6}cher.example",
    ] {
        assert_ne!(key(other), punycode, "{other:?} is another address");
    }
    // Unicode in the local part is not folded (only the domain has an ASCII form)
    assert_ne!(key("\u{fc}@bu.example"), key("u@bu.example"));
    // the Gmail alias folding is unchanged and still applies
    assert_eq!(key("p.erson@gmail.com"), key("person@googlemail.com"));
}

/// VEZHA-236: a domain IDNA refuses, a label that is too long, an empty label and a trailing dot
/// never panic and are keyed exactly as before (the lower-cased text when the text is no mailbox,
/// the lower-cased mailbox otherwise): the refusals of the channel route are not this key's.
#[test]
fn the_send_log_key_of_an_invalid_idn_domain_is_the_old_one_and_never_panics() {
    use sha2::Digest;
    let key = super::email_verify_address_key;
    let long_label = "\u{fc}".repeat(70);
    let ascii_long = "a".repeat(70);
    let many = (0..130).map(|_| "\u{fc}").collect::<Vec<_>>().join(".");
    for text in [
        "a@\u{fc}.".to_string(),
        "a@.\u{fc}".to_string(),
        "a@\u{fc}..example".to_string(),
        "a@xn--.example".to_string(),
        "a@xn--\u{fc}.example".to_string(),
        "a@\u{200d}.example".to_string(),
        "a@-\u{fc}.example".to_string(),
        "a@\u{fc}".to_string(),
        "a@@\u{fc}.example".to_string(),
        "a@\u{fffd}.example".to_string(),
        "a@\u{202e}.example".to_string(),
        format!("a@{long_label}.example"),
        format!("a@{ascii_long}.example"),
        format!("a@{many}"),
        "@\u{fc}.example".to_string(),
        "\u{fc}".to_string(),
        "".to_string(),
    ] {
        let hash = key(&text);
        assert_eq!(hash.len(), 64, "{text:?}");
        // a text the mailbox parser refuses is keyed as the trimmed lower-cased text, as it was
        if text.parse::<lettre::message::Mailbox>().is_err() {
            assert_eq!(
                hash,
                hex::encode(sha2::Sha256::digest(text.trim().to_lowercase().as_bytes())),
                "{text:?} is no mailbox: the key is its lower-cased text"
            );
        }
    }
    // a refused IDN is never folded into a valid domain's key
    assert_ne!(key("a@xn--.example"), key("a@.example"));
    assert_ne!(key(&format!("a@{long_label}.example")), key("a@example"));
}

/// VEZHA-236: through the route and the database, the Unicode, the punycode, the upper-case and
/// the decomposed spellings of one domain share ONE row of the send log and ONE allowance of three
/// mails an hour (a send counts when it is attempted, so the count does not depend on whether the
/// SMTP stub takes a Unicode recipient).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn unicode_and_punycode_spellings_of_one_domain_share_one_address_cap() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    let spellings = [
        "idn@xn--bcher-kva.example",
        "idn@b\u{fc}cher.example",
        "IDN@B\u{dc}CHER.Example",
        "Name <idn@bu\u{308}cher.example>",
        "idn+x@XN--bcher-kva.example",
    ];
    for (n, address) in spellings.iter().enumerate() {
        add_email_channel(&built, n as u32 + 1, "owner_user_id", address).await;
    }
    let mut answers = Vec::new();
    for n in 1..=spellings.len() as u32 {
        answers.push(send_to(&built, Who::Owner, &channel_uuid(n)).await);
    }
    let capped = answers.iter().filter(|a| is_address_capped(a)).count();
    assert_eq!(
        capped,
        2,
        "the first three spellings are attempted, the other two are refused by the one cap: {:?}",
        answers.iter().map(|a| a.text()).collect::<Vec<_>>()
    );
    assert!(
        answers[3..].iter().all(is_address_capped),
        "the fourth and fifth are the capped ones"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM email_verification_sends"
        )
        .await,
        "1",
        "one domain, one mailbox, one row"
    );
}

/// VEZHA-236 QA: the folded domain is ONE allowance for different USERS and for the fixture
/// channels too (the cap belongs to the address, not to the spelling or to whoever types it): the
/// owner's punycode channel, the viewer's Unicode channel and the owner's decomposed channel are
/// three attempts, the fourth spelling (by anyone) is refused; a domain that only looks alike (another
/// letter, another label) has its own allowance. A domain UTS 46 maps onto a plain ASCII one (a
/// circled letter) is that ASCII domain for the cap: it can only strengthen the cap, and it gives
/// its user no more than the ASCII address does.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn unicode_and_punycode_spellings_share_one_allowance_across_users_and_channels() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    run_sql(
        &built,
        "UPDATE notification_channels SET config_json = '{\"email\":\"Shared@B\u{dc}cher.Example\"}' \
         WHERE id = '{viewer_channel_id}'",
    )
    .await;
    add_email_channel(&built, 1, "owner_user_id", "shared@xn--bcher-kva.example").await;
    add_email_channel(&built, 2, "owner_user_id", "shared@bu\u{308}cher.example").await;
    add_email_channel(&built, 3, "owner_user_id", "shared@\u{24d0}.example").await;
    add_email_channel(&built, 4, "owner_user_id", "shared@a.example").await;
    add_email_channel(&built, 5, "owner_user_id", "shared@b\u{f6}cher.example").await;
    add_email_channel(&built, 6, "owner_user_id", "shared@b\u{fc}cher.example2").await;
    skip_resend_guard(&built, fid(&built, "viewer_channel_id")).await;

    let first = send_to(&built, Who::Owner, &channel_uuid(1)).await;
    let second = send_to(&built, Who::Viewer, "{viewer_channel_id}").await;
    let third = send_to(&built, Who::Owner, &channel_uuid(2)).await;
    for (n, answer) in [&first, &second, &third].into_iter().enumerate() {
        assert!(
            !is_address_capped(answer),
            "attempt {} is not capped: {}",
            n + 1,
            answer.text()
        );
    }
    skip_resend_guard(&built, fid(&built, "viewer_channel_id")).await;
    let fourth = send_to(&built, Who::Viewer, "{viewer_channel_id}").await;
    assert!(is_address_capped(&fourth), "{}", fourth.text());
    skip_resend_guard(&built, Uuid::parse_str(&channel_uuid(1)).expect("a uuid")).await;
    let fifth = send_to(&built, Who::Owner, &channel_uuid(1)).await;
    assert!(is_address_capped(&fifth), "{}", fifth.text());

    // the look-alikes have allowances of their own: another letter, another top label, and the two
    // ASCII spellings of the circled letter share a third one
    for n in [5, 6] {
        let sent = send_to(&built, Who::Owner, &channel_uuid(n)).await;
        assert!(!is_address_capped(&sent), "channel {n}: {}", sent.text());
    }
    let circled = send_to(&built, Who::Owner, &channel_uuid(3)).await;
    assert!(!is_address_capped(&circled), "{}", circled.text());
    let plain = send_to(&built, Who::Owner, &channel_uuid(4)).await;
    assert!(
        !is_address_capped(&plain),
        "second attempt of that one: {}",
        plain.text()
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM email_verification_sends"
        )
        .await,
        "4",
        "bücher.example, böcher.example, bücher.example2 and a.example: one row each"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT sum(cardinality(sent_at))::text FROM email_verification_sends"
        )
        .await,
        "7",
        "3 on the shared domain, 1 + 1 + 2 on the others"
    );
}

/// TL review: the plus-tag bypass the QA measured (40 mails to one mailbox in 5 s under fresh
/// `victim+N@` spellings) is closed: every spelling of one mailbox, written with a +tag, a display
/// name, quotes or other case, shares ONE allowance; the mails that did go out went to the same
/// mailbox; a different mailbox is not affected.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn plus_tag_quoted_and_display_name_spellings_of_one_mailbox_share_one_address_cap() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    // (JSON-escaped: they go into config_json as they are)
    let spellings = [
        "victim+1@vezha.test",
        "Friend <VICTIM+2@Vezha.Test>",
        "\\\"victim\\\"@vezha.test",
        "victim+3@vezha.test",
        "victim+4@vezha.test",
        "victim@vezha.test",
        "\\\"victim+5\\\"@vezha.test",
    ];
    for (n, address) in spellings.iter().enumerate() {
        add_email_channel(&built, n as u32 + 1, "owner_user_id", address).await;
    }
    add_email_channel(&built, 50, "owner_user_id", "victim2@vezha.test").await;
    let mut answers = Vec::new();
    for n in 1..=spellings.len() as u32 {
        answers.push(send_to(&built, Who::Owner, &channel_uuid(n)).await);
    }
    let sent = answers
        .iter()
        .filter(|a| a.status == StatusCode::OK)
        .count();
    let capped = answers.iter().filter(|a| is_address_capped(a)).count();
    assert_eq!(
        (sent, capped),
        (3, spellings.len() - 3),
        "{:?}",
        answers.iter().map(|a| a.text()).collect::<Vec<_>>()
    );
    let delivered = built.mail.as_ref().expect("a mail env").messages();
    assert_eq!(delivered.len(), 3);
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM email_verification_sends"
        )
        .await,
        "1",
        "one mailbox, one row, whatever the spelling"
    );
    // the stored address is untouched (the fold is for the key only)
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT config_json FROM notification_channels WHERE id = '{}'",
                channel_uuid(2)
            )
        )
        .await,
        r#"{"email":"Friend <VICTIM+2@Vezha.Test>"}"#
    );
    // another mailbox of the same domain still has its own allowance
    let other = send_to(&built, Who::Owner, &channel_uuid(50)).await;
    assert_eq!(other.status, StatusCode::OK, "{}", other.text());
}

// ---- TL review: the per-USER daily send cap ---------------------------------------------------

/// 429 `0x0006001C`: the user has had its share of verification mails for the day.
fn is_user_capped(response: &HttpResponse) -> bool {
    (response.status, code_of(response).as_deref())
        == (StatusCode::TOO_MANY_REQUESTS, Some("0x0006001C"))
}

/// The abuse the per-address cap cannot bound: DISTINCT addresses (the QA mailed 1,500 of them from
/// one account, 14 a second) and the spellings no key can fold. One user is mailed for at most
/// `EMAIL_VERIFY_SENDS_PER_USER_PER_DAY` codes a day, whatever the addresses: the next send is
/// refused (429 `0x0006001C`, nothing is mailed, stored or recorded for its address, the answer
/// names neither an address nor a count); another user is not affected; and nobody can use up
/// another user's allowance (a foreign channel is refused 403 before anything is counted).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_user_is_mailed_for_at_most_the_daily_cap_of_codes_whatever_the_addresses() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    let cap = super::EMAIL_VERIFY_SENDS_PER_USER_PER_DAY as u32;
    for n in 1..=cap + 5 {
        add_email_channel(
            &built,
            n,
            "owner_user_id",
            &format!("distinct{n}@vezha.test"),
        )
        .await;
    }
    for n in 1..=cap {
        let sent = send_to(&built, Who::Owner, &channel_uuid(n)).await;
        assert_eq!(sent.status, StatusCode::OK, "send {n}: {}", sent.text());
    }
    assert_eq!(mails(&built), cap as usize);

    let refused = send_to(&built, Who::Owner, &channel_uuid(cap + 1)).await;
    assert!(is_user_capped(&refused), "{}", refused.text());
    assert_refusal_says_nothing_about_addresses_or_counts(&refused, "distinct");
    // an address that was already mailed is refused by the user cap first, the same way
    skip_resend_guard(&built, Uuid::parse_str(&channel_uuid(1)).unwrap()).await;
    let again = send_to(&built, Who::Owner, &channel_uuid(1)).await;
    assert!(is_user_capped(&again), "{}", again.text());
    assert_eq!(mails(&built), cap as usize, "nobody was mailed");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM email_verification_sends"
        )
        .await,
        cap.to_string(),
        "the refused send recorded nothing for its address"
    );
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM otps WHERE otp_type = 'email_verify' AND subject_id = '{}'",
                channel_uuid(cap + 1)
            )
        )
        .await,
        "0",
        "no code was stored for the refused send"
    );

    // another user has an allowance of its own
    skip_resend_guard(&built, fid(&built, "viewer_channel_id")).await;
    let other = send_to(&built, Who::Viewer, "{viewer_channel_id}").await;
    assert_eq!(other.status, StatusCode::OK, "{}", other.text());
    // and cannot use up this user's: a foreign channel is 404 before anything is counted
    let before = scalar(
        &built,
        "SELECT cardinality(sent_at)::text FROM email_verification_user_sends \
         WHERE user_id = '{owner_user_id}'",
    )
    .await;
    assert_eq!(before, cap.to_string());
    let foreign = send_to(&built, Who::Viewer, &channel_uuid(cap + 2)).await;
    assert_eq!(foreign.status, StatusCode::NOT_FOUND, "{}", foreign.text());
    assert_eq!(
        scalar(
            &built,
            "SELECT cardinality(sent_at)::text FROM email_verification_user_sends \
             WHERE user_id = '{owner_user_id}'"
        )
        .await,
        before
    );
}

/// The user's allowance counts mails that were really attempted: a send the ADDRESS cap refuses
/// is given back, so a third party that has used up an address cannot also use up the allowance of
/// the person who keeps trying to verify it (and the address cap's own count is untouched).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_send_the_address_cap_refuses_is_given_back_to_the_users_daily_allowance() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    for n in 1..=8 {
        add_email_channel(&built, n, "owner_user_id", "refund@vezha.test").await;
    }
    for n in 1..=3 {
        let sent = send_to(&built, Who::Owner, &channel_uuid(n)).await;
        assert_eq!(sent.status, StatusCode::OK, "send {n}: {}", sent.text());
    }
    for n in 4..=8 {
        let refused = send_to(&built, Who::Owner, &channel_uuid(n)).await;
        assert!(is_address_capped(&refused), "send {n}: {}", refused.text());
    }
    assert_eq!(mails(&built), 3);
    assert_eq!(
        scalar(
            &built,
            "SELECT cardinality(sent_at)::text FROM email_verification_user_sends \
             WHERE user_id = '{owner_user_id}'"
        )
        .await,
        "3",
        "five refused sends cost the user nothing"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT cardinality(sent_at)::text FROM email_verification_sends"
        )
        .await,
        "3"
    );
}

/// The daily cap is exact however the sends arrive: forty sends to forty distinct addresses at
/// once let exactly the allowance through (the same single-statement upsert as the address cap).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_parallel_sends_to_distinct_addresses_let_exactly_the_daily_cap_through() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    let cap = super::EMAIL_VERIFY_SENDS_PER_USER_PER_DAY as usize;
    for n in 1..=40 {
        add_email_channel(
            &built,
            n,
            "owner_user_id",
            &format!("parallel{n}@vezha.test"),
        )
        .await;
    }
    let ids: Vec<String> = (1..=40).map(channel_uuid).collect();
    let answers =
        futures_util::future::join_all(ids.iter().map(|id| send_to(&built, Who::Owner, id))).await;
    let sent = answers
        .iter()
        .filter(|a| a.status == StatusCode::OK)
        .count();
    let capped = answers.iter().filter(|a| is_user_capped(a)).count();
    assert_eq!(
        (sent, capped),
        (cap, 40 - cap),
        "{:?}",
        answers.iter().map(|a| a.text()).collect::<Vec<_>>()
    );
    assert_eq!(mails(&built), cap);
    assert_eq!(
        scalar(
            &built,
            "SELECT cardinality(sent_at)::text FROM email_verification_user_sends"
        )
        .await,
        cap.to_string()
    );
}

/// The user's window slides like the address's: the allowance is used up, the edge is exact (a
/// send exactly a day old no longer counts, one second younger still does), a clock that moves
/// backwards frees nothing, the row never holds more than the allowance, and giving a send back
/// removes exactly ONE entry (even when other entries have the same time) and only for that user.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_user_window_slides_by_the_day_and_a_refund_takes_back_exactly_one_send() {
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let client = raw_client(&db, "user-window").await;
    let cap = super::EMAIL_VERIFY_SENDS_PER_USER_PER_DAY;
    let t0 = crate::datetime::now();
    let at = |seconds: i64| crate::datetime::plus_seconds(t0, seconds);
    let reserve = |user: Uuid, now: crate::datetime::Timestamp| {
        let client = &client;
        async move {
            matches!(
                super::reserve_user_verify_send(client, user, now)
                    .await
                    .map_err(|err| format!("{err:?}"))
                    .expect("the statement runs"),
                super::SendReservation::Reserved
            )
        }
    };
    let entries = |user: Uuid| {
        let client = &client;
        async move {
            client
                .query_one(
                    "SELECT cardinality(sent_at) FROM email_verification_user_sends WHERE user_id = $1",
                    &[&user],
                )
                .await
                .expect("the row")
                .get::<_, i32>(0)
        }
    };
    let (user, other) = (Uuid::new_v4(), Uuid::new_v4());

    // used up at t0, the edge is exact, a clock that goes back frees nothing
    for _ in 0..cap {
        assert!(reserve(user, at(0)).await);
    }
    assert!(!reserve(user, at(1)).await, "the day's allowance is used");
    assert!(!reserve(user, at(24 * 3600 - 1)).await, "23:59:59 old");
    assert!(
        !reserve(user, at(-2 * 3600)).await,
        "a clock that moved back frees nothing"
    );
    assert!(
        reserve(user, at(24 * 3600)).await,
        "sends exactly a day old no longer count"
    );
    // another user has its own row and its own allowance
    assert!(reserve(other, at(0)).await);

    // a refund takes back ONE entry, even among equal times, and nothing of another user
    for _ in 0..2 {
        assert!(reserve(user, at(24 * 3600)).await);
    }
    assert_eq!(entries(user).await, 3, "three sends at the same time");
    super::refund_user_verify_send(&client, user, at(24 * 3600)).await;
    assert_eq!(entries(user).await, 2, "one of them was given back");
    assert_eq!(entries(other).await, 1, "another user's row is untouched");
    // a refund for a time that is not on the books changes nothing
    super::refund_user_verify_send(&client, user, at(5)).await;
    assert_eq!(entries(user).await, 2);
    // and the allowance really is given back: two sends are on the books, so exactly the rest
    // of the day's allowance is left
    for _ in 0..cap - 2 {
        assert!(reserve(user, at(24 * 3600 + 1)).await);
    }
    assert!(!reserve(user, at(24 * 3600 + 2)).await);

    // the row never holds more than the allowance, whatever is attempted
    let grow = Uuid::new_v4();
    let mut longest = 0;
    for step in 0..200 {
        reserve(grow, at(step * 31 * 60)).await;
        longest = longest.max(entries(grow).await);
    }
    assert!(longest <= cap as i32, "the row held {longest} send times");
}

/// TL review: the mail log names the recipient's DOMAIN and nothing else (the plain half of the
/// two tests of it): never the local part, never a display name, and a stable `-` when there is no
/// domain.
#[test]
fn the_mail_log_names_the_recipients_domain_only() {
    let log = super::mail_log_recipient;
    assert_eq!(log("person@Vezha.TEST"), "vezha.test");
    assert_eq!(log(" person@vezha.test\n"), "vezha.test");
    assert_eq!(log("Doe, Jane <person@vezha.test>"), "vezha.test");
    assert_eq!(log("\"x@evil.test\" <person@vezha.test>"), "vezha.test");
    assert_eq!(log("a@b@vezha.test"), "vezha.test");
    assert_eq!(log("no address at all"), "-");
    assert_eq!(log(""), "-");
    for address in [
        "secretperson@vezha.test",
        "Secret Name <secretperson+tag@vezha.test>",
    ] {
        assert!(
            !log(address).contains("secret"),
            "{address:?} leaked into {:?}",
            log(address)
        );
    }
    assert_eq!(log(&format!("a@{}", "d".repeat(400))).len(), 255);
}

/// VEZHA-239: the edges of the mail-log helper: a missing or empty domain is the stable `-` (never
/// an empty field), an internationalised domain is kept as written (lower case), control characters
/// cannot forge a second log line, and a very long local part never reaches the output.
#[test]
fn the_mail_log_recipient_helper_handles_malformed_and_unusual_addresses() {
    let log = super::mail_log_recipient;
    // nothing after the last `@`, or only blanks, is "no domain", like no `@` at all
    assert_eq!(log("person@"), "-");
    assert_eq!(log("person@  "), "-");
    assert_eq!(log("<person@>"), "-");
    assert_eq!(log("@"), "-");
    assert_eq!(log("   "), "-");
    // an IDN is not converted, only lower-cased
    assert_eq!(log("person@Bücher.Example"), "bücher.example");
    assert_eq!(log("person@例え.テスト"), "例え.テスト");
    // several `@`: the last one splits, so nothing before it can leak
    assert_eq!(log("a@b@c@vezha.test"), "vezha.test");
    assert_eq!(log("\"a@b\"@vezha.test"), "vezha.test");
    // control characters inside the domain are dropped: no line break, no escape sequence
    assert_eq!(
        log("person@vezha.test\nERROR forged"),
        "vezha.testerror forged"
    );
    assert!(
        !log("person@a\r\nb\u{1b}[31mc")
            .chars()
            .any(char::is_control)
    );
    // a very long local part is never part of the output
    let long_local = "L".repeat(5000);
    let out = log(&format!("{long_local}@vezha.test"));
    assert_eq!(out, "vezha.test");
    // a very long input without a domain is a plain `-`
    assert_eq!(log(&long_local), "-");
}

/// VEZHA-239: an SMTP refusal that quotes the recipient ("550 <person@x> unknown") is scrubbed of
/// the address before the platform logs it or returns it. Only the bare address is searched for
/// (ASCII case ignored); a recipient with no address in it leaves the text alone.
#[test]
fn a_mail_error_text_is_scrubbed_of_the_recipient_address() {
    let scrub = super::redact_mail_address;
    assert_eq!(
        scrub(
            "permanent error (550): <Person@Vezha.Test> no such user",
            "person@vezha.test"
        ),
        "permanent error (550): <<address redacted>> no such user"
    );
    // a `Name <address>` recipient is searched by its bare address, every occurrence
    assert_eq!(
        scrub(
            "a person@vezha.test b person@vezha.test",
            "Doe, Jane <person@vezha.test>"
        ),
        "a <address redacted> b <address redacted>"
    );
    // surrounding blanks of the stored address do not hide it
    assert_eq!(
        scrub("x person@vezha.test", " person@vezha.test\n"),
        "x <address redacted>"
    );
    // non-ASCII text around and inside the address is kept whole (no split character)
    assert_eq!(
        scrub("ошибка: jörg@vezha.test — отказ", "jörg@vezha.test"),
        "ошибка: <address redacted> — отказ"
    );
    // no address to look for: unchanged, never a panic
    assert_eq!(
        scrub("550 no such mailbox", "no address at all"),
        "550 no such mailbox"
    );
    assert_eq!(scrub("550 no such mailbox", ""), "550 no such mailbox");
    assert_eq!(scrub("", "person@vezha.test"), "");
    // a text shorter than the address
    assert_eq!(scrub("p@v", "person@vezha.test"), "p@v");
}

/// VEZHA-239 (QA): the shapes a relay quotes an address in. A relay's refusal is the words of a
/// REMOTE mail server (it may quote the address in capitals, without the `+tag`, under another
/// domain, twice, between quotes, with a full stop after it, on any line of a multi-line answer).
/// A local part quoted ALONE (no `@` after it) is deliberately NOT searched for.
#[test]
fn the_scrub_covers_the_shapes_a_relay_quotes_an_address_in() {
    let scrub = super::redact_mail_address;
    let red = "<address redacted>";
    let to = "Jane.Doe+news@Vezha.Test";
    // angle brackets, bare, capitals, quoted, a full stop or a comma after it
    assert_eq!(
        scrub("550 <Jane.Doe+news@Vezha.Test> unknown", to),
        format!("550 <{red}> unknown")
    );
    assert_eq!(
        scrub("550 JANE.DOE+NEWS@VEZHA.TEST unknown", to),
        format!("550 {red} unknown")
    );
    assert_eq!(
        scrub("user \"jane.doe+news@vezha.test\" unknown", to),
        format!("user \"{red}\" unknown")
    );
    assert_eq!(
        scrub("unknown: jane.doe+news@vezha.test.", to),
        format!("unknown: {red}.")
    );
    assert_eq!(
        scrub("bad jane.doe+news@vezha.test, worse", to),
        format!("bad {red}, worse")
    );
    // twice in one line, and on every line of a multi-line answer as lettre joins them
    assert_eq!(
        scrub(
            "a jane.doe+news@vezha.test b <JANE.DOE+NEWS@VEZHA.TEST>",
            to
        ),
        format!("a {red} b <{red}>")
    );
    assert_eq!(
        scrub(
            "5.1.1 <jane.doe+news@vezha.test>: rejected 5.1.1 retry jane.doe+news@vezha.test later",
            to
        ),
        format!("5.1.1 <{red}>: rejected 5.1.1 retry {red} later")
    );
    // the relay dropped the +tag, or rewrote the domain, or both
    assert_eq!(
        scrub("550 jane.doe@vezha.test unknown", to),
        format!("550 {red} unknown")
    );
    assert_eq!(
        scrub("forwarded to Jane.Doe+news@mx.other.example, refused", to),
        format!("forwarded to {red}, refused")
    );
    assert_eq!(
        scrub("forwarded to jane.doe@mx.other.example.", to),
        format!("forwarded to {red}.")
    );
    // an internationalised address in other capitals than it was stored in (Unicode case folding)
    assert_eq!(
        scrub("550 <JÖRG@BÜCHER.EXAMPLE>", "Jörg@Bücher.Example"),
        format!("550 <{red}>")
    );
    // another person's address that merely ends in the local part is not ours
    assert_eq!(
        scrub("550 xjane.doe@other.example unknown", to),
        "550 xjane.doe@other.example unknown"
    );
    // a short or numeric local part never mangles the text that makes the error useful
    assert_eq!(
        scrub(
            "550 5.1.1 data@other.example rejected, a mailbox",
            "a@vezha.test"
        ),
        "550 5.1.1 data@other.example rejected, a mailbox"
    );
    assert_eq!(
        scrub("550 5.1.1 550@vezha.test unknown", "550@vezha.test"),
        format!("550 5.1.1 {red} unknown")
    );
    // DOCUMENTED GAP (decision): the local part quoted alone, with no `@` after it, stays
    assert_eq!(
        scrub("550 no mailbox jane.doe here", to),
        "550 no mailbox jane.doe here"
    );
    // an empty local part still scrubs the domain part it was stored with
    assert_eq!(
        scrub("x @vezha.test y", "@vezha.test"),
        format!("x {red} y")
    );
}

/// VEZHA-239 (QA): a text from a remote server may carry what forges or hides a log line: breaks,
/// escape sequences, a bell, a Unicode line separator, a right-to-left override. They become blanks
/// (the text is returned to the client and logged as one line), also when the recipient has no
/// address to look for. The recipient's domain is cleaned the same way.
#[test]
fn log_unsafe_characters_are_dropped_from_the_mail_error_text_and_the_domain() {
    let scrub = super::redact_mail_address;
    assert_eq!(
        scrub(
            "a\r\nb\u{1b}[31mc\u{7}d\u{2028}e\u{202e}f\u{0}g\u{85}h",
            "x@y.z"
        ),
        "a  b [31mc d e f g h"
    );
    assert_eq!(
        scrub("a\nERROR forged line", "no address"),
        "a ERROR forged line"
    );
    // the address is found first, so a control character cannot be used to split it from a match
    assert_eq!(
        scrub("550 jane@vezha.test\nERROR forged", "jane@vezha.test"),
        "550 <address redacted> ERROR forged"
    );
    let log = super::mail_log_recipient;
    assert_eq!(log("p@vezha.test\u{2028}ERROR"), "vezha.testerror");
    assert_eq!(log("p@vezha\u{202e}.test\u{feff}\u{200b}"), "vezha.test");
    assert_eq!(log("p@\u{1b}[2J\u{7}"), "[2j");
    assert_eq!(log("p@\n"), "-");
}

/// VEZHA-239 (QA): neither helper panics, hangs or blows up on hostile sizes and shapes: a recipient
/// of a million characters, a 100 000-byte relay answer (lettre's ceiling) against a near-matching
/// address (the worst case of a plain search), lone surrogates' neighbours, an address of only
/// `@`s, multi-byte characters at every boundary.
#[test]
fn the_mail_log_helpers_survive_hostile_sizes_and_shapes() {
    let start = std::time::Instant::now();
    let big = "ab".repeat(500_000);
    assert_eq!(super::mail_log_recipient(&big), "-");
    assert_eq!(
        super::mail_log_recipient(&format!("{big}@{big}"))
            .chars()
            .count(),
        255
    );
    assert_eq!(super::redact_mail_address("550 no", &big), "550 no");
    // worst case of a naive search: every position matches a long prefix of the needle
    let local = "a".repeat(60);
    let address = format!("{local}b@{}.example", "a".repeat(200));
    let text = "a".repeat(100_000);
    let out = super::redact_mail_address(&text, &address);
    assert_eq!(out, text);
    let text = format!("{} {address} {}", "a".repeat(50_000), "a".repeat(50_000));
    let out = super::redact_mail_address(&text, &address);
    assert!(
        out.contains("<address redacted>") && !out.contains('b'),
        "{}",
        out.len()
    );
    // only `@`s: the address is `@` itself, every `@` of the text goes
    assert_eq!(super::redact_mail_address("a@@b@", "@@@"), "a@@b@");
    assert_eq!(
        super::redact_mail_address("a@b@c", "@"),
        "a<address redacted>b<address redacted>c"
    );
    // multi-byte characters everywhere, including a `<`/`>` pair around nothing and a lone `<`
    for to in ["<>", "<", ">", "<@>", "é@é", "<é@é>", "日本@日本>", "💥@💥"] {
        for text in ["", "é", "日本@日本", "💥@💥💥", "<é@é>"] {
            let _ = super::redact_mail_address(text, to);
        }
        let _ = super::mail_log_recipient(to);
    }
    assert!(
        start.elapsed() < std::time::Duration::from_secs(10),
        "the helpers took {:?}",
        start.elapsed()
    );
}

/// TL review: what the platform logs when a verification mail cannot be delivered names the
/// recipient's domain, not the address (before: `error!(%to, ...)` wrote the third party's address
/// into the log of every refused or failed mail; the success line shares the helper). Read from the
/// process-wide capture of the VEZHA-165 tests, by a domain no other test uses.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failed_verification_mail_is_logged_by_domain_not_by_address() {
    assert_clean_environment();
    let logs = crate::enrolment_otp_tests::capture_warnings();
    let built = build_database_app(
        &SUITE,
        Env::Mail(MailMode::RefuseRecipient),
        &TestDirs::create(),
    )
    .await;
    let domain = format!("log-{}.example", Uuid::new_v4().simple());
    add_email_channel(
        &built,
        1,
        "owner_user_id",
        &format!("secretlocalpart@{domain}"),
    )
    .await;
    let failed = send_to(&built, Who::Owner, &channel_uuid(1)).await;
    assert_eq!(
        (failed.status, code_of(&failed).as_deref()),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00FF000C")),
        "{}",
        failed.text()
    );
    let lines: Vec<String> = logs
        .text()
        .lines()
        .filter(|line| line.contains(&domain))
        .map(str::to_string)
        .collect();
    assert!(
        lines.iter().any(|l| l.contains("failed to send email")),
        "the failure is logged with the recipient's domain: {lines:?}"
    );
    assert!(
        logs.text().lines().all(|l| !l.contains("secretlocalpart")),
        "the address reached the log"
    );
}

/// TL review: a channel's stored verification code goes with the channel, in the table and in
/// memory (the delete route used to leave an orphaned `otps` row for every channel ever deleted,
/// about 186 bytes each and re-read into memory at every start: the add-send-delete loop of the
/// abuse the caps bound grew it without limit). A refused delete (a foreign channel) removes
/// nothing; the owner and a platform admin may delete.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn deleting_a_channel_takes_its_stored_code_with_it() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    let owner_channel = fid(&built, "owner_unverified_channel_id");
    let viewer_channel = fid(&built, "viewer_channel_id");
    let in_memory = |channel: Uuid| {
        let built = &built;
        async move {
            built
                .app
                .state
                .store
                .read()
                .await
                .otps
                .contains_key(&("email_verify".to_string(), channel))
        }
    };
    let rows = |channel: &'static str| {
        let built = &built;
        async move {
            scalar(
                built,
                &format!(
                    "SELECT count(*)::text FROM otps \
                     WHERE otp_type = 'email_verify' AND subject_id = '{{{channel}}}'"
                ),
            )
            .await
        }
    };
    // the fixture stores a code for the viewer's channel; the owner's gets one from a send
    let sent = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text());
    assert_eq!(rows("owner_unverified_channel_id").await, "1");
    assert_eq!(rows("viewer_channel_id").await, "1");
    assert!(in_memory(owner_channel).await && in_memory(viewer_channel).await);

    // a foreign channel is refused and nothing is removed
    let refused = call(
        &built,
        Some(Who::Viewer),
        "DELETE",
        &format!("/api/notifications/channels/{owner_channel}"),
        None,
    )
    .await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND, "{}", refused.text());
    assert_eq!(rows("owner_unverified_channel_id").await, "1");
    assert!(in_memory(owner_channel).await);

    // the owner deletes: the channel and its code are gone, another channel's code stays
    let deleted = call(
        &built,
        Some(Who::Owner),
        "DELETE",
        &format!("/api/notifications/channels/{owner_channel}"),
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    assert_eq!(rows("owner_unverified_channel_id").await, "0");
    assert!(!in_memory(owner_channel).await);
    assert_eq!(rows("viewer_channel_id").await, "1");
    assert!(in_memory(viewer_channel).await);

    // a platform admin may delete any channel, and the code goes too
    let by_admin = call(
        &built,
        Some(Who::Admin),
        "DELETE",
        &format!("/api/notifications/channels/{viewer_channel}"),
        None,
    )
    .await;
    assert_eq!(
        by_admin.status,
        StatusCode::NO_CONTENT,
        "{}",
        by_admin.text()
    );
    assert_eq!(rows("viewer_channel_id").await, "0");
    assert!(!in_memory(viewer_channel).await);
}

/// QA: the edges of the sliding windows are exact (a send exactly an hour or a day old no longer
/// counts, one second younger still does), a clock that moves BACKWARDS frees nothing (the sends
/// of the "future" still count), and however long the caps are probed the row never holds more
/// than the day's allowance (the array cannot grow).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_window_edges_are_exact_a_backwards_clock_frees_nothing_and_the_row_stays_bounded() {
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let client = raw_client(&db, "window-edges").await;
    let t0 = crate::datetime::now();
    let at = |seconds: i64| crate::datetime::plus_seconds(t0, seconds);
    let hours = |h: i64| h * 3600;

    // exactly one hour
    let hourly = "edge-hour@vezha.test";
    for seconds in [0, 1, 2] {
        assert!(reserve_at(&client, hourly, at(seconds)).await);
    }
    assert!(!reserve_at(&client, hourly, at(3599)).await, "59:59 old");
    assert!(
        reserve_at(&client, hourly, at(3600)).await,
        "a send exactly an hour old no longer counts"
    );

    // exactly one day (ten in the day, the first three at t0)
    let daily = "edge-day@vezha.test";
    for (h, sends) in [(0, 3), (2, 3), (4, 3), (6, 1)] {
        for _ in 0..sends {
            assert!(reserve_at(&client, daily, at(hours(h))).await);
        }
    }
    assert!(
        !reserve_at(&client, daily, at(hours(24) - 1)).await,
        "23:59:59 old"
    );
    assert!(
        reserve_at(&client, daily, at(hours(24))).await,
        "a send exactly a day old no longer counts"
    );

    // a clock that goes back two hours: the three sends at t0 are in its "last hour" (and later)
    let backwards = "edge-back@vezha.test";
    for _ in 0..3 {
        assert!(reserve_at(&client, backwards, at(0)).await);
    }
    assert!(
        !reserve_at(&client, backwards, at(-hours(2))).await,
        "a clock that moved back frees no send"
    );
    assert!(
        !reserve_at(&client, backwards, at(-hours(30))).await,
        "nor does one that moved back more than a day"
    );
    assert!(
        reserve_at(&client, backwards, at(3601)).await,
        "and the hour is over for the real clock"
    );

    // the row never holds more than the day's allowance, whatever is attempted
    let grow = "edge-grow@vezha.test";
    let mut longest = 0;
    for step in 0..400 {
        reserve_at(&client, grow, at(step * 17 * 60)).await;
        let n: i32 = client
            .query_one(
                "SELECT cardinality(sent_at) FROM email_verification_sends s \
                 WHERE s.address_hash = $1",
                &[&super::email_verify_address_key(grow)],
            )
            .await
            .expect("the row")
            .get(0);
        longest = longest.max(n);
    }
    assert!(
        longest <= super::EMAIL_VERIFY_SENDS_PER_ADDRESS_PER_DAY as i32,
        "the row held {longest} send times"
    );
}

/// QA: `insert_notification_channel` replaced eight hand-written INSERT variants (a `config_json`
/// or a `config` column, with or without `created_at` and `verified`). Every one of the eight table
/// shapes still takes a channel, stores its config, applies the per-user cap to Email channels only
/// (a table without `verified` has no verified channels, so every Email channel counts), and lets
/// other types through.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_table_shape_the_insert_has_always_accepted_still_takes_a_channel() {
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let client = raw_client(&db, "table-shapes").await;
    for (config_column, config_type) in [("config_json", "TEXT"), ("config", "JSONB")] {
        for has_created_at in [true, false] {
            for has_verified in [true, false] {
                let shape =
                    format!("{config_column} created_at={has_created_at} verified={has_verified}");
                let mut ddl = format!(
                    "DROP TABLE IF EXISTS notification_channels CASCADE; \
                     CREATE TABLE notification_channels (id UUID PRIMARY KEY, user_id UUID NOT NULL, \
                     type TEXT NOT NULL, {config_column} {config_type} NOT NULL"
                );
                if has_created_at {
                    ddl.push_str(", created_at TIMESTAMPTZ NOT NULL DEFAULT now()");
                }
                if has_verified {
                    ddl.push_str(", verified BOOLEAN NOT NULL DEFAULT FALSE");
                }
                ddl.push(')');
                client.batch_execute(&ddl).await.expect(&shape);
                let user = Uuid::new_v4();
                for n in 0..10 {
                    let outcome =
                        super::insert_notification_channel(&client, &email_channel_of(user, n))
                            .await
                            .map_err(|err| format!("{err:?}"));
                    assert!(
                        matches!(outcome, Ok(super::ChannelInsert::Created)),
                        "{shape}: email {n}"
                    );
                }
                let eleventh =
                    super::insert_notification_channel(&client, &email_channel_of(user, 10))
                        .await
                        .map_err(|err| format!("{err:?}"));
                assert!(
                    matches!(eleventh, Ok(super::ChannelInsert::CapReached)),
                    "{shape}: the eleventh"
                );
                let mut telegram = email_channel_of(user, 99);
                telegram.channel_type = "Telegram".to_string();
                telegram.config_json = r#"{"chat_id":1}"#.to_string();
                let outcome = super::insert_notification_channel(&client, &telegram)
                    .await
                    .map_err(|err| format!("{err:?}"));
                assert!(
                    matches!(outcome, Ok(super::ChannelInsert::Created)),
                    "{shape}: telegram"
                );
                let rows: i64 = client
                    .query_one("SELECT count(*) FROM notification_channels", &[])
                    .await
                    .expect(&shape)
                    .get(0);
                assert_eq!(rows, 11, "{shape}");
                let stored: String = client
                    .query_one(
                        &format!(
                            "SELECT {config_column}::text FROM notification_channels \
                             WHERE type = 'Telegram'"
                        ),
                        &[],
                    )
                    .await
                    .expect(&shape)
                    .get(0);
                assert!(stored.contains("chat_id"), "{shape}: {stored}");
            }
        }
    }
}

/// QA (VEZHA-117): the eight table shapes above have no `display_name` column, so they never took
/// the new column. The statement is built from a column list and numbered placeholders, and the
/// cap is the LAST placeholder: for every one of the sixteen shapes (the eight above, each with and
/// without `display_name`) a named Email channel is stored, the name lands in the column when
/// there is one (and a missing column is no error), the cap still turns the eleventh channel away
/// and a turned-away channel leaves no name (nor any row) behind.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_display_name_is_stored_in_every_table_shape_that_has_the_column() {
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let client = raw_client(&db, "table-shapes-name").await;
    for (config_column, config_type) in [("config_json", "TEXT"), ("config", "JSONB")] {
        for has_created_at in [true, false] {
            for has_verified in [true, false] {
                for has_display_name in [true, false] {
                    let shape = format!(
                        "{config_column} created_at={has_created_at} verified={has_verified} \
                         display_name={has_display_name}"
                    );
                    let mut ddl = format!(
                        "DROP TABLE IF EXISTS notification_channels CASCADE; \
                         CREATE TABLE notification_channels (id UUID PRIMARY KEY, \
                         user_id UUID NOT NULL, type TEXT NOT NULL, \
                         {config_column} {config_type} NOT NULL"
                    );
                    if has_created_at {
                        ddl.push_str(", created_at TIMESTAMPTZ NOT NULL DEFAULT now()");
                    }
                    if has_verified {
                        ddl.push_str(", verified BOOLEAN NOT NULL DEFAULT FALSE");
                    }
                    if has_display_name {
                        ddl.push_str(", display_name TEXT NULL");
                    }
                    ddl.push(')');
                    client.batch_execute(&ddl).await.expect(&shape);
                    let user = Uuid::new_v4();
                    for n in 0..10 {
                        let mut channel = email_channel_of(user, n);
                        channel.display_name = Some(format!("name-{n}"));
                        let outcome = super::insert_notification_channel(&client, &channel)
                            .await
                            .map_err(|err| format!("{err:?}"));
                        assert!(
                            matches!(outcome, Ok(super::ChannelInsert::Created)),
                            "{shape}: email {n}"
                        );
                        if has_display_name {
                            let stored: Option<String> = client
                                .query_one(
                                    "SELECT display_name FROM notification_channels WHERE id = $1",
                                    &[&channel.id],
                                )
                                .await
                                .expect(&shape)
                                .get(0);
                            assert_eq!(stored, channel.display_name, "{shape}: email {n}");
                        }
                    }
                    let mut eleventh = email_channel_of(user, 10);
                    eleventh.display_name = Some("name-turned-away".to_string());
                    let outcome = super::insert_notification_channel(&client, &eleventh)
                        .await
                        .map_err(|err| format!("{err:?}"));
                    assert!(
                        matches!(outcome, Ok(super::ChannelInsert::CapReached)),
                        "{shape}: the eleventh"
                    );
                    let rows: i64 = client
                        .query_one("SELECT count(*) FROM notification_channels", &[])
                        .await
                        .expect(&shape)
                        .get(0);
                    assert_eq!(rows, 10, "{shape}: the turned-away channel left no row");
                    if has_display_name {
                        let named: i64 = client
                            .query_one(
                                "SELECT count(*) FROM notification_channels \
                                 WHERE display_name = 'name-turned-away'",
                                &[],
                            )
                            .await
                            .expect(&shape)
                            .get(0);
                        assert_eq!(named, 0, "{shape}: the turned-away name was kept");
                    }
                }
            }
        }
    }
}

/// QA: the per-user cap counts the user's own unverified Email channels and nobody else's: ten
/// channels of one user at an address do not stop another user from adding a channel at the same
/// address (that is the per-ADDRESS cap's business), and one user at the cap does not stop another
/// who has none.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_per_user_cap_counts_only_the_users_own_channels_even_at_the_same_address() {
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let client = raw_client(&db, "cap-two-users").await;
    let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
    for (id, name) in [(first, "first"), (second, "second")] {
        client
            .execute(
                "INSERT INTO app_users (id, email, password, name, is_admin) \
                 VALUES ($1, $2, 'x', $3, false)",
                &[&id, &format!("{name}@vezha.test"), &name],
            )
            .await
            .expect("a user");
    }
    let same_address = |user: Uuid| {
        let mut channel = email_channel_of(user, 0);
        channel.config_json = r#"{"email":"shared@vezha.test"}"#.to_string();
        channel
    };
    for n in 0..10 {
        let outcome = super::insert_notification_channel(&client, &same_address(first))
            .await
            .map_err(|err| format!("{err:?}"));
        assert!(
            matches!(outcome, Ok(super::ChannelInsert::Created)),
            "first user, channel {n}"
        );
    }
    assert!(matches!(
        super::insert_notification_channel(&client, &same_address(first)).await,
        Ok(super::ChannelInsert::CapReached)
    ));
    for n in 0..10 {
        let outcome = super::insert_notification_channel(&client, &same_address(second))
            .await
            .map_err(|err| format!("{err:?}"));
        assert!(
            matches!(outcome, Ok(super::ChannelInsert::Created)),
            "second user, channel {n}: the first user's channels at the same address are not hers"
        );
    }
    assert!(matches!(
        super::insert_notification_channel(&client, &same_address(second)).await,
        Ok(super::ChannelInsert::CapReached)
    ));
}

/// QA: the REPAIR step of the per-user cap, forced. A slow trigger on the insert makes two creates
/// (two connections, as two replicas would be) both read nine channels before either has stored its
/// row, so the guard of the INSERT lets both through and only the recount afterwards can keep the user
/// at ten. It must take back its OWN new row (never an older channel of the user, which may be in use),
/// leave at most ten, and every answer must match the table: `Created` is a row that is there,
/// `CapReached` is a row that is not. (The 40-connection test cannot promise that the repair runs at
/// all: its statements are too short to overlap reliably.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_creates_that_both_pass_the_guard_are_repaired_by_taking_back_their_own_rows() {
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let admin = raw_client(&db, "repair-setup").await;
    let user = Uuid::new_v4();
    admin
        .execute(
            "INSERT INTO app_users (id, email, password, name, is_admin) \
             VALUES ($1, 'repair@vezha.test', 'x', 'repair', false)",
            &[&user],
        )
        .await
        .expect("a user");
    let mut old = Vec::new();
    for n in 0..9 {
        let channel = email_channel_of(user, n);
        old.push(channel.id);
        assert!(matches!(
            super::insert_notification_channel(&admin, &channel).await,
            Ok(super::ChannelInsert::Created)
        ));
    }
    admin
        .batch_execute(
            "CREATE TABLE qa_deleted (id UUID); \
             CREATE FUNCTION qa_slow() RETURNS trigger LANGUAGE plpgsql AS \
               $$ BEGIN PERFORM pg_sleep(0.5); RETURN NEW; END $$; \
             CREATE TRIGGER qa_slow BEFORE INSERT ON notification_channels \
               FOR EACH ROW WHEN (NEW.config_json LIKE '%slow%') EXECUTE FUNCTION qa_slow(); \
             CREATE FUNCTION qa_log_delete() RETURNS trigger LANGUAGE plpgsql AS \
               $$ BEGIN INSERT INTO qa_deleted VALUES (OLD.id); RETURN OLD; END $$; \
             CREATE TRIGGER qa_log_delete AFTER DELETE ON notification_channels \
               FOR EACH ROW EXECUTE FUNCTION qa_log_delete();",
        )
        .await
        .expect("the probes");

    let slow = |n: u32| {
        let mut channel = email_channel_of(user, 100 + n);
        channel.config_json = format!(r#"{{"email":"slow{n}@vezha.test"}}"#);
        channel
    };
    let (first, second) = (slow(1), slow(2));
    let (a, b) = (
        raw_client(&db, "repair-a").await,
        raw_client(&db, "repair-b").await,
    );
    let (ra, rb) = tokio::join!(
        super::insert_notification_channel(&a, &first),
        super::insert_notification_channel(&b, &second)
    );
    let created = |outcome: Result<super::ChannelInsert, super::ApiError>| {
        matches!(outcome, Ok(super::ChannelInsert::Created))
    };
    let (a_created, b_created) = (created(ra), created(rb));
    assert!(
        !(a_created && b_created),
        "the user would be left with eleven channels"
    );

    let rows: Vec<Uuid> = admin
        .query(
            "SELECT id FROM notification_channels WHERE type = 'Email' AND NOT verified",
            &[],
        )
        .await
        .expect("rows")
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert!(rows.len() <= 10, "{} unverified channels", rows.len());
    for id in &old {
        assert!(
            rows.contains(id),
            "an older channel of the user was taken back"
        );
    }
    assert_eq!(
        rows.contains(&first.id),
        a_created,
        "answer and row differ (first)"
    );
    assert_eq!(
        rows.contains(&second.id),
        b_created,
        "answer and row differ (second)"
    );
    let deleted: Vec<Uuid> = admin
        .query("SELECT id FROM qa_deleted", &[])
        .await
        .expect("deleted")
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert!(
        !deleted.is_empty(),
        "the race did not happen: the repair never ran"
    );
    assert!(
        deleted.iter().all(|id| *id == first.id || *id == second.id),
        "the repair took back a row that was not its own: {deleted:?}"
    );
}

/// QA: the lock decision INSIDE the lifetime statement, through the route. With one lifetime
/// attempt left and a fresh code (five per-code attempts), five guesses arrive at once: all of them
/// can pass the early read of the lock (nothing is locked yet) and all of them take a per-code
/// attempt, but exactly one gets the last lifetime attempt and is compared; the other four are
/// refused 429 `0x0006001B` by the statement, never compared, and the lock stands. (A planted
/// failure that let a statement-refused attempt through to the comparison survived every other test:
/// the early read hides the statement in all but a race.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn five_parallel_guesses_with_one_lifetime_attempt_left_compare_exactly_one() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    for round in 0..12 {
        run_sql(
            &built,
            "UPDATE notification_channels SET verify_failures = 24, verify_locked_until = NULL, \
             verified = false WHERE id = '{viewer_channel_id}'",
        )
        .await;
        rearm_viewer_code(&built).await;
        let guesses: Vec<String> = (0..5).map(|i| format!("{:06}", 200_000 + i)).collect();
        let answers = futures_util::future::join_all(
            guesses
                .iter()
                .map(|guess| verify_with(&built, Who::Viewer, VERIFY_OTP, guess)),
        )
        .await;
        let compared = answers.iter().filter(|a| is_refused_code(a)).count();
        let locked = answers.iter().filter(|a| is_channel_locked(a)).count();
        assert_eq!(
            (compared, locked),
            (1, 4),
            "round {round}: {:?}",
            answers.iter().map(|a| a.text()).collect::<Vec<_>>()
        );
        assert_eq!(viewer_channel_column(&built, "verify_failures").await, "25");
        assert_eq!(viewer_channel_column(&built, "verified").await, "false");
    }
}

/// QA: who can lock what. send-otp and verify-otp answer another user's channel with 404 (VEZHA-126: as
/// an unknown id; it was 403) before
/// anything is counted: a member can neither burn another member's lifetime attempts (lock the
/// channel) nor make the platform mail its address through the other member's channel.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn another_users_channel_can_neither_be_locked_nor_mailed() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    run_sql(
        &built,
        "INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES \
         ('email_verify', '{owner_unverified_channel_id}', '123456', NOW() + interval '10 minutes')",
    )
    .await;
    for i in 0..60 {
        let guess = format!("{:06}", 100_000 + i);
        let r = verify_with(&built, Who::Viewer, OWNER_VERIFY, &guess).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "guess {i}: {}", r.text());
    }
    let sent = send_to(&built, Who::Viewer, "{owner_unverified_channel_id}").await;
    assert_eq!(sent.status, StatusCode::NOT_FOUND, "{}", sent.text());
    assert_eq!(
        scalar(
            &built,
            "SELECT verify_failures::text || '/' || (verify_locked_until IS NULL)::text \
             FROM notification_channels WHERE id = '{owner_unverified_channel_id}'"
        )
        .await,
        "0/true",
        "nothing was counted or locked"
    );
    assert_eq!(attempts_of(&built, OWNER_CODE_ROW).await, "0");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM email_verification_sends"
        )
        .await,
        "0"
    );
    assert_eq!(mails(&built), 0);
    // and the owner is unaffected
    let owner = verify_with(&built, Who::Owner, OWNER_VERIFY, "123456").await;
    assert_eq!(owner.status, StatusCode::OK, "{}", owner.text());
}

// ---------------------------------------------------------------------------
// VEZHA-126: one ownership answer for the four routes that take a channel id
// ---------------------------------------------------------------------------

/// An id no channel has.
const NO_SUCH_CHANNEL: &str = "00000000-0000-0000-0000-000000000000";
/// The (unverified, Email) channel of the cluster Owner that every refusal below is aimed at.
const OWNERS_CHANNEL: &str = "{owner_unverified_channel_id}";

/// Every route of the inventory that takes a channel id: (name, method, path with `{id}`, body, the
/// route's own code for a channel it does not know).
const CHANNEL_ID_ROUTES: [(&str, &str, &str, Option<&str>, &str); 4] = [
    (
        "delete",
        "DELETE",
        "/api/notifications/channels/{id}",
        None,
        "0x00060005",
    ),
    (
        "display-name",
        "PUT",
        "/api/notifications/channels/{id}/display-name",
        Some(DISPLAY_NAME_BODY),
        "0x00060015",
    ),
    (
        "send-otp",
        "POST",
        "/api/notifications/channels/{id}/send-otp",
        None,
        "0x0006000B",
    ),
    (
        "verify-otp",
        "POST",
        "/api/notifications/channels/{id}/verify-otp",
        Some(r#"{"otp":"123456"}"#),
        "0x00060012",
    ),
];

/// Every caller that is not the owner of the channel: no token, the platform admin, the other
/// members of the owner's cluster (Admin, Manager, Viewer) and a user with no relation to it.
const NON_OWNERS: [(Option<Who>, &str); 6] = [
    (None, "anonymous"),
    (Some(Who::Admin), "platform admin"),
    (Some(Who::ClusterAdmin), "cluster Admin"),
    (Some(Who::Manager), "Manager"),
    (Some(Who::Viewer), "Viewer"),
    (Some(Who::Outsider), "outsider"),
];

/// Status, headers (name, value) and body bytes.
type FullAnswer = (StatusCode, Vec<(String, Vec<u8>)>, Vec<u8>);

/// Everything a caller can read from an answer: the status, every header (the date aside) and the
/// body bytes.
fn full_answer(response: &HttpResponse) -> FullAnswer {
    let mut headers: Vec<(String, Vec<u8>)> = response
        .headers
        .iter()
        .filter(|(name, _)| name.as_str() != "date")
        .map(|(name, value)| (name.as_str().to_string(), value.as_bytes().to_vec()))
        .collect();
    headers.sort();
    (response.status, headers, response.body.to_vec())
}

/// What a refused call must leave alone: the channels, their names, the stored codes, the failure
/// counts, the send log.
async fn channel_state(built: &Built) -> String {
    scalar(
        built,
        "SELECT (SELECT count(*) FROM notification_channels)::text || '/' || \
                (SELECT count(*) FROM notification_channels WHERE display_name IS NOT NULL)::text || '/' || \
                (SELECT count(*) FROM otps WHERE otp_type = 'email_verify')::text || '/' || \
                (SELECT coalesce(sum(verify_failures), 0) FROM notification_channels)::text || '/' || \
                (SELECT count(*) FROM email_verification_sends)::text",
    )
    .await
}

/// (VEZHA-126) Was: delete, send-otp and verify-otp answered a channel of someone else with 403
/// (a different code each) and display-name with 404, and only delete let the platform admin
/// through. Now a channel that exists but is not the caller's is answered, byte for byte (status,
/// headers, body), like an id no channel has, by every caller that is not its owner and on every
/// route that takes a channel id: there is no way to tell whether a channel id exists. The
/// anonymous caller is refused (401) first on both. A refusal stores and mails nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_channel_of_someone_else_is_answered_like_an_unknown_id_on_every_channel_route() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    let before = channel_state(&built).await;
    for (route, method, path, body, not_found) in CHANNEL_ID_ROUTES {
        for (who, label) in NON_OWNERS {
            // the platform admin's delete is the override, tested on its own below
            if route == "delete" && who == Some(Who::Admin) {
                continue;
            }
            let foreign = call(
                &built,
                who,
                method,
                &path.replace("{id}", OWNERS_CHANNEL),
                body,
            )
            .await;
            let unknown = call(
                &built,
                who,
                method,
                &path.replace("{id}", NO_SUCH_CHANNEL),
                body,
            )
            .await;
            assert_eq!(
                full_answer(&foreign),
                full_answer(&unknown),
                "{route} as {label}: someone else's channel and an unknown id are answered differently"
            );
            let expected = match who {
                None => (StatusCode::UNAUTHORIZED, "0x00010023"),
                Some(_) => (StatusCode::NOT_FOUND, not_found),
            };
            assert_eq!(
                (foreign.status, code_of(&foreign).as_deref()),
                (expected.0, Some(expected.1)),
                "{route} as {label}: {}",
                foreign.text()
            );
            if who.is_some() {
                assert_eq!(
                    foreign.json()["error"],
                    "channel not found",
                    "{route} as {label}"
                );
            }
        }
    }
    assert_eq!(
        channel_state(&built).await,
        before,
        "a refusal changed a channel, a code, a count or the send log"
    );
    assert_eq!(mails(&built), 0, "a refusal mailed something");
}

/// (VEZHA-126) The owner is answered as before on all four routes, and the platform admin keeps
/// the override of DELETE only: it deletes anybody's channel, still answers an unknown id 404
/// `0x00060005`, and a member who is not the owner does not delete it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_owner_is_answered_as_before_and_only_delete_keeps_the_platform_admin_override() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    // (the wrong code never starts with a 0: a mailed code is six digits from 100000)
    let owner_call = |name: &'static str, body: Option<&'static str>| {
        let (_, method, path, default_body, _) = *CHANNEL_ID_ROUTES
            .iter()
            .find(|route| route.0 == name)
            .unwrap();
        (
            method,
            path.replace("{id}", OWNERS_CHANNEL),
            body.or(default_body),
        )
    };

    let (method, path, body) = owner_call("display-name", None);
    let renamed = call(&built, Some(Who::Owner), method, &path, body).await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.text());
    assert_eq!(renamed.json()["displayName"], "Renamed");

    let (method, path, body) = owner_call("send-otp", None);
    let sent = call(&built, Some(Who::Owner), method, &path, body).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text());
    assert_eq!(mails(&built), 1);

    let (method, path, body) = owner_call("verify-otp", Some(r#"{"otp":"000000"}"#));
    let wrong = call(&built, Some(Who::Owner), method, &path, body).await;
    assert_eq!(
        (wrong.status, code_of(&wrong).as_deref()),
        (StatusCode::BAD_REQUEST, Some("0x00060014")),
        "{}",
        wrong.text()
    );

    let (method, path, body) = owner_call("delete", None);
    let deleted = call(&built, Some(Who::Owner), method, &path, body).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    const CHANNEL_ROWS: &str = "SELECT count(*)::text FROM notification_channels WHERE id = '{owner_unverified_channel_id}'";
    const CODE_ROWS: &str = "SELECT count(*)::text FROM otps WHERE otp_type = 'email_verify' \
                             AND subject_id = '{owner_unverified_channel_id}'";
    assert_eq!(scalar(&built, CHANNEL_ROWS).await, "0");
    assert_eq!(scalar(&built, CODE_ROWS).await, "0");

    // the platform admin on a fresh database: delete is the override, the rest is not
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    let (method, path, body) = owner_call("delete", None);
    let unknown_path = path.replace(OWNERS_CHANNEL, NO_SUCH_CHANNEL);
    let unknown = call(&built, Some(Who::Admin), method, &unknown_path, body).await;
    assert_eq!(
        (unknown.status, code_of(&unknown).as_deref()),
        (StatusCode::NOT_FOUND, Some("0x00060005")),
        "an unknown id is a 404 for the platform admin too"
    );
    let member = call(&built, Some(Who::Viewer), method, &path, body).await;
    assert_eq!(member.status, StatusCode::NOT_FOUND, "{}", member.text());
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM notification_channels").await,
        "7",
        "a member's delete removed nothing"
    );
    let admin = call(&built, Some(Who::Admin), method, &path, body).await;
    assert_eq!(admin.status, StatusCode::NO_CONTENT, "{}", admin.text());
    assert_eq!(scalar(&built, CHANNEL_ROWS).await, "0");
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM notification_channels").await,
        "6"
    );
}

/// (VEZHA-126) The development fallback without a database goes through the same helper: someone
/// else's channel answers like an unknown id (display-name 404 `0x00060016`, delete 404
/// `0x00060007`; the delete used to be 403 `0x00060008`), the platform admin still deletes
/// anybody's.
#[tokio::test]
async fn without_a_database_a_channel_of_someone_else_answers_like_an_unknown_id() {
    assert_clean_environment();
    let built = build_memory_app(Env::Plain, &TestDirs::create()).await;
    async fn call_as(
        built: &Built,
        who: Who,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> HttpResponse {
        let token = built.app.stub.mint(&token_spec(who, None));
        let mut request = TestRequest::new(method, path)
            .client_ip(&next_client_ip())
            .bearer(&token);
        if let Some(body) = body {
            request = request.json_body(body);
        }
        built.app.fetch(request).await
    }
    async fn create(built: &Built, who: Who) -> String {
        let created = call_as(
            built,
            who,
            "POST",
            "/api/notifications/channels",
            Some(EMAIL_CHANNEL_BODY),
        )
        .await;
        assert_eq!(created.status, StatusCode::OK, "{}", created.text());
        created.json()["id"].as_str().expect("an id").to_string()
    }
    let unknown_path = format!("/api/notifications/channels/{NO_SUCH_CHANNEL}");

    // a plain user's channel, as the platform admin
    let id = create(&built, Who::User).await;
    let path = format!("/api/notifications/channels/{id}");
    let foreign = call_as(
        &built,
        Who::Admin,
        "PUT",
        &format!("{path}/display-name"),
        Some(DISPLAY_NAME_BODY),
    )
    .await;
    let unknown = call_as(
        &built,
        Who::Admin,
        "PUT",
        &format!("{unknown_path}/display-name"),
        Some(DISPLAY_NAME_BODY),
    )
    .await;
    assert_eq!(full_answer(&foreign), full_answer(&unknown));
    assert_eq!(
        (foreign.status, code_of(&foreign).as_deref()),
        (StatusCode::NOT_FOUND, Some("0x00060016"))
    );
    let deleted = call_as(&built, Who::Admin, "DELETE", &path, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());

    // the platform admin's channel, as the plain user: delete is the unknown-id answer
    let id = create(&built, Who::Admin).await;
    let path = format!("/api/notifications/channels/{id}");
    let foreign = call_as(&built, Who::User, "DELETE", &path, None).await;
    let unknown = call_as(&built, Who::User, "DELETE", &unknown_path, None).await;
    assert_eq!(full_answer(&foreign), full_answer(&unknown));
    assert_eq!(
        (foreign.status, code_of(&foreign).as_deref()),
        (StatusCode::NOT_FOUND, Some("0x00060007"))
    );
    let listed = call_as(
        &built,
        Who::Admin,
        "GET",
        "/api/notifications/channels",
        None,
    )
    .await;
    assert_eq!(
        listed.json().as_array().map(Vec::len),
        Some(1),
        "the refused delete removed nothing: {}",
        listed.text()
    );
}

/// (VEZHA-126 QA) Two things the matrices of the ticket do not show, both on the merged tree
/// (the ownership answer sits before VEZHA-103's slot and VEZHA-201 / 235's caps in `send_channel_otp`):
///
/// 1. A BODY that is wrong does not tell a foreign channel from an unknown id either: the two are
///    answered byte for byte alike for every non-owner, whatever the body (the extractor of the two
///    routes that take one refuses a malformed body before authentication, for both ids alike; a
///    well-formed body gets the 404 of the route for both).
/// 2. A foreign send-otp takes nothing: not the channel's send slot (a slot held by the owner's own
///    request in flight does not turn the answer into the guard's 400 `0x0006000F`, which would be
///    an oracle), not the user's daily allowance, the address's, the platform's ceiling or the
///    per-source / per-domain budgets (35 refused sends are more than every cap), and mails nobody.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_foreign_channel_is_no_oracle_through_a_bad_body_a_held_slot_or_the_caps() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    let before = channel_state(&built).await;

    // 1. bodies
    let bodies = [
        r#"{"otp":5}"#,
        r#"{"displayName":5}"#,
        r#"{"otp""#,
        "[]",
        "null",
        r#""x""#,
        "",
        r#"{"otp":""}"#,
        r#"{"displayName":""}"#,
    ];
    for (route, method, path, _, not_found) in CHANNEL_ID_ROUTES {
        if route != "display-name" && route != "verify-otp" {
            continue;
        }
        for (who, label) in NON_OWNERS {
            for body in bodies {
                let foreign = call(
                    &built,
                    who,
                    method,
                    &path.replace("{id}", OWNERS_CHANNEL),
                    Some(body),
                )
                .await;
                let unknown = call(
                    &built,
                    who,
                    method,
                    &path.replace("{id}", NO_SUCH_CHANNEL),
                    Some(body),
                )
                .await;
                assert_eq!(
                    full_answer(&foreign),
                    full_answer(&unknown),
                    "{route} as {label} with body {body:?}: a foreign channel and an unknown id differ"
                );
                assert!(
                    foreign.status.is_client_error(),
                    "{route} as {label} with body {body:?}: {}",
                    foreign.text()
                );
                // a body the extractor accepts is answered by the route: the route's own 404
                let accepted = (route == "verify-otp" && body == r#"{"otp":""}"#)
                    || (route == "display-name" && body == r#"{"displayName":""}"#);
                if accepted && who.is_some() {
                    assert_eq!(
                        (foreign.status, code_of(&foreign).as_deref()),
                        (StatusCode::NOT_FOUND, Some(not_found)),
                        "{route} as {label} with body {body:?}"
                    );
                }
            }
        }
    }

    // 2. a foreign send takes no cap
    let guard = mail_guard(&built);
    let tracked_before = guard.tracked();
    let channel = fid(&built, "owner_unverified_channel_id");
    for n in 1..=35 {
        for who in [Who::Viewer, Who::Outsider, Who::Admin, Who::ClusterAdmin] {
            if n > 9 && who != Who::Viewer {
                continue;
            }
            let foreign = send_to(&built, who, "{owner_unverified_channel_id}").await;
            assert_eq!(
                (foreign.status, code_of(&foreign).as_deref()),
                (StatusCode::NOT_FOUND, Some("0x0006000B")),
                "send {n} as {who:?}: {}",
                foreign.text()
            );
        }
    }
    for user in [
        "owner_user_id",
        "user_id",
        "admin_user_id",
        "manager_user_id",
    ] {
        assert_eq!(per_user_sends(&built, user).await, "0", "{user}");
    }
    assert_eq!(mails_counted_by_the_ceiling(&built).await, "0");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM email_verification_sends"
        )
        .await,
        "0"
    );
    assert_eq!(
        guard.tracked(),
        tracked_before,
        "a source or a domain was counted"
    );
    for refusal in [Refusal::PerSource, Refusal::PerDomain, Refusal::Ceiling] {
        assert_eq!(guard.refused_count(refusal), 0, "{refusal:?}");
    }
    assert_eq!(mails(&built), 0, "a foreign send mailed somebody");
    assert_eq!(channel_state(&built).await, before);

    // 3. the slot: the owner's own request is in flight on the channel
    built
        .app
        .state
        .otp_sends_in_flight
        .lock()
        .unwrap()
        .insert(channel);
    let owner = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
    assert_eq!(
        (owner.status, code_of(&owner).as_deref()),
        (StatusCode::BAD_REQUEST, Some("0x0006000F")),
        "the premise: the slot is held and tells the owner so: {}",
        owner.text()
    );
    for who in [Who::Viewer, Who::Outsider, Who::Admin, Who::ClusterAdmin] {
        let foreign = send_to(&built, who, "{owner_unverified_channel_id}").await;
        let unknown = send_to(&built, who, NO_SUCH_CHANNEL).await;
        assert_eq!(
            full_answer(&foreign),
            full_answer(&unknown),
            "{who:?}: a held slot shows through the foreign answer"
        );
        assert_eq!(foreign.status, StatusCode::NOT_FOUND, "{who:?}");
    }
    assert!(
        built
            .app
            .state
            .otp_sends_in_flight
            .lock()
            .unwrap()
            .contains(&channel),
        "a foreign request gave the owner's slot back"
    );
    built
        .app
        .state
        .otp_sends_in_flight
        .lock()
        .unwrap()
        .remove(&channel);
    assert_eq!(mails(&built), 0);
    // nothing of it cost the owner, or the viewer, a mail
    let owner = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
    assert_eq!(owner.status, StatusCode::OK, "{}", owner.text());
    skip_resend_guard(&built, fid(&built, "viewer_channel_id")).await;
    let viewer = send_to(&built, Who::Viewer, "{viewer_channel_id}").await;
    assert_eq!(viewer.status, StatusCode::OK, "{}", viewer.text());
    assert_eq!(mails(&built), 2);
    assert_eq!(per_user_sends(&built, "owner_user_id").await, "1");
    assert_eq!(per_user_sends(&built, "user_id").await, "1");
}

/// (VEZHA-126 QA) The census the ticket's tests walk: the routes of the inventory that take a
/// notification channel id are exactly the four of `CHANNEL_ID_ROUTES` (a fifth one added later
/// fails here until it is added there, with its foreign-channel answer). Plain tier, no database.
#[test]
fn the_routes_that_take_a_channel_id_are_exactly_the_four_the_ownership_tests_walk() {
    let mut inventory: Vec<String> = super::characterization::inventory_routes()
        .into_iter()
        .filter(|(_, path)| path.contains("channel") && path.contains("/{"))
        .filter(|(_, path)| path.starts_with("/api/notifications/channels/{"))
        .map(|(method, path)| format!("{method} {}", path_shape_of(&path)))
        .collect();
    inventory.sort();
    let mut walked: Vec<String> = CHANNEL_ID_ROUTES
        .iter()
        .map(|(_, method, path, _, _)| format!("{method} {}", path_shape_of(path)))
        .collect();
    walked.sort();
    assert_eq!(inventory, walked);
    // and no other route names a channel in its path
    let others: Vec<String> = super::characterization::inventory_routes()
        .into_iter()
        .filter(|(_, path)| {
            path.contains("channel") && !path.starts_with("/api/notifications/channels")
        })
        .map(|(method, path)| format!("{method} {path}"))
        .collect();
    assert!(
        others.is_empty(),
        "another route names a channel: {others:?}"
    );
}

fn path_shape_of(path: &str) -> String {
    super::characterization::path_shape(path)
}

/// (VEZHA-126 QA) What the platform admin's delete of someone else's channel does besides removing
/// the row: it removes the stored verification code of that channel too (as the owner's delete does,
/// VEZHA-201), mails nobody, and writes no audit row (the delete has none for anybody, so there is
/// none to hide); and the refusal of a Viewer's delete of the same channel changes none of it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_platform_admin_delete_of_a_foreign_channel_removes_only_its_code() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    const CODE_ROWS: &str = "SELECT count(*)::text FROM otps WHERE otp_type = 'email_verify' \
                             AND subject_id = '{owner_unverified_channel_id}'";
    let sent = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text());
    assert_eq!(scalar(&built, CODE_ROWS).await, "1");
    let audit = "SELECT count(*)::text FROM audit_log";
    let audit_before = scalar(&built, audit).await;
    let other_codes = scalar(
        &built,
        "SELECT count(*)::text FROM otps WHERE otp_type = 'email_verify' \
         AND subject_id <> '{owner_unverified_channel_id}'",
    )
    .await;

    let refused = call(
        &built,
        Some(Who::Viewer),
        "DELETE",
        "/api/notifications/channels/{owner_unverified_channel_id}",
        None,
    )
    .await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND, "{}", refused.text());
    assert_eq!(
        scalar(&built, CODE_ROWS).await,
        "1",
        "a refusal removed the code"
    );

    let deleted = call(
        &built,
        Some(Who::Admin),
        "DELETE",
        "/api/notifications/channels/{owner_unverified_channel_id}",
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM notification_channels \
             WHERE id = '{owner_unverified_channel_id}'"
        )
        .await,
        "0"
    );
    assert_eq!(
        scalar(&built, CODE_ROWS).await,
        "0",
        "the foreign code stayed"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM otps WHERE otp_type = 'email_verify' \
             AND subject_id <> '{owner_unverified_channel_id}'"
        )
        .await,
        other_codes,
        "another channel's code went too"
    );
    assert_eq!(
        scalar(&built, audit).await,
        audit_before,
        "the delete wrote an audit row"
    );
    assert_eq!(mails(&built), 1, "the delete mailed somebody");
    // the answer for the same id now is the unknown-id answer, for the admin too
    let again = call(
        &built,
        Some(Who::Admin),
        "DELETE",
        "/api/notifications/channels/{owner_unverified_channel_id}",
        None,
    )
    .await;
    assert_eq!(
        (again.status, code_of(&again).as_deref()),
        (StatusCode::NOT_FOUND, Some("0x00060005"))
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_watch_path_of_4096_bytes_is_accepted_and_one_more_byte_is_not() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Nats(AgentReply::Json), &TestDirs::create()).await;
    let ok = format!(r#"{{"path":"/{}"}}"#, "a".repeat(4095));
    let long = format!(r#"{{"path":"/{}"}}"#, "a".repeat(4096));
    let accepted = call(&built, Some(Who::Owner), "POST", WATCHES, Some(&ok)).await;
    assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.text());
    let refused = call(&built, Some(Who::Owner), "POST", WATCHES, Some(&long)).await;
    assert_eq!(
        (refused.status, code_of(&refused).as_deref()),
        (StatusCode::BAD_REQUEST, Some("0x000D0041"))
    );
    assert_eq!(
        built
            .nats
            .as_ref()
            .unwrap()
            .published_on("vezha.cmd.")
            .len(),
        1,
        "only the accepted path reached the agent"
    );
}

/// Commands published to the agent over NATS so far (VEZHA-128).
fn agent_commands(built: &Built) -> Vec<serde_json::Value> {
    built
        .nats
        .as_ref()
        .expect("a NATS relay")
        .published_on("vezha.cmd.")
        .iter()
        .map(|p| p.json())
        .collect()
}

/// Audit rows of the integrity writes (VEZHA-128).
async fn integrity_audit_rows(built: &Built) -> String {
    scalar(
        built,
        "SELECT count(*)::text FROM audit_log WHERE action LIKE 'Integrity%'",
    )
    .await
}

fn diff_stamps(from: &str, to: &str) -> String {
    format!(r#"{{"fromTs":"{from}","toTs":"{to}"}}"#)
}

/// VEZHA-128: what the integrity proxies refuse BEFORE anything is published to the agent. Each
/// refused request answers 400 with its code, publishes no command and writes no audit row; the
/// neighbours that are valid still reach the agent, exactly as sent.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_integrity_proxies_refuse_malformed_input_and_publish_nothing() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Nats(AgentReply::Json), &TestDirs::create()).await;
    let watch_with = |path: &str, includes: &str, excludes: &str| -> String {
        format!(r#"{{"path":"{path}","includes":{includes},"excludes":{excludes}}}"#)
    };
    let diff_of = |watch_id: &str, suffix: &str| -> String {
        format!(
            "/api/clusters/{{cluster_id}}/servers/{{server_id}}/integrity/watches/{watch_id}/diff{suffix}"
        )
    };
    let report = "{report_id}";
    // (what is tried, method, path, body, the code of the 400)
    let mut refused: Vec<(String, &str, String, Option<String>, &str)> = Vec::new();
    // (a) the stamp is exactly what the agent writes
    for (label, from, to, code) in [
        (
            "letters only",
            "TTTTTTTTTTTTTTTT",
            "ZZZZZZZZZZZZZZZZ",
            "0x000D0045",
        ),
        ("digits only", "2026042200000000", "baseline", "0x000D0045"),
        (
            "Z where the T goes",
            "20260422Z040000T",
            "baseline",
            "0x000D0045",
        ),
        (
            "lower-case t and z",
            "baseline",
            "20260422t040000z",
            "0x000D0045",
        ),
        ("month 13", "20261301T040000Z", "baseline", "0x000D0045"),
        ("month 00", "baseline", "20260001T040000Z", "0x000D0045"),
        (
            "day 31 of April",
            "20260431T040000Z",
            "baseline",
            "0x000D0045",
        ),
        (
            "29 February of a common year",
            "20260229T040000Z",
            "baseline",
            "0x000D0045",
        ),
        ("hour 24", "20260422T240000Z", "baseline", "0x000D0045"),
        ("minute 60", "baseline", "20260422T046000Z", "0x000D0045"),
        ("second 60", "baseline", "20260422T040060Z", "0x000D0045"),
        (
            "a newline at the end",
            "20260422T040000\\n",
            "baseline",
            "0x000D0045",
        ),
        ("a date only", "2026-04-22", "baseline", "0x000D0044"),
        (
            "one character too many",
            "baseline",
            "20260422T040000ZZ",
            "0x000D0044",
        ),
    ] {
        refused.push((
            format!("stamp: {label}"),
            "POST",
            diff_of("{watch_id}", ""),
            Some(diff_stamps(from, to)),
            code,
        ));
    }
    // (b) the filesystem root, however it is written, on create and on update
    for root in [
        "/",
        "//",
        "///",
        "/./",
        "/.",
        "/..",
        "/a/..",
        "/etc/../..",
        "//a//..//",
    ] {
        let body = watch_with(root, "[]", "[]");
        refused.push((
            format!("create root {root}"),
            "POST",
            WATCHES.to_string(),
            Some(body.clone()),
            "0x000D0048",
        ));
        refused.push((
            format!("update root {root}"),
            "PUT",
            WATCH.to_string(),
            Some(body),
            "0x000D0048",
        ));
    }
    // (c) the watch id of the diff routes
    let too_long = "a".repeat(65);
    for (label, watch_id, code) in [
        ("a space", "a%20b", "0x000D0036"),
        ("a dot", "a.b", "0x000D0036"),
        ("an encoded slash", "..%2F..%2Fetc", "0x000D0036"),
        ("an encoded NUL", "a%00b", "0x000D0036"),
        ("an encoded newline", "a%0Ab", "0x000D0036"),
        ("65 characters", too_long.as_str(), "0x000D0035"),
    ] {
        refused.push((
            format!("diff start, watch id: {label}"),
            "POST",
            diff_of(watch_id, ""),
            Some(DIFF_BODY.to_string()),
            code,
        ));
        refused.push((
            format!("diff status, watch id: {label}"),
            "GET",
            diff_of(watch_id, &format!("/{report}")),
            None,
            code,
        ));
        refused.push((
            format!("diff fetch, watch id: {label}"),
            "GET",
            diff_of(watch_id, &format!("/{report}/chunk")),
            None,
            code,
        ));
        refused.push((
            format!("diff delete, watch id: {label}"),
            "DELETE",
            diff_of(watch_id, &format!("/{report}")),
            None,
            code,
        ));
    }
    // (d) a pattern is one pattern: no control character in it
    for (label, includes, excludes, code) in [
        ("newline in an exclude", "[]", r#"["a\nb"]"#, "0x000D0049"),
        ("newline in an include", r#"["a\nb"]"#, "[]", "0x000D0049"),
        (
            "newline at the end",
            r#"["**/*.conf\n"]"#,
            "[]",
            "0x000D0049",
        ),
        (
            "newline at the start",
            "[]",
            r#"["\nsecret/**"]"#,
            "0x000D0049",
        ),
        ("CR LF", r#"["a\r\nb"]"#, "[]", "0x000D0049"),
        ("CR", "[]", r#"["a\rb"]"#, "0x000D0049"),
        ("tab", r#"["a\tb"]"#, "[]", "0x000D0049"),
        ("escape", "[]", r#"["a\u001bb"]"#, "0x000D0049"),
        ("DEL", r#"["a\u007f"]"#, "[]", "0x000D0049"),
        ("C1 control", "[]", r#"["a\u0085b"]"#, "0x000D0049"),
        (
            "the bad one after a good one",
            r#"["**/*.conf","a\nb"]"#,
            "[]",
            "0x000D0049",
        ),
        (
            "NUL (its own answer)",
            r#"["a\u0000b"]"#,
            "[]",
            "0x000D0046",
        ),
    ] {
        let body = watch_with("/etc", includes, excludes);
        refused.push((
            format!("create pattern: {label}"),
            "POST",
            WATCHES.to_string(),
            Some(body.clone()),
            code,
        ));
        refused.push((
            format!("update pattern: {label}"),
            "PUT",
            WATCH.to_string(),
            Some(body),
            code,
        ));
    }
    let audit_before = integrity_audit_rows(&built).await;
    for (label, method, path, body, code) in &refused {
        let response = call(&built, Some(Who::Owner), method, path, body.as_deref()).await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::BAD_REQUEST, Some(*code)),
            "{label}: {}",
            response.text()
        );
    }
    assert_eq!(refused.len(), 80, "the table changed size");
    assert!(
        agent_commands(&built).is_empty(),
        "a refused request reached the agent: {:?}",
        agent_commands(&built)
    );
    assert_eq!(
        integrity_audit_rows(&built).await,
        audit_before,
        "a refused request left an audit row"
    );

    // the neighbours that are valid are unchanged: relayed, as written, one command each
    let valid_stamps = [
        ("baseline", "baseline"),
        ("20260422T040000Z", "20260422T235959Z"),
        ("20240229T000000Z", "99991231T235959Z"),
    ];
    for (from, to) in valid_stamps {
        let response = call(
            &built,
            Some(Who::Owner),
            "POST",
            &diff_of("{watch_id}", ""),
            Some(&diff_stamps(from, to)),
        )
        .await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{from} {to}: {}",
            response.text()
        );
        let sent = agent_commands(&built).pop().unwrap();
        assert_eq!(sent["command_type"], 29);
        assert_eq!(sent["params"]["from_ts"], from);
        assert_eq!(sent["params"]["to_ts"], to);
    }
    for root in [
        "/etc",
        "/etc/",
        "//etc",
        "/./etc",
        "/etc/../var",
        "/a",
        "/..a",
        "/var/www/html",
    ] {
        let response = call(
            &built,
            Some(Who::Owner),
            "POST",
            WATCHES,
            Some(&watch_with(root, "[]", "[]")),
        )
        .await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{root}: {}",
            response.text()
        );
        let sent = agent_commands(&built).pop().unwrap();
        assert_eq!(
            sent["params"]["path"], root,
            "the root is passed on as written"
        );
    }
    let response = call(
        &built,
        Some(Who::Owner),
        "POST",
        WATCHES,
        Some(&watch_with(
            "/etc",
            r#"["**/*.conf","a b","{x,y}/*.js","日本語/*.txt","!keep"]"#,
            r#"["*.bak","cache/**"]"#,
        )),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let sent = agent_commands(&built).pop().unwrap();
    assert_eq!(
        sent["params"]["includes"],
        "**/*.conf\na b\n{x,y}/*.js\n日本語/*.txt\n!keep"
    );
    assert_eq!(sent["params"]["excludes"], "*.bak\ncache/**");
    for (method, suffix, command) in [
        ("GET", format!("/{report}"), 30),
        ("GET", format!("/{report}/chunk"), 31),
        ("DELETE", format!("/{report}"), 32),
    ] {
        let response = call(
            &built,
            Some(Who::Owner),
            method,
            &diff_of("{watch_id}", &suffix),
            None,
        )
        .await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{method} {suffix}: {}",
            response.text()
        );
        assert_eq!(
            agent_commands(&built).pop().unwrap()["command_type"],
            command
        );
    }
    assert_eq!(
        agent_commands(&built).len(),
        valid_stamps.len() + 8 + 1 + 3,
        "one command per accepted request, none for a refused one"
    );
}

/// One row of the gate-order test (VEZHA-128): method, malformed path, malformed body, valid path,
/// valid body, and the roles that are turned away.
type OrderRow = (
    &'static str,
    String,
    Option<&'static str>,
    String,
    Option<&'static str>,
    Vec<Who>,
);

/// VEZHA-128: the order of the gates did not move. Whatever the input is, an anonymous caller
/// gets the 401, a Viewer the 403 of the role gate, and a server without a Total licence the 403
/// of the licence gate; the answer for a malformed request is the answer of the valid one, and
/// nothing is published or audited.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_integrity_input_checks_run_after_the_authentication_the_role_and_the_licence_gates() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Nats(AgentReply::Json), &TestDirs::create()).await;
    let bad_watch = "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/a%20b";
    // (method, malformed path, malformed body, valid path, valid body, who is turned away)
    let rows: Vec<OrderRow> = vec![
        (
            "POST",
            WATCHES.to_string(),
            Some(r#"{"path":"/"}"#),
            WATCHES.to_string(),
            Some(WATCH_BODY),
            vec![Who::Viewer],
        ),
        (
            "POST",
            WATCHES.to_string(),
            Some(r#"{"path":"/etc","excludes":["a\nb"]}"#),
            WATCHES.to_string(),
            Some(WATCH_BODY),
            vec![Who::Viewer],
        ),
        (
            "PUT",
            WATCH.to_string(),
            Some(r#"{"path":"/a/.."}"#),
            WATCH.to_string(),
            Some(WATCH_BODY),
            vec![Who::Viewer, Who::Manager],
        ),
        (
            "POST",
            DIFF.to_string(),
            Some(r#"{"fromTs":"TTTTTTTTTTTTTTTT","toTs":"baseline"}"#),
            DIFF.to_string(),
            Some(DIFF_BODY),
            vec![Who::Viewer],
        ),
        (
            "GET",
            format!("{bad_watch}/diff/{{report_id}}"),
            None,
            DIFF_REPORT.to_string(),
            None,
            vec![Who::Viewer],
        ),
        (
            "GET",
            format!("{bad_watch}/diff/{{report_id}}/chunk"),
            None,
            DIFF_CHUNK.to_string(),
            None,
            vec![Who::Viewer],
        ),
        (
            "DELETE",
            format!("{bad_watch}/diff/{{report_id}}"),
            None,
            DIFF_REPORT.to_string(),
            None,
            vec![Who::Viewer],
        ),
    ];
    let audit_before = integrity_audit_rows(&built).await;
    for (method, bad_path, bad_body, good_path, good_body, turned_away) in &rows {
        let outcome = |response: &HttpResponse| (response.status, code_of(response));
        // anonymous: 401 whatever the input
        let bad = call(&built, None, method, bad_path, *bad_body).await;
        let good = call(&built, None, method, good_path, *good_body).await;
        assert_eq!(
            outcome(&bad),
            outcome(&good),
            "anonymous {method} {bad_path}"
        );
        assert_eq!(bad.status, StatusCode::UNAUTHORIZED, "{}", bad.text());
        // the roles that are turned away: the role gate answers, not the validation
        for who in turned_away {
            let bad = call(&built, Some(*who), method, bad_path, *bad_body).await;
            let good = call(&built, Some(*who), method, good_path, *good_body).await;
            assert_eq!(outcome(&bad), outcome(&good), "{who:?} {method} {bad_path}");
            assert_eq!(bad.status, StatusCode::FORBIDDEN, "{who:?}: {}", bad.text());
        }
        // a server without a Total licence: the licence gate answers, not the validation
        let on_db_server = |path: &str| path.replace("{server_id}", "{db_server_id}");
        let bad = call(
            &built,
            Some(Who::Owner),
            method,
            &on_db_server(bad_path),
            *bad_body,
        )
        .await;
        let good = call(
            &built,
            Some(Who::Owner),
            method,
            &on_db_server(good_path),
            *good_body,
        )
        .await;
        assert_eq!(
            outcome(&bad),
            outcome(&good),
            "no licence {method} {bad_path}"
        );
        assert_eq!(
            (bad.status, code_of(&bad).as_deref()),
            (StatusCode::FORBIDDEN, Some("0x000D0032")),
            "{}",
            bad.text()
        );
    }
    assert!(
        agent_commands(&built).is_empty(),
        "a refused request reached the agent: {:?}",
        agent_commands(&built)
    );
    assert_eq!(integrity_audit_rows(&built).await, audit_before);
}

/// VEZHA-128 QA: sends every body to create, to update and (as a Viewer) to create again, and
/// checks that the Owner's answers are the 400 with the code of the row, the Viewer's the 403 of
/// the role gate (it comes first), and that nothing reached the agent or the audit log.
async fn refuse_integrity_bodies_and_publish_nothing(rows: &[(String, String, &str)]) {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Nats(AgentReply::Json), &TestDirs::create()).await;
    let audit_before = integrity_audit_rows(&built).await;
    for (label, body, code) in rows {
        for (method, path) in [("POST", WATCHES), ("PUT", WATCH)] {
            let response = call(&built, Some(Who::Owner), method, path, Some(body.as_str())).await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::BAD_REQUEST, Some(*code)),
                "{method} {label}: {}",
                response.text()
            );
        }
        let response = call(
            &built,
            Some(Who::Viewer),
            "POST",
            WATCHES,
            Some(body.as_str()),
        )
        .await;
        assert_eq!(response.status, StatusCode::FORBIDDEN, "{label}");
    }
    assert!(
        agent_commands(&built).is_empty(),
        "a refused request reached the agent: {:?}",
        agent_commands(&built)
    );
    assert_eq!(integrity_audit_rows(&built).await, audit_before);
}

/// VEZHA-128 QA: the root of a Windows drive is refused like `/`, in every spelling (the agent
/// also runs on Windows, where `C:\` is an absolute watch root); a drive path that is not a root
/// still reaches the agent exactly as written.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_integrity_proxies_refuse_the_root_of_a_windows_drive_and_publish_nothing() {
    let rows: Vec<(String, String, &str)> = [
        r"C:\\",
        r"c:\\",
        "C:/",
        "c:/",
        r"Z:\\",
        r"C:\\\\",
        "C://",
        r"C:\\.",
        r"C:\\..",
        r"C:\\a\\..",
        "C:/a/../",
        r"C:\\Windows\\..\\..",
    ]
    .iter()
    .map(|root| {
        (
            format!("drive root {root}"),
            format!(r#"{{"path":"{root}"}}"#),
            "0x000D0048",
        )
    })
    .collect();
    assert_eq!(rows.len(), 12, "the table changed size");
    refuse_integrity_bodies_and_publish_nothing(&rows).await;

    // the neighbours of a root are not roots: relayed as written
    let built = build_database_app(&SUITE, Env::Nats(AgentReply::Json), &TestDirs::create()).await;
    for (body, sent_path) in [
        (r#"{"path":"C:\\inetpub"}"#, r"C:\inetpub"),
        (r#"{"path":"c:/data/"}"#, "c:/data/"),
        (r#"{"path":"C:\\a\\..\\b"}"#, r"C:\a\..\b"),
        (r#"{"path":"C:\\a\\b\\.."}"#, r"C:\a\b\.."),
    ] {
        let response = call(&built, Some(Who::Owner), "POST", WATCHES, Some(body)).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{body}: {}",
            response.text()
        );
        let commands = agent_commands(&built);
        assert_eq!(commands.last().unwrap()["params"]["path"], sent_path);
    }
}

/// VEZHA-128 QA: a path holding any control character is refused with the code a NUL or a newline
/// always had (`0x000D0042`), nothing is published.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_integrity_proxies_refuse_a_control_character_in_the_path_and_publish_nothing() {
    let rows: Vec<(String, String, &str)> = [
        ("a tab", r"/etc\tx"),
        ("a carriage return", r"/etc\rx"),
        ("an escape", r"/etc\u001bx"),
        ("a DEL", r"/etc\u007fx"),
        ("a C1 control", r"/etc\u0085x"),
        ("a newline (as before)", r"/etc\nx"),
        ("a NUL (as before)", r"/etc\u0000x"),
        ("a tab in a drive path", r"C:\\inetpub\tx"),
    ]
    .iter()
    .map(|(label, path)| {
        (
            format!("path with {label}"),
            format!(r#"{{"path":"{path}"}}"#),
            "0x000D0042",
        )
    })
    .collect();
    assert_eq!(rows.len(), 8, "the table changed size");
    refuse_integrity_bodies_and_publish_nothing(&rows).await;
}

/// VEZHA-128 QA: a display name holding a control character is refused (`0x000D004A`), nothing
/// is published; a plain name (blanks, accents, CJK, empty) is relayed as written.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_integrity_proxies_refuse_a_control_character_in_the_name_and_publish_nothing() {
    let rows: Vec<(String, String, &str)> = [
        ("a newline", r"a\nb"),
        ("a carriage return", r"a\rb"),
        ("a tab", r"a\tb"),
        ("a NUL", r"a\u0000b"),
        ("an escape", r"\u001b[31mred"),
        ("a DEL", r"a\u007f"),
        ("a C1 control", r"a\u0085b"),
        ("a newline at the end", r"web\n"),
    ]
    .iter()
    .map(|(label, name)| {
        (
            format!("name with {label}"),
            format!(r#"{{"path":"/etc","name":"{name}"}}"#),
            "0x000D004A",
        )
    })
    .collect();
    assert_eq!(rows.len(), 8, "the table changed size");
    refuse_integrity_bodies_and_publish_nothing(&rows).await;

    let built = build_database_app(&SUITE, Env::Nats(AgentReply::Json), &TestDirs::create()).await;
    for (body, name) in [
        (
            r#"{"path":"/etc","name":"Web server ünï 日本語 - 1"}"#,
            "Web server ünï 日本語 - 1",
        ),
        (r#"{"path":"/etc","name":""}"#, ""),
        (r#"{"path":"/etc"}"#, ""),
        (r#"{"path":"/etc","name":null}"#, ""),
    ] {
        let response = call(&built, Some(Who::Owner), "POST", WATCHES, Some(body)).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{body}: {}",
            response.text()
        );
        let commands = agent_commands(&built);
        assert_eq!(commands.last().unwrap()["params"]["name"], name, "{body}");
    }
}

/// VEZHA-215: a favourite stored before the fix may hold a FULL command line (the page used to
/// save `cmdline || exe || name`); the list is read by every member. Owner, Admin and platform
/// admin see the pattern as stored, a Manager and a Viewer its executable only; plain names,
/// titles without arguments, the ids and the other fields are untouched for everyone.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_favourite_stored_with_a_command_line_is_shown_whole_to_admins_and_as_its_executable_to_the_rest()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(
        &built,
        "INSERT INTO process_favorites (id, user_id, cluster_id, cmdline_pattern, display_name, created_at) VALUES
           ('00000000-0000-0000-0000-0000000f0001', '{owner_user_id}', '{cluster_id}',
            '/usr/local/bin/backup --password=S3CR3T-FAVOURITE', 'backup', NOW()),
           ('00000000-0000-0000-0000-0000000f0002', '{owner_user_id}', '{cluster_id}',
            'mysql -u root -pS3CR3T-FAVOURITE', 'mysql', NOW()),
           ('00000000-0000-0000-0000-0000000f0003', '{owner_user_id}', '{cluster_id}',
            'java -jar app.jar', 'java', NOW());",
    )
    .await;
    let patterns = |body: &serde_json::Value| -> Vec<(String, String)> {
        body.as_array()
            .expect("an array")
            .iter()
            .map(|f| {
                (
                    f["id"].as_str().unwrap().to_string(),
                    f["cmdlinePattern"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    };
    for (who, full) in [
        (Who::Viewer, false),
        (Who::Manager, false),
        (Who::ClusterAdmin, true),
        (Who::Owner, true),
        (Who::Admin, true),
    ] {
        let response = call(&built, Some(who), "GET", FAVORITES, None).await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text());
        let body = response.json();
        let listed = patterns(&body);
        assert_eq!(listed.len(), 5, "{who:?}: no entry is dropped: {listed:?}");
        let pattern_of = |suffix: &str| {
            listed
                .iter()
                .find(|(id, _)| id.ends_with(suffix))
                .unwrap_or_else(|| panic!("{who:?}: no favourite {suffix}: {listed:?}"))
                .1
                .as_str()
        };
        let (backup, mysql, java) = if full {
            (
                "/usr/local/bin/backup --password=S3CR3T-FAVOURITE",
                "mysql -u root -pS3CR3T-FAVOURITE",
                "java -jar app.jar",
            )
        } else {
            ("/usr/local/bin/backup", "mysql", "java")
        };
        assert_eq!(pattern_of("0f0001"), backup, "{who:?}");
        assert_eq!(pattern_of("0f0002"), mysql, "{who:?}");
        assert_eq!(pattern_of("0f0003"), java, "{who:?}");
        assert_eq!(
            response.text().contains("S3CR3T-FAVOURITE"),
            full,
            "{who:?}: {}",
            response.text()
        );
        // what is not a command line with arguments is shown as stored, to everyone
        let names: Vec<&str> = listed.iter().map(|(_, p)| p.as_str()).collect();
        assert!(
            names.contains(&"nginx: master") && names.contains(&"postgres"),
            "{who:?}: {names:?}"
        );
        for favorite in body.as_array().unwrap() {
            for key in ["id", "userId", "clusterId", "displayName", "createdAt"] {
                assert!(favorite[key].is_string(), "{who:?}: {key} in {favorite}");
            }
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_page_number_near_the_i64_limit_is_an_empty_page_not_an_overflow() {
    // VEZHA-130: `(page - 1) * page_size` used to overflow for `page=9223372036854775807&pageSize=2`
    // (a panic in a debug build, a negative OFFSET and a 500 in a release build). The offset now
    // saturates, so the page is simply past the end: 200, no items, the totals of page one. The
    // three roles take three different SQL branches, each with its own OFFSET.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for who in [Who::Owner, Who::Manager, Who::Viewer] {
        let first = call(
            &built,
            Some(who),
            "GET",
            "/api/clusters/{cluster_id}/incidents",
            None,
        )
        .await;
        assert_eq!(first.status, StatusCode::OK, "{who:?}: {}", first.text());
        // (requested pageSize, page size served): 0 and 100000 are clamped, 1 and 2 fit
        for (asked, served) in [("1", 1), ("2", 2), ("100", 100), ("100000", 100), ("0", 1)] {
            let path = format!(
                "/api/clusters/{{cluster_id}}/incidents?page=9223372036854775807&pageSize={asked}"
            );
            let response = call(&built, Some(who), "GET", &path, None).await;
            assert_eq!(
                response.status,
                StatusCode::OK,
                "{who:?} {path}: {}",
                response.text()
            );
            let body = response.json();
            assert_eq!(body["items"], serde_json::json!([]), "{who:?} {path}");
            assert_eq!(body["page"].as_i64(), Some(i64::MAX), "{who:?} {path}");
            assert_eq!(body["pageSize"].as_i64(), Some(served), "{who:?} {path}");
            assert_eq!(body["total"], first.json()["total"], "{who:?} {path}");
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_incident_pages_add_up_and_a_page_that_wrapped_before_is_empty() {
    // VEZHA-130 QA. The three role branches each have their own LIMIT / OFFSET: walking the pages
    // of every size must visit every row the role sees exactly once (an off-by-one in the offset
    // loses or repeats a row), a page or size below 1 is page 1 / size 1, and what the query
    // extractor cannot read is a 400 and never reaches the window. On a release build of the base
    // 0e64e03 `page=4611686018427387905&pageSize=100` wrapped to offset 0 and answered the FIRST
    // page instead of an empty one (observed on the real binary), `pageSize=2` answered a 500.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let ids = |response: &HttpResponse| -> Vec<String> {
        response.json()["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|item| item["id"].as_str().expect("an id").to_string())
            .collect()
    };
    for who in [Who::Owner, Who::Manager, Who::Viewer] {
        let list = |query: &str| {
            let path = format!("/api/clusters/{{cluster_id}}/incidents?{query}");
            let built = &built;
            async move { call(built, Some(who), "GET", &path, None).await }
        };
        let all = list("page=1&pageSize=100").await;
        assert_eq!(all.status, StatusCode::OK, "{who:?}: {}", all.text());
        let total = all.json()["total"].as_i64().expect("a total") as usize;
        let mut everything = ids(&all);
        everything.sort();
        assert_eq!(
            everything.len(),
            total,
            "{who:?}: one page of 100 holds them all"
        );
        assert!(
            total >= 1 || !matches!(who, Who::Owner),
            "the owner sees the fixture incidents"
        );

        for size in [1usize, 2, 3] {
            let mut seen = Vec::new();
            let pages = total.div_ceil(size);
            for page in 1..=pages + 2 {
                let response = list(&format!("page={page}&pageSize={size}")).await;
                assert_eq!(response.status, StatusCode::OK, "{who:?} {page}/{size}");
                let body = response.json();
                assert_eq!(body["page"].as_u64(), Some(page as u64));
                assert_eq!(body["pageSize"].as_u64(), Some(size as u64));
                assert_eq!(body["total"].as_u64(), Some(total as u64));
                let on_page = ids(&response);
                if page <= pages {
                    let expected = if page < pages {
                        size
                    } else {
                        total - size * (pages - 1)
                    };
                    assert_eq!(
                        on_page.len(),
                        expected,
                        "{who:?} page {page} of size {size}"
                    );
                } else {
                    assert!(on_page.is_empty(), "{who:?} page {page} is past the end");
                }
                seen.extend(on_page);
            }
            seen.sort();
            assert_eq!(
                seen, everything,
                "{who:?} size {size}: every row once, none lost"
            );
        }

        // a page or a size below 1 is page 1 / size 1, as in range
        let first = list("page=1&pageSize=2").await;
        for query in [
            "page=0&pageSize=2",
            "page=-1&pageSize=2",
            "page=-9223372036854775808&pageSize=2",
        ] {
            let response = list(query).await;
            assert_eq!(response.status, StatusCode::OK, "{who:?} {query}");
            assert_eq!(response.json()["page"].as_i64(), Some(1), "{who:?} {query}");
            assert_eq!(ids(&response), ids(&first), "{who:?} {query}");
        }
        let one = list("pageSize=0").await;
        assert_eq!(one.json()["pageSize"].as_i64(), Some(1), "{who:?}");
        assert_eq!(ids(&one).len(), 1, "{who:?}");

        // the first page that overflows for size 2 and the pages the base wrapped to a small offset
        for query in [
            "page=4611686018427387904&pageSize=2",
            "page=4611686018427387905&pageSize=2",
            "page=4611686018427387905&pageSize=100",
            "page=4294967296&pageSize=100",
        ] {
            let response = list(query).await;
            assert_eq!(
                response.status,
                StatusCode::OK,
                "{who:?} {query}: {}",
                response.text()
            );
            assert!(ids(&response).is_empty(), "{who:?} {query} is past the end");
            assert_eq!(
                response.json()["total"].as_u64(),
                Some(total as u64),
                "{who:?} {query}"
            );
        }

        // not readable as an i64: refused by the extractor
        for query in [
            "page=9223372036854775808",
            "page=18446744073709551615",
            "pageSize=9223372036854775808",
            "page=abc",
            "page=1.5",
            "page=1&page=2",
        ] {
            let response = list(query).await;
            assert_eq!(response.status, StatusCode::BAD_REQUEST, "{who:?} {query}");
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_link_token_from_the_route_is_redeemed_by_the_poller_into_a_verified_channel() {
    use super::telegram_stub::TelegramStub;

    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let link = call(&built, Some(Who::Viewer), "POST", TELEGRAM_LINK, None).await;
    assert_eq!(link.status, StatusCode::OK, "{}", link.text());
    let token = link.json()["token"].as_str().expect("a token").to_string();
    // the token is valid for fifteen minutes from now (a minute either way would show)
    assert_eq!(
        scalar(
            &built,
            "SELECT (expires_at - now() > interval '14 minutes 50 seconds' \
             AND expires_at - now() <= interval '15 minutes')::text FROM telegram_link_tokens"
        )
        .await,
        "true"
    );

    let bot = TelegramStub::start().await;
    bot.push_update(serde_json::json!({
        "update_id": 7, "message": {"text": format!("/link {token}"), "chat": {"id": 4711}}
    }));
    let pool = super::PgPool::new(built.app.db.as_ref().unwrap().url(), "link-poller")
        .await
        .expect("pool");
    let poller = tokio::spawn(super::notify::telegram_poll(pool, Some(bot.token.clone())));
    // the second long poll is sent after the first update was handled
    super::alert_pipeline::wait_until("the poller to reach its second poll", || {
        bot.calls_of("getUpdates").len() >= 2
    })
    .await;
    poller.abort();

    let list = call(&built, Some(Who::Viewer), "GET", CHANNELS, None).await;
    let channels = list.json();
    let telegram: Vec<&serde_json::Value> = channels
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["type"] == "Telegram")
        .collect();
    assert_eq!(telegram.len(), 1, "{channels}");
    assert_eq!(telegram[0]["verified"], true);
    assert_eq!(telegram[0]["configJson"], r#"{"chat_id":4711}"#);
    // the token is spent
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM telegram_link_tokens WHERE used_at IS NOT NULL"
        )
        .await,
        "1"
    );
}

/// The whole life of an incident on the PRODUCTION code path: a rule made
/// through the API, telemetry played into the real evaluator worker (NATS and
/// Redis stubs), the incident read through the API, acknowledged through the
/// API, and auto-resolved by the evaluator when the metric returns to normal.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_incident_starts_is_acknowledged_and_resolves_on_the_production_code_path() {
    use super::alert_pipeline::{Pipeline, wait_for};

    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    let web = built.fixture.as_ref().unwrap().id("server_id");
    let cluster = built.fixture.as_ref().unwrap().id("cluster_id");
    // the fixture's own incidents of web-01 would be auto-resolved by its
    // first telemetry message (see the evaluator tests); start from a clean one
    run_sql(
        &built,
        "DELETE FROM incidents WHERE server_id = '{server_id}'",
    )
    .await;
    let pipeline = Pipeline::start(
        built.app.db.as_ref().unwrap().url(),
        built.app.metrics_db.as_ref().unwrap().url(),
    )
    .await;

    // 1. the owner makes the rule through the API
    let rule_body = r#"{"clusterId":"{cluster_id}","metricKey":"load.1m","comparator":"Above","warnEnabled":true,"warnThreshold":5,"critEnabled":true,"critThreshold":10,"cooldownSeconds":1}"#;
    let created = call(&built, Some(Who::Owner), "POST", RULES, Some(rule_body)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let rule_id = created.json()["id"].as_str().unwrap().to_string();

    // 2. three samples warm the window up; the third one breaches (avg 12 >= 10)
    for seq in 1..=3u64 {
        pipeline.send(web, None, "session-1", seq, &[("load.1m", &[], 12.0)]);
    }
    let incidents = || async {
        scalar(
            &built,
            "SELECT count(*)::text FROM incidents WHERE server_id = '{server_id}'",
        )
        .await
    };
    // copying the metric samples is the LAST thing `fire_incident` does, so once
    // they are there the row, the event and the messages are all in place
    wait_for("the incident and its copied samples", || async {
        scalar(
            &built,
            "SELECT count(*)::text FROM incident_metric_snapshots WHERE server_id = '{server_id}'",
        )
        .await
            == "3"
    })
    .await;
    assert_eq!(incidents().await, "1");

    // 3. what the API shows
    let list = call(&built, Some(Who::Owner), "GET", INCIDENTS, None).await;
    let items = list.json()["items"].as_array().unwrap().clone();
    let mine: Vec<&serde_json::Value> = items
        .iter()
        .filter(|i| {
            i["serverId"] == web.to_string()
                && i["metadataJson"]
                    .as_str()
                    .is_some_and(|m| m.contains(&rule_id))
        })
        .collect();
    assert_eq!(mine.len(), 1, "{items:?}");
    let incident = mine[0];
    let incident_id = incident["id"].as_str().unwrap().to_string();
    assert_eq!(incident["severity"], "Critical");
    assert_eq!(incident["type"], "MetricAlert");
    assert_eq!(incident["isGlobal"], false);
    // VEZHA-120: the name of the server (its alias unless empty), not its hostname as the list
    // said before, the value the by-id read and the acknowledge answer carry
    assert_eq!(incident["serverName"], "web-01");
    assert!(incident["acknowledgedAt"].is_null() && incident["endedAt"].is_null());
    let metadata: serde_json::Value =
        serde_json::from_str(incident["metadataJson"].as_str().unwrap()).unwrap();
    assert_eq!(
        metadata,
        // `dim_hash` since VEZHA-110 (the dimension is part of the cooldown key)
        serde_json::json!({"rule_id": rule_id, "metric_key": "load.1m", "avg_value": 12.0, "threshold": 10, "dim_hash": "default"})
    );
    let incident_path = format!("/api/clusters/{{cluster_id}}/incidents/{incident_id}");
    let events = call(
        &built,
        Some(Who::Owner),
        "GET",
        &format!("{incident_path}/events"),
        None,
    )
    .await;
    let events = events.json();
    assert_eq!(events.as_array().unwrap().len(), 1);
    assert_eq!(events[0]["eventType"], "AlertTriggered");
    assert_eq!(
        events[0]["message"],
        "Metric load.1m Critical threshold breached: avg=12.00, threshold=10"
    );
    // the samples the evaluator wrote to the metrics database are the incident's metrics
    let metrics = call(
        &built,
        Some(Who::Owner),
        "GET",
        &format!("{incident_path}/metrics"),
        None,
    )
    .await;
    let metrics = metrics.json();
    assert_eq!(metrics.as_array().unwrap().len(), 3, "{metrics}");
    assert!(
        metrics
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m["metricKey"] == "load.1m" && m["metricValue"] == 12.0)
    );

    // 4. what the evaluator published: one `started`, one request per verified
    //    channel of the rule's owner (a verified email and a verified Telegram chat)
    let started = pipeline.nats.published_on("vezha.incident.started");
    assert_eq!(started[0].json()["incident_id"], incident_id);
    assert_eq!(
        started[0].json()["user_id"],
        built
            .fixture
            .as_ref()
            .unwrap()
            .id("owner_user_id")
            .to_string()
    );
    let requests = pipeline.nats.published_on("vezha.notification.request");
    let mut kinds: Vec<String> = requests
        .iter()
        .map(|p| p.json()["channel_type"].as_str().unwrap().to_string())
        .collect();
    kinds.sort();
    assert_eq!(kinds, ["Email", "Telegram"]);

    // 5. more breaching samples do not open a second incident (cooldown); the
    //    evaluator handles messages one at a time and stores a message's sample row BEFORE it
    //    evaluates it, so once the row of the 8th (an extra message) exists the 4th to 7th are
    //    completely processed
    for seq in 4..=8u64 {
        pipeline.send(
            web,
            Some(cluster),
            "session-1",
            seq,
            &[("load.1m", &[], 12.0)],
        );
    }
    // FLIPPED (VEZHA-21): this waited for the Redis hash of the window to show sequence 7. The
    // window is in memory now; the evaluator stores a message's samples BEFORE it updates the
    // window and evaluates, so the 8th sample's row (one message more than the test needs) proves
    // that the evaluation of the 7th is finished.
    let samples_probe = connect_postgres(
        built.app.metrics_db.as_ref().unwrap().url(),
        "alerts-suite-window-probe",
    )
    .await
    .unwrap();
    super::alert_pipeline::wait_for("the evaluator to store the 8th sample", || async {
        samples_probe
            .query_one(
                "SELECT count(*) FROM metric_samples WHERE metric_key = 'load.1m'",
                &[],
            )
            .await
            .map(|row| row.get::<_, i64>(0) >= 8)
            .unwrap_or(false)
    })
    .await;
    assert_eq!(incidents().await, "1");

    // 6. the cluster admin acknowledges it through the API; it adds the event `Acknowledged`
    //    (VEZHA-124) and publishes nothing
    let ack_path = format!("{incident_path}/acknowledge");
    let ack = call(&built, Some(Who::ClusterAdmin), "POST", &ack_path, None).await;
    assert_eq!(ack.status, StatusCode::OK, "{}", ack.text());
    assert_eq!(
        ack.json()["acknowledgedBy"],
        built
            .fixture
            .as_ref()
            .unwrap()
            .id("admin_user_id")
            .to_string()
    );
    let events_after_ack = call(
        &built,
        Some(Who::Owner),
        "GET",
        &format!("{incident_path}/events"),
        None,
    )
    .await;
    assert_eq!(
        events_after_ack.json().as_array().unwrap().len(),
        2,
        "acknowledging writes the incident event `Acknowledged`"
    );

    // 7. the metric returns to normal under a new session: the window restarts,
    //    the third sample gives avg 1 < 5, and the incident (older than the window of the
    //    rule: its 1 s cooldown is raised to 60 s, VEZHA-113) is closed by the evaluator. The age
    //    is set on the database clock, nothing sleeps.
    run_sql(
        &built,
        "UPDATE incidents SET started_at = NOW() - interval '70 seconds' WHERE server_id = '{server_id}'",
    )
    .await;
    for seq in 1..=3u64 {
        pipeline.send(
            web,
            Some(cluster),
            "session-2",
            seq,
            &[("load.1m", &[], 1.0)],
        );
    }
    // the resolved notification requests are the last thing the evaluator does
    super::alert_pipeline::wait_until("the resolution and its notifications", || {
        pipeline
            .nats
            .published_on("vezha.notification.request")
            .len()
            == 4
    })
    .await;

    // The evaluator writes the rows of a message BEFORE it evaluates it, but the incident can
    // be resolved by the first of the three messages (it is older than the rule's cooldown by
    // now), so when the resolution is seen the rows of the other two may still be unwritten
    // (VEZHA-228: 8 of the 10 samples under load). Everything below counts samples, so wait
    // until the evaluator has written all eleven messages (3 + 5 + 3).
    let metrics_client = connect_postgres(
        built.app.metrics_db.as_ref().unwrap().url(),
        "alerts-suite-metrics-probe",
    )
    .await
    .unwrap();
    wait_for("the evaluator to write all eleven messages", || async {
        let written: i64 = metrics_client
            .query_one(
                "SELECT count(*) FROM metric_samples WHERE metric_key = 'load.1m'",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        // at least: more than ten rows is a defect the counts below report, not a wait to time out
        written >= 11
    })
    .await;

    let after = call(&built, Some(Who::Owner), "GET", &incident_path, None)
        .await
        .json();
    assert!(after["endedAt"].is_string());
    assert!(
        after["acknowledgedAt"].is_string(),
        "the acknowledgement survives the resolution"
    );
    let events = call(
        &built,
        Some(Who::Owner),
        "GET",
        &format!("{incident_path}/events"),
        None,
    )
    .await
    .json();
    let kinds: Vec<&str> = events
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["eventType"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["AlertTriggered", "Acknowledged", "AutoResolved"]);
    assert_eq!(events[2]["message"], "Metric returned to normal range");
    let resolved = pipeline.nats.published_on("vezha.incident.resolved");
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].json()["incident_id"], incident_id);
    let all_requests = pipeline.nats.published_on("vezha.notification.request");
    let resolved_requests: Vec<_> = all_requests
        .iter()
        .filter(|p| p.json()["subject"] == "Resolved: load.1m")
        .collect();
    assert_eq!(resolved_requests.len(), 2, "one per verified channel");
    // closing it still leaves the metrics endpoint working, now over the longer
    // range: all eleven load samples the evaluator wrote (3 + 5 + 3 messages)
    let metrics = call(
        &built,
        Some(Who::Owner),
        "GET",
        &format!("{incident_path}/metrics"),
        None,
    )
    .await
    .json();
    assert_eq!(metrics.as_array().unwrap().len(), 11, "{metrics}");
    // every message also wrote the synthetic licence metric
    let license_samples: i64 = metrics_client
        .query_one(
            "SELECT count(*) FROM metric_samples WHERE metric_key = 'license.days_until_expiry'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(license_samples, 11);
    // the audit log recorded the acknowledgement and (VEZHA-106) the creation of the rule;
    // starting and resolving the incident are not audited
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE action = 'AcknowledgeIncident'"
        )
        .await,
        "2",
        "the fixture's own row and this acknowledgement"
    );
    // VEZHA-106: the rule this test created through the route is audited now (this assertion
    // used to pin "4: no row for the rule"); the incident and its resolution still are not
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE action = 'CreateAlertRule'"
        )
        .await,
        "2",
        "the fixture's own row and the rule this test created"
    );
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM audit_log").await,
        "5",
        "3 fixture rows + the acknowledgement + the created rule: none for the incident or its resolution"
    );
    drop(pipeline);
}

/// VEZHA-111: the life of the incident of an alert-rule GROUP on the PRODUCTION code path: a group
/// of 600 s and two rules made through the API, telemetry played into the real evaluator worker,
/// the incident read through the API (name of the server, metadata, its metrics route), what the
/// evaluator published, and the closing: not while both rules still breach (the old behaviour
/// closed it 300 s after it started and the next message opened a second one), by the GROUP's
/// own 600 s once a rule is clear.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_alert_rule_group_incident_is_published_named_resolved_and_shown_on_the_production_code_path()
 {
    use super::alert_pipeline::{Pipeline, wait_for};

    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    let web = built.fixture.as_ref().unwrap().id("server_id");
    let cluster = built.fixture.as_ref().unwrap().id("cluster_id");
    run_sql(
        &built,
        "DELETE FROM incidents WHERE server_id = '{server_id}'",
    )
    .await;
    let pipeline = Pipeline::start(
        built.app.db.as_ref().unwrap().url(),
        built.app.metrics_db.as_ref().unwrap().url(),
    )
    .await;

    // 1. a group of 600 s and its two rules, through the API
    let group = call(
        &built,
        Some(Who::Owner),
        "POST",
        GROUPS,
        Some(r#"{"clusterId":"{cluster_id}","name":"load and memory","cooldownSeconds":600}"#),
    )
    .await;
    assert_eq!(group.status, StatusCode::CREATED, "{}", group.text());
    let group_id = group.json()["id"].as_str().unwrap().to_string();
    for (metric, warn, crit) in [("load.1m", 5, 10), ("mem.used_pct", 50, 90)] {
        let body = r#"{"clusterId":"{cluster_id}","metricKey":"METRIC","comparator":"Above","warnEnabled":true,"warnThreshold":WARN,"critEnabled":true,"critThreshold":CRIT,"cooldownSeconds":1,"groupId":"GROUP"}"#
            .replace("METRIC", metric)
            .replace("WARN", &warn.to_string())
            .replace("CRIT", &crit.to_string())
            .replace("GROUP", &group_id);
        let rule = call(&built, Some(Who::Owner), "POST", RULES, Some(&body)).await;
        assert_eq!(rule.status, StatusCode::CREATED, "{}", rule.text());
    }

    // 2. three samples of both metrics warm the windows up; the third breaches both
    let both_breach = [("load.1m", &[][..], 12.0), ("mem.used_pct", &[][..], 95.0)];
    for seq in 1..=3u64 {
        pipeline.send(web, None, "session-1", seq, &both_breach);
    }
    let count = |sql: &'static str| {
        let built = &built;
        async move { scalar(built, sql).await }
    };
    wait_for("the group incident and its notifications", || async {
        count("SELECT count(*)::text FROM incidents WHERE server_id = '{server_id}'").await == "1"
            && !pipeline
                .nats
                .published_on("vezha.notification.request")
                .is_empty()
    })
    .await;
    // copying the samples is the LAST thing the group path does: give it a bounded time (10 s)
    // and let the route below say what it answers (the base never copies any)
    for _ in 0..100 {
        if count(
            "SELECT count(*)::text FROM incident_metric_snapshots WHERE server_id = '{server_id}'",
        )
        .await
            == "6"
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    // 3. what the API shows
    let list = call(&built, Some(Who::Owner), "GET", INCIDENTS, None).await;
    let items = list.json()["items"].as_array().unwrap().clone();
    let mine: Vec<&serde_json::Value> = items
        .iter()
        .filter(|i| {
            i["metadataJson"]
                .as_str()
                .is_some_and(|m| m.contains(&group_id))
        })
        .collect();
    assert_eq!(mine.len(), 1, "{items:?}");
    let incident = mine[0];
    let incident_id = incident["id"].as_str().unwrap().to_string();
    assert_eq!(incident["severity"], "Critical");
    assert_eq!(incident["serverName"], "web-01");
    let incident_path = format!("/api/clusters/{{cluster_id}}/incidents/{incident_id}");

    // 3b. VEZHA-111 (D): its metrics route answers the samples of both metrics. Before, it answered
    //     `[]`: the metadata had no metric key to look up and no sample had been copied.
    let metrics = call(
        &built,
        Some(Who::Owner),
        "GET",
        &format!("{incident_path}/metrics"),
        None,
    )
    .await;
    let metrics = metrics.json();
    assert_eq!(
        metrics.as_array().unwrap().len(),
        6,
        "the metrics route of a group incident answered {metrics}"
    );
    let mut keys: Vec<&str> = metrics
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["metricKey"].as_str().unwrap())
        .collect();
    keys.sort();
    keys.dedup();
    assert_eq!(keys, ["load.1m", "mem.used_pct"]);

    // 3c. what it stores: its group, the rules that opened it, their metrics
    let metadata: serde_json::Value =
        serde_json::from_str(incident["metadataJson"].as_str().unwrap()).unwrap();
    assert_eq!(metadata["group_id"], group_id);
    assert_eq!(
        metadata["rule_ids"].as_array().unwrap().len(),
        2,
        "{metadata}"
    );
    assert_eq!(
        metadata["metric_keys"],
        serde_json::json!(["load.1m", "mem.used_pct"])
    );

    // 4. what the evaluator published: one `started` in the shape of a rule incident, named
    let started = pipeline.nats.published_on("vezha.incident.started");
    assert_eq!(started.len(), 1, "{started:?}");
    assert_eq!(started[0].json()["incident_id"], incident_id);
    assert_eq!(
        started[0].json()["user_id"],
        built
            .fixture
            .as_ref()
            .unwrap()
            .id("owner_user_id")
            .to_string()
    );
    let requests = pipeline.nats.published_on("vezha.notification.request");
    assert!(!requests.is_empty());
    assert!(
        requests.iter().all(|p| p.json()["body"]
            .as_str()
            .is_some_and(|b| b.starts_with("Server web-01: all conditions in 'load and memory'"))),
        "{requests:?}"
    );

    // 5. both rules keep breaching, and the incident is 301 s old (past the 300 s the old orphan
    //    grace closed it at, inside the group's 600 s): it stays open and no second one starts
    run_sql(
        &built,
        "UPDATE incidents SET started_at = NOW() - interval '301 seconds' WHERE server_id = '{server_id}'",
    )
    .await;
    for seq in 4..=7u64 {
        pipeline.send(web, Some(cluster), "session-1", seq, &both_breach);
    }
    // FLIPPED (VEZHA-21): was a wait on the Redis hashes of both windows (sequence 6); the rows of
    // the 7th message (one more than the test needs) prove that the evaluation of the 6th is
    // finished, see the single-rule test above
    let samples_probe = connect_postgres(
        built.app.metrics_db.as_ref().unwrap().url(),
        "alerts-suite-window-probe",
    )
    .await
    .unwrap();
    super::alert_pipeline::wait_for("the evaluator to store the 7th samples", || async {
        samples_probe
            .query_one(
                "SELECT count(*) FILTER (WHERE metric_key = 'load.1m') >= 7 \
                        AND count(*) FILTER (WHERE metric_key = 'mem.used_pct') >= 7 \
                 FROM metric_samples",
                &[],
            )
            .await
            .map(|row| row.get::<_, bool>(0))
            .unwrap_or(false)
    })
    .await;
    assert_eq!(
        count("SELECT count(*)::text FROM incidents WHERE server_id = '{server_id}'").await,
        "1",
        "no second incident"
    );
    assert_eq!(
        count("SELECT count(*)::text FROM incidents WHERE server_id = '{server_id}' AND ended_at IS NULL")
            .await,
        "1",
        "still open while both rules breach, 301 s old"
    );

    // 6. the load returns to normal under a new session, the incident is past its 600 s: closed
    run_sql(
        &built,
        "UPDATE incidents SET started_at = NOW() - interval '620 seconds' WHERE server_id = '{server_id}'",
    )
    .await;
    let load_clear = [("load.1m", &[][..], 1.0), ("mem.used_pct", &[][..], 95.0)];
    for seq in 1..=3u64 {
        pipeline.send(web, Some(cluster), "session-2", seq, &load_clear);
    }
    wait_for("the group incident to be resolved", || async {
        count("SELECT count(*)::text FROM incidents WHERE server_id = '{server_id}' AND ended_at IS NOT NULL")
            .await
            == "1"
    })
    .await;
    // the row is closed BEFORE the event is published: wait for the event
    super::alert_pipeline::wait_until("the resolved event", || {
        !pipeline
            .nats
            .published_on("vezha.incident.resolved")
            .is_empty()
    })
    .await;
    let resolved = pipeline.nats.published_on("vezha.incident.resolved");
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].json()["incident_id"], incident_id);
    drop(pipeline);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_resend_guard_lasts_two_minutes_from_the_send_and_a_code_is_valid_for_ten() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    let channel = built
        .fixture
        .as_ref()
        .unwrap()
        .id("owner_unverified_channel_id");
    let set_expiry = |seconds: i64| {
        let state = built.app.state.clone();
        async move {
            state.store.write().await.otps.insert(
                ("email_verify".to_string(), channel),
                super::OtpRecord {
                    otp: "111111".to_string(),
                    expires_at: crate::datetime::plus_seconds(crate::datetime::now(), seconds),
                },
            );
        }
    };
    // the guard is `now < expires_at - 8 min`: a code that expires in 8.5 minutes
    // was sent 1.5 minutes ago and still blocks, one that expires in 7.5 does not
    set_expiry(510).await;
    let blocked = call(&built, Some(Who::Owner), "POST", SEND_OTP, None).await;
    assert_eq!(
        (blocked.status, code_of(&blocked).as_deref()),
        (StatusCode::BAD_REQUEST, Some("0x0006000F")),
        "{}",
        blocked.text()
    );
    assert!(built.mail.as_ref().unwrap().messages().is_empty());
    set_expiry(450).await;
    let sent = call(&built, Some(Who::Owner), "POST", SEND_OTP, None).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text());
    assert_eq!(built.mail.as_ref().unwrap().messages().len(), 1);

    // a fresh code lives ten minutes, in the database and in memory
    assert_eq!(
        scalar(
            &built,
            "SELECT (expires_at - now() > interval '9 minutes 50 seconds' \
             AND expires_at - now() <= interval '10 minutes')::text FROM otps \
             WHERE otp_type = 'email_verify' AND subject_id = '{owner_unverified_channel_id}'"
        )
        .await,
        "true"
    );
    let remaining = built
        .app
        .state
        .store
        .read()
        .await
        .otps
        .get(&("email_verify".to_string(), channel))
        .map(|record| crate::datetime::millis_between(record.expires_at, crate::datetime::now()))
        .expect("the code is in memory");
    assert!(
        remaining > 590_000 && remaining <= 600_000,
        "{remaining} ms"
    );
}

/// Incident notifications go to the TARGET of the rule, through the channels its `channelsJson`
/// lists, and to nothing of the rule's creator (VEZHA-132; they used to go to every verified
/// channel of the creator whatever `channelsJson` and `targetUserId` said).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_incident_notifies_the_rules_target_through_the_listed_channels_and_not_its_creator() {
    use super::alert_pipeline::{Pipeline, wait_for};

    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    let web = built.fixture.as_ref().unwrap().id("server_id");
    run_sql(
        &built,
        "DELETE FROM incidents WHERE server_id = '{server_id}'",
    )
    .await;
    // the manager has a verified email and a verified Telegram chat of their own
    run_sql(
        &built,
        "INSERT INTO notification_channels (id, user_id, type, config_json, verified) VALUES \
         (gen_random_uuid(), '{manager_user_id}', 'Email', '{\"email\":\"manager@vezha.test\"}', true), \
         ('00000000-0000-4000-8000-000000000132', '{manager_user_id}', 'Telegram', '{\"chat_id\":132}', true)",
    )
    .await;
    let pipeline = Pipeline::start(
        built.app.db.as_ref().unwrap().url(),
        built.app.metrics_db.as_ref().unwrap().url(),
    )
    .await;
    // created by the OWNER, targeting the MANAGER, and listing the manager's Telegram channel
    let body = r#"{"clusterId":"{cluster_id}","metricKey":"load.1m","comparator":"Above","warnEnabled":true,"warnThreshold":5,"critEnabled":false,"cooldownSeconds":60,"channelsJson":"[\"00000000-0000-4000-8000-000000000132\"]","targetUserId":"{manager_user_id}"}"#;
    let created = call(&built, Some(Who::Owner), "POST", RULES, Some(body)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    for seq in 1..=3u64 {
        pipeline.send(web, None, "session-1", seq, &[("load.1m", &[], 9.0)]);
    }
    // copying the samples is the last step of firing the incident
    wait_for("the incident and its copied samples", || async {
        scalar(
            &built,
            "SELECT count(*)::text FROM incident_metric_snapshots WHERE server_id = '{server_id}'",
        )
        .await
            == "3"
    })
    .await;
    let requests = pipeline.nats.published_on("vezha.notification.request");
    let manager = built
        .fixture
        .as_ref()
        .unwrap()
        .id("manager_user_id")
        .to_string();
    let mut sent: Vec<(String, String)> = requests
        .iter()
        .map(|p| {
            let json = p.json();
            assert_eq!(
                json["user_id"], manager,
                "every request is addressed to the target"
            );
            (
                json["channel_type"].as_str().unwrap().to_string(),
                json["config_json"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    sent.sort();
    assert_eq!(
        sent,
        [("Telegram".to_string(), r#"{"chat_id":132}"#.to_string())],
        "the one channel the rule lists, of the target; not the target's other verified email and none of the creator's"
    );
    drop(pipeline);
}

// ---------------------------------------------------------------------------
// VEZHA-123: the by-id incident reads apply the list's visibility rule.
//
// Before: the list showed a Viewer the global incidents only, but GET incident, its events and its
// metric samples answered a Viewer for any incident of the cluster by id (a member was enough), so
// the filter was a presentation filter. Now the list and the three reads share one predicate
// (`incident_visibility`): an incident the list hides from the caller answers as an unknown id
// (404, the route's own code, the same bytes), after the 401 / 403 of the access checks.
// ---------------------------------------------------------------------------

/// The three by-id reads of one incident: `(route, path, the code of its unknown-id answer)`.
fn incident_reads(id: &str) -> [(&'static str, String, &'static str); 3] {
    let base = format!("/api/clusters/{{cluster_id}}/incidents/{id}");
    [
        ("incident", base.clone(), "0x00040005"),
        ("events", format!("{base}/events"), "0x0004000B"),
        ("metrics", format!("{base}/metrics"), "0x00040012"),
    ]
}

const NO_SUCH_INCIDENT: &str = "00000000-0000-0000-0000-000000000000";

/// The path of the same route for an id no row has.
fn unknown_incident_path(route: &str) -> String {
    incident_reads(NO_SUCH_INCIDENT)
        .into_iter()
        .find(|(name, _, _)| *name == route)
        .expect("one of the three routes")
        .1
}

/// The ids of the incidents of cluster A (the fixture's `{cluster_id}`).
async fn cluster_incident_ids(built: &Built) -> Vec<String> {
    scalar(
        built,
        "SELECT string_agg(id::text, ',' ORDER BY id) FROM incidents WHERE cluster_id = '{cluster_id}'",
    )
    .await
    .split(',')
    .map(str::to_string)
    .collect()
}

/// The ids the list returns to `who` (one page of 100 holds every incident of the fixture).
async fn listed_incident_ids(built: &Built, who: Who) -> Vec<String> {
    let response = call(
        built,
        Some(who),
        "GET",
        "/api/clusters/{cluster_id}/incidents?pageSize=100",
        None,
    )
    .await;
    assert_eq!(
        response.status,
        StatusCode::OK,
        "{who:?}: {}",
        response.text()
    );
    let body = response.json();
    let ids: Vec<String> = body["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["id"].as_str().expect("an id").to_string())
        .collect();
    assert_eq!(body["total"].as_u64(), Some(ids.len() as u64), "{who:?}");
    ids
}

/// Status, content type and body: everything a caller can compare (the two answers must not differ
/// in any of them).
fn wire_bytes(response: &HttpResponse) -> (StatusCode, Option<String>, Vec<u8>) {
    (
        response.status,
        response
            .headers
            .get("content-type")
            .map(|value| value.to_str().unwrap_or_default().to_string()),
        response.body.to_vec(),
    )
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_viewer_gets_the_unknown_id_answer_for_every_hidden_incident_on_all_three_routes() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let listed = listed_incident_ids(&built, Who::Viewer).await;
    let mut hidden = 0;
    for id in cluster_incident_ids(&built).await {
        if listed.contains(&id) {
            continue;
        }
        hidden += 1;
        for (route, path, code) in incident_reads(&id) {
            let unknown = call(
                &built,
                Some(Who::Viewer),
                "GET",
                &unknown_incident_path(route),
                None,
            )
            .await;
            let refused = call(&built, Some(Who::Viewer), "GET", &path, None).await;
            assert_eq!(unknown.status, StatusCode::NOT_FOUND, "{route}");
            assert_eq!(code_of(&unknown).as_deref(), Some(code), "{route}");
            assert_eq!(
                refused.status,
                StatusCode::NOT_FOUND,
                "{route} of the hidden incident {id}: {}",
                refused.text()
            );
            assert_eq!(
                wire_bytes(&refused),
                wire_bytes(&unknown),
                "{route}: a hidden incident must answer with the very bytes of an unknown id"
            );
        }
    }
    assert!(
        hidden >= 4,
        "the fixture has at least four non-global incidents in the cluster, found {hidden}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_viewer_still_reads_the_global_incident_on_all_three_routes() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let global = built
        .fixture
        .as_ref()
        .unwrap()
        .id("cluster_incident_id")
        .to_string();
    assert_eq!(
        listed_incident_ids(&built, Who::Viewer).await.as_slice(),
        std::slice::from_ref(&global),
        "the list shows the Viewer the one global incident"
    );
    for (route, path, _) in incident_reads(&global) {
        let viewer = call(&built, Some(Who::Viewer), "GET", &path, None).await;
        let owner = call(&built, Some(Who::Owner), "GET", &path, None).await;
        assert_eq!(viewer.status, StatusCode::OK, "{route}: {}", viewer.text());
        assert_eq!(
            wire_bytes(&viewer),
            wire_bytes(&owner),
            "{route}: the Viewer reads the global incident as the owner does"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn admin_owner_and_platform_admin_read_a_hidden_incident_manager_does_not_and_outsiders_are_refused_first()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let hidden = built
        .fixture
        .as_ref()
        .unwrap()
        .id("incident_id")
        .to_string();
    assert!(
        !listed_incident_ids(&built, Who::Viewer)
            .await
            .contains(&hidden),
        "the incident is hidden from the Viewer"
    );
    for (route, path, _) in incident_reads(&hidden) {
        let owner = call(&built, Some(Who::Owner), "GET", &path, None).await;
        assert_eq!(owner.status, StatusCode::OK, "{route}: {}", owner.text());
        for who in [Who::Admin, Who::ClusterAdmin] {
            let response = call(&built, Some(who), "GET", &path, None).await;
            assert_eq!(response.status, StatusCode::OK, "{who:?} {route}");
            assert_eq!(
                wire_bytes(&response),
                wire_bytes(&owner),
                "{who:?} {route}: the same answer as the owner's"
            );
        }
        // VEZHA-122: no rule that targets the Manager opened this incident (the fixture's only
        // such rule is a member of a group, and the incident has no metadata), so it does not
        // exist for them, however many rules in the cluster target them: it used to read 200
        let manager = call(&built, Some(Who::Manager), "GET", &path, None).await;
        let unknown = call(
            &built,
            Some(Who::Manager),
            "GET",
            &unknown_incident_path(route),
            None,
        )
        .await;
        assert_eq!(manager.status, StatusCode::NOT_FOUND, "Manager {route}");
        assert_eq!(
            wire_bytes(&manager),
            wire_bytes(&unknown),
            "Manager {route}: the answer of an unknown id"
        );
    }
    // the order of the answers: a caller without access is refused (403) before visibility is
    // looked at, a missing token before anything
    for (route, path, _) in incident_reads(&hidden) {
        let outsider = call(&built, Some(Who::Outsider), "GET", &path, None).await;
        assert_eq!(outsider.status, StatusCode::FORBIDDEN, "{route}");
        assert_eq!(
            outsider.json()["error"],
            "incident access denied",
            "{route}: the outsider is told about access, not about the incident"
        );
        let anonymous = call(&built, None, "GET", &path, None).await;
        assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED, "{route}");
    }
}

/// Reads every incident of cluster A by id as `who` and compares with what the list shows `who`:
/// a listed one must be readable on the three routes, a hidden one must answer exactly as an
/// unknown id. Returns `(listed, hidden)`.
async fn check_list_against_reads(
    built: &Built,
    who: Who,
    all: &[String],
    label: &str,
) -> (usize, usize) {
    let listed = listed_incident_ids(built, who).await;
    for id in &listed {
        assert!(
            all.contains(id),
            "{label}: the list returned an incident of another cluster: {id}"
        );
    }
    for id in all {
        let visible = listed.contains(id);
        for (route, path, _) in incident_reads(id) {
            let response = call(built, Some(who), "GET", &path, None).await;
            if visible {
                assert_eq!(
                    response.status,
                    StatusCode::OK,
                    "{label} {route}: the list shows {id}, so it must be readable: {}",
                    response.text()
                );
            } else {
                let unknown =
                    call(built, Some(who), "GET", &unknown_incident_path(route), None).await;
                assert_eq!(
                    wire_bytes(&response),
                    wire_bytes(&unknown),
                    "{label} {route}: the list hides {id}, so it must answer as an unknown id"
                );
            }
        }
    }
    (listed.len(), all.len() - listed.len())
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_incident_the_list_returns_is_readable_by_id_and_every_hidden_one_is_not() {
    // The consistency test: the list and the three reads must never disagree, for any role, so
    // that a later change of either one is caught here. The Manager is checked twice: while a
    // rule targets them (the fixture) and after none does (their list is then the global incident
    // only); whichever incidents their list shows, the by-id reads follow it.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let all = cluster_incident_ids(&built).await;
    assert!(all.len() >= 5, "{all:?}");

    for who in [Who::Admin, Who::Owner, Who::ClusterAdmin] {
        let counts = check_list_against_reads(&built, who, &all, &format!("{who:?}")).await;
        assert_eq!(counts, (all.len(), 0), "{who:?} sees everything");
    }
    let (listed, _) = check_list_against_reads(&built, Who::Manager, &all, "Manager").await;
    assert!(listed >= 1, "the Manager sees at least the global incident");
    let counts = check_list_against_reads(&built, Who::Viewer, &all, "Viewer").await;
    assert_eq!(counts, (1, all.len() - 1), "the Viewer sees the global one");

    // no rule targets the Manager any more
    let client = connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "incident-visibility-probe",
    )
    .await
    .expect("connect the probe");
    let untarget = built.fixture.as_ref().unwrap().resolve(
        "UPDATE alert_rules SET target_user_id = NULL WHERE target_user_id = '{manager_user_id}'",
    );
    let changed = client
        .execute(untarget.as_str(), &[])
        .await
        .expect("untarget the Manager");
    assert!(changed >= 1, "the fixture targets the Manager with a rule");
    let (listed, hidden) =
        check_list_against_reads(&built, Who::Manager, &all, "Manager (no rule)").await;
    assert!(listed >= 1, "the Manager still sees the global incident");
    assert!(hidden >= 1, "the Manager no longer sees every incident");
}

// ---------------------------------------------------------------------------
// VEZHA-123 QA: the shared predicate against the three queries it replaced, the edges of the
// data, a caller of the legacy grant table, and the in-memory mode.
// ---------------------------------------------------------------------------

/// Incidents the fixture does not have: no server, a server no row has, a server of another
/// cluster, a global incident with and without a server, an incident of a rule that is gone, an
/// incident of a rule group, a global incident of another cluster, and 13 more with every kind of
/// server reference. Every `created_at` is distinct, so the order never depends on a tie.
const EDGE_INCIDENTS_SQL: &str = r#"
INSERT INTO incidents (id, cluster_id, title, server_id, type, severity, is_global, started_at, created_at, metadata_json) VALUES
  (gen_random_uuid(), '{cluster_id}', 'edge: no server', NULL, 'MetricAlert', 'Warning', false, NOW() - interval '100 minutes', NOW() - interval '100 minutes', NULL),
  (gen_random_uuid(), '{cluster_id}', 'edge: dangling server', gen_random_uuid(), 'MetricAlert', 'Warning', false, NOW() - interval '101 minutes', NOW() - interval '101 minutes', NULL),
  (gen_random_uuid(), '{cluster_id}', 'edge: server of another cluster', '{other_server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '102 minutes', NOW() - interval '102 minutes', NULL),
  (gen_random_uuid(), '{cluster_id}', 'edge: global, no server', NULL, 'MetricAlert', 'Warning', true, NOW() - interval '103 minutes', NOW() - interval '103 minutes', NULL),
  (gen_random_uuid(), '{cluster_id}', 'edge: global, dangling server', gen_random_uuid(), 'MetricAlert', 'Warning', true, NOW() - interval '104 minutes', NOW() - interval '104 minutes', NULL),
  (gen_random_uuid(), '{cluster_id}', 'edge: rule is gone', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '105 minutes', NOW() - interval '105 minutes', '{"rule_id":"11111111-1111-1111-1111-111111111111"}'),
  (gen_random_uuid(), '{cluster_id}', 'edge: rule group', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '106 minutes', NOW() - interval '106 minutes', '{"rule_id":"{rule_id}","group_id":"{group_id}"}'),
  (gen_random_uuid(), '{other_cluster_id}', 'edge: global of another cluster', NULL, 'MetricAlert', 'Warning', true, NOW() - interval '107 minutes', NOW() - interval '107 minutes', NULL);
INSERT INTO incidents (id, cluster_id, title, server_id, type, severity, is_global, started_at, created_at, metadata_json)
SELECT gen_random_uuid(), '{cluster_id}', 'bulk ' || g,
       CASE g % 4 WHEN 0 THEN NULL WHEN 1 THEN '{server_id}'::uuid WHEN 2 THEN '{db_server_id}'::uuid ELSE gen_random_uuid() END,
       'MetricAlert', 'Warning', g % 3 = 0,
       NOW() - interval '200 minutes' - g * interval '1 minute', NOW() - interval '200 minutes' - g * interval '1 minute', NULL
FROM generate_series(1, 13) g;
"#;

/// A rule of ANOTHER cluster that targets the Manager: it must widen nothing in this cluster.
const FOREIGN_RULE_TARGETING_THE_MANAGER_SQL: &str = r#"
INSERT INTO alert_rules (id, user_id, cluster_id, metric_key, dimension_filter_json, comparator, warn_enabled,
                         warn_threshold, crit_enabled, crit_threshold, cooldown_seconds, channels_json,
                         target_user_id, group_id, created_at)
VALUES (gen_random_uuid(), '{other_owner_user_id}', '{other_cluster_id}', 'cpu.total', NULL, 'Above', true, 85,
        false, 0, 300, NULL, '{manager_user_id}', NULL, NOW());
"#;

const UNTARGET_THE_MANAGER_SQL: &str =
    "UPDATE alert_rules SET target_user_id = NULL WHERE target_user_id = '{manager_user_id}'";

/// The ids a Manager may see in `cluster`, newest first, by the rule of TESTING.md (VEZHA-122)
/// worked out in Rust from the raw rows, not by the SQL of the predicate: a global incident, or
/// one whose metadata (parsed here, as JSON; anything else is dangling) names, as `rule_id` or
/// `group_id`, a rule of the cluster that targets `user` (a rule's `group_id` for the second).
async fn manager_reference_ids(
    client: &tokio_postgres::Client,
    cluster: Uuid,
    user: Uuid,
) -> Vec<String> {
    let rules = client
        .query(
            "SELECT id, group_id FROM alert_rules WHERE cluster_id = $1 AND target_user_id = $2",
            &[&cluster, &user],
        )
        .await
        .expect("reference rules");
    let rule_ids: Vec<String> = rules
        .iter()
        .map(|row| row.get::<_, Uuid>("id").to_string())
        .collect();
    let group_ids: Vec<String> = rules
        .iter()
        .filter_map(|row| row.get::<_, Option<Uuid>>("group_id"))
        .map(|id| id.to_string())
        .collect();
    client
        .query(
            "SELECT id, is_global, metadata_json FROM incidents WHERE cluster_id = $1 \
             ORDER BY created_at DESC",
            &[&cluster],
        )
        .await
        .expect("reference incidents")
        .iter()
        .filter(|row| {
            let names = |key: &str, set: &[String]| {
                row.get::<_, Option<String>>("metadata_json")
                    .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
                    .and_then(|meta| meta.get(key).and_then(|v| v.as_str().map(str::to_string)))
                    .is_some_and(|id| set.contains(&id))
            };
            row.get::<_, bool>("is_global")
                || names("rule_id", &rule_ids)
                || names("group_id", &group_ids)
        })
        .map(|row| row.get::<_, Uuid>("id").to_string())
        .collect()
}

/// The count and the page the list ran BEFORE VEZHA-123, one query pair per role, copied verbatim
/// from the base: the reference the shared predicate must reproduce for every page. The Manager's
/// reference is the one of VEZHA-122 ([`manager_reference_ids`]): the base query joined on the
/// cluster, which is the behaviour VEZHA-122 removed.
async fn pre_vezha_123_list(
    client: &tokio_postgres::Client,
    role: &str,
    cluster: Uuid,
    user: Uuid,
    size: i64,
    offset: i64,
) -> (i64, Vec<String>) {
    if role == "Manager" {
        let all = manager_reference_ids(client, cluster, user).await;
        let page = all
            .iter()
            .skip(offset as usize)
            .take(size as usize)
            .cloned()
            .collect();
        return (all.len() as i64, page);
    }
    let (total, rows) = match role {
        "Viewer" => (
            client
                .query_one(
                    "SELECT COUNT(*)::BIGINT AS total FROM incidents \
                     WHERE cluster_id = $1 AND is_global = TRUE",
                    &[&cluster],
                )
                .await,
            client
                .query(
                    "SELECT * FROM incidents \
                     WHERE cluster_id = $1 AND is_global = TRUE \
                     ORDER BY created_at DESC LIMIT $2 OFFSET $3",
                    &[&cluster, &size, &offset],
                )
                .await,
        ),
        _ => (
            client
                .query_one(
                    "SELECT COUNT(*)::BIGINT AS total FROM incidents WHERE cluster_id = $1",
                    &[&cluster],
                )
                .await,
            client
                .query(
                    "SELECT * FROM incidents WHERE cluster_id = $1 \
                     ORDER BY created_at DESC LIMIT $2 OFFSET $3",
                    &[&cluster, &size, &offset],
                )
                .await,
        ),
    };
    (
        total.expect("reference count").get::<_, i64>("total"),
        rows.expect("reference page")
            .iter()
            .map(|row| row.get::<_, Uuid>("id").to_string())
            .collect(),
    )
}

fn ids_of_page(body: &serde_json::Value) -> Vec<String> {
    body["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["id"].as_str().expect("an id").to_string())
        .collect()
}

/// Every page of the list of `who` against the pre-VEZHA-123 queries: the total, the page the
/// route echoes and the ids in order. Returns the total (the whole list of the role).
async fn list_equals_the_old_queries(
    built: &Built,
    client: &tokio_postgres::Client,
    who: Who,
    role: &str,
    label: &str,
) -> i64 {
    let fixture = built.fixture.as_ref().unwrap();
    let cluster = fixture.id("cluster_id");
    let user = match who {
        Who::Manager => fixture.id("manager_user_id"),
        _ => Uuid::nil(),
    };
    let (whole, _) = pre_vezha_123_list(client, role, cluster, user, 1000, 0).await;
    let mut compared = 0;
    for size in [1i64, 3, 7, 100] {
        let last_page = (whole + size - 1) / size;
        // page 0 clamps to the first page, `last_page + 1` is the first one past the end
        for page in 0..=last_page + 1 {
            let path =
                format!("/api/clusters/{{cluster_id}}/incidents?page={page}&pageSize={size}");
            let response = call(built, Some(who), "GET", &path, None).await;
            assert_eq!(response.status, StatusCode::OK, "{label} {path}");
            let body = response.json();
            let served_page = body["page"].as_i64().expect("page");
            let served_size = body["pageSize"].as_i64().expect("pageSize");
            let (total, ids) = pre_vezha_123_list(
                client,
                role,
                cluster,
                user,
                served_size,
                (served_page - 1) * served_size,
            )
            .await;
            assert_eq!(body["total"].as_i64(), Some(total), "{label} {path}: total");
            assert_eq!(
                ids_of_page(&body),
                ids,
                "{label} {path}: the page, in order"
            );
            compared += 1;
        }
    }
    assert!(compared >= 15, "{label}: only {compared} pages compared");
    // the default window (no query at all)
    let response = call(
        built,
        Some(who),
        "GET",
        "/api/clusters/{cluster_id}/incidents",
        None,
    )
    .await;
    let (total, ids) = pre_vezha_123_list(client, role, cluster, user, 20, 0).await;
    let body = response.json();
    assert_eq!(
        body["total"].as_i64(),
        Some(total),
        "{label}: default window total"
    );
    assert_eq!(ids_of_page(&body), ids, "{label}: default window");
    whole
}

async fn world_with_the_edge_incidents() -> (Built, tokio_postgres::Client) {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(&built, EDGE_INCIDENTS_SQL).await;
    let client = connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "incident-visibility-reference",
    )
    .await
    .expect("connect the reference probe");
    (built, client)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_incident_list_is_what_the_three_queries_it_replaced_returned_for_every_role_and_page()
{
    // The three SQL branches of the list were collapsed into one pair of queries with a shared
    // predicate; the pre-VEZHA-123 queries are kept above as the reference. Seeds: the fixture,
    // the edge incidents (no server, a dangling server, a server of another cluster, global
    // ones, a deleted rule, a rule group, another cluster's global one, 13 mixed ones), and the
    // Manager targeted by a rule of this cluster, by none, and by a rule of another cluster only.
    let (built, client) = world_with_the_edge_incidents().await;
    let mut totals = Vec::new();
    let mut everything = 0;
    for phase in 0..3 {
        match phase {
            1 => run_sql(&built, UNTARGET_THE_MANAGER_SQL).await,
            2 => run_sql(&built, FOREIGN_RULE_TARGETING_THE_MANAGER_SQL).await,
            _ => {}
        }
        let label = |who: &str| format!("{who} (phase {phase})");
        let viewer =
            list_equals_the_old_queries(&built, &client, Who::Viewer, "Viewer", &label("Viewer"))
                .await;
        let manager = list_equals_the_old_queries(
            &built,
            &client,
            Who::Manager,
            "Manager",
            &label("Manager"),
        )
        .await;
        // the roles that see everything do not depend on the Manager's rules: checked once
        if phase == 0 {
            for (who, role) in [
                (Who::Owner, "Owner"),
                (Who::ClusterAdmin, "Admin"),
                (Who::Admin, "platform admin"),
            ] {
                let seen =
                    list_equals_the_old_queries(&built, &client, who, role, &label(role)).await;
                assert!(everything == 0 || everything == seen, "{role}: {seen}");
                everything = seen;
            }
        }
        totals.push((viewer, manager, everything));
    }
    // the seeds really tell the roles apart (a reference that every role shares proves nothing)
    let (viewer, manager_targeted, all) = totals[0];
    assert!(
        viewer >= 4 && viewer + 4 <= all,
        "viewer {viewer}, all {all}"
    );
    // a Manager targeted by the fixture's member rule of the rule group sees the global incidents
    // and the group's incident (the edge incident of the rule group), not every non-global one
    // of the cluster (VEZHA-122)
    assert!(
        viewer < manager_targeted && manager_targeted < all,
        "viewer {viewer}, targeted Manager {manager_targeted}, all {all}"
    );
    assert_eq!(
        totals[1].1, viewer,
        "an untargeted Manager sees what the Viewer sees"
    );
    assert_eq!(
        totals[2].1, viewer,
        "a rule of another cluster widens nothing here"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_by_id_reads_follow_the_list_on_incidents_with_no_server_a_dangling_one_and_a_rule_group()
 {
    let (built, _client) = world_with_the_edge_incidents().await;
    let all = cluster_incident_ids(&built).await;
    assert!(all.len() >= 25, "{} incidents", all.len());
    let viewer = check_list_against_reads(&built, Who::Viewer, &all, "Viewer").await;
    assert!(viewer.0 >= 4 && viewer.1 >= 10, "{viewer:?}");
    for (phase, sql) in [
        (0, ""),
        (1, UNTARGET_THE_MANAGER_SQL),
        (2, FOREIGN_RULE_TARGETING_THE_MANAGER_SQL),
    ] {
        if !sql.is_empty() {
            run_sql(&built, sql).await;
        }
        let manager =
            check_list_against_reads(&built, Who::Manager, &all, &format!("Manager {phase}")).await;
        if phase == 0 {
            assert!(
                manager.0 == viewer.0 + 1 && manager.1 >= 3 && manager.1 + 1 == viewer.1,
                "a targeted Manager sees the incident of the rule group they are targeted through \
                 on top of the global ones (VEZHA-122), nothing else: {manager:?} {viewer:?}"
            );
        } else {
            assert_eq!(
                manager, viewer,
                "an untargeted Manager is held to the global ones"
            );
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_holder_of_a_legacy_access_grant_is_refused_by_the_incident_reads_as_by_the_list() {
    // `cluster_access_grants` is a table of older deployments: the holder passes the access check
    // (`has_cluster_access_db`) but has no member role, so the list answers 403 (nothing to
    // filter by). The by-id reads must not be MORE permissive: before this was fixed they took the
    // holder for a Viewer and read the global incidents. They answer the 403 of a caller without
    // access, the same bytes for a global and a hidden incident; an unknown id stays the 404 that
    // every caller gets before the access check (unchanged).
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().unwrap();
    let global = fixture.id("cluster_incident_id").to_string();
    let hidden = fixture.id("incident_id").to_string();
    let mut reads = Vec::new();
    for id in [global, hidden, NO_SUCH_INCIDENT.to_string()] {
        for (route, path, _) in incident_reads(&id) {
            reads.push((route, id.clone(), path));
        }
    }
    // the answers of an outsider with no grant (the table does not exist yet)
    let mut without = Vec::new();
    for (route, id, path) in &reads {
        let response = call(&built, Some(Who::Outsider), "GET", path, None).await;
        if id != NO_SUCH_INCIDENT {
            assert_eq!(response.status, StatusCode::FORBIDDEN, "{route}");
        }
        without.push(wire_bytes(&response));
    }
    run_sql(
        &built,
        "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
         INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ('{cluster_id}', '{outsider_user_id}')",
    )
    .await;
    let list = call(
        &built,
        Some(Who::Outsider),
        "GET",
        "/api/clusters/{cluster_id}/incidents",
        None,
    )
    .await;
    assert_eq!(
        list.status,
        StatusCode::FORBIDDEN,
        "the list refuses the holder"
    );
    assert_eq!(code_of(&list).as_deref(), Some("0x00040002"));
    for ((route, id, path), before) in reads.iter().zip(&without) {
        let response = call(&built, Some(Who::Outsider), "GET", path, None).await;
        // an id no row has is answered before any access check (404, as for every caller)
        let expected = if id == NO_SUCH_INCIDENT {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::FORBIDDEN
        };
        assert_eq!(
            response.status,
            expected,
            "{route} of {id}: {}",
            response.text()
        );
        assert_eq!(
            &wire_bytes(&response),
            before,
            "{route} of {id}: the holder is refused as a caller without access, whatever the incident"
        );
    }
}

async fn get_in_memory(built: &Built, token: &str, path: &str) -> HttpResponse {
    built
        .app
        .fetch(
            TestRequest::new("GET", path)
                .client_ip(&next_client_ip())
                .bearer(token),
        )
        .await
}

#[tokio::test]
async fn without_a_database_the_incident_list_and_the_by_id_reads_are_unfiltered_alike() {
    // The in-memory mode has no member roles: access is the owner or a platform admin, and the
    // list shows every incident of the cluster. The by-id reads show the same incidents (the
    // visibility predicate is a database-mode rule and must not leak into this path); the
    // metrics read exists only with a database (500, as before).
    assert_clean_environment();
    let built = super::characterization::build_memory_app(Env::Plain, &TestDirs::create()).await;
    let owner = built
        .app
        .stub
        .mint(&super::characterization::token_spec(Who::User, None));
    let admin = built
        .app
        .stub
        .mint(&super::characterization::token_spec(Who::Admin, None));
    let created = built
        .app
        .fetch(
            TestRequest::new("POST", "/api/clusters")
                .client_ip(&next_client_ip())
                .bearer(&owner)
                .json_body(r#"{"name":"in-memory"}"#),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let cluster = created.json()["id"].as_str().unwrap().to_string();
    let cluster_id = Uuid::parse_str(&cluster).unwrap();
    let (not_global, global) = (Uuid::new_v4(), Uuid::new_v4());
    {
        let mut store = built.app.state.store.write().await;
        for (id, is_global) in [(not_global, false), (global, true)] {
            store.incidents.insert(
                id,
                super::Incident {
                    id,
                    cluster_id,
                    server_id: None,
                    title: "in memory".to_string(),
                    incident_type: "MetricAlert".to_string(),
                    severity: "Warning".to_string(),
                    is_global,
                    started_at: Some(super::datetime::now()),
                    ended_at: None,
                    metadata_json: None,
                    acknowledged_at: None,
                    acknowledged_by: None,
                    created_at: super::datetime::now(),
                },
            );
        }
    }
    for token in [&owner, &admin] {
        let list =
            get_in_memory(&built, token, &format!("/api/clusters/{cluster}/incidents")).await;
        assert_eq!(list.status, StatusCode::OK, "{}", list.text());
        assert_eq!(
            list.json()["total"].as_i64(),
            Some(2),
            "both incidents are listed"
        );
        for id in [not_global, global] {
            let base = format!("/api/clusters/{cluster}/incidents/{id}");
            let one = get_in_memory(&built, token, &base).await;
            assert_eq!(one.status, StatusCode::OK, "{id}: {}", one.text());
            let events = get_in_memory(&built, token, &format!("{base}/events")).await;
            assert_eq!(events.status, StatusCode::OK, "{id}: {}", events.text());
            let metrics = get_in_memory(&built, token, &format!("{base}/metrics")).await;
            assert_eq!(
                metrics.status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{id}: the metrics read needs a database"
            );
        }
    }
}

// ---- VEZHA-124: the acknowledge route ---------------------------------------------------------
//
// Four defects of VEZHA-47's snapshots: a Manager acknowledged any non-global incident (the list
// and the three by-id reads hid it), a second acknowledge wrote another audit row, an ended
// incident was acknowledged (kept: owner decision, see TESTING.md) and no incident event
// recorded the acknowledgement. The write is the single statement `ACKNOWLEDGE_INCIDENT_SQL`.

const ACK_UNKNOWN_PATH: &str =
    "/api/clusters/{cluster_id}/incidents/00000000-0000-0000-0000-000000000000/acknowledge";

/// Three incidents of cluster A that the fixture does not have: a running and an ended one that
/// the rule targeting the Manager opened, and one of a rule that targets nobody.
const ACK_WORLD_SQL: &str = r#"
INSERT INTO incidents (id, cluster_id, title, server_id, type, severity, is_global, started_at, ended_at, created_at, metadata_json) VALUES
  ('a0000000-0000-0000-0000-000000000001', '{cluster_id}', 'ack: targeted, running', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '20 minutes', NULL, NOW() - interval '20 minutes', '{"rule_id":"{manager_rule_id}"}'),
  ('a0000000-0000-0000-0000-000000000002', '{cluster_id}', 'ack: targeted, ended', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '40 minutes', NOW() - interval '30 minutes', NOW() - interval '40 minutes', '{"rule_id":"{manager_rule_id}"}'),
  ('a0000000-0000-0000-0000-000000000003', '{cluster_id}', 'ack: rule of nobody', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '50 minutes', NULL, NOW() - interval '50 minutes', '{"rule_id":"{viewer_rule_id}"}');
"#;
const ACK_TARGETED: &str = "a0000000-0000-0000-0000-000000000001";
const ACK_TARGETED_ENDED: &str = "a0000000-0000-0000-0000-000000000002";
const ACK_NOBODYS: &str = "a0000000-0000-0000-0000-000000000003";

fn ack_path(id: &str) -> String {
    format!("/api/clusters/{{cluster_id}}/incidents/{id}/acknowledge")
}

async fn ack(built: &Built, who: Who, id: &str) -> HttpResponse {
    call(built, Some(who), "POST", &ack_path(id), None).await
}

/// What the acknowledge writes, as one string: the acknowledged incidents, the audit rows of the
/// action and the incident events of the kind `Acknowledged`, over the WHOLE database.
async fn ack_footprint(built: &Built) -> String {
    scalar(
        built,
        "SELECT (SELECT count(*) FROM incidents WHERE acknowledged_at IS NOT NULL)::text || ' acked, ' \
         || (SELECT count(*) FROM audit_log WHERE action = 'AcknowledgeIncident')::text || ' audit, ' \
         || (SELECT count(*) FROM incident_events WHERE event_type = 'Acknowledged')::text || ' events'",
    )
    .await
}

/// The acknowledger and time of one incident.
async fn acked_state(built: &Built, id: &str) -> String {
    scalar(
        built,
        &format!(
            "SELECT coalesce(acknowledged_by::text, '-') || ' ' || coalesce(acknowledged_at::text, '-') \
             FROM incidents WHERE id = '{id}'"
        ),
    )
    .await
}

/// The audit rows of the action and the `Acknowledged` events of one incident.
async fn ack_rows_of(built: &Built, id: &str) -> (String, String) {
    (
        scalar(
            built,
            &format!(
                "SELECT count(*)::text FROM audit_log \
                 WHERE action = 'AcknowledgeIncident' AND resource_id = '{id}'"
            ),
        )
        .await,
        scalar(
            built,
            &format!(
                "SELECT count(*)::text FROM incident_events \
                 WHERE event_type = 'Acknowledged' AND incident_id = '{id}'"
            ),
        )
        .await,
    )
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_manager_acknowledges_what_a_rule_of_theirs_opened_and_what_is_hidden_from_them_does_not_exist()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(&built, ACK_WORLD_SQL).await;
    let fixture = built.fixture.as_ref().unwrap();
    let hidden_fixture = fixture.id("incident_id").to_string();
    let global = fixture.id("cluster_incident_id").to_string();
    let manager_id = fixture.id("manager_user_id").to_string();
    let unknown = call(&built, Some(Who::Manager), "POST", ACK_UNKNOWN_PATH, None).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(code_of(&unknown).as_deref(), Some("0x00040018"));

    // (a) hidden from the Manager (no rule of theirs opened it): the answer of an unknown id, to
    // the byte, and nothing is written
    let before = ack_footprint(&built).await;
    for id in [hidden_fixture.as_str(), ACK_NOBODYS] {
        let refused = ack(&built, Who::Manager, id).await;
        assert_eq!(
            refused.status,
            StatusCode::NOT_FOUND,
            "{id}: {}",
            refused.text()
        );
        assert_eq!(
            wire_bytes(&refused),
            wire_bytes(&unknown),
            "{id}: a hidden incident answers with the very bytes of an unknown id"
        );
        assert_eq!(acked_state(&built, id).await.split(' ').next(), Some("-"));
    }
    assert_eq!(
        ack_footprint(&built).await,
        before,
        "a refusal writes nothing"
    );

    // the role gates come first: a Viewer is told about the role (403), whichever the incident;
    // an outsider about the cluster; a Manager about a global incident (not about visibility)
    let viewer = ack(&built, Who::Viewer, ACK_NOBODYS).await;
    assert_eq!(
        (viewer.status, code_of(&viewer).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x00040019"))
    );
    let outsider = ack(&built, Who::Outsider, ACK_NOBODYS).await;
    assert_eq!(
        (outsider.status, code_of(&outsider).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x00040017"))
    );
    let manager_global = ack(&built, Who::Manager, &global).await;
    assert_eq!(
        (manager_global.status, code_of(&manager_global).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x0004001A"))
    );
    assert_eq!(
        ack_footprint(&built).await,
        before,
        "the gates write nothing"
    );

    // (a) the incident a rule of the Manager opened is theirs to acknowledge
    let ok = ack(&built, Who::Manager, ACK_TARGETED).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    assert_eq!(ok.json()["acknowledgedBy"], manager_id);
    assert_eq!(
        ack_rows_of(&built, ACK_TARGETED).await,
        ("1".into(), "1".into())
    );

    // the rule is re-targeted: the Manager's incident is no longer theirs, at once
    run_sql(&built, UNTARGET_THE_MANAGER_SQL).await;
    let after_untarget = ack(&built, Who::Manager, ACK_TARGETED_ENDED).await;
    assert_eq!(
        wire_bytes(&after_untarget),
        wire_bytes(&unknown),
        "no rule targets the Manager any more"
    );
    assert_eq!(
        ack_rows_of(&built, ACK_TARGETED_ENDED).await,
        ("0".into(), "0".into())
    );

    // whoever sees everything still acknowledges a hidden incident
    for (who, id) in [
        (Who::ClusterAdmin, hidden_fixture.as_str()),
        (Who::Admin, ACK_NOBODYS),
    ] {
        let ok = ack(&built, who, id).await;
        assert_eq!(ok.status, StatusCode::OK, "{who:?} {id}: {}", ok.text());
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_manager_acknowledges_exactly_the_incidents_the_list_shows_them() {
    // The consistency test with the list (as for the three by-id reads): over every incident of
    // the fixture and of the edge data, before and after no rule targets the Manager. Global ones
    // are the Admin's (403, as before); a listed one is acknowledged; a hidden one is not found.
    let (built, _client) = world_with_the_edge_incidents().await;
    let unknown = call(&built, Some(Who::Manager), "POST", ACK_UNKNOWN_PATH, None).await;
    for phase in 0..2 {
        if phase == 1 {
            run_sql(&built, UNTARGET_THE_MANAGER_SQL).await;
        }
        let listed = listed_incident_ids(&built, Who::Manager).await;
        let globals = scalar(
            &built,
            "SELECT string_agg(id::text, ',') FROM incidents \
             WHERE cluster_id = '{cluster_id}' AND is_global",
        )
        .await;
        let (mut acknowledged, mut hidden, mut gated) = (0, 0, 0);
        for id in cluster_incident_ids(&built).await {
            let response = ack(&built, Who::Manager, &id).await;
            if globals.contains(&id) {
                gated += 1;
                assert_eq!(
                    response.status,
                    StatusCode::FORBIDDEN,
                    "{id} (phase {phase})"
                );
                assert_eq!(code_of(&response).as_deref(), Some("0x0004001A"));
            } else if listed.contains(&id) {
                acknowledged += 1;
                assert_eq!(
                    response.status,
                    StatusCode::OK,
                    "{id} (phase {phase}): {}",
                    response.text()
                );
            } else {
                hidden += 1;
                assert_eq!(
                    wire_bytes(&response),
                    wire_bytes(&unknown),
                    "{id} (phase {phase}): the list hides it"
                );
            }
        }
        assert!(
            gated >= 4 && hidden >= 10,
            "{gated} {hidden} (phase {phase})"
        );
        assert_eq!(
            acknowledged > 0,
            phase == 0,
            "phase {phase}: {acknowledged}"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_second_acknowledge_changes_nothing_and_answers_as_the_first_did() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(&built, ACK_WORLD_SQL).await;
    let fixture = built.fixture.as_ref().unwrap();
    let manager_id = fixture.id("manager_user_id").to_string();
    let already = fixture.id("acked_incident_id").to_string();

    let first = ack(&built, Who::Manager, ACK_TARGETED).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    assert_eq!(first.json()["acknowledgedBy"], manager_id);
    let state = acked_state(&built, ACK_TARGETED).await;
    let footprint = ack_footprint(&built).await;
    assert_eq!(
        ack_rows_of(&built, ACK_TARGETED).await,
        ("1".into(), "1".into())
    );
    for who in [Who::Owner, Who::ClusterAdmin, Who::Admin, Who::Manager] {
        let again = ack(&built, who, ACK_TARGETED).await;
        assert_eq!(
            wire_bytes(&again),
            wire_bytes(&first),
            "{who:?}: the same 200 body, the first acknowledger"
        );
    }
    assert_eq!(
        acked_state(&built, ACK_TARGETED).await,
        state,
        "acknowledger and time kept"
    );
    assert_eq!(
        ack_footprint(&built).await,
        footprint,
        "no second audit row, no second event"
    );
    assert_eq!(
        ack_rows_of(&built, ACK_TARGETED).await,
        ("1".into(), "1".into())
    );

    // an incident acknowledged before this change has no event and gets none now
    let state = acked_state(&built, &already).await;
    let again = ack(&built, Who::Owner, &already).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
    assert_eq!(
        again.json()["acknowledgedBy"],
        fixture.id("admin_user_id").to_string()
    );
    assert_eq!(acked_state(&built, &already).await, state);
    assert_eq!(
        ack_rows_of(&built, &already).await,
        ("0".into(), "0".into())
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_ended_incident_is_still_acknowledged_and_its_end_is_not_touched() {
    // Owner decision (TESTING.md, VEZHA-124): an incident is ENDED when `ended_at` is set (the
    // evaluator's `AutoResolved` sets it and nothing else: there is no status column). The list
    // of the web UI offers the button on an ended, unacknowledged incident and its click handler
    // has no error branch, so a refusal would be a button that does nothing: kept, as before.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let ended = built
        .fixture
        .as_ref()
        .unwrap()
        .id("resolved_incident_id")
        .to_string();
    let end_of = format!("SELECT ended_at::text FROM incidents WHERE id = '{ended}'");
    let ended_at = scalar(&built, &end_of).await;
    let response = ack(&built, Who::Owner, &ended).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert!(response.json()["acknowledgedAt"].is_string());
    assert!(response.json()["endedAt"].is_string());
    assert_eq!(scalar(&built, &end_of).await, ended_at);
    assert_eq!(ack_rows_of(&built, &ended).await, ("1".into(), "1".into()));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_acknowledgement_is_an_incident_event_the_events_route_lists() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().unwrap();
    let open = fixture.id("meta_incident_id").to_string();
    let global = fixture.id("cluster_incident_id").to_string();
    let owner_id = fixture.id("owner_user_id").to_string();
    let admin_id = fixture.id("admin_user_id").to_string();
    let events_path = |id: &str| format!("/api/clusters/{{cluster_id}}/incidents/{id}/events");

    let before = call(&built, Some(Who::Owner), "GET", &events_path(&open), None)
        .await
        .json();
    assert_eq!(before.as_array().unwrap().len(), 1, "{before}");
    let response = ack(&built, Who::Owner, &open).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let after = call(&built, Some(Who::Owner), "GET", &events_path(&open), None)
        .await
        .json();
    let events = after.as_array().unwrap();
    assert_eq!(events.len(), 2, "{after}");
    assert_eq!(
        events[0], before[0],
        "the existing event is unchanged, to the field"
    );
    assert_eq!(events[1]["eventType"], "Acknowledged");
    assert_eq!(events[1]["message"], format!("Acknowledged by {owner_id}"));
    let mut keys: Vec<_> = events[1].as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        ["createdAt", "eventType", "id", "message"],
        "the payload shape is the old one"
    );
    // a second acknowledge lists no second event
    ack(&built, Who::ClusterAdmin, &open).await;
    let again = call(&built, Some(Who::Owner), "GET", &events_path(&open), None)
        .await
        .json();
    assert_eq!(again, after);

    // a Viewer reads the event of a global incident, as every event of it
    let ok = ack(&built, Who::ClusterAdmin, &global).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    let viewer = call(
        &built,
        Some(Who::Viewer),
        "GET",
        &events_path(&global),
        None,
    )
    .await
    .json();
    let last = viewer.as_array().unwrap().last().unwrap();
    assert_eq!(last["eventType"], "Acknowledged");
    assert_eq!(last["message"], format!("Acknowledged by {admin_id}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn parallel_acknowledges_through_the_route_leave_one_acknowledger_one_event_one_audit_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(&built, ACK_WORLD_SQL).await;
    let before = ack_footprint(&built).await;
    let callers = [Who::Owner, Who::ClusterAdmin, Who::Manager, Who::Admin];
    let answers = futures_util::future::join_all(
        (0..12).map(|i| ack(&built, callers[i % callers.len()], ACK_TARGETED)),
    )
    .await;
    for answer in &answers {
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
        assert_eq!(
            answer.json()["acknowledgedBy"],
            answers[0].json()["acknowledgedBy"]
        );
        assert_eq!(
            answer.json()["acknowledgedAt"],
            answers[0].json()["acknowledgedAt"]
        );
    }
    assert_eq!(
        ack_rows_of(&built, ACK_TARGETED).await,
        ("1".into(), "1".into())
    );
    assert_ne!(ack_footprint(&built).await, before);
    let winner = acked_state(&built, ACK_TARGETED).await;
    let audit_actor = scalar(
        &built,
        &format!("SELECT actor_id::text FROM audit_log WHERE resource_id = '{ACK_TARGETED}'"),
    )
    .await;
    assert_eq!(
        winner.split(' ').next(),
        Some(audit_actor.as_str()),
        "the audit row is the winner's"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_statement_run_by_parallel_sessions_changes_one_row_and_writes_one_event_and_one_audit_row()
 {
    // Sessions of several backends (each with its own connection), not the one shared connection
    // of one backend: the guard `acknowledged_at IS NULL` is on the row the UPDATE locks, so the
    // statement that waited re-checks it after the first commit and changes nothing.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(&built, ACK_WORLD_SQL).await;
    let fixture = built.fixture.as_ref().unwrap();
    let cluster = fixture.id("cluster_id");
    let incident = Uuid::parse_str(ACK_TARGETED).unwrap();
    let url = built.app.db.as_ref().unwrap().url().to_string();
    let actors = [
        fixture.id("owner_user_id"),
        fixture.id("admin_user_id"),
        fixture.id("manager_user_id"),
    ];
    let mut sessions = Vec::new();
    for n in 0..9 {
        sessions.push(
            connect_postgres(&url, &format!("vezha124-race-{n}"))
                .await
                .unwrap(),
        );
    }
    let changed =
        futures_util::future::join_all(sessions.iter().enumerate().map(|(n, session)| {
            let actor = actors[n % actors.len()];
            async move {
                let ip: Option<String> = None;
                session
                    .query_one(
                        crate::ACKNOWLEDGE_INCIDENT_SQL,
                        &[&incident, &cluster, &actor, &ip],
                    )
                    .await
                    .expect("the statement")
                    .get::<_, i64>("changed")
            }
        }))
        .await;
    assert_eq!(
        changed.iter().sum::<i64>(),
        1,
        "{changed:?}: exactly one statement changed the row"
    );
    assert_eq!(
        ack_rows_of(&built, ACK_TARGETED).await,
        ("1".into(), "1".into())
    );
    let winner = acked_state(&built, ACK_TARGETED).await;
    let event = scalar(
        &built,
        &format!(
            "SELECT message FROM incident_events \
             WHERE incident_id = '{ACK_TARGETED}' AND event_type = 'Acknowledged'"
        ),
    )
    .await;
    let acknowledger = winner.split(' ').next().unwrap();
    assert_eq!(event, format!("Acknowledged by {acknowledger}"));
}

/// The plain tier, no database: the write of the acknowledge is ONE statement (a `WITH` of the
/// guarded UPDATE and the event and audit inserts that read from it), and the handler runs it
/// once, after the role gates and the visibility check, with no second write and no message.
#[test]
fn the_acknowledge_is_one_statement_and_the_handler_checks_visibility_before_running_it() {
    let sql = crate::ACKNOWLEDGE_INCIDENT_SQL;
    assert!(sql.starts_with("WITH "), "{sql}");
    assert!(!sql.contains(';'), "one statement only: {sql}");
    assert!(!sql.to_uppercase().contains("BEGIN"));
    for part in [
        "UPDATE incidents SET acknowledged_at = NOW()",
        "AND acknowledged_at IS NULL",
        "INSERT INTO incident_events",
        "'Acknowledged'",
        "INSERT INTO audit_log",
        "'AcknowledgeIncident'",
    ] {
        assert_eq!(sql.matches(part).count(), 1, "{part}");
    }
    assert_eq!(
        sql.matches("FROM acked").count(),
        3,
        "the event, the audit row and the answer read from the UPDATE"
    );

    let source = include_str!("main.rs");
    let start = source.find("async fn acknowledge_incident(").unwrap();
    let body = &source[start..];
    let body = &body[..body.find("\n}\n").unwrap()];
    assert_eq!(body.matches("ACKNOWLEDGE_INCIDENT_SQL").count(), 1);
    assert_eq!(body.matches(".execute(").count(), 0, "no second write");
    assert!(
        !body.contains("write_audit_log"),
        "the audit row is in the statement"
    );
    assert!(!body.contains("BEGIN") && !body.contains("transaction"));
    assert!(
        !body.contains("publish") && !body.contains("nats"),
        "no new message"
    );
    let run = body.find("ACKNOWLEDGE_INCIDENT_SQL").unwrap();
    let gate_viewer = body.find("0x00040019").expect("the Viewer gate");
    let gate_global = body.find("0x0004001A").expect("the global gate");
    let visible = body
        .find("ensure_incident_visible(")
        .expect("the visibility check");
    assert!(
        gate_viewer < visible && gate_global < visible,
        "the role gates come first"
    );
    assert!(visible < run, "the visibility check comes before the write");
}

// ---- VEZHA-235: the platform-wide limits on verification mail --------------------------------
//
// VEZHA-201 bounds one ACCOUNT (30 mails a day). With self-service registration N accounts were
// N x 30 mails a day from the platform's SMTP identity. The limits under test (global daily
// ceiling in the database, per client address and per recipient domain in memory) are in
// `verification_mail_guard`; the tests that need no database are in
// `verification_mail_guard_tests`.

use crate::verification_mail_guard::{Refusal, VerificationMailGuard, VerificationMailLimits};

/// Fixture user names (the `{name}` ids of the seed) of the four members that can sign in.
const MEMBERS: [(Who, &str); 4] = [
    (Who::Owner, "owner_user_id"),
    (Who::Viewer, "user_id"),
    (Who::Manager, "manager_user_id"),
    (Who::ClusterAdmin, "admin_user_id"),
];

fn mail_guard(built: &Built) -> &VerificationMailGuard {
    &built.app.state.verification_mail
}

fn set_mail_limits(built: &Built, ceiling: u32, per_ip: u32, per_domain: u32) {
    mail_guard(built).set_limits_for_test(VerificationMailLimits {
        daily_ceiling: ceiling,
        per_ip_per_hour: per_ip,
        per_domain_per_day: per_domain,
    });
}

/// Puts the clock of the guard (and with it the per-user and per-address logs of the route) at
/// `hour` o'clock UTC of the NEXT UTC day, so a test is far from a midnight whatever time it runs.
fn put_clock_at(built: &Built, hour: i64) {
    let guard = mail_guard(built);
    let now = crate::datetime::unix_secs(guard.now());
    let target = (now.div_euclid(86_400) + 1) * 86_400 + hour * 3600;
    guard.advance_clock_for_test(target - now);
}

/// Moves the clock to `seconds` past the next 00:00 UTC.
fn advance_clock_past_midnight(built: &Built, seconds: i64) {
    let guard = mail_guard(built);
    let now = crate::datetime::unix_secs(guard.now());
    guard.advance_clock_for_test(86_400 - now.rem_euclid(86_400) + seconds);
}

/// A send-otp of `who` on channel number `n`, from the client address `forwarded_for` (the
/// harness plays one trusted proxy: the LAST entry is the client).
async fn send_from(built: &Built, who: Who, n: u32, forwarded_for: &str) -> HttpResponse {
    let fixture = built.fixture.as_ref().expect("a database app");
    let token = built
        .app
        .stub
        .mint(&super::characterization::token_spec(who, Some(fixture)));
    built
        .app
        .fetch(
            TestRequest::new(
                "POST",
                &format!("/api/notifications/channels/{}/send-otp", channel_uuid(n)),
            )
            .client_ip(forwarded_for)
            .bearer(&token),
        )
        .await
}

fn is_refused_with(response: &HttpResponse, refusal: Refusal) -> bool {
    (response.status, code_of(response))
        == (
            StatusCode::TOO_MANY_REQUESTS,
            Some(format!("0x{:08X}", refusal.code())),
        )
}

/// The `Retry-After` of an answer, in seconds.
fn retry_after_of(response: &HttpResponse) -> Option<u64> {
    response
        .headers
        .get("retry-after")?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

/// What the global ceiling has counted (all days): the sum of the day counters.
async fn mails_counted_by_the_ceiling(built: &Built) -> String {
    scalar(
        built,
        "SELECT coalesce(sum(sent), 0)::text FROM email_verification_daily_total",
    )
    .await
}

/// How many verification mails the user's own log holds (0 when it has no row).
async fn per_user_sends(built: &Built, user: &str) -> String {
    scalar(
        built,
        &format!(
            "SELECT coalesce(max(cardinality(sent_at)), 0)::text \
             FROM email_verification_user_sends WHERE user_id = '{{{user}}}'"
        ),
    )
    .await
}

/// `count` unverified Email channels for `user`, numbered from `first`, at `address(n)`.
async fn add_channels(
    built: &Built,
    user: &str,
    first: u32,
    count: u32,
    address: impl Fn(u32) -> String,
) {
    for n in first..first + count {
        add_email_channel(built, n, user, &address(n)).await;
    }
}

/// THE ABUSE: accounts are cheap, one source and one victim domain. Three accounts at one client
/// address, each with the daily cap of 30 channels at its own mailbox: before VEZHA-235 all 90
/// mails left the platform (the per-user cap counted each account alone). Now the source is
/// stopped at the per-hour budget of 20 mails, with the fixed 429 `0x0006001D`, Retry-After, no
/// count and no address; nothing is mailed or stored for the refused ones; the refused request
/// took nothing from the user's own allowance; another address is not affected.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn three_accounts_at_one_address_are_stopped_at_the_source_budget_not_at_ninety_mails() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    for (index, (_, user)) in MEMBERS.iter().take(3).enumerate() {
        let first = index as u32 * 30 + 1;
        add_channels(&built, user, first, 30, |n| format!("u{n}@box{n}.test")).await;
    }
    let source = "203.0.113.50";
    let mut answers = Vec::new();
    for n in 1..=90u32 {
        let who = MEMBERS[((n - 1) / 30) as usize].0;
        answers.push(send_from(&built, who, n, source).await);
    }
    let sent = answers
        .iter()
        .filter(|a| a.status == StatusCode::OK)
        .count();
    assert_eq!(sent, 20, "the source budget of 20 an hour decides, not 90");
    assert!(
        answers[..20].iter().all(|a| a.status == StatusCode::OK),
        "the first twenty go through"
    );
    for refused in &answers[20..] {
        assert!(
            is_refused_with(refused, Refusal::PerSource),
            "{}",
            refused.text()
        );
        assert!(retry_after_of(refused).is_some_and(|secs| secs > 0));
        assert_refusal_says_nothing_about_addresses_or_counts(refused, "box");
    }
    assert_eq!(mails(&built), 20, "nobody was mailed by a refused request");
    assert_eq!(mails_counted_by_the_ceiling(&built).await, "20");
    assert_eq!(
        per_user_sends(&built, "owner_user_id").await,
        "20",
        "the refused requests of the owner took nothing from its daily allowance"
    );
    assert_eq!(per_user_sends(&built, "user_id").await, "0");
    // another client address is not affected
    let other = send_from(&built, Who::Viewer, 31, "203.0.113.51").await;
    assert_eq!(other.status, StatusCode::OK, "{}", other.text());
    assert_eq!(mails(&built), 21);
}

/// The per-source key is the address the proxy appended, never what the caller wrote: rotating
/// the entries to its left is no new source, and only another proxy entry is. Once the hour is
/// over the source is let in again; an IPv6 caller is its /64.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_source_budget_keys_on_the_proxys_entry_not_on_a_forged_header_and_resets_after_an_hour()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    set_mail_limits(&built, 0, 20, 0);
    put_clock_at(&built, 12);
    add_channels(&built, "owner_user_id", 1, 14, |n| {
        format!("u{n}@box{n}.test")
    })
    .await;
    add_channels(&built, "user_id", 15, 14, |n| format!("u{n}@box{n}.test")).await;
    let source = "203.0.113.60";
    for n in 1..=14 {
        let sent = send_from(&built, Who::Owner, n, source).await;
        assert_eq!(sent.status, StatusCode::OK, "send {n}: {}", sent.text());
    }
    for n in 15..=20 {
        // the viewer rotates a forged first entry: still the same source
        let forged = format!("198.51.100.{n}, {source}");
        let sent = send_from(&built, Who::Viewer, n, &forged).await;
        assert_eq!(sent.status, StatusCode::OK, "send {n}: {}", sent.text());
    }
    for n in 21..=28 {
        let forged = format!("198.51.100.{n}, 192.0.2.{n}, {source}");
        let refused = send_from(&built, Who::Viewer, n, &forged).await;
        assert!(
            is_refused_with(&refused, Refusal::PerSource),
            "a forged header is no new source (send {n}): {}",
            refused.text()
        );
    }
    assert_eq!(per_user_sends(&built, "user_id").await, "6");
    // a different entry written by the PROXY is another source
    let other = send_from(&built, Who::Viewer, 21, "198.51.100.1, 203.0.113.61").await;
    assert_eq!(other.status, StatusCode::OK, "{}", other.text());
    // an hour later the window is over
    let still = send_from(&built, Who::Viewer, 22, source).await;
    assert!(is_refused_with(&still, Refusal::PerSource));
    mail_guard(&built).advance_clock_for_test(3601);
    let again = send_from(&built, Who::Viewer, 22, source).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
    // its IPv6 /64 is one source too
    set_mail_limits(&built, 0, 1, 0);
    let first = send_from(&built, Who::Viewer, 23, "2001:db8:5:6::1").await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    let same_prefix = send_from(&built, Who::Viewer, 24, "2001:db8:5:6:aaaa::9").await;
    assert!(is_refused_with(&same_prefix, Refusal::PerSource));
}

/// A caller that cannot be told apart (with one trusted proxy: a request that carries no entry of
/// the proxy's) is not limited per source (the TCP peer is the proxy, and a shared bucket would
/// let one caller use up everybody's allowance), but the per-user cap still holds.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_caller_that_cannot_be_told_apart_is_not_limited_per_source() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    set_mail_limits(&built, 0, 3, 0);
    add_channels(&built, "owner_user_id", 1, 6, |n| {
        format!("u{n}@box{n}.test")
    })
    .await;
    let fixture = built.fixture.as_ref().unwrap();
    let token = built.app.stub.mint(&super::characterization::token_spec(
        Who::Owner,
        Some(fixture),
    ));
    for n in 1..=6 {
        let response = built
            .app
            .fetch(
                TestRequest::new(
                    "POST",
                    &format!("/api/notifications/channels/{}/send-otp", channel_uuid(n)),
                )
                .no_client_ip()
                .bearer(&token),
            )
            .await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "send {n}: {}",
            response.text()
        );
    }
    assert_eq!(mail_guard(&built).tracked().0, 0, "no key, nothing tracked");
    assert_eq!(
        mail_guard(&built).indistinct_count(),
        6,
        "with one trusted proxy a request without its entry is counted (and logged once per ten minutes)"
    );
}

/// THE GLOBAL CEILING. However many accounts and addresses, at most the ceiling is sent in a UTC
/// day: here 40 (the owner's 30 and ten of the viewer's); the next request, from any account, is
/// refused with the fixed 429 `0x0006001F` and Retry-After, mails nobody, and takes nothing from
/// the per-user allowance. At 00:00 UTC the counter rolls over and mail flows again; the old day's
/// row stays (a week of rows, then they go).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_global_ceiling_stops_the_platform_and_rolls_over_at_midnight_utc() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    set_mail_limits(&built, 40, 0, 0);
    put_clock_at(&built, 12);
    add_channels(&built, "owner_user_id", 1, 30, |n| {
        format!("u{n}@box{n}.test")
    })
    .await;
    add_channels(&built, "user_id", 31, 12, |n| format!("u{n}@box{n}.test")).await;
    add_channels(&built, "manager_user_id", 43, 3, |n| {
        format!("u{n}@box{n}.test")
    })
    .await;
    for n in 1..=30 {
        let sent = send_from(&built, Who::Owner, n, &format!("203.0.113.{n}")).await;
        assert_eq!(sent.status, StatusCode::OK, "send {n}: {}", sent.text());
    }
    for n in 31..=40 {
        let sent = send_from(&built, Who::Viewer, n, &format!("203.0.113.{n}")).await;
        assert_eq!(sent.status, StatusCode::OK, "send {n}: {}", sent.text());
    }
    assert_eq!(mails(&built), 40);
    let refused = send_from(&built, Who::Viewer, 41, "203.0.113.41").await;
    assert!(
        is_refused_with(&refused, Refusal::Ceiling),
        "{}",
        refused.text()
    );
    assert!(retry_after_of(&refused).is_some_and(|secs| secs > 0));
    assert_refusal_says_nothing_about_addresses_or_counts(&refused, "box");
    let other_account = send_from(&built, Who::Manager, 43, "203.0.113.200").await;
    assert!(
        is_refused_with(&other_account, Refusal::Ceiling),
        "{}",
        other_account.text()
    );
    assert_eq!(mails(&built), 40, "a refused request mails nobody");
    assert_eq!(
        mails_counted_by_the_ceiling(&built).await,
        "40",
        "and counts nothing"
    );
    assert_eq!(
        per_user_sends(&built, "user_id").await,
        "10",
        "the refused request of the viewer took nothing from its daily allowance"
    );
    assert_eq!(per_user_sends(&built, "manager_user_id").await, "0");
    assert_eq!(mail_guard(&built).refused_count(Refusal::Ceiling), 2);

    // 00:00 UTC: a new day, a new counter
    advance_clock_past_midnight(&built, 30);
    let next_day = send_from(&built, Who::Manager, 43, "203.0.113.200").await;
    assert_eq!(next_day.status, StatusCode::OK, "{}", next_day.text());
    assert_eq!(mails(&built), 41);
    assert_eq!(
        scalar(
            &built,
            "SELECT string_agg(sent::text, ',' ORDER BY day_start) FROM email_verification_daily_total"
        )
        .await,
        "40,1",
        "yesterday's 40 and today's first"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT (extract(epoch FROM max(day_start))::bigint % 86400)::text \
             FROM email_verification_daily_total"
        )
        .await,
        "0",
        "a day is keyed by its 00:00 UTC"
    );
}

/// The ceiling is exact however the requests arrive: twenty parallel sends against a ceiling of
/// fifteen let exactly fifteen through (one statement checks and counts), and the five refused
/// took nothing from the user's own allowance.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn twenty_parallel_sends_let_exactly_the_ceiling_through() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    set_mail_limits(&built, 15, 0, 0);
    add_channels(&built, "owner_user_id", 1, 20, |n| {
        format!("u{n}@box{n}.test")
    })
    .await;
    let sources: Vec<String> = (1..=20).map(|n| format!("203.0.113.{n}")).collect();
    let answers = futures_util::future::join_all(
        sources
            .iter()
            .enumerate()
            .map(|(i, source)| send_from(&built, Who::Owner, i as u32 + 1, source)),
    )
    .await;
    let sent = answers
        .iter()
        .filter(|a| a.status == StatusCode::OK)
        .count();
    let refused = answers
        .iter()
        .filter(|a| is_refused_with(a, Refusal::Ceiling))
        .count();
    assert_eq!(
        (sent, refused),
        (15, 5),
        "{:?}",
        answers.iter().map(|a| a.text()).collect::<Vec<_>>()
    );
    assert_eq!(mails(&built), 15);
    assert_eq!(mails_counted_by_the_ceiling(&built).await, "15");
    assert_eq!(per_user_sends(&built, "owner_user_id").await, "15");
}

/// THE DOMAIN BUDGET. Whoever sends, at most 50 mails a day go to the addresses of one domain
/// (case and a display name do not make another): here the owner's 30 and the viewer's 20; the
/// next one, from another account, is refused with the fixed 429 `0x0006001E`, and it took
/// nothing from the other budgets or from the user's allowance. Another domain is not affected,
/// and a day later the domain is open again.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn one_victim_domain_is_mailed_at_most_fifty_times_a_day_whoever_sends() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    set_mail_limits(&built, 2000, 0, 50);
    add_channels(&built, "owner_user_id", 1, 30, |n| match n % 3 {
        0 => format!("v{n}@Target.Test"),
        1 => format!("v{n}@target.test"),
        _ => format!("Person {n} <v{n}@TARGET.TEST>"),
    })
    .await;
    add_channels(&built, "user_id", 31, 20, |n| format!("v{n}@target.test")).await;
    add_email_channel(&built, 51, "manager_user_id", "late@target.test").await;
    add_email_channel(&built, 52, "manager_user_id", "Another <late2@TARGET.test>").await;
    add_email_channel(&built, 53, "manager_user_id", "fine@elsewhere.test").await;
    for n in 1..=30 {
        let sent = send_from(&built, Who::Owner, n, "203.0.113.70").await;
        assert_eq!(sent.status, StatusCode::OK, "send {n}: {}", sent.text());
    }
    for n in 31..=50 {
        let sent = send_from(&built, Who::Viewer, n, "203.0.113.71").await;
        assert_eq!(sent.status, StatusCode::OK, "send {n}: {}", sent.text());
    }
    for n in [51, 52] {
        let refused = send_from(&built, Who::Manager, n, "203.0.113.72").await;
        assert!(
            is_refused_with(&refused, Refusal::PerDomain),
            "{}",
            refused.text()
        );
        assert!(retry_after_of(&refused).is_some_and(|secs| secs > 0));
        assert_refusal_says_nothing_about_addresses_or_counts(&refused, "target");
    }
    assert_eq!(mails(&built), 50);
    assert_eq!(
        mails_counted_by_the_ceiling(&built).await,
        "50",
        "refused: not counted"
    );
    assert_eq!(per_user_sends(&built, "manager_user_id").await, "0");
    let elsewhere = send_from(&built, Who::Manager, 53, "203.0.113.72").await;
    assert_eq!(elsewhere.status, StatusCode::OK, "{}", elsewhere.text());
    assert_eq!(per_user_sends(&built, "manager_user_id").await, "1");
    assert_eq!(mail_guard(&built).refused_count(Refusal::PerDomain), 2);
    // a day later the domain is open again
    mail_guard(&built).advance_clock_for_test(24 * 3600 + 5);
    let later = send_from(&built, Who::Manager, 51, "203.0.113.72").await;
    assert_eq!(later.status, StatusCode::OK, "{}", later.text());
}

/// What the limits took is GIVEN BACK when the existing per-address cap then refuses the request:
/// the mail was never sent, so it must not use up the domain budget or the ceiling that others
/// share. Three sends to one address pass; three more attempts at it are refused by the address
/// cap (`0x00060019`, unchanged) and cost the domain and the ceiling nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_request_the_address_cap_refuses_gives_back_what_the_platform_limits_took() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    set_mail_limits(&built, 1000, 100, 5);
    add_email_channel(&built, 1, "owner_user_id", "x@give.test").await;
    for (n, name) in [(2, "y"), (3, "z"), (4, "w")] {
        add_email_channel(&built, n, "owner_user_id", &format!("{name}@give.test")).await;
    }
    let channel = Uuid::parse_str(&channel_uuid(1)).unwrap();
    for _ in 0..3 {
        skip_resend_guard(&built, channel).await;
        let sent = send_from(&built, Who::Owner, 1, "203.0.113.80").await;
        assert_eq!(sent.status, StatusCode::OK, "{}", sent.text());
    }
    for _ in 0..3 {
        skip_resend_guard(&built, channel).await;
        let refused = send_from(&built, Who::Owner, 1, "203.0.113.80").await;
        assert!(is_address_capped(&refused), "{}", refused.text());
    }
    assert_eq!(mails_counted_by_the_ceiling(&built).await, "3");
    // two more mails fit in the domain's five: none of the refused attempts used one up
    for n in [2, 3] {
        let sent = send_from(&built, Who::Owner, n, "203.0.113.80").await;
        assert_eq!(sent.status, StatusCode::OK, "send {n}: {}", sent.text());
    }
    let over = send_from(&built, Who::Owner, 4, "203.0.113.80").await;
    assert!(
        is_refused_with(&over, Refusal::PerDomain),
        "{}",
        over.text()
    );
    assert_eq!(mails_counted_by_the_ceiling(&built).await, "5");
    assert_eq!(mails(&built), 5);
}

/// The same when the existing PER-USER cap refuses (`0x0006001C`, unchanged): thirty sends pass,
/// the next attempts are refused by the user cap and leave the ceiling at thirty.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_request_the_user_cap_refuses_gives_back_what_the_platform_limits_took() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    set_mail_limits(&built, 1000, 0, 0);
    add_channels(&built, "owner_user_id", 1, 33, |n| {
        format!("u{n}@box{n}.test")
    })
    .await;
    for n in 1..=30 {
        let sent = send_from(&built, Who::Owner, n, "203.0.113.90").await;
        assert_eq!(sent.status, StatusCode::OK, "send {n}: {}", sent.text());
    }
    for n in 31..=33 {
        let refused = send_from(&built, Who::Owner, n, "203.0.113.90").await;
        assert!(is_user_capped(&refused), "{}", refused.text());
    }
    assert_eq!(mails_counted_by_the_ceiling(&built).await, "30");
    assert_eq!(mails(&built), 30);
}

/// A NORMAL USER is not affected by the defaults: three mails to three of its own addresses from
/// one address, and the limits count them and nothing more.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_normal_user_is_not_affected_by_the_default_limits() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    assert_eq!(
        mail_guard(&built).limits(),
        VerificationMailLimits::default(),
        "the app runs on the defaults"
    );
    add_email_channel(&built, 1, "owner_user_id", "me@work.test").await;
    add_email_channel(&built, 2, "owner_user_id", "me@home.test").await;
    add_email_channel(&built, 3, "owner_user_id", "Me <me@mobile.test>").await;
    for n in 1..=3 {
        let sent = send_from(&built, Who::Owner, n, "203.0.113.95").await;
        assert_eq!(sent.status, StatusCode::OK, "send {n}: {}", sent.text());
    }
    assert_eq!(mails(&built), 3);
    assert_eq!(mails_counted_by_the_ceiling(&built).await, "3");
    assert_eq!(per_user_sends(&built, "owner_user_id").await, "3");
}

/// Every limit can be turned off (0): nothing is counted then.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn with_every_limit_off_nothing_is_counted() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    set_mail_limits(&built, 0, 0, 0);
    add_channels(&built, "owner_user_id", 1, 25, |n| {
        format!("u{n}@same.test")
    })
    .await;
    for n in 1..=25 {
        let sent = send_from(&built, Who::Owner, n, "203.0.113.97").await;
        assert_eq!(sent.status, StatusCode::OK, "send {n}: {}", sent.text());
    }
    assert_eq!(mails_counted_by_the_ceiling(&built).await, "0");
    assert_eq!(mail_guard(&built).tracked(), (0, 0));
}

/// An existing database that has no day counter yet gets it from the start-up script, which is
/// idempotent and keeps what is there.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_schema_script_adds_the_day_counter_to_an_existing_database() {
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let client = raw_client(&db, "schema-probe-235").await;
    client
        .batch_execute("DROP TABLE email_verification_daily_total")
        .await
        .expect("an older database has none of it");
    for _ in 0..2 {
        client
            .batch_execute(super::BUSINESS_SCHEMA_SQL)
            .await
            .expect("the start-up script runs on the existing database, twice");
    }
    client
        .batch_execute(
            "INSERT INTO email_verification_daily_total (day_start, sent) \
             VALUES ('2026-01-01T00:00:00Z', 7)",
        )
        .await
        .expect("the table takes a row");
    client
        .batch_execute(super::BUSINESS_SCHEMA_SQL)
        .await
        .expect("and the script keeps it");
    let row = client
        .query_one(
            "SELECT count(*), sum(sent)::bigint FROM email_verification_daily_total",
            &[],
        )
        .await
        .expect("read back");
    assert_eq!((row.get::<_, i64>(0), row.get::<_, i64>(1)), (1, 7));
}

/// The table keeps a week of days: a send purges the older rows, and the ones of the last week
/// stay. (A row per day, never more than about eight.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_day_counter_table_keeps_a_week_of_rows_and_no_more() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    set_mail_limits(&built, 100, 0, 0);
    // the guard's day is the real day (no clock moved): rows of 20, 9 and 3 days ago
    run_sql(
        &built,
        "INSERT INTO email_verification_daily_total (day_start, sent) VALUES \
         (date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '20 days', 5), \
         (date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '9 days', 5), \
         (date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '3 days', 5)",
    )
    .await;
    add_email_channel(&built, 1, "owner_user_id", "old@box.test").await;
    let sent = send_from(&built, Who::Owner, 1, "203.0.113.99").await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text());
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM email_verification_daily_total"
        )
        .await,
        "2",
        "the two rows older than a week are gone; the one of three days ago and today's stay"
    );
}

// ---- QA of VEZHA-235 ---------------------------------------------------------------------------

/// When the database cannot answer the ceiling's statement (here: the table is gone) the request
/// is REFUSED, not let through (fail closed: a platform that cannot count must not relay), the
/// answer is the ordinary database error (no hang, no panic, no count in it), and what the
/// in-memory limits took for it is given back, so the source and the domain lose nothing and the
/// user's own allowance is untouched. The same send then works once the table is back.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_ceiling_statement_that_fails_refuses_the_request_and_takes_nothing() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    set_mail_limits(&built, 10, 2, 2);
    add_channels(&built, "owner_user_id", 1, 3, |n| format!("u{n}@down.test")).await;
    run_sql(
        &built,
        "ALTER TABLE email_verification_daily_total RENAME TO qa235_parked",
    )
    .await;
    for n in 1..=3 {
        let failed = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            send_from(&built, Who::Owner, n, "203.0.113.150"),
        )
        .await
        .expect("a failing ceiling statement must not hang");
        assert_eq!(
            (failed.status, code_of(&failed).as_deref()),
            (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00FF0002")),
            "send {n}: {}",
            failed.text()
        );
        assert_refusal_says_nothing_about_addresses_or_counts(&failed, "down");
    }
    assert_eq!(mails(&built), 0, "nothing was mailed");
    assert_eq!(
        per_user_sends(&built, "owner_user_id").await,
        "0",
        "nothing was taken from the user's allowance"
    );
    assert_eq!(
        mail_guard(&built).tracked(),
        (0, 0),
        "what the in-memory limits took was given back"
    );
    run_sql(
        &built,
        "ALTER TABLE qa235_parked RENAME TO email_verification_daily_total",
    )
    .await;
    // the source and the domain each still have both of their two
    for n in 1..=2 {
        let sent = send_from(&built, Who::Owner, n, "203.0.113.150").await;
        assert_eq!(sent.status, StatusCode::OK, "send {n}: {}", sent.text());
    }
    let third = send_from(&built, Who::Owner, 3, "203.0.113.150").await;
    assert!(
        is_refused_with(&third, Refusal::PerSource),
        "{}",
        third.text()
    );
    assert_eq!(mails_counted_by_the_ceiling(&built).await, "2");
}

/// DECISION (pinned): a send counts when it is ATTEMPTED, like the VEZHA-201 caps. A mail the
/// SMTP server refuses (or that times out: the relay may have delivered it) keeps its slot in the
/// ceiling, the source budget and the domain budget, so a relay that refuses or stalls cannot be
/// used to probe the platform's limits for free.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_mail_the_smtp_server_refuses_keeps_its_slot_in_every_platform_limit() {
    assert_clean_environment();
    let built = build_database_app(
        &SUITE,
        Env::Mail(MailMode::RefuseRecipient),
        &TestDirs::create(),
    )
    .await;
    set_mail_limits(&built, 5, 2, 3);
    add_channels(&built, "owner_user_id", 1, 4, |n| {
        format!("u{n}@refuses.test")
    })
    .await;
    for n in 1..=2 {
        let sent = send_from(&built, Who::Owner, n, "203.0.113.151").await;
        assert_eq!(
            (sent.status, code_of(&sent).as_deref()),
            (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00FF000C")),
            "attempt {n}: {}",
            sent.text()
        );
    }
    assert_eq!(
        mails_counted_by_the_ceiling(&built).await,
        "2",
        "the ceiling counted both attempts"
    );
    let third = send_from(&built, Who::Owner, 3, "203.0.113.151").await;
    assert!(
        is_refused_with(&third, Refusal::PerSource),
        "the source budget counted both attempts: {}",
        third.text()
    );
    // another source: the domain budget (3) counted two, one is left, then it is over
    let other_source = send_from(&built, Who::Owner, 3, "203.0.113.152").await;
    assert_eq!(
        other_source.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        other_source.text()
    );
    let fourth = send_from(&built, Who::Owner, 4, "203.0.113.153").await;
    assert!(
        is_refused_with(&fourth, Refusal::PerDomain),
        "the domain budget counted three attempts: {}",
        fourth.text()
    );
    assert_eq!(mails_counted_by_the_ceiling(&built).await, "3");
    assert_eq!(mails(&built), 0, "no mail was ever delivered");
}

/// The warning lines of the three refusals name the limit, the user id and (for the domain) the
/// domain, and never an address or a count.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_logged_refusals_carry_the_limit_the_user_and_the_domain_but_never_an_address() {
    let logs = crate::enrolment_otp_tests::capture_warnings();
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    set_mail_limits(&built, 3, 1, 2);
    let local = format!("qa235{}", Uuid::new_v4().simple());
    let domain = format!("log{}.test", Uuid::new_v4().simple());
    add_channels(&built, "owner_user_id", 1, 4, |n| {
        format!("{local}{n}@{domain}")
    })
    .await;
    let sent = send_from(&built, Who::Owner, 1, "203.0.113.160").await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text());
    let by_source = send_from(&built, Who::Owner, 2, "203.0.113.160").await;
    assert!(is_refused_with(&by_source, Refusal::PerSource));
    let sent = send_from(&built, Who::Owner, 2, "203.0.113.161").await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text());
    let by_domain = send_from(&built, Who::Owner, 3, "203.0.113.162").await;
    assert!(is_refused_with(&by_domain, Refusal::PerDomain));
    set_mail_limits(&built, 2, 0, 0);
    let by_ceiling = send_from(&built, Who::Owner, 3, "203.0.113.163").await;
    assert!(is_refused_with(&by_ceiling, Refusal::Ceiling));
    let user = fid(&built, "owner_user_id").to_string();
    let text = logs.text();
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("VEZHA-235") && line.contains(&user))
        .collect();
    for label in ["per-source", "per-domain", "daily-ceiling"] {
        assert!(
            lines.iter().any(|line| line.contains(label)),
            "no {label} line in {lines:?}"
        );
    }
    assert!(
        lines
            .iter()
            .any(|line| line.contains("per-domain") && line.contains(&domain)),
        "the domain limit names the domain: {lines:?}"
    );
    for line in &lines {
        assert!(!line.contains(&local) && !line.contains('@'), "{line}");
    }
    assert!(
        !text.contains(&local),
        "an address of this test is in a logged warning"
    );
}

/// The edge of the UTC day: the last seconds of a day count for THAT day (so a request that
/// started at 23:59:5x is never booked on the next day's counter), and the first second of the
/// next day starts a counter of its own with the whole ceiling.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_last_seconds_of_a_day_count_for_that_day_and_the_next_second_starts_a_new_one() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    set_mail_limits(&built, 2, 0, 0);
    add_channels(&built, "owner_user_id", 1, 6, |n| format!("u{n}@edge.test")).await;
    // 23:59:57 UTC of the next day (the requests take milliseconds)
    {
        let guard = mail_guard(&built);
        let now = crate::datetime::unix_secs(guard.now());
        let target = (now.div_euclid(86_400) + 1) * 86_400 + 86_400 - 3;
        guard.advance_clock_for_test(target - now);
    }
    for n in 1..=2 {
        let sent = send_from(&built, Who::Owner, n, &format!("203.0.113.{}", 170 + n)).await;
        assert_eq!(sent.status, StatusCode::OK, "send {n}: {}", sent.text());
    }
    let refused = send_from(&built, Who::Owner, 3, "203.0.113.173").await;
    assert!(
        is_refused_with(&refused, Refusal::Ceiling),
        "{}",
        refused.text()
    );
    // past midnight: a fresh counter with the whole ceiling, and the old day's row is unchanged
    let guard = mail_guard(&built);
    guard.advance_clock_for_test(4);
    for n in 3..=4 {
        let sent = send_from(&built, Who::Owner, n, &format!("203.0.113.{}", 170 + n)).await;
        assert_eq!(sent.status, StatusCode::OK, "send {n}: {}", sent.text());
    }
    let refused = send_from(&built, Who::Owner, 5, "203.0.113.175").await;
    assert!(is_refused_with(&refused, Refusal::Ceiling));
    assert_eq!(
        scalar(
            &built,
            "SELECT string_agg(sent::text, ',' ORDER BY day_start) FROM email_verification_daily_total"
        )
        .await,
        "2,2",
        "two days, two mails each"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT (extract(epoch FROM max(day_start) - min(day_start)))::bigint::text \
             FROM email_verification_daily_total"
        )
        .await,
        "86400",
        "consecutive UTC midnights"
    );
    assert_eq!(mails(&built), 4);
}

/// The churn of the in-memory tables through the route: a user whose
/// requests are all refused by its own daily cap (VEZHA-201, `0x0006001C`) sends from a new
/// source to a new domain every time; none of that may push the victim domain's window out of the
/// table, and the refused requests leave no entry behind.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_user_refused_by_its_own_cap_cannot_churn_the_tables_through_the_route() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    set_mail_limits(&built, 1000, 100, 100);
    // thirty sends pass (the user's whole day), each from its own source to its own domain
    add_channels(&built, "owner_user_id", 1, 45, |n| {
        format!("u{n}@churn{n}.test")
    })
    .await;
    for n in 1..=30 {
        let sent = send_from(&built, Who::Owner, n, &format!("203.0.113.{n}")).await;
        assert_eq!(sent.status, StatusCode::OK, "send {n}: {}", sent.text());
    }
    let before = mail_guard(&built).tracked();
    assert_eq!(before, (30, 30), "one entry per source and per domain");
    // fifteen more, every one a new source and a new domain, every one refused by the user cap
    for n in 31..=45 {
        let refused = send_from(&built, Who::Owner, n, &format!("198.51.100.{n}")).await;
        assert_eq!(
            (refused.status, code_of(&refused).as_deref()),
            (StatusCode::TOO_MANY_REQUESTS, Some("0x0006001C")),
            "send {n}: {}",
            refused.text()
        );
    }
    assert_eq!(
        mail_guard(&built).tracked(),
        before,
        "the refused requests took their entries back: nothing to churn a table with"
    );
    assert_eq!(mails_counted_by_the_ceiling(&built).await, "30");
}

// ---------------------------------------------------------------------------
// VEZHA-122: a Manager sees the incidents of the rules that target them, not those of the cluster.
//
// Before: the Manager's filter joined `alert_rules` to `servers` on the CLUSTER, so one rule that
// targets the Manager anywhere in the cluster showed them every non-global incident of every
// server (the snapshot was the owner's). Now the join is on the incident's own rule
// (`metadata_json.rule_id`) or rule group (`metadata_json.group_id`), see TESTING.md.
// ---------------------------------------------------------------------------

/// The rules, groups and incidents of the VEZHA-122 cases, added to the fixture (cluster A has
/// the fixture's web-01 and db-01). Rule RA targets the Manager, RB targets nobody, RC the cluster
/// Admin; RGIN (member of group GIN) targets the Manager, RGOUT (member of GOUT) the Admin; RF is
/// a rule of ANOTHER cluster that targets the Manager. Every `created_at` is distinct.
const RULE_INCIDENTS_SQL: &str = r#"
INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds, channels_json, created_at) VALUES
  ('d1220000-0000-0000-0000-000000000001', '{owner_user_id}', '{cluster_id}', 'vz122 group in', 300, NULL, NOW()),
  ('d1220000-0000-0000-0000-000000000002', '{owner_user_id}', '{cluster_id}', 'vz122 group out', 300, NULL, NOW());
INSERT INTO alert_rules (id, user_id, cluster_id, metric_key, dimension_filter_json, comparator, warn_enabled,
                         warn_threshold, crit_enabled, crit_threshold, cooldown_seconds, channels_json,
                         target_user_id, group_id, created_at) VALUES
  ('a1220000-0000-0000-0000-00000000000a', '{owner_user_id}', '{cluster_id}', 'net.in', NULL, 'Above', true, 80, false, 0, 300, NULL, '{manager_user_id}', NULL, NOW()),
  ('a1220000-0000-0000-0000-00000000000b', '{owner_user_id}', '{cluster_id}', 'net.out', NULL, 'Above', true, 80, false, 0, 300, NULL, NULL, NULL, NOW()),
  ('a1220000-0000-0000-0000-00000000000c', '{owner_user_id}', '{cluster_id}', 'net.err', NULL, 'Above', true, 80, false, 0, 300, NULL, '{admin_user_id}', NULL, NOW()),
  ('a1220000-0000-0000-0000-0000000000a1', '{owner_user_id}', '{cluster_id}', 'cpu.total', NULL, 'Above', true, 80, false, 0, 300, NULL, '{manager_user_id}', 'd1220000-0000-0000-0000-000000000001', NOW()),
  ('a1220000-0000-0000-0000-0000000000a2', '{owner_user_id}', '{cluster_id}', 'cpu.total', NULL, 'Above', true, 80, false, 0, 300, NULL, '{admin_user_id}', 'd1220000-0000-0000-0000-000000000002', NOW()),
  ('a1220000-0000-0000-0000-0000000000f0', '{other_owner_user_id}', '{other_cluster_id}', 'cpu.total', NULL, 'Above', true, 80, false, 0, 300, NULL, '{manager_user_id}', NULL, NOW());
INSERT INTO incidents (id, cluster_id, title, server_id, type, severity, is_global, started_at, created_at, metadata_json) VALUES
  (gen_random_uuid(), '{cluster_id}', 'vz122 A on web', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '300 minutes', NOW() - interval '300 minutes', '{"rule_id":"a1220000-0000-0000-0000-00000000000a","metric_key":"net.in"}'),
  (gen_random_uuid(), '{cluster_id}', 'vz122 A on db', '{db_server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '301 minutes', NOW() - interval '301 minutes', '{"rule_id":"a1220000-0000-0000-0000-00000000000a"}'),
  (gen_random_uuid(), '{cluster_id}', 'vz122 A on no server', NULL, 'MetricAlert', 'Warning', false, NOW() - interval '302 minutes', NOW() - interval '302 minutes', '{"rule_id":"a1220000-0000-0000-0000-00000000000a"}'),
  (gen_random_uuid(), '{cluster_id}', 'vz122 A on gone server', gen_random_uuid(), 'MetricAlert', 'Warning', false, NOW() - interval '303 minutes', NOW() - interval '303 minutes', '{"rule_id":"a1220000-0000-0000-0000-00000000000a"}'),
  (gen_random_uuid(), '{cluster_id}', 'vz122 B on web', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '304 minutes', NOW() - interval '304 minutes', '{"rule_id":"a1220000-0000-0000-0000-00000000000b"}'),
  (gen_random_uuid(), '{cluster_id}', 'vz122 C on web', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '305 minutes', NOW() - interval '305 minutes', '{"rule_id":"a1220000-0000-0000-0000-00000000000c"}'),
  (gen_random_uuid(), '{cluster_id}', 'vz122 group in', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '306 minutes', NOW() - interval '306 minutes', '{"group_id":"d1220000-0000-0000-0000-000000000001"}'),
  (gen_random_uuid(), '{cluster_id}', 'vz122 group out', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '307 minutes', NOW() - interval '307 minutes', '{"group_id":"d1220000-0000-0000-0000-000000000002"}'),
  (gen_random_uuid(), '{cluster_id}', 'vz122 member rule of group in', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '308 minutes', NOW() - interval '308 minutes', '{"rule_id":"a1220000-0000-0000-0000-0000000000a1"}'),
  (gen_random_uuid(), '{cluster_id}', 'vz122 rule gone', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '309 minutes', NOW() - interval '309 minutes', '{"rule_id":"a1220000-0000-0000-0000-0000000000ee"}'),
  (gen_random_uuid(), '{cluster_id}', 'vz122 group gone', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '310 minutes', NOW() - interval '310 minutes', '{"group_id":"d1220000-0000-0000-0000-0000000000ee"}'),
  (gen_random_uuid(), '{cluster_id}', 'vz122 no metadata', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '311 minutes', NOW() - interval '311 minutes', NULL),
  (gen_random_uuid(), '{cluster_id}', 'vz122 not json', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '312 minutes', NOW() - interval '312 minutes', 'rule_id: a1220000 {not json'),
  (gen_random_uuid(), '{cluster_id}', 'vz122 json scalar', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '313 minutes', NOW() - interval '313 minutes', '5'),
  (gen_random_uuid(), '{cluster_id}', 'vz122 json array', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '314 minutes', NOW() - interval '314 minutes', '["a1220000-0000-0000-0000-00000000000a"]'),
  (gen_random_uuid(), '{cluster_id}', 'vz122 empty object', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '315 minutes', NOW() - interval '315 minutes', '{}'),
  (gen_random_uuid(), '{cluster_id}', 'vz122 rule of another cluster', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '316 minutes', NOW() - interval '316 minutes', '{"rule_id":"a1220000-0000-0000-0000-0000000000f0"}'),
  (gen_random_uuid(), '{cluster_id}', 'vz122 rule id not a uuid', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '317 minutes', NOW() - interval '317 minutes', '{"rule_id":"nope"}'),
  (gen_random_uuid(), '{cluster_id}', 'vz122 rule id a number', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '318 minutes', NOW() - interval '318 minutes', '{"rule_id":7}'),
  (gen_random_uuid(), '{cluster_id}', 'vz122 global of B', '{server_id}', 'MetricAlert', 'Warning', true, NOW() - interval '319 minutes', NOW() - interval '319 minutes', '{"rule_id":"a1220000-0000-0000-0000-00000000000b"}');
"#;

const RULE_RA: &str = "a1220000-0000-0000-0000-00000000000a";
const RULE_RB: &str = "a1220000-0000-0000-0000-00000000000b";
const GROUP_GIN: &str = "d1220000-0000-0000-0000-000000000001";

/// The global incidents of cluster A: the fixture's and the one of the scenario.
const GLOBAL_TITLES: [&str; 2] = ["Cluster-wide maintenance", "vz122 global of B"];
/// What rule RA opened (it covers every server of the cluster, also an incident whose server is
/// gone or that has none).
const OPENED_BY_RA: [&str; 4] = [
    "vz122 A on db",
    "vz122 A on gone server",
    "vz122 A on no server",
    "vz122 A on web",
];
/// What the group GIN (a member rule of which targets the Manager) and that member rule opened.
const OPENED_VIA_GROUP_IN: [&str; 2] = ["vz122 group in", "vz122 member rule of group in"];

fn titles(parts: &[&[&str]]) -> Vec<String> {
    let mut all: Vec<String> = parts
        .iter()
        .flat_map(|part| part.iter().map(|title| title.to_string()))
        .collect();
    all.sort();
    all
}

/// The titles `who` is shown by the list (one page of 100 holds the whole scenario), sorted. The
/// response has no title, so the listed ids are looked up.
async fn listed_titles(built: &Built, who: Who) -> Vec<String> {
    let ids = listed_incident_ids(built, who).await;
    let quoted: Vec<String> = ids.iter().map(|id| format!("'{id}'")).collect();
    let found = scalar(
        built,
        &format!(
            "SELECT COALESCE(string_agg(title, '|'), '') FROM incidents WHERE id IN ({})",
            quoted.join(",")
        ),
    )
    .await;
    let mut found: Vec<String> = found
        .split('|')
        .filter(|title| !title.is_empty())
        .map(str::to_string)
        .collect();
    assert_eq!(found.len(), ids.len(), "{who:?}: one title per listed id");
    found.sort();
    found
}

async fn world_with_the_rule_incidents(edge_incidents: bool) -> Built {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    if edge_incidents {
        run_sql(&built, EDGE_INCIDENTS_SQL).await;
    }
    run_sql(&built, RULE_INCIDENTS_SQL).await;
    built
}

/// The Manager's list, and the three by-id reads for every incident of the cluster, against the
/// expected titles; the Viewer (global only) and the roles that see everything must not move.
async fn assert_manager_view(built: &Built, expected: &[String], label: &str) {
    assert_eq!(
        listed_titles(built, Who::Manager).await,
        expected,
        "{label}: the Manager's list"
    );
    let all = cluster_incident_ids(built).await;
    let (listed, hidden) = check_list_against_reads(built, Who::Manager, &all, label).await;
    assert_eq!(
        listed,
        expected.len(),
        "{label}: the by-id reads follow the list"
    );
    assert_eq!(listed + hidden, all.len(), "{label}");
    assert_eq!(
        listed_titles(built, Who::Viewer).await,
        titles(&[&GLOBAL_TITLES]),
        "{label}: the Viewer sees the global incidents only, whoever is targeted"
    );
    for who in [Who::Owner, Who::ClusterAdmin, Who::Admin] {
        assert_eq!(
            listed_titles(built, who).await.len(),
            all.len(),
            "{label}: {who:?} sees everything"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_manager_targeted_by_rule_a_sees_its_incidents_and_not_rule_b_incidents_of_the_same_cluster()
 {
    // Rule RA targets the Manager, RB targets nobody, RC the cluster Admin, and all three opened
    // incidents on web-01. The Manager sees RA's (on every server, also one with no server or a
    // gone one: the rule covers the cluster's servers), the incidents of the group a member rule
    // of which targets them, and the global ones; neither RB's, RC's, the hidden group's, the
    // dangling or malformed ones, nor the incidents the fixture's other rules opened. The
    // cluster-level join showed them all of these.
    let built = world_with_the_rule_incidents(false).await;
    assert_manager_view(
        &built,
        &titles(&[&GLOBAL_TITLES, &OPENED_BY_RA, &OPENED_VIA_GROUP_IN]),
        "Manager targeted by RA and RGIN",
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_manager_targeted_by_nothing_sees_only_the_global_incidents_and_so_does_one_targeted_in_another_cluster()
 {
    let built = world_with_the_rule_incidents(false).await;
    // no rule of cluster A targets the Manager; RF of another cluster still does, and one incident
    // of cluster A even names RF as its rule: a rule of another cluster widens nothing here
    run_sql(
        &built,
        "UPDATE alert_rules SET target_user_id = NULL \
         WHERE target_user_id = '{manager_user_id}' AND cluster_id = '{cluster_id}'",
    )
    .await;
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM alert_rules WHERE target_user_id = '{manager_user_id}'"
        )
        .await,
        "1",
        "the one rule of the other cluster still targets the Manager"
    );
    assert_manager_view(
        &built,
        &titles(&[&GLOBAL_TITLES]),
        "Manager targeted by nothing here",
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_managers_view_follows_the_rules_as_they_are_retargeted_deleted_and_detached_from_their_group()
 {
    let built = world_with_the_rule_incidents(false).await;
    let base = |extra: &[&[&str]]| {
        let mut parts: Vec<&[&str]> = vec![&GLOBAL_TITLES];
        parts.extend_from_slice(extra);
        titles(&parts)
    };

    // RB now targets the Manager as well: its incident on web-01 appears, nothing else moves
    run_sql(
        &built,
        &format!(
            "UPDATE alert_rules SET target_user_id = '{{manager_user_id}}' WHERE id = '{RULE_RB}'"
        ),
    )
    .await;
    assert_manager_view(
        &built,
        &base(&[&OPENED_BY_RA, &OPENED_VIA_GROUP_IN, &["vz122 B on web"]]),
        "RB targets the Manager too",
    )
    .await;

    // RA is re-targeted at the cluster Admin: its four incidents are hidden at once
    run_sql(
        &built,
        &format!(
            "UPDATE alert_rules SET target_user_id = '{{admin_user_id}}' WHERE id = '{RULE_RA}'"
        ),
    )
    .await;
    assert_manager_view(
        &built,
        &base(&[&OPENED_VIA_GROUP_IN, &["vz122 B on web"]]),
        "RA re-targeted",
    )
    .await;

    // the group GIN is deleted the way the route does (its rules are detached, then the row goes):
    // the group incident has nothing left to be reached through, the member rule's own incident
    // still is
    run_sql(
        &built,
        &format!(
            "UPDATE alert_rules SET group_id = NULL WHERE group_id = '{GROUP_GIN}'; \
             DELETE FROM alert_rule_groups WHERE id = '{GROUP_GIN}'"
        ),
    )
    .await;
    assert_manager_view(
        &built,
        &base(&[&["vz122 member rule of group in", "vz122 B on web"]]),
        "group deleted",
    )
    .await;

    // RB and the member rule are deleted: their incidents are dangling and hidden
    run_sql(
        &built,
        &format!(
            "DELETE FROM alert_rules WHERE id IN ('{RULE_RB}', 'a1220000-0000-0000-0000-0000000000a1')"
        ),
    )
    .await;
    assert_manager_view(&built, &base(&[]), "the Manager's rules are gone").await;

    // a rule the Manager only CREATED (it targets someone else) shows nothing; a rule that targets
    // the Manager and was created by someone else shows its incidents (RA again)
    run_sql(
        &built,
        &format!(
            "UPDATE alert_rules SET user_id = '{{manager_user_id}}', target_user_id = '{{admin_user_id}}' WHERE id = '{RULE_RA}'"
        ),
    )
    .await;
    assert_manager_view(&built, &base(&[]), "a rule the Manager only created").await;
    run_sql(
        &built,
        &format!(
            "UPDATE alert_rules SET user_id = '{{owner_user_id}}', target_user_id = '{{manager_user_id}}' WHERE id = '{RULE_RA}'"
        ),
    )
    .await;
    assert_manager_view(
        &built,
        &base(&[&OPENED_BY_RA]),
        "RA targets the Manager again",
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_manager_list_equals_the_reference_for_every_page_over_the_rule_incidents_and_the_edge_incidents()
 {
    // The reference works the rule out in Rust from the raw rows (`manager_reference_ids`), not
    // with the SQL of the predicate; every page of every size must agree, in each phase.
    let built = world_with_the_rule_incidents(true).await;
    let client = connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "incident-visibility-reference-122",
    )
    .await
    .expect("connect the reference probe");
    let mut totals = Vec::new();
    for (phase, sql) in [
        ("as seeded", ""),
        (
            "RA re-targeted",
            "UPDATE alert_rules SET target_user_id = '{admin_user_id}' WHERE id = 'a1220000-0000-0000-0000-00000000000a'",
        ),
        (
            "RA deleted",
            "DELETE FROM alert_rules WHERE id = 'a1220000-0000-0000-0000-00000000000a'",
        ),
        (
            "groups detached",
            "UPDATE alert_rules SET group_id = NULL WHERE group_id IS NOT NULL",
        ),
        ("untargeted", UNTARGET_THE_MANAGER_SQL),
    ] {
        if !sql.is_empty() {
            run_sql(&built, sql).await;
        }
        let label = format!("Manager ({phase})");
        let whole =
            list_equals_the_old_queries(&built, &client, Who::Manager, "Manager", &label).await;
        let all = cluster_incident_ids(&built).await;
        check_list_against_reads(&built, Who::Manager, &all, &label).await;
        totals.push(whole);
    }
    // the phases really differ (a reference that never moves proves nothing): losing RA hides its
    // four incidents, detaching the groups hides the two group incidents, untargeting leaves the
    // global ones
    assert!(
        totals[0] > totals[1]
            && totals[1] == totals[2]
            && totals[2] > totals[3]
            && totals[3] > totals[4],
        "{totals:?}"
    );
    assert_eq!(
        totals[0] - totals[1],
        4,
        "RA opened four incidents: {totals:?}"
    );
}

// ---------------------------------------------------------------------------
// VEZHA-122 QA: every shape the stored metadata can have, and the two ids that must not be mixed
// up (a rule id in the group slot, a group id in the rule slot).
// ---------------------------------------------------------------------------

/// Incidents added to the VEZHA-122 scenario: `metadata_json` is TEXT, so it can hold anything.
/// The first four name the Manager's rule RA or group GIN as the evaluator (or a reader of its
/// output) would see them; every other row names nothing the predicate may follow. A foreign rule
/// (another cluster) that targets the Manager is a member of group GOUT, a group of THIS cluster:
/// the route does not check that a rule's group belongs to the rule's cluster.
const METADATA_SHAPES_SQL: &str = r#"
INSERT INTO alert_rules (id, user_id, cluster_id, metric_key, dimension_filter_json, comparator, warn_enabled,
                         warn_threshold, crit_enabled, crit_threshold, cooldown_seconds, channels_json,
                         target_user_id, group_id, created_at) VALUES
  ('a1220000-0000-0000-0000-0000000000f1', '{other_owner_user_id}', '{other_cluster_id}', 'cpu.total', NULL, 'Above', true, 80, false, 0, 300, NULL, '{manager_user_id}', 'd1220000-0000-0000-0000-000000000002', NOW());
INSERT INTO incidents (id, cluster_id, title, server_id, type, severity, is_global, started_at, created_at, metadata_json) VALUES
  (gen_random_uuid(), '{cluster_id}', 'shape+ padded json', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '400 minutes', NOW() - interval '400 minutes', '  {"rule_id":"a1220000-0000-0000-0000-00000000000a"}  '),
  (gen_random_uuid(), '{cluster_id}', 'shape+ rule and a junk group', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '401 minutes', NOW() - interval '401 minutes', '{"rule_id":"a1220000-0000-0000-0000-00000000000a","group_id":"junk"}'),
  (gen_random_uuid(), '{cluster_id}', 'shape+ junk rule and the group', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '402 minutes', NOW() - interval '402 minutes', '{"rule_id":"nope","group_id":"d1220000-0000-0000-0000-000000000001"}'),
  (gen_random_uuid(), '{cluster_id}', 'shape+ what the evaluator writes', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '403 minutes', NOW() - interval '403 minutes', '{"rule_id":"a1220000-0000-0000-0000-00000000000a","metric_key":"net.in","avg_value":91.5,"threshold":80.0,"dim_hash":"h"}'),
  (gen_random_uuid(), '{cluster_id}', 'shape- json string', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '410 minutes', NOW() - interval '410 minutes', '"a1220000-0000-0000-0000-00000000000a"'),
  (gen_random_uuid(), '{cluster_id}', 'shape- json null', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '411 minutes', NOW() - interval '411 minutes', 'null'),
  (gen_random_uuid(), '{cluster_id}', 'shape- rule id null', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '412 minutes', NOW() - interval '412 minutes', '{"rule_id":null,"group_id":null}'),
  (gen_random_uuid(), '{cluster_id}', 'shape- rule id an object', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '413 minutes', NOW() - interval '413 minutes', '{"rule_id":{"id":"a1220000-0000-0000-0000-00000000000a"}}'),
  (gen_random_uuid(), '{cluster_id}', 'shape- rule id an array', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '414 minutes', NOW() - interval '414 minutes', '{"rule_id":["a1220000-0000-0000-0000-00000000000a"]}'),
  (gen_random_uuid(), '{cluster_id}', 'shape- empty text', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '415 minutes', NOW() - interval '415 minutes', ''),
  (gen_random_uuid(), '{cluster_id}', 'shape- blanks', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '416 minutes', NOW() - interval '416 minutes', '   '),
  (gen_random_uuid(), '{cluster_id}', 'shape- nul escape', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '417 minutes', NOW() - interval '417 minutes', '{"rule_id":"a1220000-0000-0000-0000-00000000000a\u0000"}'),
  (gen_random_uuid(), '{cluster_id}', 'shape- truncated', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '418 minutes', NOW() - interval '418 minutes', '{"rule_id":"a1220000-0000-0000-0000-00000000000a"'),
  (gen_random_uuid(), '{cluster_id}', 'shape- trailing garbage', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '419 minutes', NOW() - interval '419 minutes', '{"rule_id":"a1220000-0000-0000-0000-00000000000a"} x'),
  (gen_random_uuid(), '{cluster_id}', 'shape- uppercase id', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '420 minutes', NOW() - interval '420 minutes', '{"rule_id":"A1220000-0000-0000-0000-00000000000A"}'),
  (gen_random_uuid(), '{cluster_id}', 'shape- rule id in the group slot', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '421 minutes', NOW() - interval '421 minutes', '{"group_id":"a1220000-0000-0000-0000-00000000000a"}'),
  (gen_random_uuid(), '{cluster_id}', 'shape- group id in the rule slot', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '422 minutes', NOW() - interval '422 minutes', '{"rule_id":"d1220000-0000-0000-0000-000000000001"}'),
  (gen_random_uuid(), '{cluster_id}', 'shape- rule id of a member in the group slot', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '423 minutes', NOW() - interval '423 minutes', '{"group_id":"a1220000-0000-0000-0000-0000000000a1"}'),
  (gen_random_uuid(), '{cluster_id}', 'shape- nested under another key', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '424 minutes', NOW() - interval '424 minutes', '{"meta":{"rule_id":"a1220000-0000-0000-0000-00000000000a"}}');
"#;

const VISIBLE_SHAPES: [&str; 4] = [
    "shape+ padded json",
    "shape+ rule and a junk group",
    "shape+ junk rule and the group",
    "shape+ what the evaluator writes",
];

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_manager_list_survives_every_shape_of_metadata_and_a_foreign_rule_of_a_group_widens_nothing()
 {
    // A row whose metadata is not what the evaluator writes must hide itself from the Manager,
    // never fail their list (a cast of text that is not JSON, of a scalar, or of a text with a
    // NUL escape would). Both ids are compared as text in the right slot only: a rule id in the
    // group slot, a group id in the rule slot, an uppercase spelling and a nested key follow
    // nothing. The foreign rule `f1` (another cluster) targets the Manager and sits in group GOUT
    // of THIS cluster: the group incident of GOUT stays hidden (the join is on the incident's
    // cluster too).
    let built = world_with_the_rule_incidents(false).await;
    run_sql(&built, METADATA_SHAPES_SQL).await;
    let expected = titles(&[
        &GLOBAL_TITLES,
        &OPENED_BY_RA,
        &OPENED_VIA_GROUP_IN,
        &VISIBLE_SHAPES,
    ]);
    assert_manager_view(&built, &expected, "every shape of metadata").await;

    // the roles that see everything do not go through the cast, and still read every row
    let all = cluster_incident_ids(&built).await;
    for who in [Who::Owner, Who::ClusterAdmin, Who::Admin] {
        assert_eq!(
            listed_incident_ids(&built, who).await.len(),
            all.len(),
            "{who:?}"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_manager_condition_probes_a_hash_of_the_targeting_rules_and_never_rescans_them_per_incident()
 {
    // VEZHA-122 QA: the first version of the predicate was a correlated EXISTS over alert_rules
    // that re-scanned the rules and re-parsed the metadata for every (incident, rule) pair: 3 s
    // for the list of 6,000 incidents against 400 rules (measured), twice per request (count and
    // page). The plan is the contract: the rules are read once (a `hashed SubPlan`, one loop),
    // whatever the number of incidents.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(
        &built,
        r#"
INSERT INTO alert_rules (id, user_id, cluster_id, metric_key, dimension_filter_json, comparator, warn_enabled,
                         warn_threshold, crit_enabled, crit_threshold, cooldown_seconds, channels_json,
                         target_user_id, group_id, created_at)
SELECT ('a1240000-0000-0000-0000-' || lpad(g::text, 12, '0'))::uuid, '{owner_user_id}', '{cluster_id}', 'm' || g,
       NULL, 'Above', true, 80, false, 0, 300, NULL,
       CASE WHEN g % 10 = 0 THEN '{manager_user_id}'::uuid END, NULL, NOW()
FROM generate_series(1, 300) g;
INSERT INTO incidents (id, cluster_id, title, server_id, type, severity, is_global, started_at, created_at, metadata_json)
SELECT gen_random_uuid(), '{cluster_id}', 'plan ' || g, '{server_id}', 'MetricAlert', 'Warning', false,
       NOW() - g * interval '1 minute', NOW() - g * interval '1 minute',
       '{"rule_id":"a1240000-0000-0000-0000-' || lpad((g % 300 + 1)::text, 12, '0') || '"}'
FROM generate_series(1, 3000) g;
ANALYZE incidents;
ANALYZE alert_rules;
"#,
    )
    .await;
    let client = connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "incident-visibility-plan-122",
    )
    .await
    .expect("connect the probe");
    let fixture = built.fixture.as_ref().unwrap();
    let (cluster, user) = (fixture.id("cluster_id"), fixture.id("manager_user_id"));
    let filter = crate::incident_visibility::IncidentVisibility::ManagerScope(user).condition(2);
    // the two statements of the list route, with the route's own condition
    for sql in [
        format!("SELECT COUNT(*)::BIGINT FROM incidents WHERE cluster_id = $1 AND {filter}"),
        format!(
            "SELECT * FROM incidents WHERE cluster_id = $1 AND {filter} \
             ORDER BY created_at DESC LIMIT 20 OFFSET 0"
        ),
    ] {
        let plan: Vec<String> = client
            .query(
                format!("EXPLAIN (ANALYZE) {sql}").as_str(),
                &[&cluster, &user],
            )
            .await
            .expect("explain")
            .iter()
            .map(|row| row.get::<_, String>(0))
            .collect();
        let plan = plan.join("\n");
        assert!(plan.contains("hashed SubPlan"), "{plan}");
        let rule_scans: Vec<&str> = plan
            .lines()
            .filter(|line| line.contains("on alert_rules") && line.contains("actual"))
            .collect();
        assert!(!rule_scans.is_empty(), "{plan}");
        for line in rule_scans {
            assert!(
                line.contains("loops=1)"),
                "alert_rules is read once, not per incident: {line}\n{plan}"
            );
        }
    }
}

// ---- VEZHA-124 QA: what the dev tests left unproven ---------------------------------------------

/// The failing audit insert is part of the one statement (documented in TESTING.md as a
/// deliberate change: it used to be only counted): the acknowledge answers the database error and
/// NOTHING is acknowledged, no event, no audit row; once the table works the same call succeeds.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_audit_insert_fails_the_acknowledge_and_acknowledges_nothing() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(&built, ACK_WORLD_SQL).await;
    let before = ack_footprint(&built).await;
    run_sql(
        &built,
        "CREATE FUNCTION vezha124_fail_audit() RETURNS trigger LANGUAGE plpgsql AS \
         $f$ BEGIN RAISE EXCEPTION 'planted audit failure'; END $f$; \
         CREATE TRIGGER vezha124_fail_audit BEFORE INSERT ON audit_log \
         FOR EACH ROW EXECUTE FUNCTION vezha124_fail_audit();",
    )
    .await;
    let failed = ack(&built, Who::Manager, ACK_TARGETED).await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        failed.text()
    );
    assert_eq!(code_of(&failed).as_deref(), Some("0x00FF0002"));
    assert!(
        !failed.text().contains("planted"),
        "the database's text is not shown: {}",
        failed.text()
    );
    assert_eq!(acked_state(&built, ACK_TARGETED).await, "- -");
    assert_eq!(ack_footprint(&built).await, before, "nothing is written");
    run_sql(&built, "DROP TRIGGER vezha124_fail_audit ON audit_log").await;
    let ok = ack(&built, Who::Manager, ACK_TARGETED).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    assert_eq!(
        ack_rows_of(&built, ACK_TARGETED).await,
        ("1".into(), "1".into())
    );
}

/// A hidden incident answers with every header of the unknown id's answer, not only the content
/// type (`wire_bytes` compares status, content type and body).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_hidden_incident_answers_the_acknowledge_with_every_header_of_an_unknown_id() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(&built, ACK_WORLD_SQL).await;
    let headers = |response: &HttpResponse| {
        let mut all: Vec<(String, Vec<u8>)> = response
            .headers
            .iter()
            .filter(|(name, _)| name.as_str() != "date")
            .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
            .collect();
        all.sort();
        all
    };
    let unknown = call(&built, Some(Who::Manager), "POST", ACK_UNKNOWN_PATH, None).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert!(headers(&unknown).len() >= 2, "{:?}", headers(&unknown));
    let hidden = ack(&built, Who::Manager, ACK_NOBODYS).await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    assert_eq!(headers(&hidden), headers(&unknown));
    assert_eq!(hidden.body, unknown.body);
}

/// An ended incident is acknowledged AFTER its `AutoResolved` event: the events route lists the
/// resolution first and the acknowledgement last, and the resolution is not touched.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn acknowledging_an_ended_incident_lists_its_event_after_the_resolution() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(&built, ACK_WORLD_SQL).await;
    run_sql(
        &built,
        &format!(
            "INSERT INTO incident_events (id, incident_id, event_type, message, created_at) \
             VALUES (gen_random_uuid(), '{ACK_TARGETED_ENDED}', 'AutoResolved', \
                     'Metric returned to normal range', NOW() - interval '30 minutes')"
        ),
    )
    .await;
    let events_path = format!("/api/clusters/{{cluster_id}}/incidents/{ACK_TARGETED_ENDED}/events");
    let before = call(&built, Some(Who::Manager), "GET", &events_path, None)
        .await
        .json();
    assert_eq!(before.as_array().unwrap().len(), 1, "{before}");
    let ok = ack(&built, Who::Manager, ACK_TARGETED_ENDED).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    assert!(ok.json()["endedAt"].is_string());
    let after = call(&built, Some(Who::Manager), "GET", &events_path, None)
        .await
        .json();
    let kinds: Vec<&str> = after
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["eventType"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["AutoResolved", "Acknowledged"], "{after}");
    assert_eq!(after[0], before[0], "the resolution is untouched");
}

// ---------------------------------------------------------------------------
// The write responses of a rule group nest its rules like GET does (VEZHA-118)
// ---------------------------------------------------------------------------
//
// Was: POST and PUT answered `rules: []` whatever the group held (the snapshots
// `create_group_ok` and `update_group_ok_by_its_creator_answers_with_its_rules`
// pinned it; the second was `update_group_ok_by_its_creator_and_drops_the_rules_from_the_answer`
// before it was renamed). Both now read the rules with the statement GET uses
// (`load_alert_rule_group_rules`), after the write, on the connection that wrote.

const GROUP_BY_ID: &str = "/api/clusters/{cluster_id}/alert-rule-groups/";

/// Who may read a group of cluster A (every member, the owner and a platform admin).
const GROUP_READERS: &[Who] = &[
    Who::Owner,
    Who::Manager,
    Who::Viewer,
    Who::ClusterAdmin,
    Who::Admin,
];

async fn get_group_as(built: &Built, who: Who, group_id: &str) -> HttpResponse {
    let path = format!("{GROUP_BY_ID}{group_id}");
    call(built, Some(who), "GET", &path, None).await
}

fn rule_ids(group: &serde_json::Value) -> Vec<String> {
    group["rules"]
        .as_array()
        .expect("`rules` is an array")
        .iter()
        .map(|rule| rule["id"].as_str().expect("a rule id").to_string())
        .collect()
}

/// An id of the world, as the string a response carries.
fn world_id(built: &Built, name: &str) -> String {
    built
        .fixture
        .as_ref()
        .expect("a database app")
        .id(name)
        .to_string()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_new_group_answers_no_rules_and_the_same_bytes_as_its_get() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for creator in [Who::Owner, Who::Manager, Who::ClusterAdmin] {
        let post = call(&built, Some(creator), "POST", GROUPS, Some(GROUP_BODY)).await;
        assert_eq!(post.status, StatusCode::CREATED, "{}", post.text());
        assert_eq!(
            post.json()["rules"],
            serde_json::json!([]),
            "a new group has no rules: {}",
            post.text()
        );
        let id = post.json()["id"].as_str().expect("the id").to_string();
        for reader in GROUP_READERS {
            let get = get_group_as(&built, *reader, &id).await;
            assert_eq!(get.status, StatusCode::OK, "{reader:?}: {}", get.text());
            assert_eq!(
                get.text(),
                post.text(),
                "the GET of a new group by {reader:?} answers what the POST by {creator:?} did"
            );
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_put_of_a_group_with_two_rules_answers_those_rules_in_the_order_and_bytes_get_nests_them()
{
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let group = world_id(&built, "group_id");
    let owner_rule = world_id(&built, "rule_id");
    let manager_rule = world_id(&built, "manager_rule_id");
    let manager = world_id(&built, "manager_user_id");
    let path = format!("{GROUP_BY_ID}{group}");

    // the group's creator (a cluster Manager) renames it
    let put = call(
        &built,
        Some(Who::Manager),
        "PUT",
        &path,
        Some(UPDATE_GROUP_BODY),
    )
    .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.text());
    assert_eq!(put.json()["name"], "renamed group");
    // two rules, oldest first: the owner's (10 h old) then the Manager's own (9 h old)
    assert_eq!(rule_ids(&put.json()), [owner_rule, manager_rule]);
    // the Manager sees the rule another user made and the rule aimed at the Manager, as GET shows them
    assert_eq!(
        put.json()["rules"][0]["userId"],
        world_id(&built, "owner_user_id")
    );
    assert_eq!(put.json()["rules"][1]["targetUserId"], manager);
    assert_eq!(put.json()["rules"][0]["groupId"], group);

    // the same bytes as GET of that group, for every reader
    for reader in GROUP_READERS {
        let get = get_group_as(&built, *reader, &group).await;
        assert_eq!(get.text(), put.text(), "GET by {reader:?}");
    }
    // and the rules are the entry the list nests for that group
    let list = call(&built, Some(Who::Manager), "GET", GROUPS, None).await;
    let listed = list
        .json()
        .as_array()
        .expect("the list")
        .iter()
        .find(|g| g["id"] == group.as_str())
        .expect("the group is listed")
        .clone();
    assert_eq!(listed["rules"], put.json()["rules"]);

    // an update that changes nothing answers the rules too, and the rest of the answer is as before
    let empty = call(&built, Some(Who::Manager), "PUT", &path, Some("{}")).await;
    assert_eq!(empty.status, StatusCode::OK, "{}", empty.text());
    assert_eq!(empty.text(), put.text());
    assert_eq!(empty.header("content-type"), put.header("content-type"));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_put_answers_what_get_answers_for_each_group_and_each_caller_who_may_write() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    // the owner's group gets three rules inserted OUT of age order, with three kinds of target
    // (nobody, the viewer, the Manager) and a dimension filter, so the order is the rules'
    // age and not the order they were inserted in
    run_sql(
        &built,
        "INSERT INTO alert_rules (id, user_id, cluster_id, metric_key, dimension_filter_json, comparator,
                                  warn_enabled, warn_threshold, crit_enabled, crit_threshold, cooldown_seconds,
                                  channels_json, target_user_id, group_id, created_at) VALUES
          ('00000000-0000-0000-0000-0000000000a1', '{owner_user_id}', '{cluster_id}', 'load.1m', NULL, 'Above',
           true, 4, false, 0, 60, NULL, '{user_id}', '{owner_group_id}', NOW() - interval '3 hours'),
          ('00000000-0000-0000-0000-0000000000a2', '{manager_user_id}', '{cluster_id}', 'disk.used_pct',
           '{\"mount\":\"/\"}', 'Above', true, 80, true, 95, 900, '[\"email\"]', NULL, '{owner_group_id}',
           NOW() - interval '5 hours'),
          ('00000000-0000-0000-0000-0000000000a3', '{owner_user_id}', '{cluster_id}', 'mem.used_pct', NULL, 'Below',
           false, 0, true, 10, 300, NULL, '{manager_user_id}', '{owner_group_id}', NOW() - interval '4 hours');",
    )
    .await;
    let owner_group_rules = vec![
        "00000000-0000-0000-0000-0000000000a2".to_string(),
        "00000000-0000-0000-0000-0000000000a3".to_string(),
        "00000000-0000-0000-0000-0000000000a1".to_string(),
    ];
    let manager_group_rules = vec![
        world_id(&built, "rule_id"),
        world_id(&built, "manager_rule_id"),
    ];
    let mut writes = 0;
    for (group, writers, expected) in [
        (
            "owner_group_id",
            vec![Who::Owner, Who::Admin],
            owner_group_rules,
        ),
        (
            "group_id",
            vec![Who::Manager, Who::Owner, Who::Admin],
            manager_group_rules,
        ),
    ] {
        let group_id = world_id(&built, group);
        let path = format!("{GROUP_BY_ID}{group_id}");
        for writer in writers {
            let body = format!(
                r#"{{"name":"renamed by {writer:?}","cooldownSeconds":{}}}"#,
                50 + writes
            );
            let put = call(&built, Some(writer), "PUT", &path, Some(&body)).await;
            assert_eq!(
                put.status,
                StatusCode::OK,
                "{group} by {writer:?}: {}",
                put.text()
            );
            assert_eq!(rule_ids(&put.json()), expected, "{group} by {writer:?}");
            for reader in GROUP_READERS {
                let get = get_group_as(&built, *reader, &group_id).await;
                assert_eq!(
                    get.text(),
                    put.text(),
                    "{group}: GET by {reader:?} after the PUT by {writer:?}"
                );
            }
            writes += 1;
        }
    }
    assert_eq!(writes, 5);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn rules_made_through_the_api_show_in_the_put_answer_and_a_refused_write_carries_none() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let post = call(&built, Some(Who::Owner), "POST", GROUPS, Some(GROUP_BODY)).await;
    assert_eq!(post.status, StatusCode::CREATED, "{}", post.text());
    let group = post.json()["id"].as_str().expect("the id").to_string();
    // the ticket's steps: two rules created with the group's id, then the group renamed
    let mut made = Vec::new();
    for metric in ["cpu.total", "load.1m"] {
        let body = format!(
            r#"{{"clusterId":"{{cluster_id}}","metricKey":"{metric}","comparator":"Above","warnEnabled":true,"warnThreshold":70,"critEnabled":false,"groupId":"{group}"}}"#
        );
        let rule = call(&built, Some(Who::Owner), "POST", RULES, Some(&body)).await;
        assert_eq!(rule.status, StatusCode::CREATED, "{}", rule.text());
        assert_eq!(rule.json()["groupId"], group.as_str());
        made.push(rule.json()["id"].as_str().expect("the rule id").to_string());
    }
    let path = format!("{GROUP_BY_ID}{group}");
    let put = call(
        &built,
        Some(Who::Owner),
        "PUT",
        &path,
        Some(r#"{"name":"renamed"}"#),
    )
    .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.text());
    assert_eq!(rule_ids(&put.json()), made);
    let get = get_group_as(&built, Who::Viewer, &group).await;
    assert_eq!(get.text(), put.text());

    // refused writes answer what they always did: no group, so no rules
    let denied = call(
        &built,
        Some(Who::Viewer),
        "PUT",
        &path,
        Some(r#"{"name":"no"}"#),
    )
    .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.text());
    assert_eq!(code_of(&denied).as_deref(), Some("0x0005001B"));
    assert!(denied.json().get("rules").is_none(), "{}", denied.text());
    let outsider = call(
        &built,
        Some(Who::Outsider),
        "POST",
        GROUPS,
        Some(GROUP_BODY),
    )
    .await;
    assert_eq!(
        outsider.status,
        StatusCode::FORBIDDEN,
        "{}",
        outsider.text()
    );
    assert!(
        outsider.json().get("rules").is_none(),
        "{}",
        outsider.text()
    );
    let unknown = format!("{GROUP_BY_ID}00000000-0000-0000-0000-000000000000");
    let missing = call(&built, Some(Who::Owner), "PUT", &unknown, Some("{}")).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND, "{}", missing.text());
    assert!(missing.json().get("rules").is_none(), "{}", missing.text());
    // the refused update did not touch the group
    assert_eq!(
        get_group_as(&built, Who::Owner, &group).await.text(),
        put.text()
    );
}

// ---------------------------------------------------------------------------
// VEZHA-118 QA: who may read the nested rules through a write answer, and what a
// write answers when the read after it fails
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_put_by_the_creator_of_a_group_who_left_the_cluster_is_denied_and_writes_nothing() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let group = world_id(&built, "group_id");
    let path = format!("{GROUP_BY_ID}{group}");
    // the group (two rules, made by its creator, a cluster Manager) is readable by the creator
    let before = get_group_as(&built, Who::Manager, &group).await;
    assert_eq!(before.status, StatusCode::OK, "{}", before.text());
    assert_eq!(before.json()["rules"].as_array().map(Vec::len), Some(2));

    // the Manager leaves the cluster: GET refuses them with the cluster-access code ...
    run_sql(
        &built,
        "DELETE FROM cluster_members WHERE cluster_id = '{cluster_id}' AND user_id = '{manager_user_id}'",
    )
    .await;
    let get = get_group_as(&built, Who::Manager, &group).await;
    assert_eq!(get.status, StatusCode::FORBIDDEN, "{}", get.text());
    assert_eq!(code_of(&get).as_deref(), Some("0x00050015"));

    // ... and the PUT, which VEZHA-118 still let the creator make (answering `rules: []`: the gate
    // never looked at the cluster), is refused by VEZHA-121 with the route's own 403: a creator
    // who has no access to the cluster does not act in it, and nothing is written
    let put = call(
        &built,
        Some(Who::Manager),
        "PUT",
        &path,
        Some(UPDATE_GROUP_BODY),
    )
    .await;
    assert_eq!(put.status, StatusCode::FORBIDDEN, "{}", put.text());
    assert_eq!(code_of(&put).as_deref(), Some("0x0005001B"));
    assert!(put.json().get("rules").is_none(), "{}", put.text());

    // the refusal wrote nothing: the owner still reads the group as it was, with both rules
    let owner_get = get_group_as(&built, Who::Owner, &group).await;
    assert_eq!(owner_get.status, StatusCode::OK, "{}", owner_get.text());
    assert_eq!(owner_get.json()["name"], before.json()["name"]);
    assert_eq!(owner_get.json()["rules"].as_array().map(Vec::len), Some(2));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_write_whose_rules_cannot_be_read_answers_500_after_the_write_was_stored() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let group = world_id(&built, "group_id");
    let path = format!("{GROUP_BY_ID}{group}");
    let count = "SELECT count(*)::text FROM alert_rule_groups \
                 WHERE cluster_id = '{cluster_id}' AND name = 'disk and load'";
    let named = "SELECT name FROM alert_rule_groups WHERE id = '{group_id}'";
    let was = scalar(&built, count).await.parse::<u32>().expect("a count");

    // the statement that reads the rules fails (the table is out of the way); every statement
    // the two handlers send before it is unaffected
    run_sql(&built, "ALTER TABLE alert_rules RENAME TO alert_rules_gone").await;

    // POST: the group is stored (autocommit, no transaction around the two statements), the
    // caller is told 500, and a retry stores a second group: the same window the read of the
    // created group (`failed to load created group`) always had, one statement wider
    for attempt in 1..=2u32 {
        let post = call(&built, Some(Who::Owner), "POST", GROUPS, Some(GROUP_BODY)).await;
        assert_eq!(
            post.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{}",
            post.text()
        );
        assert!(post.json().get("rules").is_none(), "{}", post.text());
        assert_eq!(
            scalar(&built, count).await,
            (was + attempt).to_string(),
            "POST attempt {attempt} stored its group"
        );
    }

    // PUT: the update is stored, the answer is the same 500; repeating it changes nothing more
    for _ in 0..2 {
        let put = call(
            &built,
            Some(Who::Manager),
            "PUT",
            &path,
            Some(UPDATE_GROUP_BODY),
        )
        .await;
        assert_eq!(
            put.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{}",
            put.text()
        );
        assert!(put.json().get("rules").is_none(), "{}", put.text());
        assert_eq!(scalar(&built, named).await, "renamed group");
    }
}

// ---------------------------------------------------------------------------
// VEZHA-135: the duplicate check of POST process-favorites is atomic
// ---------------------------------------------------------------------------

/// The unique index the start-up script adds for the duplicate key (cluster, pattern).
const FAVORITES_INDEX: &str = "idx_process_favorites_cluster_pattern";

/// The operator SQL of rust-backend/TESTING.md ("Duplicate process favorites"): it lists the
/// duplicate groups, and (separately, by hand) removes all but the oldest row of each group. The
/// tests run exactly this text, and a plain test pins that TESTING.md still carries it.
const LIST_DUPLICATE_FAVORITES_SQL: &str = "SELECT cluster_id, cmdline_pattern, count(*) AS stored \
     FROM process_favorites GROUP BY cluster_id, cmdline_pattern HAVING count(*) > 1 \
     ORDER BY cluster_id, cmdline_pattern";
const REMOVE_DUPLICATE_FAVORITES_SQL: &str = "DELETE FROM process_favorites f \
     USING process_favorites keep \
     WHERE f.cluster_id = keep.cluster_id AND f.cmdline_pattern = keep.cmdline_pattern \
     AND (f.created_at, f.id) > (keep.created_at, keep.id)";

fn squeezed(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The SQL an operator is told to run is the SQL the tests run (a drift would leave the
/// operator with an untested statement).
#[test]
fn testing_md_carries_the_operator_sql_for_duplicate_favorites() {
    let doc = squeezed(include_str!("../../../TESTING.md"));
    for sql in [LIST_DUPLICATE_FAVORITES_SQL, REMOVE_DUPLICATE_FAVORITES_SQL] {
        assert!(
            doc.contains(&squeezed(sql)),
            "TESTING.md does not carry this statement: {sql}"
        );
    }
    assert!(doc.contains(FAVORITES_INDEX));
}

/// Runs `sql` on a fresh connection and returns the notices (WARNINGs) the server raised while it
/// ran, as `SEVERITY: message`; the error of the script if it failed.
async fn run_script_collecting_notices(
    url: &str,
    sql: &str,
) -> Result<Vec<String>, tokio_postgres::Error> {
    let url = super::normalize_pg_connection_string(url).expect("a connection string");
    let (client, mut connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .expect("connect the script runner");
    let notices = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let sink = notices.clone();
    let driver = tokio::spawn(async move {
        while let Some(message) = std::future::poll_fn(|cx| connection.poll_message(cx)).await {
            match message {
                Ok(tokio_postgres::AsyncMessage::Notice(notice)) => sink
                    .lock()
                    .unwrap()
                    .push(format!("{}: {}", notice.severity(), notice.message())),
                Ok(_) => {}
                Err(_) => break,
            }
        }
    });
    let outcome = client.batch_execute(sql).await;
    drop(client);
    driver.await.expect("the connection task ends");
    outcome.map(|()| std::mem::take(&mut *notices.lock().unwrap()))
}

async fn favorites_index_definition(client: &tokio_postgres::Client) -> Option<String> {
    client
        .query_opt(
            "SELECT indexdef FROM pg_indexes \
             WHERE tablename = 'process_favorites' AND indexname = $1",
            &[&FAVORITES_INDEX],
        )
        .await
        .expect("read pg_indexes")
        .map(|row| row.get::<_, String>(0))
}

/// Forty requests, from two members, create one favourite at once, five times over (a new pattern
/// each round): exactly one answers 201 and stays a row, the other thirty-nine are refused with
/// the very answer of a sequential duplicate (409, 0x000F0006, "duplicate cmdline pattern"), and
/// the table never holds the pair twice. (Before VEZHA-135 the check was a SELECT followed by an
/// INSERT and the rounds left several rows.) The duplicate key is the cluster and the pattern,
/// whoever saved it; another pattern, another cluster and a differently cased pattern are not
/// blocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_concurrent_creates_of_one_favourite_leave_exactly_one_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let body = |cluster: &str, pattern: &str| {
        format!(
            r#"{{"clusterId":"{{{cluster}}}","cmdlinePattern":"{pattern}","displayName":"racer"}}"#
        )
    };
    for round in 0..5 {
        let pattern = format!("race-{round}");
        let racing_body = body("cluster_id", &pattern);
        let answers = futures_util::future::join_all((0..40).map(|n| {
            let who = if n % 2 == 0 { Who::Owner } else { Who::Manager };
            call(&built, Some(who), "POST", FAVORITES, Some(&racing_body))
        }))
        .await;
        let created = answers
            .iter()
            .filter(|a| a.status == StatusCode::CREATED)
            .count();
        let refused = answers
            .iter()
            .filter(|a| {
                a.status == StatusCode::CONFLICT
                    && code_of(a).as_deref() == Some("0x000F0006")
                    && a.json()["error"] == "duplicate cmdline pattern"
            })
            .count();
        assert_eq!(
            (created, refused),
            (1, 39),
            "round {round}: {:?}",
            answers
                .iter()
                .map(|a| (a.status, a.text()))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            scalar(
                &built,
                &format!(
                    "SELECT count(*)::text FROM process_favorites \
                     WHERE cluster_id = '{{cluster_id}}' AND cmdline_pattern = '{pattern}'"
                )
            )
            .await,
            "1",
            "round {round}"
        );
    }

    // sequential: the same pair is refused whoever asks; what differs in the key is accepted
    let again = body("cluster_id", "race-0");
    for who in [Who::Owner, Who::Manager] {
        let answer = call(&built, Some(who), "POST", FAVORITES, Some(&again)).await;
        assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.text());
        assert_eq!(code_of(&answer).as_deref(), Some("0x000F0006"));
    }
    let other_pattern = body("cluster_id", "race-other");
    let accepted = call(
        &built,
        Some(Who::Manager),
        "POST",
        FAVORITES,
        Some(&other_pattern),
    )
    .await;
    assert_eq!(accepted.status, StatusCode::CREATED, "{}", accepted.text());
    let other_case = body("cluster_id", "RACE-0");
    let accepted = call(
        &built,
        Some(Who::Owner),
        "POST",
        FAVORITES,
        Some(&other_case),
    )
    .await;
    assert_eq!(accepted.status, StatusCode::CREATED, "{}", accepted.text());
    let other_cluster = body("other_cluster_id", "race-0");
    let accepted = call(
        &built,
        Some(Who::Admin),
        "POST",
        "/api/clusters/{other_cluster_id}/process-favorites",
        Some(&other_cluster),
    )
    .await;
    assert_eq!(accepted.status, StatusCode::CREATED, "{}", accepted.text());
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM process_favorites WHERE cmdline_pattern ILIKE 'race-0'"
        )
        .await,
        "3"
    );
}

/// The start-up script adds the unique index idempotently and NEVER fails on a database that
/// already holds duplicates: it skips the index with a WARNING, changes no row, and the route still
/// refuses a sequential duplicate (its SELECT) and takes a new favourite. After the operator SQL of
/// TESTING.md has removed the surplus rows, the next start-up creates the index, and the database
/// itself then refuses a duplicate insert.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_favourites_index_is_idempotent_and_duplicates_skip_it_with_a_warning() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let probe = connect_postgres(&url, "favorites-index-probe")
        .await
        .expect("connect the probe");

    // a fresh database has the unique index on (cluster_id, md5(cmdline_pattern)); the script is
    // idempotent and silent when it has nothing to say
    let definition = favorites_index_definition(&probe)
        .await
        .expect("the start-up script created the index");
    assert!(
        definition.contains("CREATE UNIQUE INDEX")
            && definition.contains("(cluster_id, md5(cmdline_pattern))"),
        "{definition}"
    );
    for _ in 0..2 {
        let notices = run_script_collecting_notices(&url, super::BUSINESS_SCHEMA_SQL)
            .await
            .expect("the script runs on the current schema, twice");
        assert!(
            notices.iter().all(|n| !n.contains("VEZHA-135")),
            "{notices:?}"
        );
    }
    assert_eq!(favorites_index_definition(&probe).await, Some(definition));

    // an older database: no index yet, and the same pattern stored three times in one cluster
    // and twice in another
    let before = scalar(&built, "SELECT count(*)::text FROM process_favorites").await;
    run_sql(
        &built,
        &format!(
            "DROP INDEX {FAVORITES_INDEX};
             INSERT INTO process_favorites (id, user_id, cluster_id, cmdline_pattern, display_name, created_at) VALUES
               ('00000000-0000-0000-0000-00000000135a', '{{owner_user_id}}', '{{cluster_id}}', 'nginx: master', 'dup a', NOW()),
               ('00000000-0000-0000-0000-00000000135b', '{{user_id}}', '{{cluster_id}}', 'nginx: master', 'dup b', NOW()),
               ('00000000-0000-0000-0000-00000000135c', '{{other_owner_user_id}}', '{{other_cluster_id}}', 'redis', 'dup c', NOW());"
        ),
    )
    .await;
    let rows_with_duplicates = scalar(&built, "SELECT count(*)::text FROM process_favorites").await;
    assert_eq!(
        rows_with_duplicates.parse::<i64>().unwrap(),
        before.parse::<i64>().unwrap() + 3
    );
    let listed = probe
        .query(LIST_DUPLICATE_FAVORITES_SQL, &[])
        .await
        .expect("the operator's listing runs");
    assert_eq!(
        listed
            .iter()
            .map(|r| (r.get::<_, String>(1), r.get::<_, i64>(2)))
            .collect::<std::collections::BTreeSet<_>>(),
        [("nginx: master".to_string(), 3), ("redis".to_string(), 2)]
            .into_iter()
            .collect()
    );

    for run in 1..=2 {
        let notices = run_script_collecting_notices(&url, super::BUSINESS_SCHEMA_SQL)
            .await
            .unwrap_or_else(|err| {
                panic!("run {run}: start-up must not fail on duplicates: {err:?}")
            });
        let warnings: Vec<&String> = notices.iter().filter(|n| n.contains("VEZHA-135")).collect();
        assert_eq!(warnings.len(), 1, "run {run}: {notices:?}");
        assert!(
            warnings[0].starts_with("WARNING: ")
                && warnings[0].contains(FAVORITES_INDEX)
                && warnings[0].contains("holds 2 cluster/pattern pair(s)"),
            "{}",
            warnings[0]
        );
        assert_eq!(favorites_index_definition(&probe).await, None, "run {run}");
        assert_eq!(
            scalar(&built, "SELECT count(*)::text FROM process_favorites").await,
            rows_with_duplicates,
            "run {run}: the script deletes nothing"
        );
    }

    // without the index the route still refuses a sequential duplicate and takes a new favourite
    let duplicate = call(
        &built,
        Some(Who::Owner),
        "POST",
        FAVORITES,
        Some(r#"{"clusterId":"{cluster_id}","cmdlinePattern":"nginx: master","displayName":"again"}"#),
    )
    .await;
    assert_eq!(
        duplicate.status,
        StatusCode::CONFLICT,
        "{}",
        duplicate.text()
    );
    assert_eq!(code_of(&duplicate).as_deref(), Some("0x000F0006"));
    assert_eq!(duplicate.json()["error"], "duplicate cmdline pattern");
    let fresh = call(
        &built,
        Some(Who::Owner),
        "POST",
        FAVORITES,
        Some(FAVORITE_BODY),
    )
    .await;
    assert_eq!(fresh.status, StatusCode::CREATED, "{}", fresh.text());

    // the operator removes the surplus rows (the oldest of each pair stays), the next start-up
    // creates the index, and from then on the database refuses a duplicate
    probe
        .batch_execute(REMOVE_DUPLICATE_FAVORITES_SQL)
        .await
        .expect("the operator's cleanup runs");
    assert!(
        probe
            .query(LIST_DUPLICATE_FAVORITES_SQL, &[])
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM process_favorites WHERE id IN \
             ('{favorite_id}', '{foreign_favorite_id}')"
        )
        .await,
        "2",
        "the oldest row of each group stays"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM process_favorites WHERE display_name LIKE 'dup %'"
        )
        .await,
        "0"
    );
    let notices = run_script_collecting_notices(&url, super::BUSINESS_SCHEMA_SQL)
        .await
        .expect("the script runs after the cleanup");
    assert!(
        notices.iter().all(|n| !n.contains("VEZHA-135")),
        "{notices:?}"
    );
    assert!(favorites_index_definition(&probe).await.is_some());
    let refused = probe
        .execute(
            "INSERT INTO process_favorites (id, user_id, cluster_id, cmdline_pattern, display_name) \
             SELECT gen_random_uuid(), user_id, cluster_id, cmdline_pattern, 'again' \
             FROM process_favorites WHERE id = $1",
            &[&built.fixture.as_ref().unwrap().id("favorite_id")],
        )
        .await
        .expect_err("the index refuses the duplicate");
    assert_eq!(
        refused.code(),
        Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION)
    );
}

/// A command line has no length limit (the column is TEXT, the route checks no length), and the
/// duplicate index must not introduce one: a unique btree index on the pattern itself refuses a
/// value above about 2.7 kB with `index row size ... exceeds btree version 4 maximum` (a 500 from
/// the route, where the create used to answer 201) and fails `CREATE INDEX` with a class-54 error,
/// which is not a unique violation, so a database that already holds such a favourite would not
/// start. (QA of VEZHA-135; the first version of the index was on the raw pattern.) The index is on
/// the MD5 of the pattern: a 6000-byte pattern that no compressor can shrink is stored once, a
/// concurrent burst of it leaves one row, and an older database that holds one gets the index.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_very_long_command_line_is_stored_once_and_never_blocks_the_start_up() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let probe = connect_postgres(&url, "favorites-long-pattern-probe")
        .await
        .expect("connect the probe");
    // hex from a xorshift generator: incompressible for the server's own compressor
    let long_pattern = |seed: u64, len: usize| -> String {
        let mut state = seed;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                char::from_digit((state % 16) as u32, 16).unwrap()
            })
            .collect()
    };
    let body = |pattern: &str| {
        format!(
            r#"{{"clusterId":"{{cluster_id}}","cmdlinePattern":"{pattern}","displayName":"java"}}"#
        )
    };

    let pattern = long_pattern(0x9E37_79B9_7F4A_7C15, 6000);
    let created = call(
        &built,
        Some(Who::Owner),
        "POST",
        FAVORITES,
        Some(&body(&pattern)),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    assert_eq!(created.json()["cmdlinePattern"], pattern.as_str());
    let duplicate = call(
        &built,
        Some(Who::Manager),
        "POST",
        FAVORITES,
        Some(&body(&pattern)),
    )
    .await;
    assert_eq!(
        duplicate.status,
        StatusCode::CONFLICT,
        "{}",
        duplicate.text()
    );
    assert_eq!(code_of(&duplicate).as_deref(), Some("0x000F0006"));
    assert_eq!(duplicate.json()["error"], "duplicate cmdline pattern");

    // a burst of a second long pattern leaves one row
    let racing = body(&long_pattern(0xD1B5_4A32_D192_ED03, 9000));
    let answers = futures_util::future::join_all((0..20).map(|n| {
        let who = if n % 2 == 0 { Who::Owner } else { Who::Manager };
        call(&built, Some(who), "POST", FAVORITES, Some(&racing))
    }))
    .await;
    assert_eq!(
        answers
            .iter()
            .filter(|a| a.status == StatusCode::CREATED)
            .count(),
        1,
        "{:?}",
        answers
            .iter()
            .map(|a| (a.status, a.text()))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        answers
            .iter()
            .filter(|a| a.status == StatusCode::CONFLICT)
            .count(),
        19
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM process_favorites WHERE length(cmdline_pattern) >= 6000"
        )
        .await,
        "2"
    );

    // an older database: no index, a long favourite already stored; the start-up script neither
    // fails nor warns, and creates the index
    run_sql(&built, &format!("DROP INDEX {FAVORITES_INDEX};")).await;
    assert_eq!(favorites_index_definition(&probe).await, None);
    let notices = run_script_collecting_notices(&url, super::BUSINESS_SCHEMA_SQL)
        .await
        .expect("the start-up script must not fail on a long stored pattern");
    assert!(
        notices.iter().all(|n| !n.contains("VEZHA-135")),
        "{notices:?}"
    );
    assert!(favorites_index_definition(&probe).await.is_some());
    let again = call(
        &built,
        Some(Who::Owner),
        "POST",
        FAVORITES,
        Some(&body(&pattern)),
    )
    .await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.text());
}

/// The same pattern created at once in two clusters, by three callers: the key is the cluster, so
/// each cluster keeps exactly one row and the burst in one cluster never refuses the other's (QA
/// of VEZHA-135: the race test above uses one cluster).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_same_favourite_created_at_once_in_two_clusters_is_kept_once_in_each() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let body =
        r#"{"clusterId":"{cluster_id}","cmdlinePattern":"shared-pattern","displayName":"both"}"#;
    let other_path = "/api/clusters/{other_cluster_id}/process-favorites";
    let answers = futures_util::future::join_all((0..30).map(|n| {
        let built = &built;
        async move {
            match n % 3 {
                0 => call(built, Some(Who::Owner), "POST", FAVORITES, Some(body)).await,
                1 => call(built, Some(Who::Manager), "POST", FAVORITES, Some(body)).await,
                _ => call(built, Some(Who::Admin), "POST", other_path, Some(body)).await,
            }
        }
    }))
    .await;
    let summary = answers
        .iter()
        .map(|a| (a.status, a.text()))
        .collect::<Vec<_>>();
    assert_eq!(
        answers
            .iter()
            .filter(|a| a.status == StatusCode::CREATED)
            .count(),
        2,
        "{summary:?}"
    );
    assert_eq!(
        answers
            .iter()
            .filter(
                |a| a.status == StatusCode::CONFLICT && code_of(a).as_deref() == Some("0x000F0006")
            )
            .count(),
        28,
        "{summary:?}"
    );
    for cluster in ["{cluster_id}", "{other_cluster_id}"] {
        assert_eq!(
            scalar(
                &built,
                &format!(
                    "SELECT count(*)::text FROM process_favorites \
                     WHERE cluster_id = '{cluster}' AND cmdline_pattern = 'shared-pattern'"
                )
            )
            .await,
            "1",
            "{cluster}"
        );
    }
}

// ---- VEZHA-120: one name for the server of an incident ------------------------------------------
//
// The incident object has ONE server field pair, `serverId` and `serverName` (events and metrics
// answer no server at all). Before VEZHA-120 the list resolved `serverName` as alias, else
// hostname, else name (an empty alias was kept as ""), GET as alias (when not empty), else name,
// and the acknowledge answer never resolved it (`null`). Now ONE SQL fragment
// (`INCIDENT_WITH_SERVER_NAME_SQL` in `main.rs`) is part of the select of all three, so the
// same incident carries the same pair on every route and for every role that may see it.

/// A server that is deleted again right after (the server-delete route removes the incidents of
/// the server, so only the database can leave one behind), an incident of it, and a non-global
/// incident of the rule that targets the Manager (the Manager may see and acknowledge it).
const NAMING_WORLD_SQL: &str = r#"
INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode, alias,
                     ip_stick_mode, agent_version, arch, created_at) VALUES
  ('d1200000-0000-0000-0000-000000000001', '{cluster_id}', 'gone-01', 'gone-01.example.test', 'linux', '', false, 'Active',
   'gone alias', true, '0.8.30', 'x86_64', NOW() - interval '1 day');
INSERT INTO incidents (id, cluster_id, title, server_id, type, severity, is_global, started_at, ended_at, created_at, metadata_json) VALUES
  ('d1200000-0000-0000-0000-0000000000a1', '{cluster_id}', 'naming: server deleted', 'd1200000-0000-0000-0000-000000000001', 'MetricAlert', 'Warning', false, NOW() - interval '25 minutes', NULL, NOW() - interval '25 minutes', NULL),
  ('d1200000-0000-0000-0000-0000000000a2', '{cluster_id}', 'naming: the manager rule', '{server_id}', 'MetricAlert', 'Warning', false, NOW() - interval '26 minutes', NULL, NOW() - interval '26 minutes', '{"rule_id":"{manager_rule_id}"}');
DELETE FROM servers WHERE id = 'd1200000-0000-0000-0000-000000000001';
"#;

const NAMING_GONE_SERVER: &str = "d1200000-0000-0000-0000-000000000001";
const NAMING_GONE_INCIDENT: &str = "d1200000-0000-0000-0000-0000000000a1";
const NAMING_MANAGERS_INCIDENT: &str = "d1200000-0000-0000-0000-0000000000a2";

type NamingPair = (serde_json::Value, serde_json::Value);

/// `serverId` and `serverName` of an incident object; both keys must be present (a missing key
/// and a `null` are different answers).
fn naming_pair(route: &str, incident: &serde_json::Value) -> NamingPair {
    let object = incident
        .as_object()
        .unwrap_or_else(|| panic!("{route}: {incident}"));
    for key in ["serverId", "serverName"] {
        assert!(
            object.contains_key(key),
            "{route}: no `{key}` in {incident}"
        );
    }
    (incident["serverId"].clone(), incident["serverName"].clone())
}

async fn naming_list(built: &Built, who: Who, cluster: &str) -> Vec<serde_json::Value> {
    let path = format!("/api/clusters/{{{cluster}}}/incidents?pageSize=100");
    let list = call(built, Some(who), "GET", &path, None).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.text());
    list.json()["items"].as_array().expect("items").clone()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_same_incident_names_its_server_alike_on_the_list_the_read_and_the_acknowledge_for_every_role()
 {
    use serde_json::json;
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(&built, NAMING_WORLD_SQL).await;
    let fixture = built.fixture.as_ref().unwrap();
    let web = fixture.id("server_id").to_string();
    let db = fixture.id("db_server_id").to_string();
    let cache = fixture.id("empty_alias_server_id").to_string();

    // (incident, label, expected pair): a server whose hostname is not its name (the old list
    // said the hostname), an alias (kept), no server (a global incident), a server that no longer
    // exists, the Manager's own rule
    let cluster_a: Vec<(String, &str, NamingPair)> = vec![
        (
            fixture.id("incident_id").to_string(),
            "web",
            (json!(web), json!("web-01")),
        ),
        (
            fixture.id("resolved_incident_id").to_string(),
            "alias",
            (json!(db), json!("primary db")),
        ),
        (
            fixture.id("cluster_incident_id").to_string(),
            "global",
            (json!(null), json!(null)),
        ),
        (
            NAMING_GONE_INCIDENT.to_string(),
            "deleted",
            (json!(NAMING_GONE_SERVER), json!(null)),
        ),
        (
            NAMING_MANAGERS_INCIDENT.to_string(),
            "manager-rule",
            (json!(web), json!("web-01")),
        ),
    ];
    // a server whose alias is EMPTY (the old list said "")
    let cluster_c: (String, &str, NamingPair) = (
        fixture.id("empty_alias_incident_id").to_string(),
        "empty-alias",
        (json!(cache), json!("cache-01")),
    );

    // the stored data: the hostname really differs from the name, the alias is really empty, the
    // server of one incident is really gone
    assert_eq!(
        scalar(
            &built,
            "SELECT hostname FROM servers WHERE id = '{server_id}'"
        )
        .await,
        "web-01.example.test"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT '[' || alias || ']' FROM servers WHERE id = '{empty_alias_server_id}'"
        )
        .await,
        "[]"
    );
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT count(*)::text FROM servers WHERE id = '{NAMING_GONE_SERVER}'")
        )
        .await,
        "0"
    );

    // every row is recorded in the table and checked at the end, so a failure shows ALL the
    // routes that disagree and not only the first one
    let mut table: Vec<String> = Vec::new();
    let mut wrong: Vec<String> = Vec::new();
    let roles = [
        Who::Owner,
        Who::ClusterAdmin,
        Who::Admin,
        Who::Manager,
        Who::Viewer,
    ];
    for who in roles {
        let items = naming_list(&built, who, "cluster_id").await;
        for (id, label, expected) in &cluster_a {
            let listed = items.iter().find(|i| i["id"] == *id);
            let path = format!("/api/clusters/{{cluster_id}}/incidents/{id}");
            let get = call(&built, Some(who), "GET", &path, None).await;
            let Some(listed) = listed else {
                // what the list hides does not exist for the caller (VEZHA-123): unchanged
                assert_eq!(get.status, StatusCode::NOT_FOUND, "{} {label}", who.label());
                continue;
            };
            assert_eq!(
                get.status,
                StatusCode::OK,
                "{} {label}: {}",
                who.label(),
                get.text()
            );
            let from_list = naming_pair("list", listed);
            let from_get = naming_pair("get", &get.json());
            table.push(format!(
                "list {:<14} {label:<13} {from_list:?}",
                who.label()
            ));
            table.push(format!("get  {:<14} {label:<13} {from_get:?}", who.label()));
            for (route, pair) in [("list", &from_list), ("get", &from_get)] {
                if pair != expected {
                    wrong.push(format!("{route}, {} {label}: {pair:?}", who.label()));
                }
            }
            // the acknowledge answer (a Viewer, and a Manager for a global incident, are refused)
            let ack = call(
                &built,
                Some(who),
                "POST",
                &format!("{path}/acknowledge"),
                None,
            )
            .await;
            let refused = match who {
                Who::Viewer => Some("0x00040019"),
                Who::Manager if listed["isGlobal"] == json!(true) => Some("0x0004001A"),
                _ => None,
            };
            if let Some(code) = refused {
                assert_eq!(
                    (ack.status, code_of(&ack).as_deref()),
                    (StatusCode::FORBIDDEN, Some(code)),
                    "{} {label}",
                    who.label()
                );
                continue;
            }
            assert_eq!(
                ack.status,
                StatusCode::OK,
                "{} {label}: {}",
                who.label(),
                ack.text()
            );
            let from_ack = naming_pair("acknowledge", &ack.json());
            table.push(format!("ack  {:<14} {label:<13} {from_ack:?}", who.label()));
            if &from_ack != expected {
                wrong.push(format!(
                    "acknowledge, {} {label}: {from_ack:?}",
                    who.label()
                ));
            }
        }
    }

    // the cluster whose only server has an EMPTY alias
    for who in [Who::Owner, Who::Admin] {
        let (id, label, expected) = &cluster_c;
        let items = naming_list(&built, who, "empty_cluster_id").await;
        let listed = items.iter().find(|i| i["id"] == *id).expect("listed");
        let path = format!("/api/clusters/{{empty_cluster_id}}/incidents/{id}");
        let get = call(&built, Some(who), "GET", &path, None).await;
        let ack = call(
            &built,
            Some(who),
            "POST",
            &format!("{path}/acknowledge"),
            None,
        )
        .await;
        assert_eq!((get.status, ack.status), (StatusCode::OK, StatusCode::OK));
        let got = [
            ("list", naming_pair("list", listed)),
            ("get", naming_pair("get", &get.json())),
            ("ack", naming_pair("acknowledge", &ack.json())),
        ];
        for (route, pair) in &got {
            table.push(format!(
                "{route:<4} {:<14} {label:<13} {pair:?}",
                who.label()
            ));
            if pair != expected {
                wrong.push(format!("{route}, {} {label}: {pair:?}", who.label()));
            }
        }
    }

    // after the acknowledgements the same incidents still read the same
    let after = naming_list(&built, Who::Owner, "cluster_id").await;
    for (id, label, expected) in &cluster_a {
        let listed = after.iter().find(|i| i["id"] == *id).expect("listed");
        let pair = naming_pair("list", listed);
        if &pair != expected {
            wrong.push(format!("after the acknowledgements, {label}: {pair:?}"));
        }
    }

    // events and metrics answer no server at all (nothing there to disagree)
    for (path, what) in [
        (
            "/api/clusters/{cluster_id}/incidents/{incident_id}/events",
            "events",
        ),
        (
            "/api/clusters/{cluster_id}/incidents/{acked_incident_id}/events",
            "events",
        ),
        (
            "/api/clusters/{cluster_id}/incidents/{meta_incident_id}/metrics",
            "metrics",
        ),
    ] {
        let response = call(&built, Some(Who::Owner), "GET", path, None).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{what}: {}",
            response.text()
        );
        let body = response.json();
        for item in body.as_array().expect("an array") {
            for key in item.as_object().unwrap().keys() {
                assert!(
                    !key.to_lowercase().contains("server"),
                    "{what} carries `{key}`"
                );
            }
        }
    }
    eprintln!(
        "VEZHA-120 table (route role incident (serverId, serverName)):\n{}",
        table.join("\n")
    );
    assert!(
        wrong.is_empty(),
        "the same incident is named differently:\n{}",
        wrong.join("\n")
    );
}
