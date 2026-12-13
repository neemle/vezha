use crate::*;

pub(crate) const BUSINESS_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS app_users (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    name TEXT NOT NULL,
    is_admin BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    license_level TEXT NOT NULL DEFAULT 'Total',
    license_expires_at TIMESTAMPTZ NULL,
    platform_paused BOOLEAN NOT NULL DEFAULT FALSE,
    ip_mismatch_policy TEXT NOT NULL DEFAULT 'Allow'
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    token TEXT PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS clusters (
    id UUID PRIMARY KEY,
    owner_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    offline_threshold_seconds INTEGER NOT NULL,
    metric_window_config_json TEXT NULL,
    selected_charts_json TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE clusters ADD COLUMN IF NOT EXISTS metric_window_config_json TEXT NULL;
ALTER TABLE clusters ADD COLUMN IF NOT EXISTS selected_charts_json TEXT NULL;
ALTER TABLE clusters ADD COLUMN IF NOT EXISTS enabled_collectors_json TEXT NULL;

CREATE TABLE IF NOT EXISTS cluster_members (
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    PRIMARY KEY (cluster_id, user_id)
);

CREATE TABLE IF NOT EXISTS servers (
    id UUID PRIMARY KEY,
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
-- TASK-039-A residual — per-agent HMAC secret used to prove
-- Hello.server_id at admission time. Set by an enrolment mint_cert (a bootstrap token from an
-- OTP join or an admin reconnect OTP: current at once) and rotated by a renewal (VEZHA-178: a
-- proof-authorised mint_cert, two-phase, see pending_identity_secret below).
-- NULL for a legacy server enrolled before v0.8.24: it does NOT gain a secret by renewing its
-- certificate (a renewal is authorised BY the current secret); its first secret comes only
-- from an admin reconnect OTP.
ALTER TABLE servers ADD COLUMN IF NOT EXISTS identity_secret BYTEA NULL;
-- VEZHA-181: the secret a renewal issued, not yet acknowledged by the agent. The current secret
-- stays valid beside it; the first acknowledgement, or the first Hello signed with it, promotes
-- it to identity_secret (the old one is retired), and it expires at pending_identity_expires_at
-- (24 h after it was issued). At most one pending secret per server (one column). Stored like
-- identity_secret (raw bytes): the proof is an HMAC, so the server needs the key itself. The two
-- columns are set and cleared together by the statements of grpc_modes/identity_rotation.rs.
ALTER TABLE servers ADD COLUMN IF NOT EXISTS pending_identity_secret BYTEA NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS pending_identity_expires_at TIMESTAMPTZ NULL;
-- the sweeper that expires unacknowledged pending secrets reads only the rows that have one
CREATE INDEX IF NOT EXISTS servers_pending_identity_expiry_idx
    ON servers (pending_identity_expires_at) WHERE pending_identity_secret IS NOT NULL;

CREATE TABLE IF NOT EXISTS cluster_join_otps (
    cluster_id UUID PRIMARY KEY REFERENCES clusters(id) ON DELETE CASCADE,
    otp TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
-- VEZHA-165: guesses taken by the stored code (grpc_modes::ENROLMENT_OTP_MAX_ATTEMPTS). The
-- mint upsert resets it to 0 together with the code. Same shape as otps.attempts (VEZHA-102).
ALTER TABLE cluster_join_otps ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0;
-- VEZHA-230: when the last guess was counted. A code whose attempts are used up stays locked until
-- ENROLMENT_LOCK_COOLDOWN_SECONDS after it (then the count starts again). Nullable, no default: NULL
-- = no guess counted yet, or the code was re-minted (the mint upsert clears it); a used-up row that
-- has NULL (locked by an older build) counts as expired.
ALTER TABLE cluster_join_otps ADD COLUMN IF NOT EXISTS last_attempt_at TIMESTAMPTZ NULL;

CREATE TABLE IF NOT EXISTS server_reconnect_otps (
    server_id UUID PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    otp TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
-- VEZHA-165: as cluster_join_otps.attempts.
ALTER TABLE server_reconnect_otps ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0;
-- VEZHA-230: as cluster_join_otps.last_attempt_at.
ALTER TABLE server_reconnect_otps ADD COLUMN IF NOT EXISTS last_attempt_at TIMESTAMPTZ NULL;

-- VEZHA-168: the bootstrap tokens of the enrolment (JoinWithOtp / ReconnectWithOtp issue one,
-- MintCert takes it). ONLY the SHA-256 of the token is stored, never the token. One row is taken
-- by one `DELETE ... WHERE token_hash = $1 AND server_id = $2 AND expires_at > now() RETURNING`
-- (single use, the database clock), so a token issued by one process is valid on any other and
-- across a restart. The server's deletion removes its tokens (the cascade).
CREATE TABLE IF NOT EXISTS bootstrap_tokens (
    token_hash BYTEA PRIMARY KEY,
    server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS bootstrap_tokens_server_id_idx ON bootstrap_tokens (server_id);

CREATE TABLE IF NOT EXISTS alert_rules (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    metric_key TEXT NOT NULL,
    comparator TEXT NOT NULL,
    warn_enabled BOOLEAN NOT NULL,
    warn_threshold INTEGER NOT NULL,
    crit_enabled BOOLEAN NOT NULL,
    crit_threshold INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS incidents (
    id UUID PRIMARY KEY,
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS notification_channels (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    config_json TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- VEZHA-116: one row for every notification the worker could not deliver (a permanent failure, or the
-- last of its attempts failed). No message text, no address, no chat id, no bot token, no error text:
-- the channel id (NULL when the channel was deleted or never found), the incident id (NULL when the
-- message names none), the kind (alert / group_alert / resolved / other), the channel type, the number of
-- attempts and the CLASS of the last error (a fixed word). No foreign keys, so a record outlives its
-- channel and incident. The worker keeps the newest 1000 rows (every insert prunes the older ones,
-- `notify::retry::DEAD_LETTER_MAX_ROWS`). A plain CREATE ... IF NOT EXISTS is the whole migration: the
-- table is new, so there are no existing rows for an index to fail on (the DO block of VEZHA-135/92 guards
-- UNIQUE indexes over data that may already hold duplicates).
CREATE TABLE IF NOT EXISTS notification_dead_letters (
    id BIGSERIAL PRIMARY KEY,
    channel_id UUID NULL,
    incident_id UUID NULL,
    kind TEXT NOT NULL,
    channel_type TEXT NOT NULL,
    attempts INTEGER NOT NULL,
    error_class TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS geo_blocks (
    id UUID PRIMARY KEY,
    customer_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    level TEXT NOT NULL,
    code TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- VEZHA-92: one geo block per customer, level and code (byte for byte), exactly the shape of
-- VEZHA-135 above: POST geo-blocks/by-user inserts with ON CONFLICT DO NOTHING and answers 409, so
-- the insert is the check for concurrent requests (the route's SELECT answers the sequential
-- duplicate). Additive and idempotent; it NEVER fails the start-up and never deletes anything:
-- when a database already holds a block twice, the index is skipped with a WARNING and an
-- operator removes the surplus rows by hand (the SQL is in rust-backend/TESTING.md). The index
-- is on the MD5 of the code, not on the code (a btree entry cannot exceed about 2.7 kB and the
-- column has no length limit; rows saved before the code was validated may be long).
DO $vezha92$
BEGIN
    CREATE UNIQUE INDEX IF NOT EXISTS idx_geo_blocks_customer_level_code
        ON geo_blocks (customer_id, level, md5(code));
EXCEPTION WHEN unique_violation THEN
    RAISE WARNING 'VEZHA-92: idx_geo_blocks_customer_level_code was NOT created: geo_blocks holds % customer/level/code triple(s) more than once, or another start-up is creating it right now; no row was changed; remove the duplicates (SQL in rust-backend/TESTING.md) and restart, until then concurrent creates of one geo block can still duplicate',
        (SELECT count(*) FROM (SELECT 1 FROM geo_blocks
                               GROUP BY customer_id, level, code HAVING count(*) > 1) AS d);
END
$vezha92$;

CREATE TABLE IF NOT EXISTS global_geo_blocks (
    id UUID PRIMARY KEY,
    level TEXT NOT NULL,
    code TEXT NOT NULL,
    block_type TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (level, code, block_type)
);

ALTER TABLE servers ADD COLUMN IF NOT EXISTS hostname TEXT NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS os TEXT NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS pinned_ip TEXT NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS platform_paused BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS ingest_mode TEXT NOT NULL DEFAULT 'Active';
ALTER TABLE servers ADD COLUMN IF NOT EXISTS alias TEXT NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS ip_stick_mode BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS agent_version TEXT NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS arch TEXT NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS last_ip TEXT NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ NULL;
-- Capability advertised by the agent at Hello. NULL on legacy agents
-- or before the first connect; false for headless Linux hosts;
-- true otherwise. The UI hides the Remote Desktop action when false.
ALTER TABLE servers ADD COLUMN IF NOT EXISTS has_gui BOOLEAN NULL;

ALTER TABLE alert_rules ADD COLUMN IF NOT EXISTS dimension_filter_json TEXT NULL;
ALTER TABLE alert_rules ADD COLUMN IF NOT EXISTS cooldown_seconds INTEGER NOT NULL DEFAULT 300;
ALTER TABLE alert_rules ADD COLUMN IF NOT EXISTS channels_json TEXT NULL;
ALTER TABLE alert_rules ADD COLUMN IF NOT EXISTS target_user_id UUID NULL;
ALTER TABLE alert_rules ADD COLUMN IF NOT EXISTS group_id UUID NULL;

ALTER TABLE incidents ADD COLUMN IF NOT EXISTS server_id UUID NULL;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS type TEXT NOT NULL DEFAULT 'MetricAlert';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS severity TEXT NOT NULL DEFAULT 'Warning';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS is_global BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS started_at TIMESTAMPTZ NULL;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS ended_at TIMESTAMPTZ NULL;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS metadata_json TEXT NULL;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS acknowledged_at TIMESTAMPTZ NULL;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS acknowledged_by UUID NULL;
-- VEZHA-110: the alert evaluator's cooldown window query (every incident of one server and type
-- started inside the window) was a sequential scan, about 210 ms at 250,000 incidents. Additive
-- and idempotent; no data change.
CREATE INDEX IF NOT EXISTS idx_incidents_cooldown_window
    ON incidents (cluster_id, server_id, type, started_at);
ALTER TABLE app_users ADD COLUMN IF NOT EXISTS blocked_at TIMESTAMPTZ NULL;
ALTER TABLE app_users ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ NULL;

ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS display_name TEXT NULL;
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS verified BOOLEAN NOT NULL DEFAULT FALSE;
-- VEZHA-201: the lifetime failed-verification counter of an email channel and the end of the
-- 24 h lock it earns (NULL = not locked). Same start-up mechanism and shape as otps.attempts
-- (VEZHA-102); both are decided by one UPDATE (take_lifetime_verify_attempt).
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS verify_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS verify_locked_until TIMESTAMPTZ NULL;

-- VEZHA-208 S7b-1: storage of the channels of a CLUSTER (the new kinds: webhook, slack, pagerduty, ...), additive: every column is
-- NULLable or has a default, no existing row is read, rewritten or locked beyond the catalogue change, and the legacy handlers
-- (Email / Telegram, one row per user, `kind` NULL) neither see nor need any of it. A row with `kind` NULL is a LEGACY row: personal
-- (`cluster_id` NULL), its `config_json` holds what it always held, its kind is `lower(type)`. A row with `kind` set is a CLUSTER
-- channel: `type` = `kind` (the lowercase registry kind), `config_json` holds the NON-secret fields only, and the secret fields
-- (the ones `NotificationChannel::secret_fields` names for the kind: a webhook URL that is a secret, a token, a key) live SEALED in
-- `secrets_sealed`, a JSON object `{field: envelope}`: never in clear, in no column. `version` is the optimistic-concurrency token
-- (every update compares and bumps it). `min_severity` is `warning` (warnings and criticals) or `critical`; the retry policy is the
-- attempts and the base back-off (seconds) the worker uses for this channel.
-- REVERSIBLE: the down script is rust-backend/crates/vezha-adapter-postgres/sql/notification-channels-s7b-down.sql (exercised by
-- rust-backend/crates/vezha-adapter-postgres/tests/notification_channels_schema.rs); it drops the new table and the new columns
-- and deletes the CLUSTER channels (the rows with `kind` set) with them, and touches no legacy row.
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS cluster_id UUID NULL REFERENCES clusters(id) ON DELETE CASCADE;
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS kind TEXT NULL
    CHECK (kind IS NULL OR kind ~ '^[a-z][a-z0-9_]{0,31}$');
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS secrets_sealed TEXT NULL;
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS enabled BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS min_severity TEXT NOT NULL DEFAULT 'warning'
    CHECK (min_severity IN ('warning', 'critical'));
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS retry_max_attempts INTEGER NOT NULL DEFAULT 5
    CHECK (retry_max_attempts BETWEEN 1 AND 10);
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS retry_backoff_seconds INTEGER NOT NULL DEFAULT 30
    CHECK (retry_backoff_seconds BETWEEN 1 AND 3600);
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS created_by UUID NULL;
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS updated_by UUID NULL;
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NULL;
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1;
-- a cluster channel has a kind and a sealed-secrets object (an empty `{}` when the kind has no secret field); the rows that exist
-- satisfy it (no cluster channel exists before this migration), so the constraint is added without a scan failing
DO $vezha208b$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'notification_channels_cluster_shape_chk') THEN
        ALTER TABLE notification_channels ADD CONSTRAINT notification_channels_cluster_shape_chk
            CHECK (cluster_id IS NULL OR (kind IS NOT NULL AND secrets_sealed IS NOT NULL));
    END IF;
END
$vezha208b$;
CREATE INDEX IF NOT EXISTS idx_notification_channels_cluster
    ON notification_channels (cluster_id, created_at, id) WHERE cluster_id IS NOT NULL;

-- VEZHA-208 S7b-1: the DELIVERY LOG, one row per ATTEMPT to deliver a notification through a channel (an alert's attempt, or a
-- test send). Written by the channel use cases (`SendThroughChannel`, `TestSendChannel`), read by the channel's history view, kept for
-- DELIVERY_LOG_RETENTION_DAYS (30) and pruned by `DeliveryLog::prune` (oldest first, in batches). No foreign key: a row outlives its
-- channel for the retention window (it explains why a page did not arrive), and a channel delete does not scan this table. It holds
-- NO url, NO secret, NO reply body: `outcome` is a fixed word (`delivered`, a `ChannelErrorKind` word, `skipped_*`),
-- `http_status_class` the first digit of a status only, `error_text` the channel's fixed-vocabulary detail, scrubbed and at most 200
-- bytes. `dedupe_key` is cut to 200 characters. `actor_id` is the user who started a test send (NULL for an alert's attempt).
CREATE TABLE IF NOT EXISTS notification_deliveries (
    id BIGSERIAL PRIMARY KEY,
    channel_id UUID NOT NULL,
    cluster_id UUID NULL,
    message_id UUID NOT NULL,
    dedupe_key TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('warning', 'critical', 'clear')),
    origin TEXT NOT NULL CHECK (origin IN ('alert', 'test')),
    actor_id UUID NULL,
    attempt INTEGER NOT NULL CHECK (attempt >= 1),
    outcome TEXT NOT NULL CHECK (outcome ~ '^[a-z][a-z_]{0,39}$'),
    retryable BOOLEAN NOT NULL,
    retry_after_seconds INTEGER NULL CHECK (retry_after_seconds IS NULL OR retry_after_seconds >= 0),
    http_status_class SMALLINT NULL CHECK (http_status_class IS NULL OR http_status_class BETWEEN 1 AND 5),
    latency_ms INTEGER NOT NULL CHECK (latency_ms >= 0),
    error_text TEXT NULL CHECK (error_text IS NULL OR octet_length(error_text) <= 200),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_channel
    ON notification_deliveries (channel_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_channel_origin_time
    ON notification_deliveries (channel_id, origin, created_at);
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_created
    ON notification_deliveries (created_at, id);

-- VEZHA-208 S7b-2: the channels of a cluster are the CLUSTER's, not their creator's. S7b-1 stored a cluster channel with `user_id` = its
-- creator (the legacy column is NOT NULL and `ON DELETE CASCADE`), so the account of a member who left deleted the cluster's pager,
-- silently. From now on a cluster channel has NO `user_id` (NULL: the column accepts it, and a row must have an owner, a user for a
-- legacy row or a cluster for a cluster channel, `notification_channels_owner_chk`); who made it is `created_by` and who changed it last
-- `updated_by`, and both are forgotten when the account goes (`ON DELETE SET NULL`), the channel stays. A legacy row keeps its user and
-- its cascade exactly as before. The rows S7b-1 made (none can exist in a deployment that never wired its routes) are brought to the new
-- shape. The log gets the index of the per-CLUSTER count the test-send limit reads (`notification_deliveries (cluster_id, origin,
-- created_at)`: the rows of deleted channels count too).
-- REVERSIBLE: rust-backend/crates/vezha-adapter-postgres/sql/notification-channels-s7b2-down.sql (exercised by
-- rust-backend/crates/vezha-adapter-postgres/tests/notification_channels_schema.rs); it puts `user_id` back from `created_by` (or the
-- cluster's owner), makes the column NOT NULL again and drops what this block added, and touches no legacy row.
ALTER TABLE notification_channels ALTER COLUMN user_id DROP NOT NULL;
DO $vezha208b2$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'notification_channels_owner_chk') THEN
        ALTER TABLE notification_channels ADD CONSTRAINT notification_channels_owner_chk
            CHECK (user_id IS NOT NULL OR cluster_id IS NOT NULL);
    END IF;
    -- QA (S7b-2, F-3): S7b-1 stored `created_by` / `updated_by` with NO foreign key, so a cluster channel last changed by an account that
    -- was deleted since (`updated_by`; `created_by` cannot be orphaned there: it was the row's `user_id`, which cascaded) would make the
    -- foreign key below fail, and since every service applies this script at start, NO service of the stack would come up. The
    -- account is forgotten first, exactly what ON DELETE SET NULL does from now on (inside the same IF, so it runs once).
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'notification_channels_created_by_fkey') THEN
        UPDATE notification_channels SET created_by = NULL
         WHERE created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM app_users u WHERE u.id = notification_channels.created_by);
        ALTER TABLE notification_channels ADD CONSTRAINT notification_channels_created_by_fkey
            FOREIGN KEY (created_by) REFERENCES app_users(id) ON DELETE SET NULL;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'notification_channels_updated_by_fkey') THEN
        UPDATE notification_channels SET updated_by = NULL
         WHERE updated_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM app_users u WHERE u.id = notification_channels.updated_by);
        ALTER TABLE notification_channels ADD CONSTRAINT notification_channels_updated_by_fkey
            FOREIGN KEY (updated_by) REFERENCES app_users(id) ON DELETE SET NULL;
    END IF;
END
$vezha208b2$;
UPDATE notification_channels SET user_id = NULL WHERE cluster_id IS NOT NULL AND user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_cluster_origin_time
    ON notification_deliveries (cluster_id, origin, created_at) WHERE cluster_id IS NOT NULL;

-- VEZHA-208 S7d-1: the cluster-wide delivery history (`GET /api/clusters/{cluster_id}/notification-deliveries`) reads
-- `WHERE cluster_id = $1 [AND channel_id = $2] [AND id < $3 | id > $3] ORDER BY id DESC LIMIT n`. The table is shared by every cluster,
-- so without an index that starts with the cluster the planner has only the primary key (walked backwards through the rows of EVERY
-- cluster until it has n of this one's) or the index of the per-cluster count (no order by id: a sort of the cluster's whole 30 days). This
-- index is the cluster's rows, newest first: the page is an index range scan of n entries however large the table is.
-- The channel list shows the LAST delivery of each channel (`last_per_channel`: for each of the cluster's channels, the newest row with
-- `channel_id = $c AND cluster_id = $1`): `idx_notification_deliveries_channel (channel_id, id DESC)` answers it only by walking the
-- channel's rows and filtering the cluster, and a row written for ANOTHER cluster that names this channel (what a notification of another
-- cluster that points at this channel id leaves behind: S7b-1 QA F-9) sits in that walk, however many there are. The second index has
-- both equalities, so the probe is one entry. Two more indexes on an append-only table (two more entries per attempt, a table kept 30
-- days). Additive and idempotent; the per-channel history keeps `idx_notification_deliveries_channel`.
-- REVERSIBLE: rust-backend/crates/vezha-adapter-postgres/sql/notification-deliveries-s7d1-down.sql (exercised by
-- rust-backend/crates/vezha-adapter-postgres/tests/notification_channels_schema.rs).
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_cluster_id
    ON notification_deliveries (cluster_id, id DESC) WHERE cluster_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_channel_cluster
    ON notification_deliveries (channel_id, cluster_id, id DESC) WHERE cluster_id IS NOT NULL;

-- VEZHA-201: the verification mails sent per destination address, across channels and users.
-- One row per address, keyed by the SHA-256 of the normalised address (the table holds no second
-- copy of third-party addresses); `sent_at` keeps the send times of the last 24 h only (at most
-- EMAIL_VERIFY_SENDS_PER_ADDRESS_PER_DAY entries), so a row cannot grow, and rows of addresses
-- not mailed for a day are deleted by the next send (reserve_email_verify_send).
CREATE TABLE IF NOT EXISTS email_verification_sends (
    address_hash TEXT PRIMARY KEY,
    sent_at TIMESTAMPTZ[] NOT NULL,
    last_sent_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS email_verification_sends_last_sent_idx ON email_verification_sends (last_sent_at);

-- VEZHA-201 (TL review): the verification mails sent on behalf of each user, in the last day: the
-- same shape and the same rules as email_verification_sends, keyed by the user (a UUID, no address
-- in it) instead of the address; at most EMAIL_VERIFY_SENDS_PER_USER_PER_DAY entries a row.
CREATE TABLE IF NOT EXISTS email_verification_user_sends (
    user_id UUID PRIMARY KEY,
    sent_at TIMESTAMPTZ[] NOT NULL,
    last_sent_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS email_verification_user_sends_last_sent_idx ON email_verification_user_sends (last_sent_at);

-- VEZHA-235: the verification mails the platform sent in each UTC day, all users and addresses:
-- the global daily ceiling (VERIFICATION_MAIL_DAILY_CEILING). One row per day, keyed by 00:00 UTC
-- of the day (a timestamptz, so no database time zone is involved); the next send after a week
-- deletes the older rows, so the table never holds more than about eight rows.
CREATE TABLE IF NOT EXISTS email_verification_daily_total (
    day_start TIMESTAMPTZ PRIMARY KEY,
    sent BIGINT NOT NULL
);

-- VEZHA-208 S9b: the NOTIFICATION POLICY STORE: the memory of the policy engine (`vezha_domain::notification_policy`),
-- additive (four new tables, no existing table is read or rewritten) and written by nothing yet: the evaluator that
-- fills it is wired by a later slice. LOCKS (QA S9b F-4): the four foreign keys to `clusters(id)` make the FIRST run
-- take a SHARE ROW EXCLUSIVE lock on `clusters` that is held to the end of the start-up transaction (writes to
-- `clusters` wait; reads do not); a re-run, with the tables in place, takes no lock on it. Times are whole seconds
-- since the epoch (BIGINT, the engine's `Secs`), every stored value is an ENVELOPE `{"v": 1, "body": ..}`
-- (`policy_json.rs` of the adapter reads it and refuses a version it does not know).
--   notification_policy_clusters: one row per cluster with state: the stored policy (routes, silences, flap settings),
--     the policy version, the STATE VERSION every commit compares and bumps (compare-and-set: one writer wins, the
--     other re-reads; no lock), the next FULL TICK (`full_tick_at`: the daily maintenance pass, or at once after a
--     policy is saved) and `next_wakeup`, the earliest `wake_at` of the cluster's rows (what the scheduler reads
--     instead of polling every cluster).
--   notification_policy_rows: the state, ONE ROW PER ALERT (family `alert`), per group, per flap history, per legacy
--     incident list and per clear a silence holds (`held_clear`): a telemetry message reads the rows of its alert and
--     the rows that are due, not a document of every open alert (the S9a QA measured one document at 17 MB for 10 000
--     alerts). `wake_at` is when the engine wants the row again (partial index: only rows that wait).
--   notification_policy_outbox: the notices to send, committed WITH the state that produced them (one transaction),
--     so a crash between "saved" and "sent" loses no page; `identity` is what a receiver deduplicates on,
--     `(cluster_id, state_version, ordinal)` is unique (one commit writes its notices once), `sent_at` is NULL while a
--     notice waits.
--   notification_policy_log: the decisions worth keeping (what happened to an alert, why a notice was held), 30 days.
-- Every table is removed with its cluster (ON DELETE CASCADE). REVERSIBLE: the down script is
-- rust-backend/crates/vezha-adapter-postgres/sql/notification-policy-s9b-down.sql (exercised by
-- rust-backend/crates/vezha-adapter-postgres/tests/notification_policy_schema.rs); it drops the four tables and
-- nothing else.
CREATE TABLE IF NOT EXISTS notification_policy_clusters (
    cluster_id UUID PRIMARY KEY REFERENCES clusters(id) ON DELETE CASCADE,
    policy_json JSONB NULL,
    policy_version BIGINT NOT NULL DEFAULT 0 CHECK (policy_version >= 0),
    state_version BIGINT NOT NULL DEFAULT 0 CHECK (state_version >= 0),
    full_tick_at BIGINT NOT NULL,
    next_wakeup BIGINT NULL
);
CREATE INDEX IF NOT EXISTS idx_notification_policy_clusters_wakeup
    ON notification_policy_clusters (next_wakeup) WHERE next_wakeup IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_notification_policy_clusters_full_tick
    ON notification_policy_clusters (full_tick_at);
CREATE TABLE IF NOT EXISTS notification_policy_rows (
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    family TEXT NOT NULL CHECK (family IN ('alert', 'group', 'flap', 'legacy', 'held_clear')),
    row_key TEXT NOT NULL CHECK (octet_length(row_key) <= 2000),
    body JSONB NOT NULL,
    wake_at BIGINT NULL,
    PRIMARY KEY (cluster_id, family, row_key)
);
CREATE INDEX IF NOT EXISTS idx_notification_policy_rows_wake
    ON notification_policy_rows (cluster_id, family, wake_at) WHERE wake_at IS NOT NULL;
-- VEZHA-208 S9b-2 (QA F-8): the cluster's `next_wakeup` is refreshed by every commit that changes an alert, a group
-- or a held clear as `min(wake_at)` over ALL the rows of the cluster, which the index above (its second column is
-- the family) cannot answer: a sequential scan of the cluster, 97 ms and 2 002 buffers at 150 000 rows. This one
-- makes it one index probe (0.2 ms, 4 buffers).
-- A plain build on the empty table of a deployment that never wired the evaluator costs nothing; on a table that
-- already holds many rows run the owner-run script
-- rust-backend/crates/vezha-adapter-postgres/sql/notification-policy-s9b2-up-concurrently.sql BEFORE the release that
-- carries this line (the `IF NOT EXISTS` here then builds nothing; a test compares the two definitions).
CREATE INDEX IF NOT EXISTS idx_notification_policy_rows_cluster_wake
    ON notification_policy_rows (cluster_id, wake_at) WHERE wake_at IS NOT NULL;
CREATE TABLE IF NOT EXISTS notification_policy_outbox (
    id BIGSERIAL PRIMARY KEY,
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    state_version BIGINT NOT NULL,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    identity TEXT NOT NULL CHECK (octet_length(identity) <= 128),
    notice JSONB NOT NULL,
    created_at BIGINT NOT NULL,
    sent_at BIGINT NULL,
    UNIQUE (cluster_id, state_version, ordinal)
);
CREATE INDEX IF NOT EXISTS idx_notification_policy_outbox_pending
    ON notification_policy_outbox (cluster_id, state_version, ordinal) WHERE sent_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_notification_policy_outbox_sent
    ON notification_policy_outbox (cluster_id, sent_at, id) WHERE sent_at IS NOT NULL;
CREATE TABLE IF NOT EXISTS notification_policy_log (
    id BIGSERIAL PRIMARY KEY,
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    logged_at BIGINT NOT NULL,
    word TEXT NOT NULL CHECK (word ~ '^[a-z_]{1,32}$'),
    alert TEXT NOT NULL CHECK (octet_length(alert) <= 2000),
    decision JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notification_policy_log_cluster
    ON notification_policy_log (cluster_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_notification_policy_log_age
    ON notification_policy_log (cluster_id, logged_at, id);

CREATE TABLE IF NOT EXISTS incident_events (
    id UUID PRIMARY KEY,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
-- VEZHA-208 E-INC (placed after `incident_events` on purpose: the collapse writes its events, and on a new database the
-- table must exist when the DO block runs): ONE open incident per alert condition (cluster, server, `alert_key`: a rule
-- and its dimension, an AND-group, or the agent being offline). A persisting breach used to open a new incident every
-- cooldown and leave the old ones open (506 incidents, 301 of them open, in 56 minutes from 6 rules); now it
-- re-notifies the one open incident (`last_notified_at`, `repeat_count`) and the incident closes on recovery.
-- REVERSIBLE: the down script is rust-backend/crates/vezha-adapter-postgres/sql/incident-one-open-down.sql (a test
-- runs it). The three columns are additive and nullable or defaulted (no rewrite). The index covers ONLY rows that
-- carry a key, and only this release writes a key, so the release before it keeps running on the table (its incidents
-- have no key and are not constrained).
-- The DO block runs only while the index does not exist (an interrupted CONCURRENTLY build leaves an INVALID one:
-- dropped and built again), so in steady state a start-up touches no row. ABOVE 2000 OPEN incidents it does nothing
-- but WARN and name the owner-run script (E-INC-3, QF-3: the E-INC-2 QA lab measured every read and write of
-- `incidents` blocked for 12.8 s at 2000 open incidents on a table of 500000 rows and 37.6 s at 9999; the cost has a
-- fixed part that grows with the table, so the open count alone does not bound it, and from about 400000 open
-- incidents the statement bound cancels it at every start, E-INC QA F-2): the service starts without the index (the
-- evaluator still keeps one open incident per key by its advisory lock and its check under it, and it ADOPTS the
-- keyless open incidents of the release before: E-INC-3, QF-1) and `report_missing_trial_index` of the start-up logs
-- that, once per start. Run the owner-run script BEFORE the release on every installation that has more open incidents
-- than that.
-- Otherwise it (1) closes every duplicate open incident of one key but ONE, writing a `Superseded` event on each (the
-- key of a keyless one is read from its metadata as (2) does: `legacy_alert_key` in vezha-domain is the same reading in
-- Rust, a test compares them; a `dim_hash` longer than 64 characters is not keyed: it could not be indexed, F-8; no row
-- is deleted; the closed one ends where it started, so it adds no duration, F-10). The survivor is the incident that
-- ALREADY HAS the key, if there is one (E-INC-5, F-2: a keyless straggler of an older release is folded into it), else
-- the OLDEST; it ADDS the repeats of the closed ones to its own (QF-4: each closed duplicate counts for its own
-- `repeat_count`, at least one, the notice that opened it) and CARRIES the highest severity of the group (with the
-- title and, when it was keyless, the metadata of the newest incident that held it, so the threshold the closing words
-- compare; a keyed survivor keeps its own metadata and takes only that threshold; and a `SeverityRaised` event) and the
-- latest acknowledgement given to an incident of that severity
-- (F-9: an acknowledgement of a Warning does not acknowledge a Critical, as the policy engine's escalation clears it),
-- (2) writes the key of the OPEN incidents stored before the keys (no key is held twice by then),
-- (3) gives every open keyed incident that never notified a last notice of NOW, so that a migrated incident is not
-- told again at the first breach after the upgrade (F-6), (4) builds the unique partial index. A failure never stops
-- the start-up (a WARNING; the lock-and-check of the evaluator still holds one open incident per key). On a large
-- table run the owner-run script BEFORE this release: sql/incident-one-open-up-concurrently.sql does the same steps
-- without a table lock (CREATE UNIQUE INDEX CONCURRENTLY); a test compares its statements with these.
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS alert_key TEXT NULL;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS last_notified_at TIMESTAMPTZ NULL;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS repeat_count INTEGER NOT NULL DEFAULT 0;
DO $einc$
DECLARE
    open_now BIGINT;
    interrupted regclass;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_index x JOIN pg_class c ON c.oid = x.indexrelid
        WHERE c.relname = 'idx_incidents_one_open_per_alert'
          AND x.indrelid = 'incidents'::regclass AND x.indisvalid
    ) THEN
        SELECT count(*) INTO open_now FROM incidents WHERE ended_at IS NULL;
        IF open_now > 2000 THEN
            RAISE WARNING 'E-INC one-open index NOT built at start-up: % open incidents (limit 2000); run sql/incident-one-open-up-concurrently.sql', open_now;
            RETURN;
        END IF;
        FOR interrupted IN
            SELECT x.indexrelid::regclass FROM pg_index x JOIN pg_class c ON c.oid = x.indexrelid
            WHERE c.relname = 'idx_incidents_one_open_per_alert' AND x.indrelid = 'incidents'::regclass
              AND NOT x.indisvalid
        LOOP
            EXECUTE 'DROP INDEX ' || interrupted;
        END LOOP;
        WITH parsed AS (
            SELECT i.id, i.cluster_id, i.alert_key, i.severity, i.title, i.acknowledged_at, i.acknowledged_by,
                   i.server_id, COALESCE(i.started_at, i.created_at) AS t, i.repeat_count, i.metadata_json,
                   COALESCE(i.alert_key, CASE
                       WHEN m.meta ->> 'group_id' ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
                           THEN 'group:' || lower(m.meta ->> 'group_id')
                       WHEN m.meta ->> 'rule_id' ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
                            AND (jsonb_typeof(m.meta -> 'dim_hash') IS DISTINCT FROM 'string'
                                 OR char_length(m.meta ->> 'dim_hash') <= 64)
                           THEN 'rule:' || lower(m.meta ->> 'rule_id') || ':'
                                || CASE WHEN jsonb_typeof(m.meta -> 'dim_hash') = 'string'
                                        THEN m.meta ->> 'dim_hash' ELSE 'default' END
                       END) AS k
            FROM incidents i
            CROSS JOIN LATERAL (SELECT CASE WHEN i.alert_key IS NULL AND i.type = 'MetricAlert'
                                                 AND pg_input_is_valid(i.metadata_json, 'jsonb')
                                            THEN i.metadata_json::jsonb END AS meta) m
            WHERE i.ended_at IS NULL AND i.server_id IS NOT NULL AND (i.alert_key IS NOT NULL OR i.type = 'MetricAlert')
        ), ranked AS (
            SELECT id, severity, title, acknowledged_at, acknowledged_by, t, repeat_count, metadata_json, k,
                   alert_key IS NOT NULL AS keyed, row_number() OVER w AS rn, first_value(id) OVER w AS survivor
            FROM parsed WHERE k IS NOT NULL
            WINDOW w AS (PARTITION BY cluster_id, server_id, k ORDER BY alert_key IS NULL, t, id)
        ), dups AS (
            SELECT survivor, COALESCE(sum(GREATEST(repeat_count, 1)) FILTER (WHERE rn > 1), 0) AS repeats,
                   bool_or(severity = 'Critical') AS crit,
                   COALESCE(bool_or(severity = 'Critical') FILTER (WHERE rn = 1), false) AS was_crit,
                   COALESCE(bool_or(keyed) FILTER (WHERE rn = 1), false) AS was_keyed
            FROM ranked GROUP BY survivor HAVING count(*) > 1
        ), closed AS (
            UPDATE incidents i SET ended_at = r.t, alert_key = r.k FROM ranked r WHERE i.id = r.id AND r.rn > 1
            RETURNING i.id
        ), noted AS (
            INSERT INTO incident_events (id, incident_id, event_type, message)
            SELECT gen_random_uuid(), r.id, 'Superseded',
                   'Closed as a duplicate of the open incident ' || r.survivor
                   || ' (one open incident per alert, VEZHA-208 E-INC)'
            FROM ranked r WHERE r.rn > 1
        ), raised AS (
            INSERT INTO incident_events (id, incident_id, event_type, message)
            SELECT gen_random_uuid(), d.survivor, 'SeverityRaised',
                   'Severity raised to Critical: a duplicate open incident, closed as Superseded, was Critical'
            FROM dups d WHERE d.crit AND NOT d.was_crit
        ), newest AS (
            SELECT x.survivor, x.title, x.metadata_json,
                   CASE WHEN jsonb_typeof(m.meta -> 'threshold') = 'number'
                        THEN jsonb_build_object('threshold', m.meta -> 'threshold')
                        ELSE '{}'::jsonb END AS thr
            FROM (SELECT DISTINCT ON (survivor) survivor, title, metadata_json
                  FROM ranked WHERE severity = 'Critical' ORDER BY survivor, t DESC, id) x
            CROSS JOIN LATERAL (SELECT CASE WHEN pg_input_is_valid(x.metadata_json, 'jsonb')
                                            THEN x.metadata_json::jsonb END AS meta) m
        ), acks AS (
            SELECT DISTINCT ON (survivor, severity = 'Critical') survivor, severity = 'Critical' AS crit,
                   acknowledged_at, acknowledged_by
            FROM ranked WHERE acknowledged_at IS NOT NULL
            ORDER BY survivor, severity = 'Critical', acknowledged_at DESC, id
        )
        UPDATE incidents s SET repeat_count = LEAST(s.repeat_count + d.repeats, 2147483647),
            severity = CASE WHEN d.crit THEN 'Critical' ELSE s.severity END,
            title = CASE WHEN d.crit AND NOT d.was_crit THEN COALESCE(c.title, s.title) ELSE s.title END,
            metadata_json = CASE WHEN d.crit AND NOT d.was_crit
                                 THEN CASE WHEN d.was_keyed AND jsonb_typeof(o.meta) = 'object'
                                           THEN (o.meta || c.thr)::text
                                           ELSE COALESCE(c.metadata_json, s.metadata_json) END
                                 ELSE s.metadata_json END,
            acknowledged_at = a.acknowledged_at, acknowledged_by = a.acknowledged_by
        FROM dups d
        LEFT JOIN newest c ON c.survivor = d.survivor
        LEFT JOIN (SELECT r.id, CASE WHEN pg_input_is_valid(r.metadata_json, 'jsonb')
                                     THEN r.metadata_json::jsonb END AS meta
                   FROM ranked r WHERE r.rn = 1) o ON o.id = d.survivor
        LEFT JOIN acks a ON a.survivor = d.survivor AND a.crit = d.crit
        WHERE s.id = d.survivor;
        UPDATE incidents i SET alert_key = CASE
            WHEN m.meta ->> 'group_id' ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
                THEN 'group:' || lower(m.meta ->> 'group_id')
            WHEN m.meta ->> 'rule_id' ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
                 AND (jsonb_typeof(m.meta -> 'dim_hash') IS DISTINCT FROM 'string'
                      OR char_length(m.meta ->> 'dim_hash') <= 64)
                THEN 'rule:' || lower(m.meta ->> 'rule_id') || ':'
                     || CASE WHEN jsonb_typeof(m.meta -> 'dim_hash') = 'string'
                             THEN m.meta ->> 'dim_hash' ELSE 'default' END
            END
        FROM (SELECT id, CASE WHEN pg_input_is_valid(metadata_json, 'jsonb')
                              THEN metadata_json::jsonb END AS meta
              FROM incidents
              WHERE ended_at IS NULL AND alert_key IS NULL AND type = 'MetricAlert') m
        WHERE i.id = m.id AND m.meta IS NOT NULL;
        UPDATE incidents SET last_notified_at = NOW()
        WHERE ended_at IS NULL AND alert_key IS NOT NULL AND last_notified_at IS NULL;
        CREATE UNIQUE INDEX IF NOT EXISTS idx_incidents_one_open_per_alert
            ON incidents (cluster_id, server_id, alert_key)
            WHERE ended_at IS NULL AND alert_key IS NOT NULL;
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING 'E-INC index NOT created, nothing changed (SQLSTATE %); retried at the next start', SQLSTATE;
END
$einc$;

CREATE TABLE IF NOT EXISTS cluster_invitations (
    id UUID PRIMARY KEY,
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    role TEXT NOT NULL,
    invited_by_user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- VEZHA-70: a second PENDING invitation for the same (cluster, e-mail in any case) is refused
-- (409 0x00020016, the route turns the 23505 into it) and the acceptance at sign-in looks the
-- e-mail up. The ONE data fix of this change, kept inside this idempotent schema SQL: rows that
-- repeat a (cluster, lower(email)) keep the OLDEST (created_at, then id) and the rest are deleted,
-- then the unique index is created. Both run in one block: when the index cannot be created
-- (a concurrent start-up creating it at the same moment) the whole block rolls back, a WARNING is
-- raised and the start-up goes on; it NEVER fails the start-up. A second run deletes nothing.
CREATE INDEX IF NOT EXISTS idx_cluster_invitations_email ON cluster_invitations (lower(email));
DO $vezha70$
BEGIN
    -- Batch 4: only while the index does not exist yet. In steady state (every start after the
    -- first) nothing below runs, so two replicas starting together take no lock on the table here
    -- (the SHARE lock of CREATE INDEX against the ROW EXCLUSIVE lock of the DELETE of the other
    -- replica could deadlock, the handler below swallowed it and logged a misleading line).
    IF NOT EXISTS (
        SELECT 1 FROM pg_indexes
        WHERE schemaname = current_schema()
          AND tablename = 'cluster_invitations'
          AND indexname = 'idx_cluster_invitations_cluster_email'
    ) THEN
        DELETE FROM cluster_invitations d USING cluster_invitations k
        WHERE d.cluster_id = k.cluster_id
          AND lower(d.email) = lower(k.email)
          AND d.id <> k.id
          AND (k.created_at, k.id) < (d.created_at, d.id);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_cluster_invitations_cluster_email
            ON cluster_invitations (cluster_id, lower(email));
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING 'VEZHA-70: idx_cluster_invitations_cluster_email was NOT created and no invitation was removed (SQLSTATE %); duplicate pending invitations stay possible until the next start-up', SQLSTATE;
END
$vezha70$;

CREATE TABLE IF NOT EXISTS alert_rule_groups (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    cooldown_seconds INTEGER NOT NULL DEFAULT 300,
    channels_json TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS process_favorites (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    cmdline_pattern TEXT NOT NULL,
    display_name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
-- VEZHA-135: one favourite per cluster and command-line pattern (byte for byte: `NGINX` and `nginx`
-- stay two), whoever saved it. POST process-favorites checked that with a SELECT followed by an
-- INSERT, so concurrent requests could both pass; the index makes the insert itself the check
-- (the route inserts with ON CONFLICT DO NOTHING and answers the same 409). Additive and
-- idempotent. It NEVER fails the start-up and never deletes anything: when a database already
-- holds the same pattern twice in one cluster, the index is skipped with a WARNING (the route then
-- still refuses a sequential duplicate through its SELECT), and an operator removes the surplus
-- rows by hand (the SQL is in rust-backend/TESTING.md) and restarts. A concurrent start-up that
-- creates the index at the same moment lands in the same handler (also 23505) and skips.
-- The index is on the MD5 of the pattern, not on the pattern: a btree entry cannot exceed about
-- 2.7 kB (a longer command line, a Java class path for one, fails the INSERT with 54000 and, in a
-- database that already holds one, fails the CREATE INDEX itself, which is not a unique violation
-- and would stop the start-up), and the column has no length limit. Two patterns count as one
-- only when their MD5 is equal, which for patterns nobody crafted is the same as being equal.
DO $vezha135$
BEGIN
    CREATE UNIQUE INDEX IF NOT EXISTS idx_process_favorites_cluster_pattern
        ON process_favorites (cluster_id, md5(cmdline_pattern));
EXCEPTION WHEN unique_violation THEN
    RAISE WARNING 'VEZHA-135: idx_process_favorites_cluster_pattern was NOT created: process_favorites holds % cluster/pattern pair(s) more than once, or another start-up is creating it right now; no row was changed; remove the duplicates (SQL in rust-backend/TESTING.md) and restart, until then concurrent creates of one favourite can still duplicate',
        (SELECT count(*) FROM (SELECT 1 FROM process_favorites
                               GROUP BY cluster_id, cmdline_pattern HAVING count(*) > 1) AS d);
END
$vezha135$;

CREATE TABLE IF NOT EXISTS licenses (
    id UUID PRIMARY KEY,
    customer_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    level TEXT NOT NULL,
    start_date DATE NOT NULL,
    duration_months INTEGER NOT NULL,
    end_date DATE NOT NULL,
    paused_at TIMESTAMPTZ NULL,
    pause_reason TEXT NULL,
    created_by_user_id UUID NOT NULL REFERENCES app_users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    cancelled_at TIMESTAMPTZ NULL,
    cancel_reason TEXT NULL,
    cancel_comment TEXT NULL,
    deleted_at TIMESTAMPTZ NULL
);

-- VEZHA-164: the free 30-day Total trial of a customer is minted AT MOST ONCE. `is_trial` marks
-- the licence that the join of an agent (`redeem_join_otp_sql`) mints; a licence issued by an
-- admin is never one. Only licences minted after this column exists are marked: no rule tells a
-- trial minted earlier from an admin's licence with exactly the same fields, so no existing row
-- is touched (the default is FALSE) and a customer whose trials were minted before the column
-- can still get ONE more. The index is the backstop of the join statement's NOT EXISTS: two
-- joins that race both see no trial, the second one's insert meets the first one's row and (ON
-- CONFLICT DO NOTHING) mints nothing, the server is created without a trial and nothing fails.
-- A trial that was soft-deleted or ended stays a row and still counts (a deleted server does
-- not give a new trial).
ALTER TABLE licenses ADD COLUMN IF NOT EXISTS is_trial BOOLEAN NOT NULL DEFAULT FALSE;
DO $vezha164$
BEGIN
    CREATE UNIQUE INDEX IF NOT EXISTS idx_licenses_one_trial_per_customer
        ON licenses (customer_id) WHERE is_trial;
EXCEPTION WHEN unique_violation OR duplicate_table THEN
    RAISE WARNING 'VEZHA-164: idx_licenses_one_trial_per_customer was NOT created (SQLSTATE %): either another start-up is creating it right now, or a customer already holds more than one trial licence (is_trial) so the unique index cannot be built; no row was changed; the join statement still mints at most one trial per customer through its NOT EXISTS, and the start-up logs an ERROR while the index is absent', SQLSTATE;
END
$vezha164$;

CREATE TABLE IF NOT EXISTS server_license_assignments (
    id UUID PRIMARY KEY,
    server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    license_id UUID NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
    activates_at DATE NOT NULL,
    deactivated_at DATE NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS otps (
    otp_type TEXT NOT NULL,
    subject_id UUID NOT NULL,
    otp TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (otp_type, subject_id)
);
ALTER TABLE otps ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS telegram_link_tokens (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    token TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ NULL
);
-- VEZHA-33 D1 QA: `token` holds the SHA-256 (hex) of the link token since this release, a row of
-- the previous release holds the token itself (it lives 15 minutes); the bounded sweep of the
-- mint route deletes by `expires_at`.
CREATE INDEX IF NOT EXISTS idx_telegram_link_tokens_expires
    ON telegram_link_tokens (expires_at);

CREATE TABLE IF NOT EXISTS audit_log (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    actor_type TEXT NOT NULL DEFAULT 'User',
    actor_id UUID NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id UUID NULL,
    metadata JSONB NULL,
    ip TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_log_cluster_created
    ON audit_log (cluster_id, created_at DESC);
-- VEZHA-206: the retention worker deletes by created_at over ALL clusters; the index above leads
-- with cluster_id and does not serve that cutoff (a sequential scan of the table per batch).
CREATE INDEX IF NOT EXISTS idx_audit_log_created_at
    ON audit_log (created_at);

CREATE TABLE IF NOT EXISTS incident_metric_snapshots (
    id BIGSERIAL PRIMARY KEY,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    server_id UUID NOT NULL,
    metric_key TEXT NOT NULL,
    labels_json TEXT NULL,
    metric_value DOUBLE PRECISION NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incident_metric_snapshots_incident
    ON incident_metric_snapshots (incident_id, recorded_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_incident_metric_snapshots_unique
    ON incident_metric_snapshots (incident_id, metric_key, COALESCE(labels_json, ''), recorded_at);

-- TASK-039-A — singleton row holding the internal CA used to sign
-- per-agent client certificates. Populated lazily on first backend
-- startup; subsequent starts read the existing row. Storing in DB
-- (vs file) keeps replicas in sync, ties CA lifecycle to DB backups,
-- and makes rotation a row update. The id column is locked to 1 so
-- accidental second-row inserts trip the PRIMARY KEY check.
CREATE TABLE IF NOT EXISTS ca_credentials (
    id INT PRIMARY KEY CHECK (id = 1),
    cert_pem TEXT NOT NULL,
    key_pem TEXT NOT NULL,
    serial_counter BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- VEZHA-177 — the revoked agent certificates (by serial, lower-case hex of the DER serial). Read by
-- the forwarded-client-certificate check (CLIENT_CERT_MODE observe / enforce); with the mode off
-- nothing reads it. No foreign key: the serial of a certificate stays revoked when its server is
-- deleted, and the revoker may name a serial no server row knows any more.
CREATE TABLE IF NOT EXISTS revoked_agent_certs (
    serial_hex TEXT PRIMARY KEY,
    server_id UUID,
    reason TEXT NOT NULL DEFAULT '',
    revoked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- VEZHA-25 A3 (MCP access to managed servers, wave A: read-only file access). Every statement is
-- additive and idempotent, nothing here rewrites or deletes a row.
--
-- The capabilities an agent advertised in its last admitted Hello, BOUNDED (at most 32 entries of
-- at most 64 bytes, see mcp::capabilities): the MCP gate reads `mcp_fs_v1` here. Empty for a server
-- that has not connected since this column exists, so MCP stays refused until its next Hello.
ALTER TABLE servers ADD COLUMN IF NOT EXISTS agent_capabilities TEXT[] NOT NULL DEFAULT '{}';

-- The MCP access tokens of a cluster. ONLY the SHA-256 of the token is stored (`token_hash`) with its
-- first 10 characters (`token_prefix`, `vzm_` and the 6 character PUBLIC id, which is independent of the
-- secret, for the list); no column holds the token.
-- `created_by` is the user the token ACTS as: every call re-derives that user's standing and role.
-- `expires_at` is mandatory. A token dies with its cluster, its minting user and (grants) its servers.
CREATE TABLE IF NOT EXISTS mcp_tokens (
    id UUID PRIMARY KEY,
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    created_by UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    token_prefix TEXT NOT NULL,
    token_hash BYTEA NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    revoked_by UUID NULL,
    revoked_reason TEXT NULL,
    last_used_at TIMESTAMPTZ NULL,
    last_used_ip TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_mcp_tokens_cluster_user ON mcp_tokens (cluster_id, created_by);

-- What a token may reach: one row per (token, server). `level` is an enum with an explicit value
-- per tool family ('read' now, 'full' reserved for the exec wave), never a wildcard.
-- `requires_approval` is RESERVED (Q10, wave C): a grant that has it set is refused at every call
-- until the approval flow exists, so no token has to be migrated when it does.
CREATE TABLE IF NOT EXISTS mcp_token_grants (
    token_id UUID NOT NULL REFERENCES mcp_tokens(id) ON DELETE CASCADE,
    server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    level TEXT NOT NULL CHECK (level IN ('read', 'full')),
    requires_approval BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (token_id, server_id)
);
CREATE INDEX IF NOT EXISTS idx_mcp_token_grants_server ON mcp_token_grants (server_id);

-- The per-server switch (the second of the four layers): no row means 'off'. `roots` are the cloud
-- roots (the agent intersects them with its own host roots); `full_until` is the time box of 'full'.
CREATE TABLE IF NOT EXISTS server_mcp_settings (
    server_id UUID PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    mode TEXT NOT NULL DEFAULT 'off' CHECK (mode IN ('off', 'read', 'full')),
    full_until TIMESTAMPTZ NULL,
    roots JSONB NOT NULL DEFAULT '[]'::JSONB,
    updated_by UUID NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- A member who is removed or whose role changes loses the tokens he minted, in the same statement:
-- a member removed and added again (or promoted back) must not revive an old token. The rule lives in
-- the database so that every way of changing a membership (the routes, a script, the legacy sync)
-- has it. The token is revoked, never deleted: its audit rows keep their token id.
CREATE OR REPLACE FUNCTION mcp_revoke_tokens_of_changed_member() RETURNS trigger AS $vezha25$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.role IS NOT DISTINCT FROM OLD.role THEN
        RETURN NULL;
    END IF;
    UPDATE mcp_tokens
       SET revoked_at = NOW(),
           revoked_reason = CASE WHEN TG_OP = 'DELETE' THEN 'member_removed' ELSE 'member_role_changed' END
     WHERE cluster_id = OLD.cluster_id AND created_by = OLD.user_id AND revoked_at IS NULL;
    RETURN NULL;
END
$vezha25$ LANGUAGE plpgsql;
DO $vezha25t$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger
        WHERE tgname = 'trg_mcp_member_changed' AND tgrelid = 'cluster_members'::regclass
    ) THEN
        CREATE TRIGGER trg_mcp_member_changed
            AFTER DELETE OR UPDATE OF role ON cluster_members
            FOR EACH ROW EXECUTE FUNCTION mcp_revoke_tokens_of_changed_member();
    END IF;
END
$vezha25t$;

-- VEZHA-25 A3 QA-fix batch. Additive and idempotent like the rest.
--
-- QA-A3-15, defence in depth: the address a token was last used from is at most 64 characters (the
-- application stores only text that parses as an IP address, at most 45).
DO $vezha25c$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'mcp_tokens_last_used_ip_len' AND conrelid = 'mcp_tokens'::regclass
    ) THEN
        ALTER TABLE mcp_tokens ADD CONSTRAINT mcp_tokens_last_used_ip_len
            CHECK (last_used_ip IS NULL OR char_length(last_used_ip) <= 64);
    END IF;
END
$vezha25c$;

-- QA-A3-11: the Owner's role is `clusters.owner_id`, which the member trigger does not see. When
-- ownership moves, the tokens of BOTH users (the old owner loses a role, the new one gains one: a role
-- change either way, as in `cluster_members`) are revoked in the same statement, so ownership coming
-- back cannot revive a token. The rule lives in the database, so every way of changing the owner has it.
CREATE OR REPLACE FUNCTION mcp_revoke_tokens_of_changed_owner() RETURNS trigger AS $vezha25o$
BEGIN
    UPDATE mcp_tokens
       SET revoked_at = NOW(), revoked_reason = 'owner_changed'
     WHERE cluster_id = NEW.id AND created_by IN (OLD.owner_id, NEW.owner_id) AND revoked_at IS NULL;
    RETURN NULL;
END
$vezha25o$ LANGUAGE plpgsql;
DO $vezha25o2$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger
        WHERE tgname = 'trg_mcp_owner_changed' AND tgrelid = 'clusters'::regclass
    ) THEN
        CREATE TRIGGER trg_mcp_owner_changed
            AFTER UPDATE OF owner_id ON clusters
            FOR EACH ROW WHEN (OLD.owner_id IS DISTINCT FROM NEW.owner_id)
            EXECUTE FUNCTION mcp_revoke_tokens_of_changed_owner();
    END IF;
END
$vezha25o2$;

-- QA-A3-16: a server that is re-homed (its `cluster_id` changes) starts again for its new cluster: the
-- mode goes back to `off`, the time box and the cloud roots are cleared (they were the previous
-- owner's choices) and the grants of the previous cluster's tokens are dropped. Nothing of the
-- previous owner's settings can be inherited by the new owner.
CREATE OR REPLACE FUNCTION mcp_reset_server_on_rehome() RETURNS trigger AS $vezha25s$
BEGIN
    DELETE FROM mcp_token_grants WHERE server_id = NEW.id;
    UPDATE server_mcp_settings
       SET mode = 'off', full_until = NULL, roots = '[]'::JSONB, updated_by = NULL, updated_at = NOW()
     WHERE server_id = NEW.id;
    RETURN NULL;
END
$vezha25s$ LANGUAGE plpgsql;
DO $vezha25s2$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger
        WHERE tgname = 'trg_mcp_server_rehomed' AND tgrelid = 'servers'::regclass
    ) THEN
        CREATE TRIGGER trg_mcp_server_rehomed
            AFTER UPDATE OF cluster_id ON servers
            FOR EACH ROW WHEN (OLD.cluster_id IS DISTINCT FROM NEW.cluster_id)
            EXECUTE FUNCTION mcp_reset_server_on_rehome();
    END IF;
END
$vezha25s2$;
"#;

pub(crate) const METRICS_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS metric_samples (
    server_id TEXT NOT NULL,
    metric_key TEXT NOT NULL,
    metric_value DOUBLE PRECISION NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    labels_json TEXT NOT NULL DEFAULT ''
);
-- Convert to hypertable if not already (idempotent).
-- Requires no PRIMARY KEY on id column — partitioning uses recorded_at.
SELECT create_hypertable('metric_samples', 'recorded_at',
    chunk_time_interval => INTERVAL '6 hours',
    if_not_exists => TRUE);
-- create_hypertable only sets the interval at creation time, so existing
-- deployments need this too. 6h chunks (was 1 day) shrink the always-hot
-- uncompressed window: at ~3.7 GB/day of ingest, day-sized chunks kept up
-- to 2 days (~6 GB) raw at all times.
SELECT set_chunk_time_interval('metric_samples', INTERVAL '6 hours');

-- Compound index (server_id, metric_key, recorded_at DESC), added in
-- TASK-042-B. It is exact for only two queries on the raw table: the
-- incident snapshot (alert_eval.rs, copy_metric_snapshots: server and
-- key equal, recorded_at inside the cooldown, ORDER BY recorded_at) and
-- the incident detail (server and key equal, recorded_at BETWEEN). It is
-- NOT the dominant access pattern: every historical chart reads the
-- metric_samples_1m aggregate, not this table. The per-server Prometheus
-- reads can use its server_id prefix, but on PostgreSQL 18 the planner
-- prefers the time-only index for short windows (a btree skip scan could
-- also serve them from this index alone); the DELETE by server uses only
-- the server_id prefix. The MIN/MAX(recorded_at) probe of the range
-- query is not an end-point probe on this index: for a server with rows
-- the time-only index is used, for a server without rows the planner may
-- pick this one, and dropping it is safe only after VEZHA-31 D8(a)
-- bounds the raw leg (see the TESTING.md section). The default
-- recorded_at index that create_hypertable adds serves the time-only
-- predicates. Compressed
-- chunks are served by compress_segmentby = (server_id, metric_key)
-- below, so the index costs space only on the uncompressed chunks.
-- Its size and use have not been measured: see the section
-- "VEZHA-14 index decision and measurement recipe" in
-- rust-backend/TESTING.md.
-- End state: decided by VEZHA-31 (decision D9: after TimescaleDB is
-- dropped the raw table keeps a BRIN index on recorded_at only, and
-- VEZHA-14 closes as the drop of this index). Until the VEZHA-31
-- production cutover this index stays.
-- Do NOT add or change an index in this script. It is applied by one
-- batch_execute with no BEGIN and no lock, only by migrate and by the
-- alert-evaluator start, and CREATE INDEX CONCURRENTLY cannot run inside
-- it. A change needs an explicit migrate step or an owner-run
-- CONCURRENTLY runbook, decided together with VEZHA-31.
CREATE INDEX IF NOT EXISTS idx_metric_samples_server_metric_time
    ON metric_samples (server_id, metric_key, recorded_at DESC);

-- TimescaleDB native compression (segments by server+metric, ordered by time)
ALTER TABLE metric_samples SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'server_id,metric_key',
    timescaledb.compress_orderby = 'recorded_at'
);
SELECT add_compression_policy('metric_samples', INTERVAL '1 day', if_not_exists => TRUE);

-- 7-day retention policy (automatic chunk drop)
SELECT add_retention_policy('metric_samples', INTERVAL '7 days', if_not_exists => TRUE);

-- Continuous aggregate: pre-bucketed 1-minute samples for fast
-- historical chart rendering (TASK-042-C). Refreshes every 5 minutes.
-- This view is MATERIALIZED-ONLY: it does NOT union the recent raw rows
-- (real-time aggregation is OFF). The statement below sets no
-- `timescaledb.materialized_only`, so the version's default applies, and
-- since TimescaleDB 2.13 that default is `true` (before it was `false`,
-- which is where an older version of this comment came from; BUG-005
-- records the live value). A chart therefore lags the raw table by up to
-- the 5-minute schedule plus the 1-minute end_offset below; the readers
-- that need the freshest edge add the raw table themselves
-- (METRICS_RANGE_SQL). Decision (VEZHA-2): stay materialized-only,
-- it is the cheaper mode (no raw scan on every read) and the lag is
-- acceptable for historical charts. To check what a deployment runs:
--   SELECT view_name, materialized_only
--     FROM timescaledb_information.continuous_aggregates
-- (this comment changes no SQL: the statement is exactly as it was)
CREATE MATERIALIZED VIEW IF NOT EXISTS metric_samples_1m
    WITH (timescaledb.continuous) AS
    SELECT time_bucket('1 minute', recorded_at) AS bucket,
           server_id,
           metric_key,
           labels_json,
           AVG(metric_value) AS avg_val,
           MIN(metric_value) AS min_val,
           MAX(metric_value) AS max_val,
           COUNT(*) AS sample_count
      FROM metric_samples
     GROUP BY bucket, server_id, metric_key, labels_json
    WITH NO DATA;

-- start_offset is the window re-materialised on every run. 7 days meant
-- re-aggregating a week every 5 minutes (wasted CPU) AND it forced
-- compress_after >= 7 days, since compressing inside the refresh window
-- makes the refresh decompress/recompress chunks. 12 hours is ample for
-- real-time telemetry and tolerates a 12h job outage; longer gaps are
-- recoverable via refresh_continuous_aggregate() while the raw data is
-- still inside its 7-day retention.
SELECT add_continuous_aggregate_policy('metric_samples_1m',
    start_offset      => INTERVAL '12 hours',
    end_offset        => INTERVAL '1 minute',
    schedule_interval => INTERVAL '5 minutes',
    if_not_exists     => TRUE);

-- The CAGG needs its OWN compression + retention policies (BUG-005).
-- The raw hypertable drops at 7 days, but a continuous aggregate is a
-- separate hypertable: without these it accumulates 1-minute buckets
-- forever, uncompressed. On prod it reached 12 GB — larger than the
-- 8.9 GB raw table it summarises — and filled the disk.
-- Keeping 90 days of compressed 1-minute history is the whole point of
-- the aggregate (raw data only survives 7 days) and costs ~1 GB.
ALTER MATERIALIZED VIEW metric_samples_1m SET (timescaledb.compress = true);
-- Must stay > the refresh start_offset above (12h), otherwise the refresh
-- job fights the compression job over the same chunks.
SELECT add_compression_policy('metric_samples_1m',
    compress_after => INTERVAL '1 day',
    if_not_exists  => TRUE);
SELECT add_retention_policy('metric_samples_1m',
    drop_after    => INTERVAL '90 days',
    if_not_exists => TRUE);
"#;

/// The sync of the legacy `users` / `customers` into `app_users`. Runs on the transaction of
/// `startup::sync_legacy_users` (behind the start-up lock): every statement of it is part of that
/// one transaction, so a failure leaves nothing of it.
pub(crate) async fn sync_legacy_users_into_app_users(
    client: &tokio_postgres::Transaction<'_>,
) -> Result<()> {
    let has_users = startup_table_exists(client, "users").await?;
    let has_customers = startup_table_exists(client, "customers").await?;
    if !has_users || !has_customers {
        return Ok(());
    }

    let remapped = reconcile_colliding_legacy_users(client).await?;
    let imported = import_missing_legacy_users(client).await?;
    if remapped > 0 || imported > 0 {
        info!(
            remapped,
            imported, "synchronized legacy users into app_users"
        );
    }

    Ok(())
}

pub(crate) async fn startup_table_exists(
    client: &tokio_postgres::Transaction<'_>,
    table_name: &str,
) -> Result<bool> {
    let qualified = format!("public.{table_name}");
    let row = client
        .query_one("SELECT to_regclass($1) IS NOT NULL", &[&qualified])
        .await
        .context("failed to inspect startup schema")?;
    Ok(row.get::<_, bool>(0))
}

pub(crate) async fn reconcile_colliding_legacy_users(
    client: &tokio_postgres::Transaction<'_>,
) -> Result<u64> {
    let rows = client
        .query(
            "SELECT au.id AS app_user_id, u.id AS legacy_user_id \
             FROM users u \
             JOIN app_users au ON LOWER(au.email) = LOWER(u.email) \
             WHERE au.id <> u.id \
             AND NOT EXISTS (SELECT 1 FROM app_users existing WHERE existing.id = u.id)",
            &[],
        )
        .await
        .context("failed to load colliding legacy users")?;

    let mut remapped = 0_u64;
    for row in rows {
        let app_user_id: Uuid = row.get("app_user_id");
        let legacy_user_id: Uuid = row.get("legacy_user_id");
        remap_app_user_id(client, app_user_id, legacy_user_id).await?;
        remapped += 1;
    }

    Ok(remapped)
}

pub(crate) async fn remap_app_user_id(
    client: &tokio_postgres::Transaction<'_>,
    app_user_id: Uuid,
    legacy_user_id: Uuid,
) -> Result<()> {
    let member_rows = client
        .query(
            "SELECT cluster_id, role FROM cluster_members WHERE user_id = $1",
            &[&app_user_id],
        )
        .await
        .context("failed to load old cluster memberships")?;

    client
        .execute(
            "DELETE FROM refresh_tokens WHERE user_id = $1",
            &[&app_user_id],
        )
        .await
        .context("failed to clear stale refresh tokens for remapped user")?;

    // VEZHA-25 (TL-A3-09): `mcp_tokens.created_by` references `app_users(id)` without `ON UPDATE CASCADE`,
    // so a user who ever minted an MCP token would block the id change below with a foreign-key error. A
    // token acts AS its minting user: after the remap that is another identity, so the tokens of the old
    // id go (their grants cascade); deleting the memberships next revokes them anyway (the trigger).
    client
        .execute(
            "DELETE FROM mcp_tokens WHERE created_by = $1",
            &[&app_user_id],
        )
        .await
        .context("failed to clear the MCP tokens of the remapped user")?;

    client
        .execute(
            "DELETE FROM cluster_members WHERE user_id = $1",
            &[&app_user_id],
        )
        .await
        .context("failed to clear old cluster memberships")?;

    let updated = client
        .execute(
            "UPDATE app_users au \
             SET id = $2, \
                 email = LOWER(u.email), \
                 password = u.password_hash, \
                 name = u.name, \
                 is_admin = u.is_platform_admin, \
                 created_at = u.created_at, \
                 license_level = c.license_level, \
                 license_expires_at = c.license_expires_at, \
                 platform_paused = c.platform_paused \
             FROM users u \
             JOIN customers c ON c.id = u.customer_id \
             WHERE au.id = $1 AND u.id = $2",
            &[&app_user_id, &legacy_user_id],
        )
        .await
        .with_context(|| {
            format!("failed to remap app user {app_user_id} to legacy user {legacy_user_id}")
        })?;
    if updated == 0 {
        bail!("expected app_users row while remapping {app_user_id}");
    }

    for row in member_rows {
        let cluster_id: Uuid = row.get("cluster_id");
        let role: String = row.get("role");
        client
            .execute(
                "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ($1, $2, $3) \
                 ON CONFLICT (cluster_id, user_id) DO UPDATE SET role = EXCLUDED.role",
                &[&cluster_id, &legacy_user_id, &role],
            )
            .await
            .context("failed to restore remapped cluster membership")?;
    }

    Ok(())
}

pub(crate) async fn import_missing_legacy_users(
    client: &tokio_postgres::Transaction<'_>,
) -> Result<u64> {
    client
        .execute(
            "INSERT INTO app_users \
             (id, email, password, name, is_admin, created_at, license_level, \
              license_expires_at, platform_paused, ip_mismatch_policy) \
             SELECT u.id, LOWER(u.email), u.password_hash, u.name, u.is_platform_admin, \
                    u.created_at, c.license_level, c.license_expires_at, c.platform_paused, 'Allow' \
             FROM users u \
             JOIN customers c ON c.id = u.customer_id \
             WHERE NOT EXISTS (SELECT 1 FROM app_users au WHERE au.id = u.id) \
             ON CONFLICT DO NOTHING",
            &[],
        )
        .await
        .context("failed to import missing legacy users into app_users")
}

pub(crate) async fn ensure_legacy_user_row(
    client: &tokio_postgres::Client,
    user_id: Uuid,
) -> Result<(), ApiError> {
    if !legacy_tables_present(client).await? {
        return Ok(());
    }

    let user = load_user_by_id(client, user_id).await?.ok_or_else(|| {
        ApiError::internal(0x00010024, "authenticated user is missing from app_users")
    })?;
    let legacy_password_hash = ensure_legacy_password_hash(&user.password);

    // VEZHA-33 T-START (handoff 1.2 item 2): the customer and the user are ONE statement (a
    // data-modifying CTE), so a failure of the second leaves no customer row without its user and
    // two callers cannot interleave the halves; the customer CTE is read by the user's insert so the
    // order is the foreign key's. The two statements this replaces were separate autocommits.
    client
        .execute(
            "WITH customer AS ( \
                 INSERT INTO customers \
                 (id, name, license_level, license_expires_at, platform_paused, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (id) DO UPDATE SET \
                 name = EXCLUDED.name, \
                 license_level = EXCLUDED.license_level, \
                 license_expires_at = EXCLUDED.license_expires_at, \
                 platform_paused = EXCLUDED.platform_paused \
                 RETURNING id \
             ) \
             INSERT INTO users \
             (id, email, password_hash, name, is_platform_admin, created_at, updated_at, customer_id) \
             SELECT $1, $7::text, $8::text, $2, $9::boolean, $6, NOW(), customer.id FROM customer \
             ON CONFLICT (id) DO UPDATE SET \
             email = EXCLUDED.email, \
             password_hash = EXCLUDED.password_hash, \
             name = EXCLUDED.name, \
             is_platform_admin = EXCLUDED.is_platform_admin, \
             updated_at = NOW(), \
             customer_id = EXCLUDED.customer_id",
            &[
                &user.id,
                &user.name,
                &user.license_level,
                &user.license_expires_at,
                &user.platform_paused,
                &user.created_at,
                &user.email,
                &legacy_password_hash,
                &user.is_admin,
            ],
        )
        .await
        .map_err(|err| db_error("failed to upsert legacy customer and user rows", err))?;

    Ok(())
}

pub(crate) async fn legacy_tables_present(
    client: &tokio_postgres::Client,
) -> Result<bool, ApiError> {
    let users_exists = table_exists(client, "users").await?;
    let customers_exists = table_exists(client, "customers").await?;
    Ok(users_exists && customers_exists)
}

pub(crate) async fn table_exists(
    client: &tokio_postgres::Client,
    table_name: &str,
) -> Result<bool, ApiError> {
    let qualified = format!("public.{table_name}");
    let row = client
        .query_one("SELECT to_regclass($1) IS NOT NULL", &[&qualified])
        .await
        .map_err(|err| db_error("failed to inspect database schema", err))?;
    Ok(row.get::<_, bool>(0))
}

pub(crate) async fn column_exists(
    client: &tokio_postgres::Client,
    table_name: &str,
    column_name: &str,
) -> Result<bool, ApiError> {
    let row = client
        .query_one(
            "SELECT EXISTS (
                SELECT 1
                FROM information_schema.columns
                WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2
            )",
            &[&table_name, &column_name],
        )
        .await
        .map_err(|err| db_error("failed to inspect table columns", err))?;
    Ok(row.get::<_, bool>(0))
}
