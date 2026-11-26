//! TEST-ONLY database fixture for the clusters and servers characterization
//! suite (VEZHA-45).
//!
//! It extends the VEZHA-43 `AuthFixture` (8 users, the cluster `fixture-cluster`
//! with an Admin, a Manager and a Viewer member) into a small world that every
//! cluster/server route can be asked about. Everything is inserted with ONE
//! multi-statement batch, with the column lists of `BUSINESS_SCHEMA_SQL`; the
//! rows are the ones the production creation paths make (`create_cluster`,
//! `add_cluster_member`, the gRPC enrolment's `redeem_join_otp` (server and
//! trial licence), `generate_join_otp`, ...), except that servers,
//! incidents and audit rows have no HTTP creation path in scope and are
//! inserted directly (as the agent enrolment / alert evaluator would).
//!
//! ```text
//! users      platform admin, owner, Admin, Manager, Viewer, outsider (AuthFixture),
//!            blocked, deleted (AuthFixture), other-owner (here)
//! cluster A  "fixture-cluster"  owner `owner`; members Admin, Manager, Viewer,
//!            and - so that "blocked" and "deleted" are rejected for their
//!            ACCOUNT STATE, not for lack of membership - blocked and deleted as Admin
//!   server web  linux x86_64, license assignment (Total), reconnect OTP,
//!               an incident with an event and a metric snapshot
//!   server db   freebsd (no agent binary), paused, alias "primary db"
//!   + a cluster-wide incident, 2 audit rows, 1 pending invitation, a join OTP
//! cluster B  "other-cluster"  owner `other-owner`; server b-01
//! cluster C  "empty-cluster"  owner `owner`; the same 5 members as A, NO servers,
//!            but every kind of dependent row (invitation, join OTP, alert rule,
//!            process favorite, incident, audit row): the target of cluster deletion
//! licenses   Total (assigned to web), Level360 (spare), Level720 of `other-owner`
//! ```
//!
//! Ids are random per database; every id the cases need is named in
//! [`Fixture::ids`] (the names match the route parameter names where they
//! can: `{cluster_id}`, `{server_id}`, `{user_id}` = the Viewer,
//! `{invitation_id}`) and labelled for the snapshots (`<cluster-a>`, `<owner>`,
//! ...).

use futures_util::future::LocalBoxFuture;
use uuid::Uuid;

use crate::characterization::Fixture;
use crate::connect_postgres;
use crate::oidc_stub::{AuthFixture, SeedUser};
use crate::pg_test_harness::TestDb;

/// `(id name for `{...}` templates, label shown in snapshots)`; the id value
/// is looked up by name in the generated table below.
const NAMED: &[(&str, &str)] = &[
    ("platform_admin_user_id", "platform-admin"),
    ("owner_user_id", "owner"),
    ("admin_user_id", "cluster-admin"),
    ("manager_user_id", "manager"),
    ("user_id", "viewer"),
    ("outsider_user_id", "outsider"),
    ("blocked_user_id", "blocked"),
    ("deleted_user_id", "deleted"),
    ("other_owner_user_id", "other-owner"),
    ("cluster_id", "cluster-a"),
    ("other_cluster_id", "cluster-b"),
    ("empty_cluster_id", "cluster-c"),
    ("server_id", "server-web"),
    ("db_server_id", "server-db"),
    ("other_server_id", "server-b"),
    ("invitation_id", "invitation"),
    ("empty_invitation_id", "invitation-c"),
    ("license_id", "license-total"),
    ("spare_license_id", "license-360"),
    ("foreign_license_id", "license-foreign"),
    ("assignment_id", "assignment"),
    ("incident_id", "incident-web"),
    ("cluster_incident_id", "incident-cluster"),
    ("empty_incident_id", "incident-c"),
];

/// The SQL of the world; `@name@` is replaced by the id of that name.
const WORLD_SQL: &str = "
INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at) VALUES
  ('@other_cluster_id@', '@other_owner_user_id@', 'other-cluster', 120, NOW() + interval '1 minute'),
  ('@empty_cluster_id@', '@owner_user_id@', 'empty-cluster', 300, NOW() + interval '2 minutes');

INSERT INTO cluster_members (cluster_id, user_id, role) VALUES
  ('@cluster_id@', '@blocked_user_id@', 'Admin'),
  ('@cluster_id@', '@deleted_user_id@', 'Admin'),
  ('@empty_cluster_id@', '@admin_user_id@', 'Admin'),
  ('@empty_cluster_id@', '@manager_user_id@', 'Manager'),
  ('@empty_cluster_id@', '@user_id@', 'Viewer'),
  ('@empty_cluster_id@', '@blocked_user_id@', 'Admin'),
  ('@empty_cluster_id@', '@deleted_user_id@', 'Admin');

INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode,
                     alias, ip_stick_mode, agent_version, arch, last_ip, last_seen_at, has_gui, created_at) VALUES
  ('@server_id@', '@cluster_id@', 'web-01', 'web-01.example.test', 'linux', '', false, 'Active',
   NULL, true, '0.8.30', 'x86_64', '203.0.113.10', NOW() + interval '1 day', false, NOW() - interval '2 days'),
  ('@db_server_id@', '@cluster_id@', 'db-01', 'db-01.example.test', 'freebsd', '', true, 'Ignore',
   'primary db', true, '0.8.20', NULL, NULL, NULL, NULL, NOW() - interval '1 day'),
  ('@other_server_id@', '@other_cluster_id@', 'b-01', 'b-01.example.test', 'macos', '', false, 'Active',
   NULL, true, '0.8.35', 'aarch64', NULL, NULL, NULL, NOW() - interval '1 day');

INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id) VALUES
  ('@license_id@', '@owner_user_id@', 'Total', '2020-01-01', 12, '2099-12-31', '@platform_admin_user_id@'),
  ('@spare_license_id@', '@owner_user_id@', 'Level360', '2020-01-01', 12, '2099-12-31', '@platform_admin_user_id@'),
  ('@foreign_license_id@', '@other_owner_user_id@', 'Level720', '2020-01-01', 12, '2099-12-31', '@platform_admin_user_id@');
INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) VALUES
  ('@assignment_id@', '@server_id@', '@license_id@', '2020-01-01');

INSERT INTO server_reconnect_otps (server_id, otp, expires_at) VALUES
  ('@server_id@', '111111', NOW() + interval '10 minutes');
INSERT INTO cluster_join_otps (cluster_id, otp, expires_at) VALUES
  ('@cluster_id@', '222222', NOW() + interval '10 minutes'),
  ('@empty_cluster_id@', '333333', NOW() + interval '10 minutes');
INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES
  ('server_reconnect', '@server_id@', '111111', NOW() + interval '10 minutes'),
  ('cluster_join', '@cluster_id@', '222222', NOW() + interval '10 minutes'),
  ('cluster_join', '@empty_cluster_id@', '333333', NOW() + interval '10 minutes');

INSERT INTO incidents (id, cluster_id, title, server_id, type, severity, is_global, started_at) VALUES
  ('@incident_id@', '@cluster_id@', 'High CPU on web-01', '@server_id@', 'MetricAlert', 'Warning', false, NOW() - interval '1 hour'),
  ('@cluster_incident_id@', '@cluster_id@', 'Cluster-wide maintenance', NULL, 'Maintenance', 'Info', true, NOW() - interval '30 minutes'),
  ('@empty_incident_id@', '@empty_cluster_id@', 'Old incident', NULL, 'MetricAlert', 'Warning', false, NOW() - interval '1 day');
INSERT INTO incident_events (id, incident_id, event_type, message) VALUES
  (gen_random_uuid(), '@incident_id@', 'Opened', 'CPU above 90%');
INSERT INTO incident_metric_snapshots (incident_id, server_id, metric_key, metric_value, recorded_at) VALUES
  ('@incident_id@', '@server_id@', 'cpu.total', 97.5, NOW() - interval '1 hour');

INSERT INTO cluster_invitations (id, cluster_id, email, role, invited_by_user_id) VALUES
  ('@invitation_id@', '@cluster_id@', 'pending@vezha.test', 'Viewer', '@owner_user_id@'),
  ('@empty_invitation_id@', '@empty_cluster_id@', 'pending-c@vezha.test', 'Viewer', '@owner_user_id@');

INSERT INTO alert_rules (id, user_id, cluster_id, metric_key, comparator, warn_enabled, warn_threshold, crit_enabled, crit_threshold) VALUES
  (gen_random_uuid(), '@owner_user_id@', '@empty_cluster_id@', 'cpu.total', '>', true, 80, true, 95);
INSERT INTO process_favorites (id, user_id, cluster_id, cmdline_pattern, display_name) VALUES
  (gen_random_uuid(), '@owner_user_id@', '@empty_cluster_id@', 'nginx', 'nginx');

INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata, ip, created_at) VALUES
  ('@cluster_id@', 'User', '@owner_user_id@', 'CreateAlertRule', 'AlertRule', NULL, '{\"rule\":\"cpu\"}', '203.0.113.7', NOW() - interval '2 hours'),
  ('@cluster_id@', 'User', '@admin_user_id@', 'AcknowledgeIncident', 'Incident', '@incident_id@', NULL, NULL, NOW() - interval '1 hour'),
  ('@empty_cluster_id@', 'User', '@owner_user_id@', 'CreateCluster', 'Cluster', '@empty_cluster_id@', NULL, NULL, NOW());
";

/// Seeds `db` with the VEZHA-43 auth fixture and the world above.
pub(crate) fn seed(db: &TestDb) -> LocalBoxFuture<'_, Fixture> {
    Box::pin(async move {
        let auth = AuthFixture::seed(db).await;
        let other_owner = SeedUser::new("other-owner@vezha.test");
        let client = connect_postgres(db.url(), "cluster-fixture")
            .await
            .expect("connect to the test database");
        other_owner.insert(&client).await;

        // One id per name; the ones AuthFixture already chose are reused.
        let mut ids: Vec<(String, Uuid)> = Vec::new();
        for (name, _) in NAMED {
            let id = match *name {
                "platform_admin_user_id" => auth.platform_admin.id,
                "owner_user_id" => auth.owner.id,
                "admin_user_id" => auth.cluster_admin.id,
                "manager_user_id" => auth.manager.id,
                "user_id" => auth.viewer.id,
                "outsider_user_id" => auth.outsider.id,
                "blocked_user_id" => auth.blocked.id,
                "deleted_user_id" => auth.deleted.id,
                "other_owner_user_id" => other_owner.id,
                "cluster_id" => auth.cluster_id,
                _ => Uuid::new_v4(),
            };
            ids.push(((*name).to_string(), id));
        }
        let mut sql = WORLD_SQL.to_string();
        for (name, id) in &ids {
            sql = sql.replace(&format!("@{name}@"), &id.to_string());
        }
        assert!(!sql.contains("_id@"), "an id placeholder was not replaced");
        client
            .batch_execute(&sql)
            .await
            .expect("seed the cluster fixture");

        let labels = NAMED
            .iter()
            .zip(&ids)
            .map(|((_, label), (_, id))| (*id, (*label).to_string()))
            .collect();
        Fixture { auth, ids, labels }
    })
}

/// The plain-Postgres stand-in for the TimescaleDB metrics database: tables
/// with the names and columns of `METRICS_SCHEMA_SQL` (no hypertable, no
/// continuous aggregate, no policies - those are storage features; the
/// handlers only run plain SQL). Recent samples for both servers of cluster A,
/// and two 1-minute buckets of the web server that coarsen into one 5-minute
/// bucket with a weighted average of 25.
pub(crate) fn seed_metrics<'a>(db: &'a TestDb, fixture: &'a Fixture) -> LocalBoxFuture<'a, ()> {
    Box::pin(async move {
        let client = connect_postgres(db.url(), "metrics-stand-in")
            .await
            .expect("connect to the metrics stand-in");
        let web = fixture.id("server_id");
        let db_server = fixture.id("db_server_id");
        client
            .batch_execute(&format!(
                "CREATE TABLE metric_samples (
                     server_id TEXT NOT NULL, metric_key TEXT NOT NULL,
                     metric_value DOUBLE PRECISION NOT NULL,
                     recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                     labels_json TEXT NOT NULL DEFAULT '');
                 CREATE TABLE metric_samples_1m (
                     bucket TIMESTAMPTZ NOT NULL, server_id TEXT NOT NULL, metric_key TEXT NOT NULL,
                     labels_json TEXT NOT NULL DEFAULT '', avg_val DOUBLE PRECISION,
                     min_val DOUBLE PRECISION, max_val DOUBLE PRECISION, sample_count BIGINT NOT NULL);
                 INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) VALUES
                     ('{web}', 'cpu.total', 10, NOW() - interval '10 minutes'),
                     ('{web}', 'cpu.total', 30, NOW()),
                     ('{db_server}', 'cpu.total', 5, NOW());
                 INSERT INTO metric_samples_1m (bucket, server_id, metric_key, avg_val, min_val, max_val, sample_count) VALUES
                     ('2026-01-01 10:00:00+00', '{web}', 'cpu.total', 10, 10, 10, 1),
                     ('2026-01-01 10:01:00+00', '{web}', 'cpu.total', 30, 20, 40, 3);"
            ))
            .await
            .expect("seed the metrics stand-in");
    })
}

/// The in-memory twin of a cluster row, as the memory-store tests build it: named `c`, the
/// default offline threshold and no stored configuration. One owner of the literal that five
/// test files had written out (BERSERK run 1, stage 3, T2).
pub(crate) fn in_memory_cluster(id: Uuid, owner_id: Uuid) -> crate::Cluster {
    crate::Cluster {
        id,
        owner_id,
        name: "c".into(),
        offline_threshold_seconds: 300,
        metric_window_config_json: None,
        selected_charts_json: None,
        enabled_collectors_json: None,
        created_at: crate::datetime::now(),
    }
}

/// Seeds a cluster named `name` into the in-memory store of `app`, owned by the user `token`
/// belongs to, and answers its id. VEZHA-33 D2 removed the in-memory twin of `POST /api/clusters`
/// (a cluster is created in the database only), so the tests of the other domains that still run
/// without a database (alert rules, incidents, the audit list, until their own slices) put the
/// cluster in the store themselves. The user is provisioned by a first authenticated request, as
/// at any sign-in.
pub(crate) async fn seed_memory_cluster(
    app: &crate::http_harness::TestApp,
    token: &str,
    name: &str,
) -> String {
    let me = app
        .fetch(
            crate::http_harness::TestRequest::new("GET", "/api/auth/me")
                .client_ip(&crate::http_harness::next_client_ip())
                .bearer(token),
        )
        .await;
    assert_eq!(me.status, axum::http::StatusCode::OK, "{}", me.text());
    let owner: Uuid = me.json()["id"]
        .as_str()
        .and_then(|id| id.parse().ok())
        .expect("the id of the user");
    let id = Uuid::new_v4();
    let mut cluster = in_memory_cluster(id, owner);
    cluster.name = name.to_string();
    app.state.store.write().await.clusters.insert(id, cluster);
    id.to_string()
}

/// The in-memory twin of a server row: named `s`, active, not paused, never seen.
pub(crate) fn in_memory_server(id: Uuid, cluster_id: Uuid) -> crate::Server {
    crate::Server {
        id,
        cluster_id,
        name: "s".into(),
        hostname: None,
        os: None,
        pinned_ip: None,
        platform_paused: false,
        ingest_mode: "Active".into(),
        alias: None,
        ip_stick_mode: false,
        created_at: crate::datetime::now(),
        agent_version: None,
        arch: None,
        last_ip: None,
        last_seen_at: None,
        has_gui: None,
    }
}
