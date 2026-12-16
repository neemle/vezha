//! VEZHA-29 S-RAW-11: the differential of the licence lifecycle (`http/licences.rs`, the cancel route of `http/platform_admin_ops.rs`) and
//! of the account provisioning (`http/auth_support.rs`: the user lookups of every authenticated request, the OIDC upsert, the
//! admin-flag sync, the legacy `users` / `customers` read and the acceptance of pending cluster invitations), recorded on the tree
//! BEFORE those statements moved behind the `Licences` / `Accounts` ports (`6627b51f`, the statements still on the in-tree pool; the first
//! version of this file is committed with its transcript as the red-first record), and run by the tree that moves them: a line that
//! changes is a line the move owns (TESTING.md `## VEZHA-29 S-RAW-11` lists every one; the transcript committed with this file,
//! `licences_accounts_sraw11_xdiff_matrix.txt`, is the MOVED tree's, and `licences_accounts_sraw11_xdiff_old_to_moved.diff` is what separates
//! it from the old tree's). It uses nothing of the moved code: only the HTTP stack, the stub of the identity provider and the database of a
//! probe connection, so the identical file compiles on both trees.
//!
//! What it covers, routes x callers x situations, one line per row of an answer and, after every WRITE, the state the database is left in
//! (the licences, the assignments, the audit rows, the servers' ingest mode; the accounts, the memberships, the pending invitations):
//!
//! * the licence routes (`POST /api/platform-admin/licenses`, `PUT .../pause`, `PUT .../unpause`, `PUT .../cancel`, `DELETE ...`,
//!   `POST /api/platform-admin/servers/{id}/issue-license`, `GET|POST /api/clusters/{c}/servers/{s}/license-assignments`,
//!   `GET .../license-log`) for an anonymous caller, a plain user, a cluster Admin / Manager / owner and a platform admin: every
//!   refusal (level, months 0 / 1200 / 1201 / -1, dates that are not dates, an end before the start, the first and the last date
//!   Postgres can store and the one before), every state a licence can be in (active, future, expired, paused, cancelled, deleted, a
//!   customer's trial held by a server, ending today, starting today), the release of the current assignment only when the new licence
//!   is in force today, the unconditional release of the issue, the NUL byte of the cancel route, the audit rows;
//! * the sign-in family and every authenticated request (`GET /api/auth/me`, `GET /api/clusters`, `POST /api/auth/oidc-exchange`,
//!   `POST /api/auth/login`, `POST /api/auth/refresh`): an existing account with a verified / an unverified / no e-mail claim, with and
//!   without the platform-admin role (the stored flag is written only for a decided verdict, never for a deleted row), a blocked, a deleted
//!   and a platform-paused account, a stored e-mail in another case, a FIRST sign-in (a subject that is a uuid, one that is not, a name or
//!   none, a subject that is another account's id), a user known only to the legacy `users` / `customers` tables, the pending
//!   invitations (the three grantable roles, one that is not, the higher role kept, an e-mail in another case, an unverified e-mail);
//! * the SITUATIONS of the database: the world, the database's own time zone at UTC+14 and at UTC-12 (the licence day is the database's
//!   `CURRENT_DATE`), the legacy log table present, the audit table gone (the issue and the attach must write nothing), the legacy
//!   identity tables present, the invitations table gone (the sign-in goes on).
//!
//! The world is deterministic (fixed ids, every date relative to the database's today and printed `D+k`, every instant `<ts>`, every
//! id the handlers make `<idN>` by its first appearance, in the answers AND in the snapshots, so an id that an answer shows and a row
//! that stores it must agree). `QA_SRAW11_OUT=<file>` names the transcript to write instead of comparing.

use std::collections::HashMap;
use std::fmt::Write as _;

use serde_json::Value;

use crate::connect_postgres;
use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::{TokenMode, TokenSpec};
use crate::pg_test_harness::TestDb;

const MATRIX_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/licences_accounts_sraw11_xdiff_matrix.txt"
);

fn id(prefix: char, n: u32) -> String {
    format!("{prefix}0000000-0000-4000-8000-{n:012}")
}
fn uid(n: u32) -> String {
    id('a', n)
}
fn cid(n: u32) -> String {
    id('b', n)
}
fn sid(n: u32) -> String {
    id('c', n)
}
fn lid(n: u32) -> String {
    id('d', n)
}
fn parsed(text: &str) -> uuid::Uuid {
    uuid::Uuid::parse_str(text).expect("a uuid")
}

/// The accounts: (number, e-mail as STORED, name, platform admin, blocked, deleted, paused).
const USERS: [(u32, &str, &str, bool, bool, bool, bool); 10] = [
    (0, "root@sraw11.test", "Root", true, false, false, false),
    (1, "alice@sraw11.test", "Alice", false, false, false, false),
    (2, "bob@sraw11.test", "Bob", false, false, false, false),
    (3, "carol@sraw11.test", "Carol", false, false, false, false),
    (4, "dave@sraw11.test", "Dave", false, false, false, false),
    (5, "erin@sraw11.test", "Erin", false, false, false, false),
    (6, "frank@sraw11.test", "Frank", false, true, false, false),
    (7, "gina@sraw11.test", "Gina", false, false, true, false),
    (8, "hank@sraw11.test", "Hank", false, false, false, true),
    (9, "Ivy@sraw11.test", "Ivy", false, false, false, false),
];

/// A licence of the world: (number, customer, level, start offset, end offset, paused, cancelled, deleted, trial).
type LicenceSeed = (u32, u32, &'static str, i32, i32, bool, bool, bool, bool);

/// The world, as SQL (test code: raw SQL is the exempt tier). Instants are absolute and fixed; dates are relative to the database's
/// `CURRENT_DATE` so that every label is the same on every day the suite runs.
fn seed_sql() -> String {
    let mut sql = String::new();
    for (n, email, name, admin, blocked, deleted, paused) in USERS {
        let _ = writeln!(
            sql,
            "INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level, license_expires_at, platform_paused, \
             ip_mismatch_policy, blocked_at, deleted_at) VALUES ('{}', '{email}', 'oidc:x', '{name}', {admin}, '2026-01-0{}  00:00:00+00', 'Total', NULL, {paused}, 'Allow', {}, {});",
            uid(n),
            1 + n % 9,
            if blocked {
                "'2026-05-01 00:00:00+00'"
            } else {
                "NULL"
            },
            if deleted {
                "'2026-06-01 00:00:00+00'"
            } else {
                "NULL"
            },
        );
    }
    let _ = writeln!(
        sql,
        "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at) VALUES \
           ('{}', '{}', 'c-alice', 60, '2026-02-01 00:00:00+00'), ('{}', '{}', 'c-erin', 60, '2026-02-02 00:00:00+00');",
        cid(1),
        uid(1),
        cid(2),
        uid(5)
    );
    let _ = writeln!(
        sql,
        "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{}', '{}', 'Admin'), ('{}', '{}', 'Manager');",
        cid(1),
        uid(2),
        cid(1),
        uid(3)
    );
    let _ = writeln!(
        sql,
        "INSERT INTO servers (id, cluster_id, name, created_at, ingest_mode) VALUES \
           ('{}', '{}', 'srv-1', '2026-03-01 00:00:00+00', 'Passive'), ('{}', '{}', 'srv-2', '2026-03-02 00:00:00+00', 'Passive'), \
           ('{}', '{}', 'srv-3', '2026-03-03 00:00:00+00', 'Passive'), ('{}', '{}', 'srv-4', '2026-03-04 00:00:00+00', 'Passive');",
        sid(1),
        cid(1),
        sid(2),
        cid(1),
        sid(3),
        cid(2),
        sid(4),
        cid(1)
    );
    // (number, customer, level, start offset, end offset, paused, cancelled, deleted, trial, created minute)
    let licences: [LicenceSeed; 11] = [
        (1, 1, "Total", -10, 355, false, false, false, false),
        (2, 1, "Level360", -5, 360, false, false, false, false),
        (3, 1, "Total", 1, 366, false, false, false, false),
        (4, 1, "Total", -400, -1, false, false, false, false),
        (5, 1, "Total", -10, 355, true, false, false, false),
        (6, 1, "Total", -10, 355, false, true, false, false),
        (7, 1, "Total", -10, 355, false, false, true, false),
        (8, 1, "Total", -3, 27, false, false, false, true),
        (9, 5, "Total", -1, 364, false, false, false, false),
        (10, 1, "Total", -30, 0, false, false, false, false),
        (11, 1, "Total", 0, 30, false, false, false, false),
    ];
    for (n, customer, level, from, to, paused, cancelled, deleted, trial) in licences {
        let _ = writeln!(
            sql,
            "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, paused_at, pause_reason, created_by_user_id, \
             created_at, is_active, cancelled_at, cancel_reason, cancel_comment, deleted_at, is_trial) \
             VALUES ('{}', '{}', '{level}', CURRENT_DATE + ({from}), 12, CURRENT_DATE + ({to}), {}, {}, '{}', \
             '2026-04-01 00:00:00+00'::timestamptz + interval '{n} minutes', {}, {}, {}, {}, {}, {trial});",
            lid(n),
            uid(customer),
            if paused {
                "'2026-04-02 00:00:00+00'"
            } else {
                "NULL"
            },
            if paused { "'overdue'" } else { "NULL" },
            uid(0),
            !cancelled,
            if cancelled {
                "'2026-04-03 00:00:00+00'"
            } else {
                "NULL"
            },
            if cancelled { "'asked'" } else { "NULL" },
            if cancelled { "'bye'" } else { "NULL" },
            if deleted {
                "'2026-04-04 00:00:00+00'"
            } else {
                "NULL"
            },
        );
    }
    // (assignment, server, licence, activates offset, deactivated offset)
    let assignments: [(u32, u32, u32, i32, Option<i32>); 5] = [
        (1, 1, 1, -10, None),
        (2, 2, 2, -5, None),
        (3, 1, 8, -3, None),
        (4, 1, 4, -400, Some(-1)),
        (5, 3, 9, -1, None),
    ];
    for (n, server, licence, from, until) in assignments {
        let _ = writeln!(
            sql,
            "INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, deactivated_at, created_at) \
             VALUES ('{}', '{}', '{}', CURRENT_DATE + ({from}), {}, '2026-05-01 00:00:00+00'::timestamptz + interval '{n} minutes');",
            id('e', n),
            sid(server),
            lid(licence),
            until.map_or("NULL".to_string(), |d| format!("CURRENT_DATE + ({d})")),
        );
    }
    // the invitations (the pending list of the accounts story)
    let invitations: [(u32, u32, &str, &str); 8] = [
        (1, 1, "dave@sraw11.test", "Viewer"),
        (2, 2, "dave@sraw11.test", "Admin"),
        (3, 1, "carol@sraw11.test", "Viewer"),
        (4, 1, "bob@sraw11.test", "Manager"),
        (5, 2, "erin@sraw11.test", "Admin"),
        (6, 2, "Newbie@sraw11.test", "Owner"),
        (7, 1, "Newbie@sraw11.test", "Weird"),
        (8, 2, "ivy@sraw11.test", "Manager"),
    ];
    for (n, cluster, email, role) in invitations {
        let _ = writeln!(
            sql,
            "INSERT INTO cluster_invitations (id, cluster_id, email, role, invited_by_user_id, created_at) \
             VALUES ('{}', '{}', '{email}', '{role}', '{}', '2026-06-01 00:00:00+00'::timestamptz + interval '{n} minutes');",
            id('f', n),
            cid(cluster),
            uid(if cluster == 1 { 1 } else { 5 }),
        );
    }
    sql
}

const LEGACY_LOG_SQL: &str = "CREATE TABLE daily_license_logs (id uuid PRIMARY KEY, server_id uuid NOT NULL, license_id uuid NULL, \
       date date NOT NULL, level text NOT NULL);";

fn legacy_log_rows() -> String {
    let mut sql = String::new();
    for k in 0..95 {
        let _ = writeln!(
            sql,
            "INSERT INTO daily_license_logs (id, server_id, license_id, date, level) VALUES ('{}', '{}', {}, CURRENT_DATE - {k}, '{}');",
            id('9', k + 1),
            sid(1),
            if k % 4 == 0 {
                "NULL".to_string()
            } else {
                format!("'{}'", lid(1))
            },
            if k % 3 == 0 { "Total" } else { "Level360" },
        );
    }
    let _ = writeln!(
        sql,
        "INSERT INTO daily_license_logs (id, server_id, license_id, date, level) VALUES ('{}', '{}', '{}', CURRENT_DATE - 2, 'Total');",
        id('9', 500),
        sid(2),
        lid(2)
    );
    sql
}

const LEGACY_USERS_SQL: &str = "CREATE TABLE customers (id uuid PRIMARY KEY, license_level text NOT NULL, \
       license_expires_at timestamptz, platform_paused boolean NOT NULL DEFAULT false); \
     CREATE TABLE users (id uuid PRIMARY KEY, customer_id uuid NOT NULL, email text NOT NULL, password_hash text NOT NULL, \
       name text NOT NULL, is_platform_admin boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now()); \
     INSERT INTO customers (id, license_level, license_expires_at, platform_paused) VALUES \
       ('a1000000-0000-4000-8000-000000000001', 'Total', NULL, false), \
       ('a1000000-0000-4000-8000-000000000002', 'Level360', '2030-01-01 00:00:00+00', true); \
     INSERT INTO users (id, customer_id, email, password_hash, name, is_platform_admin, created_at) VALUES \
       ('a2000000-0000-4000-8000-000000000001', 'a1000000-0000-4000-8000-000000000001', 'Legacy.One@Sraw11.Test', 'x', 'Legacy One', false, '2025-01-01 00:00:00+00'), \
       ('a2000000-0000-4000-8000-000000000002', 'a1000000-0000-4000-8000-000000000002', 'legacy.two@sraw11.test', 'y', 'Legacy Two', true, '2025-01-02 00:00:00+00')";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Who {
    Anonymous,
    Root,
    Alice,
    Bob,
    Carol,
    Dave,
    Erin,
}

impl Who {
    fn label(self) -> &'static str {
        match self {
            Who::Anonymous => "anonymous",
            Who::Root => "admin",
            Who::Alice => "owner",
            Who::Bob => "cluster-admin",
            Who::Carol => "manager",
            Who::Dave => "stranger",
            Who::Erin => "other-owner",
        }
    }
    fn number(self) -> Option<u32> {
        match self {
            Who::Anonymous => None,
            Who::Root => Some(0),
            Who::Alice => Some(1),
            Who::Bob => Some(2),
            Who::Carol => Some(3),
            Who::Dave => Some(4),
            Who::Erin => Some(5),
        }
    }
}

/// One request of a story: a label, the caller, the method, the path and the JSON body (if any); `write` asks for the state of the database
/// after it.
struct Step {
    label: String,
    who: Who,
    method: &'static str,
    path: String,
    body: Option<String>,
    write: bool,
}

fn step(label: &str, who: Who, method: &'static str, path: &str, body: Option<String>) -> Step {
    Step {
        label: label.to_string(),
        who,
        method,
        path: path.to_string(),
        write: method != "GET",
        body,
    }
}

struct World {
    app: TestApp,
    probe: tokio_postgres::Client,
    days: HashMap<String, i32>,
    dates: HashMap<i32, String>,
}

struct Situation {
    label: &'static str,
    /// The time zone the DATABASE is set to before the application starts (its sessions then judge `CURRENT_DATE` in it).
    zone: Option<&'static str>,
    /// SQL run on the business database after the world is seeded and the application has started.
    set: &'static str,
    /// Extra SQL (the legacy log rows) run after `set`.
    rows: fn() -> String,
    /// Which story and which part of it.
    story: Story,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Story {
    LicencesFull,
    LicencesCore,
    Log,
    AccountsFull,
    AccountsLegacy,
    AccountsCore,
}

fn no_rows() -> String {
    String::new()
}

const SITUATIONS: &[Situation] = &[
    Situation {
        label: "licences world",
        zone: None,
        set: "",
        rows: no_rows,
        story: Story::LicencesFull,
    },
    Situation {
        label: "licences zone UTC+14",
        zone: Some("Pacific/Kiritimati"),
        set: "",
        rows: no_rows,
        story: Story::LicencesCore,
    },
    Situation {
        label: "licences zone UTC-12",
        zone: Some("Etc/GMT+12"),
        set: "",
        rows: no_rows,
        story: Story::LicencesCore,
    },
    Situation {
        label: "licence log table present",
        zone: None,
        set: LEGACY_LOG_SQL,
        rows: legacy_log_rows,
        story: Story::Log,
    },
    Situation {
        label: "licence log table present zone UTC-12",
        zone: Some("Etc/GMT+12"),
        set: LEGACY_LOG_SQL,
        rows: legacy_log_rows,
        story: Story::Log,
    },
    Situation {
        label: "no audit table",
        zone: None,
        set: "ALTER TABLE audit_log RENAME TO audit_log_gone",
        rows: no_rows,
        story: Story::LicencesCore,
    },
    Situation {
        label: "no assignments table",
        zone: None,
        set: "ALTER TABLE server_license_assignments RENAME TO assignments_gone",
        rows: no_rows,
        story: Story::LicencesCore,
    },
    Situation {
        label: "no licenses table",
        zone: None,
        set: "DROP TABLE licenses CASCADE",
        rows: no_rows,
        story: Story::LicencesCore,
    },
    Situation {
        label: "accounts world",
        zone: None,
        set: "",
        rows: no_rows,
        story: Story::AccountsFull,
    },
    Situation {
        label: "accounts legacy tables",
        zone: None,
        set: LEGACY_USERS_SQL,
        rows: no_rows,
        story: Story::AccountsLegacy,
    },
    Situation {
        label: "accounts no invitations table",
        zone: None,
        set: "ALTER TABLE cluster_invitations RENAME TO invitations_gone",
        rows: no_rows,
        story: Story::AccountsCore,
    },
    Situation {
        label: "accounts no members table",
        zone: None,
        set: "ALTER TABLE cluster_members RENAME TO members_gone",
        rows: no_rows,
        story: Story::AccountsCore,
    },
];

fn licence_body(customer: &str, level: &str, months: i64, start: Option<&str>) -> String {
    match start {
        Some(start) => format!(
            r#"{{"customerId":"{customer}","level":"{level}","durationMonths":{months},"startDate":"{start}"}}"#
        ),
        None => {
            format!(r#"{{"customerId":"{customer}","level":"{level}","durationMonths":{months}}}"#)
        }
    }
}

fn issue_body(level: &str, start: &str, end: &str) -> String {
    format!(r#"{{"level":"{level}","startDate":"{start}","endDate":"{end}"}}"#)
}

fn assign_path(cluster: u32, server: u32) -> String {
    format!(
        "/api/clusters/{}/servers/{}/license-assignments",
        cid(cluster),
        sid(server)
    )
}

fn assign_body(licence: &str) -> Option<String> {
    Some(format!(r#"{{"licenseId":"{licence}"}}"#))
}

const ADMIN: &str = "/api/platform-admin";

/// The licence story. `full` is the whole matrix; the core is the short list the other situations run.
fn licence_steps(world: &World, full: bool) -> Vec<Step> {
    let today = world.date(0);
    let tomorrow = world.date(1);
    let past = world.date(-30);
    let in_ten = world.date(10);
    let in_forty = world.date(40);
    let mut v: Vec<Step> = Vec::new();
    let create = |label: &str, who: Who, body: String| {
        step(label, who, "POST", &format!("{ADMIN}/licenses"), Some(body))
    };
    // ---- create
    v.push(create(
        "create default start",
        Who::Root,
        licence_body(&uid(1), "Total", 12, None),
    ));
    v.push(create(
        "create start today",
        Who::Root,
        licence_body(&uid(1), "Level360", 6, Some(&today)),
    ));
    if full {
        v.push(create(
            "create start in the past",
            Who::Root,
            licence_body(&uid(4), "Level720", 24, Some(&past)),
        ));
        for months in [0_i64, 1, 1200, 1201, -1, 2_147_483_647] {
            v.push(create(
                &format!("create months {months}"),
                Who::Root,
                licence_body(&uid(1), "Total", months, None),
            ));
        }
        v.push(create(
            "create months out of i32",
            Who::Root,
            licence_body(&uid(1), "Total", 5_000_000_000, None),
        ));
        for level in ["Free", "Gold", "", "total", "Level360", "360"] {
            v.push(create(
                &format!("create level {level:?}"),
                Who::Root,
                licence_body(&uid(1), level, 3, None),
            ));
        }
        v.push(create(
            "create customer unknown",
            Who::Root,
            licence_body(&uid(99), "Total", 3, None),
        ));
        v.push(create(
            "create customer bad id",
            Who::Root,
            licence_body("nope", "Total", 3, None),
        ));
        for (label, start) in [
            ("create start text", "tomorrow"),
            ("create start empty", ""),
            ("create start end out of range", "9999-12-31"),
            ("create start far future", "+262142-12-31"),
            ("create start before 4714 BC", "-4713-11-23"),
            ("create start first storable day", "-4713-11-24"),
            // (VEZHA-29 S-RAW-11b, F-2: these two were `2028-02-29` and `2027-01-31`, days that are a fixed number of days from ONE day
            // of the year: the transcript printed them `D+441` and `D+47` and was right on the day it was recorded only. Years the
            // calendar of the transcript (+-1500 days) can never reach, still a leap day (2400 is divisible by 400) and a month end
            // (31 January + 1 month: the 28th of a common year), printed as the days they are.)
            ("create start leap day", "2400-02-29"),
            ("create start month end", "2399-01-31"),
        ] {
            v.push(create(
                label,
                Who::Root,
                licence_body(&uid(1), "Total", 1, Some(start)),
            ));
        }
        v.push(step(
            "create body without level",
            Who::Root,
            "POST",
            &format!("{ADMIN}/licenses"),
            Some(format!(
                r#"{{"customerId":"{}","durationMonths":1}}"#,
                uid(1)
            )),
        ));
        for who in [Who::Alice, Who::Anonymous] {
            v.push(create(
                &format!("create as {}", who.label()),
                who,
                licence_body(&uid(1), "Total", 3, None),
            ));
        }
        v.push(create(
            "create for a deleted customer",
            Who::Root,
            licence_body(&uid(7), "Total", 3, None),
        ));
    }
    // ---- assign: the trial first (the server s1 holds it), then the matrix
    let attach = |label: &str, who: Who, cluster: u32, server: u32, licence: &str| {
        step(
            label,
            who,
            "POST",
            &assign_path(cluster, server),
            assign_body(licence),
        )
    };
    v.push(attach(
        "assign trial to a second server",
        Who::Root,
        1,
        2,
        &lid(8),
    ));
    v.push(attach(
        "assign trial to its own server",
        Who::Alice,
        1,
        1,
        &lid(8),
    ));
    v.push(attach(
        "assign lic1 to s2 as admin (in force: releases s2)",
        Who::Root,
        1,
        2,
        &lid(1),
    ));
    v.push(attach(
        "assign lic2 to s1 as owner",
        Who::Alice,
        1,
        1,
        &lid(2),
    ));
    v.push(attach(
        "assign lic1 to s2 as cluster admin again",
        Who::Bob,
        1,
        2,
        &lid(1),
    ));
    v.push(attach(
        "assign lic3 (starts tomorrow) to s4",
        Who::Alice,
        1,
        4,
        &lid(3),
    ));
    v.push(attach(
        "assign lic10 (ends today) to s4",
        Who::Alice,
        1,
        4,
        &lid(10),
    ));
    v.push(attach(
        "assign lic11 (starts today) to s4",
        Who::Alice,
        1,
        4,
        &lid(11),
    ));
    if full {
        v.push(attach(
            "assign lic2 to s4 (releases the two of s4)",
            Who::Alice,
            1,
            4,
            &lid(2),
        ));
        for (label, licence) in [
            ("assign lic4 (expired)", lid(4)),
            ("assign lic5 (paused)", lid(5)),
            ("assign lic6 (cancelled)", lid(6)),
            ("assign lic7 (deleted)", lid(7)),
            ("assign unknown licence", lid(99)),
            ("assign bad licence id", "nope".to_string()),
        ] {
            v.push(attach(label, Who::Root, 1, 2, &licence));
        }
        v.push(attach(
            "assign other owner's licence as owner",
            Who::Alice,
            1,
            1,
            &lid(9),
        ));
        v.push(attach(
            "assign other owner's licence as admin",
            Who::Root,
            1,
            1,
            &lid(9),
        ));
        v.push(attach("assign as manager", Who::Carol, 1, 2, &lid(1)));
        v.push(attach("assign as stranger", Who::Dave, 1, 2, &lid(1)));
        v.push(attach("assign as anonymous", Who::Anonymous, 1, 2, &lid(1)));
        v.push(attach(
            "assign to the wrong cluster path",
            Who::Root,
            2,
            2,
            &lid(1),
        ));
        v.push(attach(
            "assign to an unknown server",
            Who::Root,
            1,
            99,
            &lid(1),
        ));
        v.push(step(
            "assign without a body",
            Who::Root,
            "POST",
            &assign_path(1, 2),
            None,
        ));
        v.push(attach(
            "assign a licence to a server of the other cluster",
            Who::Erin,
            2,
            3,
            &lid(9),
        ));
    }
    // ---- reads
    for (label, who, cluster, server) in [
        ("list s1 as owner", Who::Alice, 1, 1),
        ("list s2 as cluster admin", Who::Bob, 1, 2),
        ("list s4 as admin", Who::Root, 1, 4),
    ] {
        v.push(step(label, who, "GET", &assign_path(cluster, server), None));
    }
    if full {
        for (label, who, cluster, server) in [
            ("list s2 as manager", Who::Carol, 1, 2),
            ("list s2 as stranger", Who::Dave, 1, 2),
            ("list s2 as anonymous", Who::Anonymous, 1, 2),
            ("list s3 as other owner", Who::Erin, 2, 3),
            ("list unknown server", Who::Root, 1, 99),
            ("list s3 on the wrong path", Who::Root, 1, 3),
        ] {
            v.push(step(label, who, "GET", &assign_path(cluster, server), None));
        }
        v.push(step(
            "admin list s1",
            Who::Root,
            "GET",
            &format!("{ADMIN}/servers/{}/license-assignments", sid(1)),
            None,
        ));
    }
    // ---- pause and unpause
    let pause = |label: &str, who: Who, licence: &str, body: &str| {
        step(
            label,
            who,
            "PUT",
            &format!("{ADMIN}/licenses/{licence}/pause"),
            Some(body.to_string()),
        )
    };
    let unpause = |label: &str, who: Who, licence: &str| {
        step(
            label,
            who,
            "PUT",
            &format!("{ADMIN}/licenses/{licence}/unpause"),
            None,
        )
    };
    v.push(pause(
        "pause lic11",
        Who::Root,
        &lid(11),
        r#"{"reason":"overdue invoice"}"#,
    ));
    v.push(unpause("unpause lic11", Who::Root, &lid(11)));
    if full {
        v.push(pause(
            "pause lic11 again after unpause",
            Who::Root,
            &lid(11),
            r#"{"reason":""}"#,
        ));
        v.push(pause(
            "pause lic11 twice",
            Who::Root,
            &lid(11),
            r#"{"reason":"x"}"#,
        ));
        v.push(pause(
            "pause paused lic5",
            Who::Root,
            &lid(5),
            r#"{"reason":"x"}"#,
        ));
        v.push(pause(
            "pause cancelled lic6",
            Who::Root,
            &lid(6),
            r#"{"reason":"x"}"#,
        ));
        v.push(pause(
            "pause deleted lic7",
            Who::Root,
            &lid(7),
            r#"{"reason":"x"}"#,
        ));
        v.push(pause(
            "pause unknown",
            Who::Root,
            &lid(99),
            r#"{"reason":"x"}"#,
        ));
        v.push(pause(
            "pause bad id",
            Who::Root,
            "nope",
            r#"{"reason":"x"}"#,
        ));
        v.push(pause(
            "pause as owner",
            Who::Alice,
            &lid(1),
            r#"{"reason":"x"}"#,
        ));
        v.push(pause("pause without reason", Who::Root, &lid(1), r#"{}"#));
        v.push(pause(
            "pause with a long reason",
            Who::Root,
            &lid(2),
            &format!(r#"{{"reason":"{}"}}"#, "r".repeat(2000)),
        ));
        v.push(unpause("unpause lic2", Who::Root, &lid(2)));
        v.push(unpause("unpause lic2 twice", Who::Root, &lid(2)));
        v.push(unpause("unpause paused lic5", Who::Root, &lid(5)));
        v.push(unpause("unpause deleted lic7", Who::Root, &lid(7)));
        v.push(unpause("unpause cancelled lic6", Who::Root, &lid(6)));
        v.push(unpause("unpause unknown", Who::Root, &lid(99)));
        v.push(unpause("unpause as manager", Who::Carol, &lid(5)));
        v.push(unpause("unpause as anonymous", Who::Anonymous, &lid(5)));
    }
    // ---- cancel
    let cancel = |label: &str, who: Who, licence: &str, body: &str| {
        step(
            label,
            who,
            "PUT",
            &format!("{ADMIN}/licenses/{licence}/cancel"),
            Some(body.to_string()),
        )
    };
    v.push(cancel("cancel lic2 default", Who::Root, &lid(2), "{}"));
    if full {
        v.push(cancel("cancel lic2 again", Who::Root, &lid(2), "{}"));
        v.push(cancel(
            "cancel lic3 with reason and comment",
            Who::Root,
            &lid(3),
            r#"{"reason":"moved","comment":"to the other provider"}"#,
        ));
        v.push(cancel("cancel deleted lic7", Who::Root, &lid(7), "{}"));
        v.push(cancel("cancel unknown", Who::Root, &lid(99), "{}"));
        v.push(cancel("cancel bad id", Who::Root, "nope", "{}"));
        v.push(cancel("cancel as owner", Who::Alice, &lid(10), "{}"));
        v.push(cancel(
            "cancel with a NUL in the reason",
            Who::Root,
            &lid(10),
            r#"{"reason":"a\u0000b"}"#,
        ));
        v.push(cancel(
            "cancel unknown with a NUL in the reason",
            Who::Root,
            &lid(99),
            r#"{"reason":"a\u0000b"}"#,
        ));
        v.push(cancel(
            "cancel cancelled lic6 with a NUL in the reason",
            Who::Root,
            &lid(6),
            r#"{"reason":"a\u0000b"}"#,
        ));
        v.push(cancel(
            "cancel deleted with a NUL in the comment",
            Who::Root,
            &lid(7),
            r#"{"comment":"a\u0000b"}"#,
        ));
        v.push(cancel(
            "cancel paused lic5",
            Who::Root,
            &lid(5),
            r#"{"reason":"fraud"}"#,
        ));
    }
    // ---- delete
    let delete = |label: &str, who: Who, licence: &str| {
        step(
            label,
            who,
            "DELETE",
            &format!("{ADMIN}/licenses/{licence}"),
            None,
        )
    };
    v.push(delete("delete lic1 (assigned to s2)", Who::Root, &lid(1)));
    if full {
        v.push(delete("delete lic1 again", Who::Root, &lid(1)));
        v.push(delete("delete lic11", Who::Root, &lid(11)));
        v.push(delete("delete unknown", Who::Root, &lid(99)));
        v.push(delete("delete bad id", Who::Root, "nope"));
        v.push(delete("delete as owner", Who::Alice, &lid(10)));
        v.push(delete("delete the other owner's lic9", Who::Root, &lid(9)));
        v.push(delete("delete already deleted lic7", Who::Root, &lid(7)));
    }
    // ---- issue
    let issue = |label: &str, who: Who, server: &str, body: String| {
        step(
            label,
            who,
            "POST",
            &format!("{ADMIN}/servers/{server}/issue-license"),
            Some(body),
        )
    };
    v.push(issue(
        "issue to s2 today",
        Who::Root,
        &sid(2),
        issue_body("Total", &today, &in_forty),
    ));
    v.push(issue(
        "issue to s1 in the future (releases s1 now)",
        Who::Root,
        &sid(1),
        issue_body("Level360", &in_ten, &in_forty),
    ));
    if full {
        v.push(issue(
            "issue to s1 again, past dates",
            Who::Root,
            &sid(1),
            issue_body("Total", &past, &tomorrow),
        ));
        v.push(issue(
            "issue same day",
            Who::Root,
            &sid(4),
            issue_body("Total", &today, &today),
        ));
        v.push(issue(
            "issue to s3 (other cluster)",
            Who::Root,
            &sid(3),
            issue_body("Level720", &today, &in_ten),
        ));
        v.push(issue(
            "issue invalid level",
            Who::Root,
            &sid(2),
            issue_body("Gold", &today, &in_ten),
        ));
        v.push(issue(
            "issue start text",
            Who::Root,
            &sid(2),
            issue_body("Total", "soon", &in_ten),
        ));
        v.push(issue(
            "issue end text",
            Who::Root,
            &sid(2),
            issue_body("Total", &today, "later"),
        ));
        v.push(issue(
            "issue end before start",
            Who::Root,
            &sid(2),
            issue_body("Total", &in_ten, &today),
        ));
        v.push(issue(
            "issue unknown server",
            Who::Root,
            &sid(99),
            issue_body("Total", &today, &in_ten),
        ));
        v.push(issue(
            "issue bad server id",
            Who::Root,
            "nope",
            issue_body("Total", &today, &in_ten),
        ));
        v.push(issue(
            "issue start before 4714 BC",
            Who::Root,
            &sid(2),
            issue_body("Total", "-4713-11-23", &today),
        ));
        v.push(issue(
            "issue start first storable day",
            Who::Root,
            &sid(2),
            issue_body("Total", "-4713-11-24", &today),
        ));
        v.push(issue(
            "issue far end",
            Who::Root,
            &sid(4),
            issue_body("Total", &today, "+262142-12-31"),
        ));
        v.push(issue(
            "issue as owner",
            Who::Alice,
            &sid(2),
            issue_body("Total", &today, &in_ten),
        ));
        v.push(issue(
            "issue as anonymous",
            Who::Anonymous,
            &sid(2),
            issue_body("Total", &today, &in_ten),
        ));
    }
    // ---- the day the lists judge
    v.push(step(
        "list s2 after the issue",
        Who::Root,
        "GET",
        &assign_path(1, 2),
        None,
    ));
    v.push(step(
        "list s1 after the issue",
        Who::Alice,
        "GET",
        &assign_path(1, 1),
        None,
    ));
    v.push(step(
        "list s4 after the issue",
        Who::Root,
        "GET",
        &assign_path(1, 4),
        None,
    ));
    v
}

/// The licence log (the legacy table, absent or present).
fn log_steps(world: &World) -> Vec<Step> {
    let log = |label: &str, who: Who, cluster: u32, server: u32, query: String| {
        step(
            label,
            who,
            "GET",
            &format!(
                "/api/clusters/{}/servers/{}/license-log{query}",
                cid(cluster),
                sid(server)
            ),
            None,
        )
    };
    let from = world.date(-5);
    let to = world.date(-1);
    let mut v = vec![
        log("log default", Who::Alice, 1, 1, String::new()),
        log(
            "log from",
            Who::Alice,
            1,
            1,
            format!("?from={}", world.date(-20)),
        ),
        log(
            "log from and to",
            Who::Alice,
            1,
            1,
            format!("?from={from}&to={to}"),
        ),
        log("log to only", Who::Alice, 1, 1, format!("?to={to}")),
        log(
            "log from only a day",
            Who::Alice,
            1,
            1,
            format!("?from={to}&to={to}"),
        ),
        log(
            "log from after to",
            Who::Alice,
            1,
            1,
            format!("?from={to}&to={from}"),
        ),
        log(
            "log bad from",
            Who::Alice,
            1,
            1,
            "?from=yesterday".to_string(),
        ),
        log(
            "log bad to with a good from",
            Who::Alice,
            1,
            1,
            format!("?from={from}&to=never"),
        ),
        log("log of s2", Who::Bob, 1, 2, String::new()),
        log(
            "log of s3 as the other owner",
            Who::Erin,
            2,
            3,
            String::new(),
        ),
        log("log as manager", Who::Carol, 1, 1, String::new()),
        log("log as stranger", Who::Dave, 1, 1, String::new()),
        log("log as anonymous", Who::Anonymous, 1, 1, String::new()),
        log("log unknown server", Who::Root, 1, 99, String::new()),
        log("log as admin", Who::Root, 1, 1, String::new()),
    ];
    v.push(log("log of s4 (no rows)", Who::Root, 1, 4, String::new()));
    v
}

const NEW_SUB_1: u32 = 101;
const NEW_SUB_2: u32 = 102;
const NEW_SUB_3: u32 = 103;
const NEW_SUB_4: u32 = 104;

/// What a sign-in token of the accounts story is: the spec of the token and the route that carries it.
struct Login {
    label: String,
    spec: TokenSpec,
    route: Route,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    /// `GET /api/auth/me` (an ordinary request: `InvitationAcceptance::Skip`, paused allowed).
    Me,
    /// `GET /api/clusters` (an ordinary request: the paused refusal).
    Clusters,
    /// `POST /api/auth/oidc-exchange` (a sign-in: the invitations are accepted).
    Exchange,
    /// `POST /api/auth/login`.
    Login,
    /// `POST /api/auth/refresh`.
    Refresh,
}

fn login(label: &str, spec: TokenSpec, route: Route) -> Login {
    Login {
        label: label.to_string(),
        spec,
        route,
    }
}

fn account_logins(full: bool, legacy: bool) -> Vec<Login> {
    let user = |n: u32| TokenSpec::user(&USERS[n as usize].1.to_lowercase()).sub(parsed(&uid(n)));
    let verified = |n: u32| user(n).email_verified(true);
    let new_sub = |n: u32| parsed(&format!("a5000000-0000-4000-8000-{n:012}"));
    let mut v: Vec<Login> = vec![login("alice me verified", verified(1), Route::Me)];
    v.push(login(
        "alice me unverified",
        user(1).email_verified(false),
        Route::Me,
    ));
    v.push(login("alice me no claim", user(1), Route::Me));
    v.push(login("alice clusters", user(1), Route::Clusters));
    v.push(login("alice becomes admin", user(1).admin(), Route::Me));
    v.push(login(
        "alice admin again (no write)",
        user(1).admin(),
        Route::Me,
    ));
    v.push(login(
        "alice without realm access (no verdict)",
        user(1).no_realm_access(),
        Route::Me,
    ));
    v.push(login("alice back to plain", user(1), Route::Me));
    // the standing of the others
    v.push(login("blocked frank me", user(6), Route::Me));
    v.push(login("deleted gina me", user(7), Route::Me));
    v.push(login(
        "deleted gina admin claim (no rewrite)",
        user(7).admin(),
        Route::Me,
    ));
    v.push(login("paused hank me", user(8), Route::Me));
    v.push(login("paused hank clusters", user(8), Route::Clusters));
    v.push(login("paused hank exchange", verified(8), Route::Exchange));
    v.push(login(
        "blocked frank exchange",
        verified(6),
        Route::Exchange,
    ));
    // stored e-mail in another case: the token's e-mail is lower-cased, the stored one is not: a new account
    v.push(login(
        "ivy (stored in another case) me",
        TokenSpec::user("Ivy@Sraw11.Test").sub(new_sub(NEW_SUB_4)),
        Route::Me,
    ));
    // first sign-ins
    v.push(login(
        "first sign-in verified",
        TokenSpec::verified("newbie@sraw11.test").sub(new_sub(NEW_SUB_1)),
        Route::Me,
    ));
    v.push(login(
        "first sign-in again",
        TokenSpec::verified("newbie@sraw11.test").sub(new_sub(NEW_SUB_1)),
        Route::Me,
    ));
    v.push(login(
        "first sign-in with another subject for the same e-mail",
        TokenSpec::verified("newbie@sraw11.test").sub(new_sub(NEW_SUB_2)),
        Route::Me,
    ));
    if full {
        let mut named = TokenSpec::user("nameless@sraw11.test").sub(new_sub(NEW_SUB_2));
        named.name = "  Padded Name  ".to_string();
        v.push(login("first sign-in with a padded name", named, Route::Me));
        let mut blank = TokenSpec::user("blank@sraw11.test").sub(new_sub(NEW_SUB_3));
        blank.name = "   ".to_string();
        v.push(login("first sign-in with a blank name", blank, Route::Me));
        let mut random = TokenSpec::user("random-id@sraw11.test");
        random.sub = "not-a-uuid".to_string();
        v.push(login(
            "first sign-in with a subject that is no uuid",
            random,
            Route::Me,
        ));
        v.push(login(
            "first sign-in admin claim",
            TokenSpec::user("boss@sraw11.test")
                .sub(new_sub(105))
                .admin(),
            Route::Me,
        ));
        v.push(login(
            "first sign-in with no realm access",
            TokenSpec::user("norealm@sraw11.test")
                .sub(new_sub(106))
                .no_realm_access(),
            Route::Me,
        ));
        v.push(login(
            "first sign-in whose subject is another account's id",
            TokenSpec::user("thief@sraw11.test").sub(parsed(&uid(2))),
            Route::Me,
        ));
        v.push(login(
            "first sign-in whose subject is another account's id, as a sign-in",
            TokenSpec::verified("thief2@sraw11.test").sub(parsed(&uid(3))),
            Route::Exchange,
        ));
        v.push(login(
            "first sign-in with an upper-case e-mail",
            TokenSpec::user("Upper.Case@SRAW11.test").sub(new_sub(107)),
            Route::Me,
        ));
    }
    // the sign-in family and the invitations
    v.push(login(
        "dave exchange unverified",
        user(4).email_verified(false),
        Route::Exchange,
    ));
    v.push(login("dave exchange no claim", user(4), Route::Exchange));
    v.push(login(
        "dave me verified (an ordinary request takes none)",
        verified(4),
        Route::Me,
    ));
    v.push(login(
        "dave exchange verified (takes two invitations)",
        verified(4),
        Route::Exchange,
    ));
    v.push(login(
        "dave exchange verified again",
        verified(4),
        Route::Exchange,
    ));
    v.push(login(
        "carol exchange (a lower role keeps the higher)",
        verified(3),
        Route::Exchange,
    ));
    v.push(login(
        "bob exchange (a lower role keeps the higher)",
        verified(2),
        Route::Exchange,
    ));
    v.push(login(
        "erin exchange (the owner takes a member row)",
        verified(5),
        Route::Exchange,
    ));
    v.push(login(
        "newbie exchange (Owner and unknown roles are left alone)",
        TokenSpec::verified("newbie@sraw11.test").sub(new_sub(NEW_SUB_1)),
        Route::Exchange,
    ));
    if full {
        v.push(login(
            "a verified e-mail claim that is a string",
            TokenSpec::user("alice@sraw11.test")
                .sub(parsed(&uid(1)))
                .email_verified_raw(serde_json::json!("true")),
            Route::Exchange,
        ));
        v.push(login(
            "a verified e-mail claim that is a number",
            TokenSpec::user("alice@sraw11.test")
                .sub(parsed(&uid(1)))
                .email_verified_raw(serde_json::json!(1)),
            Route::Exchange,
        ));
        v.push(login(
            "alice login (password flow)",
            verified(1),
            Route::Login,
        ));
        v.push(login(
            "alice login whose identity is another e-mail",
            TokenSpec::verified("bob@sraw11.test").sub(parsed(&uid(2))),
            Route::Login,
        ));
        v.push(login("alice refresh", verified(1), Route::Refresh));
        v.push(login("blocked frank refresh", verified(6), Route::Refresh));
        v.push(login(
            "admin claim on an unverified e-mail at the exchange",
            user(1).admin().email_verified(false),
            Route::Exchange,
        ));
    }
    if legacy {
        v.push(login(
            "legacy one first sign-in",
            TokenSpec::verified("legacy.one@sraw11.test").sub(new_sub(108)),
            Route::Me,
        ));
        v.push(login(
            "legacy two first sign-in as an exchange",
            TokenSpec::verified("legacy.two@sraw11.test").sub(new_sub(109)),
            Route::Exchange,
        ));
        v.push(login(
            "legacy two again",
            TokenSpec::user("legacy.two@sraw11.test").sub(new_sub(109)),
            Route::Me,
        ));
    }
    v
}

impl World {
    fn date(&self, k: i32) -> String {
        self.dates.get(&k).expect("a date of the calendar").clone()
    }

    async fn create(situation: &Situation) -> World {
        let db = TestDb::create().await.expect("create the test database");
        let probe = connect_postgres(db.url(), "sraw11-xdiff")
            .await
            .expect("connect to the test database");
        if let Some(zone) = situation.zone {
            probe
                .batch_execute(&format!(
                    "ALTER DATABASE \"{}\" SET timezone TO '{zone}'",
                    db.name()
                ))
                .await
                .expect("set the database's time zone");
        }
        // the probe sees the zone only from its next session
        drop(probe);
        let probe = connect_postgres(db.url(), "sraw11-xdiff")
            .await
            .expect("connect to the test database");
        // the dates are relative to the database's today: never run across its midnight
        let left: f64 = probe
            .query_one(
                "SELECT EXTRACT(EPOCH FROM (date_trunc('day', now()) + interval '1 day' - now()))::float8",
                &[],
            )
            .await
            .expect("seconds to midnight")
            .get(0);
        if left < 240.0 {
            tokio::time::sleep(std::time::Duration::from_secs_f64(left + 2.0)).await;
        }
        probe
            .batch_execute(&seed_sql())
            .await
            .expect("seed the world");
        let calendar = probe
            .query(
                "SELECT to_char(CURRENT_DATE + k, 'YYYY-MM-DD'), k FROM generate_series(-1500, 1500) AS k",
                &[],
            )
            .await
            .expect("the calendar");
        let mut days = HashMap::new();
        let mut dates = HashMap::new();
        for row in &calendar {
            let (text, k): (String, i32) = (row.get(0), row.get(1));
            dates.insert(k, text.clone());
            days.insert(text, k);
        }
        let app = TestApp::with_database(db).await;
        // AFTER the start: the start-up of the application applies the schema again and would make a renamed table anew
        if !situation.set.is_empty() {
            probe
                .batch_execute(situation.set)
                .await
                .unwrap_or_else(|e| panic!("{}: {e}", situation.label));
            let rows = (situation.rows)();
            if !rows.is_empty() {
                probe
                    .batch_execute(&rows)
                    .await
                    .unwrap_or_else(|e| panic!("{}: {e}", situation.label));
            }
        }
        World {
            app,
            probe,
            days,
            dates,
        }
    }

    fn token(&self, who: Who) -> Option<String> {
        let n = who.number()?;
        let mut spec = TokenSpec::user(&USERS[n as usize].1.to_lowercase()).sub(parsed(&uid(n)));
        if who == Who::Root {
            spec = spec.admin();
        }
        Some(self.app.stub.mint(&spec))
    }

    async fn run(&self, step: &Step) -> (u16, Option<String>, String) {
        let mut request = TestRequest::new(step.method, &step.path).client_ip(&next_client_ip());
        if let Some(token) = self.token(step.who) {
            request = request.bearer(&token);
        }
        if let Some(body) = &step.body {
            request = request.json_body(body);
        }
        let response = self.app.fetch(request).await;
        (
            response.status.as_u16(),
            response.header("retry-after").map(str::to_string),
            response.text(),
        )
    }
}

/// One line per row of the answer: the status (and the `Retry-After` of a 503), then the rows of an array, each compact.
fn render(label: &str, status: u16, retry_after: Option<&str>, body: &str, seen: &str) -> String {
    let mut out = String::new();
    let head = match retry_after {
        Some(secs) => format!("{label} | {status} (retry-after {secs})"),
        None => format!("{label} | {status}"),
    };
    match serde_json::from_str::<Value>(body) {
        Ok(Value::Array(mut items)) => {
            // The assignment lists are ordered by the activation day alone: the rows of one day have no order the statement promises (the
            // heap decides), so the transcript puts them in a total one of its own; the order the statement does promise (the day, newest
            // first) is kept.
            if items.iter().all(|item| item.get("activatesAt").is_some()) {
                // (no id the handlers made is part of the key: it is random, and the order would follow it)
                let rest = |v: &Value| {
                    [
                        "deactivatedAt",
                        "isPending",
                        "serverId",
                        "level",
                        "endDate",
                        "durationMonths",
                    ]
                    .iter()
                    .map(|key| v[*key].to_string())
                    .chain(std::iter::once(
                        v["licenseId"]
                            .as_str()
                            .filter(|id| id.get(1..23) == Some("0000000-0000-4000-8000"))
                            .unwrap_or("")
                            .to_string(),
                    ))
                    .collect::<Vec<_>>()
                    .join("|")
                };
                // rows that tie on everything else (the same licence attached twice, both released the same day) are put in the order
                // their ids first appeared in this transcript (the handlers' answers before this one), which is the order they were made in
                let born = |v: &Value| {
                    v["id"]
                        .as_str()
                        .and_then(|id| seen.find(id))
                        .unwrap_or(usize::MAX)
                };
                items.sort_by(|a, b| {
                    b["activatesAt"]
                        .as_str()
                        .cmp(&a["activatesAt"].as_str())
                        .then_with(|| rest(a).cmp(&rest(b)))
                        .then_with(|| born(a).cmp(&born(b)))
                });
            }
            let _ = writeln!(out, "{head} | array of {}", items.len());
            for (i, item) in items.iter().enumerate() {
                let _ = writeln!(out, "{head} | [{i}] {item}");
            }
        }
        Ok(other) => {
            let _ = writeln!(out, "{head} | {other}");
        }
        Err(_) => {
            let shown: String = body.chars().take(300).collect();
            let _ = writeln!(out, "{head} | text {shown:?}");
        }
    }
    out
}

/// The state a write leaves, one line per row; a table that is not there is `n/a`.
async fn snapshot(world: &World, label: &str, tables: &[&str]) -> String {
    let mut out = String::new();
    for table in tables {
        let sql = match *table {
            "licenses" => {
                "SELECT t::text FROM (SELECT id, customer_id, level, start_date, duration_months, end_date, \
                paused_at IS NOT NULL AS paused, pause_reason, created_by_user_id, is_active, cancelled_at IS NOT NULL AS cancelled, \
                cancel_reason, cancel_comment, deleted_at IS NOT NULL AS deleted, is_trial FROM licenses ORDER BY created_at, id) t"
            }
            "assignments" => {
                "SELECT t::text FROM (SELECT id, server_id, license_id, activates_at, deactivated_at FROM server_license_assignments \
                ORDER BY created_at, server_id, activates_at, license_id, id) t"
            }
            "audit" => {
                "SELECT t::text FROM (SELECT cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata, ip IS NOT NULL AS has_ip FROM audit_log \
                ORDER BY created_at, action, resource_id, id) t"
            }
            "servers" => "SELECT t::text FROM (SELECT id, ingest_mode FROM servers ORDER BY id) t",
            "accounts" => {
                "SELECT t::text FROM (SELECT id, email, password, name, is_admin, license_level, license_expires_at IS NOT NULL AS expires, \
                platform_paused, ip_mismatch_policy, blocked_at IS NOT NULL AS blocked, deleted_at IS NOT NULL AS deleted FROM app_users \
                ORDER BY email, id) t"
            }
            "members" => {
                "SELECT t::text FROM (SELECT cluster_id, user_id, role FROM cluster_members ORDER BY cluster_id, user_id) t"
            }
            "invitations" => {
                "SELECT t::text FROM (SELECT id, cluster_id, email, role FROM cluster_invitations ORDER BY id) t"
            }
            other => panic!("no snapshot for {other}"),
        };
        match world.probe.query(sql, &[]).await {
            Ok(rows) => {
                let _ = writeln!(out, "{label} | state {table} | {} rows", rows.len());
                for row in rows {
                    let _ = writeln!(out, "{label} | state {table} | {}", row.get::<_, String>(0));
                }
            }
            Err(_) => {
                let _ = writeln!(out, "{label} | state {table} | n/a");
            }
        }
    }
    out
}

const LICENCE_TABLES: [&str; 4] = ["licenses", "assignments", "audit", "servers"];
const ACCOUNT_TABLES: [&str; 3] = ["accounts", "members", "invitations"];

/// VEZHA-29 S-RAW-11b (F-2 of the S-RAW-11 QA: this transcript was green on the day it was recorded and red on the next): the pairs (start
/// offset from the database's today, months) whose END the create route computes by month arithmetic from a start that is relative to the
/// database's today (`licence_steps`: the default start, tomorrow; today; thirty days ago). A date that is the end of such a licence is NOT a
/// fixed offset from today: `today + 1 day + 3 months` is 89 to 93 days away, `+ 12 months` 365 to 367, `+ 1200 months` 36,524 or 36,525
/// (the leap days of the century), so printed `D+k` the transcript is right on one day of the year and wrong on the others. Such an end is
/// printed as what it IS, `start+Nmo`, when the licence is one of the handlers' (a random id) and the end is exactly what the domain's own
/// `license_duration::end_date` makes of the start and the months (a row that does not match is printed as the date it holds, a visible
/// difference). The seeds (fixed ids) and every other row keep the offsets they were given. [`the_symbolic_ends_never_meet_a_day_the_world_names`]
/// proves for EVERY day of eleven years that no end of these pairs is also a day the world names, so no date is ever printed two ways.
const CALENDAR_ENDS: [(i32, i32); 8] = [
    (1, 0),
    (1, 1),
    (1, 3),
    (1, 12),
    (1, 1200),
    (0, 0),
    (0, 6),
    (-30, 24),
];

/// What the ISSUE route stores as a licence's `durationMonths` (`http/licences.rs`): the difference of the calendar months of the two days,
/// `(end year - start year) * 12 + (end month - start month)`, whatever the days of the month. It is not a fixed number for a start and an
/// end that are fixed offsets from today (`today -> today + 40 days` is one month on most days and two on the days that cross two month
/// boundaries; `-4713-11-24 -> today` grows by one every month): printed `ym` when it is exactly that.
fn calendar_month_difference(
    start: vezha_domain::datetime::Day,
    end: vezha_domain::datetime::Day,
) -> i64 {
    // (only what the domain crate of BOTH trees offers: this file runs on the tree before the move too)
    let ((start_year, start_month), (end_year, end_month)) = (
        vezha_domain::datetime::year_month(start),
        vezha_domain::datetime::year_month(end),
    );
    i64::from(end_year - start_year) * 12 + i64::from(end_month) - i64::from(start_month)
}

/// Is `id` one of the world's fixed ids (`{prefix}0000000-0000-4000-8000-{n}`), as opposed to one a handler made?
fn is_world_id(id: &str) -> bool {
    id.get(1..23) == Some("0000000-0000-4000-8000")
}

/// What replaces the months and the end of a licence the handlers made (see [`CALENDAR_ENDS`] and [`calendar_month_difference`]).
#[derive(Default, PartialEq, Debug)]
struct Symbols {
    months: Option<String>,
    end: Option<String>,
}

/// A day as the answers and the snapshot print it: the API's `2026-12-16` and `+262142-12-31` (JSON), and PostgreSQL's text of a row, in which
/// the year before the common era is `4714-11-24 BC` (the astronomical year -4713) and a year of more than four digits has no sign.
fn day_of_text(text: &str) -> Option<vezha_domain::datetime::Day> {
    use vezha_domain::datetime::parse_day;
    let text = text.trim_matches('"');
    if let Some(before_common_era) = text.strip_suffix(" BC") {
        let (year, rest) = before_common_era.split_once('-')?;
        let astronomical = 1 - year.parse::<i64>().ok()?;
        return parse_day(&format!("{astronomical:+05}-{rest}"));
    }
    let (year, _) = text.split_once('-')?;
    if year.len() > 4 && year.bytes().all(|b| b.is_ascii_digit()) {
        return parse_day(&format!("+{text}"));
    }
    parse_day(text)
}

/// The symbols of a handler-made licence's months and end, in the order of precedence: the end the create route computed by month
/// arithmetic (`start+Nmo`), else the months the issue route computed from the two days (`ym`); a seed (a fixed id), or a row that is
/// neither, is printed as it is.
fn symbols(days: &HashMap<String, i32>, id: &str, start: &str, months: &str, end: &str) -> Symbols {
    if is_world_id(id) {
        return Symbols::default();
    }
    let (Some(from), Some(to), Ok(count)) =
        (day_of_text(start), day_of_text(end), months.parse::<i32>())
    else {
        return Symbols::default();
    };
    let start = start.trim_matches('"');
    if let Some(offset) = days.get(start)
        && CALENDAR_ENDS.contains(&(*offset, count))
        && vezha_domain::license_duration::end_date(from, count).ok() == Some(to)
    {
        return Symbols {
            months: None,
            end: Some(format!("start+{count}mo")),
        };
    }
    if calendar_month_difference(from, to) == i64::from(count) {
        return Symbols {
            months: Some("ym".to_string()),
            end: None,
        };
    }
    Symbols::default()
}

/// The ends of the handlers' licences, as [`symbolic_end`] says, in the JSON of an answer
/// (`"durationMonths":N,"endDate":"..",..,"id":"..",..,"startDate":".."`, the keys in the order serde_json prints them) and in the rows of
/// the `licenses` snapshot (`(id,customer,level,start,months,end,..)`).
fn relative_ends(text: &str, days: &HashMap<String, i32>) -> String {
    const KEY: &str = "\"durationMonths\":";
    const END: &str = ",\"endDate\":\"";
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        // the rows of the snapshot
        if let Some(at) = line.find(" | state licenses | (") {
            let head = at + " | state licenses | (".len();
            let fields: Vec<&str> = line[head..].splitn(7, ',').collect();
            if fields.len() == 7 {
                let symbols = symbols(days, fields[0], fields[3], fields[4], fields[5]);
                out.push_str(&line[..head]);
                out.push_str(&format!(
                    "{},{},{},{},{},{},{}",
                    fields[0],
                    fields[1],
                    fields[2],
                    fields[3],
                    symbols.months.as_deref().unwrap_or(fields[4]),
                    symbols.end.as_deref().unwrap_or(fields[5]),
                    fields[6]
                ));
                continue;
            }
            out.push_str(line);
            continue;
        }
        // the objects of an answer
        let mut rest = line;
        while let Some(at) = rest.find(KEY) {
            let (head, tail) = rest.split_at(at + KEY.len());
            out.push_str(head);
            let digits_len = tail.bytes().take_while(u8::is_ascii_digit).count();
            let (digits, after) = tail.split_at(digits_len);
            let Some(end_from) = after.strip_prefix(END) else {
                rest = tail;
                continue;
            };
            let Some(quote) = end_from.find('"') else {
                rest = tail;
                continue;
            };
            let end_text = &end_from[..quote];
            // the whole object: from its `{` (before the key) to the first `}` after it
            let object_from = rest[..at].rfind('{').unwrap_or(0);
            let object_to = at + KEY.len() + digits_len + after.find('}').unwrap_or(after.len());
            let object = &rest[object_from..object_to];
            let field = |name: &str| {
                let at = object.find(name)? + name.len();
                let value = &object[at..];
                value.find('"').map(|q| &value[..q])
            };
            // a licence: `id` and `startDate`; a row of an assignment list: `licenseId` and `activatesAt` (the day the licence the issue
            // made begins; a seed licence has a fixed id and is left alone)
            let symbols = match (
                field("\"licenseId\":\"").or_else(|| field("\"id\":\"")),
                field("\"startDate\":\"").or_else(|| field("\"activatesAt\":\"")),
            ) {
                (Some(id), Some(start)) => symbols(days, id, start, digits, end_text),
                _ => Symbols::default(),
            };
            out.push_str(symbols.months.as_deref().unwrap_or(digits));
            out.push_str(END);
            out.push_str(symbols.end.as_deref().unwrap_or(end_text));
            rest = &end_from[quote..];
        }
        out.push_str(rest);
    }
    out
}

/// The numbers of an answer that are the instants of the run and the ids the handlers made, replaced; the days of the database's calendar
/// printed relative to its today.
fn scrub(text: &str, days: &HashMap<String, i32>) -> String {
    let text = relative_ends(text, days);
    let text = text.as_str();
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut ids: Vec<String> = Vec::new();
    let digit = |i: usize| bytes.get(i).is_some_and(u8::is_ascii_digit);
    let is_date_at = |i: usize| {
        i + 10 <= bytes.len()
            && (0..4).all(&digit_at(bytes, i))
            && bytes[i + 4] == b'-'
            && digit(i + 5)
            && digit(i + 6)
            && bytes[i + 7] == b'-'
            && digit(i + 8)
            && digit(i + 9)
    };
    let mut i = 0;
    while i < bytes.len() {
        let boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if boundary && is_date_at(i) {
            // an instant: a date, `T` or a space, a time of day, the fraction and the offset
            let t = i + 10;
            if matches!(bytes.get(t), Some(b'T' | b' '))
                && digit(t + 1)
                && digit(t + 2)
                && bytes.get(t + 3) == Some(&b':')
                && digit(t + 4)
                && digit(t + 5)
                && bytes.get(t + 6) == Some(&b':')
                && digit(t + 7)
                && digit(t + 8)
            {
                let mut end = t + 9;
                if bytes.get(end) == Some(&b'.') {
                    end += 1;
                    while digit(end) {
                        end += 1;
                    }
                }
                match bytes.get(end) {
                    Some(b'Z') => end += 1,
                    Some(b'+' | b'-') if digit(end + 1) && digit(end + 2) => {
                        end += 3;
                        if bytes.get(end) == Some(&b':') && digit(end + 1) && digit(end + 2) {
                            end += 3;
                        } else if digit(end) && digit(end + 1) {
                            end += 2;
                        }
                    }
                    _ => {}
                }
                out.push_str("<ts>");
                i = end;
                continue;
            }
            if !digit(i + 10)
                && let Some(k) = days.get(&text[i..i + 10])
            {
                let _ = write!(out, "D{k:+}");
                i += 10;
                continue;
            }
        }
        if boundary && is_uuid_at(bytes, i) && !bytes.get(i + 36).is_some_and(u8::is_ascii_hexdigit)
        {
            let candidate = &text[i..i + 36];
            // the fixed ids of the world keep their text
            if &candidate[1..23] == "0000000-0000-4000-8000" {
                out.push_str(candidate);
            } else {
                let at = match ids.iter().position(|seen| seen == candidate) {
                    Some(at) => at,
                    None => {
                        ids.push(candidate.to_string());
                        ids.len() - 1
                    }
                };
                let _ = write!(out, "<id{}>", at + 1);
            }
            i += 36;
            continue;
        }
        let ch = text[i..].chars().next().expect("a char");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn digit_at(bytes: &[u8], base: usize) -> impl Fn(usize) -> bool + '_ {
    move |offset| bytes.get(base + offset).is_some_and(u8::is_ascii_digit)
}

fn is_uuid_at(bytes: &[u8], i: usize) -> bool {
    if i + 36 > bytes.len() {
        return false;
    }
    bytes[i..i + 36].iter().enumerate().all(|(k, b)| {
        if matches!(k, 8 | 13 | 18 | 23) {
            *b == b'-'
        } else {
            b.is_ascii_hexdigit()
        }
    })
}

async fn licence_story(situation: &Situation) -> (String, usize) {
    let world = World::create(situation).await;
    let label = situation.label;
    let mut out = String::new();
    let mut requests = 0usize;
    out.push_str(&snapshot(&world, &format!("{label} | setup"), &LICENCE_TABLES).await);
    let steps = match situation.story {
        Story::Log => log_steps(&world),
        Story::LicencesFull => licence_steps(&world, true),
        _ => licence_steps(&world, false),
    };
    for step in &steps {
        requests += 1;
        let (status, retry_after, body) = world.run(step).await;
        let line = format!("{label} | {} | {}", step.who.label(), step.label);
        let shown = render(&line, status, retry_after.as_deref(), &body, &out);
        out.push_str(&shown);
        if step.write {
            out.push_str(&snapshot(&world, &format!("{line} | after"), &LICENCE_TABLES).await);
        }
    }
    out.push_str(&snapshot(&world, &format!("{label} | end"), &LICENCE_TABLES).await);
    (scrub(&out, &world.days), requests)
}

async fn accounts_story(situation: &Situation) -> (String, usize) {
    let world = World::create(situation).await;
    let label = situation.label;
    let mut out = String::new();
    let mut requests = 0usize;
    out.push_str(&snapshot(&world, &format!("{label} | setup"), &ACCOUNT_TABLES).await);
    let logins = account_logins(
        situation.story == Story::AccountsFull,
        situation.story == Story::AccountsLegacy,
    );
    for login in logins {
        requests += 1;
        let line = format!("{label} | {}", login.label);
        let (path, method, body) = match login.route {
            Route::Me => ("/api/auth/me", "GET", None),
            Route::Clusters => ("/api/clusters", "GET", None),
            Route::Exchange => (
                "/api/auth/oidc-exchange",
                "POST",
                Some(r#"{"code":"c","code_verifier":"v","redirect_uri":"http://vezha.test/cb"}"#),
            ),
            Route::Login => (
                "/api/auth/login",
                "POST",
                Some(r#"{"email":"alice@sraw11.test","password":"secret"}"#),
            ),
            Route::Refresh => (
                "/api/auth/refresh",
                "POST",
                Some(r#"{"refreshToken":"the-refresh-token"}"#),
            ),
        };
        let mut request = TestRequest::new(method, path).client_ip(&next_client_ip());
        if let Some(body) = body {
            request = request.json_body(body);
        }
        if login.route == Route::Me || login.route == Route::Clusters {
            request = request.bearer(&world.app.stub.mint(&login.spec));
        } else {
            world
                .app
                .stub
                .set_token_mode(TokenMode::Issue(login.spec.clone()));
        }
        let response = world.app.fetch(request).await;
        let text = match serde_json::from_str::<Value>(&response.text()) {
            // the tokens of a sign-in answer carry the clock: only their shape is the answer
            Ok(Value::Object(mut map)) if map.contains_key("accessToken") => {
                for key in ["accessToken", "refreshToken", "expiresAt"] {
                    if map.contains_key(key) {
                        map.insert(key.to_string(), Value::String("<token>".into()));
                    }
                }
                Value::Object(map).to_string()
            }
            _ => response.text(),
        };
        let shown = render(
            &line,
            response.status.as_u16(),
            response.header("retry-after"),
            &text,
            &out,
        );
        out.push_str(&shown);
        out.push_str(&snapshot(&world, &format!("{line} | after"), &ACCOUNT_TABLES).await);
    }
    (scrub(&out, &world.days), requests)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw11_the_licence_routes_and_the_sign_in_answer_the_same_before_and_after_their_statements_moved_behind_the_ports()
 {
    let mut out = String::new();
    let mut requests = 0usize;
    for situation in SITUATIONS {
        let (lines, n) = match situation.story {
            Story::AccountsFull | Story::AccountsLegacy | Story::AccountsCore => {
                accounts_story(situation).await
            }
            _ => licence_story(situation).await,
        };
        out.push_str(&lines);
        requests += n;
    }
    eprintln!(
        "qa sraw11 xdiff: {requests} requests, {} lines",
        out.lines().count()
    );
    if let Ok(path) = std::env::var("QA_SRAW11_OUT") {
        std::fs::write(&path, &out).expect("write the transcript");
        return;
    }
    // The committed transcript is the one of the MOVED tree. The one of the code BEFORE S-RAW-11 (`6627b51f`, recorded by this same file,
    // twice, identical) differs from it in exactly one line, in `licences_accounts_sraw11_xdiff_old_to_moved.diff` (the attach of a trial to a
    // second server, on a database without the audit table: the old statement carried the audit insert and failed for a refusal too, the
    // unit writes the audit row only for an assignment it made).
    let recorded = std::fs::read_to_string(MATRIX_FILE).expect("the committed transcript");
    let (recorded, now): (Vec<_>, Vec<_>) = (recorded.lines().collect(), out.lines().collect());
    let different: Vec<_> = recorded
        .iter()
        .zip(now.iter())
        .filter(|(a, b)| a != b)
        .take(12)
        .collect();
    assert!(
        different.is_empty() && recorded.len() == now.len(),
        "the transcript differs from the committed one ({} lines recorded, {} now); first differences (recorded, now): {different:#?}",
        recorded.len(),
        now.len()
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// VEZHA-29 S-RAW-11b (F-2 of the S-RAW-11 QA): the symbolic ends and months are the same on EVERY day (plain tier, no database, no clock)
// ---------------------------------------------------------------------------------------------------------------------------------

/// The licences the ISSUE route makes in the story, as (start offset, end offset) from the database's today: `licence_steps` (`issue to s2
/// today`, `issue to s1 again, past dates`, and the issues of the other steps).
const ISSUED_ROWS: [(i32, i32); 5] = [(0, 40), (10, 40), (-30, 1), (0, 10), (0, 0)];

/// Every day of eleven years (the leap days of 2028, 2032 and 2036, every month end, every year end) as "today": a licence the create route
/// makes is ALWAYS printed `start+Nmo` for its end, and an issued row is ALWAYS printed the same way (it never turns into the other kind
/// on a day when its end happens to be the arithmetic end of a month count). This is the proof that no date of the transcript is printed
/// two ways, which a run on three or four days could not give.
#[test]
fn the_symbolic_ends_and_months_are_the_same_on_every_day_of_eleven_years() {
    use time::{Date, Duration, Month};
    let first = Date::from_calendar_date(2026, Month::January, 1).expect("a date");
    let last = Date::from_calendar_date(2036, Month::December, 31).expect("a date");
    let at = |day: Date, offset: i32| {
        vezha_domain::datetime::Day::from_date(day + Duration::days(i64::from(offset)))
            .expect("a supported day")
    };
    let random_id = "11111111-2222-4333-8444-555555555555";
    let mut issued_kind: Vec<Option<Symbols>> = ISSUED_ROWS.iter().map(|_| None).collect();
    let mut day = first;
    let mut checked = 0u32;
    while day <= last {
        for (offset, months) in CALENDAR_ENDS {
            let start = at(day, offset);
            let end = vezha_domain::license_duration::end_date(start, months).expect("an end");
            let text = vezha_domain::datetime::day_to_string(start);
            let days = HashMap::from([(text.clone(), offset)]);
            let got = symbols(
                &days,
                random_id,
                &text,
                &months.to_string(),
                &vezha_domain::datetime::day_to_string(end),
            );
            assert_eq!(
                got.end.as_deref(),
                Some(format!("start+{months}mo").as_str()),
                "a created licence ({offset}, {months}) on {day}"
            );
            checked += 1;
        }
        for (n, (from, to)) in ISSUED_ROWS.iter().enumerate() {
            let (start, end) = (at(day, *from), at(day, *to));
            let months = calendar_month_difference(start, end);
            let days = HashMap::from([
                (vezha_domain::datetime::day_to_string(start), *from),
                (vezha_domain::datetime::day_to_string(end), *to),
            ]);
            let got = symbols(
                &days,
                random_id,
                &vezha_domain::datetime::day_to_string(start),
                &months.to_string(),
                &vezha_domain::datetime::day_to_string(end),
            );
            match &issued_kind[n] {
                None => issued_kind[n] = Some(got),
                Some(first_kind) => assert_eq!(
                    first_kind, &got,
                    "the issued row {from} -> {to} is printed differently on {day}"
                ),
            }
            checked += 1;
        }
        // the issues at the ends of the calendar (the first storable day to today, today to the last supported day), in the text of the API
        // and in the text of a row: their months grow with the calendar and are always printed `ym`
        let today = vezha_domain::datetime::day_to_string(at(day, 0));
        for (start, end) in [
            ("-4713-11-24", today.as_str()),
            ("4714-11-24 BC", today.as_str()),
            (today.as_str(), "+262142-12-31"),
            (today.as_str(), "262142-12-31"),
        ] {
            let months = calendar_month_difference(
                day_of_text(start).expect("a start"),
                day_of_text(end).expect("an end"),
            );
            let got = symbols(&HashMap::new(), random_id, start, &months.to_string(), end);
            assert_eq!(
                got,
                Symbols {
                    months: Some("ym".to_string()),
                    end: None
                },
                "{start} -> {end} on {day}"
            );
            checked += 1;
        }
        day = day.next_day().expect("a next day");
    }
    // 4,018 days x (8 created + 5 issued + 4 far shapes): the loop ran over all of them
    assert_eq!(checked, 4_018 * (8 + 5 + 4), "the days the proof covers");
}

/// The licences of the seed (fixed ids) are never rewritten, whatever their dates are on the day: their offsets are the world's.
#[test]
fn the_seeds_keep_their_offsets_on_a_day_their_end_is_the_arithmetic_end() {
    let days = HashMap::from([("2027-01-01".to_string(), 1)]);
    // seed licence 3: start D+1, 12 months, end D+366: on a day when D+1 + 12 months is D+366 it must not become `start+12mo`
    let got = symbols(&days, &lid(3), "2027-01-01", "12", "2028-01-01");
    assert_eq!(got, Symbols::default());
}
