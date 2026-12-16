//! VEZHA-29 S-RAW-11 QA: a SECOND differential, written by the QA role, over situations the developer's matrix does not hold. Like the
//! developer's it uses nothing of the moved code (the HTTP stack, the stub of the identity provider, a probe connection), so the identical
//! file compiles and runs on the tree BEFORE the move (`6627b51f`) and on this one; `QA_SRAW11_X2_OUT=<file>` writes the transcript, and the
//! two transcripts are compared with `diff`.
//!
//! The situations (each on a database of its own):
//!
//! 1. the tombstones: `blocked_at` / `deleted_at` as `infinity`, `-infinity`, the last instant of year 9999, the first of year 10000, a date
//!    before the common era, on an ordinary account and on a platform admin, on every route a sign-in or a request reaches;
//! 2. the shapes of the stored e-mail against the token's (case, leading / trailing white space, a NUL byte, accents, full-width letters,
//!    the dotted capital I);
//! 3. the shapes of the claims of a FIRST sign-in (no e-mail, an empty one, a huge e-mail, a huge name, a subject that is not a uuid, a
//!    subject that is another account's id, an existing account's subject with another e-mail, an unverified admin);
//! 4. the invitations (the other e-mail's, an Owner role, an unknown role, two clusters, the higher role kept, an account that is blocked,
//!    deleted or `infinity`-deleted, an unverified claim);
//! 5. the legacy tables (present, `users` alone, a duplicate e-mail in two cases, a NULL e-mail, an admin of the legacy table);
//! 6. the licence day at the zones of the real world (a DST zone, the half-hour zones, the date line both ways): create, attach, issue,
//!    pause, cancel, delete, the list, with every date printed relative to the database's own today.

use std::collections::HashMap;
use std::fmt::Write as _;

use crate::connect_postgres;
use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::{TokenMode, TokenSpec};
use crate::pg_test_harness::TestDb;

fn uid(n: u32) -> String {
    format!("a1000000-0000-4000-8000-{n:012}")
}
fn cid(n: u32) -> String {
    format!("b1000000-0000-4000-8000-{n:012}")
}
fn sid(n: u32) -> String {
    format!("c1000000-0000-4000-8000-{n:012}")
}
fn lid(n: u32) -> String {
    format!("d1000000-0000-4000-8000-{n:012}")
}
fn parsed(text: &str) -> uuid::Uuid {
    uuid::Uuid::parse_str(text).expect("a uuid")
}

/// One request of a situation.
struct Req {
    label: String,
    /// The token to present: the e-mail and the subject, the flags.
    token: Option<TokenSpec>,
    route: Route,
}

#[derive(Clone)]
enum Route {
    Me,
    Clusters,
    Exchange,
    Admin(&'static str),
    Call(&'static str, String, Option<String>),
}

fn me(label: &str, spec: TokenSpec) -> Req {
    Req {
        label: label.into(),
        token: Some(spec),
        route: Route::Me,
    }
}
fn clusters(label: &str, spec: TokenSpec) -> Req {
    Req {
        label: label.into(),
        token: Some(spec),
        route: Route::Clusters,
    }
}
fn exchange(label: &str, spec: TokenSpec) -> Req {
    Req {
        label: label.into(),
        token: Some(spec),
        route: Route::Exchange,
    }
}
fn admin_list(label: &str, spec: TokenSpec) -> Req {
    Req {
        label: label.into(),
        token: Some(spec),
        route: Route::Admin("/api/platform-admin/customers"),
    }
}
fn call(
    label: &str,
    spec: TokenSpec,
    method: &'static str,
    path: &str,
    body: Option<String>,
) -> Req {
    Req {
        label: label.into(),
        token: Some(spec),
        route: Route::Call(method, path.to_string(), body),
    }
}

fn tok(n: u32, email: &str) -> TokenSpec {
    TokenSpec::user(email).sub(parsed(&uid(n)))
}

struct Situation {
    label: &'static str,
    zone: Option<&'static str>,
    seed: String,
    /// SQL run after the application started (the legacy tables, the renamed ones).
    after_start: String,
    reqs: Vec<Req>,
    /// The tables to snapshot after each write.
    snapshot: &'static str,
}

fn user_row(n: u32, email: &str, admin: bool, blocked: &str, deleted: &str) -> String {
    format!(
        "INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level, license_expires_at, platform_paused, \
         ip_mismatch_policy, blocked_at, deleted_at) VALUES ('{}', '{}', 'oidc:x', 'U{n}', {admin}, '2026-01-02 00:00:00+00', 'Total', NULL, false, 'Allow', {blocked}, {deleted});\n",
        uid(n),
        email.replace('\'', "''")
    )
}

const SNAP_ACCOUNTS: &str = "SELECT id::text, email, is_admin::text, blocked_at::text, deleted_at::text FROM app_users ORDER BY email, id";

#[allow(clippy::vec_init_then_push)]
fn situations() -> Vec<Situation> {
    let mut all = Vec::new();

    // 1. the tombstones
    {
        let mut seed = String::new();
        seed += &user_row(1, "inf-del@x.test", false, "NULL", "'infinity'");
        seed += &user_row(2, "inf-blk@x.test", false, "'infinity'", "NULL");
        seed += &user_row(3, "ninf-blk@x.test", false, "'-infinity'", "NULL");
        seed += &user_row(
            4,
            "late-blk@x.test",
            false,
            "'9999-12-31 23:59:59+00'",
            "NULL",
        );
        seed += &user_row(
            5,
            "y10000-blk@x.test",
            false,
            "'10000-01-01 00:00:00+00'",
            "NULL",
        );
        seed += &user_row(
            6,
            "y10000-del@x.test",
            false,
            "NULL",
            "'10000-01-01 00:00:00+00'",
        );
        seed += &user_row(
            7,
            "bc-del@x.test",
            false,
            "NULL",
            "'4000-01-01 00:00:00 BC'",
        );
        seed += &user_row(8, "root-inf-del@x.test", true, "NULL", "'infinity'");
        seed += &user_row(9, "root-inf-blk@x.test", true, "'infinity'", "NULL");
        seed += &user_row(10, "root-ok@x.test", true, "NULL", "NULL");
        seed += &user_row(
            11,
            "plain-real-blk@x.test",
            false,
            "'2026-05-01 00:00:00+00'",
            "NULL",
        );
        let mut reqs = Vec::new();
        for (n, email) in [
            (1, "inf-del@x.test"),
            (2, "inf-blk@x.test"),
            (3, "ninf-blk@x.test"),
            (4, "late-blk@x.test"),
            (5, "y10000-blk@x.test"),
            (6, "y10000-del@x.test"),
            (7, "bc-del@x.test"),
            (11, "plain-real-blk@x.test"),
        ] {
            reqs.push(me(&format!("me {email}"), tok(n, email)));
            reqs.push(clusters(&format!("clusters {email}"), tok(n, email)));
            reqs.push(exchange(
                &format!("exchange {email}"),
                tok(n, email).email_verified(true),
            ));
        }
        for (n, email) in [
            (8, "root-inf-del@x.test"),
            (9, "root-inf-blk@x.test"),
            (10, "root-ok@x.test"),
        ] {
            reqs.push(me(&format!("me {email}"), tok(n, email).admin()));
            reqs.push(admin_list(
                &format!("admin list {email}"),
                tok(n, email).admin(),
            ));
            reqs.push(clusters(
                &format!("clusters {email}"),
                tok(n, email).admin(),
            ));
        }
        // an admin claim for a deleted-at-infinity plain account: is the flag rewritten?
        reqs.push(me(
            "me inf-del admin claim",
            tok(1, "inf-del@x.test").admin(),
        ));
        reqs.push(me(
            "me inf-blk admin claim",
            tok(2, "inf-blk@x.test").admin(),
        ));
        all.push(Situation {
            label: "tombstones",
            zone: None,
            seed,
            after_start: String::new(),
            reqs,
            snapshot: SNAP_ACCOUNTS,
        });
    }

    // 2. the shapes of the stored e-mail against the token's
    {
        let mut seed = String::new();
        seed += &user_row(1, "carol@x.test", false, "NULL", "NULL");
        seed += &user_row(2, "Dave@x.test", false, "NULL", "NULL");
        seed += &user_row(3, "kilo@x.test", false, "NULL", "NULL");
        seed += &user_row(4, "caról@x.test", false, "NULL", "NULL");
        let mut reqs = Vec::new();
        let sub = |n: u32| parsed(&format!("a2000000-0000-4000-8000-{n:012}"));
        for (n, email) in [
            ("exact", "carol@x.test"),
            ("upper", "CAROL@X.TEST"),
            ("capitalised", "Carol@x.test"),
            ("leading space", " carol@x.test"),
            ("trailing space", "carol@x.test "),
            ("tab", "carol@x.test\t"),
            ("nul", "carol@x.test\u{0}"),
            ("accent", "carol\u{e1}@x.test"),
            ("fullwidth", "\u{ff43}arol@x.test"),
            ("dotted capital i", "K\u{130}LO@x.test"),
            ("stored upper vs lower token", "dave@x.test"),
            ("stored upper exact", "Dave@x.test"),
            ("decomposed accent", "caro\u{301}l@x.test"),
            ("precomposed accent", "caról@x.test"),
            ("plus tag", "carol+tag@x.test"),
        ] {
            reqs.push(me(
                &format!("me {n}"),
                TokenSpec::user(email).sub(sub(reqs.len() as u32 + 1)),
            ));
        }
        reqs.push(exchange(
            "exchange upper verified",
            TokenSpec::user("CAROL@X.TEST")
                .sub(parsed(&uid(1)))
                .email_verified(true),
        ));
        all.push(Situation {
            label: "email-shapes",
            zone: None,
            seed,
            after_start: String::new(),
            reqs,
            snapshot: SNAP_ACCOUNTS,
        });
    }

    // 3. the claims of a first sign-in
    {
        let mut seed = String::new();
        seed += &user_row(1, "alice@x.test", false, "NULL", "NULL");
        seed += &user_row(2, "bob@x.test", false, "NULL", "NULL");
        let mut reqs = Vec::new();
        let fresh = |n: u32| parsed(&format!("a3000000-0000-4000-8000-{n:012}"));
        reqs.push(me("new, no e-mail", TokenSpec::user("").sub(fresh(1))));
        reqs.push(me(
            "new, e-mail without at",
            TokenSpec::user("nobody").sub(fresh(2)),
        ));
        let huge = format!("{}@x.test", "h".repeat(10_000));
        reqs.push(me("new, huge e-mail", TokenSpec::user(&huge).sub(fresh(3))));
        let mut spec = TokenSpec::user("hugename@x.test").sub(fresh(4));
        spec.name = "N".repeat(20_000);
        reqs.push(me("new, huge name", spec));
        let mut spec = TokenSpec::user("noname@x.test").sub(fresh(5));
        spec.name = String::new();
        reqs.push(me("new, empty name", spec));
        let mut spec = TokenSpec::user("notuuid@x.test");
        spec.sub = "not-a-uuid".into();
        reqs.push(me("new, subject not a uuid", spec));
        let mut spec = TokenSpec::user("notuuid@x.test");
        spec.sub = "not-a-uuid".into();
        reqs.push(me("same subject again (a fresh id each time)", spec));
        reqs.push(me(
            "new, subject is alice's id, other e-mail",
            TokenSpec::user("mallory@x.test").sub(parsed(&uid(1))),
        ));
        reqs.push(me(
            "new, subject is alice's id, other e-mail, again",
            TokenSpec::user("mallory@x.test").sub(parsed(&uid(1))),
        ));
        reqs.push(me(
            "alice's subject with bob's e-mail",
            TokenSpec::user("bob@x.test").sub(parsed(&uid(1))),
        ));
        reqs.push(me(
            "bob's subject with alice's e-mail",
            TokenSpec::user("alice@x.test").sub(parsed(&uid(2))),
        ));
        reqs.push(me(
            "new, unverified admin claim",
            TokenSpec::user("sneaky@x.test")
                .sub(fresh(6))
                .admin()
                .email_verified(false),
        ));
        reqs.push(me(
            "new, verified admin claim",
            TokenSpec::user("boss@x.test")
                .sub(fresh(7))
                .admin()
                .email_verified(true),
        ));
        reqs.push(me(
            "new, verified claim as string",
            TokenSpec::user("strverified@x.test")
                .sub(fresh(8))
                .email_verified_raw(serde_json::json!("true")),
        ));
        reqs.push(me(
            "new, verified claim null",
            TokenSpec::user("nullverified@x.test")
                .sub(fresh(9))
                .email_verified_raw(serde_json::Value::Null),
        ));
        reqs.push(exchange(
            "exchange new, verified",
            TokenSpec::user("fresh-exchange@x.test")
                .sub(fresh(10))
                .email_verified(true),
        ));
        reqs.push(exchange(
            "exchange alice, subject of another provider (random)",
            TokenSpec::user("alice@x.test").email_verified(true),
        ));
        all.push(Situation {
            label: "first-sign-in-claims",
            zone: None,
            seed,
            after_start: String::new(),
            reqs,
            snapshot: SNAP_ACCOUNTS,
        });
    }

    // 4. the invitations
    {
        let mut seed = String::new();
        seed += &user_row(1, "alice@x.test", false, "NULL", "NULL");
        seed += &user_row(2, "owner@x.test", false, "NULL", "NULL");
        seed += &user_row(3, "blk@x.test", false, "'2026-05-01 00:00:00+00'", "NULL");
        seed += &user_row(4, "del@x.test", false, "NULL", "'2026-06-01 00:00:00+00'");
        seed += &user_row(5, "infdel@x.test", false, "NULL", "'infinity'");
        seed += &user_row(6, "Mixed@x.test", false, "NULL", "NULL");
        for c in 1..=4 {
            let _ = writeln!(
                seed,
                "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at) VALUES ('{}', '{}', 'c{c}', 60, '2026-02-0{c} 00:00:00+00');",
                cid(c),
                uid(2)
            );
        }
        let _ = writeln!(
            seed,
            "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{}', '{}', 'Admin');",
            cid(2),
            uid(1)
        );
        let inv = |n: u32, cluster: u32, email: &str, role: &str| {
            format!(
                "INSERT INTO cluster_invitations (id, cluster_id, email, role, invited_by_user_id, created_at) VALUES ('{}', '{}', '{email}', '{role}', '{}', '2026-03-0{n} 00:00:00+00');\n",
                lid(n),
                cid(cluster),
                uid(2)
            )
        };
        seed += &inv(1, 1, "alice@x.test", "Viewer");
        seed += &inv(2, 2, "ALICE@X.TEST", "Viewer"); // lower than the Admin she holds
        seed += &inv(3, 3, "alice@x.test", "Owner"); // never granted
        seed += &inv(4, 4, "alice@x.test", "SuperUser"); // not a role
        seed += &inv(5, 1, "someone-else@x.test", "Admin");
        seed += &inv(6, 1, "blk@x.test", "Viewer");
        seed += &inv(7, 1, "del@x.test", "Viewer");
        seed += &inv(8, 1, "infdel@x.test", "Viewer");
        seed += &inv(9, 2, "mixed@x.test", "Manager");
        let mut reqs = Vec::new();
        reqs.push(exchange(
            "alice unverified",
            tok(1, "alice@x.test").email_verified(false),
        ));
        reqs.push(exchange("alice no claim", tok(1, "alice@x.test")));
        reqs.push(exchange(
            "blocked verified",
            tok(3, "blk@x.test").email_verified(true),
        ));
        reqs.push(exchange(
            "deleted verified",
            tok(4, "del@x.test").email_verified(true),
        ));
        reqs.push(exchange(
            "inf-deleted verified",
            tok(5, "infdel@x.test").email_verified(true),
        ));
        reqs.push(exchange(
            "mixed-case account verified",
            tok(6, "Mixed@x.test").email_verified(true),
        ));
        reqs.push(exchange(
            "alice verified",
            tok(1, "alice@x.test").email_verified(true),
        ));
        reqs.push(exchange(
            "alice verified again",
            tok(1, "alice@x.test").email_verified(true),
        ));
        all.push(Situation {
            label: "invitations",
            zone: None,
            seed,
            after_start: String::new(),
            reqs,
            snapshot: "SELECT 'm', cluster_id::text, user_id::text, role FROM cluster_members UNION ALL SELECT 'i', cluster_id::text, lower(email), role FROM cluster_invitations ORDER BY 1, 2, 3, 4",
        });
    }

    // 5. the legacy tables
    {
        let mut seed = String::new();
        seed += &user_row(1, "alice@x.test", false, "NULL", "NULL");
        let legacy = format!(
            "CREATE TABLE customers (id uuid PRIMARY KEY, license_level text NOT NULL, license_expires_at timestamptz, platform_paused boolean NOT NULL DEFAULT false); \
             CREATE TABLE users (id uuid PRIMARY KEY, customer_id uuid NOT NULL, email text, password_hash text NOT NULL, name text NOT NULL, is_platform_admin boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now()); \
             INSERT INTO customers VALUES ('{c1}', 'Total', NULL, false), ('{c2}', 'Basic', '2099-01-01 00:00:00+00', true); \
             INSERT INTO users VALUES ('{u1}', '{c1}', 'Legacy.One@x.test', 'h', 'L1', false, '2024-01-01 00:00:00+00'), \
               ('{u2}', '{c2}', 'dup@x.test', 'h', 'L2', false, '2024-01-01 00:00:00+00'), ('{u3}', '{c2}', 'DUP@x.test', 'h', 'L3', false, '2024-01-01 00:00:00+00'), \
               ('{u4}', '{c1}', NULL, 'h', 'L4', false, '2024-01-01 00:00:00+00'), ('{u5}', '{c1}', 'legacy.admin@x.test', 'h', 'L5', true, '2024-01-01 00:00:00+00'), \
               ('{u6}', '{c2}', 'paused@x.test', 'h', 'L6', false, '2024-01-01 00:00:00+00');",
            c1 = cid(91),
            c2 = cid(92),
            u1 = uid(91),
            u2 = uid(92),
            u3 = uid(93),
            u4 = uid(94),
            u5 = uid(95),
            u6 = uid(96)
        );
        let fresh = |n: u32| parsed(&format!("a4000000-0000-4000-8000-{n:012}"));
        let reqs = vec![
            me(
                "legacy one",
                TokenSpec::user("legacy.one@x.test").sub(fresh(1)),
            ),
            me(
                "legacy one upper",
                TokenSpec::user("LEGACY.ONE@X.TEST").sub(fresh(2)),
            ),
            me(
                "legacy duplicate e-mail in two cases",
                TokenSpec::user("dup@x.test").sub(fresh(3)),
            ),
            me(
                "legacy admin, no claim",
                TokenSpec::user("legacy.admin@x.test").sub(fresh(4)),
            ),
            me(
                "legacy admin, unverified admin claim",
                TokenSpec::user("legacy.admin@x.test")
                    .sub(fresh(5))
                    .admin()
                    .email_verified(false),
            ),
            me(
                "legacy paused customer",
                TokenSpec::user("paused@x.test").sub(fresh(6)),
            ),
            clusters(
                "legacy paused customer clusters",
                TokenSpec::user("paused@x.test").sub(fresh(7)),
            ),
            me(
                "legacy one again (now an account)",
                TokenSpec::user("legacy.one@x.test").sub(fresh(1)),
            ),
            me("alice, legacy tables present", tok(1, "alice@x.test")),
            me("nobody", TokenSpec::user("nobody@x.test").sub(fresh(8))),
        ];
        all.push(Situation {
            label: "legacy-full",
            zone: None,
            seed: seed.clone(),
            after_start: legacy,
            reqs,
            snapshot: SNAP_ACCOUNTS,
        });
        // `users` alone (the `customers` table gone): the join fails with an undefined table, which is "no such user"
        let reqs = vec![
            me(
                "users alone: legacy e-mail",
                TokenSpec::user("legacy.one@x.test").sub(fresh(11)),
            ),
            me(
                "users alone: nobody",
                TokenSpec::user("nobody2@x.test").sub(fresh(12)),
            ),
        ];
        all.push(Situation {
            label: "legacy-users-alone",
            zone: None,
            seed: seed.clone(),
            after_start: "CREATE TABLE users (id uuid PRIMARY KEY, customer_id uuid NOT NULL, email text, password_hash text NOT NULL, name text NOT NULL, is_platform_admin boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now()); INSERT INTO users VALUES ('a9000000-0000-4000-8000-000000000001', 'b9000000-0000-4000-8000-000000000001', 'legacy.one@x.test', 'h', 'L1', false, now());".into(),
            reqs,
            snapshot: SNAP_ACCOUNTS,
        });
        // the legacy tables with a column missing: a failure that is NOT an undefined table is an error, never "no such user"
        let reqs = vec![
            me(
                "column missing: legacy e-mail",
                TokenSpec::user("legacy.one@x.test").sub(fresh(21)),
            ),
            me(
                "column missing: nobody",
                TokenSpec::user("nobody3@x.test").sub(fresh(22)),
            ),
        ];
        all.push(Situation {
            label: "legacy-column-missing",
            zone: None,
            seed,
            after_start: "CREATE TABLE customers (id uuid PRIMARY KEY, license_level text NOT NULL); CREATE TABLE users (id uuid PRIMARY KEY, customer_id uuid NOT NULL, email text, password_hash text NOT NULL, name text NOT NULL, is_platform_admin boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now()); INSERT INTO customers VALUES ('b9000000-0000-4000-8000-000000000001', 'Total'); INSERT INTO users VALUES ('a9000000-0000-4000-8000-000000000001', 'b9000000-0000-4000-8000-000000000001', 'legacy.one@x.test', 'h', 'L1', false, now());".into(),
            reqs,
            snapshot: SNAP_ACCOUNTS,
        });
    }

    // 6. the licence day at the zones of the world
    for zone in [
        "America/New_York",
        "Australia/Lord_Howe",
        "Asia/Kolkata",
        "Pacific/Apia",
        "Pacific/Kiritimati",
        "Etc/GMT+12",
    ] {
        let mut seed = String::new();
        seed += &user_row(0, "root@x.test", true, "NULL", "NULL");
        seed += &user_row(1, "alice@x.test", false, "NULL", "NULL");
        let _ = writeln!(
            seed,
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at) VALUES ('{}', '{}', 'c-alice', 60, '2026-02-01 00:00:00+00');",
            cid(1),
            uid(1)
        );
        let _ = writeln!(
            seed,
            "INSERT INTO servers (id, cluster_id, name, created_at, ingest_mode) VALUES ('{}', '{}', 'srv-1', '2026-03-01 00:00:00+00', 'Passive'), ('{}', '{}', 'srv-2', '2026-03-02 00:00:00+00', 'Passive');",
            sid(1),
            cid(1),
            sid(2),
            cid(1)
        );
        // licences relative to the database's today (the SQL runs in the database's zone)
        let lic = |n: u32, start: i32, end: i32| {
            format!(
                "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, created_at, is_active) VALUES ('{}', '{}', 'Total', CURRENT_DATE + ({start}), 1, CURRENT_DATE + ({end}), '{}', '2026-03-01 00:00:00+00', true);\n",
                lid(n),
                uid(1),
                uid(0)
            )
        };
        seed += &lic(1, -5, 0);
        seed += &lic(2, 0, 30);
        seed += &lic(3, 1, 30);
        seed += &lic(4, -30, -1);
        seed += &lic(5, 0, 0);
        let attach = |l: u32, s: u32| {
            Route::Call(
                "POST",
                format!(
                    "/api/clusters/{}/servers/{}/license-assignments",
                    cid(1),
                    sid(s)
                ),
                Some(format!(r#"{{"licenseId":"{}"}}"#, lid(l))),
            )
        };
        let owner = || tok(1, "alice@x.test");
        let root = || tok(0, "root@x.test").admin();
        let mut reqs = Vec::new();
        for (label, l) in [
            ("attach ends-today", 1),
            ("attach starts-tomorrow", 3),
            ("attach ended-yesterday", 4),
            ("attach today-only", 5),
            ("attach active", 2),
        ] {
            reqs.push(Req {
                label: label.into(),
                token: Some(owner()),
                route: attach(l, 1),
            });
            reqs.push(Req {
                label: format!("list after {label}"),
                token: Some(owner()),
                route: Route::Call(
                    "GET",
                    format!(
                        "/api/clusters/{}/servers/{}/license-assignments",
                        cid(1),
                        sid(1)
                    ),
                    None,
                ),
            });
        }
        reqs.push(call(
            "create default start",
            root(),
            "POST",
            "/api/platform-admin/licenses",
            Some(format!(
                r#"{{"customerId":"{}","level":"Total","durationMonths":2}}"#,
                uid(1)
            )),
        ));
        reqs.push(call(
            "issue ends today",
            root(),
            "POST",
            &format!("/api/platform-admin/servers/{}/issue-license", sid(2)),
            Some(r#"{"level":"Total","startDate":"@D-3","endDate":"@D+0"}"#.to_string()),
        ));
        reqs.push(call(
            "pause 2",
            root(),
            "PUT",
            &format!("/api/platform-admin/licenses/{}/pause", lid(2)),
            Some(r#"{"reason":"r"}"#.to_string()),
        ));
        reqs.push(call(
            "cancel 3",
            root(),
            "PUT",
            &format!("/api/platform-admin/licenses/{}/cancel", lid(3)),
            Some(r#"{"reason":"r"}"#.to_string()),
        ));
        reqs.push(call(
            "delete 4",
            root(),
            "DELETE",
            &format!("/api/platform-admin/licenses/{}", lid(4)),
            None,
        ));
        reqs.push(Req {
            label: "list server 2".into(),
            token: Some(owner()),
            route: Route::Call(
                "GET",
                format!(
                    "/api/clusters/{}/servers/{}/license-assignments",
                    cid(1),
                    sid(2)
                ),
                None,
            ),
        });
        all.push(Situation {
            label: Box::leak(format!("zone-{zone}").into_boxed_str()),
            zone: Some(zone),
            seed,
            after_start: String::new(),
            reqs,
            snapshot: "SELECT 'l', id::text, to_char(start_date, 'YYYY-MM-DD'), to_char(end_date, 'YYYY-MM-DD'), is_active::text, (paused_at IS NOT NULL)::text, (cancelled_at IS NOT NULL)::text, (deleted_at IS NOT NULL)::text FROM licenses UNION ALL SELECT 'a', server_id::text, license_id::text, to_char(activates_at, 'YYYY-MM-DD'), coalesce(to_char(deactivated_at, 'YYYY-MM-DD'), '-'), '', '', '' FROM server_license_assignments UNION ALL SELECT 's', id::text, ingest_mode, '', '', '', '', '' FROM servers ORDER BY 1, 2, 3, 4",
        });
    }
    all
}

/// Dates and instants and ids to stable names: ids by first appearance, instants `<ts>`, days `D+k` against the database's calendar.
fn scrub(text: &str, days: &HashMap<String, i32>, ids: &mut Vec<String>) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let hex = |c: u8| c.is_ascii_hexdigit();
    while i < b.len() {
        // a uuid
        if i + 36 <= b.len()
            && (0..36).all(|k| match k {
                8 | 13 | 18 | 23 => b[i + k] == b'-',
                _ => hex(b[i + k]),
            })
            && (i == 0 || !b[i - 1].is_ascii_alphanumeric())
        {
            let id = &text[i..i + 36];
            // the fixed ids of the world keep their name; the ones the handlers make are numbered
            let fixed = ["a1", "b1", "c1", "d1", "a2", "a3", "a4", "a9", "b9"]
                .iter()
                .any(|p| id.starts_with(&format!("{p}000000-")));
            if fixed {
                out.push_str(id);
            } else {
                let n = match ids.iter().position(|x| x == id) {
                    Some(n) => n,
                    None => {
                        ids.push(id.to_string());
                        ids.len() - 1
                    }
                };
                let _ = write!(out, "<id{n}>");
            }
            i += 36;
            continue;
        }
        // a date or an instant
        if i + 10 <= b.len()
            && (0..4).all(|k| b[i + k].is_ascii_digit())
            && b[i + 4] == b'-'
            && b[i + 7] == b'-'
            && (i == 0 || !b[i - 1].is_ascii_alphanumeric())
            && b[i + 5].is_ascii_digit()
            && b[i + 8].is_ascii_digit()
        {
            let date = &text[i..i + 10];
            let mut end = i + 10;
            let timed = matches!(b.get(end), Some(b'T' | b' '))
                && b.get(end + 1).is_some_and(u8::is_ascii_digit)
                && b.get(end + 3) == Some(&b':');
            if timed {
                end += 9;
                if b.get(end) == Some(&b'.') {
                    end += 1;
                    while b.get(end).is_some_and(u8::is_ascii_digit) {
                        end += 1;
                    }
                }
                if matches!(b.get(end), Some(b'Z')) {
                    end += 1;
                } else if matches!(b.get(end), Some(b'+' | b'-')) {
                    end += 1;
                    while b.get(end).is_some_and(|c| c.is_ascii_digit() || *c == b':') {
                        end += 1;
                    }
                }
                out.push_str("<ts>");
                i = end;
                continue;
            }
            match days.get(date) {
                Some(k) => {
                    let _ = write!(out, "D{k:+}");
                }
                None => out.push_str(date),
            }
            i += 10;
            continue;
        }
        // copy one char
        let ch = text[i..].chars().next().expect("a char");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn truncate(text: &str) -> String {
    // a huge e-mail or name must not make the transcript huge: the length is the fact
    let one_line = text.replace('\n', " ");
    if one_line.chars().count() > 400 {
        let head: String = one_line.chars().take(300).collect();
        format!("{head}...(len {})", one_line.chars().count())
    } else {
        one_line
    }
}

async fn run(situation: &Situation) -> String {
    let db = TestDb::create().await.expect("create the test database");
    let probe = connect_postgres(db.url(), "qa-sraw11-x2")
        .await
        .expect("probe");
    if let Some(zone) = situation.zone {
        probe
            .batch_execute(&format!(
                "ALTER DATABASE \"{}\" SET timezone TO '{zone}'",
                db.name()
            ))
            .await
            .expect("zone");
    }
    drop(probe);
    let probe = connect_postgres(db.url(), "qa-sraw11-x2")
        .await
        .expect("probe");
    let left: f64 = probe
        .query_one(
            "SELECT EXTRACT(EPOCH FROM (date_trunc('day', now()) + interval '1 day' - now()))::float8",
            &[],
        )
        .await
        .expect("seconds to midnight")
        .get(0);
    // the database's day may turn within the run: wait it out when it is near (in the database's own zone and in UTC: both)
    let left_zone: f64 = probe
        .query_one(
            "SELECT EXTRACT(EPOCH FROM (date_trunc('day', now() AT TIME ZONE current_setting('TimeZone')) + interval '1 day' - (now() AT TIME ZONE current_setting('TimeZone'))))::float8",
            &[],
        )
        .await
        .expect("seconds to the zone's midnight")
        .get(0);
    for left in [left, left_zone] {
        if left < 300.0 {
            tokio::time::sleep(std::time::Duration::from_secs_f64(left + 2.0)).await;
        }
    }
    probe.batch_execute(&situation.seed).await.expect("seed");
    let calendar = probe
        .query(
            "SELECT to_char(CURRENT_DATE + k, 'YYYY-MM-DD'), k FROM generate_series(-400, 400) AS k",
            &[],
        )
        .await
        .expect("calendar");
    let mut days = HashMap::new();
    let mut dates = HashMap::new();
    for row in &calendar {
        let (text, k): (String, i32) = (row.get(0), row.get(1));
        days.insert(text.clone(), k);
        dates.insert(k, text);
    }
    let app = TestApp::with_database(db).await;
    if !situation.after_start.is_empty() {
        probe
            .batch_execute(&situation.after_start)
            .await
            .unwrap_or_else(|e| panic!("{}: {e}", situation.label));
    }
    let mut out = String::new();
    let mut ids: Vec<String> = Vec::new();
    let snap = |rows: Vec<tokio_postgres::Row>| -> String {
        rows.iter()
            .map(|r| {
                (0..r.len())
                    .map(|i| {
                        r.try_get::<_, Option<String>>(i)
                            .ok()
                            .flatten()
                            .or_else(|| r.try_get::<_, uuid::Uuid>(i).ok().map(|u| u.to_string()))
                            .or_else(|| r.try_get::<_, bool>(i).ok().map(|v| v.to_string()))
                            .or_else(|| {
                                r.try_get::<_, time::OffsetDateTime>(i)
                                    .ok()
                                    .map(|_| "2000-01-01T00:00:00Z".to_string())
                            })
                            .unwrap_or_else(|| "NULL".to_string())
                    })
                    .collect::<Vec<_>>()
                    .join(" | ")
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let _ = writeln!(
        out,
        "{} | setup\n{}",
        situation.label,
        scrub(
            &snap(
                probe
                    .query(situation.snapshot, &[])
                    .await
                    .expect("snapshot")
            ),
            &days,
            &mut ids
        )
    );
    for req in &situation.reqs {
        let (method, path, body, bearer) = match &req.route {
            Route::Me => ("GET", "/api/auth/me".to_string(), None, true),
            Route::Clusters => ("GET", "/api/clusters".to_string(), None, true),
            Route::Admin(p) => ("GET", (*p).to_string(), None, true),
            Route::Exchange => (
                "POST",
                "/api/auth/oidc-exchange".to_string(),
                Some(
                    r#"{"code":"c","code_verifier":"v","redirect_uri":"http://vezha.test/cb"}"#
                        .to_string(),
                ),
                false,
            ),
            Route::Call(m, p, b) => (*m, p.clone(), b.clone(), true),
        };
        let body = body.map(|b| {
            let mut b = b;
            for k in [-3, 0] {
                b = b.replace(
                    &format!("@D{k:+}"),
                    dates.get(&k).map(String::as_str).unwrap_or("?"),
                );
            }
            b.replace("@D+0", dates.get(&0).map(String::as_str).unwrap_or("?"))
        });
        let mut request = TestRequest::new(method, path.as_str()).client_ip(&next_client_ip());
        if let Some(body) = &body {
            request = request.json_body(body);
        }
        if let Some(spec) = &req.token {
            if bearer {
                request = request.bearer(&app.stub.mint(spec));
            } else {
                app.stub.set_token_mode(TokenMode::Issue(spec.clone()));
            }
        }
        let response = app.fetch(request).await;
        let mut text = response.text();
        // the tokens of a sign-in carry the clock: only their shape is the answer
        if let Ok(serde_json::Value::Object(mut map)) =
            serde_json::from_str::<serde_json::Value>(&text)
            && map.contains_key("accessToken")
        {
            for key in ["accessToken", "refreshToken", "expiresAt"] {
                if map.contains_key(key) {
                    map.insert(key.to_string(), serde_json::Value::String("<token>".into()));
                }
            }
            text = serde_json::Value::Object(map).to_string();
        }
        let retry = response
            .header("retry-after")
            .map(|s| format!(" (retry-after {s})"))
            .unwrap_or_default();
        let line = format!(
            "{} | {} | {}{} | {}",
            situation.label,
            req.label,
            response.status.as_u16(),
            retry,
            truncate(&text)
        );
        let _ = writeln!(out, "{}", scrub(&line, &days, &mut ids));
        if method != "GET" || matches!(req.route, Route::Exchange) || matches!(req.route, Route::Me)
        {
            let shown = snap(
                probe
                    .query(situation.snapshot, &[])
                    .await
                    .expect("snapshot"),
            );
            let _ = writeln!(
                out,
                "{} | {} | after\n{}",
                situation.label,
                req.label,
                scrub(&shown, &days, &mut ids)
            );
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw11_the_second_differential_over_the_situations_the_matrix_lacks() {
    let mut out = String::new();
    let mut requests = 0;
    for situation in situations() {
        requests += situation.reqs.len();
        out.push_str(&run(&situation).await);
    }
    eprintln!(
        "qa sraw11 xdiff2: {requests} requests, {} lines",
        out.lines().count()
    );
    if let Ok(path) = std::env::var("QA_SRAW11_X2_OUT") {
        std::fs::write(&path, &out).expect("write the transcript");
    }
    // What the transcript must say on ANY tree (the old one's and this one's, which are identical line for line apart from the order of the
    // rows of one activation day): the tombstones never let a request through, whatever the shape of the instant, and nobody who is
    // blocked or deleted is answered with a 200.
    for line in out.lines().filter(|l| l.starts_with("tombstones | ")) {
        let ok_account = line.contains("root-ok@x.test");
        if line.contains(" | 200 | ") && !ok_account {
            panic!("a tombstoned account was answered 200: {line}");
        }
        for (needle, status) in [
            ("inf-del@x.test | ", " | 503"),
            ("inf-blk@x.test | ", " | 503"),
            ("ninf-blk@x.test | ", " | 503"),
            ("late-blk@x.test | ", " | 403"),
            ("y10000-blk@x.test | ", " | 403"),
            ("y10000-del@x.test | ", " | 403"),
            ("bc-del@x.test | ", " | 403"),
        ] {
            if line.contains(needle) && !line.contains("| after") && !line.contains("admin claim") {
                assert!(line.contains(status), "{needle}: expected {status}: {line}");
            }
        }
    }
    for line in out.lines().filter(|l| l.starts_with("invitations | ")) {
        if line.contains("blocked verified") || line.contains("deleted verified") {
            assert!(!line.contains(" | 200 | "), "{line}");
        }
    }
    for line in out
        .lines()
        .filter(|l| l.starts_with("first-sign-in-claims | new, subject is alice's id"))
    {
        if !line.ends_with("| after") {
            assert!(
                line.contains(" | 500 | "),
                "a subject that is another account's id must be refused: {line}"
            );
        }
    }
}

/// The crowd lab (opt-in, `SRAW11_QA_CROWD=1`, no assertion on a clock): C simultaneous authenticated requests (`GET /api/auth/me`) on the
/// production composition, R rounds; prints the statuses and the latencies. The same file runs on the tree before the move and on this one.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw11_crowd_lab_simultaneous_authenticated_requests() {
    if std::env::var("SRAW11_QA_CROWD").is_err() {
        return;
    }
    let db = TestDb::create().await.expect("create the test database");
    let probe = connect_postgres(db.url(), "qa-sraw11-crowd")
        .await
        .expect("probe");
    probe
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name) VALUES ('{}', 'crowd@x.test', 'oidc:x', 'Crowd')",
            uid(1)
        ))
        .await
        .expect("seed");
    let app = std::sync::Arc::new(TestApp::with_database(db).await);
    let token = app
        .stub
        .mint(&TokenSpec::user("crowd@x.test").sub(parsed(&uid(1))));
    // warm
    for _ in 0..4 {
        let r = app
            .fetch(
                TestRequest::new("GET", "/api/auth/me")
                    .bearer(&token)
                    .client_ip(&next_client_ip()),
            )
            .await;
        assert_eq!(r.status.as_u16(), 200);
    }
    for crowd in [50usize, 200, 1000, 2000] {
        let mut statuses: HashMap<u16, usize> = HashMap::new();
        let mut micros: Vec<u128> = Vec::new();
        for _round in 0..5 {
            let mut tasks = Vec::new();
            for _ in 0..crowd {
                let (app, token) = (app.clone(), token.clone());
                tasks.push(tokio::spawn(async move {
                    let at = std::time::Instant::now();
                    let r = app
                        .fetch(
                            TestRequest::new("GET", "/api/auth/me")
                                .bearer(&token)
                                .client_ip(&next_client_ip()),
                        )
                        .await;
                    (r.status.as_u16(), at.elapsed().as_micros())
                }));
            }
            for t in tasks {
                let (s, us) = t.await.expect("a request");
                *statuses.entry(s).or_default() += 1;
                micros.push(us);
            }
        }
        micros.sort_unstable();
        let p = |q: f64| micros[(((micros.len() - 1) as f64) * q) as usize];
        let mut shown: Vec<_> = statuses.into_iter().collect();
        shown.sort();
        eprintln!(
            "CROWD {crowd} x5 rounds: {shown:?} p50 {} us p95 {} us max {} us",
            p(0.5),
            p(0.95),
            micros.last().unwrap()
        );
    }
}

/// The black hole lab (opt-in, `SRAW11_QA_BLACKHOLE=1`): the network drops every packet between the application and the database; how long
/// does an authenticated request wait for its answer (the user lookup is its first statement)? Right after a use of the connection (inside
/// the verify window, no verifying round trip) and after the window. The same file runs on the tree before the move and on this one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw11_blackhole_lab_how_long_a_request_waits() {
    if std::env::var("SRAW11_QA_BLACKHOLE").is_err() {
        return;
    }
    for (label, idle_secs) in [
        ("inside the verify window", 0u64),
        ("after the verify window", 7),
    ] {
        let db = TestDb::create().await.expect("create the test database");
        let probe = connect_postgres(db.url(), "qa-sraw11-bh")
            .await
            .expect("probe");
        probe
            .batch_execute(&format!(
                "INSERT INTO app_users (id, email, password, name) VALUES ('{}', 'bh@x.test', 'oidc:x', 'BH')",
                uid(1)
            ))
            .await
            .expect("seed");
        let endpoint = crate::db_fault_harness::FaultyPostgres::forwarding(db.url()).await;
        let app = TestApp::builder()
            .database_through(db, endpoint.url())
            .build()
            .await;
        let token = app
            .stub
            .mint(&TokenSpec::user("bh@x.test").sub(parsed(&uid(1))));
        for _ in 0..6 {
            let r = app
                .fetch(
                    TestRequest::new("GET", "/api/auth/me")
                        .bearer(&token)
                        .client_ip(&next_client_ip()),
                )
                .await;
            assert_eq!(r.status.as_u16(), 200, "{}", r.text());
        }
        if idle_secs > 0 {
            tokio::time::sleep(std::time::Duration::from_secs(idle_secs)).await;
        }
        endpoint.blackhole();
        let at = std::time::Instant::now();
        let answer = tokio::time::timeout(
            std::time::Duration::from_secs(75),
            app.fetch(
                TestRequest::new("GET", "/api/auth/me")
                    .bearer(&token)
                    .client_ip(&next_client_ip()),
            ),
        )
        .await;
        match answer {
            Ok(r) => eprintln!(
                "BLACKHOLE {label}: answered {} after {:?}",
                r.status.as_u16(),
                at.elapsed()
            ),
            Err(_) => eprintln!("BLACKHOLE {label}: NO ANSWER within {:?}", at.elapsed()),
        }
        endpoint.restore();
    }
}
