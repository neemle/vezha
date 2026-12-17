//! VEZHA-29 S-RAW-11b QA: a differential of the QA's OWN situations of the sign-in (the accounts port), run by the SAME file on the tree
//! BEFORE the S-RAW-11 move and on this one. Database tier, opt-in with `QB_XD3=1` (it returns at once without it).
//!
//! Every situation is a fresh database, an app started on it, optional legacy tables made AFTER the start (the start-up import copies the
//! legacy users once, so a legacy table that exists at the start never meets a first sign-in), then a list of tokens that sign in with
//! `GET /api/auth/me`. The transcript is the status of every request (the text of a refusal, ids and instants removed) and the rows of
//! `app_users`, `cluster_members` and `cluster_invitations` afterwards. `QB_XD3_OUT=<file>` writes it; the QA diffs the two trees' files.
//! Not in the developer's transcript: the legacy row's licence data and pause on a first sign-in, two legacy users of one e-mail, the
//! legacy table without its customers, a legacy e-mail with a NULL, the e-mail in another case, three invitations of three roles with an
//! owner and an unknown role, an unverified token, a lower invitation to a higher member, a blocked person with an invitation, a deleted
//! person, an infinite tombstone of an administrator, the administrator claim both ways, a provisioning conflict on the e-mail.

use uuid::Uuid;

use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::TokenSpec;
use crate::pg_test_harness::TestDb;

fn id(n: u32) -> String {
    format!("b0000000-0000-4000-8000-{n:012}")
}

const LEGACY: &str = "\
    CREATE TABLE customers (id uuid PRIMARY KEY, license_level text NOT NULL, license_expires_at timestamptz, platform_paused boolean NOT NULL DEFAULT false); \
    CREATE TABLE users (id uuid PRIMARY KEY, customer_id uuid NOT NULL, email text, password_hash text NOT NULL, name text NOT NULL, is_platform_admin boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now()); \
    INSERT INTO customers VALUES ('b1000000-0000-4000-8000-000000000001', 'Level2', '2030-01-01 00:00:00+00', true), ('b1000000-0000-4000-8000-000000000002', 'Total', NULL, false); \
    INSERT INTO users VALUES \
      ('b2000000-0000-4000-8000-000000000001', 'b1000000-0000-4000-8000-000000000001', 'Legacy.One@X.test', 'h', 'Legacy One', false, '2020-01-01 00:00:00+00'), \
      ('b2000000-0000-4000-8000-000000000002', 'b1000000-0000-4000-8000-000000000002', 'legacy.admin@x.test', 'h', 'Legacy Admin', true, '2020-01-01 00:00:00+00'), \
      ('b2000000-0000-4000-8000-000000000003', 'b1000000-0000-4000-8000-000000000002', NULL, 'h', 'No Mail', false, '2020-01-01 00:00:00+00'), \
      ('b2000000-0000-4000-8000-000000000004', 'b1000000-0000-4000-8000-000000000002', 'dup@x.test', 'h', 'Dup A', false, '2020-01-01 00:00:00+00'), \
      ('b2000000-0000-4000-8000-000000000005', 'b1000000-0000-4000-8000-000000000002', 'DUP@x.test', 'h', 'Dup B', false, '2020-01-01 00:00:00+00')";

/// (email, verified, admin claim): one token, one `GET /api/auth/me`.
type Who = (&'static str, bool, bool);

struct Situation {
    label: &'static str,
    /// before the start of the app
    seed: String,
    /// after it
    after: &'static str,
    tokens: Vec<Who>,
}

fn user_row(n: u32, email: &str, admin: bool, blocked: &str, deleted: &str) -> String {
    format!(
        "INSERT INTO app_users (id, email, password, name, is_admin, blocked_at, deleted_at) VALUES ('{}', '{email}', 'oidc:x', 'Seed {n}', {admin}, {blocked}, {deleted});",
        id(n)
    )
}

fn cluster(n: u32, owner: u32) -> String {
    format!(
        "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{}', '{}', 'c{n}', 60);",
        id(100 + n),
        id(owner)
    )
}

fn invite(n: u32, cluster_n: u32, email: &str, role: &str, owner: u32) -> String {
    format!(
        "INSERT INTO cluster_invitations (id, cluster_id, email, role, invited_by_user_id, created_at) VALUES ('{}', '{}', '{email}', '{role}', '{}', '2026-01-0{}T00:00:00Z');",
        id(200 + n),
        id(100 + cluster_n),
        id(owner),
        1 + (n % 8)
    )
}

fn situations() -> Vec<Situation> {
    let owner = user_row(1, "owner@x.test", false, "NULL", "NULL");
    vec![
        Situation {
            label: "legacy first sign-in: licence data, pause and expiry of the legacy customer, the e-mail in another case",
            seed: owner.clone(),
            after: LEGACY,
            tokens: vec![("LEGACY.one@x.TEST", true, false)],
        },
        Situation {
            label: "legacy administrator, token without the administrator claim, signs in twice",
            seed: owner.clone(),
            after: LEGACY,
            tokens: vec![("legacy.admin@x.test", true, false), ("legacy.admin@x.test", true, false)],
        },
        Situation {
            label: "legacy administrator with the claim",
            seed: owner.clone(),
            after: LEGACY,
            tokens: vec![("legacy.admin@x.test", true, true)],
        },
        Situation {
            label: "two legacy users of one e-mail",
            seed: owner.clone(),
            after: LEGACY,
            tokens: vec![("dup@x.test", true, false)],
        },
        Situation {
            label: "legacy users without customers",
            seed: owner.clone(),
            after: "CREATE TABLE users (id uuid PRIMARY KEY, customer_id uuid NOT NULL, email text, password_hash text NOT NULL, name text NOT NULL, is_platform_admin boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now()); INSERT INTO users VALUES ('b2000000-0000-4000-8000-000000000009', 'b1000000-0000-4000-8000-000000000009', 'half@x.test', 'h', 'Half', true, now())",
            tokens: vec![("half@x.test", true, false)],
        },
        Situation {
            label: "a legacy row with a NULL e-mail and a stranger",
            seed: owner.clone(),
            after: LEGACY,
            tokens: vec![("stranger@x.test", true, false), ("no.mail@x.test", false, false)],
        },
        Situation {
            label: "no legacy tables, a stranger twice",
            seed: owner.clone(),
            after: "",
            tokens: vec![("stranger@x.test", true, false), ("stranger@x.test", true, false)],
        },
        Situation {
            label: "invitations of every role to one e-mail, verified token",
            seed: [
                owner.clone(),
                cluster(1, 1),
                cluster(2, 1),
                cluster(3, 1),
                cluster(4, 1),
                cluster(5, 1),
                invite(1, 1, "Inv@X.test", "Viewer", 1),
                invite(2, 2, "inv@x.test", "Manager", 1),
                invite(3, 3, "INV@x.test", "Admin", 1),
                invite(4, 4, "inv@x.test", "Owner", 1),
                invite(5, 5, "inv@x.test", "Weird", 1),
            ]
            .join(" "),
            after: "",
            tokens: vec![("inv@x.test", true, false)],
        },
        Situation {
            label: "the same invitations, unverified token",
            seed: [
                owner.clone(),
                cluster(1, 1),
                cluster(2, 1),
                invite(1, 1, "inv@x.test", "Viewer", 1),
                invite(2, 2, "inv@x.test", "Admin", 1),
            ]
            .join(" "),
            after: "",
            tokens: vec![("inv@x.test", false, false)],
        },
        Situation {
            label: "a member of a higher role is invited lower, and a lower one higher",
            seed: [
                owner.clone(),
                user_row(2, "member@x.test", false, "NULL", "NULL"),
                cluster(1, 1),
                cluster(2, 1),
                format!("INSERT INTO cluster_members VALUES ('{}', '{}', 'Admin'), ('{}', '{}', 'Viewer');", id(101), id(2), id(102), id(2)),
                invite(1, 1, "member@x.test", "Viewer", 1),
                invite(2, 2, "member@x.test", "Manager", 1),
            ]
            .join(" "),
            after: "",
            tokens: vec![("member@x.test", true, false)],
        },
        Situation {
            label: "a blocked person with an invitation, a deleted person, an infinitely deleted administrator",
            seed: [
                owner.clone(),
                user_row(2, "blocked@x.test", false, "'2026-05-01 00:00:00+00'", "NULL"),
                user_row(3, "deleted@x.test", false, "NULL", "'2026-06-01 00:00:00+00'"),
                user_row(4, "inf-admin@x.test", true, "NULL", "'infinity'"),
                user_row(5, "ninf-admin@x.test", true, "'-infinity'", "NULL"),
                cluster(1, 1),
                invite(1, 1, "blocked@x.test", "Viewer", 1),
                invite(2, 1, "deleted@x.test", "Viewer", 1),
            ]
            .join(" "),
            after: "",
            tokens: vec![
                ("blocked@x.test", true, false),
                ("deleted@x.test", true, false),
                ("inf-admin@x.test", true, true),
                ("ninf-admin@x.test", true, true),
            ],
        },
        Situation {
            label: "the administrator claim both ways on stored accounts",
            seed: [
                owner.clone(),
                user_row(2, "plain@x.test", false, "NULL", "NULL"),
                user_row(3, "root@x.test", true, "NULL", "NULL"),
            ]
            .join(" "),
            after: "",
            tokens: vec![("plain@x.test", true, true), ("root@x.test", true, false), ("root@x.test", true, true)],
        },
        Situation {
            label: "[locked] the legacy users table is locked (ACCESS EXCLUSIVE) during the requests: a legacy administrator and a stranger",
            seed: owner.clone(),
            after: LEGACY,
            tokens: vec![("legacy.admin@x.test", true, false), ("stranger@x.test", true, false)],
        },
        Situation {
            label: "[failing view] the legacy users is a view that fails when it is read (division by zero): a legacy administrator and a stranger",
            seed: owner.clone(),
            after: LEGACY,
            tokens: vec![("legacy.admin@x.test", true, false), ("stranger@x.test", true, false)],
        },
        Situation {
            label: "an account of the e-mail exists under another id than the token's subject",
            seed: [owner.clone(), user_row(2, "taken@x.test", false, "NULL", "NULL")].join(" "),
            after: "",
            tokens: vec![("taken@x.test", true, false), ("Taken@X.test", true, false)],
        },
    ]
}

/// Ids and instants out of a text.
fn plain(text: &str) -> String {
    let mut out = String::new();
    let bytes: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        let is_uuid = i + 36 <= bytes.len()
            && bytes[i..i + 36].iter().enumerate().all(|(k, c)| {
                if matches!(k, 8 | 13 | 18 | 23) {
                    *c == '-'
                } else {
                    c.is_ascii_hexdigit()
                }
            });
        if is_uuid {
            out.push_str("<id>");
            i += 36;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out.chars().take(160).collect()
}

async fn rows(client: &tokio_postgres::Client, label: &str, sql: &str) -> String {
    let mut out = String::new();
    for row in client.query(sql, &[]).await.unwrap_or_default() {
        let cells: Vec<String> = (0..row.len())
            .map(|i| {
                row.try_get::<_, Option<String>>(i)
                    .ok()
                    .flatten()
                    .or_else(|| {
                        row.try_get::<_, Option<bool>>(i)
                            .ok()
                            .flatten()
                            .map(|b| b.to_string())
                    })
                    .unwrap_or_else(|| "NULL".to_string())
            })
            .collect();
        out.push_str(&format!("    {label}: {}\n", cells.join(" | ")));
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md); opt in with QB_XD3=1"]
async fn qb_the_signin_answers_the_same_in_the_qas_own_situations_before_and_after_the_move() {
    if std::env::var("QB_XD3").is_err() {
        return;
    }
    let mut transcript = String::new();
    for situation in situations() {
        let db = TestDb::create().await.expect("a test database");
        let probe = crate::connect_postgres(db.url(), "qb-xd3")
            .await
            .expect("probe");
        if !situation.seed.is_empty() {
            probe
                .batch_execute(&situation.seed)
                .await
                .unwrap_or_else(|e| panic!("{}: seed: {e}", situation.label));
        }
        let app = TestApp::with_database(db).await;
        if !situation.after.is_empty() {
            probe
                .batch_execute(situation.after)
                .await
                .unwrap_or_else(|e| panic!("{}: after: {e}", situation.label));
        }
        let locked = situation.label.starts_with("[locked]");
        if situation.label.starts_with("[failing view]") {
            probe
                .batch_execute(
                    "ALTER TABLE users RENAME TO users_real; \
                     CREATE VIEW users AS SELECT id, customer_id, ((1 / (length(email) - length(email)))::text || email) AS email, \
                     password_hash, name, is_platform_admin, created_at FROM users_real",
                )
                .await
                .expect("the failing view");
        }
        if locked {
            probe
                .batch_execute("BEGIN; LOCK TABLE users IN ACCESS EXCLUSIVE MODE")
                .await
                .expect("the lock");
        }
        transcript.push_str(&format!("== {}\n", situation.label));
        for (n, (email, verified, admin)) in situation.tokens.iter().enumerate() {
            let mut spec = TokenSpec::user(email)
                .email_verified(*verified)
                .sub(Uuid::parse_str(&id(900 + n as u32)).unwrap());
            if *admin {
                spec = spec.admin();
            }
            let token = app.stub.mint(&spec);
            // a request that is not answered in 20 s is printed as such (the tree BEFORE the move waits at a locked legacy table for as long
            // as the lock lasts: the unbounded wait is a result of the differential, not a hang of it)
            let answered = tokio::time::timeout(
                std::time::Duration::from_secs(20),
                app.fetch(
                    TestRequest::new("GET", "/api/auth/me")
                        .bearer(&token)
                        .client_ip(&next_client_ip()),
                ),
            )
            .await;
            let line = match answered {
                Ok(response) => {
                    let status = response.status.as_u16();
                    let body = if status == 200 {
                        String::new()
                    } else {
                        format!(" {}", plain(&response.text()))
                    };
                    format!("{status}{body}")
                }
                Err(_) => "NO ANSWER within 20 s".to_string(),
            };
            transcript.push_str(&format!(
                "  {email} verified={verified} admin={admin}: {line}\n"
            ));
        }
        if locked {
            probe.batch_execute("ROLLBACK").await.expect("unlock");
        }
        transcript.push_str(
            &rows(
                &probe,
                "user",
                "SELECT email, name, is_admin::text, license_level, platform_paused::text, \
                 (license_expires_at IS NOT NULL)::text, (blocked_at IS NOT NULL)::text, (deleted_at IS NOT NULL)::text, ip_mismatch_policy \
                 FROM app_users ORDER BY email",
            )
            .await,
        );
        transcript.push_str(
            &rows(
                &probe,
                "member",
                "SELECT c.name, u.email, m.role FROM cluster_members m JOIN clusters c ON c.id = m.cluster_id \
                 JOIN app_users u ON u.id = m.user_id ORDER BY 1, 2, 3",
            )
            .await,
        );
        transcript.push_str(
            &rows(
                &probe,
                "pending",
                "SELECT c.name, i.email, i.role FROM cluster_invitations i JOIN clusters c ON c.id = i.cluster_id ORDER BY 1, 2, 3",
            )
            .await,
        );
    }
    eprintln!("QB-XD3 {} lines", transcript.lines().count());
    if let Ok(path) = std::env::var("QB_XD3_OUT") {
        std::fs::write(path, &transcript).expect("write the transcript");
    }
}
