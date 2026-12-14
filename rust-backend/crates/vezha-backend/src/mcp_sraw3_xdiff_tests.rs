//! VEZHA-29 S-RAW-3: the differential of the MCP module, recorded on the tree BEFORE its SQL moved behind the `McpStore` port
//! (`0becb14c`, `mcp/repo.rs` still holding the 26 statements) and committed as `mcp_sraw3_xdiff_matrix.txt`; the tree that moves
//! the statements runs the SAME file against that transcript, so a line that changes is a line the move owns (TESTING.md
//! `## VEZHA-29 S-RAW-3` lists every one: none was expected). It uses nothing of `mcp::repo` or of the port: only the HTTP stack, the
//! entry point `authz::authorize_call(&state, ..)`, the gauge reading and the database of a probe connection, so the identical
//! file compiles on both trees.
//!
//! What it covers, per situation of the database:
//!
//! * the DECISION of a call (`authorize_call`: the lookup by hash, the facts of one snapshot, the licence, the record of the use) for
//!   ten tokens (live, owner's, viewer's, platform admin's, grant holder's, without a grant, revoked, expired, of another cluster,
//!   a grant on another cluster's server, and a token nobody minted) against three servers;
//! * the `/mcp` endpoint itself (`initialize`, `tools/list`, `list_servers`, `read_file` of an agent that is not connected) with its
//!   audit rows (the intent row and its outcome) as the table holds them;
//! * the REST administration for seven callers (anonymous, platform admin, owner, Admin, Viewer, legacy grant holder, owner of another
//!   cluster): list, mint (valid and refused), revoke one, revoke all, read and write the settings of a server, the probe; after every
//!   write the rows the table holds (tokens, grants, settings, audit);
//! * the gauge of unfinished calls.
//!
//! Situations: a fixture, and every fact a statement of the module reads turned over (token, user, cluster owner, member, server
//! paused / without identity / without the capability, grant removed or awaiting approval, mode off / full / full expired / no row,
//! licence none / 360 / unreadable) and the READS THAT FAIL (a table of the module missing, the audit table missing: the change must
//! not be made, the call must not be performed). `QA_SRAW3_OUT=<file>` names the transcript to write instead of comparing.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use uuid::Uuid;

use crate::http_harness::TestRequest;
use crate::mcp::authz::{self, FS_READ};
use crate::mcp::token;
use crate::mcp_store_tests::World;
use crate::oidc_stub::SeedUser;

const MATRIX_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/mcp_sraw3_xdiff_matrix.txt"
);

struct Situation {
    label: &'static str,
    set: &'static str,
}

/// `undo` says how the situation is put back; every situation has a world of its own now, so nothing runs it (it stays as the
/// statement of what was turned over).
const fn sit(label: &'static str, set: &'static str, _undo: &'static str) -> Situation {
    Situation { label, set }
}

const SITUATIONS: &[Situation] = &[
    sit("fixture", "", ""),
    sit(
        "server-paused",
        "UPDATE servers SET platform_paused = TRUE WHERE id = '{s}'",
        "UPDATE servers SET platform_paused = FALSE WHERE id = '{s}'",
    ),
    sit(
        "server-identity-null",
        "UPDATE servers SET identity_secret = NULL WHERE id = '{s}'",
        "UPDATE servers SET identity_secret = decode('00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff', 'hex') WHERE id = '{s}'",
    ),
    sit(
        "server-identity-empty",
        "UPDATE servers SET identity_secret = decode('', 'hex') WHERE id = '{s}'",
        "UPDATE servers SET identity_secret = decode('00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff', 'hex') WHERE id = '{s}'",
    ),
    sit(
        "server-without-the-capability",
        "UPDATE servers SET agent_capabilities = ARRAY['other']::TEXT[] WHERE id = '{s}'",
        "UPDATE servers SET agent_capabilities = ARRAY['mcp_fs_v1']::TEXT[] WHERE id = '{s}'",
    ),
    sit(
        "server-capabilities-empty",
        "UPDATE servers SET agent_capabilities = '{}'::TEXT[] WHERE id = '{s}'",
        "UPDATE servers SET agent_capabilities = ARRAY['mcp_fs_v1']::TEXT[] WHERE id = '{s}'",
    ),
    sit(
        "mode-off",
        "UPDATE server_mcp_settings SET mode = 'off' WHERE server_id = '{s}'",
        "UPDATE server_mcp_settings SET mode = 'read' WHERE server_id = '{s}'",
    ),
    sit(
        "mode-full-active",
        "UPDATE server_mcp_settings SET mode = 'full', full_until = now() + interval '1 hour' WHERE server_id = '{s}'",
        "UPDATE server_mcp_settings SET mode = 'read', full_until = NULL WHERE server_id = '{s}'",
    ),
    sit(
        "mode-full-expired",
        "UPDATE server_mcp_settings SET mode = 'full', full_until = now() - interval '1 hour' WHERE server_id = '{s}'",
        "UPDATE server_mcp_settings SET mode = 'read', full_until = NULL WHERE server_id = '{s}'",
    ),
    sit(
        "no-settings-row",
        "DELETE FROM server_mcp_settings WHERE server_id = '{s}'",
        "INSERT INTO server_mcp_settings (server_id, mode, roots) VALUES ('{s}', 'read', '[\"/var/log\"]'::jsonb) ON CONFLICT (server_id) DO NOTHING",
    ),
    sit(
        "roots-empty",
        "UPDATE server_mcp_settings SET roots = '[]'::jsonb WHERE server_id = '{s}'",
        "UPDATE server_mcp_settings SET roots = '[\"/var/log\"]'::jsonb WHERE server_id = '{s}'",
    ),
    sit(
        "admin-deleted",
        "UPDATE app_users SET deleted_at = now() WHERE id = '{admin}'",
        "UPDATE app_users SET deleted_at = NULL WHERE id = '{admin}'",
    ),
    sit(
        "admin-blocked",
        "UPDATE app_users SET blocked_at = now() WHERE id = '{admin}'",
        "UPDATE app_users SET blocked_at = NULL WHERE id = '{admin}'",
    ),
    sit(
        "admin-platform-paused",
        "UPDATE app_users SET platform_paused = TRUE WHERE id = '{admin}'",
        "UPDATE app_users SET platform_paused = FALSE WHERE id = '{admin}'",
    ),
    sit(
        "admin-member-removed",
        "DELETE FROM cluster_members WHERE cluster_id = '{c}' AND user_id = '{admin}'",
        "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{c}', '{admin}', 'Admin') ON CONFLICT DO NOTHING",
    ),
    sit(
        "admin-role-viewer",
        "UPDATE cluster_members SET role = 'Viewer' WHERE cluster_id = '{c}' AND user_id = '{admin}'",
        "UPDATE cluster_members SET role = 'Admin' WHERE cluster_id = '{c}' AND user_id = '{admin}'",
    ),
    sit(
        "owner-deleted",
        "UPDATE app_users SET deleted_at = now() WHERE id = '{owner}'",
        "UPDATE app_users SET deleted_at = NULL WHERE id = '{owner}'",
    ),
    sit(
        "cluster-changed-hands",
        "UPDATE clusters SET owner_id = '{admin}' WHERE id = '{c}'",
        "UPDATE clusters SET owner_id = '{owner}' WHERE id = '{c}'",
    ),
    sit(
        "grants-awaiting-approval",
        "UPDATE mcp_token_grants SET requires_approval = TRUE",
        "UPDATE mcp_token_grants SET requires_approval = FALSE",
    ),
    sit(
        "licence-none",
        "CREATE TEMP TABLE qa_sla_x AS SELECT * FROM server_license_assignments WHERE server_id = '{s}'; \
         DELETE FROM server_license_assignments WHERE server_id = '{s}'",
        "INSERT INTO server_license_assignments SELECT * FROM qa_sla_x; DROP TABLE qa_sla_x",
    ),
    sit(
        "licence-360",
        "UPDATE licenses SET level = 'Level360'",
        "UPDATE licenses SET level = 'Total'",
    ),
    sit(
        "licences-table-missing",
        "ALTER TABLE licenses RENAME TO qa_licenses_gone",
        "ALTER TABLE qa_licenses_gone RENAME TO licenses",
    ),
    sit(
        "tokens-table-missing",
        "ALTER TABLE mcp_tokens RENAME TO qa_tokens_gone",
        "ALTER TABLE qa_tokens_gone RENAME TO mcp_tokens",
    ),
    sit(
        "grants-table-missing",
        "ALTER TABLE mcp_token_grants RENAME TO qa_grants_gone",
        "ALTER TABLE qa_grants_gone RENAME TO mcp_token_grants",
    ),
    sit(
        "settings-table-missing",
        "ALTER TABLE server_mcp_settings RENAME TO qa_settings_gone",
        "ALTER TABLE qa_settings_gone RENAME TO server_mcp_settings",
    ),
    sit(
        "settings-column-missing",
        "ALTER TABLE server_mcp_settings RENAME COLUMN roots TO qa_roots",
        "ALTER TABLE server_mcp_settings RENAME COLUMN qa_roots TO roots",
    ),
    sit(
        "audit-table-missing",
        "ALTER TABLE audit_log RENAME TO qa_audit_gone",
        "ALTER TABLE qa_audit_gone RENAME TO audit_log",
    ),
    sit(
        "audit-column-missing",
        "ALTER TABLE audit_log RENAME COLUMN metadata TO qa_meta",
        "ALTER TABLE audit_log RENAME COLUMN qa_meta TO metadata",
    ),
    sit(
        "members-table-missing",
        "ALTER TABLE cluster_members RENAME TO qa_cm_gone",
        "ALTER TABLE qa_cm_gone RENAME TO cluster_members",
    ),
    sit(
        "servers-column-missing",
        "ALTER TABLE servers RENAME COLUMN agent_capabilities TO qa_caps",
        "ALTER TABLE servers RENAME COLUMN qa_caps TO agent_capabilities",
    ),
    // LAST: nothing puts a deleted server back
    sit("server-deleted", "DELETE FROM servers WHERE id = '{s}'", ""),
];

/// What the probe puts back after a request that wrote (errors ignored: a situation may have renamed a table).
const RESTORE: &[&str] = &[
    "DELETE FROM mcp_token_grants",
    "DELETE FROM mcp_tokens",
    "INSERT INTO mcp_tokens SELECT * FROM qa_tok",
    "INSERT INTO mcp_token_grants SELECT * FROM qa_grants",
    "DELETE FROM server_mcp_settings",
    "INSERT INTO server_mcp_settings SELECT * FROM qa_ms",
    "DELETE FROM audit_log WHERE action LIKE 'Mcp%'",
];

struct Names(Vec<(String, String)>);

impl Names {
    fn show(&self, text: &str) -> String {
        let mut shown = text.to_string();
        for (uuid, name) in &self.0 {
            shown = shown.replace(uuid, &format!("<{name}>"));
        }
        shown
    }
}

fn looks_like_uuid(text: &str) -> bool {
    text.len() == 36
        && text.chars().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

fn looks_like_timestamp(text: &str) -> bool {
    text.len() >= 20
        && text.as_bytes()[4] == b'-'
        && text.as_bytes()[10] == b'T'
        && (text.ends_with('Z') || text.contains('+'))
}

/// A JSON value as one line: ids by name, instants and the plain token and its prefix by a word, `durationMs` removed (a measurement).
fn normal(value: &Value, names: &Names) -> String {
    fn walk(value: &Value, key: &str, names: &Names) -> Value {
        match value {
            Value::String(text) => {
                if key == "prefix" || key == "token" || text.starts_with("vzm_") {
                    Value::String(format!("<{key}>"))
                } else if key == "lastUsedIp" {
                    // (an address the test harness hands out in turn: that there is one is what the line says)
                    Value::String("<ip>".to_string())
                } else if looks_like_timestamp(text) {
                    Value::String("<ts>".to_string())
                } else if looks_like_uuid(text) {
                    let shown = names.show(text);
                    Value::String(if shown == *text {
                        "<uuid>".to_string()
                    } else {
                        shown
                    })
                } else {
                    Value::String(names.show(text))
                }
            }
            // (the servers of a token are listed by server id, which a run makes up: put in the order of what is said of them)
            Value::Array(items) if key == "servers" => {
                let mut said: Vec<Value> = items.iter().map(|v| walk(v, key, names)).collect();
                said.sort_by_key(|v| v.to_string());
                Value::Array(said)
            }
            Value::Array(items) => {
                Value::Array(items.iter().map(|v| walk(v, key, names)).collect())
            }
            Value::Object(map) => Value::Object(
                map.iter()
                    .filter(|(k, _)| k.as_str() != "durationMs")
                    .map(|(k, v)| (k.clone(), walk(v, k, names)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }
    walk(value, "", names).to_string()
}

fn expand(template: &str, subs: &[(&str, &str)]) -> String {
    let mut out = template.to_string();
    for (key, value) in subs {
        out = out.replace(&format!("{{{key}}}"), value);
    }
    out
}

fn answer(status: u16, body: &str, names: &Names) -> String {
    let shown = match serde_json::from_str::<Value>(body) {
        Ok(value) => normal(&value, names),
        Err(_) => format!("text {:?}", &body[..body.len().min(80)]),
    };
    format!("{status} {}", &shown[..shown.len().min(700)])
}

struct Plain {
    label: &'static str,
    plain: String,
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw3_the_mcp_module_answers_the_same_before_and_after_its_statements_moved_behind_the_port()
 {
    let mut out = String::new();
    let mut requests = 0usize;
    for situation in SITUATIONS {
        let (lines, n) = situation_lines(situation).await;
        out.push_str(&lines);
        requests += n;
    }
    let out = scrub(&out);
    eprintln!(
        "qa sraw3 xdiff: {requests} requests, {} lines",
        out.lines().count()
    );
    if let Ok(path) = std::env::var("QA_SRAW3_OUT") {
        std::fs::write(&path, &out).expect("write the transcript");
        return;
    }
    // The committed transcript is the one of the code BEFORE S-RAW-3 (`0becb14c`): a line that differs is a line this slice owns.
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

/// What nothing about a run decides: an id nobody named (a minted token, a row) is `<uuid>`, a SHA-256 (of a listing that names ids) is
/// `<sha256>`. The instants and the measured durations are removed where the lines are built.
fn scrub(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 36 <= bytes.len()
            && text.is_char_boundary(i)
            && text.is_char_boundary(i + 36)
            && looks_like_uuid(&text[i..i + 36])
        {
            out.push_str("<uuid>");
            i += 36;
            continue;
        }
        if i + 64 <= bytes.len()
            && bytes[i..i + 64].iter().all(u8::is_ascii_hexdigit)
            && (i == 0 || !bytes[i - 1].is_ascii_hexdigit())
            && (i + 64 == bytes.len() || !bytes[i + 64].is_ascii_hexdigit())
        {
            out.push_str("<sha256>");
            i += 64;
            continue;
        }
        let ch = text[i..].chars().next().expect("a char");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// The lines of ONE situation, on a world (a database and an app) of its own: the coalescer of denied calls (one row a minute per
/// token) is per app, so a situation's rows do not depend on how long the situations before it took.
async fn situation_lines(situation: &Situation) -> (String, usize) {
    let world = World::create_with(&[
        ("MCP_ENABLED", "1"),
        ("MCP_CALLS_PER_MIN", "100000"),
        ("MCP_INVALID_TOKENS_PER_MIN", "100000"),
        ("MCP_BRAKED_LOOKUPS_PER_SEC", "100000"),
        ("MCP_READ_BYTES_PER_HOUR", "1000000000"),
    ])
    .await;
    let probe = &world.client;
    let state = Arc::clone(&world.app.state);
    let (c, oc) = (world.cluster.to_string(), world.other_cluster.to_string());
    let (s, os) = (world.server.to_string(), world.other_server.to_string());
    let users: Vec<(&str, &SeedUser)> = vec![
        ("owner", &world.owner),
        ("admin", &world.admin),
        ("viewer", &world.viewer),
        ("platform-admin", &world.platform_admin),
        ("grant-holder", &world.grant_holder),
        ("other-owner", &world.other_owner),
    ];
    let unknown_server = Uuid::new_v4().to_string();
    let unknown_token_id = Uuid::new_v4().to_string();
    let owner = world.owner.id.to_string();
    let admin = world.admin.id.to_string();

    // the tokens: made with the application's own generator, stored by the probe (nothing of `mcp::repo` is used)
    struct Seed {
        label: &'static str,
        user: Uuid,
        cluster: Uuid,
        interval: &'static str,
        revoked: bool,
        grants: Vec<Uuid>,
    }
    let seeds = vec![
        Seed {
            label: "live",
            user: world.admin.id,
            cluster: world.cluster,
            interval: "1 hour",
            revoked: false,
            grants: vec![world.server],
        },
        Seed {
            label: "owners",
            user: world.owner.id,
            cluster: world.cluster,
            interval: "1 hour",
            revoked: false,
            grants: vec![world.server],
        },
        Seed {
            label: "viewers",
            user: world.viewer.id,
            cluster: world.cluster,
            interval: "1 hour",
            revoked: false,
            grants: vec![world.server],
        },
        Seed {
            label: "platform-admins",
            user: world.platform_admin.id,
            cluster: world.cluster,
            interval: "1 hour",
            revoked: false,
            grants: vec![world.server],
        },
        Seed {
            label: "grant-holders",
            user: world.grant_holder.id,
            cluster: world.cluster,
            interval: "1 hour",
            revoked: false,
            grants: vec![world.server],
        },
        Seed {
            label: "no-grant",
            user: world.admin.id,
            cluster: world.cluster,
            interval: "1 hour",
            revoked: false,
            grants: vec![],
        },
        Seed {
            label: "revoked",
            user: world.admin.id,
            cluster: world.cluster,
            interval: "1 hour",
            revoked: true,
            grants: vec![world.server],
        },
        Seed {
            label: "expired",
            user: world.admin.id,
            cluster: world.cluster,
            interval: "-1 hour",
            revoked: false,
            grants: vec![world.server],
        },
        Seed {
            label: "other-cluster",
            user: world.other_owner.id,
            cluster: world.other_cluster,
            interval: "1 hour",
            revoked: false,
            grants: vec![world.other_server],
        },
        Seed {
            label: "cross-grant",
            user: world.admin.id,
            cluster: world.cluster,
            interval: "1 hour",
            revoked: false,
            grants: vec![world.server, world.other_server],
        },
    ];
    let mut tokens: Vec<Plain> = Vec::new();
    let mut names: Vec<(String, String)> = vec![
        (c.clone(), "cluster".into()),
        (oc.clone(), "other-cluster".into()),
        (s.clone(), "server".into()),
        (os.clone(), "other-server".into()),
        (unknown_server.clone(), "unknown-server".into()),
        (unknown_token_id.clone(), "unknown-token".into()),
    ];
    for (label, user) in &users {
        names.push((user.id.to_string(), format!("user-{label}")));
    }
    for seed in &seeds {
        let generated = token::generate().expect("a token");
        let id = Uuid::new_v4();
        let revoked = if seed.revoked { "now()" } else { "NULL" };
        probe
            .execute(
                &format!(
                    "INSERT INTO mcp_tokens (id, cluster_id, created_by, name, token_prefix, token_hash, expires_at, revoked_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, now() + interval '{}', {revoked})",
                    seed.interval
                ),
                &[
                    &id,
                    &seed.cluster,
                    &seed.user,
                    &format!("xd-{}", seed.label),
                    &generated.prefix,
                    &generated.hash.as_slice(),
                ],
            )
            .await
            .expect("seed the token");
        for server in &seed.grants {
            probe
                .execute(
                    "INSERT INTO mcp_token_grants (token_id, server_id, level, requires_approval) VALUES ($1, $2, 'read', FALSE)",
                    &[&id, server],
                )
                .await
                .expect("seed the grant");
        }
        names.push((id.to_string(), format!("token-{}", seed.label)));
        tokens.push(Plain {
            label: seed.label,
            plain: generated.expose().to_string(),
        });
    }
    let unknown_plain = token::generate().expect("a token").expose().to_string();
    tokens.push(Plain {
        label: "unknown",
        plain: unknown_plain,
    });
    let live_id = names
        .iter()
        .find(|(_, n)| n == "token-live")
        .map(|(u, _)| u.clone())
        .unwrap();
    let revoked_id = names
        .iter()
        .find(|(_, n)| n == "token-revoked")
        .map(|(u, _)| u.clone())
        .unwrap();
    let other_token_id = names
        .iter()
        .find(|(_, n)| n == "token-other-cluster")
        .map(|(u, _)| u.clone())
        .unwrap();
    let names = Names(names);

    probe
        .batch_execute(
            "CREATE TEMP TABLE qa_tok AS SELECT * FROM mcp_tokens; \
             CREATE TEMP TABLE qa_grants AS SELECT * FROM mcp_token_grants; \
             CREATE TEMP TABLE qa_ms AS SELECT * FROM server_mcp_settings",
        )
        .await
        .expect("save the module's tables");
    let restore = || async {
        for statement in RESTORE {
            let _ = probe.batch_execute(statement).await;
        }
    };
    let audit_rows = || async {
        // (the table may be missing in a situation: then the line says so)
        match probe
            .query(
                "SELECT actor_type, action, resource_type, COALESCE(resource_id::text, '-'), COALESCE(ip, '-'), metadata::text \
                   FROM audit_log WHERE action LIKE 'Mcp%' ORDER BY action, metadata::text, actor_type",
                &[],
            )
            .await
        {
            Ok(rows) => rows
                .iter()
                .map(|row| {
                    let metadata: String = row.get(5);
                    let metadata = serde_json::from_str::<Value>(&metadata)
                        .map(|v| normal(&v, &names))
                        .unwrap_or_else(|_| "unparsable".to_string());
                    format!(
                        "{} {} {} {} ip={} {}",
                        row.get::<_, String>(0),
                        row.get::<_, String>(1),
                        row.get::<_, String>(2),
                        names.show(&row.get::<_, String>(3)),
                        if row.get::<_, String>(4) == "-" { "-" } else { "<ip>" },
                        metadata
                    )
                })
                .collect::<Vec<_>>(),
            Err(_) => vec!["(the audit table cannot be read)".to_string()],
        }
    };
    let counts = || async {
        let one = |sql: &'static str| async move {
            match probe.query_one(sql, &[]).await {
                Ok(row) => row.get::<_, i64>(0).to_string(),
                Err(_) => "n/a".to_string(),
            }
        };
        format!(
            "tokens={} revoked={} grants={} audit={}",
            one("SELECT count(*) FROM mcp_tokens").await,
            one("SELECT count(*) FROM mcp_tokens WHERE revoked_at IS NOT NULL").await,
            one("SELECT count(*) FROM mcp_token_grants").await,
            one("SELECT count(*) FROM audit_log WHERE action LIKE 'Mcp%'").await,
        )
    };
    let settings_line = || async {
        match probe
            .query_opt(
                "SELECT mode, roots::text, (full_until IS NOT NULL) FROM server_mcp_settings WHERE server_id = $1",
                &[&world.server],
            )
            .await
        {
            Ok(Some(row)) => format!(
                "settings mode={} roots={} boxed={}",
                row.get::<_, String>(0),
                row.get::<_, String>(1),
                row.get::<_, bool>(2)
            ),
            Ok(None) => "settings none".to_string(),
            Err(_) => "settings n/a".to_string(),
        }
    };

    let sql_subs = [
        ("c", c.as_str()),
        ("s", s.as_str()),
        ("owner", owner.as_str()),
        ("admin", admin.as_str()),
    ];
    let mut out = String::new();
    let mut requests = 0usize;

    {
        if !situation.set.is_empty() {
            probe
                .batch_execute(&expand(situation.set, &sql_subs))
                .await
                .unwrap_or_else(|e| panic!("{}: {e}", situation.label));
        }
        let label = situation.label;

        // 1. the decision of a call
        for token in &tokens {
            for (server_label, server) in [
                ("server", world.server),
                ("other-server", world.other_server),
                ("no-server", Uuid::new_v4()),
            ] {
                requests += 1;
                let decided =
                    authz::authorize_call(&state, Some(&token.plain), server, FS_READ, None).await;
                let line = match decided {
                    Ok(granted) => names.show(&format!("{granted:?}")),
                    Err(denial) => format!("{denial:?}"),
                };
                let _ = writeln!(
                    out,
                    "{label} | authorize {} {server_label} | {line}",
                    token.label
                );
            }
        }
        // (the use of a token is recorded: the row says when and from where; the line says whether)
        let used = match probe
            .query_one(
                "SELECT count(*) FILTER (WHERE last_used_at IS NOT NULL), count(*) FILTER (WHERE last_used_ip IS NOT NULL) FROM mcp_tokens",
                &[],
            )
            .await
        {
            Ok(row) => format!("{} {}", row.get::<_, i64>(0), row.get::<_, i64>(1)),
            Err(_) => "n/a".to_string(),
        };
        let _ = writeln!(out, "{label} | tokens used | {used}");
        restore().await;

        // 2. the endpoint, with the audit rows it writes
        for token in tokens
            .iter()
            .filter(|t| matches!(t.label, "live" | "revoked" | "viewers" | "other-cluster"))
        {
            let calls: Vec<(&str, Value)> = vec![
                (
                    "initialize",
                    serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"xd","version":"1"}}}),
                ),
                (
                    "tools/list",
                    serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
                ),
                (
                    "list_servers",
                    serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_servers","arguments":{}}}),
                ),
                (
                    "read_file",
                    serde_json::json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_file","arguments":{"server_id": world.server, "path":"/var/log/app.log"}}}),
                ),
                (
                    "read_file-other-server",
                    serde_json::json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_file","arguments":{"server_id": world.other_server, "path":"/var/log/app.log"}}}),
                ),
            ];
            for (call, body) in calls {
                requests += 1;
                let response = world
                    .app
                    .fetch(
                        TestRequest::new("POST", "/mcp")
                            .bearer(&token.plain)
                            .client_ip(&crate::http_harness::next_client_ip())
                            .json_body(&body.to_string()),
                    )
                    .await;
                let _ = writeln!(
                    out,
                    "{label} | mcp {call} | {} | {}",
                    token.label,
                    answer(response.status.as_u16(), &response.text(), &names)
                );
                for row in audit_rows().await {
                    let _ = writeln!(out, "{label} | mcp {call} | {} | audit {row}", token.label);
                }
                restore().await;
            }
        }

        // 3. the administration
        type Route = (&'static str, &'static str, String, Option<String>, bool);
        let routes: Vec<Route> = vec![
            (
                "list",
                "GET",
                format!("/api/clusters/{c}/mcp/tokens"),
                None,
                false,
            ),
            (
                "mint",
                "POST",
                format!("/api/clusters/{c}/mcp/tokens"),
                Some(format!(r#"{{"name":"xd-mint","serverIds":["{s}"]}}"#)),
                true,
            ),
            (
                "mint-ttl",
                "POST",
                format!("/api/clusters/{c}/mcp/tokens"),
                Some(format!(
                    r#"{{"name":"xd-mint","serverIds":["{s}"],"expiresInSeconds":120}}"#
                )),
                true,
            ),
            (
                "mint-bad-name",
                "POST",
                format!("/api/clusters/{c}/mcp/tokens"),
                Some(format!(r#"{{"name":"","serverIds":["{s}"]}}"#)),
                true,
            ),
            (
                "mint-other-server",
                "POST",
                format!("/api/clusters/{c}/mcp/tokens"),
                Some(format!(
                    r#"{{"name":"xd-mint","serverIds":["{s}","{os}"]}}"#
                )),
                true,
            ),
            (
                "mint-unknown-server",
                "POST",
                format!("/api/clusters/{c}/mcp/tokens"),
                Some(format!(
                    r#"{{"name":"xd-mint","serverIds":["{unknown_server}"]}}"#
                )),
                true,
            ),
            (
                "mint-level-full",
                "POST",
                format!("/api/clusters/{c}/mcp/tokens"),
                Some(format!(
                    r#"{{"name":"xd-mint","serverIds":["{s}"],"level":"full"}}"#
                )),
                true,
            ),
            (
                "revoke",
                "DELETE",
                format!("/api/clusters/{c}/mcp/tokens/{live_id}"),
                None,
                true,
            ),
            (
                "revoke-again",
                "DELETE",
                format!("/api/clusters/{c}/mcp/tokens/{revoked_id}"),
                None,
                true,
            ),
            (
                "revoke-unknown",
                "DELETE",
                format!("/api/clusters/{c}/mcp/tokens/{unknown_token_id}"),
                None,
                true,
            ),
            (
                "revoke-other-clusters",
                "DELETE",
                format!("/api/clusters/{c}/mcp/tokens/{other_token_id}"),
                None,
                true,
            ),
            (
                "revoke-all",
                "POST",
                format!("/api/clusters/{c}/mcp/revoke-all"),
                None,
                true,
            ),
            (
                "settings",
                "GET",
                format!("/api/clusters/{c}/servers/{s}/mcp"),
                None,
                false,
            ),
            (
                "settings-other-clusters-server",
                "GET",
                format!("/api/clusters/{c}/servers/{os}/mcp"),
                None,
                false,
            ),
            (
                "put-read",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}/mcp"),
                Some(r#"{"mode":"read"}"#.to_string()),
                true,
            ),
            (
                "put-off",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}/mcp"),
                Some(r#"{"mode":"off"}"#.to_string()),
                true,
            ),
            (
                "put-roots",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}/mcp"),
                Some(r#"{"mode":"read","roots":["/var/log","/srv/data"]}"#.to_string()),
                true,
            ),
            (
                "put-roots-same",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}/mcp"),
                Some(r#"{"mode":"read","roots":["/var/log"]}"#.to_string()),
                true,
            ),
            (
                "put-roots-narrower",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}/mcp"),
                Some(r#"{"mode":"read","roots":[]}"#.to_string()),
                true,
            ),
            (
                "put-full-unconfirmed",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}/mcp"),
                Some(r#"{"mode":"full"}"#.to_string()),
                true,
            ),
            (
                "put-full",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}/mcp"),
                Some(
                    r#"{"mode":"full","confirmServerName":"web-01","fullForMinutes":30}"#
                        .to_string(),
                ),
                true,
            ),
            (
                "put-bad-mode",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}/mcp"),
                Some(r#"{"mode":"write"}"#.to_string()),
                true,
            ),
            (
                "put-unknown-server",
                "PUT",
                format!("/api/clusters/{c}/servers/{unknown_server}/mcp"),
                Some(r#"{"mode":"read"}"#.to_string()),
                true,
            ),
            (
                "probe",
                "GET",
                format!("/api/clusters/{c}/servers/{s}/mcp/probe"),
                None,
                false,
            ),
        ];
        for (route, method, path, body, writes) in &routes {
            for (caller, user) in [("anonymous", None)]
                .into_iter()
                .chain(users.iter().map(|(l, u)| (*l, Some(*u))))
            {
                requests += 1;
                let mut request = TestRequest::new(method, path)
                    .client_ip(&crate::http_harness::next_client_ip());
                if let Some(user) = user {
                    let spec = user.token_spec();
                    let token =
                        world
                            .app
                            .stub
                            .mint(&if user.is_admin { spec.admin() } else { spec });
                    request = request.bearer_fresh(&token);
                }
                if let Some(body) = body {
                    request = request.json_body(body);
                }
                let response = world.app.fetch(request).await;
                let retry = response.header("retry-after").unwrap_or("-").to_string();
                let _ = writeln!(
                    out,
                    "{label} | rest {route} | {caller} | {} retry-after={retry}",
                    answer(response.status.as_u16(), &response.text(), &names)
                );
                if *writes {
                    let _ = writeln!(
                        out,
                        "{label} | rest {route} | {caller} | state {} | {}",
                        counts().await,
                        settings_line().await
                    );
                    for row in audit_rows().await {
                        let _ = writeln!(out, "{label} | rest {route} | {caller} | audit {row}");
                    }
                    restore().await;
                }
            }
        }

        // 4. the gauge of the calls whose end was never recorded
        let _ = probe
            .execute(
                "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, metadata, created_at) \
                 SELECT $1, 'McpToken', $2, 'McpCall', 'Server', jsonb_build_object('status', 'started'), NOW() - interval '10 minutes' \
                 FROM generate_series(1, 3)",
                &[&world.cluster, &world.admin.id],
            )
            .await;
        let before = state.metrics.mcp.unfinished_read_errors();
        crate::mcp::read_unfinished_gauge(&state, Duration::from_secs(5)).await;
        let _ = writeln!(
            out,
            "{label} | gauge | rows={} new-errors={}",
            state.metrics.mcp.unfinished_rows(),
            state.metrics.mcp.unfinished_read_errors() - before
        );
        let _ = probe
            .batch_execute("DELETE FROM audit_log WHERE action = 'McpCall'")
            .await;
    }
    (out, requests)
}
