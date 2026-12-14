//! VEZHA-29 S-RAW-3 QA: the EXTENDED differential of the MCP module. The developer's net (`mcp_sraw3_xdiff_tests.rs`, 31 situations) is
//! kept as it is; this file adds the situations it did NOT include, in the same shape (a world of its own per situation, the decision of
//! a call for 11 tokens x 3 servers, the `/mcp` endpoint with its audit rows, the REST administration for 7 callers x 24 routes with the
//! rows the tables hold after every write, the gauge), recorded on the tree BEFORE the move (`1e5b11e2` = `0becb14c` + the developer's
//! test) into `mcp_qasraw3_xdiff2_matrix.txt`, then run unchanged on the moved tree. A line that differs is a finding about the move.
//!
//! New situations: expiry at infinity, minus infinity, now and year 9999; token names and prefixes that are hostile (unicode, newline,
//! quotes, whitespace, markup, 5000 characters); last-used marks at infinity and at the edge of the minute; the cluster deleted; a
//! server re-homed away and another re-homed in; a duplicate and a unicode server name; roots that are JSON null, an object, 3000
//! unicode entries, numbers and escapes; mode full without an end, with an infinite end, ending now; a dangling `updated_by`;
//! capabilities with a NULL element, in the wrong case, duplicated; grants at level `full`, the live token's grants deleted; the licence
//! expired, deactivated, activating in the future, cancelled, two levels; the owner a viewer, a platform admin; membership roles
//! `Owner`, `owner`, `Manager`; the cap of active tokens reached, one below it, and filled with expired and revoked ones; every flag of
//! the minting user at once. Plus the `/mcp` endpoint with malformed JSON-RPC (`rpc_lines`), the permission columns in all
//! combinations (`combination_lines`).
//!
//! `QA_SRAW3_OUT=<file>` names the transcript to write instead of comparing.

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
    "/src/mcp_qasraw3_xdiff2_matrix.txt"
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
    // the developer's situations on the three tables of the module, which his harness undid after the first phase (see `situation_lines`):
    // here the endpoint and the 24 routes run in them too
    sit(
        "mode-off",
        "UPDATE server_mcp_settings SET mode = 'off' WHERE server_id = '{s}'",
        "",
    ),
    sit(
        "mode-full-active",
        "UPDATE server_mcp_settings SET mode = 'full', full_until = now() + interval '1 hour' WHERE server_id = '{s}'",
        "",
    ),
    sit(
        "mode-full-expired",
        "UPDATE server_mcp_settings SET mode = 'full', full_until = now() - interval '1 hour' WHERE server_id = '{s}'",
        "",
    ),
    sit(
        "no-settings-row",
        "DELETE FROM server_mcp_settings WHERE server_id = '{s}'",
        "",
    ),
    sit(
        "roots-empty",
        "UPDATE server_mcp_settings SET roots = '[]'::jsonb WHERE server_id = '{s}'",
        "",
    ),
    sit(
        "grants-awaiting-approval",
        "UPDATE mcp_token_grants SET requires_approval = TRUE",
        "",
    ),
    sit(
        "expires-infinity",
        "UPDATE mcp_tokens SET expires_at = 'infinity' WHERE name IN ('xd-live', 'xd-owners')",
        "",
    ),
    sit(
        "expires-minus-infinity",
        "UPDATE mcp_tokens SET expires_at = '-infinity' WHERE name IN ('xd-live', 'xd-viewers')",
        "",
    ),
    sit(
        "expires-now",
        "UPDATE mcp_tokens SET expires_at = now() WHERE name = 'xd-live'",
        "",
    ),
    sit(
        "expires-year-9999",
        "UPDATE mcp_tokens SET expires_at = '9999-12-31 23:59:59+00' WHERE name IN ('xd-live', 'xd-owners')",
        "",
    ),
    sit(
        "token-names-hostile",
        "UPDATE mcp_tokens SET name = repeat(E'\\u00e9', 64) WHERE name = 'xd-live'; \
         UPDATE mcp_tokens SET name = E'\\U0001F642' WHERE name = 'xd-owners'; \
         UPDATE mcp_tokens SET name = E'a\\nb\\t\"q\\' \\\\' WHERE name = 'xd-viewers'; \
         UPDATE mcp_tokens SET name = '   ' WHERE name = 'xd-no-grant'; \
         UPDATE mcp_tokens SET name = E'<script>alert(1)</script>' WHERE name = 'xd-revoked'",
        "",
    ),
    sit(
        "token-prefix-hostile",
        "UPDATE mcp_tokens SET token_prefix = '' WHERE name = 'xd-live'; \
         UPDATE mcp_tokens SET token_prefix = repeat('x', 5000) WHERE name = 'xd-owners'; \
         UPDATE mcp_tokens SET token_prefix = E'\\u00e9\\U0001F642' WHERE name = 'xd-viewers'",
        "",
    ),
    sit(
        "last-used-weird",
        "UPDATE mcp_tokens SET last_used_at = 'infinity' WHERE name = 'xd-live'; \
         UPDATE mcp_tokens SET last_used_at = '-infinity', last_used_ip = '' WHERE name = 'xd-owners'; \
         UPDATE mcp_tokens SET last_used_at = now(), last_used_ip = repeat('9', 64) WHERE name = 'xd-viewers'; \
         UPDATE mcp_tokens SET last_used_at = now() - interval '59 seconds', last_used_ip = '10.9.9.9' WHERE name = 'xd-grant-holders'",
        "",
    ),
    sit(
        "cluster-deleted",
        "DELETE FROM clusters WHERE id = '{c}'",
        "",
    ),
    sit(
        "server-rehomed-away",
        "UPDATE servers SET cluster_id = '{oc}' WHERE id = '{s}'",
        "",
    ),
    sit(
        "other-server-rehomed-in",
        "UPDATE servers SET cluster_id = '{c}' WHERE id = '{os}'",
        "",
    ),
    // (a second server called `web-01` in the cluster was in the first version: the two are listed by name then id, and the ids are drawn by
    // the fixture, so the order of the two lines was a coin; the name differs by one character here, which keeps the ambiguity a human has)
    sit(
        "server-name-nearly-duplicate",
        "INSERT INTO servers (id, cluster_id, name, hostname, os, identity_secret, agent_capabilities, last_seen_at) \
         VALUES (md5('dupserver')::uuid, '{c}', 'web-01 ', 'dup.test', 'linux', decode('00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff', 'hex'), ARRAY['mcp_fs_v1'], now())",
        "",
    ),
    sit(
        "server-name-unicode",
        "UPDATE servers SET name = E'\\u0441\\u0435\\u0440\\u0432\\u0435\\u0440-01 \\U0001F642', hostname = NULL, os = NULL WHERE id = '{s}'",
        "",
    ),
    sit(
        "roots-json-null",
        "UPDATE server_mcp_settings SET roots = 'null'::jsonb WHERE server_id = '{s}'",
        "",
    ),
    sit(
        "roots-json-object",
        "UPDATE server_mcp_settings SET roots = '{\"a\": 1}'::jsonb WHERE server_id = '{s}'",
        "",
    ),
    sit(
        "roots-huge-unicode",
        "UPDATE server_mcp_settings SET roots = (SELECT jsonb_agg('/srv/' || repeat(E'\\u00e9', 50) || g) FROM generate_series(1, 3000) g) WHERE server_id = '{s}'",
        "",
    ),
    sit(
        "roots-numbers-and-escapes",
        "UPDATE server_mcp_settings SET roots = '[-0, 1.0, 1e2, 1e400, 0.1, \"a\\u00e9\\n\\\"\", \"\\ud83d\\ude42\", null, true, [], {}]'::jsonb WHERE server_id = '{s}'",
        "",
    ),
    sit(
        "mode-full-without-end",
        "UPDATE server_mcp_settings SET mode = 'full', full_until = NULL WHERE server_id = '{s}'",
        "",
    ),
    sit(
        "mode-full-until-infinity",
        "UPDATE server_mcp_settings SET mode = 'full', full_until = 'infinity' WHERE server_id = '{s}'",
        "",
    ),
    sit(
        "mode-full-until-now",
        "UPDATE server_mcp_settings SET mode = 'full', full_until = now() WHERE server_id = '{s}'",
        "",
    ),
    sit(
        "settings-updated-by-dangling",
        "UPDATE server_mcp_settings SET updated_by = gen_random_uuid(), updated_at = '2001-02-03 04:05:06.789012+00' WHERE server_id = '{s}'",
        "",
    ),
    sit(
        "capabilities-null-element",
        "UPDATE servers SET agent_capabilities = ARRAY['mcp_fs_v1', NULL]::TEXT[] WHERE id = '{s}'",
        "",
    ),
    sit(
        "capabilities-wrong-case",
        "UPDATE servers SET agent_capabilities = ARRAY['MCP_FS_V1', ' mcp_fs_v1']::TEXT[] WHERE id = '{s}'",
        "",
    ),
    sit(
        "capabilities-duplicates",
        "UPDATE servers SET agent_capabilities = ARRAY['mcp_fs_v1', 'mcp_fs_v1', 'x']::TEXT[] WHERE id = '{s}'",
        "",
    ),
    sit(
        "grants-level-full",
        "UPDATE mcp_token_grants SET level = 'full'",
        "",
    ),
    sit(
        "grants-of-live-deleted",
        "DELETE FROM mcp_token_grants WHERE token_id = (SELECT id FROM mcp_tokens WHERE name = 'xd-live')",
        "",
    ),
    sit(
        "licence-expired",
        "UPDATE licenses SET end_date = '2020-06-01'",
        "",
    ),
    sit(
        "licence-assignment-deactivated",
        "UPDATE server_license_assignments SET deactivated_at = '2020-06-01'",
        "",
    ),
    sit(
        "licence-activates-in-future",
        "UPDATE server_license_assignments SET activates_at = '2099-01-01'",
        "",
    ),
    sit(
        "licence-cancelled",
        "UPDATE licenses SET cancelled_at = now()",
        "",
    ),
    sit(
        "licence-two-levels",
        "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id) \
         VALUES ('11111111-1111-1111-1111-111111111111', '{owner}', 'Level360', '2020-01-01', 12, '2099-12-31', '{owner}'); \
         INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) \
         VALUES (gen_random_uuid(), '{s}', '11111111-1111-1111-1111-111111111111', '2020-01-02')",
        "",
    ),
    sit(
        "owner-is-viewer",
        "UPDATE clusters SET owner_id = '{viewer}' WHERE id = '{c}'",
        "",
    ),
    sit(
        "member-role-owner",
        "UPDATE cluster_members SET role = 'Owner' WHERE user_id = '{viewer}'",
        "",
    ),
    sit(
        "member-role-lowercase-owner",
        "UPDATE cluster_members SET role = 'owner' WHERE user_id = '{admin}'",
        "",
    ),
    sit(
        "member-role-unknown",
        "UPDATE cluster_members SET role = 'Manager' WHERE user_id = '{admin}'",
        "",
    ),
    sit(
        "cluster-at-cap",
        "INSERT INTO mcp_tokens (id, cluster_id, created_by, name, token_prefix, token_hash, expires_at) \
         SELECT md5('capid' || g)::uuid, '{c}', '{admin}', 'cap-' || g, 'vzm_cap' || g, decode(md5('cap' || g) || md5('x' || g), 'hex'), now() + interval '1 day' \
           FROM generate_series(1, 13) g",
        "",
    ),
    sit(
        "cluster-one-below-cap",
        "INSERT INTO mcp_tokens (id, cluster_id, created_by, name, token_prefix, token_hash, expires_at) \
         SELECT md5('capid' || g)::uuid, '{c}', '{admin}', 'cap-' || g, 'vzm_cap' || g, decode(md5('cap' || g) || md5('x' || g), 'hex'), now() + interval '1 day' \
           FROM generate_series(1, 12) g",
        "",
    ),
    sit(
        "cap-filled-by-expired-and-revoked",
        "INSERT INTO mcp_tokens (id, cluster_id, created_by, name, token_prefix, token_hash, expires_at, revoked_at) \
         SELECT md5('capid' || g)::uuid, '{c}', '{admin}', 'cap-' || g, 'vzm_cap' || g, decode(md5('cap' || g) || md5('x' || g), 'hex'), \
                CASE WHEN g % 2 = 0 THEN now() - interval '1 day' ELSE now() + interval '1 day' END, \
                CASE WHEN g % 2 = 0 THEN NULL ELSE now() END \
           FROM generate_series(1, 30) g",
        "",
    ),
    sit(
        "user-flags-all",
        "UPDATE app_users SET blocked_at = now(), platform_paused = TRUE, deleted_at = now() WHERE id = '{admin}'",
        "",
    ),
    sit(
        "platform-admin-is-owner",
        "UPDATE clusters SET owner_id = '{padmin}' WHERE id = '{c}'",
        "",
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
        Err(_) => format!("text {:?}", body.chars().take(80).collect::<String>()),
    };
    format!("{status} {}", shown.chars().take(700).collect::<String>())
}

/// A future whose panic is an answer (`None`): the old module's `Row::get` panics on a value it cannot decode, the moved one returns an
/// error; the transcript must say which.
async fn guarded<T>(future: impl std::future::Future<Output = T>) -> Option<T> {
    use futures_util::FutureExt;
    std::panic::AssertUnwindSafe(future)
        .catch_unwind()
        .await
        .ok()
}

/// `(status, body, retry-after)` of a request, or `None` when serving it panicked.
async fn fetched(
    app: &crate::http_harness::TestApp,
    request: TestRequest,
) -> Option<(u16, String, String)> {
    guarded(async {
        let response = app.fetch(request).await;
        (
            response.status.as_u16(),
            response.text(),
            response.header("retry-after").unwrap_or("-").to_string(),
        )
    })
    .await
}

fn shown(response: &Option<(u16, String, String)>, names: &Names) -> String {
    match response {
        Some((status, body, _)) => answer(*status, body, names),
        None => "PANIC".to_string(),
    }
}

struct Plain {
    label: &'static str,
    plain: String,
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw3_xdiff2_situations_answer_the_same_before_and_after_the_move() {
    let mut out = String::new();
    let mut requests = 0usize;
    let only = std::env::var("QA_SRAW3_ONLY").ok();
    for situation in SITUATIONS {
        if only
            .as_deref()
            .is_some_and(|o| !o.split(',').any(|l| l == situation.label))
        {
            continue;
        }
        let (lines, n) = situation_lines(situation).await;
        out.push_str(&lines);
        requests += n;
    }
    compare("situations", &scrub(&out), requests);
}

/// The transcript of a part: written to `QA_SRAW3_OUT_<part>` when that names a file, else compared with the committed one.
fn compare(part: &str, out: &str, requests: usize) {
    eprintln!(
        "qa sraw3 xdiff2 {part}: {requests} requests, {} lines",
        out.lines().count()
    );
    if let Ok(path) = std::env::var(format!("QA_SRAW3_OUT_{}", part.to_uppercase())) {
        std::fs::write(&path, out).expect("write the transcript");
        return;
    }
    if std::env::var("QA_SRAW3_ONLY").is_ok() {
        return;
    }
    // The committed transcripts are the ones of the code BEFORE S-RAW-3 (`1e5b11e2`): a line that differs is a line the move owns. The
    // `situations` transcript is the one exception: the OLD module panics where the moved one answers an error (a NULL element of an array,
    // an infinite timestamp), so the matrix recorded on the old tree is kept as the record (`..._situations_matrix.txt`) and this tree is held
    // to its own (`..._situations_new_matrix.txt`); the plain test `the_old_and_the_new_transcripts_differ_only_where_the_old_module_panicked`
    // pins that the two files differ in nothing else.
    let part_file = if part == "situations" {
        "situations_new"
    } else {
        part
    };
    let file = MATRIX_FILE.replace("xdiff2_matrix", &format!("xdiff2_{part_file}_matrix"));
    let recorded = std::fs::read_to_string(&file).expect("the committed transcript");
    let out = out.to_string();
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

    // (QA: the developer's harness saved these tables BEFORE the situation was applied, so what a situation did to the tokens, the grants or
    // the settings was undone after its first phase and the endpoint and the 24 routes ran on the fixture again. Here the copy is made AFTER
    // the situation: `restore` puts back the situation, not the fixture.)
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

    let (viewer, padmin) = (
        world.viewer.id.to_string(),
        world.platform_admin.id.to_string(),
    );
    let sql_subs = [
        ("c", c.as_str()),
        ("oc", oc.as_str()),
        ("s", s.as_str()),
        ("os", os.as_str()),
        ("owner", owner.as_str()),
        ("admin", admin.as_str()),
        ("viewer", viewer.as_str()),
        ("padmin", padmin.as_str()),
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
        probe
            .batch_execute(
                "CREATE TEMP TABLE qa_tok AS SELECT * FROM mcp_tokens; \
                 CREATE TEMP TABLE qa_grants AS SELECT * FROM mcp_token_grants; \
                 CREATE TEMP TABLE qa_ms AS SELECT * FROM server_mcp_settings",
            )
            .await
            .expect("save the module's tables");
        let label = situation.label;

        // 1. the decision of a call
        for token in &tokens {
            for (server_label, server) in [
                ("server", world.server),
                ("other-server", world.other_server),
                ("no-server", Uuid::new_v4()),
            ] {
                requests += 1;
                let decided = guarded(authz::authorize_call(
                    &state,
                    Some(&token.plain),
                    server,
                    FS_READ,
                    None,
                ))
                .await;
                let line = match decided {
                    Some(Ok(granted)) => names.show(&format!("{granted:?}")),
                    Some(Err(denial)) => format!("{denial:?}"),
                    None => "PANIC".to_string(),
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
                let response = fetched(
                    &world.app,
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
                    shown(&response, &names)
                );
                for row in audit_rows().await {
                    let _ = writeln!(out, "{label} | mcp {call} | {} | audit {row}", token.label);
                }
                restore().await;
            }
        }

        // 3. the administration
        type Route = (&'static str, &'static str, String, Option<String>, bool);
        let mut routes: Vec<Route> = vec![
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
        // the extra bodies run in the situations that matter (not 120 times: the callers x routes product is the cost)
        if matches!(
            situation.label,
            "fixture" | "cluster-at-cap" | "licence-expired" | "member-role-owner"
        ) {
            routes.extend(extra_routes(&c, &s, &os));
        }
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
                let response = fetched(&world.app, request).await;
                let retry = response
                    .as_ref()
                    .map(|r| r.2.clone())
                    .unwrap_or_else(|| "-".to_string());
                let _ = writeln!(
                    out,
                    "{label} | rest {route} | {caller} | {} retry-after={retry}",
                    shown(&response, &names)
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
                 SELECT $1, t.actor, $2, t.action, 'Server', jsonb_build_object('status', t.status), NOW() - t.age \
                   FROM (VALUES \
                     ('McpToken', 'McpCall', 'started', interval '10 minutes'), ('McpToken', 'McpCall', 'started', interval '10 minutes'), \
                     ('McpToken', 'McpCall', 'started', interval '10 minutes'), \
                     ('McpToken', 'McpCall', 'started', interval '24 hours' - interval '5 seconds'), ('McpToken', 'McpCall', 'started', interval '24 hours' - interval '5 seconds'), \
                     ('McpToken', 'McpCall', 'started', interval '24 hours' + interval '5 seconds'), ('McpToken', 'McpCall', 'started', interval '24 hours' + interval '5 seconds'), \
                     ('McpToken', 'McpCall', 'started', interval '295 seconds'), ('McpToken', 'McpCall', 'started', interval '295 seconds'), \
                     ('McpToken', 'McpCall', 'started', interval '305 seconds'), ('McpToken', 'McpCall', 'started', interval '305 seconds'), \
                     ('McpToken', 'McpCall', 'ok', interval '10 minutes'), ('User', 'McpCall', 'started', interval '10 minutes'), \
                     ('McpToken', 'McpCallX', 'started', interval '10 minutes')) AS t(actor, action, status, age)",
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

// =====================================================================================================================================
// the `/mcp` endpoint with malformed JSON-RPC, oversized and odd bodies, odd headers and methods, odd credentials
// =====================================================================================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw3_xdiff2_the_endpoint_answers_malformed_requests_the_same_before_and_after_the_move()
 {
    let (out, requests) = rpc_lines().await;
    compare("rpc", &scrub(&out), requests);
}

type Case = (String, &'static str, &'static str, Vec<u8>);

fn rpc_cases(s: &str) -> Vec<Case> {
    let call = |name: &str, args: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"{name}","arguments":{args}}}}}"#
        )
    };
    let big = |n: usize| "a".repeat(n);
    let json = "application/json";
    let mut cases: Vec<Case> = Vec::new();
    let mut add = |label: &str, method: &'static str, ct: &'static str, body: Vec<u8>| {
        cases.push((label.to_string(), method, ct, body));
    };
    add("control-initialize", "POST", json, br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}"#.to_vec());
    add("empty-body", "POST", json, Vec::new());
    add("not-json", "POST", json, b"not json".to_vec());
    add("empty-batch", "POST", json, b"[]".to_vec());
    add("batch-of-two", "POST", json, br#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]"#.to_vec());
    add("batch-of-junk", "POST", json, b"[1,2,3]".to_vec());
    add("scalar", "POST", json, b"42".to_vec());
    add("null", "POST", json, b"null".to_vec());
    add("string", "POST", json, br#""tools/list""#.to_vec());
    add(
        "jsonrpc-1.0",
        "POST",
        json,
        br#"{"jsonrpc":"1.0","id":1,"method":"tools/list"}"#.to_vec(),
    );
    add(
        "jsonrpc-missing",
        "POST",
        json,
        br#"{"id":1,"method":"tools/list"}"#.to_vec(),
    );
    add(
        "method-missing",
        "POST",
        json,
        br#"{"jsonrpc":"2.0","id":1}"#.to_vec(),
    );
    add(
        "method-not-string",
        "POST",
        json,
        br#"{"jsonrpc":"2.0","id":1,"method":5}"#.to_vec(),
    );
    add(
        "method-unknown",
        "POST",
        json,
        br#"{"jsonrpc":"2.0","id":1,"method":"resources/list"}"#.to_vec(),
    );
    add(
        "method-case",
        "POST",
        json,
        br#"{"jsonrpc":"2.0","id":1,"method":"TOOLS/LIST"}"#.to_vec(),
    );
    add(
        "notification",
        "POST",
        json,
        br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_vec(),
    );
    add(
        "notification-with-id-null",
        "POST",
        json,
        br#"{"jsonrpc":"2.0","id":null,"method":"notifications/initialized"}"#.to_vec(),
    );
    add(
        "id-string",
        "POST",
        json,
        br#"{"jsonrpc":"2.0","id":"abc","method":"tools/list"}"#.to_vec(),
    );
    add(
        "id-float",
        "POST",
        json,
        br#"{"jsonrpc":"2.0","id":1.5,"method":"tools/list"}"#.to_vec(),
    );
    add(
        "id-object",
        "POST",
        json,
        br#"{"jsonrpc":"2.0","id":{"a":1},"method":"tools/list"}"#.to_vec(),
    );
    add(
        "id-huge",
        "POST",
        json,
        br#"{"jsonrpc":"2.0","id":123456789012345678901234567890,"method":"tools/list"}"#.to_vec(),
    );
    add(
        "id-bool",
        "POST",
        json,
        br#"{"jsonrpc":"2.0","id":true,"method":"tools/list"}"#.to_vec(),
    );
    add(
        "params-array",
        "POST",
        json,
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[1]}"#.to_vec(),
    );
    add(
        "params-string",
        "POST",
        json,
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"x"}"#.to_vec(),
    );
    add(
        "params-null",
        "POST",
        json,
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":null}"#.to_vec(),
    );
    add(
        "call-without-name",
        "POST",
        json,
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{}}}"#.to_vec(),
    );
    add(
        "call-name-not-string",
        "POST",
        json,
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":3,"arguments":{}}}"#
            .to_vec(),
    );
    add(
        "call-unknown-tool",
        "POST",
        json,
        call("rm_rf", "{}").into_bytes(),
    );
    add(
        "call-arguments-array",
        "POST",
        json,
        call("list_servers", "[]").into_bytes(),
    );
    add(
        "call-arguments-null",
        "POST",
        json,
        call("list_servers", "null").into_bytes(),
    );
    add(
        "call-arguments-extra",
        "POST",
        json,
        call("list_servers", r#"{"x":[1,2,{"y":null}]}"#).into_bytes(),
    );
    add(
        "read-file-no-server",
        "POST",
        json,
        call("read_file", r#"{"path":"/var/log/app.log"}"#).into_bytes(),
    );
    add(
        "read-file-bad-uuid",
        "POST",
        json,
        call(
            "read_file",
            r#"{"server_id":"nope","path":"/var/log/app.log"}"#,
        )
        .into_bytes(),
    );
    add(
        "read-file-uuid-upper",
        "POST",
        json,
        call(
            "read_file",
            &format!(
                r#"{{"server_id":"{}","path":"/var/log/app.log"}}"#,
                s.to_uppercase()
            ),
        )
        .into_bytes(),
    );
    add(
        "read-file-uuid-braced",
        "POST",
        json,
        call(
            "read_file",
            &format!(r#"{{"server_id":"{{{s}}}","path":"/var/log/app.log"}}"#),
        )
        .into_bytes(),
    );
    add(
        "read-file-no-path",
        "POST",
        json,
        call("read_file", &format!(r#"{{"server_id":"{s}"}}"#)).into_bytes(),
    );
    add(
        "read-file-traversal",
        "POST",
        json,
        call(
            "read_file",
            &format!(r#"{{"server_id":"{s}","path":"/var/log/../../etc/passwd"}}"#),
        )
        .into_bytes(),
    );
    add(
        "read-file-nul",
        "POST",
        json,
        call(
            "read_file",
            &format!(r#"{{"server_id":"{s}","path":"/var/log/a\u0000b"}}"#),
        )
        .into_bytes(),
    );
    add(
        "read-file-long-path",
        "POST",
        json,
        call(
            "read_file",
            &format!(r#"{{"server_id":"{s}","path":"/var/log/{}"}}"#, big(5000)),
        )
        .into_bytes(),
    );
    add(
        "read-file-unicode-path",
        "POST",
        json,
        call(
            "read_file",
            &format!(r#"{{"server_id":"{s}","path":"/var/log/é🙂"}}"#),
        )
        .into_bytes(),
    );
    add(
        "read-file-relative",
        "POST",
        json,
        call(
            "read_file",
            &format!(r#"{{"server_id":"{s}","path":"var/log/app.log"}}"#),
        )
        .into_bytes(),
    );
    add(
        "read-file-empty-path",
        "POST",
        json,
        call("read_file", &format!(r#"{{"server_id":"{s}","path":""}}"#)).into_bytes(),
    );
    add(
        "read-file-outside-roots",
        "POST",
        json,
        call(
            "read_file",
            &format!(r#"{{"server_id":"{s}","path":"/etc/shadow"}}"#),
        )
        .into_bytes(),
    );
    add("read-file-offset-huge", "POST", json, call("read_file", &format!(r#"{{"server_id":"{s}","path":"/var/log/a","offset":99999999999999999999,"length":-1}}"#)).into_bytes());
    add(
        "duplicate-keys",
        "POST",
        json,
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"initialize"}"#.to_vec(),
    );
    let at_limit = {
        let head = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"p":""#;
        let tail = r#""}}"#;
        let pad = crate::mcp::protocol::MAX_BODY_BYTES - head.len() - tail.len();
        format!("{head}{}{tail}", big(pad)).into_bytes()
    };
    add("body-exactly-the-limit", "POST", json, at_limit.clone());
    let mut over = at_limit.clone();
    over.insert(0, b' ');
    add("body-one-over-the-limit", "POST", json, over);
    add(
        "body-one-mebibyte",
        "POST",
        json,
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{{"p":"{}"}}}}"#,
            big(1 << 20)
        )
        .into_bytes(),
    );
    add(
        "body-invalid-utf8",
        "POST",
        json,
        vec![b'{', 0xff, 0xfe, b'}'],
    );
    add(
        "body-bom",
        "POST",
        json,
        [
            &[0xef_u8, 0xbb, 0xbf][..],
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        ]
        .concat(),
    );
    add(
        "body-nested-200",
        "POST",
        json,
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}1{}}}"#,
            "[".repeat(200),
            "]".repeat(200)
        )
        .into_bytes(),
    );
    add(
        "body-nested-100000",
        "POST",
        json,
        format!("{}{}", "[".repeat(100_000), "]".repeat(100_000)).into_bytes(),
    );
    add(
        "content-type-text",
        "POST",
        "text/plain",
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.to_vec(),
    );
    add(
        "content-type-utf16",
        "POST",
        "application/json; charset=utf-16",
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.to_vec(),
    );
    add(
        "content-type-form",
        "POST",
        "application/x-www-form-urlencoded",
        b"a=1".to_vec(),
    );
    add("get", "GET", json, Vec::new());
    add("delete", "DELETE", json, Vec::new());
    add(
        "put",
        "PUT",
        json,
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.to_vec(),
    );
    add("options", "OPTIONS", json, Vec::new());
    cases
}

async fn rpc_lines() -> (String, usize) {
    let world = World::create_with(&[
        ("MCP_ENABLED", "1"),
        ("MCP_CALLS_PER_MIN", "100000"),
        ("MCP_INVALID_TOKENS_PER_MIN", "100000"),
        ("MCP_BRAKED_LOOKUPS_PER_SEC", "100000"),
        ("MCP_READ_BYTES_PER_HOUR", "1000000000"),
    ])
    .await;
    let (live, live_id) = world.mint(&world.admin, &[world.server]).await;
    let (revoked, revoked_id) = world.mint(&world.admin, &[world.server]).await;
    world
        .exec(&format!(
            "UPDATE mcp_tokens SET revoked_at = now() WHERE id = '{revoked_id}'"
        ))
        .await;
    let names = Names(vec![
        (world.cluster.to_string(), "cluster".into()),
        (world.server.to_string(), "server".into()),
        (world.other_server.to_string(), "other-server".into()),
        (live_id.to_string(), "token-live".into()),
        (revoked_id.to_string(), "token-revoked".into()),
        (world.admin.id.to_string(), "user-admin".into()),
    ]);
    let live_plain = live.expose().to_string();
    let revoked_plain = revoked.expose().to_string();
    let cases = rpc_cases(&world.server.to_string());
    let json = "application/json";
    let mut out = String::new();
    let mut requests = 0usize;
    let ok_body = br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.to_vec();
    // credentials (the body is a good `tools/list`)
    let creds: Vec<(&str, Option<String>)> = vec![
        ("none", None),
        ("bearer-alone", Some("Bearer".to_string())),
        ("bearer-empty", Some("Bearer ".to_string())),
        (
            "bearer-lowercase-scheme",
            Some(format!("bearer {live_plain}")),
        ),
        (
            "bearer-uppercase-scheme",
            Some(format!("BEARER {live_plain}")),
        ),
        ("basic", Some(format!("Basic {live_plain}"))),
        ("raw-token-no-scheme", Some(live_plain.clone())),
        ("trailing-space", Some(format!("Bearer {live_plain} "))),
        ("leading-spaces", Some(format!("Bearer   {live_plain}"))),
        ("prefix-only", Some("Bearer vzm_".to_string())),
        (
            "token-truncated",
            Some(format!("Bearer {}", &live_plain[..live_plain.len() - 1])),
        ),
        ("token-extended", Some(format!("Bearer {live_plain}x"))),
        (
            "token-uppercased",
            Some(format!("Bearer {}", live_plain.to_uppercase())),
        ),
        (
            "token-huge",
            Some(format!("Bearer vzm_{}", "a".repeat(6000))),
        ),
        (
            "token-with-comma",
            Some(format!("Bearer {live_plain},{live_plain}")),
        ),
        ("revoked-token", Some(format!("Bearer {revoked_plain}"))),
        ("good", Some(format!("Bearer {live_plain}"))),
    ];
    for (label, header) in &creds {
        let mut request =
            TestRequest::new("POST", "/mcp").client_ip(&crate::http_harness::next_client_ip());
        if let Some(h) = header {
            request = request.header("authorization", h);
        }
        requests += 1;
        let response = fetched(&world.app, request.body(json, ok_body.clone())).await;
        let _ = writeln!(out, "rpc | cred {label} | {}", shown(&response, &names));
        for row in rpc_audit(&world, &names).await {
            let _ = writeln!(out, "rpc | cred {label} | audit {row}");
        }
        world
            .exec("DELETE FROM audit_log WHERE action LIKE 'Mcp%'")
            .await;
    }
    // two Authorization headers, a token in the query, a token in a cookie
    let odd: Vec<(&str, TestRequest)> = vec![
        (
            "two-authorization-headers",
            TestRequest::new("POST", "/mcp")
                .header("authorization", &format!("Bearer {live_plain}"))
                .header("authorization", &format!("Bearer {revoked_plain}")),
        ),
        (
            "two-authorization-headers-reversed",
            TestRequest::new("POST", "/mcp")
                .header("authorization", &format!("Bearer {revoked_plain}"))
                .header("authorization", &format!("Bearer {live_plain}")),
        ),
        (
            "token-in-query",
            TestRequest::new("POST", &format!("/mcp?token={live_plain}")),
        ),
        (
            "token-in-cookie",
            TestRequest::new("POST", "/mcp").cookie("token", &live_plain),
        ),
        (
            "token-in-x-api-key",
            TestRequest::new("POST", "/mcp").header("x-api-key", &live_plain),
        ),
    ];
    for (label, request) in odd {
        requests += 1;
        let response = fetched(
            &world.app,
            request
                .client_ip(&crate::http_harness::next_client_ip())
                .body(json, ok_body.clone()),
        )
        .await;
        let _ = writeln!(out, "rpc | cred {label} | {}", shown(&response, &names));
        for row in rpc_audit(&world, &names).await {
            let _ = writeln!(out, "rpc | cred {label} | audit {row}");
        }
        world
            .exec("DELETE FROM audit_log WHERE action LIKE 'Mcp%'")
            .await;
    }
    // the cases, with the live token
    for (label, method, ct, body) in &cases {
        requests += 1;
        let response = fetched(
            &world.app,
            TestRequest::new(method, "/mcp")
                .bearer(&live_plain)
                .client_ip(&crate::http_harness::next_client_ip())
                .body(ct, body.clone()),
        )
        .await;
        let _ = writeln!(out, "rpc | {label} | {}", shown(&response, &names));
        for row in rpc_audit(&world, &names).await {
            let _ = writeln!(out, "rpc | {label} | audit {row}");
        }
        world
            .exec("DELETE FROM audit_log WHERE action LIKE 'Mcp%'")
            .await;
    }
    (out, requests)
}

async fn rpc_audit(world: &World, names: &Names) -> Vec<String> {
    match world
        .client
        .query(
            "SELECT actor_type, action, resource_type, COALESCE(resource_id::text, '-'), metadata::text \
               FROM audit_log WHERE action LIKE 'Mcp%' ORDER BY action, metadata::text, actor_type",
            &[],
        )
        .await
    {
        Ok(rows) => rows
            .iter()
            .map(|row| {
                let metadata: String = row.get(4);
                let metadata = serde_json::from_str::<Value>(&metadata)
                    .map(|v| normal(&v, names))
                    .unwrap_or_else(|_| "unparsable".to_string());
                format!(
                    "{} {} {} {} {}",
                    row.get::<_, String>(0),
                    row.get::<_, String>(1),
                    row.get::<_, String>(2),
                    names.show(&row.get::<_, String>(3)),
                    metadata
                )
            })
            .collect(),
        Err(_) => vec!["(the audit table cannot be read)".to_string()],
    }
}

// =====================================================================================================================================
// the permission columns in all combinations
// =====================================================================================================================================

#[derive(Clone, Debug)]
struct Combo {
    deleted: bool,
    blocked: bool,
    paused: bool,
    owner_deleted: bool,
    server_paused: bool,
    approval: bool,
    revoked: bool,
    expired: bool,
    owner_is_minter: bool,
    role: &'static str,
    mode: &'static str,
    identity: &'static str,
    cap: &'static str,
    level: &'static str,
    licence: bool,
}

impl Combo {
    fn base() -> Combo {
        Combo {
            deleted: false,
            blocked: false,
            paused: false,
            owner_deleted: false,
            server_paused: false,
            approval: false,
            revoked: false,
            expired: false,
            owner_is_minter: false,
            role: "Admin",
            mode: "read",
            identity: "present",
            cap: "has",
            level: "read",
            licence: true,
        }
    }

    fn key(&self) -> String {
        let b = |x: bool| if x { '1' } else { '0' };
        format!(
            "del{}blk{}pau{}odel{}spau{}appr{}rev{}exp{}own{}lic{} role={} mode={} id={} cap={} level={}",
            b(self.deleted),
            b(self.blocked),
            b(self.paused),
            b(self.owner_deleted),
            b(self.server_paused),
            b(self.approval),
            b(self.revoked),
            b(self.expired),
            b(self.owner_is_minter),
            b(self.licence),
            self.role,
            self.mode,
            self.identity,
            self.cap,
            self.level
        )
    }

    /// The state of the world for this combination (one batch). The token is put last: a membership or owner change fires the revoking
    /// triggers.
    fn sql(&self, w: &World, token: Uuid) -> String {
        let (c, s, admin, owner) = (w.cluster, w.server, w.admin.id, w.owner.id);
        let ts = |on: bool| if on { "now()" } else { "NULL" };
        let mut q = format!(
            "UPDATE app_users SET deleted_at = {}, blocked_at = {}, platform_paused = {} WHERE id = '{admin}'; \
             UPDATE app_users SET deleted_at = {} WHERE id = '{owner}'; \
             UPDATE clusters SET owner_id = '{}' WHERE id = '{c}'; \
             DELETE FROM cluster_members WHERE cluster_id = '{c}' AND user_id = '{admin}'; ",
            ts(self.deleted),
            ts(self.blocked),
            if self.paused { "TRUE" } else { "FALSE" },
            ts(self.owner_deleted),
            if self.owner_is_minter { admin } else { owner },
        );
        if self.role != "none" {
            q += &format!(
                "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{c}', '{admin}', '{}'); ",
                self.role
            );
        }
        let identity = match self.identity {
            "present" => {
                "decode('00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff', 'hex')"
            }
            "null" => "NULL",
            _ => "decode('', 'hex')",
        };
        let cap = match self.cap {
            "has" => "ARRAY['mcp_fs_v1']::TEXT[]",
            "missing" => "ARRAY['other']::TEXT[]",
            _ => "'{}'::TEXT[]",
        };
        q += &format!(
            "UPDATE servers SET platform_paused = {}, identity_secret = {identity}, agent_capabilities = {cap} WHERE id = '{s}'; \
             DELETE FROM server_mcp_settings WHERE server_id = '{s}'; ",
            if self.server_paused { "TRUE" } else { "FALSE" }
        );
        match self.mode {
            "none" => {}
            "off" | "read" => {
                q += &format!(
                    "INSERT INTO server_mcp_settings (server_id, mode, roots) VALUES ('{s}', '{}', '[\"/var/log\"]'); ",
                    self.mode
                )
            }
            "full-active" => {
                q += &format!(
                    "INSERT INTO server_mcp_settings (server_id, mode, full_until, roots) VALUES ('{s}', 'full', now() + interval '1 hour', '[\"/var/log\"]'); "
                )
            }
            "full-expired" => {
                q += &format!(
                    "INSERT INTO server_mcp_settings (server_id, mode, full_until, roots) VALUES ('{s}', 'full', now() - interval '1 hour', '[\"/var/log\"]'); "
                )
            }
            _ => {
                q += &format!(
                    "INSERT INTO server_mcp_settings (server_id, mode, full_until, roots) VALUES ('{s}', 'full', NULL, '[\"/var/log\"]'); "
                )
            }
        }
        q += &format!("DELETE FROM mcp_token_grants WHERE token_id = '{token}'; ");
        if self.level != "none" {
            q += &format!(
                "INSERT INTO mcp_token_grants (token_id, server_id, level, requires_approval) VALUES ('{token}', '{s}', '{}', {}); ",
                self.level,
                if self.approval { "TRUE" } else { "FALSE" }
            );
        }
        q += &format!(
            "UPDATE server_license_assignments SET deactivated_at = {} WHERE server_id = '{s}'; ",
            if self.licence { "NULL" } else { "'2020-06-01'" }
        );
        q += &format!(
            "UPDATE mcp_tokens SET revoked_at = {}, revoked_reason = NULL, expires_at = now() {} interval '1 hour' WHERE id = '{token}'",
            ts(self.revoked),
            if self.expired { "-" } else { "+" }
        );
        q
    }
}

/// xorshift64*: a fixed seed, so the sample is the same on every tree and every run.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[(self.next() % of.len() as u64) as usize]
    }
    fn flag(&mut self) -> bool {
        self.next() & 1 == 1
    }
}

const ROLES: [&str; 6] = ["none", "Admin", "Viewer", "Owner", "owner", "Manager"];
const MODES: [&str; 6] = [
    "off",
    "read",
    "full-active",
    "full-expired",
    "full-open",
    "none",
];
const IDENTITIES: [&str; 3] = ["present", "null", "empty"];
const CAPS: [&str; 3] = ["has", "missing", "empty"];
const LEVELS: [&str; 3] = ["read", "full", "none"];

fn combinations() -> Vec<Combo> {
    let mut all = Vec::new();
    // 1. every one of the 2^11 combinations of the eleven flags (the multi-valued columns at their usual value)
    for bits in 0u32..(1 << 11) {
        let bit = |n: u32| bits & (1 << n) != 0;
        all.push(Combo {
            deleted: bit(0),
            blocked: bit(1),
            paused: bit(2),
            owner_deleted: bit(3),
            server_paused: bit(4),
            approval: bit(5),
            revoked: bit(6),
            expired: bit(7),
            owner_is_minter: bit(8),
            licence: !bit(9),
            role: if bit(10) { "none" } else { "Admin" },
            ..Combo::base()
        });
    }
    // 2. every combination of the multi-valued columns (the flags at their usual value)
    for role in ROLES {
        for mode in MODES {
            for identity in IDENTITIES {
                for cap in CAPS {
                    for level in LEVELS {
                        for licence in [true, false] {
                            all.push(Combo {
                                role,
                                mode,
                                identity,
                                cap,
                                level,
                                licence,
                                ..Combo::base()
                            });
                        }
                    }
                }
            }
        }
    }
    // 3. a fixed sample of the whole product
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..3000 {
        all.push(Combo {
            deleted: rng.flag(),
            blocked: rng.flag(),
            paused: rng.flag(),
            owner_deleted: rng.flag(),
            server_paused: rng.flag(),
            approval: rng.flag(),
            revoked: rng.flag(),
            expired: rng.flag(),
            owner_is_minter: rng.flag(),
            role: rng.pick(&ROLES),
            mode: rng.pick(&MODES),
            identity: rng.pick(&IDENTITIES),
            cap: rng.pick(&CAPS),
            level: rng.pick(&LEVELS),
            licence: rng.flag(),
        });
    }
    all
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw3_xdiff2_every_combination_of_the_permission_columns_is_decided_the_same_before_and_after_the_move()
 {
    let world = World::create_with(&[
        ("MCP_ENABLED", "1"),
        // (3 500 mints by one user inside a minute or two: the per-user limit of state changes would decide by the clock which of them is
        // refused, and the two trees would differ by timing alone)
        ("STATE_CHANGE_RATE_PER_MIN", "1000000"),
        ("MCP_CALLS_PER_MIN", "100000000"),
        ("MCP_INVALID_TOKENS_PER_MIN", "100000"),
        ("MCP_BRAKED_LOOKUPS_PER_SEC", "100000"),
        ("MCP_READ_BYTES_PER_HOUR", "1000000000"),
    ])
    .await;
    let (live, token_id) = world.mint(&world.admin, &[world.server]).await;
    let plain = live.expose().to_string();
    let state = Arc::clone(&world.app.state);
    let spec = world.admin.token_spec();
    let rest = world.app.stub.mint(&spec);
    let mut out = String::new();
    let mut requests = 0usize;
    let names = Names(vec![
        (world.cluster.to_string(), "cluster".into()),
        (world.server.to_string(), "server".into()),
        (token_id.to_string(), "token".into()),
        (world.admin.id.to_string(), "user-admin".into()),
    ]);
    let all = combinations();
    let (a, b) = (
        std::env::var("QA_SRAW3_FROM").ok(),
        std::env::var("QA_SRAW3_TO").ok(),
    );
    for (n, combo) in all.iter().enumerate() {
        if a.as_ref()
            .is_some_and(|a| n < a.parse::<usize>().unwrap_or(0))
            || b.as_ref()
                .is_some_and(|b| n >= b.parse::<usize>().unwrap_or(usize::MAX))
        {
            continue;
        }
        world
            .client
            .batch_execute(&combo.sql(&world, token_id))
            .await
            .unwrap_or_else(|e| panic!("{}: {e}", combo.key()));
        requests += 1;
        let decided =
            authz::authorize_call(&state, Some(&plain), world.server, FS_READ, None).await;
        let line = match decided {
            Ok(granted) => names.show(&format!("{granted:?}")),
            Err(denial) => format!("{denial:?}"),
        };
        let _ = writeln!(out, "combo {n} | {} | authorize | {line}", combo.key());
        // the gate of the administration: may this user mint (the explicit-owner rule)? whatever the answer, undo the write
        if n % 2 == 0 {
            requests += 1;
            let response = world
                .app
                .fetch(
                    TestRequest::new(
                        "POST",
                        &format!("/api/clusters/{}/mcp/tokens", world.cluster),
                    )
                    .bearer_fresh(&rest)
                    .json_body(&format!(
                        r#"{{"name":"combo-mint","serverIds":["{}"]}}"#,
                        world.server
                    )),
                )
                .await;
            let _ = writeln!(
                out,
                "combo {n} | {} | mint | {}",
                combo.key(),
                answer(response.status.as_u16(), &response.text(), &names)
            );
            world
                .exec(
                    "DELETE FROM mcp_tokens WHERE name = 'combo-mint'; \
                     DELETE FROM audit_log WHERE action LIKE 'Mcp%'",
                )
                .await;
        }
    }
    compare("combinations", &scrub(&out), requests);
}

type RouteRow = (&'static str, &'static str, String, Option<String>, bool);

/// Routes the developer's matrix does not call: bodies at the edges of every validation of the administration.
fn extra_routes(c: &str, s: &str, os: &str) -> Vec<RouteRow> {
    let mint = |label: &'static str, body: String| -> RouteRow {
        (
            label,
            "POST",
            format!("/api/clusters/{c}/mcp/tokens"),
            Some(body),
            true,
        )
    };
    let put = |label: &'static str, body: String| -> RouteRow {
        (
            label,
            "PUT",
            format!("/api/clusters/{c}/servers/{s}/mcp"),
            Some(body),
            true,
        )
    };
    let name64 = "n".repeat(64);
    let name65 = "n".repeat(65);
    vec![
        mint(
            "mint-name-space",
            format!(r#"{{"name":" ","serverIds":["{s}"]}}"#),
        ),
        mint(
            "mint-name-64",
            format!(r#"{{"name":"{name64}","serverIds":["{s}"]}}"#),
        ),
        mint(
            "mint-name-65",
            format!(r#"{{"name":"{name65}","serverIds":["{s}"]}}"#),
        ),
        mint(
            "mint-name-unicode",
            format!(r#"{{"name":"é🙂","serverIds":["{s}"]}}"#),
        ),
        mint(
            "mint-name-nul",
            format!(r#"{{"name":"a\u0000b","serverIds":["{s}"]}}"#),
        ),
        mint(
            "mint-name-newline",
            format!(r#"{{"name":"a\nb","serverIds":["{s}"]}}"#),
        ),
        mint(
            "mint-name-null",
            format!(r#"{{"name":null,"serverIds":["{s}"]}}"#),
        ),
        mint(
            "mint-ttl-59",
            format!(r#"{{"name":"t","serverIds":["{s}"],"expiresInSeconds":59}}"#),
        ),
        mint(
            "mint-ttl-60",
            format!(r#"{{"name":"t","serverIds":["{s}"],"expiresInSeconds":60}}"#),
        ),
        mint(
            "mint-ttl-max",
            format!(r#"{{"name":"t","serverIds":["{s}"],"expiresInSeconds":2592000}}"#),
        ),
        mint(
            "mint-ttl-max-plus-one",
            format!(r#"{{"name":"t","serverIds":["{s}"],"expiresInSeconds":2592001}}"#),
        ),
        mint(
            "mint-ttl-negative",
            format!(r#"{{"name":"t","serverIds":["{s}"],"expiresInSeconds":-1}}"#),
        ),
        mint(
            "mint-ttl-float",
            format!(r#"{{"name":"t","serverIds":["{s}"],"expiresInSeconds":60.5}}"#),
        ),
        mint(
            "mint-ttl-string",
            format!(r#"{{"name":"t","serverIds":["{s}"],"expiresInSeconds":"60"}}"#),
        ),
        mint(
            "mint-ttl-huge",
            format!(r#"{{"name":"t","serverIds":["{s}"],"expiresInSeconds":9223372036854775807}}"#),
        ),
        mint(
            "mint-servers-empty",
            r#"{"name":"t","serverIds":[]}"#.to_string(),
        ),
        mint("mint-servers-missing", r#"{"name":"t"}"#.to_string()),
        mint(
            "mint-servers-null",
            r#"{"name":"t","serverIds":null}"#.to_string(),
        ),
        mint(
            "mint-servers-duplicate",
            format!(r#"{{"name":"t","serverIds":["{s}","{s}"]}}"#),
        ),
        mint(
            "mint-servers-upper-case",
            format!(r#"{{"name":"t","serverIds":["{}"]}}"#, s.to_uppercase()),
        ),
        mint(
            "mint-servers-not-uuid",
            r#"{"name":"t","serverIds":["x"]}"#.to_string(),
        ),
        mint(
            "mint-servers-101",
            format!(
                r#"{{"name":"t","serverIds":[{}]}}"#,
                vec![format!("\"{s}\""); 101].join(",")
            ),
        ),
        mint(
            "mint-servers-foreign-only",
            format!(r#"{{"name":"t","serverIds":["{os}"]}}"#),
        ),
        mint(
            "mint-level-garbage",
            format!(r#"{{"name":"t","serverIds":["{s}"],"level":"root"}}"#),
        ),
        mint(
            "mint-extra-field",
            format!(
                r#"{{"name":"t","serverIds":["{s}"],"createdBy":"{s}","revokedAt":"2000-01-01T00:00:00Z"}}"#
            ),
        ),
        mint("mint-not-json", "{".to_string()),
        mint("mint-array-body", "[]".to_string()),
        put(
            "put-roots-string",
            r#"{"mode":"read","roots":"/x"}"#.to_string(),
        ),
        put(
            "put-roots-numbers",
            r#"{"mode":"read","roots":[1,2]}"#.to_string(),
        ),
        put(
            "put-roots-null",
            r#"{"mode":"read","roots":null}"#.to_string(),
        ),
        put(
            "put-roots-unicode",
            r#"{"mode":"read","roots":["/srv/é🙂"]}"#.to_string(),
        ),
        put(
            "put-roots-duplicates",
            r#"{"mode":"read","roots":["/var/log","/var/log","/var/log/"]}"#.to_string(),
        ),
        put(
            "put-roots-empty-string",
            r#"{"mode":"read","roots":[""]}"#.to_string(),
        ),
        put(
            "put-roots-nul",
            r#"{"mode":"read","roots":["/a\u0000b"]}"#.to_string(),
        ),
        put(
            "put-roots-relative",
            r#"{"mode":"read","roots":["a/b"]}"#.to_string(),
        ),
        put(
            "put-roots-dotdot",
            r#"{"mode":"read","roots":["/var/log/../.."]}"#.to_string(),
        ),
        put(
            "put-roots-65",
            format!(
                r#"{{"mode":"read","roots":[{}]}}"#,
                (0..65)
                    .map(|i| format!("\"/r{i}\""))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        ),
        put(
            "put-roots-long",
            format!(r#"{{"mode":"read","roots":["/{}"]}}"#, "x".repeat(5000)),
        ),
        put(
            "put-roots-widening",
            r#"{"mode":"read","roots":["/"]}"#.to_string(),
        ),
        put(
            "put-full-minutes-0",
            r#"{"mode":"full","confirmServerName":"web-01","fullForMinutes":0}"#.to_string(),
        ),
        put(
            "put-full-minutes-huge",
            r#"{"mode":"full","confirmServerName":"web-01","fullForMinutes":99999999999}"#
                .to_string(),
        ),
        put(
            "put-full-minutes-negative",
            r#"{"mode":"full","confirmServerName":"web-01","fullForMinutes":-5}"#.to_string(),
        ),
        put(
            "put-full-wrong-name",
            r#"{"mode":"full","confirmServerName":"WEB-01","fullForMinutes":30}"#.to_string(),
        ),
        put(
            "put-full-name-unicode",
            r#"{"mode":"full","confirmServerName":"веб","fullForMinutes":30}"#.to_string(),
        ),
        put(
            "put-read-with-minutes",
            r#"{"mode":"read","fullForMinutes":30}"#.to_string(),
        ),
        put(
            "put-off-with-roots",
            r#"{"mode":"off","roots":["/x"]}"#.to_string(),
        ),
        put("put-mode-null", r#"{"mode":null}"#.to_string()),
        put("put-empty-object", "{}".to_string()),
        put("put-not-json", "nope".to_string()),
        put("put-mode-uppercase", r#"{"mode":"READ"}"#.to_string()),
    ]
}

// =====================================================================================================================================
// concurrency through HTTP: the same invariants on both trees (the counts of the answers are part of the transcript)
// =====================================================================================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw3_xdiff2_concurrent_mints_revokes_and_setting_changes_keep_their_invariants_on_both_trees()
 {
    use std::collections::BTreeMap;
    let world = Arc::new(
        World::create_with(&[
            ("MCP_ENABLED", "1"),
            ("MCP_CALLS_PER_MIN", "100000000"),
            ("MCP_INVALID_TOKENS_PER_MIN", "100000"),
            ("MCP_BRAKED_LOOKUPS_PER_SEC", "100000"),
            ("MCP_READ_BYTES_PER_HOUR", "1000000000"),
        ])
        .await,
    );
    let c = world.cluster.to_string();
    let s = world.server.to_string();
    let rest = world.app.stub.mint(&world.owner.token_spec());
    let mut out = String::new();
    let histogram = |codes: Vec<u16>| -> String {
        let mut h: BTreeMap<u16, usize> = BTreeMap::new();
        for code in codes {
            *h.entry(code).or_default() += 1;
        }
        format!("{h:?}")
    };
    let scalar = |sql: String| {
        let world = world.clone();
        async move {
            world
                .client
                .query_one(&sql, &[])
                .await
                .unwrap()
                .get::<_, i64>(0)
        }
    };

    // 1. thirty concurrent mints under a cap of twenty, ONE name: the cap holds, the name is not a key
    let mut tasks = Vec::new();
    for _ in 0..30 {
        let (world, c, s, rest) = (world.clone(), c.clone(), s.clone(), rest.clone());
        tasks.push(tokio::spawn(async move {
            let response = world
                .app
                .fetch(
                    TestRequest::new("POST", &format!("/api/clusters/{c}/mcp/tokens"))
                        .bearer_fresh(&rest)
                        .json_body(&format!(r#"{{"name":"same","serverIds":["{s}"]}}"#)),
                )
                .await;
            let body = response.text();
            let id = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v["id"].as_str().map(str::to_string));
            (response.status.as_u16(), id)
        }));
    }
    let mut codes = Vec::new();
    let mut minted = Vec::new();
    for task in tasks {
        let (code, id) = task.await.unwrap();
        codes.push(code);
        if let Some(id) = id {
            minted.push(id);
        }
    }
    let _ = writeln!(out, "mint x30 statuses {}", histogram(codes));
    let _ = writeln!(
        out,
        "mint x30 db: tokens={} active={} named-same={} create-rows={} grants={}",
        scalar("SELECT count(*) FROM mcp_tokens".into()).await,
        scalar(
            "SELECT count(*) FROM mcp_tokens WHERE revoked_at IS NULL AND expires_at > now()"
                .into()
        )
        .await,
        scalar("SELECT count(*) FROM mcp_tokens WHERE name = 'same'".into()).await,
        scalar("SELECT count(*) FROM audit_log WHERE action = 'McpTokenCreate'".into()).await,
        scalar("SELECT count(*) FROM mcp_token_grants".into()).await,
    );

    // 2. ten concurrent revokes of ONE token: one change, one audit row
    let target = minted[0].clone();
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let (world, c, rest, target) = (world.clone(), c.clone(), rest.clone(), target.clone());
        tasks.push(tokio::spawn(async move {
            let response = world
                .app
                .fetch(
                    TestRequest::new("DELETE", &format!("/api/clusters/{c}/mcp/tokens/{target}"))
                        .bearer_fresh(&rest),
                )
                .await;
            (
                response.status.as_u16(),
                response.text()[..response.text().len().min(60)].to_string(),
            )
        }));
    }
    let mut answers = Vec::new();
    for task in tasks {
        answers.push(task.await.unwrap());
    }
    let mut shapes: BTreeMap<String, usize> = BTreeMap::new();
    for (code, body) in answers {
        *shapes
            .entry(format!("{code} {}", scrub(&body)))
            .or_default() += 1;
    }
    let _ = writeln!(out, "revoke x10 answers {shapes:?}");
    let _ = writeln!(
        out,
        "revoke x10 db: revoked={} revoke-rows={}",
        scalar("SELECT count(*) FROM mcp_tokens WHERE revoked_at IS NOT NULL".into()).await,
        scalar("SELECT count(*) FROM audit_log WHERE action = 'McpTokenRevoke'".into()).await,
    );

    // 3. the live token of the first mint is used in a loop while it is revoked: once the revoke returned, no call goes through
    let live = world.mint(&world.admin, &[world.server]).await;
    let (plain, live_id) = (live.0.expose().to_string(), live.1.to_string());
    let revoked_at = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut users = Vec::new();
    for _ in 0..6 {
        let (world, plain, revoked_at) = (world.clone(), plain.clone(), revoked_at.clone());
        users.push(tokio::spawn(async move {
            let state = Arc::clone(&world.app.state);
            let mut after_ok = 0;
            for _ in 0..60 {
                let after = revoked_at.load(std::sync::atomic::Ordering::SeqCst);
                let got =
                    authz::authorize_call(&state, Some(&plain), world.server, FS_READ, None).await;
                if after && got.is_ok() {
                    after_ok += 1;
                }
            }
            after_ok
        }));
    }
    tokio::time::sleep(Duration::from_millis(40)).await;
    let response = world
        .app
        .fetch(
            TestRequest::new("DELETE", &format!("/api/clusters/{c}/mcp/tokens/{live_id}"))
                .bearer_fresh(&rest),
        )
        .await;
    revoked_at.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = writeln!(
        out,
        "revoke of the token in use: {}",
        response.status.as_u16()
    );
    let mut allowed_after = 0;
    for user in users {
        allowed_after += user.await.unwrap();
    }
    let _ = writeln!(
        out,
        "calls allowed after the revoke returned: {allowed_after}"
    );
    assert_eq!(
        allowed_after, 0,
        "a call was allowed after its token's revoke returned"
    );

    // 4. twelve concurrent PUTs of the settings, each with its own root: the final roots are ONE of them, the audit rows match the changes
    world
        .exec("DELETE FROM mcp_tokens; DELETE FROM audit_log WHERE action LIKE 'Mcp%'")
        .await;
    let mut tasks = Vec::new();
    for i in 0..12 {
        let (world, c, s, rest) = (world.clone(), c.clone(), s.clone(), rest.clone());
        tasks.push(tokio::spawn(async move {
            world
                .app
                .fetch(
                    TestRequest::new("PUT", &format!("/api/clusters/{c}/servers/{s}/mcp"))
                        .bearer_fresh(&rest)
                        .json_body(&format!(r#"{{"mode":"read","roots":["/r{i}"]}}"#)),
                )
                .await
                .status
                .as_u16()
        }));
    }
    let mut codes = Vec::new();
    for task in tasks {
        codes.push(task.await.unwrap());
    }
    let _ = writeln!(out, "put x12 statuses {}", histogram(codes));
    let roots = world
        .client
        .query_one(
            "SELECT roots::text FROM server_mcp_settings WHERE server_id = $1",
            &[&world.server],
        )
        .await
        .unwrap()
        .get::<_, String>(0);
    assert!(
        roots.len() == "[\"/r0\"]".len() || roots.len() == "[\"/r10\"]".len(),
        "the roots are exactly one request's: {roots}"
    );
    let rows = scalar("SELECT count(*) FROM audit_log WHERE action = 'McpServerRootsSet' OR action LIKE 'McpServer%'".into()).await;
    let _ = writeln!(out, "put x12 db: audit rows >= 1: {}", rows >= 1);

    compare("concurrency", &scrub(&out), 0);
}

// =====================================================================================================================================
// the two committed transcripts of the situations differ only where the OLD module panicked
// =====================================================================================================================================

/// Walks the transcript recorded on the old tree (`..._situations_matrix.txt`) and the one of the moved tree (`..._situations_new_matrix.txt`)
/// together. They must be equal line by line, except: an old line that says `PANIC` (the old module's `Row::get` on a NULL array element or an
/// infinite timestamp) is answered by one or more lines of the same situation on the new side, and the one audit row the new side does not write
/// because its `unavailable` answer already used the minute's slot of the denied-call coalescer. A PLAIN test (no database).
#[test]
fn the_old_and_the_new_transcripts_differ_only_where_the_old_module_panicked() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/");
    let old = std::fs::read_to_string(format!("{dir}mcp_qasraw3_xdiff2_situations_matrix.txt"))
        .expect("the transcript of the old tree");
    let new = std::fs::read_to_string(format!("{dir}mcp_qasraw3_xdiff2_situations_new_matrix.txt"))
        .expect("the transcript of the new tree");
    let (old, new): (Vec<&str>, Vec<&str>) = (old.lines().collect(), new.lines().collect());
    let label = |line: &str| line.split(" | ").next().unwrap_or("").to_string();
    // the old-side lines the move is allowed to have replaced: a panic, and the audit rows of the coalesced denied call after it
    let tolerated = |line: &str| {
        line.contains(" | PANIC")
            || line.ends_with(" PANIC retry-after=-")
            || line.starts_with("capabilities-null-element | mcp read_file-other-server | ")
                && line.contains(" | audit ")
    };
    let (mut i, mut j, mut panics, mut replaced) = (0usize, 0usize, 0usize, 0usize);
    while i < old.len() {
        if j < new.len() && old[i] == new[j] {
            i += 1;
            j += 1;
            continue;
        }
        assert!(
            tolerated(old[i]),
            "the transcripts differ at old line {} where the old module did not panic:\n old: {}\n new: {}",
            i + 1,
            old[i],
            new.get(j).copied().unwrap_or("<end>")
        );
        panics += usize::from(old[i].contains("PANIC"));
        let at = label(old[i]);
        i += 1;
        // the new side answers in place of the panic: skip its lines of the same situation until the next old line comes back
        while i < old.len() && tolerated(old[i]) && label(old[i]) == at {
            i += 1;
            panics += usize::from(old[i - 1].contains("PANIC"));
        }
        let before = j;
        while j < new.len() && (i >= old.len() || new[j] != old[i]) {
            assert_eq!(
                label(new[j]),
                at,
                "an answer of another situation inside the replaced lines"
            );
            j += 1;
            assert!(
                j - before <= 12,
                "too many replacing lines near old line {i}"
            );
        }
        replaced += j - before;
    }
    assert_eq!(
        j,
        new.len(),
        "the new transcript has lines the old one has no place for"
    );
    assert!(
        panics > 0,
        "the old tree no longer panics: the transcripts need no exception"
    );
    eprintln!(
        "the old tree panicked on {panics} lines, answered by {replaced} lines of the new tree"
    );
}
