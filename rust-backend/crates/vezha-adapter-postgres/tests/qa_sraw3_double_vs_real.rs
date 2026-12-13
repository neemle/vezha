//! VEZHA-29 S-RAW-3 QA: the in-memory double and the Postgres adapter, side by side, on cases the contract suite does not write (hostile and
//! boundary values, ties, defaults). The SAME script runs against both and records an observation per step (no ids, only what a caller can
//! tell); the two transcripts are compared. A line that differs is a divergence of the double from the real thing (the contract suite is
//! the only thing that keeps a double honest; where it is silent, the double is free to be wrong). Database tier (`#[ignore]`d).
//!
//! Known and accepted divergences are listed in `KNOWN` with the reason; any other difference fails.
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use common::mcp_db::RealMcpFixture;
use uuid::Uuid;
use vezha_adapter_postgres::PgMcpStore;
use vezha_application::mcp_store::{
    AdminAuditRow, AuditRow, McpStore, MintOutcome, MintToken, NewToken, RevokeOutcome,
    SettingsOutcome, SettingsVerdict, TokenBrief,
};
use vezha_application::testing::{InMemoryMcpStore, ManualClock, McpFixture, McpServerSpec};

fn admin_row(
    cluster: Uuid,
    actor: Uuid,
    action: &str,
    resource: Option<Uuid>,
    meta: &str,
) -> AdminAuditRow {
    AdminAuditRow {
        cluster_id: cluster,
        actor_id: actor,
        action: action.to_string(),
        resource_type: "McpToken".to_string(),
        resource_id: resource,
        metadata_json: meta.to_string(),
        ip: None,
    }
}

fn token(cluster: Uuid, user: Uuid, name: &str, n: u8, ttl: i64) -> NewToken {
    NewToken {
        id: Uuid::new_v4(),
        cluster_id: cluster,
        created_by: user,
        name: name.to_string(),
        prefix: format!("vzm_{n}"),
        hash: vec![n; 32],
        ttl_secs: ttl,
    }
}

fn class<T: std::fmt::Debug, E: std::fmt::Debug>(r: &Result<T, E>) -> String {
    match r {
        Ok(v) => format!("ok {v:?}"),
        Err(e) => {
            let text = format!("{e:?}");
            format!("err {}", text.split(['(', ' ', '{']).next().unwrap_or(""))
        }
    }
}

fn mint_class(r: &Result<MintOutcome, vezha_application::mcp_store::StepError>) -> String {
    match r {
        Ok(MintOutcome::Minted(_)) => "minted".to_string(),
        Ok(other) => format!("{other:?}"),
        Err(e) => format!("err at {:?}", e.step),
    }
}

async fn try_mint(
    port: &dyn McpStore,
    cluster: Uuid,
    user: Uuid,
    t: &NewToken,
    servers: &[Uuid],
    cap: i64,
) -> String {
    let row = admin_row(cluster, user, "McpTokenCreate", Some(t.id), "{}");
    mint_class(
        &port
            .mint_token(MintToken {
                token: t,
                servers,
                max_active: cap,
                audit: &row,
            })
            .await,
    )
}

async fn script(port: &dyn McpStore, fx: &dyn McpFixture) -> Vec<String> {
    let mut o: Vec<String> = Vec::new();
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let other_owner = fx.user().await;
    let other_cluster = fx.cluster(other_owner).await;
    let server = fx.server(cluster, &McpServerSpec::named("web-01")).await;
    let foreign = fx
        .server(other_cluster, &McpServerSpec::named("b-01"))
        .await;

    // names
    let long = "n".repeat(65);
    let multi64 = "\u{e9}".repeat(64);
    let multi65 = "\u{e9}".repeat(65);
    for (label, name, n) in [
        ("name empty", "", 1u8),
        ("name 65", long.as_str(), 2),
        ("name 64 multibyte", multi64.as_str(), 3),
        ("name 65 multibyte", multi65.as_str(), 4),
        ("name NUL", "a\u{0}b", 5),
        ("name spaces", "   ", 6),
    ] {
        let t = token(cluster, owner, name, n, 3600);
        o.push(format!(
            "mint {label}: {}",
            try_mint(port, cluster, owner, &t, &[server], 100).await
        ));
    }
    // the same hash twice
    let a = token(cluster, owner, "dup-a", 50, 3600);
    let mut b = token(cluster, owner, "dup-b", 50, 3600);
    b.id = Uuid::new_v4();
    o.push(format!(
        "mint first {}",
        try_mint(port, cluster, owner, &a, &[server], 100).await
    ));
    o.push(format!(
        "mint same hash {}",
        try_mint(port, cluster, owner, &b, &[server], 100).await
    ));
    // the same id twice
    let mut c = token(cluster, owner, "dup-id", 51, 3600);
    c.id = a.id;
    o.push(format!(
        "mint same id {}",
        try_mint(port, cluster, owner, &c, &[server], 100).await
    ));
    // servers
    for (label, servers, n) in [
        ("servers none", vec![], 60u8),
        ("servers twice", vec![server, server], 61),
        ("servers unknown", vec![Uuid::new_v4()], 62),
        ("servers foreign", vec![foreign], 63),
        ("servers own and foreign", vec![server, foreign], 64),
    ] {
        let t = token(cluster, owner, label, n, 3600);
        let r = try_mint(port, cluster, owner, &t, &servers, 100).await;
        let grants = port
            .list_grants(cluster)
            .await
            .map(|g| g.iter().filter(|x| x.token_id == t.id).count());
        o.push(format!("mint {label}: {r}, grants {}", class(&grants)));
    }
    // caps and lifetimes
    for (label, cap, ttl, n) in [
        ("cap 0", 0i64, 3600i64, 70u8),
        ("cap negative", -1, 3600, 71),
        ("ttl 0", 100, 0, 72),
        ("ttl negative", 100, -5, 73),
        // (i64::MAX and i64::MIN are NOT here: the double PANICS on them ("Duration out of bounds" of `datetime::plus_seconds`) where the
        // adapter answers an error; `qa_the_double_panics_on_a_lifetime_beyond_its_clock` pins that, the handlers bound the lifetime to 30 days)
        ("ttl 300 years", 100, 9_467_280_000, 74),
        ("ttl minus 300 years", 100, -9_467_280_000, 75),
    ] {
        let t = token(cluster, owner, label, n, ttl);
        let r = try_mint(port, cluster, owner, &t, &[server], cap).await;
        let found = port
            .find_token_by_hash(&t.hash)
            .await
            .map(|f| f.map(|x| (x.expired, x.revoked)));
        o.push(format!("mint {label}: {r}, then {}", class(&found)));
    }
    // ties: sequential mints without the clock moving, list and revoke-all order
    let (c2, o2) = (fx.cluster(owner).await, owner);
    let mut ids = Vec::new();
    for n in 0..6u8 {
        let t = token(c2, o2, &format!("seq{n}"), 100 + n, 3600);
        let _ = try_mint(port, c2, o2, &t, &[], 100).await;
        ids.push((t.id, n));
    }
    let listed: Vec<u8> = port
        .list_tokens(c2)
        .await
        .map(|l| {
            l.iter()
                .filter_map(|x| ids.iter().find(|(i, _)| *i == x.id).map(|(_, n)| *n))
                .collect()
        })
        .unwrap_or_default();
    o.push(format!(
        "list_tokens order after sequential mints: {listed:?}"
    ));
    let revoked = port
        .revoke_all_tokens(c2, o2, "r", &|_: &[Uuid]| {
            admin_row(c2, o2, "McpRevokeAll", None, "{}")
        })
        .await
        .map(|v| {
            v.iter()
                .filter_map(|x| ids.iter().find(|(i, _)| i == x).map(|(_, n)| *n))
                .collect::<Vec<u8>>()
        });
    o.push(format!(
        "revoke_all order after sequential mints: {}",
        class(&revoked)
    ));
    // touch
    let live = token(cluster, owner, "touch", 80, 3600);
    let _ = try_mint(port, cluster, owner, &live, &[server], 100).await;
    for (label, ip) in [
        ("ip 64", Some("9".repeat(64))),
        ("ip 65", Some("9".repeat(65))),
        ("ip 64 again", Some("9".repeat(64))),
        ("ip none", None),
        ("ip none again", None),
        ("ip empty", Some(String::new())),
    ] {
        let r = port.touch_token(live.id, ip.as_deref()).await;
        o.push(format!("touch {label}: {}", class(&r)));
    }
    o.push(format!(
        "touch unknown: {}",
        class(&port.touch_token(Uuid::new_v4(), None).await)
    ));
    // capabilities
    for (label, caps) in [
        ("empty", vec![]),
        ("empty again", vec![]),
        (
            "dups",
            vec!["a".to_string(), "a".to_string(), "A".to_string()],
        ),
        (
            "dups again",
            vec!["a".to_string(), "a".to_string(), "A".to_string()],
        ),
        ("NUL", vec!["a\u{0}b".to_string()]),
        (
            "reordered",
            vec!["A".to_string(), "a".to_string(), "a".to_string()],
        ),
    ] {
        let r = port.set_agent_capabilities(server, &caps).await;
        o.push(format!(
            "capabilities {label}: {} stored {:?}",
            class(&r),
            fx.stored_capabilities(server).await
        ));
    }
    let _ = port
        .set_agent_capabilities(server, &["mcp_fs_v1".to_string(), "X".to_string()])
        .await;
    for cap in ["mcp_fs_v1", "MCP_FS_V1", "X", "x", "", "mcp_fs_v1 "] {
        let r = port
            .server_mcp(cluster, server, cap)
            .await
            .map(|m| m.map(|s| s.agent_capable));
        o.push(format!("server_mcp capability {cap:?}: {}", class(&r)));
    }
    // audit rows
    for (label, meta) in [
        ("object", r#"{"status":"started","a":1}"#),
        ("not json", "{"),
        ("array", "[1]"),
        ("scalar", "5"),
        ("null", "null"),
        ("empty", ""),
    ] {
        let r = port
            .insert_audit_row(&AuditRow {
                cluster_id: cluster,
                actor_id: owner,
                action: "McpCall",
                resource_type: "Server",
                resource_id: Some(server),
                status: "started",
                metadata_json: meta,
                ip: None,
            })
            .await;
        let fin = match &r {
            Ok(id) => class(&port.finish_audit_row(*id, "ok", r#"{"status":"ok"}"#).await),
            Err(_) => "-".to_string(),
        };
        o.push(format!(
            "audit {label}: insert {}, finish {fin}",
            class(&r.map(|_| ()))
        ));
    }
    let id = port
        .insert_audit_row(&AuditRow {
            cluster_id: cluster,
            actor_id: owner,
            action: "McpCall",
            resource_type: "Server",
            resource_id: Some(server),
            status: "started",
            metadata_json: r#"{"status":"started"}"#,
            ip: None,
        })
        .await
        .unwrap();
    for (label, patch) in [
        ("invalid", "{"),
        ("array", "[1]"),
        ("scalar", "5"),
        ("null", "null"),
        ("empty object", "{}"),
        ("status", r#"{"status":"ok"}"#),
        ("again", r#"{"status":"error"}"#),
    ] {
        o.push(format!(
            "finish {label}: {}",
            class(&port.finish_audit_row(id, "ok", patch).await)
        ));
    }
    // gauge
    fx.age(400).await;
    for (older, window, limit) in [
        (300i64, 86_400i64, 5u64),
        (300, 100, 5),
        (0, 86_400, 5),
        (-5, 86_400, 5),
        (300, 86_400, 0),
    ] {
        let r = port
            .count_unfinished_calls_within(older, window, Duration::from_millis(limit))
            .await;
        o.push(format!("gauge {older} {window} {limit}ms: {}", class(&r)));
    }
    // grant rows: limit and order
    let big = token(cluster, owner, "big", 120, 3600);
    let mut all_servers = vec![server];
    for n in 0..7u8 {
        all_servers.push(
            fx.server(
                cluster,
                &McpServerSpec::named(&format!(
                    "zz-{}",
                    ["b", "B", "a", "A", "a1", "_", "\u{e9}"][n as usize]
                )),
            )
            .await,
        );
    }
    let _ = try_mint(port, cluster, owner, &big, &all_servers, 100).await;
    for limit in [0i64, 1, 3, 100, -1] {
        let r = port
            .list_grant_rows(big.id, limit)
            .await
            .map(|rows| rows.iter().map(|r| r.name.clone()).collect::<Vec<_>>());
        o.push(format!("grant rows limit {limit}: {}", class(&r)));
    }
    // settings
    for (label, verdict_mode, secs, roots) in [
        ("mode garbage", "write", None, None),
        ("full secs 0", "full", Some(0i64), None),
        ("full secs negative", "full", Some(-60), None),
        // (i64::MAX panics the double in `plus_seconds`, as a lifetime does: see the last test)
        ("full secs 950 years", "full", Some(30_000_000_000), None),
        ("roots not json", "read", None, Some("{")),
        ("roots object", "read", None, Some("{\"a\":1}")),
        ("roots null", "read", None, Some("null")),
        ("roots empty", "read", None, Some("[]")),
        ("roots unicode", "read", None, Some("[\"/\u{e9}\"]")),
        ("keep roots", "off", None, None),
    ] {
        let mode = verdict_mode.to_string();
        let roots = roots.map(str::to_string);
        let r = port
            .change_server_settings(cluster, server, "mcp_fs_v1", &move |_| {
                SettingsVerdict::Apply {
                    audits: vec![],
                    mode: mode.clone(),
                    full_for_secs: secs,
                    roots_json: roots.clone(),
                    updated_by: owner,
                }
            })
            .await;
        let shown = match &r {
            Ok(SettingsOutcome::Changed(m)) => format!(
                "changed mode={} roots={} active={} boxed={}",
                m.mode,
                m.roots_json,
                m.full_active,
                m.full_until.is_some()
            ),
            Ok(other) => format!("{other:?}"),
            Err(e) => format!("err at {:?}", e.step),
        };
        o.push(format!("settings {label}: {shown}"));
    }
    // revoke
    let r1 = token(cluster, owner, "rv", 130, 3600);
    let _ = try_mint(port, cluster, owner, &r1, &[server], 100).await;
    for (label, who, tok) in [
        ("foreign cluster", other_cluster, r1.id),
        ("unknown", cluster, Uuid::new_v4()),
        ("own", cluster, r1.id),
        ("again", cluster, r1.id),
    ] {
        let r = port
            .revoke_token(who, tok, owner, "r", &|_: &TokenBrief| {
                admin_row(who, owner, "McpTokenRevoke", Some(tok), "{}")
            })
            .await;
        let shown = match r {
            Ok(RevokeOutcome::Revoked) => "revoked".to_string(),
            Ok(other) => format!("{other:?}"),
            Err(e) => format!("err at {:?}", e.step),
        };
        o.push(format!("revoke {label}: {shown}"));
    }
    o
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_double_and_the_adapter_agree_on_hostile_and_boundary_cases() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let real_fx = RealMcpFixture::connect(db.url()).await;
    let real = Arc::new(PgMcpStore::new(db.pool(4)));
    let double = InMemoryMcpStore::new(Arc::new(ManualClock::at_unix(1_798_761_600)));
    let on_real = script(real.as_ref(), &real_fx).await;
    let on_double = script(&double, &double).await;
    assert_eq!(on_real.len(), on_double.len());
    let mut differences = Vec::new();
    for (r, d) in on_real.iter().zip(on_double.iter()) {
        if r != d {
            differences.push(format!("REAL   {r}\n  DOUBLE {d}"));
        }
    }
    eprintln!(
        "QA double vs real: {} observations, {} differ",
        on_real.len(),
        differences.len()
    );
    for d in &differences {
        eprintln!("QA DIVERGENCE {d}");
    }
    let unknown: Vec<_> = differences
        .iter()
        .filter(|d| !KNOWN.iter().any(|k| d.contains(k)))
        .collect();
    assert!(
        unknown.is_empty(),
        "the double differs from the adapter on:\n{}",
        unknown
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// Divergences of the double from the database that are RECORDED (QA of S-RAW-3, findings QF-D1 .. QF-D4 of TESTING.md): the double does not
/// model the constraints and the type checks of the server for values the handlers never send. Any OTHER difference fails.
///
/// * QF-D1 the table's CHECKs and types: a token name outside 1..64 characters or with a NUL, a duplicate token id, an address over 64
///   characters, a NUL in a capability, metadata or a patch that is not JSON, a settings mode outside off/read/full, roots that are not JSON,
///   a negative LIMIT: the database refuses, the double stores or answers;
/// * QF-D2 a mint of the same server twice is `ServerNotFound` in the adapter (`count = 1`, two asked) and a success in the double;
/// * QF-D3 ties: two rows written in sequence share the double's clock instant, so `list_tokens` (newest first) and `revoke_all_tokens`
///   (creation order) fall back to the id (random) where the database orders by its own `now()` (distinct per transaction);
/// * QF-D4 the `status` of an audit row is the argument in the double and `metadata->>'status'` in the database (an array or scalar
///   metadata has none, so a finish matches no row there), and `jsonb` prints `{"a": 1}` where the double keeps the text it was given.
const KNOWN: &[&str] = &[
    "mint name empty",
    "mint name 65",
    "mint name 65 multibyte",
    "mint name NUL",
    "mint same id",
    "mint servers twice",
    "list_tokens order after sequential mints",
    "revoke_all order after sequential mints",
    "touch ip 65",
    "touch ip 64 again",
    "capabilities NUL",
    "audit not json",
    "audit array",
    "audit scalar",
    "audit null",
    "audit empty",
    "finish invalid",
    "finish array",
    "grant rows limit -1",
    "settings mode garbage",
    "settings roots not json",
    "settings roots object",
];

/// The double is NOT total over the port's input: a lifetime beyond the range of its clock panics ("Duration out of bounds"), where the adapter
/// answers an error and writes nothing. Unreachable from the handlers (the lifetime is bounded to 30 days) and so a note on the double, not on
/// the store; pinned here so a later change of either is seen.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa_the_double_panics_on_a_lifetime_beyond_its_clock() {
    let double = Arc::new(InMemoryMcpStore::new(Arc::new(ManualClock::at_unix(
        1_798_761_600,
    ))));
    let owner = double.user().await;
    let cluster = double.cluster(owner).await;
    let server = double
        .server(cluster, &McpServerSpec::named("web-01"))
        .await;
    let d = double.clone();
    let joined = tokio::spawn(async move {
        let t = token(cluster, owner, "huge", 9, i64::MAX);
        try_mint(d.as_ref(), cluster, owner, &t, &[server], 10).await
    })
    .await;
    assert!(
        joined.is_err_and(|e| e.is_panic()),
        "the double no longer panics on a lifetime of i64::MAX"
    );
}
