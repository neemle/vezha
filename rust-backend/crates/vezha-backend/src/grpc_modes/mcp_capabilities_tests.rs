//! `Hello.capabilities` at the admission (VEZHA-25 A3, requirement N2 of the A1 QA), through the real
//! `resolve_admission` against a real Postgres. The contract has no bound on the list; the backend reads at
//! most the first 32 entries, keeps those of at most 64 bytes made of the characters of a capability name,
//! and stores ONLY that bounded set on the server row (`servers.agent_capabilities`). `mcp_fs_v1` is matched
//! exactly. The pure rules are the inline tests of `mcp/capabilities.rs`; this is the wiring.

use super::*;
use crate::PgPool;
use crate::fake_agent::default_hello;
use crate::oidc_stub::SeedUser;
use crate::pg_test_harness::TestDb;

const SECRET_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

struct Rig {
    _test_db: TestDb,
    db: tokio_postgres::Client,
    pool: PgPool,
    /// A server with no identity secret that has been seen: admitted on its id, no proof needed.
    legacy: Uuid,
    /// A server with an identity secret: a Hello with no proof is refused.
    enrolled: Uuid,
}

async fn rig() -> Rig {
    let test_db = TestDb::create().await.expect("create the test database");
    let db = crate::connect_postgres(test_db.url(), "mcp-capabilities-rig")
        .await
        .expect("connect to the test database");
    let owner = SeedUser::new("owner-caps@vezha.test");
    owner.insert(&db).await;
    let cluster = Uuid::new_v4();
    db.execute(
        "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ($1, $2, 'c_caps', 300)",
        &[&cluster, &owner.id],
    )
    .await
    .expect("seed the cluster");
    let (legacy, enrolled) = (Uuid::new_v4(), Uuid::new_v4());
    for (id, name, secret, seen) in [
        (
            legacy,
            "s_legacy",
            "NULL".to_string(),
            "TIMESTAMPTZ '2000-01-01'",
        ),
        (
            enrolled,
            "s_enrolled",
            format!("decode('{SECRET_HEX}', 'hex')"),
            "NULL",
        ),
    ] {
        db.batch_execute(&format!(
            "INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode, ip_stick_mode, identity_secret, last_seen_at)
               VALUES ('{id}', '{cluster}', '{name}', '{name}.test', 'linux', '', FALSE, 'Active', TRUE, {secret}, {seen});"
        ))
        .await
        .expect("seed a server");
    }
    let pool = PgPool::new(test_db.url(), "mcp-capabilities-pool")
        .await
        .expect("a pool");
    Rig {
        _test_db: test_db,
        db,
        pool,
        legacy,
        enrolled,
    }
}

async fn admit(
    rig: &Rig,
    server: Uuid,
    capabilities: Vec<String>,
) -> (Option<Uuid>, grpc::Welcome) {
    let state = GrpcRuntimeState::new(rig.pool.clone(), AgentHub::new(), None, None, None);
    let mut hello = default_hello(server);
    hello.capabilities = capabilities;
    resolve_admission(&rig.db, &hello, None, None, &state.hello_replay, None)
        .await
        .expect("an answer, whatever it is")
}

async fn stored(rig: &Rig, server: Uuid) -> Vec<String> {
    rig.db
        .query_one(
            "SELECT agent_capabilities FROM servers WHERE id = $1",
            &[&server],
        )
        .await
        .unwrap()
        .get(0)
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// The capability an agent advertises is stored; a Hello without any clears it (an agent that was
/// downgraded stops being MCP-capable at its next Hello).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_admitted_hello_stores_the_capabilities_and_the_next_one_replaces_them() {
    let rig = rig().await;
    assert!(
        stored(&rig, rig.legacy).await.is_empty(),
        "a new column starts empty"
    );
    let (admitted, _) = admit(&rig, rig.legacy, names(&["mcp_fs_v1", "future_thing"])).await;
    assert_eq!(admitted, Some(rig.legacy));
    assert_eq!(
        stored(&rig, rig.legacy).await,
        ["mcp_fs_v1", "future_thing"]
    );
    // a Hello with no capabilities (an old agent): the set is cleared, MCP is refused again
    let (admitted, _) = admit(&rig, rig.legacy, Vec::new()).await;
    assert_eq!(admitted, Some(rig.legacy));
    assert!(stored(&rig, rig.legacy).await.is_empty());
}

/// N2: a Hello with a hundred thousand capability strings is admitted like any other and stores at most 32
/// short ones; the capability behind the 32nd place is not recognised; an oversize string is not stored.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_hello_with_a_hundred_thousand_capabilities_stores_at_most_32_short_ones() {
    let rig = rig().await;
    let mut flood: Vec<String> = (0..100_000).map(|i| format!("cap_{i}")).collect();
    flood[5_000] = "mcp_fs_v1".to_string();
    let (admitted, _) = admit(&rig, rig.legacy, flood).await;
    assert_eq!(
        admitted,
        Some(rig.legacy),
        "the flood does not refuse the Hello"
    );
    let kept = stored(&rig, rig.legacy).await;
    assert_eq!(kept.len(), 32);
    assert!(kept.iter().all(|c| c.len() <= 64));
    assert!(
        !kept.iter().any(|c| c == "mcp_fs_v1"),
        "behind the bound: not recognised"
    );

    // oversize and malformed entries are dropped, the exact capability inside the bound is kept
    let (admitted, _) = admit(
        &rig,
        rig.legacy,
        vec![
            "x".repeat(65),
            "y".repeat(1024 * 1024),
            "with space".to_string(),
            "mcp_fs_v1".to_string(),
            "z".repeat(64),
        ],
    )
    .await;
    assert_eq!(admitted, Some(rig.legacy));
    assert_eq!(
        stored(&rig, rig.legacy).await,
        vec!["mcp_fs_v1".to_string(), "z".repeat(64)]
    );
}

/// A Hello that is REFUSED stores nothing: only an admitted agent's word is kept.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refused_hello_stores_no_capabilities() {
    let rig = rig().await;
    // a server that has an identity secret, asked with no proof: refused like any identity failure
    let (admitted, _) = admit(&rig, rig.enrolled, names(&["mcp_fs_v1"])).await;
    assert_eq!(admitted, None);
    assert!(stored(&rig, rig.enrolled).await.is_empty());
    // an id that names no server stores nothing either (and fails nothing)
    let (admitted, _) = admit(&rig, Uuid::new_v4(), names(&["mcp_fs_v1"])).await;
    assert_eq!(admitted, None);
}
