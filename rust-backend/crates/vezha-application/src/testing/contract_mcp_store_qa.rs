//! VEZHA-29 S-RAW-3 QA: contract sections the developer's `contract_mcp_store` does not have, found by planting (a plant that read the grant of
//! the facts by SERVER only, and the double's twin of it, survived the whole developer suite): a grant belongs to ONE token and ONE server.
//! Run against the double (plain tier) and against the real adapter (database tier).

use uuid::Uuid;

use super::contract_mcp_store::{McpFixture, ServerSpec};
use crate::mcp_store::{AdminAuditRow, McpStore, MintOutcome, MintToken, NewToken, TokenBrief};

fn audit(cluster: Uuid, actor: Uuid, resource: Option<Uuid>) -> AdminAuditRow {
    AdminAuditRow {
        cluster_id: cluster,
        actor_id: actor,
        action: "McpTokenCreate".to_string(),
        resource_type: "McpToken".to_string(),
        resource_id: resource,
        metadata_json: "{}".to_string(),
        ip: None,
    }
}

async fn mint(
    port: &dyn McpStore,
    fx: &dyn McpFixture,
    cluster: Uuid,
    user: Uuid,
    n: u8,
    servers: &[Uuid],
) -> Uuid {
    let id = fx.id().await;
    let token = NewToken {
        id,
        cluster_id: cluster,
        created_by: user,
        name: format!("qa token {n}"),
        prefix: format!("vzm_q{n}"),
        hash: vec![200 + n; 32],
        ttl_secs: 3600,
    };
    let row = audit(cluster, user, Some(id));
    match port
        .mint_token(MintToken {
            token: &token,
            servers,
            max_active: 50,
            audit: &row,
        })
        .await
    {
        Ok(MintOutcome::Minted(_)) => id,
        other => panic!("mcp store (qa): the mint of token {n} was {other:?}"),
    }
}

/// What a token may reach is what ITS grants say: a token with no grant on a server never reads the grant of another token on that server
/// (nor the approval flag or the level of it), a grant on one server never answers for another, and the settings of one server never answer for
/// another. Every one of these is a widening of access when it is wrong.
pub async fn qa_contract_mcp_store_grants_are_per_token_and_per_server(
    port: &dyn McpStore,
    fx: &dyn McpFixture,
) {
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let (s1, s2) = (
        fx.server(cluster, &ServerSpec::named("qa-one")).await,
        fx.server(cluster, &ServerSpec::named("qa-two")).await,
    );
    fx.settings_row(s1, "read", None, "[\"/a\"]").await;
    // A holds a grant on s1; B holds none; C holds one on s2 only
    let a = mint(port, fx, cluster, owner, 1, &[s1]).await;
    let b = mint(port, fx, cluster, owner, 2, &[]).await;
    let c = mint(port, fx, cluster, owner, 3, &[s2]).await;
    // make A's grant unlike the default one, so that a borrowed grant shows in every field
    fx.grant(a, s1, "full", true).await;

    let facts = |token, server| async move {
        port.load_call_facts(token, server)
            .await
            .unwrap_or_else(|e| panic!("mcp store (qa): facts failed: {e}"))
            .unwrap_or_else(|| panic!("mcp store (qa): no token"))
    };
    let of_a = facts(a, s1).await;
    assert_eq!(
        (of_a.grant_level.as_deref(), of_a.grant_requires_approval),
        (Some("full"), true),
        "mcp store (qa): the holder reads its own grant"
    );
    // B has no grant on s1, whatever A holds there
    let of_b = facts(b, s1).await;
    assert_eq!(
        (of_b.grant_level.as_deref(), of_b.grant_requires_approval),
        (None, false),
        "mcp store (qa): a token with no grant read the grant of ANOTHER token on the server"
    );
    // C has a grant on s2 only: on s1 it has none
    let of_c = facts(c, s1).await;
    assert_eq!(
        of_c.grant_level, None,
        "mcp store (qa): a token read the grant of another token on the server it asked about"
    );
    // A has a grant on s1 only: on s2 it has none (a grant of another server never answers)
    let of_a2 = facts(a, s2).await;
    assert_eq!(
        (of_a2.grant_level.as_deref(), of_a2.grant_requires_approval),
        (None, false),
        "mcp store (qa): a grant on one server answered for another"
    );
    // the settings of s1 (mode read) are not the settings of s2 (none)
    assert_eq!(
        (of_a2.mode.as_deref(), of_a2.roots_json.as_deref()),
        (None, None),
        "mcp store (qa): the settings of one server answered for another"
    );
    assert_eq!(of_a.mode.as_deref(), Some("read"));
    // the listings
    assert!(
        port.list_grant_rows(b, 10).await.unwrap().is_empty(),
        "mcp store (qa): a token with no grant lists the servers of another"
    );
    let rows = port.list_grant_rows(a, 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].server_id, s1);
    let grants = port.list_grants(cluster).await.unwrap();
    assert_eq!(
        grants.iter().filter(|g| g.token_id == b).count(),
        0,
        "mcp store (qa): a grant was listed for a token that holds none"
    );
    assert_eq!(grants.len(), 2);
    // a refused mint (a server of another cluster) leaves no grant of the token behind
    let other_owner = fx.user().await;
    let other_cluster = fx.cluster(other_owner).await;
    let foreign = fx
        .server(other_cluster, &ServerSpec::named("qa-foreign"))
        .await;
    let id = fx.id().await;
    let token = NewToken {
        id,
        cluster_id: cluster,
        created_by: owner,
        name: "qa refused".to_string(),
        prefix: "vzm_qr".to_string(),
        hash: vec![250; 32],
        ttl_secs: 3600,
    };
    let row = audit(cluster, owner, Some(id));
    let refused = port
        .mint_token(MintToken {
            token: &token,
            servers: &[s1, foreign],
            max_active: 50,
            audit: &row,
        })
        .await;
    assert!(
        matches!(refused, Ok(MintOutcome::ServerNotFound)),
        "mcp store (qa): {refused:?}"
    );
    assert!(
        port.find_token_by_hash(&token.hash)
            .await
            .unwrap()
            .is_none()
    );
    // a revoke of A does not touch B's or C's facts
    let revoked = port
        .revoke_token(cluster, a, owner, "qa", &|_: &TokenBrief| {
            audit(cluster, owner, Some(a))
        })
        .await;
    assert!(revoked.is_ok(), "{revoked:?}");
    assert!(facts(a, s1).await.token_revoked);
    assert!(!facts(b, s1).await.token_revoked);
    assert!(!facts(c, s2).await.token_revoked);
}
