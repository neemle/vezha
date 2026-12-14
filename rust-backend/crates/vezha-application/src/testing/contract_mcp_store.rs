//! The contract suite of the MCP store port (VEZHA-29 S-RAW-3): `port_contract_mcp_store(port, fixture)`, the checks every
//! implementation must pass. It runs against the in-memory double in this crate's tests and, unchanged, against the Postgres adapter on a
//! disposable database (the adapter's `tests/mcp_store_contract.rs`, database tier): a double and an adapter that disagree on one line are a
//! bug in one of them. The sections are separate functions (`contract_*`), each on a world of its own, so a plant that breaks one rule
//! names the section that caught it.
//!
//! The suite needs what the facts point at: accounts (a foreign key), clusters, members, servers with their marks, grants and settings a
//! mint cannot write (a `full` grant, a reserved approval flag, a settings row the administration did not make), the means to read the audit
//! rows and the marks of a token the port does not return, and a way to let time pass (the database's clock cannot be set: the fixture shifts
//! what is stored instead). Those are the [`McpFixture`], one per implementation.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime;

use crate::mcp_store::{
    AdminAuditRow, AuditRow, McpStore, MintOutcome, MintToken, NewToken, RevokeOutcome,
    SettingsOutcome, SettingsVerdict, Step, TokenBrief,
};

/// The identity secret of a server row, as a fixture writes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Identity {
    /// No secret (`NULL`).
    Null,
    /// A secret of these bytes (zero bytes is a secret of zero length, which the decision reads like `NULL`).
    Secret(Vec<u8>),
}

/// The columns of a server row the MCP module reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerSpec {
    /// `servers.name`.
    pub name: String,
    /// `servers.hostname`.
    pub hostname: Option<String>,
    /// `servers.os`.
    pub os: Option<String>,
    /// `servers.platform_paused`.
    pub paused: bool,
    /// `servers.identity_secret`.
    pub identity: Identity,
    /// `servers.agent_capabilities`.
    pub capabilities: Vec<String>,
}

impl ServerSpec {
    /// A server called `name`, not paused, with an identity secret and the capability `mcp_fs_v1`, host `<name>.test`, os `linux`.
    pub fn named(name: &str) -> Self {
        ServerSpec {
            name: name.to_string(),
            hostname: Some(format!("{name}.test")),
            os: Some("linux".to_string()),
            paused: false,
            identity: Identity::Secret(vec![7; 32]),
            capabilities: vec!["mcp_fs_v1".to_string()],
        }
    }
}

/// One audit row as the contract reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    /// `McpToken` for the row of a call, `User` for the row of an administrative action.
    pub actor_type: String,
    /// The actor.
    pub actor_id: Uuid,
    /// The action.
    pub action: String,
    /// The resource type.
    pub resource_type: String,
    /// The target.
    pub resource_id: Option<Uuid>,
    /// `metadata->>'status'` (a call's row); `None` for an administrative row.
    pub status: Option<String>,
    /// The client address.
    pub ip: Option<String>,
}

/// What a token row holds that the port does not return.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenMarks {
    /// `revoked_by`.
    pub revoked_by: Option<Uuid>,
    /// `revoked_reason`.
    pub revoked_reason: Option<String>,
    /// `token_hash`: the one thing stored of the plain token.
    pub stored_hash: Vec<u8>,
}

/// What the contract needs from the environment of the implementation under test.
#[async_trait]
pub trait McpFixture: Send + Sync {
    /// A fresh id (the port has no random source).
    async fn id(&self) -> Uuid;
    /// A live account, new on every call.
    async fn user(&self) -> Uuid;
    /// Sets the three marks of the account of `user` (`deleted_at`, `blocked_at`, `platform_paused`).
    async fn set_marks(&self, user: Uuid, deleted: bool, blocked: bool, paused: bool);
    /// A cluster owned by `owner`, new on every call.
    async fn cluster(&self, owner: Uuid) -> Uuid;
    /// Changes the owner of `cluster`.
    async fn set_owner(&self, cluster: Uuid, owner: Uuid);
    /// Sets the member row of `user` (the role is free text).
    async fn set_member(&self, cluster: Uuid, user: Uuid, role: &str);
    /// Removes the member row.
    async fn remove_member(&self, cluster: Uuid, user: Uuid);
    /// A server in `cluster`.
    async fn server(&self, cluster: Uuid, spec: &ServerSpec) -> Uuid;
    /// Rewrites the columns of `server`.
    async fn rewrite_server(&self, server: Uuid, spec: &ServerSpec);
    /// Deletes the server (its grants and settings go with it).
    async fn remove_server(&self, server: Uuid);
    /// Writes a grant the port does not make (`full`, or with the approval flag set).
    async fn grant(&self, token: Uuid, server: Uuid, level: &str, requires_approval: bool);
    /// Writes a settings row the way the administration would have, `full_for_secs` from now.
    async fn settings_row(
        &self,
        server: Uuid,
        mode: &str,
        full_for_secs: Option<i64>,
        roots_json: &str,
    );
    /// Lets `secs` seconds pass: everything stored with an instant is now `secs` older, and what the store's clock reads is `secs` later.
    async fn age(&self, secs: i64);
    /// The audit rows of `cluster`, oldest first.
    async fn audit(&self, cluster: Uuid) -> Vec<AuditEntry>;
    /// What a token row holds that the port does not return; `None` when there is no such token.
    async fn token_marks(&self, token: Uuid) -> Option<TokenMarks>;
    /// The stored capabilities of `server`.
    async fn stored_capabilities(&self, server: Uuid) -> Option<Vec<String>>;
}

const IP: &str = "203.0.113.5";

fn hash(n: u8) -> Vec<u8> {
    vec![n; 32]
}

fn new_token(id: Uuid, cluster: Uuid, user: Uuid, name: &str, n: u8, ttl: i64) -> NewToken {
    NewToken {
        id,
        cluster_id: cluster,
        created_by: user,
        name: name.to_string(),
        prefix: format!("vzm_{n:04}"),
        hash: hash(n),
        ttl_secs: ttl,
    }
}

fn admin_audit(cluster: Uuid, actor: Uuid, action: &str, resource: Option<Uuid>) -> AdminAuditRow {
    AdminAuditRow {
        cluster_id: cluster,
        actor_id: actor,
        action: action.to_string(),
        resource_type: "McpToken".to_string(),
        resource_id: resource,
        metadata_json: r#"{"k":"v"}"#.to_string(),
        ip: Some(IP.to_string()),
    }
}

/// A mint with the default cap of 20.
async fn mint(
    port: &dyn McpStore,
    token: &NewToken,
    servers: &[Uuid],
    cap: i64,
    audit: &AdminAuditRow,
) -> MintOutcome {
    port.mint_token(MintToken {
        token,
        servers,
        max_active: cap,
        audit,
    })
    .await
    .unwrap_or_else(|e| panic!("mcp store: mint failed at {e}"))
}

async fn minted(
    port: &dyn McpStore,
    fx: &dyn McpFixture,
    cluster: Uuid,
    user: Uuid,
    n: u8,
    servers: &[Uuid],
) -> Uuid {
    let id = fx.id().await;
    let token = new_token(id, cluster, user, &format!("token {n}"), n, 3600);
    let audit = admin_audit(cluster, user, "McpTokenCreate", Some(id));
    match mint(port, &token, servers, 20, &audit).await {
        MintOutcome::Minted(_) => id,
        other => panic!("mcp store: the mint of token {n} was {other:?}"),
    }
}

async fn audit_count(fx: &dyn McpFixture, cluster: Uuid) -> usize {
    fx.audit(cluster).await.len()
}

async fn facts(port: &dyn McpStore, token: Uuid, server: Uuid) -> crate::mcp_store::CallFacts {
    port.load_call_facts(token, server)
        .await
        .unwrap_or_else(|e| panic!("mcp store: load_call_facts failed: {e}"))
        .unwrap_or_else(|| panic!("mcp store: load_call_facts found no token"))
}

/// The whole suite.
pub async fn port_contract_mcp_store(port: &dyn McpStore, fx: &dyn McpFixture) {
    contract_tokens(port, fx).await;
    contract_the_cap(port, fx).await;
    contract_refused_mints_write_nothing(port, fx).await;
    contract_revoke(port, fx).await;
    contract_revoke_all(port, fx).await;
    contract_lists(port, fx).await;
    contract_facts(port, fx).await;
    contract_facts_marks(port, fx).await;
    contract_touch(port, fx).await;
    contract_explicit_owner_and_role(port, fx).await;
    contract_server_settings(port, fx).await;
    contract_capabilities(port, fx).await;
    contract_audit_of_calls(port, fx).await;
    contract_grant_rows(port, fx).await;
}

/// A token is stored with its hash and prefix, found by the hash, expires by the store's clock, and its mint is one audited unit.
pub async fn contract_tokens(port: &dyn McpStore, fx: &dyn McpFixture) {
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let server = fx.server(cluster, &ServerSpec::named("web-01")).await;
    let id = fx.id().await;
    let token = new_token(id, cluster, owner, "ci bot", 1, 3600);
    let audit = admin_audit(cluster, owner, "McpTokenCreate", Some(id));
    let MintOutcome::Minted(expires_at) = mint(port, &token, &[server], 20, &audit).await else {
        panic!("mcp store: the first mint was refused");
    };
    let found = port
        .find_token_by_hash(&hash(1))
        .await
        .expect("find")
        .expect("mcp store: the minted token is not found by its hash");
    assert_eq!(
        (
            found.id,
            found.cluster_id,
            found.created_by,
            found.name.as_str(),
            found.expired,
            found.revoked
        ),
        (id, cluster, owner, "ci bot", false, false),
        "mcp store: the row found by the hash"
    );
    assert!(
        port.find_token_by_hash(&hash(2))
            .await
            .expect("find")
            .is_none(),
        "mcp store: a hash nobody holds found a token"
    );
    let marks = fx.token_marks(id).await.expect("the token row");
    assert_eq!(
        marks.stored_hash,
        hash(1),
        "mcp store: what is stored of the token is its hash"
    );
    let listed = port.list_tokens(cluster).await.expect("list");
    assert_eq!(listed.len(), 1, "mcp store: the list of the cluster");
    let item = &listed[0];
    assert_eq!(
        (
            item.id,
            item.name.as_str(),
            item.prefix.as_str(),
            item.created_by
        ),
        (id, "ci bot", "vzm_0001", owner)
    );
    assert_eq!(
        item.expires_at, expires_at,
        "mcp store: the expiry the mint answered is the one stored"
    );
    assert_eq!(
        datetime::seconds_between(item.expires_at, item.created_at),
        3600,
        "mcp store: a token expires its lifetime after it was minted"
    );
    assert!(
        item.revoked_at.is_none() && item.last_used_at.is_none() && item.last_used_ip.is_none()
    );
    // one audit row, of the administration, written with the mint
    let rows = fx.audit(cluster).await;
    assert_eq!(rows.len(), 1, "mcp store: a mint writes one audit row");
    assert_eq!(
        (
            rows[0].actor_type.as_str(),
            rows[0].actor_id,
            rows[0].action.as_str(),
            rows[0].resource_id,
            rows[0].ip.as_deref()
        ),
        ("User", owner, "McpTokenCreate", Some(id), Some(IP))
    );
    // the grant is stored at the level `read`, with no approval
    let grants = port.list_grants(cluster).await.expect("grants");
    assert_eq!(grants.len(), 1);
    assert_eq!(
        (
            grants[0].token_id,
            grants[0].server_id,
            grants[0].level.as_str()
        ),
        (id, server, "read")
    );
    // a second mint of the same hash fails as ONE unit: no token, no row
    let again = new_token(fx.id().await, cluster, owner, "twin", 1, 3600);
    let before = audit_count(fx, cluster).await;
    let error = port
        .mint_token(MintToken {
            token: &again,
            servers: &[server],
            max_active: 20,
            audit: &admin_audit(cluster, owner, "McpTokenCreate", Some(again.id)),
        })
        .await
        .expect_err("mcp store: a second token with the same hash was stored");
    assert_eq!(error.step, Step::InsertToken, "mcp store: the failing step");
    assert_eq!(
        audit_count(fx, cluster).await,
        before,
        "mcp store: the audit row of a failed mint stayed"
    );
    assert_eq!(port.list_tokens(cluster).await.expect("list").len(), 1);
    // the clock of the store decides expiry
    fx.age(3599).await;
    assert!(
        !port
            .find_token_by_hash(&hash(1))
            .await
            .unwrap()
            .unwrap()
            .expired,
        "mcp store: expired a second early"
    );
    fx.age(2).await;
    assert!(
        port.find_token_by_hash(&hash(1))
            .await
            .unwrap()
            .unwrap()
            .expired,
        "mcp store: a token past its lifetime is not expired"
    );
}

/// The cap counts ACTIVE tokens: not revoked, not expired.
pub async fn contract_the_cap(port: &dyn McpStore, fx: &dyn McpFixture) {
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let server = fx.server(cluster, &ServerSpec::named("web-01")).await;
    let other = fx.cluster(owner).await;
    let first = fx.id().await;
    let a = new_token(first, cluster, owner, "a", 11, 3600);
    let audit = admin_audit(cluster, owner, "McpTokenCreate", Some(first));
    assert!(matches!(
        mint(port, &a, &[server], 2, &audit).await,
        MintOutcome::Minted(_)
    ));
    let second = fx.id().await;
    let b = new_token(second, cluster, owner, "b", 12, 60);
    assert!(matches!(
        mint(port, &b, &[server], 2, &audit).await,
        MintOutcome::Minted(_)
    ));
    let c = new_token(fx.id().await, cluster, owner, "c", 13, 3600);
    let before = audit_count(fx, cluster).await;
    assert_eq!(
        mint(port, &c, &[server], 2, &audit).await,
        MintOutcome::LimitReached,
        "mcp store: the third token of a cluster capped at two"
    );
    assert_eq!(audit_count(fx, cluster).await, before);
    assert!(port.find_token_by_hash(&hash(13)).await.unwrap().is_none());
    // another cluster has a cap of its own
    let foreign_server = fx.server(other, &ServerSpec::named("x")).await;
    let d = new_token(fx.id().await, other, owner, "d", 14, 3600);
    assert!(matches!(
        mint(port, &d, &[foreign_server], 2, &audit).await,
        MintOutcome::Minted(_)
    ));
    // a revoked token no longer counts
    let outcome = port
        .revoke_token(cluster, first, owner, "test", &|brief: &TokenBrief| {
            admin_audit(cluster, owner, "McpTokenRevoke", Some(first)).with_name(&brief.name)
        })
        .await
        .expect("revoke");
    assert_eq!(outcome, RevokeOutcome::Revoked);
    assert!(
        matches!(
            mint(port, &c, &[server], 2, &audit).await,
            MintOutcome::Minted(_)
        ),
        "mcp store: a revoked token still counts against the cap"
    );
    // an expired one neither
    fx.age(61).await;
    let e = new_token(fx.id().await, cluster, owner, "e", 15, 3600);
    assert!(
        matches!(
            mint(port, &e, &[server], 2, &audit).await,
            MintOutcome::Minted(_)
        ),
        "mcp store: an expired token still counts against the cap"
    );
    assert_eq!(
        mint(
            port,
            &new_token(fx.id().await, cluster, owner, "f", 16, 3600),
            &[server],
            0,
            &audit
        )
        .await,
        MintOutcome::LimitReached,
        "mcp store: a cap of zero admits nobody"
    );
}

trait WithName {
    fn with_name(self, name: &str) -> Self;
}

impl WithName for AdminAuditRow {
    fn with_name(mut self, name: &str) -> Self {
        self.metadata_json = format!(r#"{{"tokenName":"{name}"}}"#);
        self
    }
}

/// A mint that is refused writes NOTHING: no token, no grant, no audit row; and a server of another cluster is a server that is not there.
pub async fn contract_refused_mints_write_nothing(port: &dyn McpStore, fx: &dyn McpFixture) {
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let other = fx.cluster(owner).await;
    let mine = fx.server(cluster, &ServerSpec::named("mine")).await;
    let theirs = fx.server(other, &ServerSpec::named("theirs")).await;
    let unknown = fx.id().await;
    for (label, servers) in [
        ("another cluster's server", vec![theirs]),
        ("an unknown server", vec![unknown]),
        ("one good and one foreign", vec![mine, theirs]),
        ("one good and one unknown", vec![mine, unknown]),
    ] {
        let id = fx.id().await;
        let token = new_token(id, cluster, owner, "refused", 21, 3600);
        let audit = admin_audit(cluster, owner, "McpTokenCreate", Some(id));
        assert_eq!(
            mint(port, &token, &servers, 20, &audit).await,
            MintOutcome::ServerNotFound,
            "mcp store: a mint with {label}"
        );
        assert!(
            port.find_token_by_hash(&hash(21)).await.unwrap().is_none(),
            "mcp store: a refused mint ({label}) stored the token"
        );
        assert!(
            port.list_grants(cluster).await.unwrap().is_empty()
                && port.list_grants(other).await.unwrap().is_empty(),
            "mcp store: a refused mint ({label}) stored a grant"
        );
        assert_eq!(
            audit_count(fx, cluster).await,
            0,
            "mcp store: a refused mint ({label}) wrote its audit row"
        );
    }
}

/// A revoke finds the token only inside the cluster, is one audited unit, and writes nothing for a token that is revoked already.
pub async fn contract_revoke(port: &dyn McpStore, fx: &dyn McpFixture) {
    let owner = fx.user().await;
    let actor = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let other = fx.cluster(owner).await;
    let server = fx.server(cluster, &ServerSpec::named("a")).await;
    let foreign = fx.server(other, &ServerSpec::named("b")).await;
    let mine = minted(port, fx, cluster, owner, 31, &[server]).await;
    let theirs = minted(port, fx, other, owner, 32, &[foreign]).await;
    let asked = AtomicUsize::new(0);
    let seen = Mutex::new(Vec::new());
    let audit = |brief: &TokenBrief| {
        asked.fetch_add(1, Ordering::SeqCst);
        seen.lock().unwrap().push(brief.clone());
        admin_audit(cluster, actor, "McpTokenRevoke", Some(mine)).with_name(&brief.name)
    };
    let before = audit_count(fx, cluster).await;
    // another cluster's token and an unknown one are the same: not found, nothing asked, nothing written
    for token in [theirs, fx.id().await] {
        let outcome = port
            .revoke_token(cluster, token, actor, "by user", &audit)
            .await
            .expect("revoke");
        assert_eq!(
            outcome,
            RevokeOutcome::NotFound,
            "mcp store: a token outside the cluster"
        );
    }
    assert_eq!(
        asked.load(Ordering::SeqCst),
        0,
        "mcp store: the audit was asked for a token that is not there"
    );
    assert!(
        !port
            .find_token_by_hash(&hash(32))
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert_eq!(audit_count(fx, cluster).await, before);
    // the revoke
    let outcome = port
        .revoke_token(cluster, mine, actor, "by user", &audit)
        .await
        .expect("revoke");
    assert_eq!(outcome, RevokeOutcome::Revoked);
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        [TokenBrief {
            name: "token 31".into(),
            revoked: false
        }],
        "mcp store: the audit is built from the token the unit found"
    );
    let marks = fx.token_marks(mine).await.unwrap();
    assert_eq!(
        (marks.revoked_by, marks.revoked_reason.as_deref()),
        (Some(actor), Some("by user")),
        "mcp store: the marks of a revoke"
    );
    assert!(
        port.find_token_by_hash(&hash(31))
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    let rows = fx.audit(cluster).await;
    assert_eq!(rows.len(), before + 1);
    assert_eq!(rows.last().unwrap().action, "McpTokenRevoke");
    // again: nothing changes, no row
    let outcome = port
        .revoke_token(cluster, mine, owner, "second", &audit)
        .await
        .expect("revoke");
    assert_eq!(outcome, RevokeOutcome::AlreadyRevoked);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        1,
        "mcp store: the audit was asked for a token that was revoked already"
    );
    assert_eq!(audit_count(fx, cluster).await, before + 1);
    let marks = fx.token_marks(mine).await.unwrap();
    assert_eq!(
        (marks.revoked_by, marks.revoked_reason.as_deref()),
        (Some(actor), Some("by user")),
        "mcp store: a second revoke rewrote the marks of the first"
    );
}

/// Revoke-all revokes every token of the cluster that is not revoked (an expired one too), returns them in creation order, and writes one row.
pub async fn contract_revoke_all(port: &dyn McpStore, fx: &dyn McpFixture) {
    let owner = fx.user().await;
    let actor = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let other = fx.cluster(owner).await;
    let server = fx.server(cluster, &ServerSpec::named("a")).await;
    let foreign = fx.server(other, &ServerSpec::named("b")).await;
    let t1 = {
        let id = fx.id().await;
        let token = new_token(id, cluster, owner, "t1", 41, 30);
        let audit = admin_audit(cluster, owner, "McpTokenCreate", Some(id));
        assert!(matches!(
            mint(port, &token, &[server], 20, &audit).await,
            MintOutcome::Minted(_)
        ));
        id
    };
    fx.age(1).await;
    let t2 = minted(port, fx, cluster, owner, 42, &[server]).await;
    fx.age(1).await;
    let t3 = minted(port, fx, cluster, owner, 43, &[server]).await;
    let theirs = minted(port, fx, other, owner, 44, &[foreign]).await;
    let revoked = port
        .revoke_token(cluster, t2, owner, "first", &|b: &TokenBrief| {
            admin_audit(cluster, owner, "McpTokenRevoke", Some(t2)).with_name(&b.name)
        })
        .await
        .unwrap();
    assert_eq!(revoked, RevokeOutcome::Revoked);
    fx.age(60).await; // t1 has expired by now
    let before = audit_count(fx, cluster).await;
    let given = Mutex::new(Vec::new());
    let ids = port
        .revoke_all_tokens(cluster, actor, "revoked_all", &|ids: &[Uuid]| {
            given.lock().unwrap().extend_from_slice(ids);
            admin_audit(cluster, actor, "McpRevokeAll", Some(cluster))
        })
        .await
        .expect("revoke all");
    assert_eq!(
        ids,
        vec![t1, t3],
        "mcp store: the tokens revoked (not the revoked one, the expired one included), oldest first"
    );
    assert_eq!(
        *given.lock().unwrap(),
        ids,
        "mcp store: the audit is built from the ids found"
    );
    assert_eq!(
        audit_count(fx, cluster).await,
        before + 1,
        "mcp store: revoke-all writes ONE row"
    );
    for (n, expected) in [(41u8, true), (43, true), (42, true), (44, false)] {
        assert_eq!(
            port.find_token_by_hash(&hash(n))
                .await
                .unwrap()
                .unwrap()
                .revoked,
            expected,
            "mcp store: token {n} revoked after a revoke-all of the cluster"
        );
    }
    let marks = fx.token_marks(t2).await.unwrap();
    assert_eq!(
        marks.revoked_by,
        Some(owner),
        "mcp store: revoke-all rewrote the marks of an earlier revoke"
    );
    let marks = fx.token_marks(t3).await.unwrap();
    assert_eq!(
        (marks.revoked_by, marks.revoked_reason.as_deref()),
        (Some(actor), Some("revoked_all"))
    );
    let _ = theirs;
    // nothing is left to revoke: an empty answer, and the row of the action is still written
    let again = port
        .revoke_all_tokens(cluster, actor, "revoked_all", &|ids: &[Uuid]| {
            assert!(ids.is_empty());
            admin_audit(cluster, actor, "McpRevokeAll", Some(cluster))
        })
        .await
        .unwrap();
    assert!(again.is_empty());
    assert_eq!(audit_count(fx, cluster).await, before + 2);
}

/// The lists: tokens newest first, grants by token then server, only the cluster's.
pub async fn contract_lists(port: &dyn McpStore, fx: &dyn McpFixture) {
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let other = fx.cluster(owner).await;
    let s1 = fx.server(cluster, &ServerSpec::named("s1")).await;
    let s2 = fx.server(cluster, &ServerSpec::named("s2")).await;
    let foreign = fx.server(other, &ServerSpec::named("s3")).await;
    let a = minted(port, fx, cluster, owner, 51, &[s1, s2]).await;
    fx.age(1).await;
    let b = minted(port, fx, cluster, owner, 52, &[s2]).await;
    let c = minted(port, fx, other, owner, 53, &[foreign]).await;
    let listed: Vec<Uuid> = port
        .list_tokens(cluster)
        .await
        .unwrap()
        .into_iter()
        .map(|t| t.id)
        .collect();
    assert_eq!(
        listed,
        vec![b, a],
        "mcp store: the list is newest first and holds the cluster's tokens only"
    );
    let grants = port.list_grants(cluster).await.unwrap();
    let mut expected = vec![(a, s1), (a, s2), (b, s2)];
    expected.sort();
    assert_eq!(
        grants
            .iter()
            .map(|g| (g.token_id, g.server_id))
            .collect::<Vec<_>>(),
        expected,
        "mcp store: the grants of the cluster by token then server"
    );
    assert!(grants.iter().all(|g| g.level == "read"));
    assert_eq!(port.list_grants(other).await.unwrap().len(), 1);
    assert!(port.list_tokens(fx.id().await).await.unwrap().is_empty());
    let _ = c;
}

/// The facts of a call, from one snapshot: what each field answers in each situation.
pub async fn contract_facts(port: &dyn McpStore, fx: &dyn McpFixture) {
    let owner = fx.user().await;
    let admin = fx.user().await;
    let cluster = fx.cluster(owner).await;
    fx.set_member(cluster, admin, "Admin").await;
    let other = fx.cluster(owner).await;
    let server = fx.server(cluster, &ServerSpec::named("web-01")).await;
    let bare = fx.server(cluster, &ServerSpec::named("bare")).await;
    let foreign = fx.server(other, &ServerSpec::named("foreign")).await;
    let token = minted(port, fx, cluster, admin, 61, &[server]).await;
    fx.settings_row(server, "read", None, r#"["/a"]"#).await;

    let f = facts(port, token, server).await;
    assert!(
        !f.token_expired && !f.token_revoked,
        "mcp store: a live token"
    );
    assert!(f.user_present && !f.user_deleted && !f.user_blocked && !f.user_paused);
    assert_eq!(f.explicit_role.as_deref(), Some("Admin"));
    assert!(!f.cluster_hidden);
    assert_eq!(f.server_cluster, Some(cluster));
    assert!(!f.server_paused && f.server_has_identity);
    assert_eq!(f.server_capabilities, vec!["mcp_fs_v1".to_string()]);
    assert_eq!(f.grant_level.as_deref(), Some("read"));
    assert!(!f.grant_requires_approval);
    assert_eq!(f.mode.as_deref(), Some("read"));
    assert!(!f.full_active);
    assert_eq!(f.roots_json.as_deref(), Some(r#"["/a"]"#));

    // a server the token holds no grant on, and one without a settings row: the grant and the settings are absent, the rest is read
    let f = facts(port, token, bare).await;
    assert_eq!(f.server_cluster, Some(cluster));
    assert!(f.grant_level.is_none() && !f.grant_requires_approval);
    assert!(f.mode.is_none() && f.roots_json.is_none() && !f.full_active);
    // the server of another cluster is read as it is, with the token's own grant absent
    let f = facts(port, token, foreign).await;
    assert_eq!(
        f.server_cluster,
        Some(other),
        "mcp store: the cluster the server belongs to"
    );
    assert!(f.grant_level.is_none());
    // a server that is not there
    let f = facts(port, token, fx.id().await).await;
    assert!(f.server_cluster.is_none() && !f.server_paused && !f.server_has_identity);
    assert!(f.server_capabilities.is_empty() && f.grant_level.is_none() && f.mode.is_none());
    // a token that is not there
    assert!(
        port.load_call_facts(fx.id().await, server)
            .await
            .unwrap()
            .is_none()
    );

    // the owner's own token: the explicit role is Owner even with a member row of another role
    let owners = minted(port, fx, cluster, owner, 62, &[server]).await;
    fx.set_member(cluster, owner, "Viewer").await;
    assert_eq!(
        facts(port, owners, server).await.explicit_role.as_deref(),
        Some("Owner")
    );
    // a minter with no member row has no explicit role
    fx.remove_member(cluster, admin).await;
    let f = facts(port, token, server).await;
    assert!(
        f.explicit_role.is_none(),
        "mcp store: a role came from nowhere"
    );
    // a free-text role is returned as stored
    fx.set_member(cluster, admin, "Weird Role").await;
    assert_eq!(
        facts(port, token, server).await.explicit_role.as_deref(),
        Some("Weird Role")
    );

    // the flags of the token
    port.revoke_token(cluster, owners, owner, "test", &|b: &TokenBrief| {
        admin_audit(cluster, owner, "McpTokenRevoke", Some(owners)).with_name(&b.name)
    })
    .await
    .unwrap();
    let f = facts(port, owners, server).await;
    assert!(f.token_revoked && !f.token_expired);
    // (a token of the maker: the database revokes the tokens of a member whose row is removed or whose role changes, in a trigger of
    // its own, which is not the port's rule and not what this line asks)
    let fresh = minted(port, fx, cluster, owner, 63, &[server]).await;
    fx.age(3601).await;
    let f = facts(port, fresh, server).await;
    assert!(
        f.token_expired && !f.token_revoked,
        "mcp store: an expired token"
    );
}

/// The marks of the minting user, of the cluster's owner and of the server, and the settings clock.
pub async fn contract_facts_marks(port: &dyn McpStore, fx: &dyn McpFixture) {
    let owner = fx.user().await;
    let admin = fx.user().await;
    let cluster = fx.cluster(owner).await;
    fx.set_member(cluster, admin, "Admin").await;
    let server = fx.server(cluster, &ServerSpec::named("web-01")).await;
    let token = minted(port, fx, cluster, admin, 71, &[server]).await;

    for (label, deleted, blocked, paused) in [
        ("deleted", true, false, false),
        ("blocked", false, true, false),
        ("paused", false, false, true),
        ("all three", true, true, true),
    ] {
        fx.set_marks(admin, deleted, blocked, paused).await;
        let f = facts(port, token, server).await;
        assert_eq!(
            (
                f.user_present,
                f.user_deleted,
                f.user_blocked,
                f.user_paused
            ),
            (true, deleted, blocked, paused),
            "mcp store: the marks of the minting user ({label})"
        );
    }
    fx.set_marks(admin, false, false, false).await;

    // the owner's account deleted: the cluster is hidden from its members; the owner's blocked or paused account hides nothing
    fx.set_marks(owner, false, true, true).await;
    assert!(
        !facts(port, token, server).await.cluster_hidden,
        "mcp store: a blocked owner hides the cluster"
    );
    fx.set_marks(owner, true, false, false).await;
    assert!(
        facts(port, token, server).await.cluster_hidden,
        "mcp store: a deleted owner does not hide the cluster"
    );
    fx.set_marks(owner, false, false, false).await;
    // the cluster changed hands to a deleted account
    let successor = fx.user().await;
    fx.set_marks(successor, true, false, false).await;
    fx.set_owner(cluster, successor).await;
    assert!(facts(port, token, server).await.cluster_hidden);
    fx.set_owner(cluster, owner).await;
    assert!(!facts(port, token, server).await.cluster_hidden);

    // the server's marks: the pause, the identity (a secret of zero bytes is no secret), the capabilities
    let mut spec = ServerSpec::named("web-01");
    spec.paused = true;
    spec.identity = Identity::Secret(Vec::new());
    spec.capabilities = vec!["b".into(), "a".into()];
    fx.rewrite_server(server, &spec).await;
    let f = facts(port, token, server).await;
    assert!(f.server_paused, "mcp store: a paused server");
    assert!(
        !f.server_has_identity,
        "mcp store: a secret of zero bytes counts as an identity"
    );
    assert_eq!(
        f.server_capabilities,
        vec!["b".to_string(), "a".to_string()],
        "mcp store: the capabilities as stored, in order"
    );
    spec.paused = false;
    spec.identity = Identity::Null;
    fx.rewrite_server(server, &spec).await;
    let f = facts(port, token, server).await;
    assert!(!f.server_paused && !f.server_has_identity);
    spec.identity = Identity::Secret(vec![1]);
    fx.rewrite_server(server, &spec).await;
    assert!(facts(port, token, server).await.server_has_identity);

    // the grant: a reserved level and the approval flag
    fx.grant(token, server, "full", true).await;
    let f = facts(port, token, server).await;
    assert_eq!(f.grant_level.as_deref(), Some("full"));
    assert!(f.grant_requires_approval);

    // the time box of `full`: active while `full_until` is in the future by the store's clock, not after it, not without one
    fx.settings_row(server, "full", Some(3600), "[]").await;
    let f = facts(port, token, server).await;
    assert_eq!(
        (f.mode.as_deref(), f.full_active, f.roots_json.as_deref()),
        (Some("full"), true, Some("[]"))
    );
    fx.age(3601).await;
    assert!(
        !facts(port, token, server).await.full_active,
        "mcp store: a time box that has ended is still active"
    );
    fx.settings_row(server, "full", None, "[]").await;
    assert!(
        !facts(port, token, server).await.full_active,
        "mcp store: `full` without a time box is active"
    );
    fx.settings_row(server, "off", Some(3600), "[]").await;
    assert_eq!(
        facts(port, token, server).await.mode.as_deref(),
        Some("off")
    );
}

/// The use of a token is written at most once a minute unless the address changed.
pub async fn contract_touch(port: &dyn McpStore, fx: &dyn McpFixture) {
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let server = fx.server(cluster, &ServerSpec::named("a")).await;
    let token = minted(port, fx, cluster, owner, 81, &[server]).await;
    let used =
        |t: &crate::mcp_store::TokenListItem| (t.last_used_at.is_some(), t.last_used_ip.clone());
    let read = || async { used(&port.list_tokens(cluster).await.unwrap()[0]) };
    assert_eq!(read().await, (false, None));
    assert_eq!(
        port.touch_token(token, Some(IP)).await.unwrap(),
        1,
        "mcp store: the first use"
    );
    assert_eq!(read().await, (true, Some(IP.to_string())));
    assert_eq!(
        port.touch_token(token, Some(IP)).await.unwrap(),
        0,
        "mcp store: a second use within the minute from the same address"
    );
    assert_eq!(
        port.touch_token(token, Some("198.51.100.1")).await.unwrap(),
        1,
        "mcp store: a new address"
    );
    assert_eq!(read().await.1.as_deref(), Some("198.51.100.1"));
    assert_eq!(
        port.touch_token(token, None).await.unwrap(),
        1,
        "mcp store: no address after an address differs"
    );
    assert_eq!(read().await.1, None);
    assert_eq!(
        port.touch_token(token, None).await.unwrap(),
        0,
        "mcp store: no address twice"
    );
    fx.age(59).await;
    assert_eq!(
        port.touch_token(token, None).await.unwrap(),
        0,
        "mcp store: written again before the minute was over"
    );
    fx.age(2).await;
    assert_eq!(
        port.touch_token(token, None).await.unwrap(),
        1,
        "mcp store: not written again after the minute"
    );
    assert_eq!(port.touch_token(fx.id().await, Some(IP)).await.unwrap(), 0);
}

/// Who is an explicit owner, and the explicit role.
pub async fn contract_explicit_owner_and_role(port: &dyn McpStore, fx: &dyn McpFixture) {
    let owner = fx.user().await;
    let co_owner = fx.user().await;
    let admin = fx.user().await;
    let viewer = fx.user().await;
    let stranger = fx.user().await;
    let cluster = fx.cluster(owner).await;
    fx.set_member(cluster, co_owner, "Owner").await;
    fx.set_member(cluster, admin, "Admin").await;
    fx.set_member(cluster, viewer, "Viewer").await;
    for (who, user, expected_owner, expected_role) in [
        ("the maker", owner, true, Some("Owner")),
        ("an Owner member", co_owner, true, Some("Owner")),
        ("an Admin member", admin, false, Some("Admin")),
        ("a Viewer member", viewer, false, Some("Viewer")),
        ("somebody with no row", stranger, false, None),
    ] {
        assert_eq!(
            port.is_explicit_owner(cluster, user).await.unwrap(),
            expected_owner,
            "mcp store: is_explicit_owner of {who}"
        );
        assert_eq!(
            port.explicit_role(cluster, user).await.unwrap().as_deref(),
            expected_role,
            "mcp store: explicit_role of {who}"
        );
    }
    assert!(
        !port.is_explicit_owner(fx.id().await, owner).await.unwrap(),
        "mcp store: an owner of nothing"
    );
    assert!(
        port.explicit_role(fx.id().await, owner)
            .await
            .unwrap()
            .is_none()
    );
    // the maker with a member row of another role is still the Owner
    fx.set_member(cluster, owner, "Viewer").await;
    assert_eq!(
        port.explicit_role(cluster, owner).await.unwrap().as_deref(),
        Some("Owner")
    );
    // the standing of the account: deleted, blocked and paused users are not asked as owners; the ROLE does not look at it
    for (label, deleted, blocked, paused) in [
        ("deleted", true, false, false),
        ("blocked", false, true, false),
        ("paused", false, false, true),
    ] {
        fx.set_marks(co_owner, deleted, blocked, paused).await;
        assert!(
            !port.is_explicit_owner(cluster, co_owner).await.unwrap(),
            "mcp store: a {label} account is an explicit owner"
        );
        assert_eq!(
            port.explicit_role(cluster, co_owner)
                .await
                .unwrap()
                .as_deref(),
            Some("Owner")
        );
    }
    fx.set_marks(co_owner, false, false, false).await;
    // the maker's account deleted: the cluster is hidden from everybody
    fx.set_marks(owner, true, false, false).await;
    for user in [owner, co_owner, admin, viewer, stranger] {
        assert!(
            !port.is_explicit_owner(cluster, user).await.unwrap(),
            "mcp store: an owner of a hidden cluster"
        );
        assert!(
            port.explicit_role(cluster, user).await.unwrap().is_none(),
            "mcp store: a role in a hidden cluster"
        );
    }
}

/// The settings of a server: the read, and the change as one unit with its audit rows.
pub async fn contract_server_settings(port: &dyn McpStore, fx: &dyn McpFixture) {
    let owner = fx.user().await;
    let actor = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let other = fx.cluster(owner).await;
    let mut spec = ServerSpec::named("web-01");
    spec.identity = Identity::Secret(Vec::new());
    let server = fx.server(cluster, &spec).await;
    let foreign = fx.server(other, &ServerSpec::named("foreign")).await;
    let cap = "mcp_fs_v1";

    // no row: mode off, no roots
    let s = port
        .server_mcp(cluster, server, cap)
        .await
        .unwrap()
        .expect("the server");
    assert_eq!(
        (
            s.server_id,
            s.name.as_str(),
            s.agent_capable,
            s.has_identity,
            s.platform_paused
        ),
        (server, "web-01", true, true, false),
        "mcp store: the server (an empty secret IS an identity here)"
    );
    assert_eq!(
        (s.mode.as_str(), s.roots_json.as_str(), s.full_active),
        ("off", "[]", false)
    );
    assert!(s.full_until.is_none() && s.updated_at.is_none() && s.updated_by.is_none());
    assert!(
        !port
            .server_mcp(cluster, server, "other")
            .await
            .unwrap()
            .unwrap()
            .agent_capable
    );
    assert!(
        port.server_mcp(cluster, foreign, cap)
            .await
            .unwrap()
            .is_none(),
        "mcp store: another cluster's server"
    );
    assert!(port.server_mcp(other, server, cap).await.unwrap().is_none());
    assert!(
        port.server_mcp(cluster, fx.id().await, cap)
            .await
            .unwrap()
            .is_none()
    );

    let seen = Mutex::new(Vec::new());
    let apply = |mode: &str, secs: Option<i64>, roots: Option<&str>, rows: usize| {
        let (mode, roots) = (mode.to_string(), roots.map(str::to_string));
        move |current: &crate::mcp_store::ServerMcp| {
            let _ = current;
            SettingsVerdict::Apply {
                audits: (0..rows)
                    .map(|n| {
                        admin_audit(
                            cluster,
                            actor,
                            if n == 0 {
                                "McpServerModeSet"
                            } else {
                                "McpRootsSet"
                            },
                            Some(server),
                        )
                    })
                    .collect(),
                mode: mode.clone(),
                full_for_secs: secs,
                roots_json: roots.clone(),
                updated_by: actor,
            }
        }
    };
    let record = |current: &crate::mcp_store::ServerMcp| {
        seen.lock()
            .unwrap()
            .push((current.mode.clone(), current.roots_json.clone()));
    };
    // a refusal writes nothing
    let refuse = |current: &crate::mcp_store::ServerMcp| {
        record(current);
        SettingsVerdict::Refuse
    };
    let outcome = port
        .change_server_settings(cluster, server, cap, &refuse)
        .await
        .unwrap();
    assert_eq!(outcome, SettingsOutcome::Refused);
    assert_eq!(audit_count(fx, cluster).await, 0);
    assert_eq!(
        port.server_mcp(cluster, server, cap)
            .await
            .unwrap()
            .unwrap()
            .mode,
        "off"
    );
    // another cluster's server, and an unknown one: not found, the verdict is not asked
    let asked = AtomicBool::new(false);
    for (c, s) in [
        (cluster, foreign),
        (other, server),
        (cluster, fx.id().await),
    ] {
        let outcome = port
            .change_server_settings(c, s, cap, &|_: &crate::mcp_store::ServerMcp| {
                asked.store(true, Ordering::SeqCst);
                SettingsVerdict::Refuse
            })
            .await
            .unwrap();
        assert_eq!(outcome, SettingsOutcome::NotFound);
    }
    assert!(
        !asked.load(Ordering::SeqCst),
        "mcp store: the verdict was asked about a server outside the cluster"
    );

    // a change: two audit rows (in order), the mode, the roots
    let first = apply("read", None, Some(r#"["/a"]"#), 2);
    let outcome = port
        .change_server_settings(cluster, server, cap, &|c: &crate::mcp_store::ServerMcp| {
            record(c);
            first(c)
        })
        .await
        .unwrap();
    let SettingsOutcome::Changed(read_back) = outcome else {
        panic!("mcp store: the change was {outcome:?}");
    };
    assert_eq!(
        (
            read_back.mode.as_str(),
            read_back.roots_json.as_str(),
            read_back.updated_by,
            read_back.full_until
        ),
        ("read", r#"["/a"]"#, Some(actor), None)
    );
    assert!(read_back.updated_at.is_some());
    // (the two rows of one unit carry the same instant: their order is not observable in the table, so the pair is compared as a set)
    let rows = fx.audit(cluster).await;
    let mut written: Vec<&str> = rows.iter().map(|r| r.action.as_str()).collect();
    written.sort_unstable();
    assert_eq!(
        written,
        ["McpRootsSet", "McpServerModeSet"],
        "mcp store: the audit rows of a change"
    );
    assert_eq!(
        seen.lock().unwrap().last().unwrap(),
        &("off".to_string(), "[]".to_string()),
        "mcp store: the verdict sees the current settings"
    );
    // roots left as they are when none are given; a time box
    let second = apply("full", Some(1800), None, 1);
    let SettingsOutcome::Changed(s) = port
        .change_server_settings(cluster, server, cap, &|c: &crate::mcp_store::ServerMcp| {
            record(c);
            second(c)
        })
        .await
        .unwrap()
    else {
        panic!("mcp store: the second change was refused");
    };
    assert_eq!(
        (s.mode.as_str(), s.roots_json.as_str(), s.full_active),
        ("full", r#"["/a"]"#, true)
    );
    assert_eq!(
        datetime::seconds_between(s.full_until.expect("a time box"), s.updated_at.unwrap()),
        1800,
        "mcp store: the time box is the store's now plus the seconds"
    );
    assert_eq!(
        seen.lock().unwrap().last().unwrap(),
        &("read".to_string(), r#"["/a"]"#.to_string())
    );
    // the roots replaced, the time box cleared
    let third = apply("read", None, Some("[]"), 1);
    let SettingsOutcome::Changed(s) = port
        .change_server_settings(cluster, server, cap, &|c: &crate::mcp_store::ServerMcp| {
            third(c)
        })
        .await
        .unwrap()
    else {
        panic!("mcp store: the third change was refused");
    };
    assert_eq!(
        (
            s.mode.as_str(),
            s.roots_json.as_str(),
            s.full_until,
            s.full_active
        ),
        ("read", "[]", None, false)
    );
    assert_eq!(audit_count(fx, cluster).await, 4);
}

/// The capabilities of an admitted Hello are written only when they changed.
pub async fn contract_capabilities(port: &dyn McpStore, fx: &dyn McpFixture) {
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let mut spec = ServerSpec::named("web-01");
    spec.capabilities = Vec::new();
    let server = fx.server(cluster, &spec).await;
    let set = |caps: &[&str]| {
        let caps: Vec<String> = caps.iter().map(|c| c.to_string()).collect();
        async move { port.set_agent_capabilities(server, &caps).await.unwrap() }
    };
    assert_eq!(set(&[]).await, 0, "mcp store: the same empty set");
    assert_eq!(set(&["a", "b"]).await, 1);
    assert_eq!(
        set(&["a", "b"]).await,
        0,
        "mcp store: a reconnect that says what it said before wrote a row"
    );
    assert_eq!(
        set(&["b", "a"]).await,
        1,
        "mcp store: the order is part of the set"
    );
    assert_eq!(
        fx.stored_capabilities(server).await,
        Some(vec!["b".to_string(), "a".to_string()])
    );
    assert_eq!(set(&[]).await, 1);
    assert_eq!(fx.stored_capabilities(server).await, Some(Vec::new()));
    assert_eq!(
        port.set_agent_capabilities(fx.id().await, &["a".to_string()])
            .await
            .unwrap(),
        0,
        "mcp store: capabilities written for a server that is not there"
    );
}

/// The audit rows of the calls: the intent row, its single outcome, and the gauge of the calls whose end was never recorded.
pub async fn contract_audit_of_calls(port: &dyn McpStore, fx: &dyn McpFixture) {
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let server = fx.server(cluster, &ServerSpec::named("a")).await;
    let gauge = || async {
        port.count_unfinished_calls_within(5, 86_400, Duration::from_secs(5))
            .await
            .unwrap()
    };
    let base = gauge().await;
    let row = |action: &'static str, status: &'static str, metadata: &'static str| AuditRow {
        cluster_id: cluster,
        actor_id: owner,
        action,
        resource_type: "Server",
        resource_id: Some(server),
        status,
        metadata_json: metadata,
        ip: Some(IP),
    };
    let started = port
        .insert_audit_row(&row(
            "McpCall",
            "started",
            r#"{"status":"started","tool":"read_file"}"#,
        ))
        .await
        .unwrap();
    let denied = port
        .insert_audit_row(&row("McpCall", "denied", r#"{"status":"denied"}"#))
        .await
        .unwrap();
    let foreign = port
        .insert_audit_row(&row("Other", "started", r#"{"status":"started"}"#))
        .await
        .unwrap();
    let rows = fx.audit(cluster).await;
    assert_eq!(rows.len(), 3);
    assert_eq!(
        (
            rows[0].actor_type.as_str(),
            rows[0].actor_id,
            rows[0].action.as_str(),
            rows[0].resource_type.as_str(),
            rows[0].resource_id,
            rows[0].status.as_deref(),
            rows[0].ip.as_deref()
        ),
        (
            "McpToken",
            owner,
            "McpCall",
            "Server",
            Some(server),
            Some("started"),
            Some(IP)
        ),
        "mcp store: the intent row"
    );
    assert_eq!(rows[1].status.as_deref(), Some("denied"));
    // the gauge: a row that is not older than the bound is not counted yet
    assert_eq!(
        gauge().await,
        base,
        "mcp store: a row that has just been written is an unfinished call"
    );
    fx.age(10).await;
    assert_eq!(
        gauge().await,
        base + 1,
        "mcp store: the gauge counts started McpCall rows older than the bound (and no other row)"
    );
    // finishing: once, only a started McpCall row
    assert_eq!(
        port.finish_audit_row(started, "ok", r#"{"status":"ok","bytes":3}"#)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        gauge().await,
        base,
        "mcp store: a finished call is still unfinished"
    );
    assert_eq!(
        port.finish_audit_row(started, "error", r#"{"status":"error"}"#)
            .await
            .unwrap(),
        0,
        "mcp store: a second finish"
    );
    assert_eq!(
        fx.audit(cluster).await[0].status.as_deref(),
        Some("ok"),
        "mcp store: a second finish rewrote the first"
    );
    assert_eq!(
        port.finish_audit_row(denied, "ok", r#"{"status":"ok"}"#)
            .await
            .unwrap(),
        0,
        "mcp store: a finished row was finished"
    );
    assert_eq!(
        port.finish_audit_row(foreign, "ok", r#"{"status":"ok"}"#)
            .await
            .unwrap(),
        0,
        "mcp store: a row that is not a call was finished"
    );
    assert_eq!(
        port.finish_audit_row(fx.id().await, "ok", "{}")
            .await
            .unwrap(),
        0
    );
    // the window: a started row older than a day is not counted
    port.insert_audit_row(&row("McpCall", "started", r#"{"status":"started"}"#))
        .await
        .unwrap();
    fx.age(10).await;
    assert_eq!(gauge().await, base + 1);
    fx.age(86_400).await;
    assert_eq!(
        gauge().await,
        0,
        "mcp store: the gauge reads past its window"
    );
    // a limit below a millisecond is a millisecond, not "no limit" (the statement still answers)
    assert!(
        port.count_unfinished_calls_within(5, 86_400, Duration::ZERO)
            .await
            .is_ok()
    );
}

/// The grants of a token as the listing shows them.
pub async fn contract_grant_rows(port: &dyn McpStore, fx: &dyn McpFixture) {
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let other = fx.cluster(owner).await;
    let mut b = ServerSpec::named("b-01");
    b.hostname = None;
    b.os = None;
    let sb = fx.server(cluster, &b).await;
    let sa = fx.server(cluster, &ServerSpec::named("a-01")).await;
    let sc = fx.server(cluster, &ServerSpec::named("c-01")).await;
    let foreign = fx.server(other, &ServerSpec::named("0-foreign")).await;
    let token = minted(port, fx, cluster, owner, 91, &[sb, sa]).await;
    fx.grant(token, foreign, "read", false).await;
    fx.grant(token, sc, "full", true).await;
    fx.settings_row(sa, "full", Some(3600), "[]").await;
    fx.settings_row(sb, "read", None, "[]").await;
    let rows = port.list_grant_rows(token, 10).await.unwrap();
    assert_eq!(
        rows.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
        ["a-01", "b-01", "c-01"],
        "mcp store: the grants of a token, of its own cluster's servers, by name"
    );
    assert_eq!(
        (
            rows[0].server_id,
            rows[0].hostname.as_deref(),
            rows[0].os.as_deref(),
            rows[0].grant_level.as_str(),
            rows[0].requires_approval,
            rows[0].mode.as_deref(),
            rows[0].full_active
        ),
        (
            sa,
            Some("a-01.test"),
            Some("linux"),
            "read",
            false,
            Some("full"),
            true
        )
    );
    assert_eq!(
        (
            rows[1].hostname.clone(),
            rows[1].os.clone(),
            rows[1].mode.as_deref(),
            rows[1].full_active
        ),
        (None, None, Some("read"), false)
    );
    assert_eq!(
        (
            rows[2].grant_level.as_str(),
            rows[2].requires_approval,
            rows[2].mode.clone()
        ),
        ("full", true, None)
    );
    assert_eq!(
        port.list_grant_rows(token, 2).await.unwrap().len(),
        2,
        "mcp store: the limit"
    );
    assert!(
        port.list_grant_rows(fx.id().await, 10)
            .await
            .unwrap()
            .is_empty()
    );
}
