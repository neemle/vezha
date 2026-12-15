//! The contract of the agent runtime port (VEZHA-29 S-RAW-7): the rules of [`crate::AgentRuntime`] as sections that run against the
//! in-memory double (plain tier) and against the real adapter (database tier). The [`AgentFixture`] makes what the port cannot (accounts,
//! clusters, servers, licences, geo blocks, the clock's passing), so a plant (a wrapper with one flaw) names the section it turns red.

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::access::OwnerState;
use vezha_domain::datetime::{self, Day};
use vezha_domain::ip_stick::PinState;

use super::exec::join_all;
use crate::agent_runtime::{AgentRuntime, HelloRecord};

/// The mark an account carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountMark {
    /// No mark.
    Active,
    /// `blocked_at` set.
    Blocked,
    /// `deleted_at` set.
    Deleted,
    /// `platform_paused` set.
    Paused,
}

/// What a hello and a pin leave in the server's row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Marks {
    /// `agent_version`.
    pub agent_version: Option<String>,
    /// `arch`.
    pub arch: Option<String>,
    /// `last_ip`.
    pub last_ip: Option<String>,
    /// `has_gui`.
    pub has_gui: Option<bool>,
    /// `last_seen_at` is after the long-past marker the fixture sets (see [`AgentFixture::seen_long_ago`]).
    pub seen: bool,
    /// `pinned_ip`.
    pub pinned_ip: Option<String>,
    /// `ip_stick_mode`.
    pub stick: bool,
}

/// What the contract needs of a world the port cannot make.
#[async_trait]
pub trait AgentFixture: Send + Sync {
    /// An account with `mark` and the mismatch policy `policy` (`Allow`, `Ignore`, `Reject`).
    async fn account(&self, mark: AccountMark, policy: &str) -> Uuid;
    /// A cluster of `owner` with the collectors text as stored.
    async fn cluster(&self, owner: Uuid, collectors: Option<&str>) -> Uuid;
    /// A server of `cluster`: Active, not paused, no pin, the stick mode on, never heard from, `arch` and `last_ip` empty.
    async fn server(&self, cluster: Uuid) -> Uuid;
    /// Sets the pause, the stored ingest mode, the pin and the stick mode of a server.
    async fn mark_server(
        &self,
        server: Uuid,
        paused: bool,
        ingest: &str,
        pinned: Option<&str>,
        stick: bool,
    );
    /// Gives `server` a licence of `level` valid from `start` to `end` (days from today) assigned from `activates` (days from today);
    /// `flags` are `(is_active, paused, deleted, deactivated)`.
    async fn licence(
        &self,
        server: Uuid,
        level: &str,
        start: i64,
        end: i64,
        activates: i64,
        flags: (bool, bool, bool, bool),
    );
    /// A geo block of `owner` (`None`: a global block of `block_type`).
    async fn geo_block(&self, owner: Option<Uuid>, level: &str, code: &str, block_type: &str);
    /// The row's marks.
    async fn marks(&self, server: Uuid) -> Marks;
    /// Puts `last_seen_at` of `server` in the long past (so a stamp with now is visible and an untouched row is not `seen`).
    async fn seen_long_ago(&self, server: Uuid);
    /// The bootstrap token rows held.
    async fn bootstrap_rows(&self, server: Uuid) -> usize;
    /// The store's clock moves on by `secs`.
    async fn age(&self, secs: i64);
    /// The store's today.
    async fn today(&self) -> Day;
}

/// Every section on a world of its own.
pub async fn port_contract_agent_runtime(port: &dyn AgentRuntime, world: &dyn AgentFixture) {
    contract_policy_row(port, world).await;
    contract_policy_row_marks_of_the_owner(port, world).await;
    contract_licence_facts(port, world).await;
    contract_geo_rules(port, world).await;
    contract_ip_mismatch_policy(port, world).await;
    contract_pin_address(port, world).await;
    contract_record_hello(port, world).await;
    contract_touch_last_seen(port, world).await;
    contract_bootstrap_tokens(port, world).await;
    contract_bootstrap_take_is_exclusive(port, world).await;
    contract_bootstrap_restore(port, world).await;
    contract_ca(port).await;
    contract_revoked_certs(port).await;
}

async fn setup(world: &dyn AgentFixture, mark: AccountMark) -> (Uuid, Uuid, Uuid) {
    let owner = world.account(mark, "Allow").await;
    let cluster = world.cluster(owner, None).await;
    let server = world.server(cluster).await;
    (owner, cluster, server)
}

/// The row a hello and a refresh read: the server's marks, the cluster's collectors, the owner and the owner's standing.
pub async fn contract_policy_row(port: &dyn AgentRuntime, world: &dyn AgentFixture) {
    let owner = world.account(AccountMark::Active, "Reject").await;
    let cluster = world.cluster(owner, Some(r#"["cpu","mem"]"#)).await;
    let server = world.server(cluster).await;
    let row = port
        .policy_row(server)
        .await
        .expect("the read")
        .expect("a row");
    assert_eq!(row.owner_id, owner);
    assert_eq!(
        row.enabled_collectors_json.as_deref(),
        Some(r#"["cpu","mem"]"#),
        "enabled_collectors_json is the cluster's stored text"
    );
    assert_eq!(
        (
            row.platform_paused,
            row.pinned_ip.as_str(),
            row.ip_stick_mode,
            row.ingest_mode.as_str()
        ),
        (false, "", true, "Active"),
        "a server with no pin reads the empty text"
    );
    assert_eq!(row.owner.state, OwnerState::Active);
    world
        .mark_server(server, true, "Ignore", Some("203.0.113.5"), false)
        .await;
    let row = port
        .policy_row(server)
        .await
        .expect("the read")
        .expect("a row");
    assert_eq!(
        (
            row.platform_paused,
            row.pinned_ip.as_str(),
            row.ip_stick_mode,
            row.ingest_mode.as_str()
        ),
        (true, "203.0.113.5", false, "Ignore")
    );
    let bare = world.cluster(owner, None).await;
    let bare_server = world.server(bare).await;
    assert_eq!(
        port.policy_row(bare_server)
            .await
            .expect("the read")
            .expect("a row")
            .enabled_collectors_json,
        None
    );
    assert!(
        port.policy_row(unknown())
            .await
            .expect("an unknown server")
            .is_none(),
        "an unknown server is None, not an error"
    );
}

/// The owner's standing comes from the account's marks, one state each.
pub async fn contract_policy_row_marks_of_the_owner(
    port: &dyn AgentRuntime,
    world: &dyn AgentFixture,
) {
    for (mark, state) in [
        (AccountMark::Active, OwnerState::Active),
        (AccountMark::Blocked, OwnerState::Blocked),
        (AccountMark::Deleted, OwnerState::Deleted),
        (AccountMark::Paused, OwnerState::PlatformPaused),
    ] {
        let (_, _, server) = setup(world, mark).await;
        let row = port
            .policy_row(server)
            .await
            .expect("the read")
            .expect("a row");
        assert_eq!(
            row.owner.state, state,
            "the standing of an account marked {mark:?}"
        );
    }
}

/// The assignments in the statement's order with the facts as stored, and the store's today.
pub async fn contract_licence_facts(port: &dyn AgentRuntime, world: &dyn AgentFixture) {
    let (_, _, server) = setup(world, AccountMark::Active).await;
    assert!(
        port.licence_facts(server)
            .await
            .expect("the read")
            .is_none(),
        "a server with no assignment has no facts"
    );
    world
        .licence(server, "360", -30, 30, -20, (true, false, false, false))
        .await;
    world
        .licence(server, "Total", -10, 60, -5, (true, true, true, true))
        .await;
    world
        .licence(server, "720", -60, -1, -40, (false, false, false, false))
        .await;
    let facts = port
        .licence_facts(server)
        .await
        .expect("the read")
        .expect("facts");
    assert_eq!(
        facts.judged_on,
        world.today().await,
        "the licence is judged by the store's today"
    );
    let levels: Vec<&str> = facts.assignments.iter().map(|a| a.level.as_str()).collect();
    assert_eq!(
        levels,
        vec!["Total", "360", "720"],
        "newest activation first"
    );
    let today = facts.judged_on;
    let first = &facts.assignments[0];
    assert!(first.is_active && first.paused && first.deleted && first.deactivated);
    assert_eq!(datetime::days_between(first.end_date, today), 60);
    assert_eq!(datetime::days_between(first.start_date, today), -10);
    assert_eq!(datetime::days_between(first.activates_at, today), -5);
    let second = &facts.assignments[1];
    assert!(second.is_active && !second.paused && !second.deleted && !second.deactivated);
    assert!(
        !facts.assignments[2].is_active,
        "the active flag is the licence's"
    );
    let (_, _, other) = setup(world, AccountMark::Active).await;
    assert!(
        port.licence_facts(other).await.expect("the read").is_none(),
        "another server's licences are its own"
    );
}

/// The owner's blocks and the global blocks of the enforced types, never the business type, never another owner's.
pub async fn contract_geo_rules(port: &dyn AgentRuntime, world: &dyn AgentFixture) {
    let owner = world.account(AccountMark::Active, "Allow").await;
    let other = world.account(AccountMark::Active, "Allow").await;
    assert!(
        port.geo_rules(owner).await.expect("the read").is_empty(),
        "no rule is an empty list, and an error is not read as it"
    );
    world.geo_block(Some(owner), "Country", "US", "").await;
    world.geo_block(Some(owner), "City", "Paris", "").await;
    world.geo_block(Some(other), "Country", "DE", "").await;
    world.geo_block(None, "Country", "RU", "Ingress").await;
    world.geo_block(None, "Country", "CN", "Total").await;
    world.geo_block(None, "Country", "KP", "Business").await;
    let mut rules: Vec<(String, String)> = port
        .geo_rules(owner)
        .await
        .expect("the read")
        .into_iter()
        .map(|r| (r.level, r.code))
        .collect();
    let owners: Vec<(String, String)> = rules.drain(..2).collect();
    let mut owners = owners;
    owners.sort();
    assert_eq!(
        owners,
        vec![
            ("City".to_string(), "Paris".to_string()),
            ("Country".to_string(), "US".to_string())
        ],
        "the owner's blocks come first, and only the owner's"
    );
    rules.sort();
    assert_eq!(
        rules,
        vec![
            ("Country".to_string(), "CN".to_string()),
            ("Country".to_string(), "RU".to_string())
        ],
        "then the global blocks of the types the ingress enforces (not Business)"
    );
}

/// The owner's mismatch policy is the stored text, read WITH the policy row (S-RAW-7b: the same statement as the owner's standing). An
/// owner without an account row cannot be built on a database (`clusters.owner_id` is a foreign key); the double's `None` for it is the
/// application crate's own test.
pub async fn contract_ip_mismatch_policy(port: &dyn AgentRuntime, world: &dyn AgentFixture) {
    for policy in ["Allow", "Ignore", "Reject"] {
        let owner = world.account(AccountMark::Active, policy).await;
        let cluster = world.cluster(owner, None).await;
        let server = world.server(cluster).await;
        let row = port
            .policy_row(server)
            .await
            .expect("the read")
            .expect("a row");
        assert_eq!(
            row.ip_mismatch_policy.as_deref(),
            Some(policy),
            "the policy of the owner is the stored text"
        );
    }
}

fn pin(text: &str, stick: bool) -> Option<PinState> {
    Some(PinState {
        pinned_ip: text.to_string(),
        ip_stick_mode: stick,
    })
}

/// The pin is written only when the row has to change, and what stands afterwards is answered.
pub async fn contract_pin_address(port: &dyn AgentRuntime, world: &dyn AgentFixture) {
    let (_, _, server) = setup(world, AccountMark::Active).await;
    // stick mode on, no pin: written
    assert_eq!(
        port.pin_address(server, "198.51.100.1").await.expect("pin"),
        pin("198.51.100.1", true)
    );
    assert_eq!(
        world.marks(server).await.pinned_ip.as_deref(),
        Some("198.51.100.1")
    );
    // the same address: nothing to write, the row is read
    assert_eq!(
        port.pin_address(server, "198.51.100.1").await.expect("pin"),
        pin("198.51.100.1", true)
    );
    // another address with the stick mode on: follows it
    assert_eq!(
        port.pin_address(server, "198.51.100.2").await.expect("pin"),
        pin("198.51.100.2", true)
    );
    // stick mode off with a pin: kept, and the answer is what STANDS
    world
        .mark_server(server, false, "Active", Some("203.0.113.9"), false)
        .await;
    assert_eq!(
        port.pin_address(server, "198.51.100.3").await.expect("pin"),
        pin("203.0.113.9", false)
    );
    assert_eq!(
        world.marks(server).await.pinned_ip.as_deref(),
        Some("203.0.113.9")
    );
    // stick mode off with an EMPTY pin (the empty text and NULL): the first address is kept
    for empty in [Some(""), None] {
        world
            .mark_server(server, false, "Active", empty, false)
            .await;
        assert_eq!(
            port.pin_address(server, "198.51.100.4").await.expect("pin"),
            pin("198.51.100.4", false),
            "an empty pin ({empty:?}) takes the first address"
        );
    }
    assert!(
        port.pin_address(unknown(), "198.51.100.5")
            .await
            .expect("an unknown server")
            .is_none(),
        "an unknown server has no pin"
    );
}

fn hello(version: Option<&str>, arch: Option<&str>, ip: Option<&str>, gui: bool) -> HelloRecord {
    HelloRecord {
        agent_version: version.map(str::to_string),
        arch: arch.map(str::to_string),
        last_ip: ip.map(str::to_string),
        has_gui: gui,
    }
}

/// A hello writes the version and the flag, keeps `arch` and `last_ip` when it gave none, and stamps the row.
pub async fn contract_record_hello(port: &dyn AgentRuntime, world: &dyn AgentFixture) {
    let (_, _, server) = setup(world, AccountMark::Active).await;
    world.seen_long_ago(server).await;
    assert!(!world.marks(server).await.seen);
    port.record_hello(
        server,
        hello(Some("1.2.3"), Some("x86_64"), Some("198.51.100.7"), true),
    )
    .await
    .expect("the hello");
    let marks = world.marks(server).await;
    assert_eq!(marks.agent_version.as_deref(), Some("1.2.3"));
    assert_eq!(marks.arch.as_deref(), Some("x86_64"));
    assert_eq!(marks.last_ip.as_deref(), Some("198.51.100.7"));
    assert_eq!(marks.has_gui, Some(true));
    assert!(marks.seen, "the hello stamps last_seen_at");
    world.seen_long_ago(server).await;
    port.record_hello(server, hello(None, None, None, false))
        .await
        .expect("the hello");
    let marks = world.marks(server).await;
    assert_eq!(marks.agent_version, None, "the version is written as given");
    assert_eq!(
        marks.arch.as_deref(),
        Some("x86_64"),
        "no arch given keeps the stored one"
    );
    assert_eq!(
        marks.last_ip.as_deref(),
        Some("198.51.100.7"),
        "no address given keeps the stored one"
    );
    assert_eq!(marks.has_gui, Some(false));
    assert!(marks.seen);
    port.record_hello(unknown(), hello(Some("9"), None, None, true))
        .await
        .expect("an unknown server is not an error");
}

/// The refresh stamps the server and only it.
pub async fn contract_touch_last_seen(port: &dyn AgentRuntime, world: &dyn AgentFixture) {
    let (_, cluster, server) = setup(world, AccountMark::Active).await;
    let other = world.server(cluster).await;
    for s in [server, other] {
        world.seen_long_ago(s).await;
    }
    port.touch_last_seen(server).await.expect("the refresh");
    assert!(
        world.marks(server).await.seen,
        "the refresh stamps last_seen_at"
    );
    assert!(
        !world.marks(other).await.seen,
        "another server is not stamped"
    );
    port.touch_last_seen(unknown())
        .await
        .expect("an unknown server is not an error");
}

/// The first of several tokens of a server is taken once; a wrong server, an expired token and an unknown hash are `None`.
pub async fn contract_bootstrap_tokens(port: &dyn AgentRuntime, world: &dyn AgentFixture) {
    let (_, cluster, server) = setup(world, AccountMark::Active).await;
    let other = world.server(cluster).await;
    port.issue_bootstrap_token(vec![1; 32], server, 30)
        .await
        .expect("issue");
    assert_eq!(world.bootstrap_rows(server).await, 1);
    assert!(
        port.take_bootstrap_token(vec![1; 32], other)
            .await
            .expect("take")
            .is_none(),
        "another server's id does not take the token"
    );
    assert!(
        port.take_bootstrap_token(vec![9; 32], server)
            .await
            .expect("take")
            .is_none(),
        "an unknown hash"
    );
    let grant = port
        .take_bootstrap_token(vec![1; 32], server)
        .await
        .expect("take")
        .expect("the token");
    assert_eq!(grant.server_id, server);
    assert_eq!(
        world.bootstrap_rows(server).await,
        0,
        "a taken token is gone"
    );
    assert!(
        port.take_bootstrap_token(vec![1; 32], server)
            .await
            .expect("take")
            .is_none(),
        "a token is taken once"
    );
    // expiry by the store's clock: an expired token is not taken and its row stays
    port.issue_bootstrap_token(vec![2; 32], server, 30)
        .await
        .expect("issue");
    world.age(29 * 60).await;
    assert!(
        port.take_bootstrap_token(vec![2; 32], server)
            .await
            .expect("take")
            .is_some(),
        "29 minutes into 30 is still good"
    );
    port.issue_bootstrap_token(vec![3; 32], server, 30)
        .await
        .expect("issue");
    world.age(31 * 60).await;
    assert!(
        port.take_bootstrap_token(vec![3; 32], server)
            .await
            .expect("take")
            .is_none(),
        "an expired token is not taken"
    );
    assert_eq!(
        world.bootstrap_rows(server).await,
        1,
        "the expired row is left where it is"
    );
    // an issue drops the server's expired rows and nobody else's
    port.issue_bootstrap_token(vec![4; 32], other, 30)
        .await
        .expect("issue");
    world.age(31 * 60).await;
    port.issue_bootstrap_token(vec![5; 32], server, 30)
        .await
        .expect("issue");
    assert_eq!(
        world.bootstrap_rows(server).await + world.bootstrap_rows(other).await,
        2,
        "the server's expired row went with the issue, the other server's expired row stayed, the new row is there"
    );
}

/// Of many callers presenting one token at once exactly one gets it.
pub async fn contract_bootstrap_take_is_exclusive(
    port: &dyn AgentRuntime,
    world: &dyn AgentFixture,
) {
    let (_, _, server) = setup(world, AccountMark::Active).await;
    port.issue_bootstrap_token(vec![7; 32], server, 30)
        .await
        .expect("issue");
    let taken = join_all(
        (0..16)
            .map(|_| port.take_bootstrap_token(vec![7; 32], server))
            .collect(),
    )
    .await;
    let winners = taken
        .into_iter()
        .filter(|r| r.as_ref().expect("a take").is_some())
        .count();
    assert_eq!(
        winners, 1,
        "exactly one of sixteen concurrent takers gets the token"
    );
}

/// A restore gives the token back with its ORIGINAL expiry, never over a row, never an expired one.
pub async fn contract_bootstrap_restore(port: &dyn AgentRuntime, world: &dyn AgentFixture) {
    let (_, _, server) = setup(world, AccountMark::Active).await;
    port.issue_bootstrap_token(vec![8; 32], server, 30)
        .await
        .expect("issue");
    let grant = port
        .take_bootstrap_token(vec![8; 32], server)
        .await
        .expect("take")
        .expect("token");
    assert!(
        port.restore_bootstrap_token(vec![8; 32], server, grant.expires_at)
            .await
            .expect("restore"),
        "a taken token comes back"
    );
    assert!(
        !port
            .restore_bootstrap_token(vec![8; 32], server, grant.expires_at)
            .await
            .expect("restore"),
        "a row that is present is never overwritten"
    );
    assert_eq!(world.bootstrap_rows(server).await, 1);
    // the lifetime was not extended: 31 minutes after the issue the restored token is expired, whatever the restore did
    world.age(31 * 60).await;
    assert!(
        port.take_bootstrap_token(vec![8; 32], server)
            .await
            .expect("take")
            .is_none(),
        "the restored token has its original expiry, not a new one"
    );
    // an expired token is not resurrected: the instant it had is 31 minutes in the past
    port.issue_bootstrap_token(vec![6; 32], server, 30)
        .await
        .expect("issue");
    let grant = port
        .take_bootstrap_token(vec![6; 32], server)
        .await
        .expect("take")
        .expect("token");
    let stale = datetime::minus_seconds(grant.expires_at, 31 * 60);
    assert!(
        !port
            .restore_bootstrap_token(vec![6; 32], server, stale)
            .await
            .expect("restore"),
        "an expired token is not given back"
    );
}
/// The CA is stored once; the second insert loses and the first stays.
pub async fn contract_ca(port: &dyn AgentRuntime) {
    assert!(
        port.load_ca().await.expect("the read").is_none(),
        "no CA before the first start seeded it"
    );
    assert!(
        port.insert_ca("CERT-1", "KEY-1").await.expect("insert"),
        "the first insert wins"
    );
    assert!(
        !port.insert_ca("CERT-2", "KEY-2").await.expect("insert"),
        "the second loses"
    );
    let ca = port.load_ca().await.expect("the read").expect("the CA");
    assert_eq!(
        (ca.cert_pem.as_str(), ca.key_pem.as_str()),
        ("CERT-1", "KEY-1"),
        "the first stays"
    );
}

/// A serial is revoked once; others are not; a failed read is the caller's, never `false` here (the double's scripted failure).
pub async fn contract_revoked_certs(port: &dyn AgentRuntime) {
    assert!(!port.cert_revoked("abc123").await.expect("the read"));
    assert!(
        port.revoke_cert("abc123", None, "first reason")
            .await
            .expect("revoke")
    );
    assert!(port.cert_revoked("abc123").await.expect("the read"));
    assert!(
        !port.cert_revoked("abc124").await.expect("the read"),
        "another serial is not revoked"
    );
    assert!(
        !port
            .revoke_cert("abc123", None, "second reason")
            .await
            .expect("revoke"),
        "a second revoke writes nothing"
    );
}

/// An id nobody made (the application crate has no random source).
fn unknown() -> Uuid {
    Uuid::from_u128(0xdead_beef_0000_0000_0000_0000_0000_0001)
}
