//! The contract suite of the accounts port (VEZHA-29 S-RAW-11): `port_contract_accounts(port, fixture)`, the checks every implementation
//! must pass. It runs against the in-memory double in this crate's tests and, unchanged, against the Postgres adapter on a disposable
//! database (the adapter's `tests/accounts_contract.rs`, database tier). The sections are separate functions (`contract_*`), each on a
//! world of its own (accounts and clusters it made), so a plant that breaks one rule names the section that caught it.
//!
//! The suite needs what the port cannot make: accounts in every standing, clusters, memberships, invitations (the port only consumes them),
//! the means to read memberships and pending invitations back, and the legacy `users` / `customers` tables. Those are the
//! [`AccountFixture`], one per implementation.

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::{self, Timestamp};
use vezha_domain::entities::User;

use crate::accounts::{Accounts, ProvisionStep};
use crate::repo::RepoError;

/// An account row as a fixture writes it.
#[derive(Clone, Debug)]
pub struct AccountSpec {
    /// The e-mail, as stored.
    pub email: String,
    /// The display name.
    pub name: String,
    /// `blocked_at` is set.
    pub blocked: bool,
    /// `deleted_at` is set.
    pub deleted: bool,
    /// The platform-admin flag.
    pub admin: bool,
}

impl AccountSpec {
    /// A live, ordinary account.
    pub fn live(email: &str) -> Self {
        AccountSpec {
            email: email.to_string(),
            name: "Name".to_string(),
            blocked: false,
            deleted: false,
            admin: false,
        }
    }
}

/// A user of the legacy `users` table with its `customers` row.
#[derive(Clone, Debug)]
pub struct LegacyUser {
    /// `users.id`.
    pub id: Uuid,
    /// `customers.id` / `users.customer_id`.
    pub customer: Uuid,
    /// `users.email`, as stored.
    pub email: String,
    /// `users.password_hash`.
    pub password_hash: String,
    /// `users.name`.
    pub name: String,
    /// `users.is_platform_admin`.
    pub admin: bool,
    /// `customers.license_level`.
    pub level: String,
    /// `customers.platform_paused`.
    pub paused: bool,
}

/// What the contract reads of a stored account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredAccount {
    /// The e-mail.
    pub email: String,
    /// The name.
    pub name: String,
    /// The password column.
    pub password: String,
    /// The platform-admin flag.
    pub is_admin: bool,
    /// `deleted_at IS NOT NULL`.
    pub deleted: bool,
}

/// What the contract needs of an implementation to build worlds and to look behind the port.
#[async_trait]
pub trait AccountFixture: Send + Sync {
    /// The instant "now" of the store.
    async fn now(&self) -> Timestamp;
    /// A fresh id (never an account).
    async fn fresh_id(&self) -> Uuid;
    /// A new account row.
    async fn account(&self, spec: AccountSpec) -> Uuid;
    /// The stored account, read behind the port.
    async fn stored(&self, id: Uuid) -> Option<StoredAccount>;
    /// A new cluster of a new owner.
    async fn cluster(&self) -> Uuid;
    /// A membership row.
    async fn member(&self, cluster: Uuid, user: Uuid, role: &str);
    /// An invitation row, created after every earlier one of this fixture; returns its id.
    async fn invite(&self, cluster: Uuid, email: &str, role: &str) -> Uuid;
    /// The memberships of `user`, `(cluster, role)` sorted.
    async fn roles_of(&self, user: Uuid) -> Vec<(Uuid, String)>;
    /// The pending invitations whose e-mail is `lower_email` in any case, `(cluster, role)` sorted.
    async fn pending_of(&self, lower_email: &str) -> Vec<(Uuid, String)>;
    /// Makes the legacy tables when they do not exist and stores `rows`.
    async fn legacy(&self, rows: &[LegacyUser]);
}

async fn new_user(fixture: &dyn AccountFixture, email: &str, name: &str) -> User {
    User {
        id: fixture.fresh_id().await,
        email: email.to_string(),
        password: "oidc:subject".to_string(),
        name: name.to_string(),
        is_admin: false,
        created_at: fixture.now().await,
        license_level: "Total".to_string(),
        license_expires_at: None,
        platform_paused: false,
        ip_mismatch_policy: "Allow".to_string(),
        blocked_at: None,
        deleted_at: None,
    }
}

fn sorted(mut v: Vec<(Uuid, String)>) -> Vec<(Uuid, String)> {
    v.sort();
    v
}

fn granted(rows: Vec<crate::accounts::Granted>) -> Vec<(Uuid, String)> {
    sorted(rows.into_iter().map(|g| (g.cluster_id, g.role)).collect())
}

/// The checks every implementation of [`Accounts`] must pass.
pub async fn port_contract_accounts(port: &dyn Accounts, fixture: &dyn AccountFixture) {
    contract_lookups(port, fixture).await;
    contract_admin_flag(port, fixture).await;
    contract_provision(port, fixture).await;
    contract_provision_lost_race(port, fixture).await;
    contract_legacy(port, fixture).await;
    contract_accept(port, fixture).await;
    contract_accept_standing(port, fixture).await;
}

/// The lookups are exact and answer `None` for a row that is not there (and nothing else).
pub async fn contract_lookups(port: &dyn Accounts, fixture: &dyn AccountFixture) {
    let id = fixture
        .account(AccountSpec {
            name: "Mixed".to_string(),
            admin: true,
            ..AccountSpec::live("Mixed.Case@lookups.test")
        })
        .await;
    let found = port
        .by_email("Mixed.Case@lookups.test")
        .await
        .expect("by_email")
        .expect("by_email: the exact e-mail");
    assert_eq!(found.id, id, "by_email: the row");
    assert_eq!(found.name, "Mixed", "by_email: the name");
    assert!(found.is_admin, "by_email: the admin flag");
    assert_eq!(found.password, "oidc:x", "by_email: the password column");
    assert_eq!(found.license_level, "Total", "by_email: the licence level");
    assert!(
        found.blocked_at.is_none() && found.deleted_at.is_none(),
        "by_email: no marks"
    );
    assert!(
        port.by_email("mixed.case@lookups.test")
            .await
            .expect("by_email")
            .is_none(),
        "by_email: the comparison is EXACT (another case is another e-mail)"
    );
    assert!(
        port.by_email("nobody@lookups.test")
            .await
            .expect("by_email")
            .is_none(),
        "by_email: an unknown e-mail"
    );
    let by_id = port
        .by_id(id)
        .await
        .expect("by_id")
        .expect("by_id: the row");
    assert_eq!(
        by_id.email, "Mixed.Case@lookups.test",
        "by_id: the e-mail as stored"
    );
    assert!(
        port.by_id(fixture.fresh_id().await)
            .await
            .expect("by_id")
            .is_none(),
        "by_id: an unknown id"
    );
    let blocked = fixture
        .account(AccountSpec {
            blocked: true,
            ..AccountSpec::live("blocked@lookups.test")
        })
        .await;
    let deleted = fixture
        .account(AccountSpec {
            deleted: true,
            ..AccountSpec::live("deleted@lookups.test")
        })
        .await;
    assert!(
        port.by_id(blocked)
            .await
            .expect("by_id")
            .expect("row")
            .blocked_at
            .is_some(),
        "by_id: the blocked mark is read"
    );
    assert!(
        port.by_email("deleted@lookups.test")
            .await
            .expect("by_email")
            .expect("row")
            .deleted_at
            .is_some(),
        "by_email: the deleted mark is read (a deleted account is FOUND: the caller refuses it)"
    );
    let _ = deleted;
}

/// The admin flag is written for a live account only.
pub async fn contract_admin_flag(port: &dyn Accounts, fixture: &dyn AccountFixture) {
    let live = fixture.account(AccountSpec::live("flag@admin.test")).await;
    port.set_admin_flag(live, true)
        .await
        .expect("set_admin_flag");
    assert!(
        fixture.stored(live).await.expect("row").is_admin,
        "set_admin_flag: the flag is written"
    );
    port.set_admin_flag(live, false)
        .await
        .expect("set_admin_flag");
    assert!(
        !fixture.stored(live).await.expect("row").is_admin,
        "set_admin_flag: and cleared"
    );
    let deleted = fixture
        .account(AccountSpec {
            deleted: true,
            admin: true,
            ..AccountSpec::live("deleted-flag@admin.test")
        })
        .await;
    port.set_admin_flag(deleted, false)
        .await
        .expect("set_admin_flag");
    assert!(
        fixture.stored(deleted).await.expect("row").is_admin,
        "set_admin_flag: a deleted account is a tombstone a token must not rewrite"
    );
    port.set_admin_flag(fixture.fresh_id().await, true)
        .await
        .expect("set_admin_flag: an id that is not there is nothing to do, not an error");
}

/// A first sign-in stores one row per e-mail; an account that is there keeps everything but its name.
pub async fn contract_provision(port: &dyn Accounts, fixture: &dyn AccountFixture) {
    let user = new_user(fixture, "first@provision.test", "First Name").await;
    let stored = port
        .provision(&user)
        .await
        .expect("provision")
        .expect("provision: the stored row is read back");
    assert_eq!(stored.id, user.id, "provision: the id is the token's");
    assert_eq!(
        stored.email, "first@provision.test",
        "provision: the e-mail"
    );
    assert_eq!(stored.name, "First Name", "provision: the name");
    assert_eq!(
        stored.password, "oidc:subject",
        "provision: the password column"
    );
    assert!(!stored.is_admin, "provision: the flag");
    assert_eq!(stored.license_level, "Total", "provision: the level");
    assert_eq!(stored.ip_mismatch_policy, "Allow", "provision: the policy");
    // the same person again with another subject and another name: ONE row, only the name changes
    let mut again = new_user(fixture, "first@provision.test", "Renamed").await;
    again.password = "oidc:other".to_string();
    again.is_admin = true;
    let renamed = port
        .provision(&again)
        .await
        .expect("provision")
        .expect("provision: the row");
    assert_eq!(
        renamed.id, user.id,
        "provision: the row that was there keeps its id"
    );
    assert_eq!(
        renamed.name, "Renamed",
        "provision: the name is the token's"
    );
    assert_eq!(
        renamed.password, "oidc:subject",
        "provision: an account that is there keeps its password column"
    );
    assert!(
        !renamed.is_admin,
        "provision: and its admin flag (the flag is written by set_admin_flag, from a verdict)"
    );
    assert_eq!(
        fixture.stored(user.id).await.map(|s| s.name),
        Some("Renamed".to_string()),
        "provision: stored"
    );
    // another case is another e-mail: a second row
    let upper = new_user(fixture, "First@provision.test", "Upper").await;
    port.provision(&upper)
        .await
        .expect("provision")
        .expect("row");
    assert!(
        fixture.stored(upper.id).await.is_some() && fixture.stored(user.id).await.is_some(),
        "provision: an e-mail in another case is another account"
    );
}

/// A lost race on the id (two first requests of one person share the id) is retried once; any other violation fails the call, at the
/// upsert, and writes nothing.
pub async fn contract_provision_lost_race(port: &dyn Accounts, fixture: &dyn AccountFixture) {
    let existing = fixture
        .account(AccountSpec::live("owner-of-the-id@race.test"))
        .await;
    let mut thief = new_user(fixture, "thief@race.test", "Thief").await;
    thief.id = existing;
    let failed = port
        .provision(&thief)
        .await
        .err()
        .expect("provision: another account's id is an error");
    assert_eq!(
        failed.step,
        ProvisionStep::Upsert,
        "provision: it fails at the upsert"
    );
    assert!(
        matches!(failed.error, RepoError::Conflict { .. }),
        "provision: the unique violation of the id is the error: {failed}"
    );
    assert!(
        port.by_email("thief@race.test")
            .await
            .expect("by_email")
            .is_none(),
        "provision: nothing was stored for the thief"
    );
    assert_eq!(
        fixture.stored(existing).await.map(|s| s.email),
        Some("owner-of-the-id@race.test".to_string()),
        "provision: and the account that owns the id is untouched"
    );
}

/// The legacy tables: absent is `None`; present, the user is an account.
pub async fn contract_legacy(port: &dyn Accounts, fixture: &dyn AccountFixture) {
    assert!(
        port.legacy_by_email("legacy.one@legacy.test")
            .await
            .expect("legacy_by_email: a database without the legacy tables is not an error")
            .is_none(),
        "legacy_by_email: no tables, no user"
    );
    let one = LegacyUser {
        id: fixture.fresh_id().await,
        customer: fixture.fresh_id().await,
        email: "Legacy.One@Legacy.Test".to_string(),
        password_hash: "hash-one".to_string(),
        name: "Legacy One".to_string(),
        admin: false,
        level: "Level360".to_string(),
        paused: true,
    };
    let two = LegacyUser {
        id: fixture.fresh_id().await,
        customer: fixture.fresh_id().await,
        email: "legacy.two@legacy.test".to_string(),
        password_hash: "hash-two".to_string(),
        name: "Legacy Two".to_string(),
        admin: true,
        level: "Total".to_string(),
        paused: false,
    };
    fixture.legacy(&[one.clone(), two.clone()]).await;
    for asked in [
        "legacy.one@legacy.test",
        "LEGACY.ONE@LEGACY.TEST",
        "Legacy.One@Legacy.Test",
    ] {
        let found = port
            .legacy_by_email(asked)
            .await
            .expect("legacy_by_email")
            .unwrap_or_else(|| panic!("legacy_by_email: {asked} is found in any case"));
        assert_eq!(found.id, one.id, "legacy_by_email: the user's id");
        assert_eq!(
            found.email, "legacy.one@legacy.test",
            "legacy_by_email: the e-mail is lower-cased"
        );
        assert_eq!(
            found.password, "hash-one",
            "legacy_by_email: the hash is the password"
        );
        assert_eq!(found.name, "Legacy One", "legacy_by_email: the name");
        assert!(!found.is_admin, "legacy_by_email: the flag");
        assert_eq!(
            found.license_level, "Level360",
            "legacy_by_email: the customer's level"
        );
        assert!(
            found.platform_paused,
            "legacy_by_email: the customer's pause"
        );
        assert_eq!(
            found.ip_mismatch_policy, "Allow",
            "legacy_by_email: the policy is Allow"
        );
        assert!(
            found.blocked_at.is_none() && found.deleted_at.is_none(),
            "legacy_by_email: no marks"
        );
    }
    let found = port
        .legacy_by_email("legacy.two@legacy.test")
        .await
        .expect("legacy_by_email")
        .expect("legacy_by_email: the second user");
    assert!(found.is_admin, "legacy_by_email: the platform-admin flag");
    assert!(
        port.legacy_by_email("nobody@legacy.test")
            .await
            .expect("legacy_by_email")
            .is_none(),
        "legacy_by_email: an unknown e-mail with the tables present"
    );
}

/// The acceptance: the grantable roles become memberships, the others stay, nothing is lowered, exactly what was read is consumed.
pub async fn contract_accept(port: &dyn Accounts, fixture: &dyn AccountFixture) {
    let user = fixture
        .account(AccountSpec::live("Invited@Accept.Test"))
        .await;
    let (a, b, c, d) = (
        fixture.cluster().await,
        fixture.cluster().await,
        fixture.cluster().await,
        fixture.cluster().await,
    );
    fixture.invite(a, "invited@accept.test", "Admin").await;
    fixture.invite(b, "INVITED@ACCEPT.TEST", "Viewer").await;
    fixture.invite(c, "invited@accept.test", "Owner").await;
    fixture.invite(d, "invited@accept.test", "Weird").await;
    let other = fixture.cluster().await;
    fixture
        .invite(other, "someone.else@accept.test", "Admin")
        .await;
    let got = port
        .accept_invitations(user, "invited@accept.test")
        .await
        .expect("accept");
    assert_eq!(
        granted(got),
        sorted(vec![(a, "Admin".to_string()), (b, "Viewer".to_string())]),
        "accept: the grantable invitations of the e-mail, in any case, are granted"
    );
    assert_eq!(
        fixture.roles_of(user).await,
        sorted(vec![(a, "Admin".to_string()), (b, "Viewer".to_string())]),
        "accept: they are memberships now"
    );
    let pending = fixture.pending_of("invited@accept.test").await;
    assert!(
        !pending.contains(&(a, "Admin".to_string()))
            && !pending.contains(&(b, "Viewer".to_string())),
        "accept: the invitations it granted are consumed: {pending:?}"
    );
    assert_eq!(
        pending,
        sorted(vec![(c, "Owner".to_string()), (d, "Weird".to_string())]),
        "accept: an Owner invitation and an unknown role are left alone (no invitation makes an owner)"
    );
    assert_eq!(
        fixture.pending_of("someone.else@accept.test").await,
        vec![(other, "Admin".to_string())],
        "accept: another e-mail's invitation is untouched"
    );
    assert!(
        port.accept_invitations(user, "invited@accept.test")
            .await
            .expect("accept")
            .is_empty(),
        "accept: a second accept has nothing to take"
    );
    assert_eq!(
        fixture.roles_of(user).await.len(),
        2,
        "accept: and changes nothing"
    );
    // an existing role: the higher stays, the lower is raised, the equal is a no-op
    let (higher, lower, equal) = (
        fixture.cluster().await,
        fixture.cluster().await,
        fixture.cluster().await,
    );
    fixture.member(higher, user, "Admin").await;
    fixture.member(lower, user, "Viewer").await;
    fixture.member(equal, user, "Manager").await;
    fixture
        .invite(higher, "invited@accept.test", "Viewer")
        .await;
    fixture
        .invite(lower, "invited@accept.test", "Manager")
        .await;
    fixture
        .invite(equal, "invited@accept.test", "Manager")
        .await;
    let got = granted(
        port.accept_invitations(user, "invited@accept.test")
            .await
            .expect("accept"),
    );
    assert!(
        got.contains(&(higher, "Admin".to_string())),
        "accept: an existing role that is HIGHER than the invited one is never lowered (the answer says Admin): {got:?}"
    );
    assert!(
        got.contains(&(lower, "Manager".to_string())),
        "accept: an existing LOWER role is raised to the invited one (the answer says Manager): {got:?}"
    );
    assert_eq!(
        got,
        sorted(vec![
            (higher, "Admin".to_string()),
            (lower, "Manager".to_string()),
            (equal, "Manager".to_string())
        ]),
        "accept: the answer is the role the person holds NOW"
    );
    let roles = fixture.roles_of(user).await;
    assert!(
        roles.contains(&(higher, "Admin".to_string())),
        "accept: an existing HIGHER role is never lowered: {roles:?}"
    );
    assert!(
        roles.contains(&(lower, "Manager".to_string())),
        "accept: an existing LOWER role is raised: {roles:?}"
    );
    assert!(
        roles.contains(&(equal, "Manager".to_string())),
        "accept: an equal role is kept: {roles:?}"
    );
    assert_eq!(
        fixture.pending_of("invited@accept.test").await.len(),
        2,
        "accept: the three invitations were consumed (the two left are the Owner and the unknown role)"
    );
    // the owner of a cluster takes a member row like anybody (the statement does not know owners)
    let owner = fixture
        .account(AccountSpec::live("owner@accept.test"))
        .await;
    let cluster = fixture.cluster().await;
    fixture.invite(cluster, "owner@accept.test", "Admin").await;
    port.accept_invitations(owner, "owner@accept.test")
        .await
        .expect("accept");
    assert_eq!(
        fixture.roles_of(owner).await,
        vec![(cluster, "Admin".to_string())],
        "accept: a membership"
    );
}

/// A blocked, a deleted and an unknown account accept nothing.
pub async fn contract_accept_standing(port: &dyn Accounts, fixture: &dyn AccountFixture) {
    let cluster = fixture.cluster().await;
    for (what, spec) in [
        (
            "blocked",
            AccountSpec {
                blocked: true,
                ..AccountSpec::live("blocked@standing.test")
            },
        ),
        (
            "deleted",
            AccountSpec {
                deleted: true,
                ..AccountSpec::live("deleted@standing.test")
            },
        ),
    ] {
        let email = spec.email.clone();
        let user = fixture.account(spec).await;
        fixture.invite(cluster, &email, "Viewer").await;
        let got = port.accept_invitations(user, &email).await.expect("accept");
        assert!(
            got.is_empty(),
            "accept: a {what} account is granted nothing"
        );
        assert!(
            fixture.roles_of(user).await.is_empty(),
            "accept: a {what} account has no membership"
        );
        assert_eq!(
            fixture.pending_of(&email).await,
            vec![(cluster, "Viewer".to_string())],
            "accept: the invitation of a {what} account stays pending"
        );
    }
    let nobody = fixture.fresh_id().await;
    fixture
        .invite(cluster, "ghost@standing.test", "Viewer")
        .await;
    assert!(
        port.accept_invitations(nobody, "ghost@standing.test")
            .await
            .expect("accept")
            .is_empty(),
        "accept: an id that is no account is granted nothing"
    );
    assert_eq!(
        fixture.pending_of("ghost@standing.test").await.len(),
        1,
        "accept: and consumes nothing"
    );
    let _ = datetime::to_rfc3339(fixture.now().await);
}
