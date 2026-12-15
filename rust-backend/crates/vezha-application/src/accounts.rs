//! The accounts port (VEZHA-29 S-RAW-11): everything `http/auth_support.rs` read and wrote about an account of the platform, behind ONE
//! port. The statements were six literals on the in-tree pool (the user lookups of EVERY authenticated request, the OIDC provisioning
//! upsert, the admin-flag sync, the legacy `users` / `customers` read, the acceptance of pending cluster invitations); the adapter is
//! `vezha-adapter-postgres` (`PgAccounts`, the typed diesel DSL), the in-memory double is [`crate::testing::InMemoryAccounts`], and the
//! contract suite [`crate::testing::port_contract_accounts`] runs against both.
//!
//! Classification (rulebook 201.1): Persistence, authoritative, and the gate of an access decision: the user a token maps to is read
//! here before any decision of the request is made. **A failed read is an error the caller answers (the 503 / 500 of the request),
//! never "no such user" and never a pass**: `None` means the row is not there, and nothing else. Only [`Accounts::legacy_by_email`] has an
//! "absent" answer for a failure, and only for the one failure the old code meant by it: the legacy tables are not in this database
//! (SQLSTATE 42P01), which is a deployment that never had the `.NET` application, not an outage.
//!
//! | method | the fact or the change | before (`http/auth_support.rs`) |
//! |---|---|---|
//! | [`Accounts::by_email`] | the account of exactly this e-mail (HOT: the first statement of every authenticated request) | `load_user_by_email` |
//! | [`Accounts::by_id`] | the account of this id | `load_user_by_id` |
//! | [`Accounts::legacy_by_email`] | the user the legacy `users` / `customers` tables know under this e-mail (any case), as an account | `load_legacy_user_by_email` |
//! | [`Accounts::set_admin_flag`] | the stored platform-admin flag of a live account | the `UPDATE app_users SET is_admin` of `ensure_oidc_user_db` |
//! | [`Accounts::provision`] | the first sign-in of a person: the account is stored (one row per e-mail), a lost race on the id is retried once, and the stored row is read back | the upsert of `ensure_oidc_user_db` and its `load_user_by_email` |
//! | [`Accounts::accept_invitations`] | every pending invitation of the verified e-mail becomes a membership, ONE unit | `ACCEPT_PENDING_INVITATIONS_SQL` (a data-modifying CTE) |
//!
//! Rules every implementation keeps (the contract suite pins them against the double and the real adapter):
//!
//! * [`Accounts::by_email`] is an EXACT comparison of the stored e-mail (the caller lower-cases what the identity provider said): an
//!   account stored with another case is not found, and [`Accounts::provision`] then makes a second, lower-case account;
//! * [`Accounts::set_admin_flag`] never touches a deleted account (a deleted row is a tombstone a token must not rewrite) and answers `Ok`
//!   for an id that is not there (nothing to do);
//! * [`Accounts::provision`] stores one row per e-mail: an account that is already there keeps everything but its NAME, which is the
//!   token's; a unique violation of the id (two first requests of one person share the id, the token's `sub`) is retried ONCE, the
//!   winner's row is then found by e-mail and its name updated; any other failure, and a second violation, fail the call; the answer is the
//!   stored row read back, or `None` when the read finds none;
//! * [`Accounts::accept_invitations`] does NOTHING for an account that is blocked or deleted (or not there), reads the pending invitations
//!   of the e-mail in any case, grants only the roles `Admin`, `Manager` and `Viewer` (an `Owner` invitation, and any other text, is left
//!   alone and stays pending: no invitation can make an owner), takes ONE role per cluster (the highest, then the oldest, then the lowest
//!   id), never lowers an existing membership (the higher role stays; an equal one is a no-op), and consumes exactly the grantable
//!   invitations it READ: one that arrives during the unit stays pending. It is ONE unit: all or nothing. Two accepts of one invitation leave
//!   exactly one membership and no invitation.

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::entities::User;

use crate::repo::RepoError;

/// The step of [`Accounts::provision`] that failed (the caller keeps the text each always had).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProvisionStep {
    /// The insert / upsert of the account.
    Upsert,
    /// The read of the stored row by e-mail.
    Load,
}

/// A failed [`Accounts::provision`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvisionError {
    /// Where.
    pub step: ProvisionStep,
    /// Why.
    pub error: RepoError,
}

impl std::fmt::Display for ProvisionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.step, self.error)
    }
}

impl std::error::Error for ProvisionError {}

/// A membership an acceptance stored: the cluster and the role the person holds there NOW.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Granted {
    /// The cluster.
    pub cluster_id: Uuid,
    /// The role after the acceptance (an existing higher role stays).
    pub role: String,
}

/// A failed [`Accounts::accept_invitations`]. The sign-in goes on whatever happens here (the invitation stays pending and the next sign-in
/// tries again), so the caller only LOGS it, and logs what cannot carry a value: the SQLSTATE (`None` when no connection could be had).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptFailure {
    /// The SQLSTATE of the failing statement, when the server gave one.
    pub sqlstate: Option<String>,
}

/// The accounts of the platform (Postgres, VEZHA-29 S-RAW-11).
#[async_trait]
pub trait Accounts: Send + Sync {
    /// The account whose e-mail is exactly `email`.
    async fn by_email(&self, email: &str) -> Result<Option<User>, RepoError>;

    /// The account `id`.
    async fn by_id(&self, id: Uuid) -> Result<Option<User>, RepoError>;

    /// The user the legacy `users` / `customers` tables hold under `email` (compared in any case), as an account: the e-mail lower-cased, the
    /// customer's licence level, expiry and pause, the policy `Allow`. `None` when there is none AND when this database has no such tables.
    async fn legacy_by_email(&self, email: &str) -> Result<Option<User>, RepoError>;

    /// Stores the platform-admin flag of the live account `id` (a deleted one is left alone).
    async fn set_admin_flag(&self, id: Uuid, is_admin: bool) -> Result<(), RepoError>;

    /// Stores `user` as a new account (or finds the one of its e-mail and renames it), retries a lost race on the id once, and answers the
    /// stored row.
    async fn provision(&self, user: &User) -> Result<Option<User>, ProvisionError>;

    /// Turns the pending invitations of `email` (the VERIFIED e-mail of the token) into memberships of `user`, ONE unit; answers what was
    /// granted.
    async fn accept_invitations(
        &self,
        user: Uuid,
        email: &str,
    ) -> Result<Vec<Granted>, AcceptFailure>;
}
