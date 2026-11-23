//! The standing of an account owner, read the same way by the HTTP side and the agent side
//! (VEZHA-163).
//!
//! `app_users` carries three marks that decide whether an account may use the platform:
//! `deleted_at`, `blocked_at` (set by the platform admin's block / delete routes, VEZHA-81 and
//! VEZHA-91) and `platform_paused` (the admin's pause route). This module owns the one statement
//! that reads them and the one rule that classifies them, so no caller has its own copy of
//! "what makes an account blocked":
//!
//! * the HTTP side (`read_account_standing`, behind `reject_if_blocked_or_deleted`, which every
//!   authenticated request and the WebSocket watchdog call) reads the account by its id and
//!   refuses `Deleted` (403 `0x00010016`) and `Blocked` (403 `0x00010017`); since VEZHA-91 it also
//!   refuses `PlatformPaused` (403 `0x00010029`) for every authenticated request and the watchdog,
//!   except for a platform admin (the stored `is_admin` of the row) and except on the sign-in
//!   family and `GET /api/auth/me` (`PausedRule::Allow` in `main.rs`);
//! * the agent side (`grpc_modes`: `JoinWithOtp`, `ReconnectWithOtp`, the agent hello and the
//!   30 s refresh of a live stream) reads the OWNER of a cluster or server and lets only an
//!   `Active` owner through: `Deleted`, `Blocked`, `PlatformPaused` and `Missing` (a cluster whose
//!   owner row is gone; the foreign key makes that impossible in the product, so it is refused
//!   rather than guessed at) are all refusals.
//!
//! The precedence is the HTTP side's: deleted before blocked (an account that is both reads as
//! deleted), then paused. Nothing here writes, and nothing is cached: an owner who is restored
//! (unblocked, undeleted, unpaused) is let through by the very next read, with no step of ours.

use tokio_postgres::{Client, Error, Row};
use uuid::Uuid;

use crate::datetime::Timestamp;

/// What an account's marks say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnerState {
    /// No mark: the account may use the platform.
    Active,
    /// `deleted_at` is set.
    Deleted,
    /// `blocked_at` is set (and `deleted_at` is not).
    Blocked,
    /// `platform_paused` is set (and neither of the others).
    PlatformPaused,
    /// There is no `app_users` row for the id.
    Missing,
}

impl OwnerState {
    /// The one classification. `present` is whether the `app_users` row exists.
    pub(crate) fn classify(
        present: bool,
        deleted_at: Option<Timestamp>,
        blocked_at: Option<Timestamp>,
        platform_paused: bool,
    ) -> OwnerState {
        if !present {
            OwnerState::Missing
        } else if deleted_at.is_some() {
            OwnerState::Deleted
        } else if blocked_at.is_some() {
            OwnerState::Blocked
        } else if platform_paused {
            OwnerState::PlatformPaused
        } else {
            OwnerState::Active
        }
    }

    /// The word the log uses for the state (never sent to a caller).
    pub(crate) fn label(self) -> &'static str {
        match self {
            OwnerState::Active => "active",
            OwnerState::Deleted => "deleted",
            OwnerState::Blocked => "blocked",
            OwnerState::PlatformPaused => "platform-paused",
            OwnerState::Missing => "missing",
        }
    }

    /// The agent side's question: may this owner's servers enrol, reconnect and stay connected?
    pub(crate) fn may_run_agents(self) -> bool {
        self == OwnerState::Active
    }

    /// The HTTP side's question about a CLUSTER (VEZHA-81, an orchestrator default pending the
    /// owner's veto): does the owner's standing take the cluster away from everyone but a
    /// platform admin? Only `Deleted` does. A blocked or paused owner's cluster stays as it
    /// was (blocked stays as today), and `Missing` is left to the callers' own checks (the
    /// foreign key makes it impossible). This is the ONE place the rule lives; the statement
    /// fragment `cluster_visible_to_members_sql!` is its SQL form and a test pins both to each
    /// other. Nothing is deleted or moved: clearing `deleted_at` brings the access back with
    /// the next request.
    pub(crate) fn hides_cluster_from_members(self) -> bool {
        self == OwnerState::Deleted
    }
}

/// The state of an account and the STORED platform-admin flag read with it (the WebSocket
/// watchdog needs the flag, VEZHA-219; reading both in one statement keeps them one snapshot).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OwnerStanding {
    pub(crate) state: OwnerState,
    pub(crate) is_admin: bool,
}

impl OwnerStanding {
    /// There is an `app_users` row for the id, deleted or not.
    pub(crate) fn exists(self) -> bool {
        self.state != OwnerState::Missing
    }

    /// There is an `app_users` row and it is not deleted (`deleted_at IS NULL`): the row a
    /// platform admin's role change, block, unblock and delete act on (VEZHA-80, 84, 88).
    pub(crate) fn is_live(self) -> bool {
        !matches!(self.state, OwnerState::Missing | OwnerState::Deleted)
    }
}

/// The columns every lookup returns, all prefixed `owner_` so that a caller that joins `app_users`
/// into a statement of its own (the policy refresh, whose `servers` row has its own
/// `platform_paused`) cannot collide with them; `owner_row_id` is NULL when the join found no
/// `app_users` row. The alias of the table is `u`.
pub(crate) const COLUMNS: &str = "u.id AS owner_row_id, u.blocked_at AS owner_blocked_at, \
     u.deleted_at AS owner_deleted_at, u.platform_paused AS owner_platform_paused, \
     u.is_admin AS owner_is_admin";

/// The standing a row of a statement that selects [`COLUMNS`] describes.
pub(crate) fn standing_of(row: &Row) -> OwnerStanding {
    let present: Option<Uuid> = row.get("owner_row_id");
    OwnerStanding {
        state: OwnerState::classify(
            present.is_some(),
            row.get("owner_deleted_at"),
            row.get("owner_blocked_at"),
            row.get::<_, Option<bool>>("owner_platform_paused")
                .unwrap_or(false),
        ),
        is_admin: row
            .get::<_, Option<bool>>("owner_is_admin")
            .unwrap_or(false),
    }
}

/// The standing of the account `user_id` (`Missing` when there is no such row). The HTTP side's
/// read.
pub(crate) async fn read_user(client: &Client, user_id: &Uuid) -> Result<OwnerStanding, Error> {
    let row = client
        .query_opt(
            &format!("SELECT {COLUMNS} FROM app_users u WHERE u.id = $1"),
            &[user_id],
        )
        .await?;
    Ok(row.as_ref().map(standing_of).unwrap_or(OwnerStanding {
        state: OwnerState::Missing,
        is_admin: false,
    }))
}

/// The SQL form of [`OwnerState::hides_cluster_from_members`] for a statement that has the
/// `clusters` table as `c`: true for a platform admin (`$param` is the caller's admin flag,
/// the exemption) or when the cluster's owner is not deleted. Add it with `AND`. A missing
/// owner row is not "deleted" (`NOT EXISTS`), as in the Rust form.
macro_rules! cluster_visible_to_members_sql {
    ($param:literal) => {
        concat!(
            "(",
            $param,
            "::BOOLEAN OR NOT EXISTS (SELECT 1 FROM app_users od \
             WHERE od.id = c.owner_id AND od.deleted_at IS NOT NULL))"
        )
    };
}
pub(crate) use cluster_visible_to_members_sql;

/// Whether the cluster `cluster_id` is hidden from a caller because its owner is deleted
/// ([`OwnerState::hides_cluster_from_members`]). A platform admin (`caller_is_admin`) is never
/// refused; a cluster that does not exist is not "hidden" (the caller's own checks answer for
/// it). The one read the membership helpers share.
pub(crate) async fn cluster_hidden_from_caller(
    client: &Client,
    cluster_id: Uuid,
    caller_is_admin: bool,
) -> Result<bool, Error> {
    if caller_is_admin {
        return Ok(false);
    }
    Ok(read_owner_of_cluster(client, cluster_id)
        .await?
        .is_some_and(|standing| standing.state.hides_cluster_from_members()))
}

/// The standing of the owner of the cluster `cluster_id`; `None` when there is no such cluster
/// (nothing to judge: the caller's own checks answer for an id that names nothing).
pub(crate) async fn read_owner_of_cluster(
    client: &Client,
    cluster_id: Uuid,
) -> Result<Option<OwnerStanding>, Error> {
    let row = client
        .query_opt(
            &format!(
                "SELECT {COLUMNS} FROM clusters c LEFT JOIN app_users u ON u.id = c.owner_id \
                 WHERE c.id = $1"
            ),
            &[&cluster_id],
        )
        .await?;
    Ok(row.as_ref().map(standing_of))
}

/// The standing of the owner of the cluster the server `server_id` is in; `None` when there is
/// no such server.
pub(crate) async fn read_owner_of_server(
    client: &Client,
    server_id: Uuid,
) -> Result<Option<OwnerStanding>, Error> {
    let row = client
        .query_opt(
            &format!(
                "SELECT {COLUMNS} FROM servers s \
                 JOIN clusters c ON c.id = s.cluster_id \
                 LEFT JOIN app_users u ON u.id = c.owner_id \
                 WHERE s.id = $1"
            ),
            &[&server_id],
        )
        .await?;
    Ok(row.as_ref().map(standing_of))
}
