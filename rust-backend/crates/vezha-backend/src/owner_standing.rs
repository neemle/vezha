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
//!   family and `GET /api/auth/me` (`PausedRule::Allow` in `main.rs`). Since VEZHA-35 PG2c-3 it
//!   reads through the access port (`ClusterAccess::account_standing`, the DIRECTORY pool, the
//!   adapter applies the same domain classification), and so do the four reads of the platform
//!   admin's routes about a target user; [`read_user`] below is the in-tree form that remains for
//!   the evaluator that sends the alert notices (`alert_eval`, the agent side: PG2e);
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

// VEZHA-34 D4: the classification (`OwnerState`, `OwnerStanding`: the one rule of what makes an account blocked, deleted or
// paused) moved into the domain crate (`vezha_domain::access`); this module keeps the statements that READ the marks and the
// SQL form of the cluster-visibility rule. The tests keep the old paths `owner_standing::OwnerState` / `OwnerStanding`.
#[cfg(not(test))]
use vezha_domain::access::{OwnerStanding, OwnerState};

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

/// The standing of the account `user_id` (`Missing` when there is no such row) on a connection of the in-tree pool. The HTTP side no
/// longer calls it (VEZHA-35 PG2c-3: `ClusterAccess::account_standing`; a source scan, `pg2c3_standing_tests`, pins that no handler,
/// gate or watchdog does); the evaluator's notice dispatch (`alert_eval::recipient_sees_cluster`) still does until PG2e.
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

// VEZHA-34 D4 QA: the test-only re-export (the tests keep the old path) sits AFTER the production code: the source scans cut a file at its first
// `#[cfg(test)]`, and one at the top of the file hides everything below it from them.
#[cfg(test)]
pub(crate) use vezha_domain::access::{OwnerStanding, OwnerState};
