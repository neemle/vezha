//! Who may do what, pure (VEZHA-34 D4): the cluster role ladder, the standing of an account owner (VEZHA-163) and which
//! incidents of a cluster a member sees (VEZHA-123).
//!
//! Only the rules live here. What the backend does with them (the statements that read an account's marks, the SQL condition
//! of an incident view, the answers of a refused request) stays in `owner_standing.rs`, `incident_visibility.rs` and
//! `http/access.rs`.

use uuid::Uuid;

use crate::datetime::Timestamp;

/// Returns numeric rank for cluster roles (lower = more privileged).
/// Owner=1, Admin=2, Manager=3, Viewer=4. Unknown roles return u8::MAX.
pub fn cluster_role_rank(role: &str) -> u8 {
    match role {
        "Owner" => 1,
        "Admin" => 2,
        "Manager" => 3,
        "Viewer" => 4,
        _ => u8::MAX,
    }
}

/// The roles a member can be given: `Owner` is the cluster's owner and is never assigned.
pub fn is_valid_cluster_role(role: &str) -> bool {
    matches!(role, "Viewer" | "Manager" | "Admin")
}

// ───── The standing of an account owner (VEZHA-163) ─────
//
// `app_users` carries three marks that decide whether an account may use the platform: `deleted_at`, `blocked_at` (set by the
// platform admin's block / delete routes, VEZHA-81 and VEZHA-91) and `platform_paused` (the admin's pause route). The ONE rule
// that classifies them lives here, so no caller has its own copy of "what makes an account blocked"; the statement that reads
// the marks is the backend's (`owner_standing.rs`). The precedence is the HTTP side's: deleted before blocked (an account that
// is both reads as deleted), then paused. Nothing here writes, and nothing is cached.

/// What an account's marks say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerState {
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
    pub fn classify(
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
    pub fn label(self) -> &'static str {
        match self {
            OwnerState::Active => "active",
            OwnerState::Deleted => "deleted",
            OwnerState::Blocked => "blocked",
            OwnerState::PlatformPaused => "platform-paused",
            OwnerState::Missing => "missing",
        }
    }

    /// The agent side's question: may this owner's servers enrol, reconnect and stay connected?
    pub fn may_run_agents(self) -> bool {
        self == OwnerState::Active
    }

    /// The HTTP side's question about a CLUSTER (VEZHA-81, an orchestrator default pending the
    /// owner's veto): does the owner's standing take the cluster away from everyone but a
    /// platform admin? Only `Deleted` does. A blocked or paused owner's cluster stays as it
    /// was (blocked stays as today), and `Missing` is left to the callers' own checks (the
    /// foreign key makes it impossible). This is the ONE place the rule lives; the statement
    /// fragment `cluster_visible_to_members_sql!` (backend, `owner_standing.rs`) is its SQL form and a
    /// test pins both to each other. Nothing is deleted or moved: clearing `deleted_at` brings the access back with
    /// the next request.
    pub fn hides_cluster_from_members(self) -> bool {
        self == OwnerState::Deleted
    }
}

/// The state of an account and the STORED platform-admin flag read with it (the WebSocket
/// watchdog needs the flag, VEZHA-219; reading both in one statement keeps them one snapshot).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerStanding {
    pub state: OwnerState,
    pub is_admin: bool,
}

impl OwnerStanding {
    /// There is an `app_users` row for the id, deleted or not.
    pub fn exists(self) -> bool {
        self.state != OwnerState::Missing
    }

    /// There is an `app_users` row and it is not deleted (`deleted_at IS NULL`): the row a
    /// platform admin's role change, block, unblock and delete act on (VEZHA-80, 84, 88).
    pub fn is_live(self) -> bool {
        !matches!(self.state, OwnerState::Missing | OwnerState::Deleted)
    }
}

// ───── Which incidents a member may see (VEZHA-123) ─────
//
// ONE predicate for the incident list and for the three by-id reads. The ladder is the list's own: a Viewer sees the global
// incidents, a Manager the global ones and the non-global ones that an alert rule of the cluster targeting them opened, an
// Admin, the Owner and a platform admin everything. The SQL condition each view selects by stays in the backend
// (`incident_visibility.rs`).

/// What a caller may see of the incidents of one cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncidentVisibility {
    /// Every incident (Admin, Owner, platform admin, any role the list does not narrow).
    All,
    /// Global incidents only (Viewer).
    GlobalOnly,
    /// Global incidents and those opened by a rule (or rule group) of the cluster that targets
    /// the Manager (the user id the condition binds).
    ManagerScope(Uuid),
}

impl IncidentVisibility {
    /// The view of a caller whose member role in the incident's cluster is `role`.
    pub fn for_role(role: &str, user_id: Uuid) -> Self {
        match role {
            "Viewer" => Self::GlobalOnly,
            "Manager" => Self::ManagerScope(user_id),
            _ => Self::All,
        }
    }

    /// The value to bind at the placeholder the SQL condition was given, if it uses one.
    pub fn bound_user(&self) -> Option<Uuid> {
        match self {
            Self::ManagerScope(user_id) => Some(*user_id),
            Self::All | Self::GlobalOnly => None,
        }
    }
}
