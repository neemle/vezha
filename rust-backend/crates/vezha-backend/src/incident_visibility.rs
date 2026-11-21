//! Which incidents of a cluster a member may see (VEZHA-123).
//!
//! ONE predicate for the incident list and for the three by-id reads (`GET .../incidents/{id}`,
//! `.../events`, `.../metrics`): the list puts [`IncidentVisibility::condition`] in its `WHERE`,
//! a by-id read asks the same condition about the one incident ([`ensure_incident_visible`]).
//! An incident the list hides answers as an incident that does not exist
//! ([`incident_not_found`], the same error value for both), never as a 403 that confirms it.
//!
//! The ladder is the list's own: a Viewer sees the global incidents, a Manager the global ones and
//! the non-global ones that an alert rule of the cluster targeting them opened (VEZHA-122: the join
//! is on the incident's rule or rule group, not on the cluster; rule in `rust-backend/TESTING.md`),
//! an Admin, the Owner and a platform admin everything.

use uuid::Uuid;

use crate::{ApiError, AuthContext, Incident, db_error, get_member_role_db};

/// What a caller may see of the incidents of one cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IncidentVisibility {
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
    pub(crate) fn for_role(role: &str, user_id: Uuid) -> Self {
        match role {
            "Viewer" => Self::GlobalOnly,
            "Manager" => Self::ManagerScope(user_id),
            _ => Self::All,
        }
    }

    /// The value to bind at the placeholder `condition` was given, if it uses one.
    pub(crate) fn bound_user(&self) -> Option<Uuid> {
        match self {
            Self::ManagerScope(user_id) => Some(*user_id),
            Self::All | Self::GlobalOnly => None,
        }
    }

    /// The SQL condition on `incidents` this view selects by. `user_param` is the 1-based number
    /// of the placeholder that [`bound_user`](Self::bound_user) is bound to; a view that has no
    /// bound user does not mention it, so the caller binds the parameter only when there is one.
    pub(crate) fn condition(&self, user_param: usize) -> String {
        match self {
            Self::All => "TRUE".to_string(),
            Self::GlobalOnly => "is_global = TRUE".to_string(),
            // VEZHA-122: the join is on the incident's own rule (or rule group), never on the
            // cluster. `incidents` has no `rule_id` column; the evaluator stores the rule as
            // `metadata_json.rule_id` and the AND-group as `metadata_json.group_id`. The metadata
            // text is cast only when it is valid JSON (a malformed row hides itself instead of
            // failing the whole list); `->>` of a non-object is NULL, which matches nothing.
            Self::ManagerScope(_) => format!(
                "(is_global = TRUE \
                 OR EXISTS ( \
                   SELECT 1 FROM alert_rules ar \
                   WHERE ar.cluster_id = incidents.cluster_id \
                   AND ar.target_user_id = ${user_param} \
                   AND (ar.id::TEXT = (CASE WHEN pg_input_is_valid(incidents.metadata_json, 'jsonb') \
                                       THEN incidents.metadata_json::JSONB ->> 'rule_id' END) \
                        OR (ar.group_id IS NOT NULL \
                            AND ar.group_id::TEXT = (CASE WHEN pg_input_is_valid(incidents.metadata_json, 'jsonb') \
                                       THEN incidents.metadata_json::JSONB ->> 'group_id' END)))))"
            ),
        }
    }
}

/// The answer for an incident that does not exist for the caller: an unknown id and an incident
/// the caller may not see are THE SAME value (status, code and text), so nothing tells them apart.
/// `code` is the one of the route's own not-found answer for an unknown id.
pub(crate) fn incident_not_found(code: u64) -> ApiError {
    ApiError::not_found(code, "incident not found")
}

/// A by-id read of `incident` by a caller who already has access to its cluster: `Ok` when the
/// list would show it to them, otherwise `not_found_code` as for an unknown id. Runs after the
/// 403 of the access check, so the order of the answers is unchanged.
///
/// A caller who has access without a member role (a row of the legacy `cluster_access_grants`
/// table: no membership, not the owner, no platform admin) is refused by the list altogether (403,
/// there is no role to filter by), so the by-id read refuses them the same way, with
/// `forbidden_code` (the route's own 403 for a caller without access), whatever the incident
/// (global, hidden or not): nothing about the incident is told to them.
pub(crate) async fn ensure_incident_visible(
    client: &tokio_postgres::Client,
    incident: &Incident,
    cluster_owner_id: Uuid,
    auth: &AuthContext,
    not_found_code: u64,
    forbidden_code: u64,
) -> Result<(), ApiError> {
    let role = get_member_role_db(client, incident.cluster_id, cluster_owner_id, auth)
        .await?
        .ok_or_else(|| ApiError::forbidden(forbidden_code, "incident access denied"))?;
    let visibility = IncidentVisibility::for_role(&role, auth.user_id);
    if visibility == IncidentVisibility::All {
        return Ok(());
    }
    let sql = format!(
        "SELECT 1 FROM incidents WHERE id = $1 AND {}",
        visibility.condition(2)
    );
    let visible = match visibility.bound_user() {
        Some(user_id) => {
            client
                .query_opt(sql.as_str(), &[&incident.id, &user_id])
                .await
        }
        None => client.query_opt(sql.as_str(), &[&incident.id]).await,
    }
    .map_err(|err| db_error("failed to check incident visibility", err))?
    .is_some();
    if visible {
        Ok(())
    } else {
        Err(incident_not_found(not_found_code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ladder_is_the_lists_own() {
        let user = Uuid::new_v4();
        assert_eq!(
            IncidentVisibility::for_role("Viewer", user),
            IncidentVisibility::GlobalOnly
        );
        assert_eq!(
            IncidentVisibility::for_role("Manager", user),
            IncidentVisibility::ManagerScope(user)
        );
        for role in ["Admin", "Owner", "something else"] {
            assert_eq!(
                IncidentVisibility::for_role(role, user),
                IncidentVisibility::All,
                "{role}"
            );
        }
    }

    #[test]
    fn the_manager_condition_joins_on_the_incidents_rule_or_group_and_never_on_the_cluster() {
        // VEZHA-122: the cluster-level join (alert_rules joined to servers on the cluster, so one
        // targeting rule revealed every server's incidents) must not come back
        let sql = IncidentVisibility::ManagerScope(Uuid::new_v4()).condition(2);
        assert!(sql.contains("is_global = TRUE"), "{sql}");
        assert!(sql.contains("ar.target_user_id = $2"), "{sql}");
        assert!(
            sql.contains("ar.cluster_id = incidents.cluster_id"),
            "{sql}"
        );
        assert!(
            sql.contains("->> 'rule_id'") && sql.contains("->> 'group_id'"),
            "{sql}"
        );
        assert!(sql.contains("pg_input_is_valid"), "{sql}");
        assert!(
            !sql.contains("servers") && !sql.contains("server_id"),
            "the join does not go through the server: {sql}"
        );
    }

    #[test]
    fn only_the_manager_view_binds_a_user_and_mentions_its_placeholder() {
        let user = Uuid::new_v4();
        for (view, bound) in [
            (IncidentVisibility::All, None),
            (IncidentVisibility::GlobalOnly, None),
            (IncidentVisibility::ManagerScope(user), Some(user)),
        ] {
            assert_eq!(view.bound_user(), bound);
            assert_eq!(
                view.condition(7).contains("$7"),
                bound.is_some(),
                "{view:?}: an unused placeholder fails to prepare, a missing one binds nothing"
            );
        }
    }
}
