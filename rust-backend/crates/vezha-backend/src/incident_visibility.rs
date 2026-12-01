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

use crate::{ApiError, AuthContext, db_error};
use vezha_domain::entities::Incident;

// VEZHA-34 D4: the view itself (`IncidentVisibility`, `for_role`, `bound_user`: the ladder of who sees which incidents) is
// `vezha_domain::access::IncidentVisibility`. The SQL condition each view selects by stays here, as a method of this trait
// (an inherent method cannot be added to a type of another crate); a call is written as it always was,
// `view.condition(n)`, with the trait in scope. The tests keep the old path `incident_visibility::IncidentVisibility`.
#[cfg(not(test))]
use vezha_domain::access::IncidentVisibility;

pub(crate) trait IncidentVisibilitySql {
    fn condition(&self, user_param: usize) -> String;
}

impl IncidentVisibilitySql for IncidentVisibility {
    /// The SQL condition on `incidents` this view selects by. `user_param` is the 1-based number
    /// of the placeholder that `bound_user` is bound to; a view that has no
    /// bound user does not mention it, so the caller binds the parameter only when there is one.
    fn condition(&self, user_param: usize) -> String {
        match self {
            Self::All => "TRUE".to_string(),
            Self::GlobalOnly => "is_global = TRUE".to_string(),
            // VEZHA-122: the join is on the incident's own rule (or rule group), never on the
            // cluster. `incidents` has no `rule_id` column; the evaluator stores the rule as
            // `metadata_json.rule_id` and the AND-group as `metadata_json.group_id`. The metadata
            // text is cast only when it is valid JSON (a malformed row hides itself instead of
            // failing the whole list); `->>` of a non-object is NULL, which matches nothing.
            //
            // Shape (VEZHA-122 QA): `(cluster, id text) IN (SELECT ...)` over the rules that target
            // the Manager is an UNCORRELATED subquery, so Postgres builds it once as a hash
            // (`hashed SubPlan`) and the list only probes it, one JSON read per incident. The first
            // version was a correlated `EXISTS` that re-scanned `alert_rules` and re-parsed the
            // metadata for every (incident, rule) pair: 3 s for the list of 6,000 incidents against
            // 400 rules, quadratic in both. A NULL on the left (no usable id) compares to nothing.
            Self::ManagerScope(_) => format!(
                "(is_global = TRUE \
                 OR (incidents.cluster_id, \
                     CASE WHEN pg_input_is_valid(incidents.metadata_json, 'jsonb') \
                          THEN incidents.metadata_json::JSONB ->> 'rule_id' END) \
                    IN (SELECT ar.cluster_id, ar.id::TEXT FROM alert_rules ar \
                        WHERE ar.target_user_id = ${user_param}) \
                 OR (incidents.cluster_id, \
                     CASE WHEN pg_input_is_valid(incidents.metadata_json, 'jsonb') \
                          THEN incidents.metadata_json::JSONB ->> 'group_id' END) \
                    IN (SELECT ar.cluster_id, ar.group_id::TEXT FROM alert_rules ar \
                        WHERE ar.target_user_id = ${user_param} AND ar.group_id IS NOT NULL))"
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
///
/// `role` is the caller's member role in the incident's cluster as [`crate::get_member_role_db`] reads it (the caller asks it, through the
/// access port, right before this check: VEZHA-35 PG2b; this module holds no handle of the application state): `None` is the caller
/// without a member role.
pub(crate) async fn ensure_incident_visible(
    client: &tokio_postgres::Client,
    incident: &Incident,
    role: Option<String>,
    auth: &AuthContext,
    not_found_code: u64,
    forbidden_code: u64,
) -> Result<(), ApiError> {
    let role = role.ok_or_else(|| ApiError::forbidden(forbidden_code, "incident access denied"))?;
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

// VEZHA-34 D4 QA: the test-only re-export (the tests keep the old path) sits AFTER the production code: the source scans cut a file at its first
// `#[cfg(test)]`, and one at the top of the file hides everything below it from them.
#[cfg(test)]
pub(crate) use vezha_domain::access::IncidentVisibility;

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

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
        // the rule must be of the incident's own cluster (the join key is the pair)
        assert!(
            sql.matches("(incidents.cluster_id,").count() == 2
                && sql.matches("SELECT ar.cluster_id,").count() == 2,
            "{sql}"
        );
        // uncorrelated, so Postgres hashes it once: a reference to `incidents` inside either
        // subquery brings back the per-incident rescan of `alert_rules` (VEZHA-122 QA)
        for subquery in sql.split("(SELECT ").skip(1) {
            let subquery = subquery.split(')').next().unwrap();
            assert!(
                !subquery.contains("incidents"),
                "a correlated subquery rescans alert_rules per incident: {sql}"
            );
        }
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
