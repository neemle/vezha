//! VEZHA-125: ONE ownership rule for the update and delete routes of alert rules, rule groups
//! and process favorites (a favorite has no update route, so five handlers).
//!
//! The item's CREATOR, a cluster Admin, the cluster Owner and a platform admin may update and
//! delete it; another Manager or Viewer is refused with the route's own 403, a non-member as
//! before (the same 403, the creator who has left the cluster included: VEZHA-121). ORCHESTRATOR
//! DEFAULT pending the owner's veto (TESTING.md, "Ownership of alert rules, groups and
//! favorites"). The matrices and the named cases of the main suite record the answers; this file
//! pins the rule itself and that every route goes through the one helper.

use crate::{
    CLUSTER_OBJECT_MODIFY_ANY_MIN_ROLE, caller_may_modify_cluster_object, cluster_role_rank,
};

/// The whole truth table of the rule: a cluster rank (`None`: no access) times the creator flag.
#[test]
fn the_rule_is_creator_admin_owner_and_nothing_else() {
    assert_eq!(CLUSTER_OBJECT_MODIFY_ANY_MIN_ROLE, "Admin");
    let owner = Some(cluster_role_rank("Owner"));
    let admin = Some(cluster_role_rank("Admin"));
    let manager = Some(cluster_role_rank("Manager"));
    let viewer = Some(cluster_role_rank("Viewer"));
    // an Owner (a platform admin and an access-grant holder rank as Owner) and an Admin: anyone's
    for creator in [false, true] {
        assert!(caller_may_modify_cluster_object(owner, creator));
        assert!(caller_may_modify_cluster_object(admin, creator));
    }
    // a Manager and a Viewer: their own, never another user's
    assert!(caller_may_modify_cluster_object(manager, true));
    assert!(caller_may_modify_cluster_object(viewer, true));
    assert!(!caller_may_modify_cluster_object(manager, false));
    assert!(!caller_may_modify_cluster_object(viewer, false));
    // no access to the cluster: refused, the creator too (VEZHA-121)
    assert!(!caller_may_modify_cluster_object(None, true));
    assert!(!caller_may_modify_cluster_object(None, false));
    // a role text the ladder does not know fails closed: its own item only
    let unknown = Some(cluster_role_rank("Superuser"));
    assert_eq!(unknown, Some(u8::MAX));
    assert!(caller_may_modify_cluster_object(unknown, true));
    assert!(!caller_may_modify_cluster_object(unknown, false));
}

/// The five handlers (and the in-memory twin of the two rule routes) decide through the helper
/// and keep no ownership expression of their own: no comparison of the stored creator with the
/// caller, no `is_admin` shortcut, no bare membership check, and the codes the families answered
/// with before are still the ones that are built.
#[test]
fn every_update_and_delete_route_decides_through_the_one_helper() {
    let source = include_str!("../main.rs").replace("\r\n", "\n");
    let body_of = |name: &str| {
        let start = source
            .find(&format!("\nasync fn {name}("))
            .unwrap_or_else(|| panic!("no handler {name}"));
        let end = start
            + source[start + 1..]
                .find("\n}\n")
                .expect("the end of the handler");
        source[start..end].to_string()
    };
    // (handler, calls of the database helper, calls of the in-memory comparison, the 403 codes)
    for (handler, db, memory, codes) in [
        (
            "update_alert_rule",
            1,
            1,
            ["0x00050006", "0x00050008"].as_slice(),
        ),
        (
            "delete_alert_rule",
            1,
            1,
            ["0x0005000A", "0x0005000C"].as_slice(),
        ),
        ("update_alert_rule_group", 1, 0, ["0x0005001B"].as_slice()),
        ("delete_alert_rule_group", 1, 0, ["0x0005001E"].as_slice()),
        ("delete_process_favorite", 1, 0, ["0x000F0009"].as_slice()),
    ] {
        let body = body_of(handler);
        assert_eq!(
            body.matches("require_may_modify_cluster_object_db(")
                .count(),
            db,
            "{handler}: one call of the database helper"
        );
        assert_eq!(
            body.matches("caller_may_modify_cluster_object(").count(),
            memory,
            "{handler}: the in-memory twin of the rule"
        );
        for code in codes {
            // the code is spelled as the literal or, for the codes the run added, as its
            // `codes.rs` constant (the same value, `codes::name_of`)
            // (rustfmt may wrap the call, so the constant is compared without white space)
            let squashed: String = body.split_whitespace().collect();
            let spelled_as_literal = body.contains(&format!("ApiError::forbidden({code},"));
            let spelled_as_constant = crate::codes::name_of(code).is_some_and(|name| {
                squashed.contains(&format!("ApiError::forbidden(codes::{name},"))
            });
            assert!(
                spelled_as_literal || spelled_as_constant,
                "{handler}: the refusal {code} is still the family's own"
            );
        }
        for stale in [
            "&& !auth.is_admin",
            "has_cluster_access",
            "require_cluster_access_db",
            "owner_id != auth.user_id",
        ] {
            assert!(
                !body.contains(stale),
                "{handler}: a hand-written ownership check (`{stale}`) next to the helper"
            );
        }
    }
}
