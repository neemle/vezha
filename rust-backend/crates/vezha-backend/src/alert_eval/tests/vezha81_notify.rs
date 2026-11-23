//! VEZHA-81, BERSERK fix batch 3: nobody but a platform admin is notified about the alerts and
//! incidents of a DELETED owner's cluster (`TESTING.md`, "VEZHA-81 ... fix batch 3").
//!
//! The HTTP routes already refuse the members of such a cluster; the notification dispatch is the
//! other door (a push channel carries the cluster's data out), and it decided from `owner_id`,
//! `cluster_members` and the grants with no owner-standing check. Now both the explicit target
//! (`target_may_be_notified`) and the creator (no target, `recipient_sees_cluster`) go through
//! the one rule `owner_standing::cluster_hidden_from_caller`. The evaluator itself is untouched:
//! the incident is still raised (decision recorded in `TESTING.md`: only the recipient is
//! filtered); a restored owner makes everyone a target again.

use super::dev132::*;
use super::qa132::{age_incidents, resolve_all, sent_with};
use super::*;

async fn set_owner_deleted(w: &World, deleted: bool) {
    w.biz
        .execute(
            if deleted {
                "UPDATE app_users SET deleted_at = NOW() WHERE id = $1"
            } else {
                "UPDATE app_users SET deleted_at = NULL WHERE id = $1"
            },
            &[&w.id("owner_user_id")],
        )
        .await
        .unwrap();
}

/// The owner, an Admin, a Manager, a Viewer, a grant holder and the platform admin, each with one
/// verified email channel: `(label, user, address)`.
async fn everyone(w: &World) -> Vec<(&'static str, Uuid, String)> {
    let cluster = w.id("cluster_id");
    let grant_holder = w.id("outsider_user_id");
    w.biz
        .batch_execute("CREATE TABLE IF NOT EXISTS cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL)")
        .await
        .unwrap();
    w.biz
        .execute(
            "INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ($1, $2)",
            &[&cluster, &grant_holder],
        )
        .await
        .unwrap();
    let who = [
        ("owner", w.id("owner_user_id")),
        ("admin member", w.id("admin_user_id")),
        ("manager member", w.id("manager_user_id")),
        ("viewer member", w.id("user_id")),
        ("grant holder", grant_holder),
        ("platform admin", w.id("platform_admin_user_id")),
    ];
    let mut out = Vec::new();
    for (i, (label, user)) in who.into_iter().enumerate() {
        let address = email(&format!("vezha81-{i}@vezha.test"));
        channel(w, user, "Email", &address, true).await;
        out.push((label, user, address));
    }
    out
}

fn expected(
    everyone: &[(&'static str, Uuid, String)],
    only_platform_admin: bool,
) -> Vec<(Uuid, String, String)> {
    sorted(
        everyone
            .iter()
            .filter(|(label, _, _)| !only_platform_admin || *label == "platform admin")
            .map(|(_, user, address)| (*user, "Email".to_string(), address.clone()))
            .collect(),
    )
}

/// The explicit target: every kind of member is told while the owner is fine, only the platform
/// admin while the owner is deleted, everyone again once the owner is restored. The incident is
/// raised every time.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_member_of_a_deleted_owners_cluster_is_not_a_notification_target() {
    let w = world132().await;
    let everyone = everyone(&w).await;
    let mut n = 0;
    let mut incidents = 0;
    for (phase, deleted) in [
        ("active", false),
        ("deleted", true),
        ("restored", false),
        ("deleted again", true),
        ("restored again", false),
    ] {
        set_owner_deleted(&w, deleted).await;
        let before = sent(&w).await;
        for (_, user, _) in &everyone {
            n += 1;
            let rule = rule_for(&w, &format!("vezha81.target{n}"), None, Some(*user)).await;
            fire_rule(&w, &rule).await;
            incidents += 1;
        }
        let after = sent(&w).await;
        // what this phase added (the multiset difference, the requests are never removed)
        let mut added = after.clone();
        for old in &before {
            let at = added.iter().position(|x| x == old).expect("never removed");
            added.remove(at);
        }
        assert_eq!(
            sorted(added),
            expected(&everyone, deleted),
            "phase {phase}: the targets that were told"
        );
        assert_eq!(
            w.count("SELECT count(*) FROM incidents").await,
            incidents,
            "phase {phase}: the incident is raised either way (only the recipient is filtered)"
        );
    }
    // a refused dispatch is counted and logged without an address
    let refused_before = DISPATCH_SKIPS
        .non_member
        .load(std::sync::atomic::Ordering::Relaxed);
    set_owner_deleted(&w, true).await;
    let (label, user, address) = &everyone[3];
    let rule = rule_for(&w, "vezha81.logged", None, Some(*user)).await;
    fire_rule(&w, &rule).await;
    assert!(
        DISPATCH_SKIPS
            .non_member
            .load(std::sync::atomic::Ordering::Relaxed)
            > refused_before,
        "{label}: the refusal is counted"
    );
    let line = warning_of(rule.id);
    assert!(
        line.contains("owner is deleted") && !line.contains("@vezha.test"),
        "{line}"
    );
    assert!(!line.contains(address.as_str()), "{line}");
}

/// A rule with no target tells its creator; a creator who is a member of a deleted owner's
/// cluster is not told (the leak the target check alone left open), a platform admin creator is.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_creator_of_a_rule_in_a_deleted_owners_cluster_is_not_told_either() {
    let w = world132().await;
    let everyone = everyone(&w).await;
    let mut n = 0;
    for (phase, deleted) in [("active", false), ("deleted", true), ("restored", false)] {
        set_owner_deleted(&w, deleted).await;
        for (label, user, address) in &everyone {
            n += 1;
            let mut rule = rule_for(&w, &format!("vezha81.creator{n}"), None, None).await;
            w.biz
                .execute(
                    "UPDATE alert_rules SET user_id = $2 WHERE id = $1",
                    &[&rule.id, user],
                )
                .await
                .unwrap();
            rule.user_id = *user;
            let before = sent(&w).await.len();
            fire_rule(&w, &rule).await;
            let told = sent(&w).await.len() - before;
            let should = !deleted || *label == "platform admin";
            assert_eq!(
                told,
                usize::from(should),
                "{label} as the creator, owner {phase}"
            );
            if should {
                assert!(
                    sent(&w)
                        .await
                        .contains(&(*user, "Email".to_string(), address.clone())),
                    "{label}, owner {phase}"
                );
            }
        }
    }
}

/// The resolved notice follows the same rule: an incident raised while the owner was fine and
/// resolved after the owner was deleted tells only a platform admin.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_resolved_notice_of_a_deleted_owners_cluster_goes_to_a_platform_admin_only() {
    let w = world132().await;
    let everyone = everyone(&w).await;
    for (n, (_, user, _)) in everyone.iter().enumerate() {
        let rule = rule_for(&w, &format!("vezha81.resolve{n}"), None, Some(*user)).await;
        fire_rule(&w, &rule).await;
    }
    assert_eq!(sent_with(&w, "Alert").await, expected(&everyone, false));
    set_owner_deleted(&w, true).await;
    age_incidents(&w).await;
    resolve_all(&w).await;
    assert_eq!(
        sent_with(&w, "Resolved").await,
        expected(&everyone, true),
        "only the platform admin hears that the incident resolved"
    );
}

/// `target_may_be_notified` itself (the answer the rule-write route shares) for a user with no
/// row and for a cluster that does not exist: nothing changes there.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_check_keeps_its_answers_for_unknown_users_and_clusters() {
    let w = world132().await;
    let cluster = w.id("cluster_id");
    for deleted in [false, true] {
        set_owner_deleted(&w, deleted).await;
        assert!(
            !target_may_be_notified(&w.biz, cluster, Uuid::new_v4())
                .await
                .unwrap(),
            "a stranger with no row is never a target (owner deleted: {deleted})"
        );
        assert!(
            !target_may_be_notified(&w.biz, Uuid::new_v4(), w.id("manager_user_id"))
                .await
                .unwrap(),
            "no such cluster: no target (owner deleted: {deleted})"
        );
        // the creator path on an unknown cluster is not "hidden", as before
        assert!(
            recipient_sees_cluster(&w.biz, Uuid::new_v4(), w.id("manager_user_id"))
                .await
                .unwrap()
        );
    }
}
