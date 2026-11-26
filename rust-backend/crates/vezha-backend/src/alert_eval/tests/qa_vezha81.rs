//! BERSERK QA 2 (independent), VEZHA-81: the GROUP path of the notification dispatch. The
//! developers' tests drive the rule path (explicit target, creator); a group has no target and
//! tells its creator (`NotifyTo::group`, `recipient_sees_cluster`). A filter that skipped the
//! group call site, or applied only to rules, was not told apart by any test. Here a group whose
//! creator is a Manager member and one whose creator is a platform admin fire their incident
//! while the owner is active, deleted and restored: while the owner is deleted only the platform
//! admin creator is told, and the incident is raised every time.

use super::dev132::*;
use super::*;

async fn group_of(w: &World, creator: Uuid, name: &str) -> AlertRuleGroup {
    let id = Uuid::new_v4();
    w.biz
        .execute(
            "INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds, channels_json)
             VALUES ($1, $2, $3, $4, 300, NULL)",
            &[&id, &creator, &w.id("cluster_id"), &name],
        )
        .await
        .unwrap();
    AlertRuleGroup {
        id,
        user_id: creator,
        name: name.to_string(),
        cooldown_seconds: 300,
        channels_json: None,
    }
}

async fn fire(w: &World, group: &AlertRuleGroup) {
    let rule = rule_with("Above", Some(1), None);
    let breach = trigger(&rule, Severity::Warn, 2.0);
    fire_group_incident(
        &w.biz_pool,
        &w.met_pool,
        &w.client,
        group,
        &[&breach],
        w.id("server_id"),
        w.id("cluster_id"),
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_of_a_deleted_owners_cluster_tells_only_a_platform_admin_creator() {
    let w = world132().await;
    let manager = w.id("manager_user_id");
    let admin = w.id("platform_admin_user_id");
    let manager_address = email("qa81-group-manager@vezha.test");
    let admin_address = email("qa81-group-admin@vezha.test");
    channel(&w, manager, "Email", &manager_address, true).await;
    channel(&w, admin, "Email", &admin_address, true).await;
    let mut n = 0;
    let mut incidents = 0;
    for (phase, deleted) in [("active", false), ("deleted", true), ("restored", false)] {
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
        let before = sent(&w).await;
        for creator in [manager, admin] {
            n += 1;
            let group = group_of(&w, creator, &format!("qa81 group {n}")).await;
            fire(&w, &group).await;
            incidents += 1;
        }
        let mut added = sent(&w).await;
        for old in &before {
            let at = added.iter().position(|x| x == old).expect("never removed");
            added.remove(at);
        }
        let mut want = vec![(admin, "Email".to_string(), admin_address.clone())];
        if !deleted {
            want.push((manager, "Email".to_string(), manager_address.clone()));
        }
        assert_eq!(sorted(added), sorted(want), "phase {phase}: who was told");
        assert_eq!(
            w.count("SELECT count(*) FROM incidents").await,
            incidents,
            "phase {phase}: the group incident is raised either way"
        );
    }
}
