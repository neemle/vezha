//! VEZHA-33 wave A, slice D1, tech-lead review and its TL-notes batch: the lock the rule write takes
//! on its group (`FOR KEY SHARE`, QA-fix finding 1) against the cascade of a cluster delete.
//!
//! Both `alert_rule_groups` and `alert_rules` have a foreign key to `clusters` with `ON DELETE
//! CASCADE`, and the rule INSERT (which held the group's key-share lock for the whole transaction)
//! needs the cluster row for its own foreign-key check at the end of the statement, while the
//! cluster delete holds the cluster row and its cascade needs the group row. Two lock orders, one
//! cycle: the database reported a deadlock (SQLSTATE 40P01) after `deadlock_timeout` and aborted one
//! of the two (TL finding 1, pinned by `tl_pinned_...`). The TL-notes batch takes the cluster row
//! (`FOR KEY SHARE`) BEFORE the group row, the order of the cascade, in the rule create and in the
//! group-moving rule update; the pin is flipped to the fixed behaviour. The batch also covers
//! finding 4 (the link-token sweep of two concurrent mints) and finding 5 (the 201 body is the
//! stored row). Nothing asserts a process-global counter; `pg_stat_database.deadlocks` is the
//! counter of the private test database of the test.

use std::time::Duration;

use super::*;

const GROUPS: &str = "/api/clusters/{cluster_id}/alert-rule-groups";
const RULES_PATH: &str = "/api/clusters/{cluster_id}/alert-rules";
const RULE_BODY_IN_GROUP: &str = r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":71,"critEnabled":false,"groupId":"{group}"}"#;
const TELEGRAM_LINK_PATH: &str = "/api/notifications/telegram/link";

/// Waits until a statement whose text contains `like` sleeps in a planted `pg_sleep` trigger.
async fn wait_parked(probe: &tokio_postgres::Client, like: &str) {
    for _ in 0..400 {
        let parked: i64 = probe
            .query_one(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
                 AND wait_event = 'PgSleep' AND query LIKE $1",
                &[&format!("%{like}%")],
            )
            .await
            .unwrap()
            .get(0);
        if parked > 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no statement with `{like}` ever reached the planted trigger");
}

/// Waits until a backend whose statement contains `like` waits for a lock.
async fn wait_lock_blocked(probe: &tokio_postgres::Client, like: &str) {
    for _ in 0..600 {
        let blocked: i64 = probe
            .query_one(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
                 AND wait_event_type = 'Lock' AND query LIKE $1",
                &[&format!("%{like}%")],
            )
            .await
            .unwrap()
            .get(0);
        if blocked > 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no statement with `{like}` ever waited for a lock");
}

async fn probe_of(built: &Built, name: &str) -> tokio_postgres::Client {
    connect_postgres(built.app.db.as_ref().expect("a database").url(), name)
        .await
        .expect("a probe")
}

/// A cluster of its own (owned by the fixture's owner) with one group, so that a test may delete it.
/// Returns `(cluster id, group id)`.
async fn cluster_with_group(built: &Built) -> (String, String) {
    let cluster = uuid::Uuid::new_v4().to_string();
    run_sql(
        built,
        &format!(
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
             VALUES ('{cluster}', '{{owner_user_id}}', 'tl-notes cluster', 300)"
        ),
    )
    .await;
    let body = format!(r#"{{"clusterId":"{cluster}","name":"tl group","cooldownSeconds":120}}"#);
    let path = format!("/api/clusters/{cluster}/alert-rule-groups");
    let made = call(built, Some(Who::Owner), "POST", &path, Some(&body)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let group = made.json()["id"].as_str().expect("a group id").to_string();
    (cluster, group)
}

fn rule_body(cluster: &str, group: &str) -> String {
    RULE_BODY_IN_GROUP
        .replace("{cluster_id}", cluster)
        .replace("{group}", group)
}

/// The database's own count of deadlocks of this test database (private to the test). Its statistics
/// are flushed with a delay, so it is read after a pause.
async fn deadlocks_of(probe: &tokio_postgres::Client) -> i64 {
    tokio::time::sleep(Duration::from_millis(2000)).await;
    probe
        .query_one(
            "SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

fn is_deadlock(result: &Result<(), tokio_postgres::Error>) -> bool {
    result
        .as_ref()
        .err()
        .and_then(|err| err.code())
        .is_some_and(|state| state.code() == "40P01")
}

/// TL finding 1, FIXED: a rule create in a group (its INSERT parked 2.5 s in a planted trigger AFTER
/// the transaction took its locks) against a raw `DELETE FROM clusters` sent meanwhile. The rule
/// transaction holds the cluster row first, so the delete waits for its commit and no cycle exists:
/// the create answers 201, the delete completes, the database counts no deadlock. (The test was the
/// pin of the defect: 3 of 3 runs showed a deadlock before the fix.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_rule_create_in_a_group_and_a_cluster_delete_end_in_no_deadlock() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let made = call(&built, Some(Who::Owner), "POST", GROUPS, Some(GROUP_BODY)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let group = made.json()["id"].as_str().expect("a group id").to_string();
    // the rule INSERT is parked for 2.5 s AFTER the transaction took its locks
    run_sql(
        &built,
        "CREATE FUNCTION tl_d1_park() RETURNS trigger LANGUAGE plpgsql AS \
         $f$ BEGIN PERFORM pg_sleep(2.5); RETURN NEW; END $f$; \
         CREATE TRIGGER tl_d1_park BEFORE INSERT ON alert_rules \
         FOR EACH ROW EXECUTE FUNCTION tl_d1_park()",
    )
    .await;
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let probe = connect_postgres(&url, "tl-deadlock-probe")
        .await
        .expect("a probe");
    let deleter = connect_postgres(&url, "tl-deadlock-cluster-delete")
        .await
        .expect("a second probe");
    let delete_sql = built
        .fixture
        .as_ref()
        .expect("a database app")
        .resolve("DELETE FROM clusters WHERE id = '{cluster_id}'");
    let body = RULE_BODY_IN_GROUP.replace("{group}", &group);
    let create = call(&built, Some(Who::Owner), "POST", RULES_PATH, Some(&body));
    let cluster_delete = async {
        wait_parked(&probe, "INSERT INTO alert_rules").await;
        deleter.batch_execute(&delete_sql).await
    };
    let (rule, deleted) = futures_util::future::join(create, cluster_delete).await;

    assert_eq!(
        rule.status,
        StatusCode::CREATED,
        "the create must complete: {}",
        rule.text()
    );
    assert!(
        deleted.is_ok(),
        "the cluster delete must complete after the create: {:?}",
        deleted.as_ref().err().map(|e| e.to_string())
    );
    assert!(!is_deadlock(&deleted));
    assert_eq!(
        deadlocks_of(&probe).await,
        0,
        "the database reported a deadlock"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM clusters WHERE id = '{cluster_id}'"
        )
        .await,
        "0",
        "the cluster delete went through"
    );
}

/// The same cycle through the real routes, twenty rounds: a rule create in a group of a cluster of its
/// own (its INSERT parked 60 ms in a planted trigger) joined with the cluster's delete route sent 0 to
/// 57 ms later. Whichever wins, the delete answers 204 (never a failure of a deadlock), and the create
/// answers 201 or, when the cluster was already gone (it may vanish at any of the route's reads), one of
/// the three answers of a create against a missing cluster: the 404 `0x00050001` of an unknown cluster
/// (cluster read or lock), the 403 `0x00050002` (role read: no rank in a gone cluster) or the 400
/// `0x00050023` (group read: the group went with the cluster). The database must count no deadlock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn twenty_forced_rounds_of_a_rule_create_against_its_clusters_delete_never_deadlock() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(
        &built,
        "CREATE FUNCTION tl_d1_park() RETURNS trigger LANGUAGE plpgsql AS \
         $f$ BEGIN PERFORM pg_sleep(0.06); RETURN NEW; END $f$; \
         CREATE TRIGGER tl_d1_park BEFORE INSERT ON alert_rules \
         FOR EACH ROW EXECUTE FUNCTION tl_d1_park()",
    )
    .await;
    let probe = probe_of(&built, "tl-rounds-probe").await;
    let (mut created, mut gone) = (0, 0);
    for round in 0..20u64 {
        let (cluster, group) = cluster_with_group(&built).await;
        let body = rule_body(&cluster, &group);
        let rules_path = format!("/api/clusters/{cluster}/alert-rules");
        let delete_path = format!("/api/clusters/{cluster}");
        let create = call(&built, Some(Who::Owner), "POST", &rules_path, Some(&body));
        let delete = async {
            tokio::time::sleep(Duration::from_millis(round * 3)).await;
            call(&built, Some(Who::Owner), "DELETE", &delete_path, None).await
        };
        let (rule, deleted) = futures_util::future::join(create, delete).await;
        assert_eq!(
            deleted.status,
            StatusCode::NO_CONTENT,
            "round {round}: {}",
            deleted.text()
        );
        match rule.status {
            StatusCode::CREATED => created += 1,
            StatusCode::NOT_FOUND => {
                gone += 1;
                assert_eq!(
                    code_of(&rule).as_deref(),
                    Some("0x00050001"),
                    "{}",
                    rule.text()
                );
            }
            // The cluster delete committed between the route's cluster check and its group check
            // (the group went with the cluster): the one 400 "groupId must be a group of this
            // cluster". A slow runner reaches this order; it is a lost race, not a deadlock.
            StatusCode::BAD_REQUEST => {
                gone += 1;
                assert_eq!(
                    code_of(&rule).as_deref(),
                    Some("0x00050023"),
                    "{}",
                    rule.text()
                );
            }
            // The cluster delete committed between the route's cluster read and its role read: a
            // cluster that is gone gives the caller no rank, so the create gate answers the one 403
            // "cluster access denied" of a caller with no access. The same lost race, one query
            // earlier than the 400 above (CI run 45841138390 reached the 400; this is its sibling).
            StatusCode::FORBIDDEN => {
                gone += 1;
                assert_eq!(
                    code_of(&rule).as_deref(),
                    Some("0x00050002"),
                    "{}",
                    rule.text()
                );
            }
            other => panic!("round {round}: {other}: {}", rule.text()),
        }
        assert_eq!(
            scalar(
                &built,
                &format!("SELECT count(*)::text FROM clusters WHERE id = '{cluster}'")
            )
            .await,
            "0",
            "round {round}: the cluster is still there"
        );
    }
    assert_eq!(created + gone, 20);
    assert_eq!(
        deadlocks_of(&probe).await,
        0,
        "the database reported a deadlock"
    );
}

/// The group-moving rule update takes the cluster row first too: an update that moves a rule into a
/// group (its UPDATE parked 2 s in a planted trigger) against a cluster delete: both complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_rule_moved_into_a_group_and_a_cluster_delete_both_complete() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let (cluster, group) = cluster_with_group(&built).await;
    let plain = format!(
        r#"{{"clusterId":"{cluster}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":71,"critEnabled":false}}"#
    );
    let rules_path = format!("/api/clusters/{cluster}/alert-rules");
    let made = call(&built, Some(Who::Owner), "POST", &rules_path, Some(&plain)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let rule_id = made.json()["id"].as_str().expect("a rule id").to_string();
    run_sql(
        &built,
        "CREATE FUNCTION tl_d1_park() RETURNS trigger LANGUAGE plpgsql AS \
         $f$ BEGIN IF NEW.group_id IS NOT NULL THEN PERFORM pg_sleep(2); END IF; RETURN NEW; END $f$; \
         CREATE TRIGGER tl_d1_park BEFORE UPDATE ON alert_rules \
         FOR EACH ROW EXECUTE FUNCTION tl_d1_park()",
    )
    .await;
    let probe = probe_of(&built, "tl-move-probe").await;
    let deleter = probe_of(&built, "tl-move-cluster-delete").await;
    let update_path = format!("{rules_path}/{rule_id}");
    let update_body = format!(r#"{{"groupId":"{group}"}}"#);
    let update = call(
        &built,
        Some(Who::Owner),
        "PUT",
        &update_path,
        Some(&update_body),
    );
    let delete_sql = format!("DELETE FROM clusters WHERE id = '{cluster}'");
    let cluster_delete = async {
        wait_parked(&probe, "UPDATE alert_rules SET").await;
        deleter.batch_execute(&delete_sql).await
    };
    let (updated, deleted) = futures_util::future::join(update, cluster_delete).await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.text());
    assert!(
        deleted.is_ok(),
        "{:?}",
        deleted.as_ref().err().map(|e| e.to_string())
    );
    assert_eq!(
        deadlocks_of(&probe).await,
        0,
        "the database reported a deadlock"
    );
}

/// A cluster that vanishes between the checks of the route and the lock of the rule transaction (a
/// cluster delete holds the row, uncommitted, while the create waits for its key-share lock) answers
/// the one 404 `0x00050001` of an unknown cluster, the body of a create against a cluster that was
/// already gone; nothing is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cluster_deleted_while_a_rule_waits_for_its_lock_answers_the_unknown_cluster_404() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let (cluster, group) = cluster_with_group(&built).await;
    let probe = probe_of(&built, "tl-missing-probe").await;
    let holder = probe_of(&built, "tl-missing-holder").await;
    let body = rule_body(&cluster, &group);
    let rules_path = format!("/api/clusters/{cluster}/alert-rules");
    // an uncommitted delete of the cluster (and, by the cascade, of its group)
    holder
        .batch_execute(&format!(
            "BEGIN; DELETE FROM clusters WHERE id = '{cluster}'"
        ))
        .await
        .expect("the uncommitted cluster delete");
    let create = call(&built, Some(Who::Owner), "POST", &rules_path, Some(&body));
    let commit = async {
        wait_lock_blocked(&probe, "FOR KEY SHARE").await;
        holder.batch_execute("COMMIT").await.expect("the commit");
    };
    let (rule, ()) = futures_util::future::join(create, commit).await;
    assert_eq!(rule.status, StatusCode::NOT_FOUND, "{}", rule.text());
    assert_eq!(
        code_of(&rule).as_deref(),
        Some("0x00050001"),
        "{}",
        rule.text()
    );
    // the answer of a create against the (now) missing cluster from the start is the same body
    let again = call(&built, Some(Who::Owner), "POST", &rules_path, Some(&body)).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    assert_eq!(rule.text(), again.text());
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT count(*)::text FROM alert_rules WHERE cluster_id = '{cluster}'")
        )
        .await,
        "0"
    );
}

/// The group-moving update of a cluster that vanishes while the update waits for its lock answers the
/// same 404.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cluster_deleted_while_a_rule_move_waits_for_its_lock_answers_the_unknown_cluster_404() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let (cluster, group) = cluster_with_group(&built).await;
    let plain = format!(
        r#"{{"clusterId":"{cluster}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":71,"critEnabled":false}}"#
    );
    let rules_path = format!("/api/clusters/{cluster}/alert-rules");
    let made = call(&built, Some(Who::Owner), "POST", &rules_path, Some(&plain)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let rule_id = made.json()["id"].as_str().expect("a rule id").to_string();
    let probe = probe_of(&built, "tl-missing-move-probe").await;
    let holder = probe_of(&built, "tl-missing-move-holder").await;
    holder
        .batch_execute(&format!(
            "BEGIN; DELETE FROM clusters WHERE id = '{cluster}'"
        ))
        .await
        .expect("the uncommitted cluster delete");
    let update_path = format!("{rules_path}/{rule_id}");
    let update_body = format!(r#"{{"groupId":"{group}"}}"#);
    let update = call(
        &built,
        Some(Who::Owner),
        "PUT",
        &update_path,
        Some(&update_body),
    );
    let commit = async {
        wait_lock_blocked(&probe, "FOR KEY SHARE").await;
        holder.batch_execute("COMMIT").await.expect("the commit");
    };
    let (updated, ()) = futures_util::future::join(update, commit).await;
    assert_eq!(updated.status, StatusCode::NOT_FOUND, "{}", updated.text());
    assert_eq!(
        code_of(&updated).as_deref(),
        Some("0x00050001"),
        "{}",
        updated.text()
    );
}

/// TL finding 5: the 201 body of a rule create is the stored row. The create is parked 1 s in its
/// INSERT (its group and cluster locks held), the group's delete is sent meanwhile and waits for the
/// create's commit; the delete's own detach is parked (its row delete sleeps 2 s, the detach is
/// uncommitted), so the row the database holds the moment the 201 arrives still names the group, and
/// the body says exactly what the row says. After the delete the stored rule is detached, never
/// dangling.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_201_body_of_a_rule_create_is_the_stored_row_while_its_group_is_deleted() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let made = call(&built, Some(Who::Owner), "POST", GROUPS, Some(GROUP_BODY)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let group = made.json()["id"].as_str().expect("a group id").to_string();
    run_sql(
        &built,
        "CREATE FUNCTION tl_d1_park() RETURNS trigger LANGUAGE plpgsql AS \
         $f$ BEGIN PERFORM pg_sleep(1); RETURN NEW; END $f$; \
         CREATE TRIGGER tl_d1_park BEFORE INSERT ON alert_rules \
         FOR EACH ROW EXECUTE FUNCTION tl_d1_park(); \
         CREATE FUNCTION tl_d1_park_group() RETURNS trigger LANGUAGE plpgsql AS \
         $f$ BEGIN PERFORM pg_sleep(2); RETURN OLD; END $f$; \
         CREATE TRIGGER tl_d1_park_group BEFORE DELETE ON alert_rule_groups \
         FOR EACH ROW EXECUTE FUNCTION tl_d1_park_group()",
    )
    .await;
    let probe = probe_of(&built, "tl-body-probe").await;
    let body = RULE_BODY_IN_GROUP.replace("{group}", &group);
    let create = async {
        let rule = call(&built, Some(Who::Owner), "POST", RULES_PATH, Some(&body)).await;
        // read back at once: the delete's detach is parked, uncommitted
        let id = rule.json()["id"].as_str().map(str::to_string);
        let stored = match &id {
            Some(id) => Some(
                scalar(
                    &built,
                    &format!(
                        "SELECT concat_ws('|', cluster_id, metric_key, comparator, \
                         warn_threshold::text, coalesce(group_id::text, 'none')) \
                         FROM alert_rules WHERE id = '{id}'"
                    ),
                )
                .await,
            ),
            None => None,
        };
        (rule, stored)
    };
    let delete_path = format!("{GROUPS}/{group}");
    let delete = async {
        wait_parked(&probe, "INSERT INTO alert_rules").await;
        call(&built, Some(Who::Owner), "DELETE", &delete_path, None).await
    };
    let ((rule, stored), deleted) = futures_util::future::join(create, delete).await;
    assert_eq!(rule.status, StatusCode::CREATED, "{}", rule.text());
    let json = rule.json();
    let from_body = format!(
        "{}|{}|{}|{}|{}",
        json["clusterId"].as_str().unwrap(),
        json["metricKey"].as_str().unwrap(),
        json["comparator"].as_str().unwrap(),
        json["warnThreshold"],
        json["groupId"].as_str().unwrap_or("none")
    );
    assert_eq!(
        stored.as_deref(),
        Some(from_body.as_str()),
        "the body must equal the stored row"
    );
    assert!(
        from_body.ends_with(&group),
        "the row still names the group when the 201 arrives"
    );
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    // afterwards the delete's detach is committed: the stored rule has no group, none dangles
    let id = json["id"].as_str().unwrap();
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM alert_rules WHERE id = '{id}' AND group_id IS NULL"
            )
        )
        .await,
        "1"
    );
}

/// TL finding 4: two concurrent mints over a backlog of more than a hundred expired tokens. The sweep
/// of the first (each row delete parked 20 ms in a planted trigger: about 2 s) is under way when the
/// second mint starts; with `FOR UPDATE SKIP LOCKED` in the sub-select the second sweeps ANOTHER
/// hundred rows instead of waiting for (and colliding with) the rows of the first. Both mints answer
/// 200 and 200 of the 250 rows are gone (without the clause only the first hundred are: 150 remain).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_concurrent_link_mints_over_a_backlog_sweep_different_rows() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(
        &built,
        "INSERT INTO telegram_link_tokens (id, user_id, token, expires_at) \
         SELECT gen_random_uuid(), '{owner_user_id}', 'old-' || g, NOW() - interval '2 days' \
         FROM generate_series(1, 250) g; \
         CREATE FUNCTION tl_d1_park_sweep() RETURNS trigger LANGUAGE plpgsql AS \
         $f$ BEGIN PERFORM pg_sleep(0.02); RETURN OLD; END $f$; \
         CREATE TRIGGER tl_d1_park_sweep BEFORE DELETE ON telegram_link_tokens \
         FOR EACH ROW EXECUTE FUNCTION tl_d1_park_sweep()",
    )
    .await;
    let probe = probe_of(&built, "tl-mint-probe").await;
    let first = call(&built, Some(Who::Owner), "POST", TELEGRAM_LINK_PATH, None);
    let second = async {
        // (S-RAW-12: the typed statement spells the table as the diesel builder does, quoted)
        wait_parked(&probe, "DELETE FROM \"telegram_link_tokens\"").await;
        call(&built, Some(Who::Owner), "POST", TELEGRAM_LINK_PATH, None).await
    };
    let (first, second) = futures_util::future::join(first, second).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    assert_eq!(second.status, StatusCode::OK, "{}", second.text());
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM telegram_link_tokens WHERE token LIKE 'old-%'"
        )
        .await,
        "50",
        "each of the two sweeps took its own hundred rows"
    );
}

/// The order of the text (behaviour: the tests above): in the rule create and in the rule update the
/// cluster row is locked before the group row and the write, and the sweep skips locked rows.
#[test]
fn the_cluster_row_is_locked_before_the_group_row_in_both_rule_writes() {
    let source = crate::source_corpus::MAIN;
    for name in ["create_alert_rule", "update_alert_rule"] {
        let start = source
            .find(&format!("\nasync fn {name}("))
            .unwrap_or_else(|| panic!("no `async fn {name}`"));
        let rest = &source[start + 1..];
        let body = &rest[..rest[1..].find("\n}\n").map(|n| n + 4).unwrap_or(rest.len())];
        let begin = body
            .find(".begin()")
            .unwrap_or_else(|| panic!("{name}: no transaction"));
        let cluster = body
            .find("lock_alert_rule_cluster(")
            .unwrap_or_else(|| panic!("{name}: the cluster is not locked"));
        let group = body
            .find("lock_alert_rule_group(")
            .unwrap_or_else(|| panic!("{name}: the group is not locked"));
        assert!(begin < cluster && cluster < group, "{name}");
    }
    let start = source
        .find("\nasync fn lock_alert_rule_cluster(")
        .expect("the cluster lock");
    assert!(
        source[start..start + 600].contains("FROM clusters WHERE id = $1 FOR KEY SHARE"),
        "the cluster lock is a key-share lock of the cluster row"
    );
    // (VEZHA-29 S-RAW-12: the sweep of the link tokens is the adapter's `sweep_query!`, the same statement in the typed DSL)
    let adapter: &str = &include_str!("../../../vezha-adapter-postgres/src/personal_channels.rs")
        .replace("\r\n", "\n");
    assert!(
        adapter.contains(
            ".limit($limit)\n            .for_update()\n            .skip_locked();\n        diesel::delete(links::table.filter(links::id.eq_any(old)))"
        ),
        "the sweep of the link tokens skips rows another sweep holds"
    );
}

/// VEZHA-33 integration 4 (item 1, the handler the TL notes left with the opposite order): the group
/// DELETE route against the cluster DELETE route, twenty forced rounds. Each round has a cluster of
/// its own with one group and one rule in it; a planted trigger parks the detach of the rule (`UPDATE
/// alert_rules`, the statement that comes right after the group lock) for 60 ms, and the cluster's
/// delete route is sent 0 to 57 ms later. With the group locked first the cluster delete (cluster
/// row exclusive, then its cascade needing the group row) and the audit insert of the group delete
/// (needing the cluster row) formed a cycle that the database broke after a second; with the cluster
/// locked first the cluster delete waits for the group delete's commit. Whichever wins: the cluster
/// delete answers 204, the group delete 204 or, when the cluster (and with it the group) was already
/// gone: the 404 `0x0005001D` (group read) or, when it vanished between the group read and the access
/// check (a gone cluster gives the caller no rank), the 403 `0x0005001E`; the database counts no
/// deadlock; nothing is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn twenty_forced_rounds_of_a_group_delete_against_its_clusters_delete_never_deadlock() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(
        &built,
        "CREATE FUNCTION int4_park() RETURNS trigger LANGUAGE plpgsql AS \
         $f$ BEGIN PERFORM pg_sleep(0.06); RETURN NEW; END $f$; \
         CREATE TRIGGER int4_park BEFORE UPDATE ON alert_rules \
         FOR EACH ROW EXECUTE FUNCTION int4_park()",
    )
    .await;
    let probe = probe_of(&built, "int4-rounds-probe").await;
    let (mut group_deleted, mut group_gone) = (0, 0);
    for round in 0..20u64 {
        let (cluster, group) = cluster_with_group(&built).await;
        let rules_path = format!("/api/clusters/{cluster}/alert-rules");
        let made = call(
            &built,
            Some(Who::Owner),
            "POST",
            &rules_path,
            Some(&rule_body(&cluster, &group)),
        )
        .await;
        assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
        let group_path = format!("/api/clusters/{cluster}/alert-rule-groups/{group}");
        let cluster_path = format!("/api/clusters/{cluster}");
        let group_delete = call(&built, Some(Who::Owner), "DELETE", &group_path, None);
        let cluster_delete = async {
            tokio::time::sleep(Duration::from_millis(round * 3)).await;
            call(&built, Some(Who::Owner), "DELETE", &cluster_path, None).await
        };
        let (group_answer, cluster_answer) =
            futures_util::future::join(group_delete, cluster_delete).await;
        assert_eq!(
            cluster_answer.status,
            StatusCode::NO_CONTENT,
            "round {round}: {}",
            cluster_answer.text()
        );
        match group_answer.status {
            StatusCode::NO_CONTENT => group_deleted += 1,
            StatusCode::NOT_FOUND => {
                group_gone += 1;
                assert_eq!(
                    code_of(&group_answer).as_deref(),
                    Some("0x0005001D"),
                    "{}",
                    group_answer.text()
                );
            }
            // The cluster delete committed first, so the caller is no longer a member of the
            // (gone) cluster when the group delete checks access: the one 403 of an unauthorised
            // caller. A slow runner reaches this order; it is a lost race, not a deadlock.
            StatusCode::FORBIDDEN => {
                group_gone += 1;
                assert_eq!(
                    code_of(&group_answer).as_deref(),
                    Some("0x0005001E"),
                    "{}",
                    group_answer.text()
                );
            }
            other => panic!("round {round}: {other}: {}", group_answer.text()),
        }
        assert_eq!(
            scalar(
                &built,
                &format!(
                    "SELECT (SELECT count(*) FROM clusters WHERE id = '{cluster}') \
                     || '/' || (SELECT count(*) FROM alert_rule_groups WHERE id = '{group}') \
                     || '/' || (SELECT count(*) FROM alert_rules WHERE cluster_id = '{cluster}')"
                )
            )
            .await,
            "0/0/0",
            "round {round}: the cluster, its group or its rule is still there"
        );
    }
    assert_eq!(group_deleted + group_gone, 20);
    assert_eq!(
        deadlocks_of(&probe).await,
        0,
        "the database reported a deadlock"
    );
}

/// Source order of the group delete: the cluster row is locked `FOR KEY SHARE` right after `begin`,
/// before the group row is locked `FOR UPDATE`, before the detach and the audited delete.
#[test]
fn the_group_delete_locks_the_cluster_row_before_the_group_row() {
    let source = crate::source_corpus::MAIN;
    let start = source
        .find("\nasync fn delete_alert_rule_group(")
        .expect("the group delete handler");
    let rest = &source[start + 1..];
    let body = &rest[..rest[1..].find("\n}\n").map(|n| n + 4).unwrap_or(rest.len())];
    let position = |needle: &str| {
        body.find(needle)
            .unwrap_or_else(|| panic!("delete_alert_rule_group: no `{needle}`"))
    };
    let begin = position(".begin()");
    let cluster = position("SELECT 1 FROM clusters WHERE id = $1 FOR KEY SHARE");
    let group = position("SELECT id FROM alert_rule_groups WHERE id = $1 FOR UPDATE");
    let detach = position("UPDATE alert_rules SET group_id = NULL");
    let delete = position("DELETE_ALERT_RULE_GROUP_SQL");
    let commit = position(".commit()");
    assert!(
        begin < cluster && cluster < group && group < detach && detach < delete && delete < commit,
        "the order is begin, cluster key share, group for update, detach, audited delete, commit"
    );
}
