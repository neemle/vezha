//! VEZHA-33 wave A, slice D1, QA-fix batch: findings 1 and 2 of the D1 QA. Finding 1: no rule is ever
//! committed with the id of a group that a delete has finished with (a row lock on the group in the
//! rule write, taken FOR UPDATE by the delete before it detaches the rules). Finding 2: the rule
//! update and the group create / update give their pooled connection back before the NATS
//! announcement (a stalled NATS does not starve the pool). Nothing here asserts an equality or a
//! delta on a process-global counter.

use std::time::Duration;

use super::d33_d1::call_on;
use super::*;

const GROUPS: &str = "/api/clusters/{cluster_id}/alert-rule-groups";
const RULES_PATH: &str = "/api/clusters/{cluster_id}/alert-rules";
const RULE_BODY_IN_GROUP: &str = r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":71,"critEnabled":false,"groupId":"{group}"}"#;
const RULE_BODY_PLAIN: &str = r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":71,"critEnabled":false}"#;

/// Rules whose `group_id` names a group that does not exist.
const DANGLING_RULES: &str = "SELECT count(*)::text FROM alert_rules r WHERE r.group_id IS NOT NULL \
     AND NOT EXISTS (SELECT 1 FROM alert_rule_groups g WHERE g.id = r.group_id)";

/// The text of the function `name` of `main.rs`, from its `async fn` line to the next top-level item.
fn function_body(source: &str, name: &str) -> String {
    let start = source
        .find(&format!("\nasync fn {name}("))
        .unwrap_or_else(|| panic!("no `async fn {name}`"));
    let rest = &source[start + 1..];
    let end = rest[1..].find("\n}\n").map(|n| n + 4).unwrap_or(rest.len());
    rest[..end].to_string()
}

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

async fn made_group(built: &Built) -> String {
    let made = call(built, Some(Who::Owner), "POST", GROUPS, Some(GROUP_BODY)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    made.json()["id"].as_str().expect("a group id").to_string()
}

async fn made_rule(built: &Built, body: &str) -> String {
    let made = call(built, Some(Who::Owner), "POST", RULES_PATH, Some(body)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    made.json()["id"].as_str().expect("a rule id").to_string()
}

async fn probe_of(built: &Built, name: &str) -> tokio_postgres::Client {
    connect_postgres(built.app.db.as_ref().expect("a database").url(), name)
        .await
        .expect("a probe")
}

/// Twenty rounds of a rule create naming a group against the delete of that group, the two requests
/// joined, the rule's INSERT parked for 60 ms in a planted trigger (the window that left a dangling
/// rule in 19 of 20 rounds before the fix) and the delete sent 0 to 57 ms later. Whichever of the two
/// wins, no rule names a missing group: the create is refused (400 `0x00050023`) when the delete
/// committed first, and otherwise the delete detaches the new rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn twenty_forced_rounds_of_a_rule_create_against_its_groups_delete_leave_no_dangling_rule() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(
        &built,
        "CREATE FUNCTION qa_d1_park() RETURNS trigger LANGUAGE plpgsql AS \
         $f$ BEGIN PERFORM pg_sleep(0.06); RETURN NEW; END $f$; \
         CREATE TRIGGER qa_d1_park BEFORE INSERT ON alert_rules \
         FOR EACH ROW EXECUTE FUNCTION qa_d1_park()",
    )
    .await;
    let (mut created, mut refused) = (0, 0);
    for round in 0..20u64 {
        let group = made_group(&built).await;
        let body = RULE_BODY_IN_GROUP.replace("{group}", &group);
        let delete_path = format!("{GROUPS}/{group}");
        let create = call(&built, Some(Who::Owner), "POST", RULES_PATH, Some(&body));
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
            StatusCode::BAD_REQUEST => {
                refused += 1;
                assert_eq!(
                    code_of(&rule).as_deref(),
                    Some("0x00050023"),
                    "{}",
                    rule.text()
                );
            }
            other => panic!("round {round}: {other}: {}", rule.text()),
        }
        assert_eq!(
            scalar(&built, DANGLING_RULES).await,
            "0",
            "round {round}: a rule names the group that was just deleted"
        );
    }
    assert_eq!(created + refused, 20);
}

/// A rule UPDATE that moves the rule into a group (its UPDATE parked 1.5 s in a planted trigger) while
/// that group is deleted: the delete waits for the update's commit and detaches the rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_rule_moved_into_a_group_while_the_group_is_deleted_is_detached_not_left_dangling() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let rule_id = made_rule(&built, RULE_BODY_PLAIN).await;
    let group = made_group(&built).await;
    run_sql(
        &built,
        "CREATE FUNCTION qa_d1_park() RETURNS trigger LANGUAGE plpgsql AS \
         $f$ BEGIN IF NEW.group_id IS NOT NULL THEN PERFORM pg_sleep(1.5); END IF; RETURN NEW; END $f$; \
         CREATE TRIGGER qa_d1_park BEFORE UPDATE ON alert_rules \
         FOR EACH ROW EXECUTE FUNCTION qa_d1_park()",
    )
    .await;
    let probe = probe_of(&built, "qa-park-probe-update").await;
    let rule_path = format!("{RULES_PATH}/{rule_id}");
    let body = format!(r#"{{"groupId":"{group}"}}"#);
    let update = call(&built, Some(Who::Owner), "PUT", &rule_path, Some(&body));
    let delete_path = format!("{GROUPS}/{group}");
    let delete = async {
        wait_parked(&probe, "UPDATE alert_rules SET").await;
        call(&built, Some(Who::Owner), "DELETE", &delete_path, None).await
    };
    let (updated, deleted) = futures_util::future::join(update, delete).await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.text());
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    assert_eq!(scalar(&built, DANGLING_RULES).await, "0");
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM alert_rules WHERE id = '{rule_id}' AND group_id IS NULL"
            )
        )
        .await,
        "1"
    );
}

/// An edit that re-sends the group the rule already stores (the edit form does) while the group's
/// delete is in flight: the delete has detached the rule (not yet committed, its delete of the group
/// parked 1 s in a planted trigger), the edit's UPDATE waits for the rule's row and must NOT write the
/// old group id back when it gets it (`group_id = group_id` keeps what the row holds then).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_edit_that_resends_the_stored_group_does_not_undo_the_detach_of_a_concurrent_delete() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let group = made_group(&built).await;
    let rule_id = made_rule(&built, &RULE_BODY_IN_GROUP.replace("{group}", &group)).await;
    run_sql(
        &built,
        "CREATE FUNCTION qa_d1_park() RETURNS trigger LANGUAGE plpgsql AS \
         $f$ BEGIN PERFORM pg_sleep(1); RETURN OLD; END $f$; \
         CREATE TRIGGER qa_d1_park BEFORE DELETE ON alert_rule_groups \
         FOR EACH ROW EXECUTE FUNCTION qa_d1_park()",
    )
    .await;
    let probe = probe_of(&built, "qa-park-probe-resend").await;
    let delete_path = format!("{GROUPS}/{group}");
    let delete = call(&built, Some(Who::Owner), "DELETE", &delete_path, None);
    let rule_path = format!("{RULES_PATH}/{rule_id}");
    let edit_body = format!(r#"{{"groupId":"{group}","cooldownSeconds":123}}"#);
    let edit = async {
        wait_parked(&probe, "DELETE FROM alert_rule_groups").await;
        call(
            &built,
            Some(Who::Owner),
            "PUT",
            &rule_path,
            Some(&edit_body),
        )
        .await
    };
    let (deleted, edited) = futures_util::future::join(delete, edit).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    assert_eq!(edited.status, StatusCode::OK, "{}", edited.text());
    assert_eq!(scalar(&built, DANGLING_RULES).await, "0");
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT cooldown_seconds::text || '/' || coalesce(group_id::text, 'none') \
                 FROM alert_rules WHERE id = '{rule_id}'"
            )
        )
        .await,
        "123/none",
        "the edit's other field is written and the rule stays detached"
    );
}

/// A rule update that re-sends the group the rule stores, with nothing concurrent, still answers 200
/// and keeps the group (the edit form's request; the `group_id = group_id` write is a no-op).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_edit_that_resends_the_stored_group_keeps_it() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let group = made_group(&built).await;
    let rule_id = made_rule(&built, &RULE_BODY_IN_GROUP.replace("{group}", &group)).await;
    let body = format!(r#"{{"groupId":"{group}","cooldownSeconds":77}}"#);
    let edited = call(
        &built,
        Some(Who::Owner),
        "PUT",
        &format!("{RULES_PATH}/{rule_id}"),
        Some(&body),
    )
    .await;
    assert_eq!(edited.status, StatusCode::OK, "{}", edited.text());
    assert_eq!(edited.json()["groupId"].as_str(), Some(group.as_str()));
    assert_eq!(edited.json()["cooldownSeconds"], 77);
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT group_id::text FROM alert_rules WHERE id = '{rule_id}'")
        )
        .await,
        group
    );
}

/// A NATS server that accepts connections, answers the handshake and then never reads again: the
/// client's queue fills and a publish waits (the bound of the announcement is 2 s).
async fn black_hole_nats() -> (String, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a listener");
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let info = format!(
                "INFO {{\"server_id\":\"HOLE\",\"version\":\"2.10.20\",\"proto\":1,\
                 \"host\":\"127.0.0.1\",\"port\":{port},\"headers\":true,\"max_payload\":1048576}}\r\n"
            );
            if stream.write_all(info.as_bytes()).await.is_err() {
                continue;
            }
            // CONNECT and PING arrive together: answer the PING, then never read again
            let mut seen = Vec::new();
            let mut chunk = [0u8; 1024];
            while !seen.windows(4).any(|w| w == b"PING") {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => seen.extend_from_slice(&chunk[..n]),
                }
            }
            let _ = stream.write_all(b"PONG\r\n").await;
            held.push(stream);
        }
    });
    (format!("nats://127.0.0.1:{port}"), server)
}

/// An instance on the database of `built` whose NATS connection is stalled: its publishes wait.
async fn app_with_stalled_nats(
    built: &Built,
) -> (crate::http_harness::TestApp, tokio::task::JoinHandle<()>) {
    let (url, server) = black_hole_nats().await;
    let db_url = built.app.db.as_ref().expect("a database").url().to_string();
    let app = crate::http_harness::TestApp::builder()
        .database_url_of(&db_url)
        .config_value("NATS_URL", &url)
        .config_value("STATE_CHANGE_RATE_PER_MIN", "1000000")
        .build()
        .await;
    let nats = app
        .state
        .nats()
        .expect("the instance connected to the stalled server");
    // fill the client's queue until a publish has to wait (VEZHA-36 O1b: through the bus the announcements go through)
    let payload = bytes::Bytes::from(vec![b'x'; 512 * 1024]);
    let flood = vezha_application::Subject::new("qa.flood").unwrap();
    let mut stalled = false;
    for _ in 0..20_000 {
        let publish = nats.publish(&flood, payload.clone());
        if tokio::time::timeout(Duration::from_millis(150), publish)
            .await
            .is_err()
        {
            stalled = true;
            break;
        }
    }
    assert!(
        stalled,
        "the NATS client never stalled: the test would prove nothing"
    );
    (app, server)
}

/// Finding 2 (starvation). With the NATS publish stalled (every announcement waits its 2 s bound) and
/// more writers than the pool has places, a rule update, a group create and a group update each give
/// their connection back BEFORE they announce: while they all sit in the announcement the pool is idle
/// and another request is answered at once. Before the fix the writers held their connections for the
/// whole bound, the pool was empty and the other request waited for one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn writers_stalled_in_the_nats_announcement_hold_no_pooled_connection() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let rule_id = made_rule(&built, RULE_BODY_PLAIN).await;
    let group = made_group(&built).await;
    let (app, server) = app_with_stalled_nats(&built).await;
    let pool = &app.state.business_db;
    let writers = pool.stats().max_size + 3;

    let rule_path = format!("{RULES_PATH}/{rule_id}");
    let group_path = format!("{GROUPS}/{group}");
    let probe_db = probe_of(&built, "qa-fix-stall-probe").await;
    for (name, method, path, expected, action) in [
        (
            "rule update",
            "PUT",
            rule_path.as_str(),
            StatusCode::OK,
            "UpdateAlertRule",
        ),
        (
            "group create",
            "POST",
            GROUPS,
            StatusCode::CREATED,
            "CreateAlertRuleGroup",
        ),
        (
            "group update",
            "PUT",
            group_path.as_str(),
            StatusCode::OK,
            "UpdateAlertRuleGroup",
        ),
    ] {
        // Every write is ONE transaction that also writes its audit row (VEZHA-106): once `writers`
        // more audit rows of this action are committed, every writer is past its database work, has
        // given its connection back and sits in the announcement (2 s bound, the NATS client is
        // stalled). That, not a fixed sleep, is the moment the probe is sent at.
        let audit_rows = || async {
            let rows: i64 = probe_db
                .query_one(
                    "SELECT count(*) FROM audit_log WHERE action = $1",
                    &[&action],
                )
                .await
                .expect("the audit count")
                .get(0);
            rows
        };
        let audit_before = audit_rows().await;
        let started = std::time::Instant::now();
        let all_writers = futures_util::future::join_all((0..writers).map(|n| {
            let body = match name {
                "rule update" => format!(r#"{{"cooldownSeconds":{}}}"#, 100 + n),
                "group create" => GROUP_BODY.to_string(),
                _ => format!(r#"{{"name":"renamed {n}"}}"#),
            };
            let (app, built) = (&app, &built);
            async move { call_on(app, built, Who::Owner, method, path, Some(&body)).await }
        }));
        let checker = async {
            // wait (bounded) until every writer has committed
            let waiting = std::time::Instant::now();
            while audit_rows().await < audit_before + writers as i64 {
                assert!(
                    waiting.elapsed() < Duration::from_secs(60),
                    "{name}: the writers never finished their database work"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // The writers' guards are dropped right after their commits; give the last ones a moment
            // (bounded below the 2 s of the announcement: a writer that still holds its connection
            // after this is holding it through the announcement, the defect of finding 2).
            let settling = std::time::Instant::now();
            let mut parked = pool.stats();
            while parked.in_use != 0 && settling.elapsed() < Duration::from_millis(1500) {
                tokio::time::sleep(Duration::from_millis(5)).await;
                parked = pool.stats();
            }
            let asked = std::time::Instant::now();
            let probe = call_on(&app, &built, Who::Owner, "GET", RULES_PATH, None).await;
            (probe.status, asked.elapsed(), parked, pool.stats())
        };
        let (answers, (probe_status, took, parked, after)) =
            futures_util::future::join(all_writers, checker).await;
        for answer in &answers {
            assert_eq!(answer.status, expected, "{name}: {}", answer.text());
        }
        assert!(
            started.elapsed() >= Duration::from_millis(1800),
            "{name}: the announcements were not stalled ({:?}): the test proves nothing",
            started.elapsed()
        );
        // the property: parked writers hold no pooled connection
        assert_eq!(
            parked.in_use, 0,
            "{name}: a writer holds a connection while it announces ({parked:?})"
        );
        assert_eq!(probe_status, StatusCode::OK, "{name}");
        // generous: well under the pool's own 5 s acquire timeout, far above a probe on a busy runner
        assert!(
            took < Duration::from_secs(4),
            "{name}: another request waited {took:?} for a connection while the writers were in the announcement ({after:?})"
        );
        assert_eq!(
            after.in_use, 0,
            "{name}: a writer holds a connection while it announces ({after:?})"
        );
    }
    server.abort();
}

/// The three routes give the connection back after their last read-back and before the NATS
/// announcement (the order of the text; the behaviour is the stalled-NATS test above).
#[test]
fn the_rule_update_and_the_group_create_and_update_give_the_connection_back_before_announcing() {
    let source = crate::source_corpus::MAIN;
    for (name, last_read) in [
        ("update_alert_rule", "load_updated_alert_rule_row("),
        (
            "create_alert_rule_group",
            "load_alert_rule_group_rules(client, id)",
        ),
        (
            "update_alert_rule_group",
            "load_alert_rule_group_rules(client, group_id)",
        ),
    ] {
        let body = function_body(source, name);
        let read = body
            .find(last_read)
            .unwrap_or_else(|| panic!("{name}: no `{last_read}`"));
        let give_back = body
            .find("drop(_pool_guard);")
            .unwrap_or_else(|| panic!("{name}: the connection is never given back"));
        let announce = body
            .find("alert_eval::announce_rules_changed(")
            .unwrap_or_else(|| panic!("{name}: no announcement"));
        assert!(
            read < give_back && give_back < announce,
            "{name}: read-back {read}, give back {give_back}, announce {announce}"
        );
        assert_eq!(body.matches("announce_rules_changed(").count(), 1, "{name}");
    }
}

/// VEZHA-33 wave A follow-up: the rule update and the group create read the row they answer with
/// back INSIDE their transaction, before the commit (the order of the text; behaviour: the two
/// deferred-trigger tests below).
#[test]
fn the_rule_update_and_the_group_create_read_their_row_back_before_the_commit() {
    let source = crate::source_corpus::MAIN;
    for (name, read_back) in [
        ("update_alert_rule", "load_updated_alert_rule_row(&*tx"),
        ("create_alert_rule_group", "failed to load created group"),
    ] {
        let body = function_body(source, name);
        let begin = body
            .find(".begin()")
            .unwrap_or_else(|| panic!("{name}: no transaction"));
        let read = body
            .find(read_back)
            .unwrap_or_else(|| panic!("{name}: no `{read_back}`"));
        let commit = body
            .find("tx.commit()")
            .unwrap_or_else(|| panic!("{name}: no commit"));
        assert!(
            begin < read && read < commit,
            "{name}: begin {begin}, read-back {read}, commit {commit}"
        );
        assert_eq!(body.matches("tx.commit()").count(), 1, "{name}");
    }
}

/// A row that is gone the moment its write commits (here: a DEFERRED constraint trigger that deletes it
/// when the transaction commits, the way a cluster delete that waited for the commit cascades it away
/// at once) must not turn a committed update into a 500: the answer is built from the row the write
/// left, read inside the transaction. Before the follow-up the read-back came after the commit and
/// answered 500 `0x00FF0002` "failed to load updated alert rule".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_rule_that_is_gone_at_its_updates_commit_still_answers_the_update() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let rule_id = made_rule(&built, RULE_BODY_PLAIN).await;
    run_sql(
        &built,
        "CREATE FUNCTION fu_gone_rule() RETURNS trigger LANGUAGE plpgsql AS \
         $f$ BEGIN DELETE FROM alert_rules WHERE id = NEW.id; RETURN NULL; END $f$; \
         CREATE CONSTRAINT TRIGGER fu_gone_rule AFTER UPDATE ON alert_rules \
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fu_gone_rule()",
    )
    .await;
    let edited = call(
        &built,
        Some(Who::Owner),
        "PUT",
        &format!("{RULES_PATH}/{rule_id}"),
        Some(r#"{"cooldownSeconds":77}"#),
    )
    .await;
    assert_eq!(edited.status, StatusCode::OK, "{}", edited.text());
    assert_eq!(edited.json()["id"].as_str(), Some(rule_id.as_str()));
    assert_eq!(edited.json()["cooldownSeconds"], 77);
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT count(*)::text FROM alert_rules WHERE id = '{rule_id}'")
        )
        .await,
        "0",
        "the trigger did not delete the rule at the commit: the test proves nothing"
    );
}

/// The same for the group create (a cluster delete that waited for the insert cascades the new
/// group away as soon as the create commits): 201 with the group the insert wrote, not 500
/// `0x00FF0002` "failed to load created group".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_that_is_gone_at_its_creates_commit_still_answers_the_create() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(
        &built,
        "CREATE FUNCTION fu_gone_group() RETURNS trigger LANGUAGE plpgsql AS \
         $f$ BEGIN DELETE FROM alert_rule_groups WHERE id = NEW.id; RETURN NULL; END $f$; \
         CREATE CONSTRAINT TRIGGER fu_gone_group AFTER INSERT ON alert_rule_groups \
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fu_gone_group()",
    )
    .await;
    let made = call(&built, Some(Who::Owner), "POST", GROUPS, Some(GROUP_BODY)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let group = made.json()["id"].as_str().expect("a group id").to_string();
    assert_eq!(made.json()["rules"], serde_json::json!([]));
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT count(*)::text FROM alert_rule_groups WHERE id = '{group}'")
        )
        .await,
        "0",
        "the trigger did not delete the group at the commit: the test proves nothing"
    );
}

/// The group row is locked in the delete BEFORE the rules are detached, and the rule writes lock it
/// inside their transaction before the write (the order of the text; behaviour: the tests above).
#[test]
fn the_group_row_is_locked_before_the_detach_and_before_the_rule_write() {
    let source = crate::source_corpus::MAIN;
    let body = function_body(source, "delete_alert_rule_group");
    let lock = body
        .find("FROM alert_rule_groups WHERE id = $1 FOR UPDATE")
        .expect("the delete locks the group row");
    let detach = body
        .find("UPDATE alert_rules SET group_id = NULL")
        .expect("the delete detaches the rules");
    assert!(
        body.find(".begin()").unwrap() < lock && lock < detach,
        "the lock comes after `begin` and before the detach"
    );
    for (name, write) in [
        ("create_alert_rule", "CREATE_ALERT_RULE_SQL,"),
        ("update_alert_rule", "tx.execute(&sql, &param_refs)"),
    ] {
        let body = function_body(source, name);
        let begin = body
            .find(".begin()")
            .unwrap_or_else(|| panic!("{name}: no transaction"));
        let lock = body
            .find("lock_alert_rule_group(")
            .unwrap_or_else(|| panic!("{name}: the group is not locked"));
        let write = body
            .find(write)
            .unwrap_or_else(|| panic!("{name}: no `{write}`"));
        let commit = body
            .find("tx.commit()")
            .unwrap_or_else(|| panic!("{name}: no commit"));
        assert!(begin < lock && lock < write && write < commit, "{name}");
    }
    assert!(
        function_body(source, "lock_alert_rule_group").contains("FOR KEY SHARE"),
        "a rename of the group must not wait for the lock"
    );
}
