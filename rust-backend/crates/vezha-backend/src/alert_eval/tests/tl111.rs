//! VEZHA-111 TL: one incident whose metadata is not JSON does not stop the auto-resolve of the
//! others (a defect found by QA of VEZHA-110 and 111, fixed here because it defeated this ticket's
//! goal: a group incident closing by its own cooldown).
//!
//! `metadata_json` is TEXT and an incident made through the API can carry any text. The resolve
//! query used to cast it with a bare `::JSONB`, which fails the whole query on text that is not
//! JSON, so nothing of that server was resolved. The cast is guarded now; the unreadable row is an
//! orphan (`ORPHAN_GRACE_SECS`, 300 s, whatever any verdict says). No test sleeps: ages are set
//! with an `UPDATE` of `started_at`. A child module of the evaluator tests.

use super::dev111::{MARGIN_SECS, age_all, fire_groups, group_of_two, resolve_with};
use super::*;

/// Text that is not JSON (or not a JSON object), as an API caller could store it.
const UNREADABLE: [&str; 6] = ["not json", "{", "", "<xml/>", r#"{"rule_id":"#, "'; --"];

async fn insert_incident(w: &World, metadata: &str, age_secs: i32) {
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global,
                                    started_at, metadata_json)
             VALUES ($1, $2, $3, 't', 'MetricAlert', 'Warning', false,
                     NOW() - make_interval(secs => $4), $5)",
            &[
                &Uuid::new_v4(),
                &w.id("cluster_id"),
                &w.id("server_id"),
                &f64::from(age_secs),
                &metadata,
            ],
        )
        .await
        .unwrap();
}

async fn closed(w: &World) -> i64 {
    w.count("SELECT count(*) FROM incidents WHERE ended_at IS NOT NULL")
        .await
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn unreadable_metadata_among_good_incidents_blocks_neither_a_rule_nor_a_group_incident() {
    // A group incident past its 600 s window with a clear rule, a rule incident an hour old with
    // its rule clear, and six rows of text that is not JSON, an hour old: before, the resolve
    // query failed and NONE of the eight closed.
    let w = world().await;
    let (_, rules) = group_of_two(&w, 600).await;
    fire_groups(&w, &rules).await;
    age_all(&w, 600 + MARGIN_SECS).await;
    let disk = w
        .rule("disk.used_pct", "Above", Some(80), None, 300, None)
        .await;
    insert_incident(
        &w,
        &format!(r#"{{"rule_id":"{}","dim_hash":"default"}}"#, disk.id),
        3600,
    )
    .await;
    for text in UNREADABLE {
        insert_incident(&w, text, 3600).await;
    }
    assert_eq!(closed(&w).await, 0);

    // the group is clear on its second rule; the disk rule is clear
    resolve_with(&w, &[(&rules[0], true), (&rules[1], false), (&disk, false)]).await;

    assert_eq!(
        closed(&w).await,
        2 + UNREADABLE.len() as i64,
        "the group incident, the rule incident and every unreadable orphan are closed"
    );
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE ended_at IS NULL")
            .await,
        0
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_unreadable_row_is_an_orphan_and_does_not_disturb_the_windows_of_the_others() {
    // The bad row follows the orphan rule (300 s, whatever any verdict says): 20 s inside the
    // grace it stays, 20 s past it it closes. A group incident of a 600 s group that is 400 s old
    // is still inside ITS window with a clear rule (a bad row next to it lends no 300 s to it),
    // and a group still breaching stays open. A rule incident 20 s inside its own window stays.
    let w = world().await;
    let (_, rules) = group_of_two(&w, 600).await;
    fire_groups(&w, &rules).await;
    age_all(&w, 400).await;
    let disk = w
        .rule("disk.used_pct", "Above", Some(80), None, 300, None)
        .await;
    insert_incident(
        &w,
        &format!(r#"{{"rule_id":"{}","dim_hash":"default"}}"#, disk.id),
        300 - MARGIN_SECS,
    )
    .await;
    insert_incident(&w, "not json", 300 - MARGIN_SECS).await;
    insert_incident(&w, "{", 300 + MARGIN_SECS).await;

    resolve_with(&w, &[(&rules[0], true), (&rules[1], false), (&disk, false)]).await;

    // only the orphan past the grace closed
    assert_eq!(closed(&w).await, 1);
    assert_eq!(
        w.count(
            "SELECT count(*) FROM incidents WHERE ended_at IS NOT NULL AND metadata_json = '{'"
        )
        .await,
        1,
        "the unreadable row past 300 s is the one that closed"
    );

    // 20 s past the group's 600 s window and the rule's 300 s one: they follow their own rules
    age_all(&w, 600 + MARGIN_SECS).await;
    resolve_with(&w, &[(&rules[0], true), (&rules[1], true), (&disk, false)]).await;
    // the group still breaches (stays open); the rule incident and the unreadable row close
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE ended_at IS NULL")
            .await,
        1,
        "only the group incident, whose rules still breach, is open"
    );
}

#[test]
fn the_resolve_query_casts_the_metadata_only_when_it_is_valid_json() {
    // plain guard: the cast of `metadata_json` in the evaluator is behind `pg_input_is_valid`
    // (the database tests above prove the behaviour; this one names the one line a refactor must
    // keep, in a build with no database)
    let source = include_str!("../../alert_eval.rs");
    let production = source
        .split("#[cfg(test)]")
        .next()
        .expect("the production part of the evaluator");
    assert!(
        production.contains("pg_input_is_valid(i.metadata_json, 'jsonb')"),
        "the resolve query must guard the JSONB cast"
    );
    assert!(
        !production.contains("i.metadata_json::JSONB ->>"),
        "a bare cast of `i.metadata_json` is back: one unreadable row would stop the auto-resolve of its server"
    );
}
