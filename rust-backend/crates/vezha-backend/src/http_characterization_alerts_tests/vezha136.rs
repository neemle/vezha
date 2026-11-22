//! VEZHA-136: the three assertions the TL review of suite 4 (VEZHA-47) found too loose (an
//! independent mutation spot check survived each of them). Every test here runs on the database
//! tier (the real router, real SQL):
//!
//! * the Telegram link route's RESPONSE `expiresAt` is within `[now + 14m50s, now + 15m]` (the
//!   snapshots normalise it to `<ts>`; the other test only read the stored expiry);
//! * the audit row an acknowledge writes is read back: action, actor type and id, cluster,
//!   `resource_type`, `resource_id` and `ip` (the other tests only counted rows of the action);
//! * a two-character Windows-style watch path (`C:`) is not an absolute path: refused with
//!   `0x000D0043` by create and update, nothing reaches the agent or the audit log (the drive
//!   ROOT cases, `C:\` and the like, answer `0x000D0048`: see
//!   `the_integrity_proxies_refuse_the_root_of_a_windows_drive_and_publish_nothing`).

use axum::http::StatusCode;

use super::{
    Env, SUITE, TestDirs, TestRequest, Who, assert_clean_environment, build_database_app, call,
    refuse_integrity_bodies_and_publish_nothing, scalar, token_spec, world_id,
};

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_telegram_link_response_expires_in_fifteen_minutes() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let link = call(
        &built,
        Some(Who::Viewer),
        "POST",
        super::TELEGRAM_LINK,
        None,
    )
    .await;
    let after = crate::datetime::now();
    assert_eq!(link.status, StatusCode::OK, "{}", link.text());
    let body = link.json();
    let expires_at = body["expiresAt"].as_str().expect("an expiresAt");
    let expires = crate::datetime::parse_rfc3339(expires_at)
        .unwrap_or_else(|| panic!("expiresAt is RFC 3339: {expires_at}"));
    // [now + 14m50s, now + 15m], with `now` read after the answer arrived (a call that takes
    // more than ten seconds fails the lower bound, as the database check of the poller test)
    let remaining_ms = crate::datetime::millis_between(expires, after);
    assert!(
        (890_000..=900_000).contains(&remaining_ms),
        "expiresAt {expires_at} is {remaining_ms} ms after the answer, wanted 890000..=900000"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_acknowledge_audit_row_names_the_actor_the_incident_the_cluster_and_the_address() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let incident = world_id(&built, "incident_id");
    let cluster = world_id(&built, "cluster_id");
    let owner = world_id(&built, "owner_user_id");
    let token = built
        .app
        .stub
        .mint(&token_spec(Who::Owner, built.fixture.as_ref()));
    let path = built.fixture.as_ref().unwrap().resolve(super::ACKNOWLEDGE);
    let ok = built
        .app
        .fetch(
            TestRequest::new("POST", &path)
                .client_ip("203.0.113.45")
                .bearer(&token),
        )
        .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());

    // the fixture already holds a row for this incident (the cluster Admin's, an hour old,
    // without an address): the row of THIS call is the one written in the last ten minutes
    let row = |columns: &'static str| {
        let sql = format!(
            "SELECT {columns} FROM audit_log \
             WHERE action = 'AcknowledgeIncident' AND resource_id = '{incident}' \
             AND created_at > now() - interval '10 minutes'"
        );
        let built = &built;
        async move { scalar(built, &sql).await }
    };
    assert_eq!(
        row("count(*)::text").await,
        "1",
        "exactly one new audit row for this incident"
    );
    assert_eq!(
        row(
            "actor_type || '|' || actor_id::text || '|' || cluster_id::text || '|' \
             || resource_type || '|' || resource_id::text || '|' || COALESCE(ip, '-') \
             || '|' || COALESCE(metadata::text, '-')"
        )
        .await,
        format!("User|{owner}|{cluster}|Incident|{incident}|203.0.113.45|-")
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_two_character_windows_drive_is_not_an_absolute_watch_path() {
    // `C:` alone names the current directory of a drive, not a root (the check wants a
    // character after the colon: `C:/` and `C:\` are the roots of the VEZHA-128 QA test).
    let rows: Vec<(String, String, &str)> = ["C:", "c:", "Z:"]
        .iter()
        .map(|path| {
            (
                format!("two-character drive {path}"),
                format!(r#"{{"path":"{path}"}}"#),
                "0x000D0043",
            )
        })
        .collect();
    assert_eq!(rows.len(), 3, "the table changed size");
    refuse_integrity_bodies_and_publish_nothing(&rows).await;
}
