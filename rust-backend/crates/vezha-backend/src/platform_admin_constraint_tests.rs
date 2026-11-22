//! VEZHA-92: platform-admin constraint violations, geo codes and unknown ids, over the REAL
//! routes of the platform-admin world (database tier, one fixture database per test; every test
//! is `#[ignore]` without `VEZHA_TEST_DATABASE_URL`).
//!
//! * a licence for an unknown customer (foreign key) and a duplicate global geo block (unique
//!   index) were the 500 `0x00FF0002`; they are now the 400 `0x00080092` and the 409 `0x00080093`,
//!   with fixed texts that echo neither the input nor the constraint;
//! * a per-user geo block can no longer be stored twice: the unique index of the start-up script
//!   plus `ON CONFLICT DO NOTHING` answer the same 409 (and the concurrent case leaves one row);
//! * a geo code the ingress could never match is the 400 `0x00080094`;
//! * the unknown-id table: ONE test sends every platform-admin route that takes an id an unknown
//!   uuid and pins the answer of each (the table of rust-backend/TESTING.md, "VEZHA-92").
//!
//! The tests use only the HTTP surface and the SQL of the fixture, so they compile (and fail
//! where the defect is) on the tree before VEZHA-92.

use axum::http::StatusCode;

use super::characterization::{
    Built, Env, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of, scalar,
};
use super::connect_postgres;
use super::http_characterization_admin_tests::SUITE;

const UNKNOWN: &str = "00000000-0000-4000-8000-00000000dead";

async fn build() -> Built {
    assert_clean_environment();
    build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await
}

async fn run_sql(built: &Built, sql: &str) {
    let fixture = built.fixture.as_ref().expect("a database app");
    let client = connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "vezha92-probe",
    )
    .await
    .expect("connect the probe");
    client
        .batch_execute(&fixture.resolve(sql))
        .await
        .expect("probe statement");
}

async fn count(built: &Built, table: &str) -> String {
    scalar(built, &format!("SELECT count(*)::text FROM {table}")).await
}

fn answer(response: &crate::http_harness::HttpResponse) -> (StatusCode, Option<String>) {
    (response.status, code_of(response))
}

// ---------------------------------------------------------------------------
// (a) a licence for an unknown customer
// ---------------------------------------------------------------------------

/// The foreign key of `licenses.customer_id` was the 500 `0x00FF0002` "failed to create license".
/// It is the 400 `0x00080092` now (an id in the BODY: the sibling `geo-blocks/by-user` answers
/// the same 400 for an unknown user), the text is fixed (no id, no constraint name), and nothing
/// is written. A licence for a known customer is still the 201 of before.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_licence_for_an_unknown_customer_is_a_400_and_writes_nothing() {
    let built = build().await;
    let before = count(&built, "licenses").await;
    let body = format!(
        r#"{{"customerId":"{UNKNOWN}","level":"Total","durationMonths":12,"startDate":"2020-01-01"}}"#
    );
    let refused = call(
        &built,
        Some(Who::Admin),
        "POST",
        "/api/platform-admin/licenses",
        Some(&body),
    )
    .await;
    assert_eq!(
        answer(&refused),
        (StatusCode::BAD_REQUEST, Some("0x00080092".to_string())),
        "{}",
        refused.text()
    );
    assert_eq!(
        refused.json(),
        serde_json::json!({
            "code": "0x00080092",
            "error": "customer for license was not found"
        })
    );
    let text = refused.text();
    assert!(
        !text.contains(UNKNOWN) && !text.contains("fkey") && !text.contains("licenses"),
        "{text}"
    );
    assert_eq!(count(&built, "licenses").await, before);

    // a known customer is untouched by the mapping
    let ok = call(
        &built,
        Some(Who::Admin),
        "POST",
        "/api/platform-admin/licenses",
        Some(r#"{"customerId":"{owner_user_id}","level":"Total","durationMonths":12,"startDate":"2020-01-01"}"#),
    )
    .await;
    assert_eq!(ok.status, StatusCode::CREATED, "{}", ok.text());
    assert_eq!(
        count(&built, "licenses").await,
        (before.parse::<i64>().unwrap() + 1).to_string()
    );
}

// ---------------------------------------------------------------------------
// (b) a duplicate global geo block
// ---------------------------------------------------------------------------

/// The unique index (level, code, block type) of `global_geo_blocks` was the 500; it is the 409
/// `0x00080093` "geo block already exists" now, nothing is written, and what differs in the key
/// (the block type) is still accepted.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_duplicate_global_geo_block_is_a_409_and_writes_nothing() {
    let built = build().await;
    let before = count(&built, "global_geo_blocks").await;
    // the fixture holds Country RU Ingress
    let dup = r#"{"level":"Country","code":"RU","blockType":"Ingress"}"#;
    let refused = call(
        &built,
        Some(Who::Admin),
        "POST",
        "/api/platform-admin/global-geo-blocks",
        Some(dup),
    )
    .await;
    assert_eq!(
        answer(&refused),
        (StatusCode::CONFLICT, Some("0x00080093".to_string())),
        "{}",
        refused.text()
    );
    assert_eq!(
        refused.json(),
        serde_json::json!({"code": "0x00080093", "error": "geo block already exists"})
    );
    let text = refused.text();
    assert!(
        !text.contains("RU") && !text.contains("global_geo_blocks") && !text.contains("key"),
        "{text}"
    );
    assert_eq!(count(&built, "global_geo_blocks").await, before);

    // the same block twice in a row: the first is created, the second is refused
    let fresh = r#"{"level":"Country","code":"SE","blockType":"Total"}"#;
    for (expected, label) in [
        (StatusCode::CREATED, "first"),
        (StatusCode::CONFLICT, "second"),
    ] {
        let response = call(
            &built,
            Some(Who::Admin),
            "POST",
            "/api/platform-admin/global-geo-blocks",
            Some(fresh),
        )
        .await;
        assert_eq!(response.status, expected, "{label}: {}", response.text());
    }
    // the other block type of the same code is another key
    let other_type = call(
        &built,
        Some(Who::Admin),
        "POST",
        "/api/platform-admin/global-geo-blocks",
        Some(r#"{"level":"Country","code":"SE","blockType":"Ingress"}"#),
    )
    .await;
    assert_eq!(
        other_type.status,
        StatusCode::CREATED,
        "{}",
        other_type.text()
    );
    assert_eq!(
        count(&built, "global_geo_blocks").await,
        (before.parse::<i64>().unwrap() + 2).to_string()
    );
}

// ---------------------------------------------------------------------------
// (c) a duplicate per-user geo block
// ---------------------------------------------------------------------------

const USER_GEO: &str = "/api/platform-admin/geo-blocks/by-user";

fn user_block(user: &str, level: &str, code: &str) -> String {
    format!(r#"{{"userId":"{user}","level":"{level}","code":"{code}"}}"#)
}

/// A per-user block that exists (the fixture's owner holds Country DE) is refused with the same
/// 409 as the global one, whoever asks again and however often; another user, another level or
/// another code is another key; nothing is written for a refusal.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_duplicate_per_user_geo_block_is_a_409_and_writes_nothing() {
    let built = build().await;
    let before: i64 = count(&built, "geo_blocks").await.parse().unwrap();
    let dup = user_block("{owner_user_id}", "Country", "DE");
    for round in 0..3 {
        let refused = call(&built, Some(Who::Admin), "POST", USER_GEO, Some(&dup)).await;
        assert_eq!(
            answer(&refused),
            (StatusCode::CONFLICT, Some("0x00080093".to_string())),
            "round {round}: {}",
            refused.text()
        );
        assert_eq!(
            refused.json(),
            serde_json::json!({"code": "0x00080093", "error": "geo block already exists"})
        );
    }
    assert_eq!(count(&built, "geo_blocks").await, before.to_string());

    // a new block twice in a row: created, then refused
    let fresh = user_block("{owner_user_id}", "Country", "SE");
    let first = call(&built, Some(Who::Admin), "POST", USER_GEO, Some(&fresh)).await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text());
    let second = call(&built, Some(Who::Admin), "POST", USER_GEO, Some(&fresh)).await;
    assert_eq!(
        answer(&second),
        (StatusCode::CONFLICT, Some("0x00080093".to_string()))
    );

    // what differs in the key is accepted: another user, another level, another code
    for body in [
        user_block("{user_id}", "Country", "DE"),
        user_block("{owner_user_id}", "Region", "DE"),
        user_block("{owner_user_id}", "Country", "FR"),
    ] {
        let accepted = call(&built, Some(Who::Admin), "POST", USER_GEO, Some(&body)).await;
        assert_eq!(
            accepted.status,
            StatusCode::CREATED,
            "{body}: {}",
            accepted.text()
        );
    }
    assert_eq!(count(&built, "geo_blocks").await, (before + 4).to_string());
}

/// The check is the INSERT, not a read before it: forty requests create one block at once, five
/// times over; exactly one is a 201 and the table holds the triple once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_concurrent_creates_of_one_per_user_geo_block_leave_one_row() {
    let built = build().await;
    for (round, code) in ["NO", "FI", "DK", "IS", "EE"].into_iter().enumerate() {
        let body = user_block("{owner_user_id}", "Country", code);
        let answers = futures_util::future::join_all(
            (0..40).map(|_| call(&built, Some(Who::Admin), "POST", USER_GEO, Some(&body))),
        )
        .await;
        let created = answers
            .iter()
            .filter(|a| a.status == StatusCode::CREATED)
            .count();
        let refused = answers
            .iter()
            .filter(|a| {
                a.status == StatusCode::CONFLICT && code_of(a).as_deref() == Some("0x00080093")
            })
            .count();
        assert_eq!(
            (created, refused),
            (1, 39),
            "round {round}: {:?}",
            answers
                .iter()
                .map(|a| (a.status, a.text()))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            scalar(
                &built,
                &format!(
                    "SELECT count(*)::text FROM geo_blocks \
                     WHERE customer_id = '{{owner_user_id}}' AND level = 'Country' AND code = '{code}'"
                )
            )
            .await,
            "1",
            "round {round}"
        );
    }
}

const GEO_INDEX: &str = "idx_geo_blocks_customer_level_code";

/// The operator SQL of rust-backend/TESTING.md ("Duplicate geo blocks"): the tests run exactly
/// this text, and a plain test pins that TESTING.md still carries it.
const LIST_DUPLICATE_GEO_BLOCKS_SQL: &str = "SELECT customer_id, level, code, count(*) AS stored \
     FROM geo_blocks GROUP BY customer_id, level, code HAVING count(*) > 1 \
     ORDER BY customer_id, level, code";
const REMOVE_DUPLICATE_GEO_BLOCKS_SQL: &str = "DELETE FROM geo_blocks g \
     USING geo_blocks keep \
     WHERE g.customer_id = keep.customer_id AND g.level = keep.level AND g.code = keep.code \
     AND (g.created_at, g.id) > (keep.created_at, keep.id)";

fn squeezed(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The SQL an operator is told to run is the SQL the tests run.
#[test]
fn testing_md_carries_the_operator_sql_for_duplicate_geo_blocks() {
    let doc = squeezed(include_str!("../../../TESTING.md"));
    for sql in [
        LIST_DUPLICATE_GEO_BLOCKS_SQL,
        REMOVE_DUPLICATE_GEO_BLOCKS_SQL,
    ] {
        assert!(
            doc.contains(&squeezed(sql)),
            "TESTING.md does not carry this statement: {sql}"
        );
    }
    assert!(doc.contains(GEO_INDEX));
}

/// Runs `sql` on a fresh connection and returns the notices (WARNINGs) the server raised while it
/// ran, as `SEVERITY: message`; the error of the script if it failed.
async fn run_script_collecting_notices(
    url: &str,
    sql: &str,
) -> Result<Vec<String>, tokio_postgres::Error> {
    let url = super::normalize_pg_connection_string(url).expect("a connection string");
    let (client, mut connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .expect("connect the script runner");
    let notices = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let sink = notices.clone();
    let driver = tokio::spawn(async move {
        while let Some(message) = std::future::poll_fn(|cx| connection.poll_message(cx)).await {
            match message {
                Ok(tokio_postgres::AsyncMessage::Notice(notice)) => sink
                    .lock()
                    .unwrap()
                    .push(format!("{}: {}", notice.severity(), notice.message())),
                Ok(_) => {}
                Err(_) => break,
            }
        }
    });
    let outcome = client.batch_execute(sql).await;
    drop(client);
    driver.await.expect("the connection task ends");
    outcome.map(|()| std::mem::take(&mut *notices.lock().unwrap()))
}

async fn geo_index_definition(built: &Built) -> Option<String> {
    let definition = scalar(
        built,
        &format!(
            "SELECT coalesce((SELECT indexdef FROM pg_indexes \
             WHERE tablename = 'geo_blocks' AND indexname = '{GEO_INDEX}'), '')"
        ),
    )
    .await;
    (!definition.is_empty()).then_some(definition)
}

/// The start-up script adds the unique index idempotently, on the MD5 of the code (a long code
/// cannot break it), and NEVER fails on a database that already holds duplicates or a very long
/// code: it skips the index with a WARNING, changes no row, and the route still refuses a
/// sequential duplicate (its SELECT). After the operator SQL of TESTING.md has removed the surplus
/// rows, the next start-up creates the index and the database itself refuses a duplicate insert.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_geo_block_index_is_idempotent_and_duplicates_skip_it_with_a_warning() {
    let built = build().await;
    let url = built.app.db.as_ref().expect("a database").url().to_string();

    // a fresh database has the unique index on (customer_id, level, md5(code)); the script is
    // idempotent and silent when it has nothing to say
    let definition = geo_index_definition(&built)
        .await
        .expect("the start-up script created the index");
    assert!(
        definition.contains("CREATE UNIQUE INDEX")
            && definition.contains("(customer_id, level, md5(code))"),
        "{definition}"
    );
    for _ in 0..2 {
        let notices = run_script_collecting_notices(&url, super::BUSINESS_SCHEMA_SQL)
            .await
            .expect("the script runs on the current schema, twice");
        assert!(
            notices.iter().all(|n| !n.contains("VEZHA-92")),
            "{notices:?}"
        );
    }
    assert_eq!(geo_index_definition(&built).await, Some(definition));

    // a very long code (an older database accepted any text) is no problem for the index
    let long = "x".repeat(6000);
    run_sql(
        &built,
        &format!(
            "INSERT INTO geo_blocks (id, customer_id, level, code, created_at) \
             VALUES ('00000000-0000-0000-0000-000000000092', '{{owner_user_id}}', 'City', '{long}', NOW())"
        ),
    )
    .await;
    run_sql(&built, &format!("DROP INDEX {GEO_INDEX}")).await;
    let notices = run_script_collecting_notices(&url, super::BUSINESS_SCHEMA_SQL)
        .await
        .expect("the script runs on a table holding a 6000 character code");
    assert!(
        notices.iter().all(|n| !n.contains("VEZHA-92")),
        "{notices:?}"
    );
    assert!(geo_index_definition(&built).await.is_some());
    run_sql(
        &built,
        "DELETE FROM geo_blocks WHERE id = '00000000-0000-0000-0000-000000000092'",
    )
    .await;

    // an older database: no index yet, one block stored three times and another twice
    let before: i64 = count(&built, "geo_blocks").await.parse().unwrap();
    run_sql(
        &built,
        &format!(
            "DROP INDEX {GEO_INDEX};
             INSERT INTO geo_blocks (id, customer_id, level, code, created_at) VALUES
               ('00000000-0000-0000-0000-00000000092a', '{{owner_user_id}}', 'Country', 'DE', NOW()),
               ('00000000-0000-0000-0000-00000000092b', '{{owner_user_id}}', 'Country', 'DE', NOW()),
               ('00000000-0000-0000-0000-00000000092c', '{{user_id}}', 'Country', 'PL', NOW()),
               ('00000000-0000-0000-0000-00000000092d', '{{user_id}}', 'Country', 'PL', NOW())"
        ),
    )
    .await;
    let stored = count(&built, "geo_blocks").await;
    assert_eq!(stored, (before + 4).to_string());
    let notices = run_script_collecting_notices(&url, super::BUSINESS_SCHEMA_SQL)
        .await
        .expect("the script must never fail on a database holding duplicates");
    let warnings: Vec<&String> = notices.iter().filter(|n| n.contains("VEZHA-92")).collect();
    assert_eq!(warnings.len(), 1, "{notices:?}");
    assert!(
        warnings[0].starts_with("WARNING:")
            && warnings[0].contains(GEO_INDEX)
            && warnings[0].contains("NOT created"),
        "{}",
        warnings[0]
    );
    assert_eq!(
        geo_index_definition(&built).await,
        None,
        "no index while duplicates exist"
    );
    assert_eq!(
        count(&built, "geo_blocks").await,
        stored,
        "no row was changed or deleted"
    );

    // without the index the route still refuses the sequential duplicate (the SELECT) and
    // takes a new block
    let refused = call(
        &built,
        Some(Who::Admin),
        "POST",
        USER_GEO,
        Some(&user_block("{owner_user_id}", "Country", "DE")),
    )
    .await;
    assert_eq!(
        answer(&refused),
        (StatusCode::CONFLICT, Some("0x00080093".to_string()))
    );
    let accepted = call(
        &built,
        Some(Who::Admin),
        "POST",
        USER_GEO,
        Some(&user_block("{owner_user_id}", "Country", "JP")),
    )
    .await;
    assert_eq!(accepted.status, StatusCode::CREATED, "{}", accepted.text());

    // the operator SQL of TESTING.md lists the two groups and removes the surplus rows
    let client = connect_postgres(&url, "vezha92-operator")
        .await
        .expect("connect");
    let groups = client
        .query(LIST_DUPLICATE_GEO_BLOCKS_SQL, &[])
        .await
        .expect("list the duplicates");
    assert_eq!(groups.len(), 2);
    // three rows of the first group (the fixture's and two more) and two of the second: three
    // surplus rows go, the oldest of each group stays
    assert_eq!(
        client
            .execute(REMOVE_DUPLICATE_GEO_BLOCKS_SQL, &[])
            .await
            .expect("remove the surplus"),
        3
    );
    assert!(
        client
            .query(LIST_DUPLICATE_GEO_BLOCKS_SQL, &[])
            .await
            .unwrap()
            .is_empty()
    );

    // the next start-up creates the index, silently; the database itself refuses a duplicate
    let notices = run_script_collecting_notices(&url, super::BUSINESS_SCHEMA_SQL)
        .await
        .expect("the script runs");
    assert!(
        notices.iter().all(|n| !n.contains("VEZHA-92")),
        "{notices:?}"
    );
    assert!(geo_index_definition(&built).await.is_some());
    let duplicate = client
        .execute(
            "INSERT INTO geo_blocks (id, customer_id, level, code, created_at) \
             SELECT gen_random_uuid(), customer_id, level, code, NOW() FROM geo_blocks \
             WHERE level = 'Country' AND code = 'PL' LIMIT 1",
            &[],
        )
        .await
        .expect_err("the unique index refuses a duplicate insert");
    assert_eq!(
        duplicate.code(),
        Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION),
        "{duplicate:?}"
    );
}

// ---------------------------------------------------------------------------
// (d) geo codes
// ---------------------------------------------------------------------------

/// `(level, code, accepted)`. The ingress compares the code with what the GeoIP database says
/// EXACTLY (case-sensitive): a continent is one of the seven codes, a country two upper-case
/// letters (ISO 3166-1 alpha-2), a region one to three upper-case letters or digits (ISO 3166-2),
/// a city its English name. Anything else was stored and silently never matched; it is refused
/// (not normalised) with the 400 `0x00080094`.
pub(crate) fn geo_code_table() -> Vec<(&'static str, String, bool)> {
    let mut rows: Vec<(&'static str, String, bool)> = Vec::new();
    for code in ["DE", "FR", "KP", "US"] {
        rows.push(("Country", code.to_string(), true));
    }
    for code in [
        "de",
        "De",
        "D",
        "DEU",
        "D1",
        "1D",
        "Germany",
        "zz!",
        "",
        " DE",
        "DE ",
        "D E",
        "DE\n",
        "\u{c4}\u{c4}",
        "D\u{c9}",
    ] {
        rows.push(("Country", code.to_string(), false));
    }
    for code in ["AF", "AN", "AS", "EU", "NA", "OC", "SA"] {
        rows.push(("Continent", code.to_string(), true));
    }
    for code in ["eu", "XX", "E", "EUR", "Europe", "", "AA", "ZZ"] {
        rows.push(("Continent", code.to_string(), false));
    }
    for code in ["CA", "TX", "B", "75", "A1B"] {
        rows.push(("Region", code.to_string(), true));
    }
    for code in ["ca", "", "TOOL", "T X", "T-X", "T\u{0}", "tx1"] {
        rows.push(("Region", code.to_string(), false));
    }
    for code in ["Berlin", "S\u{e3}o Paulo", "Rio de Janeiro", "Z"] {
        rows.push(("City", code.to_string(), true));
    }
    rows.push(("City", "x".repeat(128), true));
    for code in ["", " Berlin", "Berlin ", "Ber\u{7}lin", "Ber\nlin", "\t"] {
        rows.push(("City", code.to_string(), false));
    }
    rows.push(("City", "x".repeat(129), false));
    rows
}

/// Both creation routes apply the table; a refusal is the 400 `0x00080094` with a fixed text that
/// does not echo the code, and writes nothing; an accepted code is stored byte for byte. The level
/// is still checked first (an invalid level is its own 400), so is the block type.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn geo_codes_the_ingress_could_never_match_are_refused_on_both_routes() {
    let built = build().await;
    let mut accepted_per_user: Vec<(String, String)> = Vec::new();
    let mut accepted_global: Vec<(String, String)> = Vec::new();
    for (level, code, accepted) in geo_code_table() {
        let shown = format!("{level} {code:?}");
        let json_code = serde_json::to_string(&code).unwrap();
        // the per-user route
        let before = count(&built, "geo_blocks").await;
        let body =
            format!(r#"{{"userId":"{{outsider_user_id}}","level":"{level}","code":{json_code}}}"#);
        let response = call(&built, Some(Who::Admin), "POST", USER_GEO, Some(&body)).await;
        // the global route (block type Ingress: the fixture holds Country RU Ingress and
        // Continent AS Total, no code of this table)
        let global_before = count(&built, "global_geo_blocks").await;
        let global_body =
            format!(r#"{{"level":"{level}","code":{json_code},"blockType":"Ingress"}}"#);
        let global = call(
            &built,
            Some(Who::Admin),
            "POST",
            "/api/platform-admin/global-geo-blocks",
            Some(&global_body),
        )
        .await;
        if accepted {
            assert_eq!(
                response.status,
                StatusCode::CREATED,
                "{shown}: {}",
                response.text()
            );
            assert_eq!(response.json()["code"], serde_json::json!(code), "{shown}");
            assert_eq!(
                global.status,
                StatusCode::CREATED,
                "{shown}: {}",
                global.text()
            );
            assert_eq!(global.json()["code"], serde_json::json!(code), "{shown}");
            accepted_per_user.push((level.to_string(), code.clone()));
            accepted_global.push((level.to_string(), code));
        } else {
            for (what, r, table, was) in [
                ("per-user", &response, "geo_blocks", &before),
                ("global", &global, "global_geo_blocks", &global_before),
            ] {
                assert_eq!(
                    answer(r),
                    (StatusCode::BAD_REQUEST, Some("0x00080094".to_string())),
                    "{what} {shown}: {}",
                    r.text()
                );
                assert_eq!(
                    r.json(),
                    serde_json::json!({"code": "0x00080094", "error": "invalid geo block code"}),
                    "{what} {shown}"
                );
                assert_eq!(
                    &count(&built, table).await,
                    was,
                    "{what} {shown} wrote a row"
                );
            }
        }
    }
    // everything that was accepted is stored exactly as sent
    for (level, code) in accepted_per_user {
        let stored = scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM geo_blocks \
                 WHERE customer_id = '{{outsider_user_id}}' AND level = '{level}' AND code = $${code}$$"
            ),
        )
        .await;
        assert_eq!(stored, "1", "{level} {code:?}");
    }

    // level and block type are still checked first, with their own answers
    let bad_level = call(
        &built,
        Some(Who::Admin),
        "POST",
        USER_GEO,
        Some(r#"{"userId":"{user_id}","level":"country","code":"zz!"}"#),
    )
    .await;
    assert_eq!(
        answer(&bad_level),
        (StatusCode::BAD_REQUEST, Some("0x0008000C".to_string()))
    );
    let bad_type = call(
        &built,
        Some(Who::Admin),
        "POST",
        "/api/platform-admin/global-geo-blocks",
        Some(r#"{"level":"Country","code":"zz!","blockType":"Egress"}"#),
    )
    .await;
    assert_eq!(
        answer(&bad_type),
        (StatusCode::BAD_REQUEST, Some("0x00080012".to_string()))
    );
    // and a refused request never reaches the database: the unknown user of a bad code is the
    // code's 400, an unknown user with a good code is still the 400 of before
    let unknown_user = call(
        &built,
        Some(Who::Admin),
        "POST",
        USER_GEO,
        Some(&user_block(UNKNOWN, "Country", "FR")),
    )
    .await;
    assert_eq!(
        answer(&unknown_user),
        (StatusCode::BAD_REQUEST, Some("0x0008000D".to_string()))
    );
}

// ---------------------------------------------------------------------------
// (e) unknown ids
// ---------------------------------------------------------------------------

/// `(method, path template, body, status, code)`: the answer of EVERY platform-admin route that
/// takes an id, for a well-formed uuid that names nothing (`{U}` is replaced by it). The table of
/// rust-backend/TESTING.md ("Unknown ids on the platform-admin routes", VEZHA-92) is this table.
/// `code` is `None` for the 200 answers (an empty list).
///
/// The two answers that changed with VEZHA-92 are the first two of the "body" group (500 before).
/// The rest is the answer of the tree before it, pinned here as one table: the path routes answer
/// 404 with a code of their own (DELETE answers 404 as well, never 204), the three list routes
/// answer 200 with `[]` (OWNER DECISION in TESTING.md), the two routes that take the id in the
/// BODY answer 400.
const UNKNOWN_ID_TABLE: &[(&str, &str, &str, u16, Option<&str>)] = &[
    // ---- the id is in the BODY: 400 (a reference, not an address) -----------------------
    (
        "POST",
        "/api/platform-admin/licenses",
        r#"{"customerId":"{U}","level":"Total","durationMonths":12,"startDate":"2020-01-01"}"#,
        400,
        Some("0x00080092"),
    ),
    (
        "POST",
        "/api/platform-admin/geo-blocks/by-user",
        r#"{"userId":"{U}","level":"Country","code":"FR"}"#,
        400,
        Some("0x0008000D"),
    ),
    // ---- the id is in the PATH: 404 ---------------------------------------------------
    (
        "PUT",
        "/api/platform-admin/users/{U}/license",
        r#"{"licenseLevel":"Level360","licenseExpiresAt":"2030-01-01T00:00:00Z"}"#,
        404,
        Some("0x00080016"),
    ),
    (
        "PUT",
        "/api/platform-admin/users/{U}/pause",
        r#"{"paused":true}"#,
        404,
        Some("0x00080018"),
    ),
    (
        "PUT",
        "/api/platform-admin/users/{U}/ip-policy",
        r#"{"ipMismatchPolicy":"Deny"}"#,
        404,
        Some("0x0008001B"),
    ),
    (
        "PUT",
        "/api/platform-admin/users/{U}/role",
        r#"{"isPlatformAdmin":true}"#,
        404,
        Some("0x0008001E"),
    ),
    (
        "POST",
        "/api/platform-admin/customers/{U}/block",
        "",
        404,
        Some("0x00080022"),
    ),
    (
        "POST",
        "/api/platform-admin/customers/{U}/unblock",
        "",
        404,
        Some("0x00080024"),
    ),
    (
        "DELETE",
        "/api/platform-admin/customers/{U}",
        "",
        404,
        Some("0x00080027"),
    ),
    (
        "PUT",
        "/api/platform-admin/licenses/{U}/pause",
        r#"{"reason":"invoice overdue"}"#,
        404,
        Some("0x0008002E"),
    ),
    (
        "PUT",
        "/api/platform-admin/licenses/{U}/unpause",
        "",
        404,
        Some("0x00080030"),
    ),
    (
        "PUT",
        "/api/platform-admin/licenses/{U}/cancel",
        r#"{"reason":"requested","comment":"moved"}"#,
        404,
        Some("0x00080008"),
    ),
    (
        "DELETE",
        "/api/platform-admin/licenses/{U}",
        "",
        404,
        Some("0x00080032"),
    ),
    (
        "DELETE",
        "/api/platform-admin/geo-blocks/{U}",
        "",
        404,
        Some("0x0008000F"),
    ),
    (
        "DELETE",
        "/api/platform-admin/global-geo-blocks/{U}",
        "",
        404,
        Some("0x00080013"),
    ),
    // server sub-resource routes (VEZHA-145 owns them; listed, not changed here)
    (
        "PUT",
        "/api/platform-admin/servers/{U}/block",
        "",
        404,
        Some("0x00080003"),
    ),
    (
        "PUT",
        "/api/platform-admin/servers/{U}/unblock",
        "",
        404,
        Some("0x00080003"),
    ),
    (
        "PUT",
        "/api/platform-admin/servers/{U}/ip-stick-mode",
        r#"{"enabled":false}"#,
        404,
        Some("0x00080005"),
    ),
    (
        "POST",
        "/api/platform-admin/servers/{U}/issue-license",
        r#"{"level":"Level720","startDate":"2030-01-01","endDate":"2031-01-01"}"#,
        404,
        Some("0x00080034"),
    ),
    (
        "POST",
        "/api/platform-admin/servers/{U}/clear-metrics",
        "",
        404,
        Some("0x0008003E"),
    ),
    // ---- a list of what belongs to an unknown id: 200 [] (OWNER DECISION) -------------
    (
        "GET",
        "/api/platform-admin/customers/{U}/licenses",
        "",
        200,
        None,
    ),
    (
        "GET",
        "/api/platform-admin/geo-blocks/user/{U}",
        "",
        200,
        None,
    ),
    (
        "GET",
        "/api/platform-admin/servers/{U}/license-assignments",
        "",
        200,
        None,
    ),
];

/// Every platform-admin route that takes an id answers a well-formed unknown id as the table
/// says, and the table covers EVERY route of the inventory with a `{...}` segment.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_unknown_id_table_of_the_platform_admin_routes() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    let mut wrong = Vec::new();
    for (method, path, body, status, code) in UNKNOWN_ID_TABLE {
        let path = path.replace("{U}", UNKNOWN);
        let body = body.replace("{U}", UNKNOWN);
        let response = call(
            &built,
            Some(Who::Admin),
            method,
            &path,
            (!body.is_empty()).then_some(body.as_str()),
        )
        .await;
        let got = (response.status.as_u16(), code_of(&response));
        let want = (*status, code.map(str::to_string));
        if got != want {
            wrong.push(format!(
                "{method} {path}: got {got:?}, want {want:?}: {}",
                response.text()
            ));
        }
        if *status == 200 {
            assert_eq!(response.json(), serde_json::json!([]), "{method} {path}");
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The table has a row for every platform-admin route with an id in its path or its body (the
/// inventory is the source: a new route cannot be added without a row).
#[test]
fn the_unknown_id_table_covers_every_platform_admin_route_that_takes_an_id() {
    let mut in_table: Vec<(String, String)> = UNKNOWN_ID_TABLE
        .iter()
        .map(|(m, p, ..)| (m.to_string(), normalised(p)))
        .collect();
    in_table.sort();
    let mut expected: Vec<(String, String)> = super::characterization::inventory_routes()
        .into_iter()
        .filter(|(m, p)| {
            p.starts_with("/api/platform-admin/")
                && (p.contains('{') || p.ends_with("/licenses") || p.ends_with("/by-user"))
                && m != "FALLBACK"
                && p != "/api/platform-admin/dashboard"
        })
        .map(|(m, p)| (m.to_ascii_uppercase(), normalised(&p)))
        .collect();
    expected.sort();
    expected.dedup();
    assert_eq!(in_table, expected);
}

/// `{anything}` segment -> `{}`, so a table path and an inventory path compare.
fn normalised(path: &str) -> String {
    path.split('/')
        .map(|s| if s.starts_with('{') { "{}" } else { s })
        .collect::<Vec<_>>()
        .join("/")
}
