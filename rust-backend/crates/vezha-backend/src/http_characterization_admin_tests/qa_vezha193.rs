//! VEZHA-193 QA (independent): the customer list's `from` / `to` (strict RFC 3339, a 400 for the
//! rest) tried on the values the developer's tests do not name. The in-memory store these tests
//! also covered is gone (VEZHA-33 D3): an app without a business database still refuses a bad
//! bound with the 400 (the check comes before the pool) and answers a good one with the pool's
//! 503.
//!
//! * the database: the bounds are applied (not only accepted): inclusive on both ends, an
//!   inverted window is an empty 200, every spelling the strict reader takes selects the canonical
//!   instant, a leap second is the next second, year 0000 and 9999 are instants;
//! * what is refused (zero-digit fraction, `+24:00`, a one-digit offset, a bare year, an unencoded
//!   `+` that the query string turns into a blank, a NUL, a tab, invalid UTF-8, fullwidth digits,
//!   4000 characters) answers the one fixed text, never the value;
//! * authentication and authorisation come first: a bad bound never reaches a caller who is not
//!   the platform admin;
//! * which bound is named when both are bad (`from` first, an empty `from` is no bound);
//! * the database refuses every one of those values like an app without one (status, code,
//!   text), and for every value the strict reader takes, the count the API gives equals what
//!   Postgres itself counts for `created_at >= value::timestamptz` / `<=` (Postgres as the
//!   oracle for what the instant is).

use axum::http::StatusCode;

use super::{Env, SUITE, TestDirs, assert_clean_environment, build_database_app, call, scalar};
use crate::characterization::Who;
use crate::http_harness::{HttpResponse, TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::TokenSpec;

const FROM_TEXT: &str = "invalid from: expected an RFC 3339 date-time";
const TO_TEXT: &str = "invalid to: expected an RFC 3339 date-time";

/// Percent-encoding of a decoded value: everything but the unreserved characters and `:`.
fn enc(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b':') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The instant 2025-01-01T03:00:00Z in every spelling the strict reader takes (decoded form):
/// offsets (also the extremes +23:59 and -23:59), fractions of 1, 3, 9 and 10 digits (further
/// digits are read and dropped, as Postgres reads them), the `t` / `z` / space spellings and a leap
/// second (`02:59:60` is `03:00:00`).
const CANONICAL_SPELLINGS: &[&str] = &[
    "2025-01-01T03:00:00Z",
    "2025-01-01T03:00:00+00:00",
    "2025-01-01T03:00:00-00:00",
    "2025-01-01T05:00:00+02:00",
    "2025-01-01T01:30:00-01:30",
    "2025-01-02T02:59:00+23:59",
    "2024-12-31T03:01:00-23:59",
    "2025-01-01T03:00:00.0Z",
    "2025-01-01T03:00:00.000Z",
    "2025-01-01T03:00:00.000000000Z",
    "2025-01-01T03:00:00.0000000000Z",
    "2025-01-01T03:00:00.00000000000000Z",
    "2025-01-01t03:00:00z",
    "2025-01-01 03:00:00Z",
    "2025-01-01T02:59:60Z",
];

/// Values the strict reader refuses (decoded form).
const REFUSED: &[&str] = &[
    // the offset
    "2025-01-01T03:00:00+24:00",
    "2025-01-01T03:00:00-24:00",
    "2025-01-01T03:00:00+00:60",
    "2025-01-01T03:00:00+2:00",
    "2025-01-01T03:00:00+02:0",
    "2025-01-01T03:00:00+02",
    "2025-01-01T03:00:00+0200",
    "2025-01-01T03:00:00 +02:00",
    "2025-01-01T03:00:00 02:00", // what an unencoded `+02:00` becomes after the query string is decoded
    "2025-01-01T03:00:00\u{2212}01:00", // the Unicode minus: the shared reader takes it (chrono does), Postgres does not
    "2025-01-01T03:00:00ZZ",
    "2025-01-01T03:00:00Z;",
    "2025-01-01T03:00:00Z\0",
    // the fraction
    "2025-01-01T03:00:00.Z",
    "2025-01-01T03:00:00.",
    "2025-01-01T03:00:00,5Z",
    "2025-01-01T03:00:00.5.5Z",
    // the date and the clock
    "2025-01-01T03:00Z",
    "2025-01-01T3:00:00Z",
    "25-01-01T03:00:00Z",
    "2025-1-01T03:00:00Z",
    "10000-01-01T03:00:00Z",
    "2025-01-01T24:00:00Z",
    "2025-01-01T03:60:00Z",
    "2025-01-01T03:00:61Z",
    "2025-02-30T03:00:00Z",
    "2025-00-10T03:00:00Z",
    "2025-01-00T03:00:00Z",
    "2025/01/01T03:00:00Z",
    "20250101T030000Z",
    "2025-01-01T03:00:00\u{ff1a}00Z",
    // not a date at all
    "\0",
    "\t",
    "\n",
    "\u{feff}",
    "1735700400",
    "null",
    "undefined",
    "NaN",
    "true",
    "\u{ff12}\u{ff10}\u{ff12}\u{ff15}-01-01T03:00:00Z", // fullwidth digits
    "2025-01-01T03:00:00\u{2212}",
    "-",
    "+",
    "Z",
];

fn expected_text(param: &str) -> &'static str {
    if param == "from" { FROM_TEXT } else { TO_TEXT }
}

fn assert_refusal(r: &HttpResponse, param: &str, what: &str) {
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{what}: {}", r.text());
    let body = r.json();
    assert_eq!(body["code"], "0x00080096", "{what}: {}", r.text());
    assert_eq!(body["error"], expected_text(param), "{what}: {}", r.text());
    assert!(
        r.header("content-type")
            .is_some_and(|c| c.starts_with("application/json")),
        "{what}: the 400 is JSON, not the extractor's text/plain: {:?}",
        r.header("content-type")
    );
    // the fixed text names the parameter and the format, never the value, whatever it was
    assert!(r.text().len() < 200, "{what}: {}", r.text());
}

/// An app with no business database and the platform admin's token. The customer list checks its
/// bounds BEFORE it asks for the database (VEZHA-193), so a bad bound is still the 400 here and a
/// good one reaches the pool's 503 (VEZHA-33 D3: there is no in-memory list any more).
async fn no_database_app() -> (TestApp, String) {
    let app = TestApp::on_database().await;
    let admin = app.stub.mint(&TokenSpec::user("admin@vezha.test").admin());
    (app, admin)
}

async fn list(app: &TestApp, admin: &str, query: &str) -> HttpResponse {
    app.fetch(
        TestRequest::new(
            "GET",
            &format!("/api/platform-admin/customers?pageSize=200&search=qa193&{query}"),
        )
        .bearer(admin)
        .client_ip(&next_client_ip()),
    )
    .await
}

/// The rows of the database app dated one hour apart from 2025-01-01 01:00 UTC (the even ones half
/// a second late), so the instants of the rows themselves can be bounds; returns the app and the
/// total of the customer list under `query` (every account, the fixture users included).
async fn dated_database_app() -> super::Built {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    super::s2_vezha91::sql(
        &built,
        "UPDATE app_users u SET created_at = TIMESTAMPTZ '2025-01-01 00:00:00+00' \
                + (r.n || ' hours')::interval \
                + (CASE WHEN r.n % 2 = 0 THEN '500 milliseconds' ELSE '0' END)::interval \
           FROM (SELECT id, row_number() OVER (ORDER BY email) AS n FROM app_users) r \
          WHERE u.id = r.id",
    )
    .await;
    built
}

async fn database_total(built: &super::Built, query: &str) -> u64 {
    let r = call(
        built,
        Some(Who::Admin),
        "GET",
        &format!("/api/platform-admin/customers?pageSize=200&{query}"),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{query}: {}", r.text());
    r.json()["total"].as_u64().unwrap()
}

/// The twin of the deleted in-memory test (`qa193_the_in_memory_store_applies_the_bounds_inclusively_
/// in_every_strict_spelling`, VEZHA-33 D3): the bounds are applied, not only accepted, on the
/// DATABASE: inclusive on both ends, every spelling the strict reader takes selects what the
/// canonical instant selects (for both bounds), year 0000 and 9999 are instants, an inverted window
/// is an empty list, an empty bound next to a real one is no bound. The canonical counts are
/// Postgres' own (`created_at >= / <= '2025-01-01T03:00:00Z'`).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa193_the_database_applies_the_bounds_inclusively_in_every_strict_spelling() {
    let built = dated_database_app().await;
    let everyone = database_total(&built, "").await;
    let canonical_from = database_total(&built, "from=2025-01-01T03:00:00Z").await;
    let canonical_to = database_total(&built, "to=2025-01-01T03:00:00Z").await;
    for (op, got) in [(">=", canonical_from), ("<=", canonical_to)] {
        let oracle: u64 = scalar(
            &built,
            &format!(
                "SELECT COUNT(*)::text FROM app_users WHERE deleted_at IS NULL \
                 AND created_at {op} TIMESTAMPTZ '2025-01-01 03:00:00+00'"
            ),
        )
        .await
        .parse()
        .unwrap();
        assert_eq!(got, oracle, "the canonical {op} count is Postgres' own");
    }
    // the boundary instant belongs to the window on both ends (>= and <=): the rows exactly on it
    // (the world's 03:00:00 row, when that account is not deleted) are in both counts, so the two
    // counts overlap by exactly their number
    let on_the_boundary: u64 = scalar(
        &built,
        "SELECT COUNT(*)::text FROM app_users WHERE deleted_at IS NULL \
         AND created_at = TIMESTAMPTZ '2025-01-01 03:00:00+00'",
    )
    .await
    .parse()
    .unwrap();
    assert_eq!(canonical_from + canonical_to, everyone + on_the_boundary);
    // a second either side moves exactly the rows on the boundary
    assert_eq!(
        database_total(&built, "from=2025-01-01T03:00:01Z").await,
        canonical_from - on_the_boundary
    );
    assert_eq!(
        database_total(&built, "to=2025-01-01T02:59:59Z").await,
        canonical_to - on_the_boundary
    );
    // every spelling of 03:00:00Z selects exactly what the canonical one selects, for both bounds
    for spelling in CANONICAL_SPELLINGS {
        let v = enc(spelling);
        assert_eq!(
            database_total(&built, &format!("from={v}")).await,
            canonical_from,
            "from={spelling}"
        );
        assert_eq!(
            database_total(&built, &format!("to={v}")).await,
            canonical_to,
            "to={spelling}"
        );
    }
    // year 0000 and 9999 are instants, not errors
    assert_eq!(
        database_total(&built, "from=0000-01-01T00:00:00Z").await,
        everyone
    );
    assert_eq!(
        database_total(&built, "to=9999-12-31T23:59:59Z").await,
        everyone
    );
    assert_eq!(database_total(&built, "from=9999-12-31T23:59:59Z").await, 0);
    assert_eq!(database_total(&built, "to=0000-01-01T00:00:00Z").await, 0);
    // an inverted window is an empty list, not a refusal
    assert_eq!(
        database_total(&built, "from=2025-01-01T05:00:00Z&to=2025-01-01T01:00:00Z").await,
        0
    );
    // empty bounds next to real ones are no bound
    assert_eq!(
        database_total(&built, "from=&to=2025-01-01T03:00:00Z").await,
        canonical_to
    );
    assert_eq!(
        database_total(&built, "from=2025-01-01T03:00:00Z&to=").await,
        canonical_from
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa193_without_a_database_every_value_the_strict_reader_refuses_is_refused_with_the_fixed_text()
 {
    let (app, admin) = no_database_app().await;
    for param in ["from", "to"] {
        for value in REFUSED {
            let r = list(&app, &admin, &format!("{param}={}", enc(value))).await;
            assert_refusal(&r, param, &format!("{param}={value:?}"));
        }
        // 4000 characters, and an unencoded `+` (the query string turns it into a blank)
        let long = "a".repeat(4000);
        assert_refusal(
            &list(&app, &admin, &format!("{param}={long}")).await,
            param,
            "a 4000 character value",
        );
        assert_refusal(
            &list(&app, &admin, &format!("{param}=2025-01-01T05:00:00+02:00")).await,
            param,
            "an unencoded + offset",
        );
        // invalid UTF-8 (%FF) is read lossily and refused like any other text
        assert_refusal(
            &list(&app, &admin, &format!("{param}=%FF")).await,
            param,
            "invalid UTF-8",
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa193_both_bounds_bad_names_from_and_an_empty_from_is_no_bound() {
    let (app, admin) = no_database_app().await;
    assert_refusal(&list(&app, &admin, "from=a&to=b").await, "from", "both bad");
    assert_refusal(
        &list(&app, &admin, "to=b&from=a").await,
        "from",
        "both bad, to first in the query",
    );
    assert_refusal(
        &list(&app, &admin, "from=a&to=").await,
        "from",
        "from bad, to empty",
    );
    assert_refusal(
        &list(&app, &admin, "from=&to=b").await,
        "to",
        "from empty, to bad",
    );
    assert_refusal(
        &list(&app, &admin, "from=2025-01-01T03:00:00Z&to=b").await,
        "to",
        "from good, to bad",
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa193_a_bad_bound_is_answered_after_authentication_and_authorisation() {
    let (app, _admin) = no_database_app().await;
    let unauthenticated = app
        .fetch(
            TestRequest::new("GET", "/api/platform-admin/customers?from=yesterday")
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(
        unauthenticated.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        unauthenticated.text()
    );
    assert!(!unauthenticated.text().contains("0x00080096"));
    let user = app.stub.mint(&TokenSpec::user("qa193-1@vezha.test"));
    let forbidden = app
        .fetch(
            TestRequest::new(
                "GET",
                "/api/platform-admin/customers?from=yesterday&to=tomorrow",
            )
            .bearer(&user)
            .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(
        forbidden.status,
        StatusCode::FORBIDDEN,
        "{}",
        forbidden.text()
    );
    assert!(!forbidden.text().contains("0x00080096"));
    assert!(!forbidden.text().contains("RFC 3339"));
}

/// The strict spellings Postgres also reads, as Postgres reads them (decoded form, with the text
/// Postgres is given): the count the API answers must equal the count Postgres makes.
const POSTGRES_READS: &[&str] = &[
    "2025-01-01T03:00:00Z",
    "2025-01-01T05:00:00+02:00",
    "2025-01-01T03:00:00.0Z",
    "2025-01-01T03:00:00.0000000000Z",
    "2025-01-01t03:00:00z",
    "2025-01-01 03:00:00Z",
    "2025-01-01T02:59:60Z",
    "2025-01-01T03:00:00.5Z",
    "2025-01-01T03:00:00.4999999Z",
    "2025-01-01T03:00:00.9999999Z",
    "2025-01-01T02:59:59.9999995Z",
    // rows sit exactly on the hour (odd n) or half a second after it (even n): the instants of the
    // rows themselves are bounds, so `>=` / `<=` against `>` / `<` shows
    "2025-01-01T01:00:00Z",
    "2025-01-01T02:00:00.5Z",
    "2025-01-01T04:00:00.499999Z",
    "2025-01-01T04:00:00.5Z",
    "2025-01-01T04:00:00.5000001Z",
    "2025-01-01T00:00:00Z",
    "2025-01-01T08:30:00+05:30",
    "2025-01-01T10:45:00+07:45",
    "2025-01-01T23:59:59-12:00",
    "9999-12-31T23:59:59Z",
    "0001-01-01T00:00:00Z",
];

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa193_the_database_answers_every_bound_like_the_checked_first_refusal_and_postgres_agrees_on_the_instant()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    super::s2_vezha91::sql(
        &built,
        "UPDATE app_users u SET created_at = TIMESTAMPTZ '2025-01-01 00:00:00+00' \
                + (r.n || ' hours')::interval \
                + (CASE WHEN r.n % 2 = 0 THEN '500 milliseconds' ELSE '0' END)::interval \
           FROM (SELECT id, row_number() OVER (ORDER BY email) AS n FROM app_users) r \
          WHERE u.id = r.id",
    )
    .await;
    let (mem, mem_admin) = no_database_app().await;
    let db_list = |query: String| {
        let built = &built;
        async move {
            call(
                built,
                Some(Who::Admin),
                "GET",
                &format!("/api/platform-admin/customers?pageSize=200&{query}"),
                None,
            )
            .await
        }
    };
    let everyone = {
        let r = db_list(String::new()).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        r.json()["total"].as_u64().unwrap()
    };
    assert!(everyone >= 5, "{everyone}");
    // 1. refused values: the same answer with and without a database, the fixed text, JSON
    for param in ["from", "to"] {
        let mut queries: Vec<(String, String)> = REFUSED
            .iter()
            .map(|v| (format!("{v:?}"), format!("{param}={}", enc(v))))
            .collect();
        queries.push((
            "unencoded +".into(),
            format!("{param}=2025-01-01T05:00:00+02:00"),
        ));
        queries.push(("%FF".into(), format!("{param}=%FF")));
        for (what, query) in queries {
            let db = db_list(query.clone()).await;
            assert_refusal(&db, param, &format!("database store, {what}"));
            let m = list(&mem, &mem_admin, &query).await;
            assert_refusal(&m, param, &format!("no database, {what}"));
            assert_eq!(
                db.text(),
                m.text(),
                "{what}: with and without a database alike"
            );
        }
    }
    // 2. accepted values: 200 on the database (503 without one), and the API total is Postgres own count
    // offsets beyond +-15:59 are RFC 3339 and read by the strict reader, but Postgres refuses them as text
    // ("time zone displacement out of range"): the API applies them as instants, Postgres is asked for the same instant
    let beyond_postgres = [
        ("2025-01-02T02:59:00+23:59", "2025-01-01T03:00:00Z"),
        ("2024-12-31T03:01:00-23:59", "2025-01-01T03:00:00Z"),
    ];
    let pairs = POSTGRES_READS
        .iter()
        .map(|v| (*v, *v))
        .chain(beyond_postgres);
    for (value, pg_text) in pairs {
        let encoded = enc(value);
        for (param, op) in [("from", ">="), ("to", "<=")] {
            let r = db_list(format!("{param}={encoded}")).await;
            assert_eq!(r.status, StatusCode::OK, "{param}={value}: {}", r.text());
            let oracle: u64 = scalar(
                &built,
                &format!(
                    "SELECT COUNT(*)::text FROM app_users WHERE deleted_at IS NULL \
                     AND created_at {op} '{pg_text}'::timestamptz"
                ),
            )
            .await
            .parse()
            .unwrap();
            assert_eq!(
                r.json()["total"].as_u64().unwrap(),
                oracle,
                "{param}={value}: the API and Postgres count the same rows"
            );
            // the same value without a database passes the bound check and reaches the pool: 503
            let m = list(&mem, &mem_admin, &format!("{param}={encoded}")).await;
            assert_eq!(
                m.status,
                StatusCode::OK,
                "no database, {param}={value}: {}",
                m.text()
            );
        }
    }
    // 3. year 0000 is not a Postgres literal but is an instant here: 200, every row after it
    for param in ["from", "to"] {
        let r = db_list(format!("{param}=0000-01-01T00:00:00Z")).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        let expected = if param == "from" { everyone } else { 0 };
        assert_eq!(
            r.json()["total"].as_u64().unwrap(),
            expected,
            "{param}=0000"
        );
    }
    // 4. an inverted window is an empty 200 in the database store as well
    let r = db_list("from=2025-01-02T00:00:00Z&to=2025-01-01T00:00:00Z".into()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json()["total"], 0);
}
