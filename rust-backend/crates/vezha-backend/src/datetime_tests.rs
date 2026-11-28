//! Characterization of the date-time facade (`datetime`, VEZHA-52 phase 3).
//!
//! These tests pin what the backend produces and accepts for dates and
//! instants TODAY, so that the crate behind the facade can be replaced (chrono
//! is unmaintained, RUSTSEC-2026-0543) with every API output unchanged. They
//! were written and run green on chrono first, and are the same assertions that
//! run on the replacement. The snapshots cannot do this job: the snapshot
//! normaliser turns every timestamp (`Z` or `+00:00`, any fraction) into `<ts>`
//! and every bare date into `<date>`, so a changed format would pass them.
//!
//! Plain tier (no database): the golden tables below were produced by running
//! the chrono implementation over the inputs, they are not hand-written
//! expectations. Database tier (`#[ignore]`d, `VEZHA_TEST_DATABASE_URL`):
//! `timestamptz` / `date` round trips through Postgres, the HTTP responses with
//! fixed instants, the customer list filters (strict RFC 3339, a 400 for the
//! rest, VEZHA-193), and the licence end date boundaries.
//!
//! The pure half of this file (the golden tables and the arithmetic, parse and range tests) moved into the domain
//! crate with the module under test (VEZHA-34 D1 QA: crates/vezha-domain/src/datetime_tests.rs, the same module name,
//! so no test path changed). What stays here reads the clock facade (`now`, `unix_now`, `today`), the OIDC response
//! or the database.

use axum::http::StatusCode;

use super::characterization::{
    Env, TestDirs, Who, assert_clean_environment, build_database_app, build_database_app_in_zone,
    call, scalar,
};
use super::connect_postgres;
use super::datetime::test_support::{from_micros, utc, ymd};
use super::datetime::{self, Day, Timestamp};
use super::grpc_ingress_tests::LICENCE_ZONES;
use super::http_characterization_admin_tests::SUITE;
use super::pg_test_harness::TestDb;

#[test]
fn the_clock_helpers_agree_with_each_other() {
    // Retried so that a midnight between the calls cannot fail the run.
    for _ in 0..5 {
        let (before, today, tomorrow, after) = (
            datetime::test_support::day_of(datetime::now()),
            datetime::today(),
            datetime::tomorrow(),
            datetime::test_support::day_of(datetime::now()),
        );
        if before == after {
            assert_eq!(today, before);
            assert_eq!(datetime::days_between(tomorrow, today), 1);
            let unix = datetime::unix_now();
            assert!((unix - datetime::unix_secs(datetime::now())).abs() <= 1);
            return;
        }
    }
    panic!("the UTC date changed on every attempt");
}

#[test]
#[should_panic]
fn plus_seconds_panics_on_overflow() {
    let _ = datetime::plus_seconds(datetime::now(), i64::MAX);
}

#[test]
#[should_panic]
fn plus_seconds_panics_when_the_result_leaves_the_supported_range() {
    // 9e15 s is a valid duration (about 285 million years) but not a valid date.
    let _ = datetime::plus_seconds(datetime::now(), 9_000_000_000_000_000);
}

#[test]
#[should_panic]
fn minus_minutes_panics_on_overflow() {
    let _ = datetime::minus_minutes(datetime::now(), i64::MAX);
}

#[test]
fn durations_have_chronos_bounds() {
    let now = datetime::now();
    // seconds: i64::MAX / 1000 is the limit
    assert!(
        std::panic::catch_unwind(|| datetime::plus_seconds(now, 9_223_372_036_854_776)).is_err()
    );
    // minutes, hours: the product with 60 or 3600 must stay inside it
    assert!(std::panic::catch_unwind(|| datetime::plus_minutes(now, 153_722_867_280_913)).is_err());
    assert!(
        std::panic::catch_unwind(|| datetime::minus_minutes(now, 153_722_867_280_913)).is_err()
    );
    assert!(std::panic::catch_unwind(|| datetime::plus_hours(now, 2_562_047_788_016)).is_err());
    assert!(std::panic::catch_unwind(|| datetime::plus_hours(now, i64::MAX)).is_err());
    // and anything inside the bound that stays inside the year range works
    assert_eq!(
        datetime::to_rfc3339(datetime::plus_hours(utc(2020, 1, 1, 0, 0, 0), 24 * 366)),
        "2021-01-01T00:00:00+00:00"
    );
    assert_eq!(
        datetime::to_rfc3339(datetime::plus_minutes(utc(2020, 1, 1, 0, 0, 0), -1)),
        "2019-12-31T23:59:00+00:00"
    );
}

/// The OIDC token response becomes the `expiresAt` of the sign-in response:
/// RFC 3339 in UTC, `expires_in` seconds from now, a negative value counts as 0.
#[test]
fn the_oidc_expiry_is_now_plus_expires_in_in_rfc3339() {
    let response = |expires_in: i64| {
        super::oidc_token_to_auth_response(super::OidcTokenResponse {
            access_token: "access".to_string(),
            refresh_token: "refresh".to_string(),
            expires_in,
        })
    };
    for (expires_in, expected_delta) in [(3600_i64, 3600_i64), (0, 0), (-5, 0), (1, 1)] {
        let before = datetime::unix_now();
        let out = response(expires_in);
        let after = datetime::unix_now();
        assert!(out.expires_at.ends_with("+00:00"), "{}", out.expires_at);
        let parsed = datetime::parse_rfc3339(&out.expires_at).expect("RFC 3339");
        let secs = datetime::unix_secs(parsed);
        assert!(
            secs >= before + expected_delta - 1 && secs <= after + expected_delta + 1,
            "{expires_in}: {} not within [{before}, {after}] + {expected_delta}",
            out.expires_at
        );
    }
}

#[test]
#[should_panic]
fn an_absurd_oidc_expires_in_panics() {
    let _ = super::oidc_token_to_auth_response(super::OidcTokenResponse {
        access_token: "access".to_string(),
        refresh_token: String::new(),
        expires_in: i64::MAX,
    });
}

// ---------------------------------------------------------------------------
// Database tier
// ---------------------------------------------------------------------------

/// Instants that stress the `timestamptz` mapping: both sides of the epoch and
/// of the Postgres epoch (2000-01-01), fractions of 0, 3 and 6 digits, the
/// first and the last representable year of the formats.
fn timestamptz_samples() -> Vec<(&'static str, i64)> {
    vec![
        ("1970-01-01 00:00:00+00", 0),
        ("1969-12-31 23:59:59.999999+00", -1),
        ("2000-01-01 00:00:00+00", 946_684_800_000_000),
        ("1999-12-31 23:59:59.999999+00", 946_684_799_999_999),
        ("2020-02-29 12:34:56.789123+00", 1_582_979_696_789_123),
        ("2020-02-29 12:34:56.5+00", 1_582_979_696_500_000),
        ("2020-02-29 12:34:56.120+00", 1_582_979_696_120_000),
        ("0001-01-01 00:00:00+00", -62_135_596_800_000_000),
        ("9999-12-31 23:59:59.999999+00", 253_402_300_799_999_999),
        ("2038-01-19 03:14:08+00", 2_147_483_648_000_000),
        ("1900-02-28 23:59:59+00", -2_203_891_201_000_000),
    ]
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn timestamptz_values_round_trip_through_postgres_and_print_as_rfc3339() {
    let db = TestDb::create().await.expect("test database");
    let client = connect_postgres(db.url(), "datetime-roundtrip")
        .await
        .expect("connect");
    for session_zone in ["UTC", "Europe/Paris", "Pacific/Kiritimati", "Etc/GMT+12"] {
        client
            .batch_execute(&format!("SET TIME ZONE '{session_zone}'"))
            .await
            .unwrap();
        for (literal, micros) in timestamptz_samples() {
            // A value written by Postgres is read as the same instant.
            let row = client
                .query_one(&format!("SELECT TIMESTAMPTZ '{literal}'"), &[])
                .await
                .unwrap();
            let read: Timestamp = row.get(0);
            assert_eq!(
                read,
                from_micros(micros),
                "{literal} read in zone {session_zone}"
            );
            // A value written by the driver reads back as the same instant, and
            // Postgres agrees about what it is.
            let sent = from_micros(micros);
            let row = client
                .query_one(
                    "SELECT $1::timestamptz, \
                            (EXTRACT(EPOCH FROM $1::timestamptz) * 1000000)::bigint::text, \
                            to_char($1::timestamptz AT TIME ZONE 'UTC', \
                                    'YYYY-MM-DD\"T\"HH24:MI:SS.US')",
                    &[&sent],
                )
                .await
                .unwrap();
            let echoed: Timestamp = row.get(0);
            assert_eq!(echoed, sent, "{literal} echoed in zone {session_zone}");
            assert_eq!(
                row.get::<_, String>(1),
                micros.to_string(),
                "{literal} epoch microseconds in zone {session_zone}"
            );
            // The API text form of the instant never depends on the session zone.
            assert!(
                datetime::to_rfc3339(echoed).ends_with("+00:00"),
                "{literal}"
            );
        }
    }
}

/// Nanoseconds are cut to microseconds when an instant is sent; the cut is made
/// on the distance to the Postgres epoch (2000-01-01), so it is toward the
/// epoch: before 2000 a value rounds UP to the microsecond, after it DOWN.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn nanoseconds_are_cut_to_microseconds_toward_the_postgres_epoch() {
    let db = TestDb::create().await.expect("test database");
    let client = connect_postgres(db.url(), "datetime-nanos")
        .await
        .expect("connect");
    let cases = [
        (
            "2020-02-29T12:34:56.7891239Z",
            "2020-02-29T12:34:56.789123+00:00",
        ),
        (
            "2020-02-29T12:34:56.789123456Z",
            "2020-02-29T12:34:56.789123+00:00",
        ),
        ("2000-01-01T00:00:00.0000009Z", "2000-01-01T00:00:00+00:00"),
        ("1999-12-31T23:59:59.9999991Z", "2000-01-01T00:00:00+00:00"),
        (
            "1999-12-31T23:59:59.9999989Z",
            "1999-12-31T23:59:59.999999+00:00",
        ),
        ("1969-12-31T23:59:59.9999995Z", "1970-01-01T00:00:00+00:00"),
        (
            "1969-12-31T23:59:59.0000015Z",
            "1969-12-31T23:59:59.000002+00:00",
        ),
        ("2000-01-01T00:00:00.5Z", "2000-01-01T00:00:00.500+00:00"),
    ];
    for (sent, stored) in cases {
        let instant = datetime::parse_rfc3339(sent).expect(sent);
        let row = client
            .query_one("SELECT $1::timestamptz", &[&instant])
            .await
            .unwrap();
        let echoed: Timestamp = row.get(0);
        assert_eq!(datetime::to_rfc3339(echoed), stored, "{sent}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn nullable_and_infinite_timestamps_read_as_the_driver_always_did() {
    let db = TestDb::create().await.expect("test database");
    let client = connect_postgres(db.url(), "datetime-null")
        .await
        .expect("connect");
    let row = client
        .query_one("SELECT NULL::timestamptz, NULL::date", &[])
        .await
        .unwrap();
    assert_eq!(row.get::<_, Option<Timestamp>>(0), None);
    assert_eq!(row.get::<_, Option<Day>>(1), None);
    // `infinity` has no instant: the typed read is an error, not a panic-free value.
    let row = client
        .query_one(
            "SELECT 'infinity'::timestamptz, '-infinity'::timestamptz, 'infinity'::date",
            &[],
        )
        .await
        .unwrap();
    assert!(row.try_get::<_, Timestamp>(0).is_err());
    assert!(row.try_get::<_, Timestamp>(1).is_err());
    assert!(row.try_get::<_, Day>(2).is_err());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn date_values_round_trip_through_postgres_and_print_as_plain_dates() {
    let db = TestDb::create().await.expect("test database");
    let client = connect_postgres(db.url(), "datetime-date")
        .await
        .expect("connect");
    let cases = [
        ("2020-02-29", ymd(2020, 2, 29)),
        ("2000-01-01", ymd(2000, 1, 1)),
        ("1999-12-31", ymd(1999, 12, 31)),
        ("1970-01-01", ymd(1970, 1, 1)),
        ("1900-03-01", ymd(1900, 3, 1)),
        ("0001-01-01", ymd(1, 1, 1)),
        ("9999-12-31", ymd(9999, 12, 31)),
        ("2099-12-31", ymd(2099, 12, 31)),
        ("10000-01-01", ymd(10_000, 1, 1)),
        ("10353-05-01", ymd(10_353, 5, 1)),
        ("262142-12-31", ymd(262_142, 12, 31)),
    ];
    for session_zone in ["UTC", "Pacific/Kiritimati", "Etc/GMT+12"] {
        client
            .batch_execute(&format!("SET TIME ZONE '{session_zone}'"))
            .await
            .unwrap();
        for (literal, day) in cases {
            let row = client
                .query_one(&format!("SELECT DATE '{literal}'"), &[])
                .await
                .unwrap();
            let read: Day = row.get(0);
            assert_eq!(read, day, "{literal} read");
            let row = client
                .query_one("SELECT $1::date, $1::date::text", &[&day])
                .await
                .unwrap();
            assert_eq!(row.get::<_, Day>(0), day, "{literal} echoed");
            assert_eq!(
                row.get::<_, String>(1).trim_end_matches(" (BC)"),
                literal.to_string(),
                "{literal} as Postgres prints it"
            );
        }
    }
    // The text the API prints for a date column.
    assert_eq!(datetime::day_to_string(ymd(2020, 2, 29)), "2020-02-29");
}

/// `datetime::today()` is the UTC date, whatever the database session zone is, while
/// `CURRENT_DATE` follows the session zone. Since VEZHA-180 no licence write or check uses
/// the application's date: the trial licence, the day counts and the `is_active` /
/// `is_pending` labels of the web API are made by the database (`grpc_ingress_tests`,
/// `alert_eval::tests`, the licence-label tests below); `today()` is test-only.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_backend_day_is_the_utc_day_and_current_date_follows_the_session_zone() {
    let db = TestDb::create().await.expect("test database");
    let client = connect_postgres(db.url(), "datetime-today")
        .await
        .expect("connect");
    for _ in 0..5 {
        client
            .batch_execute("SET TIME ZONE 'Etc/GMT+12'")
            .await
            .unwrap();
        let before = datetime::today();
        let row = client
            .query_one(
                "SELECT (now() AT TIME ZONE 'UTC')::date, CURRENT_DATE, \
                        (now() AT TIME ZONE 'Etc/GMT+12')::date",
                &[],
            )
            .await
            .unwrap();
        let after = datetime::today();
        if before != after {
            continue;
        }
        assert_eq!(row.get::<_, Day>(0), before, "UTC date");
        assert_eq!(
            row.get::<_, Day>(1),
            row.get::<_, Day>(2),
            "CURRENT_DATE follows the session zone"
        );
        return;
    }
    panic!("the UTC date changed on every attempt");
}

/// Fixed instants of a licence, a customer and the sign-in echo, read through
/// the HTTP API: the exact text of every date and instant field.
const FIXED_LICENCE_SQL: &str = "
UPDATE licenses SET start_date = DATE '2020-01-31', end_date = DATE '9999-12-31',
       created_at = TIMESTAMPTZ '2020-02-29 12:34:56.789123+00',
       paused_at = TIMESTAMPTZ '2020-03-01 00:00:00+00',
       cancelled_at = TIMESTAMPTZ '2021-12-31 23:59:59.5+00',
       duration_months = 1
  WHERE id = '{license_id}';
UPDATE licenses SET start_date = DATE '0001-01-01', end_date = DATE '2099-12-31',
       created_at = TIMESTAMPTZ '2019-01-02 03:04:05+00'
  WHERE id = '{spare_license_id}';
";

async fn run_sql(built: &super::characterization::Built, sql: &str) {
    let fixture = built.fixture.as_ref().expect("a database app");
    let client = connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "datetime-sql",
    )
    .await
    .expect("connect the probe");
    client
        .batch_execute(&fixture.resolve(sql))
        .await
        .expect("fixture SQL");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_licence_list_prints_instants_and_dates_in_the_pinned_formats() {
    assert_clean_environment();
    {
        let session_zone = "the test database zone";
        let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
        run_sql(&built, FIXED_LICENCE_SQL).await;
        let list = call(
            &built,
            Some(Who::Admin),
            "GET",
            "/api/platform-admin/customers/{owner_user_id}/licenses",
            None,
        )
        .await;
        assert_eq!(list.status, StatusCode::OK, "{}", list.text());
        let body = list.json();
        let by_id = |id: &str| {
            body.as_array()
                .unwrap()
                .iter()
                .find(|l| l["id"] == id)
                .unwrap_or_else(|| panic!("licence {id} in {body}"))
                .clone()
        };
        let fixture = built.fixture.as_ref().unwrap();
        let licence = by_id(&fixture.id("license_id").to_string());
        assert_eq!(licence["startDate"], "2020-01-31", "{session_zone}");
        assert_eq!(licence["endDate"], "9999-12-31", "{session_zone}");
        assert_eq!(
            licence["createdAt"], "2020-02-29T12:34:56.789123+00:00",
            "{session_zone}"
        );
        assert_eq!(
            licence["pausedAt"], "2020-03-01T00:00:00+00:00",
            "{session_zone}"
        );
        assert_eq!(
            licence["cancelledAt"], "2021-12-31T23:59:59.500+00:00",
            "{session_zone}"
        );
        assert_eq!(licence["deletedAt"], serde_json::Value::Null);
        assert_eq!(licence["isActive"], false, "paused and cancelled");
        let spare = by_id(&fixture.id("spare_license_id").to_string());
        assert_eq!(spare["startDate"], "0001-01-01", "{session_zone}");
        assert_eq!(spare["endDate"], "2099-12-31", "{session_zone}");
        assert_eq!(
            spare["createdAt"], "2019-01-02T03:04:05+00:00",
            "{session_zone}"
        );
        assert_eq!(spare["pausedAt"], serde_json::Value::Null);
        assert_eq!(spare["isActive"], true, "open since year 1, ends 2099");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_licence_created_by_the_api_reports_its_dates_in_the_pinned_formats() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let create = |months: i64, start: &str| {
        format!(
            r#"{{"customerId":"{{owner_user_id}}","level":"Total","durationMonths":{months},"startDate":"{start}"}}"#
        )
    };
    let mut seen = Vec::new();
    for (months, start) in [
        (1, "2020-1-31"),
        (12, "2020-02-29"),
        (1200, "2020-01-01"),
        // a licence that ends after the year 9999 prints a signed year (the duration is
        // limited to 1200 months since VEZHA-130, so a far end date comes from the start date)
        (1200, "9950-05-01"),
        // the last month chrono can represent: December of the year 262142
        (11, "+262142-01-31"),
    ] {
        let created = call(
            &built,
            Some(Who::Admin),
            "POST",
            "/api/platform-admin/licenses",
            Some(&create(months, start)),
        )
        .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
        let body = created.json();
        seen.push((
            months,
            body["startDate"].as_str().unwrap().to_string(),
            body["endDate"].as_str().unwrap().to_string(),
            body["createdAt"].as_str().unwrap().to_string(),
        ));
    }
    let shape = |text: &str| {
        // YYYY-MM-DDTHH:MM:SS[.ffffff]+00:00
        let (head, offset) = text.split_at(text.len() - 6);
        assert_eq!(offset, "+00:00", "{text}");
        assert!(
            head.len() == 19 || (head.len() == 23 || head.len() == 26 || head.len() == 29),
            "{text}"
        );
        assert_eq!(&head[10..11], "T", "{text}");
    };
    let expected = [
        (1, "2020-01-31", "2020-02-29"),
        (12, "2020-02-29", "2021-02-28"),
        (1200, "2020-01-01", "2120-01-01"),
        (1200, "9950-05-01", "+10050-05-01"),
        (11, "+262142-01-31", "+262142-12-31"),
    ];
    for ((months, start, end, created_at), (m, s, e)) in seen.iter().zip(expected) {
        assert_eq!((*months, start.as_str(), end.as_str()), (m, s, e));
        shape(created_at);
    }
    // One month more is past the last representable date: a 400, never a panic (VEZHA-130).
    let refused = call(
        &built,
        Some(Who::Admin),
        "POST",
        "/api/platform-admin/licenses",
        Some(&create(12, "+262142-01-31")),
    )
    .await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{}",
        refused.text()
    );
    // A year 10050 end date is a valid `date` for Postgres and reads back.
    let ends: String = scalar(
        &built,
        "SELECT end_date::text FROM licenses WHERE duration_months = 1200 AND start_date = DATE '9950-05-01'",
    )
    .await;
    assert_eq!(ends, "10050-05-01");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_default_licence_start_is_the_databases_tomorrow_in_every_zone() {
    // VEZHA-180: the default start of `POST licenses` is the day after the DATABASE's today
    // (the date every licence check uses), not the day after the UTC date.
    assert_clean_environment();
    let mut other_day = 0;
    for zone in LICENCE_ZONES {
        let built =
            build_database_app_in_zone(&SUITE, Env::Plain, &TestDirs::create(), Some(zone)).await;
        let mut done = false;
        for _ in 0..5 {
            let before = scalar(&built, "SELECT (CURRENT_DATE + 1)::text").await;
            let created = call(
                &built,
                Some(Who::Admin),
                "POST",
                "/api/platform-admin/licenses",
                Some(r#"{"customerId":"{owner_user_id}","level":"Total","durationMonths":12}"#),
            )
            .await;
            let after = scalar(&built, "SELECT (CURRENT_DATE + 1)::text").await;
            assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
            if before != after {
                continue;
            }
            let body = created.json();
            assert_eq!(body["startDate"], before, "zone {zone}");
            let end = scalar(
                &built,
                &format!("SELECT (DATE '{before}' + interval '12 months')::date::text"),
            )
            .await;
            assert_eq!(body["endDate"], end, "zone {zone}");
            assert_eq!(body["isActive"], false, "zone {zone}: starts tomorrow");
            if before != datetime::day_to_string(datetime::tomorrow()) {
                other_day += 1;
            }
            done = true;
            break;
        }
        assert!(done, "the database date changed on every attempt ({zone})");
    }
    assert!(
        other_day >= 1,
        "the zones must include one whose calendar day differs from UTC's right now"
    );
}

/// The licence and assignment labels (`isActive`, `isPending`) of the web API are decided by
/// the database's `CURRENT_DATE`, the date the ingress checks the same rows with (VEZHA-180):
/// a licence the agent is admitted under must not be shown as inactive or pending, and one
/// that is over must not be shown as active. One zone: `Ok(false)` when the database's day
/// changed while it ran (the caller runs it again).
async fn check_licence_labels_in(zone: &str) -> bool {
    let built =
        build_database_app_in_zone(&SUITE, Env::Plain, &TestDirs::create(), Some(zone)).await;
    let day = |offset: i32| {
        let built = &built;
        async move { scalar(built, &format!("SELECT (CURRENT_DATE + {offset})::text")).await }
    };
    let (yesterday, today, tomorrow) = (day(-1).await, day(0).await, day(1).await);
    let ctx = format!(
        "zone {zone}: database date {today}, UTC date {}",
        datetime::day_to_string(datetime::today())
    );
    let admin = Some(Who::Admin);
    let create = |start: &str, months: i32| {
        format!(
            r#"{{"customerId":"{{owner_user_id}}","level":"Total","durationMonths":{months},"startDate":"{start}"}}"#
        )
    };

    // (start, months, the label): a licence of one day (start = end) today, yesterday, tomorrow
    let mut made = Vec::new();
    for (start, months, label, what) in [
        (&today, 0, true, "valid today only"),
        (&yesterday, 0, false, "ended yesterday"),
        (&tomorrow, 0, false, "starts tomorrow"),
        (&yesterday, 1, true, "started yesterday, ends next month"),
    ] {
        let created = call(
            &built,
            admin,
            "POST",
            "/api/platform-admin/licenses",
            Some(&create(start, months)),
        )
        .await;
        assert_eq!(
            created.status,
            StatusCode::CREATED,
            "{ctx}: {}",
            created.text()
        );
        let body = created.json();
        assert_eq!(body["isActive"], label, "{ctx}: created, {what}: {body}");
        made.push((body["id"].as_str().unwrap().to_string(), label, what));
    }
    // the customer's list says the same of each of them
    let list = call(
        &built,
        admin,
        "GET",
        "/api/platform-admin/customers/{owner_user_id}/licenses",
        None,
    )
    .await;
    assert_eq!(list.status, StatusCode::OK, "{ctx}: {}", list.text());
    let list = list.json();
    for (id, label, what) in &made {
        let shown = list
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["id"] == id.as_str())
            .unwrap_or_else(|| panic!("{ctx}: licence {id} in {list}"));
        assert_eq!(shown["isActive"], *label, "{ctx}: listed, {what}");
    }
    // pause and unpause answer with the label, cancel too
    let (today_id, ..) = &made[0];
    let paused = call(
        &built,
        admin,
        "PUT",
        &format!("/api/platform-admin/licenses/{today_id}/pause"),
        Some(r#"{"reason":"test"}"#),
    )
    .await;
    assert_eq!(paused.status, StatusCode::OK, "{ctx}: {}", paused.text());
    assert_eq!(paused.json()["isActive"], false, "{ctx}: paused");
    let unpaused = call(
        &built,
        admin,
        "PUT",
        &format!("/api/platform-admin/licenses/{today_id}/unpause"),
        None,
    )
    .await;
    assert_eq!(
        unpaused.status,
        StatusCode::OK,
        "{ctx}: {}",
        unpaused.text()
    );
    assert_eq!(
        unpaused.json()["isActive"],
        true,
        "{ctx}: unpaused, valid today only"
    );
    let cancelled = call(
        &built,
        admin,
        "PUT",
        &format!("/api/platform-admin/licenses/{today_id}/cancel"),
        Some(r#"{"reason":"test"}"#),
    )
    .await;
    assert_eq!(
        cancelled.status,
        StatusCode::OK,
        "{ctx}: {}",
        cancelled.text()
    );
    assert_eq!(cancelled.json()["isActive"], false, "{ctx}: cancelled");

    // a licence issued to a server: the licence label and the assignment's pending label
    let issue = |start: &str, end: &str| {
        format!(r#"{{"level":"Total","startDate":"{start}","endDate":"{end}"}}"#)
    };
    let issued_today = call(
        &built,
        admin,
        "POST",
        "/api/platform-admin/servers/{server_id}/issue-license",
        Some(&issue(&today, &today)),
    )
    .await;
    assert_eq!(
        issued_today.status,
        StatusCode::CREATED,
        "{ctx}: {}",
        issued_today.text()
    );
    let issued_today = issued_today.json();
    assert_eq!(issued_today["isActive"], true, "{ctx}: issued, valid today");
    let issued_tomorrow = call(
        &built,
        admin,
        "POST",
        "/api/platform-admin/servers/{server_id}/issue-license",
        Some(&issue(&tomorrow, &tomorrow)),
    )
    .await;
    assert_eq!(
        issued_tomorrow.status,
        StatusCode::CREATED,
        "{}",
        issued_tomorrow.text()
    );
    let issued_tomorrow = issued_tomorrow.json();
    assert_eq!(
        issued_tomorrow["isActive"], false,
        "{ctx}: issued, starts tomorrow"
    );
    for (path, who) in [
        (
            "/api/platform-admin/servers/{server_id}/license-assignments",
            admin,
        ),
        (
            "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments",
            admin,
        ),
    ] {
        let rows = call(&built, who, "GET", path, None).await;
        assert_eq!(rows.status, StatusCode::OK, "{ctx}: {}", rows.text());
        let rows = rows.json();
        for (licence, pending, what) in [
            (&issued_today, false, "activates today"),
            (&issued_tomorrow, true, "activates tomorrow"),
        ] {
            let row = rows
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["licenseId"] == licence["id"])
                .unwrap_or_else(|| panic!("{ctx}: an assignment of {licence} in {rows}"));
            assert_eq!(row["isPending"], pending, "{ctx}: {path}: {what}: {row}");
        }
    }
    // assigning a licence from the web: it activates on the database's TODAY, in force and not pending (VEZHA-76; it was tomorrow and pending)
    let assigned = call(
        &built,
        admin,
        "POST",
        "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments",
        Some(r#"{"licenseId":"{spare_license_id}"}"#),
    )
    .await;
    assert_eq!(
        assigned.status,
        StatusCode::CREATED,
        "{ctx}: {}",
        assigned.text()
    );
    let assigned = assigned.json();
    assert_eq!(assigned["activatesAt"], today, "{ctx}: {assigned}");
    assert_eq!(assigned["isPending"], false, "{ctx}: {assigned}");

    scalar(&built, "SELECT CURRENT_DATE::text").await == today
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_licence_labels_of_the_web_api_follow_the_database_date_in_every_zone() {
    assert_clean_environment();
    let mut other_day = 0;
    for zone in LICENCE_ZONES {
        let mut done = false;
        for _ in 0..3 {
            if check_licence_labels_in(zone).await {
                done = true;
                break;
            }
        }
        assert!(done, "the database date changed on every attempt ({zone})");
        let built =
            build_database_app_in_zone(&SUITE, Env::Plain, &TestDirs::create(), Some(zone)).await;
        let today = scalar(&built, "SELECT CURRENT_DATE::text").await;
        if today != datetime::day_to_string(datetime::today()) {
            other_day += 1;
        }
    }
    assert!(
        other_day >= 1,
        "the zones must include one whose calendar day differs from UTC's right now"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_user_licence_expiry_is_echoed_in_utc_whatever_the_input_offset() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for (input, expected) in [
        ("2030-06-15T10:20:30Z", "2030-06-15T10:20:30+00:00"),
        ("2030-06-15T10:20:30+00:00", "2030-06-15T10:20:30+00:00"),
        (
            "2030-06-15T10:20:30.5+05:30",
            "2030-06-15T04:50:30.500+00:00",
        ),
        (
            "2030-06-15T10:20:30.123456-03:00",
            "2030-06-15T13:20:30.123456+00:00",
        ),
        (
            "2030-06-15T10:20:30.1234567Z",
            "2030-06-15T10:20:30.123456+00:00",
        ),
        ("2030-06-15t10:20:30z", "2030-06-15T10:20:30+00:00"),
        ("2030-06-15 10:20:30Z", "2030-06-15T10:20:30+00:00"),
    ] {
        let body = format!(r#"{{"licenseLevel":"Total","licenseExpiresAt":"{input}"}}"#);
        let put = call(
            &built,
            Some(Who::Admin),
            "PUT",
            "/api/platform-admin/users/{owner_user_id}/license",
            Some(&body),
        )
        .await;
        assert_eq!(put.status, StatusCode::OK, "{input}: {}", put.text());
        // the PUT answers without the expiry; the platform user list shows it
        let users = call(
            &built,
            Some(Who::Admin),
            "GET",
            "/api/platform-admin/users",
            None,
        )
        .await;
        assert_eq!(users.status, StatusCode::OK, "{}", users.text());
        let owner = built
            .fixture
            .as_ref()
            .unwrap()
            .id("owner_user_id")
            .to_string();
        let users = users.json();
        let user = users
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["id"] == owner.as_str())
            .unwrap_or_else(|| panic!("owner {owner} in {users}"));
        assert_eq!(user["licenseExpiresAt"], expected, "{input}");
        // the creation instant of the fixture user: whole hours after 2025-01-01
        let created = user["createdAt"].as_str().unwrap();
        assert!(
            created.starts_with("2025-01-01T") && created.ends_with(":00:00+00:00"),
            "{created}"
        );
    }
    // Not RFC 3339 for the strict reader: 400 with the same error code as before.
    for input in [
        "2030-06-15T10:20:30",
        "2030-06-15T10:20:30+0200",
        " 2030-06-15T10:20:30Z",
        "2030-06-15",
        "tomorrow",
        "",
    ] {
        let body = format!(r#"{{"licenseLevel":"Total","licenseExpiresAt":"{input}"}}"#);
        let put = call(
            &built,
            Some(Who::Admin),
            "PUT",
            "/api/platform-admin/users/{owner_user_id}/license",
            Some(&body),
        )
        .await;
        assert_eq!(
            put.status,
            StatusCode::BAD_REQUEST,
            "{input}: {}",
            put.text()
        );
        assert_eq!(put.json()["code"], "0x00FF0007", "{input}");
    }
}

/// The customer list for a query string, as the platform admin: (status, body, text).
async fn customers_answer(
    built: &super::characterization::Built,
    query: &str,
) -> (StatusCode, serde_json::Value, String) {
    let path = format!("/api/platform-admin/customers?pageSize=200&{query}");
    let r = call(built, Some(Who::Admin), "GET", &path, None).await;
    (r.status, r.json(), r.text())
}

/// The `total` of the customer list for a query string.
async fn customers_total(built: &super::characterization::Built, query: String) -> u64 {
    let (status, body, text) = customers_answer(built, &query).await;
    assert_eq!(status, StatusCode::OK, "{query}: {text}");
    body["total"].as_u64().unwrap()
}

/// The fixed texts of the 400 of the customer list filters (VEZHA-193).
const FROM_REFUSED: &str = "invalid from: expected an RFC 3339 date-time";
const TO_REFUSED: &str = "invalid to: expected an RFC 3339 date-time";

/// The customer list filters `from` and `to` read strict RFC 3339 only (VEZHA-193): an instant
/// that parses is applied like the canonical one, an empty or absent one is no filter, and any
/// other value is a 400 with one code and a fixed text that names the parameter, not the value
/// and not the reader. Before VEZHA-193 a permissive reader took `+0000`, blanks, `UTC` and
/// the rest of chrono's `str::parse` forms, and a value even that refused was silently dropped.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_customer_list_filters_read_strict_rfc3339_and_refuse_the_rest_with_a_400() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(
        &built,
        "UPDATE app_users u SET created_at = TIMESTAMPTZ '2025-01-01 00:00:00+00' \
                + (r.n || ' hours')::interval \
           FROM (SELECT id, row_number() OVER (ORDER BY email) AS n FROM app_users) r \
          WHERE u.id = r.id",
    )
    .await;
    let total = |query: String| customers_total(&built, query);
    let everyone = total(String::new()).await;
    assert!(everyone >= 5, "the fixture has customers: {everyone}");
    let canonical_from = total("from=2025-01-01T03:00:00Z".to_string()).await;
    let canonical_to = total("to=2025-01-01T03:00:00Z".to_string()).await;
    assert!(canonical_from > 0 && canonical_from < everyone);
    assert!(canonical_to > 0 && canonical_to < everyone);
    // Empty is no filter, as it always was (also next to the other bound).
    for query in ["from=", "to=", "from=&to="] {
        assert_eq!(total(query.to_string()).await, everyone, "{query}");
    }
    assert_eq!(
        total("from=&to=2025-01-01T03:00:00Z".to_string()).await,
        canonical_to
    );
    assert_eq!(
        total("from=2025-01-01T03:00:00Z&to=".to_string()).await,
        canonical_from
    );
    // Strict RFC 3339 (an offset or `Z`, a fraction, the `t` / `z` / space spellings the strict
    // reader has always taken): applied exactly like the canonical value, for both bounds.
    for variant in [
        "2025-01-01T03:00:00%2B00:00",
        "2025-01-01T03:00:00.000Z",
        "2025-01-01T03:00:00.0%2B00:00",
        "2025-01-01t03:00:00z",
        "2025-01-01%2003:00:00Z",
        "2025-01-01T04:00:00%2B01:00",
        "2025-01-01T02:00:00-01:00",
        "2025-01-01T08:30:00%2B05:30",
    ] {
        assert_eq!(
            total(format!("from={variant}")).await,
            canonical_from,
            "from={variant}"
        );
        assert_eq!(
            total(format!("to={variant}")).await,
            canonical_to,
            "to={variant}"
        );
    }
    // Everything else is a 400. The first group was read by the permissive reader (blanks, an
    // offset without the colon, a `UTC` suffix, a signed year), the second was dropped silently.
    let refused = [
        "2025-01-01T03:00:00%2B0000",
        "2025-01-01T03:00:00-0000",
        "2025-01-01T03:00:00%20Z",
        "%202025-01-01T03:00:00Z",
        "2025-01-01T03:00:00Z%20",
        "2025-01-01T03:00:00UTC",
        "2025-01-01T03:00:00%20UTC",
        "%2B2025-01-01T03:00:00Z",
        "2025-01-01T03:00:00",
        "2025-01-01",
        "yesterday",
        "2025-01-01T03:00:00%2B02",
        "2025-01-01T25:00:00Z",
        "2025-13-01T03:00:00Z",
        "%20",
        "0",
    ];
    for (param, other, text) in [("from", "to", FROM_REFUSED), ("to", "from", TO_REFUSED)] {
        for value in refused {
            let query = format!("{param}={value}");
            let (status, body, raw) = customers_answer(&built, &query).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {raw}");
            assert_eq!(body["code"], "0x00080096", "{query}: {raw}");
            assert_eq!(body["error"], text, "{query}: {raw}");
            // the answer names the parameter and the accepted format, nothing of the value or the reader
            assert!(
                !raw.contains("chrono") && !raw.contains("parse") && !raw.contains("2025"),
                "{query}: {raw}"
            );
        }
        // a good value of the other bound does not make a bad one acceptable
        let (status, _, raw) = customers_answer(
            &built,
            &format!("{param}=yesterday&{other}=2025-01-01T03:00:00Z"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{param}: {raw}");
    }
    // both bounds bad: `from`, the first one read, is the one named
    let (status, body, raw) = customers_answer(&built, "from=a&to=b").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{raw}");
    assert_eq!(body["error"], FROM_REFUSED);
}

/// The same contract without a database (the handler checks the bounds before it asks for the
/// pool, VEZHA-33 D3 removed the in-memory list): a strict instant or an empty bound passes the
/// check and gets the pool's 503, anything else is the 400.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_customer_list_filters_answer_a_400_for_a_non_rfc3339_value_before_the_pool_is_asked() {
    use super::http_harness::{TestApp, TestRequest, next_client_ip};
    use super::oidc_stub::TokenSpec;
    let app = TestApp::on_database().await;
    let admin = app.stub.mint(&TokenSpec::user("admin@vezha.test").admin());
    let get = |query: &str| {
        TestRequest::new("GET", &format!("/api/platform-admin/customers?{query}"))
            .bearer(&admin)
            .client_ip(&next_client_ip())
    };
    for query in [
        "",
        "from=",
        "to=",
        "from=2025-01-01T03:00:00Z",
        "to=2025-01-01T03:00:00.5%2B01:00",
        "from=2025-01-01t03:00:00z&to=2999-01-01%2003:00:00Z",
    ] {
        let answer = app.fetch(get(query)).await;
        // (VEZHA-33 F1: the app has a business database now, so a valid bound is served: 200)
        assert_eq!(answer.status, StatusCode::OK, "{query}: {}", answer.text());
    }
    for (query, message) in [
        ("from=yesterday", FROM_REFUSED),
        ("to=yesterday", TO_REFUSED),
        ("from=2025-01-01", FROM_REFUSED),
        ("to=2025-01-01T03:00:00%2B0000", TO_REFUSED),
        ("from=%202025-01-01T03:00:00Z", FROM_REFUSED),
        ("from=2025-01-01T03:00:00&to=yesterday", FROM_REFUSED),
    ] {
        let answer = app.fetch(get(query)).await;
        assert_eq!(
            answer.status,
            StatusCode::BAD_REQUEST,
            "{query}: {}",
            answer.text()
        );
        assert_eq!(answer.json()["code"], "0x00080096", "{query}");
        assert_eq!(answer.json()["error"], message, "{query}");
    }
}
