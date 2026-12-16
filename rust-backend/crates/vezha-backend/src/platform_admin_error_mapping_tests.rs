//! VEZHA-92: the mapping of database errors of the platform-admin writes, and the geo-code rule,
//! tested on the functions themselves with REAL errors of a real database (the route-level
//! behaviour is in `platform_admin_constraint_tests`).
//!
//! Only two SQLSTATEs are an answer of the caller's: 23505 (unique) and 23503 (foreign key), and
//! the foreign key of a licence only when it is the one of `customer_id`. Every other database
//! error, and the same SQLSTATE of any other constraint, stays the 500 of `db_error`.

use axum::http::StatusCode;

use super::oidc_stub::SeedUser;
use super::pg_test_harness::TestDb;
use super::{ApiError, connect_postgres, geo_block_insert_error, is_valid_geo_code};

fn shape(error: &ApiError) -> (StatusCode, u64, &str) {
    (error.status, error.code, error.message.as_str())
}

const INTERNAL_GEO: (StatusCode, u64, &str) = (
    StatusCode::INTERNAL_SERVER_ERROR,
    0x00FF0002,
    "failed to create global geo block",
);

/// The geo-code rule on its own, without a database: the table of the route test.
#[test]
fn the_geo_code_rule_accepts_exactly_what_the_table_says() {
    for (level, code, accepted) in super::platform_admin_constraint_tests::geo_code_table() {
        assert_eq!(
            is_valid_geo_code(level, &code),
            accepted,
            "{level} {code:?}"
        );
    }
    // an unknown level has no valid code (the callers check the level first)
    assert!(!is_valid_geo_code("Planet", "DE"));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_licence_insert_maps_only_the_customer_foreign_key() {
    // VEZHA-29 S-RAW-11 (701.1): this test ran the insert itself and mapped the driver's error with `license_insert_error`. The insert is the
    // `Licences` port's now, which answers the same classification as a value: the foreign key of `customer_id` (and only that one) is
    // `CreateOutcome::CustomerNotFound` (the route's 400), the SQLSTATE 22008 of a start the database cannot store is `StartOutOfRange`, and
    // every other failure (the other foreign key, the primary key) is an error of the `Write` step, the 500 of `step_message`.
    use vezha_application::licences::{CreateOutcome, NewLicence, Step};
    let db = TestDb::create().await.expect("test database");
    let client = connect_postgres(db.url(), "vezha92-mapping")
        .await
        .expect("connect");
    let admin = SeedUser::new("admin92@vezha.test").platform_admin();
    admin.insert(&client).await;
    let customer = SeedUser::new("customer92@vezha.test");
    customer.insert(&client).await;
    let licences = crate::startup_tests::licences_over(db.url());
    let unknown = uuid::Uuid::new_v4();
    let new = |id: uuid::Uuid, customer: uuid::Uuid, created_by: uuid::Uuid| NewLicence {
        customer,
        level: "Total".to_string(),
        start: crate::datetime::parse_day("2030-01-01"),
        duration_months: 12,
        created_by,
        id,
    };

    // the foreign key of customer_id: the 400 of the route, a fixed text
    assert_eq!(
        licences
            .create(&new(uuid::Uuid::new_v4(), unknown, admin.id))
            .await
            .expect("a refusal is a value"),
        CreateOutcome::CustomerNotFound
    );

    // the OTHER foreign key of the table (the calling admin) is the server's own inconsistency: the 500 of the write step
    let failed = licences
        .create(&new(uuid::Uuid::new_v4(), customer.id, unknown))
        .await
        .expect_err("an unknown creator");
    assert_eq!(failed.step, Step::Write);
    assert!(
        matches!(failed.error, vezha_application::RepoError::Reference { .. }),
        "{failed}"
    );
    assert_eq!(
        crate::step_message(crate::LicenceOp::Create, failed.step),
        "failed to create license"
    );

    // a unique violation (the primary key) is not a refusal of the licence route
    let id = uuid::Uuid::new_v4();
    assert!(matches!(
        licences
            .create(&new(id, customer.id, admin.id))
            .await
            .expect("a licence"),
        CreateOutcome::Created(_)
    ));
    let failed = licences
        .create(&new(id, customer.id, admin.id))
        .await
        .expect_err("the same primary key");
    assert_eq!(failed.step, Step::Write);
    assert!(
        matches!(failed.error, vezha_application::RepoError::Conflict { .. }),
        "{failed}"
    );

    // a start the database cannot store is the route's own 400, nothing written
    let mut early = new(uuid::Uuid::new_v4(), customer.id, admin.id);
    early.start = crate::datetime::parse_day("-4713-11-23");
    assert_eq!(
        licences.create(&early).await.expect("a refusal is a value"),
        CreateOutcome::StartOutOfRange
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_geo_block_insert_maps_only_the_unique_violation() {
    let db = TestDb::create().await.expect("test database");
    let client = connect_postgres(db.url(), "vezha92-mapping")
        .await
        .expect("connect");
    let customer = SeedUser::new("geo92@vezha.test");
    customer.insert(&client).await;
    let global = "INSERT INTO global_geo_blocks (id, level, code, block_type) \
                  VALUES ($1, 'Country', 'DE', 'Total')";
    client
        .execute(global, &[&uuid::Uuid::new_v4()])
        .await
        .expect("a global geo block");

    // the unique index of the global table: the 409, a fixed text
    let err = client
        .execute(global, &[&uuid::Uuid::new_v4()])
        .await
        .expect_err("the same block");
    assert_eq!(
        err.code(),
        Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION)
    );
    let mapped = geo_block_insert_error("failed to create global geo block", err);
    assert_eq!(
        shape(&mapped),
        (StatusCode::CONFLICT, 0x00080093, "geo block already exists")
    );

    // the unique index of the per-user table (the plain INSERT, without ON CONFLICT) maps too
    let user = "INSERT INTO geo_blocks (id, customer_id, level, code) \
                VALUES ($1, $2, 'Country', 'DE')";
    client
        .execute(user, &[&uuid::Uuid::new_v4(), &customer.id])
        .await
        .expect("a geo block");
    let err = client
        .execute(user, &[&uuid::Uuid::new_v4(), &customer.id])
        .await
        .expect_err("the same block");
    assert_eq!(
        shape(&geo_block_insert_error("failed to create geo block", err)).0,
        StatusCode::CONFLICT
    );

    // a foreign key, a NOT NULL violation and a malformed value are NOT a duplicate: 500
    let err = client
        .execute(user, &[&uuid::Uuid::new_v4(), &uuid::Uuid::new_v4()])
        .await
        .expect_err("an unknown user");
    assert_eq!(
        err.code(),
        Some(&tokio_postgres::error::SqlState::FOREIGN_KEY_VIOLATION)
    );
    assert_eq!(
        shape(&geo_block_insert_error(
            "failed to create global geo block",
            err
        )),
        INTERNAL_GEO
    );
    let err = client
        .execute(
            "INSERT INTO global_geo_blocks (id, level, code, block_type) \
             VALUES ($1, 'Country', NULL, 'Total')",
            &[&uuid::Uuid::new_v4()],
        )
        .await
        .expect_err("no code");
    assert_eq!(
        err.code(),
        Some(&tokio_postgres::error::SqlState::NOT_NULL_VIOLATION)
    );
    assert_eq!(
        shape(&geo_block_insert_error(
            "failed to create global geo block",
            err
        )),
        INTERNAL_GEO
    );
    let err = client
        .query("SELECT 'not-a-uuid'::uuid", &[])
        .await
        .expect_err("a malformed value");
    assert_eq!(
        shape(&geo_block_insert_error(
            "failed to create global geo block",
            err
        )),
        INTERNAL_GEO
    );
}
