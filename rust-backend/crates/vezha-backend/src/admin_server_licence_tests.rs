//! The licence the platform-admin server list shows as a server's active one (VEZHA-100).
//!
//! `GET /api/platform-admin/servers` used to take the newest assignment that was not deactivated
//! (licence active, not deleted) WITHOUT looking at its start date or its licence's dates: a
//! licence whose assignment starts in 2099 was listed as the active one, with its level and its
//! days remaining. The list now asks `licence_resolver::first_in_force`, which is built on the
//! predicate the agent handshake's entitlement check uses (`in_force`), judged on the database's
//! own `CURRENT_DATE` read in the same statement as the assignments.
//!
//! The plain-tier tests of `first_in_force` are in `licence_resolver_tests.rs`. The tests here
//! need a Postgres (`#[ignore]`d, see rust-backend/TESTING.md): they seed servers, licences and
//! assignments with dates RELATIVE to the database's today (`CURRENT_DATE + n`), so the clock
//! is the database's and the boundary at the start day is exact on any day the suite runs.

use super::pg_test_harness::TestDb;
use super::*;

/// What the list shows of a server's licence: `(activeLicenseLevel, activeLicenseId,
/// licenseDaysRemaining)`.
type Shown = (Option<String>, Option<String>, Option<i64>);

struct World {
    _db: TestDb,
    client: tokio_postgres::Client,
    cluster_id: Uuid,
    owner_id: Uuid,
    admin_id: Uuid,
}

impl World {
    async fn new() -> World {
        let db = TestDb::create().await.expect("a test database");
        let fx = crate::oidc_stub::AuthFixture::seed(&db).await;
        let client = connect_postgres(db.url(), "admin-server-licence")
            .await
            .expect("connect to the test database");
        World {
            _db: db,
            client,
            cluster_id: fx.cluster_id,
            owner_id: fx.owner.id,
            admin_id: fx.platform_admin.id,
        }
    }

    async fn server(&self, name: &str) -> Uuid {
        let id = Uuid::new_v4();
        self.client
            .execute(
                "INSERT INTO servers (id, cluster_id, name, created_at) VALUES ($1, $2, $3, NOW())",
                &[&id, &self.cluster_id, &name],
            )
            .await
            .expect("insert a server");
        id
    }

    /// A licence of `level` that starts on `start` and ends on `end` (SQL date expressions such
    /// as `CURRENT_DATE - 5`); `extra` is a SQL `SET` list for the other columns of the row
    /// (`paused_at = NOW()`), empty for none.
    async fn licence(&self, level: &str, start: &str, end: &str, extra: &str) -> Uuid {
        let id = Uuid::new_v4();
        self.client
            .execute(
                &format!(
                    "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, \
                                           end_date, created_by_user_id) \
                     VALUES ($1, $2, $3, {start}, 12, {end}, $4)"
                ),
                &[&id, &self.owner_id, &level, &self.admin_id],
            )
            .await
            .expect("insert a licence");
        if !extra.is_empty() {
            self.client
                .execute(
                    &format!("UPDATE licenses SET {extra} WHERE id = $1"),
                    &[&id],
                )
                .await
                .expect("update the licence");
        }
        id
    }

    /// Assigns `licence` to `server`, activating on the SQL date expression `activates`; a
    /// later `age` makes the row newer (the order of the rows in one day is by `created_at`).
    async fn assign(&self, server: Uuid, licence: Uuid, activates: &str, deactivated: bool) {
        self.client
            .execute(
                &format!(
                    "INSERT INTO server_license_assignments \
                       (id, server_id, license_id, activates_at, deactivated_at) \
                     VALUES ($1, $2, $3, {activates}, {})",
                    if deactivated { "CURRENT_DATE" } else { "NULL" }
                ),
                &[&Uuid::new_v4(), &server, &licence],
            )
            .await
            .expect("insert an assignment");
    }

    /// The licence fields of `server`'s row in the list the route builds (all servers, no filter
    /// but the cluster).
    async fn shown(&self, server: Uuid) -> Shown {
        let Json(rows) =
            list_admin_servers_db(&self.client, None, Some(&self.cluster_id.to_string()))
                .await
                .unwrap_or_else(|_| panic!("the server list failed"));
        let row = rows
            .iter()
            .find(|r| r.id == server.to_string())
            .expect("the server is listed");
        (
            row.active_license_level.clone(),
            row.active_license_id.clone(),
            row.license_days_remaining,
        )
    }
}

fn none() -> Shown {
    (None, None, None)
}

fn is_none(shown: &Shown) -> bool {
    *shown == none()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_licence_that_starts_in_2099_is_not_shown_as_the_active_one() {
    let w = World::new().await;
    let app = w.server("app-01").await;
    // the shape of the VEZHA-46 fixture: a valid licence (2020 to 2099), assigned from 2099
    let licence = w
        .licence("Level360", "DATE '2020-01-01'", "DATE '2099-12-31'", "")
        .await;
    w.assign(app, licence, "DATE '2099-01-01'", false).await;
    assert_eq!(
        w.shown(app).await,
        none(),
        "an assignment that has not started is not the active licence"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_assignment_that_has_started_is_shown_with_its_level_id_and_days_remaining() {
    let w = World::new().await;
    let server = w.server("web-01").await;
    let licence = w
        .licence("Level360", "CURRENT_DATE - 10", "CURRENT_DATE + 40", "")
        .await;
    w.assign(server, licence, "CURRENT_DATE - 10", false).await;
    assert_eq!(
        w.shown(server).await,
        (
            Some("Level360".to_string()),
            Some(licence.to_string()),
            Some(40)
        ),
        "the level text as stored, the licence id, end date minus the database's today"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_expired_licence_is_not_shown_and_one_that_ends_today_still_is() {
    let w = World::new().await;
    let expired = w.server("expired").await;
    let last_day = w.server("last-day").await;
    let ended = w
        .licence("Total", "CURRENT_DATE - 30", "CURRENT_DATE - 1", "")
        .await;
    let ends_today = w
        .licence("Total", "CURRENT_DATE - 30", "CURRENT_DATE", "")
        .await;
    w.assign(expired, ended, "CURRENT_DATE - 30", false).await;
    w.assign(last_day, ends_today, "CURRENT_DATE - 30", false)
        .await;
    assert!(
        is_none(&w.shown(expired).await),
        "a licence that ended yesterday is not active"
    );
    assert_eq!(
        w.shown(last_day).await,
        (
            Some("Total".to_string()),
            Some(ends_today.to_string()),
            Some(0)
        ),
        "the end date is the last valid day (no grace day, no cut-off hour)"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn of_a_past_and_a_future_assignment_the_started_one_is_shown() {
    let w = World::new().await;
    let server = w.server("two").await;
    let current = w
        .licence("Total", "CURRENT_DATE - 100", "CURRENT_DATE + 20", "")
        .await;
    let future = w
        .licence("Level360", "CURRENT_DATE - 100", "DATE '2099-12-31'", "")
        .await;
    w.assign(server, current, "CURRENT_DATE - 100", false).await;
    // the NEWEST assignment (the one the old query took) is the one that has not started
    w.assign(server, future, "DATE '2099-01-01'", false).await;
    assert_eq!(
        w.shown(server).await,
        (
            Some("Total".to_string()),
            Some(current.to_string()),
            Some(20)
        ),
        "the future assignment is skipped, the started one is the active licence"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_start_instant_is_the_day_of_activation_exactly() {
    // the clock is the database's CURRENT_DATE; the boundary is placed around it
    let w = World::new().await;
    let today = w.server("starts-today").await;
    let tomorrow = w.server("starts-tomorrow").await;
    let licence = w
        .licence("Level720", "CURRENT_DATE - 5", "CURRENT_DATE + 5", "")
        .await;
    w.assign(today, licence, "CURRENT_DATE", false).await;
    w.assign(tomorrow, licence, "CURRENT_DATE + 1", false).await;
    assert_eq!(
        w.shown(today).await,
        (
            Some("Level720".to_string()),
            Some(licence.to_string()),
            Some(5)
        ),
        "an assignment that activates today is in force today"
    );
    assert!(
        is_none(&w.shown(tomorrow).await),
        "an assignment that activates tomorrow is not"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_licence_whose_own_start_date_is_in_the_future_is_not_shown() {
    let w = World::new().await;
    let server = w.server("licence-not-started").await;
    let licence = w
        .licence("Total", "CURRENT_DATE + 3", "CURRENT_DATE + 400", "")
        .await;
    // the assignment has begun, the licence has not (the check the old query never made)
    w.assign(server, licence, "CURRENT_DATE - 1", false).await;
    assert!(is_none(&w.shown(server).await));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn paused_cancelled_deleted_and_deactivated_licences_are_not_shown() {
    let w = World::new().await;
    let live = ("CURRENT_DATE - 10", "CURRENT_DATE + 10");
    let mut cases: Vec<(&str, Uuid)> = Vec::new();
    for (label, extra) in [
        ("paused", "paused_at = NOW()"),
        ("cancelled", "is_active = FALSE, cancelled_at = NOW()"),
        ("deleted", "deleted_at = NOW()"),
    ] {
        let server = w.server(label).await;
        let licence = w.licence("Total", live.0, live.1, extra).await;
        w.assign(server, licence, "CURRENT_DATE - 10", false).await;
        cases.push((label, server));
    }
    let deactivated = w.server("deactivated").await;
    let licence = w.licence("Total", live.0, live.1, "").await;
    w.assign(deactivated, licence, "CURRENT_DATE - 10", true)
        .await;
    cases.push(("deactivated", deactivated));
    for (label, server) in cases {
        assert!(
            is_none(&w.shown(server).await),
            "a {label} licence is not the active one"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_with_licences_in_force_is_listed_as_it_was_the_newest_assignment_wins() {
    // byte-identical for a server that holds a currently valid licence: of several in force the
    // list still shows the newest activation (not the entitlement winner, an owner decision),
    // and a level the resolver would not entitle (Free, an unknown text) is still shown
    let w = World::new().await;
    let server = w.server("several").await;
    let older = w
        .licence("Total", "CURRENT_DATE - 50", "CURRENT_DATE + 50", "")
        .await;
    let newer = w
        .licence("Level360", "CURRENT_DATE - 5", "CURRENT_DATE + 7", "")
        .await;
    w.assign(server, older, "CURRENT_DATE - 50", false).await;
    w.assign(server, newer, "CURRENT_DATE - 5", false).await;
    assert_eq!(
        w.shown(server).await,
        (
            Some("Level360".to_string()),
            Some(newer.to_string()),
            Some(7)
        )
    );

    let free = w.server("free").await;
    let free_licence = w
        .licence("Free", "CURRENT_DATE - 5", "CURRENT_DATE + 9", "")
        .await;
    w.assign(free, free_licence, "CURRENT_DATE - 5", false)
        .await;
    assert_eq!(
        w.shown(free).await,
        (
            Some("Free".to_string()),
            Some(free_licence.to_string()),
            Some(9)
        )
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_without_any_assignment_and_the_empty_list_are_unchanged() {
    let w = World::new().await;
    let Json(empty) = list_admin_servers_db(&w.client, None, Some(&w.cluster_id.to_string()))
        .await
        .unwrap_or_else(|_| panic!("the server list failed"));
    assert!(empty.is_empty());
    let bare = w.server("bare").await;
    assert!(is_none(&w.shown(bare).await));
}
