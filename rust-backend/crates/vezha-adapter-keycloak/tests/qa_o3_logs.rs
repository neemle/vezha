//! VEZHA-36 O3 QA (finding Q1), settled by O3b: the log volume of the session watchdog's lookup.
//!
//! The backend's `idp_standing::lookup` (the caller of `IdentityAdmin::user_account`) asks for EVERY user with an open session on EVERY
//! tick and has its own gate (one warning per 5 minutes, `note_failure`); the reference code did not go through `keycloak_exchange`, so
//! a failed lookup wrote no error line. The O3 adapter's `user_account` went through the checked `exchange`, which writes one `error!`
//! line per failed call: when O3b made the watchdog a caller, an identity-provider outage would have written one error line per user
//! per tick. O3b made `user_account` QUIET (`exchange_quiet`, `json_body_quiet`): the typed failure is all it gives, the caller logs
//! through its gate. This test pinned the problem (one line per lookup) and now pins the settlement (none), for every failure the
//! lookup can have; the other calls of the port keep their one line per failure (`logs.rs`).
//!
//! One test in this binary: the capture is process-wide, so the count is exact.

mod common;

use common::{Reply, Server, global_logs, identity};
use vezha_application::{AdminToken, IdentityAdmin, IdentityUserId};

#[tokio::test]
async fn a_failed_account_lookup_writes_no_log_line_of_its_own() {
    let logs = global_logs();
    let admin = AdminToken {
        token: "qa-admin-bearer".to_string(),
        expires_in: None,
    };
    let lookups = |what: &str| {
        logs.lines()
            .iter()
            .filter(|line| line.contains(what))
            .count()
    };

    // an answer that is a failure status (a 503, a 401, a 403, a 500): no line, the typed failure only
    for status in [503u16, 401, 403, 500] {
        let server = Server::start(move |_| Reply::status(status)).await;
        let idp = identity(&server);
        let before = lookups("Keycloak user lookup failed");
        for n in 0..5 {
            let user = IdentityUserId(format!("user-{n}"));
            assert!(idp.user_account(&admin, &user).await.is_err());
        }
        assert_eq!(
            lookups("Keycloak user lookup failed") - before,
            0,
            "status {status}: no error line per lookup"
        );
    }
    // no answer at all: no line
    let before = lookups("failed to query Keycloak user");
    let idp = identity(&Server::start(|_| Reply::Drop).await);
    for n in 0..5 {
        let user = IdentityUserId(format!("user-{n}"));
        assert!(idp.user_account(&admin, &user).await.is_err());
    }
    assert_eq!(
        lookups("failed to query Keycloak user") - before,
        0,
        "no transport line per lookup"
    );
    // a 200 whose body is not JSON: no line either (the reference said nothing about it)
    let before = lookups("failed to parse the Keycloak user");
    let idp = identity(&Server::start(|_| Reply::text(200, "<html>not json</html>")).await);
    for n in 0..5 {
        let user = IdentityUserId(format!("user-{n}"));
        assert!(idp.user_account(&admin, &user).await.is_err());
    }
    assert_eq!(
        lookups("failed to parse the Keycloak user") - before,
        0,
        "no parse line per lookup"
    );
    // the quiet call is quiet about the user and the token as well, and the loud one beside it still writes its line
    assert!(
        logs.lines()
            .iter()
            .all(|line| !line.contains("user-0") && !line.contains("qa-admin-bearer"))
    );
    let server = Server::start(|_| Reply::status(503)).await;
    let idp = identity(&server);
    let before = lookups("Keycloak user lookup failed");
    let user = IdentityUserId("user-9".to_string());
    assert!(idp.user_exists(&admin, &user).await.is_err());
    assert_eq!(
        lookups("Keycloak user lookup failed") - before,
        1,
        "`user_exists` (the sync loop's call) is NOT quiet: the same step logs its line"
    );
}
