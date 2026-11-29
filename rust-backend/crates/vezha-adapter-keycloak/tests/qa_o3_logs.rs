//! VEZHA-36 O3 QA: the log volume of the session watchdog's lookup.
//!
//! The backend's `idp_standing::lookup` (the reference of `IdentityAdmin::user_account`) does NOT go through `keycloak_exchange`: it
//! writes no error line per call, because the watchdog asks for EVERY user with an open session on EVERY tick and has its own gate
//! (one warning per 5 minutes, `note_failure`). `user_account` goes through the adapter's checked `exchange`, which writes one
//! `error!` line per failed call, like every other call of the port. Pinned here: when O3b makes `idp_standing` a caller of
//! `user_account`, an identity-provider outage writes one error line per user per tick (not one warning per 5 minutes) unless the
//! adapter or the facade changes first. See the O3b acceptance list in `rust-backend/TESTING.md`.
//!
//! One test in this binary: the capture is process-wide, so the count is exact.

mod common;

use common::{Reply, Server, global_logs, identity};
use vezha_application::{AdminToken, IdentityAdmin, IdentityUserId};

#[tokio::test]
async fn pinned_every_failed_account_lookup_writes_one_error_line() {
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

    // an answer that is a failure status (a 503, a 401, a 403, a 500): one status line per call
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
            5,
            "status {status}: one error line per lookup"
        );
    }
    // no answer at all: one transport line per call
    let before = lookups("failed to query Keycloak user");
    let idp = identity(&Server::start(|_| Reply::Drop).await);
    for n in 0..5 {
        let user = IdentityUserId(format!("user-{n}"));
        assert!(idp.user_account(&admin, &user).await.is_err());
    }
    assert_eq!(
        lookups("failed to query Keycloak user") - before,
        5,
        "one transport line per lookup"
    );
    // and the lines carry the status, not the user
    assert!(
        logs.lines()
            .iter()
            .all(|line| !line.contains("user-0") && !line.contains("qa-admin-bearer"))
    );
}
