//! Independent QA of step (f) (VEZHA-33 S1): no pooled connection is held across external I/O. The dev
//! proved it for `ensure_oidc_user_db` and the Keycloak writes; the mail relay of `send_channel_otp` and
//! the NATS announcements had no test. A mail relay that never answers can be staged (`MailMode::Hang`),
//! a NATS publish cannot be blocked deterministically (core NATS enqueues), so for those three sites the
//! order is pinned in the source, the way the suite pins other structural facts.

use super::*;

/// A send-otp parked in the mail relay holds no connection of the pool: the pool is idle while the
/// request waits for the relay (before step (f) the handler kept its `PgConn` for the whole send, up to
/// the SMTP bound).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_send_otp_parked_in_the_mail_relay_holds_no_pooled_connection() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Hang), &TestDirs::create()).await;
    let parked = send_parked_in_the_mail(&built).await;
    let pool = &built.app.state.business_db;
    // other tasks (a session tick) may use a connection for a moment: wait for the pool to be idle,
    // which a handler that kept its connection would never allow
    let mut idle = false;
    for _ in 0..150 {
        if pool.stats().in_use == 0 {
            idle = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        idle,
        "a connection is held while the request waits for the mail relay: {:?}",
        pool.stats()
    );
    drop(parked);
}

/// The text of the function `name` of `main.rs`, from its `async fn` line to the next top-level item.
fn function_body(source: &str, name: &str) -> String {
    let start = source
        .find(&format!("\nasync fn {name}("))
        .unwrap_or_else(|| panic!("no `async fn {name}`"));
    let rest = &source[start + 1..];
    let end = rest[1..].find("\n}\n").map(|n| n + 4).unwrap_or(rest.len());
    rest[..end].to_string()
}

/// The three handlers that announce a rule change on NATS give the connection back first
/// (`drop(_pool_guard)` before `announce_rules_changed`): a structural pin, in the order of the text.
#[test]
fn qa_the_nats_announcements_come_after_the_connection_is_given_back() {
    let source = crate::source_corpus::MAIN;
    for name in ["delete_cluster", "create_alert_rule", "delete_alert_rule"] {
        let body = function_body(source, name);
        let announce = body
            .find("alert_eval::announce_rules_changed(")
            .unwrap_or_else(|| panic!("{name}: no announcement"));
        let drop_guard = body
            .find("drop(_pool_guard);")
            .unwrap_or_else(|| panic!("{name}: the connection is never given back"));
        assert!(
            drop_guard < announce,
            "{name}: `drop(_pool_guard)` must come before the NATS announcement"
        );
        // and it is not conditional: the same indentation as the announcement that follows it
        let indent = |at: usize| {
            let line_start = body[..at].rfind('\n').map_or(0, |n| n + 1);
            body[line_start..at].len()
        };
        assert_eq!(
            indent(drop_guard),
            indent(announce),
            "{name}: `drop(_pool_guard)` is inside a branch (a different indentation than the announcement)"
        );
    }
}

/// `send_channel_otp` gives its connection back before the mail relay is called and takes one again to
/// store the code (a pin, in the order of the text; the behaviour is the test above).
#[test]
fn qa_send_channel_otp_gives_the_connection_back_before_the_mail() {
    let source = crate::source_corpus::MAIN;
    let body = function_body(source, "send_channel_otp");
    let mail = body
        .find("send_verification_email(")
        .expect("the mail is sent");
    // VEZHA-29 S-RAW-12: the handler holds NO connection of its own any more: every call of the port takes one for the length of its
    // statements and gives it back before it returns, so nothing is held across the relay. The pin is that the handler names no pool
    // handle, and that the code is stored by a port call AFTER the mail.
    assert!(
        !body.contains("_pool_guard") && !body.contains("pool.get()"),
        "the handler holds no connection across the mail relay"
    );
    let store = body[mail..]
        .find(".store_verification_code(")
        .expect("the store of the code is a call of the port, after the mail");
    assert!(store > 0, "and the code is stored after the mail");
}
