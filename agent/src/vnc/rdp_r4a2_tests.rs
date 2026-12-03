//! VEZHA-26 R4a-2 (F11): the password of a login ends with the connect.

use super::wire_tests;
use super::*;
use crate::vnc::secret::wiped_count;

/// A password size no other test uses, so that the wipes of THIS test can be counted on the
/// thread (the test hook of `secret.rs`).
const OWN_SIZE: usize = 61;

fn login_of_own_size() -> Login {
    Login {
        username: "carol".to_owned(),
        password: Secret::new("w".repeat(OWN_SIZE)),
        domain: None,
        width: 1280,
        height: 720,
    }
}

#[test]
fn the_login_ends_with_the_connect_whichever_way_it_went() {
    // F11: the success arm cannot be run here (it needs a real RDP server: the xrdp harness of the
    // runbook), so the end of the login lives in `finish_connect`, which takes the login BY VALUE
    // and is generic over what a successful connect returns. The password must be wiped by the
    // time the call has RETURNED, not at the end of a session that runs for hours.
    for ok in [true, false] {
        let before = wiped_count(OWN_SIZE);
        let connected: Result<u8, String> = if ok { Ok(7) } else { Err("refused".to_owned()) };
        let outcome = finish_connect(connected, "s", login_of_own_size());
        assert_eq!(
            wiped_count(OWN_SIZE),
            before + 1,
            "ok={ok}: the password was not wiped when finish_connect returned"
        );
        match (ok, outcome) {
            (true, Ok(7)) => {}
            (false, Err(frame)) => assert_eq!(frame[0], TAG_STATUS),
            (_, other) => panic!("ok={ok}: unexpected {other:?}"),
        }
    }
}

#[test]
fn the_wipe_count_sees_a_dropped_login_and_nothing_else() {
    // The control of the hook: a login that is still alive has not been wiped, a dropped one has,
    // exactly once, and a buffer of another size is not counted.
    let before = wiped_count(OWN_SIZE);
    let login = login_of_own_size();
    assert_eq!(wiped_count(OWN_SIZE), before, "alive: not wiped");
    drop(login);
    assert_eq!(wiped_count(OWN_SIZE), before + 1);
    drop(Secret::new("x".repeat(OWN_SIZE + 1)));
    assert_eq!(
        wiped_count(OWN_SIZE),
        before + 1,
        "another size is not counted"
    );
}

#[tokio::test]
async fn a_session_whose_connect_fails_has_wiped_the_password_when_it_returns() {
    // The REAL `run_with_host` (nothing listens on the port): by the time the session task is done
    // the password is gone.
    let before = wiped_count(OWN_SIZE);
    let (_held, port) = wire_tests::closed_port();
    let mut s = wire_tests::session_with(port, login_of_own_size());
    wire_tests::within(10, &mut s.done).await;
    assert_eq!(wiped_count(OWN_SIZE), before + 1);
}
