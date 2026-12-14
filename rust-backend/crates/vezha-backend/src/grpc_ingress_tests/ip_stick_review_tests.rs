//! VEZHA-1 TL review (run 3): the findings of the review of the `ip_stick_mode` enforcement and
//! the admin servers table, over the real ingress and the real policy resolver (the first
//! suite is `ip_stick_tests`; its helpers are shared).
//!
//! * F1: the admin list shows the pin (`pinnedIp`) and the LIVE `ipMismatchIgnored` flag; each
//!   ignored server is named in the log;
//! * F3: an address the policy ignored for a geo block is never pinned;
//! * F5: the pin statement is skipped when nothing can change;
//! * F7: of two hellos that race for the first pin only the winner is Active;
//! * F6 / F8: a row lock held on the server does not hold the PolicyUpdate back.
//!
//! The race of F7 is proved twice: with a FIXED interleaving (both policies are read before
//! either pin is written: deterministic), and with two real concurrent hellos many times (the
//! assertion holds whichever way each race goes).

use super::ip_stick_tests::{
    IP_MISMATCH, NEW, OLD, assert_active, assert_mismatch, hello_from, next_policy, pinned_of,
    set_stick,
};
use super::*;

/// The platform-admin server list, as the admin UI reads it.
async fn admin_list(world: &World) -> Vec<serde_json::Value> {
    let root = world.app.stub.mint(
        &crate::oidc_stub::TokenSpec::user("root@vezha.test")
            .sub(world.id("root"))
            .admin(),
    );
    let response = world
        .app
        .fetch(
            TestRequest::new("GET", "/api/platform-admin/servers")
                .bearer(&root)
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(response.status.as_u16(), 200, "{}", response.text());
    response.json().as_array().expect("a list").clone()
}

/// The list row of `server`.
async fn list_row(world: &World, server: &str) -> serde_json::Value {
    let id = world.id(server).to_string();
    admin_list(world)
        .await
        .into_iter()
        .find(|row| row["id"] == id.as_str())
        .unwrap_or_else(|| panic!("{server} is in the list"))
}

async fn wait_pinned(world: &World, server: &str, want: &str) {
    within("the pin to land", STEP, async {
        while pinned_of(world, server).await.as_deref() != Some(want) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// F1: the admin list tells that a server is being ignored for its address. `pinnedIp` is the
/// stored pin (`null` for none or an empty text), `ipMismatchIgnored` is LIVE from the hub: true
/// while a stream of the server is decided Ignore / IP_MISMATCH, cleared when the decision
/// changes at a refresh and when the stream closes; `ingestMode` (the stored column) is the
/// same before and during.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_admin_list_shows_the_pin_and_the_live_ip_mismatch_flag() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");

    // no stream: the pin is shown, nothing is being ignored (the flag is live, not derived)
    set_stick(&world, "s_total", false, Some(OLD)).await;
    let quiet = list_row(&world, "s_total").await;
    assert_eq!(quiet["pinnedIp"], OLD, "{quiet}");
    assert_eq!(quiet["ipStickMode"], false, "{quiet}");
    assert_eq!(
        quiet["ipMismatchIgnored"], false,
        "no stream, nothing ignored: {quiet}"
    );
    let stored_ingest = quiet["ingestMode"].clone();
    // no pin: null, and an empty text is null too
    set_stick(&world, "s_360", true, None).await;
    set_stick(&world, "s_720", true, Some("")).await;
    for name in ["s_360", "s_720"] {
        let row = list_row(&world, name).await;
        assert!(row["pinnedIp"].is_null(), "{name}: {row}");
        assert_eq!(row["ipMismatchIgnored"], false, "{name}: {row}");
    }

    // a stream from another address is told Ignore / IP_MISMATCH: the flag is on, the stored
    // ingest column is untouched, the other servers are not flagged
    let mut stream = ingress
        .open_stream(
            Some(hello_message(default_hello(server))),
            &[("x-forwarded-for", NEW)],
        )
        .await
        .expect("open");
    assert_mismatch(&stream.welcome().await, "the hello");
    wait_online(&hub, server).await;
    let ignored = list_row(&world, "s_total").await;
    assert_eq!(ignored["ipMismatchIgnored"], true, "{ignored}");
    assert_eq!(ignored["pinnedIp"], OLD, "{ignored}");
    assert_eq!(
        ignored["ingestMode"], stored_ingest,
        "the column keeps its meaning: {ignored}"
    );
    for row in admin_list(&world).await {
        if row["id"] != server.to_string().as_str() {
            assert_eq!(
                row["ipMismatchIgnored"], false,
                "only the ignored server: {row}"
            );
        }
    }

    // the admin moves the pin to the stream's address: the next refresh is Active and the flag
    // goes off on the same stream
    set_stick(&world, "s_total", false, Some(NEW)).await;
    jump_clock(Duration::from_secs(31)).await;
    let policy = next_policy(&mut stream).await;
    assert_eq!(
        policy.ingest_mode,
        grpc::IngestMode::Active as i32,
        "{policy:?}"
    );
    let accepted = list_row(&world, "s_total").await;
    assert_eq!(
        accepted["ipMismatchIgnored"], false,
        "the decision changed: {accepted}"
    );
    assert_eq!(accepted["pinnedIp"], NEW, "{accepted}");

    // and back: the pin elsewhere again, the next refresh ignores, the flag is on again
    set_stick(&world, "s_total", false, Some(OLD)).await;
    jump_clock(Duration::from_secs(30)).await;
    let policy = next_policy(&mut stream).await;
    assert_eq!(policy.ignore_reasons, [IP_MISMATCH], "{policy:?}");
    assert_eq!(list_row(&world, "s_total").await["ipMismatchIgnored"], true);

    // the stream closes: nothing is being ignored any more (the gate goes with the stream)
    drop(stream);
    wait_offline(&hub, server).await;
    let closed = list_row(&world, "s_total").await;
    assert_eq!(
        closed["ipMismatchIgnored"], false,
        "the stream is gone: {closed}"
    );
    assert_eq!(closed["pinnedIp"], OLD, "{closed}");
}

/// F1: the reason is the flag, whatever its position among the reasons (a paused server that is
/// also elsewhere lists the pause first), and a pause alone is not an address mismatch.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_flag_is_on_when_the_mismatch_is_not_the_first_reason() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    world
        .exec(&format!(
            "UPDATE servers SET platform_paused = TRUE WHERE id = '{server}'"
        ))
        .await;
    set_stick(&world, "s_total", false, Some(OLD)).await;
    let mut stream = ingress
        .open_stream(
            Some(hello_message(default_hello(server))),
            &[("x-forwarded-for", NEW)],
        )
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    assert_eq!(
        welcome.ignore_reasons,
        [grpc::IgnoreReason::PlatformPaused as i32, IP_MISMATCH]
    );
    wait_online(&hub, server).await;
    assert_eq!(list_row(&world, "s_total").await["ipMismatchIgnored"], true);

    drop(stream);
    wait_offline(&hub, server).await;
    let mut stream = ingress
        .open_stream(
            Some(hello_message(default_hello(server))),
            &[("x-forwarded-for", OLD)],
        )
        .await
        .expect("open");
    assert_eq!(
        stream.welcome().await.ignore_reasons,
        [grpc::IgnoreReason::PlatformPaused as i32]
    );
    wait_online(&hub, server).await;
    assert_eq!(
        list_row(&world, "s_total").await["ipMismatchIgnored"],
        false,
        "paused for another reason is not an address mismatch"
    );
}

/// F1: several ignored servers are each named in the log (one gate per server, still rate
/// limited): the first server's line does not swallow the second's.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn each_ignored_server_is_named_in_the_log_once_per_interval() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    for name in ["s_total", "s_360"] {
        set_stick(&world, name, false, Some(OLD)).await;
    }
    for name in ["s_total", "s_360"] {
        assert_mismatch(&hello_from(&world, &ingress, name, NEW, "").await, name);
    }
    // the same server again at once: held back (rate limited), not a second line
    assert_mismatch(
        &hello_from(&world, &ingress, "s_total", NEW, "").await,
        "again",
    );
    let text = log.text();
    for name in ["s_total", "s_360"] {
        let id = world.id(name).to_string();
        let lines = text
            .lines()
            .filter(|l| l.contains(&id) && l.contains("IP_MISMATCH"))
            .count();
        assert_eq!(
            lines, 1,
            "{name} is named exactly once in the window:\n{text}"
        );
    }
}

fn geo_options() -> IngressOptions {
    IngressOptions {
        geoip: Some(Arc::new(build_geoip(&geo_entries()))),
        nats: None,
        redis: None,
    }
}

/// 192.0.2.0/24 is RU (blocked globally by `seed_geo_rules`); 198.51.100.0/24 is DE.
const BLOCKED: &str = "192.0.2.1";
const LEGIT: &str = "198.51.100.7";

/// F3: the pin is not written for a hello that was admitted but Ignored for a geo block. The
/// first hello of a server (mode FALSE, no pin) from a blocked address leaves `pinned_ip` NULL,
/// and the legitimate address then pins and is Active; a blocked address does not replace the
/// pin of a server that may move (mode TRUE) either.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_geo_blocked_address_is_never_pinned() {
    let world = World::create().await;
    world.seed_geo_rules().await;
    let ingress = Ingress::start_with(&world.app.state, geo_options()).await;

    set_stick(&world, "s_total", false, None).await;
    let blocked = hello_from(&world, &ingress, "s_total", BLOCKED, "").await;
    assert_eq!(blocked.admission, ADMITTED, "{blocked:?}");
    assert_eq!(
        blocked.ingest_mode,
        grpc::IngestMode::Ignore as i32,
        "{blocked:?}"
    );
    assert_eq!(
        blocked.ignore_reasons,
        [grpc::IgnoreReason::GeoBlocked as i32],
        "{blocked:?}"
    );
    assert_eq!(
        pinned_of(&world, "s_total").await,
        None,
        "the blocked address did not become the pin"
    );
    // again: still nothing
    hello_from(&world, &ingress, "s_total", BLOCKED, "").await;
    assert_eq!(pinned_of(&world, "s_total").await, None);

    // the legitimate address now pins (the first address that is allowed) and is Active
    assert_active(
        &hello_from(&world, &ingress, "s_total", LEGIT, "").await,
        "the legitimate first address",
    );
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(LEGIT));
    // the blocked address is both blocked AND a stranger now; the pin is the legitimate one
    let both = hello_from(&world, &ingress, "s_total", BLOCKED, "").await;
    assert_eq!(
        both.ignore_reasons,
        [grpc::IgnoreReason::GeoBlocked as i32, IP_MISMATCH],
        "{both:?}"
    );
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(LEGIT));

    // a server that MAY move: a blocked address does not take the pin from the legitimate one
    set_stick(&world, "s_total", true, Some(LEGIT)).await;
    let blocked = hello_from(&world, &ingress, "s_total", BLOCKED, "").await;
    assert_eq!(
        blocked.ignore_reasons,
        [grpc::IgnoreReason::GeoBlocked as i32],
        "{blocked:?}"
    );
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(LEGIT));
    // and with no pin at all it stays none (mode TRUE)
    set_stick(&world, "s_total", true, None).await;
    hello_from(&world, &ingress, "s_total", BLOCKED, "").await;
    assert_eq!(pinned_of(&world, "s_total").await, None);
}

/// F3 (decision, TESTING.md): the other ignore reasons DO pin: a paused server, or one whose
/// licence ended, is admitted and authenticated like any other, and the pin records where it was
/// first seen.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_paused_or_unlicensed_server_still_pins_its_first_address() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    world
        .exec(&format!(
            "UPDATE servers SET platform_paused = TRUE WHERE id = '{}'",
            world.id("s_total")
        ))
        .await;
    set_stick(&world, "s_total", false, None).await;
    let w = hello_from(&world, &ingress, "s_total", OLD, "").await;
    assert_eq!(
        w.ignore_reasons,
        [grpc::IgnoreReason::PlatformPaused as i32]
    );
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(OLD));
    // from now on another address is a stranger, paused or not
    let w = hello_from(&world, &ingress, "s_total", NEW, "").await;
    assert_eq!(
        w.ignore_reasons,
        [grpc::IgnoreReason::PlatformPaused as i32, IP_MISMATCH]
    );
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(OLD));
    // no licence at all (reason LicenseExpired)
    set_stick(&world, "s_nolic", false, None).await;
    let w = hello_from(&world, &ingress, "s_nolic", OLD, "").await;
    assert_eq!(
        w.ignore_reasons,
        [grpc::IgnoreReason::LicenseExpired as i32]
    );
    assert_eq!(pinned_of(&world, "s_nolic").await.as_deref(), Some(OLD));
}

/// F5: the pin statement runs only when it can change something. The policy statement of the
/// hello (and of every refresh) already read the pin and the mode.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_pin_statement_is_skipped_when_nothing_can_change() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let server = world.id("s_total");
    let tried = || crate::grpc_modes::pin_writes_tried(server);

    // mode TRUE, the pin is already this address: no statement
    set_stick(&world, "s_total", true, Some(OLD)).await;
    for _ in 0..3 {
        assert_active(
            &hello_from(&world, &ingress, "s_total", OLD, "").await,
            "same",
        );
    }
    assert_eq!(
        tried(),
        0,
        "a steady server writes nothing and asks nothing"
    );
    // the same address spelled as an IPv4-mapped IPv6 one is the same canonical text
    assert_active(
        &hello_from(&world, &ingress, "s_total", "::ffff:203.0.113.50", "").await,
        "mapped",
    );
    assert_eq!(tried(), 0);
    // mode TRUE, another address: one statement, and the pin moved
    assert_active(
        &hello_from(&world, &ingress, "s_total", NEW, "").await,
        "moved",
    );
    assert_eq!(tried(), 1);
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(NEW));

    // mode FALSE with a pin: never a statement, from the pin or from a stranger
    set_stick(&world, "s_total", false, Some(OLD)).await;
    assert_active(
        &hello_from(&world, &ingress, "s_total", OLD, "").await,
        "pinned",
    );
    assert_mismatch(
        &hello_from(&world, &ingress, "s_total", NEW, "").await,
        "stranger",
    );
    assert_eq!(tried(), 1, "mode FALSE and a pin: nothing to do");
    // mode FALSE with no pin: one statement
    set_stick(&world, "s_total", false, None).await;
    assert_active(
        &hello_from(&world, &ingress, "s_total", OLD, "").await,
        "first",
    );
    assert_eq!(tried(), 2);
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(OLD));
}

/// F5 on a live stream: refreshes of a steady stream run no pin statement, a refresh that has
/// something to pin runs one.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_steady_live_stream_runs_no_pin_statement_at_its_refreshes() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let tried = || crate::grpc_modes::pin_writes_tried(server);

    set_stick(&world, "s_total", true, Some(NEW)).await;
    let mut stream = ingress
        .open_stream(
            Some(hello_message(default_hello(server))),
            &[("x-forwarded-for", NEW)],
        )
        .await
        .expect("open");
    assert_active(&stream.welcome().await, "the hello");
    wait_online(&hub, server).await;
    for _ in 0..3 {
        jump_clock(Duration::from_secs(31)).await;
        next_policy(&mut stream).await;
    }
    assert_eq!(
        tried(),
        0,
        "three refreshes of a stream at its pinned address"
    );

    // the pin is moved away (an admin's edit): the next refresh has something to pin
    set_stick(&world, "s_total", true, Some(OLD)).await;
    jump_clock(Duration::from_secs(31)).await;
    next_policy(&mut stream).await;
    assert_eq!(tried(), 1);
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(NEW));
    // and the next one is steady again
    jump_clock(Duration::from_secs(30)).await;
    next_policy(&mut stream).await;
    assert_eq!(tried(), 1);
}

/// The policy as a hello reads it (the first half of its admission).
async fn read_policy(world: &World, server: &str, ip: &str) -> crate::grpc_modes::ServerPolicy {
    crate::grpc_modes::resolve_hello_policy(
        world.runtime(),
        world.id(server),
        Some(ip.parse().expect("an address")),
        None,
    )
    .await
    .expect("the policy")
}

/// The pin step of that hello (the second half; `resolve_admission` runs the same function).
async fn settle(
    world: &World,
    server: &str,
    ip: &str,
    policy: &mut crate::grpc_modes::ServerPolicy,
) {
    crate::grpc_modes::settle_hello_pin(
        world.runtime(),
        world.id(server),
        Some(ip.parse().expect("an address")),
        policy,
    )
    .await;
}

/// F7, DETERMINISTIC: two hellos of a server with the mode FALSE and no pin both READ the policy
/// before either has pinned (both would be Active); the first to pin wins, the other is told
/// Ignore / IP_MISMATCH with the pin that stands. The interleaving is fixed, so this does not
/// depend on timing; both addresses are the winner in turn.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn of_two_hellos_that_read_no_pin_only_the_one_that_pins_first_is_active() {
    let world = World::create().await;
    for (first, second) in [(OLD, NEW), (NEW, OLD)] {
        set_stick(&world, "s_total", false, None).await;
        // both read the policy while nothing is pinned: both would be Active
        let mut a = read_policy(&world, "s_total", first).await;
        let mut b = read_policy(&world, "s_total", second).await;
        assert_eq!(a.ingest_mode, 1, "A reads no pin: Active");
        assert_eq!(b.ingest_mode, 1, "B reads no pin: Active");
        // A pins first
        settle(&world, "s_total", first, &mut a).await;
        assert_eq!(a.ingest_mode, 1, "the winner stays Active");
        assert!(a.ignore_reasons.is_empty());
        assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(first));
        // B's pin finds the winner's: it is re-decided against it
        settle(&world, "s_total", second, &mut b).await;
        assert_eq!(b.ingest_mode, 2, "the loser is no longer Active");
        assert_eq!(b.ignore_reasons, [IP_MISMATCH]);
        assert_eq!(b.pinned_ip, first, "and is told the pin that stands");
        assert_eq!(
            pinned_of(&world, "s_total").await.as_deref(),
            Some(first),
            "the loser did not replace the winner's pin"
        );
    }
}

/// F7: the same race through the real ingress, two hellos at once, many times: whichever
/// interleaving happens, EXACTLY ONE of the two is Active (the address that stands as the pin),
/// the other is Ignore / IP_MISMATCH. Nothing here depends on who wins.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn racing_hellos_of_one_server_leave_exactly_one_active_address() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    for round in 0..16 {
        set_stick(&world, "s_total", false, None).await;
        let hello = |xff: &'static str| {
            let ingress = &ingress;
            async move {
                let mut stream = ingress
                    .open_stream(
                        Some(hello_message(default_hello(server))),
                        &[("x-forwarded-for", xff)],
                    )
                    .await
                    .expect("open");
                let welcome = stream.welcome().await;
                (welcome, stream)
            }
        };
        let ((wa, sa), (wb, sb)) = tokio::join!(hello(OLD), hello(NEW));
        let pin = pinned_of(&world, "s_total").await.expect("someone pinned");
        assert!(pin == OLD || pin == NEW, "{pin}");
        let (active, ignored) = if pin == OLD { (&wa, &wb) } else { (&wb, &wa) };
        assert_active(active, &format!("round {round}: the address that stands"));
        assert_mismatch(ignored, &format!("round {round}: the other address"));
        drop((sa, sb));
        wait_offline(&hub, server).await;
    }
}

/// F6 / F8: a row lock on the server (an admin's long transaction) makes the pin wait; the
/// refresh does not wait for it beyond its own bound: the PolicyUpdate is sent, and the pin lands
/// once the lock is gone.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_locked_server_row_does_not_hold_the_policy_update_back() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");

    set_stick(&world, "s_total", true, Some(NEW)).await;
    let mut stream = ingress
        .open_stream(
            Some(hello_message(default_hello(server))),
            &[("x-forwarded-for", NEW)],
        )
        .await
        .expect("open");
    assert_active(&stream.welcome().await, "the hello");
    wait_online(&hub, server).await;

    // the pin is elsewhere, so the next refresh wants to write; the row is locked by another
    // session (this probe connection) at the same time
    set_stick(&world, "s_total", true, Some(OLD)).await;
    world
        .db
        .batch_execute(&format!(
            "BEGIN; SELECT 1 FROM servers WHERE id = '{server}' FOR UPDATE"
        ))
        .await
        .expect("lock the row");
    jump_clock(Duration::from_secs(31)).await;
    // the update arrives although the pin is stuck behind the lock (the pin's bound inside the
    // step is one second in a test process, the wait here is ten)
    let policy = next_policy(&mut stream).await;
    assert_eq!(
        policy.ingest_mode,
        grpc::IngestMode::Active as i32,
        "{policy:?}"
    );
    assert_eq!(pinned_of(&world, "s_total").await.as_deref(), Some(OLD));
    world.db.batch_execute("COMMIT").await.expect("release");
    // the statement that was waiting goes through, or the next refresh writes it: the pin lands
    for _ in 0..3 {
        let landed = within("the pin to land", STEP, async {
            for _ in 0..100 {
                if pinned_of(&world, "s_total").await.as_deref() == Some(NEW) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            false
        })
        .await;
        if landed {
            return;
        }
        jump_clock(Duration::from_secs(30)).await;
        next_policy(&mut stream).await;
    }
    wait_pinned(&world, "s_total", NEW).await;
}
