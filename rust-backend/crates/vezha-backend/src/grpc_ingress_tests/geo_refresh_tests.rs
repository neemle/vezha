//! VEZHA-161 TL review (F1): the 30 s policy refresh of a LIVE stream when the geo step cannot
//! decide.
//!
//! A stream admitted while its owner had no geo rule used to stay unchecked for ever once a rule
//! appeared and the check could not be made (no GeoIP database, no usable address, an address the
//! database does not know, IPv6 against an IPv4 database): `resolve_server_policy` failed in its geo
//! step, the whole tick was skipped, and with it the owner gate, the licence days, the collector push
//! and the policy update. Now:
//!
//! * a cause that is the same at every tick ends the stream with the refusal a hello gets (the agent
//!   reconnects and is refused at its hello: one fixed status);
//! * a transient cause (the rules cannot be read) keeps the stream and its last geo state, and the
//!   rest of the tick (owner gate, licence days, policy update) runs as always.
//!
//! The clock is driven by `jump_clock`, as in `policy_refresh_tests`. Nothing is raced: every
//! assertion is about one stream, one refresh at a time.

use super::*;

/// The whole refusal text on the wire, pinned as a literal (the constant lives in `grpc_modes`).
const REFUSED: &str =
    "[0x000C0019] the client address could not be verified right now, try again later";

async fn ingress_with_geo(world: &World) -> Ingress {
    Ingress::start_with(
        &world.app.state,
        IngressOptions {
            geoip: Some(Arc::new(build_geoip(&geo_entries()))),
            nats: None,
            redis: None,
        },
    )
    .await
}

/// A rule that applies to everybody who reaches the ingress (a global block of the `Ingress` type).
const ADD_A_RULE: &str = "INSERT INTO global_geo_blocks (id, level, code, block_type) VALUES (gen_random_uuid(), 'Country', 'KP', 'Ingress')";

/// Reads until the stream ends; the status it ends with, if it failed.
async fn ended_with(stream: &mut OpenStream) -> Option<tonic::Status> {
    for _ in 0..6 {
        match stream.next(STEP).await {
            Inbound::Failed(status) => return Some(status),
            Inbound::Closed => return None,
            Inbound::Message(_) => continue,
            Inbound::Silent => panic!("the stream was still open and silent: it must have ended"),
        }
    }
    panic!("the stream went on sending messages");
}

/// Every cause that is the same at every tick: a stream admitted with no rule is ended at the next
/// refresh once a rule exists, with the fixed refusal, and nothing of the policy is sent to it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_stream_admitted_with_no_rule_ends_at_the_next_refresh_when_a_rule_appears_and_the_check_cannot_be_made()
 {
    let world = World::create().await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let with_database = ingress_with_geo(&world).await;
    let no_database = Ingress::start(&world.app.state).await;

    // (label, the ingress, the header the trusted proxy sets)
    for (label, ingress, xff) in [
        ("no GeoIP database", &no_database, Some("198.51.100.7")),
        ("no usable address", &with_database, Some("not-an-address")),
        (
            "an address the database has no record for",
            &with_database,
            Some("8.8.8.8"),
        ),
        (
            "IPv6 against an IPv4 database",
            &with_database,
            Some("2001:db8::1"),
        ),
    ] {
        world.exec("DELETE FROM global_geo_blocks").await;
        let metadata: Vec<(&str, &str)> = xff.map(|v| ("x-forwarded-for", v)).into_iter().collect();
        let mut stream = ingress
            .open_stream(Some(hello_message(default_hello(server))), &metadata)
            .await
            .expect("open");
        let welcome = stream.welcome().await;
        assert_eq!(
            welcome.admission,
            grpc::AdmissionStatus::Admitted as i32,
            "{label}: no rule, admitted"
        );
        assert_eq!(
            welcome.ingest_mode,
            grpc::IngestMode::Active as i32,
            "{label}"
        );
        wait_online(&hub, server).await;

        // a refresh with still no rule: the stream goes on
        jump_clock(Duration::from_secs(31)).await;
        assert!(
            matches!(stream.next(STEP).await, Inbound::Message(_)),
            "{label}: a refresh with no rule sends the policy"
        );
        assert!(
            matches!(stream.next(STEP).await, Inbound::Message(_)),
            "{label}: (config, then policy)"
        );

        // a rule appears; the check cannot be made at the next refresh: the stream ends with the
        // fixed refusal and leaves the hub
        world.exec(ADD_A_RULE).await;
        jump_clock(Duration::from_secs(30)).await;
        let status = ended_with(&mut stream)
            .await
            .unwrap_or_else(|| panic!("{label}: the stream ended without the refusal status"));
        assert_eq!(status.code(), tonic::Code::Unavailable, "{label}");
        assert_eq!(status.message(), REFUSED, "{label}");
        wait_offline(&hub, server).await;

        // the agent reconnects and is refused at its hello with the same status
        let again = ingress
            .open_stream(Some(hello_message(default_hello(server))), &metadata)
            .await;
        match again {
            Err(status) => assert_eq!(status.message(), REFUSED, "{label}"),
            Ok(mut open) => match open.next(STEP).await {
                Inbound::Failed(status) => assert_eq!(status.message(), REFUSED, "{label}"),
                other => panic!("{label}: the hello must be refused, got {other:?}"),
            },
        }
        assert!(!hub.is_online(server).await, "{label}");
    }
}

/// The owner gate does not wait for the geo step: an owner who is blocked ends the stream at the
/// refresh although the geo rules cannot be read at that very tick.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_owner_gate_runs_on_a_tick_whose_geo_step_fails() {
    let world = World::create().await;
    let ingress = ingress_with_geo(&world).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let mut stream = ingress
        .open_stream(Some(hello_message(default_hello(server))), &[])
        .await
        .expect("open");
    assert_eq!(
        stream.welcome().await.admission,
        grpc::AdmissionStatus::Admitted as i32
    );
    wait_online(&hub, server).await;

    // the rules become unreadable (transient) and the owner is blocked in the same breath
    world
        .exec("ALTER TABLE geo_blocks RENAME TO geo_blocks_off")
        .await;
    world
        .exec(&format!(
            "UPDATE app_users SET blocked_at = NOW() WHERE id = '{}'",
            world.id("owner")
        ))
        .await;
    jump_clock(Duration::from_secs(31)).await;
    match stream.next(STEP).await {
        Inbound::Closed | Inbound::Failed(_) => {}
        other => panic!("a blocked owner's stream must end at the refresh, got {other:?}"),
    }
    wait_offline(&hub, server).await;
}

/// A transient cause (the rules cannot be read for the moment) keeps the stream, runs the rest of
/// the tick (the policy update carries the news of the licence, the pause and the collectors, the
/// licence days are cached) and keeps the LAST geo state: a stream that was told GeoBlocked stays
/// blocked, an Active one stays Active.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_transient_cause_keeps_the_stream_and_its_last_geo_state_and_the_rest_of_the_tick_runs() {
    let world = World::create().await;
    let ingress = ingress_with_geo(&world).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");

    // (a) an Active stream (the trusted proxy says DE, no rule yet)
    let mut active = ingress
        .open_stream(
            Some(hello_message(default_hello(server))),
            &[("x-forwarded-for", "198.51.100.7")],
        )
        .await
        .expect("open");
    assert_eq!(
        active.welcome().await.ingest_mode,
        grpc::IngestMode::Active as i32
    );
    wait_online(&hub, server).await;
    // the rules become unreadable, and the server is paused meanwhile: the refresh still tells it
    world
        .exec(&format!(
            "ALTER TABLE geo_blocks RENAME TO geo_blocks_off;
             ALTER TABLE global_geo_blocks RENAME TO global_geo_blocks_off;
             UPDATE servers SET platform_paused = TRUE WHERE id = '{server}'"
        ))
        .await;
    jump_clock(Duration::from_secs(31)).await;
    let policy = policy_of_next_refresh(&mut active).await;
    assert_eq!(
        policy.ingest_mode,
        grpc::IngestMode::Ignore as i32,
        "the pause reached the stream although the geo rules were unreadable: {policy:?}"
    );
    assert_eq!(
        policy.ignore_reasons,
        [grpc::IgnoreReason::PlatformPaused as i32],
        "the last geo state of an Active stream is no block: {policy:?}"
    );
    assert!(
        hub.get_license_days(server).await.is_some(),
        "the licence days were not cached on a tick whose geo step failed"
    );
    assert!(hub.is_online(server).await, "the stream must stay");
    drop(active);
    wait_offline(&hub, server).await;

    // (b) a stream that was told GeoBlocked at its hello (the loopback peer is RU): it stays
    // blocked, not unblocked, while the rules cannot be read
    world
        .exec(&format!(
            "UPDATE servers SET platform_paused = FALSE WHERE id = '{server}';
             ALTER TABLE geo_blocks_off RENAME TO geo_blocks;
             ALTER TABLE global_geo_blocks_off RENAME TO global_geo_blocks;
             INSERT INTO global_geo_blocks (id, level, code, block_type) VALUES (gen_random_uuid(), 'Country', 'RU', 'Ingress')"
        ))
        .await;
    let mut blocked = ingress
        .open_stream(Some(hello_message(default_hello(server))), &[])
        .await
        .expect("open");
    let welcome = blocked.welcome().await;
    assert_eq!(
        welcome.ignore_reasons,
        [grpc::IgnoreReason::GeoBlocked as i32],
        "the loopback peer is RU, blocked: {welcome:?}"
    );
    wait_online(&hub, server).await;
    world
        .exec("ALTER TABLE geo_blocks RENAME TO geo_blocks_off; ALTER TABLE global_geo_blocks RENAME TO global_geo_blocks_off")
        .await;
    jump_clock(Duration::from_secs(30)).await;
    let policy = policy_of_next_refresh(&mut blocked).await;
    assert_eq!(
        policy.ingest_mode,
        grpc::IngestMode::Ignore as i32,
        "a blocked stream was unblocked by an unreadable rules table: {policy:?}"
    );
    assert_eq!(
        policy.ignore_reasons,
        [grpc::IgnoreReason::GeoBlocked as i32],
        "{policy:?}"
    );
    assert!(hub.is_online(server).await, "the stream must stay");
}

/// The refresh's `PolicyUpdate` (a `ConfigUpdate` before it is skipped); panics when the stream
/// ended or stayed silent.
async fn policy_of_next_refresh(stream: &mut OpenStream) -> grpc::PolicyUpdate {
    for _ in 0..4 {
        match stream.next(STEP).await {
            Inbound::Message(m) => {
                if let Some(grpc::server_to_agent::Payload::PolicyUpdate(p)) = m.payload {
                    return p;
                }
            }
            other => panic!("expected the policy of the refresh, got {other:?}"),
        }
    }
    panic!("no PolicyUpdate in the refresh");
}
