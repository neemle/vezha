//! VEZHA-33 wave B, slice T-ALERT: the evaluator on the pooled database.
//!
//! What these tests pin (the behaviour of the rules, the incident lifecycle and the text of the
//! messages is pinned by the other modules of this directory and did not change):
//!
//! * the incident, its first event and the cooldown lock are ONE transaction (a failed event leaves
//!   no incident and no cooldown, and nothing is published or notified); the same for a group
//!   incident and for the closing of an incident and its `AutoResolved` event;
//! * everything that goes out is sent AFTER the commit;
//! * no connection is held across a NATS publish (the starvation test: the publish is parked, the
//!   pools have ONE place each, and other callers are still served), and the business and the
//!   metrics connection are never held together (a step that waits for the metrics pool holds no
//!   business connection);
//! * a step that is cancelled rolls back, closes its connection and leaves no lock behind (the
//!   cooldown lock is a transaction lock now).
//!
//! A child module of the evaluator tests.

use super::dev111::{age_all, fire_groups, group_of_two, open_incidents};
use super::*;
use crate::pg_pool::PoolConfig;
use crate::tx_fault_harness::{assert_atomic_under_planted_failure, plant_failure};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const IGNORE_REASON: &str =
    "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)";

/// A pool of one place on the database at `url`: any step that holds a connection across a wait
/// shows at once, because nobody else can get one.
async fn one_place(url: &str, label: &str) -> PgPool {
    PgPool::with_config(url, label, PoolConfig::new(1))
        .await
        .expect("a pool of one place")
}

async fn started_events(w: &World) -> usize {
    w.published("vezha.incident.started").await.len()
}

async fn notification_requests(w: &World) -> usize {
    w.published("vezha.notification.request").await.len()
}

// ---------------------------------------------------------------------------------------------
// atomicity
// ---------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failed_first_event_leaves_no_incident_no_cooldown_and_no_message() {
    let _ = IGNORE_REASON;
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let web = w.id("server_id");

    // the failure is planted on the table of the SECOND statement
    let planted = plant_failure(&w.biz, "incident_events", "INSERT").await;
    fire(&w, &rule, web, "default").await;
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        0,
        "the incident of a failed event is not stored"
    );
    assert_eq!(w.count("SELECT count(*) FROM incident_events").await, 0);
    assert_eq!(
        started_events(&w).await,
        0,
        "no `incident.started` for an incident that was not stored"
    );
    assert_eq!(
        notification_requests(&w).await,
        0,
        "no notification for an incident that was not stored"
    );
    assert_eq!(
        w.count("SELECT count(*) FROM incident_metric_snapshots")
            .await,
        0
    );
    planted.remove(&w.biz).await;

    // no cooldown was started: the next message fires, once, with the messages
    fire(&w, &rule, web, "default").await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);
    assert_eq!(w.count("SELECT count(*) FROM incident_events").await, 1);
    assert_eq!(started_events(&w).await, 1);
    assert_eq!(
        notification_requests(&w).await,
        2,
        "the verified e-mail and the verified Telegram channel"
    );
    fire(&w, &rule, web, "default").await;
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        1,
        "and now the cooldown holds"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failed_incident_insert_stores_nothing_and_announces_nothing() {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let planted = plant_failure(&w.biz, "incidents", "INSERT").await;
    fire(&w, &rule, w.id("server_id"), "default").await;
    planted.remove(&w.biz).await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 0);
    assert_eq!(w.count("SELECT count(*) FROM incident_events").await, 0);
    assert_eq!(started_events(&w).await, 0);
    assert_eq!(notification_requests(&w).await, 0);
    // the connection the failure aborted is not poisoned: the pool serves the next message
    fire(&w, &rule, w.id("server_id"), "default").await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_incident_and_its_event_are_all_or_nothing() {
    let w = world().await;
    let (_, rules) = group_of_two(&w, 300).await;
    let (before, after) = assert_atomic_under_planted_failure(
        &w.biz,
        "incident_events",
        "INSERT",
        "a group incident",
        || async { w.count("SELECT count(*) FROM incidents").await.to_string() },
        || async {
            fire_groups(&w, &rules).await;
            w.count("SELECT count(*) FROM incidents").await == 1
        },
    )
    .await;
    assert_eq!((before.as_str(), after.as_str()), ("0", "1"));
    assert_eq!(w.count("SELECT count(*) FROM incident_events").await, 1);
    assert_eq!(
        started_events(&w).await,
        1,
        "announced once, by the retry that stored it"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_closing_of_an_incident_and_its_event_are_all_or_nothing() {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    fire(&w, &rule, w.id("server_id"), "default").await;
    assert_eq!(open_incidents(&w).await, 1);
    age_all(&w, 400).await;
    let mut clear = Verdicts::default();
    clear.record(rule.id, "default", false);
    let telemetry = w.telemetry("server_id", 2, &[]);

    // the event of the closing cannot be written: the incident stays open, nothing is announced
    let planted = plant_failure(&w.biz, "incident_events", "INSERT").await;
    resolve_stale_incidents(&w.biz_pool, &w.met_pool, &w.bus, &telemetry, &clear).await;
    planted.remove(&w.biz).await;
    assert_eq!(
        open_incidents(&w).await,
        1,
        "an incident whose closing event failed is still open"
    );
    assert_eq!(
        w.count("SELECT count(*) FROM incident_events WHERE event_type = 'AutoResolved'")
            .await,
        0
    );
    assert!(
        w.published("vezha.incident.resolved").await.is_empty(),
        "no `incident.resolved` for an incident that was not closed"
    );
    // the notification requests of the alert itself are the only ones there are
    let alert_requests = notification_requests(&w).await;

    // the next message closes it, once, and announces after the commit
    resolve_stale_incidents(&w.biz_pool, &w.met_pool, &w.bus, &telemetry, &clear).await;
    assert_eq!(open_incidents(&w).await, 0);
    assert_eq!(
        w.count("SELECT count(*) FROM incident_events WHERE event_type = 'AutoResolved'")
            .await,
        1
    );
    assert_eq!(w.published("vezha.incident.resolved").await.len(), 1);
    assert!(
        notification_requests(&w).await > alert_requests,
        "the resolved notice goes out after the commit"
    );
}

// ---------------------------------------------------------------------------------------------
// no connection across a publish, no business connection while the metrics pool is waited for
// ---------------------------------------------------------------------------------------------

/// A NATS client whose server answers the handshake and then never reads again: its publishes
/// pile up in the client's queue and the socket until one of them waits for room. The server task
/// is returned to keep the socket open.
async fn stalled_nats() -> (async_nats::Client, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("address").port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let info = format!(
            "INFO {{\"server_id\":\"STALLED\",\"server_name\":\"stalled\",\"version\":\"2.10.20\",\
             \"proto\":1,\"go\":\"go1.22\",\"host\":\"127.0.0.1\",\"port\":{port},\"headers\":true,\
             \"max_payload\":1048576,\"client_id\":1,\"client_ip\":\"127.0.0.1\"}}\r\n"
        );
        socket.write_all(info.as_bytes()).await.expect("INFO");
        let mut seen = Vec::new();
        let mut buffer = [0_u8; 4096];
        while !seen.windows(6).any(|window| window == b"PING\r\n") {
            let n = socket.read(&mut buffer).await.expect("handshake");
            assert!(n > 0, "the client went away during the handshake");
            seen.extend_from_slice(&buffer[..n]);
        }
        socket.write_all(b"PONG\r\n").await.expect("PONG");
        // from here on: never read, never close
        std::future::pending::<()>().await;
    });
    let client = async_nats::connect(format!("127.0.0.1:{port}"))
        .await
        .expect("connect to the stalled server");
    (client, server)
}

/// Publishes until publishing no longer completes (the queue and the socket are full), and returns
/// how many went through. A publish that is slow is not a blocked one (TL review finding 3: a
/// starved runner can take more than a short cap for one publish that would have completed): the
/// fill stops only when TWO publishes in a row stay pending for the whole generous cap, and a
/// publish that completes after a miss goes on filling. The server never reads, so a really full
/// queue never lets either of the two through.
async fn fill_until_a_publish_blocks(client: &async_nats::Client) -> usize {
    const CAP: Duration = Duration::from_secs(2);
    let payload = bytes::Bytes::from(vec![b'x'; 256 * 1024]);
    let mut misses = 0;
    let mut sent = 0;
    for _ in 0..20_000 {
        let publish = client.publish("fill", payload.clone());
        match tokio::time::timeout(CAP, publish).await {
            Ok(Ok(())) => {
                sent += 1;
                misses = 0;
            }
            _ => {
                misses += 1;
                if misses == 2 {
                    return sent;
                }
            }
        }
    }
    panic!("a publish never blocked");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_evaluator_parked_in_a_nats_publish_holds_no_connection_and_the_pools_serve_others() {
    let w = world().await;
    w.channels().await;
    let biz = one_place(w._db.url(), "t-alert-biz").await;
    let met = one_place(w._metrics.url(), "t-alert-met").await;
    let (stalled, _server) = stalled_nats().await;
    let queued = fill_until_a_publish_blocks(&stalled).await;
    eprintln!("T-ALERT: {queued} publishes went through before one blocked");

    let cpu = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let mem = w
        .rule("mem.used_pct", "Above", Some(80), Some(95), 300, None)
        .await;
    let web = w.id("server_id");
    let cluster = w.id("cluster_id");
    let first = {
        let (biz, met, nats, rule) = (biz.clone(), met.clone(), stalled.clone(), cpu.clone());
        tokio::spawn(async move {
            fire_incident(
                &biz,
                &met,
                &crate::nats_stub::bus_of(&nats),
                &rule,
                web,
                cluster,
                Severity::Warn,
                90.0,
                "default",
            )
            .await;
        })
    };

    // the incident is committed, and the evaluator is parked in the publish that follows it
    crate::alert_pipeline::wait_for("the incident to commit", || async {
        w.count("SELECT count(*) FROM incidents").await == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !first.is_finished(),
        "the evaluator must be parked in the blocked publish"
    );
    assert_eq!(
        (biz.stats().in_use, met.stats().in_use),
        (0, 0),
        "a step parked in a NATS publish holds no connection"
    );

    // the pools of ONE place each are free for everybody else
    let served = tokio::time::timeout(Duration::from_secs(5), async {
        let conn = biz.get().await.expect("a business connection");
        let one: i32 = conn.query_one("SELECT 1", &[]).await.unwrap().get(0);
        let metrics = met.get().await.expect("a metrics connection");
        let two: i32 = metrics.query_one("SELECT 2", &[]).await.unwrap().get(0);
        (one, two)
    })
    .await
    .expect("another caller is served while the evaluator is parked");
    assert_eq!(served, (1, 2));

    // and so is the database work of the next evaluation: its incident commits while the first
    // evaluator is still parked
    let second = {
        let (biz, met, nats, rule) = (biz.clone(), met.clone(), stalled.clone(), mem.clone());
        tokio::spawn(async move {
            fire_incident(
                &biz,
                &met,
                &crate::nats_stub::bus_of(&nats),
                &rule,
                web,
                cluster,
                Severity::Warn,
                90.0,
                "default",
            )
            .await;
        })
    };
    crate::alert_pipeline::wait_for("the second incident to commit", || async {
        w.count("SELECT count(*) FROM incidents").await == 2
    })
    .await;
    assert!(!first.is_finished() && !second.is_finished());
    assert_eq!((biz.stats().in_use, met.stats().in_use), (0, 0));
    first.abort();
    second.abort();
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_step_that_waits_for_the_metrics_pool_holds_no_business_connection() {
    let w = world().await;
    let biz = one_place(w._db.url(), "t-alert-biz").await;
    let met = one_place(w._metrics.url(), "t-alert-met")
        .await
        .with_acquire_limit(Duration::from_secs(5));
    // somebody else (the ingest, a handler) holds the only metrics connection
    let held = met.get().await.expect("the metrics connection");
    let copy = {
        let (biz, met) = (biz.clone(), met.clone());
        let incident = Uuid::new_v4();
        let server = w.id("server_id");
        tokio::spawn(async move {
            copy_metric_snapshots(&biz, &met, incident, server, "cpu.total", 300).await;
        })
    };
    // a poll, not a sleep (TL review finding 3): the copy is waiting for the metrics pool as soon as
    // its waiter is counted, however slow the runner is (the waiter stays for the 5 s bound)
    crate::alert_pipeline::wait_for("the copy to wait for the metrics pool", || async {
        met.stats().waiters == 1
    })
    .await;
    assert_eq!(
        biz.stats().in_use,
        0,
        "and holds no business connection while it waits"
    );
    let conn = tokio::time::timeout(Duration::from_secs(4), biz.get())
        .await
        .expect("the business pool is free for others")
        .expect("a business connection");
    drop(conn);
    // the wait ends at the pool's bound, the step is skipped, nothing hangs
    tokio::time::timeout(Duration::from_secs(20), copy)
        .await
        .expect("the copy ends at the acquire bound")
        .unwrap();
    drop(held);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_samples_of_an_incident_are_copied_with_both_pools_of_one_place() {
    let w = world().await;
    let biz = one_place(w._db.url(), "t-alert-biz").await;
    let met = one_place(w._metrics.url(), "t-alert-met").await;
    w.channels().await;
    let web = w.id("server_id");
    w.samples(&[
        (web, "cpu.total", 91.0, 100.0),
        (web, "cpu.total", 99.0, 10.0),
    ])
    .await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    fire_incident(
        &biz,
        &met,
        &w.bus,
        &rule,
        web,
        w.id("cluster_id"),
        Severity::Crit,
        97.0,
        "default",
    )
    .await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);
    assert_eq!(
        w.count("SELECT count(*) FROM incident_metric_snapshots")
            .await,
        2
    );
    assert_eq!((biz.stats().in_use, met.stats().in_use), (0, 0));
}

// ---------------------------------------------------------------------------------------------
// cancel safety
// ---------------------------------------------------------------------------------------------

/// How many advisory locks the database of `w` holds now.
async fn advisory_locks(w: &World) -> i64 {
    w.count(
        "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted \
         AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
    )
    .await
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_firing_cancelled_while_it_holds_the_cooldown_lock_leaves_no_lock_and_no_incident() {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    // the insert of the incident takes three seconds: the firing is parked INSIDE its transaction,
    // holding the lock of the key
    w.biz
        .batch_execute(
            "CREATE FUNCTION t_alert_slow() RETURNS trigger LANGUAGE plpgsql AS \
             $body$ BEGIN PERFORM pg_sleep(3); RETURN NEW; END $body$; \
             CREATE TRIGGER t_alert_slow BEFORE INSERT ON incidents \
             FOR EACH ROW EXECUTE FUNCTION t_alert_slow();",
        )
        .await
        .unwrap();
    let biz = one_place(w._db.url(), "t-alert-biz").await;
    // the pool of one place hands the same connection to the firing
    let pid_before: i32 = {
        let conn = biz.get().await.unwrap();
        conn.query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0)
    };
    let task = {
        let (biz, met, nats, rule) = (biz.clone(), w.met_pool.clone(), w.bus.clone(), rule.clone());
        let (web, cluster) = (w.id("server_id"), w.id("cluster_id"));
        tokio::spawn(async move {
            fire_incident(
                &biz,
                &met,
                &nats,
                &rule,
                web,
                cluster,
                Severity::Warn,
                90.0,
                "default",
            )
            .await;
        })
    };
    crate::alert_pipeline::wait_for("the firing to take the lock", || async {
        advisory_locks(&w).await == 1
    })
    .await;
    // the tick is cancelled (the evaluator task is dropped) in the middle of the transaction
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());

    // the pool of one place has its place back at once, and the connection is NOT reused with a
    // transaction open on it: it is closed
    let conn = tokio::time::timeout(Duration::from_secs(5), biz.get())
        .await
        .expect("the cancelled step gave its place back")
        .expect("a connection");
    let pid_after: i32 = conn
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    assert_ne!(
        pid_after, pid_before,
        "the connection of the cancelled transaction was closed, not handed out again"
    );
    drop(conn);

    // the server rolls the abandoned transaction back and releases its lock when the session
    // ends (after the three seconds of the trigger): never held for good
    crate::alert_pipeline::wait_for("the lock to be released", || async {
        advisory_locks(&w).await == 0
    })
    .await;
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        0,
        "the transaction of a cancelled step is rolled back"
    );
    assert_eq!(started_events(&w).await, 0);
    w.biz
        .batch_execute("DROP TRIGGER t_alert_slow ON incidents; DROP FUNCTION t_alert_slow();")
        .await
        .unwrap();

    // and the next message fires normally
    fire(&w, &rule, w.id("server_id"), "default").await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_firing_cancelled_while_it_waits_for_the_lock_of_a_holder_leaves_the_holders_lock_alone()
{
    let w = world().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let name = cooldown_lock_name(
        w.id("cluster_id"),
        w.id("server_id"),
        &CooldownKey::Rule {
            rule_id: rule.id,
            dim_hash: "default",
        },
    );
    // another replica holds the lock of the key (a session lock, the other way to take it)
    let holder = connect_postgres(w._db.url(), "t-alert-holder")
        .await
        .unwrap();
    let held: bool = holder
        .query_one(
            "SELECT pg_try_advisory_lock(hashtextextended($1, 0))",
            &[&name],
        )
        .await
        .unwrap()
        .get(0);
    assert!(held);

    let biz = one_place(w._db.url(), "t-alert-biz").await;
    let task = {
        let (biz, met, nats, rule) = (biz.clone(), w.met_pool.clone(), w.bus.clone(), rule.clone());
        let (web, cluster) = (w.id("server_id"), w.id("cluster_id"));
        tokio::spawn(async move {
            fire_incident(
                &biz,
                &met,
                &nats,
                &rule,
                web,
                cluster,
                Severity::Warn,
                90.0,
                "default",
            )
            .await;
        })
    };
    // parked in the try-lock loop (it waits up to five seconds for the holder)
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(!task.is_finished(), "waiting for the holder's lock");
    assert_eq!(biz.stats().in_use, 1);
    task.abort();
    let _ = task.await;
    let conn = tokio::time::timeout(Duration::from_secs(5), biz.get())
        .await
        .expect("the cancelled step gave its place back")
        .expect("a connection");
    drop(conn);
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 0);
    assert_eq!(
        advisory_locks(&w).await,
        1,
        "only the holder's lock is left"
    );
    let still_held: bool = w
        .biz
        .query_one(
            "SELECT NOT pg_try_advisory_lock(hashtextextended($1, 0))",
            &[&name],
        )
        .await
        .unwrap()
        .get(0);
    assert!(still_held, "the holder's lock is still the holder's");
}

// ---------------------------------------------------------------------------------------------
// the connections of the whole evaluator
// ---------------------------------------------------------------------------------------------

#[test]
fn the_evaluator_takes_pools_and_uses_no_session_lock() {
    let source = include_str!("../../alert_eval.rs").replace("\r\n", "\n");
    let production = source
        .split("#[cfg(test)]")
        .next()
        .expect("the production part of the evaluator");
    assert!(
        !production.contains("pg_try_advisory_lock") && !production.contains("pg_advisory_unlock"),
        "a session advisory lock is back: it would stay on a pooled connection when a step is cancelled"
    );
    assert!(production.contains("pg_try_advisory_xact_lock(hashtextextended($1, 0))"));
    assert!(!production.contains("unlock_cooldown"));
    for signature in [
        "async fn evaluate(\n    db: &PgPool,\n    metrics_db: &PgPool,",
        "async fn fire_incident(\n    db: &PgPool,\n    metrics_db: &PgPool,",
        "async fn fire_group_incident(\n    db: &PgPool,\n    metrics_db: &PgPool,",
        "async fn resolve_stale_incidents(\n    db: &PgPool,\n    metrics_db: &PgPool,",
        "async fn copy_metric_snapshots(\n    biz_db: &PgPool,\n    metrics_db: &PgPool,",
    ] {
        assert!(production.contains(signature), "{signature}");
    }
}

/// The text of the function that starts at `signature`, up to the next top-level item.
fn function_text<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("{signature}"));
    let rest = &source[start + signature.len()..];
    let end = [
        "\nasync fn ",
        "\nfn ",
        "\nstruct ",
        "\n/// ",
        "\n#[cfg(test)]",
    ]
    .iter()
    .filter_map(|next| rest.find(next))
    .min()
    .unwrap_or(rest.len());
    &rest[..end]
}

#[test]
fn a_connection_is_given_back_before_every_publish_of_the_evaluator() {
    let owned = include_str!("../../alert_eval.rs").replace("\r\n", "\n");
    let source = owned.as_str();
    // the firing (VEZHA-208 E-INC): the transaction and its connection live in `open_or_renotify`, which commits and
    // RETURNS before the first publish; the two fire functions hold no connection and open no transaction themselves
    for signature in ["async fn fire_incident(", "async fn fire_group_incident("] {
        let body = function_text(source, signature);
        let opened = body
            .find("open_or_renotify(")
            .unwrap_or_else(|| panic!("{signature}"));
        // (E-INC-3, QF-7: the announcements of a group moved to `announce_group_incident`, which publishes first)
        let publish = body
            .find("publish_incident_started(")
            .or_else(|| body.find("announce_group_incident("))
            .unwrap_or_else(|| panic!("{signature}"));
        assert!(opened < publish, "{signature}");
        assert!(
            !body.contains("step_conn(") && !body.contains(".begin()"),
            "{signature} holds no connection of its own"
        );
    }
    for helper in [
        "async fn group_repeat_notice(",
        "async fn announce_group_incident(",
        "async fn after_resolve(",
        "async fn resolution(",
    ] {
        let body = function_text(source, helper);
        assert!(
            !body.contains("step_conn(") && !body.contains(".begin()"),
            "{helper} holds no connection of its own"
        );
    }
    let open = function_text(source, "async fn open_or_renotify(");
    let commit = open.find("tx.commit()").expect("commit");
    assert!(
        !open[commit..].contains("publish_"),
        "open_or_renotify publishes nothing: its caller does, after it returned"
    );
    // the notification: the lookups' connection is dropped before the first publish
    let notify = function_text(source, "async fn send_notification_requests(");
    let dropped = notify.find("drop(conn);").expect("drop");
    let publish = notify
        .find("publish_notification_request(")
        .expect("publish");
    assert!(dropped < publish);
    // the closing (VEZHA-208 E-INC: `close_incident` owns the transaction and returns before the sample copies and the
    // publish; the offline pass closes through the same function)
    // (E-INC-3, QF-7: everything that follows the closing is `after_resolve`, which the resolve calls only after the
    // closing returned, and which publishes after the sample copies of its own)
    let resolve = function_text(source, "async fn resolve_stale_incidents(");
    let closed = resolve.find("close_incident(").expect("close_incident");
    let after = resolve.find("after_resolve(").expect("after_resolve");
    assert!(closed < after);
    let follow = function_text(source, "async fn after_resolve(");
    let copied = follow
        .find("copy_resolved_snapshots(")
        .expect("the samples");
    let publish = follow.find("publish_resolved(").expect("publish");
    assert!(copied < publish);
    let close = function_text(source, "async fn close_incident(");
    let commit = close.find("tx.commit()").expect("commit");
    assert!(!close[commit..].contains("publish_"));
    // the two pools are never held together: the metrics connection is dropped before the
    // business one is asked for, in the loop and in the copy
    let run = function_text(source, "pub async fn run(");
    let business = run.find("drop(business_db);").expect("drop(business_db)");
    let metrics = run.find("metrics_pool.get()").expect("metrics_pool.get()");
    assert!(business < metrics);
    let copy = function_text(source, "async fn copy_metric_snapshots(");
    let metrics = copy
        .find("drop(metrics_conn);")
        .expect("drop(metrics_conn)");
    let business = copy.find("step_conn(biz_db").expect("step_conn(biz_db");
    assert!(metrics < business);
}

#[test]
fn the_incident_metrics_handler_gives_its_business_connection_back_before_the_metrics_pool() {
    let source = crate::source_corpus::MAIN;
    let body = function_text(source, "async fn get_incident_metric_snapshots(");
    let dropped = body.find("drop(_pool_guard);").expect("drop");
    let metrics = body.find("met_pool.get()").expect("met_pool.get()");
    let fallback = body
        .rfind("pool.get().await?")
        .expect("the fallback takes one again");
    assert!(
        dropped < metrics,
        "the business connection is released first"
    );
    assert!(metrics < fallback, "and taken again only for the fallback");
}
