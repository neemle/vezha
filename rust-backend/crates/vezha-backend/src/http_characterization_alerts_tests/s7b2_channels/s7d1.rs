//! VEZHA-208 S7d-1, database tier: the three reads the S7c QA handed over, through the REAL router, the real `ChannelService`, the real
//! repositories on a real database and the real cipher:
//!
//! * the channel LIST with the `lastDelivery` of each channel (one read of the log, whatever the number of channels; every other field
//!   byte-identical to what the other routes show; no error text, no actor, no secret; a row of another cluster is never a channel's last
//!   delivery; a deleted channel is not listed);
//! * the CLUSTER-WIDE delivery history (`GET .../notification-deliveries`): keyset paging both ways, the channel filter, tenancy, hostile
//!   parameters, bounded limits, the 404 of every channel route for a channel that is not the cluster's;
//! * the CATALOG of the kinds (`GET .../notification-channel-kinds`): the role gate, the `ETag` and the 304, the golden answer, what a
//!   server with no key says before the first save, nothing of a secret in it;
//! * one role x route matrix over the three, and the failure mode (a lock held on the log: the 503 with `Retry-After`, the pool of two
//!   connections, the recovery).

use std::time::{Duration, Instant};

use futures_util::future::join_all;

use super::*;

const KINDS: &str = "/api/clusters/{cluster_id}/notification-channel-kinds";
const HISTORY: &str = "/api/clusters/{cluster_id}/notification-deliveries";
const GOLDEN: &str = include_str!("../../notification_channel_kinds.golden.json");

/// A request with headers of its own (the shared `call` sends none).
async fn call_with_headers(
    built: &Built,
    who: Option<Who>,
    path: &str,
    headers: &[(&str, &str)],
) -> HttpResponse {
    let fixture = built.fixture.as_ref().expect("a database app");
    let mut request = TestRequest::new("GET", &fixture.resolve(path)).client_ip(&next_client_ip());
    if let Some(who) = who {
        request = request.bearer(&built.app.stub.mint(&token_spec(who, Some(fixture))));
    }
    for (name, value) in headers {
        request = request.header(name, value);
    }
    built.app.fetch(request).await
}

/// `count` rows of the delivery log for `channel`, written for `cluster`, the newest `created_at` last; the ids grow with the rows.
async fn log_rows(
    built: &Built,
    cluster: Uuid,
    channel: Uuid,
    count: u32,
    outcome: &str,
    origin: &str,
) {
    run_sql(
        built,
        &format!(
            "INSERT INTO notification_deliveries \
               (channel_id, cluster_id, message_id, dedupe_key, severity, origin, attempt, outcome, retryable, latency_ms, created_at) \
             SELECT '{channel}', '{cluster}', gen_random_uuid(), 'incident-' || g, 'warning', '{origin}', 1, '{outcome}', false, g, \
                    NOW() - ((1000 - g) || ' seconds')::interval \
               FROM generate_series(1, {count}) g"
        ),
    )
    .await;
}

fn ids(rows: &Value) -> Vec<i64> {
    rows.as_array()
        .expect("an array")
        .iter()
        .map(|r| r["id"].as_i64().expect("an id"))
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// 1. the list with the last delivery
// ---------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_list_shows_the_last_delivery_of_each_channel_and_changes_no_other_field() {
    let (built, stub) = world(&random_key_text("k1")).await;
    let a = made_by(&built, &stub, "cluster_id", "manager_user_id", "a").await;
    let b = made_by(&built, &stub, "cluster_id", "manager_user_id", "b").await;
    let c = made_by(&built, &stub, "cluster_id", "manager_user_id", "c").await;
    // nothing was sent: every channel has a null last delivery, the key is there
    let list = call(&built, Some(Who::Manager), "GET", COLLECTION, None).await;
    expect(&list, 200, None, "list");
    for item in list.json().as_array().unwrap() {
        assert_eq!(item["lastDelivery"], Value::Null, "{item}");
    }
    // a: a delivered test send, then one the destination refuses with a 503; b: one delivered test send; c: nothing
    let test = |id: Uuid| channel_path(&id.to_string(), "/test");
    expect(
        &call(&built, Some(Who::Manager), "POST", &test(a), None).await,
        200,
        None,
        "test a",
    );
    stub.answer_with(503);
    let refused = call(&built, Some(Who::Manager), "POST", &test(a), None).await;
    expect(&refused, 200, None, "test a, refused");
    assert_eq!(refused.json()["delivered"], false);
    stub.answer_with(200);
    expect(
        &call(&built, Some(Who::Manager), "POST", &test(b), None).await,
        200,
        None,
        "test b",
    );

    let list = call(&built, Some(Who::Manager), "GET", COLLECTION, None).await;
    expect(&list, 200, None, "list");
    must_not_contain("the list", &list.text(), &ALL_CANARIES);
    let list = list.json();
    let items = list.as_array().unwrap();
    assert_eq!(items.len(), 3);
    let item = |id: Uuid| {
        items
            .iter()
            .find(|i| i["id"] == json!(id.to_string()))
            .expect("a channel")
            .clone()
    };
    // a: the NEWEST attempt, the refused one, with its class; it is what the history of the channel shows first
    let history = call(
        &built,
        Some(Who::Manager),
        "GET",
        &channel_path(&a.to_string(), "/deliveries"),
        None,
    )
    .await;
    let newest = history.json()[0].clone();
    let last = item(a)["lastDelivery"].clone();
    assert_eq!(last["outcome"], "unavailable");
    assert_eq!(last["httpClass"], 5);
    assert_eq!(last["origin"], "test");
    assert_eq!(last["severity"], "warning");
    assert_eq!(
        last["at"], newest["createdAt"],
        "the instant of the newest row"
    );
    assert_eq!(last["outcome"], newest["outcome"]);
    assert_eq!(last["latencyMs"], newest["latencyMs"]);
    assert_eq!(item(b)["lastDelivery"]["outcome"], "delivered");
    assert_eq!(item(b)["lastDelivery"]["httpClass"], Value::Null);
    assert_eq!(
        item(c)["lastDelivery"],
        Value::Null,
        "nothing was sent through c"
    );
    // exactly these keys, never a text of the row
    let mut keys: Vec<&String> = last.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "at",
            "httpClass",
            "latencyMs",
            "origin",
            "outcome",
            "severity"
        ]
    );
    assert!(
        newest["errorText"].is_string(),
        "the row has an error text (the control)"
    );
    assert!(
        !list
            .to_string()
            .contains(newest["errorText"].as_str().unwrap())
    );
    assert!(
        !list
            .to_string()
            .contains(newest["messageId"].as_str().unwrap())
    );

    // every other field is what the other routes show, byte for byte
    for id in [a, b, c] {
        let got = call(
            &built,
            Some(Who::Manager),
            "GET",
            &channel_path(&id.to_string(), ""),
            None,
        )
        .await;
        let mut listed = item(id);
        listed.as_object_mut().unwrap().remove("lastDelivery");
        assert_eq!(
            listed,
            got.json(),
            "the list item minus lastDelivery is the channel the get route shows"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_row_of_another_cluster_is_never_a_last_delivery_and_a_deleted_channel_is_not_listed() {
    let (built, stub) = world(&random_key_text("k1")).await;
    let cluster = id_of(&built, "cluster_id");
    let other = id_of(&built, "other_cluster_id");
    let mine = made_by(&built, &stub, "cluster_id", "manager_user_id", "mine").await;
    let gone = made_by(&built, &stub, "cluster_id", "manager_user_id", "gone").await;
    let foreign = made_by(
        &built,
        &stub,
        "other_cluster_id",
        "other_owner_user_id",
        "foreign",
    )
    .await;
    log_rows(&built, cluster, mine, 3, "delivered", "alert").await;
    log_rows(&built, cluster, gone, 2, "timeout", "alert").await;
    log_rows(&built, other, foreign, 4, "rate_limited", "alert").await;
    // the NEWEST rows of the table name MY channel but were written for the OTHER cluster, and one has no cluster at all
    log_rows(&built, other, mine, 2, "blocked", "alert").await;
    run_sql(
        &built,
        &format!(
            "INSERT INTO notification_deliveries (channel_id, cluster_id, message_id, dedupe_key, severity, origin, attempt, outcome, retryable, latency_ms) \
             VALUES ('{mine}', NULL, gen_random_uuid(), 'none', 'critical', 'alert', 1, 'invalid_config', false, 1)"
        ),
    )
    .await;
    let list = call(&built, Some(Who::Owner), "GET", COLLECTION, None).await;
    expect(&list, 200, None, "list");
    let list = list.json();
    let by_name = |name: &str| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|i| i["displayName"] == name)
            .cloned()
    };
    assert_eq!(
        by_name("mine").unwrap()["lastDelivery"]["outcome"],
        "delivered",
        "a row written for another cluster (or for none) is not this channel's last delivery, however new"
    );
    assert_eq!(
        by_name("gone").unwrap()["lastDelivery"]["outcome"],
        "timeout"
    );
    assert!(
        by_name("foreign").is_none(),
        "another cluster's channel is not in the list"
    );
    // the other cluster sees its own
    let theirs = call(
        &built,
        Some(Who::Admin),
        "GET",
        "/api/clusters/{other_cluster_id}/notification-channels",
        None,
    )
    .await;
    expect(
        &theirs,
        200,
        None,
        "the platform admin reads the other cluster",
    );
    let theirs = theirs.json();
    assert_eq!(theirs.as_array().unwrap().len(), 1);
    assert_eq!(theirs[0]["lastDelivery"]["outcome"], "rate_limited");

    // a deleted channel leaves the list; its rows stay in the log
    expect(
        &call(
            &built,
            Some(Who::Owner),
            "DELETE",
            &channel_path(&gone.to_string(), ""),
            None,
        )
        .await,
        204,
        None,
        "delete",
    );
    let list = call(&built, Some(Who::Owner), "GET", COLLECTION, None)
        .await
        .json();
    assert_eq!(list.as_array().unwrap().len(), 1);
    let history = call(&built, Some(Who::Owner), "GET", HISTORY, None)
        .await
        .json();
    assert!(
        history
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["channelId"] == json!(gone.to_string())),
        "the rows of a deleted channel are still in the cluster's history"
    );
}

/// `xact_commit + xact_rollback` of the database: what a request costs in transactions, whatever it runs.
async fn transactions(built: &Built) -> i64 {
    scalar(
        built,
        "SELECT (xact_commit + xact_rollback)::text FROM pg_stat_database WHERE datname = current_database()",
    )
    .await
    .parse()
    .expect("a count")
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_list_of_fifty_channels_costs_what_a_list_of_two_costs() {
    let (built, stub) = world(&random_key_text("k1")).await;
    let cluster = id_of(&built, "cluster_id");
    let mut channels = Vec::new();
    for n in 0..2 {
        channels.push(
            made_by(
                &built,
                &stub,
                "cluster_id",
                "manager_user_id",
                &format!("c{n}"),
            )
            .await,
        );
    }
    for id in &channels {
        log_rows(&built, cluster, *id, 3, "delivered", "alert").await;
    }
    // a request costs the same number of transactions however many channels the cluster has (the probe itself is one per reading)
    //
    // THE ESTIMATOR, re-based in PG2c-6 (rulebook 701.1, approved by the orchestrator; the property and the production code are unchanged):
    // `pg_stat_database` is fed by each backend at most once a second, and a backend that is idle flushes later still, so an UNPACED sample
    // counts transactions of the requests before it (the old estimator, the minimum of three samples with no pause, read 6 where the steady
    // cost is 17 on the merged tree and on main alike, for 2 channels and for 50: PG2c-5 QA, section 4) and the test failed on whichever tree
    // it ran. Every sample now waits `PACE` (longer than the one-second flush interval) before and after the request, two samples are
    // thrown away (they carry the flush lag of the setup, 48 channels written just before) and the MEDIAN of five is the cost. This is still
    // a delta on a database-wide counter (the test database is this test's own); it is an estimator of the shape of the cost, not an exact
    // count, and a read per channel adds 48 or more to the median, far outside any lag.
    const PACE: Duration = Duration::from_millis(1300);
    let measure = || async {
        let mut samples = Vec::new();
        for round in 0..7 {
            tokio::time::sleep(PACE).await;
            let before = transactions(&built).await;
            expect(
                &call(&built, Some(Who::Manager), "GET", COLLECTION, None).await,
                200,
                None,
                "list",
            );
            tokio::time::sleep(PACE).await;
            let cost = transactions(&built).await - before;
            if round >= 2 {
                samples.push(cost);
            }
        }
        samples.sort_unstable();
        samples[samples.len() / 2]
    };
    let with_two = measure().await;
    for n in 2..50 {
        channels.push(
            made_by(
                &built,
                &stub,
                "cluster_id",
                "manager_user_id",
                &format!("c{n}"),
            )
            .await,
        );
    }
    for id in &channels[2..] {
        log_rows(&built, cluster, *id, 2, "delivered", "alert").await;
    }
    let with_fifty = measure().await;
    // "equal" within the estimator's own jitter: even a paced sample can count the probe's own commit one reading early or late (the first
    // run of this re-base read 18 for 2 channels and 17 for 50 with the SAME steady cost), so the two are compared with `JITTER` of
    // transactions; a read per channel adds 48 or more (the plant `n_plus_one` of the PG2c-6 record, a read of the list per channel, measured
    // 213 and 231 transactions for 50 channels against 25 for 2 with the first form of this estimator).
    //
    // PG2c-7 (F-7 of the PG2c-6 QA, rulebook 701.1: the tolerance was 4, an assertion that let a regression through is TIGHTENED, the
    // property is unchanged): a read of the delivery log costs TWO transactions, so a jitter of 4 admitted two extra reads (17 -> 21,
    // green 2 of 2 in the QA's plant `plus2`). The estimator's noise measured under load is 0 (the QA's 26 runs read 17 and 17 each time,
    // the dev's one 17/18 is the largest ever seen), so one transaction of tolerance is all it needs and an extra read (+2) is red.
    const JITTER: i64 = 1;
    // (printed so that a run under load shows the estimator's noise: PG2c-7 measured 17 and 17 each time)
    eprintln!(
        "s7d1 estimator | a list of 2 channels: {with_two} transactions, a list of 50: {with_fifty}"
    );
    assert!(
        (with_fifty - with_two).abs() <= JITTER,
        "a list of 50 channels ran {with_fifty} transactions, a list of 2 ran {with_two}: the cost grows with the channels (a read per channel)"
    );
    let list = call(&built, Some(Who::Manager), "GET", COLLECTION, None)
        .await
        .json();
    assert_eq!(list.as_array().unwrap().len(), 50);
    assert!(
        list.as_array()
            .unwrap()
            .iter()
            .all(|i| i["lastDelivery"].is_object())
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// 2. the cluster-wide history
// ---------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_cluster_history_pages_both_ways_filters_by_channel_and_shows_the_rows_the_channel_history_shows()
 {
    let (built, stub) = world(&random_key_text("k1")).await;
    let cluster = id_of(&built, "cluster_id");
    let a = made_by(&built, &stub, "cluster_id", "manager_user_id", "a").await;
    let b = made_by(&built, &stub, "cluster_id", "manager_user_id", "b").await;
    log_rows(&built, cluster, a, 12, "delivered", "alert").await;
    log_rows(&built, cluster, b, 9, "timeout", "test").await;
    let all_ids = {
        let page = call(
            &built,
            Some(Who::Manager),
            "GET",
            &format!("{HISTORY}?limit=200"),
            None,
        )
        .await;
        expect(&page, 200, None, "everything");
        ids(&page.json())
    };
    assert_eq!(all_ids.len(), 21);
    assert!(all_ids.windows(2).all(|w| w[0] > w[1]), "newest first");

    // the default page, and a page of 5
    let first = call(&built, Some(Who::Manager), "GET", HISTORY, None)
        .await
        .json();
    assert_eq!(ids(&first), all_ids, "fifty is the default: all 21");
    let five = call(
        &built,
        Some(Who::Manager),
        "GET",
        &format!("{HISTORY}?limit=5"),
        None,
    )
    .await
    .json();
    assert_eq!(ids(&five), all_ids[..5]);

    // OLDER: walk with `before` = the id of the last row of the page before
    let mut seen = Vec::new();
    let mut path = format!("{HISTORY}?limit=5");
    loop {
        let page = call(&built, Some(Who::Manager), "GET", &path, None).await;
        expect(&page, 200, None, "an older page");
        let page_ids = ids(&page.json());
        let Some(last) = page_ids.last() else { break };
        path = format!("{HISTORY}?limit=5&before={last}");
        seen.extend(page_ids);
    }
    assert_eq!(
        seen, all_ids,
        "the older pages of five cover the history once, newest first"
    );

    // NEWER: walk with `after` = the id of the first row of the page before (the oldest rows first, each page newest first)
    let mut seen = Vec::new();
    let mut path = format!("{HISTORY}?limit=5&after=0");
    let mut pages = 0;
    loop {
        let page = call(&built, Some(Who::Manager), "GET", &path, None).await;
        expect(&page, 200, None, "a newer page");
        let page_ids = ids(&page.json());
        let Some(newest) = page_ids.first() else {
            break;
        };
        assert!(
            page_ids.windows(2).all(|w| w[0] > w[1]),
            "a newer page is newest first too"
        );
        path = format!("{HISTORY}?limit=5&after={newest}");
        let mut forward = page_ids;
        forward.reverse();
        seen.extend(forward);
        pages += 1;
    }
    let mut oldest_first = all_ids.clone();
    oldest_first.reverse();
    assert_eq!(
        seen, oldest_first,
        "the newer pages cover the history once, oldest page first"
    );
    assert_eq!(pages, 5);

    // one channel
    let only_a = call(
        &built,
        Some(Who::Manager),
        "GET",
        &format!("{HISTORY}?channel={a}"),
        None,
    )
    .await
    .json();
    assert_eq!(only_a.as_array().unwrap().len(), 12);
    assert!(
        only_a
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["channelId"] == json!(a.to_string()))
    );
    // ... and the row is the row the history of the channel shows
    let of_channel = call(
        &built,
        Some(Who::Manager),
        "GET",
        &channel_path(&a.to_string(), "/deliveries"),
        None,
    )
    .await
    .json();
    assert_eq!(
        only_a, of_channel,
        "the same rows, the same shape, the same order"
    );
    let paged = call(
        &built,
        Some(Who::Manager),
        "GET",
        &format!("{HISTORY}?channel={b}&limit=4&before={}", all_ids[2]),
        None,
    )
    .await
    .json();
    assert!(paged.as_array().unwrap().len() <= 4);
    assert!(
        paged
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["channelId"] == json!(b.to_string()))
    );

    // cursors past the ends
    let future = call(
        &built,
        Some(Who::Manager),
        "GET",
        &format!("{HISTORY}?before=9223372036854775807&limit=3"),
        None,
    )
    .await
    .json();
    assert_eq!(
        ids(&future),
        all_ids[..3],
        "a cursor in the future is the newest page"
    );
    let beyond = call(
        &built,
        Some(Who::Manager),
        "GET",
        &format!("{HISTORY}?after=9223372036854775807"),
        None,
    )
    .await
    .json();
    assert_eq!(beyond, json!([]));
    let before_first = call(
        &built,
        Some(Who::Manager),
        "GET",
        &format!("{HISTORY}?before=1"),
        None,
    )
    .await
    .json();
    assert_eq!(before_first, json!([]));

    // a row of the history has the shape of the channel history's and no secret
    for row in first.as_array().unwrap() {
        let mut keys: Vec<&String> = row.as_object().unwrap().keys().collect();
        keys.sort();
        for key in [
            "id",
            "channelId",
            "messageId",
            "dedupeKey",
            "severity",
            "origin",
            "attempt",
            "outcome",
            "retryable",
            "latencyMs",
            "createdAt",
        ] {
            assert!(keys.iter().any(|k| *k == key), "{key} in {keys:?}");
        }
    }
    must_not_contain("history", &first.to_string(), &ALL_CANARIES);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_cluster_history_never_shows_another_clusters_rows_and_a_foreign_channel_is_a_404() {
    let (built, stub) = world(&random_key_text("k1")).await;
    let cluster = id_of(&built, "cluster_id");
    let other = id_of(&built, "other_cluster_id");
    let mine = made_by(&built, &stub, "cluster_id", "manager_user_id", "mine").await;
    let foreign = made_by(
        &built,
        &stub,
        "other_cluster_id",
        "other_owner_user_id",
        "foreign",
    )
    .await;
    log_rows(&built, cluster, mine, 6, "delivered", "alert").await;
    log_rows(&built, other, foreign, 30, "timeout", "alert").await;
    // another cluster's rows that name MY channel, and rows with no cluster
    log_rows(&built, other, mine, 5, "blocked", "alert").await;
    run_sql(
        &built,
        &format!(
            "INSERT INTO notification_deliveries (channel_id, cluster_id, message_id, dedupe_key, severity, origin, attempt, outcome, retryable, latency_ms) \
             SELECT '{mine}', NULL, gen_random_uuid(), 'none', 'critical', 'alert', 1, 'invalid_config', false, 1 FROM generate_series(1, 4)"
        ),
    )
    .await;
    let canary_outcome = "timeout";
    for who in [Who::Manager, Who::ClusterAdmin, Who::Owner, Who::Admin] {
        let rows = call(
            &built,
            Some(who),
            "GET",
            &format!("{HISTORY}?limit=200"),
            None,
        )
        .await;
        expect(&rows, 200, None, "history");
        let rows = rows.json();
        assert_eq!(
            rows.as_array().unwrap().len(),
            6,
            "{who:?}: this cluster's six rows and no other row"
        );
        for row in rows.as_array().unwrap() {
            assert_eq!(row["channelId"], json!(mine.to_string()));
            assert_ne!(row["outcome"], canary_outcome, "another cluster's row");
            assert_eq!(row["outcome"], "delivered");
        }
        // a channel that is not this cluster's: the 404 of every channel route, whoever asks, whatever it is
        let legacy = id_of(&built, "owner_channel_id");
        for target in [foreign, legacy, Uuid::new_v4()] {
            let response = call(
                &built,
                Some(who),
                "GET",
                &format!("{HISTORY}?channel={target}"),
                None,
            )
            .await;
            expect(
                &response,
                404,
                Some(0x00110012),
                &format!("{who:?}: channel={target}"),
            );
        }
    }
    // the other cluster reads its own through its own path
    let theirs = call(
        &built,
        Some(Who::Admin),
        "GET",
        "/api/clusters/{other_cluster_id}/notification-deliveries?limit=200",
        None,
    )
    .await
    .json();
    assert_eq!(
        theirs.as_array().unwrap().len(),
        35,
        "30 + the 5 written for it through my channel's id"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_cluster_history_refuses_hostile_parameters_without_echoing_them_and_bounds_the_page() {
    let (built, stub) = world(&random_key_text("k1")).await;
    let cluster = id_of(&built, "cluster_id");
    let mine = made_by(&built, &stub, "cluster_id", "manager_user_id", "mine").await;
    log_rows(&built, cluster, mine, 250, "delivered", "alert").await;
    let canary = "h-canary-6e1d0a";
    for raw in [
        "limit=0".to_string(),
        "limit=201".to_string(),
        "limit=-3".to_string(),
        "limit=99999999999999999999999".to_string(),
        format!("limit={canary}"),
        "limit=%00".to_string(),
        "limit=1%2C2".to_string(),
        "before=0".to_string(),
        "before=-1".to_string(),
        "before=9223372036854775808".to_string(),
        format!("before={canary}"),
        "before=1;%20TABLE%20notification_deliveries".to_string(),
        "before=%27%20OR%201%3D1".to_string(),
        "after=-2".to_string(),
        format!("after={canary}"),
        format!("channel={canary}"),
        "channel=%00".to_string(),
        format!("channel={mine}x"),
        "before=3&after=2".to_string(),
        "limit=2&limit=3".to_string(),
        format!("{canary}=1"),
        "beforeId=2".to_string(),
        format!("channel={mine}&channel={mine}"),
    ] {
        let response = call(
            &built,
            Some(Who::Manager),
            "GET",
            &format!("{HISTORY}?{raw}"),
            None,
        )
        .await;
        assert_eq!(response.status.as_u16(), 400, "{raw}: {}", response.text());
        assert_eq!(code_of(&response).as_deref(), Some("0x00110003"), "{raw}");
        must_not_contain(&raw, &response.text(), &[canary]);
    }
    // a page is at most 200 rows however many exist, in both directions
    let page = call(
        &built,
        Some(Who::Manager),
        "GET",
        &format!("{HISTORY}?limit=200"),
        None,
    )
    .await
    .json();
    assert_eq!(page.as_array().unwrap().len(), 200);
    let after = call(
        &built,
        Some(Who::Manager),
        "GET",
        &format!("{HISTORY}?limit=200&after=1"),
        None,
    )
    .await
    .json();
    assert_eq!(after.as_array().unwrap().len(), 200);
    // none of that changed the table
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM notification_deliveries").await,
        "250"
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// 3. the catalog
// ---------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_catalog_is_the_golden_answer_with_an_etag_a_304_and_the_gate_before_both() {
    let (built, _stub) = world(&random_key_text("k1")).await;
    let golden: Value = serde_json::from_str(GOLDEN).expect("the golden file");
    for who in [Who::Manager, Who::ClusterAdmin, Who::Owner, Who::Admin] {
        let response = call(&built, Some(who), "GET", KINDS, None).await;
        expect(&response, 200, None, &format!("{who:?}"));
        assert_eq!(
            response.json(),
            golden,
            "{who:?}: the answer is the golden one (the route renders what the service gives)"
        );
        assert_eq!(response.header("content-type"), Some("application/json"));
        assert_eq!(response.header("cache-control"), Some("private, no-cache"));
        let etag = response.header("etag").expect("an ETag").to_string();
        assert!(
            etag.starts_with('"') && etag.ends_with('"') && etag.len() == 34,
            "{etag}"
        );
        // the same answer twice: the same validator
        assert_eq!(
            call(&built, Some(who), "GET", KINDS, None)
                .await
                .header("etag"),
            Some(etag.as_str())
        );
    }
    let first = call(&built, Some(Who::Manager), "GET", KINDS, None).await;
    let etag = first.header("etag").unwrap().to_string();
    must_not_contain("the catalog", &first.text(), &ALL_CANARIES);

    // a client that holds this version gets a 304 with the validator and no body
    for header in [
        etag.clone(),
        format!("W/{etag}"),
        format!("\"stale\", {etag}"),
        "*".to_string(),
    ] {
        let response = call_with_headers(
            &built,
            Some(Who::Manager),
            KINDS,
            &[("If-None-Match", &header)],
        )
        .await;
        assert_eq!(
            response.status.as_u16(),
            304,
            "{header}: {}",
            response.text()
        );
        assert!(response.body.is_empty(), "a 304 has no body");
        assert_eq!(response.header("etag"), Some(etag.as_str()));
        assert_eq!(response.header("cache-control"), Some("private, no-cache"));
    }
    // a client that holds another version gets the whole answer
    for header in ["\"stale\"", "", "garbage", &etag[1..etag.len() - 1]] {
        let response = call_with_headers(
            &built,
            Some(Who::Manager),
            KINDS,
            &[("If-None-Match", header)],
        )
        .await;
        assert_eq!(response.status.as_u16(), 200, "{header:?}");
        assert_eq!(response.json(), golden);
    }

    // the gate comes first: a caller that may not read the catalog learns nothing from a matching validator
    for (who, label) in [
        (Some(Who::Viewer), "viewer"),
        (Some(Who::Outsider), "outsider"),
    ] {
        let response = call_with_headers(&built, who, KINDS, &[("If-None-Match", &etag)]).await;
        expect(
            &response,
            403,
            Some(0x00110002),
            &format!("{label} with the right validator"),
        );
        assert!(
            response.header("etag").is_none(),
            "{label}: no validator on a refusal"
        );
        let plain = call(&built, who, "GET", KINDS, None).await;
        expect(&plain, 403, Some(0x00110002), label);
    }
    let anonymous = call_with_headers(&built, None, KINDS, &[("If-None-Match", &etag)]).await;
    assert_eq!(anonymous.status.as_u16(), 401);
    expect(
        &call(
            &built,
            Some(Who::Owner),
            "GET",
            "/api/clusters/00000000-0000-4000-8000-00000000dead/notification-channel-kinds",
            None,
        )
        .await,
        404,
        Some(0x00110001),
        "an unknown cluster",
    );
    expect(
        &call(
            &built,
            Some(Who::Owner),
            "GET",
            "/api/clusters/{other_cluster_id}/notification-channel-kinds",
            None,
        )
        .await,
        403,
        Some(0x00110002),
        "a non-member of the cluster",
    );
    expect(
        &call(
            &built,
            Some(Who::Owner),
            "GET",
            "/api/clusters/not-a-uuid-echo-canary/notification-channel-kinds",
            None,
        )
        .await,
        400,
        Some(0x00FF0006),
        "a path that is no uuid",
    );
    // the catalog is read-only: no other method is routed
    for method in ["POST", "PUT", "DELETE"] {
        let response = call(&built, Some(Who::Owner), method, KINDS, Some("{}")).await;
        assert_eq!(response.status.as_u16(), 405, "{method}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_with_no_key_says_so_in_the_catalog_before_the_first_save_and_a_key_changes_only_that()
 {
    // the same app under the cipher that is not configured (what a deployment with no key runs)
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    install(&mut built, Arc::new(DisabledSecretCipher));
    let keyless = call(&built, Some(Who::Manager), "GET", KINDS, None).await;
    expect(&keyless, 200, None, "the catalog without a key");
    assert_eq!(keyless.json()["secretStorage"], json!({"available": false}));
    // ... and it says so before the first save: the save itself is the 503 without Retry-After
    let stub = Stub::start().await;
    let create = call(
        &built,
        Some(Who::Manager),
        "POST",
        COLLECTION,
        Some(&webhook_body(&stub, "no key")),
    )
    .await;
    expect(&create, 503, Some(0x00110017), "a create with no key");
    assert!(create.headers.get("retry-after").is_none());
    // with a key
    let (keyed_world, _stub) = world(&random_key_text("k1")).await;
    let keyed = call(&keyed_world, Some(Who::Manager), "GET", KINDS, None).await;
    assert_eq!(keyed.json()["secretStorage"], json!({"available": true}));
    // the two answers differ in that one boolean, and so do their validators
    let (mut a, b) = (keyless.json(), keyed.json());
    a["secretStorage"] = b["secretStorage"].clone();
    assert_eq!(a, b);
    assert_ne!(keyless.header("etag"), keyed.header("etag"));
    // a client that holds the keyless version is not told "not modified" by the keyed server
    let stale = keyless.header("etag").unwrap().to_string();
    let response = call_with_headers(
        &keyed_world,
        Some(Who::Manager),
        KINDS,
        &[("If-None-Match", &stale)],
    )
    .await;
    assert_eq!(response.status.as_u16(), 200);
    // nothing of the key (its id, its text) is in either
    for text in [keyless.text(), keyed.text()] {
        must_not_contain(
            "the catalog",
            &text,
            &["k1", "vz1.", "VEZHA_SECRET", "/run/secrets"],
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// 4. one role x route matrix over the three reads
// ---------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_list_the_history_and_the_catalog_have_one_role_matrix_and_one_tenancy() {
    let (built, stub) = world(&random_key_text("k1")).await;
    made_by(&built, &stub, "cluster_id", "manager_user_id", "one").await;
    let whos: [(Option<Who>, &str); 8] = [
        (None, "anonymous"),
        (Some(Who::Outsider), "outsider"),
        (Some(Who::Viewer), "viewer"),
        (Some(Who::Manager), "manager"),
        (Some(Who::ClusterAdmin), "cluster admin"),
        (Some(Who::Owner), "owner"),
        (Some(Who::Admin), "platform admin"),
        (Some(Who::Blocked), "blocked"),
    ];
    for (who, label) in whos {
        let reader = matches!(
            who,
            Some(Who::Manager | Who::ClusterAdmin | Who::Owner | Who::Admin)
        );
        for (name, path) in [
            ("list", COLLECTION.to_string()),
            ("history", HISTORY.to_string()),
            ("catalog", KINDS.to_string()),
        ] {
            let response = call(&built, who, "GET", &path, None).await;
            match (who, reader) {
                (None, _) => assert_eq!(response.status.as_u16(), 401, "{label}: {name}"),
                (Some(Who::Blocked), _) => {
                    assert!(
                        matches!(response.status.as_u16(), 401 | 403),
                        "{label}: {name}: {}",
                        response.status
                    )
                }
                (_, true) => expect(&response, 200, None, &format!("{label}: {name}")),
                (_, false) => expect(
                    &response,
                    403,
                    Some(0x00110002),
                    &format!("{label}: {name}"),
                ),
            }
        }
    }
    // an unknown cluster is a 404 on the three, and so is a cluster that is not the caller's for a member of another (a 403)
    for tail in [
        "notification-channels",
        "notification-deliveries",
        "notification-channel-kinds",
    ] {
        let ghost = format!("/api/clusters/00000000-0000-4000-8000-00000000dead/{tail}");
        expect(
            &call(&built, Some(Who::Owner), "GET", &ghost, None).await,
            404,
            Some(0x00110001),
            &ghost,
        );
        let other = format!("/api/clusters/{{other_cluster_id}}/{tail}");
        expect(
            &call(&built, Some(Who::Owner), "GET", &other, None).await,
            403,
            Some(0x00110002),
            &other,
        );
        // a method the route does not have
        let path = format!("/api/clusters/{{cluster_id}}/{tail}");
        let response = call(&built, Some(Who::Owner), "DELETE", &path, None).await;
        assert!(
            matches!(response.status.as_u16(), 405),
            "{tail}: {}",
            response.status
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// 5. a held lock on the log
// ---------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_held_lock_on_the_log_is_a_503_with_retry_after_for_the_list_and_the_history_inside_the_bounds_and_the_pool_recovers()
 {
    let (built, stub) = world(&random_key_text("k1")).await;
    let cluster = id_of(&built, "cluster_id");
    let id = made_by(&built, &stub, "cluster_id", "manager_user_id", "held").await;
    log_rows(&built, cluster, id, 3, "delivered", "alert").await;
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let holder = crate::connect_postgres(&url, "s7d1-lock-holder")
        .await
        .expect("connect the holder");
    holder
        .batch_execute("BEGIN; LOCK TABLE notification_deliveries IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("the lock");

    let started = Instant::now();
    let reads = join_all((0..6).map(|n| {
        let path = if n % 2 == 0 {
            COLLECTION.to_string()
        } else {
            HISTORY.to_string()
        };
        let built = &built;
        async move { call(built, Some(Who::Manager), "GET", &path, None).await }
    }));
    let probe = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        scalar(
            &built,
            "SELECT count(*)::text FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND pid <> pg_backend_pid()",
        )
        .await
    };
    let other = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let began = Instant::now();
        let response = call(&built, Some(Who::Owner), "GET", "/api/clusters", None).await;
        (response.status.as_u16(), began.elapsed())
    };
    let (answers, waiting, (other_status, other_took)) = tokio::join!(reads, probe, other);
    let took = started.elapsed();
    let waiting: usize = waiting.parse().expect("a count");
    assert!(
        waiting <= 2,
        "{waiting} sessions wait on the lock: the notification pool is two connections"
    );
    assert_eq!(other_status, 200, "the other pools answer");
    assert!(other_took < Duration::from_secs(3), "{other_took:?}");
    assert!(took < Duration::from_secs(40), "six reads took {took:?}");
    for response in &answers {
        expect(response, 503, Some(0x00090001), "a read under a held lock");
        assert!(
            response.headers.get("retry-after").is_some(),
            "{:?}",
            response.headers
        );
        must_not_contain("the 503", &response.text(), &ALL_CANARIES);
    }
    // the catalog reads nothing from the database for its answer: it is not held up (the gate reads the cluster tables, which are free)
    let catalog = call(&built, Some(Who::Manager), "GET", KINDS, None).await;
    expect(&catalog, 200, None, "the catalog during the lock");

    holder.batch_execute("ROLLBACK").await.expect("release");
    drop(holder);
    let list = call(&built, Some(Who::Manager), "GET", COLLECTION, None).await;
    expect(&list, 200, None, "the list after the release");
    assert_eq!(list.json()[0]["lastDelivery"]["outcome"], "delivered");
    expect(
        &call(&built, Some(Who::Manager), "GET", HISTORY, None).await,
        200,
        None,
        "the history after the release",
    );
}
