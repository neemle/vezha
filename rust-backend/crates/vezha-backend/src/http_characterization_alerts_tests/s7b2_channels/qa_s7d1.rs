//! VEZHA-208 S7d-1 QA, database tier: what the author's `s7d1.rs` does not ask of the three new reads.
//!
//! * the catalog answer and its 304 name `Vary: Authorization` (F-1): the answer depends on who asks, so a cache that stores it anyway
//!   must key it by the credential; a refusal carries no validator and no `Vary`;
//! * the cluster-wide history walked in BOTH directions while rows are appended between the pages: every row that existed at the start is
//!   seen exactly once and in order, a new row never shifts a page already read, and the walk after the cursor ends on the new rows;
//! * the largest page the route can answer (200 rows with the longest dedupe key and the longest error text the log keeps) has a size
//!   that is bounded and recorded;
//! * a `channel` that is not the cluster's answers the same 404 whatever it is (another cluster's channel, a legacy channel, an unknown id):
//!   the status, the code AND the text are byte-identical, so the answer holds no oracle.

use std::time::{Duration, Instant};

use super::*;

const KINDS: &str = "/api/clusters/{cluster_id}/notification-channel-kinds";
const HISTORY: &str = "/api/clusters/{cluster_id}/notification-deliveries";

async fn get(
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

fn ids_in(page: &Value) -> Vec<i64> {
    page.as_array()
        .expect("an array")
        .iter()
        .map(|r| r["id"].as_i64().expect("an id"))
        .collect()
}

async fn rows(built: &Built, cluster: Uuid, channel: Uuid, count: u32) {
    run_sql(
        built,
        &format!(
            "INSERT INTO notification_deliveries \
               (channel_id, cluster_id, message_id, dedupe_key, severity, origin, attempt, outcome, retryable, latency_ms) \
             SELECT '{channel}', '{cluster}', gen_random_uuid(), 'incident-' || g, 'warning', 'alert', 1, 'delivered', false, 1 \
               FROM generate_series(1, {count}) g"
        ),
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_catalog_names_vary_authorization_on_the_answer_and_on_the_304_and_a_refusal_names_no_validator()
 {
    let (built, _stub) = world(&random_key_text("q1")).await;
    for who in [Who::Manager, Who::ClusterAdmin, Who::Owner, Who::Admin] {
        let first = get(&built, Some(who), KINDS, &[]).await;
        expect(&first, 200, None, "catalog");
        assert_eq!(first.header("vary"), Some("Authorization"), "{who:?}: 200");
        assert_eq!(
            first.header("cache-control"),
            Some("private, no-cache"),
            "{who:?}"
        );
        let etag = first.header("etag").expect("an ETag").to_string();
        let again = get(&built, Some(who), KINDS, &[("if-none-match", &etag)]).await;
        expect(&again, 304, None, "304");
        assert_eq!(again.header("vary"), Some("Authorization"), "{who:?}: 304");
        assert_eq!(again.header("etag"), Some(etag.as_str()), "{who:?}");
        assert!(again.text().is_empty(), "{who:?}: a 304 has no body");
    }
    // a caller that may not read it is told nothing: no validator, no cache header that would let a cache keep the refusal
    let etag = get(&built, Some(Who::Manager), KINDS, &[])
        .await
        .header("etag")
        .expect("an ETag")
        .to_string();
    for who in [Who::Viewer, Who::Outsider, Who::User] {
        let refused = get(&built, Some(who), KINDS, &[("if-none-match", &etag)]).await;
        expect(&refused, 403, Some(0x00110002), &format!("{who:?}"));
        assert!(refused.header("etag").is_none(), "{who:?}");
        assert!(!refused.text().contains(etag.trim_matches('"')), "{who:?}");
    }
    let anonymous = get(&built, None, KINDS, &[("if-none-match", &etag)]).await;
    assert_eq!(anonymous.status.as_u16(), 401);
    assert!(anonymous.header("etag").is_none());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_history_walked_older_and_newer_while_rows_are_appended_sees_every_row_once_and_shifts_nothing()
 {
    let (built, stub) = world(&random_key_text("q2")).await;
    let cluster = id_of(&built, "cluster_id");
    let channel = made_by(&built, &stub, "cluster_id", "manager_user_id", "walk").await;
    let mine = |count| rows(&built, cluster, channel, count);
    mine(53).await;
    let all = |limit: u32| format!("{HISTORY}?limit={limit}");
    let start = get(&built, Some(Who::Manager), &all(200), &[]).await.json();
    let at_start = ids_in(&start);
    assert_eq!(at_start.len(), 53);

    // older: walk the pages of 7 from the newest, appending 3 rows between two pages: the rows of the start are seen once, in order
    let mut seen = Vec::new();
    let mut path = all(7);
    loop {
        let page = get(&built, Some(Who::Manager), &path, &[]).await;
        expect(&page, 200, None, "older");
        let page = ids_in(&page.json());
        if page.is_empty() {
            break;
        }
        assert!(
            page.windows(2).all(|w| w[0] > w[1]),
            "newest first: {page:?}"
        );
        path = format!("{HISTORY}?limit=7&before={}", page.last().unwrap());
        seen.extend(page);
        mine(3).await;
    }
    assert_eq!(
        seen, at_start,
        "older: exactly the rows of the start, each once, in order (the rows appended between the pages are newer than the cursor)"
    );

    // newer: from the oldest page, pages of 7, appending 3 rows between two pages: the walk ends only when it has caught up with every row
    let total: Vec<i64> = {
        let page = get(&built, Some(Who::Manager), &all(200), &[]).await.json();
        let mut ids = ids_in(&page);
        ids.reverse();
        ids
    };
    let mut walked: Vec<i64> = Vec::new();
    let mut path = format!("{HISTORY}?limit=7&after=0");
    for _ in 0..40 {
        let page = get(&built, Some(Who::Manager), &path, &[]).await;
        expect(&page, 200, None, "newer");
        let mut page = ids_in(&page.json());
        if page.is_empty() {
            break;
        }
        assert!(
            page.windows(2).all(|w| w[0] > w[1]),
            "newest first: {page:?}"
        );
        // the cursor of the next page is the id at the NEWER edge of this one
        path = format!("{HISTORY}?limit=7&after={}", page[0]);
        page.reverse();
        walked.extend(page);
        if walked.len() < 25 {
            mine(2).await;
        }
    }
    let mut sorted = walked.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), walked.len(), "newer: no row twice");
    assert!(
        walked.windows(2).all(|w| w[0] < w[1]),
        "newer: oldest first"
    );
    // the rows of the start are the OLDEST ones, so the walk's first 53 rows are exactly them (the first rows of `total` were read at its start)
    assert_eq!(
        &walked[..53.min(walked.len())],
        &total[..53.min(total.len())]
    );
    // and it caught up: the last row walked is the newest row of the log
    let newest = get(&built, Some(Who::Manager), &all(1), &[]).await.json();
    assert_eq!(walked.last(), ids_in(&newest).first());
    assert_eq!(
        walked.len() as i64,
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM notification_deliveries WHERE cluster_id = '{cluster}'"
            )
        )
        .await
        .parse::<i64>()
        .unwrap(),
        "newer: every row of the cluster, once"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_largest_page_has_a_bounded_size_and_the_longest_texts_the_log_keeps_are_all_it_holds()
{
    let (built, stub) = world(&random_key_text("q3")).await;
    let cluster = id_of(&built, "cluster_id");
    let channel = made_by(&built, &stub, "cluster_id", "manager_user_id", "big").await;
    // the longest dedupe key (200 characters) and error text (200 bytes) the table takes, an actor, every optional column set
    run_sql(
        &built,
        &format!(
            "INSERT INTO notification_deliveries \
               (channel_id, cluster_id, message_id, dedupe_key, severity, origin, actor_id, attempt, outcome, retryable, retry_after_seconds, http_status_class, latency_ms, error_text) \
             SELECT '{channel}', '{cluster}', gen_random_uuid(), repeat('k', 200), 'critical', 'test', '{}', 10, 'unavailable', true, 3600, 5, 2147483647, repeat('e', 200) \
               FROM generate_series(1, 250)",
            id_of(&built, "manager_user_id")
        ),
    )
    .await;
    let page = get(
        &built,
        Some(Who::Manager),
        &format!("{HISTORY}?limit=200"),
        &[],
    )
    .await;
    expect(&page, 200, None, "page");
    let body = page.text();
    assert_eq!(page.json().as_array().unwrap().len(), 200);
    eprintln!(
        "QA S7d-1: 200 rows with the longest texts: {} bytes",
        body.len()
    );
    assert!(
        body.len() < 200 * 1024,
        "a page of 200 rows is {} bytes, more than 200 KiB",
        body.len()
    );
    // the same rows, every one of them with its texts cut where the table keeps them
    for row in page.json().as_array().unwrap() {
        assert!(row["dedupeKey"].as_str().unwrap().chars().count() <= 200);
        assert!(row["errorText"].as_str().unwrap().len() <= 200);
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_channel_that_is_not_the_clusters_answers_the_same_404_to_the_byte_whatever_it_is() {
    let (built, stub) = world(&random_key_text("q4")).await;
    let foreign = made_by(
        &built,
        &stub,
        "other_cluster_id",
        "other_owner_user_id",
        "foreign",
    )
    .await;
    let deleted = made_by(&built, &stub, "cluster_id", "manager_user_id", "gone").await;
    expect(
        &call(
            &built,
            Some(Who::Owner),
            "DELETE",
            &channel_path(&deleted.to_string(), ""),
            None,
        )
        .await,
        204,
        None,
        "delete",
    );
    let legacy = id_of(&built, "owner_channel_id");
    let mut bodies = Vec::new();
    for target in [foreign, legacy, Uuid::new_v4(), deleted] {
        let response = get(
            &built,
            Some(Who::Manager),
            &format!("{HISTORY}?channel={target}"),
            &[],
        )
        .await;
        expect(
            &response,
            404,
            Some(0x00110012),
            &format!("channel={target}"),
        );
        let text = response.text();
        assert!(!text.contains(&target.to_string()), "the id is not echoed");
        bodies.push(text);
    }
    assert!(
        bodies.windows(2).all(|w| w[0] == w[1]),
        "the four answers differ: {bodies:?}"
    );
}

/// The validator is a function of the body alone: two replicas (two apps built from scratch, with different keys, over different databases)
/// and a "restart" (a third one) answer the same bytes and the same `ETag`; a replica with no key answers another one, and a client that
/// holds the keyed one is not told "not modified" by it (a rolling restart that makes two replicas disagree).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_replicas_and_a_restart_answer_the_same_etag_and_a_replica_with_no_key_answers_another()
{
    let mut answers = Vec::new();
    for key in ["r1", "r2", "after-a-restart"] {
        let (built, _stub) = world(&random_key_text(key)).await;
        let response = get(&built, Some(Who::Manager), KINDS, &[]).await;
        expect(&response, 200, None, key);
        answers.push((
            response.header("etag").expect("an ETag").to_string(),
            response.text(),
        ));
    }
    assert!(
        answers.windows(2).all(|w| w[0] == w[1]),
        "the replicas differ: {:?}",
        answers.iter().map(|a| &a.0).collect::<Vec<_>>()
    );
    let keyed = answers[0].0.clone();
    // a replica that has no key (the composition root's refusing cipher)
    let (mut built, _stub) = world(&random_key_text("r4")).await;
    super::install(
        &mut built,
        std::sync::Arc::new(vezha_application::DisabledSecretCipher),
    );
    let keyless = get(&built, Some(Who::Manager), KINDS, &[]).await;
    expect(&keyless, 200, None, "keyless");
    assert_ne!(keyless.header("etag"), Some(keyed.as_str()));
    let revalidated = get(
        &built,
        Some(Who::Manager),
        KINDS,
        &[("if-none-match", &keyed)],
    )
    .await;
    expect(
        &revalidated,
        200,
        None,
        "a client that holds the keyed answer is not told 'not modified' by a replica with no key",
    );
    assert_eq!(
        revalidated.json()["secretStorage"]["available"],
        json!(false)
    );
}

/// The gate of the three reads on the PRODUCTION pools (PG2c-1b): a lock on the member rows makes the gate read fail, and a MEMBER who may
/// read (a Manager, a cluster Admin) is told 503 with `Retry-After`, never the 403 "no access" of an outsider and never an answer: the
/// list, the history and the catalog (and its 304) all stand on the one gate.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failed_gate_read_is_a_503_for_the_list_the_history_and_the_catalog_never_a_403_and_never_an_answer()
 {
    let _serial = super::super::qa_pg2c1_bulk::SERIAL.lock().await;
    let (mut built, _stub) = world(&random_key_text("q5")).await;
    let _repositories = super::super::pg2c1b_gate_failures::rewire_production(
        &mut built,
        10,
        Duration::from_secs(5),
    );
    let paths = [
        "/api/clusters/{cluster_id}/notification-channels",
        HISTORY,
        KINDS,
    ];
    // warm: every route answers for a Manager
    let etag = {
        for path in paths {
            expect(
                &get(&built, Some(Who::Manager), path, &[]).await,
                200,
                None,
                path,
            );
        }
        get(&built, Some(Who::Manager), KINDS, &[])
            .await
            .header("etag")
            .expect("an ETag")
            .to_string()
    };
    let lock =
        super::super::qa_pg2c1_bulk::holder(&built, "cluster_members IN ACCESS EXCLUSIVE MODE")
            .await;
    for who in [Who::Manager, Who::ClusterAdmin, Who::Viewer] {
        for path in paths {
            for headers in [vec![], vec![("if-none-match", etag.as_str())]] {
                let asked = Instant::now();
                let response = tokio::time::timeout(
                    Duration::from_secs(45),
                    get(&built, Some(who), path, &headers),
                )
                .await
                .expect("an answer within 45 s: the gate read has a lock bound");
                assert_eq!(
                    (response.status.as_u16(), response.header("retry-after")),
                    (503, Some("5")),
                    "{who:?} {path} {headers:?}: {} after {:?}",
                    response.text(),
                    asked.elapsed()
                );
                assert!(
                    response.header("etag").is_none()
                        && !response.text().contains(etag.trim_matches('"')),
                    "{who:?} {path}: a failed gate tells nothing of the catalog"
                );
                assert!(
                    asked.elapsed() < Duration::from_secs(5),
                    "{:?}",
                    asked.elapsed()
                );
            }
        }
    }
    lock.batch_execute("ROLLBACK").await.expect("release");
    for path in paths {
        expect(
            &get(&built, Some(Who::Manager), path, &[]).await,
            200,
            None,
            path,
        );
    }
}
