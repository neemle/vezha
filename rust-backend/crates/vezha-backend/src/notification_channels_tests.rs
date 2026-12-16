//! VEZHA-208 S7b-2, plain tier: the pieces of the cluster notification-channel routes that need no database. The error table, the request
//! bodies (nothing a client sends is echoed), the query of the delivery history, the settings of the composition root (the key text, the
//! key file, the allow-list of private networks), the composed service (the policy it carries), the pool accounting, the route inventory, and
//! the source scans that pin where the pieces are built (once, in the business API only, no SQL in a handler, the test-only override named
//! nowhere in production). The routes through the real router and a real database are `http_characterization_alerts_tests::s7b2_channels`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use uuid::Uuid;
use vezha_application::{
    ChannelConfig, ChannelError, ChannelServiceError, ChannelStoreError, CreateChannel,
    MinSeverity, RepoError, RetryPolicy, SecretError,
};

use crate::bootstrap::notify_channels::{
    ChannelSettings, PRIVATE_NETWORKS_ENV, SECRET_KEYS_ENV, SECRET_KEYS_FILE_ENV,
    channel_settings_from, compose_channel_service, parse_private_networks,
};
use crate::codes;
use crate::http::notification_channels::{
    BODY_LIMIT_BYTES, DELIVERIES_DEFAULT_LIMIT, DELIVERIES_MAX_LIMIT, channel_error,
};

const CANARY: &str = "echo-canary-9e8d7c41";

fn key_text() -> String {
    use base64::Engine;
    // 32 random bytes made at the time of the test (two random UUIDs): a test key is never written down
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    key[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    format!(
        "k1:{}",
        base64::engine::general_purpose::STANDARD.encode(key)
    )
}

// ---------------------------------------------------------------------------------------------------------------------
// the one error table
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_error_table_maps_every_service_error_to_one_status_and_code() {
    let invalid = ChannelServiceError::Invalid(ChannelError::invalid_config("url: must be https"));
    let table: Vec<(ChannelServiceError, StatusCode, u64, Option<u64>)> = vec![
        (
            ChannelServiceError::UnknownKind,
            StatusCode::BAD_REQUEST,
            codes::ERR_CHANNEL_UNKNOWN_KIND,
            None,
        ),
        (
            invalid,
            StatusCode::BAD_REQUEST,
            codes::ERR_CHANNEL_INVALID,
            None,
        ),
        (
            ChannelServiceError::NotFound,
            StatusCode::NOT_FOUND,
            codes::ERR_CHANNEL_NOT_FOUND,
            None,
        ),
        (
            ChannelServiceError::VersionConflict { current: 7 },
            StatusCode::CONFLICT,
            codes::ERR_CHANNEL_VERSION_CONFLICT,
            None,
        ),
        (
            ChannelServiceError::LimitReached,
            StatusCode::CONFLICT,
            codes::ERR_CHANNEL_LIMIT_REACHED,
            None,
        ),
        (
            ChannelServiceError::RateLimited {
                retry_after: Duration::from_secs(42),
            },
            StatusCode::TOO_MANY_REQUESTS,
            codes::ERR_CHANNEL_TEST_RATE_LIMITED,
            Some(42),
        ),
        (
            ChannelServiceError::Store(ChannelStoreError::Secret(SecretError::NotConfigured)),
            StatusCode::SERVICE_UNAVAILABLE,
            codes::ERR_CHANNEL_SECRETS_NOT_CONFIGURED,
            None,
        ),
        (
            ChannelServiceError::Store(ChannelStoreError::Secret(SecretError::Unreadable)),
            StatusCode::CONFLICT,
            codes::ERR_CHANNEL_SECRETS_UNREADABLE,
            None,
        ),
        (
            ChannelServiceError::Store(ChannelStoreError::Secret(SecretError::TooLong)),
            StatusCode::BAD_REQUEST,
            codes::ERR_CHANNEL_INVALID,
            None,
        ),
        (
            ChannelServiceError::Store(ChannelStoreError::Secret(SecretError::Failed)),
            StatusCode::INTERNAL_SERVER_ERROR,
            codes::ERR_CHANNEL_SECRETS_FAILED,
            None,
        ),
        (
            ChannelServiceError::Store(ChannelStoreError::UnknownKind),
            StatusCode::INTERNAL_SERVER_ERROR,
            codes::ERR_CHANNEL_SECRETS_FAILED,
            None,
        ),
        // the database: the pool's 503 with Retry-After for a pool or lock failure (as every PG2 reader), the fixed 500 for the rest
        (
            ChannelServiceError::Store(ChannelStoreError::Repo(RepoError::Unavailable(
                "pool".into(),
            ))),
            StatusCode::SERVICE_UNAVAILABLE,
            0x00090001,
            Some(5),
        ),
        (
            ChannelServiceError::Store(ChannelStoreError::Repo(RepoError::LockNotAvailable)),
            StatusCode::SERVICE_UNAVAILABLE,
            0x00090001,
            Some(5),
        ),
        (
            ChannelServiceError::Store(ChannelStoreError::Repo(RepoError::Overloaded)),
            StatusCode::SERVICE_UNAVAILABLE,
            0x00090001,
            Some(5),
        ),
        // QA (S7b-2, F-10): a read that waited for a lock until the pool's `statement_timeout` is the same outage as a write that waited
        // for `lock_timeout`
        (
            ChannelServiceError::Store(ChannelStoreError::Repo(RepoError::Timeout)),
            StatusCode::SERVICE_UNAVAILABLE,
            0x00090001,
            Some(5),
        ),
        (
            ChannelServiceError::Store(ChannelStoreError::Repo(RepoError::ConnectionLost)),
            StatusCode::INTERNAL_SERVER_ERROR,
            0x00FF0002,
            None,
        ),
        (
            ChannelServiceError::Store(ChannelStoreError::Repo(RepoError::Reference {
                constraint: Some("notification_channels_cluster_id_fkey".into()),
            })),
            StatusCode::NOT_FOUND,
            codes::ERR_CHANNEL_CLUSTER_NOT_FOUND,
            None,
        ),
    ];
    for (error, status, code, retry_after) in table {
        let shown = format!("{error:?}");
        let answer = channel_error(error);
        assert_eq!(answer.status, status, "{shown}");
        assert_eq!(answer.code, code, "{shown}");
        assert_eq!(answer.retry_after_secs(), retry_after, "{shown}");
    }
}

#[test]
fn no_answer_of_the_table_carries_a_value_a_key_or_a_database_text() {
    let secrets = [CANARY, "postgres://user:pw@host/db", "SQLSTATE"];
    for error in [
        ChannelServiceError::Invalid(ChannelError::invalid_config(
            "config: the destination changed, enter again: token",
        )),
        ChannelServiceError::VersionConflict { current: 3 },
        ChannelServiceError::Store(ChannelStoreError::Repo(RepoError::Internal(
            "a statement failed: SQLSTATE 23505 Failing row contains (echo-canary-9e8d7c41)"
                .to_string(),
        ))),
        ChannelServiceError::Store(ChannelStoreError::Repo(RepoError::Conflict {
            constraint: Some("notification_channels_pkey".into()),
        })),
    ] {
        let answer = channel_error(error);
        for secret in secrets {
            assert!(
                !answer.message.contains(secret),
                "`{secret}` in {:?}",
                answer.message
            );
        }
    }
    // the 503 of a missing key is the one 503 that no retry fixes: no Retry-After (an operator must configure the keys)
    let answer = channel_error(ChannelServiceError::Store(ChannelStoreError::Secret(
        SecretError::NotConfigured,
    )));
    assert_eq!(
        answer.retry_after_secs(),
        None,
        "a retry in 5 s would be a lie"
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// the bodies
// ---------------------------------------------------------------------------------------------------------------------

fn json_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers
}

#[tokio::test]
async fn a_body_that_is_not_a_json_object_is_refused_without_a_word_of_it() {
    use crate::http::notification_channels::read_object as read;
    for (body, status) in [
        (format!("not json {CANARY}"), StatusCode::BAD_REQUEST),
        (format!("[\"{CANARY}\"]"), StatusCode::BAD_REQUEST),
        (format!("\"{CANARY}\""), StatusCode::BAD_REQUEST),
        (String::new(), StatusCode::BAD_REQUEST),
        (format!("{{\"a\": \"{CANARY}\""), StatusCode::BAD_REQUEST),
    ] {
        let error = read(&json_headers(), Body::from(body.clone()))
            .await
            .expect_err("a refusal");
        assert_eq!(
            (error.status, error.code),
            (status, codes::ERR_CHANNEL_BODY),
            "{body}"
        );
        assert!(!error.message.contains(CANARY), "{}", error.message);
    }
    // bytes that are not UTF-8
    let error = read(&json_headers(), Body::from(vec![0xff, 0xfe, 0x7b]))
        .await
        .expect_err("a refusal");
    assert_eq!(error.status, StatusCode::BAD_REQUEST);
    // the content type: none, text, a JSON type with a charset (accepted)
    let mut text = HeaderMap::new();
    text.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    for headers in [HeaderMap::new(), text] {
        let error = read(&headers, Body::from("{}"))
            .await
            .expect_err("a refusal");
        assert_eq!(error.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let mut charset = HeaderMap::new();
    charset.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    assert!(read(&charset, Body::from("{}")).await.is_ok());
}

#[tokio::test]
async fn the_size_cap_is_checked_before_the_body_is_parsed() {
    use crate::http::notification_channels::read_object as read;
    // over the cap, declared and not declared: the 413, and the text names the cap, not the body
    let big = format!("{{\"a\":\"{}\"}}", "x".repeat(BODY_LIMIT_BYTES));
    let error = read(&json_headers(), Body::from(big.clone()))
        .await
        .expect_err("too large");
    assert_eq!(error.status, StatusCode::PAYLOAD_TOO_LARGE);
    let mut declared = json_headers();
    declared.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&(BODY_LIMIT_BYTES + 1).to_string()).unwrap(),
    );
    let error = read(&declared, Body::from("{}"))
        .await
        .expect_err("too large by declaration");
    assert_eq!(error.status, StatusCode::PAYLOAD_TOO_LARGE);
    // exactly at the cap it is read
    let padding = "x".repeat(BODY_LIMIT_BYTES - "{\"a\":\"\"}".len());
    let at_cap = format!("{{\"a\":\"{padding}\"}}");
    assert_eq!(at_cap.len(), BODY_LIMIT_BYTES);
    assert!(read(&json_headers(), Body::from(at_cap)).await.is_ok());
    assert_eq!(BODY_LIMIT_BYTES, 32 * 1024);
}

#[test]
fn the_query_of_the_delivery_history_is_a_closed_set_and_never_quoted() {
    use crate::http::notification_channels::deliveries_query as parse;
    assert_eq!(parse(None).unwrap(), (None, DELIVERIES_DEFAULT_LIMIT));
    assert_eq!(parse(Some("")).unwrap(), (None, 50));
    assert_eq!(parse(Some("limit=10")).unwrap(), (None, 10));
    assert_eq!(
        parse(Some("beforeId=77&limit=200")).unwrap(),
        (Some(77), 200)
    );
    assert_eq!(DELIVERIES_MAX_LIMIT, 200);
    for bad in [
        format!("limit={CANARY}"),
        "limit=0".to_string(),
        "limit=201".to_string(),
        "limit=-1".to_string(),
        "limit=".to_string(),
        format!("beforeId={CANARY}"),
        "beforeId=0".to_string(),
        "beforeId=-5".to_string(),
        "beforeId=99999999999999999999".to_string(),
        format!("{CANARY}=1"),
        "extra=1".to_string(),
        "limit=5&extra=1".to_string(),
    ] {
        let error = parse(Some(&bad)).expect_err(&bad);
        assert_eq!(
            (error.status, error.code),
            (StatusCode::BAD_REQUEST, codes::ERR_CHANNEL_BODY),
            "{bad}"
        );
        assert!(!error.message.contains(CANARY), "{bad}: {}", error.message);
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the settings of the composition root
// ---------------------------------------------------------------------------------------------------------------------

fn lookup_of(pairs: &[(&str, String)]) -> impl Fn(&str) -> Option<String> {
    let map: BTreeMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    move |key| map.get(key).cloned()
}

fn no_file(_: &str) -> std::io::Result<String> {
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "no file in this test",
    ))
}

#[test]
fn with_nothing_configured_the_cipher_refuses_and_no_private_network_is_allowed() {
    let settings = channel_settings_from(&lookup_of(&[]), &no_file).expect("defaults");
    assert!(!settings.cipher_configured);
    assert!(settings.private_networks.is_empty());
    // the refusing cipher: nothing is sealed, nothing opens
    assert_eq!(
        settings.cipher.seal("c", "v"),
        Err(SecretError::NotConfigured)
    );
    assert_eq!(
        settings.cipher.open("c", "vz1.k1.x"),
        Err(SecretError::NotConfigured)
    );
    // blank values are nothing
    let blank = channel_settings_from(
        &lookup_of(&[
            (SECRET_KEYS_ENV, "   ".to_string()),
            (SECRET_KEYS_FILE_ENV, "\n".to_string()),
            (PRIVATE_NETWORKS_ENV, " , ".to_string()),
        ]),
        &no_file,
    )
    .expect("blank is unset");
    assert!(!blank.cipher_configured && blank.private_networks.is_empty());
}

#[test]
fn a_key_in_the_environment_makes_the_real_cipher() {
    let text = key_text();
    let settings = channel_settings_from(&lookup_of(&[(SECRET_KEYS_ENV, text.clone())]), &no_file)
        .expect("a key");
    assert!(settings.cipher_configured);
    let sealed = settings.cipher.seal("ctx", "value").expect("seals");
    assert!(sealed.starts_with("vz1.k1."), "{sealed}");
    assert_eq!(settings.cipher.open("ctx", &sealed).as_deref(), Ok("value"));
    assert_eq!(
        settings.cipher.open("other", &sealed),
        Err(SecretError::Unreadable)
    );
}

#[test]
fn a_key_file_is_read_once_and_gives_the_same_cipher_as_the_environment() {
    let text = key_text();
    let read = {
        let text = text.clone();
        move |path: &str| -> std::io::Result<String> {
            assert_eq!(
                path, "/run/secrets/vezha_secret_keys",
                "the path of the setting, trimmed"
            );
            Ok(format!("{text}\n"))
        }
    };
    let from_file = channel_settings_from(
        &lookup_of(&[(
            SECRET_KEYS_FILE_ENV,
            " /run/secrets/vezha_secret_keys ".to_string(),
        )]),
        &read,
    )
    .expect("a key file");
    let from_env =
        channel_settings_from(&lookup_of(&[(SECRET_KEYS_ENV, text)]), &no_file).expect("a key");
    let sealed = from_file.cipher.seal("ctx", "value").unwrap();
    assert_eq!(from_env.cipher.open("ctx", &sealed).as_deref(), Ok("value"));
}

fn refusal_of(pairs: &[(&str, String)], read: &dyn Fn(&str) -> std::io::Result<String>) -> String {
    match channel_settings_from(&lookup_of(pairs), read) {
        Ok(_) => panic!("this configuration must be refused"),
        Err(error) => format!("{error} {error:?}"),
    }
}

#[test]
fn a_configuration_that_cannot_be_used_stops_the_start_and_names_no_key() {
    let text = key_text();
    let key_part = text.split(':').nth(1).unwrap().to_string();
    // both sources: ambiguous
    let shown = refusal_of(
        &[
            (SECRET_KEYS_ENV, text.clone()),
            (SECRET_KEYS_FILE_ENV, "/x".to_string()),
        ],
        &no_file,
    );
    assert!(
        shown.contains(SECRET_KEYS_ENV) && shown.contains(SECRET_KEYS_FILE_ENV),
        "{shown}"
    );
    assert!(!shown.contains(&key_part[..16]), "{shown}");
    // an unreadable file: the kind of the failure, not the path's content
    let shown = refusal_of(&[(SECRET_KEYS_FILE_ENV, "/nope".to_string())], &no_file);
    assert!(shown.contains("cannot be read"), "{shown}");
    // a key text the ring refuses (wrong length, weak, duplicate id): the position and the problem, never the text
    for bad in [
        format!("k1:{}", &key_part[..20]),
        format!("k1:{}", base64_of(&[0u8; 32])),
        format!("K1:{key_part}"),
        format!("{text} {text}"),
        "no colon here".to_string(),
        format!("k1:{CANARY}"),
    ] {
        let shown = refusal_of(&[(SECRET_KEYS_ENV, bad.clone())], &no_file);
        assert!(shown.contains("secret keys cannot be used"), "{shown}");
        assert!(
            !shown.contains(&key_part[..16]) && !shown.contains(CANARY),
            "{shown}"
        );
    }
    // the same through a file
    let from_file = refusal_of(&[(SECRET_KEYS_FILE_ENV, "/k".to_string())], &|_| {
        Ok(format!("k1:{CANARY}"))
    });
    assert!(!from_file.contains(CANARY), "{from_file}");
}

fn base64_of(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[test]
fn the_allow_list_of_private_networks_is_cidrs_or_the_start_is_refused() {
    assert_eq!(parse_private_networks("").unwrap().len(), 0);
    assert_eq!(parse_private_networks("10.0.0.0/8").unwrap().len(), 1);
    assert_eq!(
        parse_private_networks("10.0.0.0/8, 192.168.0.0/16\nfd00::/8")
            .unwrap()
            .len(),
        3
    );
    for bad in [
        "10.0.0.0",
        "10.0.0.0/33",
        "fd00::/129",
        "not-a-network",
        "10.0.0.0/8, oops",
        "10.0.0.0/-1",
        "/8",
    ] {
        let error = parse_private_networks(bad).expect_err(bad);
        let shown = error.to_string();
        assert!(
            shown.contains(PRIVATE_NETWORKS_ENV) && shown.contains("entry"),
            "{shown}"
        );
    }
    // an entry that is wrong is named by its position: the second
    let shown = parse_private_networks("10.0.0.0/8, oops")
        .unwrap_err()
        .to_string();
    assert!(shown.contains("entry 2"), "{shown}");
}

// ---------------------------------------------------------------------------------------------------------------------
// the composed service: the policy it carries, nothing dialled
// ---------------------------------------------------------------------------------------------------------------------

fn composed(settings: &ChannelSettings) -> Arc<vezha_application::ChannelService> {
    let config = crate::bootstrap::config::notification_pool_config(
        "postgres://nobody@127.0.0.1:1/none",
        10,
    )
    .expect("a pool configuration");
    compose_channel_service(&config, settings, Arc::new(crate::app_state::BackendClock))
        .expect("the use cases, over a pool that dials nothing")
}

fn webhook(url: &str) -> CreateChannel {
    CreateChannel {
        id: Uuid::new_v4(),
        cluster_id: Uuid::new_v4(),
        actor: Uuid::new_v4(),
        client_ip: None,
        kind: "webhook".to_string(),
        display_name: None,
        config: ChannelConfig::new().with("url", url),
        enabled: true,
        min_severity: MinSeverity::Warning,
        retry: RetryPolicy::DEFAULT,
    }
}

#[tokio::test]
async fn the_composed_service_has_the_fourteen_kinds_and_dials_nothing_until_it_is_called() {
    let service = composed(&channel_settings_from(&lookup_of(&[]), &no_file).unwrap());
    let kinds = service.kinds();
    assert_eq!(kinds.len(), 14, "{kinds:?}");
    for kind in [
        "webhook",
        "slack",
        "teams",
        "discord",
        "mattermost",
        "rocketchat",
        "matrix",
        "ntfy",
        "pushover",
        "gotify",
        "pushbullet",
        "pagerduty",
        "opsgenie",
        "twilio",
    ] {
        assert!(kinds.contains(&kind), "{kind} is not registered: {kinds:?}");
    }
}

#[tokio::test]
async fn the_production_policy_refuses_http_and_private_addresses_unless_the_operator_allows_the_network()
 {
    use ChannelServiceError::Invalid;
    let strict = composed(&channel_settings_from(&lookup_of(&[]), &no_file).unwrap());
    for url in [
        "http://hooks.example.test/x",
        "https://127.0.0.1/x",
        "https://[::1]/x",
        "https://10.1.2.3/x",
        "https://192.168.1.10/x",
        "https://169.254.169.254/latest/meta-data",
        "https://100.100.100.200/x",
        "https://user:pw@hooks.example.test/x",
    ] {
        let refused = strict.create(webhook(url)).await;
        assert!(matches!(refused, Err(Invalid(_))), "{url}: {refused:?}");
    }
    // the operator allows the private network 10.0.0.0/8: 10.1.2.3 passes the validation (and meets the database that is not there)
    let allowed = composed(
        &channel_settings_from(
            &lookup_of(&[(PRIVATE_NETWORKS_ENV, "10.0.0.0/8".to_string())]),
            &no_file,
        )
        .unwrap(),
    );
    let reached_the_store = allowed.create(webhook("https://10.1.2.3/x")).await;
    assert!(
        matches!(reached_the_store, Err(ChannelServiceError::Store(_))),
        "{reached_the_store:?}"
    );
    // ... and a wide allow-list re-opens nothing that must stay shut: loopback, link-local, the metadata services
    let wide = composed(
        &channel_settings_from(
            &lookup_of(&[(PRIVATE_NETWORKS_ENV, "0.0.0.0/0, ::/0".to_string())]),
            &no_file,
        )
        .unwrap(),
    );
    for url in [
        "https://127.0.0.1/x",
        "https://[::1]/x",
        "https://169.254.169.254/x",
        "https://100.100.100.200/x",
        "https://168.63.129.16/x",
        "https://[fd00:ec2::254]/x",
        "http://10.1.2.3/x",
    ] {
        let refused = wide.create(webhook(url)).await;
        assert!(matches!(refused, Err(Invalid(_))), "{url}: {refused:?}");
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the pool accounting
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_notification_pool_is_two_connections_and_a_replica_holds_the_sum_of_its_classes() {
    use crate::bootstrap::config::{
        FAVORITES_POOL_MAX_SIZE, REPOSITORY_POOL_MAX_SIZE, notification_pool_config,
    };
    let connection = "postgres://nobody@127.0.0.1:1/none";
    assert_eq!(
        notification_pool_config(connection, 10).unwrap().max_size,
        2
    );
    assert_eq!(
        notification_pool_config(connection, 1).unwrap().max_size,
        1,
        "never more than the in-tree pool"
    );
    assert_eq!(
        notification_pool_config(connection, 0).unwrap().max_size,
        1,
        "at least one"
    );
    assert_eq!(vezha_adapter_postgres::NOTIFICATION_POOL_MAX_SIZE, 2);
    // the statement bound of the production pools is on this one too
    assert!(
        notification_pool_config(connection, 10)
            .unwrap()
            .statement_timeout
            .is_some()
    );
    // a string that asks for TLS this build cannot give is refused here, as for the other pools
    assert!(notification_pool_config("postgres://u@h/db?sslmode=require", 10).is_err());
    // the accounting of rust-backend/TESTING.md: the in-tree pool of a business-api replica (10), the directory pool (8 since VEZHA-35
    // PG2c-1b; it was 4 when S7b-2 was written, and this test pinned 18 and 22 for the two), the favourites (2) and the notification
    // pool (2): 22 per replica on the merged tree
    // (VEZHA-35 PG2c-4: the directory pool is 6 and the account standing has a pool of 2 of its own: the 8 are carved, the 22 stay;
    // VEZHA-29 S-RAW-11 (701.1): the account class is 4 now, because the user lookup of every request joined the standing read on it and two
    // connections missed D9, so the replica is 24 here: the audit class's 8 are counted in `qab_the_replicas_a_default_postgres_carries_are_pinned`)
    let in_tree = 10;
    assert_eq!(REPOSITORY_POOL_MAX_SIZE, 6);
    // (VEZHA-29 S-RAW-11b, 701.1: the size is `PINNED_ACCOUNT_POOL` (6), not a number of this test; 4 since S-RAW-11)
    assert_eq!(
        crate::bootstrap::config::ACCOUNT_POOL_MAX_SIZE,
        crate::sraw13b_tests::PINNED_ACCOUNT_POOL
    );
    let per_replica = in_tree
        + REPOSITORY_POOL_MAX_SIZE
        + crate::bootstrap::config::ACCOUNT_POOL_MAX_SIZE
        + FAVORITES_POOL_MAX_SIZE
        + vezha_adapter_postgres::NOTIFICATION_POOL_MAX_SIZE;
    assert_eq!(
        per_replica,
        10 + 6 + crate::sraw13b_tests::PINNED_ACCOUNT_POOL + 2 + 2
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// the inventory and the source scans
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_route_inventory_gained_exactly_the_cluster_notification_channel_routes() {
    let inventory = crate::route_inventory_tests::inventory();
    let mine: Vec<&str> = inventory
        .lines()
        .filter(|line| line.contains("/notification-channels"))
        .collect();
    assert_eq!(
        mine,
        [
            "route /api/clusters/{cluster_id}/notification-channels => post:create_cluster_notification_channel,get:list_cluster_notification_channels",
            "route /api/clusters/{cluster_id}/notification-channels/{channel_id} => get:get_cluster_notification_channel,put:update_cluster_notification_channel,delete:delete_cluster_notification_channel",
            "route /api/clusters/{cluster_id}/notification-channels/{channel_id}/test => post:test_cluster_notification_channel",
            "route /api/clusters/{cluster_id}/notification-channels/{channel_id}/deliveries => get:list_cluster_notification_channel_deliveries",
        ]
    );
    // the legacy per-user routes are the same six as before
    let legacy: Vec<&str> = inventory
        .lines()
        .filter(|line| line.starts_with("route /api/notifications/"))
        .collect();
    assert_eq!(legacy.len(), 6, "{legacy:?}");
}

/// The production text of a file of this crate (up to its first `#[cfg(test)]`), comments dropped.
fn production(text: &str) -> String {
    let end = text.find("\n#[cfg(test)]").unwrap_or(text.len());
    text[..end]
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The whole text of a file with the comment lines dropped (a file whose production code continues after test items).
fn code_only(text: &str) -> String {
    text.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_handlers_hold_no_sql_no_pool_and_no_cipher() {
    let handlers = production(include_str!("http/notification_channels.rs"));
    for needle in [
        "SELECT ",
        "INSERT ",
        "UPDATE ",
        "DELETE FROM",
        ".query(",
        "query_one",
        "execute(",
        "business_db",
        "tokio_postgres",
        "PgPool",
        "diesel",
        "AesGcmCipher",
        "KeyRing",
        "vezha_adapter_",
        "HttpClient",
        "HttpPolicy",
        "reqwest",
    ] {
        assert!(
            !handlers.contains(needle),
            "http/notification_channels.rs says `{needle}`: a handler calls ChannelService and nothing else"
        );
    }
    assert!(
        handlers.contains(".channels"),
        "the handlers go through the service"
    );
}

#[test]
fn the_pieces_are_built_once_in_the_business_api_composition_and_nowhere_else() {
    let composition = production(include_str!("bootstrap/notify_channels.rs"));
    assert_eq!(
        composition
            .matches("PgNotificationRepositories::lazy(")
            .count(),
        1,
        "one notification pool, built in one place"
    );
    assert_eq!(
        composition.matches("HttpPolicy::strict()").count(),
        1,
        "one production policy"
    );
    assert_eq!(
        composition.matches("ChannelRegistry::new(").count(),
        1,
        "one registry"
    );
    assert_eq!(
        composition.matches("AesGcmCipher::new(").count(),
        1,
        "one real cipher"
    );
    assert_eq!(
        composition.matches("DisabledSecretCipher").count(),
        2,
        "the refusing cipher: the import and the one place that wires it"
    );
    // the call that builds the service is in `open_pg_adapters_on` (the business API's repositories) and nowhere else
    let config = code_only(include_str!("bootstrap/config.rs"));
    assert_eq!(config.matches("compose_channel_service(").count(), 1);
    // the other modes build nothing of it: the notification worker, the alert evaluator, the gateway modes, the aux and the utility modes
    for (name, text) in [
        ("notify.rs", include_str!("notify.rs")),
        ("alert_eval.rs", include_str!("alert_eval.rs")),
        ("bootstrap/modes.rs", include_str!("bootstrap/modes.rs")),
        (
            "bootstrap/enrolment_ingress.rs",
            include_str!("bootstrap/enrolment_ingress.rs"),
        ),
        ("bootstrap/utility.rs", include_str!("bootstrap/utility.rs")),
        ("bootstrap/bus.rs", include_str!("bootstrap/bus.rs")),
        ("bootstrap/mail.rs", include_str!("bootstrap/mail.rs")),
    ] {
        let code = production(text);
        for needle in [
            "notify_channels",
            "compose_channel_service",
            "PgNotificationRepositories",
            "ChannelService",
            "AesGcmCipher",
        ] {
            assert!(
                !code.contains(needle),
                "{name} says `{needle}`: only the business API builds the channel use cases (S7d wires the worker)"
            );
        }
    }
    // the override that loosens the address rules is named in no production file of the backend
    for (name, text) in [
        (
            "bootstrap/notify_channels.rs",
            include_str!("bootstrap/notify_channels.rs"),
        ),
        ("bootstrap/config.rs", include_str!("bootstrap/config.rs")),
        (
            "http/notification_channels.rs",
            include_str!("http/notification_channels.rs"),
        ),
        ("app_state.rs", include_str!("app_state.rs")),
    ] {
        assert!(
            !production(text).contains("local_test"),
            "{name} names the test-only override"
        );
    }
}

#[test]
fn the_state_holds_the_service_the_composition_built_and_no_mode_but_the_business_api_has_a_state()
{
    let state = production(include_str!("app_state.rs"));
    assert!(state.contains("pub(crate) channels: Arc<vezha_application::ChannelService>"));
    // `AppState` is built in one place
    assert_eq!(
        code_only(include_str!("bootstrap/config.rs"))
            .matches("Ok(Arc::new(AppState {")
            .count(),
        1
    );
}
