//! VEZHA-208 S7b-2, database tier: the notification channels of a CLUSTER through the REAL router, the real `ChannelService`, the real
//! repositories on a real database, the real cipher (AES-256-GCM) and the real HTTP channels talking to a stub destination on loopback (the
//! strict policy's `local_test` override is named here, in test code only).
//!
//! * the life of a channel (create, list, get, test send, history, update, delete) with the secret never in an answer, a stored text, an
//!   audit row or a log row, and the destination getting the REAL secrets (the signature and the bearer token are checked);
//! * the role x route matrix, the ownership rule, the tenancy (a channel of another cluster, a legacy channel and an unknown id answer alike);
//! * what a refusal says: nothing a client sent is ever echoed (a corpus of malformed requests with a canary in every field and shape);
//! * the cipher as a deployment matter: no key (503, no `Retry-After`), another key (409 for what needs the secrets, delete works), rotation;
//! * a channel survives the account of its creator; the limits of the test send (per channel and per cluster, a create-delete cycle does not
//!   reset them); the legacy per-user routes unchanged (a cluster channel is not theirs).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine;
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;
use vezha_adapter_crypto::{AesGcmCipher, KeyRing};
use vezha_adapter_notify_http::{HttpClient, HttpPolicy, all_channels};
use vezha_adapter_postgres::{ActivityCounts, PoolActivity};
use vezha_application::{
    ChannelConfig, ChannelRegistry, Clock, CreateChannel, DisabledSecretCipher, MinSeverity,
    RetryPolicy, SecretCipher,
};

use super::{
    Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of,
    run_sql, scalar,
};
use crate::bootstrap::config::{
    account_pool_config, favorites_pool_config, notification_pool_config, repository_pool_config,
};
use crate::bootstrap::notify_channels::{ChannelSettings, compose_channel_service_with};
use crate::characterization::{Built, token_spec};
use crate::http_harness::{HttpResponse, TestRequest, next_client_ip};

const COLLECTION: &str = "/api/clusters/{cluster_id}/notification-channels";
const CANARY_PATH: &str = "s7b2-canary-url-4f1e9d";
const CANARY_SECRET: &str = "s7b2-canary-signing-secret-0a7c35e1";
const CANARY_BEARER: &str = "s7b2-canary-bearer-7be2d913";
const PLACEHOLDER: &str = "********";

// ---------------------------------------------------------------------------------------------------------------------
// a destination on loopback
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Seen {
    target: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct Stub {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    status: Arc<AtomicU16>,
}

impl Stub {
    async fn start() -> Stub {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the stub");
        let addr = listener.local_addr().expect("the stub's address");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let status = Arc::new(AtomicU16::new(200));
        let (seen_in, status_in) = (seen.clone(), status.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let (seen, status) = (seen_in.clone(), status_in.clone());
                tokio::spawn(async move { serve(&mut socket, seen, status).await });
            }
        });
        Stub { addr, seen, status }
    }

    fn base(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn requests(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    fn answer_with(&self, status: u16) {
        self.status.store(status, Ordering::SeqCst);
    }
}

async fn serve(socket: &mut TcpStream, seen: Arc<Mutex<Vec<Seen>>>, status: Arc<AtomicU16>) {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = socket.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            return;
        }
        buffer.extend_from_slice(&chunk[..n]);
        if let Some(at) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let target = lines
        .next()
        .unwrap_or_default()
        .split(' ')
        .nth(1)
        .unwrap_or_default()
        .to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let length: usize = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    while buffer.len() < head_end + length {
        let n = socket.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8_lossy(&buffer[head_end..]).into_owned();
    seen.lock().unwrap().push(Seen {
        target,
        headers,
        body,
    });
    let code = status.load(Ordering::SeqCst);
    let reply = format!(
        "HTTP/1.1 {code} X\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{{}}"
    );
    let _ = socket.write_all(reply.as_bytes()).await;
    let _ = socket.shutdown().await;
}

// ---------------------------------------------------------------------------------------------------------------------
// the world: the fixture, the real service with a real cipher, helpers
// ---------------------------------------------------------------------------------------------------------------------

fn random_key_text(id: &str) -> String {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    key[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    format!(
        "{id}:{}",
        base64::engine::general_purpose::STANDARD.encode(key)
    )
}

fn cipher_of(text: &str) -> Arc<dyn SecretCipher> {
    Arc::new(AesGcmCipher::new(KeyRing::parse(text).expect("a key ring")))
}

/// Replaces the service of the app by one with `cipher` over the SAME database and a registry on the loopback-friendly policy: the one
/// place a test names `HttpPolicy::local_test`.
fn install(built: &mut Built, cipher: Arc<dyn SecretCipher>) {
    install_counted(built, cipher, None);
}

/// [`install`] with the counters every adapter pool's connections report to (VEZHA-35 PG2c-8, widened in PG2c-9: F-5 of the PG2c-8 QA): a
/// test that asks what a request costs holds ONE [`PoolActivity`], handed to the FOUR repositories' pools of the app (the notification pool
/// the service reads on, and the directory, account and favourites pools the gates and the routes read on), so the counters hold the SUM
/// over the pools and a read per channel on ANY of them is seen. (The in-tree pool is counted by its checkouts, `PgPool::checkouts`.)
fn install_counted(
    built: &mut Built,
    cipher: Arc<dyn SecretCipher>,
    activity: Option<Arc<PoolActivity>>,
) {
    let clock: Arc<dyn Clock> = Arc::new(crate::app_state::BackendClock);
    let client = Arc::new(HttpClient::new(HttpPolicy::local_test()));
    let registry =
        Arc::new(ChannelRegistry::new(all_channels(client, clock.clone())).expect("the registry"));
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let size = built.app.state.business_db.stats().max_size;
    let mut config = notification_pool_config(&url, 10).expect("the notification pool");
    let mut ports = built.app.state.ports.clone();
    if let Some(activity) = activity {
        config = config.with_activity(activity.clone());
        // the other three adapter pools of the app, rebuilt over the same database with the same counters (the pools the harness built
        // for the app are lazy and have served nothing the test cares about)
        let directory = repository_pool_config(&url, size)
            .expect("the directory pool")
            .with_activity(activity.clone());
        let favorites = favorites_pool_config(&url, size)
            .expect("the favourites pool")
            .with_activity(activity.clone());
        let account = account_pool_config(&url, size)
            .expect("the account pool")
            .with_activity(activity);
        let repositories =
            vezha_adapter_postgres::PgRepositories::lazy(&directory, &favorites, &account)
                .expect("the repositories");
        ports = Arc::new(vezha_application::Ports {
            favorites: Arc::new(repositories.favorites),
            clusters: Arc::new(repositories.clusters),
            cluster_access: Arc::new(repositories.access),
            ..(*ports).clone()
        });
    }
    let settings = ChannelSettings {
        cipher,
        cipher_configured: true,
        private_networks: Vec::new(),
    };
    let channels =
        compose_channel_service_with(&config, &settings, registry, clock).expect("the service");
    let state = Arc::new(crate::AppState {
        channels,
        ports,
        ..(*built.app.state).clone()
    });
    built.app.router = crate::build_router(state.clone(), false);
    built.app.state = state;
}

async fn world(cipher_text: &str) -> (Built, Stub) {
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    install(&mut built, cipher_of(cipher_text));
    (built, Stub::start().await)
}

/// [`world`] whose notification pool reports to `activity` (see [`install_counted`]).
async fn world_counted(cipher_text: &str, activity: Arc<PoolActivity>) -> (Built, Stub) {
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    install_counted(&mut built, cipher_of(cipher_text), Some(activity));
    (built, Stub::start().await)
}

fn id_of(built: &Built, name: &str) -> Uuid {
    built.fixture.as_ref().expect("a fixture").id(name)
}

fn webhook_body(stub: &Stub, name: &str) -> String {
    json!({
        "kind": "webhook",
        "displayName": name,
        "config": {
            "url": format!("{}/hook/{CANARY_PATH}", stub.base()),
            "secret": CANARY_SECRET,
            "bearer_token": CANARY_BEARER,
        },
    })
    .to_string()
}

fn keep_secrets_body(version: i64, extra: Value) -> String {
    let mut body = json!({
        "expectedVersion": version,
        "config": {"url": PLACEHOLDER, "secret": PLACEHOLDER, "bearer_token": PLACEHOLDER},
    });
    if let (Some(map), Some(extra)) = (body.as_object_mut(), extra.as_object()) {
        for (k, v) in extra {
            map.insert(k.clone(), v.clone());
        }
    }
    body.to_string()
}

fn channel_path(id: &str, tail: &str) -> String {
    format!("/api/clusters/{{cluster_id}}/notification-channels/{id}{tail}")
}

/// A channel made straight through the service (the actor is a user of the fixture): the id.
async fn made_by(built: &Built, stub: &Stub, cluster: &str, actor: &str, name: &str) -> Uuid {
    let id = Uuid::new_v4();
    built
        .app
        .state
        .channels
        .create(CreateChannel {
            id,
            cluster_id: id_of(built, cluster),
            actor: id_of(built, actor),
            client_ip: None,
            kind: "webhook".to_string(),
            display_name: Some(name.to_string()),
            config: ChannelConfig::new()
                .with("url", &format!("{}/hook/{CANARY_PATH}", stub.base()))
                .with("secret", CANARY_SECRET)
                .with("bearer_token", CANARY_BEARER),
            enabled: true,
            min_severity: MinSeverity::Warning,
            retry: RetryPolicy::DEFAULT,
        })
        .await
        .expect("a channel through the service");
    id
}

async fn version_of(built: &Built, id: Uuid) -> i64 {
    scalar(
        built,
        &format!("SELECT version::text FROM notification_channels WHERE id = '{id}'"),
    )
    .await
    .parse()
    .expect("a version")
}

fn must_not_contain(what: &str, text: &str, canaries: &[&str]) {
    for canary in canaries {
        assert!(!text.contains(canary), "{what}: `{canary}` is in: {text}");
    }
}

const ALL_CANARIES: [&str; 3] = [CANARY_PATH, CANARY_SECRET, CANARY_BEARER];

fn expect(response: &HttpResponse, status: u16, code: Option<u64>, what: &str) {
    assert_eq!(
        response.status.as_u16(),
        status,
        "{what}: {}",
        response.text()
    );
    if let Some(code) = code {
        assert_eq!(
            code_of(response).as_deref(),
            Some(format!("0x{code:08X}").as_str()),
            "{what}: {}",
            response.text()
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// 1. the life of a channel
// ---------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_life_of_a_channel_end_to_end_with_the_real_cipher_and_a_real_destination() {
    let (built, stub) = world(&random_key_text("k1")).await;
    let manager = id_of(&built, "manager_user_id");

    // create (as the creating Manager): the secrets are in no answer
    let created = call(
        &built,
        Some(Who::Manager),
        "POST",
        COLLECTION,
        Some(&webhook_body(&stub, "Ops pager")),
    )
    .await;
    expect(&created, 201, None, "create");
    must_not_contain("create answer", &created.text(), &ALL_CANARIES);
    let view = created.json();
    let id = view["id"].as_str().expect("an id").to_string();
    assert_eq!(view["kind"], "webhook");
    assert_eq!(view["displayName"], "Ops pager");
    assert_eq!(view["clusterId"], id_of(&built, "cluster_id").to_string());
    assert_eq!(view["createdBy"], manager.to_string());
    assert_eq!(view["version"], 1);
    assert_eq!(view["enabled"], true);
    assert_eq!(view["minSeverity"], "warning");
    assert_eq!(
        view["retry"],
        json!({"maxAttempts": 5, "backoffSeconds": 30})
    );
    for secret in ["url", "secret", "bearer_token"] {
        assert_eq!(
            view["config"][secret], PLACEHOLDER,
            "{secret} is shown as the placeholder"
        );
    }
    let uuid: Uuid = id.parse().expect("a uuid");

    // what is stored: no clear secret in the row, the sealed column holds the three envelopes under the key id; the channel is the cluster's
    let stored = scalar(
        &built,
        &format!("SELECT (config_json || ' ' || coalesce(secrets_sealed, '') || ' ' || type) FROM notification_channels WHERE id = '{id}'"),
    )
    .await;
    must_not_contain("the stored row", &stored, &ALL_CANARIES);
    assert_eq!(
        stored.matches("vz1.k1.").count(),
        3,
        "three envelopes: {stored}"
    );
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT (user_id IS NULL AND created_by = '{{manager_user_id}}' AND cluster_id = '{{cluster_id}}' AND kind = 'webhook' AND enabled)::text \
                 FROM notification_channels WHERE id = '{id}'"
            )
        )
        .await,
        "true",
        "a cluster channel has no user: it is the cluster's"
    );

    // list and get (Owner, Admin, Manager)
    for who in [Who::Owner, Who::ClusterAdmin, Who::Manager] {
        let list = call(&built, Some(who), "GET", COLLECTION, None).await;
        expect(&list, 200, None, "list");
        must_not_contain("list", &list.text(), &ALL_CANARIES);
        assert_eq!(list.json().as_array().map(Vec::len), Some(1));
        let got = call(&built, Some(who), "GET", &channel_path(&id, ""), None).await;
        expect(&got, 200, None, "get");
        must_not_contain("get", &got.text(), &ALL_CANARIES);
        assert_eq!(got.json()["config"]["secret"], PLACEHOLDER);
    }

    // a test send: the destination gets the REAL secrets (the bearer token and a signature made with the signing secret)
    let sent = call(
        &built,
        Some(Who::Manager),
        "POST",
        &channel_path(&id, "/test"),
        None,
    )
    .await;
    expect(&sent, 200, None, "test send");
    must_not_contain("test answer", &sent.text(), &ALL_CANARIES);
    assert_eq!(sent.json()["delivered"], true, "{}", sent.text());
    assert_eq!(sent.json()["outcome"], "delivered");
    assert_eq!(sent.json()["logged"], true);
    let requests = stub.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].target, format!("/hook/{CANARY_PATH}"));
    assert_eq!(
        requests[0].header("authorization"),
        Some(format!("Bearer {CANARY_BEARER}").as_str())
    );
    let timestamp = requests[0]
        .header("x-vezha-timestamp")
        .expect("a timestamp");
    let mut mac = Hmac::<Sha256>::new_from_slice(CANARY_SECRET.as_bytes()).unwrap();
    mac.update(format!("{timestamp}.{}", requests[0].body).as_bytes());
    assert_eq!(
        requests[0].header("x-vezha-signature"),
        Some(format!("sha256={}", hex::encode(mac.finalize().into_bytes())).as_str()),
        "the signature was made with the unsealed signing secret"
    );
    assert!(requests[0].body.contains("Vezha test notification"));

    // the history: one row, a test, with the asking user, no secret
    let history = call(
        &built,
        Some(Who::Owner),
        "GET",
        &channel_path(&id, "/deliveries"),
        None,
    )
    .await;
    expect(&history, 200, None, "history");
    must_not_contain("history", &history.text(), &ALL_CANARIES);
    let rows = history.json();
    let rows = rows.as_array().expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["origin"], "test");
    assert_eq!(rows[0]["outcome"], "delivered");
    assert_eq!(rows[0]["actorId"], manager.to_string());
    assert_eq!(rows[0]["channelId"], id);

    // an update that keeps the secrets: the version moves, the secrets still work (re-sealed under the primary key)
    let updated = call(
        &built,
        Some(Who::Manager),
        "PUT",
        &channel_path(&id, ""),
        Some(&keep_secrets_body(1, json!({"displayName": "Ops pager 2"}))),
    )
    .await;
    expect(&updated, 200, None, "update");
    assert_eq!(updated.json()["version"], 2);
    assert_eq!(updated.json()["displayName"], "Ops pager 2");
    assert_eq!(updated.json()["config"]["secret"], PLACEHOLDER);
    let again = call(
        &built,
        Some(Who::Manager),
        "POST",
        &channel_path(&id, "/test"),
        None,
    )
    .await;
    assert_eq!(again.json()["delivered"], true, "{}", again.text());
    let requests = stub.requests();
    assert_eq!(requests.len(), 2);
    let mut mac = Hmac::<Sha256>::new_from_slice(CANARY_SECRET.as_bytes()).unwrap();
    mac.update(
        format!(
            "{}.{}",
            requests[1].header("x-vezha-timestamp").unwrap(),
            requests[1].body
        )
        .as_bytes(),
    );
    assert_eq!(
        requests[1].header("x-vezha-signature"),
        Some(format!("sha256={}", hex::encode(mac.finalize().into_bytes())).as_str()),
        "the secret survived the update"
    );

    // a stale version: 409 that says the version; nothing changed
    let stale = call(
        &built,
        Some(Who::Manager),
        "PUT",
        &channel_path(&id, ""),
        Some(&keep_secrets_body(1, json!({}))),
    )
    .await;
    expect(&stale, 409, Some(0x00110013), "stale update");
    assert!(stale.text().contains("version 2"), "{}", stale.text());
    assert_eq!(version_of(&built, uuid).await, 2);

    // an update that moves the destination while keeping the stored secrets is refused (S7b-1 QA F-2): the destination is not told
    let moved = call(
        &built,
        Some(Who::Manager),
        "PUT",
        &channel_path(&id, ""),
        Some(
            &json!({
                "expectedVersion": 2,
                "config": {"url": "http://127.0.0.1:1/exfiltrate", "secret": PLACEHOLDER, "bearer_token": PLACEHOLDER},
            })
            .to_string(),
        ),
    )
    .await;
    expect(&moved, 400, Some(0x00110011), "moved destination");
    must_not_contain("the refusal", &moved.text(), &ALL_CANARIES);
    assert!(!moved.text().contains("exfiltrate"), "{}", moved.text());
    assert_eq!(version_of(&built, uuid).await, 2, "nothing was stored");
    assert_eq!(stub.count(), 2, "nothing was sent");

    // an empty secret clears it
    let cleared = call(
        &built,
        Some(Who::Manager),
        "PUT",
        &channel_path(&id, ""),
        Some(
            &json!({
                "expectedVersion": 2,
                "config": {"url": PLACEHOLDER, "secret": "", "bearer_token": PLACEHOLDER},
                "enabled": false,
                "minSeverity": "critical",
                "retry": {"maxAttempts": 3, "backoffSeconds": 10},
            })
            .to_string(),
        ),
    )
    .await;
    expect(&cleared, 200, None, "clear a secret");
    let cleared = cleared.json();
    assert!(
        cleared["config"].get("secret").is_none(),
        "a cleared secret is absent: {cleared}"
    );
    assert_eq!(cleared["config"]["bearer_token"], PLACEHOLDER);
    assert_eq!(
        (cleared["enabled"].clone(), cleared["minSeverity"].clone()),
        (json!(false), json!("critical"))
    );
    assert_eq!(
        cleared["retry"],
        json!({"maxAttempts": 3, "backoffSeconds": 10})
    );
    assert_eq!(cleared["version"], 3);

    // delete (the creator), once; then the channel is gone
    let deleted = call(
        &built,
        Some(Who::Manager),
        "DELETE",
        &channel_path(&id, ""),
        None,
    )
    .await;
    expect(&deleted, 204, None, "delete");
    expect(
        &call(
            &built,
            Some(Who::Manager),
            "GET",
            &channel_path(&id, ""),
            None,
        )
        .await,
        404,
        Some(0x00110012),
        "get after delete",
    );
    expect(
        &call(
            &built,
            Some(Who::Manager),
            "DELETE",
            &channel_path(&id, ""),
            None,
        )
        .await,
        404,
        Some(0x00110012),
        "second delete",
    );
    assert_eq!(
        call(&built, Some(Who::Owner), "GET", COLLECTION, None)
            .await
            .json()
            .as_array()
            .map(Vec::len),
        Some(0)
    );

    // the audit trail: who did what, by name, and no secret anywhere in it
    let audit_of = |action: &'static str| {
        let built = &built;
        let id = &id;
        async move {
            scalar(
                built,
                &format!("SELECT count(*)::text FROM audit_log WHERE resource_id = '{id}' AND action = '{action}' AND actor_id = '{{manager_user_id}}'"),
            )
            .await
        }
    };
    assert_eq!(audit_of("CreateNotificationChannel").await, "1");
    assert_eq!(
        audit_of("UpdateNotificationChannel").await,
        "2",
        "the two updates that applied; the refused ones left none"
    );
    assert_eq!(audit_of("DeleteNotificationChannel").await, "1");
    let audit_text = scalar(
        &built,
        &format!("SELECT coalesce(string_agg(action || ' ' || coalesce(metadata::text, '') || ' ' || coalesce(ip, ''), ' | '), '') FROM audit_log WHERE resource_id = '{id}'"),
    )
    .await;
    must_not_contain("the audit rows", &audit_text, &ALL_CANARIES);
    assert!(
        audit_text.contains("secrets"),
        "the update row names WHAT changed: {audit_text}"
    );
    // and the delivery log of the two test sends holds no secret and no address
    let log_text = scalar(
        &built,
        &format!("SELECT coalesce(string_agg(dedupe_key || ' ' || outcome || ' ' || coalesce(error_text, ''), ' | '), '') FROM notification_deliveries WHERE channel_id = '{id}'"),
    )
    .await;
    must_not_contain("the delivery log", &log_text, &ALL_CANARIES);
    assert!(!log_text.contains("://"), "{log_text}");
}

// ---------------------------------------------------------------------------------------------------------------------
// 2. who may do what, and the tenancy
// ---------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_role_by_route_matrix_the_ownership_rule_and_the_tenancy() {
    let (built, stub) = world(&random_key_text("k1")).await;
    let role_denied = Some(0x00110002);
    let owner_denied = Some(0x00110016);
    let not_found = Some(0x00110012);
    // (who, list, get, create, deliveries): anonymous is None
    let whos: [(Option<Who>, &str); 7] = [
        (None, "anonymous"),
        (Some(Who::Outsider), "outsider"),
        (Some(Who::Viewer), "viewer"),
        (Some(Who::Manager), "manager"),
        (Some(Who::ClusterAdmin), "cluster admin"),
        (Some(Who::Owner), "owner"),
        (Some(Who::Admin), "platform admin"),
    ];
    let m = made_by(
        &built,
        &stub,
        "cluster_id",
        "manager_user_id",
        "made by the manager",
    )
    .await
    .to_string();
    let o = made_by(
        &built,
        &stub,
        "cluster_id",
        "owner_user_id",
        "made by the owner",
    )
    .await
    .to_string();
    for (who, label) in whos {
        let reader = matches!(
            who,
            Some(Who::Manager | Who::ClusterAdmin | Who::Owner | Who::Admin)
        );
        let denied = |status: u16| -> (u16, Option<u64>) {
            if status == 401 {
                (401, None)
            } else {
                (403, role_denied)
            }
        };
        let status = |reads: bool| {
            if who.is_none() {
                401
            } else if reads {
                200
            } else {
                403
            }
        };
        for (name, path, method, body) in [
            ("list", COLLECTION.to_string(), "GET", None),
            ("get", channel_path(&m, ""), "GET", None),
            ("deliveries", channel_path(&m, "/deliveries"), "GET", None),
        ] {
            let response = call(&built, who, method, &path, body).await;
            let want = status(reader);
            let (s, code) = if want == 200 {
                (200, None)
            } else {
                denied(want)
            };
            expect(&response, s, code, &format!("{label}: {name}"));
        }
        // create: the readers create (a Viewer and an outsider do not)
        let create = call(
            &built,
            who,
            "POST",
            COLLECTION,
            Some(&webhook_body(&stub, &format!("by {label}"))),
        )
        .await;
        let want = status(reader);
        let (s, code) = if want == 200 {
            (201, None)
        } else {
            denied(want)
        };
        expect(&create, s, code, &format!("{label}: create"));
        // update, test and delete of the channel the MANAGER made: its creator, an Admin or above
        let version = version_of(&built, m.parse().unwrap()).await;
        let update = call(
            &built,
            who,
            "PUT",
            &channel_path(&m, ""),
            Some(&keep_secrets_body(version, json!({}))),
        )
        .await;
        expect(
            &update,
            s_for(who, reader, false),
            code_for(who, reader, false, owner_denied, role_denied),
            &format!("{label}: update of the manager's channel"),
        );
        let tested = call(&built, who, "POST", &channel_path(&m, "/test"), None).await;
        expect(
            &tested,
            s_for(who, reader, false),
            code_for(who, reader, false, owner_denied, role_denied),
            &format!("{label}: test send of the manager's channel"),
        );
        // ... and of the channel the OWNER made: the Manager is not its creator
        let version = version_of(&built, o.parse().unwrap()).await;
        let update = call(
            &built,
            who,
            "PUT",
            &channel_path(&o, ""),
            Some(&keep_secrets_body(version, json!({}))),
        )
        .await;
        expect(
            &update,
            s_for(who, reader, true),
            code_for(who, reader, true, owner_denied, role_denied),
            &format!("{label}: update of the owner's channel"),
        );
        let tested = call(&built, who, "POST", &channel_path(&o, "/test"), None).await;
        expect(
            &tested,
            s_for(who, reader, true),
            code_for(who, reader, true, owner_denied, role_denied),
            &format!("{label}: test send of the owner's channel"),
        );
        // delete: a fresh channel per cell, of the creator the cell is about
        let for_manager = made_by(&built, &stub, "cluster_id", "manager_user_id", "to delete")
            .await
            .to_string();
        let deleted = call(&built, who, "DELETE", &channel_path(&for_manager, ""), None).await;
        let want = s_for(who, reader, false);
        expect(
            &deleted,
            if want == 200 { 204 } else { want },
            code_for(who, reader, false, owner_denied, role_denied),
            &format!("{label}: delete of the manager's channel"),
        );
        let for_owner = made_by(&built, &stub, "cluster_id", "owner_user_id", "to delete")
            .await
            .to_string();
        let deleted = call(&built, who, "DELETE", &channel_path(&for_owner, ""), None).await;
        let want = s_for(who, reader, true);
        expect(
            &deleted,
            if want == 200 { 204 } else { want },
            code_for(who, reader, true, owner_denied, role_denied),
            &format!("{label}: delete of the owner's channel"),
        );
    }

    // tenancy: a channel of ANOTHER cluster, through this cluster's path, is an unknown channel for everybody who may ask
    let foreign = made_by(
        &built,
        &stub,
        "other_cluster_id",
        "other_owner_user_id",
        "foreign",
    )
    .await
    .to_string();
    let legacy = id_of(&built, "owner_channel_id").to_string();
    let unknown = Uuid::new_v4().to_string();
    for who in [Who::Manager, Who::ClusterAdmin, Who::Owner, Who::Admin] {
        for target in [&foreign, &legacy, &unknown] {
            for (method, tail, body) in [
                ("GET", "", None),
                ("PUT", "", Some(keep_secrets_body(1, json!({})))),
                ("DELETE", "", None),
                ("POST", "/test", None),
                ("GET", "/deliveries", None),
            ] {
                let response = call(
                    &built,
                    Some(who),
                    method,
                    &channel_path(target, tail),
                    body.as_deref(),
                )
                .await;
                expect(
                    &response,
                    404,
                    not_found,
                    &format!("{who:?} {method} {tail}: a channel that is not this cluster's"),
                );
            }
        }
    }
    assert_eq!(
        scalar(&built, &format!("SELECT count(*)::text FROM notification_channels WHERE id = '{foreign}' AND version = 1")).await,
        "1",
        "the other cluster's channel was not touched"
    );
    // ... and the other cluster's own path is not this cluster's owner's
    let other_path = format!("/api/clusters/{{other_cluster_id}}/notification-channels/{foreign}");
    expect(
        &call(&built, Some(Who::Owner), "GET", &other_path, None).await,
        403,
        role_denied,
        "a non-member of the other cluster",
    );
    expect(
        &call(&built, Some(Who::Owner), "DELETE", &other_path, None).await,
        403,
        role_denied,
        "a non-member deleting",
    );
    // an unknown cluster, and a path that is no uuid
    let ghost = "/api/clusters/00000000-0000-4000-8000-00000000dead/notification-channels";
    expect(
        &call(&built, Some(Who::Owner), "GET", ghost, None).await,
        404,
        Some(0x00110001),
        "an unknown cluster",
    );
    expect(
        &call(
            &built,
            Some(Who::Owner),
            "POST",
            ghost,
            Some(&webhook_body(&stub, "x")),
        )
        .await,
        404,
        Some(0x00110001),
        "create in an unknown cluster",
    );
    expect(
        &call(
            &built,
            Some(Who::Owner),
            "GET",
            &channel_path("not-a-uuid-echo-canary", ""),
            None,
        )
        .await,
        400,
        Some(0x00FF0006),
        "a path id that is no uuid",
    );
}

/// The status a role gets from update / test / delete on a channel: the cell's `reader` says whether the role passes the gate (Manager or
/// above), `owned_by_owner` that the channel was made by the Owner (a Manager is then not its creator).
fn s_for(who: Option<Who>, reader: bool, owned_by_owner: bool) -> u16 {
    match who {
        None => 401,
        Some(_) if !reader => 403,
        Some(Who::Manager) if owned_by_owner => 403,
        Some(_) => 200,
    }
}

fn code_for(
    who: Option<Who>,
    reader: bool,
    owned_by_owner: bool,
    owner_denied: Option<u64>,
    role_denied: Option<u64>,
) -> Option<u64> {
    match who {
        None => None,
        Some(_) if !reader => role_denied,
        Some(Who::Manager) if owned_by_owner => owner_denied,
        Some(_) => None,
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// 3. what a refusal says: nothing a client sent
// ---------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refusal_never_echoes_a_value_a_field_name_or_a_secret_the_client_sent() {
    let (built, stub) = world(&random_key_text("k1")).await;
    let echo = "echo-canary-9e8d7c41";
    let good_slack = json!({"url": "https://hooks.slack.com/services/T000/B000/XXXXXXXX"});
    let mut bodies: Vec<(String, String)> = vec![
        ("not json".into(), format!("this is not json {echo}")),
        ("an array".into(), format!("[\"{echo}\"]")),
        ("a string".into(), format!("\"{echo}\"")),
        ("truncated".into(), format!("{{\"kind\":\"{echo}\"")),
        ("unknown kind".into(), json!({"kind": echo, "config": {}}).to_string()),
        ("no kind".into(), json!({"config": {"url": echo}}).to_string()),
        ("kind of the wrong type".into(), json!({"kind": [echo], "config": {}}).to_string()),
        ("no config".into(), json!({"kind": "slack"}).to_string()),
        ("config of the wrong type".into(), json!({"kind": "slack", "config": echo}).to_string()),
        ("a config value of the wrong type".into(), json!({"kind": "slack", "config": {"url": [echo]}}).to_string()),
        ("a number as a value".into(), json!({"kind": "slack", "config": {"url": 12345}}).to_string()),
        ("a field named like the canary".into(), json!({"kind": "slack", "config": {echo: "x", "url": good_slack["url"]}}).to_string()),
        ("an unknown top-level field".into(), json!({"kind": "slack", "config": good_slack, echo: 1}).to_string()),
        ("enabled of the wrong type".into(), json!({"kind": "slack", "config": good_slack, "enabled": echo}).to_string()),
        ("minSeverity unknown".into(), json!({"kind": "slack", "config": good_slack, "minSeverity": echo}).to_string()),
        ("minSeverity of the wrong type".into(), json!({"kind": "slack", "config": good_slack, "minSeverity": [echo]}).to_string()),
        ("retry of the wrong type".into(), json!({"kind": "slack", "config": good_slack, "retry": echo}).to_string()),
        ("retry number of the wrong type".into(), json!({"kind": "slack", "config": good_slack, "retry": {"maxAttempts": echo}}).to_string()),
        ("retry unknown key".into(), json!({"kind": "slack", "config": good_slack, "retry": {echo: 1}}).to_string()),
        ("retry out of range".into(), json!({"kind": "slack", "config": good_slack, "retry": {"maxAttempts": 99}}).to_string()),
        ("displayName of the wrong type".into(), json!({"kind": "slack", "config": good_slack, "displayName": [echo]}).to_string()),
        ("displayName too long".into(), json!({"kind": "slack", "config": good_slack, "displayName": format!("{echo}{}", "n".repeat(120))}).to_string()),
        ("displayName with a control character".into(), json!({"kind": "slack", "config": good_slack, "displayName": format!("{echo}\u{7}")}).to_string()),
        ("a bad address as the secret".into(), json!({"kind": "slack", "config": {"url": format!("ftp://{echo}.example/x")}}).to_string()),
        ("an address with credentials".into(), json!({"kind": "webhook", "config": {"url": format!("https://user:{echo}@hooks.example/x")}}).to_string()),
        ("a private address".into(), json!({"kind": "webhook", "config": {"url": format!("https://10.0.0.5/{echo}")}}).to_string()),
        ("a metadata address".into(), json!({"kind": "webhook", "config": {"url": format!("https://169.254.169.254/{echo}")}}).to_string()),
        ("a short signing secret".into(), json!({"kind": "webhook", "config": {"url": "https://hooks.example/x", "secret": echo[..8].to_string()}}).to_string()),
        ("the placeholder on create".into(), json!({"kind": "webhook", "config": {"url": PLACEHOLDER}}).to_string()),
        ("too many fields".into(), json!({"kind": "slack", "config": (0..40).map(|i| (format!("f{i}"), json!(echo))).collect::<serde_json::Map<_, _>>()}).to_string()),
        ("a secret over the cap".into(), json!({"kind": "webhook", "config": {"url": format!("https://hooks.example/{}", "p".repeat(5000))}}).to_string()),
    ];
    // every kind, every common field name set to the canary at once: whatever the kind objects to, it does not quote it
    let kinds = built.app.state.channels.kinds();
    assert_eq!(kinds.len(), 14);
    let fields = [
        "url",
        "token",
        "server",
        "topic",
        "room",
        "access_token",
        "homeserver",
        "app_token",
        "user_key",
        "api_key",
        "routing_key",
        "account_sid",
        "auth_token",
        "api_key_sid",
        "from",
        "to",
        "region",
        "secret",
        "bearer_token",
        "body_template",
        "username",
        "channel",
        "priority",
        "device",
        "sound",
        "title",
        "message",
        "service",
        "integration_key",
    ];
    for kind in &kinds {
        let config: serde_json::Map<String, Value> = fields
            .iter()
            .map(|f| (f.to_string(), json!(echo)))
            .collect();
        bodies.push((
            format!("{kind}: every field is the canary"),
            json!({"kind": kind, "config": config}).to_string(),
        ));
        for field in fields {
            let mut config = serde_json::Map::new();
            config.insert(
                field.to_string(),
                json!(format!("https://{echo}.example.test/{field}")),
            );
            bodies.push((
                format!("{kind}: only {field}"),
                json!({"kind": kind, "config": config}).to_string(),
            ));
        }
    }
    let mut refused = 0;
    for (name, body) in &bodies {
        let response = call(&built, Some(Who::Manager), "POST", COLLECTION, Some(body)).await;
        let status = response.status.as_u16();
        if status == 201 {
            // some of the single-field bodies are VALID (an https address is a good webhook): then the answer is the redacted channel, and
            // the channel is removed again (the cluster holds at most fifty)
            // QA (S7b-2, F-1): "every field is the canary" is NEVER accepted any more. It was a known residual (a field the kind does not
            // know was kept as plain config and shown back by GET); the kinds now declare their plain fields and the use cases refuse
            // every other name, so a body that carries a name the kind does not know is a 400 whatever else it holds.
            assert!(
                name.contains(": only "),
                "{name}: accepted: {}",
                response.text()
            );
            let made = response.json()["id"].as_str().expect("an id").to_string();
            expect(
                &call(
                    &built,
                    Some(Who::Manager),
                    "DELETE",
                    &channel_path(&made, ""),
                    None,
                )
                .await,
                204,
                None,
                "remove the valid one",
            );
        } else {
            assert!(
                (400..500).contains(&status),
                "{name}: {status} {}",
                response.text()
            );
        }
        let headers = format!("{:?}", response.headers);
        must_not_contain(&format!("{name}: the body"), &response.text(), &[echo]);
        must_not_contain(&format!("{name}: the headers"), &headers, &[echo]);
        refused += 1;
    }
    assert!(refused > 400, "the corpus: {refused} bodies");
    // the same bodies as an UPDATE of a real channel (the channel is untouched and nothing is echoed)
    let id = made_by(&built, &stub, "cluster_id", "manager_user_id", "target")
        .await
        .to_string();
    for (name, body) in bodies.iter().take(60) {
        let response = call(
            &built,
            Some(Who::Manager),
            "PUT",
            &channel_path(&id, ""),
            Some(body),
        )
        .await;
        assert!(
            (400..500).contains(&response.status.as_u16()),
            "{name}: {}",
            response.text()
        );
        must_not_contain(&format!("update {name}"), &response.text(), &[echo]);
    }
    assert_eq!(
        version_of(&built, id.parse().unwrap()).await,
        1,
        "no refused update changed the channel"
    );
    // nothing was stored by the refused creates (only the target channel exists)
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM notification_channels WHERE kind IS NOT NULL"
        )
        .await,
        "1"
    );

    // the size cap, the content type, the query
    let cap = format!(
        "{{\"kind\":\"webhook\",\"config\":{{\"url\":\"{}\"}}}}",
        "x".repeat(40_000)
    );
    expect(
        &call(&built, Some(Who::Manager), "POST", COLLECTION, Some(&cap)).await,
        413,
        Some(0x00110003),
        "a body over the cap",
    );
    let token = built
        .app
        .stub
        .mint(&token_spec(Who::Manager, built.fixture.as_ref()));
    let path = built.fixture.as_ref().unwrap().resolve(COLLECTION);
    let untyped = built
        .app
        .fetch(
            TestRequest::new("POST", &path)
                .client_ip(&next_client_ip())
                .bearer(&token)
                .body_without_content_type("{}"),
        )
        .await;
    expect(&untyped, 415, Some(0x00110003), "no content type");
    let text = built
        .app
        .fetch(
            TestRequest::new("POST", &path)
                .client_ip(&next_client_ip())
                .bearer(&token)
                .body("text/plain", "{}"),
        )
        .await;
    expect(&text, 415, Some(0x00110003), "a text body");
    let bytes = built
        .app
        .fetch(
            TestRequest::new("POST", &path)
                .client_ip(&next_client_ip())
                .bearer(&token)
                .body("application/json", vec![0xff, 0xfe, b'{']),
        )
        .await;
    expect(&bytes, 400, Some(0x00110003), "bytes that are not text");
    for query in [
        format!("limit={echo}"),
        "limit=0".to_string(),
        "limit=500".to_string(),
        "beforeId=-3".to_string(),
        format!("beforeId={echo}"),
        format!("{echo}=1"),
    ] {
        let response = call(
            &built,
            Some(Who::Manager),
            "GET",
            &format!("{}?{query}", channel_path(&id, "/deliveries")),
            None,
        )
        .await;
        expect(
            &response,
            400,
            Some(0x00110003),
            &format!("the query {query}"),
        );
        must_not_contain("the query refusal", &response.text(), &[echo]);
    }
    let page = call(
        &built,
        Some(Who::Manager),
        "GET",
        &format!(
            "{}?limit=5&beforeId=999999",
            channel_path(&id, "/deliveries")
        ),
        None,
    )
    .await;
    expect(&page, 200, None, "a good query");
}

// ---------------------------------------------------------------------------------------------------------------------
// 4. the cipher is a deployment matter
// ---------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn no_key_means_503_without_retry_after_another_key_means_409_and_a_rotation_keeps_the_channels_working()
 {
    let key_a = random_key_text("k1");
    let (mut built, stub) = world(&key_a).await;

    // no key configured: a channel with a secret field cannot be stored, and nothing is stored
    install(&mut built, Arc::new(DisabledSecretCipher));
    let refused = call(
        &built,
        Some(Who::Manager),
        "POST",
        COLLECTION,
        Some(&webhook_body(&stub, "no key")),
    )
    .await;
    expect(&refused, 503, Some(0x00110017), "no cipher");
    assert!(
        refused.headers.get("retry-after").is_none(),
        "an operator must configure the keys: no hint to retry"
    );
    must_not_contain("the refusal", &refused.text(), &ALL_CANARIES);
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM notification_channels WHERE kind IS NOT NULL"
        )
        .await,
        "0"
    );

    // key A: a channel is made
    install(&mut built, cipher_of(&key_a));
    let created = call(
        &built,
        Some(Who::Manager),
        "POST",
        COLLECTION,
        Some(&webhook_body(&stub, "sealed under k1")),
    )
    .await;
    expect(&created, 201, None, "create under k1");
    let id = created.json()["id"].as_str().unwrap().to_string();
    let uuid: Uuid = id.parse().unwrap();

    // ROTATION: k2 is the primary, k1 only opens. The channel still works; an update re-seals every secret under k2
    let key_b = random_key_text("k2");
    let ring = format!("{key_b},{key_a}");
    install(&mut built, cipher_of(&ring));
    let tested = call(
        &built,
        Some(Who::Manager),
        "POST",
        &channel_path(&id, "/test"),
        None,
    )
    .await;
    assert_eq!(tested.json()["delivered"], true, "{}", tested.text());
    let before = scalar(
        &built,
        &format!("SELECT secrets_sealed FROM notification_channels WHERE id = '{id}'"),
    )
    .await;
    assert_eq!(before.matches("vz1.k1.").count(), 3, "{before}");
    expect(
        &call(
            &built,
            Some(Who::Manager),
            "PUT",
            &channel_path(&id, ""),
            Some(&keep_secrets_body(1, json!({}))),
        )
        .await,
        200,
        None,
        "the re-seal pass",
    );
    let after = scalar(
        &built,
        &format!("SELECT secrets_sealed FROM notification_channels WHERE id = '{id}'"),
    )
    .await;
    assert_eq!(
        after.matches("vz1.k2.").count(),
        3,
        "every secret is under the primary key now: {after}"
    );
    assert_eq!(after.matches("vz1.k1.").count(), 0, "{after}");
    must_not_contain("the sealed column", &after, &ALL_CANARIES);
    assert_eq!(version_of(&built, uuid).await, 2);

    // a deployment WITHOUT the key the channel is sealed under (a restore into another environment, a key removed too early): the channel is
    // listed and read (they open nothing), what needs the secrets is a 409 that says what to do, and it can still be DELETED
    install(&mut built, cipher_of(&random_key_text("k9")));
    expect(
        &call(&built, Some(Who::Manager), "GET", COLLECTION, None).await,
        200,
        None,
        "list without the key",
    );
    expect(
        &call(
            &built,
            Some(Who::Manager),
            "GET",
            &channel_path(&id, ""),
            None,
        )
        .await,
        200,
        None,
        "get without the key",
    );
    expect(
        &call(
            &built,
            Some(Who::Manager),
            "GET",
            &channel_path(&id, "/deliveries"),
            None,
        )
        .await,
        200,
        None,
        "history without the key",
    );
    let sent = call(
        &built,
        Some(Who::Manager),
        "POST",
        &channel_path(&id, "/test"),
        None,
    )
    .await;
    expect(&sent, 409, Some(0x00110018), "test send without the key");
    must_not_contain("the 409", &sent.text(), &ALL_CANARIES);
    expect(
        &call(
            &built,
            Some(Who::Manager),
            "PUT",
            &channel_path(&id, ""),
            Some(&keep_secrets_body(2, json!({}))),
        )
        .await,
        409,
        Some(0x00110018),
        "update without the key",
    );
    assert_eq!(
        stub.count(),
        1,
        "nothing was sent without the key (the one request is the rotation test)"
    );
    expect(
        &call(
            &built,
            Some(Who::Manager),
            "DELETE",
            &channel_path(&id, ""),
            None,
        )
        .await,
        204,
        None,
        "delete without the key",
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM notification_channels WHERE kind IS NOT NULL"
        )
        .await,
        "0"
    );

    // and a channel whose sealed column is damaged (not an object of strings) is deleted through the API too
    install(&mut built, cipher_of(&key_a));
    let damaged = made_by(&built, &stub, "cluster_id", "manager_user_id", "damaged").await;
    run_sql(&built, &format!("UPDATE notification_channels SET secrets_sealed = '{{\"url\":\"damaged\"}}' WHERE id = '{damaged}'")).await;
    expect(
        &call(
            &built,
            Some(Who::Manager),
            "POST",
            &channel_path(&damaged.to_string(), "/test"),
            None,
        )
        .await,
        409,
        Some(0x00110018),
        "a damaged envelope",
    );
    expect(
        &call(
            &built,
            Some(Who::Manager),
            "DELETE",
            &channel_path(&damaged.to_string(), ""),
            None,
        )
        .await,
        204,
        None,
        "delete of a damaged channel",
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// 5. a channel is the cluster's: it survives the account of its creator
// ---------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_channel_survives_the_account_of_its_creator_and_only_an_admin_changes_it_then() {
    let (built, stub) = world(&random_key_text("k1")).await;
    let id = made_by(
        &built,
        &stub,
        "cluster_id",
        "manager_user_id",
        "outlives its maker",
    )
    .await;
    let path = channel_path(&id.to_string(), "");
    run_sql(
        &built,
        "DELETE FROM app_users WHERE id = '{manager_user_id}'",
    )
    .await;
    assert_eq!(
        scalar(&built, &format!("SELECT (created_by IS NULL AND user_id IS NULL AND cluster_id = '{{cluster_id}}')::text FROM notification_channels WHERE id = '{id}'")).await,
        "true",
        "the channel stays, the creator is forgotten"
    );
    let got = call(&built, Some(Who::Owner), "GET", &path, None).await;
    expect(&got, 200, None, "the channel after its creator left");
    assert!(got.json()["createdBy"].is_null(), "{}", got.text());
    // the only Manager is gone; the Admin and the Owner change it, a Viewer does not
    expect(
        &call(
            &built,
            Some(Who::Viewer),
            "PUT",
            &path,
            Some(&keep_secrets_body(1, json!({}))),
        )
        .await,
        403,
        Some(0x00110002),
        "a Viewer",
    );
    expect(
        &call(
            &built,
            Some(Who::ClusterAdmin),
            "PUT",
            &path,
            Some(&keep_secrets_body(1, json!({}))),
        )
        .await,
        200,
        None,
        "an Admin",
    );
    expect(
        &call(&built, Some(Who::Owner), "DELETE", &path, None).await,
        204,
        None,
        "the Owner",
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// 6. the limits of the test send
// ---------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_test_send_is_limited_per_channel_and_per_cluster_and_a_create_delete_cycle_resets_neither()
 {
    let (built, stub) = world(&random_key_text("k1")).await;
    let test = |id: &Uuid| channel_path(&id.to_string(), "/test");
    let channel = made_by(&built, &stub, "cluster_id", "manager_user_id", "limited").await;
    for n in 1..=5 {
        let response = call(&built, Some(Who::Manager), "POST", &test(&channel), None).await;
        expect(&response, 200, None, &format!("test send {n}"));
    }
    let sixth = call(&built, Some(Who::Manager), "POST", &test(&channel), None).await;
    expect(
        &sixth,
        429,
        Some(0x00110015),
        "the sixth test send of one channel",
    );
    let wait: u64 = sixth
        .header("retry-after")
        .expect("a Retry-After")
        .parse()
        .expect("seconds");
    assert!((1..=60).contains(&wait), "{wait}");
    assert_eq!(stub.count(), 5, "the refused one sent nothing");
    // another channel has its own five, up to the twenty of the cluster
    let mut others = Vec::new();
    for _ in 0..3 {
        others.push(made_by(&built, &stub, "cluster_id", "manager_user_id", "more").await);
    }
    for id in &others {
        for _ in 0..5 {
            expect(
                &call(&built, Some(Who::Manager), "POST", &test(id), None).await,
                200,
                None,
                "within the cluster's twenty",
            );
        }
    }
    assert_eq!(stub.count(), 20);
    let fifth = made_by(
        &built,
        &stub,
        "cluster_id",
        "manager_user_id",
        "the twenty-first",
    )
    .await;
    let refused = call(&built, Some(Who::Manager), "POST", &test(&fifth), None).await;
    expect(
        &refused,
        429,
        Some(0x00110015),
        "the twenty-first test send of the cluster",
    );
    assert_eq!(stub.count(), 20);
    // creating and deleting channels does not reset it: the log counts the rows of deleted channels
    for id in std::iter::once(&channel).chain(others.iter()) {
        expect(
            &call(
                &built,
                Some(Who::Manager),
                "DELETE",
                &channel_path(&id.to_string(), ""),
                None,
            )
            .await,
            204,
            None,
            "delete",
        );
    }
    let fresh = made_by(
        &built,
        &stub,
        "cluster_id",
        "manager_user_id",
        "after the cycle",
    )
    .await;
    expect(
        &call(&built, Some(Who::Manager), "POST", &test(&fresh), None).await,
        429,
        Some(0x00110015),
        "a fresh channel in a cluster that used its twenty",
    );
    assert_eq!(stub.count(), 20);
    // another cluster is not held to this one's limit (its owner is not a member here: use the platform admin through its path)
    let other = made_by(
        &built,
        &stub,
        "other_cluster_id",
        "other_owner_user_id",
        "elsewhere",
    )
    .await;
    let other_test =
        format!("/api/clusters/{{other_cluster_id}}/notification-channels/{other}/test");
    expect(
        &call(&built, Some(Who::Admin), "POST", &other_test, None).await,
        200,
        None,
        "another cluster has its own allowance",
    );
    // a destination that refuses is data in a 200, not an error
    stub.answer_with(500);
    let failing = made_by(
        &built,
        &stub,
        "other_cluster_id",
        "other_owner_user_id",
        "failing",
    )
    .await;
    let report = call(
        &built,
        Some(Who::Admin),
        "POST",
        &format!("/api/clusters/{{other_cluster_id}}/notification-channels/{failing}/test"),
        None,
    )
    .await;
    expect(&report, 200, None, "a refusing destination");
    assert_eq!(report.json()["delivered"], false, "{}", report.text());
    assert_eq!(report.json()["httpStatusClass"], 5);
    must_not_contain("the report", &report.text(), &ALL_CANARIES);
}

// ---------------------------------------------------------------------------------------------------------------------
// 7. the legacy per-user routes are unchanged, and a cluster channel is not theirs
// ---------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_legacy_routes_list_only_their_own_rows_and_cannot_touch_a_cluster_channel() {
    let (built, stub) = world(&random_key_text("k1")).await;
    let before = call(
        &built,
        Some(Who::Owner),
        "GET",
        "/api/notifications/channels",
        None,
    )
    .await;
    expect(&before, 200, None, "the legacy list");
    let legacy_ids = |response: &HttpResponse| -> Vec<String> {
        let mut ids: Vec<String> = response
            .json()
            .as_array()
            .expect("an array")
            .iter()
            .map(|c| c["id"].as_str().unwrap().to_string())
            .collect();
        ids.sort();
        ids
    };
    let owner_rows = legacy_ids(&before);
    let mut expected: Vec<String> = [
        "owner_channel_id",
        "owner_unverified_channel_id",
        "owner_telegram_channel_id",
        "owner_no_address_channel_id",
        "owner_bad_address_channel_id",
    ]
    .iter()
    .map(|name| id_of(&built, name).to_string())
    .collect();
    expected.sort();
    assert_eq!(
        owner_rows, expected,
        "the legacy list of the owner: the five rows the fixture made"
    );

    // a cluster channel made by the Owner and one by the Manager: neither shows in a legacy list
    let by_owner = made_by(
        &built,
        &stub,
        "cluster_id",
        "owner_user_id",
        "cluster channel",
    )
    .await
    .to_string();
    let by_manager = made_by(
        &built,
        &stub,
        "cluster_id",
        "manager_user_id",
        "cluster channel 2",
    )
    .await
    .to_string();
    let after = call(
        &built,
        Some(Who::Owner),
        "GET",
        "/api/notifications/channels",
        None,
    )
    .await;
    assert_eq!(
        legacy_ids(&after),
        owner_rows,
        "the answer of the legacy list did not change"
    );
    assert_eq!(after.text(), before.text(), "byte for byte");
    let manager_list = call(
        &built,
        Some(Who::Manager),
        "GET",
        "/api/notifications/channels",
        None,
    )
    .await;
    assert!(
        !manager_list.text().contains(&by_manager),
        "{}",
        manager_list.text()
    );
    must_not_contain("the legacy list", &manager_list.text(), &ALL_CANARIES);

    // the legacy routes by id: a cluster channel is an unknown channel to them, even to its creator
    for (who, id) in [(Who::Owner, &by_owner), (Who::Manager, &by_manager)] {
        expect(
            &call(
                &built,
                Some(who),
                "DELETE",
                &format!("/api/notifications/channels/{id}"),
                None,
            )
            .await,
            404,
            None,
            "legacy delete",
        );
        expect(
            &call(
                &built,
                Some(who),
                "PUT",
                &format!("/api/notifications/channels/{id}/display-name"),
                Some(r#"{"displayName":"renamed"}"#),
            )
            .await,
            404,
            None,
            "legacy rename",
        );
        // (send-otp answers its own 500 "SMTP not configured" before it reads a channel, as the snapshot suite pins: either way it is no 2xx and
        // verifies nothing)
        let sent = call(
            &built,
            Some(who),
            "POST",
            &format!("/api/notifications/channels/{id}/send-otp"),
            None,
        )
        .await;
        assert!(
            sent.status.is_client_error() || sent.status.is_server_error(),
            "legacy send-otp: {}",
            sent.text()
        );
        let verified = call(
            &built,
            Some(who),
            "POST",
            &format!("/api/notifications/channels/{id}/verify-otp"),
            Some(r#"{"code":"123456"}"#),
        )
        .await;
        assert!(
            verified.status.is_client_error() || verified.status.is_server_error(),
            "legacy verify-otp: {}",
            verified.text()
        );
        assert_eq!(
            scalar(
                &built,
                &format!("SELECT verified::text FROM notification_channels WHERE id = '{id}'")
            )
            .await,
            "false",
            "the legacy OTP routes verified nothing"
        );
    }
    assert_eq!(
        scalar(&built, &format!("SELECT count(*)::text FROM notification_channels WHERE id IN ('{by_owner}', '{by_manager}') AND display_name LIKE 'cluster channel%'")).await,
        "2",
        "the cluster channels are untouched by the legacy routes"
    );
    // a legacy channel is not reachable through the cluster routes (404, tested in the matrix too), and still deletable the old way
    let owner_channel = id_of(&built, "owner_channel_id").to_string();
    expect(
        &call(
            &built,
            Some(Who::Owner),
            "GET",
            &channel_path(&owner_channel, ""),
            None,
        )
        .await,
        404,
        Some(0x00110012),
        "a legacy channel through the cluster route",
    );
    expect(
        &call(
            &built,
            Some(Who::Owner),
            "DELETE",
            &format!("/api/notifications/channels/{owner_channel}"),
            None,
        )
        .await,
        204,
        None,
        "the legacy delete still deletes a legacy channel",
    );
}

// the QA round's tests (VEZHA-208 S7b-2 QA and TL review)
mod qa;
// the channel list with the last delivery, the cluster-wide history and the catalog (VEZHA-208 S7d-1)
mod s7d1;
// the QA round's tests of the three reads (VEZHA-208 S7d-1 QA and TL review)
mod qa_s7d1;
