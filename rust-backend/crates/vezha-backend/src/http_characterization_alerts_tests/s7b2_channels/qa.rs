//! VEZHA-208 S7b-2 QA round, database tier (an independent reviewer's tests, through the same real router, service, repositories and cipher
//! as the author's `s7b2_channels`):
//!
//! * F-1 (mass assignment): a field name the kind does not declare is a 400 that names the field, on create and on update, for every one of
//!   the fourteen kinds and for every name any kind declares, and nothing is stored (a canary sent under a misspelt name is in no row);
//! * hostile VALUES in every declared field of every kind (NUL, bidi override, control characters, huge, template syntax, SQL text, an
//!   address with credentials): never a 5xx, never echoed, nothing left behind;
//! * the placeholder round trip with a `null`, an array, an object, an empty string and a look-alike; a moved destination that keeps a secret;
//! * a held lock on the channel table: 503 `0x00090001` with `Retry-After` inside the bounds of the pool, the other pools keep answering, the
//!   notification pool holds at most two connections, and the pool recovers.

use std::time::{Duration, Instant};

use futures_util::future::join_all;

use super::*;

const QA_CANARY: &str = "qa-s7b2-canary-7d1c93ab";

/// A config that is valid for `kind` under the loopback-friendly policy of the tests (`stub` stands for every address).
fn valid_config(kind: &str, stub: &Stub) -> Value {
    let base = stub.base();
    match kind {
        "webhook" => json!({"url": format!("{base}/hook/x")}),
        "slack" => json!({"url": format!("{base}/services/T000/B000/XXXXXXXX")}),
        "teams" => json!({"url": format!("{base}/teams/x")}),
        "discord" => json!({"url": format!("{base}/api/webhooks/1/x")}),
        "mattermost" => json!({"url": format!("{base}/hooks/x")}),
        "rocketchat" => json!({"url": format!("{base}/hooks/x/y")}),
        "matrix" => {
            json!({"homeserver": base, "room_id": "!abc:example.org", "access_token": "abcdefgh12345678"})
        }
        "ntfy" => json!({"topic": "alerts_1"}),
        "pushover" => json!({"app_token": "a".repeat(30), "user_key": "u".repeat(30)}),
        "gotify" => json!({"server": base, "app_token": "abcdefgh12345678"}),
        "pushbullet" => json!({"access_token": "abcdefgh12345678"}),
        "pagerduty" => json!({"routing_key": "r".repeat(32)}),
        "opsgenie" => json!({"api_key": "abcdefgh12345678"}),
        "twilio" => json!({
            "account_sid": format!("AC{}", "0123456789abcdef".repeat(2)),
            "auth_token": "abcdefgh12345678",
            "from": "+15005550006",
            "to": "+15005550007",
        }),
        other => panic!("a kind the QA does not know: {other}"),
    }
}

/// Every field name (secret and plain) of every kind: the table the adapter's tests pin.
const DECLARED: &[(&str, &[&str])] = &[
    (
        "webhook",
        &["url", "secret", "bearer_token", "body_template"],
    ),
    ("slack", &["url"]),
    ("teams", &["url"]),
    ("discord", &["url", "username"]),
    ("mattermost", &["url", "channel", "username"]),
    ("rocketchat", &["url", "alias"]),
    ("matrix", &["homeserver", "room_id", "access_token"]),
    ("ntfy", &["topic", "token", "server"]),
    ("pushover", &["app_token", "user_key", "device", "sound"]),
    ("gotify", &["server", "app_token"]),
    (
        "pushbullet",
        &["access_token", "device_iden", "channel_tag", "email"],
    ),
    ("pagerduty", &["routing_key", "source"]),
    ("opsgenie", &["api_key", "region"]),
    (
        "twilio",
        &["auth_token", "account_sid", "api_key_sid", "to", "from"],
    ),
];

fn declared(kind: &str) -> &'static [&'static str] {
    DECLARED
        .iter()
        .find(|(k, _)| *k == kind)
        .map(|(_, fields)| *fields)
        .unwrap_or_else(|| panic!("no fields for {kind}"))
}

async fn post_as_manager(built: &Built, body: &Value) -> HttpResponse {
    call(
        built,
        Some(Who::Manager),
        "POST",
        COLLECTION,
        Some(&body.to_string()),
    )
    .await
}

async fn delete_as_manager(built: &Built, id: &str) {
    expect(
        &call(
            built,
            Some(Who::Manager),
            "DELETE",
            &channel_path(id, ""),
            None,
        )
        .await,
        204,
        None,
        "remove",
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_f1_a_field_the_kind_does_not_declare_is_a_400_naming_the_field_on_create_and_update_for_every_kind_and_nothing_is_stored()
 {
    let (built, stub) = world(&random_key_text("k1")).await;
    let kinds = built.app.state.channels.kinds();
    assert_eq!(kinds.len(), 14);
    let mut every_name: Vec<&str> = DECLARED
        .iter()
        .flat_map(|(_, f)| f.iter().copied())
        .collect();
    every_name.extend([
        "extra_token",
        "api_key_misspelt",
        "Url",
        "URL",
        "token2",
        "x",
    ]);
    every_name.sort_unstable();
    every_name.dedup();
    let mut refused = 0usize;
    for kind in &kinds {
        let base = valid_config(kind, &stub);
        // the control: the valid config is accepted, so every refusal below is the extra name and nothing else
        let created = post_as_manager(&built, &json!({"kind": kind, "config": base})).await;
        expect(&created, 201, None, &format!("{kind}: the valid config"));
        let id = created.json()["id"].as_str().expect("an id").to_string();
        let version = created.json()["version"].as_i64().expect("a version");
        for name in &every_name {
            if declared(kind).contains(name) {
                continue;
            }
            let mut config = base.clone();
            config[*name] = json!(QA_CANARY);
            // create
            let refusal = post_as_manager(&built, &json!({"kind": kind, "config": config})).await;
            expect(
                &refusal,
                400,
                Some(0x00110011),
                &format!("{kind}: create with `{name}`"),
            );
            assert!(
                refusal
                    .text()
                    .contains(&format!("config.{name}: unknown field")),
                "{kind}/{name}: the refusal names the field: {}",
                refusal.text()
            );
            must_not_contain(&format!("{kind}/{name}"), &refusal.text(), &[QA_CANARY]);
            // update: the declared secrets as placeholders, plus the stranger
            let mut kept: serde_json::Map<String, Value> = base
                .as_object()
                .expect("an object")
                .iter()
                .map(|(k, v)| {
                    let secret = !["homeserver", "room_id", "server", "from"].contains(&k.as_str());
                    (
                        k.clone(),
                        if secret {
                            json!(PLACEHOLDER)
                        } else {
                            v.clone()
                        },
                    )
                })
                .collect();
            kept.insert((*name).to_string(), json!(QA_CANARY));
            let body = json!({"expectedVersion": version, "config": kept}).to_string();
            let refusal = call(
                &built,
                Some(Who::Manager),
                "PUT",
                &channel_path(&id, ""),
                Some(&body),
            )
            .await;
            expect(
                &refusal,
                400,
                Some(0x00110011),
                &format!("{kind}: update with `{name}`"),
            );
            must_not_contain(
                &format!("{kind}/{name} update"),
                &refusal.text(),
                &[QA_CANARY],
            );
            refused += 2;
        }
        // nothing of it was kept: the channel is as it was made
        let got = call(
            &built,
            Some(Who::Manager),
            "GET",
            &channel_path(&id, ""),
            None,
        )
        .await;
        expect(&got, 200, None, "get");
        assert_eq!(
            got.json()["version"].as_i64(),
            Some(version),
            "{kind}: no refused update changed it"
        );
        must_not_contain(&format!("{kind}: get"), &got.text(), &[QA_CANARY]);
        delete_as_manager(&built, &id).await;
    }
    assert!(refused > 400, "{refused}");
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM notification_channels WHERE config_json LIKE '%{QA_CANARY}%' OR coalesce(secrets_sealed, '') LIKE '%{QA_CANARY}%'"
            )
        )
        .await,
        "0",
        "the canary is in no row, sealed or plain"
    );
    // a canary as a plain-word NAME: the refusal names the field (a field name is the caller's own text) and never says a value
    let value = "qa-value-5e2a77c1";
    let response = post_as_manager(
        &built,
        &json!({"kind": "pushbullet", "config": {"access_token": "abcdefgh12345678", "qaname5e2a77c1": value}}),
    )
    .await;
    expect(&response, 400, Some(0x00110011), "a plain-word name");
    must_not_contain(
        "a plain-word name",
        &response.text(),
        &[value, "abcdefgh12345678"],
    );
    // a name that is NOT a plain word is not echoed at all
    for name in ["a b", "a-b", "a.b", "\u{e9}", "a\u{0}b", "<script>"] {
        let response = post_as_manager(
            &built,
            &json!({"kind": "pushbullet", "config": {"access_token": "abcdefgh12345678", name: value}}),
        )
        .await;
        assert!(
            (400..500).contains(&response.status.as_u16()),
            "{name:?}: {}",
            response.text()
        );
        must_not_contain(&format!("name {name:?}"), &response.text(), &[value, name]);
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_hostile_values_in_every_declared_field_of_every_kind_are_never_a_5xx_and_never_echoed()
{
    let (built, stub) = world(&random_key_text("k1")).await;
    let hostile: Vec<String> = vec![
        "\u{0}".into(),
        "ab\u{0}cd".into(),
        "\u{202e}abc".into(),
        "\u{200b}".into(),
        "a\r\nb".into(),
        "\u{7f}".into(),
        " ".into(),
        "\t".into(),
        "%00".into(),
        "${jndi:ldap://x/a}".into(),
        "{{.}}".into(),
        "{{ secret }}".into(),
        "'; DROP TABLE notification_channels;--".into(),
        "\u{fffd}".into(),
        "x".repeat(9000),
        "\u{1F600}".repeat(1500),
        "https://user:pass@example.com/x".into(),
        "\\u0000".into(),
        "{\"a\":1}".into(),
    ];
    let mut cases = 0usize;
    let mut accepted = 0usize;
    for kind in built.app.state.channels.kinds() {
        let base = valid_config(kind, &stub);
        for field in declared(kind) {
            for value in &hostile {
                let mut config = base.clone();
                config[*field] = json!(format!("{value}{QA_CANARY}"));
                let response =
                    post_as_manager(&built, &json!({"kind": kind, "config": config})).await;
                let status = response.status.as_u16();
                assert!(
                    status == 201 || (400..500).contains(&status),
                    "{kind}/{field}/{value:?}: {status} {}",
                    response.text()
                );
                if status == 201 {
                    accepted += 1;
                    // an accepted value is stored: a secret comes back as the placeholder, never as the value
                    let shown = response.json()["config"][*field]
                        .as_str()
                        .unwrap_or("")
                        .to_string();
                    if shown == PLACEHOLDER {
                        must_not_contain(
                            &format!("{kind}/{field}"),
                            &response.text(),
                            &[QA_CANARY],
                        );
                    }
                    let id = response.json()["id"].as_str().expect("an id").to_string();
                    delete_as_manager(&built, &id).await;
                } else {
                    must_not_contain(
                        &format!("{kind}/{field}/{value:?}"),
                        &response.text(),
                        &[QA_CANARY],
                    );
                }
                cases += 1;
            }
        }
    }
    assert!(cases > 650, "{cases}");
    assert!(
        accepted > 0,
        "some values are fine (a template, a long name): the control"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM notification_channels WHERE kind IS NOT NULL"
        )
        .await,
        "0",
        "every accepted channel was removed again, no refused one left a row"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_placeholder_round_trip_null_array_object_empty_and_look_alike_and_a_moved_destination()
 {
    let (built, stub) = world(&random_key_text("k1")).await;
    let created = call(
        &built,
        Some(Who::Manager),
        "POST",
        COLLECTION,
        Some(&webhook_body(&stub, "rt")),
    )
    .await;
    expect(&created, 201, None, "create");
    let id = created.json()["id"].as_str().expect("an id").to_string();
    let put = |version: i64, config: Value| {
        let body = json!({"expectedVersion": version, "config": config}).to_string();
        let path = channel_path(&id, "");
        let built = &built;
        async move { call(built, Some(Who::Manager), "PUT", &path, Some(&body)).await }
    };
    let url = format!("{}/hook/{CANARY_PATH}", stub.base());
    // null, an array, an object, a number, a boolean: refused by the route, the channel untouched
    for bad in [
        json!(null),
        json!([PLACEHOLDER]),
        json!({"a": 1}),
        json!(7),
        json!(true),
    ] {
        let response = put(
            1,
            json!({"url": PLACEHOLDER, "secret": bad, "bearer_token": PLACEHOLDER}),
        )
        .await;
        expect(
            &response,
            400,
            Some(0x00110003),
            &format!("secret as {bad}"),
        );
    }
    assert_eq!(version_of(&built, id.parse().unwrap()).await, 1);
    // moving the destination while keeping a secret is refused, whatever else changes with it, and says no value
    for moved in [
        format!("{}/hook/elsewhere", stub.base()),
        "https://example.com/hook".to_string(),
        format!("{}/hook/{CANARY_PATH}/", stub.base()),
        format!("{} ", url),
    ] {
        let response = put(
            1,
            json!({"url": moved, "secret": PLACEHOLDER, "bearer_token": PLACEHOLDER}),
        )
        .await;
        expect(
            &response,
            400,
            Some(0x00110011),
            &format!("moved to {moved}"),
        );
        must_not_contain("moved", &response.text(), &ALL_CANARIES);
        assert!(
            !response.text().contains("elsewhere"),
            "{}",
            response.text()
        );
        // the one secret kept is enough: even with one of the two retyped the other is still carried to the new address
        let response = put(
            1,
            json!({"url": moved, "secret": CANARY_SECRET, "bearer_token": PLACEHOLDER}),
        )
        .await;
        expect(
            &response,
            400,
            Some(0x00110011),
            &format!("moved with one retyped: {moved}"),
        );
    }
    assert_eq!(
        version_of(&built, id.parse().unwrap()).await,
        1,
        "no refused update changed the channel"
    );
    // the destination unchanged and the secrets kept: fine (version 2)
    let ok = put(
        1,
        json!({"url": PLACEHOLDER, "secret": PLACEHOLDER, "bearer_token": PLACEHOLDER}),
    )
    .await;
    expect(&ok, 200, None, "keep all");
    // an empty string clears an optional secret; the placeholder of a secret that is not set is nothing
    let cleared = put(
        2,
        json!({"url": PLACEHOLDER, "secret": "", "bearer_token": PLACEHOLDER}),
    )
    .await;
    expect(&cleared, 200, None, "clear the signing secret");
    assert!(
        cleared.json()["config"].get("secret").is_none(),
        "{}",
        cleared.text()
    );
    let again = put(
        3,
        json!({"url": PLACEHOLDER, "secret": PLACEHOLDER, "bearer_token": PLACEHOLDER}),
    )
    .await;
    expect(&again, 200, None, "the placeholder of an unset secret");
    assert!(
        again.json()["config"].get("secret").is_none(),
        "an unset secret stays unset: {}",
        again.text()
    );
    // a REQUIRED secret cannot be cleared
    let required = put(
        4,
        json!({"url": "", "secret": PLACEHOLDER, "bearer_token": PLACEHOLDER}),
    )
    .await;
    expect(&required, 400, Some(0x00110011), "clear the address");
    // a look-alike of the placeholder is a VALUE (nine stars is a valid bearer token): it replaces the stored one and is what is sent
    let lookalike = put(4, json!({"url": PLACEHOLDER, "bearer_token": "*********"})).await;
    expect(&lookalike, 200, None, "a look-alike is a value");
    let sent = call(
        &built,
        Some(Who::Manager),
        "POST",
        &channel_path(&id, "/test"),
        None,
    )
    .await;
    expect(&sent, 200, None, "test send");
    let requests = stub.requests();
    assert_eq!(
        requests.last().and_then(|r| r.header("authorization")),
        Some("Bearer *********"),
        "the look-alike is the bearer token now (documented behaviour: only the exact placeholder keeps a value)"
    );
    // a zero-width space or full-width stars after or instead of the placeholder is a VALUE and meets the kind's own validation (a token is
    // visible ASCII): refused. (A leading or trailing blank is trimmed by the validation, so " ********" is the eight-star token: a value too.)
    for value in [
        "********\u{200b}",
        "\u{ff0a}\u{ff0a}\u{ff0a}\u{ff0a}\u{ff0a}\u{ff0a}\u{ff0a}\u{ff0a}",
    ] {
        let response = put(5, json!({"url": PLACEHOLDER, "bearer_token": value})).await;
        assert_eq!(
            response.status.as_u16(),
            400,
            "{value:?}: {}",
            response.text()
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_moved_address_field_of_a_plain_kind_keeps_no_secret_either() {
    let (built, stub) = world(&random_key_text("k1")).await;
    // matrix (homeserver), gotify (server) and ntfy (server) keep their address in a PLAIN field: moving it while the token is kept is refused
    for (kind, field, token) in [
        ("matrix", "homeserver", "access_token"),
        ("gotify", "server", "app_token"),
        ("ntfy", "server", "token"),
    ] {
        let mut config = valid_config(kind, &stub);
        config[field] = json!(format!("{}/a", stub.base()));
        if kind == "ntfy" {
            config["token"] = json!("tk_abcdefgh12345678");
        }
        let created =
            post_as_manager(&built, &json!({"kind": kind, "config": config.clone()})).await;
        expect(&created, 201, None, &format!("{kind}: create"));
        let id = created.json()["id"].as_str().expect("an id").to_string();
        let mut kept: serde_json::Map<String, Value> = config
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    if k == token || k == "topic" {
                        json!(PLACEHOLDER)
                    } else {
                        v.clone()
                    },
                )
            })
            .collect();
        kept.insert(field.to_string(), json!(format!("{}/b", stub.base())));
        let body = json!({"expectedVersion": 1, "config": kept}).to_string();
        let moved = call(
            &built,
            Some(Who::Manager),
            "PUT",
            &channel_path(&id, ""),
            Some(&body),
        )
        .await;
        expect(
            &moved,
            400,
            Some(0x00110011),
            &format!("{kind}: moved {field}"),
        );
        assert_eq!(version_of(&built, id.parse().unwrap()).await, 1, "{kind}");
        // the address unchanged: the secrets are kept
        kept.insert(field.to_string(), config[field].clone());
        let body = json!({"expectedVersion": 1, "config": kept}).to_string();
        let same = call(
            &built,
            Some(Who::Manager),
            "PUT",
            &channel_path(&id, ""),
            Some(&body),
        )
        .await;
        expect(&same, 200, None, &format!("{kind}: unchanged {field}"));
        delete_as_manager(&built, &id).await;
    }
}

/// Holds an ACCESS EXCLUSIVE lock on the channel table on a connection of its own until the returned client is dropped or rolled back.
async fn hold_channel_table(built: &Built) -> tokio_postgres::Client {
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let holder = crate::connect_postgres(&url, "qa-s7b2-lock-holder")
        .await
        .expect("connect the holder");
    holder
        .batch_execute("BEGIN; LOCK TABLE notification_channels IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("the lock");
    holder
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_held_lock_is_a_503_with_retry_after_inside_the_bounds_the_pool_holds_two_connections_and_recovers()
 {
    let (built, stub) = world(&random_key_text("k1")).await;
    let id = made_by(&built, &stub, "cluster_id", "manager_user_id", "held")
        .await
        .to_string();
    let holder = hold_channel_table(&built).await;

    // a WRITE waits at most the transaction's lock timeout (5 s)
    let started = Instant::now();
    let create = call(
        &built,
        Some(Who::Manager),
        "POST",
        COLLECTION,
        Some(&webhook_body(&stub, "blocked")),
    )
    .await;
    let wrote = started.elapsed();
    expect(&create, 503, Some(0x00090001), "create under a held lock");
    assert!(
        create.headers.get("retry-after").is_some(),
        "Retry-After: {:?}",
        create.headers
    );
    assert!(wrote < Duration::from_secs(12), "a write waited {wrote:?}");
    must_not_contain("503 body", &create.text(), &ALL_CANARIES);

    // six reads at once on a pool of two connections: every one is answered inside the statement bound plus the acquire bound, and the
    // server never sees more than two sessions waiting on the lock
    let started = Instant::now();
    let deliveries = channel_path(&id, "/deliveries");
    let reads =
        join_all((0..6).map(|_| call(&built, Some(Who::Manager), "GET", &deliveries, None)));
    let probe = async {
        // let the requests reach the lock, then count the sessions waiting for it
        tokio::time::sleep(Duration::from_secs(2)).await;
        scalar(
            &built,
            "SELECT count(*)::text FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND pid <> pg_backend_pid()",
        )
        .await
    };
    // the other pools answer while the channel table is locked (a read of the cluster directory takes no part in it)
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
    assert_eq!(
        other_status, 200,
        "the cluster directory answers while the channel table is locked"
    );
    assert!(
        other_took < Duration::from_secs(3),
        "the other pool was slowed: {other_took:?}"
    );
    assert!(took < Duration::from_secs(40), "six reads took {took:?}");
    for response in &answers {
        expect(response, 503, Some(0x00090001), "a read under a held lock");
        assert!(response.headers.get("retry-after").is_some());
    }

    // released: the pool recovers (no connection is stuck) and the answers are the normal ones
    holder.batch_execute("ROLLBACK").await.expect("release");
    drop(holder);
    let list = call(&built, Some(Who::Manager), "GET", COLLECTION, None).await;
    expect(&list, 200, None, "list after the release");
    let created = call(
        &built,
        Some(Who::Manager),
        "POST",
        COLLECTION,
        Some(&webhook_body(&stub, "after")),
    )
    .await;
    expect(&created, 201, None, "create after the release");
}
