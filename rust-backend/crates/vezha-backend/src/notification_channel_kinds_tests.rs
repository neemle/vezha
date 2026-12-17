//! VEZHA-208 S7d-1, plain tier: the catalog of the notification channel kinds (`GET /api/clusters/{cluster}/notification-channel-kinds`),
//! the last delivery of the channel list, and the cluster-wide delivery history, as far as they need no database: the answer of the
//! catalog for the PRODUCTION registry pinned by a golden file and by a literal copy of the table the S7c frontend carries; what it never
//! holds (a secret value, a default of a secret, a key id, a path); the validator and its comparison; the shape of a list item; the query
//! of the cluster-wide history (a closed set, hostile values); the route inventory; and the source scans of where each piece is called.
//! The routes through the real router and a real database are `http_characterization_alerts_tests::s7b2_channels::s7d1`.

use std::collections::BTreeMap;

use axum::http::StatusCode;
use serde_json::{Value, json};
use uuid::Uuid;
use vezha_application::{
    ChannelView, ChannelWithLastDelivery, DeliveryOrigin, LastDelivery, LogCursor, MinSeverity,
    RetryPolicy, Severity,
};
use vezha_domain::datetime;

use crate::bootstrap::notify_channels::{
    ChannelSettings, SECRET_KEYS_ENV, SECRET_KEYS_FILE_ENV, channel_settings_from,
    compose_channel_service,
};
use crate::http::notification_channel_kinds::{catalog_json, etag_of, if_none_match_hits};
use crate::http::notification_channels::{
    ClusterDeliveriesQuery, DELIVERIES_DEFAULT_LIMIT, DELIVERIES_MAX_LIMIT, channel_response,
    cluster_deliveries_query, list_item,
};

const GOLDEN: &str = include_str!("notification_channel_kinds.golden.json");
const KEY_ID: &str = "kid7f3a9c";

fn key_text() -> String {
    use base64::Engine;
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    key[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    format!(
        "{KEY_ID}:{}",
        base64::engine::general_purpose::STANDARD.encode(key)
    )
}

fn no_file(_: &str) -> std::io::Result<String> {
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "no file in this test",
    ))
}

fn settings(pairs: &[(&str, String)]) -> ChannelSettings {
    let map: BTreeMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    channel_settings_from(&move |key| map.get(key).cloned(), &no_file).expect("settings")
}

/// The catalog of the service the production composition builds (nothing dialled), as the route renders it.
fn production_catalog(with_key: bool) -> Value {
    let settings = if with_key {
        settings(&[(SECRET_KEYS_ENV, key_text())])
    } else {
        settings(&[])
    };
    let config = crate::bootstrap::config::notification_pool_config(
        "postgres://nobody@127.0.0.1:1/none",
        10,
    )
    .expect("a pool configuration");
    let service = compose_channel_service(
        &config,
        &settings,
        std::sync::Arc::new(crate::app_state::BackendClock),
    )
    .expect("the use cases");
    catalog_json(&service.catalog())
}

// ---------------------------------------------------------------------------------------------------------------------
// the golden answer
// ---------------------------------------------------------------------------------------------------------------------

/// `VEZHA_UPDATE_GOLDEN=1 cargo test -p vezha-backend the_catalog_answer_is_the_golden_one` rewrites the file (a human reads the diff and
/// raises `CHANNEL_CATALOG_VERSION` in the same commit); without the variable the test only compares.
#[test]
fn the_catalog_answer_is_the_golden_one() {
    let actual = production_catalog(true);
    if std::env::var("VEZHA_UPDATE_GOLDEN").is_ok() {
        let path = format!(
            "{}/src/notification_channel_kinds.golden.json",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::write(
            path,
            format!("{}\n", serde_json::to_string_pretty(&actual).unwrap()),
        )
        .expect("the golden file");
        return;
    }
    let golden: Value = serde_json::from_str(GOLDEN).expect("the golden file is JSON");
    // kind by kind first, so a failure names the kind that changed
    let (golden_kinds, actual_kinds) = (
        golden["kinds"].as_array().expect("kinds"),
        actual["kinds"].as_array().expect("kinds"),
    );
    for (want, got) in golden_kinds.iter().zip(actual_kinds) {
        assert_eq!(
            got, want,
            "the catalog of `{}` is not the golden one: change the golden file AND raise CHANNEL_CATALOG_VERSION together",
            want["kind"]
        );
    }
    assert_eq!(
        golden_kinds.len(),
        actual_kinds.len(),
        "a kind was added or removed"
    );
    assert_eq!(
        actual, golden,
        "the catalog answer is not the golden one: change the golden file AND raise CHANNEL_CATALOG_VERSION together"
    );
    // the golden file is in the canonical form, so a diff of it is a diff of the catalog and nothing else
    assert_eq!(
        format!("{}\n", serde_json::to_string_pretty(&golden).unwrap()),
        GOLDEN.replace("\r\n", "\n"),
        "the golden file is the pretty-printed answer, one trailing newline"
    );
}

#[test]
fn the_answer_has_the_version_the_limits_and_the_fourteen_kinds_in_order() {
    let answer = production_catalog(true);
    assert_eq!(
        answer["catalogVersion"],
        json!(vezha_application::CHANNEL_CATALOG_VERSION)
    );
    let kinds: Vec<&str> = answer["kinds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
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
            "twilio"
        ]
    );
    assert_eq!(
        answer["limits"],
        json!({
            "maxChannelsPerCluster": 50,
            "displayNameMaxLength": 100,
            "retry": {
                "maxAttempts": {"min": 1, "max": 10, "default": 5},
                "backoffSeconds": {"min": 1, "max": 3600, "default": 30},
            },
            "minSeverity": {"values": ["warning", "critical"], "default": "warning"},
            "secretPlaceholder": "********",
            "testSend": {"perChannel": 5, "perCluster": 20, "windowSeconds": 60},
        })
    );
}

#[test]
fn a_server_without_a_key_differs_from_one_with_a_key_in_one_boolean_only() {
    let with = production_catalog(true);
    let mut without = production_catalog(false);
    assert_eq!(with["secretStorage"], json!({"available": true}));
    assert_eq!(without["secretStorage"], json!({"available": false}));
    without["secretStorage"] = json!({"available": true});
    assert_eq!(
        with, without,
        "the key changes the one fact `secretStorage.available` and nothing else of the catalog"
    );
    // and the two have two different validators (a client that held the other answer asks again)
    assert_ne!(
        etag_of(production_catalog(true).to_string().as_bytes()),
        etag_of(production_catalog(false).to_string().as_bytes())
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// what the answer never holds
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_answer_holds_no_secret_value_no_default_of_a_secret_no_key_id_and_no_path() {
    let text = key_text();
    let id_and_key = text.clone();
    let (id, key) = id_and_key.split_once(':').unwrap();
    let path = "/run/secrets/vezha-keys-canary-3c9e";
    // the settings that carry a key (by text) and a key file (read through a stub): the file's content and path never reach the answer
    let by_text = settings(&[(SECRET_KEYS_ENV, text)]);
    assert!(by_text.cipher_configured);
    let file_settings = channel_settings_from(
        &|k| (k == SECRET_KEYS_FILE_ENV).then(|| path.to_string()),
        &|p| {
            assert_eq!(p, path);
            Ok(key_text())
        },
    )
    .expect("a key file");
    assert!(file_settings.cipher_configured);
    for with_key in [true, false] {
        let answer = production_catalog(with_key).to_string();
        for forbidden in [
            id,
            key,
            path,
            KEY_ID,
            "vz1.",
            "run/secrets",
            "SECRET_KEYS",
            "VEZHA_",
        ] {
            assert!(
                !answer.contains(forbidden),
                "the answer names `{forbidden}`: {answer}"
            );
        }
        // no value of the tests' valid configs (a token, a webhook address) is in it
        for value in [
            "abcdefgh12345678",
            "https://hooks.example.test/x",
            "XXXXXXXX",
            "T000/B000",
        ] {
            assert!(!answer.contains(value), "`{value}` is in the answer");
        }
    }
    // a secret field carries no `defaultValue`, in any kind; the only keys of a field are the ones the contract names
    let allowed = [
        "name",
        "secret",
        "required",
        "input",
        "address",
        "minLength",
        "maxLength",
        "visibleAscii",
        "https",
        "hosts",
        "pathPrefix",
        "noQueryFragment",
        "pattern",
        "options",
        "defaultValue",
        "placeholder",
    ];
    let answer = production_catalog(true);
    let mut secret_fields = 0;
    for kind in answer["kinds"].as_array().unwrap() {
        for field in kind["fields"].as_array().unwrap() {
            for key in field.as_object().unwrap().keys() {
                assert!(
                    allowed.contains(&key.as_str()),
                    "{}.{}: an unexpected key `{key}`",
                    kind["kind"],
                    field["name"]
                );
            }
            if field["secret"] == json!(true) {
                secret_fields += 1;
                assert!(
                    field.get("defaultValue").is_none(),
                    "{}.{}: a secret has no default",
                    kind["kind"],
                    field["name"]
                );
                assert_eq!(field["input"], json!("password"));
            }
        }
    }
    assert_eq!(secret_fields, 21, "the secret fields of the fourteen kinds");
}

#[test]
fn a_field_is_rendered_with_the_rules_it_has_and_a_secret_never_with_a_default() {
    use vezha_application::{FieldInput, FieldSpec};
    // a secret that somehow carries a default (the adapters' tests forbid it) is rendered WITHOUT it: the route does not trust the data
    let secret = FieldSpec::secret("token")
        .required()
        .length(8, 16)
        .default_value("must-not-appear");
    let rendered = crate::http::notification_channel_kinds::field_json(&secret);
    assert!(rendered.get("defaultValue").is_none(), "{rendered}");
    assert!(!rendered.to_string().contains("must-not-appear"));
    // a plain field shows it
    let plain = FieldSpec::plain("region")
        .options(&["us", "eu"])
        .default_value("us");
    let rendered = crate::http::notification_channel_kinds::field_json(&plain);
    assert_eq!(
        rendered,
        json!({"name": "region", "secret": false, "required": false, "input": "select", "options": ["us", "eu"], "defaultValue": "us"})
    );
    // a field with nothing but a name says only the four always-present keys
    let bare = crate::http::notification_channel_kinds::field_json(&FieldSpec::plain("x"));
    assert_eq!(
        bare,
        json!({"name": "x", "secret": false, "required": false, "input": "text"})
    );
    // every rule is rendered under its name
    let all = FieldSpec::plain("u")
        .required()
        .input(FieldInput::Url)
        .length(3, 9)
        .https_address(2048)
        .on_hosts(&["a.example"], "/p/")
        .no_query_fragment()
        .visible_ascii()
        .pattern("^a$")
        .placeholder("https://");
    assert_eq!(
        crate::http::notification_channel_kinds::field_json(&all),
        json!({
            "name": "u", "secret": false, "required": true, "input": "url", "address": true, "minLength": 3, "maxLength": 2048,
            "visibleAscii": true, "https": true, "hosts": ["a.example"], "pathPrefix": "/p/", "noQueryFragment": true,
            "pattern": "^a$", "placeholder": "https://"
        })
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// the literal copy of what the S7c frontend carries
// ---------------------------------------------------------------------------------------------------------------------

/// The field table of the contract, byte for byte as `frontend/src/app/core/models/channel-kind-contract.testing.ts` (S7c QA tip
/// `run8-fe-s7c-qa`, `CONTRACT_FIELD_TABLE`) holds it, itself the table of `rust-backend/TESTING.md` `## VEZHA-208 S7b-2 QA and TL review`.
/// When the registry changes, the golden file changes and this table must follow (and the frontend's copy with it).
const FRONTEND_FIELD_TABLE: &[&str] = &[
    "| kind | secret | plain |",
    "|---|---|---|",
    "| webhook | `url`, `secret`, `bearer_token` | `body_template` |",
    "| slack, teams | `url` | none |",
    "| discord | `url` | `username` |",
    "| mattermost | `url` | `channel`, `username` |",
    "| rocketchat | `url` | `alias` |",
    "| matrix | `access_token` | `homeserver` (no query, no fragment), `room_id` |",
    "| ntfy | `topic`, `token` | `server` (no query, no fragment) |",
    "| pushover | `app_token`, `user_key` | `device`, `sound` |",
    "| gotify | `app_token` | `server` (no query, no fragment) |",
    "| pushbullet | `access_token` | `device_iden`, `channel_tag`, `email` (at most one) |",
    "| pagerduty | `routing_key` | `source` |",
    "| opsgenie | `api_key` | `region` |",
    "| twilio | `auth_token`, `account_sid`, `api_key_sid`, `to` | `from` |",
];

/// The names between backticks of a cell.
fn names_in(cell: &str) -> Vec<String> {
    cell.split('`')
        .enumerate()
        .filter(|(i, _)| i % 2 == 1)
        .map(|(_, name)| name.to_string())
        .collect()
}

#[test]
fn the_catalog_equals_the_field_table_the_frontend_carries() {
    let answer = production_catalog(true);
    let kinds = answer["kinds"].as_array().unwrap();
    let mut covered = Vec::new();
    for row in &FRONTEND_FIELD_TABLE[2..] {
        let cells: Vec<&str> = row.trim_matches('|').split('|').map(str::trim).collect();
        let (names, secret, plain) = (cells[0], names_in(cells[1]), names_in(cells[2]));
        for kind in names.split(',').map(str::trim) {
            covered.push(kind.to_string());
            let got = kinds
                .iter()
                .find(|k| k["kind"] == json!(kind))
                .unwrap_or_else(|| panic!("the frontend lists `{kind}`, the catalog does not"));
            let fields = got["fields"].as_array().unwrap();
            let mut got_secret: Vec<String> = fields
                .iter()
                .filter(|f| f["secret"] == json!(true))
                .map(|f| f["name"].as_str().unwrap().to_string())
                .collect();
            let mut got_plain: Vec<String> = fields
                .iter()
                .filter(|f| f["secret"] == json!(false))
                .map(|f| f["name"].as_str().unwrap().to_string())
                .collect();
            let (mut secret, mut plain) = (secret.clone(), plain.clone());
            for list in [&mut got_secret, &mut got_plain, &mut secret, &mut plain] {
                list.sort();
            }
            assert_eq!(got_secret, secret, "{kind}: the secret fields");
            assert_eq!(got_plain, plain, "{kind}: the plain fields");
            // the two address fields marked "(no query, no fragment)" in the table are exactly the ones the catalog says so of
            let no_query: Vec<String> = fields
                .iter()
                .filter(|f| f["noQueryFragment"] == json!(true))
                .map(|f| f["name"].as_str().unwrap().to_string())
                .collect();
            // a name whose closing backtick is followed by " (no query, no fragment)"
            let table_no_query: Vec<String> = cells[2]
                .split('`')
                .enumerate()
                .filter(|(i, _)| i % 2 == 1)
                .filter(|(i, _)| {
                    cells[2]
                        .split('`')
                        .nth(i + 1)
                        .is_some_and(|after| after.starts_with(" (no query, no fragment)"))
                })
                .map(|(_, name)| name.to_string())
                .collect();
            assert_eq!(no_query, table_no_query, "{kind}: no query, no fragment");
            // and the group rule
            let at_most_one = got
                .get("atMostOneOf")
                .map(|v| {
                    v.as_array()
                        .unwrap()
                        .iter()
                        .map(|n| n.as_str().unwrap().to_string())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            assert_eq!(
                !at_most_one.is_empty(),
                cells[2].contains("(at most one)"),
                "{kind}: at most one"
            );
        }
    }
    covered.sort();
    let mut all: Vec<String> = kinds
        .iter()
        .map(|k| k["kind"].as_str().unwrap().to_string())
        .collect();
    all.sort();
    assert_eq!(
        covered, all,
        "the table covers the kinds of the catalog, each once"
    );
}

/// What the frontend's typed catalog (`channel-kind-catalog.ts`, S7c QA tip) says of each field, one line per field:
/// `kind field secret|plain required|optional input [address] [min=N] [max=N] [default=X] [options=a,b] [docs] ...`; and per kind its label,
/// its documentation page, whether a test raises a real incident. The catalog must say at least this (it may know more: a limit the adapters
/// have and the frontend left out), and the same where both say it.
const FRONTEND_KINDS: &[(&str, &str, Option<&str>, bool)] = &[
    ("webhook", "Webhook", None, false),
    (
        "slack",
        "Slack",
        Some("https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks"),
        false,
    ),
    (
        "teams",
        "Microsoft Teams",
        Some(
            "https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook",
        ),
        false,
    ),
    (
        "discord",
        "Discord",
        Some("https://docs.discord.com/developers/resources/webhook"),
        false,
    ),
    (
        "mattermost",
        "Mattermost",
        Some("https://docs.mattermost.com/developers/integrate/webhooks/incoming"),
        false,
    ),
    (
        "rocketchat",
        "Rocket.Chat",
        Some("https://docs.rocket.chat/docs/integrations"),
        false,
    ),
    (
        "matrix",
        "Matrix",
        Some("https://spec.matrix.org/latest/client-server-api/"),
        false,
    ),
    ("ntfy", "ntfy", Some("https://docs.ntfy.sh/publish/"), false),
    (
        "pushover",
        "Pushover",
        Some("https://pushover.net/api"),
        false,
    ),
    (
        "gotify",
        "Gotify",
        Some("https://gotify.net/docs/pushmsg"),
        false,
    ),
    (
        "pushbullet",
        "Pushbullet",
        Some("https://docs.pushbullet.com/"),
        false,
    ),
    (
        "pagerduty",
        "PagerDuty",
        Some("https://docs.pagerduty.com/developer/send-alert-event"),
        true,
    ),
    (
        "opsgenie",
        "Opsgenie",
        Some("https://docs.opsgenie.com/docs/alert-api"),
        true,
    ),
    (
        "twilio",
        "Twilio SMS",
        Some("https://www.twilio.com/docs/messaging/api/message-resource"),
        false,
    ),
];

const FRONTEND_FIELDS: &[&str] = &[
    "webhook url secret required password address max=2048",
    "webhook secret secret optional password min=16 max=256 ascii",
    "webhook bearer_token secret optional password min=8 max=512 ascii",
    "webhook body_template plain optional textarea",
    "slack url secret required password address max=2048 host=hooks.slack.com,hooks.slack-gov.com:/services/",
    "teams url secret required password address max=2048",
    "discord url secret required password address max=2048 host=discord.com,discordapp.com,ptb.discord.com,canary.discord.com:/api/webhooks/",
    "discord username plain optional text max=80",
    "mattermost url secret required password address max=2048",
    "mattermost channel plain optional text max=64",
    "mattermost username plain optional text max=64",
    "rocketchat url secret required password address max=2048",
    "rocketchat alias plain optional text max=64",
    "matrix homeserver plain required url address max=2048 noquery",
    "matrix room_id plain required text max=255 pattern",
    "matrix access_token secret required password min=8 max=512 ascii",
    "ntfy server plain optional url address max=2048 noquery default=https://ntfy.sh",
    "ntfy topic secret required password pattern",
    "ntfy token secret optional password min=8 max=512 ascii",
    "pushover app_token secret required password pattern",
    "pushover user_key secret required password pattern",
    "pushover device plain optional text pattern",
    "pushover sound plain optional text pattern",
    "gotify server plain required url address max=2048 noquery",
    "gotify app_token secret required password min=8 max=128 ascii",
    "pushbullet access_token secret required password min=8 max=128 ascii",
    "pushbullet device_iden plain optional text max=254",
    "pushbullet channel_tag plain optional text max=254",
    "pushbullet email plain optional text max=254",
    "pagerduty routing_key secret required password pattern",
    "pagerduty source plain optional text max=255 default=vezha",
    "opsgenie api_key secret required password min=8 max=128 ascii",
    "opsgenie region plain optional select default=us options=us,eu",
    "twilio account_sid secret required password pattern",
    "twilio auth_token secret required password min=8 max=128 ascii",
    "twilio api_key_sid secret optional password pattern",
    "twilio from plain required text pattern",
    "twilio to secret required password pattern",
];

#[test]
fn the_catalog_says_what_the_frontends_typed_table_says() {
    let answer = production_catalog(true);
    let kinds = answer["kinds"].as_array().unwrap();
    for (kind, label, docs, incident) in FRONTEND_KINDS {
        let got = kinds.iter().find(|k| k["kind"] == json!(kind)).expect(kind);
        assert_eq!(got["label"], json!(label), "{kind}: label");
        assert_eq!(got["docsUrl"], json!(docs), "{kind}: docs");
        assert_eq!(got["raisesIncident"], json!(incident), "{kind}: incident");
    }
    let mut seen = 0;
    for line in FRONTEND_FIELDS {
        let words: Vec<&str> = line.split(' ').collect();
        let (kind, name) = (words[0], words[1]);
        let kind_json = kinds.iter().find(|k| k["kind"] == json!(kind)).unwrap();
        let field = kind_json["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["name"] == json!(name))
            .unwrap_or_else(|| panic!("{kind}.{name} is not in the catalog"));
        assert_eq!(
            field["secret"],
            json!(words[2] == "secret"),
            "{kind}.{name}"
        );
        assert_eq!(
            field["required"],
            json!(words[3] == "required"),
            "{kind}.{name}"
        );
        assert_eq!(field["input"], json!(words[4]), "{kind}.{name}: input");
        for word in &words[5..] {
            match *word {
                "address" => assert_eq!(field["address"], json!(true), "{kind}.{name}"),
                "ascii" => assert_eq!(field["visibleAscii"], json!(true), "{kind}.{name}"),
                "noquery" => assert_eq!(field["noQueryFragment"], json!(true), "{kind}.{name}"),
                "pattern" => assert!(field["pattern"].is_string(), "{kind}.{name}"),
                w if w.starts_with("min=") => {
                    assert_eq!(
                        field["minLength"],
                        json!(w[4..].parse::<u32>().unwrap()),
                        "{kind}.{name}"
                    )
                }
                w if w.starts_with("max=") => {
                    assert_eq!(
                        field["maxLength"],
                        json!(w[4..].parse::<u32>().unwrap()),
                        "{kind}.{name}"
                    )
                }
                w if w.starts_with("default=") => {
                    assert_eq!(field["defaultValue"], json!(&w[8..]), "{kind}.{name}")
                }
                w if w.starts_with("options=") => {
                    assert_eq!(
                        field["options"],
                        json!(w[8..].split(',').collect::<Vec<_>>()),
                        "{kind}.{name}"
                    )
                }
                w if w.starts_with("host=") => {
                    let (hosts, prefix) = w[5..].split_once(':').unwrap();
                    assert_eq!(
                        field["hosts"],
                        json!(hosts.split(',').collect::<Vec<_>>()),
                        "{kind}.{name}"
                    );
                    assert_eq!(field["pathPrefix"], json!(prefix), "{kind}.{name}");
                }
                other => panic!("an unknown word in the table: {other}"),
            }
        }
        // an https address field says so
        if words.contains(&"address") {
            assert_eq!(field["https"], json!(true), "{kind}.{name}");
        }
        seen += 1;
    }
    let total: usize = kinds
        .iter()
        .map(|k| k["fields"].as_array().unwrap().len())
        .sum();
    assert_eq!(
        seen, total,
        "the frontend's table names every field of the catalog, and the catalog has no field more"
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// the validator
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_validator_is_a_strong_quoted_hash_of_the_body_and_changes_with_it() {
    let body = production_catalog(true).to_string();
    let etag = etag_of(body.as_bytes());
    assert!(etag.starts_with('"') && etag.ends_with('"') && !etag.starts_with("W/"));
    assert_eq!(etag.len(), 34, "16 bytes in hex between quotes");
    assert!(
        etag[1..33]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    assert_eq!(etag, etag_of(body.as_bytes()), "stable");
    assert_ne!(
        etag,
        etag_of(format!("{body} ").as_bytes()),
        "one byte more is another validator"
    );
    assert_ne!(etag_of(b""), etag_of(b"a"));
    // the same catalog gives the same bytes in two renderings (a deployment of two replicas shares the validator)
    assert_eq!(
        production_catalog(true).to_string(),
        production_catalog(true).to_string()
    );
}

#[test]
fn an_if_none_match_header_hits_on_the_validator_the_star_or_a_list_holding_it() {
    let etag = "\"0123456789abcdef0123456789abcdef\"";
    for (header, hit) in [
        (Some(etag), true),
        (Some("*"), true),
        (Some(" * "), true),
        (Some("W/\"0123456789abcdef0123456789abcdef\""), true),
        (
            Some("\"other\", \"0123456789abcdef0123456789abcdef\""),
            true,
        ),
        (
            Some("\"other\",\"0123456789abcdef0123456789abcdef\" , \"x\""),
            true,
        ),
        (
            Some("W/\"other\", W/\"0123456789abcdef0123456789abcdef\""),
            true,
        ),
        (Some("\"other\""), false),
        (Some("\"0123456789abcdef0123456789abcde\""), false),
        (Some("0123456789abcdef0123456789abcdef"), false),
        (Some("\"0123456789abcdef0123456789abcdef\"x"), false),
        (Some(""), false),
        (Some("**"), false),
        (Some("W/"), false),
        (Some(","), false),
        (None, false),
    ] {
        assert_eq!(if_none_match_hits(header, etag), hit, "{header:?}");
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the list item
// ---------------------------------------------------------------------------------------------------------------------

fn view() -> ChannelView {
    ChannelView {
        id: Uuid::from_u128(1),
        cluster_id: Some(Uuid::from_u128(2)),
        kind: "webhook".to_string(),
        display_name: Some("Ops".to_string()),
        config: BTreeMap::from([("url".to_string(), "********".to_string())]),
        enabled: true,
        min_severity: MinSeverity::Warning,
        retry: RetryPolicy::DEFAULT,
        created_by: Some(Uuid::from_u128(3)),
        updated_by: None,
        created_at: datetime::from_unix(1_800_000_000, 0).unwrap(),
        updated_at: None,
        version: 4,
    }
}

#[test]
fn a_list_item_is_the_channel_exactly_as_every_other_route_shows_it_plus_last_delivery() {
    let plain = serde_json::to_value(channel_response(view())).unwrap();
    // never delivered: the key is there, null
    let none = serde_json::to_value(list_item(ChannelWithLastDelivery {
        channel: view(),
        last_delivery: None,
    }))
    .unwrap();
    let mut without = none.clone();
    without.as_object_mut().unwrap().remove("lastDelivery");
    assert_eq!(
        without, plain,
        "the old fields are byte-identical (the list adds a field, changes none)"
    );
    assert_eq!(none["lastDelivery"], Value::Null);
    let (item_text, channel_text) = (
        serde_json::to_string(&list_item(ChannelWithLastDelivery {
            channel: view(),
            last_delivery: None,
        }))
        .unwrap(),
        serde_json::to_string(&channel_response(view())).unwrap(),
    );
    assert_eq!(
        item_text,
        format!(
            "{},\"lastDelivery\":null}}",
            &channel_text[..channel_text.len() - 1]
        ),
        "the channel's own fields come first, byte for byte, and lastDelivery is the one field after them"
    );

    let last = LastDelivery {
        at: datetime::from_unix(1_800_000_100, 0).unwrap(),
        outcome: "unavailable".to_string(),
        severity: Severity::Critical,
        origin: DeliveryOrigin::Alert,
        latency_ms: 812,
        http_status_class: Some(5),
    };
    let some = serde_json::to_value(list_item(ChannelWithLastDelivery {
        channel: view(),
        last_delivery: Some(last),
    }))
    .unwrap();
    assert_eq!(
        some["lastDelivery"],
        json!({
            "at": some["lastDelivery"]["at"],
            "outcome": "unavailable",
            "severity": "critical",
            "origin": "alert",
            "latencyMs": 812,
            "httpClass": 5,
        })
    );
    assert!(
        some["lastDelivery"]["at"].as_str().unwrap().ends_with('Z')
            || some["lastDelivery"]["at"].as_str().unwrap().contains('+')
    );
    // no error text, no actor, no dedupe key, no notification id can be in it: the object has exactly these keys
    let mut keys: Vec<&String> = some["lastDelivery"].as_object().unwrap().keys().collect();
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
    // a delivered attempt has no class
    let delivered = serde_json::to_value(list_item(ChannelWithLastDelivery {
        channel: view(),
        last_delivery: Some(LastDelivery {
            at: datetime::from_unix(1_800_000_100, 0).unwrap(),
            outcome: "delivered".to_string(),
            severity: Severity::Warning,
            origin: DeliveryOrigin::Test,
            latency_ms: 3,
            http_status_class: None,
        }),
    }))
    .unwrap();
    assert_eq!(delivered["lastDelivery"]["httpClass"], Value::Null);
    assert_eq!(delivered["lastDelivery"]["origin"], json!("test"));
}

// ---------------------------------------------------------------------------------------------------------------------
// the query of the cluster-wide history
// ---------------------------------------------------------------------------------------------------------------------

fn query(raw: &str) -> Result<ClusterDeliveriesQuery, (StatusCode, String)> {
    cluster_deliveries_query(Some(raw)).map_err(|e| (e.status, e.message))
}

#[test]
fn no_query_is_the_newest_fifty() {
    assert_eq!(
        cluster_deliveries_query(None).unwrap(),
        ClusterDeliveriesQuery {
            channel: None,
            cursor: LogCursor::Newest,
            limit: DELIVERIES_DEFAULT_LIMIT,
        }
    );
    assert_eq!(query("").unwrap().limit, 50);
    assert_eq!(query("&&").unwrap().limit, 50, "empty pairs are nothing");
}

#[test]
fn every_parameter_alone_and_together_is_read_as_given() {
    let channel = Uuid::from_u128(0xabc);
    assert_eq!(
        query(&format!("channel={channel}&before=77&limit=5")).unwrap(),
        ClusterDeliveriesQuery {
            channel: Some(channel),
            cursor: LogCursor::Before(77),
            limit: 5
        }
    );
    assert_eq!(query("after=9").unwrap().cursor, LogCursor::After(9));
    assert_eq!(
        query("after=0").unwrap().cursor,
        LogCursor::After(0),
        "after 0 is the oldest page"
    );
    assert_eq!(
        query("before=9223372036854775807").unwrap().cursor,
        LogCursor::Before(i64::MAX)
    );
    assert_eq!(
        query("after=9223372036854775807").unwrap().cursor,
        LogCursor::After(i64::MAX)
    );
    assert_eq!(query("limit=200").unwrap().limit, DELIVERIES_MAX_LIMIT);
    assert_eq!(query("limit=1").unwrap().limit, 1);
    // the upper-case spelling of an id is an id
    assert_eq!(
        query(&format!("channel={}", channel.to_string().to_uppercase()))
            .unwrap()
            .channel,
        Some(channel)
    );
}

#[test]
fn a_value_that_does_not_fit_is_refused_without_a_word_of_it() {
    let canary = "q-canary-5d3f9a";
    for raw in [
        "limit=0".to_string(),
        "limit=201".to_string(),
        "limit=-1".to_string(),
        "limit=99999999999999999999".to_string(),
        format!("limit={canary}"),
        "limit=".to_string(),
        "limit=1.5".to_string(),
        "limit=+5".to_string(),
        "limit=%35".to_string(),
        "before=0".to_string(),
        "before=-1".to_string(),
        "before=9223372036854775808".to_string(),
        format!("before={canary}"),
        "before=".to_string(),
        "before=1e3".to_string(),
        "after=-7".to_string(),
        format!("after={canary}"),
        format!("channel={canary}"),
        "channel=".to_string(),
        "channel=00000000-0000-0000-0000-00000000000".to_string(),
        "channel=00000000-0000-0000-0000-0000000000000".to_string(),
        "channel=%30".to_string(),
        "before=1&after=2".to_string(),
        "after=2&before=1".to_string(),
        "limit=5&limit=6".to_string(),
        "before=5&before=6".to_string(),
        format!("channel={}&channel={}", Uuid::nil(), Uuid::nil()),
        format!("{canary}=1"),
        "beforeId=5".to_string(),
        "Limit=5".to_string(),
        "limit".to_string(),
        "=5".to_string(),
    ] {
        let (status, message) = query(&raw).expect_err(&raw);
        assert_eq!(status, StatusCode::BAD_REQUEST, "{raw}");
        assert!(
            !message.contains(canary),
            "{raw}: the answer quotes the value: {message}"
        );
        assert!(
            !raw.contains('=') || !message.contains(&raw),
            "{raw}: the answer quotes the query: {message}"
        );
    }
}

#[test]
fn a_parameter_name_is_shown_only_when_it_is_a_plain_word() {
    let (_, message) = query("a<b>c=1").unwrap_err();
    assert!(
        message.contains("<invalid name>") && !message.contains("a<b>c"),
        "{message}"
    );
    let (_, message) = query("because=1").unwrap_err();
    assert!(message.contains("because"), "{message}");
}

// ---------------------------------------------------------------------------------------------------------------------
// the inventory and the source scans
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_route_inventory_gained_exactly_the_catalog_and_the_cluster_history_routes() {
    let inventory = crate::route_inventory_tests::inventory();
    let mine: Vec<&str> = inventory
        .lines()
        .filter(|line| {
            line.contains("/notification-deliveries")
                || line.contains("/notification-channel-kinds")
        })
        .collect();
    assert_eq!(
        mine,
        [
            "route /api/clusters/{cluster_id}/notification-deliveries => get:list_cluster_notification_deliveries",
            "route /api/clusters/{cluster_id}/notification-channel-kinds => get:get_cluster_notification_channel_kinds",
        ]
    );
    // the S7b-2 routes and the legacy per-user routes are the ones they were
    let s7b2: Vec<&str> = inventory
        .lines()
        .filter(|l| l.contains("/notification-channels"))
        .collect();
    assert_eq!(s7b2.len(), 4, "{s7b2:?}");
    assert_eq!(
        inventory
            .lines()
            .filter(|l| l.starts_with("route /api/notifications/"))
            .count(),
        6
    );
}

fn production(text: &str) -> String {
    let end = text.find("\n#[cfg(test)]").unwrap_or(text.len());
    text[..end]
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_new_handlers_hold_no_sql_no_pool_and_no_cipher_and_gate_before_they_answer() {
    let kinds = production(include_str!("http/notification_channel_kinds.rs"));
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
        "VEZHA_SECRET",
        "env::var",
        "read_to_string",
    ] {
        assert!(
            !kinds.contains(needle),
            "http/notification_channel_kinds.rs says `{needle}`: it renders what the service gives and nothing else"
        );
    }
    // the gate (sign-in, cluster, role) comes BEFORE the catalog is read and before the validator is compared
    let handler = &kinds[kinds
        .find("pub(crate) async fn get_cluster_notification_channel_kinds")
        .unwrap()..];
    let (user, gate, catalog, validator) = (
        handler.find("require_user(").unwrap(),
        handler.find("require_channel_access(").unwrap(),
        handler.find(".catalog()").unwrap(),
        handler.find("IF_NONE_MATCH").unwrap(),
    );
    assert!(
        user < gate && gate < catalog && gate < validator,
        "sign-in, then the role gate, then the answer"
    );
    // the history and the list go through the service, behind the same gate
    let channels = production(include_str!("http/notification_channels.rs"));
    for handler_name in [
        "pub(crate) async fn list_cluster_notification_channels",
        "pub(crate) async fn list_cluster_notification_deliveries",
    ] {
        let at = channels.find(handler_name).unwrap();
        let body = &channels[at..];
        let end = body[10..]
            .find("\npub(crate) ")
            .map(|e| e + 10)
            .unwrap_or(body.len());
        let body = &body[..end];
        assert!(
            body.contains("require_channel_access("),
            "{handler_name}: the family's gate"
        );
        assert!(
            body.contains("state\n        .channels\n") || body.contains(".channels"),
            "{handler_name}: through the service"
        );
        assert!(
            body.find("require_channel_access(").unwrap() < body.find(".channels").unwrap(),
            "{handler_name}: the gate first"
        );
    }
    // the list asks the log ONCE: it calls `list_with_last_delivery` and no per-channel read of the history
    let list = &channels[channels
        .find("pub(crate) async fn list_cluster_notification_channels")
        .unwrap()..];
    let list = &list[..list.find("\n}\n").unwrap()];
    assert!(list.contains("list_with_last_delivery"));
    assert!(
        !list.contains(".deliveries("),
        "no read of a channel's history per channel"
    );
    // the router registers them under their gate-bearing handlers
    let router = include_str!("http/router.rs");
    assert!(router.contains("get(list_cluster_notification_deliveries)"));
    assert!(router.contains("get(get_cluster_notification_channel_kinds)"));
}
