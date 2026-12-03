//! The request every channel builds, compared without a socket: the method, the URL, the headers (their NAMES; the values where they
//! are the point), the body, the limits of the destination, and the config each one refuses.

use std::sync::Arc;

use serde_json::{Value, json};
use vezha_application::testing::{ManualClock, hostile_messages, sample_message};
use vezha_application::{ChannelConfig, ChannelErrorKind, NotificationMessage, Severity};

use super::{Ctx, Endpoints, Spec, all_channels_at};
use crate::client::{Body, HttpRequest, Method};
use crate::ssrf::HttpPolicy;

use super::discord::Discord;
use super::gotify::Gotify;
use super::matrix::Matrix;
use super::mattermost::Mattermost;
use super::msteams::Teams;
use super::ntfy::Ntfy;
use super::opsgenie::Opsgenie;
use super::pagerduty::PagerDuty;
use super::pushbullet::Pushbullet;
use super::pushover::Pushover;
use super::rocketchat::RocketChat;
use super::slack::Slack;
use super::twilio::Twilio;
use super::webhook::{SIGNATURE_HEADER, Webhook, sign};

const NOW: i64 = 1_798_761_600;
const KEY32: &str = "0123456789abcdef0123456789abcdef";

fn build<S: Spec>(spec: &S, config: &ChannelConfig, message: &NotificationMessage) -> HttpRequest {
    let policy = HttpPolicy::strict();
    spec.validate(config, &policy)
        .unwrap_or_else(|e| panic!("the config validates: {e}"));
    spec.build(
        config,
        message,
        &Ctx {
            policy: &policy,
            now_unix: NOW,
        },
    )
    .unwrap_or_else(|e| panic!("builds: {e}"))
}

fn kind_of<S: Spec>(spec: &S, config: &ChannelConfig) -> ChannelErrorKind {
    spec.validate(config, &HttpPolicy::strict())
        .expect_err("the config is refused")
        .kind
}

fn json_of(request: &HttpRequest) -> Value {
    match &request.body {
        Body::Json(bytes) => serde_json::from_slice(bytes).expect("a JSON body"),
        Body::Form(_) => panic!("a form body"),
    }
}

fn form_of(request: &HttpRequest) -> Vec<(String, String)> {
    match &request.body {
        Body::Form(pairs) => pairs.clone(),
        Body::Json(_) => panic!("a JSON body"),
    }
}

fn field<'a>(form: &'a [(String, String)], name: &str) -> Option<&'a str> {
    form.iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

fn header<'a>(request: &'a HttpRequest, name: &str) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn cfg(pairs: &[(&str, &str)]) -> ChannelConfig {
    pairs
        .iter()
        .fold(ChannelConfig::new(), |c, (k, v)| c.with(k, v))
}

fn long_message(severity: Severity) -> NotificationMessage {
    let mut m = sample_message(severity);
    m.title = "T\u{e9}".repeat(3000);
    m.body = "b\u{1f600}".repeat(40_000);
    m
}

// ---- the registry of the fourteen ----

#[test]
fn all_fourteen_channels_exist_with_distinct_kinds_and_secret_fields() {
    let clock = Arc::new(ManualClock::at_unix(NOW));
    let client = Arc::new(crate::client::HttpClient::new(HttpPolicy::strict()));
    let channels = all_channels_at(client, clock, &Endpoints::production());
    let kinds: Vec<&str> = channels.iter().map(|c| c.kind()).collect();
    assert_eq!(
        kinds,
        vec![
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
    assert!(
        vezha_application::ChannelRegistry::new(channels.clone()).is_ok(),
        "no two share a kind"
    );
    for channel in &channels {
        assert!(
            !channel.secret_fields().is_empty(),
            "{} names its secret fields",
            channel.kind()
        );
    }
}

#[test]
fn the_production_endpoints_are_the_documented_hosts() {
    let e = Endpoints::production();
    assert_eq!(e.pagerduty, "https://events.pagerduty.com/v2/enqueue");
    assert_eq!(e.opsgenie_us, "https://api.opsgenie.com");
    assert_eq!(e.opsgenie_eu, "https://api.eu.opsgenie.com");
    assert_eq!(e.pushover, "https://api.pushover.net/1/messages.json");
    assert_eq!(e.pushbullet, "https://api.pushbullet.com/v2/pushes");
    assert_eq!(e.twilio, "https://api.twilio.com");
}

#[test]
fn no_channel_puts_the_text_of_an_alert_in_a_header() {
    // the hostile messages hold CR LF, NUL and quotes in every text field: a header value built from them would be rejected by the
    // client (or worse, accepted): the headers carry the config's credentials and the ids only
    let slack = cfg(&[("url", "https://hooks.slack.com/services/T000/B000/XXXX")]);
    let hook = cfg(&[("url", "https://hooks.example.test/x"), ("secret", KEY32)]);
    let ntfy = cfg(&[("topic", "alerts"), ("token", "tk_abcdefgh")]);
    for message in hostile_messages() {
        for request in [
            build(&Webhook, &hook, &message),
            build(&Slack, &slack, &message),
            build(&Ntfy, &ntfy, &message),
        ] {
            for (name, value) in &request.headers {
                assert!(
                    !value.contains(['\r', '\n', '\0']) && !value.contains("Injected"),
                    "{name}: {value:?}"
                );
                if !message.title.is_empty() {
                    assert!(
                        !value.contains(&message.title),
                        "{name}: the title reached a header"
                    );
                }
            }
        }
    }
}

#[test]
fn every_channel_builds_every_hostile_message_into_a_bounded_request() {
    let slack = cfg(&[("url", "https://hooks.slack.com/services/T000/B000/XXXX")]);
    let discord = cfg(&[("url", "https://discord.com/api/webhooks/1/abc")]);
    let teams = cfg(&[("url", "https://prod-1.westus.logic.azure.com/workflows/x")]);
    let matrix = cfg(&[
        ("homeserver", "https://matrix.example.test"),
        ("room_id", "!room:example.test"),
        ("access_token", "syt_abcdefgh"),
    ]);
    let mut messages = hostile_messages();
    messages.push(long_message(Severity::Critical));
    messages.push(long_message(Severity::Clear));
    for message in &messages {
        let sizes = [
            body_len(&build(&Slack, &slack, message)),
            body_len(&build(&Discord, &discord, message)),
            body_len(&build(&Teams, &teams, message)),
            body_len(&build(&Matrix, &matrix, message)),
            body_len(&build(
                &Webhook,
                &cfg(&[("url", "https://h.example.test/x")]),
                message,
            )),
        ];
        for size in sizes {
            assert!(size < 64 * 1024, "a request of {size} bytes");
        }
    }
}

fn body_len(request: &HttpRequest) -> usize {
    match &request.body {
        Body::Json(bytes) => bytes.len(),
        Body::Form(pairs) => pairs.iter().map(|(k, v)| k.len() + v.len()).sum(),
    }
}

// ---- generic webhook ----

#[test]
fn the_webhook_signs_timestamp_dot_body_with_hmac_sha256() {
    let config = cfg(&[
        ("url", "https://hooks.example.test/in"),
        ("secret", KEY32),
        ("body_template", r#"{"a":"b"}"#),
    ]);
    let request = build(&Webhook, &config, &sample_message(Severity::Critical));
    assert_eq!(request.method, Method::Post);
    assert_eq!(request.url.as_str(), "https://hooks.example.test/in");
    assert_eq!(request.body, Body::Json(br#"{"a":"b"}"#.to_vec()));
    // computed outside this code (Python hmac): HMAC-SHA256(key, "1798761600." + body)
    assert_eq!(
        header(&request, SIGNATURE_HEADER),
        Some("sha256=265d593ce32d2fb4ddc73a7bb5db191d26393f4fe757d90b06fefced800422be")
    );
    assert_eq!(header(&request, "X-Vezha-Timestamp"), Some("1798761600"));
    assert_eq!(
        header(&request, "X-Vezha-Event-Id"),
        Some(sample_message(Severity::Critical).id.to_string().as_str())
    );
    assert_eq!(
        sign(KEY32, NOW, br#"{"a":"b"}"#).expect("signs"),
        "sha256=265d593ce32d2fb4ddc73a7bb5db191d26393f4fe757d90b06fefced800422be"
    );
    // another timestamp, another key, another body: another signature
    assert_ne!(
        sign(KEY32, NOW + 1, br#"{"a":"b"}"#).expect("signs"),
        sign(KEY32, NOW, br#"{"a":"b"}"#).expect("signs")
    );
    assert_ne!(
        sign("fedcba9876543210fedcba9876543210", NOW, br#"{"a":"b"}"#).expect("signs"),
        sign(KEY32, NOW, br#"{"a":"b"}"#).expect("signs")
    );
    assert_ne!(
        sign(KEY32, NOW, br#"{"a":"c"}"#).expect("signs"),
        sign(KEY32, NOW, br#"{"a":"b"}"#).expect("signs")
    );
}

#[test]
fn the_webhook_without_a_secret_sends_no_signature_and_with_a_bearer_token_sends_it() {
    let plain = build(
        &Webhook,
        &cfg(&[("url", "https://hooks.example.test/in")]),
        &sample_message(Severity::Warning),
    );
    assert!(
        header(&plain, SIGNATURE_HEADER).is_none() && header(&plain, "Authorization").is_none()
    );
    assert_eq!(json_of(&plain)["status"], "firing");
    assert_eq!(json_of(&plain)["dedupe_key"], "alert-1234:db-01:cpu.total");

    let bearer = build(
        &Webhook,
        &cfg(&[
            ("url", "https://hooks.example.test/in"),
            ("bearer_token", "abcdefgh12345678"),
        ]),
        &sample_message(Severity::Clear),
    );
    assert_eq!(
        header(&bearer, "Authorization"),
        Some("Bearer abcdefgh12345678")
    );
    assert_eq!(json_of(&bearer)["status"], "resolved");
}

#[test]
fn the_webhook_template_shapes_the_body_and_a_bad_one_is_refused_at_validation() {
    let config = cfg(&[
        ("url", "https://hooks.example.test/in"),
        (
            "body_template",
            r#"{"text":"{{severity}}: {{title}}","host":"{{labels.host}}"}"#,
        ),
    ]);
    let request = build(&Webhook, &config, &sample_message(Severity::Critical));
    assert_eq!(
        json_of(&request),
        json!({"text": "critical: CPU above 90% on db-01", "host": "db-01.example.test"})
    );
    let outside = cfg(&[
        ("url", "https://hooks.example.test/in"),
        ("body_template", r#"{"x": {{title}}}"#),
    ]);
    assert_eq!(kind_of(&Webhook, &outside), ChannelErrorKind::InvalidConfig);
    let unknown = cfg(&[
        ("url", "https://hooks.example.test/in"),
        ("body_template", r#"{"x":"{{nope}}"}"#),
    ]);
    assert_eq!(kind_of(&Webhook, &unknown), ChannelErrorKind::InvalidConfig);
    // a blank template means no template
    let blank = cfg(&[
        ("url", "https://hooks.example.test/in"),
        ("body_template", "   "),
    ]);
    assert_eq!(
        json_of(&build(
            &Webhook,
            &blank,
            &sample_message(Severity::Critical)
        ))["version"],
        1
    );
}

#[test]
fn the_webhook_refuses_a_bad_url_and_a_weak_or_odd_secret() {
    for (pairs, kind) in [
        (vec![], ChannelErrorKind::InvalidConfig),
        (
            vec![("url", "http://hooks.example.test/x")],
            ChannelErrorKind::Blocked,
        ),
        (
            vec![("url", "https://10.0.0.1/x")],
            ChannelErrorKind::Blocked,
        ),
        (
            vec![("url", "https://hooks.example.test/x"), ("secret", "short")],
            ChannelErrorKind::InvalidConfig,
        ),
        (
            vec![
                ("url", "https://hooks.example.test/x"),
                ("secret", "has a space in it 0123456789"),
            ],
            ChannelErrorKind::InvalidConfig,
        ),
        (
            vec![
                ("url", "https://hooks.example.test/x"),
                ("bearer_token", "a\r\nX: y1234567"),
            ],
            ChannelErrorKind::InvalidConfig,
        ),
    ] {
        assert_eq!(kind_of(&Webhook, &cfg(&pairs)), kind, "{pairs:?}");
    }
}

// ---- Slack ----

#[test]
fn slack_posts_escaped_text_and_only_to_a_slack_host() {
    let config = cfg(&[("url", "https://hooks.slack.com/services/T000/B000/XXXX")]);
    let mut message = sample_message(Severity::Critical);
    message.title = "<!channel> a & b".to_string();
    message.body = "<@U123> <https://evil.example|click>".to_string();
    let request = build(&Slack, &config, &message);
    assert_eq!(request.method, Method::Post);
    let text = json_of(&request)["text"]
        .as_str()
        .expect("text")
        .to_string();
    assert!(text.starts_with("[CRITICAL] &lt;!channel&gt; a &amp; b\n&lt;@U123&gt; &lt;https://evil.example|click&gt;"), "{text}");
    assert!(!text.contains("<!") && !text.contains("<@") && !text.contains("<https"));
    assert!(request.headers.is_empty());

    assert!(
        build(
            &Slack,
            &cfg(&[("url", "https://hooks.slack-gov.com/services/T/B/X")]),
            &message
        )
        .url
        .host_str()
            == Some("hooks.slack-gov.com")
    );
    for url in [
        "https://hooks.slack.com.evil.example/services/T/B/X",
        "https://evilhooks.slack.com/services/T/B/X",
        "https://evil.example/services/T/B/X",
        "https://hooks.slack.com/other/T/B/X",
        "https://hooks.slack.com/",
        "https://slack.com/services/T/B/X",
        "https://hooks.slack.com@evil.example/services/T/B/X",
        "https://evil.example\\@hooks.slack.com/services/T/B/X",
        "https://hooks.slack.com./services/T/B/X",
    ] {
        let k = kind_of(&Slack, &cfg(&[("url", url)]));
        assert!(
            matches!(
                k,
                ChannelErrorKind::InvalidConfig | ChannelErrorKind::Blocked
            ),
            "{url}"
        );
    }
    assert_eq!(
        kind_of(
            &Slack,
            &cfg(&[("url", "http://hooks.slack.com/services/T/B/X")])
        ),
        ChannelErrorKind::Blocked
    );
}

#[test]
fn slack_text_is_cut_at_3000_characters_before_escaping() {
    let config = cfg(&[("url", "https://hooks.slack.com/services/T000/B000/XXXX")]);
    let request = build(&Slack, &config, &long_message(Severity::Warning));
    let text = json_of(&request)["text"]
        .as_str()
        .expect("text")
        .to_string();
    assert!(text.chars().count() <= 3000 && text.ends_with('\u{2026}'));
}

// ---- Teams ----

#[test]
fn teams_posts_an_adaptive_card_message() {
    let config = cfg(&[(
        "url",
        "https://prod-1.westus.logic.azure.com/workflows/abc/triggers/manual/paths/invoke?sig=SECRET",
    )]);
    let request = build(&Teams, &config, &sample_message(Severity::Critical));
    let body = json_of(&request);
    assert_eq!(body["type"], "message");
    let attachment = &body["attachments"][0];
    assert_eq!(
        attachment["contentType"],
        "application/vnd.microsoft.card.adaptive"
    );
    let card = &attachment["content"];
    assert_eq!(card["type"], "AdaptiveCard");
    assert_eq!(card["version"], "1.2");
    assert_eq!(card["body"][0]["text"], "[CRITICAL] CPU above 90% on db-01");
    assert_eq!(card["body"][0]["color"], "Attention");
    assert_eq!(card["body"][2]["type"], "FactSet");
    assert_eq!(
        card["body"][2]["facts"][0],
        json!({"title": "cluster", "value": "prod-eu"})
    );
    assert_eq!(
        card["actions"][0],
        json!({"type": "Action.OpenUrl", "title": "Open the incident", "url": "https://vezha.example.test/incidents/1234"})
    );
    assert_eq!(
        build(&Teams, &config, &sample_message(Severity::Warning)).url,
        request.url,
        "the query is kept as configured"
    );
    let colour = |s| {
        json_of(&build(&Teams, &config, &sample_message(s)))["attachments"][0]["content"]["body"][0]
            ["color"]
            .clone()
    };
    assert_eq!(
        (colour(Severity::Warning), colour(Severity::Clear)),
        (json!("Warning"), json!("Good"))
    );
}

#[test]
fn a_teams_card_stays_under_the_28_kb_limit_whatever_the_text() {
    let config = cfg(&[("url", "https://prod-1.westus.logic.azure.com/workflows/abc")]);
    for message in [
        long_message(Severity::Critical),
        hostile_messages().remove(1),
        hostile_messages().remove(2),
    ] {
        let size = body_len(&build(&Teams, &config, &message));
        assert!(size <= 27_000, "{size} bytes");
    }
}

// ---- Discord ----

#[test]
fn discord_posts_content_with_every_mention_switched_off() {
    let config = cfg(&[
        ("url", "https://discord.com/api/webhooks/123456/abcDEF-ghi"),
        ("username", "Vezha bot"),
    ]);
    let mut message = sample_message(Severity::Warning);
    message.body = "@everyone <@&123> <@456>".to_string();
    let request = build(&Discord, &config, &message);
    let body = json_of(&request);
    assert_eq!(body["allowed_mentions"], json!({"parse": []}));
    assert_eq!(body["username"], "Vezha bot");
    assert!(
        body["content"]
            .as_str()
            .expect("text")
            .contains("@everyone"),
        "the text is kept; the switch is what stops the ping"
    );
    for message in [
        long_message(Severity::Critical),
        sample_message(Severity::Clear),
    ] {
        let content = json_of(&build(&Discord, &config, &message))["content"]
            .as_str()
            .expect("text")
            .chars()
            .count();
        assert!(content <= 2000);
    }
}

#[test]
fn discord_accepts_its_documented_hosts_only() {
    for ok in [
        "https://discord.com/api/webhooks/1/a",
        "https://discordapp.com/api/webhooks/1/a",
        "https://ptb.discord.com/api/webhooks/1/a",
        "https://canary.discord.com/api/webhooks/1/a?wait=true",
    ] {
        assert!(
            Discord
                .validate(&cfg(&[("url", ok)]), &HttpPolicy::strict())
                .is_ok(),
            "{ok}"
        );
    }
    for bad in [
        "https://discord.com.evil.example/api/webhooks/1/a",
        "https://evil.example/api/webhooks/1/a",
        "https://discord.com/api/v10/channels/1",
        "https://cdn.discordapp.com/api/webhooks/1/a",
        "https://discord.com@evil.example/api/webhooks/1/a",
    ] {
        assert!(
            Discord
                .validate(&cfg(&[("url", bad)]), &HttpPolicy::strict())
                .is_err(),
            "{bad}"
        );
    }
}

// ---- Mattermost and Rocket.Chat ----

#[test]
fn mattermost_posts_text_with_channel_and_username_and_inert_mentions() {
    let config = cfg(&[
        ("url", "https://mm.example.test/hooks/abcdef"),
        ("channel", "town-square"),
        ("username", "vezha"),
    ]);
    let mut message = sample_message(Severity::Critical);
    message.body = "@channel @here @all wake up".to_string();
    let body = json_of(&build(&Mattermost, &config, &message));
    let text = body["text"].as_str().expect("text");
    assert!(
        text.contains("@\u{200b}channel")
            && text.contains("@\u{200b}here")
            && text.contains("@\u{200b}all")
    );
    assert_eq!(
        (body["channel"].as_str(), body["username"].as_str()),
        (Some("town-square"), Some("vezha"))
    );
    let bare = json_of(&build(
        &Mattermost,
        &cfg(&[("url", "https://mm.example.test/hooks/abcdef")]),
        &message,
    ));
    assert!(bare.get("channel").is_none() && bare.get("username").is_none());
    assert!(
        json_of(&build(
            &Mattermost,
            &config,
            &long_message(Severity::Warning)
        ))["text"]
            .as_str()
            .expect("text")
            .chars()
            .count()
            <= 4000
    );
}

#[test]
fn rocketchat_posts_a_coloured_attachment() {
    let config = cfg(&[
        ("url", "https://chat.example.test/hooks/ID/TOKEN"),
        ("alias", "Vezha"),
    ]);
    let mut message = sample_message(Severity::Critical);
    message.body = "@all see this".to_string();
    let body = json_of(&build(&RocketChat, &config, &message));
    assert_eq!(body["text"], "[CRITICAL] CPU above 90% on db-01");
    assert_eq!(body["alias"], "Vezha");
    assert_eq!(body["attachments"][0]["color"], "#d00000");
    assert!(
        body["attachments"][0]["text"]
            .as_str()
            .expect("text")
            .contains("@\u{200b}all")
    );
    let warning = json_of(&build(
        &RocketChat,
        &config,
        &sample_message(Severity::Warning),
    ));
    assert_eq!(warning["attachments"][0]["color"], "#f2a900");
}

// ---- Matrix ----

#[test]
fn matrix_puts_the_event_with_the_notification_id_as_the_transaction_id() {
    let config = cfg(&[
        ("homeserver", "https://matrix.example.test/_hs/"),
        ("room_id", "!abc123:example.test"),
        ("access_token", "syt_secrettoken"),
    ]);
    let message = sample_message(Severity::Critical);
    let request = build(&Matrix, &config, &message);
    assert_eq!(request.method, Method::Put);
    let txn = message.id.simple().to_string();
    assert_eq!(
        request.url.as_str(),
        format!(
            "https://matrix.example.test/_hs/_matrix/client/v3/rooms/!abc123:example.test/send/m.room.message/{txn}"
        )
    );
    assert_eq!(
        header(&request, "Authorization"),
        Some("Bearer syt_secrettoken")
    );
    let body = json_of(&request);
    assert_eq!(body["msgtype"], "m.text");
    assert_eq!(body["format"], "org.matrix.custom.html");
    assert!(
        body["body"]
            .as_str()
            .expect("text")
            .starts_with("[CRITICAL] CPU above 90% on db-01")
    );
    assert!(
        body["formatted_body"]
            .as_str()
            .expect("html")
            .contains("<br/>")
    );
    // a retry is the same request (same transaction), a different notification another one
    assert_eq!(build(&Matrix, &config, &message).url, request.url);
    assert_ne!(
        build(&Matrix, &config, &sample_message(Severity::Warning)).url,
        request.url
    );
}

#[test]
fn matrix_html_is_the_escaped_text() {
    let config = cfg(&[
        ("homeserver", "https://matrix.example.test"),
        ("room_id", "!r:example.test"),
        ("access_token", "syt_secrettoken"),
    ]);
    let mut message = sample_message(Severity::Warning);
    message.title = "<img src=x onerror=alert(1)>".to_string();
    let html = json_of(&build(&Matrix, &config, &message))["formatted_body"]
        .as_str()
        .expect("html")
        .to_string();
    assert!(!html.contains("<img") && html.contains("&lt;img"));
}

#[test]
fn matrix_refuses_a_room_that_is_not_a_room_id_and_a_path_that_would_escape() {
    let base = [
        ("homeserver", "https://matrix.example.test"),
        ("access_token", "syt_secrettoken"),
    ];
    let with = |room: &str| {
        let mut pairs = base.to_vec();
        pairs.push(("room_id", room));
        cfg(&pairs)
    };
    assert!(
        Matrix
            .validate(&with("!abc:example.test"), &HttpPolicy::strict())
            .is_ok()
    );
    for bad in [
        "#alias:example.test",
        "abc:example.test",
        "!a/../b:example.test",
        "!a?x=1:example.test",
        "!a b:example.test",
        "!a#b:example.test",
        "",
        "!a\\b:x",
    ] {
        assert_eq!(
            kind_of(&Matrix, &with(bad)),
            ChannelErrorKind::InvalidConfig,
            "{bad:?}"
        );
    }
    assert_eq!(
        kind_of(
            &Matrix,
            &cfg(&[
                ("homeserver", "http://matrix.example.test"),
                ("room_id", "!a:b"),
                ("access_token", "syt_secrettoken")
            ])
        ),
        ChannelErrorKind::Blocked
    );
}

// ---- ntfy ----

#[test]
fn ntfy_publishes_json_to_the_root_with_priority_tags_and_click() {
    let config = cfg(&[
        ("server", "https://ntfy.example.test"),
        ("topic", "vezha-alerts"),
        ("token", "tk_secrettoken"),
    ]);
    let request = build(&Ntfy, &config, &sample_message(Severity::Critical));
    assert_eq!(request.method, Method::Post);
    assert_eq!(request.url.as_str(), "https://ntfy.example.test/");
    assert_eq!(
        header(&request, "Authorization"),
        Some("Bearer tk_secrettoken")
    );
    let body = json_of(&request);
    assert_eq!(body["topic"], "vezha-alerts");
    assert_eq!(body["priority"], 5);
    assert_eq!(body["tags"], json!(["rotating_light"]));
    assert_eq!(body["title"], "[CRITICAL] CPU above 90% on db-01");
    assert_eq!(body["click"], "https://vezha.example.test/incidents/1234");
    assert!(
        body["message"]
            .as_str()
            .expect("text")
            .contains("host: db-01.example.test")
    );
    let priority = |s| json_of(&build(&Ntfy, &config, &sample_message(s)))["priority"].clone();
    assert_eq!(
        (priority(Severity::Warning), priority(Severity::Clear)),
        (json!(4), json!(3))
    );
}

#[test]
fn ntfy_defaults_to_the_public_server_and_cuts_the_message_at_4000_bytes() {
    let request = build(
        &Ntfy,
        &cfg(&[("topic", "t1")]),
        &long_message(Severity::Warning),
    );
    assert_eq!(request.url.as_str(), "https://ntfy.sh/");
    assert!(header(&request, "Authorization").is_none());
    let body = json_of(&request);
    assert!(body["message"].as_str().expect("text").len() <= 4000);
    assert!(body["title"].as_str().expect("text").chars().count() <= 250);
}

#[test]
fn ntfy_refuses_a_topic_that_is_not_a_plain_word() {
    for bad in [
        "a/b",
        "a b",
        "a\u{e9}",
        "../x",
        "a?b=c",
        "",
        &"t".repeat(65),
    ] {
        assert_eq!(
            kind_of(&Ntfy, &cfg(&[("topic", bad)])),
            ChannelErrorKind::InvalidConfig,
            "{bad:?}"
        );
    }
    assert!(
        Ntfy.validate(&cfg(&[("topic", "A_b-9")]), &HttpPolicy::strict())
            .is_ok()
    );
    assert_eq!(
        kind_of(
            &Ntfy,
            &cfg(&[("topic", "x"), ("server", "http://ntfy.example.test")])
        ),
        ChannelErrorKind::Blocked
    );
}

// ---- Pushover ----

const APP: &str = "azGDORePK8gMaC0QOYAMyEEuzJnyUi";
const USER: &str = "uQiRzpo4DXghDmr9QzzfQu27cmVRsG";

#[test]
fn pushover_posts_a_form_with_the_documented_fields_and_limits() {
    let endpoint = "https://api.pushover.net/1/messages.json".to_string();
    let spec = Pushover { endpoint };
    let config = cfg(&[
        ("app_token", APP),
        ("user_key", USER),
        ("device", "phone-1"),
        ("sound", "siren"),
    ]);
    let request = build(&spec, &config, &sample_message(Severity::Critical));
    assert_eq!(request.method, Method::Post);
    assert_eq!(
        request.url.as_str(),
        "https://api.pushover.net/1/messages.json"
    );
    let form = form_of(&request);
    assert_eq!(field(&form, "token"), Some(APP));
    assert_eq!(field(&form, "user"), Some(USER));
    assert_eq!(field(&form, "priority"), Some("1"));
    assert_eq!(
        field(&form, "title"),
        Some("[CRITICAL] CPU above 90% on db-01")
    );
    assert_eq!(field(&form, "device"), Some("phone-1"));
    assert_eq!(field(&form, "sound"), Some("siren"));
    assert_eq!(
        field(&form, "url"),
        Some("https://vezha.example.test/incidents/1234")
    );
    assert_eq!(field(&form, "url_title"), Some("Open the incident"));
    assert!(
        field(&form, "message")
            .expect("message")
            .contains("cpu.total is 97.3")
    );
    let priority = |s| {
        field(
            &form_of(&build(&spec, &config, &sample_message(s))),
            "priority",
        )
        .map(str::to_string)
    };
    assert_eq!(
        (priority(Severity::Warning), priority(Severity::Clear)),
        (Some("0".to_string()), Some("-1".to_string()))
    );
}

#[test]
fn pushover_cuts_to_its_limits_and_never_sends_an_empty_message() {
    let spec = Pushover {
        endpoint: "https://api.pushover.net/1/messages.json".to_string(),
    };
    let config = cfg(&[("app_token", APP), ("user_key", USER)]);
    let form = form_of(&build(&spec, &config, &long_message(Severity::Warning)));
    assert!(field(&form, "message").expect("message").chars().count() <= 1024);
    assert!(field(&form, "title").expect("title").chars().count() <= 250);
    let mut empty = sample_message(Severity::Warning);
    empty.body.clear();
    empty.labels.clear();
    let form = form_of(&build(&spec, &config, &empty));
    assert_eq!(
        field(&form, "message"),
        Some("CPU above 90% on db-01"),
        "falls back to the title"
    );
    empty.title.clear();
    assert_eq!(
        field(&form_of(&build(&spec, &config, &empty)), "message"),
        Some("WARNING")
    );
    let mut wordy = sample_message(Severity::Warning);
    wordy.links[0].text = "w".repeat(300);
    assert_eq!(
        field(&form_of(&build(&spec, &config, &wordy)), "url_title").map(|t| t.chars().count()),
        Some(100)
    );
    wordy.links[0].url = format!("https://vezha.example.test/{}", "p".repeat(500));
    assert!(
        field(&form_of(&build(&spec, &config, &wordy)), "url").is_none(),
        "a link over 512 characters is dropped"
    );
}

#[test]
fn pushover_refuses_keys_and_names_it_does_not_have() {
    let spec = Pushover {
        endpoint: "https://api.pushover.net/1/messages.json".to_string(),
    };
    for pairs in [
        vec![("user_key", USER)],
        vec![("app_token", APP)],
        vec![("app_token", "short"), ("user_key", USER)],
        vec![
            ("app_token", APP),
            ("user_key", "has-dash-0123456789012345678"),
        ],
        vec![("app_token", APP), ("user_key", USER), ("device", "a b")],
        vec![
            ("app_token", APP),
            ("user_key", USER),
            ("sound", "Not_Lower"),
        ],
    ] {
        assert_eq!(
            kind_of(&spec, &cfg(&pairs)),
            ChannelErrorKind::InvalidConfig,
            "{pairs:?}"
        );
    }
}

// ---- Gotify ----

#[test]
fn gotify_posts_json_to_message_under_the_servers_path_with_the_key_in_a_header() {
    let config = cfg(&[
        ("server", "https://push.example.test/gotify/"),
        ("app_token", "Atokenvalue123"),
    ]);
    let request = build(&Gotify, &config, &sample_message(Severity::Critical));
    assert_eq!(
        request.url.as_str(),
        "https://push.example.test/gotify/message"
    );
    assert_eq!(header(&request, "X-Gotify-Key"), Some("Atokenvalue123"));
    let body = json_of(&request);
    assert_eq!(body["priority"], 8);
    assert_eq!(
        body["extras"]["client::display"]["contentType"],
        "text/plain"
    );
    assert_eq!(body["title"], "[CRITICAL] CPU above 90% on db-01");
    assert!(
        body["message"]
            .as_str()
            .expect("text")
            .contains("Open the incident: https://vezha.example.test/incidents/1234")
    );
    let priority = |s| json_of(&build(&Gotify, &config, &sample_message(s)))["priority"].clone();
    assert_eq!(
        (priority(Severity::Warning), priority(Severity::Clear)),
        (json!(5), json!(1))
    );
    let root = build(
        &Gotify,
        &cfg(&[
            ("server", "https://push.example.test"),
            ("app_token", "Atokenvalue123"),
        ]),
        &sample_message(Severity::Clear),
    );
    assert_eq!(root.url.as_str(), "https://push.example.test/message");
}

#[test]
fn gotify_refuses_a_missing_server_or_a_token_a_header_cannot_carry() {
    assert_eq!(
        kind_of(&Gotify, &cfg(&[("app_token", "Atokenvalue123")])),
        ChannelErrorKind::InvalidConfig
    );
    assert_eq!(
        kind_of(
            &Gotify,
            &cfg(&[
                ("server", "https://p.example.test"),
                ("app_token", "has space 1234")
            ])
        ),
        ChannelErrorKind::InvalidConfig
    );
    assert_eq!(
        kind_of(&Gotify, &cfg(&[("server", "https://p.example.test")])),
        ChannelErrorKind::InvalidConfig
    );
}

// ---- Pushbullet ----

#[test]
fn pushbullet_pushes_a_note_or_a_link_with_the_notification_id_as_guid() {
    let spec = Pushbullet {
        endpoint: "https://api.pushbullet.com/v2/pushes".to_string(),
    };
    let config = cfg(&[
        ("access_token", "o.tokenvalue123"),
        ("channel_tag", "vezha"),
    ]);
    let message = sample_message(Severity::Critical);
    let request = build(&spec, &config, &message);
    assert_eq!(header(&request, "Access-Token"), Some("o.tokenvalue123"));
    let body = json_of(&request);
    assert_eq!(body["type"], "link");
    assert_eq!(body["url"], "https://vezha.example.test/incidents/1234");
    assert_eq!(body["guid"], message.id.simple().to_string());
    assert_eq!(body["channel_tag"], "vezha");
    assert!(body.get("device_iden").is_none());
    let mut no_link = message.clone();
    no_link.links.clear();
    assert_eq!(
        json_of(&build(
            &spec,
            &cfg(&[("access_token", "o.tokenvalue123")]),
            &no_link
        ))["type"],
        "note"
    );
}

#[test]
fn pushbullet_takes_at_most_one_target() {
    let spec = Pushbullet {
        endpoint: "https://api.pushbullet.com/v2/pushes".to_string(),
    };
    let two = cfg(&[
        ("access_token", "o.tokenvalue123"),
        ("device_iden", "d1"),
        ("email", "a@b.test"),
    ]);
    assert_eq!(kind_of(&spec, &two), ChannelErrorKind::InvalidConfig);
    assert!(
        spec.validate(
            &cfg(&[("access_token", "o.tokenvalue123"), ("email", "a@b.test")]),
            &HttpPolicy::strict()
        )
        .is_ok()
    );
    assert_eq!(
        kind_of(&spec, &cfg(&[("device_iden", "d1")])),
        ChannelErrorKind::InvalidConfig
    );
}

// ---- PagerDuty ----

fn pd() -> PagerDuty {
    PagerDuty {
        endpoint: "https://events.pagerduty.com/v2/enqueue".to_string(),
    }
}

#[test]
fn pagerduty_triggers_on_warning_and_critical_and_resolves_on_clear_with_one_dedup_key() {
    let config = cfg(&[("routing_key", KEY32), ("source", "vezha-eu")]);
    let critical = json_of(&build(&pd(), &config, &sample_message(Severity::Critical)));
    assert_eq!(critical["routing_key"], KEY32);
    assert_eq!(critical["event_action"], "trigger");
    assert_eq!(critical["dedup_key"], "alert-1234:db-01:cpu.total");
    assert_eq!(critical["payload"]["severity"], "critical");
    assert_eq!(critical["payload"]["source"], "vezha-eu");
    assert_eq!(critical["payload"]["summary"], "CPU above 90% on db-01");
    assert_eq!(
        critical["payload"]["custom_details"]["host"],
        "db-01.example.test"
    );
    assert_eq!(
        critical["links"][0],
        json!({"href": "https://vezha.example.test/incidents/1234", "text": "Open the incident"})
    );

    let warning = json_of(&build(&pd(), &config, &sample_message(Severity::Warning)));
    assert_eq!(
        (
            warning["event_action"].clone(),
            warning["payload"]["severity"].clone()
        ),
        (json!("trigger"), json!("warning"))
    );
    assert_eq!(
        warning["dedup_key"], critical["dedup_key"],
        "one incident, one alert"
    );

    let clear = json_of(&build(&pd(), &config, &sample_message(Severity::Clear)));
    assert_eq!(clear["event_action"], "resolve");
    assert_eq!(clear["dedup_key"], critical["dedup_key"]);
    assert!(
        clear.get("payload").is_none(),
        "a resolve carries the key only"
    );
    assert_eq!(
        build(&pd(), &config, &sample_message(Severity::Clear))
            .url
            .as_str(),
        "https://events.pagerduty.com/v2/enqueue"
    );
}

#[test]
fn pagerduty_keeps_its_limits_on_the_key_and_the_summary() {
    let config = cfg(&[("routing_key", KEY32)]);
    let mut huge = long_message(Severity::Critical);
    huge.dedupe_key = "k".repeat(300);
    let long = json_of(&build(&pd(), &config, &huge));
    assert_eq!(
        long["dedup_key"].as_str().map(str::len),
        Some(64),
        "a key over 255 bytes is its hash"
    );
    assert!(
        long["payload"]["summary"]
            .as_str()
            .expect("text")
            .chars()
            .count()
            <= 1024
    );
    assert_eq!(long["payload"]["source"], "vezha");
    let mut empty = sample_message(Severity::Critical);
    empty.dedupe_key.clear();
    assert_eq!(
        json_of(&build(&pd(), &config, &empty))["dedup_key"],
        empty.id.simple().to_string()
    );
}

#[test]
fn pagerduty_refuses_a_routing_key_that_is_not_32_letters_and_digits() {
    for bad in [
        "",
        "short",
        "0123456789abcdef0123456789abcde",
        "0123456789abcdef0123456789abcdef0",
        "0123456789abcdef0123456789abcde-",
    ] {
        assert_eq!(
            kind_of(&pd(), &cfg(&[("routing_key", bad)])),
            ChannelErrorKind::InvalidConfig,
            "{bad:?}"
        );
    }
}

// ---- Opsgenie ----

fn og() -> Opsgenie {
    Opsgenie {
        us: "https://api.opsgenie.com".to_string(),
        eu: "https://api.eu.opsgenie.com".to_string(),
    }
}

#[test]
fn opsgenie_creates_an_alert_with_priority_alias_and_geniekey() {
    let config = cfg(&[("api_key", "11111111-2222-3333-4444-555555555555")]);
    let request = build(&og(), &config, &sample_message(Severity::Critical));
    assert_eq!(request.url.as_str(), "https://api.opsgenie.com/v2/alerts");
    assert_eq!(
        header(&request, "Authorization"),
        Some("GenieKey 11111111-2222-3333-4444-555555555555")
    );
    let body = json_of(&request);
    assert_eq!(body["priority"], "P1");
    assert_eq!(body["alias"], "alert-1234:db-01:cpu.total");
    assert_eq!(body["message"], "[CRITICAL] CPU above 90% on db-01");
    assert_eq!(body["details"]["host"], "db-01.example.test");
    assert_eq!(body["tags"], json!(["vezha", "critical"]));
    assert_eq!(
        json_of(&build(&og(), &config, &sample_message(Severity::Warning)))["priority"],
        "P3"
    );
    let eu = build(
        &og(),
        &cfg(&[
            ("api_key", "11111111-2222-3333-4444-555555555555"),
            ("region", "eu"),
        ]),
        &sample_message(Severity::Critical),
    );
    assert_eq!(eu.url.as_str(), "https://api.eu.opsgenie.com/v2/alerts");
}

#[test]
fn opsgenie_closes_the_alert_by_alias_on_clear_and_the_alias_stays_one_path_segment() {
    let config = cfg(&[("api_key", "11111111-2222-3333-4444-555555555555")]);
    let close = build(&og(), &config, &sample_message(Severity::Clear));
    assert_eq!(
        close.url.as_str(),
        "https://api.opsgenie.com/v2/alerts/alert-1234:db-01:cpu.total/close?identifierType=alias"
    );
    assert_eq!(json_of(&close)["source"], "vezha");
    let mut odd = sample_message(Severity::Clear);
    odd.dedupe_key = "a/b?c#d%e".to_string();
    let url = build(&og(), &config, &odd).url;
    assert_eq!(url.path(), "/v2/alerts/a%2Fb%3Fc%23d%25e/close");
    assert_eq!(url.query(), Some("identifierType=alias"));
    for dots in [".", ".."] {
        odd.dedupe_key = dots.to_string();
        let path = build(&og(), &config, &odd).url.path().to_string();
        assert!(!path.contains("/../") && !path.contains("/./"), "{path}");
    }
    odd.dedupe_key = "k".repeat(600);
    let alias_len = build(&og(), &config, &odd)
        .url
        .path_segments()
        .expect("segments")
        .nth(2)
        .map(str::len);
    assert_eq!(alias_len, Some(64), "a key over 512 bytes is its hash");
}

#[test]
fn opsgenie_keeps_its_limits() {
    let config = cfg(&[("api_key", "11111111-2222-3333-4444-555555555555")]);
    let body = json_of(&build(&og(), &config, &long_message(Severity::Critical)));
    assert!(body["message"].as_str().expect("text").chars().count() <= 130);
    assert!(body["description"].as_str().expect("text").chars().count() <= 15_000);
    assert!(body["alias"].as_str().expect("text").len() <= 512);
    let mut many = sample_message(Severity::Warning);
    for i in 0..200 {
        many.labels.insert(format!("label{i:03}"), "v".repeat(400));
    }
    let details = json_of(&build(&og(), &config, &many))["details"]
        .as_object()
        .expect("object")
        .clone();
    let total: usize = details
        .iter()
        .map(|(k, v)| k.len() + v.as_str().map_or(0, str::len))
        .sum();
    assert!(total <= 8_000, "{total}");
    assert_eq!(
        kind_of(
            &og(),
            &cfg(&[
                ("api_key", "11111111-2222-3333-4444-555555555555"),
                ("region", "mars")
            ])
        ),
        ChannelErrorKind::InvalidConfig
    );
    assert_eq!(kind_of(&og(), &cfg(&[])), ChannelErrorKind::InvalidConfig);
}

// ---- Twilio ----

fn tw() -> Twilio {
    Twilio {
        base: "https://api.twilio.com".to_string(),
    }
}

const SID: &str = "AC0123456789abcdef0123456789abcdef";

#[test]
fn twilio_posts_a_form_to_the_messages_resource_with_basic_authentication() {
    let config = cfg(&[
        ("account_sid", SID),
        ("auth_token", "authtokenvalue"),
        ("from", "+15005550006"),
        ("to", "+380441234567"),
    ]);
    let request = build(&tw(), &config, &sample_message(Severity::Critical));
    assert_eq!(
        request.url.as_str(),
        format!("https://api.twilio.com/2010-04-01/Accounts/{SID}/Messages.json")
    );
    assert_eq!(
        request.basic_auth,
        Some((SID.to_string(), "authtokenvalue".to_string()))
    );
    let form = form_of(&request);
    assert_eq!(field(&form, "To"), Some("+380441234567"));
    assert_eq!(field(&form, "From"), Some("+15005550006"));
    assert!(field(&form, "MessagingServiceSid").is_none());
    let body = field(&form, "Body").expect("body");
    assert!(body.starts_with("[CRITICAL] CPU above 90% on db-01\ncpu.total is 97.3"));
    assert!(
        !body.contains("host:") && !body.contains("https://"),
        "an SMS has no labels or links: {body}"
    );
    assert!(body.chars().count() <= 600);
}

#[test]
fn twilio_uses_an_api_key_and_a_messaging_service_when_configured() {
    let config = cfg(&[
        ("account_sid", SID),
        ("api_key_sid", "SK0123456789abcdef0123456789abcdef"),
        ("auth_token", "apikeysecretvalue"),
        ("from", "MG0123456789abcdef0123456789abcdef"),
        ("to", "+380441234567"),
    ]);
    let request = build(&tw(), &config, &sample_message(Severity::Warning));
    assert_eq!(
        request.basic_auth,
        Some((
            "SK0123456789abcdef0123456789abcdef".to_string(),
            "apikeysecretvalue".to_string()
        ))
    );
    let form = form_of(&request);
    assert_eq!(
        field(&form, "MessagingServiceSid"),
        Some("MG0123456789abcdef0123456789abcdef")
    );
    assert!(field(&form, "From").is_none());
    assert!(
        request.url.path().contains(SID),
        "the account sid stays in the path even with an API key"
    );
    let long = form_of(&build(&tw(), &config, &long_message(Severity::Warning)));
    assert!(field(&long, "Body").expect("body").chars().count() <= 600);
}

#[test]
fn twilio_refuses_numbers_and_sids_that_are_not_what_they_say() {
    let good = [
        ("account_sid", SID),
        ("auth_token", "authtokenvalue"),
        ("from", "+15005550006"),
        ("to", "+380441234567"),
    ];
    let with = |name: &str, value: &str| {
        let mut pairs = good.to_vec();
        pairs.retain(|(n, _)| *n != name);
        pairs.push((name, value));
        cfg(&pairs)
    };
    assert!(tw().validate(&cfg(&good), &HttpPolicy::strict()).is_ok());
    for (name, bad) in [
        ("to", "380441234567"),
        ("to", "+0441234567"),
        ("to", "+12345"),
        ("to", "+1234567890123456"),
        ("to", "+38044123456a"),
        ("to", "+380 44 1234567"),
        ("to", "alice"),
        ("from", "15005550006"),
        ("from", "MG123"),
        ("from", "XX0123456789abcdef0123456789abcdef"),
        ("account_sid", "AC123"),
        ("account_sid", "AC0123456789abcdef0123456789abcdeg"),
        ("account_sid", "SK0123456789abcdef0123456789abcdef"),
        ("auth_token", "short"),
        ("api_key_sid", "AC0123456789abcdef0123456789abcdef"),
    ] {
        assert_eq!(
            kind_of(&tw(), &with(name, bad)),
            ChannelErrorKind::InvalidConfig,
            "{name}={bad}"
        );
    }
}

// ---- the secrets stay in the fields that are named secret ----

#[test]
fn what_the_channels_call_secret_covers_every_credential_they_read() {
    let clock = Arc::new(ManualClock::at_unix(NOW));
    let client = Arc::new(crate::client::HttpClient::new(HttpPolicy::strict()));
    let channels = all_channels_at(client, clock, &Endpoints::production());
    let expected: &[(&str, &[&str])] = &[
        ("webhook", &["url", "secret", "bearer_token"]),
        ("slack", &["url"]),
        ("teams", &["url"]),
        ("discord", &["url"]),
        ("mattermost", &["url"]),
        ("rocketchat", &["url"]),
        ("matrix", &["access_token"]),
        ("ntfy", &["topic", "token"]),
        ("pushover", &["app_token", "user_key"]),
        ("gotify", &["app_token"]),
        ("pushbullet", &["access_token"]),
        ("pagerduty", &["routing_key"]),
        ("opsgenie", &["api_key"]),
        (
            "twilio",
            &["auth_token", "account_sid", "api_key_sid", "to"],
        ),
    ];
    for (kind, secrets) in expected {
        let channel = channels
            .iter()
            .find(|c| c.kind() == *kind)
            .expect("the channel");
        assert_eq!(channel.secret_fields(), *secrets, "{kind}");
    }
}

// ---- a plain address field takes no token in its query (VEZHA-208 S7b-2 QA, F-2) ----

#[test]
fn the_plain_address_fields_refuse_a_query_and_a_fragment_so_no_token_is_stored_unsealed() {
    // Matrix `homeserver`, ntfy `server`, Gotify `server` are NOT secret fields: stored in clear and shown by GET. A token pasted into the
    // query (the form the servers' own documentation shows) is refused, naming the field and never the value; the same address without it
    // is fine; the secret URL fields (a webhook may carry a key in its query) are untouched.
    let canary = "qa-f2-token-5a1c9e77";
    let matrix = |home: &str| {
        cfg(&[
            ("homeserver", home),
            ("room_id", "!a:b"),
            ("access_token", "syt_secrettoken"),
        ])
    };
    let ntfy = |server: &str| cfg(&[("topic", "t1"), ("server", server)]);
    let gotify = |server: &str| cfg(&[("server", server), ("app_token", "Atokenvalue123")]);
    let policy = HttpPolicy::strict();
    assert!(
        Matrix
            .validate(&matrix("https://matrix.example.test/"), &policy)
            .is_ok()
    );
    assert!(
        Ntfy.validate(&ntfy("https://ntfy.example.test/base"), &policy)
            .is_ok()
    );
    assert!(
        Gotify
            .validate(&gotify("https://push.example.test/gotify/"), &policy)
            .is_ok()
    );
    for suffix in [
        format!("?token={canary}"),
        format!("?access_token={canary}"),
        format!("/message?token={canary}"),
        format!("#{canary}"),
        "?".to_string(),
        "#".to_string(),
    ] {
        let home = format!("https://matrix.example.test{suffix}");
        let server = format!("https://push.example.test{suffix}");
        for (name, error) in [
            (
                "homeserver",
                Matrix
                    .validate(&matrix(&home), &policy)
                    .expect_err("refused"),
            ),
            (
                "server (ntfy)",
                Ntfy.validate(&ntfy(&server), &policy).expect_err("refused"),
            ),
            (
                "server (gotify)",
                Gotify
                    .validate(&gotify(&server), &policy)
                    .expect_err("refused"),
            ),
        ] {
            assert_eq!(
                error.kind,
                ChannelErrorKind::InvalidConfig,
                "{name} {suffix}"
            );
            assert!(
                !format!("{error:?}{}", error.detail).contains(canary),
                "{name}: the refusal quotes the value: {}",
                error.detail
            );
        }
    }
    // a secret URL field may carry a query: the whole value is sealed
    assert!(
        Webhook
            .validate(
                &cfg(&[("url", "https://hooks.example.test/x?key=abc")]),
                &policy
            )
            .is_ok()
    );
}

// ---- the vocabulary of a kind: its secret fields and its plain fields, nothing else (VEZHA-208 S7b-2 QA, F-1) ----

#[test]
fn the_plain_fields_of_every_kind_are_pinned_and_never_overlap_the_secret_ones() {
    let clock = Arc::new(ManualClock::at_unix(NOW));
    let client = Arc::new(crate::client::HttpClient::new(HttpPolicy::strict()));
    let channels = all_channels_at(client, clock, &Endpoints::production());
    let expected: &[(&str, &[&str])] = &[
        ("webhook", &["body_template"]),
        ("slack", &[]),
        ("teams", &[]),
        ("discord", &["username"]),
        ("mattermost", &["channel", "username"]),
        ("rocketchat", &["alias"]),
        ("matrix", &["homeserver", "room_id"]),
        ("ntfy", &["server"]),
        ("pushover", &["device", "sound"]),
        ("gotify", &["server"]),
        ("pushbullet", &["device_iden", "channel_tag", "email"]),
        ("pagerduty", &["source"]),
        ("opsgenie", &["region"]),
        ("twilio", &["from"]),
    ];
    assert_eq!(expected.len(), channels.len());
    for (kind, plain) in expected {
        let channel = channels
            .iter()
            .find(|c| c.kind() == *kind)
            .expect("the channel");
        assert_eq!(channel.plain_fields(), *plain, "{kind}");
        for name in channel.plain_fields() {
            assert!(
                !channel.secret_fields().contains(name),
                "{kind}: `{name}` is both secret and plain"
            );
            assert!(
                !name.is_empty() && name.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{kind}: `{name}` is a plain word"
            );
        }
    }
}

/// The field names a channel's source file reads: the quoted names after `config, ` (the accessors `text`, `token`, `url`, `one_of`,
/// `word`, ...) and `config.get(`, and the quoted names of its `TARGETS` constant (Pushbullet's list that a loop reads).
fn field_names_read_by(source: &str) -> std::collections::BTreeSet<String> {
    let mut names = std::collections::BTreeSet::new();
    for opener in ["config, \"", "config.get(\""] {
        let mut rest = source;
        while let Some(at) = rest.find(opener) {
            rest = &rest[at + opener.len()..];
            if let Some(end) = rest.find('"') {
                names.insert(rest[..end].to_string());
            }
        }
    }
    for line in source.lines().filter(|l| l.contains("const TARGETS")) {
        for (i, part) in line.split('"').enumerate() {
            if i % 2 == 1 {
                names.insert(part.to_string());
            }
        }
    }
    names
}

#[test]
fn every_field_name_a_channel_file_reads_is_declared_and_every_declared_name_is_read() {
    let clock = Arc::new(ManualClock::at_unix(NOW));
    let client = Arc::new(crate::client::HttpClient::new(HttpPolicy::strict()));
    let channels = all_channels_at(client, clock, &Endpoints::production());
    let sources: &[(&str, &str)] = &[
        ("webhook", include_str!("webhook.rs")),
        ("slack", include_str!("slack.rs")),
        ("teams", include_str!("msteams.rs")),
        ("discord", include_str!("discord.rs")),
        ("mattermost", include_str!("mattermost.rs")),
        ("rocketchat", include_str!("rocketchat.rs")),
        ("matrix", include_str!("matrix.rs")),
        ("ntfy", include_str!("ntfy.rs")),
        ("pushover", include_str!("pushover.rs")),
        ("gotify", include_str!("gotify.rs")),
        ("pushbullet", include_str!("pushbullet.rs")),
        ("pagerduty", include_str!("pagerduty.rs")),
        ("opsgenie", include_str!("opsgenie.rs")),
        ("twilio", include_str!("twilio.rs")),
    ];
    assert_eq!(sources.len(), channels.len());
    for (kind, source) in sources {
        let channel = channels
            .iter()
            .find(|c| c.kind() == *kind)
            .expect("the channel");
        let declared: std::collections::BTreeSet<String> = channel
            .secret_fields()
            .iter()
            .chain(channel.plain_fields())
            .map(|n| (*n).to_string())
            .collect();
        let read = field_names_read_by(source);
        assert!(!read.is_empty(), "{kind}: the scan found no field");
        assert_eq!(
            read, declared,
            "{kind}: the fields its file reads and the fields it declares (secret and plain) differ"
        );
    }
}

/// The `defaultValue` a kind declares for a plain field in the catalog (VEZHA-208 S7d-1 QA, F-7).
fn declared_default<S: Spec>(spec: &S, field: &str) -> String {
    spec.describe()
        .fields
        .iter()
        .find(|f| f.name == field)
        .and_then(|f| f.default_value)
        .unwrap_or_else(|| panic!("`{field}` declares no default"))
        .to_string()
}

/// QA (S7d-1, F-7): the catalog's `defaultValue` of a plain field is what the server USES when the field is left out. The first round
/// proved only that each default is a value the validation takes (`vezha` and `Vezha` both are: a plant that changed the catalog's PagerDuty
/// default survived), while the page shows the default as what a blank field means. A field left out and the same field set to its declared
/// default build the SAME request, and the request holds the default where the field goes. The kinds with a default are exactly three; a
/// fourth must be added here.
#[test]
fn a_plain_field_left_out_builds_the_request_the_catalog_declares_as_its_default() {
    let message = sample_message(Severity::Critical);
    // the kinds that declare a default, from the registry: no other
    let clock = Arc::new(ManualClock::at_unix(NOW));
    let client = Arc::new(crate::client::HttpClient::new(HttpPolicy::strict()));
    let mut with_default: Vec<(String, String)> =
        all_channels_at(client, clock, &Endpoints::production())
            .iter()
            .flat_map(|c| {
                c.spec()
                    .fields
                    .iter()
                    .filter(|f| f.default_value.is_some())
                    .map(|f| (c.kind().to_string(), f.name.to_string()))
                    .collect::<Vec<_>>()
            })
            .collect();
    with_default.sort();
    assert_eq!(
        with_default,
        [
            ("ntfy".to_string(), "server".to_string()),
            ("opsgenie".to_string(), "region".to_string()),
            ("pagerduty".to_string(), "source".to_string()),
        ],
        "a kind that declares a default must be added to this test"
    );

    // PagerDuty: the `source` of the event
    let left_out = cfg(&[("routing_key", KEY32)]);
    let default = declared_default(&pd(), "source");
    let set = cfg(&[("routing_key", KEY32), ("source", &default)]);
    let request = build(&pd(), &left_out, &message);
    assert_eq!(request, build(&pd(), &set, &message), "pagerduty source");
    assert_eq!(json_of(&request)["payload"]["source"], default.as_str());

    // Opsgenie: the `region` picks the host
    let key = "11111111-2222-3333-4444-555555555555";
    let default = declared_default(&og(), "region");
    let request = build(&og(), &cfg(&[("api_key", key)]), &message);
    assert_eq!(
        request,
        build(
            &og(),
            &cfg(&[("api_key", key), ("region", &default)]),
            &message
        ),
        "opsgenie region"
    );
    assert_eq!(request.url.as_str(), "https://api.opsgenie.com/v2/alerts");
    let other = if default == "us" { "eu" } else { "us" };
    assert_ne!(
        request.url,
        build(
            &og(),
            &cfg(&[("api_key", key), ("region", other)]),
            &message
        )
        .url,
        "the other region is another host"
    );

    // ntfy: the `server` is the base of the URL
    let default = declared_default(&Ntfy, "server");
    let request = build(&Ntfy, &cfg(&[("topic", "t1")]), &message);
    assert_eq!(
        request,
        build(
            &Ntfy,
            &cfg(&[("topic", "t1"), ("server", &default)]),
            &message
        ),
        "ntfy server"
    );
    assert!(
        default.starts_with("https://") && request.url.as_str().starts_with(&default),
        "the URL {} starts with the declared default {default}",
        request.url
    );
}
