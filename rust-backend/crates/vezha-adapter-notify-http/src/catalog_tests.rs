//! The catalog the fourteen channels give of themselves (VEZHA-208 S7d-1, `NotificationChannel::spec`), proved against what they do:
//!
//! * the fields a spec names are exactly the secret and the plain fields the kind declares (no more, no fewer, no field in both lists), the
//!   labels and the documentation links are the ones pinned here and the link of a kind is the first page its own file cites;
//! * EVERY HINT is checked against `validate_config`, the oracle: a field declared required is refused when it is absent and an optional one
//!   is not; a value of the declared maximum length passes and one more fails, the minimum likewise; visible-ASCII, https, host, path,
//!   no-query, options, the group rule and every shape (a pattern) accept what the validation accepts and refuse what it refuses;
//! * no secret field has a default, and a placeholder of a secret field is a bare format prefix, never a value that could work.
//!
//! A hint that the validation does not honour, or a rule the validation has that no hint states where it is data, fails here.

use std::collections::BTreeSet;
use std::sync::Arc;

use vezha_application::testing::ManualClock;
use vezha_application::{
    ChannelConfig, ChannelRegistry, FieldInput, FieldSpec, KindSpec, NotificationChannel,
};

use crate::channels::{Endpoints, all_channels_at};
use crate::client::HttpClient;
use crate::ssrf::HttpPolicy;

const NOW: i64 = 1_798_761_600;

fn channels() -> Vec<Arc<dyn NotificationChannel>> {
    let clock = Arc::new(ManualClock::at_unix(NOW));
    let client = Arc::new(HttpClient::new(HttpPolicy::strict()));
    all_channels_at(client, clock, &Endpoints::production())
}

fn cfg(pairs: &[(&str, &str)]) -> ChannelConfig {
    pairs
        .iter()
        .fold(ChannelConfig::new(), |c, (k, v)| c.with(k, v))
}

/// A config that is valid for each kind (the oracle's base: every hint is tried by changing ONE field of it).
fn base(kind: &str) -> Vec<(&'static str, String)> {
    let sid = format!("AC{}", "0123456789abcdef".repeat(2));
    let pairs: Vec<(&'static str, &str)> = match kind {
        "webhook" => vec![("url", "https://hooks.example.test/x")],
        "slack" => vec![("url", "https://hooks.slack.com/services/T000/B000/XXXXXXXX")],
        "teams" => vec![("url", "https://example.webhook.office.com/webhookb2/x")],
        "discord" => vec![("url", "https://discord.com/api/webhooks/1/x")],
        "mattermost" => vec![("url", "https://chat.example.test/hooks/x")],
        "rocketchat" => vec![("url", "https://chat.example.test/hooks/x/y")],
        "matrix" => vec![
            ("homeserver", "https://matrix.example.test"),
            ("room_id", "!abc:example.org"),
            ("access_token", "abcdefgh12345678"),
        ],
        "ntfy" => vec![("topic", "alerts_1")],
        "pushover" => vec![
            ("app_token", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ("user_key", "uuuuuuuuuuuuuuuuuuuuuuuuuuuuuu"),
        ],
        "gotify" => vec![
            ("server", "https://gotify.example.test"),
            ("app_token", "abcdefgh12345678"),
        ],
        "pushbullet" => vec![("access_token", "abcdefgh12345678")],
        "pagerduty" => vec![("routing_key", "rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr")],
        "opsgenie" => vec![("api_key", "abcdefgh12345678")],
        "twilio" => vec![
            ("auth_token", "abcdefgh12345678"),
            ("from", "+15005550006"),
            ("to", "+15005550007"),
        ],
        other => panic!("a kind this test does not know: {other}"),
    };
    let mut out: Vec<(&'static str, String)> =
        pairs.into_iter().map(|(k, v)| (k, v.to_string())).collect();
    if kind == "twilio" {
        out.push(("account_sid", sid));
    }
    out
}

fn config_of(base: &[(&'static str, String)], set: &[(&str, Option<String>)]) -> ChannelConfig {
    let mut map: Vec<(String, String)> = base
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    for (name, value) in set {
        map.retain(|(k, _)| k != name);
        if let Some(value) = value {
            map.push((name.to_string(), value.clone()));
        }
    }
    map.iter()
        .fold(ChannelConfig::new(), |c, (k, v)| c.with(k, v))
}

fn ok(
    channel: &dyn NotificationChannel,
    base: &[(&'static str, String)],
    set: &[(&str, Option<String>)],
) -> bool {
    channel.validate_config(&config_of(base, set)).is_ok()
}

fn find<'a>(
    channels: &'a [Arc<dyn NotificationChannel>],
    kind: &str,
) -> &'a dyn NotificationChannel {
    channels
        .iter()
        .find(|c| c.kind() == kind)
        .expect("a channel")
        .as_ref()
}

// ---- a value of a given length that is otherwise valid ----

/// `base_value` grown with `a`s to `len` characters, in the way the field takes them: a URL grows in its path, a webhook template is a JSON
/// document whose text grows, anything else is `a`s.
fn of_length(kind: &str, field: &FieldSpec, base_value: &str, len: usize) -> String {
    if field.input == FieldInput::Textarea {
        // `{"t":"` + a's + `"}`: the template must render JSON
        assert!(len >= 8);
        return format!("{{\"t\":\"{}\"}}", "a".repeat(len - 8));
    }
    if field.https || field.input == FieldInput::Url {
        let mut url = base_value.to_string();
        while url.chars().count() < len {
            url.push('a');
        }
        return url;
    }
    let _ = kind;
    "a".repeat(len)
}

// ---- the names, the labels, the links ----

#[test]
fn the_fields_of_a_spec_are_exactly_the_declared_secret_and_plain_fields() {
    for channel in channels() {
        let kind = channel.kind();
        let spec = channel.spec();
        assert_eq!(spec.kind, kind);
        let named: Vec<&str> = spec.fields.iter().map(|f| f.name).collect();
        let unique: BTreeSet<&str> = named.iter().copied().collect();
        assert_eq!(named.len(), unique.len(), "{kind}: a field is named twice");
        let declared: BTreeSet<&str> = channel
            .secret_fields()
            .iter()
            .chain(channel.plain_fields())
            .copied()
            .collect();
        assert_eq!(
            unique, declared,
            "{kind}: the spec names the fields the kind declares, no more and no fewer"
        );
        let secret: BTreeSet<&str> = spec.secret_names().into_iter().collect();
        let plain: BTreeSet<&str> = spec.plain_names().into_iter().collect();
        assert_eq!(
            secret,
            channel
                .secret_fields()
                .iter()
                .copied()
                .collect::<BTreeSet<_>>(),
            "{kind}: the secret fields of the spec are the secret fields of the kind"
        );
        assert_eq!(
            plain,
            channel
                .plain_fields()
                .iter()
                .copied()
                .collect::<BTreeSet<_>>(),
            "{kind}: the plain fields of the spec are the plain fields of the kind"
        );
        assert!(secret.is_disjoint(&plain));
    }
}

#[test]
fn the_registry_gives_the_specs_in_registration_order() {
    let all = channels();
    let kinds: Vec<&'static str> = all.iter().map(|c| c.kind()).collect();
    let registry = ChannelRegistry::new(all).expect("a registry");
    let specs = registry.specs();
    assert_eq!(specs.iter().map(|s| s.kind).collect::<Vec<_>>(), kinds);
    assert_eq!(kinds.len(), 14);
}

#[test]
fn the_labels_the_incident_flags_and_the_group_rule_are_pinned() {
    let expected: &[(&str, &str, bool, &[&str])] = &[
        ("webhook", "Webhook", false, &[]),
        ("slack", "Slack", false, &[]),
        ("teams", "Microsoft Teams", false, &[]),
        ("discord", "Discord", false, &[]),
        ("mattermost", "Mattermost", false, &[]),
        ("rocketchat", "Rocket.Chat", false, &[]),
        ("matrix", "Matrix", false, &[]),
        ("ntfy", "ntfy", false, &[]),
        ("pushover", "Pushover", false, &[]),
        ("gotify", "Gotify", false, &[]),
        (
            "pushbullet",
            "Pushbullet",
            false,
            &["device_iden", "channel_tag", "email"],
        ),
        ("pagerduty", "PagerDuty", true, &[]),
        ("opsgenie", "Opsgenie", true, &[]),
        ("twilio", "Twilio SMS", false, &[]),
    ];
    let all = channels();
    assert_eq!(all.len(), expected.len());
    for (kind, label, incident, group) in expected {
        let spec = find(&all, kind).spec();
        assert_eq!(spec.label, *label, "{kind}");
        assert_eq!(spec.raises_incident, *incident, "{kind}");
        assert_eq!(spec.at_most_one_of, group.to_vec(), "{kind}");
    }
}

/// The first `https://` page a file cites in its header comment (up to the first `)`, `,`, space, `"` or backtick).
fn first_cited_page(source: &str) -> Option<String> {
    for line in source.lines().take_while(|l| l.starts_with("//!")) {
        if let Some(at) = line.find("https://") {
            let rest = &line[at..];
            let end = rest.find([')', ',', ' ', '"', '`']).unwrap_or(rest.len());
            return Some(rest[..end].to_string());
        }
    }
    None
}

#[test]
fn the_documentation_link_of_a_kind_is_the_first_page_its_own_file_cites() {
    let sources: &[(&str, &str)] = &[
        ("webhook", include_str!("channels/webhook.rs")),
        ("slack", include_str!("channels/slack.rs")),
        ("teams", include_str!("channels/msteams.rs")),
        ("discord", include_str!("channels/discord.rs")),
        ("mattermost", include_str!("channels/mattermost.rs")),
        ("rocketchat", include_str!("channels/rocketchat.rs")),
        ("matrix", include_str!("channels/matrix.rs")),
        ("ntfy", include_str!("channels/ntfy.rs")),
        ("pushover", include_str!("channels/pushover.rs")),
        ("gotify", include_str!("channels/gotify.rs")),
        ("pushbullet", include_str!("channels/pushbullet.rs")),
        ("pagerduty", include_str!("channels/pagerduty.rs")),
        ("opsgenie", include_str!("channels/opsgenie.rs")),
        ("twilio", include_str!("channels/twilio.rs")),
    ];
    let all = channels();
    assert_eq!(sources.len(), all.len());
    for (kind, source) in sources {
        let spec = find(&all, kind).spec();
        let cited = first_cited_page(source);
        assert_eq!(
            spec.docs_url.map(str::to_string),
            cited,
            "{kind}: the link is the first page the file cites (a kind whose file cites none has none)"
        );
        if let Some(url) = spec.docs_url {
            assert!(url.starts_with("https://") && !url.contains(char::is_whitespace));
        }
    }
    // the generic webhook is the one kind that has no public documentation to point at
    assert_eq!(find(&all, "webhook").spec().docs_url, None);
}

#[test]
fn no_secret_field_has_a_default_and_a_secret_placeholder_is_a_bare_prefix() {
    for channel in channels() {
        let kind = channel.kind();
        for field in channel.spec().fields {
            if field.secret {
                assert_eq!(
                    field.default_value, None,
                    "{kind}.{}: a secret field never shows a default",
                    field.name
                );
                if let Some(placeholder) = field.placeholder {
                    assert!(
                        placeholder.ends_with('/') || placeholder.ends_with("://"),
                        "{kind}.{}: the placeholder of a secret is a bare URL prefix, not a value: {placeholder}",
                        field.name
                    );
                    assert!(placeholder.len() <= 48, "{kind}.{}", field.name);
                }
                assert_eq!(
                    field.input,
                    FieldInput::Password,
                    "{kind}.{}: a secret is entered masked",
                    field.name
                );
            }
        }
    }
}

// ---- every hint against the validation ----

#[test]
fn the_base_config_of_every_kind_is_valid_and_has_only_declared_fields() {
    let all = channels();
    for channel in &all {
        let kind = channel.kind();
        let b = base(kind);
        let spec = channel.spec();
        for (name, _) in &b {
            assert!(spec.fields.iter().any(|f| f.name == *name), "{kind}.{name}");
        }
        assert!(ok(channel.as_ref(), &b, &[]), "{kind}: the base is valid");
        // the base holds every required field, and only required ones: a hint that says required means the base needs it
        let required: BTreeSet<&str> = spec
            .fields
            .iter()
            .filter(|f| f.required)
            .map(|f| f.name)
            .collect();
        let present: BTreeSet<&str> = b.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            required, present,
            "{kind}: the base is exactly the required fields"
        );
    }
}

#[test]
fn required_means_the_validation_refuses_the_config_without_the_field_and_optional_means_it_does_not()
 {
    for channel in channels() {
        let kind = channel.kind();
        let b = base(kind);
        for field in channel.spec().fields {
            // the field absent, from a config that has every required field
            let with = b.iter().any(|(k, _)| *k == field.name);
            let sample = b
                .iter()
                .find(|(k, _)| *k == field.name)
                .map(|(_, v)| v.clone());
            if field.required {
                assert!(with, "{kind}.{}: required, so in the base", field.name);
                let without = config_of(&b, &[(field.name, None)]);
                let error = channel.validate_config(&without).expect_err(&format!(
                    "{kind}.{}: required, but a config without it passes",
                    field.name
                ));
                assert!(
                    error.detail.contains(field.name),
                    "{kind}.{}: the refusal names the field: {}",
                    field.name,
                    error.detail
                );
                // blank is absent
                assert!(
                    !ok(
                        channel.as_ref(),
                        &b,
                        &[(field.name, Some("   ".to_string()))]
                    ),
                    "{kind}.{}: a blank value is no value",
                    field.name
                );
                assert!(sample.is_some());
            } else {
                // optional: a config without it passes (the base has none of the optional fields)
                assert!(!with, "{kind}.{}: optional, so not in the base", field.name);
                assert!(
                    ok(channel.as_ref(), &b, &[]),
                    "{kind}.{}: optional, the config without it passes",
                    field.name
                );
                assert!(
                    ok(channel.as_ref(), &b, &[(field.name, Some(String::new()))]) || field.secret,
                    "{kind}.{}: an empty optional value is no value",
                    field.name
                );
            }
        }
    }
}

#[test]
fn the_declared_lengths_are_the_lengths_the_validation_enforces() {
    let mut checked = 0;
    for channel in channels() {
        let kind = channel.kind();
        let b = base(kind);
        for field in channel.spec().fields {
            // a shape that fixes the length itself is proved by its samples below
            if field.pattern.is_some() {
                continue;
            }
            let anchor = b
                .iter()
                .find(|(k, _)| *k == field.name)
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| match kind {
                    "webhook" | "slack" | "teams" | "discord" | "mattermost" | "rocketchat" => {
                        b[0].1.clone()
                    }
                    _ => "https://x.example.test".to_string(),
                });
            if let Some(max) = field.max_length {
                let max = max as usize;
                let at = of_length(kind, &field, &anchor, max);
                let over = of_length(kind, &field, &anchor, max + 1);
                assert_eq!(at.chars().count(), max, "{kind}.{}", field.name);
                assert!(
                    ok(channel.as_ref(), &b, &[(field.name, Some(at))]),
                    "{kind}.{}: {max} characters are declared the most, and are refused",
                    field.name
                );
                assert!(
                    !ok(channel.as_ref(), &b, &[(field.name, Some(over))]),
                    "{kind}.{}: one character past the declared {max} is accepted",
                    field.name
                );
                checked += 1;
            }
            if let Some(min) = field.min_length {
                let min = min as usize;
                let at = of_length(kind, &field, &anchor, min);
                let under = of_length(kind, &field, &anchor, min - 1);
                assert!(
                    ok(channel.as_ref(), &b, &[(field.name, Some(at))]),
                    "{kind}.{}: the declared minimum of {min} is refused",
                    field.name
                );
                assert!(
                    !ok(channel.as_ref(), &b, &[(field.name, Some(under))]),
                    "{kind}.{}: one character under the declared {min} is accepted",
                    field.name
                );
                checked += 1;
            }
        }
    }
    assert!(
        checked >= 30,
        "the loop looked at {checked} declared lengths"
    );
}

#[test]
fn visible_ascii_means_a_space_or_an_accent_is_refused() {
    let mut checked = 0;
    for channel in channels() {
        let kind = channel.kind();
        let b = base(kind);
        for field in channel.spec().fields.iter().filter(|f| f.visible_ascii) {
            let good = "abcdefgh12345678".to_string();
            assert!(
                ok(channel.as_ref(), &b, &[(field.name, Some(good.clone()))]),
                "{kind}.{}",
                field.name
            );
            for bad in [
                "abcdefgh 2345678",
                "abcdefgh\u{e9}2345678",
                "abcdefgh\u{1f600}345678",
                "abcdefgh\t2345678",
            ] {
                assert!(
                    !ok(channel.as_ref(), &b, &[(field.name, Some(bad.to_string()))]),
                    "{kind}.{}: visible ASCII only, and `{bad:?}` is accepted",
                    field.name
                );
            }
            checked += 1;
        }
    }
    assert!(checked >= 8, "{checked}");
}

#[test]
fn an_https_field_refuses_http_and_credentials_and_the_hosts_and_the_path_are_the_declared_ones() {
    let mut https_fields = 0;
    let mut host_fields = 0;
    for channel in channels() {
        let kind = channel.kind();
        let b = base(kind);
        for field in channel.spec().fields.iter().filter(|f| f.https) {
            https_fields += 1;
            let value = b
                .iter()
                .find(|(k, _)| *k == field.name)
                .map(|(_, v)| v.clone());
            let value = value.unwrap_or_else(|| "https://x.example.test".to_string());
            let http = value.replacen("https://", "http://", 1);
            assert!(
                !ok(channel.as_ref(), &b, &[(field.name, Some(http))]),
                "{kind}.{}: an https field takes http",
                field.name
            );
            let credentials = value.replacen("https://", "https://user:pw@", 1);
            assert!(
                !ok(channel.as_ref(), &b, &[(field.name, Some(credentials))]),
                "{kind}.{}: a URL with credentials is accepted",
                field.name
            );
            assert!(!ok(
                channel.as_ref(),
                &b,
                &[(field.name, Some("not a url".to_string()))]
            ));
            // a private address is not a destination (the address rules, stated by the field being an address)
            assert!(field.address);
            assert!(!ok(
                channel.as_ref(),
                &b,
                &[(field.name, Some("https://127.0.0.1/hooks/x".to_string()))]
            ));
            if !field.hosts.is_empty() {
                host_fields += 1;
                let prefix = field.path_prefix.expect("hosts come with a path prefix");
                for host in field.hosts {
                    let good = format!("https://{host}{prefix}T0/B0/x");
                    assert!(
                        ok(channel.as_ref(), &b, &[(field.name, Some(good))]),
                        "{kind}.{}: a declared host `{host}` is refused",
                        field.name
                    );
                }
                // the declared hosts are EXACTLY the ones the validation takes, of every host either kind names
                for candidate in [
                    "hooks.slack.com",
                    "hooks.slack-gov.com",
                    "discord.com",
                    "discordapp.com",
                    "ptb.discord.com",
                    "canary.discord.com",
                    "hooks.slack.org",
                    "discord.gg",
                ] {
                    let url = format!("https://{candidate}{prefix}T0/B0/x");
                    assert_eq!(
                        ok(channel.as_ref(), &b, &[(field.name, Some(url))]),
                        field.hosts.contains(&candidate),
                        "{kind}.{}: `{candidate}` is declared or accepted, not both",
                        field.name
                    );
                }
                let other_host = format!("https://other.example.test{prefix}T0/B0/x");
                assert!(
                    !ok(channel.as_ref(), &b, &[(field.name, Some(other_host))]),
                    "{kind}.{}: a host that is not declared is accepted",
                    field.name
                );
                let other_path = format!("https://{}/elsewhere/x", field.hosts[0]);
                assert!(
                    !ok(channel.as_ref(), &b, &[(field.name, Some(other_path))]),
                    "{kind}.{}: a path that does not start with `{prefix}` is accepted",
                    field.name
                );
                let sub = format!("https://evil.{}{prefix}x", field.hosts[0]);
                assert!(
                    !ok(channel.as_ref(), &b, &[(field.name, Some(sub))]),
                    "{kind}.{}: a sub-domain of a declared host is accepted",
                    field.name
                );
            }
        }
    }
    assert_eq!(
        https_fields, 9,
        "the six webhook URLs and the three plain addresses"
    );
    assert_eq!(host_fields, 2, "slack and discord pin their hosts");
}

#[test]
fn no_query_or_fragment_is_exactly_what_the_plain_address_fields_refuse() {
    let mut with_rule = BTreeSet::new();
    for channel in channels() {
        let kind = channel.kind();
        let b = base(kind);
        for field in channel.spec().fields.iter().filter(|f| f.https) {
            let value = b
                .iter()
                .find(|(k, _)| *k == field.name)
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| "https://x.example.test".to_string());
            let with_query = format!("{value}?token=abc");
            let with_fragment = format!("{value}#frag");
            let query_ok = ok(channel.as_ref(), &b, &[(field.name, Some(with_query))]);
            let fragment_ok = ok(channel.as_ref(), &b, &[(field.name, Some(with_fragment))]);
            if field.no_query_fragment {
                with_rule.insert(format!("{kind}.{}", field.name));
                assert!(
                    !query_ok && !fragment_ok,
                    "{kind}.{}: declared without query and fragment, but one is accepted",
                    field.name
                );
                assert!(
                    !field.secret,
                    "{kind}.{}: only a plain field is shown back",
                    field.name
                );
            } else {
                assert!(
                    query_ok && fragment_ok,
                    "{kind}.{}: no such rule declared, but the validation refuses a query or a fragment",
                    field.name
                );
            }
        }
    }
    assert_eq!(
        with_rule.into_iter().collect::<Vec<_>>(),
        ["gotify.server", "matrix.homeserver", "ntfy.server"],
        "the plain address fields (stored unsealed, shown back)"
    );
}

#[test]
fn options_and_defaults_are_what_the_validation_takes() {
    let mut selects = 0;
    let mut defaults = 0;
    for channel in channels() {
        let kind = channel.kind();
        let b = base(kind);
        for field in channel.spec().fields {
            if !field.options.is_empty() {
                selects += 1;
                assert_eq!(field.input, FieldInput::Select);
                for option in field.options {
                    assert!(
                        ok(
                            channel.as_ref(),
                            &b,
                            &[(field.name, Some(option.to_string()))]
                        ),
                        "{kind}.{}: the option `{option}` is refused",
                        field.name
                    );
                }
                // the options are exactly the words the validation takes, of every word a region could be
                for candidate in ["us", "eu", "ap", "uk", "global"] {
                    assert_eq!(
                        ok(
                            channel.as_ref(),
                            &b,
                            &[(field.name, Some(candidate.to_string()))]
                        ),
                        field.options.contains(&candidate),
                        "{kind}.{}: `{candidate}` is an option or accepted, not both",
                        field.name
                    );
                }
                for bad in ["xx", "US", "u", "us-east"] {
                    assert!(
                        !ok(channel.as_ref(), &b, &[(field.name, Some(bad.to_string()))]),
                        "{kind}.{}: `{bad}` is not an option and is accepted",
                        field.name
                    );
                }
            } else {
                assert_ne!(field.input, FieldInput::Select, "{kind}.{}", field.name);
            }
            if let Some(default) = field.default_value {
                defaults += 1;
                assert!(!field.secret);
                // absent is valid (the default is used) and the default itself, given, is valid
                assert!(
                    ok(channel.as_ref(), &b, &[(field.name, None)]),
                    "{kind}.{}",
                    field.name
                );
                assert!(
                    ok(
                        channel.as_ref(),
                        &b,
                        &[(field.name, Some(default.to_string()))]
                    ),
                    "{kind}.{}: the default `{default}` is refused when given",
                    field.name
                );
                if !field.options.is_empty() {
                    assert!(field.options.contains(&default));
                }
            }
        }
    }
    assert_eq!(
        (selects, defaults),
        (1, 3),
        "opsgenie region; ntfy server, pagerduty source, opsgenie region"
    );
}

#[test]
fn at_most_one_of_is_the_group_rule_the_validation_has() {
    let all = channels();
    let channel = find(&all, "pushbullet");
    let spec = channel.spec();
    let b = base("pushbullet");
    let group = &spec.at_most_one_of;
    assert_eq!(group.len(), 3);
    for name in group {
        assert!(
            spec.fields.iter().any(|f| f.name == *name && !f.secret),
            "{name}"
        );
        assert!(
            ok(channel, &b, &[(name, Some("x".to_string()))]),
            "one of the group passes: {name}"
        );
    }
    for (i, one) in group.iter().enumerate() {
        for other in &group[i + 1..] {
            assert!(
                !ok(
                    channel,
                    &b,
                    &[(one, Some("x".to_string())), (other, Some("y".to_string()))]
                ),
                "two of the group ({one}, {other}) are accepted"
            );
        }
    }
    assert!(ok(channel, &b, &[]), "none of the group passes");
    // no other kind has a group rule, and no other kind refuses two plain fields for being two
    for other in all.iter().filter(|c| c.kind() != "pushbullet") {
        assert!(other.spec().at_most_one_of.is_empty(), "{}", other.kind());
    }
}

// ---- shapes (patterns), with a small matcher of the subset the catalog uses ----

#[derive(Clone, Debug)]
enum Atom {
    Char(char),
    Class(bool, Vec<ClassItem>),
    Group(Vec<Vec<Piece>>),
}

#[derive(Clone, Debug)]
enum ClassItem {
    One(char),
    Range(char, char),
    Space,
}

#[derive(Clone, Debug)]
struct Piece {
    atom: Atom,
    min: usize,
    max: Option<usize>,
}

struct Parser<'a> {
    chars: Vec<char>,
    at: usize,
    _source: &'a str,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek();
        self.at += 1;
        c
    }

    fn alternatives(&mut self) -> Vec<Vec<Piece>> {
        let mut alternatives = vec![Vec::new()];
        while let Some(c) = self.peek() {
            match c {
                ')' => break,
                '|' => {
                    self.bump();
                    alternatives.push(Vec::new());
                }
                _ => {
                    let atom = self.atom();
                    let (min, max) = self.quantifier();
                    alternatives
                        .last_mut()
                        .unwrap()
                        .push(Piece { atom, min, max });
                }
            }
        }
        alternatives
    }

    fn escaped(&mut self) -> ClassItem {
        match self.bump().expect("a character after a backslash") {
            's' => ClassItem::Space,
            c => ClassItem::One(c),
        }
    }

    fn atom(&mut self) -> Atom {
        match self.bump().expect("an atom") {
            '(' => {
                let inner = self.alternatives();
                assert_eq!(self.bump(), Some(')'), "a closing parenthesis");
                Atom::Group(inner)
            }
            '[' => {
                let negated = self.peek() == Some('^');
                if negated {
                    self.bump();
                }
                let mut items = Vec::new();
                loop {
                    let c = self.bump().expect("a closing bracket");
                    if c == ']' {
                        break;
                    }
                    let item = if c == '\\' {
                        self.escaped()
                    } else {
                        ClassItem::One(c)
                    };
                    // a range `a-z`: a dash between two characters
                    if let ClassItem::One(from) = item
                        && self.peek() == Some('-')
                        && self.chars.get(self.at + 1).is_some_and(|n| *n != ']')
                    {
                        self.bump();
                        let to = self.bump().unwrap();
                        items.push(ClassItem::Range(from, to));
                    } else {
                        items.push(item);
                    }
                }
                Atom::Class(negated, items)
            }
            '\\' => match self.escaped() {
                ClassItem::One(c) => Atom::Char(c),
                ClassItem::Space => Atom::Class(false, vec![ClassItem::Space]),
                ClassItem::Range(..) => unreachable!(),
            },
            c => Atom::Char(c),
        }
    }

    fn quantifier(&mut self) -> (usize, Option<usize>) {
        match self.peek() {
            Some('*') => {
                self.bump();
                (0, None)
            }
            Some('+') => {
                self.bump();
                (1, None)
            }
            Some('?') => {
                self.bump();
                (0, Some(1))
            }
            Some('{') => {
                self.bump();
                let mut text = String::new();
                while let Some(c) = self.bump() {
                    if c == '}' {
                        break;
                    }
                    text.push(c);
                }
                match text.split_once(',') {
                    Some((lo, hi)) => (lo.parse().unwrap(), Some(hi.parse().unwrap())),
                    None => (text.parse().unwrap(), Some(text.parse().unwrap())),
                }
            }
            _ => (1, Some(1)),
        }
    }
}

fn class_has(negated: bool, items: &[ClassItem], c: char) -> bool {
    let hit = items.iter().any(|item| match item {
        ClassItem::One(x) => *x == c,
        ClassItem::Range(a, b) => (*a..=*b).contains(&c),
        ClassItem::Space => c.is_whitespace(),
    });
    hit != negated
}

fn one(atom: &Atom, input: &[char], at: usize) -> BTreeSet<usize> {
    let mut out = BTreeSet::new();
    match atom {
        Atom::Char(c) => {
            if input.get(at) == Some(c) {
                out.insert(at + 1);
            }
        }
        Atom::Class(negated, items) => {
            if input
                .get(at)
                .is_some_and(|c| class_has(*negated, items, *c))
            {
                out.insert(at + 1);
            }
        }
        Atom::Group(alternatives) => {
            for alternative in alternatives {
                out.extend(run(alternative, input, at));
            }
        }
    }
    out
}

fn run(pieces: &[Piece], input: &[char], start: usize) -> BTreeSet<usize> {
    let mut positions: BTreeSet<usize> = BTreeSet::from([start]);
    for piece in pieces {
        let mut result = BTreeSet::new();
        let mut reachable = positions.clone();
        if piece.min == 0 {
            result.extend(reachable.iter().copied());
        }
        let cap = piece.max.unwrap_or(input.len() + 1);
        for count in 1..=cap {
            let mut next = BTreeSet::new();
            for at in &reachable {
                next.extend(one(&piece.atom, input, *at));
            }
            if next.is_empty() {
                break;
            }
            if count >= piece.min {
                result.extend(next.iter().copied());
            }
            reachable = next;
        }
        positions = result;
        if positions.is_empty() {
            break;
        }
    }
    positions
}

/// Whether `input` matches the anchored `pattern` (the subset the catalog uses: `^ $`, literals, `\x`, `\s`, classes with ranges and
/// negation, groups with `|`, and the quantifiers `* + ? {n} {n,m}`).
fn pattern_matches(pattern: &str, input: &str) -> bool {
    assert!(
        pattern.starts_with('^') && pattern.ends_with('$'),
        "a pattern is anchored: {pattern}"
    );
    let body = &pattern[1..pattern.len() - 1];
    let mut parser = Parser {
        chars: body.chars().collect(),
        at: 0,
        _source: pattern,
    };
    let alternatives = parser.alternatives();
    assert_eq!(
        parser.at,
        parser.chars.len(),
        "the whole pattern was read: {pattern}"
    );
    let chars: Vec<char> = input.chars().collect();
    alternatives
        .iter()
        .any(|alternative| run(alternative, &chars, 0).contains(&chars.len()))
}

#[test]
fn the_pattern_matcher_does_what_the_subset_says() {
    for (pattern, input, expected) in [
        ("^abc$", "abc", true),
        ("^abc$", "abcd", false),
        ("^a{2,3}$", "a", false),
        ("^a{2,3}$", "aa", true),
        ("^a{2,3}$", "aaa", true),
        ("^a{2,3}$", "aaaa", false),
        ("^[A-Za-z0-9_-]{1,4}$", "a-_9", true),
        ("^[A-Za-z0-9_-]{1,4}$", "a b", false),
        ("^[A-Za-z0-9_-]{1,4}$", "", false),
        ("^[^\\s/]*:[^\\s/]*$", "a:b:c", true),
        ("^[^\\s/]*:[^\\s/]*$", "a b:c", false),
        ("^[^\\s/]*:[^\\s/]*$", "abc", false),
        (r"^(\+[1-9][0-9]{6,14}|MG[0-9a-f]{2})$", "+1234567", true),
        (r"^(\+[1-9][0-9]{6,14}|MG[0-9a-f]{2})$", "MGab", true),
        (r"^(\+[1-9][0-9]{6,14}|MG[0-9a-f]{2})$", "+123456", false),
        (r"^(\+[1-9][0-9]{6,14}|MG[0-9a-f]{2})$", "MGag", false),
        ("^a*$", "", true),
        ("^a+$", "", false),
        ("^ab?c$", "ac", true),
        ("^ab?c$", "abbc", false),
    ] {
        assert_eq!(
            pattern_matches(pattern, input),
            expected,
            "{pattern} on {input:?}"
        );
    }
}

/// `(kind, field, matching samples, refused samples)`: for each, the matcher and the validation must agree.
fn shape_samples() -> Vec<(&'static str, &'static str, Vec<String>, Vec<String>)> {
    let s = |t: &str| t.to_string();
    vec![
        (
            "matrix",
            "room_id",
            vec![
                s("!abc:example.org"),
                s("!a:b:c"),
                s("!:"),
                s("!room_id.with-dots:matrix.org"),
                // exactly the declared 255 characters
                format!("!{}:x", "a".repeat(252)),
            ],
            vec![
                s("abc:example.org"),
                s("!abc"),
                s("!a b:c"),
                s("!a/b:c"),
                s("!a?b:c"),
                s("!a#b:c"),
                s("!a\\b:c"),
                s("!a\tb:c"),
                s("#alias:example.org"),
                format!("!{}:x", "a".repeat(253)),
                format!("!{}:x", "a".repeat(260)),
            ],
        ),
        (
            "ntfy",
            "topic",
            vec![s("alerts_1"), s("A-b_9"), "a".repeat(64), s("x")],
            vec![
                s("a b"),
                s("a.b"),
                "a".repeat(65),
                s("\u{e9}"),
                s("a/b"),
                s("a?b"),
            ],
        ),
        (
            "pushover",
            "app_token",
            vec!["a".repeat(20), "A".repeat(40), "a0".repeat(15)],
            vec![
                "a".repeat(19),
                "a".repeat(41),
                "a".repeat(19) + "-",
                "a".repeat(19) + " ",
                "a".repeat(19) + "\u{e9}",
            ],
        ),
        (
            "pushover",
            "user_key",
            vec!["u".repeat(20), "U9".repeat(20)],
            vec!["u".repeat(19), "u".repeat(41), "u".repeat(20) + "_"],
        ),
        (
            "pushover",
            "device",
            vec![s("phone"), s("my-phone_1"), s("A"), "d".repeat(100)],
            vec![s("my phone"), s("a.b"), "d".repeat(101), s("\u{e9}")],
        ),
        (
            "pushover",
            "sound",
            vec![s("pushover"), s("cosmic_x"), s("_")],
            vec![s("Cosmic"), s("a-b"), s("a1"), s("a b"), "s".repeat(101)],
        ),
        (
            "pagerduty",
            "routing_key",
            vec!["r".repeat(32), "R9".repeat(16)],
            vec![
                "r".repeat(31),
                "r".repeat(33),
                "r".repeat(31) + "-",
                "r".repeat(31) + " ",
            ],
        ),
        (
            "twilio",
            "account_sid",
            vec![
                format!("AC{}", "0123456789abcdefABCDEF0123456789"),
                format!("AC{}", "f".repeat(32)),
            ],
            vec![
                format!("AC{}", "a".repeat(31)),
                format!("AC{}", "a".repeat(33)),
                format!("AB{}", "a".repeat(32)),
                format!("AC{}", "g".repeat(32)),
                format!("SK{}", "a".repeat(32)),
                format!("ac{}", "a".repeat(32)),
            ],
        ),
        (
            "twilio",
            "from",
            vec![
                s("+15005550006"),
                format!("MG{}", "0f".repeat(16)),
                s("+1234567"),
                s("+123456789012345"),
            ],
            vec![
                s("+0123456"),
                s("+123456"),
                s("+1234567890123456"),
                s("15005550006"),
                format!("MG{}", "0f".repeat(15) + "0"),
                format!("MG{}", "0g".repeat(16)),
                s("+1 5005550006"),
            ],
        ),
        (
            "twilio",
            "to",
            vec![s("+15005550007"), s("+1234567"), s("+123456789012345")],
            vec![
                s("+0123456"),
                s("+123456"),
                s("+1234567890123456"),
                s("15005550007"),
                format!("MG{}", "0f".repeat(16)),
                // (a trailing space is trimmed by the validation, as every text field: not a refusal)
                s("+1500555 0007"),
            ],
        ),
        (
            "twilio",
            "api_key_sid",
            vec![
                format!("SK{}", "0f".repeat(16)),
                format!("SK{}", "ABCDEF".repeat(5) + "01"),
            ],
            vec![
                format!("AC{}", "0f".repeat(16)),
                format!("SK{}", "0f".repeat(15)),
                format!("SK{}", "zz".repeat(16)),
            ],
        ),
    ]
}

#[test]
fn every_pattern_agrees_with_the_validation_on_what_it_accepts_and_refuses() {
    let all = channels();
    let mut seen = BTreeSet::new();
    for (kind, field_name, good, bad) in shape_samples() {
        let channel = find(&all, kind);
        let spec = channel.spec();
        let field = spec
            .fields
            .iter()
            .find(|f| f.name == field_name)
            .expect("a field");
        let pattern = field.pattern.expect("a pattern");
        seen.insert(format!("{kind}.{field_name}"));
        let b = base(kind);
        for value in &good {
            // the pattern has the sample and so has the validation (the sample is made to also fit the declared length)
            assert!(
                value.chars().count() <= field.max_length.unwrap_or(u32::MAX) as usize,
                "{kind}.{field_name}: a sample the validation takes is longer than the declared maximum: `{value}`"
            );
            assert!(
                pattern_matches(pattern, value),
                "{kind}.{field_name}: the pattern refuses `{value}`, which the validation takes"
            );
            assert!(
                ok(channel, &b, &[(field_name, Some(value.clone()))]),
                "{kind}.{field_name}: the validation refuses `{value}`, which the pattern takes"
            );
        }
        for value in &bad {
            // a shape that leaves the length to the declared maximum (the room id) is only held to the validation past it
            let too_long = value.chars().count() > field.max_length.unwrap_or(u32::MAX) as usize;
            assert!(
                too_long || !pattern_matches(pattern, value),
                "{kind}.{field_name}: the pattern takes `{value}`, which the validation refuses"
            );
            assert!(
                !ok(channel, &b, &[(field_name, Some(value.clone()))]),
                "{kind}.{field_name}: the validation takes `{value}`, which the pattern refuses"
            );
        }
    }
    // every pattern of the catalog was proved, and none is left out
    let mut declared = BTreeSet::new();
    for channel in &all {
        for field in channel.spec().fields {
            if field.pattern.is_some() {
                declared.insert(format!("{}.{}", channel.kind(), field.name));
            }
        }
    }
    assert_eq!(
        seen, declared,
        "every pattern of the catalog has samples here"
    );
    assert_eq!(declared.len(), 11);
}

#[test]
fn the_spec_of_a_kind_that_does_not_describe_itself_is_what_a_test_double_gets() {
    // the default of the port: the names, nothing else (the real adapters are held to more above)
    let derived = KindSpec::derived("x", &["a"], &["b"]);
    assert_eq!(derived.fields.len(), 2);
    for channel in channels() {
        assert_ne!(
            channel.spec(),
            KindSpec::derived(
                channel.kind(),
                channel.secret_fields(),
                channel.plain_fields()
            ),
            "{}: an adapter overrides `spec`",
            channel.kind()
        );
    }
    let _ = cfg(&[]);
}
