//! The JSON texts of the channel tables (VEZHA-208 S7b-1): `notification_channels.config_json` (the config, flat) and
//! `notification_channels.secrets_sealed` (the sealed secrets, `{field: envelope}`), and the kind a legacy row maps to.
//!
//! The application crate has no JSON dependency (its guard allows `async-trait bytes uuid vezha-domain`), so the texts are read and
//! written here, at the adapter boundary. The reading of a LEGACY `config_json` is lenient on purpose: a row the old handlers wrote
//! (`{"email":"a@b.example"}`, `{"chat_id":-1001234567890}`, with whatever else a client sent along) must still LOAD: a text, a number
//! or a boolean becomes its text, `null` is absent, an array, an object, an invalid document or an over-long one is an EMPTY config
//! (the row is listed; its channel fails its own validation at the first send, as it did before). The cluster channels' config is
//! written by this crate, strings only.

use std::collections::BTreeMap;

use serde_json::{Map, Value};
use vezha_application::{ChannelConfig, ChannelStoreError, SecretError};

/// The longest `config_json` text read as a config (the cap of today's `channel_config.rs`).
const MAX_CONFIG_JSON_BYTES: usize = 8 * 1024;

/// The kind a legacy `type` maps to: the lowercase spelling (`Email` and `email` and `EMAIL` are `email`).
pub(crate) fn legacy_kind(channel_type: &str) -> String {
    channel_type.to_ascii_lowercase()
}

/// The JSON text of the non-secret fields of a config: an object of strings.
pub(crate) fn plain_to_json(config: &ChannelConfig) -> String {
    let map: Map<String, Value> = config
        .names()
        .map(|name| {
            (
                name.to_string(),
                Value::String(config.get(name).unwrap_or_default().to_string()),
            )
        })
        .collect();
    Value::Object(map).to_string()
}

/// A stored `config_json` as a flat config (see the module doc for what is lenient).
pub(crate) fn parse_config(text: &str) -> ChannelConfig {
    if text.len() > MAX_CONFIG_JSON_BYTES {
        return ChannelConfig::new();
    }
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(text) else {
        return ChannelConfig::new();
    };
    let mut config = ChannelConfig::new();
    for (name, value) in map {
        let text = match value {
            Value::String(s) => s,
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Null | Value::Array(_) | Value::Object(_) => continue,
        };
        config = config.with(&name, &text);
    }
    config
}

/// The JSON text of the sealed secrets: an object of strings.
pub(crate) fn sealed_to_json(sealed: &BTreeMap<String, String>) -> String {
    let map: Map<String, Value> = sealed
        .iter()
        .map(|(name, envelope)| (name.clone(), Value::String(envelope.clone())))
        .collect();
    Value::Object(map).to_string()
}

/// The sealed secrets of a row: `None` (a legacy row) has none; a text that is not an object of strings is damage, reported as an
/// unreadable secret (nothing partial is returned).
pub(crate) fn parse_sealed(
    text: Option<&str>,
) -> Result<BTreeMap<String, String>, ChannelStoreError> {
    let Some(text) = text else {
        return Ok(BTreeMap::new());
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(text) else {
        return Err(SecretError::Unreadable.into());
    };
    let mut sealed = BTreeMap::new();
    for (name, value) in map {
        let Value::String(envelope) = value else {
            return Err(SecretError::Unreadable.into());
        };
        sealed.insert(name, envelope);
    }
    Ok(sealed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_legacy_type_maps_to_its_lowercase_kind() {
        assert_eq!(legacy_kind("Email"), "email");
        assert_eq!(legacy_kind("Telegram"), "telegram");
        assert_eq!(legacy_kind("EMAIL"), "email");
        assert_eq!(legacy_kind("telegram"), "telegram");
    }

    #[test]
    fn the_configs_the_old_handlers_wrote_load() {
        let email = parse_config("{\"email\":\"alice@example.test\"}");
        assert_eq!(
            email,
            ChannelConfig::new().with("email", "alice@example.test")
        );
        // the bot's `/link` writes exactly this: a number, negative for a group
        let telegram = parse_config("{\"chat_id\":-1001234567890}");
        assert_eq!(
            telegram,
            ChannelConfig::new().with("chat_id", "-1001234567890")
        );
        // a config as submitted is stored byte for byte, with whatever the client sent along
        let extra = parse_config(
            " { \"chat_id\" : 42 , \"label\" : \"ops\" , \"on\" : true , \"gone\" : null } ",
        );
        assert_eq!(
            extra,
            ChannelConfig::new()
                .with("chat_id", "42")
                .with("label", "ops")
                .with("on", "true")
        );
    }

    #[test]
    fn a_config_that_cannot_be_read_loads_as_an_empty_one() {
        for text in [
            "",
            "not json",
            "[1,2]",
            "\"x\"",
            "null",
            "{\"a\":",
            &format!("{{\"a\":\"{}\"}}", "x".repeat(9000)),
        ] {
            assert!(
                parse_config(text).is_empty(),
                "{:?}",
                &text[..text.len().min(20)]
            );
        }
        // a nested value is skipped, the rest is kept
        let config = parse_config("{\"a\":[1],\"b\":{\"c\":1},\"d\":\"ok\"}");
        assert_eq!(config, ChannelConfig::new().with("d", "ok"));
    }

    #[test]
    fn the_written_config_is_an_object_of_strings_that_reads_back() {
        let config = ChannelConfig::new()
            .with("room", "ops \"quoted\" \\ ü")
            .with("empty", "");
        let text = plain_to_json(&config);
        assert_eq!(parse_config(&text), config);
        assert!(text.starts_with('{') && text.ends_with('}'));
        assert_eq!(plain_to_json(&ChannelConfig::new()), "{}");
    }

    #[test]
    fn the_sealed_object_reads_back_and_damage_is_an_unreadable_secret() {
        let sealed: BTreeMap<String, String> = [("token".to_string(), "x.y".to_string())].into();
        assert_eq!(parse_sealed(Some(&sealed_to_json(&sealed))), Ok(sealed));
        assert_eq!(parse_sealed(None), Ok(BTreeMap::new()));
        assert_eq!(parse_sealed(Some("{}")), Ok(BTreeMap::new()));
        for bad in [
            "",
            "not json",
            "[]",
            "{\"a\":1}",
            "{\"a\":null}",
            "{\"a\":{\"b\":\"c\"}}",
        ] {
            assert_eq!(
                parse_sealed(Some(bad)),
                Err(ChannelStoreError::Secret(SecretError::Unreadable)),
                "{bad}"
            );
        }
    }
}
