//! Reading a channel's config (VEZHA-208 S7a): the field accessors every channel shares, and the parse of a stored `config_json`.
//!
//! A refusal names the FIELD and what is wrong with it, never the value: the value may be a token or a webhook URL.

use reqwest::Url;
use serde_json::Value;
use vezha_application::{ChannelConfig, ChannelError};

use crate::ssrf::{HttpPolicy, check_url};

/// The largest `config_json` accepted, in bytes: the cap the stored configs already have (`channel_config.rs` of the backend).
pub const MAX_CONFIG_JSON_BYTES: usize = 8 * 1024;

/// The longest URL accepted in a config.
const MAX_URL_CHARS: usize = 2048;

/// A stored `config_json` as a [`ChannelConfig`]: a JSON object whose values are strings, numbers or booleans (a number or a boolean
/// becomes its text; `null` is the same as absent; an array or an object is refused). The result is flat, as the channels read it.
pub fn parse_config_json(text: &str) -> Result<ChannelConfig, ChannelError> {
    if text.len() > MAX_CONFIG_JSON_BYTES {
        return Err(ChannelError::invalid_config("config: too large"));
    }
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(text) else {
        return Err(ChannelError::invalid_config("config: not a JSON object"));
    };
    let mut config = ChannelConfig::new();
    for (name, value) in map {
        if name.is_empty()
            || name.len() > 64
            || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(ChannelError::invalid_config(
                "config: a field name is not a plain word",
            ));
        }
        let text = match value {
            Value::Null => continue,
            Value::String(s) => s,
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Array(_) | Value::Object(_) => {
                return Err(ChannelError::invalid_config(format!(
                    "{name}: not a text, number or boolean"
                )));
            }
        };
        config = config.with(&name, &text);
    }
    Ok(config)
}

/// The required text field `name`: trimmed, 1 to `max` characters, no control character.
pub(crate) fn text<'a>(
    config: &'a ChannelConfig,
    name: &str,
    max: usize,
) -> Result<&'a str, ChannelError> {
    match opt_text(config, name, max)? {
        Some(value) => Ok(value),
        None => Err(ChannelError::invalid_config(format!("{name} is required"))),
    }
}

/// The optional text field `name` (absent and blank are the same: `None`).
pub(crate) fn opt_text<'a>(
    config: &'a ChannelConfig,
    name: &str,
    max: usize,
) -> Result<Option<&'a str>, ChannelError> {
    let Some(raw) = config.get(name) else {
        return Ok(None);
    };
    let value = raw.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if value.chars().count() > max {
        return Err(ChannelError::invalid_config(format!(
            "{name} is longer than {max} characters"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(ChannelError::invalid_config(format!(
            "{name} has a control character"
        )));
    }
    Ok(Some(value))
}

/// The required secret field `name`: visible ASCII only (it goes into a header or a signature key), `min` to `max` characters.
pub(crate) fn token<'a>(
    config: &'a ChannelConfig,
    name: &str,
    min: usize,
    max: usize,
) -> Result<&'a str, ChannelError> {
    match opt_token(config, name, min, max)? {
        Some(value) => Ok(value),
        None => Err(ChannelError::invalid_config(format!("{name} is required"))),
    }
}

/// The optional secret field `name`.
pub(crate) fn opt_token<'a>(
    config: &'a ChannelConfig,
    name: &str,
    min: usize,
    max: usize,
) -> Result<Option<&'a str>, ChannelError> {
    let Some(value) = opt_text(config, name, max)? else {
        return Ok(None);
    };
    if value.len() < min {
        return Err(ChannelError::invalid_config(format!(
            "{name} is shorter than {min} characters"
        )));
    }
    if !value.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(ChannelError::invalid_config(format!(
            "{name} has a character a token does not"
        )));
    }
    Ok(Some(value))
}

/// The required URL field `name`, under the address rules of `policy`.
pub(crate) fn url(
    config: &ChannelConfig,
    name: &str,
    policy: &HttpPolicy,
) -> Result<Url, ChannelError> {
    match opt_url(config, name, policy)? {
        Some(value) => Ok(value),
        None => Err(ChannelError::invalid_config(format!("{name} is required"))),
    }
}

/// The optional URL field `name`.
pub(crate) fn opt_url(
    config: &ChannelConfig,
    name: &str,
    policy: &HttpPolicy,
) -> Result<Option<Url>, ChannelError> {
    let Some(value) = opt_text(config, name, MAX_URL_CHARS)? else {
        return Ok(None);
    };
    let Ok(url) = Url::parse(value) else {
        return Err(ChannelError::invalid_config(format!("{name} is not a URL")));
    };
    check_url(&url, policy, name)?;
    Ok(Some(url))
}

/// The required URL field `name` that is NOT a secret (the address of a self-hosted server: Matrix `homeserver`, ntfy and Gotify `server`),
/// under the address rules of `policy` and with NO query and NO fragment (VEZHA-208 S7b-2 QA, F-2). Such a field is stored UNSEALED and
/// shown back by GET; a token pasted into its query (`https://gotify.example/message?token=...`, the form the servers' own documentation
/// shows) would be stored in clear, and the channel never sends it (the path is rebuilt from the base). The token has its own secret field.
pub(crate) fn plain_url(
    config: &ChannelConfig,
    name: &str,
    policy: &HttpPolicy,
) -> Result<Url, ChannelError> {
    match opt_plain_url(config, name, policy)? {
        Some(value) => Ok(value),
        None => Err(ChannelError::invalid_config(format!("{name} is required"))),
    }
}

/// The optional URL field `name` that is not a secret: see [`plain_url`].
pub(crate) fn opt_plain_url(
    config: &ChannelConfig,
    name: &str,
    policy: &HttpPolicy,
) -> Result<Option<Url>, ChannelError> {
    let Some(value) = opt_url(config, name, policy)? else {
        return Ok(None);
    };
    if value.query().is_some() || value.fragment().is_some() {
        return Err(ChannelError::invalid_config(format!(
            "{name} must not hold a query or a fragment (a token goes in its own secret field)"
        )));
    }
    Ok(Some(value))
}

/// The field `name` as one of `allowed` (compared as given, lowercase), or `default` when it is absent.
pub(crate) fn one_of<'a>(
    config: &'a ChannelConfig,
    name: &str,
    allowed: &[&'a str],
    default: &'a str,
) -> Result<&'a str, ChannelError> {
    match opt_text(config, name, 32)? {
        None => Ok(default),
        Some(value) => allowed
            .iter()
            .find(|a| **a == value)
            .copied()
            .ok_or_else(|| {
                ChannelError::invalid_config(format!(
                    "{name} is not one of: {}",
                    allowed.join(", ")
                ))
            }),
    }
}

/// Whether `value` is exactly `len` characters of `[0-9A-Za-z]`.
pub(crate) fn is_alnum(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_alphanumeric())
}
