//! The body of the generic webhook (VEZHA-208 S7a): a JSON template with `{{placeholders}}`, and the default envelope used when the
//! channel has no template.
//!
//! Placeholders (whitespace inside the braces is ignored):
//!
//! | placeholder | value |
//! |---|---|
//! | `{{id}}` | the notification id (the same for every retry of one delivery) |
//! | `{{severity}}` | `warning`, `critical` or `clear` |
//! | `{{status}}` | `firing` (warning, critical) or `resolved` (clear) |
//! | `{{title}}`, `{{body}}`, `{{dedupe_key}}` | the message text |
//! | `{{link}}` | the first usable link's URL, or empty |
//! | `{{labels.NAME}}` | the label `NAME`, or empty |
//! | `{{labels_json}}`, `{{links_json}}` | the labels as a JSON object, the links as a JSON array of `{text, url}` (inserted as JSON, not as text) |
//!
//! A text placeholder is inserted JSON-ESCAPED (quotes, backslashes, control characters), so it belongs INSIDE a JSON string
//! (`"text": "{{title}}"`), and a value can never break out of the string it is in: the template, not the alert, decides the shape of the
//! document. The rendered text must parse as JSON (checked on every send and, with a sample message, when the config is validated);
//! a template that does not is [`ChannelErrorKind::InvalidConfig`], never a malformed request to the destination.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use vezha_application::{ChannelError, MessageLink, NotificationMessage, Severity};

use crate::text::{clean, truncate_chars, usable_links};

/// The longest template accepted, in characters.
pub(crate) const MAX_TEMPLATE_CHARS: usize = 4096;

const TITLE_CHARS: usize = 500;
const BODY_CHARS: usize = 10_000;
const LABELS: usize = 100;
const LABEL_VALUE_CHARS: usize = 500;

/// `firing` or `resolved`.
pub(crate) fn status_word(severity: Severity) -> &'static str {
    match severity {
        Severity::Clear => "resolved",
        Severity::Warning | Severity::Critical => "firing",
    }
}

fn labels(message: &NotificationMessage) -> BTreeMap<String, String> {
    message
        .labels
        .iter()
        .take(LABELS)
        .map(|(k, v)| {
            (
                truncate_chars(&clean(k), 100),
                truncate_chars(&clean(v), LABEL_VALUE_CHARS),
            )
        })
        .collect()
}

fn links(message: &NotificationMessage) -> Vec<Value> {
    usable_links(&message.links)
        .into_iter()
        .map(|(text, url)| json!({ "text": text, "url": url }))
        .collect()
}

/// The envelope sent when the channel has no template.
pub(crate) fn default_body(message: &NotificationMessage) -> Value {
    json!({
        "version": 1,
        "id": message.id.to_string(),
        "status": status_word(message.severity),
        "severity": message.severity.as_str(),
        "title": truncate_chars(&clean(&message.title), TITLE_CHARS),
        "body": truncate_chars(&clean(&message.body), BODY_CHARS),
        "dedupe_key": truncate_chars(&clean(&message.dedupe_key), 512),
        "labels": labels(message),
        "links": links(message),
    })
}

/// One piece of a template.
enum Piece<'a> {
    Text(&'a str),
    Placeholder(&'a str),
}

fn pieces(template: &str) -> Result<Vec<Piece<'_>>, ChannelError> {
    let mut out = Vec::new();
    let mut rest = template;
    while let Some(open) = rest.find("{{") {
        if open > 0 {
            out.push(Piece::Text(&rest[..open]));
        }
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            return Err(ChannelError::invalid_config(
                "body_template: a placeholder is not closed",
            ));
        };
        out.push(Piece::Placeholder(after[..close].trim()));
        rest = &after[close + 2..];
    }
    if !rest.is_empty() {
        out.push(Piece::Text(rest));
    }
    Ok(out)
}

fn known(name: &str) -> bool {
    matches!(
        name,
        "id" | "severity"
            | "status"
            | "title"
            | "body"
            | "dedupe_key"
            | "link"
            | "labels_json"
            | "links_json"
    ) || name.strip_prefix("labels.").is_some_and(|key| {
        !key.is_empty()
            && key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
    })
}

/// The inside of the JSON string literal of `text`.
fn escaped(text: &str) -> String {
    let quoted = Value::String(text.to_string()).to_string();
    quoted[1..quoted.len() - 1].to_string()
}

/// Whether `template` is a usable template: short enough, every placeholder known and closed.
pub(crate) fn validate_template(template: &str) -> Result<(), ChannelError> {
    if template.chars().count() > MAX_TEMPLATE_CHARS {
        return Err(ChannelError::invalid_config("body_template is too long"));
    }
    for piece in pieces(template)? {
        if let Piece::Placeholder(name) = piece
            && !known(name)
        {
            return Err(ChannelError::invalid_config(format!(
                "body_template: unknown placeholder `{name}`"
            )));
        }
    }
    Ok(())
}

/// The template rendered for `message`, as the bytes to send. An error when the result is not JSON.
pub(crate) fn render(
    template: &str,
    message: &NotificationMessage,
) -> Result<Vec<u8>, ChannelError> {
    validate_template(template)?;
    let labels = labels(message);
    let first_link = usable_links(&message.links)
        .into_iter()
        .next()
        .map(|(_, url)| url)
        .unwrap_or_default();
    let mut out = String::with_capacity(template.len() + 256);
    for piece in pieces(template)? {
        match piece {
            Piece::Text(text) => out.push_str(text),
            Piece::Placeholder(name) => match name {
                "id" => out.push_str(&message.id.to_string()),
                "severity" => out.push_str(message.severity.as_str()),
                "status" => out.push_str(status_word(message.severity)),
                "title" => out.push_str(&escaped(&truncate_chars(
                    &clean(&message.title),
                    TITLE_CHARS,
                ))),
                "body" => {
                    out.push_str(&escaped(&truncate_chars(&clean(&message.body), BODY_CHARS)))
                }
                "dedupe_key" => {
                    out.push_str(&escaped(&truncate_chars(&clean(&message.dedupe_key), 512)))
                }
                "link" => out.push_str(&escaped(&first_link)),
                "labels_json" => out
                    .push_str(&serde_json::to_string(&labels).unwrap_or_else(|_| "{}".to_string())),
                "links_json" => out.push_str(&Value::Array(links(message)).to_string()),
                other => {
                    let key = other.strip_prefix("labels.").unwrap_or("");
                    out.push_str(&escaped(labels.get(key).map(String::as_str).unwrap_or("")));
                }
            },
        }
    }
    if serde_json::from_str::<Value>(&out).is_err() {
        return Err(ChannelError::invalid_config(
            "body_template does not produce valid JSON",
        ));
    }
    Ok(out.into_bytes())
}

/// A message to check a template against: every placeholder has a value, including one that needs escaping.
pub(crate) fn sample() -> NotificationMessage {
    let mut labels = BTreeMap::new();
    labels.insert("host".to_string(), "a\"b\\c".to_string());
    NotificationMessage {
        id: uuid::Uuid::nil(),
        severity: Severity::Critical,
        title: "t\"itle\n".to_string(),
        body: "b\u{0}ody".to_string(),
        labels,
        dedupe_key: "k".to_string(),
        links: vec![MessageLink {
            text: "l".to_string(),
            url: "https://example.test/x".to_string(),
        }],
    }
}
