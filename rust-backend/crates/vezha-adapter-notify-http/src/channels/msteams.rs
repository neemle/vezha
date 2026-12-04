//! Microsoft Teams webhook (https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook):
//! since May 2026 the Office 365 connector webhooks are retired and the webhook is the one a Workflows flow ("When a Teams webhook
//! request is received") gives, which accepts a `message` carrying an Adaptive Card attachment. That is what is sent: a card with a
//! coloured title line, the body, a fact set of the labels and one `Action.OpenUrl` per link.
//!
//! Config: `url` (required; https; the workflow's URL, whose host the documentation does not fix, so only the address rules apply).
//! The page states a 28 KB limit on a message: the body is cut until the payload fits in 27,000 bytes. Teams throttles past four requests
//! a second (a 429: `RateLimited`).

use serde_json::{Value, json};
use vezha_application::{
    ChannelConfig, ChannelError, FieldSpec, KindSpec, NotificationMessage, Severity,
};

use super::{Ctx, Spec, URL_MAX, kind_spec, post_json};
use crate::client::HttpRequest;
use crate::config::url;
use crate::ssrf::HttpPolicy;
use crate::text::{clean, one_line, severity_tag, truncate_chars, usable_labels, usable_links};

pub(crate) struct Teams;

const LIMIT_BYTES: usize = 27_000;

fn card(message: &NotificationMessage, body_chars: usize) -> Value {
    let color = match message.severity {
        Severity::Critical => "Attention",
        Severity::Warning => "Warning",
        Severity::Clear => "Good",
    };
    let mut items = vec![json!({
        "type": "TextBlock",
        "size": "Medium",
        "weight": "Bolder",
        "wrap": true,
        "color": color,
        "text": format!("[{}] {}", severity_tag(message.severity), truncate_chars(&one_line(&message.title), 300)),
    })];
    let body = clean(&message.body);
    if !body.trim().is_empty() {
        items.push(json!({ "type": "TextBlock", "wrap": true, "text": truncate_chars(body.trim(), body_chars) }));
    }
    let facts: Vec<Value> = usable_labels(&message.labels)
        .into_iter()
        .map(|(title, value)| json!({ "title": title, "value": value }))
        .collect();
    if !facts.is_empty() {
        items.push(json!({ "type": "FactSet", "facts": facts }));
    }
    let actions: Vec<Value> = usable_links(&message.links)
        .into_iter()
        .map(|(title, url)| json!({ "type": "Action.OpenUrl", "title": title, "url": url }))
        .collect();
    let mut content = json!({
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.2",
        "body": items,
    });
    if !actions.is_empty() {
        content["actions"] = Value::Array(actions);
    }
    json!({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": null,
            "content": content,
        }],
    })
}

/// The card, with the body cut until the serialized payload is within the limit.
pub(crate) fn fitted_card(message: &NotificationMessage) -> Value {
    let mut chars = 6000;
    loop {
        let value = card(message, chars);
        let size = serde_json::to_vec(&value).map(|b| b.len()).unwrap_or(0);
        if size <= LIMIT_BYTES || chars <= 100 {
            return value;
        }
        chars /= 2;
    }
}

impl Spec for Teams {
    fn kind(&self) -> &'static str {
        "teams"
    }

    fn secret_fields(&self) -> &'static [&'static str] {
        &["url"]
    }

    fn plain_fields(&self) -> &'static [&'static str] {
        &[]
    }

    fn describe(&self) -> KindSpec {
        kind_spec(
            "teams",
            "Microsoft Teams",
            Some(
                "https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook",
            ),
            vec![
                FieldSpec::secret("url")
                    .required()
                    .https_address(URL_MAX)
                    .placeholder("https://"),
            ],
        )
    }

    fn validate(&self, config: &ChannelConfig, policy: &HttpPolicy) -> Result<(), ChannelError> {
        url(config, "url", policy).map(|_| ())
    }

    fn build(
        &self,
        config: &ChannelConfig,
        message: &NotificationMessage,
        ctx: &Ctx<'_>,
    ) -> Result<HttpRequest, ChannelError> {
        Ok(post_json(
            url(config, "url", ctx.policy)?,
            Vec::new(),
            &fitted_card(message),
        ))
    }
}
