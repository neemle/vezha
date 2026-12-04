//! PagerDuty Events API v2 (https://docs.pagerduty.com/developer/send-alert-event): `POST https://events.pagerduty.com/v2/enqueue` with
//! `{"routing_key", "event_action", "dedup_key", "payload": {"summary", "source", "severity", "custom_details"}, "links"}`.
//!
//! * `trigger` opens an alert, or adds to the open alert with the same `dedup_key`; `resolve` closes the open alert with that key (and is
//!   dropped when none is open). So the message's dedupe key IS the `dedup_key`: a warning and a critical of one incident update one
//!   alert, and the clear resolves it. A dedupe key over 255 characters (the limit) or with anything but printable ASCII is replaced by
//!   its SHA-256 in hex (stable, so it still matches); an empty one falls back to the notification id.
//! * `payload.summary` is at most 1024 characters; `payload.severity` is `critical` or `warning`; `payload.source` is the config's `source`
//!   (default `vezha`). The body, the labels and the clear/firing state go into `custom_details`. A `resolve` carries the key only.
//! * Success: 202 with `{"status": "success", "dedup_key": ...}` (the key is the remote id).
//!
//! Config: `routing_key` (required secret, the 32-character integration key), `source` (optional, at most 255 characters).
//! The EU service region is not offered: its endpoint is not in the page this was written from (see TESTING.md).

use serde_json::{Map, Value, json};
use vezha_application::{
    ChannelConfig, ChannelError, Delivery, FieldSpec, KindSpec, NotificationMessage, Severity,
};

use super::{Ctx, Spec, endpoint, json_str, kind_spec, post_json};
use crate::client::{HttpRequest, HttpResponse};
use crate::config::{is_alnum, opt_text, token};
use crate::ssrf::HttpPolicy;
use crate::text::{clean, fit_key, one_line, truncate_chars, usable_labels, usable_links};

pub(crate) struct PagerDuty {
    pub(crate) endpoint: String,
}

fn routing_key(config: &ChannelConfig) -> Result<&str, ChannelError> {
    let key = token(config, "routing_key", 32, 32)?;
    if is_alnum(key, 32) {
        Ok(key)
    } else {
        Err(ChannelError::invalid_config(
            "routing_key is not a 32-character integration key",
        ))
    }
}

/// The summary (required, at most 1024 characters): the title, or a fixed text when the title is blank.
fn summary(message: &NotificationMessage) -> String {
    let title = truncate_chars(one_line(&message.title).trim(), 1024);
    if title.is_empty() {
        format!("Vezha {} alert", message.severity.as_str())
    } else {
        title
    }
}

impl Spec for PagerDuty {
    fn kind(&self) -> &'static str {
        "pagerduty"
    }

    fn secret_fields(&self) -> &'static [&'static str] {
        &["routing_key"]
    }

    fn plain_fields(&self) -> &'static [&'static str] {
        &["source"]
    }

    fn describe(&self) -> KindSpec {
        KindSpec {
            raises_incident: true,
            ..kind_spec(
                "pagerduty",
                "PagerDuty",
                Some("https://docs.pagerduty.com/developer/send-alert-event"),
                vec![
                    FieldSpec::secret("routing_key")
                        .required()
                        .length(32, 32)
                        .pattern("^[A-Za-z0-9]{32}$"),
                    FieldSpec::plain("source")
                        .max_length(255)
                        .default_value("vezha"),
                ],
            )
        }
    }

    fn validate(&self, config: &ChannelConfig, _policy: &HttpPolicy) -> Result<(), ChannelError> {
        routing_key(config)?;
        opt_text(config, "source", 255)?;
        Ok(())
    }

    fn build(
        &self,
        config: &ChannelConfig,
        message: &NotificationMessage,
        _ctx: &Ctx<'_>,
    ) -> Result<HttpRequest, ChannelError> {
        let dedup = fit_key(&message.dedupe_key, 255, &message.id.simple().to_string());
        let mut body = json!({
            "routing_key": routing_key(config)?,
            "dedup_key": dedup,
        });
        if message.severity == Severity::Clear {
            body["event_action"] = json!("resolve");
        } else {
            let mut details = Map::new();
            details.insert(
                "body".to_string(),
                json!(truncate_chars(&clean(&message.body), 4000)),
            );
            for (key, value) in usable_labels(&message.labels) {
                details.insert(key, json!(value));
            }
            body["event_action"] = json!("trigger");
            body["payload"] = json!({
                "summary": summary(message),
                "source": opt_text(config, "source", 255)?.map(one_line).unwrap_or_else(|| "vezha".to_string()),
                "severity": if message.severity == Severity::Critical { "critical" } else { "warning" },
                "custom_details": Value::Object(details),
            });
            let links: Vec<Value> = usable_links(&message.links)
                .into_iter()
                .map(|(text, href)| json!({ "href": href, "text": text }))
                .collect();
            if !links.is_empty() {
                body["links"] = Value::Array(links);
            }
        }
        Ok(post_json(endpoint(&self.endpoint)?, Vec::new(), &body))
    }

    fn interpret(&self, response: &HttpResponse) -> Delivery {
        Delivery {
            remote_id: json_str(&response.body, "dedup_key"),
        }
    }
}
