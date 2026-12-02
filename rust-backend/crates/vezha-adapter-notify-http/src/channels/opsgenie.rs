//! Opsgenie alert API (https://docs.opsgenie.com/docs/alert-api): `Authorization: GenieKey <key>`.
//!
//! * warning and critical: `POST <base>/v2/alerts` with `{"message" (at most 130 characters), "alias" (at most 512), "description" (at most
//!   15,000), "priority" (P1 to P5, default P3), "tags" (at most 20, each at most 50), "details" (at most 8,000 characters in all),
//!   "source" (at most 100)}`. The alias is the message's dedupe key (Opsgenie de-duplicates on it); a key that is too long or not printable
//!   ASCII is replaced by its SHA-256 in hex, an empty one by the notification id. Critical is P1, warning is P3.
//! * clear: `POST <base>/v2/alerts/<alias>/close?identifierType=alias` with `{"source", "note"}`.
//! * Success: 202 with a `requestId` (the remote id; the alert is created asynchronously). The page documents no 429 format: a 429
//!   is `RateLimited` like everywhere else, with `Retry-After` when sent.
//!
//! Config: `api_key` (required secret, 8 to 128 visible ASCII characters), `region` (`us`, the default, or `eu`: `api.eu.opsgenie.com`).

use serde_json::{Map, Value, json};
use vezha_application::{
    ChannelConfig, ChannelError, Delivery, FieldSpec, KindSpec, NotificationMessage, Severity,
};

use super::{Ctx, Spec, endpoint, join_path, json_str, kind_spec, post_json};
use crate::client::{HttpRequest, HttpResponse};
use crate::config::{one_of, token};
use crate::ssrf::HttpPolicy;
use crate::text::{clean, fit_key, one_line, severity_tag, truncate_chars, usable_labels};

pub(crate) struct Opsgenie {
    pub(crate) us: String,
    pub(crate) eu: String,
}

impl Spec for Opsgenie {
    fn kind(&self) -> &'static str {
        "opsgenie"
    }

    fn secret_fields(&self) -> &'static [&'static str] {
        &["api_key"]
    }

    fn plain_fields(&self) -> &'static [&'static str] {
        &["region"]
    }

    fn describe(&self) -> KindSpec {
        KindSpec {
            raises_incident: true,
            ..kind_spec(
                "opsgenie",
                "Opsgenie",
                Some("https://docs.opsgenie.com/docs/alert-api"),
                vec![
                    FieldSpec::secret("api_key")
                        .required()
                        .length(8, 128)
                        .visible_ascii(),
                    FieldSpec::plain("region")
                        .options(&["us", "eu"])
                        .default_value("us"),
                ],
            )
        }
    }

    fn validate(&self, config: &ChannelConfig, _policy: &HttpPolicy) -> Result<(), ChannelError> {
        token(config, "api_key", 8, 128)?;
        one_of(config, "region", &["us", "eu"], "us")?;
        Ok(())
    }

    fn build(
        &self,
        config: &ChannelConfig,
        message: &NotificationMessage,
        _ctx: &Ctx<'_>,
    ) -> Result<HttpRequest, ChannelError> {
        let base = endpoint(match one_of(config, "region", &["us", "eu"], "us")? {
            "eu" => &self.eu,
            _ => &self.us,
        })?;
        let headers = vec![(
            "Authorization",
            format!("GenieKey {}", token(config, "api_key", 8, 128)?),
        )];
        let alias = fit_key(&message.dedupe_key, 512, &message.id.simple().to_string());
        if message.severity == Severity::Clear {
            let mut target = join_path(&base, &["v2", "alerts", &alias, "close"])?;
            target
                .query_pairs_mut()
                .append_pair("identifierType", "alias");
            let note = truncate_chars(&one_line(&message.title), 2000);
            return Ok(post_json(
                target,
                headers,
                &json!({ "source": "vezha", "note": note }),
            ));
        }
        let mut description = clean(&message.body).trim().to_string();
        for (key, value) in usable_labels(&message.labels) {
            description.push_str(&format!("\n{key}: {value}"));
        }
        let mut details = Map::new();
        let mut size = 0;
        for (key, value) in usable_labels(&message.labels) {
            size += key.chars().count() + value.chars().count();
            if size > 8000 {
                break;
            }
            details.insert(key, json!(value));
        }
        let body = json!({
            "message": truncate_chars(&format!("[{}] {}", severity_tag(message.severity), one_line(&message.title)), 130),
            "alias": alias,
            "description": truncate_chars(description.trim(), 15_000),
            "priority": if message.severity == Severity::Critical { "P1" } else { "P3" },
            "tags": ["vezha", message.severity.as_str()],
            "details": Value::Object(details),
            "source": "vezha",
        });
        Ok(post_json(
            join_path(&base, &["v2", "alerts"])?,
            headers,
            &body,
        ))
    }

    fn interpret(&self, response: &HttpResponse) -> Delivery {
        Delivery {
            remote_id: json_str(&response.body, "requestId"),
        }
    }
}
