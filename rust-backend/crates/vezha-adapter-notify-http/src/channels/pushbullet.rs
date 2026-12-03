//! Pushbullet (https://docs.pushbullet.com/, "Create a push"): `POST https://api.pushbullet.com/v2/pushes` with the access token in the
//! `Access-Token` header and a JSON body of `type` `note` (`title`, `body`) or `link` (adds `url`). At most one target of `device_iden`,
//! `channel_tag`, `email` (none: all of the account's devices). `guid` makes the request "mostly idempotent": it is the notification
//! id, so a retry after a lost answer does not push twice. Success: 200 with the push object (its `iden` is the remote id). Errors are
//! `{"error": {...}}` with 400, 401, 403, 429 (rate limit headers `X-Ratelimit-*`; free accounts are capped at 500 pushes a month).
//!
//! Config: `access_token` (required secret, 8 to 128 visible ASCII characters), and at most one of `device_iden`, `channel_tag`, `email`.

use serde_json::json;
use vezha_application::{
    ChannelConfig, ChannelError, Delivery, FieldSpec, KindSpec, NotificationMessage,
};

use super::{Ctx, Spec, endpoint, json_str, kind_spec, post_json};
use crate::client::{HttpRequest, HttpResponse};
use crate::config::{opt_text, token};
use crate::ssrf::HttpPolicy;
use crate::text::{clean, one_line, severity_tag, truncate_chars, usable_labels, usable_links};

pub(crate) struct Pushbullet {
    pub(crate) endpoint: String,
}

const TARGETS: [&str; 3] = ["device_iden", "channel_tag", "email"];

/// The one target the config names, if any.
fn target_of(config: &ChannelConfig) -> Result<Option<(&'static str, &str)>, ChannelError> {
    let mut found = None;
    for name in TARGETS {
        if let Some(value) = opt_text(config, name, 254)? {
            if found.is_some() {
                return Err(ChannelError::invalid_config(
                    "at most one of device_iden, channel_tag and email",
                ));
            }
            found = Some((name, value));
        }
    }
    Ok(found)
}

impl Spec for Pushbullet {
    fn kind(&self) -> &'static str {
        "pushbullet"
    }

    fn secret_fields(&self) -> &'static [&'static str] {
        &["access_token"]
    }

    fn plain_fields(&self) -> &'static [&'static str] {
        &["device_iden", "channel_tag", "email"]
    }

    fn describe(&self) -> KindSpec {
        KindSpec {
            at_most_one_of: TARGETS.to_vec(),
            ..kind_spec(
                "pushbullet",
                "Pushbullet",
                Some("https://docs.pushbullet.com/"),
                vec![
                    FieldSpec::secret("access_token")
                        .required()
                        .length(8, 128)
                        .visible_ascii(),
                    FieldSpec::plain("device_iden").max_length(254),
                    FieldSpec::plain("channel_tag").max_length(254),
                    FieldSpec::plain("email").max_length(254),
                ],
            )
        }
    }

    fn validate(&self, config: &ChannelConfig, _policy: &HttpPolicy) -> Result<(), ChannelError> {
        token(config, "access_token", 8, 128)?;
        target_of(config)?;
        Ok(())
    }

    fn build(
        &self,
        config: &ChannelConfig,
        message: &NotificationMessage,
        _ctx: &Ctx<'_>,
    ) -> Result<HttpRequest, ChannelError> {
        let mut lines = Vec::new();
        let body = clean(&message.body);
        if !body.trim().is_empty() {
            lines.push(body.trim().to_string());
        }
        for (key, value) in usable_labels(&message.labels) {
            lines.push(format!("{key}: {value}"));
        }
        let mut payload = json!({
            "type": "note",
            "title": truncate_chars(&format!("[{}] {}", severity_tag(message.severity), one_line(&message.title)), 250),
            "body": truncate_chars(&lines.join("\n"), 4000),
            "guid": message.id.simple().to_string(),
        });
        if let Some((_, link)) = usable_links(&message.links).into_iter().next() {
            payload["type"] = json!("link");
            payload["url"] = json!(link);
        }
        if let Some((name, value)) = target_of(config)? {
            payload[name] = json!(value);
        }
        let key = token(config, "access_token", 8, 128)?.to_string();
        Ok(post_json(
            endpoint(&self.endpoint)?,
            vec![("Access-Token", key)],
            &payload,
        ))
    }

    fn interpret(&self, response: &HttpResponse) -> Delivery {
        Delivery {
            remote_id: json_str(&response.body, "iden"),
        }
    }
}
