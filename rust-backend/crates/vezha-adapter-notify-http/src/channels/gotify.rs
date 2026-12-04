//! Gotify (https://gotify.net/docs/pushmsg and https://gotify.net/docs/msgextras): `POST <server>/message` with the application token in
//! the `X-Gotify-Key` header and a JSON body `{"title", "message", "priority", "extras"}` (extras are only accepted with a JSON body).
//! `message` is the only required field; `priority` steers how clients present the message (0 to 10 in practice).
//!
//! Config: `server` (required; the base URL, https; a sub-path is kept; usually a private address the operator allows on the client),
//! `app_token` (required secret, 8 to 128 visible ASCII characters). Priorities: critical 8, warning 5, clear 1.
//! `extras["client::display"].contentType` is `text/plain`: the page recommends plain text for anything from an external source
//! (markdown clients fetch images, which leaks information).

use serde_json::json;
use vezha_application::{
    ChannelConfig, ChannelError, FieldInput, FieldSpec, KindSpec, NotificationMessage, Severity,
};

use super::{Ctx, Spec, URL_MAX, join_path, kind_spec, post_json};
use crate::client::HttpRequest;
use crate::config::{plain_url, token};
use crate::ssrf::HttpPolicy;
use crate::text::{clean, one_line, severity_tag, truncate_chars, usable_labels, usable_links};

pub(crate) struct Gotify;

impl Spec for Gotify {
    fn kind(&self) -> &'static str {
        "gotify"
    }

    fn secret_fields(&self) -> &'static [&'static str] {
        &["app_token"]
    }

    fn plain_fields(&self) -> &'static [&'static str] {
        &["server"]
    }

    fn describe(&self) -> KindSpec {
        kind_spec(
            "gotify",
            "Gotify",
            Some("https://gotify.net/docs/pushmsg"),
            vec![
                FieldSpec::plain("server")
                    .required()
                    .input(FieldInput::Url)
                    .https_address(URL_MAX)
                    .no_query_fragment()
                    .placeholder("https://gotify.example.org"),
                FieldSpec::secret("app_token")
                    .required()
                    .length(8, 128)
                    .visible_ascii(),
            ],
        )
    }

    fn validate(&self, config: &ChannelConfig, policy: &HttpPolicy) -> Result<(), ChannelError> {
        plain_url(config, "server", policy)?;
        token(config, "app_token", 8, 128)?;
        Ok(())
    }

    fn build(
        &self,
        config: &ChannelConfig,
        message: &NotificationMessage,
        ctx: &Ctx<'_>,
    ) -> Result<HttpRequest, ChannelError> {
        let priority = match message.severity {
            Severity::Critical => 8,
            Severity::Warning => 5,
            Severity::Clear => 1,
        };
        let mut lines = Vec::new();
        let body = clean(&message.body);
        if !body.trim().is_empty() {
            lines.push(body.trim().to_string());
        }
        for (key, value) in usable_labels(&message.labels) {
            lines.push(format!("{key}: {value}"));
        }
        for (text, url) in usable_links(&message.links) {
            lines.push(format!("{text}: {url}"));
        }
        let mut text = lines.join("\n");
        if text.trim().is_empty() {
            text = severity_tag(message.severity).to_string();
        }
        let payload = json!({
            "title": truncate_chars(&format!("[{}] {}", severity_tag(message.severity), one_line(&message.title)), 250),
            "message": truncate_chars(&text, 4000),
            "priority": priority,
            "extras": { "client::display": { "contentType": "text/plain" } },
        });
        let target = join_path(&plain_url(config, "server", ctx.policy)?, &["message"])?;
        let key = token(config, "app_token", 8, 128)?.to_string();
        Ok(post_json(target, vec![("X-Gotify-Key", key)], &payload))
    }
}
