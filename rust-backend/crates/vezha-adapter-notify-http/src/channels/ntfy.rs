//! ntfy (https://docs.ntfy.sh/publish/, "Publish as JSON"): `POST` of `{"topic", "title", "message", "priority", "tags", "click"}` as JSON
//! to the SERVER ROOT (not the topic URL). Priority is an integer 1 to 5 (5 is urgent). Authentication, when the topic needs it, is an
//! access token as `Authorization: Bearer <token>`. A message over 4096 bytes would be turned into an attachment: the text is cut at
//! 4000 BYTES. The JSON form is used (not the header form) so no alert text ever reaches an HTTP header.
//!
//! Config: `server` (optional, default `https://ntfy.sh`; https; a self-hosted server is usually on a private network: the operator
//! allows it on the client), `topic` (required: letters, digits, `_` and `-`, at most 64: the topic is "essentially a password" on a
//! public server, so it is a secret field), `token` (optional secret).
//!
//! Severity: critical is priority 5 (`rotating_light`), warning 4 (`warning`), clear 3 (`white_check_mark`). The first usable link is
//! the click action.

use serde_json::json;
use vezha_application::{
    ChannelConfig, ChannelError, FieldInput, FieldSpec, KindSpec, NotificationMessage, Severity,
};

use super::{Ctx, Spec, URL_MAX, kind_spec, post_json};
use crate::client::HttpRequest;
use crate::config::{opt_plain_url, opt_token, text};
use crate::ssrf::HttpPolicy;
use crate::text::{
    clean, one_line, severity_tag, truncate_bytes, truncate_chars, usable_labels, usable_links,
};

pub(crate) struct Ntfy;

const DEFAULT_SERVER: &str = "https://ntfy.sh";
const MAX_MESSAGE_BYTES: usize = 4000;

fn topic(config: &ChannelConfig) -> Result<&str, ChannelError> {
    let topic = text(config, "topic", 64)?;
    if topic
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        Ok(topic)
    } else {
        Err(ChannelError::invalid_config(
            "topic may hold letters, digits, _ and - only",
        ))
    }
}

fn server(config: &ChannelConfig, policy: &HttpPolicy) -> Result<reqwest::Url, ChannelError> {
    match opt_plain_url(config, "server", policy)? {
        Some(url) => Ok(url),
        None => {
            reqwest::Url::parse(DEFAULT_SERVER).map_err(|_| ChannelError::invalid_config("server"))
        }
    }
}

impl Spec for Ntfy {
    fn kind(&self) -> &'static str {
        "ntfy"
    }

    fn secret_fields(&self) -> &'static [&'static str] {
        &["topic", "token"]
    }

    fn plain_fields(&self) -> &'static [&'static str] {
        &["server"]
    }

    fn describe(&self) -> KindSpec {
        kind_spec(
            "ntfy",
            "ntfy",
            Some("https://docs.ntfy.sh/publish/"),
            vec![
                FieldSpec::plain("server")
                    .input(FieldInput::Url)
                    .https_address(URL_MAX)
                    .no_query_fragment()
                    .default_value(DEFAULT_SERVER)
                    .placeholder(DEFAULT_SERVER),
                FieldSpec::secret("topic")
                    .required()
                    .max_length(64)
                    .pattern("^[A-Za-z0-9_-]{1,64}$"),
                FieldSpec::secret("token").length(8, 512).visible_ascii(),
            ],
        )
    }

    fn validate(&self, config: &ChannelConfig, policy: &HttpPolicy) -> Result<(), ChannelError> {
        server(config, policy)?;
        topic(config)?;
        opt_token(config, "token", 8, 512)?;
        Ok(())
    }

    fn build(
        &self,
        config: &ChannelConfig,
        message: &NotificationMessage,
        ctx: &Ctx<'_>,
    ) -> Result<HttpRequest, ChannelError> {
        let (priority, tag) = match message.severity {
            Severity::Critical => (5, "rotating_light"),
            Severity::Warning => (4, "warning"),
            Severity::Clear => (3, "white_check_mark"),
        };
        let mut lines = Vec::new();
        let body = clean(&message.body);
        if !body.trim().is_empty() {
            lines.push(body.trim().to_string());
        }
        for (key, value) in usable_labels(&message.labels) {
            lines.push(format!("{key}: {value}"));
        }
        let mut payload = json!({
            "topic": topic(config)?,
            "title": truncate_chars(&format!("[{}] {}", severity_tag(message.severity), one_line(&message.title)), 250),
            "message": truncate_bytes(&lines.join("\n"), MAX_MESSAGE_BYTES),
            "priority": priority,
            "tags": [tag],
        });
        if let Some((_, link)) = usable_links(&message.links).into_iter().next() {
            payload["click"] = json!(link);
        }
        let mut headers = Vec::new();
        if let Some(token) = opt_token(config, "token", 8, 512)? {
            headers.push(("Authorization", format!("Bearer {token}")));
        }
        Ok(post_json(server(config, ctx.policy)?, headers, &payload))
    }
}
