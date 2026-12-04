//! Slack incoming webhook (https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks): `POST` of
//! `{"text": ...}` as JSON to `https://hooks.slack.com/services/...` (GovSlack: `hooks.slack-gov.com`). Success: 200 with the body `ok`.
//! Errors are 4xx with a word in the body (`invalid_payload`, `no_text`, `invalid_token`, ...: kept in the error detail, see `classify`).
//! The channel, name and icon are fixed by the app behind the webhook: the config has none.
//!
//! Config: `url` (required; the host must be `hooks.slack.com` or `hooks.slack-gov.com` and the path `/services/...`: the documented
//! form, so a Slack channel cannot be pointed at an arbitrary host). The text is escaped as Slack asks (`&`, `<`, `>`), so `<!channel>`
//! in an alert's text is text, not a mention. At most 3000 characters (the page states no limit; Slack truncates long messages).

use vezha_application::{ChannelConfig, ChannelError, FieldSpec, KindSpec, NotificationMessage};

use super::{Ctx, Spec, URL_MAX, host_and_path_ok, kind_spec, post_json};
use crate::client::HttpRequest;
use crate::config::url;
use crate::ssrf::HttpPolicy;
use crate::text::chat_text;

pub(crate) struct Slack;

const HOSTS: &[&str] = &["hooks.slack.com", "hooks.slack-gov.com"];
const MAX_CHARS: usize = 3000;

/// Slack's escaping of message text.
pub(crate) fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn target(config: &ChannelConfig, policy: &HttpPolicy) -> Result<reqwest::Url, ChannelError> {
    let target = url(config, "url", policy)?;
    if !host_and_path_ok(&target, policy, HOSTS, "/services/") {
        return Err(ChannelError::invalid_config(
            "url is not a Slack incoming webhook (hooks.slack.com/services/...)",
        ));
    }
    Ok(target)
}

impl Spec for Slack {
    fn kind(&self) -> &'static str {
        "slack"
    }

    fn secret_fields(&self) -> &'static [&'static str] {
        &["url"]
    }

    fn plain_fields(&self) -> &'static [&'static str] {
        &[]
    }

    fn describe(&self) -> KindSpec {
        kind_spec(
            "slack",
            "Slack",
            Some("https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks"),
            vec![
                FieldSpec::secret("url")
                    .required()
                    .https_address(URL_MAX)
                    .on_hosts(HOSTS, "/services/")
                    .placeholder("https://hooks.slack.com/services/"),
            ],
        )
    }

    fn validate(&self, config: &ChannelConfig, policy: &HttpPolicy) -> Result<(), ChannelError> {
        target(config, policy).map(|_| ())
    }

    fn build(
        &self,
        config: &ChannelConfig,
        message: &NotificationMessage,
        ctx: &Ctx<'_>,
    ) -> Result<HttpRequest, ChannelError> {
        let body = serde_json::json!({ "text": escape(&chat_text(message, MAX_CHARS)) });
        Ok(post_json(target(config, ctx.policy)?, Vec::new(), &body))
    }
}
