//! Rocket.Chat incoming webhook (https://docs.rocket.chat/docs/integrations): `POST` of `{"text": ..., "attachments": [...]}` to
//! `https://<server>/hooks/<id>/<token>` with `Content-Type: application/json`. `text` is required; an attachment carries a `color`
//! (hex), a `title` and a `text`. The page does not state the success body (an integration script can change it); any 2xx is success,
//! a script error is a 400 (`Rejected`).
//!
//! Config: `url` (required; https), `alias` (optional, at most 64 characters: the sender name). `@all` / `@here` are made inert as for
//! Mattermost. Text is at most 4000 characters.

use serde_json::json;
use vezha_application::{ChannelConfig, ChannelError, FieldSpec, KindSpec, NotificationMessage};

use super::{Ctx, Spec, URL_MAX, kind_spec, post_json};
use crate::client::HttpRequest;
use crate::config::{opt_text, url};
use crate::ssrf::HttpPolicy;
use crate::text::{
    chat_text, clean, defang_mentions, one_line, severity_color, severity_tag, truncate_chars,
};

pub(crate) struct RocketChat;

const MAX_CHARS: usize = 4000;

impl Spec for RocketChat {
    fn kind(&self) -> &'static str {
        "rocketchat"
    }

    fn secret_fields(&self) -> &'static [&'static str] {
        &["url"]
    }

    fn plain_fields(&self) -> &'static [&'static str] {
        &["alias"]
    }

    fn describe(&self) -> KindSpec {
        kind_spec(
            "rocketchat",
            "Rocket.Chat",
            Some("https://docs.rocket.chat/docs/integrations"),
            vec![
                FieldSpec::secret("url")
                    .required()
                    .https_address(URL_MAX)
                    .placeholder("https://"),
                FieldSpec::plain("alias").max_length(64),
            ],
        )
    }

    fn validate(&self, config: &ChannelConfig, policy: &HttpPolicy) -> Result<(), ChannelError> {
        url(config, "url", policy)?;
        opt_text(config, "alias", 64)?;
        Ok(())
    }

    fn build(
        &self,
        config: &ChannelConfig,
        message: &NotificationMessage,
        ctx: &Ctx<'_>,
    ) -> Result<HttpRequest, ChannelError> {
        let headline = format!(
            "[{}] {}",
            severity_tag(message.severity),
            truncate_chars(&one_line(&message.title), 300)
        );
        let full = chat_text(message, MAX_CHARS);
        // the attachment carries the details under the coloured title; the text is the headline (a client that shows no attachment still reads it)
        let details = full
            .strip_prefix(&headline)
            .unwrap_or(&full)
            .trim()
            .to_string();
        let mut body = json!({
            "text": defang_mentions(&headline),
            "attachments": [{
                "color": severity_color(message.severity),
                "title": defang_mentions(&headline),
                "text": defang_mentions(&clean(&details)),
            }],
        });
        if let Some(alias) = opt_text(config, "alias", 64)? {
            body["alias"] = json!(one_line(alias));
        }
        Ok(post_json(
            url(config, "url", ctx.policy)?,
            Vec::new(),
            &body,
        ))
    }
}
