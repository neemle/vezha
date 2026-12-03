//! Mattermost incoming webhook (https://docs.mattermost.com/developers/integrate/webhooks/incoming): `POST` of `{"text": ...}` to
//! `https://<server>/hooks/<key>`; success 200 with the body `ok`. `channel` (a channel name, or `@user` for a direct message) and
//! `username` override the webhook's settings when the server allows it. A post is at most 16,383 characters (the page); 4000 are sent.
//!
//! Config: `url` (required; https), `channel` (optional), `username` (optional). The page treats the URL as a secret. `@channel`,
//! `@here` and `@all` in an alert's text are made inert (a zero-width space after the `@`): the page says the text supports those
//! mentions, and an alert must not ping everybody. Self-hosted servers usually live on a private address: the operator allows that
//! network on the client (`HttpPolicy::with_allowed_private_networks`).

use serde_json::json;
use vezha_application::{ChannelConfig, ChannelError, FieldSpec, KindSpec, NotificationMessage};

use super::{Ctx, Spec, URL_MAX, kind_spec, post_json};
use crate::client::HttpRequest;
use crate::config::{opt_text, url};
use crate::ssrf::HttpPolicy;
use crate::text::{chat_text, defang_mentions, one_line};

pub(crate) struct Mattermost;

const MAX_CHARS: usize = 4000;

impl Spec for Mattermost {
    fn kind(&self) -> &'static str {
        "mattermost"
    }

    fn secret_fields(&self) -> &'static [&'static str] {
        &["url"]
    }

    fn plain_fields(&self) -> &'static [&'static str] {
        &["channel", "username"]
    }

    fn describe(&self) -> KindSpec {
        kind_spec(
            "mattermost",
            "Mattermost",
            Some("https://docs.mattermost.com/developers/integrate/webhooks/incoming"),
            vec![
                FieldSpec::secret("url")
                    .required()
                    .https_address(URL_MAX)
                    .placeholder("https://"),
                FieldSpec::plain("channel").max_length(64),
                FieldSpec::plain("username").max_length(64),
            ],
        )
    }

    fn validate(&self, config: &ChannelConfig, policy: &HttpPolicy) -> Result<(), ChannelError> {
        url(config, "url", policy)?;
        opt_text(config, "channel", 64)?;
        opt_text(config, "username", 64)?;
        Ok(())
    }

    fn build(
        &self,
        config: &ChannelConfig,
        message: &NotificationMessage,
        ctx: &Ctx<'_>,
    ) -> Result<HttpRequest, ChannelError> {
        let mut body = json!({ "text": defang_mentions(&chat_text(message, MAX_CHARS)) });
        if let Some(channel) = opt_text(config, "channel", 64)? {
            body["channel"] = json!(one_line(channel));
        }
        if let Some(name) = opt_text(config, "username", 64)? {
            body["username"] = json!(one_line(name));
        }
        Ok(post_json(
            url(config, "url", ctx.policy)?,
            Vec::new(),
            &body,
        ))
    }
}
