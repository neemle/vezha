//! Discord webhook (https://docs.discord.com/developers/resources/webhook, "Execute Webhook"): `POST /api/webhooks/{id}/{token}` with
//! `{"content": ..., "allowed_mentions": {"parse": []}}`. Success without `wait=true`: 204. A 429 carries `Retry-After` (and the
//! documentation says Discord blocks an address that sends more than 10,000 invalid requests in 10 minutes, so 401 / 403 / 404 are NOT
//! retried: `Unauthorized` / `Rejected`).
//!
//! Config: `url` (required; host `discord.com`, `discordapp.com`, `ptb.discord.com` or `canary.discord.com`, path `/api/webhooks/...`),
//! `username` (optional, at most 80 characters: overrides the webhook's name). `content` is at most 2000 characters (the documented
//! limit). `allowed_mentions.parse` is empty: no `@everyone`, role or user mention in an alert's text pings anybody.

use serde_json::json;
use vezha_application::{ChannelConfig, ChannelError, FieldSpec, KindSpec, NotificationMessage};

use super::{Ctx, Spec, URL_MAX, host_and_path_ok, kind_spec, post_json};
use crate::client::HttpRequest;
use crate::config::{opt_text, url};
use crate::ssrf::HttpPolicy;
use crate::text::{chat_text, one_line};

pub(crate) struct Discord;

const HOSTS: &[&str] = &[
    "discord.com",
    "discordapp.com",
    "ptb.discord.com",
    "canary.discord.com",
];
const MAX_CHARS: usize = 2000;

fn target(config: &ChannelConfig, policy: &HttpPolicy) -> Result<reqwest::Url, ChannelError> {
    let target = url(config, "url", policy)?;
    if !host_and_path_ok(&target, policy, HOSTS, "/api/webhooks/") {
        return Err(ChannelError::invalid_config(
            "url is not a Discord webhook (discord.com/api/webhooks/...)",
        ));
    }
    Ok(target)
}

impl Spec for Discord {
    fn kind(&self) -> &'static str {
        "discord"
    }

    fn secret_fields(&self) -> &'static [&'static str] {
        &["url"]
    }

    fn plain_fields(&self) -> &'static [&'static str] {
        &["username"]
    }

    fn describe(&self) -> KindSpec {
        kind_spec(
            "discord",
            "Discord",
            Some("https://docs.discord.com/developers/resources/webhook"),
            vec![
                FieldSpec::secret("url")
                    .required()
                    .https_address(URL_MAX)
                    .on_hosts(HOSTS, "/api/webhooks/")
                    .placeholder("https://discord.com/api/webhooks/"),
                FieldSpec::plain("username").max_length(80),
            ],
        )
    }

    fn validate(&self, config: &ChannelConfig, policy: &HttpPolicy) -> Result<(), ChannelError> {
        target(config, policy)?;
        opt_text(config, "username", 80)?;
        Ok(())
    }

    fn build(
        &self,
        config: &ChannelConfig,
        message: &NotificationMessage,
        ctx: &Ctx<'_>,
    ) -> Result<HttpRequest, ChannelError> {
        let mut body = json!({
            "content": chat_text(message, MAX_CHARS),
            "allowed_mentions": { "parse": [] },
        });
        if let Some(name) = opt_text(config, "username", 80)? {
            body["username"] = json!(one_line(name));
        }
        Ok(post_json(target(config, ctx.policy)?, Vec::new(), &body))
    }
}
