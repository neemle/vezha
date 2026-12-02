//! The generic webhook: a JSON body (the default envelope or the channel's template, see `template`) to any https URL, signed.
//!
//! Config: `url` (required; https), `secret` (optional, 16 to 256 visible ASCII characters: signs the body), `bearer_token` (optional:
//! sent as `Authorization: Bearer`), `body_template` (optional, see `template`).
//!
//! Headers sent: `X-Vezha-Event-Id` (the notification id: stable across retries, so a receiver can drop a repeat),
//! `X-Vezha-Timestamp` (Unix seconds) and, with a `secret`, `X-Vezha-Signature: sha256=<hex>`, the HMAC-SHA256 of `"<timestamp>.<body>"`
//! (the exact bytes sent) keyed with the secret. A receiver recomputes it, compares in constant time, and refuses a timestamp that is
//! far from its own clock (that is what binds the signature to a moment and stops a replay). Success: any 2xx.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use vezha_application::{
    ChannelConfig, ChannelError, FieldInput, FieldSpec, KindSpec, NotificationMessage,
};

use super::{Ctx, Spec, URL_MAX, kind_spec};
use crate::client::{Body, HttpRequest, Method};
use crate::config::{opt_token, url};
use crate::ssrf::HttpPolicy;
use crate::template::{MAX_TEMPLATE_CHARS, default_body, render, sample, validate_template};

pub(crate) struct Webhook;

/// The header that carries the signature.
pub(crate) const SIGNATURE_HEADER: &str = "X-Vezha-Signature";

/// The signature of `body` at `timestamp` under `secret`: `sha256=<hex>`.
pub(crate) fn sign(secret: &str, timestamp: i64, body: &[u8]) -> Result<String, ChannelError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
        .map_err(|_| ChannelError::invalid_config("secret cannot key a signature"))?;
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    Ok(format!(
        "sha256={}",
        hex::encode(mac.finalize().into_bytes())
    ))
}

/// The template as typed; a blank one means "no template".
fn template_of(config: &ChannelConfig) -> Option<&str> {
    config.get("body_template").filter(|t| !t.trim().is_empty())
}

impl Spec for Webhook {
    fn kind(&self) -> &'static str {
        "webhook"
    }

    fn secret_fields(&self) -> &'static [&'static str] {
        &["url", "secret", "bearer_token"]
    }

    fn plain_fields(&self) -> &'static [&'static str] {
        &["body_template"]
    }

    fn describe(&self) -> KindSpec {
        kind_spec(
            "webhook",
            "Webhook",
            None,
            vec![
                FieldSpec::secret("url")
                    .required()
                    .https_address(URL_MAX)
                    .placeholder("https://"),
                FieldSpec::secret("secret").length(16, 256).visible_ascii(),
                FieldSpec::secret("bearer_token")
                    .length(8, 512)
                    .visible_ascii(),
                FieldSpec::plain("body_template")
                    .input(FieldInput::Textarea)
                    .max_length(MAX_TEMPLATE_CHARS as u32),
            ],
        )
    }

    fn validate(&self, config: &ChannelConfig, policy: &HttpPolicy) -> Result<(), ChannelError> {
        url(config, "url", policy)?;
        opt_token(config, "secret", 16, 256)?;
        opt_token(config, "bearer_token", 8, 512)?;
        if let Some(template) = template_of(config) {
            validate_template(template)?;
            // the template must produce JSON for a message whose text needs escaping
            render(template, &sample())?;
        }
        Ok(())
    }

    fn build(
        &self,
        config: &ChannelConfig,
        message: &NotificationMessage,
        ctx: &Ctx<'_>,
    ) -> Result<HttpRequest, ChannelError> {
        let target = url(config, "url", ctx.policy)?;
        let body = match template_of(config) {
            Some(template) => render(template, message)?,
            None => serde_json::to_vec(&default_body(message)).unwrap_or_default(),
        };
        let mut headers = vec![
            ("X-Vezha-Event-Id", message.id.to_string()),
            ("X-Vezha-Timestamp", ctx.now_unix.to_string()),
        ];
        if let Some(secret) = opt_token(config, "secret", 16, 256)? {
            headers.push((SIGNATURE_HEADER, sign(secret, ctx.now_unix, &body)?));
        }
        if let Some(token) = opt_token(config, "bearer_token", 8, 512)? {
            headers.push(("Authorization", format!("Bearer {token}")));
        }
        Ok(HttpRequest {
            method: Method::Post,
            url: target,
            headers,
            basic_auth: None,
            body: Body::Json(body),
        })
    }
}
