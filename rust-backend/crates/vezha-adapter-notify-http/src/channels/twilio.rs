//! Twilio SMS (https://www.twilio.com/docs/messaging/api/message-resource): a form `POST` to
//! `https://api.twilio.com/2010-04-01/Accounts/{AccountSid}/Messages.json` with `To` (E.164), a sender (`From`, or `MessagingServiceSid`)
//! and `Body` (at most 1600 characters), HTTP Basic authentication with the account SID and auth token, or an API key SID and secret
//! (the page's own examples use the key form). Success: a JSON message resource (`sid`, `status`; the sid is the remote id).
//!
//! An SMS is billed by segment, so the body is a short text: `[SEVERITY] title`, then the body, cut at 600 characters. Twilio queues
//! requests past its rate limit rather than refusing them (the page); a 429 would be `RateLimited` anyway.
//!
//! Config: `account_sid` (`AC` and 32 hex digits), `auth_token` (required secret, 8 to 128 visible ASCII characters; with
//! `api_key_sid` it is the API key's SECRET), `api_key_sid` (optional, `SK` and 32 hex digits), `from` (an E.164 number, or a messaging
//! service SID `MG` and 32 hex digits), `to` (E.164: `+` and 7 to 15 digits, the first not 0).

use vezha_application::{
    ChannelConfig, ChannelError, Delivery, FieldSpec, KindSpec, NotificationMessage,
};

use super::{Ctx, Spec, endpoint, join_path, json_str, kind_spec};
use crate::client::{Body, HttpRequest, HttpResponse, Method};
use crate::config::{opt_text, text, token};
use crate::ssrf::HttpPolicy;
use crate::text::{chat_text, truncate_chars};

pub(crate) struct Twilio {
    pub(crate) base: String,
}

fn is_e164(value: &str) -> bool {
    let digits = value.strip_prefix('+').unwrap_or("");
    (7..=15).contains(&digits.len())
        && digits.bytes().all(|b| b.is_ascii_digit())
        && !digits.starts_with('0')
}

fn sid(value: &str, prefix: &str) -> bool {
    value.len() == 34
        && value.starts_with(prefix)
        && value[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn account_sid(config: &ChannelConfig) -> Result<&str, ChannelError> {
    let value = text(config, "account_sid", 34)?;
    if sid(value, "AC") {
        Ok(value)
    } else {
        Err(ChannelError::invalid_config(
            "account_sid is not an account SID (AC and 32 hex digits)",
        ))
    }
}

fn api_key_sid(config: &ChannelConfig) -> Result<Option<&str>, ChannelError> {
    match opt_text(config, "api_key_sid", 34)? {
        None => Ok(None),
        Some(value) if sid(value, "SK") => Ok(Some(value)),
        Some(_) => Err(ChannelError::invalid_config(
            "api_key_sid is not an API key SID (SK and 32 hex digits)",
        )),
    }
}

/// The sender: `(parameter name, value)`.
fn sender(config: &ChannelConfig) -> Result<(&'static str, &str), ChannelError> {
    let from = text(config, "from", 34)?;
    if is_e164(from) {
        Ok(("From", from))
    } else if sid(from, "MG") {
        Ok(("MessagingServiceSid", from))
    } else {
        Err(ChannelError::invalid_config(
            "from is neither an E.164 number nor a messaging service SID",
        ))
    }
}

fn recipient(config: &ChannelConfig) -> Result<&str, ChannelError> {
    let to = text(config, "to", 20)?;
    if is_e164(to) {
        Ok(to)
    } else {
        Err(ChannelError::invalid_config("to is not an E.164 number"))
    }
}

impl Spec for Twilio {
    fn kind(&self) -> &'static str {
        "twilio"
    }

    fn secret_fields(&self) -> &'static [&'static str] {
        &["auth_token", "account_sid", "api_key_sid", "to"]
    }

    fn plain_fields(&self) -> &'static [&'static str] {
        &["from"]
    }

    fn describe(&self) -> KindSpec {
        kind_spec(
            "twilio",
            "Twilio SMS",
            Some("https://www.twilio.com/docs/messaging/api/message-resource"),
            vec![
                FieldSpec::secret("account_sid")
                    .required()
                    .length(34, 34)
                    .pattern("^AC[0-9a-fA-F]{32}$"),
                FieldSpec::secret("auth_token")
                    .required()
                    .length(8, 128)
                    .visible_ascii(),
                FieldSpec::secret("api_key_sid")
                    .length(34, 34)
                    .pattern("^SK[0-9a-fA-F]{32}$"),
                // an E.164 number, or a messaging service SID
                FieldSpec::plain("from")
                    .required()
                    .max_length(34)
                    .pattern(r"^(\+[1-9][0-9]{6,14}|MG[0-9a-fA-F]{32})$")
                    .placeholder("+15550100"),
                FieldSpec::secret("to")
                    .required()
                    .max_length(20)
                    .pattern(r"^\+[1-9][0-9]{6,14}$"),
            ],
        )
    }

    fn validate(&self, config: &ChannelConfig, _policy: &HttpPolicy) -> Result<(), ChannelError> {
        account_sid(config)?;
        token(config, "auth_token", 8, 128)?;
        api_key_sid(config)?;
        sender(config)?;
        recipient(config)?;
        Ok(())
    }

    fn build(
        &self,
        config: &ChannelConfig,
        message: &NotificationMessage,
        _ctx: &Ctx<'_>,
    ) -> Result<HttpRequest, ChannelError> {
        let account = account_sid(config)?;
        let user = api_key_sid(config)?.unwrap_or(account);
        let (sender_name, sender_value) = sender(config)?;
        let target = join_path(
            &endpoint(&self.base)?,
            &["2010-04-01", "Accounts", account, "Messages.json"],
        )?;
        let form = vec![
            ("To".to_string(), recipient(config)?.to_string()),
            (sender_name.to_string(), sender_value.to_string()),
            ("Body".to_string(), truncate_chars(&chat_sms(message), 600)),
        ];
        Ok(HttpRequest {
            method: Method::Post,
            url: target,
            headers: Vec::new(),
            basic_auth: Some((
                user.to_string(),
                token(config, "auth_token", 8, 128)?.to_string(),
            )),
            body: Body::Form(form),
        })
    }

    fn interpret(&self, response: &HttpResponse) -> Delivery {
        Delivery {
            remote_id: json_str(&response.body, "sid"),
        }
    }
}

/// `[SEVERITY] title` and the body, without the labels and links (an SMS is billed by the segment).
fn chat_sms(message: &NotificationMessage) -> String {
    let mut short = message.clone();
    short.labels.clear();
    short.links.clear();
    chat_text(&short, 600)
}
