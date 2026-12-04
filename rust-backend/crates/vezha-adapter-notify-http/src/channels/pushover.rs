//! Pushover (https://pushover.net/api): a form `POST` to `https://api.pushover.net/1/messages.json` with `token` (the application's API
//! token), `user` (the user or group key), `message` (at most 1024 UTF-8 characters), `title` (250), `url` (512) and `url_title` (100),
//! `priority` (-2 to 2). Success: 200 with `status` 1 and a `request` id. Invalid input is a 4xx whose retry cannot succeed; a
//! quota is a 429; a 5xx is temporary.
//!
//! Priorities: critical is 1 (high: bypasses quiet hours; priority 2, "emergency", needs `retry` and `expire` and an acknowledgement
//! flow, which belongs with the escalation work of S9), warning is 0, clear is -1 (no sound). `html` is not set: the text is literal.
//!
//! Config: `app_token` and `user_key` (required secrets, 20 to 40 letters and digits), `device` (optional device name, at most 100
//! characters of letters, digits, `_` and `-`), `sound` (optional, lowercase letters and `_`).

use vezha_application::{
    ChannelConfig, ChannelError, Delivery, FieldSpec, KindSpec, NotificationMessage, Severity,
};

use super::{Ctx, Spec, endpoint, json_str, kind_spec};
use crate::client::{Body, HttpRequest, HttpResponse, Method};
use crate::config::{opt_text, token};
use crate::ssrf::HttpPolicy;
use crate::text::{clean, one_line, severity_tag, truncate_chars, usable_labels, usable_links};

pub(crate) struct Pushover {
    pub(crate) endpoint: String,
}

fn alnum_token<'a>(config: &'a ChannelConfig, name: &str) -> Result<&'a str, ChannelError> {
    let value = token(config, name, 20, 40)?;
    if value.bytes().all(|b| b.is_ascii_alphanumeric()) {
        Ok(value)
    } else {
        Err(ChannelError::invalid_config(format!(
            "{name} has a character a Pushover key does not"
        )))
    }
}

fn word<'a>(
    config: &'a ChannelConfig,
    name: &str,
    allow_dash_digits: bool,
) -> Result<Option<&'a str>, ChannelError> {
    let Some(value) = opt_text(config, name, 100)? else {
        return Ok(None);
    };
    let ok = value.chars().all(|c| {
        c.is_ascii_lowercase()
            || c == '_'
            || (allow_dash_digits && (c.is_ascii_alphanumeric() || c == '-'))
    });
    if ok {
        Ok(Some(value))
    } else {
        Err(ChannelError::invalid_config(format!(
            "{name} has a character it may not"
        )))
    }
}

impl Spec for Pushover {
    fn kind(&self) -> &'static str {
        "pushover"
    }

    fn secret_fields(&self) -> &'static [&'static str] {
        &["app_token", "user_key"]
    }

    fn plain_fields(&self) -> &'static [&'static str] {
        &["device", "sound"]
    }

    fn describe(&self) -> KindSpec {
        kind_spec(
            "pushover",
            "Pushover",
            Some("https://pushover.net/api"),
            vec![
                FieldSpec::secret("app_token")
                    .required()
                    .length(20, 40)
                    .pattern("^[A-Za-z0-9]{20,40}$"),
                FieldSpec::secret("user_key")
                    .required()
                    .length(20, 40)
                    .pattern("^[A-Za-z0-9]{20,40}$"),
                FieldSpec::plain("device")
                    .max_length(100)
                    .pattern("^[A-Za-z0-9_-]{1,100}$"),
                FieldSpec::plain("sound")
                    .max_length(100)
                    .pattern("^[a-z_]{1,100}$"),
            ],
        )
    }

    fn validate(&self, config: &ChannelConfig, _policy: &HttpPolicy) -> Result<(), ChannelError> {
        alnum_token(config, "app_token")?;
        alnum_token(config, "user_key")?;
        word(config, "device", true)?;
        word(config, "sound", false)?;
        Ok(())
    }

    fn build(
        &self,
        config: &ChannelConfig,
        message: &NotificationMessage,
        _ctx: &Ctx<'_>,
    ) -> Result<HttpRequest, ChannelError> {
        let priority = match message.severity {
            Severity::Critical => "1",
            Severity::Warning => "0",
            Severity::Clear => "-1",
        };
        let mut lines = Vec::new();
        let body = clean(&message.body);
        if !body.trim().is_empty() {
            lines.push(body.trim().to_string());
        }
        for (key, value) in usable_labels(&message.labels) {
            lines.push(format!("{key}: {value}"));
        }
        let mut form = vec![
            (
                "token".to_string(),
                alnum_token(config, "app_token")?.to_string(),
            ),
            (
                "user".to_string(),
                alnum_token(config, "user_key")?.to_string(),
            ),
            (
                "title".to_string(),
                truncate_chars(
                    &format!(
                        "[{}] {}",
                        severity_tag(message.severity),
                        one_line(&message.title)
                    ),
                    250,
                ),
            ),
            (
                "message".to_string(),
                truncate_chars(&lines.join("\n"), 1024),
            ),
            ("priority".to_string(), priority.to_string()),
        ];
        // an empty message is refused by the service: say something
        if form[3].1.trim().is_empty() {
            form[3].1 = truncate_chars(&one_line(&message.title), 1024);
            if form[3].1.trim().is_empty() {
                form[3].1 = severity_tag(message.severity).to_string();
            }
        }
        if let Some(device) = word(config, "device", true)? {
            form.push(("device".to_string(), device.to_string()));
        }
        if let Some(sound) = word(config, "sound", false)? {
            form.push(("sound".to_string(), sound.to_string()));
        }
        if let Some((text, url)) = usable_links(&message.links)
            .into_iter()
            .find(|(_, u)| u.chars().count() <= 512)
        {
            form.push(("url".to_string(), url));
            form.push(("url_title".to_string(), truncate_chars(&text, 100)));
        }
        Ok(HttpRequest {
            method: Method::Post,
            url: endpoint(&self.endpoint)?,
            headers: Vec::new(),
            basic_auth: None,
            body: Body::Form(form),
        })
    }

    fn interpret(&self, response: &HttpResponse) -> Delivery {
        Delivery {
            remote_id: json_str(&response.body, "request"),
        }
    }
}
