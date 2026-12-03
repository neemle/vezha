//! The notification channel port (VEZHA-208 S7a): one alert message to one destination (a chat webhook, a push service, an incident
//! tool, an SMS gateway). One implementation per KIND of destination; the use cases hold them in a [`ChannelRegistry`] and pick
//! by the kind a stored channel carries.
//!
//! Where this stands: the port, its error table, the message model, the in-memory double and the contract suites exist. Nothing
//! calls the port yet: the notification worker still sends Email through [`crate::Mailer`] and Telegram through its own client
//! (`notify.rs`), and the alert evaluator still builds its own text. The wiring (S7b) moves them behind this port; the first
//! adapters are `vezha-adapter-notify-http` (webhook, Slack, Teams, Discord, Mattermost, Rocket.Chat, Matrix, ntfy, Pushover,
//! Gotify, Pushbullet, PagerDuty, Opsgenie, Twilio).
//!
//! What the port promises, and what the contract suites (`testing::port_contract_notification_channel*`) pin for the double and for
//! every adapter:
//!
//! * [`NotificationChannel::validate_config`] is PURE: no network, no clock. A config that fails it is [`ChannelErrorKind::InvalidConfig`]
//!   and [`NotificationChannel::send`] with that config fails the same way BEFORE anything is sent.
//! * A message is never refused for being long or odd: an adapter shortens text to what the destination takes (and says so in its
//!   documentation); control characters and line breaks are the adapter's to make safe for its wire format.
//! * No error text carries a secret, a destination URL or a query string. [`ChannelError::detail`] is a fixed vocabulary plus numbers
//!   (a status code), never a reply body.
//! * [`ChannelErrorKind`] is the ONE table that says what a caller does with a failure ([`ChannelErrorKind::is_retryable`]): there is no
//!   second classification in the worker.
//!
//! No HTTP type appears here: the port is as good for a syslog or an SMTP channel as for a webhook.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use uuid::Uuid;

use crate::channel_catalog::KindSpec;
use crate::error::NotWired;

/// How serious a message is. `Clear` closes what a `Warning` or a `Critical` with the same dedupe key opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Severity {
    /// Something needs attention.
    Warning,
    /// Something is wrong now.
    Critical,
    /// The condition has ended.
    Clear,
}

impl Severity {
    /// The fixed word (`warning`, `critical`, `clear`).
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Warning => "warning",
            Severity::Critical => "critical",
            Severity::Clear => "clear",
        }
    }
}

/// A link the message carries (the incident page, the dashboard).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageLink {
    /// The text to show.
    pub text: String,
    /// The address (absolute, `http` or `https`; an adapter drops a link it cannot use).
    pub url: String,
}

/// One notification, as the channels see it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationMessage {
    /// This notification (one row of the worker's queue): STABLE across the retries of one delivery, different for every
    /// notification. Adapters use it where a destination de-duplicates a retransmission (Matrix `txnId`, Pushbullet `guid`).
    pub id: Uuid,
    /// How serious.
    pub severity: Severity,
    /// A one-line summary.
    pub title: String,
    /// The details (free text; may hold line breaks).
    pub body: String,
    /// Structured context (`host`, `cluster`, `metric`, ...), sorted by key.
    pub labels: BTreeMap<String, String>,
    /// Groups the messages of one alert: the `Warning`, the `Critical` and the `Clear` of an incident share it. Destinations that
    /// de-duplicate (PagerDuty, Opsgenie) key on it.
    pub dedupe_key: String,
    /// Links, in the order to show them.
    pub links: Vec<MessageLink>,
}

/// The bounds of one send (the caller's: the worker's `DeliveryLimits`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendLimits {
    /// The bound on reaching the destination.
    pub connect_timeout: Duration,
    /// The bound on the whole exchange; past it the send fails with [`ChannelErrorKind::Timeout`].
    pub total_timeout: Duration,
}

/// What a channel is configured with: named text values (`url`, `token`, `room`, ...). Flat on purpose: a stored `config_json`
/// becomes one of these (the adapters' parse function), and the sealing of the secret values is by NAME
/// ([`NotificationChannel::secret_fields`]).
///
/// `Debug` prints the names and the LENGTH of each value, never a value: a `{config:?}` in a log line or an assertion must not
/// carry a webhook URL or a token.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ChannelConfig {
    fields: BTreeMap<String, String>,
}

impl ChannelConfig {
    /// A config with no field.
    pub fn new() -> Self {
        Self::default()
    }

    /// This config with `name` set to `value`.
    pub fn with(mut self, name: &str, value: &str) -> Self {
        self.fields.insert(name.to_string(), value.to_string());
        self
    }

    /// The value of `name`.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.fields.get(name).map(String::as_str)
    }

    /// The names, sorted.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.fields.keys().map(String::as_str)
    }

    /// How many fields.
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// Whether there is no field.
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }
}

impl fmt::Debug for ChannelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (name, value) in &self.fields {
            map.entry(name, &format_args!("<{} bytes>", value.len()));
        }
        map.finish()
    }
}

/// What a delivered message leaves behind.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Delivery {
    /// The destination's own id for what it accepted (a Matrix event id, a Twilio message sid, a PagerDuty dedup key), when it
    /// gives one. For the delivery log; never a secret.
    pub remote_id: Option<String>,
}

/// Why a send or a validation failed. The kind says what to DO; the detail says what happened, for the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelError {
    /// What kind of failure.
    pub kind: ChannelErrorKind,
    /// A fixed-vocabulary text (a field name, a status code), fit for a log line and for the person who set the channel up;
    /// NEVER a secret, an address, a query string or a reply body.
    pub detail: String,
}

impl ChannelError {
    /// A failure of `kind`.
    pub fn new(kind: ChannelErrorKind, detail: impl Into<String>) -> Self {
        ChannelError {
            kind,
            detail: detail.into(),
        }
    }

    /// The config is unusable (`detail` names the field and what is wrong with it).
    pub fn invalid_config(detail: impl Into<String>) -> Self {
        Self::new(ChannelErrorKind::InvalidConfig, detail)
    }
}

impl fmt::Display for ChannelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "notification channel: {}: {}",
            self.kind.as_str(),
            self.detail
        )
    }
}

impl std::error::Error for ChannelError {}

/// The failure classes, and the ONE table of what each means for the caller ([`ChannelErrorKind::as_str`] and
/// [`ChannelErrorKind::is_retryable`] read the same `row`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelErrorKind {
    /// The config does not describe a usable channel (a missing or malformed field). Retrying cannot help.
    InvalidConfig,
    /// The destination was refused by policy before anything was sent: a scheme that is not allowed, an address in a private,
    /// loopback, link-local or metadata range, an address the config may not point at. Retrying cannot help.
    Blocked,
    /// The destination does not accept the credentials (a revoked token, a wrong key). Retrying cannot help.
    Unauthorized,
    /// The destination understood the request and refused it (a 4xx that is not a credential or a rate problem). Retrying the
    /// same request cannot help.
    Rejected,
    /// The destination answered with a redirect. Redirects are never followed (a redirect is how an SSRF filter is walked
    /// around): the stored address must be the final one. Retrying cannot help.
    Redirected,
    /// The destination's answer was larger than the cap. The delivery may well have happened, so a blind retry could send it
    /// twice: not retried.
    ResponseTooLarge,
    /// The destination is rate limiting this sender. A later attempt can succeed; `retry_after` is the destination's own advice.
    RateLimited {
        /// How long the destination asked to wait, when it said.
        retry_after: Option<Duration>,
    },
    /// The destination failed (a 5xx). A later attempt can succeed.
    Unavailable,
    /// The destination could not be reached or the connection broke (DNS, connect, TLS, reset). A later attempt can succeed.
    Network,
    /// The bound on the send ended it. A later attempt can succeed.
    Timeout,
    /// No adapter is wired ([`NotWired`] says which).
    NotWired(NotWired),
}

impl ChannelErrorKind {
    /// The single table: the fixed word of the class and whether a later attempt can succeed.
    fn row(self) -> (&'static str, bool) {
        match self {
            ChannelErrorKind::InvalidConfig => ("invalid_config", false),
            ChannelErrorKind::Blocked => ("blocked", false),
            ChannelErrorKind::Unauthorized => ("unauthorized", false),
            ChannelErrorKind::Rejected => ("rejected", false),
            ChannelErrorKind::Redirected => ("redirected", false),
            ChannelErrorKind::ResponseTooLarge => ("response_too_large", false),
            ChannelErrorKind::RateLimited { .. } => ("rate_limited", true),
            ChannelErrorKind::Unavailable => ("unavailable", true),
            ChannelErrorKind::Network => ("network", true),
            ChannelErrorKind::Timeout => ("timeout", true),
            ChannelErrorKind::NotWired(_) => ("not_wired", false),
        }
    }

    /// The fixed word for the delivery log (`invalid_config`, `blocked`, `unauthorized`, `rejected`, `redirected`,
    /// `response_too_large`, `rate_limited`, `unavailable`, `network`, `timeout`, `not_wired`).
    pub fn as_str(self) -> &'static str {
        self.row().0
    }

    /// Whether a later attempt at the same delivery can succeed.
    pub fn is_retryable(self) -> bool {
        self.row().1
    }

    /// The destination's advice on how long to wait, for [`ChannelErrorKind::RateLimited`] when it gave one.
    pub fn retry_after(self) -> Option<Duration> {
        match self {
            ChannelErrorKind::RateLimited { retry_after } => retry_after,
            _ => None,
        }
    }
}

/// One kind of destination.
#[async_trait]
pub trait NotificationChannel: Send + Sync {
    /// The kind, a fixed lowercase word (`slack`, `pagerduty`): what a stored channel carries and the registry looks up.
    fn kind(&self) -> &'static str;

    /// The names of the config fields that hold a secret (a token, a key, the signing secret, and a URL that IS a secret, like a
    /// chat webhook): the storage seals these and every log leaves them out.
    fn secret_fields(&self) -> &'static [&'static str];

    /// The names of the config fields of this kind that are NOT secret (a server address, a room, a user name, a region: options that
    /// the form shows back). With [`NotificationChannel::secret_fields`] these are the ONLY names a config of this kind may carry
    /// (VEZHA-208 S7b-2 QA, finding F-1): the use cases refuse any other name, because a field the kind does not know would be kept as
    /// plain config, stored unsealed and shown back, which is how a secret sent under a misspelt name would leak. A new kind must declare
    /// every field its validation reads (the adapter's source scan pins that), and no name is in both lists.
    fn plain_fields(&self) -> &'static [&'static str];

    /// How this kind describes itself to a form (VEZHA-208 S7d-1, the channel catalog): label, documentation link, and per field the
    /// input and the rules of its value where they are data (see [`crate::channel_catalog`]). The fields are the names of
    /// [`NotificationChannel::secret_fields`] and [`NotificationChannel::plain_fields`], nothing else (an adapter's test pins that, field
    /// by field, together with every hint against `validate_config`). The default shows the names with no rule: a real adapter overrides it.
    fn spec(&self) -> KindSpec {
        KindSpec::derived(self.kind(), self.secret_fields(), self.plain_fields())
    }

    /// Whether `config` describes a usable channel of this kind. Pure (no network, no clock). The error is
    /// [`ChannelErrorKind::InvalidConfig`] or [`ChannelErrorKind::Blocked`] (an address the policy refuses at once: a scheme, a literal
    /// private address; the names that only resolve to one are caught at send time).
    fn validate_config(&self, config: &ChannelConfig) -> Result<(), ChannelError>;

    /// Delivers `message` to the destination `config` describes, within `limits`. A config that fails
    /// [`NotificationChannel::validate_config`] fails with the same error before anything is sent.
    async fn send(
        &self,
        config: &ChannelConfig,
        message: &NotificationMessage,
        limits: SendLimits,
    ) -> Result<Delivery, ChannelError>;
}

/// The channels of a deployment, by kind.
#[derive(Clone, Default)]
pub struct ChannelRegistry {
    channels: Vec<Arc<dyn NotificationChannel>>,
}

/// Two channels claim the same kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateKind(pub &'static str);

impl fmt::Display for DuplicateKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "two notification channels claim the kind `{}`", self.0)
    }
}

impl std::error::Error for DuplicateKind {}

impl ChannelRegistry {
    /// A registry of `channels`; two with the same kind are refused (the later one would be unreachable).
    pub fn new(channels: Vec<Arc<dyn NotificationChannel>>) -> Result<Self, DuplicateKind> {
        for (i, channel) in channels.iter().enumerate() {
            if channels[..i].iter().any(|c| c.kind() == channel.kind()) {
                return Err(DuplicateKind(channel.kind()));
            }
        }
        Ok(ChannelRegistry { channels })
    }

    /// The channel of `kind` (exact match), if there is one.
    pub fn get(&self, kind: &str) -> Option<&Arc<dyn NotificationChannel>> {
        self.channels.iter().find(|c| c.kind() == kind)
    }

    /// The kinds, in registration order.
    pub fn kinds(&self) -> Vec<&'static str> {
        self.channels.iter().map(|c| c.kind()).collect()
    }

    /// What every kind says about itself ([`NotificationChannel::spec`]), in registration order: the ONE source of the channel catalog.
    pub fn specs(&self) -> Vec<KindSpec> {
        self.channels.iter().map(|c| c.spec()).collect()
    }
}
