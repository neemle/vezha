//! What a notification channel may be created with (VEZHA-127). Pure: no I/O, no state.
//!
//! `POST /api/notifications/channels` used to store whatever `configJson` it was sent: an Email
//! channel made from a raw config had no address check at all (`{"email":` was stored and failed
//! only at the first send), a Telegram channel took any text, the size of the config was
//! bounded by nothing but the request body limit, and the type had to match `Email` /
//! `Telegram` letter for letter. Every consumer reads the config in one way only, so that is what
//! is checked, and nothing more:
//!
//! * Email: `send_channel_otp` and `notify::resolve_email` read the string field `email` of a JSON
//!   object and hand it to the mail port (the SMTP adapter), which parses it as a mailbox. The address is
//!   accepted when `verification_mail_guard::recipient_domain_key` (the parser the VEZHA-235
//!   domain budget and the sender share, `vezha_adapter_smtp::parse_mailbox`; no second parser is written here) can read it, it has
//!   the `@` and the `.` the route always demanded of the `email` field, and it holds no control
//!   character (CR / LF / NUL / TAB, anywhere in it: a mail header is built from it).
//! * Telegram: `notify::resolve_telegram_chat_id` reads the field `chat_id` of a JSON object with
//!   `as_i64`, so the config must be an object whose `chat_id` is a JSON integer that fits an
//!   `i64` (a string, a float, `null` or a number past `i64` is not one) and is not 0 (no chat has
//!   id 0). The bot token is the platform's (`TELEGRAM_BOT_TOKEN`), never a field of a channel,
//!   and the bot's `/link` command writes exactly `{"chat_id":<n>}`.
//! * Fields a consumer does not read are KEPT, as they always were (both consumers look up
//!   their one key and ignore the rest); the size cap below is what bounds them.
//! * The config as submitted is stored byte for byte (spacing and field order included); only
//!   an Email channel made from the `email` field gets the config the route has always built,
//!   `{"email":"<address>"}`.
//! * The type is matched case-insensitively (ASCII) and STORED in the spelling every consumer
//!   compares with: `Email` and `Telegram` (the INSERT's cap, `send_channel_otp`, `notify::prepare`,
//!   the frontend list). `email` and `EMAIL` are stored as `Email`. Channels already stored are
//!   not touched.
//!
//! Nothing a refusal says repeats what was submitted: the texts are fixed and the codes stable.

use serde_json::Value;

use crate::verification_mail_guard::recipient_domain_key;

/// The largest `configJson` accepted, in bytes (UTF-8 of the submitted text): 8 KiB. The longest
/// config any consumer needs is under 400 bytes (an address is at most 254 characters, a
/// Telegram config is `{"chat_id":-1001234567890}`), so this leaves room for a label or two and
/// stops a member from filling the table with megabytes of text that is read back on every list.
/// The cap also bounds the config built from the `email` field and applies to a `configJson`
/// that is submitted next to an `email` (it is not stored then, but it is not waved through).
pub(crate) const MAX_CONFIG_JSON_BYTES: usize = 8 * 1024;

/// The existing refusals (their codes and texts are unchanged).
pub(crate) const CODE_TYPE: u64 = 0x0006_0001;
pub(crate) const CODE_EMAIL_ADDRESS: u64 = 0x0006_0002;
pub(crate) const CODE_EMAIL_REQUIRED: u64 = 0x0006_0003;
/// New, in the next free codes of the notification module (0x00060020 is only a sample in
/// `verification_mail_guard_tests`, so the first new code is 0x00060021).
pub(crate) const CODE_CONFIG_TOO_LARGE: u64 = 0x0006_0021;
pub(crate) const CODE_EMAIL_CONFIG: u64 = 0x0006_0022;
pub(crate) const CODE_TELEGRAM_CONFIG: u64 = 0x0006_0023;

/// The channel types, in the spelling that is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChannelType {
    Email,
    Telegram,
}

impl ChannelType {
    /// `Email` / `Telegram` in any ASCII letter case; nothing else (no trimming).
    pub(crate) fn parse(text: &str) -> Option<Self> {
        if text.eq_ignore_ascii_case("Email") {
            Some(Self::Email)
        } else if text.eq_ignore_ascii_case("Telegram") {
            Some(Self::Telegram)
        } else {
            None
        }
    }

    /// The stored spelling.
    pub(crate) fn canonical(self) -> &'static str {
        match self {
            Self::Email => "Email",
            Self::Telegram => "Telegram",
        }
    }
}

/// Why a channel was refused. Every variant has a fixed code and text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    Type,
    EmailAddress,
    EmailRequired,
    ConfigTooLarge,
    EmailConfig,
    TelegramConfig,
}

impl Refusal {
    pub(crate) fn code(self) -> u64 {
        match self {
            Self::Type => CODE_TYPE,
            Self::EmailAddress => CODE_EMAIL_ADDRESS,
            Self::EmailRequired => CODE_EMAIL_REQUIRED,
            Self::ConfigTooLarge => CODE_CONFIG_TOO_LARGE,
            Self::EmailConfig => CODE_EMAIL_CONFIG,
            Self::TelegramConfig => CODE_TELEGRAM_CONFIG,
        }
    }

    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::Type => "invalid notification channel type",
            Self::EmailAddress => "invalid email address",
            Self::EmailRequired => "email address is required for Email channels",
            Self::ConfigTooLarge => "channel config is too large",
            Self::EmailConfig => "invalid Email channel config: an object with a valid `email`",
            Self::TelegramConfig => {
                "invalid Telegram channel config: an object with a non-zero integer `chat_id`"
            }
        }
    }
}

/// What the route stores.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValidChannel {
    pub(crate) channel_type: &'static str,
    pub(crate) config_json: String,
}

/// Is `address` one the platform may mail: no control character, the `@` and `.` the route always
/// wanted, and readable by the mailbox parser of the sender. That is `recipient_domain_key`
/// (the VEZHA-235 domain budget's reading of the text, which trims it first) AND the very call
/// the sender makes on the stored text as it stands (`vezha_adapter_smtp::parse_mailbox`, untrimmed): the
/// two differ only for Unicode whitespace around the address (a no-break space is trimmed by the
/// key and refused by the sender), and an address the sender would refuse is never stored.
pub(crate) fn is_mailable_address(address: &str) -> bool {
    !address.chars().any(char::is_control)
        && address.contains('@')
        && address.contains('.')
        && recipient_domain_key(address).is_some()
        && vezha_adapter_smtp::parse_mailbox(address).is_some()
}

fn email_config(email: Option<&str>, config_json: &str) -> Result<String, Refusal> {
    if let Some(email) = email {
        if email.len() > MAX_CONFIG_JSON_BYTES {
            return Err(Refusal::ConfigTooLarge);
        }
        if !is_mailable_address(email) {
            return Err(Refusal::EmailAddress);
        }
        // serde_json escapes per RFC 8259 (TASK-039-K); the config is the one the route always built
        let built = serde_json::json!({ "email": email }).to_string();
        if built.len() > MAX_CONFIG_JSON_BYTES {
            return Err(Refusal::ConfigTooLarge);
        }
        return Ok(built);
    }
    if config_json.is_empty() {
        return Err(Refusal::EmailRequired);
    }
    let parsed: Value = serde_json::from_str(config_json).map_err(|_| Refusal::EmailConfig)?;
    match parsed.get("email").and_then(Value::as_str) {
        Some(address) if parsed.is_object() && is_mailable_address(address) => {
            Ok(config_json.to_string())
        }
        _ => Err(Refusal::EmailConfig),
    }
}

fn telegram_config(config_json: &str) -> Result<String, Refusal> {
    let parsed: Value = serde_json::from_str(config_json).map_err(|_| Refusal::TelegramConfig)?;
    match parsed.get("chat_id").and_then(Value::as_i64) {
        Some(chat_id) if parsed.is_object() && chat_id != 0 => Ok(config_json.to_string()),
        _ => Err(Refusal::TelegramConfig),
    }
}

/// Decides one `POST` of a channel: the type (any ASCII case), the size of `configJson`, then the
/// config of that type. The checks are in this order so that an unknown type keeps its answer
/// whatever else is wrong with the body.
pub(crate) fn validate_new_channel(
    channel_type: &str,
    email: Option<&str>,
    config_json: &str,
) -> Result<ValidChannel, Refusal> {
    let channel_type = ChannelType::parse(channel_type).ok_or(Refusal::Type)?;
    if config_json.len() > MAX_CONFIG_JSON_BYTES {
        return Err(Refusal::ConfigTooLarge);
    }
    let config_json = match channel_type {
        ChannelType::Email => email_config(email, config_json)?,
        ChannelType::Telegram => telegram_config(config_json)?,
    };
    Ok(ValidChannel {
        channel_type: channel_type.canonical(),
        config_json,
    })
}
