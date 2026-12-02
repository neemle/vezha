//! The HTTP notification adapter (VEZHA-208 S7a): fourteen [`vezha_application::NotificationChannel`]s over ONE SSRF-hardened HTTP client.
//!
//! | kind | destination | wire format (public documentation, cited in each file) |
//! |---|---|---|
//! | `webhook` | any https URL | JSON (default envelope or a template), HMAC-SHA256 signature header |
//! | `slack` | Slack incoming webhook | `{"text"}` |
//! | `teams` | Microsoft Teams (Workflows) webhook | Adaptive Card message |
//! | `discord` | Discord webhook | `{"content", "allowed_mentions"}` |
//! | `mattermost` | Mattermost incoming webhook | `{"text", "channel", "username"}` |
//! | `rocketchat` | Rocket.Chat incoming webhook | `{"text", "attachments"}` |
//! | `matrix` | Matrix client-server API | `m.room.message`, idempotent transaction id |
//! | `ntfy` | ntfy server | JSON publish to the root |
//! | `pushover` | Pushover | form POST |
//! | `gotify` | Gotify | JSON with `X-Gotify-Key` |
//! | `pushbullet` | Pushbullet | JSON note or link, `guid` |
//! | `pagerduty` | PagerDuty Events API v2 | trigger / resolve on the dedup key |
//! | `opsgenie` | Opsgenie alert API | create / close on the alias |
//! | `twilio` | Twilio SMS | form POST, Basic authentication |
//!
//! What every channel gets from the shared [`HttpClient`] and cannot opt out of: https only, no URL with user information, no address in a
//! private / loopback / link-local / metadata range (checked on the parsed URL and on EVERY answer of the name lookup, and the connection
//! goes to the addresses that were checked), no redirect, no environment proxy, a connect and a total timeout, a cap on the answer, and
//! no URL, header value or reply text in any error or log line. See `client`, `ssrf`, `resolver`, `classify`.
//!
//! Nothing here is wired into the backend yet: the notification worker and the alert evaluator still use their own senders (S7b).
//! [`all_channels`] is the one call the composition root will make.

#![forbid(unsafe_code)]

mod channels;
mod classify;
mod client;
mod config;
mod resolver;
mod ssrf;
mod template;
mod text;

pub use channels::{Endpoints, all_channels, all_channels_at};
pub use client::HttpClient;
pub use config::{MAX_CONFIG_JSON_BYTES, parse_config_json};
pub use resolver::{HostResolver, SystemResolver};
pub use ssrf::{BlockClass, Cidr, HttpPolicy, classify_ip};

#[cfg(test)]
mod stub;

#[cfg(test)]
mod catalog_tests;
#[cfg(test)]
mod client_tests;
#[cfg(test)]
mod config_tests;
#[cfg(test)]
mod qa_s7b2_tests;
#[cfg(test)]
mod qa_tests;
#[cfg(test)]
mod ssrf_tests;
#[cfg(test)]
mod template_tests;
#[cfg(test)]
mod text_tests;
