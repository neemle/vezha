//! The fourteen channels (VEZHA-208 S7a), one file each. A channel is a [`Spec`]: what it validates, how it turns a message into ONE
//! request (a pure function: the tests compare the request without a socket), and what it reads out of a success. Everything else
//! (the address rules, the timeouts, the caps, the status table, the logging) is shared in [`HttpChannel`], so no channel can forget one.

use std::sync::Arc;

use async_trait::async_trait;
use reqwest::Url;
use serde_json::Value;
use vezha_application::{
    ChannelConfig, ChannelError, Clock, Delivery, FieldSpec, KindSpec, NotificationChannel,
    NotificationMessage, SendLimits,
};
use vezha_domain::datetime::unix_secs;

use crate::classify::failure_of;
use crate::client::{Body, HttpClient, HttpRequest, HttpResponse, Method};
use crate::ssrf::HttpPolicy;

mod discord;
mod gotify;
mod matrix;
mod mattermost;
mod msteams;
mod ntfy;
mod opsgenie;
mod pagerduty;
mod pushbullet;
mod pushover;
mod rocketchat;
mod slack;
mod twilio;
pub(crate) mod webhook;

#[cfg(test)]
mod tests;

/// What a build may read besides the config and the message.
pub(crate) struct Ctx<'a> {
    pub(crate) policy: &'a HttpPolicy,
    /// Unix seconds (the signed timestamp of the generic webhook).
    pub(crate) now_unix: i64,
}

/// One kind of HTTP destination.
pub(crate) trait Spec: Send + Sync + 'static {
    fn kind(&self) -> &'static str;
    fn secret_fields(&self) -> &'static [&'static str];
    /// The names of the config fields that are NOT secret (see `NotificationChannel::plain_fields`): with the secret ones, the only names a
    /// config of this kind may carry.
    fn plain_fields(&self) -> &'static [&'static str];
    /// How the kind describes itself to a form (the channel catalog, VEZHA-208 S7d-1): the label, the documentation page its file cites,
    /// and every field of [`Spec::secret_fields`] and [`Spec::plain_fields`] with the rules of its value that are data. The tests prove
    /// the names equal the two lists and every rule against `validate`.
    fn describe(&self) -> KindSpec;
    /// Pure. `Blocked` for an address the policy refuses at once, `InvalidConfig` for anything else.
    fn validate(&self, config: &ChannelConfig, policy: &HttpPolicy) -> Result<(), ChannelError>;
    /// Pure: the ONE request that delivers `message` (the config is validated before this is called).
    fn build(
        &self,
        config: &ChannelConfig,
        message: &NotificationMessage,
        ctx: &Ctx<'_>,
    ) -> Result<HttpRequest, ChannelError>;
    /// What a 2xx answer leaves behind (the destination's id, when it gives one).
    fn interpret(&self, _response: &HttpResponse) -> Delivery {
        Delivery::default()
    }
}

/// A [`Spec`] made into a [`NotificationChannel`] over the shared client.
pub(crate) struct HttpChannel<S: Spec> {
    spec: S,
    client: Arc<HttpClient>,
    clock: Arc<dyn Clock>,
}

impl<S: Spec> HttpChannel<S> {
    pub(crate) fn new(spec: S, client: Arc<HttpClient>, clock: Arc<dyn Clock>) -> Self {
        HttpChannel {
            spec,
            client,
            clock,
        }
    }
}

#[async_trait]
impl<S: Spec> NotificationChannel for HttpChannel<S> {
    fn kind(&self) -> &'static str {
        self.spec.kind()
    }

    fn secret_fields(&self) -> &'static [&'static str] {
        self.spec.secret_fields()
    }

    fn plain_fields(&self) -> &'static [&'static str] {
        self.spec.plain_fields()
    }

    fn spec(&self) -> KindSpec {
        self.spec.describe()
    }

    fn validate_config(&self, config: &ChannelConfig) -> Result<(), ChannelError> {
        self.spec.validate(config, self.client.policy())
    }

    async fn send(
        &self,
        config: &ChannelConfig,
        message: &NotificationMessage,
        limits: SendLimits,
    ) -> Result<Delivery, ChannelError> {
        let outcome = async {
            self.spec.validate(config, self.client.policy())?;
            let ctx = Ctx {
                policy: self.client.policy(),
                now_unix: unix_secs(self.clock.now()),
            };
            let request = self.spec.build(config, message, &ctx)?;
            let response = self.client.exchange(request, limits).await?;
            match failure_of(&response) {
                Some(error) => Err(error),
                None => Ok(self.spec.interpret(&response)),
            }
        }
        .await;
        if let Err(error) = &outcome {
            // fixed words and a status number: no URL, no header, no reply text (see `classify`)
            tracing::warn!(channel = self.spec.kind(), class = error.kind.as_str(), detail = %error.detail, "notification delivery failed");
        }
        outcome
    }
}

/// Where the fixed-address services live. [`Endpoints::production`] is the real one; a test points them at a stub, and a deployment
/// that reaches the services through its own gateway could too (the address rules of the client apply to whatever is here).
#[derive(Clone, Debug)]
pub struct Endpoints {
    /// PagerDuty Events API v2.
    pub pagerduty: String,
    /// Opsgenie, US instance (the base: `/v2/alerts` is appended).
    pub opsgenie_us: String,
    /// Opsgenie, EU instance.
    pub opsgenie_eu: String,
    /// Pushover messages.
    pub pushover: String,
    /// Pushbullet pushes.
    pub pushbullet: String,
    /// Twilio (the base: `/2010-04-01/Accounts/{sid}/Messages.json` is appended).
    pub twilio: String,
}

impl Endpoints {
    /// The public endpoints of the services.
    pub fn production() -> Self {
        Endpoints {
            pagerduty: "https://events.pagerduty.com/v2/enqueue".to_string(),
            opsgenie_us: "https://api.opsgenie.com".to_string(),
            opsgenie_eu: "https://api.eu.opsgenie.com".to_string(),
            pushover: "https://api.pushover.net/1/messages.json".to_string(),
            pushbullet: "https://api.pushbullet.com/v2/pushes".to_string(),
            twilio: "https://api.twilio.com".to_string(),
        }
    }
}

/// All fourteen channels over `client`, at the production endpoints.
pub fn all_channels(
    client: Arc<HttpClient>,
    clock: Arc<dyn Clock>,
) -> Vec<Arc<dyn NotificationChannel>> {
    all_channels_at(client, clock, &Endpoints::production())
}

/// All fourteen channels over `client`, with the fixed-address services at `endpoints`.
pub fn all_channels_at(
    client: Arc<HttpClient>,
    clock: Arc<dyn Clock>,
    endpoints: &Endpoints,
) -> Vec<Arc<dyn NotificationChannel>> {
    fn wrap<S: Spec>(
        spec: S,
        client: &Arc<HttpClient>,
        clock: &Arc<dyn Clock>,
    ) -> Arc<dyn NotificationChannel> {
        Arc::new(HttpChannel::new(spec, client.clone(), clock.clone()))
    }
    vec![
        wrap(webhook::Webhook, &client, &clock),
        wrap(slack::Slack, &client, &clock),
        wrap(msteams::Teams, &client, &clock),
        wrap(discord::Discord, &client, &clock),
        wrap(mattermost::Mattermost, &client, &clock),
        wrap(rocketchat::RocketChat, &client, &clock),
        wrap(matrix::Matrix, &client, &clock),
        wrap(ntfy::Ntfy, &client, &clock),
        wrap(
            pushover::Pushover {
                endpoint: endpoints.pushover.clone(),
            },
            &client,
            &clock,
        ),
        wrap(gotify::Gotify, &client, &clock),
        wrap(
            pushbullet::Pushbullet {
                endpoint: endpoints.pushbullet.clone(),
            },
            &client,
            &clock,
        ),
        wrap(
            pagerduty::PagerDuty {
                endpoint: endpoints.pagerduty.clone(),
            },
            &client,
            &clock,
        ),
        wrap(
            opsgenie::Opsgenie {
                us: endpoints.opsgenie_us.clone(),
                eu: endpoints.opsgenie_eu.clone(),
            },
            &client,
            &clock,
        ),
        wrap(
            twilio::Twilio {
                base: endpoints.twilio.clone(),
            },
            &client,
            &clock,
        ),
    ]
}

// ---- shared helpers of the channel files ----

/// The longest URL a config field takes (`MAX_URL_CHARS` of `config`).
pub(crate) const URL_MAX: u32 = 2048;

/// A kind's description: no incident, no group rule (a file that has either sets it with struct update).
pub(crate) fn kind_spec(
    kind: &'static str,
    label: &'static str,
    docs_url: Option<&'static str>,
    fields: Vec<FieldSpec>,
) -> KindSpec {
    KindSpec {
        kind,
        label,
        docs_url,
        raises_incident: false,
        fields,
        at_most_one_of: Vec::new(),
    }
}

/// A POST of `body` as JSON.
pub(crate) fn post_json(
    url: Url,
    headers: Vec<(&'static str, String)>,
    body: &Value,
) -> HttpRequest {
    HttpRequest {
        method: Method::Post,
        url,
        headers,
        basic_auth: None,
        body: Body::Json(serde_json::to_vec(body).unwrap_or_default()),
    }
}

/// `base` with `segments` appended to its path (each percent-encoded as one segment), without query or fragment.
pub(crate) fn join_path(base: &Url, segments: &[&str]) -> Result<Url, ChannelError> {
    let mut url = base.clone();
    url.set_query(None);
    url.set_fragment(None);
    {
        let Ok(mut path) = url.path_segments_mut() else {
            return Err(ChannelError::invalid_config("url cannot take a path"));
        };
        path.pop_if_empty();
        path.extend(segments);
    }
    Ok(url)
}

/// A fixed endpoint of a service as a URL (a bad one is a build error of the adapter's wiring, not of the channel's config).
pub(crate) fn endpoint(text: &str) -> Result<Url, ChannelError> {
    Url::parse(text).map_err(|_| ChannelError::invalid_config("the service endpoint is not a URL"))
}

/// `field` of the JSON object in `body`, when it is a string.
pub(crate) fn json_str(body: &[u8], field: &str) -> Option<String> {
    let value: Value = serde_json::from_slice(body).ok()?;
    value
        .get(field)?
        .as_str()
        .map(|s| s.chars().take(200).collect())
}

/// Whether the parsed host of `url` is one of `hosts` (exact, lowercase; the parser lowercases) and the path starts with `prefix`. The
/// local-test policy skips the host rule (the stub server is on loopback).
pub(crate) fn host_and_path_ok(
    url: &Url,
    policy: &HttpPolicy,
    hosts: &[&str],
    prefix: &str,
) -> bool {
    policy.is_local_test()
        || (url.host_str().is_some_and(|h| hosts.contains(&h)) && url.path().starts_with(prefix))
}
