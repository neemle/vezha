// VEZHA-208 S7b-2: the composition root of the notification-channel use cases of a cluster. ONE place builds, once per process of the
// business API, the pieces `ChannelService` stands on:
//
// | piece | built from |
// |---|---|
// | the HTTP client policy | `HttpPolicy::strict()` plus the operator's allow-list of PRIVATE networks, `NOTIFY_ALLOW_PRIVATE_NETWORKS` (default: empty) |
// | the registry | `ChannelRegistry::new(all_channels(client, clock))`, built once |
// | the secret cipher | the key ring of `VEZHA_SECRET_KEYS` or `VEZHA_SECRET_KEYS_FILE` (`AesGcmCipher`), or `DisabledSecretCipher` when neither is set |
// | the repositories | `PgNotificationRepositories::lazy` on a pool of their OWN (at most `NOTIFICATION_POOL_MAX_SIZE` = 2 connections) |
// | the use cases | `ChannelService::new(repo, log, registry, clock, SendLimits)` |
//
// Only the business API builds them (`open_pg_adapters` is called by `run_business_api` and by the tests that stand up its state): the
// notification worker, the alert evaluator, the agent gateway modes and every other `MODE` build NOTHING of this, and so open no
// notification pool (S7d wires the worker onto `ChannelService::send` and gives it its own pool then).
//
// What is NOT configurable: the loopback, link-local (the metadata services), multicast and reserved ranges, and the metadata addresses
// of the cloud providers can never be re-allowed by the allow-list (S7a QA F-1, F-2: `BlockClass::re_allowable`); the `http` scheme and
// loopback are the test-only `HttpPolicy::local_test` override, which no production line names (the dependency guard of the adapter).

use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use vezha_adapter_crypto::{AesGcmCipher, KeyRing, Zeroizing};
use vezha_adapter_notify_http::{Cidr, HttpClient, HttpPolicy, all_channels};
use vezha_adapter_postgres::{PgConfig, PgNotificationRepositories};
use vezha_application::{
    ChannelRegistry, ChannelService, Clock, DisabledSecretCipher, SecretCipher, SendLimits,
};

/// The environment variable that holds the secret keys themselves: `<key id>:<base64 of 32 bytes>` entries, the first the primary
/// (see `vezha_adapter_crypto::KeyRing`). For development; a deployment mounts a secret FILE ([`SECRET_KEYS_FILE_ENV`]).
pub(crate) const SECRET_KEYS_ENV: &str = "VEZHA_SECRET_KEYS";

/// The path of a file that holds the same text (a Swarm or Kubernetes secret mounted as a file): read once, at start.
pub(crate) const SECRET_KEYS_FILE_ENV: &str = "VEZHA_SECRET_KEYS_FILE";

/// The private networks a self-hosted chat or push server may live in: a comma- or space-separated list of CIDRs (`10.0.0.0/8`,
/// `fd00::/8`). Empty or unset: none, every private address stays refused.
pub(crate) const PRIVATE_NETWORKS_ENV: &str = "NOTIFY_ALLOW_PRIVATE_NETWORKS";

/// What the deployment configured for the channels, read once at start (a value, so the tests make their own).
pub(crate) struct ChannelSettings {
    /// The secret cipher: the real one with a key ring, the refusing one without.
    pub(crate) cipher: Arc<dyn SecretCipher>,
    /// Whether a key ring is configured (the start logs which).
    pub(crate) cipher_configured: bool,
    /// The operator's allow-list of private networks.
    pub(crate) private_networks: Vec<Cidr>,
}

/// The allow-list of `NOTIFY_ALLOW_PRIVATE_NETWORKS`: every entry must be a CIDR (`address/prefix`), or the start is refused naming the
/// entry's position (a list that was meant to be narrow must not silently become empty, nor silently drop an entry).
pub(crate) fn parse_private_networks(text: &str) -> Result<Vec<Cidr>> {
    text.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|item| !item.is_empty())
        .enumerate()
        .map(|(index, item)| {
            Cidr::parse(item).ok_or_else(|| {
                anyhow!(
                    "{PRIVATE_NETWORKS_ENV}: entry {} is not a CIDR (address/prefix)",
                    index + 1
                )
            })
        })
        .collect()
}

/// The settings from the environment (`lookup`) and the file system (`read_file`, the key file). A configuration that cannot be used
/// ends the start with the NAME of the problem and never a key: both key sources set, an unreadable file, a key text the ring refuses.
pub(crate) fn channel_settings_from(
    lookup: &dyn Fn(&str) -> Option<String>,
    read_file: &dyn Fn(&str) -> std::io::Result<String>,
) -> Result<ChannelSettings> {
    let nonblank = |key: &str| lookup(key).filter(|value| !value.trim().is_empty());
    let keys = nonblank(SECRET_KEYS_ENV).map(Zeroizing::new);
    let key_file = nonblank(SECRET_KEYS_FILE_ENV);
    let key_text: Option<Zeroizing<String>> = match (keys, key_file) {
        (Some(_), Some(_)) => bail!(
            "{SECRET_KEYS_ENV} and {SECRET_KEYS_FILE_ENV} are both set: configure the secret keys in one place"
        ),
        (Some(text), None) => Some(text),
        (None, Some(path)) => Some(Zeroizing::new(read_file(path.trim()).map_err(|e| {
            anyhow!(
                "{SECRET_KEYS_FILE_ENV}: the key file cannot be read ({})",
                e.kind()
            )
        })?)),
        (None, None) => None,
    };
    let (cipher, cipher_configured): (Arc<dyn SecretCipher>, bool) = match key_text {
        Some(text) => {
            let ring = KeyRing::parse(&text)
                .map_err(|e| anyhow!("the secret keys cannot be used: {e}"))?;
            (Arc::new(AesGcmCipher::new(ring)), true)
        }
        None => (Arc::new(DisabledSecretCipher), false),
    };
    let private_networks = match nonblank(PRIVATE_NETWORKS_ENV) {
        Some(text) => parse_private_networks(&text)?,
        None => Vec::new(),
    };
    Ok(ChannelSettings {
        cipher,
        cipher_configured,
        private_networks,
    })
}

/// [`channel_settings_from`] over the process environment and the real file system.
pub(crate) fn channel_settings_from_env() -> Result<ChannelSettings> {
    channel_settings_from(&super::config::env_lookup, &|path| {
        std::fs::read_to_string(path)
    })
}

/// The bounds of one send of the use cases: the worker's (`notify::NOTIFY_HTTP_*`), so a test send and a delivery are held to the same.
pub(crate) const SEND_LIMITS: SendLimits = SendLimits {
    connect_timeout: crate::notify::NOTIFY_HTTP_CONNECT_TIMEOUT,
    total_timeout: crate::notify::NOTIFY_HTTP_TOTAL_TIMEOUT,
};

/// The registry of all the HTTP channels over ONE client with the policy of `settings` (the production policy: https only, no private
/// address but the operator's allow-list, never loopback, link-local or metadata).
pub(crate) fn channel_registry(
    policy: HttpPolicy,
    clock: Arc<dyn Clock>,
) -> Result<Arc<ChannelRegistry>> {
    let client = Arc::new(HttpClient::new(policy));
    let registry = ChannelRegistry::new(all_channels(client, clock))
        .map_err(|e| anyhow!("the notification channel registry cannot be built: {e}"))?;
    Ok(Arc::new(registry))
}

/// The use cases over the notification repositories on a pool of their own (lazy: nothing is dialled until the first call), with the
/// registry built from `settings`. THE one `PgNotificationRepositories::lazy` of the backend.
pub(crate) fn compose_channel_service(
    notification_pool: &PgConfig,
    settings: &ChannelSettings,
    clock: Arc<dyn Clock>,
) -> Result<Arc<ChannelService>> {
    let policy =
        HttpPolicy::strict().with_allowed_private_networks(settings.private_networks.clone());
    let registry = channel_registry(policy, clock.clone())?;
    compose_channel_service_with(notification_pool, settings, registry, clock)
}

/// [`compose_channel_service`] over a registry the caller made (the seam of the tests that talk to a stub on loopback).
pub(crate) fn compose_channel_service_with(
    notification_pool: &PgConfig,
    settings: &ChannelSettings,
    registry: Arc<ChannelRegistry>,
    clock: Arc<dyn Clock>,
) -> Result<Arc<ChannelService>> {
    let repositories = PgNotificationRepositories::lazy(
        notification_pool,
        registry.clone(),
        settings.cipher.clone(),
    )
    .map_err(|e| anyhow!("the notification repositories cannot be built: {e}"))?;
    Ok(Arc::new(ChannelService::new(
        Arc::new(repositories.channels.clone()),
        Arc::new(repositories.channels),
        registry,
        clock,
        SEND_LIMITS,
    )))
}
