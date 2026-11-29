//! The settings of the adapter: what the backend reads from `OIDC_*` / `KEYCLOAK_*` (`OidcSettings`) and what it derives from them
//! (`build_oidc_config_from`, `parse_keycloak_base_and_realm`), as values. The derivation is copied step for step, so the URLs
//! the adapter calls are the ones the backend builds today (pinned by `config_tests.rs` against the backend's own literals).
//!
//! Secrets (the client secret, the service client secret, the admin password) never reach a `Debug`, a `Display` or a log
//! line: both structs implement `Debug` by hand and show only whether a secret is set.

use std::fmt;
use std::time::Duration;

use tracing::warn;

/// The bound on ONE call to the identity provider (userinfo, JWKS, token, admin API): `OIDC_HTTP_TIMEOUT` of the backend.
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// The leeway `jsonwebtoken` gives the `exp` check by default (`Validation::new`), which `verify_admin_role` has always used:
/// a token is still accepted this long after its expiry. Kept as is (M1); a settable value so a contract test can run with 0.
pub const DEFAULT_TOKEN_LEEWAY: Duration = Duration::from_secs(60);

/// The DEFAULT lifetime of the cached key set: a key withdrawn at the identity provider stops verifying admin tokens after this
/// long. `OIDC_JWKS_TTL_SECONDS` overrides it within [`JWKS_TTL_MIN`]..=[`JWKS_TTL_MAX`].
pub const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);

/// Floor of `OIDC_JWKS_TTL_SECONDS` (a value below is raised to it).
pub const JWKS_TTL_MIN: Duration = Duration::from_secs(60);

/// Ceiling of `OIDC_JWKS_TTL_SECONDS` (a value above is lowered to it).
pub const JWKS_TTL_MAX: Duration = Duration::from_secs(3600);

/// After a FAILED fetch of the key set the identity provider is not asked again for this long: while it is slow or down every
/// authenticated request that reaches `verify_admin_role` would otherwise retry the fetch (10 s each) one after the other.
pub const JWKS_FAILURE_BACKOFF: Duration = Duration::from_secs(10);

/// A kid the fresh cache lacks forces a refetch (a key rotation), but at most this many times per [`JWKS_UNKNOWN_KID_WINDOW`] per
/// adapter; past it the token is "could not verify" without a call to the provider.
pub const JWKS_UNKNOWN_KID_BURST: u32 = 8;

/// The window of [`JWKS_UNKNOWN_KID_BURST`].
pub const JWKS_UNKNOWN_KID_WINDOW: Duration = Duration::from_secs(60);

/// One "could not verify the admin role" warning per this long.
pub const ADMIN_UNVERIFIED_WARN_WINDOW: Duration = Duration::from_secs(60);

/// The realm role whose presence in a token's `realm_access.roles` makes a platform admin.
pub const PLATFORM_ADMIN_REALM_ROLE: &str = "platform-admin";

/// The most bytes the adapter reads of ONE answer of the provider (a token response, userinfo, a user, a role, a key set). A real
/// answer is a few kilobytes; the reference code read without a bound (up to the timeout), so a hostile or broken server could
/// make it buffer gigabytes. An answer past the bound is `Unparsable`, a key set past it is "could not verify".
pub const MAX_BODY_BYTES: usize = 1 << 20;

/// Why [`KeycloakConfig::from_settings`] refused the settings. `Display` is the text the backend's `build_oidc_config_from`
/// gives today.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// Neither a service client (`KEYCLOAK_SERVICE_CLIENT_ID`) nor an admin user (`KEYCLOAK_ADMIN`) is set: the admin API could
    /// never be called.
    MissingAdminCredentials,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::MissingAdminCredentials => {
                f.write_str("missing KEYCLOAK_SERVICE_CLIENT_ID or KEYCLOAK_ADMIN")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

/// The raw settings, one field per environment variable the backend reads (`OidcSettings`), already trimmed and defaulted by
/// the caller (`first_present`). `scope` is not here: the caller puts it into the [`vezha_application::TokenGrant`].
#[derive(Clone)]
pub struct KeycloakSettings {
    /// `OIDC_ISSUER_URL` (`http://keycloak:8080/realms/vezha`).
    pub issuer_url: String,
    /// `OIDC_CLIENT_ID`.
    pub client_id: String,
    /// `OIDC_CLIENT_SECRET` (a confidential client; none for a public one). A secret.
    pub client_secret: Option<String>,
    /// `OIDC_EXTERNAL_ISSUER_URL`: the browser-facing issuer a token may carry; defaults to the issuer.
    pub external_issuer_url: Option<String>,
    /// `OIDC_TOKEN_URL`; defaults to `{issuer}/protocol/openid-connect/token`.
    pub token_url: Option<String>,
    /// `OIDC_USERINFO_URL`; defaults to `{issuer}/protocol/openid-connect/userinfo`.
    pub userinfo_url: Option<String>,
    /// `OIDC_JWKS_URL`; defaults to `{issuer}/protocol/openid-connect/certs`.
    pub jwks_url: Option<String>,
    /// `KEYCLOAK_SERVICE_CLIENT_ID`.
    pub service_client_id: Option<String>,
    /// `KEYCLOAK_SERVICE_CLIENT_SECRET`. A secret.
    pub service_client_secret: Option<String>,
    /// `KEYCLOAK_ADMIN` (empty when unset).
    pub admin_username: String,
    /// `KEYCLOAK_ADMIN_PASSWORD` (empty when unset). A secret.
    pub admin_password: String,
    /// `OIDC_AUDIENCE`, as [`audiences_from_setting`] reads it; empty = the audience is not checked.
    pub audiences: Vec<String>,
    /// `OIDC_JWKS_TTL_SECONDS`, as [`jwks_ttl_from_setting`] reads it.
    pub jwks_ttl: Duration,
    /// The bound of one call ([`DEFAULT_HTTP_TIMEOUT`]; the backend's test profile asks for a longer one).
    pub http_timeout: Duration,
    /// The `exp` leeway of the local token check ([`DEFAULT_TOKEN_LEEWAY`]).
    pub token_leeway: Duration,
}

impl KeycloakSettings {
    /// The two required settings and the defaults of every other one.
    pub fn new(issuer_url: impl Into<String>, client_id: impl Into<String>) -> Self {
        KeycloakSettings {
            issuer_url: issuer_url.into(),
            client_id: client_id.into(),
            client_secret: None,
            external_issuer_url: None,
            token_url: None,
            userinfo_url: None,
            jwks_url: None,
            service_client_id: None,
            service_client_secret: None,
            admin_username: String::new(),
            admin_password: String::new(),
            audiences: Vec::new(),
            jwks_ttl: JWKS_CACHE_TTL,
            http_timeout: DEFAULT_HTTP_TIMEOUT,
            token_leeway: DEFAULT_TOKEN_LEEWAY,
        }
    }
}

fn secret(set: bool) -> &'static str {
    if set { "<set>" } else { "<unset>" }
}

/// A URL as the `Debug` of the settings shows it: scheme, host, port and path (see [`loggable_url`]). An operator may have written
/// the credentials of `user:password@host`, or a token in a query string, into a URL setting; `Debug` is the one place a whole
/// settings struct is printed. (QA of O3: the first version printed the URLs as they were given.)
fn url(url: &str) -> String {
    loggable_url(url)
}

fn opt_url(url: &Option<String>) -> Option<String> {
    url.as_deref().map(loggable_url)
}

impl fmt::Debug for KeycloakSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeycloakSettings")
            .field("issuer_url", &url(&self.issuer_url))
            .field("client_id", &self.client_id)
            .field("client_secret", &secret(self.client_secret.is_some()))
            .field("external_issuer_url", &opt_url(&self.external_issuer_url))
            .field("token_url", &opt_url(&self.token_url))
            .field("userinfo_url", &opt_url(&self.userinfo_url))
            .field("jwks_url", &opt_url(&self.jwks_url))
            .field("service_client_id", &self.service_client_id)
            .field(
                "service_client_secret",
                &secret(self.service_client_secret.is_some()),
            )
            .field("admin_username", &self.admin_username)
            .field("admin_password", &secret(!self.admin_password.is_empty()))
            .field("audiences", &self.audiences)
            .field("jwks_ttl", &self.jwks_ttl)
            .field("http_timeout", &self.http_timeout)
            .field("token_leeway", &self.token_leeway)
            .finish()
    }
}

/// The resolved configuration: every URL the adapter calls, derived from the issuer exactly as `build_oidc_config_from` does.
#[derive(Clone)]
pub struct KeycloakConfig {
    pub(crate) issuer_url: String,
    pub(crate) external_issuer_url: String,
    pub(crate) token_url: String,
    pub(crate) userinfo_url: String,
    pub(crate) jwks_url: String,
    pub(crate) client_id: String,
    pub(crate) client_secret: Option<String>,
    pub(crate) admin_base_url: String,
    pub(crate) realm: String,
    pub(crate) admin_username: String,
    pub(crate) admin_password: String,
    pub(crate) service_client_id: Option<String>,
    pub(crate) service_client_secret: Option<String>,
    pub(crate) audiences: Vec<String>,
    pub(crate) jwks_ttl: Duration,
    pub(crate) http_timeout: Duration,
    pub(crate) token_leeway: Duration,
}

impl KeycloakConfig {
    /// Resolves `settings`: the issuer loses its trailing slashes, the external issuer defaults to it, the three endpoint URLs
    /// default to `{issuer}/protocol/openid-connect/{token,userinfo,certs}`, and the admin base URL and the realm are split off
    /// the issuer. Refused (as the backend does) when no admin credential at all is configured.
    pub fn from_settings(settings: KeycloakSettings) -> Result<Self, ConfigError> {
        let KeycloakSettings {
            issuer_url,
            client_id,
            client_secret,
            external_issuer_url,
            token_url,
            userinfo_url,
            jwks_url,
            service_client_id,
            service_client_secret,
            admin_username,
            admin_password,
            audiences,
            jwks_ttl,
            http_timeout,
            token_leeway,
        } = settings;
        let issuer = issuer_url.trim_end_matches('/');
        let external_issuer_url = external_issuer_url.unwrap_or_else(|| issuer.to_string());
        let token_url =
            token_url.unwrap_or_else(|| format!("{issuer}/protocol/openid-connect/token"));
        let userinfo_url =
            userinfo_url.unwrap_or_else(|| format!("{issuer}/protocol/openid-connect/userinfo"));
        let jwks_url =
            jwks_url.unwrap_or_else(|| format!("{issuer}/protocol/openid-connect/certs"));
        if service_client_id.is_none() && admin_username.is_empty() {
            return Err(ConfigError::MissingAdminCredentials);
        }
        let (admin_base_url, realm) = parse_keycloak_base_and_realm(issuer);
        Ok(KeycloakConfig {
            issuer_url: issuer.to_string(),
            external_issuer_url,
            token_url,
            userinfo_url,
            jwks_url,
            client_id,
            client_secret,
            admin_base_url,
            realm,
            admin_username,
            admin_password,
            service_client_id,
            service_client_secret,
            audiences,
            jwks_ttl,
            http_timeout,
            token_leeway,
        })
    }

    /// The issuer, as tokens carry it (no trailing slash).
    pub fn issuer_url(&self) -> &str {
        &self.issuer_url
    }

    /// The browser-facing issuer, the second one a token may carry.
    pub fn external_issuer_url(&self) -> &str {
        &self.external_issuer_url
    }

    /// The token endpoint of the backend's own client (login, code exchange, refresh).
    pub fn token_url(&self) -> &str {
        &self.token_url
    }

    /// The userinfo endpoint.
    pub fn userinfo_url(&self) -> &str {
        &self.userinfo_url
    }

    /// The key-set endpoint.
    pub fn jwks_url(&self) -> &str {
        &self.jwks_url
    }

    /// The base of the admin API and of the admin token endpoint (the issuer up to `/realms/`).
    pub fn admin_base_url(&self) -> &str {
        &self.admin_base_url
    }

    /// The realm name (what follows `/realms/` in the issuer; `vezha` when the issuer has no such part).
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// The bound of one call to the provider (what the composition root asked for: `OIDC_HTTP_TIMEOUT`).
    pub fn http_timeout(&self) -> Duration {
        self.http_timeout
    }

    /// The `exp` leeway of the local token check.
    pub fn token_leeway(&self) -> Duration {
        self.token_leeway
    }

    /// How long a fetched key set is trusted.
    pub fn jwks_ttl(&self) -> Duration {
        self.jwks_ttl
    }

    /// The configured audiences (`OIDC_AUDIENCE`); empty = the audience is not checked.
    pub fn audiences(&self) -> &[String] {
        &self.audiences
    }

    /// `{admin_base_url}/admin/realms/{realm}{path}`: one admin API call (`keycloak_admin_request`).
    pub fn admin_url(&self, path: &str) -> String {
        format!(
            "{}/admin/realms/{}{}",
            self.admin_base_url, self.realm, path
        )
    }

    /// Whether the admin token comes from the service account (both its id and its secret are set: client credentials) and not
    /// from the admin user's password (`request_keycloak_admin_token`).
    pub fn uses_service_account(&self) -> bool {
        self.service_client_id.is_some() && self.service_client_secret.is_some()
    }

    /// The URL and the form fields of the admin token request: client credentials in the realm when the service account is
    /// complete, else the password grant of `admin-cli` in the `master` realm.
    pub(crate) fn admin_token_request(&self) -> (String, Vec<(&'static str, &str)>) {
        if let (Some(cid), Some(csecret)) = (&self.service_client_id, &self.service_client_secret) {
            (
                format!(
                    "{}/realms/{}/protocol/openid-connect/token",
                    self.admin_base_url, self.realm,
                ),
                vec![
                    ("grant_type", "client_credentials"),
                    ("client_id", cid.as_str()),
                    ("client_secret", csecret.as_str()),
                ],
            )
        } else {
            (
                format!(
                    "{}/realms/master/protocol/openid-connect/token",
                    self.admin_base_url,
                ),
                vec![
                    ("grant_type", "password"),
                    ("client_id", "admin-cli"),
                    ("username", self.admin_username.as_str()),
                    ("password", self.admin_password.as_str()),
                ],
            )
        }
    }

    /// The admin token URL (see [`KeycloakConfig::uses_service_account`]).
    pub fn admin_token_url(&self) -> String {
        self.admin_token_request().0
    }
}

impl fmt::Debug for KeycloakConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeycloakConfig")
            .field("issuer_url", &url(&self.issuer_url))
            .field("external_issuer_url", &url(&self.external_issuer_url))
            .field("token_url", &url(&self.token_url))
            .field("userinfo_url", &url(&self.userinfo_url))
            .field("jwks_url", &url(&self.jwks_url))
            .field("client_id", &self.client_id)
            .field("client_secret", &secret(self.client_secret.is_some()))
            .field("admin_base_url", &url(&self.admin_base_url))
            .field("realm", &self.realm)
            .field("admin_username", &self.admin_username)
            .field("admin_password", &secret(!self.admin_password.is_empty()))
            .field("service_client_id", &self.service_client_id)
            .field(
                "service_client_secret",
                &secret(self.service_client_secret.is_some()),
            )
            .field("audiences", &self.audiences)
            .field("jwks_ttl", &self.jwks_ttl)
            .field("http_timeout", &self.http_timeout)
            .field("token_leeway", &self.token_leeway)
            .finish()
    }
}

/// A URL as a log line may show it: scheme, host, port and path. Credentials (`user:password@`), the query and the fragment are
/// dropped (an operator can put a secret in any of them), and a text that is not a URL is not shown at all.
pub(crate) fn loggable_url(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(parsed) => {
            let mut out = format!("{}://", parsed.scheme());
            if let Some(host) = parsed.host_str() {
                out.push_str(host);
            }
            if let Some(port) = parsed.port() {
                out.push_str(&format!(":{port}"));
            }
            out.push_str(parsed.path());
            out
        }
        Err(_) => "<not a URL>".to_string(),
    }
}

/// Splits an issuer URL into the admin base and the realm (`parse_keycloak_base_and_realm`): `http://kc:8080/realms/vezha` is
/// `("http://kc:8080", "vezha")`; an issuer with no `/realms/` part is its own base and the realm `vezha`.
pub fn parse_keycloak_base_and_realm(issuer: &str) -> (String, String) {
    if let Some(idx) = issuer.find("/realms/") {
        let base = issuer[..idx].to_string();
        let realm = issuer[idx + 8..].to_string();
        (base, realm)
    } else {
        (issuer.to_string(), "vezha".to_string())
    }
}

/// `OIDC_JWKS_TTL_SECONDS` as a lifetime: absent or unparsable -> [`JWKS_CACHE_TTL`] (an unparsable value is logged), anything
/// else clamped to [`JWKS_TTL_MIN`]..=[`JWKS_TTL_MAX`].
pub fn jwks_ttl_from_setting(raw: Option<&str>) -> Duration {
    let Some(raw) = raw else {
        return JWKS_CACHE_TTL;
    };
    match raw.trim().parse::<u64>() {
        Ok(seconds) => Duration::from_secs(seconds).clamp(JWKS_TTL_MIN, JWKS_TTL_MAX),
        Err(_) => {
            warn!("OIDC_JWKS_TTL_SECONDS is not a whole number of seconds; using the default");
            JWKS_CACHE_TTL
        }
    }
}

/// `OIDC_AUDIENCE`: comma-separated, blanks dropped.
pub fn audiences_from_setting(raw: Option<&str>) -> Vec<String> {
    raw.map(|list| {
        list.split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(str::to_string)
            .collect()
    })
    .unwrap_or_default()
}
