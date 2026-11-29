//! `TokenVerifier`: userinfo (delegated to `oidc.rs`) and `verify_admin_role`, the local check of an access token's signature
//! against the provider's key set and the reading of the `platform-admin` role from it (VEZHA-213, VEZHA-219, VEZHA-55).
//!
//! Only [`AdminVerdict::Admin`] elevates. The verdicts, as the reference code answers them:
//!
//! `NotAdmin` (a decision; the stored flag follows it): the token has no `kid` header or its header does not parse (`alg: none`
//! is a header that does not parse: the algorithm enum has no such member); the key set (fresh or just fetched) has no key for the
//! `kid`; the signature, the `exp`, the issuer or the claim types fail (a failed authentication, whatever the algorithm: only RS256
//! is accepted, so an `HS256` token signed with the public key is refused too); `realm_access.roles` is present and does not
//! contain `platform-admin`.
//!
//! `NoClaim` (the token is valid and silent: not elevated, nothing is written): no `realm_access.roles` at all; or `OIDC_AUDIENCE`
//! is set and the token is for none of the configured audiences (`aud`, or `azp`).
//!
//! `Unknown` (the token was NOT checked: not elevated, nothing is written): the key set could not be fetched or parsed or holds no
//! usable RSA key (the cache is left as it was).
//!
//! The issuer is either of the two configured ones (the internal and the external URL: a token carries the one the client reached
//! the provider by) and it is REQUIRED: the reference code checked it only when the token had one (see the hardening note at the
//! validation below). `nbf` is NOT checked (`Validation::new` leaves it off: kept as it is, see the findings in
//! `rust-backend/TESTING.md`); the `exp` leeway is the configured one (60 s by default, `jsonwebtoken`'s own).

use async_trait::async_trait;
use jsonwebtoken::{Algorithm, Validation};
use serde::Deserialize;
use tracing::warn;
use vezha_application::{AdminVerdict, IdentityError, TokenVerifier, UserProfile};

use crate::config::{ADMIN_UNVERIFIED_WARN_WINDOW, PLATFORM_ADMIN_REALM_ROLE};
use crate::jwks::JwksUnavailable;
use crate::provider::KeycloakIdentity;

#[derive(Deserialize)]
struct Claims {
    #[serde(default)]
    realm_access: Option<RealmAccess>,
    #[serde(default)]
    aud: Option<serde_json::Value>,
    #[serde(default)]
    azp: Option<String>,
}

#[derive(Deserialize)]
struct RealmAccess {
    #[serde(default)]
    roles: Option<Vec<String>>,
}

/// Whether a token's `aud` (a string or a list of strings) holds one of the configured audiences, or its `azp` is one of them. A
/// missing or malformed claim matches nothing.
pub fn token_audience_matches(
    configured: &[String],
    aud: Option<&serde_json::Value>,
    azp: Option<&str>,
) -> bool {
    let in_aud = match aud {
        Some(serde_json::Value::String(one)) => configured.iter().any(|c| c == one),
        Some(serde_json::Value::Array(list)) => list
            .iter()
            .filter_map(serde_json::Value::as_str)
            .any(|one| configured.iter().any(|c| c == one)),
        _ => false,
    };
    in_aud || azp.is_some_and(|azp| configured.iter().any(|c| c == azp))
}

impl KeycloakIdentity {
    /// The one warning of an `Unknown` verdict (rate limited): names the consequence for the operator and logs the cause (the key
    /// set URL and the fetch or parse error); never the token, never a claim.
    fn warn_unverified(&self, cause: &JwksUnavailable) {
        let Some(held_back) = self
            .unverified_warn
            .admit(std::time::Instant::now(), ADMIN_UNVERIFIED_WARN_WINDOW)
        else {
            return;
        };
        warn!(
            jwks_url = %crate::config::loggable_url(&self.cfg.jwks_url),
            cause = %cause.0,
            similar_warnings_held_back = held_back,
            "could not verify the admin role (JWKS unavailable); this request is not elevated \
             and the stored admin flag is left unchanged"
        );
    }

    pub(crate) async fn verdict(&self, token: &str) -> AdminVerdict {
        let header = match jsonwebtoken::decode_header(token) {
            Ok(header) => header,
            Err(_) => return AdminVerdict::NotAdmin,
        };
        let Some(kid) = header.kid else {
            return AdminVerdict::NotAdmin;
        };

        // The cache once; on a miss, the key set is fetched and looked at again. It is not fetched on every call: only when the
        // kid is not in the cache or the cache is older than its lifetime.
        let key = match self.jwks.key(&self.http, &self.cfg.jwks_url, &kid).await {
            Ok(Some(key)) => key,
            // The key set answered and does not publish this kid.
            Ok(None) => return AdminVerdict::NotAdmin,
            Err(unavailable) => {
                self.warn_unverified(&unavailable);
                return AdminVerdict::Unknown;
            }
        };

        let mut validation = Validation::new(Algorithm::RS256);
        validation.leeway = self.cfg.token_leeway.as_secs();
        validation.set_issuer(&[
            self.cfg.issuer_url.as_str(),
            self.cfg.external_issuer_url.as_str(),
        ]);
        // DELIBERATE HARDENING (the one place this verifier is stricter than the reference code): `set_issuer` alone checks the
        // issuer only when the token HAS one (the library's doc says `iss` must be added to the required claims to make it
        // required, and the reference code did not), so a correctly signed token with no `iss` was accepted. Keycloak always sets
        // it; a token without one is refused.
        validation.set_required_spec_claims(&["exp", "iss"]);
        // The library does not enforce `aud`: Keycloak puts the client id there only for tokens issued for this client, but
        // tokens issued for other clients of the realm (a CLI, kcadm, a service account) will not match. When the audience is
        // configured it is checked below, from the claims, once the signature has verified.
        validation.validate_aud = false;

        match jsonwebtoken::decode::<Claims>(token, &key, &validation) {
            Ok(data) => {
                // The audience set: the token must be for one of those audiences or issued to one of those clients. Anything
                // else gets no elevation and, like a client whose scope leaves the roles out, writes nothing: `NoClaim` (a token
                // of another client of the realm must not demote a stored admin). It never grants authentication.
                if !self.cfg.audiences.is_empty()
                    && !token_audience_matches(
                        &self.cfg.audiences,
                        data.claims.aud.as_ref(),
                        data.claims.azp.as_deref(),
                    )
                {
                    return AdminVerdict::NoClaim;
                }
                // No `realm_access.roles` at all: the token is silent, not a "no".
                let Some(roles) = data.claims.realm_access.and_then(|ra| ra.roles) else {
                    return AdminVerdict::NoClaim;
                };
                if roles.iter().any(|r| r == PLATFORM_ADMIN_REALM_ROLE) {
                    AdminVerdict::Admin
                } else {
                    AdminVerdict::NotAdmin
                }
            }
            // A failed authentication (signature, expiry, issuer, ...): not Unknown.
            Err(_) => AdminVerdict::NotAdmin,
        }
    }
}

#[async_trait]
impl TokenVerifier for KeycloakIdentity {
    async fn userinfo(&self, access_token: &str) -> Result<UserProfile, IdentityError> {
        self.userinfo_endpoint(access_token).await
    }

    async fn verify_admin_role(&self, token: &str) -> AdminVerdict {
        self.verdict(token).await
    }
}
