//! The two exchanges of the backend's OWN client with the provider: the token endpoint (login, code exchange, refresh:
//! `exchange_oidc_token`) and userinfo (`fetch_oidc_profile`). What stays with the caller (the facade functions keep their names):
//! the refusal to forward an MCP token to the provider (it runs BEFORE the port is called), the trimming / lower-casing of the
//! profile's e-mail and its emptiness check, and the emptiness check of the token set.

use reqwest::StatusCode;
use serde::Deserialize;
use vezha_application::{
    IdentityError, IdentityErrorKind, IdentityStep, TokenGrant, TokenSet, UserProfile,
};

use crate::provider::{Failure, KeycloakIdentity, typed_body};

const TOKEN_ENDPOINT: Failure = Failure {
    step: IdentityStep::TokenExchange,
    transport_log: "failed to call OIDC token endpoint",
    status_log: "OIDC token endpoint returned non-success",
};
const USERINFO: Failure = Failure {
    step: IdentityStep::Userinfo,
    transport_log: "failed to call OIDC userinfo endpoint",
    status_log: "OIDC userinfo endpoint returned non-success",
};

/// The token endpoint's answer, read as the backend reads it: the access token is required, the refresh token and the lifetime
/// default (an absent field, but not a `null`).
#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: String,
    #[serde(default)]
    expires_in: i64,
}

/// The userinfo answer: `sub` is required, the rest defaults, `email_verified` reads leniently (see [`email_verified`]).
#[derive(Deserialize)]
struct UserInfo {
    sub: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    name: String,
    #[serde(default, deserialize_with = "email_verified")]
    email_verified: bool,
}

/// The provider's `email_verified` assertion: `true` only for the JSON boolean `true` or the string `"true"` (some providers
/// send the claim as a string); every other value, including a missing or malformed one, is `false` (fail closed).
fn email_verified<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(match value {
        serde_json::Value::Bool(flag) => flag,
        serde_json::Value::String(text) => text.trim().eq_ignore_ascii_case("true"),
        _ => false,
    })
}

/// The form fields of a grant, in the order the backend builds them (the client id and secret follow). The two OPTIONAL fields, the
/// password grant's `scope` and the code grant's `code_verifier`, are left out when empty, as the reference's form (the fields as the
/// handler gave them) left out a field it did not have: a real Keycloak refuses `scope=` (401) where it accepts no `scope` at all.
pub(crate) fn grant_form(grant: &TokenGrant) -> Vec<(&'static str, &str)> {
    match grant {
        TokenGrant::Password {
            username,
            password,
            scope,
        } => {
            let mut form = vec![
                ("grant_type", "password"),
                ("username", username.as_str()),
                ("password", password.as_str()),
            ];
            if !scope.is_empty() {
                form.push(("scope", scope.as_str()));
            }
            form
        }
        TokenGrant::AuthorizationCode {
            code,
            code_verifier,
            redirect_uri,
        } => {
            let mut form = vec![
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
            ];
            if !code_verifier.is_empty() {
                form.push(("code_verifier", code_verifier.as_str()));
            }
            form.push(("redirect_uri", redirect_uri.as_str()));
            form
        }
        TokenGrant::RefreshToken { refresh_token } => vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
        ],
    }
}

impl KeycloakIdentity {
    /// `POST {token_url}` with the grant's form plus the client id (and secret, when the client is confidential). 400 and 401
    /// are the provider refusing the credential itself: `Rejected`, and the body is not read.
    pub(crate) async fn token_endpoint(
        &self,
        grant: &TokenGrant,
    ) -> Result<TokenSet, IdentityError> {
        let mut form = grant_form(grant);
        form.push(("client_id", self.cfg.client_id.as_str()));
        if let Some(secret) = &self.cfg.client_secret {
            form.push(("client_secret", secret.as_str()));
        }
        let response = self
            .exchange(
                self.http.client.post(&self.cfg.token_url).form(&form),
                &TOKEN_ENDPOINT,
                &[StatusCode::BAD_REQUEST, StatusCode::UNAUTHORIZED],
            )
            .await?;
        let status = response.status();
        if status == StatusCode::BAD_REQUEST || status == StatusCode::UNAUTHORIZED {
            return Err(IdentityError::new(
                IdentityStep::TokenExchange,
                IdentityErrorKind::Rejected,
            ));
        }
        let token: TokenResponse = typed_body(
            response,
            IdentityStep::TokenExchange,
            "failed to parse OIDC token response",
        )
        .await?;
        Ok(TokenSet {
            access_token: token.access_token,
            refresh_token: token.refresh_token,
            expires_in: token.expires_in,
        })
    }

    /// `GET {userinfo_url}` with the bearer token. 401 and 403 are the provider not accepting the token: `Rejected`.
    pub(crate) async fn userinfo_endpoint(
        &self,
        access_token: &str,
    ) -> Result<UserProfile, IdentityError> {
        let response = self
            .exchange(
                self.http
                    .client
                    .get(&self.cfg.userinfo_url)
                    .bearer_auth(access_token),
                &USERINFO,
                &[StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN],
            )
            .await?;
        let status = response.status();
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(IdentityError::new(
                IdentityStep::Userinfo,
                IdentityErrorKind::Rejected,
            ));
        }
        let info: UserInfo = typed_body(
            response,
            IdentityStep::Userinfo,
            "failed to parse OIDC userinfo response",
        )
        .await?;
        Ok(UserProfile {
            sub: info.sub,
            email: info.email,
            name: info.name,
            email_verified: info.email_verified,
        })
    }
}
