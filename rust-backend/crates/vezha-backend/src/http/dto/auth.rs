// VEZHA-37: the auth request / response structs (slice H1).

use crate::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RegisterRequest {
    pub(crate) email: String,
    pub(crate) password: String,
    pub(crate) name: String,
}

#[derive(Deserialize)]
pub(crate) struct LoginRequest {
    pub(crate) email: String,
    pub(crate) password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RefreshRequest {
    /// VEZHA-64 (7): `refreshToken` (the wire name of every client so far) and `refresh_token`
    /// (the snake_case the other request fields use) are both read.
    #[serde(alias = "refresh_token")]
    pub(crate) refresh_token: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuthResponse {
    pub(crate) access_token: String,
    pub(crate) refresh_token: String,
    pub(crate) expires_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OidcConfigResponse {
    pub(crate) issuer_url: String,
    pub(crate) client_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuthMeResponse {
    pub(crate) id: String,
    pub(crate) email: String,
    pub(crate) name: String,
    pub(crate) is_platform_admin: bool,
}

#[derive(Deserialize)]
pub(crate) struct OidcTokenResponse {
    pub(crate) access_token: String,
    #[serde(default)]
    pub(crate) refresh_token: String,
    #[serde(default)]
    pub(crate) expires_in: i64,
}

#[derive(Deserialize)]
pub(crate) struct OidcUserInfoResponse {
    pub(crate) sub: String,
    #[serde(default)]
    pub(crate) email: String,
    #[serde(default)]
    pub(crate) name: String,
    /// The identity provider's `email_verified` assertion (VEZHA-70). Absent, `false`, `null`
    /// or anything that is not a true assertion reads as `false` (fail closed): only a verified
    /// e-mail may accept a pending cluster invitation.
    #[serde(default, deserialize_with = "deserialize_email_verified")]
    pub(crate) email_verified: bool,
}

pub(crate) fn deserialize_email_verified<'de, D>(deserializer: D) -> Result<bool, D::Error>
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

#[derive(serde::Deserialize)]
pub(crate) struct OidcExchangeRequest {
    pub(crate) code: String,
    pub(crate) code_verifier: String,
    pub(crate) redirect_uri: String,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OidcExchangeResponse {
    pub(crate) user: AuthMeResponse,
}
