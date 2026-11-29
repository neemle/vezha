//! `IdentityAdmin` over the Keycloak admin REST API (`integration/keycloak.rs` of the backend, moved verbatim in behaviour):
//! the admin token (client credentials, else the admin user's password grant), create / block / unblock / delete a user, grant /
//! remove the `platform-admin` realm role, look a user up. Each call is the exchange the reference function makes: same method,
//! same URL, same headers, same JSON body, same statuses that count as a result, and the (step, kind) the backend maps to the
//! `ApiError` code it answers today (see the table in `rust-backend/TESTING.md`, `## VEZHA-36 O3`).

use async_trait::async_trait;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tracing::error;
use vezha_application::{
    AdminToken, IdentityAccount, IdentityAdmin, IdentityError, IdentityErrorKind, IdentityStep,
    IdentityUserId, NewIdentityUser, TokenGrant, TokenSet,
};

use crate::config::PLATFORM_ADMIN_REALM_ROLE;
use crate::http::user_path;
use crate::provider::{Failure, KeycloakIdentity, json_body, json_body_quiet};

const ADMIN_TOKEN: Failure = Failure {
    step: IdentityStep::AdminToken,
    transport_log: "failed to obtain Keycloak admin token",
    status_log: "Keycloak admin token request failed",
};
const CREATE_USER: Failure = Failure {
    step: IdentityStep::CreateUser,
    transport_log: "failed to create user in Keycloak",
    status_log: "Keycloak user creation failed",
};
const SET_PASSWORD: Failure = Failure {
    step: IdentityStep::SetPassword,
    transport_log: "failed to set password in Keycloak",
    status_log: "Keycloak password reset failed",
};
const SET_ENABLED: Failure = Failure {
    step: IdentityStep::SetUserEnabled,
    transport_log: "failed to update user enabled in Keycloak",
    status_log: "Keycloak set user enabled failed",
};
const DELETE_USER: Failure = Failure {
    step: IdentityStep::DeleteUser,
    transport_log: "failed to delete user in Keycloak",
    status_log: "Keycloak delete user failed",
};
const ROLE_LOOKUP: Failure = Failure {
    step: IdentityStep::RoleLookup,
    transport_log: "failed to read the platform-admin role in Keycloak",
    status_log: "Keycloak platform-admin role lookup failed",
};
const ROLE_MAPPING: Failure = Failure {
    step: IdentityStep::RoleMapping,
    transport_log: "failed to change the platform-admin role in Keycloak",
    status_log: "Keycloak platform-admin role mapping failed",
};
const USER_LOOKUP: Failure = Failure {
    step: IdentityStep::UserLookup,
    transport_log: "failed to query Keycloak user",
    status_log: "Keycloak user lookup failed",
};

fn invalid(step: IdentityStep) -> IdentityError {
    IdentityError::new(step, IdentityErrorKind::InvalidInput)
}

/// The Keycloak user representation of a self-serve registration. `emailVerified` is FALSE: the registrant never proved that
/// the address is theirs, and an invitation sent to that address is accepted only for a token whose `email_verified` claim is
/// true, so a registrant must not be able to claim somebody else's invitation just by typing their address.
pub fn registration_payload(email: &str, first: &str, last: &str) -> Value {
    json!({
        "username": email,
        "email": email,
        "emailVerified": false,
        "enabled": true,
        "firstName": first,
        "lastName": last,
    })
}

/// The first and last name of a display name: it is split at the first space, a missing or empty last part is the first name
/// again (`create_keycloak_user`).
pub fn split_name(name: &str) -> (&str, &str) {
    let parts: Vec<&str> = name.splitn(2, ' ').collect();
    let first = parts.first().copied().unwrap_or(name);
    let last = if parts.len() > 1 && !parts[1].is_empty() {
        parts[1]
    } else {
        first
    };
    (first, last)
}

#[async_trait]
impl IdentityAdmin for KeycloakIdentity {
    async fn admin_token(&self) -> Result<AdminToken, IdentityError> {
        // Prefer the service account (client credentials) over the admin user's password.
        let (url, form) = self.cfg.admin_token_request();
        // Body intentionally NOT logged: the answer of a failed token request can echo client_secret hints, tokens or stack traces.
        let response = self
            .exchange(self.http.client.post(&url).form(&form), &ADMIN_TOKEN, &[])
            .await?;
        let body = json_body(
            response,
            IdentityStep::AdminToken,
            "failed to parse Keycloak admin token response",
        )
        .await?;
        let expires_in = body.get("expires_in").and_then(Value::as_u64);
        body.get("access_token")
            .and_then(Value::as_str)
            .map(|token| AdminToken {
                token: token.to_string(),
                expires_in,
            })
            .ok_or(IdentityError::new(
                IdentityStep::AdminToken,
                IdentityErrorKind::MissingField,
            ))
    }

    async fn create_user(
        &self,
        token: &AdminToken,
        user: &NewIdentityUser,
    ) -> Result<IdentityUserId, IdentityError> {
        let (first, last) = split_name(&user.name);
        let payload = registration_payload(&user.email, first, last);
        let response = self
            .exchange(
                self.admin_request(Method::POST, "/users", token, Some(&payload)),
                &CREATE_USER,
                &[StatusCode::CONFLICT],
            )
            .await?;
        if response.status() == StatusCode::CONFLICT {
            return Err(IdentityError::new(
                IdentityStep::CreateUser,
                IdentityErrorKind::Conflict,
            ));
        }
        // The id of the new user is the last segment of the `Location` header.
        let location = response
            .headers()
            .get("location")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        let id = location.rsplit('/').next().unwrap_or("");
        // An id that cannot be one path segment (empty, `.`, `..`) is no id: the second call would address another resource.
        let Some(password_path) = user_path(id, "/reset-password") else {
            error!("Keycloak did not return a usable user id");
            return Err(IdentityError::new(
                IdentityStep::CreateUser,
                IdentityErrorKind::MissingField,
            ));
        };
        let id = id.to_string();
        drop(response);

        let password = json!({
            "type": "password",
            "value": user.password,
            "temporary": false,
        });
        // The body of a refused answer stays out of the log: a misconfigured Keycloak can echo the password we just sent.
        self.exchange(
            self.admin_request(Method::PUT, &password_path, token, Some(&password)),
            &SET_PASSWORD,
            &[],
        )
        .await?;
        Ok(IdentityUserId(id))
    }

    async fn set_user_enabled(
        &self,
        token: &AdminToken,
        user: &IdentityUserId,
        enabled: bool,
    ) -> Result<(), IdentityError> {
        let path = user_path(&user.0, "").ok_or_else(|| invalid(IdentityStep::SetUserEnabled))?;
        let payload = json!({ "enabled": enabled });
        // A 404 passes: the user is already gone from Keycloak, nothing to do (the Vezha-side state is authoritative).
        self.exchange(
            self.admin_request(Method::PUT, &path, token, Some(&payload)),
            &SET_ENABLED,
            &[StatusCode::NOT_FOUND],
        )
        .await?;
        Ok(())
    }

    async fn delete_user(
        &self,
        token: &AdminToken,
        user: &IdentityUserId,
    ) -> Result<(), IdentityError> {
        let path = user_path(&user.0, "").ok_or_else(|| invalid(IdentityStep::DeleteUser))?;
        // A 404 is a success: already deleted.
        self.exchange(
            self.admin_request(Method::DELETE, &path, token, None),
            &DELETE_USER,
            &[StatusCode::NOT_FOUND],
        )
        .await?;
        Ok(())
    }

    /// Two calls, both idempotent in Keycloak: `GET /roles/platform-admin` for the role's representation (its id), then `POST`
    /// (grant) or `DELETE` (remove) `/users/{id}/role-mappings/realm` with it. Unlike block / unblock / delete a 404 is NOT a
    /// success here: a user Keycloak does not know cannot hold the role.
    async fn set_platform_admin_role(
        &self,
        token: &AdminToken,
        user: &IdentityUserId,
        grant: bool,
    ) -> Result<(), IdentityError> {
        // Refused before the first call: nothing is sent for an id that cannot be a path segment.
        let mapping_path = user_path(&user.0, "/role-mappings/realm")
            .ok_or_else(|| invalid(IdentityStep::RoleMapping))?;
        let response = self
            .exchange(
                self.admin_request(
                    Method::GET,
                    &format!("/roles/{PLATFORM_ADMIN_REALM_ROLE}"),
                    token,
                    None,
                ),
                &ROLE_LOOKUP,
                &[],
            )
            .await?;
        let role = json_body(
            response,
            IdentityStep::RoleLookup,
            "failed to parse the Keycloak platform-admin role",
        )
        .await?;
        let Some(role_id) = role.get("id").and_then(Value::as_str) else {
            error!("Keycloak platform-admin role has no id");
            return Err(IdentityError::new(
                IdentityStep::RoleLookup,
                IdentityErrorKind::MissingField,
            ));
        };
        let payload = json!([{ "id": role_id, "name": PLATFORM_ADMIN_REALM_ROLE }]);
        let method = if grant { Method::POST } else { Method::DELETE };
        self.exchange(
            self.admin_request(method, &mapping_path, token, Some(&payload)),
            &ROLE_MAPPING,
            &[],
        )
        .await?;
        Ok(())
    }

    /// `Ok(true)` on a success status (the body is not read), `Ok(false)` on a 404, an error on every other failure (so a
    /// transient error is not read as "gone").
    async fn user_exists(
        &self,
        token: &AdminToken,
        user: &IdentityUserId,
    ) -> Result<bool, IdentityError> {
        let path = user_path(&user.0, "").ok_or_else(|| invalid(IdentityStep::UserLookup))?;
        let response = self
            .exchange(
                self.admin_request(Method::GET, &path, token, None),
                &USER_LOOKUP,
                &[StatusCode::NOT_FOUND],
            )
            .await?;
        Ok(response.status() != StatusCode::NOT_FOUND)
    }

    /// The watchdog's lookup (`idp_standing`): 404 is `Missing`; a success reads the explicit boolean `enabled` of the user
    /// representation; every other status is `Refused` (a 401 / 403 is the caller's "the admin token was refused").
    async fn user_account(
        &self,
        token: &AdminToken,
        user: &IdentityUserId,
    ) -> Result<IdentityAccount, IdentityError> {
        let path = user_path(&user.0, "").ok_or_else(|| invalid(IdentityStep::UserLookup))?;
        // QUIET: the watchdog asks for every user with an open session on every tick and logs through its own gate (one warning per
        // 5 minutes); an error line per failed lookup would be one per user per tick during an outage (the QA's Q1 of the O3 review).
        let response = self
            .exchange_quiet(
                self.admin_request(Method::GET, &path, token, None),
                &USER_LOOKUP,
                &[StatusCode::NOT_FOUND],
            )
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(IdentityAccount::Missing);
        }
        let body = json_body_quiet(response, IdentityStep::UserLookup).await?;
        Ok(match body.get("enabled").and_then(Value::as_bool) {
            Some(true) => IdentityAccount::Enabled,
            Some(false) => IdentityAccount::Disabled,
            None => IdentityAccount::Undecided,
        })
    }

    async fn exchange_token(&self, grant: &TokenGrant) -> Result<TokenSet, IdentityError> {
        self.token_endpoint(grant).await
    }
}

impl KeycloakIdentity {
    /// The request of one admin API call: `method` on `/admin/realms/{realm}{path}` with the admin bearer token and, when given,
    /// a JSON body.
    pub(crate) fn admin_request(
        &self,
        method: Method,
        path: &str,
        token: &AdminToken,
        body: Option<&Value>,
    ) -> reqwest::RequestBuilder {
        let request = self
            .http
            .client
            .request(method, self.cfg.admin_url(path))
            .bearer_auth(&token.token);
        match body {
            Some(body) => request.json(body),
            None => request,
        }
    }
}
