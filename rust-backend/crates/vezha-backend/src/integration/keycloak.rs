// VEZHA-37: the Keycloak client (slice H3; interim home until VEZHA-36 O3).

use crate::*;

pub(crate) fn parse_keycloak_base_and_realm(issuer: &str) -> (String, String) {
    if let Some(idx) = issuer.find("/realms/") {
        let base = issuer[..idx].to_string();
        let realm = issuer[idx + 8..].to_string();
        (base, realm)
    } else {
        (issuer.to_string(), "vezha".to_string())
    }
}

/// How one exchange with the Keycloak admin API fails: what is logged and what the caller is
/// told, for the two ways it can go wrong (BERSERK run 1, stage 3, P2: this was written out in
/// each of the calls below). Every answer is a 500 and the text is public: the log line
/// names the call, never a body (see [`keycloak_exchange`]).
pub(crate) struct KeycloakFailure {
    /// Logged when no answer came (connection, timeout).
    pub(crate) transport_log: &'static str,
    pub(crate) transport_code: u64,
    /// Logged, with the status, when the answer was not a success.
    pub(crate) status_log: &'static str,
    pub(crate) status_code: u64,
    pub(crate) status_text: &'static str,
}

/// The request of one Keycloak admin API call: `method` on `/admin/realms/{realm}{path}` with
/// the admin bearer token and, when given, a JSON body.
pub(crate) fn keycloak_admin_request(
    oidc: &OidcConfig,
    method: reqwest::Method,
    path: &str,
    admin_token: &str,
    body: Option<&serde_json::Value>,
) -> reqwest::RequestBuilder {
    let url = format!(
        "{}/admin/realms/{}{}",
        oidc.admin_base_url, oidc.realm, path
    );
    let request = oidc
        .http_client
        .request(method, &url)
        .bearer_auth(admin_token);
    match body {
        Some(body) => request.json(body),
        None => request,
    }
}

/// Sends `request` and checks the answer: a transport failure or a status that is neither a
/// success nor one of `pass` is logged by `failure` and answered with its 500. A status in
/// `pass` comes back as `Ok` for the caller to read (a 404 that means "already gone", a 409
/// that means "exists"). The body of a refused answer is read and thrown away: Keycloak can
/// echo client-secret hints, tokens or the password just sent, and only the status is of use
/// to an operator; the rest is leak surface.
pub(crate) async fn keycloak_exchange(
    request: reqwest::RequestBuilder,
    failure: &KeycloakFailure,
    pass: &[reqwest::StatusCode],
) -> Result<reqwest::Response, ApiError> {
    let response = request.send().await.map_err(|err| {
        error!(?err, "{}", failure.transport_log);
        ApiError::internal(failure.transport_code, "identity provider unavailable")
    })?;
    let status = response.status();
    if !status.is_success() && !pass.contains(&status) {
        let _ = response.text().await;
        error!(status = %status.as_u16(), "{}", failure.status_log);
        return Err(ApiError::internal(failure.status_code, failure.status_text));
    }
    Ok(response)
}

/// The JSON body of an answer that was a success; a body that is not JSON is logged by
/// `log` and answered with the 500 of `code`.
pub(crate) async fn keycloak_json(
    response: reqwest::Response,
    log: &'static str,
    code: u64,
) -> Result<serde_json::Value, ApiError> {
    response.json().await.map_err(|err| {
        error!(?err, "{log}");
        ApiError::internal(code, "identity provider unavailable")
    })
}

pub(crate) async fn get_keycloak_admin_token(oidc: &OidcConfig) -> Result<String, ApiError> {
    request_keycloak_admin_token(oidc)
        .await
        .map(|(token, _expires_in)| token)
}

/// The admin token and the `expires_in` (seconds) the identity provider gave it, if it said (the
/// session watchdog caches the token for part of that time, see `idp_standing`).
pub(crate) async fn request_keycloak_admin_token(
    oidc: &OidcConfig,
) -> Result<(String, Option<u64>), ApiError> {
    // Prefer service account (client credentials) over admin user/password
    let (token_url, form_params) = if let (Some(cid), Some(csecret)) =
        (&oidc.service_client_id, &oidc.service_client_secret)
    {
        let url = format!(
            "{}/realms/{}/protocol/openid-connect/token",
            oidc.admin_base_url, oidc.realm,
        );
        (
            url,
            vec![
                ("grant_type", "client_credentials"),
                ("client_id", cid.as_str()),
                ("client_secret", csecret.as_str()),
            ],
        )
    } else {
        let url = format!(
            "{}/realms/master/protocol/openid-connect/token",
            oidc.admin_base_url,
        );
        (
            url,
            vec![
                ("grant_type", "password"),
                ("client_id", "admin-cli"),
                ("username", oidc.admin_username.as_str()),
                ("password", oidc.admin_password.as_str()),
            ],
        )
    };

    // Body intentionally NOT logged (see `keycloak_exchange`): the answer of a failed token
    // request can echo client_secret hints, tokens or stack traces.
    let response = keycloak_exchange(
        oidc.http_client.post(&token_url).form(&form_params),
        &KeycloakFailure {
            transport_log: "failed to obtain Keycloak admin token",
            transport_code: 0x00010001,
            status_log: "Keycloak admin token request failed",
            status_code: 0x00010002,
            status_text: "failed to authenticate with identity provider admin",
        },
        &[],
    )
    .await?;
    let body = keycloak_json(
        response,
        "failed to parse Keycloak admin token response",
        0x00010003,
    )
    .await?;
    let expires_in = body.get("expires_in").and_then(|v| v.as_u64());
    body.get("access_token")
        .and_then(|v| v.as_str())
        .map(|s| (s.to_string(), expires_in))
        .ok_or_else(|| ApiError::internal(0x00010004, "identity provider admin token missing"))
}

/// The Keycloak user representation of a self-serve registration. `emailVerified` is FALSE: the
/// registrant never proved that the address is theirs (BERSERK run 2 fix batch, F3; it was
/// `true`), and an invitation sent to that address is accepted only for a token whose
/// `email_verified` claim is true (VEZHA-70), so a registrant must not be able to claim somebody
/// else's invitation just by typing their address.
pub(crate) fn keycloak_registration_payload(
    email: &str,
    first: &str,
    last: &str,
) -> serde_json::Value {
    serde_json::json!({
        "username": email,
        "email": email,
        "emailVerified": false,
        "enabled": true,
        "firstName": first,
        "lastName": last,
    })
}

pub(crate) async fn create_keycloak_user(
    oidc: &OidcConfig,
    admin_token: &str,
    email: &str,
    password: &str,
    name: &str,
) -> Result<(), ApiError> {
    let parts: Vec<&str> = name.splitn(2, ' ').collect();
    let first = parts.first().copied().unwrap_or(name);
    let last = if parts.len() > 1 && !parts[1].is_empty() {
        parts[1]
    } else {
        first
    };

    let user_payload = keycloak_registration_payload(email, first, last);

    let response = keycloak_exchange(
        keycloak_admin_request(
            oidc,
            reqwest::Method::POST,
            "/users",
            admin_token,
            Some(&user_payload),
        ),
        &KeycloakFailure {
            transport_log: "failed to create user in Keycloak",
            transport_code: 0x00010005,
            status_log: "Keycloak user creation failed",
            status_code: 0x00010007,
            status_text: "failed to create user in identity provider",
        },
        &[reqwest::StatusCode::CONFLICT],
    )
    .await?;
    if response.status() == reqwest::StatusCode::CONFLICT {
        return Err(ApiError::conflict(
            0x00010006,
            "user with this email already exists",
        ));
    }

    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let kc_user_id = location.rsplit('/').next().unwrap_or("");
    if kc_user_id.is_empty() {
        return Err(ApiError::internal(
            0x00010008,
            "identity provider did not return user id",
        ));
    }

    let pwd_payload = serde_json::json!({
        "type": "password",
        "value": password,
        "temporary": false,
    });
    // The body of a refused answer stays out of the log: a misconfigured Keycloak can echo
    // the password we just sent.
    keycloak_exchange(
        keycloak_admin_request(
            oidc,
            reqwest::Method::PUT,
            &format!("/users/{kc_user_id}/reset-password"),
            admin_token,
            Some(&pwd_payload),
        ),
        &KeycloakFailure {
            transport_log: "failed to set password in Keycloak",
            transport_code: 0x00010009,
            status_log: "Keycloak password reset failed",
            status_code: 0x0001000A,
            status_text: "failed to set password in identity provider",
        },
        &[],
    )
    .await?;

    Ok(())
}

/// Set the `enabled` flag on a Keycloak user (block/unblock).
/// Performs `PUT /admin/realms/{realm}/users/{id}` with `{ "enabled": <bool> }`.
/// A 404 Not Found from Keycloak is treated as a success for block/unblock
/// (the Vezha-side state is still authoritative for login rejection).
pub(crate) async fn keycloak_set_user_enabled(
    oidc: &OidcConfig,
    admin_token: &str,
    keycloak_user_id: &str,
    enabled: bool,
) -> Result<(), ApiError> {
    let payload = serde_json::json!({ "enabled": enabled });
    // A 404 passes: the user is already gone from Keycloak, nothing to do.
    keycloak_exchange(
        keycloak_admin_request(
            oidc,
            reqwest::Method::PUT,
            &format!("/users/{keycloak_user_id}"),
            admin_token,
            Some(&payload),
        ),
        &KeycloakFailure {
            transport_log: "failed to update user enabled in Keycloak",
            transport_code: 0x0001000B,
            status_log: "Keycloak set user enabled failed",
            status_code: 0x0001000C,
            status_text: "failed to update user in identity provider",
        },
        &[reqwest::StatusCode::NOT_FOUND],
    )
    .await?;
    Ok(())
}

/// Delete a user in Keycloak (`DELETE /admin/realms/{realm}/users/{id}`).
/// A 404 is treated as success (already deleted).
pub(crate) async fn keycloak_delete_user(
    oidc: &OidcConfig,
    admin_token: &str,
    keycloak_user_id: &str,
) -> Result<(), ApiError> {
    keycloak_exchange(
        keycloak_admin_request(
            oidc,
            reqwest::Method::DELETE,
            &format!("/users/{keycloak_user_id}"),
            admin_token,
            None,
        ),
        &KeycloakFailure {
            transport_log: "failed to delete user in Keycloak",
            transport_code: 0x0001000D,
            status_log: "Keycloak delete user failed",
            status_code: 0x0001000E,
            status_text: "failed to delete user in identity provider",
        },
        &[reqwest::StatusCode::NOT_FOUND],
    )
    .await?;
    Ok(())
}

/// The realm role whose presence in a token's `realm_access.roles` makes a platform admin
/// (see `verify_admin_role`, which reads the same name).
pub(crate) const PLATFORM_ADMIN_REALM_ROLE: &str = "platform-admin";

/// Grants (`grant = true`) or removes the realm role [`PLATFORM_ADMIN_REALM_ROLE`] of a
/// Keycloak user (VEZHA-84): the platform-admin role is owned by the identity provider, the
/// token claim overwrites the stored flag on the user's next request, so a role change has to
/// be made THERE to last. Two calls: `GET /admin/realms/{realm}/roles/{role}` for the role's
/// representation (its id), then `POST` (grant) or `DELETE` (remove)
/// `/admin/realms/{realm}/users/{id}/role-mappings/realm` with that representation. Both are
/// idempotent in Keycloak (a role already held / not held answers 204 as well).
///
/// Unlike block / unblock / delete, a 404 is NOT a success here: a user Keycloak does not
/// know cannot hold the role, and the caller stores nothing on an `Err`. Response bodies are
/// kept out of the logs, as in the calls above.
pub(crate) async fn keycloak_set_platform_admin_role(
    oidc: &OidcConfig,
    admin_token: &str,
    keycloak_user_id: &str,
    grant: bool,
) -> Result<(), ApiError> {
    let response = keycloak_exchange(
        keycloak_admin_request(
            oidc,
            reqwest::Method::GET,
            &format!("/roles/{PLATFORM_ADMIN_REALM_ROLE}"),
            admin_token,
            None,
        ),
        &KeycloakFailure {
            transport_log: "failed to read the platform-admin role in Keycloak",
            transport_code: codes::ERR_IDP_ROLE_LOOKUP_UNAVAILABLE,
            status_log: "Keycloak platform-admin role lookup failed",
            status_code: codes::ERR_IDP_ROLE_LOOKUP_FAILED,
            status_text: "failed to update user in identity provider",
        },
        &[],
    )
    .await?;
    let role = keycloak_json(
        response,
        "failed to parse the Keycloak platform-admin role",
        codes::ERR_IDP_ROLE_UNREADABLE,
    )
    .await?;
    let Some(role_id) = role.get("id").and_then(|id| id.as_str()) else {
        error!("Keycloak platform-admin role has no id");
        return Err(ApiError::internal(
            codes::ERR_IDP_ROLE_HAS_NO_ID,
            "failed to update user in identity provider",
        ));
    };

    let payload = serde_json::json!([{ "id": role_id, "name": PLATFORM_ADMIN_REALM_ROLE }]);
    let method = if grant {
        reqwest::Method::POST
    } else {
        reqwest::Method::DELETE
    };
    keycloak_exchange(
        keycloak_admin_request(
            oidc,
            method,
            &format!("/users/{keycloak_user_id}/role-mappings/realm"),
            admin_token,
            Some(&payload),
        ),
        &KeycloakFailure {
            transport_log: "failed to change the platform-admin role in Keycloak",
            transport_code: codes::ERR_IDP_ROLE_MAPPING_UNAVAILABLE,
            status_log: "Keycloak platform-admin role mapping failed",
            status_code: codes::ERR_IDP_ROLE_MAPPING_FAILED,
            status_text: "failed to update user in identity provider",
        },
        &[],
    )
    .await?;
    Ok(())
}

/// Runs every 5 minutes: for each non-deleted `app_users` row, query the
/// Keycloak admin API and LOG a warning if the user is missing.
/// Does NOT auto-tombstone — admins must delete users manually via the UI
/// to prevent accidental mass deletion during Keycloak restarts/outages.
pub(crate) async fn sync_keycloak_users_loop(state: Arc<AppState>) {
    let interval = StdDuration::from_secs(5 * 60);
    tokio::time::sleep(StdDuration::from_secs(30)).await;
    loop {
        if let Err(err) = sync_keycloak_users_once(&state).await {
            warn!(?err, "Keycloak user sync iteration failed");
        }
        tokio::time::sleep(interval).await;
    }
}

pub(crate) async fn sync_keycloak_users_once(state: &AppState) -> Result<(), ApiError> {
    let pool = &state.business_db;
    // VEZHA-33 S1, step (f): the connection is given back before the identity provider is asked
    // (one admin call per user, minutes in all), it is not held for the whole sweep.
    let rows = {
        let guard = pool.get().await?;
        let client: &tokio_postgres::Client = &guard;
        client
            .query(
                "SELECT id, email FROM app_users WHERE deleted_at IS NULL",
                &[],
            )
            .await
            .map_err(|err| db_error("failed to list app_users for sync", err))?
    };
    if rows.is_empty() {
        return Ok(());
    }

    let admin_token = get_keycloak_admin_token(&state.oidc).await?;

    let mut missing = 0usize;
    let mut errors = 0usize;

    for row in &rows {
        let id: Uuid = row.get("id");
        let email: String = row.get("email");
        match keycloak_user_exists(&state.oidc, &admin_token, &id.to_string()).await {
            Ok(true) => {}
            Ok(false) => {
                missing += 1;
                // the account's address is personal data: the id finds the user, the domain tells
                // which tenant (VEZHA-239)
                warn!(%id, email_domain = %mail_log_recipient(&email), "user exists in Vezha but not in Keycloak (use admin UI to delete)");
            }
            Err(_) => {
                errors += 1;
                if errors >= 3 {
                    // Keycloak is likely down — stop checking
                    break;
                }
            }
        }
    }

    if missing > 0 {
        info!(
            missing,
            "Keycloak sync found users missing from identity provider"
        );
    }
    Ok(())
}

/// Check if a user still exists in Keycloak.
/// Returns `Ok(true)` on 2xx, `Ok(false)` on 404, and Err on all other
/// failures (including transport/5xx), so callers can distinguish a true
/// "gone" from a transient error.
pub(crate) async fn keycloak_user_exists(
    oidc: &OidcConfig,
    admin_token: &str,
    keycloak_user_id: &str,
) -> Result<bool, ApiError> {
    let response = keycloak_exchange(
        keycloak_admin_request(
            oidc,
            reqwest::Method::GET,
            &format!("/users/{keycloak_user_id}"),
            admin_token,
            None,
        ),
        &KeycloakFailure {
            transport_log: "failed to query Keycloak user",
            transport_code: 0x0001000F,
            status_log: "Keycloak user lookup failed",
            status_code: 0x00010010,
            status_text: "failed to query user in identity provider",
        },
        &[reqwest::StatusCode::NOT_FOUND],
    )
    .await?;
    Ok(response.status() != reqwest::StatusCode::NOT_FOUND)
}
