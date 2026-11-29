// VEZHA-37: login, OIDC exchange, JWKS and the admin role check (slice H3).

use crate::*;
use vezha_domain::entities::User;

pub(crate) async fn register(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<RegisterRequest>,
) -> Result<(HeaderMap, Json<AuthResponse>), ApiError> {
    enforce_auth_rate_limit(&headers, "register")?;
    // TASK-039-I — self-serve registration is off by default. Set
    // `ALLOW_SELF_SERVE_REGISTRATION=1` in the environment to enable.
    // Without this, anyone reachable could create Keycloak accounts
    // without email verification, captcha, or rate limit — every call
    // also costs a Keycloak admin-token round-trip.
    if !is_truthy_env_flag(&std::env::var("ALLOW_SELF_SERVE_REGISTRATION").unwrap_or_default()) {
        return Err(ApiError::forbidden(
            0x00010012,
            "self-serve registration is disabled; ask an administrator to invite you",
        ));
    }

    let email = payload.email.trim().to_lowercase();
    let password = payload.password.trim();
    let name = payload.name.trim();

    if email.is_empty() || password.is_empty() || name.is_empty() {
        return Err(ApiError::bad_request(
            0x00010011,
            "email, password and name are required",
        ));
    }
    if password.len() < 8 {
        return Err(ApiError::bad_request(
            codes::ERR_REGISTER_PASSWORD_TOO_SHORT,
            "password must be at least 8 characters",
        ));
    }

    let oidc = &state.oidc;
    let admin_token = get_keycloak_admin_token(oidc).await?;
    create_keycloak_user(oidc, &admin_token, &email, password, name).await?;

    let login_req = LoginRequest {
        email: email.clone(),
        password: password.to_string(),
    };
    let response = login_oidc(&state, &login_req).await?;
    Ok((set_auth_cookies(&response), Json(response)))
}

pub(crate) async fn login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<LoginRequest>,
) -> Result<(HeaderMap, Json<AuthResponse>), ApiError> {
    enforce_auth_rate_limit(&headers, "login")?;
    let response = login_oidc(&state, &payload).await?;
    Ok((set_auth_cookies(&response), Json(response)))
}

pub(crate) async fn refresh(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<RefreshRequest>,
) -> Result<(HeaderMap, Json<AuthResponse>), ApiError> {
    enforce_auth_rate_limit(&headers, "refresh")?;
    let (response, _user) = refresh_oidc(&state, &payload).await?;
    Ok((set_auth_cookies(&response), Json(response)))
}

/// TASK-040-K cookie-cutover finale — refresh using only the
/// refresh cookie, no body. Used by the SPA's silentRefresh after
/// the v1.11.29 oidc-exchange flow stopped putting tokens in
/// localStorage. Rotates both cookies, returns minimal user info.
pub(crate) async fn refresh_cookie(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<(HeaderMap, Json<OidcExchangeResponse>), ApiError> {
    // VEZHA-64 (5): limited again, but with a burst (`auth_rate_limit_allowance`), not the 1
    // request / 5s / route / IP of TASK-039-G, which 429'd every tab but one of a silent refresh
    // from several open tabs. The cookie is HttpOnly + SameSite=Strict and signed by the
    // provider, so the limit only bounds what an address can drive through the provider.
    enforce_auth_rate_limit(&headers, "refresh-cookie")?;
    let refresh_token = extract_cookie_token(&headers, "auth_refresh_token")
        .ok_or_else(|| ApiError::unauthorized(0x00010026, "missing refresh cookie"))?;
    let payload = RefreshRequest {
        refresh_token: refresh_token.to_string(),
    };
    // `refresh_oidc` already synced the user for this very access token (and accepted the pending
    // invitations at this sign-in): its user is the body of the answer. A second sync of the same
    // token would repeat the userinfo call, the JWKS verification and the acceptance statements
    // of every silent refresh (VEZHA-70 batch 4).
    let (auth_resp, user) = refresh_oidc(&state, &payload).await?;
    let me = AuthMeResponse {
        id: user.id.to_string(),
        email: user.email.clone(),
        name: user.name.clone(),
        is_platform_admin: user.is_admin,
    };
    let cookies = set_auth_cookies(&auth_resp);
    Ok((cookies, Json(OidcExchangeResponse { user: me })))
}

/// TASK-040-K — clear the httpOnly auth cookies. Must be called
/// from the SPA before navigating to Keycloak's end-session endpoint
/// because the SPA can't clear httpOnly cookies itself.
pub(crate) async fn logout(headers: HeaderMap) -> Result<(HeaderMap, StatusCode), ApiError> {
    // VEZHA-64 (5): counted in the burst bucket of the address like the other cookie routes.
    enforce_auth_rate_limit(&headers, "logout")?;
    Ok((clear_auth_cookies(), StatusCode::NO_CONTENT))
}

pub(crate) async fn auth_me(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<AuthMeResponse>, ApiError> {
    // The one authenticated route a platform-paused user is let into (VEZHA-91): the frontend
    // reads the identity to show the paused state. Blocked and deleted are refused as ever.
    // VEZHA-33 F1: the identity is the row the request's own authentication read (one lookup by
    // e-mail, as for every route), not a second authority: a user changed in the database is
    // changed here by the very next request.
    let (auth, user) = require_user_allowing_paused(&headers, &state).await?;
    Ok(Json(AuthMeResponse {
        id: user.id.to_string(),
        email: user.email,
        name: user.name,
        // What THIS request was authorised as (`auth.is_admin`), not the stored flag: when the
        // admin role could not be verified the two differ (VEZHA-213) and the answer must not
        // claim an elevation the request lacks.
        is_platform_admin: auth.is_admin,
    }))
}

/// Returns the OIDC configuration the frontend needs for Authorization Code + PKCE.
/// This endpoint is unauthenticated so the login page can call it.
pub(crate) async fn oidc_config(State(state): State<Arc<AppState>>) -> Json<OidcConfigResponse> {
    Json(OidcConfigResponse {
        issuer_url: state.oidc.external_issuer_url.clone(),
        client_id: state.oidc.client_id.clone(),
    })
}

/// VEZHA-64 (3), as a pure function: is the e-mail the identity provider vouches for the one the
/// caller named? Case-insensitive (ASCII, as the submitted e-mail is lower-cased), the vouched
/// value trimmed; `submitted` is the caller's already trimmed and lower-cased e-mail.
pub(crate) fn vouched_email_is_submitted(vouched: &str, submitted: &str) -> bool {
    vouched.trim().eq_ignore_ascii_case(submitted)
}

pub(crate) async fn login_oidc(
    state: &AppState,
    payload: &LoginRequest,
) -> Result<AuthResponse, ApiError> {
    let email = payload.email.trim().to_lowercase();
    if email.is_empty() || payload.password.trim().is_empty() {
        return Err(ApiError::bad_request(
            0x00010014,
            "email and password are required",
        ));
    }

    let oidc = &state.oidc;
    let mut form = vec![
        ("grant_type".to_string(), "password".to_string()),
        ("username".to_string(), email.clone()),
        ("password".to_string(), payload.password.clone()),
        ("scope".to_string(), oidc.scope.clone()),
    ];
    let submitted_email = email;
    let token_response = exchange_oidc_token(oidc, &mut form, "invalid credentials").await?;
    // VEZHA-64 (3): the identity the provider vouches for must be the one the caller named. A
    // mismatch (case-insensitive) is refused exactly like bad credentials, before anything is
    // stored or any invitation is accepted for the other identity.
    let profile = fetch_oidc_profile(oidc, &token_response.access_token).await?;
    if !vouched_email_is_submitted(&profile.email, &submitted_email) {
        return Err(ApiError::unauthorized(
            codes::ERR_INVALID_CREDENTIALS,
            "invalid credentials",
        ));
    }
    let user = ensure_oidc_user_for_profile(
        state,
        &profile,
        &token_response.access_token,
        InvitationAcceptance::AtSignIn,
    )
    .await?;
    reject_if_blocked_or_deleted(state, &user.id).await?;
    Ok(oidc_token_to_auth_response(token_response))
}

pub(crate) async fn oidc_exchange(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<OidcExchangeRequest>,
) -> Result<(HeaderMap, Json<OidcExchangeResponse>), ApiError> {
    // VEZHA-64 (5): limited with a burst (`auth_rate_limit_allowance`), not the 1 request / 5 s
    // that permanently broke a redirect loop, a back-button retry or two tabs racing to log in.
    // The `code` is a single-use, short-lived provider-signed token; the limit only bounds what
    // an address can drive through the provider.
    enforce_auth_rate_limit(&headers, "oidc-exchange")?;
    if payload.code.trim().is_empty() || payload.code_verifier.trim().is_empty() {
        return Err(ApiError::bad_request(
            0x00010025,
            "code and code_verifier are required",
        ));
    }

    let oidc = &state.oidc;
    let mut form = vec![
        ("grant_type".to_string(), "authorization_code".to_string()),
        ("code".to_string(), payload.code.clone()),
        ("code_verifier".to_string(), payload.code_verifier.clone()),
        ("redirect_uri".to_string(), payload.redirect_uri.clone()),
    ];
    let token_response = exchange_oidc_token(oidc, &mut form, "code exchange failed").await?;
    let user = ensure_oidc_user_for_access_token(
        &state,
        &token_response.access_token,
        InvitationAcceptance::AtSignIn,
    )
    .await?;
    reject_if_blocked_or_deleted(&state, &user.id).await?;

    let auth_resp = oidc_token_to_auth_response(token_response);
    let cookies = set_auth_cookies(&auth_resp);

    let me = AuthMeResponse {
        id: user.id.to_string(),
        email: user.email.clone(),
        name: user.name.clone(),
        is_platform_admin: user.is_admin,
    };
    Ok((cookies, Json(OidcExchangeResponse { user: me })))
}

/// The refreshed tokens and the user they belong to (synced once, invitations accepted at this
/// sign-in).
pub(crate) async fn refresh_oidc(
    state: &AppState,
    payload: &RefreshRequest,
) -> Result<(AuthResponse, User), ApiError> {
    if payload.refresh_token.trim().is_empty() {
        return Err(ApiError::unauthorized(0x00010015, "invalid refresh token"));
    }

    let oidc = &state.oidc;
    let mut form = vec![
        ("grant_type".to_string(), "refresh_token".to_string()),
        (
            "refresh_token".to_string(),
            payload.refresh_token.trim().to_string(),
        ),
    ];
    let token_response = exchange_oidc_token(oidc, &mut form, "invalid refresh token").await?;
    let user = ensure_oidc_user_for_access_token(
        state,
        &token_response.access_token,
        InvitationAcceptance::AtSignIn,
    )
    .await?;
    reject_if_blocked_or_deleted(state, &user.id).await?;
    Ok((oidc_token_to_auth_response(token_response), user))
}
