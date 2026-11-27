// VEZHA-37: auth helpers, cookies, CSRF support and the refusal log (slice H3).

use crate::*;

pub(crate) fn account_status_unavailable() -> ApiError {
    ApiError::service_unavailable(
        ERR_ACCOUNT_STATUS_UNAVAILABLE,
        "account status temporarily unavailable",
    )
}

pub(crate) const ACCOUNT_PAUSED_MESSAGE: &str = "account has been paused";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PausedRule {
    /// Refuse it with 403 `0x00010029`, unless the stored row is a platform admin's
    /// (the flag never refuses an admin). Every authenticated request and the session
    /// watchdog.
    Refuse,
    /// Let it through: login, code exchange, refresh and `GET /api/auth/me`, so that a paused
    /// user can still sign in and the frontend can read the paused state from the identity.
    Allow,
}

pub(crate) async fn reject_if_blocked_or_deleted(
    state: &AppState,
    user_id: &Uuid,
) -> Result<(), ApiError> {
    reject_by_standing(state, user_id, PausedRule::Allow).await
}

pub(crate) async fn reject_by_standing(
    state: &AppState,
    user_id: &Uuid,
    paused: PausedRule,
) -> Result<(), ApiError> {
    read_account_standing(state, user_id, paused).await?;
    Ok(())
}

#[cfg(test)]
pub(crate) async fn reject_if_blocked_deleted_or_paused(
    state: &AppState,
    user_id: &Uuid,
) -> Result<(), ApiError> {
    reject_by_standing(state, user_id, PausedRule::Refuse).await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AccountRow {
    /// No `app_users` row for the id.
    Missing,
    /// The row: `app_users.is_admin`.
    Stored { is_admin: bool },
}

pub(crate) async fn read_account_standing(
    state: &AppState,
    user_id: &Uuid,
    paused: PausedRule,
) -> Result<AccountRow, ApiError> {
    // A pool that cannot give a connection fails the request CLOSED with its 503 `0x00090001`, as
    // every route that needs the database does (VEZHA-33 F2: there is no other store to read).
    let pool = &state.business_db;
    let guard = pool.get().await.map_err(|err| {
        warn!(
            %user_id,
            cause_code = format_args!("0x{:08X}", err.code),
            cause = %err.message,
            "account status lookup: no database connection; refusing the request"
        );
        account_status_unavailable()
    })?;
    let client: &tokio_postgres::Client = &*guard;
    // The statement and the classification are the shared ones (`owner_standing`, VEZHA-163):
    // the agent side asks the same question about the owner of a cluster. This side refuses
    // deleted and blocked accounts, and (VEZHA-91, `PausedRule::Refuse`) a platform-paused one
    // that is not a platform admin (the stored `is_admin` of the same row decides).
    let standing = owner_standing::read_user(client, user_id)
        .await
        .map_err(|err| {
            warn!(
                %user_id,
                error = %error_chain(&err),
                "account status lookup failed; refusing the request"
            );
            account_status_unavailable()
        })?;
    account_row_for(standing.state, standing.is_admin, paused)
}

pub(crate) fn account_row_for(
    state: owner_standing::OwnerState,
    is_admin: bool,
    paused: PausedRule,
) -> Result<AccountRow, ApiError> {
    match state {
        owner_standing::OwnerState::Missing => Ok(AccountRow::Missing),
        owner_standing::OwnerState::Deleted => {
            Err(ApiError::forbidden(0x00010016, "account has been deleted"))
        }
        owner_standing::OwnerState::Blocked => {
            Err(ApiError::forbidden(0x00010017, "account has been blocked"))
        }
        owner_standing::OwnerState::PlatformPaused if paused == PausedRule::Refuse && !is_admin => {
            Err(ApiError::forbidden(
                codes::ERR_ACCOUNT_PAUSED,
                ACCOUNT_PAUSED_MESSAGE,
            ))
        }
        owner_standing::OwnerState::Active | owner_standing::OwnerState::PlatformPaused => {
            Ok(AccountRow::Stored { is_admin })
        }
    }
}

pub(crate) async fn exchange_oidc_token(
    oidc: &OidcConfig,
    form: &mut Vec<(String, String)>,
    invalid_message: &str,
) -> Result<OidcTokenResponse, ApiError> {
    form.push(("client_id".to_string(), oidc.client_id.clone()));
    if let Some(secret) = &oidc.client_secret {
        form.push(("client_secret".to_string(), secret.clone()));
    }

    let response = oidc
        .http_client
        .post(&oidc.token_url)
        .form(form)
        .send()
        .await
        .map_err(|err| {
            error!(?err, "failed to call OIDC token endpoint");
            ApiError::internal(0x00010018, "identity provider token exchange failed")
        })?;

    let status = response.status();
    if status == reqwest::StatusCode::BAD_REQUEST || status == reqwest::StatusCode::UNAUTHORIZED {
        return Err(ApiError::unauthorized(
            codes::ERR_INVALID_CREDENTIALS,
            invalid_message,
        ));
    }
    if !status.is_success() {
        let _ = response.text().await;
        error!(
            status = %status.as_u16(),
            "OIDC token endpoint returned non-success"
        );
        return Err(ApiError::internal(
            0x0001001A,
            "identity provider token exchange failed",
        ));
    }

    let token_response = response.json::<OidcTokenResponse>().await.map_err(|err| {
        error!(?err, "failed to parse OIDC token response");
        ApiError::internal(0x0001001B, "identity provider token payload is invalid")
    })?;

    if token_response.access_token.trim().is_empty()
        || token_response.refresh_token.trim().is_empty()
    {
        return Err(ApiError::internal(
            0x0001001C,
            "identity provider returned incomplete token payload",
        ));
    }

    Ok(token_response)
}

pub(crate) fn oidc_token_to_auth_response(token_response: OidcTokenResponse) -> AuthResponse {
    let expires_in = token_response.expires_in.max(0);
    let expires_at = datetime::plus_seconds(datetime::now(), expires_in);
    AuthResponse {
        access_token: token_response.access_token,
        refresh_token: token_response.refresh_token,
        expires_at: to_rfc3339(expires_at),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InvitationAcceptance {
    /// The sync of a token exchange (login, code exchange, refresh): a user who already exists
    /// takes the invitations addressed to the verified e-mail now.
    AtSignIn,
    /// The sync of an ordinary authenticated request: an existing user is not asked again (the
    /// statement is a lookup the request does not need). A user PROVISIONED by this very request
    /// always takes the invitations, whichever kind of request it is.
    Skip,
}

pub(crate) async fn ensure_oidc_user_for_access_token(
    state: &AppState,
    token: &str,
    acceptance: InvitationAcceptance,
) -> Result<User, ApiError> {
    let profile = fetch_oidc_profile(&state.oidc, token).await?;
    ensure_oidc_user_for_profile(state, &profile, token, acceptance).await
}

pub(crate) async fn ensure_oidc_user_for_profile(
    state: &AppState,
    profile: &OidcUserInfoResponse,
    token: &str,
    acceptance: InvitationAcceptance,
) -> Result<User, ApiError> {
    let oidc = &state.oidc;

    // The pool's 503 `0x00090001` when it has no connection, after the identity provider vouched for
    // the token (the profile is read first).
    let pool = &state.business_db;
    // VEZHA-33 S1, step (f): no pooled connection is held across the identity provider's JWKS
    // call (`ensure_oidc_user_db` takes and gives one back around each group of statements).
    let OidcUserSync {
        user: stored,
        admin_unverified,
    } = ensure_oidc_user_db(pool, oidc, profile, token, acceptance).await?;

    // What THIS request may do: an unverified admin claim grants no elevation, whatever
    // the stored flag says (the answer is for this request only; nothing is written).
    let mut user = stored;
    if admin_unverified {
        user.is_admin = false;
    }
    Ok(user)
}

pub(crate) struct OidcUserSync {
    /// The user as stored: `is_admin` is the stored flag, synced from the token only
    /// when the verdict was a decision (`AdminVerdict::Admin` / `NotAdmin`).
    pub(crate) user: User,
    /// `verify_admin_role` gave no decision (`AdminVerdict::Unknown` or `NoClaim`): the request is not
    /// elevated and the stored flag was not written.
    pub(crate) admin_unverified: bool,
}

pub(crate) async fn fetch_oidc_profile(
    oidc: &OidcConfig,
    token: &str,
) -> Result<OidcUserInfoResponse, ApiError> {
    let response = oidc
        .http_client
        .get(&oidc.userinfo_url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|err| {
            error!(?err, "failed to call OIDC userinfo endpoint");
            ApiError::unauthorized(0x0001001D, "invalid access token")
        })?;

    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err(ApiError::unauthorized(0x0001001E, "invalid access token"));
    }
    if !status.is_success() {
        let _ = response.text().await;
        error!(
            status = %status.as_u16(),
            "OIDC userinfo endpoint returned non-success"
        );
        return Err(ApiError::unauthorized(0x0001001F, "invalid access token"));
    }

    let mut profile = response
        .json::<OidcUserInfoResponse>()
        .await
        .map_err(|err| {
            error!(?err, "failed to parse OIDC userinfo response");
            ApiError::unauthorized(0x00010020, "invalid access token")
        })?;
    profile.email = profile.email.trim().to_lowercase();

    if profile.email.is_empty() {
        return Err(ApiError::unauthorized(
            0x00010021,
            "access token email claim is required",
        ));
    }

    Ok(profile)
}

pub(crate) fn write_without_connection(message: &str, cause: ApiError) -> ApiError {
    error!(code = cause.code, "{message}: no database connection");
    ApiError::internal(0x00FF0002, message)
}

pub(crate) const UPSERT_OIDC_USER_SQL: &str = "INSERT INTO app_users \
     (id, email, password, name, is_admin, created_at, license_level, \
      license_expires_at, platform_paused, ip_mismatch_policy) \
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
     ON CONFLICT (email) DO UPDATE SET \
     name = EXCLUDED.name";

pub(crate) async fn ensure_oidc_user_db(
    pool: &PgPool,
    oidc: &OidcConfig,
    profile: &OidcUserInfoResponse,
    token: &str,
    acceptance: InvitationAcceptance,
) -> Result<OidcUserSync, ApiError> {
    let (stored, legacy) = {
        let conn = pool.get().await?;
        let client: &tokio_postgres::Client = &conn;
        match load_user_by_email(client, &profile.email).await? {
            Some(user) => (Some(user), None),
            None => (
                None,
                load_legacy_user_by_email(client, &profile.email).await?,
            ),
        }
    };
    if let Some(mut user) = stored {
        // The token's admin claim is authoritative, but only when it was VERIFIED
        // (VEZHA-213): `Unknown` (the JWKS could not be fetched or parsed) writes
        // nothing, so an identity-provider hiccup never demotes (or promotes) anyone.
        let verdict = verify_admin_role(oidc, token).await;
        if let Some(kc_admin) = verdict.decided()
            && user.is_admin != kc_admin
        {
            let conn = pool
                .get()
                .await
                .map_err(|err| write_without_connection("sync admin role", err))?;
            let client: &tokio_postgres::Client = &conn;
            client
                .execute(
                    // A deleted row is a tombstone: the request is refused by the standing
                    // check that follows, and a token must not rewrite what it leaves behind
                    // (VEZHA-33 F1 TL review, L1).
                    "UPDATE app_users SET is_admin = $2 WHERE id = $1 AND deleted_at IS NULL",
                    &[&user.id, &kc_admin],
                )
                .await
                .map_err(|e| db_error("sync admin role", e))?;
            user.is_admin = kc_admin;
        }
        if acceptance == InvitationAcceptance::AtSignIn {
            accept_pending_invitations(pool, oidc, &user, profile).await;
        }
        return Ok(OidcUserSync {
            user,
            admin_unverified: verdict.decided().is_none(),
        });
    }

    let mut admin_unverified = false;
    let user = if let Some(legacy_user) = legacy {
        legacy_user
    } else {
        // Use the Keycloak `sub` as the app_users.id so the row is
        // identifiable in Keycloak admin calls (block/unblock/delete/sync).
        let kc_id = Uuid::parse_str(&profile.sub).unwrap_or_else(|_| Uuid::new_v4());
        // A brand-new account starts as an ordinary user unless the role is
        // VERIFIED; an unverified claim (VEZHA-213) leaves it unelevated, and the
        // next request that can verify the token syncs it.
        let verdict = verify_admin_role(oidc, token).await;
        admin_unverified = verdict.decided().is_none();
        User {
            id: kc_id,
            email: profile.email.clone(),
            password: format!("oidc:{}", profile.sub),
            name: oidc_display_name(profile),
            is_admin: verdict.is_admin(),
            created_at: datetime::now(),
            license_level: "Total".to_string(),
            license_expires_at: None,
            platform_paused: false,
            ip_mismatch_policy: "Allow".to_string(),
            blocked_at: None,
            deleted_at: None,
        }
    };

    let conn = pool
        .get()
        .await
        .map_err(|err| write_without_connection("failed to upsert OIDC user", err))?;
    let client: &tokio_postgres::Client = &conn;
    let params: [&(dyn tokio_postgres::types::ToSql + Sync); 10] = [
        &user.id,
        &user.email,
        &user.password,
        &user.name,
        &user.is_admin,
        &user.created_at,
        &user.license_level,
        &user.license_expires_at,
        &user.platform_paused,
        &user.ip_mismatch_policy,
    ];
    // The statement arbitrates the `email` index only; two first requests of one new person share
    // the id (the token's `sub`), so the loser of a race that passed the check together with the
    // winner fails on the primary key (23505). The winner's row is committed by then: the same
    // statement again finds it by e-mail and updates the name. Only that SQLSTATE is retried, once.
    let mut upserted = client.execute(UPSERT_OIDC_USER_SQL, &params).await;
    if let Err(err) = &upserted
        && is_unique_violation(err)
    {
        upserted = client.execute(UPSERT_OIDC_USER_SQL, &params).await;
    }
    upserted.map_err(|err| db_error("failed to upsert OIDC user", err))?;

    let user = load_user_by_email(client, &profile.email)
        .await?
        .ok_or_else(|| ApiError::internal(0x00010022, "failed to load OIDC user after upsert"))?;
    drop(conn);
    accept_pending_invitations(pool, oidc, &user, profile).await;
    Ok(OidcUserSync {
        user,
        admin_unverified,
    })
}

pub(crate) async fn accept_pending_invitations(
    pool: &PgPool,
    oidc: &OidcConfig,
    user: &User,
    profile: &OidcUserInfoResponse,
) {
    if !profile.email_verified || user.blocked_at.is_some() || user.deleted_at.is_some() {
        return;
    }
    // A connection of its own (VEZHA-33 S1, step (f): none is held across the JWKS call before
    // this). A pool that cannot give one fails like the statement does: the sign-in goes on.
    let result = match pool.get().await {
        Ok(conn) => conn
            .query(ACCEPT_PENDING_INVITATIONS_SQL, &[&user.id, &profile.email])
            .await
            .map_err(|err| err.code().map(|code| code.code().to_string())),
        Err(_) => Err(None),
    };
    match result {
        // the memberships are rows of `cluster_members` now: nothing mirrors them in memory
        Ok(_) => {}
        Err(err) => {
            // One line per window (VEZHA-70 batch 4): while the statement fails (a table
            // problem, an outage) EVERY sign-in and every first request of a user fails it, so
            // an unbounded warn would be one line per sign-in. The text is unchanged; the line
            // carries how many were held back since the last.
            if let Some(held_back) = oidc
                .acceptance_failed_warn
                .admit(Instant::now(), ACCEPTANCE_FAILED_WARN_WINDOW)
            {
                warn!(
                    user_id = %user.id,
                    sqlstate = err.as_deref().unwrap_or("none"),
                    similar_warnings_held_back = held_back,
                    "accepting pending cluster invitations failed; the sign-in goes on"
                );
            }
        }
    }
}

pub(crate) const ACCEPT_PENDING_INVITATIONS_SQL: &str = "\
WITH me AS ( \
    SELECT id FROM app_users \
    WHERE id = $1 AND blocked_at IS NULL AND deleted_at IS NULL \
), pending AS ( \
    SELECT DISTINCT ON (i.cluster_id) i.cluster_id, i.role \
    FROM cluster_invitations i CROSS JOIN me \
    WHERE lower(i.email) = lower($2) AND i.role IN ('Admin', 'Manager', 'Viewer') \
    ORDER BY i.cluster_id, \
             CASE i.role WHEN 'Admin' THEN 2 WHEN 'Manager' THEN 3 ELSE 4 END, \
             i.created_at, i.id \
), granted AS ( \
    INSERT INTO cluster_members (cluster_id, user_id, role) \
    SELECT p.cluster_id, me.id, p.role FROM pending p CROSS JOIN me \
    ON CONFLICT (cluster_id, user_id) DO UPDATE SET role = CASE \
        WHEN (CASE EXCLUDED.role WHEN 'Owner' THEN 1 WHEN 'Admin' THEN 2 \
                                 WHEN 'Manager' THEN 3 WHEN 'Viewer' THEN 4 ELSE 9 END) \
           < (CASE cluster_members.role WHEN 'Owner' THEN 1 WHEN 'Admin' THEN 2 \
                                        WHEN 'Manager' THEN 3 WHEN 'Viewer' THEN 4 ELSE 9 END) \
        THEN EXCLUDED.role ELSE cluster_members.role END \
    RETURNING cluster_id, role \
), consumed AS ( \
    DELETE FROM cluster_invitations c USING me \
    WHERE lower(c.email) = lower($2) AND c.role IN ('Admin', 'Manager', 'Viewer') \
    RETURNING c.id \
) \
SELECT cluster_id, role FROM granted";

pub(crate) async fn load_legacy_user_by_email(
    client: &tokio_postgres::Client,
    email: &str,
) -> Result<Option<User>, ApiError> {
    let row = match client
        .query_opt(
            "SELECT u.id AS id, LOWER(u.email) AS email, u.password_hash AS password, \
                    u.name AS name, u.is_platform_admin AS is_admin, u.created_at AS created_at, \
                    c.license_level AS license_level, c.license_expires_at AS license_expires_at, \
                    c.platform_paused AS platform_paused, 'Allow'::TEXT AS ip_mismatch_policy \
             FROM users u \
             JOIN customers c ON c.id = u.customer_id \
             WHERE LOWER(u.email) = LOWER($1)",
            &[&email],
        )
        .await
    {
        Ok(row) => row,
        Err(err) if is_undefined_table(&err) => return Ok(None),
        Err(err) => return Err(db_error("failed to load legacy user by email", err)),
    };

    Ok(row.map(|value| user_from_row(&value)))
}

pub(crate) fn oidc_display_name(profile: &OidcUserInfoResponse) -> String {
    if !profile.name.trim().is_empty() {
        return profile.name.trim().to_string();
    }

    profile.email.clone()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdminVerdict {
    /// Verified: the signature, issuer and expiry check out and
    /// `realm_access.roles` contains `platform-admin`.
    Admin,
    /// A decision against admin: the token was checked and does not carry the role,
    /// OR it failed authentication (no `kid`, a `kid` the key set does not publish,
    /// a bad signature, an expired token, the wrong issuer, ...). Either way this
    /// request is not elevated, and the stored flag follows (a verified non-admin is
    /// demoted, as ever).
    NotAdmin,
    /// Could not verify: the JWKS endpoint could not be fetched or parsed, so the token
    /// was never checked. This request is not elevated, and nothing is written: the
    /// stored flag is neither cleared nor set.
    Unknown,
    /// Verified, and silent: the token authenticates but carries no `realm_access.roles`
    /// claim at all (VEZHA-219: a client of the same realm whose scope leaves the realm
    /// roles out, such as a CLI or service client). It says nothing about the role either
    /// way, so this request is not elevated (fail closed) and nothing is written: only a
    /// token that carries the role list may grant or take the stored flag, otherwise a
    /// narrower-scope client of an admin would end their dashboard and tunnels at the next
    /// tick. A role list that is present and lacks `platform-admin` is `NotAdmin`.
    NoClaim,
}

impl AdminVerdict {
    /// Only a verified admin elevates the request.
    pub(crate) fn is_admin(self) -> bool {
        self == AdminVerdict::Admin
    }

    /// The verdict as a decision to act on (`Some(is_admin)`), `None` for `Unknown` and
    /// `NoClaim`.
    pub(crate) fn decided(self) -> Option<bool> {
        match self {
            AdminVerdict::Admin => Some(true),
            AdminVerdict::NotAdmin => Some(false),
            AdminVerdict::Unknown | AdminVerdict::NoClaim => None,
        }
    }
}

pub(crate) async fn verify_admin_role(oidc: &OidcConfig, token: &str) -> AdminVerdict {
    let header = match jsonwebtoken::decode_header(token) {
        Ok(h) => h,
        Err(_) => return AdminVerdict::NotAdmin,
    };
    let Some(kid) = header.kid else {
        return AdminVerdict::NotAdmin;
    };

    // Try the cache once; on miss, refresh and try again. We don't
    // refresh on every call — only when the kid isn't in the cache or
    // the cache is older than JWKS_CACHE_TTL.
    let key = match get_jwks_key(oidc, &kid).await {
        Ok(Some(k)) => k,
        // The key set answered and does not publish this kid.
        Ok(None) => return AdminVerdict::NotAdmin,
        Err(unavailable) => {
            warn_admin_unverified(oidc, &unavailable);
            return AdminVerdict::Unknown;
        }
    };

    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.set_issuer(&[oidc.issuer_url.as_str(), oidc.external_issuer_url.as_str()]);
    // The library does not enforce `aud` — Keycloak puts client_id there only for
    // tokens issued for this client, but tokens issued for other
    // realm clients (CLI, kcadm, service accounts) won't match. When `OIDC_AUDIENCE`
    // is set it is checked below, from the claims, once the signature has verified
    // (VEZHA-55).
    validation.validate_aud = false;

    #[derive(serde::Deserialize)]
    struct Claims {
        #[serde(default)]
        realm_access: Option<RealmAccess>,
        #[serde(default)]
        aud: Option<serde_json::Value>,
        #[serde(default)]
        azp: Option<String>,
    }
    #[derive(serde::Deserialize)]
    struct RealmAccess {
        #[serde(default)]
        roles: Option<Vec<String>>,
    }

    match jsonwebtoken::decode::<Claims>(token, &key, &validation) {
        Ok(data) => {
            // `OIDC_AUDIENCE` set (VEZHA-55): the token must be for one of those audiences
            // (`aud` is, or lists, one of them) or issued to one of those clients (`azp`).
            // Anything else gets no elevation and, like a client whose scope leaves the roles
            // out, writes nothing: `NoClaim` (a token of another client of the realm must not
            // demote a stored admin). It never grants authentication.
            if !oidc.audiences.is_empty()
                && !token_audience_matches(
                    &oidc.audiences,
                    data.claims.aud.as_ref(),
                    data.claims.azp.as_deref(),
                )
            {
                return AdminVerdict::NoClaim;
            }
            // No `realm_access.roles` at all (VEZHA-219): the token is silent, not a "no".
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

pub(crate) fn token_audience_matches(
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

pub(crate) struct JwksUnavailable(pub(crate) String);

pub(crate) fn warn_admin_unverified(oidc: &OidcConfig, cause: &JwksUnavailable) {
    let Some(held_back) = oidc
        .admin_unverified_warn
        .admit(Instant::now(), ADMIN_UNVERIFIED_WARN_WINDOW)
    else {
        return;
    };
    warn!(
        jwks_url = %oidc.jwks_url,
        cause = %cause.0,
        similar_warnings_held_back = held_back,
        "could not verify the admin role (JWKS unavailable); this request is not elevated \
         and the stored admin flag is left unchanged"
    );
}

pub(crate) fn jwks_is_fresh(oidc: &OidcConfig, fetched_at: Option<Instant>) -> bool {
    fetched_at.is_some_and(|t| oidc.jwks_clock.now().saturating_duration_since(t) < oidc.jwks_ttl)
}

pub(crate) async fn get_jwks_key(
    oidc: &OidcConfig,
    kid: &str,
) -> Result<Option<jsonwebtoken::DecodingKey>, JwksUnavailable> {
    {
        let cache = oidc.jwks_cache.read().await;
        let fresh = jwks_is_fresh(oidc, cache.fetched_at);
        if fresh {
            if let Some(k) = cache.keys.get(kid) {
                return Ok(Some(k.clone()));
            }
            // Cache fresh but kid missing — Keycloak rotated keys.
            // Fall through to refresh.
        }
    }

    // Slow path, single flight (VEZHA-55 batch 4). The write lock of the cache is held only to
    // DECIDE and to SWAP, never across the network call: the single-flight mutex is what is held
    // while the identity provider is asked, so a slow or blackholed endpoint blocks the callers
    // that need a fetch (one fetch at a time, each of them then sees its outcome) and nobody
    // else. A caller that gets its turn first re-decides: the fetch before it may have refreshed
    // the keys (it returns them) or failed (the negative cache answers `Unknown` at once, so a
    // failing endpoint is asked once per `JWKS_FAILURE_BACKOFF`, not once per request).
    let flight = oidc.jwks_cache.read().await.flight.clone();
    let _turn = flight.lock().await;
    {
        let mut cache = oidc.jwks_cache.write().await;
        match jwks_plan(oidc, &mut cache, kid) {
            JwksStep::Done(answer) => return answer,
            JwksStep::Fetch => {}
        }
    }
    let fetched = refresh_jwks(&oidc.http_client, &oidc.jwks_url).await;
    let mut cache = oidc.jwks_cache.write().await;
    match fetched {
        Ok(new_keys) => {
            cache.keys = new_keys;
            cache.fetched_at = Some(oidc.jwks_clock.now());
            cache.last_failure = None;
            Ok(cache.keys.get(kid).cloned())
        }
        // The keys are not touched: a failed fetch neither empties the cache nor marks it
        // fresh. It is remembered for `JWKS_FAILURE_BACKOFF`.
        Err(err) => {
            let cause = format!("{err:#}");
            cache.last_failure = Some((oidc.jwks_clock.now(), cause.clone()));
            Err(JwksUnavailable(cause))
        }
    }
}

pub(crate) enum JwksStep {
    /// The answer is known without asking the identity provider.
    Done(Result<Option<jsonwebtoken::DecodingKey>, JwksUnavailable>),
    /// The key set has to be fetched.
    Fetch,
}

pub(crate) fn jwks_plan(oidc: &OidcConfig, cache: &mut JwksCacheInner, kid: &str) -> JwksStep {
    let fresh = jwks_is_fresh(oidc, cache.fetched_at);
    if fresh && let Some(key) = cache.keys.get(kid) {
        // refreshed by the fetch that held the flight before this caller
        return JwksStep::Done(Ok(Some(key.clone())));
    }
    // the negative cache: the last fetch failed a moment ago, do not ask again yet
    let now = oidc.jwks_clock.now();
    if let Some((failed_at, cause)) = &cache.last_failure
        && now.saturating_duration_since(*failed_at) < JWKS_FAILURE_BACKOFF
    {
        return JwksStep::Done(Err(JwksUnavailable(format!(
            "{cause} (not asked again for {} s after this failure)",
            JWKS_FAILURE_BACKOFF.as_secs()
        ))));
    }
    if fresh {
        // A fresh key set without this kid (a rotation, or a flood of made-up kids): the
        // refetch is allowed a bounded number of times per window (VEZHA-55).
        let (started, used) = match cache.unknown_kid_window {
            Some((started, used))
                if now.saturating_duration_since(started) < JWKS_UNKNOWN_KID_WINDOW =>
            {
                (started, used)
            }
            _ => (now, 0),
        };
        if used >= JWKS_UNKNOWN_KID_BURST {
            cache.unknown_kid_window = Some((started, used));
            return JwksStep::Done(Err(JwksUnavailable(
                "unknown key id: the forced refetch budget of this window is used up".into(),
            )));
        }
        cache.unknown_kid_window = Some((started, used + 1));
    }
    JwksStep::Fetch
}

pub(crate) async fn refresh_jwks(
    http: &HttpClient,
    url: &str,
) -> Result<HashMap<String, jsonwebtoken::DecodingKey>, anyhow::Error> {
    #[derive(serde::Deserialize)]
    struct Jwks {
        keys: Vec<JwkEntry>,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct JwkEntry {
        kid: Option<String>,
        kty: Option<String>,
        // RSA modulus + exponent, base64url-encoded. Skipped for non-RSA.
        n: Option<String>,
        e: Option<String>,
    }
    let response = http.get(url).send().await.context("fetch JWKS")?;
    if !response.status().is_success() {
        return Err(anyhow!("JWKS HTTP {}", response.status()));
    }
    let jwks: Jwks = response.json().await.context("parse JWKS body")?;
    let mut out = HashMap::new();
    for jwk in jwks.keys {
        let (Some(kid), Some(kty)) = (jwk.kid, jwk.kty) else {
            continue;
        };
        if kty != "RSA" {
            continue;
        }
        let (Some(n), Some(e)) = (jwk.n, jwk.e) else {
            continue;
        };
        if let Ok(key) = jsonwebtoken::DecodingKey::from_rsa_components(&n, &e) {
            out.insert(kid, key);
        }
    }
    // A key set with no usable key (`{"keys":[]}`, only non-RSA keys, ...) cannot verify
    // any token. A realm always publishes an active RSA signing key, so this is a broken
    // answer (a proxy, a half-started identity provider), not a statement about the
    // token: it is "could not verify", the same as a failed fetch (VEZHA-213 TL review).
    // Accepting it would also overwrite the cached keys with nothing and mark the empty
    // set fresh, and every stored admin would be demoted on the strength of it.
    if out.is_empty() {
        return Err(anyhow!("JWKS has no usable RSA key"));
    }
    Ok(out)
}

pub(crate) const ADMIN_UNVERIFIED_WARN_WINDOW: StdDuration = StdDuration::from_secs(60);

pub(crate) const ACCEPTANCE_FAILED_WARN_WINDOW: StdDuration = StdDuration::from_secs(60);

pub(crate) struct JwksCacheInner {
    /// kid -> decoding key. Empty until first refresh.
    pub(crate) keys: HashMap<String, jsonwebtoken::DecodingKey>,
    /// Instant of last successful fetch. None means "never fetched".
    pub(crate) fetched_at: Option<Instant>,
    /// Start of the current window of forced refetches for unknown kids, and how many of
    /// them it has used (VEZHA-55: a flood of unknown kids must not hammer the IdP).
    pub(crate) unknown_kid_window: Option<(Instant, u32)>,
    /// When the last fetch FAILED and why (VEZHA-55 batch 4: the negative cache). Within
    /// `JWKS_FAILURE_BACKOFF` of it no fetch is made: a verification that needs one is `Unknown`
    /// at once. Cleared by the next successful fetch. The keys and `fetched_at` are not touched.
    pub(crate) last_failure: Option<(Instant, String)>,
    /// Single flight: whoever holds it is the only one fetching. Held across the network call
    /// INSTEAD of the cache's write lock, so the readers of a fresh cache are never queued
    /// behind a slow or blackholed identity provider.
    pub(crate) flight: Arc<tokio::sync::Mutex<()>>,
}

impl JwksCacheInner {
    pub(crate) fn empty() -> Self {
        Self {
            keys: HashMap::new(),
            fetched_at: None,
            unknown_kid_window: None,
            last_failure: None,
            flight: Arc::new(tokio::sync::Mutex::new(())),
        }
    }
}

pub(crate) const JWKS_FAILURE_BACKOFF: StdDuration = StdDuration::from_secs(10);

pub(crate) const JWKS_CACHE_TTL: StdDuration = StdDuration::from_secs(300);

pub(crate) const JWKS_TTL_MIN: StdDuration = StdDuration::from_secs(60);

pub(crate) const JWKS_TTL_MAX: StdDuration = StdDuration::from_secs(3600);

pub(crate) const JWKS_UNKNOWN_KID_BURST: u32 = 8;

pub(crate) const JWKS_UNKNOWN_KID_WINDOW: StdDuration = StdDuration::from_secs(60);

#[derive(Default)]
pub(crate) struct JwksClock {
    pub(crate) offset_millis: std::sync::atomic::AtomicU64,
}

impl JwksClock {
    pub(crate) fn now(&self) -> Instant {
        Instant::now()
            + StdDuration::from_millis(self.offset_millis.load(std::sync::atomic::Ordering::SeqCst))
    }

    #[cfg(test)]
    pub(crate) fn advance(&self, by: StdDuration) {
        self.offset_millis.fetch_add(
            u64::try_from(by.as_millis()).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::SeqCst,
        );
    }
}

pub(crate) fn jwks_ttl_from_setting(raw: Option<&str>) -> StdDuration {
    let Some(raw) = raw else {
        return JWKS_CACHE_TTL;
    };
    match raw.trim().parse::<u64>() {
        Ok(seconds) => StdDuration::from_secs(seconds).clamp(JWKS_TTL_MIN, JWKS_TTL_MAX),
        Err(_) => {
            warn!("OIDC_JWKS_TTL_SECONDS is not a whole number of seconds; using the default");
            JWKS_CACHE_TTL
        }
    }
}

pub(crate) fn audiences_from_setting(raw: Option<&str>) -> Vec<String> {
    raw.map(|list| {
        list.split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(str::to_string)
            .collect()
    })
    .unwrap_or_default()
}

#[cfg(not(test))]
pub(crate) const OIDC_HTTP_TIMEOUT: StdDuration = StdDuration::from_secs(10);

#[cfg(test)]
pub(crate) const OIDC_HTTP_TIMEOUT: StdDuration = StdDuration::from_secs(300);

#[derive(Clone)]
pub(crate) struct AuthContext {
    pub(crate) user_id: Uuid,
    pub(crate) is_admin: bool,
}

pub(crate) const LEGACY_PASSWORD_PREFIX: u8 = 0x01;

pub(crate) const LEGACY_PASSWORD_SALT_LEN: usize = 16;

pub(crate) const LEGACY_PASSWORD_HASH_LEN: usize = 32;

pub(crate) const LEGACY_PASSWORD_TOTAL_LEN: usize =
    1 + LEGACY_PASSWORD_SALT_LEN + LEGACY_PASSWORD_HASH_LEN;

pub(crate) const LEGACY_PASSWORD_ITERATIONS: u32 = 100_000;

pub(crate) async fn require_user(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<AuthContext, ApiError> {
    let token = extract_bearer_token(headers).ok_or_else(|| {
        ApiError::unauthorized(codes::ERR_MISSING_BEARER_TOKEN, "missing bearer token")
    })?;
    require_user_from_token(state, token).await
}

pub(crate) async fn require_user_from_token(
    state: &AppState,
    token: &str,
) -> Result<AuthContext, ApiError> {
    require_user_with(state, token, PausedRule::Refuse)
        .await
        .map(|(auth, _)| auth)
}

pub(crate) async fn require_user_with(
    state: &AppState,
    token: &str,
    paused: PausedRule,
) -> Result<(AuthContext, User), ApiError> {
    let user = ensure_oidc_user_for_access_token(state, token, InvitationAcceptance::Skip).await?;
    // VEZHA-22 (G): the identity provider has vouched for the token, so this is the verified user:
    // the per-user limit on state-changing requests is charged here (inside the scope the router
    // layer opened for a POST / PUT / PATCH / DELETE; a no-op for any other request).
    abuse_limits::charge_user(user.id)?;
    reject_by_standing(state, &user.id, paused).await?;
    let auth = AuthContext {
        user_id: user.id,
        is_admin: user.is_admin,
    };
    Ok((auth, user))
}

pub(crate) async fn require_user_allowing_paused(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<(AuthContext, User), ApiError> {
    let token = extract_bearer_token(headers).ok_or_else(|| {
        ApiError::unauthorized(codes::ERR_MISSING_BEARER_TOKEN, "missing bearer token")
    })?;
    require_user_with(state, token, PausedRule::Allow).await
}

pub(crate) async fn require_admin(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<AuthContext, ApiError> {
    let auth = require_user(headers, state).await?;
    if !auth.is_admin {
        return Err(ApiError::forbidden(
            0x00080038,
            "platform admin role is required",
        ));
    }

    Ok(auth)
}

pub(crate) const AUTH_RATE_LIMIT_WINDOW: StdDuration = StdDuration::from_secs(5);

pub(crate) const AUTH_RATE_LIMIT_MAX_ENTRIES: usize = 10_000;

pub(crate) type AuthRateBucket = (Instant, u32);

pub(crate) static AUTH_RATE_LIMIT: std::sync::OnceLock<
    std::sync::Mutex<HashMap<(&'static str, String), AuthRateBucket>>,
> = std::sync::OnceLock::new();

pub(crate) fn auth_rate_limit_map()
-> &'static std::sync::Mutex<HashMap<(&'static str, String), AuthRateBucket>> {
    AUTH_RATE_LIMIT.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

pub(crate) fn auth_rate_limit_allowance(route: &str) -> u32 {
    if is_cookie_flow_route(route) { 20 } else { 1 }
}

pub(crate) fn is_cookie_flow_route(route: &str) -> bool {
    matches!(route, "refresh-cookie" | "oidc-exchange" | "logout")
}

pub(crate) const AUTH_RATE_INDISTINCT_WARN_INTERVAL: StdDuration = StdDuration::from_secs(600);

pub(crate) static AUTH_RATE_INDISTINCT_GATE: IntervalGate =
    IntervalGate::new(AUTH_RATE_INDISTINCT_WARN_INTERVAL);

pub(crate) static AUTH_RATE_INDISTINCT_LOGGED: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn note_cookie_route_unlimited(
    gate: &IntervalGate,
    logged: &AtomicUsize,
    route: &'static str,
    reason: client_ip::IndistinctPeer,
    now: Instant,
) -> bool {
    if gate.due(now).is_none() {
        return false;
    }
    let occurrence = logged.fetch_add(1, AtomicOrdering::Relaxed) + 1;
    warn!(
        occurrence,
        route,
        reason = reason.as_str(),
        "the auth rate limit is NOT applied to this cookie route: the callers cannot be told apart \
         (a reverse proxy is the TCP peer and TRUSTED_PROXY_COUNT does not name it), so one shared \
         bucket would let a single caller lock every user's silent refresh out; set \
         TRUSTED_PROXY_COUNT to the number of proxy hops (stack/DEPLOY.md). Logged at most once \
         every 10 minutes"
    );
    true
}

pub(crate) fn enforce_auth_rate_limit(
    headers: &HeaderMap,
    route: &'static str,
) -> Result<(), ApiError> {
    // Behind a proxy the callers cannot be told apart (`TRUSTED_PROXY_COUNT` unset or wrong: the
    // TCP peer is the proxy): the same client-key policy as the other limiters (`ClientIpPolicy::
    // limit_key`) applies. The three cookie routes are called by every signed-in browser, so one
    // shared bucket would let ONE anonymous caller 429 everybody's silent refresh (and the
    // frontend turns a 429 on oidc-exchange into a navigation to /auth/login: a redirect loop):
    // they are not limited then, and the line says so once per interval. login, register and
    // refresh keep their one request per window (they carry a secret the caller must know).
    if is_cookie_flow_route(route)
        && let Some(reason) = client_ip::indistinct_peer(headers)
    {
        note_cookie_route_unlimited(
            &AUTH_RATE_INDISTINCT_GATE,
            &AUTH_RATE_INDISTINCT_LOGGED,
            route,
            reason,
            Instant::now(),
        );
        return Ok(());
    }
    let client = match extract_client_ip(headers) {
        Some(ip) => client_ip::throttle_key(&ip),
        None => client_ip::UNKNOWN_THROTTLE_KEY.to_string(),
    };
    let mut map = match auth_rate_limit_map().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    auth_rate_limit_check(&mut map, route, client, Instant::now())
}

pub(crate) fn auth_rate_limit_check(
    map: &mut HashMap<(&'static str, String), AuthRateBucket>,
    route: &'static str,
    client: String,
    now: Instant,
) -> Result<(), ApiError> {
    // Periodic sweep: every 100th call drops anything older than 2×window.
    // Keeps the map bounded without paying eviction cost on every call.
    if map.len().is_multiple_of(100) {
        let stale = AUTH_RATE_LIMIT_WINDOW * 2;
        map.retain(|_, (opened, _)| now.duration_since(*opened) < stale);
        // Hard cap as a backstop against an attacker rotating IPs to
        // skip eviction. Drop oldest first.
        while map.len() >= AUTH_RATE_LIMIT_MAX_ENTRIES {
            let oldest = map
                .iter()
                .min_by_key(|(_, (opened, _))| *opened)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    map.remove(&k);
                }
                None => break,
            }
        }
    }
    // IPv6 clients are keyed on their /64 (VEZHA-209); the audit log keeps the full address.
    let key = (route, client);
    let allowance = auth_rate_limit_allowance(route);
    match map.get_mut(&key) {
        Some((opened, count)) if now.duration_since(*opened) < AUTH_RATE_LIMIT_WINDOW => {
            if *count >= allowance {
                return Err(ApiError::too_many_requests(
                    codes::ERR_AUTH_RATE_LIMITED,
                    "rate limit: try again in a few seconds",
                ));
            }
            *count += 1;
        }
        _ => {
            map.insert(key, (now, 1));
        }
    }
    Ok(())
}

pub(crate) fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    authorization_bearer_token(headers).or_else(|| extract_cookie_token(headers, "auth_token"))
}

pub(crate) fn authorization_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    value.strip_prefix("Bearer ")
}

pub(crate) fn extract_cookie_token<'a>(
    headers: &'a HeaderMap,
    cookie_name: &str,
) -> Option<&'a str> {
    // Every Cookie header line is read: HTTP/2 clients may send the cookie pairs as several
    // "crumb" lines, which the first-line-only read missed (F7). A line that is not text is skipped.
    for raw in headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
    {
        for piece in raw.split(';') {
            if let Some(value) = piece.trim().strip_prefix(&format!("{cookie_name}="))
                && !value.is_empty()
            {
                return Some(value);
            }
        }
    }
    None
}

pub(crate) fn set_auth_cookies(resp: &AuthResponse) -> HeaderMap {
    let mut h = HeaderMap::new();
    let secure = !is_truthy_env_flag(&std::env::var("INSECURE_DEV_COOKIES").unwrap_or_default());
    let secure_attr = if secure { "; Secure" } else { "" };
    // Compute access-token Max-Age from the AuthResponse's
    // `expires_at` (RFC 3339). Falls back to 5 minutes if parsing
    // fails — Keycloak's default access-token TTL is 5 minutes
    // anyway.
    let access_ttl = parse_rfc3339_to_max_age(&resp.expires_at).unwrap_or(300);
    // Refresh tokens last much longer (Keycloak default 30 min for
    // refresh, but configurable up to days). Set Max-Age slightly
    // shorter than the SSO session to be safe; 7 days is fine.
    let refresh_ttl: i64 = 7 * 24 * 3600;

    let access_cookie = format!(
        "auth_token={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{}",
        resp.access_token, access_ttl, secure_attr,
    );
    let refresh_cookie = format!(
        "auth_refresh_token={}; HttpOnly; SameSite=Strict; Path=/api/auth; Max-Age={}{}",
        resp.refresh_token, refresh_ttl, secure_attr,
    );
    // CSRF synchronizer. Random 32 bytes, URL-safe-base64, scoped
    // same as auth_token so it's sent on every API call. NOT
    // HttpOnly — JS needs to read it to mirror in the X-CSRF-Token
    // header.
    let csrf_value = generate_csrf_token();
    let csrf_cookie = format!(
        "csrf_token={csrf_value}; SameSite=Strict; Path=/; Max-Age={access_ttl}{secure_attr}",
    );
    if let Ok(v) = HeaderValue::from_str(&access_cookie) {
        h.append(header::SET_COOKIE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&refresh_cookie) {
        h.append(header::SET_COOKIE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&csrf_cookie) {
        h.append(header::SET_COOKIE, v);
    }
    h
}

pub(crate) fn generate_csrf_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn clear_auth_cookies() -> HeaderMap {
    let mut h = HeaderMap::new();
    let secure = !is_truthy_env_flag(&std::env::var("INSECURE_DEV_COOKIES").unwrap_or_default());
    let secure_attr = if secure { "; Secure" } else { "" };
    for (name, path, http_only) in [
        ("auth_token", "/", "HttpOnly; "),
        ("auth_refresh_token", "/api/auth", "HttpOnly; "),
        ("csrf_token", "/", ""),
    ] {
        let v =
            format!("{name}=; {http_only}SameSite=Strict; Path={path}; Max-Age=0{secure_attr}",);
        if let Ok(value) = HeaderValue::from_str(&v) {
            h.append(header::SET_COOKIE, value);
        }
    }
    h
}
