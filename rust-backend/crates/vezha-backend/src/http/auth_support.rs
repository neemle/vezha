// VEZHA-37: auth helpers, cookies, CSRF support and the refusal log (slice H3).

use crate::*;
use vezha_application::{IdentityErrorKind, Ports, TokenGrant};
use vezha_domain::access::{OwnerStanding, OwnerState};
use vezha_domain::entities::User;

/// The uniform answer when the account status cannot be read: no cause in the
/// body (the cause goes to the log), the same for every user and every route.
pub(crate) fn account_status_unavailable() -> ApiError {
    ApiError::service_unavailable(
        ERR_ACCOUNT_STATUS_UNAVAILABLE,
        "account status temporarily unavailable",
    )
}

/// The fixed text of the refusal (403 `0x00010029`, the next free code of the auth family) a
/// platform-paused non-admin account gets on every authenticated request but `GET /api/auth/me`
/// (VEZHA-91): the same for every user and route.
pub(crate) const ACCOUNT_PAUSED_MESSAGE: &str = "account has been paused";

/// What a platform-paused account (`app_users.platform_paused`) meets in
/// `read_account_standing` (VEZHA-91).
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

/// Refuse authentication flows for users whose `app_users` row is marked
/// blocked or deleted. Called from login, code exchange, refresh and `GET /api/auth/me`
/// (a platform-paused user passes here on purpose: `PausedRule::Allow`). Every other
/// authenticated request (`require_user_from_token`) and the WebSocket session watchdog
/// also refuse a paused non-admin (`reject_if_blocked_deleted_or_paused`, VEZHA-91).
///
/// Two situations, told apart on purpose (VEZHA-96; VEZHA-33 F2: a process always has a
/// business database, so the old "no database" third case is gone):
///
/// * the status cannot be read (`pool.get()` fails: the connection is
///   gone and the reconnect failed; or the query fails): the request is REFUSED
///   with 503 `0x00010028`, for everybody (a healthy user as well: that account
///   cannot be told from a blocked one while the database does not answer), and
///   the cause is logged at warn. It used to pass, so a blocked or deleted user
///   got through whenever the database broke between the first lookup of the
///   request (the user row, by e-mail) and this one (the status, by id);
/// * the lookup succeeds: deleted -> 403 `0x00010016`, blocked -> 403
///   `0x00010017`, otherwise it passes. A missing row also passes: nothing
///   marks the account blocked, and `ensure_oidc_user_db` has just created or
///   loaded the row (first logins are provisioned there, before this check).
///
/// No retry: nothing nearby retries a lookup, and the pool already reconnects once
/// per `get()`. The caller decides what a 503 means for it.
pub(crate) async fn reject_if_blocked_or_deleted(
    state: &AppState,
    user_id: &Uuid,
) -> Result<(), ApiError> {
    reject_by_standing(state, user_id, PausedRule::Allow).await
}

/// The one standing check of a request (VEZHA-91): the row under `paused`; a row that is not
/// there passes (nothing marks the account blocked, and `ensure_oidc_user_db` has just created or
/// loaded it). `reject_if_blocked_or_deleted` is `Allow`, the authenticated request
/// (`require_user_with`) passes its own rule. (The session watchdog reads `read_account_standing`
/// itself and treats a missing row as "no platform authority".)
pub(crate) async fn reject_by_standing(
    state: &AppState,
    user_id: &Uuid,
    paused: PausedRule,
) -> Result<(), ApiError> {
    read_account_standing(state, user_id, paused).await?;
    Ok(())
}

/// `reject_if_blocked_or_deleted` that also refuses a platform-paused non-admin account with
/// 403 `0x00010029` (VEZHA-91): what every authenticated request but `GET /api/auth/me` asks
/// (`require_user_with` passes `PausedRule::Refuse`; the tests name this one).
#[cfg(test)]
pub(crate) async fn reject_if_blocked_deleted_or_paused(
    state: &AppState,
    user_id: &Uuid,
) -> Result<(), ApiError> {
    reject_by_standing(state, user_id, PausedRule::Refuse).await
}

/// The row `reject_if_blocked_or_deleted` read, as far as the session watchdog needs it
/// (VEZHA-219): the STORED platform-admin flag, read with the status in the same statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AccountRow {
    /// No `app_users` row for the id.
    Missing,
    /// The row: `app_users.is_admin`.
    Stored { is_admin: bool },
}

/// `reject_if_blocked_or_deleted` that also says what it read (see there for the answers).
pub(crate) async fn read_account_standing(
    state: &AppState,
    user_id: &Uuid,
    paused: PausedRule,
) -> Result<AccountRow, ApiError> {
    // VEZHA-35 PG2c-3: the account is read through the access port, on the DIRECTORY pool (one checkout, a read in no transaction,
    // the pool's `lock_timeout` and acquire bound), as every other read of a gate has since PG2c-1: no connection of the in-tree
    // pool is held for it, and none across any other call. The classification is the domain's one rule (`OwnerState::classify`, the
    // adapter applies it), the same one the agent side applies to the owner of a cluster (VEZHA-163). This side refuses deleted and
    // blocked accounts, and (VEZHA-91, `PausedRule::Refuse`) a platform-paused one that is not a platform admin (the stored
    // `is_admin` of the same row decides).
    //
    // EVERY failure of the read is the request's refusal, for everybody and every route, with the family's own code (the cause goes
    // to the log, never to the body): a pool that cannot give a connection (it used to be the in-tree pool's refusal, answered with
    // this same 503), a lock, a cut connection, any statement that fails. Never a pass, never a refusal that names the account.
    let standing = state
        .ports
        .cluster_access
        .account_standing(*user_id)
        .await
        .map_err(|err| {
            if matches!(err, vezha_application::RepoError::Unavailable(_)) {
                warn!(
                    %user_id,
                    cause = %err,
                    "account status lookup: no database connection; refusing the request"
                );
            } else {
                warn!(
                    %user_id,
                    error = %err,
                    "account status lookup failed; refusing the request"
                );
            }
            account_status_unavailable()
        })?
        // no row: `Missing`, which passes here (nothing marks the account blocked) and is "no platform authority" for the watchdog
        .unwrap_or(OwnerStanding {
            state: OwnerState::Missing,
            is_admin: false,
        });
    account_row_for(standing.state, standing.is_admin, paused)
}

/// What an account's standing means for a request: the ONE mapping of [`OwnerState`]
/// to the answer, made of the database row (`read_account_standing`). Deleted -> 403 `0x00010016`,
/// blocked -> 403 `0x00010017`, platform-paused under `PausedRule::Refuse` and not an admin ->
/// 403 `0x00010029` (the code is spelled as a literal HERE, once: the role-refusal source scan
/// classifies by it); `Missing` is `AccountRow::Missing`.
pub(crate) fn account_row_for(
    state: OwnerState,
    is_admin: bool,
    paused: PausedRule,
) -> Result<AccountRow, ApiError> {
    match state {
        OwnerState::Missing => Ok(AccountRow::Missing),
        OwnerState::Deleted => Err(ApiError::forbidden(0x00010016, "account has been deleted")),
        OwnerState::Blocked => Err(ApiError::forbidden(0x00010017, "account has been blocked")),
        OwnerState::PlatformPaused if paused == PausedRule::Refuse && !is_admin => Err(
            ApiError::forbidden(codes::ERR_ACCOUNT_PAUSED, ACCOUNT_PAUSED_MESSAGE),
        ),
        OwnerState::Active | OwnerState::PlatformPaused => Ok(AccountRow::Stored { is_admin }),
    }
}

/// The token endpoint of the identity provider (login, code exchange, refresh): the `IdentityAdmin::exchange_token` port, which adds
/// the client id and, for a confidential client, the secret. `form` is the grant the handler built (`grant_type` and its fields);
/// it is read, never extended.
pub(crate) async fn exchange_oidc_token(
    ports: &Ports,
    form: &mut [(String, String)],
    invalid_message: &str,
) -> Result<OidcTokenResponse, ApiError> {
    // VEZHA-25 QA-2: an MCP token (`vzm_...`) offered as a refresh token, an authorization code or a
    // password is never forwarded to the identity provider either: the answer is the one of a credential
    // the provider refused (`ERR_INVALID_CREDENTIALS`, the caller's own text), and nothing leaves.
    if form
        .iter()
        .any(|(_, value)| crate::mcp::token::mentions_token(value))
    {
        return Err(ApiError::unauthorized(
            codes::ERR_INVALID_CREDENTIALS,
            invalid_message,
        ));
    }
    let Some(grant) = token_grant_of(form) else {
        // Not a grant any handler builds (password, authorization code, refresh token): nothing is sent.
        error!("the token request has no grant type the identity provider port knows");
        return Err(ApiError::internal(
            0x0001001A,
            "identity provider token exchange failed",
        ));
    };
    let tokens =
        ports
            .identity_admin
            .exchange_token(&grant)
            .await
            .map_err(|error| match error.kind {
                // the provider refused the credential itself (400 / 401): the caller's own text
                IdentityErrorKind::Rejected => {
                    ApiError::unauthorized(codes::ERR_INVALID_CREDENTIALS, invalid_message)
                }
                _ => identity_api_error(error),
            })?;
    let token_response = OidcTokenResponse {
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token,
        expires_in: tokens.expires_in,
    };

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

/// The grant a handler's form asks for. A field the handler did not put in is empty (the provider refuses it, as it refused the
/// form without the field).
fn token_grant_of(form: &[(String, String)]) -> Option<TokenGrant> {
    let field = |name: &str| {
        form.iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .unwrap_or_default()
    };
    match field("grant_type").as_str() {
        "password" => Some(TokenGrant::Password {
            username: field("username"),
            password: field("password"),
            scope: field("scope"),
        }),
        "authorization_code" => Some(TokenGrant::AuthorizationCode {
            code: field("code"),
            code_verifier: field("code_verifier"),
            redirect_uri: field("redirect_uri"),
        }),
        "refresh_token" => Some(TokenGrant::RefreshToken {
            refresh_token: field("refresh_token"),
        }),
        _ => None,
    }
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

/// When pending cluster invitations (VEZHA-70) are accepted: at sign-in and at provisioning,
/// never on every authenticated request.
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
    let profile = fetch_oidc_profile(&state.ports, token).await?;
    ensure_oidc_user_for_profile(state, &profile, token, acceptance).await
}

/// `ensure_oidc_user_for_access_token` for a profile the caller already read (the login reads it
/// first to compare the identity with the submitted e-mail before anything is stored).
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
    } = ensure_oidc_user_db(pool, oidc, &state.ports, profile, token, acceptance).await?;

    // What THIS request may do: an unverified admin claim grants no elevation, whatever
    // the stored flag says (the answer is for this request only; nothing is written).
    let mut user = stored;
    if admin_unverified {
        user.is_admin = false;
    }
    Ok(user)
}

/// The user an OIDC token maps to, as stored, and whether the token's admin role
/// could be checked for this request (VEZHA-213).
pub(crate) struct OidcUserSync {
    /// The user as stored: `is_admin` is the stored flag, synced from the token only
    /// when the verdict was a decision (`AdminVerdict::Admin` / `NotAdmin`).
    pub(crate) user: User,
    /// `verify_admin_role` gave no decision (`AdminVerdict::Unknown` or `NoClaim`): the request is not
    /// elevated and the stored flag was not written.
    pub(crate) admin_unverified: bool,
}

pub(crate) async fn fetch_oidc_profile(
    ports: &Ports,
    token: &str,
) -> Result<OidcUserInfoResponse, ApiError> {
    // VEZHA-25 (BA control 5, TL-A3-03): an MCP token (`vzm_...`) is never forwarded to the identity
    // provider. A client whose base URL points at the REST API instead of `/mcp` would hand a live
    // token to the userinfo endpoint (and into its logs); it is refused here, locally, with the answer
    // of a token the provider refused. Every credential of every route (header, cookie, WebSocket) passes
    // through this one call, and however the reader framed it (a blank, a quote, `auth_token= vzm_...`:
    // QA-1, `mentions_token`). The forms the token endpoint takes (the code, the password and the refresh
    // token of a login, an exchange and a refresh) are refused by `exchange_oidc_token` the same way
    // (QA-2).
    if crate::mcp::token::mentions_token(token) {
        return Err(ApiError::unauthorized(0x0001001E, "invalid access token"));
    }
    // The userinfo endpoint through the TokenVerifier port: every failure is a 401 to the caller's token (`identity_api_error`).
    let info = ports
        .token_verifier
        .userinfo(token)
        .await
        .map_err(identity_api_error)?;
    let mut profile = OidcUserInfoResponse {
        sub: info.sub,
        email: info.email,
        name: info.name,
        email_verified: info.email_verified,
    };
    profile.email = profile.email.trim().to_lowercase();

    if profile.email.is_empty() {
        return Err(ApiError::unauthorized(
            0x00010021,
            "access token email claim is required",
        ));
    }

    Ok(profile)
}

/// The answer of a write of `ensure_oidc_user_db` whose connection could not be taken again after
/// the verdict: the 500 of the statement that failed on the old single connection (`db_error`),
/// not the pool's 503 (the first lookup, before the verdict, keeps the 503).
pub(crate) fn write_without_connection(message: &str, cause: ApiError) -> ApiError {
    error!(code = cause.code, "{message}: no database connection");
    ApiError::internal(0x00FF0002, message)
}

/// The provisioning upsert of `ensure_oidc_user_db` (see the retry there).
pub(crate) const UPSERT_OIDC_USER_SQL: &str = "INSERT INTO app_users \
     (id, email, password, name, is_admin, created_at, license_level, \
      license_expires_at, platform_paused, ip_mismatch_policy) \
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
     ON CONFLICT (email) DO UPDATE SET \
     name = EXCLUDED.name";

/// The user an OIDC token maps to, stored or provisioned.
///
/// VEZHA-33 S1, step (f) of the architecture handoff: `verify_admin_role` may call the identity
/// provider (JWKS fetch, up to `OIDC_HTTP_TIMEOUT`), and a pooled connection is exclusive, so none
/// is held across that call. The lookups run on one connection that is given back BEFORE the
/// verdict is asked for; what the verdict decides (the admin-flag write, the provisioning insert,
/// the invitations) takes a connection again, as late as possible. The order of the statements and
/// of the verdict is the one of the single-connection code, and so is every answer.
pub(crate) async fn ensure_oidc_user_db(
    pool: &PgPool,
    oidc: &OidcConfig,
    ports: &Ports,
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
        let verdict = verify_admin_role(ports, token).await;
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
        let verdict = verify_admin_role(ports, token).await;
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

/// VEZHA-70: turns every PENDING invitation addressed to the signed-in user's VERIFIED e-mail
/// into a cluster membership with the invited role, and consumes the invitation, in ONE
/// statement (a data-modifying CTE, so all or nothing, and safe against a parallel sign-in:
/// the `(cluster_id, user_id)` key makes a second accept an update of the same row).
///
/// * Only when the identity provider asserted `email_verified = true` for this token (a
///   missing or false claim does nothing: the invitation stays pending) and the account is
///   neither blocked nor deleted (checked here and again inside the statement).
/// * An existing membership of the same cluster keeps the HIGHER role (never downgrades);
///   an invitation whose role is not a grantable one (`Viewer`, `Manager`, `Admin`) is left
///   alone, so no invitation can ever make an Owner.
/// * It never fails the sign-in: any database error is logged at warn with the user id and the
///   SQLSTATE only (never the e-mail, never the server's message); the invitation stays pending
///   and the next request tries again.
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

/// The acceptance statement (VEZHA-70). `$1` the user id, `$2` the verified, lower-cased
/// e-mail of the token. Rank: lower is higher (Owner 1, Admin 2, Manager 3, Viewer 4).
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

/// What `verify_admin_role` established about a token's admin claim (VEZHA-213): the four verdicts of the application crate
/// (`Admin`, `NotAdmin`, `Unknown`, `NoClaim`; "the token says no" and "the token could not be checked" are different facts and
/// the caller must not treat them alike).
pub(crate) use vezha_application::AdminVerdict;

/// Verifies the token's signature against Keycloak's key set, then checks for the `platform-admin` role inside
/// `realm_access.roles` (TASK-039-H, defence in depth): the TokenVerifier port, whose adapter holds the key-set cache, the
/// issuer and audience rules and the one warning of an `Unknown` verdict. Only `AdminVerdict::Admin` elevates; see the port
/// (`vezha_application::TokenVerifier::verify_admin_role`) and `rust-backend/TESTING.md` (`## VEZHA-36 O3`, `O3b`) for the verdicts.
///
/// Callers keep the order the QA of O3 pinned: `fetch_oidc_profile` (userinfo, which the provider answers 401 for a token it did
/// not sign) runs BEFORE this on every path, so only a token the provider accepts reaches the local check (an ID token is `Admin`
/// to the local check, and the garbage-kid budget of the key-set cache is only reachable through the provider's own acceptance).
pub(crate) async fn verify_admin_role(ports: &Ports, token: &str) -> AdminVerdict {
    ports.token_verifier.verify_admin_role(token).await
}

/// One "accepting pending cluster invitations failed" warning per this long (VEZHA-70 batch 4).
pub(crate) const ACCEPTANCE_FAILED_WARN_WINDOW: StdDuration = StdDuration::from_secs(60);

/// The bound on one call to the identity provider (userinfo, JWKS, token, admin API).
#[cfg(not(test))]
pub(crate) const OIDC_HTTP_TIMEOUT: StdDuration = StdDuration::from_secs(10);

/// The same bound in a test process, long enough never to fire by itself: the suites run
/// hundreds of apps and identity-provider stubs on a handful of threads, so under CPU load
/// (a busy CI runner, a loaded laptop) a loopback round trip to the in-process stub can wait
/// for the CPU longer than 10 s. The production bound then turned a slow answer into a
/// transport error, `0x0001001D` instead of the recorded answer (the `/metrics` cases of the
/// `health_auth` snapshots failed 3 runs of 5 under 48 busy loops; VEZHA-182 TL review).
/// A real IdP that never answers is not modelled by any test.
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

// ─────────────────────────────────────────────────────────────────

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

/// The one authenticated-request entry point (VEZHA-91): the user of the access token, then the
/// standing check under `paused` (`PausedRule::Refuse` for every request, `Allow` for
/// `GET /api/auth/me` alone). It answers the context AND the row it read (VEZHA-33 F1: `auth_me`
/// names the identity from it instead of asking a second authority).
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

/// `require_user` for `GET /api/auth/me` alone: a platform-paused user passes (VEZHA-91);
/// blocked, deleted and a database that cannot answer are refused as in `require_user`. It also
/// answers the row the authentication read.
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

// ─────────────────────────────────────────────────────────────────
// TASK-039-G — per-IP rate limit on unauthenticated auth endpoints.
//
// Pure in-process state; sufficient for a single-replica deployment
// (Hetzner CX33). Behind a load balancer with multiple replicas this
// would become per-replica, doubling/quadrupling the effective rate
// — fine for a 5-second window since attacker request budget stays
// modest, but worth migrating to Redis if we ever shard.
// ─────────────────────────────────────────────────────────────────

pub(crate) const AUTH_RATE_LIMIT_WINDOW: StdDuration = StdDuration::from_secs(5);

/// Hard cap on tracked (route, client) buckets. Capped to stop a
/// rotating-IP attacker from bloating memory; oldest entries are
/// evicted past this point. 10k is well above realistic legitimate
/// concurrent unique-IP login traffic.
pub(crate) const AUTH_RATE_LIMIT_MAX_ENTRIES: usize = 10_000;

/// The bucket of one `(route, client)`: when its window opened and how many requests it let in.
pub(crate) type AuthRateBucket = (Instant, u32);

pub(crate) static AUTH_RATE_LIMIT: std::sync::OnceLock<
    std::sync::Mutex<HashMap<(&'static str, String), AuthRateBucket>>,
> = std::sync::OnceLock::new();

pub(crate) fn auth_rate_limit_map()
-> &'static std::sync::Mutex<HashMap<(&'static str, String), AuthRateBucket>> {
    AUTH_RATE_LIMIT.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

/// Requests one client may make per [`AUTH_RATE_LIMIT_WINDOW`] on `route`. The password-bearing
/// routes (`login`, `register`, `refresh`) keep the one request per window. The three cookie-flow
/// routes added by VEZHA-64 (`refresh-cookie`, `oidc-exchange`, `logout`) take a burst: several
/// open tabs silently refresh at once and a redirect loop retries within seconds, which a limit
/// of one per window broke before (the reason they were left out).
pub(crate) fn auth_rate_limit_allowance(route: &str) -> u32 {
    if is_cookie_flow_route(route) { 20 } else { 1 }
}

/// The three cookie-flow routes (VEZHA-64): called by every signed-in browser, anonymously.
pub(crate) fn is_cookie_flow_route(route: &str) -> bool {
    matches!(route, "refresh-cookie" | "oidc-exchange" | "logout")
}

/// At most one "the cookie routes are not limited" line per this long.
pub(crate) const AUTH_RATE_INDISTINCT_WARN_INTERVAL: StdDuration = StdDuration::from_secs(600);

pub(crate) static AUTH_RATE_INDISTINCT_GATE: IntervalGate =
    IntervalGate::new(AUTH_RATE_INDISTINCT_WARN_INTERVAL);

pub(crate) static AUTH_RATE_INDISTINCT_LOGGED: AtomicUsize = AtomicUsize::new(0);

/// Says (rate limited by `gate`: one line per interval) that a cookie route was let through
/// unlimited because its callers cannot be told apart. Returns whether a line was logged. Never
/// carries anything the caller sent.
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

/// Enforce 1-request-per-AUTH_RATE_LIMIT_WINDOW per (route, client_ip).
/// `route` is a static label (`"login"`, `"register"`, `"refresh"`)
/// for keying the bucket by endpoint so a login retry doesn't lock
/// out a parallel register attempt from the same IP.
///
/// The client is the address `client_ip::stamp_client_ip` resolved: the TCP
/// peer, or the `TRUSTED_PROXY_COUNT`th entry from the right of
/// `X-Forwarded-For` (never a value the caller chose; VEZHA-209).
///
/// Fails CLOSED if there is no address (VEZHA-64 (5); it failed open): a request with no peer
/// information (a served connection always has one; only a request that did not come over a
/// socket, as in the in-process tests, lacks it) is counted in the one shared `unknown` bucket
/// of its route, so a path that strips the address gets the strictest treatment, not none.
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

/// The counting of [`enforce_auth_rate_limit`] on a map and a clock it is handed (a test seam of
/// the BERSERK run 2 stage 2: the process-global map and `Instant::now()` made the burst, the
/// window reset, the sweep and the entry cap untestable; the behaviour is unchanged, the
/// production caller passes the global map and the real clock).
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

/// Pull the access token from either the Authorization header (legacy
/// path, used by API consumers / CLI / curl) or from the
/// `auth_token` cookie set by `set_auth_cookies` (TASK-040-K). The
/// header wins when both are present so that an ad-hoc `curl` against
/// a logged-in session's cookie jar doesn't accidentally pick up a
/// stale browser session.
///
/// Returned as a borrowed `&str` so existing callers don't have to
/// allocate. We re-borrow the header value's lifetime; the cookie
/// path borrows from the Cookie header. Either way the caller's
/// `&HeaderMap` lifetime bounds the result.
pub(crate) fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    authorization_bearer_token(headers).or_else(|| extract_cookie_token(headers, "auth_token"))
}

/// The token of an `Authorization: Bearer <token>` header and nothing else: a header of another
/// scheme (`Basic`, ...) is not taken, and neither is the cookie. This is the ONE place that says
/// whether authentication takes the Authorization header (the CSRF guard skips its check only
/// then, F6; `/metrics` reads its credential only from here, F5).
pub(crate) fn authorization_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    value.strip_prefix("Bearer ")
}

/// Read a cookie by name from the Cookie header. Cookie syntax is a
/// `; ` separated list of `name=value` pairs (RFC 6265). We don't
/// handle quoted-string values because Keycloak's bearer tokens are
/// base64url-safe — no whitespace, semicolons, or quotes.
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

/// Build the `Set-Cookie` header set attached to login / refresh
/// responses (TASK-040-K). Returns a HeaderMap rather than a `Cookie`
/// jar abstraction to avoid pulling in a fresh dep — Set-Cookie
/// values are simple enough to format inline.
///
/// Three cookies:
///   * `auth_token`     — HttpOnly + SameSite=Strict + Secure;
///                        short-lived access JWT, scoped to `/`
///   * `auth_refresh_token` — HttpOnly + SameSite=Strict + Secure;
///                        long-lived refresh JWT, scoped to
///                        `/api/auth` so it isn't sent on the bulk
///                        of API traffic
///   * `csrf_token`     — *non-*HttpOnly + SameSite=Strict + Secure;
///                        synchronizer token the SPA reads via JS
///                        and echoes in the `X-CSRF-Token` header on
///                        every state-changing request. Defends
///                        cookie-mode auth against forged-form
///                        attacks even if a future CSP / SameSite
///                        regression slips through.
///
/// `Secure` matters in production; on localhost dev we still want
/// the cookies to flow over plain HTTP, so we omit `Secure` when
/// `INSECURE_DEV_COOKIES=1`. The flag is opt-in so the production
/// default stays Secure even if someone forgets to set it.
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

/// Random URL-safe-base64-encoded 32-byte token used as the CSRF
/// synchronizer value. Uniqueness comes from `rand::rng`; we don't
/// need cryptographic strength — synchroniser tokens just need to
/// be unguessable by a cross-origin script and stable across a
/// session.
pub(crate) fn generate_csrf_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Build the `Set-Cookie` headers that clear the auth cookies. Used
/// by logout. Same attributes as `set_auth_cookies` plus `Max-Age=0`.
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

pub(crate) fn decode_legacy_password_hash(
    value: &str,
) -> Option<(
    [u8; LEGACY_PASSWORD_SALT_LEN],
    [u8; LEGACY_PASSWORD_HASH_LEN],
)> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(value)
        .ok()?;
    if decoded.len() != LEGACY_PASSWORD_TOTAL_LEN || decoded[0] != LEGACY_PASSWORD_PREFIX {
        return None;
    }

    let mut salt = [0_u8; LEGACY_PASSWORD_SALT_LEN];
    let mut hash = [0_u8; LEGACY_PASSWORD_HASH_LEN];
    salt.copy_from_slice(&decoded[1..1 + LEGACY_PASSWORD_SALT_LEN]);
    hash.copy_from_slice(&decoded[1 + LEGACY_PASSWORD_SALT_LEN..]);
    Some((salt, hash))
}

pub(crate) fn ensure_legacy_password_hash(value: &str) -> String {
    if decode_legacy_password_hash(value).is_some() {
        return value.to_string();
    }

    hash_legacy_password(value)
}

pub(crate) fn hash_legacy_password(password: &str) -> String {
    let salt: [u8; LEGACY_PASSWORD_SALT_LEN] = rand::random();
    let mut hash = [0_u8; LEGACY_PASSWORD_HASH_LEN];
    pbkdf2_hmac::<Sha256>(
        password.as_bytes(),
        &salt,
        LEGACY_PASSWORD_ITERATIONS,
        &mut hash,
    );

    let mut combined = [0_u8; LEGACY_PASSWORD_TOTAL_LEN];
    combined[0] = LEGACY_PASSWORD_PREFIX;
    combined[1..1 + LEGACY_PASSWORD_SALT_LEN].copy_from_slice(&salt);
    combined[1 + LEGACY_PASSWORD_SALT_LEN..].copy_from_slice(&hash);
    base64::engine::general_purpose::STANDARD.encode(combined)
}

pub(crate) async fn load_user_by_email(
    client: &tokio_postgres::Client,
    email: &str,
) -> Result<Option<User>, ApiError> {
    let row = client
        .query_opt(
            "SELECT id, email, password, name, is_admin, created_at, license_level, \
             license_expires_at, platform_paused, ip_mismatch_policy, \
             blocked_at, deleted_at \
             FROM app_users WHERE email = $1",
            &[&email],
        )
        .await
        .map_err(|err| db_error("failed to load user by email", err))?;
    Ok(row.map(|row| user_from_row(&row)))
}

pub(crate) async fn load_user_by_id(
    client: &tokio_postgres::Client,
    user_id: Uuid,
) -> Result<Option<User>, ApiError> {
    let row = client
        .query_opt(
            "SELECT id, email, password, name, is_admin, created_at, license_level, \
             license_expires_at, platform_paused, ip_mismatch_policy, \
             blocked_at, deleted_at \
             FROM app_users WHERE id = $1",
            &[&user_id],
        )
        .await
        .map_err(|err| db_error("failed to load user by id", err))?;
    Ok(row.map(|row| user_from_row(&row)))
}
