// VEZHA-36 O3b: the identity-provider facades of the backend. Since O3b they are THIN DELEGATES: every exchange with Keycloak (the
// admin REST API, the token endpoint, userinfo, the key set and the local token check) is made by the `vezha-adapter-keycloak`
// adapter behind the two ports of `vezha-application` (`IdentityAdmin`, `TokenVerifier`), held by `AppState::ports`; this file keeps
// the names the handlers call and answers each failure with the ApiError the handler has always answered.
//
// The mapping (step, kind) -> (status, code, text) is ONE function, [`identity_api_error`], and it is the census table of
// `rust-backend/TESTING.md`, `## VEZHA-36 O3`; `identity_facade_golden_tests.rs` holds it as recorded answers.

use crate::*;
use vezha_application::{
    AdminToken, IdentityError, IdentityErrorKind, IdentityStep, IdentityUserId, NewIdentityUser,
    Ports,
};

/// The text of a failure the caller should not read more into (the identity provider could not be reached or its answer could
/// not be read).
const UNAVAILABLE: &str = "identity provider unavailable";
/// The text of a refused change of a user (block, unblock, role).
const UPDATE_FAILED: &str = "failed to update user in identity provider";

/// The ApiError a failed identity call is answered with: what each of the calls answered when it was written out in this file (the
/// logging of the failure, the status only and never a body, is the adapter's). This is the whole table of the census of
/// `rust-backend/TESTING.md`, `## VEZHA-36 O3`, in ONE function; the one text it cannot know is the caller's own for a refused
/// credential at the token endpoint (`exchange_oidc_token` puts it in). A `kind` a step has no row for reads as the step's "refused"
/// row (`InvalidInput`, a `Rejected` or `Conflict` the step does not know) or its "unavailable" row (a port that is not wired): the
/// adapter never produces them for those steps, so they only keep the mapping total.
pub(crate) fn identity_api_error(error: IdentityError) -> ApiError {
    use IdentityErrorKind as K;
    use IdentityStep as S;
    let kind = match (error.step, error.kind) {
        (_, K::NotWired(_)) => K::Unavailable,
        (_, K::InvalidInput) => K::Refused { status: 0 },
        (S::Userinfo | S::TokenExchange, K::Rejected) | (S::CreateUser, K::Conflict) => error.kind,
        (_, K::Rejected | K::Conflict) => K::Refused { status: 0 },
        (_, other) => other,
    };
    let internal = ApiError::internal;
    match (error.step, kind) {
        (S::AdminToken, K::Unavailable) => internal(0x00010001, UNAVAILABLE),
        (S::AdminToken, K::Unparsable) => internal(0x00010003, UNAVAILABLE),
        (S::AdminToken, K::MissingField) => {
            internal(0x00010004, "identity provider admin token missing")
        }
        (S::AdminToken, _) => internal(
            0x00010002,
            "failed to authenticate with identity provider admin",
        ),
        (S::CreateUser, K::Conflict) => {
            ApiError::conflict(0x00010006, "user with this email already exists")
        }
        (S::CreateUser, K::Unavailable) => internal(0x00010005, UNAVAILABLE),
        (S::CreateUser, K::MissingField) => {
            internal(0x00010008, "identity provider did not return user id")
        }
        (S::CreateUser, _) => internal(0x00010007, "failed to create user in identity provider"),
        (S::SetPassword, K::Unavailable) => internal(0x00010009, UNAVAILABLE),
        (S::SetPassword, _) => internal(0x0001000A, "failed to set password in identity provider"),
        (S::SetUserEnabled, K::Unavailable) => internal(0x0001000B, UNAVAILABLE),
        (S::SetUserEnabled, _) => internal(0x0001000C, UPDATE_FAILED),
        (S::DeleteUser, K::Unavailable) => internal(0x0001000D, UNAVAILABLE),
        (S::DeleteUser, _) => internal(0x0001000E, "failed to delete user in identity provider"),
        (S::UserLookup, K::Unavailable) => internal(0x0001000F, UNAVAILABLE),
        (S::UserLookup, _) => internal(0x00010010, "failed to query user in identity provider"),
        (S::RoleLookup, K::Unavailable) => {
            internal(codes::ERR_IDP_ROLE_LOOKUP_UNAVAILABLE, UNAVAILABLE)
        }
        (S::RoleLookup, K::Unparsable) => internal(codes::ERR_IDP_ROLE_UNREADABLE, UNAVAILABLE),
        (S::RoleLookup, K::MissingField) => internal(codes::ERR_IDP_ROLE_HAS_NO_ID, UPDATE_FAILED),
        (S::RoleLookup, _) => internal(codes::ERR_IDP_ROLE_LOOKUP_FAILED, UPDATE_FAILED),
        (S::RoleMapping, K::Unavailable) => {
            internal(codes::ERR_IDP_ROLE_MAPPING_UNAVAILABLE, UNAVAILABLE)
        }
        (S::RoleMapping, _) => internal(codes::ERR_IDP_ROLE_MAPPING_FAILED, UPDATE_FAILED),
        // The provider refused the credential itself (400 / 401 of the token endpoint): the caller's own text replaces this one.
        (S::TokenExchange, K::Rejected) => {
            ApiError::unauthorized(codes::ERR_INVALID_CREDENTIALS, "invalid credentials")
        }
        (S::TokenExchange, K::Unavailable) => {
            internal(0x00010018, "identity provider token exchange failed")
        }
        (S::TokenExchange, K::Unparsable) => {
            internal(0x0001001B, "identity provider token payload is invalid")
        }
        (S::TokenExchange, _) => internal(0x0001001A, "identity provider token exchange failed"),
        // The userinfo failures are all answers to the caller's token: a 401, whatever went wrong.
        (S::Userinfo, K::Rejected) => ApiError::unauthorized(0x0001001E, "invalid access token"),
        (S::Userinfo, K::Unavailable) => ApiError::unauthorized(0x0001001D, "invalid access token"),
        (S::Userinfo, K::Unparsable | K::MissingField) => {
            ApiError::unauthorized(0x00010020, "invalid access token")
        }
        (S::Userinfo, _) => ApiError::unauthorized(0x0001001F, "invalid access token"),
    }
}

/// The admin token as the port wants it: the facades take the token as text (the handlers keep it in a `String`).
fn admin(token: &str) -> AdminToken {
    AdminToken {
        token: token.to_string(),
        expires_in: None,
    }
}

pub(crate) async fn get_keycloak_admin_token(ports: &Ports) -> Result<String, ApiError> {
    request_keycloak_admin_token(ports)
        .await
        .map(|(token, _expires_in)| token)
}

/// The admin token and the `expires_in` (seconds) the identity provider gave it, if it said.
pub(crate) async fn request_keycloak_admin_token(
    ports: &Ports,
) -> Result<(String, Option<u64>), ApiError> {
    ports
        .identity_admin
        .admin_token()
        .await
        .map(|token| (token.token, token.expires_in))
        .map_err(identity_api_error)
}

/// Creates a registrant at the identity provider (the user, then the password). A 409 is the conflict answer; the display name is
/// split into first and last name by the adapter.
pub(crate) async fn create_keycloak_user(
    ports: &Ports,
    admin_token: &str,
    email: &str,
    password: &str,
    name: &str,
) -> Result<(), ApiError> {
    ports
        .identity_admin
        .create_user(
            &admin(admin_token),
            &NewIdentityUser {
                email: email.to_string(),
                password: password.to_string(),
                name: name.to_string(),
            },
        )
        .await
        .map(|_user_id| ())
        .map_err(identity_api_error)
}

/// Set the `enabled` flag on a Keycloak user (block/unblock). A 404 from Keycloak is a success (the Vezha-side state is still
/// authoritative for login rejection).
pub(crate) async fn keycloak_set_user_enabled(
    ports: &Ports,
    admin_token: &str,
    keycloak_user_id: &str,
    enabled: bool,
) -> Result<(), ApiError> {
    ports
        .identity_admin
        .set_user_enabled(
            &admin(admin_token),
            &IdentityUserId(keycloak_user_id.to_string()),
            enabled,
        )
        .await
        .map_err(identity_api_error)
}

/// Delete a user in Keycloak. A 404 is treated as success (already deleted).
pub(crate) async fn keycloak_delete_user(
    ports: &Ports,
    admin_token: &str,
    keycloak_user_id: &str,
) -> Result<(), ApiError> {
    ports
        .identity_admin
        .delete_user(
            &admin(admin_token),
            &IdentityUserId(keycloak_user_id.to_string()),
        )
        .await
        .map_err(identity_api_error)
}

/// Grants (`grant = true`) or removes the realm role `platform-admin` of a Keycloak user (VEZHA-84): the platform-admin role is
/// owned by the identity provider, the token claim overwrites the stored flag on the user's next request, so a role change has to
/// be made THERE to last. Unlike block / unblock / delete, a 404 is NOT a success here: a user Keycloak does not know cannot hold
/// the role, and the caller stores nothing on an `Err`.
pub(crate) async fn keycloak_set_platform_admin_role(
    ports: &Ports,
    admin_token: &str,
    keycloak_user_id: &str,
    grant: bool,
) -> Result<(), ApiError> {
    ports
        .identity_admin
        .set_platform_admin_role(
            &admin(admin_token),
            &IdentityUserId(keycloak_user_id.to_string()),
            grant,
        )
        .await
        .map_err(identity_api_error)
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

    let admin_token = get_keycloak_admin_token(&state.ports).await?;

    let mut missing = 0usize;
    let mut errors = 0usize;

    for row in &rows {
        let id: Uuid = row.get("id");
        let email: String = row.get("email");
        match keycloak_user_exists(&state.ports, &admin_token, &id.to_string()).await {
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
    ports: &Ports,
    admin_token: &str,
    keycloak_user_id: &str,
) -> Result<bool, ApiError> {
    ports
        .identity_admin
        .user_exists(
            &admin(admin_token),
            &IdentityUserId(keycloak_user_id.to_string()),
        )
        .await
        .map_err(identity_api_error)
}
