//! The identity provider ports: [`IdentityAdmin`] (the admin API and the token endpoint of the provider) and
//! [`TokenVerifier`] (what a presented access token says). Today ~8 `keycloak_*` functions, `exchange_oidc_token`,
//! `fetch_oidc_profile` and `verify_admin_role` working on `OidcConfig`; one adapter struct (`vezha-adapter-keycloak`,
//! O3) implements both.
//!
//! Every failing call names the [`IdentityStep`] that failed and HOW ([`IdentityErrorKind`]); the backend maps
//! `(step, kind)` to the ApiError code it answers today (`0x00010001` ...). The adapter keeps the logging of the
//! provider's failures (status only, never a body: a refused answer can echo a secret), the HTTP timeout
//! (`OIDC_HTTP_TIMEOUT`), the proxy behaviour and the JWKS cache.
//!
//! What stays with the CALLER (the facade functions keep their names): the refusal to forward an MCP token to the
//! provider (`mentions_token`: it runs BEFORE the port is called), the trimming / lower-casing of the profile's e-mail
//! and its emptiness check, and the emptiness check of the token set.

use std::fmt;

use async_trait::async_trait;

use crate::error::NotWired;

/// The call of the provider that failed: one per call site, because each has its own error code today.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IdentityStep {
    /// Obtaining the admin token (client credentials, else the admin user's password grant).
    AdminToken,
    /// `POST /users`.
    CreateUser,
    /// `PUT /users/{id}/reset-password` (the second call of creating a user).
    SetPassword,
    /// `PUT /users/{id}` with `enabled`.
    SetUserEnabled,
    /// `DELETE /users/{id}`.
    DeleteUser,
    /// `GET /roles/{role}` (the first call of changing the platform-admin role).
    RoleLookup,
    /// `POST` / `DELETE /users/{id}/role-mappings/realm`.
    RoleMapping,
    /// `GET /users/{id}`.
    UserLookup,
    /// The token endpoint (login, code exchange, refresh).
    TokenExchange,
    /// The userinfo endpoint.
    Userinfo,
}

/// How the step failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityErrorKind {
    /// No answer (connection, timeout, TLS).
    Unavailable,
    /// An answer whose status is not a success (and not one the step treats as a result).
    Refused {
        /// The HTTP status.
        status: u16,
    },
    /// The body was not what the step reads (not JSON, wrong shape).
    Unparsable,
    /// The body parsed but lacks a field the step needs (the token, the role id).
    MissingField,
    /// `CreateUser`: the provider already has a user with that e-mail (409).
    Conflict,
    /// The provider refused the credential itself: bad password, code or refresh token (token endpoint 400 / 401), an
    /// access token it does not accept (userinfo 401 / 403).
    Rejected,
    /// The adapter refused the call before it sent anything: an argument cannot be put on the wire (an empty user id: a
    /// request for `/users/` would be the user LIST, not a user). Nothing reached the provider.
    InvalidInput,
    /// No adapter is wired ([`crate::Ports::unwired`]).
    NotWired(NotWired),
}

/// A failed identity call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityError {
    /// What failed.
    pub step: IdentityStep,
    /// How.
    pub kind: IdentityErrorKind,
}

impl IdentityError {
    /// `kind` at `step`.
    pub fn new(step: IdentityStep, kind: IdentityErrorKind) -> Self {
        IdentityError { step, kind }
    }
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            IdentityErrorKind::NotWired(e) => fmt::Display::fmt(&e, f),
            kind => write!(f, "identity provider call {:?} failed: {kind:?}", self.step),
        }
    }
}

impl std::error::Error for IdentityError {}

/// The id of a user in the identity provider (Keycloak's UUID text).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdentityUserId(pub String);

/// The bearer token of the provider's admin API. A secret: `Debug` shows only that it is one.
#[derive(Clone, PartialEq, Eq)]
pub struct AdminToken {
    /// The token itself.
    pub token: String,
    /// The `expires_in` (seconds) the provider gave it, if it said (the session watchdog caches the token for part of it).
    pub expires_in: Option<u64>,
}

impl fmt::Debug for AdminToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminToken")
            .field("token", &"<redacted>")
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

/// A registrant. The password is a secret: `Debug` hides it.
#[derive(Clone, PartialEq, Eq)]
pub struct NewIdentityUser {
    /// The e-mail address, which is also the user name.
    pub email: String,
    /// The initial (non-temporary) password.
    pub password: String,
    /// The display name; the adapter splits it into first and last name as `create_keycloak_user` does.
    pub name: String,
}

impl fmt::Debug for NewIdentityUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewIdentityUser")
            .field("email", &self.email)
            .field("password", &"<redacted>")
            .field("name", &self.name)
            .finish()
    }
}

/// What the token endpoint is asked for. The adapter adds the client id and secret.
#[derive(Clone, PartialEq, Eq)]
pub enum TokenGrant {
    /// `grant_type=password`.
    Password {
        /// The user name (the e-mail).
        username: String,
        /// The password.
        password: String,
        /// The requested scope (`OidcConfig::scope`).
        scope: String,
    },
    /// `grant_type=authorization_code` (PKCE).
    AuthorizationCode {
        /// The single-use code.
        code: String,
        /// The PKCE verifier.
        code_verifier: String,
        /// The redirect URI of the authorisation request.
        redirect_uri: String,
    },
    /// `grant_type=refresh_token`.
    RefreshToken {
        /// The refresh token.
        refresh_token: String,
    },
}

impl fmt::Debug for TokenGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TokenGrant::Password { .. } => "TokenGrant::Password(<redacted>)",
            TokenGrant::AuthorizationCode { .. } => "TokenGrant::AuthorizationCode(<redacted>)",
            TokenGrant::RefreshToken { .. } => "TokenGrant::RefreshToken(<redacted>)",
        })
    }
}

/// The tokens the provider issued. Secrets: `Debug` hides them. Not validated here: the caller refuses an empty access or
/// refresh token as it does today.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenSet {
    /// The access token.
    pub access_token: String,
    /// The refresh token (empty when the provider sent none).
    pub refresh_token: String,
    /// Seconds until the access token expires (0 when the provider sent none).
    pub expires_in: i64,
}

impl fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenSet")
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

/// What the provider's userinfo endpoint says about the holder of an access token, as sent (the caller trims and
/// lower-cases the e-mail).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserProfile {
    /// The subject (the provider's user id).
    pub sub: String,
    /// The e-mail address.
    pub email: String,
    /// The display name.
    pub name: String,
    /// The provider's `email_verified` assertion; anything but a true assertion reads as `false` (fail closed).
    pub email_verified: bool,
}

/// What the provider says about one account (`GET /users/{id}`): the answer the session watchdog (`idp_standing`) acts on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityAccount {
    /// The provider has no such user (404).
    Missing,
    /// The user exists and its `enabled` flag is the JSON boolean `true`.
    Enabled,
    /// The user exists and its `enabled` flag is the JSON boolean `false`.
    Disabled,
    /// A success status whose body is JSON but has no boolean `enabled` (anything but an explicit boolean decides nothing).
    Undecided,
}

/// What `verify_admin_role` decided about a token (VEZHA-213, VEZHA-219). Only `Admin` elevates a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminVerdict {
    /// Verified, and the realm role list holds `platform-admin`.
    Admin,
    /// A decision: not an admin (no key for the token's `kid`, a failed signature / expiry / issuer, a role list without
    /// the role). The stored flag follows it.
    NotAdmin,
    /// The token was NOT checked (the key set could not be fetched or parsed): not elevated, nothing is written.
    Unknown,
    /// Verified and silent: no role list at all (a client whose scope leaves the realm roles out, or an audience that
    /// does not match): not elevated, nothing is written.
    NoClaim,
}

impl AdminVerdict {
    /// Only a verified admin elevates the request.
    pub fn is_admin(self) -> bool {
        self == AdminVerdict::Admin
    }

    /// The verdict as a decision to act on (`Some(is_admin)`), `None` for `Unknown` and `NoClaim`.
    pub fn decided(self) -> Option<bool> {
        match self {
            AdminVerdict::Admin => Some(true),
            AdminVerdict::NotAdmin => Some(false),
            AdminVerdict::Unknown | AdminVerdict::NoClaim => None,
        }
    }
}

/// The admin side of the identity provider.
#[async_trait]
pub trait IdentityAdmin: Send + Sync {
    /// A fresh admin token (`request_keycloak_admin_token`).
    async fn admin_token(&self) -> Result<AdminToken, IdentityError>;

    /// Creates a user and sets their password (`create_keycloak_user`: two calls). Returns the provider's id for the user
    /// (the facade ignores it today). [`IdentityErrorKind::Conflict`] at `CreateUser` when the e-mail exists.
    async fn create_user(
        &self,
        token: &AdminToken,
        user: &NewIdentityUser,
    ) -> Result<IdentityUserId, IdentityError>;

    /// Blocks (`enabled = false`) or unblocks a user. A user the provider does not know is a SUCCESS (the Vezha-side state
    /// is authoritative).
    async fn set_user_enabled(
        &self,
        token: &AdminToken,
        user: &IdentityUserId,
        enabled: bool,
    ) -> Result<(), IdentityError>;

    /// Deletes a user. A user the provider does not know is a SUCCESS (already deleted).
    async fn delete_user(
        &self,
        token: &AdminToken,
        user: &IdentityUserId,
    ) -> Result<(), IdentityError>;

    /// Grants (`grant = true`) or removes the realm role `platform-admin`. Idempotent. Unlike the calls above a user the
    /// provider does not know is a FAILURE (`RoleMapping`, status 404): it cannot hold the role.
    async fn set_platform_admin_role(
        &self,
        token: &AdminToken,
        user: &IdentityUserId,
        grant: bool,
    ) -> Result<(), IdentityError>;

    /// Whether the provider still has the user: `Ok(false)` on a 404, an error on every other failure (so a transient
    /// error is not read as "gone").
    async fn user_exists(
        &self,
        token: &AdminToken,
        user: &IdentityUserId,
    ) -> Result<bool, IdentityError>;

    /// What the provider says about the account (`GET /users/{id}`, the watchdog's lookup): [`IdentityAccount::Missing`] on a
    /// 404, otherwise the explicit boolean `enabled` of the user representation. Every failure is an error whose step is
    /// `UserLookup`: no answer is `Unavailable`; a status that is not a success is `Refused { status }` (the caller reads a
    /// 401 / 403 as "the admin token was refused"); a body that is not JSON is `Unparsable`.
    ///
    /// **Quiet by contract**: an implementation writes NO log line of its own for this call, only the typed failure. The caller asks
    /// for every user with an open session on every tick and logs through its own gate (one warning per 5 minutes); a line per failed
    /// lookup would be one per user per tick during an outage.
    async fn user_account(
        &self,
        token: &AdminToken,
        user: &IdentityUserId,
    ) -> Result<IdentityAccount, IdentityError>;

    /// The token endpoint: exchanges a credential for tokens (`exchange_oidc_token` after its MCP-token refusal).
    /// [`IdentityErrorKind::Rejected`] when the provider refuses the credential (400 / 401).
    async fn exchange_token(&self, grant: &TokenGrant) -> Result<TokenSet, IdentityError>;
}

/// What a presented access token says.
#[async_trait]
pub trait TokenVerifier: Send + Sync {
    /// The userinfo endpoint (`fetch_oidc_profile` before its normalisation). [`IdentityErrorKind::Rejected`] when the
    /// provider does not accept the token (401 / 403).
    async fn userinfo(&self, access_token: &str) -> Result<UserProfile, IdentityError>;

    /// Verifies the token's signature against the provider's key set and reads the `platform-admin` role from it
    /// (`verify_admin_role`). Infallible by contract: every failure is one of the four verdicts, and an adapter that
    /// cannot decide answers [`AdminVerdict::Unknown`] (fail closed). The placeholder of [`crate::Ports::unwired`] does so.
    async fn verify_admin_role(&self, token: &str) -> AdminVerdict;
}
