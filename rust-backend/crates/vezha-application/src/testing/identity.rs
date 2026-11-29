//! The identity provider double: users, admin tokens, the token endpoint and userinfo in memory, with the semantics the
//! backend relies on today (404 is a success for block / unblock / delete and a failure for the role mapping; a duplicate
//! e-mail is a conflict; a refresh token and an authorisation code are single use). One struct implements both ports, as
//! the Keycloak adapter will.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use vezha_domain::datetime::{self, Timestamp};

use super::clock::ManualClock;
use crate::clock::Clock;
use crate::identity::{
    AdminToken, AdminVerdict, IdentityAccount, IdentityAdmin, IdentityError, IdentityErrorKind,
    IdentityStep, IdentityUserId, NewIdentityUser, TokenGrant, TokenSet, TokenVerifier,
    UserProfile,
};

/// A call about a user whose id cannot be one path segment: the real adapter refuses it before it sends anything (an empty id would
/// address the user list, `.` and `..` are dot segments a URL parser resolves), so does the double.
fn refuse_empty(step: IdentityStep, user: &IdentityUserId) -> Result<(), IdentityError> {
    if user.0.is_empty() || user.0 == "." || user.0 == ".." {
        Err(IdentityError::new(step, IdentityErrorKind::InvalidInput))
    } else {
        Ok(())
    }
}

/// How long an access token the double issues is valid (the `expires_in` it hands out).
const ACCESS_TOKEN_SECONDS: i64 = 300;

#[derive(Clone)]
struct UserRecord {
    email: String,
    password: String,
    name: String,
    enabled: bool,
    platform_admin: bool,
}

#[derive(Default)]
struct State {
    next: u64,
    users: BTreeMap<IdentityUserId, UserRecord>,
    admin_tokens: HashSet<String>,
    access_tokens: HashMap<String, (IdentityUserId, Timestamp)>,
    refresh_tokens: HashMap<String, IdentityUserId>,
    codes: HashMap<String, IdentityUserId>,
    failures: Vec<IdentityError>,
    verdict_override: Option<AdminVerdict>,
}

impl State {
    fn mint(&mut self, prefix: &str) -> String {
        self.next += 1;
        format!("{prefix}-{}", self.next)
    }

    fn issue(&mut self, user: &IdentityUserId, now: Timestamp) -> TokenSet {
        let access_token = self.mint("access");
        let refresh_token = self.mint("refresh");
        self.access_tokens.insert(
            access_token.clone(),
            (
                user.clone(),
                datetime::plus_seconds(now, ACCESS_TOKEN_SECONDS),
            ),
        );
        self.refresh_tokens
            .insert(refresh_token.clone(), user.clone());
        TokenSet {
            access_token,
            refresh_token,
            expires_in: ACCESS_TOKEN_SECONDS,
        }
    }

    fn find_by_email(&self, email: &str) -> Option<IdentityUserId> {
        let wanted = email.to_lowercase();
        self.users
            .iter()
            .find(|(_, record)| record.email.to_lowercase() == wanted)
            .map(|(id, _)| id.clone())
    }
}

/// The in-memory identity provider.
pub struct InMemoryIdentity {
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
}

impl Default for InMemoryIdentity {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryIdentity {
    /// A provider with no users whose clock never moves (its access tokens never expire).
    pub fn new() -> Self {
        Self::with_clock(Arc::new(ManualClock::at_unix(1_798_761_600)))
    }

    /// A provider with no users that reads time from `clock`: an access token it issues is valid for the `expires_in` of its
    /// [`TokenSet`] (300 s) and is refused by `userinfo` and `verify_admin_role` once the clock reaches that instant (the
    /// provider's `exp` check; VEZHA-36 O0 QA F7 / F9).
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        InMemoryIdentity {
            clock,
            state: Mutex::new(State::default()),
        }
    }

    /// Whether the access token issued with deadline `expires` is still valid now.
    fn alive(&self, expires: Timestamp) -> bool {
        datetime::millis_between(expires, self.clock.now()) > 0
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds a user without an admin call (seeding); returns its id.
    pub fn seed_user(
        &self,
        email: &str,
        password: &str,
        name: &str,
        platform_admin: bool,
    ) -> IdentityUserId {
        let mut state = self.lock();
        let id = IdentityUserId(state.mint("user"));
        state.users.insert(
            id.clone(),
            UserRecord {
                email: email.to_string(),
                password: password.to_string(),
                name: name.to_string(),
                enabled: true,
                platform_admin,
            },
        );
        id
    }

    /// Makes the next call that reaches `step` fail with `kind` (one shot; several can be queued, first in first out).
    pub fn fail_next(&self, step: IdentityStep, kind: IdentityErrorKind) {
        self.lock().failures.push(IdentityError::new(step, kind));
    }

    /// Registers a single-use authorisation `code` for `user`.
    pub fn issue_code(&self, code: &str, user: &IdentityUserId) {
        self.lock().codes.insert(code.to_string(), user.clone());
    }

    /// `Some(verdict)`: `verify_admin_role` answers it for every token (a key set that cannot be fetched is `Unknown`);
    /// `None` restores the decision from the user's role.
    pub fn set_verdict_override(&self, verdict: Option<AdminVerdict>) {
        self.lock().verdict_override = verdict;
    }

    /// `(email, enabled, platform_admin)` of a user, if the provider has it.
    pub fn user(&self, id: &IdentityUserId) -> Option<(String, bool, bool)> {
        self.lock()
            .users
            .get(id)
            .map(|u| (u.email.clone(), u.enabled, u.platform_admin))
    }

    /// How many users the provider has.
    pub fn user_count(&self) -> usize {
        self.lock().users.len()
    }

    /// The access token of a user, as the token endpoint would issue it (a shortcut for tests of the verifier).
    pub fn issue_access_token(&self, user: &IdentityUserId) -> String {
        let now = self.clock.now();
        self.lock().issue(user, now).access_token
    }

    fn step_guard(&self, step: IdentityStep) -> Result<MutexGuard<'_, State>, IdentityError> {
        let mut state = self.lock();
        if let Some(i) = state.failures.iter().position(|f| f.step == step) {
            return Err(state.failures.remove(i));
        }
        Ok(state)
    }

    fn admin_guard(
        &self,
        step: IdentityStep,
        token: &AdminToken,
    ) -> Result<MutexGuard<'_, State>, IdentityError> {
        let state = self.step_guard(step)?;
        if state.admin_tokens.contains(&token.token) {
            Ok(state)
        } else {
            Err(IdentityError::new(
                step,
                IdentityErrorKind::Refused { status: 401 },
            ))
        }
    }
}

#[async_trait]
impl IdentityAdmin for InMemoryIdentity {
    async fn admin_token(&self) -> Result<AdminToken, IdentityError> {
        let mut state = self.step_guard(IdentityStep::AdminToken)?;
        let token = state.mint("admin");
        state.admin_tokens.insert(token.clone());
        Ok(AdminToken {
            token,
            expires_in: Some(60),
        })
    }

    async fn create_user(
        &self,
        token: &AdminToken,
        user: &NewIdentityUser,
    ) -> Result<IdentityUserId, IdentityError> {
        let mut state = self.admin_guard(IdentityStep::CreateUser, token)?;
        if state.find_by_email(&user.email).is_some() {
            return Err(IdentityError::new(
                IdentityStep::CreateUser,
                IdentityErrorKind::Conflict,
            ));
        }
        let id = IdentityUserId(state.mint("user"));
        state.users.insert(
            id.clone(),
            UserRecord {
                email: user.email.clone(),
                password: user.password.clone(),
                name: user.name.clone(),
                enabled: true,
                platform_admin: false,
            },
        );
        Ok(id)
    }

    async fn set_user_enabled(
        &self,
        token: &AdminToken,
        user: &IdentityUserId,
        enabled: bool,
    ) -> Result<(), IdentityError> {
        refuse_empty(IdentityStep::SetUserEnabled, user)?;
        let mut state = self.admin_guard(IdentityStep::SetUserEnabled, token)?;
        if let Some(record) = state.users.get_mut(user) {
            record.enabled = enabled;
        }
        Ok(())
    }

    async fn delete_user(
        &self,
        token: &AdminToken,
        user: &IdentityUserId,
    ) -> Result<(), IdentityError> {
        refuse_empty(IdentityStep::DeleteUser, user)?;
        let mut state = self.admin_guard(IdentityStep::DeleteUser, token)?;
        state.users.remove(user);
        state.access_tokens.retain(|_, (owner, _)| owner != user);
        state.refresh_tokens.retain(|_, owner| owner != user);
        Ok(())
    }

    async fn set_platform_admin_role(
        &self,
        token: &AdminToken,
        user: &IdentityUserId,
        grant: bool,
    ) -> Result<(), IdentityError> {
        refuse_empty(IdentityStep::RoleMapping, user)?;
        let mut state = self.admin_guard(IdentityStep::RoleLookup, token)?;
        match state.users.get_mut(user) {
            Some(record) => {
                record.platform_admin = grant;
                Ok(())
            }
            None => Err(IdentityError::new(
                IdentityStep::RoleMapping,
                IdentityErrorKind::Refused { status: 404 },
            )),
        }
    }

    async fn user_exists(
        &self,
        token: &AdminToken,
        user: &IdentityUserId,
    ) -> Result<bool, IdentityError> {
        refuse_empty(IdentityStep::UserLookup, user)?;
        let state = self.admin_guard(IdentityStep::UserLookup, token)?;
        Ok(state.users.contains_key(user))
    }

    async fn user_account(
        &self,
        token: &AdminToken,
        user: &IdentityUserId,
    ) -> Result<IdentityAccount, IdentityError> {
        refuse_empty(IdentityStep::UserLookup, user)?;
        let state = self.admin_guard(IdentityStep::UserLookup, token)?;
        Ok(match state.users.get(user) {
            None => IdentityAccount::Missing,
            Some(record) if record.enabled => IdentityAccount::Enabled,
            Some(_) => IdentityAccount::Disabled,
        })
    }

    async fn exchange_token(&self, grant: &TokenGrant) -> Result<TokenSet, IdentityError> {
        let mut state = self.step_guard(IdentityStep::TokenExchange)?;
        let rejected =
            || IdentityError::new(IdentityStep::TokenExchange, IdentityErrorKind::Rejected);
        let user = match grant {
            TokenGrant::Password {
                username, password, ..
            } => state
                .find_by_email(username)
                .filter(|id| {
                    state
                        .users
                        .get(id)
                        .is_some_and(|u| u.enabled && u.password == *password)
                })
                .ok_or_else(rejected)?,
            TokenGrant::AuthorizationCode { code, .. } => {
                state.codes.remove(code).ok_or_else(rejected)?
            }
            TokenGrant::RefreshToken { refresh_token } => state
                .refresh_tokens
                .remove(refresh_token)
                .ok_or_else(rejected)?,
        };
        let now = self.clock.now();
        Ok(state.issue(&user, now))
    }
}

#[async_trait]
impl TokenVerifier for InMemoryIdentity {
    async fn userinfo(&self, access_token: &str) -> Result<UserProfile, IdentityError> {
        let state = self.step_guard(IdentityStep::Userinfo)?;
        let rejected = || IdentityError::new(IdentityStep::Userinfo, IdentityErrorKind::Rejected);
        let (id, expires) = state.access_tokens.get(access_token).ok_or_else(rejected)?;
        if !self.alive(*expires) {
            return Err(rejected());
        }
        let record = state
            .users
            .get(id)
            .filter(|u| u.enabled)
            .ok_or_else(rejected)?;
        Ok(UserProfile {
            sub: id.0.clone(),
            email: record.email.clone(),
            name: record.name.clone(),
            email_verified: true,
        })
    }

    async fn verify_admin_role(&self, token: &str) -> AdminVerdict {
        let state = self.lock();
        if let Some(verdict) = state.verdict_override {
            return verdict;
        }
        match state
            .access_tokens
            .get(token)
            .filter(|(_, expires)| self.alive(*expires))
            .and_then(|(id, _)| state.users.get(id))
        {
            Some(user) if user.platform_admin => AdminVerdict::Admin,
            _ => AdminVerdict::NotAdmin,
        }
    }
}
