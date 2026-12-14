//! The MCP store double (VEZHA-29 S-RAW-3): the rules of the port over plain collections, as a small database of its own: accounts,
//! clusters, members, servers, tokens, grants, settings and audit rows. The foreign keys, the cap of the name and the unique hash of the
//! real tables are modelled where the port can reach them; the clock stamps every instant (the real one is the database's, the contract
//! suite moves both with [`McpFixture::age`]), and `fail_with` scripts a failing store.
//!
//! The double plays the [`McpFixture`] of the contract suite for itself (it is the fixture of the in-memory run; the adapter's tests bring
//! one over the real tables).
//!
//! One lock guards the whole state and a unit of work (a mint, a revoke, a change of settings) holds it from its first read to its last
//! write: the per-cluster lock of the real adapter is the double's only lock, and an unit that is refused writes nothing because nothing is
//! written before the last refusal can happen (the real adapter rolls back, the observable result is the same).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::{self, Timestamp};

use super::clock::ManualClock;
use super::contract_mcp_store::{AuditEntry, Identity, McpFixture, ServerSpec, TokenMarks};
use super::favorites::counter_id;
use crate::clock::Clock;
use crate::mcp_store::{
    AdminAuditRow, AuditRow, CallFacts, Grant, GrantRow, McpStore, MintOutcome, MintToken,
    RevokeAllAudit, RevokeAudit, RevokeOutcome, ServerMcp, SettingsDecide, SettingsOutcome,
    SettingsVerdict, Step, StepError, TokenBrief, TokenListItem, TokenRow,
};
use crate::repo::RepoError;

struct Account {
    deleted: bool,
    blocked: bool,
    paused: bool,
}

struct Token {
    id: Uuid,
    cluster: Uuid,
    created_by: Uuid,
    name: String,
    prefix: String,
    hash: Vec<u8>,
    created_at: Timestamp,
    expires_at: Timestamp,
    revoked_at: Option<Timestamp>,
    revoked_by: Option<Uuid>,
    revoked_reason: Option<String>,
    last_used_at: Option<Timestamp>,
    last_used_ip: Option<String>,
}

struct GrantRecord {
    token: Uuid,
    server: Uuid,
    level: String,
    requires_approval: bool,
}

struct Server {
    id: Uuid,
    cluster: Uuid,
    spec: ServerSpec,
}

struct Settings {
    mode: String,
    full_until: Option<Timestamp>,
    roots: String,
    updated_by: Option<Uuid>,
    updated_at: Timestamp,
}

struct AuditRecord {
    cluster: Uuid,
    actor_type: &'static str,
    actor_id: Uuid,
    action: String,
    resource_type: String,
    resource_id: Option<Uuid>,
    /// `metadata->>'status'`
    status: Option<String>,
    ip: Option<String>,
    id: Uuid,
    created_at: Timestamp,
}

#[derive(Default)]
struct State {
    accounts: HashMap<Uuid, Account>,
    clusters: HashMap<Uuid, Uuid>,
    members: HashMap<(Uuid, Uuid), String>,
    servers: Vec<Server>,
    tokens: Vec<Token>,
    grants: Vec<GrantRecord>,
    settings: HashMap<Uuid, Settings>,
    audit: Vec<AuditRecord>,
    failing: Option<RepoError>,
    issued: usize,
}

/// The in-memory MCP store.
pub struct InMemoryMcpStore {
    clock: Arc<ManualClock>,
    state: Mutex<State>,
}

impl InMemoryMcpStore {
    /// An empty store stamping every row with `clock`.
    pub fn new(clock: Arc<ManualClock>) -> Self {
        InMemoryMcpStore {
            clock,
            state: Mutex::new(State::default()),
        }
    }

    /// `Some(error)`: every call fails with it until called again with `None`; nothing is changed by a failing call.
    pub fn fail_with(&self, error: Option<RepoError>) {
        self.lock().failing = error;
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn up(&self) -> Result<MutexGuard<'_, State>, RepoError> {
        let state = self.lock();
        match &state.failing {
            Some(error) => Err(error.clone()),
            None => Ok(state),
        }
    }

    fn unit(&self) -> Result<MutexGuard<'_, State>, StepError> {
        self.up().map_err(|error| StepError {
            step: Step::Begin,
            error,
        })
    }

    fn now(&self) -> Timestamp {
        self.clock.now()
    }

    fn next_id(&self, kind: u64) -> Uuid {
        let mut state = self.lock();
        state.issued += 1;
        counter_id(kind, state.issued)
    }
}

/// `expires_at <= now`.
fn expired(token: &Token, now: Timestamp) -> bool {
    token.expires_at <= now
}

/// The cluster is hidden from its members: the owner's account exists and is deleted (a missing owner row is not "deleted").
fn hidden(state: &State, cluster: Uuid) -> bool {
    state
        .clusters
        .get(&cluster)
        .and_then(|owner| state.accounts.get(owner))
        .is_some_and(|account| account.deleted)
}

fn full_active(until: Option<Timestamp>, now: Timestamp) -> bool {
    until.is_some_and(|until| until > now)
}

fn server_mcp_of(state: &State, server: &Server, capability: &str, now: Timestamp) -> ServerMcp {
    let settings = state.settings.get(&server.id);
    ServerMcp {
        server_id: server.id,
        name: server.spec.name.clone(),
        agent_capable: server.spec.capabilities.iter().any(|c| c == capability),
        has_identity: !matches!(server.spec.identity, Identity::Null),
        platform_paused: server.spec.paused,
        mode: settings.map_or_else(|| "off".to_string(), |s| s.mode.clone()),
        full_until: settings.and_then(|s| s.full_until),
        full_active: full_active(settings.and_then(|s| s.full_until), now),
        roots_json: settings.map_or_else(|| "[]".to_string(), |s| s.roots.clone()),
        updated_at: settings.map(|s| s.updated_at),
        updated_by: settings.and_then(|s| s.updated_by),
    }
}

fn push_admin_audit(state: &mut State, row: &AdminAuditRow, now: Timestamp, id: Uuid) {
    state.audit.push(AuditRecord {
        cluster: row.cluster_id,
        actor_type: "User",
        actor_id: row.actor_id,
        action: row.action.clone(),
        resource_type: row.resource_type.clone(),
        resource_id: row.resource_id,
        status: None,
        ip: row.ip.clone(),
        id,
        created_at: now,
    });
}

fn is_explicit_owner_of(state: &State, cluster: Uuid, user: Uuid) -> bool {
    if !state.clusters.contains_key(&cluster) || hidden(state, cluster) {
        return false;
    }
    let Some(account) = state.accounts.get(&user) else {
        return false;
    };
    if account.deleted || account.blocked || account.paused {
        return false;
    }
    state.clusters.get(&cluster) == Some(&user)
        || state
            .members
            .get(&(cluster, user))
            .is_some_and(|role| role == "Owner")
}

#[async_trait]
impl McpStore for InMemoryMcpStore {
    async fn find_token_by_hash(&self, hash: &[u8]) -> Result<Option<TokenRow>, RepoError> {
        let state = self.up()?;
        let now = self.now();
        Ok(state
            .tokens
            .iter()
            .find(|t| t.hash == hash)
            .map(|t| TokenRow {
                id: t.id,
                cluster_id: t.cluster,
                created_by: t.created_by,
                name: t.name.clone(),
                expired: expired(t, now),
                revoked: t.revoked_at.is_some(),
            }))
    }

    async fn load_call_facts(
        &self,
        token: Uuid,
        server: Uuid,
    ) -> Result<Option<CallFacts>, RepoError> {
        let state = self.up()?;
        let now = self.now();
        let Some(t) = state.tokens.iter().find(|t| t.id == token) else {
            return Ok(None);
        };
        // `JOIN clusters c ON c.id = t.cluster_id`
        let Some(owner) = state.clusters.get(&t.cluster) else {
            return Ok(None);
        };
        let account = state.accounts.get(&t.created_by);
        let explicit_role = if *owner == t.created_by {
            Some("Owner".to_string())
        } else {
            state.members.get(&(t.cluster, t.created_by)).cloned()
        };
        let srv = state.servers.iter().find(|s| s.id == server);
        let grant = srv.and_then(|s| {
            state
                .grants
                .iter()
                .find(|g| g.token == token && g.server == s.id)
        });
        let settings = srv.and_then(|s| state.settings.get(&s.id));
        Ok(Some(CallFacts {
            token_expired: expired(t, now),
            token_revoked: t.revoked_at.is_some(),
            user_present: account.is_some(),
            user_deleted: account.is_some_and(|a| a.deleted),
            user_blocked: account.is_some_and(|a| a.blocked),
            user_paused: account.is_some_and(|a| a.paused),
            explicit_role,
            cluster_hidden: hidden(&state, t.cluster),
            server_cluster: srv.map(|s| s.cluster),
            server_paused: srv.is_some_and(|s| s.spec.paused),
            server_has_identity: srv.is_some_and(
                |s| matches!(&s.spec.identity, Identity::Secret(bytes) if !bytes.is_empty()),
            ),
            server_capabilities: srv.map(|s| s.spec.capabilities.clone()).unwrap_or_default(),
            grant_level: grant.map(|g| g.level.clone()),
            grant_requires_approval: grant.is_some_and(|g| g.requires_approval),
            mode: settings.map(|s| s.mode.clone()),
            full_active: settings.is_some_and(|s| full_active(s.full_until, now)),
            roots_json: settings.map(|s| s.roots.clone()),
        }))
    }

    async fn touch_token(&self, token: Uuid, ip: Option<&str>) -> Result<u64, RepoError> {
        let mut state = self.up()?;
        let now = self.now();
        let Some(t) = state.tokens.iter_mut().find(|t| t.id == token) else {
            return Ok(0);
        };
        let stale = t
            .last_used_at
            .is_none_or(|at| at < datetime::minus_seconds(now, 60));
        // `IS DISTINCT FROM`: two nulls are equal, a null and a value differ
        let moved = t.last_used_ip.as_deref() != ip;
        if !(stale || moved) {
            return Ok(0);
        }
        t.last_used_at = Some(now);
        t.last_used_ip = ip.map(str::to_string);
        Ok(1)
    }

    async fn list_grant_rows(&self, token: Uuid, limit: i64) -> Result<Vec<GrantRow>, RepoError> {
        let state = self.up()?;
        let now = self.now();
        let Some(t) = state.tokens.iter().find(|t| t.id == token) else {
            return Ok(Vec::new());
        };
        let mut rows: Vec<GrantRow> = state
            .grants
            .iter()
            .filter(|g| g.token == token)
            .filter_map(|g| {
                let server = state.servers.iter().find(|s| s.id == g.server)?;
                if server.cluster != t.cluster {
                    return None;
                }
                let settings = state.settings.get(&server.id);
                Some(GrantRow {
                    server_id: server.id,
                    name: server.spec.name.clone(),
                    hostname: server.spec.hostname.clone(),
                    os: server.spec.os.clone(),
                    grant_level: g.level.clone(),
                    requires_approval: g.requires_approval,
                    mode: settings.map(|s| s.mode.clone()),
                    full_active: settings.is_some_and(|s| full_active(s.full_until, now)),
                })
            })
            .collect();
        rows.sort_by(|a, b| (&a.name, a.server_id).cmp(&(&b.name, b.server_id)));
        rows.truncate(usize::try_from(limit.max(0)).unwrap_or(usize::MAX));
        Ok(rows)
    }

    async fn is_explicit_owner(&self, cluster: Uuid, user: Uuid) -> Result<bool, RepoError> {
        let state = self.up()?;
        Ok(is_explicit_owner_of(&state, cluster, user))
    }

    async fn explicit_role(&self, cluster: Uuid, user: Uuid) -> Result<Option<String>, RepoError> {
        let state = self.up()?;
        if !state.clusters.contains_key(&cluster) || hidden(&state, cluster) {
            return Ok(None);
        }
        if state.clusters.get(&cluster) == Some(&user) {
            return Ok(Some("Owner".to_string()));
        }
        Ok(state.members.get(&(cluster, user)).cloned())
    }

    async fn set_agent_capabilities(
        &self,
        server: Uuid,
        capabilities: &[String],
    ) -> Result<u64, RepoError> {
        let mut state = self.up()?;
        let Some(s) = state.servers.iter_mut().find(|s| s.id == server) else {
            return Ok(0);
        };
        if s.spec.capabilities == capabilities {
            return Ok(0);
        }
        s.spec.capabilities = capabilities.to_vec();
        Ok(1)
    }

    async fn insert_audit_row(&self, row: &AuditRow<'_>) -> Result<Uuid, RepoError> {
        let mut state = self.up()?;
        let id = {
            state.issued += 1;
            counter_id(9, state.issued)
        };
        let now = self.now();
        state.audit.push(AuditRecord {
            cluster: row.cluster_id,
            actor_type: "McpToken",
            actor_id: row.actor_id,
            action: row.action.to_string(),
            resource_type: row.resource_type.to_string(),
            resource_id: row.resource_id,
            status: Some(row.status.to_string()),
            ip: row.ip.map(str::to_string),
            id,
            created_at: now,
        });
        Ok(id)
    }

    async fn finish_audit_row(
        &self,
        id: Uuid,
        status: &str,
        _patch_json: &str,
    ) -> Result<u64, RepoError> {
        let mut state = self.up()?;
        let Some(row) = state.audit.iter_mut().find(|r| {
            r.id == id
                && r.actor_type == "McpToken"
                && r.action == "McpCall"
                && r.status.as_deref() == Some("started")
        }) else {
            return Ok(0);
        };
        row.status = Some(status.to_string());
        Ok(1)
    }

    async fn count_unfinished_calls_within(
        &self,
        older_than_secs: i64,
        window_secs: i64,
        _limit: Duration,
    ) -> Result<i64, RepoError> {
        let state = self.up()?;
        let now = self.now();
        let from = datetime::minus_seconds(now, window_secs);
        let until = datetime::minus_seconds(now, older_than_secs);
        let n = state
            .audit
            .iter()
            .filter(|r| {
                r.created_at >= from
                    && r.created_at < until
                    && r.action == "McpCall"
                    && r.actor_type == "McpToken"
                    && r.status.as_deref() == Some("started")
            })
            .count();
        Ok(i64::try_from(n).unwrap_or(i64::MAX))
    }

    async fn list_tokens(&self, cluster: Uuid) -> Result<Vec<TokenListItem>, RepoError> {
        let state = self.up()?;
        let mut tokens: Vec<&Token> = state
            .tokens
            .iter()
            .filter(|t| t.cluster == cluster)
            .collect();
        // `ORDER BY created_at DESC, id`
        tokens.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.id.cmp(&b.id)));
        Ok(tokens
            .into_iter()
            .map(|t| TokenListItem {
                id: t.id,
                name: t.name.clone(),
                prefix: t.prefix.clone(),
                created_by: t.created_by,
                created_at: t.created_at,
                expires_at: t.expires_at,
                revoked_at: t.revoked_at,
                last_used_at: t.last_used_at,
                last_used_ip: t.last_used_ip.clone(),
            })
            .collect())
    }

    async fn list_grants(&self, cluster: Uuid) -> Result<Vec<Grant>, RepoError> {
        let state = self.up()?;
        let mut grants: Vec<Grant> = state
            .grants
            .iter()
            .filter(|g| {
                state
                    .tokens
                    .iter()
                    .any(|t| t.id == g.token && t.cluster == cluster)
            })
            .map(|g| Grant {
                token_id: g.token,
                server_id: g.server,
                level: g.level.clone(),
            })
            .collect();
        grants.sort_by_key(|g| (g.token_id, g.server_id));
        Ok(grants)
    }

    async fn server_mcp(
        &self,
        cluster: Uuid,
        server: Uuid,
        capability: &str,
    ) -> Result<Option<ServerMcp>, RepoError> {
        let state = self.up()?;
        let now = self.now();
        Ok(state
            .servers
            .iter()
            .find(|s| s.id == server && s.cluster == cluster)
            .map(|s| server_mcp_of(&state, s, capability, now)))
    }

    async fn mint_token(&self, mint: MintToken<'_>) -> Result<MintOutcome, StepError> {
        let mut state = self.unit()?;
        let now = self.now();
        let step = |step, error| StepError { step, error };
        let active = state
            .tokens
            .iter()
            .filter(|t| t.cluster == mint.token.cluster_id)
            .filter(|t| t.revoked_at.is_none() && !expired(t, now))
            .count();
        if i64::try_from(active).unwrap_or(i64::MAX) >= mint.max_active {
            return Ok(MintOutcome::LimitReached);
        }
        let known = mint
            .servers
            .iter()
            .filter(|server| {
                state
                    .servers
                    .iter()
                    .any(|s| s.id == **server && s.cluster == mint.token.cluster_id)
            })
            .count();
        if known != mint.servers.len() {
            return Ok(MintOutcome::ServerNotFound);
        }
        // the foreign key of the minting user and the unique hash of `mcp_tokens`
        if !state.accounts.contains_key(&mint.token.created_by) {
            return Err(step(
                Step::InsertToken,
                RepoError::Reference {
                    constraint: Some("mcp_tokens_created_by_fkey".into()),
                },
            ));
        }
        if state.tokens.iter().any(|t| t.hash == mint.token.hash) {
            return Err(step(
                Step::InsertToken,
                RepoError::Conflict {
                    constraint: Some("mcp_tokens_token_hash_key".into()),
                },
            ));
        }
        let audit_id = {
            state.issued += 1;
            counter_id(9, state.issued)
        };
        push_admin_audit(&mut state, mint.audit, now, audit_id);
        let expires_at = datetime::plus_seconds(now, mint.token.ttl_secs);
        state.tokens.push(Token {
            id: mint.token.id,
            cluster: mint.token.cluster_id,
            created_by: mint.token.created_by,
            name: mint.token.name.clone(),
            prefix: mint.token.prefix.clone(),
            hash: mint.token.hash.clone(),
            created_at: now,
            expires_at,
            revoked_at: None,
            revoked_by: None,
            revoked_reason: None,
            last_used_at: None,
            last_used_ip: None,
        });
        for server in mint.servers {
            // `INSERT .. ON CONFLICT (token_id, server_id) DO UPDATE`
            state
                .grants
                .retain(|g| !(g.token == mint.token.id && g.server == *server));
            state.grants.push(GrantRecord {
                token: mint.token.id,
                server: *server,
                level: "read".to_string(),
                requires_approval: false,
            });
        }
        Ok(MintOutcome::Minted(expires_at))
    }

    async fn revoke_token(
        &self,
        cluster: Uuid,
        token: Uuid,
        revoked_by: Uuid,
        reason: &str,
        audit: RevokeAudit<'_>,
    ) -> Result<RevokeOutcome, StepError> {
        let mut state = self.unit()?;
        let now = self.now();
        let Some(at) = state
            .tokens
            .iter()
            .position(|t| t.id == token && t.cluster == cluster)
        else {
            return Ok(RevokeOutcome::NotFound);
        };
        if state.tokens[at].revoked_at.is_some() {
            return Ok(RevokeOutcome::AlreadyRevoked);
        }
        let brief = TokenBrief {
            name: state.tokens[at].name.clone(),
            revoked: false,
        };
        let row = audit(&brief);
        let audit_id = {
            state.issued += 1;
            counter_id(9, state.issued)
        };
        push_admin_audit(&mut state, &row, now, audit_id);
        let t = &mut state.tokens[at];
        t.revoked_at = Some(now);
        t.revoked_by = Some(revoked_by);
        t.revoked_reason = Some(reason.to_string());
        Ok(RevokeOutcome::Revoked)
    }

    async fn revoke_all_tokens(
        &self,
        cluster: Uuid,
        revoked_by: Uuid,
        reason: &str,
        audit: RevokeAllAudit<'_>,
    ) -> Result<Vec<Uuid>, StepError> {
        let mut state = self.unit()?;
        let now = self.now();
        let mut live: Vec<(Timestamp, Uuid)> = state
            .tokens
            .iter()
            .filter(|t| t.cluster == cluster && t.revoked_at.is_none())
            .map(|t| (t.created_at, t.id))
            .collect();
        // `ORDER BY created_at, id`
        live.sort();
        let ids: Vec<Uuid> = live.into_iter().map(|(_, id)| id).collect();
        let row = audit(&ids);
        let audit_id = {
            state.issued += 1;
            counter_id(9, state.issued)
        };
        push_admin_audit(&mut state, &row, now, audit_id);
        for t in state
            .tokens
            .iter_mut()
            .filter(|t| t.cluster == cluster && t.revoked_at.is_none())
        {
            t.revoked_at = Some(now);
            t.revoked_by = Some(revoked_by);
            t.revoked_reason = Some(reason.to_string());
        }
        Ok(ids)
    }

    async fn change_server_settings(
        &self,
        cluster: Uuid,
        server: Uuid,
        capability: &str,
        decide: SettingsDecide<'_>,
    ) -> Result<SettingsOutcome, StepError> {
        let mut state = self.unit()?;
        let now = self.now();
        let Some(at) = state
            .servers
            .iter()
            .position(|s| s.id == server && s.cluster == cluster)
        else {
            return Ok(SettingsOutcome::NotFound);
        };
        let current = server_mcp_of(&state, &state.servers[at], capability, now);
        match decide(&current) {
            SettingsVerdict::Refuse => Ok(SettingsOutcome::Refused),
            SettingsVerdict::Apply {
                audits,
                mode,
                full_for_secs,
                roots_json,
                updated_by,
            } => {
                for row in &audits {
                    let audit_id = {
                        state.issued += 1;
                        counter_id(9, state.issued)
                    };
                    push_admin_audit(&mut state, row, now, audit_id);
                }
                let previous_roots = state.settings.get(&server).map(|s| s.roots.clone());
                let roots = roots_json
                    .or(previous_roots)
                    .unwrap_or_else(|| "[]".to_string());
                state.settings.insert(
                    server,
                    Settings {
                        mode,
                        full_until: full_for_secs.map(|secs| datetime::plus_seconds(now, secs)),
                        roots,
                        updated_by: Some(updated_by),
                        updated_at: now,
                    },
                );
                let read_back = server_mcp_of(&state, &state.servers[at], capability, now);
                Ok(SettingsOutcome::Changed(read_back))
            }
        }
    }
}

#[async_trait]
impl McpFixture for InMemoryMcpStore {
    async fn id(&self) -> Uuid {
        self.next_id(8)
    }

    async fn user(&self) -> Uuid {
        let user = self.next_id(1);
        self.lock().accounts.insert(
            user,
            Account {
                deleted: false,
                blocked: false,
                paused: false,
            },
        );
        user
    }

    async fn set_marks(&self, user: Uuid, deleted: bool, blocked: bool, paused: bool) {
        self.lock().accounts.insert(
            user,
            Account {
                deleted,
                blocked,
                paused,
            },
        );
    }

    async fn cluster(&self, owner: Uuid) -> Uuid {
        let cluster = self.next_id(2);
        self.lock().clusters.insert(cluster, owner);
        cluster
    }

    async fn set_owner(&self, cluster: Uuid, owner: Uuid) {
        self.lock().clusters.insert(cluster, owner);
    }

    async fn set_member(&self, cluster: Uuid, user: Uuid, role: &str) {
        self.lock()
            .members
            .insert((cluster, user), role.to_string());
    }

    async fn remove_member(&self, cluster: Uuid, user: Uuid) {
        self.lock().members.remove(&(cluster, user));
    }

    async fn server(&self, cluster: Uuid, spec: &ServerSpec) -> Uuid {
        let id = self.next_id(3);
        self.lock().servers.push(Server {
            id,
            cluster,
            spec: spec.clone(),
        });
        id
    }

    async fn rewrite_server(&self, server: Uuid, spec: &ServerSpec) {
        if let Some(s) = self.lock().servers.iter_mut().find(|s| s.id == server) {
            s.spec = spec.clone();
        }
    }

    async fn remove_server(&self, server: Uuid) {
        let mut state = self.lock();
        state.servers.retain(|s| s.id != server);
        state.grants.retain(|g| g.server != server);
        state.settings.remove(&server);
    }

    async fn grant(&self, token: Uuid, server: Uuid, level: &str, requires_approval: bool) {
        let mut state = self.lock();
        state
            .grants
            .retain(|g| !(g.token == token && g.server == server));
        state.grants.push(GrantRecord {
            token,
            server,
            level: level.to_string(),
            requires_approval,
        });
    }

    async fn settings_row(
        &self,
        server: Uuid,
        mode: &str,
        full_for_secs: Option<i64>,
        roots_json: &str,
    ) {
        let now = self.now();
        self.lock().settings.insert(
            server,
            Settings {
                mode: mode.to_string(),
                full_until: full_for_secs.map(|secs| datetime::plus_seconds(now, secs)),
                roots: roots_json.to_string(),
                updated_by: None,
                updated_at: now,
            },
        );
    }

    async fn age(&self, secs: i64) {
        self.clock.advance_seconds(secs);
    }

    async fn audit(&self, cluster: Uuid) -> Vec<AuditEntry> {
        self.lock()
            .audit
            .iter()
            .filter(|r| r.cluster == cluster)
            .map(|r| AuditEntry {
                actor_type: r.actor_type.to_string(),
                actor_id: r.actor_id,
                action: r.action.clone(),
                resource_type: r.resource_type.clone(),
                resource_id: r.resource_id,
                status: r.status.clone(),
                ip: r.ip.clone(),
            })
            .collect()
    }

    async fn token_marks(&self, token: Uuid) -> Option<TokenMarks> {
        self.lock()
            .tokens
            .iter()
            .find(|t| t.id == token)
            .map(|t| TokenMarks {
                revoked_by: t.revoked_by,
                revoked_reason: t.revoked_reason.clone(),
                stored_hash: t.hash.clone(),
            })
    }

    async fn stored_capabilities(&self, server: Uuid) -> Option<Vec<String>> {
        self.lock()
            .servers
            .iter()
            .find(|s| s.id == server)
            .map(|s| s.spec.capabilities.clone())
    }
}
