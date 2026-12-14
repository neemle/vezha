//! The agent runtime double (VEZHA-29 S-RAW-7): the rules of the port over plain collections, as a small database of its own: accounts,
//! clusters, servers with the marks a hello writes, licence assignments, geo blocks, bootstrap tokens, the CA and the revoked serials.
//! The clock is the store's clock (a bootstrap token expires by it, `age` moves it), and `fail_with` scripts a failing store. The double
//! plays the [`AgentFixture`] of the contract suite for itself.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::access::{OwnerStanding, OwnerState};
use vezha_domain::datetime::{self, Day, Timestamp};
use vezha_domain::ip_stick::PinState;
use vezha_domain::licence_resolver::Assignment;
use vezha_domain::policy::{GeoRule, LicenceFacts};

use super::clock::ManualClock;
use super::contract_agent_runtime::{AccountMark, AgentFixture, Marks};
use super::favorites::counter_id;
use crate::agent_runtime::{AgentRuntime, BootstrapGrant, CaRow, HelloRecord, PolicyRow};
use crate::clock::Clock;
use crate::repo::RepoError;

struct Account {
    mark: AccountMark,
    policy: String,
}

struct Cluster {
    owner: Uuid,
    collectors: Option<String>,
}

struct ServerRec {
    cluster: Uuid,
    paused: bool,
    ingest: String,
    pinned: Option<String>,
    stick: bool,
    agent_version: Option<String>,
    arch: Option<String>,
    last_ip: Option<String>,
    has_gui: Option<bool>,
    seen: bool,
}

struct AssignmentRec {
    server: Uuid,
    made: usize,
    assignment: Assignment,
}

struct Token {
    hash: Vec<u8>,
    server: Uuid,
    expires_at: Timestamp,
}

#[derive(Default)]
struct State {
    accounts: Vec<(Uuid, Account)>,
    clusters: Vec<(Uuid, Cluster)>,
    servers: Vec<(Uuid, ServerRec)>,
    assignments: Vec<AssignmentRec>,
    geo: Vec<(Option<Uuid>, String, String, String)>,
    tokens: Vec<Token>,
    ca: Option<CaRow>,
    revoked: Vec<(String, Option<Uuid>, String)>,
    failing: Option<RepoError>,
    backing_off: bool,
    touches: usize,
    hang_touches: bool,
    issued: usize,
}

/// The in-memory agent runtime.
pub struct InMemoryAgentRuntime {
    clock: Arc<ManualClock>,
    state: Mutex<State>,
}

fn today() -> Day {
    datetime::parse_day("2027-01-01").expect("a day")
}

impl InMemoryAgentRuntime {
    /// An empty runtime whose clock is `clock` (at 2027-01-01T00:00:00Z: the double's "today" is that day).
    pub fn new(clock: Arc<ManualClock>) -> Self {
        InMemoryAgentRuntime {
            clock,
            state: Mutex::new(State::default()),
        }
    }

    /// `Some(error)`: every call fails with it until called again with `None`; nothing is changed by a failing call.
    pub fn fail_with(&self, error: Option<RepoError>) {
        self.lock().failing = error;
    }

    /// The refresh calls made so far (a call that failed, hung or was refused counts).
    pub fn touch_calls(&self) -> usize {
        self.lock().touches
    }

    /// `true`: every [`AgentRuntime::touch_last_seen`] stays pending for ever (a statement the database never answers).
    pub fn hang_touches(&self, hang: bool) {
        self.lock().hang_touches = hang;
    }

    /// What [`AgentRuntime::backing_off`] answers.
    pub fn set_backing_off(&self, backing_off: bool) {
        self.lock().backing_off = backing_off;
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
}

fn server_mut(state: &mut State, id: Uuid) -> Option<&mut ServerRec> {
    state
        .servers
        .iter_mut()
        .find(|(s, _)| *s == id)
        .map(|(_, r)| r)
}

#[async_trait]
impl AgentRuntime for InMemoryAgentRuntime {
    async fn policy_row(&self, server: Uuid) -> Result<Option<PolicyRow>, RepoError> {
        let state = self.up()?;
        let Some((_, rec)) = state.servers.iter().find(|(s, _)| *s == server) else {
            return Ok(None);
        };
        let Some((_, cluster)) = state.clusters.iter().find(|(c, _)| *c == rec.cluster) else {
            return Ok(None);
        };
        let account = state.accounts.iter().find(|(a, _)| *a == cluster.owner);
        let owner_state = match account.map(|(_, a)| a.mark) {
            None => OwnerState::Missing,
            Some(AccountMark::Active) => OwnerState::Active,
            Some(AccountMark::Blocked) => OwnerState::Blocked,
            Some(AccountMark::Deleted) => OwnerState::Deleted,
            Some(AccountMark::Paused) => OwnerState::PlatformPaused,
        };
        Ok(Some(PolicyRow {
            platform_paused: rec.paused,
            pinned_ip: rec.pinned.clone().unwrap_or_default(),
            ip_stick_mode: rec.stick,
            ingest_mode: rec.ingest.clone(),
            owner_id: cluster.owner,
            enabled_collectors_json: cluster.collectors.clone(),
            owner: OwnerStanding {
                state: owner_state,
                is_admin: false,
            },
        }))
    }

    async fn licence_facts(&self, server: Uuid) -> Result<Option<LicenceFacts>, RepoError> {
        let state = self.up()?;
        let mut rows: Vec<&AssignmentRec> = state
            .assignments
            .iter()
            .filter(|a| a.server == server)
            .collect();
        if rows.is_empty() {
            return Ok(None);
        }
        // newest activation first, then the one made later, as the statement orders them
        rows.sort_by(|a, b| {
            b.assignment
                .activates_at
                .cmp(&a.assignment.activates_at)
                .then(b.made.cmp(&a.made))
        });
        Ok(Some(LicenceFacts {
            judged_on: today(),
            assignments: rows.into_iter().map(|a| a.assignment.clone()).collect(),
        }))
    }

    async fn geo_rules(&self, owner: Uuid) -> Result<Vec<GeoRule>, RepoError> {
        let state = self.up()?;
        let rule = |(_, level, code, _): &(Option<Uuid>, String, String, String)| GeoRule {
            level: level.clone(),
            code: code.clone(),
        };
        let mut rules: Vec<GeoRule> = state
            .geo
            .iter()
            .filter(|(o, ..)| *o == Some(owner))
            .map(rule)
            .collect();
        rules.extend(
            state
                .geo
                .iter()
                .filter(|(o, _, _, kind)| o.is_none() && (kind == "Ingress" || kind == "Total"))
                .map(rule),
        );
        Ok(rules)
    }

    async fn ip_mismatch_policy(&self, owner: Uuid) -> Result<Option<String>, RepoError> {
        let state = self.up()?;
        Ok(state
            .accounts
            .iter()
            .find(|(a, _)| *a == owner)
            .map(|(_, a)| a.policy.clone()))
    }

    async fn pin_address(
        &self,
        server: Uuid,
        address: &str,
    ) -> Result<Option<PinState>, RepoError> {
        let mut state = self.up()?;
        let Some(rec) = server_mut(&mut state, server) else {
            return Ok(None);
        };
        let stored = rec.pinned.clone();
        let has_to_change = (rec.stick && stored.as_deref() != Some(address))
            || (!rec.stick && stored.as_deref().is_none_or(str::is_empty));
        if has_to_change {
            rec.pinned = Some(address.to_string());
        }
        Ok(Some(PinState {
            pinned_ip: rec.pinned.clone().unwrap_or_default(),
            ip_stick_mode: rec.stick,
        }))
    }

    async fn record_hello(&self, server: Uuid, record: HelloRecord) -> Result<(), RepoError> {
        let mut state = self.up()?;
        if let Some(rec) = server_mut(&mut state, server) {
            rec.agent_version = record.agent_version;
            if record.arch.is_some() {
                rec.arch = record.arch;
            }
            if record.last_ip.is_some() {
                rec.last_ip = record.last_ip;
            }
            rec.has_gui = Some(record.has_gui);
            rec.seen = true;
        }
        Ok(())
    }

    async fn touch_last_seen(&self, server: Uuid) -> Result<(), RepoError> {
        let hang = {
            let mut state = self.lock();
            state.touches += 1;
            state.hang_touches
        };
        if hang {
            std::future::pending::<()>().await;
        }
        let mut state = self.up()?;
        if let Some(rec) = server_mut(&mut state, server) {
            rec.seen = true;
        }
        Ok(())
    }

    fn backing_off(&self) -> bool {
        self.lock().backing_off
    }

    async fn issue_bootstrap_token(
        &self,
        hash: Vec<u8>,
        server: Uuid,
        ttl_minutes: i32,
    ) -> Result<(), RepoError> {
        let mut state = self.up()?;
        let now = self.clock.now();
        if state.tokens.iter().any(|t| t.hash == hash) {
            return Err(RepoError::Conflict {
                constraint: Some("bootstrap_tokens_pkey".into()),
            });
        }
        // the cleanup and the insert are one unit: the cleanup is applied only when the insert can be
        state
            .tokens
            .retain(|t| !(t.server == server && t.expires_at <= now));
        state.tokens.push(Token {
            hash,
            server,
            expires_at: datetime::plus_minutes(now, i64::from(ttl_minutes)),
        });
        Ok(())
    }

    async fn take_bootstrap_token(
        &self,
        hash: Vec<u8>,
        server: Uuid,
    ) -> Result<Option<BootstrapGrant>, RepoError> {
        let mut state = self.up()?;
        let now = self.clock.now();
        let Some(at) = state
            .tokens
            .iter()
            .position(|t| t.hash == hash && t.server == server && t.expires_at > now)
        else {
            return Ok(None);
        };
        let token = state.tokens.remove(at);
        Ok(Some(BootstrapGrant {
            server_id: token.server,
            expires_at: token.expires_at,
        }))
    }

    async fn restore_bootstrap_token(
        &self,
        hash: Vec<u8>,
        server: Uuid,
        expires_at: Timestamp,
    ) -> Result<bool, RepoError> {
        let mut state = self.up()?;
        if expires_at <= self.clock.now() || state.tokens.iter().any(|t| t.hash == hash) {
            return Ok(false);
        }
        state.tokens.push(Token {
            hash,
            server,
            expires_at,
        });
        Ok(true)
    }

    async fn load_ca(&self) -> Result<Option<CaRow>, RepoError> {
        Ok(self.up()?.ca.clone())
    }

    async fn insert_ca(&self, cert_pem: &str, key_pem: &str) -> Result<bool, RepoError> {
        let mut state = self.up()?;
        if state.ca.is_some() {
            return Ok(false);
        }
        state.ca = Some(CaRow {
            cert_pem: cert_pem.to_string(),
            key_pem: key_pem.to_string(),
        });
        Ok(true)
    }

    async fn cert_revoked(&self, serial_hex: &str) -> Result<bool, RepoError> {
        Ok(self.up()?.revoked.iter().any(|(s, ..)| s == serial_hex))
    }

    async fn revoke_cert(
        &self,
        serial_hex: &str,
        server: Option<Uuid>,
        reason: &str,
    ) -> Result<bool, RepoError> {
        let mut state = self.up()?;
        if state.revoked.iter().any(|(s, ..)| s == serial_hex) {
            return Ok(false);
        }
        state
            .revoked
            .push((serial_hex.to_string(), server, reason.to_string()));
        Ok(true)
    }
}

#[async_trait]
impl AgentFixture for InMemoryAgentRuntime {
    async fn account(&self, mark: AccountMark, policy: &str) -> Uuid {
        let mut state = self.lock();
        state.issued += 1;
        let id = counter_id(0xa601, state.issued);
        state.accounts.push((
            id,
            Account {
                mark,
                policy: policy.to_string(),
            },
        ));
        id
    }

    async fn cluster(&self, owner: Uuid, collectors: Option<&str>) -> Uuid {
        let mut state = self.lock();
        state.issued += 1;
        let id = counter_id(0xa602, state.issued);
        state.clusters.push((
            id,
            Cluster {
                owner,
                collectors: collectors.map(str::to_string),
            },
        ));
        id
    }

    async fn server(&self, cluster: Uuid) -> Uuid {
        let mut state = self.lock();
        state.issued += 1;
        let id = counter_id(0xa603, state.issued);
        state.servers.push((
            id,
            ServerRec {
                cluster,
                paused: false,
                ingest: "Active".to_string(),
                pinned: None,
                stick: true,
                agent_version: None,
                arch: None,
                last_ip: None,
                has_gui: None,
                seen: false,
            },
        ));
        id
    }

    async fn mark_server(
        &self,
        server: Uuid,
        paused: bool,
        ingest: &str,
        pinned: Option<&str>,
        stick: bool,
    ) {
        let mut state = self.lock();
        let rec = server_mut(&mut state, server).expect("a server of the fixture");
        rec.paused = paused;
        rec.ingest = ingest.to_string();
        rec.pinned = pinned.map(str::to_string);
        rec.stick = stick;
    }

    async fn licence(
        &self,
        server: Uuid,
        level: &str,
        start: i64,
        end: i64,
        activates: i64,
        flags: (bool, bool, bool, bool),
    ) {
        let mut state = self.lock();
        let made = state.assignments.len();
        state.assignments.push(AssignmentRec {
            server,
            made,
            assignment: Assignment {
                level: level.to_string(),
                start_date: day_plus(today(), start),
                end_date: day_plus(today(), end),
                is_active: flags.0,
                paused: flags.1,
                deleted: flags.2,
                activates_at: day_plus(today(), activates),
                deactivated: flags.3,
            },
        });
    }

    async fn geo_block(&self, owner: Option<Uuid>, level: &str, code: &str, block_type: &str) {
        self.lock().geo.push((
            owner,
            level.to_string(),
            code.to_string(),
            block_type.to_string(),
        ));
    }

    async fn marks(&self, server: Uuid) -> Marks {
        let mut state = self.lock();
        let rec = server_mut(&mut state, server).expect("a server of the fixture");
        Marks {
            agent_version: rec.agent_version.clone(),
            arch: rec.arch.clone(),
            last_ip: rec.last_ip.clone(),
            has_gui: rec.has_gui,
            seen: rec.seen,
            pinned_ip: rec.pinned.clone(),
            stick: rec.stick,
        }
    }

    async fn seen_long_ago(&self, server: Uuid) {
        let mut state = self.lock();
        server_mut(&mut state, server)
            .expect("a server of the fixture")
            .seen = false;
    }

    async fn bootstrap_rows(&self, server: Uuid) -> usize {
        self.lock()
            .tokens
            .iter()
            .filter(|t| t.server == server)
            .count()
    }

    async fn age(&self, secs: i64) {
        self.clock.advance_seconds(secs);
    }

    async fn today(&self) -> Day {
        today()
    }
}

/// `day` plus `days` (the domain's `plus_days` is test-only there): through the instant at the end of the day.
fn day_plus(day: Day, days: i64) -> Day {
    let moved = datetime::plus_seconds(datetime::end_of_day(day), days * 86_400);
    let text = datetime::to_rfc3339(moved);
    datetime::parse_day(&text[..10]).expect("a day")
}
