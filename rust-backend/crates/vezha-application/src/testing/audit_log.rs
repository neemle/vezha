//! The audit log double: the rules of the port over plain collections. A cluster and an account are made by the test (the real table has
//! a foreign key to the cluster), the clock stamps `created_at` (the real one is the database's), and the failure switches stand in for a
//! planted trigger and a missing table. The double also plays the [`AuditFixture`] of the contract suite for itself.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::{self, Timestamp};

use super::clock::ManualClock;
use super::contract_audit_log::{AuditFixture, StoredAudit};
use crate::audit_log::{
    AuditEntry, AuditLog, AuditPage, AuditRecord, AuditWindow, PageError, age_secs_between,
};
use crate::clock::Clock;
use crate::repo::RepoError;

struct Row {
    id: Uuid,
    cluster: Uuid,
    actor_type: String,
    actor: Uuid,
    action: String,
    resource_type: String,
    resource: Option<Uuid>,
    metadata: Option<String>,
    ip: Option<String>,
    created_at: Timestamp,
}

struct State {
    clusters: HashSet<Uuid>,
    accounts: HashMap<Uuid, String>,
    rows: Vec<Row>,
    table_present: bool,
    inserts_fail: bool,
    issued: u128,
}

/// The in-memory audit log.
pub struct InMemoryAuditLog {
    clock: Arc<ManualClock>,
    state: Mutex<State>,
}

impl InMemoryAuditLog {
    /// An empty log stamping rows with `clock`.
    pub fn new(clock: Arc<ManualClock>) -> Self {
        Self {
            clock,
            state: Mutex::new(State {
                clusters: HashSet::new(),
                accounts: HashMap::new(),
                rows: Vec::new(),
                table_present: true,
                inserts_fail: false,
                issued: 0,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Registers `cluster` (the real table refuses a row of a cluster that is not there).
    pub fn add_cluster(&self, cluster: Uuid) {
        self.lock().clusters.insert(cluster);
    }

    /// Every row, in write order, as the contract reads them.
    pub fn rows(&self) -> Vec<(Uuid, String, String)> {
        self.lock()
            .rows
            .iter()
            .map(|r| (r.cluster, r.action.clone(), r.actor_type.clone()))
            .collect()
    }
}

fn micros(at: Timestamp) -> i128 {
    i128::from(datetime::unix_secs(at)) * 1_000_000 + i128::from(datetime::subsec_nanos(at) / 1_000)
}

/// A strict JSON syntax check (RFC 8259), for the double's refusal of metadata that is not JSON: the application crate has no JSON
/// library on purpose.
fn is_json(text: &str) -> bool {
    struct P<'a> {
        b: &'a [u8],
        i: usize,
        depth: usize,
    }
    impl P<'_> {
        fn ws(&mut self) {
            while matches!(self.b.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                self.i += 1;
            }
        }
        fn eat(&mut self, c: u8) -> bool {
            if self.b.get(self.i) == Some(&c) {
                self.i += 1;
                true
            } else {
                false
            }
        }
        fn lit(&mut self, word: &str) -> bool {
            if self.b[self.i..].starts_with(word.as_bytes()) {
                self.i += word.len();
                true
            } else {
                false
            }
        }
        fn string(&mut self) -> bool {
            if !self.eat(b'"') {
                return false;
            }
            while let Some(&c) = self.b.get(self.i) {
                self.i += 1;
                match c {
                    b'"' => return true,
                    b'\\' => match self.b.get(self.i) {
                        Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => self.i += 1,
                        Some(b'u') => {
                            if self.b.len() < self.i + 5
                                || !self.b[self.i + 1..self.i + 5]
                                    .iter()
                                    .all(u8::is_ascii_hexdigit)
                            {
                                return false;
                            }
                            self.i += 5;
                        }
                        _ => return false,
                    },
                    0..=0x1f => return false,
                    _ => {}
                }
            }
            false
        }
        fn number(&mut self) -> bool {
            self.eat(b'-');
            match self.b.get(self.i) {
                Some(b'0') => self.i += 1,
                Some(b'1'..=b'9') => {
                    while self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
                        self.i += 1;
                    }
                }
                _ => return false,
            }
            if self.eat(b'.') {
                let start = self.i;
                while self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
                    self.i += 1;
                }
                if self.i == start {
                    return false;
                }
            }
            if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
                self.i += 1;
                if matches!(self.b.get(self.i), Some(b'+' | b'-')) {
                    self.i += 1;
                }
                let start = self.i;
                while self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
                    self.i += 1;
                }
                if self.i == start {
                    return false;
                }
            }
            true
        }
        fn value(&mut self) -> bool {
            self.ws();
            self.depth += 1;
            if self.depth > 128 {
                return false;
            }
            let ok = match self.b.get(self.i) {
                Some(b'{') => {
                    self.i += 1;
                    self.ws();
                    if self.eat(b'}') {
                        true
                    } else {
                        loop {
                            self.ws();
                            if !self.string() {
                                break false;
                            }
                            self.ws();
                            if !self.eat(b':') || !self.value() {
                                break false;
                            }
                            self.ws();
                            if self.eat(b',') {
                                continue;
                            }
                            break self.eat(b'}');
                        }
                    }
                }
                Some(b'[') => {
                    self.i += 1;
                    self.ws();
                    if self.eat(b']') {
                        true
                    } else {
                        loop {
                            if !self.value() {
                                break false;
                            }
                            self.ws();
                            if self.eat(b',') {
                                continue;
                            }
                            break self.eat(b']');
                        }
                    }
                }
                Some(b'"') => self.string(),
                Some(b't') => self.lit("true"),
                Some(b'f') => self.lit("false"),
                Some(b'n') => self.lit("null"),
                Some(_) => self.number(),
                None => false,
            };
            self.depth -= 1;
            ok
        }
    }
    let mut p = P {
        b: text.as_bytes(),
        i: 0,
        depth: 0,
    };
    let ok = p.value();
    p.ws();
    ok && p.i == p.b.len()
}

#[async_trait]
impl AuditLog for InMemoryAuditLog {
    async fn append(&self, entry: &AuditEntry) -> Result<(), RepoError> {
        let now = self.clock.now();
        let mut state = self.lock();
        if !state.table_present {
            return Err(RepoError::Internal(
                "42P01 the audit table is missing".into(),
            ));
        }
        if let Some(text) = entry.metadata_json.as_deref()
            && !is_json(text)
        {
            return Err(RepoError::Internal("the audit metadata is not JSON".into()));
        }
        if state.inserts_fail {
            return Err(RepoError::Internal("P0001 planted audit failure".into()));
        }
        if !state.clusters.contains(&entry.cluster_id) {
            return Err(RepoError::Reference {
                constraint: Some("audit_log_cluster_id_fkey".into()),
            });
        }
        state.issued += 1;
        let id = Uuid::from_u128(0xA0D1_7000_0000_0000_0000_0000_0000_0000 + state.issued);
        state.rows.push(Row {
            id,
            cluster: entry.cluster_id,
            actor_type: "User".to_string(),
            actor: entry.actor_id,
            action: entry.action.clone(),
            resource_type: entry.resource_type.clone(),
            resource: entry.resource_id,
            metadata: entry.metadata_json.clone(),
            ip: entry.ip.clone(),
            created_at: now,
        });
        Ok(())
    }

    async fn page(
        &self,
        cluster_id: Uuid,
        window: &AuditWindow,
        limit: i64,
        offset: i64,
    ) -> Result<AuditPage, PageError> {
        let now = micros(self.clock.now());
        let state = self.lock();
        if !state.table_present {
            return Ok(AuditPage::default());
        }
        let mut inside: Vec<&Row> = state
            .rows
            .iter()
            .filter(|r| r.cluster == cluster_id)
            .filter(|r| window.from.is_none_or(|from| r.created_at >= from))
            .filter(|r| window.to.is_none_or(|to| r.created_at <= to))
            .collect();
        // newest first; rows of one instant keep their write order (the store's statement has no tie-break either)
        inside.sort_by_key(|r| std::cmp::Reverse(r.created_at));
        let total = i64::try_from(inside.len()).unwrap_or(i64::MAX);
        let skip = usize::try_from(offset.max(0)).unwrap_or(usize::MAX);
        let take = usize::try_from(limit.max(0)).unwrap_or(usize::MAX);
        let items = inside
            .into_iter()
            .skip(skip)
            .take(take)
            .map(|r| AuditRecord {
                id: r.id,
                actor_type: r.actor_type.clone(),
                actor_id: r.actor,
                action: r.action.clone(),
                resource_type: r.resource_type.clone(),
                resource_id: r.resource,
                metadata_text: r.metadata.clone().unwrap_or_else(|| "{}".to_string()),
                ip: r.ip.clone(),
                created_at: r.created_at,
                age_secs: age_secs_between(now, micros(r.created_at)),
                actor_email: state.accounts.get(&r.actor).cloned(),
            })
            .collect();
        Ok(AuditPage { total, items })
    }
}

#[async_trait]
impl AuditFixture for InMemoryAuditLog {
    async fn id(&self) -> Uuid {
        let mut state = self.lock();
        state.issued += 1;
        Uuid::from_u128(0x1D00_0000_0000_0000_0000_0000_0000_0000 + state.issued)
    }

    async fn cluster(&self) -> Uuid {
        let mut state = self.lock();
        state.issued += 1;
        let id = Uuid::from_u128(0xC1D5_7000_0000_0000_0000_0000_0000_0000 + state.issued);
        state.clusters.insert(id);
        id
    }

    async fn user(&self, email: &str) -> Uuid {
        let mut state = self.lock();
        state.issued += 1;
        let id = Uuid::from_u128(0x05E4_0000_0000_0000_0000_0000_0000_0000 + state.issued);
        state.accounts.insert(id, email.to_string());
        id
    }

    async fn remove_user(&self, user: Uuid) {
        self.lock().accounts.remove(&user);
    }

    async fn stored(&self, cluster: Uuid) -> Vec<StoredAudit> {
        self.lock()
            .rows
            .iter()
            .filter(|r| r.cluster == cluster)
            .map(|r| StoredAudit {
                actor_type: r.actor_type.clone(),
                actor_id: r.actor,
                action: r.action.clone(),
                resource_type: r.resource_type.clone(),
                resource_id: r.resource,
                metadata: r.metadata.clone(),
                ip: r.ip.clone(),
            })
            .collect()
    }

    async fn insert_row(
        &self,
        cluster: Uuid,
        actor_type: &str,
        actor: Uuid,
        action: &str,
        metadata: Option<&str>,
        secs_ago: i64,
    ) {
        let at = datetime::minus_seconds(self.clock.now(), secs_ago);
        let mut state = self.lock();
        state.issued += 1;
        let id = Uuid::from_u128(0xA0D1_7000_0000_0000_0000_0000_0000_0000 + state.issued);
        state.rows.push(Row {
            id,
            cluster,
            actor_type: actor_type.to_string(),
            actor,
            action: action.to_string(),
            resource_type: "McpToken".to_string(),
            resource: None,
            metadata: metadata.map(str::to_string),
            ip: None,
            created_at: at,
        });
    }

    async fn shift(&self, cluster: Uuid, action: &str, secs_ago: i64) {
        let at = datetime::minus_seconds(self.clock.now(), secs_ago);
        for row in self
            .lock()
            .rows
            .iter_mut()
            .filter(|r| r.cluster == cluster && r.action == action)
        {
            row.created_at = at;
        }
    }

    async fn tick(&self) {
        self.clock.advance_seconds(1);
    }

    async fn set_table_present(&self, present: bool) {
        self.lock().table_present = present;
    }

    async fn set_inserts_fail(&self, fail: bool) {
        self.lock().inserts_fail = fail;
    }
}
