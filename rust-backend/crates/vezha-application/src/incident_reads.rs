//! The incident reads of the alert evaluator that are not in its transaction (VEZHA-208 E-INC-8): the lookup of the open incident that
//! the release before the keys stored WITHOUT a key (the adoption of E-INC-3, QF-1) and the database's clock the offline pass reads.
//! The adapter is `vezha-adapter-postgres`; the tables and the statements live there and nowhere else (the owner's decision of
//! 2026-12-13: no raw SQL literal is added to application code, the E-INC statements are the typed query builder's).
//!
//! Classification (rulebook 201.1): Persistence, authoritative reads: a failed call is an error the caller acts on (the evaluator keeps the
//! incident QUIET on a failed lookup: a missed repeat is repaired by the next message, a second incident never is), never a cache miss.
//!
//! Rules every implementation keeps (`vezha-adapter-postgres/tests/incident_reads_contract.rs` pins them against the real adapter and,
//! as a differential, against the statement they replaced):
//!
//! * [`IncidentReads::legacy_open`] answers the OLDEST open, keyless `MetricAlert` of `(cluster, server)` that holds the condition `key`
//!   (`rule:<rule id>:<dimension>` or `group:<group id>`, as `legacy_alert_key` of the domain reads the incident's metadata), and
//!   nothing for any other key (the offline key never has a legacy incident);
//! * at most `cap` candidate rows are judged, the OLDEST first (by `COALESCE(started_at, created_at)`, then the id): the answer is a
//!   prefix of the survivor's order and never depends on how many rows the table holds beyond the cap;
//! * a row whose metadata is not JSON is never an error and never a candidate;
//! * [`IncidentReads::database_time`] is the database server's own clock (its `now()`), the one clock every `last_seen_at`
//!   is stamped by.

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::Timestamp;

use crate::repo::RepoError;

/// The open incident of a condition that the lookup found, as the evaluator needs it: its id, its stored severity and whether it is
/// acknowledged. A legacy incident carries no key (that is what makes it legacy) and has not notified under the keys: the
/// evaluator adopts it (keys it, gives it a last notice of now) and does not announce it again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyIncident {
    /// The incident.
    pub id: Uuid,
    /// The stored severity (`Warning`, `Critical`).
    pub severity: String,
    /// Whether somebody acknowledged it.
    pub acked: bool,
}

/// The reads of the alert evaluator that run on a connection of their own (not inside the evaluator's transaction).
#[async_trait]
pub trait IncidentReads: Send + Sync {
    /// The oldest legacy (keyless, open, `MetricAlert`) incident of `(cluster, server)` that holds the condition `key`, among the `cap`
    /// oldest candidates (see the module text); `None` when there is none or `key` is not a rule's or a group's.
    async fn legacy_open(
        &self,
        cluster: Uuid,
        server: Uuid,
        key: &str,
        cap: i64,
    ) -> Result<Option<LegacyIncident>, RepoError>;

    /// The database's clock (`now()`).
    async fn database_time(&self) -> Result<Timestamp, RepoError>;
}
