//! The application crate of the Vezha backend (VEZHA-36 O0): the OUTBOUND PORTS of the hexagon, the traits through
//! which the use cases reach everything outside the process (the agents, the message bus, the cache, the identity
//! provider, the mail relay and the clock), and the in-memory doubles that stand in for the adapters in tests.
//!
//! The dependency rule (rulebook 201.1, `ci/arch/architecture.toml`): this crate depends on `vezha-domain` and on
//! `async-trait`, `bytes`, `uuid`; on no runtime, driver, framework or integration client. The adapters
//! (`vezha-adapter-nats`, `-redis`, `-keycloak`, `-smtp`, later) depend on THIS crate and implement the traits; the
//! backend crate holds them as `Arc<dyn ..>` in ONE field, [`Ports`], and is the only place that names an adapter.
//! `scripts/ci/check-application-deps.sh` pins the rule (manifest, `Cargo.lock`, the text of the source).
//!
//! Nothing here is wired into a call site yet: O0 only creates the ports. Slices O1..O5 move the implementations out
//! of the backend, one integration each, behind facade functions that keep their name and signature.
//!
//! Errors are plain enums (no `anyhow`, no `thiserror`): each failure says WHICH step failed and HOW, and the caller
//! maps that to its own answer (an HTTP code, a log line). Texts that reach an operator are the adapter's; texts that
//! reach a caller are the caller's.

#![forbid(unsafe_code)]

pub mod accounts;
pub mod agent_directory;
pub mod agent_runtime;
pub mod audit_log;
pub mod audit_retention;
pub mod cache;
pub mod channel_catalog;
pub mod channel_repo;
pub mod channels;
pub mod clock;
pub mod cluster_access;
pub mod clusters;
pub mod delivery_log;
pub mod error;
pub mod event_bus;
pub mod favorites;
pub mod gateway;
pub mod identity;
pub mod incident_reads;
pub mod licences;
pub mod mail_guard;
pub mod mailer;
pub mod mcp_store;
pub mod notification;
pub mod personal_channels;
pub mod platform_admin_read;
pub mod policy_backoff;
pub mod policy_eval;
pub mod policy_message;
pub mod policy_plan;
pub mod policy_repo;
pub mod ports;
pub mod repo;
pub mod sealer;
pub mod secret_cipher;
pub mod server_registry;
pub mod subjects;
mod unwired;

pub use accounts::Accounts;
pub use agent_directory::{AgentDirectory, OnDemandFeature, TelemetryViewers};
pub use agent_runtime::{AgentRuntime, BootstrapGrant, CaRow, HelloRecord, PolicyRow};
pub use audit_log::{
    AuditEntry, AuditLog, AuditPage, AuditRecord, AuditWindow, PageError, PageStep,
};
pub use audit_retention::{AuditRetention, RetentionRun, RowClass, RunBounds};
pub use cache::{CacheError, CacheStore, NonceClaim};
pub use channel_catalog::{
    Bounds, CHANNEL_CATALOG_VERSION, CatalogLimits, ChannelCatalog, FieldInput, FieldSpec, KindSpec,
};
pub use channel_repo::{
    ChannelCreateOutcome, ChannelRepo, ChannelScope, ChannelStoreError, ChannelUpdate,
    ChannelUpdateOutcome, MinSeverity, NewChannel, OpenChannel, REDACTED_SECRET, RetryPolicy,
    StoredChannel,
};
pub use channels::{
    ChannelService, ChannelServiceError, ChannelView, ChannelWithLastDelivery, CreateChannel,
    GiveUp, LastDelivery, RetryDecision, SendOutcome, SendReport, SendThrough, SkipReason,
    TestSend, TestSendReport, UpdateChannel,
};
pub use clock::Clock;
pub use cluster_access::{ClusterAccess, ClusterOwner};
pub use clusters::{ClusterDirectory, ServerOwner};
pub use delivery_log::{DeliveryLog, DeliveryOrigin, DeliveryRecord, LogCursor, NewDelivery};
pub use error::NotWired;
pub use event_bus::{BusError, BusMessage, EventBus, Subscription};
pub use favorites::{
    CreateOutcome, FavoriteOwnership, NewProcessFavorite, ProcessFavorite, ProcessFavorites,
};
pub use gateway::{
    AgentGateway, Command, CommandReply, FrameKind, GatewayError, GatewayErrorKind, InputMode,
    LiveSessionCounts, Route, RoutingGateway, SessionId, TUNNEL_FRAME_MAX_BYTES, Tunnel, TunnelEnd,
    TunnelFrame, TunnelKind, TunnelRx, TunnelTx, TunnelWatch,
};
pub use identity::{
    AdminToken, AdminVerdict, IdentityAccount, IdentityAdmin, IdentityError, IdentityErrorKind,
    IdentityStep, IdentityUserId, NewIdentityUser, TokenGrant, TokenSet, TokenVerifier,
    UserProfile,
};
pub use incident_reads::{IncidentReads, LegacyIncident};
pub use licences::Licences;
pub use mail_guard::MailGuard;
pub use mailer::{Mail, MailError, MailFailureClass, MailLimits, MailStage, Mailer};
pub use mcp_store::McpStore;
pub use notification::{
    ChannelConfig, ChannelError, ChannelErrorKind, ChannelRegistry, Delivery, DuplicateKind,
    MessageLink, NotificationChannel, NotificationMessage, SendLimits, Severity,
};
pub use personal_channels::PersonalChannels;
pub use platform_admin_read::PlatformAdminRead;
pub use policy_backoff::{Backoff, Jitter, Pause};
pub use policy_eval::{
    DECISION_RETENTION_SECS, Evaluated, MAX_ERROR_TEXT_CHARS, MAX_REPORTED_FAILURES, PolicyError,
    PolicyEvaluator, Retention, RetentionFailure, RulePolicy, SENT_RETENTION_SECS, TickSummary,
};
pub use policy_message::{MessageText, message_for};
pub use policy_plan::{Plan, plan_event, plan_full_tick};
pub use policy_repo::{
    CommitOutcome, LoggedDecision, NewLogEntry, NewOutbox, NotificationPolicyRepo, OutboxEntry,
    PruneBatch, Pruned, RETENTION_RETRY_MAX_SECS, Row, RowWrite, SaveOutcome, SliceRequest,
    StateChange, StateSlice, StoredPolicy, Writes, retention_retry_secs,
};
pub use ports::Ports;
pub use repo::RepoError;
pub use sealer::Sealer;
pub use secret_cipher::{DisabledSecretCipher, SecretCipher, SecretError};
pub use server_registry::{AliasChange, ServerRegistry, ServerUpdate};
pub use subjects::{
    Seal, Subject, SubjectError, SubjectKind, SubjectPattern, Subjects, TunnelOutSubject,
    TunnelToAgentSubject,
};

/// The in-memory doubles and the contract suites (feature `test-support`, and in this crate's own tests).
#[cfg(any(test, feature = "test-support"))]
pub mod testing;

#[cfg(test)]
mod accounts_tests;
#[cfg(test)]
mod agent_directory_tests;
#[cfg(test)]
mod agent_runtime_tests;
#[cfg(test)]
mod audit_log_tests;
#[cfg(test)]
mod audit_retention_tests;
#[cfg(test)]
mod cache_tests;
#[cfg(test)]
mod channel_repo_tests;
#[cfg(test)]
mod channels_qa_tests;
#[cfg(test)]
mod channels_s7b2_tests;
#[cfg(test)]
mod channels_s7d1_tests;
#[cfg(test)]
mod channels_tests;
#[cfg(test)]
mod cluster_access_tests;
#[cfg(test)]
mod clusters_tests;
#[cfg(test)]
mod delivery_log_tests;
#[cfg(test)]
mod event_bus_tests;
#[cfg(test)]
mod favorites_tests;
#[cfg(test)]
mod gateway_tests;
#[cfg(test)]
mod identity_tests;
#[cfg(test)]
mod licences_tests;
#[cfg(test)]
mod mail_guard_tests;
#[cfg(test)]
mod mailer_tests;
#[cfg(test)]
mod mcp_store_qa_tests;
#[cfg(test)]
mod mcp_store_tests;
#[cfg(test)]
mod notification_tests;
#[cfg(test)]
mod personal_channels_tests;
#[cfg(test)]
mod pg2c2_mutants_tests;
#[cfg(test)]
mod platform_admin_read_qa_tests;
#[cfg(test)]
mod platform_admin_read_tests;
#[cfg(test)]
mod policy_eval_tests;
#[cfg(test)]
mod policy_message_tests;
#[cfg(test)]
mod policy_plan_tests;
#[cfg(test)]
mod policy_qa_s9b2_tests;
#[cfg(test)]
mod policy_repo_tests;
#[cfg(test)]
mod policy_s7_tests;
#[cfg(test)]
mod policy_s9b2_tests;
#[cfg(test)]
mod policy_s9b3_tests;
#[cfg(test)]
mod ports_tests;
#[cfg(test)]
mod qa_fix_mutants_tests;
#[cfg(test)]
mod qa_mutants_tests;
#[cfg(test)]
mod qa_o4_mailer_tests;
#[cfg(test)]
mod qa_o5a_mutants_tests;
#[cfg(test)]
mod qa_o5a_tl_tests;
#[cfg(test)]
#[cfg(test)]
mod server_registry_tests;
#[cfg(test)]
mod subjects_registry_qa_tests;
#[cfg(test)]
mod subjects_registry_tests;
#[cfg(test)]
mod subjects_tests;
#[cfg(test)]
mod testing_tests;
