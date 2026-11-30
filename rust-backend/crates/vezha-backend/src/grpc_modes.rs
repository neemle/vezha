use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration as StdDuration;

use anyhow::{Context, Result};
use futures_util::Stream;
use tokio::sync::{Notify, RwLock, mpsc, oneshot};
use tokio_postgres::Client;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Code, Request, Response, Status};
use tracing::{debug, error, info, warn};
use uuid::Uuid;
#[cfg(test)]
use vezha_domain::policy::{
    GeoDecision, GeoLookup, GeoUndecided, IgnoreReason, IngestMode, IpMismatchPolicy,
};

use crate::datetime::{self, Timestamp};
pub(crate) use crate::enrolment_guard::{EnrolmentGuard, EnrolmentLimits};
use crate::fixed_status::fixed;
use crate::hello_text::{
    AGENT_VERSION_MAX_BYTES, HOSTNAME_MAX_BYTES, OTHER_TEXT_MAX_BYTES, sanitize_hello_text,
    stored_hello_text,
};
use crate::ingest_gate::IngestGate;
use crate::ingress_guard::StreamPermit;
pub(crate) use crate::ingress_guard::{IngressGuard, IngressLimits};
use crate::proto::v1 as grpc;
#[cfg(test)]
use crate::telemetry_ingest::TelemetryIngestStats;
use crate::telemetry_ingest::{Admission, StreamIngest, TelemetryIngestCounters};

mod agent_frames;
mod agent_hub;
mod agent_stream;
mod cleanup;
mod command_waiter_guard;
use command_waiter_guard::CommandWaiterGuard;
mod enrolment;
pub(crate) use enrolment::*;
mod eviction;
mod hub_commands;
mod hub_config;
mod hub_ingest;
mod hub_publish;
mod hub_registration;
mod hub_tunnels;
mod hub_types;
pub(crate) mod identity_rotation;
mod nats_dispatch;
pub(crate) use nats_dispatch::*;
mod policy;
mod policy_wire;
mod services;
mod tunnel_guard;
mod util;
#[cfg(test)]
pub(crate) use agent_frames::AgentFrameStats;
use agent_frames::{AgentFrameCounters, LastSeenRefresher, UnconsumedFrame};
pub(crate) use agent_hub::*;
pub(crate) use agent_stream::*;
pub(crate) use cleanup::*;
use eviction::*;
pub(crate) use hub_types::*;
use policy::run_policy_loop;
#[cfg(test)]
use policy::{
    GEO_UNDECIDED_TEXT, GeoUndecidedStatus, load_geo_facts, lookup_geo_place, resolve_server_policy,
};
#[cfg(test)]
pub(crate) use policy::{ServerPolicy, compute_license_days, pin_writes_tried, send_policy_update};
pub(crate) use policy::{load_licence_of_server, resolve_hello_policy, settle_hello_pin};
#[cfg(test)]
pub(crate) use policy_probes::*;
use policy_wire::{wire_ignore_reason, wire_ingest_mode, wire_ip_mismatch_policy};
pub(crate) use services::*;
pub(crate) use tunnel_guard::*;
use util::*;

#[derive(Clone)]
pub struct GrpcRuntimeState {
    business_db: crate::PgPool,
    pub agent_hub: Arc<AgentHub>,
    geoip_reader: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
    cache: crate::SharedCache, // ONE per process (VEZHA-36 O2b): `cache_from_env`, or the `AppState` ports' for the embedded ingress
    nats_client: Option<crate::SharedBus>,
    /// Lazily-loaded internal CA. Populated on first `mint_cert` call
    /// (the enrollment server is the only place that needs it).
    /// Wrapped in OnceCell+Mutex so we serialise the first lookup
    /// across concurrent enrollers without taking a global lock on
    /// the steady-state path.
    ca: Arc<tokio::sync::OnceCell<Arc<crate::ca::CaMaterial>>>,
    /// The lock-out protection of the enrolment codes (VEZHA-230): the cooldown of a locked
    /// code and the per-peer failure limit. The defaults until `with_enrolment_guard`.
    enrolment_guard: Arc<EnrolmentGuard>,
    /// The hello deadline and the per-peer stream limits of the agent ingress (VEZHA-170). The
    /// defaults until `with_ingress_guard`.
    ingress_guard: Arc<IngressGuard>,
    /// How long the database part of an unauthenticated enrolment call may take in all
    /// (`ENROLMENT_DB_CALL_TIMEOUT`, VEZHA-251).
    db_call_limit: StdDuration,
    /// The nonces of the hellos whose identity proof verified (VEZHA-159): per process, like the
    /// hub; one hello is admitted once per window.
    hello_replay: Arc<crate::nonce_cache::ReplayGuard>,
    /// The reverse proxies whose `X-Forwarded-For` the ingress believes when it decides which
    /// address a hello comes from (`TRUSTED_PROXY_CIDRS`, VEZHA-161). The default set until
    /// `with_trusted_proxies`.
    trusted_proxies: Arc<crate::client_ip::TrustedProxies>,
    /// The forwarded client certificate as a second factor (`CLIENT_CERT_MODE`, VEZHA-177): `off`
    /// until `with_client_cert`.
    client_cert: Arc<crate::client_cert_header::ClientCertRuntime>,
}

/// The bound of the database part of `JoinWithOtp`, `ReconnectWithOtp` and `MintCert` (VEZHA-251
/// QA): a connection that is up and was answered at startup but whose every statement stalls (a
/// database or network that drops packets: the socket stays open, `is_closed()` stays false)
/// used to hold such a call for as long as the caller waited (10-40 s and more were seen), the
/// pool's connect bounds being of no help once a connection exists. Every statement of these
/// calls is one keyed statement answered in milliseconds (the CA's first seeding is the
/// longest); 15 s is far above that (the agent has no bound of its own on these calls). A server-side
/// `SET statement_timeout` was NOT used: the connection is the one shared request connection of
/// the whole backend (audit exports, reports and aggregates run on it, and a bound for those is
/// not this ticket's to choose), and a server that has stopped answering never enforces it. When
/// the bound runs out the call ends with the same fixed `Internal` text as any other database
/// failure, and the connection it was waiting on is not handed out again (`PgPool::mark_stalled`),
/// so the next call reconnects. The owner may change it here (one place).
#[cfg(not(test))]
const ENROLMENT_DB_CALL_TIMEOUT: StdDuration = StdDuration::from_secs(15);
/// No shorter than the connect bound in a test process (CPU load of the database tier); the
/// bound is tested with its own value (`GrpcRuntimeState::with_db_call_limit`) and the production
/// value is pinned by a source check.
#[cfg(test)]
const ENROLMENT_DB_CALL_TIMEOUT: StdDuration = StdDuration::from_secs(300);

/// The body of [`GrpcRuntimeState::within_db_bound`], on any pool and with any bound: the 30 s
/// policy refresh of a live agent stream uses it too (VEZHA-173 TL: a tick whose statements are
/// swallowed ends at the bound, the stream goes on). Out of time the step's future is dropped,
/// the connection it last used is condemned and the answer is the fixed `Internal` text.
async fn within_db_bound_on<T>(
    pool: &crate::PgPool,
    limit: StdDuration,
    step: impl Future<Output = Result<T, Status>>,
) -> Result<T, Status> {
    // the scope knows the step's deadline: a connection the step's future drops when the bound
    // runs out is closed, not put back in the pool (`PgConn::drop`), and the one it asked last is
    // the one reported below
    let scope = crate::pg_pool::TickScope::within(limit);
    let bounded = crate::TICK_CONNECTION.scope(scope.clone(), step);
    match tokio::time::timeout(limit, bounded).await {
        Ok(answer) => answer,
        Err(_elapsed) => {
            let asked = scope.asked();
            if asked != 0 && pool.mark_stalled(asked) {
                error!(
                    bound = ?limit,
                    "grpc: the database did not answer a bounded statement (an enrolment call or a policy refresh) within its bound; the connection is replaced"
                );
            } else {
                debug!(
                    bound = ?limit,
                    "grpc: bounded database step out of time (connection already condemned or none handed out)"
                );
            }
            Err(fixed(Code::Internal, "[0x000C0001] database unavailable"))
        }
    }
}

#[derive(Clone)]
struct BootstrapSession {
    server_id: Uuid,
    expires_at: Timestamp,
}

impl GrpcRuntimeState {
    pub fn new(
        business_db: crate::PgPool,
        agent_hub: Arc<AgentHub>,
        geoip_reader: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
        cache: crate::SharedCache,
        nats_client: Option<crate::SharedBus>,
    ) -> Self {
        let hello_replay = Arc::new(crate::nonce_cache::ReplayGuard::new(cache.clone()));
        Self {
            business_db,
            agent_hub,
            geoip_reader,
            cache,
            nats_client,
            ca: Arc::new(tokio::sync::OnceCell::new()),
            enrolment_guard: Arc::new(EnrolmentGuard::new(EnrolmentLimits::default(), 0)),
            ingress_guard: Arc::new(IngressGuard::new(IngressLimits::default(), 0)),
            db_call_limit: ENROLMENT_DB_CALL_TIMEOUT,
            hello_replay,
            trusted_proxies: Arc::new(crate::client_ip::TrustedProxies::default()),
            client_cert: Arc::new(crate::client_cert_header::ClientCertRuntime::off()),
        }
    }

    /// This runtime with the given forwarded-certificate settings (`CLIENT_CERT_MODE`,
    /// VEZHA-177): the processes build it from the environment once at start, the tests give
    /// literals and a counter of their own.
    pub(crate) fn with_client_cert(
        mut self,
        client_cert: Arc<crate::client_cert_header::ClientCertRuntime>,
    ) -> Self {
        self.client_cert = client_cert;
        self
    }

    /// The same settings counting into the counter of the scrape registry (the ingress embedded in
    /// the API process: the standalone `MODE=ingress` and `MODE=enrollment` have no scrape).
    pub(crate) fn with_client_cert_outcomes(
        mut self,
        outcomes: crate::metrics::ClientCertOutcomes,
    ) -> Self {
        let config = self.client_cert.config().clone();
        self.client_cert = Arc::new(crate::client_cert_header::ClientCertRuntime::new(
            config, outcomes,
        ));
        self
    }

    /// The headers of a call, when the forwarded certificate is to be looked at (`observe` or
    /// `enforce`); `None` in `off`: nothing is read, nothing is copied.
    fn client_cert_headers(
        &self,
        metadata: &tonic::metadata::MetadataMap,
    ) -> Option<axum::http::HeaderMap> {
        (self.client_cert.mode() != crate::client_cert_header::ClientCertMode::Off)
            .then(|| metadata.clone().into_headers())
    }

    /// The forwarded-certificate check of one call that names `server_id` (VEZHA-177): the outcome
    /// is counted and logged; `false` only in `enforce` for an outcome that is not `ok` (the caller
    /// answers with the uniform refusal). A failing database or CA lookup is `false` in `enforce`
    /// (fail closed) and counts nothing in `observe`. `serial_hex` is the serial of the certificate
    /// that was presented when it verified as a certificate of the server (an `ok` or a `revoked`).
    async fn client_cert_admits(
        &self,
        db: &tokio_postgres::Client,
        headers: &axum::http::HeaderMap,
        server_id: Uuid,
        call: &str,
    ) -> crate::client_cert_header::CertCheck {
        use crate::client_cert_header as cch;
        let enforcing = self.client_cert.enforcing();
        let Ok(ca) = self.ca().await else {
            return cch::CertCheck::new(!enforcing, None);
        };
        let verified = cch::inspect(
            headers,
            self.client_cert.config(),
            &ca.cert_pem,
            server_id,
            datetime::unix_now(),
        );
        let revoked = match &verified {
            Ok(found) => match cch::is_revoked(db, &found.serial_hex).await {
                Ok(revoked) => revoked,
                Err(err) => {
                    error!(%server_id, error = %crate::error_chain(&err), "client certificate: revocation lookup failed");
                    return cch::CertCheck::new(!enforcing, None);
                }
            },
            Err(_) => false,
        };
        let reason = verified.as_ref().err().map_or("", |(_, word)| *word);
        let reason = if revoked { "serial is revoked" } else { reason };
        let serial_hex = verified.as_ref().ok().map(|found| found.serial_hex.clone());
        let outcome = cch::finish(verified, revoked);
        self.client_cert.record(server_id, outcome, reason, call);
        cch::CertCheck::new(!(enforcing && !outcome.is_ok()), serial_hex)
    }

    /// This runtime with the given trusted-proxy set (`TRUSTED_PROXY_CIDRS`, VEZHA-161): the
    /// processes read it from the environment once at start, the tests give literals.
    pub(crate) fn with_trusted_proxies(
        mut self,
        trusted_proxies: Arc<crate::client_ip::TrustedProxies>,
    ) -> Self {
        self.trusted_proxies = trusted_proxies;
        self
    }

    /// TEST-ONLY: the trusted-proxy set this runtime places a hello by (the wiring tests of
    /// `main.rs` read what the process builder put there).
    #[cfg(test)]
    pub(crate) fn trusted_proxies(&self) -> &crate::client_ip::TrustedProxies {
        &self.trusted_proxies
    }

    /// TEST-ONLY: this runtime with a bound of its own for the database part of an
    /// unauthenticated enrolment call (VEZHA-251).
    #[cfg(test)]
    pub(crate) fn with_db_call_limit(mut self, limit: StdDuration) -> Self {
        self.db_call_limit = limit;
        self
    }

    /// Runs the database part of an unauthenticated enrolment call (`step`) for at most
    /// `ENROLMENT_DB_CALL_TIMEOUT` (VEZHA-251 QA). Out of time, the call ends with the fixed
    /// `Internal` text of every database failure, the step's future is dropped (every statement
    /// of these calls is one atomic statement, none leaves a transaction open on the shared
    /// connection) and the connection the step last used is not handed out again
    /// (`PgPool::mark_stalled`; nothing is condemned when the step never got one, and a
    /// connection that has been replaced since is not blamed). One `ERROR` per stalled
    /// connection, not one per call.
    async fn within_db_bound<T>(
        &self,
        step: impl Future<Output = Result<T, Status>>,
    ) -> Result<T, Status> {
        within_db_bound_on(&self.business_db, self.db_call_limit, step).await
    }

    /// This runtime with the given ingress protection (`MODE=ingress` builds it from the
    /// environment; the tests from literals).
    pub(crate) fn with_ingress_guard(mut self, guard: Arc<IngressGuard>) -> Self {
        self.ingress_guard = guard;
        self
    }

    /// The memory of the hello nonces (VEZHA-159).
    #[cfg(test)]
    pub(crate) fn hello_replay(&self) -> &crate::nonce_cache::ReplayGuard {
        &self.hello_replay
    }

    /// This runtime with the given enrolment lock-out protection (`MODE=enrollment` builds it
    /// from the environment; the tests from literals).
    pub(crate) fn with_enrolment_guard(mut self, guard: Arc<EnrolmentGuard>) -> Self {
        self.enrolment_guard = guard;
        self
    }

    /// Get (or initialise on first call) the cached internal CA.
    /// Backs the `mint_cert` enrollment RPC (TASK-039-A).
    async fn ca(&self) -> Result<Arc<crate::ca::CaMaterial>, Status> {
        self.ca
            .get_or_try_init(|| async {
                let db = self.db().await?;
                crate::ca::ensure_ca_credentials(&db)
                    .await
                    .map(Arc::new)
                    .map_err(|e| {
                        error!(error = %crate::error_chain(e.as_ref()), "ensure_ca_credentials failed");
                        fixed(Code::Internal, "[0x000C0010] CA initialisation failed")
                    })
            })
            .await
            .cloned()
    }

    /// Get a working DB client, reconnecting transparently if needed.
    ///
    /// The caller of every unauthenticated gRPC method (Enrollment, the AgentControl handshake)
    /// gets a FIXED text: the pool's error is logged here and never put in the status (VEZHA-182;
    /// the `Debug` of the error used to be the answer). Same pattern as `db_status`.
    async fn db(&self) -> Result<crate::PgConn, Status> {
        self.business_db
            .get_as(crate::CallerClass::Unauthenticated)
            .await
            .map_err(|err| {
                // One line per hold-off window with the count of those held back (VEZHA-251): a
                // database that does not answer turns every call away, and each used to log.
                match self.business_db.admit_unavailable_log() {
                    Some(0) => error!(?err, "grpc: business database unavailable"),
                    Some(held_back) => {
                        error!(?err, held_back, "grpc: business database unavailable");
                    }
                    None => {}
                }
                fixed(Code::Internal, "[0x000C0001] database unavailable")
            })
    }

    /// Issues a bootstrap token for `server_id` and stores ONLY its SHA-256 (VEZHA-168): one
    /// statement that inserts the row (`expires_at` is the DATABASE's `now()` plus
    /// `BOOTSTRAP_TOKEN_TTL_MINUTES`) and deletes the server's expired rows. The token itself is
    /// returned to the caller and is nowhere else (not in the table, not in a log). A failing
    /// statement is the fixed database failure; the callers are the bounded enrolment calls
    /// (`within_db_bound`), which already own the time limit.
    async fn issue_bootstrap_token(&self, server_id: Uuid) -> Result<String, Status> {
        let token = format!("{}:{}", server_id, Uuid::new_v4().as_simple());
        let hash = bootstrap_token_hash(&token);
        let db = self.db().await?;
        db.execute(
            "WITH cleanup AS ( \
               DELETE FROM bootstrap_tokens WHERE server_id = $2 AND expires_at <= now() \
               RETURNING 1 \
             ) \
             INSERT INTO bootstrap_tokens (token_hash, server_id, expires_at) \
             VALUES ($1, $2, now() + make_interval(mins => $3))",
            &[&hash, &server_id, &BOOTSTRAP_TOKEN_TTL_MINUTES],
        )
        .await
        .map_err(db_status)?;
        Ok(token)
    }

    /// TEST ONLY (VEZHA-49): moves every outstanding bootstrap token `by` closer to its expiry,
    /// because the lifetime is read from the database clock (VEZHA-168: the rows are rewritten).
    /// Compiled only for tests; no production caller.
    #[cfg(test)]
    pub(crate) async fn age_bootstrap_tokens(&self, by: StdDuration) {
        let db = self.db().await.expect("a connection to age the tokens");
        db.execute(
            "UPDATE bootstrap_tokens SET expires_at = expires_at - make_interval(secs => $1)",
            &[&(by.as_secs_f64())],
        )
        .await
        .expect("age the bootstrap tokens");
    }

    /// TAKES the token: ONE statement, `DELETE ... WHERE token_hash AND server_id AND expires_at >
    /// now() RETURNING`, so of any number of calls (on this process or any other replica) that
    /// present it at once exactly one gets the session, and the expiry is the database's clock
    /// (VEZHA-168). That call, and only it, may [`GrpcRuntimeState::restore_bootstrap_token`] it
    /// when the database work it guards fails (VEZHA-252). An unknown, mistyped, other server's or
    /// expired token is `None` (an expired row is left to the next issue for its server and to the
    /// cascade of the server's deletion). A token that is not even of the form the issue makes
    /// (`<server id>:<secret>`) is refused without touching the database. A database failure is
    /// the fixed status: the statement either ran (the token is spent, as when its answer is lost)
    /// or did not (the token is untouched).
    async fn consume_bootstrap_token(
        &self,
        token: &str,
    ) -> Result<Option<BootstrapSession>, Status> {
        let Some(server_id) = bootstrap_token_server(token) else {
            return Ok(None);
        };
        let hash = bootstrap_token_hash(token);
        self.within_db_bound(async {
            let db = self.db().await?;
            let row = db
                .query_opt(
                    "DELETE FROM bootstrap_tokens \
                     WHERE token_hash = $1 AND server_id = $2 AND expires_at > now() \
                     RETURNING server_id, expires_at",
                    &[&hash, &server_id],
                )
                .await
                .map_err(db_status)?;
            Ok(row.map(|row| BootstrapSession {
                server_id: row.get("server_id"),
                expires_at: row.get("expires_at"),
            }))
        })
        .await
    }

    /// Puts back a token that [`GrpcRuntimeState::consume_bootstrap_token`] took and whose use
    /// failed on the database (VEZHA-252: an outage must not cost the agent its token). ONE
    /// statement, compare-and-restore: the row comes back with its ORIGINAL `expires_at` (the
    /// lifetime is not extended), only while that is still in the future by the database's clock
    /// (an expired token is not resurrected), and a row that is present is never overwritten
    /// (`ON CONFLICT DO NOTHING`; the taker is the only one that can hold this token). Best
    /// effort, as it always was: when the database is still down the token stays spent, and the
    /// agent enrols again. Run by the failure path of `MintCert` and, on a task, by the drop guard
    /// ([`TakenToken`]).
    async fn restore_bootstrap_token(&self, token: &str, session: &BootstrapSession) {
        let hash = bootstrap_token_hash(token);
        let restored = self
            .within_db_bound(async {
                let db = self.db().await?;
                db.execute(
                    "INSERT INTO bootstrap_tokens (token_hash, server_id, expires_at) \
                     SELECT $1, $2, $3::timestamptz WHERE $3::timestamptz > now() \
                     ON CONFLICT (token_hash) DO NOTHING",
                    &[&hash, &session.server_id, &session.expires_at],
                )
                .await
                .map_err(db_status)
            })
            .await;
        if let Err(err) = restored {
            warn!(
                server_id = %session.server_id,
                code = ?err.code(),
                "grpc: a bootstrap token could not be given back (database failure); it stays spent",
            );
        }
    }
}

/// The lifetime of a bootstrap token, in minutes (unchanged by VEZHA-168; counted on the database
/// clock now).
const BOOTSTRAP_TOKEN_TTL_MINUTES: i32 = 30;

/// TEST ONLY: a token of the form the issue makes that was never issued (no row), for the tests of
/// a database that is down: the take is the first thing that fails there.
#[cfg(test)]
pub(crate) fn unissued_bootstrap_token() -> String {
    format!("{}:{}", Uuid::new_v4(), Uuid::new_v4().as_simple())
}

/// What the table stores of a bootstrap token: its SHA-256 (VEZHA-168). The token is 128 random
/// bits behind the server id, so a plain hash needs no salt; a read of the table (a backup, a
/// replica, an operator) yields nothing that can be presented to `MintCert`.
fn bootstrap_token_hash(token: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(token.as_bytes()).to_vec()
}

/// The server id a token names (`<server id>:<secret>`, the form `issue_bootstrap_token` makes):
/// the take is keyed by it, so a token that does not carry one cannot be valid.
fn bootstrap_token_server(token: &str) -> Option<Uuid> {
    let (server, _secret) = token.split_once(':')?;
    Uuid::parse_str(server).ok()
}

/// The bootstrap token a `MintCert` took (VEZHA-252). While `on_drop` is set, a call that is
/// DROPPED (its caller went away, the connection was lost) puts the token back: it has not
/// reached the statement that stores the identity secret, so nothing was handed out and nothing
/// stored. The call clears it before that statement (`secret_may_be_stored`): from then on a drop
/// leaves the token spent, because whether the secret was stored is not known. The put-back is
/// the same compare-and-restore as for a failed call (absent row, original expiry), on a task
/// (a drop cannot wait for the database).
struct TakenToken {
    state: GrpcRuntimeState,
    token: String,
    session: Option<BootstrapSession>,
    on_drop: bool,
}

impl TakenToken {
    fn secret_may_be_stored(&mut self) {
        self.on_drop = false;
    }

    /// The token stays spent (a mint, or an answer that says it cannot be used).
    fn spent(&mut self) {
        self.session = None;
    }

    /// The call failed on the database: the token goes back now, and only once.
    async fn give_back(&mut self) {
        if let Some(session) = self.session.take() {
            self.state
                .restore_bootstrap_token(&self.token, &session)
                .await;
        }
    }
}

impl Drop for TakenToken {
    fn drop(&mut self) {
        let Some(session) = self.session.take().filter(|_| self.on_drop) else {
            return;
        };
        let (state, token) = (self.state.clone(), std::mem::take(&mut self.token));
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move { state.restore_bootstrap_token(&token, &session).await });
        }
    }
}

/// What becomes of the bootstrap token of a `MintCert` that failed after it took the token
/// (VEZHA-252).
enum TokenFate {
    /// The failure is the database's (or the CA's seeding in it): the token goes back, the
    /// agent retries with it.
    Restored,
    /// The answer says the token cannot be used (its owner is out, its server is gone) or the
    /// certificate could not be signed: the token stays spent, as it always did.
    Spent,
}

// (TASK-039-A) The hardcoded DEV_CLIENT_CERT_PEM / DEV_CLIENT_KEY_PEM
// / DEV_CA_CERT_PEM constants were removed in v1.11.25. Agent client
// certificates are now signed by an internal CA persisted in the
// `ca_credentials` table — see `crate::ca`. The CA private key never
// leaves the backend's DB; per-agent certs are minted on demand
// inside the `mint_cert` enrollment RPC.
#[cfg(test)]
mod ip_resolution_tests;

#[cfg(test)]
mod db_outage_tests;

#[cfg(test)]
mod enrolment_retry_tests;

#[cfg(test)]
mod pool_cooldown_tests;

#[cfg(test)]
mod nats_auth_handler_tests;

#[cfg(test)]
mod tunnel_consumer_tests;

#[cfg(test)]
mod tunnel_closed_tests;

#[cfg(test)]
mod tunnel_end_tests;

#[cfg(test)]
mod tunnel_generation_tests;

#[cfg(test)]
mod input_mode_tests;

#[cfg(test)]
mod tunnel_out_ownership_tests;

#[cfg(test)]
pub(crate) mod tunnel_out_qa_tests;

#[cfg(test)]
mod agent_frames_tests;

#[cfg(test)]
mod hello_refusal_tests;

#[cfg(test)]
mod policy_loop_bound_tests;

#[cfg(test)]
mod identity_rotation_sweep_tests;

#[cfg(test)]
mod message_limits_tests;

#[cfg(test)]
mod command_waiter_tests;

#[cfg(test)]
mod mint_token_tests;

#[cfg(test)]
mod ingest_gate_binding_tests;

#[cfg(test)]
mod stream_cleanup_order_tests;

#[cfg(test)]
mod client_cert_tests;

#[cfg(test)]
mod mcp_capabilities_tests;

#[cfg(test)]
mod policy_probes;

#[cfg(test)]
mod policy_wire_tests;

/// Test seam (VEZHA-176 QA): counts, per thread, the proof computations and comparisons of
/// [`check_identity_proof`] and remembers the key of the last computation, so that a test can
/// assert that every refusal branch did the work and used a key, instead of reading the source.
#[cfg(test)]
pub(crate) mod proof_work {
    use std::cell::RefCell;

    #[derive(Debug, Default, Clone, PartialEq, Eq)]
    pub(crate) struct ProofWork {
        pub(crate) macs: u32,
        pub(crate) compares: u32,
        pub(crate) last_key: Vec<u8>,
    }

    thread_local! {
        static WORK: RefCell<ProofWork> = RefCell::new(ProofWork::default());
    }

    pub(super) fn record_mac(key: &[u8]) {
        WORK.with(|w| {
            let mut w = w.borrow_mut();
            w.macs += 1;
            w.last_key = key.to_vec();
        });
    }

    pub(super) fn record_compare() {
        WORK.with(|w| w.borrow_mut().compares += 1);
    }

    /// The work done on this thread since the last call (and resets it).
    pub(crate) fn take() -> ProofWork {
        WORK.with(|w| std::mem::take(&mut *w.borrow_mut()))
    }
}
