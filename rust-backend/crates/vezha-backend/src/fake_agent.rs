//! TEST-ONLY fake agent (VEZHA-48; it also serves VEZHA-49).
//!
//! A real agent connects to the backend over gRPC (`AgentControl.AgentStream`, one
//! bidirectional stream per server), says `Hello`, gets a `Welcome`, and from then
//! on the backend's hub (`AgentHub`) routes commands and tunnel bytes to it and
//! routes its telemetry, command results and tunnel bytes back. This module does
//! the same, in process and with NO production change:
//!
//! * [`Ingress`] starts the REAL ingress server (`grpc_modes::run_ingress_server`,
//!   the one `MODE=ingress` runs) on a loopback port, sharing the hub of a
//!   `TestApp`, so the hub registration is the production one (admission against
//!   the database: the server must exist, the identity HMAC is not required while
//!   the server has no stored secret).
//! * [`FakeAgent`] is a tonic client for that stream. The production build
//!   generates only the server half of the proto (`build_client(false)`), so the
//!   client is the three lines of `tonic::client::Grpc::streaming` with a
//!   `ProstCodec`. It answers every `Command` through an [`AgentScript`], logs
//!   everything the hub sends it, and can send telemetry, command results and
//!   tunnel data (`TerminalData`, `VncData`) back, which the backend handles
//!   exactly as it handles a real agent's.
//!
//! Dropping a [`FakeAgent`] ends its stream, which makes the backend deregister
//! it (`AgentHub::deregister_if_current`: only while that stream still owns the
//! registration), the same as a real agent going away.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;
use uuid::Uuid;

use crate::AppState;
use crate::proto::v1 as grpc;
use crate::socket_harness::{
    LOADED_STEP, NO_PROGRESS, PROGRESS_CAP, STEP, await_with_progress, within,
};

/// How a fake agent answers the commands the backend sends it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum AgentScript {
    /// `success` with the output `agent output for command <type>`.
    Obliging,
    /// `success: false`, error `agent refused command <type>`.
    Failing,
    /// `success` with the JSON output `{"stub":true,"commandType":<type>}` (what
    /// the NATS stub answers; the forensic and integrity proxies parse the output).
    Json,
    /// Never answers (the backend waits for its own 30 s timeout).
    Silent,
    /// `success` with a log line that carries a secret ([`SECRET_LOG_LINE`]): what a container
    /// log read must never copy into an audit row (VEZHA-217).
    Secret,
    /// The MCP file commands (35 to 38) answered as `fake_agent_fs` says (VEZHA-25 A5); every other
    /// command gets the [`AgentScript::Obliging`] answer.
    Fs(FsScript),
}

#[path = "fake_agent_fs.rs"]
pub(crate) mod fs_commands;

pub(crate) use fs_commands::FsScript;

/// The output of [`AgentScript::Secret`]; its canary words must never show up in an audit row.
pub(crate) const SECRET_LOG_LINE: &str =
    "2026-11-21T10:00:00Z app login password=hunter2-CANARY217 token=sk_live_CANARY217";

/// One answer to a command.
pub(crate) struct Answer {
    pub(crate) success: bool,
    pub(crate) output: String,
    pub(crate) error: String,
}

/// What a script does with a command; `None` = no answer.
pub(crate) fn answer_for(script: AgentScript, command: &grpc::Command) -> Option<Answer> {
    let n = command.command_type;
    match script {
        AgentScript::Obliging => Some(Answer {
            success: true,
            output: format!("agent output for command {n}"),
            error: String::new(),
        }),
        AgentScript::Failing => Some(Answer {
            success: false,
            output: String::new(),
            error: format!("agent refused command {n}"),
        }),
        AgentScript::Json => Some(Answer {
            success: true,
            output: serde_json::json!({"stub": true, "commandType": n}).to_string(),
            error: String::new(),
        }),
        AgentScript::Silent => None,
        AgentScript::Secret => Some(Answer {
            success: true,
            output: SECRET_LOG_LINE.to_string(),
            error: String::new(),
        }),
        AgentScript::Fs(fs) => fs_commands::answer(fs, command),
    }
}

/// How long the script waits before it answers (the answers are otherwise immediate).
pub(crate) fn answer_delay(script: AgentScript, command: &grpc::Command) -> Option<Duration> {
    match script {
        AgentScript::Fs(fs) => fs_commands::delay(fs, command),
        _ => None,
    }
}

/// Something the hub sent to the agent over its stream, after the `Welcome`.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Received {
    Command {
        command_id: String,
        command_type: i32,
        params: BTreeMap<String, String>,
    },
    TerminalData {
        session_id: String,
        data: Vec<u8>,
        action: i32,
    },
    VncData {
        session_id: String,
        data: Vec<u8>,
        action: i32,
    },
    ConfigUpdate {
        active_collectors: Vec<i32>,
    },
    PolicyUpdate,
    SessionEvicted(String),
}

/// The real ingress gRPC server on a loopback port.
pub(crate) struct Ingress {
    addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
    guard: Arc<crate::grpc_modes::IngressGuard>,
    /// The runtime the server runs on: what a test reads of it (the hello nonce memory).
    runtime: Arc<crate::grpc_modes::GrpcRuntimeState>,
}

/// What the ingress under test is wired to beyond the hub and the database
/// (VEZHA-49). Everything is optional and in-process: a GeoIP reader built by
/// the test, a NATS client for the NATS stub.
#[derive(Default)]
pub(crate) struct IngressOptions {
    pub(crate) geoip: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
    pub(crate) nats: Option<crate::SharedBus>,
    /// A Redis connection (the test's [`crate::redis_stub::RedisStub`]): the ingress then also
    /// publishes every accepted telemetry sample with `SET` (VEZHA-175).
    pub(crate) redis: Option<crate::SharedCache>,
}

/// The stop signal a test server is run with: it resolves when the test sends (or drops) its end,
/// and it tells [`start_on_free_port`] that the server is up. tonic binds the address before it
/// first polls its stop future (`Server::serve_with_shutdown`), so the first poll proves that
/// THIS server holds the port: a foreign listener on the same address makes the bind fail and
/// the future is never polled (VEZHA-183).
pub(crate) struct Shutdown {
    rx: oneshot::Receiver<()>,
    bound: Option<oneshot::Sender<()>>,
}

impl std::future::Future for Shutdown {
    type Output = ();

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        let this = self.get_mut();
        if let Some(bound) = this.bound.take() {
            let _ = bound.send(());
        }
        std::pin::Pin::new(&mut this.rx).poll(cx).map(|_| ())
    }
}

/// A loopback port nobody holds at this moment: a listener is bound and released (the servers
/// take an address, not a listener). Between the release and the server's own bind another
/// process may take the port; [`start_on_free_port`] does not trust the port to be ours until
/// the server says it has bound it.
fn pick_free_loopback_port() -> SocketAddr {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("a free loopback port")
        .local_addr()
        .expect("its address")
        .port();
    ([127, 0, 0, 1], port).into()
}

/// Starts `spawn` on a free loopback port and returns when the server is KNOWN to hold it.
///
/// The servers take an address, not a listener, so a port is picked by binding and releasing a
/// listener, and the server binds it itself a moment later. That leaves a window in which a
/// foreign listener (another test's server, any process) can take the port. Counting the server
/// ready on a successful TCP connect would then count the foreigner as ours; since VEZHA-183 the
/// server is ready only when its [`Shutdown`] future is first polled (after tonic's bind, see
/// there). A server whose bind failed has ended its task without ever being polled: the attempt
/// is retried on a new port, up to 8 times.
async fn start_on_free_port(
    what: &str,
    spawn: impl Fn(SocketAddr, Shutdown) -> JoinHandle<()>,
) -> (SocketAddr, oneshot::Sender<()>, JoinHandle<()>) {
    start_on_port_from(what, pick_free_loopback_port, spawn).await
}

/// [`start_on_free_port`] with the port chosen by `pick` (a test hands it, first, a port that a
/// foreign listener holds).
async fn start_on_port_from(
    what: &str,
    mut pick: impl FnMut() -> SocketAddr,
    spawn: impl Fn(SocketAddr, Shutdown) -> JoinHandle<()>,
) -> (SocketAddr, oneshot::Sender<()>, JoinHandle<()>) {
    for attempt in 1..=8 {
        let addr = pick();
        let (tx, rx) = oneshot::channel::<()>();
        let (bound_tx, bound_rx) = oneshot::channel::<()>();
        let task = spawn(
            addr,
            Shutdown {
                rx,
                bound: Some(bound_tx),
            },
        );
        // Ready when the server has bound the port; a task that has ended without that lost it.
        let ready = within(
            &format!("the {what} server to listen"),
            LOADED_STEP,
            async {
                tokio::pin!(bound_rx);
                loop {
                    tokio::select! {
                        bound = &mut bound_rx => return bound.is_ok(),
                        _ = tokio::time::sleep(Duration::from_millis(10)) => {
                            if task.is_finished() {
                                return false;
                            }
                        }
                    }
                }
            },
        )
        .await;
        if ready {
            return (addr, tx, task);
        }
        assert!(
            attempt < 8,
            "the {what} server could not bind a loopback port"
        );
    }
    unreachable!("the loop returns or asserts");
}

impl Ingress {
    /// Starts `grpc_modes::run_ingress_server` over the hub and business
    /// database of `state`. The port is picked by binding and releasing a
    /// loopback listener (the server takes an address, not a listener), so the
    /// start is retried on a bind failure.
    pub(crate) async fn start(state: &AppState) -> Ingress {
        Self::start_with(state, IngressOptions::default()).await
    }

    /// [`Ingress::start`] with a GeoIP reader and / or a NATS client.
    pub(crate) async fn start_with(state: &AppState, options: IngressOptions) -> Ingress {
        Self::start_guarded(
            state,
            options,
            crate::grpc_modes::IngressLimits::default(),
            0,
        )
        .await
    }

    /// [`Ingress::start_with`] with the ingress protection (VEZHA-170) set by the test: the
    /// hello deadline, the linger, the per-peer limits and the `TRUSTED_PROXY_COUNT`.
    pub(crate) async fn start_guarded(
        state: &AppState,
        options: IngressOptions,
        limits: crate::grpc_modes::IngressLimits,
        trusted_proxy_count: usize,
    ) -> Ingress {
        let pool = state.business_db.clone();
        Self::start_on_pool(state, pool, options, limits, trusted_proxy_count).await
    }

    /// [`Ingress::start_guarded`] on a business pool of the test's own (VEZHA-170 QA: a pool
    /// that connects through a `db_fault_harness::FaultyPostgres::forwarding` endpoint, so the
    /// admission of a hello meets a database that does not answer).
    pub(crate) async fn start_on_pool(
        state: &AppState,
        pool: crate::PgPool,
        options: IngressOptions,
        limits: crate::grpc_modes::IngressLimits,
        trusted_proxy_count: usize,
    ) -> Ingress {
        Self::start_on_pool_trusting(state, pool, options, limits, trusted_proxy_count, None).await
    }

    /// [`Ingress::start_with`] with the trusted-proxy set (`TRUSTED_PROXY_CIDRS`, VEZHA-161) set
    /// by the test; the default set (loopback + RFC 1918 + ULA) otherwise.
    pub(crate) async fn start_trusting(
        state: &AppState,
        options: IngressOptions,
        trusted_proxies: crate::client_ip::TrustedProxies,
    ) -> Ingress {
        let pool = state.business_db.clone();
        Self::start_on_pool_trusting(
            state,
            pool,
            options,
            crate::grpc_modes::IngressLimits::default(),
            0,
            Some(trusted_proxies),
        )
        .await
    }

    async fn start_on_pool_trusting(
        state: &AppState,
        pool: crate::PgPool,
        options: IngressOptions,
        limits: crate::grpc_modes::IngressLimits,
        trusted_proxy_count: usize,
        trusted_proxies: Option<crate::client_ip::TrustedProxies>,
    ) -> Ingress {
        let guard = Arc::new(crate::grpc_modes::IngressGuard::new(
            limits,
            trusted_proxy_count,
        ));
        // (VEZHA-29 S-RAW-7: a pool that is NOT the app's own, a fault endpoint of a test, takes the agent side's reads with it: the
        // runtime is built over the same string, as the product's `MODE=ingress` builds its own over its pool's)
        let agent_runtime = if pool.conn_str == state.business_db.conn_str {
            state.ports.agent_runtime.clone()
        } else {
            pool.agent_runtime()
                .expect("an agent runtime over the pool's string")
        };
        let mut runtime = crate::grpc_modes::GrpcRuntimeState::new(
            pool,
            state.agent_hub.clone(),
            options.geoip,
            options
                .redis
                .unwrap_or_else(crate::redis_stub::disabled_cache),
            options.nats,
        )
        // (the Hello admission records the capabilities through the MCP store of the app under test)
        .with_mcp_store(state.ports.mcp_store.clone())
        .with_agent_runtime(agent_runtime)
        .with_ingress_guard(guard.clone());
        if let Some(trusted_proxies) = trusted_proxies {
            runtime = runtime.with_trusted_proxies(Arc::new(trusted_proxies));
        }
        let runtime = Arc::new(runtime);
        let (addr, tx, task) = start_on_free_port("ingress", |addr, stop| {
            let runtime = runtime.clone();
            tokio::spawn(async move {
                let _ = crate::grpc_modes::run_ingress_server(addr, runtime, stop).await;
            })
        })
        .await;
        Ingress {
            addr,
            shutdown: Some(tx),
            task,
            guard,
            runtime,
        }
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The ingress protection of this server (VEZHA-170): its counters and its table.
    pub(crate) fn guard(&self) -> &Arc<crate::grpc_modes::IngressGuard> {
        &self.guard
    }

    /// The replay memory of the hello of this server (VEZHA-159).
    pub(crate) fn hello_replay(&self) -> &crate::nonce_cache::ReplayGuard {
        self.runtime.hello_replay()
    }

    /// A connected h2c channel to the ingress server.
    pub(crate) async fn channel(&self) -> Channel {
        connect_channel(self.addr).await
    }

    /// Opens an `AgentStream` with `first` as the first message (or none) and
    /// the given request metadata; `Err` is the status the server answered
    /// with before any message (a failed first-message check).
    pub(crate) async fn open_stream(
        &self,
        first: Option<grpc::AgentToServer>,
        metadata: &[(&str, &str)],
    ) -> Result<OpenStream, tonic::Status> {
        OpenStream::start(self.channel().await, first, metadata).await
    }
}

async fn connect_channel(addr: SocketAddr) -> Channel {
    within(
        "the gRPC connect",
        STEP,
        Channel::from_shared(format!("http://{addr}"))
            .expect("a channel uri")
            .connect(),
    )
    .await
    .expect("connect to the gRPC server")
}

/// The Enrollment service on a loopback port (`grpc_modes::run_enrollment_server`,
/// the one `MODE=enrollment` runs), on a runtime of its own: bootstrap tokens
/// live in the memory of the process that issued them.
pub(crate) struct Enrollment {
    addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
    runtime: Arc<crate::grpc_modes::GrpcRuntimeState>,
    /// The calls of this server that have been answered, whoever made them: the progress a
    /// waiting call watches (see `EnrollmentClient::unary_forwarded`).
    calls_answered: Arc<AtomicU64>,
}

impl Enrollment {
    pub(crate) async fn start(state: &AppState) -> Enrollment {
        let pool = state.business_db.clone();
        Self::start_with_pool(state, pool).await
    }

    /// [`Enrollment::start`] on a database pool of the caller's (its own
    /// connection: how a second replica of the service reaches the database).
    pub(crate) async fn start_with_pool(state: &AppState, pool: crate::PgPool) -> Enrollment {
        Self::start_with_pool_and_guard(state, pool, None).await
    }

    /// [`Enrollment::start`] with a lock-out protection of the caller's (VEZHA-230: its limits,
    /// its `TRUSTED_PROXY_COUNT`, and a clock the test can move), which the caller keeps a
    /// handle of.
    pub(crate) async fn start_with_guard(
        state: &AppState,
        guard: Arc<crate::grpc_modes::EnrolmentGuard>,
    ) -> Enrollment {
        let pool = state.business_db.clone();
        Self::start_with_pool_and_guard(state, pool, Some(guard)).await
    }

    /// A replica on a pool of its own AND a lock-out protection of the caller's (several replicas
    /// that share one guard, VEZHA-166).
    pub(crate) async fn start_with_pool_and_guard(
        state: &AppState,
        pool: crate::PgPool,
        guard: Option<Arc<crate::grpc_modes::EnrolmentGuard>>,
    ) -> Enrollment {
        Self::start_full(state, pool, guard, None).await
    }

    /// An Enrollment replica with a Redis connection (the shared layer of the replay memory of
    /// the renewal proofs, VEZHA-178 TL F7: the test's [`crate::redis_stub::RedisStub`]).
    pub(crate) async fn start_with_redis(
        state: &AppState,
        redis: crate::SharedCache,
    ) -> Enrollment {
        let pool = state.business_db.clone();
        Self::start_full(state, pool, None, Some(redis)).await
    }

    async fn start_full(
        state: &AppState,
        pool: crate::PgPool,
        guard: Option<Arc<crate::grpc_modes::EnrolmentGuard>>,
        redis: Option<crate::SharedCache>,
    ) -> Enrollment {
        let mut runtime = crate::grpc_modes::GrpcRuntimeState::new(
            pool,
            state.agent_hub.clone(),
            None,
            redis.unwrap_or_else(crate::redis_stub::disabled_cache),
            None,
        )
        // (the bootstrap tokens and the CA are the agent runtime's of the app under test)
        .with_agent_runtime(state.ports.agent_runtime.clone());
        // Without a guard of the caller's the server runs as it did when VEZHA-165 pinned it: a
        // used-up code stays locked (a cooldown of a day) and no peer is limited. The tests that
        // count thousands of wrong guesses from one loopback address, or lock a code and look
        // at it later, are about the per-code limit; the lock-out protection of VEZHA-230 has
        // its own tests (`enrolment_lockout_tests`), which pass their own guard.
        let guard = guard.unwrap_or_else(|| {
            Arc::new(crate::grpc_modes::EnrolmentGuard::new(
                crate::grpc_modes::EnrolmentLimits {
                    lock_cooldown_seconds: 86_400,
                    peer_failure_limit: 0,
                    peer_window_seconds: 600,
                },
                0,
            ))
        });
        runtime = runtime.with_enrolment_guard(guard);
        let runtime = Arc::new(runtime);
        let (addr, tx, task) = start_on_free_port("enrollment", |addr, stop| {
            let runtime = runtime.clone();
            tokio::spawn(async move {
                let _ = crate::grpc_modes::run_enrollment_server(addr, runtime, stop).await;
            })
        })
        .await;
        Enrollment {
            addr,
            shutdown: Some(tx),
            task,
            runtime,
            calls_answered: Arc::new(AtomicU64::new(0)),
        }
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The runtime the server answers from (VEZHA-182: a test needs a bootstrap token this
    /// process issued to reach the database in `MintCert`).
    pub(crate) fn runtime(&self) -> &Arc<crate::grpc_modes::GrpcRuntimeState> {
        &self.runtime
    }

    /// Moves every bootstrap token this process issued `by` closer to its
    /// 30-minute expiry (the lifetime is wall-clock; see the test seam in
    /// `grpc_modes`).
    pub(crate) async fn age_bootstrap_tokens(&self, by: Duration) {
        self.runtime.age_bootstrap_tokens(by).await;
    }

    pub(crate) async fn channel(&self) -> Channel {
        connect_channel(self.addr).await
    }

    pub(crate) async fn client(&self) -> EnrollmentClient {
        EnrollmentClient {
            channel: connect_channel(self.addr).await,
            calls_answered: self.calls_answered.clone(),
        }
    }
}

impl Drop for Enrollment {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}

/// A tonic client for the three Enrollment methods (the production build
/// generates no client half), plus raw calls for a malformed message or an
/// unknown method.
#[derive(Clone)]
pub(crate) struct EnrollmentClient {
    channel: Channel,
    calls_answered: Arc<AtomicU64>,
}

impl EnrollmentClient {
    /// A client of an Enrollment service that is already running at `addr` (the real binary of a
    /// live run, VEZHA-230 QA).
    pub(crate) async fn connect_to(addr: SocketAddr) -> EnrollmentClient {
        EnrollmentClient {
            channel: connect_channel(addr).await,
            calls_answered: Arc::new(AtomicU64::new(0)),
        }
    }

    async fn unary<Req, Resp>(
        &self,
        path: &'static str,
        request: Req,
    ) -> Result<Resp, tonic::Status>
    where
        Req: prost::Message + Send + Sync + 'static,
        Resp: prost::Message + Default + Send + Sync + 'static,
    {
        self.unary_forwarded(path, request, None).await
    }

    /// [`Self::unary`] with an `x-forwarded-for` header on the request, as a reverse proxy
    /// in front of the server would add it (VEZHA-230).
    async fn unary_forwarded<Req, Resp>(
        &self,
        path: &'static str,
        request: Req,
        forwarded_for: Option<&str>,
    ) -> Result<Resp, tonic::Status>
    where
        Req: prost::Message + Send + Sync + 'static,
        Resp: prost::Message + Default + Send + Sync + 'static,
    {
        let mut client = tonic::client::Grpc::new(self.channel.clone());
        within("the gRPC client to be ready", LOADED_STEP, client.ready())
            .await
            .expect("the gRPC client is ready");
        let mut request = tonic::Request::new(request);
        if let Some(value) = forwarded_for {
            request
                .metadata_mut()
                .insert("x-forwarded-for", value.parse().expect("a header value"));
        }
        // Not a fixed 10 s: the server answers its calls one after the other over its one
        // database connection, so the last of fifty racing joins waits for the other forty-nine
        // and on a loaded host that took 8-15 s (train 2: `n_way_joins_with_one_code...` failed
        // with "timed out after 10s waiting for /vezha.v1.Enrollment/JoinWithOtp" at load 70
        // although every call was answered). The call waits while the server keeps answering
        // calls, and fails after a minute in which it answered none.
        let calls_answered = self.calls_answered.clone();
        let response = await_with_progress(
            path,
            NO_PROGRESS,
            PROGRESS_CAP,
            client.unary(
                request,
                axum::http::uri::PathAndQuery::from_static(path),
                tonic_prost::ProstCodec::<Req, Resp>::default(),
            ),
            || {
                format!(
                    "{} Enrollment calls answered so far",
                    calls_answered.load(Ordering::Relaxed)
                )
            },
        )
        .await;
        self.calls_answered.fetch_add(1, Ordering::Relaxed);
        Ok(response?.into_inner())
    }

    pub(crate) async fn join_with_otp(
        &self,
        request: grpc::JoinWithOtpRequest,
    ) -> Result<grpc::JoinWithOtpResponse, tonic::Status> {
        self.unary("/vezha.v1.Enrollment/JoinWithOtp", request)
            .await
    }

    pub(crate) async fn reconnect_with_otp(
        &self,
        request: grpc::ReconnectWithOtpRequest,
    ) -> Result<grpc::ReconnectWithOtpResponse, tonic::Status> {
        self.unary("/vezha.v1.Enrollment/ReconnectWithOtp", request)
            .await
    }

    /// `JoinWithOtp` as seen by the server behind a proxy that wrote `forwarded_for`.
    pub(crate) async fn join_with_otp_via(
        &self,
        request: grpc::JoinWithOtpRequest,
        forwarded_for: &str,
    ) -> Result<grpc::JoinWithOtpResponse, tonic::Status> {
        self.unary_forwarded(
            "/vezha.v1.Enrollment/JoinWithOtp",
            request,
            Some(forwarded_for),
        )
        .await
    }

    /// `ReconnectWithOtp` as seen by the server behind a proxy that wrote `forwarded_for`.
    pub(crate) async fn reconnect_with_otp_via(
        &self,
        request: grpc::ReconnectWithOtpRequest,
        forwarded_for: &str,
    ) -> Result<grpc::ReconnectWithOtpResponse, tonic::Status> {
        self.unary_forwarded(
            "/vezha.v1.Enrollment/ReconnectWithOtp",
            request,
            Some(forwarded_for),
        )
        .await
    }

    pub(crate) async fn mint_cert(
        &self,
        request: grpc::MintCertRequest,
    ) -> Result<grpc::MintCertResponse, tonic::Status> {
        self.unary("/vezha.v1.Enrollment/MintCert", request).await
    }

    /// `AcknowledgeIdentityRotation` (VEZHA-181).
    pub(crate) async fn acknowledge_identity_rotation(
        &self,
        request: grpc::AcknowledgeIdentityRotationRequest,
    ) -> Result<grpc::AcknowledgeIdentityRotationResponse, tonic::Status> {
        self.unary("/vezha.v1.Enrollment/AcknowledgeIdentityRotation", request)
            .await
    }

    /// A unary call with raw request bytes on any path; the answer is the raw
    /// response message.
    pub(crate) async fn raw(
        &self,
        path: &'static str,
        request: Vec<u8>,
    ) -> Result<Vec<u8>, tonic::Status> {
        raw_unary(self.channel.clone(), path, request).await
    }
}

/// A unary call with raw request bytes on any path of any gRPC server.
pub(crate) async fn raw_unary(
    channel: Channel,
    path: &'static str,
    request: Vec<u8>,
) -> Result<Vec<u8>, tonic::Status> {
    let mut client = tonic::client::Grpc::new(channel);
    within("the gRPC client to be ready", STEP, client.ready())
        .await
        .expect("the gRPC client is ready");
    let response = within(
        path,
        STEP,
        client.unary(
            tonic::Request::new(request),
            axum::http::uri::PathAndQuery::from_static(path),
            RawBytesCodec,
        ),
    )
    .await?;
    Ok(response.into_inner())
}

// ---- raw codecs -------------------------------------------------------------

/// Encodes a ready-made byte string as ONE gRPC message (so a test can send a
/// message that is not valid protobuf) and decodes the answer as a
/// `ServerToAgent`.
#[derive(Default, Clone, Copy)]
struct RawStreamCodec;

struct RawEncoder;

impl tonic::codec::Encoder for RawEncoder {
    type Item = Vec<u8>;
    type Error = tonic::Status;

    fn encode(
        &mut self,
        item: Vec<u8>,
        dst: &mut tonic::codec::EncodeBuf<'_>,
    ) -> Result<(), tonic::Status> {
        use prost::bytes::BufMut;
        dst.put_slice(&item);
        Ok(())
    }
}

struct ServerMessageDecoder;

impl tonic::codec::Decoder for ServerMessageDecoder {
    type Item = grpc::ServerToAgent;
    type Error = tonic::Status;

    #[expect(
        clippy::disallowed_methods,
        reason = "a test double (the fake agent's decoder): its text may name the decode error"
    )]
    fn decode(
        &mut self,
        src: &mut tonic::codec::DecodeBuf<'_>,
    ) -> Result<Option<grpc::ServerToAgent>, tonic::Status> {
        prost::Message::decode(src)
            .map(Some)
            .map_err(|e| tonic::Status::internal(format!("decode: {e}")))
    }
}

impl tonic::codec::Codec for RawStreamCodec {
    type Encode = Vec<u8>;
    type Decode = grpc::ServerToAgent;
    type Encoder = RawEncoder;
    type Decoder = ServerMessageDecoder;

    fn encoder(&mut self) -> RawEncoder {
        RawEncoder
    }

    fn decoder(&mut self) -> ServerMessageDecoder {
        ServerMessageDecoder
    }
}

/// Raw bytes both ways (a unary call whose message type does not matter).
#[derive(Default, Clone, Copy)]
struct RawBytesCodec;

struct BytesDecoder;

impl tonic::codec::Decoder for BytesDecoder {
    type Item = Vec<u8>;
    type Error = tonic::Status;

    fn decode(
        &mut self,
        src: &mut tonic::codec::DecodeBuf<'_>,
    ) -> Result<Option<Vec<u8>>, tonic::Status> {
        use prost::bytes::Buf;
        let mut out = vec![0u8; src.remaining()];
        src.copy_to_slice(&mut out);
        Ok(Some(out))
    }
}

impl tonic::codec::Codec for RawBytesCodec {
    type Encode = Vec<u8>;
    type Decode = Vec<u8>;
    type Encoder = RawEncoder;
    type Decoder = BytesDecoder;

    fn encoder(&mut self) -> RawEncoder {
        RawEncoder
    }

    fn decoder(&mut self) -> BytesDecoder {
        BytesDecoder
    }
}

/// What a stream gave the test when it looked.
// tonic 0.14 made `tonic::Status` small while the generated `ServerToAgent` stays large, so clippy
// now sees the size difference; boxing would only add noise to test-only code.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub(crate) enum Inbound {
    Message(grpc::ServerToAgent),
    /// The server ended the stream normally.
    Closed,
    /// The stream failed with this status.
    Failed(tonic::Status),
    /// Nothing arrived within the bound (a real-time bound, or "now").
    Silent,
}

/// A raw `AgentStream`: the test decides every message the "agent" sends
/// (any `Hello`, a first message that is not a hello, bytes that are not
/// protobuf) and reads everything the server sends back. Unlike
/// [`FakeAgent`] it does not insist on an admitted `Welcome`.
pub(crate) struct OpenStream {
    to_server: Option<mpsc::Sender<Vec<u8>>>,
    inbound: tonic::Streaming<grpc::ServerToAgent>,
    /// The response headers the server answered the call with (VEZHA-176 QA: compared byte for
    /// byte across the refusals).
    headers: tonic::metadata::MetadataMap,
}

impl OpenStream {
    /// The response headers of the call.
    pub(crate) fn headers(&self) -> &tonic::metadata::MetadataMap {
        &self.headers
    }

    /// The trailers of the call, once the server ended the stream (`None` before, or when the
    /// server sent none).
    pub(crate) async fn trailers(&mut self) -> Option<tonic::metadata::MetadataMap> {
        match tokio::time::timeout(STEP, self.inbound.trailers()).await {
            Ok(Ok(trailers)) => trailers,
            _ => None,
        }
    }

    /// Opens the stream on `channel`; `first` is queued before the call (the
    /// server answers the call only after its first message, so a stream with
    /// no first message stays pending: poll the returned future by hand).
    pub(crate) fn start(
        channel: Channel,
        first: Option<grpc::AgentToServer>,
        metadata: &[(&str, &str)],
    ) -> impl std::future::Future<Output = Result<OpenStream, tonic::Status>> + use<> {
        Self::start_raw(
            channel,
            first.map(|message| prost::Message::encode_to_vec(&message)),
            metadata,
        )
    }

    /// [`OpenStream::start`] with the first message as raw bytes (valid
    /// protobuf or not).
    pub(crate) fn start_raw(
        channel: Channel,
        first: Option<Vec<u8>>,
        metadata: &[(&str, &str)],
    ) -> impl std::future::Future<Output = Result<OpenStream, tonic::Status>> + use<> {
        Self::open(channel, first, metadata, false)
    }

    /// Like [`OpenStream::start_raw`], but the client half-closes right after
    /// `first` (an agent that says nothing, or one message, and hangs up); the
    /// wait for the server's answer is bounded.
    pub(crate) async fn start_closed(
        channel: Channel,
        first: Option<Vec<u8>>,
        metadata: &[(&str, &str)],
    ) -> Result<OpenStream, tonic::Status> {
        within(
            "the answer to a stream the client already closed",
            STEP,
            Self::open(channel, first, metadata, true),
        )
        .await
    }

    fn open(
        channel: Channel,
        first: Option<Vec<u8>>,
        metadata: &[(&str, &str)],
        end_after_first: bool,
    ) -> impl std::future::Future<Output = Result<OpenStream, tonic::Status>> + use<> {
        let metadata: Vec<(String, String)> = metadata
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        async move {
            let mut client = tonic::client::Grpc::new(channel);
            let (to_server, outbound) = mpsc::channel::<Vec<u8>>(256);
            if let Some(first) = first {
                to_server
                    .send(first)
                    .await
                    .expect("queue the first message");
            }
            let to_server = if end_after_first {
                drop(to_server);
                None
            } else {
                Some(to_server)
            };
            within("the gRPC client to be ready", STEP, client.ready())
                .await
                .expect("the gRPC client is ready");
            let mut request = tonic::Request::new(ReceiverStream::new(outbound));
            for (name, value) in &metadata {
                // `append`, not `insert`: a key given twice is two header lines on the wire
                // (VEZHA-161 QA: two `x-forwarded-for` lines are one list for the ingress)
                request.metadata_mut().append(
                    tonic::metadata::MetadataKey::from_bytes(name.as_bytes())
                        .expect("a metadata key"),
                    value.parse().expect("a metadata value"),
                );
            }
            let response = client
                .streaming(
                    request,
                    axum::http::uri::PathAndQuery::from_static(
                        "/vezha.v1.AgentControl/AgentStream",
                    ),
                    RawStreamCodec,
                )
                .await?;
            let headers = response.metadata().clone();
            Ok(OpenStream {
                to_server,
                inbound: response.into_inner(),
                headers,
            })
        }
    }

    /// Queues one typed message.
    pub(crate) async fn send(&self, message: grpc::AgentToServer) {
        self.send_raw(prost::Message::encode_to_vec(&message)).await;
    }

    /// Queues one gRPC message with exactly these bytes.
    pub(crate) async fn send_raw(&self, bytes: Vec<u8>) {
        let tx = self.to_server.as_ref().expect("the send half is open");
        within("queueing a message", STEP, tx.send(bytes))
            .await
            .expect("the stream is open");
    }

    /// Queues one typed message if the call is still open; `false` when the server has already
    /// ended it (no panic: for a test that sends to a stream that may be gone).
    pub(crate) async fn try_send(&self, message: grpc::AgentToServer) -> bool {
        match self.to_server.as_ref() {
            Some(tx) => tx
                .send(prost::Message::encode_to_vec(&message))
                .await
                .is_ok(),
            None => false,
        }
    }

    /// Half-closes: the client sends no more (what an agent going away does).
    pub(crate) fn close_send(&mut self) {
        self.to_server = None;
    }

    /// The next server message, waiting at most `limit` of real time.
    pub(crate) async fn next(&mut self, limit: Duration) -> Inbound {
        match tokio::time::timeout(limit, self.inbound.message()).await {
            Err(_) => Inbound::Silent,
            Ok(Ok(Some(message))) => Inbound::Message(message),
            Ok(Ok(None)) => Inbound::Closed,
            Ok(Err(status)) => Inbound::Failed(status),
        }
    }

    /// What is available right now (`Silent` if nothing), for use under a
    /// paused clock where a timeout would not be wall time.
    pub(crate) async fn poll_now(&mut self) -> Inbound {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        let mut next = Box::pin(self.inbound.message());
        match futures_util::poll!(&mut next) {
            std::task::Poll::Pending => Inbound::Silent,
            std::task::Poll::Ready(Ok(Some(message))) => Inbound::Message(message),
            std::task::Poll::Ready(Ok(None)) => Inbound::Closed,
            std::task::Poll::Ready(Err(status)) => Inbound::Failed(status),
        }
    }

    /// The `Welcome` the server answers the hello with (panics on anything
    /// else).
    pub(crate) async fn welcome(&mut self) -> grpc::Welcome {
        match self.next(STEP).await {
            Inbound::Message(grpc::ServerToAgent {
                payload: Some(grpc::server_to_agent::Payload::Welcome(welcome)),
            }) => welcome,
            other => panic!("expected a welcome, got {other:?}"),
        }
    }
}

impl Drop for Ingress {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}

type Log = Arc<Mutex<Vec<Received>>>;

/// A connected fake agent.
pub(crate) struct FakeAgent {
    pub(crate) server_id: Uuid,
    /// The `Welcome` the backend answered the hello with.
    pub(crate) welcome: grpc::Welcome,
    to_server: Option<mpsc::Sender<grpc::AgentToServer>>,
    log: Log,
    wake: tokio::sync::watch::Receiver<usize>,
    task: JoinHandle<()>,
    /// Whether the agent reads its stream (VEZHA-200): while it is `false` the agent does not
    /// poll the response stream at all, so its h2 window closes and the backend's outbound
    /// channel fills up, exactly as for an agent whose process stopped reading but still answers
    /// the transport's pings.
    reading: tokio::sync::watch::Sender<bool>,
}

/// The hello a fake agent says: no identity proof (what a legacy agent sends).
pub(crate) fn default_hello(server_id: Uuid) -> grpc::Hello {
    grpc::Hello {
        server_id: server_id.to_string(),
        agent_version: "0.0.0-fake".to_string(),
        hostname: "fake-agent".to_string(),
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
        session_id: "fake-agent-session".to_string(),
        ..Default::default()
    }
}

/// `hello` as the first message of a stream.
pub(crate) fn hello_message(hello: grpc::Hello) -> grpc::AgentToServer {
    grpc::AgentToServer {
        payload: Some(grpc::agent_to_server::Payload::Hello(hello)),
    }
}

/// Fills the identity fields of `hello` the way the real agent does
/// (`mock-agent` `sign_identity`): HMAC-SHA256 with the hex secret over
/// `identity_v1|{server_id}|{session_id}|{nonce}|{timestamp}`, hex encoded.
pub(crate) fn sign_hello(
    mut hello: grpc::Hello,
    secret_hex: &str,
    nonce_hex: &str,
    timestamp: i64,
) -> grpc::Hello {
    use hmac::{Hmac, Mac};
    let secret = hex::decode(secret_hex).expect("a hex secret");
    let payload = format!(
        "identity_v1|{}|{}|{nonce_hex}|{timestamp}",
        hello.server_id, hello.session_id
    );
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&secret).expect("an HMAC key");
    mac.update(payload.as_bytes());
    hello.identity_hmac_hex = hex::encode(mac.finalize().into_bytes());
    hello.identity_nonce_hex = nonce_hex.to_string();
    hello.identity_timestamp = timestamp;
    hello
}

impl FakeAgent {
    /// Connects to `ingress` as the agent of `server_id`, completes the
    /// hello / welcome exchange and starts answering commands with `script`.
    /// Panics if the backend does not admit the agent.
    pub(crate) async fn connect(
        ingress: &Ingress,
        server_id: Uuid,
        script: AgentScript,
    ) -> FakeAgent {
        Self::connect_as(ingress, default_hello(server_id), script).await
    }

    /// [`FakeAgent::connect`] with an arbitrary hello (identity proof, a public
    /// IP, ...); the admitted `Welcome` is still required.
    pub(crate) async fn connect_as(
        ingress: &Ingress,
        hello: grpc::Hello,
        script: AgentScript,
    ) -> FakeAgent {
        let server_id: Uuid = hello.server_id.parse().expect("a hello for a server id");
        let channel = ingress.channel().await;
        Self::connect_on(channel, hello, script, server_id).await
    }

    /// Like [`FakeAgent::connect_as`] on a channel the caller made (for
    /// example through a forwarding proxy).
    pub(crate) async fn connect_on(
        channel: Channel,
        hello: grpc::Hello,
        script: AgentScript,
        server_id: Uuid,
    ) -> FakeAgent {
        let mut grpc_client = tonic::client::Grpc::new(channel);
        let (to_server, outbound) = mpsc::channel::<grpc::AgentToServer>(256);
        to_server
            .send(hello_message(hello))
            .await
            .expect("queue the hello");
        // Not a fixed 10 s: opening the stream and reading the welcome is database and network work
        // that scales with the load of the host (VEZHA-142 TL: `service_control_leaves_one_metadata_only_audit_row_each`
        // timed out once at 10 s inside a 358 s suite run although the server was healthy), so
        // these are hang detectors (`LOADED_STEP`), not speed assertions.
        within(
            "the gRPC client to be ready",
            LOADED_STEP,
            grpc_client.ready(),
        )
        .await
        .expect("the gRPC client is ready");
        let response = within(
            "the agent stream to open",
            LOADED_STEP,
            grpc_client.streaming(
                tonic::Request::new(ReceiverStream::new(outbound)),
                axum::http::uri::PathAndQuery::from_static("/vezha.v1.AgentControl/AgentStream"),
                tonic_prost::ProstCodec::<grpc::AgentToServer, grpc::ServerToAgent>::default(),
            ),
        )
        .await
        .expect("open the agent stream");
        let mut inbound = response.into_inner();
        let first = within("the welcome", LOADED_STEP, inbound.message())
            .await
            .expect("read the welcome")
            .expect("the stream ended before the welcome");
        let Some(grpc::server_to_agent::Payload::Welcome(welcome)) = first.payload else {
            panic!("the first message was not a welcome: {first:?}");
        };
        assert_eq!(
            welcome.admission,
            grpc::AdmissionStatus::Admitted as i32,
            "the backend did not admit the fake agent: {welcome:?}"
        );

        let log: Log = Arc::default();
        let (wake_tx, wake) = tokio::sync::watch::channel(0usize);
        let task_log = log.clone();
        let reply_tx = to_server.clone();
        let (reading, mut reading_rx) = tokio::sync::watch::channel(true);
        let task = tokio::spawn(async move {
            loop {
                // parked while the agent does not read (`stop_reading`): the stream is not polled
                while !*reading_rx.borrow_and_update() {
                    if reading_rx.changed().await.is_err() {
                        return;
                    }
                }
                // `message` is cancel safe: a `stop_reading` during the wait parks the loop above
                let message = tokio::select! {
                    message = inbound.message() => message,
                    _ = reading_rx.changed() => continue,
                };
                let Ok(Some(message)) = message else { break };
                let Some(payload) = message.payload else {
                    continue;
                };
                let received = match payload {
                    grpc::server_to_agent::Payload::Command(c) => {
                        if let Some(answer) = answer_for(script, &c) {
                            if let Some(delay) = answer_delay(script, &c) {
                                tokio::time::sleep(delay).await;
                            }
                            let _ = reply_tx
                                .send(grpc::AgentToServer {
                                    payload: Some(grpc::agent_to_server::Payload::CommandResult(
                                        grpc::CommandResult {
                                            command_id: c.command_id.clone(),
                                            success: answer.success,
                                            output: answer.output,
                                            error: answer.error,
                                            exit_code: 0,
                                        },
                                    )),
                                })
                                .await;
                        }
                        Received::Command {
                            command_id: c.command_id,
                            command_type: c.command_type,
                            params: c.params.into_iter().collect(),
                        }
                    }
                    grpc::server_to_agent::Payload::TerminalData(t) => Received::TerminalData {
                        session_id: t.session_id,
                        data: t.data,
                        action: t.action,
                    },
                    grpc::server_to_agent::Payload::VncData(v) => Received::VncData {
                        session_id: v.session_id,
                        data: v.data,
                        action: v.action,
                    },
                    grpc::server_to_agent::Payload::ConfigUpdate(c) => Received::ConfigUpdate {
                        active_collectors: c
                            .metric_config
                            .map(|m| m.active_collectors)
                            .unwrap_or_default(),
                    },
                    grpc::server_to_agent::Payload::PolicyUpdate(_) => Received::PolicyUpdate,
                    grpc::server_to_agent::Payload::SessionEvicted(e) => {
                        Received::SessionEvicted(e.reason)
                    }
                    grpc::server_to_agent::Payload::Welcome(_) => continue,
                };
                let count = {
                    let mut log = task_log.lock().unwrap();
                    log.push(received);
                    log.len()
                };
                let _ = wake_tx.send(count);
            }
        });
        FakeAgent {
            server_id,
            welcome,
            to_server: Some(to_server),
            log,
            wake,
            task,
            reading,
        }
    }

    /// From now on the agent does not read its stream (VEZHA-200); it still holds the
    /// connection, so the transport answers pings and the backend's channel to it fills up.
    pub(crate) fn stop_reading(&self) {
        self.reading.send_replace(false);
    }

    /// The agent reads its stream again (and finds what queued up, then the end of the stream if
    /// the backend ended it meanwhile).
    pub(crate) fn start_reading(&self) {
        self.reading.send_replace(true);
    }

    /// Everything the hub has sent so far (after the welcome).
    pub(crate) fn received(&self) -> Vec<Received> {
        self.log.lock().unwrap().clone()
    }

    /// How many messages have arrived so far (a mark for [`Self::received_since`]).
    pub(crate) fn mark(&self) -> usize {
        self.log.lock().unwrap().len()
    }

    pub(crate) fn received_since(&self, mark: usize) -> Vec<Received> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .skip(mark)
            .cloned()
            .collect()
    }

    /// Waits (bounded) for a message after `mark` that `pick` accepts and
    /// returns what it extracted; panics on a timeout.
    pub(crate) async fn wait_for<T>(
        &self,
        what: &str,
        mark: usize,
        limit: Duration,
        pick: impl Fn(&Received) -> Option<T>,
    ) -> T {
        let mut wake = self.wake.clone();
        within(what, limit, async {
            loop {
                if let Some(found) = self.received_since(mark).iter().find_map(&pick) {
                    return found;
                }
                // `changed` errors when the stream task ended: then nothing more
                // will arrive.
                if wake.changed().await.is_err() {
                    panic!("the agent stream ended while waiting: {what}");
                }
            }
        })
        .await
    }

    /// The `session_id` of the next `Command` of `command_type` after `mark`.
    pub(crate) async fn session_of(&self, command_type: i32, mark: usize) -> String {
        self.wait_for(
            &format!("command {command_type} with a session_id"),
            mark,
            STEP,
            |r| match r {
                Received::Command {
                    command_type: t,
                    params,
                    ..
                } if *t == command_type => params.get("session_id").cloned(),
                _ => None,
            },
        )
        .await
    }

    /// Whether the stream the agent reads from has ended (the server closed
    /// it or it failed).
    pub(crate) fn stream_ended(&self) -> bool {
        self.task.is_finished()
    }

    /// Sends any payload (a result for a command nobody sent, a heartbeat, ...).
    pub(crate) async fn send_payload(&self, payload: grpc::agent_to_server::Payload) {
        self.send(payload).await;
    }

    async fn send(&self, payload: grpc::agent_to_server::Payload) {
        let tx = self.to_server.as_ref().expect("the agent is connected");
        within(
            "queueing a message to the backend",
            STEP,
            tx.send(grpc::AgentToServer {
                payload: Some(payload),
            }),
        )
        .await
        .expect("the agent stream is open");
    }

    /// Sends a telemetry sample (what the agent does once a second).
    pub(crate) async fn send_telemetry(&self, sample: grpc::TelemetrySample) {
        self.send(grpc::agent_to_server::Payload::Telemetry(sample))
            .await;
    }

    /// Terminal bytes from the agent to the backend (`action` 1 = data).
    pub(crate) async fn send_terminal(&self, session_id: &str, data: &[u8], action: i32) {
        self.send(grpc::agent_to_server::Payload::TerminalData(
            grpc::TerminalData {
                session_id: session_id.to_string(),
                data: data.to_vec(),
                action,
                ..Default::default()
            },
        ))
        .await;
    }

    /// Terminal bytes (`action` 1 = data) with the echo mode of the PTY the agent reports in
    /// `TerminalData.input_mode` (VEZHA-205): 0 unspecified, 1 echo, 2 no echo. Empty `data` is
    /// the mode-change frame of the design (an ordinary data frame with nothing in it).
    pub(crate) async fn send_terminal_with_mode(
        &self,
        session_id: &str,
        data: &[u8],
        input_mode: i32,
    ) {
        self.send(grpc::agent_to_server::Payload::TerminalData(
            grpc::TerminalData {
                session_id: session_id.to_string(),
                data: data.to_vec(),
                action: 1,
                input_mode,
            },
        ))
        .await;
    }

    /// VNC bytes from the agent to the backend (`action` 1 = frame).
    pub(crate) async fn send_vnc(&self, session_id: &str, data: &[u8], action: i32) {
        self.send(grpc::agent_to_server::Payload::VncData(grpc::VncData {
            session_id: session_id.to_string(),
            data: data.to_vec(),
            action,
        }))
        .await;
    }

    /// Ends the stream from the agent's side (it closes its outbound half);
    /// the backend then deregisters the agent.
    pub(crate) fn disconnect(&mut self) {
        self.to_server = None;
        self.task.abort();
    }
}

impl Drop for FakeAgent {
    fn drop(&mut self) {
        self.to_server = None;
        self.task.abort();
    }
}

/// The telemetry sample every fake agent starts with: two metrics, two services
/// (one of them the agent's own) and one container.
pub(crate) fn sample_telemetry(server_id: Uuid) -> grpc::TelemetrySample {
    grpc::TelemetrySample {
        server_id: server_id.to_string(),
        session_id: "fake-agent-session".to_string(),
        seq: 7,
        timestamp: Some(prost_types::Timestamp {
            seconds: 1_767_225_600, // 2026-01-01T00:00:00Z
            nanos: 0,
        }),
        metrics: vec![
            grpc::MetricPoint {
                metric_key: "cpu.total".to_string(),
                labels: Default::default(),
                value: 12.5,
            },
            grpc::MetricPoint {
                metric_key: "mem.used_pct".to_string(),
                labels: Default::default(),
                value: 40.0,
            },
        ],
        services: vec![
            grpc::ServiceInfo {
                name: "nginx.service".to_string(),
                display_name: "nginx".to_string(),
                status: "running".to_string(),
                enabled: true,
                description: "A high performance web server".to_string(),
                is_agent: false,
            },
            grpc::ServiceInfo {
                name: "vezha-agent.service".to_string(),
                display_name: "Vezha agent".to_string(),
                status: "running".to_string(),
                enabled: true,
                description: "Vezha monitoring agent".to_string(),
                is_agent: true,
            },
        ],
        containers: vec![grpc::ContainerInfo {
            container_id: "c0ffee0123".to_string(),
            name: "web".to_string(),
            image: "nginx:1.27".to_string(),
            state: grpc::ContainerState::Running as i32,
            status: "Up 2 hours".to_string(),
            created: 1_767_000_000,
            stack_name: "shop".to_string(),
            service_name: "web".to_string(),
            ports: vec![grpc::ContainerPort {
                private_port: 80,
                public_port: 8080,
                protocol: "tcp".to_string(),
                ip: "0.0.0.0".to_string(),
            }],
            cpu_pct: 1.5,
            memory_mib: 64.0,
            memory_limit_mib: 512.0,
            health_status: "healthy".to_string(),
            read_kib_s: 0.0,
            write_kib_s: 2.0,
        }],
        web_stats: vec![grpc::WebStatsEntry {
            server_type: "nginx".to_string(),
            vhost: "shop.example.test".to_string(),
            requests_per_min: 120,
            status_2xx: 100,
            status_3xx: 10,
            status_4xx: 8,
            status_5xx: 2,
            avg_response_time_ms: 12.5,
            bytes_sent: 4096,
            top_by_count: vec![grpc::WebTopUrl {
                path: "/".to_string(),
                count: 60,
                avg_time_ms: 5.0,
                bytes: 2048,
                status: 200,
            }],
            top_by_time: vec![grpc::WebTopUrl {
                path: "/report".to_string(),
                count: 3,
                avg_time_ms: 250.0,
                bytes: 512,
                status: 200,
            }],
        }],
        stream_web: vec![grpc::StreamWebEntry {
            server_type: "traefik".to_string(),
            container_key: "shop-proxy".to_string(),
            container_name: "proxy".to_string(),
            format: "traefik-json".to_string(),
            requests_per_min: 30,
            status_2xx: 25,
            status_3xx: 1,
            status_4xx: 3,
            status_5xx: 1,
            error_rate_pct: 13.3,
            top_offenders: vec![grpc::WebOffenderIp {
                ip: "203.0.113.9".to_string(),
                count_4xx: 3,
                count_5xx: 1,
                total: 10,
                error_rate_pct: 40.0,
                last_seen: Some(prost_types::Timestamp {
                    seconds: 1_767_225_540,
                    nanos: 0,
                }),
            }],
            offender_count: 1,
            worst_error_rate_pct: 40.0,
        }],
        process_entries: sample_process_entries(),
        ..Default::default()
    }
}

/// The secret the sample's backup process carries on its command line (VEZHA-215). A test
/// that must prove a caller never sees a command line searches the whole event for this.
pub(crate) const COMMAND_LINE_SECRET: &str = "S3CR3T-CMDLINE-VALUE";

/// The full command line of that process: arguments, one of them a credential.
pub(crate) const SECRET_COMMAND_LINE: &str =
    "/usr/local/bin/backup --password=S3CR3T-CMDLINE-VALUE --target s3://nightly";

/// The process entries of the sample (VEZHA-215): a service with a plain command line, a
/// backup job with a secret on its command line, and a kernel thread the agent could read no
/// executable of (empty `exe` and `cmdline`: the redaction falls back to the name).
fn sample_process_entries() -> Vec<grpc::ProcessEntry> {
    let entry = |pid: u32, ppid: u32, name: &str, exe: &str, cmdline: &str, user: &str| {
        grpc::ProcessEntry {
            pid,
            ppid,
            name: name.to_string(),
            exe: exe.to_string(),
            cmdline: cmdline.to_string(),
            status: "Run".to_string(),
            user: user.to_string(),
            cpu_pct: 3.5,
            rss_mib: 128.0,
            virt_mib: 512.0,
            read_bytes_sec: 0.0,
            write_bytes_sec: 1024.0,
            start_time: 1_767_000_000,
            iowait_ticks: 0,
        }
    };
    vec![
        entry(
            812,
            1,
            "nginx",
            "/usr/sbin/nginx",
            "nginx: master process /usr/sbin/nginx -g daemon on;",
            "root",
        ),
        entry(
            4242,
            812,
            "backup",
            "/usr/local/bin/backup",
            SECRET_COMMAND_LINE,
            "svc",
        ),
        entry(2, 0, "kthreadd", "", "", "root"),
    ]
}

/// Connects a fake agent for `server_id` over a fresh [`Ingress`] and waits until
/// the hub holds its first telemetry sample, so a route that reads the sample
/// sees it.
pub(crate) async fn connect_with_telemetry(
    state: &AppState,
    server_id: Uuid,
    script: AgentScript,
) -> (Ingress, FakeAgent) {
    let ingress = Ingress::start(state).await;
    let agent = FakeAgent::connect(&ingress, server_id, script).await;
    agent.send_telemetry(sample_telemetry(server_id)).await;
    within(
        "the hub to hold the first telemetry sample",
        LOADED_STEP,
        async {
            while state.agent_hub.latest_telemetry(server_id).await.is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        },
    )
    .await;
    (ingress, agent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_harness::TestApp;
    use crate::pg_test_harness::TestDb;

    /// A tiny server that binds `addr` the way tonic does (bind first, then poll the stop future)
    /// and ends at once when the bind fails.
    fn bind_then_serve(addr: SocketAddr, stop: Shutdown) -> JoinHandle<()> {
        tokio::spawn(async move {
            let Ok(listener) = tokio::net::TcpListener::bind(addr).await else {
                return;
            };
            stop.await;
            drop(listener);
        })
    }

    #[tokio::test]
    async fn a_port_held_by_a_foreign_listener_is_not_counted_as_ours() {
        // VEZHA-183: the old readiness was "a TCP connect succeeds", which a foreign listener
        // answers too (its backlog accepts the connection). The server whose bind failed must be
        // retried on another port, and the foreign port must never be returned.
        let foreign = std::net::TcpListener::bind("127.0.0.1:0").expect("a foreign listener");
        let foreign_addr = foreign.local_addr().expect("its address");
        let free = pick_free_loopback_port();
        let mut picks = vec![free, foreign_addr];
        let mut asked = 0;
        let (addr, stop, task) = start_on_port_from(
            "the test",
            || {
                asked += 1;
                picks.pop().expect("a port")
            },
            bind_then_serve,
        )
        .await;
        assert_eq!(asked, 2, "the foreign port was tried first and given up");
        assert_ne!(
            addr, foreign_addr,
            "the foreign listener was counted as ours"
        );
        assert_eq!(addr, free);
        assert!(!task.is_finished(), "our server is the one running");
        // the foreign listener still holds its port: the server did not take it over
        assert!(std::net::TcpStream::connect(foreign_addr).is_ok());
        drop(stop);
        within("the server to stop", STEP, task)
            .await
            .expect("the server task");
    }

    #[tokio::test]
    async fn a_free_port_is_returned_with_a_server_that_listens_on_it() {
        let (addr, stop, task) = start_on_free_port("the test", bind_then_serve).await;
        assert!(
            tokio::net::TcpStream::connect(addr).await.is_ok(),
            "the returned address answers"
        );
        stop.send(())
            .expect("the server is still waiting for its stop");
        within("the server to stop", STEP, task)
            .await
            .expect("the server task");
    }

    #[tokio::test]
    #[should_panic(expected = "could not bind a loopback port")]
    async fn eight_foreign_ports_in_a_row_fail_the_start_with_a_message() {
        let foreign = std::net::TcpListener::bind("127.0.0.1:0").expect("a foreign listener");
        let foreign_addr = foreign.local_addr().expect("its address");
        let _ = start_on_port_from("the test", || foreign_addr, bind_then_serve).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn servers_started_at_once_each_hold_their_own_port() {
        // VEZHA-183 QA: the start is what every parallel gRPC test goes through (8 test threads,
        // each with its own ingress). Twenty-four starts at the same moment pick their ports by
        // bind-and-release; two picks of one port, or a pick taken by a neighbour's server, must
        // end in distinct ports, each held by the server that was started on it.
        let mut starts = tokio::task::JoinSet::new();
        for _ in 0..24 {
            starts.spawn(async { start_on_free_port("the test", bind_then_serve).await });
        }
        let mut servers = Vec::new();
        while let Some(started) = starts.join_next().await {
            servers.push(started.expect("a start"));
        }
        let mut ports: Vec<u16> = servers.iter().map(|(addr, _, _)| addr.port()).collect();
        ports.sort_unstable();
        ports.dedup();
        assert_eq!(
            ports.len(),
            24,
            "two servers were given one port: {ports:?}"
        );
        for (addr, _, task) in &servers {
            assert!(!task.is_finished(), "{addr}: the server is not running");
            assert!(
                tokio::net::TcpStream::connect(addr).await.is_ok(),
                "{addr} does not answer"
            );
        }
        for (_, stop, task) in servers {
            drop(stop);
            within("the server to stop", STEP, task)
                .await
                .expect("the server task");
        }
    }

    async fn app_with_server() -> (TestApp, Uuid) {
        let db = TestDb::create().await.expect("create the test database");
        let client = crate::connect_postgres(db.url(), "fake-agent-test")
            .await
            .expect("connect");
        let owner = crate::oidc_stub::SeedUser::new("fa@vezha.test");
        owner.insert(&client).await;
        let user = owner.id;
        let cluster = Uuid::new_v4();
        let server = Uuid::new_v4();
        let license = Uuid::new_v4();
        // seen before (a legacy server in service): since VEZHA-158 a bare-id hello for a server
        // with no secret that was never seen is refused
        client
            .batch_execute(&format!(
                "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{user}', 'c', 300);
                 INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode, ip_stick_mode, last_seen_at)
                   VALUES ('{server}', '{cluster}', 's', 's.test', 'linux', '', false, 'Active', true, TIMESTAMPTZ '2000-01-01');
                 -- licensed (VEZHA-160: the hub drops the telemetry of a stream that is not Active, and an unlicensed one is not)
                 INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id)
                   VALUES ('{license}', '{user}', 'Total', '2020-01-01', 12, '2099-12-31', '{user}');
                 INSERT INTO server_license_assignments (id, server_id, license_id, activates_at)
                   VALUES (gen_random_uuid(), '{server}', '{license}', '2020-01-01');"
            ))
            .await
            .expect("seed");
        (TestApp::with_database(db).await, server)
    }

    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn the_fake_agent_registers_with_the_hub_answers_commands_and_deregisters() {
        let (app, server) = app_with_server().await;
        let ingress = Ingress::start(&app.state).await;
        assert!(!app.state.agent_hub.is_online(server).await);
        let mut agent = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
        assert_eq!(agent.server_id, server);
        assert_eq!(
            agent.welcome.admission,
            grpc::AdmissionStatus::Admitted as i32
        );
        assert_eq!(
            agent.welcome.ingest_mode,
            grpc::IngestMode::Active as i32,
            "{:?}",
            agent.welcome
        );
        within("the hub to register the agent", STEP, async {
            while !app.state.agent_hub.is_online(server).await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;

        // a command the hub sends is answered through the stream
        let result = within(
            "the command result",
            STEP,
            app.state.agent_hub.send_command(
                server,
                10,
                [("service_name".to_string(), "nginx".to_string())].into(),
            ),
        )
        .await
        .expect("the agent answers");
        assert!(result.success);
        assert_eq!(result.output, "agent output for command 10");
        assert_eq!(agent.received().len(), 1);

        // telemetry reaches the hub
        agent.send_telemetry(sample_telemetry(server)).await;
        within("telemetry", STEP, async {
            while app.state.agent_hub.latest_telemetry(server).await.is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;

        // the agent going away deregisters it
        agent.disconnect();
        within("the hub to deregister the agent", STEP, async {
            while app.state.agent_hub.is_online(server).await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn an_unknown_server_is_not_admitted() {
        let (app, _server) = app_with_server().await;
        let ingress = Ingress::start(&app.state).await;
        let channel = Channel::from_shared(format!("http://{}", ingress.addr()))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut client = tonic::client::Grpc::new(channel);
        let (tx, rx) = mpsc::channel(4);
        tx.send(hello_message(default_hello(Uuid::new_v4())))
            .await
            .unwrap();
        client.ready().await.unwrap();
        let response = client
            .streaming(
                tonic::Request::new(ReceiverStream::new(rx)),
                axum::http::uri::PathAndQuery::from_static("/vezha.v1.AgentControl/AgentStream"),
                tonic_prost::ProstCodec::<grpc::AgentToServer, grpc::ServerToAgent>::default(),
            )
            .await
            .unwrap();
        let mut inbound = response.into_inner();
        let first = within("the welcome", LOADED_STEP, inbound.message())
            .await
            .unwrap()
            .unwrap();
        let Some(grpc::server_to_agent::Payload::Welcome(welcome)) = first.payload else {
            panic!("not a welcome");
        };
        assert_ne!(welcome.admission, grpc::AdmissionStatus::Admitted as i32);
        assert!(
            welcome
                .rejection_message
                .starts_with("[0x000C0016] identity verification failed")
        );
    }
}
