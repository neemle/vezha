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
//! it (`AgentHub::deregister`), the same as a real agent going away.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;
use uuid::Uuid;

use crate::AppState;
use crate::proto::v1 as grpc;
use crate::socket_harness::{STEP, within};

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
}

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
}

impl Ingress {
    /// Starts `grpc_modes::run_ingress_server` over the hub and business
    /// database of `state`. The port is picked by binding and releasing a
    /// loopback listener (the server takes an address, not a listener), so the
    /// start is retried on a bind failure.
    pub(crate) async fn start(state: &AppState) -> Ingress {
        let pool = state
            .business_db
            .clone()
            .expect("the ingress server needs the business database");
        let runtime = Arc::new(crate::grpc_modes::GrpcRuntimeState::new(
            pool,
            state.agent_hub.clone(),
            None,
            None,
            None,
        ));
        for attempt in 1..=8 {
            let port = std::net::TcpListener::bind("127.0.0.1:0")
                .expect("a free loopback port")
                .local_addr()
                .expect("its address")
                .port();
            let addr: SocketAddr = ([127, 0, 0, 1], port).into();
            let (tx, rx) = oneshot::channel::<()>();
            let runtime = runtime.clone();
            let task = tokio::spawn(async move {
                let _ = crate::grpc_modes::run_ingress_server(addr, runtime, async move {
                    let _ = rx.await;
                })
                .await;
            });
            // Ready when a TCP connect succeeds; a task that has already ended
            // lost the port race.
            let ready = within("the ingress server to listen", STEP, async {
                loop {
                    if task.is_finished() {
                        return false;
                    }
                    if tokio::net::TcpStream::connect(addr).await.is_ok() {
                        return true;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await;
            if ready {
                return Ingress {
                    addr,
                    shutdown: Some(tx),
                    task,
                };
            }
            assert!(
                attempt < 8,
                "the ingress server could not bind a loopback port"
            );
        }
        unreachable!("the loop returns or asserts");
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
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
}

fn hello(server_id: Uuid) -> grpc::AgentToServer {
    grpc::AgentToServer {
        payload: Some(grpc::agent_to_server::Payload::Hello(grpc::Hello {
            server_id: server_id.to_string(),
            agent_version: "0.0.0-fake".to_string(),
            hostname: "fake-agent".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            session_id: "fake-agent-session".to_string(),
            ..Default::default()
        })),
    }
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
        let channel = within(
            "the gRPC connect",
            STEP,
            Channel::from_shared(format!("http://{}", ingress.addr()))
                .expect("a channel uri")
                .connect(),
        )
        .await
        .expect("connect to the ingress server");
        let mut grpc_client = tonic::client::Grpc::new(channel);
        let (to_server, outbound) = mpsc::channel::<grpc::AgentToServer>(256);
        to_server
            .send(hello(server_id))
            .await
            .expect("queue the hello");
        within("the gRPC client to be ready", STEP, grpc_client.ready())
            .await
            .expect("the gRPC client is ready");
        let response = within(
            "the agent stream to open",
            STEP,
            grpc_client.streaming(
                tonic::Request::new(ReceiverStream::new(outbound)),
                axum::http::uri::PathAndQuery::from_static("/vezha.v1.AgentControl/AgentStream"),
                tonic::codec::ProstCodec::<grpc::AgentToServer, grpc::ServerToAgent>::default(),
            ),
        )
        .await
        .expect("open the agent stream");
        let mut inbound = response.into_inner();
        let first = within("the welcome", STEP, inbound.message())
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
        let task = tokio::spawn(async move {
            while let Ok(Some(message)) = inbound.message().await {
                let Some(payload) = message.payload else {
                    continue;
                };
                let received = match payload {
                    grpc::server_to_agent::Payload::Command(c) => {
                        if let Some(answer) = answer_for(script, &c) {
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
        }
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
        ..Default::default()
    }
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
    within("the hub to hold the first telemetry sample", STEP, async {
        while state.agent_hub.latest_telemetry(server_id).await.is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    (ingress, agent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_harness::TestApp;
    use crate::pg_test_harness::TestDb;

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
        client
            .batch_execute(&format!(
                "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{user}', 'c', 300);
                 INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode, ip_stick_mode)
                   VALUES ('{server}', '{cluster}', 's', 's.test', 'linux', '', false, 'Active', true);"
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
        tx.send(hello(Uuid::new_v4())).await.unwrap();
        client.ready().await.unwrap();
        let response = client
            .streaming(
                tonic::Request::new(ReceiverStream::new(rx)),
                axum::http::uri::PathAndQuery::from_static("/vezha.v1.AgentControl/AgentStream"),
                tonic::codec::ProstCodec::<grpc::AgentToServer, grpc::ServerToAgent>::default(),
            )
            .await
            .unwrap();
        let mut inbound = response.into_inner();
        let first = within("the welcome", STEP, inbound.message())
            .await
            .unwrap()
            .unwrap();
        let Some(grpc::server_to_agent::Payload::Welcome(welcome)) = first.payload else {
            panic!("not a welcome");
        };
        assert_ne!(welcome.admission, grpc::AdmissionStatus::Admitted as i32);
        assert_eq!(welcome.rejection_message, "Server not found");
    }
}
