//! Headless mock agent for E2E tests.
//!
//! Drives the real backend through the same enrollment + streaming
//! flow a production agent uses, so the SPA sees a populated cluster
//! it can navigate. Synthesises CPU / memory / disk metrics in
//! recognisable patterns so Playwright assertions can pin against
//! deterministic data.
//!
//! Usage:
//!
//!   mock-agent \
//!     --endpoint https://grpc.app.vezha.io \
//!     --cluster-id <uuid> \
//!     --otp <6-digit code> \
//!     --hostname mock-1
//!
//! Stays running until killed; use `--duration-secs N` for a
//! self-terminating run.
//!
//! `--rdp-sim` (VEZHA-26 R3) makes it a simulated Windows agent that serves the RDP bridge's
//! in-band protocol to the browser viewer (login, frames, resize, audio, errors); `--rdp-legacy`
//! makes it an old Windows agent (raw 0xFF JPEG frames, `rdp_login` ignored). See `rdp_inband.rs`
//! for the protocol and the scenarios, `rdp_sim.rs` for the driver and the standard-input
//! commands, and `tests/e2e/README.md` for how the Playwright specs use them.

// VEZHA-253: tonic's generated client builds `Status::unknown(format!(..))` itself (4 sites): generated
// code, not ours, and not an answer of the backend; the guard of `clippy.toml` is for the backend.
#[allow(clippy::disallowed_methods)]
// the contract carries messages the mock never builds (the MCP file requests of VEZHA-25 wave A)
#[allow(dead_code)]
mod proto {
    tonic::include_proto!("vezha.v1");
}

mod frame_cadence;
mod rdp_inband;
mod rdp_sim;

use anyhow::{Context, Result, anyhow};
use clap::Parser;
use proto::{
    AgentToServer, Hello, JoinWithOtpRequest, MetricPoint, MintCertRequest,
    ReconnectWithOtpRequest, TelemetrySample, agent_to_server,
};
use std::collections::HashMap;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;

use crate::proto::agent_control_client::AgentControlClient;
use crate::proto::enrollment_client::EnrollmentClient;

#[derive(Parser, Debug)]
#[command(name = "mock-agent", about = "Headless agent simulator for E2E tests")]
struct Cli {
    /// Backend gRPC endpoint, e.g. `https://grpc.app.vezha.io`
    #[arg(long)]
    endpoint: String,
    /// Cluster ID (UUID) the test fixture created
    #[arg(long, required_unless_present = "server_id")]
    cluster_id: Option<String>,
    /// OTP — required for join. Either join-OTP or reconnect-OTP
    /// depending on whether `--server-id` was passed.
    #[arg(long)]
    otp: String,
    /// If set, do ReconnectWithOtp instead of JoinWithOtp.
    #[arg(long)]
    server_id: Option<String>,
    /// Hostname to advertise. Default: mock-{rand-4-hex}.
    #[arg(long)]
    hostname: Option<String>,
    /// Telemetry pattern. `sin` is a sin-wave CPU + ramp memory.
    /// `flat` keeps everything at fixed values.
    #[arg(long, default_value = "sin")]
    pattern: String,
    /// Self-terminate after N seconds. 0 = run forever (default).
    #[arg(long, default_value_t = 0)]
    duration_secs: u64,
    /// Endpoint of the agent stream when it is not the enrollment endpoint (the backend's
    /// `business-api` mode serves the stream, `enrollment` mode the join). Default: `--endpoint`.
    #[arg(long)]
    stream_endpoint: Option<String>,
    /// Report one host process whose full command line is this text (for checks of what a
    /// caller of the live-telemetry stream is shown: VEZHA-215). Its executable is the first
    /// word. Default: no process entries.
    #[arg(long)]
    process_cmdline: Option<String>,
    /// Operating system to report (Hello and join). Default `linux`; `--rdp-sim` makes it
    /// `Windows 11 Pro`, which is what turns the viewer's Windows mode on (`os` contains "win").
    #[arg(long)]
    os: Option<String>,
    /// Agent version to report. Default `mock-1.0`.
    #[arg(long)]
    agent_version: Option<String>,
    /// Report a graphical session (`Hello.has_gui`): the UI hides Remote desktop without it.
    /// `--rdp-sim` implies it.
    #[arg(long)]
    has_gui: bool,
    /// Serve the Windows RDP bridge's in-band protocol over the VNC tunnel (see `rdp_inband.rs`).
    #[arg(long)]
    rdp_sim: bool,
    /// With `--rdp-sim`: act as an agent from before the bridge: raw JPEG frames (first byte
    /// 0xFF), `rdp_login` ignored, no status messages.
    #[arg(long)]
    rdp_legacy: bool,
    /// Play the bridge agent of a USER session (VEZHA-26 E-VIEW): raw capture frames until the
    /// login, and a hello that says `capture: legacy`. Without it `--rdp-sim` is the service
    /// (session 0): silent until the login, hello says `capture: none`.
    #[arg(long)]
    rdp_interactive: bool,
    /// With `--rdp-sim` / `--rdp-interactive`: a bridge agent from before the hello, which never
    /// answers the viewer's capability probe (every deployed build up to this slice).
    #[arg(long)]
    rdp_no_hello: bool,
    /// With `--rdp-interactive`: the capture frames are black (a locked console).
    #[arg(long)]
    rdp_black: bool,
    /// With `--rdp-interactive`: an agent from before VEZHA-26 E-VIEW-2 (QA F3): once a sign-in has
    /// stopped the capture loop it never comes back, however the bridge ended. The default plays
    /// the current agent, whose capture loop restarts when the bridge ends.
    #[arg(long)]
    rdp_no_resume: bool,
    /// With `--rdp-interactive`: the desktop never changes, so the capture loop sends its first
    /// frame and then only the keep-frame every 5 s, as the real loop does on a still screen
    /// (VEZHA-26 E-VIEW-3, QA F-QA-4). The default sends a frame every 500 ms for ever, which can
    /// not tell a viewer with the right 15 s stall deadline from one whose deadline is too short.
    #[arg(long)]
    static_desktop: bool,
    /// With `--rdp-sim`: append what the viewer sent to this file, one JSON object per line.
    #[arg(long)]
    rdp_log: Option<std::path::PathBuf>,
}

impl Cli {
    fn sim_on(&self) -> bool {
        self.rdp_sim || self.rdp_legacy || self.rdp_interactive
    }

    fn sim_options(&self) -> rdp_sim::SimOptions {
        rdp_sim::SimOptions {
            legacy: self.rdp_legacy,
            interactive: self.rdp_interactive,
            no_hello: self.rdp_no_hello,
            black: self.rdp_black,
            no_resume: self.rdp_no_resume,
            static_desktop: self.static_desktop,
        }
    }

    fn os_name(&self) -> String {
        match (&self.os, self.sim_on()) {
            (Some(os), _) => os.clone(),
            (None, true) => "Windows 11 Pro".to_owned(),
            (None, false) => "linux".to_owned(),
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let mut cli = Cli::parse();
    // one name for the join and the Hello (it used to be drawn twice)
    cli.hostname
        .get_or_insert_with(|| format!("mock-{}", random_hex(2)));

    // Phase 1 — enrollment.
    let mint = enrol_or_reconnect(&cli).await?;
    tracing::info!(server_id = %mint.server_id, "enrolment ok");
    // machine-readable, for the E2E fixture (`tests/e2e/fixtures/mock-agent.ts`)
    println!("MOCK_AGENT_SERVER_ID {}", mint.server_id);

    // Phase 2 — agent stream.
    run_stream(&cli, &mint).await
}

struct EnrolResult {
    server_id: String,
    /// Hex-encoded 32-byte secret returned by the backend at
    /// mint_cert. Required for `Hello.identity_hmac_hex` from
    /// v1.11.28+; old backends return an empty string.
    identity_secret_hex: String,
}

async fn enrol_or_reconnect(cli: &Cli) -> Result<EnrolResult> {
    let channel = Channel::from_shared(cli.endpoint.clone())?
        .connect_timeout(Duration::from_secs(10))
        .connect()
        .await
        .context("connect enrollment")?;
    let mut enrol = EnrollmentClient::new(channel.clone());

    let (bootstrap_token, joined_server_id) = if let Some(server_id) = &cli.server_id {
        let resp = enrol
            .reconnect_with_otp(ReconnectWithOtpRequest {
                server_id: server_id.clone(),
                reconnect_otp: cli.otp.clone(),
            })
            .await
            .context("reconnect_with_otp")?
            .into_inner();
        (resp.bootstrap_token, server_id.clone())
    } else {
        let cluster_id = cli
            .cluster_id
            .as_ref()
            .ok_or_else(|| anyhow!("--cluster-id required for join flow"))?;
        let hostname = cli
            .hostname
            .clone()
            .unwrap_or_else(|| format!("mock-{}", random_hex(2)));
        let resp = enrol
            .join_with_otp(JoinWithOtpRequest {
                otp: cli.otp.clone(),
                cluster_id: cluster_id.clone(),
                hostname,
                os: cli.os_name(),
                os_version: "mock".into(),
                arch: "x86_64".into(),
            })
            .await
            .context("join_with_otp")?
            .into_inner();
        // join_with_otp returns the server_id alongside the bootstrap token (reconnect does
        // not, but the caller already had it): the stream's Hello needs it (VEZHA-26 R3; it
        // used to be dropped here and the Hello went out with an empty one).
        (resp.bootstrap_token, resp.server_id)
    };

    let mut enrol = EnrollmentClient::new(channel);
    let mint_resp = enrol
        .mint_cert(MintCertRequest {
            bootstrap_token,
            ..Default::default()
        })
        .await
        .context("mint_cert")?
        .into_inner();

    Ok(EnrolResult {
        server_id: joined_server_id,
        identity_secret_hex: mint_resp.identity_secret_hex,
    })
}

async fn run_stream(cli: &Cli, mint: &EnrolResult) -> Result<()> {
    let channel = Channel::from_shared(
        cli.stream_endpoint
            .clone()
            .unwrap_or_else(|| cli.endpoint.clone()),
    )?
    .connect_timeout(Duration::from_secs(10))
    .connect()
    .await
    .context("connect ingress")?;
    let mut client = AgentControlClient::new(channel);

    let (tx, rx) = mpsc::channel::<AgentToServer>(64);
    let request_stream = ReceiverStream::new(rx);

    let session_id = uuid::Uuid::new_v4().to_string();
    let server_id = mint.server_id.clone();

    // Identity HMAC (TASK-039-A residual). Empty fields when no
    // secret is available — backend admits as legacy.
    let (identity_hmac_hex, identity_nonce_hex, identity_timestamp) =
        sign_identity(&server_id, &session_id, &mint.identity_secret_hex);

    let hello = Hello {
        server_id: server_id.clone(),
        agent_version: cli
            .agent_version
            .clone()
            .unwrap_or_else(|| "mock-1.0".into()),
        hostname: cli
            .hostname
            .clone()
            .unwrap_or_else(|| format!("mock-{}", random_hex(2))),
        os: cli.os_name(),
        os_version: "mock".into(),
        arch: "x86_64".into(),
        proxy_in_use: false,
        proxy_type: String::new(),
        agent_public_ip: String::new(),
        local_ips: vec!["10.0.0.1".into()],
        session_id: session_id.clone(),
        has_gui: cli.has_gui || cli.sim_on(),
        identity_hmac_hex,
        identity_nonce_hex,
        identity_timestamp,
        // the mock advertises no optional feature (Hello.capabilities, contract 1.1.0)
        capabilities: Vec::new(),
    };
    tx.send(AgentToServer {
        payload: Some(agent_to_server::Payload::Hello(hello)),
    })
    .await?;

    let mut response = client.agent_stream(request_stream).await?.into_inner();
    let welcome = response.message().await?;
    tracing::info!(?welcome, "welcome received");

    println!("MOCK_AGENT_READY");

    // Without `--rdp-sim` server-bound messages are dropped on the floor — the mock just
    // produces telemetry, doesn't react to commands. With it, the VNC tunnel messages are
    // served by the Windows RDP bridge simulator (`rdp_sim.rs`) and the standard input is the
    // test's remote control of the live session.
    if cli.sim_on() {
        let sim = rdp_sim::Sim::new(cli.sim_options(), tx.clone(), cli.rdp_log.as_deref())
            .context("open --rdp-log")?;
        let on_stdin = sim.clone();
        tokio::spawn(async move {
            use tokio::io::{AsyncBufReadExt, BufReader};
            let mut lines = BufReader::new(tokio::io::stdin()).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                on_stdin.command_all(&line);
            }
        });
        tokio::spawn(async move {
            while let Ok(Some(msg)) = response.message().await {
                sim.on_server_message(msg).await;
            }
        });
    } else {
        tokio::spawn(async move {
            while let Ok(Some(_msg)) = response.message().await {
                // ignore
            }
        });
    }

    let mut tick: u64 = 0;
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    let stop = if cli.duration_secs > 0 {
        Some(tokio::time::Instant::now() + Duration::from_secs(cli.duration_secs))
    } else {
        None
    };
    loop {
        interval.tick().await;
        if let Some(deadline) = stop {
            if tokio::time::Instant::now() >= deadline {
                break;
            }
        }
        let mut sample = synth_sample(&cli.pattern, tick);
        if let Some(cmdline) = &cli.process_cmdline {
            sample.process_entries = vec![process_entry(cmdline)];
        }
        if tx
            .send(AgentToServer {
                payload: Some(agent_to_server::Payload::Telemetry(sample)),
            })
            .await
            .is_err()
        {
            tracing::warn!("backend stream closed");
            break;
        }
        tick += 1;
    }
    Ok(())
}

fn synth_sample(pattern: &str, tick: u64) -> TelemetrySample {
    let cpu = match pattern {
        "flat" => 25.0,
        _ => 50.0 + 25.0 * (tick as f64 * 0.1).sin(),
    };
    let used_mib = match pattern {
        "flat" => 4096.0,
        _ => 4096.0 + (tick as f64 * 8.0).min(4096.0),
    };
    TelemetrySample {
        seq: tick,
        timestamp: Some(prost_types::Timestamp {
            seconds: unix_now(),
            nanos: 0,
        }),
        metrics: vec![
            point("cpu.total_pct", &[], cpu),
            point("mem.ram_used_mib", &[], used_mib),
            point("mem.ram_total_mib", &[], 16384.0),
            point("fs.free_pct", &[("mount", "/")], 78.5),
        ],
        ..Default::default()
    }
}

/// A process entry with this command line; the executable is its first word.
fn process_entry(cmdline: &str) -> proto::ProcessEntry {
    let exe = cmdline.split_whitespace().next().unwrap_or_default();
    proto::ProcessEntry {
        pid: 4242,
        ppid: 1,
        name: exe.rsplit('/').next().unwrap_or(exe).to_string(),
        exe: exe.to_string(),
        cmdline: cmdline.to_string(),
        status: "Run".into(),
        user: "svc".into(),
        cpu_pct: 1.0,
        rss_mib: 64.0,
        virt_mib: 128.0,
        ..Default::default()
    }
}

fn point(key: &str, labels: &[(&str, &str)], value: f64) -> MetricPoint {
    let mut m = HashMap::new();
    for (k, v) in labels {
        m.insert((*k).to_string(), (*v).to_string());
    }
    MetricPoint {
        metric_key: key.to_string(),
        labels: m,
        value,
    }
}

fn sign_identity(server_id: &str, session_id: &str, secret_hex: &str) -> (String, String, i64) {
    if secret_hex.is_empty() {
        return (String::new(), String::new(), 0);
    }
    let Some(secret) = hex::decode(secret_hex).ok() else {
        return (String::new(), String::new(), 0);
    };
    let timestamp = unix_now();
    let nonce_hex = random_hex(16);
    let payload = format!("identity_v1|{server_id}|{session_id}|{nonce_hex}|{timestamp}");
    use hmac::{Hmac, Mac};
    let mut mac = match Hmac::<sha2::Sha256>::new_from_slice(&secret) {
        Ok(m) => m,
        Err(_) => return (String::new(), nonce_hex, timestamp),
    };
    mac.update(payload.as_bytes());
    let hmac_hex = hex::encode(mac.finalize().into_bytes());
    (hmac_hex, nonce_hex, timestamp)
}

/// Seconds since the Unix epoch (what `Utc::now().timestamp()` returned).
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_hex(n_bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; n_bytes];
    rand::rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    fn parse(extra: &[&str]) -> Cli {
        let mut args = vec![
            "mock-agent",
            "--endpoint",
            "http://localhost:1",
            "--otp",
            "x",
            "--cluster-id",
            "c",
        ];
        args.extend_from_slice(extra);
        Cli::try_parse_from(args).expect("the arguments parse")
    }

    #[test]
    fn static_desktop_reaches_the_simulator_and_is_off_by_default() {
        assert!(
            parse(&["--rdp-interactive", "--static-desktop"])
                .sim_options()
                .static_desktop
        );
        assert!(!parse(&["--rdp-interactive"]).sim_options().static_desktop);
    }

    #[test]
    fn the_other_simulator_flags_still_reach_the_options() {
        let o = parse(&["--rdp-interactive", "--rdp-no-resume", "--rdp-black"]).sim_options();
        assert!(o.interactive && o.no_resume && o.black && !o.static_desktop);
    }
}
