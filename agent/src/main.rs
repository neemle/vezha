// VEZHA-26 E-VIEW-7: the thread guard (`disallowed-methods` in clippy.toml, `deny` in Cargo.toml) is for the
// agent the user runs. Test code starts raw threads of its own (a helper thread, a recorder, a race), and the
// binary is compiled a second time as the test harness under `cargo clippy --all-targets`: this is the one
// allowance outside src/thread_heap.rs (`thread_heap::tests` pins the list of allowances).
#![cfg_attr(test, allow(clippy::disallowed_methods))]

mod adapters;
mod clock;
mod config;
mod enrol;
mod events;
mod grpc;
mod integrity;
mod mcp;
mod metrics;
mod ports;
mod process;
#[cfg(test)]
mod qa8_tests;
mod sampling;
#[cfg(test)]
mod scan_eol_tests;
mod service;
mod terminal;
mod thread_heap;
mod tls;
mod upgrade;
#[cfg(test)]
mod vezha61b_tests;
#[cfg(test)]
mod vezha61bq_tests;
mod vnc;
mod wake_lock;
mod wire;

// On Windows, replace the System allocator with mimalloc to avoid the
// "fatal runtime error: the System allocator may not use TLS with
// destructors" abort. The Rust std Windows allocator's drop path uses
// TLS itself, so any thread_local with a Drop that allocates triggers
// a recursive-TLS check at runtime. We removed our own thread_locals
// in v1.11.24, but a tokio runtime thread_local (likely the
// per-worker context state) continues to trip the check after the
// stable Rust toolchain advanced past 1.80. mimalloc bypasses the
// std allocator path entirely.
#[cfg(windows)]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "vezha-agent", version, about = "Vezha server monitoring agent")]
struct Cli {
    /// Enable verbose (debug) logging
    #[arg(short, long, global = true)]
    verbose: bool,
    #[command(subcommand)]
    command: Commands,
}

/// How the OTP reaches the agent (VEZHA-23 item 3): not on the command line, where every local
/// user sees it in the process list. See `enrol.rs`.
#[derive(clap::Args, Debug)]
struct OtpArgs {
    /// DEPRECATED: the OTP code on the command line is visible in the process list and the shell
    /// history. Set VEZHA_OTP, or use --otp-stdin or --otp-file instead.
    #[arg(long)]
    otp: Option<String>,
    /// Read the OTP from the first line of standard input
    #[arg(long)]
    otp_stdin: bool,
    /// Read the OTP from a file (must be a regular file, mode 0600 on Unix)
    #[arg(long, value_name = "PATH")]
    otp_file: Option<String>,
}

impl OtpArgs {
    fn sources(&self) -> enrol::OtpSources<'_> {
        enrol::OtpSources {
            flag: self.otp.as_deref(),
            stdin: self.otp_stdin,
            file: self.otp_file.as_deref().map(std::path::Path::new),
            env: std::env::var(enrol::OTP_ENV).ok(),
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Join a new server to a cluster using OTP
    Join {
        /// Cluster ID
        #[arg(long)]
        cluster_id: String,
        #[command(flatten)]
        otp: OtpArgs,
        /// Enrollment service endpoint (https://host; http:// is accepted at enrolment only for
        /// localhost, or for any host with --allow-insecure-transport, and `run` then also needs
        /// that option)
        #[arg(long, default_value = "https://grpc.app.vezha.io")]
        endpoint: String,
        /// Ingress service endpoint (https://host; http:// is accepted at enrolment only for
        /// localhost, or for any host with --allow-insecure-transport, and `run` then also needs
        /// that option)
        #[arg(long, default_value = "https://grpc.app.vezha.io")]
        ingress_endpoint: String,
        /// DEVELOPMENT ONLY (alias --insecure-http): allow plain http:// endpoints to hosts other
        /// than localhost, and persist `allow_insecure_transport = true` at the top of agent.toml.
        /// `run` refuses an http:// endpoint (localhost too) unless that key is true, and then
        /// warns at every start. An agent.toml written before the key existed (no key) keeps
        /// running on http:// with a warning for one release only. The OTP, the bootstrap token
        /// and the private key, and later every message of the agent, cross the network in clear.
        #[arg(long, visible_alias = "insecure-http")]
        allow_insecure_transport: bool,
    },
    /// Reconnect an existing server using reconnect OTP
    Reconnect {
        /// Server ID
        #[arg(long)]
        server_id: String,
        #[command(flatten)]
        otp: OtpArgs,
        /// Enrollment service endpoint (https://host; http:// is accepted at enrolment only for
        /// localhost, or for any host with --allow-insecure-transport, and `run` then also needs
        /// that option)
        #[arg(long, default_value = "https://grpc.app.vezha.io")]
        endpoint: String,
        /// Ingress service endpoint (https://host; http:// is accepted at enrolment only for
        /// localhost, or for any host with --allow-insecure-transport, and `run` then also needs
        /// that option)
        #[arg(long, default_value = "https://grpc.app.vezha.io")]
        ingress_endpoint: String,
        /// DEVELOPMENT ONLY (alias --insecure-http): allow plain http:// endpoints to hosts other
        /// than localhost, and persist `allow_insecure_transport = true` at the top of agent.toml.
        /// `run` refuses an http:// endpoint (localhost too) unless that key is true, and then
        /// warns at every start. An agent.toml written before the key existed (no key) keeps
        /// running on http:// with a warning for one release only. The OTP, the bootstrap token
        /// and the private key, and later every message of the agent, cross the network in clear.
        #[arg(long, visible_alias = "insecure-http")]
        allow_insecure_transport: bool,
    },
    /// Run the agent (normal service mode)
    Run {
        /// Config file path (defaults to platform config dir)
        #[arg(long)]
        config: Option<String>,
    },
    /// Run under the Windows Service Control Manager (used by the
    /// installed service; not meant to be run by hand)
    #[command(hide = true)]
    Service,
    /// Install as system service
    Install,
    /// Uninstall system service
    Uninstall,
}

/// What `#[tokio::main]` did (a multi-thread runtime with every driver on, `main_async` run on it),
/// with one addition: the runtime gives a stopping thread's allocator heap back (see
/// `thread_heap`; VEZHA-26 E-VIEW-5).
fn main() -> Result<(), Box<dyn std::error::Error>> {
    thread_heap::multi_thread_builder()
        .build()?
        .block_on(main_async())
}

async fn main_async() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    let default_level = if cli.verbose { "vezha_agent=debug" } else { "vezha_agent=info" };
    let filter = EnvFilter::from_default_env().add_directive(default_level.parse()?);
    if matches!(cli.command, Commands::Service) {
        // A service has no console: log to a file next to the config.
        let file = open_service_log()?;
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(std::sync::Mutex::new(file))
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }

    match cli.command {
        Commands::Join {
            cluster_id,
            otp,
            endpoint,
            ingress_endpoint,
            allow_insecure_transport,
        } => {
            // Endpoints and OTP source are checked before anything goes out (VEZHA-23 items 2, 3).
            let otp = enrol::prepare(
                &endpoint,
                &ingress_endpoint,
                allow_insecure_transport,
                &otp.sources(),
                &mut std::io::stdin().lock(),
            )?;
            let otp = otp.expose();
            tracing::info!("Joining cluster {} with OTP", cluster_id);
            tracing::info!("Enrollment endpoint: {}", endpoint);
            tracing::info!("Ingress endpoint: {}", ingress_endpoint);
            let cfg = config::AgentConfig::new_for_join(&endpoint);
            let result = grpc::client::join_with_otp(&cfg, &cluster_id, otp).await?;
            tracing::info!("Joined as server_id={}", result.server_id);

            // Mint certificate
            let cert = grpc::client::mint_cert(&cfg, &result.bootstrap_token).await?;
            tls::store_credentials(&result.server_id, &cert)?;
            tracing::info!("Certificate minted and stored");

            // Save config
            let persist_insecure =
                enrol::persisted_flag(&endpoint, &ingress_endpoint, allow_insecure_transport);
            let agent_config = config::AgentConfig {
                server_id: result.server_id,
                endpoint,
                ingress_endpoint,
                // always written, true or false: only a pre-existing file lacks the key
                allow_insecure_transport: Some(persist_insecure),
                ..cfg
            };
            agent_config.save_default()?;
            tracing::info!("Config saved. Run 'vezha-agent run' to start.");
        }
        Commands::Reconnect {
            server_id,
            otp,
            endpoint,
            ingress_endpoint,
            allow_insecure_transport,
        } => {
            let otp = enrol::prepare(
                &endpoint,
                &ingress_endpoint,
                allow_insecure_transport,
                &otp.sources(),
                &mut std::io::stdin().lock(),
            )?;
            let otp = otp.expose();
            tracing::info!("Reconnecting server {}", server_id);
            let mut cfg = config::AgentConfig::new_for_join(&endpoint);
            cfg.ingress_endpoint = ingress_endpoint.clone();
            let result = grpc::client::reconnect_with_otp(&cfg, &server_id, otp).await?;

            let cert = grpc::client::mint_cert(&cfg, &result.bootstrap_token).await?;
            tls::store_credentials(&server_id, &cert)?;
            tracing::info!("New certificate minted and stored for reconnect");

            // Save config
            let persist_insecure =
                enrol::persisted_flag(&endpoint, &ingress_endpoint, allow_insecure_transport);
            let agent_config = config::AgentConfig {
                server_id,
                endpoint,
                ingress_endpoint,
                // always written, true or false: only a pre-existing file lacks the key
                allow_insecure_transport: Some(persist_insecure),
                ..cfg
            };
            agent_config.save_default()?;
            tracing::info!("Config saved. Run 'vezha-agent run' to start.");
        }
        Commands::Run { config: config_path } => {
            // Windows: the first thing after a start (before the config is even read; here and not
            // in `run_agent`, which the tests call): put back the Remote Desktop setting a previous
            // run changed for the RDP bridge and did not get to restore (a crash, a kill, an upgrade
            // restart: G1 of VEZHA-26). It reads a marker file and touches the registry only when
            // the file is there.
            #[cfg(windows)]
            vnc::restore_rdp_on_start();
            run_agent(config_path).await?;
        }
        Commands::Service => {
            // Same, for the service (the SCM then runs `run_agent` on its own thread).
            #[cfg(windows)]
            vnc::restore_rdp_on_start();
            #[cfg(target_os = "windows")]
            service::run_as_service()?;
            #[cfg(not(target_os = "windows"))]
            return Err("`service` mode is only available on Windows".into());
        }
        Commands::Install => {
            service::install()?;
        }
        Commands::Uninstall => {
            service::uninstall()?;
        }
    }

    Ok(())
}

/// Shared by `run` (foreground) and `service` (Windows SCM).
/// Returns on error, or with `Ok` after a stop signal (unix: SIGTERM, SIGINT).
async fn run_agent(config_path: Option<String>) -> Result<(), Box<dyn std::error::Error>> {
    let path = config_path.unwrap_or_else(|| {
        config::AgentConfig::config_dir()
            .join("agent.toml")
            .to_string_lossy()
            .to_string()
    });
    let cfg = config::AgentConfig::load(&path)?;
    // VEZHA-61 slice B: fail closed on a plaintext endpoint before anything else starts (no
    // socket, no background loop); with the persisted opt-in, a WARN at every start.
    start_transport_gate(&cfg)?;
    // Policy read at run time (the integrity allowlist) follows the file this process started with.
    config::AgentConfig::set_active_path(Some(std::path::PathBuf::from(&path)));
    tracing::info!("Starting agent for server_id={}", cfg.server_id);
    #[cfg(windows)]
    upgrade::cleanup_old_binary();
    // A half-downloaded `<install>.new` of an interrupted upgrade (VEZHA-225).
    upgrade::cleanup_stale_download();
    // Diff and forensic reports (and their `.json.tmp`) a crashed run left in the temp directory.
    integrity::cleanup_stale_diff_reports();
    metrics::webstats::cleanup_stale_forensic_files();
    // Windows: hold ES_SYSTEM_REQUIRED for the agent's lifetime so idle
    // sleep does not drop the monitoring stream (no-op elsewhere).
    wake_lock::set_baseline(cfg.prevent_sleep);
    // Background loops that run independently of the gRPC stream.
    // Each one logs and swallows its own failures — they must not
    // panic the agent.
    //
    // * integrity_scheduler: 4h directory-integrity snapshots.
    // * web_discovery: capability advertisement for the Web Stats
    //   and Stream Web sub-nav. Always-on so the UI links appear
    //   even when no viewer has ever clicked them (otherwise the
    //   on-demand collectors never get a chance to start).
    integrity::spawn_scheduler();
    // TASK-038-G — when the agent receives SIGTERM (systemd
    // stop) or SIGINT (Ctrl-C in foreground), tell the
    // integrity scheduler to exit instead of letting it die
    // mid-sleep when the process is force-killed. The
    // scheduler polls the flag every 2 s, so worst-case
    // shutdown lag is 2 s on top of whatever cycle is in
    // flight.
    //
    // VEZHA-61 integration (TL review of slices B and F, finding 2): on unix the same signal also
    // ENDS the agent. Before, the handler replaced the default action of SIGTERM and nothing ended
    // `run_agent_loop`, so `systemctl stop`, a reboot and `docker stop` waited for the stop
    // timeout and ended in SIGKILL. The signal task cancels `stop`, which `run_agent` selects on
    // below. Windows keeps what it had: the console Ctrl+C / ctrl_close only asks the integrity
    // scheduler to stop, and the service control manager ends the service through its own path.
    let stop = tokio_util::sync::CancellationToken::new();
    #[cfg(unix)]
    let stop_on_signal = stop.clone();
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut term = match tokio::signal::unix::signal(
                tokio::signal::unix::SignalKind::terminate(),
            ) {
                Ok(s) => s,
                Err(_) => return,
            };
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        integrity::request_shutdown();
        #[cfg(unix)]
        {
            stop_on_signal.cancel();
            // Bounded grace on a thread of its own: the normal return below ends the process; if
            // it has not within 5 s (a blocking task that keeps the runtime from dropping), leave
            // anyway. A stop is not a failure: exit 0, so that `Restart=on-failure` units do not
            // restart it. (A thread, not a task: the runtime drops its tasks first.)
            let _ = thread_heap::spawn_named("stop-watchdog", || {
                std::thread::sleep(std::time::Duration::from_secs(5));
                std::process::exit(0);
            });
        }
    });
    metrics::streamweb::spawn_discovery_loop();
    tokio::select! {
        result = grpc::stream::run_agent_loop(cfg) => {
            result?;
        }
        _ = stop.cancelled() => {
            // The loop's future is dropped: the stream, the terminal sessions (`PtySession::drop`
            // kills each shell) and the VNC sessions are torn down exactly as when the stream
            // drops on an error, so the sessions are closed by the existing, tested teardown.
            tracing::info!("Stop signal received: sessions closed, exiting");
        }
    }
    Ok(())
}

/// The start-up transport gate of `run` / `service` (see `enrol::gate_run_transport`): an error
/// stops the start with a non-zero exit before any connection or background loop.
fn start_transport_gate(cfg: &config::AgentConfig) -> Result<(), Box<dyn std::error::Error>> {
    enrol::gate_run_transport(
        &cfg.endpoint,
        &cfg.ingress_endpoint,
        cfg.allow_insecure_transport,
    )?;
    Ok(())
}

/// Open (append) `agent.log` in the data dir, rotating it once past 5 MiB.
fn open_service_log() -> std::io::Result<std::fs::File> {
    let dir = config::AgentConfig::data_dir();
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("agent.log");
    if std::fs::metadata(&path).map(|m| m.len() > 5 * 1024 * 1024).unwrap_or(false) {
        let _ = std::fs::rename(&path, dir.join("agent.log.old"));
    }
    std::fs::OpenOptions::new().create(true).append(true).open(path)
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        let mut v = vec!["vezha-agent"];
        v.extend_from_slice(args);
        Cli::try_parse_from(v)
    }

    /// VEZHA-23 item 3 on the real CLI: `--otp` is optional now (the code can come from the
    /// environment, stdin or a file), the old form still parses, and `--insecure-http` is off by
    /// default. Planted failure: make `otp` required again (the first case no longer parses).
    #[test]
    fn join_and_reconnect_parse_every_otp_source_and_the_insecure_flag_is_off_by_default() {
        for cmd in [
            ["join", "--cluster-id", "c1"],
            ["reconnect", "--server-id", "s1"],
        ] {
            // no OTP flag at all (VEZHA_OTP)
            let cli = parse(&cmd).unwrap();
            match cli.command {
                Commands::Join {
                    otp,
                    allow_insecure_transport,
                    endpoint,
                    ..
                }
                | Commands::Reconnect {
                    otp,
                    allow_insecure_transport,
                    endpoint,
                    ..
                } => {
                    assert!(otp.otp.is_none() && !otp.otp_stdin && otp.otp_file.is_none());
                    assert!(!allow_insecure_transport);
                    assert!(
                        endpoint.starts_with("https://"),
                        "the default endpoint is https"
                    );
                }
                _ => panic!("wrong command"),
            }
            // the deprecated flag still parses
            let mut with_flag = cmd.to_vec();
            with_flag.extend(["--otp", "123456"]);
            assert!(parse(&with_flag).is_ok());
            let mut with_stdin = cmd.to_vec();
            with_stdin.push("--otp-stdin");
            assert!(parse(&with_stdin).is_ok());
            let mut with_file = cmd.to_vec();
            with_file.extend(["--otp-file", "/run/secrets/otp"]);
            assert!(parse(&with_file).is_ok());
            let mut insecure = cmd.to_vec();
            insecure.extend(["--insecure-http", "--endpoint", "http://dev.example"]);
            match parse(&insecure).unwrap().command {
                Commands::Join {
                    allow_insecure_transport,
                    ..
                }
                | Commands::Reconnect {
                    allow_insecure_transport,
                    ..
                } => {
                    assert!(allow_insecure_transport)
                }
                _ => panic!("wrong command"),
            }
        }
    }

    /// The sources handed to `enrol` mirror the arguments.
    #[test]
    fn the_otp_arguments_become_the_enrol_sources() {
        let Commands::Join { otp, .. } = parse(&[
            "join",
            "--cluster-id",
            "c1",
            "--otp-file",
            "/x/otp",
            "--otp-stdin",
            "--otp",
            "1",
        ])
        .unwrap()
        .command
        else {
            panic!()
        };
        let s = otp.sources();
        assert_eq!(s.flag, Some("1"));
        assert!(s.stdin);
        assert_eq!(s.file, Some(std::path::Path::new("/x/otp")));
    }
}
