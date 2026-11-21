mod clock;
mod config;
mod grpc;
mod integrity;
mod metrics;
mod events;
mod process;
mod service;
mod vnc;
mod terminal;
mod tls;
mod upgrade;
mod wake_lock;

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

#[derive(Subcommand)]
enum Commands {
    /// Join a new server to a cluster using OTP
    Join {
        /// Cluster ID
        #[arg(long)]
        cluster_id: String,
        /// OTP code
        #[arg(long)]
        otp: String,
        /// Enrollment service endpoint (protocol://host)
        #[arg(long, default_value = "https://grpc.app.vezha.io")]
        endpoint: String,
        /// Ingress service endpoint (protocol://host)
        #[arg(long, default_value = "https://grpc.app.vezha.io")]
        ingress_endpoint: String,
    },
    /// Reconnect an existing server using reconnect OTP
    Reconnect {
        /// Server ID
        #[arg(long)]
        server_id: String,
        /// Reconnect OTP code
        #[arg(long)]
        otp: String,
        /// Enrollment service endpoint (protocol://host)
        #[arg(long, default_value = "https://grpc.app.vezha.io")]
        endpoint: String,
        /// Ingress service endpoint (protocol://host)
        #[arg(long, default_value = "https://grpc.app.vezha.io")]
        ingress_endpoint: String,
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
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
        Commands::Join { cluster_id, otp, endpoint, ingress_endpoint } => {
            tracing::info!("Joining cluster {} with OTP", cluster_id);
            tracing::info!("Enrollment endpoint: {}", endpoint);
            tracing::info!("Ingress endpoint: {}", ingress_endpoint);
            let cfg = config::AgentConfig::new_for_join(&endpoint);
            let result = grpc::client::join_with_otp(&cfg, &cluster_id, &otp).await?;
            tracing::info!("Joined as server_id={}", result.server_id);

            // Mint certificate
            let cert = grpc::client::mint_cert(&cfg, &result.bootstrap_token).await?;
            tls::store_credentials(&result.server_id, &cert)?;
            tracing::info!("Certificate minted and stored");

            // Save config
            let agent_config = config::AgentConfig {
                server_id: result.server_id,
                endpoint,
                ingress_endpoint,
                ..cfg
            };
            agent_config.save_default()?;
            tracing::info!("Config saved. Run 'vezha-agent run' to start.");
        }
        Commands::Reconnect { server_id, otp, endpoint, ingress_endpoint } => {
            tracing::info!("Reconnecting server {}", server_id);
            let mut cfg = config::AgentConfig::new_for_join(&endpoint);
            cfg.ingress_endpoint = ingress_endpoint.clone();
            let result = grpc::client::reconnect_with_otp(&cfg, &server_id, &otp).await?;

            let cert = grpc::client::mint_cert(&cfg, &result.bootstrap_token).await?;
            tls::store_credentials(&server_id, &cert)?;
            tracing::info!("New certificate minted and stored for reconnect");

            // Save config
            let agent_config = config::AgentConfig {
                server_id,
                endpoint,
                ingress_endpoint,
                ..cfg
            };
            agent_config.save_default()?;
            tracing::info!("Config saved. Run 'vezha-agent run' to start.");
        }
        Commands::Run { config: config_path } => {
            run_agent(config_path).await?;
        }
        Commands::Service => {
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
/// Only returns on error.
async fn run_agent(config_path: Option<String>) -> Result<(), Box<dyn std::error::Error>> {
    let path = config_path.unwrap_or_else(|| {
        config::AgentConfig::config_dir()
            .join("agent.toml")
            .to_string_lossy()
            .to_string()
    });
    let cfg = config::AgentConfig::load(&path)?;
    tracing::info!("Starting agent for server_id={}", cfg.server_id);
    #[cfg(windows)]
    upgrade::cleanup_old_binary();
    // A half-downloaded `<install>.new` of an interrupted upgrade (VEZHA-225).
    upgrade::cleanup_stale_download();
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
    tokio::spawn(async {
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
    });
    metrics::streamweb::spawn_discovery_loop();
    grpc::stream::run_agent_loop(cfg).await?;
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
