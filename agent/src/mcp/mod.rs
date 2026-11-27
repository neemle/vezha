//! MCP read-only file access, agent side (VEZHA-25 wave A).
//!
//! Slice A1 built the scaffolding (the command entry point, the configuration gate and the capability
//! the agent advertises); slice A2 (this file and its siblings) is the READ ENGINE behind it:
//!
//! * [`fs`] (Linux): `FS_STAT`, `FS_LIST`, `FS_READ` as pure functions of a [`fs::Policy`] and a decoded
//!   request, the sandbox of the feature (see its module comment for the algorithm);
//! * [`deny`]: the deny-list of paths, names and content a client never reads;
//! * `sys` (Linux): every system call, `openat2` first;
//! * [`runner`]: where a command runs: off the message loop, a per-agent concurrency cap, a token
//!   bucket and the 20 s deadline (`mcp_fs_busy`, `mcp_fs_timeout`);
//! * [`live`]: `agent.toml` is re-read when it changes and can only NARROW what the agent started with.
//!
//! The rule of the whole module: DEFAULT DENY. Every command of the family is answered, never left
//! silent (a silent agent makes the backend wait its 30 s command budget), and while the feature is
//! not active (`[mcp_fs] enabled = true` and at least one valid root, see [`config::McpFsConfig`]) the
//! answer is the stable `mcp_fs_disabled`, whatever the cloud sends. Wave A is Linux only (architect D4,
//! TL review F4): on any other OS (Windows, macOS, the BSDs) an ENABLED agent answers
//! `mcp_fs_unsupported_platform` to the three file commands and its probe says
//! `platform_supported = false`; it never advertises the capability.
//!
//! Every answer follows the contract's error model: `CommandResult.success` and `.error`
//! (`mcp_fs_<code>`) are authoritative, the typed response (base64 in `output`) carries the same code
//! and a stable `detail` of the form `reason=<code>`, never a path.

use base64::Engine as _;
use prost::Message as _;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::grpc::proto::{
    Command, CommandResult, CommandType, FsErrorCode, FsListRequest, FsListResponse, FsReadRequest,
    FsReadResponse, FsStatRequest, FsStatResponse, McpProbeRequest, McpProbeResponse,
};

pub mod config;
pub mod deny;
#[cfg(target_os = "linux")]
pub mod fs;
pub mod live;
pub mod runner;
#[cfg(target_os = "linux")]
mod sys;

pub use config::{Gate, McpFsConfig};

/// The capability the agent puts in `Hello.capabilities` while the file commands answer with content.
pub const CAPABILITY_FS_V1: &str = "mcp_fs_v1";

/// The stable `CommandResult.error` of a command refused because the feature is off.
pub const ERROR_DISABLED: &str = "mcp_fs_disabled";

/// The longest answer text the contract allows (inside the gRPC cap and the NATS default payload).
const MAX_ANSWER_TEXT: usize = 400_000;

/// The capability list of a `Hello`: `["mcp_fs_v1"]` only while the feature is active, else empty
/// (an agent with no `[mcp_fs]` table sends exactly what a release before contract 1.1.0 sent).
pub fn capabilities(cfg: &McpFsConfig) -> Vec<String> {
    capabilities_on(cfg, config::OS)
}

/// [`capabilities`] on the given operating system (pure, for the tests of every platform).
pub fn capabilities_on(cfg: &McpFsConfig, os: &str) -> Vec<String> {
    if cfg.gate_on(os) == Gate::Active {
        vec![CAPABILITY_FS_V1.to_string()]
    } else {
        Vec::new()
    }
}

/// The `CommandResult.error` text of a typed code: `mcp_fs_` plus the lower-case name without the
/// `FS_ERROR_CODE_` prefix (the table is in `proto/vezha/v1/agent_control.proto`).
pub fn error_text(code: FsErrorCode) -> String {
    let name = code.as_str_name();
    let short = name.strip_prefix("FS_ERROR_CODE_").unwrap_or(name);
    format!("mcp_fs_{}", short.to_ascii_lowercase())
}

/// True for the command types this module answers.
pub fn is_mcp_command(command_type: CommandType) -> bool {
    matches!(
        command_type,
        CommandType::FsList | CommandType::FsStat | CommandType::FsRead | CommandType::McpProbe
    )
}

// ── counters ───────────────────────────────────────────────────────────────────────────────────────

/// Running totals of this process (audit-friendly: numbers, never a path or a byte of content). The
/// backend writes the audit rows; these are what the agent can say about itself.
#[derive(Debug, Default)]
pub struct Counters {
    pub requests: AtomicU64,
    pub ok: AtomicU64,
    pub denied: AtomicU64,
    pub not_found: AtomicU64,
    pub other_errors: AtomicU64,
    pub busy: AtomicU64,
    pub timeouts: AtomicU64,
    pub bytes_read: AtomicU64,
    pub entries_listed: AtomicU64,
}

/// A copy of the counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CounterSnapshot {
    pub requests: u64,
    pub ok: u64,
    pub denied: u64,
    pub not_found: u64,
    pub other_errors: u64,
    pub busy: u64,
    pub timeouts: u64,
    pub bytes_read: u64,
    pub entries_listed: u64,
}

static COUNTERS: Counters = Counters {
    requests: AtomicU64::new(0),
    ok: AtomicU64::new(0),
    denied: AtomicU64::new(0),
    not_found: AtomicU64::new(0),
    other_errors: AtomicU64::new(0),
    busy: AtomicU64::new(0),
    timeouts: AtomicU64::new(0),
    bytes_read: AtomicU64::new(0),
    entries_listed: AtomicU64::new(0),
};

/// The running totals of this process.
pub fn counters() -> CounterSnapshot {
    let c = &COUNTERS;
    let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
    CounterSnapshot {
        requests: get(&c.requests),
        ok: get(&c.ok),
        denied: get(&c.denied),
        not_found: get(&c.not_found),
        other_errors: get(&c.other_errors),
        busy: get(&c.busy),
        timeouts: get(&c.timeouts),
        bytes_read: get(&c.bytes_read),
        entries_listed: get(&c.entries_listed),
    }
}

fn count(outcome: FsErrorCode, bytes: u64, entries: u64) {
    let c = &COUNTERS;
    c.requests.fetch_add(1, Ordering::Relaxed);
    let slot = match outcome {
        FsErrorCode::Unspecified => &c.ok,
        FsErrorCode::Denied => &c.denied,
        FsErrorCode::NotFound => &c.not_found,
        FsErrorCode::Busy => &c.busy,
        FsErrorCode::Timeout => &c.timeouts,
        _ => &c.other_errors,
    };
    slot.fetch_add(1, Ordering::Relaxed);
    c.bytes_read.fetch_add(bytes, Ordering::Relaxed);
    c.entries_listed.fetch_add(entries, Ordering::Relaxed);
}

// ── requests ───────────────────────────────────────────────────────────────────────────────────────

/// The base64 text of a request may be at most this long. The largest request the proto allows (a path
/// of 4096 bytes, a cursor of 1024, 64 roots of 4096 bytes: 267 462 protobuf bytes) is 356 616
/// characters of base64, so 384 KiB; it still bounds the work of a bad sender.
const MAX_REQUEST_TEXT: usize = 384 * 1024;

/// A decoded request.
#[derive(Debug, Clone)]
pub enum Request {
    List(FsListRequest),
    Stat(FsStatRequest),
    Read(FsReadRequest),
    Probe,
}

/// `params["req"]` of `command_type` as the matching request message. `MCP_PROBE` may come without
/// one (it has nothing to say); the three file commands need it.
fn decode_request(
    command_type: CommandType,
    params: &std::collections::HashMap<String, String>,
) -> Result<Request, FsErrorCode> {
    let Some(text) = params.get("req") else {
        return match command_type {
            CommandType::McpProbe => Ok(Request::Probe),
            _ => Err(FsErrorCode::BadRequest),
        };
    };
    if text.len() > MAX_REQUEST_TEXT {
        return Err(FsErrorCode::TooLarge);
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|_| FsErrorCode::BadRequest)?;
    let bad = |_| FsErrorCode::BadRequest;
    match command_type {
        CommandType::FsList => FsListRequest::decode(bytes.as_slice())
            .map(Request::List)
            .map_err(bad),
        CommandType::FsStat => FsStatRequest::decode(bytes.as_slice())
            .map(Request::Stat)
            .map_err(bad),
        CommandType::FsRead => FsReadRequest::decode(bytes.as_slice())
            .map(Request::Read)
            .map_err(bad),
        _ => McpProbeRequest::decode(bytes.as_slice())
            .map(|_| Request::Probe)
            .map_err(bad),
    }
}

#[cfg(target_os = "linux")]
impl Request {
    fn kind(&self) -> &'static str {
        match self {
            Request::List(_) => "fs_list",
            Request::Stat(_) => "fs_stat",
            Request::Read(_) => "fs_read",
            Request::Probe => "mcp_probe",
        }
    }

    fn path(&self) -> &str {
        match self {
            Request::List(r) => &r.path,
            Request::Stat(r) => &r.path,
            Request::Read(r) => &r.path,
            Request::Probe => "",
        }
    }
}

/// A short, stable fingerprint of the requested path for correlating a log line with the backend's
/// audit row. Not the path (a log line never carries one).
#[cfg(target_os = "linux")]
fn path_fingerprint(path: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(path.as_bytes());
    digest[..6].iter().map(|b| format!("{b:02x}")).collect()
}

// ── answers ────────────────────────────────────────────────────────────────────────────────────────

fn refusal(command_id: String, error: &str) -> CommandResult {
    CommandResult {
        command_id,
        success: false,
        output: String::new(),
        error: error.to_string(),
        exit_code: 0,
    }
}

/// An answer: `success` iff the code is 0; `error` the stable text; `output` the typed body.
fn answer(command_id: String, code: i32, body: Vec<u8>) -> CommandResult {
    let typed = FsErrorCode::try_from(code).unwrap_or(FsErrorCode::IoError);
    let output = base64::engine::general_purpose::STANDARD.encode(body);
    if output.len() > MAX_ANSWER_TEXT {
        return refusal(command_id, &error_text(FsErrorCode::TooLarge));
    }
    CommandResult {
        command_id,
        success: code == 0,
        output,
        error: if code == 0 {
            String::new()
        } else {
            error_text(typed)
        },
        exit_code: 0,
    }
}

/// The answer of a request that was not run (busy, timeout, internal): the typed body of the
/// request's kind with its code and reason.
fn not_run(command_id: String, request: &Request, code: FsErrorCode, why: &str) -> CommandResult {
    let detail = format!("reason={why}");
    let error = code as i32;
    let body = match request {
        Request::List(_) => FsListResponse {
            error,
            detail,
            ..Default::default()
        }
        .encode_to_vec(),
        Request::Stat(_) => FsStatResponse {
            error,
            detail,
            entry: None,
        }
        .encode_to_vec(),
        Request::Read(_) => FsReadResponse {
            error,
            detail,
            ..Default::default()
        }
        .encode_to_vec(),
        Request::Probe => Vec::new(),
    };
    answer(command_id, error, body)
}

/// `MCP_PROBE`: what the host allows. Reports counts and limits only, never a path.
fn probe(cfg: &McpFsConfig, command_id: String, os: &str) -> CommandResult {
    let response = McpProbeResponse {
        error: FsErrorCode::Unspecified as i32,
        root_count: u32::try_from(cfg.roots.len()).unwrap_or(u32::MAX),
        max_read_bytes: cfg.max_read_bytes,
        max_list_entries: cfg.max_list_entries,
        platform_supported: config::platform_supported_on(os),
        capabilities: capabilities_on(cfg, os),
    };
    CommandResult {
        command_id,
        success: true,
        output: base64::engine::general_purpose::STANDARD.encode(response.encode_to_vec()),
        error: String::new(),
        exit_code: 0,
    }
}

// ── routing ────────────────────────────────────────────────────────────────────────────────────────

/// A file command that passed the gate and the envelope check and waits to be run by the engine.
pub struct Job {
    command_id: String,
    request: Request,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    cfg: McpFsConfig,
}

enum Routed {
    Done(CommandResult),
    Run(Job),
}

/// Gate and envelope: everything that is decided without touching the file system.
fn route(cfg: &McpFsConfig, cmd: &Command, os: &str) -> Option<Routed> {
    let command_type = cmd.command_type();
    if !is_mcp_command(command_type) {
        return None;
    }
    let command_id = cmd.command_id.clone();
    match cfg.gate_on(os) {
        Gate::Disabled => return Some(Routed::Done(refusal(command_id, ERROR_DISABLED))),
        // like `Disabled`, `params` is never looked at; the probe tells what this host can do
        Gate::UnsupportedPlatform if command_type == CommandType::McpProbe => {
            return Some(Routed::Done(probe(cfg, command_id, os)));
        }
        Gate::UnsupportedPlatform => {
            let code = FsErrorCode::UnsupportedPlatform;
            return Some(Routed::Done(refusal(command_id, &error_text(code))));
        }
        Gate::Active => {}
    }
    // The envelope is checked before anything else: a request that is missing, over the cap or not
    // the message of the command is refused with its own code.
    let request = match decode_request(command_type, &cmd.params) {
        Ok(request) => request,
        Err(code) => return Some(Routed::Done(refusal(command_id, &error_text(code)))),
    };
    if matches!(request, Request::Probe) {
        return Some(Routed::Done(probe(cfg, command_id, os)));
    }
    Some(Routed::Run(Job {
        command_id,
        request,
        cfg: cfg.clone(),
    }))
}

impl Job {
    /// True for a listing (the heavier kind: it has its own concurrency cap).
    pub fn is_list(&self) -> bool {
        matches!(self.request, Request::List(_))
    }

    /// Runs the engine and writes the one log line of the request. Blocking: call it from the blocking
    /// pool (or a test).
    #[cfg(target_os = "linux")]
    pub fn run(&self, env: &dyn fs::Env) -> CommandResult {
        let started = std::time::Instant::now();
        let policy = fs::Policy::from_config(&self.cfg);
        let (code, why, bytes, entries, body) = match &self.request {
            Request::List(req) => {
                let r = fs::list(&policy, env, req);
                let n = r.entries.len() as u64;
                (r.error, r.detail.clone(), 0, n, r.encode_to_vec())
            }
            Request::Stat(req) => {
                let r = fs::stat(&policy, env, req);
                (r.error, r.detail.clone(), 0, 0, r.encode_to_vec())
            }
            Request::Read(req) => {
                let r = fs::read(&policy, env, req);
                let n = r.data.len() as u64;
                (r.error, r.detail.clone(), n, 0, r.encode_to_vec())
            }
            Request::Probe => (0, String::new(), 0, 0, Vec::new()),
        };
        self.log(code, &why, bytes, entries, started.elapsed());
        answer(self.command_id.clone(), code, body)
    }

    /// Without the Linux engine every file command is `unsupported_platform`.
    #[cfg(not(target_os = "linux"))]
    pub fn run(&self) -> CommandResult {
        let code = FsErrorCode::UnsupportedPlatform;
        not_run(
            self.command_id.clone(),
            &self.request,
            code,
            "unsupported_platform",
        )
    }

    /// One line per request: the kind, the outcome, the stable reason, sizes, the time and a
    /// fingerprint of the path. No path, no root, no content, no errno text.
    #[cfg(target_os = "linux")]
    fn log(&self, code: i32, why: &str, bytes: u64, entries: u64, took: std::time::Duration) {
        let outcome = FsErrorCode::try_from(code).unwrap_or(FsErrorCode::IoError);
        count(outcome, bytes, entries);
        let totals = counters();
        let line = format!(
            "mcp_fs request kind={} outcome={} {} bytes={} entries={} ms={} path_fp={} \
             path_len={} totals(requests={} denied={} busy={} timeouts={})",
            self.request.kind(),
            if code == 0 {
                "ok".to_string()
            } else {
                error_text(outcome)
            },
            if why.is_empty() { "reason=ok" } else { why },
            bytes,
            entries,
            took.as_millis(),
            path_fingerprint(self.request.path()),
            self.request.path().len(),
            totals.requests,
            totals.denied,
            totals.busy,
            totals.timeouts,
        );
        match outcome {
            FsErrorCode::Unspecified => tracing::info!("{line}"),
            _ => tracing::warn!("{line}"),
        }
    }
}

/// The answer to `cmd`, or `None` when it is not one of the four file commands. SYNCHRONOUS: runs the
/// engine on the calling thread. For tests and non-async callers; the stream uses
/// [`handle_command_async`]. Never inspects `params` while the feature is off.
#[cfg(test)]
pub fn handle_command(cfg: &McpFsConfig, cmd: &Command) -> Option<CommandResult> {
    handle_command_on(cfg, cmd, config::OS)
}

/// [`handle_command`] on the given operating system (pure, for the tests of every platform).
#[cfg(test)]
pub fn handle_command_on(cfg: &McpFsConfig, cmd: &Command, os: &str) -> Option<CommandResult> {
    Some(match route(cfg, cmd, os)? {
        Routed::Done(result) => result,
        #[cfg(target_os = "linux")]
        Routed::Run(job) => job.run(&fs::SystemEnv),
        #[cfg(not(target_os = "linux"))]
        Routed::Run(job) => job.run(),
    })
}

/// The runner of this process.
fn global_runner() -> &'static runner::Runner {
    static RUNNER: std::sync::OnceLock<runner::Runner> = std::sync::OnceLock::new();
    RUNNER.get_or_init(|| {
        #[cfg(test)]
        let limits = runner::test_limits();
        #[cfg(not(test))]
        let limits = runner::Limits::PRODUCTION;
        runner::Runner::new(limits, std::sync::Arc::new(runner::SystemClock::new()))
    })
}

/// The answer to `cmd` for the message loop: the gate and the envelope are decided at once, the file
/// work runs on the blocking pool under the limits of [`runner`] and never blocks the caller.
/// `startup` is the configuration the agent started with; it is narrowed by the live file first
/// ([`live`]).
pub async fn handle_command_async(startup: &McpFsConfig, cmd: Command) -> Option<CommandResult> {
    answer_async(&live::effective(startup), cmd).await
}

/// [`handle_command_async`] for a configuration that is already the effective one.
pub async fn answer_async(cfg: &McpFsConfig, cmd: Command) -> Option<CommandResult> {
    match route(cfg, &cmd, config::OS)? {
        Routed::Done(result) => Some(result),
        Routed::Run(job) => Some(run_job(global_runner(), job).await),
    }
}

/// Runs a job on `runner` and turns a limit or a deadline into the contract's answer.
pub async fn run_job(runner: &runner::Runner, job: Job) -> CommandResult {
    #[cfg(target_os = "linux")]
    {
        run_job_in(runner, job, std::sync::Arc::new(fs::SystemEnv)).await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let (id, request, heavy) = (job.command_id.clone(), job.request.clone(), job.is_list());
        let outcome = runner.run(heavy, move || job.run()).await;
        outcome_answer(outcome, id, &request)
    }
}

/// [`run_job`] with the environment of the engine given (the test seam: a hook that blocks).
#[cfg(target_os = "linux")]
pub async fn run_job_in(
    runner: &runner::Runner,
    job: Job,
    env: std::sync::Arc<dyn fs::Env + Send>,
) -> CommandResult {
    let (id, request, heavy) = (job.command_id.clone(), job.request.clone(), job.is_list());
    let outcome = runner.run(heavy, move || job.run(&*env)).await;
    outcome_answer(outcome, id, &request)
}

fn outcome_answer(
    outcome: runner::Outcome<CommandResult>,
    id: String,
    request: &Request,
) -> CommandResult {
    let request = request.clone();
    match outcome {
        runner::Outcome::Done(result) => result,
        runner::Outcome::Busy(why) => {
            let why = match why {
                runner::Refused::Rate => "rate",
                runner::Refused::Concurrency => "concurrency",
                runner::Refused::Lists => "lists",
            };
            count(FsErrorCode::Busy, 0, 0);
            not_run(id, &request, FsErrorCode::Busy, why)
        }
        runner::Outcome::Timeout => {
            count(FsErrorCode::Timeout, 0, 0);
            not_run(id, &request, FsErrorCode::Timeout, "deadline")
        }
        runner::Outcome::Failed => {
            count(FsErrorCode::IoError, 0, 0);
            not_run(id, &request, FsErrorCode::IoError, "internal")
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod fs_fuzz_tests;
#[cfg(all(test, target_os = "linux"))]
mod fs_kit_tests;
#[cfg(all(test, target_os = "linux"))]
mod fs_tests;
#[cfg(all(test, target_os = "linux"))]
mod runner_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod wire_tests;
