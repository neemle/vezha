//! Where the file commands run (VEZHA-25 A2): the limits (`busy`), the deadline (`timeout`), the work
//! off the message loop, the live narrowing of `agent.toml`, the typed answers and the log line of a
//! request. Nothing here waits on a real clock: the bucket's clock is injected, the deadline is the
//! paused tokio timer, a job blocks on a channel the test releases.

use super::fs::{Env, Point};
use super::fs_kit_tests::*;
use super::runner::{Limits, MonoClock, Outcome, Refused, Runner};
use super::*;
use crate::grpc::proto::{FsListRequest, FsReadRequest};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

/// A clock the test moves by hand.
struct ManualClock(AtomicU64);

impl ManualClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(0)))
    }
    fn advance(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl MonoClock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn limits(max_concurrent: usize, max_lists: usize, burst: u32, refill: u32) -> Limits {
    Limits {
        max_concurrent,
        max_lists,
        burst,
        refill_per_sec: refill,
        deadline: Duration::from_secs(20),
    }
}

/// A runner configuration with a SHORT deadline (the production one is 20 s, asserted below): the
/// job under test blocks until the test releases it, so "the deadline passed" is not a race.
fn short(max_concurrent: usize) -> Limits {
    Limits {
        deadline: Duration::from_millis(100),
        ..limits(max_concurrent, 2, 1000, 1000)
    }
}

/// The numbers an agent in the field runs with.
#[test]
fn the_production_limits_are_the_documented_numbers() {
    let p = Limits::PRODUCTION;
    assert_eq!(
        (p.max_concurrent, p.max_lists, p.burst, p.refill_per_sec),
        (4, 2, 40, 20)
    );
    assert_eq!(
        p.deadline,
        Duration::from_secs(20),
        "under the backend's 30 s wait"
    );
    assert!(p.deadline < Duration::from_secs(30));
    assert!(
        fs::SOFT_DEADLINE < p.deadline,
        "the engine stops itself first"
    );
}

/// A job that reports it started and then blocks until released.
fn blocking_job(
    started: mpsc::Sender<()>,
    release: Arc<Mutex<mpsc::Receiver<()>>>,
) -> impl FnOnce() -> u32 + Send + 'static {
    move || {
        let _ = started.send(());
        let _ = release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(30));
        7
    }
}

async fn until(what: &str, mut condition: impl FnMut() -> bool) {
    for _ in 0..20_000 {
        if condition() {
            return;
        }
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_micros(200));
    }
    panic!("never became true: {what}");
}

// ── busy: the per-agent concurrency cap and the listing cap ────────────────────────────────────────

#[tokio::test]
async fn a_fifth_operation_is_busy_at_once_and_a_slot_comes_back_when_a_job_ends() {
    let runner = Arc::new(Runner::new(limits(4, 2, 1000, 1000), ManualClock::new()));
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release = Arc::new(Mutex::new(release_rx));
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let (runner, started, release) = (runner.clone(), started_tx.clone(), release.clone());
        tasks.push(tokio::spawn(async move {
            runner.run(false, blocking_job(started, release)).await
        }));
    }
    until("four jobs in flight", || runner.in_flight() == 4).await;
    for _ in 0..4 {
        started_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("a job started");
    }
    // the fifth: no waiting, no queue
    let started = std::time::Instant::now();
    let fifth = runner.run(false, || 1u32).await;
    assert_eq!(fifth, Outcome::Busy(Refused::Concurrency));
    assert!(started.elapsed() < Duration::from_millis(500));
    for _ in 0..4 {
        release_tx.send(()).unwrap();
    }
    for task in tasks {
        assert_eq!(task.await.unwrap(), Outcome::Done(7));
    }
    until("all slots free", || runner.in_flight() == 0).await;
    assert_eq!(runner.run(false, || 9u32).await, Outcome::Done(9));
}

#[tokio::test]
async fn a_third_listing_is_busy_while_reads_still_run() {
    let runner = Arc::new(Runner::new(limits(4, 2, 1000, 1000), ManualClock::new()));
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release = Arc::new(Mutex::new(release_rx));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (runner, started, release) = (runner.clone(), started_tx.clone(), release.clone());
        tasks.push(tokio::spawn(async move {
            runner.run(true, blocking_job(started, release)).await
        }));
    }
    until("two listings in flight", || runner.in_flight() == 2).await;
    for _ in 0..2 {
        started_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    }
    assert_eq!(
        runner.run(true, || 1u32).await,
        Outcome::Busy(Refused::Lists)
    );
    assert_eq!(
        runner.run(false, || 2u32).await,
        Outcome::Done(2),
        "a read is not a listing"
    );
    for _ in 0..2 {
        release_tx.send(()).unwrap();
    }
    for task in tasks {
        task.await.unwrap();
    }
}

#[tokio::test]
async fn the_token_bucket_refills_with_the_clock_and_never_above_its_burst() {
    let clock = ManualClock::new();
    let runner = Runner::new(limits(100, 100, 3, 1), clock.clone());
    for _ in 0..3 {
        assert_eq!(runner.run(false, || 1u32).await, Outcome::Done(1));
    }
    assert_eq!(
        runner.run(false, || 1u32).await,
        Outcome::Busy(Refused::Rate)
    );
    clock.advance(999);
    assert_eq!(
        runner.run(false, || 1u32).await,
        Outcome::Busy(Refused::Rate),
        "not a whole token yet"
    );
    clock.advance(1);
    assert_eq!(runner.run(false, || 1u32).await, Outcome::Done(1));
    assert_eq!(
        runner.run(false, || 1u32).await,
        Outcome::Busy(Refused::Rate)
    );
    // a long pause refills to the burst, not beyond it
    clock.advance(3_600_000);
    for _ in 0..3 {
        assert_eq!(runner.run(false, || 1u32).await, Outcome::Done(1));
    }
    assert_eq!(
        runner.run(false, || 1u32).await,
        Outcome::Busy(Refused::Rate)
    );
}

#[tokio::test]
async fn a_panicking_job_is_a_failed_outcome_and_frees_its_slot() {
    let runner = Runner::new(limits(1, 1, 1000, 1000), ManualClock::new());
    let outcome: Outcome<u32> = runner.run(false, || panic!("a bug in a job")).await;
    assert_eq!(outcome, Outcome::Failed);
    until("slot freed", || runner.in_flight() == 0).await;
    assert_eq!(runner.run(false, || 5u32).await, Outcome::Done(5));
}

// ── timeout: a short deadline, a job that blocks until the test releases it (so the outcome is not a race) ──

#[tokio::test]
async fn a_job_that_hangs_is_answered_timeout_at_the_deadline_and_keeps_its_slot_until_it_ends() {
    let runner = Runner::new(short(2), ManualClock::new());
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release = Arc::new(Mutex::new(release_rx));
    let outcome = runner.run(false, blocking_job(started_tx, release)).await;
    assert_eq!(outcome, Outcome::Timeout);
    started_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the job did start");
    // the caller gave up; the job is still running and STILL counts against the cap
    assert_eq!(runner.in_flight(), 1);
    assert_eq!(
        runner.run(false, || 1u32).await,
        Outcome::Done(1),
        "one slot is left"
    );
    release_tx.send(()).unwrap();
    until("the hung job ended", || runner.in_flight() == 0).await;
}

#[tokio::test]
async fn hung_jobs_fill_the_cap_and_further_commands_are_busy_not_queued() {
    let runner = Runner::new(short(2), ManualClock::new());
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release = Arc::new(Mutex::new(release_rx));
    for _ in 0..2 {
        let outcome = runner
            .run(false, blocking_job(started_tx.clone(), release.clone()))
            .await;
        assert_eq!(outcome, Outcome::Timeout);
    }
    for _ in 0..2 {
        started_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    }
    assert_eq!(runner.in_flight(), 2);
    assert_eq!(
        runner.run(false, || 1u32).await,
        Outcome::Busy(Refused::Concurrency)
    );
    for _ in 0..2 {
        release_tx.send(()).unwrap();
    }
    until("both hung jobs ended", || runner.in_flight() == 0).await;
    assert_eq!(runner.run(false, || 1u32).await, Outcome::Done(1));
}

// ── through the real engine and the contract's answers ──────────────────────────────────────────────

fn read_command(id: &str, path: &str, roots: &[String]) -> Command {
    let req = FsReadRequest {
        path: path.to_string(),
        offset: 0,
        length: 0,
        allow_binary: false,
        roots: roots.to_vec(),
    };
    Command {
        command_id: id.to_string(),
        command_type: CommandType::FsRead as i32,
        params: std::collections::HashMap::from([(
            "req".to_string(),
            base64::engine::general_purpose::STANDARD.encode(req.encode_to_vec()),
        )]),
    }
}

fn list_command(id: &str, path: &str, roots: &[String]) -> Command {
    let req = FsListRequest {
        path: path.to_string(),
        cursor: String::new(),
        limit: 0,
        roots: roots.to_vec(),
    };
    Command {
        command_id: id.to_string(),
        command_type: CommandType::FsList as i32,
        params: std::collections::HashMap::from([(
            "req".to_string(),
            base64::engine::general_purpose::STANDARD.encode(req.encode_to_vec()),
        )]),
    }
}

fn active(sb: &Sandbox) -> McpFsConfig {
    McpFsConfig {
        enabled: true,
        roots: sb.roots(),
        ..McpFsConfig::default()
    }
}

fn decode<M: prost::Message + Default>(result: &CommandResult) -> M {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&result.output)
        .expect("strict base64 output");
    M::decode(bytes.as_slice()).expect("the typed body")
}

#[test]
fn a_read_through_the_command_entry_is_a_typed_success_and_a_refusal_follows_the_authority_rule() {
    let sb = Sandbox::new();
    sb.write("a.txt", b"hello engine");
    let cfg = active(&sb);
    let ok = handle_command(&cfg, &read_command("r1", &sb.path("a.txt"), &sb.roots())).unwrap();
    assert!(ok.success && ok.error.is_empty() && ok.command_id == "r1");
    let body: FsReadResponse = decode(&ok);
    assert_eq!(
        (body.error, body.data.as_slice(), body.eof),
        (0, &b"hello engine"[..], true)
    );
    // denied: success=false AND the error text AND the typed body all say the same
    let denied = handle_command(
        &cfg,
        &read_command("r2", &sb.canary_path().to_string_lossy(), &sb.roots()),
    )
    .unwrap();
    assert!(!denied.success);
    assert_eq!(denied.error, "mcp_fs_denied");
    let body: FsReadResponse = decode(&denied);
    assert_eq!(body.error, FsErrorCode::Denied as i32);
    assert_eq!(body.detail, "reason=outside_roots");
    assert!(body.data.is_empty());
    // not found, and a listing's typed answers
    let nf = handle_command(&cfg, &read_command("r3", &sb.path("zzz"), &sb.roots())).unwrap();
    assert_eq!((nf.success, nf.error.as_str()), (false, "mcp_fs_not_found"));
    let list = handle_command(&cfg, &list_command("l1", &sb.root_str(), &sb.roots())).unwrap();
    assert!(list.success);
    let body: FsListResponse = decode(&list);
    assert_eq!(names_of(&body.entries), vec!["a.txt"]);
    // no roots granted: denied for the three commands, with the reason
    let none = handle_command(&cfg, &read_command("r4", &sb.path("a.txt"), &[])).unwrap();
    assert_eq!(none.error, "mcp_fs_denied");
    assert_eq!(decode::<FsReadResponse>(&none).detail, "reason=no_roots");
}

#[tokio::test]
async fn busy_and_timeout_answers_are_typed_and_carry_their_codes_and_ids() {
    let sb = Sandbox::new();
    sb.write("a.txt", b"x");
    let cfg = active(&sb);
    // a runner with no slot: every command is busy
    let none = Runner::new(limits(0, 0, 1000, 1000), ManualClock::new());
    for command in [
        read_command("b1", &sb.path("a.txt"), &sb.roots()),
        list_command("b2", &sb.root_str(), &sb.roots()),
    ] {
        let id = command.command_id.clone();
        let job = match route(&cfg, &command, "linux").unwrap() {
            Routed::Run(job) => job,
            Routed::Done(r) => panic!("not a job: {r:?}"),
        };
        let result = run_job(&none, job).await;
        assert_eq!(result.command_id, id);
        assert!(!result.success);
        assert_eq!(result.error, "mcp_fs_busy");
        let reason = if id == "b1" {
            decode::<FsReadResponse>(&result).detail
        } else {
            decode::<FsListResponse>(&result).detail
        };
        assert_eq!(reason, "reason=concurrency");
    }
    // a bucket with no tokens
    let dry = Runner::new(limits(4, 4, 0, 0), ManualClock::new());
    let job = match route(
        &cfg,
        &read_command("b3", &sb.path("a.txt"), &sb.roots()),
        "linux",
    )
    .unwrap()
    {
        Routed::Run(job) => job,
        Routed::Done(r) => panic!("{r:?}"),
    };
    let result = run_job(&dry, job).await;
    assert_eq!(result.error, "mcp_fs_busy");
    assert_eq!(decode::<FsReadResponse>(&result).detail, "reason=rate");
}

#[tokio::test]
async fn a_read_that_hangs_inside_the_engine_is_answered_timeout_through_the_real_path() {
    let sb = Sandbox::new();
    sb.write("a.txt", b"x");
    let cfg = active(&sb);
    let runner = Runner::new(short(4), ManualClock::new());
    let (started_tx, started_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    struct Blocking {
        started: Mutex<mpsc::Sender<()>>,
        release: Mutex<mpsc::Receiver<()>>,
    }
    impl Env for Blocking {
        fn hook(&self, point: Point) {
            if point == Point::BeforeRead {
                let _ = self.started.lock().unwrap().send(());
                let _ = self
                    .release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(30));
            }
        }
    }
    let env = Arc::new(Blocking {
        started: Mutex::new(started_tx),
        release: Mutex::new(release_rx),
    });
    let job = match route(
        &cfg,
        &read_command("t1", &sb.path("a.txt"), &sb.roots()),
        "linux",
    )
    .unwrap()
    {
        Routed::Run(job) => job,
        Routed::Done(r) => panic!("{r:?}"),
    };
    let result = run_job_in(&runner, job, env).await;
    assert_eq!(result.command_id, "t1");
    assert!(!result.success);
    assert_eq!(result.error, "mcp_fs_timeout");
    assert_eq!(decode::<FsReadResponse>(&result).detail, "reason=deadline");
    started_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the engine was inside the read");
    assert_eq!(runner.in_flight(), 1, "the hung read still holds its slot");
    release_tx.send(()).unwrap();
    until("the hung read ended", || runner.in_flight() == 0).await;
}

/// The message loop is never blocked: while a read hangs in the engine the async side keeps running
/// (it is the async side that releases the read; a read run inline would never be released and would
/// give up on its own timeout after 10 s, failing the assertion).
#[tokio::test]
async fn the_engine_runs_off_the_async_thread() {
    let sb = Sandbox::new();
    sb.write("a.txt", b"x");
    let cfg = active(&sb);
    let runner = Runner::new(limits(4, 2, 1000, 1000), ManualClock::new());
    let (reached_tx, reached_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    struct Gate {
        reached: Mutex<mpsc::Sender<()>>,
        release: Mutex<mpsc::Receiver<()>>,
        released: std::sync::atomic::AtomicBool,
    }
    impl Env for Gate {
        fn hook(&self, point: Point) {
            if point == Point::BeforeRead {
                let _ = self.reached.lock().unwrap().send(());
                let ok = self
                    .release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .is_ok();
                self.released.store(ok, Ordering::SeqCst);
            }
        }
    }
    let gate = Arc::new(Gate {
        reached: Mutex::new(reached_tx),
        release: Mutex::new(release_rx),
        released: std::sync::atomic::AtomicBool::new(false),
    });
    let job = match route(
        &cfg,
        &read_command("g1", &sb.path("a.txt"), &sb.roots()),
        "linux",
    )
    .unwrap()
    {
        Routed::Run(job) => job,
        Routed::Done(r) => panic!("{r:?}"),
    };
    let running = tokio::spawn({
        let gate = gate.clone();
        async move { run_job_in(&runner, job, gate).await }
    });
    // the async side polls the channel and then releases the engine
    let mut reached = false;
    for _ in 0..10_000 {
        if reached_rx.try_recv().is_ok() {
            reached = true;
            break;
        }
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_micros(200));
    }
    assert!(reached, "the engine reached the read");
    release_tx.send(()).unwrap();
    let result = running.await.unwrap();
    assert!(result.success, "{result:?}");
    assert!(
        gate.released.load(Ordering::SeqCst),
        "the engine was released by the async side"
    );
}

#[tokio::test]
async fn the_async_entry_answers_every_kind_of_command() {
    let sb = Sandbox::new();
    sb.write("a.txt", b"async hello");
    let cfg = active(&sb);
    let ok = handle_command_async(&cfg, read_command("x1", &sb.path("a.txt"), &sb.roots()))
        .await
        .unwrap();
    assert!(ok.success);
    assert_eq!(decode::<FsReadResponse>(&ok).data, b"async hello");
    let off = handle_command_async(
        &McpFsConfig::default(),
        read_command("x2", &sb.path("a.txt"), &sb.roots()),
    )
    .await
    .unwrap();
    assert_eq!(off.error, "mcp_fs_disabled");
    assert!(handle_command_async(
        &cfg,
        Command {
            command_id: "x3".into(),
            command_type: CommandType::TerminalStart as i32,
            params: Default::default()
        }
    )
    .await
    .is_none());
    let probe = handle_command_async(
        &cfg,
        Command {
            command_id: "x4".into(),
            command_type: CommandType::McpProbe as i32,
            params: Default::default(),
        },
    )
    .await
    .unwrap();
    assert!(probe.success);
}

// ── live narrowing ──────────────────────────────────────────────────────────────────────────────────

fn toml_with(enabled: bool, roots: &[&str], extra: &str) -> String {
    let list = roots
        .iter()
        .map(|r| format!("\"{r}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!("server_id = \"x\"\n[mcp_fs]\nenabled = {enabled}\nroots = [{list}]\n{extra}\n")
}

/// Rewrites `path` and gives it a modification time of its own (the cache keys on it).
fn rewrite(path: &std::path::Path, content: &str, version: u64) {
    std::fs::write(path, content).unwrap();
    let f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    f.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000 + version * 10))
        .unwrap();
}

fn startup(roots: &[&str]) -> McpFsConfig {
    McpFsConfig {
        enabled: true,
        roots: roots.iter().map(|r| r.to_string()).collect(),
        max_read_bytes: 100_000,
        max_list_entries: 500,
    }
}

#[test]
fn narrowing_is_live_roots_limits_and_the_switch_follow_the_file_and_only_downwards() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("agent.toml");
    let boot = startup(&["/srv/a", "/srv/b"]);
    rewrite(&file, &toml_with(true, &["/srv/a", "/srv/b"], ""), 1);
    assert_eq!(
        live::effective_at(&file, &boot),
        boot,
        "unchanged file: the startup configuration"
    );
    // a root removed: it is gone on the next command
    rewrite(&file, &toml_with(true, &["/srv/a"], ""), 2);
    assert_eq!(live::effective_at(&file, &boot).roots, vec!["/srv/a"]);
    // a root narrowed to a subdirectory
    rewrite(&file, &toml_with(true, &["/srv/a/logs", "/srv/b"], ""), 3);
    assert_eq!(
        live::effective_at(&file, &boot).roots,
        vec!["/srv/a/logs", "/srv/b"]
    );
    // a root ADDED, and a root wider than the startup one: neither widens (a restart is needed)
    rewrite(
        &file,
        &toml_with(true, &["/srv/a", "/srv/c", "/srv"], ""),
        4,
    );
    let effective = live::effective_at(&file, &boot);
    assert_eq!(
        effective.roots,
        vec!["/srv/a", "/srv/b"],
        "the wider root narrows back to the startup roots: {effective:?}"
    );
    // lower limits apply, higher ones do not
    rewrite(
        &file,
        &toml_with(
            true,
            &["/srv/a"],
            "max_read_bytes = 4096\nmax_list_entries = 10",
        ),
        5,
    );
    let effective = live::effective_at(&file, &boot);
    assert_eq!(
        (effective.max_read_bytes, effective.max_list_entries),
        (4096, 10)
    );
    rewrite(
        &file,
        &toml_with(
            true,
            &["/srv/a"],
            "max_read_bytes = 262144\nmax_list_entries = 1000",
        ),
        6,
    );
    let effective = live::effective_at(&file, &boot);
    assert_eq!(
        (effective.max_read_bytes, effective.max_list_entries),
        (100_000, 500)
    );
    // switched off
    rewrite(&file, &toml_with(false, &["/srv/a"], ""), 7);
    assert_eq!(
        live::effective_at(&file, &boot).gate_on("linux"),
        Gate::Disabled
    );
    // switched ON in the file but off at startup: still off (turning on needs a restart)
    rewrite(&file, &toml_with(true, &["/srv/a"], ""), 8);
    let off_boot = McpFsConfig {
        enabled: false,
        ..boot.clone()
    };
    assert_eq!(
        live::effective_at(&file, &off_boot).gate_on("linux"),
        Gate::Disabled
    );
}

#[test]
fn a_missing_unreadable_or_invalid_file_fails_closed_and_recovers_when_fixed() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("agent.toml");
    let boot = startup(&["/srv/a"]);
    let off = |c: McpFsConfig| c.gate_on("linux") == Gate::Disabled;
    assert!(off(live::effective_at(&file, &boot)), "no file");
    rewrite(&file, &toml_with(true, &["/srv/a"], ""), 1);
    assert!(!off(live::effective_at(&file, &boot)));
    rewrite(&file, "this is = = not toml [[[", 2);
    assert!(off(live::effective_at(&file, &boot)), "not TOML");
    rewrite(&file, &toml_with(true, &["relative/root"], ""), 3);
    assert!(off(live::effective_at(&file, &boot)), "an invalid table");
    rewrite(&file, &toml_with(true, &["/"], ""), 4);
    assert!(off(live::effective_at(&file, &boot)), "a root of /");
    rewrite(&file, "server_id = \"x\"\n", 5);
    assert!(off(live::effective_at(&file, &boot)), "the table removed");
    rewrite(&file, &toml_with(true, &["/srv/a"], ""), 6);
    assert!(!off(live::effective_at(&file, &boot)), "fixed again");
    std::fs::remove_file(&file).unwrap();
    assert!(off(live::effective_at(&file, &boot)), "deleted");
}

#[test]
fn the_narrowing_rule_is_a_pure_intersection() {
    let boot = startup(&["/srv/a", "/srv/b"]);
    let live_cfg = |roots: &[&str]| McpFsConfig {
        enabled: true,
        roots: roots.iter().map(|r| r.to_string()).collect(),
        ..McpFsConfig::default()
    };
    assert_eq!(
        live::narrow(&boot, &live_cfg(&["/srv/a"])).roots,
        vec!["/srv/a"]
    );
    assert_eq!(
        live::narrow(&boot, &live_cfg(&["/srv/ax"])).roots,
        Vec::<String>::new(),
        "a name that only starts like a root"
    );
    assert_eq!(
        live::narrow(&boot, &live_cfg(&["/srv/a/x/y"])).roots,
        vec!["/srv/a/x/y"]
    );
    assert!(live::narrow(&boot, &live_cfg(&["/other"])).roots.is_empty());
    assert!(live::narrow(&boot, &McpFsConfig::default())
        .roots
        .is_empty());
}

/// The answer to a command follows the live file: remove the root and the next read is refused, with
/// no restart (the engine is given the narrowed configuration by `answer_async`).
#[tokio::test]
async fn a_root_removed_from_the_file_stops_the_next_read() {
    let sb = Sandbox::new();
    sb.write("a.txt", b"readable until the file says otherwise");
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("agent.toml");
    let boot = active(&sb);
    rewrite(&file, &toml_with(true, &[&sb.root_str()], ""), 1);
    let ask = |n: u32| read_command(&format!("n{n}"), &sb.path("a.txt"), &sb.roots());
    let r = answer_async(&live::effective_at(&file, &boot), ask(1))
        .await
        .unwrap();
    assert!(r.success);
    rewrite(&file, &toml_with(true, &["/srv/somewhere-else"], ""), 2);
    let r = answer_async(&live::effective_at(&file, &boot), ask(2))
        .await
        .unwrap();
    assert_eq!(r.error, "mcp_fs_disabled", "no root left: off");
    rewrite(&file, &toml_with(false, &[&sb.root_str()], ""), 3);
    let r = answer_async(&live::effective_at(&file, &boot), ask(3))
        .await
        .unwrap();
    assert_eq!(r.error, "mcp_fs_disabled");
}

// ── the log line and the counters ───────────────────────────────────────────────────────────────────

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Runs `f` with this thread's log captured (see the lesson of the config tests: the shared global
/// installer first, so no call site is cached as disabled).
fn captured(f: impl FnOnce()) -> String {
    crate::grpc::renewal::tests::install_global_capture();
    let buf = LogBuf::default();
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    f();
    drop(guard);
    let bytes = buf.0.lock().unwrap().clone();
    String::from_utf8(bytes).unwrap()
}

#[test]
fn no_log_line_carries_a_path_a_root_a_byte_of_content_or_an_errno_text() {
    let sb = Sandbox::new();
    let secret_dir = "SECRET-DIR-NAME-93b1";
    sb.write(
        &format!("{secret_dir}/needle.txt"),
        b"SENTINEL-CONTENT-8d2f",
    );
    sb.write(".env", b"SENTINEL-ENV-VALUE-77aa");
    sb.symlink("escape", "/etc/passwd");
    let cfg = active(&sb);
    let before = counters();
    let requests = [
        sb.path(&format!("{secret_dir}/needle.txt")),
        sb.path(&format!("{secret_dir}/missing-9c.txt")),
        sb.path(".env"),
        sb.path("escape"),
        sb.canary_path().to_string_lossy().into_owned(),
        format!("{}/../x", sb.root.display()),
        sb.path(secret_dir),
    ];
    let log = captured(|| {
        for (n, path) in requests.iter().enumerate() {
            let _ = handle_command(&cfg, &read_command(&format!("log{n}"), path, &sb.roots()));
        }
        let _ = handle_command(
            &cfg,
            &list_command("log-l", &sb.path(secret_dir), &sb.roots()),
        );
    });
    let lines: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("mcp_fs request"))
        .collect();
    assert_eq!(lines.len(), 8, "one line per request:\n{log}");
    let base = sb.base.to_string_lossy().into_owned();
    for forbidden in [
        secret_dir,
        "needle",
        "SENTINEL-",
        "missing-9c",
        "CANARY",
        base.as_str(),
        "tmp",
        "passwd",
        "No such file",
        "Permission denied",
        "os error",
        ".env",
    ] {
        assert!(
            !log.contains(forbidden),
            "the log carries {forbidden:?}:\n{log}"
        );
    }
    // what a line does say
    assert!(
        lines[0].contains("kind=fs_read")
            && lines[0].contains("outcome=ok")
            && lines[0].contains("path_fp=")
    );
    assert!(lines.iter().any(|l| l.contains("reason=ok")));
    assert!(lines.iter().any(|l| l.contains("reason=deny_list")));
    assert!(lines.iter().any(|l| l.contains("reason=outside_roots")));
    assert!(lines.iter().any(|l| l.contains("reason=not_found")));
    assert!(lines.iter().any(|l| l.contains("kind=fs_list")));
    // the counters moved by what happened (other tests also count: at least)
    let after = counters();
    assert!(after.requests >= before.requests + 8);
    assert!(after.denied >= before.denied + 3);
    assert!(after.ok >= before.ok + 2);
    assert!(after.not_found > before.not_found);
    assert!(after.bytes_read >= before.bytes_read + 21);
    assert!(after.entries_listed > before.entries_listed);
}

#[test]
fn the_path_fingerprint_is_stable_and_is_not_the_path() {
    let a = path_fingerprint("/var/log/syslog");
    assert_eq!(a, path_fingerprint("/var/log/syslog"));
    assert_ne!(a, path_fingerprint("/var/log/syslog2"));
    assert_eq!(a.len(), 12);
    assert!(!a.contains("log"));
}

// ── VEZHA-25 A2 QA: resource attacks, cancellation, live narrowing, the contract ───────────────────

mod qa_a2 {
    use super::*;
    use std::os::unix::ffi::OsStrExt;

    fn rss_kib() -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("VmRSS:"))
                    .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
            })
            .unwrap_or(0)
    }

    /// A caller that is cancelled (its task aborted, a stream that closed) does not free the slot: the
    /// permit lives in the blocking closure, so it comes back only when the job really ends.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn qa_a_cancelled_caller_keeps_its_permit_until_the_job_really_ends() {
        let runner = Arc::new(Runner::new(limits(1, 1, 1000, 1000), ManualClock::new()));
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release = Arc::new(Mutex::new(release_rx));
        let task = {
            let runner = runner.clone();
            tokio::spawn(async move { runner.run(false, blocking_job(started_tx, release)).await })
        };
        started_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the job started");
        task.abort();
        let _ = task.await; // the caller is gone
        assert_eq!(runner.in_flight(), 1, "the job still runs and still counts");
        assert_eq!(
            runner.run(false, || 1u32).await,
            Outcome::Busy(Refused::Concurrency)
        );
        release_tx.send(()).unwrap();
        until("the slot came back", || runner.in_flight() == 0).await;
        assert_eq!(runner.run(false, || 5u32).await, Outcome::Done(5));
    }

    /// A panicking LISTING releases both permits (the general one and the listing one).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn qa_a_panicking_listing_frees_both_permits() {
        let runner = Arc::new(Runner::new(limits(2, 1, 1000, 1000), ManualClock::new()));
        let out: Outcome<u32> = runner.run(true, || panic!("a bug in a listing")).await;
        assert_eq!(out, Outcome::Failed);
        until("both freed", || runner.in_flight() == 0).await;
        // the one listing permit is free again: a listing runs, a second one is busy while it runs
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release = Arc::new(Mutex::new(release_rx));
        let first = {
            let runner = runner.clone();
            tokio::spawn(async move { runner.run(true, blocking_job(started_tx, release)).await })
        };
        started_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the listing started");
        assert_eq!(
            runner.run(true, || 2u32).await,
            Outcome::Busy(Refused::Lists)
        );
        assert_eq!(runner.run(false, || 3u32).await, Outcome::Done(3));
        release_tx.send(()).unwrap();
        assert_eq!(first.await.unwrap(), Outcome::Done(7));
    }

    /// 10 000 concurrent commands against the PRODUCTION limits (clock frozen: only the burst of 40):
    /// exactly 4 run, 36 are busy for the cap, 9 960 for the rate; nothing queues; memory stays flat;
    /// then the bucket refills with the clock and not above the burst.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn qa_ten_thousand_concurrent_commands_hold_the_caps_and_memory_stays_flat() {
        let clock = ManualClock::new();
        let runner = Arc::new(Runner::new(Limits::PRODUCTION, clock.clone()));
        let running = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let max_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release = Arc::new(Mutex::new(release_rx));
        let rss_before = rss_kib();
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..10_000 {
            let (runner, started, release, running, max_seen) = (
                runner.clone(),
                started_tx.clone(),
                release.clone(),
                running.clone(),
                max_seen.clone(),
            );
            set.spawn(async move {
                runner
                    .run(false, move || {
                        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                        max_seen.fetch_max(now, Ordering::SeqCst);
                        let _ = started.send(());
                        let _ = release
                            .lock()
                            .unwrap()
                            .recv_timeout(Duration::from_secs(60));
                        running.fetch_sub(1, Ordering::SeqCst);
                        1u32
                    })
                    .await
            });
        }
        let (mut rate, mut cap, mut done) = (0usize, 0usize, 0usize);
        // every task but the 4 that run answers at once
        for _ in 0..9_996 {
            match set.join_next().await.unwrap().unwrap() {
                Outcome::Busy(Refused::Rate) => rate += 1,
                Outcome::Busy(Refused::Concurrency) => cap += 1,
                other => panic!("unexpected before the release: {other:?}"),
            }
        }
        assert_eq!((rate, cap), (9_960, 36));
        for _ in 0..4 {
            started_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("a job started");
        }
        assert_eq!(runner.in_flight(), 4);
        for _ in 0..4 {
            release_tx.send(()).unwrap();
        }
        while let Some(out) = set.join_next().await {
            assert_eq!(out.unwrap(), Outcome::Done(1));
            done += 1;
        }
        assert_eq!(done, 4);
        assert_eq!(
            max_seen.load(Ordering::SeqCst),
            4,
            "never more than the cap"
        );
        let growth = rss_kib().saturating_sub(rss_before);
        eprintln!("qa 10k commands: rss growth {growth} KiB");
        assert!(growth < 64 * 1024, "memory grew by {growth} KiB");
        // one second later 20 tokens are back, and a long pause never gives more than the burst
        clock.advance(1000);
        let mut ok = 0;
        for _ in 0..25 {
            if runner.run(false, || 1u32).await == Outcome::Done(1) {
                ok += 1;
            }
        }
        assert_eq!(ok, 20);
        clock.advance(10_000_000_000);
        let mut ok = 0;
        for _ in 0..60 {
            if runner.run(false, || 1u32).await == Outcome::Done(1) {
                ok += 1;
            }
        }
        assert_eq!(ok, 40, "the burst is the ceiling");
    }

    /// The bucket's arithmetic at the edges: the largest limits and a clock at the top of u64 do not
    /// overflow or panic and never exceed the burst; a clock that goes BACKWARD (the system clock never
    /// does: it is an `Instant`) cannot panic either.
    #[tokio::test]
    async fn qa_the_token_bucket_never_overflows_and_never_exceeds_the_burst() {
        let clock = ManualClock::new();
        let runner = Runner::new(limits(1024, 1024, u32::MAX, u32::MAX), clock.clone());
        clock.0.store(u64::MAX - 1, Ordering::SeqCst);
        for _ in 0..50 {
            assert_eq!(runner.run(false, || 1u32).await, Outcome::Done(1));
        }
        let clock = ManualClock::new();
        let runner = Runner::new(limits(1024, 1024, 40, 20), clock.clone());
        clock.0.store(u64::MAX, Ordering::SeqCst);
        let mut ok = 0;
        for _ in 0..100 {
            if runner.run(false, || 1u32).await == Outcome::Done(1) {
                ok += 1;
            }
        }
        assert_eq!(ok, 40);
        // backwards, then forwards again: no panic, still at most the burst per refill
        clock.0.store(5, Ordering::SeqCst);
        clock.0.store(u64::MAX, Ordering::SeqCst);
        let mut ok = 0;
        for _ in 0..100 {
            if runner.run(false, || 1u32).await == Outcome::Done(1) {
                ok += 1;
            }
        }
        assert!(ok <= 40, "{ok}");
    }

    /// 100 reads of a FIFO with no writer (and one with a writer waiting) through the real command
    /// path with the production runner: each is answered `not_regular` at once, no thread is held,
    /// every slot is back.
    #[tokio::test]
    async fn qa_a_flood_of_fifo_reads_never_holds_a_slot() {
        let sb = Sandbox::new();
        let fifo = sb.root.join("pipe");
        let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let cfg = active(&sb);
        let runner = Runner::new(limits(4, 2, 1000, 1000), ManualClock::new());
        let started = std::time::Instant::now();
        for i in 0..100 {
            let job = match route(
                &cfg,
                &read_command(&format!("f{i}"), &sb.path("pipe"), &sb.roots()),
                "linux",
            )
            .unwrap()
            {
                Routed::Run(job) => job,
                Routed::Done(r) => panic!("{r:?}"),
            };
            let result = run_job(&runner, job).await;
            assert_eq!(result.error, "mcp_fs_not_regular", "{i}");
        }
        assert!(started.elapsed() < Duration::from_secs(15));
        assert_eq!(runner.in_flight(), 0);
    }

    // ── live narrowing ────────────────────────────────────────────────────────────────────────────

    /// Every byte-prefix of a valid `agent.toml` (what a reader sees while an editor or a script is
    /// still writing it) either switches the feature off or narrows to a subset of the startup roots;
    /// never anything wider.
    #[test]
    fn qa_every_torn_prefix_of_agent_toml_is_off_or_inside_the_startup_roots() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("agent.toml");
        let boot = startup(&["/srv/a", "/srv/b"]);
        let full = toml_with(true, &["/srv/a/logs", "/srv/b"], "max_read_bytes = 4096");
        let mut valid = 0usize;
        for cut in 0..=full.len() {
            if !full.is_char_boundary(cut) {
                continue;
            }
            rewrite(&file, &full[..cut], cut as u64 + 1);
            let eff = live::effective_at(&file, &boot);
            if eff.gate_on("linux") == Gate::Active {
                valid += 1;
                assert!(!eff.roots.is_empty(), "enabled without a root at cut {cut}");
                for root in &eff.roots {
                    assert!(
                        ["/srv/a", "/srv/b"]
                            .iter()
                            .any(|s| std::path::Path::new(root).starts_with(s)),
                        "cut {cut}: {root} is outside the startup roots"
                    );
                }
                assert!(eff.max_read_bytes <= 100_000);
            } else {
                assert!(
                    !eff.enabled || eff.roots.is_empty(),
                    "off or no root: {eff:?}"
                );
            }
        }
        assert!(valid >= 1, "the complete file must be valid");
    }

    /// Roots that WIDEN, however spelled (`/etc`, `/`, the parent, a sibling whose name starts with the
    /// root's name, dot-dot, a trailing slash, a symlinked agent.toml), never enter the effective set.
    #[test]
    fn qa_a_live_file_cannot_widen_the_startup_roots_whatever_the_spelling() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("agent.toml");
        let boot = startup(&["/srv/a"]);
        for (version, roots) in [
            vec!["/etc"],
            vec!["/"],
            vec!["/srv"],
            vec!["/srv/ab"],
            vec!["/srv/a/../../etc"],
            vec!["/srv/a/"],
            vec!["/srv/a/.."],
            vec!["/srv/a", "/etc"],
        ]
        .into_iter()
        .enumerate()
        {
            rewrite(&file, &toml_with(true, &roots, ""), version as u64 + 1);
            let eff = live::effective_at(&file, &boot);
            assert!(
                !eff.roots.is_empty() || !eff.is_active(),
                "{roots:?} gave {:?}",
                eff.roots
            );
            assert!(
                eff.roots.iter().all(|r| r == "/srv/a"),
                "{roots:?} gave {:?}",
                eff.roots
            );
        }
        // the followed path is a symlink to a file that asks for more: still narrowed
        let wide = dir.path().join("wide.toml");
        rewrite(&wide, &toml_with(true, &["/srv", "/etc", "/srv/a"], ""), 40);
        let link = dir.path().join("link.toml");
        std::os::unix::fs::symlink(&wide, &link).unwrap();
        let eff = live::effective_at(&link, &boot);
        assert!(eff.roots.iter().all(|r| r == "/srv/a"), "{:?}", eff.roots);
        // a dangling symlink is fail-closed
        let dangling = dir.path().join("dangling.toml");
        std::os::unix::fs::symlink(dir.path().join("nowhere.toml"), &dangling).unwrap();
        assert_eq!(live::effective_at(&dangling, &boot), McpFsConfig::default());
    }

    // ── the contract: additive, both directions ───────────────────────────────────────────────────

    /// `FsReadResponse` and `FsListResponse` as the contract 1.2.0 had them (hand-written mirrors of
    /// the proto at 69b2c447: fields 1..8 and 1..4).
    #[derive(Clone, PartialEq, prost::Message)]
    struct OldReadResponse {
        #[prost(int32, tag = "1")]
        error: i32,
        #[prost(string, tag = "2")]
        detail: String,
        #[prost(bytes = "vec", tag = "3")]
        data: Vec<u8>,
        #[prost(uint64, tag = "4")]
        offset: u64,
        #[prost(uint64, tag = "5")]
        total_size: u64,
        #[prost(uint64, tag = "6")]
        next_offset: u64,
        #[prost(bool, tag = "7")]
        eof: bool,
        #[prost(string, tag = "8")]
        sha256: String,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct OldListResponse {
        #[prost(int32, tag = "1")]
        error: i32,
        #[prost(string, tag = "2")]
        detail: String,
        #[prost(message, repeated, tag = "3")]
        entries: Vec<crate::grpc::proto::FsEntry>,
        #[prost(string, tag = "4")]
        next_cursor: String,
    }

    #[test]
    fn qa_the_1_3_0_fields_are_invisible_to_an_old_reader_and_absent_old_bytes_decode_to_defaults()
    {
        let new_read = FsReadResponse {
            error: 0,
            detail: "reason=x".into(),
            data: b"abc".to_vec(),
            offset: 7,
            total_size: 100,
            next_offset: 10,
            eof: false,
            sha256: "ab".repeat(32),
            mtime_unix: 1_700_000_000,
            mtime_nsec: 123_456_789,
        };
        let old: OldReadResponse = prost::Message::decode(new_read.encode_to_vec().as_slice())
            .expect("an old reader decodes the new bytes");
        assert_eq!(
            (
                old.error,
                old.detail.as_str(),
                old.data.as_slice(),
                old.offset
            ),
            (0, "reason=x", &b"abc"[..], 7)
        );
        assert_eq!((old.total_size, old.next_offset, old.eof), (100, 10, false));
        assert_eq!(old.sha256, "ab".repeat(32));
        let back: FsReadResponse = prost::Message::decode(old.encode_to_vec().as_slice())
            .expect("the new reader decodes the old bytes");
        assert_eq!((back.mtime_unix, back.mtime_nsec), (0, 0));
        assert_eq!(back.data, b"abc");
        let new_list = FsListResponse {
            error: 0,
            detail: String::new(),
            entries: vec![],
            next_cursor: "6162".into(),
            skipped: 9,
        };
        let old: OldListResponse = prost::Message::decode(new_list.encode_to_vec().as_slice())
            .expect("an old reader decodes the new list");
        assert_eq!(old.next_cursor, "6162");
        let back: FsListResponse = prost::Message::decode(old.encode_to_vec().as_slice()).unwrap();
        assert_eq!(back.skipped, 0);
        // a default 1.3.0 field is not encoded at all: the bytes equal what 1.2.0 would send
        let plain = FsReadResponse {
            data: b"x".to_vec(),
            ..Default::default()
        };
        let old_plain = OldReadResponse {
            data: b"x".to_vec(),
            ..Default::default()
        };
        assert_eq!(plain.encode_to_vec(), old_plain.encode_to_vec());
    }
}

// ── VEZHA-25 A2 QA-fix batch: the kernel gate, the token first, the log limit, the live re-pin ─────

mod fix_a2 {
    use super::*;
    use crate::grpc::proto::FsStatRequest;

    fn stat_command(id: &str, path: &str, roots: &[String]) -> Command {
        let req = FsStatRequest {
            path: path.to_string(),
            roots: roots.to_vec(),
        };
        Command {
            command_id: id.to_string(),
            command_type: CommandType::FsStat as i32,
            params: std::collections::HashMap::from([(
                "req".to_string(),
                base64::engine::general_purpose::STANDARD.encode(req.encode_to_vec()),
            )]),
        }
    }

    fn probe_command() -> Command {
        Command {
            command_id: "probe".to_string(),
            command_type: CommandType::McpProbe as i32,
            params: Default::default(),
        }
    }

    fn done(routed: Option<Routed>) -> CommandResult {
        match routed {
            Some(Routed::Done(result)) => result,
            Some(Routed::Run(_)) => panic!("the command was meant to be answered at the gate"),
            None => panic!("not a file command"),
        }
    }

    // ── QA-F2: a kernel without openat2 is not served ─────────────────────────────────────────────

    #[test]
    fn without_openat2_every_file_command_answers_unsupported_platform_with_its_reason() {
        let sb = Sandbox::new();
        sb.write("f.txt", b"x");
        let cfg = active(&sb);
        for (command, kind) in [
            (read_command("r", &sb.path("f.txt"), &sb.roots()), "read"),
            (list_command("l", &sb.root_str(), &sb.roots()), "list"),
            (stat_command("s", &sb.path("f.txt"), &sb.roots()), "stat"),
        ] {
            let result = done(route_with(&cfg, &command, "linux", false));
            assert!(!result.success, "{kind}");
            assert_eq!(result.error, "mcp_fs_unsupported_platform", "{kind}");
            let detail = match kind {
                "read" => decode::<FsReadResponse>(&result).detail,
                "list" => decode::<FsListResponse>(&result).detail,
                _ => decode::<FsStatResponse>(&result).detail,
            };
            assert_eq!(detail, "reason=no_openat2", "{kind}");
            let code = match kind {
                "read" => decode::<FsReadResponse>(&result).error,
                "list" => decode::<FsListResponse>(&result).error,
                _ => decode::<FsStatResponse>(&result).error,
            };
            assert_eq!(code, FsErrorCode::UnsupportedPlatform as i32, "{kind}");
            // and with the kernel's openat2 the same command is not stopped at the gate
            assert!(
                matches!(
                    route_with(&cfg, &command, "linux", true),
                    Some(Routed::Run(_))
                ),
                "{kind}"
            );
        }
    }

    #[test]
    fn without_openat2_the_probe_says_unsupported_and_the_capability_is_not_advertised() {
        let sb = Sandbox::new();
        let cfg = active(&sb);
        let without =
            decode::<McpProbeResponse>(&done(route_with(&cfg, &probe_command(), "linux", false)));
        assert!(!without.platform_supported);
        assert!(without.capabilities.is_empty());
        let with =
            decode::<McpProbeResponse>(&done(route_with(&cfg, &probe_command(), "linux", true)));
        assert!(with.platform_supported);
        assert_eq!(with.capabilities, vec![CAPABILITY_FS_V1.to_string()]);
        assert_eq!(
            capabilities_with(&cfg, "linux", false),
            Vec::<String>::new()
        );
        assert_eq!(capabilities_with(&cfg, "linux", true).len(), 1);
        assert_eq!(gate_with(&cfg, "linux", false), Gate::UnsupportedPlatform);
        assert_eq!(gate_with(&cfg, "linux", true), Gate::Active);
        // the kernel does not matter on another operating system or to a feature that is off
        assert_eq!(gate_with(&cfg, "windows", true), Gate::UnsupportedPlatform);
        let off = McpFsConfig::default();
        assert_eq!(gate_with(&off, "linux", false), Gate::Disabled);
        let result = done(route_with(
            &off,
            &read_command("r", "/x", &["/x".to_string()]),
            "linux",
            false,
        ));
        assert_eq!(result.error, ERROR_DISABLED);
        assert!(result.output.is_empty());
        // another operating system keeps its own answer (no typed body, as before)
        let result = done(route_with(
            &cfg,
            &read_command("r", "/x", &["/x".to_string()]),
            "windows",
            true,
        ));
        assert_eq!(result.error, "mcp_fs_unsupported_platform");
        assert!(result.output.is_empty());
    }

    // ── TL review F4 (D5): no /proc, no service ───────────────────────────────────────────────────

    /// Forces "no /proc" on this thread for the length of a test (the thread-local of the system-call
    /// module: mounting is not possible in the test environment).
    struct NoProc;
    impl NoProc {
        fn on() -> Self {
            super::super::sys::PROC_OVERRIDE.with(|c| c.set(Some(false)));
            Self
        }
    }
    impl Drop for NoProc {
        fn drop(&mut self) {
            super::super::sys::PROC_OVERRIDE.with(|c| c.set(None));
        }
    }

    #[test]
    fn without_proc_the_capability_is_not_advertised_and_the_probe_says_unsupported() {
        let sb = Sandbox::new();
        let cfg = active(&sb);
        // with /proc: served, advertised
        assert_eq!(capabilities(&cfg), vec![CAPABILITY_FS_V1.to_string()]);
        let _no_proc = NoProc::on();
        assert!(!host_openat2());
        assert!(capabilities(&cfg).is_empty(), "mcp_fs_v1 without /proc");
        let probe = decode::<McpProbeResponse>(&done(route(&cfg, &probe_command(), "linux")));
        assert!(!probe.platform_supported);
        assert!(probe.capabilities.is_empty());
        assert_eq!(
            gate_with(&cfg, "linux", host_openat2()),
            Gate::UnsupportedPlatform
        );
    }

    #[test]
    fn without_proc_every_file_command_answers_unsupported_platform_with_reason_no_proc() {
        let sb = Sandbox::new();
        sb.write("f.txt", b"x");
        let cfg = active(&sb);
        let _no_proc = NoProc::on();
        for (command, kind) in [
            (read_command("r", &sb.path("f.txt"), &sb.roots()), "read"),
            (list_command("l", &sb.root_str(), &sb.roots()), "list"),
            (stat_command("s", &sb.path("f.txt"), &sb.roots()), "stat"),
        ] {
            let result = done(route(&cfg, &command, "linux"));
            assert!(!result.success, "{kind}");
            assert_eq!(result.error, "mcp_fs_unsupported_platform", "{kind}");
            let (code, detail) = match kind {
                "read" => {
                    let r = decode::<FsReadResponse>(&result);
                    (r.error, r.detail)
                }
                "list" => {
                    let r = decode::<FsListResponse>(&result);
                    (r.error, r.detail)
                }
                _ => {
                    let r = decode::<FsStatResponse>(&result);
                    (r.error, r.detail)
                }
            };
            assert_eq!(code, FsErrorCode::UnsupportedPlatform as i32, "{kind}");
            assert_eq!(detail, "reason=no_proc", "{kind}");
        }
        // the engine itself refuses too (a request that got past the gate, a /proc that went away)
        let policy = sb.policy(fs::ResolveMode::Auto);
        let r = read_with(
            &policy,
            &fs::SystemEnv,
            &sb.roots(),
            &sb.path("f.txt"),
            0,
            0,
            false,
        );
        assert_read_refused(&r, FsErrorCode::UnsupportedPlatform, "no_proc");
    }

    #[test]
    fn the_start_error_for_a_host_without_proc_is_one_line_naming_proc() {
        let sb = Sandbox::new();
        let cfg = active(&sb);
        let message = startup_error_for(&cfg, "linux", true, false).expect("an error");
        for needle in ["/proc", "mcp_fs_unsupported_platform", "no_proc"] {
            assert!(message.contains(needle), "{needle} in {message}");
        }
        assert!(!message.contains(&sb.root_str()), "no path in the line");
        assert_eq!(startup_error_for(&cfg, "linux", true, true), None);
        assert_eq!(startup_error_for(&cfg, "windows", true, false), None);
        assert_eq!(
            startup_error_for(&McpFsConfig::default(), "linux", true, false),
            None,
            "a feature that is off has nothing to report"
        );
        // without /proc the missing /proc is what is reported, not the kernel
        assert!(startup_error_for(&cfg, "linux", false, false)
            .unwrap()
            .contains("no_proc"));
    }

    #[test]
    fn the_start_error_names_the_kernel_requirement_and_exists_only_where_it_applies() {
        let sb = Sandbox::new();
        let cfg = active(&sb);
        let message = startup_error_with(&cfg, "linux", false).expect("an error");
        for needle in [
            "openat2",
            "Linux >= 5.6",
            "mcp_fs_unsupported_platform",
            "no_openat2",
        ] {
            assert!(message.contains(needle), "{needle} in {message}");
        }
        assert!(
            !message.contains(&sb.root_str()),
            "no path in the line (the root is operator data)"
        );
        assert_eq!(startup_error_with(&cfg, "linux", true), None);
        assert_eq!(startup_error_with(&cfg, "windows", false), None);
        assert_eq!(
            startup_error_with(&McpFsConfig::default(), "linux", false),
            None,
            "a feature that is off has nothing to report"
        );
    }

    /// The probe of the real kernel: the one the agent acts on. Under a seccomp profile that answers
    /// `ENOSYS` (the QA recipe) it is false, and then the engine answers `unsupported_platform` for real.
    #[test]
    fn the_probe_agrees_with_a_raw_openat2_call_and_the_engine_follows_it() {
        let dot = c".";
        // SAFETY: a plain open of `/` and a raw syscall with a valid `open_how` of three u64.
        let raw = unsafe {
            let root = libc::open(c"/".as_ptr(), libc::O_PATH | libc::O_DIRECTORY);
            assert!(root >= 0);
            let how: [u64; 3] = [(libc::O_PATH | libc::O_DIRECTORY) as u64, 0, 0x08];
            let ret = libc::syscall(libc::SYS_openat2, root, dot.as_ptr(), how.as_ptr(), 24usize);
            libc::close(root);
            if ret >= 0 {
                libc::close(ret as i32);
            }
            ret >= 0
        };
        assert_eq!(super::super::sys::openat2_supported(), raw);
        let sb = Sandbox::new();
        sb.write("f.txt", b"served");
        let policy = strict_policy_for(&[&sb.root_str()], fs::ResolveMode::Auto);
        let r = read_with(
            &policy,
            &fs::SystemEnv,
            &sb.roots(),
            &sb.path("f.txt"),
            0,
            0,
            false,
        );
        if raw {
            assert_ok(&r);
        } else {
            assert_read_refused(&r, FsErrorCode::UnsupportedPlatform, "no_openat2");
        }
    }

    #[test]
    fn a_simulated_kernel_without_openat2_does_no_file_work_at_all() {
        let sb = Sandbox::new();
        sb.write("f.txt", b"x");
        let policy = strict_policy_for(&[&sb.root_str()], fs::ResolveMode::NoOpenat2);
        let touched = Arc::new(AtomicU64::new(0));
        let hook = {
            let touched = touched.clone();
            Hook(move |_point| {
                touched.fetch_add(1, Ordering::SeqCst);
            })
        };
        let r = read_with(&policy, &hook, &sb.roots(), &sb.path("f.txt"), 0, 0, false);
        assert_read_refused(&r, FsErrorCode::UnsupportedPlatform, "no_openat2");
        let st = fs::stat(
            &policy,
            &hook,
            &crate::grpc::proto::FsStatRequest {
                path: sb.path("f.txt"),
                roots: sb.roots(),
            },
        );
        assert_refused(
            st.error,
            &st.detail,
            FsErrorCode::UnsupportedPlatform,
            "no_openat2",
        );
        let l = fs::list(
            &policy,
            &hook,
            &FsListRequest {
                path: sb.root_str(),
                cursor: String::new(),
                limit: 0,
                roots: sb.roots(),
            },
        );
        assert_refused(
            l.error,
            &l.detail,
            FsErrorCode::UnsupportedPlatform,
            "no_openat2",
        );
        assert_eq!(
            touched.load(Ordering::SeqCst),
            0,
            "no point of the engine was reached"
        );
    }

    // ── QA-L1 / brief (a): the token is the first thing a command pays ────────────────────────────

    fn garbage_read() -> Command {
        Command {
            command_id: "garbage".to_string(),
            command_type: CommandType::FsRead as i32,
            // not base64: decoding it would answer `bad_request`
            params: std::collections::HashMap::from([("req".to_string(), "!!!".to_string())]),
        }
    }

    #[tokio::test]
    async fn an_empty_bucket_answers_busy_before_the_request_is_decoded() {
        let sb = Sandbox::new();
        let cfg = active(&sb);
        let runner = Runner::new(limits(4, 2, 0, 0), ManualClock::new());
        let before = counters().busy;
        for command in [
            garbage_read(),
            read_command("r", &sb.path("f.txt"), &sb.roots()),
            list_command("l", &sb.root_str(), &sb.roots()),
        ] {
            let kind = command.command_type;
            let result = answer_on(&runner, &cfg, command, "linux", true)
                .await
                .expect("an answer");
            assert_eq!(result.error, "mcp_fs_busy", "type {kind}");
            let detail = if kind == CommandType::FsList as i32 {
                decode::<FsListResponse>(&result).detail
            } else {
                decode::<FsReadResponse>(&result).detail
            };
            assert_eq!(detail, "reason=rate");
        }
        assert!(counters().busy >= before + 3, "counted as busy");
    }

    #[tokio::test]
    async fn the_token_is_paid_once_and_only_by_a_file_command_of_an_active_agent() {
        let sb = Sandbox::new();
        sb.write("f.txt", b"hello");
        let cfg = active(&sb);
        let runner = Runner::new(limits(4, 2, 1, 0), ManualClock::new());
        // the probe and a switched-off agent pay nothing
        let off = McpFsConfig::default();
        for _ in 0..5 {
            let r = answer_on(&runner, &cfg, probe_command(), "linux", true).await;
            assert!(r.expect("probe").success);
            let r = answer_on(&runner, &off, garbage_read(), "linux", true).await;
            assert_eq!(r.expect("answer").error, ERROR_DISABLED);
            // a kernel without openat2: the gate answers, no token
            let r = answer_on(&runner, &cfg, garbage_read(), "linux", false).await;
            assert_eq!(r.expect("answer").error, "mcp_fs_unsupported_platform");
        }
        // the one token goes to a command that is bad: it still paid (and is `bad_request`) ...
        let r = answer_on(&runner, &cfg, garbage_read(), "linux", true).await;
        assert_eq!(r.expect("answer").error, "mcp_fs_bad_request");
        // ... so the next one, good or bad, is `busy`
        let good = read_command("g", &sb.path("f.txt"), &sb.roots());
        let r = answer_on(&runner, &cfg, good, "linux", true).await;
        assert_eq!(r.expect("answer").error, "mcp_fs_busy");
        // and a command that paid is not charged a second time on its way to the engine
        let runner = Runner::new(limits(4, 2, 1, 0), ManualClock::new());
        let good = read_command("g", &sb.path("f.txt"), &sb.roots());
        let r = answer_on(&runner, &cfg, good, "linux", true)
            .await
            .expect("answer");
        assert!(r.success, "{}", r.error);
    }

    // ── QA-L3: the refusal WARN is limited ─────────────────────────────────────────────────────────

    #[test]
    fn the_warn_gate_allows_one_line_per_key_per_window_and_counts_what_it_held_back() {
        let mut state = WarnState::new();
        let window = WARN_WINDOW_MS;
        assert_eq!(window, 60_000, "one per reason per minute");
        assert_eq!(
            warn_gate(&mut state, "denied|deny_list", 5, window),
            Some(0)
        );
        for t in 6..1000 {
            assert_eq!(warn_gate(&mut state, "denied|deny_list", t, window), None);
        }
        // another reason has its own window
        assert_eq!(
            warn_gate(&mut state, "denied|path_escape", 7, window),
            Some(0)
        );
        assert_eq!(
            warn_gate(&mut state, "denied|deny_list", 60_004, window),
            None
        );
        // a window later the next line says how many were held back since the last one
        assert_eq!(
            warn_gate(&mut state, "denied|deny_list", 60_005, window),
            Some(994 + 1)
        );
        assert_eq!(
            warn_gate(&mut state, "denied|deny_list", 60_006, window),
            None
        );
        // a window of 0 (the test build's default) never holds a line back
        assert_eq!(warn_gate(&mut state, "k", 1, 0), Some(0));
        assert_eq!(warn_gate(&mut state, "k", 1, 0), Some(0));
        // the table is bounded: a flood of new keys cannot grow it
        for n in 0..10_000 {
            let _ = warn_gate(&mut state, &format!("key-{n}"), 1, window);
        }
        assert!(state.len() <= 256);
    }

    #[test]
    fn a_flood_of_refused_requests_writes_one_warn_per_reason_and_counts_the_rest() {
        let sb = Sandbox::new();
        sb.write("ok.txt", b"fine");
        sb.write(".env", b"X=1");
        let cfg = active(&sb);
        let counted = counters().warn_suppressed;
        TEST_WARN_WINDOW_MS.with(|w| w.set(60_000));
        let log = captured(|| {
            for n in 0..200 {
                let denied = read_command(&format!("d{n}"), &sb.path(".env"), &sb.roots());
                assert!(!handle_command(&cfg, &denied).unwrap().success);
            }
            for n in 0..50 {
                let missing = read_command(&format!("m{n}"), &sb.path("nope.txt"), &sb.roots());
                assert!(!handle_command(&cfg, &missing).unwrap().success);
            }
            // a request that works is an INFO line and never limited
            for n in 0..20 {
                let ok = read_command(&format!("o{n}"), &sb.path("ok.txt"), &sb.roots());
                assert!(handle_command(&cfg, &ok).unwrap().success);
            }
        });
        TEST_WARN_WINDOW_MS.with(|w| w.set(0));
        let lines = |needle: &str| {
            log.lines()
                .filter(|l| l.contains("mcp_fs request") && l.contains(needle))
                .count()
        };
        assert_eq!(lines("reason=deny_list"), 1, "{log}");
        assert_eq!(lines("reason=not_found"), 1, "{log}");
        assert_eq!(lines("outcome=ok"), 20, "{log}");
        assert!(log.contains("suppressed_since_last=0"), "{log}");
        assert_eq!(
            counters().warn_suppressed - counted,
            199 + 49,
            "counted, not logged"
        );
    }

    // ── TL review F3: a live narrowing pins nothing again ─────────────────────────────────────────

    /// The startup roots are pinned when the stream starts and are never pinned again because
    /// `agent.toml` changed (the QA-fix batch cleared every pin on a change, so a root swapped for a
    /// symlink before an unrelated edit of the file was blessed). The pin of the startup root outlives a
    /// narrowing and a restore of the file; the narrowed root is judged against it.
    #[test]
    fn a_change_of_agent_toml_does_not_pin_the_startup_roots_again() {
        let sb = Sandbox::new();
        sb.write("logs/ok.txt", b"fine");
        let startup_cfg = active(&sb);
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("agent.toml");
        rewrite(&file, &toml_with(true, &[&sb.root_str()], ""), 1);
        assert_eq!(live::effective_at(&file, &startup_cfg), startup_cfg);
        // the stream starts: the startup roots are pinned (a private pin table, not the agent's)
        let policy = policy_for(&[&sb.root_str()], fs::ResolveMode::Auto);
        policy.pin_roots();
        // an operator edit narrows to a sub-directory: the effective roots are the narrower ones
        let logs = sb.path("logs");
        rewrite(&file, &toml_with(true, &[&logs], ""), 2);
        let narrowed = live::effective_at(&file, &startup_cfg);
        assert_eq!(narrowed.roots, vec![logs.clone()]);
        // the root is swapped for another directory (a new inode) after the start and BEFORE the edit
        // of the file is looked at: nothing may bless it
        std::fs::rename(&sb.root, sb.base.join("root.old")).unwrap();
        std::fs::create_dir_all(sb.root.join("logs")).unwrap();
        std::fs::write(sb.root.join("logs/ok.txt"), b"swapped").unwrap();
        rewrite(&file, &toml_with(true, &[&logs], ""), 3);
        let narrowed = live::effective_at(&file, &startup_cfg);
        // the policy of a request after the narrowing: the narrowed roots, the SAME pins
        let mut narrowed_policy = policy.clone();
        narrowed_policy.host_roots = narrowed.roots.clone();
        let r = fs::read(
            &narrowed_policy,
            &fs::SystemEnv,
            &crate::grpc::proto::FsReadRequest {
                path: format!("{logs}/ok.txt"),
                roots: vec![logs.clone()],
                ..Default::default()
            },
        );
        assert_eq!(r.error, FsErrorCode::Denied as i32, "{}", r.detail);
        assert_eq!(r.detail, "reason=root_changed");
        assert!(r.data.is_empty());
    }
}
