//! Directory integrity monitoring (Total plan, AIDE-style).
//!
//! # Design
//!
//! * **Multi-watch**. A server can configure N watches, each with its own
//!   directory, include/exclude patterns, baseline, and rolling snapshots.
//!   Each watch is one UUID-named subdirectory:
//!
//!   ```text
//!   {config_dir}/integrity/
//!     {watch_id}/
//!       config.json                   # {id, name, path, includes, excludes, ...}
//!       baseline.tsv.gz               # frozen — deleted only on reset_baseline
//!       snapshots/
//!         20260422T040000Z.tsv.gz     # rolling — retention 30 days
//!   ```
//!
//! * **Migration**. Agents upgrading from v0.7.x (single-watch layout with
//!   `watch.json` + `baseline.tsv.gz` + `snapshots/` at the integrity
//!   root) have their existing data moved into a UUID subdirectory with
//!   display name = path basename. No data is lost or re-scanned.
//!
//! * **Pattern filter**. Each watch has two lists in gitignore-style
//!   glob syntax:
//!   * `includes` (default `["**"]`) — file must match at least one
//!   * `excludes` (default `[]`)    — file must not match any
//!   Patterns are matched against the watch-relative path with `/`
//!   separators. Blank lines and lines starting with `#` are skipped.
//!   (Negation with `!` is not supported in this release — document
//!   follow-up.) Backed by the `globset` crate.
//!
//! * **Snapshot file format** — one line per regular file, sorted by path:
//!
//!   ```text
//!   <sha256-hex>\t<size-bytes>\t<relative-path>\n
//!   ```
//!
//! * Hashing: SHA-256 only, streamed in 64 KiB reads. Every file
//!   re-hashed on every snapshot — catches content tampering that
//!   preserves metadata.
//!
//! * Scheduling: background task on 4-hour cadence walks every
//!   configured watch in turn. First run per-watch builds the baseline.
//!   Subsequent runs write timestamped snapshots + sweep anything
//!   older than 30 days (baseline exempt).
//!
//! * Diff: unchanged — lifecycle START/STATUS/FETCH/DELETE keyed by a
//!   server-local report_id. `START` now takes a `watch_id`.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use globset::{Glob, GlobSet, GlobSetBuilder};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::clock::{self, Timestamp};

// ──────────────────────────────────────────────────────────────────────
// Constants
// ──────────────────────────────────────────────────────────────────────

const SNAPSHOT_CADENCE_SECS: u64 = 4 * 60 * 60; // 4 h
const RETENTION_DAYS: i64 = 30;
const HASH_READ_BUF: usize = 64 * 1024;
const DIFF_CHUNK_MAX_BYTES: usize = 2 * 1024 * 1024;

// ──────────────────────────────────────────────────────────────────────
// Identifier validation (TASK-040-A)
// ──────────────────────────────────────────────────────────────────────
//
// Every cloud-supplied identifier that becomes part of a filesystem path
// MUST pass through one of these gates. Without them, a value like
// `watch_id = "../../../etc"` lets `Store::new` build
// `/var/lib/vezha/integrity/../../../etc`, and `cmd_watch_delete` then
// `fs::remove_dir_all`s the resolved target — host wipe by anyone who
// can issue a command. We assume an untrusted control plane and
// validate at the agent boundary (defence in depth — the cloud should
// never send malformed IDs, but we don't trust it).

/// True if `s` is a 36-char canonical UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`,
/// lowercase hex, dash positions fixed). Anything else — slashes,
/// dots, NULs, uppercase, wrong length — is rejected.
fn is_safe_uuid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    for (i, b) in s.as_bytes().iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if *b != b'-' {
                    return false;
                }
            }
            _ => {
                let is_lower_hex = matches!(b, b'0'..=b'9' | b'a'..=b'f');
                if !is_lower_hex {
                    return false;
                }
            }
        }
    }
    true
}

/// True if `s` is the literal `"baseline"` or a snapshot timestamp in
/// `YYYYMMDDTHHMMSSZ` shape (16 chars, all digits except the `T` at
/// position 8 and `Z` at position 15). Anything else is rejected.
fn is_safe_snapshot_ts(s: &str) -> bool {
    if s == "baseline" {
        return true;
    }
    if s.len() != 16 {
        return false;
    }
    for (i, b) in s.as_bytes().iter().enumerate() {
        match i {
            8 => {
                if *b != b'T' {
                    return false;
                }
            }
            15 => {
                if *b != b'Z' {
                    return false;
                }
            }
            _ => {
                if !b.is_ascii_digit() {
                    return false;
                }
            }
        }
    }
    true
}

/// Standard error JSON for rejected IDs. Kept generic on purpose —
/// "what we expected" is logged, "what we got" is not, so a malicious
/// cloud doesn't get a confirmation oracle.
fn invalid_id_error(field: &str) -> serde_json::Value {
    serde_json::json!({ "ok": false, "error": format!("invalid {field}") })
}

/// The operator's `integrity_allowed_paths` policy for `p`, see [`policy`]: an empty list is the
/// open default, a non-empty one confines by canonical path, and a configuration that cannot be
/// loaded refuses (fail closed). Called when a watch is created or changed, at every snapshot and
/// at every diff.
fn path_policy(p: &Path) -> Result<(), policy::Refusal> {
    policy::check(p)
}

/// [`path_policy`] that also returns what the decision was made against (the canonical allowed
/// directories), so that the walk can verify the directory it opens against the same list (F3).
fn path_confinement(p: &Path) -> Result<policy::Confinement, policy::Refusal> {
    policy::check_confined(p)
}

// ──────────────────────────────────────────────────────────────────────
// Public API
// ──────────────────────────────────────────────────────────────────────

/// Process-wide shutdown signal for the integrity scheduler
/// (TASK-038-G). Wired to the agent's tokio shutdown handler — see
/// `crate::main::shutdown_signal_loop` (or wherever the agent's
/// graceful-stop path lives) which calls `request_shutdown` on
/// SIGTERM / SIGINT. Polled inside the scheduler's sleep loop with a
/// granularity of `SHUTDOWN_POLL_INTERVAL` so a 4 h cadence sleep
/// can still react to a stop request in seconds.
static INTEGRITY_SHUTDOWN: AtomicBool = AtomicBool::new(false);

const SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Signal the integrity scheduler to exit at the next poll. Idempotent;
/// safe to call multiple times. Called from the agent's signal handler.
pub fn request_shutdown() {
    INTEGRITY_SHUTDOWN.store(true, Ordering::Relaxed);
}

pub fn spawn_scheduler() {
    crate::thread_heap::spawn(move || {
        // Migrate on first run after upgrade (no-op on fresh installs).
        if let Err(e) = migrate_legacy_layout() {
            tracing::warn!(%e, "integrity: legacy migration failed (continuing)");
        }
        if INTEGRITY_SHUTDOWN.load(Ordering::Relaxed) {
            return;
        }
        run_cycle_best_effort();
        loop {
            // Sleep in `SHUTDOWN_POLL_INTERVAL` chunks so a stop request
            // doesn't block waiting for the 4 h cadence to elapse.
            let mut remaining = Duration::from_secs(SNAPSHOT_CADENCE_SECS);
            while remaining > Duration::ZERO {
                if INTEGRITY_SHUTDOWN.load(Ordering::Relaxed) {
                    tracing::info!("integrity: scheduler stopping on shutdown signal");
                    return;
                }
                let chunk = remaining.min(SHUTDOWN_POLL_INTERVAL);
                std::thread::sleep(chunk);
                remaining = remaining.saturating_sub(chunk);
            }
            if INTEGRITY_SHUTDOWN.load(Ordering::Relaxed) {
                return;
            }
            run_cycle_best_effort();
        }
    });
}

fn run_cycle_best_effort() {
    // Walk every configured watch; one failure doesn't stop the others.
    let Ok(watches) = list_watches() else { return };
    for watch in watches {
        let Some(_guard) = SnapshotGuard::try_acquire() else {
            tracing::info!("integrity: cycle skipped — snapshot already running");
            break;
        };
        if let Err(e) = run_cycle(&watch) {
            tracing::warn!(watch = %watch.id, %e, "integrity: cycle failed");
        }
        // _guard drops here, releasing SNAPSHOT_IN_FLIGHT.
    }
}

/// Test seam: called by `run_cycle` between the allowlist decision and the walk.
#[cfg(test)]
type Hook = Box<dyn Fn() + Send>;
#[cfg(test)]
static AFTER_DECISION_HOOK: Mutex<Option<Hook>> = Mutex::new(None);

fn run_cycle(watch: &WatchConfig) -> Result<(), String> {
    let store = Store::new(&watch.id);
    store.ensure_layout().map_err(|e| format!("ensure layout: {e}"))?;
    // The policy is checked again here (VEZHA-23 item 4), not only when the watch was created:
    // a path that stopped being allowed is skipped, with the reason recorded, and nothing under it
    // is read; a configuration that cannot be loaded refuses too (fail closed).
    let confine = match path_confinement(&watch.path) {
        Ok(c) => c,
        Err(refusal) => {
            let reason = refusal.reason();
            store.record_skip(&reason);
            tracing::warn!(watch = %watch.id, %reason, "integrity: watch skipped by policy");
            return Err(format!("skipped: {reason}"));
        }
    };
    store.clear_skip();
    // test seam: lets a test change the file system between the decision and the walk (F3)
    #[cfg(test)]
    if let Some(hook) = AFTER_DECISION_HOOK.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        hook();
    }
    let baseline_path = store.baseline_path();
    let filter = watch.filter().map_err(|e| format!("bad patterns: {e}"))?;
    if !baseline_path.exists() {
        tracing::info!(
            watch = %watch.id, path = %watch.path.display(),
            "integrity: writing baseline",
        );
        write_snapshot_confined(&watch.path, &baseline_path, &filter, &confine)?;
    } else {
        let ts = format_snapshot_timestamp(SystemTime::now());
        let out = store.snapshot_path(&ts);
        tracing::info!(
            watch = %watch.id, path = %watch.path.display(), %ts,
            "integrity: writing snapshot",
        );
        write_snapshot_confined(&watch.path, &out, &filter, &confine)?;
    }
    store.retain(RETENTION_DAYS).map_err(|e| format!("retain: {e}"))?;
    Ok(())
}

// ──────────────────────────────────────────────────────────────────────
// Command handlers
// ──────────────────────────────────────────────────────────────────────

pub fn cmd_watch_list() -> serde_json::Value {
    match list_watches() {
        Ok(list) => {
            let arr: Vec<_> = list.iter().map(|w| watch_summary_json(w)).collect();
            serde_json::json!({ "watches": arr })
        }
        Err(e) => serde_json::json!({ "error": e.to_string() }),
    }
}

pub fn cmd_watch_get(watch_id: &str) -> serde_json::Value {
    if !is_safe_uuid(watch_id) {
        return invalid_id_error("watch_id");
    }
    match load_watch(watch_id) {
        Ok(Some(w)) => watch_detail_json(&w),
        Ok(None) => serde_json::json!({ "error": "watch not found" }),
        Err(e) => serde_json::json!({ "error": e.to_string() }),
    }
}

/// Upsert: if `watch_id` is empty/missing, create new; otherwise update.
pub fn cmd_watch_set(
    watch_id: &str,
    path: &str,
    name: &str,
    includes_csv: &str,
    excludes_csv: &str,
) -> serde_json::Value {
    // Empty watch_id means "create new"; otherwise it must be a clean UUID.
    if !watch_id.is_empty() && !is_safe_uuid(watch_id) {
        return invalid_id_error("watch_id");
    }
    let p = PathBuf::from(path);
    if !p.is_absolute() {
        return serde_json::json!({ "ok": false, "error": "path must be absolute" });
    }
    if !p.is_dir() {
        return serde_json::json!({ "ok": false, "error": "path is not a directory (or not readable)" });
    }
    // TASK-040-I — enforce operator-configured allowlist if set.
    // Canonicalise to strip `..` / symlinks before the prefix check
    // so neither obvious traversal nor symlink games defeat it.
    if let Err(refusal) = path_policy(&p) {
        return serde_json::json!({ "ok": false, "error": refusal.reason() });
    }
    let includes = parse_pattern_list(includes_csv, true);
    let excludes = parse_pattern_list(excludes_csv, false);

    // Validate patterns compile before we persist anything.
    if let Err(e) = WatchConfig::build_filter(&includes, &excludes) {
        return serde_json::json!({ "ok": false, "error": format!("invalid pattern: {e}") });
    }

    let now = clock::now();
    let (id, created_at, last_reset_at, baseline_reset) = if watch_id.is_empty() {
        (Uuid::new_v4().to_string(), now, None, false)
    } else {
        match load_watch(watch_id) {
            Ok(Some(existing)) => {
                // If path changes, we must re-baseline — the old baseline
                // references paths under the old root.
                let path_changed = existing.path != p;
                (existing.id, existing.created_at, existing.last_reset_at, path_changed)
            }
            _ => (watch_id.to_string(), now, None, false),
        }
    };
    let name = if name.is_empty() {
        derive_display_name(&p, &id)
    } else {
        name.to_string()
    };

    let watch = WatchConfig {
        id: id.clone(),
        name,
        path: p,
        includes,
        excludes,
        created_at,
        last_reset_at,
    };
    if let Err(e) = watch.save() {
        return serde_json::json!({ "ok": false, "error": e.to_string() });
    }
    if baseline_reset {
        let store = Store::new(&watch.id);
        let _ = store.wipe_snapshots_and_baseline();
    }
    // Kick a cycle for **just this watch** so the baseline / refreshed
    // patterns land without waiting 4 h for the next tick. We do NOT
    // call `run_cycle_best_effort` here — that iterates every configured
    // watch and would hold `SNAPSHOT_IN_FLIGHT` across all of them,
    // blocking the user's "Snapshot now" click for unrelated watches
    // (and even for *this* watch if the directory is large and the
    // initial baseline takes minutes to hash).
    spawn_targeted_cycle(watch.clone());

    serde_json::json!({ "ok": true, "watchId": watch.id, "baselineBuilding": true })
}

/// Spawn a background cycle for a single watch, honouring the global
/// `SNAPSHOT_IN_FLIGHT` guard but only for the duration of *this* watch's
/// work. If the lock is already held, this is a no-op — the running
/// cycle will pick up the new watch on its next iteration (or the 4-h
/// scheduler will).
fn spawn_targeted_cycle(watch: WatchConfig) {
    crate::thread_heap::spawn(move || {
        let Some(_guard) = SnapshotGuard::try_acquire() else {
            tracing::info!(
                watch = %watch.id,
                "integrity: targeted cycle skipped — snapshot already running",
            );
            return;
        };
        if let Err(e) = run_cycle(&watch) {
            tracing::warn!(watch = %watch.id, %e, "integrity: targeted cycle failed");
        }
        // _guard drops at the end of the closure.
    });
}

pub fn cmd_watch_delete(watch_id: &str) -> serde_json::Value {
    if !is_safe_uuid(watch_id) {
        return invalid_id_error("watch_id");
    }
    let store = Store::new(watch_id);
    if !store.root().exists() {
        return serde_json::json!({ "ok": true, "note": "watch did not exist" });
    }
    match fs::remove_dir_all(store.root()) {
        Ok(()) => serde_json::json!({ "ok": true }),
        Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }),
    }
}

pub fn cmd_watch_reset_baseline(watch_id: &str) -> serde_json::Value {
    if !is_safe_uuid(watch_id) {
        return invalid_id_error("watch_id");
    }
    let Ok(Some(mut watch)) = load_watch(watch_id) else {
        return serde_json::json!({ "ok": false, "error": "watch not found" });
    };
    let store = Store::new(watch_id);
    if let Err(e) = store.wipe_snapshots_and_baseline() {
        return serde_json::json!({ "ok": false, "error": format!("wipe: {e}") });
    }
    watch.last_reset_at = Some(clock::now());
    if let Err(e) = watch.save() {
        return serde_json::json!({ "ok": false, "error": format!("save: {e}") });
    }
    spawn_targeted_cycle(watch);
    serde_json::json!({ "ok": true, "baselineBuilding": true })
}

pub fn cmd_snapshot_list(watch_id: &str) -> serde_json::Value {
    if !is_safe_uuid(watch_id) {
        return invalid_id_error("watch_id");
    }
    let store = Store::new(watch_id);
    if !store.root().exists() {
        return serde_json::json!({ "error": "watch not found" });
    }
    match store.list_snapshots() {
        Ok(list) => {
            let arr: Vec<_> = list.into_iter().map(|s| serde_json::json!({
                "timestamp": s.timestamp,
                "isBaseline": s.is_baseline,
                "fileCount": s.file_count,
                "sizeBytes": s.size_bytes,
            })).collect();
            serde_json::json!({ "snapshots": arr })
        }
        Err(e) => serde_json::json!({ "error": e.to_string() }),
    }
}

/// Manual trigger — fire the scheduler cycle immediately for one watch.
pub fn cmd_snapshot_run_now(watch_id: &str) -> serde_json::Value {
    if !is_safe_uuid(watch_id) {
        return invalid_id_error("watch_id");
    }
    let Some(guard) = SnapshotGuard::try_acquire() else {
        return serde_json::json!({ "ok": true, "started": false, "busy": true });
    };
    let id = watch_id.to_string();
    crate::thread_heap::spawn(move || {
        // Move the guard into the spawned thread so it drops there,
        // not when this function returns.
        let _guard = guard;
        if let Ok(Some(w)) = load_watch(&id) {
            let _ = run_cycle(&w);
        }
    });
    serde_json::json!({ "ok": true, "started": true })
}

static SNAPSHOT_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

/// RAII guard for `SNAPSHOT_IN_FLIGHT` (TASK-038-F).
///
/// `try_acquire` returns `Some(SnapshotGuard)` if no scan is currently
/// running, else `None`. The guard's `Drop` clears the flag — so the
/// scheduler can never get permanently wedged by an early return,
/// panic, or future code path that forgets to reset.
///
/// Mirrors the `TunnelGuard` pattern introduced in v1.11.13 for
/// `tunnel_senders`. Replaces the previous bare swap+store pattern
/// where every code path had to remember to reset the flag manually.
struct SnapshotGuard;

impl SnapshotGuard {
    fn try_acquire() -> Option<Self> {
        // SeqCst kept for parity with the original swap so the
        // ordering relative to other atomics in the file (none today,
        // but defensive) is unchanged.
        if SNAPSHOT_IN_FLIGHT.swap(true, Ordering::SeqCst) {
            None
        } else {
            Some(SnapshotGuard)
        }
    }
}

impl Drop for SnapshotGuard {
    fn drop(&mut self) {
        SNAPSHOT_IN_FLIGHT.store(false, Ordering::SeqCst);
    }
}

// ── Diff report lifecycle (same shape as before; now keyed by watch_id too) ──

struct DiffJob {
    temp_path: PathBuf,
    state: Mutex<DiffState>,
    /// When this job was registered. Used to evict abandoned jobs whose
    /// cmd_diff_delete was never received — without this the map (and
    /// /tmp) would grow unboundedly across an agent's lifetime.
    created_at: Instant,
}

enum DiffState {
    Running,
    Done { size_bytes: u64 },
    Error { message: String },
}

static DIFF_JOBS: Mutex<Option<HashMap<String, Arc<DiffJob>>>> = Mutex::new(None);

/// Hard cap on concurrently tracked diff jobs. The UI rarely keeps more than
/// a handful open; once a server has been online for weeks an attacker (or a
/// buggy client that forgets to call DELETE) could otherwise keep filling
/// the map.
const DIFF_JOB_MAX: usize = 100;
/// Drop jobs older than this on the next register call. Six hours is well
/// past any realistic UI session and gives the user time to download the
/// report before it's swept.
const DIFF_JOB_TTL: Duration = Duration::from_secs(6 * 60 * 60);

/// Evict entries older than `DIFF_JOB_TTL`, deleting their temp files.
/// Called from `cmd_diff_start` before inserting a fresh job so the map
/// can't grow without bound across the agent's lifetime.
fn sweep_diff_jobs(map: &mut HashMap<String, Arc<DiffJob>>) {
    let now = Instant::now();
    let mut to_remove: Vec<String> = Vec::new();
    for (id, job) in map.iter() {
        if now.duration_since(job.created_at) > DIFF_JOB_TTL {
            to_remove.push(id.clone());
        }
    }
    for id in to_remove {
        if let Some(job) = map.remove(&id) {
            let _ = fs::remove_file(&job.temp_path);
        }
    }
    // Hard cap as a last line of defence — evict the oldest first.
    while map.len() >= DIFF_JOB_MAX {
        let oldest = map
            .iter()
            .min_by_key(|(_, j)| j.created_at)
            .map(|(k, _)| k.clone());
        match oldest {
            Some(k) => {
                if let Some(job) = map.remove(&k) {
                    let _ = fs::remove_file(&job.temp_path);
                }
            }
            None => break,
        }
    }
}

/// Removes the diff reports (`vezha-integrity-diff-*.json`) and the `.json.tmp` a crash during
/// their write left (VEZHA-23 QA-fix batch 2, F11) from `dir` when they are older than `max_age`.
/// The in-memory job map is gone after a restart, so nothing else would ever remove them; they are
/// 0600, but they hold file paths and hashes and would stay in the temporary directory. Returns
/// how many were removed. Only plain files and links are touched, by name: a link is removed,
/// never its target; other names in the directory are not the sweeper's business.
fn sweep_stale_diff_reports(dir: &Path, max_age: Duration) -> usize {
    let Ok(entries) = fs::read_dir(dir) else { return 0 };
    let mut removed = 0;
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else { continue };
        if !name.starts_with("vezha-integrity-diff-")
            || !(name.ends_with(".json") || name.ends_with(".json.tmp"))
        {
            continue;
        }
        // `DirEntry::metadata` does not follow a link
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_dir() {
            continue;
        }
        let stale = meta
            .modified()
            .ok()
            .and_then(|t| t.elapsed().ok())
            .map(|age| age > max_age)
            .unwrap_or(false);
        if stale && fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// At start-up (`run`, `service`) and when a diff starts: sweep what a crashed or abandoned diff
/// left in the temporary directory (older than [`DIFF_JOB_TTL`]).
pub fn cleanup_stale_diff_reports() {
    let n = sweep_stale_diff_reports(&std::env::temp_dir(), DIFF_JOB_TTL);
    if n > 0 {
        tracing::info!(removed = n, "integrity: removed stale diff report files");
    }
}

fn diff_jobs() -> std::sync::MutexGuard<'static, Option<HashMap<String, Arc<DiffJob>>>> {
    let mut g = DIFF_JOBS.lock().unwrap_or_else(|e| e.into_inner());
    if g.is_none() {
        *g = Some(HashMap::new());
    }
    g
}

pub fn cmd_diff_start(watch_id: &str, from_ts: &str, to_ts: &str) -> serde_json::Value {
    if !is_safe_uuid(watch_id) {
        return invalid_id_error("watch_id");
    }
    if !is_safe_snapshot_ts(from_ts) {
        return invalid_id_error("from_ts");
    }
    if !is_safe_snapshot_ts(to_ts) {
        return invalid_id_error("to_ts");
    }
    let store = Store::new(watch_id);
    if !store.root().exists() {
        return serde_json::json!({ "error": "watch not found" });
    }
    // The policy applies to what a diff returns too (paths and hashes of a tree the operator no
    // longer permits): re-checked here against the watch's recorded path (VEZHA-23 item 4).
    match load_watch(watch_id) {
        Ok(Some(w)) => {
            if let Err(refusal) = path_policy(&w.path) {
                let reason = refusal.reason();
                store.record_skip(&reason);
                tracing::warn!(watch = %watch_id, %reason, "integrity: diff refused by policy");
                return serde_json::json!({ "error": reason });
            }
        }
        _ => return serde_json::json!({ "error": "watch not found" }),
    }
    let from = match store.resolve_snapshot_path(from_ts) {
        Some(p) => p,
        None => return serde_json::json!({ "error": format!("from snapshot not found: {from_ts}") }),
    };
    let to = match store.resolve_snapshot_path(to_ts) {
        Some(p) => p,
        None => return serde_json::json!({ "error": format!("to snapshot not found: {to_ts}") }),
    };

    cleanup_stale_diff_reports();
    let report_id = Uuid::new_v4().to_string();
    let temp_path = std::env::temp_dir().join(format!("vezha-integrity-diff-{report_id}.json"));
    let job = Arc::new(DiffJob {
        temp_path: temp_path.clone(),
        state: Mutex::new(DiffState::Running),
        created_at: Instant::now(),
    });
    {
        let mut g = diff_jobs();
        let map = g.as_mut().unwrap();
        // Sweep stale jobs before inserting so abandoned reports (UI tab
        // closed before DELETE) can't pile up forever.
        sweep_diff_jobs(map);
        map.insert(report_id.clone(), job.clone());
    }

    let from_label = from_ts.to_string();
    let to_label = to_ts.to_string();
    crate::thread_heap::spawn(move || {
        let res = compute_diff(&from, &to, &from_label, &to_label)
            .and_then(|json| write_json(&temp_path, &json));
        let mut g = job.state.lock().unwrap_or_else(|e| e.into_inner());
        match res {
            Ok(size) => *g = DiffState::Done { size_bytes: size },
            Err(e) => {
                *g = DiffState::Error { message: e };
                let _ = fs::remove_file(&job.temp_path);
                // what a failed write left (private, see `write_json`)
                let _ = fs::remove_file(crate::tls::temp_sibling(&job.temp_path));
            }
        }
    });

    serde_json::json!({ "reportId": report_id })
}

pub fn cmd_diff_status(report_id: &str) -> serde_json::Value {
    let g = diff_jobs();
    let Some(job) = g.as_ref().and_then(|m| m.get(report_id)).cloned() else {
        return serde_json::json!({ "status": "unknown", "error": "not found" });
    };
    let s = job.state.lock().unwrap_or_else(|e| e.into_inner());
    match &*s {
        DiffState::Running => serde_json::json!({ "reportId": report_id, "status": "running" }),
        DiffState::Done { size_bytes } => serde_json::json!({
            "reportId": report_id, "status": "done", "sizeBytes": size_bytes,
        }),
        DiffState::Error { message } => serde_json::json!({
            "reportId": report_id, "status": "error", "error": message,
        }),
    }
}

pub fn cmd_diff_fetch(report_id: &str, offset: u64, max_bytes: usize) -> serde_json::Value {
    let max_bytes = max_bytes.clamp(1, DIFF_CHUNK_MAX_BYTES);
    let g = diff_jobs();
    let Some(job) = g.as_ref().and_then(|m| m.get(report_id)).cloned() else {
        return serde_json::json!({ "error": "report not found" });
    };
    {
        let s = job.state.lock().unwrap_or_else(|e| e.into_inner());
        match &*s {
            DiffState::Running => return serde_json::json!({ "error": "report not ready" }),
            DiffState::Error { message } => return serde_json::json!({ "error": message }),
            DiffState::Done { .. } => {}
        }
    }
    drop(g);

    let mut f = match File::open(&job.temp_path) {
        Ok(f) => f,
        Err(e) => return serde_json::json!({ "error": format!("open: {e}") }),
    };
    if let Err(e) = f.seek(SeekFrom::Start(offset)) {
        return serde_json::json!({ "error": format!("seek: {e}") });
    }
    let mut buf = vec![0u8; max_bytes];
    let n = match f.read(&mut buf) {
        Ok(n) => n,
        Err(e) => return serde_json::json!({ "error": format!("read: {e}") }),
    };
    buf.truncate(n);
    let total = fs::metadata(&job.temp_path).map(|m| m.len()).unwrap_or(0);
    let eof = offset + n as u64 >= total;
    let data = base64::engine::general_purpose::STANDARD.encode(&buf);
    serde_json::json!({
        "offset": offset,
        "bytesRead": n,
        "totalBytes": total,
        "eof": eof,
        "data": data,
    })
}

pub fn cmd_diff_delete(report_id: &str) -> serde_json::Value {
    let mut g = diff_jobs();
    let map = g.as_mut().unwrap();
    if let Some(job) = map.remove(report_id) {
        let _ = fs::remove_file(&job.temp_path);
    }
    serde_json::json!({ "ok": true })
}

// ──────────────────────────────────────────────────────────────────────
// Watch config + filter
// ──────────────────────────────────────────────────────────────────────

#[derive(serde::Serialize, serde::Deserialize, Clone)]
struct WatchConfig {
    id: String,
    #[serde(default)]
    name: String,
    path: PathBuf,
    #[serde(default = "default_includes")]
    includes: Vec<String>,
    #[serde(default)]
    excludes: Vec<String>,
    #[serde(rename = "createdAt")]
    created_at: Timestamp,
    #[serde(default, rename = "lastResetAt")]
    last_reset_at: Option<Timestamp>,
}

fn default_includes() -> Vec<String> { vec!["**".to_string()] }

impl WatchConfig {
    fn integrity_root() -> PathBuf {
        // Test builds never see the machine's integrity store: the root is the tempdir of the
        // `test_root::TestRoot` the test holds (VEZHA-23 fix batch, F1), and a test that touches
        // the store without one panics instead of reaching `/etc/vezha`.
        #[cfg(test)]
        return test_root::root();
        #[cfg(not(test))]
        crate::config::AgentConfig::config_dir().join("integrity")
    }

    /// `{integrity root}/{watch id}`. In production this is a plain `join`: the id has been
    /// checked by `is_safe_uuid` in every handler. Test builds confine an id that is not a clean
    /// UUID (a traversal, an absolute path, the empty string) to a directory inside the test root
    /// and record it, so a handler that lost its guard cannot reach a path outside the tempdir.
    fn watch_dir(id: &str) -> PathBuf {
        #[cfg(test)]
        return test_root::confine(&Self::integrity_root(), id);
        #[cfg(not(test))]
        Self::integrity_root().join(id)
    }

    fn config_path(id: &str) -> PathBuf {
        Self::watch_dir(id).join("config.json")
    }

    fn save(&self) -> std::io::Result<()> {
        let p = Self::config_path(&self.id);
        if let Some(dir) = p.parent() {
            fs::create_dir_all(dir)?;
        }
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        write_atomic(&p, &bytes)
    }

    /// Compile this watch's include + exclude lists into a matcher
    /// usable during the filesystem walk.
    fn filter(&self) -> Result<PatternFilter, String> {
        Self::build_filter(&self.includes, &self.excludes)
    }

    fn build_filter(includes: &[String], excludes: &[String]) -> Result<PatternFilter, String> {
        let includes_raw = if includes.is_empty() {
            &default_includes()[..]
        } else {
            includes
        };
        let mut ib = GlobSetBuilder::new();
        for pat in includes_raw {
            let t = pat.trim();
            if t.is_empty() || t.starts_with('#') { continue; }
            ib.add(Glob::new(t).map_err(|e| format!("include `{t}`: {e}"))?);
        }
        let mut eb = GlobSetBuilder::new();
        for pat in excludes {
            let t = pat.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with('!') { continue; }
            eb.add(Glob::new(t).map_err(|e| format!("exclude `{t}`: {e}"))?);
        }
        Ok(PatternFilter {
            includes: ib.build().map_err(|e| e.to_string())?,
            excludes: eb.build().map_err(|e| e.to_string())?,
        })
    }
}

/// Compiled include/exclude matchers for fast per-path evaluation.
struct PatternFilter {
    includes: GlobSet,
    excludes: GlobSet,
}

impl PatternFilter {
    fn matches(&self, rel_path: &str) -> bool {
        if !self.includes.is_match(rel_path) {
            return false;
        }
        !self.excludes.is_match(rel_path)
    }
}

fn parse_pattern_list(csv_or_lines: &str, default_to_star: bool) -> Vec<String> {
    // Accept either newline- or comma-delimited strings from the UI.
    // The UI sends newlines; the gRPC params map is stringly typed so
    // we tolerate either shape without opinion.
    let mut out: Vec<String> = csv_or_lines
        .split(|c: char| c == '\n' || c == ',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .collect();
    if out.is_empty() && default_to_star {
        out.push("**".to_string());
    }
    out
}

fn derive_display_name(path: &Path, fallback_id: &str) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| fallback_id.to_string())
}

fn load_watch(id: &str) -> std::io::Result<Option<WatchConfig>> {
    let p = WatchConfig::config_path(id);
    if !p.exists() {
        return Ok(None);
    }
    let bytes = fs::read(&p)?;
    let w: WatchConfig = serde_json::from_slice(&bytes)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(Some(w))
}

fn list_watches() -> std::io::Result<Vec<WatchConfig>> {
    let root = WatchConfig::integrity_root();
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(&root)?.flatten() {
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let id = match entry.file_name().into_string() {
            Ok(s) => s,
            Err(_) => continue,
        };
        if let Ok(Some(w)) = load_watch(&id) {
            out.push(w);
        }
    }
    out.sort_by_key(|a| a.created_at);
    Ok(out)
}

fn watch_summary_json(w: &WatchConfig) -> serde_json::Value {
    let store = Store::new(&w.id);
    let (file_count, size_bytes) = store.baseline_summary().unwrap_or((0, 0));
    serde_json::json!({
        "id": w.id,
        "name": w.name,
        "path": w.path.display().to_string(),
        "createdAt": clock::to_rfc3339(w.created_at),
        "lastResetAt": w.last_reset_at.map(clock::to_rfc3339),
        "baselineAt": store.baseline_mtime_rfc3339(),
        "fileCount": file_count,
        "sizeBytes": size_bytes,
        "includes": w.includes,
        "excludes": w.excludes,
    })
}

fn watch_detail_json(w: &WatchConfig) -> serde_json::Value {
    // The summary, plus why the last cycle or diff was skipped by the policy (if it was).
    let mut v = watch_summary_json(w);
    if let (Some(obj), Some(skip)) = (v.as_object_mut(), Store::new(&w.id).last_skip()) {
        obj.insert("lastSkip".to_string(), skip);
    }
    v
}

// ──────────────────────────────────────────────────────────────────────
// On-disk store per watch
// ──────────────────────────────────────────────────────────────────────

struct Store {
    root: PathBuf,
}

#[derive(serde::Serialize)]
struct SnapshotListItem {
    timestamp: String,   // "baseline" or ISO-8601 basic UTC
    is_baseline: bool,
    file_count: u64,
    size_bytes: u64,     // on-disk (compressed) size
}

impl Store {
    fn new(watch_id: &str) -> Self {
        Self { root: WatchConfig::watch_dir(watch_id) }
    }

    fn root(&self) -> &Path { &self.root }

    fn baseline_path(&self) -> PathBuf {
        self.root.join("baseline.tsv.gz")
    }

    fn snapshots_dir(&self) -> PathBuf {
        self.root.join("snapshots")
    }

    fn snapshot_path(&self, ts: &str) -> PathBuf {
        self.snapshots_dir().join(format!("{ts}.tsv.gz"))
    }

    fn skip_path(&self) -> PathBuf {
        self.root.join("skipped.json")
    }

    /// Records why the policy skipped this watch (`skipped.json`, private like every file of the
    /// store). Best effort: a failure to record never turns a refusal into a read.
    fn record_skip(&self, reason: &str) {
        let body = serde_json::json!({ "at": clock::to_rfc3339(clock::now()), "reason": reason });
        if let Ok(bytes) = serde_json::to_vec_pretty(&body) {
            let _ = crate::tls::write_atomic(&self.skip_path(), &bytes);
        }
    }

    /// The watch is permitted again: the recorded reason goes.
    fn clear_skip(&self) {
        let _ = fs::remove_file(self.skip_path());
    }

    fn last_skip(&self) -> Option<serde_json::Value> {
        serde_json::from_slice(&fs::read(self.skip_path()).ok()?).ok()
    }

    fn ensure_layout(&self) -> std::io::Result<()> {
        fs::create_dir_all(&self.root)?;
        fs::create_dir_all(self.snapshots_dir())?;
        Ok(())
    }

    fn resolve_snapshot_path(&self, ts: &str) -> Option<PathBuf> {
        if ts == "baseline" {
            let p = self.baseline_path();
            return p.exists().then_some(p);
        }
        let p = self.snapshot_path(ts);
        p.exists().then_some(p)
    }

    fn baseline_mtime_rfc3339(&self) -> Option<String> {
        let p = self.baseline_path();
        let meta = fs::metadata(&p).ok()?;
        let mtime = meta.modified().ok()?;
        Some(clock::to_rfc3339(clock::from_system_time(mtime)))
    }

    fn baseline_summary(&self) -> Option<(u64, u64)> {
        let p = self.baseline_path();
        let size = fs::metadata(&p).ok()?.len();
        let f = File::open(&p).ok()?;
        let reader = BufReader::new(GzDecoder::new(f));
        let count = reader.lines().filter_map(Result::ok).count() as u64;
        Some((count, size))
    }

    fn list_snapshots(&self) -> std::io::Result<Vec<SnapshotListItem>> {
        let mut out: Vec<SnapshotListItem> = Vec::new();
        if self.baseline_path().exists() {
            let size = fs::metadata(self.baseline_path())?.len();
            out.push(SnapshotListItem {
                timestamp: "baseline".into(),
                is_baseline: true,
                file_count: 0,
                size_bytes: size,
            });
        }
        if self.snapshots_dir().exists() {
            let entries = fs::read_dir(self.snapshots_dir())?;
            let mut rolling: Vec<SnapshotListItem> = Vec::new();
            for entry in entries.flatten() {
                let name = entry.file_name().into_string().unwrap_or_default();
                let Some(ts) = name.strip_suffix(".tsv.gz") else { continue };
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                rolling.push(SnapshotListItem {
                    timestamp: ts.to_string(),
                    is_baseline: false,
                    file_count: 0,
                    size_bytes: size,
                });
            }
            rolling.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
            out.extend(rolling);
        }
        Ok(out)
    }

    fn retain(&self, days: i64) -> std::io::Result<()> {
        let dir = self.snapshots_dir();
        if !dir.exists() { return Ok(()) }
        let cutoff = clock::minus_days(clock::now(), days);
        for entry in fs::read_dir(&dir)?.flatten() {
            let name = entry.file_name().into_string().unwrap_or_default();
            let Some(ts) = name.strip_suffix(".tsv.gz") else { continue };
            let Some(dt) = parse_snapshot_timestamp(ts) else { continue };
            if dt < cutoff {
                let _ = fs::remove_file(entry.path());
            }
        }
        Ok(())
    }

    fn wipe_snapshots_and_baseline(&self) -> std::io::Result<()> {
        let b = self.baseline_path();
        if b.exists() { fs::remove_file(&b)?; }
        let d = self.snapshots_dir();
        if d.exists() {
            for e in fs::read_dir(&d)?.flatten() {
                let _ = fs::remove_file(e.path());
            }
        }
        Ok(())
    }
}

// ──────────────────────────────────────────────────────────────────────
// Legacy migration (v0.7.x → v0.8.x)
// ──────────────────────────────────────────────────────────────────────

/// Detect the old single-watch layout (`watch.json` + `baseline.tsv.gz` +
/// `snapshots/` at the integrity root) and relocate it into a UUID-named
/// subdirectory. Preserves the frozen baseline and every rolling snapshot
/// — no rescan, no data loss. Runs every agent startup but is a no-op
/// after the first successful migration.
fn migrate_legacy_layout() -> std::io::Result<()> {
    let root = WatchConfig::integrity_root();
    let legacy_cfg = root.join("watch.json");
    if !legacy_cfg.exists() {
        return Ok(());
    }
    // Legacy schema — same shape as v0.7.x's `Watch`.
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct LegacyWatch {
        path: PathBuf,
        created_at: Timestamp,
        #[serde(default)]
        last_reset_at: Option<Timestamp>,
    }
    let bytes = fs::read(&legacy_cfg)?;
    let legacy: LegacyWatch = match serde_json::from_slice(&bytes) {
        Ok(w) => w,
        Err(e) => {
            tracing::warn!(%e, "integrity migration: legacy watch.json unreadable — leaving in place");
            return Ok(());
        }
    };

    let id = Uuid::new_v4().to_string();
    let target = root.join(&id);
    fs::create_dir_all(&target)?;
    fs::create_dir_all(target.join("snapshots"))?;

    // Write the migrated config.
    let migrated = WatchConfig {
        id: id.clone(),
        name: derive_display_name(&legacy.path, &id),
        path: legacy.path,
        includes: default_includes(),
        excludes: Vec::new(),
        created_at: legacy.created_at,
        last_reset_at: legacy.last_reset_at,
    };
    migrated.save()?;

    // Move baseline + snapshots.
    let legacy_baseline = root.join("baseline.tsv.gz");
    if legacy_baseline.exists() {
        fs::rename(&legacy_baseline, target.join("baseline.tsv.gz"))?;
    }
    let legacy_snaps = root.join("snapshots");
    if legacy_snaps.exists() {
        for entry in fs::read_dir(&legacy_snaps)?.flatten() {
            let dst = target.join("snapshots").join(entry.file_name());
            let _ = fs::rename(entry.path(), dst);
        }
        let _ = fs::remove_dir(&legacy_snaps);
    }
    let _ = fs::remove_file(&legacy_cfg);
    tracing::info!(watch = %id, "integrity migration: legacy single-watch migrated");
    Ok(())
}

// ──────────────────────────────────────────────────────────────────────
// Snapshot writer
// ──────────────────────────────────────────────────────────────────────

#[cfg(test)]
fn write_snapshot(root: &Path, out: &Path, filter: &PatternFilter) -> Result<(), String> {
    write_snapshot_confined(root, out, filter, &policy::Confinement::open())
}

/// [`write_snapshot`] with the allowlist decision of `run_cycle` BOUND to the walk (VEZHA-23
/// QA-fix batch 2, F3; see `walk.rs`): the confinement is verified against the directory the walk
/// really opens, not against a path that was canonicalised a moment earlier.
fn write_snapshot_confined(
    root: &Path,
    out: &Path,
    filter: &PatternFilter,
    confine: &policy::Confinement,
) -> Result<(), String> {
    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
    }
    // The snapshot is compressed in memory (the sorted lines are already all in memory) and
    // written through the private-file writer, so the file exists 0600 from its first byte
    // (VEZHA-23 item 1; it used to be `File::create` with the default mode).
    let gz = {
        let mut w = BufWriter::new(GzEncoder::new(Vec::new(), Compression::default()));
        let mut lines: Vec<String> = walk::collect_lines(root, filter, confine)?;
        lines.sort_by(|a, b| path_of(a).cmp(path_of(b)));
        for line in lines {
            w.write_all(line.as_bytes()).map_err(|e| format!("write: {e}"))?;
            w.write_all(b"\n").map_err(|e| format!("write nl: {e}"))?;
        }
        w.into_inner().map_err(|e| format!("gz flush: {e}"))?
            .finish().map_err(|e| format!("gz finish: {e}"))?
    };
    crate::tls::write_atomic(out, &gz).map_err(|e| format!("write snapshot: {e}"))?;
    Ok(())
}

#[cfg_attr(target_os = "linux", allow(dead_code))] // the Linux walk hashes the handle it opened
fn hash_file(path: &Path) -> std::io::Result<(String, u64)> {
    hash_reader(&mut File::open(path)?)
}

/// SHA-256 and length of what `f` yields (the walk hashes the handle it opened itself).
fn hash_reader(f: &mut File) -> std::io::Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_READ_BUF];
    let mut total: u64 = 0;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 { break }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        write!(hex, "{:02x}", byte).unwrap();
    }
    Ok((hex, total))
}

fn path_of(tsv_line: &str) -> &str {
    let mut parts = tsv_line.splitn(3, '\t');
    parts.next();
    parts.next();
    parts.next().unwrap_or("")
}

// ──────────────────────────────────────────────────────────────────────
// Diff
// ──────────────────────────────────────────────────────────────────────

fn compute_diff(
    from_path: &Path,
    to_path: &Path,
    from_label: &str,
    to_label: &str,
) -> Result<serde_json::Value, String> {
    let start = Instant::now();
    let from = load_snapshot_map(from_path).map_err(|e| format!("load from: {e}"))?;
    let to = load_snapshot_map(to_path).map_err(|e| format!("load to: {e}"))?;

    let mut added: Vec<serde_json::Value> = Vec::new();
    let mut deleted: Vec<serde_json::Value> = Vec::new();
    let mut changed: Vec<serde_json::Value> = Vec::new();

    for (path, (hash, size)) in &to {
        match from.get(path) {
            None => added.push(serde_json::json!({ "path": path, "size": size, "hash": hash })),
            Some((old_hash, old_size)) => {
                if hash != old_hash || size != old_size {
                    changed.push(serde_json::json!({
                        "path": path,
                        "oldSize": old_size, "newSize": size,
                        "oldHash": old_hash, "newHash": hash,
                    }));
                }
            }
        }
    }
    for (path, (hash, size)) in &from {
        if !to.contains_key(path) {
            deleted.push(serde_json::json!({ "path": path, "size": size, "hash": hash }));
        }
    }

    added.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
    changed.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
    deleted.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));

    tracing::info!(
        added = added.len(), changed = changed.len(), deleted = deleted.len(),
        elapsed_ms = start.elapsed().as_millis() as u64,
        "integrity: diff computed",
    );

    Ok(serde_json::json!({
        "from": from_label,
        "to": to_label,
        "addedCount": added.len(),
        "changedCount": changed.len(),
        "deletedCount": deleted.len(),
        "added": added,
        "changed": changed,
        "deleted": deleted,
    }))
}

fn load_snapshot_map(path: &Path) -> std::io::Result<HashMap<String, (String, u64)>> {
    let f = File::open(path)?;
    let reader = BufReader::new(GzDecoder::new(f));
    let mut out: HashMap<String, (String, u64)> = HashMap::new();
    for line in reader.lines() {
        let line = line?;
        let mut parts = line.splitn(3, '\t');
        let Some(hash) = parts.next() else { continue };
        let Some(size_s) = parts.next() else { continue };
        let Some(path) = parts.next() else { continue };
        let size: u64 = size_s.parse().unwrap_or(0);
        out.insert(path.to_string(), (hash.to_string(), size));
    }
    Ok(out)
}

// ──────────────────────────────────────────────────────────────────────
// Helpers
// ──────────────────────────────────────────────────────────────────────

/// The integrity store's writer (watch configs): the agent's one private-file writer,
/// [`crate::tls::write_atomic`] (a 0600 temporary file from its first byte on Unix, flushed,
/// renamed). It used to create the file with the default mode and rely on the 0700 directory
/// (VEZHA-23 F10).
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    crate::tls::write_atomic(path, bytes)
}

/// Writes a diff report. TASK-040-H / VEZHA-23 item 1: the report is written to the shared
/// `/tmp` and holds full file paths and SHA-256 hashes, so it must never be readable by another
/// local user, not even while it is written: it goes through [`crate::tls::write_atomic`], which
/// creates the file 0600 (`OpenOptions::mode`) BEFORE the first byte is written. (Before the fix:
/// `File::create`, write, then `chmod`, a window in which it was world-readable.)
fn write_json(path: &Path, json: &serde_json::Value) -> Result<u64, String> {
    let bytes = serde_json::to_vec(json).map_err(|e| format!("serialise: {e}"))?;
    crate::tls::write_atomic(path, &bytes).map_err(|e| format!("write: {e}"))?;
    Ok(bytes.len() as u64)
}

fn format_snapshot_timestamp(t: SystemTime) -> String {
    clock::format_snapshot(clock::from_system_time(t))
}

fn parse_snapshot_timestamp(ts: &str) -> Option<Timestamp> {
    clock::parse_snapshot(ts)
}

// ──────────────────────────────────────────────────────────────────────
// Tests
// ──────────────────────────────────────────────────────────────────────

mod policy;
mod walk;

#[cfg(test)]
pub(crate) mod qa23_tests;

#[cfg(test)]
mod fix23_tests;

/// Test-only seam (VEZHA-23 fix batch, F1): the integrity store of the tests is a tempdir, never
/// `{config_dir}/integrity`. See `WatchConfig::integrity_root` and `WatchConfig::watch_dir`.
#[cfg(test)]
pub(crate) mod test_root {
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, MutexGuard};

    static ROOT: Mutex<Option<PathBuf>> = Mutex::new(None);
    static UNSAFE_IDS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    /// One test at a time owns the store (the handlers spawn threads, so a thread-local would not do).
    static SERIAL: Mutex<()> = Mutex::new(());

    /// Layout of the tempdir: `{dir}/config/integrity` is the store; `{dir}/config` and `{dir}`
    /// hold what a `../..` id would reach, so a test can plant files there and assert them intact.
    pub(crate) struct TestRoot {
        dir: tempfile::TempDir,
        _serial: MutexGuard<'static, ()>,
    }

    impl TestRoot {
        pub(crate) fn new() -> Self {
            let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("config").join("integrity");
            std::fs::create_dir_all(&root).unwrap();
            *ROOT.lock().unwrap_or_else(|e| e.into_inner()) = Some(root);
            UNSAFE_IDS.lock().unwrap_or_else(|e| e.into_inner()).clear();
            // The active `agent.toml` of the test is a file in the tempdir (an empty allowlist),
            // never the machine's: the allowlist policy fails closed on a missing configuration.
            crate::config::AgentConfig::set_active_path(Some(
                dir.path().join("config").join("agent.toml"),
            ));
            let this = Self {
                dir,
                _serial: serial,
            };
            this.write_agent_toml(&[]);
            this
        }

        /// The `agent.toml` that the policy reads in this test.
        pub(crate) fn agent_toml_path(&self) -> PathBuf {
            self.dir.path().join("config").join("agent.toml")
        }

        /// Writes a valid `agent.toml` with the given `integrity_allowed_paths`.
        pub(crate) fn write_agent_toml(&self, allowed: &[&str]) {
            let mut cfg = crate::config::AgentConfig::new_for_join("https://enrol.test");
            cfg.server_id = "test-server".to_string();
            cfg.integrity_allowed_paths = allowed.iter().map(|s| s.to_string()).collect();
            cfg.save_to(&self.agent_toml_path()).unwrap();
        }

        /// The tempdir that contains the store (and its two parents).
        pub(crate) fn dir(&self) -> &Path {
            self.dir.path()
        }

        /// Every id a path was built from although it is not a clean UUID, since `new`.
        pub(crate) fn unsafe_ids(&self) -> Vec<String> {
            UNSAFE_IDS.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            crate::config::AgentConfig::set_active_path(None);
            *ROOT.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }

    pub(super) fn root() -> PathBuf {
        ROOT.lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .expect("a test touched the integrity store without a test_root::TestRoot")
    }

    pub(super) fn confine(root: &Path, id: &str) -> PathBuf {
        if super::is_safe_uuid(id) {
            return root.join(id);
        }
        UNSAFE_IDS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(id.to_string());
        root.join("__unsafe_id_confined__")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn touch(dir: &Path, rel: &str, body: &[u8]) {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() { fs::create_dir_all(parent).unwrap(); }
        let mut f = File::create(&p).unwrap();
        f.write_all(body).unwrap();
    }

    fn default_filter() -> PatternFilter {
        WatchConfig::build_filter(&default_includes(), &[]).unwrap()
    }

    /// (VEZHA-52 phase 3) A `watch.json` written by an agent built on chrono is read
    /// by this agent and written back byte for byte: the instants are RFC 3339 with
    /// `Z` and a fraction of 0, 3, 6 or 9 digits, and a watch that was never reset
    /// has `lastResetAt: null`.
    #[test]
    fn a_watch_config_of_the_chrono_era_loads_and_saves_unchanged() {
        let written = r#"{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "name": "etc",
  "path": "/etc",
  "includes": [
    "**"
  ],
  "excludes": [],
  "createdAt": "2026-04-22T04:00:00.123456789Z",
  "lastResetAt": "2026-05-01T12:00:00Z"
}"#;
        let pretty = |w: &WatchConfig| String::from_utf8(serde_json::to_vec_pretty(w).unwrap());
        let watch: WatchConfig = serde_json::from_str(written).unwrap();
        assert_eq!(
            clock::to_rfc3339(watch.created_at),
            "2026-04-22T04:00:00.123456789+00:00"
        );
        assert_eq!(
            watch.last_reset_at.map(clock::to_rfc3339).as_deref(),
            Some("2026-05-01T12:00:00+00:00")
        );
        assert_eq!(pretty(&watch).unwrap(), written);

        let never_reset = written.replace(
            r#""lastResetAt": "2026-05-01T12:00:00Z""#,
            r#""lastResetAt": null"#,
        );
        let watch: WatchConfig = serde_json::from_str(&never_reset).unwrap();
        assert!(watch.last_reset_at.is_none());
        assert_eq!(pretty(&watch).unwrap(), never_reset);

        // a file with no lastResetAt at all, and instants with an offset or
        // millisecond digits (older writers, hand edits), also load
        let sparse = r#"{"id":"550e8400-e29b-41d4-a716-446655440000","path":"/etc","createdAt":"2026-04-22T06:00:00.5+02:00"}"#;
        let watch: WatchConfig = serde_json::from_str(sparse).unwrap();
        assert_eq!(
            clock::to_rfc3339(watch.created_at),
            "2026-04-22T04:00:00.500+00:00"
        );
        assert!(watch.last_reset_at.is_none());
        assert_eq!(watch.includes, default_includes());
    }

    #[test]
    fn is_safe_uuid_accepts_canonical() {
        assert!(is_safe_uuid("550e8400-e29b-41d4-a716-446655440000"));
        assert!(is_safe_uuid("00000000-0000-0000-0000-000000000000"));
    }

    #[test]
    fn is_safe_uuid_rejects_path_traversal() {
        // Worst-case host-wipe inputs from TASK-040-A.
        assert!(!is_safe_uuid("../../../../etc"));
        assert!(!is_safe_uuid(".."));
        assert!(!is_safe_uuid("../"));
        assert!(!is_safe_uuid("/etc/passwd"));
        assert!(!is_safe_uuid("550e8400-e29b-41d4-a716-446655440000/.."));
        assert!(!is_safe_uuid("550e8400-e29b-41d4-a716-446655440000\0"));
        // Wrong length, wrong case, missing dashes.
        assert!(!is_safe_uuid(""));
        assert!(!is_safe_uuid("550e8400e29b41d4a716446655440000"));
        assert!(!is_safe_uuid("550E8400-E29B-41D4-A716-446655440000"));
        assert!(!is_safe_uuid("550e8400-e29b-41d4-a716-44665544000")); // 35 chars
    }

    #[test]
    fn is_safe_snapshot_ts_accepts_baseline_and_canonical_ts() {
        assert!(is_safe_snapshot_ts("baseline"));
        assert!(is_safe_snapshot_ts("20260422T040000Z"));
        assert!(is_safe_snapshot_ts("99991231T235959Z"));
    }

    #[test]
    fn is_safe_snapshot_ts_rejects_traversal() {
        assert!(!is_safe_snapshot_ts(""));
        assert!(!is_safe_snapshot_ts("../baseline"));
        assert!(!is_safe_snapshot_ts("..baseline"));
        assert!(!is_safe_snapshot_ts("BASELINE"));
        assert!(!is_safe_snapshot_ts("20260422T040000"));   // no Z
        assert!(!is_safe_snapshot_ts("20260422t040000Z"));  // lowercase t
        assert!(!is_safe_snapshot_ts("../2026/../22"));
    }

    #[test]
    fn snapshot_writes_sorted_tsv_gz() {
        let src = TempDir::new().unwrap();
        let out_dir = TempDir::new().unwrap();
        touch(src.path(), "b.txt", b"bbbb");
        touch(src.path(), "a.txt", b"aaa");
        touch(src.path(), "nested/c.txt", b"cc");

        let out = out_dir.path().join("snap.tsv.gz");
        write_snapshot(src.path(), &out, &default_filter()).expect("write snapshot");

        let lines = read_snapshot_lines(&out);
        let paths: Vec<&str> = lines.iter().map(|l| path_of(l)).collect();
        assert_eq!(paths, vec!["a.txt", "b.txt", "nested/c.txt"]);
    }

    #[test]
    fn pattern_excludes_drop_matching_files() {
        let src = TempDir::new().unwrap();
        let out_dir = TempDir::new().unwrap();
        touch(src.path(), "app.php", b"keep");
        touch(src.path(), "debug.log", b"drop");
        touch(src.path(), "cache/hot.php", b"drop");
        touch(src.path(), "cache/nested/cold.php", b"drop");
        touch(src.path(), "assets/logo.png", b"keep");

        let filter = WatchConfig::build_filter(
            &default_includes(),
            &["*.log".to_string(), "cache/**".to_string()],
        ).unwrap();

        let out = out_dir.path().join("snap.tsv.gz");
        write_snapshot(src.path(), &out, &filter).unwrap();
        let lines = read_snapshot_lines(&out);
        let paths: Vec<&str> = lines.iter().map(|l| path_of(l)).collect();
        assert_eq!(paths, vec!["app.php", "assets/logo.png"]);
    }

    #[test]
    fn pattern_include_narrows_scan_to_selected_globs() {
        let src = TempDir::new().unwrap();
        let out_dir = TempDir::new().unwrap();
        touch(src.path(), "app.php", b"keep");
        touch(src.path(), "lib/util.php", b"keep");
        touch(src.path(), "assets/logo.png", b"drop - not php");
        touch(src.path(), "notes.md", b"drop - not php");

        let filter = WatchConfig::build_filter(
            &["**/*.php".to_string()],
            &[],
        ).unwrap();

        let out = out_dir.path().join("snap.tsv.gz");
        write_snapshot(src.path(), &out, &filter).unwrap();
        let lines = read_snapshot_lines(&out);
        let paths: Vec<&str> = lines.iter().map(|l| path_of(l)).collect();
        assert_eq!(paths, vec!["app.php", "lib/util.php"]);
    }

    #[test]
    fn pattern_list_parser_handles_newlines_and_comments() {
        let parsed = parse_pattern_list(
            "\n*.log\n# comment\ncache/**\n\n",
            false,
        );
        assert_eq!(parsed, vec!["*.log", "cache/**"]);

        // Empty input + default_to_star=true yields **.
        let parsed = parse_pattern_list("", true);
        assert_eq!(parsed, vec!["**"]);
    }

    #[test]
    fn diff_finds_added_changed_deleted_under_excludes() {
        let src = TempDir::new().unwrap();
        let out = TempDir::new().unwrap();
        touch(src.path(), "keep.txt", b"same");
        touch(src.path(), "mod.txt", b"v1");
        touch(src.path(), "gone.txt", b"bye");
        touch(src.path(), "debug.log", b"ignored");   // excluded — should never appear

        let filter = WatchConfig::build_filter(
            &default_includes(),
            &["*.log".to_string()],
        ).unwrap();

        let from = out.path().join("from.tsv.gz");
        write_snapshot(src.path(), &from, &filter).unwrap();

        std::thread::sleep(std::time::Duration::from_millis(10));
        fs::remove_file(src.path().join("gone.txt")).unwrap();
        touch(src.path(), "mod.txt", b"v2_longer");
        touch(src.path(), "new.txt", b"hello");
        touch(src.path(), "other.log", b"still excluded"); // excluded

        let to = out.path().join("to.tsv.gz");
        write_snapshot(src.path(), &to, &filter).unwrap();

        let diff = compute_diff(&from, &to, "from", "to").unwrap();
        assert_eq!(diff["addedCount"].as_u64(), Some(1));
        assert_eq!(diff["changedCount"].as_u64(), Some(1));
        assert_eq!(diff["deletedCount"].as_u64(), Some(1));
        assert_eq!(diff["added"][0]["path"].as_str(), Some("new.txt"));
    }

    #[test]
    fn parse_and_format_snapshot_timestamp_roundtrip() {
        let t = SystemTime::now();
        let s = format_snapshot_timestamp(t);
        let parsed = parse_snapshot_timestamp(&s).expect("roundtrip");
        assert!(clock::unix_secs(parsed).abs_diff(clock::unix_secs(clock::from_system_time(t))) < 2);
    }

    fn read_snapshot_lines(path: &Path) -> Vec<String> {
        let f = File::open(path).unwrap();
        let reader = BufReader::new(GzDecoder::new(f));
        reader.lines().filter_map(Result::ok).collect()
    }
}
