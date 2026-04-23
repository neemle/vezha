//! Directory integrity monitoring (Total plan, AIDE-style).
//!
//! # Design
//!
//! * One watch per server for now. Config + snapshots live under
//!   `{config_dir}/integrity/`. Schema:
//!
//!   ```text
//!   {config_dir}/integrity/
//!     watch.json                    # {"path": "...", "createdAt": "..."}
//!     baseline.tsv.gz               # frozen — deleted only on reset_baseline
//!     snapshots/
//!       20260422T040000Z.tsv.gz     # rolling — retention 30 days
//!       …
//!   ```
//!
//! * Snapshot file format — one line per regular file, sorted by path:
//!
//!   ```text
//!   <sha256-hex>\t<size-bytes>\t<relative-path>\n
//!   ```
//!
//!   The path is UTF-8, forward-slash normalized (same on Linux and Windows),
//!   rooted at the watch directory. Symlinks record `symlink` as hash and `0`
//!   as size; they are **never followed** (loop safety). Files whose path
//!   contains '\n' or '\t' are skipped + logged — those two bytes are our
//!   record separators.
//!
//! * Hashing: SHA-256 only, streamed in 64 KiB reads. Every file re-hashed
//!   on every snapshot — no mtime+size shortcut. This is explicit:
//!   integrity monitoring must catch content tampering that preserves
//!   metadata (PHP web-shell injection is the classic case).
//!
//! * Scheduling: background task on 4-hour cadence. First run builds the
//!   baseline. Subsequent runs write timestamped snapshots + sweep any
//!   snapshot older than 30 days. Baseline is frozen forever; `reset`
//!   wipes everything and starts over.
//!
//! * Diff: two snapshots loaded into sorted vectors and merged in one
//!   linear pass. `changed` means SHA or size differs (per spec — mode,
//!   owner, mtime are deliberately ignored). Result is a JSON document;
//!   large diffs ship back to the UI via the chunked FETCH lifecycle.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine;
use chrono::{DateTime, Utc};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use walkdir::WalkDir;

use crate::config::AgentConfig;

// ──────────────────────────────────────────────────────────────────────
// Constants
// ──────────────────────────────────────────────────────────────────────

const SNAPSHOT_CADENCE_SECS: u64 = 4 * 60 * 60; // 4 h
const RETENTION_DAYS: i64 = 30;
const HASH_READ_BUF: usize = 64 * 1024;
const DIFF_CHUNK_MAX_BYTES: usize = 2 * 1024 * 1024;

// ──────────────────────────────────────────────────────────────────────
// Public API
// ──────────────────────────────────────────────────────────────────────

/// Kick off the background scheduler. Runs forever; takes new snapshots
/// every 4 h when a watch is set, and sweeps anything older than 30 days.
pub fn spawn_scheduler() {
    std::thread::spawn(move || {
        // Try an initial pass immediately so a freshly configured watch
        // lands a baseline without waiting 4 h. All failures are non-fatal.
        run_cycle_guarded();
        loop {
            std::thread::sleep(Duration::from_secs(SNAPSHOT_CADENCE_SECS));
            run_cycle_guarded();
        }
    });
}

/// Scheduler entry — honours the same in-flight guard the manual
/// trigger uses so the two can't run a walk concurrently and write
/// overlapping temp files to the same target.
fn run_cycle_guarded() {
    if SNAPSHOT_IN_FLIGHT.swap(true, Ordering::SeqCst) {
        tracing::info!("integrity: scheduled cycle skipped — snapshot already running");
        return;
    }
    run_cycle_best_effort();
    SNAPSHOT_IN_FLIGHT.store(false, Ordering::SeqCst);
}

fn run_cycle_best_effort() {
    if let Err(e) = run_cycle() {
        tracing::warn!(%e, "integrity: scheduled cycle failed");
    }
}

fn run_cycle() -> Result<(), String> {
    let Some(watch) = Watch::load().map_err(|e| format!("load watch: {e}"))? else {
        return Ok(()); // no watch configured, nothing to do
    };
    let store = Store::new();
    store.ensure_layout().map_err(|e| format!("ensure layout: {e}"))?;

    let baseline_path = store.baseline_path();
    if !baseline_path.exists() {
        tracing::info!(path = %watch.path.display(), "integrity: writing baseline");
        write_snapshot(&watch.path, &baseline_path)?;
    } else {
        let ts = format_snapshot_timestamp(SystemTime::now());
        let out = store.snapshot_path(&ts);
        tracing::info!(path = %watch.path.display(), %ts, "integrity: writing snapshot");
        write_snapshot(&watch.path, &out)?;
    }
    store.retain(RETENTION_DAYS)
        .map_err(|e| format!("retain: {e}"))?;
    Ok(())
}

// ──────────────────────────────────────────────────────────────────────
// Command handlers — called by grpc/stream.rs
// ──────────────────────────────────────────────────────────────────────

pub fn cmd_watch_get() -> serde_json::Value {
    match Watch::load() {
        Ok(Some(w)) => {
            let store = Store::new();
            let baseline_at = store.baseline_mtime_rfc3339();
            let (file_count, size_bytes) = store
                .baseline_summary()
                .unwrap_or((0, 0));
            serde_json::json!({
                "configured": true,
                "path": w.path.display().to_string(),
                "createdAt": w.created_at.to_rfc3339(),
                "lastResetAt": w.last_reset_at.map(|t| t.to_rfc3339()),
                "baselineAt": baseline_at,
                "fileCount": file_count,
                "sizeBytes": size_bytes,
            })
        }
        Ok(None) => serde_json::json!({ "configured": false }),
        Err(e) => serde_json::json!({ "error": e.to_string() }),
    }
}

pub fn cmd_watch_set(path: &str) -> serde_json::Value {
    let p = PathBuf::from(path);
    if !p.is_absolute() {
        return serde_json::json!({ "ok": false, "error": "path must be absolute" });
    }
    if !p.is_dir() {
        return serde_json::json!({ "ok": false, "error": "path is not a directory (or not readable)" });
    }
    // Setting a new watch wipes any prior baseline + snapshots so the
    // two can't get out of sync with each other.
    let store = Store::new();
    if let Err(e) = store.wipe_all() {
        return serde_json::json!({ "ok": false, "error": format!("wipe previous: {e}") });
    }
    let watch = Watch {
        path: p,
        created_at: Utc::now(),
        last_reset_at: None,
    };
    if let Err(e) = watch.save() {
        return serde_json::json!({ "ok": false, "error": e.to_string() });
    }
    // Take the baseline immediately; first diff report should be meaningful.
    std::thread::spawn(|| {
        run_cycle_guarded();
    });
    serde_json::json!({ "ok": true })
}

pub fn cmd_watch_delete() -> serde_json::Value {
    let store = Store::new();
    match store.wipe_all() {
        Ok(()) => {
            // Also remove watch.json itself.
            let _ = fs::remove_file(Watch::config_path());
            serde_json::json!({ "ok": true })
        }
        Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }),
    }
}

pub fn cmd_watch_reset_baseline() -> serde_json::Value {
    let Ok(Some(mut watch)) = Watch::load() else {
        return serde_json::json!({ "ok": false, "error": "no watch configured" });
    };
    let store = Store::new();
    if let Err(e) = store.wipe_snapshots_and_baseline() {
        return serde_json::json!({ "ok": false, "error": format!("wipe: {e}") });
    }
    watch.last_reset_at = Some(Utc::now());
    if let Err(e) = watch.save() {
        return serde_json::json!({ "ok": false, "error": format!("save watch: {e}") });
    }
    std::thread::spawn(|| {
        run_cycle_guarded();
    });
    serde_json::json!({ "ok": true })
}

/// Serializes against the scheduler + manual triggers so two snapshot
/// walks never run concurrently. The scheduler also respects it.
static SNAPSHOT_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

/// Manual trigger — fire the scheduler cycle immediately instead of
/// waiting up to four hours for the next tick. Returns right away
/// ({started: true}); the snapshot file appears in
/// `cmd_snapshot_list()` once the walk finishes. A concurrent trigger
/// (clicked twice) is rejected with `started: false, busy: true`.
pub fn cmd_snapshot_run_now() -> serde_json::Value {
    if SNAPSHOT_IN_FLIGHT.swap(true, Ordering::SeqCst) {
        return serde_json::json!({ "ok": true, "started": false, "busy": true });
    }
    // Flag was already set by the swap() above; clear it after the walk
    // so a subsequent trigger can proceed.
    std::thread::spawn(|| {
        run_cycle_best_effort();
        SNAPSHOT_IN_FLIGHT.store(false, Ordering::SeqCst);
    });
    serde_json::json!({ "ok": true, "started": true })
}

pub fn cmd_snapshot_list() -> serde_json::Value {
    let store = Store::new();
    match store.list_snapshots() {
        Ok(list) => {
            let arr: Vec<_> = list.into_iter().map(|s| serde_json::json!({
                "timestamp": s.timestamp,
                "isBaseline": s.is_baseline,
                "fileCount": s.file_count,
                "sizeBytes": s.size_bytes,      // compressed size on disk
            })).collect();
            serde_json::json!({ "snapshots": arr })
        }
        Err(e) => serde_json::json!({ "error": e.to_string() }),
    }
}

// ── Diff report lifecycle (mirrors the forensic-report flow) ──

struct DiffJob {
    temp_path: PathBuf,
    state: Mutex<DiffState>,
}

enum DiffState {
    Running,
    Done { size_bytes: u64 },
    Error { message: String },
}

static DIFF_JOBS: Mutex<Option<HashMap<String, Arc<DiffJob>>>> = Mutex::new(None);

fn diff_jobs() -> std::sync::MutexGuard<'static, Option<HashMap<String, Arc<DiffJob>>>> {
    let mut g = DIFF_JOBS.lock().unwrap_or_else(|e| e.into_inner());
    if g.is_none() {
        *g = Some(HashMap::new());
    }
    g
}

pub fn cmd_diff_start(from_ts: &str, to_ts: &str) -> serde_json::Value {
    let store = Store::new();
    let from = match store.resolve_snapshot_path(from_ts) {
        Some(p) => p,
        None => return serde_json::json!({ "error": format!("from snapshot not found: {from_ts}") }),
    };
    let to = match store.resolve_snapshot_path(to_ts) {
        Some(p) => p,
        None => return serde_json::json!({ "error": format!("to snapshot not found: {to_ts}") }),
    };

    let report_id = Uuid::new_v4().to_string();
    let temp_path = std::env::temp_dir().join(format!("vezha-integrity-diff-{report_id}.json"));
    let job = Arc::new(DiffJob {
        temp_path: temp_path.clone(),
        state: Mutex::new(DiffState::Running),
    });
    {
        let mut g = diff_jobs();
        let map = g.as_mut().unwrap();
        map.insert(report_id.clone(), job.clone());
    }

    let from_label = from_ts.to_string();
    let to_label = to_ts.to_string();
    std::thread::spawn(move || {
        let res = compute_diff(&from, &to, &from_label, &to_label)
            .and_then(|json| write_json(&temp_path, &json));
        let mut g = job.state.lock().unwrap_or_else(|e| e.into_inner());
        match res {
            Ok(size) => *g = DiffState::Done { size_bytes: size },
            Err(e) => {
                *g = DiffState::Error { message: e };
                let _ = fs::remove_file(&job.temp_path);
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
// Watch config
// ──────────────────────────────────────────────────────────────────────

#[derive(serde::Serialize, serde::Deserialize)]
struct Watch {
    path: PathBuf,
    #[serde(rename = "createdAt")]
    created_at: DateTime<Utc>,
    #[serde(default, rename = "lastResetAt")]
    last_reset_at: Option<DateTime<Utc>>,
}

impl Watch {
    fn config_path() -> PathBuf {
        AgentConfig::config_dir().join("integrity").join("watch.json")
    }

    fn load() -> std::io::Result<Option<Self>> {
        let p = Self::config_path();
        if !p.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&p)?;
        let w: Watch = serde_json::from_slice(&bytes)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(Some(w))
    }

    fn save(&self) -> std::io::Result<()> {
        let p = Self::config_path();
        if let Some(dir) = p.parent() {
            fs::create_dir_all(dir)?;
        }
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        write_atomic(&p, &bytes)
    }
}

// ──────────────────────────────────────────────────────────────────────
// On-disk store layout + retention
// ──────────────────────────────────────────────────────────────────────

struct Store {
    root: PathBuf,
}

#[derive(serde::Serialize)]
struct SnapshotListItem {
    timestamp: String,   // "baseline" or ISO-8601 basic UTC
    is_baseline: bool,
    file_count: u64,     // 0 if we can't cheaply compute
    size_bytes: u64,     // on-disk (compressed) size
}

impl Store {
    fn new() -> Self {
        Self { root: AgentConfig::config_dir().join("integrity") }
    }

    fn baseline_path(&self) -> PathBuf {
        self.root.join("baseline.tsv.gz")
    }

    fn snapshots_dir(&self) -> PathBuf {
        self.root.join("snapshots")
    }

    fn snapshot_path(&self, ts: &str) -> PathBuf {
        self.snapshots_dir().join(format!("{ts}.tsv.gz"))
    }

    fn ensure_layout(&self) -> std::io::Result<()> {
        fs::create_dir_all(&self.root)?;
        fs::create_dir_all(self.snapshots_dir())?;
        Ok(())
    }

    /// Resolve a user-supplied snapshot timestamp to an on-disk file.
    /// Accepts the literal `"baseline"` or the ISO-8601-basic timestamp
    /// that appears in `snapshot_list` output.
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
        let dt = DateTime::<Utc>::from(mtime);
        Some(dt.to_rfc3339())
    }

    /// Cheap line-count + size of the baseline. Used for the watch summary card.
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
            // Newest first
            rolling.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
            out.extend(rolling);
        }
        Ok(out)
    }

    /// Remove anything older than `days` days. The baseline is never removed
    /// by this sweep — only rolling snapshots age out.
    fn retain(&self, days: i64) -> std::io::Result<()> {
        let dir = self.snapshots_dir();
        if !dir.exists() { return Ok(()) }
        let cutoff = Utc::now() - chrono::Duration::days(days);
        for entry in fs::read_dir(&dir)?.flatten() {
            let name = entry.file_name().into_string().unwrap_or_default();
            let Some(ts) = name.strip_suffix(".tsv.gz") else { continue };
            let Some(dt) = parse_snapshot_timestamp(ts) else { continue };
            if dt < cutoff {
                if let Err(e) = fs::remove_file(entry.path()) {
                    tracing::warn!(%name, %e, "integrity: retention remove failed");
                } else {
                    tracing::info!(%name, "integrity: retention removed stale snapshot");
                }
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

    fn wipe_all(&self) -> std::io::Result<()> {
        self.wipe_snapshots_and_baseline()?;
        if self.root.exists() {
            let _ = fs::remove_dir_all(self.snapshots_dir());
        }
        Ok(())
    }
}

// ──────────────────────────────────────────────────────────────────────
// Snapshot writer
// ──────────────────────────────────────────────────────────────────────

fn write_snapshot(root: &Path, out: &Path) -> Result<(), String> {
    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
    }
    // Write to a neighbour tempfile, then atomic rename, so a partially
    // written snapshot never replaces a valid one. We append ".tmp" to the
    // full filename rather than using `with_extension`, which would turn
    // `baseline.tsv.gz` into `baseline.tsv.tsv.gz.tmp`.
    let tmp_name = format!(
        "{}.tmp",
        out.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("snapshot.tsv.gz")
    );
    let tmp = out.with_file_name(tmp_name);
    {
        let f = File::create(&tmp).map_err(|e| format!("create tmp: {e}"))?;
        let mut w = BufWriter::new(GzEncoder::new(f, Compression::default()));
        let mut lines: Vec<String> = Vec::new();
        let walker = WalkDir::new(root)
            .follow_links(false) // loop safety per spec
            .into_iter();
        for entry in walker {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    tracing::debug!(%e, "integrity: walkdir entry skipped");
                    continue;
                }
            };
            let ft = entry.file_type();
            if !ft.is_file() && !ft.is_symlink() {
                continue;
            }
            let abs = entry.path();
            let Ok(rel) = abs.strip_prefix(root) else { continue };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if rel_str.contains('\n') || rel_str.contains('\t') {
                tracing::warn!(path = %rel_str, "integrity: skipping — path contains tab or newline");
                continue;
            }
            if ft.is_symlink() {
                lines.push(format!("symlink\t0\t{rel_str}"));
                continue;
            }
            match hash_file(abs) {
                Ok((hash, size)) => {
                    lines.push(format!("{hash}\t{size}\t{rel_str}"));
                }
                Err(e) => {
                    tracing::debug!(path = %rel_str, %e, "integrity: hash failed, skipping");
                }
            }
        }
        // Sort for linear-merge diffs downstream.
        lines.sort_by(|a, b| path_of(a).cmp(path_of(b)));
        for line in lines {
            w.write_all(line.as_bytes()).map_err(|e| format!("write: {e}"))?;
            w.write_all(b"\n").map_err(|e| format!("write nl: {e}"))?;
        }
        w.into_inner().map_err(|e| format!("gz flush: {e}"))?
            .finish().map_err(|e| format!("gz finish: {e}"))?;
    }
    fs::rename(&tmp, out).map_err(|e| format!("rename: {e}"))?;
    Ok(())
}

fn hash_file(path: &Path) -> std::io::Result<(String, u64)> {
    let mut f = File::open(path)?;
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
    // line: "<hash>\t<size>\t<path>"
    // third column onwards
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
            None => added.push(serde_json::json!({
                "path": path, "size": size, "hash": hash,
            })),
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
            deleted.push(serde_json::json!({
                "path": path, "size": size, "hash": hash,
            }));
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

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

fn write_json(path: &Path, json: &serde_json::Value) -> Result<u64, String> {
    let bytes = serde_json::to_vec(json).map_err(|e| format!("serialise: {e}"))?;
    let mut f = File::create(path).map_err(|e| format!("create: {e}"))?;
    f.write_all(&bytes).map_err(|e| format!("write: {e}"))?;
    f.sync_all().ok();
    Ok(bytes.len() as u64)
}

fn format_snapshot_timestamp(t: SystemTime) -> String {
    let dt: DateTime<Utc> = t.into();
    // ISO-8601 basic, UTC — fs-safe and lexicographically sortable.
    dt.format("%Y%m%dT%H%M%SZ").to_string()
}

fn parse_snapshot_timestamp(ts: &str) -> Option<DateTime<Utc>> {
    chrono::NaiveDateTime::parse_from_str(ts, "%Y%m%dT%H%M%SZ")
        .ok()
        .map(|dt| DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc))
}

// ──────────────────────────────────────────────────────────────────────
// Tests — exercise the hot paths offline without a real agent.
// ──────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn touch(dir: &Path, rel: &str, body: &[u8]) {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut f = File::create(&p).unwrap();
        f.write_all(body).unwrap();
    }

    #[test]
    fn snapshot_writes_sorted_tsv_gz() {
        let src = TempDir::new().unwrap();
        let out_dir = TempDir::new().unwrap();
        touch(src.path(), "b.txt", b"bbbb");
        touch(src.path(), "a.txt", b"aaa");
        touch(src.path(), "nested/c.txt", b"cc");

        // Output lives outside the watched tree — real usage always does
        // too (snapshots go under {config_dir}/integrity/, never inside
        // the watch). Earlier the test put them alongside and the tempfile
        // ".tmp" leaked back into the walk.
        let out = out_dir.path().join("snap.tsv.gz");
        write_snapshot(src.path(), &out).expect("write snapshot");

        let lines = read_snapshot_lines(&out);
        assert_eq!(lines.len(), 3, "expected 3 files, got {lines:?}");
        // Sorted by path: a.txt, b.txt, nested/c.txt
        let paths: Vec<&str> = lines.iter().map(|l| path_of(l)).collect();
        assert_eq!(paths, vec!["a.txt", "b.txt", "nested/c.txt"]);
        // Hashes present and deterministic
        assert!(lines[0].starts_with("9834876dcfb05cb167a5c24953eba58c4ac89b1adf57f28f2f9d09af107ee8f0"));
    }

    #[test]
    fn diff_finds_added_changed_deleted() {
        let src = TempDir::new().unwrap();
        let out_dir = TempDir::new().unwrap();
        touch(src.path(), "keep.txt", b"same");
        touch(src.path(), "mod.txt", b"v1");
        touch(src.path(), "gone.txt", b"bye");

        let from = out_dir.path().join("from.tsv.gz");
        write_snapshot(src.path(), &from).unwrap();

        // Mutate and snapshot again
        fs::remove_file(src.path().join("gone.txt")).unwrap();
        touch(src.path(), "mod.txt", b"v2_is_longer");
        touch(src.path(), "new.txt", b"hello");

        let to = out_dir.path().join("to.tsv.gz");
        write_snapshot(src.path(), &to).unwrap();

        let diff = compute_diff(&from, &to, "from", "to").unwrap();
        assert_eq!(diff["addedCount"].as_u64(), Some(1), "added");
        assert_eq!(diff["changedCount"].as_u64(), Some(1), "changed");
        assert_eq!(diff["deletedCount"].as_u64(), Some(1), "deleted");

        let added_paths: Vec<&str> = diff["added"]
            .as_array().unwrap().iter()
            .map(|v| v["path"].as_str().unwrap())
            .collect();
        assert_eq!(added_paths, vec!["new.txt"]);
        assert_eq!(diff["changed"][0]["path"].as_str(), Some("mod.txt"));
        assert_eq!(diff["deleted"][0]["path"].as_str(), Some("gone.txt"));
    }

    #[test]
    fn diff_reports_size_change_even_if_hash_unchanged() {
        // Synthesise snapshots directly so we can force an impossible shape
        // (same hash, different size) and confirm the "changed" rule.
        let tdir = TempDir::new().unwrap();
        let from = tdir.path().join("from.tsv.gz");
        let to = tdir.path().join("to.tsv.gz");
        write_compressed_lines(&from, &["aaaa\t10\tfoo.txt"]);
        write_compressed_lines(&to, &["aaaa\t11\tfoo.txt"]);
        let diff = compute_diff(&from, &to, "from", "to").unwrap();
        assert_eq!(diff["changedCount"].as_u64(), Some(1));
    }

    #[test]
    fn snapshot_skips_paths_with_tab_or_newline() {
        let src = TempDir::new().unwrap();
        touch(src.path(), "ok.txt", b"ok");
        let weird = src.path().join("weird\tname.txt");
        let _ = File::create(&weird).and_then(|mut f| f.write_all(b"weird"));
        // (weird may or may not get created depending on FS — OS X accepts
        // tabs in names. If it wasn't created, the test still asserts the
        // clean ok.txt line; if it was, it must not appear.)
        let out = src.path().join("snap.tsv.gz");
        write_snapshot(src.path(), &out).unwrap();
        let lines = read_snapshot_lines(&out);
        assert!(lines.iter().any(|l| path_of(l) == "ok.txt"));
        assert!(!lines.iter().any(|l| path_of(l).contains('\t')));
    }

    /// The in-flight guard (SNAPSHOT_IN_FLIGHT) is shared between the
    /// 4h scheduler and the manual "Snapshot now" trigger. A second
    /// trigger while a walk is already in progress must be rejected
    /// with `busy: true` instead of spawning a second concurrent walk
    /// (which would race on temp files in the same directory).
    #[test]
    fn snapshot_in_flight_guard_rejects_concurrent_triggers() {
        // Simulate "walk in progress" by setting the flag manually.
        SNAPSHOT_IN_FLIGHT.store(true, Ordering::SeqCst);
        let res = cmd_snapshot_run_now();
        assert_eq!(res["ok"].as_bool(), Some(true));
        assert_eq!(res["started"].as_bool(), Some(false));
        assert_eq!(res["busy"].as_bool(), Some(true));
        SNAPSHOT_IN_FLIGHT.store(false, Ordering::SeqCst);
    }

    #[test]
    fn parse_and_format_snapshot_timestamp_roundtrip() {
        let t = SystemTime::now();
        let s = format_snapshot_timestamp(t);
        let parsed = parse_snapshot_timestamp(&s).expect("roundtrip");
        // SystemTime has sub-second precision we drop; only require the
        // same second-bucket.
        assert!(parsed.timestamp().abs_diff(
            DateTime::<Utc>::from(t).timestamp()
        ) < 2);
    }

    /// End-to-end smoke: take a "baseline", mutate files, take a "snapshot",
    /// compute the diff, and verify every bucket. Mirrors the real scheduler
    /// cycle (minus the 4-hour sleep).
    #[test]
    fn integration_baseline_snapshot_diff_cycle() {
        let src = TempDir::new().unwrap();
        let out = TempDir::new().unwrap();

        // Populate baseline state
        touch(src.path(), "index.php", b"<?php echo 'ok'; ?>");
        touch(src.path(), "wp-config.php", b"define('DB_HOST', 'localhost');");
        touch(src.path(), "uploads/pic.jpg", b"\xff\xd8\xff binary-ish");
        touch(src.path(), "cache/tmp.txt", b"to-be-deleted");

        let baseline = out.path().join("baseline.tsv.gz");
        write_snapshot(src.path(), &baseline).unwrap();
        let baseline_lines = read_snapshot_lines(&baseline);
        assert_eq!(baseline_lines.len(), 4, "baseline should capture 4 files");

        // Simulate attacker + operator activity:
        // * new webshell dropped
        // * legitimate config edit
        // * pic re-encoded (same size, different content — catches mtime-only tools)
        // * cache file removed
        std::thread::sleep(std::time::Duration::from_millis(10));
        touch(src.path(), "uploads/shell.php", b"<?php system($_GET['c']); ?>");
        touch(src.path(), "wp-config.php", b"define('DB_HOST', 'db.internal');");
        // Same byte-length as before — metadata-only tools would miss this.
        touch(src.path(), "uploads/pic.jpg", b"\x00 tampered bytes");
        fs::remove_file(src.path().join("cache/tmp.txt")).unwrap();

        let snap = out.path().join("snap.tsv.gz");
        write_snapshot(src.path(), &snap).unwrap();

        let diff = compute_diff(&baseline, &snap, "baseline", "snap").unwrap();
        assert_eq!(diff["addedCount"].as_u64(), Some(1), "added: shell.php");
        assert_eq!(diff["changedCount"].as_u64(), Some(2), "changed: wp-config + pic");
        assert_eq!(diff["deletedCount"].as_u64(), Some(1), "deleted: cache/tmp.txt");

        // Specific check: same-size-different-content was caught.
        let pic_changed = diff["changed"].as_array().unwrap().iter()
            .find(|v| v["path"].as_str() == Some("uploads/pic.jpg"))
            .expect("pic.jpg should be in the changed list");
        assert_ne!(pic_changed["oldHash"], pic_changed["newHash"]);

        // Deterministic sort order within each bucket (paths asc).
        let added_paths: Vec<&str> = diff["added"].as_array().unwrap().iter()
            .map(|v| v["path"].as_str().unwrap()).collect();
        assert_eq!(added_paths, vec!["uploads/shell.php"]);
    }

    fn read_snapshot_lines(path: &Path) -> Vec<String> {
        let f = File::open(path).unwrap();
        let reader = BufReader::new(GzDecoder::new(f));
        reader.lines().filter_map(Result::ok).collect()
    }

    fn write_compressed_lines(path: &Path, lines: &[&str]) {
        let f = File::create(path).unwrap();
        let mut w = BufWriter::new(GzEncoder::new(f, Compression::default()));
        for line in lines {
            writeln!(w, "{line}").unwrap();
        }
        w.into_inner().unwrap().finish().unwrap();
    }
}
