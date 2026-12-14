//! Stream Web — live docker-logs tailer for containerised web servers
//! whose access logs are NOT exposed to the host FS (classic Traefik
//! default, minimal nginx/apache images).
//!
//! Unlike `webstats.rs` (file tailer), this module polls the Docker
//! Engine's `/containers/{id}/logs?since=` every 60 s, parses each line
//! through the appropriate format (nginx/apache CLF, Traefik JSON), and
//! maintains a rolling 60 s per-IP offender aggregator.
//!
//! # The cursor (VEZHA-208 E-CONT-6)
//!
//! Each poll asks for `timestamps=true` and keeps, per container, the newest engine stamp it has seen. A line is
//! delivered only when its stamp is after that cursor, and the stamp is cut off before the collector sees the line,
//! so a line written in the boundary second of a read is counted once, not in two polls. The rules (a clock step, a
//! line without a stamp, a line cut in the middle, a restart) are in `streamweb_cursor.rs`.
//!
//! # The cycle (VEZHA-208 E-CONT-7)
//!
//! A read of the engine is capped at 8 MiB. A window over the cap is read in PIECES, each from the cursor of the one
//! before (`since` is the cursor's own stamp, to the nanosecond), within the same cycle: every container gets its first
//! piece, then the ones whose answer was cut get the next while the cycle's budget ([`CATCH_UP_BUDGET`], 20 s) lasts. A
//! container that is still behind at the end goes on from its cursor in the next cycle; a lag of more than one window is
//! counted (`log_polls_behind`) and warned about, once per container per ten minutes; past [`MAX_LAG_SECS`] (15 min)
//! the poll jumps to one window behind the engine's clock and the log in between is NOT counted (counted:
//! `log_lag_skips`, `log_lag_skipped_secs`, warned about each time). `requests_per_min` and the status classes of an
//! entry are the lines COUNTED in the cycle: a cycle that catches up a backlog counts more than a minute's lines, and a
//! cycle that is behind counts what it read (late, not saturated at what one read holds); the lag is the signal.
//!
//! Every call to the engine of the poll and of the log command has a timeout ([`crate::process::docker::ENGINE_CALL_TIMEOUT`]),
//! the answer of a log read must be a 200 (a 501 is never log text), and the clock of the cursor is the engine's own
//! (its `Date` header), see `streamweb_cursor.rs`.
//!
//! # The bounds of a cycle (VEZHA-208 E-CONT-8)
//!
//! * A log line over the 8 MiB read cap cannot be read whole. When a read is cut and moves nothing (the read starts AT
//!   the cursor, inclusive, so what comes back is the cursor line and the line the cap cuts), the cursor steps one
//!   nanosecond past its stamp: the poll of that container goes on behind the line instead of standing on it for ever.
//!   Counted ([`log_oversize_steps`]; one count per STEP, not per line: a line over the cap on a TTY can take two,
//!   VEZHA-208 E-CONT-9, F-QA8-6), warned about once per container.
//! * A socket that is not there is a failed list, like a refused connection: the entries and their cursors stay (an engine
//!   restart removes its socket file for a moment).
//! * The calls of one poll share a deadline ([`POLL_DEADLINE`]) and the calls of one reconcile share one
//!   ([`RECONCILE_DEADLINE`]): N hung containers cost one bound, not N call timeouts. A cut cycle is counted
//!   ([`log_cycles_cut`]).
//! * The engine's clock is read from any of the three HTTP date forms, and an answer without a `Date` takes the clock of an
//!   earlier answer of the cycle (the list of the reconcile, an earlier log read) carried forward by the time since.
//!
//! # Fair bounds (VEZHA-208 E-CONT-9, reworked in E-CONT-10)
//!
//! * **The order of a poll.** The reads of a poll share one deadline ([`POLL_DEADLINE`]), so the order they are made in decides
//!   who is left out when it comes. The order is [`visit_order`], in two groups. The first is every container that is NOT
//!   marked hung, the second the marked ones (`timed_out_last`), and inside each group the containers are in the order of
//!   their keys, starting AFTER the container the last poll reached last in that group (a [`Rotation`] kept between polls: it
//!   RESUMES, it does not start over at a fixed place or at a place that depends on the number of the cycle).
//! * **Who is marked hung (E-CONT-10, F-QA9-1).** Only a read that truly hung: its OWN call timeout
//!   ([`crate::process::docker::ENGINE_CALL_TIMEOUT`], 30 s) ran out, or it was cut by the deadline of the poll after it had
//!   been running for that long. A read that the shared deadline cuts after less than that says nothing (it may be a hung
//!   one that started late, or an engine that is slow and would have answered): the container keeps the mark it had, is
//!   NOT reached, and so is the first of the next poll, with the whole timeout for itself. A mark clears when the container
//!   answers (with a line or with an error that is not a timeout). A container that was not started at all keeps its mark.
//!   E-CONT-9 marked every read the deadline cut, and an engine whose reads were slow but not hung (12 containers at 4 s a
//!   read, a deadline of 45 s) starved the containers that the deadline cut for as long as it was slow: the mark never
//!   cleared, because the marked group came last and was cut again.
//! * **What that gives**, with `N` containers that are not hung and `R` of their reads fitting the deadline (the reads are
//!   one after the other): every one of them is reached within `ceil(N / R)` polls, with or without hung containers in the
//!   second group (they come last and cost the healthy group nothing; at 4 s a read 12 containers are reached in 2 polls, at
//!   10 s in 3). Two hung containers still cost a poll its whole deadline, but one container is told hung per poll (the
//!   first of the group whose read runs into its own timeout; the next is cut before it can be told from a slow one and
//!   is the first of the next poll), so `h` hung containers that all start unknown cost `h` polls and not `ceil(h / 2)`
//!   as in E-CONT-9: the price of not demoting a slow one. A hung container is tried at the end of every poll that has
//!   time left (two of them: the first at its own timeout, the second until the deadline cuts it); the second group has its
//!   own [`Rotation`], which resumes after the last container that HAD ITS TURN: one whose read came back, or the first read
//!   of the group when the deadline cut it (E-CONT-11, F-QA10-1: E-CONT-10 resumed after the last one TRIED, cut or not, and
//!   with two hung containers the cut one, behind the first, was passed over for ever, so a slow container that had come back
//!   and sat in its place was never read). A read the deadline cut BEHIND another hung read is first in the next poll, with the
//!   whole call timeout for itself, so a poll reaches the first hung container of its order (and any that answers fast
//!   before the time runs out) and the others come first in turn: with `h` hung containers every one is FIRST once in `h`
//!   polls and a container that comes back is read within `h` polls (measured `h - 1`; E-CONT-10: `ceil(h / 2)` for one that
//!   answers fast, never for one that answers slowly behind another that hangs). When the healthy reads leave less than the
//!   call timeout (4 s reads: 5 s are left) the first hung container is cut by the deadline in every poll; being first it
//!   has had its turn, so the second is first in the next poll and the hung ones alternate, as in E-CONT-10. A poll whose
//!   healthy reads use the whole deadline (a very slow engine) leaves no time for the second group: its containers are not
//!   retried while that lasts.
//! * **The start of a container's cursor** is the engine's clock (the `Date` of the list the reconcile read) less one
//!   window; for a container that is re-created (a new id under the key) the moment it was CREATED (the `Created` of the list,
//!   the engine's own clock) capped at that same window (a `Created` after the engine's now is ignored: one window back,
//!   E-CONT-11, F-QA10-4): the new id has a log of its own, so the history of the old one is not
//!   at stake and every line it wrote before the reconcile that found it is read (E-CONT-10, F-QA9-2; E-CONT-9 started it at
//!   the engine's now and lost up to a whole cycle). The agent's clock stands in only when the list had no usable `Date`. An
//!   engine that is more than a window behind the agent used to be asked for lines "from the future" and answered none: the
//!   lines written before the first read were lost (F-QA8-2).
//! * **A list that keeps failing** keeps the entries (an engine restart is a failed list for a moment); past
//!   [`MAX_FAILED_LISTS`] failed lists in a row AND [`STALE_ENTRY_MAX_AGE`] since the last good one the entries are
//!   dropped, counted ([`log_stale_entries_dropped`]) and warned about: a container that was really removed, or a
//!   host whose Docker is gone, does not keep a failing read in every cycle for the life of the agent (F-QA8-4).
//!
//! # Churn resilience (important!)
//!
//! Containers are keyed by a **stable identity** (Compose service name →
//! Swarm service name → container name), NEVER by container ID. IDs
//! change on every restart/replace; keying by them would silently drop
//! us from the stream after each `compose up -d`.
//!
//! `reconcile()` runs on every cycle, re-lists running containers, and:
//! * adds new entries for newly classified containers,
//! * resets the cursor when a known key's ID changes (a redeploy): the old cursor is dropped (the new container's log is
//!   its own) and the new one starts at the container's creation, one window back at the most (see "Fair bounds"),
//! * removes entries whose key is gone.
//!
//! # Skip rule
//!
//! If a classified container has a log directory **bind-mounted** to the
//! host, Stream Web skips it — `webstats.rs::collect_log_sources()` already
//! picks those up via the regular file tailer. No double counting.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use regex::Regex;

use crate::clock::{self, Timestamp};
use crate::grpc::proto::{StreamWebEntry, WebOffenderIp, WebServerDiscovery};

/// The cache of the per-cycle output the Stream Web worker publishes into and the web collector
/// reads (VEZHA-208 S1: it was a process-wide static; the collector adapter owns it now).
pub type SnapshotCache = Arc<Mutex<Vec<StreamWebEntry>>>;

/// The capability flags of the always-on discovery loop of `main`. Process-wide on purpose: the loop
/// lives as long as the process, outside every stream and every collector registry (a registry is
/// made for each stream); the web collector reads it through [`discovery`].
pub static STREAM_WEB_DISCOVERY: Mutex<Option<WebServerDiscovery>> = Mutex::new(None);

/// The latest discovery result (`None` until the first round of the loop has finished).
pub fn discovery() -> Option<WebServerDiscovery> {
    STREAM_WEB_DISCOVERY
        .lock()
        .map(|d| d.clone())
        .unwrap_or(None)
}

/// Minimum errors an IP must accumulate in a window to appear in the
/// offender list — cooldown against one-off 404s spawning series.
const OFFENDER_ERROR_THRESHOLD: u64 = 3;
/// Upper bound on offenders per container per window.
const OFFENDER_TOP_N: usize = 10;
/// Poll cadence (also the rolling-window width).
const CYCLE_SECS: u64 = 60;

/// Always-on discovery loop. Runs independently of viewer presence so the
/// UI capability flags (`webNativeDetected`, `webStreamDetected`) are always
/// fresh — *without* this, the sub-nav links to Web Stats and Stream Web
/// only appear after a viewer is already looking at them, which is a
/// chicken-and-egg deadlock. The loop is cheap: it only lists + classifies
/// containers and checks file existence; it never tails logs.
///
/// Spawned unconditionally at agent startup (see `main.rs`).
pub fn spawn_discovery_loop() {
    crate::thread_heap::spawn(|| {
        let rt = match crate::thread_heap::runtime_builder().build() {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(%e, "web-discovery: tokio runtime build failed");
                return;
            }
        };
        rt.block_on(async move {
            tracing::info!("web-discovery loop started");
            loop {
                refresh_discovery().await;
                tokio::time::sleep(Duration::from_secs(DISCOVERY_CADENCE_SECS)).await;
            }
        });
    });
}

/// One discovery iteration: compute capability flags and publish them.
///
/// IMPORTANT: this runs inside a tokio current-thread runtime (see
/// `spawn_discovery_loop` above), so every call here must avoid
/// starting a nested runtime. That's why we go through
/// `host_file_log_sources()` (pure sync, no Docker) + inline async
/// Docker calls — NOT through `collect_log_sources_public()`, whose
/// internal `discover_containerised_web_logs()` spins up its own
/// runtime and panics if one is already in flight.
async fn refresh_discovery() {
    // 1) Host-installed web servers (pure sync, safe in any context).
    let host_sources = crate::metrics::webstats::host_file_log_sources();
    let mut native = !host_sources.is_empty();

    // 1a) Host process probe — detect `apache -> /dev/null` / nginx
    //     `access_log /dev/null;`. The process is running, just not
    //     producing any data for us to tail. UI surfaces this so the
    //     operator sees "app is live but logs disabled" instead of a
    //     silently missing page.
    let mut logs_disabled: Vec<String> = Vec::new();
    for (kind, probe) in crate::metrics::webstats::probe_host_web_server_logs() {
        match probe {
            crate::metrics::webstats::AccessLogProbe::DisabledToDevNull => {
                logs_disabled.push(format!("{kind} (host, /dev/null)"));
            }
            // Found / NoLogFd / NotRunning: no extra UI signal needed.
            // Found is already in `host_sources`; NoLogFd fades in as
            // soon as the first request hits the server.
            _ => {}
        }
    }

    // 2) Containerised: iterate live containers and split into
    //    bind-mount (→ native, the file tailer will read the host
    //    path) and stdout-only (→ streamed, Stream Web owns these).
    //    A container whose args/env redirect logs to /dev/null goes
    //    into `logs_disabled` instead.
    let mut streamed: Vec<String> = Vec::new();
    if let Ok(containers) = crate::process::docker::list_running_containers().await {
        for c in containers {
            let image = c["Image"].as_str().unwrap_or_default();
            let Some(server_type) = crate::metrics::webstats::classify_web_image_public(image)
            else { continue };
            let id = match c["Id"].as_str() { Some(s) => s, None => continue };
            let inspect = crate::process::docker::inspect_container_for(
                crate::process::docker::docker_socket_path(),
                id,
                crate::process::docker::InspectUse::StreamWeb,
            )
            .await
            .ok();

            let labels = c["Labels"].clone();
            let key = stable_container_key(&c, &labels);
            let display = display_name(&c, &labels, &key);

            // Disabled-logs probe first — a container with access_log
            // redirected to /dev/null has nothing to tail regardless of
            // how its mounts are wired up.
            if let Some(ref v) = inspect {
                if crate::metrics::webstats::container_logs_disabled(v) {
                    logs_disabled.push(format!("{server_type} ({display} — {key})"));
                    continue;
                }
            }

            let bind_mount = inspect.as_ref().and_then(|v| find_bind_mount(server_type, v));
            if bind_mount.is_some() {
                native = true;
                continue;
            }
            streamed.push(format!("{display} ({key})"));
        }
    }

    let discovery = WebServerDiscovery {
        native_detected: native,
        streamed_detected: !streamed.is_empty(),
        streamed_containers: streamed,
        logs_disabled,
    };
    if let Ok(mut d) = STREAM_WEB_DISCOVERY.lock() {
        *d = Some(discovery);
    }
}

/// Discovery re-evaluation cadence. Short enough that flipping a container
/// on or off reflects in the UI within a minute; long enough that we don't
/// hammer the Docker socket.
const DISCOVERY_CADENCE_SECS: u64 = 60;

/// Clear `snapshots` on the exit of run `mine`, unless a newer run has started since.
fn clear_snapshots_if_latest_run(
    snapshots: &Mutex<Vec<StreamWebEntry>>,
    latest: &AtomicU64,
    mine: u64,
) {
    if latest.load(Ordering::SeqCst) == mine {
        if let Ok(mut s) = snapshots.lock() {
            s.clear();
        }
    }
}

/// Start a run of the Stream Web worker: it publishes into `snapshots` until `running` is cleared.
/// `generations` counts the runs that were started on this cache: a thread that is still asleep when the
/// next run starts exits late, and its exit must not wipe the snapshots of that newer run (VEZHA-155).
pub fn spawn_stream_web_collector(
    running: Arc<AtomicBool>,
    snapshots: SnapshotCache,
    generations: Arc<AtomicU64>,
) {
    let generation = generations.fetch_add(1, Ordering::SeqCst) + 1;
    crate::thread_heap::spawn(move || {
        let rt = match crate::thread_heap::runtime_builder().build() {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(%e, "stream-web: tokio runtime build failed");
                return;
            }
        };
        let published = snapshots.clone();
        rt.block_on(async move {
            tracing::info!("stream-web data collector started");
            let mut state = StreamWebState::new(published);
            while running.load(Ordering::Relaxed) {
                state.reconcile().await;
                state.poll_and_snapshot().await;
                tokio::time::sleep(Duration::from_secs(CYCLE_SECS)).await;
            }
            tracing::info!("stream-web data collector stopped");
        });
        // Clear per-window snapshots on exit. The capability flags
        // (STREAM_WEB_DISCOVERY) are owned by the always-on discovery
        // loop, not this on-demand data collector — leaving them alone
        // keeps the UI sub-nav stable across collector restarts. A run that was restarted under
        // it leaves the snapshots to the newer run.
        clear_snapshots_if_latest_run(&snapshots, &generations, generation);
    });
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LogFormat {
    Clf,
    TraefikJson,
}

struct ContainerEntry {
    key: String,         // stable identity (compose/swarm service or name)
    id: String,
    server_type: String, // nginx | apache | traefik
    format: LogFormat,
    display_name: String,
    /// None = stdout-only (poll it). Some = bind-mount already handled by file tailer.
    bind_mount: Option<PathBuf>,
    /// Where the poll of this container has read to: the newest engine stamp it has seen, and the second to ask
    /// `since` for until it has seen one (VEZHA-208 E-CONT-6; the rules are in `streamweb_cursor.rs`).
    cursor: cursor::Cursor,
    /// `Config.Tty` of the container `id`, from its inspect (VEZHA-208 E-CONT-5): it says whether the log is the
    /// framed stream or plain text. Kept with the entry, so a poll never makes an inspect of its own; `None` when
    /// no inspect of this container has answered (the poll then falls back to the first-byte rule).
    tty: Option<bool>,
    /// When this container last had a lag warning, and when it last had a warning for lines stamped past the cap: each at
    /// most once per [`LAG_WARN_INTERVAL`] (the counters are exact; the log is rate-limited).
    lag_warned: Option<tokio::time::Instant>,
    cap_warned: Option<tokio::time::Instant>,
    /// The warning for a log line over the read cap was given for this container (once per container, VEZHA-208 E-CONT-8).
    oversize_warned: bool,
}

/// The `Config.Tty` to keep for a container after a reconcile. A fresh answer always wins. Without one (the inspect
/// failed or was over its cap) the old value stays ONLY while the container id is the same: the flag belongs to a
/// container, not to its key, and a recreated container (a new id under the same key) may have another value, so
/// its old flag is dropped and the poll falls back to the first-byte rule.
fn kept_tty(same_id: bool, kept: Option<bool>, fresh: Option<bool>) -> Option<bool> {
    match fresh {
        Some(_) => fresh,
        None if same_id => kept,
        None => None,
    }
}

pub(crate) struct StreamWebState {
    /// Key = stable identity (see module docs). Value = per-container state.
    containers: HashMap<String, ContainerEntry>,
    clf_re: Regex,
    /// Where each cycle's snapshots are published.
    snapshots: SnapshotCache,
    /// The engine's socket (the process-wide one; the tests serve a fake one).
    socket: String,
    /// How long one cycle may go on reading further pieces of a window that was over the read cap
    /// ([`CATCH_UP_BUDGET`]; the tests set their own).
    catch_up_budget: Duration,
    /// The engine's clock as the answers of the CYCLE have given it (VEZHA-208 E-CONT-8, F-QA7-5): a log answer without
    /// a `Date` takes the clock of an earlier answer, carried forward by the time since.
    engine_clock: EngineClock,
    /// Where the order of [`visit_order`] resumes in the next poll (VEZHA-208 E-CONT-10, F-QA9-1: it was the number of the
    /// poll in E-CONT-9). Kept across reconciles and whatever the set of containers does: it is a place in the order of
    /// the keys, not an entry.
    rotation: Rotation,
    /// The keys of the containers whose log read HUNG in the last poll that settled it (E-CONT-9; E-CONT-10: only a read that
    /// ran into its own call timeout, not one that the deadline of the poll cut sooner): they are read last. Kept beside the
    /// entries, not in them, so that a key that is gone from the list takes its mark with it (the reconcile prunes it).
    timed_out_last: HashSet<String>,
    /// The lists that failed in a row since the last good one (E-CONT-9, F-QA8-4), and when the last good one was.
    failed_lists: u32,
    last_good_list: Option<tokio::time::Instant>,
}

impl StreamWebState {
    pub(crate) fn new(snapshots: SnapshotCache) -> Self {
        Self::on_socket(snapshots, crate::process::docker::docker_socket_path())
    }

    pub(crate) fn on_socket(snapshots: SnapshotCache, socket: &str) -> Self {
        Self {
            snapshots,
            socket: socket.to_string(),
            catch_up_budget: CATCH_UP_BUDGET,
            engine_clock: EngineClock::default(),
            rotation: Rotation::default(),
            timed_out_last: HashSet::new(),
            failed_lists: 0,
            last_good_list: None,
            containers: HashMap::new(),
            // Groups: 1=ip 2=time 3=method 4=path 5=status 6=bytes
            clf_re: Regex::new(
                r#"^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\d+|-)"#,
            )
            .expect("Invalid stream-web CLF regex"),
        }
    }

    pub(crate) async fn reconcile(&mut self) {
        // the calls of one reconcile share a deadline (E-CONT-8, F-QA7-3): N hung inspects cost one bound, not N timeouts
        let deadline = tokio::time::Instant::now() + RECONCILE_DEADLINE;
        // a reconcile starts a cycle: the clock of an answer of the cycle before is not "earlier in this cycle"
        self.engine_clock.forget();
        let listed = until(
            deadline,
            crate::process::docker::list_engine_containers_at(&self.socket),
        )
        .await;
        let containers = match listed {
            Some(Ok((containers, engine_secs))) => {
                self.engine_clock.reading(engine_secs);
                self.note_list_answered();
                containers
            }
            Some(Err(e)) => {
                // an engine that cannot be listed (down, a socket that is not there while the engine restarts, no
                // answer within the call timeout) says nothing about the containers: the state, and the cursors in it,
                // are kept (an empty list would drop every entry, and the next good list would start each of them a
                // window behind: a window counted twice; E-CONT-8, F-QA7-4: a missing socket file is such a failure too)
                tracing::debug!(%e, "stream-web: list_running_containers failed");
                self.note_list_failed();
                return;
            }
            None => {
                note_cycle_cut("reconcile", self.containers.len());
                self.note_list_failed();
                return;
            }
        };
        let mut cut_short = 0usize;

        let mut seen_keys: Vec<String> = Vec::new();

        for container in containers {
            let image = container["Image"].as_str().unwrap_or_default();
            let server_type = match crate::metrics::webstats::classify_web_image_public(image) {
                Some(s) => s.to_string(),
                None => continue,
            };
            let id = match container["Id"].as_str() {
                Some(s) => s.to_string(),
                None => continue,
            };
            let labels = container["Labels"].clone();
            let key = stable_container_key(&container, &labels);
            let display = display_name(&container, &labels, &key);

            seen_keys.push(key.clone());

            // past the deadline an inspect is not made: it reads as a failed one (kept `tty`, no bind mount)
            let inspect = if tokio::time::Instant::now() >= deadline {
                cut_short += 1;
                None
            } else {
                let answer = until(
                    deadline,
                    crate::process::docker::inspect_container_for(
                        &self.socket,
                        &id,
                        crate::process::docker::InspectUse::StreamWeb,
                    ),
                )
                .await;
                if answer.is_none() {
                    cut_short += 1;
                }
                answer.and_then(Result::ok)
            };
            let bind_mount = inspect
                .as_ref()
                .and_then(|v| find_bind_mount(&server_type, v));
            let format = detect_format(&server_type, inspect.as_ref());
            let tty = inspect
                .as_ref()
                .and_then(crate::process::docker::tty_of_inspect);

            // the engine's clock at this moment (the `Date` of the list, carried forward by the time the inspects took)
            let engine_now = self.engine_now();
            match self.containers.get_mut(&key) {
                Some(existing) => {
                    let same_id = existing.id == id;
                    existing.tty = kept_tty(same_id, existing.tty, tty);
                    if !same_id {
                        tracing::info!(key = %key, old = %existing.id, new = %id,
                            "stream-web: container re-ID'd, resetting cursor");
                        existing.id = id;
                        // the new id has a log of its own: nothing of the old container's is at stake, so it is read from
                        // the beginning of ITS life (one window back at the most), not from the moment of this reconcile,
                        // which lost every line it wrote before it (E-CONT-10, F-QA9-2)
                        existing.cursor = cursor::Cursor::starting_at(recreated_start(
                            engine_now,
                            container["Created"].as_i64(),
                        ));
                    }
                    existing.server_type = server_type;
                    existing.format = format;
                    existing.display_name = display;
                    existing.bind_mount = bind_mount;
                }
                None => {
                    tracing::info!(key = %key, server = %server_type,
                        stdout_only = bind_mount.is_none(),
                        "stream-web: new container");
                    // Start one window behind so the first cycle has data: by the ENGINE's clock, which is what the
                    // engine compares `since` with (E-CONT-9, F-QA8-2: the agent's clock asked an engine that is more
                    // than a window behind for lines "from its future" and lost what the container wrote before the
                    // first read).
                    let start = engine_now - CYCLE_SECS as i64;
                    self.containers.insert(
                        key.clone(),
                        ContainerEntry {
                            key,
                            id,
                            server_type,
                            format,
                            display_name: display,
                            bind_mount,
                            cursor: cursor::Cursor::starting_at(start),
                            tty,
                            lag_warned: None,
                            cap_warned: None,
                            oversize_warned: false,
                        },
                    );
                }
            }
        }

        if cut_short > 0 {
            note_cycle_cut("reconcile", cut_short);
        }

        // Drop disappeared keys (and their mark of a timed-out read).
        self.containers.retain(|k, _| seen_keys.contains(k));
        let containers = &self.containers;
        self.timed_out_last.retain(|k| containers.contains_key(k));
    }

    /// The engine's clock now, whole seconds: the `Date` of the list of this reconcile carried forward by the time since
    /// (see [`EngineClock`]); the agent's clock when the list had no usable `Date` (E-CONT-9, F-QA8-2).
    fn engine_now(&self) -> i64 {
        self.engine_clock
            .reading(None)
            .unwrap_or_else(now_unix_seconds)
    }

    /// The list of this reconcile answered: the failures in a row are over.
    fn note_list_answered(&mut self) {
        self.failed_lists = 0;
        self.last_good_list = Some(tokio::time::Instant::now());
    }

    /// The list of this reconcile failed (an error, or the deadline of the reconcile): the entries stay, with their cursors
    /// (an engine that restarts fails its list for a moment, and an empty list would start every container a window behind
    /// the next good one), until the list has failed [`MAX_FAILED_LISTS`] times in a row AND [`STALE_ENTRY_MAX_AGE`] has
    /// passed since the last good one: then the entries are stale and are dropped, counted and warned about (E-CONT-9,
    /// F-QA8-4). Both bounds: a run of quick failures (a poll that is called in a loop) is not a stale host, and a long
    /// wait for one hung list is not many failures.
    fn note_list_failed(&mut self) {
        self.failed_lists = self.failed_lists.saturating_add(1);
        let Some(last_good) = self.last_good_list else {
            return;
        };
        let age = tokio::time::Instant::now().saturating_duration_since(last_good);
        if self.containers.is_empty()
            || self.failed_lists < MAX_FAILED_LISTS
            || age < STALE_ENTRY_MAX_AGE
        {
            return;
        }
        let dropped = self.containers.len();
        self.containers.clear();
        self.timed_out_last.clear();
        self.rotation = Rotation::default();
        let total =
            LOG_STALE_ENTRIES_DROPPED.fetch_add(dropped as u64, Ordering::Relaxed) + dropped as u64;
        tracing::warn!(
            dropped,
            failed_lists = self.failed_lists,
            age_secs = age.as_secs(),
            stale_dropped_total = total,
            "stream-web: the engine's container list has failed {} times in a row for {} s: the {dropped} container entries (and their cursors) are dropped; they start again, one window behind the engine's clock, when the list answers",
            self.failed_lists,
            age.as_secs()
        );
    }

    pub(crate) async fn poll_and_snapshot(&mut self) {
        let began = tokio::time::Instant::now();
        let Self {
            containers,
            clf_re,
            socket,
            snapshots: published,
            catch_up_budget,
            engine_clock,
            rotation,
            timed_out_last,
            ..
        } = self;
        // the reads of one poll share a deadline (E-CONT-8, F-QA7-3): N hung containers cost one bound, not N timeouts
        let deadline = began + POLL_DEADLINE;
        // file tailer owns the bind-mounted ones
        let mut live: Vec<Option<&mut ContainerEntry>> = containers
            .values_mut()
            .filter(|e| e.bind_mount.is_none())
            .map(Some)
            .collect();
        // the order of the reads (E-CONT-9, F-QA8-1; E-CONT-10, F-QA9-1): the ones that hung last time go last, and each group
        // goes on from where the last poll left it
        let marks: Vec<(&str, bool)> = live
            .iter()
            .flatten()
            .map(|e| (e.key.as_str(), timed_out_last.contains(&e.key)))
            .collect();
        let order = visit_order(&marks, rotation);
        let hung_before: Vec<bool> = marks.iter().map(|m| m.1).collect();
        let mut reads: Vec<CycleRead<'_>> = order
            .into_iter()
            .filter_map(|i| {
                live[i].take().map(|e| {
                    CycleRead::new(e)
                        .marked_before(hung_before[i])
                        .with_clock(engine_clock.clone())
                })
            })
            .collect();

        // Every container gets one piece in the first pass; the ones whose answer was cut at the read cap get the next
        // piece while the budget of the cycle lasts (VEZHA-208 E-CONT-7, F-QA6-9: one piece per cycle was a queue that
        // never emptied above ~770 lines a second). The passes go round the containers, so a container that writes a
        // lot cannot keep the others from their first piece.
        let mut first_pass = true;
        let mut cut_short = false;
        'cycle: loop {
            for read in reads.iter_mut().filter(|r| r.more) {
                if !first_pass && began.elapsed() >= *catch_up_budget {
                    break;
                }
                // the deadline is over every read of the cycle, the first pass included; a read it cuts is dropped
                // (a read changes the entry only when it has its answer, so a dropped one leaves the cursor alone)
                if until(deadline, read.read_piece(socket, clf_re))
                    .await
                    .is_none()
                {
                    read.note_dropped();
                    cut_short = true;
                    break 'cycle;
                }
            }
            first_pass = false;
            if began.elapsed() >= *catch_up_budget || !reads.iter().any(|r| r.more) {
                break;
            }
        }
        if cut_short {
            // the containers that still had a read to make when the deadline came (the one it cut included)
            note_cycle_cut("poll", reads.iter().filter(|r| r.more).count());
        }
        // who HUNG (its own call timeout ran out, or the deadline cut it after as long) goes last in the next poll; who answered
        // loses the mark; a read that the deadline cut sooner says nothing, and neither does a container that was not tried:
        // each keeps the mark it had (E-CONT-9, F-QA8-1; E-CONT-10, F-QA9-1)
        for read in reads.iter() {
            match read.verdict {
                Some(true) => {
                    timed_out_last.insert(read.entry.key.clone());
                }
                Some(false) => {
                    timed_out_last.remove(&read.entry.key);
                }
                None => {}
            }
        }
        // and the next poll goes on from where this one stopped
        rotation.advance(&reads);

        let snapshots: Vec<StreamWebEntry> =
            reads.into_iter().filter_map(CycleRead::finish).collect();

        // Publish atomically.
        if let Ok(mut s) = published.lock() {
            *s = snapshots;
        }
    }

    // Capability advertisement (`WebServerDiscovery`) is owned by the
    // always-on `spawn_discovery_loop` above, not by this data loop.
    // Keeping the two decoupled ensures the UI sub-nav appears regardless
    // of whether a viewer is currently looking at Web Stats / Stream Web.
}

// ── The reads of one cycle (VEZHA-208 E-CONT-7) ──────────────────────────────

/// How long ONE cycle of the poll keeps reading further pieces of a window that was over the read cap (8 MiB), all
/// containers together: past it the cycle ends, the containers that are still behind go on from their cursor in the
/// next cycle, and the lag is counted and warned about (see [`note_lag`]). Every container is always read once, whatever
/// the budget. 20 s is a third of the cadence (60 s): the cycle that follows starts on time. A piece is one 8 MiB read
/// of the engine (some tens of milliseconds on a unix socket), so the budget is hundreds of pieces: it holds only for a
/// log that is written faster than it can be parsed.
const CATCH_UP_BUDGET: Duration = Duration::from_secs(20);

/// The hard bound of the lag: a container whose poll is still more than this many seconds behind the engine's clock at
/// the end of a cycle (it writes more than the agent can take in, for a quarter of an hour on end) is moved to one window
/// behind the engine's now, and the log in between is not counted: a live view of the last minute is of no use fifteen
/// minutes late, and a queue that only grows is a memory and a CPU cost for nothing. The loss is counted
/// ([`log_lag_skips`], [`log_lag_skipped_secs`]) and warned about every time it happens.
const MAX_LAG_SECS: i64 = 15 * 60;

/// How often one container may have the same warning (the lag, the lines dropped by the cap): the counters are exact,
/// the log is not a flood.
const LAG_WARN_INTERVAL: Duration = Duration::from_secs(600);

/// The most time ONE poll (every log read of one cycle, all containers together) may take (VEZHA-208 E-CONT-8, F-QA7-3).
/// Each call to the engine has its own timeout ([`crate::process::docker::ENGINE_CALL_TIMEOUT`], 30 s), and N containers
/// whose reads hang cost N of them, one after the other (four hung containers: a poll of 120 s, the previous snapshot
/// published as if it were current all that time). Past this bound the read in flight is dropped, the containers that have
/// not been read are left for the next cycle, and the cut is counted ([`log_cycles_cut`]). It is over the catch-up budget
/// ([`CATCH_UP_BUDGET`], 20 s) and over one call timeout (30 s), so a healthy engine never meets it and the FIRST hung
/// call still ends at its own timeout (and is counted as one).
const POLL_DEADLINE: Duration = Duration::from_secs(45);

/// The same bound for one reconcile (the list and the inspects of one cycle): a hung list costs one call timeout, and the
/// inspects that the bound leaves out read as failed ones (`tty` kept, no bind mount) for the cycle.
const RECONCILE_DEADLINE: Duration = Duration::from_secs(45);

/// How many lists of the reconcile may fail in a row before the entries count as stale (VEZHA-208 E-CONT-9, F-QA8-4). With
/// the cadence of 60 s, five failures are five minutes; an engine that restarts fails one or two.
const MAX_FAILED_LISTS: u32 = 5;

/// How long after the last good list the entries may be kept while the list keeps failing (E-CONT-9, F-QA8-4). BOTH this and
/// [`MAX_FAILED_LISTS`] must be passed to drop them: ten minutes without a good list is a host whose Docker is gone for
/// good or a container that was removed, not a restart.
const STALE_ENTRY_MAX_AGE: Duration = Duration::from_secs(10 * 60);

/// Where the order of a poll goes on (VEZHA-208 E-CONT-10, F-QA9-1): per group of [`visit_order`], the key of the container
/// that the last poll reached last. The next poll starts at the first key AFTER it (and goes round past the end), so what a
/// poll had no time for is first in the next, and every container of a group has its turn within as many polls as the
/// deadline needs to read the group once. A place in the order of the keys, not a pointer to an entry: it survives containers
/// that come and go, and a key that is gone leaves it where it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Rotation {
    /// The last container of the group that is not marked hung whose first read of the poll CAME BACK (an answer, an error,
    /// or its own call timeout); one that the deadline cut in flight did not come back and is not it.
    healthy: Option<String>,
    /// The last container of the group marked hung that HAD ITS TURN in the poll (VEZHA-208 E-CONT-11, F-QA10-1): its first read
    /// CAME BACK (an answer, an error, or its own call timeout), or it was the FIRST read of the group and the deadline cut it
    /// (it had all the time that was left). A read that the deadline cut BEHIND another hung read did not have its turn: it
    /// is the first of the next poll, with the whole call timeout for itself. E-CONT-10 resumed after the last one TRIED, cut
    /// or not, and with two hung containers the cut one was passed over for ever (`[X, Y]` every poll: X takes its timeout, Y
    /// is cut, the rotation turns round to X again), so a slow container that came back and sat in Y's place was never read;
    /// the group that is not marked has the same rule without the first-read case (it has the whole deadline). Resuming after
    /// the last one REACHED and nothing else (the first version of the fix) left the first hung container cut by the deadline
    /// in every poll that leaves less than the call timeout (healthy reads of 4 s: 5 s are left) first for ever, and the second
    /// never tried.
    hung: Option<String>,
}

impl Rotation {
    /// Takes the end of a poll: `reads` are in the order they were visited in, the last one that had its turn of each group is
    /// where the next poll resumes. A group with none keeps its place.
    fn advance(&mut self, reads: &[CycleRead<'_>]) {
        if let Some(last) = reads.iter().rev().find(|r| !r.marked_before && r.reached) {
            self.healthy = Some(last.entry.key.clone());
        }
        let mut first_hung_tried = true;
        let mut place = None;
        for read in reads.iter().filter(|r| r.marked_before) {
            // the first hung read of the poll had all the time that was left, cut or not
            if read.reached || (read.tried && first_hung_tried) {
                place = Some(read.entry.key.clone());
            }
            first_hung_tried &= !read.tried;
        }
        if place.is_some() {
            self.hung = place;
        }
    }
}

/// The order the reads of one poll are made in (VEZHA-208 E-CONT-9, F-QA8-1; E-CONT-10, F-QA9-1). `marks` is, per container,
/// its key and whether it is marked hung; the result is the indices of `marks` in the order to visit. The containers that are
/// NOT marked come first, the marked ones last; inside each group the containers are in the order of their keys (the same in
/// every poll, whatever the order of the map), starting at the first key after the one `rotation` names for the group (the
/// first key when it names none). So hung containers cannot keep the others from the deadline poll after poll, and a container
/// that the deadline left out is first in the next poll instead of last for ever.
fn visit_order(marks: &[(&str, bool)], rotation: &Rotation) -> Vec<usize> {
    let mut groups: [Vec<usize>; 2] = [Vec::new(), Vec::new()];
    for (i, (_, hung)) in marks.iter().enumerate() {
        groups[usize::from(*hung)].push(i);
    }
    let mut order = Vec::with_capacity(marks.len());
    for (mut group, after) in groups.into_iter().zip([&rotation.healthy, &rotation.hung]) {
        group.sort_by(|a, b| marks[*a].0.cmp(marks[*b].0));
        if let Some(after) = after {
            // the keys at or before `after` go to the end: the group resumes at the first key past it
            let from = group.partition_point(|i| marks[*i].0 <= after.as_str());
            group.rotate_left(from);
        }
        order.extend(group);
    }
    order
}

/// The start of the cursor of a container that was re-created (a new id under a known key), E-CONT-10, F-QA9-2: the moment it was
/// created (`created`, the `Created` of the list: the engine's own clock) so that the lines it wrote from its start are read,
/// and never more than one window before the engine's clock `engine_now`, which is what a new key gets: a longer look back
/// than the window is not wanted (an unbounded read of a log that is not its own is the reason for a bound). A creation time in
/// the engine's future is a clock that disagrees with itself and says nothing: one window back, as without one (E-CONT-11,
/// F-QA10-4; E-CONT-10 took it as now and lost the lines the container wrote before the reconcile that found it: 1 of 41). The
/// new id's log has nothing older than its creation, so a window back reads the same lines `created` does, and a creation time
/// is only a bound on the read, never a gain.
fn recreated_start(engine_now: i64, created: Option<i64>) -> i64 {
    let window_start = engine_now - CYCLE_SECS as i64;
    created
        .filter(|at| *at <= engine_now)
        .map_or(window_start, |at| at.max(window_start))
}

const _: () = assert!(
    POLL_DEADLINE.as_secs() > CATCH_UP_BUDGET.as_secs()
        && POLL_DEADLINE.as_secs() > crate::process::docker::ENGINE_CALL_TIMEOUT.as_secs()
        && RECONCILE_DEADLINE.as_secs() > crate::process::docker::ENGINE_CALL_TIMEOUT.as_secs()
);

/// Runs `call` until `deadline`; `None` when the deadline came first (the call is dropped, its connection with it) or had
/// come already (the call is not started).
async fn until<T>(
    deadline: tokio::time::Instant,
    call: impl std::future::Future<Output = T>,
) -> Option<T> {
    if tokio::time::Instant::now() >= deadline {
        return None;
    }
    tokio::time::timeout_at(deadline, call).await.ok()
}

/// How many cycles (a poll or a reconcile) the deadline of the cycle cut short since the agent started.
static LOG_CYCLES_CUT: AtomicU64 = AtomicU64::new(0);

/// The number of cycles the shared deadline of the cycle cut short since the agent started.
#[allow(dead_code)] // read by the tests; no runtime consumer until the owner decides on a self-metric for it
pub fn log_cycles_cut() -> u64 {
    LOG_CYCLES_CUT.load(Ordering::Relaxed)
}

/// A `what` (`poll` or `reconcile`) was cut short by its deadline with `left` calls not made or not finished: counted, and
/// warned about on the 1st, 2nd, 4th, 8th ... cut (an engine that hangs does it every cycle: the log stays bounded).
fn note_cycle_cut(what: &'static str, left: usize) {
    let total = LOG_CYCLES_CUT.fetch_add(1, Ordering::Relaxed) + 1;
    if total.is_power_of_two() {
        tracing::warn!(
            what,
            left,
            cycles_cut_total = total,
            "stream-web: the engine did not answer in time for a whole cycle: the calls of this {what} ran into the deadline of the cycle and the rest were left for the next one (the engine hangs or is very slow)"
        );
    }
}

/// The engine's clock as the answers of one cycle have given it (VEZHA-208 E-CONT-8, F-QA7-5): the `Date` of the latest
/// answer that had one and the instant it came in, shared by the reads of the poll (and fed by the list of the reconcile
/// before it). An answer without a `Date` takes the clock of an earlier answer carried forward by the time since, so one
/// answer that lacks the header (a proxy that adds it to some answers only) does not put the cursor on the agent's clock
/// and repeat the lines of the skew.
#[derive(Clone, Default)]
struct EngineClock(Arc<Mutex<Option<(i64, tokio::time::Instant)>>>);

impl EngineClock {
    /// What the engine's clock says now, given the `Date` of the answer in hand: that `Date` itself (remembered), else the
    /// clock of an earlier answer carried forward, else `None`.
    fn reading(&self, own: Option<i64>) -> Option<i64> {
        let mut last = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = tokio::time::Instant::now();
        match own {
            Some(secs) => {
                *last = Some((secs, now));
                Some(secs)
            }
            None => last.map(|(secs, at)| {
                secs.saturating_add(now.saturating_duration_since(at).as_secs() as i64)
            }),
        }
    }

    /// Forgets the clock: a new cycle starts.
    fn forget(&self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Steps of the cursor over a log line that the read cap cuts: one per cut answer that made no progress (E-CONT-8, F-QA7-1).
/// A STEP, not a line: a line over the cap on a TTY takes two (the cursor line is stepped over first, because a TTY answer is
/// cut back to its last line break), and n long lines in a row take n steps or more.
static LOG_OVERSIZE_STEPS: AtomicU64 = AtomicU64::new(0);

/// The number of steps the poll took over a log line that the read cap cuts since the agent started (VEZHA-208 E-CONT-9,
/// F-QA8-6: it was `log_lines_oversize`, which counted steps and not lines).
#[allow(dead_code)] // read by the tests; no runtime consumer until the owner decides on a self-metric for it
pub fn log_oversize_steps() -> u64 {
    LOG_OVERSIZE_STEPS.load(Ordering::Relaxed)
}

/// Container entries dropped because the list of the reconcile kept failing ([`MAX_FAILED_LISTS`] and
/// [`STALE_ENTRY_MAX_AGE`]; E-CONT-9, F-QA8-4).
static LOG_STALE_ENTRIES_DROPPED: AtomicU64 = AtomicU64::new(0);

/// The number of container entries dropped as stale since the agent started.
#[allow(dead_code)] // read by the tests; no runtime consumer until the owner decides on a self-metric for it
pub fn log_stale_entries_dropped() -> u64 {
    LOG_STALE_ENTRIES_DROPPED.load(Ordering::Relaxed)
}

/// An answer of `entry` was cut at the read cap and moved nothing: the log line after the cursor is longer than the cap
/// (F-QA7-1). The cursor has been stepped one nanosecond past its stamp by the caller; this counts the step and warns, once
/// per container. (F-QA8-3, kept as it is: the step also drops a line stamped exactly one nanosecond after the oversize line,
/// because the cursor is the filter of what is seen; the engine does not stamp two lines that close on Linux.)
fn note_oversize(entry: &mut ContainerEntry) {
    let total = LOG_OVERSIZE_STEPS.fetch_add(1, Ordering::Relaxed) + 1;
    if !entry.oversize_warned {
        entry.oversize_warned = true;
        tracing::warn!(
            container = %entry.display_name,
            key = %entry.key,
            oversize_steps_total = total,
            cap_bytes = crate::process::docker::LOG_READ_MAX,
            "stream-web: a log line of this container is longer than the read cap: it cannot be read whole, it is counted from what the cap kept (at most once) and the poll steps over it; the lines after it are read (the steps are counted in log_oversize_steps; this warning is given once per container)"
        );
    }
}

/// The most distinct client addresses that one container's window tracks as offenders (the window of a cycle of
/// pieces can hold many more lines than one 8 MiB read did): an address beyond it is counted in the totals and the
/// status classes, not in the offender list.
const OFFENDER_TRACK_MAX: usize = 100_000;

/// Cycles in which a container ended behind: its last piece was cut and its read position is more than one window
/// (`CYCLE_SECS`) behind the engine's clock.
static LOG_POLLS_BEHIND: AtomicU64 = AtomicU64::new(0);
/// Times the lag passed [`MAX_LAG_SECS`] and the poll of a container jumped ahead.
static LOG_LAG_SKIPS: AtomicU64 = AtomicU64::new(0);
/// The seconds of log (by the engine's clock) those jumps left out.
static LOG_LAG_SKIPPED_SECS: AtomicU64 = AtomicU64::new(0);
/// Lines delivered although stamped past the cap of the cursor (a clock stepped back, a bad stamp): the cursor stays
/// below such a line, so the next poll delivers it again (F-QA6-7).
static LOG_LINES_PAST_CAP: AtomicU64 = AtomicU64::new(0);

/// The number of container cycles that ended behind since the agent started.
#[allow(dead_code)] // read by the tests; no runtime consumer until the owner decides on a self-metric for it
pub fn log_polls_behind() -> u64 {
    LOG_POLLS_BEHIND.load(Ordering::Relaxed)
}

/// The number of times a container's poll jumped ahead at the hard lag bound since the agent started.
#[allow(dead_code)] // read by the tests; no runtime consumer until the owner decides on a self-metric for it
pub fn log_lag_skips() -> u64 {
    LOG_LAG_SKIPS.load(Ordering::Relaxed)
}

/// The seconds of log those jumps left out, since the agent started.
#[allow(dead_code)] // read by the tests; no runtime consumer until the owner decides on a self-metric for it
pub fn log_lag_skipped_secs() -> u64 {
    LOG_LAG_SKIPPED_SECS.load(Ordering::Relaxed)
}

/// The number of lines delivered although stamped past the cap of the cursor since the agent started (each comes again
/// in the next poll).
#[allow(dead_code)] // read by the tests; no runtime consumer until the owner decides on a self-metric for it
pub fn log_lines_past_cap() -> u64 {
    LOG_LINES_PAST_CAP.load(Ordering::Relaxed)
}

/// Whether a warning that was last given at `last` may be given again at `now`.
fn warn_due(last: Option<tokio::time::Instant>, now: tokio::time::Instant) -> bool {
    last.is_none_or(|last| now.saturating_duration_since(last) >= LAG_WARN_INTERVAL)
}

/// What one cycle has read of one container: the totals of its pieces, and where it stands.
struct CycleRead<'a> {
    entry: &'a mut ContainerEntry,
    acc: WindowAcc,
    /// A piece was read in this cycle (a container whose first read failed publishes nothing, as before).
    read: bool,
    /// The next piece should be read in this cycle: the last one was cut at the cap and moved the cursor.
    more: bool,
    /// The last piece was cut at the cap: the log goes on past what this cycle has read.
    cut: bool,
    /// The engine's clock at its last answer of this cycle.
    engine_secs: Option<i64>,
    /// The engine's clock as the answers of the cycle gave it, shared by the reads of the poll (E-CONT-8, F-QA7-5).
    clock: EngineClock,
    /// The container was marked hung when the poll began (E-CONT-10: which group of the order it was in).
    marked_before: bool,
    /// A read of this container was started in this cycle (E-CONT-9).
    tried: bool,
    /// The first read of this container in this cycle came back: with an answer, with an error, or by running into its own
    /// call timeout. One that the deadline of the poll dropped in flight did not (E-CONT-10): the container was not reached
    /// and is the first of the next poll.
    reached: bool,
    /// What this cycle says about the container's mark (E-CONT-10, F-QA9-1): `Some(true)` it HUNG (a read ran into its own
    /// call timeout, or was dropped by the deadline after running that long), `Some(false)` it answered (with a line or with
    /// an error that is not a timeout), `None` nothing was settled (not tried, or the only read was dropped sooner). The
    /// latest settled read wins.
    verdict: Option<bool>,
    /// When the read in flight began; `None` between reads. A read that the deadline drops stays here until [`note_dropped`].
    ///
    /// [`note_dropped`]: CycleRead::note_dropped
    in_flight: Option<tokio::time::Instant>,
}

impl<'a> CycleRead<'a> {
    fn new(entry: &'a mut ContainerEntry) -> Self {
        Self {
            entry,
            acc: WindowAcc::default(),
            read: false,
            more: true,
            cut: false,
            engine_secs: None,
            clock: EngineClock::default(),
            marked_before: false,
            tried: false,
            reached: false,
            verdict: None,
            in_flight: None,
        }
    }

    /// The container was in the group of the marked (hung) ones when the poll began.
    fn marked_before(mut self, marked: bool) -> Self {
        self.marked_before = marked;
        self
    }

    /// The deadline of the poll dropped the read in flight (E-CONT-10, F-QA9-1). That says the container hung only when the
    /// read had been running as long as its own call timeout (a read that the timeout and the deadline end at the same moment
    /// is a hung one whichever of the two timers is polled first); a read dropped sooner may be one that was about to answer, and
    /// the container is not demoted for it.
    fn note_dropped(&mut self) {
        if let Some(began) = self.in_flight.take() {
            if began.elapsed() >= crate::process::docker::call_timeout() {
                self.verdict = Some(true);
            }
        }
    }

    /// The reads of a poll share one [`EngineClock`] (the one of the state, which the reconcile of the cycle fed).
    fn with_clock(mut self, clock: EngineClock) -> Self {
        self.clock = clock;
        self
    }

    /// Reads the next piece of this container's log from its cursor and takes it into the totals.
    async fn read_piece(&mut self, socket: &str, clf_re: &Regex) {
        let entry = &mut *self.entry;
        // a read that the deadline of the poll drops stays "in flight" and settles nothing, unless it ran as long as the call
        // timeout (`note_dropped`); one that comes back settles the verdict below
        self.tried = true;
        self.in_flight = Some(tokio::time::Instant::now());
        // the second this read begins in: a line written after the request is at or after it
        let started_unix = now_unix_seconds();
        let piece = match crate::process::docker::fetch_log_piece(
            socket,
            &entry.id,
            entry.cursor.request_since_exact(),
            entry.tty,
        )
        .await
        {
            Ok(piece) => piece,
            Err(e) => {
                // (a timeout and a refused status are counted and warned about by the client)
                tracing::debug!(id = %entry.id, %e, "stream-web: log fetch failed");
                self.in_flight = None;
                self.reached = true;
                self.verdict = Some(crate::process::docker::is_call_timeout(&*e));
                self.more = false;
                self.cut = false;
                return;
            }
        };
        self.in_flight = None;
        self.reached = true;
        self.verdict = Some(false);
        self.read = true;
        // the engine's clock: this answer's `Date` (any HTTP date form), else the clock of an earlier answer of the cycle
        // carried forward (E-CONT-8, F-QA7-5); only when no answer of the cycle had one is the agent's clock the stand-in
        let engine_secs = self.clock.reading(piece.engine_secs);
        self.engine_secs = engine_secs.or(self.engine_secs);

        // the lines the collector has not seen, the engine's stamp cut off (VEZHA-208 E-CONT-6), and the cursor that
        // goes with them, by the engine's own clock (E-CONT-7)
        let cap = cursor::cap_for(engine_secs, clock::now());
        let window = cursor::read_window_capped(
            &log_text_for(&piece.bytes, entry.tty),
            entry.cursor.at,
            Some(cap),
        );
        if window.past_cap > 0 {
            note_past_cap(entry, window.past_cap);
        }
        let (next, unstamped) = entry
            .cursor
            .after_answer(&window, started_unix, cap, engine_secs);
        if unstamped {
            crate::process::docker::note_unstamped_poll_of(&entry.id, window.unstamped);
        }
        let progressed = next.at != entry.cursor.at;
        entry.cursor = next;

        // A cut answer that moved nothing and has no line held back by the cap of the cursor: the read starts AT the
        // cursor (inclusive), so what comes back is lines that were seen and, behind them, a line that the 8 MiB cap
        // cuts. Read again it comes back cut at the same place for ever; the cursor steps one nanosecond past its stamp
        // (the next read starts after it), the step is counted and warned about (E-CONT-8, F-QA7-1). `more` stays false:
        // this cycle does not read the same answer again.
        if piece.cut && !progressed && window.past_cap == 0 && entry.cursor.step_past_stamp() {
            note_oversize(entry);
        }

        self.acc.add(clf_re, entry.format, &window.lines);
        self.cut = piece.cut;
        // a cut answer that moved nothing (one line over the cap, a cursor held by the cap) is not read again now
        self.more = piece.cut && progressed;
    }

    /// The end of the cycle for this container: its lag, and the entry it publishes (`None` when no read answered).
    fn finish(self) -> Option<StreamWebEntry> {
        if !self.read {
            return None;
        }
        if self.cut {
            note_lag(self.entry, self.engine_secs);
        }
        let (stats, offenders) = self.acc.finish();
        Some(build_entry(self.entry, stats, offenders))
    }
}

/// `entry` ended a cycle with its log still going on past what was read. When that is more than one window behind the
/// engine's clock (`engine_secs`, else the agent's) it is counted and warned about (at most once per
/// [`LAG_WARN_INTERVAL`] per container), and past [`MAX_LAG_SECS`] the poll jumps ahead (counted, warned about every time).
fn note_lag(entry: &mut ContainerEntry, engine_secs: Option<i64>) {
    let now_secs = engine_secs.unwrap_or_else(now_unix_seconds);
    let lag = now_secs - entry.cursor.request_since();
    if lag <= CYCLE_SECS as i64 {
        return;
    }
    let behind = LOG_POLLS_BEHIND.fetch_add(1, Ordering::Relaxed) + 1;
    if lag > MAX_LAG_SECS {
        let skips = LOG_LAG_SKIPS.fetch_add(1, Ordering::Relaxed) + 1;
        LOG_LAG_SKIPPED_SECS.fetch_add((lag - CYCLE_SECS as i64) as u64, Ordering::Relaxed);
        tracing::warn!(
            container = %entry.display_name,
            key = %entry.key,
            lag_secs = lag,
            skipped_secs = lag - CYCLE_SECS as i64,
            lag_skips_total = skips,
            "stream-web: the log poll of this container fell more than {MAX_LAG_SECS} s behind (it writes faster than the agent can read it): the poll jumps ahead to one window behind the engine's clock and the log in between is not counted"
        );
        entry.cursor = cursor::Cursor::starting_at(now_secs - CYCLE_SECS as i64);
        return;
    }
    let now = tokio::time::Instant::now();
    if warn_due(entry.lag_warned, now) {
        entry.lag_warned = Some(now);
        tracing::warn!(
            container = %entry.display_name,
            key = %entry.key,
            lag_secs = lag,
            polls_behind_total = behind,
            "stream-web: the log poll of this container is more than one window behind: it writes more than one cycle can read (the reading goes on from where it stopped in the next cycle; the counts of this container are late by the lag)"
        );
    }
}

/// `lines` lines were delivered although stamped past the cap of the cursor (F-QA6-7): counted, and warned about at most
/// once per [`LAG_WARN_INTERVAL`] per container. Each comes again in the next poll while it stays in the log; no other
/// line is lost or repeated for it.
fn note_past_cap(entry: &mut ContainerEntry, lines: usize) {
    let total = LOG_LINES_PAST_CAP.fetch_add(lines as u64, Ordering::Relaxed) + lines as u64;
    let now = tokio::time::Instant::now();
    if warn_due(entry.cap_warned, now) {
        entry.cap_warned = Some(now);
        tracing::warn!(
            container = %entry.display_name,
            key = %entry.key,
            lines,
            lines_past_cap_total = total,
            "stream-web: log lines of this container are stamped more than {} s ahead of the engine's clock (a clock stepped back, a bad stamp): each is counted again by every poll until the clock reaches it, and nothing else is repeated or lost",
            cursor::CURSOR_LEAD_SECS
        );
    }
}

// ── Helpers ──────────────────────────────────────────────────────────

fn now_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn stable_container_key(container: &serde_json::Value, labels: &serde_json::Value) -> String {
    // Priority: compose service → swarm service → container name
    if let Some(svc) = labels["com.docker.compose.service"].as_str() {
        if let Some(project) = labels["com.docker.compose.project"].as_str() {
            return format!("compose:{project}/{svc}");
        }
        return format!("compose:{svc}");
    }
    if let Some(svc) = labels["com.docker.swarm.service.name"].as_str() {
        return format!("swarm:{svc}");
    }
    let name = container["Names"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|n| n.as_str())
        .map(|s| s.trim_start_matches('/'))
        .unwrap_or("");
    format!("container:{name}")
}

fn display_name(
    container: &serde_json::Value,
    labels: &serde_json::Value,
    key: &str,
) -> String {
    if let Some(svc) = labels["com.docker.compose.service"].as_str() {
        return svc.to_string();
    }
    if let Some(svc) = labels["com.docker.swarm.service.name"].as_str() {
        return svc.to_string();
    }
    container["Names"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|n| n.as_str())
        .map(|s| s.trim_start_matches('/').to_string())
        .unwrap_or_else(|| key.to_string())
}

fn find_bind_mount(
    server_type: &str,
    inspect: &serde_json::Value,
) -> Option<PathBuf> {
    let mounts = inspect["Mounts"].as_array()?;
    let dests = match server_type {
        "nginx" => &["/var/log/nginx"][..],
        "apache" => &["/var/log/apache2", "/var/log/httpd"][..],
        "traefik" => &["/var/log/traefik", "/logs", "/data/logs", "/etc/traefik/log"][..],
        _ => &[][..],
    };
    for mount in mounts {
        let dest = mount["Destination"].as_str().unwrap_or("");
        for d in dests {
            if dest == *d {
                if let Some(src) = mount["Source"].as_str() {
                    return Some(PathBuf::from(src));
                }
            }
        }
    }
    None
}

fn detect_format(
    server_type: &str,
    inspect: Option<&serde_json::Value>,
) -> LogFormat {
    if server_type != "traefik" {
        return LogFormat::Clf;
    }
    // For Traefik, peek at its CLI args/env to see if --accesslog.format=json.
    if let Some(v) = inspect {
        let args = v["Args"].as_array().cloned().unwrap_or_default();
        let cmd = v["Config"]["Cmd"].as_array().cloned().unwrap_or_default();
        let env = v["Config"]["Env"].as_array().cloned().unwrap_or_default();
        let mut all: Vec<String> = Vec::new();
        for a in args.iter().chain(cmd.iter()).chain(env.iter()) {
            if let Some(s) = a.as_str() {
                all.push(s.to_string());
            }
        }
        if all.iter().any(|s| s.contains("accesslog.format=json")
            || s.contains("TRAEFIK_ACCESSLOG_FORMAT=json"))
        {
            return LogFormat::TraefikJson;
        }
    }
    // Default Traefik file-log format is CLF; assume that.
    LogFormat::Clf
}

/// Docker's container log API multiplexes stdout+stderr into 8-byte-framed
/// chunks when the container was started without a TTY (the common case
/// for web servers). Frame layout: `[stream_type, 0, 0, 0, size_u32_be]`
/// followed by `size` bytes of payload. We concatenate payloads, then
/// split by newline.
///
/// It takes the RAW BYTES of the answer (VEZHA-208 E-CONT-4, QA finding F20): the size field of a header is a
/// binary number, and one with a byte over 0x7f (a line of 128 to 255 bytes) is not valid UTF-8, so the old `&str`
/// came out of a lossy conversion that had replaced it with U+FFFD and read the frames after it out of step. The
/// payloads become text only after the frames are cut out and joined: a character that a frame boundary splits is
/// whole again, and a byte that is not UTF-8 becomes U+FFFD inside its own line.
///
/// `tty` is the container's `Config.Tty` when it is known (VEZHA-208 E-CONT-5), and it alone decides whether the
/// bytes are frames or plain text (`crate::process::docker::log_is_framed`): the container has frames exactly when
/// it has no TTY, whatever its first byte is. Only without it does the first byte decide (printable ASCII: plain).
///
/// Since E-CONT-6 the poll reads its lines through `log_text_for` and the cursor (`streamweb_cursor`), which also cut the
/// engine's stamp off; this plain demux is what the tests of the framing read an answer with.
#[cfg(test)]
pub(crate) fn demux_docker_log_stream_for(bytes: &[u8], tty: Option<bool>) -> Vec<String> {
    log_text_for(bytes, tty)
        .split('\n')
        .filter(|l| !l.is_empty())
        .map(|s| s.to_string())
        .collect()
}

/// The text of a log answer: the payloads of the frames joined (a container without a TTY), or the bytes as they
/// are (a TTY), as UTF-8 with U+FFFD for a byte that is not (see [`demux_docker_log_stream_for`]). The poll reads its
/// lines from it through the cursor (VEZHA-208 E-CONT-6), which needs to see whether the text ends in a line break.
fn log_text_for(bytes: &[u8], tty: Option<bool>) -> String {
    let out: Vec<u8> = if crate::process::docker::log_is_framed(tty, bytes) {
        crate::process::docker::unframe(bytes)
    } else {
        bytes.to_vec()
    };
    // no second copy when the bytes are valid UTF-8 (an 8 MiB answer)
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// [`demux_docker_log_stream_for`] with no `Config.Tty` (the first-byte rule decides); the tests of E-CONT-3 and
/// E-CONT-4 read the poll through it.
#[cfg(test)]
pub(crate) fn demux_docker_log_stream(bytes: &[u8]) -> Vec<String> {
    demux_docker_log_stream_for(bytes, None)
}

#[derive(Default)]
struct WindowStats {
    total: u64,
    s2: u64,
    s3: u64,
    s4: u64,
    s5: u64,
}

#[derive(Default)]
struct OffenderAgg {
    count_4xx: u64,
    count_5xx: u64,
    total: u64,
    last_seen: Option<Timestamp>,
}

/// The totals of the lines a container's window has delivered so far in a cycle: one [`WindowAcc::add`] per piece (VEZHA-208
/// E-CONT-7), and [`WindowAcc::finish`] makes the stats and the offender list of the whole window.
#[derive(Default)]
struct WindowAcc {
    stats: WindowStats,
    per_ip: HashMap<String, OffenderAgg>,
}

impl WindowAcc {
    fn add(&mut self, clf_re: &Regex, format: LogFormat, lines: &[String]) {
        for line in lines {
            let parsed = match format {
                LogFormat::Clf => parse_clf_line(clf_re, line),
                LogFormat::TraefikJson => parse_traefik_json(line),
            };
            let Some((ip, status, ts)) = parsed else {
                continue;
            };
            self.stats.total += 1;
            let class = status / 100;
            match class {
                2 => self.stats.s2 += 1,
                3 => self.stats.s3 += 1,
                4 => self.stats.s4 += 1,
                5 => self.stats.s5 += 1,
                _ => {}
            }
            if class == 4 || class == 5 {
                // a new address past the bound is in the totals above, not in the offender list
                if self.per_ip.len() >= OFFENDER_TRACK_MAX && !self.per_ip.contains_key(&ip) {
                    continue;
                }
                let agg = self.per_ip.entry(ip).or_default();
                agg.total += 1;
                if class == 4 {
                    agg.count_4xx += 1;
                } else {
                    agg.count_5xx += 1;
                }
                if agg.last_seen.map(|t| ts > t).unwrap_or(true) {
                    agg.last_seen = Some(ts);
                }
            }
        }
    }

    fn finish(self) -> (WindowStats, Vec<(String, OffenderAgg)>) {
        // Cooldown + top N
        let mut offenders: Vec<(String, OffenderAgg)> = self
            .per_ip
            .into_iter()
            .filter(|(_, a)| (a.count_4xx + a.count_5xx) >= OFFENDER_ERROR_THRESHOLD)
            .collect();
        offenders.sort_by_key(|o| std::cmp::Reverse(o.1.count_4xx + o.1.count_5xx));
        offenders.truncate(OFFENDER_TOP_N);
        (self.stats, offenders)
    }
}

fn parse_clf_line(re: &Regex, line: &str) -> Option<(String, u16, Timestamp)> {
    let caps = re.captures(line)?;
    let ip = caps.get(1)?.as_str().to_string();
    let ts_raw = caps.get(2)?.as_str();
    let status: u16 = caps.get(5)?.as_str().parse().ok()?;
    let ts = clock::parse_clf(ts_raw)?;
    Some((ip, status, ts))
}

/// Traefik v2+ JSON access log: every line is one JSON object per
/// request. We extract the fields we need and ignore the rest.
fn parse_traefik_json(line: &str) -> Option<(String, u16, Timestamp)> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let ip = v["ClientHost"].as_str()
        .or_else(|| v["client_host"].as_str())?
        .to_string();
    let status = v["DownstreamStatus"].as_u64()
        .or_else(|| v["downstream_status"].as_u64())? as u16;
    let ts_raw = v["StartUTC"].as_str()
        .or_else(|| v["time"].as_str())
        .or_else(|| v["StartLocal"].as_str())?;
    let ts = clock::parse_rfc3339(ts_raw).unwrap_or_else(clock::now);
    Some((ip, status, ts))
}

fn build_entry(
    entry: &ContainerEntry,
    stats: WindowStats,
    offenders: Vec<(String, OffenderAgg)>,
) -> StreamWebEntry {
    let error_rate_pct = if stats.total > 0 {
        ((stats.s4 + stats.s5) as f64 / stats.total as f64) * 100.0
    } else {
        0.0
    };
    let offender_count = offenders.len() as i64;
    let mut worst = 0.0f64;
    let top_offenders: Vec<WebOffenderIp> = offenders
        .into_iter()
        .map(|(ip, agg)| {
            let rate = if agg.total > 0 {
                (agg.count_4xx + agg.count_5xx) as f64 / agg.total as f64 * 100.0
            } else {
                0.0
            };
            if rate > worst {
                worst = rate;
            }
            WebOffenderIp {
                ip,
                count_4xx: agg.count_4xx as i64,
                count_5xx: agg.count_5xx as i64,
                total: agg.total as i64,
                error_rate_pct: rate,
                last_seen: agg.last_seen.map(|t| prost_types::Timestamp {
                    seconds: clock::unix_secs(t),
                    nanos: 0,
                }),
            }
        })
        .collect();

    StreamWebEntry {
        server_type: entry.server_type.clone(),
        container_key: entry.key.clone(),
        container_name: entry.display_name.clone(),
        format: match entry.format {
            LogFormat::Clf => "clf".to_string(),
            LogFormat::TraefikJson => "traefik-json".to_string(),
        },
        requests_per_min: stats.total as i64,
        status_2xx: stats.s2 as i64,
        status_3xx: stats.s3 as i64,
        status_4xx: stats.s4 as i64,
        status_5xx: stats.s5 as i64,
        error_rate_pct,
        top_offenders,
        offender_count,
        worst_error_rate_pct: worst,
    }
}



/// The cursor of the poll: where it has read to, by the engine's own stamps (VEZHA-208 E-CONT-6).
#[path = "streamweb_cursor.rs"]
mod cursor;

/// The poll lays a log out by the container's `Config.Tty` (VEZHA-208 E-CONT-5), against a fake engine on a unix socket.
#[cfg(all(test, unix))]
#[path = "streamweb_econt5_socket_tests.rs"]
mod econt5_socket_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression guard for the missing-web-pages outage: a previous
    /// implementation of `refresh_discovery` called
    /// `collect_log_sources_public()`, which internally spins up a
    /// tokio runtime and `block_on`s inside it. When the discovery
    /// loop is already running under a tokio current-thread runtime
    /// (see `spawn_discovery_loop`), that nested `block_on` panics
    /// with "Cannot start a runtime from within a runtime", the
    /// background thread dies, `STREAM_WEB_DISCOVERY` stays `None`,
    /// and the Web Stats + Stream Web sub-nav links never appear.
    ///
    /// We exercise `refresh_discovery` inside a tokio current-thread
    /// runtime (same shape as production) and require that it
    /// completes without panicking. Host discovery on a dev box finds
    /// nothing and any attempted Docker call swallows its own error,
    /// so the function is safe to run in CI; the test is specifically
    /// about proving the function does not panic under an ambient
    /// tokio context.
    #[tokio::test(flavor = "current_thread")]
    async fn refresh_discovery_does_not_panic_in_async_context() {
        // If this line panics the test fails — regression is caught.
        refresh_discovery().await;
    }

    /// VEZHA-155: a thread of a stopped run that wakes up after the next run started must not clear
    /// the snapshots of the new run; the latest run still clears them when it ends.
    #[test]
    fn a_stale_run_does_not_clear_the_snapshots_of_the_newer_run() {
        let snapshots = Mutex::new(vec![StreamWebEntry::default()]);
        let latest = AtomicU64::new(0);

        // run 1 started, then run 2 started before run 1's thread woke up and exited
        latest.store(1, Ordering::SeqCst);
        latest.store(2, Ordering::SeqCst);
        clear_snapshots_if_latest_run(&snapshots, &latest, 1);
        assert_eq!(
            snapshots.lock().unwrap().len(),
            1,
            "the stale run cleared the snapshots of the new run"
        );

        // the latest run clears them when it ends
        clear_snapshots_if_latest_run(&snapshots, &latest, 2);
        assert!(
            snapshots.lock().unwrap().is_empty(),
            "the latest run left its snapshots behind"
        );
    }

    /// Every start of the collector takes a new, higher generation.
    #[test]
    fn every_start_takes_a_new_generation() {
        // (the counter belongs to the caller now: a collector instance, here the test)
        let generations = Arc::new(AtomicU64::new(0));
        let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
        let flag = Arc::new(AtomicBool::new(false)); // false: the thread's loop ends at once
        spawn_stream_web_collector(flag.clone(), snapshots.clone(), generations.clone());
        spawn_stream_web_collector(flag, snapshots, generations.clone());
        assert_eq!(generations.load(Ordering::SeqCst), 2);
    }
}
