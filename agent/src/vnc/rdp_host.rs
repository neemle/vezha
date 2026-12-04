//! Keeps the host's own Remote Desktop service available for the RDP
//! bridge, and puts it back the way it was afterwards.
//!
//! If RDP is already enabled the guard changes nothing. If it is disabled
//! (the Windows default) the agent — which runs as SYSTEM — turns it on
//! for the lifetime of the bridge sessions and flips it back when the
//! last one ends. No firewall rule is ever added: the agent only talks to
//! 127.0.0.1, which the Windows firewall does not filter, so port 3389
//! stays closed to the network.
//!
//! Opt out with `rdp_auto_enable = false` in agent.toml.
//!
//! # Test seam (VEZHA-26 R1)
//!
//! The guard's logic (read the setting, flip it, count the sessions, restore
//! after the last one) is portable; only the five host calls are Windows
//! specific. They sit behind [`HostOps`], so the logic runs in the unit tests
//! on any platform against a recording fake, and the Windows implementation
//! (`WindowsHost`, `cfg(windows)`) is the one the agent uses. Behaviour on
//! Windows is unchanged.
//!
//! # Providers and the restore marker (VEZHA-26 R4a)
//!
//! Nothing in the bridge names the real machine any more. The bridge asks a [`HostProvider`] for
//! a guard; the provider the agent uses on Windows is [`LocalHostProvider::real`], and a test
//! hands the manager a fake one (`vnc::platform`), so no production function needs to know it is
//! being tested and no test-only branch sits in this file.
//!
//! The guard's flip of `fDenyTSConnections` lived in memory only (G1): an agent that crashed, was
//! killed or restarted for an upgrade in the middle of a session left Remote Desktop ENABLED. The
//! agent now writes a small marker file (owner-only, atomic: [`FileMarkerStore`]) BEFORE it
//! flips the setting, removes it after the setting is restored, and [`restore_on_start`] reads it
//! as the first thing the agent does after a start and puts the setting back. If the marker
//! cannot be written the setting is NOT flipped (fail closed: an exposure nobody could undo is
//! worse than a refused login). TermService is not stopped on restore, as before: with
//! `fDenyTSConnections` back at 1 the service does not accept connections.
//!
//! # Hardening of the restore (VEZHA-26 R4a-2)
//!
//! * The start-up restore only ever writes 1 ([`RESTORE_TO`]); a marker naming anything else is
//!   consumed without touching the host (F1). (A file that is not text was set aside in R4a-2;
//!   R4a-3 reads it lossily instead, see below.)
//! * A restore that fails inside the process keeps the flip and is retried: by the next last guard
//!   and by a retry thread with doubling pauses (1 s up to 60 s) until it works ([`RestoreRetry`],
//!   F2). The restore at START is still tried once per start (no retry: a retry thread there would
//!   have to share the process state before the data directory is settled).
//! * The setting is read under the state lock, so a guard is never returned over a host that an
//!   ending guard has just refused again (F3).
//! * `reg` and `sc` are killed after [`COMMAND_TIMEOUT`] (F8).
//!
//! # Hardening, third round (VEZHA-26 R4a-3)
//!
//! * A marker file is read as bytes and decoded lossily ([`FileMarkerStore::load`]): a rotted or
//!   binary file restores to 1 and is consumed, like any other garbage (F5, F5b). Nothing is set
//!   aside any more.
//! * [`run_within`] is bounded also when the child exits and leaves a grandchild holding the pipe,
//!   and keeps at most [`COMMAND_OUTPUT_MAX`] bytes of output (F8b, F8c).
//! * A `reg query` of the setting that fails or runs out of time is [`DenySetting::Unknown`], not
//!   "refused": the guard leaves the setting alone instead of flipping it and later switching off
//!   a Remote Desktop an administrator had enabled (F9, the slow-read variant).
//!
//! # Hardening, fourth round (VEZHA-26 R4a-4)
//!
//! * An enable that reports a failure may still have landed (a `reg add` killed at its limit after
//!   the registry took it): the guard writes 1 back at once, and when that fails too keeps the
//!   marker and the flip so that the retry and the next start restore it ([`settle_failed_enable`],
//!   F12).
//! * The marker file is read up to [`MARKER_MAX_BYTES`] only; a bigger file reads as a rotted
//!   one (restore to 1, consumed).
//! * `sc start TermService` is not run when the setting could not be read.
//! * The reader thread of a finished [`run_within`] call ends at its next read, also past the
//!   output cap (F8d).

// Off Windows this module is compiled for the tests only; the Windows
// implementation and its entry point are cfg(windows).
#![cfg_attr(not(windows), allow(dead_code))]

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};

use std::time::Duration;

const TS_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server";
const TCP_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// What the guard needs from the host. All calls are blocking.
pub trait HostOps: Send + Sync {
    /// The REG_DWORD `name` under `key`, if present.
    fn read_dword(&self, key: &str, name: &str) -> Option<u32>;
    /// Set `fDenyTSConnections` (1 = Remote Desktop refused, 0 = allowed).
    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String>;
    /// Ask the service manager to start TermService (best effort).
    fn start_term_service(&self);
    /// Wait until 127.0.0.1:`port` accepts connections; false when it never does.
    fn wait_listening(&self, port: u16) -> bool;
    /// `rdp_auto_enable` of agent.toml (true when the file cannot be read).
    fn rdp_auto_enable(&self) -> bool;
    /// What the registry says about `fDenyTSConnections` (VEZHA-26 R4a-3, F9): a value, no value,
    /// or that it could not be read. The default asks [`HostOps::read_dword`], where `None` is
    /// "no value"; a host whose read can fail or be slow (`WindowsHost`) answers
    /// [`DenySetting::Unknown`] for that, so the guard does not take a failed read for "refused".
    fn read_deny(&self) -> DenySetting {
        match self.read_dword(TS_KEY, DENY_VALUE) {
            Some(value) => DenySetting::Value(value),
            None => DenySetting::Absent,
        }
    }
}

/// What the guard knows about the Remote Desktop setting `fDenyTSConnections`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenySetting {
    /// The registry holds this number (0 = Remote Desktop allowed, anything else = refused).
    Value(u32),
    /// The registry has no such value: the Windows default is refused.
    Absent,
    /// The read did not work: `reg query` failed, was killed at its limit, or answered something
    /// that is no number. The setting may be on or off: the guard must not act as if it were off.
    Unknown,
}

/// The one value the agent ever puts `fDenyTSConnections` back to: 1, Remote Desktop refused. The
/// guard only flips a host that has it refused (and writes that as the marker), and the start-up
/// restore writes this constant and nothing else, whatever a marker file says (VEZHA-26 R4a-2, F1):
/// the marker can only ever make the host SAFER, never enable it.
const RESTORE_TO: u32 = 1;

/// What the agent keeps on disk about a Remote Desktop setting it changed: the value the setting
/// was. Written before the flip, removed after the restore, read once at the next start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Marker {
    /// `fDenyTSConnections` as it was (1 = Remote Desktop refused, the only value the guard
    /// ever flips from and the only one the agent writes). The restore acts on this value only
    /// when it is [`RESTORE_TO`]; a marker naming anything else is not the agent's.
    pub deny_ts_connections: u32,
}

impl Marker {
    /// The marker the guard writes: the host had Remote Desktop refused.
    const ORIGINALLY_DENIED: Marker = Marker {
        deny_ts_connections: RESTORE_TO,
    };

    fn to_json(self) -> String {
        format!(
            r#"{{"version":1,"deny_ts_connections":{}}}"#,
            self.deny_ts_connections
        )
    }

    /// The marker in `text`. A file that does not parse, or names a number other than 0, is a torn
    /// or foreign write of a file only the guard writes: it reads as the refused marker, the safe
    /// value. A well-formed 0 is kept as 0 so that the restore can SEE it and refuse it
    /// ([`restore_pending`]): it is a value the agent never writes.
    fn parse(text: &str) -> Marker {
        let value = serde_json::from_str::<serde_json::Value>(text)
            .ok()
            .and_then(|v| v.get("deny_ts_connections")?.as_u64());
        Marker {
            deny_ts_connections: match value {
                Some(0) => 0,
                _ => RESTORE_TO,
            },
        }
    }
}

/// What a marker store found. Whatever the bytes of the file are, they read as a marker (a torn,
/// foreign or rotted file reads as the refused marker, see [`Marker`]): the agent only ever writes
/// the one value, so there is no "corrupt" case to treat apart (VEZHA-26 R4a-3, F5). The enum keeps
/// the shape of the answer of [`MarkerStore::load`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stored {
    /// The marker.
    Marker(Marker),
}

/// Where the marker lives. All calls are blocking.
pub trait MarkerStore: Send + Sync {
    /// Record `marker`, replacing any earlier one. Atomic: a crash leaves the old file or the new.
    fn save(&self, marker: Marker) -> Result<(), String>;
    /// What is recorded; `Ok(None)` when there is nothing, `Err` when it cannot be read at all.
    fn load(&self) -> Result<Option<Stored>, String>;
    /// Remove the marker (no marker is not an error).
    fn clear(&self) -> Result<(), String>;
}

/// The name of the marker file in the agent's data directory.
const MARKER_FILE: &str = "rdp-restore.json";

/// The most bytes of a marker file that are read (VEZHA-26 R4a-4). The agent writes about forty;
/// a file over this size is not its marker and counts as a rotted one: it restores to 1 and is
/// consumed (the R4a-3 rule), without the whole file being read into memory first.
const MARKER_MAX_BYTES: usize = 64 * 1024;

/// All of `reader` when it holds at most `max` bytes; `None` when it holds more (at most
/// `max + 1` bytes are read).
fn read_capped(reader: impl std::io::Read, max: usize) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    reader.take(max as u64 + 1).read_to_end(&mut bytes)?;
    Ok((bytes.len() <= max).then_some(bytes))
}

/// The marker as a file, written through the agent's one private-file writer
/// (`tls::write_atomic`: a private temporary file, flushed, renamed over the target; mode 0600
/// where the platform has modes; on Windows the file inherits the ACL of the data directory,
/// which the service installer locks down).
pub struct FileMarkerStore {
    path: PathBuf,
}

impl FileMarkerStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl MarkerStore for FileMarkerStore {
    fn save(&self, marker: Marker) -> Result<(), String> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        crate::tls::write_atomic(&self.path, marker.to_json().as_bytes()).map_err(|e| e.to_string())
    }

    fn load(&self) -> Result<Option<Stored>, String> {
        // Bytes, not `read_to_string`, and read lossily: a file that is not UTF-8 (a rotted or
        // foreign one) is not a read error that every start would answer with `Failed` for ever,
        // and not a file to keep aside either: it parses as "not a 0" like any other garbage and
        // the restore puts the setting back to 1, the one value the agent ever writes (F5).
        // At most [`MARKER_MAX_BYTES`] are read (R4a-4): a file that is bigger is no marker the
        // agent wrote, and reads as the refused one without being read into memory.
        let file = match std::fs::File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        match read_capped(file, MARKER_MAX_BYTES) {
            Ok(Some(bytes)) => Ok(Some(Stored::Marker(Marker::parse(
                &String::from_utf8_lossy(&bytes),
            )))),
            Ok(None) => Ok(Some(Stored::Marker(Marker::ORIGINALLY_DENIED))),
            Err(e) => Err(e.to_string()),
        }
    }

    fn clear(&self) -> Result<(), String> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// What the state counts, under one lock.
#[derive(Default)]
struct Counts {
    /// guards alive
    active: usize,
    /// whether *we* flipped `fDenyTSConnections` and have not put it back yet (it stays set after
    /// a restore that FAILED, so that the next last guard and the retry try again: F2)
    flipped: bool,
    /// whether a retry of the restore is already running (never two)
    retrying: bool,
}

/// How a failed restore is tried again (VEZHA-26 R4a-2, F2): `start` takes an `attempt` that
/// reports whether it is done and runs it again and again, after longer and longer pauses, until
/// it says so (or the process ends). The attempt does the real work under the state's lock; this
/// seam owns only the TIME, so a test fires the attempts by hand with no clock and no sleep.
/// Returns false when nothing could be started (the state then lets the next failure try again).
pub trait RestoreRetry: Send + Sync {
    fn start(&self, attempt: Box<dyn FnMut() -> bool + Send>) -> bool;
}

/// The pause before the first retry, and the cap the doubling pauses stop at: an exposure that
/// stays open is retried at least once a minute for as long as the process lives.
const RETRY_FIRST_PAUSE: Duration = Duration::from_secs(1);
const RETRY_MAX_PAUSE: Duration = Duration::from_secs(60);

/// The pause after `pause`: doubled, never more than [`RETRY_MAX_PAUSE`].
fn next_pause(pause: Duration) -> Duration {
    (pause * 2).min(RETRY_MAX_PAUSE)
}

/// Pause (`sleep`), attempt, and again with a longer pause until the attempt says it is done.
fn retry_loop(mut sleep: impl FnMut(Duration), mut attempt: impl FnMut() -> bool) {
    let mut pause = RETRY_FIRST_PAUSE;
    loop {
        sleep(pause);
        if attempt() {
            return;
        }
        pause = next_pause(pause);
    }
}

/// The agent's retry: one detached thread per failed restore that sleeps between the attempts. It
/// ends with the restore or with the process.
pub struct ThreadRetry {
    sleep: fn(Duration),
}

impl ThreadRetry {
    pub fn real() -> Self {
        Self {
            sleep: std::thread::sleep,
        }
    }

    /// Instant pauses, for a test that runs the real thread.
    #[cfg(test)]
    fn without_pauses() -> Self {
        Self { sleep: |_| {} }
    }
}

impl RestoreRetry for ThreadRetry {
    fn start(&self, attempt: Box<dyn FnMut() -> bool + Send>) -> bool {
        let sleep = self.sleep;
        let spawned = std::thread::Builder::new()
            .name("vezha-rdp-restore".to_owned())
            .spawn(move || retry_loop(sleep, attempt));
        if let Err(e) = &spawned {
            tracing::warn!("RDP bridge: could not start the restore retry: {e}");
        }
        spawned.is_ok()
    }
}

/// The guards' counts, the marker store that survives the process (none: nothing is persisted,
/// the in-memory behaviour of before R4a, which the tests of the guard's logic use) and the retry
/// of a failed restore (none: a failed restore is retried only by the next last guard and the
/// next start; the agent's state arms [`ThreadRetry`]).
#[derive(Default)]
pub struct HostState {
    counts: Mutex<Counts>,
    store: Option<Arc<dyn MarkerStore>>,
    retry: Option<Arc<dyn RestoreRetry>>,
}

impl HostState {
    pub fn with_store(store: Arc<dyn MarkerStore>) -> Self {
        Self {
            store: Some(store),
            ..Self::default()
        }
    }

    /// This state, retrying a failed restore through `retry`.
    pub fn with_retry(mut self, retry: Arc<dyn RestoreRetry>) -> Self {
        self.retry = Some(retry);
        self
    }

    #[cfg(test)]
    fn snapshot(&self) -> (usize, bool) {
        let st = self.counts.lock().expect("state");
        (st.active, st.flipped)
    }
}

pub struct HostGuard {
    port: u16,
    ops: Arc<dyn HostOps>,
    state: Arc<HostState>,
}

/// What the bridge needs to get a guard on SOME host: the one seam between the bridge and the
/// machine. The agent's provider is [`LocalHostProvider::real`]; a test gives the manager a fake
/// (`vnc::platform`), and nothing reaches the registry or the service manager except through
/// this call.
pub trait HostProvider: Send + Sync {
    /// A guard that keeps Remote Desktop available until it is dropped, or why it cannot.
    fn acquire(&self) -> Pin<Box<dyn Future<Output = Result<HostGuard, String>> + Send>>;
}

/// The provider over a [`HostOps`] and the guard state of the process.
pub struct LocalHostProvider {
    ops: Arc<dyn HostOps>,
    state: Arc<HostState>,
}

impl LocalHostProvider {
    pub fn new(ops: Arc<dyn HostOps>, state: Arc<HostState>) -> Self {
        Self { ops, state }
    }

    /// A Windows host over `system`, sharing the process-wide guard state ([`process_state`]):
    /// every manager of the process (a new one per gRPC connection) refcounts the SAME flip, so
    /// the first bridge to leave never restores the setting under another one.
    pub fn process_wide<S: System + 'static>(system: S) -> Self {
        Self::new(Arc::new(WindowsHost(system)), process_state())
    }

    /// The agent's provider on a Windows host: the real registry and service manager.
    #[cfg(windows)]
    pub fn real() -> Self {
        Self::process_wide(RealSystem)
    }

    #[cfg(test)]
    pub(crate) fn state(&self) -> &Arc<HostState> {
        &self.state
    }
}

impl HostProvider for LocalHostProvider {
    fn acquire(&self) -> Pin<Box<dyn Future<Output = Result<HostGuard, String>> + Send>> {
        Box::pin(HostGuard::acquire_on(self.ops.clone(), self.state.clone()))
    }
}

impl HostGuard {
    pub fn port(&self) -> u16 {
        self.port
    }

    /// [`HostGuard::acquire_with`] on the blocking pool (the calls it makes block).
    pub async fn acquire_on(
        ops: Arc<dyn HostOps>,
        state: Arc<HostState>,
    ) -> Result<HostGuard, String> {
        tokio::task::spawn_blocking(move || Self::acquire_with(ops, state))
            .await
            .map_err(|e| e.to_string())?
    }

    /// The guard's logic against any host. Blocking.
    pub fn acquire_with(ops: Arc<dyn HostOps>, state: Arc<HostState>) -> Result<HostGuard, String> {
        let port = ops.read_dword(TCP_KEY, "PortNumber").unwrap_or(3389) as u16;

        let mut st = state
            .counts
            .lock()
            .map_err(|_| "state poisoned".to_owned())?;
        // Read UNDER the lock (VEZHA-26 R4a-2, F3): read before it, a viewer that reconnects while
        // the old bridge ends could see the setting still enabled, then wait for the lock while the
        // old guard restored it, and return an `Ok` guard over a refused host.
        // An unreadable setting (a `reg query` that failed or ran out of time) is NOT "refused"
        // (VEZHA-26 R4a-3, F9): taken for refused, the guard would write its marker, flip a setting
        // an administrator had enabled (a no-op) and, at the end, switch Remote Desktop OFF for
        // good. Unknown leaves the setting alone: no marker, no flip, nothing to restore; the
        // session goes on as on an enabled host and, if the service is not accepting connections
        // after all, ends with the error of the port wait.
        let setting = ops.read_deny();
        let denied = match setting {
            DenySetting::Value(value) => value != 0,
            DenySetting::Absent => true,
            DenySetting::Unknown => {
                tracing::warn!(
                    "RDP bridge: the Remote Desktop setting could not be read; leaving it as it is"
                );
                false
            }
        };
        if denied {
            if !ops.rdp_auto_enable() {
                return Err(
                    "Remote Desktop is disabled on this host (rdp_auto_enable = false)".to_owned(),
                );
            }
            // The marker first, the flip second: a crash between the two leaves a marker that
            // restores a setting nobody changed (harmless); the other order leaves an enabled
            // host nobody knows to restore (G1).
            if let Some(store) = &state.store {
                store.save(Marker::ORIGINALLY_DENIED).map_err(|e| {
                    format!(
                        "Remote Desktop was not enabled: the restore marker could not be written ({e})"
                    )
                })?;
            }
            if let Err(e) = ops.set_deny_ts_connections(0) {
                // An error is not "nothing was written" (VEZHA-26 R4a-4, F12): a `reg add` that
                // ran out of its limit and was killed may have been taken by the registry first.
                settle_failed_enable(&ops, &state, &mut st);
                return Err(format!("Could not enable Remote Desktop: {e}"));
            }
            st.flipped = true;
            tracing::info!(
                "RDP bridge: enabled Remote Desktop on the host (will restore afterwards)"
            );
        }
        st.active += 1;
        drop(st);

        // The service is start-on-demand by default; make sure it runs and is listening before
        // the client connects. NOT when the setting could not be read (VEZHA-26 R4a-4): the
        // service manager is then not asked to start a service on a host whose Remote Desktop
        // may be off on purpose; the session waits for the port as it is, and ends with the error
        // of that wait if nothing listens.
        if setting != DenySetting::Unknown {
            ops.start_term_service();
        }
        let up = ops.wait_listening(port);
        let guard = HostGuard { port, ops, state };
        if !up {
            // Dropping `guard` restores the setting we just changed.
            return Err(if setting == DenySetting::Unknown {
                format!(
                    "Remote Desktop is not listening on port {port} (its setting could not be read)"
                )
            } else {
                format!("Remote Desktop is not listening on port {port}")
            });
        }
        Ok(guard)
    }
}

impl Drop for HostGuard {
    fn drop(&mut self) {
        let Ok(mut st) = self.state.counts.lock() else {
            return;
        };
        st.active = st.active.saturating_sub(1);
        if st.active == 0 && st.flipped {
            restore_flip(&self.ops, &self.state, &mut st);
        }
    }
}

/// Put the setting back after our flip (the caller holds the lock and knows nobody is using the
/// setting). Done: the flip is forgotten and the marker removed. Failed: the flip is KEPT (the
/// next last guard tries again), the marker stays (the next start tries again) and a retry runs
/// in the meantime (F2): Remote Desktop must not stay open for as long as the process lives.
fn restore_flip(ops: &Arc<dyn HostOps>, state: &Arc<HostState>, st: &mut Counts) -> bool {
    match ops.set_deny_ts_connections(RESTORE_TO) {
        Ok(()) => {
            st.flipped = false;
            tracing::info!("RDP bridge: restored Remote Desktop to disabled");
            clear_marker(state, "the setting is restored");
            true
        }
        Err(e) => {
            tracing::warn!("RDP bridge: could not restore Remote Desktop setting: {e}");
            start_retry(ops, state, st);
            false
        }
    }
}

/// The enable (`fDenyTSConnections` to 0) reported a failure after the marker was written. The
/// failure does not say whether the registry took the value (a `reg add` killed at its limit may
/// have), so the setting is put back to [`RESTORE_TO`] where that is possible (F12):
///
/// * the write of 1 works: the setting is refused, the marker is removed, nothing is owned;
/// * it fails too, and the setting then reads as refused (or absent): the enable did not land;
///   the marker is removed, nothing is owned (a host that refuses every write does not get a
///   retry thread that tries for ever);
/// * it fails and the setting reads 0, or cannot be read: it may be ON because of us. The flip is
///   recorded ([`Counts::flipped`]) with the marker kept, so that the next last guard, the retry
///   and the next start put it back (the same machinery as a restore that failed: F2).
///
/// The caller holds the lock. The cost is up to two more calls to the host under it, only on this
/// path.
fn settle_failed_enable(ops: &Arc<dyn HostOps>, state: &Arc<HostState>, st: &mut Counts) {
    match ops.set_deny_ts_connections(RESTORE_TO) {
        Ok(()) => {
            clear_marker(state, "the enable failed and the setting was put back");
            // nothing is owned now: a flip that was already on record (an older restore that failed,
            // its retry waiting for its next turn) is settled by this write of 1 too, and its marker
            // went with the one above. Left set, the waiting retry would later write 1 over a
            // setting an administrator enabled in the meantime (QA R4a-4, F14).
            st.flipped = false;
        }
        Err(e) => match ops.read_deny() {
            DenySetting::Value(0) | DenySetting::Unknown => {
                tracing::warn!(
                    "RDP bridge: the enable failed and the setting could not be put back ({e}); it may be on, keeping the marker and retrying"
                );
                st.flipped = true;
                start_retry(ops, state, st);
            }
            DenySetting::Value(_) | DenySetting::Absent => {
                clear_marker(state, "the enable failed and did not land");
                // the same settlement as above: the setting reads refused (or is absent), so an
                // older flip on record has nothing left to put back
                st.flipped = false;
            }
        },
    }
}

/// Make sure ONE retry of the restore is running, if the state has a retry.
fn start_retry(ops: &Arc<dyn HostOps>, state: &Arc<HostState>, st: &mut Counts) {
    let Some(retry) = &state.retry else {
        return;
    };
    if st.retrying {
        return;
    }
    st.retrying = true;
    let (ops, owner) = (ops.clone(), state.clone());
    if !retry.start(Box::new(move || retry_attempt(&ops, &owner))) {
        st.retrying = false;
    }
}

/// One attempt of the retry; true when it is over: the setting is back, somebody else put it back
/// (the last guard's own drop), or the state is gone. A live guard means a session is using the
/// setting: leave it, the end of that session restores it (and starts a retry if that fails too).
fn retry_attempt(ops: &Arc<dyn HostOps>, state: &Arc<HostState>) -> bool {
    let Ok(mut st) = state.counts.lock() else {
        return true;
    };
    if !st.flipped {
        st.retrying = false;
        return true;
    }
    if st.active > 0 {
        return false;
    }
    if restore_flip(ops, state, &mut st) {
        st.retrying = false;
        return true;
    }
    false
}

/// Remove the marker of `state` (best effort: a marker that stays only makes the next start
/// look at a setting that is already right).
fn clear_marker(state: &HostState, why: &str) {
    if let Some(store) = &state.store {
        if let Err(e) = store.clear() {
            tracing::warn!("RDP bridge: could not remove the restore marker ({why}): {e}");
        }
    }
}

/// What [`restore_pending`] found and did.
#[derive(Debug, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// No marker: the last run left nothing to undo.
    NoMarker,
    /// The marker was there and the setting was put back (the marker is gone).
    PutBack,
    /// The marker was there and the setting was already at its value (the marker is gone).
    AlreadyRight,
    /// The marker named a value the agent never writes (0, "enabled"): it was not the agent's, so
    /// it was consumed and the host was NOT touched (F1).
    Ignored,
    /// The marker could not be read, or the setting could not be written: nothing was changed
    /// and the marker, if any, stays for the next start.
    Failed,
}

/// The start-up half of G1: if a marker exists, a previous run enabled Remote Desktop and did
/// not get to put it back (crash, kill, restart for an upgrade). Put the setting back to
/// [`RESTORE_TO`] (refused) and consume the marker. It restores to refused ONLY: a marker that
/// names anything else is not one the agent wrote and is consumed without touching the host, so
/// no file in the data directory can make this call enable Remote Desktop. Blocking; touches the
/// host only through `ops`. The log lines carry no text of the file, only what was decided.
pub fn restore_pending(ops: &dyn HostOps, store: &dyn MarkerStore) -> RestoreOutcome {
    let marker = match store.load() {
        Ok(None) => return RestoreOutcome::NoMarker,
        Ok(Some(Stored::Marker(marker))) => marker,
        Err(e) => {
            tracing::warn!("RDP restore marker could not be read, host setting not touched: {e}");
            return RestoreOutcome::Failed;
        }
    };
    if marker.deny_ts_connections != RESTORE_TO {
        tracing::warn!(
            "RDP restore marker names a value the agent never writes ({}): ignored, host setting not touched, marker removed",
            marker.deny_ts_connections
        );
        if let Err(e) = store.clear() {
            tracing::warn!("RDP restore marker could not be removed: {e}");
        }
        return RestoreOutcome::Ignored;
    }
    let already = ops.read_dword(TS_KEY, DENY_VALUE) == Some(RESTORE_TO);
    if !already {
        if let Err(e) = ops.set_deny_ts_connections(RESTORE_TO) {
            tracing::warn!(
                "RDP restore after an unclean stop failed (will retry at the next start): {e}"
            );
            return RestoreOutcome::Failed;
        }
        tracing::warn!(
            "RDP restore: the previous run left Remote Desktop enabled; set it back to disabled"
        );
    }
    if let Err(e) = store.clear() {
        tracing::warn!("RDP restore marker could not be removed: {e}");
    }
    if already {
        RestoreOutcome::AlreadyRight
    } else {
        RestoreOutcome::PutBack
    }
}

/// The agent's start-up restore on a Windows host: the real registry, the marker file in the
/// data directory. Called once, first thing after the process starts (`main`, the `run` and `service` arms).
#[cfg(windows)]
pub fn restore_on_start() {
    let store = FileMarkerStore::new(marker_path());
    restore_pending(&WindowsHost(RealSystem), &store);
}

/// The marker file of this host: in the agent's data directory.
fn marker_path() -> PathBuf {
    crate::config::AgentConfig::data_dir().join(MARKER_FILE)
}

/// `reg query KEY /v NAME` output → the REG_DWORD value, if present.
fn parse_reg_dword(text: &str) -> Option<u32> {
    let token = text
        .split_whitespace()
        .skip_while(|t| *t != "REG_DWORD")
        .nth(1)?;
    u32::from_str_radix(token.trim_start_matches("0x"), 16).ok()
}

// ---------------------------------------------------------------------------
// The Windows host, split so that everything but the last syscall is portable
// (VEZHA-26 R1 QA-fix): the exact command lines and the wait loop are pure
// functions, `WindowsHost` is generic over a `System` (process spawn, TCP
// probe, sleep, agent.toml), and only `RealSystem` is cfg(windows).
// ---------------------------------------------------------------------------

/// Registry value written to allow or refuse Remote Desktop.
const DENY_VALUE: &str = "fDenyTSConnections";
/// The service the guard starts.
const TERM_SERVICE: &str = "TermService";
/// The wait for the RDP port: this many probes, a pause after each failed one.
const WAIT_ATTEMPTS: usize = 40;
/// Connect timeout of one probe, and the pause after a failed probe (milliseconds).
#[cfg(windows)]
const PROBE_TIMEOUT_MS: u64 = 250;
#[cfg(windows)]
const RETRY_PAUSE_MS: u64 = 250;

/// How long a `reg` or `sc` call may take before it is killed and counts as failed (VEZHA-26
/// R4a-2, F8). They answer in milliseconds; the bound exists for a hung one. The start-up restore
/// runs before the service control manager is answered (30 s): it makes at most two such calls
/// (the query and the write), so a hung `reg` costs it at most twice this, not the start.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
/// How often a running child is looked at while it is waited for.
const COMMAND_POLL: Duration = Duration::from_millis(20);

/// The most output of a child that [`run_within`] keeps (VEZHA-26 R4a-3, F8c). `reg query` and
/// `sc` write a few hundred bytes; the rest of a chattier child is read and thrown away (not left
/// in the pipe: a child that cannot write would hang until the limit, or die of the broken pipe).
const COMMAND_OUTPUT_MAX: usize = 1 << 20;

/// Run `cmd` (stdin closed, stderr dropped, stdout captured) and wait for it at most `limit`,
/// looking at it every `poll`. A child that is still running then is killed and the call fails.
///
/// The pipe is read on a thread of its own, so that a chatty child never blocks on a full pipe, and
/// the thread hands what it reads over a channel in pieces: the caller never waits for the end of
/// the pipe past the limit (F8b). A child that EXITS but leaves a grandchild holding the pipe is
/// answered (`Ok`, its status and what it wrote) when the pipe's end does not come within the
/// limit; the reader ends at its next read after the call is over, so a grandchild that keeps
/// writing no longer keeps it spinning (F8d: [`read_pipe`]). At most [`COMMAND_OUTPUT_MAX`] bytes
/// of output are kept (F8c).
fn run_within(
    mut cmd: std::process::Command,
    limit: Duration,
    poll: Duration,
) -> Result<(std::process::ExitStatus, Vec<u8>), String> {
    use std::process::Stdio;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    let pipe = child.stdout.take().ok_or("no output pipe")?;
    let (pieces, arrive) = std::sync::mpsc::channel::<Vec<u8>>();
    // Set when this call is over, whichever way it ends: the reader then lets the pipe go (F8d)
    let over = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let _over_on_return = SetOnDrop(over.clone());
    std::thread::spawn(move || read_pipe(pipe, &pieces, &over));
    let deadline = std::time::Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                // everything the child wrote is in the pipe: collect it until the pipe ends (the
                // reader's end of the channel) or the limit, whichever comes first
                let mut out = Vec::new();
                while let Ok(piece) = arrive
                    .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
                {
                    out.extend_from_slice(&piece);
                }
                return Ok((status, out));
            }
            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(poll),
            Ok(None) => {
                // the reader is left to end by itself when the pipe closes
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("did not finish within {} s", limit.as_secs_f32()));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(e.to_string());
            }
        }
    }
}

/// Sets its flag when dropped: [`run_within`] holds one for the length of the call, so that every
/// way out of it (an answer, the kill, an error) tells the reader that the caller has gone.
struct SetOnDrop(Arc<std::sync::atomic::AtomicBool>);

impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}

/// The reader thread of [`run_within`]: reads `pipe` to its end, hands the first
/// [`COMMAND_OUTPUT_MAX`] bytes over `pieces`, reads and drops the rest (a child that cannot write
/// would hang, or die of the broken pipe). It ends at the end of the pipe, when the caller's end of
/// the channel is gone, and (VEZHA-26 R4a-4, F8d) at the first read that returns after `over` was
/// set: a grandchild that keeps a finished call's pipe busy is no longer read at full speed for as
/// long as it lives, and gets a broken pipe at its next write. A pipe that is quiet keeps the
/// thread parked in `read` until the writer writes or ends, which costs no CPU.
fn read_pipe(
    mut pipe: impl std::io::Read,
    pieces: &std::sync::mpsc::Sender<Vec<u8>>,
    over: &std::sync::atomic::AtomicBool,
) {
    let mut chunk = [0u8; 8192];
    let mut kept = 0usize;
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if over.load(std::sync::atomic::Ordering::Acquire) {
                    break; // the call is over: let the pipe go
                }
                // beyond the cap the bytes are read and dropped, so the child keeps writing
                let take = n.min(COMMAND_OUTPUT_MAX.saturating_sub(kept));
                if take > 0 {
                    kept += take;
                    if pieces.send(chunk[..take].to_vec()).is_err() {
                        break; // the caller has gone: let the pipe go
                    }
                }
            }
        }
    }
}

fn owned(args: &[&str]) -> Vec<String> {
    args.iter().map(|a| (*a).to_owned()).collect()
}

/// Arguments of `reg query KEY /v NAME`.
fn reg_query_args(key: &str, name: &str) -> Vec<String> {
    owned(&["query", key, "/v", name])
}

/// Arguments of `reg add ... fDenyTSConnections /t REG_DWORD /d VALUE /f`.
fn reg_set_deny_args(value: u32) -> Vec<String> {
    owned(&[
        "add",
        TS_KEY,
        "/v",
        DENY_VALUE,
        "/t",
        "REG_DWORD",
        "/d",
        &value.to_string(),
        "/f",
    ])
}

/// Arguments of `sc start TermService`.
fn sc_start_args() -> Vec<String> {
    owned(&["start", TERM_SERVICE])
}

/// The address probed while waiting for the RDP port: loopback only.
fn probe_addr(port: u16) -> std::net::SocketAddr {
    std::net::SocketAddr::from(([127, 0, 0, 1], port))
}

/// The wait loop: up to `attempts` probes, `pause` after each probe that failed
/// (the last failed one included), true as soon as a probe succeeds.
fn wait_until(attempts: usize, mut probe: impl FnMut() -> bool, mut pause: impl FnMut()) -> bool {
    (0..attempts).any(|_| {
        if probe() {
            true
        } else {
            pause();
            false
        }
    })
}

/// What `WindowsHost` needs from the machine.
pub trait System: Send + Sync {
    /// Run `program args...` without a window; stdout on success, a message on failure.
    fn run(&self, program: &str, args: &[String]) -> Result<String, String>;
    /// One TCP connect to 127.0.0.1:`port` (bounded by `PROBE_TIMEOUT_MS`).
    fn probe(&self, port: u16) -> bool;
    /// Sleep `RETRY_PAUSE_MS`.
    fn pause(&self);
    /// `rdp_auto_enable` of agent.toml (true when the file cannot be read).
    fn rdp_auto_enable(&self) -> bool;
}

/// The Windows host: `reg.exe`, `sc.exe` and a TCP probe of the loopback port.
pub struct WindowsHost<S: System>(pub S);

impl<S: System> HostOps for WindowsHost<S> {
    fn read_dword(&self, key: &str, name: &str) -> Option<u32> {
        let text = self.0.run("reg", &reg_query_args(key, name)).ok()?;
        parse_reg_dword(&text)
    }

    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
        self.0.run("reg", &reg_set_deny_args(value)).map(|_| ())
    }

    fn start_term_service(&self) {
        let _ = self.0.run("sc", &sc_start_args());
    }

    fn wait_listening(&self, port: u16) -> bool {
        wait_until(WAIT_ATTEMPTS, || self.0.probe(port), || self.0.pause())
    }

    fn rdp_auto_enable(&self) -> bool {
        self.0.rdp_auto_enable()
    }

    /// A `reg query` that failed, ran out of time or answered no number is [`DenySetting::Unknown`],
    /// never "refused" (F9). `reg.exe` answers a value that does not exist with the same failure
    /// (and a message in the language of the host), so "no value" is not told apart here: the
    /// value exists on every Windows with Remote Desktop, and on a host without it the session goes
    /// on untouched and ends with the error of the port wait.
    fn read_deny(&self) -> DenySetting {
        match self.0.run("reg", &reg_query_args(TS_KEY, DENY_VALUE)) {
            Ok(text) => parse_reg_dword(&text).map_or(DenySetting::Unknown, DenySetting::Value),
            Err(_) => DenySetting::Unknown,
        }
    }
}

/// The process-wide guard state of the agent: ONE state, with the marker file of this host and the
/// retry of a failed restore (a thread per failure, [`ThreadRetry`]). Building it touches nothing
/// (the file is only written when a guard flips the setting, a thread only starts after a failed
/// restore).
pub(crate) fn process_state() -> Arc<HostState> {
    static STATE: OnceLock<Arc<HostState>> = OnceLock::new();
    shared_state(&STATE, || {
        Arc::new(
            HostState::with_store(Arc::new(FileMarkerStore::new(marker_path())))
                .with_retry(Arc::new(ThreadRetry::real())),
        )
    })
}

/// The state in `cell`, created by `init` the first time and the same one every time after.
fn shared_state(
    cell: &OnceLock<Arc<HostState>>,
    init: impl FnOnce() -> Arc<HostState>,
) -> Arc<HostState> {
    cell.get_or_init(init).clone()
}

/// The real machine.
#[cfg(windows)]
pub struct RealSystem;

#[cfg(windows)]
impl System for RealSystem {
    fn run(&self, program: &str, args: &[String]) -> Result<String, String> {
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new(program);
        cmd.args(args).creation_flags(CREATE_NO_WINDOW);
        let (status, stdout) = run_within(cmd, COMMAND_TIMEOUT, COMMAND_POLL)
            .map_err(|e| format!("{program}: {e}"))?;
        if status.success() {
            Ok(String::from_utf8_lossy(&stdout).into_owned())
        } else {
            Err(format!(
                "{} {}: {}",
                program,
                status,
                String::from_utf8_lossy(&stdout).trim()
            ))
        }
    }

    fn probe(&self, port: u16) -> bool {
        std::net::TcpStream::connect_timeout(
            &probe_addr(port),
            Duration::from_millis(PROBE_TIMEOUT_MS),
        )
        .is_ok()
    }

    fn pause(&self) {
        std::thread::sleep(Duration::from_millis(RETRY_PAUSE_MS));
    }

    fn rdp_auto_enable(&self) -> bool {
        crate::config::AgentConfig::load_default()
            .map(|c| c.rdp_auto_enable)
            .unwrap_or(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Recording fake host: registry values in memory, every call logged.
    struct Fake {
        deny: Mutex<Option<u32>>,
        port_value: Option<u32>,
        auto: bool,
        listening: bool,
        set_fails: bool,
        log: Mutex<Vec<String>>,
    }

    impl Fake {
        fn new(deny: Option<u32>) -> Fake {
            Fake {
                deny: Mutex::new(deny),
                port_value: None,
                auto: true,
                listening: true,
                set_fails: false,
                log: Mutex::new(Vec::new()),
            }
        }
        fn log(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
        fn deny(&self) -> Option<u32> {
            *self.deny.lock().unwrap()
        }
    }

    impl HostOps for Fake {
        fn read_dword(&self, key: &str, name: &str) -> Option<u32> {
            self.log.lock().unwrap().push(format!("read {name}"));
            match (key, name) {
                (TS_KEY, "fDenyTSConnections") => self.deny(),
                (TCP_KEY, "PortNumber") => self.port_value,
                _ => None,
            }
        }
        fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
            self.log.lock().unwrap().push(format!("set {value}"));
            if self.set_fails {
                return Err("access denied".to_owned());
            }
            *self.deny.lock().unwrap() = Some(value);
            Ok(())
        }
        fn start_term_service(&self) {
            self.log
                .lock()
                .unwrap()
                .push("start TermService".to_owned());
        }
        fn wait_listening(&self, port: u16) -> bool {
            self.log.lock().unwrap().push(format!("wait {port}"));
            self.listening
        }
        fn rdp_auto_enable(&self) -> bool {
            self.log.lock().unwrap().push("auto?".to_owned());
            self.auto
        }
    }

    fn acquire(fake: &Arc<Fake>, state: &Arc<HostState>) -> Result<HostGuard, String> {
        HostGuard::acquire_with(fake.clone(), state.clone())
    }

    #[test]
    fn parses_reg_query_output() {
        let deny = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\r\n    fDenyTSConnections    REG_DWORD    0x1\r\n\r\n";
        assert_eq!(parse_reg_dword(deny), Some(1));
        let port = "\nHKEY_LOCAL_MACHINE\\...\\RDP-Tcp\n    PortNumber    REG_DWORD    0xd3d\n";
        assert_eq!(parse_reg_dword(port), Some(3389));
        assert_eq!(
            parse_reg_dword("    fDenyTSConnections    REG_DWORD    0x0"),
            Some(0)
        );
        // The value name comes before the type, so a name is never mistaken for the value.
        assert_eq!(
            parse_reg_dword("    REG_DWORD_COUNT    REG_DWORD    0x10"),
            Some(16)
        );
    }

    #[test]
    fn reg_query_output_without_a_dword_is_none() {
        assert_eq!(parse_reg_dword(""), None);
        assert_eq!(
            parse_reg_dword(
                "ERROR: The system was unable to find the specified registry key or value."
            ),
            None
        );
        assert_eq!(parse_reg_dword("    Name    REG_SZ    hello"), None);
        // The type without a value, and a value that is not hex.
        assert_eq!(parse_reg_dword("    x    REG_DWORD"), None);
        assert_eq!(parse_reg_dword("    x    REG_DWORD    0xZZ"), None);
        assert_eq!(parse_reg_dword("    x    REG_DWORD    0x"), None);
    }

    #[test]
    fn enabled_host_is_left_alone() {
        let fake = Arc::new(Fake::new(Some(0)));
        let state = Arc::new(HostState::default());
        let guard = acquire(&fake, &state).expect("guard");
        assert_eq!(guard.port(), 3389, "no PortNumber value: the default port");
        assert_eq!(fake.deny(), Some(0));
        drop(guard);
        assert_eq!(fake.deny(), Some(0), "an enabled host is never switched");
        assert!(
            !fake.log().iter().any(|l| l.starts_with("set ")),
            "{:?}",
            fake.log()
        );
        assert_eq!(state.snapshot(), (0, false));
    }

    #[test]
    fn disabled_host_is_enabled_then_restored_after_the_last_guard() {
        let fake = Arc::new(Fake::new(Some(1)));
        let state = Arc::new(HostState::default());
        let first = acquire(&fake, &state).expect("first");
        assert_eq!(fake.deny(), Some(0), "enabled for the session");
        let second = acquire(&fake, &state).expect("second");
        assert_eq!(state.snapshot(), (2, true));
        drop(first);
        assert_eq!(fake.deny(), Some(0), "still in use by the second guard");
        drop(second);
        assert_eq!(fake.deny(), Some(1), "restored after the last session");
        assert_eq!(state.snapshot(), (0, false));
        // The flip happened exactly once each way.
        let sets: Vec<String> = fake
            .log()
            .into_iter()
            .filter(|l| l.starts_with("set "))
            .collect();
        assert_eq!(sets, vec!["set 0", "set 1"]);
    }

    #[test]
    fn a_missing_setting_counts_as_disabled() {
        let fake = Arc::new(Fake::new(None));
        let state = Arc::new(HostState::default());
        let guard = acquire(&fake, &state).expect("guard");
        assert_eq!(fake.deny(), Some(0));
        drop(guard);
        assert_eq!(fake.deny(), Some(1));
    }

    #[test]
    fn the_configured_port_is_used() {
        let mut f = Fake::new(Some(0));
        f.port_value = Some(3390);
        let f = Arc::new(f);
        let state = Arc::new(HostState::default());
        let guard = acquire(&f, &state).expect("guard");
        assert_eq!(guard.port(), 3390);
        assert!(f.log().contains(&"wait 3390".to_owned()), "{:?}", f.log());
    }

    #[test]
    fn rdp_auto_enable_false_refuses_and_changes_nothing() {
        let mut f = Fake::new(Some(1));
        f.auto = false;
        let f = Arc::new(f);
        let state = Arc::new(HostState::default());
        let err = acquire(&f, &state).err().expect("refused");
        assert!(err.contains("rdp_auto_enable = false"), "{err}");
        assert_eq!(f.deny(), Some(1));
        assert_eq!(
            state.snapshot(),
            (0, false),
            "a refused acquire holds no guard"
        );
        assert!(!f.log().contains(&"start TermService".to_owned()));
    }

    #[test]
    fn rdp_auto_enable_is_not_asked_when_rdp_is_already_on() {
        let fake = Arc::new(Fake::new(Some(0)));
        let state = Arc::new(HostState::default());
        drop(acquire(&fake, &state).expect("guard"));
        assert!(
            !fake.log().contains(&"auto?".to_owned()),
            "{:?}",
            fake.log()
        );
    }

    #[test]
    fn a_failed_enable_is_reported_and_leaves_no_state() {
        let mut f = Fake::new(Some(1));
        f.set_fails = true;
        let f = Arc::new(f);
        let state = Arc::new(HostState::default());
        let err = acquire(&f, &state).err().expect("error");
        assert!(err.starts_with("Could not enable Remote Desktop:"), "{err}");
        assert!(err.contains("access denied"), "{err}");
        assert_eq!(state.snapshot(), (0, false));
    }

    #[test]
    fn a_service_that_never_listens_restores_the_setting() {
        let mut f = Fake::new(Some(1));
        f.listening = false;
        let f = Arc::new(f);
        let state = Arc::new(HostState::default());
        let err = acquire(&f, &state).err().expect("error");
        assert_eq!(err, "Remote Desktop is not listening on port 3389");
        assert_eq!(
            f.deny(),
            Some(1),
            "the flip we made is undone when the guard is dropped"
        );
        assert_eq!(state.snapshot(), (0, false));
    }

    #[test]
    fn a_restore_that_fails_does_not_panic_and_keeps_the_flip_to_be_retried() {
        // The registry write at the end fails: the guard still ends (the failure is logged, not
        // raised) and the flip is KEPT, so the next last guard (or a retry) tries again (F2).
        let fake = Arc::new(Fake::new(Some(1)));
        let state = Arc::new(HostState::default());
        let mut guard = acquire(&fake, &state).expect("guard");
        let mut failing = Fake::new(Some(0));
        failing.set_fails = true;
        let failing = Arc::new(failing);
        guard.ops = failing.clone();
        drop(guard);
        assert_eq!(state.snapshot(), (0, true));
        assert!(failing.log().contains(&"set 1".to_owned()));
    }
}

// VEZHA-26 R1 QA (run8-r1-qa): call order of the host guard, in its own file.
#[cfg(test)]
#[path = "rdp_host_qa_tests.rs"]
mod qa_r1_tests;

// VEZHA-26 R1 QA-fix (run8-r1-fix): the command lines, the wait loop and `WindowsHost`.
#[cfg(test)]
#[path = "rdp_host_fix_tests.rs"]
mod fix_r1_tests;

// VEZHA-26 R4a: the restore marker (G1), the provider seam and the process-wide state.
#[cfg(test)]
#[path = "rdp_host_marker_tests.rs"]
mod marker_tests;

// VEZHA-26 R4a QA: forged and stale markers, two processes, the guard under attack.
#[cfg(test)]
#[path = "rdp_host_r4aqa_tests.rs"]
mod r4aqa_tests;

// VEZHA-26 R4a-2: the restore only to refused, the retry of a failed restore, the corrupt marker,
// the setting read under the lock, the bounded `reg`.
#[cfg(test)]
#[path = "rdp_host_r4a2_tests.rs"]
mod r4a2_tests;

// VEZHA-26 R4a-2 QA: the restore, its retry and the bounded call attacked beyond the slice.
#[cfg(test)]
#[path = "rdp_host_r4a2qa_tests.rs"]
mod r4a2qa_tests;

// VEZHA-26 R4a-3: a rotted marker restores to 1 (F5), the bounded call (F8b, F8c), an unreadable setting is not a refused one (F9).
#[cfg(test)]
#[path = "rdp_host_r4a3_tests.rs"]
mod r4a3_tests;

// VEZHA-26 R4a-3 QA: forged markers, every transition of the guard, the bounded call under a thousand calls.
#[cfg(test)]
#[path = "rdp_host_r4a3qa_tests.rs"]
mod r4a3qa_tests;

// VEZHA-26 R4a-4: an enable that reports a failure may have landed (F12), the marker read cap, the service start on an unread setting, the reader of a finished call (F8d).
#[cfg(test)]
#[path = "rdp_host_r4a4_tests.rs"]
mod r4a4_tests;

// VEZHA-26 R4a-4 QA: attacks on the failed-enable settlement, the marker cap and the reader of a finished call.
#[cfg(test)]
#[path = "rdp_host_r4a4qa_tests.rs"]
mod r4a4qa_tests;
