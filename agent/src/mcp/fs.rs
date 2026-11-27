//! The read engine of the MCP file commands (VEZHA-25 wave A, slice A2): `FS_STAT`, `FS_LIST` and
//! `FS_READ` for Linux. A library with a pure interface: it takes a [`Policy`] (host roots, caps) and a
//! decoded request and returns the typed response, so it is tested without the stream. The agent runs
//! as root, so this is the security boundary of the feature.
//!
//! The algorithm, for every request (the numbers are the steps in `TESTING.md`):
//!
//! 1. the request caps are enforced before anything else (path, roots, cursor sizes);
//! 2. the path must be absolute, free of NUL and of a `..` component (`//` and `.` are folded away);
//! 3. the roots are EFFECTIVE roots: the roots the sender granted for this command (EMPTY = no access)
//!    intersected with the host's, each CANONICALISED NOW (not at start), refused when its real path is
//!    `/`, or inside a denied subtree (`/proc`, `/sys`, `/dev`, the agent's own directory), duplicates and
//!    nested roots folded;
//! 4. the path must lie under one effective root and must not match the deny-list (lexical check, so a
//!    denied name is denied whether or not it exists);
//! 5. the root is opened (`O_NOFOLLOW`) and compared with its PIN: every STARTUP root is pinned when the
//!    agent's stream starts (real path and identity: device and inode, or the mount id and the real
//!    path alone on FUSE, NFS, autofs and CIFS, where the numbers are not stable), a narrower live root
//!    is checked against those pins by real path and never pinned itself, and a root whose identity or real path
//!    differs now is `root_changed` (a root replaced by a symlink or another directory is never
//!    followed); then the target is opened relative to it with
//!    `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV)`: the kernel refuses an
//!    escape while it walks, there is no gap between check and use. A kernel without `openat2` is not
//!    served (`unsupported_platform`, `reason=no_openat2`): no fallback in production;
//! 6. only then is the OPENED descriptor examined: for a read the object is first opened with `O_PATH`
//!    (nothing runs in a driver), `fstat` (a regular file, or a directory for a listing; FIFOs, devices
//!    and sockets are refused and never opened for reading), only a regular file is reopened for reading;
//!    `fstatfs` (no procfs, sysfs, cgroupfs, ...), the real path of the descriptor (`/proc/self/fd/N`)
//!    must lie under the canonical root, and the deny-list is matched on that RESOLVED path
//!    (canonicalise, then match);
//! 7. a read is `pread` of a bounded chunk (never `mmap`, never an allocation by file size), preceded by
//!    a content sniff over the chunk AND up to 16 KiB before it (a private key header is refused,
//!    binary content is refused unless asked for);
//! 8. every answer carries a stable reason (`detail = "reason=<code>"`), never a path.
//!
//! Residuals (documented, not detectable here): a HARD LINK inside a root to a file outside it (only the
//! identity of a few well-known protected files is checked), a key whose header is more than 16 KiB
//! before the chunk asked for, and a root directory that is recreated or remounted (a new identity: it
//! is refused as `root_changed` until the agent restarts; a change of `agent.toml` does not pin again).

use std::collections::{BinaryHeap, HashMap};
use std::ffi::CString;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use super::config::McpFsConfig;
use super::deny;
use super::sys::{self, Errno};
use crate::grpc::proto::{
    FsEntry, FsEntryType, FsErrorCode, FsListRequest, FsListResponse, FsReadRequest,
    FsReadResponse, FsStatRequest, FsStatResponse,
};

/// The longest path accepted from the wire.
pub const MAX_PATH: usize = 4096;
/// The longest cursor accepted from the wire.
pub const MAX_CURSOR: usize = 1024;
/// At most this many roots in one request.
pub const MAX_REQUEST_ROOTS: usize = 64;
/// The bytes at the start of a file that decide text or binary and are sniffed for a private key.
pub const SNIFF_BYTES: usize = 8192;
/// The largest chunk of a read with `allow_binary` (64 KiB).
pub const BINARY_CHUNK_CAP: u32 = 64 * 1024;
/// The byte budget of one `FS_LIST` page (256 KiB), whatever the entry cap says.
pub const PAGE_BYTE_BUDGET: usize = 256 * 1024;
/// A directory with more entries than this answers `too_large` (the scan is O(n) per page).
pub const MAX_DIR_SCAN: usize = 1_000_000;
/// The engine gives up after this long (the runner's hard deadline of 20 s is above it).
pub const SOFT_DEADLINE: Duration = Duration::from_secs(18);
/// The bytes before a chunk that are also sniffed (the largest private key is about 3 KiB, a bundle
/// holds a few): a read at an offset cannot start behind the armor line of a key and get its body.
pub const SNIFF_BEHIND: usize = 16 * 1024;

/// Named places in a request where a test may act (swap a file for a symlink, grow a file, move the
/// clock). Production calls them on [`SystemEnv`], which does nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Point {
    /// The root directory is open; the target is not opened yet.
    RootOpened,
    /// Just before the target is opened relative to the root.
    BeforeOpen,
    /// The target is open; nothing has been examined yet.
    AfterOpen,
    /// Just before the bytes of a chunk are read.
    BeforeRead,
    /// After the directory was scanned, before the page entries are statted.
    BeforeListStat,
}

/// The environment of the engine: the clock of the deadline and the test seam.
pub trait Env: Sync {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn hook(&self, _point: Point) {}
}

/// The real environment.
pub struct SystemEnv;
impl Env for SystemEnv {}

/// How the path below a root is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveMode {
    /// `openat2`; a kernel without it is not served (`unsupported_platform`, `reason=no_openat2`): the
    /// component walk cannot see a same-device bind mount (QA-F2), so there is no fallback.
    Auto,
    /// The component walk with `O_NOFOLLOW` (every symlink on the way is refused). Tests only: it
    /// keeps the engine testable on a kernel without `openat2`.
    #[cfg(test)]
    Walk,
    /// A kernel without `openat2`, simulated. Tests only.
    #[cfg(test)]
    NoOpenat2,
}

/// What the engine may do: the host roots and the caps. Built from the configuration for each request
/// (so a narrowed configuration is live), or by hand in a test.
#[derive(Debug, Clone)]
pub struct Policy {
    /// The host roots as configured (validated, normalised, absolute).
    pub host_roots: Vec<String>,
    /// The largest chunk of one read, 1..=262144.
    pub max_read_bytes: u32,
    /// The largest page of one listing, 1..=1000.
    pub max_list_entries: u32,
    /// A directory with more entries than this is refused.
    pub max_dir_scan: usize,
    /// The byte budget of a page.
    pub page_byte_budget: usize,
    /// The engine's own deadline.
    pub deadline: Duration,
    /// Subtrees denied on top of the built-in list (the agent's own configuration and data).
    pub extra_deny: Vec<Vec<Vec<u8>>>,
    /// Files whose identity (device and inode) a hard link must not share.
    pub protected_files: Vec<Vec<u8>>,
    pub mode: ResolveMode,
    /// The pinned identity of the host roots (shared: a request sees what an earlier one pinned).
    pub pins: Arc<Pins>,
}

/// What identifies a pinned directory besides its real path (TL review F5, owner decision D4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    /// Device and inode: a file system with stable numbers (ext4, xfs, btrfs, tmpfs, overlayfs).
    DevIno(libc::dev_t, libc::ino_t),
    /// The mount id (`statx`): a file system whose inode numbers are not stable (FUSE, NFS, autofs,
    /// CIFS, SMB2), where the kernel tells the mount id.
    Mount(u64),
    /// The real path alone: not stable numbers and no mount id.
    PathOnly,
}

/// The identity of a directory on a file system of type `f_type`: pure (the statfs magic, the numbers
/// and the mount id come from the caller, which is what makes the rule testable without such a mount).
pub fn identity_from(
    f_type: i64,
    dev: libc::dev_t,
    ino: libc::ino_t,
    mnt_id: Option<u64>,
) -> Identity {
    if sys::has_stable_inode_numbers(f_type) {
        Identity::DevIno(dev, ino)
    } else {
        mnt_id.map_or(Identity::PathOnly, Identity::Mount)
    }
}

/// [`identity_from`] for an open directory.
fn identity_of(fd: std::os::fd::RawFd) -> Result<Identity, Errno> {
    let f_type = sys::fs_type(fd)?;
    let st = sys::fstat(fd)?;
    let mnt_id = if sys::has_stable_inode_numbers(f_type) {
        None
    } else {
        sys::mount_id(fd)
    };
    Ok(identity_from(f_type, st.st_dev, st.st_ino, mnt_id))
}

/// What a host root was when it was pinned: its real path and the identity of its directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    canon: Vec<u8>,
    id: Identity,
}

/// The pins of the host roots, keyed by the root as configured. The roots the agent STARTED with are
/// pinned when its stream starts ([`Policy::pin_roots`]) and are the ceiling every request is checked
/// against, by real path and identity ([`effective_roots`]): a pin is never forgotten and never taken
/// again because `agent.toml` changed (TL review F3). A request compares the root with its pin
/// ([`open_root`]).
#[derive(Debug, Default)]
pub struct Pins {
    map: Mutex<HashMap<Vec<u8>, Pin>>,
    /// The startup roots (keys of `map`), set by [`Policy::pin_roots`]. Empty = a policy that was never
    /// started (a test, or an agent whose feature is off): its host roots are the ceiling.
    startup: Mutex<Vec<Vec<u8>>>,
}

impl Pins {
    /// Forgets every pin: the next request pins what the roots are NOW. A restart of the agent, for the
    /// tests (the running agent never does it).
    #[cfg(test)]
    pub fn clear(&self) {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// The startup roots (as joined paths), in the order they were recorded.
    fn startup_keys(&self) -> Vec<Vec<u8>> {
        self.startup
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn add_startup(&self, key: Vec<u8>) {
        let mut keys = self.startup.lock().unwrap_or_else(|e| e.into_inner());
        if !keys.contains(&key) {
            keys.push(key);
        }
    }

    /// The pin of the host root `host` (components), made now when there is none. `None` when the
    /// directory cannot be opened (gone, not a directory): no access through it.
    fn get_or_pin(&self, host: &[&[u8]]) -> Option<Pin> {
        let key = join(host);
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pin) = map.get(&key) {
            return Some(pin.clone());
        }
        let canon = canonicalise(host)?;
        let fd = sys::open_abs(&cstring(&canon).ok()?, DIR_FLAGS | libc::O_NOFOLLOW).ok()?;
        if sys::fd_path(fd.as_raw_fd()).ok()? != canon {
            return None;
        }
        let pin = Pin {
            canon,
            id: identity_of(fd.as_raw_fd()).ok()?,
        };
        map.insert(key, pin.clone());
        Some(pin)
    }
}

/// The agent always runs `Auto`. The test build keeps the suite meaningful on a kernel without
/// `openat2` (the QA runs under a seccomp profile that answers `ENOSYS`) by handing the policies built
/// from a configuration the test-only component walk there; the tests of the unsupported behaviour build
/// their policy by hand (`strict_policy_for`).
#[cfg(not(test))]
fn configured_mode() -> ResolveMode {
    ResolveMode::Auto
}

#[cfg(test)]
fn configured_mode() -> ResolveMode {
    if sys::openat2_supported() {
        ResolveMode::Auto
    } else {
        ResolveMode::Walk
    }
}

/// The pins of the running agent (every [`Policy::from_config`] shares them).
fn global_pins() -> Arc<Pins> {
    static PINS: OnceLock<Arc<Pins>> = OnceLock::new();
    PINS.get_or_init(Arc::default).clone()
}

impl Policy {
    /// Pins every host root now and records them as the STARTUP roots, the ceiling of every request
    /// (the agent calls it when its stream starts with the roots the operator configured; a startup
    /// root that was not there yet is pinned at its first request). A change of `agent.toml` never
    /// pins again (TL review F3): the live file can only narrow, by real path, against these pins.
    pub fn pin_roots(&self) {
        for root in &self.host_roots {
            if let Ok(parts) = parse_path(root) {
                self.pins.add_startup(join(&parts));
                let _ = self.pins.get_or_pin(&parts);
            }
        }
    }

    /// The policy of a configuration, with the agent's own directories denied and the well-known
    /// secrets protected.
    pub fn from_config(cfg: &McpFsConfig) -> Self {
        let mut extra_deny = Vec::new();
        let mut protected = vec![
            b"/etc/shadow".to_vec(),
            b"/etc/gshadow".to_vec(),
            b"/etc/sudoers".to_vec(),
        ];
        for dir in [
            crate::config::AgentConfig::config_dir(),
            crate::config::AgentConfig::data_dir(),
        ] {
            push_deny_dir(&mut extra_deny, dir.as_os_str().as_bytes());
        }
        let config_file = crate::config::AgentConfig::active_config_path();
        push_deny_dir(&mut extra_deny, config_file.as_os_str().as_bytes());
        protected.push(config_file.as_os_str().as_bytes().to_vec());
        Self {
            host_roots: cfg.roots.clone(),
            max_read_bytes: cfg.max_read_bytes,
            max_list_entries: cfg.max_list_entries,
            max_dir_scan: MAX_DIR_SCAN,
            page_byte_budget: PAGE_BYTE_BUDGET,
            deadline: SOFT_DEADLINE,
            extra_deny,
            protected_files: protected,
            mode: configured_mode(),
            pins: global_pins(),
        }
    }
}

/// A relative path is not a subtree to deny: only absolute ones (the config dir can be `.` when HOME
/// is unknown), and the real path of a symlinked one as well as the path itself.
fn push_deny_dir(out: &mut Vec<Vec<Vec<u8>>>, path: &[u8]) {
    if path.first() != Some(&b'/') {
        return;
    }
    let mut add = |bytes: &[u8]| {
        let comps: Vec<Vec<u8>> = split(bytes).iter().map(|c| c.to_vec()).collect();
        if !comps.is_empty() && !out.contains(&comps) {
            out.push(comps);
        }
    };
    add(path);
    if let Ok(real) = std::fs::canonicalize(std::ffi::OsStr::from_bytes(path)) {
        add(real.as_os_str().as_bytes());
    }
}

/// A refusal: the code of the contract and a stable reason (never a path).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fail {
    pub code: FsErrorCode,
    pub reason: &'static str,
}

const fn fail(code: FsErrorCode, reason: &'static str) -> Fail {
    Fail { code, reason }
}

/// The `detail` of an answer: the stable reason code.
pub fn detail(reason: &str) -> String {
    format!("reason={reason}")
}

/// Stable reasons that are not tied to a single place (listed in `TESTING.md`).
pub mod reason {
    pub const PATH_INVALID: &str = "path_invalid";
    pub const PATH_TOO_LONG: &str = "path_too_long";
    pub const ROOTS_INVALID: &str = "roots_invalid";
    pub const ROOTS_TOO_MANY: &str = "roots_too_many";
    pub const CURSOR_INVALID: &str = "cursor_invalid";
    pub const NO_ROOTS: &str = "no_roots";
    pub const OUTSIDE_ROOTS: &str = "outside_roots";
    pub const DENY_LIST: &str = "deny_list";
    pub const ESCAPE: &str = "path_escape";
    pub const SYMLINK: &str = "symlink";
    pub const ROOT_CHANGED: &str = "root_changed";
    pub const NO_OPENAT2: &str = "no_openat2";
    pub const SPECIAL_FS: &str = "special_fs";
    pub const CASE_INSENSITIVE_FS: &str = "case_insensitive_fs";
    pub const NO_PROC: &str = "no_proc";
    pub const SENSITIVE: &str = "sensitive_content";
    pub const HARD_LINK: &str = "hard_link_protected";
    pub const PERMISSION: &str = "permission";
    pub const NOT_FOUND: &str = "not_found";
    pub const NOT_REGULAR: &str = "not_regular";
    pub const NOT_A_DIRECTORY: &str = "not_a_directory";
    pub const IS_A_DIRECTORY: &str = "is_a_directory";
    pub const BINARY: &str = "binary";
    pub const DIR_TOO_LARGE: &str = "dir_too_large";
    pub const DEADLINE: &str = "deadline";
    pub const IO: &str = "io";
    pub const RESOURCE: &str = "resource";
}

// ── paths and roots ────────────────────────────────────────────────────────────────────────────────

/// The components of an absolute byte path, empty and `.` components folded away.
fn split(path: &[u8]) -> Vec<&[u8]> {
    path.split(|b| *b == b'/')
        .filter(|c| !c.is_empty() && *c != b".")
        .collect()
}

/// Step 2: a path from the wire becomes its components, or a refusal.
fn parse_path(path: &str) -> Result<Vec<&[u8]>, Fail> {
    let bytes = path.as_bytes();
    if bytes.len() > MAX_PATH {
        return Err(fail(FsErrorCode::TooLarge, reason::PATH_TOO_LONG));
    }
    if bytes.first() != Some(&b'/') || bytes.contains(&0) {
        return Err(fail(FsErrorCode::Denied, reason::PATH_INVALID));
    }
    let mut out = Vec::new();
    for component in bytes.split(|b| *b == b'/') {
        if component.is_empty() || component == b"." {
            continue;
        }
        if component == b".." {
            return Err(fail(FsErrorCode::Denied, reason::PATH_INVALID));
        }
        out.push(component);
    }
    Ok(out)
}

fn join(components: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for c in components {
        out.push(b'/');
        out.extend_from_slice(c);
    }
    if out.is_empty() {
        out.push(b'/');
    }
    out
}

fn is_prefix(prefix: &[&[u8]], whole: &[&[u8]]) -> bool {
    prefix.len() <= whole.len() && prefix.iter().zip(whole).all(|(a, b)| a == b)
}

/// One effective root: the path as the sender and the host name it, its real path now, and the pin of
/// the host root it is cut from.
#[derive(Debug, Clone)]
struct Root {
    lexical: Vec<Vec<u8>>,
    canon: Vec<u8>,
    pin: Option<Pin>,
    /// The host root is not what it was pinned as: every request under it is `root_changed`.
    changed: bool,
}

impl Root {
    fn lexical_refs(&self) -> Vec<&[u8]> {
        self.lexical.iter().map(Vec::as_slice).collect()
    }
}

fn canonicalise(components: &[&[u8]]) -> Option<Vec<u8>> {
    let path = join(components);
    std::fs::canonicalize(std::ffi::OsStr::from_bytes(&path))
        .ok()
        .map(|p| p.as_os_str().as_bytes().to_vec())
}

/// Step 3: the effective roots for this request.
fn effective_roots(policy: &Policy, request_roots: &[String]) -> Result<Vec<Root>, Fail> {
    if request_roots.is_empty() {
        // the contract: EMPTY roots = NO access, never "the host roots"
        return Err(fail(FsErrorCode::Denied, reason::NO_ROOTS));
    }
    if request_roots.len() > MAX_REQUEST_ROOTS || request_roots.iter().any(|r| r.len() > MAX_PATH) {
        return Err(fail(FsErrorCode::TooLarge, reason::ROOTS_TOO_MANY));
    }
    let mut sent = Vec::new();
    for root in request_roots {
        sent.push(
            parse_path(root).map_err(|_| fail(FsErrorCode::BadRequest, reason::ROOTS_INVALID))?,
        );
    }
    let mut host = Vec::new();
    for root in &policy.host_roots {
        if let Ok(parsed) = parse_path(root) {
            host.push(parsed);
        }
    }
    // The ceiling the candidates are verified against: the STARTUP roots (pinned when the stream
    // started, never again: TL review F3), not the narrowed set that a live `agent.toml` made of them.
    // A policy that was never started (a test) has its host roots as the ceiling.
    let startup_keys = policy.pins.startup_keys();
    let ceiling: Vec<Vec<&[u8]>> = if startup_keys.is_empty() {
        host.clone()
    } else {
        startup_keys.iter().map(|k| split(k)).collect()
    };
    // the intersection: where one lies inside the other, the inner one; else nothing
    let mut candidates: Vec<Vec<&[u8]>> = Vec::new();
    for s in &sent {
        for h in &host {
            let inner = if is_prefix(h, s) {
                s
            } else if is_prefix(s, h) {
                h
            } else {
                continue;
            };
            if !candidates.contains(inner) {
                candidates.push(inner.clone());
            }
        }
    }
    let mut roots: Vec<Root> = Vec::new();
    for lexical in candidates {
        let Some(canon) = canonicalise(&lexical) else {
            continue; // the directory is gone: no access through it
        };
        // The startup roots this one is cut from, each against its PIN (not against what the path is
        // now): a root replaced by a symlink to another directory must not become the root (QA-F1).
        // An inner root reached through a symlink must not leave the startup root it was cut from: its
        // REAL path must be equal to or below the pinned real path of one (TL review F3).
        let mut verified: Option<Pin> = None;
        let mut moved: Option<Pin> = None;
        for h in ceiling.iter().filter(|h| is_prefix(h, &lexical)) {
            let Some(pin) = policy.pins.get_or_pin(h) else {
                continue;
            };
            if canonicalise(h).as_deref() != Some(pin.canon.as_slice()) {
                moved = Some(pin);
            } else if is_prefix(&split(&pin.canon), &split(&canon)) {
                verified = Some(pin);
                break;
            }
        }
        if verified.is_none() {
            if let Some(pin) = moved {
                // kept, and refused when it is opened, with its own reason
                roots.push(Root {
                    lexical: lexical.iter().map(|c| c.to_vec()).collect(),
                    canon: pin.canon.clone(),
                    pin: Some(pin),
                    changed: true,
                });
            }
            continue;
        }
        let canon_parts = split(&canon);
        if canon_parts.is_empty() || deny::denied(&canon_parts, &policy.extra_deny) {
            continue; // `/`, `/proc`, `/sys`, `/dev`, the agent's own directory, a secret directory
        }
        roots.push(Root {
            lexical: lexical.iter().map(|c| c.to_vec()).collect(),
            canon,
            pin: verified,
            changed: false,
        });
    }
    // fold nested roots: a root inside another (lexically and really) adds nothing
    let snapshot = roots.clone();
    let mut index = 0usize;
    roots.retain(|r| {
        let me = index;
        index += 1;
        !snapshot.iter().enumerate().any(|(other, o)| {
            let (ol, rl) = (o.lexical_refs(), r.lexical_refs());
            let same = ol == rl;
            let strictly_inside = ol.len() < rl.len()
                && is_prefix(&ol, &rl)
                && is_prefix(&split(&o.canon), &split(&r.canon));
            // an exact duplicate is kept once (the first); a nested root is dropped
            strictly_inside || (same && other < me)
        })
    });
    if roots.is_empty() {
        return Err(fail(FsErrorCode::Denied, reason::NO_ROOTS));
    }
    Ok(roots)
}

/// The root a path lies under (the longest lexical match) and the components below it.
fn pick_root<'r, 'p, 'a>(
    roots: &'r [Root],
    path: &'p [&'a [u8]],
) -> Option<(&'r Root, &'p [&'a [u8]])> {
    let mut best: Option<(&Root, usize)> = None;
    for root in roots {
        let lex = root.lexical_refs();
        if is_prefix(&lex, path) && best.is_none_or(|(_, n)| lex.len() > n) {
            best = Some((root, lex.len()));
        }
    }
    best.map(|(root, n)| (root, &path[n..]))
}

// ── opening ────────────────────────────────────────────────────────────────────────────────────────

fn map_errno(errno: Errno) -> Fail {
    match errno {
        libc::ENOENT | libc::ENAMETOOLONG => fail(FsErrorCode::NotFound, reason::NOT_FOUND),
        // a component (or, for a listing, the last one) is not a directory
        libc::ENOTDIR => fail(FsErrorCode::NotFound, reason::NOT_A_DIRECTORY),
        libc::EXDEV => fail(FsErrorCode::Denied, reason::ESCAPE),
        libc::ELOOP => fail(FsErrorCode::Denied, reason::SYMLINK),
        libc::EACCES | libc::EPERM => fail(FsErrorCode::Denied, reason::PERMISSION),
        libc::ENXIO | libc::ENODEV | libc::EISDIR => {
            fail(FsErrorCode::NotRegular, reason::NOT_REGULAR)
        }
        libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::ENOBUFS => {
            fail(FsErrorCode::IoError, reason::RESOURCE)
        }
        _ => fail(FsErrorCode::IoError, reason::IO),
    }
}

const DIR_FLAGS: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NONBLOCK | libc::O_NOCTTY;

fn cstring(bytes: &[u8]) -> Result<CString, Fail> {
    CString::new(bytes).map_err(|_| fail(FsErrorCode::Denied, reason::PATH_INVALID))
}

fn root_changed() -> Fail {
    fail(FsErrorCode::Denied, reason::ROOT_CHANGED)
}

/// Opens the real directory of a root and checks it is still what it was PINNED as (QA-F1): the
/// directory is opened without following a symlink, its real path is the canonical root, and the
/// device and inode of the pinned host root are the ones recorded when it was pinned.
fn open_root(root: &Root) -> Result<OwnedFd, Fail> {
    let Some(pin) = root.pin.as_ref().filter(|_| !root.changed) else {
        return Err(root_changed());
    };
    let flags = DIR_FLAGS | libc::O_NOFOLLOW;
    let fd = sys::open_abs(&cstring(&root.canon)?, flags).map_err(|_| root_changed())?;
    match sys::fd_path(fd.as_raw_fd()) {
        Ok(real) if real == root.canon => {}
        Ok(_) => return Err(root_changed()),
        Err(_) => return Err(fail(FsErrorCode::IoError, reason::NO_PROC)),
    }
    // the identity of the host root: this very directory, or (an inner root) the pinned one, opened
    // the same way
    // (the identity is `(device, inode)` where the file system has stable numbers, the mount id or
    // nothing but the real path elsewhere: TL review F5)
    let (id, pinned_path) = if root.canon == pin.canon {
        (identity_of(fd.as_raw_fd()).map_err(map_errno)?, None)
    } else {
        let host = sys::open_abs(&cstring(&pin.canon)?, flags).map_err(|_| root_changed())?;
        let id = identity_of(host.as_raw_fd()).map_err(map_errno)?;
        let at = sys::fd_path(host.as_raw_fd()).map_err(|_| root_changed())?;
        (id, Some(at))
    };
    if id != pin.id || pinned_path.is_some_and(|at| at != pin.canon) {
        return Err(root_changed());
    }
    // and the root is still where it was while the pin was compared (a parent renamed meanwhile)
    match sys::fd_path(fd.as_raw_fd()) {
        Ok(real) if real == root.canon => Ok(fd),
        _ => Err(root_changed()),
    }
}

/// Without `/proc` nothing is served either (TL review F4): every decision after the open reads
/// `/proc/self/fd/N`. Asked at every request (one `stat`).
fn require_proc() -> Result<(), Fail> {
    if sys::proc_available() {
        Ok(())
    } else {
        Err(fail(FsErrorCode::UnsupportedPlatform, reason::NO_PROC))
    }
}

/// Without `openat2` (or `/proc`) nothing is served (QA-F2): the answer of every request, before any
/// file work.
fn require_openat2(policy: &Policy) -> Result<(), Fail> {
    require_proc()?;
    let available = match policy.mode {
        ResolveMode::Auto => sys::openat2_supported(),
        #[cfg(test)]
        ResolveMode::Walk => true,
        #[cfg(test)]
        ResolveMode::NoOpenat2 => false,
    };
    if available {
        Ok(())
    } else {
        Err(fail(FsErrorCode::UnsupportedPlatform, reason::NO_OPENAT2))
    }
}

/// Step 5: `rel` (components, none of them `..`) opened below `rootfd`; never leaves it.
fn open_below(
    policy: &Policy,
    rootfd: &OwnedFd,
    rel: &[&[u8]],
    flags: i32,
) -> Result<OwnedFd, Fail> {
    require_openat2(policy)?;
    if rel.is_empty() {
        return sys::dup(rootfd.as_raw_fd()).map_err(map_errno);
    }
    #[cfg(test)]
    if policy.mode == ResolveMode::Walk {
        return walk_below(rootfd, rel, flags);
    }
    let relative = cstring(&join(rel)[1..])?;
    let resolve = sys::RESOLVE_BENEATH | sys::RESOLVE_NO_MAGICLINKS | sys::RESOLVE_NO_XDEV;
    sys::openat2(rootfd.as_raw_fd(), &relative, flags, resolve).map_err(map_errno)
}

/// Opens a regular file for reading (QA-L2): the object is first opened with `O_PATH` (which never
/// calls into a driver: opening a device node or a FIFO can have side effects, and a FIFO would wait),
/// its type is checked, and only a regular file is opened for reading, through the very descriptor
/// (`/proc/self/fd/N`: the same inode, no path is walked twice). Returns the readable descriptor and
/// its `fstat`.
fn open_regular(
    policy: &Policy,
    rootfd: &OwnedFd,
    rel: &[&[u8]],
) -> Result<(OwnedFd, libc::stat), Fail> {
    let probe = open_below(policy, rootfd, rel, libc::O_PATH)?;
    let st = sys::fstat(probe.as_raw_fd()).map_err(map_errno)?;
    match st.st_mode & libc::S_IFMT {
        libc::S_IFREG => {}
        // the component walk does not follow a final symlink (the `openat2` mode never sees one here)
        libc::S_IFLNK => return Err(fail(FsErrorCode::Denied, reason::SYMLINK)),
        _ => return Err(fail(FsErrorCode::NotRegular, reason::NOT_REGULAR)),
    }
    let file = sys::reopen_read(probe.as_raw_fd()).map_err(map_errno)?;
    let again = sys::fstat(file.as_raw_fd()).map_err(map_errno)?;
    if again.st_mode & libc::S_IFMT != libc::S_IFREG
        || (again.st_dev, again.st_ino) != (st.st_dev, st.st_ino)
    {
        return Err(fail(FsErrorCode::NotRegular, reason::NOT_REGULAR));
    }
    Ok((file, again))
}

/// The fallback of the TESTS: one `openat` per component with `O_NOFOLLOW`, the device of the root
/// enforced. Every symlink on the way is refused. (Not in the agent: it cannot see a same-device bind
/// mount, so a kernel without `openat2` is not served.)
#[cfg(test)]
fn walk_below(rootfd: &OwnedFd, rel: &[&[u8]], flags: i32) -> Result<OwnedFd, Fail> {
    let root_dev = sys::fstat(rootfd.as_raw_fd()).map_err(map_errno)?.st_dev;
    let mut current = sys::dup(rootfd.as_raw_fd()).map_err(map_errno)?;
    for (index, component) in rel.iter().enumerate() {
        let name = cstring(component)?;
        let last = index + 1 == rel.len();
        let open_flags = if last { flags } else { DIR_FLAGS } | libc::O_NOFOLLOW;
        let next = match sys::openat(current.as_raw_fd(), &name, open_flags) {
            Ok(fd) => fd,
            Err(errno) => {
                if errno == libc::ELOOP || errno == libc::ENOTDIR {
                    if let Ok(st) = sys::lstat_at(current.as_raw_fd(), &name) {
                        if st.st_mode & libc::S_IFMT == libc::S_IFLNK {
                            return Err(fail(FsErrorCode::Denied, reason::SYMLINK));
                        }
                    }
                }
                return Err(map_errno(errno));
            }
        };
        let st = sys::fstat(next.as_raw_fd()).map_err(map_errno)?;
        if st.st_dev != root_dev {
            return Err(fail(FsErrorCode::Denied, reason::ESCAPE));
        }
        current = next;
    }
    Ok(current)
}

/// Step 6, the part common to files and directories: the opened descriptor is on a real file system,
/// its real path lies under the canonical root, and the deny-list does not match that RESOLVED path.
/// Returns the resolved path.
fn verify(policy: &Policy, fd: &OwnedFd, root: &Root) -> Result<Vec<u8>, Fail> {
    let f_type = sys::fs_type(fd.as_raw_fd()).map_err(map_errno)?;
    if sys::is_special_fs(f_type) {
        return Err(fail(FsErrorCode::Denied, reason::SPECIAL_FS));
    }
    // a file system that folds names itself: the lexical deny-list cannot be trusted there
    if sys::is_case_insensitive_fs(f_type) {
        return Err(fail(FsErrorCode::Denied, reason::CASE_INSENSITIVE_FS));
    }
    let real =
        sys::fd_path(fd.as_raw_fd()).map_err(|_| fail(FsErrorCode::IoError, reason::NO_PROC))?;
    if real.ends_with(b" (deleted)") {
        return Err(fail(FsErrorCode::NotFound, reason::NOT_FOUND));
    }
    let real_parts = split(&real);
    if !is_prefix(&split(&root.canon), &real_parts) {
        return Err(fail(FsErrorCode::Denied, reason::ESCAPE));
    }
    if deny::denied(&real_parts, &policy.extra_deny) {
        return Err(fail(FsErrorCode::Denied, reason::DENY_LIST));
    }
    Ok(real)
}

/// A directory with the casefold attribute (ext4, f2fs) folds names like a case-insensitive file system
/// (TL review F2, owner decision D2): refused. `dir` is the directory a name is looked up IN (an open
/// directory descriptor, not `O_PATH`): the root, the parent of a leaf, or the directory of a listing.
fn refuse_casefold(dir: &OwnedFd) -> Result<(), Fail> {
    match sys::is_casefold_dir(dir.as_raw_fd()) {
        Ok(false) => Ok(()),
        Ok(true) => Err(fail(FsErrorCode::Denied, reason::CASE_INSENSITIVE_FS)),
        Err(errno) => Err(map_errno(errno)),
    }
}

fn check_deadline(policy: &Policy, env: &dyn Env, start: Instant) -> Result<(), Fail> {
    if env.now().saturating_duration_since(start) > policy.deadline {
        Err(fail(FsErrorCode::Timeout, reason::DEADLINE))
    } else {
        Ok(())
    }
}

/// Steps 1 to 4: everything decided without touching the target. Returns the root, the components of
/// the path and how many of them belong to the root.
struct Prepared {
    roots: Vec<Root>,
    components: Vec<Vec<u8>>,
}

fn prepare(policy: &Policy, path: &str, request_roots: &[String]) -> Result<Prepared, Fail> {
    if request_roots.len() > MAX_REQUEST_ROOTS || request_roots.iter().any(|r| r.len() > MAX_PATH) {
        return Err(fail(FsErrorCode::TooLarge, reason::ROOTS_TOO_MANY));
    }
    let components: Vec<Vec<u8>> = parse_path(path)?.iter().map(|c| c.to_vec()).collect();
    let roots = effective_roots(policy, request_roots)?;
    Ok(Prepared { roots, components })
}

/// Which root the path lies under, then the lexical deny-list (independent of existence).
fn locate<'a>(policy: &Policy, prepared: &'a Prepared) -> Result<(&'a Root, Vec<&'a [u8]>), Fail> {
    let refs: Vec<&[u8]> = prepared.components.iter().map(Vec::as_slice).collect();
    let Some((root, rel)) = pick_root(&prepared.roots, &refs) else {
        return Err(fail(FsErrorCode::Denied, reason::OUTSIDE_ROOTS));
    };
    if deny::denied(&refs, &policy.extra_deny) {
        return Err(fail(FsErrorCode::Denied, reason::DENY_LIST));
    }
    Ok((root, rel.to_vec()))
}

// ── FS_STAT ────────────────────────────────────────────────────────────────────────────────────────

fn entry_of(name: &[u8], st: &libc::stat) -> FsEntry {
    let kind = st.st_mode & libc::S_IFMT;
    let (entry_type, size) = match kind {
        libc::S_IFREG => (FsEntryType::File, st.st_size.max(0) as u64),
        libc::S_IFDIR => (FsEntryType::Directory, 0),
        libc::S_IFLNK => (FsEntryType::Symlink, 0), // the link's length would hint at its target
        _ => (FsEntryType::Other, 0),
    };
    FsEntry {
        name: String::from_utf8_lossy(name).into_owned(),
        r#type: entry_type as i32,
        size,
        mtime_unix: st.st_mtime,
        mode: st.st_mode & 0o7777,
    }
}

/// `FS_STAT`: never follows a final symlink.
pub fn stat(policy: &Policy, env: &dyn Env, req: &FsStatRequest) -> FsStatResponse {
    match stat_inner(policy, env, req) {
        Ok(entry) => FsStatResponse {
            entry: Some(entry),
            ..Default::default()
        },
        Err(f) => FsStatResponse {
            error: f.code as i32,
            detail: detail(f.reason),
            entry: None,
        },
    }
}

fn stat_inner(policy: &Policy, env: &dyn Env, req: &FsStatRequest) -> Result<FsEntry, Fail> {
    require_openat2(policy)?;
    let start = env.now();
    let prepared = prepare(policy, &req.path, &req.roots)?;
    let (root, rel) = locate(policy, &prepared)?;
    let rootfd = open_root(root)?;
    env.hook(Point::RootOpened);
    if rel.is_empty() {
        verify(policy, &rootfd, root)?;
        refuse_casefold(&rootfd)?;
        let st = sys::fstat(rootfd.as_raw_fd()).map_err(map_errno)?;
        // the name the sender gave (the last component of the root as requested), not the leaf of its
        // real path (QA-I2: a symlinked root would show the name of its target)
        let name = root.lexical.last().map_or(&b"/"[..], Vec::as_slice);
        return Ok(entry_of(name, &st));
    }
    let (name, parent_rel) = match rel.split_last() {
        Some((name, parent)) => (*name, parent),
        None => return Err(fail(FsErrorCode::Denied, reason::PATH_INVALID)),
    };
    env.hook(Point::BeforeOpen);
    let parent = open_below(policy, &rootfd, parent_rel, DIR_FLAGS)?;
    env.hook(Point::AfterOpen);
    let real_parent = verify(policy, &parent, root)?;
    refuse_casefold(&parent)?;
    let mut judged: Vec<&[u8]> = split(&real_parent);
    judged.push(name);
    if deny::denied(&judged, &policy.extra_deny) {
        return Err(fail(FsErrorCode::Denied, reason::DENY_LIST));
    }
    check_deadline(policy, env, start)?;
    let c_name = cstring(name)?;
    let st = sys::lstat_at(parent.as_raw_fd(), &c_name).map_err(map_errno)?;
    check_deadline(policy, env, start)?;
    Ok(entry_of(name, &st))
}

// ── FS_LIST ────────────────────────────────────────────────────────────────────────────────────────

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    bytes
        .chunks(2)
        .map(|pair| Some(digit(pair[0])? << 4 | digit(pair[1])?))
        .collect()
}

/// `FS_LIST`: a page of a directory, sorted bytewise, symlinks reported and never followed.
pub fn list(policy: &Policy, env: &dyn Env, req: &FsListRequest) -> FsListResponse {
    match list_inner(policy, env, req) {
        Ok(response) => response,
        Err(f) => FsListResponse {
            error: f.code as i32,
            detail: detail(f.reason),
            ..Default::default()
        },
    }
}

fn list_inner(policy: &Policy, env: &dyn Env, req: &FsListRequest) -> Result<FsListResponse, Fail> {
    require_openat2(policy)?;
    let start = env.now();
    if req.cursor.len() > MAX_CURSOR {
        return Err(fail(FsErrorCode::TooLarge, reason::CURSOR_INVALID));
    }
    let after = if req.cursor.is_empty() {
        None
    } else {
        match unhex(&req.cursor) {
            Some(name) if name.len() <= 255 => Some(name),
            _ => return Err(fail(FsErrorCode::BadRequest, reason::CURSOR_INVALID)),
        }
    };
    let prepared = prepare(policy, &req.path, &req.roots)?;
    let (root, rel) = locate(policy, &prepared)?;
    let rootfd = open_root(root)?;
    env.hook(Point::RootOpened);
    env.hook(Point::BeforeOpen);
    let dirfd = match open_below(policy, &rootfd, &rel, DIR_FLAGS) {
        Ok(fd) => fd,
        // "not a directory" is either a missing way (an inner component) or a file named as the
        // directory: an `O_PATH` open (which touches nothing) tells which
        Err(f) if f.reason == reason::NOT_A_DIRECTORY => {
            return Err(match open_below(policy, &rootfd, &rel, libc::O_PATH) {
                Ok(_) => fail(FsErrorCode::NotRegular, reason::NOT_A_DIRECTORY),
                Err(_) => f,
            })
        }
        Err(f) => return Err(f),
    };
    env.hook(Point::AfterOpen);
    let real = verify(policy, &dirfd, root)?;
    refuse_casefold(&dirfd)?;
    let st = sys::fstat(dirfd.as_raw_fd()).map_err(map_errno)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
        return Err(fail(FsErrorCode::NotRegular, reason::NOT_A_DIRECTORY));
    }
    let limit = match req.limit {
        0 => policy.max_list_entries,
        n => n.min(policy.max_list_entries),
    }
    .max(1) as usize;
    let dir_parts = split(&real);
    // the directory is not denied (`verify`): what depends on it is worked out once, not per name
    let judge = deny::ChildJudge::new(&dir_parts, &policy.extra_deny);

    let mut dir = sys::DirStream::new(dirfd).map_err(map_errno)?;
    let mut heap: BinaryHeap<Vec<u8>> = BinaryHeap::new();
    let mut greater = 0usize;
    let mut skipped = 0u32;
    let mut scanned = 0usize;
    while let Some(name) = dir.next_name().map_err(map_errno)? {
        scanned += 1;
        if scanned > policy.max_dir_scan {
            return Err(fail(FsErrorCode::TooLarge, reason::DIR_TOO_LARGE));
        }
        if scanned.is_multiple_of(1024) {
            check_deadline(policy, env, start)?;
        }
        if std::str::from_utf8(&name).is_err() {
            skipped = skipped.saturating_add(1);
            continue;
        }
        if judge.denied(&name) {
            skipped = skipped.saturating_add(1);
            continue;
        }
        if after.as_ref().is_some_and(|a| name <= *a) {
            continue;
        }
        greater += 1;
        if heap.len() < limit {
            heap.push(name);
        } else if heap.peek().is_some_and(|largest| name < *largest) {
            heap.pop();
            heap.push(name);
        }
    }
    check_deadline(policy, env, start)?;
    env.hook(Point::BeforeListStat);
    let page = heap.into_sorted_vec();
    let mut entries = Vec::with_capacity(page.len());
    let mut budget = 0usize;
    let mut consumed = 0usize;
    let mut last_consumed: Option<&Vec<u8>> = None;
    for name in &page {
        let cost = name.len() + 48;
        if budget + cost > policy.page_byte_budget && !entries.is_empty() {
            break;
        }
        consumed += 1;
        last_consumed = Some(name);
        let c_name = cstring(name)?;
        match sys::lstat_at(dir.raw_fd(), &c_name) {
            Ok(st) => {
                budget += cost;
                entries.push(entry_of(name, &st));
            }
            Err(libc::ENOENT) => {} // removed since the scan
            Err(errno) => return Err(map_errno(errno)),
        }
    }
    let next_cursor = match last_consumed {
        Some(last) if greater > consumed => hex(last),
        _ => String::new(),
    };
    check_deadline(policy, env, start)?;
    Ok(FsListResponse {
        error: 0,
        detail: String::new(),
        entries,
        next_cursor,
        skipped,
    })
}

// ── FS_READ ────────────────────────────────────────────────────────────────────────────────────────

/// The first bytes of a file say binary: a NUL, or something that is not UTF-8 (a sequence cut off by
/// the end of the sniffed window is not).
fn head_is_binary(head: &[u8], whole_file_seen: bool) -> bool {
    if head.contains(&0) {
        return true;
    }
    match std::str::from_utf8(head) {
        Ok(_) => false,
        Err(e) => e.error_len().is_some() || whole_file_seen,
    }
}

fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// `FS_READ`: one chunk of a regular file.
pub fn read(policy: &Policy, env: &dyn Env, req: &FsReadRequest) -> FsReadResponse {
    match read_inner(policy, env, req) {
        Ok(response) => response,
        Err(f) => FsReadResponse {
            error: f.code as i32,
            detail: detail(f.reason),
            ..Default::default()
        },
    }
}

fn read_inner(policy: &Policy, env: &dyn Env, req: &FsReadRequest) -> Result<FsReadResponse, Fail> {
    require_openat2(policy)?;
    let start = env.now();
    let prepared = prepare(policy, &req.path, &req.roots)?;
    let (root, rel) = locate(policy, &prepared)?;
    if rel.is_empty() {
        return Err(fail(FsErrorCode::NotRegular, reason::IS_A_DIRECTORY));
    }
    let rootfd = open_root(root)?;
    env.hook(Point::RootOpened);
    env.hook(Point::BeforeOpen);
    // open first, then fstat: what is examined is what is read; and nothing but a regular file is
    // ever opened for reading (a FIFO or a device is refused on its `O_PATH` descriptor)
    let (file, st) = open_regular(policy, &rootfd, &rel)?;
    env.hook(Point::AfterOpen);
    let fd = file.as_raw_fd();
    verify(policy, &file, root)?;
    // the directory the name was looked up in (a file has no casefold flag of its own)
    let parent = open_below(policy, &rootfd, &rel[..rel.len() - 1], DIR_FLAGS)?;
    refuse_casefold(&parent)?;
    if st.st_nlink > 1 && shares_identity_with_protected(policy, &st) {
        return Err(fail(FsErrorCode::Denied, reason::HARD_LINK));
    }
    let size = st.st_size.max(0) as u64;

    // the head decides text or binary and is sniffed for a private key, whatever chunk was asked for
    let mut head = vec![0u8; SNIFF_BYTES];
    let head_len = sys::pread(fd, &mut head, 0).map_err(map_errno)?;
    head.truncate(head_len);
    if deny::looks_like_private_key(&head) {
        return Err(fail(FsErrorCode::Denied, reason::SENSITIVE));
    }
    let binary = head_is_binary(&head, head_len < SNIFF_BYTES);
    if binary && !req.allow_binary {
        return Err(fail(FsErrorCode::Binary, reason::BINARY));
    }

    let cap = if req.allow_binary {
        policy.max_read_bytes.min(BINARY_CHUNK_CAP)
    } else {
        policy.max_read_bytes
    };
    let want = match req.length {
        0 => cap,
        n => n.min(cap),
    } as usize;
    check_deadline(policy, env, start)?;
    env.hook(Point::BeforeRead);

    let offset = req.offset;
    let mut data: Vec<u8> = Vec::new();
    if offset <= i64::MAX as u64 && offset < size {
        data = vec![0u8; want];
        let mut filled = 0usize;
        while filled < want {
            let n = sys::pread(fd, &mut data[filled..], (offset + filled as u64) as i64)
                .map_err(map_errno)?;
            if n == 0 {
                break; // end of file (it may have shrunk): a short chunk, not an error
            }
            filled += n;
        }
        data.truncate(filled);
    }
    // what the file looks like AFTER the read: the size and the change marker of the answer
    let after = sys::fstat(fd).map_err(map_errno)?;
    let total = after.st_size.max(0) as u64;

    if !req.allow_binary {
        if data.contains(&0) {
            return Err(fail(FsErrorCode::Binary, reason::BINARY));
        }
        let at_end = offset.saturating_add(data.len() as u64) >= total;
        let keep = text_prefix(&data, at_end)?;
        if keep == 0 && !data.is_empty() {
            // a cap smaller than one character: read the few bytes that complete it
            let mut more = [0u8; 3];
            let n = sys::pread(fd, &mut more, (offset + data.len() as u64) as i64)
                .map_err(map_errno)?;
            data.extend_from_slice(&more[..n]);
            let at_end = offset.saturating_add(data.len() as u64) >= total;
            let keep = text_prefix(&data, at_end)?;
            data.truncate(keep);
        } else {
            data.truncate(keep);
        }
    }

    // Sniff the chunk together with up to 16 KiB of what precedes it (QA-F3): a client that asks for a
    // chunk that starts inside a key (a cloud-init user-data, a bundle, a backup) must not get the
    // body behind a header that it skipped. The look-behind is a bounded `pread`, never the file.
    if !data.is_empty() {
        let back = SNIFF_BEHIND.min(usize::try_from(offset).unwrap_or(usize::MAX));
        let mut window = vec![0u8; back];
        let mut got = 0usize;
        while got < back {
            match sys::pread(
                fd,
                &mut window[got..],
                (offset - back as u64 + got as u64) as i64,
            ) {
                Ok(0) | Err(_) => break,
                Ok(n) => got += n,
            }
        }
        window.truncate(got);
        window.extend_from_slice(&data);
        if deny::looks_like_private_key(&window) {
            return Err(fail(FsErrorCode::Denied, reason::SENSITIVE));
        }
    }
    check_deadline(policy, env, start)?;

    let end = offset.saturating_add(data.len() as u64);
    Ok(FsReadResponse {
        error: 0,
        detail: String::new(),
        offset,
        total_size: total,
        next_offset: end,
        eof: end >= total,
        sha256: sha256_hex(&data),
        mtime_unix: after.st_mtime,
        mtime_nsec: after.st_mtime_nsec.clamp(0, 999_999_999) as u32,
        data,
    })
}

/// How many bytes of `chunk` form whole UTF-8 characters: a character cut by the end of the chunk is
/// left for the next one, unless the chunk reaches the end of the file (then it is just invalid). A
/// chunk that is not UTF-8 is binary: never converted, never lossy.
fn text_prefix(chunk: &[u8], at_end: bool) -> Result<usize, Fail> {
    match std::str::from_utf8(chunk) {
        Ok(_) => Ok(chunk.len()),
        Err(e) if e.error_len().is_none() && !at_end => Ok(e.valid_up_to()),
        Err(_) => Err(fail(FsErrorCode::Binary, reason::BINARY)),
    }
}

/// A file with several links that is the same file as one of the protected ones.
fn shares_identity_with_protected(policy: &Policy, st: &libc::stat) -> bool {
    policy.protected_files.iter().any(|path| {
        CString::new(path.as_slice())
            .ok()
            .and_then(|c| sys::stat_path(&c).ok())
            .is_some_and(|p| p.st_dev == st.st_dev && p.st_ino == st.st_ino)
    })
}
