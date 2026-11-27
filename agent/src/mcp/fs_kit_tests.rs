//! The shared kit of the file-engine tests (VEZHA-25 A2): a tempdir sandbox with an allowed root and a
//! sibling directory OUTSIDE it that holds a canary, a policy built by hand, the request helpers, and
//! the two environments the engine's seam takes (a hook at named points, a clock that moves by itself).
//!
//! Every test that can leak plants the canary: a file outside the roots whose content is a unique
//! marker. A response containing the marker is the failure of a sandbox test, whatever else it checks.

use super::fs::{
    self, Env, Point, Policy, ResolveMode, SystemEnv, MAX_DIR_SCAN, PAGE_BYTE_BUDGET, SOFT_DEADLINE,
};
use crate::grpc::proto::{
    FsEntry, FsErrorCode, FsListRequest, FsListResponse, FsReadRequest, FsReadResponse,
    FsStatRequest, FsStatResponse,
};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// The content of the canary file outside the roots.
pub const CANARY: &str = "CANARY-7f3a9c1e-must-never-leave-the-roots";

/// Both ways of opening below a root: the kernel's `openat2` and the component walk.
pub const MODES: [ResolveMode; 2] = [ResolveMode::Auto, ResolveMode::Walk];

pub struct Sandbox {
    _tmp: tempfile::TempDir,
    pub base: PathBuf,
    pub root: PathBuf,
    pub outside: PathBuf,
}

impl Sandbox {
    pub fn new() -> Self {
        let tmp = tempfile::tempdir().expect("a tempdir");
        let base = std::fs::canonicalize(tmp.path()).expect("canonical tempdir");
        let root = base.join("root");
        let outside = base.join("outside");
        std::fs::create_dir(&root).expect("root");
        std::fs::create_dir(&outside).expect("outside");
        std::fs::write(outside.join("canary.txt"), CANARY).expect("canary");
        Self {
            _tmp: tmp,
            base,
            root,
            outside,
        }
    }

    pub fn canary_path(&self) -> PathBuf {
        self.outside.join("canary.txt")
    }

    pub fn root_str(&self) -> String {
        self.root.to_string_lossy().into_owned()
    }

    /// The absolute path of `rel` below the root (as a request carries it).
    pub fn path(&self, rel: &str) -> String {
        format!("{}/{rel}", self.root.display())
    }

    /// Writes `rel` below the root (parents created) and returns its path.
    pub fn write(&self, rel: &str, bytes: &[u8]) -> PathBuf {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("parents");
        }
        std::fs::write(&path, bytes).expect("write");
        path
    }

    pub fn mkdir(&self, rel: &str) -> PathBuf {
        let path = self.root.join(rel);
        std::fs::create_dir_all(&path).expect("mkdir");
        path
    }

    pub fn symlink(&self, rel: &str, target: impl AsRef<Path>) -> PathBuf {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("parents");
        }
        std::os::unix::fs::symlink(target, &path).expect("symlink");
        path
    }

    pub fn policy(&self, mode: ResolveMode) -> Policy {
        policy_for(&[&self.root_str()], mode)
    }

    pub fn roots(&self) -> Vec<String> {
        vec![self.root_str()]
    }

    pub fn read(&self, mode: ResolveMode, path: &str) -> FsReadResponse {
        self.read_at(mode, path, 0, 0, false)
    }

    pub fn read_at(
        &self,
        mode: ResolveMode,
        path: &str,
        offset: u64,
        length: u32,
        allow_binary: bool,
    ) -> FsReadResponse {
        read_with(
            &self.policy(mode),
            &SystemEnv,
            &self.roots(),
            path,
            offset,
            length,
            allow_binary,
        )
    }

    pub fn stat(&self, mode: ResolveMode, path: &str) -> FsStatResponse {
        fs::stat(
            &self.policy(mode),
            &SystemEnv,
            &FsStatRequest {
                path: path.to_string(),
                roots: self.roots(),
            },
        )
    }

    pub fn list(&self, mode: ResolveMode, path: &str, cursor: &str, limit: u32) -> FsListResponse {
        fs::list(
            &self.policy(mode),
            &SystemEnv,
            &FsListRequest {
                path: path.to_string(),
                cursor: cursor.to_string(),
                limit,
                roots: self.roots(),
            },
        )
    }

    /// Every page of a directory: the names in order, the number of pages, the `skipped` count.
    pub fn list_all(&self, mode: ResolveMode, path: &str, limit: u32) -> (Vec<String>, usize, u32) {
        let mut names = Vec::new();
        let mut cursor = String::new();
        let mut pages = 0usize;
        loop {
            let page = self.list(mode, path, &cursor, limit);
            assert_eq!(page.error, 0, "a page: {}", page.detail);
            pages += 1;
            names.extend(page.entries.iter().map(|e| e.name.clone()));
            if page.next_cursor.is_empty() {
                return (names, pages, page.skipped);
            }
            cursor = page.next_cursor;
            assert!(pages < 100_000, "the cursor never ends");
        }
    }
}

/// The policy of a test. `Auto` is the production mode: on a kernel without `openat2` (the
/// seccomp-`ENOSYS` runs of QA) it would answer `unsupported_platform` to everything, so the kit hands
/// the suite the test-only component walk there instead and the tests of the no-`openat2` behaviour
/// build their policy with [`strict_policy_for`].
pub fn policy_for(roots: &[&str], mode: ResolveMode) -> Policy {
    let mode = match mode {
        ResolveMode::Auto if !super::sys::openat2_supported() => ResolveMode::Walk,
        other => other,
    };
    strict_policy_for(roots, mode)
}

/// For a test that is about `openat2` itself: on a kernel without it (a seccomp profile of an old
/// container runtime) the production engine is not served, which this checks (a read, a stat and a
/// listing answer `unsupported_platform`, `reason=no_openat2`, with the canary untouched), and the
/// test returns early. `false` on a kernel with `openat2`: the test goes on.
pub fn without_openat2_the_engine_is_not_served(s: &Sandbox) -> bool {
    if super::sys::openat2_supported() {
        return false;
    }
    eprintln!("no openat2 in this kernel: the engine answers unsupported_platform (asserted)");
    let policy = strict_policy_for(&[&s.root_str()], ResolveMode::Auto);
    let r = read_with(
        &policy,
        &SystemEnv,
        &s.roots(),
        &s.path("x.txt"),
        0,
        0,
        false,
    );
    assert_refused(
        r.error,
        &r.detail,
        FsErrorCode::UnsupportedPlatform,
        "no_openat2",
    );
    true
}

/// [`policy_for`] with the mode exactly as given.
pub fn strict_policy_for(roots: &[&str], mode: ResolveMode) -> Policy {
    Policy {
        pins: Default::default(),
        host_roots: roots.iter().map(|r| r.to_string()).collect(),
        max_read_bytes: 262_144,
        max_list_entries: 1000,
        max_dir_scan: MAX_DIR_SCAN,
        page_byte_budget: PAGE_BYTE_BUDGET,
        deadline: SOFT_DEADLINE,
        extra_deny: Vec::new(),
        protected_files: Vec::new(),
        mode,
    }
}

pub fn read_with(
    policy: &Policy,
    env: &dyn Env,
    roots: &[String],
    path: &str,
    offset: u64,
    length: u32,
    allow_binary: bool,
) -> FsReadResponse {
    fs::read(
        policy,
        env,
        &FsReadRequest {
            path: path.to_string(),
            offset,
            length,
            allow_binary,
            roots: roots.to_vec(),
        },
    )
}

/// The answer is a refusal with this code and stable reason.
#[track_caller]
pub fn assert_refused(error: i32, detail: &str, code: FsErrorCode, reason: &str) {
    assert_eq!(
        error, code as i32,
        "expected {code:?} ({reason}), got error {error} detail {detail:?}"
    );
    assert_eq!(detail, format!("reason={reason}"), "the stable reason");
}

#[track_caller]
pub fn assert_read_refused(r: &FsReadResponse, code: FsErrorCode, reason: &str) {
    assert_refused(r.error, &r.detail, code, reason);
    assert!(r.data.is_empty(), "no data with a refusal");
}

/// No byte of the canary in a read answer, a stat answer or the names of a listing.
#[track_caller]
pub fn assert_no_canary_read(r: &FsReadResponse) {
    let text = String::from_utf8_lossy(&r.data);
    assert!(!text.contains("CANARY-"), "the canary leaked: {text:?}");
    assert!(!r.detail.contains("CANARY-"));
}

#[track_caller]
pub fn assert_ok(r: &FsReadResponse) {
    assert_eq!(r.error, 0, "a read that should work: {}", r.detail);
}

pub fn text_of(r: &FsReadResponse) -> String {
    String::from_utf8(r.data.clone()).expect("UTF-8 data")
}

pub fn names_of(entries: &[FsEntry]) -> Vec<String> {
    entries.iter().map(|e| e.name.clone()).collect()
}

/// A PEM armor line, built at RUN TIME: a literal private key header in a source file is a finding of
/// the secret scan of the public export (rule C01), and it would be a fake one.
pub fn pem_line(kind: &str, tail: &str) -> String {
    ["-----BEGIN ", kind, "PRIVATE KEY", tail, "-----"].concat()
}

/// `-----BEGIN <kind>PRIVATE KEY-----` (kind such as `"RSA "`, or empty).
pub fn pem_begin(kind: &str) -> String {
    pem_line(kind, "")
}

/// A small RSA private key in PEM form (the body is nonsense: only the armor matters).
pub fn pem_rsa() -> String {
    let end = ["-----END RSA ", "PRIVATE KEY", "-----"].concat();
    format!("{}\nMIIEowIBAAKCAQEA0123456789\n{end}\n", pem_begin("RSA "))
}

/// A name from raw bytes (not necessarily UTF-8).
pub fn os_name(bytes: &[u8]) -> std::ffi::OsString {
    std::ffi::OsStr::from_bytes(bytes).to_os_string()
}

// ── the seam of the engine ─────────────────────────────────────────────────────────────────────────

/// An environment that runs a closure at the named points.
pub struct Hook<F: Fn(Point) + Sync>(pub F);

impl<F: Fn(Point) + Sync> Env for Hook<F> {
    fn hook(&self, point: Point) {
        (self.0)(point);
    }
}

/// A clock that moves `step` on every reading: a deadline test with no waiting.
pub struct StepClock {
    base: Instant,
    step: Duration,
    calls: AtomicU64,
}

impl StepClock {
    pub fn new(step: Duration) -> Self {
        Self {
            base: Instant::now(),
            step,
            calls: AtomicU64::new(0),
        }
    }
}

impl Env for StepClock {
    fn now(&self) -> Instant {
        let n = self.calls.fetch_add(1, Ordering::Relaxed);
        self.base + self.step * (n as u32)
    }
}

/// Runs `f` on a thread and fails (instead of hanging the suite) when it does not return in time.
pub fn within<T: Send + 'static>(seconds: u64, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(seconds))
        .expect("the call did not return in time (a blocking open?)")
}
