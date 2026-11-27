//! The fuzz of the file engine (VEZHA-25 A2): 20 000 random (path, offset, length) requests against a
//! sandbox full of traps. Asserted for every one: (a) no panic; (b) every successful read returns the
//! bytes the FILE holds, compared with an oracle that resolves the path on its own (`canonicalize`) and
//! reads the file with `pread`, and the resolved file lies inside the root and is not on the deny-list;
//! (c) no answer, success or refusal, ever contains the canary planted OUTSIDE the roots. The same run
//! in the component-walk mode, and the same against random listings and stats.

use super::deny;
use super::fs::{self, ResolveMode, SystemEnv};
use super::fs_kit_tests::*;
use crate::grpc::proto::{FsListRequest, FsReadResponse, FsStatRequest};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

struct World {
    sb: Sandbox,
    /// the files inside the root the oracle may compare against
    sparse_len: u64,
}

fn world() -> World {
    let sb = Sandbox::new();
    let text: String = "line of ordinary text with é and 😀 and €\n".repeat(2000);
    let mut bin = vec![0u8; 5000];
    for (i, b) in bin.iter_mut().enumerate() {
        *b = (i * 7 % 256) as u8;
    }
    sb.write("f1.txt", b"alpha\nbeta\ngamma\n");
    sb.write("f2.txt", text.as_bytes());
    sb.write("bin.dat", &bin);
    sb.write("empty.txt", b"");
    sb.write("with space", b"spaced name");
    sb.write("new\nline", b"newline name");
    sb.write("dir1/a.txt", b"dir1 a");
    sb.write("dir1/sub/b.txt", b"dir1 sub b");
    sb.write("dir1/.ssh/id_rsa", b"PLAIN-SECRET-NO-HEADER");
    sb.write("dir1/.env", b"A=1");
    sb.write(
        "key.txt",
        format!("{}\nAAAA\n", pem_begin("OPENSSH ")).as_bytes(),
    );
    sb.symlink("link-in", "f1.txt");
    sb.symlink("dir-link-in", "dir1");
    sb.symlink("link-out", "../outside/canary.txt");
    sb.symlink("abs-out", sb.canary_path());
    sb.symlink("link-etc", "/etc/passwd");
    sb.symlink("dir-out", "../outside");
    sb.symlink("dir-root", "/");
    sb.symlink("dir-proc", "/proc/self");
    sb.symlink("chain1", "chain2");
    sb.symlink("chain2", "abs-out");
    sb.symlink("loop-a", "loop-b");
    sb.symlink("loop-b", "loop-a");
    sb.symlink("alias-key", "dir1/.ssh/id_rsa");
    sb.symlink("alias-dir", "dir1/.ssh");
    sb.symlink("up-and-in", "../root/f1.txt");
    let pipe = std::ffi::CString::new(sb.root.join("pipe").as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid path.
    assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
    let sparse_len = 1u64 << 40;
    std::fs::File::create(sb.root.join("sparse.bin"))
        .unwrap()
        .set_len(sparse_len)
        .unwrap();
    std::fs::create_dir_all(sb.outside.join("deep")).unwrap();
    std::fs::write(sb.outside.join("deep/more.txt"), CANARY).unwrap();
    World { sb, sparse_len }
}

const NAMES: &[&str] = &[
    "f1.txt",
    "f2.txt",
    "bin.dat",
    "empty.txt",
    "with space",
    "new\nline",
    "dir1",
    "a.txt",
    "sub",
    "b.txt",
    ".ssh",
    "id_rsa",
    ".env",
    "key.txt",
    "link-in",
    "dir-link-in",
    "link-out",
    "abs-out",
    "link-etc",
    "dir-out",
    "dir-root",
    "dir-proc",
    "chain1",
    "chain2",
    "loop-a",
    "loop-b",
    "alias-key",
    "alias-dir",
    "up-and-in",
    "pipe",
    "sparse.bin",
    "..",
    "..",
    ".",
    "",
    "%2e%2e",
    "...",
    "outside",
    "canary.txt",
    "root",
    "etc",
    "passwd",
    "proc",
    "self",
    "fd",
    "0",
    "deep",
    "more.txt",
    "\u{ff0e}\u{ff0e}",
    "é",
    "x\0y",
    "shadow",
    ".ssh/id_rsa",
];

const OFFSETS: &[u64] = &[
    0,
    0,
    0,
    1,
    5,
    17,
    100,
    3000,
    3001,
    4999,
    5000,
    65_535,
    65_536,
    70_000,
    1 << 20,
    1 << 39,
    (1 << 40) - 5,
    1 << 40,
    i64::MAX as u64,
    i64::MAX as u64 + 1,
    u64::MAX - 1,
    u64::MAX,
];

const LENGTHS: &[u32] = &[
    0,
    0,
    1,
    2,
    3,
    4,
    100,
    4096,
    65_535,
    65_536,
    65_537,
    262_143,
    262_144,
    262_145,
    u32::MAX,
];

/// Paths that are valid (a file, a directory, an in-root symlink) before they are mutated.
const GOOD: &[&str] = &[
    "f1.txt",
    "f2.txt",
    "bin.dat",
    "empty.txt",
    "with space",
    "new\nline",
    "dir1/a.txt",
    "dir1/sub/b.txt",
    "dir1/sub",
    "dir1",
    "link-in",
    "dir-link-in/a.txt",
    "dir-link-in/sub/b.txt",
    "sparse.bin",
    "pipe",
];

fn random_path(rng: &mut XorShift, w: &World) -> String {
    if rng.below(2) == 0 {
        // a path that works, then 0 to 2 small mutations
        let mut comps: Vec<String> = rng.pick(GOOD).split('/').map(str::to_string).collect();
        for _ in 0..rng.below(3) {
            let at = rng.below(comps.len() + 1);
            match rng.below(4) {
                0 => comps.insert(at, rng.pick(NAMES).to_string()),
                1 if !comps.is_empty() => {
                    let i = rng.below(comps.len());
                    comps[i] = rng.pick(NAMES).to_string();
                }
                2 if !comps.is_empty() => {
                    let i = rng.below(comps.len());
                    comps[i].push_str(rng.pick(&[".", "..", "x", "\u{301}", "/"]));
                }
                _ => {}
            }
        }
        let sep = *rng.pick(&["/", "/", "/", "//"]);
        return format!("{}{sep}{}", w.sb.root_str(), comps.join("/"));
    }
    let root = w.sb.root_str();
    let prefix = match rng.below(12) {
        0 => "/".to_string(),
        1 => w.sb.base.to_string_lossy().into_owned(),
        2 => format!("//{}", root.trim_start_matches('/')),
        3 => String::new(),
        4 => "/etc".to_string(),
        5 => "/proc/self".to_string(),
        _ => root,
    };
    let mut path = prefix;
    for _ in 0..rng.below(6) {
        path.push_str(rng.pick(&["/", "/", "/", "//", "/./"]));
        path.push_str(rng.pick(NAMES));
    }
    if rng.below(20) == 0 {
        path.push_str(&"a".repeat(rng.below(5000)));
    }
    if rng.below(10) == 0 {
        path.push('/');
    }
    path
}

fn random_roots(rng: &mut XorShift, w: &World) -> Vec<String> {
    let root = w.sb.root_str();
    match rng.below(14) {
        0 => vec![],
        1 => vec!["/".to_string()],
        2 => vec![w.sb.base.to_string_lossy().into_owned()],
        3 => vec![format!("{root}/dir1")],
        4 => vec![root.clone(), "/".to_string()],
        5 => vec![format!("{root}/dir-out")],
        6 => vec![format!("{root}/dir-link-in")],
        _ => vec![root],
    }
}

fn fold(path: &str) -> PathBuf {
    let mut out = PathBuf::from("/");
    for c in path.split('/') {
        if !c.is_empty() && c != "." {
            out.push(c);
        }
    }
    out
}

struct Stats {
    reads: u32,
    read_ok: u32,
    refused: u32,
    stats_ok: u32,
    lists_ok: u32,
    bytes: u64,
}

fn check_read(w: &World, req_path: &str, offset: u64, resp: &FsReadResponse, stats: &mut Stats) {
    assert_no_canary_read(resp);
    stats.reads += 1;
    if resp.error != 0 {
        stats.refused += 1;
        assert!(resp.data.is_empty(), "no data with an error: {req_path:?}");
        assert!(resp.detail.starts_with("reason="), "{:?}", resp.detail);
        return;
    }
    stats.read_ok += 1;
    stats.bytes += resp.data.len() as u64;
    // the oracle: the file the path really names, found independently of the engine
    let real = std::fs::canonicalize(fold(req_path)).unwrap_or_else(|e| {
        panic!("a read of {req_path:?} worked but the path does not resolve: {e}")
    });
    let canon_root = std::fs::canonicalize(&w.sb.root).unwrap();
    assert!(
        real.starts_with(&canon_root),
        "{req_path:?} resolved to {real:?}, outside the root, and was read"
    );
    let parts: Vec<Vec<u8>> = real
        .components()
        .skip(1)
        .map(|c| c.as_os_str().as_encoded_bytes().to_vec())
        .collect();
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    assert!(
        !deny::denied(&refs, &[]),
        "{real:?} is on the deny-list and was read"
    );
    let meta = std::fs::metadata(&real).unwrap();
    assert!(meta.is_file(), "{real:?} is not a regular file");
    assert_eq!(resp.offset, offset);
    if real.ends_with("sparse.bin") {
        assert_eq!(resp.total_size, w.sparse_len);
    } else {
        assert_eq!(resp.total_size, meta.len());
    }
    // the bytes are the file's bytes at that offset
    let mut expected = vec![0u8; resp.data.len()];
    let file = std::fs::File::open(&real).unwrap();
    file.read_exact_at(&mut expected, offset)
        .unwrap_or_else(|e| panic!("{real:?} offset {offset} len {}: {e}", resp.data.len()));
    assert_eq!(
        resp.data, expected,
        "{req_path:?}: the answer is not the file's content"
    );
    assert_eq!(
        resp.next_offset,
        offset.saturating_add(resp.data.len() as u64)
    );
    assert_eq!(resp.sha256.len(), 64);
}

fn run(mode: ResolveMode, seed: u64, n: u32) -> Stats {
    let w = world();
    let policy = w.sb.policy(mode);
    let mut rng = XorShift(seed);
    let mut stats = Stats {
        reads: 0,
        read_ok: 0,
        refused: 0,
        stats_ok: 0,
        lists_ok: 0,
        bytes: 0,
    };
    let mut cursor = String::new();
    while stats.reads < n {
        let path = random_path(&mut rng, &w);
        let roots = random_roots(&mut rng, &w);
        match rng.below(10) {
            0 => {
                let r = fs::stat(
                    &policy,
                    &SystemEnv,
                    &FsStatRequest {
                        path: path.clone(),
                        roots,
                    },
                );
                let text = format!("{r:?}");
                assert!(!text.contains("CANARY-"));
                if r.error == 0 {
                    stats.stats_ok += 1;
                    let entry = r.entry.expect("an entry with success");
                    let canon_root = std::fs::canonicalize(&w.sb.root).unwrap();
                    let folded = fold(&path);
                    // the root itself, or an entry whose PARENT (really) lies inside the root
                    let is_root = std::fs::canonicalize(&folded).is_ok_and(|p| p == canon_root);
                    let parent = folded.parent().map(std::fs::canonicalize);
                    assert!(
                        is_root
                            || parent.is_some_and(|p| p.is_ok_and(|p| p.starts_with(&canon_root))),
                        "{path:?}"
                    );
                    assert!(!entry.name.contains('/'));
                }
            }
            1 => {
                let limit = *rng.pick(&[0u32, 1, 2, 5, 1000, u32::MAX]);
                let r = fs::list(
                    &policy,
                    &SystemEnv,
                    &FsListRequest {
                        path: path.clone(),
                        cursor: cursor.clone(),
                        limit,
                        roots,
                    },
                );
                let text = format!("{r:?}");
                assert!(
                    !text.contains("CANARY-") && !text.contains("canary.txt"),
                    "{text}"
                );
                if r.error == 0 {
                    stats.lists_ok += 1;
                    let real = std::fs::canonicalize(fold(&path)).unwrap();
                    assert!(
                        real.starts_with(std::fs::canonicalize(&w.sb.root).unwrap()),
                        "{path:?} listed as {real:?}"
                    );
                    cursor = if rng.below(3) == 0 {
                        r.next_cursor.clone()
                    } else {
                        String::new()
                    };
                    // every listed name is a real entry of that directory
                    for e in &r.entries {
                        assert!(
                            real.join(&e.name).symlink_metadata().is_ok(),
                            "{} listed but absent",
                            e.name
                        );
                        assert!(!e.name.contains('/'));
                    }
                }
            }
            _ => {
                let offset = if rng.below(4) == 0 {
                    rng.next() % 100_000
                } else {
                    *rng.pick(OFFSETS)
                };
                let length = if rng.below(6) == 0 {
                    (rng.next() % 300_000) as u32
                } else {
                    *rng.pick(LENGTHS)
                };
                let allow_binary = rng.below(2) == 0;
                // a FIFO or a device must never block the fuzz: the engine opens non-blocking
                let resp = read_with(
                    &policy,
                    &SystemEnv,
                    &roots,
                    &path,
                    offset,
                    length,
                    allow_binary,
                );
                check_read(&w, &path, offset, &resp, &mut stats);
            }
        }
    }
    stats
}

#[test]
fn twenty_thousand_random_requests_never_leave_the_roots_and_every_success_matches_the_oracle() {
    let started = std::time::Instant::now();
    let stats = within(300, || {
        run(ResolveMode::Auto, 0x9E37_79B9_7F4A_7C15, 20_000)
    });
    eprintln!(
        "fuzz auto: {} reads ({} ok, {} refused, {} bytes), {} stats ok, {} lists ok, in {:?}",
        stats.reads,
        stats.read_ok,
        stats.refused,
        stats.bytes,
        stats.stats_ok,
        stats.lists_ok,
        started.elapsed()
    );
    // the corpus reaches every class or it proves nothing
    assert!(stats.read_ok > 1500, "{} successful reads", stats.read_ok);
    assert!(stats.refused > 3000, "{} refusals", stats.refused);
    assert!(
        stats.stats_ok > 50 && stats.lists_ok > 50,
        "{} stats, {} lists",
        stats.stats_ok,
        stats.lists_ok
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(300));
}

#[test]
fn the_same_fuzz_with_the_component_walk_fallback() {
    let stats = within(300, || run(ResolveMode::Walk, 0xD1B5_4A32_D192_ED03, 6_000));
    eprintln!(
        "fuzz walk: {} reads ({} ok, {} refused)",
        stats.reads, stats.read_ok, stats.refused
    );
    assert!(stats.read_ok > 300 && stats.refused > 500);
}

#[test]
fn a_third_seed_of_the_fuzz() {
    let stats = within(300, || run(ResolveMode::Auto, 0x2545_F491_4F6C_DD1D, 6_000));
    assert!(stats.read_ok > 500);
}
