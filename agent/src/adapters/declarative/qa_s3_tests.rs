//! VEZHA-208 S3 QA (independent review): tests for what the review found, and the adversarial runs that
//! found nothing and are kept as regression pins (seeded; `QA_S3_CASES` raises every generator). No key is
//! in this file: every test makes its own with `rand` at test time.

use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::catalog;
use super::definition::Definition;
use super::discovery::{docker, procfs, suggest};
use super::pack::format::*;
use super::pack::policy::check_definition;
use super::pack::store::{PackStore, ACTIVE_FILE, STATE_FILE};
use super::pack_tests::{keys_for, new_key, pack_of};
use super::sources::probe::{resolve, MAX_LOOKUPS_IN_FLIGHT};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

fn cases(default: usize) -> usize {
    std::env::var("QA_S3_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

// ── F-3: the engine reader's chunk sizes ─────────────────────────────────────────────────────────

#[test]
fn a_hostile_chunk_size_never_panics_the_engine_reader() {
    // the second chunk claims 16 hex digits: `out.len() + size` wrapped (release) and `size + 2` wrapped to 1,
    // then `raw[..size]` was out of range; in a debug build the addition panicked
    for size in [
        "ffffffffffffffff",
        "fffffffffffffffe",
        "fffffffffffffffd",
        "7fffffffffffffff",
        "8000000000000000",
        "100000",
        "fffff",
    ] {
        let mut body = b"1\r\nx\r\n".to_vec();
        body.extend_from_slice(size.as_bytes());
        body.extend_from_slice(b"\r\nabc\r\n0\r\n\r\n");
        let r = std::panic::catch_unwind(|| docker::dechunk(&body));
        assert!(r.is_ok(), "panicked on chunk size {size}");
        assert!(r.unwrap().is_none(), "accepted chunk size {size}");
    }
    // exactly the cap is fine, one over is not
    let cap = docker::MAX_BODY_BYTES;
    let mut ok = format!("{cap:x}\r\n").into_bytes();
    ok.extend(std::iter::repeat_n(b'a', cap));
    ok.extend_from_slice(b"\r\n0\r\n\r\n");
    assert_eq!(docker::dechunk(&ok).map(|b| b.len()), Some(cap));
    let mut over = b"1\r\nx\r\n".to_vec();
    over.extend_from_slice(format!("{cap:x}\r\n").as_bytes());
    over.extend(std::iter::repeat_n(b'a', cap));
    over.extend_from_slice(b"\r\n0\r\n\r\n");
    assert!(docker::dechunk(&over).is_none());
}

#[test]
fn the_engine_readers_survive_random_bytes_and_chunk_shapes() {
    let mut rng = Rng(0x0dec_4a11);
    let pieces: [&[u8]; 12] = [
        b"0",
        b"1",
        b"ffffffffffffffff",
        b"7ff",
        b"\r\n",
        b"\r\n\r\n",
        b"abc",
        b";ext=1",
        b" ",
        b"-1",
        b"HTTP/1.1 200 OK",
        b"Transfer-Encoding: chunked",
    ];
    for _ in 0..cases(30_000) {
        let n = rng.below(14);
        let mut raw = Vec::new();
        for _ in 0..n {
            if rng.below(5) == 0 {
                raw.push(rng.next() as u8);
            } else {
                raw.extend_from_slice(pieces[rng.below(pieces.len())]);
            }
        }
        let r = std::panic::catch_unwind(|| {
            let _ = docker::dechunk(&raw);
            let _ = docker::response_body(&raw);
            let _ = docker::parse_containers(&raw);
        });
        assert!(r.is_ok(), "panicked on {raw:?}");
    }
}

#[test]
fn the_published_ports_and_the_containers_of_one_answer_are_bounded() {
    // (plants D6 and D7 of the review: the two bounds had no test that a bigger answer is cut)
    let ports: Vec<String> = (1..=100)
        .map(|p| format!("{{\"PublicPort\":{}}}", 1000 + p))
        .collect();
    let body = format!("[{{\"Image\":\"redis\",\"Ports\":[{}]}}]", ports.join(","));
    let hints = docker::parse_containers(body.as_bytes());
    assert_eq!(hints[0].ports.len(), 32);
    assert_eq!(hints[0].ports[0], 1001);
    let many: Vec<String> = (0..docker::MAX_CONTAINERS + 50)
        .map(|i| format!("{{\"Image\":\"img{i}\"}}"))
        .collect();
    let body = format!("[{}]", many.join(","));
    assert_eq!(
        docker::parse_containers(body.as_bytes()).len(),
        docker::MAX_CONTAINERS
    );
}

#[test]
fn a_hostile_engine_answer_is_bounded_json() {
    // 1 MiB of nesting is cut by the JSON reader's own depth limit, not by the stack
    let deep = format!("{}1{}", "[".repeat(200_000), "]".repeat(200_000));
    assert!(docker::parse_containers(deep.as_bytes()).is_empty());
    // a container whose image is control characters and bidi text is reduced to a harmless name
    // (JSON escapes: the ESC character and a right-to-left override)
    let body = "[{\"Image\":\"reg/\\u001b[31mRED\\u202e:1\",\"Ports\":[{\"PublicPort\":80},{\"PublicPort\":99999},{\"PublicPort\":-1}]}]";
    let hints = docker::parse_containers(body.as_bytes());
    assert_eq!(hints.len(), 1);
    assert!(
        !hints[0].image.chars().any(char::is_control),
        "{:?}",
        hints[0]
    );
    assert_eq!(hints[0].ports, vec![80]);
}

// ── F-4: suggestions.toml is valid TOML whatever a definition's default path holds ──────────────────

#[test]
fn suggestions_toml_escapes_what_a_definition_puts_in_the_target() {
    for path in [
        "/m\"x",
        "/m\\x",
        "/m'x",
        "/a\"b\\c'd",
        "/\u{202e}x",
        "/é\"é",
    ] {
        let s = suggest::Suggestion {
            definition: "redis".into(),
            target: Some(format!("http://127.0.0.1:9121{path}")),
            confidence: 80,
            evidence: vec!["exporter_port"],
            needs_exporter: false,
        };
        let text = suggest::render(&[s.clone()]);
        let table: toml::Table = text
            .parse()
            .unwrap_or_else(|e| panic!("not TOML for {path:?}: {e}\n{text}"));
        let got = table["suggestion"][0]["target"].as_str().unwrap();
        assert_eq!(Some(got), s.target.as_deref());
        // nothing became a key or a table of its own, and every extra line is a comment
        assert_eq!(table.len(), 1, "{text}");
        assert_eq!(
            table["suggestion"][0].as_table().unwrap().len(),
            5,
            "{text}"
        );
        for line in text.lines().filter(|l| l.starts_with('#')) {
            assert!(!line.contains('\n'));
        }
    }
    // a control character cannot end a comment line and start a key
    let s = suggest::Suggestion {
        definition: "redis".into(),
        target: Some("http://h:1/a\nenabled = true".into()),
        confidence: 80,
        evidence: vec!["port"],
        needs_exporter: false,
    };
    let text = suggest::render(&[s]);
    let table: toml::Table = text.parse().unwrap();
    assert!(!table.contains_key("enabled"), "{text}");
    assert!(
        !text.lines().any(|l| l.trim_start().starts_with("enabled")),
        "{text}"
    );
}

// ── F-7: the descriptor bounds of the owner walk ─────────────────────────────────────────────────

#[cfg(unix)]
fn proc_with_fds(root: &Path, pid: &str, links: usize, inode_base: u64) {
    let dir = root.join(pid).join("fd");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(root.join(pid).join("comm"), "svc\n").unwrap();
    for i in 0..links {
        std::os::unix::fs::symlink(
            format!("socket:[{}]", inode_base + i as u64),
            dir.join(i.to_string()),
        )
        .unwrap();
    }
}

#[cfg(unix)]
fn listener(inode: u64) -> procfs::Listener {
    procfs::Listener {
        addr: std::net::IpAddr::from([127, 0, 0, 1]),
        port: 80,
        inode,
        process: None,
    }
}

#[cfg(unix)]
#[test]
fn the_walk_looks_at_no_more_than_4096_descriptors_of_one_process() {
    // pins the bound the author left unpinned (plant P85): the number of descriptor entries LOOKED AT is
    // counted, so the order `read_dir` happens to return does not matter
    let dir = tempfile::tempdir().unwrap();
    proc_with_fds(dir.path(), "100", procfs::MAX_FDS_PER_PID + 50, 1_000_000);
    let mut listeners = vec![listener(999_999_999)]; // never matches: the walk reads all it may
    let looked = procfs::attach_owners(
        dir.path(),
        &mut listeners,
        Instant::now() + Duration::from_secs(60),
    );
    assert_eq!(looked, procfs::MAX_FDS_PER_PID);
    assert!(listeners[0].process.is_none());
}

#[cfg(unix)]
#[test]
fn the_walk_stops_at_its_total_bound_and_at_a_deadline_in_the_past() {
    let dir = tempfile::tempdir().unwrap();
    // 26 processes of 4097 links: more than MAX_FDS_TOTAL (100 000) in all
    for pid in 0..26 {
        proc_with_fds(
            dir.path(),
            &(200 + pid).to_string(),
            procfs::MAX_FDS_PER_PID + 1,
            10_000_000 + pid as u64 * 10_000,
        );
    }
    let mut listeners = vec![listener(999_999_999)];
    let looked = procfs::attach_owners(
        dir.path(),
        &mut listeners,
        Instant::now() + Duration::from_secs(120),
    );
    assert!(
        (procfs::MAX_FDS_TOTAL..procfs::MAX_FDS_TOTAL + procfs::MAX_FDS_PER_PID).contains(&looked),
        "{looked}"
    );
    // a deadline that has passed looks at nothing
    let looked = procfs::attach_owners(dir.path(), &mut listeners, Instant::now());
    assert_eq!(looked, 0);
}

#[cfg(unix)]
#[test]
fn a_process_name_with_controls_and_bidi_is_cut_and_never_reaches_a_point_or_a_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("net")).unwrap();
    proc_with_fds(dir.path(), "300", 1, 42);
    std::fs::write(
        dir.path().join("300").join("comm"),
        "re\u{1b}[31mdis\n\u{202e}\"x\\\n",
    )
    .unwrap();
    let mut l = vec![listener(42)];
    procfs::attach_owners(dir.path(), &mut l, Instant::now() + Duration::from_secs(5));
    let name = l[0].process.clone().unwrap();
    assert!(!name.chars().any(char::is_control), "{name:?}");
    assert!(name.chars().count() <= 16);
}

// ── F-9: a lookup waits for a slot ───────────────────────────────────────────────────────────────

#[test]
fn a_lookup_waits_for_a_free_slot_instead_of_reading_as_unresolvable() {
    use std::net::ToSocketAddrs;
    if ("localhost", 80).to_socket_addrs().is_err() {
        return; // no resolver for the one name that needs none
    }
    // the first four lookups of a probe round are still running when the fifth to the sixteenth start
    let busy = Arc::new(AtomicUsize::new(MAX_LOOKUPS_IN_FLIGHT));
    let freed = Arc::clone(&busy);
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        freed.store(0, Ordering::SeqCst);
    });
    let found = resolve("localhost", 80, Duration::from_secs(10), &busy);
    t.join().unwrap();
    assert!(
        found.is_some_and(|a| !a.is_empty()),
        "a name that resolves was reported as not resolving because four lookups were in flight"
    );
    // a stuck resolver still ends the wait at the lookup's own deadline
    let stuck = Arc::new(AtomicUsize::new(MAX_LOOKUPS_IN_FLIGHT));
    let started = Instant::now();
    assert!(resolve("some.name.invalid", 80, Duration::from_millis(300), &stuck).is_none());
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(stuck.load(Ordering::SeqCst), MAX_LOOKUPS_IN_FLIGHT);
}

// ── F-8: a check that does not read the body does not fail on its length ─────────────────────────────

#[test]
fn a_status_only_request_is_not_refused_for_the_length_of_a_page_it_never_reads() {
    use super::net::{get, Request};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut s, _)) = listener.accept() else {
                return;
            };
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\nConnection: close\r\n\r\n");
            let _ = s.write_all(&[b'x'; 64]);
        }
    });
    let url = reqwest::Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
    let mut req = Request {
        url: &url,
        auth: None,
        timeout: Duration::from_secs(5),
        max_bytes: 1024,
        insecure: false,
        want_cert: false,
        read_body: false,
        accept: "*/*",
    };
    let r = get(&req).expect("a request that reads no body is not too large");
    assert_eq!(r.status, 200);
    // a request that DOES read the body still refuses it
    req.read_body = true;
    assert!(get(&req).is_err());
    let _ = server.join();
}

// ── the definition reader behind a pack: mutated definitions, deep nesting, log injection ───────────

fn mutate(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut m = base.to_vec();
    for _ in 0..1 + rng.below(6) {
        if m.is_empty() {
            break;
        }
        match rng.below(8) {
            0 => {
                let i = rng.below(m.len());
                m[i] ^= 1 << rng.below(8);
            }
            1 => {
                let i = rng.below(m.len());
                m[i] = rng.next() as u8;
            }
            2 => {
                let i = rng.below(m.len());
                m.remove(i);
            }
            3 => {
                let i = rng.below(m.len() + 1);
                m.insert(i, rng.next() as u8);
            }
            4 => {
                let i = rng.below(m.len());
                let j = rng.below(m.len());
                m.swap(i, j);
            }
            5 => {
                let i = rng.below(m.len());
                let l = rng.below(48).min(m.len() - i);
                let chunk = m[i..i + l].to_vec();
                let at = rng.below(m.len() + 1);
                for (o, b) in chunk.into_iter().enumerate() {
                    m.insert(at + o, b);
                }
            }
            6 => {
                let i = rng.below(m.len());
                let l = rng.below(48).min(m.len() - i);
                m.drain(i..i + l);
            }
            _ => {
                const TOK: [&str; 10] = [
                    "\"", "\\", "\n", "[", "]", "{", "=", "\u{1b}", "\u{202e}", "\"\"\"",
                ];
                let at = rng.below(m.len() + 1);
                for (o, b) in TOK[rng.below(TOK.len())].bytes().enumerate() {
                    m.insert(at + o, b);
                }
            }
        }
    }
    m
}

#[test]
fn mutated_catalog_definitions_never_panic_hang_or_leak_a_control_character_in_an_error() {
    let n = cases(20_000);
    let handle = std::thread::Builder::new()
        // the loader runs on a 2 MiB tokio worker, and this is a DEBUG build (frames several times larger than
        // the release agent's: at 1 MiB the parser's own recursion limit of 128 overflows a debug stack)
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            let mut rng = Rng(0x5eed_0208);
            let mut accepted = 0usize;
            let mut worst = Duration::ZERO;
            for case in 0..n {
                let (_, base) = catalog::BUILTIN[rng.below(catalog::BUILTIN.len())];
                let mut text = mutate(&mut rng, base.as_bytes());
                // some cases nest to depth in a value
                if case % 499 == 0 {
                    let depth = 100 + rng.below(60_000);
                    let nest = match rng.below(3) {
                        0 => format!("x = {}1{}\n", "[".repeat(depth), "]".repeat(depth)),
                        1 => format!("x = {}1{}\n", "{a=".repeat(depth), "}".repeat(depth)),
                        _ => format!("[{}a]\n", "a.".repeat(depth)),
                    };
                    let at = rng.below(text.len() + 1);
                    for (o, b) in nest.bytes().enumerate() {
                        text.insert(at + o, b);
                    }
                    text.truncate(70_000);
                }
                let text = String::from_utf8_lossy(&text).to_string();
                let started = Instant::now();
                let r = std::panic::catch_unwind(|| Definition::from_toml(&text));
                worst = worst.max(started.elapsed());
                match r {
                    Err(_) => panic!("panic on case {case}"),
                    Ok(Ok(def)) => {
                        accepted += 1;
                        let entry = format!("{}.toml", def.id);
                        let _ = check_definition(&entry, &def, 1);
                    }
                    Ok(Err(e)) => {
                        let why = e.to_string();
                        assert!(
                            !why.chars().any(char::is_control),
                            "a control character in an error: {why:?}"
                        );
                    }
                }
            }
            (accepted, worst)
        })
        .unwrap();
    let (accepted, worst) = handle.join().expect("the fuzz thread panicked");
    assert!(
        worst < Duration::from_secs(10),
        "one definition took {worst:?}"
    );
    // the unmutated texts are accepted: the generator is not rejecting everything for another reason
    assert!(accepted > 0 || n < 200);
}

// ── the store: modes, a pipe in the place of the pack, and what the rollback rule does NOT cover ────

#[cfg(unix)]
#[test]
fn the_pack_files_are_private_and_the_state_file_too() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let store = PackStore::new(dir.path().join("packs"));
    store.install(&pack_of(&sk, 1, &["a"]), &keys).unwrap();
    for name in [ACTIVE_FILE, STATE_FILE] {
        let mode = std::fs::metadata(dir.path().join("packs").join(name))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "{name}");
    }
}

#[cfg(unix)]
#[test]
fn a_pipe_in_the_place_of_the_pack_or_the_state_does_not_block_the_loader() {
    use std::ffi::CString;
    let dir = tempfile::tempdir().unwrap();
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let packs = dir.path().join("packs");
    std::fs::create_dir_all(&packs).unwrap();
    for name in [ACTIVE_FILE, STATE_FILE] {
        let path = CString::new(packs.join(name).to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    }
    let store = PackStore::new(packs);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let r1 = store.load_active(&keys);
        let r2 = store.install(&pack_of(&sk, 1, &["a"]), &keys);
        let _ = tx.send((r1.is_err(), r2.is_err()));
    });
    let (load_failed, install_failed) = rx
        .recv_timeout(Duration::from_secs(20))
        .expect("the loader blocked on a pipe");
    assert!(load_failed && install_failed);
}

#[cfg(unix)]
#[test]
fn a_pipe_or_a_link_as_the_pack_is_refused_as_not_a_regular_file() {
    use std::ffi::CString;
    let dir = tempfile::tempdir().unwrap();
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let packs = dir.path().join("packs");
    std::fs::create_dir_all(&packs).unwrap();
    let active = packs.join(ACTIVE_FILE);
    let path = CString::new(active.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let store = PackStore::new(packs.clone());
    let err = store
        .load_active(&keys)
        .err()
        .expect("a pipe is not a pack");
    assert_eq!(err, PackError::Io("the file is not a regular file"));
    std::fs::remove_file(&active).unwrap();
    // a link, even to a valid pack, is not followed (the swap of a file for a link is the attack)
    let real = dir.path().join("real.vpack");
    std::fs::write(&real, pack_of(&sk, 1, &["a"])).unwrap();
    std::os::unix::fs::symlink(&real, &active).unwrap();
    let err = store
        .load_active(&keys)
        .err()
        .expect("a link is not a pack");
    assert_eq!(err, PackError::Io("the file is not a regular file"));
}

#[test]
fn a_reinstall_repairs_an_active_pack_that_changed_in_one_byte_and_a_big_state_file_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let packs = dir.path().join("packs");
    let store = PackStore::new(packs.clone());
    let pack = pack_of(&sk, 1, &["a"]);
    store.install(&pack, &keys).unwrap();
    // bit rot: same length, one byte different. "The same pack is already there" must compare the bytes.
    let mut rotten = pack.clone();
    let last = rotten.len() - 1;
    rotten[last] ^= 1;
    std::fs::write(packs.join(ACTIVE_FILE), &rotten).unwrap();
    assert!(
        store.load_active(&keys).is_err(),
        "a changed pack is not loaded"
    );
    let again = store.install(&pack, &keys).unwrap();
    assert!(!again.unchanged, "the damaged file was taken for the pack");
    assert_eq!(std::fs::read(packs.join(ACTIVE_FILE)).unwrap(), pack);
    assert!(store.load_active(&keys).unwrap().is_some());
    // a state file over 4 KiB is refused even when what is in it is valid
    let state = std::fs::read_to_string(packs.join(STATE_FILE)).unwrap();
    std::fs::write(
        packs.join(STATE_FILE),
        format!("{state}# {}\n", "a".repeat(5000)),
    )
    .unwrap();
    assert_eq!(store.load_active(&keys).err(), Some(PackError::State));
    assert_eq!(store.install(&pack, &keys).err(), Some(PackError::State));
}

/// THE TRUST BOUNDARY, as a test: the rollback counter lives in the data directory, next to the pack. Whoever
/// can write there (root, or the agent's own user) can delete `state.toml` and put back an OLDER pack that is
/// still validly signed. This pins what is so, so that a change to it is a decision (the TESTING.md review
/// recommends a version floor compiled into the build).
#[test]
fn a_state_file_deleted_by_a_local_writer_lets_an_older_signed_pack_back_in() {
    let dir = tempfile::tempdir().unwrap();
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let store = PackStore::new(dir.path().join("packs"));
    let old = pack_of(&sk, 1, &["a"]);
    store.install(&pack_of(&sk, 5, &["a"]), &keys).unwrap();
    assert!(
        store.install(&old, &keys).is_err(),
        "the counter refuses it"
    );
    std::fs::remove_file(dir.path().join("packs").join(STATE_FILE)).unwrap();
    let again = store
        .install(&old, &keys)
        .expect("without the counter it is accepted");
    assert_eq!(again.pack_version, 1);
}

/// Two installs at once (two loads of two streams): the pack and the state are replaced by renames of a
/// temporary file of ONE fixed name, so the writers can rename each other's half-written file. Whatever
/// happens, the loader must FAIL CLOSED or load one of the two packs whole, never anything else.
#[test]
fn concurrent_installs_never_yield_a_pack_that_was_not_signed_whole() {
    let dir = tempfile::tempdir().unwrap();
    let sk = new_key();
    let keys = keys_for(&[("k1", &sk)]);
    let a = pack_of(&sk, 1, &["a", "b", "c"]);
    let b = pack_of(&sk, 2, &["a", "b", "c", "d"]);
    let root = Arc::new(dir.path().join("packs"));
    let mut handles = Vec::new();
    for pack in [a, b] {
        let root = Arc::clone(&root);
        let keys = keys.clone();
        handles.push(std::thread::spawn(move || {
            let store = PackStore::new((*root).clone());
            for _ in 0..40 {
                let _ = store.install(&pack, &keys);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let store = PackStore::new((*root).clone());
    match store.load_active(&keys) {
        Ok(Some(p)) => assert!(p.pack_version == 1 || p.pack_version == 2),
        Ok(None) => {}
        Err(_) => {} // failed closed: nothing loaded
    }
}

// ── F-2 with exotic documents ────────────────────────────────────────────────────────────────────

#[test]
fn the_agent_toml_rewrite_carries_exotic_tables_through_unchanged() {
    use crate::config::AgentConfig;
    let docs: [(&str, String); 7] = [
        (
            "comments and CRLF",
            "# the operator's note\r\nserver_id = \"old\"\r\n\r\n[collectors.a]\r\n# why\r\ndefinition = \"redis\"\r\nenabled = false\r\ntarget = \"http://127.0.0.1:9121\"\r\n".into(),
        ),
        (
            "unicode and quoted keys",
            "[collectors.\"ключ\"]\ndefinition = \"redis\"\n[collectors.\"a.b\"]\ndefinition = \"nginx\"\n\"ключ верхнего уровня\" = \"значение\"\n".into(),
        ),
        (
            "arrays of tables and inline tables",
            "[[probe.targets]]\nname = \"a\"\naddress = \"127.0.0.1:1\"\n[[probe.targets]]\nname = \"b\"\naddress = \"127.0.0.1:2\"\n[collectors.x]\nauth = { kind = \"bearer\", token_file = \"/etc/t\" }\nlabels = { a = { b = [1, 2, { c = 3 }] } }\n".into(),
        ),
        (
            "dates, floats, integers",
            "d1 = 1979-05-27T07:32:00Z\nd2 = 1979-05-27\nd3 = 07:32:00\nf1 = inf\nf2 = -0.0\nf3 = 6.02e23\ni1 = 0xdead_beef\ni2 = 9223372036854775807\ni3 = -9223372036854775808\n".into(),
        ),
        (
            "strings",
            "s1 = '''\nraw \\ text\n'''\ns2 = \"\"\"\nline one \\\n  continued\"\"\"\ns3 = 'literal \"quotes\"'\ns4 = \"\\u00e9\\t\\\"\"\n".into(),
        ),
        (
            "mixed arrays and empty things",
            "a = [1, \"two\", 3.0, [4], { five = 5 }]\nb = []\n[empty]\n[collectors]\n".into(),
        ),
        (
            "a large table",
            {
                let mut s = String::new();
                for i in 0..2500 {
                    s.push_str(&format!("[collectors.c{i}]\ndefinition = \"redis\"\nenabled = false\ntarget = \"http://127.0.0.1:{}\"\n", 1000 + i % 60000));
                }
                s
            },
        ),
    ];
    for (name, doc) in docs {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        std::fs::write(&path, &doc).unwrap();
        assert!(
            doc.len() < 1024 * 1024,
            "{name} is over the bound of the test"
        );
        let before: toml::Table = doc.parse().unwrap();
        let cfg = AgentConfig::new_for_join("https://new.example");
        cfg.save_to(&path)
            .unwrap_or_else(|e| panic!("{name}: the rewrite failed: {e}"));
        let after: toml::Table = std::fs::read_to_string(&path).unwrap().parse().unwrap();
        for (k, v) in &before {
            if k == "server_id" {
                continue;
            }
            // compared as text: NaN is not equal to itself, and the text of a value is its meaning
            assert_eq!(
                after.get(k).map(ToString::to_string),
                Some(v.to_string()),
                "{name}: the key {k} changed"
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600,
                "{name}"
            );
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "{name}");
    }
}

#[cfg(unix)]
#[test]
fn an_agent_toml_with_a_wider_mode_is_private_after_the_rewrite() {
    use crate::config::AgentConfig;
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.toml");
    std::fs::write(&path, "[collectors.a]\ndefinition = \"redis\"\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    AgentConfig::new_for_join("https://new.example")
        .save_to(&path)
        .unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

// ── the key list: small-order keys, as bytes ─────────────────────────────────────────────────────

#[test]
fn small_order_and_non_canonical_public_keys_are_never_trusted() {
    // the identity, the order-2 point, the two order-4 points, and the non-canonical spellings of them
    for hex in [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "0100000000000000000000000000000000000000000000000000000000000080",
    ] {
        assert_eq!(
            PackKeys::parse(&format!("key kw {hex}\n")),
            Err(PackError::BadKeyList),
            "{hex}"
        );
    }
}
