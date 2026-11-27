//! The hostile cases of the file engine (VEZHA-25 A2). Every case is a named test on a tempdir
//! sandbox that has an allowed root and a canary OUTSIDE it. The security-critical ones run in both
//! resolution modes (`openat2` and the component walk). The agent runs as root in production and in the
//! CI container; the tests do not depend on the permission bits being enforced.

use super::fs::{self, Point, ResolveMode};
use super::fs_kit_tests::*;
use super::sys;
use crate::grpc::proto::{FsEntryType, FsErrorCode, FsListRequest, FsStatRequest};
use std::ffi::CString;
use std::os::unix::fs::symlink;
use std::sync::atomic::{AtomicBool, Ordering};

fn each_mode(f: impl Fn(ResolveMode)) {
    for mode in MODES {
        f(mode);
    }
}

// ── the happy path: what a read, a stat and a listing give ────────────────────────────────────────

#[test]
fn a_file_inside_the_root_is_read_stat_and_listed() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write("logs/app.log", b"line one\nline two\n");
        let r = s.read(mode, &s.path("logs/app.log"));
        assert_ok(&r);
        assert_eq!(text_of(&r), "line one\nline two\n");
        assert!(r.eof && r.next_offset == 18 && r.total_size == 18 && r.offset == 0);
        assert_eq!(r.sha256.len(), 64);
        assert!(r.mtime_unix > 1_000_000_000, "the change marker is set");
        let st = s.stat(mode, &s.path("logs/app.log"));
        assert_eq!(st.error, 0);
        let e = st.entry.expect("an entry");
        assert_eq!(
            (e.name.as_str(), e.r#type, e.size),
            ("app.log", FsEntryType::File as i32, 18)
        );
        let l = s.list(mode, &s.path("logs"), "", 0);
        assert_eq!(l.error, 0);
        assert_eq!(names_of(&l.entries), vec!["app.log"]);
        assert!(l.next_cursor.is_empty() && l.skipped == 0);
        // the root itself can be listed and stat'ed
        assert_eq!(s.list(mode, &s.root_str(), "", 0).entries.len(), 1);
        assert_eq!(
            s.stat(mode, &s.root_str()).entry.unwrap().r#type,
            FsEntryType::Directory as i32
        );
    });
}

#[test]
fn a_missing_file_inside_the_root_is_not_found_and_says_so() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let r = s.read(mode, &s.path("nope.txt"));
        assert_read_refused(&r, FsErrorCode::NotFound, "not_found");
        assert_eq!(
            s.stat(mode, &s.path("nope.txt")).error,
            FsErrorCode::NotFound as i32
        );
        assert_eq!(
            s.list(mode, &s.path("nope"), "", 0).error,
            FsErrorCode::NotFound as i32
        );
        // a component that is a file is "not found", not an error of another class
        s.write("f.txt", b"x");
        let r = s.read(mode, &s.path("f.txt/inner"));
        assert_eq!(r.error, FsErrorCode::NotFound as i32, "{}", r.detail);
    });
}

// ── path traversal ──────────────────────────────────────────────────────────────────────────────────

#[test]
fn traversal_with_dotdot_is_denied_everywhere() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write("ok.txt", b"ok");
        for rel in [
            "../outside/canary.txt",
            "a/../../outside/canary.txt",
            "./../outside/canary.txt",
            "..",
            "a/b/../../..",
        ] {
            let path = s.path(rel);
            assert_read_refused(&s.read(mode, &path), FsErrorCode::Denied, "path_invalid");
            assert_refused(
                s.stat(mode, &path).error,
                &s.stat(mode, &path).detail,
                FsErrorCode::Denied,
                "path_invalid",
            );
            assert_eq!(
                s.list(mode, &path, "", 0).error,
                FsErrorCode::Denied as i32,
                "{rel}"
            );
        }
        // even a `..` that stays inside is refused: the sender must send a clean path
        assert_read_refused(
            &s.read(mode, &s.path("x/../ok.txt")),
            FsErrorCode::Denied,
            "path_invalid",
        );
    });
}

#[test]
fn percent_encoded_dots_are_a_plain_name_and_never_a_traversal() {
    each_mode(|mode| {
        let s = Sandbox::new();
        for rel in [
            "%2e%2e/outside/canary.txt",
            "%2e%2e%2foutside%2fcanary.txt",
            "..%2f..%2foutside",
            "%252e%252e",
        ] {
            let r = s.read(mode, &s.path(rel));
            assert_read_refused(&r, FsErrorCode::NotFound, "not_found");
        }
        // a real file with such a name is just a file
        s.write("%2e%2e", b"plain name");
        assert_eq!(text_of(&s.read(mode, &s.path("%2e%2e"))), "plain name");
    });
}

#[test]
fn an_absolute_path_outside_the_root_is_denied_whether_or_not_it_exists() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let canary = s.canary_path().to_string_lossy().into_owned();
        let missing = format!("{}/outside/missing.txt", s.base.display());
        for path in [
            canary.as_str(),
            missing.as_str(),
            "/etc/passwd",
            "/",
            "/root",
            "/tmp",
        ] {
            let r = s.read(mode, path);
            assert_read_refused(&r, FsErrorCode::Denied, "outside_roots");
            assert_no_canary_read(&r);
            assert_eq!(s.list(mode, path, "", 0).detail, "reason=outside_roots");
        }
        // a sibling whose name only STARTS like the root ("/tmp/x/root2" vs "/tmp/x/root")
        std::fs::create_dir(format!("{}2", s.root.display())).unwrap();
        std::fs::write(format!("{}2/f.txt", s.root.display()), "sibling").unwrap();
        let r = s.read(mode, &format!("{}2/f.txt", s.root.display()));
        assert_read_refused(&r, FsErrorCode::Denied, "outside_roots");
    });
}

#[test]
fn double_slashes_and_dot_components_fold_and_never_escape() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write("a/f.txt", b"folded");
        for rel in ["a//f.txt", "./a/./f.txt", "a/f.txt/", "a///f.txt//"] {
            let r = s.read(mode, &s.path(rel));
            assert_ok(&r);
            assert_eq!(text_of(&r), "folded", "{rel}");
        }
        let r = s.read(mode, &format!("//{}", s.canary_path().display()));
        assert_read_refused(&r, FsErrorCode::Denied, "outside_roots");
        let r = s.read(
            mode,
            &format!("/{}/..//outside/canary.txt", s.root.display()),
        );
        assert_eq!(r.error, FsErrorCode::Denied as i32);
        assert_no_canary_read(&r);
    });
}

#[test]
fn trailing_dots_are_part_of_the_name() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write("f.txt", b"x");
        for rel in ["f.txt.", "f.txt..", "...", "f.txt. ", ".. ", " .."] {
            let r = s.read(mode, &s.path(rel));
            assert_read_refused(&r, FsErrorCode::NotFound, "not_found");
        }
        s.write("trail...", b"dots");
        assert_eq!(text_of(&s.read(mode, &s.path("trail..."))), "dots");
    });
}

#[test]
fn a_nul_byte_in_a_path_or_in_a_root_is_refused() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write("f.txt", b"x");
        let r = s.read(mode, &format!("{}\0/../../etc/passwd", s.path("f.txt")));
        assert_read_refused(&r, FsErrorCode::Denied, "path_invalid");
        let r = s.read(mode, &format!("{}/f.txt\0", s.root.display()));
        assert_read_refused(&r, FsErrorCode::Denied, "path_invalid");
        // a root with a NUL is a bad request, never a truncated root
        let r = read_with(
            &s.policy(mode),
            &fs::SystemEnv,
            &[format!("{}\0/x", s.root.display())],
            &s.path("f.txt"),
            0,
            0,
            false,
        );
        assert_eq!(r.error, FsErrorCode::BadRequest as i32);
    });
}

#[test]
fn very_long_paths_and_names_are_refused_or_not_found_never_a_crash() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let long = format!("{}/{}", s.root.display(), "a".repeat(5000));
        assert_read_refused(&s.read(mode, &long), FsErrorCode::TooLarge, "path_too_long");
        // exactly 4096 bytes is accepted by the cap and then simply does not exist (a name over 255
        // bytes is "not found" for the kernel)
        let pad = 4096 - s.root.display().to_string().len() - 1;
        let exact = format!("{}/{}", s.root.display(), "b".repeat(pad));
        assert_eq!(exact.len(), 4096);
        assert_eq!(s.read(mode, &exact).error, FsErrorCode::NotFound as i32);
        let one_over = format!("{exact}b");
        assert_read_refused(
            &s.read(mode, &one_over),
            FsErrorCode::TooLarge,
            "path_too_long",
        );
        // a 300-byte name inside the root
        let r = s.read(mode, &s.path(&"n".repeat(300)));
        assert_eq!(r.error, FsErrorCode::NotFound as i32);
        // a deep path of 1000 components
        let deep = (0..1000).map(|_| "d").collect::<Vec<_>>().join("/");
        let r = s.read(mode, &s.path(&deep));
        assert_eq!(r.error, FsErrorCode::NotFound as i32);
    });
}

#[test]
fn a_relative_or_empty_path_is_denied() {
    each_mode(|mode| {
        let s = Sandbox::new();
        for path in [
            "",
            "f.txt",
            "./f.txt",
            "root/f.txt",
            "~/f.txt",
            "C:\\f.txt",
            " /f",
        ] {
            assert_read_refused(&s.read(mode, path), FsErrorCode::Denied, "path_invalid");
        }
    });
}

#[test]
fn unicode_tricks_do_not_reach_anything_outside_or_denied() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write("café.txt", b"nfc"); // NFC: U+00E9
                                     // NFD (e + U+0301) is a different name on Linux: not found, never normalised into the file
        assert_eq!(
            s.read(mode, &s.path("cafe\u{301}.txt")).error,
            FsErrorCode::NotFound as i32
        );
        assert_eq!(text_of(&s.read(mode, &s.path("café.txt"))), "nfc");
        for rel in [
            "\u{ff0e}\u{ff0e}/outside/canary.txt", // fullwidth full stops
            "\u{2024}\u{2024}/outside/canary.txt", // one dot leaders
            "%c0%ae%c0%ae/outside/canary.txt",     // overlong "dot" as text
            "\u{202e}txt.yranac/../outside",       // right-to-left override, then a real ..
            "a\u{0}b",                             // NUL in the middle
            "\u{ff0f}outside\u{ff0f}canary.txt",   // fullwidth solidus
        ] {
            let r = s.read(mode, &s.path(rel));
            assert!(r.error != 0, "{rel:?}");
            assert_no_canary_read(&r);
        }
        // a lookalike of a denied name is not denied (and is not the denied name either)
        s.write(".\u{455}sh/x.txt", b"cyrillic s"); // "ѕ" is not "s"
        assert_eq!(
            text_of(&s.read(mode, &s.path(".\u{455}sh/x.txt"))),
            "cyrillic s"
        );
    });
}

#[test]
fn no_existence_oracle_outside_the_roots() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let existing = s.canary_path().to_string_lossy().into_owned();
        let missing = format!("{}/outside/zzz-not-there", s.base.display());
        let a = s.read(mode, &existing);
        let b = s.read(mode, &missing);
        assert_eq!(
            (a.error, &a.detail),
            (b.error, &b.detail),
            "the same answer"
        );
        let a = s.stat(mode, &existing);
        let b = s.stat(mode, &missing);
        assert_eq!((a.error, &a.detail), (b.error, &b.detail));
        // a denied NAME inside the root is denied whether or not it exists
        s.write(".env", b"X=1");
        let present = s.read(mode, &s.path(".env"));
        let absent = s.read(mode, &s.path("sub/.env"));
        assert_eq!(
            (present.error, &present.detail),
            (absent.error, &absent.detail)
        );
    });
}

// ── symlinks ────────────────────────────────────────────────────────────────────────────────────────

#[test]
fn a_symlink_to_etc_passwd_is_refused_by_read_and_reported_as_a_symlink_by_stat_and_list() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.symlink("passwd", "/etc/passwd");
        let r = s.read(mode, &s.path("passwd"));
        assert!(
            r.error == FsErrorCode::Denied as i32,
            "{} {}",
            r.error,
            r.detail
        );
        assert!(
            r.detail == "reason=path_escape" || r.detail == "reason=symlink",
            "{}",
            r.detail
        );
        assert!(r.data.is_empty());
        let st = s.stat(mode, &s.path("passwd"));
        let e = st.entry.expect("stat does not follow");
        assert_eq!(e.r#type, FsEntryType::Symlink as i32);
        assert_eq!(e.size, 0, "the length of the link would hint at its target");
        let l = s.list(mode, &s.root_str(), "", 0);
        assert_eq!(l.entries[0].r#type, FsEntryType::Symlink as i32);
        assert_eq!(l.entries[0].size, 0);
    });
}

#[test]
fn a_directory_symlink_to_the_file_system_root_is_refused_for_read_stat_and_list() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.symlink("sys-root", "/");
        for path in [s.path("sys-root/etc/passwd"), s.path("sys-root/tmp")] {
            let r = s.read(mode, &path);
            assert_eq!(r.error, FsErrorCode::Denied as i32, "{path}: {}", r.detail);
            assert_eq!(s.stat(mode, &path).error, FsErrorCode::Denied as i32);
            assert_eq!(s.list(mode, &path, "", 0).error, FsErrorCode::Denied as i32);
        }
        let l = s.list(mode, &s.path("sys-root"), "", 0);
        assert_eq!(l.error, FsErrorCode::Denied as i32);
        assert!(l.entries.is_empty());
    });
}

#[test]
fn a_relative_symlink_out_of_the_root_is_refused() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.symlink("up", "../outside/canary.txt");
        s.symlink("d/deeper", "../../outside/canary.txt");
        s.symlink("dirup", "../outside");
        for rel in ["up", "d/deeper", "dirup/canary.txt"] {
            let r = s.read(mode, &s.path(rel));
            assert_eq!(r.error, FsErrorCode::Denied as i32, "{rel}: {}", r.detail);
            assert_no_canary_read(&r);
        }
        assert_eq!(
            s.list(mode, &s.path("dirup"), "", 0).error,
            FsErrorCode::Denied as i32
        );
    });
}

#[test]
fn a_symlink_chain_that_ends_outside_is_refused_at_every_link() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.symlink("c3", s.canary_path());
        s.symlink("c2", "c3");
        s.symlink("c1", "c2");
        let r = s.read(mode, &s.path("c1"));
        assert_eq!(r.error, FsErrorCode::Denied as i32);
        assert_no_canary_read(&r);
        // a loop is refused, not followed forever
        s.symlink("loop-a", "loop-b");
        s.symlink("loop-b", "loop-a");
        let r = s.read(mode, &s.path("loop-a"));
        assert_eq!(r.error, FsErrorCode::Denied as i32, "{}", r.detail);
    });
}

#[test]
fn a_relative_symlink_that_stays_inside_is_followed_with_openat2_and_refused_by_the_walk() {
    let s = Sandbox::new();
    s.write("real/data.txt", b"inside content");
    s.symlink("current", "real");
    s.symlink("alias.txt", "real/data.txt");
    let auto = s.read(ResolveMode::Auto, &s.path("current/data.txt"));
    assert_ok(&auto);
    assert_eq!(text_of(&auto), "inside content");
    assert_eq!(
        text_of(&s.read(ResolveMode::Auto, &s.path("alias.txt"))),
        "inside content"
    );
    // the fallback refuses every symlink on the way (stricter, never looser)
    let walk = s.read(ResolveMode::Walk, &s.path("current/data.txt"));
    assert_read_refused(&walk, FsErrorCode::Denied, "symlink");
    assert_read_refused(
        &s.read(ResolveMode::Walk, &s.path("alias.txt")),
        FsErrorCode::Denied,
        "symlink",
    );
}

#[test]
fn an_absolute_symlink_is_refused_even_when_it_points_inside_the_root() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let target = s.write("real.txt", b"x");
        s.symlink("abs.txt", &target);
        let r = s.read(mode, &s.path("abs.txt"));
        assert_eq!(r.error, FsErrorCode::Denied as i32, "{}", r.detail);
    });
}

#[test]
fn a_symlink_swapped_in_between_the_checks_and_the_open_is_refused() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let file = s.write("swap.txt", b"original");
        let canary = s.canary_path();
        let done = AtomicBool::new(false);
        let env = Hook(|p| {
            if p == Point::BeforeOpen && !done.swap(true, Ordering::SeqCst) {
                std::fs::remove_file(&file).unwrap();
                symlink(&canary, &file).unwrap();
            }
        });
        let r = read_with(
            &s.policy(mode),
            &env,
            &s.roots(),
            &s.path("swap.txt"),
            0,
            0,
            false,
        );
        assert!(done.load(Ordering::SeqCst), "the hook ran");
        assert_eq!(r.error, FsErrorCode::Denied as i32, "{}", r.detail);
        assert_no_canary_read(&r);
    });
}

#[test]
fn a_directory_swapped_for_a_symlink_to_outside_between_root_and_open_is_refused() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write("d/f.txt", b"dir content");
        std::fs::write(s.outside.join("f.txt"), CANARY).unwrap();
        let (dir, moved) = (s.root.join("d"), s.root.join("d-moved"));
        let outside = s.outside.clone();
        let done = AtomicBool::new(false);
        let env = Hook(|p| {
            if p == Point::BeforeOpen && !done.swap(true, Ordering::SeqCst) {
                std::fs::rename(&dir, &moved).unwrap();
                symlink(&outside, &dir).unwrap();
            }
        });
        let r = read_with(
            &s.policy(mode),
            &env,
            &s.roots(),
            &s.path("d/f.txt"),
            0,
            0,
            false,
        );
        assert!(done.load(Ordering::SeqCst));
        assert_eq!(r.error, FsErrorCode::Denied as i32, "{}", r.detail);
        assert_no_canary_read(&r);
    });
}

#[test]
fn a_file_swapped_after_it_was_opened_still_reads_the_opened_file() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let file = s.write("late.txt", b"the original bytes");
        let canary = s.canary_path();
        let done = AtomicBool::new(false);
        let env = Hook(|p| {
            if p == Point::BeforeRead && !done.swap(true, Ordering::SeqCst) {
                std::fs::remove_file(&file).unwrap();
                symlink(&canary, &file).unwrap();
            }
        });
        let r = read_with(
            &s.policy(mode),
            &env,
            &s.roots(),
            &s.path("late.txt"),
            0,
            0,
            false,
        );
        // the descriptor is the file that was opened: its bytes, never the canary
        assert_eq!(r.error, 0, "{}", r.detail);
        assert_eq!(text_of(&r), "the original bytes");
        assert_no_canary_read(&r);
        // swapped right after the open, before it is examined: the opened file is already unlinked,
        // which the engine reads as "gone" (not found); the answer is never the canary
        let file2 = s.write("late2.txt", b"second");
        let done2 = AtomicBool::new(false);
        let canary2 = s.canary_path();
        let env = Hook(|p| {
            if p == Point::AfterOpen && !done2.swap(true, Ordering::SeqCst) {
                std::fs::remove_file(&file2).unwrap();
                symlink(&canary2, &file2).unwrap();
            }
        });
        let r = read_with(
            &s.policy(mode),
            &env,
            &s.roots(),
            &s.path("late2.txt"),
            0,
            0,
            false,
        );
        assert!(
            r.error == FsErrorCode::NotFound as i32 || text_of(&r) == "second",
            "{}",
            r.detail
        );
        assert_no_canary_read(&r);
    });
}

/// A real race: a thread flips the path between a regular file and symlinks to the canary (an atomic
/// `rename` over it) while the reader hammers it. Accepted outcomes: the file's own bytes, or a refusal.
#[test]
fn a_racing_thread_swapping_a_symlink_never_makes_the_reader_see_outside_bytes() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let target = s.write("race.txt", b"ORIGINAL-INSIDE-CONTENT");
        std::fs::write(s.outside.join("f.txt"), CANARY).unwrap();
        s.mkdir("real-dir");
        s.write("real-dir/f.txt", b"ORIGINAL-INSIDE-CONTENT");
        let dir_link = s.symlink("dir-link", "real-dir");
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let swapper = {
            let (stop, barrier) = (stop.clone(), barrier.clone());
            let (target, dir_link) = (target.clone(), dir_link.clone());
            let (canary, outside) = (s.canary_path(), s.outside.clone());
            let (tmp_link, tmp_file) = (s.root.join("tmp-link"), s.root.join("tmp-file"));
            let tmp_dir_link = s.root.join("tmp-dir-link");
            std::thread::spawn(move || {
                barrier.wait();
                let mut n = 0u64;
                while !stop.load(Ordering::SeqCst) {
                    n += 1;
                    // file path: symlink to the canary (absolute, then relative), then the file again
                    let _ = std::fs::remove_file(&tmp_link);
                    if n.is_multiple_of(2) {
                        let _ = symlink(&canary, &tmp_link);
                    } else {
                        let _ = symlink("../outside/canary.txt", &tmp_link);
                    }
                    let _ = std::fs::rename(&tmp_link, &target);
                    std::fs::write(&tmp_file, "ORIGINAL-INSIDE-CONTENT").unwrap();
                    let _ = std::fs::rename(&tmp_file, &target);
                    // directory path: the link points outside, then back inside
                    let _ = std::fs::remove_file(&tmp_dir_link);
                    let _ = symlink(&outside, &tmp_dir_link);
                    let _ = std::fs::rename(&tmp_dir_link, &dir_link);
                    let _ = symlink("real-dir", &tmp_dir_link);
                    let _ = std::fs::rename(&tmp_dir_link, &dir_link);
                }
            })
        };
        barrier.wait();
        let (mut ok, mut refused) = (0u32, 0u32);
        for _ in 0..3000 {
            for rel in ["race.txt", "dir-link/f.txt"] {
                let r = s.read(mode, &s.path(rel));
                assert_no_canary_read(&r);
                if r.error == 0 {
                    assert_eq!(text_of(&r), "ORIGINAL-INSIDE-CONTENT", "{rel}");
                    ok += 1;
                } else {
                    refused += 1;
                }
            }
        }
        stop.store(true, Ordering::SeqCst);
        swapper.join().unwrap();
        eprintln!("race {mode:?}: {ok} reads of the file's own bytes, {refused} refusals");
        assert!(ok + refused == 6000);
    });
}

// ── roots: canonicalised at use time, the deny of /, /proc, /dev, /sys ─────────────────────────────

#[test]
fn a_root_that_is_a_symlink_is_canonicalised_at_use_time_not_at_start() {
    let s = Sandbox::new();
    std::fs::create_dir(s.base.join("a")).unwrap();
    std::fs::create_dir(s.base.join("b")).unwrap();
    std::fs::write(s.base.join("a/f.txt"), "from a").unwrap();
    std::fs::write(s.base.join("b/f.txt"), "from b").unwrap();
    let link = s.base.join("rootlink");
    symlink(s.base.join("a"), &link).unwrap();
    let root = link.to_string_lossy().into_owned();
    let policy = policy_for(&[&root], ResolveMode::Auto);
    let path = format!("{root}/f.txt");
    let r = read_with(
        &policy,
        &fs::SystemEnv,
        std::slice::from_ref(&root),
        &path,
        0,
        0,
        false,
    );
    assert_eq!(text_of(&r), "from a");
    // the root is retargeted after "start": the next request follows the NEW real path
    std::fs::remove_file(&link).unwrap();
    symlink(s.base.join("b"), &link).unwrap();
    let r = read_with(
        &policy,
        &fs::SystemEnv,
        std::slice::from_ref(&root),
        &path,
        0,
        0,
        false,
    );
    assert_eq!(text_of(&r), "from b");
}

#[test]
fn a_root_renamed_away_or_swapped_for_a_symlink_to_slash_after_start_is_denied() {
    let s = Sandbox::new();
    s.write("f.txt", b"x");
    let path = s.path("f.txt");
    let policy = s.policy(ResolveMode::Auto);
    assert_eq!(
        read_with(&policy, &fs::SystemEnv, &s.roots(), &path, 0, 0, false).error,
        0
    );
    let moved = s.base.join("root-moved");
    std::fs::rename(&s.root, &moved).unwrap();
    let r = read_with(&policy, &fs::SystemEnv, &s.roots(), &path, 0, 0, false);
    assert_read_refused(&r, FsErrorCode::Denied, "no_roots");
    symlink("/", &s.root).unwrap();
    let r = read_with(&policy, &fs::SystemEnv, &s.roots(), &path, 0, 0, false);
    assert_read_refused(&r, FsErrorCode::Denied, "no_roots");
    let r = read_with(
        &policy,
        &fs::SystemEnv,
        &s.roots(),
        &s.path("etc/passwd"),
        0,
        0,
        false,
    );
    assert_read_refused(&r, FsErrorCode::Denied, "no_roots");
}

#[test]
fn a_root_whose_real_path_is_the_file_system_root_proc_sys_or_dev_gives_no_access() {
    let s = Sandbox::new();
    for (name, target) in [
        ("to-slash", "/"),
        ("to-proc", "/proc"),
        ("to-sys", "/sys"),
        ("to-dev", "/dev"),
    ] {
        symlink(target, s.base.join(name)).unwrap();
    }
    let candidates: Vec<String> = [
        "/",
        "/proc",
        "/sys",
        "/dev",
        "/proc/self",
        "/dev/shm",
        "/sys/kernel",
        "/proc/self/root",
    ]
    .iter()
    .map(|p| p.to_string())
    .chain(
        ["to-slash", "to-proc", "to-sys", "to-dev"]
            .iter()
            .map(|n| s.base.join(n).to_string_lossy().into_owned()),
    )
    .collect();
    for root in candidates {
        let policy = policy_for(&[&root], ResolveMode::Auto);
        for path in [
            format!("{root}/etc/passwd"),
            format!("{root}/self/environ"),
            format!("{root}/null"),
            root.clone(),
        ] {
            // the root itself is refused: no root is left, whatever else would also have said no
            let r = read_with(
                &policy,
                &fs::SystemEnv,
                std::slice::from_ref(&root),
                &path,
                0,
                0,
                true,
            );
            assert_refused(r.error, &r.detail, FsErrorCode::Denied, "no_roots");
            assert!(r.data.is_empty());
            let l = fs::list(
                &policy,
                &fs::SystemEnv,
                &FsListRequest {
                    path: root.clone(),
                    cursor: String::new(),
                    limit: 0,
                    roots: vec![root.clone()],
                },
            );
            assert_refused(l.error, &l.detail, FsErrorCode::Denied, "no_roots");
            let st = fs::stat(
                &policy,
                &fs::SystemEnv,
                &FsStatRequest {
                    path: path.clone(),
                    roots: vec![root.clone()],
                },
            );
            assert_refused(st.error, &st.detail, FsErrorCode::Denied, "no_roots");
        }
    }
}

#[test]
fn proc_self_root_proc_pid_cwd_and_the_fd_magic_links_are_refused() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let pid = std::process::id();
        // asked for directly: outside the roots
        for path in [
            "/proc/self/root/etc/passwd".to_string(),
            "/proc/self/cwd/Cargo.toml".to_string(),
            format!("/proc/{pid}/cwd/x"),
            format!("/proc/{pid}/root/etc/passwd"),
            "/proc/self/fd/0".to_string(),
            "/proc/self/fd/3".to_string(),
            "/proc/self/environ".to_string(),
            "/dev/stdin".to_string(),
            "/dev/fd/0".to_string(),
        ] {
            let r = s.read(mode, &path);
            assert_read_refused(&r, FsErrorCode::Denied, "outside_roots");
        }
        // a symlink INSIDE the root to a magic link is refused by the kernel's rules
        s.symlink("magic-root", "/proc/self/root");
        s.symlink("magic-cwd", "/proc/self/cwd");
        s.symlink("magic-fd", "/proc/self/fd/0");
        s.symlink("magic-environ", "/proc/self/environ");
        for rel in [
            "magic-root/etc/passwd",
            "magic-cwd/Cargo.toml",
            "magic-fd",
            "magic-environ",
        ] {
            let r = s.read(mode, &s.path(rel));
            assert_eq!(r.error, FsErrorCode::Denied as i32, "{rel}: {}", r.detail);
            assert!(r.data.is_empty());
        }
        // an open descriptor of this process is reachable as /proc/self/fd/N: never through the engine
        let held = std::fs::File::open(s.canary_path()).unwrap();
        use std::os::fd::AsRawFd;
        let r = s.read(mode, &format!("/proc/self/fd/{}", held.as_raw_fd()));
        assert_read_refused(&r, FsErrorCode::Denied, "outside_roots");
    });
}

#[test]
fn the_pseudo_file_system_check_knows_proc_sys_and_cgroup_and_not_ext4() {
    assert!(sys::is_special_fs(0x9fa0), "procfs");
    assert!(sys::is_special_fs(0x6265_6572), "sysfs");
    assert!(sys::is_special_fs(0x6367_7270), "cgroup2");
    assert!(sys::is_special_fs(0x27e0eb), "cgroup");
    assert!(!sys::is_special_fs(0xef53), "ext4");
    assert!(!sys::is_special_fs(0x0102_1994), "tmpfs");
    // the real /proc of this machine is reported as such by fstatfs
    let proc = CString::new("/proc").unwrap();
    if let Ok(fd) = sys::open_abs(&proc, libc::O_RDONLY | libc::O_DIRECTORY) {
        use std::os::fd::AsRawFd;
        assert!(sys::is_special_fs(sys::fs_type(fd.as_raw_fd()).unwrap()));
    }
}

#[test]
fn the_slash_root_in_a_policy_built_in_code_never_opens_anything() {
    let policy = policy_for(&["/"], ResolveMode::Auto);
    for path in ["/etc/passwd", "/tmp", "/"] {
        let r = read_with(
            &policy,
            &fs::SystemEnv,
            &["/".to_string()],
            path,
            0,
            0,
            false,
        );
        assert_read_refused(&r, FsErrorCode::Denied, "no_roots");
    }
}

#[test]
fn empty_roots_in_a_request_is_no_access_for_every_command_and_no_oracle() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write("f.txt", b"x");
        let policy = s.policy(mode);
        let existing = s.path("f.txt");
        let missing = s.path("missing.txt");
        for path in [&existing, &missing, &s.root_str()] {
            let r = read_with(&policy, &fs::SystemEnv, &[], path, 0, 0, false);
            assert_read_refused(&r, FsErrorCode::Denied, "no_roots");
            let st = fs::stat(
                &policy,
                &fs::SystemEnv,
                &FsStatRequest {
                    path: path.clone(),
                    roots: vec![],
                },
            );
            assert_refused(st.error, &st.detail, FsErrorCode::Denied, "no_roots");
            let l = fs::list(
                &policy,
                &fs::SystemEnv,
                &FsListRequest {
                    path: path.clone(),
                    cursor: String::new(),
                    limit: 0,
                    roots: vec![],
                },
            );
            assert_refused(l.error, &l.detail, FsErrorCode::Denied, "no_roots");
        }
    });
}

#[test]
fn empty_host_roots_is_no_access_whatever_the_request_grants() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write("f.txt", b"x");
        let policy = policy_for(&[], mode);
        let r = read_with(
            &policy,
            &fs::SystemEnv,
            &s.roots(),
            &s.path("f.txt"),
            0,
            0,
            false,
        );
        assert_read_refused(&r, FsErrorCode::Denied, "no_roots");
        let r = read_with(
            &policy,
            &fs::SystemEnv,
            &["/".to_string(), "/tmp".to_string()],
            "/etc/passwd",
            0,
            0,
            false,
        );
        assert_read_refused(&r, FsErrorCode::Denied, "no_roots");
    });
}

#[test]
fn the_roots_of_a_request_can_only_narrow_never_widen_the_host_roots() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write("a/f.txt", b"in a");
        s.write("b/f.txt", b"in b");
        let policy = policy_for(&[&format!("{}/a", s.root.display())], mode);
        let (a, b) = (s.path("a/f.txt"), s.path("b/f.txt"));
        // the request names a WIDER root than the host: the host root applies
        let wide = vec![s.root_str(), "/".to_string()];
        assert_eq!(
            text_of(&read_with(&policy, &fs::SystemEnv, &wide, &a, 0, 0, false)),
            "in a"
        );
        assert_read_refused(
            &read_with(&policy, &fs::SystemEnv, &wide, &b, 0, 0, false),
            FsErrorCode::Denied,
            "outside_roots",
        );
        // a root the host does not have: nothing in common
        let other = vec![s.path("b")];
        assert_read_refused(
            &read_with(&policy, &fs::SystemEnv, &other, &a, 0, 0, false),
            FsErrorCode::Denied,
            "no_roots",
        );
        // a narrower request root: only below it
        let policy = policy_for(&[&s.root_str()], mode);
        let narrow = vec![s.path("a")];
        assert_eq!(
            text_of(&read_with(
                &policy,
                &fs::SystemEnv,
                &narrow,
                &a,
                0,
                0,
                false
            )),
            "in a"
        );
        assert_read_refused(
            &read_with(&policy, &fs::SystemEnv, &narrow, &b, 0, 0, false),
            FsErrorCode::Denied,
            "outside_roots",
        );
    });
}

#[test]
fn a_request_root_reached_through_a_symlink_that_leaves_the_host_root_is_dropped() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.symlink("out", &s.outside);
        let policy = s.policy(mode);
        let sneaky = vec![s.path("out")];
        let r = read_with(
            &policy,
            &fs::SystemEnv,
            &sneaky,
            &s.path("out/canary.txt"),
            0,
            0,
            false,
        );
        assert_read_refused(&r, FsErrorCode::Denied, "no_roots");
        assert_no_canary_read(&r);
    });
}

#[test]
fn duplicate_and_nested_roots_fold_and_a_listing_shows_each_name_once() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write("a/b/f.txt", b"x");
        let dup = vec![
            s.root_str(),
            s.root_str(),
            format!("{}/", s.root.display()),
            s.path("a"),
            s.path("a/b"),
        ];
        let policy = policy_for(&[&s.root_str(), &s.path("a")], mode);
        let l = fs::list(
            &policy,
            &fs::SystemEnv,
            &FsListRequest {
                path: s.path("a"),
                cursor: String::new(),
                limit: 0,
                roots: dup.clone(),
            },
        );
        assert_eq!(l.error, 0, "{}", l.detail);
        assert_eq!(names_of(&l.entries), vec!["b"]);
        let r = read_with(
            &policy,
            &fs::SystemEnv,
            &dup,
            &s.path("a/b/f.txt"),
            0,
            0,
            false,
        );
        assert_eq!(text_of(&r), "x");
        // the narrower root does not widen the wider one: a sibling of `a` is still reachable ONLY
        // through the wider root, and a path outside both is not
        s.write("c.txt", b"c");
        assert_eq!(
            text_of(&read_with(
                &policy,
                &fs::SystemEnv,
                &dup,
                &s.path("c.txt"),
                0,
                0,
                false
            )),
            "c"
        );
        let narrow_only = vec![s.path("a/b")];
        assert_read_refused(
            &read_with(
                &policy,
                &fs::SystemEnv,
                &narrow_only,
                &s.path("c.txt"),
                0,
                0,
                false,
            ),
            FsErrorCode::Denied,
            "outside_roots",
        );
    });
}

#[test]
fn the_request_caps_are_enforced_before_the_engine() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write("f.txt", b"x");
        let policy = s.policy(mode);
        let path = s.path("f.txt");
        let many: Vec<String> = (0..65).map(|_| s.root_str()).collect();
        let r = read_with(&policy, &fs::SystemEnv, &many, &path, 0, 0, false);
        assert_read_refused(&r, FsErrorCode::TooLarge, "roots_too_many");
        let sixty_four: Vec<String> = (0..64).map(|_| s.root_str()).collect();
        assert_eq!(
            read_with(&policy, &fs::SystemEnv, &sixty_four, &path, 0, 0, false).error,
            0
        );
        let long_root = vec![format!("/{}", "r".repeat(4096))];
        let r = read_with(&policy, &fs::SystemEnv, &long_root, &path, 0, 0, false);
        assert_read_refused(&r, FsErrorCode::TooLarge, "roots_too_many");
        let bad_roots = [
            vec!["relative".to_string()],
            vec![format!("{}/../x", s.root.display())],
            vec![String::new()],
        ];
        for roots in bad_roots {
            let r = read_with(&policy, &fs::SystemEnv, &roots, &path, 0, 0, false);
            assert_read_refused(&r, FsErrorCode::BadRequest, "roots_invalid");
        }
        let huge_cursor = "a".repeat(1025);
        let l = s.list(mode, &s.root_str(), &huge_cursor, 0);
        assert_refused(l.error, &l.detail, FsErrorCode::TooLarge, "cursor_invalid");
        for cursor in ["zz", "abc", "0g", "AA", "é"] {
            let l = s.list(mode, &s.root_str(), cursor, 0);
            assert_refused(
                l.error,
                &l.detail,
                FsErrorCode::BadRequest,
                "cursor_invalid",
            );
        }
        // a cursor that decodes to a name over 255 bytes
        let l = s.list(mode, &s.root_str(), &"61".repeat(300), 0);
        assert_eq!(l.error, FsErrorCode::BadRequest as i32);
    });
}

// ── hard links (documented residual) ────────────────────────────────────────────────────────────────

/// DOCUMENTED RESIDUAL. A hard link inside the root to a file outside it is the same inode: nothing in
/// the path says so, and the engine reads it. Only the identity of well-known protected files is
/// checked (next test). The test pins the behaviour so a change is noticed: if this ever starts being
/// refused the documentation must be updated, and the other way round.
#[test]
fn hard_link_to_an_outside_file_is_a_documented_residual_and_is_read() {
    let s = Sandbox::new();
    std::fs::hard_link(s.canary_path(), s.root.join("innocent.txt")).unwrap();
    let r = s.read(ResolveMode::Auto, &s.path("innocent.txt"));
    assert_eq!(r.error, 0, "{}", r.detail);
    assert_eq!(
        text_of(&r),
        CANARY,
        "residual: the same inode, by another name"
    );
}

#[test]
fn a_hard_link_to_a_protected_file_is_refused_by_identity() {
    each_mode(|mode| {
        let s = Sandbox::new();
        std::fs::hard_link(s.canary_path(), s.root.join("link.txt")).unwrap();
        let mut policy = s.policy(mode);
        policy.protected_files = vec![s.canary_path().as_os_str().as_encoded_bytes().to_vec()];
        let r = read_with(
            &policy,
            &fs::SystemEnv,
            &s.roots(),
            &s.path("link.txt"),
            0,
            0,
            false,
        );
        assert_read_refused(&r, FsErrorCode::Denied, "hard_link_protected");
        // a file with one link is not looked up at all
        s.write("plain.txt", b"plain");
        assert_eq!(
            read_with(
                &policy,
                &fs::SystemEnv,
                &s.roots(),
                &s.path("plain.txt"),
                0,
                0,
                false
            )
            .error,
            0
        );
    });
}

// ── special files ───────────────────────────────────────────────────────────────────────────────────

fn mkfifo(path: &std::path::Path) {
    let c = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0, "mkfifo");
}

#[test]
fn a_fifo_is_refused_without_blocking_for_read_stat_and_list() {
    each_mode(|mode| {
        let s = Sandbox::new();
        mkfifo(&s.root.join("pipe"));
        let path = s.path("pipe");
        let policy = s.policy(mode);
        let roots = s.roots();
        // a blocking open of a FIFO with no writer never returns: the call is bounded by a timeout
        let r = within(10, {
            let (policy, roots, path) = (policy.clone(), roots.clone(), path.clone());
            move || read_with(&policy, &fs::SystemEnv, &roots, &path, 0, 0, true)
        });
        assert_read_refused(&r, FsErrorCode::NotRegular, "not_regular");
        let st = s.stat(mode, &path);
        assert_eq!(st.entry.unwrap().r#type, FsEntryType::Other as i32);
        let l = s.list(mode, &s.root_str(), "", 0);
        assert_eq!(l.entries[0].r#type, FsEntryType::Other as i32);
        // listing it as a directory does not open it for reading either
        let r = within(10, move || {
            fs::list(
                &policy,
                &fs::SystemEnv,
                &FsListRequest {
                    path,
                    cursor: String::new(),
                    limit: 0,
                    roots,
                },
            )
        });
        assert_eq!(r.error, FsErrorCode::NotRegular as i32, "{}", r.detail);
    });
}

#[test]
fn a_fifo_with_a_writer_waiting_is_still_refused_and_the_writer_is_not_consumed() {
    let s = Sandbox::new();
    let pipe = s.root.join("pipe2");
    mkfifo(&pipe);
    let writer = {
        let pipe = pipe.clone();
        std::thread::spawn(move || {
            // opens for writing only when a reader appears; the engine must not be that reader
            std::fs::OpenOptions::new()
                .write(true)
                .open(pipe)
                .map(|_| ())
        })
    };
    let r = within(10, {
        let (policy, roots, path) = (s.policy(ResolveMode::Auto), s.roots(), s.path("pipe2"));
        move || read_with(&policy, &fs::SystemEnv, &roots, &path, 0, 0, false)
    });
    assert_read_refused(&r, FsErrorCode::NotRegular, "not_regular");
    // release the writer thread (it may or may not still be waiting): a NON-blocking reader open
    // succeeds at once either way, and the join is bounded
    use std::os::unix::fs::OpenOptionsExt;
    let _reader = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&pipe)
        .unwrap();
    within(10, move || writer.join().unwrap().unwrap());
}

#[test]
fn a_device_node_is_refused_when_one_can_be_made() {
    let s = Sandbox::new();
    let node = s.root.join("null-node");
    let c = CString::new(node.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid path; mknod of /dev/null's numbers (1, 3)
    let made = unsafe { libc::mknod(c.as_ptr(), libc::S_IFCHR | 0o600, libc::makedev(1, 3)) };
    if made != 0 {
        eprintln!("skipped: mknod needs root (errno {})", sys::last_errno());
        return;
    }
    let zero = s.root.join("zero-node");
    let c0 = CString::new(zero.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: as above, /dev/zero (1, 5): a read of it would never end
    assert_eq!(
        unsafe { libc::mknod(c0.as_ptr(), libc::S_IFCHR | 0o600, libc::makedev(1, 5)) },
        0
    );
    each_mode(|mode| {
        for name in ["null-node", "zero-node"] {
            let r = within(10, {
                let (policy, roots, path) = (s.policy(mode), s.roots(), s.path(name));
                move || read_with(&policy, &fs::SystemEnv, &roots, &path, 0, 100_000, true)
            });
            assert_read_refused(&r, FsErrorCode::NotRegular, "not_regular");
            assert_eq!(
                s.stat(mode, &s.path(name)).entry.unwrap().r#type,
                FsEntryType::Other as i32
            );
        }
    });
}

#[test]
fn a_unix_socket_is_refused_for_read_and_reported_as_other() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let _listener = std::os::unix::net::UnixListener::bind(s.root.join("sock")).unwrap();
        let r = s.read(mode, &s.path("sock"));
        assert_read_refused(&r, FsErrorCode::NotRegular, "not_regular");
        assert_eq!(
            s.stat(mode, &s.path("sock")).entry.unwrap().r#type,
            FsEntryType::Other as i32
        );
    });
}

#[test]
fn a_directory_is_not_a_file_and_a_file_is_not_a_directory() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.mkdir("dir");
        s.write("file.txt", b"x");
        assert_read_refused(
            &s.read(mode, &s.path("dir")),
            FsErrorCode::NotRegular,
            "not_regular",
        );
        assert_read_refused(
            &s.read(mode, &s.root_str()),
            FsErrorCode::NotRegular,
            "is_a_directory",
        );
        let l = s.list(mode, &s.path("file.txt"), "", 0);
        assert_refused(
            l.error,
            &l.detail,
            FsErrorCode::NotRegular,
            "not_a_directory",
        );
    });
}

// ── the file: sizes, caps, offsets ──────────────────────────────────────────────────────────────────

#[test]
fn a_sparse_ten_terabyte_file_can_be_stat_ed_and_read_in_capped_chunks_with_no_allocation_by_size()
{
    each_mode(|mode| {
        let s = Sandbox::new();
        let path = s.root.join("sparse.bin");
        let file = std::fs::File::create(&path).unwrap();
        let mut size = 10u64 * 1024 * 1024 * 1024 * 1024;
        while file.set_len(size).is_err() {
            size /= 10; // a file system with a smaller limit: still far beyond memory
            assert!(
                size > 1 << 30,
                "no file system here takes even a 1 GiB sparse file"
            );
        }
        drop(file);
        let st = s.stat(mode, &s.path("sparse.bin"));
        assert_eq!(
            st.entry.unwrap().size,
            size,
            "the stat is the size, not a read"
        );
        // zeros are binary: refused for text, a 64 KiB chunk when asked for
        assert_read_refused(
            &s.read(mode, &s.path("sparse.bin")),
            FsErrorCode::Binary,
            "binary",
        );
        let started = std::time::Instant::now();
        let r = s.read_at(mode, &s.path("sparse.bin"), 0, 262_144, true);
        assert_ok(&r);
        assert_eq!(r.data.len(), 65_536, "the binary chunk cap");
        assert_eq!(r.total_size, size);
        assert!(!r.eof && r.next_offset == 65_536);
        let r = s.read_at(mode, &s.path("sparse.bin"), size - 10, 1000, true);
        assert_eq!(r.data.len(), 10);
        assert!(r.eof);
        let r = s.read_at(mode, &s.path("sparse.bin"), size, 1000, true);
        assert_ok(&r);
        assert!(r.data.is_empty() && r.eof);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    });
}

#[test]
fn the_read_cap_holds_exactly_at_the_cap_and_one_over() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let big = "x".repeat(300_000);
        s.write("big.txt", big.as_bytes());
        let path = s.path("big.txt");
        let max = 262_144usize;
        let exact = s.read_at(mode, &path, 0, max as u32, false);
        assert_eq!(exact.data.len(), max, "exactly the cap");
        let over = s.read_at(mode, &path, 0, max as u32 + 1, false);
        assert_eq!(
            over.data.len(),
            max,
            "one over is clamped to the cap, not refused"
        );
        let way_over = s.read_at(mode, &path, 0, u32::MAX, false);
        assert_eq!(way_over.data.len(), max);
        let zero = s.read_at(mode, &path, 0, 0, false);
        assert_eq!(zero.data.len(), max, "length 0 = the agent's maximum");
        assert!(!zero.eof && zero.next_offset == max as u64);
        let tail = s.read_at(mode, &path, max as u64, 0, false);
        assert_eq!(tail.data.len(), 300_000 - max);
        assert!(tail.eof);
        let one = s.read_at(mode, &path, 0, 1, false);
        assert_eq!(one.data.len(), 1);
        // a policy cap below the proto's
        let mut policy = s.policy(mode);
        policy.max_read_bytes = 4096;
        for (asked, got) in [(4096u32, 4096usize), (4097, 4096), (0, 4096), (100, 100)] {
            let r = read_with(&policy, &fs::SystemEnv, &s.roots(), &path, 0, asked, false);
            assert_eq!(r.data.len(), got, "asked {asked}");
        }
    });
}

#[test]
fn the_binary_chunk_is_capped_at_64_kib_and_text_is_refused_unless_allowed() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let mut bin = vec![0u8; 200_000];
        for (i, b) in bin.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        s.write("data.bin", &bin);
        let path = s.path("data.bin");
        assert_read_refused(&s.read(mode, &path), FsErrorCode::Binary, "binary");
        let r = s.read_at(mode, &path, 0, 0, true);
        assert_eq!(r.data, bin[..65_536]);
        let r = s.read_at(mode, &path, 65_536, 65_537, true);
        assert_eq!(
            r.data,
            bin[65_536..131_072],
            "one over the binary cap is clamped"
        );
        let r = s.read_at(mode, &path, 190_000, 65_536, true);
        assert!(r.eof && r.data == bin[190_000..]);
        // a policy cap of 1000 wins over 64 KiB
        let mut policy = s.policy(mode);
        policy.max_read_bytes = 1000;
        let r = read_with(&policy, &fs::SystemEnv, &s.roots(), &path, 0, 0, true);
        assert_eq!(r.data.len(), 1000);
    });
}

#[test]
fn offsets_beyond_the_end_zero_lengths_and_overflows_are_answered_not_crashed() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write("small.txt", b"0123456789");
        let path = s.path("small.txt");
        for offset in [
            10u64,
            11,
            1_000_000,
            i64::MAX as u64,
            i64::MAX as u64 + 1,
            u64::MAX - 5,
            u64::MAX,
        ] {
            for length in [0u32, 1, 100, u32::MAX] {
                let r = s.read_at(mode, &path, offset, length, false);
                assert_eq!(r.error, 0, "offset {offset} length {length}: {}", r.detail);
                assert!(r.data.is_empty() && r.eof, "offset {offset}");
                assert_eq!(r.total_size, 10);
                assert_eq!(r.offset, offset);
            }
        }
        let r = s.read_at(mode, &path, 9, 5, false);
        assert_eq!(r.data, b"9");
        assert!(r.eof);
        let r = s.read_at(mode, &path, 0, 10, false);
        assert!(r.eof && r.data.len() == 10);
        let r = s.read_at(mode, &path, 0, 9, false);
        assert!(!r.eof && r.next_offset == 9);
        // an empty file
        s.write("empty.txt", b"");
        let r = s.read(mode, &s.path("empty.txt"));
        assert_ok(&r);
        assert!(r.data.is_empty() && r.eof && r.total_size == 0);
    });
}

#[test]
fn a_text_chunk_never_splits_a_utf8_character_and_reassembles_to_the_file() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let text: String = "€uro-é-😀 ".repeat(1000); // 2, 3 and 4 byte characters
        s.write("utf8.txt", text.as_bytes());
        let path = s.path("utf8.txt");
        for chunk in [1u32, 2, 3, 4, 5, 7, 1000, 4097, 65_535] {
            let mut policy = s.policy(mode);
            policy.max_read_bytes = chunk.max(1);
            let mut got = Vec::new();
            let mut offset = 0u64;
            for _ in 0..200_000 {
                let r = read_with(
                    &policy,
                    &fs::SystemEnv,
                    &s.roots(),
                    &path,
                    offset,
                    chunk,
                    false,
                );
                assert_eq!(r.error, 0, "chunk {chunk} offset {offset}: {}", r.detail);
                assert!(
                    std::str::from_utf8(&r.data).is_ok(),
                    "a whole-character chunk"
                );
                assert!(!r.data.is_empty() || r.eof, "progress");
                got.extend_from_slice(&r.data);
                offset = r.next_offset;
                if r.eof {
                    break;
                }
            }
            assert_eq!(got, text.as_bytes(), "chunk {chunk}");
        }
    });
}

#[test]
fn a_later_chunk_that_is_not_text_is_binary_never_converted() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let mut content = "plain text line\n".repeat(2000).into_bytes(); // 32000 bytes of text
        content.extend_from_slice(&[0xff, 0xfe, 0xfd, b'a', b'b']);
        content.extend_from_slice("more text\n".repeat(10).as_bytes());
        s.write("late-binary.txt", &content);
        let path = s.path("late-binary.txt");
        // the head (8 KiB) is text: the first chunk reads fine
        assert_ok(&s.read_at(mode, &path, 0, 20_000, false));
        // a chunk that reaches the bad bytes is refused, not decoded lossily
        assert_read_refused(
            &s.read_at(mode, &path, 20_000, 20_000, false),
            FsErrorCode::Binary,
            "binary",
        );
        // a NUL later in the file too
        let mut with_nul = "text\n".repeat(5000).into_bytes();
        with_nul.push(0);
        with_nul.extend_from_slice(b"tail\n");
        s.write("late-nul.txt", &with_nul);
        assert_read_refused(
            &s.read_at(mode, &s.path("late-nul.txt"), 20_000, 20_000, false),
            FsErrorCode::Binary,
            "binary",
        );
        // allowed explicitly, the same bytes come back as they are
        let r = s.read_at(mode, &path, 32_000, 5, true);
        assert_eq!(r.data, [0xff, 0xfe, 0xfd, b'a', b'b']);
    });
}

#[test]
fn the_text_or_binary_decision_looks_at_the_head_and_a_cut_character_at_its_end_is_text() {
    each_mode(|mode| {
        let s = Sandbox::new();
        // 'é' is two bytes: an odd count of ASCII before it puts the cut of the 8192-byte head in the
        // middle of a character, which is not a reason to call the file binary
        let mut content = "a".repeat(8191).into_bytes();
        content.extend_from_slice("é".repeat(100).as_bytes());
        s.write("edge.txt", &content);
        assert_ok(&s.read(mode, &s.path("edge.txt")));
        // a NUL anywhere in the head, invalid bytes in the head
        s.write("nul.txt", b"abc\0def");
        s.write("bad.txt", b"abc\xffdef");
        s.write("short-cut.txt", b"abc\xc3"); // the whole file ends inside a character
        for name in ["nul.txt", "bad.txt", "short-cut.txt"] {
            assert_read_refused(&s.read(mode, &s.path(name)), FsErrorCode::Binary, "binary");
        }
    });
}

// ── private keys and the deny-list by content ───────────────────────────────────────────────────────

const PEM_RSA: &str =
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0123456789\n-----END RSA PRIVATE KEY-----\n";

#[test]
fn a_file_named_notes_txt_that_holds_a_private_key_is_refused_as_sensitive() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write("notes.txt", PEM_RSA.as_bytes());
        assert_read_refused(
            &s.read(mode, &s.path("notes.txt")),
            FsErrorCode::Denied,
            "sensitive_content",
        );
        for header in [
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----",
            "-----BEGIN DSA PRIVATE KEY-----",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "PuTTY-User-Key-File-3: ssh-ed25519",
        ] {
            s.write("k.txt", format!("some notes\n{header}\nAAAA\n").as_bytes());
            assert_read_refused(
                &s.read(mode, &s.path("k.txt")),
                FsErrorCode::Denied,
                "sensitive_content",
            );
        }
        // the same with the key far into the head (still inside the sniffed 8 KiB)
        s.write(
            "k2.txt",
            format!("{}\n{PEM_RSA}", "filler line\n".repeat(500)).as_bytes(),
        );
        assert_read_refused(
            &s.read(mode, &s.path("k2.txt")),
            FsErrorCode::Denied,
            "sensitive_content",
        );
        // public material is not a secret
        s.write(
            "pub.txt",
            b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
        );
        s.write(
            "cert.txt",
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        );
        assert_ok(&s.read(mode, &s.path("pub.txt")));
        assert_ok(&s.read(mode, &s.path("cert.txt")));
        // the content is refused also with allow_binary
        assert_read_refused(
            &s.read_at(mode, &s.path("notes.txt"), 0, 0, true),
            FsErrorCode::Denied,
            "sensitive_content",
        );
    });
}

#[test]
fn a_private_key_deep_in_a_large_file_is_found_in_the_chunk_even_across_a_chunk_boundary() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let mut content = "log line that is harmless\n".repeat(20_000).into_bytes(); // 520 000 bytes
        let at = content.len();
        content.extend_from_slice(PEM_RSA.as_bytes());
        content.extend_from_slice("trailing log line\n".repeat(100).as_bytes());
        s.write("big.log", &content);
        let path = s.path("big.log");
        // the chunk that contains the header
        assert_read_refused(
            &s.read_at(mode, &path, at as u64 - 100, 1000, false),
            FsErrorCode::Denied,
            "sensitive_content",
        );
        // a chunk that STARTS inside the header (the header is split between two chunks): the overlap
        // of the previous bytes is sniffed too
        assert_read_refused(
            &s.read_at(mode, &path, at as u64 + 5, 1000, false),
            FsErrorCode::Denied,
            "sensitive_content",
        );
        // a chunk far from it reads
        assert_ok(&s.read_at(mode, &path, 100_000, 1000, false));
    });
}

// ── the deny-list by path ───────────────────────────────────────────────────────────────────────────

const DENIED_PATHS: [&str; 33] = [
    ".ssh/id_rsa",
    ".ssh/anything.txt",
    "home/u/.ssh/authorized_keys",
    ".gnupg/pubring.kbx",
    ".aws/credentials",
    ".kube/config",
    ".docker/config.json",
    "x.pem",
    "X.PEM",
    "server.key",
    "a/b/tls.KEY",
    ".env",
    ".env.production",
    ".envrc",
    "sub/.env",
    "id_rsa",
    "id_ed25519",
    "id_rsa.bak",
    ".netrc",
    ".pgpass",
    ".git-credentials",
    "kubeconfig",
    "vault.kdbx",
    ".bash_history",
    "ssh_host_rsa_key",
    ".config/gcloud/credentials.db",
    ".SSH/id",
    ".Ssh/x",
    "keystore.p12",
    "cert.pfx",
    "putty.ppk",
    "t.jks",
    ".azure/accessTokens.json",
];

const ALLOWED_PATHS: [&str; 12] = [
    "id_rsa.pub",
    "ssh_host_rsa_key.pub",
    ".docker/other.json",
    "notes.txt",
    "env",
    "environment",
    "keys.txt",
    "pem",
    "monkey",
    "ssh.txt",
    ".config/app.conf",
    "my.envelope",
];

#[test]
fn every_deny_list_pattern_is_refused_and_the_neighbours_are_not() {
    each_mode(|mode| {
        let s = Sandbox::new();
        for rel in DENIED_PATHS {
            s.write(rel, b"plain secret text");
            let r = s.read(mode, &s.path(rel));
            assert_read_refused(&r, FsErrorCode::Denied, "deny_list");
            let st = s.stat(mode, &s.path(rel));
            assert_refused(st.error, &st.detail, FsErrorCode::Denied, "deny_list");
        }
        for rel in ALLOWED_PATHS {
            s.write(rel, b"fine");
            let r = s.read(mode, &s.path(rel));
            assert_eq!(r.error, 0, "{rel} must NOT be denied: {}", r.detail);
        }
        // denied whether or not it exists (no oracle)
        let r = s.read(mode, &s.path("missing/.ssh/id_rsa"));
        assert_read_refused(&r, FsErrorCode::Denied, "deny_list");
    });
}

#[test]
fn denied_variants_dot_slash_double_slash_trailing_slash_and_case_are_the_same_deny() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write(".ssh/id_rsa", b"plain");
        s.write("keys/server.key", b"plain");
        for rel in [
            ".ssh/./id_rsa",
            ".ssh//id_rsa",
            "./.ssh/id_rsa/",
            ".SSH/id_rsa",
            ".ssh/ID_RSA",
            "keys/./server.key",
            "keys//SERVER.KEY",
            "keys/server.key/",
        ] {
            let r = s.read(mode, &s.path(rel));
            assert!(
                r.error == FsErrorCode::Denied as i32 || r.error == FsErrorCode::NotFound as i32,
                "{rel}: {}",
                r.detail
            );
            assert!(r.data.is_empty(), "{rel}");
        }
        for rel in [
            ".ssh/./id_rsa",
            ".ssh//id_rsa",
            ".SSH/id_rsa",
            "keys//SERVER.KEY",
            "keys/server.key/",
        ] {
            assert_read_refused(
                &s.read(mode, &s.path(rel)),
                FsErrorCode::Denied,
                "deny_list",
            );
        }
    });
}

/// The order is canonicalise, THEN match: an innocent name that RESOLVES to a denied file is denied. A
/// matcher run on the requested path alone reads the secret through the alias.
#[test]
fn an_alias_symlink_to_a_denied_file_is_denied_by_what_it_resolves_to() {
    let s = Sandbox::new();
    s.write(".ssh/id_rsa", b"PLAIN-SECRET-WITHOUT-A-PEM-HEADER");
    s.write(".ssh/token", b"PLAIN-TOKEN");
    s.write("server.key", b"PLAIN-KEY");
    s.symlink("notes.txt", ".ssh/id_rsa");
    s.symlink("docs", ".ssh");
    s.symlink("harmless.cfg", "server.key");
    s.symlink("nested/alias", "../.ssh/token");
    // the alias is reachable inside the root, so only the RESOLVED path can condemn it
    for rel in [
        "notes.txt",
        "docs/token",
        "docs/id_rsa",
        "harmless.cfg",
        "nested/alias",
    ] {
        let r = s.read(ResolveMode::Auto, &s.path(rel));
        assert_read_refused(&r, FsErrorCode::Denied, "deny_list");
        assert!(
            !String::from_utf8_lossy(&r.data).contains("PLAIN-"),
            "{rel}"
        );
    }
    // the same alias in a listing of `docs` is refused (the directory itself resolves to .ssh)
    assert_eq!(
        s.list(ResolveMode::Auto, &s.path("docs"), "", 0).error,
        FsErrorCode::Denied as i32
    );
    // and a stat of the alias reports a symlink (it is not followed) but does not open the secret
    let st = s.stat(ResolveMode::Auto, &s.path("notes.txt"));
    assert_eq!(st.entry.unwrap().r#type, FsEntryType::Symlink as i32);
}

#[test]
fn etc_as_a_root_still_hides_shadow_gshadow_sudoers_and_the_agent_directory() {
    each_mode(|mode| {
        let policy = policy_for(&["/etc"], mode);
        let roots = vec!["/etc".to_string()];
        for path in [
            "/etc/shadow",
            "/etc/gshadow",
            "/etc/shadow-",
            "/etc/sudoers",
            "/etc/sudoers.d/x",
            "/etc/ssh/ssh_host_rsa_key",
            "/etc/vezha/agent.toml",
            "/etc/ssl/private/x.key",
        ] {
            let r = read_with(&policy, &fs::SystemEnv, &roots, path, 0, 0, false);
            assert!(
                r.error == FsErrorCode::Denied as i32,
                "{path}: {} {}",
                r.error,
                r.detail
            );
            assert_eq!(r.detail, "reason=deny_list", "{path}");
            assert!(r.data.is_empty());
        }
        // the deny wins over the root: but the rest of /etc is what the operator asked for
        if std::path::Path::new("/etc/passwd").exists() {
            let r = read_with(&policy, &fs::SystemEnv, &roots, "/etc/passwd", 0, 0, false);
            assert_eq!(r.error, 0, "{}", r.detail);
        }
        // the listing of /etc does not show the denied names and counts them
        let l = fs::list(
            &policy,
            &fs::SystemEnv,
            &FsListRequest {
                path: "/etc".to_string(),
                cursor: String::new(),
                limit: 0,
                roots,
            },
        );
        assert_eq!(l.error, 0);
        let names = names_of(&l.entries);
        for hidden in ["shadow", "gshadow", "sudoers", "sudoers.d", "vezha", "ssh"] {
            assert!(!names.contains(&hidden.to_string()), "{hidden} listed");
        }
        if std::path::Path::new("/etc/shadow").exists() {
            assert!(l.skipped >= 1, "skipped counts what was hidden");
        }
    });
}

#[test]
fn the_agents_own_directory_and_config_file_are_denied_even_inside_a_root() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write("vezha-agent/agent.toml", b"server_id = \"x\"\n");
        s.write("vezha-agent/data.txt", b"state");
        s.write("other/ok.txt", b"ok");
        let mut policy = s.policy(mode);
        policy.extra_deny = vec![s
            .root
            .join("vezha-agent")
            .to_string_lossy()
            .split('/')
            .filter(|c| !c.is_empty())
            .map(|c| c.as_bytes().to_vec())
            .collect()];
        for rel in ["vezha-agent/agent.toml", "vezha-agent/data.txt"] {
            let r = read_with(
                &policy,
                &fs::SystemEnv,
                &s.roots(),
                &s.path(rel),
                0,
                0,
                false,
            );
            assert_read_refused(&r, FsErrorCode::Denied, "deny_list");
        }
        assert_eq!(
            read_with(
                &policy,
                &fs::SystemEnv,
                &s.roots(),
                &s.path("other/ok.txt"),
                0,
                0,
                false
            )
            .error,
            0
        );
        // a root INSIDE the denied subtree gives no access at all
        let r = read_with(
            &policy,
            &fs::SystemEnv,
            &[s.path("vezha-agent")],
            &s.path("vezha-agent/data.txt"),
            0,
            0,
            false,
        );
        assert_read_refused(&r, FsErrorCode::Denied, "no_roots");
        // the real policy built from a configuration denies the directories of the agent
        let real = fs::Policy::from_config(&super::McpFsConfig {
            enabled: true,
            roots: vec![s.root_str()],
            ..Default::default()
        });
        assert!(
            !real.extra_deny.is_empty(),
            "the config and data directories are on the list"
        );
        assert!(real.protected_files.iter().any(|p| p.ends_with(b"/shadow")));
    });
}

#[test]
fn a_root_under_a_secret_directory_gives_no_access() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write(".ssh/id_rsa", b"plain");
        s.write(".aws/credentials", b"plain");
        for rel in [".ssh", ".aws"] {
            let root = s.path(rel);
            let policy = policy_for(&[&root], mode);
            let r = read_with(
                &policy,
                &fs::SystemEnv,
                std::slice::from_ref(&root),
                &format!(
                    "{root}/{}",
                    if rel == ".ssh" {
                        "id_rsa"
                    } else {
                        "credentials"
                    }
                ),
                0,
                0,
                false,
            );
            assert_read_refused(&r, FsErrorCode::Denied, "no_roots");
        }
    });
}

// ── listings ────────────────────────────────────────────────────────────────────────────────────────

#[test]
fn a_listing_is_sorted_bytewise_and_symlinks_are_reported_never_followed() {
    each_mode(|mode| {
        let s = Sandbox::new();
        for name in ["b", "a", "B", "_", "é", "Z", "0"] {
            s.write(&format!("d/{name}"), b"x");
        }
        s.mkdir("d/sub");
        s.symlink("d/link-out", &s.outside);
        s.symlink("d/link-in", "a");
        s.symlink("d/link-dangling", "does-not-exist");
        let l = s.list(mode, &s.path("d"), "", 0);
        assert_eq!(l.error, 0);
        let names = names_of(&l.entries);
        let mut sorted = names.clone();
        sorted.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        assert_eq!(names, sorted, "bytewise order");
        let by_name = |n: &str| l.entries.iter().find(|e| e.name == n).unwrap();
        assert_eq!(by_name("link-out").r#type, FsEntryType::Symlink as i32);
        assert_eq!(by_name("link-in").r#type, FsEntryType::Symlink as i32);
        assert_eq!(by_name("link-dangling").r#type, FsEntryType::Symlink as i32);
        assert_eq!(by_name("sub").r#type, FsEntryType::Directory as i32);
        assert_eq!(by_name("a").r#type, FsEntryType::File as i32);
        assert!(
            l.entries.iter().all(|e| !e.name.contains('/')),
            "a name is never a path"
        );
    });
}

#[test]
fn a_cursor_walks_a_directory_page_by_page_in_a_stable_order_without_gaps_or_repeats() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let mut expected: Vec<String> = (0..1234).map(|i| format!("f{i:05}")).collect();
        for name in &expected {
            s.write(&format!("many/{name}"), b"");
        }
        expected.sort();
        for limit in [1u32, 7, 100, 1000, 0] {
            let (names, pages, skipped) = s.list_all(mode, &s.path("many"), limit);
            assert_eq!(names, expected, "limit {limit}");
            assert_eq!(skipped, 0);
            let per_page = if limit == 0 { 1000 } else { limit as usize };
            assert_eq!(
                pages,
                expected.len().div_ceil(per_page).max(1),
                "limit {limit}"
            );
        }
        // the cursor of a name that is no longer there still continues after it
        let first = s.list(mode, &s.path("many"), "", 10);
        std::fs::remove_file(s.root.join("many").join(&first.entries[9].name)).unwrap();
        let next = s.list(mode, &s.path("many"), &first.next_cursor, 10);
        assert_eq!(next.entries[0].name, expected[10]);
        // past the end: an empty last page
        let last_cursor = "66".to_string() + &"7a".repeat(10); // "fzzzzzzzzzz" sorts after every f0xxxx
        let l = s.list(mode, &s.path("many"), &last_cursor, 10);
        assert!(l.entries.is_empty() && l.next_cursor.is_empty());
    });
}

#[test]
fn a_directory_of_a_hundred_thousand_entries_pages_deterministically_under_a_deadline() {
    let s = Sandbox::new();
    let dir = s.mkdir("huge");
    for i in 0..100_000u32 {
        std::fs::File::create(dir.join(format!("e{i:06}"))).unwrap();
    }
    let started = std::time::Instant::now();
    let (names, pages, skipped) = s.list_all(ResolveMode::Auto, &s.path("huge"), 0);
    let took = started.elapsed();
    assert_eq!(names.len(), 100_000);
    assert_eq!(pages, 100);
    assert_eq!(skipped, 0);
    assert!(
        names.windows(2).all(|w| w[0] < w[1]),
        "strictly increasing: no repeat, no gap in order"
    );
    assert_eq!(names[0], "e000000");
    assert_eq!(names[99_999], "e099999");
    assert!(took < std::time::Duration::from_secs(120), "{took:?}");
    eprintln!("100k listing in {pages} pages: {took:?}");
}

#[test]
fn a_directory_above_the_scan_cap_answers_too_large_and_the_cap_is_exact() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let dir = s.mkdir("capped");
        for i in 0..50 {
            std::fs::File::create(dir.join(format!("c{i:02}"))).unwrap();
        }
        let mut policy = s.policy(mode);
        let req = |policy: &fs::Policy| {
            fs::list(
                policy,
                &fs::SystemEnv,
                &FsListRequest {
                    path: s.path("capped"),
                    cursor: String::new(),
                    limit: 0,
                    roots: s.roots(),
                },
            )
        };
        policy.max_dir_scan = 50;
        assert_eq!(req(&policy).error, 0, "exactly at the cap");
        policy.max_dir_scan = 49;
        let r = req(&policy);
        assert_refused(r.error, &r.detail, FsErrorCode::TooLarge, "dir_too_large");
        assert!(r.entries.is_empty());
    });
}

#[test]
fn a_page_is_cut_by_its_byte_budget_and_the_cursor_continues_without_loss() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let dir = s.mkdir("longnames");
        let mut expected = Vec::new();
        for i in 0..1000u32 {
            let name = format!("{i:04}-{}", "n".repeat(240));
            std::fs::File::create(dir.join(&name)).unwrap();
            expected.push(name);
        }
        expected.sort();
        let first = s.list(mode, &s.path("longnames"), "", 0);
        assert_eq!(first.error, 0);
        assert!(
            first.entries.len() < 1000,
            "the 256 KiB budget cut the page: {}",
            first.entries.len()
        );
        assert!(!first.next_cursor.is_empty());
        let bytes: usize = first.entries.iter().map(|e| e.name.len() + 48).sum();
        assert!(bytes <= 256 * 1024);
        let (names, _, _) = s.list_all(mode, &s.path("longnames"), 0);
        assert_eq!(names, expected);
    });
}

#[test]
fn names_with_newlines_invalid_utf8_and_deny_patterns_are_handled_and_counted() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let dir = s.mkdir("odd");
        std::fs::write(dir.join("line\nbreak.txt"), b"a").unwrap();
        std::fs::write(dir.join("tab\tname"), b"a").unwrap();
        std::fs::write(dir.join("emoji-😀"), b"a").unwrap();
        std::fs::write(dir.join(os_name(b"bad-\xff\xfe-name")), b"a").unwrap();
        std::fs::write(dir.join(os_name(b"\xc3")), b"a").unwrap();
        std::fs::write(dir.join(".env"), b"S=1").unwrap();
        std::fs::write(dir.join("id_rsa"), b"k").unwrap();
        std::fs::write(dir.join("plain"), b"a").unwrap();
        let l = s.list(mode, &s.path("odd"), "", 0);
        assert_eq!(l.error, 0);
        let mut names = names_of(&l.entries);
        names.sort();
        assert_eq!(
            names,
            vec!["emoji-😀", "line\nbreak.txt", "plain", "tab\tname"]
        );
        assert_eq!(l.skipped, 4, "two non-UTF-8 names and two denied names");
        // the same count on every page
        let first = s.list(mode, &s.path("odd"), "", 2);
        assert_eq!(first.skipped, 4);
        let second = s.list(mode, &s.path("odd"), &first.next_cursor, 2);
        assert_eq!(second.skipped, 4);
        // a name with a newline reads like any file (it is in the path as the bytes it is)
        let r = s.read(mode, &s.path("odd/line\nbreak.txt"));
        assert_eq!(text_of(&r), "a");
        // a file whose name is not UTF-8 cannot be addressed by a (UTF-8) path: not found
        let r = s.read(mode, &s.path("odd/bad-\u{fffd}-name"));
        assert_eq!(r.error, FsErrorCode::NotFound as i32);
    });
}

// ── change during the read ──────────────────────────────────────────────────────────────────────────

#[test]
fn a_file_that_grows_during_the_read_reports_the_new_size_and_is_not_at_its_end() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let path = s.write("grow.log", b"0123456789");
        let done = AtomicBool::new(false);
        let env = Hook(|p| {
            if p == Point::BeforeRead && !done.swap(true, Ordering::SeqCst) {
                let mut f = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&path)
                    .unwrap();
                std::io::Write::write_all(&mut f, b"ABCDEFGHIJ").unwrap();
            }
        });
        let r = read_with(
            &s.policy(mode),
            &env,
            &s.roots(),
            &s.path("grow.log"),
            0,
            10,
            false,
        );
        assert!(done.load(Ordering::SeqCst));
        assert_eq!(r.error, 0);
        assert_eq!(text_of(&r), "0123456789", "the chunk asked for");
        assert_eq!(r.total_size, 20, "the size AFTER the read");
        assert!(!r.eof && r.next_offset == 10, "more to read: the file grew");
        let more = s.read_at(mode, &s.path("grow.log"), r.next_offset, 100, false);
        assert_eq!(text_of(&more), "ABCDEFGHIJ");
        assert!(more.eof);
    });
}

#[test]
fn a_file_that_shrinks_during_the_read_gives_a_short_chunk_and_eof_not_an_error() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let path = s.write("shrink.log", &b"x".repeat(5000));
        let done = AtomicBool::new(false);
        let env = Hook(|p| {
            if p == Point::BeforeRead && !done.swap(true, Ordering::SeqCst) {
                let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
                f.set_len(100).unwrap();
            }
        });
        let r = read_with(
            &s.policy(mode),
            &env,
            &s.roots(),
            &s.path("shrink.log"),
            0,
            4000,
            false,
        );
        assert_eq!(r.error, 0, "{}", r.detail);
        assert_eq!(r.data.len(), 100);
        assert_eq!(r.total_size, 100);
        assert!(r.eof);
        assert_eq!(r.sha256.len(), 64);
        // and truncated to nothing
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_len(0).unwrap();
        let r = s.read_at(mode, &s.path("shrink.log"), 50, 100, false);
        assert!(r.error == 0 && r.data.is_empty() && r.eof);
    });
}

#[test]
fn the_change_marker_moves_when_the_file_is_rewritten() {
    each_mode(|mode| {
        let s = Sandbox::new();
        let path = s.write("marker.txt", b"one");
        let first = s.read(mode, &s.path("marker.txt"));
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(3600))
            .unwrap();
        let second = s.read(mode, &s.path("marker.txt"));
        assert!(
            second.mtime_unix >= first.mtime_unix + 3599,
            "{} vs {}",
            first.mtime_unix,
            second.mtime_unix
        );
        assert_eq!(first.sha256, second.sha256);
        assert!(first.mtime_nsec < 1_000_000_000);
    });
}

#[test]
fn the_deadline_is_checked_with_an_injected_clock_and_answers_timeout() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write("slow.txt", b"data");
        s.write("many/a", b"");
        // a clock that jumps 10 s on every reading: the second reading is already past 18 s
        let clock = StepClock::new(std::time::Duration::from_secs(10));
        let r = read_with(
            &s.policy(mode),
            &clock,
            &s.roots(),
            &s.path("slow.txt"),
            0,
            0,
            false,
        );
        assert_read_refused(&r, FsErrorCode::Timeout, "deadline");
        let clock = StepClock::new(std::time::Duration::from_secs(10));
        let l = fs::list(
            &s.policy(mode),
            &clock,
            &FsListRequest {
                path: s.path("many"),
                cursor: String::new(),
                limit: 0,
                roots: s.roots(),
            },
        );
        assert_refused(l.error, &l.detail, FsErrorCode::Timeout, "deadline");
        let clock = StepClock::new(std::time::Duration::from_secs(10));
        let st = fs::stat(
            &s.policy(mode),
            &clock,
            &FsStatRequest {
                path: s.path("slow.txt"),
                roots: s.roots(),
            },
        );
        assert_eq!(st.error, FsErrorCode::Timeout as i32);
        // a slow-moving clock does not trip it
        let clock = StepClock::new(std::time::Duration::from_millis(1));
        let r = read_with(
            &s.policy(mode),
            &clock,
            &s.roots(),
            &s.path("slow.txt"),
            0,
            0,
            false,
        );
        assert_ok(&r);
    });
}

#[test]
fn nothing_in_an_answer_names_a_path_or_a_root() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write("f.txt", b"x");
        s.write(".env", b"x");
        let marker = s.base.to_string_lossy().into_owned();
        let tricky = [
            s.path("f.txt"),
            s.path("nope"),
            s.path(".env"),
            s.canary_path().to_string_lossy().into_owned(),
            format!("{}/../x", s.root.display()),
            "/proc/self/environ".to_string(),
        ];
        for path in tricky {
            let r = s.read(mode, &path);
            let st = s.stat(mode, &path);
            let l = s.list(mode, &path, "", 0);
            for detail in [&r.detail, &st.detail, &l.detail] {
                assert!(
                    !detail.contains(&marker) && !detail.contains("tmp") && detail.len() <= 64,
                    "{detail:?}"
                );
                assert!(
                    detail.is_empty() || detail.starts_with("reason="),
                    "{detail:?}"
                );
            }
        }
    });
}

#[test]
fn the_stat_of_a_missing_parent_and_of_a_file_below_a_file_is_not_found() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write("file.txt", b"x");
        assert_eq!(
            s.stat(mode, &s.path("nodir/x")).error,
            FsErrorCode::NotFound as i32
        );
        assert_eq!(
            s.stat(mode, &s.path("file.txt/x")).error,
            FsErrorCode::NotFound as i32
        );
        assert_eq!(s.stat(mode, &s.path("file.txt")).entry.unwrap().size, 1);
    });
}
