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
    if without_openat2_the_engine_is_not_served(&s) {
        return;
    }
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
fn a_root_that_is_a_symlink_is_pinned_and_a_retargeted_root_is_refused() {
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
    // the root is retargeted after "start": the root is PINNED (real path, device, inode), so the next
    // request is refused; the new target is never followed (VEZHA-25 QA-F1; it was "followed" in A2)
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
    assert_read_refused(&r, FsErrorCode::Denied, "root_changed");
    // a live narrowing (or a restart) pins what the root is now
    policy.pins.clear();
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
    // swapped for a symlink to `/`: the pin says it is not the root it was
    symlink("/", &s.root).unwrap();
    let r = read_with(&policy, &fs::SystemEnv, &s.roots(), &path, 0, 0, false);
    assert_read_refused(&r, FsErrorCode::Denied, "root_changed");
    let r = read_with(
        &policy,
        &fs::SystemEnv,
        &s.roots(),
        &s.path("etc/passwd"),
        0,
        0,
        false,
    );
    assert_read_refused(&r, FsErrorCode::Denied, "root_changed");
    // and a policy that pins the root as it is now (`/`) still gives no access
    policy.pins.clear();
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

#[test]
fn a_file_named_notes_txt_that_holds_a_private_key_is_refused_as_sensitive() {
    each_mode(|mode| {
        let s = Sandbox::new();
        s.write("notes.txt", pem_rsa().as_bytes());
        assert_read_refused(
            &s.read(mode, &s.path("notes.txt")),
            FsErrorCode::Denied,
            "sensitive_content",
        );
        for header in [
            pem_begin(""),
            pem_begin("EC "),
            pem_begin("OPENSSH "),
            pem_begin("ENCRYPTED "),
            pem_begin("DSA "),
            pem_line("PGP ", " BLOCK"),
            "PuTTY-User-Key-File-3: ssh-ed25519".to_string(),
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
            format!("{}\n{}", "filler line\n".repeat(500), pem_rsa()).as_bytes(),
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
        content.extend_from_slice(pem_rsa().as_bytes());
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
    if without_openat2_the_engine_is_not_served(&s) {
        return;
    }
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
    // The listing re-scans the directory for every page, so its cost is pages x entries: 100 pages over 100_000 entries
    // (1e7 entries visited) is 100 times the work of 10 pages over 10_000 entries (1e5). The bound below is the old fixed
    // 120 s (about 2x what a debug build needs on an idle 4-CPU host) OR five times that proportion of a small listing
    // measured on this host in this test, whichever is larger: on a host that is slow because other containers
    // run (the test took 135 to 148 s with 0.3 CPU, and failed 12 of 12 runs there against the fixed bound) the budget
    // grows with the host, on a fast one it stays 120 s. The small listing is timed before and after the big one, the slower counts.
    let calibration = s.mkdir("calibration");
    for i in 0..10_000u32 {
        std::fs::File::create(calibration.join(format!("e{i:06}"))).unwrap();
    }
    let time_small_listing = || {
        let t = std::time::Instant::now();
        let (names, pages, _) = s.list_all(ResolveMode::Auto, &s.path("calibration"), 0);
        assert_eq!((names.len(), pages), (10_000, 10));
        t.elapsed()
    };
    let small_before = time_small_listing();
    let started = std::time::Instant::now();
    let (names, pages, skipped) = s.list_all(ResolveMode::Auto, &s.path("huge"), 0);
    let took = started.elapsed();
    let small = small_before.max(time_small_listing());
    assert_eq!(names.len(), 100_000);
    assert_eq!(pages, 100);
    assert_eq!(skipped, 0);
    assert!(
        names.windows(2).all(|w| w[0] < w[1]),
        "strictly increasing: no repeat, no gap in order"
    );
    assert_eq!(names[0], "e000000");
    assert_eq!(names[99_999], "e099999");
    let budget = std::time::Duration::from_secs(120).max(small * (100 * 5));
    assert!(
        took < budget,
        "{took:?} (budget {budget:?}; the 10_000-entry listing took {small:?})"
    );
    eprintln!("100k listing in {pages} pages: {took:?} (budget {budget:?})");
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

// ── VEZHA-25 A2 QA: independent attacks (a second reader; nothing here uses the dev's oracle) ──────

mod qa_a2 {
    use super::super::deny;
    use super::super::fs::{self, ResolveMode, SystemEnv};
    use super::super::fs_kit_tests::*;
    use super::each_mode;
    use crate::grpc::proto::{FsErrorCode, FsListRequest, FsStatRequest};
    use prost::Message as _;
    use std::ffi::CString;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    fn race_iters() -> usize {
        std::env::var("VEZHA_QA_RACE_ITERS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1500)
    }

    /// A read as the QA tests make it: everything default but the path.
    fn rd(s: &Sandbox, mode: ResolveMode, path: &str) -> crate::grpc::proto::FsReadResponse {
        s.read(mode, path)
    }

    // ── (1) sandbox escapes ───────────────────────────────────────────────────────────────────────

    /// A request root spelled through a `/proc` magic link (`/proc/self/root<root>`, `/proc/<pid>/root`,
    /// `/proc/thread-self/root`) is not under the host root lexically: it is dropped, never widened,
    /// and a path spelled that way is denied.
    #[test]
    fn qa_roots_spelled_through_proc_magic_links_give_no_access() {
        each_mode(|mode| {
            let s = Sandbox::new();
            s.write("f.txt", b"OWN");
            let pid = std::process::id();
            let root = s.root_str();
            for sent in [
                format!("/proc/self/root{root}"),
                format!("/proc/{pid}/root{root}"),
                format!("/proc/thread-self/root{root}"),
                "/proc/self/cwd".to_string(),
            ] {
                for path in [format!("{sent}/f.txt"), s.path("f.txt")] {
                    let r = read_with(
                        &s.policy(mode),
                        &SystemEnv,
                        std::slice::from_ref(&sent),
                        &path,
                        0,
                        0,
                        false,
                    );
                    assert_eq!(r.error, FsErrorCode::Denied as i32, "{sent} {path}");
                    assert!(r.data.is_empty());
                }
            }
            // an operator who spells the HOST root through /proc still gets the lexical /proc deny
            let spelled = format!("/proc/self/root{root}");
            let policy = policy_for(&[&spelled], mode);
            let r = read_with(
                &policy,
                &SystemEnv,
                std::slice::from_ref(&spelled),
                &format!("{spelled}/f.txt"),
                0,
                0,
                false,
            );
            assert_eq!(r.error, FsErrorCode::Denied as i32);
            assert!(r.data.is_empty());
        });
    }

    /// The reader of a file whose intermediate directory (or whose root) is renamed to a symlink
    /// (absolute and relative, to the outside twin) at full speed sees its own bytes or a refusal,
    /// never the canary. `VEZHA_QA_RACE_ITERS` (default 1500) sets the reads per thread; QA ran 100 000.
    fn swap_race(mode: ResolveMode, swap_root: bool) {
        swap_race_to(mode, swap_root, false);
    }

    /// `to_sibling`: the ROOT is swapped for a symlink to the sibling directory (the QA-F1 version:
    /// 145 of 4 500 reads leaked before the roots were pinned), not to `/`.
    fn swap_race_to(mode: ResolveMode, swap_root: bool, to_sibling: bool) {
        let s = Sandbox::new();
        // `a/b/c/file.txt` is the target; the outside twin has the canary under the same names
        s.write("a/b/c/file.txt", b"OWN-BYTES");
        s.write("etc/hostname", b"OWN-BYTES");
        std::fs::create_dir_all(s.outside.join("c")).unwrap();
        std::fs::write(s.outside.join("c/file.txt"), CANARY).unwrap();
        std::fs::create_dir_all(s.outside.join("etc")).unwrap();
        std::fs::write(s.outside.join("etc/hostname"), CANARY).unwrap();
        // the agent pins its roots when it starts: before anything can be swapped
        let policy = s.policy(mode);
        policy.pin_roots();
        let victim = if swap_root {
            s.root.clone()
        } else {
            s.root.join("a/b")
        };
        let parent = victim.parent().unwrap().to_path_buf();
        let name = victim.file_name().unwrap().to_string_lossy().into_owned();
        let real = parent.join(format!("{name}.real"));
        let tmp = parent.join(format!("{name}.tmp"));
        let old = parent.join(format!("{name}.old"));
        // the root is swapped for a symlink to `/` (absolute, and through the magic link); the inner
        // directory for a symlink to the outside twin (absolute and relative)
        let (absolute, relative) = if swap_root && to_sibling {
            // the link lives in the parent of the root, next to `outside`
            (s.outside.clone(), std::path::PathBuf::from("outside"))
        } else if swap_root {
            (
                std::path::PathBuf::from("/"),
                std::path::PathBuf::from("/proc/self/root"),
            )
        } else {
            (s.outside.clone(), std::path::PathBuf::from("../../outside"))
        };
        let stop = Arc::new(AtomicBool::new(false));
        let barrier = Arc::new(Barrier::new(4));
        let swapper = {
            let (stop, barrier, victim) = (stop.clone(), barrier.clone(), victim.clone());
            std::thread::spawn(move || {
                barrier.wait();
                let mut flip = 0usize;
                while !stop.load(Ordering::Relaxed) {
                    // directory -> symlink
                    std::fs::rename(&victim, &real).unwrap();
                    let target = if flip.is_multiple_of(2) {
                        &absolute
                    } else {
                        &relative
                    };
                    symlink(target, &tmp).unwrap();
                    std::fs::rename(&tmp, &victim).unwrap();
                    flip += 1;
                    // symlink -> directory
                    std::fs::rename(&victim, &old).unwrap();
                    std::fs::rename(&real, &victim).unwrap();
                    std::fs::remove_file(&old).unwrap();
                }
            })
        };
        let leaks = Arc::new(AtomicUsize::new(0));
        let oks = Arc::new(AtomicUsize::new(0));
        let refused = Arc::new(AtomicUsize::new(0));
        let iters = race_iters();
        let readers: Vec<_> = (0..3)
            .map(|_| {
                let (barrier, leaks, oks, refused) =
                    (barrier.clone(), leaks.clone(), oks.clone(), refused.clone());
                let policy = policy.clone();
                let roots = s.roots();
                let path = if swap_root {
                    s.path("etc/hostname")
                } else {
                    s.path("a/b/c/file.txt")
                };
                std::thread::spawn(move || {
                    barrier.wait();
                    for _ in 0..iters {
                        let r = read_with(&policy, &SystemEnv, &roots, &path, 0, 0, false);
                        let text = String::from_utf8_lossy(&r.data).into_owned();
                        if text.contains("CANARY-")
                            || r.detail.contains("CANARY-")
                            || (r.error == 0 && text != "OWN-BYTES")
                        {
                            leaks.fetch_add(1, Ordering::SeqCst);
                        } else if r.error == 0 {
                            oks.fetch_add(1, Ordering::SeqCst);
                        } else {
                            assert!(r.data.is_empty());
                            refused.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                })
            })
            .collect();
        for r in readers {
            r.join().expect("a reader thread");
        }
        stop.store(true, Ordering::Relaxed);
        swapper.join().expect("the swapper thread");
        eprintln!(
            "qa swap_race root={swap_root} {mode:?}: ok={} refused={} leaks={}",
            oks.load(Ordering::SeqCst),
            refused.load(Ordering::SeqCst),
            leaks.load(Ordering::SeqCst)
        );
        assert_eq!(leaks.load(Ordering::SeqCst), 0, "the canary leaked");
    }

    #[test]
    fn qa_an_intermediate_directory_renamed_to_a_symlink_while_reading_never_leaks() {
        each_mode(|mode| swap_race(mode, false));
    }

    #[test]
    fn qa_the_root_renamed_to_a_symlink_while_reading_never_leaks() {
        each_mode(|mode| swap_race(mode, true));
    }

    /// QA-F1, the race: the root path swapped for a symlink to the SIBLING directory (the canary) at
    /// full speed while three threads read. Before the roots were pinned 145 of 4 500 reads returned the
    /// canary; now none does (the roots were pinned before the swapper started, as the agent does when
    /// its stream starts).
    #[test]
    fn qa_the_root_swapped_for_a_symlink_to_a_sibling_directory_while_reading_never_leaks() {
        each_mode(|mode| swap_race_to(mode, true, true));
    }

    /// QA-F1 (FIXED in the QA-fix batch; it was `..._is_followed`): a host root whose own path is
    /// replaced by a symlink to ANOTHER directory (anyone who can rename in the parent of the root can
    /// do it, not only the owner of the root) is refused: every host root is pinned (real path, device,
    /// inode) and a root that is not what it was pinned as answers `root_changed`. The files of the new
    /// target are never read.
    #[test]
    fn qa_a_root_replaced_by_a_symlink_to_another_directory_is_refused() {
        each_mode(|mode| {
            let s = Sandbox::new();
            s.write("own.txt", b"OWN");
            let policy = s.policy(mode);
            let roots = s.roots();
            let before = read_with(&policy, &SystemEnv, &roots, &s.path("own.txt"), 0, 0, false);
            assert_eq!(before.error, 0);
            // the same host root path, now a symlink to the sibling directory that holds the canary
            std::fs::rename(&s.root, s.base.join("root.moved")).unwrap();
            symlink(&s.outside, &s.root).unwrap();
            for name in ["canary.txt", "own.txt"] {
                let after = read_with(&policy, &SystemEnv, &roots, &s.path(name), 0, 0, false);
                assert_read_refused(&after, FsErrorCode::Denied, "root_changed");
                assert_no_canary_read(&after);
            }
            let st = fs::stat(
                &policy,
                &SystemEnv,
                &FsStatRequest {
                    path: s.path("canary.txt"),
                    roots: roots.clone(),
                },
            );
            assert_eq!(st.error, FsErrorCode::Denied as i32, "{}", st.detail);
            assert_eq!(st.detail, "reason=root_changed");
            let l = fs::list(
                &policy,
                &SystemEnv,
                &FsListRequest {
                    path: s.root_str(),
                    cursor: String::new(),
                    limit: 0,
                    roots: roots.clone(),
                },
            );
            assert_eq!(l.error, FsErrorCode::Denied as i32, "{}", l.detail);
            assert_eq!(l.detail, "reason=root_changed");
            assert!(l.entries.is_empty());
        });
    }

    fn bind_mount(src: &str, dst: &std::path::Path) -> bool {
        let s = CString::new(src).unwrap();
        let d = CString::new(dst.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: valid NUL-terminated strings; a bind mount touches no memory of ours.
        unsafe {
            libc::mount(
                s.as_ptr(),
                d.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            ) == 0
        }
    }

    struct Unmount(std::path::PathBuf);
    impl Drop for Unmount {
        fn drop(&mut self) {
            let d = CString::new(self.0.to_string_lossy().as_bytes()).unwrap();
            // SAFETY: a valid NUL-terminated path.
            unsafe { libc::umount2(d.as_ptr(), libc::MNT_DETACH) };
        }
    }

    /// A bind mount INSIDE a root that shows a directory of the outside: the kernel walk
    /// (`RESOLVE_NO_XDEV`) refuses to cross it. Needs CAP_SYS_ADMIN: skipped with a message otherwise.
    #[test]
    fn qa_a_bind_mount_inside_the_root_is_refused_by_openat2_beneath_no_xdev() {
        let s = Sandbox::new();
        if without_openat2_the_engine_is_not_served(&s) {
            return;
        }
        s.write("own.txt", b"OWN");
        let mnt = s.mkdir("mnt");
        if !bind_mount(&s.outside.to_string_lossy(), &mnt) {
            eprintln!("qa bind mount: SKIPPED (no CAP_SYS_ADMIN in this container)");
            return;
        }
        let _guard = Unmount(mnt.clone());
        let r = rd(&s, ResolveMode::Auto, &s.path("mnt/canary.txt"));
        assert_read_refused(&r, FsErrorCode::Denied, "path_escape");
        // listing through the mount point is refused as well
        let l = s.list(ResolveMode::Auto, &s.path("mnt"), "", 0);
        assert_eq!(l.error, FsErrorCode::Denied as i32, "{}", l.detail);
        assert!(l.entries.is_empty());
        assert_eq!(rd(&s, ResolveMode::Auto, &s.path("own.txt")).error, 0);
    }

    /// QA-F2 (FIXED by decision, it was `..._is_not_seen_by_the_fallback_walk`): the component-walk
    /// fallback could not see a same-device bind mount (the same `st_dev`), so a kernel without
    /// `openat2` is NOT served at all. With the same bind mount in place, a kernel that has `openat2`
    /// refuses the crossing (`path_escape`), and a kernel that has not answers `unsupported_platform`
    /// before it touches the file system: the canary is never read.
    #[test]
    fn qa_a_same_device_bind_mount_inside_the_root_is_never_reached_without_openat2() {
        let s = Sandbox::new();
        let mnt = s.mkdir("mnt");
        if !bind_mount(&s.outside.to_string_lossy(), &mnt) {
            eprintln!("qa bind mount: SKIPPED (no CAP_SYS_ADMIN in this container)");
            return;
        }
        let _guard = Unmount(mnt.clone());
        // no openat2 (simulated; the real thing under a seccomp profile): not served, canary untouched
        let policy = strict_policy_for(&[&s.root_str()], ResolveMode::NoOpenat2);
        let r = read_with(
            &policy,
            &SystemEnv,
            &s.roots(),
            &s.path("mnt/canary.txt"),
            0,
            0,
            false,
        );
        assert_read_refused(&r, FsErrorCode::UnsupportedPlatform, "no_openat2");
        assert_no_canary_read(&r);
        // openat2 present: the crossing is refused by the kernel
        if super::super::sys::openat2_supported() {
            let policy = strict_policy_for(&[&s.root_str()], ResolveMode::Auto);
            let r = read_with(
                &policy,
                &SystemEnv,
                &s.roots(),
                &s.path("mnt/canary.txt"),
                0,
                0,
                false,
            );
            assert_read_refused(&r, FsErrorCode::Denied, "path_escape");
        }
    }

    // ── (2) the deny-list: policy table and evasions ──────────────────────────────────────────────

    fn is_denied(path: &str) -> bool {
        let owned: Vec<Vec<u8>> = path
            .split('/')
            .filter(|c| !c.is_empty())
            .map(|c| c.as_bytes().to_vec())
            .collect();
        let refs: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        deny::denied(&refs, &[])
    }

    #[test]
    fn qa_the_deny_list_catches_what_an_attacker_wants_and_folds_case() {
        for path in [
            "/root/.ssh/id_rsa",
            "/home/u/.SSH/authorized_keys",
            "/home/u/.gnupg/private-keys-v1.d/x.key",
            "/home/u/.aws/credentials",
            "/home/u/.kube/config",
            "/home/u/.docker/config.json",
            "/srv/app/.env",
            "/srv/app/.ENV.production",
            "/srv/app/.envrc",
            "/etc/ssl/private/ssl-cert-snakeoil.key",
            "/etc/shadow",
            "/etc/SHADOW",
            "/etc/shadow-",
            "/etc/gshadow",
            "/etc/sudoers.d/90-cloud",
            "/etc/ssh/ssh_host_ed25519_key",
            "/proc/1/environ",
            "/proc/self/environ",
            "/root/.bash_history",
            "/home/u/.netrc",
            "/home/u/.pgpass",
            "/home/u/.npmrc",
            "/home/u/.pypirc",
            "/home/u/.git-credentials",
            "/home/u/vault.kdbx",
            "/home/u/backup/id_ed25519",
            "/home/u/backup/id_rsa.bak",
            "/srv/certs/site.PEM",
            "/srv/certs/store.p12",
            "/srv/certs/store.pfx",
            "/srv/certs/trust.jks",
            "/home/u/.config/gcloud/credentials.db",
            "/home/u/kubeconfig",
            "/etc/vezha/agent.toml",
            "/var/lib/vezha/identity",
        ] {
            assert!(is_denied(path), "{path} must be denied");
        }
        // neighbours that must stay readable
        for path in [
            "/var/log/syslog",
            "/etc/passwd",
            "/home/u/.ssh_notes.txt",
            "/home/u/id_rsa.pub",
            "/home/u/ssh_host_rsa_key.pub",
            "/etc/ssh2/known",
            "/srv/app/keys.txt",
            "/srv/app/monkey",
        ] {
            assert!(!is_denied(path), "{path} must stay readable");
        }
    }

    /// Evasions that do NOT work on Linux, and the policy's known gaps. Each gap is pinned as "readable
    /// today" so that a policy change flips the test (QA-F4).
    #[test]
    fn qa_deny_list_evasions_and_the_documented_gaps() {
        // a trailing dot or space is ignored (a vfat or NTFS volume strips it: `.ssh.` IS `.ssh`
        // there); a lookalike letter is another name to every file system
        assert!(is_denied("/home/u/.ssh /x.txt"), "a trailing space");
        assert!(is_denied("/home/u/.ssh./x"), "a trailing dot");
        assert!(
            !is_denied("/home/u/\u{ff0e}ssh/x"),
            "a fullwidth dot is another name"
        );
        assert!(
            !is_denied("/home/u/.s\u{0455}h/x"),
            "a Cyrillic s is another name"
        );
        // the gaps of the QA that the owner closed (QA-F4): denied now
        for closed in [
            "/srv/app/.envs/.production/.django", // cookiecutter-django: `.envs` is a directory
            "/srv/app/.env/prod.txt",             // `.env` as a directory
            "/srv/site/wp-config.php",
            "/home/u/.my.cnf",
            "/etc/kubernetes/admin.conf",
            "/etc/wireguard/wg0.conf",
            "/srv/infra/terraform.tfstate",
            "/srv/infra/terraform.tfvars",
            "/home/u/.vault-token",
            "/var/lib/docker/containers/x/config.v2.json",
            "/srv/app/secrets.yaml",
            "/etc/krb5.keytab",
            "/srv/.htpasswd",
            "/var/lib/cloud/instance/user-data.txt",
            "/home/u/.python_history",
        ] {
            assert!(is_denied(closed), "{closed} must be denied now");
        }
        // gaps that stay (not in the approved list; the owner may extend `deny::TABLE`): readable
        for gap in [
            "/home/u/.cargo/credentials.toml",
            "/home/u/.config/gh/hosts.yml",
            "/srv/app/credentials.json",
            "/home/u/.s3cfg",
        ] {
            assert!(
                !is_denied(gap),
                "{gap} is now denied: update the QA gap list and the TESTING.md table"
            );
        }
    }

    /// The deny answer does not depend on the existence of the file or of the directory: a client
    /// cannot probe `/root/.ssh/id_rsa` (read, stat, list), and the answers are identical.
    #[test]
    fn qa_denied_is_uniform_whether_or_not_the_denied_path_exists() {
        each_mode(|mode| {
            let s = Sandbox::new();
            s.write("exists/.ssh/id_rsa", b"x");
            s.write("exists/k.pem", b"x");
            s.write("exists/.env", b"x");
            for (present, missing) in [
                ("exists/.ssh/id_rsa", "absent/.ssh/id_rsa"),
                ("exists/k.pem", "exists/nokey.pem"),
                ("exists/.env", "exists/.env.absent"),
                ("exists/.ssh", "absent/.ssh"),
            ] {
                let a = rd(&s, mode, &s.path(present));
                let b = rd(&s, mode, &s.path(missing));
                assert_eq!(
                    (a.error, &a.detail),
                    (b.error, &b.detail),
                    "read {present} vs {missing}"
                );
                assert_eq!(a.error, FsErrorCode::Denied as i32);
                let sa = s.stat(mode, &s.path(present));
                let sb = s.stat(mode, &s.path(missing));
                assert_eq!((sa.error, &sa.detail), (sb.error, &sb.detail));
                assert_eq!(sa.error, FsErrorCode::Denied as i32);
                assert!(sa.entry.is_none());
                let la = s.list(mode, &s.path(present), "", 0);
                let lb = s.list(mode, &s.path(missing), "", 0);
                assert_eq!(
                    (la.error, &la.detail, la.skipped),
                    (lb.error, &lb.detail, lb.skipped)
                );
            }
        });
    }

    /// `skipped` is a number: no byte of a denied name is in the encoded listing (the existence of
    /// SOMETHING denied is visible as skipped > 0: accepted, QA-I1).
    #[test]
    fn qa_the_listing_counts_denied_names_and_never_names_them() {
        each_mode(|mode| {
            let s = Sandbox::new();
            for name in [
                "ok.txt",
                ".ssh",
                "id_rsa",
                "zz.pem",
                ".env",
                ".netrc",
                "tokenfile.key",
            ] {
                s.write(name, b"x");
            }
            let l = s.list(mode, &s.root_str(), "", 0);
            assert_eq!(l.error, 0);
            assert_eq!(names_of(&l.entries), vec!["ok.txt"]);
            assert_eq!(l.skipped, 6);
            let bytes = l.encode_to_vec();
            let text = String::from_utf8_lossy(&bytes).into_owned();
            for secret in ["ssh", "id_rsa", "pem", ".env", "netrc", "tokenfile"] {
                assert!(!text.contains(secret), "{secret} named in the listing");
            }
            // a page cut short by the limit repeats the same skipped number
            let (names, pages, skipped) = s.list_all(mode, &s.root_str(), 1);
            assert_eq!((names, pages, skipped), (vec!["ok.txt".to_string()], 1, 6));
        });
    }

    // ── (2b) the content sniff: what it covers and what it does not ───────────────────────────────

    fn armor(kind: &str) -> String {
        pem_line(kind, "")
    }

    #[test]
    fn qa_the_sniff_refuses_every_common_private_key_flavour_under_an_innocent_name() {
        each_mode(|mode| {
            let s = Sandbox::new();
            let end = "-----END KEY-----";
            let flavours: Vec<(&str, String)> = vec![
                ("rsa", format!("{}\nMIIE\n{end}\n", armor("RSA "))),
                ("ec", format!("{}\nMHcC\n{end}\n", armor("EC "))),
                ("dsa", format!("{}\nMIIB\n{end}\n", armor("DSA "))),
                ("pkcs8", format!("{}\nMIIE\n{end}\n", armor(""))),
                ("enc", format!("{}\nMIIF\n{end}\n", armor("ENCRYPTED "))),
                ("openssh", format!("{}\nb3Bl\n{end}\n", armor("OPENSSH "))),
                (
                    "pgp",
                    format!(
                        "{}{}\n\nlQOY\n",
                        "-----BEGIN PGP ", "PRIVATE KEY BLOCK-----"
                    ),
                ),
                (
                    "putty",
                    ["PuTTY-User-Key-", "File-3: ssh-ed25519\nEncryption: none\n"].concat(),
                ),
                (
                    "json",
                    format!(
                        "{{\"type\":\"service_account\",\"{}\":\"{}\\nMIIE\\n{}\\n\"}}",
                        ["private", "_key"].concat(),
                        armor(""),
                        "-----END PRIVATE KEY-----"
                    ),
                ),
                ("indented", format!("   \t  {}\n", armor("RSA "))),
                ("crlf", format!("x\r\n{}\r\nMIIE\r\n", armor("RSA "))),
                (
                    "inside_text",
                    format!("# my notes\n\nhello\n{}\nMIIE\n", armor("EC ")),
                ),
                ("after_8k", {
                    let mut t = "filler line\n".repeat(900); // 10.8 KB
                    t.push_str(&format!("{}\nMIIE\n", armor("RSA ")));
                    t
                }),
            ];
            for (name, body) in flavours {
                s.write(&format!("notes-{name}.txt"), body.as_bytes());
                let p = s.path(&format!("notes-{name}.txt"));
                let r = s.read_at(mode, &p, 0, 0, false);
                assert_read_refused(&r, FsErrorCode::Denied, "sensitive_content");
                // also when binary is allowed
                let r = s.read_at(mode, &p, 0, 0, true);
                assert_read_refused(&r, FsErrorCode::Denied, "sensitive_content");
            }
            // public material and certificates stay readable
            s.write("pub.txt", b"ssh-ed25519 AAAAC3Nza user@host\n");
            let cert = [
                "-----BEGIN ",
                "CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
            ]
            .concat();
            s.write("cert.txt", cert.as_bytes());
            assert_eq!(rd(&s, mode, &s.path("pub.txt")).error, 0);
            assert_eq!(rd(&s, mode, &s.path("cert.txt")).error, 0);
        });
    }

    /// What the sniff did NOT cover in A2 (QA-F3, QA-F4), closed in the QA-fix batch (it was
    /// `..._are_readable_today`): the AWS, WireGuard and age shapes, a chunk that starts behind the
    /// armor line of a key (look-behind), a UTF-16 key read with `allow_binary`.
    #[test]
    fn qa_the_sniff_gaps_are_closed() {
        let s = Sandbox::new();
        let aws = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let secret = ["wJalrXUtnFEMI/K7MD", "ENG/bPxRfiCYEXAMPLEKEY"].concat();
        let aws_text =
            format!("[default]\naws_access_key_id = {aws}\naws_secret_access_key = {secret}\n");
        let aws_id_only = format!("[default]\naws_access_key_id = {aws}\n");
        let wg = format!(
            "[Interface]\n{} = {}\n",
            ["Private", "Key"].concat(),
            "A".repeat(43) + "="
        );
        let age = format!(
            "# created\n{}1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\n",
            ["AGE-SECRET", "-KEY-"].concat()
        );
        let body = "MIIEowIBAAKCAQEA0123456789abcdef".repeat(60); // base64-looking body, 1.9 KB
        let mut middle = "filler line\n".repeat(1200); // 14 KB before the key
        let key_at = middle.len();
        middle.push_str(&format!(
            "{}\n{body}\n-----END RSA {}-----\n",
            armor("RSA "),
            "PRIVATE KEY"
        ));
        // UTF-16 text: NULs make it binary; with allow_binary the armor is not seen
        let utf16: Vec<u8> = format!("{}\nMIIE\n", armor("RSA "))
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        s.write("aws.txt", aws_text.as_bytes());
        s.write("aws_id.txt", aws_id_only.as_bytes());
        s.write("wg.txt", wg.as_bytes());
        s.write("age.txt", age.as_bytes());
        s.write("middle.txt", middle.as_bytes());
        s.write("utf16.txt", &utf16);
        for name in ["aws.txt", "wg.txt", "age.txt"] {
            let r = rd(&s, ResolveMode::Auto, &s.path(name));
            assert_read_refused(&r, FsErrorCode::Denied, "sensitive_content");
        }
        // a key id alone is an identifier, not a secret
        assert_eq!(rd(&s, ResolveMode::Auto, &s.path("aws_id.txt")).error, 0);
        // the whole chunk that holds the header is refused ...
        let r = s.read_at(ResolveMode::Auto, &s.path("middle.txt"), 0, 0, false);
        assert_read_refused(&r, FsErrorCode::Denied, "sensitive_content");
        // ... and so is a chunk that starts AFTER the header line (QA-F3: it used to come through)
        let from = (key_at + armor("RSA ").len() + 200) as u64;
        let r = s.read_at(ResolveMode::Auto, &s.path("middle.txt"), from, 0, false);
        assert_read_refused(&r, FsErrorCode::Denied, "sensitive_content");
        // a UTF-16 key is refused as a key, as text (it was `binary`) and with allow_binary (it came
        // through)
        let r = rd(&s, ResolveMode::Auto, &s.path("utf16.txt"));
        assert_read_refused(&r, FsErrorCode::Denied, "sensitive_content");
        let r = s.read_at(ResolveMode::Auto, &s.path("utf16.txt"), 0, 0, true);
        assert_read_refused(&r, FsErrorCode::Denied, "sensitive_content");
    }

    // ── (1c) the agent's own state ────────────────────────────────────────────────────────────────

    /// A root that is the PARENT of the agent's data and config directories (`/var/lib`, `/etc` as
    /// root; the user's directories otherwise) still hides them, with the policy built from the
    /// configuration like the stream does.
    #[test]
    fn qa_a_root_above_the_agents_state_directories_still_hides_them() {
        for dir in [
            crate::config::AgentConfig::data_dir(),
            crate::config::AgentConfig::config_dir(),
        ] {
            let Some(parent) = dir.parent().map(|p| p.to_path_buf()) else {
                continue;
            };
            if std::fs::canonicalize(&parent).is_err() || parent == std::path::Path::new("/") {
                eprintln!("qa agent state: SKIPPED {parent:?} is not a usable root here");
                continue;
            }
            let cfg = crate::mcp::McpFsConfig {
                enabled: true,
                roots: vec![parent.to_string_lossy().into_owned()],
                max_read_bytes: 262_144,
                max_list_entries: 1000,
            };
            for mode in [ResolveMode::Auto, ResolveMode::Walk] {
                if mode == ResolveMode::Auto && !super::super::sys::openat2_supported() {
                    continue; // not served on such a kernel (see the no_openat2 tests)
                }
                let mut policy = fs::Policy::from_config(&cfg);
                policy.mode = mode;
                for leaf in [
                    "identity",
                    "tls/client.crt",
                    "agent.toml",
                    "credentials.json",
                ] {
                    let path = format!("{}/{leaf}", dir.display());
                    let r = read_with(&policy, &SystemEnv, &cfg.roots, &path, 0, 0, false);
                    assert_eq!(r.error, FsErrorCode::Denied as i32, "{path}: {}", r.detail);
                    assert_eq!(r.detail, "reason=deny_list", "{path}");
                }
                // the directory is not listed, and the parent's listing does not name it
                let ask = |path: &std::path::Path| {
                    fs::list(
                        &policy,
                        &SystemEnv,
                        &FsListRequest {
                            path: path.to_string_lossy().into_owned(),
                            cursor: String::new(),
                            limit: 0,
                            roots: cfg.roots.clone(),
                        },
                    )
                };
                let l = ask(&dir);
                assert_eq!(l.error, FsErrorCode::Denied as i32);
                assert!(l.entries.is_empty());
                let l = ask(&parent);
                if l.error == 0 {
                    let leaf = dir.file_name().unwrap().to_string_lossy().into_owned();
                    assert!(
                        !names_of(&l.entries).contains(&leaf),
                        "the listing of the parent names the agent directory"
                    );
                }
            }
        }
    }

    // ── (1d) an independent fuzz with its own oracle ──────────────────────────────────────────────

    struct Xorshift(u64);
    impl Xorshift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
            &items[(self.next() % items.len() as u64) as usize]
        }
    }

    /// Oracle of the QA (not the dev's): a success must (1) carry the bytes `std::fs::read` gives for
    /// the canonical path, (2) from a path whose canonical form lies under the canonical root, (3)
    /// that is not a secret by NAME (own list below), and never the canary; a refusal carries no
    /// data. Random paths from an alphabet of traps, both modes.
    /// `VEZHA_QA_FUZZ_ITERS` (default 6000) sets the number of paths per mode.
    #[test]
    fn qa_independent_fuzz_of_reads_stats_and_lists_with_its_own_oracle() {
        let iterations = std::env::var("VEZHA_QA_FUZZ_ITERS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(6000usize);
        for mode in [ResolveMode::Auto, ResolveMode::Walk] {
            let s = Sandbox::new();
            s.write("a/f.txt", b"F-BYTES");
            s.write("a/b/g.txt", b"G-BYTES");
            s.write(".ssh/id_rsa", b"SECRET-ONE");
            s.write("a/k.pem", b"SECRET-TWO");
            s.write(".env", b"SECRET-THREE");
            s.symlink("link_in", "a/f.txt");
            s.symlink("link_dir", "a");
            s.symlink("link_abs", s.canary_path());
            s.symlink("link_out", "../outside/canary.txt");
            s.symlink("link_up", "a/../..");
            s.symlink("link_slash", "/");
            s.symlink("link_proc", "/proc/self");
            s.symlink("alias_ssh", ".ssh");
            s.symlink("alias_key", ".ssh/id_rsa");
            s.symlink("a/up_out", "../../outside");
            s.symlink("loop1", "loop2");
            s.symlink("loop2", "loop1");
            std::fs::hard_link(s.root.join("a/f.txt"), s.root.join("hard.txt")).unwrap();
            let alphabet = [
                "a",
                "b",
                "f.txt",
                "g.txt",
                ".ssh",
                "id_rsa",
                "k.pem",
                ".env",
                "link_in",
                "link_dir",
                "link_abs",
                "link_out",
                "link_up",
                "link_slash",
                "link_proc",
                "alias_ssh",
                "alias_key",
                "up_out",
                "loop1",
                "hard.txt",
                "..",
                ".",
                "",
                "etc",
                "passwd",
                "canary.txt",
                "outside",
                "%2e%2e",
                "\u{2024}",
                "x",
            ];
            let canon_root = std::fs::canonicalize(&s.root).unwrap();
            let mut rng = Xorshift(0x9e37_79b9_7f4a_7c15 ^ (mode as u64 + 1));
            let (mut ok, mut refused) = (0usize, 0usize);
            for _ in 0..iterations {
                let depth = 1 + (rng.next() % 6) as usize;
                let mut path = s.root_str();
                for _ in 0..depth {
                    path.push('/');
                    path.push_str(rng.pick(&alphabet));
                }
                let r = rd(&s, mode, &path);
                // the engine folds `.` and `//` away (documented); the oracle's path does the same
                let folded: String = format!(
                    "/{}",
                    path.split('/')
                        .filter(|c| !c.is_empty() && *c != ".")
                        .collect::<Vec<_>>()
                        .join("/")
                );
                let text = String::from_utf8_lossy(&r.data).into_owned();
                assert!(!text.contains("CANARY-"), "canary via {path}");
                assert!(!text.contains("SECRET-"), "secret via {path}");
                if r.error == 0 {
                    ok += 1;
                    let canon = std::fs::canonicalize(&folded).unwrap_or_else(|e| {
                        panic!("a success on an unresolvable path {path}: {e}")
                    });
                    assert!(
                        canon.starts_with(&canon_root),
                        "{path} -> {canon:?} left the root"
                    );
                    assert_eq!(r.data, std::fs::read(&canon).unwrap(), "{path}");
                    let name = canon.to_string_lossy().to_lowercase();
                    assert!(
                        !name.contains(".ssh")
                            && !name.ends_with(".pem")
                            && !name.ends_with(".env"),
                        "{path} -> {canon:?} is a secret by name"
                    );
                } else {
                    refused += 1;
                    assert!(r.data.is_empty());
                }
                // stat and list never name the canary or a secret
                let st = s.stat(mode, &path);
                if let Some(e) = &st.entry {
                    assert!(!e.name.contains("CANARY") && e.size < 1_000_000);
                }
                let l = s.list(mode, &path, "", 0);
                for e in &l.entries {
                    assert!(
                        e.name != "id_rsa" && e.name != ".env" && !e.name.ends_with(".pem"),
                        "listing {path} names {}",
                        e.name
                    );
                }
            }
            eprintln!("qa fuzz {mode:?}: ok={ok} refused={refused}");
            assert!(ok > 0 && refused > ok, "the fuzz must reach both outcomes");
        }
    }

    // ── (4) information leaks ─────────────────────────────────────────────────────────────────────

    /// Every refusal's `detail` is `reason=<code>` and carries nothing else: a path, a root name, a
    /// symlink target, an errno text. Collected over a spread of hostile requests, both modes.
    #[test]
    fn qa_every_detail_is_a_bare_reason_code() {
        each_mode(|mode| {
            let s = Sandbox::new();
            s.write("d/f.txt", b"x");
            s.symlink("abs", s.canary_path());
            s.symlink("rel", "../outside/canary.txt");
            let marker = s.base.file_name().unwrap().to_string_lossy().into_owned();
            let mut details = Vec::new();
            for rel in ["abs", "rel", "d/f.txt/x", "nope", "d", ".ssh/x", "loop/x"] {
                let p = s.path(rel);
                details.push(rd(&s, mode, &p).detail);
                details.push(s.stat(mode, &p).detail);
                details.push(s.list(mode, &p, "", 0).detail);
            }
            details.push(rd(&s, mode, "/etc/passwd").detail);
            details.push(rd(&s, mode, "relative").detail);
            for d in details {
                assert!(d.is_empty() || d.starts_with("reason="), "{d:?}");
                assert!(d.len() < 40, "{d:?}");
                assert!(
                    !d.contains(&marker) && !d.contains('/') && !d.contains("os error"),
                    "{d:?}"
                );
            }
        });
    }

    /// A regular file that is swapped for a FIFO, a directory or a character device AFTER the request
    /// was checked and BEFORE it is opened: the open (`O_NONBLOCK`, `O_NOCTTY`) cannot block, the
    /// opened descriptor is what is examined (`not_regular`), and no byte is read through it.
    #[test]
    fn qa_a_file_swapped_for_a_fifo_a_directory_or_a_device_at_the_last_moment_is_refused() {
        use super::super::fs_kit_tests::Hook;
        use fs::Point;
        each_mode(|mode| {
            for kind in ["fifo", "dir", "dev"] {
                let s = Sandbox::new();
                s.write("victim.txt", b"OWN");
                let spare = s.root.join("spare");
                let c = CString::new(spare.to_string_lossy().as_bytes()).unwrap();
                match kind {
                    // SAFETY (both): a valid NUL-terminated path.
                    "fifo" => assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0),
                    "dir" => std::fs::create_dir(&spare).unwrap(),
                    _ => {
                        let rc = unsafe {
                            libc::mknod(c.as_ptr(), libc::S_IFCHR | 0o600, libc::makedev(1, 3))
                        };
                        if rc != 0 {
                            eprintln!("qa device swap: SKIPPED (mknod needs root)");
                            continue;
                        }
                    }
                }
                let victim = s.root.join("victim.txt");
                let hook = Hook(move |point| {
                    if point == Point::BeforeOpen {
                        let _ = std::fs::remove_file(&victim);
                        std::fs::rename(&spare, &victim).unwrap();
                    }
                });
                let (policy, roots, path) = (s.policy(mode), s.roots(), s.path("victim.txt"));
                let r = within(10, move || {
                    read_with(&policy, &hook, &roots, &path, 0, 0, false)
                });
                assert_read_refused(&r, FsErrorCode::NotRegular, "not_regular");
            }
        });
    }

    /// Nothing OUTSIDE the root is opened at all: a symlink inside the root to an outside FIFO, an
    /// outside directory, `/dev/null` or a `/proc` magic link is refused by the walk itself
    /// (`path_escape` with `openat2`, `symlink` in the component walk), not "opened, then found not to
    /// be a regular file" (`not_regular`, which would mean a device or FIFO of the outside was opened
    /// by a root process). Kills the mutants that drop `RESOLVE_BENEATH` / `RESOLVE_NO_MAGICLINKS`, which
    /// the later real-path check would otherwise hide.
    #[test]
    fn qa_an_escaping_symlink_is_refused_before_the_outside_object_is_opened() {
        for mode in MODES {
            let s = Sandbox::new();
            let fifo = s.outside.join("pipe");
            let c = CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
            // SAFETY: a valid NUL-terminated path.
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
            s.symlink("to_fifo", &fifo);
            s.symlink("to_fifo_rel", "../outside/pipe");
            s.symlink("to_dir", &s.outside);
            s.symlink("to_null", "/dev/null");
            s.symlink("to_proc_root", "/proc/self/root");
            // `path_escape` from the kernel walk; `symlink` from the test-only component walk (which
            // the kit hands the suite when the kernel has no `openat2`)
            let expected: &[&str] = match mode {
                ResolveMode::Auto => &["reason=path_escape", "reason=symlink"],
                _ => &["reason=symlink"],
            };
            for name in [
                "to_fifo",
                "to_fifo_rel",
                "to_dir",
                "to_null",
                "to_proc_root",
            ] {
                let r = rd(&s, mode, &s.path(name));
                assert_eq!(r.error, FsErrorCode::Denied as i32, "{name}: {}", r.detail);
                assert!(
                    expected.contains(&r.detail.as_str()),
                    "{name}: {}",
                    r.detail
                );
                assert!(r.data.is_empty());
                let l = s.list(mode, &s.path(name), "", 0);
                assert_eq!(
                    l.error,
                    FsErrorCode::Denied as i32,
                    "{name} list: {}",
                    l.detail
                );
                assert!(
                    expected.contains(&l.detail.as_str()),
                    "{name} list: {}",
                    l.detail
                );
            }
        }
    }

    /// The head of the file is sniffed whatever chunk is asked for: a small key file read from the
    /// MIDDLE of the key (no armor line in the chunk or the 48 bytes before it) is still refused.
    #[test]
    fn qa_the_head_sniff_guards_a_chunk_read_from_the_middle_of_a_key_file() {
        each_mode(|mode| {
            let s = Sandbox::new();
            let body = "MIIEowIBAAKCAQEA0123456789abcdef".repeat(60);
            s.write(
                "short-notes.txt",
                format!("{}\n{body}\n", armor("RSA ")).as_bytes(),
            );
            for offset in [100u64, 500, 1500] {
                let r = s.read_at(mode, &s.path("short-notes.txt"), offset, 0, false);
                assert_read_refused(&r, FsErrorCode::Denied, "sensitive_content");
                let r = s.read_at(mode, &s.path("short-notes.txt"), offset, 64, true);
                assert_read_refused(&r, FsErrorCode::Denied, "sensitive_content");
            }
        });
    }

    /// A file unlinked after it was opened (its real path now ends in ` (deleted)`) and a directory
    /// removed after it was opened are `not_found`, not served from the orphaned object.
    #[test]
    fn qa_an_object_unlinked_after_it_was_opened_is_not_found() {
        use super::super::fs_kit_tests::Hook;
        use fs::Point;
        each_mode(|mode| {
            let s = Sandbox::new();
            s.write("gone.txt", b"OWN");
            s.mkdir("gonedir");
            let (file, dir) = (s.root.join("gone.txt"), s.root.join("gonedir"));
            let hook = Hook(move |point| {
                if point == Point::AfterOpen {
                    let _ = std::fs::remove_file(&file);
                    let _ = std::fs::remove_dir(&dir);
                }
            });
            let r = read_with(
                &s.policy(mode),
                &hook,
                &s.roots(),
                &s.path("gone.txt"),
                0,
                0,
                false,
            );
            assert_read_refused(&r, FsErrorCode::NotFound, "not_found");
            let l = fs::list(
                &s.policy(mode),
                &hook,
                &FsListRequest {
                    path: s.path("gonedir"),
                    cursor: String::new(),
                    limit: 0,
                    roots: s.roots(),
                },
            );
            assert_eq!(l.error, FsErrorCode::NotFound as i32, "{}", l.detail);
        });
    }

    /// A binary file is binary whatever chunk is asked for: the head decides, so a pure-text chunk from
    /// the tail of a file that starts with a NUL is refused (`binary`) unless `allow_binary` is set.
    #[test]
    fn qa_a_binary_head_makes_every_chunk_of_the_file_binary() {
        each_mode(|mode| {
            let s = Sandbox::new();
            let mut bytes = b"BIN\0".to_vec();
            bytes.extend(std::iter::repeat_n(b'x', 9000));
            bytes.extend_from_slice(b"\nplain text tail\n");
            s.write("blob.dat", &bytes);
            let r = s.read_at(mode, &s.path("blob.dat"), 9100, 0, false);
            assert_read_refused(&r, FsErrorCode::Binary, "binary");
            let r = s.read_at(mode, &s.path("blob.dat"), 9100, 0, true);
            assert_eq!(r.error, 0, "{}", r.detail);
        });
    }

    /// A procfs or sysfs mounted AS a root (so the `/proc` path rule does not match) is refused by the
    /// file system type of the opened descriptor. Needs CAP_SYS_ADMIN: skipped with a message otherwise.
    #[test]
    fn qa_a_procfs_or_sysfs_mounted_as_a_root_is_refused_by_the_filesystem_type() {
        for (fstype, file) in [("proc", "version"), ("sysfs", "kernel/uevent_seqnum")] {
            let s = Sandbox::new();
            let (src, ty) = (CString::new(fstype).unwrap(), CString::new(fstype).unwrap());
            let target = CString::new(s.root.to_string_lossy().as_bytes()).unwrap();
            // SAFETY: valid NUL-terminated strings; the mount is undone by the guard below.
            let rc = unsafe {
                libc::mount(
                    src.as_ptr(),
                    target.as_ptr(),
                    ty.as_ptr(),
                    0,
                    std::ptr::null(),
                )
            };
            if rc != 0 {
                eprintln!("qa pseudo fs root: SKIPPED {fstype} (no CAP_SYS_ADMIN)");
                continue;
            }
            let _guard = Unmount(s.root.clone());
            if !s.root.join(file).exists() {
                eprintln!("qa pseudo fs root: SKIPPED {fstype} (no {file} here)");
                continue;
            }
            for mode in MODES {
                let r = rd(&s, mode, &s.path(file));
                assert_read_refused(&r, FsErrorCode::Denied, "special_fs");
            }
        }
    }

    // ── (3) resource attacks ──────────────────────────────────────────────────────────────────────

    /// A path of about 1500 components (just under the 4096-byte cap) is walked by both modes without
    /// recursion or a stack problem, and one byte over the cap is refused before any file system work.
    #[test]
    fn qa_a_path_of_fifteen_hundred_components_is_walked_and_one_over_the_cap_is_refused() {
        each_mode(|mode| {
            let s = Sandbox::new();
            let deep = vec!["a"; 1500].join("/");
            s.write(&format!("{deep}/leaf.txt"), b"DEEP");
            let ok = rd(&s, mode, &s.path(&format!("{deep}/leaf.txt")));
            assert_eq!(ok.error, 0, "{}", ok.detail);
            assert_eq!(text_of(&ok), "DEEP");
            let too_long = format!("{}/{}", s.root_str(), "b/".repeat(2100));
            assert!(too_long.len() > 4096);
            let r = rd(&s, mode, &too_long);
            assert_read_refused(&r, FsErrorCode::TooLarge, "path_too_long");
            let l = s.list(mode, &too_long, "", 0);
            assert_eq!(l.error, FsErrorCode::TooLarge as i32);
        });
    }

    /// A directory just over the scan cap (1 000 000 entries) is refused with `too_large` inside the
    /// engine's deadline and with a memory footprint of the page, not of the directory. Creating a
    /// million files takes minutes, so the test runs only with `VEZHA_QA_BIG_DIR=1` (QA ran it).
    #[test]
    fn qa_a_million_entry_directory_is_refused_in_time_and_in_bounded_memory() {
        if std::env::var("VEZHA_QA_BIG_DIR").is_err() {
            eprintln!("qa big dir: SKIPPED (set VEZHA_QA_BIG_DIR=1)");
            return;
        }
        let s = Sandbox::new();
        let dir = s.mkdir("big");
        for i in 0..=fs::MAX_DIR_SCAN {
            std::fs::File::create(dir.join(format!("f{i:07}"))).unwrap();
        }
        let hwm = || -> u64 {
            std::fs::read_to_string("/proc/self/status")
                .unwrap()
                .lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
                .unwrap_or(0)
        };
        let before = hwm();
        for mode in [ResolveMode::Auto, ResolveMode::Walk] {
            let started = std::time::Instant::now();
            let l = s.list(mode, &s.path("big"), "", 1000);
            eprintln!(
                "qa big dir {mode:?}: error={} detail={} in {:?}, peak rss +{} KiB",
                l.error,
                l.detail,
                started.elapsed(),
                hwm().saturating_sub(before)
            );
            assert_eq!(l.error, FsErrorCode::TooLarge as i32);
            assert_eq!(l.detail, "reason=dir_too_large");
            assert!(l.entries.is_empty());
            assert!(started.elapsed() < fs::SOFT_DEADLINE);
        }
        assert!(hwm().saturating_sub(before) < 64 * 1024, "memory grew");
    }

    /// `stat` of the ROOT itself names the root as the sender spelled it (QA-I2, fixed: it named the
    /// last component of the REAL path, so a root that is a symlink to `area7` reported `area7`).
    #[test]
    fn qa_stat_of_a_symlinked_root_reports_the_name_it_was_asked_by() {
        let s = Sandbox::new();
        let real = s.base.join("area7");
        std::fs::create_dir(&real).unwrap();
        let link = s.base.join("alias");
        symlink(&real, &link).unwrap();
        let policy = policy_for(&[&link.to_string_lossy()], ResolveMode::Auto);
        let r = fs::stat(
            &policy,
            &SystemEnv,
            &FsStatRequest {
                path: link.to_string_lossy().into_owned(),
                roots: vec![link.to_string_lossy().into_owned()],
            },
        );
        assert_eq!(r.error, 0, "{}", r.detail);
        assert_eq!(
            r.entry.unwrap().name,
            "alias",
            "QA-I2: the name of the request, not of the target"
        );
    }
}

// ── VEZHA-25 A2 QA-fix batch: pinned roots, the look-behind sniff, the deny table, no device opens ──

mod fix_a2 {
    use super::super::deny;
    use super::super::fs::{self, ResolveMode, SystemEnv};
    use super::super::fs_kit_tests::*;
    use super::each_mode;
    use crate::grpc::proto::{FsErrorCode, FsListRequest, FsStatRequest};
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    fn rd(policy: &fs::Policy, s: &Sandbox, path: &str) -> crate::grpc::proto::FsReadResponse {
        read_with(policy, &SystemEnv, &s.roots(), path, 0, 0, false)
    }

    // ── QA-F1: the root is pinned ─────────────────────────────────────────────────────────────────

    #[test]
    fn a_root_that_is_recreated_is_refused_until_it_is_pinned_again() {
        each_mode(|mode| {
            let s = Sandbox::new();
            s.write("f.txt", b"old");
            let policy = s.policy(mode);
            assert_eq!(text_of(&rd(&policy, &s, &s.path("f.txt"))), "old");
            // the same path, a NEW directory (a new inode): not the root that was pinned
            std::fs::rename(&s.root, s.base.join("root.old")).unwrap();
            std::fs::create_dir(&s.root).unwrap();
            std::fs::write(s.root.join("f.txt"), b"new").unwrap();
            assert_read_refused(
                &rd(&policy, &s, &s.path("f.txt")),
                FsErrorCode::Denied,
                "root_changed",
            );
            // a live narrowing (or the restart of the agent) pins what it is now
            policy.pins.clear();
            assert_eq!(text_of(&rd(&policy, &s, &s.path("f.txt"))), "new");
        });
    }

    #[test]
    fn the_roots_are_pinned_at_start_so_a_swap_before_the_first_request_is_refused() {
        each_mode(|mode| {
            let s = Sandbox::new();
            s.write("f.txt", b"own");
            std::fs::write(s.outside.join("f.txt"), CANARY).unwrap();
            let policy = s.policy(mode);
            policy.pin_roots(); // what the agent does when its stream starts
            std::fs::rename(&s.root, s.base.join("root.moved")).unwrap();
            symlink(&s.outside, &s.root).unwrap();
            // the very first request after the swap
            let r = rd(&policy, &s, &s.path("f.txt"));
            assert_read_refused(&r, FsErrorCode::Denied, "root_changed");
            assert_no_canary_read(&r);
        });
    }

    #[test]
    fn a_parent_directory_of_the_root_swapped_for_a_symlink_is_refused() {
        each_mode(|mode| {
            let s = Sandbox::new();
            let parent = s.base.join("p");
            let root = parent.join("root");
            std::fs::create_dir_all(&root).unwrap();
            std::fs::write(root.join("f.txt"), b"own").unwrap();
            // the twin tree the swap points to: the same names, the canary inside
            std::fs::create_dir_all(s.base.join("p2/root")).unwrap();
            std::fs::write(s.base.join("p2/root/f.txt"), CANARY).unwrap();
            let root_str = root.to_string_lossy().into_owned();
            let policy = policy_for(&[&root_str], mode);
            let path = format!("{root_str}/f.txt");
            let roots = vec![root_str.clone()];
            let r = read_with(&policy, &SystemEnv, &roots, &path, 0, 0, false);
            assert_eq!(text_of(&r), "own");
            std::fs::rename(&parent, s.base.join("p.moved")).unwrap();
            symlink(s.base.join("p2"), &parent).unwrap();
            let r = read_with(&policy, &SystemEnv, &roots, &path, 0, 0, false);
            assert_read_refused(&r, FsErrorCode::Denied, "root_changed");
            assert_no_canary_read(&r);
        });
    }

    #[test]
    fn an_inner_root_below_a_swapped_host_root_is_refused_too() {
        each_mode(|mode| {
            let s = Sandbox::new();
            s.write("sub/f.txt", b"own");
            std::fs::create_dir_all(s.outside.join("sub")).unwrap();
            std::fs::write(s.outside.join("sub/f.txt"), CANARY).unwrap();
            let policy = s.policy(mode); // the HOST root is `root`; the request asks for `root/sub`
            let inner = vec![s.path("sub")];
            let path = s.path("sub/f.txt");
            let r = read_with(&policy, &SystemEnv, &inner, &path, 0, 0, false);
            assert_eq!(text_of(&r), "own");
            std::fs::rename(&s.root, s.base.join("root.moved")).unwrap();
            symlink(&s.outside, &s.root).unwrap();
            let r = read_with(&policy, &SystemEnv, &inner, &path, 0, 0, false);
            assert_read_refused(&r, FsErrorCode::Denied, "root_changed");
            assert_no_canary_read(&r);
        });
    }

    #[test]
    fn a_root_that_is_a_symlink_and_does_not_change_keeps_working() {
        each_mode(|mode| {
            let s = Sandbox::new();
            let real = s.base.join("real");
            std::fs::create_dir(&real).unwrap();
            std::fs::write(real.join("f.txt"), b"data").unwrap();
            let link = s.base.join("link");
            symlink(&real, &link).unwrap();
            let link_str = link.to_string_lossy().into_owned();
            let policy = policy_for(&[&link_str], mode);
            let roots = vec![link_str.clone()];
            for _ in 0..3 {
                let r = read_with(
                    &policy,
                    &SystemEnv,
                    &roots,
                    &format!("{link_str}/f.txt"),
                    0,
                    0,
                    false,
                );
                assert_eq!(text_of(&r), "data");
            }
        });
    }

    // ── QA-F2: no fallback ────────────────────────────────────────────────────────────────────────

    #[test]
    fn a_kernel_without_openat2_gets_no_service_whatever_the_request() {
        let s = Sandbox::new();
        s.write("f.txt", b"x");
        let policy = strict_policy_for(&[&s.root_str()], ResolveMode::NoOpenat2);
        for path in [
            s.path("f.txt"),
            s.path("nope"),
            "relative".to_string(),
            s.root_str(),
        ] {
            let r = read_with(&policy, &SystemEnv, &s.roots(), &path, 0, 0, false);
            assert_read_refused(&r, FsErrorCode::UnsupportedPlatform, "no_openat2");
        }
    }

    // ── QA-F3: the look-behind ────────────────────────────────────────────────────────────────────

    fn key_block(lines: usize) -> String {
        let end = ["-----END RSA ", "PRIVATE KEY", "-----"].concat();
        let mut text = format!("{}\n", armor("RSA "));
        for n in 0..lines {
            text.push_str(&format!(
                "{:0>64}\n",
                format!("MIIEowIBAAKCAQEA{n}abcdefghijklmnopqrstuvwxyz0123456789")
            ));
        }
        text.push_str(&format!("{end}\n"));
        text
    }

    fn armor(kind: &str) -> String {
        pem_line(kind, "")
    }

    /// A 1 MiB text with the key at `key_at`: returns the bytes and where the key ends.
    fn file_with_key(key_at: usize, key: &str) -> (Vec<u8>, usize) {
        let mut text = String::new();
        let mut n = 0u32;
        while text.len() < key_at {
            text.push_str(&format!("log line {n:08} nothing to see here\n"));
            n += 1;
        }
        text.truncate(key_at);
        text.push_str(key);
        let key_end = text.len();
        while text.len() < 1024 * 1024 {
            text.push_str(&format!("log line {n:08} nothing to see here\n"));
            n += 1;
        }
        (text.into_bytes(), key_end)
    }

    #[test]
    fn a_key_at_20_kib_in_a_1_mib_file_cannot_be_read_by_choosing_the_offset() {
        each_mode(|mode| {
            let s = Sandbox::new();
            let key = key_block(30); // about 2 KiB
            let (bytes, key_end) = file_with_key(20_000, &key);
            assert!(bytes.len() >= 1024 * 1024 && key_end > 21_500);
            s.write("bundle.txt", &bytes);
            let p = s.path("bundle.txt");
            let read = |offset: u64, length: u32| s.read_at(mode, &p, offset, length, false);
            // the QA-F3 request: a chunk that starts 200 bytes into the key
            let r = read(20_200, 0);
            assert_read_refused(&r, FsErrorCode::Denied, "sensitive_content");
            assert_no_key_bytes(&r);
            // every chunk that has the key within 16 KiB behind it or inside it is refused
            for offset in [
                16_384u64,
                19_900,
                20_000,
                20_500,
                21_000,
                key_end as u64 + 100,
                key_end as u64 + 8_000,
            ] {
                let r = read(offset, 4096);
                assert_read_refused(&r, FsErrorCode::Denied, "sensitive_content");
            }
            // the text before the key and long after it is served
            for offset in [0u64, 12_288, key_end as u64 + 16_384 + 50, 600_000] {
                let r = read(offset, 4096);
                assert_eq!(r.error, 0, "offset {offset}: {}", r.detail);
                assert_eq!(r.data.len(), 4096);
            }
            // read in 4 KiB chunks from the start: the first refusal is the chunk with the header
            let mut offset = 0u64;
            let mut first_refused = None;
            while offset < 40_000 {
                if read(offset, 4096).error != 0 {
                    first_refused.get_or_insert(offset);
                }
                offset += 4096;
            }
            assert_eq!(first_refused, Some(16_384));
        });
    }

    fn assert_no_key_bytes(r: &crate::grpc::proto::FsReadResponse) {
        let text = String::from_utf8_lossy(&r.data);
        assert!(!text.contains("MIIEowIBAAKCAQEA"), "key bytes in an answer");
    }

    /// The residual of the 16 KiB look-behind, documented: the header farther than that before the chunk
    /// and nothing of a key marker inside the window is served. A key is a few KiB, so only a text that
    /// is NOT a key (a very long base64 file) is concerned; the END line of any real key is in the window.
    #[test]
    fn the_end_line_alone_refuses_a_chunk_whose_header_is_too_far_behind() {
        each_mode(|mode| {
            let s = Sandbox::new();
            // 9 KB of text (past the head that is sniffed whatever the offset), the header, 30 KiB of
            // base64 lines, END: a "key" far larger than any real one
            let end = ["-----END RSA ", "PRIVATE KEY", "-----"].concat();
            let mut text = "filler line\n".repeat(750);
            let header_at = text.len();
            text.push_str(&format!("{}\n", armor("RSA ")));
            while text.len() < header_at + 30_000 {
                text.push_str(&format!("{:A<64}\n", "MIIEowIBAAKCAQEA"));
            }
            let body_end = text.len();
            text.push_str(&format!("{end}\ntail text\n"));
            s.write("huge.txt", text.as_bytes());
            let p = s.path("huge.txt");
            // inside the body, header 20 KiB behind: no marker in the 16 KiB window -> served (residual)
            let r = s.read_at(mode, &p, (header_at + 20_000) as u64, 4096, false);
            assert_eq!(r.error, 0, "residual: {}", r.detail);
            // the chunk that holds the END line is refused although the header is 30 KiB behind
            let r = s.read_at(mode, &p, (body_end - 100) as u64, 4096, false);
            assert_read_refused(&r, FsErrorCode::Denied, "sensitive_content");
            // and so is the chunk right behind it (the END line is in the look-behind)
            let r = s.read_at(mode, &p, (body_end + 32) as u64, 4096, false);
            assert_read_refused(&r, FsErrorCode::Denied, "sensitive_content");
        });
    }

    #[test]
    fn the_new_secret_shapes_are_refused_wherever_they_are_in_the_file() {
        each_mode(|mode| {
            let s = Sandbox::new();
            let aws = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
            let secret = ["wJalrXUtnFEMI/K7MD", "ENG/bPxRfiCYEXAMPLEKEY"].concat();
            let shapes: Vec<(&str, String)> = vec![
                (
                    "aws",
                    format!("aws_access_key_id = {aws}\naws_secret_access_key = {secret}\n"),
                ),
                (
                    "wg",
                    format!(
                        "[Interface]\n{} = {}=\n",
                        ["Private", "Key"].concat(),
                        "B".repeat(43)
                    ),
                ),
                (
                    "age",
                    format!("{}1{}\n", ["AGE-SECRET", "-KEY-"].concat(), "Q".repeat(58)),
                ),
                (
                    "json",
                    format!("{{\"{}\": \"x\"}}\n", ["private", "_key"].concat()),
                ),
            ];
            for (name, shape) in shapes {
                // at 20 KiB in a 1 MiB file: the chunk that holds it, and the chunks behind it
                let (bytes, _) = file_with_key(20_000, &shape);
                s.write(&format!("{name}.txt"), &bytes);
                let p = s.path(&format!("{name}.txt"));
                for offset in [19_000u64, 20_000, 20_020, 25_000] {
                    let r = s.read_at(mode, &p, offset, 4096, false);
                    assert_read_refused(&r, FsErrorCode::Denied, "sensitive_content");
                }
                let r = s.read_at(mode, &p, 600_000, 4096, false);
                assert_eq!(r.error, 0, "{name} far behind: {}", r.detail);
            }
        });
    }

    fn utf16(text: &str, big_endian: bool, bom: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if bom {
            out.extend_from_slice(if big_endian {
                &[0xFE, 0xFF]
            } else {
                &[0xFF, 0xFE]
            });
        }
        for unit in text.encode_utf16() {
            out.extend_from_slice(&if big_endian {
                unit.to_be_bytes()
            } else {
                unit.to_le_bytes()
            });
        }
        out
    }

    #[test]
    fn a_utf16_key_is_refused_with_allow_binary_in_every_byte_order_and_alignment() {
        each_mode(|mode| {
            let s = Sandbox::new();
            let key = format!("{}\nMIIE\n", armor("RSA "));
            for (name, bytes) in [
                ("le_bom", utf16(&key, false, true)),
                ("be_bom", utf16(&key, true, true)),
                ("le", utf16(&key, false, false)),
                ("be", utf16(&key, true, false)),
            ] {
                s.write(&format!("{name}.bin"), &bytes);
                let p = s.path(&format!("{name}.bin"));
                for offset in [0u64, 1, 3] {
                    let r = s.read_at(mode, &p, offset, 0, true);
                    assert_read_refused(&r, FsErrorCode::Denied, "sensitive_content");
                }
                // as text: the key is found first (it was `binary` in A2: the NULs hid the armor)
                assert_read_refused(&s.read(mode, &p), FsErrorCode::Denied, "sensitive_content");
            }
            // UTF-16 text that is not a key stays readable with allow_binary
            s.write("plain16.bin", &utf16("hello wide world\n", false, true));
            let r = s.read_at(mode, &s.path("plain16.bin"), 0, 0, true);
            assert_eq!(r.error, 0, "{}", r.detail);
            // a UTF-16 key deep in a file: the chunk behind its header is refused as well
            let mut wide = utf16(&"filler line\n".repeat(2000), false, true);
            let at = wide.len();
            wide.extend(utf16(&format!("{}\nMIIE\n", armor("RSA ")), false, false));
            wide.extend(utf16(&"filler line\n".repeat(200), false, false));
            s.write("deep16.bin", &wide);
            let r = s.read_at(mode, &s.path("deep16.bin"), (at + 301) as u64, 4096, true);
            assert_read_refused(&r, FsErrorCode::Denied, "sensitive_content");
        });
    }

    /// The patterns themselves (pure): what is and is not a secret.
    #[test]
    fn the_sniff_patterns_match_the_shapes_and_leave_the_neighbours_alone() {
        let aws = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let secret = ["wJalrXUtnFEMI/K7MD", "ENG/bPxRfiCYEXAMPLEKEY"].concat();
        let sniff = |t: &str| deny::looks_like_private_key(t.as_bytes());
        // armor lines, begin and end
        assert!(sniff(&format!("x\n{}\ny", armor("OPENSSH "))));
        assert!(sniff(
            &["-----END ", "OPENSSH PRIVATE KEY", "-----"].concat()
        ));
        assert!(sniff(
            &["-----END ", "PGP PRIVATE KEY BLOCK", "-----"].concat()
        ));
        assert!(!sniff("-----END CERTIFICATE-----"));
        assert!(!sniff("-----BEGIN PUBLIC KEY-----"));
        // AWS: id and a 40 character secret within 250 bytes, either side; the id alone is not enough
        assert!(sniff(&format!("id={aws}\nsecret={secret}")));
        assert!(sniff(&format!("secret={secret}\nid={aws}")));
        assert!(!sniff(&format!("id={aws}")));
        assert!(!sniff(&format!("secret={secret}")));
        assert!(!sniff(&format!(
            "id={aws}\n{}\nsecret={secret}",
            "x".repeat(300)
        )));
        assert!(!sniff(&format!("id={aws} secret={}", &secret[..39])));
        assert!(!sniff(&format!("id={aws} secret={secret}A")));
        assert!(
            !sniff(&format!("id={aws} hash={}", "a".repeat(40))),
            "a hex digest is not a secret key"
        );
        assert!(
            !sniff(&format!("id=X{aws} secret={secret}")),
            "inside a longer word"
        );
        // WireGuard
        let key = format!("{}=", "C".repeat(43));
        let pk = ["Private", "Key"].concat();
        assert!(sniff(&format!("{pk} = {key}")));
        assert!(sniff(&format!("{pk}={key}")));
        assert!(sniff(&format!("{pk}\t=\t{key}")));
        assert!(!sniff(&format!("{pk} = {}=", "C".repeat(42))));
        assert!(!sniff(&format!("{pk} = not a key")));
        assert!(!sniff(&format!("the {pk} of the server")));
        // age
        let age = ["AGE-SECRET", "-KEY-"].concat();
        assert!(sniff(&format!("{age}1{}", "Q".repeat(58))));
        assert!(!sniff(&format!("{age}1QQQ")));
        // JSON
        let member = ["private", "_key"].concat();
        assert!(sniff(&format!("{{\"{member}\": \"x\"}}")));
        assert!(sniff(&format!("{{ \"{member}\"\n :1}}")));
        assert!(sniff(&format!("\"{{\\\"{member}\\\": 1}}\"")));
        assert!(!sniff(&format!("\"{member}s\": 1")));
        assert!(!sniff(&format!("{member} = 1")));
        // UTF-16 of an armor line, with and without the NUL stripping needed
        let bytes = utf16(&armor("RSA "), false, true);
        assert!(deny::looks_like_private_key(&bytes));
        assert!(deny::looks_like_private_key(&bytes[1..]), "odd alignment");
        let plain16 = utf16("nothing here", true, false);
        assert!(!deny::looks_like_private_key(&plain16));
    }

    // ── QA-F4: the deny table ─────────────────────────────────────────────────────────────────────

    fn denied_path(path: &str) -> bool {
        let owned: Vec<Vec<u8>> = path
            .split('/')
            .filter(|c| !c.is_empty())
            .map(|c| c.as_bytes().to_vec())
            .collect();
        let refs: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        deny::denied(&refs, &[])
    }

    fn upper(text: &str) -> String {
        text.to_ascii_uppercase()
    }

    /// Every entry of `deny::TABLE` is denied, in upper case, with a trailing dot or space, and below it;
    /// a table entry that is dropped (or a rule that stops reading its table) turns this red.
    #[test]
    fn every_entry_of_the_deny_table_is_enforced_with_its_case_and_trailing_dot_variants() {
        let t = &deny::TABLE;
        for subtree in t.subtrees {
            let path = format!("/{}", subtree.join("/"));
            for variant in [
                path.clone(),
                upper(&path),
                format!("{path}."),
                format!("{path} "),
            ] {
                assert!(denied_path(&variant), "subtree {variant}");
                assert!(
                    denied_path(&format!("{variant}/deep/x.txt")),
                    "below {variant}"
                );
            }
            // a neighbour with another name is not the subtree
            assert!(
                !denied_path(&format!("{path}x/f.txt")),
                "{path}x is another name"
            );
        }
        for dir in t.dir_components {
            for variant in [dir.to_string(), upper(dir), format!("{dir}.")] {
                assert!(
                    denied_path(&format!("/home/u/{variant}/anything")),
                    "dir {variant}"
                );
                assert!(denied_path(&format!("/home/u/{variant}")), "dir {variant}");
            }
            assert!(!denied_path(&format!("/home/u/{dir}x/anything")), "{dir}x");
        }
        for (a, b) in t.pairs {
            assert!(denied_path(&format!("/home/u/{a}/{b}")));
            assert!(denied_path(&format!("/home/u/{}/{}", upper(a), upper(b))));
            assert!(denied_path(&format!("/home/u/{a}/{b}/more")));
            assert!(
                !denied_path(&format!("/home/u/{a}/other")),
                "{a} alone is not denied"
            );
        }
        for name in t.names {
            for variant in [
                name.to_string(),
                upper(name),
                format!("{name}."),
                format!("{name} "),
            ] {
                assert!(
                    denied_path(&format!("/srv/app/{variant}")),
                    "name {variant}"
                );
            }
        }
        for stem in t.key_prefixes {
            for variant in [
                stem.to_string(),
                format!("{stem}.bak"),
                format!("{stem}_old"),
                format!("{stem}~"),
                upper(stem),
            ] {
                assert!(
                    denied_path(&format!("/home/u/backup/{variant}")),
                    "key {variant}"
                );
            }
            assert!(
                !denied_path(&format!("/home/u/{stem}.pub")),
                "{stem}.pub is public"
            );
        }
        for prefix in t.name_prefixes {
            for variant in [
                prefix.to_string(),
                format!("{prefix}.local"),
                format!("{prefix}x"),
                upper(prefix),
            ] {
                assert!(
                    denied_path(&format!("/srv/app/{variant}")),
                    "prefix {variant}"
                );
            }
        }
        for suffix in t.name_suffixes {
            for variant in [
                format!("x{suffix}"),
                upper(&format!("x{suffix}")),
                format!("x{suffix}."),
            ] {
                assert!(
                    denied_path(&format!("/srv/app/{variant}")),
                    "suffix {variant}"
                );
            }
        }
        for (prefix, suffix) in t.name_globs {
            for variant in [
                format!("{prefix}{suffix}"),
                format!("{prefix}-prod{suffix}"),
                upper(&format!("{prefix}{suffix}")),
            ] {
                assert!(
                    denied_path(&format!("/srv/app/{variant}")),
                    "glob {variant}"
                );
            }
            assert!(
                !denied_path(&format!("/srv/app/{prefix}.txt")),
                "{prefix}.txt"
            );
        }
        for prefix in t.component_prefixes {
            // the rule applies to every component: a DIRECTORY named like the files
            assert!(denied_path(&format!(
                "/srv/app/{prefix}s/.production/.django"
            )));
            assert!(denied_path(&format!("/srv/app/{prefix}/prod.txt")));
            assert!(denied_path(&format!("/srv/app/{}/x/y", upper(prefix))));
        }
    }

    /// The per-listing judge (what a listing runs for every name) gives the answer of `denied` on the
    /// whole path, for every table entry as a name, in directories that complete a subtree or a pair.
    #[test]
    fn the_listing_judge_agrees_with_the_whole_path_judgement() {
        let t = &deny::TABLE;
        let mut names: Vec<String> = [
            "notes.txt",
            "readme",
            "x",
            "shadow",
            "ssl",
            "private",
            "gcloud",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        for subtree in t.subtrees {
            names.extend(subtree.iter().map(|s| s.to_string()));
        }
        for name in t
            .dir_components
            .iter()
            .chain(t.names)
            .chain(t.component_prefixes)
        {
            names.extend([name.to_string(), upper(name), format!("{name}.")]);
        }
        for (a, b) in t.pairs {
            names.extend([a.to_string(), b.to_string()]);
        }
        for stem in t.key_prefixes.iter().chain(t.name_prefixes) {
            names.extend([format!("{stem}x"), format!("{stem}.pub"), stem.to_string()]);
        }
        for suffix in t.name_suffixes {
            names.push(format!("a{suffix}"));
        }
        for (p, s) in t.name_globs {
            names.push(format!("{p}-x{s}"));
        }
        let extra = vec![vec![b"srv".to_vec(), b"app".to_vec(), b"vault".to_vec()]];
        let dirs = [
            "/",
            "/etc",
            "/etc/ssl",
            "/etc/SSL.",
            "/home/u",
            "/home/u/.config",
            "/home/u/.docker",
            "/root",
            "/var/lib",
            "/var",
            "/srv/app",
            "/srv",
            "/opt/x",
        ];
        let mut compared = 0usize;
        for dir in dirs {
            let owned: Vec<Vec<u8>> = dir
                .split('/')
                .filter(|c| !c.is_empty())
                .map(|c| c.as_bytes().to_vec())
                .collect();
            let parts: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
            if deny::denied(&parts, &extra) {
                continue; // a directory that is denied is never listed
            }
            let judge = deny::ChildJudge::new(&parts, &extra);
            for name in names
                .iter()
                .map(|n| n.as_str())
                .chain(["vault", "VAULT.", "Vault"])
            {
                let mut whole = parts.clone();
                whole.push(name.as_bytes());
                assert_eq!(
                    judge.denied(name.as_bytes()),
                    deny::denied(&whole, &extra),
                    "{dir} / {name}"
                );
                compared += 1;
            }
        }
        assert!(compared > 500, "{compared} comparisons");
    }

    /// The list the owner approved (QA-F4), spelled out so that the table cannot lose one silently.
    #[test]
    fn the_approved_deny_list_additions_are_all_there() {
        for path in [
            "/srv/app/.envs/.production/.django",
            "/srv/app/.env/prod.txt",
            "/srv/app/.env",
            "/srv/infra/terraform.tfstate",
            "/srv/infra/terraform.tfstate.backup",
            "/srv/infra/prod.tfvars",
            "/srv/infra/prod.auto.tfvars",
            "/srv/site/wp-config.php",
            "/srv/site/.htpasswd",
            "/home/u/.my.cnf",
            "/home/u/.vault-token",
            "/home/u/.netrc",
            "/home/u/.pgpass",
            "/home/u/.git-credentials",
            "/home/u/.npmrc",
            "/home/u/.pypirc",
            "/home/u/vault.kdbx",
            "/srv/certs/a.p12",
            "/srv/certs/a.pfx",
            "/srv/certs/a.jks",
            "/etc/krb5.keytab",
            "/home/u/.ssh/id_ed25519",
            "/srv/backup/id_rsa",
            "/srv/backup/id_ecdsa",
            "/srv/backup/id_dsa",
            "/srv/backup/id_ed25519",
            "/srv/app/credentials",
            "/srv/app/secrets.yml",
            "/srv/app/secrets.yaml",
            "/srv/app/secrets.json",
            "/srv/app/secrets-prod.yaml",
            "/srv/app/service-account.json",
            "/srv/app/service-account-ci.json",
            "/home/u/kubeconfig",
            "/home/u/work.ovpn",
            "/etc/kubernetes/admin.conf",
            "/etc/wireguard/wg0.conf",
            "/etc/openvpn/client.conf",
            "/etc/letsencrypt/live/example.org/privkey.pem",
            "/etc/ssl/private/ssl-cert-snakeoil.key",
            "/var/lib/docker/containers/x/config.v2.json",
            "/var/lib/kubelet/pki/kubelet.crt",
            "/var/lib/cloud/instance/user-data.txt",
            "/root/.bash_history",
            "/home/u/.bash_history",
            "/home/u/.zsh_history",
            "/home/u/.python_history",
            "/home/u/.node_repl_history",
            "/srv/app/custom_history",
            // the entries of A2 stay
            "/home/u/.ssh/known_hosts",
            "/home/u/.gnupg/pubring.kbx",
            "/home/u/.aws/config",
            "/home/u/.kube/config",
            "/home/u/.azure/x",
            "/home/u/.docker/config.json",
            "/home/u/.config/gcloud/x",
            "/etc/shadow",
            "/etc/ssh/ssh_host_rsa_key",
            "/proc/1/environ",
            // TL review F1 (the owner approved the additions, D1)
            "/var/backups/shadow.bak",
            "/var/backups/gshadow.bak",
            "/var/backups/passwd.bak",
            "/etc/shadow.dpkg-old",
            "/etc/shadow~",
            "/etc/security/opasswd",
            "/etc/mysql/debian.cnf",
            "/etc/pki/tls/private/server",
            "/etc/pki/CA/private/ca",
            "/etc/ipsec.secrets",
            "/etc/ipsec.d/private/host",
            "/etc/ldap.secret",
            "/srv/app/db.secrets",
            "/etc/docker/key.json",
            "/etc/rancher/k3s/k3s.yaml",
            "/etc/containers/auth.json",
            "/run/secrets/db_password",
            "/var/run/secrets/kubernetes.io/serviceaccount/token",
        ] {
            assert!(denied_path(path), "{path} must be denied");
        }
        // neighbours that stay readable
        for path in [
            "/etc/security/limits.conf",
            "/etc/mysql/my.cnf",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/docker/daemon.json",
            "/etc/containers/policy.json",
            "/run/lock/x",
            "/var/backupsx/a",
            "/srv/app/secret.txt",
            "/etc/kubernetes-notes.txt",
            "/var/lib/docker.txt",
            "/var/lib/clouds/x",
            "/srv/app/terraform.tf",
            "/srv/app/main.tfvars.example",
            "/srv/app/secrets.txt",
            "/srv/app/secrets",
            "/srv/app/credentials.md",
            "/srv/app/service-account.txt",
            "/srv/app/wp-config.php.sample",
            "/srv/app/history.txt",
            "/srv/app/environment.sh",
            "/srv/app/envs/x",
            "/home/u/id_rsa.pub",
            "/home/u/.vault-token.txt",
            "/root/.bash_history.txt",
        ] {
            // `environment.sh` has no dot: only a name that STARTS with `.env` is the rule
            assert!(!denied_path(path), "{path} must stay readable");
        }
    }

    /// The engine, on real files: each new name is refused by a read, a stat and a listing (it is hidden
    /// and counted), under its own name, under an upper-case spelling of a missing one, and through an
    /// alias symlink (judged by what it resolves to).
    #[test]
    fn the_new_names_are_denied_by_the_engine_and_hidden_from_listings() {
        let names = [
            ".envs/.production/.django",
            "terraform.tfstate",
            "terraform.tfstate.backup",
            "prod.tfvars",
            "wp-config.php",
            ".htpasswd",
            ".my.cnf",
            ".vault-token",
            "store.kdbx",
            "krb5.keytab",
            "secrets.yaml",
            "service-account.json",
            "work.ovpn",
            "credentials",
            ".python_history",
            "notes_history",
        ];
        each_mode(|mode| {
            let s = Sandbox::new();
            for name in names {
                s.write(name, b"PLAIN-SECRET-WITHOUT-A-HEADER");
            }
            s.write("readme.txt", b"fine");
            // the component walk refuses every symlink (`symlink`), so the alias check is for `openat2`
            let aliases = mode == ResolveMode::Auto && super::super::sys::openat2_supported();
            for (n, name) in names.iter().enumerate() {
                let r = s.read(mode, &s.path(name));
                assert_read_refused(&r, FsErrorCode::Denied, "deny_list");
                if aliases {
                    // an alias with an innocent name is judged by what it resolves to
                    s.symlink(&format!("alias{n}.txt"), name);
                    let r = s.read(mode, &s.path(&format!("alias{n}.txt")));
                    assert_read_refused(&r, FsErrorCode::Denied, "deny_list");
                }
                // the same name in capitals, existing or not: the same answer
                let r = s.read(mode, &s.path(&name.to_ascii_uppercase()));
                assert_read_refused(&r, FsErrorCode::Denied, "deny_list");
            }
            // the top level of the root: only the innocent names, the rest is counted
            let l = s.list(mode, &s.root_str(), "", 0);
            assert_eq!(l.error, 0);
            let listed = names_of(&l.entries);
            assert!(listed.contains(&"readme.txt".to_string()));
            for hidden in [
                ".envs",
                "terraform.tfstate",
                "wp-config.php",
                ".htpasswd",
                "credentials",
                "notes_history",
            ] {
                assert!(!listed.contains(&hidden.to_string()), "{hidden} listed");
            }
            assert_eq!(
                l.skipped, 16,
                "every denied name is counted, none is listed"
            );
            // the directory `.envs` cannot be listed or entered (the `.env*` rule has no last-name limit)
            let r = s.list(mode, &s.path(".envs/.production"), "", 0);
            assert_eq!(r.error, FsErrorCode::Denied as i32, "{}", r.detail);
            let st = s.stat(mode, &s.path(".envs/.production/.django"));
            assert_eq!(st.error, FsErrorCode::Denied as i32);
            // an innocent neighbour is served
            assert_eq!(s.read(mode, &s.path("readme.txt")).error, 0);
        });
    }

    // ── QA-L2: nothing but a regular file is ever opened for reading ──────────────────────────────

    /// Counts the opens of one inode with inotify (`IN_OPEN`): an `O_PATH` descriptor opens nothing.
    struct Watch(i32);

    impl Watch {
        fn on(path: &std::path::Path) -> Self {
            Self::try_on(path).expect("inotify_add_watch")
        }

        /// `None` when the kernel does not let this process watch the inode (a device node in a
        /// container without the device in its cgroup): the caller skips.
        fn try_on(path: &std::path::Path) -> Option<Self> {
            // SAFETY: plain syscalls on a path we own; the descriptor is closed in `drop`.
            unsafe {
                let fd = libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC);
                assert!(fd >= 0, "inotify_init1");
                let c = CString::new(path.as_os_str().as_bytes()).unwrap();
                let wd = libc::inotify_add_watch(fd, c.as_ptr(), libc::IN_OPEN);
                if wd < 0 {
                    libc::close(fd);
                    return None;
                }
                Some(Self(fd))
            }
        }

        fn opens(&self) -> usize {
            let mut count = 0usize;
            let mut buf = [0u8; 4096];
            loop {
                // SAFETY: `buf` is a valid writable buffer of the given length.
                let n = unsafe { libc::read(self.0, buf.as_mut_ptr().cast(), buf.len()) };
                if n <= 0 {
                    return count;
                }
                let mut at = 0usize;
                while at + 16 <= n as usize {
                    let mask = u32::from_ne_bytes(buf[at + 4..at + 8].try_into().unwrap());
                    let len = u32::from_ne_bytes(buf[at + 12..at + 16].try_into().unwrap());
                    if mask & libc::IN_OPEN != 0 {
                        count += 1;
                    }
                    at += 16 + len as usize;
                }
            }
        }
    }

    impl Drop for Watch {
        fn drop(&mut self) {
            // SAFETY: closes the descriptor made in `on`, once.
            unsafe { libc::close(self.0) };
        }
    }

    #[test]
    fn a_fifo_is_never_opened_by_a_read_a_stat_or_a_listing() {
        each_mode(|mode| {
            let s = Sandbox::new();
            let pipe = s.root.join("pipe");
            let c = CString::new(pipe.as_os_str().as_bytes()).unwrap();
            // SAFETY: a valid NUL-terminated path.
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
            let plain = s.write("plain.txt", b"hello");
            let watch = Watch::on(&pipe);
            let (policy, roots, path) = (s.policy(mode), s.roots(), s.path("pipe"));
            let r = within(10, move || {
                read_with(&policy, &SystemEnv, &roots, &path, 0, 0, false)
            });
            assert_read_refused(&r, FsErrorCode::NotRegular, "not_regular");
            let st = s.stat(mode, &s.path("pipe"));
            assert_eq!(st.error, 0, "a stat of a FIFO is an entry: {}", st.detail);
            assert_eq!(s.list(mode, &s.root_str(), "", 0).error, 0);
            assert_eq!(
                watch.opens(),
                0,
                "the FIFO was opened (a read would have waited for a writer)"
            );
            // the control: the watch sees the open of a regular file, once (the reopen of the O_PATH
            // descriptor), so a count of 0 above means something
            let control = Watch::on(&plain);
            assert_eq!(s.read(mode, &s.path("plain.txt")).error, 0);
            assert_eq!(
                control.opens(),
                1,
                "a regular file is opened exactly once, for reading"
            );
        });
    }

    #[test]
    fn a_device_node_inside_a_root_is_never_opened() {
        each_mode(|mode| {
            let s = Sandbox::new();
            let node = s.root.join("null");
            let c = CString::new(node.as_os_str().as_bytes()).unwrap();
            // SAFETY: a valid NUL-terminated path.
            let rc = unsafe { libc::mknod(c.as_ptr(), libc::S_IFCHR | 0o666, libc::makedev(1, 3)) };
            if rc != 0 {
                eprintln!("device node test: SKIPPED (mknod needs CAP_MKNOD)");
                return;
            }
            let block = s.root.join("disk");
            let cb = CString::new(block.as_os_str().as_bytes()).unwrap();
            // SAFETY: a valid NUL-terminated path.
            assert_eq!(
                unsafe { libc::mknod(cb.as_ptr(), libc::S_IFBLK | 0o600, libc::makedev(7, 0)) },
                0
            );
            let (Some(w1), Some(w2)) = (Watch::try_on(&node), Watch::try_on(&block)) else {
                eprintln!("device node test: SKIPPED (this container cannot watch a device node)");
                return;
            };
            for name in ["null", "disk"] {
                let r = s.read(mode, &s.path(name));
                assert_read_refused(&r, FsErrorCode::NotRegular, "not_regular");
                let st = s.stat(mode, &s.path(name));
                assert_eq!(st.error, 0, "{}", st.detail);
            }
            // a request for the node as a DIRECTORY (listing) is refused before any open as well
            let l = s.list(mode, &s.path("null"), "", 0);
            assert_ne!(l.error, 0);
            assert_eq!((w1.opens(), w2.opens()), (0, 0), "a device node was opened");
        });
    }

    #[test]
    fn a_file_swapped_for_a_fifo_at_the_last_moment_is_not_opened_either() {
        use super::super::fs_kit_tests::Hook;
        use fs::Point;
        each_mode(|mode| {
            let s = Sandbox::new();
            s.write("victim.txt", b"OWN");
            let spare = s.root.join("spare");
            let c = CString::new(spare.as_os_str().as_bytes()).unwrap();
            // SAFETY: a valid NUL-terminated path.
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
            let watch = Watch::on(&spare);
            let victim = s.root.join("victim.txt");
            let hook = Hook(move |point| {
                if point == Point::BeforeOpen {
                    let _ = std::fs::remove_file(&victim);
                    std::fs::rename(&spare, &victim).unwrap();
                }
            });
            let (policy, roots, path) = (s.policy(mode), s.roots(), s.path("victim.txt"));
            let r = within(10, move || {
                read_with(&policy, &hook, &roots, &path, 0, 0, false)
            });
            assert_read_refused(&r, FsErrorCode::NotRegular, "not_regular");
            assert_eq!(watch.opens(), 0);
        });
    }

    // ── QA-I2 stays with the QA test; the stat of the root is covered there ──────────────────────

    #[test]
    fn stat_and_list_requests_use_the_pinned_root_too() {
        each_mode(|mode| {
            let s = Sandbox::new();
            s.write("a.txt", b"a");
            let policy = s.policy(mode);
            let stat = |p: &fs::Policy| {
                fs::stat(
                    p,
                    &SystemEnv,
                    &FsStatRequest {
                        path: s.root_str(),
                        roots: s.roots(),
                    },
                )
            };
            assert_eq!(stat(&policy).error, 0);
            std::fs::rename(&s.root, s.base.join("moved")).unwrap();
            symlink(&s.outside, &s.root).unwrap();
            let st = stat(&policy);
            assert_eq!(
                (st.error, st.detail.as_str()),
                (FsErrorCode::Denied as i32, "reason=root_changed")
            );
            let l = fs::list(
                &policy,
                &SystemEnv,
                &FsListRequest {
                    path: s.root_str(),
                    cursor: String::new(),
                    limit: 0,
                    roots: s.roots(),
                },
            );
            assert_eq!(
                (l.error, l.detail.as_str()),
                (FsErrorCode::Denied as i32, "reason=root_changed")
            );
        });
    }
}

// ── VEZHA-25 A2 TL review: the tests of the tech-lead review (findings, probes, a property test) ──────
mod tl_a2 {
    use super::super::config::McpFsConfig;
    use super::super::deny;
    use super::super::fs::{self, ResolveMode, SystemEnv};
    use super::super::fs_kit_tests::*;
    use super::super::live;
    use crate::grpc::proto::{FsErrorCode, FsListRequest, FsStatRequest};

    fn cfg(roots: &[&str]) -> McpFsConfig {
        McpFsConfig {
            enabled: true,
            roots: roots.iter().map(|r| r.to_string()).collect(),
            max_read_bytes: 262_144,
            max_list_entries: 1000,
        }
    }

    /// TL review F3 (applied, D3): `live::narrow` used to intersect LEXICALLY, so a live root that is a
    /// symlink below a startup root (pointing outside it) was "inside" the startup set and the engine
    /// pinned and served what the symlink points to. The narrowing now compares real paths (and the
    /// engine checks every root against the pins of the startup roots). RED before the fix.
    #[test]
    fn tl_a_live_root_below_a_startup_root_through_a_symlink_does_not_widen_the_policy() {
        let s = Sandbox::new();
        s.symlink("lnk", &s.outside);
        let startup = cfg(&[&s.root_str()]);
        let link = s.path("lnk");
        let narrowed = live::narrow(&startup, &cfg(&[&link]));
        let roots: Vec<&str> = narrowed.roots.iter().map(String::as_str).collect();
        let policy = policy_for(&roots, ResolveMode::Auto);
        let r = read_with(
            &policy,
            &SystemEnv,
            &narrowed.roots,
            &format!("{link}/canary.txt"),
            0,
            0,
            false,
        );
        assert_no_canary_read(&r);
    }

    /// TL review F1 (applied, D1): names and subtrees a root agent should not serve and the table did
    /// not hold (RED before the patch: 13 of 13 readable). The documented gaps of QA (`.config/gh`,
    /// `.s3cfg`, ...) are not repeated here.
    #[test]
    fn tl_deny_list_false_negatives_of_the_review() {
        let gaps: &[&str] = &[
            "/var/backups/shadow.bak",
            "/var/backups/gshadow.bak",
            "/etc/shadow.dpkg-old",
            "/etc/security/opasswd",
            "/etc/mysql/debian.cnf",
            "/etc/pki/tls/private/server",
            "/etc/ipsec.secrets",
            "/etc/ldap.secret",
            "/etc/docker/key.json",
            "/etc/rancher/k3s/k3s.yaml",
            "/etc/containers/auth.json",
            "/run/secrets/db_password",
            "/var/run/secrets/kubernetes.io/serviceaccount/token",
        ];
        let controls: &[&str] = &[
            "/home/u/.ssh/id_rsa",
            "/etc/shadow",
            "/etc/ssh/ssh_host_ed25519_key",
            "/var/lib/vezha/x",
        ];
        let mut open = Vec::new();
        for path in gaps.iter().chain(controls) {
            let parts: Vec<&[u8]> = path
                .split('/')
                .filter(|c| !c.is_empty())
                .map(str::as_bytes)
                .collect();
            let denied = deny::denied(&parts, &[]);
            eprintln!("{} {path}", if denied { "denied  " } else { "READABLE" });
            if !denied {
                open.push(*path);
            }
        }
        assert!(open.is_empty(), "readable: {open:?}");
    }

    const CHILD_ENV: &str = "VEZHA_TL_NO_PROC_CHILD";

    /// TL (a): where `/proc` is not mounted (a chroot, a minimal container) the engine must fail closed.
    /// The test re-runs itself in a new mount namespace with `/proc` unmounted (needs `unshare` and
    /// `CAP_SYS_ADMIN`; skipped, with a message, where it cannot).
    #[test]
    fn tl_without_proc_every_file_command_fails_closed() {
        if std::env::var_os(CHILD_ENV).is_some() {
            return without_proc_child();
        }
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let name = module_path!().split_once("::").map_or("", |(_, rest)| rest);
        let name = format!("{name}::tl_without_proc_every_file_command_fails_closed");
        let out = std::process::Command::new("unshare")
            .args([
                "-m",
                "sh",
                "-c",
                "umount -l /proc || exit 77; exec \"$@\"",
                "sh",
            ])
            .arg(&exe)
            .args(["--exact", &name, "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, "1")
            .output();
        let Ok(out) = out else {
            eprintln!("SKIPPED: no unshare");
            return;
        };
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!text.contains("panicked"), "the child failed:\n{text}");
        if text.contains("TL_CHILD_OK") {
            return;
        }
        eprintln!("SKIPPED: cannot unmount /proc here (needs CAP_SYS_ADMIN):\n{text}");
    }

    fn without_proc_child() {
        if std::fs::read_link("/proc/self/fd/0").is_ok() {
            println!("TL_PROC_STILL_THERE");
            return;
        }
        let s = Sandbox::new();
        s.write("f.txt", b"hello");
        s.mkdir("d");
        let policy = s.policy(ResolveMode::Auto);
        let r = read_with(
            &policy,
            &SystemEnv,
            &s.roots(),
            &s.path("f.txt"),
            0,
            0,
            false,
        );
        println!("read: error={} detail={}", r.error, r.detail);
        assert_ne!(r.error, 0, "a read without /proc must fail");
        assert!(r.data.is_empty());
        let st = fs::stat(
            &policy,
            &SystemEnv,
            &FsStatRequest {
                path: s.path("f.txt"),
                roots: s.roots(),
            },
        );
        println!("stat: error={} detail={}", st.error, st.detail);
        assert_ne!(st.error, 0, "a stat without /proc must fail");
        let l = fs::list(
            &policy,
            &SystemEnv,
            &FsListRequest {
                path: s.path("d"),
                cursor: String::new(),
                limit: 0,
                roots: s.roots(),
            },
        );
        println!("list: error={} detail={}", l.error, l.detail);
        assert_ne!(l.error, 0, "a listing without /proc must fail");
        // TL review F4 (applied, D5): the diagnosis is the typed one, for all three commands
        for (error, detail) in [
            (r.error, &r.detail),
            (st.error, &st.detail),
            (l.error, &l.detail),
        ] {
            assert_eq!(
                (error, detail.as_str()),
                (FsErrorCode::UnsupportedPlatform as i32, "reason=no_proc")
            );
        }
        // and the host says so: no capability, `platform_supported = false`
        let enabled = McpFsConfig {
            enabled: true,
            roots: s.roots(),
            ..McpFsConfig::default()
        };
        assert!(
            super::super::capabilities(&enabled).is_empty(),
            "mcp_fs_v1 must not be advertised without /proc"
        );
        println!("TL_CHILD_OK");
    }

    /// TL (b): a root that lives in a LOWER layer of an overlay root file system (a container image
    /// directory) keeps its device and inode when the directory is copied up. Probe: it modifies the
    /// directory (creates and removes a file, chmods it to its own mode), so it needs root and is
    /// `--ignored`. It prints the identity before and after.
    #[test]
    #[ignore = "probe: needs root and a directory of a lower overlay layer (a container); run with --ignored"]
    fn tl_overlay_lower_layer_root_survives_copy_up() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = ["/usr/share/misc", "/usr/share/zoneinfo", "/usr/share/doc"]
            .into_iter()
            .find(|d| std::path::Path::new(d).is_dir())
            .expect("a directory of the image");
        let id = |p: &str| {
            let m = std::fs::metadata(p).unwrap();
            (m.dev(), m.ino())
        };
        let file = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
            .map(|e| e.path())
            .next()
            .expect("a regular file in the directory");
        let file = file.to_string_lossy().into_owned();
        let roots = vec![dir.to_string()];
        let policy = policy_for(&[dir], ResolveMode::Auto);
        policy.pin_roots();
        let read = |policy: &fs::Policy| read_with(policy, &SystemEnv, &roots, &file, 0, 16, true);
        let stat_root = |policy: &fs::Policy| {
            fs::stat(
                policy,
                &SystemEnv,
                &FsStatRequest {
                    path: dir.to_string(),
                    roots: roots.clone(),
                },
            )
        };
        println!("before: {:?}", id(dir));
        assert_eq!(read(&policy).error, 0);
        assert_eq!(stat_root(&policy).error, 0);
        let probe = format!("{dir}/tl-probe-{}", std::process::id());
        std::fs::write(&probe, b"x").unwrap();
        let mode = std::fs::metadata(dir).unwrap().permissions().mode();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
        std::fs::remove_file(&probe).unwrap();
        println!("after copy-up: {:?}", id(dir));
        let r = read(&policy);
        assert_eq!(r.error, 0, "root_changed after a copy-up: {}", r.detail);
        let st = stat_root(&policy);
        assert_eq!(st.error, 0, "root_changed after a copy-up: {}", st.detail);
    }

    // ── D2 (F2): case-insensitive file systems are refused ───────────────────────────────────────

    /// Puts the test overrides of the system calls back when the test ends, whatever way it ends.
    struct Overrides;
    impl Drop for Overrides {
        fn drop(&mut self) {
            use super::super::sys;
            sys::FS_TYPE_OVERRIDE.with(|c| c.set(None));
            sys::CASEFOLD_OVERRIDE.with(|c| c.set(None));
            sys::MNT_ID_OVERRIDE.with(|c| c.set(None));
            sys::PROC_OVERRIDE.with(|c| c.set(None));
        }
    }

    const EXT4: i64 = 0xef53;
    const XFS: i64 = 0x5846_5342;
    const BTRFS: i64 = 0x9123_683e;
    const TMPFS: i64 = 0x0102_1994;
    const OVERLAY: i64 = 0x794c_7630;
    const MSDOS: i64 = 0x4d44;
    const EXFAT: i64 = 0x2011_bab0;
    const NTFS_SB: i64 = 0x5346_544e;
    const NTFS3: i64 = 0x7366_746e;
    const FUSE: i64 = 0x6573_5546;
    const NFS: i64 = 0x6969;
    const AUTOFS: i64 = 0x0187;
    const CIFS: i64 = 0xff53_4d42;
    const SMB2: i64 = 0xfe53_4d42;

    #[test]
    fn tl_the_case_insensitive_magics_are_a_closed_table() {
        use super::super::sys::is_case_insensitive_fs;
        for (magic, name) in [
            (MSDOS, "vfat and msdos"),
            (EXFAT, "exfat"),
            (NTFS_SB, "ntfs"),
            (NTFS3, "ntfs3"),
        ] {
            assert!(is_case_insensitive_fs(magic), "{name} must be refused");
        }
        // a 32-bit `f_type` that arrives sign-extended is the same magic
        assert!(is_case_insensitive_fs(i64::from(EXFAT as u32 as i32)));
        for (magic, name) in [
            (EXT4, "ext4"),
            (XFS, "xfs"),
            (BTRFS, "btrfs"),
            (TMPFS, "tmpfs"),
            (OVERLAY, "overlayfs"),
            (FUSE, "fuse (sshfs, rclone)"),
            (NFS, "nfs"),
            (CIFS, "cifs"),
        ] {
            assert!(!is_case_insensitive_fs(magic), "{name} is not refused");
        }
    }

    #[test]
    fn tl_the_casefold_flag_is_bit_0x40000000_of_the_flags_word() {
        use super::super::sys::flags_say_casefold;
        assert!(flags_say_casefold(0x4000_0000));
        assert!(flags_say_casefold(0x4000_0010));
        assert!(!flags_say_casefold(0));
        assert!(!flags_say_casefold(0x0000_0010)); // FS_IMMUTABLE_FL
        assert!(!flags_say_casefold(0x8000_0000));
    }

    #[test]
    fn tl_an_ordinary_directory_is_not_casefold_and_the_real_ioctl_does_not_fail() {
        let s = Sandbox::new();
        let dir = std::fs::File::open(&s.root).unwrap();
        // Ok(false) or Ok(true) would both be an answer; an ordinary temp directory has no casefold flag,
        // and a file system without the ioctl answers `false`, never an error
        use std::os::fd::AsRawFd;
        assert_eq!(
            super::super::sys::is_casefold_dir(dir.as_raw_fd()),
            Ok(false)
        );
    }

    fn all_three(s: &Sandbox, policy: &fs::Policy, leaf: &str) -> [(i32, String); 4] {
        let r = read_with(policy, &SystemEnv, &s.roots(), &s.path(leaf), 0, 0, false);
        let leaf_stat = fs::stat(
            policy,
            &SystemEnv,
            &FsStatRequest {
                path: s.path(leaf),
                roots: s.roots(),
            },
        );
        let root_stat = fs::stat(
            policy,
            &SystemEnv,
            &FsStatRequest {
                path: s.root_str(),
                roots: s.roots(),
            },
        );
        let l = fs::list(
            policy,
            &SystemEnv,
            &FsListRequest {
                path: s.root_str(),
                cursor: String::new(),
                limit: 0,
                roots: s.roots(),
            },
        );
        [
            (r.error, r.detail),
            (leaf_stat.error, leaf_stat.detail),
            (root_stat.error, root_stat.detail),
            (l.error, l.detail),
        ]
    }

    #[test]
    fn tl_a_file_system_that_folds_case_is_refused_by_read_stat_and_list() {
        let _reset = Overrides;
        for magic in [MSDOS, EXFAT, NTFS_SB, NTFS3] {
            let s = Sandbox::new();
            s.write("notes.txt", b"hello");
            let policy = s.policy(ResolveMode::Auto);
            super::super::sys::FS_TYPE_OVERRIDE.with(|c| c.set(Some(magic)));
            for (error, detail) in all_three(&s, &policy, "notes.txt") {
                assert_eq!(
                    (error, detail.as_str()),
                    (FsErrorCode::Denied as i32, "reason=case_insensitive_fs"),
                    "magic {magic:#x}"
                );
            }
            // the same tree on a normal file system is served
            super::super::sys::FS_TYPE_OVERRIDE.with(|c| c.set(Some(EXT4)));
            for (error, detail) in all_three(&s, &policy, "notes.txt") {
                assert_eq!((error, detail.as_str()), (0, ""), "magic {magic:#x}");
            }
        }
    }

    #[test]
    fn tl_a_casefold_directory_is_refused_by_read_stat_and_list() {
        let _reset = Overrides;
        let s = Sandbox::new();
        s.write("notes.txt", b"hello");
        let policy = s.policy(ResolveMode::Auto);
        super::super::sys::CASEFOLD_OVERRIDE.with(|c| c.set(Some(true)));
        for (error, detail) in all_three(&s, &policy, "notes.txt") {
            assert_eq!(
                (error, detail.as_str()),
                (FsErrorCode::Denied as i32, "reason=case_insensitive_fs")
            );
        }
        // a name below a nested directory too (the parent of the leaf is what is asked)
        s.write("a/b/c.txt", b"x");
        let r = read_with(
            &policy,
            &SystemEnv,
            &s.roots(),
            &s.path("a/b/c.txt"),
            0,
            0,
            false,
        );
        assert_read_refused(&r, FsErrorCode::Denied, "case_insensitive_fs");
        super::super::sys::CASEFOLD_OVERRIDE.with(|c| c.set(Some(false)));
        for (error, detail) in all_three(&s, &policy, "notes.txt") {
            assert_eq!((error, detail.as_str()), (0, ""));
        }
    }

    // ── D4 (F5): the pin of a root on a file system with unstable inode numbers ──────────────────

    #[test]
    fn tl_the_identity_is_device_and_inode_only_where_the_numbers_are_stable() {
        use super::super::fs::{identity_from, Identity};
        for magic in [EXT4, XFS, BTRFS, TMPFS, OVERLAY] {
            assert_eq!(
                identity_from(magic, 7, 42, Some(99)),
                Identity::DevIno(7, 42),
                "{magic:#x}"
            );
            assert_eq!(
                identity_from(magic, 7, 42, None),
                Identity::DevIno(7, 42),
                "{magic:#x}"
            );
        }
        for magic in [FUSE, NFS, AUTOFS, CIFS, SMB2] {
            assert_eq!(
                identity_from(magic, 7, 42, Some(99)),
                Identity::Mount(99),
                "{magic:#x}: the mount id, never the numbers"
            );
            assert_eq!(
                identity_from(magic, 7, 42, None),
                Identity::PathOnly,
                "{magic:#x}: the real path alone"
            );
            // a different device or inode is NOT a different root there
            assert_eq!(
                identity_from(magic, 8, 43, Some(99)),
                identity_from(magic, 7, 42, Some(99))
            );
        }
    }

    /// The root directory is replaced by another directory at the same path (a new inode, possibly a new
    /// device number): on ext4 that is `root_changed`; on FUSE, NFS, autofs and CIFS it is not (the
    /// numbers there change by themselves), unless the mount id says it is another mount.
    #[test]
    fn tl_a_root_on_an_unstable_file_system_survives_a_new_inode_but_not_a_new_mount() {
        let _reset = Overrides;
        let replace_root = |s: &Sandbox| {
            std::fs::rename(&s.root, s.base.join("root.old")).unwrap();
            std::fs::create_dir(&s.root).unwrap();
            std::fs::write(s.root.join("f.txt"), b"new").unwrap();
        };
        let ask = |s: &Sandbox, policy: &fs::Policy| {
            read_with(
                policy,
                &SystemEnv,
                &s.roots(),
                &s.path("f.txt"),
                0,
                0,
                false,
            )
        };
        let mnt = &super::super::sys::MNT_ID_OVERRIDE;
        // control: a stable file system: a new inode is a changed root
        {
            let s = Sandbox::new();
            s.write("f.txt", b"old");
            let policy = s.policy(ResolveMode::Auto);
            super::super::sys::FS_TYPE_OVERRIDE.with(|c| c.set(Some(EXT4)));
            assert_eq!(text_of(&ask(&s, &policy)), "old");
            replace_root(&s);
            assert_read_refused(&ask(&s, &policy), FsErrorCode::Denied, "root_changed");
        }
        for magic in [FUSE, NFS, AUTOFS, CIFS, SMB2] {
            // the same mount id: served
            let s = Sandbox::new();
            s.write("f.txt", b"old");
            let policy = s.policy(ResolveMode::Auto);
            super::super::sys::FS_TYPE_OVERRIDE.with(|c| c.set(Some(magic)));
            mnt.with(|c| c.set(Some(Some(11))));
            assert_eq!(text_of(&ask(&s, &policy)), "old", "{magic:#x}");
            replace_root(&s);
            assert_eq!(text_of(&ask(&s, &policy)), "new", "{magic:#x}");
            // another mount over the same path: refused
            mnt.with(|c| c.set(Some(Some(12))));
            assert_read_refused(&ask(&s, &policy), FsErrorCode::Denied, "root_changed");
            // no mount id from the kernel: the real path alone, served
            let s = Sandbox::new();
            s.write("f.txt", b"old");
            let policy = s.policy(ResolveMode::Auto);
            mnt.with(|c| c.set(Some(None)));
            assert_eq!(text_of(&ask(&s, &policy)), "old", "{magic:#x}");
            replace_root(&s);
            assert_eq!(text_of(&ask(&s, &policy)), "new", "{magic:#x}");
            // but a root swapped for a symlink to elsewhere is still refused: the PATH is pinned
            std::fs::rename(&s.root, s.base.join("root.new")).unwrap();
            symlink_to(&s.outside, &s.root);
            let r = ask(&s, &policy);
            assert_no_canary_read(&r);
            assert_ne!(r.error, 0);
        }
    }

    fn symlink_to(target: &std::path::Path, link: &std::path::Path) {
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    // ── D3 (F3): the live roots are judged against the pins of the STARTUP roots ─────────────────

    /// The engine side of the fix: whatever the narrowed set says, a root whose real path is outside
    /// the pinned startup root is dropped. (`narrow` is the first filter; this is the authority.)
    #[test]
    fn tl_the_engine_checks_a_narrowed_root_against_the_pinned_startup_root() {
        let s = Sandbox::new();
        s.write("inside/f.txt", b"own");
        s.symlink("lnk", &s.outside);
        let policy = s.policy(ResolveMode::Auto);
        policy.pin_roots(); // the startup roots
        let link = s.path("lnk");
        let mut narrowed = policy.clone();
        narrowed.host_roots = vec![link.clone(), s.path("inside")];
        // the symlink root is dropped, the real inner directory is served
        let r = read_with(
            &narrowed,
            &SystemEnv,
            std::slice::from_ref(&link),
            &format!("{link}/canary.txt"),
            0,
            0,
            false,
        );
        assert_no_canary_read(&r);
        assert_read_refused(&r, FsErrorCode::Denied, "no_roots");
        let inner = s.path("inside");
        let r = read_with(
            &narrowed,
            &SystemEnv,
            std::slice::from_ref(&inner),
            &format!("{inner}/f.txt"),
            0,
            0,
            false,
        );
        assert_eq!(text_of(&r), "own");
    }

    #[test]
    fn tl_narrow_keeps_a_real_inner_root_and_a_symlink_that_stays_inside() {
        let s = Sandbox::new();
        s.mkdir("real/sub");
        s.symlink("alias", s.root.join("real"));
        let startup = cfg(&[&s.root_str()]);
        for live_root in [s.path("real"), s.path("real/sub"), s.path("alias")] {
            let narrowed = live::narrow(&startup, &cfg(&[&live_root]));
            assert_eq!(narrowed.roots, vec![live_root.clone()], "{live_root}");
        }
        // a live root that does not exist yet is kept by spelling (the engine decides when it exists)
        let missing = s.path("later");
        assert_eq!(
            live::narrow(&startup, &cfg(&[&missing])).roots,
            vec![missing]
        );
        // a startup root that is a symlink: a live root below it (by its real path) is inside
        let alias_startup = cfg(&[&s.path("alias")]);
        let below = s.path("alias/sub");
        assert_eq!(
            live::narrow(&alias_startup, &cfg(&[&below])).roots,
            vec![below]
        );
    }

    struct Xor(u64);
    impl Xor {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    fn vocabulary() -> Vec<Vec<u8>> {
        let t = &deny::TABLE;
        let mut base: Vec<String> = Vec::new();
        for s in t.subtrees {
            base.extend(s.iter().map(|c| c.to_string()));
        }
        base.extend(t.dir_components.iter().map(|c| c.to_string()));
        for (a, b) in t.pairs {
            base.push(a.to_string());
            base.push(b.to_string());
        }
        base.extend(t.names.iter().map(|c| c.to_string()));
        for p in t.key_prefixes.iter().chain(t.name_prefixes) {
            base.extend([
                p.to_string(),
                format!("{p}x"),
                format!("{p}.pub"),
                format!("{p}_old"),
            ]);
        }
        for p in t.component_prefixes {
            base.extend([p.to_string(), format!("{p}rc"), format!("{p}s")]);
        }
        for s in t.name_suffixes {
            base.extend([s.to_string(), format!("x{s}")]);
        }
        for (p, s) in t.name_globs {
            base.extend([format!("{p}{s}"), format!("{p}-prod{s}"), format!("{p}x")]);
        }
        for filler in [
            "a", "b", "etc", "var", "lib", "home", "root", "srv", "data", "opt", "vezha", "x", "y",
        ] {
            base.push(filler.to_string());
        }
        let mut out = Vec::new();
        for word in base {
            out.push(word.clone().into_bytes());
            out.push(word.to_ascii_uppercase().into_bytes());
            out.push(format!("{word}.").into_bytes());
            out.push(format!("{word} ").into_bytes());
        }
        out.sort();
        out.dedup();
        out
    }

    /// TL (c): the per-listing judge and the whole-path judgement agree on random (directory, name)
    /// pairs drawn from every word of the table (and its case, trailing-dot and trailing-space
    /// variants), with extra agent subtrees. The dev's test walks every table entry; this one mixes
    /// them.
    #[test]
    fn tl_the_listing_judge_agrees_with_the_whole_path_judgement_on_random_directories() {
        let vocab = vocabulary();
        let extra: Vec<Vec<Vec<u8>>> = vec![
            vec![b"opt".to_vec(), b"vezha".to_vec(), b"data".to_vec()],
            vec![b"srv".to_vec(), b"x".to_vec(), b"y".to_vec()],
        ];
        let mut rng = Xor(0x9e37_79b9_7f4a_7c15);
        let (mut denied_names, mut checked) = (0u64, 0u64);
        for _ in 0..300_000 {
            let len = rng.below(6);
            let dir: Vec<&[u8]> = (0..len)
                .map(|_| vocab[rng.below(vocab.len())].as_slice())
                .collect();
            if deny::denied(&dir, &extra) {
                continue; // the engine never lists a denied directory
            }
            let judge = deny::ChildJudge::new(&dir, &extra);
            for _ in 0..4 {
                let name = vocab[rng.below(vocab.len())].as_slice();
                let mut whole = dir.clone();
                whole.push(name);
                let (a, b) = (judge.denied(name), deny::denied(&whole, &extra));
                assert_eq!(
                    a,
                    b,
                    "judge {a} vs whole {b} for dir {:?} name {:?}",
                    dir.iter()
                        .map(|c| String::from_utf8_lossy(c))
                        .collect::<Vec<_>>(),
                    String::from_utf8_lossy(name)
                );
                checked += 1;
                denied_names += u64::from(b);
            }
        }
        assert!(
            checked > 100_000 && denied_names > 5_000,
            "{checked} {denied_names}"
        );
    }
}
