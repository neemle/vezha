//! VEZHA-26 E-VIEW-3 QA, NATIVE WINDOWS ONLY: attacks on `DesktopFollower::drop` (QA F-QA-3's fix)
//! that the dev's own native tests do not make: a panic on the way out, a thread that was born on
//! a desktop that is not the default one, the thread that cannot move back, two followers on one
//! thread, a follower dropped on another thread, a follower handed over by `mem::replace`, and the
//! real `run_capture` that unwinds.
//!
//! Needs an interactive desktop (session 1), like `capture::smoke_tests`. The grabber reads the
//! screen of the host: frames are counted and dropped in memory, only counts are printed. Run by
//! hand (not elevated), by the exact module path, one thread (the handle counts are per process):
//! `vezha-agent-tests.exe vnc::bridge_guard_win_qa_tests:: --nocapture --test-threads=1`
//!
//! The tests that must pass on a correct fix are normal tests. The ones that CHARACTERISE a way
//! the type can still be misused (it is `!Send` and a thread holds one follower) print what they
//! measured and assert only the part of it that is a promise.
//!
//! The last tests (`characterise_memory_over_many_capture_loops` and the `characterise_commit_of_*`
//! controls) are `#[ignore]`d and long: they isolate QA F-QA-13, a growth of the private commit by
//! about 10.5 MiB per capture loop on a fresh thread that comes from the JPEG encode (flat on one
//! thread). By hand: `... vnc::bridge_guard_win_qa_tests::characterise --ignored --nocapture
//! --test-threads=1` (`QAEV3_MEM_LOOPS`, default 100).

use std::panic::{catch_unwind, AssertUnwindSafe};

use super::win_desktop::DesktopFollower;

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> isize;
    fn GetProcessHandleCount(process: isize, count: *mut u32) -> i32;
    fn GetCurrentThreadId() -> u32;
}

#[link(name = "user32")]
extern "system" {
    fn GetThreadDesktop(thread_id: u32) -> isize;
    fn SetThreadDesktop(desktop: isize) -> i32;
    fn CreateDesktopW(
        name: *const u16,
        device: *const u16,
        devmode: *const u16,
        flags: u32,
        access: u32,
        sa: *mut core::ffi::c_void,
    ) -> isize;
    fn CloseDesktop(desktop: isize) -> i32;
    fn GetGuiResources(process: isize, flags: u32) -> u32;
    fn CreateWindowExW(
        ex_style: u32,
        class: *const u16,
        title: *const u16,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: isize,
        menu: isize,
        instance: isize,
        param: *mut core::ffi::c_void,
    ) -> isize;
    fn DestroyWindow(window: isize) -> i32;
}

fn handles() -> u32 {
    let mut n = 0u32;
    // SAFETY: the pseudo handle of this process and an out-parameter that lives across the call
    assert_ne!(
        unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut n) },
        0
    );
    n
}

fn gdi_objects() -> u32 {
    // SAFETY: plain query about this process
    unsafe { GetGuiResources(GetCurrentProcess(), 0) }
}

fn my_desktop() -> isize {
    // SAFETY: plain query about the calling thread
    unsafe { GetThreadDesktop(GetCurrentThreadId()) }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

// ---- the type is !Send: the drop is on the thread that attached --------------------------------

trait AmbiguousIfSend<A> {
    fn probe() {}
}
impl<T: ?Sized> AmbiguousIfSend<()> for T {}
impl<T: ?Sized + Send> AmbiguousIfSend<u8> for T {}

/// `DesktopFollower::drop` detaches "the calling thread", which is only the thread that attached
/// because the type cannot cross threads. This does not compile if someone makes it `Send`.
#[test]
fn the_follower_cannot_cross_threads() {
    // ambiguous (an error) exactly when `DesktopFollower: Send`
    let _ = <DesktopFollower as AmbiguousIfSend<_>>::probe;
}

// ---- unwinding: the follower of a thread that panics --------------------------------------------

/// A panic while a follower is attached: the unwind drops it, the thread is back on the desktop it
/// was born on, and the handle is closed (no handle left behind over many panics).
#[test]
fn a_panic_with_an_attached_follower_puts_the_thread_back_and_leaks_nothing() {
    let born = my_desktop();
    let before = handles();
    for _ in 0..60 {
        let r = catch_unwind(AssertUnwindSafe(|| {
            let mut f = DesktopFollower::new();
            assert!(f.follow(), "an interactive desktop is needed");
            assert_ne!(my_desktop(), born, "attached to a handle of its own");
            panic!("the capture thread panics (a QA test)");
        }));
        assert!(r.is_err());
        assert_eq!(my_desktop(), born, "the unwind moved the thread back");
    }
    let after = handles();
    println!("QAEV3 panic-unwind handles before={before} after={after}");
    assert!(
        after <= before + 4,
        "60 unwinds left {} handles",
        after as i64 - before as i64
    );
}

/// The same on threads of their own that die by the panic (the shape of the blocking pool's thread
/// that runs a capture loop that panics): no handle is left per thread.
#[test]
fn threads_that_die_by_a_panic_with_an_attached_follower_leak_nothing() {
    let before = handles();
    for _ in 0..60 {
        let r = std::thread::spawn(|| {
            let mut f = DesktopFollower::new();
            assert!(f.follow(), "an interactive desktop is needed");
            panic!("the capture thread panics (a QA test)");
        })
        .join();
        assert!(r.is_err());
    }
    let after = handles();
    println!("QAEV3 dying-threads handles before={before} after={after}");
    assert!(
        after <= before + 4,
        "60 dead threads left {} handles",
        after as i64 - before as i64
    );
}

// ---- a follower handed over (the grabber's `refresh`): the empty one drops as a no-op -----------

/// `FrameGrabber::refresh` moves the live follower into the new grabber and leaves an empty one in
/// the old: the empty one drops (nothing happens), the live one drops once, later. 100 rounds.
#[test]
fn a_follower_handed_over_by_replace_is_released_once() {
    let born = my_desktop();
    let before = handles();
    for _ in 0..100 {
        let mut slot = DesktopFollower::new();
        assert!(slot.follow(), "an interactive desktop is needed");
        let live = std::mem::replace(&mut slot, DesktopFollower::new());
        drop(slot); // the empty one
        assert_ne!(
            my_desktop(),
            born,
            "the empty one's drop did not move the thread"
        );
        drop(live);
        assert_eq!(my_desktop(), born);
    }
    let after = handles();
    println!("QAEV3 replace handles before={before} after={after}");
    assert!(after <= before + 4);
}

/// A follower whose first `follow` happens again after a previous follower of the same thread was
/// dropped (a restart on the same blocking thread): the second one remembers the BIRTH desktop, not
/// the handle of the first.
#[test]
fn a_second_follower_on_the_same_thread_goes_back_to_the_birth_desktop() {
    let born = my_desktop();
    let before = handles();
    for _ in 0..100 {
        let mut f = DesktopFollower::new();
        assert!(f.follow(), "an interactive desktop is needed");
        drop(f);
        assert_eq!(my_desktop(), born);
    }
    assert!(handles() <= before + 4);
}

// ---- a thread born on a desktop that is not the default one -------------------------------------

/// The design promise: `Drop` goes back to the desktop the thread was BORN on, whatever it is (not
/// "Default"). A thread is put on a desktop of its own first; the follower attaches it to the input
/// desktop and, dropped, the thread is on its own desktop again; the follower's handle is closed.
#[test]
fn the_follower_goes_back_to_a_birth_desktop_that_is_not_the_default_one() {
    let name = wide(&format!("qaev3_birth_{}", std::process::id()));
    std::thread::spawn(move || {
        // SAFETY: a desktop object of this process (no switch, nothing shown); closed below
        let mine = unsafe {
            CreateDesktopW(
                name.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                0x1000_0000, // GENERIC_ALL
                std::ptr::null_mut(),
            )
        };
        assert_ne!(
            mine, 0,
            "a non-elevated process may create a desktop in its own window station"
        );
        let process_desktop = my_desktop();
        assert_ne!(unsafe { SetThreadDesktop(mine) }, 0);
        assert_eq!(my_desktop(), mine);
        let before = handles();
        for _ in 0..30 {
            let mut f = DesktopFollower::new();
            assert!(f.follow(), "an interactive desktop is needed");
            assert_ne!(my_desktop(), mine);
            drop(f);
            assert_eq!(
                my_desktop(),
                mine,
                "back on the desktop it was born on, not on the default one"
            );
        }
        let after = handles();
        println!("QAEV3 birth-desktop handles before={before} after={after}");
        assert!(
            after <= before + 2,
            "{} handles left",
            after as i64 - before as i64
        );
        assert_ne!(unsafe { SetThreadDesktop(process_desktop) }, 0);
        assert_ne!(unsafe { CloseDesktop(mine) }, 0);
    })
    .join()
    .unwrap();
}

// ---- the thread that cannot move back ----------------------------------------------------------

/// The warning path the dev did not exercise: a thread that owns a window on the follower's desktop
/// cannot be moved (`SetThreadDesktop` fails). `Drop` must not close the handle under the thread, must
/// not panic, and leaves the thread where it is. (The handle is then left open for good: documented.)
#[test]
fn a_thread_that_owns_a_window_is_left_attached_and_its_handle_is_not_closed_under_it() {
    std::thread::spawn(|| {
        let born = my_desktop();
        let mut f = DesktopFollower::new();
        assert!(f.follow(), "an interactive desktop is needed");
        let attached = my_desktop();
        let class = wide("STATIC");
        let title = wide("qaev3");
        // SAFETY: a hidden, never shown, zero-size window of this thread, destroyed below
        let win = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                title.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(win, 0, "the window was created");
        let before = handles();
        drop(f); // cannot detach: warns, keeps the handle
        let after = handles();
        println!("QAEV3 window-owner handles before={before} after={after}");
        assert_eq!(
            my_desktop(),
            attached,
            "the thread stayed where it was (it owns a window there)"
        );
        assert_eq!(after, before, "the handle was not closed under the thread");
        // tidy: the thread is its own again
        assert_ne!(unsafe { DestroyWindow(win) }, 0);
        assert_ne!(unsafe { SetThreadDesktop(born) }, 0);
    })
    .join()
    .unwrap();
}

// ---- misuse that the type's !Send makes impossible, characterised -------------------------------

struct Smuggled(DesktopFollower);
// SAFETY: NONE. This is the misuse the type forbids; the test measures what it would cost.
unsafe impl Send for Smuggled {}

/// A follower smuggled to another thread (only possible with an `unsafe impl Send`): the dropping
/// thread is moved to the process's initial desktop (harmless), but the attached thread still uses
/// the handle, so `CloseDesktop` refuses and the handle stays. Printed, not asserted.
#[test]
fn characterise_a_follower_dropped_on_another_thread() {
    let (to_b, from_a) = std::sync::mpsc::channel::<Smuggled>();
    let (b_done, a_wait) = std::sync::mpsc::channel::<()>();
    let a = std::thread::spawn(move || {
        let mut f = DesktopFollower::new();
        assert!(f.follow(), "an interactive desktop is needed");
        let attached = my_desktop();
        to_b.send(Smuggled(f)).unwrap();
        a_wait.recv().unwrap(); // B dropped it
        (attached, my_desktop())
    });
    let b = std::thread::spawn(move || {
        let born = my_desktop();
        let smuggled = from_a.recv().unwrap();
        let before = handles();
        drop(smuggled);
        let after = handles();
        let on = my_desktop();
        b_done.send(()).unwrap();
        (born, on, before, after)
    });
    let (born, on, before, after) = b.join().unwrap();
    let (a_attached, a_after) = a.join().unwrap();
    println!(
        "QAEV3 other-thread: B born={born} B after drop={on} handles {before}->{after}; A attached={a_attached} A after={a_after}"
    );
    assert_eq!(
        on, born,
        "the dropping thread ends on a desktop it could have been born on"
    );
}

/// Two live followers on ONE thread dropped in the wrong order (the older first): the younger one
/// remembered the older one's handle as its way back, which is closed by then. Only possible by
/// holding two followers on a thread (the grabber holds one). Printed, not asserted.
#[test]
fn characterise_two_followers_on_one_thread_dropped_oldest_first() {
    std::thread::spawn(|| {
        let born = my_desktop();
        let h0 = handles();
        let mut a = DesktopFollower::new();
        assert!(a.follow(), "an interactive desktop is needed");
        let mut b = DesktopFollower::new();
        assert!(b.follow());
        drop(a);
        drop(b);
        let h1 = handles();
        let on = my_desktop();
        println!(
            "QAEV3 two-followers (oldest first): thread back on birth desktop: {}; handles {h0}->{h1}",
            on == born
        );
        // clean up whatever is left, for the sake of the other tests
        // SAFETY: plain call; the thread has no window
        unsafe { SetThreadDesktop(born) };
    })
    .join()
    .unwrap();
    std::thread::spawn(|| {
        let born = my_desktop();
        // E-VIEW-6 (701.1, QA finding E5-4): the first use of user32 by a FRESH thread gains handles
        // INSIDE that thread (4 on the QA host) and they stay until the thread ends: they are the
        // thread's own, not the followers'. The handles are counted around the followers only, with
        // the thread's first use of user32 (one follower that comes and goes) taken before `h0`;
        // the old absolute count `h1 <= h0 + 1` failed on every host that has them.
        {
            let mut warm = DesktopFollower::new();
            assert!(warm.follow(), "an interactive desktop is needed");
        }
        assert_eq!(my_desktop(), born, "the warm-up follower leaves the thread where it was");
        let h0 = handles();
        let mut a = DesktopFollower::new();
        assert!(a.follow());
        let mut b = DesktopFollower::new();
        assert!(b.follow());
        drop(b);
        drop(a);
        let h1 = handles();
        println!(
            "QAEV3 two-followers (youngest first): thread back on birth desktop: {}; handles {h0}->{h1}",
            my_desktop() == born
        );
        assert_eq!(my_desktop(), born, "the youngest first is the stack order: it must be clean");
        assert!(
            h1 <= h0 + 1,
            "the two followers left {} handles behind (before {h0}, after {h1})",
            h1 as i64 - h0 as i64
        );
    })
    .join()
    .unwrap();
}

// ---- the REAL capture loop that unwinds ---------------------------------------------------------

/// The real GDI `run_capture` whose frame sink panics on the first frame (the unwind passes over
/// `grabber.cleanup()`): the follower's handle is released (the fix), the thread's desktop is
/// restored. The GDI objects of the grabber (the two DCs and the screen-sized bitmap) are NOT
/// released by an unwind (`FrameGrabber` has no `Drop`; that is older than the slice): the number is
/// printed, because a capture thread that panics repeatedly would leak those.
#[test]
fn the_real_capture_loop_that_unwinds_releases_its_desktop_handle() {
    let n = std::env::var("QAEV3_PANICS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8usize);
    // warm-up: the first loop's one-off handles are not a leak
    let _ = std::thread::spawn(|| {
        let cancel = tokio_util::sync::CancellationToken::new();
        let _ = super::capture::run_capture(50, 10, &cancel, |_| false);
    })
    .join();
    let (h0, g0) = (handles(), gdi_objects());
    for _ in 0..n {
        let r = std::thread::spawn(|| {
            let cancel = tokio_util::sync::CancellationToken::new();
            let _ = super::capture::run_capture(50, 10, &cancel, |_| {
                panic!("the sink panics (a QA test)")
            });
        })
        .join();
        assert!(r.is_err(), "the capture really panicked");
    }
    let (h1, g1) = (handles(), gdi_objects());
    println!("QAEV3 real-capture-unwind x{n}: handles {h0}->{h1}, GDI objects {g0}->{g1}");
    assert!(
        h1 <= h0 + 4,
        "{} handles left by {n} unwinds",
        h1 as i64 - h0 as i64
    );
}

/// The same loop ended the normal way (the sink says stop): handles AND GDI objects are flat.
#[test]
fn the_real_capture_loop_that_stops_normally_releases_everything() {
    let n = std::env::var("QAEV3_STOPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8usize);
    let _ = std::thread::spawn(|| {
        let cancel = tokio_util::sync::CancellationToken::new();
        let _ = super::capture::run_capture(50, 10, &cancel, |_| false);
    })
    .join();
    let (h0, g0) = (handles(), gdi_objects());
    for _ in 0..n {
        std::thread::spawn(|| {
            let cancel = tokio_util::sync::CancellationToken::new();
            let _ = super::capture::run_capture(50, 10, &cancel, |_| false);
        })
        .join()
        .unwrap();
    }
    let (h1, g1) = (handles(), gdi_objects());
    println!("QAEV3 real-capture-stop x{n}: handles {h0}->{h1}, GDI objects {g0}->{g1}");
    assert!(h1 <= h0 + 4, "{} handles left", h1 as i64 - h0 as i64);
    assert!(g1 <= g0, "{} GDI objects left", g1 as i64 - g0 as i64);
}

// ---- memory over many capture loops ------------------------------------------------------------

#[repr(C)]
struct ProcessMemoryCounters {
    cb: u32,
    page_faults: u32,
    peak_working_set: usize,
    working_set: usize,
    quota_peak_paged: usize,
    quota_paged: usize,
    quota_peak_non_paged: usize,
    quota_non_paged: usize,
    pagefile: usize,
    peak_pagefile: usize,
}

#[link(name = "kernel32")]
extern "system" {
    fn K32GetProcessMemoryInfo(process: isize, c: *mut ProcessMemoryCounters, cb: u32) -> i32;
}

/// (working set, private commit) in KiB.
fn memory_kib() -> (usize, usize) {
    // SAFETY: the pseudo handle of this process, an out-structure that lives across the call
    unsafe {
        let mut pmc: ProcessMemoryCounters = std::mem::zeroed();
        pmc.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
        K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb);
        (pmc.working_set >> 10, pmc.pagefile >> 10)
    }
}

/// The E-VIEW-3 restart run showed the working set of the process growing by about 0.1 MB per
/// restart while handles stayed flat. Is it the capture loop (what this run isolates: ONLY
/// `run_capture` started and stopped on a fresh thread, no bridge, no session) or the session
/// machinery of the restart test? The private commit (what a real leak would grow) and the working
/// set are printed every 25 loops; the slope of the second half against the first is what decides.
/// Only the slope of the PRIVATE COMMIT is asserted, loosely (a leak of the frame buffers would be
/// 25 MB per loop).
#[test]
#[ignore = "CAUSE of QA F-QA-13, still red by design: a capture loop on a FRESH std thread grows the private commit by about 10.5 MiB per loop (windows-gnu + mimalloc: the thread's heap is never freed). The agent hands the heap back as its threads end (E-VIEW-5: `thread_heap`); the fix is measured by ..._through_the_hooked_runtime and `heap_hook_win_qa_tests`; long, by hand"]
fn characterise_memory_over_many_capture_loops() {
    let n = std::env::var("QAEV3_MEM_LOOPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100usize);
    let one = || {
        std::thread::spawn(|| {
            let cancel = tokio_util::sync::CancellationToken::new();
            let _ = super::capture::run_capture(50, 10, &cancel, |_| false);
        })
        .join()
        .unwrap();
    };
    one(); // warm-up
    let mut samples = Vec::new();
    for i in 1..=n {
        one();
        if i % 25 == 0 {
            let (ws, commit) = memory_kib();
            println!(
                "QAEV3 memory loop {i}: working set {} MiB, private commit {} MiB, handles {}",
                ws >> 10,
                commit >> 10,
                handles()
            );
            samples.push(commit);
        }
    }
    if samples.len() >= 2 {
        let first = samples[0];
        let last = *samples.last().unwrap();
        let per_loop_kib = (last as i64 - first as i64) / (25 * (samples.len() as i64 - 1));
        println!(
            "QAEV3 memory: private commit {first} KiB -> {last} KiB, {per_loop_kib} KiB per loop"
        );
        assert!(
            per_loop_kib < 5_000,
            "{per_loop_kib} KiB of private commit per capture loop"
        );
    }
}

/// The private commit of the process after `n` runs of `one`, sampled every 25 (a warm-up run first).
fn commit_slope(label: &str, n: usize, one: impl Fn()) -> i64 {
    one();
    let mut samples = Vec::new();
    for i in 1..=n {
        one();
        if i % 25 == 0 {
            let (ws, commit) = memory_kib();
            println!(
                "QAEV3 {label} loop {i}: working set {} MiB, private commit {} MiB, handles {}",
                ws >> 10,
                commit >> 10,
                handles()
            );
            samples.push(commit);
        }
    }
    if samples.len() < 2 {
        return 0;
    }
    let per_loop =
        (*samples.last().unwrap() as i64 - samples[0] as i64) / (25 * (samples.len() as i64 - 1));
    println!("QAEV3 {label}: {per_loop} KiB of private commit per loop");
    per_loop
}

/// CONTROL 1 for `characterise_memory_over_many_capture_loops`: the two big buffers of a capture loop
/// (the RGB buffer, 2560x1440x3, and the BGRA buffer, x4), allocated zeroed, written all over and
/// dropped, on a fresh thread each time, with no capture and no GDI at all. If this grows, it is the
/// allocator of this build, not the capture.
#[test]
#[ignore = "bisect control of QA F-QA-13, by hand"]
fn characterise_commit_of_big_zeroed_buffers() {
    let n = std::env::var("QAEV3_MEM_LOOPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100usize);
    commit_slope("control-buffers", n, || {
        std::thread::spawn(|| {
            let mut rgb = vec![0u8; 2560 * 1440 * 3];
            rgb.fill(7);
            let mut bgra = vec![0u8; 2560 * 1440 * 4];
            bgra.fill(9);
            std::hint::black_box((&rgb, &bgra));
        })
        .join()
        .unwrap();
    });
}

/// CONTROL 2: only the GDI half of a grab, as `FrameGrabber` does it (screen DC, compatible DC,
/// screen-sized compatible bitmap, one BitBlt, one GetDIBits into a BGRA buffer, then the cleanup
/// in the same order), on a fresh thread each time, and nothing else (no JPEG, no RGB buffer).
#[test]
#[ignore = "bisect control of QA F-QA-13, by hand"]
fn characterise_commit_of_the_gdi_grab_alone() {
    use std::ptr::null_mut;
    use winapi::um::wingdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits,
        SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, SRCCOPY,
    };
    use winapi::um::winuser::{GetDC, GetSystemMetrics, ReleaseDC, SM_CXSCREEN, SM_CYSCREEN};
    let n = std::env::var("QAEV3_MEM_LOOPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100usize);
    commit_slope("control-gdi", n, || {
        std::thread::spawn(|| unsafe {
            let (w, h) = (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
            let screen_dc = GetDC(null_mut());
            let mem_dc = CreateCompatibleDC(screen_dc);
            let bmp = CreateCompatibleBitmap(screen_dc, w, h);
            let old = SelectObject(mem_dc, bmp as _);
            let mut buf = vec![0u8; (w * h * 4) as usize];
            assert_ne!(BitBlt(mem_dc, 0, 0, w, h, screen_dc, 0, 0, SRCCOPY), 0);
            let mut bi: BITMAPINFO = std::mem::zeroed();
            bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            bi.bmiHeader.biWidth = w;
            bi.bmiHeader.biHeight = -h;
            bi.bmiHeader.biPlanes = 1;
            bi.bmiHeader.biBitCount = 32;
            bi.bmiHeader.biCompression = BI_RGB;
            assert_ne!(
                GetDIBits(
                    mem_dc,
                    bmp,
                    0,
                    h as u32,
                    buf.as_mut_ptr() as *mut _,
                    &mut bi,
                    DIB_RGB_COLORS
                ),
                0
            );
            std::hint::black_box(&buf);
            SelectObject(mem_dc, old);
            DeleteObject(bmp as _);
            DeleteDC(mem_dc);
            ReleaseDC(null_mut(), screen_dc);
        })
        .join()
        .unwrap();
    });
}

/// CONTROL 3 (bisect of `characterise_memory_over_many_capture_loops`, which grew the private commit
/// by about 10.5 MiB per loop, the size of the RGB buffer): ONE thread runs the whole `run_capture`
/// again and again. Flat here and growing with a fresh thread per loop would mean a per-thread cost.
#[test]
#[ignore = "bisect control of QA F-QA-13, by hand"]
fn characterise_commit_of_repeated_capture_loops_on_one_thread() {
    let n = std::env::var("QAEV3_MEM_LOOPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100usize);
    std::thread::spawn(move || {
        commit_slope("same-thread-capture", n, || {
            let cancel = tokio_util::sync::CancellationToken::new();
            let _ = super::capture::run_capture(50, 10, &cancel, |_| false);
        });
    })
    .join()
    .unwrap();
}

/// CONTROL 4: only the JPEG encode of a 2560x1440 RGB buffer, as `run_capture` does it, on a fresh
/// thread each time.
#[test]
#[ignore = "bisect control of QA F-QA-13 (this one grows: the JPEG encode of a fresh thread), by hand"]
fn characterise_commit_of_the_jpeg_encode_alone() {
    use image::codecs::jpeg::JpegEncoder;
    use image::ColorType;
    let n = std::env::var("QAEV3_MEM_LOOPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100usize);
    commit_slope("control-jpeg", n, || {
        std::thread::spawn(|| {
            let (w, h) = (2560usize, 1440usize);
            let mut rgb = vec![0u8; w * h * 3];
            for (i, b) in rgb.iter_mut().enumerate() {
                *b = (i % 251) as u8;
            }
            let mut out = std::io::Cursor::new(Vec::new());
            let mut enc = JpegEncoder::new_with_quality(&mut out, 50);
            enc.encode(&rgb, w as u32, h as u32, ColorType::Rgb8.into())
                .unwrap();
            std::hint::black_box(out.into_inner());
        })
        .join()
        .unwrap();
    });
}

/// CONTROL 5: only the `DesktopFollower` (attach to the input desktop, drop), on a fresh thread each
/// time.
#[test]
#[ignore = "bisect control of QA F-QA-13, by hand"]
fn characterise_commit_of_the_follower_alone() {
    let n = std::env::var("QAEV3_MEM_LOOPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100usize);
    commit_slope("control-follower", n, || {
        std::thread::spawn(|| {
            let mut f = DesktopFollower::new();
            assert!(f.follow(), "an interactive desktop is needed");
            drop(f);
        })
        .join()
        .unwrap();
    });
}

/// CONTROL 6: the GDI half of a grab (control 2) WITH the follower attached first, on a fresh thread
/// each time: the thread sits on the input desktop's own handle while it creates and frees the bitmap.
#[test]
#[ignore = "bisect control of QA F-QA-13, by hand"]
fn characterise_commit_of_the_gdi_grab_with_the_follower_attached() {
    use std::ptr::null_mut;
    use winapi::um::wingdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits,
        SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, SRCCOPY,
    };
    use winapi::um::winuser::{GetDC, GetSystemMetrics, ReleaseDC, SM_CXSCREEN, SM_CYSCREEN};
    let n = std::env::var("QAEV3_MEM_LOOPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100usize);
    commit_slope("control-gdi-follower", n, || {
        std::thread::spawn(|| unsafe {
            let mut f = DesktopFollower::new();
            assert!(f.follow(), "an interactive desktop is needed");
            let (w, h) = (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
            let screen_dc = GetDC(null_mut());
            let mem_dc = CreateCompatibleDC(screen_dc);
            let bmp = CreateCompatibleBitmap(screen_dc, w, h);
            let old = SelectObject(mem_dc, bmp as _);
            let mut buf = vec![0u8; (w * h * 4) as usize];
            assert_ne!(BitBlt(mem_dc, 0, 0, w, h, screen_dc, 0, 0, SRCCOPY), 0);
            let mut bi: BITMAPINFO = std::mem::zeroed();
            bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            bi.bmiHeader.biWidth = w;
            bi.bmiHeader.biHeight = -h;
            bi.bmiHeader.biPlanes = 1;
            bi.bmiHeader.biBitCount = 32;
            bi.bmiHeader.biCompression = BI_RGB;
            assert_ne!(
                GetDIBits(
                    mem_dc,
                    bmp,
                    0,
                    h as u32,
                    buf.as_mut_ptr() as *mut _,
                    &mut bi,
                    DIB_RGB_COLORS
                ),
                0
            );
            std::hint::black_box(&buf);
            SelectObject(mem_dc, old);
            DeleteObject(bmp as _);
            DeleteDC(mem_dc);
            ReleaseDC(null_mut(), screen_dc);
            drop(f);
        })
        .join()
        .unwrap();
    });
}

// ---- E-VIEW-4: what the JPEG encode of a fresh thread leaves behind (F-QA-13) ---------------------

extern "C" {
    /// mimalloc's own thread-exit hook and collector (the exe links mimalloc as the global allocator).
    fn mi_thread_done();
    fn mi_collect(force: bool);
}

/// One JPEG encode of a 2560x1440 RGB buffer as `run_capture` does it, with the output vector of the
/// given starting capacity.
fn jpeg_encode_once(out_capacity: usize) {
    use image::codecs::jpeg::JpegEncoder;
    use image::ColorType;
    let (w, h) = (2560usize, 1440usize);
    let mut rgb = vec![0u8; w * h * 3];
    for (i, b) in rgb.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    let mut out = std::io::Cursor::new(Vec::with_capacity(out_capacity));
    let mut enc = JpegEncoder::new_with_quality(&mut out, 50);
    enc.encode(&rgb, w as u32, h as u32, ColorType::Rgb8.into())
        .unwrap();
    std::hint::black_box(out.into_inner());
}

fn mem_loops() -> usize {
    std::env::var("QAEV3_MEM_LOOPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100usize)
}

/// DIAGNOSIS 1: the encode, then `mi_thread_done()` by hand at the end of the fresh thread.
#[test]
#[ignore = "diagnosis of QA F-QA-13, by hand"]
fn diagnose_jpeg_encode_then_mi_thread_done() {
    commit_slope("diag-thread-done", mem_loops(), || {
        std::thread::spawn(|| {
            jpeg_encode_once(0);
            // SAFETY: the allocator's own hook, called once at the end of a thread that allocates no more
            unsafe { mi_thread_done() };
        })
        .join()
        .unwrap();
    });
}

/// DIAGNOSIS 2: the encode, then `mi_collect(true)` at the end of the fresh thread.
#[test]
#[ignore = "diagnosis of QA F-QA-13, by hand"]
fn diagnose_jpeg_encode_then_mi_collect() {
    commit_slope("diag-collect", mem_loops(), || {
        std::thread::spawn(|| {
            jpeg_encode_once(0);
            // SAFETY: the allocator's own collector, no pointer involved
            unsafe { mi_collect(true) };
        })
        .join()
        .unwrap();
    });
}

/// DIAGNOSIS 3: the output vector pre-sized to 16 MiB, so that it never grows by doubling through the
/// sizes the thread's own heap serves.
#[test]
#[ignore = "diagnosis of QA F-QA-13, by hand"]
fn diagnose_jpeg_encode_with_a_presized_output() {
    commit_slope("diag-presized", mem_loops(), || {
        std::thread::spawn(|| jpeg_encode_once(16 << 20))
            .join()
            .unwrap();
    });
}

/// DIAGNOSIS 4: the plain encode on a fresh thread (as control 4), for the same exe and env.
#[test]
#[ignore = "diagnosis of QA F-QA-13, by hand"]
fn diagnose_jpeg_encode_plain() {
    commit_slope("diag-plain", mem_loops(), || {
        std::thread::spawn(|| jpeg_encode_once(0)).join().unwrap();
    });
}

/// DIAGNOSIS 5: only small vectors grown by doubling to 3 MiB on a fresh thread (no JPEG at all).
#[test]
#[ignore = "diagnosis of QA F-QA-13, by hand"]
fn diagnose_a_vector_grown_by_doubling() {
    commit_slope("diag-vec-doubling", mem_loops(), || {
        std::thread::spawn(|| {
            let mut v: Vec<u8> = Vec::new();
            for i in 0..(3 << 20) {
                v.push(i as u8);
            }
            std::hint::black_box(v);
        })
        .join()
        .unwrap();
    });
}

/// E-VIEW-4 / E-VIEW-5: the FIX of F-QA-13, measured. `capture::capture_loop` (the real GDI grab, the first
/// frame, the sink says stop: the receiver of the channel is gone) run `QAEV3_MEM_LOOPS` times on a
/// runtime whose own blocking threads end at once (`thread_keep_alive` zero), so that the old
/// `spawn_blocking` path would have had a fresh thread per loop. On the runtime the agent builds
/// (`thread_heap::multi_thread_builder`: each stopping thread gives its heap back) the private commit is flat.
#[test]
#[ignore = "native measurement of the F-QA-13 fix, long, by hand"]
fn characterise_memory_over_many_capture_loops_through_the_hooked_runtime() {
    let mut builder = crate::thread_heap::multi_thread_builder();
    let rt = builder
        .worker_threads(2)
        .thread_keep_alive(std::time::Duration::ZERO)
        .build()
        .unwrap();
    let before = handles();
    let slope = commit_slope("kept-thread-capture-loop", mem_loops(), || {
        rt.block_on(async {
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            drop(rx);
            let outcome = super::capture::capture_loop(
                "s",
                tx,
                50,
                10,
                tokio_util::sync::CancellationToken::new(),
            )
            .await;
            assert!(outcome.is_ok(), "{outcome:?}");
        });
    });
    println!(
        "QAEV3 kept-thread-capture-loop: handles {before}->{}, GDI objects {}",
        handles(),
        gdi_objects()
    );
    assert!(
        slope < 1_000,
        "{slope} KiB of private commit per capture loop"
    );
}
