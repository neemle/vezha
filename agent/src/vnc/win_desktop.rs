//! Windows desktop plumbing for the VNC helper:
//!
//! * [`DesktopFollower`] — keeps the calling thread attached to whatever
//!   desktop currently receives input (`Default`, the `Winlogon` login /
//!   lock screen, or the UAC secure desktop). GDI capture and
//!   `SendInput` only see the desktop the *thread* is attached to, so
//!   without this the viewer goes black the moment the screen locks.
//!   Attaching to `Winlogon` needs SYSTEM, which the helper has.
//! * [`set_resolution`] / [`restore_resolution`] — viewer-driven resize.

use std::ptr;
use std::sync::Mutex;

use winapi::shared::minwindef::FALSE;
use winapi::shared::windef::HDESK;
use winapi::um::processthreadsapi::GetCurrentThreadId;
use winapi::um::wingdi::DEVMODEW;
use winapi::um::winnt::GENERIC_ALL;
use winapi::um::winuser::{
    ChangeDisplaySettingsExW, CloseDesktop, EnumDisplaySettingsW, GetSystemMetrics,
    GetThreadDesktop, GetUserObjectInformationW, OpenInputDesktop, SetThreadDesktop, SM_CXSCREEN,
    SM_CYSCREEN,
};

// Win32 values, spelled out so the build doesn't depend on which winapi
// module happens to export them.
const ENUM_CURRENT_SETTINGS: u32 = 0xFFFF_FFFF;
const DM_PELSWIDTH: u32 = 0x0008_0000;
const DM_PELSHEIGHT: u32 = 0x0010_0000;
const DISP_CHANGE_SUCCESSFUL: i32 = 0;
const UOI_NAME: i32 = 2;

/// Not `Send` (it holds raw handles), so it is created, used and dropped on ONE thread: that is
/// what lets `Drop` detach exactly the thread that attached (VEZHA-26 E-VIEW-3, QA F-QA-3).
pub struct DesktopFollower {
    current: HDESK,
    name: String,
    /// The desktop the thread was attached to BEFORE the first `follow` of this follower (the
    /// desktop it was born on). Not ours: `GetThreadDesktop` hands out a handle that is never
    /// closed. `Drop` moves the thread back to it, because `CloseDesktop` refuses a desktop the
    /// calling thread is still attached to.
    original: HDESK,
}

impl DesktopFollower {
    pub fn new() -> Self {
        Self {
            current: ptr::null_mut(),
            name: String::new(),
            original: ptr::null_mut(),
        }
    }

    /// Attach the calling thread to the current input desktop. Returns
    /// `true` when that is a different desktop than last time (callers
    /// must rebuild any DCs / bitmaps created on the old one). Silently
    /// keeps the old attachment if the input desktop can't be opened,
    /// which happens briefly during secure-desktop transitions.
    pub fn follow(&mut self) -> bool {
        unsafe {
            let input = OpenInputDesktop(0, FALSE, GENERIC_ALL);
            if input.is_null() {
                return false;
            }
            let name = desktop_name(input);
            if !self.current.is_null() && name == self.name {
                CloseDesktop(input);
                return false;
            }
            // Remember where the thread was before we first moved it (read before the move).
            let before = GetThreadDesktop(GetCurrentThreadId());
            if SetThreadDesktop(input) == 0 {
                CloseDesktop(input);
                return false;
            }
            let old = std::mem::replace(&mut self.current, input);
            if old.is_null() {
                // the first attach of this follower: `before` is the thread's own desktop. Later
                // ones read one of OUR handles there, which must never become the way back.
                self.original = before;
            } else {
                // Safe now: the thread no longer uses it.
                CloseDesktop(old);
            }
            if name != self.name {
                tracing::info!("VNC helper attached to desktop '{}'", name);
            }
            self.name = name;
            true
        }
    }
}

impl Drop for DesktopFollower {
    /// Release the desktop handle `OpenInputDesktop` gave us (VEZHA-26 E-VIEW-3, QA F-QA-3: every
    /// capture loop that ended left one kernel handle behind). The calling thread is still attached
    /// to that desktop, and `CloseDesktop` fails on such a desktop, so the thread goes back to the
    /// desktop it was born on first. If it cannot (a thread that owns a window or a hook on the
    /// desktop refuses to move), the handle is left alone rather than closed under the thread.
    fn drop(&mut self) {
        if self.current.is_null() {
            return;
        }
        unsafe {
            if !self.original.is_null() && SetThreadDesktop(self.original) == 0 {
                tracing::warn!(
                    "VNC helper could not detach from desktop '{}'; its handle stays open",
                    self.name
                );
                return;
            }
            if CloseDesktop(self.current) == 0 {
                tracing::warn!("VNC helper could not close desktop '{}'", self.name);
            }
        }
        self.current = ptr::null_mut();
    }
}

unsafe fn desktop_name(desk: HDESK) -> String {
    let mut buf = [0u16; 256];
    let mut needed = 0u32;
    let ok = GetUserObjectInformationW(
        desk as _,
        UOI_NAME,
        buf.as_mut_ptr() as *mut _,
        (buf.len() * 2) as u32,
        &mut needed,
    );
    if ok == 0 {
        return String::new();
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

// ---------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------

/// Resolution the display had before the first viewer-driven resize.
static ORIGINAL: Mutex<Option<(u32, u32)>> = Mutex::new(None);

fn current_size() -> (u32, u32) {
    unsafe {
        (
            GetSystemMetrics(SM_CXSCREEN) as u32,
            GetSystemMetrics(SM_CYSCREEN) as u32,
        )
    }
}

fn apply(w: u32, h: u32) -> bool {
    unsafe {
        let mut dm: DEVMODEW = std::mem::zeroed();
        dm.dmSize = std::mem::size_of::<DEVMODEW>() as u16;
        if EnumDisplaySettingsW(ptr::null(), ENUM_CURRENT_SETTINGS, &mut dm) == 0 {
            return false;
        }
        dm.dmPelsWidth = w;
        dm.dmPelsHeight = h;
        dm.dmFields |= DM_PELSWIDTH | DM_PELSHEIGHT;
        // flags = 0: dynamic change for this session, not persisted to
        // the registry, so a reboot always returns to the user's mode.
        ChangeDisplaySettingsExW(ptr::null(), &mut dm, ptr::null_mut(), 0, ptr::null_mut())
            == DISP_CHANGE_SUCCESSFUL
    }
}

/// Switch the primary display to `w`x`h`. An exact mode is tried first
/// (a virtual display driver accepts arbitrary sizes); a physical
/// monitor only offers its advertised modes, so otherwise the closest
/// advertised mode that fits inside the request is used. Returns the
/// resolution that is now active.
pub fn set_resolution(w: u32, h: u32) -> Result<(u32, u32), String> {
    if !(320..=16384).contains(&w) || !(200..=16384).contains(&h) {
        return Err(format!("unreasonable size {}x{}", w, h));
    }
    // Even width keeps JPEG chroma subsampling and most drivers happy.
    let (w, h) = (w & !1, h & !1);

    let before = current_size();
    if let Ok(mut orig) = ORIGINAL.lock() {
        if orig.is_none() && before.0 > 0 {
            *orig = Some(before);
        }
    }
    if before == (w, h) {
        return Ok(before);
    }

    if apply(w, h) {
        return Ok(current_size());
    }

    let mut best: Option<(u32, u32, f64)> = None;
    unsafe {
        let want_aspect = w as f64 / h as f64;
        let want_area = (w as f64) * (h as f64);
        let mut i = 0u32;
        loop {
            let mut dm: DEVMODEW = std::mem::zeroed();
            dm.dmSize = std::mem::size_of::<DEVMODEW>() as u16;
            if EnumDisplaySettingsW(ptr::null(), i, &mut dm) == 0 {
                break;
            }
            i += 1;
            let (mw, mh) = (dm.dmPelsWidth, dm.dmPelsHeight);
            if mw == 0 || mh == 0 || dm.dmBitsPerPel < 24 {
                continue;
            }
            let fits = mw <= w && mh <= h;
            let aspect_diff = ((mw as f64 / mh as f64) - want_aspect).abs();
            let area_gap = (1.0 - (mw as f64 * mh as f64) / want_area).abs();
            let cost = aspect_diff * 2.0 + area_gap + if fits { 0.0 } else { 10.0 };
            if best.map_or(true, |(_, _, c)| cost < c) {
                best = Some((mw, mh, cost));
            }
        }
    }
    match best {
        Some((bw, bh, _)) if (bw, bh) == before => Ok(before),
        Some((bw, bh, _)) if apply(bw, bh) => Ok(current_size()),
        _ => Err(format!("display refused {}x{}", w, h)),
    }
}

/// Put the display back to the resolution it had before the viewer
/// resized it. No-op if it was never changed.
pub fn restore_resolution() {
    let orig = ORIGINAL.lock().ok().and_then(|mut o| o.take());
    if let Some((w, h)) = orig {
        if current_size() != (w, h) && !apply(w, h) {
            tracing::warn!("Could not restore display to {}x{}", w, h);
        }
    }
}
