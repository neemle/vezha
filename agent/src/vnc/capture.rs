use std::io::Cursor;
use std::time::{Duration, Instant};
use image::codecs::jpeg::JpegEncoder;
use image::ColorType;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::grpc::proto::{agent_to_server, AgentToServer, VncData, VncAction};

/// Maximum interval between sent frames even when the screen hasn't
/// changed. The browser doesn't strictly need a refresh — it keeps
/// rendering the last received JPEG — but we send a periodic
/// keep-frame so the client knows the pipeline is alive and so the
/// per-stream NATS / h2 hops don't go idle long enough for
/// middleboxes to evict them.
const KEEPALIVE_FRAME_INTERVAL: Duration = Duration::from_secs(5);

pub async fn capture_loop(
    session_id: &str,
    tx: mpsc::Sender<AgentToServer>,
    quality: u8,
    fps: u32,
    cancel: CancellationToken,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    capture_loop_on(&CAPTURE_THREADS, session_id, tx, quality, fps, cancel).await
}

/// [`capture_loop`] on a given pool of capture threads (a test passes its own).
async fn capture_loop_on(
    pool: &CaptureThreads,
    session_id: &str,
    tx: mpsc::Sender<AgentToServer>,
    quality: u8,
    fps: u32,
    cancel: CancellationToken,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let sid = session_id.to_string();
    // the loop runs on a thread that is not a tokio one: it hands each frame to the agent's runtime
    let rt = tokio::runtime::Handle::current();

    let done = pool.spawn(
        move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            run_capture(quality, fps, &cancel, |jpeg_bytes| {
                rt.block_on(tx.send(AgentToServer {
                    payload: Some(agent_to_server::Payload::VncData(VncData {
                        session_id: sid.clone(),
                        data: jpeg_bytes,
                        action: VncAction::Frame.into(),
                    })),
                }))
                .is_ok()
            })
        },
    )?;

    match done.await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err("the capture loop panicked".into()),
        Err(_) => Err("the capture thread ended without a result".into()),
    }
}

/// The global pool of capture threads (see [`CaptureThreads`]).
static CAPTURE_THREADS: CaptureThreads = CaptureThreads::new();

/// The global pool, for the RDP bridge's thread (`VncManager::start_rdp`).
#[cfg(any(windows, test))]
pub(crate) fn capture_threads() -> &'static CaptureThreads {
    &CAPTURE_THREADS
}

/// What a capture thread hands back once it is idle again: it publishes the loop's result.
type Publish = Box<dyn FnOnce() + Send + 'static>;
/// One blocking capture loop, run on a capture thread; it returns the publication of its result.
type CaptureJob = Box<dyn FnOnce() -> Publish + Send + 'static>;

struct PoolState {
    /// Jobs handed to an idle thread that has not taken them yet (never more than `idle`).
    queue: std::collections::VecDeque<CaptureJob>,
    /// Threads that wait for a job and have none reserved.
    idle: usize,
    /// Threads ever started (a test asserts that a repeated loop starts none).
    spawned: usize,
    /// The pool was dropped: its threads end (only a test's own pool is ever dropped).
    closed: bool,
}

struct PoolShared {
    state: std::sync::Mutex<PoolState>,
    wake: std::sync::Condvar,
}

/// Threads for the blocking capture loops that, once started, are KEPT and handed the next loop
/// (E-VIEW-4, QA F-QA-13). A capture loop used to run on a thread of tokio's blocking pool,
/// and that pool ends a thread that has been idle for 10 s, so a viewer session on an agent that
/// had been idle started the loop on a NEW thread. In the windows-gnu build with mimalloc, measured
/// natively, the JPEG encode of a loop on a fresh thread left about 10.5 MiB of private commit
/// behind when that thread ended (300 loops: 276 MiB to 3.1 GiB); the same loop repeated on one
/// thread is flat. Reusing the threads costs one thread per capture loop that ever ran at the same
/// time (one in practice; two while a restarted loop overlaps the end of the old one) and an idle
/// thread's heap stays committed, which is far less than a thread's leak every session.
pub(crate) struct CaptureThreads {
    shared: std::sync::OnceLock<std::sync::Arc<PoolShared>>,
}

impl CaptureThreads {
    pub(crate) const fn new() -> Self {
        Self {
            shared: std::sync::OnceLock::new(),
        }
    }

    fn shared(&self) -> &std::sync::Arc<PoolShared> {
        self.shared.get_or_init(|| {
            std::sync::Arc::new(PoolShared {
                state: std::sync::Mutex::new(PoolState {
                    queue: std::collections::VecDeque::new(),
                    idle: 0,
                    spawned: 0,
                    closed: false,
                }),
                wake: std::sync::Condvar::new(),
            })
        })
    }

    /// How many threads this pool has started.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn spawned(&self) -> usize {
        self.shared().state.lock().unwrap().spawned
    }

    /// How many threads wait for a loop (and have none reserved).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn idle(&self) -> usize {
        self.shared().state.lock().unwrap().idle
    }

    /// Run `f` on an idle capture thread, or on a new one when none is idle. The receiver gets what
    /// `f` returned, or the payload of its panic (the thread survives it and takes the next loop).
    /// By the time the result can be seen the thread is idle again: a loop that is started right
    /// after another one ended finds that thread.
    pub(crate) fn spawn<R: Send + 'static>(
        &self,
        f: impl FnOnce() -> R + Send + 'static,
    ) -> std::io::Result<tokio::sync::oneshot::Receiver<std::thread::Result<R>>> {
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let job: CaptureJob = Box::new(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
            Box::new(move || {
                let _ = done_tx.send(result);
            })
        });
        let shared = self.shared();
        let mut state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.idle > 0 {
            state.idle -= 1;
            state.queue.push_back(job);
            drop(state);
            shared.wake.notify_one();
            return Ok(done_rx);
        }
        state.spawned += 1;
        drop(state);
        let worker = shared.clone();
        std::thread::Builder::new()
            .name("vezha-capture".to_string())
            .spawn(move || worker_main(&worker, job))?;
        Ok(done_rx)
    }
}

impl Drop for CaptureThreads {
    fn drop(&mut self) {
        if let Some(shared) = self.shared.get() {
            shared
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .closed = true;
            shared.wake.notify_all();
        }
    }
}

fn worker_main(shared: &PoolShared, first: CaptureJob) {
    let mut job = first;
    loop {
        let publish = job();
        let mut state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        // idle and published in one step under the lock: a `spawn` that has seen the result takes
        // the lock after this, and finds this thread idle (see `spawn`)
        state.idle += 1;
        publish();
        loop {
            if let Some(next) = state.queue.pop_front() {
                job = next;
                break;
            }
            if state.closed {
                return;
            }
            state = shared.wake.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// Blocking capture + JPEG-encode loop. Each encoded frame is handed to
/// `send_frame`; returning `false` from it ends the loop. Shared by the
/// in-process path (`capture_loop`) and the Windows console-session
/// helper (`win_session`), which ships frames over a named pipe.
pub fn run_capture(
    quality: u8,
    fps: u32,
    cancel: &CancellationToken,
    mut send_frame: impl FnMut(Vec<u8>) -> bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let frame_interval = Duration::from_millis(1000 / fps.max(1) as u64);
    let mut grabber = FrameGrabber::new()?;


    let width = grabber.width();
    let height = grabber.height();

    // Pre-allocate reusable buffers
    let mut rgb = vec![0u8; width * height * 3];

    // Frame-deduplication state. `last_frame_hash` is the FxHash of
    // the BGRA buffer of the last frame we actually sent. If the
    // current frame hashes to the same value AND it's been less
    // than KEEPALIVE_FRAME_INTERVAL since that send, we skip the
    // JPEG encode + transmit entirely. Skipping is a *huge* win:
    // an idle desktop frames out at ~10 fps × ~80 KB = ~800 KB/s
    // even when nothing is changing on screen, and that
    // bandwidth eats into the agent's single h2 stream that's
    // also carrying telemetry, terminal data, and command
    // results. Heavy VNC bandwidth was triggering h2 flow-control
    // stalls and stream resets, which manifested to the user as
    // both VNC AND terminal freezing during the 5s reconnect.
    //
    // We use BGRA as the hash input rather than the encoded JPEG:
    // the screen is almost always pixel-identical when idle, but
    // JPEG output can vary subtly between encodes (encoder state
    // / DCT rounding) → encoded-byte hash would fail to dedupe.
    let mut last_frame_hash: u64 = 0;
    let mut last_send_at = Instant::now() - KEEPALIVE_FRAME_INTERVAL;

    loop {
        if cancel.is_cancelled() {
            break;
        }

        let frame_start = Instant::now();

        // Follow desktop switches (login screen / lock / UAC) and
        // display-mode changes (viewer-driven resize). A rebuilt grabber
        // has new dimensions, so force the next frame out.
        match grabber.refresh() {
            Ok(true) => last_frame_hash = 0,
            Ok(false) => {}
            Err(e) => {
                tracing::warn!("VNC grabber refresh failed (retrying): {}", e);
                std::thread::sleep(Duration::from_millis(500));
                continue;
            }
        }

        // grab() populates grabber's internal BGRA buffer
        match grabber.grab() {
            GrabStatus::Ok => {}
            GrabStatus::Retry => {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            GrabStatus::Error(e) => {
                // Don't break the capture loop on a single grab
                // failure — it strands the session forever even
                // after the underlying cause is gone. Most often
                // this fires when:
                //   - the host PC is sleeping (BitBlt fails until
                //     the desktop session is resumed)
                //   - the active session changed (UAC prompt,
                //     fast-user-switch, lock screen)
                //   - GPU driver hiccup
                // Each of these recovers within seconds. Log,
                // back off briefly, and retry — the user gets a
                // black screen for the duration of the issue but
                // VNC resumes the moment grab() succeeds again.
                tracing::warn!(
                    "VNC capture error (retrying in 1s): {}", e,
                );
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
        }

        let bgra = grabber.bgra();
        let w = grabber.width();
        let h = grabber.height();

        // Frame dedup: hash the BGRA buffer. If the screen is
        // unchanged AND we've sent something recently enough,
        // skip the whole encode+send.
        let frame_hash = fast_hash(bgra);
        if frame_hash == last_frame_hash
            && last_send_at.elapsed() < KEEPALIVE_FRAME_INTERVAL
        {
            let elapsed = frame_start.elapsed();
            if elapsed < frame_interval {
                std::thread::sleep(frame_interval - elapsed);
            }
            continue;
        }

        // Resize RGB buffer if dimensions changed
        let rgb_len = w * h * 3;
        if rgb.len() != rgb_len {
            rgb.resize(rgb_len, 0);
        }

        // Convert BGRA to RGB in pre-allocated buffer
        let stride = bgra.len() / h;
        let mut dst = 0;
        for y in 0..h {
            for x in 0..w {
                let i = y * stride + x * 4;
                rgb[dst] = bgra[i + 2];     // R
                rgb[dst + 1] = bgra[i + 1]; // G
                rgb[dst + 2] = bgra[i];     // B
                dst += 3;
            }
        }

        // Encode JPEG
        let mut jpeg_buf = Cursor::new(Vec::new());
        let mut encoder = JpegEncoder::new_with_quality(
            &mut jpeg_buf,
            quality,
        );
        if let Err(e) = encoder.encode(
            &rgb[..rgb_len],
            w as u32,
            h as u32,
            ColorType::Rgb8.into(),
        ) {
            tracing::error!("JPEG encode error: {}", e);
            continue;
        }

        let jpeg_bytes = jpeg_buf.into_inner();

        if !send_frame(jpeg_bytes) {
            break;
        }

        last_frame_hash = frame_hash;
        last_send_at = Instant::now();

        let elapsed = frame_start.elapsed();
        if elapsed < frame_interval {
            std::thread::sleep(frame_interval - elapsed);
        }
    }

    grabber.cleanup();
    Ok(())
}

/// Fast 64-bit non-crypto hash for frame deduplication. FNV-1a over
/// strided sample bytes — we don't need a strong hash here, just a
/// stable fingerprint of "is this BGRA buffer pixel-identical to the
/// previous one." Sampling every 31st byte keeps the cost under
/// 1 ms for a 4K frame while still catching any change a human
/// would notice. (For a static-pixel collision an attacker would
/// need to surgically alter pixels at exactly the gaps between
/// samples — at which point they're already on the host.)
fn fast_hash(buf: &[u8]) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf29ce484222325;
    const FNV_PRIME: u64 = 0x100000001b3;
    let mut h: u64 = FNV_OFFSET;
    let mut i = 0;
    while i < buf.len() {
        h ^= buf[i] as u64;
        h = h.wrapping_mul(FNV_PRIME);
        i += 31;
    }
    // Mix in the length so a buffer-size change forces a miss even
    // if the sampled bytes happen to align.
    h ^= buf.len() as u64;
    h.wrapping_mul(FNV_PRIME)
}

enum GrabStatus {
    Ok,
    Retry,
    Error(String),
}

// ---------------------------------------------------------------------------
// macOS backend: scrap (Quartz)
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
struct FrameGrabber {
    capturer: scrap::Capturer,
    logical_w: usize,
    logical_h: usize,
    actual_dims: Option<(usize, usize)>,
    bgra_buf: Vec<u8>,
}

#[cfg(target_os = "macos")]
impl FrameGrabber {
    fn refresh(&mut self) -> Result<bool, String> {
        Ok(false)
    }

    fn new() -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let display = scrap::Display::primary()
            .map_err(|e| format!("No display: {}", e))?;
        let w = display.width();
        let h = display.height();
        let capturer = scrap::Capturer::new(display)
            .map_err(|e| format!("Capturer init: {}", e))?;
        Ok(Self {
            capturer,
            logical_w: w,
            logical_h: h,
            actual_dims: None,
            bgra_buf: Vec::new(),
        })
    }

    fn width(&self) -> usize {
        self.actual_dims.map(|(w, _)| w).unwrap_or(self.logical_w)
    }

    fn height(&self) -> usize {
        self.actual_dims.map(|(_, h)| h).unwrap_or(self.logical_h)
    }

    fn bgra(&self) -> &[u8] {
        &self.bgra_buf
    }

    fn grab(&mut self) -> GrabStatus {
        let frame = match self.capturer.frame() {
            Ok(f) => f,
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                return GrabStatus::Retry;
            }
            Err(e) => {
                return GrabStatus::Error(format!("{}", e));
            }
        };

        let (w, h) = *self.actual_dims.get_or_insert_with(|| {
            detect_frame_dims(frame.len(), self.logical_w, self.logical_h)
        });
        self.logical_w = w;
        self.logical_h = h;

        // Copy frame into reusable buffer
        let len = frame.len();
        self.bgra_buf.resize(len, 0);
        self.bgra_buf.copy_from_slice(&frame);

        GrabStatus::Ok
    }

    fn cleanup(&mut self) {
        // On macOS, scrap's Capturer wraps a CGDisplayStream.
        // Sleeping briefly lets CoreGraphics drain pending callbacks.
        std::thread::sleep(Duration::from_millis(150));
    }
}

#[cfg(target_os = "macos")]
fn detect_frame_dims(
    frame_len: usize,
    logical_w: usize,
    logical_h: usize,
) -> (usize, usize) {
    for scale in 1..=4usize {
        let w = logical_w * scale;
        let h = logical_h * scale;
        if frame_len == w * h * 4 {
            return (w, h);
        }
        let aligned_stride = (w * 4 + 63) & !63;
        if frame_len == aligned_stride * h {
            return (w, h);
        }
    }

    let aspect = logical_w as f64 / logical_h as f64;
    let est_h = ((frame_len as f64) / (4.0 * aspect)).sqrt();
    let search_lo = (est_h * 0.8) as usize;
    let search_hi = (est_h * 1.25) as usize;

    let best = (search_lo..=search_hi)
        .filter(|&h| h > 0 && frame_len % h == 0)
        .filter(|&h| {
            let stride = frame_len / h;
            stride % 4 == 0 && stride / 4 >= logical_w
        })
        .min_by_key(|&h| {
            let stride = frame_len / h;
            let w = stride / 4;
            let r = (w as f64 / h as f64 - aspect).abs();
            (r * 100_000.0) as i64
        });

    if let Some(h) = best {
        let stride = frame_len / h;
        let w_stride = stride / 4;
        let w_aspect = ((h as f64) * aspect).round() as usize;
        let w = if w_aspect <= w_stride { w_aspect } else { w_stride };
        (w, h)
    } else {
        (logical_w, logical_h)
    }
}

// ---------------------------------------------------------------------------
// Linux stub: headless servers have no display to capture
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
struct FrameGrabber;

#[cfg(target_os = "linux")]
impl FrameGrabber {
    fn new() -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Err("Screen capture is not supported on headless Linux".into())
    }
    fn refresh(&mut self) -> Result<bool, String> { Ok(false) }
    fn width(&self) -> usize { 0 }
    fn height(&self) -> usize { 0 }
    fn bgra(&self) -> &[u8] { &[] }
    fn grab(&mut self) -> GrabStatus {
        GrabStatus::Error("Not supported".into())
    }
    fn cleanup(&mut self) {}
}

// ---------------------------------------------------------------------------
// Windows backend: GDI BitBlt with persistent DC handles
// ---------------------------------------------------------------------------

#[cfg(windows)]
struct FrameGrabber {
    w: usize,
    h: usize,
    screen_dc: winapi::shared::windef::HDC,
    mem_dc: winapi::shared::windef::HDC,
    bmp: winapi::shared::windef::HBITMAP,
    old_obj: winapi::shared::windef::HGDIOBJ,
    bgra_buf: Vec<u8>,
    follower: super::win_desktop::DesktopFollower,
}

#[cfg(windows)]
impl FrameGrabber {
    fn new() -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        // Attach to the input desktop *before* touching any DC: GDI
        // resources belong to the desktop the thread is on.
        let mut follower = super::win_desktop::DesktopFollower::new();
        follower.follow();
        Self::open(follower)
    }

    /// Re-attach to the input desktop and rebuild the DCs / bitmap if
    /// the desktop or the screen size changed. `Ok(true)` = rebuilt.
    fn refresh(&mut self) -> Result<bool, String> {
        use winapi::um::winuser::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};

        let desktop_changed = self.follower.follow();
        let (w, h) = unsafe {
            (
                GetSystemMetrics(SM_CXSCREEN) as usize,
                GetSystemMetrics(SM_CYSCREEN) as usize,
            )
        };
        if !desktop_changed && w == self.w && h == self.h {
            return Ok(false);
        }
        if w == 0 || h == 0 {
            return Err("screen reports 0x0 (display not ready)".into());
        }
        let follower = std::mem::replace(
            &mut self.follower,
            super::win_desktop::DesktopFollower::new(),
        );
        let fresh = Self::open(follower).map_err(|e| e.to_string())?;
        // Release the old DCs, then take the new state (its Drop-less
        // fields are plain handles, so a field-wise swap is enough).
        self.cleanup();
        *self = fresh;
        tracing::info!("VNC grabber rebuilt for {}x{}", self.w, self.h);
        Ok(true)
    }

    fn open(
        follower: super::win_desktop::DesktopFollower,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        use std::ptr;
        use winapi::um::wingdi::{
            CreateCompatibleBitmap, CreateCompatibleDC, SelectObject,
        };
        use winapi::um::winuser::{
            GetDC, GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN,
        };

        unsafe {
            let w = GetSystemMetrics(SM_CXSCREEN) as usize;
            let h = GetSystemMetrics(SM_CYSCREEN) as usize;
            if w == 0 || h == 0 {
                return Err("Cannot determine screen dimensions".into());
            }
            let screen_dc = GetDC(ptr::null_mut());
            if screen_dc.is_null() {
                return Err("GetDC failed".into());
            }
            let mem_dc = CreateCompatibleDC(screen_dc);
            if mem_dc.is_null() {
                return Err("CreateCompatibleDC failed".into());
            }
            let bmp = CreateCompatibleBitmap(
                screen_dc,
                w as i32,
                h as i32,
            );
            if bmp.is_null() {
                return Err("CreateCompatibleBitmap failed".into());
            }
            let old_obj = SelectObject(mem_dc, bmp as _);

            Ok(Self {
                w,
                h,
                screen_dc,
                mem_dc,
                bmp,
                old_obj,
                bgra_buf: vec![0u8; w * h * 4],
                follower,
            })
        }
    }

    fn width(&self) -> usize {
        self.w
    }

    fn height(&self) -> usize {
        self.h
    }

    fn bgra(&self) -> &[u8] {
        &self.bgra_buf
    }

    fn grab(&mut self) -> GrabStatus {
        use winapi::um::wingdi::{
            BitBlt, GetDIBits, BITMAPINFO, BITMAPINFOHEADER,
            BI_RGB, DIB_RGB_COLORS, SRCCOPY,
        };

        unsafe {
            let ok = BitBlt(
                self.mem_dc,
                0,
                0,
                self.w as i32,
                self.h as i32,
                self.screen_dc,
                0,
                0,
                SRCCOPY,
            );
            if ok == 0 {
                return GrabStatus::Error("BitBlt failed".into());
            }

            let mut bi: BITMAPINFO = std::mem::zeroed();
            bi.bmiHeader.biSize =
                std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            bi.bmiHeader.biWidth = self.w as i32;
            bi.bmiHeader.biHeight = -(self.h as i32);
            bi.bmiHeader.biPlanes = 1;
            bi.bmiHeader.biBitCount = 32;
            bi.bmiHeader.biCompression = BI_RGB;

            let rows = GetDIBits(
                self.mem_dc,
                self.bmp,
                0,
                self.h as u32,
                self.bgra_buf.as_mut_ptr() as *mut _,
                &mut bi,
                DIB_RGB_COLORS,
            );
            if rows == 0 {
                return GrabStatus::Error("GetDIBits failed".into());
            }
        }

        GrabStatus::Ok
    }

    fn cleanup(&mut self) {
        use winapi::um::wingdi::{DeleteDC, DeleteObject, SelectObject};
        use winapi::um::winuser::ReleaseDC;
        unsafe {
            SelectObject(self.mem_dc, self.old_obj);
            DeleteObject(self.bmp as _);
            DeleteDC(self.mem_dc);
            ReleaseDC(std::ptr::null_mut(), self.screen_dc);
        }
    }
}

// ---------------------------------------------------------------------------
// Windows smoke test of the legacy grabber (VEZHA-26 verification)
// ---------------------------------------------------------------------------

/// `#[ignore]`d: it needs an interactive desktop (a logged-in user's session 1), which a CI runner
/// or a service does not have. Run by hand on a Windows host:
/// `cargo test --target x86_64-pc-windows-msvc vnc::capture::smoke_tests -- --ignored --nocapture`.
/// It grabs ONE frame through the real `run_capture` (GDI BitBlt of the input desktop, JPEG
/// encoded), decodes it IN MEMORY and prints only statistics: no image is written anywhere and none
/// is shown, because the screen may hold private content. The same code in session 0 (a Windows
/// service) yields black or nothing: that is why `VncManager::run_capture` skips it under AS_SERVICE.
#[cfg(all(test, windows))]
mod smoke_tests {
    use super::*;

    #[test]
    #[ignore = "needs an interactive desktop (session 1); run by hand, see the doc comment"]
    fn the_legacy_grabber_yields_a_non_black_frame_in_the_interactive_session() {
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let mut jpeg: Option<Vec<u8>> = None;
        let started = Instant::now();
        run_capture(80, 5, &cancel, |bytes| {
            jpeg = Some(bytes);
            stop.cancel();
            true
        })
        .expect("run_capture failed to open the grabber (no interactive desktop?)");
        let took = started.elapsed();
        let jpeg = jpeg.expect("run_capture returned without producing a frame");
        assert_eq!(&jpeg[..2], &[0xff, 0xd8], "not a JPEG (SOI missing)");

        let img = image::load_from_memory_with_format(&jpeg, image::ImageFormat::Jpeg)
            .expect("the frame does not decode as a JPEG")
            .to_rgb8();
        let (w, h) = (img.width() as usize, img.height() as usize);
        let n = (w * h) as f64;
        let (mut sum, mut sum_sq, mut black, mut max_ch) = (0f64, 0f64, 0usize, 0u8);
        let mut buckets = std::collections::HashSet::new();
        for px in img.pixels() {
            let [r, g, b] = px.0;
            let y = 0.299 * r as f64 + 0.587 * g as f64 + 0.114 * b as f64;
            sum += y;
            sum_sq += y * y;
            // "black" = every channel at most 8 (JPEG noise on a black frame stays far below this)
            if r <= 8 && g <= 8 && b <= 8 {
                black += 1;
            }
            max_ch = max_ch.max(r).max(g).max(b);
            buckets.insert((r >> 4, g >> 4, b >> 4));
        }
        let mean = sum / n;
        let var = (sum_sq / n - mean * mean).max(0.0);
        let black_fraction = black as f64 / n;
        println!(
            "CAPTURE_SMOKE session={} size={}x{} jpeg_bytes={} first_frame_ms={} mean_luma={:.2} \
             std_luma={:.2} black_fraction={:.4} max_channel={} distinct_4bit_colours={}",
            std::env::var("SESSIONNAME").unwrap_or_else(|_| "?".into()),
            w,
            h,
            jpeg.len(),
            took.as_millis(),
            mean,
            var.sqrt(),
            black_fraction,
            max_ch,
            buckets.len()
        );
        assert!(w > 0 && h > 0);
        assert!(
            max_ch > 8,
            "every pixel is black: the grabber produced a black frame"
        );
        assert!(
            black_fraction < 0.99,
            "the frame is {:.1}% black",
            black_fraction * 100.0
        );
        assert!(var.sqrt() > 1.0, "the frame has no contrast (flat colour)");
    }
}

// ---------------------------------------------------------------------------
// The capture threads are kept and reused (E-VIEW-4, QA F-QA-13)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod capture_thread_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread::ThreadId;

    /// The result of a loop. The bound only turns a loop that never ends (a pool that lost its
    /// thread) into a failure instead of a hang; it is not a time anything is measured against.
    fn wait_for<R>(mut done: tokio::sync::oneshot::Receiver<R>) -> R {
        for _ in 0..30_000 {
            match done.try_recv() {
                Ok(result) => return result,
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {
                    std::thread::sleep(std::time::Duration::from_millis(1))
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                    panic!("the capture thread ended without a result")
                }
            }
        }
        panic!("the loop never ended");
    }

    fn run_to_the_end<R: Send + 'static>(
        pool: &CaptureThreads,
        f: impl FnOnce() -> R + Send + 'static,
    ) -> std::thread::Result<R> {
        wait_for(pool.spawn(f).unwrap())
    }

    /// The point of the fix: a loop started after another one ended does not start a thread. The
    /// measured leak was one fresh thread per loop (a thread of tokio's blocking pool that had been
    /// idle for 10 s is gone, the next loop gets a new one).
    #[test]
    fn loops_one_after_another_run_on_one_thread() {
        let pool = CaptureThreads::new();
        let main = std::thread::current().id();
        let ids: Vec<ThreadId> = (0..50)
            .map(|_| run_to_the_end(&pool, || std::thread::current().id()).unwrap())
            .collect();
        assert!(ids.iter().all(|id| *id == ids[0]), "{ids:?}");
        assert_ne!(
            ids[0], main,
            "a capture loop must not run on the caller's thread"
        );
        assert_eq!(
            pool.spawned(),
            1,
            "a loop after a finished loop started a thread"
        );
    }

    /// Two loops that overlap (the restarted loop starts while the old one still winds down) get a
    /// thread each, and afterwards both threads are kept: nothing queues behind a running loop and
    /// no later loop starts a third thread.
    #[test]
    fn overlapping_loops_get_a_thread_each_and_both_are_kept() {
        let pool = CaptureThreads::new();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let long = pool
            .spawn(move || {
                started_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                std::thread::current().id()
            })
            .unwrap();
        // the first loop is running and holds its thread (the bound only guards against a hang)
        started_rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the first loop never started");
        let second = run_to_the_end(&pool, || std::thread::current().id()).unwrap();
        release_tx.send(()).unwrap();
        let first = wait_for(long).unwrap();
        assert_ne!(first, second, "a loop queued behind a running loop");
        assert_eq!(pool.spawned(), 2);
        for _ in 0..20 {
            let id = run_to_the_end(&pool, || std::thread::current().id()).unwrap();
            assert!(id == first || id == second);
        }
        assert_eq!(pool.spawned(), 2, "a later loop started a third thread");
    }

    /// A loop that panics (a sink that panics) comes back as an error, and its thread takes the next
    /// loop instead of ending.
    #[test]
    fn a_panicking_loop_comes_back_as_an_error_and_its_thread_stays() {
        let pool = CaptureThreads::new();
        let before = run_to_the_end(&pool, || std::thread::current().id()).unwrap();
        let outcome = run_to_the_end(&pool, || -> () {
            panic!("a loop that panics (expected in this test)")
        });
        assert!(outcome.is_err());
        let after = run_to_the_end(&pool, || std::thread::current().id()).unwrap();
        assert_eq!(before, after);
        assert_eq!(pool.spawned(), 1);
    }

    /// The thread of a pool that is dropped ends (only a test's pool is ever dropped: the agent's is
    /// a static).
    #[test]
    fn the_threads_of_a_dropped_pool_end() {
        struct Flag(Arc<AtomicBool>);
        impl Drop for Flag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        thread_local! {
            static GUARD: std::cell::RefCell<Option<Flag>> = const { std::cell::RefCell::new(None) };
        }
        let ended = Arc::new(AtomicBool::new(false));
        let pool = CaptureThreads::new();
        let flag = ended.clone();
        run_to_the_end(&pool, move || {
            GUARD.with(|g| *g.borrow_mut() = Some(Flag(flag)))
        })
        .unwrap();
        assert!(
            !ended.load(Ordering::SeqCst),
            "the thread ended with the loop"
        );
        drop(pool);
        // the thread's destructors run when it ends: this waits for that (the bound only turns a
        // pool that never ends its threads into a failure instead of a hang)
        for _ in 0..10_000 {
            if ended.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(
            ended.load(Ordering::SeqCst),
            "the thread of a dropped pool never ended"
        );
    }

    /// `capture_loop` itself goes through the threads of the pool (the headless Linux grabber
    /// fails at once, so the loop is a real `run_capture` that ends with its error): repeated loops
    /// start one thread.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn capture_loop_repeated_starts_one_thread() {
        let pool = CaptureThreads::new();
        let (tx, _rx) = mpsc::channel(4);
        for _ in 0..25 {
            // (the bound only turns a loop that never ends into a failure instead of a hang)
            let outcome = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                capture_loop_on(&pool, "s", tx.clone(), 50, 10, CancellationToken::new()),
            )
            .await
            .expect("the capture loop never ended");
            let err = outcome.expect_err("headless Linux has no screen");
            assert!(err.to_string().contains("not supported"), "{err}");
        }
        assert_eq!(pool.spawned(), 1, "every capture loop started a thread");
    }
}
