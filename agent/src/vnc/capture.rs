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
    let sid = session_id.to_string();

    // A blocking task of the agent's runtime. The heap its thread grows (the JPEG encode: about
    // 10.5 MiB per loop) is given back when the thread stops, by the runtime's `on_thread_stop`
    // (`crate::thread_heap`, E-VIEW-5): the windows-gnu `+crt-static` build never does it by itself.
    let handle = tokio::task::spawn_blocking(
        move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            let rt = tokio::runtime::Handle::current();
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
    );

    handle.await??;
    Ok(())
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
