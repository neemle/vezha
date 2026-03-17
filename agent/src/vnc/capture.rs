use std::io::Cursor;
use std::time::{Duration, Instant};
use image::codecs::jpeg::JpegEncoder;
use image::ColorType;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::grpc::proto::{agent_to_server, AgentToServer, VncData, VncAction};

pub async fn capture_loop(
    session_id: &str,
    tx: mpsc::Sender<AgentToServer>,
    quality: u8,
    fps: u32,
    cancel: CancellationToken,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let sid = session_id.to_string();
    let frame_interval = Duration::from_millis(1000 / fps.max(1) as u64);

    let handle = tokio::task::spawn_blocking(move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut grabber = FrameGrabber::new()?;
        let rt = tokio::runtime::Handle::current();

        let width = grabber.width();
        let height = grabber.height();

        // Pre-allocate reusable buffers
        let mut rgb = vec![0u8; width * height * 3];

        loop {
            if cancel.is_cancelled() {
                break;
            }

            let frame_start = Instant::now();

            // grab() populates grabber's internal BGRA buffer
            match grabber.grab() {
                GrabStatus::Ok => {}
                GrabStatus::Retry => {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                GrabStatus::Error(e) => {
                    tracing::error!("Capture error: {}", e);
                    break;
                }
            }

            let bgra = grabber.bgra();
            let w = grabber.width();
            let h = grabber.height();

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

            if rt.block_on(tx.send(AgentToServer {
                payload: Some(agent_to_server::Payload::VncData(VncData {
                    session_id: sid.clone(),
                    data: jpeg_bytes,
                    action: VncAction::Frame.into(),
                })),
            })).is_err() {
                break;
            }

            let elapsed = frame_start.elapsed();
            if elapsed < frame_interval {
                std::thread::sleep(frame_interval - elapsed);
            }
        }

        grabber.cleanup();
        Ok(())
    });

    handle.await??;
    Ok(())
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
}

#[cfg(windows)]
impl FrameGrabber {
    fn new() -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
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
