use std::io::Cursor;
use std::time::{Duration, Instant};
use image::codecs::jpeg::JpegEncoder;
use image::ColorType;
use scrap::{Capturer, Display};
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

    // Run capture in a blocking thread since scrap::Capturer is !Send
    let handle = tokio::task::spawn_blocking(move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let display = Display::primary().map_err(|e| format!("No display: {}", e))?;
        let logical_w = display.width();
        let logical_h = display.height();
        let mut capturer = Capturer::new(display).map_err(|e| format!("Capturer init: {}", e))?;

        let rt = tokio::runtime::Handle::current();
        let mut actual_dims: Option<(usize, usize)> = None;

        loop {
            if cancel.is_cancelled() {
                break;
            }

            let frame_start = Instant::now();

            // Capture frame
            let frame = match capturer.frame() {
                Ok(f) => f,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(e) => {
                    tracing::error!("Capture error: {}", e);
                    break;
                }
            };

            // Detect actual pixel dimensions from the first frame.
            // On HiDPI/Retina displays, scrap reports logical (points)
            // dimensions but captures at native pixel resolution.
            // Non-integer scaling (e.g. macOS "More Space") means
            // we cannot assume a clean 2x/3x multiplier.
            let (width, height) = *actual_dims.get_or_insert_with(|| {
                detect_frame_dims(frame.len(), logical_w, logical_h)
            });

            // Convert BGRA to RGB
            let stride = frame.len() / height;
            let mut rgb = Vec::with_capacity(width * height * 3);
            for y in 0..height {
                for x in 0..width {
                    let i = y * stride + x * 4;
                    rgb.push(frame[i + 2]); // R
                    rgb.push(frame[i + 1]); // G
                    rgb.push(frame[i]);     // B
                }
            }

            // Encode JPEG
            let mut jpeg_buf = Cursor::new(Vec::new());
            let mut encoder = JpegEncoder::new_with_quality(&mut jpeg_buf, quality);
            if let Err(e) = encoder.encode(&rgb, width as u32, height as u32, ColorType::Rgb8.into()) {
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

        // Explicitly drop the Capturer before the thread exits.
        // On macOS, scrap's Capturer wraps a CGDisplayStream with an
        // internal dispatch queue. Dropping it releases the stream, but
        // pending frame callbacks on the dispatch queue may still be
        // in-flight — racing with the release causes a use-after-free
        // segfault. Sleeping briefly lets CoreGraphics drain callbacks.
        drop(capturer);
        std::thread::sleep(Duration::from_millis(150));

        Ok(())
    });

    handle.await??;
    Ok(())
}

/// Detect actual pixel dimensions from frame buffer size and logical display dims.
/// Handles integer (2x, 3x) and non-integer (macOS "More Space") DPI scaling,
/// as well as optional per-row stride padding in the BGRA frame buffer.
fn detect_frame_dims(frame_len: usize, logical_w: usize, logical_h: usize) -> (usize, usize) {
    // Fast path: try clean integer scale factors first (1x–4x)
    for scale in 1..=4usize {
        let w = logical_w * scale;
        let h = logical_h * scale;
        if frame_len == w * h * 4 {
            return (w, h);
        }
        // With 64-byte stride alignment
        let aligned_stride = (w * 4 + 63) & !63;
        if frame_len == aligned_stride * h {
            return (w, h);
        }
    }

    // Slow path: non-integer scaling (e.g. logical 1800x1169, native 3024x1964).
    // Estimate height from aspect ratio: h ≈ sqrt(frame_len / (4 * aspect)).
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
