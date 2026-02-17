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
        let width = display.width();
        let height = display.height();
        let mut capturer = Capturer::new(display).map_err(|e| format!("Capturer init: {}", e))?;

        let rt = tokio::runtime::Handle::current();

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

        Ok(())
    });

    handle.await??;
    Ok(())
}
