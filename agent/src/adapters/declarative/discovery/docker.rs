//! The containers of the local engine, as hints (VEZHA-208 S3): the image of each running container and the
//! host ports it publishes, from ONE read-only request to the engine's unix socket (`GET /containers/json`).
//!
//! LOCAL and READ-ONLY: a unix socket is a file of this machine; the request lists, it never starts, stops
//! or inspects. Bounded: a connect, a write and a read of at most 2 s each and 4 s in all, a body of at
//! most 1 MiB, 256 containers. Silent: no socket, no permission, an answer that is not what a Docker
//! engine says: no containers, no error. Unix only (the other platforms have no hints from here).
//!
//! The image name is reduced to its repository name: the last path segment, without tag or digest, lower
//! case (`registry.example:5000/team/redis:7` is `redis`), because that is what the catalog's hints
//! name. Labels and environments are NOT read: they can hold secrets, and nothing here needs them.

use std::path::Path;

pub const MAX_BODY_BYTES: usize = 1024 * 1024;
pub const MAX_CONTAINERS: usize = 256;

/// What a running container says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerHint {
    /// The repository name of the image (see the module documentation).
    pub image: String,
    /// The host ports the container publishes.
    pub ports: Vec<u16>,
}

/// `registry:5000/team/Redis:7@sha256:..` to `redis`.
pub fn repository_name(image: &str) -> String {
    let last = image.rsplit('/').next().unwrap_or(image);
    let no_digest = last.split('@').next().unwrap_or(last);
    let no_tag = no_digest.split(':').next().unwrap_or(no_digest);
    no_tag
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase()
}

/// The hints of a `/containers/json` body. Anything that is not a JSON array of objects is no hints.
pub fn parse_containers(body: &[u8]) -> Vec<ContainerHint> {
    let Ok(serde_json::Value::Array(items)) = serde_json::from_slice::<serde_json::Value>(body)
    else {
        return Vec::new();
    };
    items
        .iter()
        .take(MAX_CONTAINERS)
        .filter_map(|c| {
            let image = repository_name(c.get("Image")?.as_str()?);
            if image.is_empty() {
                return None;
            }
            let mut ports: Vec<u16> = c
                .get("Ports")
                .and_then(|p| p.as_array())
                .map(|list| {
                    list.iter()
                        .filter_map(|p| p.get("PublicPort")?.as_u64())
                        .filter_map(|p| u16::try_from(p).ok())
                        .filter(|p| *p != 0)
                        .collect()
                })
                .unwrap_or_default();
            ports.sort_unstable();
            ports.dedup();
            ports.truncate(32);
            Some(ContainerHint { image, ports })
        })
        .collect()
}

/// Decode a chunked body (the engine may answer with it); `None` when it is malformed or over the cap.
pub fn dechunk(mut raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = raw.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&raw[..eol]).ok()?;
        let size_text = size_text.split(';').next()?.trim();
        let size = usize::from_str_radix(size_text, 16).ok()?;
        raw = &raw[eol + 2..];
        if size == 0 {
            return Some(out);
        }
        // `size` is whatever 16 hex digits the engine (or a hostile socket) wrote: compare it by
        // subtraction, never by `out.len() + size` or `size + 2`, which wrap in a release build and
        // then slice out of range (VEZHA-208 S3 QA F-3). `out.len()` never exceeds the cap.
        if size > MAX_BODY_BYTES - out.len() || raw.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&raw[..size]);
        raw = &raw[size + 2..];
    }
}

/// The body of an HTTP/1.x response with status 200; `None` for anything else.
pub fn response_body(raw: &[u8]) -> Option<Vec<u8>> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..split]).ok()?;
    let mut lines = head.lines();
    let status = lines.next()?;
    if !(status.starts_with("HTTP/1.0 200") || status.starts_with("HTTP/1.1 200")) {
        return None;
    }
    let chunked = lines.any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    });
    let body = &raw[split + 4..];
    if chunked {
        dechunk(body)
    } else {
        Some(body.to_vec())
    }
}

/// The running containers of the engine at `socket`; empty when there is none to ask.
#[cfg(unix)]
pub fn containers(socket: &Path) -> Vec<ContainerHint> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    let started = Instant::now();
    let step = Duration::from_secs(2);
    // a socket that is not there costs nothing; a directory or a file that is not a socket fails the connect
    let Ok(mut stream) = UnixStream::connect(socket) else {
        return Vec::new();
    };
    let _ = stream.set_read_timeout(Some(step));
    let _ = stream.set_write_timeout(Some(step));
    if stream
        .write_all(
            b"GET /containers/json HTTP/1.0\r\nHost: engine\r\nAccept: application/json\r\n\r\n",
        )
        .is_err()
    {
        return Vec::new();
    }
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    while raw.len() <= MAX_BODY_BYTES + 4096 && started.elapsed() < step * 2 {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(_) => return Vec::new(),
        }
    }
    if raw.len() > MAX_BODY_BYTES + 4096 {
        return Vec::new();
    }
    response_body(&raw)
        .map(|body| parse_containers(&body))
        .unwrap_or_default()
}

#[cfg(not(unix))]
pub fn containers(_socket: &Path) -> Vec<ContainerHint> {
    Vec::new()
}
