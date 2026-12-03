//! The containers of the local engine, as hints (VEZHA-208 S3): the image of each running container and the
//! host ports it publishes, from ONE read-only request to the engine's unix socket (`GET /containers/json`).
//!
//! LOCAL and READ-ONLY: a unix socket is a file of this machine; the request lists, it never starts, stops
//! or inspects. Bounded: a connect, a write and a read of at most 2 s each and 4 s in all (the connect is
//! non-blocking, so a socket whose queue is full cannot hold it: S3 QA F-10), an answer of at most 1 MiB
//! and a head of at most 4 KiB read in pieces that never pass the cap, 256 containers. Silent: no socket, no permission, an answer that is not what a Docker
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
    } else if body.len() > MAX_BODY_BYTES {
        // the same cap for a plain body as for a chunked one (the reader's cap also counts the head)
        None
    } else {
        Some(body.to_vec())
    }
}

/// The bounds of one question to the engine (VEZHA-208 S3b, the S3 QA's F-10).
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// The most a connect, a write or one read may take.
    pub step: std::time::Duration,
    /// The most the whole question may take, from the first connect attempt to the last byte read.
    pub total: std::time::Duration,
    /// The most bytes of the answer (the head and the body together) that are read.
    pub max_response: usize,
    /// The most bytes a head may have before its end: an answer that has not ended its head by then is
    /// not an HTTP answer.
    pub max_head: usize,
}

/// The bytes a response head may take: a Docker engine's is a couple of hundred.
#[cfg_attr(not(unix), allow(dead_code))]
pub const MAX_HEAD_BYTES: usize = 4096;

#[cfg_attr(not(unix), allow(dead_code))]
impl Default for Limits {
    fn default() -> Self {
        Self {
            step: std::time::Duration::from_secs(2),
            total: std::time::Duration::from_secs(4),
            max_response: MAX_BODY_BYTES + MAX_HEAD_BYTES,
            max_head: MAX_HEAD_BYTES,
        }
    }
}

/// Connect to the unix socket at `path` without ever blocking past `deadline` (the std `connect` has no
/// timeout, and a listening socket whose backlog is full holds it for ever). The socket is made non-blocking
/// before the connect: for a unix socket a full backlog answers `EAGAIN` at once, which is retried every few
/// milliseconds until the deadline; any other error ends it. The stream is blocking again when it returns,
/// so the caller's read and write timeouts apply as usual.
#[cfg(unix)]
pub fn connect_bounded(
    path: &Path,
    deadline: std::time::Instant,
) -> std::io::Result<std::os::unix::net::UnixStream> {
    use std::io::{Error, ErrorKind};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::time::{Duration, Instant};

    // SAFETY: `sockaddr_un` is plain data, for which all-zero bytes are a valid value.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let name = path.as_os_str().as_bytes();
    if name.is_empty() || name.len() >= addr.sun_path.len() || name.contains(&0) {
        return Err(Error::new(ErrorKind::InvalidInput, "not a socket path"));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (to, from) in addr.sun_path.iter_mut().zip(name) {
        *to = *from as libc::c_char;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let kind = libc::SOCK_STREAM;
    // SAFETY: a plain system call; the descriptor it returns is owned by `fd` from here on.
    let raw = unsafe { libc::socket(libc::AF_UNIX, kind, 0) };
    if raw < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: `raw` is a descriptor this function just made and nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: `fcntl` on a descriptor that is open (owned above) with plain flag arguments.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0
    {
        return Err(Error::last_os_error());
    }
    let len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
    loop {
        // SAFETY: `addr` is a valid `sockaddr_un` of `len` bytes and `fd` is open.
        let rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                std::ptr::addr_of!(addr).cast::<libc::sockaddr>(),
                len,
            )
        };
        if rc == 0 {
            break;
        }
        let e = Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::EINTR) => {}
            // the listening queue is full: ask again until the deadline (never block in the call)
            Some(libc::EAGAIN) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(Error::new(ErrorKind::TimedOut, "the connect timed out"));
                }
                std::thread::sleep(left.min(Duration::from_millis(5)));
            }
            _ => return Err(e),
        }
    }
    let stream = std::os::unix::net::UnixStream::from(fd);
    stream.set_nonblocking(false)?;
    Ok(stream)
}

/// The running containers of the engine at `socket`; empty when there is none to ask.
#[cfg(unix)]
pub fn containers(socket: &Path) -> Vec<ContainerHint> {
    containers_within(socket, Limits::default())
}

/// [`containers`] under the given bounds (the tests give short ones). Every step is bounded: the connect (a
/// full queue never blocks it), the write, each read, and the whole question; the answer is read in pieces
/// that never take the buffer past `max_response` bytes, and a head that has not ended within `max_head`
/// bytes ends the question. A peer that is silent, slow, endless or hostile gets the same answer: no
/// containers, within the total bound.
#[cfg(unix)]
pub fn containers_within(socket: &Path, limits: Limits) -> Vec<ContainerHint> {
    use std::io::{ErrorKind, Read, Write};
    use std::time::Instant;

    let started = Instant::now();
    let deadline = started + limits.total;
    let left = || deadline.saturating_duration_since(Instant::now());
    // a socket that is not there costs nothing; a directory or a file that is not a socket fails the connect
    let Ok(mut stream) = connect_bounded(socket, started + limits.step.min(limits.total)) else {
        return Vec::new();
    };
    let step = limits.step.min(left());
    if step.is_zero() {
        return Vec::new();
    }
    let _ = stream.set_write_timeout(Some(step));
    if stream
        .write_all(
            b"GET /containers/json HTTP/1.0\r\nHost: engine\r\nAccept: application/json\r\n\r\n",
        )
        .is_err()
    {
        return Vec::new();
    }
    let mut raw: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut head_done = false;
    loop {
        let step = limits.step.min(left());
        if step.is_zero() || stream.set_read_timeout(Some(step)).is_err() {
            return Vec::new();
        }
        // one byte more than the cap is all that is ever needed to know it was passed
        let want = chunk
            .len()
            .min(
                limits
                    .max_response
                    .saturating_add(1)
                    .saturating_sub(raw.len()),
            )
            .max(1);
        match stream.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Vec::new(),
        }
        if raw.len() > limits.max_response {
            return Vec::new();
        }
        if !head_done {
            head_done = raw.windows(4).any(|w| w == b"\r\n\r\n");
            if !head_done && raw.len() > limits.max_head {
                return Vec::new();
            }
        }
    }
    response_body(&raw)
        .map(|body| parse_containers(&body))
        .unwrap_or_default()
}

#[cfg(not(unix))]
pub fn containers(_socket: &Path) -> Vec<ContainerHint> {
    Vec::new()
}
