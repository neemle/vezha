//! The one bounded HTTP client of the declarative collectors (VEZHA-208 S2): the scrape, the JSON and
//! the HTTP and TLS probes all read the network through [`get`].
//!
//! What it guarantees, each with a test:
//!
//! * the URL is `http` or `https`, has a host, and carries NO credentials (`user:pass@host` is refused:
//!   secrets come from a file named in the local configuration, [`Auth`]);
//! * a bearer token or a password is never sent over plain `http` to a host that is not the machine
//!   itself (loopback or `localhost`);
//! * a redirect is followed only to the SAME origin (scheme, host, port), at most 3 times; any other
//!   redirect is not followed and its response (a 3xx) is what the caller sees, so the request never
//!   reaches another host, and the credentials never leave the origin they were configured for;
//! * the environment's proxy is not used (a target is reached directly, as configured);
//! * the whole request, connect and body included, takes at most the timeout; the body is read in
//!   chunks and refused as soon as it is over the cap (a `Content-Length` over it is refused before a
//!   byte is read), so memory is bounded by the cap and not by what the target sends;
//! * an error is a class ([`NetError`]), never the text of the library's error, which quotes the URL;
//!   nothing of a header, a secret or a body is put in an error or a log.

use std::io::Read;
use std::time::{Duration, Instant};

use reqwest::{redirect, Client, Url};

pub const MAX_REDIRECTS: usize = 3;
pub const MAX_URL_BYTES: usize = 2048;
pub const MAX_SECRET_BYTES: usize = 4096;

/// A failure, as a class: `target`, `auth`, `client`, `connect`, `timeout`, `tls`, `redirect`,
/// `too_large`, `io`, `request`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetError(pub &'static str);

impl std::fmt::Display for NetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// The credentials of one request, read from their files for it.
pub enum Auth {
    Bearer(String),
    Basic(String, String),
}

// no Debug: a secret must not be printable by accident
impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Auth(..)")
    }
}

/// A target URL from the local configuration, checked.
pub fn validate_target(
    target: &str,
    default_path: Option<&str>,
    authenticated: bool,
) -> Result<Url, String> {
    if target.len() > MAX_URL_BYTES {
        return Err("the target is longer than 2048 bytes".into());
    }
    let mut url = Url::parse(target).map_err(|_| "the target is not a valid URL".to_string())?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("the target must be an http:// or https:// URL".into());
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("the target has no host".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(
            "the target carries credentials; put them in a file and use auth = { .. }".into(),
        );
    }
    if url.path().is_empty() || url.path() == "/" {
        if let Some(default) = default_path {
            let (path, query) = match default.split_once('?') {
                Some((p, q)) => (p, Some(q)),
                None => (default, None),
            };
            url.set_path(path);
            if url.query().is_none() {
                url.set_query(query);
            }
        }
    }
    if authenticated && url.scheme() == "http" && !is_loopback(&url) {
        return Err(
            "a token or password is not sent over plain http to another host; use https".into(),
        );
    }
    Ok(url)
}

/// The host is this machine itself: `localhost`, or a loopback IP address (an IPv4-mapped IPv6 address
/// is not taken for one: the conservative reading).
pub fn is_loopback(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Open a file the operator named for reading, and only if it is a regular file. A FIFO opened for
/// reading blocks until a writer comes (a secret file or a `/proc` file that is a FIFO would hold the
/// worker thread for ever), so the open is non-blocking on Unix and the type is judged on the open file,
/// not on a path that may change between a check and the open. A device, a directory or a socket is
/// refused. `None` for any failure.
pub fn open_regular_file(path: &str) -> Option<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path).ok()?;
    file.metadata().ok()?.is_file().then_some(file)
}

/// The secret in a file of the local configuration: at most 4 KiB, text, one line (the trailing line
/// end is dropped), not empty, no control characters. The class `auth` on any failure.
pub fn read_secret(path: &str) -> Result<String, NetError> {
    let file = open_regular_file(path).ok_or(NetError("auth"))?;
    let mut bytes = Vec::new();
    file.take(MAX_SECRET_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| NetError("auth"))?;
    if bytes.len() > MAX_SECRET_BYTES {
        return Err(NetError("auth"));
    }
    let text = String::from_utf8(bytes).map_err(|_| NetError("auth"))?;
    let text = text.trim_end_matches(['\r', '\n']);
    if text.is_empty() || text.chars().any(char::is_control) {
        return Err(NetError("auth"));
    }
    Ok(text.to_string())
}

pub struct Request<'a> {
    pub url: &'a Url,
    pub auth: Option<&'a Auth>,
    pub timeout: Duration,
    pub max_bytes: usize,
    /// Accept any certificate (an operator's choice for a self-signed exporter; the expiry probe).
    pub insecure: bool,
    /// Keep the peer's leaf certificate (`https`).
    pub want_cert: bool,
    /// Read the body (up to `max_bytes`); false = stop after the status line and the headers (a
    /// check that needs only the status or the certificate does not download the page).
    pub read_body: bool,
    pub accept: &'static str,
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
    /// The DER of the peer's leaf certificate, when asked for and the target is `https`.
    pub peer_cert: Option<Vec<u8>>,
    pub elapsed: Duration,
}

pub fn get(req: &Request) -> Result<Response, NetError> {
    let started = Instant::now();
    let url = req.url.clone();
    let origin = (
        url.scheme().to_string(),
        url.host_str().unwrap_or_default().to_string(),
        url.port_or_known_default(),
    );
    let policy = redirect::Policy::custom(move |attempt| {
        let next = attempt.url();
        let same_origin = next.scheme() == origin.0
            && next.host_str().unwrap_or_default() == origin.1
            && next.port_or_known_default() == origin.2;
        if same_origin && attempt.previous().len() < MAX_REDIRECTS {
            attempt.follow()
        } else {
            attempt.stop()
        }
    });
    let timeout = req.timeout;
    let max = req.max_bytes;
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(policy)
        .timeout(timeout)
        .connect_timeout(timeout)
        .pool_max_idle_per_host(0)
        .user_agent(concat!("vezha-agent/", env!("CARGO_PKG_VERSION")))
        .tls_info(req.want_cert);
    if req.insecure {
        builder = builder.danger_accept_invalid_certs(true);
    }
    let client = builder.build().map_err(|_| NetError("client"))?;
    let mut request = client.get(url).header(reqwest::header::ACCEPT, req.accept);
    match req.auth {
        Some(Auth::Bearer(token)) => request = request.bearer_auth(token),
        Some(Auth::Basic(user, password)) => request = request.basic_auth(user, Some(password)),
        None => {}
    }
    let want_cert = req.want_cert;
    let read_body = req.read_body;
    let (status, body, peer_cert) = run(async move {
        let mut response = tokio::time::timeout(timeout, request.send())
            .await
            .map_err(|_| NetError("timeout"))?
            .map_err(|e| classify(&e))?;
        // a size bound is for a body that is read: a check that stops after the headers (the expiry probe,
        // the status probe) must not fail on the length of a page it never downloads (VEZHA-208 S3 QA F-8:
        // `probe_tls` was down on every site whose front page is over 1 KiB)
        if read_body && response.content_length().is_some_and(|n| n > max as u64) {
            return Err(NetError("too_large"));
        }
        let status = response.status().as_u16();
        let peer_cert = if want_cert {
            response
                .extensions()
                .get::<reqwest::tls::TlsInfo>()
                .and_then(|t| t.peer_certificate().map(<[u8]>::to_vec))
        } else {
            None
        };
        let mut body = Vec::new();
        if !read_body {
            return Ok((status, body, peer_cert));
        }
        while let Some(chunk) = tokio::time::timeout(timeout, response.chunk())
            .await
            .map_err(|_| NetError("timeout"))?
            .map_err(|e| classify(&e))?
        {
            if body.len() + chunk.len() > max {
                return Err(NetError("too_large"));
            }
            body.extend_from_slice(&chunk);
        }
        Ok((status, body, peer_cert))
    })?;
    Ok(Response {
        status,
        body,
        peer_cert,
        elapsed: started.elapsed(),
    })
}

/// A class for a library error, from its kind and its chain; the text itself is dropped here (it
/// quotes the URL).
fn classify(e: &reqwest::Error) -> NetError {
    if e.is_timeout() {
        return NetError("timeout");
    }
    let chain = format!("{e:?}").to_ascii_lowercase();
    if chain.contains("certificate") || chain.contains("handshake") || chain.contains("tls") {
        return NetError("tls");
    }
    if e.is_connect() {
        return NetError("connect");
    }
    if e.is_redirect() {
        return NetError("redirect");
    }
    if e.is_body() || e.is_decode() {
        return NetError("io");
    }
    NetError("request")
}

/// Run a future to its end on a runtime of its own, on the calling thread (the collectors run on a
/// blocking worker thread of the scheduler). One small current-thread runtime per call: a collector
/// that runs every second or slower does not need a pool, and nothing is kept between runs.
pub fn run<T>(
    future: impl std::future::Future<Output = Result<T, NetError>>,
) -> Result<T, NetError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| NetError("client"))?;
    runtime.block_on(future)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_target_table() {
        for (input, ok) in [
            ("http://127.0.0.1:9100/metrics", true),
            ("https://example.com/m", true),
            ("http://localhost:1", true),
            ("http://[::1]:9100/", true),
            ("ftp://example.com/", false),
            ("file:///etc/passwd", false),
            ("javascript:alert(1)", false),
            ("example.com/metrics", false),
            ("http://", false),
            ("", false),
            ("http://user:pass@example.com/", false),
            ("http://user@example.com/", false),
            ("https://:pw@example.com/", false),
        ] {
            assert_eq!(validate_target(input, None, false).is_ok(), ok, "{input}");
        }
        assert!(validate_target(&format!("http://h/{}", "a".repeat(3000)), None, false).is_err());
    }

    #[test]
    fn the_error_about_credentials_in_the_url_does_not_repeat_them() {
        let e = validate_target("http://admin:hunter2@example.com/", None, false).unwrap_err();
        assert!(!e.contains("hunter2") && !e.contains("admin"), "{e}");
    }

    #[test]
    fn a_bare_origin_gets_the_default_path() {
        let u = validate_target("http://127.0.0.1:9113", Some("/metrics"), false).unwrap();
        assert_eq!(u.path(), "/metrics");
        let u =
            validate_target("http://127.0.0.1:9113/", Some("/stats?format=json"), false).unwrap();
        assert_eq!((u.path(), u.query()), ("/stats", Some("format=json")));
        // a path the operator wrote wins
        let u = validate_target("http://127.0.0.1:9113/mine", Some("/metrics"), false).unwrap();
        assert_eq!(u.path(), "/mine");
    }

    #[test]
    fn a_token_over_plain_http_to_another_host_is_refused() {
        assert!(validate_target("http://203.0.113.5:9100/m", None, true).is_err());
        assert!(validate_target("http://example.com/m", None, true).is_err());
        assert!(validate_target("https://example.com/m", None, true).is_ok());
        assert!(validate_target("http://127.0.0.1:9100/m", None, true).is_ok());
        assert!(validate_target("http://localhost:9100/m", None, true).is_ok());
        assert!(validate_target("http://[::1]:9100/m", None, true).is_ok());
        // no credentials: plain http to another host is the operator's business
        assert!(validate_target("http://203.0.113.5:9100/m", None, false).is_ok());
    }

    #[test]
    fn a_secret_file_is_read_trimmed_and_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let f = |name: &str, bytes: &[u8]| {
            let p = dir.path().join(name);
            std::fs::write(&p, bytes).unwrap();
            p.to_string_lossy().to_string()
        };
        assert_eq!(read_secret(&f("a", b"tok-123\n")).unwrap(), "tok-123");
        assert_eq!(read_secret(&f("b", b"tok\r\n")).unwrap(), "tok");
        for (name, bytes) in [
            ("empty", &b""[..]),
            ("nl", b"\n"),
            ("inner", b"a\nb"),
            ("nul", b"a\0b"),
            ("bin", &[0xff, 0xfe, 0x41][..]),
        ] {
            assert_eq!(
                read_secret(&f(name, bytes)),
                Err(NetError("auth")),
                "{name}"
            );
        }
        assert_eq!(
            read_secret(&f("big", &vec![b'a'; 5000])),
            Err(NetError("auth"))
        );
        assert_eq!(
            read_secret(&f("max", &vec![b'a'; 4096])).unwrap().len(),
            4096
        );
        assert_eq!(read_secret("/nonexistent/secret"), Err(NetError("auth")));
        assert_eq!(
            read_secret(dir.path().to_str().unwrap()),
            Err(NetError("auth"))
        );
    }

    #[test]
    fn auth_has_no_printable_secret() {
        let a = Auth::Bearer("s3cret".into());
        assert!(!format!("{a:?}").contains("s3cret"));
        let a = Auth::Basic("user".into(), "s3cret".into());
        assert!(!format!("{a:?}").contains("s3cret"));
    }
}
