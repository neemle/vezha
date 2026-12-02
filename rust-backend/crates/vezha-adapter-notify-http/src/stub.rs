//! TEST-ONLY loopback HTTP stub (the sibling of `telegram_stub.rs` and `mail_stub.rs` of the backend): a hand-written HTTP/1.1 server on
//! a tokio listener that records every request (method, target, headers, body) and answers from a script, including the ways a real
//! destination misbehaves (hang up, never answer, answer slowly, send a body that never ends, redirect). One server per test, on its
//! own port, so the tests run in parallel.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use reqwest::Url;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// One request the stub received.
#[derive(Clone, Debug)]
pub(crate) struct Recorded {
    pub(crate) method: String,
    /// The request target as sent (`/path?query`).
    pub(crate) target: String,
    /// Header names lowercased.
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl Recorded {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// What the stub does with a request.
#[derive(Clone, Debug)]
pub(crate) enum Reply {
    /// A status, extra headers and a body.
    Status(u16, Vec<(String, String)>, Vec<u8>),
    /// Accept, read the request, close without a word.
    Drop,
    /// Read the request and never answer (an hour).
    Hang,
    /// Wait, then do the inner reply.
    Slow(Duration, Box<Reply>),
    /// 200 with a declared `Content-Length` of this many bytes and that many bytes of body.
    Sized(usize),
    /// 200 with NO length, a body that never ends (until the client hangs up).
    Endless,
}

impl Reply {
    pub(crate) fn ok(body: &str) -> Reply {
        Reply::Status(200, Vec::new(), body.as_bytes().to_vec())
    }

    pub(crate) fn status(code: u16) -> Reply {
        Reply::Status(code, Vec::new(), Vec::new())
    }

    pub(crate) fn with_body(code: u16, body: &str) -> Reply {
        Reply::Status(code, Vec::new(), body.as_bytes().to_vec())
    }

    pub(crate) fn with_header(code: u16, name: &str, value: &str) -> Reply {
        Reply::Status(
            code,
            vec![(name.to_string(), value.to_string())],
            Vec::new(),
        )
    }
}

type Script = dyn Fn(&Recorded, usize) -> Reply + Send + Sync;

/// A running stub. The listener task is aborted on drop.
pub(crate) struct Stub {
    pub(crate) addr: SocketAddr,
    requests: Arc<Mutex<Vec<Recorded>>>,
    connections: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Stub {
    /// A stub that answers every request with `reply`.
    pub(crate) async fn always(reply: Reply) -> Stub {
        Self::scripted(move |_, _| reply.clone()).await
    }

    /// A stub that answers request number `n` (from 0) with `script(request, n)`.
    pub(crate) async fn scripted(
        script: impl Fn(&Recorded, usize) -> Reply + Send + Sync + 'static,
    ) -> Stub {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the loopback stub");
        let addr = listener.local_addr().expect("the stub's address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let script: Arc<Script> = Arc::new(script);
        let task = {
            let (requests, connections) = (requests.clone(), connections.clone());
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };
                    connections.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(serve(stream, requests.clone(), script.clone()));
                }
            })
        };
        Stub {
            addr,
            requests,
            connections,
            task,
        }
    }

    /// `http://127.0.0.1:<port><path>`.
    pub(crate) fn url(&self, path: &str) -> Url {
        Url::parse(&format!("http://{}{}", self.addr, path)).expect("a stub URL")
    }

    pub(crate) fn url_text(&self, path: &str) -> String {
        self.url(path).to_string()
    }

    /// Every request received so far.
    pub(crate) fn requests(&self) -> Vec<Recorded> {
        self.requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// How many connections were accepted (a refused destination makes none).
    pub(crate) fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

async fn read_request(stream: &mut TcpStream) -> Option<Recorded> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 1 << 20 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_string();
    let target = first.next()?.to_string();
    let headers: Vec<(String, String)> = lines
        .filter(|l| !l.is_empty())
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let length: usize = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end..].to_vec();
    while body.len() < length {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(length);
    Some(Recorded {
        method,
        target,
        headers,
        body,
    })
}

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

async fn serve(mut stream: TcpStream, requests: Arc<Mutex<Vec<Recorded>>>, script: Arc<Script>) {
    let Some(request) = read_request(&mut stream).await else {
        return;
    };
    let n = {
        let mut all = requests.lock().unwrap_or_else(PoisonError::into_inner);
        all.push(request.clone());
        all.len() - 1
    };
    let mut reply = script(&request, n);
    while let Reply::Slow(delay, inner) = reply {
        tokio::time::sleep(delay).await;
        reply = *inner;
    }
    match reply {
        Reply::Status(code, headers, body) => {
            let mut head = format!(
                "HTTP/1.1 {code} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                reason(code),
                body.len()
            );
            for (name, value) in headers {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
            head.push_str("\r\n");
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
        }
        Reply::Drop => {}
        Reply::Hang => tokio::time::sleep(Duration::from_secs(3600)).await,
        Reply::Sized(len) => {
            let head =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n");
            let _ = stream.write_all(head.as_bytes()).await;
            let block = [b'x'; 8192];
            let mut sent = 0;
            while sent < len {
                let n = (len - sent).min(block.len());
                if stream.write_all(&block[..n]).await.is_err() {
                    return;
                }
                sent += n;
            }
        }
        Reply::Endless => {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                .await;
            let block = [b'x'; 8192];
            while stream.write_all(&block).await.is_ok() {}
        }
        Reply::Slow(..) => {}
    }
    let _ = stream.shutdown().await;
}
