//! TEST ONLY: a hand-written HTTP/1.1 server on a loopback port (raw TCP: no web framework in this crate's closed dependency list).
//! A handler closure sees each parsed request and chooses the reply, including the nasty ones (hang, drop the connection, stream
//! for ever, cut the body short, redirect). Every request is recorded for the golden tests.

#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    /// The request target as sent: the path and the query.
    pub target: String,
    /// Header names lower-cased.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("")
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("the request body is JSON")
    }

    /// The `application/x-www-form-urlencoded` body as ordered (name, value) pairs, percent-decoded.
    pub fn form(&self) -> Vec<(String, String)> {
        self.body_text()
            .split('&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                (decode(k), decode(v))
            })
            .collect()
    }

    pub fn form_map(&self) -> HashMap<String, String> {
        self.form().into_iter().collect()
    }
}

fn decode(text: &str) -> String {
    let bytes = text.replace('+', " ").into_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(b) = u8::from_str_radix(hex, 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Clone, Debug)]
pub enum Reply {
    /// A complete answer with a `content-length`.
    Http {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    /// Never answers: the connection is held open until the test ends.
    Hang,
    /// Closes the connection without a byte.
    Drop,
    /// Writes these bytes (not necessarily HTTP) and closes.
    Raw(Vec<u8>),
    /// The head of an answer that announces `content_length` bytes, then silence (the connection stays open).
    HeadThenHang { status: u16, content_length: usize },
    /// The head announces `claimed` bytes, `sent` are written and the connection closes.
    Truncated {
        status: u16,
        claimed: usize,
        sent: Vec<u8>,
    },
    /// A chunked answer that never ends (4 KiB of `a` per chunk) until the client goes away.
    Endless { status: u16 },
    /// A chunked answer (no `content-length`) with exactly this body, in 8 KiB chunks.
    Chunked { status: u16, body: Vec<u8> },
    /// Waits, then replies.
    Delay(Duration, Box<Reply>),
}

impl Reply {
    pub fn json(status: u16, value: &Value) -> Reply {
        Reply::Http {
            status,
            headers: vec![("content-type".into(), "application/json".into())],
            body: serde_json::to_vec(value).expect("json"),
        }
    }

    pub fn ok_json(value: &Value) -> Reply {
        Reply::json(200, value)
    }

    pub fn status(status: u16) -> Reply {
        Reply::Http {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn text(status: u16, body: &str) -> Reply {
        Reply::Http {
            status,
            headers: vec![("content-type".into(), "text/plain".into())],
            body: body.as_bytes().to_vec(),
        }
    }

    pub fn bytes(status: u16, body: Vec<u8>) -> Reply {
        Reply::Http {
            status,
            headers: vec![("content-type".into(), "application/json".into())],
            body,
        }
    }

    pub fn redirect(status: u16, location: &str) -> Reply {
        Reply::Http {
            status,
            headers: vec![("location".into(), location.into())],
            body: Vec::new(),
        }
    }

    pub fn created(location: &str) -> Reply {
        Reply::Http {
            status: 201,
            headers: vec![("location".into(), location.into())],
            body: Vec::new(),
        }
    }
}

pub type Handler = dyn Fn(&Request) -> Reply + Send + Sync;

/// How long a test binary may run in all (the longest takes under a minute): a call that never returns because the code under test
/// lost its timeout or its bound would hang the run for ever, so the binary ends itself, loudly, instead.
const WHOLE_BINARY_BOUND: Duration = Duration::from_secs(240);

fn arm_watchdog() {
    static ARMED: std::sync::Once = std::sync::Once::new();
    ARMED.call_once(|| {
        std::thread::spawn(|| {
            std::thread::sleep(WHOLE_BINARY_BOUND);
            eprintln!(
                "vezha-adapter-keycloak test: still running after {WHOLE_BINARY_BOUND:?}: a call never returned (a lost timeout or bound?); aborting the run"
            );
            std::process::exit(101);
        });
    });
}

pub struct Server {
    pub addr: SocketAddr,
    requests: Arc<Mutex<Vec<Request>>>,
    accept: tokio::task::AbortHandle,
}

impl Server {
    pub async fn start(handler: impl Fn(&Request) -> Reply + Send + Sync + 'static) -> Server {
        Self::start_on("127.0.0.1", 0, handler).await
    }

    /// A server on `ip:port` (loopback addresses: the whole of 127.0.0.0/8 is local on Linux, so `127.0.0.2:P` is ANOTHER HOST that
    /// can listen on the very port a server of 127.0.0.1 has). Panics when the address cannot be bound.
    pub async fn start_on(
        ip: &str,
        port: u16,
        handler: impl Fn(&Request) -> Reply + Send + Sync + 'static,
    ) -> Server {
        Self::try_start_on(ip, port, handler).await.expect("bind")
    }

    /// [`Server::start_on`] with a port that is taken as an `Err` and not a panic.
    pub async fn try_start_on(
        ip: &str,
        port: u16,
        handler: impl Fn(&Request) -> Reply + Send + Sync + 'static,
    ) -> std::io::Result<Server> {
        arm_watchdog();
        let listener = TcpListener::bind((ip, port)).await?;
        let addr = listener.local_addr().expect("addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let handler: Arc<Handler> = Arc::new(handler);
        let log = requests.clone();
        let accept = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let handler = handler.clone();
                let log = log.clone();
                tokio::spawn(async move {
                    let _ = serve(stream, handler, log).await;
                });
            }
        });
        Ok(Server {
            addr,
            requests,
            accept: accept.abort_handle(),
        })
    }

    /// Stops accepting (the listener is closed with the task) and gives the port back.
    pub fn stop(&self) {
        self.accept.abort();
    }

    /// A stranger on `127.0.0.2:P` and a provider on `127.0.0.1:P`: the very same port on two loopback HOSTS, so that only the host
    /// differs. `P` is chosen by the kernel for `127.0.0.2` and is NOT known to be free on `127.0.0.1`: a listener of another test of
    /// this binary, or the source port of a connection of this very process, can hold it there (the suite failed once with `bind:
    /// Address already in use` under load). When the provider cannot bind `P` the pair is dropped and another port is tried.
    /// `stranger` builds the stranger's handler, `provider` the provider's from the stranger (its port is the one to redirect to).
    pub async fn stranger_and_provider_on_one_port<S, P>(
        stranger: impl Fn() -> S,
        provider: impl Fn(&Server) -> P,
    ) -> (Server, Server)
    where
        S: Fn(&Request) -> Reply + Send + Sync + 'static,
        P: Fn(&Request) -> Reply + Send + Sync + 'static,
    {
        for _ in 0..200 {
            let stranger_server = Self::start_on("127.0.0.2", 0, stranger()).await;
            let port = stranger_server.addr.port();
            match Self::try_start_on("127.0.0.1", port, provider(&stranger_server)).await {
                Ok(provider_server) => return (provider_server, stranger_server),
                Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => stranger_server.stop(),
                Err(err) => panic!("bind 127.0.0.1:{port}: {err}"),
            }
        }
        panic!("no port is free on both 127.0.0.1 and 127.0.0.2 after 200 tries");
    }

    /// `http://127.0.0.1:{port}`
    pub fn origin(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The same server under the name `localhost`: another HOST for the redirect rule.
    pub fn origin_by_name(&self) -> String {
        format!("http://localhost:{}", self.addr.port())
    }

    pub fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }

    pub fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    /// The only recorded request (panics when there is not exactly one).
    pub fn only(&self) -> Request {
        let all = self.requests();
        assert_eq!(all.len(), 1, "expected one request, got {all:?}");
        all.into_iter().next().unwrap()
    }
}

async fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split(' ');
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect();
    let want: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < want {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(want);
    Some(Request {
        method,
        target,
        headers,
        body,
    })
}

fn head(status: u16, headers: &[(String, String)], length: Option<usize>) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status} X\r\n");
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    match length {
        Some(n) => out.push_str(&format!("content-length: {n}\r\n")),
        None => out.push_str("transfer-encoding: chunked\r\n"),
    }
    out.push_str("connection: close\r\n\r\n");
    out.into_bytes()
}

async fn serve(
    mut stream: TcpStream,
    handler: Arc<Handler>,
    log: Arc<Mutex<Vec<Request>>>,
) -> std::io::Result<()> {
    let Some(request) = read_request(&mut stream).await else {
        return Ok(());
    };
    log.lock().unwrap().push(request.clone());
    let mut reply = handler(&request);
    while let Reply::Delay(wait, inner) = reply {
        tokio::time::sleep(wait).await;
        reply = *inner;
    }
    match reply {
        Reply::Http {
            status,
            headers,
            body,
        } => {
            stream
                .write_all(&head(status, &headers, Some(body.len())))
                .await?;
            stream.write_all(&body).await?;
            stream.shutdown().await
        }
        Reply::Hang => {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            Ok(())
        }
        Reply::Drop => Ok(()),
        Reply::Raw(bytes) => {
            stream.write_all(&bytes).await?;
            stream.shutdown().await
        }
        Reply::HeadThenHang {
            status,
            content_length,
        } => {
            stream
                .write_all(&head(status, &[], Some(content_length)))
                .await?;
            tokio::time::sleep(Duration::from_secs(3600)).await;
            Ok(())
        }
        Reply::Truncated {
            status,
            claimed,
            sent,
        } => {
            stream.write_all(&head(status, &[], Some(claimed))).await?;
            stream.write_all(&sent).await?;
            stream.shutdown().await
        }
        Reply::Endless { status } => {
            stream.write_all(&head(status, &[], None)).await?;
            let block = vec![b'a'; 4096];
            loop {
                stream
                    .write_all(format!("{:x}\r\n", block.len()).as_bytes())
                    .await?;
                stream.write_all(&block).await?;
                stream.write_all(b"\r\n").await?;
            }
        }
        Reply::Chunked { status, body } => {
            stream.write_all(&head(status, &[], None)).await?;
            for chunk in body.chunks(8192) {
                stream
                    .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await?;
                stream.write_all(chunk).await?;
                stream.write_all(b"\r\n").await?;
            }
            stream.write_all(b"0\r\n\r\n").await?;
            stream.shutdown().await
        }
        Reply::Delay(..) => unreachable!("unwrapped above"),
    }
}
