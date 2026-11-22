//! VEZHA-192 QA: what an agent sees of the gRPC/HTTP-2 layer of the real servers, observed with a
//! raw HTTP/2 client (the `h2` crate, so the test chooses every header, every byte and the
//! end of the request).
//!
//! The same tests ran on the tonic 0.12 build and on the tonic 0.14 build; the observations that
//! an agent depends on are asserted here and the whole table is printed (`--nocapture`, lines
//! `PROBE name => ...`), which is how the two builds were compared.

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use tokio::net::TcpStream;

use crate::raw_h2::{RawH2, grpc_message};
use crate::wire_compat_tests::{ingress_without_a_database, payload_of, recorded_frame};

/// What the server did with one call.
#[derive(Debug, Default)]
struct Seen {
    http_status: u16,
    headers: Vec<(String, String)>,
    data: Vec<u8>,
    trailers: Vec<(String, String)>,
    error: Option<String>,
}

impl Seen {
    /// A header of the response or, failing that, of its trailers.
    fn field(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .chain(self.trailers.iter())
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn describe(&self) -> String {
        let pairs = |v: &[(String, String)]| {
            v.iter()
                .filter(|(k, _)| k != "date")
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(";")
        };
        format!(
            "http={} headers=[{}] data={}B trailers=[{}] error={:?}",
            self.http_status,
            pairs(&self.headers),
            self.data.len(),
            pairs(&self.trailers),
            self.error
        )
    }
}

fn pairs(map: &axum::http::HeaderMap) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = map
        .iter()
        .map(|(k, v)| {
            (
                k.to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    out.sort();
    out
}

/// One call on its own connection. `body` is written as the request body; `end` closes the
/// request after it.
async fn call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
    end: bool,
) -> Seen {
    let mut seen = Seen::default();
    let run = async {
        let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        let (send, connection) = h2::client::handshake(tcp)
            .await
            .map_err(|e| e.to_string())?;
        tokio::spawn(connection);
        let mut request = axum::http::Request::builder()
            .method(method)
            .uri(format!("http://{addr}{path}"));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(()).map_err(|e| e.to_string())?;
        let no_body = body.is_empty() && end;
        let (response, mut stream) = send
            .ready()
            .await
            .map_err(|e| e.to_string())?
            .send_request(request, no_body)
            .map_err(|e| e.to_string())?;
        if !no_body {
            stream
                .send_data(Bytes::from(body), end)
                .map_err(|e| e.to_string())?;
        }
        let response = response.await.map_err(|e| e.to_string())?;
        let (parts, mut recv) = response.into_parts();
        seen.http_status = parts.status.as_u16();
        seen.headers = pairs(&parts.headers);
        while let Some(chunk) = recv.data().await {
            let chunk = chunk.map_err(|e| e.to_string())?;
            seen.data.extend_from_slice(&chunk);
            let _ = recv.flow_control().release_capacity(chunk.len());
        }
        if let Some(trailers) = recv.trailers().await.map_err(|e| e.to_string())? {
            seen.trailers = pairs(&trailers);
        }
        Ok::<(), String>(())
    };
    match tokio::time::timeout(Duration::from_secs(8), run).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => seen.error = Some(e),
        Err(_) => seen.error = Some("no answer in 8 s".to_string()),
    }
    seen
}

const GRPC: &[(&str, &str)] = &[("content-type", "application/grpc"), ("te", "trailers")];

fn with<'a>(extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut v: Vec<(&str, &str)> = GRPC.to_vec();
    v.extend_from_slice(extra);
    v
}

const MINT: &str = "/vezha.v1.Enrollment/MintCert";
const STREAM: &str = "/vezha.v1.AgentControl/AgentStream";

fn probe(name: &str, seen: &Seen) {
    eprintln!("PROBE {name} => {}", seen.describe());
}

/// gRPC status of a finished call (headers for a Trailers-Only answer, trailers otherwise).
fn grpc_status(seen: &Seen) -> Option<&str> {
    seen.field("grpc-status")
}

#[tokio::test]
async fn the_enrollment_service_answers_every_shape_of_request_the_way_a_grpc_agent_expects() {
    let (_fake, _app, _ingress, state) = ingress_without_a_database().await;
    let enrollment = crate::fake_agent::Enrollment::start(&state).await;
    let addr = enrollment.addr();
    let mint = recorded_frame("enrol_mint_cert_request");

    // the plain call (what the agent sends): HTTP 200, grpc content type, a gRPC status in the
    // headers of a Trailers-Only answer (no DATA, no trailer frame)
    let plain = call(addr, "POST", MINT, GRPC, mint.clone(), true).await;
    probe("plain", &plain);
    assert_eq!(plain.http_status, 200, "{plain:?}");
    assert_eq!(plain.field("content-type"), Some("application/grpc"));
    assert!(grpc_status(&plain).is_some_and(|s| s != "0"), "{plain:?}");
    assert!(
        plain.data.is_empty(),
        "a Trailers-Only error has no message: {plain:?}"
    );

    // content-type variants: the +proto suffix is the same call; so is +json for the framing
    let plus_proto = call(
        addr,
        "POST",
        MINT,
        &[
            ("content-type", "application/grpc+proto"),
            ("te", "trailers"),
        ],
        mint.clone(),
        true,
    )
    .await;
    probe("content-type grpc+proto", &plus_proto);
    assert_eq!(
        grpc_status(&plus_proto),
        grpc_status(&plain),
        "{plus_proto:?}"
    );
    assert_eq!(plus_proto.http_status, 200);

    let json = call(
        addr,
        "POST",
        MINT,
        &[("content-type", "application/json"), ("te", "trailers")],
        b"{}".to_vec(),
        true,
    )
    .await;
    probe("content-type json", &json);
    // (tonic does not check the content type of the request beyond the grpc prefix: both
    // builds answer with a gRPC status, 13 for a body that is not a gRPC frame)
    assert_eq!(json.http_status, 200, "{json:?}");
    assert!(grpc_status(&json).is_some_and(|s| s != "0"), "{json:?}");

    let get = call(addr, "GET", MINT, GRPC, Vec::new(), true).await;
    probe("GET", &get);
    let missing_te = call(
        addr,
        "POST",
        MINT,
        &[("content-type", "application/grpc")],
        mint.clone(),
        true,
    )
    .await;
    probe("no te: trailers", &missing_te);
    assert_eq!(
        grpc_status(&missing_te),
        grpc_status(&plain),
        "{missing_te:?}"
    );

    // an unknown method and an unknown service: gRPC status 12, still HTTP 200
    for path in [
        "/vezha.v1.Enrollment/NoSuchMethod",
        "/vezha.v1.NoSuchService/MintCert",
    ] {
        let seen = call(addr, "POST", path, GRPC, mint.clone(), true).await;
        probe(path, &seen);
        assert_eq!(seen.http_status, 200, "{path}: {seen:?}");
        assert_eq!(grpc_status(&seen), Some("12"), "{path}: {seen:?}");
    }

    // compression: no encoding is configured on the servers, so a compressed message is refused
    // with a gRPC status (never accepted, never a hang)
    let mut compressed = mint.clone();
    compressed[0] = 1;
    let no_encoding = call(addr, "POST", MINT, GRPC, compressed.clone(), true).await;
    probe("compressed flag, no grpc-encoding", &no_encoding);
    let gzip = call(
        addr,
        "POST",
        MINT,
        &with(&[("grpc-encoding", "gzip")]),
        compressed.clone(),
        true,
    )
    .await;
    probe("compressed flag, grpc-encoding gzip", &gzip);
    let zstd = call(
        addr,
        "POST",
        MINT,
        &with(&[("grpc-encoding", "zstd")]),
        compressed,
        true,
    )
    .await;
    probe("compressed flag, grpc-encoding zstd", &zstd);
    for (name, seen) in [
        ("no encoding", &no_encoding),
        ("gzip", &gzip),
        ("zstd", &zstd),
    ] {
        assert_eq!(seen.http_status, 200, "{name}: {seen:?}");
        assert!(
            grpc_status(seen).is_some_and(|s| s != "0"),
            "{name}: {seen:?}"
        );
    }
    // the agent says it can read gzip and zstd (`grpc-accept-encoding`): the call is still the
    // plain call, and the answer is not compressed
    let accepting = call(
        addr,
        "POST",
        MINT,
        &with(&[("grpc-accept-encoding", "gzip,zstd,identity")]),
        mint.clone(),
        true,
    )
    .await;
    probe("grpc-accept-encoding gzip,zstd", &accepting);
    assert_eq!(
        grpc_status(&accepting),
        grpc_status(&plain),
        "{accepting:?}"
    );
    assert_ne!(accepting.field("grpc-encoding"), Some("gzip"));
    assert_ne!(accepting.field("grpc-encoding"), Some("zstd"));
    let identity = call(
        addr,
        "POST",
        MINT,
        &with(&[("grpc-encoding", "identity")]),
        mint.clone(),
        true,
    )
    .await;
    probe("grpc-encoding identity", &identity);
    assert_eq!(grpc_status(&identity), grpc_status(&plain), "{identity:?}");

    // grpc-timeout: a valid header (what a client with a deadline sends) changes nothing for a
    // call that is answered at once; a malformed one is probed
    for value in ["5S", "100m", "1u", "0n", "abc", "99999999999S"] {
        let seen = call(
            addr,
            "POST",
            MINT,
            &with(&[("grpc-timeout", value)]),
            mint.clone(),
            true,
        )
        .await;
        probe(&format!("grpc-timeout {value}"), &seen);
        assert_eq!(seen.http_status, 200, "{value}: {seen:?}");
        assert!(grpc_status(&seen).is_some(), "{value}: {seen:?}");
    }

    // a length prefix larger than the limit with no body behind it: refused at once, with the
    // fixed text (the 1 MiB limit of the service, VEZHA-148), not waited for
    let mut huge_prefix = vec![0u8];
    huge_prefix.extend_from_slice(&(5u32 * 1024 * 1024).to_be_bytes());
    let huge = call(addr, "POST", MINT, GRPC, huge_prefix, true).await;
    probe("5 MiB length prefix, no body", &huge);
    assert_eq!(huge.http_status, 200, "{huge:?}");
    assert!(grpc_status(&huge).is_some_and(|s| s != "0"), "{huge:?}");
    assert!(
        !huge.field("grpc-message").unwrap_or("").contains("tonic")
            && !huge.field("grpc-message").unwrap_or("").contains("prost")
            && !huge.field("grpc-message").unwrap_or("").contains("decoded"),
        "{huge:?}"
    );
    // a length prefix larger than what follows, then the end of the request
    let mut short = vec![0u8];
    short.extend_from_slice(&100u32.to_be_bytes());
    short.extend_from_slice(b"abc");
    let truncated = call(addr, "POST", MINT, GRPC, short, true).await;
    probe("truncated message", &truncated);
    assert!(
        grpc_status(&truncated).is_some_and(|s| s != "0"),
        "{truncated:?}"
    );
    // two messages in a unary call
    let mut two = mint.clone();
    two.extend_from_slice(&mint);
    let two = call(addr, "POST", MINT, GRPC, two, true).await;
    probe("two request messages in a unary call", &two);
    assert!(grpc_status(&two).is_some_and(|s| s != "0"), "{two:?}");
    // a request with no message at all
    let none = call(addr, "POST", MINT, GRPC, Vec::new(), true).await;
    probe("no message", &none);
    assert!(grpc_status(&none).is_some_and(|s| s != "0"), "{none:?}");
    // trailing bytes shorter than a frame header after the message
    let mut trailing = mint.clone();
    trailing.extend_from_slice(&[0, 0]);
    let trailing = call(addr, "POST", MINT, GRPC, trailing, true).await;
    probe("two stray bytes after the message", &trailing);
    assert!(grpc_status(&trailing).is_some(), "{trailing:?}");
}

#[tokio::test]
async fn the_ingress_answers_the_agent_stream_shapes_the_way_a_grpc_agent_expects() {
    let (_fake, _app, ingress, _state) = ingress_without_a_database().await;
    let addr = ingress.addr();
    let hello = recorded_frame("agent_hello");

    // the recorded hello, request closed: the stream is answered and ended with a status (the
    // database is down in this harness)
    let plain = call(addr, "POST", STREAM, GRPC, hello.clone(), true).await;
    probe("stream: hello, closed", &plain);
    assert_eq!(plain.http_status, 200, "{plain:?}");
    assert_eq!(plain.field("content-type"), Some("application/grpc"));
    assert!(grpc_status(&plain).is_some_and(|s| s != "0"), "{plain:?}");

    let plus_proto = call(
        addr,
        "POST",
        STREAM,
        &[
            ("content-type", "application/grpc+proto"),
            ("te", "trailers"),
        ],
        hello.clone(),
        true,
    )
    .await;
    probe("stream: grpc+proto", &plus_proto);
    assert_eq!(
        grpc_status(&plus_proto),
        grpc_status(&plain),
        "{plus_proto:?}"
    );

    let compressed = {
        let mut f = hello.clone();
        f[0] = 1;
        f
    };
    let gzip = call(
        addr,
        "POST",
        STREAM,
        &with(&[("grpc-encoding", "gzip")]),
        compressed,
        true,
    )
    .await;
    probe("stream: compressed hello, gzip", &gzip);
    assert!(grpc_status(&gzip).is_some_and(|s| s != "0"), "{gzip:?}");
    assert!(
        !gzip
            .field("grpc-message")
            .unwrap_or("")
            .to_lowercase()
            .contains("tonic"),
        "{gzip:?}"
    );

    // a hello of 5 MiB (over the 4 MiB tonic default; the limit of the stream is the code's own):
    // the answer is a status, not a reset of the connection
    let mut big = vec![0u8];
    big.extend_from_slice(&(5u32 * 1024 * 1024).to_be_bytes());
    let big_prefix = call(addr, "POST", STREAM, GRPC, big, true).await;
    probe("stream: 5 MiB length prefix, no body", &big_prefix);
    assert!(
        grpc_status(&big_prefix).is_some_and(|s| s != "0"),
        "{big_prefix:?}"
    );

    // grpc-timeout on a stream that never says a word: the server's deadline answers
    // (DEADLINE_EXCEEDED = 4) or the hello deadline does; no hang
    let timeout = call(
        addr,
        "POST",
        STREAM,
        &with(&[("grpc-timeout", "300m")]),
        Vec::new(),
        false,
    )
    .await;
    probe("stream: grpc-timeout 300m, silent client", &timeout);
    assert!(grpc_status(&timeout).is_some(), "{timeout:?}");

    // the frame of a message of two frames in one DATA frame and a frame split in two
    let mut both = hello.clone();
    both.extend_from_slice(&grpc_message(payload_of(&recorded_frame(
        "agent_heartbeat",
    ))));
    let both = call(addr, "POST", STREAM, GRPC, both, true).await;
    probe("stream: hello and heartbeat in one DATA frame", &both);
    assert!(grpc_status(&both).is_some(), "{both:?}");
}

#[tokio::test]
async fn the_servers_announce_the_http2_settings_the_agent_was_built_against() {
    let (_fake, _app, ingress, state) = ingress_without_a_database().await;
    let enrollment = crate::fake_agent::Enrollment::start(&state).await;
    for (name, addr) in [
        ("ingress", ingress.addr()),
        ("enrollment", enrollment.addr()),
    ] {
        let raw = RawH2::connect(addr, None).await;
        for _ in 0..40 {
            RawH2::settle().await;
        }
        let state = raw.state();
        eprintln!(
            "PROBE settings {name} => settings={:?} window_updates={:?}",
            state.settings, state.window_updates
        );
        assert!(
            !state.settings.is_empty(),
            "{name}: the server sent no SETTINGS"
        );
    }
    // the ingress raises the windows (VEZHA-52: 4 MiB per stream, 8 MiB per connection) so that
    // the 50-150 KB VNC frames flow; the agent bumps its own side to match
    let raw = RawH2::connect(ingress.addr(), None).await;
    for _ in 0..40 {
        RawH2::settle().await;
    }
    let state = raw.state();
    assert!(
        state.settings.contains(&(4, 4 * 1024 * 1024)),
        "INITIAL_WINDOW_SIZE of the ingress: {:?}",
        state.settings
    );
    assert!(
        state
            .window_updates
            .iter()
            .any(|(stream, increment)| *stream == 0
                && u64::from(*increment) + 65_535 == 8 * 1024 * 1024),
        "the connection window of the ingress: {:?}",
        state.window_updates
    );
}

/// VEZHA-192 TL: what `serve_with_shutdown` does when the stop signal fires, as the servers use it
/// on SIGTERM (`MODE=enrollment`, `MODE=ingress`). tonic 0.12 kept the listen socket bound until
/// every connection had drained (a new client completed the TCP handshake and then waited);
/// tonic 0.14 drops the listener the moment the signal fires and drains the connections that are
/// open. Both ways an open call is finished, which is what an agent in the middle of an answer
/// needs; the first is what a rolling restart sees as a refused connection instead of a hang.
#[tokio::test]
async fn a_stopped_server_closes_its_listener_at_once_and_lets_the_open_call_finish() {
    let (_fake, _app, _ingress, state) = ingress_without_a_database().await;
    let helper = crate::fake_agent::Enrollment::start(&state).await;
    let runtime = helper.runtime().clone();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("a free loopback port")
        .local_addr()
        .expect("its address")
        .port();
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(crate::grpc_modes::run_enrollment_server(
        addr,
        runtime,
        async move {
            let _ = stopped.await;
        },
    ));
    let mut tcp = None;
    for _ in 0..200 {
        match TcpStream::connect(addr).await {
            Ok(connected) => {
                tcp = Some(connected);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
        }
    }
    let tcp = tcp.expect("the server listens");
    let (send, mut connection) = h2::client::handshake(tcp).await.expect("an h2 handshake");
    let mut ping = connection
        .ping_pong()
        .expect("the ping handle of a fresh connection");
    let connection = tokio::spawn(connection);
    let request = axum::http::Request::builder()
        .method("POST")
        .uri(format!("http://{addr}{MINT}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .expect("a request");
    // the call is open (its body is not finished) when the server is told to stop
    let (response, mut body) = send
        .ready()
        .await
        .expect("a ready connection")
        .send_request(request, false)
        .expect("a request");
    // VEZHA-192 FIX: the call must be PROVEN open on the server before the signal is sent.
    // `send_request` only queues the HEADERS for the connection task; a signal sent right after
    // it could reach the server first, and under load it did: the server announced its GOAWAY
    // below the id of this call, refused it, and the later `send_data` failed with
    // `InactiveStreamId`. A server reads the frames of one connection in order, so a PING
    // that is answered proves that every frame written before it was read. One round trip is
    // not enough (the client may buffer the PING ahead of the HEADERS of the same wake-up);
    // the second PING is sent only after the first answer, so the HEADERS have been written by
    // then and the second answer proves the server has seen the call (its id counts for the
    // GOAWAY). No sleep and no clock decides the order.
    for round in 1..=2 {
        tokio::time::timeout(Duration::from_secs(8), ping.ping(h2::Ping::opaque()))
            .await
            .unwrap_or_else(|_| panic!("the server answers PING {round} in time"))
            .unwrap_or_else(|e| panic!("PING {round} of a live connection: {e}"));
    }
    stop.send(())
        .expect("the server still waits for its signal");

    let mut refused = false;
    for _ in 0..200 {
        if TcpStream::connect(addr).await.is_err() {
            refused = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        refused,
        "a server that was told to stop still accepts new connections"
    );

    // the call that was open is answered all the same
    body.send_data(Bytes::from(recorded_frame("enrol_mint_cert_request")), true)
        .expect("the open call takes its body");
    let response = tokio::time::timeout(Duration::from_secs(8), response)
        .await
        .expect("the open call is answered in time")
        .expect("a response");
    assert_eq!(response.status(), 200);
    let (parts, mut received) = response.into_parts();
    let mut answered = parts.headers.contains_key("grpc-status");
    while let Some(chunk) = received.data().await {
        let chunk = chunk.expect("a DATA frame");
        let _ = received.flow_control().release_capacity(chunk.len());
    }
    if let Some(trailers) = received.trailers().await.expect("the trailers") {
        answered |= trailers.contains_key("grpc-status");
    }
    assert!(answered, "the open call ended without a gRPC status");

    // and the server ends once its last connection has gone
    drop(body);
    let ended = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("the server ends after its connections are gone")
        .expect("the server task did not panic");
    assert!(ended.is_ok(), "{ended:?}");
    connection.abort();
}
