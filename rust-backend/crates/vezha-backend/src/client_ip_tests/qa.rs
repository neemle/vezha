//! Independent QA of VEZHA-209: bytes a caller can write, the limits, and the real wire.
//!
//! A child of `client_ip_tests` (the helpers of that module are used as they are). What the
//! dev's tests drive through `oneshot` and `HeaderMap`s, these drive over a real socket with
//! raw bytes (HTTP/1.1 and HTTP/2), where the HTTP parser, not the test, decides what a header is.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::{HeaderMap, HeaderValue};
use axum::routing::any;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::{app_with_count, forwarded, ip};
use crate::characterization::assert_clean_environment;
use crate::client_ip::{
    ClientIpPolicy, MAX_TRUSTED_PROXY_COUNT, RESOLVED_HEADER, extract_client_ip, parse_address,
    parse_trusted_proxy_count,
};
use crate::http_harness::next_client_ip;
use crate::socket_harness::{STEP, SocketServer, within};

/// One `X-Forwarded-For` line made of raw bytes (a header value may hold bytes that are not
/// plain ASCII; `HeaderValue::to_str` refuses the whole line when it does).
fn forwarded_bytes(lines: &[&[u8]]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for line in lines {
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_bytes(line).expect("a header value"),
        );
    }
    headers
}

/// A caller can write ANY byte left of the entry the proxy appended. Splitting the line through
/// `to_str` made one such byte fail the whole line, the proxy's entry with it: the request was
/// then attributed to the proxy's own address (audit evasion, and the throttle key of every
/// caller who does it).
#[test]
fn unit_a_byte_outside_plain_text_left_of_the_proxy_entry_cannot_hide_it() {
    let peer = Some(ip("10.0.0.1"));
    let one = ClientIpPolicy::new(1);
    for line in [
        &b"6.6.6.6, caf\xe9, 203.0.113.5"[..],
        &b"\xff, 203.0.113.5"[..],
        &b"\xc3\xa9, 203.0.113.5"[..],
        &b"6.6.6.6\x80, 203.0.113.5"[..],
        &b"\x80\x81\x82\x83,,,,, 203.0.113.5"[..],
    ] {
        assert_eq!(
            one.resolve(&forwarded_bytes(&[line]), peer),
            Some(ip("203.0.113.5")),
            "{line:?}"
        );
    }
    // the same on an earlier header line
    assert_eq!(
        one.resolve(&forwarded_bytes(&[b"\xff, 6.6.6.6", b"203.0.113.5"]), peer),
        Some(ip("203.0.113.5"))
    );
    // two hops: the second entry is the one that is not text -> not an address -> the peer;
    // three hops reach past it
    let chain = forwarded_bytes(&[b"6.6.6.6, caf\xe9, 203.0.113.5"]);
    assert_eq!(ClientIpPolicy::new(2).resolve(&chain, peer), peer);
    assert_eq!(
        ClientIpPolicy::new(3).resolve(&chain, peer),
        Some(ip("6.6.6.6"))
    );
    // the counted entry itself is not text: never a value, the peer (or NULL)
    let last = forwarded_bytes(&[b"203.0.113.5, \xff"]);
    assert_eq!(one.resolve(&last, peer), peer);
    assert_eq!(one.resolve(&last, None), None);
}

#[test]
fn unit_address_forms_an_attacker_might_try_never_become_another_address() {
    // (written, what it parses to)
    let cases: [(&str, Option<&str>); 30] = [
        // leading zeros: octal in some parsers (010 = 8), rejected here, never read as 10 or 8
        ("010.0.0.1", None),
        ("10.0.0.01", None),
        ("1.2.3.04", None),
        ("0x7f.0.0.1", None),
        ("2130706433", None),
        ("127.1", None),
        ("+1.2.3.4", None),
        ("1.2.3.4/24", None),
        ("1.2.3.4%eth0", None),
        ("\u{ff11}.2.3.4", None),
        ("\"198.51.100.7\"", None),
        ("'198.51.100.7'", None),
        ("for=198.51.100.7", None),
        ("for=\"[2001:db8::1]:80\"", None),
        ("fe80::1%eth0", None),
        ("fe80::1%2", None),
        ("::ffff:198.51.100.7:80", None),
        // special and private addresses are addresses: with a trusted hop they are what the
        // proxy saw (a proxy on the same host sees 127.0.0.1)
        ("0.0.0.0", Some("0.0.0.0")),
        ("255.255.255.255", Some("255.255.255.255")),
        ("127.0.0.1", Some("127.0.0.1")),
        ("10.1.2.3", Some("10.1.2.3")),
        ("169.254.169.254", Some("169.254.169.254")),
        ("\t198.51.100.7\t", Some("198.51.100.7")),
        // mapped forms in every spelling become the IPv4 address
        ("::ffff:c633:6407", Some("198.51.100.7")),
        ("0:0:0:0:0:ffff:198.51.100.7", Some("198.51.100.7")),
        ("[::FFFF:198.51.100.7]", Some("198.51.100.7")),
        // NAT64 is an IPv6 address, not an IPv4 one
        ("64:ff9b::198.51.100.7", Some("64:ff9b::c633:6407")),
        // an unbracketed IPv6 address with a trailing group is that IPv6 address (there is no way
        // to tell a port from a group): bounded and canonical like any other
        ("2001:db8::1:443", Some("2001:db8::1:443")),
        ("[2001:db8::1]:0", Some("2001:db8::1")),
        ("[::1]:65535", Some("::1")),
    ];
    for (written, want) in cases {
        assert_eq!(
            parse_address(written).map(|a| a.to_string()).as_deref(),
            want,
            "{written:?}"
        );
    }
}

#[test]
fn unit_with_sixteen_hops_the_sixteenth_entry_counts_and_seventeen_is_refused() {
    let entries: Vec<String> = (1..=17).map(|n| format!("198.51.100.{n}")).collect();
    let line = entries.join(", ");
    let headers = forwarded(&[line.as_str()]);
    let peer = Some(ip("10.0.0.1"));
    // 16 from the right of 17 entries is the second one
    assert_eq!(
        ClientIpPolicy::new(MAX_TRUSTED_PROXY_COUNT).resolve(&headers, peer),
        Some(ip("198.51.100.2"))
    );
    assert_eq!(
        ClientIpPolicy::new(1).resolve(&headers, peer),
        Some(ip("198.51.100.17"))
    );
    // 17 is not a setting (the start fails), and a policy built with more than the maximum
    // anyway (nothing but a test can) reads nothing: the peer, never the first entry
    assert!(parse_trusted_proxy_count(Some("17")).is_err());
    for count in [17, 100, usize::MAX] {
        assert_eq!(
            ClientIpPolicy::new(count).resolve(&headers, peer),
            peer,
            "{count}"
        );
    }
    // a chain of exactly 16: the leftmost is the 16th hop
    let sixteen = entries[..16].join(", ");
    assert_eq!(
        ClientIpPolicy::new(MAX_TRUSTED_PROXY_COUNT).resolve(&forwarded(&[sixteen.as_str()]), peer),
        Some(ip("198.51.100.1"))
    );
}

/// The work for one request depends on the count, not on what the caller sent: a megabyte of
/// commas, and thousands of header lines, are answered at once.
#[test]
fn unit_the_cost_of_a_request_does_not_grow_with_the_header() {
    let peer = Some(ip("10.0.0.1"));
    let started = Instant::now();
    let commas = ",".repeat(1 << 20);
    for count in [1, 2, 16] {
        assert_eq!(
            ClientIpPolicy::new(count).resolve(&forwarded(&[commas.as_str()]), peer),
            peer
        );
    }
    let mut many = HeaderMap::new();
    for n in 0..5000 {
        many.append(
            "x-forwarded-for",
            HeaderValue::from_str(&format!("9.9.{}.{}", n / 250, n % 250)).unwrap(),
        );
    }
    many.append("x-forwarded-for", HeaderValue::from_static("203.0.113.5"));
    assert_eq!(
        ClientIpPolicy::new(1).resolve(&many, peer),
        Some(ip("203.0.113.5"))
    );
    assert_eq!(
        ClientIpPolicy::new(MAX_TRUSTED_PROXY_COUNT).resolve(&many, peer),
        Some(ip("9.9.19.235")),
        "the 16th line from the right"
    );
    // a very long entry that is the counted one: refused before it is read
    let long = "1".repeat(1 << 20);
    assert_eq!(
        ClientIpPolicy::new(1).resolve(&forwarded(&[long.as_str()]), peer),
        peer
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the lookups took {:?}",
        started.elapsed()
    );
}

// ---- the real wire: raw HTTP/1.1 and HTTP/2 over a socket --------------------------------------

/// A router with the real layer and one route that answers what the handlers would see:
/// `<the extracted address, or -> | <how many internal header lines reached the handler>`.
fn echo_router(count: usize) -> Router {
    let policy = Arc::new(ClientIpPolicy::new(count));
    Router::new()
        .route(
            "/who",
            any(|headers: HeaderMap| async move {
                format!(
                    "{}|{}",
                    extract_client_ip(&headers).unwrap_or_else(|| "-".to_string()),
                    headers.get_all(RESOLVED_HEADER).iter().count()
                )
            }),
        )
        .layer(axum::middleware::from_fn_with_state(
            policy,
            crate::client_ip::stamp_client_ip,
        ))
}

/// One HTTP/1.1 exchange of raw bytes (the header lines are written exactly as given);
/// returns the status and the body.
async fn raw(addr: SocketAddr, request_line: &str, headers: &[&[u8]], body: &str) -> (u16, String) {
    let mut bytes =
        format!("{request_line} HTTP/1.1\r\nHost: wire\r\nConnection: close\r\n").into_bytes();
    for line in headers {
        bytes.extend_from_slice(line);
        bytes.extend_from_slice(b"\r\n");
    }
    if !body.is_empty() {
        bytes.extend_from_slice(
            format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            )
            .as_bytes(),
        );
    }
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(body.as_bytes());
    let mut stream = within("connect", STEP, TcpStream::connect(addr))
        .await
        .expect("connect");
    stream.write_all(&bytes).await.expect("write the request");
    let mut answer = Vec::new();
    // a server may reset the connection after a refusal: what was read until then is the answer
    let _ = within("the answer", STEP, stream.read_to_end(&mut answer)).await;
    let text = String::from_utf8_lossy(&answer).to_string();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

async fn who(addr: SocketAddr, headers: &[&[u8]]) -> (u16, String) {
    raw(addr, "GET /who", headers, "").await
}

/// HTTP/2 with prior knowledge (what `axum::serve` also speaks in the clear): one GET of
/// `/who` with the given header fields (name, value) written as HPACK literals; returns the
/// status (0 when the stream was reset) and the body.
async fn h2_who(addr: SocketAddr, fields: &[(&str, &[u8])]) -> (u16, String) {
    fn literal(block: &mut Vec<u8>, name: &[u8], value: &[u8]) {
        block.push(0x00);
        block.push(name.len() as u8);
        block.extend_from_slice(name);
        block.push(value.len() as u8);
        block.extend_from_slice(value);
    }
    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![
            0,
            (payload.len() >> 8) as u8,
            payload.len() as u8,
            kind,
            flags,
        ];
        out.extend_from_slice(&stream.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }
    let mut block = vec![0x82, 0x86]; // :method GET, :scheme http
    block.extend_from_slice(&[0x04, 4]); // :path (indexed name 4), literal value
    block.extend_from_slice(b"/who");
    block.extend_from_slice(&[0x01, 4]); // :authority (indexed name 1)
    block.extend_from_slice(b"wire");
    for (name, value) in fields {
        literal(&mut block, name.as_bytes(), value);
    }
    let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    bytes.extend(frame(4, 0, 0, &[])); // SETTINGS
    bytes.extend(frame(1, 0x5, 1, &block)); // HEADERS, END_STREAM | END_HEADERS
    let mut stream = within("connect", STEP, TcpStream::connect(addr))
        .await
        .expect("connect");
    stream.write_all(&bytes).await.expect("write");
    let (mut status, mut body) = (0u16, Vec::new());
    let mut buffered = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    'frames: loop {
        while buffered.len() >= 9 {
            let len = (usize::from(buffered[0]) << 16)
                | (usize::from(buffered[1]) << 8)
                | usize::from(buffered[2]);
            if buffered.len() < 9 + len {
                break;
            }
            let (kind, flags) = (buffered[3], buffered[4]);
            let stream_id =
                u32::from_be_bytes([buffered[5], buffered[6], buffered[7], buffered[8]]);
            let payload: Vec<u8> = buffered[9..9 + len].to_vec();
            buffered.drain(..9 + len);
            match kind {
                1 if stream_id == 1 => {
                    // the status is the first field: 0x88 is 200, 0x8c is 400, a literal
                    // (indexed name 8) carries the digits
                    status = match payload.first() {
                        Some(0x88) => 200,
                        Some(0x8c) => 400,
                        _ => String::from_utf8_lossy(&payload)
                            .chars()
                            .filter(char::is_ascii_digit)
                            .take(3)
                            .collect::<String>()
                            .parse()
                            .unwrap_or(0),
                    };
                }
                0 if stream_id == 1 => {
                    body.extend_from_slice(&payload);
                    if flags & 0x1 != 0 {
                        break 'frames;
                    }
                }
                3 | 7 => break 'frames, // RST_STREAM / GOAWAY: refused
                _ => {}
            }
        }
        let mut chunk = [0u8; 4096];
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(0) | Err(_)) | Err(_) => break,
            Ok(Ok(n)) => buffered.extend_from_slice(&chunk[..n]),
        }
    }
    (status, String::from_utf8_lossy(&body).to_string())
}

#[tokio::test]
async fn wire_the_internal_header_never_reaches_a_handler_in_any_spelling() {
    let server = SocketServer::start(echo_router(1)).await;
    let addr = server.addr();
    let proxy_entry = next_client_ip();
    let xff = format!("X-Forwarded-For: 6.6.6.6, {proxy_entry}");
    // lower case, upper case, mixed, twice, three times, with a list value, with garbage
    let planted: [&[u8]; 6] = [
        b"x-vezha-client-ip: 9.9.9.9",
        b"X-VEZHA-CLIENT-IP: 9.9.9.8",
        b"X-Vezha-Client-Ip: 9.9.9.7",
        b"x-vezha-client-ip: 9.9.9.6, 9.9.9.5",
        b"X-Vezha-Client-Ip: not-an-address",
        b"x-vezha-client-ip:",
    ];
    // every spelling at once, then each alone: the handler sees the layer's one value
    let mut all: Vec<&[u8]> = planted.to_vec();
    all.push(xff.as_bytes());
    assert_eq!(who(addr, &all).await, (200, format!("{proxy_entry}|1")));
    for one in planted {
        assert_eq!(
            who(addr, &[one, xff.as_bytes()]).await,
            (200, format!("{proxy_entry}|1")),
            "{:?}",
            String::from_utf8_lossy(one)
        );
    }
    // with no forwarded header the peer stands in; the planted values still do not
    assert_eq!(
        who(addr, &[planted[0], planted[1]]).await,
        (200, "127.0.0.1|1".to_string())
    );
    // look-alike names are other headers: not read, not the address
    for lookalike in [
        &b"x_vezha_client_ip: 9.9.9.9"[..],
        b"X-Vezha-Client-IP-2: 9.9.9.9",
        b"x-real-ip: 9.9.9.9",
        b"forwarded: for=9.9.9.9",
        b"x-client-ip: 9.9.9.9",
    ] {
        let (status, body) = who(addr, &[lookalike]).await;
        assert!(
            !body.contains("9.9.9.9"),
            "{:?} -> {status} {body}",
            String::from_utf8_lossy(lookalike)
        );
    }
}

#[tokio::test]
async fn wire_what_a_caller_writes_in_the_forwarded_header_cannot_move_the_trusted_entry() {
    let proxy_entry = next_client_ip();
    let one = SocketServer::start(echo_router(1)).await;
    let addr = one.addr();
    let peer = "127.0.0.1".to_string();
    let xff = |value: &str| format!("X-Forwarded-For: {value}").into_bytes();
    // (header lines, the address the handler must see)
    let cases: Vec<(Vec<Vec<u8>>, String)> = vec![
        (
            vec![xff(&format!("6.6.6.6, {proxy_entry}"))],
            proxy_entry.clone(),
        ),
        (
            vec![format!("x-forwarded-for: 6.6.6.6,{proxy_entry}").into_bytes()],
            proxy_entry.clone(),
        ),
        (
            vec![format!("X-FORWARDED-FOR:6.6.6.6 ,\t{proxy_entry}\t").into_bytes()],
            proxy_entry.clone(),
        ),
        // a byte outside plain ASCII left of the proxy's entry (Go proxies pass it on)
        (
            vec![
                [
                    b"X-Forwarded-For: 6.6.6.6, caf\xe9, ".as_slice(),
                    proxy_entry.as_bytes(),
                ]
                .concat(),
            ],
            proxy_entry.clone(),
        ),
        (
            vec![
                [
                    b"X-Forwarded-For: \xff\xfe, ".as_slice(),
                    proxy_entry.as_bytes(),
                ]
                .concat(),
            ],
            proxy_entry.clone(),
        ),
        // two lines: the proxy added its own as a new line
        (vec![xff("6.6.6.6"), xff(&proxy_entry)], proxy_entry.clone()),
        // forms of the proxy's own entry
        (
            vec![xff("6.6.6.6, [2001:db8::7]:5555")],
            "2001:db8::7".to_string(),
        ),
        (
            vec![xff("6.6.6.6, ::ffff:198.51.100.9")],
            "198.51.100.9".to_string(),
        ),
        (
            vec![xff("6.6.6.6, 2001:DB8:0:0:0:0:0:8")],
            "2001:db8::8".to_string(),
        ),
        // not an address as the last entry: the peer (loopback here), never the text
        (vec![xff("6.6.6.6, 010.0.0.1")], peer.clone()),
        (vec![xff("6.6.6.6, unknown")], peer.clone()),
        (vec![xff("6.6.6.6, for=7.7.7.7")], peer.clone()),
        (vec![xff("6.6.6.6, \"7.7.7.7\"")], peer.clone()),
        (vec![xff("")], peer.clone()),
        (vec![xff("6.6.6.6,")], peer.clone()),
        // a very long value that ends in the proxy's entry
        (
            vec![xff(&format!("{}{proxy_entry}", "9.9.9.9, ".repeat(900)))],
            proxy_entry.clone(),
        ),
        // and one that does not
        (vec![xff(&"a".repeat(8000))], peer.clone()),
        // X-Real-IP and Forwarded beside the header: not read
        (
            vec![
                b"X-Real-IP: 7.7.7.7".to_vec(),
                b"Forwarded: for=8.8.8.8".to_vec(),
                xff(&format!("6.6.6.6, {proxy_entry}")),
            ],
            proxy_entry.clone(),
        ),
    ];
    for (lines, want) in &cases {
        let refs: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
        let (status, body) = who(addr, &refs).await;
        assert_eq!(
            (status, body.as_str()),
            (200, format!("{want}|1").as_str()),
            "{:?}",
            String::from_utf8_lossy(&lines.concat())
                .chars()
                .take(80)
                .collect::<String>()
        );
    }
    // obs-fold (a continuation line) is refused by the HTTP parser: nothing the caller wrote
    // after the fold is read as an entry
    let (status, body) = who(addr, &[b"X-Forwarded-For: 6.6.6.6,\r\n 7.7.7.7"]).await;
    assert!(
        status == 400 || !body.contains("6.6.6.6"),
        "{status} {body}"
    );
    // no trusted hop: the peer whatever the header holds
    let zero = SocketServer::start(echo_router(0)).await;
    for line in [
        &b"X-Forwarded-For: 6.6.6.6, 7.7.7.7"[..],
        b"X-Real-IP: 7.7.7.7",
    ] {
        assert_eq!(
            who(zero.addr(), &[line, b"x-vezha-client-ip: 9.9.9.9"]).await,
            (200, "127.0.0.1|1".to_string())
        );
    }
}

#[tokio::test]
async fn wire_over_http2_the_internal_header_and_pseudo_headers_cannot_set_the_address() {
    let server = SocketServer::start(echo_router(1)).await;
    let addr = server.addr();
    let proxy_entry = next_client_ip();
    let chain = format!("6.6.6.6, {proxy_entry}");
    // lower-case names are the only legal ones in HTTP/2: the internal header twice with
    // different values, a list value, and a forged forwarded header
    let (status, body) = h2_who(
        addr,
        &[
            ("x-vezha-client-ip", b"9.9.9.9"),
            ("x-vezha-client-ip", b"9.9.9.8"),
            ("x-vezha-client-ip", b"9.9.9.7, 9.9.9.6"),
            ("x-forwarded-for", chain.as_bytes()),
        ],
    )
    .await;
    assert_eq!(
        (status, body.as_str()),
        (200, format!("{proxy_entry}|1").as_str())
    );
    // a non-text byte in the forwarded header over HTTP/2 too
    let with_byte = [b"caf\xe9, ".as_slice(), proxy_entry.as_bytes()].concat();
    let (status, body) = h2_who(addr, &[("x-forwarded-for", with_byte.as_slice())]).await;
    assert_eq!(
        (status, body.as_str()),
        (200, format!("{proxy_entry}|1").as_str())
    );
    // a pseudo-header that is not defined (so one named like the internal header) is a protocol
    // error: the stream is reset and no handler runs
    for name in [":x-vezha-client-ip", ":forwarded-for"] {
        let (status, body) = h2_who(addr, &[(name, b"9.9.9.9")]).await;
        assert!(
            status != 200 && !body.contains("9.9.9.9"),
            "{name}: {status} {body}"
        );
    }
}

/// The real login route over the real socket: the planted internal header, a caller-written
/// forwarded prefix and a byte outside plain ASCII change nothing about who is throttled.
#[tokio::test]
async fn wire_the_login_throttle_over_a_real_socket_is_keyed_on_the_trusted_entry_only() {
    assert_clean_environment();
    let app = app_with_count("1").await;
    let server = SocketServer::start(app.router.clone()).await;
    let addr = server.addr();
    let body = r#"{"email":"","password":""}"#;
    let (a, b, c) = (next_client_ip(), next_client_ip(), next_client_ip());
    let go = |lines: Vec<Vec<u8>>| async move {
        let refs: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
        raw(addr, "POST /api/auth/login", &refs, body).await.0
    };
    let xff =
        |forged: &str, client: &str| format!("X-Forwarded-For: {forged}, {client}").into_bytes();
    // A: first request passes; every rotation of what A controls is the same bucket
    assert_eq!(go(vec![xff("6.6.6.1", &a)]).await, 400);
    assert_eq!(
        go(vec![
            xff("6.6.6.2", &a),
            b"X-Vezha-Client-Ip: 9.9.9.9".to_vec()
        ])
        .await,
        429
    );
    assert_eq!(
        go(vec![
            xff("6.6.6.3", &a),
            b"x-vezha-client-ip: 9.9.9.8".to_vec(),
            b"x-vezha-client-ip: 9.9.9.7".to_vec()
        ])
        .await,
        429
    );
    assert_eq!(
        go(vec![
            [b"X-Forwarded-For: caf\xe9, ".as_slice(), a.as_bytes()].concat()
        ])
        .await,
        429
    );
    // B: another client behind the same proxy is its own bucket, also with a byte outside plain
    // ASCII in the header (it was the proxy's shared bucket before the fix) and a planted value
    assert_eq!(
        go(vec![
            [b"X-Forwarded-For: caf\xe9, ".as_slice(), b.as_bytes()].concat(),
            b"x-vezha-client-ip: 9.9.9.9".to_vec()
        ])
        .await,
        400
    );
    assert_eq!(go(vec![xff("6.6.6.4", &b)]).await, 429);
    // C: planting A's address as the internal header does not borrow A's (throttled) bucket
    assert_eq!(
        go(vec![
            xff("6.6.6.5", &c),
            format!("x-vezha-client-ip: {a}").into_bytes()
        ])
        .await,
        400
    );
}

/// The throttle of a real process is keyed on the peer the SOCKET reports when no hop is trusted.
#[tokio::test]
async fn wire_with_no_trusted_hop_the_socket_peer_is_the_throttle_key() {
    assert_clean_environment();
    let app = app_with_count("0").await;
    let server = SocketServer::start(app.router.clone()).await;
    let addr = server.addr();
    let body = r#"{"email":"","password":""}"#;
    let go = |lines: Vec<Vec<u8>>| async move {
        let refs: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
        raw(addr, "POST /api/auth/login", &refs, body).await.0
    };
    let forged = |n: u8| format!("X-Forwarded-For: 6.6.6.{n}, 7.7.7.{n}").into_bytes();
    // the first request passes, every other is the same peer (loopback) whatever it forges
    assert_eq!(go(vec![forged(1)]).await, 400);
    for n in 2..6 {
        assert_eq!(
            go(vec![
                forged(n),
                format!("X-Real-IP: 8.8.8.{n}").into_bytes()
            ])
            .await,
            429,
            "{n}"
        );
    }
}

/// `run_business_api` must serve the router WITH connect info: without it the peer is unknown
/// and the throttle fails open for everyone (the in-process tests cannot see this: they hand
/// the router a peer themselves). A source pin, plus the real binary in the real-stack run.
#[test]
fn unit_the_real_server_is_served_with_connect_info_and_the_layer_is_outermost() {
    let main = crate::source_corpus::MAIN;
    let start = main
        .find("async fn run_business_api()")
        .expect("run_business_api");
    let end = main[start..]
        .find("\n}\n")
        .expect("the end of run_business_api")
        + start;
    let body = &main[start..end];
    assert!(
        body.contains("build_router(")
            && body.contains(".into_make_service_with_connect_info::<SocketAddr>()"),
        "run_business_api must serve the business router with connect info"
    );
    // the other serve call is the auxiliary modes' health router: no address is used there
    let serves: Vec<&str> = main
        .lines()
        .filter(|line| line.contains("axum::serve("))
        .collect();
    assert_eq!(
        serves.len(),
        2,
        "{serves:?}: a new serve call needs its own review"
    );
    // the layer is the last thing the router gets, after every route and the fallback
    let router = &main[main.find("fn build_router(").expect("build_router")..];
    let layer = router
        .find("client_ip::stamp_client_ip")
        .expect("the client address layer");
    let tail = &router[layer..router.find("\n}\n").expect("end of build_router")];
    assert!(
        !tail.contains(".route(") && !tail.contains(".merge(") && !tail.contains(".fallback("),
        "nothing may be added to the router after the client address layer: {tail}"
    );
    assert!(
        router[..layer].contains(".fallback(spa_fallback)"),
        "the fallback is added before the layer, so it is covered by it"
    );
}
