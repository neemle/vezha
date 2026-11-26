//! The upgrade download against a local listener (VEZHA-225): the body is bounded (by the
//! expected size or the named cap) without being buffered, the whole download is bounded in
//! time, a redirect to another host is refused, and a good download still installs.
use super::*;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn sha_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn limits(max_bytes: u64) -> DownloadLimits {
    DownloadLimits {
        max_bytes,
        total_timeout: Duration::from_secs(30),
        connect_timeout: Duration::from_secs(5),
    }
}

/// Reads the request head and returns the request path.
async fn read_request(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.unwrap_or(0) == 0 {
            break;
        }
        head.push(byte[0]);
    }
    let line = String::from_utf8_lossy(&head);
    line.split_whitespace().nth(1).unwrap_or("/").to_string()
}

/// A listener on 127.0.0.1 that runs `handler(path, stream)` for each connection; the returned
/// counter is the number of connections accepted.
async fn serve<F, Fut>(handler: F) -> (SocketAddr, Arc<AtomicU64>)
where
    F: Fn(String, TcpStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicU64::new(0));
    let seen = connections.clone();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            seen.fetch_add(1, Ordering::SeqCst);
            let handler = handler.clone();
            tokio::spawn(async move {
                let path = read_request(&mut stream).await;
                handler(path, stream).await;
            });
        }
    });
    (addr, connections)
}

async fn respond_body(mut stream: TcpStream, body: Vec<u8>) {
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&body).await;
}

async fn respond_redirect(mut stream: TcpStream, location: &str) {
    let head = format!(
        "HTTP/1.1 302 Found\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    );
    let _ = stream.write_all(head.as_bytes()).await;
}

fn dest_in(dir: &tempfile::TempDir) -> PathBuf {
    dir.path().join("vezha-agent.new")
}

#[test]
fn the_limit_follows_the_expected_size_and_never_exceeds_the_named_cap() {
    assert_eq!(download_limits(Some(41)).max_bytes, 41);
    assert_eq!(download_limits(None).max_bytes, MAX_UPGRADE_BYTES);
    assert_eq!(download_limits(Some(0)).max_bytes, MAX_UPGRADE_BYTES);
    assert_eq!(
        download_limits(Some(MAX_UPGRADE_BYTES + 1)).max_bytes,
        MAX_UPGRADE_BYTES
    );
    assert_eq!(download_limits(Some(u64::MAX)).max_bytes, MAX_UPGRADE_BYTES);
    assert_eq!(
        download_limits(None).total_timeout,
        UPGRADE_DOWNLOAD_TIMEOUT
    );
}

#[tokio::test]
async fn a_good_download_is_hashed_as_it_arrives_and_installs() {
    let body = b"NEW-AGENT-BINARY".to_vec();
    let served = body.clone();
    let (addr, _) = serve(move |_, s| respond_body(s, served.clone())).await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dest_in(&dir);
    let install = dir.path().join("vezha-agent");
    fs::write(&install, b"OLD").unwrap();

    let sha = download_verified(
        &format!("http://{addr}/api/downloads/x"),
        &sha_hex(&body),
        &dest,
        &limits(body.len() as u64),
    )
    .await
    .expect("a good download");
    assert_eq!(sha, sha_hex(&body));
    assert_eq!(fs::read(&dest).unwrap(), body);

    swap_binary(&install, &dest).expect("the swap");
    assert_eq!(
        fs::read(&install).unwrap(),
        body,
        "the new binary is installed"
    );
    assert!(!dest.exists(), "the temp file is the installed one now");
}

#[tokio::test]
async fn a_body_exactly_at_the_limit_is_accepted_and_one_byte_more_is_not() {
    let body = vec![7u8; 4096];
    let served = body.clone();
    let (addr, _) = serve(move |_, s| respond_body(s, served.clone())).await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dest_in(&dir);
    let url = format!("http://{addr}/f");

    download_verified(&url, &sha_hex(&body), &dest, &limits(4096))
        .await
        .expect("exactly at the limit");
    let _ = fs::remove_file(&dest);

    let err = download_verified(&url, &sha_hex(&body), &dest, &limits(4095))
        .await
        .expect_err("one byte over");
    assert!(err.to_string().contains("exceeds the limit"), "{err}");
    assert!(!dest.exists(), "nothing is left behind");
}

#[tokio::test]
async fn an_oversized_content_length_is_refused_before_a_byte_of_the_body_is_read() {
    let (addr, _) = serve(|_, mut s| async move {
        // headers only: the body is promised and never sent
        let head = "HTTP/1.1 200 OK\r\ncontent-length: 1073741824\r\nconnection: close\r\n\r\n";
        let _ = s.write_all(head.as_bytes()).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dest_in(&dir);
    let started = std::time::Instant::now();
    let err = download_verified(&format!("http://{addr}/big"), "00", &dest, &limits(1024))
        .await
        .expect_err("1 GiB against a 1 KiB limit");
    assert!(err.to_string().contains("Content-Length"), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "refused at the headers, without waiting for the body"
    );
    assert!(!dest.exists(), "no file was even created for the body");
}

#[tokio::test]
async fn an_endless_stream_without_a_length_is_cut_at_the_limit_and_not_buffered() {
    let written = Arc::new(AtomicU64::new(0));
    let counted = written.clone();
    let (addr, _) = serve(move |_, mut s| {
        let counted = counted.clone();
        async move {
            let head = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n";
            if s.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            let chunk = vec![0u8; 64 * 1024];
            let frame = [format!("{:x}\r\n", chunk.len()).as_bytes(), &chunk, b"\r\n"].concat();
            // up to 1 GiB, stopping when the peer is gone
            for _ in 0..16384 {
                if s.write_all(&frame).await.is_err() {
                    return;
                }
                counted.fetch_add(chunk.len() as u64, Ordering::SeqCst);
            }
        }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dest_in(&dir);
    let err = download_verified(
        &format!("http://{addr}/endless"),
        "00",
        &dest,
        &limits(256 * 1024),
    )
    .await
    .expect_err("an endless body against a 256 KiB limit");
    assert!(err.to_string().contains("exceeds the limit"), "{err}");
    assert!(!dest.exists(), "the partial file is removed");
    // the client stopped reading: the server could only fill the socket buffers
    tokio::time::sleep(Duration::from_millis(300)).await;
    let sent = written.load(Ordering::SeqCst);
    assert!(
        sent < 64 * 1024 * 1024,
        "the agent kept reading an endless body: the server wrote {sent} bytes"
    );
}

#[tokio::test]
async fn a_body_that_stalls_times_out_and_leaves_nothing() {
    let (addr, _) = serve(|_, mut s| async move {
        let head = "HTTP/1.1 200 OK\r\ncontent-length: 1048576\r\nconnection: close\r\n\r\nx";
        let _ = s.write_all(head.as_bytes()).await;
        let _ = s.flush().await;
        tokio::time::sleep(Duration::from_secs(60)).await;
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dest_in(&dir);
    let slow = DownloadLimits {
        max_bytes: 1024 * 1024,
        total_timeout: Duration::from_millis(500),
        connect_timeout: Duration::from_secs(5),
    };
    let started = std::time::Instant::now();
    let err = download_verified(&format!("http://{addr}/slow"), "00", &dest, &slow)
        .await
        .expect_err("a stalled body");
    assert!(err.to_string().contains("timed out"), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    assert!(!dest.exists(), "the partial file is removed");
}

#[tokio::test]
async fn a_redirect_to_another_host_is_refused_and_never_connected_to() {
    let (target, target_hits) = serve(|_, s| respond_body(s, b"attacker".to_vec())).await;
    let location = format!("http://localhost:{}/evil", target.port());
    let (addr, _) = serve(move |_, s| {
        let location = location.clone();
        async move { respond_redirect(s, &location).await }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dest_in(&dir);
    let err = download_verified(
        &format!("http://{addr}/a"),
        &sha_hex(b"attacker"),
        &dest,
        &limits(1024),
    )
    .await
    .expect_err("a redirect to localhost from 127.0.0.1");
    assert!(err.to_string().contains("redirect"), "{err}");
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "the other host was never contacted"
    );
    assert!(!dest.exists());
}

#[tokio::test]
async fn a_redirect_within_the_same_host_is_followed_but_a_loop_is_cut() {
    let body = b"BINARY".to_vec();
    let served = body.clone();
    let (addr, _) = serve(move |path, s| {
        let served = served.clone();
        async move {
            match path.as_str() {
                "/a" => respond_redirect(s, "/b").await,
                "/b" => respond_body(s, served).await,
                _ => respond_redirect(s, "/loop").await,
            }
        }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dest_in(&dir);
    download_verified(
        &format!("http://{addr}/a"),
        &sha_hex(&body),
        &dest,
        &limits(1024),
    )
    .await
    .expect("a redirect on the same host is followed");
    assert_eq!(fs::read(&dest).unwrap(), body);
    let _ = fs::remove_file(&dest);

    let err = download_verified(&format!("http://{addr}/loop"), "00", &dest, &limits(1024))
        .await
        .expect_err("a redirect loop");
    assert!(err.to_string().contains("redirect"), "{err}");
}

#[tokio::test]
async fn a_checksum_mismatch_is_still_refused_and_the_file_removed() {
    let (addr, _) = serve(|_, s| respond_body(s, b"SOME-OTHER-BINARY".to_vec())).await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dest_in(&dir);
    let err = download_verified(
        &format!("http://{addr}/f"),
        &sha_hex(b"THE-PINNED-BINARY"),
        &dest,
        &limits(1024),
    )
    .await
    .expect_err("a different binary");
    assert!(err.to_string().starts_with("checksum mismatch"), "{err}");
    assert!(
        !dest.exists(),
        "the refused binary is not left next to the install"
    );
}

#[tokio::test]
async fn an_error_status_and_a_foreign_scheme_are_refused() {
    let (addr, _) = serve(|_, mut s| async move {
        let head = "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
        let _ = s.write_all(head.as_bytes()).await;
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dest_in(&dir);
    let err = download_verified(&format!("http://{addr}/f"), "00", &dest, &limits(1024))
        .await
        .expect_err("404");
    assert!(err.to_string().contains("HTTP 404"), "{err}");
    for url in ["ftp://127.0.0.1/f", "file:///etc/passwd", "not a url"] {
        let err = download_verified(url, "00", &dest, &limits(1024))
            .await
            .expect_err(url);
        assert!(!dest.exists(), "{url}: {err}");
    }
}

#[tokio::test]
async fn the_policy_refusals_come_before_any_download() {
    // no listener at all: a refusal that needs the network would fail differently
    let e = perform_upgrade("", "aa", "1", "", None).await.unwrap_err();
    assert_eq!(e.to_string(), "empty download_url");
    let e = perform_upgrade("http://127.0.0.1:1/f", "", "1", "", None)
        .await
        .unwrap_err();
    assert_eq!(e.to_string(), "empty expected_sha256");
    let e = perform_upgrade("http://127.0.0.1:1/f", "aa", "1", "c2ln", None)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("no embedded update key set"), "{e}");
}

mod ag6;
mod ag6_docs;
mod bundle;
mod fix61;
#[cfg(unix)]
mod keyed;
mod qa;
mod qa61;
mod qa8;
mod scope;
mod tl;
mod tl61;
