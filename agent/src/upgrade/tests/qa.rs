//! The QA round of VEZHA-225: what the first tests left open (gzip bombs, a lying Content-Length,
//! the exact redirect policy, a body that trickles, a cancelled download, the temp file's
//! mode and name, two upgrades at once, the `expected_size` parameter).
use super::*;

/// As `serve`, and the handler also learns the address its own listener has (a redirect to
/// "this host, that path" needs the port).
async fn serve_at<F, Fut>(handler: F) -> (SocketAddr, Arc<AtomicU64>)
where
    F: Fn(SocketAddr, String, TcpStream) -> Fut + Send + Sync + 'static,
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
                handler(addr, path, stream).await;
            });
        }
    });
    (addr, connections)
}

/// Waits (at most five seconds) until `ready` holds.
async fn wait_until(what: &str, ready: impl Fn() -> bool) {
    for _ in 0..100 {
        if ready() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for: {what}");
}

/// The head of a 200 answer with `total` bytes promised, half of the body, then nothing until
/// `gate` is opened, then the other half.
async fn hold_after_half(mut s: TcpStream, total: usize, gate: Arc<tokio::sync::Notify>) {
    let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {total}\r\nconnection: close\r\n\r\n");
    let _ = s.write_all(head.as_bytes()).await;
    let _ = s.write_all(&vec![b'z'; total / 2]).await;
    let _ = s.flush().await;
    gate.notified().await;
    let _ = s.write_all(&vec![b'z'; total - total / 2]).await;
}

fn partial_file_exists(path: &Path) -> bool {
    fs::metadata(path).map(|m| m.len() > 0).unwrap_or(false)
}

fn gzip_of_zeros(raw_len: usize) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let block = vec![0u8; 1024 * 1024];
    for _ in 0..raw_len / block.len() {
        encoder.write_all(&block).unwrap();
    }
    encoder.finish().unwrap()
}

fn url(s: &str) -> reqwest::Url {
    reqwest::Url::parse(s).unwrap()
}

#[test]
fn the_named_limits_are_the_documented_ones() {
    assert_eq!(UPGRADE_DOWNLOAD_TIMEOUT, Duration::from_secs(600));
    assert_eq!(UPGRADE_CONNECT_TIMEOUT, Duration::from_secs(15));
    assert_eq!(MAX_UPGRADE_BYTES, 256 * 1024 * 1024);
    let limits = download_limits(Some(1000));
    assert_eq!(limits.total_timeout, UPGRADE_DOWNLOAD_TIMEOUT);
    assert_eq!(limits.connect_timeout, UPGRADE_CONNECT_TIMEOUT);
}

#[test]
fn the_expected_size_parameter_is_digits_only_and_anything_else_is_no_size() {
    let of = |v: Option<&str>| {
        let mut params = std::collections::HashMap::new();
        if let Some(v) = v {
            params.insert("expected_size".to_string(), v.to_string());
        }
        expected_size_param(&params)
    };
    assert_eq!(of(None), None, "an older backend sends none");
    assert_eq!(of(Some("193056592")), Some(193_056_592));
    assert_eq!(
        of(Some("0")),
        Some(0),
        "zero is read; the limits treat it as no size"
    );
    assert_eq!(download_limits(of(Some("0"))).max_bytes, MAX_UPGRADE_BYTES);
    for bad in [
        "",
        " 41",
        "41 ",
        "+41",
        "-1",
        "4.1",
        "0x29",
        "41\n",
        "forty",
        "\u{ff11}\u{ff12}",
        "99999999999999999999999",
    ] {
        assert_eq!(of(Some(bad)), None, "{bad:?}");
    }
    assert_eq!(
        download_limits(of(Some("18446744073709551615"))).max_bytes,
        MAX_UPGRADE_BYTES,
        "the largest u64 is read and capped"
    );
}

/// reqwest is built without `gzip`/`deflate`/`brotli`: a `Content-Encoding` is not undone, so
/// the cap, the hash and the file are all over the bytes that crossed the wire. A decompression
/// bomb (here 16 MiB of zeros in a few KB) therefore costs what it weighs on the wire.
#[tokio::test]
async fn a_gzip_encoded_body_is_stored_as_it_came_and_never_inflated() {
    let wire = gzip_of_zeros(16 * 1024 * 1024);
    assert!(
        wire.len() < 256 * 1024,
        "the bomb is small on the wire: {}",
        wire.len()
    );
    let served = wire.clone();
    let (addr, _) = serve(move |_, mut s| {
        let wire = served.clone();
        async move {
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                wire.len()
            );
            let _ = s.write_all(head.as_bytes()).await;
            let _ = s.write_all(&wire).await;
        }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dest_in(&dir);
    let url = format!("http://{addr}/bomb");

    let sha = download_verified(&url, &sha_hex(&wire), &dest, &limits(wire.len() as u64))
        .await
        .expect("the gzip bytes are the body");
    assert_eq!(sha, sha_hex(&wire));
    assert_eq!(
        fs::read(&dest).unwrap(),
        wire,
        "stored as it came, not inflated"
    );
    let _ = fs::remove_file(&dest);

    // the cap counts the wire bytes
    let err = download_verified(&url, &sha_hex(&wire), &dest, &limits(wire.len() as u64 - 1))
        .await
        .expect_err("one byte over the wire size");
    assert!(err.to_string().contains("exceeds the limit"), "{err}");
    assert!(!dest.exists());
}

#[tokio::test]
async fn a_content_length_that_lies_never_gets_a_binary_installed() {
    // shorter than the body: the agent reads what was promised, which is not the pinned binary
    let body = vec![b'A'; 4096];
    let served = body.clone();
    let (addr, _) = serve(move |_, mut s| {
        let body = served.clone();
        async move {
            let head = "HTTP/1.1 200 OK\r\ncontent-length: 10\r\nconnection: close\r\n\r\n";
            let _ = s.write_all(head.as_bytes()).await;
            let _ = s.write_all(&body).await;
        }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dest_in(&dir);
    let url = format!("http://{addr}/short");
    match download_file(&url, &dest, &limits(4096)).await {
        Ok(sha) => {
            assert_eq!(
                sha,
                sha_hex(&body[..10]),
                "no more than the 10 promised bytes"
            );
            assert_eq!(fs::metadata(&dest).unwrap().len(), 10);
        }
        Err(_) => assert!(!dest.exists()),
    }
    let _ = fs::remove_file(&dest);
    let err = download_verified(&url, &sha_hex(&body), &dest, &limits(4096))
        .await
        .expect_err("a truncated binary is not the pinned one");
    assert!(!dest.exists(), "{err}");

    // longer than the body: the connection ends early
    let (addr, _) = serve(|_, mut s| async move {
        let head = "HTTP/1.1 200 OK\r\ncontent-length: 4096\r\nconnection: close\r\n\r\n";
        let _ = s.write_all(head.as_bytes()).await;
        let _ = s.write_all(&[b'A'; 100]).await;
    })
    .await;
    let err = download_verified(&format!("http://{addr}/long"), "00", &dest, &limits(4096))
        .await
        .expect_err("a body that ends before its length");
    assert!(!dest.exists(), "{err}");
}

#[tokio::test]
async fn a_redirect_to_another_port_of_the_same_host_is_refused_and_never_connected_to() {
    let (other, other_hits) = serve(|_, s| respond_body(s, b"other service".to_vec())).await;
    let (addr, _) = serve(move |_, s| async move {
        respond_redirect(s, &format!("http://127.0.0.1:{}/x", other.port())).await
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dest_in(&dir);
    let err = download_verified(
        &format!("http://{addr}/a"),
        &sha_hex(b"other service"),
        &dest,
        &limits(1024),
    )
    .await
    .expect_err("the same address, another port");
    assert!(err.to_string().contains("redirect"), "{err}");
    assert_eq!(
        other_hits.load(Ordering::SeqCst),
        0,
        "the other port was never contacted"
    );
    assert!(!dest.exists());
}

#[tokio::test]
async fn redirect_targets_with_user_info_or_another_host_in_disguise_are_refused() {
    let (other, other_hits) = serve(|_, s| respond_body(s, b"BINARY".to_vec())).await;
    let other_port = other.port();
    let (addr, hits) = serve_at(move |me, path, s| async move {
        let location = match path.as_str() {
            "/userinfo" => format!("http://user:pw@127.0.0.1:{}/ok", me.port()),
            "/user-only" => format!("http://user@127.0.0.1:{}/ok", me.port()),
            // the part before the @ is user info: the host is `localhost`, another port
            "/confusion" => format!("http://127.0.0.1:{}@localhost:{other_port}/ok", me.port()),
            // a scheme-relative Location names another authority
            "/scheme-relative" => format!("//localhost:{other_port}/ok"),
            "/ok" => return respond_body(s, b"BINARY".to_vec()).await,
            // a relative Location is resolved against this very URL
            "/relative" => "ok".to_string(),
            _ => "/ok".to_string(),
        };
        respond_redirect(s, &location).await
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dest_in(&dir);
    for refused in ["/userinfo", "/user-only", "/confusion", "/scheme-relative"] {
        let err = download_verified(
            &format!("http://{addr}{refused}"),
            &sha_hex(b"BINARY"),
            &dest,
            &limits(1024),
        )
        .await
        .expect_err(refused);
        assert!(err.to_string().contains("redirect"), "{refused}: {err}");
        assert!(!dest.exists(), "{refused}");
    }
    assert_eq!(
        other_hits.load(Ordering::SeqCst),
        0,
        "no disguised target was contacted"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        4,
        "one connection per refused redirect, none beyond it"
    );

    download_verified(
        &format!("http://{addr}/relative"),
        &sha_hex(b"BINARY"),
        &dest,
        &limits(1024),
    )
    .await
    .expect("a relative Location is the same host");
    assert_eq!(fs::read(&dest).unwrap(), b"BINARY");
}

#[test]
fn the_redirect_policy_by_table() {
    let o = "http://downloads.example.com/api/downloads/x";
    let allowed = |origin: &str, previous: &[&str], next: &str| {
        let previous: Vec<reqwest::Url> = previous.iter().map(|p| url(p)).collect();
        redirect_allowed(&url(origin), &previous, &url(next))
    };
    // the same host, the same port
    assert!(allowed(o, &[o], "http://downloads.example.com/other"));
    assert!(
        allowed(o, &[o], "http://DOWNLOADS.example.com:80/other"),
        "a default port is the same port"
    );
    // another host, a sibling, a suffix, a trailing dot, an address
    for next in [
        "http://evil.example.com/x",
        "http://example.com/x",
        "http://downloads.example.com.evil.net/x",
        "http://downloads.example.com./x",
        "http://127.0.0.1/x",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/x",
    ] {
        assert!(!allowed(o, &[o], next), "{next}");
    }
    // another port of the same host
    assert!(!allowed(o, &[o], "http://downloads.example.com:8080/x"));
    assert!(!allowed(o, &[o], "http://downloads.example.com:22/x"));
    // user info
    assert!(!allowed(o, &[o], "http://user:pw@downloads.example.com/x"));
    assert!(!allowed(o, &[o], "http://user@downloads.example.com/x"));
    // a proxy's http -> https hop between the default ports is the one exception
    assert!(allowed(o, &[o], "https://downloads.example.com/x"));
    assert!(!allowed(o, &[o], "https://downloads.example.com:8443/x"));
    let on_8080 = "http://downloads.example.com:8080/a";
    assert!(!allowed(
        on_8080,
        &[on_8080],
        "https://downloads.example.com/x"
    ));
    // https never goes back to http
    let secure = "https://downloads.example.com/a";
    assert!(allowed(
        secure,
        &[secure],
        "https://downloads.example.com/b"
    ));
    assert!(!allowed(
        secure,
        &[secure],
        "http://downloads.example.com/b"
    ));
    let secure_8443 = "https://downloads.example.com:8443/a";
    assert!(
        !allowed(
            secure_8443,
            &[secure_8443],
            "http://downloads.example.com:8443/b"
        ),
        "the same port, still a downgrade"
    );
    assert!(
        !allowed(
            o,
            &[o, "https://downloads.example.com/b"],
            "http://downloads.example.com/c"
        ),
        "an http origin that went up to https may not come down again"
    );
    // other schemes
    assert!(!allowed(o, &[o], "ftp://downloads.example.com/x"));
    assert!(!allowed(o, &[o], "file:///etc/passwd"));
    // an IPv6 literal origin
    let v6 = "http://[2001:db8::1]:9000/a";
    assert!(allowed(v6, &[v6], "http://[2001:db8::1]:9000/b"));
    assert!(!allowed(v6, &[v6], "http://[2001:db8::2]:9000/b"));
    // at most three redirects
    let next = "http://downloads.example.com/x";
    assert!(allowed(o, &[o], next), "the first");
    assert!(allowed(o, &[o, o, o], next), "the third");
    assert!(!allowed(o, &[o, o, o, o], next), "the fourth");
}

#[tokio::test]
async fn exactly_three_redirects_are_followed_and_the_fourth_is_not() {
    let (addr, _) = serve(|path, s| async move {
        match path.as_str() {
            "/body" => respond_body(s, b"BINARY".to_vec()).await,
            "/h0" => respond_redirect(s, "/h1").await,
            "/h1" => respond_redirect(s, "/h2").await,
            "/h2" => respond_redirect(s, "/body").await,
            "/g0" => respond_redirect(s, "/g1").await,
            "/g1" => respond_redirect(s, "/g2").await,
            "/g2" => respond_redirect(s, "/g3").await,
            _ => respond_redirect(s, "/body").await,
        }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dest_in(&dir);
    download_verified(
        &format!("http://{addr}/h0"),
        &sha_hex(b"BINARY"),
        &dest,
        &limits(1024),
    )
    .await
    .expect("three redirects");
    let _ = fs::remove_file(&dest);
    let err = download_verified(
        &format!("http://{addr}/g0"),
        &sha_hex(b"BINARY"),
        &dest,
        &limits(1024),
    )
    .await
    .expect_err("four redirects");
    assert!(err.to_string().contains("redirect"), "{err}");
    assert!(!dest.exists());
}

/// The bound is on the whole download: a server that keeps the body alive with a byte every
/// 100 ms never trips an idle timer, and is cut by the total one all the same.
#[tokio::test]
async fn a_body_that_trickles_is_cut_by_the_total_time_not_only_a_silent_one() {
    let (addr, _) = serve(|_, mut s| async move {
        let head = "HTTP/1.1 200 OK\r\ncontent-length: 1048576\r\nconnection: close\r\n\r\n";
        if s.write_all(head.as_bytes()).await.is_err() {
            return;
        }
        for _ in 0..600 {
            if s.write_all(b"x").await.is_err() || s.flush().await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dest_in(&dir);
    let trickle = DownloadLimits {
        max_bytes: 1024 * 1024,
        total_timeout: Duration::from_millis(1500),
        connect_timeout: Duration::from_secs(5),
    };
    let started = std::time::Instant::now();
    let err = download_verified(&format!("http://{addr}/trickle"), "00", &dest, &trickle)
        .await
        .expect_err("a trickle");
    assert!(err.to_string().contains("timed out"), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "{:?}",
        started.elapsed()
    );
    assert!(!dest.exists());
}

#[tokio::test]
async fn a_download_that_is_cancelled_half_way_leaves_no_file() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let held = gate.clone();
    let (addr, _) = serve(move |_, s| hold_after_half(s, 4096, held.clone())).await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dest_in(&dir);
    let task = {
        let (url, dest) = (format!("http://{addr}/f"), dest.clone());
        tokio::spawn(async move {
            download_verified(&url, "00", &dest, &limits(4096))
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    };
    wait_until("the partial file", || partial_file_exists(&dest)).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(!dest.exists(), "the aborted download left its partial file");
    gate.notify_one();
}

#[cfg(unix)]
#[tokio::test]
async fn the_file_is_private_and_not_executable_while_it_downloads_and_after() {
    use std::os::unix::fs::PermissionsExt;
    let gate = Arc::new(tokio::sync::Notify::new());
    let held = gate.clone();
    let (addr, _) = serve(move |_, s| hold_after_half(s, 4096, held.clone())).await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dest_in(&dir);
    let task = {
        let (url, dest) = (format!("http://{addr}/f"), dest.clone());
        tokio::spawn(async move {
            download_verified(&url, &sha_hex(&[b'z'; 4096]), &dest, &limits(4096))
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    };
    wait_until("the partial file", || partial_file_exists(&dest)).await;
    let mode = fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "while it downloads: {mode:o}");
    gate.notify_one();
    task.await
        .unwrap()
        .expect("the download completes and its hash passes");
    let mode = fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode & 0o111,
        0,
        "perform_upgrade makes it executable, the download does not: {mode:o}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_symlink_or_a_leftover_at_the_temp_name_is_replaced_and_never_written_through() {
    let body = b"NEW-AGENT-BINARY".to_vec();
    let served = body.clone();
    let (addr, _) = serve(move |_, s| respond_body(s, served.clone())).await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dest_in(&dir);
    let victim = dir.path().join("victim");
    fs::write(&victim, b"KEEP").unwrap();
    std::os::unix::fs::symlink(&victim, &dest).unwrap();
    download_verified(
        &format!("http://{addr}/f"),
        &sha_hex(&body),
        &dest,
        &limits(1024),
    )
    .await
    .expect("the download");
    assert_eq!(
        fs::read(&victim).unwrap(),
        b"KEEP",
        "the file the link pointed at is untouched"
    );
    assert!(!fs::symlink_metadata(&dest)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(fs::read(&dest).unwrap(), body);

    // a plain leftover of an earlier attempt is replaced, not appended to
    fs::write(&dest, b"LEFTOVER-OF-A-LONGER-EARLIER-ATTEMPT-0123456789").unwrap();
    download_verified(
        &format!("http://{addr}/f"),
        &sha_hex(&body),
        &dest,
        &limits(1024),
    )
    .await
    .expect("the download");
    assert_eq!(fs::read(&dest).unwrap(), body);
}

// perform_upgrade as a whole: the install path comes from VEZHA_AGENT_INSTALL_PATH, which is
// process-wide, and the "one upgrade at a time" slot is too, so these tests run one at a time.
pub(super) static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn install_in(dir: &tempfile::TempDir) -> PathBuf {
    let install = dir.path().join("vezha-agent");
    fs::write(&install, b"OLD").unwrap();
    std::env::set_var("VEZHA_AGENT_INSTALL_PATH", &install);
    install
}

#[tokio::test]
async fn an_upgrade_is_bounded_by_the_size_the_cloud_sent_and_leaves_the_install_alone() {
    let _serial = SERIAL.lock().await;
    let body = vec![b'B'; 4096];
    let served = body.clone();
    let (addr, _) = serve(move |_, s| respond_body(s, served.clone())).await;
    let dir = tempfile::tempdir().unwrap();
    let install = install_in(&dir);
    let tmp = install.with_extension("new");
    let url = format!("http://{addr}/f");

    // the cloud says 100 bytes: the 4096 promised are refused at the headers
    let e = perform_upgrade(&url, &sha_hex(&body), "9.9.9", "", Some(100))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("Content-Length"), "{e}");
    assert_eq!(fs::read(&install).unwrap(), b"OLD");
    assert!(!tmp.exists());

    // no size from an older cloud, the right size, and a binary that is not the pinned one
    let e = perform_upgrade(&url, &sha_hex(b"the pinned one"), "9.9.9", "", None)
        .await
        .unwrap_err();
    assert!(e.to_string().starts_with("checksum mismatch"), "{e}");
    let e = perform_upgrade(&url, &sha_hex(b"the pinned one"), "9.9.9", "", Some(4096))
        .await
        .unwrap_err();
    assert!(e.to_string().starts_with("checksum mismatch"), "{e}");
    assert_eq!(
        fs::read(&install).unwrap(),
        b"OLD",
        "a refused download never replaces the install"
    );
    assert!(!tmp.exists(), "and leaves no file beside it");
    std::env::remove_var("VEZHA_AGENT_INSTALL_PATH");
}

/// Two upgrade commands at once (a double click) used to share one temp file: the second
/// removed the first's file and wrote a new one under the same name, and the first, done,
/// renamed that half-written file over the installed binary before the restart.
#[tokio::test]
async fn a_second_upgrade_is_refused_while_one_downloads_and_a_cancelled_one_frees_the_way() {
    let _serial = SERIAL.lock().await;
    let gate = Arc::new(tokio::sync::Notify::new());
    let held = gate.clone();
    let (addr, hits) = serve(move |_, s| hold_after_half(s, 4096, held.clone())).await;
    let dir = tempfile::tempdir().unwrap();
    let install = install_in(&dir);
    let tmp = install.with_extension("new");
    let url = format!("http://{addr}/f");

    let first = {
        let url = url.clone();
        tokio::spawn(async move {
            perform_upgrade(&url, &sha_hex(&[b'z'; 4096]), "1.0.0", "", Some(4096))
                .await
                .map_err(|e| e.to_string())
        })
    };
    wait_until("the first download to be under way", || {
        partial_file_exists(&tmp)
    })
    .await;

    let second = perform_upgrade(&url, &sha_hex(&[b'z'; 4096]), "1.0.0", "", Some(4096))
        .await
        .unwrap_err();
    assert!(second.to_string().contains("already running"), "{second}");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "the second command downloaded nothing"
    );
    assert!(
        partial_file_exists(&tmp),
        "the second command did not touch the file the first is writing"
    );
    assert_eq!(fs::read(&install).unwrap(), b"OLD");

    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    assert!(!tmp.exists(), "the cancelled upgrade left its partial file");
    let third = perform_upgrade("http://127.0.0.1:1/f", "aa", "1", "", None)
        .await
        .unwrap_err();
    assert!(
        !third.to_string().contains("already running"),
        "the slot is free again: {third}"
    );
    gate.notify_one();
    std::env::remove_var("VEZHA_AGENT_INSTALL_PATH");
}
