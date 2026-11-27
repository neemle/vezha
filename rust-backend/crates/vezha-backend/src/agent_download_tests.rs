//! The upgrade path of the backend (VEZHA-225, TL review): the unauthenticated download of an
//! agent binary is streamed and never read whole into memory, and the start-up says so when the
//! download base is a plain `http` URL in a production deployment.

use super::*;
use std::collections::HashMap as Map;

fn scratch_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vezha-225-{label}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A body of `len` bytes that differs from place to place, so a misplaced or dropped chunk shows.
fn patterned(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31 + i / 251) % 256) as u8).collect()
}

fn header(response: &Response, name: header::HeaderName) -> String {
    response
        .headers()
        .get(name)
        .expect("header present")
        .to_str()
        .unwrap()
        .to_string()
}

/// The point of the TL fix: the binary reaches the client chunk by chunk (the first chunk is one
/// read, not the file), the length is announced, and every byte arrives in order.
#[tokio::test]
async fn an_agent_binary_is_streamed_in_chunks_with_its_length_and_never_read_whole() {
    let dir = scratch_dir("stream");
    let name = AGENT_BINARY_FILENAMES[0];
    // a few chunks and a ragged end
    let body = patterned(5 * 1024 * 1024 + 123);
    std::fs::write(dir.join(name), &body).unwrap();

    let response = agent_download_response(&dir, name).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header(&response, header::CONTENT_LENGTH),
        body.len().to_string()
    );
    assert_eq!(
        header(&response, header::CONTENT_TYPE),
        "application/octet-stream"
    );
    assert_eq!(
        header(&response, header::CONTENT_DISPOSITION),
        format!("attachment; filename=\"{name}\"")
    );

    let mut data = response.into_body().into_data_stream();
    let mut received: Vec<u8> = Vec::new();
    let mut chunks = 0usize;
    let mut largest = 0usize;
    while let Some(chunk) = data.next().await {
        let chunk = chunk.expect("no read error");
        largest = largest.max(chunk.len());
        chunks += 1;
        received.extend_from_slice(&chunk);
    }
    assert!(
        largest <= AGENT_DOWNLOAD_CHUNK_BYTES,
        "a chunk of {largest} bytes: the file is being read whole, not streamed"
    );
    assert!(chunks > 5, "{chunks} chunks for a {} byte file", body.len());
    assert_eq!(received.len(), body.len());
    assert!(received == body, "the streamed bytes are not the file");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// What the route answered before the streaming change stays: the `.sfx` wins and is offered as
/// `<name>.sh`; an unknown name, a missing file and a directory are 404.
#[tokio::test]
async fn the_sfx_is_preferred_and_unknown_names_missing_files_and_directories_are_not_found() {
    let dir = scratch_dir("names");
    let linux = AGENT_BINARY_FILENAMES[0];
    let macos = AGENT_BINARY_FILENAMES[1];
    std::fs::write(dir.join(linux), b"raw binary").unwrap();
    std::fs::write(dir.join(format!("{linux}.sfx")), b"self extracting").unwrap();

    let response = agent_download_response(&dir, linux).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(header(&response, header::CONTENT_LENGTH), "15");
    assert_eq!(
        header(&response, header::CONTENT_DISPOSITION),
        format!("attachment; filename=\"{linux}.sh\"")
    );
    let bytes = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap();
    assert_eq!(&bytes[..], b"self extracting");

    // the raw file when there is no .sfx
    std::fs::remove_file(dir.join(format!("{linux}.sfx"))).unwrap();
    let response = agent_download_response(&dir, linux).await;
    assert_eq!(header(&response, header::CONTENT_LENGTH), "10");
    let bytes = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap();
    assert_eq!(&bytes[..], b"raw binary");

    // an empty file is a file of length 0
    std::fs::write(dir.join(macos), b"").unwrap();
    let response = agent_download_response(&dir, macos).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(header(&response, header::CONTENT_LENGTH), "0");

    // not found: an unknown name (and traversal spellings), a known name without a file, and a
    // directory standing where the file should be
    for name in ["evil.exe", "../etc/passwd", "..%2Fetc%2Fpasswd", ""] {
        let response = agent_download_response(&dir, name).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{name:?}");
    }
    let missing = AGENT_BINARY_FILENAMES[2];
    let response = agent_download_response(&dir, missing).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let in_the_way = AGENT_BINARY_FILENAMES[3];
    std::fs::create_dir(dir.join(in_the_way)).unwrap();
    let response = agent_download_response(&dir, in_the_way).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A source pin: no whole-file read in the download route nor in the start-up checksums (the
/// reading of a whole binary per request is the defect; a later edit that brings `fs::read` back
/// into either must fail this).
#[test]
fn the_download_route_and_the_start_up_checksums_do_not_read_a_whole_file() {
    let source = crate::source_corpus::MAIN;
    for (from, to) in [
        (
            "async fn agent_download_response",
            "\nasync fn serve_metrics",
        ),
        (
            "fn compute_agent_binary_checksums_in",
            "\nasync fn sync_legacy_users_into_app_users",
        ),
    ] {
        let start = source.find(from).expect("the function");
        let end = start
            + source[start..]
                .find(to)
                .expect("the function that follows it");
        let body = &source[start..end];
        for forbidden in [
            "tokio::fs::read(",
            "std::fs::read(",
            "fs::read(",
            "read_to_end",
        ] {
            assert!(
                !body.contains(forbidden),
                "{from}: must read in chunks, {forbidden:?} found"
            );
        }
    }
}

/// The start-up checksum is the SHA-256 of the whole file, however many chunks it is read in;
/// an empty file is a file; a directory in the way, or a missing file, is no binary.
#[test]
fn the_start_up_checksums_of_a_file_read_in_chunks_are_those_of_the_whole_file() {
    use sha2::Digest;
    let dir = scratch_dir("sums");
    let name = AGENT_BINARY_FILENAMES[0];
    let body = patterned(3 * AGENT_DOWNLOAD_CHUNK_BYTES + 17);
    std::fs::write(dir.join(name), &body).unwrap();
    std::fs::write(dir.join(AGENT_BINARY_FILENAMES[1]), b"").unwrap();
    std::fs::create_dir(dir.join(AGENT_BINARY_FILENAMES[2])).unwrap();

    let sums = compute_agent_binary_checksums_in(&dir);
    assert_eq!(
        sums.get(name),
        Some(&(format!("{:x}", Sha256::digest(&body)), body.len() as u64))
    );
    assert_eq!(
        sums.get(AGENT_BINARY_FILENAMES[1]),
        Some(&(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
            0
        ))
    );
    assert!(!sums.contains_key(AGENT_BINARY_FILENAMES[2]));
    assert!(!sums.contains_key(AGENT_BINARY_FILENAMES[3]));
    std::fs::remove_dir_all(&dir).unwrap();
}

fn lookup(pairs: &[(&'static str, &'static str)]) -> Map<&'static str, &'static str> {
    pairs.iter().copied().collect()
}

fn config_with(pairs: &[(&'static str, &'static str)]) -> AppConfig {
    let mut all: Vec<(&'static str, &'static str)> = vec![
        ("OIDC_ISSUER_URL", "http://idp.test/realms/vz/"),
        ("OIDC_CLIENT_ID", "vezha"),
        ("KEYCLOAK_ADMIN", "admin"),
    ];
    all.extend_from_slice(pairs);
    let map = lookup(&all);
    AppConfig::from_lookup(&move |key: &str| map.get(key).map(|v| (*v).to_string())).unwrap()
}

/// QA finding 5 of VEZHA-225, decided by the TL review: an `http` base in production is allowed
/// (the binary is pinned by its hash) but the start-up says so, once; no other combination does.
#[test]
fn the_start_up_warns_about_a_plain_http_base_in_production_and_nowhere_else() {
    use UpgradeBaseNotice::*;
    let table: [(Option<&str>, bool, bool, UpgradeBaseNotice); 9] = [
        (
            Some("http://app.vezha.io"),
            false,
            true,
            PlainHttpInProduction,
        ),
        (
            Some("http://app.vezha.io:8080"),
            false,
            true,
            PlainHttpInProduction,
        ),
        (Some("https://app.vezha.io"), false, true, Configured),
        (Some("http://localhost:8080"), false, false, Configured),
        (Some("https://app.vezha.io"), false, false, Configured),
        // a configured base wins over the development flag, in production or not
        (Some("http://app.vezha.io"), true, false, Configured),
        (None, true, false, DevHeaders),
        (None, false, false, Unset),
        (None, false, true, Unset),
    ];
    for (base, dev, production, expected) in table {
        assert_eq!(
            upgrade_base_notice(base, dev, production),
            expected,
            "base {base:?}, dev {dev}, production {production}"
        );
    }
}

/// The input of that decision: production is any true spelling of the flag.
#[test]
fn the_production_flag_of_the_configuration_is_true_for_any_true_spelling() {
    assert!(!config_with(&[]).production);
    assert!(!config_with(&[("PRODUCTION", "false"), ("production", "0")]).production);
    for pairs in [
        [("PRODUCTION", "true")],
        [("production", "1")],
        [("PRODUNCTION", "yes")],
        [("produnction", "on")],
    ] {
        assert!(config_with(&pairs).production, "{pairs:?}");
    }
    // a false spelling next to a true one does not shadow it
    assert!(config_with(&[("produnction", "false"), ("PRODUCTION", "true")]).production);
    // the notice follows the configuration it is given
    let cfg = config_with(&[
        ("PUBLIC_BASE_URL", "http://app.vezha.io/"),
        ("PRODUCTION", "true"),
    ]);
    assert_eq!(
        upgrade_base_notice(
            cfg.public_base_url.as_deref(),
            cfg.dev_upgrade_url_from_headers,
            cfg.production
        ),
        UpgradeBaseNotice::PlainHttpInProduction
    );
}

/// (VEZHA-74 QA) The os and arch of a server are strings the agent reported. The only thing the
/// upgrade builds a path from is the name `agent_binary_filename_for` returns: it must be one of
/// the fixed names (or none) whatever those strings hold, so neither the binary nor its `.sig`
/// sidecar can leave the agent binary directory.
#[test]
fn the_upgrade_file_name_is_a_fixed_name_whatever_the_agent_reported() {
    let hostile = [
        "",
        " ",
        "../../etc",
        "..\\..\\windows",
        "/etc/passwd",
        "C:\\windows",
        "linux/../../etc",
        "linux\0",
        "linux\0../../etc/passwd",
        "linux\n",
        " linux",
        "linux\u{200b}",
        "\u{ff2c}\u{ff29}\u{ff2e}\u{ff35}\u{ff38}",
        "\u{1f980}",
        "..",
        ".",
        "windows/../../x",
        "%2e%2e%2f",
        "freebsd",
    ];
    let long = "a".repeat(200_000);
    let mut candidates: Vec<String> = hostile.iter().map(|s| (*s).to_string()).collect();
    candidates.push(long.clone());
    candidates.push(format!("linux{long}"));
    // every hostile spelling alone names no binary
    for os in &candidates {
        assert_eq!(agent_binary_filename_for(os, "x86_64"), None, "{os:?}");
    }
    let dir = Path::new("/the/agent/binary/dir");
    for os in candidates
        .iter()
        .map(String::as_str)
        .chain(["linux", "LINUX", "macos", "Darwin", "windows"])
    {
        for arch in candidates
            .iter()
            .map(String::as_str)
            .chain(["x86_64", "aarch64", "ARM64"])
        {
            let Some(name) = agent_binary_filename_for(os, arch) else {
                continue;
            };
            assert!(AGENT_BINARY_FILENAMES.contains(&name), "{os:?}/{arch:?}");
            for file in [name.to_string(), format!("{name}.sig")] {
                let path = dir.join(&file);
                assert_eq!(path.parent(), Some(dir), "{os:?}/{arch:?}: {path:?}");
                assert_eq!(path.file_name().unwrap().to_str(), Some(file.as_str()));
                assert!(
                    !file.contains(['/', '\\', '\0']) && !file.contains(".."),
                    "{file:?}"
                );
            }
        }
    }
}

/// A source pin for the upgrade handler (VEZHA-74): it reads the signature sidecar from the
/// configured agent binary directory with `tokio::fs` (no blocking `std::fs` in the async
/// handler, no literal `/app/downloads`) and its messages carry no Rust debug formatting.
#[test]
fn the_upgrade_handler_reads_the_sidecar_asynchronously_from_the_configured_directory() {
    let source = crate::source_corpus::MAIN;
    let start = source.find("async fn upgrade_agent(").expect("the handler");
    let end = start
        + source[start..]
            .find("\n/// Pick the correct agent binary filename")
            .expect("the function that follows it");
    let body = &source[start..end];
    for forbidden in ["std::fs::", "/app/downloads\"", "{:?}", ":?}"] {
        assert!(
            !body.contains(forbidden),
            "upgrade_agent: {forbidden:?} found"
        );
    }
    assert!(body.contains("tokio::fs::read_to_string(&sig_path).await"));
    assert!(body.contains("state.agent_binary_dir.join("));
}
