//! VEZHA-208 E-UX1 QA: the PUBLIC `GET /api/downloads/manifest.json` under attack (a symlink, a huge
//! sparse file, odd spellings of the name, a flood from one address). Plain tier, no database.

use super::*;
use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use futures_util::future::join_all;
use uuid::Uuid;

fn scratch_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vezha-eux1-qa-{label}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
#[tokio::test]
async fn symlinks_in_the_directory_are_judged_by_their_target_like_the_download_route() {
    use std::os::unix::fs::symlink;
    let dir = scratch_dir("symlinks");
    let outside = scratch_dir("outside");
    std::fs::write(outside.join("secret.bin"), vec![7u8; 4096]).unwrap();
    let linux = AGENT_BINARY_FILENAMES[0];
    let macos_x86 = AGENT_BINARY_FILENAMES[1];
    let macos_arm = AGENT_BINARY_FILENAMES[2];
    // a link to a directory: not a regular file, not listed
    symlink(&outside, dir.join(macos_x86)).unwrap();
    // a link to nothing, and a link that loops on itself: opening fails, not listed, no hang
    symlink(dir.join("nowhere"), dir.join(macos_arm)).unwrap();
    symlink(
        dir.join(format!("{linux}.sfx")),
        dir.join(format!("{linux}.sfx")),
    )
    .ok();
    symlink(dir.join(linux), dir.join(linux)).ok();
    let present = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        present_agent_downloads(&dir),
    )
    .await
    .expect("a self-referencing link must not hang the manifest");
    assert!(present.is_empty(), "{present:?}");
    // a link to a regular file OUTSIDE the directory is followed, exactly as the download route
    // follows it (the directory is the operator's: a link in it is the operator's decision); the
    // manifest says the size of what the download would send and nothing about where it lives
    std::fs::remove_file(dir.join(macos_arm)).unwrap();
    symlink(outside.join("secret.bin"), dir.join(macos_arm)).unwrap();
    let present = present_agent_downloads(&dir).await;
    assert_eq!(present, vec![(macos_arm, 4096)]);
    let download = agent_download_response(&dir, macos_arm).await;
    assert_eq!(
        download.status(),
        StatusCode::OK,
        "the route and the manifest agree on a link"
    );
    let json = agent_download_manifest(&dir).await;
    let bytes = axum::body::to_bytes(json.into_body(), 1 << 20)
        .await
        .unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(
        !text.contains("secret") && !text.contains(outside.to_str().unwrap()),
        "no path leaks: {text}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::remove_dir_all(&outside).unwrap();
}

#[tokio::test]
async fn a_huge_sparse_file_is_listed_by_its_size_without_being_read() {
    let dir = scratch_dir("huge");
    let name = AGENT_BINARY_FILENAMES[3];
    let file = std::fs::File::create(dir.join(name)).unwrap();
    // 6 GiB, sparse: the manifest reads the length only
    file.set_len(6 * 1024 * 1024 * 1024).unwrap();
    let started = std::time::Instant::now();
    let present = present_agent_downloads(&dir).await;
    assert_eq!(present, vec![(name, 6 * 1024 * 1024 * 1024)]);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "the length is read, not the file: {:?}",
        started.elapsed()
    );
    // the number stays inside what a browser reads exactly (2^53)
    assert!(present[0].1 < (1u64 << 53));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn odd_spellings_of_the_manifest_name_answer_the_manifest_or_nothing_never_a_file() {
    let dir = scratch_dir("spell");
    let name = AGENT_BINARY_FILENAMES[0];
    std::fs::write(dir.join(name), b"0123").unwrap();
    // a file that would be the manifest if the route served files by name
    std::fs::write(dir.join("manifest.json"), b"{\"artifacts\":[\"planted\"]}").unwrap();
    let app = TestApp::builder().agent_binary_dir(&dir).build().await;
    let ip = next_client_ip();
    for (path, method, expect) in [
        ("/api/downloads/manifest.json", "GET", 200),
        ("/api/downloads/manifest.json?x=1", "GET", 200),
        ("/api/downloads/manifest%2Ejson", "GET", 200),
        ("/api/downloads/Manifest.json", "GET", 404),
        ("/api/downloads/manifest.json/", "GET", 404),
        ("/api/downloads/../manifest.json", "GET", 404),
        ("/api/downloads/%2e%2e%2fmanifest.json", "GET", 404),
        ("/api/downloads/manifest.json%00", "GET", 404),
        ("/api/downloads/manifest.json.sfx", "GET", 404),
    ] {
        let response = app
            .fetch(TestRequest::new(method, path).client_ip(&ip))
            .await;
        println!(
            "QA-EUX1 {method} {path} -> {} ct={:?} cc={:?} nosniff={:?}",
            response.status.as_u16(),
            response.header("content-type"),
            response.header("cache-control"),
            response.header("x-content-type-options"),
        );
        assert_eq!(response.status.as_u16(), expect, "{method} {path}");
        if expect == 200 {
            assert_eq!(
                response.json(),
                serde_json::json!({ "artifacts": [{ "filename": name, "size": 4 }] }),
                "{path}: the planted manifest.json file is never served"
            );
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn a_flood_of_manifest_requests_from_one_address_is_answered_and_costs_the_download_limits_nothing()
 {
    let dir = scratch_dir("flood");
    for name in AGENT_BINARY_FILENAMES {
        std::fs::write(dir.join(name), b"x").unwrap();
    }
    let app = TestApp::builder()
        .config_value("AGENT_DOWNLOAD_RATE_PER_MIN", "1")
        .agent_binary_dir(&dir)
        .build()
        .await;
    let ip = next_client_ip();
    let started = std::time::Instant::now();
    let mut statuses = std::collections::BTreeMap::<u16, usize>::new();
    for _ in 0..8 {
        let batch = join_all((0..250).map(|_| {
            app.fetch(TestRequest::new("GET", "/api/downloads/manifest.json").client_ip(&ip))
        }))
        .await;
        for response in batch {
            *statuses.entry(response.status.as_u16()).or_default() += 1;
        }
    }
    println!(
        "QA-EUX1 flood: 2000 manifest requests from one address in {:?}: {statuses:?}",
        started.elapsed()
    );
    // no limiter answers: the route is not charged (a designed choice, reported by QA as a note)
    assert_eq!(statuses.get(&200), Some(&2000), "{statuses:?}");
    // the download slot of that address was not spent by the flood
    let download = app
        .fetch(
            TestRequest::new(
                "GET",
                &format!("/api/downloads/{}", AGENT_BINARY_FILENAMES[0]),
            )
            .client_ip(&ip),
        )
        .await;
    assert_eq!(download.status, StatusCode::OK);
    std::fs::remove_dir_all(&dir).unwrap();
}
