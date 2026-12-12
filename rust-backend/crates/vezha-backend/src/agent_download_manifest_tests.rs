//! VEZHA-208 E-UX1 (e2e finding 8): `GET /api/downloads/manifest.json` lists exactly the agent
//! binaries the download route can serve right now, so the Install Agent page never offers a file
//! that answers 404. Plain tier: no database.

use super::*;
use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use uuid::Uuid;

fn scratch_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vezha-eux1-{label}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn an_empty_directory_lists_nothing() {
    let dir = scratch_dir("empty");
    assert!(present_agent_downloads(&dir).await.is_empty());
    // a directory that does not exist at all is the same answer (an image without binaries)
    assert!(
        present_agent_downloads(&dir.join("nowhere"))
            .await
            .is_empty()
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn only_the_files_that_exist_are_listed_with_the_size_the_download_would_send() {
    let dir = scratch_dir("some");
    let linux = AGENT_BINARY_FILENAMES[0];
    let macos = AGENT_BINARY_FILENAMES[1];
    let windows = AGENT_BINARY_FILENAMES[3];
    std::fs::write(dir.join(linux), b"raw binary").unwrap(); // 10 bytes
    // the .sfx wins for the same name, exactly as the download route prefers it
    std::fs::write(dir.join(format!("{linux}.sfx")), b"self extracting").unwrap(); // 15 bytes
    std::fs::write(dir.join(windows), b"").unwrap(); // an empty file is a file
    // a directory standing where a binary should be is not a download
    std::fs::create_dir(dir.join(macos)).unwrap();
    // strays that are not on the whitelist are never listed
    std::fs::write(dir.join("evil.exe"), b"x").unwrap();
    std::fs::write(dir.join("manifest.json"), b"{}").unwrap();

    let present = present_agent_downloads(&dir).await;
    assert_eq!(present, vec![(linux, 15), (windows, 0)]);
    // every listed name really downloads, and a name that is not listed does not
    for (name, size) in &present {
        let response = agent_download_response(&dir, name).await;
        assert_eq!(response.status(), StatusCode::OK, "{name}");
        assert_eq!(
            response.headers().get(header::CONTENT_LENGTH).unwrap(),
            &size.to_string(),
            "{name}"
        );
    }
    for name in AGENT_BINARY_FILENAMES {
        if present.iter().all(|(listed, _)| listed != name) {
            let response = agent_download_response(&dir, name).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{name}");
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn the_route_answers_the_manifest_as_json_without_a_login_and_without_a_download_slot() {
    let dir = scratch_dir("route");
    let name = AGENT_BINARY_FILENAMES[2];
    std::fs::write(dir.join(name), b"0123456789").unwrap();
    // the download limits are as tight as they go: the manifest is not a download
    let app = TestApp::builder()
        .config_value("AGENT_DOWNLOAD_RATE_PER_MIN", "1")
        .config_value("AGENT_DOWNLOAD_MAX_CONCURRENT", "1")
        .agent_binary_dir(&dir)
        .build()
        .await;
    let ip = next_client_ip();
    for _ in 0..5 {
        let response = app
            .fetch(TestRequest::new("GET", "/api/downloads/manifest.json").client_ip(&ip))
            .await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text());
        assert_eq!(response.header("content-type"), Some("application/json"));
        assert_eq!(response.header("cache-control"), Some("no-store"));
        assert_eq!(
            response.json(),
            serde_json::json!({ "artifacts": [{ "filename": name, "size": 10 }] })
        );
    }
    // the one download slot of the address is still free after five manifests
    let download = app
        .fetch(TestRequest::new("GET", &format!("/api/downloads/{name}")).client_ip(&ip))
        .await;
    assert_eq!(download.status, StatusCode::OK);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn the_manifest_follows_the_directory_and_is_empty_when_there_is_no_binary() {
    let dir = scratch_dir("follow");
    let app = TestApp::builder().agent_binary_dir(&dir).build().await;
    async fn manifest(app: &TestApp) -> crate::http_harness::HttpResponse {
        app.fetch(
            TestRequest::new("GET", "/api/downloads/manifest.json").client_ip(&next_client_ip()),
        )
        .await
    }
    assert_eq!(
        manifest(&app).await.json(),
        serde_json::json!({ "artifacts": [] })
    );
    let name = AGENT_BINARY_FILENAMES[0];
    std::fs::write(dir.join(name), b"abc").unwrap();
    assert_eq!(
        manifest(&app).await.json(),
        serde_json::json!({ "artifacts": [{ "filename": name, "size": 3 }] })
    );
    std::fs::remove_file(dir.join(name)).unwrap();
    assert_eq!(
        manifest(&app).await.json(),
        serde_json::json!({ "artifacts": [] })
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
