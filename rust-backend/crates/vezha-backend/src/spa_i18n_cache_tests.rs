//! VEZHA-208 E-UX2 (F-5 of the E-UX1 QA): the translation files of the SPA (`assets/i18n/<language>.json`)
//! must never be served from a browser's cache without asking. They are not content-hashed, and they were
//! served `public, max-age=86400, must-revalidate`, so after an upgrade a browser that held the old file
//! drew the raw keys of every new page (`servers.ingestState.licenceRequired`, ...) for up to 24 hours.
//! The fix is `no-cache` plus a strong ETag and a 304: one cheap question per load, and the answer is
//! never stale. The other cache classes are unchanged (pinned here too, so the rule is not widened).
//!
//! Plain tier (in-memory app over a temporary web root). Planted failures: the old 24 h value for the i18n
//! class; no `ETag`; a 304 that ignores `If-None-Match`; a 304 for a changed file; the i18n rule widened to
//! every JSON file or narrowed to `en.json`.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};

use crate::characterization::assert_clean_environment;
use crate::http::middleware::{content_etag, if_none_match_matches, is_i18n_resource};
use crate::http_harness::{HttpResponse, TestApp};

struct Web {
    base: std::path::PathBuf,
    app: TestApp,
}

impl Web {
    async fn new() -> Web {
        assert_clean_environment();
        let base = std::env::temp_dir().join(format!("vezha-e-ux2-i18n-{}", uuid::Uuid::new_v4()));
        let root = base.join("web");
        let i18n = root.join("assets").join("i18n");
        std::fs::create_dir_all(&i18n).unwrap();
        std::fs::write(root.join("index.html"), "<html>shell</html>").unwrap();
        std::fs::write(i18n.join("en.json"), "{\"a\":\"one\"}").unwrap();
        std::fs::write(i18n.join("uk.json"), "{\"a\":\"odyn\"}").unwrap();
        std::fs::write(root.join("assets").join("data.json"), "{\"x\":1}").unwrap();
        std::fs::write(root.join("main-3BWOMYVS.js"), "console.log(1)").unwrap();
        std::fs::write(root.join("logo.svg"), "<svg/>").unwrap();
        let app = TestApp::builder().web_root(&root).build().await;
        Web { base, app }
    }

    async fn get(&self, path: &str, if_none_match: Option<&str>) -> HttpResponse {
        let mut request = Request::builder().method("GET").uri(path);
        if let Some(tag) = if_none_match {
            request = request.header(header::IF_NONE_MATCH, tag);
        }
        self.app.send(request.body(Body::empty()).unwrap()).await
    }

    fn rewrite(&self, name: &str, text: &str) {
        std::fs::write(
            self.base.join("web").join("assets").join("i18n").join(name),
            text,
        )
        .unwrap();
    }
}

impl Drop for Web {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

#[tokio::test]
async fn a_translation_file_is_revalidated_on_every_load_and_never_cached_for_a_day() {
    let web = Web::new().await;
    for name in ["en", "uk"] {
        let r = web.get(&format!("/assets/i18n/{name}.json"), None).await;
        assert_eq!(r.status, StatusCode::OK, "{name}");
        assert_eq!(
            r.header("cache-control"),
            Some("no-cache"),
            "{name}: a max-age here is the stale-keys-after-upgrade bug"
        );
        assert!(
            !r.header("cache-control").unwrap_or("").contains("max-age"),
            "{name}"
        );
        assert!(
            r.header("etag")
                .is_some_and(|t| t.starts_with('"') && t.ends_with('"')),
            "{name}: a strong validator makes the question cheap"
        );
        assert!(
            r.header("content-type")
                .is_some_and(|t| t.starts_with("application/json")),
            "{name}"
        );
    }
    // the two files have two validators
    let en = web.get("/assets/i18n/en.json", None).await;
    let uk = web.get("/assets/i18n/uk.json", None).await;
    assert_ne!(en.header("etag"), uk.header("etag"));
}

#[tokio::test]
async fn a_browser_that_holds_the_current_file_gets_a_304_and_one_that_holds_an_old_file_gets_the_new_one()
 {
    let web = Web::new().await;
    let first = web.get("/assets/i18n/en.json", None).await;
    let tag = first.header("etag").expect("an ETag").to_string();

    let again = web.get("/assets/i18n/en.json", Some(&tag)).await;
    assert_eq!(again.status, StatusCode::NOT_MODIFIED);
    assert!(again.body.is_empty(), "a 304 has no body");
    assert_eq!(again.header("etag"), Some(tag.as_str()));
    assert_eq!(again.header("cache-control"), Some("no-cache"));

    // an upgrade changes the file: the old validator no longer matches, the new answer is a full 200
    web.rewrite("en.json", "{\"a\":\"one\",\"b\":\"two\"}");
    let upgraded = web.get("/assets/i18n/en.json", Some(&tag)).await;
    assert_eq!(
        upgraded.status,
        StatusCode::OK,
        "a stale validator must not get a 304"
    );
    assert!(upgraded.text().contains("two"));
    assert_ne!(upgraded.header("etag"), Some(tag.as_str()));

    // a validator of ANOTHER file does not match this one
    let uk = web.get("/assets/i18n/uk.json", None).await;
    let other = uk.header("etag").unwrap().to_string();
    assert_eq!(
        web.get("/assets/i18n/en.json", Some(&other)).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn the_other_cache_classes_are_unchanged() {
    let web = Web::new().await;
    // a hashed bundle: immutable
    let hashed = web.get("/main-3BWOMYVS.js", None).await;
    assert_eq!(
        hashed.header("cache-control"),
        Some("public, max-age=31536000, immutable")
    );
    assert!(hashed.header("etag").is_none());
    // the shell: always revalidated
    let shell = web.get("/", None).await;
    assert_eq!(
        shell.header("cache-control"),
        Some("no-cache, must-revalidate")
    );
    // an image and a JSON file that is NOT a translation file: the daily class as before
    for path in ["/logo.svg", "/assets/data.json"] {
        let r = web.get(path, None).await;
        assert_eq!(
            r.header("cache-control"),
            Some("public, max-age=86400, must-revalidate"),
            "{path}"
        );
        assert!(r.header("etag").is_none(), "{path}");
    }
}

#[test]
fn which_files_are_translation_files() {
    use std::path::Path;
    assert!(is_i18n_resource(Path::new("/srv/web/assets/i18n/en.json")));
    assert!(is_i18n_resource(Path::new("assets/i18n/uk.JSON")));
    assert!(!is_i18n_resource(Path::new("assets/i18n/readme.txt")));
    assert!(!is_i18n_resource(Path::new("assets/other/en.json")));
    assert!(!is_i18n_resource(Path::new("i18n.json")));
}

#[test]
fn the_validator_comparison_follows_if_none_match() {
    use axum::http::{HeaderMap, HeaderValue};
    let tag = content_etag(b"abc");
    assert_eq!(tag.len(), 34, "a quoted 128-bit hex: {tag}");
    assert_ne!(tag, content_etag(b"abd"));
    let with = |value: &str| {
        let mut h = HeaderMap::new();
        h.insert(header::IF_NONE_MATCH, HeaderValue::from_str(value).unwrap());
        h
    };
    assert!(if_none_match_matches(&with(&tag), &tag));
    assert!(if_none_match_matches(&with(&format!("W/{tag}")), &tag));
    assert!(if_none_match_matches(
        &with(&format!("\"zzz\", {tag}")),
        &tag
    ));
    assert!(if_none_match_matches(&with("*"), &tag));
    assert!(!if_none_match_matches(&with("\"zzz\""), &tag));
    assert!(!if_none_match_matches(&HeaderMap::new(), &tag));
}

// ---- VEZHA-208 E-UX3: the mutants the E-UX2 QA left alive (M3, M4) ----

/// A 304 is a response like any other of the web root: the three headers every static answer carries
/// (clickjacking, sniffing, referrer) must be on it too, exactly as on the 200 of the same file (QA M3:
/// a 304 without `apply_security_headers` passed every test).
#[tokio::test]
async fn a_304_carries_the_same_security_headers_as_the_200_of_the_same_file() {
    let web = Web::new().await;
    let full = web.get("/assets/i18n/en.json", None).await;
    let tag = full.header("etag").expect("an ETag").to_string();
    let not_modified = web.get("/assets/i18n/en.json", Some(&tag)).await;
    assert_eq!(not_modified.status, StatusCode::NOT_MODIFIED);
    for name in [
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
    ] {
        assert!(full.header(name).is_some(), "the 200 has {name}");
        assert_eq!(
            not_modified.header(name),
            full.header(name),
            "the 304 must carry {name} like the 200"
        );
    }
    // a JSON answer has no HTML policy, on either
    assert!(full.header("content-security-policy").is_none());
    assert!(not_modified.header("content-security-policy").is_none());
}

/// A client may send `If-None-Match` as several header lines (RFC 9110 section 5.3 lets a list be split over
/// lines): every line counts, not only the first (QA M4: reading one line passed every test, because the
/// unit test builds ONE header).
#[tokio::test]
async fn if_none_match_sent_over_several_header_lines_is_read_in_full() {
    let web = Web::new().await;
    let tag = web
        .get("/assets/i18n/en.json", None)
        .await
        .header("etag")
        .expect("an ETag")
        .to_string();
    let get_lines = |lines: Vec<String>| {
        let web = &web;
        async move {
            let mut request = Request::builder().method("GET").uri("/assets/i18n/en.json");
            for line in lines {
                request = request.header(header::IF_NONE_MATCH, line);
            }
            web.app.send(request.body(Body::empty()).unwrap()).await
        }
    };
    // the matching tag only in the second line, only in the third, and in the first
    for lines in [
        vec!["\"other\"".to_string(), tag.clone()],
        vec!["\"a\"".to_string(), "\"b\"".to_string(), format!("W/{tag}")],
        vec![tag.clone(), "\"other\"".to_string()],
    ] {
        let r = get_lines(lines.clone()).await;
        assert_eq!(r.status, StatusCode::NOT_MODIFIED, "{lines:?}");
    }
    // no line matches: a full answer
    let r = get_lines(vec!["\"a\"".to_string(), "\"b\"".to_string()]).await;
    assert_eq!(r.status, StatusCode::OK);

    // and the comparison itself, on a header map that holds two lines
    use axum::http::{HeaderMap, HeaderValue};
    let mut map = HeaderMap::new();
    map.append(header::IF_NONE_MATCH, HeaderValue::from_static("\"zzz\""));
    map.append(header::IF_NONE_MATCH, HeaderValue::from_str(&tag).unwrap());
    assert!(if_none_match_matches(&map, &tag));
}

/// VEZHA-208 E-UX3 (Q1): the SPA now asks for `assets/i18n/<lang>.json?v=<version>`. The version is only a
/// cache key of the browser: the server must answer that url exactly as it answers the plain one (same
/// bytes, same validator, same 304), whatever the value, so an old SPA's plain url keeps working too.
#[tokio::test]
async fn a_versioned_translation_url_is_the_same_file_with_the_same_validator() {
    let web = Web::new().await;
    let plain = web.get("/assets/i18n/en.json", None).await;
    let tag = plain.header("etag").expect("an ETag").to_string();
    for query in ["?v=0123456789ab", "?v=dev", "?v="] {
        let versioned = web.get(&format!("/assets/i18n/en.json{query}"), None).await;
        assert_eq!(versioned.status, StatusCode::OK, "{query}");
        assert_eq!(versioned.body, plain.body, "{query}");
        assert_eq!(versioned.header("etag"), Some(tag.as_str()), "{query}");
        assert_eq!(
            versioned.header("cache-control"),
            Some("no-cache"),
            "{query}"
        );
        let again = web
            .get(&format!("/assets/i18n/en.json{query}"), Some(&tag))
            .await;
        assert_eq!(again.status, StatusCode::NOT_MODIFIED, "{query}");
    }
}
