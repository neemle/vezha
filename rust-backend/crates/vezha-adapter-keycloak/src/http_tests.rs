//! The pure parts of the HTTP side: the redirect rule (SSRF), the percent-encoding of a user id into one path segment, and which ids
//! are refused. (The bounded body read and the live redirect behaviour are tested over real sockets in `tests/attacks.rs`.)

use reqwest::Url;

use crate::http::{encode_segment, redirect_allowed, user_path};

fn url(text: &str) -> Url {
    Url::parse(text).unwrap()
}

fn allowed(from: &str, to: &str) -> bool {
    redirect_allowed(&url(from), &url(to))
}

#[test]
fn a_redirect_within_one_origin_is_followed() {
    assert!(allowed("http://kc:8080/a", "http://kc:8080/b"));
    assert!(allowed("https://kc/a", "https://kc/b?x=1"));
    assert!(
        allowed("https://kc:443/a", "https://kc/b"),
        "443 is the default port of https"
    );
    assert!(allowed("http://kc:80/a", "http://kc/b"));
    assert!(
        allowed("http://KC/a", "http://kc/b"),
        "host names compare without case"
    );
}

#[test]
fn the_upgrade_of_the_same_host_from_http_to_https_is_followed_whatever_the_ports() {
    assert!(allowed("http://kc/a", "https://kc/a"));
    assert!(allowed("http://kc:8080/a", "https://kc/a"));
    assert!(allowed("http://kc:8080/a", "https://kc:8443/a"));
}

#[test]
fn a_redirect_to_another_host_is_never_followed() {
    assert!(!allowed("http://kc:8080/a", "http://evil.test:8080/a"));
    assert!(!allowed("http://kc/a", "http://kc.evil.test/a"));
    assert!(!allowed("http://kc/a", "http://sub.kc/a"));
    assert!(!allowed("https://kc/a", "https://evil.test/a"));
    // an address is another host than its name, and `localhost` another than `127.0.0.1`
    assert!(!allowed("http://kc/a", "http://127.0.0.1/a"));
    assert!(!allowed(
        "http://localhost:8080/a",
        "http://127.0.0.1:8080/a"
    ));
    assert!(!allowed("http://127.0.0.1/a", "http://[::1]/a"));
    // the cloud metadata address, the textbook SSRF target
    assert!(!allowed(
        "http://kc/a",
        "http://169.254.169.254/latest/meta-data/"
    ));
    // a look-alike: user info that spells the trusted host in front of the real one
    assert!(!allowed("http://kc/a", "http://kc@evil.test/a"));
    assert!(
        !allowed("http://kc/a", "http://kc:pw@kc/a"),
        "credentials in a redirect target are refused"
    );
}

#[test]
fn a_redirect_to_another_port_of_the_same_host_is_not_followed() {
    assert!(!allowed("http://kc:8080/a", "http://kc:9000/a"));
    assert!(!allowed("https://kc/a", "https://kc:8443/a"));
    assert!(!allowed("http://kc/a", "http://kc:8080/a"));
    assert!(!allowed("https://kc:8443/a", "https://kc:8444/a"));
}

#[test]
fn a_downgrade_to_http_or_another_scheme_is_not_followed() {
    assert!(!allowed("https://kc/a", "http://kc/a"));
    assert!(!allowed("https://kc:8443/a", "http://kc:8443/a"));
    assert!(!allowed("http://kc/a", "ftp://kc/a"));
    assert!(!allowed("http://kc/a", "file:///etc/passwd"));
    assert!(!allowed("http://kc/a", "gopher://kc/a"));
    assert!(!allowed("https://kc/a", "data:text/plain,x"));
}

#[test]
fn a_target_without_a_host_is_not_followed() {
    assert!(!allowed("http://kc/a", "file:///x"));
    assert!(!allowed("http://kc/a", "mailto:a@b.test"));
}

#[test]
fn a_segment_keeps_the_unreserved_characters_and_encodes_the_rest() {
    assert_eq!(encode_segment("abcXYZ019-._~"), "abcXYZ019-._~");
    assert_eq!(
        encode_segment("0b7c5f4e-1d2a-4c3b-9e8f-112233445566"),
        "0b7c5f4e-1d2a-4c3b-9e8f-112233445566",
        "a Keycloak id (a UUID) goes through unchanged"
    );
    assert_eq!(encode_segment("a/b"), "a%2Fb");
    assert_eq!(encode_segment("a?b=c"), "a%3Fb%3Dc");
    assert_eq!(encode_segment("a#b"), "a%23b");
    assert_eq!(encode_segment("a\\b"), "a%5Cb");
    assert_eq!(
        encode_segment("a%2Fb"),
        "a%252Fb",
        "an already encoded id is encoded again, not decoded"
    );
    assert_eq!(encode_segment("a b"), "a%20b");
    assert_eq!(encode_segment("a\r\nb"), "a%0D%0Ab");
    assert_eq!(encode_segment("a\0b"), "a%00b");
    assert_eq!(encode_segment("é"), "%C3%A9");
    assert_eq!(encode_segment("a;b,c@d:e"), "a%3Bb%2Cc%40d%3Ae");
    assert_eq!(encode_segment(""), "");
}

#[test]
fn an_id_is_one_segment_after_users() {
    assert_eq!(user_path("abc", "").as_deref(), Some("/users/abc"));
    assert_eq!(
        user_path("abc", "/reset-password").as_deref(),
        Some("/users/abc/reset-password")
    );
    assert_eq!(
        user_path("abc", "/role-mappings/realm").as_deref(),
        Some("/users/abc/role-mappings/realm")
    );
    assert_eq!(
        user_path("../../x", "").as_deref(),
        Some("/users/..%2F..%2Fx"),
        "a traversal is one harmless segment"
    );
    assert_eq!(user_path("a..", "").as_deref(), Some("/users/a.."));
    assert_eq!(user_path("..a", "").as_deref(), Some("/users/..a"));
    assert_eq!(user_path("...", "").as_deref(), Some("/users/..."));
}

#[test]
fn the_ids_that_would_walk_the_path_are_refused() {
    assert_eq!(user_path("", ""), None, "/users/ is the user LIST");
    assert_eq!(user_path(".", ""), None);
    assert_eq!(user_path("..", ""), None);
    assert_eq!(user_path("", "/reset-password"), None);
}

#[test]
fn the_url_parser_does_resolve_the_dot_segments_that_the_refusal_is_for() {
    // the reason `.` and `..` cannot be encoded away: `%2e` is a dot to the URL parser
    let base = url("http://kc/admin/realms/vezha");
    assert_eq!(base.join("users/..").unwrap().path(), "/admin/realms/");
    let encoded = Url::parse("http://kc/admin/realms/vezha/users/%2e%2e").unwrap();
    assert_eq!(encoded.path(), "/admin/realms/vezha/");
    // and the encoded forms of everything else stay put
    let safe = Url::parse(&format!(
        "http://kc/admin{}",
        user_path("..%2F", "").unwrap()
    ))
    .unwrap();
    assert_eq!(safe.path(), "/admin/users/..%252F");
}
