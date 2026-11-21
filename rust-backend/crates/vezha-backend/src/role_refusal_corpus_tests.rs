//! VEZHA-226 (QA): the answers of every cluster and server role gate, as the real router gives
//! them, for the callers that are refused and the ones that are not. Logging a refusal must not
//! change ANY byte of an answer (status, ALL headers, body), so the corpus is replayable against
//! another build: with `VEZHA_QA_DUMP=<file>` the test writes the normalised raw responses
//! (ids in the order they first appear, the `date` header dropped) and two builds are compared
//! with `diff`. The module uses only what the tree already had before VEZHA-226, so the same
//! file compiles on the base commit.
//!
//! Without the variable the test still pins what a refusal looks like: a 403 carries the stable
//! `{"code": ...}` body.

use std::fmt::Write as _;

use crate::characterization::{
    Built, Env, TestDirs, Who, assert_clean_environment, build_database_app, call,
};
use crate::http_characterization_clusters_tests::SUITE;
use crate::http_harness::HttpResponse;

/// A fixed id that no fixture row has: an unknown cluster, server, watch or report.
pub(crate) const UNKNOWN: &str = "00000000-0000-4000-8000-0000000000aa";

/// The callers of the corpus, least privileged first. `None` is no token at all.
pub(crate) const CALLERS: [Option<Who>; 7] = [
    None,
    Some(Who::Outsider),
    Some(Who::Viewer),
    Some(Who::Manager),
    Some(Who::ClusterAdmin),
    Some(Who::Owner),
    Some(Who::Admin),
];

const S: &str = "/api/clusters/{cluster_id}/servers/{server_id}";

/// `(method, path template, body)`: the routes behind a cluster or server role gate that the
/// database path can reach over plain HTTP. Destructive routes come LAST so that the earlier
/// ones keep their server (the order is the same on every build, so the state is too).
pub(crate) fn corpus() -> Vec<(&'static str, String, Option<&'static str>)> {
    let mut routes: Vec<(&'static str, String, Option<&'static str>)> = Vec::new();
    let mut add = |method: &'static str, path: String, body: Option<&'static str>| {
        routes.push((method, path, body));
    };
    // the six server gates
    add("POST", format!("{S}/services/nginx/restart"), None);
    add("POST", format!("{S}/docker/containers/c1/restart"), None);
    add("GET", format!("{S}/docker/containers/c1/logs"), None);
    add("POST", format!("{S}/docker/images/prune"), None);
    add("POST", format!("{S}/web-stats/forensic-report"), Some("{}"));
    add(
        "GET",
        format!("{S}/web-stats/forensic-report/{UNKNOWN}"),
        None,
    );
    add(
        "GET",
        format!("{S}/web-stats/forensic-report/{UNKNOWN}/chunk"),
        None,
    );
    add("GET", format!("{S}/integrity/watches"), None);
    add("POST", format!("{S}/integrity/watches"), Some("{}"));
    add("GET", format!("{S}/integrity/watches/{UNKNOWN}"), None);
    add(
        "PUT",
        format!("{S}/integrity/watches/{UNKNOWN}"),
        Some("{}"),
    );
    add(
        "POST",
        format!("{S}/integrity/watches/{UNKNOWN}/reset-baseline"),
        None,
    );
    add(
        "GET",
        format!("{S}/integrity/watches/{UNKNOWN}/snapshots"),
        None,
    );
    add(
        "POST",
        format!("{S}/integrity/watches/{UNKNOWN}/snapshots/run-now"),
        None,
    );
    add(
        "POST",
        format!("{S}/integrity/watches/{UNKNOWN}/diff"),
        Some("{}"),
    );
    add(
        "GET",
        format!("{S}/integrity/watches/{UNKNOWN}/diff/{UNKNOWN}"),
        None,
    );
    add(
        "GET",
        format!("{S}/integrity/watches/{UNKNOWN}/diff/{UNKNOWN}/chunk"),
        None,
    );
    add("GET", format!("{S}/terminal"), None);
    add("GET", format!("{S}/vnc"), None);
    add("GET", format!("{S}/docker/containers/c1/exec"), None);
    // cluster-level gates
    add("GET", "/api/clusters/{cluster_id}/audit".into(), None);
    add("GET", "/api/clusters/{cluster_id}/invitations".into(), None);
    add(
        "PUT",
        "/api/clusters/{cluster_id}/invitations/{invitation_id}".into(),
        Some(r#"{"role":"Viewer"}"#),
    );
    add(
        "POST",
        "/api/clusters/{cluster_id}/members".into(),
        Some(r#"{"email":"nobody@vezha.test","role":"Viewer"}"#),
    );
    add(
        "POST",
        "/api/clusters/{cluster_id}/servers/generate-otp".into(),
        None,
    );
    add("POST", format!("{S}/reconnect-otp"), None);
    add(
        "POST",
        "/api/clusters/{cluster_id}/incidents/{incident_id}/acknowledge".into(),
        None,
    );
    add(
        "POST",
        "/api/clusters/{cluster_id}/incidents/{cluster_incident_id}/acknowledge".into(),
        None,
    );
    add("POST", format!("{S}/upgrade"), None);
    add(
        "POST",
        format!("{S}/pause"),
        Some(r#"{"platformPaused":true}"#),
    );
    add(
        "POST",
        format!("{S}/license-assignments"),
        Some(r#"{"licenseId":"{foreign_license_id}"}"#),
    );
    add(
        "POST",
        format!("{S}/license-assignments"),
        Some(r#"{"licenseId":"{license_id}"}"#),
    );
    // the same gates on a cluster and a server that do not exist
    for tail in [
        "/audit",
        "/invitations",
        "/members",
        "/servers/generate-otp",
        "/servers/{server_id}/reconnect-otp",
        "/servers/{server_id}/integrity/watches",
        "/servers/{server_id}/docker/containers/c1/logs",
    ] {
        add("GET", format!("/api/clusters/{UNKNOWN}{tail}"), None);
        add("POST", format!("/api/clusters/{UNKNOWN}{tail}"), None);
    }
    for tail in [
        "/integrity/watches",
        "/docker/containers/c1/logs",
        "/reconnect-otp",
        "/license-assignments",
    ] {
        add(
            "GET",
            format!("/api/clusters/{{cluster_id}}/servers/{UNKNOWN}{tail}"),
            None,
        );
        add(
            "POST",
            format!("/api/clusters/{{cluster_id}}/servers/{UNKNOWN}{tail}"),
            None,
        );
    }
    // destructive, last
    add(
        "PUT",
        "/api/clusters/{cluster_id}/members/{user_id}".into(),
        Some(r#"{"role":"Viewer"}"#),
    );
    add(
        "PUT",
        "/api/clusters/{cluster_id}/members/{owner_user_id}".into(),
        Some(r#"{"role":"Viewer"}"#),
    );
    add(
        "DELETE",
        "/api/clusters/{cluster_id}/members/{owner_user_id}".into(),
        None,
    );
    add(
        "DELETE",
        "/api/clusters/{cluster_id}/members/{blocked_user_id}".into(),
        None,
    );
    add(
        "DELETE",
        "/api/clusters/{cluster_id}/invitations/{invitation_id}".into(),
        None,
    );
    add(
        "PUT",
        "/api/clusters/{cluster_id}".into(),
        Some(r#"{"name":"renamed"}"#),
    );
    add("PUT", S.to_string(), Some(r#"{"name":"renamed"}"#));
    add("DELETE", "/api/clusters/{empty_cluster_id}".into(), None);
    add("DELETE", S.to_string(), None);
    add("DELETE", "/api/clusters/{cluster_id}".into(), None);
    routes
}

/// One answer of the corpus.
pub(crate) struct Answer {
    pub(crate) who: Option<Who>,
    pub(crate) method: &'static str,
    pub(crate) path: String,
    pub(crate) response: HttpResponse,
}

/// Replays the corpus: every route for every caller, in a fixed order.
pub(crate) async fn run_corpus(built: &Built) -> Vec<Answer> {
    run_corpus_observed(built, &mut |_| {}).await
}

/// [`run_corpus`], calling `after` with each answer as soon as it is in (so a test can look at
/// what the request left behind before the next one is sent).
pub(crate) async fn run_corpus_observed(
    built: &Built,
    after: &mut dyn FnMut(&Answer),
) -> Vec<Answer> {
    let mut answers = Vec::new();
    for (method, path, body) in corpus() {
        for who in CALLERS {
            let response = call(built, who, method, &path, body).await;
            let answer = Answer {
                who,
                method,
                path: path.clone(),
                response,
            };
            after(&answer);
            answers.push(answer);
        }
    }
    answers
}

/// Every UUID of `text` becomes `<id1>`, `<id2>`, ... in the order of first appearance, so two
/// runs with different random ids render alike.
fn normalise_ids(text: &str, seen: &mut Vec<String>) -> String {
    let bytes = text.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    let shape = [8, 4, 4, 4, 12];
    while i < bytes.len() {
        let mut j = i;
        let mut ok = true;
        for (n, len) in shape.iter().enumerate() {
            if n > 0 {
                if bytes.get(j) != Some(&b'-') {
                    ok = false;
                    break;
                }
                j += 1;
            }
            let hex = bytes[j.min(bytes.len())..]
                .iter()
                .take(*len)
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
            if hex != *len {
                ok = false;
                break;
            }
            j += len;
        }
        if ok {
            let id = text[i..j].to_ascii_lowercase();
            let index = seen.iter().position(|s| *s == id).unwrap_or_else(|| {
                seen.push(id);
                seen.len() - 1
            });
            let _ = write!(out, "<id{}>", index + 1);
            i = j;
        } else {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// The answer as text: status, every header (sorted, `date` dropped), the body bytes.
fn render(answer: &Answer, seen: &mut Vec<String>) -> String {
    let mut headers: Vec<String> = answer
        .response
        .headers
        .iter()
        .filter(|(name, _)| name.as_str() != "date")
        .map(|(name, value)| format!("{}: {}", name, String::from_utf8_lossy(value.as_bytes())))
        .collect();
    headers.sort();
    let text = format!(
        "{} {} as {:?}\n{}\n{}\n{}\n----\n",
        answer.method,
        answer.path,
        answer.who,
        answer.response.status.as_u16(),
        headers.join("\n"),
        answer.response.text()
    );
    normalise_ids(&text, seen)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_answers_of_every_role_gate_are_the_same_bytes_on_every_build() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let answers = run_corpus(&built).await;
    assert!(answers.len() >= 400, "{} answers", answers.len());
    let mut seen = Vec::new();
    let mut dump = String::new();
    for answer in &answers {
        let status = answer.response.status.as_u16();
        if status == 403 {
            let body = answer.response.json();
            assert!(
                body.get("code").is_some(),
                "a 403 without a stable code: {body}"
            );
        }
        dump.push_str(&render(answer, &mut seen));
    }
    if let Ok(path) = std::env::var("VEZHA_QA_DUMP") {
        std::fs::write(&path, dump).expect("write the dump");
    }
}
