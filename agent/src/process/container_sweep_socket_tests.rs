//! The live engine of the container sweep against a FAKE Docker engine on a unix socket (VEZHA-208 E-CONT).
//!
//! The fake serves the requests of one test from a table (request target -> status and body, or no answer
//! at all), records the request line of every connection, and runs inside the test's own runtime. What is
//! checked here is the HTTP side of `LiveEngine`: the exact requests (`stream=false&one-shot=true`), that an
//! error status is an error and not a set of stats, that a refused id opens no connection, and that a call
//! the engine never answers is given up at its limit. The scheduling (concurrency, budget, round robin) is
//! tested against the in-process fake in `container_sweep_tests.rs` on a paused clock; these tests do not
//! mix a paused clock with several calls in flight, because the clock may move while a socket is still
//! being served.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use super::container_sweep::{Engine, Listing, LiveEngine, Sweep};
use super::container_sweep_tests::{config, listed, one_shot};

/// What the fake engine does with a request target.
#[derive(Clone)]
enum Reply {
    Status(u16, String),
    Silence,
}

struct FakeEngineSocket {
    dir: tempfile::TempDir,
    requests: Arc<Mutex<Vec<String>>>,
}

impl FakeEngineSocket {
    fn start(routes: Vec<(String, Reply)>) -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let listener =
            UnixListener::bind(dir.path().join("docker.sock")).expect("bind the fake socket");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let routes: HashMap<String, Reply> = routes.into_iter().collect();
        tokio::spawn(accept(listener, routes, requests.clone()));
        Self { dir, requests }
    }

    fn engine(&self) -> LiveEngine {
        LiveEngine::at(&self.dir.path().join("docker.sock").display().to_string())
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

async fn accept(
    listener: UnixListener,
    routes: HashMap<String, Reply>,
    seen: Arc<Mutex<Vec<String>>>,
) {
    while let Ok((stream, _)) = listener.accept().await {
        tokio::spawn(serve(stream, routes.clone(), seen.clone()));
    }
}

async fn serve(
    mut stream: UnixStream,
    routes: HashMap<String, Reply>,
    seen: Arc<Mutex<Vec<String>>>,
) {
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let line = text.lines().next().unwrap_or_default().to_string();
    seen.lock().unwrap().push(line.clone());
    let target = line.split_whitespace().nth(1).unwrap_or_default();
    match routes
        .get(target)
        .cloned()
        .unwrap_or(Reply::Status(404, "{}".to_string()))
    {
        Reply::Silence => std::future::pending().await,
        Reply::Status(code, body) => {
            let reply = format!(
                "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    }
}

fn ok(body: serde_json::Value) -> Reply {
    Reply::Status(200, body.to_string())
}

fn stats_path(id: &str) -> String {
    format!("/containers/{id}/stats?stream=false&one-shot=true")
}

fn two_running_one_exited() -> serde_json::Value {
    serde_json::json!([
        listed("c00", "running"),
        listed("c01", "running"),
        listed("x01", "exited")
    ])
}

#[tokio::test]
async fn the_sweep_asks_the_engine_for_one_shot_stats_of_the_running_containers_only() {
    let fake = FakeEngineSocket::start(vec![
        (
            "/containers/json?all=true".to_string(),
            ok(two_running_one_exited()),
        ),
        (stats_path("c00"), ok(one_shot(1_000, 100_000, 64))),
        (stats_path("c01"), ok(one_shot(1_000, 100_000, 96))),
    ]);
    let mut sweep = Sweep::new(config(30_000, 6, 10_000));
    let published = sweep.cycle(&fake.engine()).await.expect("an engine");

    assert_eq!(published.infos.len(), 3);
    assert_eq!((published.report.fresh, published.report.failed), (2, 0));
    assert_eq!(published.infos[1].memory_mib, 96.0);
    let mut requests = fake.requests();
    requests.sort();
    assert_eq!(
        requests,
        [
            "GET /containers/c00/stats?stream=false&one-shot=true HTTP/1.1",
            "GET /containers/c01/stats?stream=false&one-shot=true HTTP/1.1",
            "GET /containers/json?all=true HTTP/1.1",
        ]
    );
}

/// The engine answers a container that went away with a 404 and `{"message": ...}`. The old code read that
/// body as stats (all zeros) and counted the container as measured.
#[tokio::test]
async fn an_error_status_is_a_failed_call_and_not_a_set_of_zero_stats() {
    let fake = FakeEngineSocket::start(vec![
        (
            "/containers/json?all=true".to_string(),
            ok(two_running_one_exited()),
        ),
        (stats_path("c00"), ok(one_shot(1_000, 100_000, 64))),
        (
            stats_path("c01"),
            Reply::Status(404, r#"{"message":"No such container: c01"}"#.to_string()),
        ),
    ]);
    let mut sweep = Sweep::new(config(30_000, 6, 10_000));
    let published = sweep.cycle(&fake.engine()).await.expect("an engine");

    assert_eq!(
        published.infos.len(),
        3,
        "the container that went away is still in the list"
    );
    assert_eq!((published.report.fresh, published.report.failed), (1, 1));
}

#[tokio::test]
async fn a_list_that_is_an_error_or_not_json_is_an_error() {
    let fake = FakeEngineSocket::start(vec![(
        "/containers/json?all=true".to_string(),
        Reply::Status(500, "boom".into()),
    )]);
    assert!(fake.engine().list().await.is_err());
    let fake = FakeEngineSocket::start(vec![(
        "/containers/json?all=true".to_string(),
        ok(serde_json::json!({"a": 1})),
    )]);
    assert!(
        fake.engine().list().await.is_err(),
        "an object is not a list"
    );
}

#[tokio::test]
async fn the_list_is_every_container_in_every_state() {
    let fake = FakeEngineSocket::start(vec![(
        "/containers/json?all=true".to_string(),
        ok(two_running_one_exited()),
    )]);
    match fake.engine().list().await {
        Ok(Listing::Containers(list)) => assert_eq!(list.len(), 3),
        _ => panic!("the engine is there"),
    }
}

#[tokio::test]
async fn an_id_that_is_not_a_container_id_opens_no_connection() {
    let fake = FakeEngineSocket::start(vec![]);
    for id in ["", "../x", "web/json?x=", "-rf", "a b"] {
        assert!(fake.engine().stats(id).await.is_err(), "{id:?}");
    }
    assert!(fake.requests().is_empty());
}

#[tokio::test]
async fn a_host_with_no_socket_has_no_engine() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let engine = LiveEngine::at(&dir.path().join("no-such.sock").display().to_string());
    assert!(matches!(engine.list().await, Ok(Listing::NoEngine)));
}

/// A call the engine never answers is given up at its limit (a lone call on a paused clock: nothing else
/// is waiting, so the clock goes straight to the limit).
#[tokio::test(start_paused = true)]
async fn a_call_the_engine_never_answers_ends_at_its_limit() {
    let fake = FakeEngineSocket::start(vec![(stats_path("c00"), Reply::Silence)]);
    let engine = fake.engine();
    let answer = tokio::time::timeout(Duration::from_secs(2), engine.stats("c00")).await;
    assert!(answer.is_err(), "no answer, so the limit ended it");
}
