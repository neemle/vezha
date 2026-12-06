//! The agent's Docker calls against a FAKE Docker socket (VEZHA-196).
//!
//! `docker_action_at` and `docker_logs_at` are `docker_action` and `docker_logs` on a socket of
//! the caller's choosing. Each test serves its own Unix socket in a temporary directory from a
//! thread that records the request line of every connection and answers 204 / 200, so the tests
//! see exactly what would have reached dockerd: a refused id must leave NO request behind (the
//! call never opens a connection), a good one exactly the documented request. The rule itself
//! (and the table of cases) is in `docker_input.rs`.

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};

use super::docker::{docker_action_at, docker_logs_at};
use super::docker_input::{CASES, MAX_LOG_TAIL};

struct FakeDocker {
    dir: tempfile::TempDir,
    requests: Arc<Mutex<Vec<String>>>,
}

impl FakeDocker {
    fn start() -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let listener = UnixListener::bind(dir.path().join("docker.sock"))
            .expect("bind the fake docker socket");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let record = requests.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let record = record.clone();
                std::thread::spawn(move || {
                    let mut head = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    let text = String::from_utf8_lossy(&head).into_owned();
                    let line = text.lines().next().unwrap_or_default().to_string();
                    let reply: &[u8] = if line.starts_with("POST ") {
                        b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    };
                    record.lock().unwrap_or_else(|e| e.into_inner()).push(line);
                    let _ = stream.write_all(reply);
                });
            }
        });
        Self { dir, requests }
    }

    fn socket(&self) -> String {
        self.dir.path().join("docker.sock").display().to_string()
    }

    /// Every request line the fake has seen so far.
    fn requests(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

#[tokio::test]
async fn a_good_id_reaches_the_docker_socket_as_exactly_the_documented_request() {
    let docker = FakeDocker::start();
    let socket = docker.socket();
    for (what, id, _) in CASES.iter().filter(|c| c.2) {
        for action in ["start", "stop", "restart"] {
            let before = docker.requests().len();
            docker_action_at(&socket, id, action)
                .await
                .unwrap_or_else(|e| panic!("{what}: {action}: {e}"));
            assert_eq!(
                docker.requests()[before..],
                [format!("POST /containers/{id}/{action} HTTP/1.1")],
                "{what}"
            );
        }
        let before = docker.requests().len();
        let logs = docker_logs_at(&socket, id, 1000)
            .await
            .unwrap_or_else(|e| panic!("{what}: logs: {e}"));
        assert_eq!(logs, "ok", "{what}");
        // E-CONT-5 (701.1): the command asks for `Config.Tty` first (one inspect), then reads the log as before
        assert_eq!(
            docker.requests()[before..],
            [
                format!("GET /containers/{id}/json HTTP/1.1"),
                format!("GET /containers/{id}/logs?stdout=true&stderr=true&tail=1000 HTTP/1.1")
            ],
            "{what}"
        );
    }
    // the longest id there is
    let longest = "a".repeat(128);
    docker_action_at(&socket, &longest, "stop").await.unwrap();
}

#[tokio::test]
async fn a_bad_id_is_refused_without_touching_the_docker_socket() {
    let docker = FakeDocker::start();
    let socket = docker.socket();
    for (what, id, _) in CASES.iter().filter(|c| !c.2) {
        for action in ["start", "stop", "restart"] {
            let err = docker_action_at(&socket, id, action)
                .await
                .expect_err(&format!("{what}: {id:?} was accepted for {action}"));
            assert!(
                err.to_string().starts_with("refused: invalid container id"),
                "{what}: {err}"
            );
        }
        let err = docker_logs_at(&socket, id, 1000)
            .await
            .expect_err(&format!("{what}: {id:?} was accepted for the logs"));
        assert!(
            err.to_string().starts_with("refused: invalid container id"),
            "{what}: {err}"
        );
    }
    // an id of 129 and of 100 000 characters is no better
    for len in [129, 100_000] {
        let id = "a".repeat(len);
        assert!(
            docker_action_at(&socket, &id, "restart").await.is_err(),
            "{len}"
        );
        assert!(docker_logs_at(&socket, &id, 1).await.is_err(), "{len}");
    }
    assert_eq!(
        docker.requests(),
        Vec::<String>::new(),
        "a refused call reached the Docker socket"
    );
}

#[tokio::test]
async fn the_three_confirmed_injections_are_refused_and_send_nothing() {
    // what the unfixed agent turned these into, against a real dockerd (the VEZHA-137 review):
    //   POST /containers/web/json?x=/restart     -> inspect, with the container's Env
    //   GET  /containers/web/archive?path=...    -> a file out of the container
    //   POST /containers/web/pause?x=/restart    -> 204, the container paused
    let docker = FakeDocker::start();
    let socket = docker.socket();
    for id in [
        "web/json?x=",
        "web/archive?path=/etc/hostname&x=",
        "web/pause?x=",
    ] {
        assert!(
            docker_action_at(&socket, id, "restart").await.is_err(),
            "{id}"
        );
        assert!(docker_logs_at(&socket, id, 1000).await.is_err(), "{id}");
    }
    assert_eq!(docker.requests(), Vec::<String>::new());
}

#[tokio::test]
async fn an_action_other_than_start_stop_or_restart_is_refused_without_a_request() {
    let docker = FakeDocker::start();
    let socket = docker.socket();
    for action in [
        "",
        "kill",
        "pause",
        "unpause",
        "remove",
        "json",
        "Restart",
        "restart?x=",
        "restart/../json",
        "start ",
        "stop\0",
    ] {
        let err = docker_action_at(&socket, "c0ffee0123", action)
            .await
            .expect_err(&format!("{action:?} was accepted"));
        assert!(
            err.to_string()
                .starts_with("refused: invalid container action"),
            "{action:?}: {err}"
        );
    }
    assert_eq!(docker.requests(), Vec::<String>::new());
}

#[tokio::test]
async fn a_tail_above_the_cap_is_refused_and_the_cap_itself_is_read() {
    let docker = FakeDocker::start();
    let socket = docker.socket();
    for tail in [MAX_LOG_TAIL + 1, 100_000, u32::MAX] {
        let err = docker_logs_at(&socket, "c0ffee0123", tail)
            .await
            .expect_err(&format!("tail {tail} was accepted"));
        assert!(err.to_string().starts_with("refused: tail"), "{err}");
    }
    assert_eq!(docker.requests(), Vec::<String>::new());
    docker_logs_at(&socket, "c0ffee0123", MAX_LOG_TAIL)
        .await
        .unwrap();
    docker_logs_at(&socket, "c0ffee0123", 0).await.unwrap();
    // E-CONT-5 (701.1): each command is one inspect (for `Config.Tty`) and the log read
    assert_eq!(
        docker.requests(),
        [
            "GET /containers/c0ffee0123/json HTTP/1.1",
            "GET /containers/c0ffee0123/logs?stdout=true&stderr=true&tail=10000 HTTP/1.1",
            "GET /containers/c0ffee0123/json HTTP/1.1",
            "GET /containers/c0ffee0123/logs?stdout=true&stderr=true&tail=0 HTTP/1.1",
        ]
    );
}
