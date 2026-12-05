//! QA of the Windows branch of `docker_get_status` (VEZHA-208 E-CONT, run8-agent-econt-qa): the engine on a
//! NAMED PIPE. The dev's socket tests are unix only and the `#[cfg(windows)]` branch was never compiled; these
//! run only on Windows (cross-built `x86_64-pc-windows-gnu`, run natively, not elevated). The fake engine is a
//! named pipe of this process (`\\.\pipe\vezha-qecont-<pid>-<n>`): nothing but a pipe name is created, nothing
//! touches services, the registry or the firewall.
//!
//! The one real-engine test (`qa_real_pipe_probe`, ignored) reads the Docker Desktop pipe of the host with the
//! sweep and prints what it got: it only GETs `/containers/json` and `/containers/{id}/stats`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::time::{sleep, timeout};

use super::container_sweep::{Engine, Listing, LiveEngine, Sweep, SweepConfig};
use super::container_sweep_tests::{listed, one_shot};

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn pipe_name() -> String {
    format!(
        r"\\.\pipe\vezha-qecont-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    )
}

/// The fake engine: `routes` answers a request target with a status line and a body. `next_instance_delay` is
/// the time between a client connecting and the server having a new instance to connect the NEXT client to
/// (Go's winio listener, which the Docker engine uses, has such a window: a client that opens the pipe in it
/// gets ERROR_PIPE_BUSY).
async fn serve_pipe(
    name: String,
    next_instance_delay: Duration,
    routes: Vec<(String, u16, String)>,
) {
    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&name)
        .expect("create the first instance of the pipe");
    loop {
        if server.connect().await.is_err() {
            return;
        }
        let connected = server;
        sleep(next_instance_delay).await;
        server = ServerOptions::new()
            .create(&name)
            .expect("the next instance");
        tokio::spawn(answer(connected, routes.clone()));
    }
}

async fn answer(mut pipe: NamedPipeServer, routes: Vec<(String, u16, String)>) {
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match pipe.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let target = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or_default()
        .to_string();
    let (code, body) = routes
        .iter()
        .find(|(t, _, _)| *t == target)
        .map(|(_, c, b)| (*c, b.clone()))
        .unwrap_or((404, "{}".to_string()));
    let reply = format!(
        "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = pipe.write_all(reply.as_bytes()).await;
    let _ = pipe.flush().await;
    // wait for the client to take everything and close (the answer has `Connection: close`): a disconnect
    // right after the write throws away what the pipe still holds, which a 32 MiB answer made visible
    // (VEZHA-208 E-CONT-2: the exact-cap test read "broke off" from the harness, not from the agent)
    let mut sink = [0u8; 64];
    while matches!(pipe.read(&mut sink).await, Ok(n) if n > 0) {}
    let _ = pipe.disconnect();
}

fn routes_for(count: usize) -> Vec<(String, u16, String)> {
    let mut routes = vec![(
        "/containers/json?all=true".to_string(),
        200,
        serde_json::Value::Array(
            (0..count)
                .map(|n| listed(&format!("c{n:02}"), "running"))
                .collect(),
        )
        .to_string(),
    )];
    for n in 0..count {
        routes.push((
            format!("/containers/c{n:02}/stats?stream=false&one-shot=true"),
            200,
            one_shot(1_000, 100_000, 64).to_string(),
        ));
    }
    routes
}

/// The Windows branch of `docker_get_status` reads the status and the body from a named pipe.
#[tokio::test]
async fn the_windows_branch_reads_status_and_body_from_a_named_pipe() {
    let name = pipe_name();
    tokio::spawn(serve_pipe(name.clone(), Duration::ZERO, routes_for(2)));
    sleep(Duration::from_millis(100)).await;
    let engine = LiveEngine::at(&name);
    let listing = timeout(Duration::from_secs(5), engine.list())
        .await
        .expect("no timeout")
        .expect("the list");
    assert!(matches!(listing, Listing::Containers(ref l) if l.len() == 2));
    let stats = timeout(Duration::from_secs(5), engine.stats("c00"))
        .await
        .expect("no timeout")
        .expect("stats");
    assert_eq!(stats["cpu_stats"]["online_cpus"], 4);
    // an error status of the engine is an error here too
    let missing = timeout(Duration::from_secs(5), engine.stats("c09"))
        .await
        .unwrap();
    assert!(missing.is_err());
}

/// A whole sweep over the pipe: the list is whole and every running container has stats.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sweep_over_a_named_pipe_publishes_the_list_and_the_stats() {
    let name = pipe_name();
    tokio::spawn(serve_pipe(name.clone(), Duration::ZERO, routes_for(12)));
    sleep(Duration::from_millis(100)).await;
    let engine = LiveEngine::at(&name);
    let mut sweep = Sweep::new(SweepConfig::bounded(
        Duration::from_secs(4),
        6,
        Duration::from_secs(2),
        Duration::from_secs(4),
    ));
    let published = sweep.cycle(&engine).await.expect("an engine");
    assert_eq!(published.infos.len(), 12);
    assert_eq!(published.report.fresh, 12, "{:?}", published.report);
}

/// Six calls at once to an engine whose pipe has a gap between two instances (Go's winio): a client that opens
/// the pipe in the gap gets ERROR_PIPE_BUSY (231). The sweep opens six at a time every cycle, so the calls
/// that meet the gap must be tried again and not given up as failed stats. This is the attack on the Windows
/// branch: `docker_get_status` opens the pipe once, with no retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn six_concurrent_calls_to_a_pipe_with_a_gap_between_instances_all_get_through() {
    let name = pipe_name();
    tokio::spawn(serve_pipe(
        name.clone(),
        Duration::from_millis(15),
        routes_for(12),
    ));
    sleep(Duration::from_millis(100)).await;
    let engine = LiveEngine::at(&name);
    let mut sweep = Sweep::new(SweepConfig::bounded(
        Duration::from_secs(4),
        6,
        Duration::from_secs(2),
        Duration::from_secs(4),
    ));
    let published = sweep.cycle(&engine).await.expect("an engine");
    println!("{:?}", published.report);
    assert_eq!(
        published.report.fresh, 12,
        "calls that met a busy pipe were given up: {:?}",
        published.report
    );
}

/// VEZHA-208 E-CONT-2 (F3): the cap on the body of an answer holds on the pipe too. A list of exactly
/// `MAX_ENGINE_ANSWER` bytes is read, one byte more is an error that names the cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_over_the_cap_is_an_error_on_the_pipe_and_one_of_the_cap_is_read() {
    let cap = super::docker::MAX_ENGINE_ANSWER;
    for (extra, fits) in [(0usize, true), (1, false)] {
        let name = pipe_name();
        let body = format!("[{}]", " ".repeat(cap + extra - 2));
        let routes = vec![("/containers/json?all=true".to_string(), 200, body)];
        tokio::spawn(serve_pipe(name.clone(), Duration::ZERO, routes));
        sleep(Duration::from_millis(100)).await;
        let result = timeout(Duration::from_secs(60), LiveEngine::at(&name).list())
            .await
            .expect("an answer");
        match (fits, result) {
            (true, Ok(Listing::Containers(list))) => assert!(list.is_empty()),
            (false, Err(e)) => assert!(e.contains(&cap.to_string()), "{e}"),
            (_, other) => panic!("a body of cap + {extra} bytes: {:?}", other.map(|_| ())),
        }
    }
}

/// The real Docker Desktop pipe of this host, read once with the sweep: how many calls get through, and the
/// errors of the ones that do not. Run by hand:
/// `vezha-agent.exe qa_real_pipe_probe --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "QA: reads the real Docker Desktop pipe of the host (GET only)"]
async fn qa_real_pipe_probe() {
    let engine = LiveEngine::detect();
    let started = std::time::Instant::now();
    let list = match engine.list().await {
        Ok(Listing::Containers(list)) => list,
        Ok(Listing::NoEngine) => panic!("no engine"),
        Err(e) => panic!("the list failed: {e}"),
    };
    println!("listed {} in {:?}", list.len(), started.elapsed());
    let ids: Vec<String> = list
        .iter()
        .filter(|c| c["State"] == "running")
        .filter_map(|c| c["Id"].as_str().map(str::to_string))
        .take(24)
        .collect();
    // twelve rounds of six at once: the shape of the sweep, with the error text of each failure
    let mut failures: Vec<String> = Vec::new();
    let mut ok = 0;
    for round in ids.chunks(6) {
        let calls = round.iter().map(|id| engine.stats(id));
        for result in futures::future::join_all(calls).await {
            match result {
                Ok(_) => ok += 1,
                Err(e) => failures.push(e),
            }
        }
    }
    println!(
        "{} stats calls, six at a time: {ok} answered, {} failed {:?}; total {:?}",
        ids.len(),
        failures.len(),
        failures.iter().take(3).collect::<Vec<_>>(),
        started.elapsed()
    );
    let mut sweep = Sweep::new(SweepConfig::bounded(
        Duration::from_secs(4),
        6,
        Duration::from_secs(2),
        Duration::from_secs(4),
    ));
    for n in 1..=4 {
        let published = sweep.cycle(&engine).await.expect("an engine");
        println!("cycle {n}: {:?}", published.report);
        sleep(Duration::from_secs(2)).await;
    }
}
