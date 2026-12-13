//! QA of the wiring of the container sweep into its two collectors (VEZHA-208 E-CONT, run8-agent-econt-qa).
//!
//! The dev's tests drive the sweep with fakes and the two collectors without an engine; nothing runs the REAL
//! `ContainerCollector` and `ProcessCollector` (their tasks, constants, caches and self-metrics) against an
//! engine. This does, end to end: the outer test serves a fake Docker engine on a unix socket and runs THIS test
//! binary again as a child (`DOCKER_HOST` names the socket, which `docker_socket_path` reads once per process:
//! only a process of its own can use it), and the child enables both collectors and prints what they hand out.
//! The engine lists five containers (two healthy, one whose stats never answer, one exited, one paused) and so
//! the collectors must publish all five, stats for the two healthy ones and the paused one (VEZHA-208 E-CONT-2: a
//! paused container is live, it has stats and a docker group again), the self-metrics of the cycle, and
//! one docker group for each of the three that answer.

use std::collections::HashMap;
use std::io::Write as _;
use std::process::Command;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

use super::process::{DOCKER_BUDGET, LIST_TIMEOUT, STATS_BUDGET, STATS_CONCURRENCY, STATS_TIMEOUT};
use super::{ContainerCollector, ProcessCollector};
use crate::ports::collector::{CollectCtx, Collector};
use crate::wire::ProcessGroupKind;

const CHILD: &str = "adapters::collectors::econt_wiring_qa_tests::child_runs_both_collectors";

fn listed(id: &str, name: &str, state: &str) -> Value {
    json!({"Id": id, "Names": [format!("/{name}")], "Image": "img:1", "State": state, "Status": "Up",
           "Created": 1, "Labels": {"com.docker.compose.project": "qa"}, "Ports": []})
}

fn stats_body() -> String {
    json!({
        "cpu_stats": {"cpu_usage": {"total_usage": 5_000_000}, "system_cpu_usage": 90_000_000_000u64, "online_cpus": 2},
        "precpu_stats": {"cpu_usage": {"total_usage": 0}},
        "memory_stats": {"usage": 12 * 1024 * 1024, "limit": 64 * 1024 * 1024, "stats": {}},
        "blkio_stats": {"io_service_bytes_recursive": []}
    })
    .to_string()
}

/// The fake engine: the list, stats for `c1`, `c2` and the paused `p1`, no answer for `h1`.
async fn engine(listener: UnixListener) {
    let list = json!([
        listed("c1", "qa-c1", "running"),
        listed("c2", "qa-c2", "running"),
        listed("h1", "qa-h1", "running"),
        listed("e1", "qa-e1", "exited"),
        listed("p1", "qa-p1", "paused")
    ])
    .to_string();
    let routes: HashMap<String, Option<String>> = HashMap::from([
        ("/containers/json?all=true".to_string(), Some(list)),
        (
            "/containers/c1/stats?stream=false&one-shot=true".to_string(),
            Some(stats_body()),
        ),
        (
            "/containers/c2/stats?stream=false&one-shot=true".to_string(),
            Some(stats_body()),
        ),
        (
            "/containers/p1/stats?stream=false&one-shot=true".to_string(),
            Some(stats_body()),
        ),
        (
            "/containers/h1/stats?stream=false&one-shot=true".to_string(),
            None,
        ),
    ]);
    while let Ok((mut stream, _)) = listener.accept().await {
        let routes = routes.clone();
        tokio::spawn(async move {
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf).await {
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
            let (code, body) = match routes.get(&target) {
                Some(Some(body)) => (200, body.clone()),
                Some(None) => std::future::pending().await,
                None => (404, "{}".to_string()),
            };
            let reply = format!(
                "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes()).await;
        });
    }
}

/// The child: the two real collectors against the engine of `DOCKER_HOST`; prints one `WIRING {json}` line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "the child of the wiring test: run only by it, with DOCKER_HOST set to its fake engine"]
async fn child_runs_both_collectors() {
    let containers = ContainerCollector::new();
    let processes = ProcessCollector::new();
    containers.on_enable();
    processes.on_enable();
    let ctx = CollectCtx {
        topn: 50,
        ..CollectCtx::default()
    };
    let docker_groups = |c: &ProcessCollector| -> Vec<String> {
        let groups = c.collect(&ctx).process_groups;
        let mut ids: Vec<String> = groups
            .into_iter()
            .filter(|g| g.group_kind == ProcessGroupKind::Docker as i32)
            .map(|g| g.group_id)
            .collect();
        ids.sort();
        ids
    };
    let mut seen = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..150 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let out = containers.collect(&ctx);
        seen = (out.containers, out.metrics, docker_groups(&processes));
        if seen.0.len() == 5 && !seen.1.is_empty() && !seen.2.is_empty() {
            break;
        }
    }
    let with_stats: Vec<&str> = seen
        .0
        .iter()
        .filter(|c| c.memory_mib > 0.0)
        .map(|c| c.name.as_str())
        .collect();
    let metrics: HashMap<&str, f64> = seen
        .1
        .iter()
        .map(|m| (m.metric_key.as_str(), m.value))
        .collect();
    let result = json!({
        "listed": seen.0.len(),
        "with_stats": with_stats,
        "metrics": metrics,
        "groups": seen.2,
        "stack": seen.0.first().map(|c| c.stack_name.clone()),
    });
    println!("WIRING {result}");
    // the engine goes away (its socket is gone): both collectors must empty their caches and stop their numbers
    let socket = std::env::var("DOCKER_HOST").unwrap_or_default();
    let socket = socket
        .strip_prefix("unix://")
        .unwrap_or_default()
        .to_string();
    std::fs::remove_file(&socket).expect("remove the fake socket");
    let mut gone = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let out = containers.collect(&ctx);
        gone = (out.containers, out.metrics, docker_groups(&processes));
        if gone.0.is_empty() && gone.1.is_empty() && gone.2.is_empty() {
            break;
        }
    }
    let after = json!({"listed": gone.0.len(), "metrics": gone.1.len(), "groups": gone.2});
    println!("GONE {after}");
    containers.on_disable();
    processes.on_disable();
}

#[test]
fn the_real_collectors_publish_the_list_the_stats_the_self_metrics_and_the_docker_groups() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = dir.path().join("docker.sock");
    let std_listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
    std_listener.set_nonblocking(true).expect("nonblocking");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime for the fake engine");
    let _guard = runtime.enter();
    runtime.spawn(engine(
        UnixListener::from_std(std_listener).expect("a tokio listener"),
    ));
    let output = Command::new(std::env::current_exe().expect("this binary"))
        .args([
            "--exact",
            CHILD,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("DOCKER_HOST", format!("unix://{}", path.display()))
        .output()
        .expect("run the child");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    std::io::stdout().flush().ok();
    let line = text
        .lines()
        .find_map(|l| l.split_once("WIRING ").map(|(_, json)| json))
        .unwrap_or_else(|| {
            panic!(
                "the child printed no result: {text}\n{}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
    let got: Value = serde_json::from_str(line).expect("the child's JSON");
    let gone = text
        .lines()
        .find_map(|l| l.split_once("GONE ").map(|(_, json)| json))
        .unwrap_or_else(|| panic!("the child did not report the engine going away: {text}"));
    let gone: Value = serde_json::from_str(gone).expect("the child's second JSON");
    assert_eq!(
        gone,
        json!({"listed": 0, "metrics": 0, "groups": []}),
        "an engine that goes away empties the containers, their self-metrics and the docker groups"
    );

    assert_eq!(got["listed"], 5, "the whole list is published: {got}");
    let mut with_stats: Vec<&str> = got["with_stats"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    with_stats.sort_unstable();
    assert_eq!(with_stats, ["qa-c1", "qa-c2", "qa-p1"], "{got}");
    assert_eq!(got["stack"], "qa");
    let metric = |key: &str| got["metrics"][format!("agent.docker.{key}")].as_f64();
    assert_eq!(metric("containers_listed"), Some(5.0), "{got}");
    assert_eq!(metric("stats_fresh"), Some(3.0), "{got}");
    assert_eq!(metric("stats_timed_out"), Some(1.0), "{got}");
    assert_eq!(metric("stats_unavailable"), Some(1.0), "{got}");
    let cycle_ms = metric("cycle_ms").expect("cycle_ms");
    assert!(
        (1_900.0..4_500.0).contains(&cycle_ms),
        "one hung call is given up after 2 s, inside the 4 s budget: {cycle_ms}"
    );
    assert_eq!(
        got["metrics"].as_object().unwrap().len(),
        5,
        "five self-metrics: {got}"
    );
    assert_eq!(got["groups"], json!(["qa-c1", "qa-c2", "qa-p1"]), "{got}");
}

/// The numbers the loops of the two collectors are given: the sweep's budget is inside the watchdog, the calls
/// are bounded, the list may use the whole budget. A plant that changed one of them survived the dev's tests.
#[test]
fn the_bounds_of_the_sweep_are_the_ones_the_design_names() {
    assert_eq!(STATS_BUDGET, Duration::from_millis(4000));
    assert_eq!(STATS_TIMEOUT, Duration::from_millis(2000));
    assert_eq!(LIST_TIMEOUT, STATS_BUDGET);
    assert_eq!(STATS_CONCURRENCY, 6);
    assert!(
        STATS_BUDGET < DOCKER_BUDGET,
        "the watchdog is the outer bound"
    );
    assert!(
        STATS_TIMEOUT * 2 <= STATS_BUDGET,
        "a two-sample call still fits the budget"
    );
}
