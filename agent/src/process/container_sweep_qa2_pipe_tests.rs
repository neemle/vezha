//! QA of the Windows named-pipe branch against the REAL Docker Desktop pipe of the host (VEZHA-208 E-CONT-2,
//! run8-agent-econt2-qa). Not run by CI (the pipe exists on one machine): GET requests only, run by hand with
//! `vezha-agent.exe qa2_real_pipe --ignored --nocapture --test-threads=1`.
//!
//! * the retry on a busy pipe (E-CONT QA finding F0): 24 and 48 stats calls AT ONCE (the dev's probe made
//!   six at a time) must all answer;
//! * the capped read on the real pipe: the list of running containers (`docker_get_answer`, the retry and
//!   the cap together) and an inspect;
//! * four cycles of the sweep over the containers of the engine.

use std::time::Duration;

use tokio::time::sleep;

use super::container_sweep::{Engine, Listing, LiveEngine, Sweep, SweepConfig};

async fn running_ids(engine: &LiveEngine) -> Vec<String> {
    match engine.list().await {
        Ok(Listing::Containers(list)) => list
            .iter()
            .filter(|c| c["State"] == "running")
            .filter_map(|c| c["Id"].as_str().map(str::to_string))
            .collect(),
        Ok(Listing::NoEngine) => panic!("no engine"),
        Err(e) => panic!("the list failed: {e}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "QA: reads the real Docker Desktop pipe of the host (GET only)"]
async fn qa2_real_pipe_many_stats_calls_at_once() {
    let engine = LiveEngine::detect();
    let ids = running_ids(&engine).await;
    println!("{} running containers on the engine", ids.len());
    assert!(!ids.is_empty(), "the probe needs a running container");
    for width in [24usize, 48] {
        let wanted: Vec<&String> = ids.iter().cycle().take(width).collect();
        let started = std::time::Instant::now();
        let calls = wanted.iter().map(|id| engine.stats(id));
        let results = futures::future::join_all(calls).await;
        let failures: Vec<String> = results
            .iter()
            .filter_map(|r| r.as_ref().err().cloned())
            .collect();
        println!(
            "{width} stats calls at once: {} answered, {} failed {:?}, {:?}",
            width - failures.len(),
            failures.len(),
            failures.iter().take(3).collect::<Vec<_>>(),
            started.elapsed()
        );
        assert!(failures.is_empty(), "{width} at once: {failures:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "QA: reads the real Docker Desktop pipe of the host (GET only)"]
async fn qa2_real_pipe_running_list_and_inspect_through_the_capped_read() {
    let engine = LiveEngine::detect();
    let ids = running_ids(&engine).await;
    let socket = super::docker::docker_socket_path();
    let started = std::time::Instant::now();
    let running = super::docker::list_containers(socket)
        .await
        .expect("the running list");
    println!(
        "running list: {} containers in {:?}",
        running.len(),
        started.elapsed()
    );
    assert!(!running.is_empty());
    // six at once of each, the retry and the cap together
    let lists = (0..6).map(|_| super::docker::list_containers(socket));
    let inspects = ids
        .iter()
        .cycle()
        .take(6)
        .map(|id| super::docker::inspect_container_at(socket, id));
    let (lists, inspects) = futures::future::join(
        futures::future::join_all(lists),
        futures::future::join_all(inspects),
    )
    .await;
    let bad: Vec<String> = lists
        .iter()
        .map(|r| r.as_ref().map(|_| ()).map_err(|e| e.to_string()))
        .chain(
            inspects
                .iter()
                .map(|r| r.as_ref().map(|_| ()).map_err(|e| e.to_string())),
        )
        .filter_map(Result::err)
        .collect();
    println!(
        "6 running lists and 6 inspects at once: {} failed {bad:?}",
        bad.len()
    );
    assert!(bad.is_empty(), "{bad:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "QA: reads the real Docker Desktop pipe of the host (GET only)"]
async fn qa2_real_pipe_four_sweep_cycles() {
    let engine = LiveEngine::detect();
    let mut sweep = Sweep::new(SweepConfig::bounded(
        Duration::from_secs(4),
        6,
        Duration::from_secs(2),
        Duration::from_secs(4),
    ));
    for n in 1..=4 {
        let published = sweep.cycle(&engine).await.expect("an engine");
        println!("cycle {n}: {:?}", published.report);
        println!(
            "  live with stats: {}, docker groups: {}",
            published.measured.len(),
            published.docker_groups().len()
        );
        sleep(Duration::from_secs(2)).await;
    }
}
