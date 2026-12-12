//! VEZHA-26 R4a-3 (F4b): the waits of the bridge for the server outside its main `select!` end
//! with the session, and the pins of the progress stamp the heartbeat reads.
//!
//! The reactivation (`DeactivateAll`) cannot be run without an RDP server (the xrdp harness of
//! the runbook), so what can be tested is tested where it can: the helper that every such wait
//! goes through (`until_cancelled`) against futures that never finish, and the text of the session
//! loop, which must route every wait of the reactivation through it and must stamp the progress
//! where the heartbeat expects it. A pin by text, as the slice's other pins of wiring that no
//! double can reach.

use super::*;

// ----- the helper ------------------------------------------------------------------------------

#[tokio::test]
async fn a_wait_that_never_ends_is_ended_by_the_cancel() {
    let cancel = CancellationToken::new();
    let for_task = cancel.clone();
    let task =
        tokio::spawn(async move { until_cancelled(&for_task, std::future::pending::<()>()).await });
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert!(!task.is_finished(), "nothing ended it yet");
    cancel.cancel();
    assert_eq!(task.await.unwrap(), None, "the stop ends the wait");
}

#[tokio::test]
async fn a_wait_that_finishes_gives_its_answer_while_nobody_cancels() {
    let cancel = CancellationToken::new();
    assert_eq!(until_cancelled(&cancel, async { 7 }).await, Some(7));
    // an answer that arrives after some yielding
    let slow = async {
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        "late"
    };
    assert_eq!(until_cancelled(&cancel, slow).await, Some("late"));
}

#[tokio::test]
async fn a_cancel_that_came_first_wins_even_over_an_answer_that_is_ready() {
    // the cancel is looked at first: a session that was stopped does not go on with one more step
    // of a reactivation because the server happened to answer at the same moment
    // (without `biased` the two ready branches are picked at random: 64 rounds make a helper that
    // does not look at the cancel first fail with a certainty of 1 - 2^-64)
    let cancel = CancellationToken::new();
    cancel.cancel();
    for round in 0..64 {
        assert_eq!(
            until_cancelled(&cancel, async { 1 }).await,
            None,
            "round {round}"
        );
    }
}

#[tokio::test]
async fn a_stuck_reactivation_style_loop_ends_at_the_stop() {
    // the shape of the loop in the bridge: step after step, each one a wait for the server that
    // answers a few times and then never; the stop ends it between or inside a wait
    let cancel = CancellationToken::new();
    let for_task = cancel.clone();
    let steps = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = steps.clone();
    let task = tokio::spawn(async move {
        loop {
            let step = counted.load(std::sync::atomic::Ordering::SeqCst);
            let wait = async {
                if step < 3 {
                    tokio::task::yield_now().await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            if until_cancelled(&for_task, wait).await.is_none() {
                return step;
            }
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert!(!task.is_finished());
    assert_eq!(steps.load(std::sync::atomic::Ordering::SeqCst), 3);
    cancel.cancel();
    assert_eq!(task.await.unwrap(), 3);
}

// ----- the text of the session loop -------------------------------------------------------------

/// The source of this file's parent (`rdp.rs`), without its tests, or `None` where the source is
/// not on the machine (a test executable built elsewhere).
fn session_source() -> Option<String> {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/vnc/rdp.rs"),
    )
    .ok()?
    .replace("\r\n", "\n");
    // the production code ends where the first test module starts
    Some(text.split("#[cfg(test)]\nmod tests").next()?.to_owned())
}

/// The text of the session function `run_bridge`.
fn run_bridge_source(text: &str) -> &str {
    text.split("async fn run_bridge<H>(")
        .nth(1)
        .expect("run_bridge")
}

#[test]
fn every_wait_of_the_reactivation_goes_through_the_cancel() {
    let Some(text) = session_source() else { return };
    let body = run_bridge_source(&text);
    let reactivation = body
        .split("ActiveStageOutput::DeactivateAll => {")
        .nth(1)
        .expect("the DeactivateAll arm")
        .split("ActiveStageOutput::Terminate")
        .next()
        .unwrap();
    // the two waits of the loop (the read of a step, the write of its answer) are the ONLY awaits
    // in the arm that wait for the server, and each is the argument of `until_cancelled`; the two
    // other awaits are the statuses of E-STALL-2's F1 (a write that failed by itself) and of
    // E-VIEW-5's F1 (a read that failed by itself, or a PDU that does not decode) told to the
    // viewer, which the cancel ends too (`Out::send`) and which a cancelled session never runs
    assert_eq!(
        reactivation.matches(".await").count(),
        4,
        "an await in the reactivation that does not look at the cancel:\n{reactivation}"
    );
    assert_eq!(reactivation.matches("until_cancelled(").count(), 2);
    let flat = squash(reactivation);
    assert_eq!(
        flat.matches("if!cancel.is_cancelled(){out.status(build_connection_closed()).await;}")
            .count(),
        2,
        "the write and the read of the reactivation each tell the viewer once, not when cancelled"
    );
    assert!(flat.contains("until_cancelled(&cancel,single_sequence_step_read("));
    assert!(flat.contains("until_cancelled(&cancel,writer.write_all(buf.filled()))"));
    // a failed step ends the session after telling the viewer, a cancelled wait ends it in silence
    // (no `continue`, no retry of the step)
    assert!(flat.contains("Some(Err(e))=>{"));
    assert!(flat.contains("break'session;}None=>break'session,"));
}

/// `text` without any whitespace: the pins below do not depend on how rustfmt lays a call out.
fn squash(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

#[test]
fn the_bridge_stamps_its_progress_where_the_heartbeat_reads_it() {
    let Some(text) = session_source() else { return };
    let body = run_bridge_source(&text);
    // the 20 ms tick of the main loop: the proof that the task is not stuck outside the select
    let tick = body
        .split("_ = tick.tick() => {")
        .nth(1)
        .expect("the tick arm")
        .split("Vec::new()")
        .next()
        .unwrap();
    assert!(
        tick.contains("progress.stamp();"),
        "the tick does not stamp:\n{tick}"
    );
    // every phase of the start, and every step of a reactivation
    assert_eq!(
        body.matches("progress.stamp();").count(),
        5,
        "after the connecting status, the host, the connect, every tick and every reactivation step"
    );
    let first_stamp = body.find("progress.stamp();").unwrap();
    let host = body.find("acquire_host.await").unwrap();
    let connect = body.find("finish_connect(").unwrap();
    assert!(first_stamp < host, "a stamp before the wait for the host");
    assert!(
        body[host..connect].contains("progress.stamp();"),
        "a stamp between the host and the connect"
    );
    // the 20 ms period of the tick itself (a longer one would eat the margin of the 45 s)
    assert!(body.contains("Duration::from_millis(20)"));
}

#[test]
fn the_bridge_is_given_the_stamp_the_manager_published() {
    // the stamp of `start_rdp` and the one `run` gets must be the same object: a copy would be
    // stamped by the bridge and never read by the heartbeat
    let Ok(text) = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/vnc/mod.rs"),
    ) else {
        return;
    };
    let text = text.replace("\r\n", "\n");
    let start = text
        .split("async fn start_rdp(")
        .nth(1)
        .expect("start_rdp")
        .split("/// Record that the backend just spoke")
        .next()
        .unwrap();
    let flat = squash(start);
    assert_eq!(flat.matches("heartbeat::BridgeStamp::new()").count(), 1);
    assert!(flat.contains("entry.bridge.set(progress.clone());"));
    // (the last argument of `rdp::run`; rustfmt may or may not leave a trailing comma)
    assert!(flat.contains("rdp_rx,host,progress"));
}
