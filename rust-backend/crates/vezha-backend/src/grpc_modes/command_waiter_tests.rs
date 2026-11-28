//! VEZHA-248: the in-flight command waiters of an agent stream that ENDS, is EVICTED or is
//! REPLACED fail at once with the existing `Command waiter dropped` answer. Before, a caller of
//! `AgentHub::send_command` whose command had gone to a stream that then ended waited the whole 30 s
//! for a result that could not come (the waiter was keyed by server id only, and nothing removed it
//! at the end of the stream), and the route behind it answered a minute later than it knew.
//!
//! No database, no sockets, no sleeps: a real hub, a fake agent stream (the receiving end of the
//! channel the hub is registered with), and tokio's PAUSED clock. A hub that still left the waiter
//! to its 30 s timer fails the bound of [`FAIL_BOUND`] in virtual time at once (the paused clock
//! jumps to the next timer when everything is idle), so the tests cost milliseconds either way.

use super::*;
use std::sync::Arc;
use std::time::Duration;

/// How long (virtual time) a dropped waiter's caller may take to be told. The fix answers in no
/// time at all; the defect answers at 30 s, which this bound cuts off.
const FAIL_BOUND: Duration = Duration::from_secs(1);

type AgentRx = mpsc::Receiver<Result<grpc::ServerToAgent, Status>>;

type Caller = tokio::task::JoinHandle<Result<grpc::CommandResult, String>>;

/// A new fake agent stream of `server`: its registration and the receiving end of its channel.
async fn open(hub: &AgentHub, server: Uuid) -> (StreamRegistration, AgentRx) {
    let (tx, rx) = mpsc::channel(16);
    let registration = hub.register(server, tx).await;
    (registration, rx)
}

/// A caller of `send_command` that is in flight: the command has reached the fake agent (so the
/// waiter is registered) and nobody has answered it. Returns the caller and the command id.
async fn in_flight(hub: &Arc<AgentHub>, server: Uuid, rx: &mut AgentRx) -> (Caller, String) {
    let hub = hub.clone();
    let caller = tokio::spawn(async move { hub.send_command(server, 9, HashMap::new()).await });
    loop {
        match rx.recv().await {
            Some(Ok(grpc::ServerToAgent {
                payload: Some(grpc::server_to_agent::Payload::Command(command)),
            })) => return (caller, command.command_id),
            Some(_) => continue, // a stop or a notice of the hub, not the command
            None => panic!("the agent's channel closed before the command arrived"),
        }
    }
}

/// The answer of a caller that must come at once.
async fn answer_at_once(caller: Caller, what: &str) -> Result<grpc::CommandResult, String> {
    tokio::time::timeout(FAIL_BOUND, caller)
        .await
        .unwrap_or_else(|_| {
            panic!("{what}: the caller was not told within {FAIL_BOUND:?} (it waits for its 30 s)")
        })
        .expect("the caller task does not panic")
}

async fn waiters(hub: &AgentHub) -> usize {
    hub.command_waiters.read().await.len()
}

fn result_of(command_id: &str, output: &str) -> grpc::CommandResult {
    grpc::CommandResult {
        command_id: command_id.to_string(),
        output: output.to_string(),
        ..Default::default()
    }
}

/// Lets every ready task run (a waiter that was dropped has told its caller by then).
async fn settle() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_round_trip_still_delivers_the_result_and_leaves_no_waiter() {
    let hub = Arc::new(AgentHub::new());
    let server = Uuid::new_v4();
    let (_registration, mut rx) = open(&hub, server).await;
    let (caller, id) = in_flight(&hub, server, &mut rx).await;
    assert_eq!(waiters(&hub).await, 1, "the command is waited for");

    hub.deliver_command_result(&id, result_of(&id, "done"), server)
        .await;
    let got = answer_at_once(caller, "a live waiter")
        .await
        .expect("the result of a live waiter is delivered");
    assert_eq!(
        (got.command_id.as_str(), got.output.as_str()),
        (id.as_str(), "done")
    );
    assert_eq!(waiters(&hub).await, 0);
}

#[tokio::test(start_paused = true)]
async fn the_end_of_the_stream_fails_its_in_flight_waiter_at_once() {
    let hub = Arc::new(AgentHub::new());
    let server = Uuid::new_v4();
    let (registration, mut rx) = open(&hub, server).await;
    let (caller, _id) = in_flight(&hub, server, &mut rx).await;

    assert!(
        hub.deregister_if_current(server, registration.generation)
            .await
    );
    let answer = answer_at_once(caller, "the end of the stream").await;
    assert_eq!(answer.unwrap_err(), COMMAND_WAITER_DROPPED);
    assert_eq!(waiters(&hub).await, 0, "no waiter entry is left behind");
}

#[tokio::test(start_paused = true)]
async fn the_eviction_of_the_stream_fails_its_in_flight_waiter_at_once() {
    let hub = Arc::new(AgentHub::new());
    let server = Uuid::new_v4();
    let (old, mut old_rx) = open(&hub, server).await;
    let (caller, _id) = in_flight(&hub, server, &mut old_rx).await;

    // the newer stream replaces it and the hub evicts it (the first replacement is an eviction)
    let (_new, _new_rx) = open(&hub, server).await;
    assert!(old.cancel.is_cancelled(), "the old stream was evicted");
    let answer = answer_at_once(caller, "the eviction of the stream").await;
    assert_eq!(answer.unwrap_err(), COMMAND_WAITER_DROPPED);
    assert_eq!(waiters(&hub).await, 0);

    // the evicted stream's own cleanup, later, changes nothing more
    assert!(!hub.deregister_if_current(server, old.generation).await);
    assert_eq!(waiters(&hub).await, 0);
}

#[tokio::test(start_paused = true)]
async fn the_replacement_of_a_stream_the_breaker_does_not_evict_fails_its_waiter_at_once() {
    let hub = Arc::new(AgentHub::new());
    let server = Uuid::new_v4();
    // EVICTION_FLAP_MAX evictions use the allowance up: the next replacement is a plain one
    let mut streams = Vec::new();
    for _ in 0..=EVICTION_FLAP_MAX {
        streams.push(open(&hub, server).await);
    }
    let (last, last_rx) = streams.last_mut().expect("streams were opened");
    let (caller, _id) = in_flight(&hub, server, last_rx).await;
    let last_generation = last.generation;

    let (_newest, _newest_rx) = open(&hub, server).await;
    assert!(
        !streams.last().expect("streams").0.cancel.is_cancelled(),
        "premise: the breaker refused the eviction, the old stream is still open"
    );
    let answer = answer_at_once(caller, "the replacement of an open stream").await;
    assert_eq!(answer.unwrap_err(), COMMAND_WAITER_DROPPED);
    assert_eq!(waiters(&hub).await, 0);
    assert!(!hub.deregister_if_current(server, last_generation).await);
}

#[tokio::test(start_paused = true)]
async fn the_end_of_an_old_stream_leaves_the_waiter_of_the_newer_stream_alive() {
    let hub = Arc::new(AgentHub::new());
    let server = Uuid::new_v4();
    let (old, mut old_rx) = open(&hub, server).await;
    let (old_caller, _old_id) = in_flight(&hub, server, &mut old_rx).await;
    let (new, mut new_rx) = open(&hub, server).await;
    // the replacement already failed the old stream's waiter
    let answer = answer_at_once(old_caller, "the replacement").await;
    assert_eq!(answer.unwrap_err(), COMMAND_WAITER_DROPPED);

    let (new_caller, new_id) = in_flight(&hub, server, &mut new_rx).await;
    assert_eq!(waiters(&hub).await, 1);

    // the old stream finally ends: a generation compare, not the server id, decides what goes
    assert!(!hub.deregister_if_current(server, old.generation).await);
    settle().await;
    assert!(
        !new_caller.is_finished(),
        "the new stream's waiter is still waited for"
    );
    assert_eq!(waiters(&hub).await, 1);

    hub.deliver_command_result(&new_id, result_of(&new_id, "from the new stream"), server)
        .await;
    let got = answer_at_once(new_caller, "the new stream's waiter")
        .await
        .expect("the new stream's result is delivered");
    assert_eq!(got.output, "from the new stream");
    assert_eq!(waiters(&hub).await, 0);

    // and its own end fails nothing, there is nobody left to fail
    assert!(hub.deregister_if_current(server, new.generation).await);
    assert_eq!(waiters(&hub).await, 0);
}

#[tokio::test(start_paused = true)]
async fn the_end_of_an_old_stream_that_never_replaced_anything_spares_a_newer_waiter() {
    // the old stream ends AFTER its replacement, with the replacement's command in flight
    // (the order of the real agent: it reconnects, then the old stream is noticed dead)
    let hub = Arc::new(AgentHub::new());
    let server = Uuid::new_v4();
    let (old, _old_rx) = open(&hub, server).await;
    let (_new, mut new_rx) = open(&hub, server).await;
    let (caller, id) = in_flight(&hub, server, &mut new_rx).await;

    assert!(!hub.deregister_if_current(server, old.generation).await);
    settle().await;
    assert!(!caller.is_finished());
    hub.deliver_command_result(&id, result_of(&id, "ok"), server)
        .await;
    answer_at_once(caller, "the newer waiter")
        .await
        .expect("delivered");
    assert_eq!(waiters(&hub).await, 0);
}

#[tokio::test(start_paused = true)]
async fn every_waiter_of_the_ended_stream_fails_and_those_of_other_servers_stay() {
    let hub = Arc::new(AgentHub::new());
    let (server, other) = (Uuid::new_v4(), Uuid::new_v4());
    let (registration, mut rx) = open(&hub, server).await;
    let (_other_registration, mut other_rx) = open(&hub, other).await;
    let mut callers = Vec::new();
    for _ in 0..12 {
        callers.push(in_flight(&hub, server, &mut rx).await.0);
    }
    let (other_caller, other_id) = in_flight(&hub, other, &mut other_rx).await;
    assert_eq!(waiters(&hub).await, 13);

    assert!(
        hub.deregister_if_current(server, registration.generation)
            .await
    );
    for caller in callers {
        let answer = answer_at_once(caller, "a waiter of the ended stream").await;
        assert_eq!(answer.unwrap_err(), COMMAND_WAITER_DROPPED);
    }
    assert_eq!(
        waiters(&hub).await,
        1,
        "only the other server's waiter is left"
    );
    assert!(!other_caller.is_finished());

    hub.deliver_command_result(&other_id, result_of(&other_id, "x"), other)
        .await;
    answer_at_once(other_caller, "the other server's waiter")
        .await
        .expect("delivered");
    assert_eq!(waiters(&hub).await, 0);
}

#[tokio::test(start_paused = true)]
async fn a_result_that_arrives_after_the_waiter_was_dropped_is_ignored_and_counted_once() {
    let hub = Arc::new(AgentHub::new());
    let server = Uuid::new_v4();
    let (registration, mut rx) = open(&hub, server).await;
    let (caller, id) = in_flight(&hub, server, &mut rx).await;
    assert!(
        hub.deregister_if_current(server, registration.generation)
            .await
    );
    let answer = answer_at_once(caller, "the end of the stream").await;
    assert_eq!(answer.unwrap_err(), COMMAND_WAITER_DROPPED);

    let before = hub.agent_frame_stats();
    hub.deliver_command_result(&id, result_of(&id, "too late"), server)
        .await;
    let after = hub.agent_frame_stats();
    assert_eq!(
        (
            after.unmatched_command_results - before.unmatched_command_results,
            after.wrong_server_command_results
        ),
        (1, before.wrong_server_command_results),
        "a late result is one frame nobody waits for (counted, not a wrong-server frame)"
    );
    assert_eq!(waiters(&hub).await, 0, "the late result left no entry");
}

#[tokio::test(start_paused = true)]
async fn a_command_that_gets_no_answer_still_times_out_at_30_seconds_and_leaves_no_waiter() {
    let hub = Arc::new(AgentHub::new());
    let server = Uuid::new_v4();
    let (_registration, mut rx) = open(&hub, server).await;
    let (caller, _id) = in_flight(&hub, server, &mut rx).await;
    let started = tokio::time::Instant::now();
    let answer = caller.await.expect("the caller task does not panic");
    assert_eq!(answer.unwrap_err(), "Command timed out");
    assert_eq!(started.elapsed(), Duration::from_secs(30));
    assert_eq!(waiters(&hub).await, 0);
}

#[tokio::test(start_paused = true)]
async fn a_command_for_a_server_without_a_stream_is_refused_and_leaves_no_waiter() {
    let hub = AgentHub::new();
    let answer = hub.send_command(Uuid::new_v4(), 9, HashMap::new()).await;
    assert_eq!(answer.unwrap_err(), "Agent not connected");
    assert_eq!(waiters(&hub).await, 0);
}

#[tokio::test(start_paused = true)]
async fn a_command_whose_stream_is_gone_is_refused_at_once_and_leaves_no_waiter() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (_registration, rx) = open(&hub, server).await;
    drop(rx); // the stream's receiving end is gone, the registration is still in the hub
    let answer = tokio::time::timeout(FAIL_BOUND, hub.send_command(server, 9, HashMap::new()))
        .await
        .expect("a send to a closed channel fails at once");
    assert_eq!(answer.unwrap_err(), "Send to agent failed");
    assert_eq!(waiters(&hub).await, 0);
}

/// A command sent while streams register and end, from many tasks: every caller is answered (a
/// result, or the waiter-dropped / not-connected / send-failed answer), none waits for its 30 s,
/// and the waiter map is empty when it is over.
#[tokio::test(start_paused = true)]
async fn callers_racing_registrations_and_stream_ends_are_all_answered_and_leave_no_waiter() {
    let hub = Arc::new(AgentHub::new());
    let server = Uuid::new_v4();
    // the fake agent: answers every command it is sent, on whichever stream it reads
    let mut agents = Vec::new();
    let mut registrations = Vec::new();
    for _ in 0..4 {
        let (registration, mut rx) = open(&hub, server).await;
        registrations.push(registration.generation);
        let hub = hub.clone();
        agents.push(tokio::spawn(async move {
            while let Some(Ok(message)) = rx.recv().await {
                if let Some(grpc::server_to_agent::Payload::Command(command)) = message.payload {
                    hub.deliver_command_result(
                        &command.command_id,
                        result_of(&command.command_id, "ok"),
                        server,
                    )
                    .await;
                }
            }
        }));
    }
    let mut callers = Vec::new();
    for _ in 0..40 {
        let hub = hub.clone();
        callers.push(tokio::spawn(async move {
            hub.send_command(server, 9, HashMap::new()).await
        }));
        tokio::task::yield_now().await;
    }
    for generation in registrations {
        hub.deregister_if_current(server, generation).await;
    }
    let all = async {
        for caller in callers {
            match caller.await.expect("the caller task does not panic") {
                Ok(_) => {}
                Err(error) => assert!(
                    error == COMMAND_WAITER_DROPPED
                        || error == "Agent not connected"
                        || error == "Send to agent failed",
                    "unexpected answer {error:?}"
                ),
            }
        }
    };
    tokio::time::timeout(FAIL_BOUND, all)
        .await
        .expect("no caller waits for its 30 s");
    assert_eq!(waiters(&hub).await, 0);
    for agent in agents {
        agent.abort();
    }
}

/// A caller that is cancelled (its future dropped: an HTTP client that went away) used to leave its
/// entry registered (it never reached the removal in `await_result`: the base left it for ever, and
/// since VEZHA-248 only the end of its stream or a late result took it out). Since TL-V25-03 the
/// future of `send_command` holds a guard that removes the entry when it is dropped: the entry is gone
/// at once; a result that arrives for it afterwards finds nobody (nothing is delivered, nothing
/// panics, nothing is kept) and the end of the stream has nothing left to sweep.
#[tokio::test(start_paused = true)]
async fn the_entry_of_a_cancelled_caller_goes_at_once_and_a_late_result_or_the_stream_end_find_nothing()
 {
    let hub = Arc::new(AgentHub::new());
    let server = Uuid::new_v4();
    let (registration, mut rx) = open(&hub, server).await;

    // cancelled, then answered by the agent: the entry was gone before the answer, which finds nobody
    let (caller, id) = in_flight(&hub, server, &mut rx).await;
    assert_eq!(waiters(&hub).await, 1, "premise: the command is waited for");
    caller.abort();
    assert!(caller.await.expect_err("cancelled").is_cancelled());
    assert_eq!(
        waiters(&hub).await,
        0,
        "the cancelled caller left its entry behind"
    );
    hub.deliver_command_result(&id, result_of(&id, "nobody listens"), server)
        .await;
    assert_eq!(waiters(&hub).await, 0);

    // cancelled and never answered: gone at once, the end of the stream has nothing to remove
    let (caller, _id) = in_flight(&hub, server, &mut rx).await;
    caller.abort();
    let _ = caller.await;
    assert_eq!(waiters(&hub).await, 0);
    assert!(
        hub.deregister_if_current(server, registration.generation)
            .await
    );
    assert_eq!(waiters(&hub).await, 0);
}

/// The lock discipline that makes the generation of a waiter right: `send_command` reads the
/// generation and the sender under a `connections` READ lock and inserts the waiter while that lock
/// is still held (so a registration cannot replace the stream, and sweep the old generation,
/// between the read and the insert). With the registry of the waiters held by the test, the
/// sender is stopped at its insert and must still hold the `connections` lock.
#[tokio::test(start_paused = true)]
async fn the_waiter_is_inserted_while_the_connections_lock_that_gave_its_generation_is_held() {
    let hub = Arc::new(AgentHub::new());
    let server = Uuid::new_v4();
    let (_registration, _rx) = open(&hub, server).await;

    let gate = hub.command_waiters.write().await;
    let caller = {
        let hub = hub.clone();
        tokio::spawn(async move { hub.send_command(server, 9, HashMap::new()).await })
    };
    settle().await;
    assert!(!caller.is_finished(), "the sender waits for its insert");
    assert!(
        hub.connections.try_write().is_err(),
        "the sender gave up the connections lock before its waiter was inserted: a registration \
         could replace the stream and sweep the old generation in that gap"
    );
    drop(gate);
    settle().await;
    assert_eq!(
        waiters(&hub).await,
        1,
        "the waiter is in, the command waits"
    );
    caller.abort();
    let _ = caller.await;
}

/// A command sent while a registration holds the `connections` write lock goes to the stream the
/// registration installs, never to the one it replaces: the generation recorded with the waiter
/// is the one of the sender it is sent on, and the sweep of the OLD generation (which a
/// registration runs after the lock is released) does not take it.
#[tokio::test(start_paused = true)]
async fn a_command_that_waits_for_a_registration_is_sent_to_and_recorded_for_the_new_stream() {
    let hub = Arc::new(AgentHub::new());
    let server = Uuid::new_v4();
    let (old, mut old_rx) = open(&hub, server).await;
    let (old_caller, _old_id) = in_flight(&hub, server, &mut old_rx).await;

    let (new_tx, mut new_rx) = mpsc::channel(16);
    let mut held = hub.connections.write().await;
    let late_caller = {
        let hub = hub.clone();
        tokio::spawn(async move { hub.send_command(server, 9, HashMap::new()).await })
    };
    settle().await;
    assert!(
        !late_caller.is_finished() && waiters(&hub).await == 1,
        "the sender waits for the registry: it has no waiter yet"
    );
    // what a registration does under its write lock
    held.insert(
        server,
        Registration {
            generation: old.generation + 100,
            tx: new_tx,
            cancel: tokio_util::sync::CancellationToken::new(),
            progress: Arc::new(AtomicU64::new(0)),
            nats: None,
        },
    );
    drop(held);
    // and right after it, with the lock released: the sweep of the generation it replaced
    assert_eq!(hub.fail_command_waiters(server, old.generation).await, 1);
    let answer = answer_at_once(old_caller, "the replaced generation").await;
    assert_eq!(answer.unwrap_err(), COMMAND_WAITER_DROPPED);

    let new_id = loop {
        match new_rx.recv().await {
            Some(Ok(grpc::ServerToAgent {
                payload: Some(grpc::server_to_agent::Payload::Command(command)),
            })) => break command.command_id,
            Some(_) => continue,
            None => panic!("the command did not go to the new stream"),
        }
    };
    assert!(old_rx.try_recv().is_err(), "nothing went to the old stream");
    assert!(!late_caller.is_finished());
    assert_eq!(
        waiters(&hub).await,
        1,
        "the new generation's waiter survived the sweep"
    );
    hub.deliver_command_result(&new_id, result_of(&new_id, "new"), server)
        .await;
    answer_at_once(late_caller, "the command of the new stream")
        .await
        .expect("delivered");
    assert_eq!(waiters(&hub).await, 0);
}

mod guard_qa_tests;
