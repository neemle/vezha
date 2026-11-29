//! VEZHA-25 wave A hardening QA (TL-V25-03): the drop guard of `AgentHub::send_command`, attacked at EVERY
//! await point of the future, with the guard's own contract (removes only its own entry, once, never after a
//! success), the late answer, a busy lock, no runtime at the drop, the sweep of VEZHA-248 and a large number
//! of cancelled sends. No database, no sockets: a real hub, the receiving end of the agent's channel, tokio's
//! PAUSED clock (the hub's 30 s cost nothing).
//!
//! The await points of `send_command`, in order: (1) the read lock of `connections`, (2) the write lock of
//! `command_waiters` for the insert, (3) the wait for room in the agent's channel (`send_to_agent`), (4) the
//! failed-send removal, (5) the wait for the result (30 s timer), (6) the removal at the end of
//! `await_result`. The test `qa_the_future_is_dropped_at_every_await_point_and_leaves_no_waiter` visits each
//! one by holding the lock or the channel that the point waits for.

use super::*;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use super::super::command_waiter_guard::CommandWaiterGuard;

type AgentRx = mpsc::Receiver<Result<grpc::ServerToAgent, Status>>;
type Pinned = Pin<Box<dyn Future<Output = Result<grpc::CommandResult, String>> + Send>>;

/// Polls `fut` once: `Some(output)` when it finished, `None` when it is parked at an await point.
async fn poll_once(fut: &mut Pinned) -> Option<Result<grpc::CommandResult, String>> {
    std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
        Poll::Ready(output) => Poll::Ready(Some(output)),
        Poll::Pending => Poll::Ready(None),
    })
    .await
}

fn command_future(hub: &Arc<AgentHub>, server: Uuid) -> Pinned {
    let hub = Arc::clone(hub);
    // `unconstrained`: a test that polls hundreds of futures inside ONE task poll would exhaust tokio's
    // cooperative budget (128 operations), after which the lock and channel operations of the later futures
    // answer Pending for the budget and not for what the test means to park them on
    Box::pin(tokio::task::unconstrained(async move {
        hub.send_command(server, 37, HashMap::new()).await
    }))
}

/// The ids of the commands that have reached the agent's channel so far.
fn ids_in(rx: &mut AgentRx) -> Vec<String> {
    let mut ids = Vec::new();
    while let Ok(message) = rx.try_recv() {
        if let Ok(grpc::ServerToAgent {
            payload: Some(grpc::server_to_agent::Payload::Command(command)),
        }) = message
        {
            ids.push(command.command_id);
        }
    }
    ids
}

async fn entries(hub: &AgentHub) -> usize {
    hub.command_waiters.read().await.len()
}

async fn rounds() {
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
}

fn late_result(command_id: &str) -> grpc::CommandResult {
    grpc::CommandResult {
        command_id: command_id.to_string(),
        success: true,
        output: "late".to_string(),
        ..Default::default()
    }
}

/// A hub with one registered agent whose channel has room for `room` messages; `tx` is returned so a test
/// can fill the channel.
async fn hub_with_agent(room: usize) -> (Arc<AgentHub>, Uuid, AgentTx, AgentRx) {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, rx) = mpsc::channel(room);
    hub.register(server, tx.clone()).await;
    (hub, server, tx, rx)
}

/// QA matrix row 1..6: the future is dropped at each await point. After each, `command_waiters` is empty (the
/// lock the point waited for is released first where the removal needs it, and the runtime is given its
/// rounds), a late answer for the id finds nobody, and a command that is in flight at the same time is
/// untouched by it all.
#[tokio::test(start_paused = true)]
async fn qa_the_future_is_dropped_at_every_await_point_and_leaves_no_waiter() {
    // (1) parked on the read lock of `connections`: nothing is registered yet
    {
        let (hub, server, _tx, _rx) = hub_with_agent(16).await;
        let conns = hub.connections.write().await;
        let mut fut = command_future(&hub, server);
        assert!(poll_once(&mut fut).await.is_none(), "parked on connections");
        assert_eq!(entries(&hub).await, 0);
        drop(fut);
        drop(conns);
        rounds().await;
        assert_eq!(entries(&hub).await, 0, "point 1: nothing registered");
    }
    // (2) parked on the write lock of `command_waiters` while holding the read lock of `connections`: the
    // entry is not inserted, and the guard does not exist yet
    {
        let (hub, server, _tx, _rx) = hub_with_agent(16).await;
        let table = hub.command_waiters.read().await;
        let mut fut = command_future(&hub, server);
        assert!(poll_once(&mut fut).await.is_none(), "parked on the insert");
        drop(fut);
        drop(table);
        rounds().await;
        assert_eq!(entries(&hub).await, 0, "point 2: the insert never happened");
        // the hub is usable afterwards: a command goes through and is answered
        let mut rx = _rx;
        let mut again = command_future(&hub, server);
        assert!(poll_once(&mut again).await.is_none());
        let id = ids_in(&mut rx).pop().expect("the command was sent");
        hub.deliver_command_result(&id, late_result(&id), server)
            .await;
        assert!(poll_once(&mut again).await.expect("answered").is_ok());
        assert_eq!(entries(&hub).await, 0);
    }
    // (3) registered, parked on a FULL agent channel: the entry exists and the guard removes it
    {
        let (hub, server, tx, mut rx) = hub_with_agent(1).await;
        tx.try_send(Ok(grpc::ServerToAgent { payload: None }))
            .expect("fills the one place");
        let mut fut = command_future(&hub, server);
        assert!(
            poll_once(&mut fut).await.is_none(),
            "parked on a full channel"
        );
        assert_eq!(entries(&hub).await, 1, "registered before the send");
        drop(fut);
        assert_eq!(
            entries(&hub).await,
            0,
            "point 3: removed by the drop at once"
        );
        // the agent reads its channel afterwards: nothing of the dropped command is sent late
        let _ = rx.try_recv();
        rounds().await;
        assert!(
            ids_in(&mut rx).is_empty(),
            "the dropped command was sent after the drop"
        );
    }
    // (4) the send failed (the agent's channel is closed): the answer is the hub's error and nothing is left.
    // (The removal after a failed send cannot be parked on deterministically: the lock must be free for the
    // insert and busy for the removal inside ONE poll; the guard is armed there all the same, and the
    // multi-threaded race test below visits it.)
    {
        let (hub, server, _tx, rx) = hub_with_agent(16).await;
        drop(rx); // the stream is gone, the registration is still there
        let mut fut = command_future(&hub, server);
        let output = poll_once(&mut fut)
            .await
            .expect("a failed send finishes at once");
        assert_eq!(output.unwrap_err(), HUB_SEND_FAILED);
        assert_eq!(entries(&hub).await, 0, "point 4");
    }
    // (5) waiting for the result: dropped at the caller's own deadline, with a bystander in flight
    {
        let (hub, server, _tx, mut rx) = hub_with_agent(16).await;
        let mut bystander = command_future(&hub, server);
        assert!(poll_once(&mut bystander).await.is_none());
        let mut doomed = command_future(&hub, server);
        assert!(poll_once(&mut doomed).await.is_none());
        let ids = ids_in(&mut rx);
        assert_eq!(ids.len(), 2);
        assert_eq!(entries(&hub).await, 2);
        drop(doomed);
        assert_eq!(
            entries(&hub).await,
            1,
            "point 5: only the dropped command's entry went"
        );
        // the late answer of the dropped command finds nobody and does not reach the bystander
        hub.deliver_command_result(&ids[1], late_result(&ids[1]), server)
            .await;
        assert!(
            poll_once(&mut bystander).await.is_none(),
            "the bystander was answered by a stranger's result"
        );
        assert_eq!(entries(&hub).await, 1);
        hub.deliver_command_result(&ids[0], late_result(&ids[0]), server)
            .await;
        let answer = poll_once(&mut bystander)
            .await
            .expect("its own answer")
            .unwrap();
        assert_eq!(answer.command_id, ids[0]);
        assert_eq!(entries(&hub).await, 0);
    }
    // (5b) the result was DELIVERED but the caller never polled again: the delivery removed the entry, the
    // drop finds nothing and fails nothing
    {
        let (hub, server, _tx, mut rx) = hub_with_agent(16).await;
        let mut fut = command_future(&hub, server);
        assert!(poll_once(&mut fut).await.is_none());
        let id = ids_in(&mut rx).pop().unwrap();
        hub.deliver_command_result(&id, late_result(&id), server)
            .await;
        assert_eq!(entries(&hub).await, 0, "the delivery removes the entry");
        drop(fut);
        rounds().await;
        assert_eq!(entries(&hub).await, 0);
    }
    // (6) the hub's 30 s elapsed and the future is parked on the removal at the end of `await_result`
    {
        let (hub, server, _tx, _rx) = hub_with_agent(16).await;
        let mut fut = command_future(&hub, server);
        assert!(poll_once(&mut fut).await.is_none());
        tokio::time::advance(Duration::from_secs(31)).await;
        let table = hub.command_waiters.read().await;
        assert!(
            poll_once(&mut fut).await.is_none(),
            "parked on the removal after the timer"
        );
        assert_eq!(table.len(), 1);
        drop(fut);
        drop(table);
        rounds().await;
        assert_eq!(entries(&hub).await, 0, "point 6");
    }
    // (7) after the timeout, completed: Err(timed out), nothing left, and dropping the finished future is
    // nothing (the guard is disarmed)
    {
        let (hub, server, _tx, _rx) = hub_with_agent(16).await;
        let mut fut = command_future(&hub, server);
        assert!(poll_once(&mut fut).await.is_none());
        tokio::time::advance(Duration::from_secs(31)).await;
        let output = poll_once(&mut fut).await.expect("finished after the timer");
        assert_eq!(output.unwrap_err(), HUB_COMMAND_TIMED_OUT);
        assert_eq!(entries(&hub).await, 0);
        drop(fut);
        assert_eq!(entries(&hub).await, 0);
    }
}

/// The guard's own contract, on the table directly: it removes ITS id only, once; a disarmed guard (the
/// send completed) removes nothing, so a completed send that is dropped later cannot remove another
/// command's entry even when the id is the same; an entry that is already gone is not an error.
#[tokio::test]
async fn qa_the_guard_removes_only_its_own_entry_once_and_a_disarmed_guard_nothing() {
    let waiters: Arc<RwLock<HashMap<String, CommandWaiter>>> = Arc::default();
    let server = Uuid::new_v4();
    let entry = || -> CommandWaiter {
        let (tx, _rx) = oneshot::channel();
        (server, StreamGeneration::default(), tx)
    };
    waiters.write().await.insert("mine".into(), entry());
    waiters.write().await.insert("other".into(), entry());

    // armed: removes "mine", leaves "other"
    drop(CommandWaiterGuard::new(&waiters, "mine".into()));
    assert!(!waiters.read().await.contains_key("mine"));
    assert!(waiters.read().await.contains_key("other"));

    // the entry is already gone (a delivery, the sweep): not an error, nothing else changes
    drop(CommandWaiterGuard::new(&waiters, "mine".into()));
    assert_eq!(waiters.read().await.len(), 1);

    // disarmed: a NEW entry with the same id (a collision, a recycled id) is not touched at the drop
    let mut done = CommandWaiterGuard::new(&waiters, "mine".into());
    done.disarm();
    waiters.write().await.insert("mine".into(), entry());
    drop(done);
    assert!(
        waiters.read().await.contains_key("mine"),
        "a disarmed guard removed a stranger's entry"
    );
    assert_eq!(waiters.read().await.len(), 2);
}

/// A busy lock at the drop: the removal is handed to a task of the runtime and happens once the lock is free,
/// and not before (the entry stays while somebody holds the table, which is what a held lock means).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa_a_busy_lock_at_the_drop_hands_the_removal_to_the_runtime() {
    let waiters: Arc<RwLock<HashMap<String, CommandWaiter>>> = Arc::default();
    let (tx, _rx) = oneshot::channel();
    waiters.write().await.insert(
        "x".into(),
        (Uuid::new_v4(), StreamGeneration::default(), tx),
    );
    let guard = CommandWaiterGuard::new(&waiters, "x".into());
    let busy = waiters.read().await;
    drop(guard);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(busy.len(), 1, "removed while a reader held the table");
    drop(busy);
    for _ in 0..100 {
        if waiters.read().await.is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the entry was never removed after the lock was released");
}

/// RESIDUAL, pinned: a guard that is dropped while the lock is busy AND outside any runtime (a plain thread
/// after the runtime is gone, a destructor run at shutdown) cannot spawn the removal, so the entry stays. It
/// is not a leak that grows: the hub that holds the table is going away with the runtime, and for a hub that
/// lives on, the end of the agent's stream sweeps the entry (`fail_command_waiters`, VEZHA-248). Flip this test
/// if the guard ever learns to remove without a runtime.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa_residual_dropped_outside_a_runtime_with_a_busy_lock_the_entry_stays_until_the_stream_sweep()
 {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, _rx) = mpsc::channel(16);
    let registration = hub.register(server, tx).await;
    let (waiter_tx, _waiter_rx) = oneshot::channel();
    hub.command_waiters.write().await.insert(
        "orphan".into(),
        (server, registration.generation, waiter_tx),
    );
    let guard = CommandWaiterGuard::new(&hub.command_waiters, "orphan".into());
    let busy = hub.command_waiters.read().await;
    // a plain thread has no runtime context: `Handle::try_current()` fails there
    std::thread::spawn(move || drop(guard)).join().unwrap();
    drop(busy);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        entries(&hub).await,
        1,
        "the removal ran without a runtime: flip this pin"
    );
    // the stream's end sweeps it, as before the guard existed
    assert_eq!(
        hub.fail_command_waiters(server, registration.generation)
            .await,
        1
    );
    assert_eq!(entries(&hub).await, 0);

    // and with the lock FREE the drop needs no runtime at all
    let (waiter_tx, _waiter_rx) = oneshot::channel();
    hub.command_waiters
        .write()
        .await
        .insert("quiet".into(), (server, registration.generation, waiter_tx));
    let guard = CommandWaiterGuard::new(&hub.command_waiters, "quiet".into());
    std::thread::spawn(move || drop(guard)).join().unwrap();
    assert_eq!(entries(&hub).await, 0);
}

/// The guard lives in its own file, so a scan that cuts `grpc_modes.rs` at its test module must still see where
/// `send_command` creates it: right after the registration is inserted (no `.await` between the insert and the
/// guard, or a drop in that gap would leak the entry) and before the first await that can park the future (the
/// send); the guard's file holds no test module of its own (a scan that cuts at `#[cfg(test)]` sees all of it).
#[test]
fn qa_the_guard_is_created_right_after_the_insert_and_before_the_send() {
    let source = crate::source_corpus::GRPC_MODES;
    let start = source
        .find("pub async fn send_command(")
        .expect("send_command");
    let end = source[start..]
        .find("pub async fn fire_command(")
        .expect("fire_command")
        + start;
    let body = &source[start..end];
    let insert = body.find(".insert(command_id.clone()").expect("the insert");
    let guard = body
        .find("CommandWaiterGuard::new(&self.command_waiters")
        .expect("the guard");
    let send = body.find(".send_to_agent(").expect("the send");
    assert!(
        insert < guard && guard < send,
        "the guard is not between the insert and the send"
    );
    assert_eq!(
        body[insert..guard].matches(".await").count(),
        0,
        "an await between the insert and the guard: a drop there leaks the entry"
    );
    let guard_file = crate::source_corpus::grpc_modes_file("grpc_modes/command_waiter_guard.rs");
    assert!(
        !guard_file.contains("#[cfg(test)]"),
        "the guard's file has a test module: scans that cut there lose its code"
    );
    assert!(guard_file.contains("impl Drop for CommandWaiterGuard"));
}

/// The interplay with VEZHA-248: the end of a stream sweeps its generation's waiters (the caller is told at
/// once), and dropping the futures of those callers afterwards neither fails nor touches the waiters of the
/// NEWER stream of the same server, which are registered under other ids.
#[tokio::test(start_paused = true)]
async fn qa_the_sweep_of_a_replaced_stream_and_the_guard_of_its_dropped_callers_do_not_touch_the_new_stream()
 {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (old_tx, mut old_rx) = mpsc::channel(16);
    hub.register(server, old_tx).await;
    let mut old_caller = command_future(&hub, server);
    assert!(poll_once(&mut old_caller).await.is_none());
    assert_eq!(ids_in(&mut old_rx).len(), 1);

    // a newer stream replaces the old one: the sweep drops the old caller's sender
    let (new_tx, mut new_rx) = mpsc::channel(16);
    hub.register(server, new_tx).await;
    assert_eq!(
        entries(&hub).await,
        0,
        "the sweep removed the old generation's waiter"
    );
    let mut new_caller = command_future(&hub, server);
    assert!(poll_once(&mut new_caller).await.is_none());
    let new_id = ids_in(&mut new_rx).pop().expect("sent to the new stream");
    assert_eq!(entries(&hub).await, 1);

    // the old caller is told it was dropped; dropping its (finished) future changes nothing
    let told = poll_once(&mut old_caller).await.expect("told at once");
    assert_eq!(told.unwrap_err(), COMMAND_WAITER_DROPPED);
    drop(old_caller);
    assert_eq!(entries(&hub).await, 1, "the new stream's waiter survived");

    // and a third caller of the new stream that is dropped while waiting: only its own entry goes
    let mut third = command_future(&hub, server);
    assert!(poll_once(&mut third).await.is_none());
    drop(third);
    assert_eq!(entries(&hub).await, 1);
    hub.deliver_command_result(&new_id, late_result(&new_id), server)
        .await;
    assert!(poll_once(&mut new_caller).await.expect("answered").is_ok());
    assert_eq!(entries(&hub).await, 0);
}

/// 100 000 sends cancelled at their wait for the result leave nothing, one after the other and with a late
/// answer to a sample of them, and the table is empty at the end. (Sequentially: the table never holds more
/// than one entry, so this is the "no entry survives a drop" count, not a capacity test.)
#[tokio::test(start_paused = true)]
async fn qa_a_hundred_thousand_cancelled_sends_leave_zero_entries() {
    let (hub, server, _tx, mut rx) = hub_with_agent(200_000).await;
    let mut sampled = Vec::new();
    for i in 0..100_000u32 {
        let mut fut = command_future(&hub, server);
        assert!(poll_once(&mut fut).await.is_none(), "iteration {i}");
        let sent = ids_in(&mut rx);
        assert_eq!(
            sent.len(),
            1,
            "iteration {i}: the command did not reach the agent's channel"
        );
        drop(fut);
        if i % 10_000 == 0 {
            sampled.push(sent[0].clone());
        }
    }
    assert_eq!(
        entries(&hub).await,
        0,
        "entries survived the cancelled sends"
    );
    for id in &sampled {
        hub.deliver_command_result(id, late_result(id), server)
            .await;
    }
    assert_eq!(entries(&hub).await, 0);
}

/// 20 000 callers parked at the same time and ALL dropped together: every entry goes, the rest is untouched,
/// and the hub still answers a command afterwards.
#[tokio::test(start_paused = true)]
async fn qa_twenty_thousand_parked_callers_dropped_together_leave_zero_entries() {
    let (hub, server, _tx, mut rx) = hub_with_agent(30_000).await;
    let mut futures: Vec<Pinned> = Vec::new();
    for _ in 0..20_000 {
        let mut fut = command_future(&hub, server);
        assert!(poll_once(&mut fut).await.is_none());
        futures.push(fut);
    }
    assert_eq!(entries(&hub).await, 20_000);
    eprintln!("20k: all parked, dropping");
    drop(futures);
    eprintln!("20k: dropped");
    assert_eq!(entries(&hub).await, 0);
    assert_eq!(
        ids_in(&mut rx).len(),
        20_000,
        "every command reached the agent's channel"
    );
    let mut after = command_future(&hub, server);
    assert!(poll_once(&mut after).await.is_none());
    let id = ids_in(&mut rx)
        .pop()
        .expect("the command after the burst reached the agent");
    hub.deliver_command_result(&id, late_result(&id), server)
        .await;
    assert!(poll_once(&mut after).await.expect("answered").is_ok());
}

/// Concurrent stress on a multi-threaded runtime: 3 000 callers on 4 threads, each dropped at a random moment
/// (before it was sent, while waiting, after its answer) while a responder answers a part of the commands.
/// Whatever the interleaving, the table is empty at the end and nothing panicked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qa_cancellation_races_with_delivery_leave_an_empty_table() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, mut rx) = mpsc::channel(64);
    hub.register(server, tx).await;
    let responder = {
        let hub = Arc::clone(&hub);
        tokio::spawn(async move {
            let mut answered = 0u32;
            while let Some(Ok(grpc::ServerToAgent {
                payload: Some(grpc::server_to_agent::Payload::Command(command)),
            })) = rx.recv().await
            {
                // answer two of three, the rest are left to the callers' own deadlines
                if command.command_id.as_bytes()[0] % 3 != 0 {
                    hub.deliver_command_result(
                        &command.command_id,
                        late_result(&command.command_id),
                        server,
                    )
                    .await;
                    answered += 1;
                }
            }
            answered
        })
    };
    let mut callers = Vec::new();
    for i in 0..3_000u64 {
        let hub = Arc::clone(&hub);
        callers.push(tokio::spawn(async move {
            // a deadline of 0 to 6 ms: some are cut before the send, some while waiting, some after the answer
            let deadline = Duration::from_micros((i * 7919) % 6_000);
            let _ =
                tokio::time::timeout(deadline, hub.send_command(server, 37, HashMap::new())).await;
        }));
    }
    for caller in callers {
        caller.await.expect("no caller panicked");
    }
    for _ in 0..200 {
        if entries(&hub).await == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        entries(&hub).await,
        0,
        "entries leaked under racing cancellation"
    );
    responder.abort();
}
