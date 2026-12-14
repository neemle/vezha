//! The 30 s policy refresh of a live agent stream against a database that swallows every
//! statement (VEZHA-173 TL; QA's leftover observation: "a stream whose DB is blackholed may never
//! deregister after the agent left").
//!
//! The stream's cleanup waits for the policy loop (`policy_task.await`), and the loop's database
//! steps had no bound, so a connection that is up and never answers held the loop, and with it the
//! registration of an agent that had gone, for as long as the database stayed silent. The steps of
//! a tick now run under `within_db_bound_on` (the helper of the VEZHA-251 enrolment bound): out of
//! time the TICK ends, the connection that did not answer is condemned, and the loop goes on to the
//! next tick. The database is the fake of `db_fault_harness`, so the test is in every `cargo test`.

use super::*;
use crate::PgPool;
use crate::db_fault_harness::FaultyPostgres;

/// The bound of a tick's database steps in this test (production: 15 s).
const BOUND: StdDuration = StdDuration::from_millis(400);

/// The runtime's clock moved by `by` and resumed at once: the interval of the loop fires, real I/O
/// goes on (the pattern of `agent_frames_tests::jump_clock`).
async fn jump_clock(by: StdDuration) {
    tokio::time::pause();
    tokio::time::advance(by).await;
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    tokio::time::resume();
}

async fn poll_until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..500 {
        if done() {
            return;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

/// Statements that are swallowed end the TICK at the bound and nothing else: the connection that
/// did not answer is replaced, the next tick runs (it reaches the database again), the loop does
/// not end by itself and ends at once when its stream does (the cleanup that waits for it is not
/// held). Planted failure: without the bound the first tick never returns, the cancelled loop
/// does not finish and the last assertion fails.
#[tokio::test]
async fn a_policy_tick_on_a_database_that_never_answers_ends_at_the_bound_and_the_loop_goes_on() {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let pool = PgPool::new(fake.url(), "vezha173").await.unwrap();
    let runtime =
        crate::bootstrap::config::open_agent_runtime(fake.url(), 4).expect("the agent runtime");
    let hub = AgentHub::new();
    let (tx, _agent_side) = mpsc::channel::<Result<grpc::ServerToAgent, Status>>(8);
    let cancel = tokio_util::sync::CancellationToken::new();
    let owner_out = tokio_util::sync::CancellationToken::new();
    let server = Uuid::new_v4();
    let accepted = fake.accepted();

    let policy_loop = tokio::spawn({
        let (runtime, hub, cancel, owner_out) = (
            runtime.clone(),
            hub.clone(),
            cancel.clone(),
            owner_out.clone(),
        );
        async move {
            run_policy_loop(
                &*runtime,
                &hub,
                server,
                1,
                None,
                None,
                &tx,
                cancel,
                owner_out,
                BOUND,
                &IngestGate::from_policy(1, &[]),
            )
            .await;
        }
    });
    // the loop has skipped its immediate first tick and waits for the 30 s one
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }

    // tick 1: the policy statement reaches the dead end and is given up at the bound
    jump_clock(StdDuration::from_secs(31)).await;
    poll_until("the policy statement to reach the dead end", || {
        fake.swallowed() >= 1
    })
    .await;
    tokio::time::sleep(BOUND + StdDuration::from_millis(1200)).await;
    assert!(
        !policy_loop.is_finished(),
        "a tick out of time ends the tick, not the loop"
    );
    assert!(
        !owner_out.is_cancelled(),
        "no verdict was read: no owner is out"
    );

    // the connection that did not answer is condemned: the next caller gets a new one
    let fresh = pool.get().await.expect("a new connection is made");
    assert_eq!(fake.accepted(), accepted + 1, "one new connection");
    drop(fresh);

    // tick 2 runs: the loop asks the database again (the swallowed count moves)
    let swallowed = fake.swallowed();
    jump_clock(StdDuration::from_secs(31)).await;
    poll_until("the next tick to reach the database", || {
        fake.swallowed() > swallowed
    })
    .await;
    tokio::time::sleep(BOUND + StdDuration::from_millis(1200)).await;
    assert!(!policy_loop.is_finished(), "still running after two ticks");

    // the stream ends: the loop ends at once and the cleanup that awaits it is not held
    cancel.cancel();
    tokio::time::timeout(StdDuration::from_secs(5), policy_loop)
        .await
        .expect("the loop ends when its stream does (an unbounded tick would still be waiting)")
        .expect("the loop did not panic");
}

/// The production wiring is where the ticket put it (a source check: nothing in a test run would
/// notice a bound that was left out of a step): both database steps of the loop go through the
/// helper and the loop is given the runtime's own bound.
#[test]
fn the_policy_loop_bounds_both_of_its_database_steps_with_the_runtimes_limit() {
    let grpc = crate::source_corpus::GRPC_MODES.replace("\r\n", "\n");
    let start = grpc.find("async fn run_policy_loop(").expect("the loop");
    let end = grpc[start..]
        .find("pub(crate) async fn compute_license_days(")
        .expect("the end of the loop")
        + start;
    let body = &grpc[start..end];
    assert_eq!(
        body.matches("within_bound(db_call_limit").count(),
        2,
        "the policy statement and the licence days are bounded"
    );
    assert!(
        body.find("resolve_server_policy(").unwrap() < body.find("compute_license_days(").unwrap()
    );
    assert!(
        grpc.contains("let db_call_limit = self.state.db_call_limit;")
            && grpc.contains("policy_db_limit,\n"),
        "the loop is started with the runtime's limit"
    );
}

/// VEZHA-1 TL review (F6 / F8), a source check like the one above: the pin of a live stream's
/// address (`write_pin`) is the LAST statement of the licence-days step (after
/// `compute_license_days`), runs only when the policy says a write can change something
/// (`pin_wanted`), and has a bound of its own inside the step's (`PIN_REFRESH_BOUND`), so a row
/// lock on the server makes the pin give up and the tick go on to send the PolicyUpdate.
#[test]
fn the_pin_of_a_refresh_comes_last_in_its_step_and_has_a_bound_of_its_own() {
    let grpc = crate::source_corpus::GRPC_MODES.replace("\r\n", "\n");
    let start = grpc.find("async fn run_policy_loop(").expect("the loop");
    let end = grpc[start..]
        .find("pub(crate) async fn compute_license_days(")
        .expect("the end of the loop")
        + start;
    let body = &grpc[start..end];
    let days = body
        .find("compute_license_days(")
        .expect("the licence days");
    let pin = body.find("write_pin(").expect("the pin");
    assert!(days < pin, "the pin is the last statement of the step");
    assert!(
        body.contains("crate::ip_stick::pin_wanted("),
        "no statement when nothing can change"
    );
    assert!(
        body.contains("tokio::time::timeout(bound, write_pin("),
        "the pin has its own bound"
    );
    assert!(
        body.contains("PIN_REFRESH_BOUND.min(db_call_limit / 2)"),
        "inside the step's bound, never above half of it"
    );
    // and the update is sent after the step
    assert!(pin < body.find("send_policy_update(").expect("the send"));
}

impl AgentHub {
    /// TEST ONLY: how many stop debounces are still pending (a debounce leaves the map AFTER its
    /// config push has been sent), so 0 means the hub owes no push to anybody. It lives in a child
    /// of the hub's module because it reads the private field and the module root is at its size
    /// baseline (the web-collector role test of the streaming tier waits on it).
    pub(crate) async fn pending_stop_debounces(&self) -> usize {
        self.stop_debounce.read().await.len()
    }

    /// TEST ONLY (VEZHA-36 O6c): how many viewers of all four on-demand features of `server_id` the hub holds right now. Read it
    /// BEFORE `pending_stop_debounces`: a leave takes the count down and registers its debounce under one hold of the debounce lock,
    /// so a reader that sees 0 here and then reads the map (which waits for that lock) finds the debounce of that leave. A viewer
    /// whose stream the server has not noticed to be closed yet is still counted: 0 here means every leave has reached the hub.
    pub(crate) async fn viewers_held(&self, server_id: Uuid) -> u32 {
        self.viewer_counts
            .read()
            .await
            .get(&server_id)
            .map_or(0, |counts| {
                [
                    &counts.processes,
                    &counts.containers,
                    &counts.services,
                    &counts.web_stats,
                ]
                .into_iter()
                .map(|counter| counter.load(Ordering::Relaxed))
                .sum()
            })
    }
}
