//! A hand-written executor for the in-memory doubles and the contract suites, so that this crate needs no async runtime.
//! The doubles never wait on a timer or a socket: a future is pending only until another future of the same test makes
//! progress, so a single-threaded park / unpark loop is enough. An adapter's own tests run the same suites on their
//! runtime (`#[tokio::test]`) and never see this module.

use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::Duration;

struct ThreadWaker {
    thread: Thread,
    woken: AtomicBool,
}

impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.woken.store(true, Ordering::SeqCst);
        self.thread.unpark();
    }
}

/// How many one-second parks without a wake-up `block_on` tolerates before it declares the future stuck.
const STUCK_AFTER_PARKS: u32 = 30;

/// Runs `future` to completion on the current thread.
///
/// # Panics
/// When the future makes no progress for about `STUCK_AFTER_PARKS` seconds (a test that waits for a message nobody
/// sends fails instead of hanging).
pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let signal = Arc::new(ThreadWaker {
        thread: thread::current(),
        woken: AtomicBool::new(false),
    });
    let waker = Waker::from(signal.clone());
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
        let mut parks = 0;
        while !signal.woken.swap(false, Ordering::SeqCst) {
            thread::park_timeout(Duration::from_secs(1));
            parks += 1;
            assert!(
                parks < STUCK_AFTER_PARKS,
                "block_on: the future was not woken for {STUCK_AFTER_PARKS} s: a test is waiting for something nobody does"
            );
        }
    }
}

/// Polls two futures together until both are done (the `join!` of a runtime, which this crate does not have).
pub async fn join2<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let mut a = pin!(a);
    let mut b = pin!(b);
    let mut out_a = None;
    let mut out_b = None;
    std::future::poll_fn(move |cx| {
        poll_once(a.as_mut(), &mut out_a, cx);
        poll_once(b.as_mut(), &mut out_b, cx);
        match (out_a.take(), out_b.take()) {
            (Some(x), Some(y)) => Poll::Ready((x, y)),
            (x, y) => {
                out_a = x;
                out_b = y;
                Poll::Pending
            }
        }
    })
    .await
}

/// Polls every future of `futures` together until all are done and returns their outputs in the order given (a runtime-free
/// `join_all`). The futures of one test that talk to the same server make their statements at the same time.
pub async fn join_all<F: Future>(futures: Vec<F>) -> Vec<F::Output> {
    let mut futures: Vec<Pin<Box<F>>> = futures.into_iter().map(Box::pin).collect();
    let mut out: Vec<Option<F::Output>> = futures.iter().map(|_| None).collect();
    std::future::poll_fn(move |cx| {
        for (future, slot) in futures.iter_mut().zip(out.iter_mut()) {
            poll_once(future.as_mut(), slot, cx);
        }
        if out.iter().all(Option::is_some) {
            Poll::Ready(
                out.iter_mut()
                    .map(|slot| slot.take().expect("every future is done"))
                    .collect(),
            )
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Polls `main` and `side` together and returns `main`'s output as soon as `main` is done; `side` is dropped then, finished
/// or not. For a helper that plays the other end of a call (a responder): if the call fails, the helper must not keep the
/// test waiting for a message that will never come.
pub async fn run_alongside<A: Future, B: Future>(main: A, side: B) -> A::Output {
    let mut main = pin!(main);
    let mut side = pin!(side);
    let mut side_done = false;
    std::future::poll_fn(move |cx| {
        if let Poll::Ready(out) = main.as_mut().poll(cx) {
            return Poll::Ready(out);
        }
        if !side_done && side.as_mut().poll(cx).is_ready() {
            side_done = true;
        }
        Poll::Pending
    })
    .await
}

/// Lets the other futures of a `join2` / `run_alongside` run once before this one goes on (a runtime-free `yield_now`).
pub async fn yield_now() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

/// Polls `future` once with a waker that does nothing and reports whether it is still pending, then drops it. For a contract
/// line of the form "this has not happened (yet)" about a future that completes only when something is done to the double.
pub fn is_pending<F: Future>(future: F) -> bool {
    let mut cx = Context::from_waker(Waker::noop());
    let mut future = pin!(future);
    future.as_mut().poll(&mut cx).is_pending()
}

fn poll_once<F: Future>(mut f: Pin<&mut F>, slot: &mut Option<F::Output>, cx: &mut Context<'_>) {
    if slot.is_none()
        && let Poll::Ready(v) = f.as_mut().poll(cx)
    {
        *slot = Some(v);
    }
}
