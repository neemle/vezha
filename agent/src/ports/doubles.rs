//! Test doubles of the ports (VEZHA-208 S0): a `CommandExecutor` that records what it is given and
//! answers from a function, and a `MetricSink` that records the frames it is given and can close
//! after a number of them. Test code only; they obey the rule of the module (std, tokio sync, the
//! wire messages, the ports).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use super::command::{BoxFuture, CommandExecutor, LocalBoxFuture, Outcome, SessionFrame};
use super::metric::{MetricFrame, MetricSink, SinkClosed};
use crate::wire::Command;

type Answer = Box<dyn Fn(&Command) -> Outcome + Send + Sync>;

/// A `CommandExecutor` that answers every command with `answer(&command)` and records the commands,
/// the session frames and the number of `stop_all` calls.
pub struct SpyExecutor {
    answer: Answer,
    pub commands: Mutex<Vec<Command>>,
    pub frames: Mutex<Vec<SessionFrame>>,
    pub stops: AtomicUsize,
}

impl SpyExecutor {
    pub fn new(answer: impl Fn(&Command) -> Outcome + Send + Sync + 'static) -> Self {
        Self {
            answer: Box::new(answer),
            commands: Mutex::new(Vec::new()),
            frames: Mutex::new(Vec::new()),
            stops: AtomicUsize::new(0),
        }
    }

    /// An executor no command type of which is claimed.
    pub fn unhandled() -> Self {
        Self::new(|_| Outcome::Unhandled)
    }

    pub fn stop_calls(&self) -> usize {
        self.stops.load(Ordering::SeqCst)
    }
}

impl CommandExecutor for SpyExecutor {
    fn handle(&self, command: Command) -> LocalBoxFuture<'_, Outcome> {
        let outcome = (self.answer)(&command);
        self.commands
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(command);
        Box::pin(async move { outcome })
    }

    fn session_frame(&self, frame: SessionFrame) -> LocalBoxFuture<'_, ()> {
        self.frames
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(frame);
        Box::pin(async {})
    }

    fn stop_all(&self) -> LocalBoxFuture<'_, ()> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {})
    }
}

/// A `MetricSink` that keeps the frames it took; after `close_after` frames it answers `SinkClosed`.
#[derive(Default)]
pub struct RecordingSink {
    pub frames: Mutex<Vec<MetricFrame>>,
    close_after: Option<usize>,
}

impl RecordingSink {
    pub fn new() -> Self {
        Self {
            frames: Mutex::new(Vec::new()),
            close_after: None,
        }
    }

    /// A sink that takes `n` frames and is closed after them.
    pub fn closing_after(n: usize) -> Self {
        Self {
            frames: Mutex::new(Vec::new()),
            close_after: Some(n),
        }
    }

    pub fn taken(&self) -> Vec<MetricFrame> {
        self.frames
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl MetricSink for RecordingSink {
    fn publish(&self, frame: MetricFrame) -> BoxFuture<'_, Result<(), SinkClosed>> {
        let mut frames = self.frames.lock().unwrap_or_else(|e| e.into_inner());
        let result = match self.close_after {
            Some(n) if frames.len() >= n => Err(SinkClosed),
            _ => {
                frames.push(frame);
                Ok(())
            }
        };
        Box::pin(async move { result })
    }
}
