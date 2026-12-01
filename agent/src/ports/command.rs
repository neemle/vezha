//! The command port: what the stream loop hands a command from the backend to (VEZHA-208 S0).
//!
//! The loop (`grpc/stream.rs`) reads a frame, and for a `Command` calls
//! [`CommandExecutor::handle`]; the executor finds the handler of the command's family
//! (docker, web forensics, directory watches, file commands, upgrade, terminal / VNC sessions) and
//! says what happened as an [`Outcome`]. What the loop does with each outcome is fixed and lives in
//! one place: it sends a reply, or spawns the deferred work and sends the reply when it is ready.
//! A handler never sees the outbound channel of the stream (the session managers of the terminal
//! and VNC families keep their own, for the frames they stream on their own).

use std::future::Future;
use std::pin::Pin;

use crate::wire::{Command, CommandResult, CommandType, TerminalData, VncData};

/// A boxed future that can run on any thread: the deferred work of a command, which the loop spawns,
/// and the calls of the metric port, which a spawned loop makes.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A boxed future that stays on the task that awaits it: the calls of the command port, which the
/// message loop awaits in line (the session managers of the terminal family hold a non-`Send`
/// error across an await, as they always did, so the loop is not a spawned task).
pub type LocalBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// What handling one command came to.
pub enum Outcome {
    /// No handler claims the command type. The command is skipped without an answer, as the
    /// message loop always did for the types the agent never implemented (the backend waits out
    /// its command budget).
    Unhandled,
    /// The command was handled and has no `CommandResult` to send now: the terminal and VNC
    /// families answer with the frames of their own stream.
    Done,
    /// The answer is ready: the loop sends it, in line (the loop does not read the next frame
    /// before the send returns, as before).
    Reply(CommandResult),
    /// The work was accepted and runs apart from the loop: the loop spawns the future and sends
    /// its result when it comes. `None` is "nothing to send".
    Deferred(BoxFuture<'static, Option<CommandResult>>),
}

impl std::fmt::Debug for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Outcome::Unhandled => f.write_str("Unhandled"),
            Outcome::Done => f.write_str("Done"),
            Outcome::Reply(r) => f.debug_tuple("Reply").field(r).finish(),
            Outcome::Deferred(_) => f.write_str("Deferred(..)"),
        }
    }
}

/// A frame of an interactive session that is not a command: input and resize of a terminal, input
/// of a remote desktop.
#[derive(Debug, Clone)]
pub enum SessionFrame {
    Terminal(TerminalData),
    Vnc(VncData),
}

/// One family of commands. The registry (`adapters::commands`) asks each handler in turn whether
/// it claims a command type; at most one handler may claim a type.
pub trait CommandHandler: Send + Sync {
    /// The name of the family (for logs and for the tests that pin which family owns a type).
    fn family(&self) -> &'static str;

    /// The command types of this family.
    fn handles(&self, command_type: CommandType) -> bool;

    /// Handle a command of a type this handler claims. The parameters are read here, the work is
    /// either done in line ([`Outcome::Reply`], [`Outcome::Done`]) or handed back as
    /// [`Outcome::Deferred`].
    fn handle(&self, command: Command) -> LocalBoxFuture<'_, Outcome>;

    /// A frame of an interactive session. Only the handlers that own sessions act on it.
    fn session_frame<'a>(&'a self, _frame: &'a SessionFrame) -> LocalBoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// The stream ended: stop whatever this handler started for it.
    fn stop_all(&self) -> LocalBoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// The port of the stream loop: commands and session frames in, outcomes out.
pub trait CommandExecutor: Send + Sync {
    /// Find the handler of the command's type and run it; [`Outcome::Unhandled`] when none claims it.
    fn handle(&self, command: Command) -> LocalBoxFuture<'_, Outcome>;

    /// Pass a session frame on to the handler that owns the session.
    fn session_frame(&self, frame: SessionFrame) -> LocalBoxFuture<'_, ()>;

    /// The stream ended (closed, evicted, failed): stop every session of it.
    fn stop_all(&self) -> LocalBoxFuture<'_, ()>;
}
