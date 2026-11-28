//! The one error every port shares: the port was never wired to an adapter.

use std::fmt;

/// A call reached a port that no adapter implements yet ([`crate::Ports::unwired`]). A bug in the composition root, not a
/// runtime condition: nothing in a correct build produces it once the adapter slices have replaced the placeholder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotWired {
    /// The port (`"event_bus"`, `"cache"`, ...).
    pub port: &'static str,
    /// The operation called on it (`"publish"`, ...).
    pub operation: &'static str,
}

impl fmt::Display for NotWired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "port `{}` is not wired to an adapter (operation `{}`)",
            self.port, self.operation
        )
    }
}

impl std::error::Error for NotWired {}
