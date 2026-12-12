pub mod client;
mod ingest_notice;
#[cfg(test)]
mod ingest_notice_tests;
pub mod reconnect;
pub mod renewal;
pub mod stream;

/// The contract messages, now generated into `crate::wire` (VEZHA-208 S0: the ports speak them
/// without importing the transport); this is the same module under its old name.
pub(crate) use crate::wire as proto;
