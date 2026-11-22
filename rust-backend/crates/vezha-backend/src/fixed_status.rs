//! The one way the backend builds a gRPC error answer (VEZHA-253).
//!
//! An answer to an unauthenticated or agent caller must be a FIXED text: nothing of the error
//! behind it (a driver message, a host, a port, a connection string) and nothing of the request
//! may reach the wire (VEZHA-182, VEZHA-176). The constructors of `tonic::Status` take any
//! `Into<String>`, so `Status::internal(format!("... {e}"))` compiles and leaks; they are denied
//! by `clippy::disallowed_methods` in `rust-backend/clippy.toml`, and the only call left is the
//! one below, whose text is a `&'static str`: a `format!`, an error turned into text or any other
//! runtime value does not type-check. Log the error where it is handled (`db_status` is the
//! pattern) and answer with a literal.
//!
//! The wire answer is exactly the one the constructor it replaces builds: `Status::internal(t)` is
//! `Status::new(Code::Internal, t)` in tonic, and so on for each code.

use tonic::{Code, Status};

/// A `Status` with `code` and the fixed `text`.
#[expect(
    clippy::disallowed_methods,
    reason = "the one allowed construction of a Status: its text is a &'static str"
)]
pub(crate) fn fixed(code: Code, text: &'static str) -> Status {
    Status::new(code, text)
}
