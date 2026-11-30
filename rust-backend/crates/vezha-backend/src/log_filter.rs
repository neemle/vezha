//! The log filter of the backend: `RUST_LOG`, with the targets that can log a PAYLOAD pinned to
//! `info` (VEZHA-207).
//!
//! `RUST_LOG=debug` is a normal thing to set while looking at a problem, and two libraries in the
//! tree answer it by logging what passes through them:
//!
//! * `tokio_postgres` (`query.rs`, through the `log` crate, which the subscriber installed by
//!   `tracing_subscriber::fmt().init()` forwards): at `debug` it logs every statement WITH its
//!   bound parameters ("executing statement ... with parameters: [...]"), so an `INSERT` of an
//!   audit row, a session, a telemetry sample or a password hash lands in the log;
//! * `tungstenite` (the WebSocket protocol under axum's `ws`): at `trace` it logs every received
//!   message and every frame it reads or writes ("Received message ...", "received frame ...",
//!   "writing frame ..."), and the terminal bytes of a browser session travel in exactly those
//!   frames.
//!
//! * `async_nats` (VEZHA-36 O1b QA): at `trace` its `connection` module logs every operation it reads, `read operation completed
//!   op=Message { sid, subject, payload: b"..", .. }`: the FULL PAYLOAD of every message the node receives (the terminal bytes
//!   of a browser session, the replies of a command, a config push; the `VZN1` envelope seals nothing from a reader, it is a MAC
//!   around the plain payload), and its `connector` logs the address it connects to at `debug`, with the user info of the URL.
//!   (The adapter hands the client a URL without user info, so the second is gone at the source; the first is only the pin.)
//!
//! So [`env_filter`] ALWAYS pins [`PAYLOAD_LOG_TARGETS`] at [`PAYLOAD_LOG_LEVEL`] on top of what
//! `RUST_LOG` says: `debug`, `trace`, `info,tokio_postgres=trace` or nothing at all all end with
//! those targets at `info`. At `info` neither library logs a payload (their `info` and above
//! events are connection errors and lifecycle lines), so nothing else is lost.
//!
//! **Precedence: ours wins.** A directive of `RUST_LOG` for a pinned target, or for a module below
//! it (`tokio_postgres::query=debug`: a MORE specific directive that `EnvFilter` would rank above
//! the target's own and so above ours), is dropped from the user's text before the pinned ones
//! are added ([`strip_pinned_directives`]). The way to read a payload is therefore not an
//! environment variable: it is a code change. That is on purpose: the variable is set on a
//! production host in a hurry, and its output goes to log files that are kept and shipped.
//!
//! Inspected and NOT pinned, because their events carry no payload: `tokio_tungstenite` (call
//! trace only: file and line of a poll), `h2` (the `Debug` of a data frame is its stream id and
//! flags; a headers frame logs no values), `hyper`, `tonic`, `tower_http`, `axum` and
//! `postgres_protocol` (no events at all). (`async_nats` was in this list until the O1b QA
//! found its `trace` line with the payload of every received message: it is pinned now.) A new
//! dependency that logs payloads goes into [`PAYLOAD_LOG_TARGETS`].
//!
//! Not changed: an invalid `RUST_LOG` still falls back to `info` as a whole (what
//! `EnvFilter::try_from_default_env` did), an unset one is `info`, and an empty one is what
//! `EnvFilter` makes of an empty text.
//!
//! A directive with a span or field filter (`[span{field=value}]=trace`, `target[span]=trace`) is
//! dropped too, whatever its target: it enables EVERY event inside a matching span, so a pinned
//! library called under an application span would log its payload again (found by VEZHA-207 QA
//! with the real libraries; the backend opens no span around such calls today, a request or
//! `#[instrument]` layer would).

use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::Directive;

/// The event targets that can log a payload at a verbose level (see the module doc). A directive
/// for one of them, or for a module below it, never comes from `RUST_LOG`.
pub const PAYLOAD_LOG_TARGETS: [&str; 3] = ["tokio_postgres", "tungstenite", "async_nats"];

/// The most these targets log, whatever `RUST_LOG` asks.
pub const PAYLOAD_LOG_LEVEL: &str = "info";

/// What `RUST_LOG` is when it is not set (or not valid).
const DEFAULT_DIRECTIVES: &str = "info";

/// The filter of the process for a `RUST_LOG` value (`None`: not set): the user's directives with
/// every pinned target forced to [`PAYLOAD_LOG_LEVEL`].
pub fn env_filter(rust_log: Option<&str>) -> EnvFilter {
    // what `EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"))` did:
    // an invalid value as a whole falls back to `info`
    let user_text = match rust_log {
        Some(text) if EnvFilter::try_new(text).is_ok() => text,
        _ => DEFAULT_DIRECTIVES,
    };
    let sanitized = strip_pinned_directives(user_text);
    let mut filter =
        EnvFilter::try_new(&sanitized).unwrap_or_else(|_| EnvFilter::new(DEFAULT_DIRECTIVES));
    for directive in pinned_directives() {
        // `add_directive` replaces a directive of the same target, and none is left above it
        filter = filter.add_directive(directive);
    }
    filter
}

/// The directives that are always on: `tokio_postgres=info`, `tungstenite=info`.
pub fn pinned_directives() -> Vec<Directive> {
    PAYLOAD_LOG_TARGETS
        .iter()
        .map(|target| {
            format!("{target}={PAYLOAD_LOG_LEVEL}")
                .parse()
                .expect("a pinned directive is a valid directive")
        })
        .collect()
}

/// `rust_log` without the directives that could lift the pin: those that name a pinned target or
/// a module below one, and those with a span or field filter at all.
/// A directive is `target[span{fields}]=level`; a bare level (`debug`) has no target and stays.
///
/// A span directive (`[span]=trace`, `my_crate[span]=trace`) is dropped whatever its target
/// (VEZHA-207 QA): its target is matched against the SPAN, and every event inside an entered
/// span that matches is enabled at the directive's level, whatever the target of the EVENT is,
/// so a pinned library called under an application span (a handler, a request) would log its
/// payload again. The cost is that a span-scoped `RUST_LOG` directive cannot be used at all.
pub fn strip_pinned_directives(rust_log: &str) -> String {
    split_directives(rust_log)
        .into_iter()
        .filter(|directive| !has_span_or_field_filter(directive) && !names_pinned_target(directive))
        .collect::<Vec<_>>()
        .join(",")
}

/// `target[span{fields}]=level`: the part in brackets is a span and/or field filter.
fn has_span_or_field_filter(directive: &str) -> bool {
    directive.contains('[')
}

/// A target that outranks the pin or equals it: `EnvFilter` matches a directive's target as a
/// PREFIX of the event's target and ranks the longer one first, so besides the name and the
/// modules below it (`tokio_postgres::query`) the name plus a colon (`tokio_postgres:`, a prefix
/// of every one of those events and longer than the pin) must go too. `tokio_postgres_extra` is
/// another crate (no event of the pinned ones starts with it) and stays; a SHORTER prefix
/// (`tokio`) ranks below the pin and stays.
fn names_pinned_target(directive: &str) -> bool {
    let target = directive_target(directive);
    PAYLOAD_LOG_TARGETS.iter().any(|pinned| {
        target == *pinned
            || target
                .strip_prefix(pinned)
                .is_some_and(|rest| rest.starts_with(':'))
    })
}

/// The target of one directive: the text before the first `=` or `[`, trimmed.
fn directive_target(directive: &str) -> &str {
    let end = directive.find(['=', '[']).unwrap_or(directive.len());
    directive[..end].trim()
}

/// The directives of a `RUST_LOG` text: split on the commas that are not inside a span filter
/// (`[span{a=1,b=2}]`).
fn split_directives(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut depth, mut start) = (0usize, 0usize);
    for (index, ch) in text.char_indices() {
        match ch {
            '[' | '{' => depth += 1,
            ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&text[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    parts
}
