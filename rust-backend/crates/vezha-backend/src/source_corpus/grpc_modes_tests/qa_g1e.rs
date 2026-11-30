//! VEZHA-37 G1e QA: the VISIBILITY of the two children the slice cut, pinned.
//!
//! Nothing read a visibility before: the 12 + 11 `pub(super)` words of cuts (b) and (a) were audited by hand and by the
//! compiler (a name that is too NARROW is an error; one that is too WIDE is not). A plant that widened one (`pub(super)`
//! to `pub(crate)`, or to `pub`) was green in every gate (G1e review, plants V1). For `util` the root's glob is a plain
//! private `use`, so a wider item reaches nothing more; for `agent_stream` the glob is `pub(crate) use agent_stream::*;`,
//! so an item made `pub(crate)` in the child IS then a name of the whole crate (`crate::grpc_modes::handle_agent_message`),
//! a reach the code had never had (before the cut every one of these was private to the root and its descendants). This
//! test states the audited visibility of every top-level item of the two files, so a change of it is a decision.
//!
//! VEZHA-37 G1f (cut c) extends it to `grpc_modes/services.rs` (`pub(crate) use services::*;`): the top-level items AND the
//! members below them (the `state` field and the two `do_*_with_otp` methods of `EnrollmentGrpcService`, which the
//! head-only reader cannot see).

use super::*;

/// `"<visibility> <kind> <name>"` for every top-level item of the production text of `source`, sorted: the visibility is
/// `private`, `pub(super)`, `pub(crate)`, `pub(in ..)` or `pub`; the kind is the item keyword (qualifiers `async`,
/// `unsafe`, `const`, `extern` skipped, a function is `fn`); an `impl` has no name and reads `impl`; a `use` reads its
/// first path segment.
fn visibility_of_items(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    for item in top_level_items(source) {
        let head = item.head.trim();
        let (visibility, rest) = match head.strip_prefix("pub") {
            Some(after) => {
                let after = after.trim_start();
                match after.strip_prefix('(') {
                    Some(inner) => match inner.split_once(')') {
                        Some((word, tail)) => (format!("pub({})", word.trim()), tail.trim_start()),
                        None => ("pub(?)".to_string(), after),
                    },
                    None => ("pub".to_string(), after),
                }
            }
            None => ("private".to_string(), head),
        };
        let mut rest = rest;
        while let Some(tail) = ["async ", "unsafe ", "default ", "extern ", "safe "]
            .iter()
            .find_map(|word| rest.strip_prefix(word))
        {
            rest = tail.trim_start();
            // the ABI literal of `extern "C" fn` is blanked to spaces between its quotes by now
            if let Some(after_abi) = rest.strip_prefix('"')
                && let Some((_, tail)) = after_abi.split_once('"')
            {
                rest = tail.trim_start();
            }
        }
        // `const` qualifies a function when `fn` follows, otherwise it is the item keyword
        if let Some(tail) = rest.strip_prefix("const ")
            && (tail.trim_start().starts_with("fn ") || tail.trim_start().starts_with("unsafe "))
        {
            rest = tail.trim_start();
            while let Some(tail) = rest.strip_prefix("unsafe ") {
                rest = tail.trim_start();
            }
        }
        let word = |kind: &str| {
            let tail = rest.strip_prefix(kind).expect("the keyword");
            let name: String = tail
                .trim_start()
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            name
        };
        let entry = if rest.starts_with("fn ") {
            format!("{visibility} fn {}", word("fn "))
        } else if rest.starts_with("struct ") {
            format!("{visibility} struct {}", word("struct "))
        } else if rest.starts_with("enum ") {
            format!("{visibility} enum {}", word("enum "))
        } else if rest.starts_with("static ") {
            format!("{visibility} static {}", word("static "))
        } else if rest.starts_with("const ") {
            format!("{visibility} const {}", word("const "))
        } else if rest.starts_with("type ") {
            format!("{visibility} type {}", word("type "))
        } else if rest.starts_with("trait ") {
            format!("{visibility} trait {}", word("trait "))
        } else if rest.starts_with("mod ") {
            format!("{visibility} mod {}", word("mod "))
        } else if rest.starts_with("use ") {
            format!("{visibility} use {}", word("use "))
        } else if rest.starts_with("impl") {
            format!("{visibility} impl")
        } else {
            format!("{visibility} ? {rest}")
        };
        out.push(entry);
    }
    out.sort();
    out
}

fn production_of(path: &str) -> &'static str {
    grpc_modes_production_files()
        .into_iter()
        .find(|(candidate, _)| *candidate == path)
        .unwrap_or_else(|| panic!("the corpus holds {path}"))
        .1
}

fn sorted(mut list: Vec<&str>) -> Vec<String> {
    list.sort_unstable();
    list.into_iter().map(str::to_string).collect()
}

/// `grpc_modes/util.rs`: twelve items, every one `pub(super)` (the root reads them through a PLAIN `use util::*;`: a
/// `pub(crate)` item would reach nothing more, but a `pub(crate) use` would one day), nothing private but the glob read of
/// the root and the two `impl` blocks of `LostConnection`.
#[test]
fn qa_the_util_file_has_the_audited_visibility() {
    let expected = sorted(vec![
        "private use super",
        "private impl",
        "private impl",
        "pub(super) fn parse_uuid",
        "pub(super) fn to_prost_timestamp",
        "pub(super) fn non_empty_or",
        "pub(super) fn parse_env_i32",
        "pub(super) fn db_status",
        "pub(super) struct LostConnection",
        "pub(super) fn is_lost_connection",
        "pub(super) fn is_connection_loss_sqlstate",
        "pub(super) fn caused_by_reset_connection",
        "pub(super) fn is_transient_closed",
        "pub(super) fn retry_once_if_closed",
        "pub(super) fn is_undefined_column",
    ]);
    assert_eq!(
        visibility_of_items(production_of("grpc_modes/util.rs")),
        expected,
        "the visibility of grpc_modes/util.rs is not the audited one"
    );
}

/// `grpc_modes/agent_stream.rs`: eleven `pub(super)` items, ONE `pub(crate)` (`republish_input_modes`, the name whose crate
/// path the root's `pub(crate) use agent_stream::*;` keeps), and five items private to the file (the static and the const of
/// the frame-refusal throttle, `screen_telemetry`, `relay_agent_tunnel_frame`, `note_terminal_input_mode`). A `pub(crate)`
/// on any other item widens the reach of the whole crate (the glob is `pub(crate)`).
#[test]
fn qa_the_agent_stream_file_has_the_audited_visibility() {
    let expected = sorted(vec![
        "private use super",
        "private static TUNNEL_FRAME_REFUSED_WARN",
        "private const TUNNEL_FRAME_REFUSED_WARN_WINDOW",
        "pub(super) fn check_tunnel_frame_size",
        "pub(super) fn extract_hello",
        "pub(super) fn read_first_message",
        "pub(super) fn effective_ip_for_record",
        "pub(super) fn resolve_admission",
        "pub(super) fn send_welcome",
        "pub(super) fn wrap_stream",
        "pub(super) fn close_rejected_stream",
        "pub(super) fn run_agent_loop",
        "private fn screen_telemetry",
        "pub(super) fn handle_agent_message",
        "private fn relay_agent_tunnel_frame",
        "private fn note_terminal_input_mode",
        "pub(crate) fn republish_input_modes",
        "pub(super) fn run_mode_republisher",
    ]);
    assert_eq!(
        visibility_of_items(production_of("grpc_modes/agent_stream.rs")),
        expected,
        "the visibility of grpc_modes/agent_stream.rs is not the audited one"
    );
}

/// `grpc_modes/services.rs` (VEZHA-37 G1f, cut c), the top-level items: the five message-size constants other files read
/// are `pub(crate)` and the two server runners are `pub` (their crate paths through the root's `pub(crate) use
/// services::*;` for `main.rs`, `bootstrap/` and the corpus), `EnrollmentGrpcService` and `AgentStreamResponse` are
/// `pub(super)` (the root's tests build the one and name the other), everything else is private to the file: the envelope
/// constant, the unreadable-request text, the status scrub and its wrapper, `AgentControlGrpcService`, and the six `impl`
/// blocks (a trait `impl` has no visibility of its own). The glob is `pub(crate)`: an item made `pub(crate)` here is a name
/// of the whole crate, a reach the code never had (before the cut every one of them was private to the root).
#[test]
fn qa_the_services_file_has_the_audited_visibility() {
    let expected = sorted(vec![
        "private use super",
        "pub(crate) const AGENT_STREAM_MAX_DECODING_MESSAGE_SIZE",
        "pub(crate) const AGENT_STREAM_MAX_ENCODING_MESSAGE_SIZE",
        "pub(crate) const TUNNEL_FRAME_MAX_BYTES",
        "private const TUNNEL_FRAME_ENVELOPE_BYTES",
        "pub(crate) const ENROLLMENT_MAX_DECODING_MESSAGE_SIZE",
        "pub(crate) const ENROLLMENT_MAX_ENCODING_MESSAGE_SIZE",
        "pub fn run_enrollment_server",
        "private const UNREADABLE_REQUEST_TEXT",
        "private fn scrub_decode_status",
        "private struct ScrubDecodeStatus",
        "private impl",
        "private impl",
        "pub fn run_ingress_server",
        "pub(super) struct EnrollmentGrpcService",
        "private impl",
        "private impl",
        "private impl",
        "private struct AgentControlGrpcService",
        "pub(super) type AgentStreamResponse",
        "private impl",
    ]);
    assert_eq!(
        visibility_of_items(production_of("grpc_modes/services.rs")),
        expected,
        "the visibility of grpc_modes/services.rs is not the audited one"
    );
}

/// `grpc_modes/services.rs`, below the top level: the reader above sees heads only, so the fields and methods are read
/// here. Every line of the production text that begins with a visibility word is listed: the nine of the top level, and
/// the three inside `EnrollmentGrpcService` (its `state` field, `do_join_with_otp` and `do_reconnect_with_otp`: the
/// fields and methods the root's test children read). `AgentControlGrpcService` keeps its field private, and no method
/// of an `impl` has a visibility word but those two (the trait methods cannot have one).
#[test]
fn qa_the_services_file_gives_only_the_audited_members_a_visibility_word() {
    let text = production_of("grpc_modes/services.rs");
    let mut found: Vec<&str> = text
        .lines()
        .map(str::trim_start)
        .filter(|line| line.starts_with("pub"))
        .collect();
    found.sort_unstable();
    let mut expected = vec![
        "pub async fn run_enrollment_server<F>(",
        "pub async fn run_ingress_server<F>(",
        "pub(crate) const AGENT_STREAM_MAX_DECODING_MESSAGE_SIZE: usize = 4 * 1024 * 1024;",
        "pub(crate) const AGENT_STREAM_MAX_ENCODING_MESSAGE_SIZE: usize = 4 * 1024 * 1024;",
        "pub(crate) const ENROLLMENT_MAX_DECODING_MESSAGE_SIZE: usize = 1024 * 1024;",
        "pub(crate) const ENROLLMENT_MAX_ENCODING_MESSAGE_SIZE: usize = 1024 * 1024;",
        "pub(crate) const TUNNEL_FRAME_MAX_BYTES: usize =",
        "pub(super) async fn do_join_with_otp(",
        "pub(super) async fn do_reconnect_with_otp(",
        "pub(super) state: Arc<GrpcRuntimeState>,",
        "pub(super) struct EnrollmentGrpcService {",
        "pub(super) type AgentStreamResponse =",
    ];
    expected.sort_unstable();
    assert_eq!(
        found, expected,
        "the visibility words of grpc_modes/services.rs are not the audited ones"
    );
}

/// The reader of the visibility tests above, on planted text: it sees every visibility form, an attribute above the head, the
/// qualifiers, a `pub use` and an item it cannot name (read as `?`, so it fails the comparison and is never skipped).
#[test]
fn qa_the_visibility_reader_sees_every_form_and_skips_nothing() {
    let text = "use super::*;\n\
                pub(crate) async fn a() {}\n\
                #[allow(clippy::too_many_arguments)]\n\
                pub(super) async unsafe fn b() {}\n\
                pub const unsafe fn c() {}\n\
                pub(in crate::grpc_modes) struct D;\n\
                pub static E: u8 = 0;\n\
                const F: u8 = 1;\n\
                pub(super) use std::collections::HashMap as G;\n\
                pub extern \"C\" fn h() {}\n\
                impl D {}\n\
                macro_rules! m { () => {} }\n";
    assert_eq!(
        visibility_of_items(text),
        sorted(vec![
            "pub fn h",
            "pub static E",
            "pub(crate) fn a",
            "pub(in crate::grpc_modes) struct D",
            "pub(super) fn b",
            "pub(super) use std",
            "pub fn c",
            "private const F",
            "private impl",
            "private use super",
            "private ? macro_rules! m { () => {} }",
        ])
    );
}
