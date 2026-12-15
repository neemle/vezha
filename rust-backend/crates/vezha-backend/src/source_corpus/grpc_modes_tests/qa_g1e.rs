//! VEZHA-37 G1e QA: the VISIBILITY of the two children the slice cut, pinned.
//!
//! Nothing read a visibility before: the 12 + 11 `pub(super)` words of cuts (b) and (a) were audited by hand and by the
//! compiler (a name that is too NARROW is an error; one that is too WIDE is not). A plant that widened one (`pub(super)`
//! to `pub(crate)`, or to `pub`) was green in every gate (G1e review, plants V1). For `util` the root's glob is a plain
//! private `use`, so a wider item reaches nothing more; for `agent_stream` the glob was `pub(crate) use agent_stream::*;`
//! (VEZHA-37 F1a made it a plain `use agent_stream::*;` too, and every other `pub(crate)` glob of the root an explicit list:
//! `qa_f1a.rs` pins what reaches the crate), so an item made `pub(crate)` in the child WAS then a name of the whole crate
//! (`crate::grpc_modes::handle_agent_message`), a reach the code had never had (before the cut every one of these was
//! private to the root and its descendants). This test states the audited visibility of every top-level item of the two
//! files, so a change of it is a decision.
//!
//! VEZHA-37 G1f (cut c) extends it to `grpc_modes/services.rs` (then `pub(crate) use services::*;`): the top-level items AND the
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
        "private const DATABASE_OPERATION_FAILED",
        "private impl",
        "private impl",
        "pub(super) fn parse_uuid",
        "pub(super) fn to_prost_timestamp",
        "pub(super) fn non_empty_or",
        "pub(super) fn parse_env_i32",
        "pub(super) fn db_status",
        "pub(super) fn port_status",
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

// ---------------------------------------------------------------------------------------------------------------------
// VEZHA-37 G1h: the METHOD files of the AgentHub cut (`grpc_modes/hub_*.rs`)
//
// A child that holds only `impl AgentHub` blocks has no top-level name, so the root needs no glob for it (`mod hub_x;`
// and nothing else) and the glob guards above see nothing of it. What a widening of one of its methods reaches is not a
// glob re-export either, but the same thing in effect: a method `pub(super)` is visible to `grpc_modes` and every
// descendant (what the private method of the one big impl reached before the cut), `pub(crate)` to the whole crate and
// `pub` to the crate's users. The compiler names the words that are too narrow and nothing names one that is too wide
// (plants V1 to V6 of G1e), so each of these files states its audited members: the top-level items, every line that
// begins with a visibility word (the `pub(super)` words the compiler named, and the `pub(crate)` test-only setters that
// were already there), and the name of every `fn` in it (a method added, removed, moved in or duplicated is a decision).
// ---------------------------------------------------------------------------------------------------------------------

/// The name of every `fn` in `source` (comments and literals blanked first: a `fn` in a doc comment is no member),
/// sorted, a method or a nested function alike.
fn fn_names(source: &str) -> Vec<String> {
    let blanked = blank_comments_and_literals(source);
    let bytes = blanked.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut names: Vec<String> = blanked
        .match_indices("fn ")
        .filter(|(at, _)| *at == 0 || !word(bytes[*at - 1]))
        .map(|(at, _)| {
            blanked[at + 3..]
                .trim_start()
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect::<String>()
        })
        .filter(|name| !name.is_empty())
        .collect();
    names.sort();
    names
}

/// Every line of `text` that begins (after its indentation) with the WORD `pub` (`pub fn`, `pub(super) x`; not a
/// parameter or a binding named `publish`), trimmed, sorted.
fn visibility_word_lines(text: &str) -> Vec<String> {
    let mut found: Vec<String> = text
        .lines()
        .map(str::trim_start)
        .filter(|line| {
            line.strip_prefix("pub")
                .is_some_and(|rest| !rest.starts_with(|c: char| c.is_alphanumeric() || c == '_'))
        })
        .map(str::to_string)
        .collect();
    found.sort_unstable();
    found
}

/// One method file of the hub cut: `use super::*;` and `impl_blocks` blocks of `impl AgentHub`, nothing else at the top
/// level; exactly `words` (sorted below) as the lines that begin with a visibility word; exactly `methods` as the `fn`s.
fn assert_hub_method_file(path: &str, impl_blocks: usize, words: &[&str], methods: &[&str]) {
    let text = production_of(path);
    let mut items = vec!["private use super".to_string()];
    items.extend(std::iter::repeat_n("private impl".to_string(), impl_blocks));
    items.sort();
    assert_eq!(
        visibility_of_items(text),
        items,
        "the top-level items of {path} are not the audited ones"
    );
    assert_eq!(
        visibility_word_lines(text),
        sorted(words.to_vec()),
        "the visibility words of {path} are not the audited ones"
    );
    assert_eq!(
        fn_names(text),
        sorted(methods.to_vec()),
        "the functions of {path} are not the audited ones"
    );
}

/// `grpc_modes/hub_publish.rs` (step d2): the four publish-bound methods. The two `pub(super)` words are the compiler's
/// (the inbound loop of `agent_stream.rs` and the ingest path call them); the two setters are `pub(crate)` and test-only
/// (`#[cfg(test)]`), as they were in the root.
#[test]
fn qa_the_hub_publish_file_has_the_audited_members_and_visibility() {
    assert_hub_method_file(
        "grpc_modes/hub_publish.rs",
        1,
        &[
            "pub(super) async fn publish_to_nats_bounded(",
            "pub(super) async fn publish_to_redis_bounded(",
            "pub(crate) fn set_nats_publish_bound(&self, bound: StdDuration) {",
            "pub(crate) fn set_redis_publish_bound(&self, bound: StdDuration) {",
        ],
        &[
            "publish_to_nats_bounded",
            "publish_to_redis_bounded",
            "set_nats_publish_bound",
            "set_redis_publish_bound",
        ],
    );
}

/// `grpc_modes/hub_ingest.rs` (step d3): fourteen methods in four `impl AgentHub` blocks, every one with a visibility
/// word. Three are the compiler's `pub(super)` (`bind_ingest_gate`, `unbind_ingest_gate`, `ingest_drop_reason`, called
/// by the stream's task in `agent_stream.rs` and by `register_relaying`), four are `pub` (the reads and the telemetry
/// store, as before the cut) and seven `pub(crate)` (two reads, `ip_mismatch_ignored_of` for the admin servers list and
/// `ingest_mode_drops` for the metrics, and five `#[cfg(test)]` helpers: the store gate and its release, the gate
/// counter, the ingest statistics, the panic hook).
#[test]
fn qa_the_hub_ingest_file_has_the_audited_members_and_visibility() {
    assert_hub_method_file(
        "grpc_modes/hub_ingest.rs",
        4,
        &[
            "pub async fn is_online(&self, server_id: Uuid) -> bool {",
            "pub async fn connected_count(&self) -> usize {",
            "pub async fn store_telemetry(",
            "pub(crate) fn gate_stores(&self) -> Arc<tokio::sync::Notify> {",
            "pub(crate) fn ungate_stores(&self) {",
            "pub async fn latest_telemetry(&self, sid: Uuid) -> Option<grpc::TelemetrySample> {",
            "pub(super) fn bind_ingest_gate(",
            "pub(super) fn unbind_ingest_gate(&self, sid: Uuid, generation: StreamGeneration) {",
            "pub(super) fn ingest_drop_reason(",
            "pub(crate) fn ip_mismatch_ignored_of(&self, server_id: Uuid) -> bool {",
            "pub(crate) fn ingest_mode_drops(&self) -> crate::metrics::IngestModeDrops {",
            "pub(crate) fn ingest_gates_len(&self) -> usize {",
            "pub(crate) fn telemetry_ingest_stats(&self) -> TelemetryIngestStats {",
            "pub(crate) fn panic_on_next_telemetry(&self) {",
        ],
        &[
            "is_online",
            "connected_count",
            "store_telemetry",
            "gate_stores",
            "ungate_stores",
            "latest_telemetry",
            "bind_ingest_gate",
            "unbind_ingest_gate",
            "ingest_drop_reason",
            "ip_mismatch_ignored_of",
            "ingest_mode_drops",
            "ingest_gates_len",
            "telemetry_ingest_stats",
            "panic_on_next_telemetry",
        ],
    );
}

/// `grpc_modes/hub_commands.rs` (step d4): fourteen methods in three `impl AgentHub` blocks. Five are the compiler's
/// `pub(super)` words (`send_payload` and `send_bounded` for the tunnel senders and the stream task, `sender_of`,
/// `fail_command_waiters` for the stream cleanup, `deliver_command_result` for the inbound loop of `agent_stream.rs`),
/// three are `pub` (the commands the HTTP handlers and the NATS listener send), three `pub(crate)` (the send bound and
/// two `#[cfg(test)]` helpers) and three stay private to the file: `send_to_agent`, `evict_stuck_stream` and
/// `await_result` (nothing outside the file calls them: no word was needed and none was added).
#[test]
fn qa_the_hub_commands_file_has_the_audited_members_and_visibility() {
    assert_hub_method_file(
        "grpc_modes/hub_commands.rs",
        3,
        &[
            "pub async fn send_command(",
            "pub async fn fire_command(",
            "pub async fn fire_command_on_tunnel(",
            "pub(super) async fn send_payload(",
            "pub(super) async fn send_bounded(",
            "pub(crate) fn agent_send_timeout(&self) -> StdDuration {",
            "pub(crate) fn set_agent_send_timeout(&self, bound: StdDuration) {",
            "pub(crate) async fn agent_channel_room(&self, server_id: Uuid) -> Option<usize> {",
            "pub(super) async fn sender_of(&self, server_id: Uuid) -> Option<(StreamGeneration, AgentTx)> {",
            "pub(super) async fn fail_command_waiters(",
            "pub(super) async fn deliver_command_result(",
        ],
        &[
            "send_command",
            "fire_command",
            "fire_command_on_tunnel",
            "send_payload",
            "send_to_agent",
            "send_bounded",
            "agent_send_timeout",
            "set_agent_send_timeout",
            "agent_channel_room",
            "evict_stuck_stream",
            "sender_of",
            "fail_command_waiters",
            "await_result",
            "deliver_command_result",
        ],
    );
}

/// `grpc_modes/hub_tunnels.rs` (VEZHA-37 G1i, step d6a: the tunnels blocks that the O1b work does not touch, and G1j, step
/// d6b: the rest of the group, among them `admit_tunnel_out` and `end_session_of_agent`, which O1b edited): 32 methods in
/// five `impl AgentHub` blocks. One is the compiler's `pub(super)` word (the test-only `pass_tunnel_gate`, called by the
/// tunnel steps and by `hub_commands.rs`), 24 are `pub(crate)` and four `pub` exactly as they were in the root (the
/// dashboard counters, the remote session tracker, the senders and registrations, the NATS session record, the relay
/// gates, the input-mode notes, the send bound, and the `#[cfg(test)]` helpers) and three stay private to the file:
/// `count_live_sessions`, `companions_with_queued_frames` and, since VEZHA-37 G1k (G1J-Q3 of the G1j QA), `close_stalled_tunnel`
/// (nothing outside the file calls them: no word was needed; `close_stalled_tunnel` carried a `pub(super)` word of the G1i
/// cut that the move of its two callers into this file (d6b) made useless, and the d8 slice narrowed it: the compiler
/// accepts the private form).
#[test]
fn qa_the_hub_tunnels_file_has_the_audited_members_and_visibility() {
    assert_hub_method_file(
        "grpc_modes/hub_tunnels.rs",
        5,
        &[
            "pub async fn send_terminal_data(",
            "pub async fn send_vnc_data(",
            "pub async fn register_tunnel_guarded(",
            "pub async fn register_tunnel_with_stop(",
            "pub(crate) async fn record_nats_session(",
            "pub(crate) async fn forget_nats_session(&self, server_id: Uuid, session_id: &str) {",
            "pub(crate) async fn nats_session_count(&self) -> usize {",
            "pub(crate) async fn route_agent_tunnel_frame(",
            "pub(crate) fn admit_tunnel_out(",
            "pub(crate) fn classify_tunnel_out(",
            "pub(crate) fn set_tunnel_out_requires_owner(&self, required: bool) {",
            "pub(crate) fn tunnel_relay_stats(&self) -> TunnelRelayStats {",
            "pub(crate) async fn deliver_tunnel_data_from(",
            "pub(crate) async fn note_input_mode(",
            "pub(crate) async fn known_input_modes(",
            "pub(crate) async fn forget_published_input_mode(&self, session_id: &str, server_id: Uuid) {",
            "pub(crate) async fn deliver_tunnel_data(",
            "pub(crate) async fn end_session_of_agent(",
            "pub(crate) fn tunnel_send_timeout(&self) -> StdDuration {",
            "pub(crate) fn set_tunnel_send_timeout(&self, bound: StdDuration) {",
            "pub(crate) async fn live_session_counts(&self) -> LiveSessionCounts {",
            "pub(crate) async fn live_session_counts_of(&self, server_id: Uuid) -> LiveSessionCounts {",
            "pub(crate) async fn tunnel_count(&self) -> usize {",
            "pub(crate) async fn cut_stalled_tunnel(&self, server_id: Uuid, session_id: &str) {",
            "pub(crate) async fn tunnel_sessions(&self) -> Vec<(String, StreamGeneration)> {",
            "pub(crate) async fn current_generation(&self, server_id: Uuid) -> Option<StreamGeneration> {",
            "pub(crate) async fn hold_tunnel_registry(&self) -> impl Send + '_ {",
            "pub(crate) fn gate_tunnel_step(&self, step: TunnelStep) -> Arc<TunnelGate> {",
            "pub(super) async fn pass_tunnel_gate(&self, step: TunnelStep) {",
        ],
        &[
            "live_session_counts",
            "live_session_counts_of",
            "count_live_sessions",
            "cut_stalled_tunnel",
            "tunnel_count",
            "tunnel_sessions",
            "current_generation",
            "hold_tunnel_registry",
            "gate_tunnel_step",
            "pass_tunnel_gate",
            "close_stalled_tunnel",
            "send_terminal_data",
            "send_vnc_data",
            "register_tunnel_guarded",
            "register_tunnel_with_stop",
            "record_nats_session",
            "forget_nats_session",
            "nats_session_count",
            "route_agent_tunnel_frame",
            "admit_tunnel_out",
            "classify_tunnel_out",
            "set_tunnel_out_requires_owner",
            "tunnel_relay_stats",
            "deliver_tunnel_data_from",
            "note_input_mode",
            "known_input_modes",
            "forget_published_input_mode",
            "deliver_tunnel_data",
            "end_session_of_agent",
            "companions_with_queued_frames",
            "tunnel_send_timeout",
            "set_tunnel_send_timeout",
        ],
    );
}

/// `grpc_modes/hub_config.rs` (VEZHA-37 G1j, step d5): the config group, 13 methods in two `impl AgentHub` blocks: the
/// constructors (`new`, the test-only `new_with_flap_limit` and the private `with_flap_limit` that both call), the viewer
/// counts (`get_viewer_counts` private to the file, `increment_viewers`, `decrement_viewers`), the config push
/// (`push_collection_config`: the compiler's one `pub(super)` word, named by the tunnel tests of the tree, 4 `E0624` in
/// the test target; the O1b edit of its NATS call travelled with it) and the NATS relay and licence-day setters.
/// Nine words are `pub` and one `pub(crate)` exactly as in the root.
#[test]
fn qa_the_hub_config_file_has_the_audited_members_and_visibility() {
    assert_hub_method_file(
        "grpc_modes/hub_config.rs",
        2,
        &[
            "pub fn new() -> Arc<Self> {",
            "pub async fn increment_viewers(",
            "pub async fn decrement_viewers(self: &Arc<Self>, server_id: Uuid, feature: &'static str) {",
            "pub(super) async fn push_collection_config(&self, server_id: Uuid) {",
            "pub async fn set_cluster_collectors(&self, server_id: Uuid, collectors: Vec<String>) {",
            "pub async fn set_nats_for_config(&self, nats: crate::SharedBus) {",
            "pub async fn set_license_days(&self, server_id: Uuid, days: f64) {",
            "pub async fn get_license_days(&self, server_id: Uuid) -> Option<f64> {",
            "pub async fn ensure_nats_relay(",
            "pub async fn stop_nats_relay(&self, server_id: Uuid) {",
            "pub(crate) fn new_with_flap_limit(max: usize) -> Arc<Self> {",
        ],
        &[
            "new",
            "with_flap_limit",
            "get_viewer_counts",
            "increment_viewers",
            "decrement_viewers",
            "push_collection_config",
            "set_cluster_collectors",
            "set_nats_for_config",
            "set_license_days",
            "get_license_days",
            "ensure_nats_relay",
            "stop_nats_relay",
            "new_with_flap_limit",
        ],
    );
}

/// `grpc_modes/hub_registration.rs` (VEZHA-37 G1j, step d7): the registration group, 16 methods in two `impl AgentHub`
/// blocks: `register` (test-only) and `register_relaying`, the flap verdict, the notice to a replaced stream
/// (`notify_replaced_stream`, an associated function), `deregister_if_current` (test-only), `deregister_relaying`,
/// `end_registration`, the tunnel sweeps, `publish_closed` and `publish_end_message` (the NATS call sites O1b edited
/// travelled with them) and five `#[cfg(test)]` counters. Three words are the compiler's `pub(super)` (`notify_replaced_stream`,
/// `end_registration`, `publish_end_message`: called by the stream cleanup, the commands file and the tunnel closes), two are
/// `pub` and seven `pub(crate)` exactly as in the root; four stay private to the file (`flap_verdict`, `close_tunnels_of`,
/// `close_tunnels_where`, `publish_closed`).
#[test]
fn qa_the_hub_registration_file_has_the_audited_members_and_visibility() {
    assert_hub_method_file(
        "grpc_modes/hub_registration.rs",
        2,
        &[
            "pub async fn register(&self, server_id: Uuid, tx: AgentTx) -> StreamRegistration {",
            "pub(crate) async fn register_relaying(",
            "pub(super) fn notify_replaced_stream(",
            "pub async fn deregister_if_current(",
            "pub(crate) async fn deregister_relaying(",
            "pub(super) async fn end_registration(",
            "pub(super) fn publish_end_message(",
            "pub(crate) fn closed_batches_in_flight(&self) -> u64 {",
            "pub(crate) fn eviction_log_len(&self) -> usize {",
            "pub(crate) fn eviction_log_entries(&self) -> usize {",
            "pub(crate) fn refused_streams_len(&self) -> usize {",
            "pub(crate) fn stream_cleanups(&self) -> u64 {",
        ],
        &[
            "register",
            "register_relaying",
            "flap_verdict",
            "notify_replaced_stream",
            "deregister_if_current",
            "deregister_relaying",
            "end_registration",
            "close_tunnels_of",
            "close_tunnels_where",
            "publish_closed",
            "publish_end_message",
            "closed_batches_in_flight",
            "eviction_log_len",
            "eviction_log_entries",
            "refused_streams_len",
            "stream_cleanups",
        ],
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// VEZHA-37 G1h, step d1 (the types that do not wait for O1b): `grpc_modes/hub_types.rs`, `eviction.rs`, `tunnel_guard.rs`
//
// Unlike the method files these define names, so the root reads them through a glob: `pub(crate) use hub_types::*;` and
// `pub(crate) use tunnel_guard::*;` (both hold `pub` / `pub(crate)` names the rest of the crate reaches by their path
// `crate::grpc_modes::..`), a plain `use eviction::*;` (every name `pub(super)`: a `pub(crate)` glob would re-export
// nothing and warn). The top-level items AND every visibility word of the three files are audited: the words the compiler
// named (items, fields, methods), and the `pub` / `pub(crate)` words the items already had in the root.
// ---------------------------------------------------------------------------------------------------------------------

/// The audited top-level items and visibility words of one type file of the cut.
fn assert_type_file(path: &str, items: &[&str], words: &[&str]) {
    let text = production_of(path);
    assert_eq!(
        visibility_of_items(text),
        sorted(items.to_vec()),
        "the top-level items of {path} are not the audited ones"
    );
    assert_eq!(
        visibility_word_lines(text),
        sorted(words.to_vec()),
        "the visibility words of {path} are not the audited ones"
    );
}

/// `grpc_modes/hub_types.rs`: 64 items, the value types, constants, error kinds and counters of the hub: the 60 of G1h
/// and, since G1j (step d1-rest), the four that waited for the O1b merge (`Registration`, `tunnel_out_requires_owner_from`,
/// `log_session_id`, `publish_closed_batch`; `split_tunnel_out_subject` is in `nats_dispatch.rs` since O1b). 18 items, 44
/// fields and 7 methods got `pub(super)` from the compiler in G1h (69 words), and 4 items and the 5 fields of `Registration`
/// in G1j (9 more: 78); every other word is one the item had in the root (`pub` 22, `pub(crate)` 33): 133 in all.
#[test]
fn qa_the_hub_types_file_has_the_audited_visibility() {
    assert_type_file(
        "grpc_modes/hub_types.rs",
        &[
            "private use super",
            "pub(super) type AgentTx",
            "pub struct ViewerCounts",
            "private impl",
            "pub type StreamGeneration",
            "pub struct StreamRegistration",
            "pub(crate) const EVICTION_FLAP_MAX",
            "pub(crate) const EVICTION_FLAP_WINDOW",
            "pub(crate) const EVICTION_SEND_TIMEOUT",
            "pub(crate) const TUNNEL_SEND_TIMEOUT",
            "pub(crate) const AGENT_SEND_TIMEOUT",
            "pub(crate) const AGENT_STUCK_ERROR",
            "pub(crate) const NATS_PUBLISH_BOUND",
            "pub(crate) const REDIS_PUBLISH_BOUND",
            "private const PUBLISH_PAUSE_MAX_FACTOR",
            "pub(crate) const COMMAND_WAITER_DROPPED",
            "pub(crate) const HUB_NOT_CONNECTED",
            "pub(crate) const HUB_SEND_FAILED",
            "pub(crate) const HUB_COMMAND_TIMED_OUT",
            "pub(crate) enum HubErrorKind",
            "private impl",
            "pub(super) type CommandWaiter",
            "pub(crate) const SESSION_EVICTED_REASON",
            "pub(crate) const SESSION_EVICTED_OWNER_ENDED_REASON",
            "pub(super) struct TunnelEntry",
            "pub(crate) enum TunnelKind",
            "private impl",
            "pub(crate) struct LiveSessionCounts",
            "private impl",
            "pub(super) struct NatsSession",
            "pub(super) const INPUT_MODE_UNPUBLISHED",
            "pub(super) const INPUT_MODE_REPUBLISH_INTERVAL",
            "pub(crate) enum NatsSessionRecord",
            "pub(crate) enum TunnelFrameRoute",
            "pub(super) const NATS_SESSION_ID_MAX",
            "pub(super) const NATS_SESSIONS_PER_SERVER_MAX",
            "pub(crate) const TUNNEL_OUT_CLOSED_KIND",
            "pub(crate) const TUNNEL_OUT_ENDED_KIND",
            "pub(crate) const SESSION_ENDED_CLOSE_REASON",
            "pub(super) const TUNNEL_CLOSED_PUBLISH_BOUND",
            "private const REFUSAL_LOG_INTERVAL_MS",
            "pub(super) struct RefusalLogGate",
            "private impl",
            "private impl",
            "pub(super) struct TunnelRelayCounters",
            "private struct PublishPause",
            "pub(super) struct PublishGate",
            "private impl",
            "pub(crate) struct TunnelRelayStats",
            "pub(super) fn tunnel_out_requires_owner_from_env",
            "pub(super) struct StallSignal",
            "private impl",
            "pub(super) struct ClosedTunnel",
            "pub(super) struct SweptTunnels",
            "pub(crate) enum TunnelOutVerdict",
            "pub(super) struct ClosedBatchInFlight",
            "private impl",
            "private impl",
            // VEZHA-37 G1j (step d1-rest): the items that waited for the O1b merge
            "pub(super) struct Registration",
            "pub(super) fn tunnel_out_requires_owner_from",
            "pub(super) fn log_session_id",
            "pub(super) fn publish_closed_batch",
        ],
        &[
            "pub cancel: tokio_util::sync::CancellationToken,",
            "pub closed_published: u64,",
            "pub containers: AtomicU32,",
            "pub generation: StreamGeneration,",
            "pub nats_publish_dropped: u64,",
            "pub out_closed_unattributed_ignored: u64,",
            "pub out_legacy_accepted: u64,",
            "pub out_malformed: u64,",
            "pub out_unattributed_refused: u64,",
            "pub out_wrong_owner: u64,",
            "pub processes: AtomicU32,",
            "pub published: u64,",
            "pub redis_publish_dropped: u64,",
            "pub refused_foreign: u64,",
            "pub refused_unknown: u64,",
            "pub services: AtomicU32,",
            "pub stalled_closed: u64,",
            "pub start_refused: u64,",
            "pub struct StreamRegistration {",
            "pub struct ViewerCounts {",
            "pub type StreamGeneration = u64;",
            "pub web_stats: AtomicU32,",
            "pub(crate) const AGENT_SEND_TIMEOUT: StdDuration = StdDuration::from_secs(30);",
            "pub(crate) const AGENT_STUCK_ERROR: &str =",
            "pub(crate) const COMMAND_WAITER_DROPPED: &str = \"Command waiter dropped\";",
            "pub(crate) const EVICTION_FLAP_MAX: usize = 3;",
            "pub(crate) const EVICTION_FLAP_WINDOW: StdDuration = StdDuration::from_secs(60);",
            "pub(crate) const EVICTION_SEND_TIMEOUT: StdDuration = StdDuration::from_secs(5);",
            "pub(crate) const HUB_COMMAND_TIMED_OUT: &str = \"Command timed out\";",
            "pub(crate) const HUB_NOT_CONNECTED: &str = \"Agent not connected\";",
            "pub(crate) const HUB_SEND_FAILED: &str = \"Send to agent failed\";",
            "pub(crate) const NATS_PUBLISH_BOUND: StdDuration = StdDuration::from_secs(2);",
            "pub(crate) const REDIS_PUBLISH_BOUND: StdDuration = StdDuration::from_millis(1500);",
            "pub(crate) const SESSION_ENDED_CLOSE_REASON: &str = \"the session ended\";",
            "pub(crate) const SESSION_EVICTED_OWNER_ENDED_REASON: &str =",
            "pub(crate) const SESSION_EVICTED_REASON: &str =",
            "pub(crate) const TUNNEL_OUT_CLOSED_KIND: &str = \"closed\";",
            "pub(crate) const TUNNEL_OUT_ENDED_KIND: &str = \"ended\";",
            "pub(crate) const TUNNEL_SEND_TIMEOUT: StdDuration = StdDuration::from_secs(5);",
            "pub(crate) docker_exec: i64,",
            "pub(crate) enum HubErrorKind {",
            "pub(crate) enum NatsSessionRecord {",
            "pub(crate) enum TunnelFrameRoute {",
            "pub(crate) enum TunnelKind {",
            "pub(crate) enum TunnelOutVerdict {",
            "pub(crate) fn classify(error: &str) -> Self {",
            "pub(crate) fn from_stop_cmd(stop_cmd: Option<i32>) -> Self {",
            "pub(crate) struct LiveSessionCounts {",
            "pub(crate) struct TunnelRelayStats {",
            "pub(crate) terminals: i64,",
            "pub(crate) vnc: i64,",
            "pub(super) async fn run(",
            "pub(super) bound_ms: AtomicU64,",
            "pub(super) closed: AtomicBool,",
            "pub(super) closed: Vec<ClosedTunnel>,",
            "pub(super) closed_batches_in_flight: Arc<AtomicU64>,",
            "pub(super) closed_published: Arc<AtomicU64>,",
            "pub(super) const INPUT_MODE_REPUBLISH_INTERVAL: StdDuration = StdDuration::from_secs(5);",
            "pub(super) const INPUT_MODE_UNPUBLISHED: u8 = u8::MAX;",
            "pub(super) const NATS_SESSIONS_PER_SERVER_MAX: usize = 512;",
            "pub(super) const NATS_SESSION_ID_MAX: usize = 128;",
            "pub(super) const TUNNEL_CLOSED_PUBLISH_BOUND: StdDuration = StdDuration::from_secs(2);",
            "pub(super) fn add(&mut self, kind: TunnelKind) {",
            "pub(super) fn new() -> Self {",
            "pub(super) fn new(bound: StdDuration) -> Self {",
            "pub(super) fn permit(&self, now: std::time::Instant) -> Option<u64> {",
            "pub(super) fn signal(&self) {",
            "pub(super) fn start(counter: &Arc<AtomicU64>) -> Self {",
            "pub(super) fn tunnel_out_requires_owner_from_env() -> bool {",
            "pub(super) gate: crate::log_gate::AtomicGate,",
            "pub(super) generation: StreamGeneration,",
            "pub(super) generation: StreamGeneration,",
            "pub(super) generation: StreamGeneration,",
            "pub(super) input_mode: Arc<AtomicU8>,",
            "pub(super) input_mode: AtomicU8,",
            "pub(super) kind: TunnelKind,",
            "pub(super) log_foreign: RefusalLogGate,",
            "pub(super) log_out: RefusalLogGate,",
            "pub(super) log_start: RefusalLogGate,",
            "pub(super) nats_publish_dropped: AtomicU64,",
            "pub(super) nats_sessions: Vec<String>,",
            "pub(super) origin: std::time::Instant,",
            "pub(super) out_closed_unattributed_ignored: AtomicU64,",
            "pub(super) out_legacy_accepted: AtomicU64,",
            "pub(super) out_malformed: AtomicU64,",
            "pub(super) out_unattributed_refused: AtomicU64,",
            "pub(super) out_wrong_owner: AtomicU64,",
            "pub(super) published: AtomicU64,",
            "pub(super) redis_publish_dropped: AtomicU64,",
            "pub(super) refused_foreign: AtomicU64,",
            "pub(super) refused_unknown: AtomicU64,",
            "pub(super) reported_mode: AtomicU8,",
            "pub(super) server_id: Uuid,",
            "pub(super) server_id: Uuid,",
            "pub(super) session_id: String,",
            "pub(super) session_over: AtomicBool,",
            "pub(super) stall: Arc<StallSignal>,",
            "pub(super) stalled_closed: AtomicU64,",
            "pub(super) start_refused: AtomicU64,",
            "pub(super) stop_cmd: Option<i32>,",
            "pub(super) stop_cmd: Option<i32>,",
            "pub(super) stream_ended: Arc<AtomicBool>,",
            "pub(super) struct ClosedBatchInFlight(Arc<AtomicU64>);",
            "pub(super) struct ClosedTunnel {",
            "pub(super) struct NatsSession {",
            "pub(super) struct PublishGate {",
            "pub(super) struct RefusalLogGate {",
            "pub(super) struct StallSignal {",
            "pub(super) struct SweptTunnels {",
            "pub(super) struct TunnelEntry {",
            "pub(super) struct TunnelRelayCounters {",
            "pub(super) tx: mpsc::Sender<Vec<u8>>,",
            "pub(super) type AgentTx = mpsc::Sender<Result<grpc::ServerToAgent, Status>>;",
            "pub(super) type CommandWaiter = (Uuid, StreamGeneration, oneshot::Sender<grpc::CommandResult>);",
            "pub(super) wake: Notify,",
            // VEZHA-37 G1j (step d1-rest): `Registration` with its five fields (the fourth `generation` line above is its
            // own), `tunnel_out_requires_owner_from`, `log_session_id`, `publish_closed_batch`: 9 words, all the compiler's
            "pub(super) struct Registration {",
            "pub(super) generation: StreamGeneration,",
            "pub(super) tx: AgentTx,",
            "pub(super) cancel: tokio_util::sync::CancellationToken,",
            "pub(super) progress: Arc<AtomicU64>,",
            "pub(super) nats: Option<crate::SharedBus>,",
            "pub(super) fn tunnel_out_requires_owner_from(value: Option<&str>) -> bool {",
            "pub(super) fn log_session_id(session_id: &str) -> String {",
            "pub(super) async fn publish_closed_batch(",
        ],
    );
}

/// `grpc_modes/cleanup.rs` (VEZHA-37 G1j, step d1-rest): the stream cleanup guard and its parts, 5 items (`StreamCleanup`
/// and `CleanupParts`, their three `impl` blocks: `CleanupParts` runs the cleanup, `StreamCleanup` makes and runs the guard,
/// `Drop for StreamCleanup` runs it for a stream task that ended without it). `StreamCleanup` is `pub(crate)` (reached by
/// its path `crate::grpc_modes::StreamCleanup` through the root's `#[cfg(test)] pub(crate) use cleanup::StreamCleanup;`
/// (a `pub(crate) use cleanup::*;` before F1a), as the hub tests do), `CleanupParts` is private to the file; the three words are the ones the items had in the root, and the
/// compiler named NO word for this file.
#[test]
fn qa_the_cleanup_file_has_the_audited_visibility() {
    assert_type_file(
        "grpc_modes/cleanup.rs",
        &[
            "private use super",
            "pub(crate) struct StreamCleanup",
            "private struct CleanupParts",
            "private impl",
            "private impl",
            "private impl",
        ],
        &[
            "pub(crate) async fn run(mut self) -> bool {",
            "pub(crate) fn new(",
            "pub(crate) struct StreamCleanup {",
        ],
    );
}

/// `grpc_modes/eviction.rs`: the eviction log, the refused-stream record, the flap verdict and the two stop messages (7
/// items); every name is `pub(super)` (5 items, 5 fields, 5 methods: 15 words, all the compiler's), so the glob of the
/// root is a plain `use eviction::*;`.
#[test]
fn qa_the_eviction_file_has_the_audited_visibility() {
    assert_type_file(
        "grpc_modes/eviction.rs",
        &[
            "private use super",
            "pub(super) struct EvictionLog",
            "pub(super) struct RefusedStream",
            "private impl",
            "private impl",
            "pub(super) enum FlapVerdict",
            "pub(super) fn session_evicted_message",
            "pub(super) fn stop_message",
        ],
        &[
            "pub(super) by_server: HashMap<Uuid, VecDeque<tokio::time::Instant>>,",
            "pub(super) cancel: tokio_util::sync::CancellationToken,",
            "pub(super) enum FlapVerdict {",
            "pub(super) fn admit(",
            "pub(super) fn new(max: usize) -> Self {",
            "pub(super) fn remember_refused(&mut self, server_id: Uuid, stream: RefusedStream) {",
            "pub(super) fn session_evicted_message(reason: &str) -> grpc::ServerToAgent {",
            "pub(super) fn settle_refused(",
            "pub(super) fn stop_message(stop_cmd: i32, session_id: &str) -> grpc::ServerToAgent {",
            "pub(super) fn sweep(&mut self, now: tokio::time::Instant) {",
            "pub(super) generation: StreamGeneration,",
            "pub(super) refused: HashMap<Uuid, Vec<RefusedStream>>,",
            "pub(super) struct EvictionLog {",
            "pub(super) struct RefusedStream {",
            "pub(super) tx: mpsc::WeakSender<Result<grpc::ServerToAgent, Status>>,",
        ],
    );
}

/// `grpc_modes/tunnel_guard.rs`: the tunnel handle, the guard that removes its own entry, `remove_own_entry` and the
/// `Drop` (6 items). `TunnelGuard` is `pub` (reached by its path `crate::grpc_modes::TunnelGuard` through the root's
/// `pub(crate) use tunnel_guard::TunnelGuard;`, as `http/ws.rs` and the hub tests do), the handle is `pub(super)`; 16 words are the
/// compiler's (1 item, 14 fields, `TunnelHandle::of`), the other 7 the guard's own (`stalled`, four `pub fn` readers, the
/// struct head and `input_mode`).
#[test]
fn qa_the_tunnel_guard_file_has_the_audited_visibility() {
    assert_type_file(
        "grpc_modes/tunnel_guard.rs",
        &[
            "private use super",
            "pub(super) struct TunnelHandle",
            "private impl",
            "pub struct TunnelGuard",
            "private impl",
            "private fn remove_own_entry",
            "private impl",
        ],
        &[
            "pub async fn stalled(&self) {",
            "pub fn agent_stream_ended(&self) -> bool {",
            "pub fn closed_for_stall(&self) -> bool {",
            "pub fn generation(&self) -> Option<StreamGeneration> {",
            "pub struct TunnelGuard {",
            "pub(crate) fn input_mode(&self) -> Arc<AtomicU8> {",
            "pub(super) fn of(session_id: &str, tunnel: &TunnelEntry) -> Self {",
            "pub(super) free: usize,",
            "pub(super) generation: Option<StreamGeneration>,",
            "pub(super) generation: StreamGeneration,",
            "pub(super) input_mode: Arc<AtomicU8>,",
            "pub(super) own: Arc<AtomicBool>,",
            "pub(super) senders: Arc<RwLock<HashMap<String, TunnelEntry>>>,",
            "pub(super) server_id: Uuid,",
            "pub(super) session_id: String,",
            "pub(super) session_id: String,",
            "pub(super) stall: Arc<StallSignal>,",
            "pub(super) stall: Arc<StallSignal>,",
            "pub(super) stop_cmd: Option<i32>,",
            "pub(super) stream_ended: Arc<AtomicBool>,",
            "pub(super) struct TunnelHandle {",
            "pub(super) tx: mpsc::Sender<Vec<u8>>,",
        ],
    );
}

/// The method-file reader on planted text: a nested function and a method both count, a `fn` in a comment, a string or a
/// longer word does not, and a visibility word anywhere at the start of a line is seen.
#[test]
fn qa_the_hub_method_reader_sees_every_fn_and_skips_comments() {
    let text = "use super::*;\n\
                impl AgentHub {\n\
                \x20   /// fn in_a_doc() {}\n\
                \x20   pub(super) async fn a(&self) { fn nested() {} }\n\
                \x20   const fn b() {}\n\
                \x20   fn not_a_fn_name() { let s = \"fn in_a_string() {}\"; let _ = s; }\n\
                }\n";
    assert_eq!(fn_names(text), vec!["a", "b", "nested", "not_a_fn_name"]);
    assert_eq!(fn_names("// fn x() {}\n"), Vec::<String>::new());
    assert_eq!(
        visibility_of_items(text),
        sorted(vec!["private impl", "private use super"])
    );
}

/// VEZHA-37 G1h QA (G1H-Q2): the visibility of the root's own glob lines. The audits above pin every item and word of the
/// children, but a glob re-export takes the lower of its own visibility and the item's, and nothing pinned the root's
/// lines themselves: `pub(crate) use hub_types::*;` made `pub use` and the plain `use eviction::*;` made
/// `pub(crate) use` both passed every test of the tree (plants V05 and V09 of this QA; in a binary crate neither reaches
/// anything more today, in a library crate or after one `pub(crate)` item in `eviction.rs` they would). Every
/// `use child::*;` line of the root, with its visibility word and the `#[cfg(test)]` above it, is a decision with a
/// line here (a later cut that adds a glob adds its line).
///
/// VEZHA-37 F1a: the ten globs left are ALL plain (`use child::*;`: the prelude the root's own children read with `use
/// super::*;`); the nine `pub(crate)` globs became explicit lists, whose names `qa_f1a.rs` pins (a glob that is
/// `pub(crate)` again is red here and there: its row `pub(crate) child::*` is no row of the audited surface).
#[test]
fn qa_the_root_glob_re_exports_have_exactly_the_audited_visibility() {
    let mut found = glob_reexport_lines(production_of("grpc_modes.rs"));
    found.sort();
    assert_eq!(
        found,
        sorted(vec![
            "use agent_hub::*;",
            "use agent_stream::*;",
            "use enrolment::*;",
            "use eviction::*;",
            "use hub_types::*;",
            "use nats_dispatch::*;",
            "use services::*;",
            "use runtime_state::*;",
            "use tunnel_guard::*;",
            "use util::*;",
        ]),
        "the glob re-exports of the root are not the audited ones (a visibility word on one is a widening no compiler names)"
    );
    // the reader on planted text: the word, the attribute above and a `use` that is no glob
    let planted = "#[cfg(test)]\npub(crate) use a::*;\npub use b::*;\nuse c::*;\nuse d::E;\n// pub use f::*;\n";
    assert_eq!(
        glob_reexport_lines(planted),
        vec![
            "#[cfg(test)] pub(crate) use a::*;",
            "pub use b::*;",
            "use c::*;"
        ]
    );
}

/// Every `use path::*;` line of `text` (comments and literals blanked), with its visibility word as written and a
/// `#[cfg(test)] ` prefix when that attribute is the line above it, in file order.
fn glob_reexport_lines(text: &str) -> Vec<String> {
    let blanked = blank_comments_and_literals(text);
    let mut found: Vec<String> = Vec::new();
    let mut previous = "";
    for line in blanked.lines().map(str::trim) {
        if line.ends_with("::*;") && (line.starts_with("use ") || line.starts_with("pub")) {
            let test_only = if previous == "#[cfg(test)]" {
                "#[cfg(test)] "
            } else {
                ""
            };
            found.push(format!("{test_only}{line}"));
        }
        previous = line;
    }
    found
}

/// VEZHA-37 G1i QA (G1I-Q2): the visibility of the root's own `mod` declarations. A `mod x;` line widened to
/// `pub(crate) mod x;` (plant X4 of the G1i QA: `pub(crate) mod hub_tunnels;`) passed every test of the tree: the audits
/// above pin the items, the words and the glob lines of the children, never the word on the declaration of the child
/// itself. A module word is no reach of a METHOD (an inherent method is reached through its type), but it names the
/// module's path to the whole crate, and the next cut that puts a free item into a method file would then make it a name
/// of the crate. Exactly one child module of the root is wider than private (`identity_rotation`, `pub(crate)`, as it
/// always was), and every method and type file of the AgentHub cut is a plain `mod` (a later cut adds its line here).
#[test]
fn qa_the_root_declares_its_child_modules_with_the_audited_visibility() {
    let mods: Vec<String> = visibility_of_items(production_of("grpc_modes.rs"))
        .into_iter()
        .filter(|entry| entry.contains(" mod "))
        .collect();
    let wider: Vec<&str> = mods
        .iter()
        .filter(|entry| !entry.starts_with("private mod "))
        .map(String::as_str)
        .collect();
    assert_eq!(
        wider,
        vec!["pub(crate) mod identity_rotation"],
        "a child module of the root with a visibility word that is not the audited one; all: {mods:?}"
    );
    for child in [
        "agent_frames",
        "agent_hub",
        "agent_stream",
        "cleanup",
        "command_waiter_guard",
        "enrolment",
        "eviction",
        "hub_commands",
        "hub_config",
        "hub_ingest",
        "hub_publish",
        "hub_registration",
        "hub_tunnels",
        "hub_types",
        "nats_dispatch",
        "policy",
        "policy_wire",
        "runtime_state",
        "services",
        "tunnel_guard",
        "util",
    ] {
        assert!(
            mods.contains(&format!("private mod {child}")),
            "`mod {child};` is not a plain private declaration of the root: {mods:?}"
        );
    }
    // the reader on planted text: the word is seen on a declaration, a spaced one and one under an attribute
    let planted = "mod a;\npub(crate) mod b;\npub mod c;\npub(super) mod d;\n#[cfg(test)]\npub(crate) mod e;\n";
    assert_eq!(
        visibility_of_items(planted),
        vec![
            "private mod a",
            "pub mod c",
            "pub(crate) mod b",
            "pub(crate) mod e",
            "pub(super) mod d"
        ]
    );
}

/// The ambient effects that the methods of the hub files have never had and no other scan of the tree looks for
/// (G1H-Q6 of the G1h QA: seven absence forms survive every gate; the G1i QA planted ten more and the same forms
/// survived): the environment, the network, the file system, a child process, a thread or a task, a wall or monotonic
/// clock, `unsafe`, a print, a swallowed `let _ =`. The text is read with comments and literals blanked, so a word in a
/// message or a doc comment is no hit. The answer is the COUNT of every word that occurs (VEZHA-37 G1j QA, G1J-Q2: the G1i
/// QA's scan said "none" for `hub_tunnels.rs` and went red when the 21 methods of the rest of the tunnels group joined the
/// file, six `Instant::now` of the log throttles; removing the word from the list, as the G1i QA's note proposed, would have
/// blinded the file to a seventh clock read, so the file keeps an audited COUNT instead and a count is a decision).
fn ambient_effects(text: &str) -> Vec<(&'static str, usize)> {
    let blanked = blank_comments_and_literals(text);
    [
        "std::env",
        "std::net",
        "std::fs",
        "std::process",
        "std::thread",
        "tokio::net",
        "tokio::fs",
        "tokio::process",
        "tokio::spawn",
        "tokio::task::spawn",
        "task::spawn_blocking",
        ".spawn(",
        "block_on",
        "SystemTime",
        "Instant::now",
        "unsafe",
        "println!",
        "eprintln!",
        "dbg!",
        "let _ =",
        // the panicking forms and the text builders of a client-visible error (VEZHA-37 G1j QA, G1J-Q2: five plants of
        // the review survived every gate: `.unwrap()` in each of the four files and `todo!()`; the four files hold none of
        // these words, `format!(` and `Status::` included: a status is built by the services, never by a hub method)
        ".unwrap()",
        ".expect(",
        "todo!",
        "unimplemented!",
        "panic!",
        "unreachable!",
        "Status::",
        "format!(",
        // a span, an instrument attribute and the tracing path form: the pin files of the other three files read them, the
        // config file has no pin file (G1J-Q2: a span planted in `hub_config.rs` survived)
        "span!(",
        "instrument",
        "tracing::",
    ]
    .into_iter()
    .filter_map(|word| {
        let n = blanked.matches(word).count();
        (n > 0).then_some((word, n))
    })
    .collect()
}

/// VEZHA-37 G1i QA (G1I-Q4), reconciled by the G1j QA (G1J-Q2): the files that hold the AgentHub's methods and the stream
/// cleanup touch nothing outside the hub but the audited effects below. The table is the whole truth: a word that is not in
/// a file's row is a hit, and a word of a row at another count is a hit. `hub_tunnels.rs` (32 methods since G1j) holds six
/// `std::time::Instant::now` (the monotonic clock the log throttles `permit` is given: `route_agent_tunnel_frame` once,
/// `admit_tunnel_out` four times, `classify_tunnel_out` once), no other word;
/// `hub_config.rs` holds ONE `tokio::spawn` (the relay listener of `ensure_nats_relay`; the stop debounce that was its
/// second moved to `viewer_join_guard.rs` in VEZHA-36 O6c, where the audit row has the debounce timer's `tokio::spawn`
/// and the `.spawn(` of the guard's drop, one of each; the "cancel watcher of `set_nats_for_config`" this comment used
/// to name does not exist) and two deliberate `let _ =` (the bounded send of a config update, whose error is the
/// caller's to ignore, and the NATS config publish); `hub_registration.rs`
/// two `tokio::spawn` (the notice to a replaced stream whose channel is full, the closed-batch publisher of `publish_closed`)
/// and one `tokio::time::Instant::now` (the flap window of `flap_verdict`, a paused clock in the tests); `cleanup.rs` one
/// `.spawn(` (the cleanup run on the stream's runtime handle). Since G1k (step d8) the two files of the last cut are read the
/// same way: `agent_hub.rs` holds none of the words, `runtime_state.rs` the five listed in its row below. The plants of the G1i QA and of the G1j QA (`std::env::var`,
/// `std::net::TcpStream`, `tokio::spawn`, `std::thread::sleep`, `let _ = std::fs::read`, `SystemTime::now`, `Instant::now`,
/// `std::process::Command`, `eprintln!`, `unsafe`) passed every other scan.
#[test]
fn qa_the_hub_tunnels_file_has_no_ambient_effect() {
    let audited: [(&str, &[(&str, usize)]); 7] = [
        // VEZHA-37 G1k (step d8): `runtime_state.rs`: one `.spawn(` (the drop guard `TakenToken` puts the bootstrap token back on
        // the runtime's handle: a drop cannot wait for the database), two `.expect(` (both of the test-only
        // `age_bootstrap_tokens`) and two `format!(` (the two token builders: `issue_bootstrap_token`,
        // `unissued_bootstrap_token`); no clock, no environment, no network, no `Status::` (the statuses are `fixed(..)`),
        // no `unwrap`, no span
        (
            "grpc_modes/runtime_state.rs",
            &[
                (".spawn(", 1),
                ("Instant::now", 1),
                (".expect(", 2),
                ("format!(", 2),
            ],
        ),
        // VEZHA-37 G1k (step d8): the struct of the hub and its companions hold none of the words (they are declarations)
        ("grpc_modes/agent_hub.rs", &[]),
        ("grpc_modes/hub_tunnels.rs", &[("Instant::now", 6)]),
        // VEZHA-36 O6c: the stop debounce that `decrement_viewers` spawned (one of the two `tokio::spawn` of this file) lives in
        // `viewer_join_guard.rs` now (`arm_stop_debounce`); what stays is the relay listener of `ensure_nats_relay`
        (
            "grpc_modes/hub_config.rs",
            &[("tokio::spawn", 1), ("let _ =", 2)],
        ),
        // VEZHA-36 O6c: the debounce (one `tokio::spawn`) and the guard's drop, which arms it on the runtime handle it finds
        // (`.spawn(`, none at all when there is no runtime): one of each, no other word
        (
            "grpc_modes/viewer_join_guard.rs",
            &[("tokio::spawn", 1), (".spawn(", 1)],
        ),
        (
            "grpc_modes/hub_registration.rs",
            &[("tokio::spawn", 2), ("Instant::now", 1)],
        ),
        ("grpc_modes/cleanup.rs", &[(".spawn(", 1)]),
    ];
    // every file is read before the verdict: a plant in two files shows both (the first failing assertion of a loop
    // would hide the rest)
    let mut wrong = Vec::new();
    for (path, expected) in audited {
        let found = ambient_effects(production_of(path));
        if found != expected.to_vec() {
            wrong.push(format!("{path}: found {found:?}, audited {expected:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "a hub file touches something outside the hub that the audit does not list (or at another count): {wrong:#?}"
    );
    // the reader on planted text: every form is found, a word in a literal or a comment is not, a count is a count
    let planted = "fn f() { let _ = std::fs::read(\"x\"); std::env::var(\"A\"); tokio::spawn(async {}); \
                   std::thread::sleep(d); SystemTime::now(); Instant::now(); Instant::now(); unsafe { 1 }; eprintln!(\"x\"); \
                   std::net::TcpStream::connect(a); std::process::Command::new(c); x.unwrap(); y.expect(\"m\"); \
                   todo!(); unimplemented!(); panic!(); unreachable!(); Status::internal(format!(\"{e}\")); \
                   let s = tracing::info_span!(\"x\"); }\n#[tracing::instrument]\nfn g() {}";
    let found = ambient_effects(planted);
    for word in [
        "let _ =",
        "std::fs",
        "std::env",
        "tokio::spawn",
        "std::thread",
        "SystemTime",
        "Instant::now",
        "unsafe",
        "eprintln!",
        "std::net",
        "std::process",
        ".unwrap()",
        ".expect(",
        "todo!",
        "unimplemented!",
        "panic!",
        "unreachable!",
        "Status::",
        "format!(",
        "span!(",
        "instrument",
        "tracing::",
    ] {
        assert!(
            found.iter().any(|(w, _)| *w == word),
            "`{word}` is not seen: {found:?}"
        );
    }
    assert!(
        found.contains(&("Instant::now", 2)),
        "two reads of the clock are counted as two: {found:?}"
    );
    assert!(
        ambient_effects("// std::env and \"std::net\" in a literal\nfn f() {}\n").is_empty(),
        "a word in a comment or a literal is no hit"
    );
}

/// The text between the braces of `head { .. }` in `text` (comments and literals blanked), `None` when `head` does not
/// occur exactly once or the braces do not close.
fn braced_body(text: &str, head: &str) -> Option<String> {
    let blanked = blank_comments_and_literals(text);
    if blanked.matches(head).count() != 1 {
        return None;
    }
    let start = blanked.find(head)? + head.len();
    let mut depth = 1;
    for (offset, c) in blanked[start..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(blanked[start..start + offset].to_string());
                }
            }
            _ => {}
        }
    }
    None
}

/// VEZHA-37 G1i QA (G1I-Q3), re-pointed by G1k (step d8): the fields of `struct AgentHub` are `pub(super)` (private to
/// `grpc_modes`: the method files are its siblings and the word is what lets them see the fields; nothing outside
/// `grpc_modes` does). Before d8 the struct stood in the root and its fields had no word (every descendant saw them); d8 moved
/// the struct to `grpc_modes/agent_hub.rs` and the runbook's `sed` gave all 31 fields `pub(super)` (every one is needed: the
/// struct literal of `with_flap_limit` in `hub_config.rs` names them all). A field made `pub(crate)` (plant X5 of the G1i
/// QA) or `pub` is no compile error and is in no other list: this one names the 31 fields, in declaration order, with their
/// word, and the struct itself is `pub`, as it always was. The test keeps its name (the list of tests only grows).
#[test]
fn qa_the_agent_hub_struct_keeps_its_fields_private() {
    let text = production_of("grpc_modes/agent_hub.rs");
    let body = braced_body(text, "pub struct AgentHub {").expect(
        "grpc_modes/agent_hub.rs holds exactly one `pub struct AgentHub {` with its closing brace",
    );
    // the fields: the lines at the first indentation level of the body that are no comment and no attribute (a type that
    // wraps continues at a deeper level), each with the word `pub(super)` and its own name, in order
    let heads: Vec<String> = body
        .lines()
        .filter(|line| {
            line.starts_with("    ")
                && !line.starts_with("     ")
                && !line.trim().is_empty()
                && !line.trim().starts_with("#[")
        })
        .map(|line| {
            let line = line.trim();
            assert!(
                line.starts_with("pub(super) "),
                "a field of struct AgentHub is not `pub(super)`: {line}"
            );
            line["pub(super) ".len()..]
                .split(':')
                .next()
                .unwrap_or_default()
                .to_string()
        })
        .collect();
    assert_eq!(
        heads,
        [
            "connections",
            "next_generation",
            "latest_telemetry",
            "command_waiters",
            "tunnel_senders",
            "nats_sessions",
            "tunnel_relay",
            "telemetry_ingest",
            "ingest_mode_drops",
            "ingest_gates",
            "agent_frames",
            "tunnel_out_requires_owner",
            "nats_relays",
            "license_days",
            "viewer_counts",
            "stop_debounce",
            "nats_for_config",
            "cluster_collectors",
            "remote_on_demand",
            "eviction_log",
            "tunnel_send_timeout_ms",
            "agent_send_timeout_ms",
            "nats_publish_gate",
            "redis_publish_gate",
            "redis_publish_failed_log",
            "stream_cleanups",
            "panic_on_telemetry",
            "store_gate",
            "tunnel_gates",
        ],
        "the fields of struct AgentHub are not the audited 29, each `pub(super)`"
    );
    assert_eq!(
        visibility_word_lines(&body).len(),
        29,
        "a field of struct AgentHub has a second visibility word, or a line that is no field starts with one"
    );
    // the reader on planted text
    let planted = "pub struct AgentHub {\n    a: u8,\n    pub(crate) b: u8,\n    c: Vec<u8>,\n}\n";
    let body = braced_body(planted, "pub struct AgentHub {").expect("the planted struct");
    assert_eq!(visibility_word_lines(&body), vec!["pub(crate) b: u8,"]);
    assert!(braced_body("pub struct AgentHub {\n a: u8,\n", "pub struct AgentHub {").is_none());
    assert!(braced_body("x", "pub struct AgentHub {").is_none());
}

/// `grpc_modes/agent_hub.rs` (VEZHA-37 G1k, step d8): the struct of the hub with its 31 fields and the three types that stood
/// beside it (`TunnelStep` and `TunnelGate`, both `#[cfg(test)]`, and `RemoteOnDemand`), five items and one `impl`
/// (`TunnelGate`), reached through the root's `pub(crate) use agent_hub::*;`. The words: the 31 fields of the hub are
/// `pub(super)` (the runbook's `sed`), so are the 2 fields of the gate and the item and the 2 fields of `RemoteOnDemand` (the
/// compiler's words: the NATS dispatch builds one, the tunnel tests read the gate's permits); the struct, the enum, the
/// gate and its two methods keep the word they had in the root (`pub`, `pub(crate)`). Nothing is wider than the root's
/// `pub(crate)` glob lets it be, and nothing is private that another file reads (41 words in all).
#[test]
fn qa_the_agent_hub_file_has_the_audited_visibility() {
    assert_type_file(
        "grpc_modes/agent_hub.rs",
        &[
            "private use super",
            "pub struct AgentHub",
            "pub(crate) enum TunnelStep",
            "pub(crate) struct TunnelGate",
            "private impl",
            "pub(super) struct RemoteOnDemand",
        ],
        &[
            "pub struct AgentHub {",
            "pub(super) connections: RwLock<HashMap<Uuid, Registration>>,",
            "pub(super) next_generation: AtomicU64,",
            "pub(super) latest_telemetry: RwLock<HashMap<Uuid, grpc::TelemetrySample>>,",
            "pub(super) command_waiters: Arc<RwLock<HashMap<String, CommandWaiter>>>,",
            "pub(super) tunnel_senders: Arc<RwLock<HashMap<String, TunnelEntry>>>,",
            "pub(super) nats_sessions: RwLock<HashMap<String, NatsSession>>,",
            "pub(super) tunnel_relay: TunnelRelayCounters,",
            "pub(super) telemetry_ingest: TelemetryIngestCounters,",
            "pub(super) ingest_mode_drops: crate::metrics::IngestModeDrops,",
            "pub(super) ingest_gates: std::sync::Mutex<HashMap<Uuid, (StreamGeneration, Arc<IngestGate>)>>,",
            "pub(super) agent_frames: Arc<AgentFrameCounters>,",
            "pub(super) tunnel_out_requires_owner: AtomicBool,",
            "pub(super) nats_relays: RwLock<HashMap<Uuid, tokio_util::sync::CancellationToken>>,",
            "pub(super) license_days: RwLock<HashMap<Uuid, f64>>,",
            "pub(super) viewer_counts: RwLock<HashMap<Uuid, Arc<ViewerCounts>>>,",
            "pub(super) stop_debounce:",
            "pub(super) nats_for_config: RwLock<Option<crate::SharedBus>>,",
            "pub(super) cluster_collectors: RwLock<HashMap<Uuid, Vec<String>>>,",
            "pub(super) remote_on_demand: RwLock<HashMap<Uuid, RemoteOnDemand>>,",
            "pub(super) eviction_log: Mutex<EvictionLog>,",
            "pub(super) tunnel_send_timeout_ms: AtomicU64,",
            "pub(super) agent_send_timeout_ms: AtomicU64,",
            "pub(super) nats_publish_gate: PublishGate,",
            "pub(super) redis_publish_gate: PublishGate,",
            "pub(super) redis_publish_failed_log: crate::log_gate::IntervalGate, // one warning per 30 s for a failed telemetry SET (VEZHA-36 O2b)",
            "pub(super) stream_cleanups: AtomicU64,",
            "pub(super) panic_on_telemetry: AtomicBool,",
            "pub(super) store_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,",
            "pub(super) tunnel_gates: Mutex<Vec<(TunnelStep, Arc<TunnelGate>)>>,",
            "pub(crate) enum TunnelStep {",
            "pub(crate) struct TunnelGate {",
            "pub(super) reached: Notify,",
            "pub(super) release: Notify,",
            "pub(crate) async fn reached(&self) {",
            "pub(crate) fn release(&self) {",
            "pub(super) struct RemoteOnDemand {",
            "pub(super) process_entry_limit: i32,",
            "pub(super) active_features: Vec<i32>,",
        ],
    );
}

/// `grpc_modes/runtime_state.rs` (VEZHA-37 G1k, step d8): the runtime state of the gRPC modes, the bounded database helper,
/// the bootstrap-token block; 14 items (`GrpcRuntimeState` with its `impl`, the two `ENROLMENT_DB_CALL_TIMEOUT` constants,
/// `within_db_bound_on`, `BootstrapSession`, `BOOTSTRAP_TOKEN_TTL_MINUTES`, `unissued_bootstrap_token`,
/// `bootstrap_token_hash`, `bootstrap_token_server`, `TakenToken` with its `impl` and its `Drop`, `enum TokenFate`), reached
/// through the root's `pub(crate) use runtime_state::*;` (the glob carries each name at the narrower of its own visibility
/// and `pub(crate)`: the struct is `pub`, its constructor and builders keep their `pub` / `pub(crate)`, every other word is
/// the compiler's `pub(super)`). 45 words: 32 of them are the compiler's (5 items, 11 methods, 16 fields of the three
/// structs; the four fields of `TakenToken` were named by ONE plural `E0451`, a struct literal naming all four) and the
/// other 13 are the words the items had in the root (`pub` x3: the struct, its field `agent_hub` and `new`; `pub(crate)`
/// x10). `bootstrap_token_server`, the two constants, `BOOTSTRAP_TOKEN_TTL_MINUTES` and the `ca` field stay private.
#[test]
fn qa_the_runtime_state_file_has_the_audited_visibility() {
    assert_type_file(
        "grpc_modes/runtime_state.rs",
        &[
            "private use super",
            "pub struct GrpcRuntimeState",
            "private const ENROLMENT_DB_CALL_TIMEOUT",
            "private const ENROLMENT_DB_CALL_TIMEOUT",
            "pub(super) fn within_db_bound_on",
            "pub(super) fn within_bound",
            "pub(super) struct BootstrapSession",
            "private impl",
            "private const BOOTSTRAP_TOKEN_TTL_MINUTES",
            "pub(crate) fn unissued_bootstrap_token",
            "pub(super) fn bootstrap_token_hash",
            "private fn bootstrap_token_server",
            "pub(super) struct TakenToken",
            "private impl",
            "private impl",
            "pub(super) enum TokenFate",
        ],
        &[
            "pub struct GrpcRuntimeState {",
            "pub(super) business_db: crate::PgPool,",
            "pub agent_hub: Arc<AgentHub>,",
            "pub(super) geoip_reader: Option<Arc<maxminddb::Reader<Vec<u8>>>>,",
            "pub(super) cache: crate::SharedCache, // ONE per process (VEZHA-36 O2b): `cache_from_env`, or the `AppState` ports' for the embedded ingress",
            "pub(super) nats_client: Option<crate::SharedBus>,",
            "pub(super) enrolment_guard: Arc<EnrolmentGuard>,",
            "pub(super) ingress_guard: Arc<IngressGuard>,",
            "pub(super) db_call_limit: StdDuration,",
            "pub(super) hello_replay: Arc<crate::nonce_cache::ReplayGuard>,",
            "pub(super) trusted_proxies: Arc<crate::client_ip::TrustedProxies>,",
            "pub(super) client_cert: Arc<crate::client_cert_header::ClientCertRuntime>,",
            // VEZHA-29 S-RAW-3: the MCP store of the Hello admission (the field, its setter and its reader)
            "pub(super) mcp_store: Arc<dyn vezha_application::McpStore>,",
            "pub(super) agent_runtime: Arc<dyn vezha_application::AgentRuntime>,",
            "pub(crate) fn with_agent_runtime(",
            "pub(crate) fn agent_runtime(&self) -> &Arc<dyn vezha_application::AgentRuntime> {",
            "pub(super) async fn within_bound<T>(",
            "pub(crate) fn with_mcp_store(mut self, store: Arc<dyn vezha_application::McpStore>) -> Self {",
            "pub(crate) fn mcp_store(&self) -> &dyn vezha_application::McpStore {",
            "pub(super) async fn within_db_bound_on<T>(",
            "pub(super) struct BootstrapSession {",
            "pub(super) server_id: Uuid,",
            "pub(super) expires_at: Timestamp,",
            "pub fn new(",
            "pub(crate) fn with_client_cert(",
            "pub(crate) fn with_client_cert_outcomes(",
            "pub(super) fn client_cert_headers(",
            "pub(super) async fn client_cert_admits(",
            "pub(crate) fn with_trusted_proxies(",
            "pub(crate) fn trusted_proxies(&self) -> &crate::client_ip::TrustedProxies {",
            "pub(crate) fn with_db_call_limit(mut self, limit: StdDuration) -> Self {",
            "pub(super) async fn within_db_bound<T>(",
            "pub(crate) fn with_ingress_guard(mut self, guard: Arc<IngressGuard>) -> Self {",
            "pub(crate) fn hello_replay(&self) -> &crate::nonce_cache::ReplayGuard {",
            "pub(crate) fn with_enrolment_guard(mut self, guard: Arc<EnrolmentGuard>) -> Self {",
            "pub(super) async fn ca(&self) -> Result<Arc<crate::ca::CaMaterial>, Status> {",
            "pub(super) async fn db(&self) -> Result<crate::PgConn, Status> {",
            "pub(super) async fn issue_bootstrap_token(&self, server_id: Uuid) -> Result<String, Status> {",
            "pub(crate) async fn age_bootstrap_tokens(&self, by: StdDuration) {",
            "pub(super) async fn consume_bootstrap_token(",
            "pub(super) async fn restore_bootstrap_token(&self, token: &str, session: &BootstrapSession) {",
            "pub(crate) fn unissued_bootstrap_token() -> String {",
            "pub(super) fn bootstrap_token_hash(token: &str) -> Vec<u8> {",
            "pub(super) struct TakenToken {",
            "pub(super) state: GrpcRuntimeState,",
            "pub(super) token: String,",
            "pub(super) session: Option<BootstrapSession>,",
            "pub(super) on_drop: bool,",
            "pub(super) fn secret_may_be_stored(&mut self) {",
            "pub(super) fn spent(&mut self) {",
            "pub(super) async fn give_back(&mut self) {",
            "pub(super) enum TokenFate {",
        ],
    );
}
