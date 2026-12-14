//! VEZHA-37 G1f QA: what the slice's own guards left open (the cut of `grpc_modes/services.rs`).
//!
//! * The message-size limits are pinned by `the_services_are_built_with_their_limits` over the WHOLE corpus: each of the
//!   four `.max_*_message_size(..)` lines occurs once SOMEWHERE. Swapping the two limits between the two server runners
//!   (the enrolment runner built with the agent stream's 4 MiB, the ingress runner with the enrolment's 1 MiB) leaves
//!   every count unchanged (plant M11 of the G1f QA: only the behaviour tests of the real enrolment runner, which send
//!   an oversize request, are red, not one pin of the text), and the h2 KEEPALIVE of the ingress runner (15 s interval, 20 s
//!   timeout) is pinned by nothing but a database test that moves a clock by 10 s steps and so cannot tell 15 from 16 or
//!   20 from 21 (plants M8 and M9 were green in both tiers; the windows are pinned by
//!   `grpc_wire_probe_tests::the_servers_announce_the_http2_settings_the_agent_was_built_against`). The runners are read
//!   here one by one.
//! * The visibility guards of `qa_g1e` read the head of a top-level item and the lines that BEGIN with `pub`: a `pub` that
//!   does not begin a line (a tuple field `struct S(pub(crate) T);`, an attribute and its item on one line) is invisible to
//!   both (plants W5 and W6). The word is counted over the whole blanked text here.

use super::*;

fn services_production() -> &'static str {
    grpc_modes_production_files()
        .into_iter()
        .find(|(path, _)| *path == "grpc_modes/services.rs")
        .expect("the corpus holds grpc_modes/services.rs")
        .1
}

/// The text of the function whose head starts with `head`, up to the first line that is exactly `}` (a top-level
/// function ends at a column-0 brace), with all whitespace removed so that a rustfmt rewrap cannot move a pin.
fn function_without_whitespace(source: &str, head: &str) -> String {
    let from = source
        .find(head)
        .unwrap_or_else(|| panic!("`{head}` is not in the text"));
    let tail = &source[from..];
    let end = tail.find("\n}\n").expect("the end of the function") + 2;
    tail[..end].chars().filter(|c| !c.is_whitespace()).collect()
}

fn no_whitespace(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Each runner is built with ITS OWN limits and settings, and with nothing of the other's.
#[test]
fn qa_each_server_runner_carries_its_own_limits_and_h2_settings() {
    let source = services_production();
    let enrollment = function_without_whitespace(source, "pub async fn run_enrollment_server<F>(");
    let ingress = function_without_whitespace(source, "pub async fn run_ingress_server<F>(");
    for line in [
        ".max_decoding_message_size(ENROLLMENT_MAX_DECODING_MESSAGE_SIZE)",
        ".max_encoding_message_size(ENROLLMENT_MAX_ENCODING_MESSAGE_SIZE)",
        // the unreadable-request scrub wraps the Enrollment service and nothing else
        ".add_service(ScrubDecodeStatus(",
    ] {
        assert_eq!(
            enrollment.matches(&no_whitespace(line)).count(),
            1,
            "run_enrollment_server must carry exactly one `{line}`"
        );
    }
    for line in [
        ".max_decoding_message_size(AGENT_STREAM_MAX_DECODING_MESSAGE_SIZE)",
        ".max_encoding_message_size(AGENT_STREAM_MAX_ENCODING_MESSAGE_SIZE)",
        // the h2 settings of the ingress listener (the agent applies matching client-side bumps in `build_channel()`): a
        // keepalive of 15 s with 20 s to answer, flow-control windows of 4 MiB per stream and 8 MiB per connection
        ".http2_keepalive_interval(Some(std::time::Duration::from_secs(15)))",
        ".http2_keepalive_timeout(Some(std::time::Duration::from_secs(20)))",
        ".initial_stream_window_size(4 * 1024 * 1024)",
        ".initial_connection_window_size(8 * 1024 * 1024)",
    ] {
        assert_eq!(
            ingress.matches(&no_whitespace(line)).count(),
            1,
            "run_ingress_server must carry exactly one `{line}`"
        );
    }
    for foreign in [
        "AGENT_STREAM_MAX",
        "http2_keepalive",
        "window_size",
        "TUNNEL_FRAME",
    ] {
        assert!(
            !enrollment.contains(foreign),
            "run_enrollment_server carries `{foreign}`: a setting of the ingress listener"
        );
    }
    for foreign in ["ENROLLMENT_MAX", "ScrubDecodeStatus"] {
        assert!(
            !ingress.contains(foreign),
            "run_ingress_server carries `{foreign}`: a setting of the enrolment listener"
        );
    }
}

/// The number of times the WORD `pub` occurs in `text` (a blanked text: no comment, no literal), in any position.
fn pub_words(blanked: &str) -> usize {
    let bytes = blanked.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    blanked
        .match_indices("pub")
        .filter(|(at, _)| {
            (*at == 0 || !word(bytes[at - 1])) && bytes.get(at + 3).is_none_or(|c| !word(*c))
        })
        .count()
}

/// The word `pub` occurs in the production text of `grpc_modes/services.rs` exactly twelve times: the two runners, the five
/// size constants, and the five `pub(super)` words of the audit (`qa_g1e`), wherever they stand in a line. The line readers
/// of `qa_g1e` see a visibility only at the head of an item or at the start of a line; this one sees a tuple field
/// (`struct ScrubDecodeStatus<S>(pub(crate) S);`) and an attribute with its item on one line as well.
#[test]
fn qa_the_word_pub_occurs_twelve_times_in_the_services_file_in_any_position() {
    let blanked = blank_comments_and_literals(services_production());
    assert_eq!(
        pub_words(&blanked),
        12,
        "a visibility word of grpc_modes/services.rs that the audit does not list (or one less)"
    );
}

/// VEZHA-37 G1h: the same count for the method files of the AgentHub cut (`grpc_modes/hub_*.rs`), wherever the word
/// stands (the line reader of `qa_g1e` sees it only at the start of a line): the visibility words of each audited list.
/// `hub_publish.rs`: the two `pub(super)` methods and the two `pub(crate)` test-only setters (4). `hub_ingest.rs`: all
/// fourteen methods carry a word (3 `pub(super)`, 4 `pub`, 7 `pub(crate)`). `hub_commands.rs`: eleven of its fourteen (5
/// `pub(super)`, 3 `pub`, 3 `pub(crate)`; `send_to_agent`, `evict_stuck_stream` and `await_result` are private).
/// `hub_tunnels.rs` (VEZHA-37 G1i and G1j d6b, G1k): twenty-nine of its 32 (1 `pub(super)`, 24 `pub(crate)`, 4 `pub`;
/// `count_live_sessions`, `companions_with_queued_frames` and, since G1k, `close_stalled_tunnel` are private). `hub_config.rs` (G1j d5): eleven of its 13 (1 `pub(super)`, 1 `pub(crate)`,
/// 9 `pub`; `with_flap_limit` and `get_viewer_counts` are private). `hub_registration.rs` (G1j d7): twelve of its 16 (3
/// `pub(super)`, 7 `pub(crate)`, 2 `pub`; `flap_verdict`, `close_tunnels_of`, `close_tunnels_where` and `publish_closed` are
/// private). The type files of step d1 (G1h) and its rest (G1j): `hub_types.rs` 133 (78 `pub(super)`, 33 `pub(crate)`,
/// 22 `pub`: 124 in G1h, 9 more in G1j), `eviction.rs` 15 (all `pub(super)`), `tunnel_guard.rs` 23 (16 `pub(super)`, 1
/// `pub(crate)`, 6 `pub`), `cleanup.rs` 3 (G1j: all `pub(crate)`).
#[test]
fn qa_the_word_pub_occurs_in_the_hub_child_files_exactly_as_audited() {
    for (path, expected) in [
        ("grpc_modes/hub_publish.rs", 4),
        ("grpc_modes/hub_ingest.rs", 14),
        ("grpc_modes/hub_commands.rs", 11),
        ("grpc_modes/hub_tunnels.rs", 29),
        ("grpc_modes/hub_config.rs", 11),
        ("grpc_modes/hub_registration.rs", 12),
        // (131 since VEZHA-36 O5b: `HubErrorKind::wire` and `from_wire` moved to the relay wire, over the ports kinds; 124 since O5c: `from_nats_stop_kind` and the two types of the hub's count of relayed sessions are gone)
        ("grpc_modes/hub_types.rs", 124),
        ("grpc_modes/cleanup.rs", 3),
        ("grpc_modes/eviction.rs", 15),
        ("grpc_modes/tunnel_guard.rs", 22),
        // VEZHA-37 G1k (step d8): the hub's struct with its 31 `pub(super)` fields, the gate and `RemoteOnDemand` (41 words)
        ("grpc_modes/agent_hub.rs", 39),
        // the runtime state and the bootstrap-token block (48 words: 32 the compiler's, 13 the items' own, and the 3 of the MCP store of
        // the Hello admission, VEZHA-29 S-RAW-3: the `pub(super)` field, `with_mcp_store`, `mcp_store`)
        ("grpc_modes/runtime_state.rs", 52),
    ] {
        let text = grpc_modes_production_files()
            .into_iter()
            .find(|(candidate, _)| *candidate == path)
            .unwrap_or_else(|| panic!("the corpus holds {path}"))
            .1;
        assert_eq!(
            pub_words(&blank_comments_and_literals(text)),
            expected,
            "a visibility word of {path} that the audit does not list (or one less)"
        );
    }
}

/// The counter on planted text: every position, no false hit in a comment, a literal or a longer word.
#[test]
fn qa_the_pub_word_counter_sees_every_position_and_nothing_else() {
    let text = "pub fn a() {}\n\
                struct S(pub(crate) u8);\n\
                #[allow(dead_code)] pub(super) fn b() {}\n\
                struct T { x: u8, pub y: u8 }\n\
                // pub in a comment\n\
                /* pub(crate) in a block comment */\n\
                const L: &str = \"pub(crate)\";\n\
                fn pubsub() {} fn is_pub() {} fn pub_x() {}\n\
                pub(in crate::grpc_modes) struct U;\n";
    assert_eq!(pub_words(&blank_comments_and_literals(text)), 5);
    assert_eq!(pub_words(""), 0);
    assert_eq!(pub_words("pub"), 1);
    assert_eq!(pub_words("(pub)"), 1);
}

/// What the production text of `grpc_modes/services.rs` may reach for besides the database and the hub, by counted
/// word (VEZHA-37 G1f QA, plants M5 to M7, A1, A2, A6: a read of the environment, a `std::net` socket, a spawned task, the
/// application clock and a client-visible status built from an upstream error were each GREEN in every plain test and the
/// arch gate when added INSIDE an existing function; only a new top-level item, which the visibility guard lists, made
/// them red by accident). The file has: ONE environment read (`LEGACY_HELLO_POLICY` of the ingress runner), TWO spawned
/// tasks (the registered stream's task and its policy loop), ONE monotonic clock read (the hello deadline), no wall clock,
/// no socket of its own, no file, no process, and no `Status` constructor (every answer is built by `fixed`, or is the
/// status of a callee passed on with `?`; a status made from an upstream error's text is the leak
/// `upstream_text_guard_tests` looks for, but only in the forms it knows).
#[test]
fn qa_the_services_file_reaches_for_the_environment_clock_network_and_tasks_only_as_audited() {
    let production = services_production();
    let blanked = blank_comments_and_literals(production);
    let count = |needle: &str| blanked.matches(needle).count();
    for (needle, expected) in [
        ("std::env::", 1),
        ("tokio::spawn(", 2),
        ("Instant::now(", 1),
        ("SystemTime", 0),
        ("OffsetDateTime", 0),
        ("now_utc", 0),
        ("std::net", 0),
        ("TcpStream", 0),
        ("TcpListener", 0),
        ("UdpSocket", 0),
        ("std::fs", 0),
        ("tokio::fs", 0),
        ("std::process", 0),
        ("tokio::process", 0),
        ("std::thread", 0),
        ("spawn_blocking", 0),
        ("Status::", 0),
        ("Status {", 0),
        // the certificate mint path: ONE mint, ONE draw of the identity secret, ONE take of the bootstrap token and ONE CA
        // read per enrolment mint (plant M1, a second `mint_agent_cert` in the same call, was green in both tiers)
        ("mint_agent_cert(", 1),
        ("rand::rng()", 1),
        ("fill_bytes(", 1),
        ("consume_bootstrap_token(", 1),
        ("issue_bootstrap_token(", 2),
        (".ca()", 1),
    ] {
        assert_eq!(
            count(needle),
            expected,
            "`{needle}` occurs {} times in the production text of grpc_modes/services.rs, the audit says {expected}",
            count(needle)
        );
    }
    // the one environment read is the policy of the ingress runner
    assert!(
        production.contains("std::env::var(\"LEGACY_HELLO_POLICY\")"),
        "the one environment read of the file is LEGACY_HELLO_POLICY"
    );
}
