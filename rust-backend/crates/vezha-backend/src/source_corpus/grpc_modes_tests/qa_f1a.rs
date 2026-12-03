//! VEZHA-37 F1a: the crate-facing export surface of the root of `grpc_modes`, pinned name by name.
//!
//! The root used to carry nine `pub(crate) use child::*;` globs. A glob carries every name of the child at the narrower of
//! its own visibility and `pub(crate)`, so a name that was made `pub(crate)` in a child, for whatever reason, became a name
//! of the whole crate (`crate::grpc_modes::NAME`) with no line of the root that said so, and 13 of the 64 names the nine
//! globs carried were read by nobody outside `grpc_modes` (G1K-Q6; its count of 63 missed the `tokio::task_local!` static
//! `LEGACY_HELLO_TEST_COUNTER`, which the compiler named). F1a replaced them by EXPLICIT lists, `pub(crate) use
//! child::{A, B};`, of exactly the names used outside the tree (the other names stay reachable to the root's own children
//! through the plain `use child::*;` lines the children read with `use super::*;`: those are not a surface, they are the
//! prelude, and `qa_the_root_glob_re_exports_have_exactly_the_audited_visibility` audits them). The test here is the
//! other half: the SURFACE, that is every name a `use` statement of the root brings in with a visibility word (`pub`,
//! `pub(crate)`, `pub(super)`, `pub(in ..)`), with the `#[cfg(test)]` above it, is exactly the audited list below, so a name
//! added to the surface (a new user outside the tree adds one line here, with its reason in the commit), taken off it,
//! made `pub`, re-exported by a glob again or moved to another child is red, and so is a list that names an item the
//! child does not define at `pub(crate)` or `pub`.

use super::*;

/// The WHOLE text of the root (VEZHA-37 F1a QA, F1A-Q1): the production cut of the corpus ends at the first test module
/// (line 152 of the root), so a `pub use` written below it, among the test modules and seams, was outside the text this
/// guard read.
pub(super) fn whole_root() -> &'static str {
    grpc_modes_file("grpc_modes.rs")
}

/// The statements of a root text that carry a visibility word, one row per name: `[#[cfg(test)] ]<visibility>
/// <path>::<name>`, sorted. A glob reads `<path>::*`; an `as` alias reads `<name> as <alias>`; comments and literals are
/// blanked; an attribute other than `#[cfg(test)]` is ignored (it changes no reach).
///
/// VEZHA-37 F1a QA: the reader is token-based, not line-based, so no layout of a statement hides it (a statement over several
/// lines, `use` and its path on different lines, two statements on one line, any spacing in `pub ( crate )`, trailing commas,
/// NESTED braces `a::{b, c::{d, e}}`, which flatten to `a::b`, `a::c::d`, `a::c::e`). Every `#[cfg(..)]` above the
/// statement is part of the row (`#[cfg(not(test))] pub(crate) use ..` is not the row of the same name without it); other
/// attributes change no reach and are ignored. It reads the WHOLE root, below the first test module too
/// (`qa_f1a_review.rs`: a re-export under the test modules was invisible to the production cut).
pub(super) fn surface_rows(text: &str) -> Vec<String> {
    let blanked = blank_comments_and_literals(text);
    let word_char = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut rows: Vec<String> = Vec::new();
    let mut from = 0;
    while let Some(found) = blanked[from..].find("use") {
        let at = from + found;
        from = at + 3;
        let before = blanked[..at].chars().next_back();
        let after = blanked[at + 3..].chars().next();
        if before.is_some_and(word_char) || after.is_some_and(word_char) {
            continue;
        }
        let Some(end) = blanked[at + 3..].find(';') else {
            continue;
        };
        let body = &blanked[at + 3..at + 3 + end];
        // walk back from the `use`: the visibility word, then the attributes
        let mut head = blanked[..at].trim_end();
        let mut visibility = String::new();
        if head.ends_with(')') {
            if let Some(open) = head.rfind('(') {
                let before_paren = head[..open].trim_end();
                if before_paren.ends_with("pub")
                    && !before_paren[..before_paren.len() - 3]
                        .chars()
                        .next_back()
                        .is_some_and(word_char)
                {
                    let inner: Vec<&str> =
                        head[open + 1..head.len() - 1].split_whitespace().collect();
                    visibility = format!("pub({})", inner.join(" "));
                    head = before_paren[..before_paren.len() - 3].trim_end();
                }
            }
        } else if head.ends_with("pub")
            && !head[..head.len() - 3]
                .chars()
                .next_back()
                .is_some_and(word_char)
        {
            visibility = "pub".to_string();
            head = head[..head.len() - 3].trim_end();
        }
        if visibility.is_empty() {
            continue;
        }
        let mut cfgs: Vec<String> = Vec::new();
        while head.ends_with(']') {
            let Some(open) = head.rfind("#[") else { break };
            let attribute: String = head[open + 2..head.len() - 1]
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if attribute.starts_with("cfg(") {
                cfgs.push(format!("#[{attribute}]"));
            }
            head = head[..open].trim_end();
        }
        cfgs.reverse();
        let prefix: String = cfgs.iter().map(|cfg| format!("{cfg} ")).collect();
        for (path, name) in use_rows(body) {
            rows.push(format!("{prefix}{visibility} {path}::{name}"));
        }
    }
    rows.sort();
    rows
}

/// `(path, name)` for each name a `use` body brings in: `a::b::C` is `("a::b", "C")`, `a::{B, c::D}` is `("a", "B")` and
/// `("a::c", "D")`, nested to any depth, `a::*` is `("a", "*")`, `a::B as C` is `("a", "B as C")`.
fn use_rows(body: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    flatten_use_tree(body, "", &mut out);
    out
}

fn flatten_use_tree(tree: &str, prefix: &str, out: &mut Vec<(String, String)>) {
    let tree = tree.trim();
    if tree.is_empty() {
        return;
    }
    let join = |path: &str| -> String {
        let path = path.trim().trim_end_matches("::").trim();
        match (prefix.is_empty(), path.is_empty()) {
            (true, _) => path.to_string(),
            (false, true) => prefix.to_string(),
            (false, false) => format!("{prefix}::{path}"),
        }
    };
    if let Some(open) = tree.find('{') {
        let inner_prefix = join(&tree[..open]);
        let close = tree.rfind('}').unwrap_or(tree.len());
        let inner = &tree[open + 1..close];
        let (mut depth, mut start) = (0usize, 0usize);
        for (i, c) in inner.char_indices() {
            match c {
                '{' => depth += 1,
                '}' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    flatten_use_tree(&inner[start..i], &inner_prefix, out);
                    start = i + 1;
                }
                _ => {}
            }
        }
        flatten_use_tree(&inner[start..], &inner_prefix, out);
        return;
    }
    match tree.rsplit_once("::") {
        Some((path, name)) => out.push((join(path), name.trim().to_string())),
        None => out.push((prefix.to_string(), tree.to_string())),
    }
}

/// The audited surface of the root of `grpc_modes` (VEZHA-37 F1a): every name of it with its visibility and the
/// `#[cfg(test)]` it carries. The first block is the 51 names (of the 64 the nine globs carried) that code outside the
/// tree reads: 11 by production code (`AgentHub`, `GrpcRuntimeState`, `TunnelGuard`, `ENROLMENT_OTP_MAX_ATTEMPTS`, the two
/// server runners, five names of `hub_types`) and 40 only by test code (`#[cfg(test)]`; `StreamCleanup` is one of the
/// 40 and also read by the root's production children through the plain import beside it); the second block is what the
/// root named explicitly before F1a (the guards and limits of the two ingress limiters, and the policy names).
const AUDITED_SURFACE: &[&str] = &[
    // --- the explicit lists F1a made (child by child)
    "pub(crate) agent_hub::AgentHub",
    "#[cfg(test)] pub(crate) agent_hub::TunnelStep",
    "#[cfg(test)] pub(crate) cleanup::StreamCleanup",
    "#[cfg(test)] pub(crate) policy_probes::check_geo_blocks_probe",
    "#[cfg(test)] pub(crate) policy_probes::lookup_geo_place_probe",
    "#[cfg(test)] pub(crate) policy_probes::resolve_server_policy_probe",
    "pub(crate) runtime_state::GrpcRuntimeState",
    // VEZHA-36 O5c: the browser sessions no longer take a guard of the hub (the local link's tunnel keeps it): only the hub's own tests read it
    "#[cfg(test)] pub(crate) tunnel_guard::TunnelGuard",
    // VEZHA-36 O5b: the local link of the agent gateway port (composed by `app_state::agent_gateway`) and, for the tests of the
    // facades, the hub-text-to-gateway-error function the facade `hub_command_error` delegates to
    "pub(crate) local_link::LocalAgentLink",
    // VEZHA-36 O6: the local implementation of the agent directory ports (composed by `app_state::business_ports`, read by the handlers
    // through `Ports::agent_directory` and `Ports::telemetry_viewers`: they name no hub)
    "pub(crate) local_directory::LocalAgentDirectory",
    "#[cfg(test)] pub(crate) local_link::hub_error",
    "#[cfg(test)] pub(crate) nats_dispatch::command_reply_json",
    "#[cfg(test)] pub(crate) nats_dispatch::handle_nats_command",
    "#[cfg(test)] pub(crate) nats_dispatch::handle_nats_tunnel",
    "pub(crate) services::run_enrollment_server",
    "pub(crate) services::run_ingress_server",
    "#[cfg(test)] pub(crate) services::AGENT_STREAM_MAX_DECODING_MESSAGE_SIZE",
    "#[cfg(test)] pub(crate) services::AGENT_STREAM_MAX_ENCODING_MESSAGE_SIZE",
    "#[cfg(test)] pub(crate) services::ENROLLMENT_MAX_DECODING_MESSAGE_SIZE",
    "#[cfg(test)] pub(crate) services::TUNNEL_FRAME_MAX_BYTES",
    "pub(crate) enrolment::ENROLMENT_OTP_MAX_ATTEMPTS",
    "#[cfg(test)] pub(crate) enrolment::EnrolmentAttempt",
    "#[cfg(test)] pub(crate) enrolment::EnrolmentOtp",
    "#[cfg(test)] pub(crate) enrolment::HelloIdentity",
    "#[cfg(test)] pub(crate) enrolment::IDENTITY_FIELD_MAX_BYTES",
    "#[cfg(test)] pub(crate) enrolment::IdentityCause",
    "#[cfg(test)] pub(crate) enrolment::LEGACY_HELLO_TEST_COUNTER",
    "#[cfg(test)] pub(crate) enrolment::LegacyHelloPolicy",
    "#[cfg(test)] pub(crate) enrolment::UNKNOWN_SERVER_PROOF_KEY",
    "#[cfg(test)] pub(crate) enrolment::take_enrolment_otp_attempt",
    "#[cfg(test)] pub(crate) enrolment::used_up_warning",
    "#[cfg(test)] pub(crate) enrolment::validate_join_otp",
    "#[cfg(test)] pub(crate) enrolment::validate_reconnect_otp",
    "#[cfg(test)] pub(crate) enrolment::verify_hello_identity",
    "pub(crate) hub_types::COMMAND_WAITER_DROPPED",
    "pub(crate) hub_types::HubErrorKind",
    "pub(crate) hub_types::SESSION_ENDED_CLOSE_REASON",
    "pub(crate) hub_types::TunnelKind",
    "pub(crate) hub_types::TunnelOutVerdict",
    "#[cfg(test)] pub(crate) hub_types::AGENT_SEND_TIMEOUT",
    "#[cfg(test)] pub(crate) hub_types::AGENT_STUCK_ERROR",
    "#[cfg(test)] pub(crate) hub_types::EVICTION_FLAP_MAX",
    "#[cfg(test)] pub(crate) hub_types::EVICTION_FLAP_WINDOW",
    "#[cfg(test)] pub(crate) hub_types::EVICTION_SEND_TIMEOUT",
    "#[cfg(test)] pub(crate) hub_types::HUB_COMMAND_TIMED_OUT",
    "#[cfg(test)] pub(crate) hub_types::HUB_NOT_CONNECTED",
    "#[cfg(test)] pub(crate) hub_types::HUB_SEND_FAILED",
    "#[cfg(test)] pub(crate) hub_types::LiveSessionCounts",
    "#[cfg(test)] pub(crate) hub_types::NatsSessionRecord",
    "#[cfg(test)] pub(crate) hub_types::SESSION_EVICTED_OWNER_ENDED_REASON",
    "#[cfg(test)] pub(crate) hub_types::SESSION_EVICTED_REASON",
    "#[cfg(test)] pub(crate) hub_types::StreamGeneration",
    "#[cfg(test)] pub(crate) hub_types::StreamRegistration",
    "#[cfg(test)] pub(crate) hub_types::TUNNEL_SEND_TIMEOUT",
    // --- named explicitly before F1a
    "pub(crate) crate::enrolment_guard::EnrolmentGuard",
    "pub(crate) crate::enrolment_guard::EnrolmentLimits",
    "pub(crate) crate::ingress_guard::IngressGuard",
    "pub(crate) crate::ingress_guard::IngressLimits",
    "#[cfg(test)] pub(crate) agent_frames::AgentFrameStats",
    "#[cfg(test)] pub(crate) policy::ServerPolicy",
    "#[cfg(test)] pub(crate) policy::compute_license_days",
    "#[cfg(test)] pub(crate) policy::pin_writes_tried",
    "#[cfg(test)] pub(crate) policy::send_policy_update",
    "pub(crate) policy::load_licence_of_server",
    "pub(crate) policy::resolve_hello_policy",
    "pub(crate) policy::settle_hello_pin",
];

fn audited_sorted() -> Vec<String> {
    let mut rows: Vec<String> = AUDITED_SURFACE
        .iter()
        .map(|row| (*row).to_string())
        .collect();
    rows.sort();
    rows
}

/// The crate-facing export surface of `grpc_modes.rs` is exactly the audited list, names and visibility words.
#[test]
fn qa_the_crate_facing_export_surface_of_grpc_modes_is_exactly_the_audited_list() {
    let found = surface_rows(whole_root());
    let expected = audited_sorted();
    let missing: Vec<&String> = expected.iter().filter(|row| !found.contains(row)).collect();
    let extra: Vec<&String> = found.iter().filter(|row| !expected.contains(row)).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "the re-exports with a visibility word in grpc_modes.rs are not the audited surface (qa_f1a.rs, \
         AUDITED_SURFACE). In the root and not audited (a new name of the crate: audit it, with its user): {extra:?}; \
         audited and not in the root: {missing:?}"
    );
    assert_eq!(found.len(), expected.len(), "a row twice: {found:?}");
}

/// No row of the surface is wider than `pub(crate)` and none is a glob once the globs are replaced: a `pub use` is a
/// name of the library the day this binary is split into one, and a glob carries what the child chooses to make
/// `pub(crate)`.
#[test]
fn qa_the_surface_of_grpc_modes_has_no_name_wider_than_pub_crate() {
    for row in surface_rows(whole_root()) {
        let words = row.trim_start_matches("#[cfg(test)] ");
        assert!(
            words.starts_with("pub(crate) "),
            "a re-export of the root that is not `pub(crate)`: {row}"
        );
    }
}

/// Every name an explicit list takes from a child of the root is a top-level item of that child with the word `pub` or
/// `pub(crate)` (a `pub(super)` item cannot be re-exported at `pub(crate)`: the compiler says E0364, and a child that
/// widens the item to make the line compile is a widening this test and the visibility audits of the child both see);
/// the `#[cfg(test)]` of the item, if any, is on the row.
#[test]
fn qa_every_name_the_root_lists_is_a_pub_crate_item_of_its_child() {
    let files = grpc_modes_production_files();
    let mut seen = 0;
    for row in surface_rows(whole_root()) {
        let test_row = row.starts_with("#[cfg(test)] ");
        let words = row.trim_start_matches("#[cfg(test)] ");
        let Some((_, path_and_name)) = words.split_once(' ') else {
            panic!("a row without a path: {row}")
        };
        let Some((path, name)) = path_and_name.rsplit_once("::") else {
            panic!("a row without a name: {row}")
        };
        if path.contains("::") || name == "*" {
            continue; // a path outside the tree (`crate::..`) or a glob: other tests read those
        }
        let child_path = format!("grpc_modes/{path}.rs");
        let from_disk;
        let child = if let Some((_, text)) = files.iter().find(|(p, _)| *p == child_path) {
            *text
        } else if test_row {
            // a test-only child (`policy_probes.rs`) is not in the production corpus: read it from disk
            from_disk = as_in_the_corpus(&child_path);
            from_disk.as_str()
        } else {
            panic!("the row {row} names a child the corpus does not hold: {child_path}")
        };
        let (word, test_item) = item_word(child, name)
            .unwrap_or_else(|| panic!("{name} is not a top-level item of {child_path} ({row})"));
        assert!(
            word == "pub(crate)" || word == "pub",
            "{path}::{name} is `{word}` in its child: re-exporting it at pub(crate) would widen it ({row})"
        );
        assert!(
            test_row || !test_item,
            "{path}::{name} is test-only in its child and the row is not: {row}"
        );
        seen += 1;
    }
    // every row of the audited table that names a child of the tree by a plain path was read (the others are the limiters
    // of `crate::..` and the globs)
    let child_rows = AUDITED_SURFACE
        .iter()
        .filter(|row| {
            let path = row.rsplit_once("::").map_or("", |(path, _)| path);
            !row.ends_with("::*") && !path.contains("crate::")
        })
        .count();
    assert_eq!(seen, child_rows, "rows read against rows of the table");
    assert!(seen >= 16, "the test read only {seen} rows");
}

/// The visibility word (`private`, `pub(super)`, `pub(crate)`, `pub`, ..) and whether a `#[cfg(test)]` is on the item of
/// the top-level item `name` of `text`.
fn item_word(text: &str, name: &str) -> Option<(String, bool)> {
    for item in top_level_items(text) {
        let head = item.head.trim();
        if head.contains("task_local!") {
            // `tokio::task_local! { pub(crate) static NAME: T; }` defines items: read the statics of its body
            let body = text
                .lines()
                .skip(item.line - 1)
                .take_while(|line| *line != "}");
            for line in body {
                let line = line.trim();
                if line.starts_with("//") {
                    continue;
                }
                let Some((before, after)) = line.split_once("static ") else {
                    continue;
                };
                if after.split(':').next().map(str::trim) == Some(name) {
                    let word = match before.trim() {
                        "" => "private".to_string(),
                        other => other.to_string(),
                    };
                    return Some((word, item.test_only));
                }
            }
            continue;
        }
        let (word, rest) = match head.strip_prefix("pub") {
            Some(after) => {
                let after = after.trim_start();
                match after.strip_prefix('(') {
                    Some(inner) => match inner.split_once(')') {
                        Some((w, tail)) => (format!("pub({})", w.trim()), tail.trim_start()),
                        None => continue,
                    },
                    None => ("pub".to_string(), after),
                }
            }
            None => ("private".to_string(), head),
        };
        let words: Vec<&str> = rest
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|w| {
                !w.is_empty() && !["async", "unsafe", "extern", "default", "safe"].contains(w)
            })
            .collect();
        let (kind, mut at) = (words.first().copied().unwrap_or(""), 1);
        if kind == "const" && matches!(words.get(1), Some(&"fn")) {
            at = 2;
        }
        if kind == "static" && words.get(1) == Some(&"mut") {
            at = 2;
        }
        if ![
            "fn", "struct", "enum", "const", "static", "type", "trait", "union",
        ]
        .contains(&kind)
            && !(kind == "const" && at == 2)
        {
            continue;
        }
        if words.get(at).copied() == Some(name) {
            return Some((word, item.test_only));
        }
    }
    None
}

/// The reader on planted text: every form of a re-export, and the lines that are no surface.
#[test]
fn qa_the_surface_reader_sees_every_form_of_a_re_export() {
    let text = "\
use std::fmt;
use child::Hidden;
pub(crate) use a::One;
pub(crate) use a::{Two, Three};
#[cfg(test)]
pub(crate) use b::Four;
#[cfg(test)] pub(crate) use b::{
    Five,
    Six,
};
pub use c::Seven;
pub(super) use c::Eight;
pub(in crate::grpc_modes) use c::Nine;
pub(crate) use d::*;
pub(crate) use e::Ten as Eleven;
#[allow(unused_imports)]
pub(crate) use f::Twelve;
// pub(crate) use g::Commented;
const NOT_A_USE: &str = \"pub(crate) use h::InAString;\";
pub(crate) use i::{j::Thirteen};
";
    let mut expected = vec![
        "pub(crate) a::One",
        "pub(crate) a::Two",
        "pub(crate) a::Three",
        "#[cfg(test)] pub(crate) b::Four",
        "#[cfg(test)] pub(crate) b::Five",
        "#[cfg(test)] pub(crate) b::Six",
        "pub c::Seven",
        "pub(super) c::Eight",
        "pub(in crate::grpc_modes) c::Nine",
        "pub(crate) d::*",
        "pub(crate) e::Ten as Eleven",
        "pub(crate) f::Twelve",
        "pub(crate) i::j::Thirteen",
    ];
    expected.sort_unstable();
    assert_eq!(surface_rows(text), expected);
}
