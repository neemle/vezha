//! VEZHA-37 G1j QA: guards for the holes the independent review of the d5 / d6-rest / d7 / d1-rest cuts found.
//!
//! * G1J-Q1: the NATS subject literal and the key prefixes in the files of the AgentHub cut. The dev's note said the
//!   inline-subject golden of O1b no longer kills a `"vezha.` literal planted in a hub method file and that the arch gate
//!   was the only killer. It is not: `nats_wire_qa_tests::qa_every_family_of_a_vezha_literal_in_the_production_source_is_in_the_registry_or_is_not_a_subject`
//!   reads `GRPC_MODES_PRODUCTION` (every production file of the tree, found by `build.rs` from the `mod` declarations) and
//!   is red for a planted `"vezha.telemetry.accepted"` in each of the four files (QA plants of the G1j review). What that census cannot
//!   see is a subject spelled in pieces (`"vezha"` and a separate tail), a key prefix (`"vezha:`), or a corpus that stops
//!   reading a file. The test here closes the first two gaps in the plain tier, naming the file (the third is the corpus
//!   guards of `grpc_modes_tests.rs`: every `.rs` file of the tree is listed, none is an orphan, the corpus text is the
//!   file on disk end to end).

use super::*;

fn production_of(path: &str) -> &'static str {
    grpc_modes_production_files()
        .into_iter()
        .find(|(candidate, _)| *candidate == path)
        .unwrap_or_else(|| panic!("the corpus holds {path}"))
        .1
}

/// Every production file of the AgentHub cut and the root, the files a subject or a key prefix must never appear in.
const CUT_FILES: [&str; 13] = [
    "grpc_modes.rs",
    "grpc_modes/agent_hub.rs",
    "grpc_modes/runtime_state.rs",
    "grpc_modes/hub_publish.rs",
    "grpc_modes/hub_ingest.rs",
    "grpc_modes/hub_commands.rs",
    "grpc_modes/hub_tunnels.rs",
    "grpc_modes/hub_config.rs",
    "grpc_modes/hub_registration.rs",
    "grpc_modes/hub_types.rs",
    "grpc_modes/eviction.rs",
    "grpc_modes/tunnel_guard.rs",
    "grpc_modes/cleanup.rs",
];

/// The text of `source` without whole-line comments (`//`, `///`, `//!`): the doc comments of the hub files name
/// `vezha.tunnel-out.*` subjects in prose, which is no spelling.
fn without_comment_lines(source: &str) -> String {
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The forms of a subject or key prefix that the O1b census (`"vezha.`) does not read.
fn subject_or_key_forms(text: &str) -> Vec<&'static str> {
    [
        "\"vezha.",
        "\"vezha\"",
        "\"vezha:",
        "\"vezha-",
        "b\"vezha",
        "r\"vezha",
        "r#\"vezha",
    ]
    .into_iter()
    .filter(|form| text.contains(form))
    .collect()
}

/// A SQL statement at the start of a string literal: only the arch gate (`raw-sql-literal`) read the hub files for it, and
/// the gate is not in the plain tier (the three such literals of the bootstrap tokens, which were the root's until d8, stand
/// in `runtime_state.rs` since G1k: that file is read for the exact four forms it holds, the root and every other file for
/// none).
fn sql_forms(text: &str) -> Vec<&'static str> {
    sql_form_counts(text)
        .into_iter()
        .map(|(form, _)| form)
        .collect()
}

/// [`sql_forms`] with the number of times each form occurs (a form that does not occur is left out). VEZHA-37 G1k: the
/// bootstrap-token statements of `runtime_state.rs` are pinned by COUNT, not by form (a second `"DELETE ` literal added to
/// that file survived the plain tier when only the set of forms was read: plant L10 of the G1k plants; the arch gate's
/// `raw-sql-literal 3 -> 4` was its only killer).
fn sql_form_counts(text: &str) -> Vec<(&'static str, usize)> {
    [
        "\"SELECT ",
        "\"INSERT ",
        "\"UPDATE ",
        "\"DELETE ",
        "\"WITH ",
        "r\"SELECT ",
        "r#\"SELECT ",
    ]
    .into_iter()
    .filter_map(|form| {
        let n = text.matches(form).count();
        (n > 0).then_some((form, n))
    })
    .collect()
}

#[test]
fn qa_no_file_of_the_agent_hub_cut_spells_a_subject_or_a_key_prefix() {
    let mut hits = Vec::new();
    for path in CUT_FILES {
        let text = without_comment_lines(production_of(path));
        for form in subject_or_key_forms(&text) {
            hits.push(format!("{path}: {form}"));
        }
        if path == "grpc_modes/runtime_state.rs" {
            // VEZHA-37 G1k (step d8): the bootstrap-token block holds the statements of the bootstrap tokens (the issue `WITH ..
            // INSERT`, the test-only ageing `UPDATE`, the take `DELETE`, the put-back `INSERT`: 3 in production, the arch
            // gate's `raw-sql-literal` 3): exactly these four statements (one literal of each form) and no other. It was the
            // root's until d8.
            // VEZHA-29 S-RAW-7: the three production statements (the issue `WITH .. INSERT`, the take `DELETE`, the put-back `INSERT`) are
            // the `AgentRuntime` port's now (`vezha-adapter-postgres/src/agent_runtime.rs`); what the file holds is the ONE test-only
            // `UPDATE` of `age_bootstrap_tokens` (a test seam, a statement of the test's own), and no other
            assert_eq!(
                sql_form_counts(&text),
                [("\"UPDATE ", 1)],
                "the SQL statements of grpc_modes/runtime_state.rs are not the audited one (the test-only ageing of the tokens)"
            );
        } else {
            for form in sql_forms(&text) {
                hits.push(format!("{path}: {form}"));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "a hub file spells a NATS subject, a Redis key prefix or a SQL statement (build the subject through `nats_calls.rs`, go through the cache and database ports): {hits:?}"
    );
    for planted in [
        "let q = \"SELECT id FROM servers\";",
        "let q = \"UPDATE servers SET x = 1\";",
        "let q = r#\"SELECT 1\"#;",
        "let q = \"DELETE FROM servers\";",
    ] {
        assert!(
            !sql_forms(&without_comment_lines(planted)).is_empty(),
            "the SQL reader does not see `{planted}`"
        );
    }
    assert!(
        sql_forms("let m = \"selected: UPDATE of the row\";").is_empty(),
        "a word inside a message is no statement"
    );
    // the reader on planted text: each form is seen, a comment line and a name that only starts alike are not
    for planted in [
        "let s = \"vezha.cmd.x\";",
        "let s = format!(\"{}.cmd\", \"vezha\");",
        "let k = \"vezha:telemetry:1\";",
        "let k = b\"vezha.x\";",
        "let k = r\"vezha.x\";",
        "let k = r#\"vezha.x\"#;",
        "let k = \"vezha-tunnel\";",
    ] {
        assert!(
            !subject_or_key_forms(&without_comment_lines(planted)).is_empty(),
            "the reader does not see `{planted}`"
        );
    }
    for harmless in [
        "/// the subject `vezha.tunnel-out.*` in prose\nfn f() {}",
        "// \"vezha.cmd\" in a comment\nfn f() {}",
        "let target = \"vezha_backend::grpc_modes\";",
    ] {
        assert!(
            subject_or_key_forms(&without_comment_lines(harmless)).is_empty(),
            "the reader sees a hit in `{harmless}`"
        );
    }
}
