//! Source guard (VEZHA-192): no client-visible gRPC text is built from an upstream error.
//!
//! The tonic status of a failed read carries the decoder's own words (and, in `Debug`, the
//! `details` and `metadata` of the status; tonic 0.14 changed that text, which is how the leak
//! showed). VEZHA-176 closed it for the first message, VEZHA-182 for the database and VEZHA-253
//! made the rule structural: `clippy.toml` denies every `tonic::Status` constructor that takes
//! a runtime text, and `fixed_status::fixed` takes a `&'static str`. This test is the second
//! line: it reads the production code of the gRPC modules and refuses what clippy cannot see
//! (an `#[allow]`, a constructor that a new tonic adds, a Welcome refusal text built at run time,
//! the read of the first message formatting its cause).

use crate::grpc_ingress_tests::{identifiers_with_lines, production_code_only};

/// The files the guard reads: the gRPC module tree through the source corpus (VEZHA-37 G1a: `grpc_modes.rs` and
/// every production child module, so the code a cut moves out of the root file is read where it lands), then
/// the status helper and the shared hello text.
fn sources() -> Vec<(&'static str, &'static str)> {
    let mut sources = crate::source_corpus::grpc_modes_production_files();
    sources.extend([
        ("fixed_status.rs", include_str!("fixed_status.rs")),
        (
            "hello_text.rs",
            include_str!("../../vezha-domain/src/hello_text.rs"),
        ),
    ]);
    sources
}

/// Identifiers that put the text of another status or error into a new status.
const TEXT_FROM_AN_ERROR: &[&str] = &[
    "from_error",
    "try_from_error",
    "with_details",
    "with_metadata",
    "with_details_and_metadata",
    "from_error_generic",
];

/// What is wrong in `sources`; empty when the guard holds. A function of its input so that the
/// planted-failure tests below can run it over text that breaks each rule.
fn violations(sources: &[(&str, &str)]) -> Vec<String> {
    let mut found = Vec::new();
    for (file, source) in sources {
        let code = production_code_only(source);
        for (line, word) in identifiers_with_lines(&code) {
            if TEXT_FROM_AN_ERROR.contains(&word) {
                found.push(format!(
                    "{file}:{line}: `{word}` builds a status from an upstream error's text"
                ));
            }
        }
        // a Welcome refusal text is a literal or a constant, never a run-time value
        for call in ["rejected_welcome(", "rejected_welcome_with("] {
            for (at, _) in code.match_indices(call) {
                let preceded_by_fn = code[..at].trim_end().ends_with("fn");
                if preceded_by_fn || code[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_')
                {
                    continue;
                }
                // `rejected_welcome` hands its own parameter to `rejected_welcome_with`; its
                // callers are checked at their call sites
                let before = &code[..at];
                let recent = &before[before.len().saturating_sub(200)..];
                if recent.contains("fn rejected_welcome(") {
                    continue;
                }
                let args = &code[at + call.len()..];
                let last = args.split(')').next().unwrap_or("");
                let text = last.rsplit(',').next().unwrap_or(last).trim();
                let allowed = text.starts_with('"')
                    || (!text.is_empty()
                        && text
                            .chars()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'));
                if !allowed {
                    let line = code[..at].matches('\n').count() + 1;
                    found.push(format!(
                        "{file}:{line}: the refusal text of a Welcome is built at run time: `{text}`"
                    ));
                }
            }
        }
    }
    found
}

#[test]
fn no_client_visible_grpc_text_is_built_from_an_upstream_error() {
    assert_eq!(violations(&sources()), Vec::<String>::new());
}

/// The body of `read_first_message`, comments dropped, string contents kept.
fn read_first_message_body(source: &str) -> String {
    let start = source
        .find("async fn read_first_message(")
        .expect("read_first_message");
    let body = &source[start..];
    let end = body.find("\n}\n").expect("the end of the function");
    body[..end]
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// What the first-message read may do with the status it failed with: look at its CODE for the
/// log. Its text, its `Debug`, its `Display`, its details and its metadata never leave it, and
/// the answer is the one fixed text.
fn first_message_read_is_fixed(source: &str) -> Result<(), String> {
    let body = read_first_message_body(source);
    for banned in [
        "format!",
        "cause.message()",
        ".to_string()",
        "{:?}",
        "{:#?}",
        "{cause",
        "{err",
        "{status",
        "details()",
        "metadata()",
        "Status::from",
        "Err(cause)",
    ] {
        if body.contains(banned) {
            return Err(format!(
                "read_first_message uses `{banned}`: the answer to an unauthenticated peer is one fixed text"
            ));
        }
    }
    if !body.contains("fixed(Code::Internal, \"[0x000C0007] failed to read first message\")") {
        return Err("read_first_message does not answer with the fixed 0x000C0007 text".into());
    }
    // the status is read in one place only: its code, for the server log
    if body.matches("cause").count() != 2 || !body.contains("cause.code()") {
        return Err("read_first_message does more with the failed status than log its code".into());
    }
    Ok(())
}

#[test]
fn the_first_message_read_answers_with_one_fixed_text_and_logs_only_the_code() {
    assert_eq!(
        first_message_read_is_fixed(crate::source_corpus::GRPC_MODES),
        Ok(())
    );
}

// ---- planted failures: the guard is not vacuous --------------------------------------------

#[test]
fn planted_the_old_debug_text_in_the_first_message_read_is_found() {
    // what the ingress answered before VEZHA-176, and what tonic 0.14 changed the text of
    let planted = crate::source_corpus::GRPC_MODES.replace(
        "fixed(Code::Internal, \"[0x000C0007] failed to read first message\")",
        "Status::internal(format!(\"[0x000C0007] failed to read first message: {cause:?}\"))",
    );
    assert_ne!(
        planted,
        crate::source_corpus::GRPC_MODES,
        "the plant did not apply"
    );
    let result = first_message_read_is_fixed(&planted);
    assert!(result.is_err(), "the old Debug formatting went unnoticed");
}

#[test]
fn planted_a_status_made_from_an_error_and_a_run_time_refusal_text_are_found() {
    let planted = [(
        "planted.rs",
        "fn a(e: Box<dyn std::error::Error + Send + Sync>) -> Status { Status::from_error(e) }\n\
         fn b(cause: &str) -> Welcome { rejected_welcome(&format!(\"refused: {cause}\")) }\n\
         fn c() -> Welcome { rejected_welcome(\"a literal\") }\n\
         fn d() -> Welcome { rejected_welcome_with(Reason::X, SOME_CONSTANT) }\n",
    )];
    let found = violations(&planted);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found[0].contains("from_error"), "{found:?}");
    assert!(found[1].contains("built at run time"), "{found:?}");
}
