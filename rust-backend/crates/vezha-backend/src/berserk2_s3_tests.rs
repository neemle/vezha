//! BERSERK run 2, stage 3: the unit tests of the pure functions this stage took out of handlers
//! and layers (the e-mail comparison of the login, the envelope table of the extractor refusals,
//! the one definition of "framework text refusal") and of the registry of codes. Plain tier.

use std::collections::BTreeMap;
use std::path::Path;

use axum::http::StatusCode;

use crate::auth_first::{is_framework_text_refusal_of, rejection_envelope};
use crate::codes;
use crate::{AGENT_BINARY_FILENAMES, agent_download_candidates, vouched_email_is_submitted};

// ---------------------------------------------------------------------------------------------
// VEZHA-64 (3): the identity the provider vouches for is the one the caller named
// ---------------------------------------------------------------------------------------------

#[test]
fn the_vouched_email_is_compared_case_insensitively_and_trimmed() {
    // the caller's e-mail is trimmed and lower-cased before it is compared (`login_oidc`)
    assert!(vouched_email_is_submitted(
        "user@vezha.test",
        "user@vezha.test"
    ));
    assert!(vouched_email_is_submitted(
        "User@Vezha.TEST",
        "user@vezha.test"
    ));
    assert!(vouched_email_is_submitted(
        "  user@vezha.test \t",
        "user@vezha.test"
    ));
}

#[test]
fn another_identity_is_never_the_submitted_one() {
    for (vouched, submitted) in [
        ("other@vezha.test", "user@vezha.test"),
        ("user@vezha.test.evil", "user@vezha.test"),
        ("xuser@vezha.test", "user@vezha.test"),
        ("user+tag@vezha.test", "user@vezha.test"),
        ("", "user@vezha.test"),
        // a submitted value that is empty never matches a vouched one that is not
        ("user@vezha.test", ""),
    ] {
        assert!(
            !vouched_email_is_submitted(vouched, submitted),
            "{vouched:?} vs {submitted:?}"
        );
    }
}

#[test]
fn the_comparison_folds_ascii_only() {
    // a non-ASCII letter is not folded: the dotted capital I is not an `i`
    assert!(!vouched_email_is_submitted("İ@vezha.test", "i@vezha.test"));
    assert!(vouched_email_is_submitted("É@vezha.test", "É@vezha.test"));
}

// ---------------------------------------------------------------------------------------------
// VEZHA-64 (6): the envelope table and the one definition of a framework refusal
// ---------------------------------------------------------------------------------------------

#[test]
fn the_envelope_table_has_three_statuses_with_three_distinct_codes_and_texts() {
    let rows: Vec<(StatusCode, u64, &str)> = [
        StatusCode::BAD_REQUEST,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        StatusCode::UNPROCESSABLE_ENTITY,
    ]
    .into_iter()
    .map(|status| {
        let (code, text) = rejection_envelope(status).expect("an envelope");
        (status, code, text)
    })
    .collect();
    assert_eq!(
        rows,
        vec![
            (
                StatusCode::BAD_REQUEST,
                codes::ERR_REQUEST_REJECTED_BAD_REQUEST,
                "the request could not be read"
            ),
            (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                codes::ERR_REQUEST_REJECTED_MEDIA_TYPE,
                "unsupported content type"
            ),
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                codes::ERR_REQUEST_REJECTED_UNPROCESSABLE,
                "the request body does not fit the route"
            ),
        ]
    );
    assert_eq!(
        [rows[0].1, rows[1].1, rows[2].1],
        [0x00FF0011, 0x00FF0012, 0x00FF0013]
    );
}

#[test]
fn every_other_status_is_left_alone_by_the_envelope_table() {
    for status in [
        StatusCode::OK,
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
        StatusCode::NOT_FOUND,
        StatusCode::METHOD_NOT_ALLOWED,
        StatusCode::PAYLOAD_TOO_LARGE,
        StatusCode::UPGRADE_REQUIRED,
        StatusCode::INTERNAL_SERVER_ERROR,
    ] {
        assert_eq!(rejection_envelope(status), None, "{status}");
    }
}

#[test]
fn a_framework_text_refusal_is_a_refusal_status_with_a_text_plain_body() {
    for status in [
        StatusCode::BAD_REQUEST,
        StatusCode::PAYLOAD_TOO_LARGE,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        StatusCode::UNPROCESSABLE_ENTITY,
        StatusCode::UPGRADE_REQUIRED,
    ] {
        assert!(
            is_framework_text_refusal_of(status, Some("text/plain; charset=utf-8")),
            "{status}"
        );
        assert!(
            is_framework_text_refusal_of(status, Some("text/plain")),
            "{status}"
        );
        assert!(
            !is_framework_text_refusal_of(status, Some("application/json")),
            "{status}"
        );
        assert!(!is_framework_text_refusal_of(status, None), "{status}");
    }
    for status in [
        StatusCode::OK,
        StatusCode::UNAUTHORIZED,
        StatusCode::NOT_FOUND,
        StatusCode::INTERNAL_SERVER_ERROR,
    ] {
        assert!(
            !is_framework_text_refusal_of(status, Some("text/plain")),
            "{status}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// VEZHA-64 (8) / VEZHA-225: the path logic of the agent download, apart from the IO
// ---------------------------------------------------------------------------------------------

#[test]
fn a_known_binary_name_gives_the_sfx_then_the_raw_file_in_the_given_directory() {
    let base = Path::new("/srv/agents");
    for &name in AGENT_BINARY_FILENAMES {
        let [(sfx, sfx_name), (raw, raw_name)] =
            agent_download_candidates(base, name).expect("a known name");
        assert_eq!(sfx, base.join(format!("{name}.sfx")));
        assert_eq!(sfx_name, format!("{name}.sh"));
        assert_eq!(raw, base.join(name));
        assert_eq!(raw_name, name);
    }
}

#[test]
fn a_name_that_is_not_a_known_binary_never_reaches_a_path() {
    let base = Path::new("/srv/agents");
    let known = AGENT_BINARY_FILENAMES[0];
    for name in [
        "",
        ".",
        "..",
        "../etc/passwd",
        "..\\etc\\passwd",
        "/etc/passwd",
        "a/b",
        "%2e%2e%2fetc%2fpasswd",
        &format!("{known}.sfx"),
        &format!("{known}.sh"),
        &format!("{known}/"),
        &format!("./{known}"),
        &known.to_uppercase(),
        &format!("{known}\0"),
    ] {
        assert_eq!(agent_download_candidates(base, name), None, "{name:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// the registry of codes
// ---------------------------------------------------------------------------------------------

/// Every `pub(crate) const ERR_...: u64 = 0x...;` of `codes.rs`, as `(name, value)`.
fn registered_codes() -> Vec<(String, u64)> {
    include_str!("codes.rs")
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("pub(crate) const ERR_")?;
            let (name, value) = rest.split_once(": u64 = 0x")?;
            let digits = value.strip_suffix(';')?;
            Some((
                format!("ERR_{name}"),
                u64::from_str_radix(digits, 16).expect("hex digits"),
            ))
        })
        .collect()
}

#[test]
fn no_two_registered_codes_share_a_value() {
    let mut seen: BTreeMap<u64, String> = BTreeMap::new();
    for (name, value) in registered_codes() {
        if let Some(first) = seen.insert(value, name.clone()) {
            panic!("{name} and {first} are both {value:#010X}");
        }
    }
    assert!(seen.len() > 40, "the scan read only {} codes", seen.len());
}

/// VEZHA-151 retired three codes of the upgrade route. Nothing answers them, and none may be
/// registered again by accident (the reason is in `codes.rs`).
#[test]
fn the_codes_retired_by_vezha_151_are_not_registered() {
    let registered: Vec<u64> = registered_codes()
        .into_iter()
        .map(|(_, value)| value)
        .collect();
    for retired in [0x000D0007, 0x000D000F, 0x000D0010] {
        assert!(!registered.contains(&retired), "{retired:#010X}");
    }
    // and the codes the transport answers with are
    for live in [
        0x000D0008, 0x000D0009, 0x000D000A, 0x000D000B, 0x000D0011, 0x000D0012, 0x000D0013,
        0x000D0014, 0x000D0015,
    ] {
        assert!(registered.contains(&live), "{live:#010X}");
    }
}

/// The run's codes are spelled by their constant in the places that answer with them: `main.rs`
/// has no literal of a code the registry names for the VEZHA-64 / 151 / 189 / 198 answers.
#[test]
fn the_answers_of_run_2_use_the_named_constants_not_literals() {
    let main = crate::source_corpus::MAIN;
    let production = &main[..main
        .find("\nmod tests {")
        .expect("the test module of main.rs")];
    for literal in [
        "0x00FF0006",
        "0x00FF0011",
        "0x00FF0012",
        "0x00FF0013",
        "0x000A0001",
        "0x000A0004",
        "0x00030030",
        "0x000D0008",
        "0x000D0009",
        "0x000D000A",
        "0x000D000B",
        "0x000D0011",
        "0x000D0012",
        "0x000D0013",
    ] {
        // a doc line or a comment may name a code; a call or a struct literal may not
        let spelled: Vec<&str> = production
            .lines()
            .filter(|line| {
                let line = line.trim_start();
                !line.starts_with("//") && line.contains(literal)
            })
            .collect();
        assert!(
            spelled.is_empty(),
            "{literal} is spelled as a literal in main.rs: {spelled:?}"
        );
    }
}
