//! VEZHA-206: the cap on the stored command text (`audit_command`). Plain tier, no database.
//! The cap at the terminal parser and through the real relay and database is in
//! `terminal_audit_tests.rs` and `http_characterization_streaming_tests.rs`.

use std::borrow::Cow;

use super::audit_command::{
    AUDIT_COMMAND_MAX_CHARS, CUT_MARKER, cap_audit_command, cap_audit_command_counted,
    truncation_marker,
};

const CAP: usize = AUDIT_COMMAND_MAX_CHARS;

fn chars(text: &str) -> usize {
    text.chars().count()
}

#[test]
fn the_cap_is_4096_characters_and_the_marker_has_the_documented_form() {
    assert_eq!(CAP, 4096);
    assert_eq!(truncation_marker(7), "…[truncated 7 chars]");
    assert_eq!(truncation_marker(0), "…[truncated 0 chars]");
}

#[test]
fn a_command_of_4095_characters_is_stored_unchanged_and_not_copied() {
    let command = "a".repeat(CAP - 1);
    let stored = cap_audit_command(&command);
    assert_eq!(stored, command.as_str());
    assert!(matches!(stored, Cow::Borrowed(_)));
}

#[test]
fn a_command_of_exactly_4096_characters_is_stored_unchanged() {
    let command = "b".repeat(CAP);
    let stored = cap_audit_command(&command);
    assert_eq!(stored, command.as_str());
    assert!(matches!(stored, Cow::Borrowed(_)));
}

#[test]
fn a_command_of_4097_characters_loses_one_and_says_so() {
    let command = format!("{}Z", "c".repeat(CAP));
    assert_eq!(
        cap_audit_command(&command),
        format!("{}…[truncated 1 chars]", "c".repeat(CAP))
    );
}

#[test]
fn a_399000_character_command_is_at_most_the_cap_and_the_marker() {
    let command = "d".repeat(399_000);
    let stored = cap_audit_command(&command);
    let marker = truncation_marker(399_000 - CAP);
    assert_eq!(marker, "…[truncated 394904 chars]");
    assert_eq!(stored, format!("{}{marker}", "d".repeat(CAP)));
    assert!(chars(&stored) <= CAP + chars(&marker));
}

#[test]
fn the_empty_command_is_empty() {
    assert_eq!(cap_audit_command(""), "");
}

#[test]
fn a_multibyte_command_is_counted_in_characters_not_bytes() {
    // 4096 two-byte characters are 8192 bytes and still within the cap
    let two_byte = "é".repeat(CAP);
    assert_eq!(two_byte.len(), 2 * CAP);
    assert_eq!(cap_audit_command(&two_byte), two_byte.as_str());
    // one more is over it
    let over = format!("{two_byte}é");
    assert_eq!(
        cap_audit_command(&over),
        format!("{two_byte}…[truncated 1 chars]")
    );
}

#[test]
fn a_cut_never_lands_inside_a_character() {
    // 3-byte and 4-byte characters straddling every byte offset around the boundary
    for unit in ["€", "😀", "日"] {
        for pad in 0..4 {
            let command = format!("{}{}", "x".repeat(pad), unit.repeat(CAP + 5));
            let stored = cap_audit_command(&command).into_owned();
            // valid UTF-8 by construction (a String); the kept part is exactly the cap
            // `pad + 5` characters are over the cap
            let marker = truncation_marker(pad + 5);
            let kept = stored
                .strip_suffix(marker.as_str())
                .unwrap_or_else(|| panic!("marker missing for {unit} pad {pad}"));
            assert_eq!(chars(kept), CAP, "{unit} pad {pad}");
            assert!(command.starts_with(kept), "{unit} pad {pad}");
        }
    }
}

#[test]
fn the_marker_counts_the_characters_not_the_bytes() {
    let command = format!("{}{}", "a".repeat(CAP), "😀".repeat(10));
    assert_eq!(
        cap_audit_command(&command),
        format!("{}…[truncated 10 chars]", "a".repeat(CAP))
    );
}

#[test]
fn capping_twice_is_the_same_as_capping_once() {
    for command in [
        String::new(),
        "ls".to_string(),
        "a".repeat(CAP),
        "a".repeat(CAP + 1),
        "é".repeat(CAP + 100),
        "z".repeat(399_000),
    ] {
        let once = cap_audit_command(&command).into_owned();
        let twice = cap_audit_command(&once).into_owned();
        assert_eq!(once, twice, "{} chars", chars(&command));
    }
}

#[test]
fn a_row_cut_by_the_terminal_parser_is_left_as_it_is_and_a_fake_cut_marker_is_not() {
    // the cut row of the VEZHA-156 cut-and-continue: 4096 characters and the exact cut marker
    let cut = format!("{}{CUT_MARKER}", "a".repeat(CAP));
    assert!(CUT_MARKER.contains(&CAP.to_string()));
    assert_eq!(cap_audit_command(&cut), cut.as_str());
    assert!(matches!(cap_audit_command(&cut), Cow::Borrowed(_)));
    // a cut row is NOT always 4096 characters: the parser trims the blanks at the end of the row
    // before it appends the marker (integration fix 1), so 1 to 4096 characters and the marker
    // are a capped text too, and so is the same before a truncation marker
    for head in [1, 4041, 4042, 4044, 4090, CAP - 1, CAP] {
        let cut = format!("{}{CUT_MARKER}", "a".repeat(head));
        assert_eq!(cap_audit_command(&cut), cut.as_str(), "{head} characters");
        let truncated = format!("{}{}", "a".repeat(head), truncation_marker(1234));
        assert_eq!(cap_audit_command(&truncated), truncated.as_str(), "{head}");
    }
    // the marker after MORE than the cap (4097 and up), or with a tail behind it, is just text
    for fake in [
        format!("{}{CUT_MARKER}", "a".repeat(CAP + 1)),
        format!("{}{CUT_MARKER}tail", "a".repeat(CAP)),
        format!("{}{}", "a".repeat(CAP), CUT_MARKER.trim_start()),
    ] {
        let stored = cap_audit_command(&fake).into_owned();
        assert!(
            stored.ends_with(&truncation_marker(chars(&fake) - CAP)),
            "{stored:?}"
        );
    }
}

#[test]
fn a_text_that_only_looks_like_a_marker_is_still_cut() {
    // the recognition is of the exact shape after exactly 4096 characters: an attacker's text
    // cannot smuggle a long tail past the cap by ending in something marker-like
    let faked = format!(
        "{}…[truncated 5 chars]{}",
        "a".repeat(CAP),
        "tail".repeat(100)
    );
    let stored = cap_audit_command(&faked).into_owned();
    assert!(
        stored.ends_with(&truncation_marker(chars(&faked) - CAP)),
        "{stored:?}"
    );
    assert!(chars(&stored) < CAP + 40);
    // a marker with letters, or an empty number, is no marker either
    for tail in ["…[truncated x chars]", "…[truncated  chars]"] {
        let text = format!("{}{tail}", "a".repeat(CAP));
        assert!(
            cap_audit_command(&text).ends_with(&truncation_marker(chars(tail))),
            "{tail}"
        );
    }
}

#[test]
fn a_counted_line_gets_the_marker_with_the_sum_of_both_counts() {
    let kept = "k".repeat(CAP);
    assert_eq!(
        cap_audit_command_counted(&kept, 100),
        format!("{kept}…[truncated 100 chars]")
    );
    // kept over the cap AND counted characters: both are in the number
    let more = format!("{kept}1234");
    assert_eq!(
        cap_audit_command_counted(&more, 6),
        format!("{kept}…[truncated 10 chars]")
    );
    // nothing counted and not over the cap: unchanged
    assert_eq!(cap_audit_command_counted(&kept, 0), kept.as_str());
}

#[test]
fn the_count_does_not_overflow() {
    let kept = "k".repeat(CAP);
    let stored = cap_audit_command_counted(&kept, usize::MAX);
    assert!(stored.ends_with(&format!("…[truncated {} chars]", usize::MAX)));
}

#[test]
fn the_stored_length_is_bounded_for_any_input_shape() {
    let widest = chars(&truncation_marker(usize::MAX));
    for command in [
        "😀".repeat(50_000),
        "a".repeat(1_000_000),
        format!("{}{}", "a".repeat(CAP), truncation_marker(usize::MAX)),
        format!("{}{}", "a".repeat(CAP - 3), "…[truncated 5 chars]"),
    ] {
        assert!(
            chars(&cap_audit_command(&command)) <= CAP + widest,
            "{} chars",
            chars(&command)
        );
    }
}

// ---- the writer task (database tier) ------------------------------------------------------------

/// The writer task caps the text of EVERY line right before the INSERT, whatever the caller
/// queued: the parser caps too, but the guarantee of the row is the writer's.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_writer_caps_a_line_that_reaches_it_uncapped() {
    use super::pg_test_harness::TestDb;
    use uuid::Uuid;

    let db = TestDb::create().await.expect("a test database");
    let client = crate::connect_postgres(db.url(), "audit-command-test")
        .await
        .unwrap();
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    client
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) \
             VALUES ('{owner}', '{owner}@command.test', 'x', 'u', false); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
             VALUES ('{cluster}', '{owner}', 'c', 300)"
        ))
        .await
        .unwrap();
    let pool = crate::PgPool::new(db.url(), "audit-command-writer")
        .await
        .unwrap();
    let mut audit = crate::TerminalAuditCtx {
        pool: Some(pool),
        cluster_id: cluster,
        user_id: owner,
        server_id: Uuid::new_v4(),
        ip: None,
        user_email: "op@command.test".to_string(),
        cmd_buf: String::new(),
        cmd_over: Default::default(),
        in_escape: false,
        writer: None,
        input: Default::default(),
    };
    audit.audit_lines(vec![
        "m".repeat(399_000),
        "ls".to_string(),
        "é".repeat(CAP + 1),
    ]);
    audit.finish().await;
    let rows: Vec<String> = client
        .query(
            "SELECT metadata->>'command' FROM audit_log WHERE action = 'TerminalCommand' \
             ORDER BY created_at",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(
        rows,
        vec![
            format!("{}…[truncated 394904 chars]", "m".repeat(CAP)),
            "ls".to_string(),
            format!("{}…[truncated 1 chars]", "é".repeat(CAP)),
        ]
    );
}
