//! AUDIT-3 (QA finding F5 of AUDIT-2): the name of an alert group is unbounded text and part of the subject and the body of every notice of
//! the group (RUSTSEC-2026-0666 made a million-line-feed body cost 27.8 s on lettre 0.11.24). A notice shows at most 256 characters of a name
//! (`group_name::display_group_name`) and the API refuses a new name of more than 200 (`group_name_too_long`, the HTTP side in
//! `http_characterization_alerts_tests.rs`). A child module of the evaluator tests.

use std::borrow::Cow;

use super::*;
use crate::alert_eval::group_name::{
    GROUP_NAME_DISPLAY_CHARS, GROUP_NAME_MAX_CHARS, display_group_name, group_met_notice,
    group_name_too_long, group_still_met_notice,
};

const ELLIPSIS: char = '\u{2026}';

/// The names a person can type, by the width of their characters in UTF-8 (1, 2, 3 and 4 octets) and a line feed.
fn sample_names(chars: usize) -> Vec<(&'static str, String)> {
    ["a", "\u{e9}", "\u{20ac}", "\u{1f600}", "\n"]
        .iter()
        .map(|c| (*c, c.repeat(chars)))
        .collect()
}

#[test]
fn the_bounds_are_ordered_so_that_no_name_the_api_accepts_is_ever_cut() {
    const { assert!(GROUP_NAME_MAX_CHARS == 200) };
    const { assert!(GROUP_NAME_DISPLAY_CHARS == 256) };
    const { assert!(GROUP_NAME_MAX_CHARS < GROUP_NAME_DISPLAY_CHARS) };
}

#[test]
fn a_name_up_to_the_display_bound_is_shown_whole_and_not_copied() {
    for chars in [0, 1, 10, 199, 200, 201, 255, 256] {
        for (unit, name) in sample_names(chars) {
            let shown = display_group_name(&name);
            assert_eq!(shown, name.as_str(), "{chars} x {unit:?}");
            assert!(
                matches!(shown, Cow::Borrowed(_)),
                "{chars} x {unit:?}: no copy"
            );
        }
    }
}

#[test]
fn a_longer_name_is_cut_to_the_display_bound_with_an_ellipsis_on_a_character_boundary() {
    for chars in [257, 258, 300, 1000, 100_000] {
        for (unit, name) in sample_names(chars) {
            let shown = display_group_name(&name);
            assert_eq!(
                shown.chars().count(),
                GROUP_NAME_DISPLAY_CHARS,
                "{chars} x {unit:?}: the ellipsis is inside the bound"
            );
            assert!(shown.ends_with(ELLIPSIS), "{chars} x {unit:?}");
            let kept: String = shown.chars().take(GROUP_NAME_DISPLAY_CHARS - 1).collect();
            assert_eq!(
                kept,
                unit.repeat(GROUP_NAME_DISPLAY_CHARS - 1),
                "{chars} x {unit:?}: the first 255 characters are the name's own"
            );
            // a `String` is valid UTF-8 by construction; the point is that the cut did not panic inside a multi-byte character
            assert_eq!(
                shown.len(),
                (GROUP_NAME_DISPLAY_CHARS - 1) * unit.len() + ELLIPSIS.len_utf8()
            );
        }
    }
}

#[test]
fn the_cut_never_falls_inside_a_character_of_a_mixed_name() {
    // every offset of the cut against every width: a name of 300 characters whose widths cycle 1, 2, 3, 4 octets, started at each of the four phases
    let cycle = ['x', '\u{e9}', '\u{20ac}', '\u{1f600}'];
    for phase in 0..4 {
        let name: String = (0..300).map(|i| cycle[(i + phase) % 4]).collect();
        let shown = display_group_name(&name);
        assert_eq!(shown.chars().count(), GROUP_NAME_DISPLAY_CHARS, "{phase}");
        let kept: Vec<char> = shown.chars().take(GROUP_NAME_DISPLAY_CHARS - 1).collect();
        let own: Vec<char> = name.chars().take(GROUP_NAME_DISPLAY_CHARS - 1).collect();
        assert_eq!(kept, own, "{phase}");
        assert!(shown.ends_with(ELLIPSIS));
    }
}

#[test]
fn a_name_of_a_million_line_feeds_is_shown_as_256_characters() {
    let name = "\n".repeat(1_000_000);
    let shown = display_group_name(&name);
    assert_eq!(shown.chars().count(), GROUP_NAME_DISPLAY_CHARS);
    assert_eq!(shown.len(), 255 + ELLIPSIS.len_utf8());
}

#[test]
fn a_new_name_is_too_long_from_the_201st_character_counted_in_characters_not_octets() {
    for (unit, _) in sample_names(0) {
        assert!(!group_name_too_long(&unit.repeat(0)), "{unit:?} x 0");
        assert!(
            !group_name_too_long(&unit.repeat(GROUP_NAME_MAX_CHARS)),
            "{unit:?} x 200: the bound itself is accepted"
        );
        assert!(
            group_name_too_long(&unit.repeat(GROUP_NAME_MAX_CHARS + 1)),
            "{unit:?} x 201"
        );
        assert!(
            group_name_too_long(&unit.repeat(1_000_000)),
            "{unit:?} x 1M"
        );
    }
    // octets are not what is counted: 200 four-octet characters are 800 octets and fine, and 150 two-octet ones plus 51 ASCII are 201 characters
    assert!(!group_name_too_long(&"\u{1f600}".repeat(200)));
    assert!(group_name_too_long(&format!(
        "{}{}",
        "\u{e9}".repeat(150),
        "a".repeat(51)
    )));
}

#[test]
fn the_notices_of_a_group_show_the_cut_name_in_the_subject_and_the_text() {
    let name = format!("{}\n{}", "n".repeat(300), "m".repeat(300));
    let shown = display_group_name(&name).into_owned();
    // the expected text is pinned here, not only computed by the function under test
    assert_eq!(shown.chars().count(), GROUP_NAME_DISPLAY_CHARS);
    assert_eq!(shown, format!("{}{ELLIPSIS}", &name[..255]));
    assert!(name.len() > shown.len());
    let (subject, text) = group_met_notice("web-01", &name, "Critical");
    assert_eq!(subject, format!("Alert Group: {shown}"));
    assert_eq!(
        text,
        format!("Server web-01: all conditions in '{shown}' met (Critical)")
    );
    let (subject, text) = group_still_met_notice("web-01", &name, "Warning", "severity raised");
    assert_eq!(subject, format!("Alert Group: {shown} (severity raised)"));
    assert_eq!(
        text,
        format!("Server web-01: all conditions in '{shown}' still met (Warning), severity raised")
    );
    // and a name of ordinary size reads exactly as before the bound existed
    assert_eq!(
        group_met_notice("web-01", "cpu and memory", "Critical"),
        (
            "Alert Group: cpu and memory".to_string(),
            "Server web-01: all conditions in 'cpu and memory' met (Critical)".to_string()
        )
    );
}

/// The body the evaluator sends for a group of this name, as the real code writes it (the text of the notice and `notice_body`).
fn body_for(name: &str) -> (String, String) {
    let (subject, text) = group_met_notice("web-01", name, "Critical");
    let body = notice_body(&text, Uuid::nil(), Uuid::nil());
    (subject, body)
}

#[test]
fn a_group_of_a_million_line_feeds_makes_a_small_body_and_a_small_mail() {
    let name = "\n".repeat(1_000_000);
    let (subject, body) = body_for(&name);
    assert!(
        body.len() < 1024,
        "the body of the notice is {} octets",
        body.len()
    );
    assert!(
        body.matches('\n').count() < 300,
        "{} line feeds",
        body.matches('\n').count()
    );
    // through the mail facade as the worker uses it: what reaches the adapter is as small
    let mail = crate::mail_for("ops@vezha.test", &subject, &body);
    assert!(mail.body.len() < 1024 && mail.subject.len() < 300);
}

/// The same name, stored before the bound (a database written by another path), through the REAL evaluator: the published request is small.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_stored_with_a_huge_name_notifies_with_the_name_cut() {
    let w = world().await;
    w.channels().await;
    let cluster = w.id("cluster_id");
    let group = Uuid::new_v4();
    // 5 000 characters of mixed width, line feeds among them: stored through SQL, as a row older than the API bound is
    let name: String = (0..5000)
        .map(|i| ['n', '\n', '\u{e9}', '\u{20ac}'][i % 4])
        .collect();
    w.biz
        .execute(
            "INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds)
             VALUES ($1, $2, $3, $4, 300)",
            &[&group, &w.id("owner_user_id"), &cluster, &name],
        )
        .await
        .unwrap();
    let cpu = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, Some(group))
        .await;
    let mem = w
        .rule(
            "mem.used_pct",
            "Above",
            Some(80),
            Some(95),
            300,
            Some(group),
        )
        .await;
    let all = [cpu.clone(), mem.clone()];
    let telemetry = w.telemetry("server_id", 1, &[]);
    let mut triggers = HashMap::new();
    triggers.insert(cpu.id, trigger(&cpu, Severity::Crit, 99.0));
    triggers.insert(mem.id, trigger(&mem, Severity::Warn, 85.0));
    evaluate_groups(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &all,
        &triggers,
        &telemetry,
    )
    .await;
    let shown = display_group_name(&name).into_owned();
    assert_eq!(shown.chars().count(), GROUP_NAME_DISPLAY_CHARS);
    let requests = w.published("vezha.notification.request").await;
    assert_eq!(requests.len(), 2, "one request per channel");
    for request in &requests {
        let json = request.json();
        assert_eq!(json["subject"], format!("Alert Group: {shown}"));
        let body = json["body"].as_str().expect("a text body");
        assert!(
            body.contains(&format!("all conditions in '{shown}' met (Critical)")),
            "{body}"
        );
        assert!(
            body.chars().count() < 1024,
            "{} characters",
            body.chars().count()
        );
        let long_prefix: String = name.chars().take(300).collect();
        assert!(!body.contains(&long_prefix), "the stored name is not in it");
    }
    // the stored name itself is untouched (display only)
    let stored: String = w
        .biz
        .query_one(
            "SELECT name FROM alert_rule_groups WHERE id = $1",
            &[&group],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(stored, name);
}

/// The two places that write a group notice take the text from `group_name`; a notice that formats `group.name` itself would skip the cut
/// (a source scan, the weakest pin: the run-time test above covers the first notice, this one covers both).
#[test]
fn the_evaluator_writes_no_group_notice_text_of_its_own() {
    let source = include_str!("../../alert_eval.rs");
    let production = &source[..source.find("\n#[cfg(test)]").unwrap_or(source.len())];
    assert!(
        production.contains("group_met_notice(") && production.contains("group_still_met_notice("),
        "both notices come from group_name.rs"
    );
    for (n, line) in production.lines().enumerate() {
        let formats = line.contains("format!(") || line.contains("info!(");
        assert!(
            !(formats && line.contains("group.name")),
            "line {}: `group.name` is formatted into a text without the cut: {line}",
            n + 1
        );
    }
    // and the multi-line `format!` forms: no `group.name` argument line at all in production code
    assert!(
        !production
            .lines()
            .any(|l| l.trim().trim_end_matches(',') == "group.name"),
        "a bare `group.name` argument"
    );
}
