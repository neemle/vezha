use std::collections::BTreeMap;

use uuid::Uuid;
use vezha_application::{MessageLink, NotificationMessage, Severity};

use crate::text::{
    chat_text, clean, defang_mentions, fit_key, html_escape, one_line, truncate_bytes,
    truncate_chars, usable_labels, usable_links,
};

fn message() -> NotificationMessage {
    NotificationMessage {
        id: Uuid::from_u128(1),
        severity: Severity::Critical,
        title: "CPU high".to_string(),
        body: "97%".to_string(),
        labels: BTreeMap::new(),
        dedupe_key: "k".to_string(),
        links: Vec::new(),
    }
}

#[test]
fn clean_drops_control_characters_and_bidi_overrides_but_keeps_line_breaks_and_tabs() {
    assert_eq!(clean("a\r\nb\tc\u{0}d\u{7}e\u{1b}[31mf"), "a\nb\tcde[31mf");
    assert_eq!(clean("ab\u{202e}cd\u{2066}ef\u{200f}"), "abcdef");
    assert_eq!(clean("caf\u{e9} \u{1f600}"), "caf\u{e9} \u{1f600}");
    assert_eq!(one_line("a\nb\tc\r\nd"), "a b c d");
}

#[test]
fn truncation_counts_characters_or_bytes_and_never_splits_one() {
    assert_eq!(truncate_chars("abc", 3), "abc");
    assert_eq!(truncate_chars("abcd", 3), "ab\u{2026}");
    assert_eq!(truncate_chars("abcd", 1), "\u{2026}");
    assert_eq!(truncate_chars("abcd", 0), "");
    assert_eq!(
        truncate_chars("\u{e9}\u{e9}\u{e9}\u{e9}", 3)
            .chars()
            .count(),
        3
    );

    assert_eq!(truncate_bytes("abc", 3), "abc");
    for max in 3..40 {
        let text = "\u{e9}\u{1f600}x".repeat(10);
        let cut = truncate_bytes(&text, max);
        assert!(cut.len() <= max, "{max}: {} bytes", cut.len());
        assert!(cut.ends_with('\u{2026}'));
        assert!(text.starts_with(cut.trim_end_matches('\u{2026}')));
    }
    // a limit smaller than the ellipsis itself: nothing of the text, and still no panic
    assert_eq!(truncate_bytes("abcdef", 2), "\u{2026}");
}

#[test]
fn a_key_that_fits_is_kept_and_any_other_is_its_hash() {
    assert_eq!(
        fit_key("incident-1:db-01", 255, "fallback"),
        "incident-1:db-01"
    );
    assert_eq!(fit_key("", 255, "fallback"), "fallback");
    let long = "k".repeat(300);
    let hashed = fit_key(&long, 255, "fallback");
    assert_eq!(hashed.len(), 64);
    assert_eq!(
        hashed,
        fit_key(&long, 255, "other"),
        "stable: the same key maps to the same hash"
    );
    assert_ne!(hashed, fit_key(&"k".repeat(301), 255, "x"));
    // spaces, non-ASCII, path steps
    for odd in ["a b", "caf\u{e9}", ".", "..", "a\nb"] {
        assert_eq!(fit_key(odd, 255, "f").len(), 64, "{odd:?}");
    }
    // a known SHA-256: of "a b"
    // the hash is SHA-256 in hex (checked against Python's hashlib, outside this code)
    assert_eq!(
        fit_key("a b", 255, "f"),
        "c8687a08aa5d6ed2044328fa6a697ab8e96dc34291e8c2034ae8c38e6fcc6d65"
    );
}

#[test]
fn only_absolute_http_links_without_userinfo_survive() {
    let links = [
        ("ok", "https://vezha.example.test/incidents/1?a=b&c=d"),
        ("plain http", "http://vezha.example.test/x"),
        ("js", "javascript:alert(1)"),
        ("data", "data:text/html,<script>alert(1)</script>"),
        ("relative", "/incidents/1"),
        ("bare", "vezha.example.test/x"),
        ("userinfo", "https://user:pw@vezha.example.test/x"),
        ("user only", "https://user@vezha.example.test/x"),
        ("empty", ""),
        ("ftp", "ftp://vezha.example.test/x"),
        ("mailto", "mailto:a@b.test"),
        ("with space", "https://vezha.example.test/a b"),
    ]
    .map(|(text, url)| MessageLink {
        text: text.to_string(),
        url: url.to_string(),
    });
    let kept = usable_links(&links);
    let texts: Vec<&str> = kept.iter().map(|(t, _)| t.as_str()).collect();
    assert_eq!(texts, vec!["ok", "plain http", "with space"]);
    assert_eq!(kept[0].1, "https://vezha.example.test/incidents/1?a=b&c=d");
    assert_eq!(
        kept[2].1, "https://vezha.example.test/a%20b",
        "the parsed form: percent-encoded"
    );
}

#[test]
fn links_are_capped_in_number_and_in_length_and_blank_text_falls_back_to_the_url() {
    let many: Vec<MessageLink> = (0..12)
        .map(|i| MessageLink {
            text: format!("l{i}"),
            url: format!("https://vezha.example.test/{i}"),
        })
        .collect();
    assert_eq!(usable_links(&many).len(), 5);
    let long = MessageLink {
        text: "t".to_string(),
        url: format!("https://vezha.example.test/{}", "p".repeat(600)),
    };
    assert!(usable_links(&[long]).is_empty());
    let blank = MessageLink {
        text: " \n ".to_string(),
        url: "https://vezha.example.test/x".to_string(),
    };
    assert_eq!(usable_links(&[blank])[0].0, "https://vezha.example.test/x");
    let wordy = MessageLink {
        text: "w".repeat(300),
        url: "https://vezha.example.test/x".to_string(),
    };
    assert_eq!(usable_links(&[wordy])[0].0.chars().count(), 100);
}

#[test]
fn labels_are_capped_and_on_one_line() {
    let mut labels = BTreeMap::new();
    for i in 0..40 {
        labels.insert(format!("k{i:02}"), format!("v{i}\nnext\r\nline"));
    }
    labels.insert("z".repeat(80), "w".repeat(500));
    let shown = usable_labels(&labels);
    assert_eq!(shown.len(), 20);
    assert!(shown.iter().all(|(k, v)| !k.contains('\n')
        && !v.contains('\n')
        && k.chars().count() <= 50
        && v.chars().count() <= 200));
}

#[test]
fn a_chat_text_has_the_severity_the_title_the_body_the_labels_and_the_links() {
    let mut m = message();
    m.labels.insert("host".to_string(), "db-01".to_string());
    m.links.push(MessageLink {
        text: "Open".to_string(),
        url: "https://vezha.example.test/i/1".to_string(),
    });
    let text = chat_text(&m, 1000);
    assert_eq!(
        text,
        "[CRITICAL] CPU high\n97%\n\nhost: db-01\n\nOpen: https://vezha.example.test/i/1"
    );
    for (severity, tag) in [
        (Severity::Warning, "[WARNING]"),
        (Severity::Clear, "[RESOLVED]"),
    ] {
        m.severity = severity;
        assert!(chat_text(&m, 1000).starts_with(tag));
    }
    m.title = "line one\r\nforged: second line".to_string();
    let shown = chat_text(&m, 1000);
    assert!(
        shown.starts_with("[RESOLVED] line one forged: second line\n"),
        "a title is one line: {shown}"
    );
    assert_eq!(
        shown.lines().next(),
        Some("[RESOLVED] line one forged: second line")
    );
    assert!(chat_text(&m, 20).chars().count() <= 20);
    assert!(chat_text(&m, 20).ends_with('\u{2026}'));
}

#[test]
fn an_empty_body_and_no_labels_leave_just_the_headline() {
    let mut m = message();
    m.body = "  \n ".to_string();
    assert_eq!(chat_text(&m, 1000), "[CRITICAL] CPU high");
}

#[test]
fn mentions_that_notify_everybody_are_made_inert() {
    for (text, expect_inert) in [
        ("@channel look", true),
        ("x @here y", true),
        ("@all", true),
        ("@ALL and @Channel", true),
        ("@everyone", true),
        ("mail me at ops@example.test", false),
        ("@alice", false),
        ("@", false),
        ("@@here", true),
        ("<!channel>", true),
        ("x <!here> y", true),
        ("<!all|all>", true),
        ("a < b and c <b>", false),
    ] {
        let out = defang_mentions(text);
        assert_eq!(
            out.contains('\u{200b}'),
            expect_inert,
            "{text:?} -> {out:?}"
        );
        assert_eq!(
            out.replace('\u{200b}', ""),
            text,
            "only a zero-width space is added"
        );
    }
}

#[test]
fn html_is_escaped() {
    assert_eq!(
        html_escape("<b>\"a\" & 'b'</b>"),
        "&lt;b&gt;&quot;a&quot; &amp; &#39;b&#39;&lt;/b&gt;"
    );
}
