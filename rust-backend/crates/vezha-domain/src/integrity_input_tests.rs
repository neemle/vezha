//! Tests of the pure checks the integrity proxies run before they publish anything to the agent
//! (`integrity_input`, VEZHA-128): the snapshot stamp, the filesystem root and the pattern. The
//! route tests (the status, the code, nothing published to the agent, the order of the gates) are
//! in `http_characterization_alerts_tests`.

use super::integrity_input::{
    PatternRefusal, StampRefusal, has_control_character, is_filesystem_root, pattern,
    snapshot_stamp,
};

// ---- the stamp -----------------------------------------------------------------------------

#[test]
fn baseline_and_the_stamps_the_agent_writes_are_accepted() {
    assert_eq!(snapshot_stamp("baseline"), Ok(()));
    for stamp in [
        "20260422T040000Z",
        "20261231T235959Z",
        "20260101T000000Z",
        "99991231T235959Z",
        "00000101T000000Z",
    ] {
        assert_eq!(snapshot_stamp(stamp), Ok(()), "{stamp}");
    }
}

#[test]
fn a_stamp_of_sixteen_letters_and_digits_in_the_wrong_places_is_refused() {
    // the stamps VEZHA-47 recorded as accepted, and the neighbours of the allowed shape
    for stamp in [
        "TTTTTTTTTTTTTTTT",
        "ZZZZZZZZZZZZZZZZ",
        "2026042200000000",
        "20260422T0400ZZZ",
        "20260422T04000TZ",
        "20260422TT40000Z",
        "T0260422T040000Z",
        "20260422Z040000T",
        "20260422T040000T",
        "2026T422T040000Z",
        "20260422t040000z",
        "20260422T040000z",
        "20260422 040000Z",
        "2026-4-22T04000Z",
        // 16 characters, more than 16 bytes: the digits are not ASCII
        "２０２６０４２２T040000Z",
    ] {
        assert!(snapshot_stamp(stamp).is_err(), "{stamp:?} must be refused");
    }
    assert_eq!(
        snapshot_stamp("TTTTTTTTTTTTTTTT"),
        Err(StampRefusal::NotCanonical)
    );
}

#[test]
fn a_stamp_that_is_not_sixteen_bytes_is_refused_as_the_wrong_length() {
    for stamp in [
        "",
        "2026-04-22",
        "20260422T040000",
        "20260422T040000ZZ",
        "20260422T0400000Z",
        "BASELINE",
        "baseline ",
        " baseline",
        "baseline\n",
        "base",
    ] {
        assert_eq!(
            snapshot_stamp(stamp),
            Err(StampRefusal::WrongLength),
            "{stamp:?}"
        );
    }
}

#[test]
fn a_stamp_holding_a_control_character_or_a_path_is_refused() {
    for stamp in [
        "20260422T040000\n",
        "20260422T04000\n\n",
        "20260422T040000\0",
        "../baseline.....",
        "20260422/040000Z",
    ] {
        assert!(snapshot_stamp(stamp).is_err(), "{stamp:?}");
    }
}

#[test]
fn a_stamp_of_a_month_day_or_time_that_does_not_exist_is_refused() {
    for stamp in [
        "20261301T040000Z",
        "20260001T040000Z",
        "20260400T040000Z",
        "20260431T040000Z",
        "20260230T040000Z",
        "20260229T040000Z", // 2026 is not a leap year
        "19000229T040000Z", // 1900 is not a leap year
        "20260422T240000Z",
        "20260422T046000Z",
        "20260422T040060Z",
        "20260422T990000Z",
        "99999999T999999Z",
    ] {
        assert_eq!(
            snapshot_stamp(stamp),
            Err(StampRefusal::NotCanonical),
            "{stamp}"
        );
    }
}

#[test]
fn the_edges_of_every_field_of_a_stamp_are_accepted() {
    for stamp in [
        "20260131T000000Z",
        "20260228T235959Z",
        "20240229T120000Z", // a leap year
        "20000229T120000Z", // divisible by 400
        "20260430T235959Z",
        "20261231T235959Z",
        "20260422T000000Z",
        "20260422T235959Z",
        "20260422T045959Z",
    ] {
        assert_eq!(snapshot_stamp(stamp), Ok(()), "{stamp}");
    }
}

#[test]
fn a_stamp_never_panics() {
    // ASCII, multi-byte and control input of every short length
    let alphabet = ['0', '9', 'T', 'Z', 'é', '\0', '\n', '/', ' '];
    for length in 0..5 {
        let mut stamp = String::new();
        for _ in 0..length {
            for c in alphabet {
                stamp.push(c);
                let _ = snapshot_stamp(&stamp);
                let _ = snapshot_stamp(&stamp.repeat(4));
            }
        }
    }
    let _ = snapshot_stamp(&"é".repeat(8));
}

// ---- the watched directory -----------------------------------------------------------------

#[test]
fn the_root_and_every_way_of_writing_it_are_the_filesystem_root() {
    for path in [
        "/",
        "//",
        "///",
        "/.",
        "/./",
        "/./.",
        "/.//./",
        "/..",
        "/../",
        "/../..",
        "/a/..",
        "/a/../",
        "/a/b/../..",
        "/a/./b/../../.",
        "/a/../..",
        "//a//..//",
        "/etc/../usr/..",
    ] {
        assert!(is_filesystem_root(path), "{path}");
    }
}

#[test]
fn every_other_directory_is_not_the_root() {
    for path in [
        "/etc",
        "/etc/",
        "//etc",
        "/./etc",
        "/etc/.",
        "/etc/nginx",
        "/a/..b",
        "/a/b/..",
        "/a/../b",
        "/..a",
        "/.hidden",
        "/...",
        "/a/.../..",
        "/var/www/",
        "/ ",
        "/a\\..",
        // not a Unix path: the other checks of the handler decide about these
        "",
        "etc",
        "..",
        ".",
        "C:\\inetpub",
        "C:/inetpub/",
        "C:\\a\\..\\b",
        "C:\\a\\b\\..",
        "c:/..a",
        "C:\\...",
        // no separator after the colon: relative to the working directory of the drive
        "C:",
        "C:.",
        "C:x",
        "C:..",
        // not a drive letter, UNC and device paths: not roots of a drive
        "1:\\",
        ":\\",
        "::/",
        "\\\\server\\share",
        "\\\\?\\C:\\",
        // a backslash does not separate the segments of a Unix-form path
        "/a\\..",
    ] {
        assert!(!is_filesystem_root(path), "{path}");
    }
}

#[test]
fn the_root_of_a_windows_drive_is_the_filesystem_root_in_every_spelling() {
    // VEZHA-128 QA: the agent also runs on Windows, where `C:\` is an absolute watch root
    for path in [
        "C:\\",
        "C:/",
        "c:\\",
        "c:/",
        "Z:\\",
        "C:\\\\",
        "C://",
        "C:\\.",
        "C:\\.\\",
        "C:/./",
        "C:\\..",
        "C:\\..\\..",
        "C:/../",
        "C:\\a\\..",
        "C:/a/../",
        "C:\\a/..\\",
        "C:\\a\\b\\..\\..",
        "C:\\\\a\\\\..\\\\",
        "C:\\Windows\\..\\..",
    ] {
        assert!(is_filesystem_root(path), "{path}");
    }
}

#[test]
fn a_drive_path_with_a_deep_walk_is_judged_without_panic() {
    let there_and_back = format!("C:\\{}{}", "a\\".repeat(5000), "..\\".repeat(5000));
    assert!(is_filesystem_root(&there_and_back));
    let one_short = format!("C:\\{}{}", "a\\".repeat(5000), "..\\".repeat(4999));
    assert!(!is_filesystem_root(&one_short));
    // multi-byte text after the colon is not a drive letter nor a separator
    assert!(!is_filesystem_root("é:\\"));
    assert!(!is_filesystem_root("C:é"));
}

#[test]
fn control_characters_are_found_wherever_they_sit() {
    for text in [
        "\0",
        "a\nb",
        "a\rb",
        "a\tb",
        "\u{7f}",
        "\u{85}",
        "\u{9f}",
        "x\u{1b}[31m",
        "\u{8}",
        "tail\n",
    ] {
        assert!(has_control_character(text), "{text:?}");
    }
    for text in [
        "",
        "plain",
        "a b",
        "with spaces and ünï",
        "日本語",
        "emoji-\u{1F600}",
        "a,b",
        "back\\slash",
        "\u{a0}",
        "\u{2028}",
    ] {
        assert!(!has_control_character(text), "{text:?}");
    }
}

#[test]
fn a_very_deep_or_very_long_path_is_judged_without_panic() {
    let deep = format!("/{}", "a/".repeat(5000));
    assert!(!is_filesystem_root(&deep));
    let there_and_back = format!("/{}{}", "a/".repeat(5000), "../".repeat(5000));
    assert!(is_filesystem_root(&there_and_back));
    let one_short = format!("/{}{}", "a/".repeat(5000), "../".repeat(4999));
    assert!(!is_filesystem_root(&one_short));
}

// ---- the patterns --------------------------------------------------------------------------

#[test]
fn ordinary_patterns_are_accepted_unchanged() {
    for p in [
        "",
        "**",
        "*.log",
        "**/*.conf",
        "cache/**",
        "!keep.txt",
        "#a comment",
        "a b",
        "name with spaces/**",
        "wild?card[0-9]",
        "ünï/cödé/**",
        "日本語/*.txt",
        "a,b",
        "{a,b}/*.js",
        "back\\slash",
        "emoji-\u{1F600}",
    ] {
        assert_eq!(pattern(p), Ok(()), "{p:?}");
    }
}

#[test]
fn a_nul_is_its_own_refusal() {
    for p in ["\0", "a\0b", "a\0", "\0a", "a\nb\0"] {
        assert_eq!(pattern(p), Err(PatternRefusal::Nul), "{p:?}");
    }
}

#[test]
fn a_newline_a_carriage_return_and_the_other_control_characters_are_refused() {
    for p in [
        "a\nb",
        "\na",
        "a\n",
        "\n",
        "a\r\nb",
        "a\rb",
        "\r",
        "a\tb",
        "\ta",
        "a\u{0B}b",
        "a\u{0C}b",
        "a\u{1B}[0m",
        "a\u{7F}",
        "a\u{85}b",
        "a\u{9F}b",
        "\u{01}",
    ] {
        assert_eq!(pattern(p), Err(PatternRefusal::ControlCharacter), "{p:?}");
    }
}

#[test]
fn every_c0_control_character_and_delete_is_refused_and_every_other_ascii_is_not() {
    for byte in 0u8..=127 {
        let p = format!("a{}b", char::from(byte));
        let verdict = pattern(&p);
        match byte {
            0 => assert_eq!(verdict, Err(PatternRefusal::Nul)),
            1..=31 | 127 => assert_eq!(verdict, Err(PatternRefusal::ControlCharacter), "{byte}"),
            _ => assert_eq!(verdict, Ok(()), "{byte}"),
        }
    }
}
