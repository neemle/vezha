//! VEZHA-34 D4: the simple input rules (`validation`). The tables are the ones of the backend's characterization file
//! (`vezha-backend/src/d4_characterization_tests.rs`, written against the old functions before the move), here with the
//! plain error each refusal now is; the backend file pins the wire answer each variant maps to.

use super::validation::*;

fn flags(cases: &[(&str, bool)], rule: impl Fn(&str) -> bool) {
    for (text, valid) in cases {
        assert_eq!(rule(text), *valid, "{text:?}");
    }
}

#[test]
fn the_closed_spellings_are_exact() {
    flags(
        &[
            ("Active", true),
            ("Ignore", true),
            ("active", false),
            ("IGNORE", false),
            ("Active ", false),
            (" Active", false),
            ("Active\n", false),
            ("Active\0", false),
            ("", false),
            ("Ign\u{f6}re", false),
        ],
        is_valid_ingest_mode,
    );
    flags(
        &[
            ("Continent", true),
            ("Country", true),
            ("Region", true),
            ("City", true),
            ("city", false),
            ("CITY", false),
            ("City ", false),
            ("Planet", false),
            ("", false),
            ("Cit\u{ff59}", false),
        ],
        is_valid_geo_level,
    );
    flags(
        &[
            ("Allow", true),
            ("Deny", true),
            ("allow", false),
            ("Reject", false),
            ("Allow ", false),
            ("", false),
            ("Den\u{ff59}", false),
        ],
        is_valid_ip_policy,
    );
    flags(
        &[
            ("Ingress", true),
            ("Total", true),
            ("ingress", false),
            ("total", false),
            ("Egress", false),
            (" Total", false),
            ("", false),
            ("Total\0", false),
        ],
        is_valid_global_block_type,
    );
}

#[test]
fn a_geo_code_must_match_its_level_exactly() {
    let long_city = "a".repeat(128);
    let too_long_city = "a".repeat(129);
    let wide_city = "\u{fc}".repeat(128);
    let too_wide_city = "\u{fc}".repeat(129);
    let cases: Vec<(&str, &str, bool)> = vec![
        ("Continent", "AF", true),
        ("Continent", "AN", true),
        ("Continent", "AS", true),
        ("Continent", "EU", true),
        ("Continent", "NA", true),
        ("Continent", "OC", true),
        ("Continent", "SA", true),
        ("Continent", "XX", false),
        ("Continent", "eu", false),
        ("Continent", "EU ", false),
        ("Continent", "", false),
        ("Continent", "EU\n", false),
        ("Country", "DE", true),
        ("Country", "ZZ", true),
        ("Country", "de", false),
        ("Country", "D", false),
        ("Country", "DEU", false),
        ("Country", "D1", false),
        ("Country", "", false),
        ("Country", "\u{414}\u{415}", false),
        ("Country", "\u{c4}", false),
        ("Region", "A", true),
        ("Region", "NSW", true),
        ("Region", "1A2", true),
        ("Region", "ABCD", false),
        ("Region", "", false),
        ("Region", "a", false),
        ("Region", "A-B", false),
        ("Region", "\u{c4}", false),
        ("Region", "\u{661}", false),
        ("City", "Berlin", true),
        ("City", "New York", true),
        ("City", "Z\u{fc}rich", true),
        ("City", "\u{6771}\u{4eac}", true),
        ("City", "a", true),
        ("City", "Berlin\u{200b}", true),
        ("City", long_city.as_str(), true),
        ("City", too_long_city.as_str(), false),
        // the limit counts characters, not bytes
        ("City", wide_city.as_str(), true),
        ("City", too_wide_city.as_str(), false),
        ("City", "", false),
        ("City", " ", false),
        ("City", " Berlin", false),
        ("City", "Berlin ", false),
        ("City", "Ber\tlin", false),
        ("City", "Ber\0lin", false),
        ("City", "Ber\u{85}lin", false),
        ("City", "\u{a0}Berlin", false),
        ("City", "Berlin\u{2003}", false),
        // an unknown level matches nothing
        ("Planet", "DE", false),
        ("", "DE", false),
        ("country", "DE", false),
        ("Country ", "DE", false),
    ];
    for (level, code, valid) in cases {
        assert_eq!(is_valid_geo_code(level, code), valid, "{level:?} {code:?}");
        assert_eq!(
            validate_geo_code(level, code),
            if valid {
                Ok(())
            } else {
                Err(ValidationError::GeoCode)
            },
            "{level:?} {code:?}"
        );
    }
    assert_eq!(GEO_CITY_MAX_CHARS, 128);
    assert_eq!(GEO_CONTINENT_CODES.len(), 7);
}

#[test]
fn a_container_id_is_docker_charset_and_at_most_128_bytes() {
    let at_limit = "a".repeat(128);
    let over_limit = "a".repeat(129);
    let wide = "\u{e9}".repeat(64);
    for (id, valid) in [
        ("c0ffee0123", true),
        ("my-app_1.web", true),
        (at_limit.as_str(), true),
        ("0", true),
        ("a-", true),
        (over_limit.as_str(), false),
        (wide.as_str(), false),
        ("", false),
        ("_x", false),
        (".hidden", false),
        ("--privileged", false),
        ("-", false),
        ("a b", false),
        ("a\tb", false),
        ("web\n", false),
        ("a\0b", false),
        ("caf\u{e9}", false),
        ("\u{661}", false),
        ("web/json?x=", false),
        ("../../etc", false),
        ("a%2Fb", false),
        ("web:latest", false),
        ("a@sha256", false),
        ("\u{ff21}", false),
    ] {
        assert_eq!(is_valid_container_id(id), valid, "{id:?}");
        assert_eq!(
            validate_container_id(id),
            if valid {
                Ok(())
            } else {
                Err(ValidationError::ContainerId)
            },
            "{id:?}"
        );
    }
    assert_eq!(MAX_CONTAINER_ID_LEN, 128);
}

#[test]
fn a_service_name_is_the_unit_name_charset_and_at_most_256_bytes() {
    let at_limit = "a".repeat(256);
    let over_limit = "a".repeat(257);
    for (name, valid) in [
        ("nginx.service", true),
        ("getty@tty1.service", true),
        ("systemd-fsck@dev-disk-by\\x2duuid-1234.service", true),
        ("com.apple.metadata.mds", true),
        ("_a", true),
        ("a:b", true),
        ("a\\", true),
        (at_limit.as_str(), true),
        (over_limit.as_str(), false),
        ("", false),
        ("-x", false),
        (":a", false),
        (".a", false),
        ("@a", false),
        ("\\a", false),
        ("a b", false),
        ("nginx; rm -rf /", false),
        ("a/b", false),
        ("a$(id)", false),
        ("a\n", false),
        ("a\u{e9}", false),
        ("a\u{661}", false),
    ] {
        assert_eq!(is_valid_service_name(name), valid, "{name:?}");
        assert_eq!(
            validate_service_name(name),
            if valid {
                Ok(())
            } else {
                Err(ValidationError::ServiceName)
            },
            "{name:?}"
        );
    }
    assert_eq!(MAX_SERVICE_NAME_LEN, 256);
}

#[test]
fn tail_is_a_whole_number_of_ascii_digits_up_to_ten_thousand() {
    assert_eq!(MAX_LOG_TAIL, 10_000);
    assert_eq!(DEFAULT_LOG_TAIL, 1000);
    assert_eq!(parse_log_tail(None), Some(1000));
    assert_eq!(validate_log_tail(None), Ok(1000));
    let table: Vec<(&str, Option<u32>)> = vec![
        ("0", Some(0)),
        ("1", Some(1)),
        ("1000", Some(1000)),
        ("9999", Some(9999)),
        ("10000", Some(10_000)),
        ("10001", None),
        ("4294967295", None),
        ("4294967296", None),
        ("99999999999", None),
        // leading zeros are dropped, as far as ten characters go
        ("007", Some(7)),
        ("0000010000", Some(10_000)),
        ("0000000000", Some(0)),
        ("00000000010", None),
        ("", None),
        (" 5", None),
        ("5 ", None),
        ("5\n", None),
        ("+5", None),
        ("-5", None),
        ("5.0", None),
        ("1e3", None),
        ("0x10", None),
        ("1_000", None),
        ("\u{661}", None),
        ("\u{ff11}", None),
        ("abc", None),
    ];
    for (raw, want) in table {
        assert_eq!(parse_log_tail(Some(raw)), want, "{raw:?}");
        assert_eq!(
            validate_log_tail(Some(raw)),
            want.ok_or(ValidationError::LogTail),
            "{raw:?}"
        );
    }
}

#[test]
fn a_watch_path_is_absolute_clean_and_not_the_root_and_each_refusal_is_its_own_variant() {
    let at_limit = format!("/{}", "a".repeat(4095));
    let over_limit = format!("/{}", "a".repeat(4096));
    let over_limit_with_nul = format!("/{}\0", "a".repeat(4096));
    use ValidationError::*;
    let table: Vec<(&str, Result<(), ValidationError>)> = vec![
        ("/var/www", Ok(())),
        ("/var/www/", Ok(())),
        ("/a b", Ok(())),
        ("/caf\u{e9}", Ok(())),
        ("/var/../var/www", Ok(())),
        ("/..a", Ok(())),
        ("C:/inetpub/wwwroot", Ok(())),
        ("C:\\inetpub", Ok(())),
        // the drive test is only "third byte or later, second byte a colon": any such text is absolute
        ("1:x", Ok(())),
        ("C:x", Ok(())),
        (at_limit.as_str(), Ok(())),
        ("", Err(WatchPathEmpty)),
        (over_limit.as_str(), Err(WatchPathTooLong)),
        // the length is judged first
        (over_limit_with_nul.as_str(), Err(WatchPathTooLong)),
        ("/var/www\0evil", Err(WatchPathIllegalByte)),
        ("/var/www\nnewline", Err(WatchPathIllegalByte)),
        ("/var/www\r", Err(WatchPathIllegalByte)),
        ("/var/\u{7f}www", Err(WatchPathIllegalByte)),
        ("/var/\u{85}www", Err(WatchPathIllegalByte)),
        // a control character wins over the relative path
        ("rel\0ative", Err(WatchPathIllegalByte)),
        ("relative/path", Err(WatchPathNotAbsolute)),
        ("./var", Err(WatchPathNotAbsolute)),
        (" /var/www", Err(WatchPathNotAbsolute)),
        ("C:", Err(WatchPathNotAbsolute)),
        ("\\\\server\\share", Err(WatchPathNotAbsolute)),
        ("ab", Err(WatchPathNotAbsolute)),
        ("/", Err(WatchPathIsFilesystemRoot)),
        ("//", Err(WatchPathIsFilesystemRoot)),
        ("/.", Err(WatchPathIsFilesystemRoot)),
        ("/..", Err(WatchPathIsFilesystemRoot)),
        ("/a/..", Err(WatchPathIsFilesystemRoot)),
        ("/a/b/../..", Err(WatchPathIsFilesystemRoot)),
        ("C:/", Err(WatchPathIsFilesystemRoot)),
        ("C:\\", Err(WatchPathIsFilesystemRoot)),
        ("C:/a/..", Err(WatchPathIsFilesystemRoot)),
        ("Z:\\\\", Err(WatchPathIsFilesystemRoot)),
    ];
    for (path, want) in table {
        assert_eq!(validate_watch_path(path), want, "{path:?}");
    }
}

#[test]
fn a_snapshot_stamp_is_baseline_or_a_date_that_exists() {
    use ValidationError::*;
    let table: Vec<(&str, Result<(), ValidationError>)> = vec![
        ("baseline", Ok(())),
        ("20260422T040000Z", Ok(())),
        ("20240229T235959Z", Ok(())),
        ("20000229T000000Z", Ok(())),
        ("99991231T235959Z", Ok(())),
        ("", Err(SnapshotStampWrongLength)),
        ("Baseline", Err(SnapshotStampWrongLength)),
        ("baseline ", Err(SnapshotStampWrongLength)),
        ("2026-04-22T04:00:00Z", Err(SnapshotStampWrongLength)),
        ("../etc/passwd", Err(SnapshotStampWrongLength)),
        ("20260422T040000ZZ", Err(SnapshotStampWrongLength)),
        ("20260422t040000Z", Err(SnapshotStampNotCanonical)),
        ("20260422T040000z", Err(SnapshotStampNotCanonical)),
        ("abcdefghTijklmnZ", Err(SnapshotStampNotCanonical)),
        ("\u{661}0260422T04000Z", Err(SnapshotStampNotCanonical)),
        ("20261322T040000Z", Err(SnapshotStampNotCanonical)),
        ("20260022T040000Z", Err(SnapshotStampNotCanonical)),
        ("20260431T040000Z", Err(SnapshotStampNotCanonical)),
        ("20230229T040000Z", Err(SnapshotStampNotCanonical)),
        ("19000229T040000Z", Err(SnapshotStampNotCanonical)),
        ("20260422T240000Z", Err(SnapshotStampNotCanonical)),
        ("20260422T046000Z", Err(SnapshotStampNotCanonical)),
        ("20260422T040060Z", Err(SnapshotStampNotCanonical)),
    ];
    for (ts, want) in table {
        assert_eq!(validate_snapshot_ts(ts), want, "{ts:?}");
    }
}

#[test]
fn a_report_id_is_ascii_letters_digits_and_dashes_up_to_64_bytes() {
    use ValidationError::*;
    let at_limit = "a".repeat(64);
    let over_limit = "a".repeat(65);
    // 33 two-byte characters are 66 bytes: the length is judged in bytes and first
    let wide_over = "\u{e9}".repeat(33);
    let wide_within = "\u{e9}".repeat(32);
    let table: Vec<(&str, Result<(), ValidationError>)> = vec![
        ("0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d", Ok(())),
        ("a", Ok(())),
        ("-", Ok(())),
        (at_limit.as_str(), Ok(())),
        ("", Err(ReportIdLength)),
        (over_limit.as_str(), Err(ReportIdLength)),
        (wide_over.as_str(), Err(ReportIdLength)),
        (wide_within.as_str(), Err(ReportIdCharset)),
        ("a_b", Err(ReportIdCharset)),
        ("a.b", Err(ReportIdCharset)),
        ("a b", Err(ReportIdCharset)),
        ("a\n", Err(ReportIdCharset)),
        ("../x", Err(ReportIdCharset)),
        ("a/b", Err(ReportIdCharset)),
        ("a%2Fb", Err(ReportIdCharset)),
        ("\u{661}", Err(ReportIdCharset)),
        ("\u{ff21}", Err(ReportIdCharset)),
    ];
    for (id, want) in table {
        assert_eq!(validate_report_id(id), want, "{id:?}");
    }
}
