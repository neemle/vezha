//! VEZHA-34 D4, step 1 (plain tier): characterization of the role ranks, the licence-level and the simple input validators
//! that D4 moves into `vezha-domain`, written against the OLD functions (in `http/support.rs`, `http/server_ops.rs` and
//! `http/access.rs`) and green there before anything moved. After the move the same tests run UNCHANGED against the
//! backend's thin wrappers (`validate_*`: the domain's plain error mapped to the same `ApiError`), which is what pins the
//! mapping table of TESTING.md, "VEZHA-34 D4". Every function is reached through the crate root (`use super::*`), so the
//! file does not care which module defines it.
//!
//! A refusal is compared as the triple the HTTP layer sends: status, JSON error code and message text.

use super::*;

/// `(status, code, message)` of a refusal; `None` for `Ok`.
fn refusal<T>(result: Result<T, ApiError>) -> Option<(u16, u64, String)> {
    result
        .err()
        .map(|e| (e.status.as_u16(), e.code, e.message.clone()))
}

fn bad_request(code: u64, message: &str) -> Option<(u16, u64, String)> {
    Some((400, code, message.to_string()))
}

// ---------------------------------------------------------------------------------------------------- roles

#[test]
fn d4_cluster_role_rank_table() {
    for (role, rank) in [
        ("Owner", 1u8),
        ("Admin", 2),
        ("Manager", 3),
        ("Viewer", 4),
        // an unknown role fails closed: the lowest possible rank
        ("", u8::MAX),
        ("owner", u8::MAX),
        ("OWNER", u8::MAX),
        ("admin", u8::MAX),
        (" Admin", u8::MAX),
        ("Admin ", u8::MAX),
        ("Admin\n", u8::MAX),
        ("Admin\0", u8::MAX),
        ("Viewer\t", u8::MAX),
        ("Superuser", u8::MAX),
        ("Member", u8::MAX),
        ("\u{410}dmin", u8::MAX),
        ("\u{430}dmin", u8::MAX),
        ("\u{ff21}dmin", u8::MAX),
        ("Man\u{ad}ager", u8::MAX),
        ("\u{1f451}", u8::MAX),
    ] {
        assert_eq!(cluster_role_rank(role), rank, "{role:?}");
    }
    // the ladder: Owner is the most privileged (lowest number)
    assert!(cluster_role_rank("Owner") < cluster_role_rank("Admin"));
    assert!(cluster_role_rank("Admin") < cluster_role_rank("Manager"));
    assert!(cluster_role_rank("Manager") < cluster_role_rank("Viewer"));
    assert!(cluster_role_rank("Viewer") < cluster_role_rank("anything else"));
}

#[test]
fn d4_the_assignable_cluster_roles_are_viewer_manager_admin_and_never_owner() {
    for (role, valid) in [
        ("Viewer", true),
        ("Manager", true),
        ("Admin", true),
        ("Owner", false),
        ("", false),
        ("viewer", false),
        ("VIEWER", false),
        ("manager", false),
        ("admin", false),
        (" Viewer", false),
        ("Viewer ", false),
        ("Viewer\n", false),
        ("Viewer\0", false),
        ("Viewer,Admin", false),
        ("Admin;", false),
        ("Superuser", false),
        ("\u{430}dmin", false),
        ("Admin\u{200b}", false),
        ("Man\u{ad}ager", false),
    ] {
        assert_eq!(is_valid_cluster_role(role), valid, "{role:?}");
    }
}

// ---------------------------------------------------------------------------------------------------- small enums

#[test]
fn d4_ingest_modes_are_active_and_ignore_exactly() {
    for (mode, valid) in [
        ("Active", true),
        ("Ignore", true),
        ("active", false),
        ("ACTIVE", false),
        ("ignore", false),
        ("IGNORE", false),
        ("Ignored", false),
        ("", false),
        (" Active", false),
        ("Active ", false),
        ("Active\n", false),
        ("Active\0", false),
        ("Paused", false),
        ("Ign\u{f6}re", false),
    ] {
        assert_eq!(is_valid_ingest_mode(mode), valid, "{mode:?}");
    }
}

#[test]
fn d4_ip_policies_are_allow_and_deny_exactly() {
    for (policy, valid) in [
        ("Allow", true),
        ("Deny", true),
        ("allow", false),
        ("DENY", false),
        ("Reject", false),
        ("Ignore", false),
        ("", false),
        ("Allow ", false),
        (" Deny", false),
        ("Allow\n", false),
        ("Allow\0", false),
        ("Den\u{ff59}", false),
    ] {
        assert_eq!(is_valid_ip_policy(policy), valid, "{policy:?}");
    }
}

#[test]
fn d4_global_block_types_are_ingress_and_total_exactly() {
    for (bt, valid) in [
        ("Ingress", true),
        ("Total", true),
        ("ingress", false),
        ("TOTAL", false),
        ("total", false),
        ("Egress", false),
        ("Ingress ", false),
        (" Total", false),
        ("", false),
        ("Total\0", false),
        ("Ingr\u{e8}ss", false),
    ] {
        assert_eq!(is_valid_global_block_type(bt), valid, "{bt:?}");
    }
}

#[test]
fn d4_geo_levels_are_the_four_spellings_exactly() {
    for (level, valid) in [
        ("Continent", true),
        ("Country", true),
        ("Region", true),
        ("City", true),
        ("continent", false),
        ("COUNTRY", false),
        ("region", false),
        ("city", false),
        ("Planet", false),
        ("", false),
        ("City ", false),
        (" City", false),
        ("City\n", false),
        ("Cit\u{ff59}", false),
        ("Continents", false),
    ] {
        assert_eq!(is_valid_geo_level(level), valid, "{level:?}");
    }
}

// ---------------------------------------------------------------------------------------------------- geo codes

#[test]
fn d4_geo_code_table() {
    let long_city = "a".repeat(128);
    let too_long_city = "a".repeat(129);
    // 128 CHARACTERS of two bytes each (the limit counts characters, not bytes)
    let wide_city = "\u{fc}".repeat(128);
    let too_wide_city = "\u{fc}".repeat(129);
    let cases: Vec<(&str, &str, bool)> = vec![
        // continents: the seven codes of the GeoIP database
        ("Continent", "AF", true),
        ("Continent", "AN", true),
        ("Continent", "AS", true),
        ("Continent", "EU", true),
        ("Continent", "NA", true),
        ("Continent", "OC", true),
        ("Continent", "SA", true),
        ("Continent", "XX", false),
        ("Continent", "eu", false),
        ("Continent", "Eu", false),
        ("Continent", "EU ", false),
        (" Continent", "EU", false),
        ("Continent", " EU", false),
        ("Continent", "E", false),
        ("Continent", "EUR", false),
        ("Continent", "", false),
        ("Continent", "EU\n", false),
        // countries: two upper-case ASCII letters
        ("Country", "DE", true),
        ("Country", "US", true),
        ("Country", "ZZ", true),
        ("Country", "de", false),
        ("Country", "De", false),
        ("Country", "D", false),
        ("Country", "DEU", false),
        ("Country", "D1", false),
        ("Country", "1D", false),
        ("Country", "", false),
        ("Country", " D", false),
        ("Country", "D ", false),
        ("Country", "D\n", false),
        ("Country", "\u{414}\u{415}", false),
        ("Country", "\u{ff24}\u{ff25}", false),
        ("Country", "\u{c4}", false),
        ("Country", "D-", false),
        // regions: one to three upper-case ASCII letters or digits (ISO 3166-2 subdivision)
        ("Region", "A", true),
        ("Region", "BY", true),
        ("Region", "CA", true),
        ("Region", "NSW", true),
        ("Region", "1", true),
        ("Region", "12", true),
        ("Region", "1A2", true),
        ("Region", "ABCD", false),
        ("Region", "", false),
        ("Region", "a", false),
        ("Region", "Ab", false),
        ("Region", "A-B", false),
        ("Region", "A B", false),
        ("Region", "A_", false),
        ("Region", "\u{c4}", false),
        ("Region", "\u{c4}B", false),
        ("Region", "A\n", false),
        ("Region", "\u{661}", false),
        // cities: the English name, 1 to 128 characters, no control character, no space at either end
        ("City", "Berlin", true),
        ("City", "New York", true),
        ("City", "Z\u{fc}rich", true),
        ("City", "S\u{e3}o Paulo", true),
        ("City", "\u{6771}\u{4eac}", true),
        ("City", "a", true),
        ("City", "St. John's", true),
        ("City", "a  b", true),
        ("City", "Berlin\u{200b}", true),
        ("City", long_city.as_str(), true),
        ("City", too_long_city.as_str(), false),
        ("City", wide_city.as_str(), true),
        ("City", too_wide_city.as_str(), false),
        ("City", "", false),
        ("City", " ", false),
        ("City", " Berlin", false),
        ("City", "Berlin ", false),
        ("City", "Berlin\n", false),
        ("City", "\tBerlin", false),
        ("City", "Ber\tlin", false),
        ("City", "Ber\nlin", false),
        ("City", "Ber\0lin", false),
        ("City", "Ber\u{7f}lin", false),
        ("City", "Ber\u{85}lin", false),
        ("City", "\u{a0}Berlin", false),
        ("City", "Berlin\u{a0}", false),
        ("City", "\u{3000}Berlin", false),
        ("City", "Berlin\u{2003}", false),
        // an unknown level matches nothing, whatever the code looks like
        ("Planet", "DE", false),
        ("", "DE", false),
        ("", "", false),
        ("country", "DE", false),
        ("continent", "EU", false),
        ("Country ", "DE", false),
        ("CITY", "Berlin", false),
    ];
    for (level, code, valid) in cases {
        assert_eq!(is_valid_geo_code(level, code), valid, "{level:?} {code:?}");
        // the handler's check is the same decision, with the fixed 400 `0x00080094` that does not echo the code
        let want = if valid {
            None
        } else {
            bad_request(0x00080094, "invalid geo block code")
        };
        assert_eq!(
            refusal(validate_geo_code(level, code)),
            want,
            "{level:?} {code:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------------------- licence level

#[test]
fn d4_licence_levels_the_admin_api_takes() {
    for (level, valid) in [
        ("Total", true),
        ("Level360", true),
        ("Level720", true),
        ("Free", true),
        // the bare spellings are known levels the API does not take
        ("360", false),
        ("720", false),
        ("total", false),
        ("TOTAL", false),
        ("level360", false),
        ("Level 360", false),
        ("Level3600", false),
        ("Level0", false),
        ("Level1", false),
        ("free", false),
        ("Free ", false),
        (" Total", false),
        ("Total ", false),
        ("Total\n", false),
        ("Total\0", false),
        ("Bogus", false),
        ("", false),
        ("Tota\u{fc}", false),
        ("Level\u{ff13}60", false),
    ] {
        assert_eq!(is_valid_license_level(level), valid, "{level:?}");
    }
}

// ---------------------------------------------------------------------------------------------------- docker and service input

const INVALID_CONTAINER_ID: &str = "Invalid container id; use 1 to 128 letters, digits, '_', '.' or '-', starting with a letter or digit";
const INVALID_SERVICE_NAME: &str = "Invalid service name; use 1 to 256 letters, digits, ':', '_', '.', '@', '\\' or '-', starting with a letter, digit or '_'";
const INVALID_TAIL: &str = "Invalid tail; use a whole number from 0 to 10000";

#[test]
fn d4_container_id_boundaries_and_refusal() {
    let at_limit = "a".repeat(128);
    let over_limit = "a".repeat(129);
    // 64 two-byte characters are 128 BYTES, but not ASCII: refused for the charset, not the length
    let wide = "\u{e9}".repeat(64);
    for (id, valid) in [
        (at_limit.as_str(), true),
        (over_limit.as_str(), false),
        (wide.as_str(), false),
        ("0", true),
        ("a-", true),
        ("a_._-.", true),
        ("Z", true),
        ("_a", false),
        (".a", false),
        ("-a", false),
        ("", false),
        ("a b", false),
        ("a\u{a0}b", false),
        ("a\u{200b}b", false),
        ("ab\n", false),
        ("a:b", false),
        ("a@b", false),
        ("\u{ff21}", false),
        ("a\u{301}", false),
    ] {
        assert_eq!(is_valid_container_id(id), valid, "{id:?}");
        let want = if valid {
            None
        } else {
            bad_request(0x00030027, INVALID_CONTAINER_ID)
        };
        assert_eq!(refusal(validate_container_id(id)), want, "{id:?}");
    }
    assert_eq!(MAX_CONTAINER_ID_LEN, 128);
}

#[test]
fn d4_service_name_boundaries_and_refusal() {
    let at_limit = "a".repeat(256);
    let over_limit = "a".repeat(257);
    for (name, valid) in [
        (at_limit.as_str(), true),
        (over_limit.as_str(), false),
        ("getty@tty1.service", true),
        ("systemd-fsck@dev-disk-by\\x2duuid-1234.service", true),
        ("com.apple.metadata.mds", true),
        ("_a", true),
        ("a:b", true),
        ("0", true),
        ("a-", true),
        ("a\\", true),
        ("-a", false),
        (":a", false),
        (".a", false),
        ("@a", false),
        ("\\a", false),
        ("", false),
        ("a b", false),
        ("a\u{a0}b", false),
        ("a\u{200b}b", false),
        ("a/b", false),
        ("a;b", false),
        ("a\n", false),
        ("a\u{e9}", false),
        ("\u{ff21}", false),
    ] {
        assert_eq!(is_valid_service_name(name), valid, "{name:?}");
        let want = if valid {
            None
        } else {
            bad_request(0x00030028, INVALID_SERVICE_NAME)
        };
        assert_eq!(refusal(validate_service_name(name)), want, "{name:?}");
    }
    assert_eq!(MAX_SERVICE_NAME_LEN, 256);
}

#[test]
fn d4_log_tail_table() {
    assert_eq!(MAX_LOG_TAIL, 10_000);
    assert_eq!(DEFAULT_LOG_TAIL, 1000);
    // a missing parameter is the default
    assert_eq!(parse_log_tail(None), Some(1000));
    assert_eq!(refusal(validate_log_tail(None)), None);
    assert_eq!(validate_log_tail(None).ok(), Some(1000));
    let table: Vec<(Option<&str>, Option<u32>)> = vec![
        (Some("0"), Some(0)),
        (Some("1"), Some(1)),
        (Some("1000"), Some(1000)),
        (Some("9999"), Some(9999)),
        (Some("10000"), Some(10_000)),
        (Some("10001"), None),
        (Some("99999"), None),
        (Some("4294967295"), None),
        (Some("4294967296"), None),
        (Some("99999999999"), None),
        // leading zeros are accepted and dropped, as far as ten characters go
        (Some("007"), Some(7)),
        (Some("0000010000"), Some(10_000)),
        (Some("0000000000"), Some(0)),
        (Some("00000000010"), None),
        (Some(""), None),
        (Some(" "), None),
        (Some(" 5"), None),
        (Some("5 "), None),
        (Some("5\n"), None),
        (Some("+5"), None),
        (Some("-5"), None),
        (Some("-0"), None),
        (Some("5.0"), None),
        (Some("5."), None),
        (Some("1e3"), None),
        (Some("0x10"), None),
        (Some("1_000"), None),
        (Some("1,000"), None),
        (Some("\u{661}"), None),
        (Some("\u{ff11}"), None),
        (Some("1\u{661}"), None),
        (Some("abc"), None),
        (Some("NaN"), None),
    ];
    for (raw, want) in table {
        assert_eq!(parse_log_tail(raw), want, "{raw:?}");
        match want {
            Some(n) => assert_eq!(validate_log_tail(raw).ok(), Some(n), "{raw:?}"),
            None => assert_eq!(
                refusal(validate_log_tail(raw)),
                bad_request(0x00030029, INVALID_TAIL),
                "{raw:?}"
            ),
        }
    }
}

// ---------------------------------------------------------------------------------------------------- integrity input

#[test]
fn d4_watch_path_table() {
    let at_limit = format!("/{}", "a".repeat(4095));
    let over_limit = format!("/{}", "a".repeat(4096));
    let over_limit_with_nul = format!("/{}\0", "a".repeat(4096));
    let empty = bad_request(0x000D0040, "path must not be empty");
    let too_long = bad_request(0x000D0041, "path too long");
    let illegal = bad_request(0x000D0042, "path contains illegal byte");
    let relative = bad_request(0x000D0043, "path must be absolute");
    let root = bad_request(0x000D0048, "path must not be the filesystem root");
    let table: Vec<(&str, Option<(u16, u64, String)>)> = vec![
        ("/var/www", None),
        ("/var/www/", None),
        ("/a", None),
        ("/a b", None),
        ("/caf\u{e9}", None),
        ("/\u{6771}\u{4eac}", None),
        ("/var/../var/www", None),
        ("/..a", None),
        ("C:/inetpub/wwwroot", None),
        ("C:\\inetpub", None),
        ("c:/x", None),
        // the drive test is only "third byte or later, second byte a colon": any such text is absolute
        ("1:x", None),
        ("C:x", None),
        (at_limit.as_str(), None),
        // the length is judged first (bytes), before any other check
        ("", empty.clone()),
        (over_limit.as_str(), too_long.clone()),
        (over_limit_with_nul.as_str(), too_long.clone()),
        ("/var/www\0evil", illegal.clone()),
        ("/var/www\nnewline", illegal.clone()),
        ("/var/www\r", illegal.clone()),
        ("/var/www\t", illegal.clone()),
        ("/var/\u{7f}www", illegal.clone()),
        ("/var/\u{85}www", illegal.clone()),
        // a control character wins over the relative path
        ("rel\0ative", illegal.clone()),
        ("rel\native", illegal.clone()),
        ("relative/path", relative.clone()),
        ("var/www", relative.clone()),
        ("./var", relative.clone()),
        ("../var", relative.clone()),
        (" /var/www", relative.clone()),
        ("C:", relative.clone()),
        ("\\\\server\\share", relative.clone()),
        ("\\var", relative.clone()),
        ("~", relative.clone()),
        ("ab", relative.clone()),
        // the filesystem root, however it is spelled
        ("/", root.clone()),
        ("//", root.clone()),
        ("///", root.clone()),
        ("/.", root.clone()),
        ("/./", root.clone()),
        ("/..", root.clone()),
        ("/../..", root.clone()),
        ("/a/..", root.clone()),
        ("/a/../", root.clone()),
        ("/a/b/../..", root.clone()),
        ("C:/", root.clone()),
        ("C:\\", root.clone()),
        ("c:/.", root.clone()),
        ("C:/a/..", root.clone()),
        ("C:\\a\\..\\", root.clone()),
        ("Z:\\\\", root.clone()),
    ];
    for (path, want) in table {
        assert_eq!(refusal(validate_watch_path(path)), want, "{path:?}");
    }
}

#[test]
fn d4_snapshot_stamp_table() {
    let wrong_length = bad_request(0x000D0044, "invalid snapshot timestamp");
    let not_canonical = bad_request(0x000D0045, "invalid snapshot timestamp");
    let table: Vec<(&str, Option<(u16, u64, String)>)> = vec![
        ("baseline", None),
        ("20260422T040000Z", None),
        ("20240229T235959Z", None),
        ("20000229T000000Z", None),
        ("00010101T000000Z", None),
        ("99991231T235959Z", None),
        // not 16 bytes
        ("", wrong_length.clone()),
        ("Baseline", wrong_length.clone()),
        ("BASELINE", wrong_length.clone()),
        ("baseline ", wrong_length.clone()),
        ("2026-04-22T04:00:00Z", wrong_length.clone()),
        ("../etc/passwd", wrong_length.clone()),
        ("20260422T040000", wrong_length.clone()),
        ("20260422T040000Z ", wrong_length.clone()),
        ("20260422T040000ZZ", wrong_length.clone()),
        // 16 bytes that are not the shape
        ("20260422t040000Z", not_canonical.clone()),
        ("20260422T040000z", not_canonical.clone()),
        ("20260422 040000Z", not_canonical.clone()),
        ("2026042T2040000Z", not_canonical.clone()),
        ("2026-422T040000Z", not_canonical.clone()),
        ("abcdefghTijklmnZ", not_canonical.clone()),
        ("\u{661}0260422T04000Z", not_canonical.clone()),
        // the shape is right and the date or the time does not exist
        ("20261322T040000Z", not_canonical.clone()),
        ("20260022T040000Z", not_canonical.clone()),
        ("20260400T040000Z", not_canonical.clone()),
        ("20260431T040000Z", not_canonical.clone()),
        ("20260230T040000Z", not_canonical.clone()),
        ("20230229T040000Z", not_canonical.clone()),
        ("19000229T040000Z", not_canonical.clone()),
        ("20260422T240000Z", not_canonical.clone()),
        ("20260422T046000Z", not_canonical.clone()),
        ("20260422T040060Z", not_canonical.clone()),
        ("00000000T000000Z", not_canonical.clone()),
    ];
    for (ts, want) in table {
        assert_eq!(refusal(validate_snapshot_ts(ts)), want, "{ts:?}");
    }
}

#[test]
fn d4_report_id_table() {
    let length = bad_request(0x000D0035, "invalid report_id");
    let charset = bad_request(0x000D0036, "invalid report_id");
    let at_limit = "a".repeat(64);
    let over_limit = "a".repeat(65);
    // 33 two-byte characters are 66 bytes: the length is in bytes and wins over the charset
    let wide_over = "\u{e9}".repeat(33);
    let wide_within = "\u{e9}".repeat(32);
    let table: Vec<(&str, Option<(u16, u64, String)>)> = vec![
        ("0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d", None),
        ("a", None),
        ("-", None),
        ("---", None),
        ("ABC-def-123", None),
        (at_limit.as_str(), None),
        ("", length.clone()),
        (over_limit.as_str(), length.clone()),
        (wide_over.as_str(), length.clone()),
        (wide_within.as_str(), charset.clone()),
        ("a_b", charset.clone()),
        ("a.b", charset.clone()),
        ("a b", charset.clone()),
        (" a", charset.clone()),
        ("a ", charset.clone()),
        ("a\n", charset.clone()),
        ("a\0", charset.clone()),
        ("../x", charset.clone()),
        ("a/b", charset.clone()),
        ("a\\b", charset.clone()),
        ("a%2Fb", charset.clone()),
        ("a:b", charset.clone()),
        ("\u{661}", charset.clone()),
        ("\u{ff21}", charset.clone()),
    ];
    for (id, want) in table {
        assert_eq!(refusal(validate_report_id(id)), want, "{id:?}");
    }
}

// ---------------------------------------------------------------------------------------------------- owner standing

#[test]
fn d4_owner_state_classification_is_the_whole_matrix() {
    use crate::owner_standing::{OwnerStanding, OwnerState};
    let now = Some(datetime::now());
    // (present, deleted_at, blocked_at, platform_paused) -> state: deleted before blocked before paused
    for present in [true, false] {
        for deleted in [None, now] {
            for blocked in [None, now] {
                for paused in [false, true] {
                    let want = if !present {
                        OwnerState::Missing
                    } else if deleted.is_some() {
                        OwnerState::Deleted
                    } else if blocked.is_some() {
                        OwnerState::Blocked
                    } else if paused {
                        OwnerState::PlatformPaused
                    } else {
                        OwnerState::Active
                    };
                    let got = OwnerState::classify(present, deleted, blocked, paused);
                    assert_eq!(got, want, "{present} {deleted:?} {blocked:?} {paused}");
                    // only an Active owner lets agents run; only a Deleted one hides a cluster
                    assert_eq!(got.may_run_agents(), want == OwnerState::Active);
                    assert_eq!(
                        got.hides_cluster_from_members(),
                        want == OwnerState::Deleted
                    );
                    for is_admin in [false, true] {
                        let standing = OwnerStanding {
                            state: got,
                            is_admin,
                        };
                        assert_eq!(standing.exists(), want != OwnerState::Missing);
                        assert_eq!(
                            standing.is_live(),
                            !matches!(want, OwnerState::Missing | OwnerState::Deleted)
                        );
                    }
                }
            }
        }
    }
    for (state, label) in [
        (OwnerState::Active, "active"),
        (OwnerState::Deleted, "deleted"),
        (OwnerState::Blocked, "blocked"),
        (OwnerState::PlatformPaused, "platform-paused"),
        (OwnerState::Missing, "missing"),
    ] {
        assert_eq!(state.label(), label);
    }
}

// ---------------------------------------------------------------------------------------------------- incident visibility

#[test]
fn d4_incident_visibility_ladder_and_binding() {
    use crate::incident_visibility::IncidentVisibility;
    let user = Uuid::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0);
    for (role, want) in [
        ("Viewer", IncidentVisibility::GlobalOnly),
        ("Manager", IncidentVisibility::ManagerScope(user)),
        ("Admin", IncidentVisibility::All),
        ("Owner", IncidentVisibility::All),
        // anything else (including a different spelling of a narrowed role) sees everything: the list does not narrow it
        ("viewer", IncidentVisibility::All),
        ("manager", IncidentVisibility::All),
        ("Viewer ", IncidentVisibility::All),
        ("", IncidentVisibility::All),
        ("Superuser", IncidentVisibility::All),
    ] {
        let got = IncidentVisibility::for_role(role, user);
        assert_eq!(got, want, "{role:?}");
        assert_eq!(
            got.bound_user(),
            if role == "Manager" { Some(user) } else { None },
            "{role:?}"
        );
    }
    // the SQL form stays in the backend: its texts for the two simple views
    assert_eq!(IncidentVisibility::All.condition(9), "TRUE");
    assert_eq!(
        IncidentVisibility::GlobalOnly.condition(9),
        "is_global = TRUE"
    );
    assert!(
        IncidentVisibility::ManagerScope(user)
            .condition(3)
            .contains("ar.target_user_id = $3")
    );
}

// ---------------------------------------------------------------------------------------------------- ip stick

#[test]
fn d4_ip_stick_decisions_over_a_grid() {
    use crate::ip_stick::{PinState, is_mismatch, mismatch_after_pin, pin_wanted, pinned_text};
    use std::net::IpAddr;
    let ip = |t: &str| -> IpAddr { t.parse().expect("an address") };
    let addresses = [
        "203.0.113.50",
        "198.51.100.9",
        "::ffff:203.0.113.50",
        "2001:db8::1",
        "2001:0db8:0:0:0:0:0:1",
        "::1",
    ];
    let pins = [
        "",
        "203.0.113.50",
        "::ffff:203.0.113.50",
        "[2001:db8::1]:443",
        "203.0.113.50:8443",
        " 203.0.113.50 ",
        "2001:DB8::1",
        "not-an-address",
        "203.0.113.50, 198.51.100.9",
        "999.1.1.1",
        "203.0.113.50%eth0",
        "::1",
        "localhost",
    ];
    let geo = proto::v1::IgnoreReason::GeoBlocked as i32;
    let licence = proto::v1::IgnoreReason::LicenseExpired as i32;
    for mode in [false, true] {
        for pinned in pins {
            for eff in addresses {
                let effective = ip(eff);
                // the reference: the canonical addresses of two readable texts differ
                let pinned_ip = crate::client_ip::parse_address(pinned);
                let want = !mode && pinned_ip.is_some_and(|p| p != effective.to_canonical());
                assert_eq!(
                    is_mismatch(mode, pinned, Some(effective)),
                    want,
                    "{mode} {pinned:?} {eff}"
                );
                assert_eq!(
                    mismatch_after_pin(
                        &PinState {
                            pinned_ip: pinned.to_string(),
                            ip_stick_mode: mode
                        },
                        Some(effective)
                    ),
                    want
                );
                // the pin is wanted by the SQL's own condition, never for a geo-blocked address
                let base = if mode {
                    pinned != pinned_text(effective)
                } else {
                    pinned.is_empty()
                };
                assert_eq!(pin_wanted(mode, pinned, effective, &[]), base);
                assert_eq!(pin_wanted(mode, pinned, effective, &[licence]), base);
                assert!(!pin_wanted(mode, pinned, effective, &[licence, geo]));
                assert!(!pin_wanted(mode, pinned, effective, &[geo]));
            }
            assert!(!is_mismatch(mode, pinned, None));
        }
    }
    assert_eq!(pinned_text(ip("::ffff:203.0.113.50")), "203.0.113.50");
    assert_eq!(pinned_text(ip("2001:0db8:0:0:0:0:0:1")), "2001:db8::1");
}

#[test]
fn d4_parse_address_table() {
    use crate::client_ip::parse_address;
    use std::net::IpAddr;
    let ip = |t: &str| -> Option<IpAddr> { Some(t.parse().expect("an address")) };
    // the cap (64 bytes) is applied BEFORE the padding is trimmed
    let at_limit = format!("{}1.1.1.1", " ".repeat(57));
    let over_limit = format!("{}1.1.1.1", " ".repeat(58));
    let table: Vec<(&str, Option<IpAddr>)> = vec![
        ("192.0.2.1", ip("192.0.2.1")),
        ("192.0.2.1:443", ip("192.0.2.1")),
        (" 192.0.2.1 ", ip("192.0.2.1")),
        ("\t192.0.2.1\t", ip("192.0.2.1")),
        ("2001:db8::1", ip("2001:db8::1")),
        ("[2001:db8::1]", ip("2001:db8::1")),
        ("[2001:db8::1]:443", ip("2001:db8::1")),
        ("::ffff:192.0.2.1", ip("192.0.2.1")),
        ("[::ffff:192.0.2.1]", ip("192.0.2.1")),
        ("::ffff:c000:201", ip("192.0.2.1")),
        ("::1", ip("::1")),
        ("0.0.0.0", ip("0.0.0.0")),
        (at_limit.as_str(), ip("1.1.1.1")),
        (over_limit.as_str(), None),
        ("", None),
        ("   ", None),
        ("a", None),
        ("example.com", None),
        ("example.com:443", None),
        ("192.0.2.1:", None),
        ("192.0.2.1:99999", None),
        ("192.0.2.1, 192.0.2.2", None),
        ("192.0.2.1;", None),
        ("256.0.0.1", None),
        ("192.0.2", None),
        ("192.0.2.1.5", None),
        ("fe80::1%eth0", None),
        ("[fe80::1%eth0]", None),
        ("[2001:db8::1", None),
        ("2001:db8::1]", None),
        ("[192.0.2.1]", None),
        ("[[::1]]", None),
        ("\u{ff11}92.0.2.1", None),
        ("192.0.2.\u{661}", None),
        ("0x7f.0.0.1", None),
        ("0177.0.0.1", None),
        ("1", None),
    ];
    for (token, want) in table {
        assert_eq!(parse_address(token), want, "{token:?}");
    }
}
