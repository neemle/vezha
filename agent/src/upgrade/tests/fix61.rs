//! VEZHA-61 slice A, TL-notes batch (run8-v61afix): the diagnostics of a bundle format this agent
//! does not read (TL review finding 5) and the clock floor derived from the build time (finding
//! 7). The echo and length fixes (N3, N4) are tested in `qa61.rs`. Platform independent.
use super::bundle::{keyset, running, sk, Spec, NOW};
use super::signing::{
    clock_floor, parse_build_unix, parse_bundle, verify_offer, Offer, CLOCK_FLOOR_CONSTANT_UNIX,
    CLOCK_FLOOR_UNIX,
};
use super::*;

fn honest() -> String {
    Spec::good().bundle(&sk(1))
}

#[test]
fn a_foreign_format_is_refused_by_its_number_even_with_fields_this_agent_does_not_know() {
    let honest = honest();
    assert!(parse_bundle(&honest).is_ok());

    // v3 that adds a field: the format is named, not the field
    let v3 = honest.replace("\"v\":2", "\"v\":3,\"channel\":\"stable\"");
    let e = parse_bundle(&v3).unwrap_err();
    assert!(
        e.contains("bundle format 3 is not supported by this agent"),
        "{e}"
    );
    assert!(!e.contains("unknown field"), "{e}");

    // the extra field in another position, nested
    let v3_late = honest
        .replace("\"expiry\"", "\"channel\":{\"a\":[1,2]},\"expiry\"")
        .replace("\"v\":2", "\"v\":3");
    let e = parse_bundle(&v3_late).unwrap_err();
    assert!(e.contains("bundle format 3 is not supported"), "{e}");

    // v0 and the other numbers
    for v in ["0", "1", "4", "4294967296", "-1", "2.0"] {
        let e = parse_bundle(&honest.replace("\"v\":2", &format!("\"v\":{v}"))).unwrap_err();
        assert!(
            e.contains(&format!("bundle format {v} is not supported by this agent")),
            "v={v}: {e}"
        );
    }
    // v as a string: printed in its JSON form (escaped), never as the number
    let e = parse_bundle(&honest.replace("\"v\":2", "\"v\":\"2\"")).unwrap_err();
    assert!(e.contains(r#"bundle format \"2\" is not supported"#), "{e}");
    // v of another type
    for v in ["true", "[2]", "{\"a\":2}"] {
        let e = parse_bundle(&honest.replace("\"v\":2", &format!("\"v\":{v}"))).unwrap_err();
        assert!(e.contains("is not supported by this agent"), "v={v}: {e}");
    }

    // through verify_offer, whatever the signature says
    let key = sk(1);
    let keys = keyset(&[("k1", &key)]);
    let spec = Spec::good();
    let e = verify_offer(
        &keys,
        &honest.replace("\"v\":2", "\"v\":3"),
        &Offer {
            target_version: &spec.version,
            expected_sha256: &spec.sha_hex(),
            command_scope: &UpdateScope::default(),
        },
        &running(),
        NOW,
    )
    .unwrap_err();
    assert!(e.contains("bundle format 3 is not supported"), "{e}");
}

#[test]
fn a_missing_or_null_or_repeated_v_is_left_to_the_strict_parse_and_still_refused() {
    let honest = honest();
    let e = parse_bundle(&honest.replace("\"v\":2,", "")).unwrap_err();
    assert!(e.contains("missing field"), "{e}");
    let e = parse_bundle(&honest.replace("\"v\":2", "\"v\":null")).unwrap_err();
    assert!(e.contains("malformed"), "{e}");
    let e = parse_bundle(&honest.replace("\"v\":2", "\"v\":2,\"v\":2")).unwrap_err();
    assert!(e.contains("duplicate field"), "{e}");
    // not an object at all: the older message, unchanged
    assert!(parse_bundle("[2]").unwrap_err().contains("not a v2 bundle"));
}

#[test]
fn v2_stays_strict_unknown_fields_in_a_v2_bundle_are_still_refused() {
    let honest = honest();
    let e = parse_bundle(&honest.replace("\"v\":2", "\"v\":2,\"channel\":\"stable\"")).unwrap_err();
    assert!(e.contains("unknown field"), "{e}");
    let e = parse_bundle(&honest.replace("\"os\"", "\"extra\":1,\"os\"")).unwrap_err();
    assert!(e.contains("unknown field"), "{e}");
}

#[test]
fn the_format_diagnostic_never_echoes_hostile_text_raw() {
    let honest = honest();
    for v in [
        "\"\\u001b[2J\\nFORGED\"".to_string(),
        "\"\\u202e\\u0007\"".to_string(),
        format!("\"{}\"", "v".repeat(3000)),
    ] {
        let e = parse_bundle(&honest.replace("\"v\":2", &format!("\"v\":{v}"))).unwrap_err();
        assert!(e.contains("is not supported by this agent"), "{e}");
        assert!(e.chars().all(|c| c == ' ' || c.is_ascii_graphic()), "{e:?}");
        assert!(e.len() < 200, "{} bytes", e.len());
    }
}

#[test]
fn the_clock_floor_is_the_larger_of_the_constant_and_the_build_time() {
    let c = CLOCK_FLOOR_CONSTANT_UNIX;
    assert_eq!(c, 1_767_225_600);
    assert_eq!(clock_floor(None), c);
    assert_eq!(clock_floor(Some(0)), c);
    assert_eq!(clock_floor(Some(c - 1)), c);
    assert_eq!(clock_floor(Some(c)), c);
    assert_eq!(clock_floor(Some(c + 1)), c + 1);
    assert_eq!(clock_floor(Some(1_900_000_000)), 1_900_000_000);
    assert_eq!(clock_floor(Some(u64::MAX)), u64::MAX);
}

#[test]
fn the_build_time_is_decimal_digits_or_nothing() {
    assert_eq!(parse_build_unix(""), Ok(None));
    assert_eq!(parse_build_unix("0"), Ok(Some(0)));
    assert_eq!(parse_build_unix("1900000000"), Ok(Some(1_900_000_000)));
    assert_eq!(parse_build_unix("18446744073709551615"), Ok(Some(u64::MAX)));
    for bad in [
        "18446744073709551616",
        "99999999999999999999999",
        "-1",
        "+1",
        " 1",
        "1 ",
        "1\n",
        "1.5",
        "1e9",
        "0x10",
        "abc",
        "\u{663}",
    ] {
        assert_eq!(parse_build_unix(bad), Err(()), "{bad:?}");
    }
}

#[test]
fn the_floor_compiled_into_this_build_follows_the_environment_of_the_build() {
    // Without VEZHA_BUILD_UNIX (the shipped build today) the floor is the constant; a release that
    // sets it raises the floor (run the tests with the variable to see the other branch).
    let from_env = option_env!("VEZHA_BUILD_UNIX")
        .map(|s| parse_build_unix(s).expect("a numeric VEZHA_BUILD_UNIX"))
        .and_then(|t| t);
    assert_eq!(CLOCK_FLOOR_UNIX, clock_floor(from_env));
}
