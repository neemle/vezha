//! The operator's `[collectors.<id>]` table (VEZHA-208 S2): what it may say, what it must say per
//! source kind, and what it overrides.

use std::time::Duration;

use super::binding::*;
use super::testkit::*;

fn plan_err(def: &str, binding: &str) -> String {
    try_plan("inst", def, binding).unwrap_err()
}

/// The plan and then the source built from it: what the loader does for one table.
fn built(def: &str, binding: &str) -> Result<(), String> {
    try_plan("inst", def, binding).and_then(|p| super::sources::build(&p).map(|_| ()))
}

fn build_err(def: &str, binding: &str) -> String {
    built(def, binding).unwrap_err()
}

#[test]
fn the_numbers_come_from_the_definition_unless_the_table_overrides_them() {
    let p = plan(SCRAPE_DEF, "target = \"http://127.0.0.1:1/metrics\"");
    assert_eq!(
        (p.interval, p.timeout, p.series_budget),
        (Duration::from_secs(10), Duration::from_secs(5), 50)
    );
    let p = plan(
        SCRAPE_DEF,
        "target = \"http://127.0.0.1:1/metrics\"\ninterval_secs = 2\ntimeout_secs = 1\nseries_budget = 7",
    );
    assert_eq!(
        (p.interval, p.timeout, p.series_budget),
        (Duration::from_secs(2), Duration::from_secs(1), 7)
    );
    // a shorter interval pulls the definition's timeout down with it
    let p = plan(
        SCRAPE_DEF,
        "target = \"http://127.0.0.1:1/metrics\"\ninterval_secs = 2",
    );
    assert_eq!(p.timeout, Duration::from_secs(2));
}

#[test]
fn overrides_keep_the_bounds_of_the_definition() {
    for (extra, ok) in [
        ("interval_secs = 0", false),
        ("interval_secs = 86401", false),
        ("timeout_secs = 61", false),
        ("interval_secs = 2\ntimeout_secs = 3", false),
        ("series_budget = 0", false),
        ("series_budget = 5001", false),
        ("max_response_bytes = 10", false),
        ("max_response_bytes = 99999999999", false),
        ("max_response_bytes = 1024", true),
        ("max_response_bytes = 33554432", true),
    ] {
        let binding = format!("target = \"http://127.0.0.1:1/m\"\n{extra}");
        assert_eq!(try_plan("i", SCRAPE_DEF, &binding).is_ok(), ok, "{extra}");
    }
}

#[test]
fn a_table_is_off_unless_it_says_enabled() {
    let b: Binding = toml::from_str("target = \"http://127.0.0.1:1/m\"").unwrap();
    assert!(!b.enabled, "default deny");
    let b: Binding = toml::from_str("enabled = true").unwrap();
    assert!(b.enabled);
}

#[test]
fn unknown_keys_of_the_table_are_refused() {
    for text in [
        "enable = true",
        "url = \"http://x\"",
        "token = \"abc\"",
        "password = \"abc\"",
        "exec = \"ls\"",
    ] {
        assert!(toml::from_str::<Binding>(text).is_err(), "{text}");
    }
    // credentials are a reference to a file, never a value
    assert!(toml::from_str::<Binding>("auth = { kind = \"bearer\", token = \"abc\" }").is_err());
    assert!(toml::from_str::<Binding>(
        "auth = { kind = \"basic\", username = \"u\", password = \"p\" }"
    )
    .is_err());
    assert!(toml::from_str::<Binding>("auth = { kind = \"bearer\", token_file = \"/x\" }").is_ok());
    assert!(
        toml::from_str::<Binding>("auth = { kind = \"digest\", token_file = \"/x\" }").is_err()
    );
}

#[test]
fn each_source_kind_needs_its_own_target_and_refuses_the_keys_of_the_others() {
    // scrape: target required
    assert!(build_err(SCRAPE_DEF, "").contains("target"));
    for (key, value) in [
        ("listen", "\"127.0.0.1:8125\""),
        ("file", "\"/var/log/x\""),
        ("from_start", "true"),
        ("max_series", "10"),
        ("targets", "[{ name = \"a\", address = \"h:1\" }]"),
    ] {
        let e = plan_err(
            SCRAPE_DEF,
            &format!("target = \"http://127.0.0.1:1/m\"\n{key} = {value}"),
        );
        assert!(
            e.contains(key) && e.contains("does not apply"),
            "{key}: {e}"
        );
    }
    // statsd: listen
    assert!(build_err(STATSD_DEF, "").contains("listen"));
    assert!(plan_err(
        STATSD_DEF,
        "listen = \"127.0.0.1:1\"\ntarget = \"http://127.0.0.1:1/m\""
    )
    .contains("target"));
    assert!(plan_err(
        STATSD_DEF,
        "listen = \"127.0.0.1:1\"\nauth = { kind = \"bearer\", token_file = \"/x\" }"
    )
    .contains("auth"));
    // log: file
    assert!(build_err(LOG_DEF, "").contains("file"));
    assert!(build_err(LOG_DEF, "file = \"relative.log\"").contains("absolute"));
    assert!(plan_err(LOG_DEF, "file = \"/x\"\ntarget = \"http://x/\"").contains("target"));
    // probe: targets
    assert!(plan_err(PROBE_TCP_DEF, "target = \"http://127.0.0.1:1/m\"").contains("target"));
}

#[test]
fn a_scrape_target_is_validated_when_the_plan_is_built() {
    for (target, ok) in [
        ("http://127.0.0.1:9100/metrics", true),
        ("https://example.com/m", true),
        ("ftp://example.com/m", false),
        ("http://user:pw@example.com/m", false),
        ("example.com", false),
    ] {
        let binding = format!("target = \"{target}\"");
        assert_eq!(built(SCRAPE_DEF, &binding).is_ok(), ok, "{target}");
    }
}

/// An absolute path on this platform: `/etc/vezha/t` has no drive letter, so it is relative on Windows.
const ABSOLUTE_TOKEN_FILE: &str = if cfg!(windows) {
    "C:/etc/vezha/t"
} else {
    "/etc/vezha/t"
};

#[test]
fn credentials_are_files_by_absolute_path_and_not_for_plain_http_to_another_host() {
    let ok = format!(
        "target = \"https://example.com/m\"\nauth = {{ kind = \"bearer\", token_file = \"{ABSOLUTE_TOKEN_FILE}\" }}"
    );
    assert!(built(SCRAPE_DEF, &ok).is_ok());
    let relative =
        "target = \"https://example.com/m\"\nauth = { kind = \"bearer\", token_file = \"t\" }";
    assert!(build_err(SCRAPE_DEF, relative).contains("absolute"));
    let plain = format!(
        "target = \"http://10.1.2.3/m\"\nauth = {{ kind = \"bearer\", token_file = \"{ABSOLUTE_TOKEN_FILE}\" }}"
    );
    assert!(
        build_err(SCRAPE_DEF, &plain).contains("https"),
        "{}",
        build_err(SCRAPE_DEF, &plain)
    );
    let basic_no_user = "target = \"https://example.com/m\"\nauth = { kind = \"basic\", username = \"\", password_file = \"/x\" }";
    assert!(build_err(SCRAPE_DEF, basic_no_user).contains("username"));
}

#[test]
fn the_statsd_listener_is_loopback_only() {
    for (listen, ok) in [
        ("127.0.0.1:8125", true),
        ("127.0.0.1:0", true),
        ("[::1]:8125", true),
        ("127.5.5.5:8125", true),
        ("0.0.0.0:8125", false),
        ("[::]:8125", false),
        ("10.0.0.1:8125", false),
        ("192.168.1.2:8125", false),
        ("localhost:8125", false),
        ("8125", false),
        ("127.0.0.1", false),
        ("", false),
    ] {
        let binding = format!("listen = \"{listen}\"");
        let result =
            try_plan("i", STATSD_DEF, &binding).and_then(|p| super::sources::build(&p).map(|_| ()));
        assert_eq!(result.is_ok(), ok, "{listen}: {result:?}");
    }
}

#[test]
fn probe_targets_are_checked_per_check() {
    let t = |extra: &str| format!("targets = [{extra}]");
    assert!(try_plan(
        "i",
        PROBE_TCP_DEF,
        &t("{ name = \"db\", address = \"127.0.0.1:5432\" }")
    )
    .is_ok());
    for (what, binding) in [
        ("none", "targets = []".to_string()),
        ("bad name", t("{ name = \"a b\", address = \"h:1\" }")),
        ("empty name", t("{ name = \"\", address = \"h:1\" }")),
        (
            "long name",
            t(&format!(
                "{{ name = \"{}\", address = \"h:1\" }}",
                "a".repeat(65)
            )),
        ),
        ("no port", t("{ name = \"a\", address = \"host\" }")),
        ("port 0", t("{ name = \"a\", address = \"host:0\" }")),
        ("port text", t("{ name = \"a\", address = \"host:http\" }")),
        (
            "dup",
            t("{ name = \"a\", address = \"h:1\" }, { name = \"a\", address = \"h:2\" }"),
        ),
        (
            "http only key",
            t("{ name = \"a\", address = \"h:1\", expect_status = [\"200\"] }"),
        ),
        (
            "dns only key",
            t("{ name = \"a\", address = \"h:1\", expect_address = \"1.2.3.4\" }"),
        ),
    ] {
        let result = try_plan("i", PROBE_TCP_DEF, &binding)
            .and_then(|p| super::sources::build(&p).map(|_| ()));
        assert!(result.is_err(), "{what}");
    }
    let many: Vec<String> = (0..33)
        .map(|i| format!("{{ name = \"t{i}\", address = \"h:1\" }}"))
        .collect();
    let result = try_plan("i", PROBE_TCP_DEF, &t(&many.join(",")))
        .and_then(|p| super::sources::build(&p).map(|_| ()));
    assert!(result.is_err(), "33 targets");
    let ok: Vec<String> = (0..32)
        .map(|i| format!("{{ name = \"t{i}\", address = \"h:1\" }}"))
        .collect();
    let result = try_plan("i", PROBE_TCP_DEF, &t(&ok.join(",")))
        .and_then(|p| super::sources::build(&p).map(|_| ()));
    assert!(result.is_ok(), "32 targets: {result:?}");

    // http: a URL, a status list, a body pattern
    let build = |def: &str, binding: &str| {
        try_plan("i", def, binding).and_then(|p| super::sources::build(&p).map(|_| ()))
    };
    assert!(build(PROBE_HTTP_DEF, &t("{ name = \"a\", address = \"http://127.0.0.1:1/\", expect_status = [\"200\", \"301-302\"], expect_body = \"ok\" }")).is_ok());
    for bad in [
        "[\"99\"]",
        "[\"600\"]",
        "[\"300-200\"]",
        "[\"abc\"]",
        "[\"200-\"]",
    ] {
        let b = t(&format!(
            "{{ name = \"a\", address = \"http://127.0.0.1:1/\", expect_status = {bad} }}"
        ));
        assert!(build(PROBE_HTTP_DEF, &b).is_err(), "{bad}");
    }
    assert!(build(
        PROBE_HTTP_DEF,
        &t("{ name = \"a\", address = \"http://127.0.0.1:1/\", expect_body = \"(a)\\\\1\" }")
    )
    .is_err());
    assert!(build(
        PROBE_HTTP_DEF,
        &t("{ name = \"a\", address = \"ftp://h/\" }")
    )
    .is_err());
}
