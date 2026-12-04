//! The definition format (VEZHA-208 S2): what is accepted, what is refused and why, the limits, and
//! the parser under hostile input.

use super::definition::*;
use super::testkit::*;

fn parse(text: &str) -> Result<Definition, String> {
    Definition::from_toml(text).map_err(|e| e.to_string())
}

/// A scrape definition with `extra` appended after `[source]`'s table (metrics follow).
fn scrape_with(top: &str, metric: &str) -> String {
    format!(
        "schema = 1\nid = \"x\"\nname = \"X\"\n{top}\n[source]\nkind = \"openmetrics\"\n{metric}"
    )
}

const ONE_METRIC: &str = "[metrics.m]\nexpr = \"up_metric\"\n";

#[test]
fn every_sample_definition_of_the_tests_is_valid() {
    for (name, text) in [
        ("scrape", SCRAPE_DEF),
        ("json", JSON_DEF),
        ("statsd", STATSD_DEF),
        ("log", LOG_DEF),
        ("file", FILE_DEF),
        ("probe tcp", PROBE_TCP_DEF),
        ("probe http", PROBE_HTTP_DEF),
    ] {
        let def = parse(text).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(def.schema, 1);
    }
}

#[test]
fn defaults_and_the_numbers_a_definition_settles_on() {
    let def = parse(&scrape_with("", ONE_METRIC)).unwrap();
    assert_eq!(def.interval_secs(), 10, "the default period is 10 s");
    assert_eq!(def.timeout_secs(), 5);
    assert_eq!(def.series_budget(), 200);
    assert_eq!(def.platform_set(), crate::ports::collector::Platforms::ALL);
    let def = parse(&scrape_with("interval_secs = 2", ONE_METRIC)).unwrap();
    assert_eq!(
        def.timeout_secs(),
        2,
        "the default timeout is never above the interval"
    );
    let def = parse(&scrape_with(
        "platforms = [\"linux\", \"macos\"]",
        ONE_METRIC,
    ))
    .unwrap();
    assert_eq!(
        def.platform_set(),
        crate::ports::collector::Platforms::LINUX.union(crate::ports::collector::Platforms::MACOS)
    );
}

#[test]
fn the_interval_has_a_floor_of_one_second_and_the_other_numbers_their_bounds() {
    for (top, ok) in [
        ("interval_secs = 1", true),
        ("interval_secs = 0", false),
        ("interval_secs = 86400", true),
        ("interval_secs = 86401", false),
        ("interval_secs = -1", false),
        ("interval_secs = 1.5", false),
        ("timeout_secs = 0", false),
        ("timeout_secs = 61\ninterval_secs = 100", false),
        ("timeout_secs = 60\ninterval_secs = 100", true),
        ("interval_secs = 3\ntimeout_secs = 4", false),
        ("series_budget = 0", false),
        ("series_budget = 1", true),
        ("series_budget = 5000", true),
        ("series_budget = 5001", false),
    ] {
        assert_eq!(parse(&scrape_with(top, ONE_METRIC)).is_ok(), ok, "{top}");
    }
}

#[test]
fn the_schema_must_be_one() {
    for (schema, ok) in [("1", true), ("2", false), ("0", false), ("\"1\"", false)] {
        let text = format!(
            "schema = {schema}\nid = \"x\"\nname = \"X\"\n[source]\nkind = \"openmetrics\"\n{ONE_METRIC}"
        );
        assert_eq!(parse(&text).is_ok(), ok, "schema = {schema}");
    }
    assert!(parse("id = \"x\"").is_err(), "no schema");
}

#[test]
fn unknown_keys_are_refused_at_every_level_and_named() {
    for (what, text) in [
        ("top", scrape_with("colour = \"red\"", ONE_METRIC)),
        (
            "source",
            scrape_with("", &format!("colour = 1\n{ONE_METRIC}")),
        ),
        (
            "metric",
            scrape_with("", "[metrics.m]\nexpr = \"a\"\ncolour = 1\n"),
        ),
        (
            "hints",
            scrape_with("", &format!("{ONE_METRIC}[hints]\nsomething = 1\n")),
        ),
    ] {
        let e = parse(&text).unwrap_err();
        assert!(
            e.contains("unknown key `colour`") || e.contains("unknown key `something`"),
            "{what}: {e}"
        );
    }
}

#[test]
fn a_definition_has_no_field_for_a_target_an_address_or_a_secret() {
    // the keys a definition might be tempted to carry: each is refused as an unknown key, at the
    // top level, in [source] and in a metric: targets come from the local configuration only
    for key in [
        "target",
        "targets",
        "url",
        "address",
        "listen",
        "file",
        "host",
        "port",
        "token",
        "token_file",
        "password",
        "password_file",
        "username",
        "auth",
        "headers",
        "api_key",
        "command",
        "exec",
        "shell",
        "script",
    ] {
        for text in [
            scrape_with(&format!("{key} = \"x\""), ONE_METRIC),
            scrape_with("", &format!("{key} = \"x\"\n{ONE_METRIC}")),
            scrape_with("", &format!("[metrics.m]\nexpr = \"a\"\n{key} = \"x\"\n")),
        ] {
            let e = parse(&text).unwrap_err();
            assert!(e.contains(&format!("unknown key `{key}`")), "{key}: {e}");
        }
    }
}

#[test]
fn there_is_no_exec_or_shell_source_kind() {
    for kind in [
        "exec",
        "shell",
        "command",
        "script",
        "sql",
        // ("snmp" was in this list until S4b made it a source kind: see snmp/profile_tests.rs)
        "jmx",
        "ipmi",
        "wmi",
        "Openmetrics",
    ] {
        let text = format!(
            "schema = 1\nid = \"x\"\nname = \"X\"\n[source]\nkind = \"{kind}\"\n{ONE_METRIC}"
        );
        let e = parse(&text).unwrap_err();
        assert!(e.contains("unknown value"), "{kind}: {e}");
    }
}

#[test]
fn an_error_never_repeats_a_value_of_the_document() {
    // a wrong type quotes its value in the parser's own message; ours says only the class
    for text in [
        "schema = \"secret-value-1\"\nid = \"x\"\nname = \"X\"\n".to_string(),
        scrape_with("interval_secs = \"secret-value-2\"", ONE_METRIC),
        scrape_with("", "[metrics.m]\nexpr = 5\nunit = \"secret-value-3\"\n"),
        scrape_with("platforms = [\"secret-value-4\"]", ONE_METRIC),
        scrape_with("", "[metrics.m]\nexpr = \"secret-value-5{\"\n"),
        scrape_with("category = \"secret-value-6\"\n[bogus", ONE_METRIC),
    ] {
        let e = parse(&text).unwrap_err();
        assert!(!e.contains("secret-value"), "{e}");
    }
}

#[test]
fn id_and_metric_names_follow_their_charsets_and_the_reserved_names_are_taken() {
    for (id, ok) in [
        ("nginx", true),
        ("a_1", true),
        ("Nginx", false),
        ("1a", false),
        ("a-b", false),
        ("", false),
    ] {
        let text = format!(
            "schema = 1\nid = \"{id}\"\nname = \"X\"\n[source]\nkind = \"openmetrics\"\n{ONE_METRIC}"
        );
        assert_eq!(parse(&text).is_ok(), ok, "id {id:?}");
    }
    for (name, ok) in [
        ("good_name", true),
        ("Bad", false),
        ("1x", false),
        ("a.b", false),
        ("up", false),
        ("collect_ms", false),
        ("dropped_series", false),
    ] {
        let text = scrape_with("", &format!("[metrics.\"{name}\"]\nexpr = \"a\"\n"));
        assert_eq!(parse(&text).is_ok(), ok, "metric {name:?}");
    }
}

#[test]
fn a_definition_needs_metrics_and_their_number_is_bounded() {
    assert!(parse(&scrape_with("", "")).is_err());
    let many: String = (0..257)
        .map(|i| format!("[metrics.m{i}]\nexpr = \"f{i}\"\n"))
        .collect();
    assert!(parse(&scrape_with("", &many)).unwrap_err().contains("256"));
    let ok: String = (0..256)
        .map(|i| format!("[metrics.m{i}]\nexpr = \"f{i}\"\n"))
        .collect();
    assert!(parse(&scrape_with("", &ok)).is_ok());
}

#[test]
fn the_expression_syntax_of_each_source_is_checked() {
    let json = |expr: &str, labels: &str| {
        format!(
            "schema = 1\nid = \"x\"\nname = \"X\"\n[source]\nkind = \"http_json\"\n[metrics.m]\nexpr = '{expr}'\n{labels}"
        )
    };
    assert!(parse(&json("$.a.b", "")).is_ok());
    assert!(parse(&json("$..a", "")).unwrap_err().contains("recursive"));
    assert!(parse(&json("$.a[?(@.x)]", "")).is_err());
    assert!(parse(&json("a.b", "")).is_err());
    assert!(parse(&json("$.l[*].v", "labels = { k = \"@key\" }")).is_ok());
    assert!(parse(&json("$.v", "labels = { k = \"@key\" }"))
        .unwrap_err()
        .contains("@key"));
    assert!(parse(&json("$.l[*].v", "labels = { k = \"$.l[*].n\" }")).is_ok());
    assert!(parse(&json("$.v", "labels = { k = \"$.l[*].n\" }")).is_err());
    assert!(
        parse(&json("$.v", "labels = [\"k\"]")).is_err(),
        "a list of labels is not for http_json"
    );
    assert!(parse(&json("$.v", "labels = { instance = \"$.x\" }")).is_err());

    // openmetrics: a selector; labels are a list
    let om = |expr: &str, labels: &str| {
        scrape_with("", &format!("[metrics.m]\nexpr = '{expr}'\n{labels}"))
    };
    assert!(parse(&om("a_total{code!=\"500\"}::sum", "")).is_ok());
    assert!(parse(&om("a{", "")).is_err());
    assert!(
        parse(&om("a", "labels = { k = \"v\" }")).is_err(),
        "a map of labels is for http_json"
    );
    assert!(parse(&om("a", "labels = [\"instance\"]"))
        .unwrap_err()
        .contains("instance"));
    assert!(parse(&om("a", "labels = [\"1x\"]")).is_err());
    assert!(parse(&om("a", "labels = [\"x\", \"x\"]"))
        .unwrap_err()
        .contains("twice"));
    let too_many: Vec<String> = (0..17).map(|i| format!("\"l{i}\"")).collect();
    assert!(parse(&om("a", &format!("labels = [{}]", too_many.join(",")))).is_err());

    // statsd
    let st = |expr: &str| {
        format!("schema = 1\nid = \"x\"\nname = \"X\"\n[source]\nkind = \"statsd\"\n[metrics.m]\nexpr = '{expr}'\n")
    };
    assert!(parse(&st("a.b:p99")).is_ok());
    assert!(parse(&st("a.*")).is_ok());
    assert!(parse(&st("a b")).is_err());
    assert!(parse(&st("a:median")).is_err());

    // patterns: a label must be a named group, a gauge needs a value group
    let lg = |expr: &str, kind: &str, labels: &str| {
        format!("schema = 1\nid = \"x\"\nname = \"X\"\n[source]\nkind = \"log_parse\"\n[metrics.m]\nkind = \"{kind}\"\nexpr = '{expr}'\n{labels}")
    };
    assert!(parse(&lg("E(?P<c>\\d)", "counter", "labels = [\"c\"]")).is_ok());
    assert!(parse(&lg("E(?P<c>\\d)", "counter", "labels = [\"nope\"]")).is_err());
    assert!(parse(&lg("E", "gauge", "")).unwrap_err().contains("value"));
    assert!(parse(&lg("E(?P<value>\\d)", "gauge", "")).is_ok());
    assert!(
        parse(&lg("(a)\\1", "counter", "")).is_err(),
        "no backreferences"
    );
    assert!(
        parse(&lg("(?=a)b", "counter", "")).is_err(),
        "no look-around"
    );
    assert!(
        parse(&lg("(\\w{100}){100}", "counter", "")).is_err(),
        "too large when compiled"
    );

    // probe
    let pr = |check: &str, expr: &str, extra: &str| {
        format!("schema = 1\nid = \"x\"\nname = \"X\"\n[source]\nkind = \"probe\"\ncheck = \"{check}\"\n[metrics.m]\nexpr = '{expr}'\n{extra}")
    };
    assert!(parse(&pr("tcp", "up", "")).is_ok());
    assert!(parse(&pr("tcp", "status_code", ""))
        .unwrap_err()
        .contains("not a result"));
    assert!(parse(&pr("http", "status_code", "")).is_ok());
    assert!(parse(&pr("tls", "days_until_expiry", "")).is_ok());
    assert!(parse(&pr("dns", "answers", "")).is_ok());
    assert!(parse(&pr("tcp", "up", "labels = [\"a\"]")).is_err());
    assert!(parse(&pr("tcp", "up", "kind = \"counter\"")).is_err());
    assert!(parse(&pr("ping", "up", "")).is_err());
}

#[test]
fn a_file_definition_may_name_only_a_proc_or_sys_file_that_is_not_private() {
    let file = |path: &str| {
        format!("schema = 1\nid = \"x\"\nname = \"X\"\n[source]\nkind = \"file_parse\"\npath = \"{path}\"\n[metrics.m]\nexpr = '(?P<value>\\d+)'\n")
    };
    for ok in [
        "/proc/meminfo",
        "/proc/loadavg",
        "/proc/net/dev",
        "/proc/sys/fs/file-nr",
        "/proc/pressure/cpu",
        "/sys/class/thermal/thermal_zone0/temp",
        "/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
    ] {
        assert!(parse(&file(ok)).is_ok(), "{ok}: {:?}", parse(&file(ok)));
    }
    for bad in [
        "/etc/passwd",
        "/etc/shadow",
        "/var/log/syslog",
        "proc/meminfo",
        "/proc/",
        "/proc",
        "/proc/1/environ",
        "/proc/1234/cmdline",
        "/proc/self/environ",
        "/proc/thread-self/mem",
        "/proc/kcore",
        "/proc/kmsg",
        "/proc/kallsyms",
        "/proc/keys",
        "/proc/../etc/passwd",
        "/proc/net/../1/environ",
        "/proc//meminfo",
        "/proc/./meminfo",
        "/sys/kernel/debug/x",
        "/sys/kernel/security/x",
        "/sys/firmware/efi/x",
        "/sys/fs/bpf/x",
        "/sys/../etc/passwd",
        "/procfs/meminfo",
        "/sysx/class",
    ] {
        assert!(parse(&file(bad)).is_err(), "{bad}");
    }
}

#[test]
fn a_default_path_must_look_like_a_path() {
    let with = |p: &str| {
        scrape_with("", ONE_METRIC).replace(
            "kind = \"openmetrics\"",
            &format!("kind = \"openmetrics\"\ndefault_path = \"{p}\""),
        )
    };
    assert!(parse(&with("/metrics")).is_ok());
    assert!(parse(&with("/metrics?format=x")).is_ok());
    for bad in ["metrics", "/a b", "/a#b", "http://x/y", "/a\\u0001b"] {
        assert!(parse(&with(bad)).is_err(), "{bad}");
    }
}

#[test]
fn hints_are_data_checked_against_the_metrics() {
    let h = |hints: &str| scrape_with("", &format!("{ONE_METRIC}{hints}"));
    assert!(parse(&h(
        "[[hints.charts]]\nid = \"c\"\ntitle = \"T\"\nmetrics = [\"m\"]\nstyle = \"area\"\n"
    ))
    .is_ok());
    assert!(parse(&h(
        "[[hints.charts]]\nid = \"c\"\ntitle = \"T\"\nmetrics = [\"nope\"]\n"
    ))
    .is_err());
    assert!(parse(&h(
        "[[hints.charts]]\nid = \"c\"\ntitle = \"T\"\nmetrics = []\n"
    ))
    .is_err());
    assert!(parse(&h(
        "[[hints.charts]]\nid = \"c\"\ntitle = \"T\"\nmetrics = [\"m\"]\nstyle = \"pie\"\n"
    ))
    .is_err());
    assert!(parse(&h("[[hints.charts]]\nid = \"c\"\ntitle = \"T\"\nmetrics = [\"m\"]\n[[hints.charts]]\nid = \"c\"\ntitle = \"U\"\nmetrics = [\"m\"]\n")).is_err(), "duplicate id");
    let alert = |extra: &str| {
        h(&format!(
            "[[hints.alerts]]\nid = \"a\"\nmetric = \"m\"\nop = \"gt\"\nthreshold = 1.5\n{extra}"
        ))
    };
    assert!(parse(&alert("for_secs = 60\nseverity = \"critical\"")).is_ok());
    assert!(parse(&alert("severity = \"fatal\"")).is_err());
    assert!(parse(&alert("for_secs = 100000")).is_err());
    assert!(parse(&h(
        "[[hints.alerts]]\nid = \"a\"\nmetric = \"m\"\nop = \"gtt\"\nthreshold = 1\n"
    ))
    .is_err());
    assert!(parse(&h(
        "[[hints.alerts]]\nid = \"a\"\nmetric = \"zz\"\nop = \"gt\"\nthreshold = 1\n"
    ))
    .is_err());
    assert!(parse(&h(
        "[[hints.alerts]]\nid = \"a\"\nmetric = \"m\"\nop = \"gt\"\nthreshold = nan\n"
    ))
    .is_err());
    let many: String = (0..33)
        .map(|i| format!("[[hints.charts]]\nid = \"c{i}\"\ntitle = \"T\"\nmetrics = [\"m\"]\n"))
        .collect();
    assert!(parse(&h(&many)).is_err());
}

// ── limits and hostile input ─────────────────────────────────────────────────────────────────────

#[test]
fn the_size_depth_and_string_limits_hold() {
    // size
    let big = format!(
        "{}\n# {}\n",
        scrape_with("", ONE_METRIC),
        "x".repeat(MAX_DEFINITION_BYTES)
    );
    assert!(parse(&big).unwrap_err().contains("64 KiB"));
    // a string
    let long = scrape_with(
        "",
        &format!(
            "[metrics.m]\nexpr = \"a\"\ndescription = \"{}\"\n",
            "d".repeat(3000)
        ),
    );
    assert!(parse(&long).unwrap_err().contains("2048"));
    // depth: a table nested ten levels in an unknown place is refused by the limit before the shape
    let deep = format!(
        "{}\nx = [[[[[[[[[[1]]]]]]]]]]\n",
        scrape_with("", ONE_METRIC).replace("[source]", "zz = 1\n[source]")
    );
    let e = parse(&deep).unwrap_err();
    assert!(e.contains("deeper") || e.contains("unknown key"), "{e}");
    let nested = format!("{}{}", "[".repeat(9), "]".repeat(9));
    let e = parse(&format!("schema = 1\nv = {nested}\n")).unwrap_err();
    assert!(e.contains("deeper"), "{e}");
    // the number of values
    let wide = format!("schema = 1\nv = [{}]\n", "1,".repeat(MAX_TOML_VALUES + 10));
    assert!(parse(&wide).unwrap_err().contains("4096"));
    // a long key
    assert!(parse(&format!("schema = 1\n{} = 1\n", "k".repeat(300)))
        .unwrap_err()
        .contains("256"));
}

#[test]
fn syntax_errors_name_a_line_and_never_the_text() {
    let e = parse("schema = 1\nid = \"x\nname = \"top-secret-token\"\n").unwrap_err();
    assert!(e.contains("syntax error at line"), "{e}");
    assert!(!e.contains("top-secret"), "{e}");
}

#[test]
fn hostile_documents_are_refused_never_panic() {
    let valid = SCRAPE_DEF;
    // truncated at every byte
    for cut in 0..valid.len() {
        if valid.is_char_boundary(cut) {
            let _ = Definition::from_toml(&valid[..cut]);
        }
    }
    // binary and unicode
    let binary: String = (0..=255u8).map(|b| b as char).collect();
    assert!(parse(&binary).is_err());
    assert!(parse("\u{0}\u{1}\u{2}").is_err());
    assert!(parse("schema = 1\nid = \"日本語\"\nname = \"X\"\n[source]\nkind = \"openmetrics\"\n[metrics.m]\nexpr = \"a\"\n").is_err());
    let unicode_name = scrape_with(
        "",
        "[metrics.m]\nexpr = \"a\"\ndescription = \"ünïcödé 日本語 \u{202E}\"\n",
    );
    assert!(
        parse(&unicode_name).is_ok(),
        "unicode text in a description is fine"
    );
    // control characters in the unit
    assert!(parse(&scrape_with(
        "",
        "[metrics.m]\nexpr = \"a\"\nunit = \"a\\u0007b\"\n"
    ))
    .is_err());
    // duplicate keys and tables
    assert!(parse(&scrape_with("id = \"y\"", ONE_METRIC)).is_err());
    assert!(parse(&scrape_with("", &format!("{ONE_METRIC}{ONE_METRIC}"))).is_err());
    // empty and whitespace
    assert!(parse("").is_err());
    assert!(parse("   \n\n").is_err());
    // a metric table that is not a table
    assert!(parse(&scrape_with("", "metrics = 5\n")).is_err());
    // a million bytes of nothing useful
    assert!(parse(&"a = 1\n".repeat(200_000)).is_err());
}

#[test]
fn a_pseudo_random_corpus_never_panics() {
    // a deterministic xorshift: mutations of a valid document, at most 3 bytes changed, and spliced
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let base: Vec<char> = SCRAPE_DEF.chars().collect();
    let alphabet: Vec<char> = "{}[]=\"'\\.,#\n \u{0}é日0aZ_-$*".chars().collect();
    for _ in 0..3000 {
        let mut doc = base.clone();
        for _ in 0..=(next() % 3) {
            let at = (next() as usize) % doc.len();
            match next() % 3 {
                0 => doc[at] = alphabet[(next() as usize) % alphabet.len()],
                1 => doc.insert(at, alphabet[(next() as usize) % alphabet.len()]),
                _ => {
                    doc.remove(at);
                }
            }
        }
        let text: String = doc.into_iter().collect();
        let _ = Definition::from_toml(&text);
    }
}
