//! The `[mcp_fs]` configuration (VEZHA-25 A1): default deny, validation of the roots and the limits.
//! No test here touches a real path: roots are strings that are only parsed.

use super::*;
use crate::config::AgentConfig;

/// An absolute path that is valid on the platform the tests run on.
fn abs(rest: &str) -> String {
    if cfg!(windows) {
        format!("C:\\{}", rest.replace('/', "\\"))
    } else {
        format!("/{rest}")
    }
}

fn parse(extra: &str) -> AgentConfig {
    let text = format!("server_id = \"srv-1\"\nendpoint = \"https://e.test\"\n{extra}");
    toml::from_str(&text).expect("a parseable agent.toml")
}

fn with_roots(enabled: bool, roots: Vec<String>) -> McpFsConfig {
    McpFsConfig {
        enabled,
        roots,
        ..McpFsConfig::default()
    }
}

fn load_text(text: &str) -> Result<AgentConfig, String> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.toml");
    std::fs::write(&path, text).unwrap();
    AgentConfig::load(path.to_str().unwrap()).map_err(|e| e.to_string())
}

#[derive(Clone)]
struct LogBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `AgentConfig::load` of `text` with the log of the load captured (the log capture pattern of the
/// other agent tests: a thread-local subscriber, the load is synchronous).
fn load_logged(text: &str) -> (Result<AgentConfig, String>, String) {
    // The one global subscriber of the test process first (see `install_global_capture`). Without a
    // global, a call site that is first reached by a test with no subscriber of its own is cached as
    // "disabled" for the threads that capture below, and the ERROR of the load goes missing in
    // about one run in three (measured: 8 of 25). A global of this file's own would run the risk of
    // being installed before the renewal test's capture and leave that test with an empty log.
    crate::grpc::renewal::tests::install_global_capture();
    let buf = LogBuf(Default::default());
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let loaded = load_text(text);
    let log = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    (loaded, log)
}

/// The lines of `log` written at `level` (`ERROR`, `WARN`).
fn level_lines<'a>(log: &'a str, level: &str) -> Vec<&'a str> {
    let tag = format!(" {level} ");
    log.lines().filter(|l| l.contains(&tag)).collect()
}

/// An absent table, an empty table and `enabled = false` are all "off", and none advertises the
/// capability. Planted failure: `#[serde(default = "default_true")]` on `enabled`: red.
#[test]
fn an_absent_table_and_the_default_mean_disabled() {
    let absent = parse("");
    assert_eq!(absent.mcp_fs, McpFsConfig::default());
    assert!(!absent.mcp_fs.enabled && absent.mcp_fs.roots.is_empty());
    assert!(!absent.mcp_fs.is_active());
    assert!(absent.mcp_fs.validate().is_ok());
    assert!(crate::mcp::capabilities(&absent.mcp_fs).is_empty());
    let empty = parse("[mcp_fs]\n");
    assert_eq!(empty.mcp_fs, McpFsConfig::default());
    assert_eq!(absent.mcp_fs.max_read_bytes, 262_144);
    assert_eq!(absent.mcp_fs.max_list_entries, 1000);
}

/// Both halves are needed: `enabled` without a root is off, a root without `enabled` is off.
#[test]
fn the_feature_needs_enabled_and_a_root() {
    let a_root = vec![abs("srv/fixture")];
    assert!(!with_roots(false, a_root.clone()).is_active());
    assert!(!with_roots(false, Vec::new()).is_active());
    assert!(!with_roots(true, Vec::new()).is_active());
    // an `enabled = true` with no root is a valid file that is simply off
    assert!(with_roots(true, Vec::new()).validate().is_ok());
    assert!(crate::mcp::capabilities(&with_roots(true, Vec::new())).is_empty());
    assert!(crate::mcp::capabilities(&with_roots(false, a_root)).is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn an_enabled_table_with_a_valid_root_is_active() {
    let cfg = parse("[mcp_fs]\nenabled = true\nroots = [\"/srv/fixture\", \"/etc/fixture\"]\nmax_read_bytes = 1000\nmax_list_entries = 50\n");
    assert!(cfg.mcp_fs.validate().is_ok());
    assert!(cfg.mcp_fs.is_active());
    assert_eq!(cfg.mcp_fs.max_read_bytes, 1000);
    assert_eq!(cfg.mcp_fs.max_list_entries, 50);
    assert_eq!(
        crate::mcp::capabilities(&cfg.mcp_fs),
        vec!["mcp_fs_v1".to_string()]
    );
}

/// A table written by a newer agent with a key this one does not know still loads (the unknown
/// key is ignored, the known ones apply): the file is forward compatible.
#[test]
fn an_unknown_key_in_the_table_is_ignored() {
    let cfg = parse("[mcp_fs]\nenabled = false\nfuture_key = 7\n");
    assert!(!cfg.mcp_fs.enabled);
}

/// Every refused root, with the reason class. Planted failure: remove the filesystem-root check
/// (`normal_components == 0`): the `/` row is red.
#[test]
fn a_bad_root_is_refused_with_a_message_that_names_the_index_and_no_path() {
    let long = format!("/{}", "a".repeat(MAX_PATH_BYTES + 1));
    let cases: Vec<(String, &str)> = vec![
        (String::new(), "empty"),
        ("   ".to_string(), "empty"),
        ("var/log".to_string(), "absolute"),
        ("./var/log".to_string(), "absolute"),
        ("../etc".to_string(), "absolute"),
        ("log".to_string(), "absolute"),
        ("C:".to_string(), "absolute"),
        // a drive root: a root on Windows, a relative path (refused as such) on Unix
        (
            "C:\\".to_string(),
            if cfg!(windows) { "root" } else { "absolute" },
        ),
        (
            "c:/".to_string(),
            if cfg!(windows) { "root" } else { "absolute" },
        ),
        ("/var/log\0x".to_string(), "NUL"),
        (long, "longer"),
    ];
    for (root, class) in cases {
        let cfg = with_roots(true, vec![abs("srv/ok"), root.clone()]);
        let err = cfg
            .validate()
            .expect_err(&format!("{root:?} must be refused"));
        assert!(err.starts_with("mcp_fs.roots[1] "), "{err}");
        assert!(err.contains(class), "{root:?}: {err}");
        assert!(!cfg.is_active(), "{root:?}");
        // the message never echoes the path
        assert!(
            root.trim().is_empty() || !err.contains(root.trim()),
            "{err}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn the_unix_roots_that_name_everything_or_are_not_normalised_are_refused() {
    for (root, class) in [
        ("/", "filesystem root"),
        ("//", "filesystem root"),
        ("/.", "filesystem root"),
        ("/..", "'..' component"),
        ("/var/../etc", "'..' component"),
        ("/var/./log", "not normalised"),
        ("/var//log", "not normalised"),
        ("/var/log/", "not normalised"),
    ] {
        let cfg = with_roots(true, vec![root.to_string()]);
        let err = cfg.validate().expect_err(root);
        assert!(err.contains(class), "{root}: {err}");
        assert!(!cfg.is_active(), "{root}");
        assert!(crate::mcp::capabilities(&cfg).is_empty(), "{root}");
    }
}

/// `is_active` re-checks the configuration: a value built in code (or edited after the load) with
/// the root `/` never opens the feature. Planted failure: drop `self.validate().is_ok()` from
/// `is_active`: red (and the capability test with it).
#[cfg(target_os = "linux")]
#[test]
fn a_root_of_slash_never_activates_the_feature_even_when_built_in_code() {
    let cfg = with_roots(true, vec!["/".to_string()]);
    assert!(!cfg.is_active());
    assert!(crate::mcp::capabilities(&cfg).is_empty());
    let mixed = with_roots(true, vec!["/srv/fixture".to_string(), "/".to_string()]);
    assert!(
        !mixed.is_active(),
        "one bad root disables the whole feature"
    );
}

#[test]
fn the_limits_are_checked_at_their_edges() {
    let ok = |read: u32, list: u32| {
        McpFsConfig {
            max_read_bytes: read,
            max_list_entries: list,
            ..McpFsConfig::default()
        }
        .validate()
    };
    assert!(ok(1, 1).is_ok());
    assert!(ok(MAX_READ_BYTES_CAP, MAX_LIST_ENTRIES_CAP).is_ok());
    assert!(ok(0, 10).unwrap_err().contains("max_read_bytes"));
    assert!(ok(MAX_READ_BYTES_CAP + 1, 10)
        .unwrap_err()
        .contains("max_read_bytes"));
    assert!(ok(10, 0).unwrap_err().contains("max_list_entries"));
    assert!(ok(10, MAX_LIST_ENTRIES_CAP + 1)
        .unwrap_err()
        .contains("max_list_entries"));
}

#[test]
fn too_many_roots_are_refused() {
    let roots: Vec<String> = (0..=MAX_ROOTS).map(|i| abs(&format!("srv/r{i}"))).collect();
    assert!(with_roots(true, roots.clone())
        .validate()
        .unwrap_err()
        .contains("at most"));
    assert!(with_roots(true, roots[..MAX_ROOTS].to_vec())
        .validate()
        .is_ok());
}

/// FAIL-SAFE (N5): a bad `[mcp_fs]` never stops the agent. The load succeeds, the feature is OFF,
/// ONE ERROR names the key (and the index) and never the root, and the rest of the file is read as
/// before. A good table loads silently. Planted failure: `AgentConfig::load` that returns the
/// `validate()` error again (the agent would not start): every row below is red.
#[test]
fn a_bad_table_never_stops_the_agent_the_feature_is_forced_off_with_one_error() {
    let head = "server_id = \"srv-1\"\nendpoint = \"https://e.test\"\n";
    let long_root = format!("/{}", "a".repeat(MAX_PATH_BYTES + 1));
    // (table, the key the ERROR must name, a sentinel that must NOT appear in the log)
    let long_table = format!("[mcp_fs]\nenabled = true\nroots = [\"{long_root}\"]\n");
    let cases: Vec<(&str, &str, &str)> = vec![
        (
            "[mcp_fs]\nenabled = true\nroots = [\"relative/sentinel-dir\"]\n",
            "mcp_fs.roots[0]",
            "sentinel-dir",
        ),
        (
            "[mcp_fs]\nenabled = true\nroots = [\"/srv/sentinel-ok\", \"../sentinel-up\"]\n",
            "mcp_fs.roots[",
            "sentinel",
        ),
        (
            "[mcp_fs]\nenabled = true\nroots = [\"/srv/sentinel-dir/\"]\n",
            "mcp_fs.roots[0]",
            "sentinel-dir",
        ),
        (
            "[mcp_fs]\nenabled = true\nroots = [\"/\"]\n",
            "mcp_fs.roots[0]",
            "\"/\"",
        ),
        (long_table.as_str(), "mcp_fs.roots[0]", "aaaaaaaa"),
        (
            "[mcp_fs]\nenabled = true\nmax_read_bytes = 0\n",
            "mcp_fs.max_read_bytes",
            "!!none!!",
        ),
        (
            "[mcp_fs]\nenabled = true\nmax_list_entries = 1001\n",
            "mcp_fs.max_list_entries",
            "!!none!!",
        ),
        (
            "[mcp_fs]\nenabled = \"sentinel-true\"\n",
            "mcp_fs.enabled",
            "sentinel-true",
        ),
        (
            "[mcp_fs]\nroots = \"/srv/sentinel-string\"\n",
            "mcp_fs.roots",
            "sentinel-string",
        ),
        (
            "[mcp_fs]\nenabled = true\nroots = [1]\n",
            "mcp_fs.roots",
            "[1]",
        ),
        (
            "[mcp_fs]\nmax_read_bytes = \"sentinel-1\"\n",
            "mcp_fs.max_read_bytes",
            "sentinel-1",
        ),
        (
            "[mcp_fs]\nmax_read_bytes = -1\n",
            "mcp_fs.max_read_bytes",
            "= -1",
        ),
        (
            "[mcp_fs]\nmax_list_entries = 4294967296\n",
            "mcp_fs.max_list_entries",
            "4294967296",
        ),
        (
            "mcp_fs = \"sentinel-on\"\n",
            "mcp_fs is not a table",
            "sentinel-on",
        ),
        ("mcp_fs = true\n", "mcp_fs is not a table", "true"),
    ];
    for (table, key, sentinel) in cases {
        let (cfg, log) = load_logged(&format!("{head}{table}"));
        let cfg = cfg.unwrap_or_else(|e| panic!("{table:?} stopped the agent: {e}"));
        // forced OFF: nothing of the table survives, every command is "disabled"
        assert_eq!(cfg.mcp_fs, McpFsConfig::default(), "{table:?}");
        assert!(!cfg.mcp_fs.is_active(), "{table:?}");
        assert!(
            crate::mcp::capabilities(&cfg.mcp_fs).is_empty(),
            "{table:?}"
        );
        // the rest of the file is intact
        assert_eq!(cfg.server_id, "srv-1");
        assert_eq!(cfg.endpoint, "https://e.test");
        // exactly one ERROR, naming the key, no root content
        assert_eq!(level_lines(&log, "ERROR").len(), 1, "{table:?}: {log}");
        assert!(log.contains(key), "{table:?}: {log}");
        assert!(
            !log.contains(sentinel),
            "{table:?} leaked its content: {log}"
        );
        // and it was never a WARN-only report of an error
        assert!(log.contains("OFF"), "{table:?}: {log}");
    }

    // a good table loads and logs nothing about mcp_fs
    let (good, log) = load_logged(&format!(
        "{head}[mcp_fs]\nenabled = true\nroots = [{}]\n",
        toml::Value::String(abs("srv/fixture"))
    ));
    let good = good.expect("a valid table loads");
    assert_eq!(good.mcp_fs.roots, vec![abs("srv/fixture")]);
    assert_eq!(good.mcp_fs.is_active(), cfg!(target_os = "linux"));
    // (on a platform other than Linux the load says once that the platform offers no file access)
    assert_eq!(log.contains("mcp_fs"), !cfg!(target_os = "linux"), "{log}");
    assert!(level_lines(&log, "ERROR").is_empty(), "{log}");

    // no table: loads, disabled, silent (the config of every agent in the field)
    let (legacy, log) = load_logged(head);
    assert!(!legacy
        .expect("a config without the table loads")
        .mcp_fs
        .is_active());
    assert!(log.is_empty(), "{log}");
}

/// `enabled = true` without a root is not an error (a valid file that is simply off) but the
/// operator is told, once, at WARN. A misspelt key is ignored (the feature stays off, a typo cannot
/// switch it on) and named once at WARN; a table with a valid root and a stray key keeps its root.
/// Planted failure: remove the two warnings from `assess_on`: red.
#[test]
fn an_enabled_table_without_a_root_and_a_misspelt_key_are_warned_about_once() {
    let head = "server_id = \"srv-1\"\nendpoint = \"https://e.test\"\n";
    let (cfg, log) = load_logged(&format!("{head}[mcp_fs]\nenabled = true\n"));
    let cfg = cfg.unwrap();
    assert!(cfg.mcp_fs.enabled && !cfg.mcp_fs.is_active());
    assert_eq!(level_lines(&log, "WARN").len(), 1, "{log}");
    assert!(level_lines(&log, "ERROR").is_empty(), "{log}");
    assert!(log.contains("mcp_fs.roots is empty"), "{log}");

    let (cfg, log) = load_logged(&format!("{head}[mcp_fs]\nenabled = true\nroots = []\n"));
    assert!(!cfg.unwrap().mcp_fs.is_active());
    assert_eq!(level_lines(&log, "WARN").len(), 1, "{log}");

    // a misspelt key names itself, once; the feature has no root, so it is off and warns about that too
    let root = toml::Value::String(abs("srv/sentinel-x"));
    for (body, key) in [
        (format!("enable = true\nroots = [{root}]\n"), "enable"),
        (format!("Enabled = true\nroots = [{root}]\n"), "Enabled"),
        (format!("enabled = true\nroot = [{root}]\n"), "root"),
        (format!("enabled = true\nRoots = [{root}]\n"), "Roots"),
    ] {
        let (cfg, log) = load_logged(&format!("{head}[mcp_fs]\n{body}"));
        let cfg = cfg.expect("a misspelt key does not stop the agent");
        assert!(!cfg.mcp_fs.is_active(), "{body:?}");
        assert!(level_lines(&log, "ERROR").is_empty(), "{body:?}: {log}");
        assert!(
            log.contains(&format!("unknown key \"{key}\"")),
            "{body:?}: {log}"
        );
        assert_eq!(
            log.matches("unknown key").count(),
            1,
            "{body:?}: once: {log}"
        );
        assert!(!log.contains("sentinel-x"), "{log}");
    }

    // an unknown key next to a complete valid table: warned, the table applies
    let (cfg, log) = load_logged(&format!(
        "{head}[mcp_fs]\nenabled = true\nroots = [{}]\nfuture_key = 7\n",
        toml::Value::String(abs("srv/fixture"))
    ));
    let cfg = cfg.unwrap();
    assert_eq!(cfg.mcp_fs.roots, vec![abs("srv/fixture")]);
    assert_eq!(cfg.mcp_fs.is_active(), cfg!(target_os = "linux"));
    // (plus the one platform warning on Windows)
    assert_eq!(
        level_lines(&log, "WARN").len(),
        1 + usize::from(!cfg!(target_os = "linux")),
        "{log}"
    );
    assert!(log.contains("unknown key \"future_key\""), "{log}");
    assert!(level_lines(&log, "ERROR").is_empty(), "{log}");

    // a hostile key name is escaped and cut, never raw
    let (_, log) = load_logged(&format!(
        "{head}[mcp_fs]\n\"evil\\u001b[31m{}\" = 1\n",
        "k".repeat(200)
    ));
    assert!(!log.contains('\u{1b}'), "{log:?}");
    assert!(!log.contains(&"k".repeat(41)), "{log}");
}

/// The Windows branch of the report, from the pure function (the platform is a parameter): an
/// enabled table with a valid root is KEPT (the commands answer `unsupported_platform`) and warned
/// about once; a bad one is the same ERROR and the same forced-off default on any platform.
#[test]
fn the_windows_report_warns_and_a_bad_table_is_the_same_error_everywhere() {
    let value: toml::Value = toml::from_str(&format!(
        "enabled = true\nroots = [{}]\n",
        toml::Value::String(abs("srv/fixture"))
    ))
    .unwrap();
    let win = assess_on(Some(&value), "windows");
    assert!(win.errors.is_empty(), "{win:?}");
    assert_eq!(win.warnings.len(), 1, "{win:?}");
    assert!(win.warnings[0].contains("unsupported_platform"), "{win:?}");
    assert_eq!(win.config.gate_on("windows"), Gate::UnsupportedPlatform);
    let other = assess_on(Some(&value), "linux");
    assert!(
        other.errors.is_empty() && other.warnings.is_empty(),
        "{other:?}"
    );
    assert_eq!(other.config.gate_on("linux"), Gate::Active);

    let bad: toml::Value = toml::from_str("enabled = true\nroots = [\"relative\"]\n").unwrap();
    for os in ["windows", "linux", "macos"] {
        let out = assess_on(Some(&bad), os);
        assert_eq!(out.errors.len(), 1, "{out:?}");
        assert_eq!(out.config, McpFsConfig::default());
        assert_eq!(out.config.gate_on(os), Gate::Disabled);
    }
    // no table at all
    let none = assess_on(None, "windows");
    assert!(none.errors.is_empty() && none.warnings.is_empty());
    assert_eq!(none.config, McpFsConfig::default());
}

/// The other loaders of the file (`load_default`, `load_active`, the redacted one: plain
/// `toml::from_str`) do not fail on a bad table either: the field falls back to the disabled
/// default there too, so no code path of the agent can be stopped by this optional feature.
#[test]
fn every_other_reader_of_the_file_also_survives_a_bad_table() {
    for body in [
        "[mcp_fs]\nmax_read_bytes = \"x\"\n",
        "[mcp_fs]\nenabled = 1\n",
        "[mcp_fs]\nroots = \"/srv/x\"\n",
        "mcp_fs = 3\n",
    ] {
        let cfg = parse(body);
        assert_eq!(cfg.mcp_fs, McpFsConfig::default(), "{body:?}");
    }
}

/// A legacy file stays without the table when it is saved again; a configured table round-trips.
#[test]
fn the_default_table_is_not_written_and_a_configured_one_round_trips() {
    let text = toml::to_string(&parse("")).unwrap();
    assert!(!text.contains("mcp_fs"), "{text}");
    let mut cfg = parse("");
    cfg.mcp_fs = with_roots(true, vec![abs("srv/fixture")]);
    cfg.mcp_fs.max_list_entries = 7;
    let again: AgentConfig = toml::from_str(&toml::to_string(&cfg).unwrap()).unwrap();
    assert_eq!(again.mcp_fs, cfg.mcp_fs);
}

// ── QA (slice A1 review): hostile configuration ───────────────────────────────────────────────

/// Roots a Windows or shell habit produces, on a Unix agent: none is absolute here, none is
/// accepted, and none activates the feature (a verbatim path, a UNC share, a drive path, `~`, an
/// environment variable, a URL, a leading blank).
#[cfg(target_os = "linux")]
#[test]
fn qa_foreign_and_shell_spellings_of_a_root_are_refused_on_unix() {
    for root in [
        "C:\\data",
        "C:/data",
        "\\\\?\\C:\\data",
        "\\\\server\\share",
        "\\\\server\\share\\x",
        "~",
        "~/x",
        "$HOME/x",
        "${HOME}",
        " /srv/x",
        "\t/srv/x",
        "file:///srv/x",
        "srv/x",
        ".",
        "..",
    ] {
        let cfg = with_roots(true, vec![root.to_string()]);
        let err = cfg.validate().expect_err(root);
        assert!(
            err.contains("absolute") || err.contains("empty"),
            "{root:?}: {err}"
        );
        assert!(!cfg.is_active(), "{root:?}");
    }
    for (root, class) in [
        ("/srv/x/.", "not normalised"),
        ("/srv/x/..", "'..' component"),
        ("/..", "'..' component"),
        ("///", "filesystem root"),
        ("/srv/x\0", "NUL"),
        ("/\0", "NUL"),
    ] {
        let cfg = with_roots(true, vec![root.to_string()]);
        let err = cfg.validate().expect_err(root);
        assert!(err.contains(class), "{root:?}: {err}");
        assert!(!cfg.is_active(), "{root:?}");
    }
    // the longest accepted root is exactly MAX_PATH_BYTES
    let edge = format!("/{}", "a".repeat(MAX_PATH_BYTES - 1));
    assert!(with_roots(true, vec![edge]).validate().is_ok());
    let over = format!("/{}", "a".repeat(MAX_PATH_BYTES));
    assert!(with_roots(true, vec![over]).validate().is_err());
}

/// Type errors in the table are never clamped or coerced: a negative or a 4 GiB limit, a string for
/// a bool, a string for the list. They no longer stop the agent (N5, fail-safe): the load succeeds,
/// the feature is OFF and one ERROR names the key. Limits that parse but are out of range are the
/// same. (A table given twice is a syntax error of the whole FILE, not of this table: the file
/// does not parse at all and nothing can be started from it.)
#[test]
fn qa_wrong_types_and_out_of_range_limits_switch_the_feature_off_and_never_stop_the_agent() {
    let head = "server_id = \"srv-1\"\nendpoint = \"https://e.test\"\n";
    for body in [
        "[mcp_fs]\nmax_read_bytes = -1\n",
        "[mcp_fs]\nmax_read_bytes = 4294967296\n",
        "[mcp_fs]\nmax_read_bytes = 9223372036854775807\n",
        "[mcp_fs]\nmax_read_bytes = \"1\"\n",
        "[mcp_fs]\nmax_read_bytes = 1.5\n",
        "[mcp_fs]\nmax_list_entries = -1\n",
        "[mcp_fs]\nmax_list_entries = 4294967296\n",
        "[mcp_fs]\nenabled = \"true\"\n",
        "[mcp_fs]\nenabled = 1\n",
        "[mcp_fs]\nroots = \"/srv/x\"\n",
        "[mcp_fs]\nroots = [1]\n",
        "[mcp_fs]\nroots = [[\"/srv/x\"]]\n",
        "mcp_fs = true\n",
        "mcp_fs = \"on\"\n",
    ] {
        let (loaded, log) = load_logged(&format!("{head}{body}"));
        let cfg = loaded.unwrap_or_else(|e| panic!("{body:?} stopped the agent: {e}"));
        assert_eq!(cfg.mcp_fs, McpFsConfig::default(), "{body:?}");
        assert!(!cfg.mcp_fs.is_active(), "{body:?}");
        assert_eq!(level_lines(&log, "ERROR").len(), 1, "{body:?}: {log}");
    }
    assert!(
        load_text(&format!(
            "{head}[mcp_fs]\nenabled = true\n[mcp_fs]\nenabled = false\n"
        ))
        .is_err(),
        "a duplicated table is a syntax error of the file"
    );
    assert!(
        load_text(&format!(
            "{head}[mcp_fs]\nmax_read_bytes = 18446744073709551615\n"
        ))
        .is_err(),
        "an integer beyond i64 is a syntax error of the file"
    );
    for (body, key) in [
        ("[mcp_fs]\nmax_read_bytes = 0\n", "max_read_bytes"),
        ("[mcp_fs]\nmax_read_bytes = 262145\n", "max_read_bytes"),
        ("[mcp_fs]\nmax_read_bytes = 4294967295\n", "max_read_bytes"),
        ("[mcp_fs]\nmax_list_entries = 0\n", "max_list_entries"),
        ("[mcp_fs]\nmax_list_entries = 1001\n", "max_list_entries"),
        (
            "[mcp_fs]\nmax_list_entries = 4294967295\n",
            "max_list_entries",
        ),
    ] {
        let (loaded, log) = load_logged(&format!("{head}{body}"));
        let cfg = loaded.unwrap_or_else(|e| panic!("{body:?} stopped the agent: {e}"));
        assert_eq!(cfg.mcp_fs, McpFsConfig::default(), "{body:?}");
        assert_eq!(level_lines(&log, "ERROR").len(), 1, "{body:?}: {log}");
        assert!(log.contains(&format!("mcp_fs.{key}")), "{body:?}: {log}");
    }
    // the edges load, with the limits as written and no ERROR
    for (read, list) in [(262_144, 1000), (1, 1)] {
        let (loaded, log) = load_logged(&format!(
            "{head}[mcp_fs]\nmax_read_bytes = {read}\nmax_list_entries = {list}\n"
        ));
        let cfg = loaded.expect("the edge loads");
        assert_eq!(
            (cfg.mcp_fs.max_read_bytes, cfg.mcp_fs.max_list_entries),
            (read, list)
        );
        assert!(level_lines(&log, "ERROR").is_empty(), "{log}");
    }
}

/// Keys are case-sensitive and a misspelt one is ignored: the feature then stays OFF (fail closed),
/// whatever else the table says (an operator typo cannot switch the feature on). The warning that
/// names the key is pinned by `an_enabled_table_without_a_root_and_a_misspelt_key_are_warned_about_once`.
#[cfg(target_os = "linux")]
#[test]
fn qa_a_misspelt_key_leaves_the_feature_off() {
    for body in [
        "[mcp_fs]\nenable = true\nroots = [\"/srv/x\"]\n",
        "[mcp_fs]\nEnabled = true\nroots = [\"/srv/x\"]\n",
        "[mcp_fs]\nenabled = true\nroot = [\"/srv/x\"]\n",
        "[mcp_fs]\nenabled = true\nRoots = [\"/srv/x\"]\n",
        "[MCP_FS]\nenabled = true\nroots = [\"/srv/x\"]\n",
        "[mcp-fs]\nenabled = true\nroots = [\"/srv/x\"]\n",
    ] {
        let cfg = parse(body);
        assert!(!cfg.mcp_fs.is_active(), "{body:?}");
        assert!(crate::mcp::capabilities(&cfg.mcp_fs).is_empty(), "{body:?}");
    }
    // the same table spelt right is active: the cases above fail for the spelling only
    let ok = parse("[mcp_fs]\nenabled = true\nroots = [\"/srv/x\"]\n");
    assert!(ok.mcp_fs.is_active());
    let inline = parse("mcp_fs = { enabled = true, roots = [\"/srv/x\"] }\n");
    assert!(inline.mcp_fs.is_active());
}
