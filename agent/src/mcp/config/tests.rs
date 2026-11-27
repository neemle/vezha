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

#[cfg(unix)]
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

#[cfg(unix)]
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
#[cfg(unix)]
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

/// The run path refuses a bad table at load, before anything starts; a good one loads.
#[test]
fn the_load_refuses_a_bad_table_and_accepts_a_good_one() {
    let head = "server_id = \"srv-1\"\nendpoint = \"https://e.test\"\n";
    let bad = load_text(&format!(
        "{head}[mcp_fs]\nenabled = true\nroots = [\"relative/dir\"]\n"
    ));
    let err = bad.expect_err("a relative root must refuse the load");
    assert!(
        err.contains("mcp_fs.roots[0]") && err.contains("absolute"),
        "{err}"
    );
    assert!(
        !err.contains("relative/dir"),
        "no path in the message: {err}"
    );

    let bad_limit = load_text(&format!("{head}[mcp_fs]\nmax_read_bytes = 0\n"));
    assert!(bad_limit.unwrap_err().contains("max_read_bytes"));

    let good = load_text(&format!(
        "{head}[mcp_fs]\nenabled = true\nroots = [{}]\n",
        toml::Value::String(abs("srv/fixture"))
    ))
    .expect("a valid table loads");
    assert_eq!(good.mcp_fs.roots, vec![abs("srv/fixture")]);
    assert_eq!(good.mcp_fs.is_active(), cfg!(unix));

    // no table: loads, disabled (the config of every agent in the field)
    let legacy = load_text(head).expect("a config without the table loads");
    assert!(!legacy.mcp_fs.is_active());
    #[cfg(unix)]
    {
        let root = load_text(&format!(
            "{head}[mcp_fs]\nenabled = true\nroots = [\"/\"]\n"
        ));
        assert!(root.unwrap_err().contains("filesystem root"));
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

// ── QA (run8, VEZHA-25 A1): hostile configuration ───────────────────────────────────────────────

/// Roots a Windows or shell habit produces, on a Unix agent: none is absolute here, none is
/// accepted, and none activates the feature (a verbatim path, a UNC share, a drive path, `~`, an
/// environment variable, a URL, a leading blank).
#[cfg(unix)]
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

/// Type errors in the file are refused by the parser, never clamped or coerced: a negative or a
/// 4 GiB limit, a string for a bool, a string for the list, a table given twice. Limits that parse
/// but are out of range are refused by the load.
#[test]
fn qa_wrong_types_and_out_of_range_limits_never_reach_a_running_agent() {
    let head = "server_id = \"srv-1\"\nendpoint = \"https://e.test\"\n";
    for body in [
        "[mcp_fs]\nmax_read_bytes = -1\n",
        "[mcp_fs]\nmax_read_bytes = 4294967296\n",
        "[mcp_fs]\nmax_read_bytes = 9223372036854775807\n",
        "[mcp_fs]\nmax_read_bytes = 18446744073709551615\n",
        "[mcp_fs]\nmax_read_bytes = \"1\"\n",
        "[mcp_fs]\nmax_read_bytes = 1.5\n",
        "[mcp_fs]\nmax_list_entries = -1\n",
        "[mcp_fs]\nmax_list_entries = 4294967296\n",
        "[mcp_fs]\nenabled = \"true\"\n",
        "[mcp_fs]\nenabled = 1\n",
        "[mcp_fs]\nroots = \"/srv/x\"\n",
        "[mcp_fs]\nroots = [1]\n",
        "[mcp_fs]\nroots = [[\"/srv/x\"]]\n",
        "[mcp_fs]\nenabled = true\n[mcp_fs]\nenabled = false\n",
        "mcp_fs = true\n",
        "mcp_fs = \"on\"\n",
    ] {
        assert!(
            load_text(&format!("{head}{body}")).is_err(),
            "{body:?} must not load"
        );
    }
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
        let err = load_text(&format!("{head}{body}")).expect_err(body);
        assert!(err.contains(key), "{body:?}: {err}");
    }
    // the edges load
    assert!(load_text(&format!(
        "{head}[mcp_fs]\nmax_read_bytes = 262144\nmax_list_entries = 1000\n"
    ))
    .is_ok());
    assert!(load_text(&format!(
        "{head}[mcp_fs]\nmax_read_bytes = 1\nmax_list_entries = 1\n"
    ))
    .is_ok());
}

/// Keys are case-sensitive and a misspelt one is ignored: the feature then stays OFF (fail closed),
/// whatever else the table says (an operator typo cannot switch the feature on).
#[cfg(unix)]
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
