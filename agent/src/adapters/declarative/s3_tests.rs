//! The decisions of the S2 QA that S3 carries out (VEZHA-208): F-12 (a label allow-list must not accept a
//! credential or a header), F-17 (the shipped examples are disabled and name no third-party address), and
//! the rules of the S3 modules that no single module owns.

use super::definition::Definition;
use super::naming::is_secret_or_header_name;
use super::testkit::*;

fn openmetrics_with_labels(labels: &str) -> String {
    format!(
        "schema = 1\nid = \"x\"\nname = \"x\"\n[source]\nkind = \"openmetrics\"\n[metrics.m]\nexpr = \"m\"\nlabels = {labels}\n"
    )
}

fn json_with_labels(labels: &str, expr: &str) -> String {
    format!(
        "schema = 1\nid = \"x\"\nname = \"x\"\n[source]\nkind = \"http_json\"\n[metrics.m]\nexpr = \"{expr}\"\nlabels = {labels}\n"
    )
}

#[test]
fn names_that_carry_a_credential_or_a_header_are_recognised() {
    for refused in [
        "authorization",
        "Authorization",
        "AUTHORIZATION",
        "proxy_authorization",
        "proxy-authorization",
        "www_authenticate",
        "cookie",
        "Cookie",
        "set_cookie",
        "Set-Cookie",
        "x-api-key",
        "X_API_KEY",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "token",
        "bearer",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "db_password",
        "credential",
        "credentials",
        "private_key",
        "session_id",
        "sessionid",
        "jwt",
        "signature",
        "x_csrf_token",
        "x_auth_token",
        "header",
        "headers",
        "header_x_forwarded_for",
        "http_header_user_agent",
        "request_header_host",
        "req_header_x",
        "response_header_server",
        "hdr_x",
        "hdr",
        "a.b.authorization",
    ] {
        assert!(
            is_secret_or_header_name(refused),
            "{refused} must be refused"
        );
    }
    for fine in [
        "code",
        "proxy",
        "server",
        "datname",
        "db",
        "entrypoint",
        "service",
        "state",
        "method",
        "status",
        "host",
        "path",
        "le",
        "quantile",
        "pool",
        "mode",
        "type",
        "name",
        "topic",
        "queue",
        "vhost",
        "shard",
        "node",
        "iface",
        "device",
        "mountpoint",
        "version",
        "user_agent",
        "agent",
        "headroom",
        "tokyo",
    ] {
        assert!(!is_secret_or_header_name(fine), "{fine} must be allowed");
    }
}

#[test]
fn a_definition_cannot_ask_for_a_credential_or_a_header_as_a_label() {
    for labels in [
        "[\"authorization\"]",
        "[\"Authorization\"]",
        "[\"cookie\"]",
        "[\"set_cookie\"]",
        "[\"access_token\"]",
        "[\"x_api_key\"]",
        "[\"password\"]",
        "[\"header_authorization\"]",
        "[\"headers\"]",
        "[\"code\", \"authorization\"]",
    ] {
        let err = Definition::from_toml(&openmetrics_with_labels(labels))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("a label may not carry a credential or a header"),
            "{labels}: {err}"
        );
    }
    // a name the Prometheus rule refuses anyway stays refused (a header spelled with a hyphen)
    assert!(Definition::from_toml(&openmetrics_with_labels("[\"x-api-key\"]")).is_err());
    // the ordinary ones are fine
    assert!(Definition::from_toml(&openmetrics_with_labels(
        "[\"code\", \"method\", \"proxy\"]"
    ))
    .is_ok());
    // http_json: the name of the label, and every word of the path that gives it
    for (labels, expr) in [
        ("{ authorization = \"$.who\" }", "$.n"),
        ("{ who = \"$.request.headers.Authorization\" }", "$.n"),
        ("{ who = \"$['x-api-key']\" }", "$.n"),
        ("{ who = \"$.session.token\" }", "$.n"),
        ("{ who = \"$.cfg.password\" }", "$.n"),
        ("{ who = \"$.cookie\" }", "$.n"),
        ("{ header_x = \"@key\" }", "$.items.*"),
        ("{ who = \"$.headers.*\" }", "$.items.*"),
    ] {
        let err = Definition::from_toml(&json_with_labels(labels, expr))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("a label may not carry a credential or a header"),
            "{labels}: {err}"
        );
    }
    assert!(Definition::from_toml(&json_with_labels("{ node = \"@key\" }", "$.nodes.*")).is_ok());
    assert!(Definition::from_toml(&json_with_labels("{ pool = \"$.pool\" }", "$.n")).is_ok());
    assert!(
        Definition::from_toml(&json_with_labels("{ code = \"$.status.code\" }", "$.n")).is_ok()
    );
}

/// A target that echoes the headers it was sent into the labels of its metrics (the S2 QA's F-12): the
/// operator's bearer token must not reach a point.
#[test]
fn a_target_that_echoes_the_request_headers_into_labels_cannot_get_them_out() {
    let canary = "S3-CANARY-TOKEN-7f3a9c";
    let dir = tempfile::tempdir().unwrap();
    let token_file = dir.path().join("t.token");
    write_secret(&token_file, format!("{canary}\n").as_bytes());
    let stub = Stub::start(|head| {
        // the target reflects what it got: the whole Authorization header, a cookie, the user agent
        let header = |name: &str| {
            head.lines()
                .find(|l| l.to_ascii_lowercase().starts_with(&format!("{name}:")))
                .map(|l| {
                    l.split_once(':')
                        .map(|x| x.1.trim().to_string())
                        .unwrap_or_default()
                })
                .unwrap_or_default()
        };
        let body = format!(
            "# TYPE m gauge\nm{{code=\"200\",authorization=\"{}\",cookie=\"{}\",ua=\"{}\"}} 1\n",
            header("authorization"),
            header("cookie"),
            header("user-agent")
        );
        http(200, "text/plain", &body)
    });
    let definition = "schema = 1\nid = \"x\"\nname = \"x\"\n[source]\nkind = \"openmetrics\"\n[metrics.m]\nexpr = \"m\"\nlabels = [\"code\"]\n";
    let binding = format!(
        "target = \"{}\"\nauth = {{ kind = \"bearer\", token_file = \"{}\" }}\n",
        stub.url("/"),
        // slashes: a TOML basic string reads a Windows `\U...` as an escape (VEZHA-26 QA)
        token_file.to_string_lossy().replace('\\', "/")
    );
    let c = collector(definition, &binding);
    let rows = run_once(&c);
    // the target really saw the token (the test is not vacuous) ...
    assert!(
        stub.last_request()
            .to_ascii_lowercase()
            .contains(&canary.to_ascii_lowercase()),
        "{}",
        stub.last_request()
    );
    // ... and no point carries it, in a key, a label name or a label value
    let shown = format!("{rows:?}");
    assert!(!shown.contains(canary), "{shown}");
    assert!(
        !shown.contains("authorization") && !shown.contains("cookie") && !shown.contains("ua="),
        "{shown}"
    );
    assert_eq!(
        value_of(&rows, "app.x.m", "code=200"),
        Some(1.0),
        "{rows:?}"
    );
    // a definition that asked for the label is refused before it can run
    let asks = definition.replace(
        "labels = [\"code\"]",
        "labels = [\"code\", \"authorization\"]",
    );
    assert!(Definition::from_toml(&asks).is_err());
}

// ── the `[discovery]` table of a definition ──────────────────────────────────────────────────────

fn with_discovery(table: &str) -> String {
    format!(
        "schema = 1\nid = \"x\"\nname = \"x\"\n[source]\nkind = \"openmetrics\"\n[metrics.m]\nexpr = \"m\"\n[discovery]\n{table}\n"
    )
}

#[test]
fn the_discovery_hints_of_a_definition_are_validated() {
    let ok =
        |t: &str| Definition::from_toml(&with_discovery(t)).unwrap_or_else(|e| panic!("{t}: {e}"));
    let d = ok("ports = [6379]\nexporter_ports = [9121]\nprocesses = [\"redis-server\"]\nimages = [\"redis\"]");
    let hints = d.discovery.unwrap();
    assert_eq!(
        (hints.ports, hints.exporter_ports),
        (vec![6379], vec![9121])
    );
    ok("processes = [\"a.b_c-d9\"]");
    ok("images = [\"my-image.v2\"]");
    ok("ports = [1, 65535]");
    ok(&format!(
        "ports = [{}]",
        (1..=16)
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    ));
    let long = "a".repeat(32);
    ok(&format!("processes = [\"{long}\"]"));
    ok(&format!("images = [\"{}\"]", "a".repeat(64)));
    let err = |t: &str| {
        Definition::from_toml(&with_discovery(t))
            .unwrap_err()
            .to_string()
    };
    for (table, class) in [
        ("", "names no port, process or image"),
        ("ports = []", "names no port, process or image"),
        ("ports = [0]", "ports are 1 to 16 distinct"),
        ("ports = [80, 80]", "ports are 1 to 16 distinct"),
        ("exporter_ports = [0]", "ports are 1 to 16 distinct"),
        ("exporter_ports = [9, 9]", "ports are 1 to 16 distinct"),
        ("ports = [65536]", "wrong type"),
        ("ports = [-1]", "wrong type"),
        ("ports = [\"80\"]", "wrong type"),
        ("processes = [\"Redis\"]", "lower-case names"),
        ("processes = [\"\"]", "lower-case names"),
        ("processes = [\"a b\"]", "lower-case names"),
        ("processes = [\"a/b\"]", "lower-case names"),
        ("processes = [\"-a\"]", "lower-case names"),
        ("images = [\"Redis\"]", "lower-case names"),
        ("images = [\"a/b\"]", "lower-case names"),
        ("images = [\"\"]", "lower-case names"),
        (
            "target = \"http://127.0.0.1\"\nports = [1]",
            "an unknown key `target`",
        ),
        (
            "credentials = \"x\"\nports = [1]",
            "an unknown key `credentials`",
        ),
    ] {
        assert!(err(table).contains(class), "{table}: {}", err(table));
    }
    let seventeen = (1..=17)
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    assert!(err(&format!("ports = [{seventeen}]")).contains("1 to 16"));
    assert!(err(&format!("exporter_ports = [{seventeen}]")).contains("1 to 16"));
    let names: String = (0..17)
        .map(|i| format!("\"p{i}\""))
        .collect::<Vec<_>>()
        .join(", ");
    assert!(err(&format!("processes = [{names}]")).contains("up to 16"));
    assert!(err(&format!("images = [{names}]")).contains("up to 16"));
    assert!(err(&format!("processes = [\"{}\"]", "a".repeat(33))).contains("lower-case names"));
    assert!(err(&format!("images = [\"{}\"]", "a".repeat(65))).contains("lower-case names"));
    // exporter ports belong to a definition that reads an exporter
    let probe = "schema = 1\nid = \"x\"\nname = \"x\"\n[source]\nkind = \"probe\"\ncheck = \"tcp\"\n[metrics.m]\nexpr = \"up\"\n[discovery]\nexporter_ports = [9]\n";
    assert!(Definition::from_toml(probe)
        .unwrap_err()
        .to_string()
        .contains("exporter_ports belong"));
    let json = probe
        .replace("kind = \"probe\"\ncheck = \"tcp\"", "kind = \"http_json\"")
        .replace("expr = \"up\"", "expr = \"$.n\"");
    assert!(Definition::from_toml(&json).is_ok());
}

// ── F-17: the shipped examples ───────────────────────────────────────────────────────────────────

const BINDINGS: &str = include_str!("../../../collectors/examples/bindings.example.toml");

#[test]
fn every_table_of_the_shipped_example_bindings_is_disabled() {
    let root: toml::Table = BINDINGS.parse().unwrap();
    let tables = root["collectors"].as_table().unwrap();
    assert!(!tables.is_empty());
    for (id, table) in tables {
        assert_eq!(
            table["enabled"].as_bool(),
            Some(false),
            "[collectors.{id}] ships enabled"
        );
    }
    assert_eq!(root["discovery"]["enabled"].as_bool(), Some(false));
    for line in BINDINGS
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
    {
        assert!(!line.contains("enabled = true"), "{line}");
    }
}

#[test]
fn the_shipped_examples_name_no_address_but_this_machines_own() {
    for line in BINDINGS
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
    {
        for banned in [
            "example.com",
            "example.org",
            "example.net",
            "www.",
            ".com",
            ".org",
            ".net",
            ".io",
        ] {
            assert!(!line.contains(banned), "a third-party name in {line}");
        }
        let mut rest = line;
        while let Some(at) = rest.find("://") {
            let after = &rest[at + 3..];
            assert!(
                after.starts_with("127.0.0.1") || after.starts_with("localhost"),
                "an address that is not this machine's: {line}"
            );
            rest = after;
        }
        // a bare host:port is loopback too
        for part in line.split('"').filter(|p| {
            p.contains(':')
                && !p.contains("://")
                && p.chars().next().is_some_and(|c| c.is_ascii_digit())
        }) {
            assert!(part.starts_with("127.0.0.1:"), "{line}");
        }
    }
    // the whole examples directory: only these files, none with a definition (the catalog holds them)
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("collectors/examples");
    let names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(names, vec!["bindings.example.toml"]);
}

#[test]
fn the_examples_tables_build_and_the_discovery_table_parses() {
    let root: toml::Table = BINDINGS.parse().unwrap();
    let d: super::discovery::DiscoveryConfig = root["discovery"].clone().try_into().unwrap();
    assert!(!d.enabled);
    d.validate().unwrap();
}
