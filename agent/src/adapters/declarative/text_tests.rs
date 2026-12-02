//! The text extraction language of `http_text` and `tcp_text` (VEZHA-208 S4a): the expression grammar,
//! the number and CSV readers, the engine over sample answers (golden), the bounds, and a fuzz of the
//! readers with thousands of hostile inputs. Sample answers are written by hand from the public pages the
//! catalog definitions cite (nginx `stub_status`, Apache `?auto`, HAProxy `;csv`, Redis `INFO`, memcached
//! `stats`, PHP-FPM status).

// The limits of the engine are written here as the NUMBERS the documentation gives (20 000 lines, 16 KiB a line,
// 512 columns, 10 000 matches), not as the constants of `sources/text.rs`: a test that reads the constant it checks
// cannot see the constant change (the first plant of S4a, a line cap of twenty million, survived for that reason).

use std::time::{Duration, Instant};

use super::definition::Definition;
use super::emit::Emitter;
use super::sources::text::*;
use super::sources::SourceError;
use super::testkit::*;

// ── sample answers ───────────────────────────────────────────────────────────────────────────────

/// nginx: the example of the ngx_http_stub_status_module page.
pub(super) const NGINX: &str = "Active connections: 291 \nserver accepts handled requests\n 16630948 16630948 31070465 \nReading: 6 Writing: 179 Waiting: 106 \n";

/// Apache: `?auto` of a server with the event MPM and ExtendedStatus.
pub(super) const APACHE: &str = "localhost\nServerVersion: Apache/2.4.54 (Unix)\nServerMPM: event\nServer Built: Jul  1 2022 00:00:00\nCurrentTime: Friday, 01-Jul-2022 12:00:00 UTC\nRestartTime: Friday, 01-Jul-2022 08:00:00 UTC\nParentServerConfigGeneration: 1\nParentServerMPMGeneration: 0\nServerUptimeSeconds: 14400\nServerUptime: 4 hours\nLoad1: 0.10\nLoad5: 0.08\nLoad15: 0.05\nTotal Accesses: 1234\nTotal kBytes: 5678\nTotal Duration: 9000\nCPUUser: 1.5\nCPUSystem: .75\nCPUChildrenUser: 0\nCPUChildrenSystem: 0\nCPULoad: .0156\nUptime: 14400\nReqPerSec: .0857\nBytesPerSec: 403.8\nBytesPerReq: 4711\nDurationPerReq: 7.2\nBusyWorkers: 3\nIdleWorkers: 47\nScoreboard: _____W____\nConnsTotal: 5\nConnsAsyncWriting: 0\nConnsAsyncKeepAlive: 2\nConnsAsyncClosing: 1\n";

/// PHP-FPM: the text status page.
pub(super) const PHP_FPM: &str = "pool:                 www\nprocess manager:      dynamic\nstart time:           01/Jul/2022:08:00:00 +0000\nstart since:          14400\naccepted conn:        5000\nlisten queue:         2\nmax listen queue:     5\nlisten queue len:     128\nidle processes:       4\nactive processes:     1\ntotal processes:      5\nmax active processes: 5\nmax children reached: 1\nslow requests:        3\n";

/// Redis: INFO of a REPLICA, as `INFO` then `QUIT` answers it (a bulk-string header, the sections, `+OK`).
pub(super) const REDIS: &str = "$900\r\n# Server\r\nredis_version:7.2.4\r\nuptime_in_seconds:86400\r\n\r\n# Clients\r\nconnected_clients:8\r\nblocked_clients:1\r\n\r\n# Memory\r\nused_memory:1048576\r\nused_memory_human:1.00M\r\nused_memory_rss:2097152\r\nmaxmemory:0\r\nmem_fragmentation_ratio:2.00\r\n\r\n# Persistence\r\nrdb_changes_since_last_save:42\r\nrdb_last_bgsave_status:ok\r\n\r\n# Stats\r\ntotal_connections_received:500\r\ntotal_commands_processed:123456\r\ninstantaneous_ops_per_sec:77\r\ntotal_net_input_bytes:1000000\r\ntotal_net_output_bytes:2000000\r\nrejected_connections:2\r\nexpired_keys:10\r\nevicted_keys:3\r\nkeyspace_hits:900\r\nkeyspace_misses:100\r\n\r\n# Replication\r\nrole:slave\r\nmaster_link_status:up\r\nconnected_slaves:0\r\n\r\n# Keyspace\r\ndb0:keys=12,expires=3,avg_ttl=500\r\ndb3:keys=4,expires=0,avg_ttl=0\r\n\r\n+OK\r\n";

/// memcached: `stats`.
pub(super) const MEMCACHED: &str = "STAT pid 1\r\nSTAT uptime 5000\r\nSTAT time 1700000000\r\nSTAT version 1.6.21\r\nSTAT curr_connections 12\r\nSTAT total_connections 340\r\nSTAT cmd_get 1000\r\nSTAT cmd_set 500\r\nSTAT get_hits 800\r\nSTAT get_misses 200\r\nSTAT evictions 3\r\nSTAT bytes_read 123456\r\nSTAT bytes_written 654321\r\nSTAT limit_maxbytes 67108864\r\nSTAT threads 4\r\nSTAT bytes 2000000\r\nSTAT curr_items 450\r\nSTAT total_items 900\r\nEND\r\n";

/// HAProxy: the columns of the management guide up to `hrsp_other`, one frontend, one backend, two servers.
pub(super) fn haproxy_csv() -> String {
    haproxy_csv_with(1000, 90000, 7, 4)
}

/// The same table with the cumulative counters of the frontend (`stot`, `bout`, `hrsp_5xx`) and of the
/// backend (`hrsp_5xx`) as given: a later run of the same server.
pub(super) fn haproxy_csv_with(fe_stot: u64, fe_bout: u64, fe_5xx: u64, be_5xx: u64) -> String {
    let (fe_stot, fe_bout, fe_5xx, be_5xx) = (
        fe_stot.to_string(),
        fe_bout.to_string(),
        fe_5xx.to_string(),
        be_5xx.to_string(),
    );
    const COLUMNS: [&str; 45] = [
        "pxname",
        "svname",
        "qcur",
        "qmax",
        "scur",
        "smax",
        "slim",
        "stot",
        "bin",
        "bout",
        "dreq",
        "dresp",
        "ereq",
        "econ",
        "eresp",
        "wretr",
        "wredis",
        "status",
        "weight",
        "act",
        "bck",
        "chkfail",
        "chkdown",
        "lastchg",
        "downtime",
        "qlimit",
        "pid",
        "iid",
        "sid",
        "throttle",
        "lbtot",
        "tracked",
        "type",
        "rate",
        "rate_lim",
        "rate_max",
        "check_status",
        "check_code",
        "check_duration",
        "hrsp_1xx",
        "hrsp_2xx",
        "hrsp_3xx",
        "hrsp_4xx",
        "hrsp_5xx",
        "hrsp_other",
    ];
    // (the values that matter; every other column is empty, as HAProxy prints a column that does not apply)
    let row = |set: &[(&str, &str)]| -> String {
        COLUMNS
            .iter()
            .map(|c| set.iter().find(|(k, _)| k == c).map_or("", |(_, v)| *v))
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut out = format!("# {}\n", COLUMNS.join(","));
    for r in [
        row(&[
            ("pxname", "web"),
            ("svname", "FRONTEND"),
            ("scur", "12"),
            ("stot", &fe_stot),
            ("bin", "5000"),
            ("bout", &fe_bout),
            ("dreq", "4"),
            ("status", "OPEN"),
            ("type", "0"),
            ("hrsp_5xx", &fe_5xx),
        ]),
        row(&[
            ("pxname", "app"),
            ("svname", "s1"),
            ("qcur", "0"),
            ("scur", "5"),
            ("stot", "600"),
            ("status", "UP"),
            ("type", "2"),
        ]),
        row(&[
            ("pxname", "app"),
            ("svname", "s2"),
            ("qcur", "3"),
            ("scur", "0"),
            ("stot", "0"),
            ("status", "DOWN"),
            ("type", "2"),
        ]),
        row(&[
            ("pxname", "app"),
            ("svname", "BACKEND"),
            ("qcur", "3"),
            ("scur", "5"),
            ("stot", "600"),
            ("econ", "2"),
            ("eresp", "1"),
            ("status", "UP"),
            ("type", "1"),
            ("hrsp_5xx", &be_5xx),
        ]),
    ] {
        out.push_str(&r);
        out.push('\n');
    }
    out
}

// ── helpers ──────────────────────────────────────────────────────────────────────────────────────

/// A text definition from its `[source]` lines and metric tables.
fn definition(source: &str, metrics: &str) -> String {
    format!(
        "schema = 1\nid = \"txt\"\nname = \"Text\"\nseries_budget = 100\n[source]\n{source}\n{metrics}"
    )
}

fn engine(def: &str) -> TextEngine {
    let plan = try_plan("inst", def, "target = \"http://127.0.0.1:1/x\"")
        .unwrap_or_else(|e| panic!("plan: {e}\n{def}"));
    let format = TextFormat::of(&plan.definition.source)
        .expect("a text source")
        .expect("a format");
    TextEngine::new(&plan, format).expect("engine")
}

fn render(mut rows: Vec<(String, String, f64)>) -> String {
    rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    rows.iter()
        .map(|(k, l, v)| format!("{k} {{{l}}} {v:.4}\n"))
        .collect()
}

/// One mapping of `body`: the result, the rendered points, and the emitter's `(dropped, invalid)`.
fn map_at(
    e: &TextEngine,
    body: &[u8],
    at: Instant,
    budget: usize,
) -> (Result<(), SourceError>, String, (usize, usize)) {
    let mut em = Emitter::new("txt", "inst", budget);
    let result = e.map(body, &mut em, at);
    let counts = (em.dropped, em.invalid);
    (
        result,
        render(em.into_points().iter().map(row).collect()),
        counts,
    )
}

fn map(e: &TextEngine, body: &str) -> (Result<(), SourceError>, String, (usize, usize)) {
    map_at(e, body.as_bytes(), Instant::now(), 100)
}

fn catalog_text(id: &str) -> &'static str {
    super::catalog::BUILTIN
        .iter()
        .find(|(i, _)| *i == id)
        .map(|(_, t)| *t)
        .unwrap_or_else(|| panic!("no catalog definition {id}"))
}

// ── the grammar ──────────────────────────────────────────────────────────────────────────────────

#[test]
fn the_expression_grammar_table() {
    for (expr, want) in [
        (
            "kv uptime",
            Some(Expr::Kv {
                key: "uptime".into(),
                is: None,
            }),
        ),
        (
            "kv Active connections",
            Some(Expr::Kv {
                key: "Active connections".into(),
                is: None,
            }),
        ),
        (
            "kv role is master",
            Some(Expr::Kv {
                key: "role".into(),
                is: Some("master".into()),
            }),
        ),
        (
            "kv  spaced   key ",
            Some(Expr::Kv {
                key: "spaced   key".into(),
                is: None,
            }),
        ),
        // `is` only counts as the verb's when a word follows: a key may END in "is"
        (
            "kv this is",
            Some(Expr::Kv {
                key: "this is".into(),
                is: None,
            }),
        ),
        ("col 3 2", Some(Expr::Col { row: 3, col: 2 })),
        ("col 1000 64", Some(Expr::Col { row: 1000, col: 64 })),
        (
            "csv scur",
            Some(Expr::Csv {
                column: "scur".into(),
                filters: vec![],
                is: None,
            }),
        ),
        (
            "csv status where type=2 pxname=app is UP",
            Some(Expr::Csv {
                column: "status".into(),
                filters: vec![("type".into(), "2".into()), ("pxname".into(), "app".into())],
                is: Some("UP".into()),
            }),
        ),
        (
            "re (?m)^a(?P<value>\\d+)",
            Some(Expr::Re {
                pattern: "(?m)^a(?P<value>\\d+)".into(),
            }),
        ),
        ("", None),
        ("kv", None),
        ("kv ", None),
        ("nope x", None),
        ("exec ls", None),
        ("shell ls", None),
        ("col 0 1", None),
        ("col 1 0", None),
        ("col 1001 1", None),
        ("col 1 65", None),
        ("col 1", None),
        ("col 1 2 3", None),
        ("col a b", None),
        ("csv", None),
        ("csv bad/name", None),
        ("csv a where", None),
        ("csv a where x", None),
        ("csv a where x=", None),
        ("csv a where x=1 y=2 z=3 w=4 v=5", None),
        ("csv a is", None),
        ("csv a is B extra", None),
        ("csv a extra", None),
        ("re ", None),
    ] {
        assert_eq!(parse_expr(expr).ok(), want, "{expr:?}");
    }
    // a key or a word of unbounded length is refused
    assert!(parse_expr(&format!("kv {}", "k".repeat(129))).is_err());
    assert_eq!(
        parse_expr(&format!("kv k is {}", "w".repeat(33))),
        Ok(Expr::Kv {
            key: format!("k is {}", "w".repeat(33)),
            is: None
        }),
        "a word over 32 characters is part of the key"
    );
    assert_eq!(
        parse_expr(&format!("kv k is {}", "w".repeat(32))),
        Ok(Expr::Kv {
            key: "k".into(),
            is: Some("w".repeat(32))
        }),
        "a word of 32 is the word"
    );
    assert!(parse_expr(&format!("csv {}", "c".repeat(65))).is_err());
    assert!(
        parse_expr("kv a\u{7}b").is_err(),
        "a control character in a key"
    );
}

#[test]
fn the_format_table() {
    let ok = |s, p, d| TextFormat::new(s, p, d).is_ok();
    assert!(ok(None, None, None));
    for s in [":", "=", " ", "\t"] {
        assert!(ok(Some(s), None, None), "{s:?}");
    }
    for s in ["::", "", "-", ";", "ab"] {
        assert!(!ok(Some(s), None, None), "{s:?}");
    }
    for d in [",", ";", "\t", "|"] {
        assert!(ok(None, None, Some(d)), "{d:?}");
    }
    for d in [",,", "", ":", " "] {
        assert!(!ok(None, None, Some(d)), "{d:?}");
    }
    assert!(ok(None, Some("STAT "), None));
    assert!(!ok(None, Some(""), None));
    let long_prefix = "p".repeat(33);
    assert!(!ok(None, Some(&long_prefix), None));
    assert!(!ok(None, Some("tab\there"), None));
    assert!(!ok(None, Some("caf\u{e9}"), None));
    let f = TextFormat::new(Some(" "), Some("STAT "), Some(";")).unwrap();
    assert_eq!(
        (f.separator, f.line_prefix.as_deref(), f.delimiter),
        (' ', Some("STAT "), ';')
    );
}

#[test]
fn a_number_is_decimal_and_finite_or_it_is_nothing() {
    let too_long = "9".repeat(41);
    for (s, want) in [
        ("0", Some(0.0)),
        ("291", Some(291.0)),
        ("-5", Some(-5.0)),
        ("+7", Some(7.0)),
        (".0156", Some(0.0156)),
        ("5.", Some(5.0)),
        ("1.5e3", Some(1500.0)),
        ("2E-2", Some(0.02)),
        ("12,", Some(12.0)),
        ("12;", Some(12.0)),
        ("NaN", None),
        ("nan", None),
        ("inf", None),
        ("-inf", None),
        ("Infinity", None),
        ("1e999", None),
        ("-1e999", None),
        ("0x10", None),
        ("1_000", None),
        ("1.00M", None),
        ("", None),
        (".", None),
        ("-", None),
        ("e5", None),
        ("1e", None),
        ("١٢٣", None),
        ("1 2", None),
        (too_long.as_str(), None),
    ] {
        assert_eq!(number(s), want, "{s:?}");
    }
    assert_eq!(number(&"9".repeat(40)).map(|v| v > 1e39), Some(true));
}

#[test]
fn csv_cells_are_split_with_quotes_and_bounds() {
    let cells = |line: &str, d: char| -> Vec<String> {
        split_csv(line, d)
            .into_iter()
            .map(|c| c.into_owned())
            .collect()
    };
    assert_eq!(cells("a,b,c", ','), ["a", "b", "c"]);
    assert_eq!(cells("a,,c", ','), ["a", "", "c"]);
    assert_eq!(cells(",", ','), ["", ""]);
    assert_eq!(cells("", ','), [""]);
    assert_eq!(cells("a;b", ';'), ["a", "b"]);
    assert_eq!(cells("a\tb", '\t'), ["a", "b"]);
    assert_eq!(cells(r#""a,b",c"#, ','), ["a,b", "c"]);
    assert_eq!(cells(r#""say ""hi""",c"#, ','), [r#"say "hi""#, "c"]);
    assert_eq!(cells(r#""",x"#, ','), ["", "x"]);
    // an unterminated quote runs to the end of the line; junk after a closing quote is dropped
    assert_eq!(cells(r#"a,"b,c"#, ','), ["a", "b,c"]);
    assert_eq!(cells(r#""a"junk,b"#, ','), ["a", "b"]);
    assert_eq!(
        cells("caf\u{e9},\u{65e5}\u{672c}", ','),
        ["caf\u{e9}", "\u{65e5}\u{672c}"]
    );
    // at most 512 cells a row
    let wide = vec!["x"; 2000].join(",");
    assert_eq!(split_csv(&wide, ',').len(), 512);
    // a multi-byte delimiter's width is respected
    assert_eq!(cells("a\u{a6}b", '\u{a6}'), ["a", "b"]);
}

// ── the definition rules of a text source ────────────────────────────────────────────────────────

#[test]
fn a_text_definition_is_checked_for_its_verbs_labels_and_format() {
    let ok = |source: &str, metrics: &str| {
        Definition::from_toml(&definition(source, metrics)).map(|_| ())
    };
    let h = "kind = \"http_text\"";
    assert!(ok(h, "[metrics.a]\nexpr = \"kv x\"").is_ok());
    assert!(ok(h, "[metrics.a]\nexpr = 're (?P<value>\\d+)'").is_ok());
    assert!(ok(
        h,
        "[metrics.a]\nexpr = 're (?P<k>\\w+)=(?P<value>\\d+)'\nlabels = [\"k\"]"
    )
    .is_ok());
    assert!(ok(
        h,
        "[metrics.a]\nexpr = \"csv c\"\nlabels = [\"pxname\", \"svname\"]"
    )
    .is_ok());
    assert!(ok(h, "[metrics.a]\nexpr = \"kv role is master\"").is_ok());
    for (what, metrics) in [
        ("an unknown verb", "[metrics.a]\nexpr = \"grep x\""),
        ("a bare number", "[metrics.a]\nexpr = \"42\""),
        (
            "labels on kv",
            "[metrics.a]\nexpr = \"kv x\"\nlabels = [\"l\"]",
        ),
        (
            "labels on col",
            "[metrics.a]\nexpr = \"col 1 1\"\nlabels = [\"l\"]",
        ),
        (
            "a re without a value group",
            "[metrics.a]\nexpr = 're (?P<k>\\d+)'",
        ),
        (
            "a label that is no group",
            "[metrics.a]\nexpr = 're (?P<value>\\d+)'\nlabels = [\"zz\"]",
        ),
        (
            "a backreference",
            "[metrics.a]\nexpr = 're (a)\\1(?P<value>\\d)'",
        ),
        (
            "a look-around",
            "[metrics.a]\nexpr = 're (?=a)(?P<value>\\d)'",
        ),
        (
            "is on a rate",
            "[metrics.a]\nkind = \"rate\"\nexpr = \"kv x is up\"",
        ),
        (
            "is on a counter",
            "[metrics.a]\nkind = \"counter\"\nexpr = \"csv c is up\"",
        ),
        (
            "the label instance",
            "[metrics.a]\nexpr = \"csv c\"\nlabels = [\"instance\"]",
        ),
        (
            "a label that names a header",
            "[metrics.a]\nexpr = \"csv c\"\nlabels = [\"authorization\"]",
        ),
        (
            "a label that is no identifier",
            "[metrics.a]\nexpr = \"csv c\"\nlabels = [\"a b\"]",
        ),
        (
            "a map of labels",
            "[metrics.a]\nexpr = \"csv c\"\nlabels = { a = \"b\" }",
        ),
    ] {
        assert!(ok(h, metrics).is_err(), "{what}");
    }
    // a key with the separator in it cannot be found: refused, unless the separator is a blank
    assert!(ok(h, "[metrics.a]\nexpr = \"kv a:b\"").is_err());
    assert!(ok(
        "kind = \"http_text\"\nseparator = \"=\"",
        "[metrics.a]\nexpr = \"kv a:b\""
    )
    .is_ok());
    assert!(ok(
        "kind = \"http_text\"\nseparator = \" \"",
        "[metrics.a]\nexpr = \"kv a b\""
    )
    .is_ok());
    // the format keys
    for source in [
        "kind = \"http_text\"\nseparator = \"::\"",
        "kind = \"http_text\"\ndelimiter = \"x\"",
        "kind = \"http_text\"\nline_prefix = \"\"",
        "kind = \"http_text\"\nunknown = 1",
        "kind = \"http_text\"\ndefault_path = \"no-slash\"",
        "kind = \"http_text\"\ndefault_path = \"/a b\"",
    ] {
        assert!(
            ok(source, "[metrics.a]\nexpr = \"kv x\"").is_err(),
            "{source}"
        );
    }
    // more than 64 patterns
    let many: String = (0..65)
        .map(|i| format!("[metrics.m{i}]\nexpr = 're x{i}(?P<value>\\d)'\n"))
        .collect();
    assert!(ok(h, &many).is_err());
}

// ── golden: the shipped catalog definitions over their sample answers ────────────────────────────

#[test]
fn golden_http_text_nginx() {
    let e = engine(catalog_text("nginx_status"));
    let t0 = Instant::now();
    let (result, first, counts) = map_at(&e, NGINX.as_bytes(), t0, 100);
    assert_eq!(result, Ok(()));
    assert_eq!(counts, (0, 0));
    assert_eq!(
        first,
        "app.txt.connections_active {instance=inst} 291.0000\n\
         app.txt.connections_reading {instance=inst} 6.0000\n\
         app.txt.connections_waiting {instance=inst} 106.0000\n\
         app.txt.connections_writing {instance=inst} 179.0000\n",
        "the first run has no rate"
    );
    let later = NGINX
        .replace("16630948 16630948 31070465", "16631048 16631028 31070765")
        .replace("Active connections: 291", "Active connections: 300");
    let (_, second, _) = map_at(&e, later.as_bytes(), t0 + Duration::from_secs(10), 100);
    assert_eq!(
        second,
        "app.txt.accepted_per_s {instance=inst} 10.0000\n\
         app.txt.connections_active {instance=inst} 300.0000\n\
         app.txt.connections_reading {instance=inst} 6.0000\n\
         app.txt.connections_waiting {instance=inst} 106.0000\n\
         app.txt.connections_writing {instance=inst} 179.0000\n\
         app.txt.handled_per_s {instance=inst} 8.0000\n\
         app.txt.requests_per_s {instance=inst} 30.0000\n"
    );
}

#[test]
fn golden_http_text_apache_and_php_fpm() {
    let e = engine(catalog_text("apache_status"));
    let (result, got, counts) = map_at(&e, APACHE.as_bytes(), Instant::now(), 100);
    assert_eq!((result, counts), (Ok(()), (0, 0)));
    assert_eq!(
        got,
        "app.txt.connections_closing {instance=inst} 1.0000\n\
         app.txt.connections_keepalive {instance=inst} 2.0000\n\
         app.txt.connections_total {instance=inst} 5.0000\n\
         app.txt.connections_writing {instance=inst} 0.0000\n\
         app.txt.cpu_load {instance=inst} 0.0156\n\
         app.txt.uptime_seconds {instance=inst} 14400.0000\n\
         app.txt.workers_busy {instance=inst} 3.0000\n\
         app.txt.workers_idle {instance=inst} 47.0000\n"
    );
    let e = engine(catalog_text("php_fpm_status"));
    let (result, got, _) = map_at(&e, PHP_FPM.as_bytes(), Instant::now(), 100);
    assert_eq!(result, Ok(()));
    assert_eq!(
        got,
        "app.txt.listen_queue {instance=inst} 2.0000\n\
         app.txt.listen_queue_len {instance=inst} 128.0000\n\
         app.txt.listen_queue_max {instance=inst} 5.0000\n\
         app.txt.processes_active {instance=inst} 1.0000\n\
         app.txt.processes_active_max {instance=inst} 5.0000\n\
         app.txt.processes_idle {instance=inst} 4.0000\n\
         app.txt.processes_total {instance=inst} 5.0000\n\
         app.txt.uptime_seconds {instance=inst} 14400.0000\n"
    );
}

#[test]
fn golden_http_text_haproxy_csv() {
    let e = engine(catalog_text("haproxy_stats"));
    let t0 = Instant::now();
    let csv = haproxy_csv();
    let (result, first, counts) = map_at(&e, csv.as_bytes(), t0, 400);
    assert_eq!((result, counts), (Ok(()), (0, 0)));
    assert_eq!(
        first,
        "app.txt.backend_queue {instance=inst,pxname=app} 3.0000\n\
         app.txt.backend_sessions {instance=inst,pxname=app} 5.0000\n\
         app.txt.backend_up {instance=inst,pxname=app} 1.0000\n\
         app.txt.frontend_sessions {instance=inst,pxname=web} 12.0000\n\
         app.txt.server_queue {instance=inst,pxname=app,svname=s1} 0.0000\n\
         app.txt.server_queue {instance=inst,pxname=app,svname=s2} 3.0000\n\
         app.txt.server_sessions {instance=inst,pxname=app,svname=s1} 5.0000\n\
         app.txt.server_sessions {instance=inst,pxname=app,svname=s2} 0.0000\n\
         app.txt.server_up {instance=inst,pxname=app,svname=s1} 1.0000\n\
         app.txt.server_up {instance=inst,pxname=app,svname=s2} 0.0000\n"
    );
    // the rates, ten seconds later: stot 1000 -> 1100 on the frontend (10/s), 5xx 7 -> 27 (2/s), bytes
    // out 90000 -> 90500 (50/s); the backend's 5xx 4 -> 14 (1/s), connection errors 2 -> 2 (0/s)
    let later = haproxy_csv_with(1100, 90500, 27, 14);
    assert_ne!(later, csv, "the sample moved");
    let (_, second, _) = map_at(&e, later.as_bytes(), t0 + Duration::from_secs(10), 400);
    for line in [
        "app.txt.frontend_sessions_per_s {instance=inst,pxname=web} 10.0000",
        "app.txt.frontend_bytes_out_per_s {instance=inst,pxname=web} 50.0000",
        "app.txt.frontend_http_5xx_per_s {instance=inst,pxname=web} 2.0000",
        "app.txt.backend_http_5xx_per_s {instance=inst,pxname=app} 1.0000",
        "app.txt.backend_connection_errors_per_s {instance=inst,pxname=app} 0.0000",
    ] {
        assert!(second.contains(line), "{line}\n{second}");
    }
}

#[test]
fn golden_tcp_text_redis_and_memcached() {
    let e = engine(catalog_text("redis_info"));
    let t0 = Instant::now();
    let (result, first, counts) = map_at(&e, REDIS.as_bytes(), t0, 100);
    assert_eq!((result, counts), (Ok(()), (0, 0)));
    assert_eq!(
        first,
        "app.txt.changes_since_last_save {instance=inst} 42.0000\n\
         app.txt.clients_blocked {instance=inst} 1.0000\n\
         app.txt.clients_connected {instance=inst} 8.0000\n\
         app.txt.is_master {instance=inst} 0.0000\n\
         app.txt.keys {db=0,instance=inst} 12.0000\n\
         app.txt.keys {db=3,instance=inst} 4.0000\n\
         app.txt.last_save_ok {instance=inst} 1.0000\n\
         app.txt.memory_fragmentation_ratio {instance=inst} 2.0000\n\
         app.txt.memory_max_bytes {instance=inst} 0.0000\n\
         app.txt.memory_rss_bytes {instance=inst} 2097152.0000\n\
         app.txt.memory_used_bytes {instance=inst} 1048576.0000\n\
         app.txt.ops_per_s {instance=inst} 77.0000\n\
         app.txt.replica_link_up {instance=inst} 1.0000\n\
         app.txt.replicas_connected {instance=inst} 0.0000\n\
         app.txt.uptime_seconds {instance=inst} 86400.0000\n"
    );
    let later = REDIS
        .replace(
            "total_commands_processed:123456",
            "total_commands_processed:124456",
        )
        .replace("evicted_keys:3", "evicted_keys:13");
    let (_, second, _) = map_at(&e, later.as_bytes(), t0 + Duration::from_secs(10), 100);
    assert!(
        second.contains("app.txt.commands_per_s {instance=inst} 100.0000"),
        "{second}"
    );
    assert!(
        second.contains("app.txt.evicted_keys_per_s {instance=inst} 1.0000"),
        "{second}"
    );

    let e = engine(catalog_text("memcached_stats"));
    let (result, got, counts) = map_at(&e, MEMCACHED.as_bytes(), t0, 100);
    assert_eq!((result, counts), (Ok(()), (0, 0)));
    assert_eq!(
        got,
        "app.txt.connections_current {instance=inst} 12.0000\n\
         app.txt.items_current {instance=inst} 450.0000\n\
         app.txt.memory_max_bytes {instance=inst} 67108864.0000\n\
         app.txt.memory_used_bytes {instance=inst} 2000000.0000\n\
         app.txt.threads {instance=inst} 4.0000\n\
         app.txt.uptime_seconds {instance=inst} 5000.0000\n"
    );
}

// ── the extractors on awkward documents ──────────────────────────────────────────────────────────

fn kv_engine() -> TextEngine {
    engine(&definition(
        "kind = \"http_text\"",
        "[metrics.a]\nexpr = \"kv a\"\n[metrics.b]\nexpr = \"kv b\"\n[metrics.up_word]\nexpr = \"kv state is up\"\n",
    ))
}

#[test]
fn a_duplicate_key_is_read_once_and_the_first_wins() {
    let (r, got, _) = map(&kv_engine(), "a: 1\na: 2\nb: 3\nb: x\n");
    assert_eq!(r, Ok(()));
    assert_eq!(
        got,
        "app.txt.a {instance=inst} 1.0000\napp.txt.b {instance=inst} 3.0000\n"
    );
}

#[test]
fn crlf_and_lf_give_the_same_points_and_blank_lines_and_comments_are_ignored() {
    let lf = "# a comment: 9\n\na: 1\n\n  b:  2  \n#b: 8\n";
    let crlf = lf.replace('\n', "\r\n");
    let e = kv_engine();
    let a = map(&e, lf);
    let b = map(&e, &crlf);
    assert_eq!(a.1, b.1);
    assert_eq!(
        a.1,
        "app.txt.a {instance=inst} 1.0000\napp.txt.b {instance=inst} 2.0000\n"
    );
}

#[test]
fn a_value_that_is_not_a_finite_number_emits_nothing() {
    let e = kv_engine();
    for bad in [
        "NaN", "nan", "inf", "-Inf", "Infinity", "1e999", "0x1f", "1_0", "", "ten", "--3", "1.2.3",
    ] {
        let (r, got, counts) = map(&e, &format!("a: {bad}\nb: 7\n"));
        assert_eq!(r, Ok(()), "{bad}");
        assert_eq!(got, "app.txt.b {instance=inst} 7.0000\n", "a: {bad}");
        assert_eq!(counts, (0, 0));
    }
    // and when every value is bad there is no reading at all: a parse failure, not an empty success
    let (r, got, _) = map(&e, "a: NaN\nb: inf\n");
    assert_eq!((r, got.as_str()), (Err(SourceError("parse")), ""));
}

#[test]
fn is_reads_a_word_as_one_or_zero_in_any_case() {
    let e = kv_engine();
    for (word, want) in [
        ("up", 1.0),
        ("UP", 1.0),
        ("Up", 1.0),
        ("down", 0.0),
        ("upx", 0.0),
        ("up 1/3", 1.0),
    ] {
        let (_, got, _) = map(&e, &format!("a: 1\nstate: {word}\n"));
        assert!(
            got.contains(&format!("app.txt.up_word {{instance=inst}} {want:.4}")),
            "{word}: {got}"
        );
    }
    // a missing key is no reading, not a zero
    let (_, got, _) = map(&e, "a: 1\n");
    assert!(!got.contains("up_word"));
}

#[test]
fn a_prefix_and_a_separator_read_a_blank_separated_listing() {
    let def = definition(
        "kind = \"tcp_text\"\ncommand = \"stats\\r\\n\"\nseparator = \" \"\nline_prefix = \"STAT \"",
        "[metrics.c]\nexpr = \"kv curr_connections\"\n[metrics.v]\nexpr = \"kv version\"\n",
    );
    let e = engine_tcp(&def);
    let (r, got, _) = map(
        &e,
        "STAT curr_connections 12\r\nSTAT version 1.6.21\r\nSOMETHING else 5\r\nEND\r\n",
    );
    assert_eq!(r, Ok(()));
    assert_eq!(
        got, "app.txt.c {instance=inst} 12.0000\n",
        "a version is not a number; a line without the prefix is not read"
    );
}

fn engine_tcp(def: &str) -> TextEngine {
    let plan =
        try_plan("inst", def, "target = \"127.0.0.1:1\"").unwrap_or_else(|e| panic!("plan: {e}"));
    let format = TextFormat::of(&plan.definition.source).unwrap().unwrap();
    TextEngine::new(&plan, format).unwrap()
}

#[test]
fn columns_are_counted_over_the_non_blank_lines() {
    let e = engine(&definition(
        "kind = \"http_text\"",
        "[metrics.x]\nexpr = \"col 2 3\"\n[metrics.y]\nexpr = \"col 4 1\"\n[metrics.z]\nexpr = \"col 9 1\"\n",
    ));
    let (r, got, _) = map(&e, "head\n\n1  2   3\n\n\t\n4\n");
    assert_eq!(r, Ok(()));
    assert_eq!(
        got, "app.txt.x {instance=inst} 3.0000\n",
        "row 2 is `1 2 3` (blank lines do not count), row 4 does not exist"
    );
}

fn csv_engine() -> TextEngine {
    engine(&definition(
        "kind = \"http_text\"",
        "[metrics.sum_all]\nexpr = \"csv n\"\n[metrics.by_name]\nexpr = \"csv n\"\nlabels = [\"name\"]\n[metrics.max_a]\nexpr = \"csv n where kind=a\"\naggregate = \"max\"\n[metrics.is_ok]\nexpr = \"csv state where kind=a is ok\"\nlabels = [\"name\"]\n[metrics.nocol]\nexpr = \"csv missing\"\n[metrics.nofilter]\nexpr = \"csv n where missing=1\"\n",
    ))
}

#[test]
fn csv_reads_the_header_filters_rows_labels_by_header_and_combines_series() {
    let doc = "# name,kind,n,state\nx,a,1,ok\ny,a,5,bad\nz,b,10,ok\nx,b,100,ok\n";
    let (r, got, counts) = map(&csv_engine(), doc);
    assert_eq!(r, Ok(()));
    assert_eq!(counts, (0, 0));
    assert_eq!(
        got,
        "app.txt.by_name {instance=inst,name=x} 101.0000\n\
         app.txt.by_name {instance=inst,name=y} 5.0000\n\
         app.txt.by_name {instance=inst,name=z} 10.0000\n\
         app.txt.is_ok {instance=inst,name=x} 1.0000\n\
         app.txt.is_ok {instance=inst,name=y} 0.0000\n\
         app.txt.max_a {instance=inst} 5.0000\n\
         app.txt.sum_all {instance=inst} 116.0000\n",
        "same labels combine by the aggregate (sum by default, max here); a missing column or filter column reads nothing"
    );
}

#[test]
fn csv_survives_short_rows_quoted_cells_blank_columns_and_a_header_without_a_hash() {
    let doc = "name,kind,n,state\n\"a,b\",a,7,ok\nshort\nq,a\n,a,3,ok\nlast,a,\n";
    let (r, got, _) = map(&csv_engine(), doc);
    assert_eq!(r, Ok(()));
    assert!(
        got.contains("app.txt.by_name {instance=inst,name=a,b} 7.0000"),
        "{got}"
    );
    // the row with an empty name still has a number; the short rows and the empty number read nothing
    assert!(
        got.contains("app.txt.by_name {instance=inst,name=} 3.0000"),
        "{got}"
    );
    assert!(
        !got.contains("name=short") && !got.contains("name=q") && !got.contains("name=last"),
        "{got}"
    );
}

#[test]
fn a_semicolon_or_pipe_delimiter_is_the_formats_choice() {
    for d in [";", "|", "\\t"] {
        let e = engine(&definition(
            &format!("kind = \"http_text\"\ndelimiter = \"{d}\""),
            "[metrics.n]\nexpr = \"csv n\"\nlabels = [\"name\"]\n",
        ));
        let sep = if d == "\\t" {
            "\t".to_string()
        } else {
            d.to_string()
        };
        let doc = format!("# name{sep}n\nx{sep}4\ny{sep}5\n");
        let (r, got, _) = map(&e, &doc);
        assert_eq!(r, Ok(()), "{d}");
        assert_eq!(
            got,
            "app.txt.n {instance=inst,name=x} 4.0000\napp.txt.n {instance=inst,name=y} 5.0000\n",
            "{d}"
        );
    }
}

fn re_engine() -> TextEngine {
    engine(&definition(
        "kind = \"http_text\"",
        "[metrics.by_db]\nexpr = 're (?m)^db(?P<db>\\d+):keys=(?P<value>\\d+)'\nlabels = [\"db\"]\n[metrics.total]\nexpr = 're (?m)^db\\d+:keys=(?P<value>\\d+)'\n[metrics.bad_value]\nexpr = 're (?m)^v=(?P<value>\\S+)'\n",
    ))
}

#[test]
fn a_regular_expression_reads_named_groups_one_series_per_match() {
    let (r, got, counts) = map(
        &re_engine(),
        "db0:keys=5,x\ndb1:keys=7,y\nv=NaN\nv=3\nv=inf\n",
    );
    assert_eq!(r, Ok(()));
    assert_eq!(
        got,
        "app.txt.bad_value {instance=inst} 3.0000\n\
         app.txt.by_db {db=0,instance=inst} 5.0000\n\
         app.txt.by_db {db=1,instance=inst} 7.0000\n\
         app.txt.total {instance=inst} 12.0000\n"
    );
    assert_eq!(
        counts,
        (0, 2),
        "the two matches whose value is not a finite number are counted as invalid"
    );
}

// ── the bounds ───────────────────────────────────────────────────────────────────────────────────

#[test]
fn binary_and_empty_and_markup_answers_are_a_parse_failure_not_a_success() {
    let e = kv_engine();
    for (what, body) in [
        ("empty", &b""[..]),
        ("blank lines", b"\n\n \n"),
        ("a NUL byte", b"a: 1\nb: 2\0\n"),
        ("html", b"<html><body>404 not found</body></html>"),
        ("an error line", b"-NOAUTH Authentication required.\r\n"),
        (
            "png",
            &[
                0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0x0d,
            ],
        ),
    ] {
        let (r, got, _) = map_at(&e, body, Instant::now(), 100);
        assert_eq!(r, Err(SourceError("parse")), "{what}");
        assert_eq!(got, "", "{what}");
    }
}

#[test]
fn invalid_utf8_is_read_as_replacement_characters_not_a_failure() {
    let e = kv_engine();
    let mut body = b"a: 1\n".to_vec();
    body.extend_from_slice(&[0xff, 0xfe, b':', b' ', b'9', b'\n', 0xc3, 0x28, b'\n']);
    body.extend_from_slice(b"b: 2\n");
    let (r, got, _) = map_at(&e, &body, Instant::now(), 100);
    assert_eq!(r, Ok(()));
    assert_eq!(
        got,
        "app.txt.a {instance=inst} 1.0000\napp.txt.b {instance=inst} 2.0000\n"
    );
}

#[test]
fn a_line_over_16_kib_is_skipped_and_counted_and_the_others_are_read() {
    let e = kv_engine();
    let huge = format!("a: {}\n", "9".repeat(16 * 1024 + 10));
    let (r, got, counts) = map(&e, &format!("{huge}b: 4\n"));
    assert_eq!(r, Ok(()));
    assert_eq!(got, "app.txt.b {instance=inst} 4.0000\n");
    assert_eq!(counts, (0, 1));
    // a line at exactly the limit is read (as text: its number is too long to be one)
    let ok = format!("a: {}\nb: 4\n", "9".repeat(16 * 1024 - 3));
    let (_, _, counts) = map(&e, &ok);
    assert_eq!(counts, (0, 0));
}

#[test]
fn at_most_twenty_thousand_lines_are_read() {
    let e = kv_engine();
    let mut doc = String::new();
    for i in 0..20_000 + 500 {
        doc.push_str(&format!("k{i}: 1\n"));
    }
    doc.push_str("b: 9\n");
    let (r, got, counts) = map(&e, &doc);
    assert_eq!(
        r,
        Err(SourceError("parse")),
        "b is past the 20 000th line: nothing of the definition is read"
    );
    assert_eq!(got, "");
    assert_eq!(counts, (0, 1), "the cut is counted once");
    // the same document with b on the first line is read
    let (r, got, _) = map(&e, &format!("b: 9\n{doc}"));
    assert_eq!(r, Ok(()));
    assert_eq!(got, "app.txt.b {instance=inst} 9.0000\n");
}

#[test]
fn the_twenty_thousandth_line_is_read_and_the_next_one_is_not() {
    let e = kv_engine();
    let filler = |n: usize| -> String { (0..n).map(|i| format!("k{i}: 1\n")).collect() };
    // b is line 20 000
    let (r, got, counts) = map(&e, &format!("{}b: 9\n", filler(20_000 - 1)));
    assert_eq!(r, Ok(()));
    assert_eq!(got, "app.txt.b {instance=inst} 9.0000\n");
    assert_eq!(counts, (0, 0));
    // b is line 20 001
    let (r, got, counts) = map(&e, &format!("{}b: 9\n", filler(20_000)));
    assert_eq!((r, got.as_str()), (Err(SourceError("parse")), ""));
    assert_eq!(counts, (0, 1));
}

#[test]
fn a_csv_header_that_repeats_a_name_reads_its_first_column() {
    let e = engine(&definition(
        "kind = \"http_text\"",
        "[metrics.n]\nexpr = \"csv n\"\n",
    ));
    let (r, got, _) = map(&e, "# n,n\n1,2\n");
    assert_eq!(r, Ok(()));
    assert_eq!(got, "app.txt.n {instance=inst} 1.0000\n");
}

#[test]
fn at_most_ten_thousand_matches_of_a_pattern_are_read() {
    let e = engine(&definition(
        "kind = \"http_text\"",
        "[metrics.m]\nexpr = 're (?m)^(?P<k>[a-z]+\\d+)=(?P<value>\\d+)'\nlabels = [\"k\"]\n",
    ));
    let doc: String = (0..10_000 + 2000)
        .map(|i| format!("k{i}=1\n"))
        .collect();
    let (r, got, counts) = map_at(&e, doc.as_bytes(), Instant::now(), 50_000);
    assert_eq!(r, Ok(()));
    assert_eq!(got.lines().count(), 10_000);
    assert_eq!(counts, (0, 0));
}

#[test]
fn the_patterns_of_an_engine_go_on_emitting_over_many_runs() {
    // the circuit breaker of regex_metric.rs switches a pattern off after a few SLOW uses (a second a page);
    // ordinary pages are microseconds, so the patterns of a catalog definition are still there at the hundredth run
    let e = engine(catalog_text("nginx_status"));
    let t0 = Instant::now();
    for i in 0..100 {
        let (r, got, _) = map_at(&e, NGINX.as_bytes(), t0 + Duration::from_secs(i), 100);
        assert_eq!(r, Ok(()), "run {i}");
        assert!(
            got.contains("app.txt.connections_reading {instance=inst} 6.0000")
                && got.contains("app.txt.connections_writing {instance=inst} 179.0000")
                && got.contains("app.txt.connections_waiting {instance=inst} 106.0000"),
            "run {i}: {got}"
        );
    }
}

#[test]
fn a_csv_is_read_up_to_200_000_cells() {
    let e = engine(&definition(
        "kind = \"http_text\"",
        "[metrics.n]\nexpr = \"csv n\"\nlabels = [\"name\"]\n",
    ));
    // 10 000 rows of 32 cells = 320 000 cells: the first 6 250 rows fit, the rest is cut and counted
    let wide: Vec<String> = (0..30).map(|i| format!("c{i}")).collect();
    let mut doc = format!("# name,n,{}\n", wide.join(","));
    for i in 0..10_000 {
        doc.push_str(&format!("r{i},1,{}\n", vec!["0"; 30].join(",")));
    }
    let (r, got, counts) = map_at(&e, doc.as_bytes(), Instant::now(), 20_000);
    assert_eq!(r, Ok(()));
    assert_eq!(counts.1, 1, "the cut is counted once");
    assert_eq!(
        got.lines().count(),
        6_250,
        "200 000 cells of 32 (the header is not counted): 6 250 rows"
    );
}

#[test]
fn the_series_budget_is_the_emitters_and_the_overflow_is_counted() {
    let e = engine(&definition(
        "kind = \"http_text\"",
        "[metrics.n]\nexpr = \"csv n\"\nlabels = [\"name\"]\n",
    ));
    let mut doc = String::from("# name,n\n");
    for i in 0..50 {
        doc.push_str(&format!("r{i},1\n"));
    }
    let (r, got, counts) = map_at(&e, doc.as_bytes(), Instant::now(), 10);
    assert_eq!(r, Ok(()));
    assert_eq!(got.lines().count(), 10);
    assert_eq!(counts, (40, 0));
}

#[test]
fn label_values_from_a_stranger_are_cut_and_cleaned() {
    let e = engine(&definition(
        "kind = \"http_text\"",
        "[metrics.n]\nexpr = \"csv n\"\nlabels = [\"name\"]\n",
    ));
    let doc = format!(
        "# name,n\n\"x\u{1}y\u{7f}z\",1\n{},2\ncaf\u{e9} \u{65e5}\u{672c},3\n",
        "L".repeat(5000)
    );
    let mut em = Emitter::new("txt", "inst", 100);
    e.map(doc.as_bytes(), &mut em, Instant::now()).unwrap();
    for p in em.into_points() {
        for (k, v) in &p.labels {
            assert!(v.len() <= 256, "{k}: {} bytes", v.len());
            assert!(!v.chars().any(char::is_control), "{k}: {v:?}");
        }
    }
}

#[test]
fn a_rate_needs_two_readings_and_a_restart_of_the_target_is_not_a_negative_rate() {
    let e = engine(&definition(
        "kind = \"http_text\"",
        "[metrics.r]\nkind = \"rate\"\nexpr = \"kv total\"\n",
    ));
    let t0 = Instant::now();
    let at = |secs: u64| t0 + Duration::from_secs(secs);
    assert_eq!(map_at(&e, b"total: 100\n", at(0), 10).1, "");
    assert_eq!(
        map_at(&e, b"total: 160\n", at(10), 10).1,
        "app.txt.r {instance=inst} 6.0000\n"
    );
    assert_eq!(
        map_at(&e, b"total: 5\n", at(20), 10).1,
        "",
        "the counter went down: the target restarted"
    );
    assert_eq!(
        map_at(&e, b"total: 25\n", at(30), 10).1,
        "app.txt.r {instance=inst} 2.0000\n"
    );
    // stopping forgets the baseline
    e.clear();
    assert_eq!(map_at(&e, b"total: 45\n", at(40), 10).1, "");
}

#[test]
fn a_pattern_that_is_slow_on_a_page_is_refused_in_a_pack_and_accepted_where_the_operator_owns_it() {
    // [a-z]{1000}{2,}x is inside every size limit of pattern.rs and costs about a second a line of letters
    // (S2 QA F-11); a text source's `re` metric is held to the same cost test as file_parse's
    let slow = definition(
        "kind = \"http_text\"",
        "[metrics.a]\nexpr = 're [a-z]{1000}{2,}x(?P<value>\\d)'\n",
    );
    let def =
        Definition::from_toml(&slow).expect("the local loader accepts it (the operator owns it)");
    let verdict = super::pack::policy::check_definition("txt.toml", &def, 1);
    assert!(verdict.is_err(), "{verdict:?}");
    let cheap = Definition::from_toml(&definition(
        "kind = \"http_text\"",
        "[metrics.a]\nexpr = 're (?m)^a=(?P<value>\\d+)'\n",
    ))
    .unwrap();
    assert!(super::pack::policy::check_definition("txt.toml", &cheap, 1).is_ok());
}

// ── fuzz ─────────────────────────────────────────────────────────────────────────────────────────

/// A deterministic generator: the same inputs on every run and every machine.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len())]
    }
}

const PIECES: &[&str] = &[
    "a",
    "b",
    "total",
    "type",
    "pxname",
    "svname",
    "name",
    "value",
    "scur",
    "status",
    "db0",
    "keys=",
    "STAT ",
    "# ",
    "#",
    ":",
    "=",
    ",",
    ";",
    "|",
    " ",
    "  ",
    "\t",
    "\r\n",
    "\n",
    "\n\n",
    "\"",
    "\"\"",
    "\\",
    "NaN",
    "inf",
    "-inf",
    "1e999",
    "-1e999",
    "0",
    "1",
    "-1",
    "42",
    "3.14",
    ".5",
    "1e3",
    "0x10",
    "99999999999999999999999999999999999999999",
    "UP",
    "DOWN",
    "ok",
    "up",
    "master",
    "\u{0}",
    "\u{1}",
    "\u{7f}",
    "\u{e9}",
    "\u{65e5}\u{672c}\u{8a9e}",
    "\u{202e}",
    "\u{feff}",
    "\u{ff}",
    "<html>",
    "$12",
    "+OK",
    "-ERR",
    "END",
    "FRONTEND",
    "BACKEND",
];

fn random_text(rng: &mut Lcg, pieces: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..pieces {
        match rng.below(40) {
            0 => out.push(rng.next() as u8), // any byte: invalid UTF-8 included
            1 => out.extend(std::iter::repeat_n(b'x', rng.below(30_000))), // a huge run
            2 => out.extend(std::iter::repeat_n(b'\n', rng.below(2000))),
            _ => out.extend_from_slice(rng.pick(PIECES).as_bytes()),
        }
    }
    out
}

/// A body of a sample, mutated: truncated, a byte flipped, a span deleted, a line duplicated.
fn mutate(rng: &mut Lcg, sample: &[u8]) -> Vec<u8> {
    let mut b = sample.to_vec();
    for _ in 0..1 + rng.below(4) {
        if b.is_empty() {
            break;
        }
        match rng.below(5) {
            0 => b.truncate(rng.below(b.len())),
            1 => {
                let i = rng.below(b.len());
                b[i] = rng.next() as u8;
            }
            2 => {
                let from = rng.below(b.len());
                let to = (from + rng.below(40)).min(b.len());
                b.drain(from..to);
            }
            3 => {
                let from = rng.below(b.len());
                let to = (from + rng.below(200)).min(b.len());
                let span = b[from..to].to_vec();
                for _ in 0..rng.below(50) {
                    b.splice(from..from, span.iter().copied());
                }
                b.truncate(2_000_000);
            }
            _ => {
                let at = rng.below(b.len());
                b.splice(at..at, rng.pick(PIECES).bytes());
            }
        }
    }
    b
}

fn cases() -> usize {
    std::env::var("TEXT_FUZZ_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3000)
}

/// What every point of every run must satisfy, whatever the input was.
fn check_points(id: &str, budget: usize, em: Emitter) {
    let points = em.into_points();
    assert!(
        points.len() <= budget,
        "{id}: {} points over a budget of {budget}",
        points.len()
    );
    for p in points {
        assert!(p.value.is_finite(), "{id}: {} = {}", p.metric_key, p.value);
        assert!(
            p.metric_key.starts_with("app.txt."),
            "{id}: {}",
            p.metric_key
        );
        assert!(p.metric_key.len() <= 96, "{id}: {}", p.metric_key);
        assert!(p.labels.len() <= 32, "{id}: {} labels", p.labels.len());
        for (k, v) in &p.labels {
            assert!(
                v.len() <= 256 && !v.chars().any(char::is_control),
                "{id}: label {k}={v:?}"
            );
            assert!(
                k.len() <= 64 && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
                "{id}: label name {k:?}"
            );
        }
    }
}

#[test]
fn fuzz_the_engine_over_each_catalog_definition_with_random_and_mutated_answers() {
    let haproxy = haproxy_csv();
    let samples: [(&str, Vec<u8>); 6] = [
        ("nginx_status", NGINX.as_bytes().to_vec()),
        ("apache_status", APACHE.as_bytes().to_vec()),
        ("php_fpm_status", PHP_FPM.as_bytes().to_vec()),
        ("haproxy_stats", haproxy.as_bytes().to_vec()),
        ("redis_info", REDIS.as_bytes().to_vec()),
        ("memcached_stats", MEMCACHED.as_bytes().to_vec()),
    ];
    let mut rng = Lcg(0x5eed_a11c_e5e5);
    let mut runs = 0usize;
    for (id, sample) in &samples {
        let text = catalog_text(id);
        let def = Definition::from_toml(text).unwrap();
        let budget = def.series_budget();
        let plan = try_plan(
            "inst",
            text,
            if *id == "redis_info" || *id == "memcached_stats" {
                "target = \"127.0.0.1:1\""
            } else {
                "target = \"http://127.0.0.1:1/x\""
            },
        )
        .unwrap();
        let format = TextFormat::of(&plan.definition.source).unwrap().unwrap();
        let e = TextEngine::new(&plan, format).unwrap();
        let t0 = Instant::now();
        for i in 0..cases() {
            let pieces = 1 + rng.below(120);
            let body = if i % 3 == 0 {
                random_text(&mut rng, pieces)
            } else {
                mutate(&mut rng, sample)
            };
            // the same engine over many bodies: its rate tracker must hold up as well
            let mut em = Emitter::new(&def.id, "inst", budget);
            let result = e.map(&body, &mut em, t0 + Duration::from_secs(i as u64));
            assert!(
                matches!(result, Ok(()) | Err(SourceError("parse"))),
                "{id}: {result:?}"
            );
            // (the emitter was made with the definition's id: a point is app.<id>.*)
            let points = em.into_points();
            assert!(points.len() <= budget, "{id}");
            for p in &points {
                assert!(p.value.is_finite(), "{id}: {} = {}", p.metric_key, p.value);
                assert!(
                    p.metric_key.starts_with(&format!("app.{id}.")),
                    "{id}: {}",
                    p.metric_key
                );
                assert!(p.labels.len() <= 32);
                for v in p.labels.values() {
                    assert!(
                        v.len() <= 256 && !v.chars().any(char::is_control),
                        "{id}: {v:?}"
                    );
                }
            }
            runs += 1;
        }
    }
    assert_eq!(runs, 6 * cases());
}

#[test]
fn fuzz_the_ad_hoc_extractors_over_random_text() {
    // every verb with labels, aggregates, `is` and rates, over text made of the awkward pieces
    let e = engine(&definition(
        "kind = \"http_text\"\nseparator = \"=\"",
        "[metrics.kv]\nexpr = \"kv a\"\n[metrics.kvis]\nexpr = \"kv type is UP\"\n[metrics.col]\nkind = \"rate\"\nexpr = \"col 2 2\"\n[metrics.csv]\nexpr = \"csv scur where type=2 status=UP\"\nlabels = [\"pxname\", \"svname\"]\naggregate = \"avg\"\n[metrics.csvrate]\nkind = \"rate\"\nexpr = \"csv scur\"\nlabels = [\"svname\"]\n[metrics.re]\nexpr = 're (?m)^(?P<k>\\w*)=(?P<value>[^\\n]*)$'\nlabels = [\"k\"]\n",
    ));
    let mut rng = Lcg(0xfeed_f00d);
    let t0 = Instant::now();
    for i in 0..cases() * 2 {
        let pieces = 1 + rng.below(150);
        let body = random_text(&mut rng, pieces);
        let mut em = Emitter::new("txt", "inst", 50);
        let r = e.map(&body, &mut em, t0 + Duration::from_millis(i as u64 * 1000));
        assert!(matches!(r, Ok(()) | Err(SourceError("parse"))), "{r:?}");
        check_points("adhoc", 50, em);
    }
}

#[test]
fn fuzz_the_grammar_the_format_and_the_csv_splitter() {
    let mut rng = Lcg(0xdead_beef);
    let alphabet: &[&str] = &[
        "kv",
        "col",
        "csv",
        "re",
        "is",
        "where",
        " ",
        "  ",
        "=",
        "a",
        "b",
        "type",
        "2",
        "0",
        "1000",
        "1001",
        "64",
        "65",
        "(?P<value>",
        ")",
        "(",
        "\\",
        "\u{0}",
        "\u{e9}",
        "x=y",
        "UP",
        "\t",
        "\n",
        ":",
        "*",
        "+",
        "{1000}",
        "{2,}",
    ];
    let mut accepted = 0usize;
    for _ in 0..cases() * 4 {
        let n = 1 + rng.below(12);
        let tail: String = (0..n).map(|_| rng.pick(alphabet)).collect();
        // most inputs start with a verb and a blank, so that the generator reaches the grammar and not only the refusal of
        // an unknown verb
        let s = if rng.below(10) < 8 {
            format!("{} {tail}", rng.pick(&["kv", "col", "csv", "re"]))
        } else {
            tail
        };
        // never a panic; an accepted `re` also compiles under the limits of pattern.rs
        if let Ok(expr) = parse_expr(&s) {
            accepted += 1;
            if let Expr::Re { pattern } = expr {
                let _ = super::pattern::compile(&pattern);
            }
        }
        let _ = TextFormat::new(Some(&s), Some(&s), Some(&s));
        let delimiter = [',', ';', '\t', '|', '\u{a6}'][rng.below(5)];
        let cells = split_csv(&s, delimiter);
        assert!(cells.len() <= 512 && !cells.is_empty());
    }
    assert!(
        accepted > 500,
        "the generator reaches the grammar: {accepted} accepted"
    );
    // and long random lines through the splitter
    for _ in 0..200 {
        let body = random_text(&mut rng, 80);
        let line = String::from_utf8_lossy(&body);
        let cells = split_csv(&line, ',');
        assert!(cells.len() <= 512);
    }
}

#[test]
fn fuzz_a_hundred_thousand_values_through_the_number_reader() {
    let mut rng = Lcg(42);
    for _ in 0..100_000 {
        let n = rng.below(14);
        let s: String = (0..n)
            .map(|_| {
                [
                    '0', '1', '9', '.', '-', '+', 'e', 'E', 'n', 'a', 'i', 'x', '_', ' ', ',',
                    '\u{661}',
                ][rng.below(16)]
            })
            .collect();
        if let Some(v) = number(&s) {
            assert!(v.is_finite(), "{s:?}");
        }
    }
}
