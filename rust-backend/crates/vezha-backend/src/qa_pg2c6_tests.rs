//! VEZHA-35 PG2c-6 QA (plain tier, no server, no sleeping): the string every pool DIALS, fuzzed against the DRIVER's own parse.
//!
//! The question (attack point 2 of the QA): for every operator string the real driver (`tokio_postgres::Config`, the parse `connect`
//! uses) accepts, (a) every string a pool dials for it (the adapter's `dial_url` with the guard, `dial_string` with the repositories'
//! server-side bounds, both together, and the in-tree pool's `guarded_config`) is accepted too, (b) every setting the operator gave
//! survives (the driver's view of host, port, user, password, database, application name, TLS mode, timeouts, session attributes ...), (c)
//! the guard is complete and never weaker than production unless the operator set that key, and (d) a repositories' pool never runs
//! WITHOUT its statement and lock bounds when the operator did not set `options` (the fail-open the PG2c-6 dev closed for a password
//! that holds the text `options=`).
//!
//! The inputs are a product of the nasty shapes of every part of a URL (userinfo with `?`, `&`, `=`, `#`, `@`, encoded and raw; IPv6
//! literals; unix-socket hosts; empty, trailing and doubled separators; fragments; repeated, upper-case and URL-encoded keys; `options`
//! inside a password; a `?` inside a query value), a product of libpq key/value words (quotes, escapes, spaces around `=`), the `.NET`
//! form, and a seeded random mutation of all of them.
//!
//! The test pins what HOLDS as equalities (zero violations) and what does NOT as the exact list of the known divergences (QA findings
//! of `## VEZHA-35 PG2c-6 QA` in rust-backend/TESTING.md): a fix flips an assertion on purpose (rulebook 701.1), a new divergence is red.

use std::collections::BTreeMap;
use std::time::Duration;

use tokio_postgres::Config;
use vezha_adapter_postgres::{PgConfig, SocketGuard};

use crate::bootstrap::config::{
    account_pool_config, favorites_pool_config, normalize_pg_connection_string,
    notification_pool_config, repository_pool_config,
};
use crate::pg_pool::guarded_config;

/// Everything the driver reads from a string that an operator can mean, except the guard's four keys (compared by their own rule).
fn operator_view(c: &Config) -> String {
    format!(
        "user={:?} password={:?} dbname={:?} application_name={:?} ssl={:?} hosts={:?} hostaddrs={:?} ports={:?} connect_timeout={:?} \
         target_session_attrs={:?} channel_binding={:?} lb={:?} keepalives={:?}",
        c.get_user(),
        c.get_password(),
        c.get_dbname(),
        c.get_application_name(),
        c.get_ssl_mode(),
        c.get_hosts(),
        c.get_hostaddrs(),
        c.get_ports(),
        c.get_connect_timeout(),
        c.get_target_session_attrs(),
        c.get_channel_binding(),
        c.get_load_balance_hosts(),
        c.get_keepalives(),
    )
}

type Guard = (Option<Duration>, Duration, Option<Duration>, Option<u32>);

fn guard_of(c: &Config) -> Guard {
    (
        c.get_tcp_user_timeout().copied(),
        c.get_keepalives_idle(),
        c.get_keepalives_interval(),
        c.get_keepalives_retries(),
    )
}

/// What the guard must make of the four keys: the operator's value for a key the operator set, the production value for the others.
/// "Set" is read from the driver's view of the OPERATOR's string: a `Some` for the three optional keys, and a value other than the
/// driver's own default (two hours) for the idle time.
fn expected_guard(raw: &str, control: &Config) -> Want {
    Want(
        expected_guard_with(raw, control, true),
        expected_guard_with(raw, control, false),
    )
}

/// Two acceptable outcomes: with the operator's explicit zero honoured, and without (the text `key=0` can also stand inside another
/// value of a string that is no key of the driver's).
#[derive(Debug)]
struct Want(Guard, Guard);

impl PartialEq<Want> for Guard {
    fn eq(&self, other: &Want) -> bool {
        *self == other.0 || *self == other.1
    }
}

fn expected_guard_with(raw: &str, control: &Config, honour_zero: bool) -> Guard {
    let production = SocketGuard::production();
    let c = guard_of(control);
    // an explicit 0 is the operator's way to switch a key off (`0` means "the system default" to the driver): left alone, by design
    // (PG2c-7: a key written with its `_` percent-encoded is the operator's key too, the driver decodes it)
    let zero = |key: &str| {
        let encoded = key.replace('_', "%5F");
        honour_zero
            && (raw.contains(&format!("{key}=0"))
                || raw.contains(&format!("{key} = 0"))
                || raw.contains(&format!("{encoded}=0")))
    };
    (
        if zero("tcp_user_timeout") {
            c.0
        } else {
            c.0.or(Some(production.tcp_user_timeout))
        },
        if zero("keepalives_idle") || c.1 != Duration::from_secs(7200) {
            c.1
        } else {
            production.keepalive_idle
        },
        c.2.or(Some(production.keepalive_interval)),
        c.3.or(Some(production.keepalive_retries)),
    )
}

/// The shape of an operator string that matters to the rules under test, so that 300,000 strings read as a table: `?` before the `@`
/// (a raw `?` in the userinfo: the driver reads a password), a fragment `#`, a URL-encoded key, an upper-case key.
fn shape(raw: &str) -> String {
    if !(raw.starts_with("postgres://") || raw.starts_with("postgresql://")) {
        return "key/value or .NET form".to_string();
    }
    let before_at = raw.split('@').next().unwrap_or("");
    let userinfo_question = raw.contains('@') && before_at.contains('?');
    let mut tags = Vec::new();
    // a `?` that ends the string while an earlier `?` already opened the query is part of the last VALUE (`...?password=pa?`), not an
    // empty query
    if raw.ends_with('?') && raw.matches('?').count() >= 2 && !userinfo_question {
        tags.push("a query value that ends in `?`");
    }
    if userinfo_question {
        tags.push("raw `?` in the userinfo");
    }
    if raw.contains('#') {
        tags.push("fragment `#`");
    }
    if raw.contains("%5F") || raw.contains("%6F") {
        tags.push("URL-encoded key");
    }
    if raw.contains("KEEPALIVES") || raw.contains("OPTIONS") || raw.contains("Options") {
        tags.push("upper-case key");
    }
    if tags.is_empty() {
        "plain".to_string()
    } else {
        tags.join(" + ")
    }
}

const OPTIONS_BOUNDS: &str = "statement_timeout";

/// The server-side dead-client settings of the production guard (VEZHA-35 PG2c-7, F-4), as the server reads the driver's `options`.
fn has_server_settings(options: &str) -> bool {
    [
        "-c tcp_keepalives_idle=10",
        "-c tcp_keepalives_interval=5",
        "-c tcp_keepalives_count=3",
        "-c tcp_user_timeout=30000",
    ]
    .iter()
    .all(|setting| options.contains(setting))
}

#[derive(Default)]
struct Findings {
    seen: usize,
    accepted: usize,
    by_kind: BTreeMap<&'static str, Vec<String>>,
}

impl Findings {
    fn note(&mut self, kind: &'static str, input: &str, detail: String) {
        self.by_kind
            .entry(kind)
            .or_default()
            .push(format!("{}\t{input}  ->  {detail}", shape(input)));
    }

    /// One operator string through every pool path.
    fn check(&mut self, raw: &str) {
        self.seen += 1;
        // the operator's string as the DRIVER reads it: a URL or a libpq key/value string as it is, the `.NET` form through the adapter's
        // own normaliser (the only conversion the product makes); a string the driver refuses is refused with or without the guard:
        // nothing is promised for it
        let is_url = raw.starts_with("postgres://") || raw.starts_with("postgresql://");
        let basis = if is_url {
            raw.to_string()
        } else {
            // the product reads every string that is not a URL as the `.NET` form; a libpq key/value string that is no `.NET` string
            // reaches only the in-tree pool's rule (below), as it is
            match vezha_adapter_postgres::normalize_connection_string(raw) {
                Ok(normalized) => normalized,
                Err(_) => raw.to_string(),
            }
        };
        let Ok(control) = basis.parse::<Config>() else {
            return;
        };
        self.accepted += 1;
        let want_guard = expected_guard(raw, &control);
        let operator = operator_view(&control);

        // the adapter: the guard only, the server-side bounds only, both (the repositories' pools)
        if is_url && PgConfig::new(raw, 1).is_err() {
            // PG2c-7: the adapter reads a URL with a parser of its own (`conn_url`), which must accept every URL the driver accepts
            self.note(
                "adapter_refused_a_url_the_driver_accepts",
                raw,
                "PgConfig::new".to_string(),
            );
        }
        if let Ok(config) = PgConfig::new(raw, 1) {
            let guarded = config.clone().with_socket_guard(SocketGuard::production());
            let bounded = config
                .clone()
                .with_statement_timeout(Duration::from_secs(15))
                .with_lock_timeout(Duration::from_secs(2));
            let both = bounded.clone().with_socket_guard(SocketGuard::production());
            let paths: [(&str, Result<String, _>); 3] = [
                ("guard", guarded.dial_url()),
                ("bounds", bounded.dial_string()),
                ("both", both.dial_url()),
            ];
            for (what, dialled) in paths {
                let Ok(dial) = dialled else {
                    // the adapter refuses to add a second `options`: only legitimate when the driver sees an `options` of the operator
                    if what != "guard" && control.get_options().is_none() {
                        self.note(
                            "bounds_refused_without_an_operator_options",
                            raw,
                            format!("{what}: dial_string says the string sets options, the driver sees none"),
                        );
                    }
                    continue;
                };
                let parsed = match dial.parse::<Config>() {
                    Ok(parsed) => parsed,
                    Err(e) => {
                        self.note(
                            "dial_refused_by_the_driver",
                            raw,
                            format!("{what}: {dial} ({e})"),
                        );
                        continue;
                    }
                };
                if operator_view(&parsed) != operator {
                    self.note(
                        "operator_setting_lost",
                        raw,
                        format!(
                            "{what}: {dial}\n        was {operator}\n        now {}",
                            operator_view(&parsed)
                        ),
                    );
                }
                if what != "bounds" && guard_of(&parsed) != want_guard {
                    self.note(
                        "guard_not_as_expected",
                        raw,
                        format!("{what}: {:?} wanted {:?}", guard_of(&parsed), want_guard),
                    );
                }
                if what != "guard" {
                    match (control.get_options(), parsed.get_options()) {
                        (None, Some(o))
                            if o.contains(OPTIONS_BOUNDS)
                                && (what == "bounds" || has_server_settings(o)) => {}
                        (None, other) => self.note(
                            "bounds_not_in_the_dial_string",
                            raw,
                            format!("{what}: options {other:?}"),
                        ),
                        (Some(a), Some(b)) if a == b => {}
                        (Some(a), other) => self.note(
                            "operator_options_changed",
                            raw,
                            format!("{what}: {a:?} -> {other:?}"),
                        ),
                    }
                } else {
                    // PG2c-7 (F-4): the guard alone brings the server-side dead-client settings in `options`, unless the operator set
                    // `options` (then it is theirs, unchanged)
                    match (control.get_options(), parsed.get_options()) {
                        (None, Some(o)) if has_server_settings(o) => {}
                        (None, other) => self.note(
                            "server_keepalive_not_in_the_dial_string",
                            raw,
                            format!("{what}: options {other:?}"),
                        ),
                        (Some(a), Some(b)) if a == b => {}
                        (Some(a), other) => self.note(
                            "operator_options_changed",
                            raw,
                            format!("{what}: {a:?} -> {other:?}"),
                        ),
                    }
                }
            }
        }

        // the four repositories' pools as the product builds them (with the `options` fallback)
        for (pool, built) in [
            ("directory", repository_pool_config(raw, 10)),
            ("account", account_pool_config(raw, 10)),
            ("favourites", favorites_pool_config(raw, 10)),
            ("notification", notification_pool_config(raw, 10)),
        ] {
            let Ok(config) = built else { continue };
            let Ok(dial) = config.dial_url() else {
                self.note("pool_dial_url_refused", raw, pool.to_string());
                continue;
            };
            let Ok(parsed) = dial.parse::<Config>() else {
                self.note(
                    "pool_dial_refused_by_the_driver",
                    raw,
                    format!("{pool}: {dial}"),
                );
                continue;
            };
            if guard_of(&parsed) != want_guard {
                self.note(
                    "pool_guard_not_as_expected",
                    raw,
                    format!("{pool}: {:?} wanted {:?}", guard_of(&parsed), want_guard),
                );
            }
            match (control.get_options(), parsed.get_options()) {
                (None, Some(o)) if o.contains(OPTIONS_BOUNDS) && has_server_settings(o) => {}
                (None, other) => self.note(
                    "pool_runs_without_its_bounds",
                    raw,
                    format!("{pool}: options {other:?}"),
                ),
                (Some(a), Some(b)) if a == b => {}
                (Some(a), other) => self.note(
                    "pool_operator_options_changed",
                    raw,
                    format!("{pool}: {a:?} -> {other:?}"),
                ),
            }
        }

        // the in-tree pool: the normaliser of the backend, then the driver's own configuration with the guard set on it
        // (a libpq key/value string is not a product input but the pool's rule reads it: it is handed on as it is when the normaliser,
        // which knows the URL and the `.NET` forms only, refuses it)
        if let Ok(normalized) =
            normalize_pg_connection_string(raw).or_else(|_| Ok::<_, ()>(raw.to_string()))
        {
            match guarded_config(&normalized) {
                Ok(config) => {
                    if guard_of(&config) != want_guard {
                        self.note(
                            "in_tree_guard_not_as_expected",
                            raw,
                            format!("{:?} wanted {:?}", guard_of(&config), want_guard),
                        );
                    }
                    if operator_view(&config) != operator && normalized == raw {
                        self.note("in_tree_operator_setting_lost", raw, operator_view(&config));
                    }
                    // PG2c-7 (F-4): the in-tree pool sends the server-side settings too, unless the operator's own `options` stand
                    if normalized == raw {
                        match (control.get_options(), config.get_options()) {
                            (None, Some(o)) if has_server_settings(o) => {}
                            (None, other) => self.note(
                                "in_tree_server_keepalive_missing",
                                raw,
                                format!("options {other:?}"),
                            ),
                            (Some(a), Some(b)) if a == b => {}
                            (Some(a), other) => self.note(
                                "in_tree_operator_options_changed",
                                raw,
                                format!("{a:?} -> {other:?}"),
                            ),
                        }
                    }
                }
                Err(e) => self.note("in_tree_refused", raw, e.to_string()),
            }
        }
    }
}

// ---- the inputs --------------------------------------------------------------------------------------------------------------

const USERINFO: &[&str] = &[
    "",
    "u@",
    "u:p@",
    "u:@",
    ":p@",
    "u:p%40q@",
    "u:p%3Fq@",
    "u:p?q@",
    "u:p&q@",
    "u:p=q@",
    "u:a=b&c=d@",
    "u:p#x@",
    "u:options=-c%20x%3D1@",
    "u:p?options=x@",
    "u:p&options=x@",
    "u:p?keepalives_idle=1@",
    "u:p&tcp_user_timeout=1@",
    "u:pw%3Foptions%3Dx@",
    "u:p%26options%3Dx@",
    "u:a:b@",
    "u%40x:p@",
];
const HOSTS: &[&str] = &[
    "h",
    "h:5433",
    "[::1]:5433",
    "%2Fvar%2Frun%2Fpostgresql",
    "h1,h2",
    "",
];
const PATHS: &[&str] = &["", "/db", "/db%20x"];
const QUERIES: &[&str] = &[
    "",
    "?",
    "?&",
    "?sslmode=disable",
    "?sslmode=disable&",
    "?&sslmode=disable",
    "?a=1&&b=2",
    "?keepalives_idle=60",
    "?tcp_user_timeout=45",
    "?KEEPALIVES_IDLE=60",
    "?keepalives%5Fidle=60",
    "?%6Fptions=-c%20work_mem%3D1MB",
    "?options=-c%20work_mem%3D1MB",
    "?OPTIONS=-c%20work_mem%3D1MB",
    "?options=-c%20work_mem%3D1MB&sslmode=disable",
    "?application_name=a%26options%3Dx",
    "?application_name=a&options=x",
    "?application_name=a#b&options=-c%20work_mem%3D1MB",
    "?application_name=a#b&keepalives_idle=5",
    "?application_name=a=b",
    "?application_name=a?options=-c%20work_mem%3D1MB",
    "?application_name=a?keepalives_idle=5",
    "?x",
    "?x=",
    "?=x",
    "?host=/var/run/postgresql",
    "?host=%2Fvar%2Frun%2Fpostgresql&port=5433",
    "?keepalives_idle=60&keepalives_idle=5",
    "?sslmode=disable&options=-c%20statement_timeout%3D5000",
    "?connect_timeout=3",
    "?keepalives=0",
    "?tcp_user_timeout=0",
    "?keepalives_idle=0",
    "?target_session_attrs=read-write",
    "?sslmode=prefer&keepalives_retries=1&keepalives_interval=1",
];
const FRAGMENTS: &[&str] = &["", "#f"];

fn urls() -> Vec<String> {
    let mut all = Vec::new();
    for scheme in ["postgres://"] {
        for userinfo in USERINFO {
            for host in HOSTS {
                for path in PATHS {
                    for query in QUERIES {
                        for fragment in FRAGMENTS {
                            all.push(format!("{scheme}{userinfo}{host}{path}{query}{fragment}"));
                        }
                    }
                }
            }
        }
    }
    all
}

const WORDS: &[&str] = &[
    "host=h",
    "port=5432",
    "user=u",
    "dbname=d",
    "password='a b'",
    "password=\"x\"",
    "password='it\\'s'",
    "password=a\\ b",
    "password='options=1'",
    "password='keepalives_idle=1 x'",
    "password=options=1",
    "password=tcp_user_timeout=1",
    "application_name=options=x",
    "application_name='x options=y'",
    "options='-c work_mem=1MB'",
    "Options='-c work_mem=1MB'",
    "options = '-c work_mem=1MB'",
    "options=-c",
    "keepalives_idle=60",
    "tcp_user_timeout=45",
    "tcp_user_timeout = 45",
    "sslmode=disable",
    "KEEPALIVES_IDLE=60",
    "keepalives_idle=",
    "keepalives=0",
    "host='/var/run/postgresql'",
    "connect_timeout=3",
    "x",
];

fn key_value_strings() -> Vec<String> {
    let mut all = vec![String::new()];
    for a in WORDS {
        all.push((*a).to_string());
        for b in WORDS {
            all.push(format!("{a} {b}"));
            all.push(format!("{a}   {b}"));
            for c in WORDS.iter().take(14) {
                all.push(format!("{a} {b} {c}"));
            }
        }
    }
    all
}

/// The `.NET` form (what the stack's connection string looks like): the backend's own normaliser turns it into a key/value string.
fn dotnet_strings() -> Vec<String> {
    let mut all = Vec::new();
    for password in [
        "p",
        "options=-c x=1",
        "keepalives_idle=1",
        "a b",
        "a'b",
        "a\\b",
        "a=b;c",
        "\"a;b\"",
        "'x=y'",
        "tcp_user_timeout=1 keepalives_idle=1",
        "?options=x",
    ] {
        all.push(format!(
            "Host=h;Port=5432;Database=d;Username=u;Password={password};SSL Mode=Disable"
        ));
        all.push(format!(
            "Host=h;Database=d;Username=u;Password=\"{password}\""
        ));
    }
    // random passwords from the characters that matter to the readers of the normalised string (quote, backslash, `=`, blanks, the text
    // of the keys that are looked for)
    const PIECES: &[&str] = &[
        "a",
        " ",
        "'",
        "\\",
        "=",
        "options=",
        "options='-c x=1'",
        "keepalives_idle=1",
        "tcp_user_timeout=1",
        "?",
        "&",
        "#",
        "@",
        "%",
        "\"",
        "$",
        "x y",
    ];
    let mut rng = Xorshift(0xD1B5_4A32_D192_ED03);
    for _ in 0..1500 {
        let mut password = String::new();
        for _ in 0..2 + rng.below(5) {
            password.push_str(PIECES[rng.below(PIECES.len())]);
        }
        all.push(format!(
            "Host=h;Port=5432;Database=d;Username=u;Password={password}"
        ));
    }
    all
}

/// A tiny seeded generator: the mutation fuzz must be the same every run.
struct Xorshift(u64);
impl Xorshift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn mutations(seed_strings: &[String], count: usize) -> Vec<String> {
    const TOKENS: &[&str] = &[
        "?",
        "&",
        "=",
        "#",
        "@",
        ":",
        "/",
        "%3F",
        "%26",
        "%3D",
        "%40",
        "options",
        "keepalives_idle",
        "tcp_user_timeout",
        "[::1]",
        " ",
        "'",
        "\\",
        "options=",
        "&options=",
        "?options=",
        "keepalives_idle=",
        "%6Fptions=",
        "host=",
        "x",
        "",
    ];
    let mut rng = Xorshift(0x9E37_79B9_7F4A_7C15);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let mut s: Vec<char> = seed_strings[rng.below(seed_strings.len())]
            .chars()
            .collect();
        for _ in 0..1 + rng.below(3) {
            let at = rng.below(s.len() + 1);
            match rng.below(3) {
                0 => {
                    let token: Vec<char> = TOKENS[rng.below(TOKENS.len())].chars().collect();
                    s.splice(at..at, token);
                }
                1 if at < s.len() => {
                    s.remove(at);
                }
                _ => {
                    let token: Vec<char> = TOKENS[rng.below(TOKENS.len())].chars().collect();
                    let end = (at + 1).min(s.len());
                    s.splice(at..end, token);
                }
            }
        }
        out.push(s.into_iter().collect());
    }
    out
}

#[test]
fn qa_the_strings_the_pools_dial_are_what_the_driver_reads_for_every_shape_of_operator_string() {
    let mut findings = Findings::default();
    let urls = urls();
    let kvs = key_value_strings();
    let dotnet = dotnet_strings();
    let mut seeds: Vec<String> = urls.iter().step_by(97).cloned().collect();
    seeds.extend(kvs.iter().step_by(31).cloned());
    seeds.extend(dotnet.iter().cloned());
    // 6,000 seeded mutations keep the test at about nine seconds; the QA's first run used 60,000 (and 304,071 strings in all):
    // `PG2C7_FUZZ_MUTATIONS=60000 cargo test ... qa_the_strings_the_pools_dial` runs the larger corpus (PG2c-7 measured it, TESTING.md)
    let mutated = mutations(
        &seeds,
        std::env::var("PG2C7_FUZZ_MUTATIONS")
            .ok()
            .and_then(|text| text.parse().ok())
            .unwrap_or(6_000),
    );
    for raw in urls.iter().chain(&kvs).chain(&dotnet).chain(&mutated) {
        findings.check(raw);
    }
    eprintln!(
        "qa_pg2c6 fuzz | {} strings, {} accepted by the driver ({} URLs, {} key/value, {} .NET, {} mutated)",
        findings.seen,
        findings.accepted,
        urls.len(),
        kvs.len(),
        dotnet.len(),
        mutated.len()
    );
    for (kind, items) in &findings.by_kind {
        eprintln!("qa_pg2c6 fuzz | {kind}: {} strings", items.len());
        let mut by_shape: BTreeMap<&str, (usize, &str)> = BTreeMap::new();
        for item in items {
            let (shape, rest) = item.split_once('\t').unwrap_or(("?", item));
            let entry = by_shape.entry(shape).or_insert((0, rest));
            entry.0 += 1;
        }
        for (shape, (count, example)) in by_shape {
            eprintln!("qa_pg2c6 fuzz |   [{shape}] {count}: {example}");
        }
    }

    // WHAT HOLDS (asserted as equalities): for the libpq key/value form and the .NET form, over 23,000 strings (quotes, escapes, spaces
    // around `=`, `options` and the guard's keys inside quoted and unquoted values and passwords) NOT ONE divergence of any kind: every
    // string the driver accepts dials, every setting survives, the guard is complete, the repositories' pools keep their bounds unless the
    // operator set `options`. For URLs, a password that holds the text `options=` or a guard key without a `?` before it loses nothing.
    let kv_divergences: Vec<&String> = findings
        .by_kind
        .values()
        .flatten()
        .filter(|item| item.starts_with("key/value or .NET form\t"))
        .collect();
    assert!(
        kv_divergences.is_empty(),
        "the key/value and .NET forms diverge from the driver: {:#?}",
        kv_divergences.iter().take(10).collect::<Vec<_>>()
    );
    // WHAT DID NOT HOLD IN PG2c-6 AND HOLDS NOW (rulebook 701.1: the QA's two assertions here, "every divergence of a URL has one of four
    // shapes" and "a raw `?` in the userinfo makes the dial string one the driver refuses", are flipped by the fix of F-1, F-2 and F-3 of
    // `## VEZHA-35 PG2c-6 QA`; the adapter reads a URL with the driver's own sequence, `conn_url`): NOT ONE divergence of ANY kind, for
    // URLs as for the other forms, over every shape (a raw `?`, `&`, `=`, `#`, `@` in the userinfo, a value that ends in `?`, a `#`, an
    // encoded key, IPv6 and unix-socket hosts, ...). The first run of the QA found 70 dial strings refused by the driver, 120 pool dial
    // strings refused and 14,532 pool configurations on the unbounded fallback; the three of them are zero.
    let divergences: Vec<&String> = findings.by_kind.values().flatten().collect();
    assert!(
        divergences.is_empty(),
        "the strings the pools dial diverge from the driver's reading of the operator's string: {:#?}",
        divergences.iter().take(10).collect::<Vec<_>>()
    );
}

fn password_of(c: &Config) -> String {
    String::from_utf8_lossy(c.get_password().unwrap_or(b"")).into_owned()
}

fn production_dial(raw: &str) -> String {
    PgConfig::new(raw, 1)
        .expect("a usable string")
        .with_socket_guard(SocketGuard::production())
        .dial_url()
        .expect("the dial string")
}

/// F-2 of the QA (rulebook 701.1: PG2c-6 CHARACTERISED the corruption, this test is flipped by the fix of PG2c-7, F-1 of the PG2c-6 QA): the
/// driver reads a raw `?` of the USERINFO as a character of the password (it cuts the userinfo at the first `@` of the rest of the
/// string). The adapter used to take the first `?` of the whole string for the start of the query: the guard (and, for the repositories'
/// pools, the server-side `options`) was appended with `&` where no query had begun and the driver read it as part of the HOST, the
/// database or the port (a string with a port was refused, one without dialled a host named `db.example.invalid&tcp_user_timeout=30&...`
/// with no guard at all). Now the string the pool dials is the operator's string with the guard as a query of its own: the host, the port,
/// the database and the password are the operator's, the guard is set, the repositories' pools keep their bounds.
#[test]
fn qa_f2_a_raw_question_mark_in_the_password_is_the_passwords_and_the_pool_dials_what_the_driver_reads()
 {
    let with_port = "postgres://u:pa?ss@db.example.invalid:5433";
    let with_database = "postgres://u:pa?ss@db.example.invalid:5433/vezha";
    let without_port = "postgres://u:pa?ss@db.example.invalid";
    let options_text = "postgres://u:p?options=x@db.example.invalid/vezha";
    for raw in [with_port, with_database, without_port, options_text] {
        let control: Config = raw
            .parse()
            .expect("the driver accepts the operator's string");
        assert!(
            password_of(&control).starts_with("pa?ss") || password_of(&control).starts_with("p?"),
            "premise: `?` is a character of the password"
        );
        let dial = production_dial(raw);
        let parsed: Config = dial.parse().unwrap_or_else(|e| {
            panic!("the driver refuses the string the pool dials ({e}): {dial}")
        });
        assert_eq!(
            operator_view(&parsed),
            operator_view(&control),
            "host, port, database, user and password are the operator's: {dial}"
        );
        assert_eq!(
            guard_of(&parsed).0,
            Some(Duration::from_secs(30)),
            "the guard is set: {dial}"
        );
        assert!(
            parsed.get_options().is_some_and(has_server_settings),
            "the server-side dead-client settings are sent: {dial}"
        );
        // the in-tree pool sets the guard on the parsed configuration
        let in_tree = guarded_config(raw).expect("a configuration");
        assert_eq!(
            in_tree.get_tcp_user_timeout().copied(),
            Some(Duration::from_secs(30))
        );
        // the repositories' pools keep their bounds (`options=x` in a password is no `options` parameter: no unbounded fallback)
        for (pool, built) in [
            ("directory", repository_pool_config(raw, 10)),
            ("account", account_pool_config(raw, 10)),
            ("favourites", favorites_pool_config(raw, 10)),
            ("notification", notification_pool_config(raw, 10)),
        ] {
            let dial = built.expect("a config").dial_url().expect("a dial string");
            let parsed: Config = dial.parse().unwrap_or_else(|e| {
                panic!("{pool}: the driver refuses the string the pool dials ({e}): {dial}")
            });
            assert!(
                parsed
                    .get_options()
                    .is_some_and(|o| o.contains("statement_timeout=15000")),
                "{pool}: the pool runs without its statement bound: {dial}"
            );
            assert_eq!(operator_view(&parsed), operator_view(&control), "{pool}");
        }
    }
}

/// F-3 of the QA (701.1: PG2c-6 CHARACTERISED it, PG2c-7 fixes it, F-2 of the PG2c-6 QA): the F-1 fix of PG2c-6 took a string that ENDS in
/// `?` for one with an empty query and added nothing after it. A query whose last VALUE ends in `?` (`...?user=u&password=pa?`, the `?` is
/// a character of the password) is not an empty query: the guard was appended without a separator and became part of that value (the
/// password the driver read was `pa?tcp_user_timeout=30`, the guard was not set). Now the empty query is decided by the driver's
/// structure (the FIRST `?` after the authority is the last character), the guard is a parameter of its own.
#[test]
fn qa_f3_a_query_value_that_ends_in_a_question_mark_keeps_its_value_and_the_guard_is_set() {
    let raw = "postgres://db.example.invalid/vezha?user=u&password=pa?";
    let control: Config = raw.parse().expect("the driver accepts it");
    assert_eq!(password_of(&control), "pa?");
    let dial = production_dial(raw);
    let parsed: Config = dial.parse().expect("the driver parses it");
    assert_eq!(
        password_of(&parsed),
        "pa?",
        "the password is the operator's: {dial}"
    );
    assert_eq!(
        parsed.get_tcp_user_timeout().copied(),
        Some(Duration::from_secs(30)),
        "the guard is set: {dial}"
    );
    // the genuinely empty query still takes the first parameter right after its `?`
    let empty = production_dial("postgres://u@db.example.invalid/vezha?");
    assert!(empty.parse::<Config>().is_ok(), "{empty}");
}

/// The PG2c-6 fail-open fix HOLDS for the spellings that matter: a password (or any value) that carries the TEXT of `options` or of a
/// guard key, in a URL without a raw `?` before it, in a key/value string (quoted or not) and in the `.NET` form, loses no bound and no
/// guard in any of the four repositories' pools, in the adapter's dial string and in the in-tree pool.
#[test]
fn qa_a_password_with_the_text_of_options_or_of_a_guard_key_loses_nothing_in_any_pool() {
    for raw in [
        "postgres://u:options%3Dx@h/db",
        "postgres://u:options=x@h/db",
        "postgres://u:a&options=x@h/db",
        "postgres://u:keepalives_idle=1&tcp_user_timeout=1@h/db?sslmode=disable",
        "postgres://u:p@h/db?application_name=options%3Dx&sslmode=disable",
        "Host=h;Database=d;Username=u;Password=options='-c x=1'",
        "Host=h;Database=d;Username=u;Password=a' options=1",
        "Host=h;Database=d;Username=u;Password=a\\ keepalives_idle=1",
        "Host=h;Database=d;Username=u;Password=options=-c x=1",
        "Host=h;Database=d;Username=u;Password=tcp_user_timeout=1 keepalives_idle=1",
    ] {
        let pools = [
            ("directory", repository_pool_config(raw, 10)),
            ("account", account_pool_config(raw, 10)),
            ("favourites", favorites_pool_config(raw, 10)),
            ("notification", notification_pool_config(raw, 10)),
        ];
        for (name, config) in pools {
            let dial = config.expect("a config").dial_url().expect("a dial string");
            let parsed: Config = dial
                .parse()
                .unwrap_or_else(|e| panic!("{name}: {raw}: {e}"));
            assert_eq!(
                guard_of(&parsed).0,
                Some(Duration::from_secs(30)),
                "{name}: {raw}"
            );
            assert_eq!(
                guard_of(&parsed).1,
                Duration::from_secs(10),
                "{name}: {raw}"
            );
            assert!(
                parsed
                    .get_options()
                    .is_some_and(|o| o.contains("statement_timeout=15000")),
                "{name}: the pool runs without its statement bound: {raw}"
            );
        }
        let normalized = normalize_pg_connection_string(raw).expect("normalised");
        let in_tree = guarded_config(&normalized).expect("a configuration");
        assert_eq!(
            guard_of(&in_tree).0,
            Some(Duration::from_secs(30)),
            "in-tree: {raw}"
        );
        assert_eq!(
            guard_of(&in_tree).1,
            Duration::from_secs(10),
            "in-tree: {raw}"
        );
    }
}
