//! VEZHA-35 PG2c-7 QA (plain tier, no server, no sleeping): the adversarial extension of the driver differential and the TLS gate
//! against the DRIVER's own reading of the string.
//!
//! The dev's differential (`qa_pg2c6_tests`) asks "does every string the pools dial keep what the operator set". It never asks the
//! TLS question (attack point 1: can a crafted string make the pool dial without TLS where the operator asked for it, or refuse a
//! string the driver would run without TLS), it has no repeated `sslmode`, no `%00` / `%zz` / lone `%`, no raw NUL, no IPv6 zone, no
//! userinfo with several `@` or a `:` in the user, and no string larger than a few hundred bytes. This file has them, over products of
//! the nasty shapes of every part (about 200,000 strings) and a seeded mutation of them, and it holds the TLS gate to the driver:
//!
//! * SAFETY: a string the driver reads as `sslmode=require` is refused by `PgConfig::new` (the TLS gate) with the TLS refusal, always.
//! * OVER-REFUSAL: a string the gate refuses that the driver would run in clear is listed by shape (the gate is stricter than the driver
//!   by design where it squashes a key or reads a repeated key as a whole; it must not be stricter without a reason).
//! * the dial strings of the pools (guard, bounds, both) are read by the driver and keep every operator setting.
//! * nothing panics, whatever the string (a raw NUL, a lone `%`, 1 MiB of `&`, `%` or `,`), and the work is linear.
//! * a string the driver cannot read is passed on untouched and the first failure comes from the driver without the password.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use tokio_postgres::Config;
use tokio_postgres::config::{ChannelBinding, SslMode, SslNegotiation};
use vezha_adapter_postgres::{PgConfig, SocketGuard};

use crate::bootstrap::config::{
    account_pool_config, favorites_pool_config, notification_pool_config, repository_pool_config,
};
use crate::pg_pool::guarded_config;

const SCHEMES: &[&str] = &["postgres://", "postgresql://"];

const USERINFO: &[&str] = &[
    "",
    "u@",
    "u:p@",
    "u:@",
    ":p@",
    ":@",
    "@",
    "u@@",
    "u:p@@",
    "u@x@",
    "u:p@x@",
    "a:b:c@",
    "u:p:q@",
    "%00@",
    "u%00:p%00@",
    "u:%zz@",
    "u:%@",
    "u:%25@",
    "u:%2@",
    "u:%41@",
    "%zz:p@",
    "%@",
    "%ff:p@",
    "u:%ff@",
    "u:p?q@",
    "u:p#q@",
    "u:p&sslmode=require@",
    "u:p?sslmode=require@",
    "u:p%3Fsslmode%3Drequire@",
    "u:p?options=x@",
    "u:p%@",
    "u\u{0}:p@",
    "u:p\u{0}@",
    "\u{e9}:\u{e9}@",
];

const HOSTS: &[&str] = &[
    "h",
    "h:5433",
    "h:",
    "h:%35433",
    "h:abc",
    "h1,h2",
    "h1:1,h2:2",
    ",",
    ",h",
    "h,",
    "[::1]",
    "[::1]:5433",
    "[fe80::1%25eth0]:5432",
    "[fe80::1%eth0]",
    "[::1",
    "[]",
    "[::1]x",
    "[::1],[::2]",
    "%2Fvar%2Frun%2Fpostgresql",
    "",
    "h\u{0}",
];

const PATHS: &[&str] = &["", "/", "/db", "/db%00", "/%zz", "//db", "/db%", "/d?b"];

const QUERIES: &[&str] = &[
    "",
    "?",
    "?&",
    "?sslmode=disable",
    "?sslmode=prefer",
    "?sslmode=allow",
    "?sslmode=require",
    "?sslmode=REQUIRE",
    "?sslmode=Require",
    "?SSLMODE=require",
    "?SslMode=require",
    "?ssl%6Dode=require",
    "?ssl%6dode=require",
    "?sslmode=%72equire",
    "?sslmode=r%65quire",
    "?sslmode=require%00",
    "?sslmode=require%",
    "?sslmode=require%zz",
    "?sslmode=req%75ire&",
    "?sslmode=verify-full",
    "?sslmode=verify-ca",
    "?sslmode=",
    "?sslmode=disable%20",
    "?sslmode=%20require",
    "? sslmode=require",
    "?sslmode=disable&sslmode=require",
    "?sslmode=require&sslmode=disable",
    "?sslmode=prefer&sslmode=require",
    "?sslmode=require&sslmode=prefer",
    "?sslmode=require&",
    "?&sslmode=require",
    "?a=1&sslmode=require",
    "?application_name=x&sslmode=require",
    "?application_name=x#&sslmode=require",
    "?application_name=x?sslmode=require",
    "?sslmode=disable#&sslmode=require",
    "?sslmode=disable?sslmode=require",
    "?sslmode=disable&application_name=a=sslmode%3Drequire",
    "?application_name=sslmode=require",
    "?application_name=%26sslmode%3Drequire",
    "?ssl_mode=require",
    "?ssl-mode=require",
    "?sslnegotiation=direct",
    "?sslnegotiation=postgres",
    "?ssl_negotiation=direct",
    "?sslnegotiation=direct&sslmode=disable",
    "?channel_binding=require",
    "?channel_binding=prefer",
    "?channel_binding=disable",
    "?gssencmode=require",
    "?sslcert=x",
    "?sslkey=x",
    "?sslrootcert=x",
    "?sslpassword=x",
    "?sslcert=",
    "?options=-c%20work_mem%3D1MB",
    "?options=-c%20work_mem%3D1MB&sslmode=require",
    "?%6Fptions=-c%20work_mem%3D1MB",
    "?OPTIONS=-c%20work_mem%3D1MB",
    "?options=a&options=b",
    "?options=a&OPTIONS=b",
    "?keepalives_idle=60",
    "?keepalives_idle=60&keepalives_idle=0",
    "?keepalives_idle=0&keepalives_idle=60",
    "?KEEPALIVES_IDLE=60",
    "?keepalives%5Fidle=60",
    "?keepalives%5fidle=60",
    "?keepalives_idle%3D60",
    "?keepalives_interval=1",
    "?keepalives_retries=1",
    "?tcp_user_timeout=45",
    "?tcp_user_timeout=0",
    "?tcp_user_timeout=45&options=x",
    "?x=1",
    "?x",
    "?=x",
    "?x=",
    "?a=1&&b=2",
    "?a%=1",
    "?a%zz=1",
    "?%00=1",
    "?%ff=1",
    "?host=%2Ftmp",
    "?host=%2Ftmp&port=5433",
    "?host=h1,h2",
    "?port=5433",
    "?user=u&password=p",
    "?password=pa?",
    "?password=pa#ss",
    "?password=%zz",
    "?password=%ff",
    "?connect_timeout=3",
    "?target_session_attrs=read-write",
    "?load_balance_hosts=random",
];

const FRAGMENTS: &[&str] = &["", "#f", "#sslmode=require", "#&sslmode=require"];

fn corpus() -> Vec<String> {
    let mut all = Vec::new();
    let mut counter: usize = 0;
    for scheme in SCHEMES {
        for userinfo in USERINFO {
            for host in HOSTS {
                for path in PATHS {
                    for query in QUERIES {
                        // the full product is 2 x 34 x 21 x 8 x 99 x 4 = 4.7 M: a seeded sample of one in 23 (about 200,000)
                        for fragment in FRAGMENTS {
                            counter += 1;
                            if !(counter.wrapping_mul(2_654_435_761) >> 8).is_multiple_of(23) {
                                continue;
                            }
                            all.push(format!("{scheme}{userinfo}{host}{path}{query}{fragment}"));
                        }
                    }
                }
            }
        }
    }
    // every query behind a few canonical prefixes, whatever the sample says
    for base in [
        "postgres://u:p@h/db",
        "postgres://h",
        "postgres://u@[::1]:5433/db",
        "postgresql://u:p@h1,h2/db",
    ] {
        for query in QUERIES {
            for fragment in FRAGMENTS {
                all.push(format!("{base}{query}{fragment}"));
            }
        }
    }
    // schemes the driver does not read as URLs: the key/value reading takes over (and refuses them)
    for odd in [
        "Postgres://u@h/db?sslmode=require",
        "POSTGRESQL://u@h/db?sslmode=require",
        " postgres://u@h/db?sslmode=require",
        "postgres:/u@h/db?sslmode=require",
        "postgres:u@h/db?sslmode=require",
        "postgres//u@h/db?sslmode=require",
        "postgresql:// u@h/db?sslmode=require",
        "postgres://u@h/db?sslmode=require\n",
        "postgres://u@h/db?sslmode=require ",
        "postgres://u@h/db?sslmode=require\u{0}",
        "host=h dbname=d user=u sslmode=require",
        "host=h dbname=d user=u sslmode='require'",
        "host=h dbname=d user=u sslmode = require",
        "host=h dbname=d user=u password='p sslmode=require'",
        "host='h' sslmode=\\require",
        "Host=h;Database=d;Username=u;SSL Mode=Require",
        "Host=h;Database=d;Username=u;SSL Mode=Disable;SslMode=Require",
        "Host=h;Database=d;Username=u;SslMode=Require;SSL Mode=Disable",
        "Host=h;Database=d;Username=u;sslmode=require",
        "Host=h;Database=d;Username=u;ssl_mode=require",
        "Host=h;Database=d;Username=u;Password=\"a;SSL Mode=Require\"",
        "Host=h;Database=d;Username=u;Password=a;SSL Mode=Require",
        "Host=h;Database=d;Username=u;Encrypt=true",
        "Host=h;Database=d;Username=u;Encrypt=Strict",
        "Host=h;Database=d;Username=u;Trust Server Certificate=true",
        "Host=h;Database=d;Username=u;Ssl Negotiation=Direct",
    ] {
        all.push(odd.to_string());
    }
    all
}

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

fn mutations(seeds: &[String], count: usize) -> Vec<String> {
    const TOKENS: &[&str] = &[
        "?",
        "&",
        "=",
        "#",
        "@",
        ":",
        "/",
        ",",
        "%",
        "%00",
        "%zz",
        "%25",
        "%3F",
        "%40",
        "%73sl",
        "sslmode=require",
        "&sslmode=require",
        "?sslmode=require",
        "sslmode=disable",
        "&sslmode=disable",
        "ssl%6Dode",
        "SSLMODE",
        "[::1]",
        "[fe80::1%25eth0]",
        "\u{0}",
        "\u{e9}",
        " ",
        "'",
        "\\",
        "options=",
        "&options=",
        "keepalives_idle=",
        "x",
        "",
    ];
    let mut rng = Xorshift(0xA5A5_5A5A_1234_5678);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let mut s: Vec<char> = seeds[rng.below(seeds.len())].chars().collect();
        for _ in 0..1 + rng.below(4) {
            let at = rng.below(s.len() + 1);
            let token: Vec<char> = TOKENS[rng.below(TOKENS.len())].chars().collect();
            match rng.below(3) {
                0 => {
                    s.splice(at..at, token);
                }
                1 if at < s.len() => {
                    s.remove(at);
                }
                _ => {
                    let end = (at + 1).min(s.len());
                    s.splice(at..end, token);
                }
            }
        }
        out.push(s.into_iter().collect());
    }
    out
}

#[derive(Debug, PartialEq, Eq, Clone)]
enum Gate {
    Accepts,
    TlsRefusal,
    OtherRefusal,
}

fn gate(raw: &str) -> Gate {
    match PgConfig::new(raw, 1) {
        Ok(_) => Gate::Accepts,
        Err(e) if e.is_tls_refusal() => Gate::TlsRefusal,
        Err(_) => Gate::OtherRefusal,
    }
}

#[derive(Default)]
struct Report {
    seen: usize,
    driver_ok: usize,
    gate_tls_refusals: usize,
    by_kind: BTreeMap<&'static str, Vec<String>>,
}

fn short(s: &str) -> String {
    let flat = s.replace('\u{0}', "<NUL>").replace('\n', "<LF>");
    if flat.len() > 160 {
        format!("{}...({} bytes)", &flat[..160], flat.len())
    } else {
        flat
    }
}

/// A rough count of the `sslmode` keys written in the string (plain or with the `m` encoded), to tell "repeated key" from the rest.
fn driver_sslmode_pairs(raw: &str) -> usize {
    let lower = raw.to_ascii_lowercase();
    lower.matches("sslmode=").count() + lower.matches("ssl%6dode=").count()
}

fn is_url(raw: &str) -> bool {
    SCHEMES.iter().any(|s| raw.starts_with(s))
}

impl Report {
    fn note(&mut self, kind: &'static str, raw: &str, detail: String) {
        self.by_kind
            .entry(kind)
            .or_default()
            .push(format!("{}  ->  {detail}", short(raw)));
    }

    fn check(&mut self, raw: &str) {
        self.seen += 1;
        let driver: Option<Config> = raw.parse::<Config>().ok();
        let verdict = gate(raw);
        if verdict == Gate::TlsRefusal {
            self.gate_tls_refusals += 1;
        }
        // only a URL is the gate's business as written; a string that is no URL is read as the .NET form (the dial string is then the
        // normalised key/value text), so the driver's reading of the RAW text is not the pool's dial for it
        if is_url(raw) {
            let Some(driver) = &driver else {
                // the driver refuses it: whatever the gate says, nothing is dialled. The gate must not PANIC and an unreadable URL is
                // passed on untouched by every function
                if verdict == Gate::Accepts
                    && let Ok(config) = PgConfig::new(raw, 1)
                {
                    let guarded = config.clone().with_socket_guard(SocketGuard::production());
                    match guarded.dial_url() {
                        Ok(dial) if dial.parse::<Config>().is_ok() => self.note(
                            "driver_refuses_the_url_but_the_dial_string_is_readable",
                            raw,
                            short(&dial),
                        ),
                        _ => {}
                    }
                }
                return;
            };
            self.driver_ok += 1;
            let requires = driver.get_ssl_mode() == SslMode::Require;
            let direct = driver.get_ssl_negotiation() == SslNegotiation::Direct;
            let cb_require = driver.get_channel_binding() == ChannelBinding::Require;
            match (&verdict, requires) {
                (Gate::Accepts, true) => self.note(
                    "SAFETY_gate_accepts_a_url_the_driver_reads_as_sslmode_require",
                    raw,
                    String::new(),
                ),
                (Gate::OtherRefusal, _) => self.note(
                    "gate_refuses_a_driver_url_without_a_tls_reason",
                    raw,
                    String::new(),
                ),
                (Gate::TlsRefusal, false) => {
                    let sslmodes = driver_sslmode_pairs(raw);
                    let kind = if direct || cb_require {
                        "gate_refuses_tls_driver_reads_direct_or_channel_binding_require"
                    } else if sslmodes >= 2 {
                        "repeated_sslmode_gate_refuses_if_ANY_asks_for_tls_driver_takes_the_last"
                    } else {
                        "OVERREFUSAL_gate_refuses_tls_but_the_driver_would_not_require_it"
                    };
                    self.note(
                        kind,
                        raw,
                        format!("driver mode {:?}", driver.get_ssl_mode()),
                    );
                }
                (Gate::Accepts, false) => {
                    if direct {
                        self.note(
                            "gap_gate_accepts_sslnegotiation_direct_the_driver_fails_closed_at_the_dial",
                            raw,
                            String::new(),
                        );
                    }
                    if cb_require {
                        self.note(
                            "gap_gate_accepts_channel_binding_require_the_driver_fails_closed_at_the_auth",
                            raw,
                            String::new(),
                        );
                    }
                }
                (Gate::TlsRefusal, true) => {}
            }
            // the dial strings of the pools keep the operator's settings (user, password bytes, dbname, hosts, ports, TLS mode,
            // application name) and are read by the driver
            if verdict == Gate::Accepts {
                self.check_dials(raw, driver);
            }
        } else {
            // not a URL: the .NET reading. The gate is the rule of the adapter, the product's in-tree rule is the same function
            // (`refuse_tls_requirement_in`); the question is only whether a TLS request is ever swallowed
            let lower = raw.to_ascii_lowercase();
            let asks = lower.contains("sslmode=require")
                || lower.contains("ssl mode=require")
                || lower.contains("sslmode=verify")
                || lower.contains("encrypt=true")
                || lower.contains("encrypt=strict");
            if asks && verdict == Gate::Accepts {
                self.note(
                    "dotnet_text_asks_for_tls_and_the_gate_accepts",
                    raw,
                    String::new(),
                );
            }
        }
    }

    fn check_dials(&mut self, raw: &str, driver: &Config) {
        let Ok(config) = PgConfig::new(raw, 1) else {
            return;
        };
        let guarded = config.clone().with_socket_guard(SocketGuard::production());
        let bounded = config
            .clone()
            .with_statement_timeout(Duration::from_secs(15))
            .with_lock_timeout(Duration::from_secs(2));
        let both = bounded.clone().with_socket_guard(SocketGuard::production());
        for (what, dialled) in [
            ("guard", guarded.dial_url()),
            ("bounds", bounded.dial_string()),
            ("both", both.dial_url()),
        ] {
            let dial = match dialled {
                Ok(d) => d,
                Err(_) => {
                    if what != "guard" && driver.get_options().is_none() {
                        self.note(
                            "dial_string_refuses_bounds_but_the_driver_sees_no_options",
                            raw,
                            what.to_string(),
                        );
                    }
                    continue;
                }
            };
            let Ok(parsed) = dial.parse::<Config>() else {
                self.note(
                    "dial_refused_by_the_driver",
                    raw,
                    format!("{what}: {}", short(&dial)),
                );
                continue;
            };
            let view = |c: &Config| {
                format!(
                    "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
                    c.get_user(),
                    c.get_password(),
                    c.get_dbname(),
                    c.get_application_name(),
                    c.get_ssl_mode(),
                    c.get_ssl_negotiation(),
                    c.get_hosts(),
                    c.get_ports(),
                    c.get_connect_timeout(),
                    c.get_target_session_attrs(),
                    c.get_channel_binding(),
                    c.get_load_balance_hosts(),
                )
            };
            if view(&parsed) != view(driver) {
                self.note(
                    "operator_setting_changed_by_the_dial_string",
                    raw,
                    format!(
                        "{what}: {} was {} now {}",
                        short(&dial),
                        view(driver),
                        view(&parsed)
                    ),
                );
            }
            // the TLS mode is never changed by anything the pool adds
            if parsed.get_ssl_mode() != driver.get_ssl_mode() {
                self.note(
                    "SAFETY_ssl_mode_changed_by_the_dial_string",
                    raw,
                    what.to_string(),
                );
            }
            // an operator's `options` is never touched
            if driver.get_options().is_some() && parsed.get_options() != driver.get_options() {
                self.note("operator_options_touched", raw, what.to_string());
            }
        }
    }
}

fn run(corpus_strings: &[String]) -> Report {
    let mut report = Report::default();
    for raw in corpus_strings {
        report.check(raw);
    }
    report
}

fn print(report: &Report) {
    eprintln!(
        "qa_pg2c7 corpus | {} strings, {} URLs read by the driver, {} TLS refusals by the gate",
        report.seen, report.driver_ok, report.gate_tls_refusals
    );
    for (kind, items) in &report.by_kind {
        eprintln!("qa_pg2c7 corpus | {kind}: {}", items.len());
        for example in items.iter().take(6) {
            eprintln!("qa_pg2c7 corpus |     {example}");
        }
    }
}

#[test]
fn qa_pg2c7_the_tls_gate_and_the_dial_strings_agree_with_the_driver_over_the_adversarial_corpus() {
    let mut strings = corpus();
    let seeds: Vec<String> = strings.iter().step_by(53).cloned().collect();
    let extra = std::env::var("QAPG2C7_MUTATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20_000);
    strings.extend(mutations(&seeds, extra));
    let started = Instant::now();
    let report = run(&strings);
    eprintln!("qa_pg2c7 corpus | took {:?}", started.elapsed());
    print(&report);
    let unsafe_findings: Vec<_> = report
        .by_kind
        .iter()
        .filter(|(kind, _)| kind.starts_with("SAFETY"))
        .collect();
    assert!(
        unsafe_findings.is_empty(),
        "TLS safety: {unsafe_findings:#?}"
    );
    let broken: Vec<_> = report
        .by_kind
        .iter()
        .filter(|(kind, _)| {
            matches!(
                **kind,
                "dial_refused_by_the_driver"
                    | "operator_setting_changed_by_the_dial_string"
                    | "operator_options_touched"
                    | "dial_string_refuses_bounds_but_the_driver_sees_no_options"
                    | "driver_refuses_the_url_but_the_dial_string_is_readable"
            )
        })
        .collect();
    assert!(broken.is_empty(), "dial strings: {broken:#?}");
}

/// Strings of 1 MiB in the shapes a quadratic implementation would choke on: the work stays linear and nothing panics or hangs.
#[test]
fn qa_pg2c7_a_one_mebibyte_string_costs_linear_time_and_never_panics() {
    let mib = 1024 * 1024;
    let shapes: Vec<(&str, String)> = vec![
        (
            "many pairs",
            format!("postgres://u:p@h/db?{}", "a=1&".repeat(mib / 4)),
        ),
        (
            "many empty keys",
            format!("postgres://u:p@h/db?{}", "&".repeat(mib)),
        ),
        (
            "many percents",
            format!("postgres://u:p@h/db?x={}", "%".repeat(mib)),
        ),
        (
            "many encoded",
            format!("postgres://u:p@h/db?x={}", "%41".repeat(mib / 3)),
        ),
        (
            "many hosts",
            format!("postgres://u:p@{}/db", "h,".repeat(mib / 2)),
        ),
        (
            "many ats",
            format!("postgres://{}h/db", "u@".repeat(mib / 2)),
        ),
        (
            "many questions",
            format!("postgres://u:p@h/db?{}", "?".repeat(mib)),
        ),
        (
            "many hashes",
            format!("postgres://u:p@h/db?x=1{}", "#".repeat(mib)),
        ),
        (
            "long password",
            format!("postgres://u:{}@h/db", "p".repeat(mib)),
        ),
        (
            "long key",
            format!("postgres://u:p@h/db?{}=1", "k".repeat(mib)),
        ),
        (
            "long sslmode value",
            format!("postgres://u:p@h/db?sslmode={}", "x".repeat(mib)),
        ),
        (
            "late sslmode",
            format!(
                "postgres://u:p@h/db?{}sslmode=require",
                "a=1&".repeat(mib / 4)
            ),
        ),
        (
            "dotnet many",
            format!(
                "Host=h;Database=d;Username=u;Password={}",
                "p;".repeat(mib / 2)
            ),
        ),
        (
            "kv many words",
            format!("host=h dbname=d user=u {}", "a=1 ".repeat(mib / 4)),
        ),
        (
            "kv many quotes",
            format!(
                "host=h dbname=d user=u password='{}'",
                "\\'".repeat(mib / 2)
            ),
        ),
    ];
    for (name, raw) in shapes {
        assert!(raw.len() >= mib / 2, "{name} is large");
        let started = Instant::now();
        let verdict = gate(&raw);
        let mut dials = 0;
        if let Ok(config) = PgConfig::new(&raw, 1) {
            let both = config
                .with_socket_guard(SocketGuard::production())
                .with_statement_timeout(Duration::from_secs(15))
                .with_lock_timeout(Duration::from_secs(2));
            if both.dial_url().is_ok() {
                dials += 1;
            }
        }
        let _ = guarded_config(&raw);
        let _ = repository_pool_config(&raw, 10);
        let elapsed = started.elapsed();
        eprintln!(
            "qa_pg2c7 1MiB | {name:<20} {:>8} bytes: gate {verdict:?}, dials {dials}, {elapsed:?}",
            raw.len()
        );
        // no wall-clock assertion (rulebook: no wall-clock-threshold test in the suite): the elapsed time is printed above; a quadratic
        // scan of 1 MiB would run for minutes and the tier's own timeout would stop it. The property asserted is that nothing panics.
        let _ = elapsed;
    }
}

/// A string the driver cannot read: passed through untouched, and the FIRST failure is the driver's, without the password.
#[tokio::test]
async fn qa_pg2c7_an_unreadable_url_is_untouched_and_its_first_failure_never_echoes_the_password() {
    let secret = "S3cr3tPassw0rd";
    let unreadable = [
        format!("postgres://u:{secret}@h/db?novalue"),
        format!("postgres://u:{secret}@[::1/db"),
        format!("postgres://u:{secret}@h/db?a=1&b"),
        format!("postgres://u:{secret}@h/db?%ff=1"),
        format!("postgres://u:{secret}@h:notaport/db"),
        format!("postgres://u:{secret}@h/db?sslmode=bogus"),
        format!("postgres://u:{secret}@h/db?connect_timeout=x"),
        format!("postgres://u:{secret}@h/db?unknown_key=1"),
        format!("postgres://u%ff:{secret}@h/db"),
        format!("postgres://u:{secret}@h/db%ff"),
        format!("postgres://u:{secret}@h,[::1/db"),
    ];
    for raw in unreadable {
        let driver_error = raw.parse::<Config>().expect_err("the driver refuses it");
        let driver_text = format!("{driver_error} / {driver_error:?}");
        assert!(
            !driver_text.contains(secret),
            "the driver itself echoes: {driver_text}"
        );
        let config = match PgConfig::new(&raw, 1) {
            Ok(config) => config,
            Err(e) => {
                // an unknown `sslmode` value is read as a TLS request (not run in clear on a guess): refused at the configuration
                let text = format!("{e} / {e:?}");
                assert!(
                    !text.contains(secret),
                    "the configuration error echoes the password: {text}"
                );
                eprintln!(
                    "qa_pg2c7 unreadable | {}: refused at the configuration (TLS rule), no password in the text",
                    short(&raw.replace(secret, "<pw>"))
                );
                assert!(e.is_tls_refusal());
                continue;
            }
        };
        let dial = config
            .clone()
            .with_socket_guard(SocketGuard::production())
            .with_statement_timeout(Duration::from_secs(15))
            .with_lock_timeout(Duration::from_secs(2))
            .dial_url();
        let conn_url_reads_it = dial.as_ref().is_ok_and(|d| d != &raw);
        eprintln!(
            "qa_pg2c7 unreadable | {}: pool changed the string: {conn_url_reads_it}",
            short(&raw.replace(secret, "<pw>"))
        );
        if let Ok(dial) = &dial {
            assert!(
                dial.parse::<Config>().is_err(),
                "the string the pool dials for an unreadable URL must stay unreadable (never silently repaired): {dial}"
            );
        }
        // the product's own configuration and the pool: the failure at the first dial
        if let Ok(pool_config) = repository_pool_config(&raw, 4) {
            let pool = vezha_adapter_postgres::PgPool::build(&pool_config).expect("a lazy pool");
            let failure = pool.get().await;
            let text = match failure {
                Ok(_) => panic!("no connection from an unreadable URL"),
                Err(e) => format!("{e} / {e:?}"),
            };
            assert!(
                !text.contains(secret),
                "the pool's refusal echoes the password: {text}"
            );
            eprintln!("qa_pg2c7 unreadable |    first failure: {}", short(&text));
        }
        let _ = guarded_config(&raw);
        // the in-tree pool's failure path
        let err = crate::pg_pool::connect_postgres_within(&raw, "qa", Duration::from_secs(2)).await;
        let text = match err {
            Ok(_) => panic!("connected with an unreadable URL"),
            Err(e) => format!("{e} / {e:?} / {e:#}"),
        };
        assert!(
            !text.contains(secret),
            "the in-tree connect error echoes the password: {text}"
        );
    }
}

/// The operator's own `options` win as a whole: what each pool sends, and what it does NOT, string by string.
#[test]
fn qa_pg2c7_an_operators_options_win_as_a_whole_and_the_kernel_guard_is_still_set() {
    let raw = "postgres://u:p@h/db?options=-c%20search_path%3Dx";
    let control: Config = raw.parse().unwrap();
    assert_eq!(control.get_options(), Some("-c search_path=x"));
    // the repositories' pools: bounds refused, fallback to no bounds, the kernel guard kept, no server-side keepalive
    for (name, built) in [
        ("directory", repository_pool_config(raw, 10)),
        ("account", account_pool_config(raw, 10)),
        ("favourites", favorites_pool_config(raw, 10)),
        ("notification", notification_pool_config(raw, 10)),
    ] {
        let config = built.expect("the pool still starts");
        let dial = config.dial_url().expect("a dial string");
        let parsed: Config = dial.parse().expect("readable");
        eprintln!("qa_pg2c7 options | {name}: dial {dial}");
        assert_eq!(
            parsed.get_options(),
            Some("-c search_path=x"),
            "{name}: the operator's options, verbatim"
        );
        assert!(
            !parsed.get_options().unwrap().contains("statement_timeout"),
            "{name}: no statement bound for an operator's options"
        );
        assert_eq!(
            parsed.get_tcp_user_timeout().copied(),
            Some(Duration::from_secs(30)),
            "{name}: the kernel guard is still set"
        );
        assert_eq!(
            parsed.get_keepalives_idle(),
            Duration::from_secs(10),
            "{name}"
        );
    }
    // the in-tree pool
    let in_tree = guarded_config(raw).unwrap();
    assert_eq!(in_tree.get_options(), Some("-c search_path=x"));
    assert_eq!(
        in_tree.get_tcp_user_timeout().copied(),
        Some(Duration::from_secs(30))
    );
    // an operator's options spelled with an encoded key or by an upper-case key
    let encoded = "postgres://u:p@h/db?%6Fptions=-c%20search_path%3Dx";
    let in_tree = guarded_config(encoded).unwrap();
    assert_eq!(in_tree.get_options(), Some("-c search_path=x"));
}

/// What the operator sees from the IN-TREE pool (the business pool, `connect_postgres_within`) when the server refuses the startup
/// `options` (a pooler that does not take them, a server that does not know `tcp_user_timeout`). `QAPG2C7_FAKE_URL` is the fake server.
#[tokio::test]
#[ignore = "needs the fake server of the QA (QAPG2C7_FAKE_URL)"]
async fn qa_pg2c7_real_netfault_fake_server_refuses_the_startup_options_what_the_in_tree_pool_says()
{
    let url = std::env::var("QAPG2C7_FAKE_URL").expect("QAPG2C7_FAKE_URL");
    let started = Instant::now();
    let failure =
        crate::pg_pool::connect_postgres_within(&url, "business", Duration::from_secs(5)).await;
    let text = match failure {
        Ok(_) => "CONNECTED".to_string(),
        Err(e) => format!("{e:#} | {e:?}"),
    };
    eprintln!(
        "qa_pg2c7 fake | in-tree after {:.3}s: {text}",
        started.elapsed().as_secs_f64()
    );
}

/// The second line of defence of the TLS gate, against a real server: the gate (`PgConfig::new`) refuses `sslmode=require`; for the
/// requirements it does NOT read in the URL form (`sslnegotiation=direct`, `channel_binding=require`, an unknown spelling) the DRIVER
/// must fail the connect, never run in clear. `prefer` and `disable` connect (the control).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c7_the_driver_fails_closed_for_the_tls_requirements_the_url_gate_does_not_read() {
    let base = std::env::var("VEZHA_TEST_DATABASE_URL").expect("VEZHA_TEST_DATABASE_URL");
    let base = base.split('?').next().unwrap().to_string();
    // `Some(b)`: asserted. `None`: OBSERVED only. VEZHA-35 PG2c-8 (rulebook 701.1, F-2 of this QA closed): `sslnegotiation=direct` without
    // `sslmode=require` was run in clear by this driver version (the three `None` rows below were `None`: connected, observed only); it is
    // now refused before the dial by the gate and by the in-tree normaliser, so the three rows are ASSERTED `Some(false)` (the gate refuses
    // and the in-tree connect fails), and `sslnegotiation=postgres` stays connected.
    for (query, expectation) in [
        ("sslmode=disable", Some(true)),
        ("sslmode=prefer", Some(true)),
        ("sslmode=require", Some(false)),
        ("ssl%6Dode=require", Some(false)),
        ("sslmode=%72equire", Some(false)),
        ("sslmode=disable&sslmode=require", Some(false)),
        ("sslmode=require&sslmode=disable", Some(true)),
        ("sslnegotiation=direct&sslmode=require", Some(false)),
        ("sslnegotiation=direct", Some(false)),
        ("sslnegotiation=direct&sslmode=disable", Some(false)),
        ("sslnegotiation=direct&sslmode=prefer", Some(false)),
        ("sslnegotiation=postgres", Some(true)),
        ("channel_binding=require", Some(false)),
        ("channel_binding=prefer", Some(true)),
    ] {
        let url = format!("{base}?{query}");
        let gate = PgConfig::new(&url, 1);
        let in_tree =
            crate::pg_pool::connect_postgres_within(&url, "qa", Duration::from_secs(5)).await;
        eprintln!(
            "qa_pg2c7 tls | {query:<45} gate: {:<8} driver(in-tree connect): {}",
            if gate.is_ok() { "accepts" } else { "REFUSES" },
            match &in_tree {
                Ok(_) => "CONNECTED (clear)".to_string(),
                Err(e) => format!("fails: {e:#}"),
            }
        );
        if query.contains("sslnegotiation=direct") {
            assert!(
                gate.as_ref().is_err_and(|e| e.is_tls_refusal()),
                "{query}: the gate refuses a negotiation this build cannot run, as a TLS refusal"
            );
        }
        if let Some(should_connect) = expectation {
            assert_eq!(
                in_tree.is_ok(),
                should_connect,
                "{query}: the driver {} a connection the operator's string asks to be encrypted",
                if in_tree.is_ok() { "opened" } else { "refused" }
            );
        }
    }
}

/// Measurement, not an assertion (`--ignored --nocapture`): the same shapes at 256 KiB, 1 MiB and 4 MiB; a linear parse takes 4x
/// from one size to the next, a quadratic one 16x.
#[test]
#[ignore = "a measurement of scaling (prints), run by hand"]
fn qa_pg2c7_real_netfault_scaling_lab_prints_the_time_of_the_pool_functions_at_three_sizes() {
    for (name, make) in [
        (
            "many pairs",
            (|n: usize| format!("postgres://u:p@h/db?{}", "a=1&".repeat(n / 4)))
                as fn(usize) -> String,
        ),
        ("many hosts", |n| {
            format!("postgres://u:p@{}/db", "h,".repeat(n / 2))
        }),
        ("many ats", |n| {
            format!("postgres://{}h/db", "u@".repeat(n / 2))
        }),
        ("late sslmode", |n| {
            format!(
                "postgres://u:p@h/db?{}sslmode=disable",
                "a=1&".repeat(n / 4)
            )
        }),
        ("kv many words", |n| {
            format!("host=h dbname=d user=u {}", "a=1 ".repeat(n / 4))
        }),
    ] {
        let mut previous: Option<Duration> = None;
        for size in [256 * 1024, 1024 * 1024, 4 * 1024 * 1024] {
            let raw = make(size);
            let started = Instant::now();
            let _ = gate(&raw);
            if let Ok(config) = PgConfig::new(&raw, 1) {
                let _ = config
                    .with_socket_guard(SocketGuard::production())
                    .with_statement_timeout(Duration::from_secs(15))
                    .with_lock_timeout(Duration::from_secs(2))
                    .dial_url();
            }
            let _ = guarded_config(&raw);
            let took = started.elapsed();
            eprintln!(
                "qa_pg2c7 scaling | {name:<14} {:>8} KiB: {took:?}{}",
                size / 1024,
                previous.map_or(String::new(), |p| format!(
                    "  (x{:.1} of the previous size)",
                    took.as_secs_f64() / p.as_secs_f64()
                ))
            );
            previous = Some(took);
        }
    }
}
