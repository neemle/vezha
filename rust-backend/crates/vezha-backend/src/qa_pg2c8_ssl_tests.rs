//! VEZHA-35 PG2c-8 QA (plain tier): `sslnegotiation` held against the DRIVER's own reading of the string, in every shape the QA could
//! think of, in every entry point that reads a connection string, and the enumeration of the places that connect from a string.

use std::collections::BTreeSet;
use std::str::FromStr;

use tokio_postgres::Config;
use tokio_postgres::config::SslNegotiation;
use vezha_adapter_postgres::{PgConfig, refuse_ssl_negotiation_in_url};

use crate::bootstrap::config::normalize_pg_connection_string;
use crate::qa_pg2c8_tests::{CANARIES, DB, HOST, PASS, USER};

/// `(label, whole string, expected: refused?)`: the shapes of a `sslnegotiation` setting, on the semantics: refused unless the value is
/// exactly `postgres` (or the string has no such key, or the text only looks like one).
fn negotiation_shapes() -> Vec<(String, String, bool)> {
    let u = |q: &str| format!("postgres://{USER}:{PASS}@{HOST}:5432/{DB}?{q}");
    let mut v: Vec<(String, String, bool)> = Vec::new();
    let mut add = |label: &str, s: String, refused: bool| v.push((label.to_string(), s, refused));
    for (label, q, refused) in [
        ("direct", "sslnegotiation=direct", true),
        ("Direct", "sslnegotiation=Direct", true),
        ("DIRECT", "sslnegotiation=DIRECT", true),
        ("encoded value", "sslnegotiation=%64irect", true),
        (
            "fully encoded value",
            "sslnegotiation=%64%69%72%65%63%74",
            true,
        ),
        ("trailing space (encoded)", "sslnegotiation=direct%20", true),
        ("leading space (encoded)", "sslnegotiation=%20direct", true),
        (
            "trailing newline (encoded)",
            "sslnegotiation=direct%0A",
            true,
        ),
        ("trailing tab (encoded)", "sslnegotiation=direct%09", true),
        ("NUL after value", "sslnegotiation=direct%00", true),
        ("empty value", "sslnegotiation=", true),
        ("blank value", "sslnegotiation=%20", true),
        ("Postgres mixed case value", "sslnegotiation=Postgres", true),
        ("POSTGRES upper case value", "sslnegotiation=POSTGRES", true),
        (
            "postgres with trailing space",
            "sslnegotiation=postgres%20",
            true,
        ),
        ("postgres with NUL", "sslnegotiation=postgres%00", true),
        ("unknown value", "sslnegotiation=tls", true),
        ("mixed case key", "SslNegotiation=direct", true),
        ("upper case key", "SSLNEGOTIATION=direct", true),
        ("encoded key letter", "ssl%6Eegotiation=direct", true),
        (
            "encoded first letter of key",
            "%73slnegotiation=direct",
            true,
        ),
        (
            "encoded whole key",
            "%73%73%6C%6E%65%67%6F%74%69%61%74%69%6F%6E=direct",
            true,
        ),
        (
            "repeated postgres then direct",
            "sslnegotiation=postgres&sslnegotiation=direct",
            true,
        ),
        (
            "repeated direct then postgres",
            "sslnegotiation=direct&sslnegotiation=postgres",
            true,
        ),
        (
            "repeated with mixed key case",
            "sslnegotiation=postgres&SslNegotiation=direct",
            true,
        ),
        (
            "repeated with encoded key",
            "sslnegotiation=postgres&ssl%6Eegotiation=direct",
            true,
        ),
        (
            "direct with sslmode=disable",
            "sslnegotiation=direct&sslmode=disable",
            true,
        ),
        (
            "direct with sslmode=prefer first",
            "sslmode=prefer&sslnegotiation=direct",
            true,
        ),
        (
            "direct with sslmode=require",
            "sslmode=require&sslnegotiation=direct",
            true,
        ),
        (
            "after application_name",
            "application_name=a&sslnegotiation=direct",
            true,
        ),
        (
            "after an options value",
            "options=-c%20x%3D1&sslnegotiation=direct",
            true,
        ),
        ("trailing ampersand", "sslnegotiation=direct&", true),
        ("leading ampersand", "&sslnegotiation=direct", true),
        ("double ampersand", "x=1&&sslnegotiation=direct", true),
        (
            "direct then a fragment text",
            "sslnegotiation=direct#x",
            true,
        ),
        ("plus sign value", "sslnegotiation=direct%2B", true),
        ("postgres", "sslnegotiation=postgres", false),
        (
            "postgres twice",
            "sslnegotiation=postgres&sslnegotiation=postgres",
            false,
        ),
        ("postgres encoded key", "ssl%6Eegotiation=postgres", false),
        (
            "postgres with sslmode=disable",
            "sslmode=disable&sslnegotiation=postgres",
            false,
        ),
        ("no key at all", "sslmode=disable", false),
        (
            "the text in another value",
            "application_name=sslnegotiation%3Ddirect",
            false,
        ),
        (
            "the text in options (a server setting, not a key)",
            "options=-c%20sslnegotiation%3Ddirect",
            false,
        ),
        (
            "the text after a second ? in a value",
            "x=1?sslnegotiation=direct",
            false,
        ),
        ("a longer key", "sslnegotiations=direct", false),
        ("a prefixed key", "xsslnegotiation=direct", false),
    ] {
        add(label, u(q), refused);
    }
    add(
        "postgresql scheme",
        format!("postgresql://{USER}:{PASS}@{HOST}/{DB}?sslnegotiation=direct"),
        true,
    );
    add(
        "multi host",
        format!("postgres://{USER}:{PASS}@{HOST}:1,{HOST}:2/{DB}?sslnegotiation=direct"),
        true,
    );
    add(
        "no port, no db",
        format!("postgres://{USER}:{PASS}@{HOST}?sslnegotiation=direct"),
        true,
    );
    add(
        "ipv6 host",
        format!("postgres://{USER}:{PASS}@[::1]:5432/{DB}?sslnegotiation=direct"),
        true,
    );
    add(
        "password with the text",
        format!("postgres://{USER}:sslnegotiation%3Ddirect@{HOST}/{DB}"),
        false,
    );
    add(
        "password with a raw ? and the text",
        format!("postgres://{USER}:p?sslnegotiation=direct@{HOST}/{DB}"),
        false,
    );
    add(
        "database path with the text",
        format!("postgres://{USER}:{PASS}@{HOST}/sslnegotiation=direct"),
        false,
    );
    v
}

fn assert_text_is_safe(label: &str, text: &str) {
    for canary in CANARIES {
        assert!(
            !text.contains(canary),
            "{label}: the text holds {canary}: {text}"
        );
    }
    for value in ["direct", "Direct", "DIRECT"] {
        assert!(
            !text.contains(value),
            "{label}: the text holds the value {value}: {text}"
        );
    }
}

#[test]
fn qa_pg2c8_sslnegotiation_hand_corpus_is_refused_or_accepted_by_every_entry_point_alike() {
    let shapes = negotiation_shapes();
    assert!(shapes.len() >= 40, "{}", shapes.len());
    let mut driver_direct = 0;
    for (label, raw, refused) in shapes {
        let adapter = PgConfig::new(&raw, 1);
        let in_tree = normalize_pg_connection_string(&raw);
        let rule = refuse_ssl_negotiation_in_url(&raw);
        eprintln!(
            "qa_pg2c8 sslnegotiation | {label:<52} adapter:{:<8} in-tree:{:<8} rule:{:<8}",
            if adapter.is_err() {
                "REFUSED"
            } else {
                "accepted"
            },
            if in_tree.is_err() {
                "REFUSED"
            } else {
                "accepted"
            },
            if rule.is_err() { "REFUSED" } else { "accepted" }
        );
        assert_eq!(adapter.is_err(), refused, "{label}: PgConfig::new");
        assert_eq!(in_tree.is_err(), refused, "{label}: the in-tree normaliser");
        assert_eq!(
            rule.is_err(),
            refused,
            "{label}: refuse_ssl_negotiation_in_url"
        );
        if let Err(e) = &adapter {
            assert!(e.is_tls_refusal(), "{label}: a typed refusal");
            assert_text_is_safe(label.as_str(), &format!("{e} {e:?}"));
        }
        if let Err(e) = &in_tree {
            assert_text_is_safe(label.as_str(), &format!("{e:#} {e:?}"));
        }
        if let Err(e) = &rule {
            assert!(e.is_tls_refusal(), "{label}");
            assert_text_is_safe(label.as_str(), &format!("{e} {e:?}"));
        }
        // the safety property against the driver: whatever the driver reads as `direct` is refused
        if let Ok(cfg) = Config::from_str(&raw)
            && cfg.get_ssl_negotiation() == SslNegotiation::Direct
        {
            driver_direct += 1;
            assert!(
                refused,
                "{label}: the driver reads sslnegotiation=direct and the gate accepts"
            );
        }
    }
    assert!(driver_direct >= 10, "{driver_direct}");
}

/// The forms that are NOT URLs: the keyword/value form and the .NET form, in the two normalisers. A libpq key/value string is not a form
/// either normaliser reads (it falls into the .NET reader); whatever they make of it, the dial string must hold no `sslnegotiation`.
#[test]
fn qa_pg2c8_sslnegotiation_in_the_non_url_forms_never_reaches_the_dial() {
    for (label, raw) in [
        (
            "kv direct",
            format!("host={HOST} dbname={DB} user={USER} password={PASS} sslnegotiation=direct"),
        ),
        (
            "kv postgres",
            format!("host={HOST} dbname={DB} user={USER} password={PASS} sslnegotiation=postgres"),
        ),
        (
            "kv quoted",
            format!("host={HOST} dbname={DB} user={USER} password={PASS} sslnegotiation='direct'"),
        ),
        (
            "kv in options",
            format!(
                "host={HOST} dbname={DB} user={USER} password={PASS} options='-c sslnegotiation=direct'"
            ),
        ),
        (
            "dotnet sslnegotiation key",
            format!(
                "Host={HOST};Database={DB};Username={USER};Password={PASS};sslnegotiation=direct"
            ),
        ),
        (
            "dotnet SSL Negotiation=Direct",
            format!(
                "Host={HOST};Database={DB};Username={USER};Password={PASS};SSL Negotiation=Direct"
            ),
        ),
        (
            "dotnet SslNegotiation=Postgres",
            format!(
                "Host={HOST};Database={DB};Username={USER};Password={PASS};SslNegotiation=Postgres"
            ),
        ),
        (
            "mixed case scheme",
            format!("Postgres://{USER}:{PASS}@{HOST}/{DB}?sslnegotiation=direct"),
        ),
        (
            "leading space",
            format!(" postgres://{USER}:{PASS}@{HOST}/{DB}?sslnegotiation=direct"),
        ),
        (
            "trailing space after value",
            format!("postgres://{USER}:{PASS}@{HOST}/{DB}?sslnegotiation=direct "),
        ),
    ] {
        let adapter = PgConfig::new(&raw, 1);
        let in_tree = normalize_pg_connection_string(&raw);
        for (who, dial) in [
            (
                "adapter",
                adapter.as_ref().ok().map(|c| c.dial_url().unwrap()),
            ),
            ("in-tree", in_tree.as_ref().ok().cloned()),
        ] {
            let Some(dial) = dial else { continue };
            let driver = Config::from_str(&dial);
            let direct = driver
                .as_ref()
                .is_ok_and(|c| c.get_ssl_negotiation() == SslNegotiation::Direct);
            eprintln!(
                "qa_pg2c8 sslnegotiation non-url | {label:<34} {who:<8} dial accepted by driver: {:<5} reads direct: {direct}",
                driver.is_ok()
            );
            assert!(
                !direct,
                "{label}: the {who} dial string reaches the driver as sslnegotiation=direct"
            );
        }
        for e in [
            adapter.err().map(|e| format!("{e} {e:?}")),
            in_tree.err().map(|e| format!("{e:#} {e:?}")),
        ]
        .into_iter()
        .flatten()
        {
            assert_text_is_safe(label, &e);
        }
    }
}

/// A product of key and value spellings over prefixes, with the driver as the oracle: every string the driver reads as
/// `sslnegotiation=direct` is refused by every entry point, and the over-refusal (refused, the driver would read `postgres` or refuse
/// itself) is counted.
#[test]
fn qa_pg2c8_sslnegotiation_product_corpus_against_the_driver() {
    let keys = [
        "sslnegotiation",
        "SslNegotiation",
        "SSLNEGOTIATION",
        "ssl%6Eegotiation",
        "%73slnegotiation",
        "ssl%4Eegotiation",
        "ssl_negotiation",
        "ssl-negotiation",
        "%20sslnegotiation",
        "sslnegotiation%20",
        "sslnegotiation%00",
        "sslnegotiation%3D",
        "sslnegotiatio%6E",
    ];
    let values = [
        "direct",
        "Direct",
        "postgres",
        "Postgres",
        "",
        "%64irect",
        "direct%20",
        "%20direct",
        "direct%00",
        "direct+",
        "+direct",
        "d%69rect",
        "dire%63t",
        "direct%2B",
        "postgres%00",
        "post%67res",
        "tls",
    ];
    let prefixes = [
        String::new(),
        "sslmode=disable&".to_string(),
        "sslmode=prefer&".to_string(),
        "application_name=a&".to_string(),
        "options=-c%20work_mem%3D1MB&".to_string(),
        "x=1&&".to_string(),
        "sslnegotiation=postgres&".to_string(),
        "SSLNEGOTIATION=postgres&".to_string(),
    ];
    let suffixes = [
        "",
        "&",
        "&sslmode=disable",
        "&sslnegotiation=postgres",
        "&sslnegotiation=direct",
    ];
    let hosts = ["h", "h1,h2", "h:5432", "[::1]:5432", ""];
    let (mut total, mut driver_direct, mut over_refused, mut unreadable) = (0u32, 0u32, 0u32, 0u32);
    for scheme in ["postgres", "postgresql"] {
        for host in hosts {
            for prefix in &prefixes {
                for key in keys {
                    for value in values {
                        for suffix in suffixes {
                            let raw = format!(
                                "{scheme}://{USER}:{PASS}@{host}/{DB}?{prefix}{key}={value}{suffix}"
                            );
                            total += 1;
                            let driver = Config::from_str(&raw);
                            let direct = driver
                                .as_ref()
                                .is_ok_and(|c| c.get_ssl_negotiation() == SslNegotiation::Direct);
                            let adapter = PgConfig::new(&raw, 1).is_err();
                            let in_tree = normalize_pg_connection_string(&raw).is_err();
                            let rule = refuse_ssl_negotiation_in_url(&raw).is_err();
                            if direct {
                                driver_direct += 1;
                                assert!(
                                    adapter && in_tree && rule,
                                    "the driver reads direct and a gate accepts: adapter refused {adapter}, in-tree refused {in_tree}, rule refused {rule}: {}",
                                    raw.replace(PASS, "<pw>")
                                );
                            } else if driver.is_err() {
                                unreadable += 1;
                            } else if adapter {
                                over_refused += 1;
                            }
                            assert_eq!(in_tree, rule, "{}", raw.replace(PASS, "<pw>"));
                        }
                    }
                }
            }
        }
    }
    eprintln!(
        "qa_pg2c8 sslnegotiation product: {total} strings, {driver_direct} read as direct by the driver (all refused), {unreadable} the driver refuses itself, {over_refused} refused although the driver reads them as postgres or ignores them"
    );
    assert!(
        total > 20_000 && driver_direct > 500,
        "{total} {driver_direct}"
    );
}

/// Every place of the production sources that makes a connection to the database from a string is listed, so a new one is a decision (the
/// gate of the string must be on its path). The two choke points: the adapter's `Conn::establish(url)` over a `PgConfig::dial_url` (a
/// `PgConfig` is only built by `PgConfig::new`, whose normaliser is the gate), and the in-tree pool's `connect_postgres_within` over
/// `normalize_pg_connection_string`.
#[test]
fn qa_pg2c8_every_place_that_connects_from_a_string_is_known_and_behind_the_gate() {
    use std::path::Path;
    fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("a source directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                let name = path.file_name().unwrap().to_string_lossy().to_string();
                if name != "tests" && name != "target" {
                    walk(&path, out);
                }
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for krate in std::fs::read_dir(&crates).expect("the crates") {
        let src = krate.expect("a crate").path().join("src");
        if src.is_dir() {
            walk(&src, &mut files);
        }
    }
    assert!(files.len() > 200, "{}", files.len());
    const PRIMITIVES: [&str; 7] = [
        "::establish(",
        "tokio_postgres::connect(",
        ".connect(NoTls)",
        ".connect(tokio_postgres::NoTls)",
        "parse::<tokio_postgres::Config>",
        ": tokio_postgres::Config = ",
        "Config::from_str(",
    ];
    let mut found: BTreeSet<String> = BTreeSet::new();
    for file in files {
        let name = file.file_name().unwrap().to_string_lossy().to_string();
        let path_text = file.to_string_lossy().replace('\\', "/");
        if path_text.contains("_tests/")
            || path_text.contains("/tests/")
            || name.contains("test")
            || name.contains("harness")
            || name.contains("fixture")
            || name.contains("characterization")
            || name.starts_with("fake_")
            || name.starts_with("qa_")
        {
            continue;
        }
        let text = std::fs::read_to_string(&file).expect("source");
        // production text only: up to the first `#[cfg(test)]`
        let production = &text[..crate::source_corpus::production_end(&text)];
        let relative = file
            .strip_prefix(&crates)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        for primitive in PRIMITIVES {
            if production.contains(primitive) {
                found.insert(format!("{relative} :: {primitive}"));
            }
        }
    }
    let expected: BTreeSet<String> = [
        // VEZHA-29 S-RAW-13: the audit retention's own connection of a run, dialled from `PgConfig::dial_url` (the same string the pools dial,
        // behind the same sslnegotiation and TLS refusals: `PgAuditRetention::new` fails on a string the adapter refuses)
        "vezha-adapter-postgres/src/audit_retention.rs :: ::establish(",
        // VEZHA-29 S-RAW-1b: the migrator of the Postgres adapter dials from a string too. Decision: its string is `normalize_connection_string`
        // (the same function that is the gate of `PgConfig::new`: `refuse_tls_in_url`, `sslnegotiation` included), applied BEFORE the dial
        // (`migrator::tests::the_migrator_dials_behind_the_gate_of_the_string...` pins it)
        "vezha-adapter-postgres/src/migrator.rs :: ::establish(",
        "vezha-adapter-postgres/src/pool.rs :: ::establish(",
        "vezha-backend/src/pg_pool.rs :: .connect(NoTls)",
        "vezha-backend/src/pg_pool.rs :: : tokio_postgres::Config = ",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(
        found, expected,
        "a place that connects from a string appeared or went: decide whether its string passes the sslnegotiation gate \
         (refuse_tls_in_url / refuse_ssl_negotiation_in_url), then list it"
    );
}
