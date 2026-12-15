//! VEZHA-35 PG2c-8 QA (plain tier: no server, no sleeping, no clock assertion; the one database-tier test says so): the start-up WARN
//! for the bounds an operator's connection string disables, held against the DRIVER's own reading of the string, and the `sslnegotiation`
//! refusal held against every constructor of a pool.
//!
//! The dev's tests of the WARN pin hand-written rows. This file asks the question the owner asks: "for THIS string, does the WARN say
//! exactly the bounds that are really gone from the connection the pool dials?" The truth is read from what the pool really dials:
//!
//! * the SERVER's half: the `options` the DRIVER sends (`tokio_postgres::Config::get_options` of the dial string: the last `options` key
//!   wins), read with an `options` reader written here (the server's `pg_split_opts` + `-c` / `--name=value` grammar);
//! * the CLIENT's half: what the driver reads out of the dial string (`get_tcp_user_timeout`, `get_keepalives*`).
//!
//! Every shape carries unique canary text in each component of the string (user, password, host, database, application name, an
//! `options` value), and every line the WARN writes for every shape is searched for all of them.

use std::collections::BTreeSet;
use std::str::FromStr;
use std::time::{Duration, Instant};

use tokio_postgres::Config;
use vezha_adapter_postgres::{BoundSide, DisabledBound, PgConfig, SocketGuard, disabled_bounds};

use crate::auth_db_outage_tests::capture_warnings;
use crate::bootstrap::config::{
    account_pool_config, favorites_pool_config, notification_pool_config, repository_pool_config,
    warn_in_tree_disabled_bounds, warn_repositories_disabled_bounds,
};
use crate::pg_bounds_warning::{BoundsGate, KEYS, WARNING_INTERVAL};

pub(crate) const USER: &str = "CanaryUser7f3a";
pub(crate) const PASS: &str = "CanaryPass9c1e";
pub(crate) const HOST: &str = "canaryhost4b2d.invalid";
pub(crate) const DB: &str = "canarydb6e8f";
pub(crate) const APP: &str = "canaryapp2a5c";
pub(crate) const OPTV: &str = "canaryoptv8d4b";
pub(crate) const CANARIES: [&str; 6] = [USER, PASS, HOST, DB, APP, OPTV];

/// `(label, query)` where the query is appended to a URL with a canary in every component.
fn url(query: &str) -> String {
    format!("postgres://{USER}:{PASS}@{HOST}:5432/{DB}?application_name={APP}&{query}")
}

/// One name of the server's six, or a client key, as the oracle reports it.
type Names = BTreeSet<String>;

// ---------------------------------------------------------------------------------------------------------------------------------------
// the oracle: what the connection the pool dials really has
// ---------------------------------------------------------------------------------------------------------------------------------------

/// The settings of a startup `options` text as the server reads them (`pg_split_opts`: blanks split, a backslash makes the next character
/// plain; then `-c name=value`, `-cname=value`, `--name=value`; a name is case-folded, `-` is `_`). Written independently of the reader
/// under test.
fn server_settings(options: &str) -> Vec<(String, String)> {
    let mut args: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut open = false;
    let mut it = options.chars().peekable();
    while let Some(ch) = it.next() {
        match ch {
            '\\' => {
                if let Some(next) = it.next() {
                    cur.push(next);
                    open = true;
                }
            }
            c if c.is_ascii_whitespace() => {
                if open {
                    args.push(std::mem::take(&mut cur));
                    open = false;
                }
            }
            c => {
                cur.push(c);
                open = true;
            }
        }
    }
    if open {
        args.push(cur);
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let assign = if a == "-c" {
            i += 1;
            args.get(i).cloned()
        } else if let Some(rest) = a.strip_prefix("-c") {
            Some(rest.to_string())
        } else {
            a.strip_prefix("--").map(str::to_string)
        };
        if let Some((n, v)) = assign.as_deref().and_then(|s| s.split_once('=')) {
            out.push((n.to_ascii_lowercase().replace('-', "_"), v.to_string()));
        }
        i += 1;
    }
    out
}

/// A value the SERVER reads as zero for the setting `name` (seconds for the keepalive idle and interval, milliseconds for the others, no unit
/// for the count): a number (decimal, with an optional fraction, a sign, hex) followed by an optional unit, converted to the setting's own
/// unit and rounded half to even (PG2c-9, F-3 of the PG2c-8 QA: this oracle did not convert units, and read `0.5` as non-zero where the
/// server's `rint` gives 0; the real server's own table is committed in `vezha-adapter-postgres` `bounds::tests::SERVER_TABLE`).
/// `None` for text the server would refuse.
fn server_value_is_zero(name: &str, value: &str) -> Option<bool> {
    let v = value.trim();
    let v = v.strip_prefix(['-', '+']).unwrap_or(v);
    // the unit is a known word at the end (longest first), the number what is left
    let (num, unit) = ["min", "ms", "us", "s", "h", "d"]
        .iter()
        .find_map(|u| v.strip_suffix(u).map(|n| (n.trim_end(), *u)))
        .unwrap_or((v, ""));
    let parsed = if let Some(hex) = num.strip_prefix("0x").or_else(|| num.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok().map(|n| n as f64)
    } else {
        num.parse::<f64>().ok()
    }?;
    let seconds = matches!(name, "tcp_keepalives_idle" | "tcp_keepalives_interval");
    let factor = match (unit, seconds) {
        ("", _) => 1.0,
        _ if name == "tcp_keepalives_count" => return None, // a plain number takes no unit
        ("us", false) => 1e-3,
        ("us", true) => 1e-6,
        ("ms", false) => 1.0,
        ("ms", true) => 1e-3,
        ("s", false) => 1e3,
        ("s", true) => 1.0,
        ("min", false) => 6e4,
        ("min", true) => 60.0,
        ("h", false) => 3.6e6,
        ("h", true) => 3600.0,
        ("d", false) => 8.64e7,
        ("d", true) => 86400.0,
        _ => return None,
    };
    // the server rounds to the nearest whole unit of the setting, a tie to the even one: exactly one half is 0, one and a half is 2
    Some((parsed * factor).abs() <= 0.5)
}

/// The truth for a pool config: the dial string it dials, with the operator's `options` presence read from the operator's string by the
/// driver (not by the reader under test).
fn truth_of(operator: &str, config: &PgConfig) -> (Names, Names) {
    let dial = config.dial_url().expect("a dial url");
    let mut wanted: Vec<&str> = Vec::new();
    if config.statement_timeout.is_some() {
        wanted.push("statement_timeout");
    }
    if config.lock_timeout.is_some() {
        wanted.push("lock_timeout");
    }
    wanted.extend([
        "tcp_keepalives_idle",
        "tcp_keepalives_interval",
        "tcp_keepalives_count",
        "tcp_user_timeout",
    ]);
    // VEZHA-29 S-RAW-2c: the pool's last server-side setting, lost when the operator's `options` carry another value or none
    if config.plan_cache_mode.is_some() {
        wanted.push("plan_cache_mode");
    }
    let operator_has_options = Config::from_str(operator)
        .ok()
        .is_some_and(|c| c.get_options().is_some());
    let cfg = Config::from_str(&dial)
        .unwrap_or_else(|e| panic!("the driver refuses the dial string ({e})"));
    let settings = if operator_has_options {
        cfg.get_options().map(server_settings).unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut server = Names::new();
    if operator_has_options {
        for name in wanted {
            let gone = match settings.iter().rev().find(|(n, _)| n == name) {
                None => true,
                Some((_, v)) if name == "plan_cache_mode" => !config
                    .plan_cache_mode
                    .is_some_and(|mode| v.trim().eq_ignore_ascii_case(mode.setting())),
                Some((_, v)) => server_value_is_zero(name, v).unwrap_or(false),
            };
            if gone {
                server.insert(name.to_string());
            }
        }
    }
    let mut client = Names::new();
    if cfg.get_tcp_user_timeout().is_none() {
        client.insert("tcp_user_timeout".to_string());
    }
    if cfg.get_keepalives_idle() == Duration::from_secs(2 * 60 * 60) {
        client.insert("keepalives_idle".to_string());
    }
    if cfg.get_keepalives_interval().is_none() {
        client.insert("keepalives_interval".to_string());
    }
    if cfg.get_keepalives_retries().is_none_or(|n| n == 0) {
        client.insert("keepalives_retries".to_string());
    }
    if !cfg.get_keepalives() {
        client.insert("keepalives".to_string());
    }
    (server, client)
}

fn names_of(bounds: &[DisabledBound]) -> (Names, Names) {
    let mut server = Names::new();
    let mut client = Names::new();
    for b in bounds {
        match b.side {
            BoundSide::Server => server.insert(b.name.to_string()),
            BoundSide::Client => client.insert(b.name.to_string()),
        };
    }
    (server, client)
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// the corpus
// ---------------------------------------------------------------------------------------------------------------------------------------

const ALL_SIX: &str = "-c statement_timeout=15000 -c lock_timeout=2000 -c tcp_keepalives_idle=10 -c tcp_keepalives_interval=5 -c tcp_keepalives_count=3 -c tcp_user_timeout=30000";

fn enc(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `(label, whole connection string)`. 60+ shapes of `options`, URL keys, key/value strings and schemes.
fn corpus() -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = Vec::new();
    let mut add = |label: &str, s: String| v.push((label.to_string(), s));
    let opt = |text: &str| url(&format!("options={}", enc(text)));
    add("plain url", url("sslmode=disable"));
    add(
        "zero-free url keys",
        url("tcp_user_timeout=15&keepalives_idle=20&keepalives_interval=3&keepalives_retries=2"),
    );
    add("options empty", url("options="));
    add("options one -c zero", opt("-c tcp_keepalives_idle=0"));
    add("options --name=0", opt("--tcp_user_timeout=0"));
    add("options -cname=0 no space", opt("-ctcp_user_timeout=0"));
    add(
        "options repeated -c zero",
        opt("-c tcp_keepalives_idle=0 -c tcp_keepalives_idle=0 -c tcp_keepalives_idle=0"),
    );
    add("options all six", opt(ALL_SIX));
    add(
        "options all six with -- and dashes",
        opt(
            "--statement-timeout=15s --lock-timeout=2s --tcp-keepalives-idle=10 --tcp-keepalives-interval=5 --tcp-keepalives-count=3 --tcp-user-timeout=30s",
        ),
    );
    add(
        "options all six uppercase names",
        opt(&ALL_SIX.to_uppercase()),
    );
    add(
        "options all six but statement 0ms",
        opt(&ALL_SIX.replace("statement_timeout=15000", "statement_timeout=0ms")),
    );
    add(
        "options all six but statement 0s",
        opt(&ALL_SIX.replace("statement_timeout=15000", "statement_timeout=0s")),
    );
    add(
        "options all six last wins to zero",
        opt(&format!("{ALL_SIX} -c tcp_user_timeout=0")),
    );
    add(
        "options all six last wins to non-zero",
        opt(&format!("-c tcp_user_timeout=0 {ALL_SIX}")),
    );
    add("options only statement", opt("-c statement_timeout=5s"));
    add(
        "options unrelated statement_timeout",
        opt("-c statement_timeout=30s -c search_path=public"),
    );
    add(
        "options value canary",
        opt(&format!("-c search_path={OPTV}")),
    );
    add(
        "options pct-encoded space and dash (%20 %2D)",
        url("options=%2Dc%20tcp_keepalives_idle%3D0"),
    );
    add(
        "options key percent-encoded",
        url("%6Fptions=-c%20tcp_keepalives_idle%3D0"),
    );
    add(
        "options key uppercase",
        url("OPTIONS=-c%20tcp_keepalives_idle%3D0"),
    );
    add(
        "options plus-encoded spaces",
        url("options=-c+tcp_keepalives_idle%3D0"),
    );
    add(
        "options quoted value",
        url("options=%27-c%20tcp_keepalives_idle%3D0%27"),
    );
    add(
        "options backslash-escaped space",
        url("options=-c%5C%20tcp_keepalives_idle%3D0"),
    );
    add(
        "options huge statement value",
        opt("-c statement_timeout=2147483647"),
    );
    add("options negative idle", opt("-c tcp_keepalives_idle=-1"));
    add("options hex zero", opt("-c tcp_keepalives_idle=0x0"));
    add(
        "options hex nonzero 0x10",
        opt(&format!(
            "{} -c tcp_keepalives_idle=0x10",
            ALL_SIX.replace("-c tcp_keepalives_idle=10", "")
        )),
    );
    add(
        "options fractional 0.0",
        opt(&format!(
            "{} -c tcp_keepalives_idle=0.0",
            ALL_SIX.replace("-c tcp_keepalives_idle=10", "")
        )),
    );
    add(
        "options fractional 0.4",
        opt(&format!(
            "{} -c tcp_keepalives_idle=0.4",
            ALL_SIX.replace("-c tcp_keepalives_idle=10", "")
        )),
    );
    add(
        "options fractional 0.5s statement",
        opt(&ALL_SIX.replace("statement_timeout=15000", "statement_timeout=0.5s")),
    );
    add(
        "options plus zero",
        opt(&format!(
            "{} -c tcp_keepalives_idle=+0",
            ALL_SIX.replace("-c tcp_keepalives_idle=10", "")
        )),
    );
    add(
        "options minus zero",
        opt(&format!(
            "{} -c tcp_keepalives_idle=-0",
            ALL_SIX.replace("-c tcp_keepalives_idle=10", "")
        )),
    );
    add(
        "options zero with spaced unit",
        opt(&format!(
            "{} -c tcp_keepalives_idle=0\\ min",
            ALL_SIX.replace("-c tcp_keepalives_idle=10", "")
        )),
    );
    // the two `options` keys: the driver keeps the LAST one only
    add(
        "two options: all six then work_mem (driver keeps work_mem)",
        url(&format!(
            "options={}&options={}",
            enc(ALL_SIX),
            enc("-c work_mem=1MB")
        )),
    );
    add(
        "two options: work_mem then all six (driver keeps all six)",
        url(&format!(
            "options={}&options={}",
            enc("-c work_mem=1MB"),
            enc(ALL_SIX)
        )),
    );
    add(
        "two options: zero idle then nonzero idle and the rest",
        url(&format!(
            "options={}&options={}",
            enc("-c tcp_keepalives_idle=0"),
            enc(ALL_SIX)
        )),
    );
    add(
        "two options: split halves",
        url(&format!(
            "options={}&options={}",
            enc("-c statement_timeout=15000 -c lock_timeout=2000 -c tcp_keepalives_idle=10"),
            enc("-c tcp_keepalives_interval=5 -c tcp_keepalives_count=3 -c tcp_user_timeout=30000")
        )),
    );
    add(
        "two options: encoded key second",
        url(&format!(
            "options={}&%6Fptions={}",
            enc(ALL_SIX),
            enc("-c work_mem=1MB")
        )),
    );
    // client keys
    add("keepalives=0", url("keepalives=0"));
    add("keepalives=00", url("keepalives=00"));
    add("keepalives=1", url("keepalives=1"));
    add("keepalives_idle=0", url("keepalives_idle=0"));
    add("keepalives_interval=0", url("keepalives_interval=0"));
    add("keepalives_retries=0", url("keepalives_retries=0"));
    add("tcp_user_timeout=0", url("tcp_user_timeout=0"));
    add(
        "tcp_user_timeout=-1 (the driver ignores it)",
        url("tcp_user_timeout=-1"),
    );
    add(
        "keepalives_idle=-1 (the driver ignores it)",
        url("keepalives_idle=-1"),
    );
    add(
        "keepalives_interval=-5 (the driver ignores it)",
        url("keepalives_interval=-5"),
    );
    add("tcp_user_timeout=+0", url("tcp_user_timeout=%2B0"));
    add("tcp_user_timeout=000", url("tcp_user_timeout=000"));
    add(
        "tcp_user_timeout=0 repeated then 5",
        url("tcp_user_timeout=0&tcp_user_timeout=5"),
    );
    add(
        "tcp_user_timeout=5 repeated then 0",
        url("tcp_user_timeout=5&tcp_user_timeout=0"),
    );
    add(
        "tcp_user_timeout huge",
        url("tcp_user_timeout=9223372036854775807"),
    );
    add(
        "tcp_user_timeout key encoded",
        url("tcp%5Fuser%5Ftimeout=0"),
    );
    // other shapes of the string
    add(
        "postgresql:// scheme",
        format!(
            "postgresql://{USER}:{PASS}@{HOST}:5432/{DB}?application_name={APP}&options={}",
            enc("-c tcp_keepalives_idle=0")
        ),
    );
    add(
        "multi-host url",
        format!(
            "postgres://{USER}:{PASS}@{HOST}:5432,{HOST}:5433/{DB}?application_name={APP}&options={}",
            enc("-c tcp_keepalives_idle=0")
        ),
    );
    add(
        "multi-host url no options",
        format!("postgres://{USER}:{PASS}@{HOST}:5432,{HOST}:5433/{DB}?application_name={APP}"),
    );
    add(
        "password with options text",
        format!("postgres://{USER}:options%3D-c%20x@{HOST}/{DB}?application_name={APP}"),
    );
    add(
        "application name with keepalives=0 text",
        format!("postgres://{USER}:{PASS}@{HOST}/{DB}?application_name={APP}%26keepalives%3D0"),
    );
    add(
        "kv no options",
        format!("host={HOST} dbname={DB} user={USER} password={PASS} application_name={APP}"),
    );
    add(
        "kv options quoted",
        format!(
            "host={HOST} dbname={DB} user={USER} password={PASS} application_name={APP} options='-c tcp_keepalives_idle=0'"
        ),
    );
    add(
        "kv options all six quoted",
        format!(
            "host={HOST} dbname={DB} user={USER} password={PASS} application_name={APP} options='{ALL_SIX}'"
        ),
    );
    add(
        "kv options with backslash space",
        format!(
            "host={HOST} dbname={DB} user={USER} password={PASS} application_name={APP} options=-c\\ tcp_user_timeout=0"
        ),
    );
    add(
        "kv keepalives=0",
        format!(
            "host={HOST} dbname={DB} user={USER} password={PASS} application_name={APP} keepalives=0"
        ),
    );
    add(
        "kv tcp_user_timeout=0 quoted",
        format!(
            "host={HOST} dbname={DB} user={USER} password={PASS} application_name={APP} tcp_user_timeout='0'"
        ),
    );
    add(
        "kv options twice",
        format!(
            "host={HOST} dbname={DB} user={USER} password={PASS} application_name={APP} options='{ALL_SIX}' options='-c work_mem=1MB'"
        ),
    );
    add(
        "dotnet form",
        format!("Host={HOST};Database={DB};Username={USER};Password={PASS}"),
    );
    // PG2c-9 (F-3): every spelling of the real-server table for a setting in seconds and one in milliseconds, the other settings in force
    for spelling in VALUE_SPELLINGS {
        let escaped = spelling.replace(' ', "\\ ");
        for (name, default) in [
            ("tcp_keepalives_idle", "10"),
            ("statement_timeout", "15000"),
        ] {
            let others = ALL_SIX.replace(&format!("-c {name}={default}"), "");
            add(
                &format!("options {name}={spelling:?}"),
                opt(&format!("{others} -c {name}={escaped}")),
            );
        }
    }
    // a repeated client key in every order of positive, zero and negative values
    for values in [
        ["5", "0", "-1"],
        ["0", "-1", "5"],
        ["-1", "5", "0"],
        ["-1", "0", "-2"],
        ["0", "0", "0"],
        ["3", "4", "5"],
    ] {
        for key in ["tcp_user_timeout", "keepalives_idle", "keepalives_interval"] {
            let query: Vec<String> = values.iter().map(|v| format!("{key}={v}")).collect();
            add(&format!("{key} repeated {values:?}"), url(&query.join("&")));
        }
    }
    v
}

/// The spellings the PG2c-8 QA put to a real PostgreSQL 18.6 (`qapg8-values.sh`) and `vezha-adapter-postgres` `bounds::tests::SERVER_TABLE`
/// records.
const VALUE_SPELLINGS: [&str; 32] = [
    "0", "00", "000", "0s", "0ms", "0 ms", "0min", "0h", " 0", "0 ", "+0", "-0", "0.0", "0.4",
    "0.5", "0.6", "0e0", "0x0", "0X0", "0x10", "0b0", "1", "01", "010", "0.0s", "0us", "0d", "1us",
    "499us", "500us", "0.4ms", "0.5ms",
];

/// The four repositories' pool configurations of the operator's string AS THE OPERATOR WROTE IT (the composition root hands them the raw
/// string). A string the pools refuse (a libpq key/value string is read by the adapter as the .NET form and refused) has none.
fn pools_of(operator: &str) -> Vec<(&'static str, PgConfig)> {
    let all = [
        ("directory", repository_pool_config(operator, 10)),
        ("account", account_pool_config(operator, 10)),
        ("favourites", favorites_pool_config(operator, 10)),
        ("notification", notification_pool_config(operator, 10)),
    ];
    all.into_iter()
        .filter_map(|(kind, config)| config.ok().map(|c| (kind, c)))
        .collect()
}

/// The differential: for every shape and every pool, the bounds the WARN names against the bounds the pool's dial string really lacks.
/// PRINTS every disagreement; asserts only the disagreements this QA records as accepted (see `ACCEPTED`).
#[test]
fn qa_pg2c8_the_warn_names_what_the_dialled_connection_really_lacks() {
    let mut false_negatives: Vec<String> = Vec::new();
    let mut false_positives: Vec<String> = Vec::new();
    let mut checked = 0;
    for (label, operator) in corpus() {
        let pools = pools_of(&operator);
        if pools.is_empty() {
            eprintln!("qa_pg2c8 not a form the pools read: {label}");
            continue;
        }
        let normalised = operator.clone();
        for (pool, config) in pools {
            // a string the driver refuses at the dial is refused with or without bounds: not this test's question
            if Config::from_str(&config.dial_url().unwrap()).is_err() {
                continue;
            }
            let said = names_of(&config.disabled_bounds());
            let real = truth_of(&normalised, &config);
            checked += 1;
            for (side, said, real) in [("server", &said.0, &real.0), ("client", &said.1, &real.1)] {
                for n in real.difference(said) {
                    false_negatives.push(format!("FN {label:<60} {pool:<12} {side}: {n}"));
                }
                for n in said.difference(real) {
                    false_positives.push(format!("FP {label:<60} {pool:<12} {side}: {n}"));
                }
            }
        }
    }
    eprintln!("qa_pg2c8 warn differential: {checked} (shape x pool) pairs");
    for line in false_negatives.iter().chain(false_positives.iter()) {
        eprintln!("{line}");
    }
    eprintln!(
        "qa_pg2c8 warn differential: {} false negatives, {} false positives",
        false_negatives.len(),
        false_positives.len()
    );
    assert!(checked >= 200, "{checked}");
    // PG2c-9 (F-1 and F-3 of the PG2c-8 QA, flipped from "print": the differential is now a TABLE the WARN must match): for every shape
    // and every pool the bounds named are exactly the bounds the dialled connection lacks, as the DRIVER and the corpus's server oracle
    // read it, with no exception recorded. (Before: 12 shape x pool pairs of the repeated `options`, the F-3 value spellings and the
    // non-positive client keys differed.)
    assert!(
        false_negatives.is_empty() && false_positives.is_empty(),
        "the WARN disagrees with the driver:\n{}",
        false_negatives
            .iter()
            .chain(false_positives.iter())
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// Every line the WARN writes, for every shape, for both pool kinds, holds none of the canaries, and a shape that disables a bound writes
/// exactly one line per pool kind inside the interval.
#[test]
fn qa_pg2c8_no_line_of_the_warn_holds_any_part_of_the_string() {
    let mut warned = 0;
    for (label, operator) in corpus() {
        let (log, _guard) = capture_warnings();
        let gate = BoundsGate::new(WARNING_INTERVAL, KEYS);
        let now = Instant::now();
        let a = warn_repositories_disabled_bounds(&operator, &gate, now);
        let b = warn_in_tree_disabled_bounds(&operator, &gate, now);
        // the second call of each, inside the interval: nothing more
        assert!(
            !warn_repositories_disabled_bounds(&operator, &gate, now + Duration::from_secs(1)),
            "{label}"
        );
        assert!(
            !warn_in_tree_disabled_bounds(&operator, &gate, now + Duration::from_secs(1)),
            "{label}"
        );
        let text = log.text();
        for canary in CANARIES {
            assert!(
                !text.contains(canary),
                "{label}: the log holds {canary}: {text}"
            );
        }
        // (VEZHA-29 S-RAW-2c: the check reads the MESSAGE of each line, not its timestamp: `…53.543262Z` holds the digits `5432`, and the
        // loop writes hundreds of lines, so the test failed by chance in a full run of the plain tier)
        let messages: String = text
            .lines()
            .map(|line| line.split_once(" WARN ").map_or(line, |(_, rest)| rest))
            .collect::<Vec<_>>()
            .join("\n");
        for forbidden in ["postgres://", "postgresql://", "options=", "5432"] {
            assert!(
                !messages.contains(forbidden),
                "{label}: the log holds {forbidden}: {text}"
            );
        }
        let lines = text.lines().filter(|l| l.contains("disables")).count();
        assert_eq!(lines, usize::from(a) + usize::from(b), "{label}: {text}");
        if a || b {
            warned += 1;
        }
    }
    eprintln!("qa_pg2c8: {warned} of {} shapes warn", corpus().len());
    assert!(warned >= 30, "{warned}");
}

/// The hour: the same line, per pool kind and set, is held for the interval; checked across 3 intervals on a clock the test moves (the gate
/// takes the caller's `Instant`; the tokio clock is not involved).
#[test]
fn qa_pg2c8_the_warn_comes_back_once_per_interval_per_pool_kind_and_set() {
    let (log, _guard) = capture_warnings();
    let gate = BoundsGate::new(WARNING_INTERVAL, KEYS);
    let operator = url("options=-c%20work_mem%3D1MB");
    let start = Instant::now();
    let mut written = 0;
    // every 17 simulated minutes for 3 hours and 20 minutes: a line at 0, after 1 h, after 2 h, after 3 h
    for step in 0..12u64 {
        let at = start + Duration::from_secs(step * 17 * 60);
        written += usize::from(warn_repositories_disabled_bounds(&operator, &gate, at));
        written += usize::from(warn_in_tree_disabled_bounds(&operator, &gate, at));
    }
    // two pool kinds; at 0, 68 (first call at or after 60), 136, 204 minutes
    // (a line at 0 min; the window then lasts 60 min, so the next call at or after it is the one at 68; then 136; the next window ends at 196)
    assert_eq!(written, 2 * 3, "{}", log.text());
    // a repeated text never appears twice inside the same window
    let lines: Vec<String> = log.text().lines().map(str::to_string).collect();
    assert_eq!(lines.len(), written, "{lines:?}");
    // an unrelated set is its own key and is not held by the first
    assert!(warn_repositories_disabled_bounds(
        &url("options=-c%20work_mem%3D1MB&keepalives=0"),
        &gate,
        start + Duration::from_secs(17 * 60)
    ));
}

/// The gate's table is bounded (16 keys); more than 16 distinct (kind, set) pairs inside one hour share an overflow window: the 17th and
/// the 18th distinct line are not both written. Measures what happens past the bound (it cannot in a real process: two kinds and a fixed
/// set of strings).
#[test]
fn qa_pg2c8_past_the_bound_of_the_gate_the_overflow_window_holds_the_rest() {
    let (log, _guard) = capture_warnings();
    let gate = BoundsGate::new(WARNING_INTERVAL, KEYS);
    let start = Instant::now();
    let mut written = 0;
    for i in 0..(KEYS + 4) {
        // 20 distinct sets of names: the settings the operator sets to a non-zero value differ
        let q = format!(
            "options={}",
            enc(&format!("-c tcp_keepalives_idle={}", i + 1))
        );
        written += usize::from(warn_repositories_disabled_bounds(
            &format!("{}&sslmode=disable&application_name=x{i}", url(&q)),
            &gate,
            start,
        ));
    }
    // all twenty write the same description (idle is set, the other five are missing): ONE key, so one line, not twenty
    assert_eq!(written, 1, "{}", log.text());
}

/// The in-tree pool's own string reader (`normalize_pg_connection_string`) and `PgConfig::new` are the two normalisers of the key/value
/// and .NET forms: the WARN must read the same string either of them would dial.
#[test]
fn qa_pg2c8_the_in_tree_warn_reads_the_string_the_in_tree_pool_dials() {
    let (log, _guard) = capture_warnings();
    let gate = BoundsGate::new(WARNING_INTERVAL, KEYS);
    let dotnet = format!("Host={HOST};Database={DB};Username={USER};Password={PASS}");
    assert!(!warn_in_tree_disabled_bounds(
        &dotnet,
        &gate,
        Instant::now()
    ));
    assert!(log.text().is_empty(), "{}", log.text());
    // an unreadable string is the normaliser's refusal to make, not a WARN
    assert!(!warn_in_tree_disabled_bounds(
        "postgres://u@h/d?sslmode=require",
        &gate,
        Instant::now()
    ));
    let _ = disabled_bounds(&dotnet, Some(&SocketGuard::production()), None, None);
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// the value reader against a real server (database tier)
// ---------------------------------------------------------------------------------------------------------------------------------------

/// For every value text: what the REAL server does with `-c <setting>=<value>` in the startup `options` (refuses the connection, or
/// accepts and the setting is zero or not) against what `disabled_bounds` says about the same text (`SetToZero` or not). PRINTS every
/// disagreement and ASSERTS that there is none (VEZHA-35 PG2c-9, F-3 of the PG2c-8 QA: it printed the list, `0.0`, `+0`, `-0` and sub-unit
/// values the server reads as zero, `0x10`, which it reads as 16, and `0b0`, which it refuses, and asserted only the common spellings;
/// the reader now follows the server's own `parse_int`, and the SERVER_TABLE of `bounds::tests` is this test's recording). All five
/// settings with a unit or a plain number the pools send are asked. The `tcp_keepalives_*` settings report the operating system's default
/// for a 0, so "zero" is "0 or the value a connection with no `options` reports".
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c8_the_zero_reader_agrees_with_the_real_server_on_value_spellings() {
    let base = std::env::var("VEZHA_TEST_DATABASE_URL").expect("VEZHA_TEST_DATABASE_URL");
    let base = base.split('?').next().unwrap().to_string();
    let values = [
        "0", "00", "000", "0s", "0ms", "0 ms", "0min", "0h", " 0", "0 ", "+0", "-0", "0.0", "0.4",
        "0.5", "0.6", "0e0", "0x0", "0X0", "0x10", "0b0", "00x0", "1", "01", "010", "0.0s", "0us",
        "0d", "1us", "499us", "500us", "0.4ms", "0.5ms", "1.5", "2", "1000ms", "0.01min", "5s",
        "'0'", "\"0\"", "０",
    ];
    let settings = [
        ("tcp_keepalives_idle", "tcp_keepalives_idle"),
        ("tcp_keepalives_interval", "tcp_keepalives_interval"),
        ("tcp_keepalives_count", "tcp_keepalives_count"),
        ("tcp_user_timeout", "tcp_user_timeout"),
        ("statement_timeout", "statement_timeout"),
        ("lock_timeout", "lock_timeout"),
    ];
    // what a connection with no `options` reports: `tcp_keepalives_*` report the operating system's default (7200, 75, 9) when set to 0
    let mut control = std::collections::BTreeMap::new();
    {
        let (client, connection) = Config::from_str(&base)
            .expect("the test database url")
            .connect(tokio_postgres::NoTls)
            .await
            .expect("a control connection");
        tokio::spawn(connection);
        for (name, _) in settings {
            let row = client
                .query_one("SELECT setting FROM pg_settings WHERE name = $1", &[&name])
                .await
                .expect("the control reading");
            control.insert(name, row.get::<_, String>(0));
        }
    }
    let mut disagreements = Vec::new();
    for (name, _) in settings {
        for value in values {
            let options = format!("-c {name}={}", value.replace(' ', r"\ "));
            let operator = format!("postgres://u:p@h/db?options={}", enc(&options));
            let said_zero = disabled_bounds(
                &operator,
                Some(&SocketGuard::production()),
                Some(Duration::from_secs(15)),
                Some(Duration::from_secs(2)),
            )
            .iter()
            .any(|b| {
                b.name == name
                    && b.side == BoundSide::Server
                    && format!("{b}").contains("sets it to 0")
            });
            let mut config = Config::from_str(&base).expect("the test database url");
            config.options(&options);
            let server = match config.connect(tokio_postgres::NoTls).await {
                Err(e) => format!(
                    "refused ({})",
                    e.as_db_error()
                        .map_or("not a db error".to_string(), |d| d.message().to_string())
                ),
                Ok((client, connection)) => {
                    tokio::spawn(connection);
                    // (a `statement_timeout` of 1 ms ends this very query: that is a non-zero bound, the server's own proof)
                    match client
                        .query_one("SELECT setting FROM pg_settings WHERE name = $1", &[&name])
                        .await
                    {
                        Ok(row) => {
                            let setting: String = row.get(0);
                            let is_the_default = control
                                .get(name)
                                .is_some_and(|default| *default == setting && default != "0");
                            if setting == "0" || is_the_default {
                                "zero".to_string()
                            } else {
                                format!("nonzero ({setting})")
                            }
                        }
                        Err(e) if e.code().is_some_and(|c| c.code() == "57014") => {
                            "nonzero (the statement was cancelled by it)".to_string()
                        }
                        Err(e) => panic!("pg_settings: {e}"),
                    }
                }
            };
            let agrees = match (said_zero, server.as_str()) {
                (true, "zero") => true,
                (false, s) if s.starts_with("nonzero") || s.starts_with("refused") => true,
                _ => false,
            };
            if !agrees {
                disagreements.push(format!(
                    "{name} = {value:?}: the reader says zero: {said_zero}; the server: {server}"
                ));
            }
            // (a value the server refuses outright, `0b0`, is read as a zero: harmless, the start fails with the server's own message)
        }
    }
    for d in &disagreements {
        eprintln!("qa_pg2c8 value disagreement | {d}");
    }
    eprintln!(
        "qa_pg2c8 value disagreements: {} of {}",
        disagreements.len(),
        values.len() * settings.len()
    );
    assert!(
        disagreements.is_empty(),
        "the reader disagrees with the real server: {disagreements:#?}"
    );
}

/// "Before any dial": a listener that records what the log held at the moment of the FIRST connection it receives. The in-tree pool's start
/// dials it (and fails: the listener closes the socket); the WARN must already be in the log when the connection arrives. The repositories'
/// pools are lazy: no connection at all arrives, and the WARN is written. The string of each uses its own SET of disabled bounds, so the
/// process gate (shared by every test of this binary) has not seen the line before.
#[tokio::test]
async fn qa_pg2c8_the_warn_is_written_before_the_first_dial_of_either_pool() {
    use std::sync::{Arc, Mutex};

    let (log, _guard) = capture_warnings();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log_at_accept: Arc<Mutex<Vec<String>>> = Arc::default();
    let accepted = log_at_accept.clone();
    let reader = log.clone();
    let accept = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            accepted.lock().unwrap().push(reader.text());
            drop(socket);
        }
    });
    // the in-tree pool: its set is {idle, interval, count} (the operator sets `tcp_user_timeout` itself, to a non-zero value, in `options`)
    let in_tree = format!(
        "postgres://{USER}:{PASS}@127.0.0.1:{port}/{DB}?options={}",
        enc("-c tcp_user_timeout=1000")
    );
    let started = crate::bootstrap::config::open_business_pool(&in_tree).await;
    assert!(
        started.is_err(),
        "the listener answers nothing a pool could use"
    );
    let at_accept = log_at_accept.lock().unwrap().clone();
    assert!(
        !at_accept.is_empty(),
        "the in-tree pool dialled the listener"
    );
    assert!(
        at_accept[0].contains("in-tree business pool would set"),
        "the WARN was not in the log when the first connection arrived: {:?}",
        at_accept[0]
    );
    // the repositories' pools: lazy, nothing arrives, the line is written; its own set (the operator sets `tcp_keepalives_count`)
    let before = log_at_accept.lock().unwrap().len();
    let repos = format!(
        "postgres://{USER}:{PASS}@127.0.0.1:{port}/{DB}?options={}",
        enc("-c tcp_keepalives_count=3 -c statement_timeout=1000 -c lock_timeout=1000")
    );
    let ports = crate::bootstrap::config::open_pg_adapters(&repos, 10);
    assert!(ports.is_ok());
    assert!(
        log.text().contains("repositories' pools would set"),
        "{}",
        log.text()
    );
    assert_eq!(
        log_at_accept.lock().unwrap().len(),
        before,
        "a lazy pool dialled at construction"
    );
    accept.abort();
}

/// Every production start of an IN-TREE pool (`PgPool::new(` / `PgPool::with_config(` / `PgPool::with_config_warning_to(` outside the pool's
/// own file and the tests) and the way the start-up WARN reaches it. VEZHA-35 PG2c-9 (F-2 of the PG2c-8 QA, FLIPPED): until PG2c-8 the WARN
/// was written by `open_business_pool` and the set pinned here was "one of six writes it" (the API's metrics pool, the gRPC runtime's business
/// pool and the pools of the alert-evaluator and notification modes dialled with the same guard and said nothing). It is now written by
/// `PgPool::with_config_warning_to`, the one place where an in-tree pool is started (`new` calls `with_config`, which calls it), before
/// `connect_postgres`: ALL SIX starts write it, by construction. This test pins the six (a seventh start, or one that goes round the pool's
/// constructor, is a decision: change the list), the chain `new` -> `with_config` -> `with_config_warning_to`, the order (the line before the
/// dial) and the one-shot connections that are NOT pools (a maintenance step's own connection: they are listed so that a pool-like use of
/// `connect_postgres` cannot appear without somebody deciding).
#[test]
fn qa_pg2c8_every_production_start_of_an_in_tree_pool_is_known_and_says_whether_it_warns() {
    use std::path::Path;
    fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("a source directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&root, &mut files);
    let mut found: BTreeSet<String> = BTreeSet::new();
    let mut one_shots: BTreeSet<String> = BTreeSet::new();
    let mut pool_file = String::new();
    for file in files {
        let relative = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/");
        let name = file.file_name().unwrap().to_string_lossy().to_string();
        let text = std::fs::read_to_string(&file).expect("source");
        let production = text[..crate::source_corpus::production_end(&text)].to_string();
        if name == "pg_pool.rs" {
            pool_file = production;
            continue;
        }
        if relative.contains("test")
            || relative.contains("harness")
            || relative.contains("characterization")
            || relative.contains("fixture")
            || relative.starts_with("fake_")
            || name == "alert_pipeline.rs"
            || name == "oidc_stub.rs"
        {
            continue;
        }
        for needle in [
            "PgPool::new(",
            "PgPool::with_config(",
            "PgPool::with_config_warning_to(",
        ] {
            for (at, _) in production.match_indices(needle) {
                let label_end = production[at..].find(')').map_or(at, |n| at + n);
                let label = production[at..label_end]
                    .rsplit('"')
                    .nth(1)
                    .unwrap_or("?")
                    .to_string();
                found.insert(format!("{relative} :: {label}"));
            }
        }
        if production.contains("connect_postgres(")
            || production.contains("connect_postgres_within(")
        {
            one_shots.insert(relative);
        }
    }
    let expected: BTreeSet<String> = [
        "bootstrap/config.rs :: business",
        "bootstrap/config.rs :: metrics",
        "bootstrap/enrolment_ingress.rs :: business",
        "bootstrap/modes.rs :: alert-business",
        "bootstrap/modes.rs :: alert-metrics",
        "bootstrap/modes.rs :: notify-business",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(
        found, expected,
        "a start of an in-tree pool appeared or went: update the list on purpose (and it writes the WARN only through `PgPool`)"
    );
    // the labels the line of each carries are the labels the behaviour test starts (`pg2c9_tests`)
    let labels: BTreeSet<&str> = found
        .iter()
        .map(|entry| entry.rsplit(" :: ").next().unwrap())
        .collect();
    let tested: BTreeSet<&str> = crate::pg2c9_tests::PRODUCTION_POOL_LABELS
        .into_iter()
        .collect();
    assert_eq!(
        labels, tested,
        "the behaviour test starts the labels production uses"
    );
    // the chain of constructors, and the WARN before the dial, in the pool's own production text
    let body = |signature: &str| {
        let at = pool_file
            .find(signature)
            .unwrap_or_else(|| panic!("{signature}"));
        pool_file[at..]
            .split("\n    }\n")
            .next()
            .expect("the end of the method")
            .to_string()
    };
    assert!(
        body("pub(crate) async fn new(conn_str: &str, label: &str)").contains("Self::with_config("),
        "`PgPool::new` goes through `with_config`"
    );
    let with_config = body("pub(crate) async fn with_config(");
    assert!(
        with_config.contains("Self::with_config_warning_to(")
            && with_config.contains("&crate::pg_bounds_warning::PROCESS_GATE"),
        "{with_config}"
    );
    let start = body("pub(crate) async fn with_config_warning_to(");
    let warned = start
        .find("warn_in_tree_pool_disabled_bounds(")
        .expect("the WARN is written by the pool's start");
    let dialled = start
        .find("connect_postgres(")
        .expect("the pool's first connection");
    assert!(
        warned < dialled,
        "the line is written before the first dial: {start}"
    );
    assert_eq!(
        pool_file.matches("connect_postgres(").count()
            - pool_file.matches("fn connect_postgres(").count(),
        pool_file
            .matches("connect_postgres(conn_str, label)")
            .count(),
        "the pool's file dials in the one place that warns first (or defines the function)"
    );
    // the one-shot connections of a maintenance step are not pools (they hold no bound of a pool's, and are not started by a service)
    // (VEZHA-29 S-RAW-13b: `audit_retention.rs` left this list: since S-RAW-13 the retention's connection of its own is dialled by the
    // adapter (`PgAuditRetention`, `vezha-adapter-postgres`, behind the gate of `qa_pg2c8_ssl_tests`), no longer by the backend)
    let expected_one_shots: BTreeSet<String> = [
        "bootstrap/utility.rs",
        "http/platform_admin_ops.rs",
        "metrics_retention.rs",
        "startup.rs",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(
        one_shots, expected_one_shots,
        "a production file dials a connection of its own: a one-shot (listed) or a pool (which must start through `PgPool`)"
    );
}
