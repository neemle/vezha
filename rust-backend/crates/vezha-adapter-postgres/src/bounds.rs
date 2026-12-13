//! The bounds an operator's connection string DISABLES (VEZHA-35 PG2c-8, F-4 of the PG2c-7 QA and the owner recommendation of that
//! record): what the pool would set on every connection (the server's dead-client detection and the statement and lock bounds in the
//! startup `options`, the client's kernel guard in the connection string's own keys) against what the string leaves in force.
//!
//! Pure functions over the string: they read it by the one rule of the adapter ([`crate::config`]'s `parameter_pairs`: the driver's own
//! parse for a URL, the libpq rules for a key/value string) and return NAMES and CAUSES only, never a value, a host or any part of the
//! string (a password may sit in any part of it). Whether and how often to say it is the composition root's decision
//! (`pg_bounds_warning` of the backend).

use std::fmt;
use std::time::Duration;

use crate::config::{PlanCacheMode, SocketGuard, parameter_pairs};

/// The server's name of the setting the typed statements' pools send last (VEZHA-29 S-RAW-2c).
const PLAN_CACHE_MODE: &str = "plan_cache_mode";

/// Where a bound that the operator's connection string switched off would have been set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundSide {
    /// The SERVER's side: a startup `options` setting (`-c name=value`): the dead-client detection and the statement and lock bounds.
    Server,
    /// The CLIENT's side: a kernel socket option of the connection (`tcp_user_timeout`, the keepalive keys of the connection string).
    Client,
}

/// Why a bound is not in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundCause {
    /// The connection string sets `options` itself, and an operator's `options` replace the pool's whole set (with two `options`
    /// parameters the driver keeps the LAST one and only that one is read here too): the bound is not in the operator's text.
    NotInOperatorOptions,
    /// The operator's own text sets it to a value the server (or the driver) reads as zero, which every one of these settings treats as
    /// "off" (or "the system default"). On the server's side that is what the server's own reader gives zero for (`0`, `00`, `0s`, `0.0`,
    /// `+0`, `-0`, `0.4`, `0e0`, `0x0`, `499us` ...: [`disabled_bounds`] documents the rule); on the client's side a `0`.
    SetToZero,
    /// A client key that the DRIVER ignores because its value is not above zero (`tcp_user_timeout=-1`, `keepalives_idle=-5`: the driver
    /// reads the number and sets the key only when it is positive), so the pool's own value is not used (the operator named the key)
    /// and the kernel keeps its default.
    NotPositive,
    /// The operator's own `options` set the name to a value OTHER than the one the pool sends (VEZHA-29 S-RAW-2c: `plan_cache_mode` set to
    /// `auto` or `force_generic_plan`, which brings the generic plans back for the typed statements). Only `plan_cache_mode` has this cause:
    /// the other settings are "off" at zero and the operator's other values are theirs to choose.
    NotThePoolsValue,
}

/// One bound the pool would set that the operator's connection string disables (VEZHA-35 PG2c-8, F-4 / owner recommendation of the PG2c-7
/// QA: a string with its own `options` used to be accepted silently, and the connections lost the server's dead-client detection with no
/// line in the log). Holds names and causes only: **never a value, a host or any part of the string** (a password may be in any part).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisabledBound {
    /// The setting: `tcp_keepalives_idle`, `tcp_keepalives_interval`, `tcp_keepalives_count`, `tcp_user_timeout`, `statement_timeout`,
    /// `lock_timeout` and (VEZHA-29 S-RAW-2c, a setting of the same kind: the pool's own value, replaced by an operator's `options`)
    /// `plan_cache_mode` on the server's side; `tcp_user_timeout`, `keepalives_idle`, `keepalives_interval`, `keepalives_retries`,
    /// `keepalives` on the client's.
    pub name: &'static str,
    pub side: BoundSide,
    pub cause: BoundCause,
}

impl fmt::Display for DisabledBound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let side = match self.side {
            BoundSide::Server => "server options",
            BoundSide::Client => "client socket",
        };
        let cause = match self.cause {
            BoundCause::NotInOperatorOptions => "the connection string sets its own `options`",
            BoundCause::SetToZero => "the connection string sets it to 0",
            BoundCause::NotPositive => {
                "the connection string sets it to a value the driver ignores (not above 0)"
            }
            BoundCause::NotThePoolsValue => {
                "the connection string sets it to a value other than the pool's"
            }
        };
        write!(f, "{} ({side}: {cause})", self.name)
    }
}

/// The bounds that `connection` DISABLES out of the ones the pool would set with `guard` (and, for a repositories' pool, the per-connection
/// `statement` and `lock` bounds): the SERVER's `options` (the string sets `options` itself, so the pool's are not sent, and the operator's
/// text does not set the name, or sets it to zero) and the CLIENT's kernel guard (a key of the string that the driver reads as off, or
/// `keepalives=0`). An operator who sets a name to a value other than zero has taken the bound into their own hands: it is not reported.
///
/// **What "disabled" means is what the DRIVER and the SERVER do with the string** (VEZHA-35 PG2c-9, F-1 and F-3 of the PG2c-8 QA, held by
/// `qa_pg2c8_tests` against `tokio_postgres::Config` and, for the values, by a table recorded from a real PostgreSQL 18):
///
/// * a string with TWO `options` parameters dials with the LAST one only (`tokio_postgres::Config::options` replaces): only the last is
///   read, so `options=<all six>&options=-c work_mem=1MB` loses all six and says so;
/// * on the server a value is zero when the SERVER's reader gives zero (`parse_int`: `strtol` base 0 so `0x10` is 16 and `010` is 8, a
///   fraction or exponent re-read as a float, a sign, a unit, rounded half to even in the setting's own unit): `0.0`, `+0`, `-0`, `0.4`,
///   `0.5`, `0e0`, `1us` for a setting in milliseconds are zero, `0.6` and `0x10` are not; text the server refuses (`0b0`, `5x`) is not
///   reported, the connection fails at its first start with the server's own message;
/// * on the client a key is off when the driver ends with no positive value for it: `tcp_user_timeout`, `keepalives_idle` and
///   `keepalives_interval` are set by the driver only for a value above zero (the LAST positive one wins: `5` then `0` keeps 5, `-1` sets
///   nothing); `keepalives` is the driver's last value as an unsigned number (`0` is off); `keepalives_retries` is the last value (`0` is
///   reported).
///
/// Pure, and independent of any logging: the composition root decides when and how often to say it (`pg_bounds_warning` of the backend).
/// The order is the server's settings in the order the pool sends them, then the client's.
pub fn disabled_bounds(
    connection: &str,
    guard: Option<&SocketGuard>,
    statement: Option<Duration>,
    lock: Option<Duration>,
) -> Vec<DisabledBound> {
    disabled_bounds_for_pool(connection, guard, statement, lock, None)
}

/// [`disabled_bounds`] for a pool of this adapter's typed statements, which also sends `plan_cache_mode` (VEZHA-29 S-RAW-2c): the in-tree
/// pool (tokio-postgres, which prepares at every call and so plans every call with its values) has no such setting and asks
/// [`disabled_bounds`]. The setting is reported when the operator's `options` do not carry it (the cause every setting has) or carry a
/// value other than the pool's ([`BoundCause::NotThePoolsValue`]: the value compared as the server reads an enum, ASCII case-insensitively,
/// the last setting of the name winning). It comes after the server's other settings, as the pool sends it last.
pub fn disabled_bounds_for_pool(
    connection: &str,
    guard: Option<&SocketGuard>,
    statement: Option<Duration>,
    lock: Option<Duration>,
    plan: Option<PlanCacheMode>,
) -> Vec<DisabledBound> {
    let pairs = parameter_pairs(connection);
    let mut found = Vec::new();
    // the server's half: only an operator's `options` can stand in the way (the pool adds its own parameter otherwise). The driver keeps
    // the LAST `options` of the string and nothing of an earlier one (F-1 of the PG2c-8 QA)
    let operator_options = pairs
        .iter()
        .rev()
        .find(|(key, _)| key.eq_ignore_ascii_case("options"))
        .map(|(_, value)| value.as_str());
    if let Some(operator_options) = operator_options {
        let operator = options_settings(operator_options);
        let mut wanted: Vec<&'static str> = Vec::new();
        if statement.is_some() {
            wanted.push("statement_timeout");
        }
        if lock.is_some() {
            wanted.push("lock_timeout");
        }
        wanted.extend(
            guard
                .and_then(|guard| guard.server)
                .map(|server| server.settings())
                .unwrap_or_default()
                .into_iter()
                .map(|(name, _)| name),
        );
        if plan.is_some() {
            wanted.push(PLAN_CACHE_MODE);
        }
        for name in wanted {
            // the last setting of a name wins, as on the server
            let cause = match operator.iter().rev().find(|(set, _)| set == name) {
                None => Some(BoundCause::NotInOperatorOptions),
                Some((_, value)) if name == PLAN_CACHE_MODE => plan
                    .filter(|wanted| !value.trim().eq_ignore_ascii_case(wanted.setting()))
                    .map(|_| BoundCause::NotThePoolsValue),
                Some((_, value)) if server_reads_zero(name, value) => Some(BoundCause::SetToZero),
                Some(_) => None,
            };
            if let Some(cause) = cause {
                found.push(DisabledBound {
                    name,
                    side: BoundSide::Server,
                    cause,
                });
            }
        }
    }
    let Some(guard) = guard else {
        return found;
    };
    // the client's half: a key the operator named (the pool leaves an operator's key alone) that the driver ends up with no value for
    for (key, _) in guard.parameters() {
        let values: Vec<&str> = pairs
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(key))
            .map(|(_, value)| value.as_str())
            .collect();
        if values.is_empty() {
            continue;
        }
        let cause = if key == "keepalives_retries" {
            // the driver sets the last value as it is (an unsigned number); a zero is a zero
            match values.last().and_then(|v| v.parse::<u32>().ok()) {
                Some(0) => Some(BoundCause::SetToZero),
                _ => None,
            }
        } else {
            // the driver sets the key for a value above zero only; the last such value wins, so one positive value anywhere keeps it
            let positive = values.iter().any(|v| v.parse::<i64>().is_ok_and(|n| n > 0));
            let last_is_zero = values
                .last()
                .and_then(|v| v.parse::<i64>().ok())
                .is_some_and(|n| n == 0);
            match (positive, last_is_zero) {
                (true, _) => None,
                (false, true) => Some(BoundCause::SetToZero),
                (false, false) => Some(BoundCause::NotPositive),
            }
        };
        if let Some(cause) = cause {
            found.push(DisabledBound {
                name: key,
                side: BoundSide::Client,
                cause,
            });
        }
    }
    // `keepalives=0` switches TCP keepalive off whatever the three keepalive keys say (the driver reads an unsigned number, the last
    // value wins)
    if pairs
        .iter()
        .rev()
        .find(|(name, _)| name.eq_ignore_ascii_case("keepalives"))
        .is_some_and(|(_, value)| value.parse::<u64>() == Ok(0))
    {
        found.push(DisabledBound {
            name: "keepalives",
            side: BoundSide::Client,
            cause: BoundCause::SetToZero,
        });
    }
    found
}

/// How the server counts a setting: the unit of a number with none written (`parse_int` of PostgreSQL: a setting in milliseconds or in
/// seconds takes `us`, `ms`, `s`, `min`, `h`, `d`; a setting with no unit takes none).
#[derive(Clone, Copy, PartialEq, Eq)]
enum SettingUnit {
    Milliseconds,
    Seconds,
    None,
}

/// The unit of one of the settings the pools send: `statement_timeout`, `lock_timeout`, `tcp_user_timeout` are in milliseconds,
/// `tcp_keepalives_idle` and `tcp_keepalives_interval` in seconds, `tcp_keepalives_count` is a plain number.
fn unit_of(name: &str) -> SettingUnit {
    match name {
        "tcp_keepalives_idle" | "tcp_keepalives_interval" => SettingUnit::Seconds,
        "tcp_keepalives_count" => SettingUnit::None,
        _ => SettingUnit::Milliseconds,
    }
}

/// Does the SERVER read `value` as zero for the setting `name` ("off" or "the system default")? The server's reader (`parse_int` of
/// `guc.c`): leading blanks, a sign, an integer by `strtol` with base 0 (`0x` hex, a leading `0` octal), or, when the integer stops at
/// `.`, `e` or `E`, the whole number again as a float; blanks; a unit (`us`, `ms`, `s`, `min`, `h`, `d`, case as written) that converts to
/// the setting's own unit; the result rounded to the nearest integer, ties to even. Anything else is REFUSED by the server and is not zero
/// here: a connection string with such a value does not start at all (the server's own message), so there is no silently disabled bound.
fn server_reads_zero(name: &str, value: &str) -> bool {
    let text = value.trim();
    let Some((number, end)) = read_number(text) else {
        return false;
    };
    // what follows the number: blanks, then at most one unit (a run of non-blanks), then nothing
    let after = text[end..].trim_start();
    let unit_text = after.split_whitespace().next().unwrap_or("");
    if after.len() != unit_text.len() {
        return false; // more than one word after the number
    }
    let number = if unit_text.is_empty() {
        number
    } else {
        // (multiplier, divisor) from the unit written to the setting's own unit
        let (multiplier, divisor) = match (unit_of(name), unit_text) {
            (SettingUnit::Milliseconds, "us") => (1.0, 1000.0),
            (SettingUnit::Milliseconds, "ms") | (SettingUnit::Seconds, "s") => (1.0, 1.0),
            (SettingUnit::Milliseconds, "s") => (1000.0, 1.0),
            (SettingUnit::Milliseconds, "min") => (60_000.0, 1.0),
            (SettingUnit::Milliseconds, "h") => (3_600_000.0, 1.0),
            (SettingUnit::Milliseconds, "d") => (86_400_000.0, 1.0),
            (SettingUnit::Seconds, "us") => (1.0, 1_000_000.0),
            (SettingUnit::Seconds, "ms") => (1.0, 1000.0),
            (SettingUnit::Seconds, "min") => (60.0, 1.0),
            (SettingUnit::Seconds, "h") => (3600.0, 1.0),
            (SettingUnit::Seconds, "d") => (86_400.0, 1.0),
            _ => return false, // a unit the setting does not take (or none exists): the server refuses it
        };
        number * multiplier / divisor
    };
    number.round_ties_even() == 0.0
}

/// The number at the start of `text` as the server reads it (`strtol` base 0, re-read by `strtod` when the integer stops at `.`, `e` or
/// `E`) and where it ends. The sign is dropped: a number rounds to zero by its size, and a negative value is refused by the server
/// whatever it is, which is not reported either way. `None` when there is no number.
fn read_number(text: &str) -> Option<(f64, usize)> {
    let bytes = text.as_bytes();
    let start = usize::from(matches!(bytes.first(), Some(b'-' | b'+')));
    let rest = &bytes[start..];
    let count = |from: usize, accept: fn(&u8) -> bool| {
        rest[from..].iter().take_while(|b| accept(b)).count()
    };
    // `strtol` with base 0: `0x` and a hex digit is hexadecimal, a leading `0` is octal, anything else decimal
    let (radix, digits_from, digits) = if rest.len() >= 3
        && rest[0] == b'0'
        && matches!(rest[1], b'x' | b'X')
        && rest[2].is_ascii_hexdigit()
    {
        (16, 2, count(2, u8::is_ascii_hexdigit))
    } else if rest.first() == Some(&b'0') {
        (8, 1, count(1, |b| (b'0'..=b'7').contains(b)))
    } else {
        (10, 0, count(0, u8::is_ascii_digit))
    };
    let integer_end = start + digits_from + digits;
    if matches!(bytes.get(integer_end), Some(b'.' | b'e' | b'E')) {
        // `strtod` from the start: digits, a fraction, an exponent that has digits
        let whole = count(0, u8::is_ascii_digit);
        let mut at = whole;
        let mut fraction = 0;
        if rest.get(at) == Some(&b'.') {
            fraction = count(at + 1, u8::is_ascii_digit);
            if whole > 0 || fraction > 0 {
                at += 1 + fraction;
            }
        }
        if whole == 0 && fraction == 0 {
            return None;
        }
        if matches!(rest.get(at), Some(b'e' | b'E')) {
            let sign = usize::from(matches!(rest.get(at + 1), Some(b'+' | b'-')));
            let exponent = count(at + 1 + sign, u8::is_ascii_digit);
            if exponent > 0 {
                at += 1 + sign + exponent;
            }
        }
        let number = text[start..start + at].parse::<f64>().ok()?;
        return Some((number, start + at));
    }
    // (an octal prefix alone, `0`, is the number 0)
    let literal = &text[start + digits_from..integer_end];
    let number = if digits == 0 && radix == 8 {
        0.0
    } else if digits == 0 {
        return None;
    } else {
        u64::from_str_radix(literal, radix).ok()? as f64
    };
    Some((number, integer_end))
}

/// The `(name, value)` settings of a startup `options` text as the server reads them: `-c name=value`, `-cname=value` and
/// `--name=value`, separated by blanks (a `\` makes the next character plain, so `\ ` is a blank inside a value). Names are lower case with
/// `-` read as `_`; anything else in the text (a flag, a word with no `=`) is ignored.
fn options_settings(text: &str) -> Vec<(String, String)> {
    // split at blanks that are not escaped, resolving the escapes
    let mut words: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                current.push(next);
                in_word = true;
            }
        } else if c.is_whitespace() {
            if in_word {
                words.push(std::mem::take(&mut current));
                in_word = false;
            }
        } else {
            current.push(c);
            in_word = true;
        }
    }
    if in_word {
        words.push(current);
    }
    let mut settings = Vec::new();
    let mut words = words.into_iter();
    while let Some(word) = words.next() {
        let assignment = if word == "-c" {
            words.next()
        } else if let Some(rest) = word.strip_prefix("-c") {
            Some(rest.to_string())
        } else {
            word.strip_prefix("--").map(str::to_string)
        };
        if let Some((name, value)) = assignment.as_deref().and_then(|a| a.split_once('=')) {
            settings.push((
                name.trim().to_ascii_lowercase().replace('-', "_"),
                value.trim().to_string(),
            ));
        }
    }
    settings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PgConfig;

    fn names(bounds: &[DisabledBound]) -> Vec<(&'static str, BoundSide, BoundCause)> {
        bounds.iter().map(|b| (b.name, b.side, b.cause)).collect()
    }

    const SERVER_NAMES: [&str; 4] = [
        "tcp_keepalives_idle",
        "tcp_keepalives_interval",
        "tcp_keepalives_count",
        "tcp_user_timeout",
    ];

    /// The reader on a string as it is (a libpq key/value string cannot be given to `PgConfig`, which rewrites the .NET form).
    fn direct(raw: &str) -> Vec<DisabledBound> {
        disabled_bounds(
            raw,
            Some(&SocketGuard::production()),
            Some(Duration::from_secs(15)),
            Some(Duration::from_secs(2)),
        )
    }

    fn bounded(raw: &str) -> PgConfig {
        PgConfig::new(raw, 1)
            .unwrap()
            .with_socket_guard(SocketGuard::production())
            .with_statement_timeout(Duration::from_secs(15))
            .with_lock_timeout(Duration::from_secs(2))
    }

    #[test]
    fn a_string_that_leaves_the_bounds_alone_disables_none() {
        for raw in [
            "postgres://u:pw@h/db",
            "postgres://u:pw@h/db?sslmode=disable&application_name=a",
            "postgres://u:pw@h/db?tcp_user_timeout=15&keepalives_idle=20",
            "Host=h;Database=d;Username=u",
        ] {
            assert!(bounded(raw).disabled_bounds().is_empty(), "{raw}");
        }
    }

    #[test]
    fn an_operators_options_disable_every_server_side_bound_the_pool_would_set_and_say_which() {
        for raw in [
            "postgres://u:pw@h/db?options=-c%20work_mem%3D1MB",
            "postgres://u:pw@h/db?sslmode=disable&options=x",
            "postgres://u:pw@h/db?%6Fptions=-c%20work_mem%3D1MB",
            "postgres://u:pw@h/db?OPTIONS=-c%20work_mem%3D1MB",
            "postgres://u:pw@h/db?options=",
        ] {
            let got = names(&bounded(raw).disabled_bounds());
            let mut expected = vec![
                (
                    "statement_timeout",
                    BoundSide::Server,
                    BoundCause::NotInOperatorOptions,
                ),
                (
                    "lock_timeout",
                    BoundSide::Server,
                    BoundCause::NotInOperatorOptions,
                ),
            ];
            expected.extend(
                SERVER_NAMES
                    .iter()
                    .map(|n| (*n, BoundSide::Server, BoundCause::NotInOperatorOptions)),
            );
            assert_eq!(got, expected, "{raw}");
        }
        // a pool with no lock bound does not report one; one with no guard has no dead-client detection to lose
        let favourites = PgConfig::new("postgres://u@h/db?options=x", 1)
            .unwrap()
            .with_socket_guard(SocketGuard::production())
            .with_statement_timeout(Duration::from_secs(15));
        assert_eq!(favourites.disabled_bounds().len(), 5);
        let bare = PgConfig::new("postgres://u@h/db?options=x", 1)
            .unwrap()
            .with_statement_timeout(Duration::from_secs(15));
        assert_eq!(
            names(&bare.disabled_bounds()),
            vec![(
                "statement_timeout",
                BoundSide::Server,
                BoundCause::NotInOperatorOptions
            )]
        );
        // a guard without the server's half (the client's kernel keys only) has nothing server-side to lose
        let mut no_server = SocketGuard::production();
        no_server.server = None;
        assert!(
            PgConfig::new("postgres://u@h/db?options=x", 1)
                .unwrap()
                .with_socket_guard(no_server)
                .disabled_bounds()
                .is_empty()
        );
        // the key/value form: a quoted `options`
        // (`PgConfig` rewrites the .NET form, which has no `options`; the reader itself reads a libpq string)
        assert_eq!(
            direct("host=h dbname=d user=u options='-c search_path=x'").len(),
            6
        );
        assert_eq!(
            direct(r"host=h options=-c\ tcp_keepalives_idle=3 dbname=d").len(),
            5
        );
    }

    #[test]
    fn a_setting_the_operator_makes_in_its_own_options_is_theirs_unless_it_is_zero() {
        let options = |text: &str| {
            let raw = format!(
                "postgres://u:pw@h/db?options={}",
                text.replace(' ', "%20").replace('=', "%3D")
            );
            names(&bounded(&raw).disabled_bounds())
        };
        let missing = |left: &[&str]| -> Vec<&'static str> {
            let mut all = vec!["statement_timeout", "lock_timeout"];
            all.extend(SERVER_NAMES);
            all.into_iter().filter(|n| !left.contains(n)).collect()
        };
        let only_names = |got: Vec<(&'static str, BoundSide, BoundCause)>| -> Vec<&'static str> {
            got.into_iter().map(|(n, _, _)| n).collect()
        };
        // set to something: in force, not reported (`-c name=v`, `-cname=v`, `--name=v`, a dash for an underscore, any case)
        assert_eq!(
            only_names(options(
                "-c tcp_keepalives_idle=10 -ctcp_keepalives_count=3 --tcp-user-timeout=30000 -c STATEMENT_TIMEOUT=5s"
            )),
            missing(&[
                "tcp_keepalives_idle",
                "tcp_keepalives_count",
                "tcp_user_timeout",
                "statement_timeout"
            ])
        );
        // every one of the six set: nothing is disabled
        assert!(
            options("-c statement_timeout=1 -c lock_timeout=1 -c tcp_keepalives_idle=1 -c tcp_keepalives_interval=1 -c tcp_keepalives_count=1 -c tcp_user_timeout=1")
                .is_empty()
        );
        // set to zero: disabled, with the other cause
        let got = options(
            "-c tcp_keepalives_idle=0 -c tcp_user_timeout=0ms -c statement_timeout=00 -c lock_timeout=2000 -c tcp_keepalives_interval=5 -c tcp_keepalives_count=3",
        );
        assert_eq!(
            got,
            vec![
                (
                    "statement_timeout",
                    BoundSide::Server,
                    BoundCause::SetToZero
                ),
                (
                    "tcp_keepalives_idle",
                    BoundSide::Server,
                    BoundCause::SetToZero
                ),
                ("tcp_user_timeout", BoundSide::Server, BoundCause::SetToZero),
            ]
        );
        // the last setting of a name wins, as on the server
        assert_eq!(
            only_names(options(
                "-c tcp_keepalives_idle=0 -c tcp_keepalives_idle=9 -c tcp_keepalives_interval=1 -c tcp_keepalives_count=1 -c tcp_user_timeout=1 -c statement_timeout=1 -c lock_timeout=1"
            )),
            Vec::<&str>::new()
        );
        assert_eq!(
            only_names(options(
                "-c tcp_keepalives_idle=9 -c tcp_keepalives_idle=0 -c tcp_keepalives_interval=1 -c tcp_keepalives_count=1 -c tcp_user_timeout=1 -c statement_timeout=1 -c lock_timeout=1"
            )),
            vec!["tcp_keepalives_idle"]
        );
        // a name that only looks like a setting (in a value, a prefix) is not one
        assert_eq!(
            only_names(options(
                "-c search_path=tcp_keepalives_idle=10 -c x_tcp_user_timeout=5"
            )),
            missing(&[])
        );
    }

    /// PG2c-9, F-1 of the PG2c-8 QA: the reader MERGED every `options` of the string, the driver keeps the LAST one only
    /// (`tokio_postgres::Config::options` replaces), so `options=<all six>&options=-c work_mem=1MB` dialled with no dead-client detection
    /// and the WARN said nothing (12 of the QA's 236 shape x pool pairs).
    #[test]
    fn with_two_options_parameters_only_the_last_one_counts_as_the_driver_dials_it() {
        const ALL_SIX: &str = "-c statement_timeout=15000 -c lock_timeout=2000 -c tcp_keepalives_idle=10 -c tcp_keepalives_interval=5 -c tcp_keepalives_count=3 -c tcp_user_timeout=30000";
        let two = |first: &str, second: &str| {
            let enc = |t: &str| t.replace(' ', "%20").replace('=', "%3D");
            bounded(&format!(
                "postgres://u:pw@h/db?options={}&options={}",
                enc(first),
                enc(second)
            ))
            .disabled_bounds()
            .into_iter()
            .map(|b| b.name)
            .collect::<Vec<_>>()
        };
        let all: Vec<&str> = [
            &["statement_timeout", "lock_timeout"][..],
            &SERVER_NAMES[..],
        ]
        .concat();
        // the six, then an unrelated one: the six are gone
        assert_eq!(two(ALL_SIX, "-c work_mem=1MB"), all);
        // an unrelated one, then the six: nothing is gone
        assert_eq!(two("-c work_mem=1MB", ALL_SIX), Vec::<&str>::new());
        // the same text twice, the second with a zero: only that one
        assert_eq!(
            two(
                ALL_SIX,
                &ALL_SIX.replace("tcp_keepalives_idle=10", "tcp_keepalives_idle=0")
            ),
            vec!["tcp_keepalives_idle"]
        );
        // the six split over two parameters: the first half is not in force
        assert_eq!(
            two(
                "-c statement_timeout=15000 -c lock_timeout=2000",
                "-c tcp_keepalives_idle=10 -c tcp_keepalives_interval=5 -c tcp_keepalives_count=3 -c tcp_user_timeout=30000"
            ),
            vec!["statement_timeout", "lock_timeout"]
        );
        // an empty last `options` is the last
        assert_eq!(two(ALL_SIX, ""), all);
        // the key/value form: the same rule
        assert_eq!(
            direct(&format!(
                "host=h options='{ALL_SIX}' options='-c work_mem=1MB'"
            ))
            .len(),
            6
        );
        assert!(
            direct(&format!(
                "host=h options='-c work_mem=1MB' options='{ALL_SIX}'"
            ))
            .is_empty()
        );
    }

    #[test]
    fn the_options_text_is_read_like_the_server_reads_it() {
        assert_eq!(
            options_settings(
                r"-c search_path=a\ b  -c tcp_keepalives_count=3 -ctcp_user_timeout=7 --Statement-Timeout=9 stray -c nopair -d"
            ),
            vec![
                ("search_path".to_string(), "a b".to_string()),
                ("tcp_keepalives_count".to_string(), "3".to_string()),
                ("tcp_user_timeout".to_string(), "7".to_string()),
                ("statement_timeout".to_string(), "9".to_string()),
            ]
        );
        assert!(options_settings("").is_empty());
        assert!(options_settings("   ").is_empty());
        assert!(options_settings(r"-c a=b\").len() == 1);
    }

    /// What a real PostgreSQL 18.6 did with `-c <setting>=<spelling>` in the startup `options`, recorded by the PG2c-8 QA (`qapg8-values.sh`,
    /// 32 spellings x `tcp_keepalives_idle`, `tcp_user_timeout`, `statement_timeout`, `lock_timeout`: the four agree on every spelling)
    /// and re-run by the database-tier test `qa_pg2c8_the_zero_reader_agrees_with_the_real_server_on_value_spellings`: `Zero` is a
    /// connection whose setting reads 0 (or, for the keepalive settings, the operating system's default), `NonZero` one that has a bound,
    /// `Refused` a connection the server refuses at the start.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Server {
        Zero,
        NonZero,
        Refused,
    }

    const SERVER_TABLE: [(&str, Server); 32] = [
        ("0", Server::Zero),
        ("00", Server::Zero),
        ("000", Server::Zero),
        ("0s", Server::Zero),
        ("0ms", Server::Zero),
        ("0 ms", Server::Zero),
        ("0min", Server::Zero),
        ("0h", Server::Zero),
        (" 0", Server::Zero),
        ("0 ", Server::Zero),
        ("+0", Server::Zero),
        ("-0", Server::Zero),
        ("0.0", Server::Zero),
        ("0.4", Server::Zero),
        ("0.5", Server::Zero),
        ("0.6", Server::NonZero),
        ("0e0", Server::Zero),
        ("0x0", Server::Zero),
        ("0X0", Server::Zero),
        ("0x10", Server::NonZero),
        ("0b0", Server::Refused),
        ("1", Server::NonZero),
        ("01", Server::NonZero),
        ("010", Server::NonZero),
        ("0.0s", Server::Zero),
        ("0us", Server::Zero),
        ("0d", Server::Zero),
        ("1us", Server::Zero),
        ("499us", Server::Zero),
        ("500us", Server::Zero),
        ("0.4ms", Server::Zero),
        ("0.5ms", Server::Zero),
    ];

    #[test]
    fn the_value_reader_gives_zero_exactly_where_the_real_server_does() {
        // (PG2c-9, F-3 of the PG2c-8 QA: `0.0`, `0.4`, `+0`, `-0`, `0e0`, sub-unit values were NOT read as zero, `0x10` WAS, and `0.5` was
        // pinned as non-zero by this very test; the server's own table is the authority)
        for name in [
            "statement_timeout",
            "lock_timeout",
            "tcp_user_timeout",
            "tcp_keepalives_idle",
            "tcp_keepalives_interval",
        ] {
            for (spelling, server) in SERVER_TABLE {
                assert_eq!(
                    server_reads_zero(name, spelling),
                    server == Server::Zero,
                    "{name} = {spelling:?}: the server says {server:?}"
                );
            }
        }
        // a count has no unit: the plain spellings, and a unit is refused (not reported: the connection does not start)
        for (spelling, zero) in [
            ("0", true),
            ("00", true),
            ("0.0", true),
            ("+0", true),
            ("0x0", true),
            ("0e0", true),
            ("0.6", false),
            ("3", false),
            ("0x10", false),
            ("0s", false),
            ("0ms", false),
        ] {
            assert_eq!(
                server_reads_zero("tcp_keepalives_count", spelling),
                zero,
                "tcp_keepalives_count = {spelling:?}"
            );
        }
        // text the server refuses (or that is not a number) is not reported
        for refused in [
            "", " ", "x", "s0", "5x", "0 0", "0 s s", "-", "+", ".", "e5", "0x", "08", "0.5.5",
            "NaN", "inf",
        ] {
            assert!(
                !server_reads_zero("statement_timeout", refused),
                "{refused:?}"
            );
        }
        // the units convert to the setting's own unit and the rounding is half to even: 0.5 ms is 0, 1.5 ms is 2
        assert!(server_reads_zero("statement_timeout", "0.5ms"));
        assert!(!server_reads_zero("statement_timeout", "1.5ms"));
        assert!(server_reads_zero("tcp_keepalives_idle", "499ms"));
        assert!(server_reads_zero("tcp_keepalives_idle", "500ms"));
        assert!(!server_reads_zero("tcp_keepalives_idle", "501ms"));
        assert!(!server_reads_zero("tcp_keepalives_idle", "1000ms"));
        assert!(server_reads_zero("tcp_keepalives_idle", "0.0001min"));
        assert!(!server_reads_zero("tcp_keepalives_idle", "0.01min"));
    }

    #[test]
    fn a_key_the_operator_sets_to_zero_disables_the_clients_kernel_guard_and_says_which() {
        let client = |raw: &str| names(&direct(raw));
        let zero = |name: &'static str| (name, BoundSide::Client, BoundCause::SetToZero);
        assert_eq!(
            client("postgres://u:pw@h/db?tcp_user_timeout=0"),
            vec![zero("tcp_user_timeout")]
        );
        assert_eq!(
            client("postgres://u:pw@h/db?keepalives_idle=0&keepalives_interval=0"),
            vec![zero("keepalives_idle"), zero("keepalives_interval")]
        );
        assert_eq!(
            client("postgres://u:pw@h/db?keepalives_retries=0"),
            vec![zero("keepalives_retries")]
        );
        assert_eq!(
            client("postgres://u:pw@h/db?keepalives=0"),
            vec![zero("keepalives")]
        );
        // an encoded key, a repeated key (the last wins), a value of another number
        assert_eq!(
            client("postgres://u:pw@h/db?tcp%5Fuser%5Ftimeout=0"),
            vec![zero("tcp_user_timeout")]
        );
        assert_eq!(
            client("postgres://u:pw@h/db?tcp_user_timeout=0&tcp_user_timeout=5"),
            vec![]
        );
        // (PG2c-9, F-3 of the PG2c-8 QA: the driver sets `tcp_user_timeout` only for a value above zero and the last such value wins, so
        // a zero AFTER a positive value changes nothing: this was reported as zero)
        assert_eq!(
            client("postgres://u:pw@h/db?tcp_user_timeout=5&tcp_user_timeout=0"),
            vec![]
        );
        // a value that is not above zero is ignored by the driver and the pool leaves an operator's key alone: nothing is set
        let not_positive = |name: &'static str| (name, BoundSide::Client, BoundCause::NotPositive);
        assert_eq!(
            client(
                "postgres://u:pw@h/db?tcp_user_timeout=-1&keepalives_idle=-5&keepalives_interval=-0"
            ),
            vec![
                not_positive("tcp_user_timeout"),
                not_positive("keepalives_idle"),
                zero("keepalives_interval"),
            ]
        );
        assert_eq!(
            client("postgres://u:pw@h/db?tcp_user_timeout=-1&tcp_user_timeout=7"),
            vec![]
        );
        assert_eq!(
            client("postgres://u:pw@h/db?tcp_user_timeout=0&tcp_user_timeout=-1"),
            vec![not_positive("tcp_user_timeout")]
        );
        assert_eq!(
            client("postgres://u:pw@h/db?tcp_user_timeout=%2B0"),
            vec![zero("tcp_user_timeout")]
        );
        // `keepalives` and `keepalives_retries` are the driver's LAST value as a number (an unsigned one, `+0` is 0)
        assert_eq!(
            client("postgres://u:pw@h/db?keepalives=1&keepalives=00"),
            vec![zero("keepalives")]
        );
        assert_eq!(
            client("postgres://u:pw@h/db?keepalives=0&keepalives=1"),
            vec![]
        );
        assert_eq!(
            client("postgres://u:pw@h/db?keepalives=%2B0"),
            vec![zero("keepalives")]
        );
        assert_eq!(
            client("postgres://u:pw@h/db?keepalives_retries=0&keepalives_retries=3"),
            vec![]
        );
        assert_eq!(
            client("postgres://u:pw@h/db?keepalives_retries=3&keepalives_retries=0"),
            vec![zero("keepalives_retries")]
        );
        assert_eq!(
            client("postgres://u:pw@h/db?tcp_user_timeout=5&keepalives=1&keepalives_idle=100"),
            vec![]
        );
        // text that is not a key: a password, a value
        assert_eq!(client("postgres://u:tcp_user_timeout=0@h/db"), vec![]);
        assert_eq!(
            client("postgres://u@h/db?application_name=keepalives%3D0"),
            vec![]
        );
        // the key/value form, quoted or not
        assert_eq!(
            client("host=h dbname=d user=u keepalives=0 tcp_user_timeout='0'"),
            vec![zero("tcp_user_timeout"), zero("keepalives")]
        );
        assert_eq!(
            client("host=h dbname=d password='a b keepalives=0'"),
            vec![]
        );
        // both halves in one string, the server's first
        assert_eq!(
            client("postgres://u@h/db?options=x&keepalives=0")[..2],
            [
                (
                    "statement_timeout",
                    BoundSide::Server,
                    BoundCause::NotInOperatorOptions
                ),
                (
                    "lock_timeout",
                    BoundSide::Server,
                    BoundCause::NotInOperatorOptions
                ),
            ]
        );
        // a pool with no guard sets no kernel option, so a zero is the operator's own business
        let bare = PgConfig::new("postgres://u@h/db?tcp_user_timeout=0&keepalives=0", 1).unwrap();
        assert!(bare.disabled_bounds().is_empty());
    }

    #[test]
    fn the_description_of_a_disabled_bound_holds_a_name_and_a_cause_and_nothing_of_the_string() {
        let secret = "s3cr3t-Pa55";
        let raw = format!(
            "postgres://app:{secret}@db.internal:5432/vezha?options=-c%20search_path%3Dx&keepalives=0&application_name=x{secret}"
        );
        let bounds = bounded(&raw).disabled_bounds();
        assert!(!bounds.is_empty());
        for bound in &bounds {
            for text in [format!("{bound}"), format!("{bound:?}")] {
                for forbidden in [secret, "db.internal", "search_path", "5432", "vezha"] {
                    assert!(!text.contains(forbidden), "{text}");
                }
            }
        }
        let all: String = bounds.iter().map(|b| b.to_string()).collect();
        assert!(
            all.contains("tcp_keepalives_idle") && all.contains("keepalives (client socket"),
            "{all}"
        );
    }
}

/// VEZHA-29 S-RAW-2c: `plan_cache_mode` is a setting of the same kind as the bounds: an operator's `options` replace the pool's, and the
/// start-up WARN names it.
#[cfg(test)]
mod plan_cache_mode_tests {
    use super::*;
    use crate::config::PgConfig;

    fn pool(raw: &str) -> PgConfig {
        PgConfig::new(raw, 1)
            .unwrap()
            .with_socket_guard(SocketGuard::production())
            .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan)
    }

    fn plan_only(raw: &str) -> Vec<(BoundSide, BoundCause)> {
        pool(raw)
            .disabled_bounds()
            .into_iter()
            .filter(|b| b.name == "plan_cache_mode")
            .map(|b| (b.side, b.cause))
            .collect()
    }

    fn options(text: &str) -> String {
        format!(
            "postgres://u:pw@h/db?options={}",
            text.replace(' ', "%20").replace('=', "%3D")
        )
    }

    #[test]
    fn a_string_that_sets_no_options_loses_nothing_with_the_mode() {
        assert!(pool("postgres://u:pw@h/db").disabled_bounds().is_empty());
    }

    #[test]
    fn an_operators_options_without_the_mode_lose_it_and_it_is_named_last() {
        let got = pool(&options("-c work_mem=1MB")).disabled_bounds();
        assert_eq!(got.last().map(|b| b.name), Some("plan_cache_mode"));
        assert_eq!(
            plan_only(&options("-c work_mem=1MB")),
            vec![(BoundSide::Server, BoundCause::NotInOperatorOptions)]
        );
        // a pool with no mode does not report it
        let bare = PgConfig::new(&options("-c work_mem=1MB"), 1)
            .unwrap()
            .with_socket_guard(SocketGuard::production());
        assert!(bare.disabled_bounds().iter().all(|b| b.name != "plan_cache_mode"));
    }

    #[test]
    fn an_operators_own_force_custom_plan_is_not_reported_whatever_its_spelling() {
        for text in [
            "-c plan_cache_mode=force_custom_plan",
            "-cplan_cache_mode=force_custom_plan",
            "--plan-cache-mode=force_custom_plan",
            "-c PLAN_CACHE_MODE=FORCE_CUSTOM_PLAN",
            "-c plan_cache_mode=auto -c plan_cache_mode=force_custom_plan",
        ] {
            assert!(plan_only(&options(text)).is_empty(), "{text}");
        }
    }

    #[test]
    fn an_operators_auto_or_generic_mode_is_reported_with_its_own_cause() {
        for text in [
            "-c plan_cache_mode=auto",
            "-c plan_cache_mode=force_generic_plan",
            "-c plan_cache_mode=force_custom_plan -c plan_cache_mode=auto",
            "-c plan_cache_mode=",
        ] {
            assert_eq!(
                plan_only(&options(text)),
                vec![(BoundSide::Server, BoundCause::NotThePoolsValue)],
                "{text}"
            );
        }
    }

    #[test]
    fn the_in_tree_pool_does_not_send_the_mode_and_is_never_told_it_lost_it() {
        let raw = options("-c work_mem=1MB");
        let said = disabled_bounds(
            &raw,
            Some(&SocketGuard::production()),
            None,
            None,
        );
        assert!(said.iter().all(|b| b.name != "plan_cache_mode"));
        assert_eq!(said.len(), 4);
    }

    #[test]
    fn the_line_for_the_mode_holds_no_value_of_the_string() {
        let secret = "s3cr3t-Pa55";
        let raw = format!(
            "postgres://app:{secret}@db.internal:5432/vezha?options=-c%20plan_cache_mode%3Dauto"
        );
        let bound = pool(&raw)
            .disabled_bounds()
            .into_iter()
            .find(|b| b.name == "plan_cache_mode")
            .unwrap();
        let text = bound.to_string();
        assert_eq!(
            text,
            "plan_cache_mode (server options: the connection string sets it to a value other than the pool's)"
        );
        for forbidden in [secret, "db.internal", "auto", "vezha"] {
            assert!(!text.contains(forbidden), "{text}");
        }
    }
}
