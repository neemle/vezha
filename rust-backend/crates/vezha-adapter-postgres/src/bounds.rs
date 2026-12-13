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

use crate::config::{SocketGuard, parameter_pairs};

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
    /// The connection string sets `options` itself, and an operator's `options` replace the pool's whole set (a second `options`
    /// parameter would leave the winner to the driver): the bound is not in the operator's text.
    NotInOperatorOptions,
    /// The operator's own text sets it to zero, which every one of these settings reads as "off" (or "the system default").
    SetToZero,
}

/// One bound the pool would set that the operator's connection string disables (VEZHA-35 PG2c-8, F-4 / owner recommendation of the PG2c-7
/// QA: a string with its own `options` used to be accepted silently, and the connections lost the server's dead-client detection with no
/// line in the log). Holds names and causes only: **never a value, a host or any part of the string** (a password may be in any part).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisabledBound {
    /// The setting: `tcp_keepalives_idle`, `tcp_keepalives_interval`, `tcp_keepalives_count`, `tcp_user_timeout`, `statement_timeout`,
    /// `lock_timeout` on the server's side; `tcp_user_timeout`, `keepalives_idle`, `keepalives_interval`, `keepalives_retries`,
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
        };
        write!(f, "{} ({side}: {cause})", self.name)
    }
}

/// The bounds that `connection` DISABLES out of the ones the pool would set with `guard` (and, for a repositories' pool, the per-connection
/// `statement` and `lock` bounds): the SERVER's `options` (the string sets `options` itself, so the pool's are not sent, and the operator's
/// text does not set the name, or sets it to 0) and the CLIENT's kernel guard (a key of the string that sets one of the four to 0, or
/// `keepalives=0`). An operator who sets a name to a value other than zero has taken the bound into their own hands: it is not reported.
///
/// Pure, and independent of any logging: the composition root decides when and how often to say it (`pg_bounds_warning` of the backend).
/// The order is the server's settings in the order the pool sends them, then the client's.
pub fn disabled_bounds(
    connection: &str,
    guard: Option<&SocketGuard>,
    statement: Option<Duration>,
    lock: Option<Duration>,
) -> Vec<DisabledBound> {
    let pairs = parameter_pairs(connection);
    let mut found = Vec::new();
    // the server's half: only an operator's `options` can stand in the way (the pool adds its own parameter otherwise)
    let operator_options: Vec<&str> = pairs
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("options"))
        .map(|(_, value)| value.as_str())
        .collect();
    if !operator_options.is_empty() {
        let operator: Vec<(String, String)> = operator_options
            .iter()
            .flat_map(|text| options_settings(text))
            .collect();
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
        for name in wanted {
            // the last setting of a name wins, as on the server
            let cause = match operator.iter().rev().find(|(set, _)| set == name) {
                None => Some(BoundCause::NotInOperatorOptions),
                Some((_, value)) if is_zero_setting(value) => Some(BoundCause::SetToZero),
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
    // the client's half: a key the operator set to zero (the pool leaves an operator's key alone, so the zero stands)
    let zero_value = |key: &str| {
        pairs
            .iter()
            .rev()
            .find(|(name, _)| name.eq_ignore_ascii_case(key))
            .is_some_and(|(_, value)| is_zero_setting(value))
    };
    let Some(guard) = guard else {
        return found;
    };
    for (key, _) in guard.parameters() {
        if zero_value(key) {
            found.push(DisabledBound {
                name: key,
                side: BoundSide::Client,
                cause: BoundCause::SetToZero,
            });
        }
    }
    // `keepalives=0` switches TCP keepalive off whatever the three keepalive keys say
    if zero_value("keepalives") {
        found.push(DisabledBound {
            name: "keepalives",
            side: BoundSide::Client,
            cause: BoundCause::SetToZero,
        });
    }
    found
}

/// A server setting's value that means "off" or "the default" (`0`, `0s`, `0ms`, `00`): a run of digits that are all zero, with or without
/// a unit. A value that is not a number is not zero (the operator wrote something; the server will say if it is wrong).
fn is_zero_setting(value: &str) -> bool {
    let digits: String = value
        .trim()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    // (`0.5` is not zero: the server refuses a fraction, it does not read it as an off switch)
    let fraction = value.trim()[digits.len()..].starts_with('.');
    !digits.is_empty() && !fraction && digits.chars().all(|c| c == '0')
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
        for zero in ["0", "00", "0s", "0ms", " 0 ", "0 min"] {
            assert!(is_zero_setting(zero), "{zero:?}");
        }
        for nonzero in ["", "x", "10", "01", "0.5", "-0", "s0", "1000"] {
            assert!(!is_zero_setting(nonzero), "{nonzero:?}");
        }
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
        assert_eq!(
            client("postgres://u:pw@h/db?tcp_user_timeout=5&tcp_user_timeout=0"),
            vec![zero("tcp_user_timeout")]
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
