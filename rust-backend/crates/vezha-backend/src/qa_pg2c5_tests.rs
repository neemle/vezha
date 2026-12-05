//! VEZHA-35 PG2c-5 QA, plain tier: attacks on the "a key the operator sets is left alone" rule of the kernel-level guard (the in-tree
//! pool's substring test of the lower-cased string, the adapter's `has_parameter`), and a token-based scan of the channel mapping.
//!
//! The guard is read back as the DRIVER reads it (`tokio_postgres::Config`), for the in-tree pool (`guarded_config`) and for the string
//! the adapter's pools dial (`PgConfig::dial_url`), over the spellings an operator can write a key in. What is pinned here is the
//! measured behaviour of the two rules, with its direction: where a rule does not recognise the operator's key, the GUARD'S value is
//! the one that runs (the stricter one), and where it takes a key for the operator's that is not, one setting is lost; the guard is
//! never turned off by a spelling alone, except by an operator's own `0`.

use std::time::Duration;

use vezha_adapter_postgres::{PgConfig, SocketGuard};

type Guard = (
    Option<Duration>,
    bool,
    Duration,
    Option<Duration>,
    Option<u32>,
);

fn effective(config: &tokio_postgres::Config) -> Guard {
    (
        config.get_tcp_user_timeout().copied(),
        config.get_keepalives(),
        config.get_keepalives_idle(),
        config.get_keepalives_interval(),
        config.get_keepalives_retries(),
    )
}

/// The guard of the string the ADAPTER's pools dial.
fn adapter(url: &str) -> Result<Guard, String> {
    let dial = PgConfig::new(url, 1)
        .map_err(|e| e.to_string())?
        .with_socket_guard(SocketGuard::production())
        .dial_url()
        .map_err(|e| e.to_string())?;
    dial.parse::<tokio_postgres::Config>()
        .map(|c| effective(&c))
        .map_err(|e| e.to_string())
}

/// The guard of the configuration the IN-TREE pool connects with (after its own normaliser, as `connect_postgres_within` does).
fn in_tree(url: &str) -> Result<Guard, String> {
    let normalized = crate::normalize_pg_connection_string(url).map_err(|e| e.to_string())?;
    crate::pg_pool::guarded_config(&normalized)
        .map(|c| effective(&c))
        .map_err(|e| e.to_string())
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

const PRODUCTION: Guard = (
    Some(Duration::from_secs(10)),
    true,
    Duration::from_secs(10),
    Some(Duration::from_secs(5)),
    Some(3),
);

/// The two rules agree on the plain spellings: no key (the guard), a lower-case key (the operator's), a repeated key (the driver's
/// last one is the operator's), a value of `0` (the operator's choice to switch it off), a trailing `?`.
#[test]
fn qa_both_rules_agree_on_the_plain_spellings_of_an_operators_key() {
    let base = "postgres://u:p@h:5432/db";
    for (url, want) in [
        (base.to_string(), PRODUCTION),
        (format!("{base}?sslmode=disable"), PRODUCTION),
        (
            format!("{base}?keepalives_idle=60"),
            (Some(secs(10)), true, secs(60), Some(secs(5)), Some(3)),
        ),
        (
            format!("{base}?tcp_user_timeout=0"),
            // the driver stores `0` as "not set": the operator switched the kernel timeout off, the guard did not put its own back
            (None, true, secs(10), Some(secs(5)), Some(3)),
        ),
        (
            format!("{base}?keepalives_idle=6&keepalives_idle=61"),
            (Some(secs(10)), true, secs(61), Some(secs(5)), Some(3)),
        ),
        (
            format!("{base}?keepalives_retries=9&keepalives_interval=2"),
            (Some(secs(10)), true, secs(10), Some(secs(2)), Some(9)),
        ),
    ] {
        assert_eq!(adapter(&url), Ok(want), "the adapter's rule: {url}");
        assert_eq!(in_tree(&url), Ok(want), "the in-tree rule: {url}");
    }
}

/// An upper-case key is not a key the driver knows (`tokio_postgres` matches the names exactly): the string is REFUSED when the driver
/// parses it, by the guard's rule as before it (the rule lower-cases the text to look for the key, so it takes the key for the
/// operator's and adds none; the refusal is the driver's, at the first dial). Nothing is silently unguarded.
#[test]
fn qa_an_upper_case_key_is_refused_by_the_driver_not_silently_unguarded() {
    let url = "postgres://u:p@h/db?KEEPALIVES_IDLE=60";
    assert!(
        url.parse::<tokio_postgres::Config>().is_err(),
        "the control"
    );
    assert!(adapter(url).is_err());
    assert!(in_tree(url).is_err());
}

/// A URL-encoded key (`keepalives%5Fidle`) is decoded by the driver but not recognised by either rule: the operator's value is parsed
/// first and the guard's key is added after it, so the GUARD's 10 s wins over the operator's 60 (stricter, not weaker): the operator's
/// override is ignored in this spelling. (A finding of low severity: the documented override is the plain key.)
#[test]
fn qa_a_url_encoded_operator_key_is_overridden_by_the_guard_in_both_rules() {
    let url = "postgres://u:p@h/db?keepalives%5Fidle=60";
    let parsed: tokio_postgres::Config = url.parse().expect("the driver decodes the key");
    assert_eq!(
        parsed.get_keepalives_idle(),
        secs(60),
        "the control: the operator's key is understood by the driver"
    );
    assert_eq!(adapter(url), Ok(PRODUCTION), "the adapter's rule");
    assert_eq!(in_tree(url), Ok(PRODUCTION), "the in-tree rule");
}

/// The in-tree rule is a substring test of the whole string: the text of a key anywhere (a value, an application name, a password) makes it
/// skip that setting, so the setting is LOST (the driver's default, which for `tcp_user_timeout` is none: the kernel's 15 minutes). The
/// adapter's rule looks at the position of a key (`?key=`, `&key=`, a word of a key/value string) and keeps the guard. The two rules
/// diverge on a string that the operator wrote and the guard misreads in one of them: measured, with the direction (the in-tree
/// pool loses a setting; nothing is ever set wrongly).
#[test]
fn qa_the_text_of_a_key_inside_a_value_makes_the_in_tree_rule_lose_that_setting() {
    // `=` is legal inside a query value
    let url = "postgres://u:p@h/db?application_name=tcp_user_timeout=5";
    let parsed: tokio_postgres::Config = url.parse().expect("the driver reads it");
    assert_eq!(
        parsed.get_tcp_user_timeout(),
        None,
        "the control: `tcp_user_timeout` is NOT set by this string, it is the text of a value"
    );
    let adapter_guard = adapter(url).expect("the adapter's rule parses it");
    assert_eq!(
        adapter_guard, PRODUCTION,
        "the adapter's rule keeps the guard: the text is not at the position of a key"
    );
    let in_tree_guard = in_tree(url).expect("the in-tree rule parses it");
    assert_eq!(
        in_tree_guard.0, None,
        "the in-tree rule took the text for the operator's key and left `tcp_user_timeout` unset (the guard's other three are set)"
    );
    assert_eq!(
        (in_tree_guard.2, in_tree_guard.3, in_tree_guard.4),
        (secs(10), Some(secs(5)), Some(3))
    );
}

/// A `.NET` form string is rebuilt by the normaliser from `host`, `port`, `database`, `user` and `password` only (the operator's other
/// keys are DROPPED: there is no override in this form), so the guard is always the production one; the password is quoted, and a
/// password that contains the text of a key is the same case as above for the in-tree rule (and for the adapter's, whose key/value
/// rule reads words: a space inside the quoted password makes a word that starts with the key).
#[test]
fn qa_the_dotnet_form_drops_the_operators_keys_and_a_password_with_a_keys_text_loses_one_setting() {
    let plain = "Host=h;Database=d;Username=u;Password=p;Keepalives_Idle=60";
    assert_eq!(adapter(plain), Ok(PRODUCTION), "no override in this form");
    assert_eq!(in_tree(plain), Ok(PRODUCTION), "no override in this form");
    let odd_password = "Host=h;Database=d;Username=u;Password=a keepalives_idle=1";
    let adapter_guard = adapter(odd_password).expect("parses");
    let in_tree_guard = in_tree(odd_password).expect("parses");
    assert_eq!(
        (adapter_guard.2, in_tree_guard.2),
        (secs(2 * 3600), secs(2 * 3600)),
        "both rules read the password's text as an operator's `keepalives_idle` and set none: the driver's default (two hours) runs"
    );
    assert_eq!(adapter_guard.0, Some(secs(10)));
    assert_eq!(in_tree_guard.0, Some(secs(10)));
}

/// An address that is not a TCP one (a Unix socket directory) and a list of hosts take the keys without an error (the driver applies the
/// TCP options to TCP connections only).
#[test]
fn qa_unix_socket_and_host_list_strings_still_parse_with_the_guard() {
    for url in [
        "postgres://u@%2Fvar%2Frun%2Fpostgresql/db",
        "postgres://u@a:5432,b:5433/db",
        "postgres://u:p@[fd00:c5::2]:5432/db",
    ] {
        assert!(adapter(url).is_ok(), "{url}");
        assert!(in_tree(url).is_ok(), "{url}");
    }
}

/// QA of C-1: a scan of the TOKEN `channel_error` (not of one spelling of the call), so a closure (`.map_err(|e| channel_error(e))`) or
/// a path (`.map_err(super::channel_error)`) is as visible as `.map_err(channel_error)`. Every use of the write mapping must follow a
/// call of one of the four writes of the channel service.
const WRITES: [&str; 4] = ["create", "update", "delete", "test_send"];

fn uses_of_the_write_mapping_outside_the_writes(source: &str) -> Vec<String> {
    let lines: Vec<&str> = source.lines().collect();
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        let uses = code
            .match_indices("channel_error")
            .filter(|(i, _)| {
                let before = code[..*i].chars().next_back();
                let after = code[*i + "channel_error".len()..].chars().next();
                !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                    && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
            })
            .count();
        if uses == 0 || code.contains("fn channel_error(") {
            continue;
        }
        let start = (0..at)
            .rev()
            .find(|i| lines[*i].trim_start().contains("fn "))
            .unwrap_or(0);
        // the read mapping delegates every error but a cut connection to the write mapping: that use is not a route
        if lines[start].contains("fn channel_read_error(") {
            continue;
        }
        let context = lines[start..at].join("\n");
        let call: String = context
            .rfind(".channels")
            .map(|position| {
                context[position + ".channels".len()..]
                    .trim_start()
                    .strip_prefix('.')
                    .unwrap_or("")
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect()
            })
            .unwrap_or_default();
        if !WRITES.contains(&call.as_str()) {
            found.push(format!("line {}: `{call}`", at + 1));
        }
    }
    found
}

#[test]
fn qa_the_write_mapping_is_used_after_the_four_writes_only_in_whatever_spelling() {
    let source = include_str!("http/notification_channels.rs");
    let production = source
        .split("\n#[cfg(test)]")
        .next()
        .expect("the production text");
    let found = uses_of_the_write_mapping_outside_the_writes(production);
    assert!(found.is_empty(), "{found:#?}");
    let uses = production
        .lines()
        .filter(|l| !l.trim_start().starts_with("//") && !l.contains("fn channel_error("))
        .filter(|l| {
            l.contains("channel_error")
                && !l.contains("channel_read_error")
                && !l.contains("other => channel_error(other)")
        })
        .count();
    assert_eq!(uses, WRITES.len(), "one use per write");
}

#[test]
fn qa_the_token_scan_sees_the_spellings_the_call_scan_cannot() {
    let closure = "async fn read_it() {\n    let rows = state\n        .channels\n        .deliveries_of_cluster(id)\n        .await\n        .map_err(|e| channel_error(e))?;\n}";
    let path = "async fn read_it() {\n    let rows = state\n        .channels\n        .list_with_last_delivery(id)\n        .await\n        .map_err(super::notification_channels::channel_error)?;\n}";
    let write = "async fn make() {\n    let v = state\n        .channels\n        .create(x)\n        .await\n        .map_err(|e| channel_error(e))?;\n}";
    let read_mapping =
        "async fn read_it() {\n    state.channels.list(id).await.map_err(channel_read_error)?;\n}";
    assert_eq!(
        uses_of_the_write_mapping_outside_the_writes(closure).len(),
        1
    );
    assert_eq!(uses_of_the_write_mapping_outside_the_writes(path).len(), 1);
    assert!(uses_of_the_write_mapping_outside_the_writes(write).is_empty());
    assert!(uses_of_the_write_mapping_outside_the_writes(read_mapping).is_empty());
    // the call scan of `pg2c4_channel_read_tests` only examines a line that contains the exact text `.map_err(channel_error)`: neither of
    // the two spellings above contains it, so that scan never looks at them (the premise of this test)
    assert!(!closure.contains(".map_err(channel_error)"));
    assert!(!path.contains(".map_err(channel_error)"));
}
