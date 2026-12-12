//! VEZHA-35 PG2c-5 QA, plain tier: attacks on the "a key the operator sets is left alone" rule of the kernel-level guard (in PG2c-5 the
//! in-tree pool's substring test of the lower-cased string and the adapter's `has_parameter`; since PG2c-6 ONE rule, the adapter's
//! `names_connection_parameter`, for both). The two tests that pinned the PG2c-5 divergence are FLIPPED (rulebook 701.1, F-4 of the
//! PG2c-5 QA, each says so); the token-based scan of the channel mapping that was also here is adopted by `pg2c4_channel_read_tests`
//! (F-7), where it replaced the exact-text scan.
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
    Some(Duration::from_secs(30)),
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
            (Some(secs(30)), true, secs(60), Some(secs(5)), Some(3)),
        ),
        (
            format!("{base}?tcp_user_timeout=0"),
            // the driver stores `0` as "not set": the operator switched the kernel timeout off, the guard did not put its own back
            (None, true, secs(10), Some(secs(5)), Some(3)),
        ),
        (
            format!("{base}?keepalives_idle=6&keepalives_idle=61"),
            (Some(secs(30)), true, secs(61), Some(secs(5)), Some(3)),
        ),
        (
            format!("{base}?keepalives_retries=9&keepalives_interval=2"),
            (Some(secs(30)), true, secs(10), Some(secs(2)), Some(9)),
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

/// A URL-encoded key (`keepalives%5Fidle`) is decoded by the driver, and since PG2c-7 by both rules too (rulebook 701.1, FLIPPED: it was
/// `qa_a_url_encoded_operator_key_is_overridden_by_the_guard_in_both_rules`, which pinned that neither rule recognised the encoded key, so
/// the guard's 10 s won over the operator's 60 s; the adapter's rule is now the driver's own sequence, `conn_url`, which decodes a key
/// like the driver does, F-3 of the PG2c-6 QA): the operator's value is the effective one in the adapter's pools and in the in-tree pool.
#[test]
fn qa_a_url_encoded_operator_key_is_the_operators_in_both_rules() {
    let url = "postgres://u:p@h/db?keepalives%5Fidle=60";
    let parsed: tokio_postgres::Config = url.parse().expect("the driver decodes the key");
    assert_eq!(
        parsed.get_keepalives_idle(),
        secs(60),
        "the control: the operator's key is understood by the driver"
    );
    let operators = (Some(secs(30)), true, secs(60), Some(secs(5)), Some(3));
    assert_eq!(adapter(url), Ok(operators), "the adapter's rule");
    assert_eq!(in_tree(url), Ok(operators), "the in-tree rule");
}

/// FLIPPED in PG2c-6 (rulebook 701.1, F-4 of the PG2c-5 QA; it was `qa_the_text_of_a_key_inside_a_value_makes_the_in_tree_rule_lose_that_setting`,
/// which pinned the PG2c-5 behaviour: the in-tree rule was a substring test of the whole string, so the TEXT of a key anywhere (a value, an
/// application name, a password) made it skip that setting and `tcp_user_timeout` was left unset, the kernel's 15 minutes, while the adapter's
/// rule kept the guard). Now both pools use ONE rule, the adapter's `names_connection_parameter`, which reads the keys of the query like the
/// driver does: the text of a key inside a value, a `?` inside a value, an encoded `&` are not keys, and the guard is complete in both.
#[test]
fn qa_the_text_of_a_key_inside_a_value_loses_no_setting_in_either_rule() {
    for url in [
        // `=` is legal inside a query value
        "postgres://u:p@h/db?application_name=tcp_user_timeout=5",
        "postgres://u:p@h/db?application_name=x?tcp_user_timeout=5",
        "postgres://u:p@h/db?application_name=x%26tcp_user_timeout=5",
    ] {
        let parsed: tokio_postgres::Config = url.parse().expect("the driver reads it");
        assert_eq!(
            parsed.get_tcp_user_timeout(),
            None,
            "the control: `tcp_user_timeout` is NOT set by `{url}`, it is the text of a value"
        );
        assert_eq!(adapter(url), Ok(PRODUCTION), "the adapter's rule: {url}");
        assert_eq!(in_tree(url), Ok(PRODUCTION), "the in-tree rule: {url}");
    }
}

/// A `.NET` form string is rebuilt by the normaliser from `host`, `port`, `database`, `user` and `password` only (the operator's other
/// keys are DROPPED: there is no override in this form), so the guard is always the production one. FLIPPED in PG2c-6 (701.1, F-4; it was
/// `qa_the_dotnet_form_drops_the_operators_keys_and_a_password_with_a_keys_text_loses_one_setting`, which pinned that a password holding the
/// text of a key lost that setting in BOTH rules, the driver's two hours running for `keepalives_idle`): the password is a quoted value of
/// the key/value string, not a key, and the guard is complete in both rules. The text of `options=` in a password does not make the
/// repositories' pools drop their statement bound either.
#[test]
fn qa_the_dotnet_form_drops_the_operators_keys_and_a_password_with_a_keys_text_loses_no_setting() {
    let plain = "Host=h;Database=d;Username=u;Password=p;Keepalives_Idle=60";
    assert_eq!(adapter(plain), Ok(PRODUCTION), "no override in this form");
    assert_eq!(in_tree(plain), Ok(PRODUCTION), "no override in this form");
    for password in [
        "a keepalives_idle=1",
        "keepalives_idle=1 tcp_user_timeout=2 keepalives_interval=3 keepalives_retries=4",
        "it's keepalives_idle=1",
    ] {
        let odd_password = format!("Host=h;Database=d;Username=u;Password={password}");
        assert_eq!(adapter(&odd_password), Ok(PRODUCTION), "{password}");
        assert_eq!(in_tree(&odd_password), Ok(PRODUCTION), "{password}");
    }
    let options_text = vezha_adapter_postgres::PgConfig::new(
        "Host=h;Database=d;Username=u;Password=a options=1",
        1,
    )
    .expect("a configuration")
    .with_statement_timeout(Duration::from_secs(15));
    assert!(
        options_text.dial_string().is_ok(),
        "the text `options=` inside a password is not an `options` parameter"
    );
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
