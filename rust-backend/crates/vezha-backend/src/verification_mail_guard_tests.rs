//! Tests of the platform-wide verification-mail limits that need no database (VEZHA-235). The
//! tests that send mail through the route (the global ceiling, the per-source and per-domain
//! budgets end to end, the schema script) are in `http_characterization_alerts_tests`, next to
//! the VEZHA-201 caps they extend.

use std::collections::HashMap;

use axum::http::{HeaderMap, HeaderValue};
use axum::response::IntoResponse;
use uuid::Uuid;

use super::datetime::test_support::utc;
use super::verification_mail_guard::{
    CODE_CEILING, CODE_PER_DOMAIN, CODE_PER_SOURCE, DEFAULT_DAILY_CEILING,
    DEFAULT_PER_DOMAIN_PER_DAY, DEFAULT_PER_IP_PER_HOUR, MAX_LIMIT, MAX_TRACKED_SOURCES, Refusal,
    VerificationMailGuard, VerificationMailLimits, WindowTable, parse_limit, recipient_domain_key,
    utc_day_start,
};
use super::{ApiError, AppConfig, client_ip};

fn guard(limits: VerificationMailLimits) -> VerificationMailGuard {
    VerificationMailGuard::new(limits)
}

fn limits(ceiling: u32, per_ip: u32, per_domain: u32) -> VerificationMailLimits {
    VerificationMailLimits {
        daily_ceiling: ceiling,
        per_ip_per_hour: per_ip,
        per_domain_per_day: per_domain,
    }
}

// ---- the settings -----------------------------------------------------------------------

/// The defaults are the numbers the ticket gave, finite, and in an order that makes sense.
#[test]
fn the_defaults_are_finite_and_the_agreed_numbers() {
    assert_eq!(DEFAULT_DAILY_CEILING, 2000);
    assert_eq!(DEFAULT_PER_IP_PER_HOUR, 20);
    assert_eq!(DEFAULT_PER_DOMAIN_PER_DAY, 50);
    assert_eq!(
        VerificationMailLimits::default(),
        limits(2000, 20, 50),
        "no setting at all gives these"
    );
}

/// Unset or blank is the default, a whole number from 0 (off) to the maximum is taken as it is,
/// and everything else is an error that names the setting.
#[test]
fn a_limit_setting_is_bounds_checked() {
    let name = "VERIFICATION_MAIL_DAILY_CEILING";
    assert_eq!(parse_limit(name, None, 7), Ok(7));
    assert_eq!(parse_limit(name, Some(""), 7), Ok(7));
    assert_eq!(parse_limit(name, Some("   "), 7), Ok(7));
    assert_eq!(
        parse_limit(name, Some("0"), 7),
        Ok(0),
        "0 turns the limit off"
    );
    assert_eq!(parse_limit(name, Some(" 12 "), 7), Ok(12));
    assert_eq!(
        parse_limit(name, Some(&MAX_LIMIT.to_string()), 7),
        Ok(MAX_LIMIT)
    );
    for bad in [
        "2000x",
        "twenty",
        "-1",
        "1.5",
        "2 000",
        "1000001",
        "99999999999",
        "0x10",
    ] {
        let err = parse_limit(name, Some(bad), 7).expect_err(bad);
        assert!(
            err.contains(name) && err.contains(&MAX_LIMIT.to_string()),
            "the message names the setting and its range: {err}"
        );
    }
}

/// The start-up note (VEZHA-235 TL): given only when the per-source budget is on and no proxy
/// hop is configured; it names the settings and carries no digit of a limit and no address.
#[test]
fn the_startup_note_says_the_source_budget_is_inactive_without_a_proxy_count() {
    let note = limits(2000, 20, 50)
        .startup_note(0)
        .expect("budget on, count 0: the operator is told");
    assert!(
        note.contains("VERIFICATION_MAIL_PER_IP_PER_HOUR") && note.contains("TRUSTED_PROXY_COUNT"),
        "{note}"
    );
    assert!(!note.contains("20") && !note.contains('@'), "{note}");
    assert_eq!(
        limits(2000, 20, 50).startup_note(1),
        None,
        "a proxy count is set: the budget is active"
    );
    assert_eq!(
        limits(2000, 0, 50).startup_note(0),
        None,
        "the per-source budget is off: nothing to say"
    );
    assert_eq!(
        VerificationMailLimits::default().startup_note(0),
        Some(note)
    );
}

fn config_with(pairs: &[(&'static str, &'static str)]) -> anyhow::Result<AppConfig> {
    let mut all: Vec<(&'static str, &'static str)> = vec![
        ("OIDC_ISSUER_URL", "http://idp.test/realms/vz/"),
        ("OIDC_CLIENT_ID", "vezha"),
        ("KEYCLOAK_ADMIN", "admin"),
    ];
    all.extend_from_slice(pairs);
    let map: HashMap<&'static str, &'static str> = all.into_iter().collect();
    AppConfig::from_lookup(&move |key: &str| map.get(key).map(|v| (*v).to_string()))
}

/// The configuration carries each setting into the limits, and a typo in any of them stops the
/// start (the configuration cannot be built), like `TRUSTED_PROXY_COUNT`.
#[test]
fn the_configuration_reads_the_three_settings_and_a_typo_stops_the_start() {
    assert_eq!(
        config_with(&[]).unwrap().verification_mail_limits,
        VerificationMailLimits::default()
    );
    let config = config_with(&[
        ("VERIFICATION_MAIL_DAILY_CEILING", "500"),
        ("VERIFICATION_MAIL_PER_IP_PER_HOUR", "0"),
        ("VERIFICATION_MAIL_PER_DOMAIN_PER_DAY", " 7 "),
    ])
    .unwrap();
    assert_eq!(config.verification_mail_limits, limits(500, 0, 7));
    for name in [
        "VERIFICATION_MAIL_DAILY_CEILING",
        "VERIFICATION_MAIL_PER_IP_PER_HOUR",
        "VERIFICATION_MAIL_PER_DOMAIN_PER_DAY",
    ] {
        for bad in ["2OO0", "-5", "lots", "1000001"] {
            let err = config_with(&[(name, bad)])
                .err()
                .unwrap_or_else(|| panic!("{name}={bad} must stop the start"));
            assert!(err.to_string().contains(name), "{err}");
        }
    }
}

// ---- the answers --------------------------------------------------------------------------

/// The three refusals are 429s with fixed texts that carry no digit (no count) and no address, and
/// each answer has a `Retry-After` in seconds; a 429 of the existing caps has none.
#[test]
fn a_refusal_is_a_fixed_429_with_retry_after_and_no_count() {
    for (refusal, code) in [
        (Refusal::PerSource, 0x0006_001D),
        (Refusal::PerDomain, 0x0006_001E),
        (Refusal::Ceiling, 0x0006_001F),
    ] {
        assert_eq!(refusal.code(), code);
        assert!(
            !refusal.message().chars().any(|c| c.is_ascii_digit()),
            "{}",
            refusal.message()
        );
        assert!(!refusal.message().contains('@'));
        let response = refusal.into_api_error().into_response();
        assert_eq!(response.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
        let retry = response
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .expect("Retry-After")
            .to_str()
            .unwrap()
            .parse::<u64>()
            .expect("seconds");
        assert!((1..=24 * 3600).contains(&retry), "{retry}");
    }
    assert_eq!(
        [CODE_PER_SOURCE, CODE_PER_DOMAIN, CODE_CEILING],
        [0x0006_001D, 0x0006_001E, 0x0006_001F]
    );
    // the per-user cap (0x0006001C) answered by the plain constructor has none; its wait (VEZHA-234)
    // is attached by the send log, see `a_send_cap_refusal_carries_the_wait_it_was_given`
    let existing = ApiError::too_many_requests(0x0006001C, "x").into_response();
    assert!(
        existing
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .is_none()
    );
}

/// swagger.json documents the three codes under the 429 of send-otp and says they carry
/// Retry-After (the consistency test of main.rs compares the handler's codes with the document;
/// this one pins the three codes of the module).
#[test]
fn swagger_documents_the_three_codes_of_the_limits() {
    let spec: serde_json::Value = serde_json::from_str(super::SWAGGER_SPEC_JSON).unwrap();
    let description = spec["paths"]["/api/notifications/channels/{channel_id}/send-otp"]["post"]
        ["responses"]["429"]["description"]
        .as_str()
        .expect("a 429 description");
    for refusal in [Refusal::PerSource, Refusal::PerDomain, Refusal::Ceiling] {
        assert!(
            description.contains(&format!("0x{:08X}", refusal.code())),
            "{description}"
        );
    }
    assert!(description.contains("Retry-After"));
}

// ---- the windows ----------------------------------------------------------------------------

#[test]
fn a_window_admits_up_to_the_limit_and_expires_after_its_length() {
    let mut table = WindowTable::new(3600, 100);
    for _ in 0..3 {
        assert!(table.admits("k", 1000, 3));
        table.take("k", 1000);
    }
    assert!(!table.admits("k", 1000, 3));
    assert!(
        !table.admits("k", 1000 + 3599, 3),
        "still inside the window"
    );
    assert!(table.admits("k", 1000 + 3600, 3), "the window is over");
    assert!(table.admits("other", 1000, 3), "another key has its own");
    // the first take after expiry starts a fresh window
    table.take("k", 1000 + 3600);
    assert!(table.admits("k", 1000 + 3601, 3));
    assert!(table.admits("k", 1000 + 3601, 2));
    assert!(!table.admits("k", 1000 + 3601, 1));
}

/// A clock that moves back never lets a window expire early.
#[test]
fn a_clock_that_moves_back_does_not_expire_a_window() {
    let mut table = WindowTable::new(3600, 100);
    table.take("k", 10_000);
    assert!(!table.admits("k", 5_000, 1));
}

#[test]
fn giving_back_takes_one_from_the_window_it_came_from_only() {
    let mut table = WindowTable::new(3600, 100);
    let first = table.take("k", 1000);
    table.take("k", 1001);
    table.give_back("k", first);
    assert!(table.admits("k", 1002, 2), "one is left of two");
    assert!(!table.admits("k", 1002, 1));
    // a window that has since been replaced is not touched
    let replaced = table.take("k", 1000 + 3600);
    table.give_back("k", first);
    assert!(!table.admits("k", 1000 + 3600, 1));
    table.give_back("k", replaced);
    assert!(table.admits("k", 1000 + 3600, 1));
    table.give_back("never-seen", 5); // no panic
}

/// Memory is bounded: a flood of distinct keys never holds more than the cap, expired windows
/// go first, and when everything is live the OLDEST windows go (never the newest).
#[test]
fn a_table_never_holds_more_than_its_cap_and_drops_expired_then_oldest() {
    let cap = 64;
    let mut table = WindowTable::new(3600, cap);
    for n in 0..(cap * 20) {
        table.take(&format!("key-{n}"), 1000 + n as i64);
        assert!(table.len() <= cap, "{} entries after {n}", table.len());
    }
    // the newest keys are the ones kept
    let newest = format!("key-{}", cap * 20 - 1);
    assert!(!table.admits(&newest, 1000 + (cap * 20) as i64, 1));
    assert!(
        table.admits("key-0", 1000 + (cap * 20) as i64, 1),
        "the oldest is gone"
    );

    // expired windows are purged before any live one is dropped
    let mut table = WindowTable::new(100, cap);
    for n in 0..cap {
        table.take(&format!("old-{n}"), 0);
    }
    assert_eq!(table.len(), cap);
    table.take("fresh", 500); // every old window ended at 100
    assert_eq!(
        table.len(),
        1,
        "the expired entries were purged, not the live one"
    );
    assert!(!table.admits("fresh", 500, 1));

    // a cap of 0 is a cap of 1, never "no cap"
    let mut tiny = WindowTable::new(100, 0);
    for n in 0..10 {
        tiny.take(&format!("k{n}"), n);
    }
    assert_eq!(tiny.len(), 1);
}

/// The guard's two tables are bounded the same way when driven through `admit_sources`.
#[test]
fn a_flood_of_sources_and_domains_stays_within_the_cap() {
    let g = guard(limits(0, 1000, 1000));
    let user = Uuid::new_v4();
    let now = utc(2026, 11, 21, 12, 0, 0);
    for n in 0..(MAX_TRACKED_SOURCES * 2 + 17) {
        let source = format!("10.{}.{}.{}", n / 65536, (n / 256) % 256, n % 256);
        let domain = format!("d{n}.example");
        g.admit_sources(Some(&source), Some(&domain), user, now)
            .unwrap();
        let (sources, domains) = g.tracked();
        assert!(sources <= MAX_TRACKED_SOURCES && domains <= MAX_TRACKED_SOURCES);
    }
}

// ---- the in-memory limits -----------------------------------------------------------------

#[test]
fn the_source_budget_trips_at_the_limit_and_only_for_that_source() {
    let g = guard(limits(0, 3, 0));
    let user = Uuid::new_v4();
    let now = utc(2026, 11, 21, 12, 0, 0);
    for _ in 0..3 {
        g.admit_sources(Some("203.0.113.5"), None, user, now)
            .unwrap();
    }
    assert_eq!(
        g.admit_sources(Some("203.0.113.5"), None, user, now)
            .unwrap_err(),
        Refusal::PerSource
    );
    g.admit_sources(Some("203.0.113.6"), None, user, now)
        .unwrap();
    // an hour later the window is over
    let later = super::datetime::plus_seconds(now, 3600);
    g.admit_sources(Some("203.0.113.5"), None, user, later)
        .unwrap();
    assert_eq!(g.refused_count(Refusal::PerSource), 1);
}

#[test]
fn the_domain_budget_trips_at_the_limit_and_resets_after_a_day() {
    let g = guard(limits(0, 0, 4));
    let user = Uuid::new_v4();
    let now = utc(2026, 11, 21, 12, 0, 0);
    for _ in 0..4 {
        g.admit_sources(None, Some("victim.test"), user, now)
            .unwrap();
    }
    assert_eq!(
        g.admit_sources(None, Some("victim.test"), user, now)
            .unwrap_err(),
        Refusal::PerDomain
    );
    g.admit_sources(None, Some("other.test"), user, now)
        .unwrap();
    let after_hours = super::datetime::plus_seconds(now, 23 * 3600);
    assert!(
        g.admit_sources(None, Some("victim.test"), user, after_hours)
            .is_err()
    );
    let after_day = super::datetime::plus_seconds(now, 24 * 3600);
    g.admit_sources(None, Some("victim.test"), user, after_day)
        .unwrap();
}

/// A request one limit refuses takes NOTHING from the other: a source that is over its budget
/// does not use up its victim domain's budget, and the other way round.
#[test]
fn a_refused_request_takes_nothing_from_the_other_limit() {
    let g = guard(limits(0, 2, 2));
    let user = Uuid::new_v4();
    let now = utc(2026, 11, 21, 12, 0, 0);
    g.admit_sources(Some("src-a"), Some("victim.test"), user, now)
        .unwrap();
    g.admit_sources(Some("src-a"), Some("other.test"), user, now)
        .unwrap();
    // src-a is at its limit: ten refused requests toward victim.test cost victim.test nothing
    for _ in 0..10 {
        assert_eq!(
            g.admit_sources(Some("src-a"), Some("victim.test"), user, now)
                .unwrap_err(),
            Refusal::PerSource
        );
    }
    g.admit_sources(Some("src-b"), Some("victim.test"), user, now)
        .unwrap();
    assert_eq!(
        g.admit_sources(Some("src-c"), Some("victim.test"), user, now)
            .unwrap_err(),
        Refusal::PerDomain,
        "two real sends to victim.test are all it had: the refused ones took none"
    );
    // and a domain refusal takes nothing from src-c's source budget
    g.admit_sources(Some("src-c"), Some("fresh.test"), user, now)
        .unwrap();
    g.admit_sources(Some("src-c"), Some("fresh2.test"), user, now)
        .unwrap();
    assert_eq!(
        g.admit_sources(Some("src-c"), Some("fresh3.test"), user, now)
            .unwrap_err(),
        Refusal::PerSource,
        "src-c made exactly two sends"
    );
}

#[test]
fn what_a_request_took_is_given_back() {
    let g = guard(limits(0, 1, 1));
    let user = Uuid::new_v4();
    let now = utc(2026, 11, 21, 12, 0, 0);
    let permit = g
        .admit_sources(Some("src"), Some("d.test"), user, now)
        .unwrap();
    assert!(
        g.admit_sources(Some("src"), Some("d.test"), user, now)
            .is_err()
    );
    g.release_sources(permit);
    g.admit_sources(Some("src"), Some("d.test"), user, now)
        .expect("the budget is whole again");
}

#[test]
fn a_limit_of_zero_is_off_and_a_missing_key_is_not_limited() {
    let g = guard(limits(0, 0, 0));
    let user = Uuid::new_v4();
    let now = utc(2026, 11, 21, 12, 0, 0);
    for _ in 0..500 {
        g.admit_sources(Some("src"), Some("d.test"), user, now)
            .unwrap();
    }
    assert_eq!(g.tracked(), (0, 0), "an off limit tracks nothing");
    let g = guard(limits(0, 1, 1));
    for _ in 0..50 {
        g.admit_sources(None, None, user, now).unwrap();
    }
}

/// One warning per window of the limit, with the limit, the user id and, for the domain limit,
/// the domain; the counter counts every refusal. Never an address.
#[test]
fn a_tripped_limit_warns_once_per_window_and_counts_every_refusal() {
    let logs = crate::enrolment_otp_tests::capture_warnings();
    let g = guard(limits(0, 0, 1));
    let user = Uuid::new_v4();
    let domain = format!("warn-{}.example", Uuid::new_v4().simple());
    let now = utc(2026, 11, 21, 12, 0, 0);
    g.admit_sources(None, Some(&domain), user, now).unwrap();
    for _ in 0..7 {
        assert!(g.admit_sources(None, Some(&domain), user, now).is_err());
    }
    assert_eq!(g.refused_count(Refusal::PerDomain), 7);
    let lines = |text: String| {
        text.lines()
            .filter(|line| line.contains(&domain))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let first = lines(logs.text());
    assert_eq!(first.len(), 1, "one warning for seven refusals: {first:?}");
    assert!(first[0].contains("per-domain") && first[0].contains(&user.to_string()));
    // the next day is a new window: one more warning
    let next_day = super::datetime::plus_seconds(now, 24 * 3600);
    g.admit_sources(None, Some(&domain), user, next_day)
        .unwrap();
    assert!(
        g.admit_sources(None, Some(&domain), user, next_day)
            .is_err()
    );
    assert_eq!(lines(logs.text()).len(), 2);
}

// ---- the source key: the client_ip policy, never a forged header -----------------------------

fn forwarded(value: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("x-forwarded-for", HeaderValue::from_str(value).unwrap());
    headers
}

fn stamped(mut headers: HeaderMap, ip: &str) -> HeaderMap {
    headers.insert(
        client_ip::RESOLVED_HEADER,
        HeaderValue::from_str(ip).unwrap(),
    );
    headers
}

/// With one trusted proxy the key is the entry the PROXY wrote (the last): whatever the caller
/// put to its left, however it rotates, is not a key.
#[test]
fn the_source_key_is_the_proxys_entry_never_what_the_caller_wrote() {
    let g = guard(VerificationMailLimits::default());
    let policy = client_ip::ClientIpPolicy::new(1);
    let now = utc(2026, 11, 21, 12, 0, 0);
    let key = |header: &str| g.source_key(&policy, &stamped(forwarded(header), "10.0.0.2"), now);
    let real = key("203.0.113.9").expect("a key");
    assert_eq!(real, "203.0.113.9");
    for forged in ["198.51.100.1, 203.0.113.9", "1.2.3.4, 5.6.7.8, 203.0.113.9"] {
        assert_eq!(key(forged), Some(real.clone()), "{forged}");
    }
    assert_ne!(key("198.51.100.1, 203.0.113.10"), Some(real.clone()));
    // a header with no usable client entry: the peer is the proxy, shared by everyone: no key
    assert_eq!(
        g.source_key(&policy, &stamped(HeaderMap::new(), "10.0.0.2"), now),
        None
    );
    assert_eq!(key("not-an-address"), None);
    assert!(g.indistinct_count() >= 2);
}

/// With no trusted proxy the key is the TCP peer, and a request that carries X-Forwarded-For
/// (a proxy is evidently in front, the count is missing) has NO key: a shared bucket would let
/// one caller use up everyone's allowance. IPv6 callers share their /64.
#[test]
fn without_a_trusted_proxy_the_key_is_the_peer_and_a_forwarded_header_means_no_key() {
    let g = guard(VerificationMailLimits::default());
    let policy = client_ip::ClientIpPolicy::new(0);
    let now = utc(2026, 11, 21, 12, 0, 0);
    assert_eq!(
        g.source_key(&policy, &stamped(HeaderMap::new(), "192.0.2.77"), now),
        Some("192.0.2.77".to_string())
    );
    assert_eq!(
        g.source_key(
            &policy,
            &stamped(forwarded("203.0.113.9"), "192.0.2.77"),
            now
        ),
        None
    );
    assert_eq!(
        g.source_key(&policy, &HeaderMap::new(), now),
        None,
        "no address at all"
    );
    let a = g.source_key(&policy, &stamped(HeaderMap::new(), "2001:db8:1:2::1"), now);
    let b = g.source_key(
        &policy,
        &stamped(HeaderMap::new(), "2001:db8:1:2:ffff::9"),
        now,
    );
    assert_eq!(a, b);
    assert!(a.unwrap().ends_with("/64"));
}

// ---- the domain key ---------------------------------------------------------------------------

#[test]
fn the_domain_key_is_the_lower_cased_domain_of_the_mailbox() {
    assert_eq!(
        recipient_domain_key("a@Victim.Test").as_deref(),
        Some("victim.test")
    );
    assert_eq!(
        recipient_domain_key("  a@victim.test ").as_deref(),
        Some("victim.test")
    );
    assert_eq!(
        recipient_domain_key("Some Name <a@VICTIM.test>").as_deref(),
        Some("victim.test")
    );
    assert_eq!(
        recipient_domain_key("\"quoted\"@victim.test").as_deref(),
        Some("victim.test")
    );
    assert_eq!(
        recipient_domain_key("a@googlemail.com").as_deref(),
        Some("gmail.com")
    );
    assert_eq!(
        recipient_domain_key("a@gmail.com").as_deref(),
        Some("gmail.com")
    );
    // a sub-domain is another domain (its meaning belongs to the provider)
    assert_eq!(
        recipient_domain_key("a@mail.victim.test").as_deref(),
        Some("mail.victim.test")
    );
    // text that is not a mailbox is never mailed and has no key
    assert_eq!(recipient_domain_key("not an address"), None);
    assert_eq!(recipient_domain_key(""), None);
}

// ---- the clock --------------------------------------------------------------------------------

#[test]
fn the_ceiling_day_starts_at_midnight_utc() {
    assert_eq!(
        utc_day_start(utc(2026, 11, 21, 23, 59, 59)),
        utc(2026, 11, 21, 0, 0, 0)
    );
    assert_eq!(
        utc_day_start(utc(2026, 11, 22, 0, 0, 0)),
        utc(2026, 11, 22, 0, 0, 0)
    );
    assert_eq!(
        utc_day_start(utc(2026, 11, 22, 0, 0, 1)),
        utc(2026, 11, 22, 0, 0, 0)
    );
    assert_eq!(
        utc_day_start(utc(2026, 12, 31, 23, 0, 0)),
        utc(2026, 12, 31, 0, 0, 0)
    );
}

/// The guard's clock is injectable: it follows the system clock and moves by what a test adds.
#[test]
fn the_guard_clock_can_be_moved() {
    let g = guard(VerificationMailLimits::default());
    let before = g.now();
    g.advance_clock_for_test(2 * 3600);
    let after = g.now();
    let moved = super::datetime::seconds_between(after, before);
    assert!(
        (2 * 3600..2 * 3600 + 60).contains(&moved),
        "moved by {moved} s"
    );
}

// ---- QA of VEZHA-235: churn, given-back entries, parser edges, keys, Retry-After, logs ----------

/// A request that a later check refuses (the per-user cap, the address cap, the ceiling) takes
/// and gives back; the entry it made for its own key must go with it, or refused requests would
/// add entries at no cost (see the churn test below).
#[test]
fn what_is_given_back_leaves_no_entry_behind() {
    let g = guard(limits(0, 5, 5));
    let user = Uuid::new_v4();
    let now = utc(2026, 11, 21, 12, 0, 0);
    for n in 0..20 {
        let permit = g
            .admit_sources(
                Some(&format!("src-{n}")),
                Some(&format!("d{n}.test")),
                user,
                now,
            )
            .unwrap();
        g.release_sources(permit);
    }
    assert_eq!(g.tracked(), (0, 0), "every request gave its slot back");
    // a key that has other events keeps its entry, with one event fewer
    let keep = g
        .admit_sources(Some("src"), Some("d.test"), user, now)
        .unwrap();
    let second = g
        .admit_sources(Some("src"), Some("d.test"), user, now)
        .unwrap();
    g.release_sources(second);
    assert_eq!(g.tracked(), (1, 1));
    drop(keep);
}

/// THE CHURN: a caller whose requests are all refused later (its user cap is used up, say) must
/// not be able to fill a table with throwaway keys and push a victim's window out. Small caps
/// through the constructor; the victim's domain and source are at their limits.
#[test]
fn a_caller_whose_requests_are_refused_later_cannot_push_a_victims_window_out() {
    let cap = 8;
    let g = VerificationMailGuard::with_table_cap(limits(0, 2, 2), cap);
    let user = Uuid::new_v4();
    let now = utc(2026, 11, 21, 12, 0, 0);
    for _ in 0..2 {
        g.admit_sources(Some("victim-src"), Some("victim.test"), user, now)
            .unwrap();
    }
    for n in 0..(cap * 40) {
        let later = super::datetime::plus_seconds(now, 1 + n as i64);
        let permit = g
            .admit_sources(
                Some(&format!("churn-src-{n}")),
                Some(&format!("churn-{n}.test")),
                user,
                later,
            )
            .unwrap();
        g.release_sources(permit);
    }
    let later = super::datetime::plus_seconds(now, 600);
    assert_eq!(
        g.admit_sources(Some("victim-src"), None, user, later)
            .unwrap_err(),
        Refusal::PerSource,
        "the victim source's window is still there"
    );
    assert_eq!(
        g.admit_sources(None, Some("victim.test"), user, later)
            .unwrap_err(),
        Refusal::PerDomain,
        "the victim domain's window is still there"
    );
    assert_eq!(g.tracked(), (1, 1));
}

/// The same flood but of requests that are LET THROUGH (nothing is given back): the table stays at
/// its cap and the oldest windows go, so a caller that really sends `cap` mails to other keys
/// pushes the oldest window out (a caller's own counter at its limit included). That is what the
/// ceiling (2000 a day by default, against a table of 10,000) and the per-user cap bound; this
/// pins it so a change of the eviction is a decision, not an accident. A refused request in the
/// middle of the flood takes nothing and so evicts nothing.
#[test]
fn only_requests_that_are_let_through_can_evict_and_the_oldest_window_goes_first() {
    let cap = 8;
    let g = VerificationMailGuard::with_table_cap(limits(0, 0, 1), cap);
    let user = Uuid::new_v4();
    let now = utc(2026, 11, 21, 12, 0, 0);
    g.admit_sources(None, Some("victim.test"), user, now)
        .unwrap();
    for _ in 0..50 {
        assert_eq!(
            g.admit_sources(None, Some("victim.test"), user, now)
                .unwrap_err(),
            Refusal::PerDomain
        );
    }
    assert_eq!(g.tracked().1, 1, "refused requests add nothing");
    for n in 0..(cap - 1) {
        let later = super::datetime::plus_seconds(now, 1 + n as i64);
        g.admit_sources(None, Some(&format!("other-{n}.test")), user, later)
            .unwrap();
    }
    assert_eq!(g.tracked().1, cap, "full, nothing evicted yet");
    assert!(
        g.admit_sources(None, Some("victim.test"), user, now)
            .is_err(),
        "the victim window is still counted while the table is not over its cap"
    );
    let later = super::datetime::plus_seconds(now, 100);
    g.admit_sources(None, Some("one-more.test"), user, later)
        .unwrap();
    assert!(g.tracked().1 <= cap);
    g.admit_sources(None, Some("victim.test"), user, later)
        .expect("the oldest window was evicted by the insert over the cap (known, bounded)");
}

/// The environment parser: what a typo, a sign, a huge number or odd whitespace does.
#[test]
fn a_limit_setting_rejects_signs_overflow_and_odd_numbers_and_trims_every_whitespace() {
    let name = "VERIFICATION_MAIL_PER_IP_PER_HOUR";
    for bad in [
        "-0",
        "-5",
        "4294967296",
        "18446744073709551616",
        "99999999999999999999999999",
        "1_000",
        "1e3",
        "1,000",
        "0x1F",
        "\u{661}\u{662}",
        "NaN",
        "20 20",
        "20\t20",
        "1000001",
    ] {
        let err = parse_limit(name, Some(bad), 7).expect_err(bad);
        assert!(err.contains(name), "{bad}: {err}");
    }
    // whitespace of every kind around a number or around nothing
    assert_eq!(parse_limit(name, Some("\t 15 \r\n"), 7), Ok(15));
    assert_eq!(parse_limit(name, Some("\n"), 7), Ok(7));
    assert_eq!(parse_limit(name, Some("\u{a0}"), 7), Ok(7));
    // leading zeros are the number; the maximum is accepted, one more is not
    assert_eq!(parse_limit(name, Some("007"), 9), Ok(7));
    assert_eq!(parse_limit(name, Some("000"), 9), Ok(0));
    assert_eq!(parse_limit(name, Some("1000000"), 9), Ok(1_000_000));
    assert!(parse_limit(name, Some("1000001"), 9).is_err());
}

/// One bad setting stops the start whichever of the three it is, whatever the other two say.
#[test]
fn each_of_the_three_settings_alone_stops_the_start() {
    for name in [
        "VERIFICATION_MAIL_DAILY_CEILING",
        "VERIFICATION_MAIL_PER_IP_PER_HOUR",
        "VERIFICATION_MAIL_PER_DOMAIN_PER_DAY",
    ] {
        let lookup = |key: &str| (key == name).then(|| "-3".to_string());
        let err = VerificationMailLimits::from_lookup(&lookup).expect_err(name);
        assert!(err.contains(name), "{err}");
    }
    let lookup = |key: &str| match key {
        "VERIFICATION_MAIL_DAILY_CEILING" => Some(" 0 ".to_string()),
        "VERIFICATION_MAIL_PER_DOMAIN_PER_DAY" => Some("".to_string()),
        _ => None,
    };
    assert_eq!(
        VerificationMailLimits::from_lookup(&lookup),
        Ok(limits(
            0,
            DEFAULT_PER_IP_PER_HOUR,
            DEFAULT_PER_DOMAIN_PER_DAY
        )),
        "0 is off, blank is the default, unset is the default"
    );
}

/// A client written as an IPv4-mapped IPv6 address is the IPv4 address (the policy canonicalises
/// it), and every spelling of one IPv6 /64 is one key; an IPv4-mapped entry must not collapse
/// into one shared `::/64` bucket.
#[test]
fn ipv4_mapped_and_differently_spelled_ipv6_clients_get_the_keys_they_should() {
    let g = guard(VerificationMailLimits::default());
    let now = utc(2026, 11, 21, 12, 0, 0);
    // a trusted proxy that writes the mapped form
    let proxy = client_ip::ClientIpPolicy::new(1);
    let key = |header: &str| g.source_key(&proxy, &stamped(forwarded(header), "10.0.0.2"), now);
    assert_eq!(key("::ffff:203.0.113.9"), Some("203.0.113.9".to_string()));
    assert_eq!(key("203.0.113.9"), key("::ffff:203.0.113.9"));
    assert_ne!(key("::ffff:203.0.113.9"), key("::ffff:203.0.113.10"));
    assert_eq!(key("2001:DB8:0:0:1:0:0:1"), key("2001:db8::1:0:0:1"));
    assert_eq!(key("[2001:db8::1]"), key("2001:db8::ffff"));
    assert_ne!(key("2001:db8:0:1::1"), key("2001:db8:0:2::1"));
    // the direct case: the peer the layer stamped
    let direct = client_ip::ClientIpPolicy::new(0);
    let peer = |ip: &str| g.source_key(&direct, &stamped(HeaderMap::new(), ip), now);
    assert_eq!(peer("::ffff:192.0.2.77"), Some("192.0.2.77".to_string()));
    assert_ne!(peer("::ffff:192.0.2.77"), peer("::ffff:192.0.2.78"));
    // a header the caller wrote that is not an address, or a name, is never a key
    assert_eq!(key("localhost"), None);
    assert_eq!(key("203.0.113.9:80x"), None);
}

/// What does the destination-domain key do with the odd spellings an attacker would try? Trailing
/// dot, whitespace, Unicode: each is pinned as it behaves (a spelling that is not a mailbox has no
/// key and is never mailed: `send_email` parses with the same parser).
#[test]
fn the_domain_key_of_odd_spellings_is_pinned() {
    // whitespace of every kind around the address
    assert_eq!(
        recipient_domain_key("\t a@victim.test\r\n").as_deref(),
        Some("victim.test")
    );
    // the key and the sender agree on what a mailbox is, trailing dot included
    for address in [
        "a@victim.test.",
        "a@VICTIM.TEST",
        "<a@victim.test>",
        "N <a@victim.test>",
        "\"x y\"@victim.test",
        "a+b+c@victim.test",
        "a@[192.0.2.1]",
        "a@victim..test",
        "a@-victim.test",
        "a@victim.test,b@other.test",
    ] {
        match address.trim().parse::<lettre::message::Mailbox>() {
            Ok(_) => {
                let key = recipient_domain_key(address).expect(address);
                assert_eq!(key, key.to_lowercase(), "{address}");
            }
            Err(_) => assert_eq!(recipient_domain_key(address), None, "{address}"),
        }
    }
    // OWNER NOTE (not folded): a Unicode domain and its punycode spelling, and a sub-domain of a
    // victim domain, are other keys; the global ceiling and the per-user cap bound those.
    assert_ne!(
        recipient_domain_key("a@victim.test"),
        recipient_domain_key("a@sub.victim.test")
    );
    if let (Some(unicode), Some(punycode)) = (
        recipient_domain_key("a@b\u{fc}cher.example"),
        recipient_domain_key("a@xn--bcher-kva.example"),
    ) {
        assert_eq!(punycode, "xn--bcher-kva.example");
        assert!(unicode == punycode || unicode == "b\u{fc}cher.example");
    }
}

/// Retry-After is on the three refusals ONLY: not on another 429 (the VEZHA-201 caps, the auth
/// rate limit), not on a 400 or 500 that happens to carry one of the codes, and a transient 503
/// keeps its own.
#[test]
fn retry_after_is_on_the_three_refusals_and_nowhere_else() {
    use axum::http::header::RETRY_AFTER;
    let has = |error: ApiError| {
        error
            .into_response()
            .headers()
            .get(RETRY_AFTER)
            .map(|v| v.to_str().unwrap().to_string())
    };
    for code in [CODE_PER_SOURCE, CODE_PER_DOMAIN, CODE_CEILING] {
        assert_eq!(
            has(ApiError::too_many_requests(code, "x")).as_deref(),
            Some("3600")
        );
        assert_eq!(has(ApiError::bad_request(code, "x")), None, "{code:#x}");
        assert_eq!(has(ApiError::internal(code, "x")), None);
    }
    for code in [
        0x0006_0019,
        0x0006_001A,
        0x0006_001B,
        0x0006_001C,
        0x0006_0020,
    ] {
        assert_eq!(
            has(ApiError::too_many_requests(code, "x")),
            None,
            "{code:#x}"
        );
    }
    // a transient 503 still has its own hint
    assert!(has(ApiError::service_unavailable(0x0009_0001, "x")).is_some());
}

/// VEZHA-234: the send logs attach the wait they computed to the per-address and the per-user 429
/// (`with_retry_after`): that exact number goes into the header (at least 1), the status, the code
/// and the JSON body stay what they were, and a plain answer with the same codes still has none.
#[test]
fn a_send_cap_refusal_carries_the_wait_it_was_given() {
    use axum::http::header::RETRY_AFTER;
    for code in [0x0006_0019_u64, 0x0006_001C] {
        let refusal = |secs: u64| {
            ApiError::too_many_requests(code, "try later")
                .with_retry_after(secs)
                .into_response()
        };
        for (given, sent) in [(1, "1"), (1800, "1800"), (86_400, "86400"), (0, "1")] {
            let response = refusal(given);
            assert_eq!(response.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(
                response
                    .headers()
                    .get(RETRY_AFTER)
                    .unwrap()
                    .to_str()
                    .unwrap(),
                sent,
                "{code:#x} {given}"
            );
        }
        let plain = ApiError::too_many_requests(code, "try later").into_response();
        assert!(plain.headers().get(RETRY_AFTER).is_none(), "{code:#x}");
    }
    // the log line of an error without a wait is unchanged (a gRPC test pins it); one with a wait names it
    let plain = format!("{:?}", ApiError::too_many_requests(0x0006_0019, "m"));
    assert!(!plain.contains("retry_after"), "{plain}");
    let waiting = format!(
        "{:?}",
        ApiError::too_many_requests(0x0006_0019, "m").with_retry_after(7)
    );
    assert!(waiting.contains("retry_after: 7"), "{waiting}");
}

/// VEZHA-234: the wait of a refused send, from the oldest send each window counts (pure part of
/// the statement's answer; the database tests pin the whole path): rounded UP to whole seconds, at
/// least 1, the larger of the windows that tripped, and a cautious answer when the snapshot of the
/// statement saw neither window full (a concurrent send won between the snapshot and the upsert).
#[test]
fn the_wait_of_a_refused_send_is_the_rounded_up_seconds_to_the_oldest_send_leaving_its_window() {
    use super::datetime::test_support::minus_millis;
    use super::send_log_retry_after_secs as wait;
    let now = utc(2026, 11, 22, 12, 0, 0);
    let ago = |secs: i64| super::datetime::minus_seconds(now, secs);

    // the hour window alone: the oldest send is 1000 s old, 2600 s left
    assert_eq!(
        wait(now, Some(ago(1000)), None, Some(ago(1000)), None),
        2600
    );
    // the day window alone: 80000 s old, 6400 s left
    assert_eq!(
        wait(now, None, Some(ago(80_000)), None, Some(ago(80_000))),
        6400
    );
    // both: the larger, whichever it is
    assert_eq!(
        wait(
            now,
            Some(ago(300)),
            Some(ago(80_000)),
            Some(ago(300)),
            Some(ago(80_000))
        ),
        6400
    );
    assert_eq!(
        wait(
            now,
            Some(ago(300)),
            Some(ago(86_000)),
            Some(ago(300)),
            Some(ago(86_000))
        ),
        3300
    );
    // rounded up, to the millisecond: an oldest send 1 ms younger than 1000 s leaves 1 ms over
    // 2600 s from now (2601), one 1 ms older 1 ms short of it (2600)
    assert_eq!(
        wait(now, Some(minus_millis(ago(1000), -1)), None, None, None),
        2601
    );
    assert_eq!(
        wait(now, Some(minus_millis(ago(1000), 1)), None, None, None),
        2600
    );
    // at least 1 s: an oldest send that is already out of the window (or exactly leaving)
    assert_eq!(wait(now, Some(ago(3600)), None, None, None), 1);
    assert_eq!(wait(now, Some(ago(5000)), None, None, None), 1);
    assert_eq!(wait(now, Some(ago(3599)), None, None, None), 1);
    // neither window seen full: the shorter of the oldest sends, 1 s when there is none
    assert_eq!(
        wait(now, None, None, Some(ago(600)), Some(ago(80_000))),
        3000
    );
    assert_eq!(wait(now, None, None, None, Some(ago(80_000))), 6400);
    assert_eq!(wait(now, None, None, None, None), 1);
}

/// The warning of an unusable source key names no header value the caller wrote and no address.
#[test]
fn the_warning_lines_never_carry_what_the_caller_wrote() {
    let logs = crate::enrolment_otp_tests::capture_warnings();
    let g = guard(VerificationMailLimits::default());
    let forged = format!("198.51.100.{}", 100 + (Uuid::new_v4().as_u128() % 100));
    let secret_local = format!("qa235-{}", Uuid::new_v4().simple());
    let now = utc(2026, 11, 21, 12, 0, 0);
    let policy = client_ip::ClientIpPolicy::new(0);
    let mut headers = stamped(forwarded(&forged), "192.0.2.77");
    headers.insert(
        "x-note",
        HeaderValue::from_str(&format!("{secret_local}@victim.test")).unwrap(),
    );
    assert_eq!(g.source_key(&policy, &headers, now), None);
    // and the refusal lines, for a domain refusal and a source refusal
    let user = Uuid::new_v4();
    let g = guard(limits(0, 1, 1));
    g.admit_sources(Some("192.0.2.77"), Some("qa235-warn.test"), user, now)
        .unwrap();
    assert!(
        g.admit_sources(Some("192.0.2.77"), Some("qa235-warn.test"), user, now)
            .is_err()
    );
    let text = logs.text();
    let mut seen = 0;
    for line in text
        .lines()
        .filter(|l| l.contains("could not be told apart") || l.contains(&user.to_string()))
    {
        seen += 1;
        assert!(
            !line.contains(&forged) && !line.contains(&secret_local) && !line.contains('@'),
            "{line}"
        );
        assert!(!line.contains("192.0.2.77"), "{line}");
    }
    assert!(seen >= 1, "the refusal of this user was logged: {text}");
}
