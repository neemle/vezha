//! The lock-out protection of the join and reconnect codes (VEZHA-230).
//!
//! VEZHA-165 locks a stored code after five wrong guesses, until a new code is minted. Anyone who
//! knows the cluster or server id could therefore lock the outstanding code (a denial of
//! enrolment). This module pins the two rules that took the denial away (see `enrolment_guard`):
//!
//! * the lock EXPIRES by itself, `ENROLMENT_LOCK_COOLDOWN_SECONDS` after the guess that used the
//!   code up, and the count starts again; the right code is refused during the lock exactly like
//!   a wrong one;
//! * a PEER (the client address, an IPv6 client as its /64) that has failed
//!   `ENROLMENT_PEER_FAILURE_LIMIT` times in a window is refused WITHOUT any code being touched,
//!   so its flood cannot burn the guesses of the legitimate code; when the peers cannot be told
//!   apart (a proxy in front, `TRUSTED_PROXY_COUNT` unset) the per-peer limit is skipped.
//!
//! Every clock here is injected: the SQL tier passes its own timestamps to the statement, the
//! end-to-end tier moves the clock of the guard the server was started with, the plain tier
//! passes `Instant`s. Nothing sleeps.
//!
//! The plain tests need no database; the `#[ignore]`d ones need `VEZHA_TEST_DATABASE_URL`
//! (`rust-backend/TESTING.md`).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use uuid::Uuid;

use super::connect_postgres;
use crate::characterization::assert_clean_environment;
use crate::client_ip::ClientIpPolicy;
use crate::datetime::{self, Timestamp};
use crate::enrolment_guard::{
    DEFAULT_LOCK_COOLDOWN_SECONDS, DEFAULT_PEER_FAILURE_LIMIT, DEFAULT_PEER_FAILURE_WINDOW_SECONDS,
    EnrolmentGuard, EnrolmentLimits, PEER_TABLE_CAP, PeerFailures,
};
use crate::fake_agent::{Enrollment, EnrollmentClient};
use crate::grpc_modes::{
    EnrolmentAttempt, EnrolmentOtp, take_enrolment_otp_attempt, validate_join_otp,
    validate_reconnect_otp,
};
use crate::http_harness::TestApp;
use crate::oidc_stub::SeedUser;
use crate::pg_test_harness::TestDb;
use crate::proto::v1 as grpc;

const GRPC_MODES_SOURCE: &str = crate::source_corpus::GRPC_MODES;
const MAIN_SOURCE: &str = crate::source_corpus::MAIN;

// ---------------------------------------------------------------------------
// plain tier: the numbers
// ---------------------------------------------------------------------------

fn lookup_of<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |key| {
        pairs
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, value)| (*value).to_string())
    }
}

#[test]
fn the_defaults_are_sixty_seconds_and_twenty_failures_per_ten_minutes() {
    let defaults = EnrolmentLimits::default();
    assert_eq!(defaults.lock_cooldown_seconds, 60);
    assert_eq!(defaults.peer_failure_limit, 20);
    assert_eq!(defaults.peer_window_seconds, 600);
    assert_eq!(DEFAULT_LOCK_COOLDOWN_SECONDS, 60);
    assert_eq!(DEFAULT_PEER_FAILURE_LIMIT, 20);
    assert_eq!(DEFAULT_PEER_FAILURE_WINDOW_SECONDS, 600);
    // nothing set, or only blanks: the defaults
    assert_eq!(
        EnrolmentLimits::from_lookup(&lookup_of(&[])).unwrap(),
        defaults
    );
    assert_eq!(
        EnrolmentLimits::from_lookup(&lookup_of(&[
            ("ENROLMENT_LOCK_COOLDOWN_SECONDS", "  "),
            ("ENROLMENT_PEER_FAILURE_LIMIT", ""),
            ("ENROLMENT_PEER_FAILURE_WINDOW_SECONDS", " "),
        ]))
        .unwrap(),
        defaults
    );
}

#[test]
fn the_numbers_are_read_from_the_environment_by_the_documented_names() {
    let limits = EnrolmentLimits::from_lookup(&lookup_of(&[
        ("ENROLMENT_LOCK_COOLDOWN_SECONDS", "300"),
        ("ENROLMENT_PEER_FAILURE_LIMIT", " 7 "),
        ("ENROLMENT_PEER_FAILURE_WINDOW_SECONDS", "3600"),
    ]))
    .unwrap();
    assert_eq!(limits.lock_cooldown_seconds, 300);
    assert_eq!(limits.peer_failure_limit, 7);
    assert_eq!(limits.peer_window_seconds, 3600);
    // 0 is a real value for the per-peer limit (no limit), never for the cooldown
    let off =
        EnrolmentLimits::from_lookup(&lookup_of(&[("ENROLMENT_PEER_FAILURE_LIMIT", "0")])).unwrap();
    assert_eq!(off.peer_failure_limit, 0);
    // the stack file and the docs spell the names this way
    for text in [
        include_str!("../../../../stack/stack.env"),
        include_str!("../../../../stack/DEPLOY.md"),
        include_str!("../../../TESTING.md"),
    ] {
        for name in [
            "ENROLMENT_LOCK_COOLDOWN_SECONDS",
            "ENROLMENT_PEER_FAILURE_LIMIT",
            "ENROLMENT_PEER_FAILURE_WINDOW_SECONDS",
        ] {
            assert!(text.contains(name), "`{name}` is documented");
        }
    }
}

#[test]
fn a_value_that_is_not_a_number_in_range_stops_the_start_and_names_the_variable() {
    for (key, bad) in [
        ("ENROLMENT_LOCK_COOLDOWN_SECONDS", "0"),
        ("ENROLMENT_LOCK_COOLDOWN_SECONDS", "-5"),
        ("ENROLMENT_LOCK_COOLDOWN_SECONDS", "sixty"),
        ("ENROLMENT_LOCK_COOLDOWN_SECONDS", "86401"),
        ("ENROLMENT_LOCK_COOLDOWN_SECONDS", "1.5"),
        ("ENROLMENT_PEER_FAILURE_LIMIT", "-1"),
        ("ENROLMENT_PEER_FAILURE_LIMIT", "many"),
        ("ENROLMENT_PEER_FAILURE_LIMIT", "1000001"),
        ("ENROLMENT_PEER_FAILURE_WINDOW_SECONDS", "0"),
        ("ENROLMENT_PEER_FAILURE_WINDOW_SECONDS", "forever"),
    ] {
        let message = EnrolmentLimits::from_lookup(&lookup_of(&[(key, bad)]))
            .expect_err(&format!("{key}={bad} is refused"));
        assert!(message.contains(key), "{message}");
        // and the start-up function of `MODE=enrollment` refuses it the same way
        let from_start = match super::enrolment_guard_from_lookup(&lookup_of(&[(key, bad)])) {
            Ok(_) => panic!("{key}={bad} must stop the start"),
            Err(message) => message,
        };
        assert!(from_start.contains(key), "{from_start}");
    }
    // the proxy count the guard depends on is validated by the VEZHA-209 rule
    assert!(
        super::enrolment_guard_from_lookup(&lookup_of(&[("TRUSTED_PROXY_COUNT", "17")])).is_err()
    );
    assert!(
        super::enrolment_guard_from_lookup(&lookup_of(&[("TRUSTED_PROXY_COUNT", "1")])).is_ok()
    );
}

// ---------------------------------------------------------------------------
// plain tier: the per-peer table
// ---------------------------------------------------------------------------

fn ten_minutes() -> Duration {
    Duration::from_secs(600)
}

#[test]
fn a_peer_is_stopped_after_its_failures_and_another_peer_is_not() {
    let peers = PeerFailures::new(20, ten_minutes());
    let t0 = Instant::now();
    for n in 0..19 {
        assert!(!peers.is_throttled("203.0.113.5", t0), "before failure {n}");
        peers.record_failure("203.0.113.5", t0);
    }
    assert!(
        !peers.is_throttled("203.0.113.5", t0),
        "19 failures: not yet"
    );
    peers.record_failure("203.0.113.5", t0);
    assert!(peers.is_throttled("203.0.113.5", t0), "the 20th stops it");
    assert!(
        !peers.is_throttled("198.51.100.7", t0),
        "another peer is not affected"
    );
    // asking costs nothing: a read never counts
    for _ in 0..100 {
        assert!(!peers.is_throttled("198.51.100.7", t0));
    }
    assert_eq!(peers.tracked(), 1);
}

#[test]
fn the_window_runs_out_and_failures_during_the_stop_do_not_extend_it() {
    let peers = PeerFailures::new(3, ten_minutes());
    let t0 = Instant::now();
    for _ in 0..3 {
        peers.record_failure("a", t0);
    }
    assert!(peers.is_throttled("a", t0));
    // a stopped peer keeps failing: the window is fixed, it does not move
    for second in 1..599 {
        let at = t0 + Duration::from_secs(second);
        peers.record_failure("a", at);
        assert!(peers.is_throttled("a", at), "still stopped at {second} s");
    }
    assert!(peers.is_throttled("a", t0 + Duration::from_secs(599)));
    assert!(
        !peers.is_throttled("a", t0 + Duration::from_secs(600)),
        "the window is over at exactly ten minutes"
    );
    // the next failure starts a fresh window with a count of one
    let later = t0 + Duration::from_secs(700);
    peers.record_failure("a", later);
    assert!(!peers.is_throttled("a", later));
    peers.record_failure("a", later);
    peers.record_failure("a", later);
    assert!(peers.is_throttled("a", later));
}

#[test]
fn a_limit_of_zero_means_no_per_peer_limit_and_nothing_is_tracked() {
    let peers = PeerFailures::new(0, ten_minutes());
    let t0 = Instant::now();
    for _ in 0..1000 {
        peers.record_failure("a", t0);
    }
    assert!(!peers.is_throttled("a", t0));
    assert_eq!(peers.tracked(), 0);
}

#[test]
fn the_peer_table_never_grows_past_its_cap_and_never_refuses_a_new_peer() {
    let cap = 100;
    let peers = PeerFailures::with_cap(5, ten_minutes(), cap);
    let t0 = Instant::now();
    // a rotating-address flood, all inside one window: nothing expires, so the oldest go
    for n in 0..10_000_u64 {
        let at = t0 + Duration::from_millis(n);
        peers.record_failure(&format!("flood-{n}"), at);
        assert!(peers.tracked() <= cap, "{} tracked at {n}", peers.tracked());
    }
    // a new peer is still counted, and is stopped by its own failures
    let at = t0 + Duration::from_secs(1);
    for _ in 0..5 {
        peers.record_failure("newcomer", at);
    }
    assert!(peers.is_throttled("newcomer", at));
    assert!(peers.tracked() <= cap);
    // the production cap is the documented one
    assert_eq!(PEER_TABLE_CAP, 10_000);
}

#[test]
fn expired_peers_are_swept_so_the_table_does_not_hold_stale_entries() {
    let peers = PeerFailures::new(5, ten_minutes());
    let t0 = Instant::now();
    for n in 0..500 {
        peers.record_failure(&format!("old-{n}"), t0);
    }
    assert_eq!(peers.tracked(), 500);
    // eleven minutes later one new peer arrives: the sweep (due once a window) drops the old
    peers.record_failure("new", t0 + Duration::from_secs(660));
    assert_eq!(peers.tracked(), 1, "only the live peer is left");
}

// ---------------------------------------------------------------------------
// plain tier: who the peer is
// ---------------------------------------------------------------------------

fn headers_with_forwarded(value: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.append("x-forwarded-for", value.parse().unwrap());
    headers
}

fn peer(ip: &str) -> Option<IpAddr> {
    Some(ip.parse().unwrap())
}

#[test]
fn with_no_trusted_proxy_the_peer_is_the_tcp_address_and_a_header_is_not_believed_or_used() {
    let policy = ClientIpPolicy::new(0);
    let now = Instant::now();
    assert_eq!(
        policy
            .failure_limit_key(&HeaderMap::new(), peer("192.0.2.9"), now)
            .as_deref(),
        Some("192.0.2.9")
    );
    // an IPv4-mapped IPv6 peer is the IPv4 address
    assert_eq!(
        policy
            .failure_limit_key(&HeaderMap::new(), peer("::ffff:192.0.2.9"), now)
            .as_deref(),
        Some("192.0.2.9")
    );
    // no address at all: no key (the limit does not apply)
    assert_eq!(policy.failure_limit_key(&HeaderMap::new(), None, now), None);
}

#[test]
fn with_no_trusted_proxy_a_forwarded_header_means_the_peers_cannot_be_told_apart_and_no_key_is_made()
 {
    // the safe behaviour: the TCP peer is the proxy and is the same for everybody, so a shared
    // bucket would let one attacker use up the allowance of all callers. The per-peer limit is
    // skipped and the operator is told (once per ten minutes), never with the caller's text.
    let policy = ClientIpPolicy::new(0);
    let headers = headers_with_forwarded("203.0.113.5");
    let t0 = Instant::now();
    assert_eq!(
        policy.failure_limit_key(&headers, peer("10.0.0.2"), t0),
        None
    );
    assert_eq!(policy.indistinct_peer_warnings_logged(), 1);
    for second in 1..100 {
        assert_eq!(
            policy.failure_limit_key(&headers, peer("10.0.0.2"), t0 + Duration::from_secs(second)),
            None
        );
    }
    assert_eq!(
        policy.indistinct_peer_warnings_logged(),
        1,
        "rate limited: one warning inside ten minutes"
    );
    policy.failure_limit_key(&headers, peer("10.0.0.2"), t0 + Duration::from_secs(601));
    assert_eq!(policy.indistinct_peer_warnings_logged(), 2);
    assert!(
        !crate::client_ip::INDISTINCT_PEER_WARNING.contains("203.0.113.5"),
        "the warning carries nothing the caller wrote"
    );
}

#[test]
fn behind_one_trusted_proxy_the_peer_is_the_entry_the_proxy_wrote_never_the_proxy_itself() {
    let policy = ClientIpPolicy::new(1);
    let now = Instant::now();
    let proxy = peer("10.0.0.2");
    let key = |forwarded: &str| {
        policy
            .failure_limit_key(&headers_with_forwarded(forwarded), proxy, now)
            .expect("a key")
    };
    assert_eq!(key("203.0.113.5"), "203.0.113.5");
    assert_ne!(key("203.0.113.5"), "10.0.0.2", "the proxy is not the key");
    assert_ne!(
        key("203.0.113.5"),
        key("198.51.100.7"),
        "two callers, two keys"
    );
    // what the client wrote to the left of the proxy's entry changes nothing: rotating it does
    // not give a fresh bucket
    assert_eq!(key("1.1.1.1, 203.0.113.5"), "203.0.113.5");
    assert_eq!(key("9.9.9.9, 8.8.8.8, 203.0.113.5"), "203.0.113.5");
    // two proxies: the second from the right
    let two = ClientIpPolicy::new(2);
    assert_eq!(
        two.failure_limit_key(
            &headers_with_forwarded("6.6.6.6, 203.0.113.5, 10.1.1.1"),
            proxy,
            now
        )
        .as_deref(),
        Some("203.0.113.5")
    );
    // a request that the proxy did not touch (no header) has no client entry: the TCP peer is
    // the proxy, shared by everybody, so there is no key (VEZHA-230 QA; it used to fall back to
    // the proxy's address, one bucket for every caller)
    assert_eq!(
        policy.failure_limit_key(&HeaderMap::new(), proxy, now),
        None
    );
}

#[test]
fn an_ipv6_peer_is_its_slash_64_so_a_new_address_per_request_does_not_get_a_fresh_bucket() {
    let policy = ClientIpPolicy::new(1);
    let now = Instant::now();
    let key = |forwarded: &str| {
        policy
            .failure_limit_key(&headers_with_forwarded(forwarded), peer("10.0.0.2"), now)
            .expect("a key")
    };
    assert_eq!(key("2001:db8:1:2::1"), "2001:db8:1:2::/64");
    assert_eq!(
        key("2001:db8:1:2:ffff:eeee:dddd:cccc"),
        key("2001:db8:1:2::1")
    );
    assert_eq!(key("[2001:db8:1:2::77]:443"), key("2001:db8:1:2::1"));
    assert_ne!(
        key("2001:db8:1:3::1"),
        key("2001:db8:1:2::1"),
        "another /64"
    );
    // direct (no proxy): the TCP peer, also by /64
    let direct = ClientIpPolicy::new(0);
    assert_eq!(
        direct
            .failure_limit_key(&HeaderMap::new(), peer("2001:db8:1:2::9"), now)
            .as_deref(),
        Some("2001:db8:1:2::/64")
    );
}

#[test]
fn the_guard_clock_is_one_reading_for_the_database_and_the_peer_windows_and_can_be_moved() {
    let guard = EnrolmentGuard::new(EnrolmentLimits::default(), 0);
    let (ts0, i0) = guard.now();
    guard.advance_clock(Duration::from_secs(61));
    let (ts1, i1) = guard.now();
    let database = datetime::seconds_between(ts1, ts0);
    assert!(
        (61..=62).contains(&database),
        "the timestamp moved {database} s"
    );
    let instant = i1.duration_since(i0).as_secs();
    assert!(
        (61..=62).contains(&instant),
        "the instant moved {instant} s"
    );
}

// ---------------------------------------------------------------------------
// plain tier: source pins (what an answer cannot show)
// ---------------------------------------------------------------------------

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let from = source
        .find(start)
        .unwrap_or_else(|| panic!("`{start}` exists"));
    let to = source[from..]
        .find(end)
        .unwrap_or_else(|| panic!("`{end}` follows `{start}`"))
        + from;
    &source[from..to]
}

fn position(body: &str, needle: &str) -> usize {
    body.find(needle)
        .unwrap_or_else(|| panic!("`{needle}` is in the body: {body}"))
}

/// The peer is asked BEFORE the stored code is touched, a failure is counted AFTER the check
/// and outside the retry (a retried statement is one request, not two failures), and the answer
/// of a throttled peer is the answer of every other refusal.
#[test]
fn a_throttled_peer_is_refused_before_the_code_is_touched_and_with_the_same_answer() {
    let join = between(
        GRPC_MODES_SOURCE,
        "async fn do_join_with_otp(",
        "async fn do_reconnect_with_otp(",
    );
    let reconnect = between(
        GRPC_MODES_SOURCE,
        "async fn do_reconnect_with_otp(",
        "#[tonic::async_trait]\nimpl grpc::enrollment_server::Enrollment for",
    );
    // the join has a third: the answer of a join that lost the race for the code (VEZHA-166)
    for (body, refusal, literals) in [
        (join, "[0x000C0002] Invalid or expired OTP", 3),
        (reconnect, "[0x000C0003] Invalid or expired OTP", 2),
    ] {
        let throttled = position(body, "guard.peer_throttled(");
        let check = position(body, "retry_once_if_closed(");
        let counted = position(body, "guard.record_peer_failure(");
        assert!(
            throttled < check,
            "the peer is asked before the code check: {body}"
        );
        assert!(
            check < counted,
            "the failure is counted after the check, outside the retry: {body}"
        );
        assert_eq!(
            body.matches(&format!("fixed(Code::NotFound, \"{refusal}\")"))
                .count(),
            literals,
            "the throttled answer, the wrong-code answer (and a lost race on the join) are the same literal: {body}"
        );
        // the throttle branch returns before anything else happens
        let branch = &body[throttled..check];
        assert!(
            branch.contains(&format!("return Err(fixed(Code::NotFound, \"{refusal}\"))")),
            "{branch}"
        );
        assert!(
            !branch.contains("validate_") && !branch.contains("db()"),
            "a throttled peer never reaches the database: {branch}"
        );
    }
}

/// One statement checks, counts and unlocks: no read followed by a write (a read would let every
/// parallel guess see the old count or the old lock).
#[test]
fn the_attempt_is_one_update_that_checks_counts_and_unlocks_in_the_same_statement() {
    let source = between(
        GRPC_MODES_SOURCE,
        "fn take_attempt_sql(self)",
        "/// What taking one attempt of a stored enrolment code found.",
    );
    assert_eq!(
        source.matches("UPDATE ").count(),
        2,
        "one per kind: {source}"
    );
    assert!(!source.contains("SELECT"), "no separate read: {source}");
    assert!(
        !source.contains("INSERT"),
        "nothing is ever inserted: {source}"
    );
    for statement in source.split("UPDATE ").skip(1) {
        for needed in [
            // VEZHA-233: the restart of the count and the renewal by the cooldown are the OLD
            // format's only (`char_length(otp) <> $6`); a code of the new format is dead at its
            // limit (`enrolment_code_tests` pins the whole statement)
            "SET attempts = CASE WHEN char_length(otp) <> $6 AND attempts >= $3",
            "THEN 1 ELSE attempts + 1 END",
            "last_attempt_at = $2",
            "attempts < CASE WHEN char_length(otp) = $6 THEN $5::INTEGER ELSE $3::INTEGER END",
            "last_attempt_at IS NULL",
            "last_attempt_at + $4::BIGINT * interval '1 second' <= $2",
            "RETURNING otp, attempts",
        ] {
            assert!(statement.contains(needed), "`{needed}` in: {statement}");
        }
    }
    // a refused attempt (a locked or expired code) is not a row, so it changes nothing
    assert!(
        !source.contains("last_attempt_at = NOW()"),
        "the clock is passed in"
    );
}

/// The mint routes clear the lock together with the count, so a fresh code never inherits an old
/// timestamp.
#[test]
fn the_mint_routes_clear_the_timestamp_together_with_the_count() {
    for table_key in [
        "ON CONFLICT (cluster_id) DO UPDATE SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0, last_attempt_at = NULL",
        "ON CONFLICT (server_id) DO UPDATE SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0, last_attempt_at = NULL",
    ] {
        assert_eq!(
            MAIN_SOURCE.matches(table_key).count(),
            1,
            "`{table_key}` is the mint upsert"
        );
    }
}

// ---------------------------------------------------------------------------
// DB tier: the statement
// ---------------------------------------------------------------------------

/// Two clusters, each with a server, an owner and a stored code of each kind.
struct Codes {
    app: TestApp,
    url: String,
    admin: tokio_postgres::Client,
    clusters: [Uuid; 2],
    servers: [Uuid; 2],
}

impl Codes {
    async fn create() -> Codes {
        assert_clean_environment();
        let db = TestDb::create().await.expect("create the test database");
        let url = db.url().to_string();
        let admin = connect_postgres(&url, "lockout-setup")
            .await
            .expect("connect");
        let owner = SeedUser::new("owner@vezha.test");
        owner.insert(&admin).await;
        let clusters = [Uuid::new_v4(), Uuid::new_v4()];
        let servers = [Uuid::new_v4(), Uuid::new_v4()];
        for (n, (cluster, server)) in clusters.iter().zip(&servers).enumerate() {
            admin
                .batch_execute(&format!(
                    "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{}', 'c{n}', 300);
                     INSERT INTO servers (id, cluster_id, name) VALUES ('{server}', '{cluster}', 's{n}');
                     INSERT INTO cluster_join_otps (cluster_id, otp, expires_at) VALUES ('{cluster}', '12345{n}', NOW() + interval '10 minutes');
                     INSERT INTO server_reconnect_otps (server_id, otp, expires_at) VALUES ('{server}', '54321{n}', NOW() + interval '10 minutes');",
                    owner.id
                ))
                .await
                .expect("seed the clusters, the servers and their codes");
        }
        let app = TestApp::with_database(db).await;
        Codes {
            app,
            url,
            admin,
            clusters,
            servers,
        }
    }

    fn subject(&self, kind: EnrolmentOtp, which: usize) -> Uuid {
        match kind {
            EnrolmentOtp::Join => self.clusters[which],
            EnrolmentOtp::Reconnect => self.servers[which],
        }
    }

    fn stored_code(&self, kind: EnrolmentOtp, which: usize) -> String {
        match kind {
            EnrolmentOtp::Join => format!("12345{which}"),
            EnrolmentOtp::Reconnect => format!("54321{which}"),
        }
    }

    fn table(kind: EnrolmentOtp) -> (&'static str, &'static str) {
        match kind {
            EnrolmentOtp::Join => ("cluster_join_otps", "cluster_id"),
            EnrolmentOtp::Reconnect => ("server_reconnect_otps", "server_id"),
        }
    }

    /// `(attempts, last_attempt_at is NULL)` of a stored code.
    async fn row(&self, kind: EnrolmentOtp, which: usize) -> (i32, bool) {
        let (table, column) = Self::table(kind);
        let row = self
            .admin
            .query_one(
                &format!(
                    "SELECT attempts, last_attempt_at IS NULL FROM {table} WHERE {column} = $1"
                ),
                &[&self.subject(kind, which)],
            )
            .await
            .expect("the stored code");
        (row.get(0), row.get(1))
    }

    /// The time of the last counted guess of a stored code (it must have one).
    async fn stamp(&self, kind: EnrolmentOtp, which: usize) -> Timestamp {
        let (table, column) = Self::table(kind);
        self.admin
            .query_one(
                &format!("SELECT last_attempt_at FROM {table} WHERE {column} = $1"),
                &[&self.subject(kind, which)],
            )
            .await
            .expect("the stored code")
            .get(0)
    }

    async fn exec(&self, sql: &str) {
        self.admin
            .batch_execute(sql)
            .await
            .unwrap_or_else(|e| panic!("`{sql}`: {e}"));
    }

    /// What the mint routes do to a stored code.
    async fn mint(&self, kind: EnrolmentOtp, which: usize, otp: &str) {
        let (table, column) = Self::table(kind);
        self.admin
            .execute(
                &format!(
                    "INSERT INTO {table} ({column}, otp, expires_at) VALUES ($1, $2, NOW() + interval '10 minutes') \
                     ON CONFLICT ({column}) DO UPDATE SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0, last_attempt_at = NULL"
                ),
                &[&self.subject(kind, which), &otp],
            )
            .await
            .expect("mint");
    }
}

fn after(base: Timestamp, seconds: i64) -> Timestamp {
    datetime::plus_seconds(base, seconds)
}

async fn take(
    client: &tokio_postgres::Client,
    kind: EnrolmentOtp,
    subject: Uuid,
    at: Timestamp,
    cooldown: i64,
) -> EnrolmentAttempt {
    take_enrolment_otp_attempt(client, kind, subject, at, cooldown)
        .await
        .expect("the statement runs")
}

async fn validate(
    client: &tokio_postgres::Client,
    kind: EnrolmentOtp,
    subject: Uuid,
    code: &str,
    at: Timestamp,
    cooldown: i64,
) -> bool {
    match kind {
        EnrolmentOtp::Join => validate_join_otp(client, subject, code, at, cooldown).await,
        EnrolmentOtp::Reconnect => {
            validate_reconnect_otp(client, subject, code, at, cooldown).await
        }
    }
    .expect("the statement runs")
}

const KINDS: [EnrolmentOtp; 2] = [EnrolmentOtp::Join, EnrolmentOtp::Reconnect];

/// Five wrong guesses lock the code; the right code is refused during the lock (the same
/// `false` as a wrong one) and accepted once the cooldown has passed, then the count starts
/// again. Both kinds, an injected clock.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn five_wrong_guesses_lock_the_code_and_the_right_code_is_accepted_after_the_cooldown() {
    let codes = Codes::create().await;
    let client = connect_postgres(&codes.url, "lockout-sql")
        .await
        .expect("connect");
    for kind in KINDS {
        let subject = codes.subject(kind, 0);
        let stored = codes.stored_code(kind, 0);
        let t0 = datetime::now();
        for n in 1..=5 {
            assert!(
                !validate(&client, kind, subject, "000000", after(t0, n), 60).await,
                "{kind:?}: wrong guess {n}"
            );
        }
        assert_eq!(codes.row(kind, 0).await, (5, false), "{kind:?}: locked");
        // locked: the right code is refused, just before the end of the cooldown too
        // (the lock started with the 5th guess, at t0 + 5 s)
        for at in [6, 30, 64] {
            assert!(
                !validate(&client, kind, subject, &stored, after(t0, at), 60).await,
                "{kind:?}: the right code at +{at} s is refused during the lock"
            );
            assert_eq!(
                take(&client, kind, subject, after(t0, at), 60).await,
                EnrolmentAttempt::Refused,
                "{kind:?}: a locked code gives nothing to compare at +{at} s"
            );
        }
        assert_eq!(
            codes.row(kind, 0).await.0,
            5,
            "{kind:?}: refusals count nothing"
        );
        // exactly at the end of the cooldown (5 + 60 = +65 s) the code is open again
        assert!(
            validate(&client, kind, subject, &stored, after(t0, 65), 60).await,
            "{kind:?}: the right code after the cooldown is accepted"
        );
        assert_eq!(
            codes.row(kind, 0).await.0,
            1,
            "{kind:?}: the count started again with this guess"
        );
        // the other code was never touched
        assert_eq!(codes.row(kind, 1).await, (0, true), "{kind:?}");
    }
}

/// After the cooldown a guesser gets five more guesses, not unlimited ones: the code locks again
/// at the fifth, for another cooldown.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn after_the_cooldown_five_more_guesses_are_allowed_and_then_it_locks_again() {
    let codes = Codes::create().await;
    let client = connect_postgres(&codes.url, "lockout-sql")
        .await
        .expect("connect");
    for kind in KINDS {
        let subject = codes.subject(kind, 0);
        let t0 = datetime::now();
        // ten minutes of guessing at the fastest pace: a burst of five at the start of each
        // minute is all the statement gives, 50 guesses in all
        let mut compared = 0;
        for second in 0..600 {
            let at = after(t0, second);
            if let EnrolmentAttempt::Compare(..) = take(&client, kind, subject, at, 60).await {
                compared += 1;
            }
        }
        assert_eq!(
            compared,
            5 * 10,
            "{kind:?}: five per 60 s over the ten minutes of a code's life"
        );
    }
}

/// A guesser that hammers a locked code does not keep it locked longer: only a counted guess
/// writes the timestamp, and a refused one counts nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn hammering_a_locked_code_does_not_extend_the_lock() {
    let codes = Codes::create().await;
    let client = connect_postgres(&codes.url, "lockout-sql")
        .await
        .expect("connect");
    for kind in KINDS {
        let subject = codes.subject(kind, 0);
        let t0 = datetime::now();
        for _ in 0..5 {
            take(&client, kind, subject, t0, 60).await;
        }
        for second in 1..60 {
            for _ in 0..20 {
                assert_eq!(
                    take(&client, kind, subject, after(t0, second), 60).await,
                    EnrolmentAttempt::Refused
                );
            }
        }
        assert!(
            matches!(
                take(&client, kind, subject, after(t0, 60), 60).await,
                EnrolmentAttempt::Compare(_, 1)
            ),
            "{kind:?}: 60 s after the lock it opens, whatever was sent meanwhile"
        );
    }
}

/// A used-up row with no timestamp (locked by a build older than the column) counts as
/// expired; a mint clears both columns; a code that has expired is never given.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_row_locked_by_an_older_build_unlocks_a_mint_clears_the_lock_and_an_expired_code_is_never_given()
 {
    let codes = Codes::create().await;
    let client = connect_postgres(&codes.url, "lockout-sql")
        .await
        .expect("connect");
    for kind in KINDS {
        let subject = codes.subject(kind, 0);
        let (table, column) = Codes::table(kind);
        codes
            .exec(&format!(
                "UPDATE {table} SET attempts = 5, last_attempt_at = NULL WHERE {column} = '{subject}'"
            ))
            .await;
        let now = datetime::now();
        assert!(
            matches!(
                take(&client, kind, subject, now, 60).await,
                EnrolmentAttempt::Compare(_, 1)
            ),
            "{kind:?}: the old lock has no time to wait for"
        );
        // lock it again, then mint: both columns are cleared and the new code works at once
        for _ in 0..4 {
            take(&client, kind, subject, now, 60).await;
        }
        assert_eq!(codes.row(kind, 0).await, (5, false));
        assert_eq!(
            take(&client, kind, subject, now, 60).await,
            EnrolmentAttempt::Refused
        );
        codes.mint(kind, 0, "654321").await;
        assert_eq!(
            codes.row(kind, 0).await,
            (0, true),
            "{kind:?}: the mint clears the lock"
        );
        assert!(validate(&client, kind, subject, "654321", now, 60).await);
        // an expired code gives nothing, and takes no attempt, whatever the lock says
        codes
            .exec(&format!(
                "UPDATE {table} SET attempts = 0, last_attempt_at = NULL, expires_at = NOW() - interval '1 second' WHERE {column} = '{subject}'"
            ))
            .await;
        assert_eq!(
            take(&client, kind, subject, datetime::now(), 60).await,
            EnrolmentAttempt::Refused
        );
        assert_eq!(
            codes.row(kind, 0).await,
            (0, true),
            "{kind:?}: nothing was counted"
        );
    }
}

/// Forty connections arrive at the very second a lock ends: exactly five are given the code,
/// counted 1 to 5, the rest refused. (The unlock-and-count is the same single statement as the
/// count, so two guesses at the boundary cannot both reset the counter.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_connections_at_the_end_of_a_lock_are_given_the_code_exactly_five_times() {
    let _turn = crate::pg_test_harness::BULK_CONNECTIONS.lock().await;
    let codes = Codes::create().await;
    for kind in KINDS {
        let subject = codes.subject(kind, 0);
        let first = connect_postgres(&codes.url, "lockout-first")
            .await
            .expect("connect");
        let t0 = datetime::now();
        for _ in 0..5 {
            take(&first, kind, subject, t0, 60).await;
        }
        assert_eq!(codes.row(kind, 0).await.0, 5);
        let at = after(t0, 60);
        let mut clients = Vec::new();
        for n in 0..40 {
            clients.push(
                connect_postgres(&codes.url, &format!("lockout-race-{n}"))
                    .await
                    .expect("connect"),
            );
        }
        let barrier = Arc::new(tokio::sync::Barrier::new(clients.len()));
        let tasks: Vec<_> = clients
            .into_iter()
            .map(|client| {
                let barrier = barrier.clone();
                tokio::spawn(async move {
                    barrier.wait().await;
                    take_enrolment_otp_attempt(&client, kind, subject, at, 60)
                        .await
                        .map_err(|status| format!("{status:?}"))
                })
            })
            .collect();
        let mut counts = Vec::new();
        let mut refused = 0;
        for task in tasks {
            match task.await.unwrap().expect("the statement runs") {
                EnrolmentAttempt::Compare(_, n) => counts.push(n),
                EnrolmentAttempt::Refused => refused += 1,
            }
        }
        counts.sort_unstable();
        assert_eq!(
            counts,
            [1, 2, 3, 4, 5],
            "{kind:?}: five were given the code, each its own count, none twice"
        );
        assert_eq!(refused, 35, "{kind:?}");
        assert_eq!(codes.row(kind, 0).await.0, 5, "{kind:?}");
    }
}

/// The column is added to tables that already hold rows, nullable, and the script can run again.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_schema_script_adds_a_nullable_last_attempt_at_to_existing_code_tables() {
    let codes = Codes::create().await;
    codes
        .exec(
            "ALTER TABLE cluster_join_otps DROP COLUMN IF EXISTS last_attempt_at;
             ALTER TABLE server_reconnect_otps DROP COLUMN IF EXISTS last_attempt_at;",
        )
        .await;
    for _ in 0..2 {
        codes.exec(super::BUSINESS_SCHEMA_SQL).await;
    }
    for table in ["cluster_join_otps", "server_reconnect_otps"] {
        let definition: String = codes
            .admin
            .query_one(
                &format!(
                    "SELECT is_nullable || ' ' || data_type || ' ' || coalesce(column_default, 'no default') \
                     FROM information_schema.columns WHERE table_name = '{table}' AND column_name = 'last_attempt_at'"
                ),
                &[],
            )
            .await
            .expect("the column exists")
            .get(0);
        assert_eq!(
            definition, "YES timestamp with time zone no default",
            "{table}"
        );
    }
    // an old code starts with no guesses taken and no time
    for kind in KINDS {
        assert_eq!(codes.row(kind, 0).await, (0, true), "{kind:?}");
    }
}

// ---------------------------------------------------------------------------
// DB tier: through the real Enrollment server
// ---------------------------------------------------------------------------

fn guard_with(cooldown: i64, peer_limit: u32, trusted_proxy_count: usize) -> Arc<EnrolmentGuard> {
    Arc::new(EnrolmentGuard::new(
        EnrolmentLimits {
            lock_cooldown_seconds: cooldown,
            peer_failure_limit: peer_limit,
            peer_window_seconds: 600,
        },
        trusted_proxy_count,
    ))
}

fn join_request(cluster: Uuid, otp: &str) -> grpc::JoinWithOtpRequest {
    grpc::JoinWithOtpRequest {
        otp: otp.to_string(),
        cluster_id: cluster.to_string(),
        hostname: "joiner-01".to_string(),
        os: "linux".to_string(),
        os_version: "6.1".to_string(),
        arch: "x86_64".to_string(),
    }
}

fn reconnect_request(server: Uuid, otp: &str) -> grpc::ReconnectWithOtpRequest {
    grpc::ReconnectWithOtpRequest {
        server_id: server.to_string(),
        reconnect_otp: otp.to_string(),
    }
}

const JOIN_REFUSAL: &str = "NotFound [0x000C0002] Invalid or expired OTP";
const RECONNECT_REFUSAL: &str = "NotFound [0x000C0003] Invalid or expired OTP";

fn status_text(status: &tonic::Status) -> String {
    format!("{:?} {}", status.code(), status.message())
}

/// `Code message`, the headers (sorted, without `date`) and the details of a status.
type WireStatus = (String, Vec<(String, Vec<u8>)>, Vec<u8>);

/// The status as the wire shows it, without the `date` header.
fn wire(status: &tonic::Status) -> WireStatus {
    let mut headers = status.metadata().clone().into_headers();
    headers.remove("date");
    let mut pairs: Vec<(String, Vec<u8>)> = headers
        .iter()
        .map(|(name, value)| (name.as_str().to_string(), value.as_bytes().to_vec()))
        .collect();
    pairs.sort();
    (status_text(status), pairs, status.details().to_vec())
}

/// One guess of kind `kind` at the subject `which`, from the peer the proxy calls `via` (or
/// directly): `Ok(())` for a code that was accepted, the refusal otherwise.
async fn guess(
    client: &EnrollmentClient,
    codes: &Codes,
    kind: EnrolmentOtp,
    which: usize,
    code: &str,
    via: Option<&str>,
) -> Result<(), tonic::Status> {
    let subject = codes.subject(kind, which);
    match kind {
        EnrolmentOtp::Join => {
            let request = join_request(subject, code);
            match via {
                Some(peer) => client.join_with_otp_via(request, peer).await,
                None => client.join_with_otp(request).await,
            }
            .map(|_| ())
        }
        EnrolmentOtp::Reconnect => {
            let request = reconnect_request(subject, code);
            match via {
                Some(peer) => client.reconnect_with_otp_via(request, peer).await,
                None => client.reconnect_with_otp(request).await,
            }
            .map(|_| ())
        }
    }
}

fn refusal_of(kind: EnrolmentOtp) -> &'static str {
    match kind {
        EnrolmentOtp::Join => JOIN_REFUSAL,
        EnrolmentOtp::Reconnect => RECONNECT_REFUSAL,
    }
}

/// The ticket's steps: five wrong guesses lock the code (the denial of VEZHA-165), the right
/// code is refused with the answer of a wrong one, and 60 s after the lock it enrols.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn through_the_server_the_lock_ends_by_itself_and_the_right_code_enrols_after_the_cooldown() {
    let codes = Codes::create().await;
    let guard = guard_with(60, 20, 0);
    let enrollment = Enrollment::start_with_guard(&codes.app.state, guard.clone()).await;
    let client = enrollment.client().await;
    for kind in KINDS {
        let stored = codes.stored_code(kind, 0);
        let mut wrong_answers = Vec::new();
        for n in 0..5 {
            let refused = guess(&client, &codes, kind, 0, &format!("00000{n}"), None)
                .await
                .expect_err("a wrong code");
            assert_eq!(status_text(&refused), refusal_of(kind));
            wrong_answers.push(wire(&refused));
        }
        assert_eq!(codes.row(kind, 0).await, (5, false), "{kind:?}: locked");
        // the right code during the lock: refused, and nothing tells it from a wrong one
        let during = guess(&client, &codes, kind, 0, &stored, None)
            .await
            .expect_err("the right code during the lock");
        assert_eq!(
            wire(&during),
            wrong_answers[0],
            "{kind:?}: no lock-state leak"
        );
        guard.advance_clock(Duration::from_secs(50));
        let still = guess(&client, &codes, kind, 0, &stored, None)
            .await
            .expect_err("50 s into the lock");
        assert_eq!(wire(&still), wrong_answers[0], "{kind:?}");
        // the lock was made at "now"; 61 s after it, whatever the real time between the steps
        // was, it is over
        guard.advance_clock(Duration::from_secs(11));
        guess(&client, &codes, kind, 0, &stored, None)
            .await
            .unwrap_or_else(|status| panic!("{kind:?}: after the cooldown: {status:?}"));
        // the code was consumed by the successful use, like any code
        let (table, column) = Codes::table(kind);
        let left: i64 = codes
            .admin
            .query_one(
                &format!("SELECT count(*) FROM {table} WHERE {column} = $1"),
                &[&codes.subject(kind, 0)],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(left, 0, "{kind:?}: consumed");
    }
    assert_eq!(
        guard.tracked_peers(),
        1,
        "only the six refusals of the peer are remembered, not the success"
    );
}

/// With the production numbers one peer's flood is stopped at its 20th failure; after that its
/// guesses take nothing from any code, even the right one is refused for it, and another peer
/// (another address behind the proxy) is not affected: it enrols with the right code the moment
/// the lock that the flood made has ended.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_peer_that_floods_is_stopped_and_cannot_burn_the_code_and_another_peer_is_unaffected() {
    let codes = Codes::create().await;
    let guard = guard_with(60, 20, 1);
    let enrollment = Enrollment::start_with_guard(&codes.app.state, guard.clone()).await;
    let client = enrollment.client().await;
    let admin = "198.51.100.7";
    for (index, kind) in KINDS.into_iter().enumerate() {
        // one attacker address per kind: a stopped peer stays stopped for the window
        let attacker = format!("203.0.113.{}", 66 + index);
        let attacker = attacker.as_str();
        let stored = codes.stored_code(kind, 0);
        // 100 wrong guesses from one address: five reach the comparison and lock the code, 15
        // more are refused by the lock, and from the 21st on the PEER is refused
        for n in 0..100 {
            let refused = guess(
                &client,
                &codes,
                kind,
                0,
                &format!("{:06}", 100_000 + n),
                Some(attacker),
            )
            .await
            .expect_err("a wrong code");
            assert_eq!(status_text(&refused), refusal_of(kind));
        }
        assert_eq!(
            codes.row(kind, 0).await.0,
            5,
            "{kind:?}: five were compared"
        );
        let stamped = codes.stamp(kind, 0).await;
        // the flood's lock ends; the attacker is still stopped, so the next 100 guesses (the
        // right code among them) reach no code: the count and the time stay as they were
        guard.advance_clock(Duration::from_secs(61));
        for n in 0..100 {
            let code = if n == 50 {
                stored.clone()
            } else {
                format!("{:06}", 200_000 + n)
            };
            let refused = guess(&client, &codes, kind, 0, &code, Some(attacker))
                .await
                .expect_err("the stopped peer");
            assert_eq!(status_text(&refused), refusal_of(kind));
        }
        let after_flood = codes.stamp(kind, 0).await;
        assert_eq!(
            codes.row(kind, 0).await.0,
            5,
            "{kind:?}: the stopped peer's guesses touched nothing"
        );
        assert_eq!(
            datetime::millis_between(after_flood, stamped),
            0,
            "{kind:?}: not even the time of the last guess moved"
        );
        // the legitimate caller, another address, is unaffected and enrols with the right code
        guess(&client, &codes, kind, 0, &stored, Some(admin))
            .await
            .unwrap_or_else(|status| panic!("{kind:?}: the other peer: {status:?}"));
    }
}

/// The flood of a peer cannot burn the code when the per-peer limit is below the code's own: with
/// the limit at 3 the attacker's guesses stop at three, the code has two left, and the legitimate
/// right code enrols at once, with no waiting for any cooldown.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn with_a_peer_limit_below_the_codes_own_the_flood_leaves_the_code_usable_at_once() {
    let codes = Codes::create().await;
    let guard = guard_with(60, 3, 1);
    let enrollment = Enrollment::start_with_guard(&codes.app.state, guard.clone()).await;
    let client = enrollment.client().await;
    for (index, kind) in KINDS.into_iter().enumerate() {
        let attacker = format!("203.0.113.{}", 66 + index);
        let stored = codes.stored_code(kind, 0);
        for n in 0..500 {
            guess(
                &client,
                &codes,
                kind,
                0,
                &format!("{:06}", 300_000 + n),
                Some(&attacker),
            )
            .await
            .expect_err("a wrong code");
        }
        assert_eq!(
            codes.row(kind, 0).await.0,
            3,
            "{kind:?}: 500 guesses, three of them reached the code"
        );
        guess(&client, &codes, kind, 0, &stored, Some("198.51.100.7"))
            .await
            .unwrap_or_else(|status| panic!("{kind:?}: the legitimate code: {status:?}"));
    }
}

/// The key is the client address the proxy wrote, not the proxy: a second peer behind the same
/// proxy is not stopped by the first, and rotating what the client wrote to the left of the
/// proxy's entry, or taking a new address in the same IPv6 /64, does not give a fresh allowance.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_peer_is_the_address_behind_the_proxy_and_cannot_be_rotated() {
    let codes = Codes::create().await;
    let guard = guard_with(60, 4, 1);
    let enrollment = Enrollment::start_with_guard(&codes.app.state, guard.clone()).await;
    let client = enrollment.client().await;
    // an id that is not a code at all: the guesses are failures of the peer all the same
    let unknown = Uuid::new_v4();
    let fail = |via: String| {
        let client = client.clone();
        async move {
            client
                .join_with_otp_via(join_request(unknown, "111111"), &via)
                .await
                .expect_err("no such code")
        }
    };
    // four failures, each with another forged left entry: one peer
    for n in 0..4 {
        fail(format!("10.9.8.{n}, 203.0.113.66")).await;
    }
    assert_eq!(
        guard.tracked_peers(),
        1,
        "forging the left entry made no new bucket"
    );
    // the fifth is refused at the door; prove it with the real code of a real cluster: the
    // right code is refused for this peer and the code is untouched
    let refused = client
        .join_with_otp_via(
            join_request(codes.clusters[0], &codes.stored_code(EnrolmentOtp::Join, 0)),
            "7.7.7.7, 203.0.113.66",
        )
        .await
        .expect_err("the stopped peer");
    assert_eq!(status_text(&refused), JOIN_REFUSAL);
    assert_eq!(codes.row(EnrolmentOtp::Join, 0).await, (0, true));
    // another peer behind the same proxy (the TCP peer is the same loopback address) is free
    client
        .join_with_otp_via(
            join_request(codes.clusters[0], &codes.stored_code(EnrolmentOtp::Join, 0)),
            "198.51.100.7",
        )
        .await
        .expect("another peer is not stopped by the first");
    // IPv6: every address of one /64 is one peer
    for n in 0..4 {
        fail(format!("2001:db8:5:6:{n}::1")).await;
    }
    let refused = client
        .reconnect_with_otp_via(
            reconnect_request(
                codes.servers[0],
                &codes.stored_code(EnrolmentOtp::Reconnect, 0),
            ),
            "2001:db8:5:6:ffff::9",
        )
        .await
        .expect_err("the same /64");
    assert_eq!(status_text(&refused), RECONNECT_REFUSAL);
    assert_eq!(codes.row(EnrolmentOtp::Reconnect, 0).await, (0, true));
    client
        .reconnect_with_otp_via(
            reconnect_request(
                codes.servers[0],
                &codes.stored_code(EnrolmentOtp::Reconnect, 0),
            ),
            "2001:db8:5:7::1",
        )
        .await
        .expect("another /64 is another peer");
}

/// With `TRUSTED_PROXY_COUNT` unset and a proxy in front (a request that carries
/// `X-Forwarded-For`) the callers cannot be told apart: the per-peer limit is skipped and
/// nothing is tracked, so one attacker cannot use up the allowance of everybody. The per-code
/// cooldown still holds. Without the header the TCP peer is the caller and is limited.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn when_the_peers_cannot_be_told_apart_the_peer_limit_is_skipped_and_the_cooldown_still_holds()
 {
    let codes = Codes::create().await;
    let guard = guard_with(60, 3, 0);
    let enrollment = Enrollment::start_with_guard(&codes.app.state, guard.clone()).await;
    let client = enrollment.client().await;
    for n in 0..50 {
        client
            .join_with_otp_via(
                join_request(codes.clusters[0], &format!("{:06}", 400_000 + n)),
                "203.0.113.66",
            )
            .await
            .expect_err("a wrong code");
    }
    assert_eq!(
        guard.tracked_peers(),
        0,
        "nobody is tracked behind an unknown proxy"
    );
    assert_eq!(
        codes.row(EnrolmentOtp::Join, 0).await.0,
        5,
        "the per-code limit held"
    );
    // the cooldown ends the lock; the legitimate caller enrols
    guard.advance_clock(Duration::from_secs(61));
    client
        .join_with_otp_via(
            join_request(codes.clusters[0], &codes.stored_code(EnrolmentOtp::Join, 0)),
            "198.51.100.7",
        )
        .await
        .expect("after the cooldown");
    // direct callers (no header) are limited by their TCP address
    for n in 0..10 {
        client
            .join_with_otp(join_request(
                codes.clusters[1],
                &format!("{:06}", 500_000 + n),
            ))
            .await
            .expect_err("a wrong code");
    }
    assert_eq!(guard.tracked_peers(), 1);
    assert_eq!(
        codes.row(EnrolmentOtp::Join, 1).await.0,
        3,
        "the direct peer was stopped after its third failure"
    );
}

// Independent QA of the ticket: edge values, eviction, rolling update, oracles, floods.
mod qa;
mod qa_live;
