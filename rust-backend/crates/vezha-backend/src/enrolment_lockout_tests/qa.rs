//! Independent QA of VEZHA-230: what the dev tests of `enrolment_lockout_tests` do not pin.
//!
//! Plain tier: env edge values, the proxy-count fallback, the bounded peer table under a flood
//! of addresses, lost updates. DB tier: a rolling update with an old replica beside a new one,
//! both code kinds raced at once, the same refusal bytes for every kind of refusal (and a coarse
//! timing class), a flood of new peers through the real server, a burst from one peer, a
//! misconfigured proxy count.

use super::*;

fn build_guard(pairs: &[(&str, &str)]) -> Result<Arc<crate::grpc_modes::EnrolmentGuard>, String> {
    super::super::enrolment_guard_from_lookup(&lookup_of(pairs))
}

// ---------------------------------------------------------------------------
// plain tier
// ---------------------------------------------------------------------------

/// What `MODE=enrollment` reads at start, with edge values: what is accepted (blank is the
/// default, `+7` and padding parse as numbers) and what stops the start naming the variable.
#[test]
fn qa_env_edge_values_are_accepted_or_stop_the_start_naming_the_variable() {
    let limits_of = |pairs: &[(&str, &str)]| match build_guard(pairs) {
        Ok(guard) => guard.limits(),
        Err(message) => panic!("{pairs:?} was refused: {message}"),
    };
    for (raw, want) in [
        (" 60 ", 60),
        ("+7", 7),
        ("1", 1),
        ("86400", 86_400),
        ("0060", 60),
    ] {
        assert_eq!(
            limits_of(&[("ENROLMENT_LOCK_COOLDOWN_SECONDS", raw)]).lock_cooldown_seconds,
            want,
            "cooldown {raw:?}"
        );
    }
    for (raw, want) in [("0", 0), ("1000000", 1_000_000), ("007", 7), (" 20\t", 20)] {
        assert_eq!(
            limits_of(&[("ENROLMENT_PEER_FAILURE_LIMIT", raw)]).peer_failure_limit,
            want,
            "limit {raw:?}"
        );
    }
    for (raw, want) in [("1", 1), ("86400", 86_400)] {
        assert_eq!(
            limits_of(&[("ENROLMENT_PEER_FAILURE_WINDOW_SECONDS", raw)]).peer_window_seconds,
            want,
            "window {raw:?}"
        );
    }
    // blank (what an unset ${VEZHA_...} in stack.yml becomes) is the default, for each
    for blank in ["", "   ", "\t"] {
        for key in [
            "ENROLMENT_LOCK_COOLDOWN_SECONDS",
            "ENROLMENT_PEER_FAILURE_LIMIT",
            "ENROLMENT_PEER_FAILURE_WINDOW_SECONDS",
            "TRUSTED_PROXY_COUNT",
        ] {
            assert_eq!(
                limits_of(&[(key, blank)]),
                EnrolmentLimits::default(),
                "{key}={blank:?}"
            );
        }
    }
    // refused, naming the variable and quoting the value
    let junk = [
        "-1",
        "1.5",
        "1e3",
        "0x3c",
        "sixty",
        "\u{0666}\u{0660}",
        "99999999999999999999",
        "60s",
        "1 0",
        "1_0",
        "6\n0",
        "NaN",
    ];
    for key in [
        "ENROLMENT_LOCK_COOLDOWN_SECONDS",
        "ENROLMENT_PEER_FAILURE_LIMIT",
        "ENROLMENT_PEER_FAILURE_WINDOW_SECONDS",
    ] {
        for raw in junk {
            let message = build_guard(&[(key, raw)])
                .err()
                .unwrap_or_else(|| panic!("{key}={raw:?} must stop the start"));
            assert!(message.contains(key), "{key}={raw:?}: {message}");
            assert!(message.contains(&format!("{raw:?}")), "{message}");
        }
    }
    for (key, raw) in [
        ("ENROLMENT_LOCK_COOLDOWN_SECONDS", "0"),
        ("ENROLMENT_LOCK_COOLDOWN_SECONDS", "86401"),
        ("ENROLMENT_PEER_FAILURE_LIMIT", "1000001"),
        ("ENROLMENT_PEER_FAILURE_WINDOW_SECONDS", "0"),
        ("ENROLMENT_PEER_FAILURE_WINDOW_SECONDS", "86401"),
        ("TRUSTED_PROXY_COUNT", "17"),
        ("TRUSTED_PROXY_COUNT", "-1"),
        ("TRUSTED_PROXY_COUNT", "x"),
        ("TRUSTED_PROXY_COUNT", "1.5"),
    ] {
        let message = build_guard(&[(key, raw)])
            .err()
            .unwrap_or_else(|| panic!("{key}={raw:?} must stop the start"));
        assert!(message.contains(key), "{key}={raw:?}: {message}");
    }
    // a good setting does not hide a bad one
    let message = build_guard(&[
        ("ENROLMENT_LOCK_COOLDOWN_SECONDS", "30"),
        ("TRUSTED_PROXY_COUNT", "many"),
    ])
    .err()
    .expect("a bad proxy count stops the start");
    assert!(message.contains("TRUSTED_PROXY_COUNT"), "{message}");
    // all four read together
    let guard = build_guard(&[
        ("ENROLMENT_LOCK_COOLDOWN_SECONDS", "5"),
        ("ENROLMENT_PEER_FAILURE_LIMIT", "3"),
        ("ENROLMENT_PEER_FAILURE_WINDOW_SECONDS", "9"),
        ("TRUSTED_PROXY_COUNT", "2"),
    ])
    .expect("valid");
    assert_eq!(
        guard.limits(),
        EnrolmentLimits {
            lock_cooldown_seconds: 5,
            peer_failure_limit: 3,
            peer_window_seconds: 9
        }
    );
}

/// A trusted-proxy count of N >= 1 that cannot find the Nth entry from the right (the header
/// is missing, shorter than N, or that entry is not an address) must NOT fall back to the TCP
/// peer: that is the proxy, shared by every caller, and one bucket for everybody lets one
/// attacker refuse every enrolment (a count set higher than the real number of hops, or a
/// request that reached the service without passing the proxy).
#[test]
fn qa_a_proxy_count_that_cannot_find_the_client_entry_makes_no_key_instead_of_the_proxys() {
    let proxy = peer("10.0.0.2");
    let now = Instant::now();
    let one = ClientIpPolicy::new(1);
    assert_eq!(one.failure_limit_key(&HeaderMap::new(), proxy, now), None);
    assert_eq!(
        one.failure_limit_key(&headers_with_forwarded("not-an-address"), proxy, now),
        None
    );
    assert_eq!(
        one.failure_limit_key(&headers_with_forwarded(&"1".repeat(70)), proxy, now),
        None
    );
    let two = ClientIpPolicy::new(2);
    assert_eq!(
        two.failure_limit_key(&headers_with_forwarded("203.0.113.5"), proxy, now),
        None,
        "a count of 2 with one hop in the header"
    );
    let three = ClientIpPolicy::new(3);
    assert_eq!(
        three.failure_limit_key(&headers_with_forwarded("1.1.1.1, 203.0.113.5"), proxy, now),
        None
    );
    // and when the entry can be found nothing changed
    assert_eq!(
        two.failure_limit_key(&headers_with_forwarded("1.1.1.1, 203.0.113.5"), proxy, now)
            .as_deref(),
        Some("1.1.1.1")
    );
    assert_eq!(
        one.failure_limit_key(&headers_with_forwarded("203.0.113.5"), proxy, now)
            .as_deref(),
        Some("203.0.113.5")
    );
}

/// A flood of new peers evicts the OLDEST windows first. A peer whose window started later than
/// the flood's first entries keeps its count; the flooder's own oldest entry (even a stopped one)
/// is forgotten once the table has been filled with `cap` newer peers: the documented cost of
/// the bounded table (the flood needs `cap` distinct client addresses: the same "many addresses"
/// attacker the per-peer limit never claimed to stop).
#[test]
fn qa_a_flood_of_new_peers_evicts_the_oldest_first_and_a_newer_victim_keeps_its_count() {
    let cap = 100;
    let peers = PeerFailures::with_cap(3, ten_minutes(), cap);
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    for _ in 0..3 {
        peers.record_failure("attacker", at(0));
    }
    assert!(peers.is_throttled("attacker", at(0)));
    // the first flood fills the table (attacker + 99 = cap): nothing is evicted yet
    for n in 1..cap as u64 {
        peers.record_failure(&format!("flood-a-{n}"), at(n));
    }
    assert_eq!(peers.tracked(), cap);
    assert!(
        peers.is_throttled("attacker", at(200)),
        "a full table alone does not free the attacker"
    );
    // the victim arrives at a full table: the oldest tenth goes (the attacker first), the
    // newcomer is not refused
    peers.record_failure("victim", at(1_000));
    peers.record_failure("victim", at(1_001));
    assert!(peers.tracked() <= cap);
    assert!(
        !peers.is_throttled("attacker", at(1_002)),
        "pinned: the oldest window, even a stopped one, is evicted first"
    );
    // a second flood of cap/2 peers does not touch the victim's newer window
    for n in 0..(cap as u64 / 2) {
        peers.record_failure(&format!("flood-b-{n}"), at(2_000 + n));
        assert!(peers.tracked() <= cap);
    }
    peers.record_failure("victim", at(3_000));
    assert!(
        peers.is_throttled("victim", at(3_001)),
        "the victim's two earlier failures survived the flood: this is the third"
    );
}

/// Whatever the number of distinct peers, the table never passes the cap and a new peer's first
/// failure is recorded at once (limit 1: it is stopped immediately), so a full table never
/// turns into a refusal or an unlimited peer.
#[test]
fn qa_fifty_thousand_distinct_peers_never_pass_the_cap_and_each_is_recorded() {
    let cap = 1_000;
    let peers = PeerFailures::with_cap(1, ten_minutes(), cap);
    let t0 = Instant::now();
    let started = Instant::now();
    for n in 0..50_000_u64 {
        let key = format!("2001:db8:{:x}:{:x}::/64", n / 65_536, n % 65_536);
        let at = t0 + Duration::from_micros(n);
        assert!(
            !peers.is_throttled(&key, at),
            "a new peer is never stopped by being new"
        );
        peers.record_failure(&key, at);
        assert!(peers.is_throttled(&key, at), "recorded at once: {n}");
        assert!(peers.tracked() <= cap, "{} tracked at {n}", peers.tracked());
    }
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "eviction by sorting stays cheap: {:?}",
        started.elapsed()
    );
}

/// Eight threads count 500 failures each on one key: none is lost (a lost update would let a
/// peer slip under its limit).
#[test]
fn qa_concurrent_failures_of_one_peer_are_all_counted() {
    let exact = Arc::new(PeerFailures::new(4_000, ten_minutes()));
    let one_more = Arc::new(PeerFailures::new(4_001, ten_minutes()));
    let t0 = Instant::now();
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let (exact, one_more) = (exact.clone(), one_more.clone());
            std::thread::spawn(move || {
                for _ in 0..500 {
                    exact.record_failure("peer", t0);
                    one_more.record_failure("peer", t0);
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().expect("a counting thread");
    }
    assert!(
        exact.is_throttled("peer", t0),
        "4000 counted of a limit of 4000"
    );
    assert!(!one_more.is_throttled("peer", t0), "4000 counted, not 4001");
}

// ---------------------------------------------------------------------------
// DB tier
// ---------------------------------------------------------------------------

/// What an enrollment replica of the build BEFORE this ticket does to a code (VEZHA-165):
/// it counts the guess and never reads or writes `last_attempt_at`.
fn old_build_sql(kind: EnrolmentOtp) -> String {
    let (table, column) = Codes::table(kind);
    format!(
        "UPDATE {table} SET attempts = attempts + 1 \
         WHERE {column} = $1 AND expires_at > $2 AND attempts < $3 RETURNING otp, attempts"
    )
}

async fn old_build_take(
    client: &tokio_postgres::Client,
    kind: EnrolmentOtp,
    subject: Uuid,
    at: Timestamp,
) -> bool {
    client
        .query_opt(
            &old_build_sql(kind),
            &[
                &subject,
                &at,
                &crate::grpc_modes::ENROLMENT_OTP_MAX_ATTEMPTS,
            ],
        )
        .await
        .expect("the old statement runs")
        .is_some()
}

/// A rolling update: an old replica beside a new one. The old one counts guesses but never
/// writes the timestamp and never unlocks; the new one reads what the old wrote. Pinned: the
/// new replica never gives more than five compared guesses per cooldown (plus the one early
/// unlock a stale timestamp allows, once), and a code the old replica used up is read as
/// expired only when its timestamp is older than the cooldown.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_an_old_replica_beside_a_new_one_never_gets_the_attacker_more_than_five_per_cooldown() {
    let codes = Codes::create().await;
    let client = connect_postgres(&codes.url, "qa-rolling")
        .await
        .expect("connect");
    for kind in KINDS {
        let subject = codes.subject(kind, 0);
        let t0 = datetime::now();
        // A: the new replica counts one guess (timestamp t0); five minutes later the old
        // replica takes the other four (the timestamp stays t0, it does not know it).
        assert!(matches!(
            take(&client, kind, subject, t0, 60).await,
            EnrolmentAttempt::Compare(_, 1)
        ));
        let later = after(t0, 300);
        for _ in 0..4 {
            assert!(old_build_take(&client, kind, subject, later).await);
        }
        assert!(
            !old_build_take(&client, kind, subject, later).await,
            "{kind:?}: the old replica locks at five and never unlocks"
        );
        assert_eq!(codes.row(kind, 0).await, (5, false), "{kind:?}");
        // the new replica reads attempts = 5 with a timestamp five minutes old: the lock is
        // over, ONE more guess is given (count restarts), and then the lock holds 60 s again
        assert!(
            matches!(
                take(&client, kind, subject, later, 60).await,
                EnrolmentAttempt::Compare(_, 1)
            ),
            "{kind:?}: the stale timestamp unlocks early, once"
        );
        assert!(
            codes.stamp(kind, 0).await > after(t0, 299),
            "{kind:?}: and the new replica stamps it"
        );
        // B: from now on both replicas guess every second for the rest of the code's life
        // (590 s), the new one first: the new replica's compared guesses per 60 s stay at five
        let mut compared: Vec<i64> = Vec::new();
        for second in 301..590 {
            let at = after(t0, second);
            if matches!(
                take(&client, kind, subject, at, 60).await,
                EnrolmentAttempt::Compare(..)
            ) {
                compared.push(second);
            }
            if old_build_take(&client, kind, subject, at).await {
                compared.push(second);
            }
        }
        let worst = compared
            .iter()
            .map(|start| {
                compared
                    .iter()
                    .filter(|t| (*start..start + 60).contains(t))
                    .count()
            })
            .max()
            .unwrap_or(0);
        assert!(
            worst <= 5,
            "{kind:?}: {worst} compared guesses inside one cooldown: {compared:?}"
        );
        assert!(
            compared.len() <= 5 * 5,
            "{kind:?}: {} guesses in 290 s: {compared:?}",
            compared.len()
        );
    }
}

/// Both code kinds race at once, 20 connections each, at the second their locks end: each kind
/// gives its code exactly five times (counted 1 to 5), the kinds do not disturb each other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_join_and_reconnect_codes_raced_together_each_give_exactly_five_guesses() {
    let _turn = crate::pg_test_harness::BULK_CONNECTIONS.lock().await;
    let codes = Codes::create().await;
    let t0 = datetime::now();
    let first = connect_postgres(&codes.url, "qa-lock")
        .await
        .expect("connect");
    for kind in KINDS {
        for _ in 0..5 {
            take(&first, kind, codes.subject(kind, 0), t0, 60).await;
        }
        assert_eq!(codes.row(kind, 0).await.0, 5);
    }
    let at = after(t0, 60);
    let barrier = Arc::new(tokio::sync::Barrier::new(40));
    let mut tasks = Vec::new();
    for n in 0..40 {
        let client = connect_postgres(&codes.url, &format!("qa-race-{n}"))
            .await
            .expect("connect");
        let kind = KINDS[n % 2];
        let subject = codes.subject(kind, 0);
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            let outcome = take_enrolment_otp_attempt(&client, kind, subject, at, 60)
                .await
                .expect("the statement runs");
            (kind, outcome)
        }));
    }
    let mut counts: std::collections::HashMap<&str, Vec<i32>> = Default::default();
    let mut refused = 0;
    for task in tasks {
        match task.await.unwrap() {
            (kind, EnrolmentAttempt::Compare(_, n)) => counts
                .entry(if kind == EnrolmentOtp::Join {
                    "join"
                } else {
                    "reconnect"
                })
                .or_default()
                .push(n),
            (_, EnrolmentAttempt::Refused) => refused += 1,
        }
    }
    for kind in ["join", "reconnect"] {
        let mut got = counts.remove(kind).unwrap_or_default();
        got.sort_unstable();
        assert_eq!(got, [1, 2, 3, 4, 5], "{kind}");
    }
    assert_eq!(refused, 30);
}

/// Every refusal answers with the same bytes: a wrong code, the right code during a lock, an
/// expired code, an id that has no code, and a peer that is stopped (the right code from it).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_every_kind_of_refusal_is_answered_with_the_same_bytes() {
    let codes = Codes::create().await;
    for kind in KINDS {
        // a server of its own per kind: the peers' failures of the first kind must not stop
        // the peers of the second
        let guard = guard_with(86_400, 6, 1);
        let enrollment = Enrollment::start_with_guard(&codes.app.state, guard.clone()).await;
        let client = enrollment.client().await;
        let mut wires = Vec::new();
        // a wrong code (counted, the code still open)
        let wrong = guess(&client, &codes, kind, 0, "000000", Some("203.0.113.1"))
            .await
            .expect_err("wrong");
        wires.push(("wrong", wire(&wrong)));
        // locked: the right code refused
        for n in 1..5 {
            guess(
                &client,
                &codes,
                kind,
                0,
                &format!("00000{n}"),
                Some("203.0.113.1"),
            )
            .await
            .expect_err("wrong");
        }
        let locked = guess(
            &client,
            &codes,
            kind,
            0,
            &codes.stored_code(kind, 0),
            Some("203.0.113.2"),
        )
        .await
        .expect_err("locked");
        wires.push(("locked", wire(&locked)));
        // expired
        let (table, column) = Codes::table(kind);
        let subject = codes.subject(kind, 1);
        codes
            .exec(&format!(
                "UPDATE {table} SET expires_at = NOW() - interval '1 second' WHERE {column} = '{subject}'"
            ))
            .await;
        let expired = guess(
            &client,
            &codes,
            kind,
            1,
            &codes.stored_code(kind, 1),
            Some("203.0.113.3"),
        )
        .await
        .expect_err("expired");
        wires.push(("expired", wire(&expired)));
        // no such code (a random id)
        let missing = match kind {
            EnrolmentOtp::Join => client
                .join_with_otp_via(join_request(Uuid::new_v4(), "123456"), "203.0.113.4")
                .await
                .map(|_| ()),
            EnrolmentOtp::Reconnect => client
                .reconnect_with_otp_via(reconnect_request(Uuid::new_v4(), "123456"), "203.0.113.4")
                .await
                .map(|_| ()),
        }
        .expect_err("missing");
        wires.push(("missing", wire(&missing)));
        // a stopped peer with the right code of a code that is open (re-minted)
        codes.mint(kind, 0, "424242").await;
        for _ in 0..6 {
            guess(&client, &codes, kind, 1, "999999", Some("203.0.113.9"))
                .await
                .expect_err("failures to stop the peer");
        }
        let stopped = guess(&client, &codes, kind, 0, "424242", Some("203.0.113.9"))
            .await
            .expect_err("stopped");
        assert_eq!(
            codes.row(kind, 0).await,
            (0, true),
            "{kind:?}: the stopped peer's right code touched nothing"
        );
        wires.push(("stopped", wire(&stopped)));
        for (name, got) in &wires {
            assert_eq!(
                got, &wires[0].1,
                "{kind:?}: {name} differs from {}",
                wires[0].0
            );
            assert_eq!(got.0, refusal_of(kind));
        }
    }
}

/// The tenth percentile: load on the machine (other tests run beside this one) only ever adds
/// latency, so the fast end of the samples is the stable one, and a real extra cost of a path
/// shifts all of its samples.
fn fast_end(mut samples: Vec<Duration>) -> Duration {
    samples.sort_unstable();
    samples[samples.len() / 10]
}

/// A coarse timing class: the join answers for a locked code, an expired code and a missing id
/// are within a factor of two of each other (10th percentile of 100 sequential requests each),
/// so the lock state is not told by the clock. The throttled peer is faster by design (it never
/// asks the database) and reveals only the caller's own state.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_refusals_of_a_code_fall_in_one_timing_class() {
    let codes = Codes::create().await;
    let guard = guard_with(86_400, 0, 0);
    let enrollment = Enrollment::start_with_guard(&codes.app.state, guard.clone()).await;
    let client = enrollment.client().await;
    const N: usize = 100;
    let owner: Uuid = codes
        .admin
        .query_one("SELECT owner_id FROM clusters LIMIT 1", &[])
        .await
        .unwrap()
        .get(0);
    let mut groups: Vec<(&str, Vec<Uuid>)> = Vec::new();
    for (name, extra) in [
        ("wrong", "0, NOW() + interval '10 minutes', NULL"),
        ("locked", "5, NOW() + interval '10 minutes', NOW()"),
        ("expired", "0, NOW() - interval '1 minute', NULL"),
    ] {
        let mut parts = extra.split(", ");
        let (attempts, expires, stamp) = (
            parts.next().unwrap(),
            parts.next().unwrap(),
            parts.next().unwrap(),
        );
        codes
            .exec(&format!(
                "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
                 SELECT gen_random_uuid(), '{owner}', '{name}' || g, 300 FROM generate_series(1, {count}) g;
                 INSERT INTO cluster_join_otps (cluster_id, otp, expires_at, attempts, last_attempt_at) \
                 SELECT id, '123456', {expires}, {attempts}, {stamp} FROM clusters WHERE name LIKE '{name}%';",
                count = N + 20,
            ))
            .await;
        let ids: Vec<Uuid> = codes
            .admin
            .query(
                &format!("SELECT cluster_id FROM cluster_join_otps o JOIN clusters c ON c.id = o.cluster_id WHERE c.name LIKE '{name}%'"),
                &[],
            )
            .await
            .unwrap()
            .iter()
            .map(|row| row.get(0))
            .collect();
        groups.push((name, ids));
    }
    groups.push(("missing", (0..N + 20).map(|_| Uuid::new_v4()).collect()));
    // Round robin, one request of each group in turn: load that comes and goes on the host (this
    // test runs beside others, 8 at a time) then shifts every group alike; measuring the groups
    // one after the other made the ratio depend on WHEN the neighbours were busy (TL of VEZHA-230).
    let mut samples: Vec<Vec<Duration>> = groups.iter().map(|_| Vec::new()).collect();
    for n in 0..N + 20 {
        for (g, (_, ids)) in groups.iter().enumerate() {
            let started = Instant::now();
            client
                .join_with_otp(join_request(ids[n], "000001"))
                .await
                .expect_err("a refusal");
            if n >= 20 {
                samples[g].push(started.elapsed());
            }
        }
    }
    let medians: Vec<(&str, Duration)> = groups
        .iter()
        .zip(samples)
        .map(|((name, _), samples)| (*name, fast_end(samples)))
        .collect();
    eprintln!("qa timing (10th percentile of 100): {medians:?}");
    // The three refusals that find no row to count (a locked code, an expired code, an id with no
    // code) are one class. A wrong guess of an open code is slower (it writes the counted attempt:
    // about 3x here), as it was with the per-code lock of VEZHA-165; it is printed, not pinned.
    let refused: Vec<_> = medians
        .iter()
        .filter(|(name, _)| *name != "wrong")
        .collect();
    let fastest = refused.iter().map(|(_, d)| *d).min().unwrap();
    let slowest = refused.iter().map(|(_, d)| *d).max().unwrap();
    assert!(
        slowest.as_secs_f64() <= fastest.as_secs_f64() * 2.0,
        "locked, expired and missing are not one timing class: {medians:?}"
    );
}

/// 10,050 distinct peers fail once each through the real server: the table stays at the cap
/// (never refusing a newcomer), the legitimate peer enrols, and the flooder's own stopped entry
/// (the oldest window) is forgotten once the table has turned over: pinned and documented
/// (the flood needs 10,000 distinct client addresses).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_flood_of_new_peers_through_the_server_is_bounded_and_forgets_only_the_oldest() {
    let codes = Codes::create().await;
    let guard = guard_with(60, 3, 1);
    let enrollment = Enrollment::start_with_guard(&codes.app.state, guard.clone()).await;
    let client = enrollment.client().await;
    let unknown = Uuid::new_v4();
    let fail = |client: EnrollmentClient, via: String| async move {
        client
            .join_with_otp_via(join_request(unknown, "111111"), &via)
            .await
            .expect_err("no such code")
    };
    for _ in 0..3 {
        fail(client.clone(), "203.0.113.66".to_string()).await;
    }
    let refused = client
        .join_with_otp_via(
            join_request(codes.clusters[0], &codes.stored_code(EnrolmentOtp::Join, 0)),
            "203.0.113.66",
        )
        .await
        .expect_err("the stopped flooder");
    assert_eq!(status_text(&refused), JOIN_REFUSAL);
    assert_eq!(codes.row(EnrolmentOtp::Join, 0).await, (0, true));
    // the flood: 10,050 other addresses, 16 at a time
    let mut tasks = Vec::new();
    for worker in 0..16_u32 {
        let client = client.clone();
        tasks.push(tokio::spawn(async move {
            let mut n = worker;
            while n < 10_050 {
                let via = format!("10.{}.{}.{}", 1 + (n >> 16), (n >> 8) & 255, n & 255);
                client
                    .join_with_otp_via(join_request(unknown, "111111"), &via)
                    .await
                    .expect_err("no such code");
                n += 16;
            }
        }));
    }
    for task in tasks {
        task.await.expect("a flood worker");
    }
    assert!(
        guard.tracked_peers() <= 10_000,
        "{} peers tracked",
        guard.tracked_peers()
    );
    // the legitimate peer (never seen) is not refused for the table being full
    client
        .join_with_otp_via(
            join_request(codes.clusters[0], &codes.stored_code(EnrolmentOtp::Join, 0)),
            "198.51.100.7",
        )
        .await
        .expect("a new peer is never refused by a full table");
    // pinned: the flooder's stopped entry was the oldest and is gone, its next guess is let in
    let reaches_the_code = client
        .join_with_otp_via(join_request(codes.clusters[1], "000000"), "203.0.113.66")
        .await
        .expect_err("wrong code");
    assert_eq!(status_text(&reaches_the_code), JOIN_REFUSAL);
    assert_eq!(
        codes.row(EnrolmentOtp::Join, 1).await.0,
        1,
        "pinned: after the table turned over the flooder's guess reached the code again"
    );
}

/// A burst of 200 concurrent wrong guesses from one peer against one real code: the code's own
/// budget is never passed (five compared at most, however many requests were in flight when the
/// peer was counted), the peer is stopped afterwards and then touches nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_burst_from_one_peer_never_passes_the_codes_budget_and_stops_the_peer() {
    let codes = Codes::create().await;
    let guard = guard_with(60, 20, 1);
    let enrollment = Enrollment::start_with_guard(&codes.app.state, guard.clone()).await;
    let client = enrollment.client().await;
    let mut tasks = Vec::new();
    for n in 0..200 {
        let client = client.clone();
        let cluster = codes.clusters[0];
        tasks.push(tokio::spawn(async move {
            client
                .join_with_otp_via(
                    join_request(cluster, &format!("{:06}", 700_000 + n)),
                    "203.0.113.66",
                )
                .await
                .expect_err("a wrong code")
        }));
    }
    for task in tasks {
        let refused = task.await.expect("a guess");
        assert_eq!(status_text(&refused), JOIN_REFUSAL);
    }
    assert_eq!(
        codes.row(EnrolmentOtp::Join, 0).await.0,
        5,
        "five compared, however many were in flight"
    );
    let stamp = codes.stamp(EnrolmentOtp::Join, 0).await;
    // stopped now: its right code (after the lock ended) is refused without a trace
    guard.advance_clock(Duration::from_secs(61));
    let refused = client
        .join_with_otp_via(
            join_request(codes.clusters[0], &codes.stored_code(EnrolmentOtp::Join, 0)),
            "203.0.113.66",
        )
        .await
        .expect_err("the stopped peer");
    assert_eq!(status_text(&refused), JOIN_REFUSAL);
    assert_eq!(codes.row(EnrolmentOtp::Join, 0).await.0, 5);
    assert_eq!(codes.stamp(EnrolmentOtp::Join, 0).await, stamp);
    assert_eq!(guard.tracked_peers(), 1);
    // another peer enrols
    client
        .join_with_otp_via(
            join_request(codes.clusters[0], &codes.stored_code(EnrolmentOtp::Join, 0)),
            "198.51.100.7",
        )
        .await
        .expect("another peer after the cooldown");
}

/// A trusted-proxy count higher than the real number of hops (or a call that never passed the
/// proxy) does not turn the per-peer limit into one bucket for every caller: nothing is tracked
/// and the legitimate caller enrols after the cooldown.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_proxy_count_above_the_real_hops_does_not_make_one_bucket_for_everybody() {
    let codes = Codes::create().await;
    for (count, via) in [(2, Some("203.0.113.5")), (1, None)] {
        let guard = guard_with(60, 3, count);
        let enrollment = Enrollment::start_with_guard(&codes.app.state, guard.clone()).await;
        let client = enrollment.client().await;
        let which = (count - 1) % 2;
        let cluster = codes.clusters[which];
        for n in 0..30 {
            let request = join_request(cluster, &format!("{:06}", 800_000 + n));
            match via {
                Some(peer) => client.join_with_otp_via(request, peer).await,
                None => client.join_with_otp(request).await,
            }
            .expect_err("a wrong code");
        }
        assert_eq!(
            guard.tracked_peers(),
            0,
            "count {count}, header {via:?}: nobody is tracked, the proxy is not a peer"
        );
        guard.advance_clock(Duration::from_secs(61));
        let request = join_request(cluster, &codes.stored_code(EnrolmentOtp::Join, which));
        match via {
            Some(peer) => client.join_with_otp_via(request, peer).await,
            None => client.join_with_otp(request).await,
        }
        .expect("the legitimate caller after the cooldown");
    }
}
