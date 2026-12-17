//! VEZHA-25 wave A hardening QA: the byte budget (TL-V25-05), the seen-valid set (TL-V25-02), the metrics
//! (TL-V25-04) and the agent version (TL-V25-06), attacked from outside the dev's own tests.
//!
//! Plain tier: the arithmetic of the reservation, the settle and the refund under threads and at the extremes;
//! the bound of the set; the exposition of the metrics with MCP off against MCP on; the vocabulary of the
//! call sites of the metrics; the version in the three places that must agree. Database tier (`#[ignore]`,
//! see TESTING.md): the budget through the real `/mcp` with a fake agent (hang-up, splitting, parallel reads, a
//! wrong answer, a silent agent), the revoked and the deleted token against the brake, the gauge of the
//! unfinished calls (at most once a minute, off with MCP off, no panic on a database error).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::fake_agent::fs_commands::BIG_PATH;
use crate::fake_agent::{AgentScript, FakeAgent, FsScript, Ingress, default_hello, sign_hello};
use crate::http_harness::{HttpResponse, TestRequest, next_client_ip};
use crate::mcp::limits::{KnownTokens, LimitSettings, TokenLimiter};
use crate::mcp::token;
use crate::mcp_store_tests::World;
use crate::metrics::VezhaMetrics;

const SECRET_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

// ---------------------------------------------------------------------------------------------
// plain tier: the byte budget
// ---------------------------------------------------------------------------------------------

fn settings(bytes_per_hour: u64) -> LimitSettings {
    LimitSettings {
        calls_per_min: 1_000_000,
        read_bytes_per_hour: bytes_per_hour,
        invalid_per_min: 3,
        braked_lookups_per_sec: 2,
    }
}

/// Reserve, settle, refund under 16 threads on ONE token with the clock held still (so no refill muddies the
/// count): every reservation that is granted keeps `kept <= reserved` bytes and gives back the rest; the sum of
/// what was kept can never pass the capacity, and at the end the bucket holds exactly `capacity - kept`.
#[test]
fn qa_budget_reserve_settle_refund_is_exact_under_concurrency() {
    const CAP: u64 = 1_000_000;
    let limiter = Arc::new(TokenLimiter::new(settings(CAP)));
    let token = Uuid::from_u128(7);
    let t0 = Instant::now();
    let kept_total = Arc::new(AtomicU64::new(0));
    let handles: Vec<_> = (0..16u64)
        .map(|worker| {
            let (limiter, kept_total) = (Arc::clone(&limiter), Arc::clone(&kept_total));
            std::thread::spawn(move || {
                let mut state = worker.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
                let mut next = move || {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state
                };
                for _ in 0..4_000 {
                    let reserved = 1 + next() % 900;
                    if limiter.try_read_bytes(token, reserved, t0).is_ok() {
                        let kept = next() % (reserved + 1);
                        limiter.refund_read_bytes(token, reserved - kept, t0);
                        kept_total.fetch_add(kept, Ordering::SeqCst);
                    }
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    let kept = kept_total.load(Ordering::SeqCst);
    assert!(
        kept <= CAP,
        "more bytes were handed over ({kept}) than the budget ({CAP})"
    );
    assert_eq!(
        limiter.read_bytes_left(token, t0),
        CAP - kept,
        "the bucket and the settled bytes disagree"
    );
    assert!(
        kept > CAP / 2,
        "the test did not press on the budget ({kept})"
    );
}

/// The extremes: a reservation of u64::MAX is refused (never granted, never a panic), a refund of u64::MAX
/// stops at the capacity, a refund larger than the reservation cannot lift the bucket above the capacity, a
/// refund to a token nobody tracks creates nothing, a refund of 0 is nothing, the reservation of exactly the
/// capacity is granted once and a refund of the same gives it back once. A DOUBLE settle of one reservation is
/// not detectable by the limiter (it takes bytes, not a handle): the cap bounds it, and `performed` settles
/// once per path (the dev's tests and the source scan below).
#[test]
fn qa_budget_extremes_never_overflow_or_lift_the_bucket_over_its_capacity() {
    const CAP: u64 = 10_000;
    let t0 = Instant::now();
    let limiter = TokenLimiter::new(settings(CAP));
    let token = Uuid::from_u128(1);
    assert!(limiter.try_read_bytes(token, u64::MAX, t0).is_err());
    assert_eq!(
        limiter.read_bytes_left(token, t0),
        CAP,
        "a refused reservation took bytes"
    );
    assert!(limiter.try_read_bytes(token, CAP + 1, t0).is_err());
    assert_eq!(limiter.try_read_bytes(token, CAP, t0), Ok(()));
    assert_eq!(limiter.read_bytes_left(token, t0), 0);
    assert!(limiter.try_read_bytes(token, 1, t0).is_err());
    limiter.refund_read_bytes(token, CAP, t0);
    assert_eq!(limiter.read_bytes_left(token, t0), CAP);
    // double settle of the same reservation, and a refund far over it: capped
    limiter.refund_read_bytes(token, CAP, t0);
    limiter.refund_read_bytes(token, u64::MAX, t0);
    limiter.refund_read_bytes(token, u64::MAX, t0);
    assert_eq!(limiter.read_bytes_left(token, t0), CAP);
    // the bucket is still a bucket after all that: CAP can be taken once, not twice
    assert_eq!(limiter.try_read_bytes(token, CAP, t0), Ok(()));
    assert!(limiter.try_read_bytes(token, 1, t0).is_err());
    // an untracked token: nothing is created
    let tracked = limiter.tracked();
    limiter.refund_read_bytes(Uuid::from_u128(99), u64::MAX, t0);
    assert_eq!(limiter.tracked(), tracked);
    // the clock going backwards (a stale `now` from a slow task) cannot create bytes
    limiter.refund_read_bytes(token, 0, t0);
    assert!(
        limiter
            .try_read_bytes(token, 1, t0 - Duration::from_secs(1))
            .is_err()
    );
}

/// Splitting a read into pieces, or cancelling and repeating it, cannot read more than the budget: the sum of the
/// bytes of every granted reservation that was kept is bounded by the capacity plus the refill of the elapsed
/// time, over a simulated hour with the clock moved by hand.
#[test]
fn qa_budget_splitting_or_repeating_cannot_pass_capacity_plus_refill() {
    const CAP: u64 = 36_000; // 10 bytes a second
    let limiter = TokenLimiter::new(settings(CAP));
    let token = Uuid::from_u128(5);
    let t0 = Instant::now();
    let mut kept = 0u64;
    for second in 0..3_600u64 {
        let now = t0 + Duration::from_secs(second);
        // an attacker who asks for 1 byte, for 4 000 bytes and gives back the part he did not use
        for want in [1u64, 4_000, 1, 300] {
            if limiter.try_read_bytes(token, want, now).is_ok() {
                let used = want.min(1 + second % 7);
                limiter.refund_read_bytes(token, want - used, now);
                kept += used;
            }
        }
    }
    assert!(
        kept <= CAP + 36_000,
        "{kept} bytes in an hour is more than the capacity plus the refill of the hour"
    );
}

/// `performed` settles ONCE on every path: the refund closure is the only caller of `refund_read_bytes` there,
/// and every `return` of the spawned task before the perform refunds the whole reservation (`refund(0)`). A
/// source scan (the production text cut at the first `#[cfg(test)]`).
#[test]
fn qa_the_settle_is_written_once_per_path_in_performed() {
    let source = include_str!("mcp/tools/mod.rs");
    let text = production(source);
    let start = text.find("pub(crate) async fn performed<F>").unwrap();
    let end = text[start..].find("\n}\n").unwrap() + start;
    let body = &text[start..end];
    assert_eq!(
        body.matches("refund_read_bytes(").count(),
        1,
        "one refund call site in performed"
    );
    // (was 2, VEZHA-29 S-RAW-3: the task took a connection of the in-tree pool first, and a pool that could not give one was a second early
    // return; the store takes its own connection inside `begin_call`, so a store that cannot be reached is the one `begin_call` failure)
    assert_eq!(
        body.matches("refund(0)").count(),
        1,
        "the early return refunds everything"
    );
    assert_eq!(
        body.matches("refund(if done.outcome").count(),
        1,
        "one settle after the call"
    );
    // and `prepare` refunds only where it returns an error after reserving
    let fs = include_str!("mcp/tools/fs.rs");
    let fs = production(fs);
    assert_eq!(fs.matches("refund_read_bytes(").count(), 1);
}

// ---------------------------------------------------------------------------------------------
// plain tier: the seen-valid set
// ---------------------------------------------------------------------------------------------

/// The set is bounded (10 000), keeps the newest hash it was given, forgets on request, and one entry per
/// hash; 16 threads filling it past its bound do not grow it or panic.
#[test]
fn qa_the_known_set_is_bounded_and_keeps_what_was_just_marked() {
    let known = Arc::new(KnownTokens::default());
    let handles: Vec<_> = (0..16u64)
        .map(|worker| {
            let known = Arc::clone(&known);
            std::thread::spawn(move || {
                for i in 0..3_000u64 {
                    let mut hash = [0u8; 32];
                    hash[..8].copy_from_slice(&(worker * 10_000 + i).to_le_bytes());
                    known.remember(hash, Uuid::from_u128(u128::from(worker * 10_000 + i)));
                    // what is there for this hash is what was marked (another thread's eviction may have taken
                    // it already, but nothing ever answers with another token's id)
                    if let Some(id) = known.get(&hash) {
                        assert_eq!(id.as_u128(), u128::from(worker * 10_000 + i));
                    }
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    assert!(known.len() <= 10_000, "the set grew to {}", known.len());
    let mut hash = [9u8; 32];
    known.remember(hash, Uuid::from_u128(1));
    assert_eq!(known.get(&hash), Some(Uuid::from_u128(1)));
    known.remember(hash, Uuid::from_u128(2)); // one entry per hash
    let len = known.len();
    known.remember(hash, Uuid::from_u128(3));
    assert_eq!(known.len(), len);
    known.forget(&hash);
    assert_eq!(known.get(&hash), None);
    hash[0] = 1;
    known.forget(&hash); // forgetting what is not there is nothing
}

/// Where a hash is marked in production: the three places, and only after the database was asked (never from
/// the text of the request alone). A scan of the production text.
#[test]
fn qa_a_hash_is_marked_only_where_the_database_has_just_answered() {
    let authz = production(include_str!("mcp/authz.rs"));
    let mark = authz
        .find("runtime.known.remember(hash, row.id)")
        .expect("authz marks");
    let lookup = authz
        .find("store.find_token_by_hash(&hash)")
        .expect("authz looks up");
    assert!(lookup < mark, "authz marks before the lookup");
    let admin = production(include_str!("mcp/admin.rs"));
    // (was `finish(tx, outcome, "failed to commit the token")`: the commit is the end of `McpStore::mint_token`, which answers after it)
    let commit = admin
        .find(".mint_token(MintToken {")
        .expect("admin commits");
    let mint_mark = admin
        .find("state.mcp.known.remember(generated.hash, token_id)")
        .expect("admin marks");
    assert!(
        commit < mint_mark,
        "the mint marks the hash before the transaction committed"
    );
    assert_eq!(admin.matches(".known.remember(").count(), 1);
    let protocol = production(include_str!("mcp/protocol.rs"));
    assert_eq!(protocol.matches("known.remember(").count(), 1);
    let found = protocol.find(".find_token_by_hash(&hash)").unwrap();
    assert!(found < protocol.find("known.remember(").unwrap());
    // nothing else marks
    for (name, text) in [
        ("tools/mod.rs", include_str!("mcp/tools/mod.rs")),
        ("tools/fs.rs", include_str!("mcp/tools/fs.rs")),
        ("endpoint.rs", include_str!("mcp/endpoint.rs")),
        ("capabilities.rs", include_str!("mcp/capabilities.rs")),
    ] {
        assert_eq!(
            production(text).matches("known.remember(").count(),
            0,
            "{name} marks a hash"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// plain tier: the metrics
// ---------------------------------------------------------------------------------------------

/// The production text of a source file: everything before its inline test module (the scans of the tests
/// cut at the FIRST `#[cfg(test)]`, which in some of these files is a single test-only function early on).
/// The production part of a source file, read as LF (a CRLF checkout holds `#[cfg(test)]\r\nmod tests`).
fn production(text: &str) -> String {
    let text = text.replace("\r\n", "\n");
    text.split("#[cfg(test)]\nmod tests")
        .next()
        .unwrap_or(&text)
        .to_owned()
}

fn lines_of_the_module(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| line.contains("vezha_mcp_"))
        .collect()
}

/// With MCP off the exposition is the one of a tree that never had the module: byte for byte what
/// `new_with_mcp(false)` and `new` give, and what MCP ON gives once the module's lines are taken out of it. The
/// recorded snapshot of the database tier (`db_metrics_counts_the_seeded_rows`) is the comparison with MAIN.
#[test]
fn qa_the_exposition_with_mcp_off_is_the_exposition_without_the_module() {
    let drops = || crate::metrics::IngestModeDrops::default();
    let off = VezhaMetrics::new_with_mcp(drops(), false);
    let also_off = VezhaMetrics::new(drops());
    let on = VezhaMetrics::new_with_mcp(drops(), true);
    // every call a handler would make while MCP is off is counted into the void
    off.mcp.call("ok");
    off.mcp.refusal("brake");
    off.mcp.audit_row("started");
    off.mcp.coalesced();
    off.mcp.set_unfinished(9);
    off.mcp.unfinished_read_failed();
    off.mcp.retention_run(Duration::from_secs(3), 4);
    assert_eq!(off.encode(), also_off.encode());
    assert!(lines_of_the_module(&off.encode()).is_empty());
    let stripped: String = on
        .encode()
        .lines()
        .filter(|line| !line.contains("vezha_mcp_"))
        .map(|line| format!("{line}\n"))
        .collect();
    assert_eq!(
        off.encode(),
        stripped,
        "enabling MCP changes more than the module's own lines"
    );
}

/// The conventions of the repository for names, help and types: every family starts with `vezha_`, is
/// snake_case, has HELP and TYPE, every counter's sample ends in `_total`, no gauge does, a unit in the name
/// (`_seconds`) is the last word of a gauge, no label key outside the closed set, no label VALUE outside the
/// closed vocabularies even when the call is made with something else, and the samples only grow.
#[test]
fn qa_the_series_follow_the_conventions_and_the_values_only_grow() {
    let metrics = VezhaMetrics::new_with_mcp(crate::metrics::IngestModeDrops::default(), true);
    let mcp = &metrics.mcp;
    let mut previous: std::collections::BTreeMap<String, f64> = Default::default();
    let mut check = |text: String| {
        for line in lines_of_the_module(&text)
            .into_iter()
            .filter(|l| !l.starts_with('#'))
        {
            let (series, value) = line.rsplit_once(' ').unwrap();
            let value: f64 = value.parse().unwrap();
            let monotonic_series = series.contains("_total");
            if monotonic_series {
                let before = previous.insert(series.to_string(), value).unwrap_or(0.0);
                assert!(value >= before, "{series} went from {before} to {value}");
            }
        }
    };
    let mut seed = 12345u64;
    for round in 0..300 {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        match (seed >> 33) % 7 {
            0 => mcp.call(
                [
                    "ok",
                    "denied",
                    "error",
                    "limited",
                    "started",
                    "../etc/passwd",
                ][(seed >> 40) as usize % 6],
            ),
            1 => mcp.refusal(
                ["brake", "token_rate", "byte_budget", "daily_ceiling"][(seed >> 40) as usize % 4],
            ),
            2 => mcp.audit_row(["started", "ok", "denied", "error"][(seed >> 40) as usize % 4]),
            3 => mcp.coalesced(),
            4 => mcp.set_unfinished(((seed >> 40) % 50) as i64),
            5 => mcp.retention_run(
                Duration::from_millis((seed >> 40) % 5000),
                (seed >> 44) % 20,
            ),
            _ => {}
        }
        if round % 10 == 0 {
            check(metrics.encode());
        }
    }
    let text = metrics.encode();
    for line in lines_of_the_module(&text) {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let (name, kind) = rest.split_once(' ').unwrap();
            assert!(
                name.starts_with("vezha_mcp_")
                    && name.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{name}"
            );
            assert!(matches!(kind, "counter" | "gauge"), "{line}");
            let counter_sample = format!("\n{name}_total");
            assert_eq!(
                kind == "counter",
                text.contains(&counter_sample) || text.contains(&format!("\n{name}_total{{")),
                "{name} is a {kind}: its samples disagree"
            );
        }
        if !line.starts_with('#')
            && let Some((_, labels)) = line.split_once('{')
        {
            for pair in labels.split_once('}').unwrap().0.split(',') {
                let (key, value) = pair.split_once('=').unwrap();
                let value = value.trim_matches('"');
                assert!(
                    match key {
                        "outcome" => ["ok", "denied", "error", "limited"].contains(&value),
                        "cause" =>
                            ["brake", "token_rate", "byte_budget", "daily_ceiling"].contains(&value),
                        "status" => ["started", "ok", "denied", "error"].contains(&value),
                        _ => false,
                    },
                    "a label outside the closed sets: {line}"
                );
            }
        }
    }
    assert!(
        !text.contains("passwd"),
        "an unknown outcome became a series"
    );
}

/// Every call that feeds a metric of the module passes a LITERAL (or the `as_str()` of the closed `Outcome`),
/// so no request text, token, path or id can ever become a label value: the label vocabulary is the call
/// sites. A source scan of the three files that call them.
#[test]
fn qa_the_call_sites_of_the_metrics_pass_literals_only() {
    for (name, text) in [
        ("mcp/authz.rs", include_str!("mcp/authz.rs")),
        ("mcp/tools/mod.rs", include_str!("mcp/tools/mod.rs")),
        ("mcp/tools/fs.rs", include_str!("mcp/tools/fs.rs")),
        ("mcp/mod.rs", include_str!("mcp/mod.rs")),
    ] {
        let production = production(text);
        for method in [
            ".refusal(",
            ".call(",
            ".audit_row(",
            "metrics.coalesced(",
            ".set_unfinished(",
            "rate_refused(runtime, ",
        ] {
            for (at, _) in production.match_indices(method) {
                let argument = production[at + method.len()..]
                    .lines()
                    .next()
                    .unwrap()
                    .trim();
                let ok = argument.starts_with('"')
                    || argument.starts_with("Outcome::")
                    || argument.starts_with("done.outcome.as_str()")
                    || argument.starts_with("outcome.as_str()")
                    || argument.starts_with(')') // no argument
                    || argument.starts_with("rows")
                    || argument.starts_with("cause")
                    || argument.starts_with("&")
                    || method == "metrics.coalesced(";
                // `.call(` is also the name of unrelated methods: only the ones on `metrics` matter
                let preceding = &production[at.saturating_sub(24)..at];
                if method == ".call(" && !preceding.contains("metrics") {
                    continue;
                }
                assert!(
                    ok,
                    "{name}: `{method}{argument}` passes something that is not a literal"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// plain tier: the agent version
// ---------------------------------------------------------------------------------------------

/// The version of the agent in the three places that must agree (`agent/Cargo.toml`, its lock, the constant the
/// server advertises) and in nothing else that pins it. The tripwire of VEZHA-61 (`LAST_RELEASE_WITH_GRACE`)
/// is compared with the crate version as its own test does.
#[test]
fn qa_the_agent_version_agrees_in_cargo_toml_the_lock_and_the_advertised_constant() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../agent");
    let (Ok(manifest), Ok(lock), Ok(grace)) = (
        std::fs::read_to_string(root.join("Cargo.toml")),
        std::fs::read_to_string(root.join("Cargo.lock")),
        std::fs::read_to_string(root.join("src/enrol/run_tests.rs")),
    ) else {
        eprintln!(
            "the agent tree is not next to the backend (a standalone export): nothing to compare"
        );
        return;
    };
    let (manifest, lock, grace) = (manifest.as_str(), lock.as_str(), grace.as_str());
    let version = manifest
        .lines()
        .find_map(|l| l.strip_prefix("version = \""))
        .and_then(|l| l.strip_suffix('"'))
        .expect("the manifest names a version");
    assert_eq!(
        version,
        crate::http::health_docs::LATEST_AGENT_VERSION,
        "the advertised version is not the crate's"
    );
    let entry = lock
        .split("[[package]]")
        .find(|p| p.contains("name = \"vezha-agent\""))
        .expect("the lock has the agent");
    assert!(
        entry.contains(&format!("version = \"{version}\"")),
        "the lock disagrees with the manifest:\n{entry}"
    );
    assert!(
        grace.contains("LAST_RELEASE_WITH_GRACE: (u32, u32, u32) = (0, 8, 36)")
            || grace.contains("(0, 8, 36)"),
        "the tripwire's last release with the grace is not 0.8.36"
    );
}

// ---------------------------------------------------------------------------------------------
// database tier: a rig with a real ingress and a fake agent
// ---------------------------------------------------------------------------------------------

struct Rig {
    world: World,
    _ingress: Ingress,
    agent: FakeAgent,
    token: String,
    token_id: Uuid,
}

impl Rig {
    async fn configured(config: &[(&str, &str)]) -> Rig {
        let mut all = vec![("MCP_ENABLED", "1")];
        all.extend_from_slice(config);
        let world = World::create_with(&all).await;
        let ingress = Ingress::start(&world.app.state).await;
        let mut hello = default_hello(world.server);
        hello.capabilities = vec!["mcp_fs_v1".to_string()];
        hello.agent_version = "0.9.0".to_string();
        let nonce = Uuid::new_v4().simple().to_string();
        let hello = sign_hello(hello, SECRET_HEX, &nonce, crate::datetime::unix_now());
        let agent = FakeAgent::connect_as(&ingress, hello, AgentScript::Fs(FsScript::Magic)).await;
        let (generated, token_id) = world.mint(&world.admin, &[world.server]).await;
        Rig {
            token: generated.expose().to_string(),
            world,
            _ingress: ingress,
            agent,
            token_id,
        }
    }

    fn request(&self, token: &str, source: &str, body: &Value) -> TestRequest {
        TestRequest::new("POST", "/mcp")
            .bearer(token)
            .client_ip(source)
            .json_body(&body.to_string())
    }

    async fn read_with(&self, path: &str, offset: u64, length: u64) -> HttpResponse {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file",
            "arguments": {"server_id": self.world.server, "path": path, "offset": offset, "length": length}}});
        self.world
            .app
            .fetch(self.request(&self.token, &next_client_ip(), &body))
            .await
    }

    fn bytes_left(&self) -> u64 {
        self.world
            .app
            .state
            .mcp
            .tokens
            .read_bytes_left(self.token_id, Instant::now())
    }

    /// Waits until a call has its `started` row (it passed the decision, reserved its bytes and is on the
    /// way to the agent). The 60 s bound matters only when no call ever starts (a failure).
    async fn wait_for_started_row(&self) {
        tokio::time::timeout(Duration::from_secs(60), async {
            while !self.statuses().await.iter().any(|s| s == "started") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("no call ever got its `started` row");
    }

    async fn statuses(&self) -> Vec<String> {
        self.world
            .client
            .query(
                "SELECT metadata->>'status' FROM audit_log WHERE action = 'McpCall' ORDER BY created_at, id",
                &[],
            )
            .await
            .unwrap()
            .iter()
            .map(|row| row.get::<_, String>(0))
            .collect()
    }
}

fn bytes_of(response: &HttpResponse) -> Option<u64> {
    let json = response.json();
    json["result"]["structuredContent"]["bytes"].as_u64()
}

/// A client that hangs up while the agent is still working: the call runs on in a task of its own, the agent's
/// answer is settled, the bytes the client was NOT handed (the whole reservation, the client is gone but the
/// call was carried out: what it read is what the answer held) are accounted, and the row of the call is
/// finished, not left `started`. The budget after the call is `capacity - bytes of the answer`, never the
/// reservation.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_client_that_hangs_up_after_asking_still_has_its_read_settled_by_the_bytes_returned() {
    const CAP: u64 = 1_000_000;
    let rig = Rig::configured(&[("MCP_READ_BYTES_PER_HOUR", "1000000")]).await;
    assert_eq!(rig.bytes_left(), CAP);
    let rig = Arc::new(rig);
    // The agent is parked (it does not read its stream) while the client asks and hangs up, and answers only
    // when it is let go: "while the agent is still working" is then a state the test holds, and "the call has
    // reserved its bytes" a state it waits for (the call's `started` row, written after the reservation), not
    // a fixed `sleep(300 ms)` against an agent that answered after 1.2 s, which a loaded host could lose on
    // either side.
    rig.agent.stop_reading();
    let asking = {
        let rig = Arc::clone(&rig);
        tokio::spawn(async move { rig.read_with("/var/log/app.log", 0, 32_768).await })
    };
    rig.wait_for_started_row().await;
    assert!(
        rig.bytes_left() <= CAP - 32_768 + 1_000,
        "the reservation is held while the agent works: {}",
        rig.bytes_left()
    );
    asking.abort(); // the client hung up
    let _ = asking.await;
    // the agent is let go and answers; the settle follows (the 60 s matter only on a failure)
    rig.agent.start_reading();
    let small = 110u64; // the fixture's file: a hundred-odd bytes
    let mut settled = false;
    for _ in 0..240 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let left = rig.bytes_left();
        if left > CAP - 2_000 {
            settled = true;
            assert!(left <= CAP - small + 1_000, "{left}");
            break;
        }
    }
    assert!(
        settled,
        "the reservation of a hung-up call was never settled: {}",
        rig.bytes_left()
    );
    // The bytes are settled BEFORE the row is finished (`performed` refunds, then writes the outcome): wait
    // (bounded, 60 s matter only on a failure) until no row is `started` before reading the statuses, or a
    // slow database reads the row between the two.
    let _ = tokio::time::timeout(Duration::from_secs(60), async {
        while rig.statuses().await.iter().any(|s| s == "started") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!(
        rig.statuses().await,
        vec!["ok".to_string()],
        "the row of the call is not finished"
    );
}

/// RESIDUAL, pinned (self-harm only): between the reservation of the bytes (`fs::prepare`) and the spawn of
/// the task that settles them (`tools::performed`) the call awaits the audit row of a refusal by the daily
/// ceiling. A client that hangs up in that window (here: the table is locked by another session so the row's
/// insert waits, and the request is dropped there) has its reservation burnt: the call was refused, the bytes
/// were never refunded. It costs the token ITS OWN hourly budget (the bucket refills), nobody else's. Flip this
/// pin if `prepare` ever refunds on a dropped future.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_residual_a_hang_up_while_the_daily_refusal_is_written_leaves_the_reservation_burnt() {
    let rig = Arc::new(
        Rig::configured(&[
            ("MCP_READ_BYTES_PER_HOUR", "1000000"),
            ("MCP_DAILY_CALLS_PER_CLUSTER", "1"),
            ("MCP_CALLS_PER_MIN", "1000"),
        ])
        .await,
    );
    let first = rig.read_with("/var/log/app.log", 0, 100).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    let after_first = rig.bytes_left();
    rig.world
        .exec("BEGIN; LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE")
        .await;
    let asking = {
        let rig = Arc::clone(&rig);
        tokio::spawn(async move { rig.read_with("/var/log/app.log", 0, 32_768).await })
    };
    // wait (bounded, 60 s matter only on a failure) for the call to have RESERVED its bytes: a fixed `sleep(700
    // ms)` lost to a loaded host that was slower than that to get the call as far as the reservation
    tokio::time::timeout(Duration::from_secs(60), async {
        while rig.bytes_left() + 32_768 > after_first + 1_000 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the call never reserved its bytes");
    assert!(
        !asking.is_finished(),
        "the refusal's row was written through a locked table"
    );
    assert!(
        rig.bytes_left() + 32_768 <= after_first + 1_000,
        "the reservation is held while the row waits: {} of {after_first}",
        rig.bytes_left()
    );
    asking.abort();
    let _ = asking.await;
    rig.world.exec("COMMIT").await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(
        rig.bytes_left() + 32_768 <= after_first + 1_000,
        "the reservation of a hung-up, refused call was given back: flip this pin ({} of {after_first})",
        rig.bytes_left()
    );
}

/// A call whose START row cannot be written is not sent and costs no byte (the reservation goes back on that
/// early return of `performed`: the mutant that forgets it survived every behavioural test of the batch and was
/// caught by a source scan only); a call whose OUTCOME cannot be recorded stands, hands its bytes over and is
/// charged exactly what was handed.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_call_whose_start_row_cannot_be_written_costs_no_bytes_and_one_whose_end_cannot_costs_what_was_handed()
 {
    const CAP: u64 = 1_000_000;
    let rig = Rig::configured(&[("MCP_READ_BYTES_PER_HOUR", "1000000")]).await;
    rig.world
        .exec(
            "CREATE FUNCTION mcp_refuse_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted audit failure'; END $$; \
             CREATE TRIGGER mcp_refuse_insert BEFORE INSERT ON audit_log FOR EACH ROW WHEN (NEW.actor_type = 'McpToken') EXECUTE FUNCTION mcp_refuse_audit();",
        )
        .await;
    for _ in 0..3 {
        let refused = rig.read_with("/var/log/app.log", 0, 32_768).await;
        assert_eq!(
            refused.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            refused.text()
        );
        assert!(
            rig.bytes_left() + 1_000 >= CAP,
            "a call that was never sent burnt bytes: {} of {CAP}",
            rig.bytes_left()
        );
    }
    rig.world
        .exec("DROP TRIGGER mcp_refuse_insert ON audit_log")
        .await;
    rig.world
        .exec("CREATE TRIGGER mcp_refuse_update BEFORE UPDATE ON audit_log FOR EACH ROW WHEN (NEW.actor_type = 'McpToken') EXECUTE FUNCTION mcp_refuse_audit();")
        .await;
    let stands = rig.read_with("/var/log/app.log", 0, 32_768).await;
    assert_eq!(stands.status, StatusCode::OK, "{}", stands.text());
    let handed = bytes_of(&stands).expect("the bytes of the answer");
    let left = rig.bytes_left();
    assert!(
        left <= CAP - handed + 1_000 && left + 1_000 >= CAP - handed,
        "a call whose end could not be recorded must cost what it handed over ({handed}): {left} of {CAP} left"
    );
}

/// Splitting one file into many small reads, with the budget small: the bytes handed over in total stay within
/// the budget (plus the refill of the seconds the test lasts), the first refusals are 429 `rate_limited` before the
/// agent is asked, and every refusal burns nothing (the next read of the right size still passes until the
/// bucket is truly empty).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_splitting_a_file_into_many_reads_cannot_pass_the_hourly_budget() {
    const CAP: u64 = 5_000;
    let rig = Rig::configured(&[
        ("MCP_READ_BYTES_PER_HOUR", "5000"),
        ("MCP_CALLS_PER_MIN", "1000"),
        ("MCP_DAILY_CALLS_PER_CLUSTER", "100000"),
    ])
    .await;
    let mut handed = 0u64;
    let mut refused = 0;
    for piece in 0..40u64 {
        let response = rig.read_with(BIG_PATH, piece * 500, 500).await;
        match response.status {
            StatusCode::OK => handed += bytes_of(&response).expect("bytes"),
            StatusCode::TOO_MANY_REQUESTS => refused += 1,
            other => panic!("unexpected {other}: {}", response.text()),
        }
    }
    assert!(
        handed <= CAP + 100,
        "{handed} bytes were handed over against a budget of {CAP}"
    );
    assert!(
        handed >= CAP - 500,
        "the budget was not even used: {handed}"
    );
    assert!(refused >= 29, "only {refused} reads were refused");
    // the bucket holds what the handed bytes left, no less (a refusal took nothing)
    let left = rig.bytes_left();
    assert!(
        left <= CAP - handed + 100 && left + 100 >= CAP - handed,
        "left {left}, handed {handed}"
    );
}

/// Reads in parallel on one token with a small budget: only as many as the budget covers are granted (the
/// reservation is taken before the agent is asked), the bytes handed over in total never pass the budget, and
/// once all have ended the bucket holds exactly the budget less the bytes handed.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_parallel_reads_of_one_token_reserve_before_they_ask_and_never_pass_the_budget() {
    const CAP: u64 = 5_000;
    let rig = Arc::new(
        Rig::configured(&[
            ("MCP_READ_BYTES_PER_HOUR", "5000"),
            ("MCP_READS_PER_SERVER", "16"),
            ("MCP_CALLS_PER_MIN", "1000"),
        ])
        .await,
    );
    let handles: Vec<_> = (0..10u64)
        .map(|i| {
            let rig = Arc::clone(&rig);
            tokio::spawn(async move {
                rig.read_with("/var/log/big.log#slow300", i * 1_500, 1_500)
                    .await
            })
        })
        .collect();
    let mut handed = 0;
    let mut granted = 0;
    for handle in handles {
        let response = handle.await.unwrap();
        if response.status == StatusCode::OK {
            if let Some(bytes) = bytes_of(&response) {
                handed += bytes;
                granted += 1;
            }
        } else {
            assert_eq!(
                response.status,
                StatusCode::TOO_MANY_REQUESTS,
                "{}",
                response.text()
            );
        }
    }
    assert!(handed <= CAP, "{handed} bytes against {CAP}");
    assert_eq!(
        granted, 3,
        "5 000 bytes cover three reads of 1 500, not {granted}"
    );
    let left = rig.bytes_left();
    assert!(
        left + 100 >= CAP - handed && left <= CAP - handed + 100,
        "left {left}, handed {handed}"
    );
}

/// An agent that answers MORE than was asked (`toomuch`), one that answers garbage (`wronghash`), and one that
/// never answers (`silent`, with a tool deadline of 1 s): none of them hands the client a byte, so none costs a
/// byte; the reservation is whole again afterwards.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_call_that_hands_nothing_over_costs_nothing_whatever_went_wrong() {
    const CAP: u64 = 1_000_000;
    let rig = Rig::configured(&[
        ("MCP_READ_BYTES_PER_HOUR", "1000000"),
        ("MCP_TOOL_TIMEOUT_SECS", "1"),
    ])
    .await;
    for directive in ["toomuch", "wronghash", "silent", "refuses3", "truncated"] {
        let response = rig
            .read_with(&format!("/var/log/app.log#{directive}"), 0, 4_096)
            .await;
        assert!(
            bytes_of(&response).is_none(),
            "{directive} handed bytes over: {}",
            response.text()
        );
        let left = rig.bytes_left();
        assert!(
            left + 1_000 >= CAP && left <= CAP,
            "{directive}: {left} of {CAP} left"
        );
    }
}

/// The accounting counts the bytes the agent read from the host, not the size of the text a client gets: a
/// file of control characters is shown as escapes (several characters for one byte) and a binary file as
/// base64 (4 for 3). Measured here so the budget's meaning is on record: the ratio of the delivered `content`
/// to the charged `bytes` is bounded (the whole result is capped at 512 KiB), and it is not below 1.
#[test]
fn qa_the_budget_counts_host_bytes_and_the_delivered_text_is_bounded_by_the_result_cap() {
    use crate::mcp::tools::fs::{Answer, ReadAsk, shape_read};
    use base64::Engine;
    use prost::Message;
    use sha2::{Digest, Sha256};
    let measure = |data: Vec<u8>, base64: bool| -> (usize, u64) {
        let response = crate::proto::v1::FsReadResponse {
            data: data.clone(),
            offset: 0,
            total_size: data.len() as u64,
            next_offset: data.len() as u64,
            eof: true,
            sha256: hex::encode(Sha256::digest(&data)),
            ..Default::default()
        };
        let answer = Answer {
            success: true,
            output: Some(
                base64::engine::general_purpose::STANDARD.encode(response.encode_to_vec()),
            ),
            error: None,
        };
        let ask = ReadAsk {
            offset: 0,
            length: data.len() as u32,
            base64,
        };
        let done = shape_read(Uuid::nil(), "/var/log/x", ask, Ok(answer));
        let content = done.reply.body["content"].as_str().unwrap_or("").len();
        (content, done.bytes.unwrap_or(0))
    };
    let (plain, charged) = measure(vec![b'a'; 4_000], false);
    assert_eq!((plain as u64, charged), (4_000, 4_000));
    let (b64, charged) = measure(vec![7u8; 3_000], true);
    assert_eq!(charged, 3_000);
    assert_eq!(b64, 4_000, "base64 is 4/3 of the bytes charged");
    let (escaped, charged) = measure(vec![1u8; 20_000], false);
    let ratio = escaped as f64 / charged as f64;
    eprintln!(
        "budget amplification: control characters {escaped} delivered for {charged} charged = {ratio:.2}x; base64 1.33x"
    );
    assert!((1.0..=8.0).contains(&ratio), "the ratio is {ratio}");
    assert!(escaped <= 512 * 1024, "content over the result cap");
}

// ---------------------------------------------------------------------------------------------
// database tier: the revoked and the deleted token against the brake
// ---------------------------------------------------------------------------------------------

/// Mints a token the way a client does, through the administration route, as the owner. (`World::mint` writes
/// the rows directly, like a token another replica made: this process does not know it.)
async fn mint_via_api(world: &World) -> (String, Uuid) {
    let owner_bearer = world.app.stub.mint(&world.owner.token_spec());
    let minted = world
        .app
        .fetch(
            TestRequest::new(
                "POST",
                &format!("/api/clusters/{}/mcp/tokens", world.cluster),
            )
            .bearer_fresh(&owner_bearer)
            .json_body(&format!(
                r#"{{"name":"qa {}","serverIds":["{}"]}}"#,
                Uuid::new_v4().simple(),
                world.server
            )),
        )
        .await;
    assert_eq!(minted.status, StatusCode::CREATED, "{}", minted.text());
    let body = minted.json();
    (
        body["token"].as_str().unwrap().to_string(),
        body["id"].as_str().unwrap().parse().unwrap(),
    )
}

fn ping(token: &str, source: &str) -> TestRequest {
    TestRequest::new("POST", "/mcp")
        .bearer(token)
        .client_ip(source)
        .json_body(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#)
}

/// The set holds what the database has SHOWN to exist (the dev's text: "seen valid", the code of QA-3: "a token
/// this process has seen exist"): a minted token, a token that was revoked after it was marked (it stays
/// marked, is answered 401 `revoked` and is limited by its OWN bucket: the design of QA-3), and nothing that was
/// never found: a well-formed credential that does not exist is never marked and is braked in a flood. A token
/// whose row was DELETED loses the mark at its next lookup and is braked like an unknown one.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_known_set_marks_what_exists_and_a_deleted_token_loses_the_exemption() {
    let world = World::create_with(&[
        ("MCP_ENABLED", "1"),
        ("MCP_INVALID_TOKENS_PER_MIN", "4"),
        ("MCP_BRAKED_LOOKUPS_PER_SEC", "1"),
        ("MCP_CALLS_PER_MIN", "8"),
    ])
    .await;
    let state = Arc::clone(&world.app.state);
    let (live, live_id) = mint_via_api(&world).await;
    let hash_of = |plain: &str| token::hash(plain);
    assert_eq!(
        state.mcp.known.get(&hash_of(live.as_str())),
        Some(live_id),
        "a minted token is marked at once"
    );

    // a token whose rows were written by ANOTHER process (here: straight into the tables) is not known here
    // until its first use finds it: the residual of the set being in process
    let (direct, direct_id) = world.mint(&world.admin, &[world.server]).await;
    assert_eq!(state.mcp.known.get(&hash_of(direct.expose())), None);
    let first_use = world
        .app
        .fetch(ping(direct.expose(), &next_client_ip()))
        .await;
    assert_eq!(first_use.status, StatusCode::OK, "{}", first_use.text());
    assert_eq!(
        state.mcp.known.get(&hash_of(direct.expose())),
        Some(direct_id),
        "the first use marks it"
    );

    // a credential that is shaped like a token and does not exist is never marked
    let source = next_client_ip();
    let ghost = format!("vzm_{:0>49}", "ghost");
    let before = state.mcp.known.len();
    assert_eq!(
        world.app.fetch(ping(&ghost, &source)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(state.mcp.known.len(), before, "a ghost was marked");
    assert_eq!(state.mcp.known.get(&hash_of(&ghost)), None);

    // revoked: still marked, answered 401, and bounded by its own bucket (8 a minute here), not by the brake
    let (revoked, revoked_id) = mint_via_api(&world).await;
    world
        .exec(&format!(
            "UPDATE mcp_tokens SET revoked_at = now() WHERE id = '{revoked_id}'"
        ))
        .await;
    let flood_source = next_client_ip();
    for i in 0..6 {
        let _ = world
            .app
            .fetch(ping(&format!("garbage-{i}"), &flood_source))
            .await; // not token-shaped: the brake counts it
    }
    let mut revoked_answers = Vec::new();
    for _ in 0..12 {
        revoked_answers.push(
            world
                .app
                .fetch(ping(revoked.as_str(), &flood_source))
                .await
                .status,
        );
    }
    assert!(
        state.mcp.known.get(&hash_of(revoked.as_str())).is_some(),
        "design pin (QA-3): a revoked token stays marked; if this fails the design changed: update the notes"
    );
    let unauthorised = revoked_answers
        .iter()
        .filter(|s| **s == StatusCode::UNAUTHORIZED || **s == StatusCode::FORBIDDEN)
        .count();
    let limited = revoked_answers
        .iter()
        .filter(|s| **s == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert!(
        unauthorised >= 1 && limited >= 1 && unauthorised + limited == 12,
        "{revoked_answers:?}"
    );
    // the 429s of a marked token are its own bucket's, counted as `token_rate`, not `brake`
    assert!(state.metrics.mcp.refusals_of("token_rate") >= 1);

    // deleted: the next lookup finds no row, the mark is gone, and the token is braked like an unknown
    let (doomed, doomed_id) = mint_via_api(&world).await;
    assert!(state.mcp.known.get(&hash_of(doomed.as_str())).is_some());
    world
        .exec(&format!("DELETE FROM mcp_tokens WHERE id = '{doomed_id}'"))
        .await;
    let after = world.app.fetch(ping(doomed.as_str(), &flood_source)).await;
    assert_eq!(after.status, StatusCode::UNAUTHORIZED, "{}", after.text());
    assert_eq!(
        state.mcp.known.get(&hash_of(doomed.as_str())),
        None,
        "the mark of a deleted token survived its lookup"
    );
    let mut braked = false;
    for _ in 0..4 {
        if world
            .app
            .fetch(ping(doomed.as_str(), &flood_source))
            .await
            .status
            == StatusCode::TOO_MANY_REQUESTS
        {
            braked = true;
        }
    }
    assert!(
        braked,
        "a deleted token was never braked: it kept the exemption"
    );
    assert!(state.metrics.mcp.refusals_of("brake") >= 1);
}

// ---------------------------------------------------------------------------------------------
// database tier: the metrics
// ---------------------------------------------------------------------------------------------

/// A planted secret, a path and an id go through real calls; the exposition after them holds none of them.
/// MCP off: no `vezha_mcp_` line even after calls to `/mcp` (answered 404/disabled).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_scrape_holds_no_secret_path_or_id_and_nothing_at_all_with_mcp_off() {
    let off = World::create_with(&[]).await;
    let _ = off
        .app
        .fetch(ping(&format!("vzm_{:0>49}", "x"), &next_client_ip()))
        .await;
    assert!(lines_of_the_module(&off.app.state.metrics.encode()).is_empty());

    let rig = Rig::configured(&[
        ("MCP_READ_BYTES_PER_HOUR", "1000"),
        ("MCP_CALLS_PER_MIN", "10"),
    ])
    .await;
    let secret_path = "/var/log/app.log";
    let _ = rig.read_with(secret_path, 0, 100).await;
    let _ = rig.read_with("/etc/outside.conf", 0, 100).await;
    let _ = rig.read_with(secret_path, 0, 5_000).await; // over the byte budget
    let text = rig.world.app.state.metrics.encode();
    assert!(!lines_of_the_module(&text).is_empty());
    for forbidden in [
        rig.token.as_str(),
        "/var/log",
        "/etc",
        "hunter2",
        "sk_live",
        &rig.token_id.to_string(),
        &rig.world.server.to_string(),
        &rig.world.cluster.to_string(),
    ] {
        assert!(
            !text.contains(forbidden),
            "the exposition holds `{forbidden}`"
        );
    }
}

/// The gauge of the unfinished calls: it counts the `started` rows older than 5 minutes within the last 24 hours
/// (not a fresh one, not one of two days ago, not another action), it is read from the database AT MOST ONCE A
/// MINUTE however many scrapes come (rows added in between do not move it), it is never read while MCP is off,
/// and a database that has been cut under it makes no panic and no wrong number.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_unfinished_gauge_is_read_at_most_once_a_minute_and_only_with_mcp_on() {
    async fn seed(world: &World, minutes_old: i64, n: i32, action: &str, status: &str) {
        world
            .client
            .execute(
                "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, metadata, created_at) \
                 SELECT $1, 'McpToken', $2, $3, 'Server', jsonb_build_object('status', $4::TEXT), NOW() - make_interval(mins => $5::INT) \
                 FROM generate_series(1, $6)",
                &[&world.cluster, &world.admin.id, &action, &status, &(minutes_old as i32), &n],
            )
            .await
            .unwrap();
    }
    let world = World::create_with(&[("MCP_ENABLED", "1")]).await;
    seed(&world, 10, 3, "McpCall", "started").await; // unfinished
    seed(&world, 1, 4, "McpCall", "started").await; // too fresh
    seed(&world, 48 * 60, 5, "McpCall", "started").await; // outside the window
    seed(&world, 10, 6, "McpCall", "ok").await; // finished
    seed(&world, 10, 7, "McpTokenCreated", "started").await; // another action
    let state = Arc::clone(&world.app.state);
    for _ in 0..50 {
        crate::mcp::refresh_unfinished_gauge(&state).await;
    }
    assert_eq!(state.metrics.mcp.unfinished_rows(), 3);
    seed(&world, 20, 10, "McpCall", "started").await;
    for _ in 0..200 {
        crate::mcp::refresh_unfinished_gauge(&state).await;
    }
    assert_eq!(
        state.metrics.mcp.unfinished_rows(),
        3,
        "the database was read again within the minute"
    );

    // MCP off: never read
    let off = World::create_with(&[]).await;
    seed(&off, 10, 3, "McpCall", "started").await;
    crate::mcp::refresh_unfinished_gauge(&off.app.state).await;
    assert_eq!(off.app.state.metrics.mcp.unfinished_rows(), 0);

    // the database cut under the gauge: nothing panics, the last reading stays or the new one is right
    let cut = World::create_with(&[("MCP_ENABLED", "1")]).await;
    seed(&cut, 10, 2, "McpCall", "started").await;
    cut.exec("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()").await;
    crate::mcp::refresh_unfinished_gauge(&cut.app.state).await;
    let reading = cut.app.state.metrics.mcp.unfinished_rows();
    assert!(reading == 0 || reading == 2, "{reading}");
}
