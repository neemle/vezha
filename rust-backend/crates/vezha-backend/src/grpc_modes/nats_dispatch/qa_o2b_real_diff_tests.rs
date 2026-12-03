//! VEZHA-36 O2b QA: the differential of the three Redis call sites, against a REAL Redis (`redis:7-alpine`, the image `stack/stack.yml` pins),
//! the twin of `qa_o2b_diff_tests.rs` (which runs a scripted RESP server). Same text on the OLD code (`3665737b`) and on the tip, through
//! `qa_o2b_diff_seam_tests.rs`. `#[ignore]`d, `real_redis` in the name: the Redis runner (`scripts/ci/adapter-redis-tests.sh`) runs it, no tier
//! with a floor does. `VEZHA_TEST_REDIS_URL` names a DISPOSABLE server (every key is under a fresh server id; nothing is flushed).
//!
//! * the plain part (golden `qa_o2b_real_golden.txt`, the transcript of the OLD code): write sizes 0..4 MB read back with a raw client
//!   (`STRLEN`, `TTL`, the bytes), reads (a hit, a miss, an empty value, a wrong type, a value that is not a sample, 16 MB), the live stream
//!   frame, the hello claims (first, replay on another replica, other server, unicode / empty / 65 536-character nonces, the time to live as
//!   the server holds it, a claim after it expired);
//! * the FAULTS (only with `QA_O2B_FAULTS=1`, they change the server's configuration: `maxmemory`, `REPLICAOF`, `requirepass`, `CLIENT PAUSE`,
//!   `DEBUG SLEEP`, `CLIENT KILL`, so run them alone on a server of your own): the real error replies (`-OOM`, `-READONLY`, `-NOAUTH`) and the
//!   stalls, through both versions; the transcript goes to `QA_O2B_OUT.faults`.

use super::qa_o2b_diff_seam_tests as seam;
use super::*;
use crate::nonce_cache::{NonceCache, ReplayGuard};
use sha2::{Digest, Sha256};
use std::time::Duration;

const T0: i64 = 1_800_000_000;

fn url() -> String {
    std::env::var("VEZHA_TEST_REDIS_URL").expect("VEZHA_TEST_REDIS_URL names a disposable Redis")
}

async fn raw() -> redis::aio::ConnectionManager {
    let client = redis::Client::open(url()).unwrap();
    redis::aio::ConnectionManager::new(client).await.unwrap()
}

fn sample(bytes: usize) -> grpc::TelemetrySample {
    if bytes == 0 {
        return grpc::TelemetrySample::default();
    }
    grpc::TelemetrySample {
        server_id: Uuid::nil().to_string(),
        seq: 7,
        metrics: vec![grpc::MetricPoint {
            metric_key: "m".repeat(bytes),
            labels: Default::default(),
            value: 1.5,
        }],
        ..Default::default()
    }
}

fn read_text(got: Option<crate::proto::v1::TelemetrySample>) -> String {
    match got {
        None => "None".to_string(),
        Some(s) => format!(
            "Some(seq={} metrics={} len={})",
            s.seq,
            s.metrics.len(),
            s.metrics.iter().map(|m| m.metric_key.len()).sum::<usize>()
        ),
    }
}

fn guard(cache: seam::Cache) -> ReplayGuard {
    ReplayGuard::with_cache(
        NonceCache::with_clock(10_000, 1_000, std::sync::Arc::new(|| T0)),
        cache,
    )
}

fn v_open(r: Result<(), crate::nonce_cache::Replayed>) -> &'static str {
    if r.is_ok() { "Ok" } else { "Replayed" }
}

fn v_closed(r: Result<(), crate::nonce_cache::Refused>) -> &'static str {
    match r {
        Ok(()) => "Ok",
        Err(crate::nonce_cache::Refused::Replayed) => "Replayed",
        Err(crate::nonce_cache::Refused::SharedLayerUnavailable) => "Unavailable",
    }
}

fn bucket(d: Duration) -> &'static str {
    let ms = d.as_millis();
    if ms < 300 {
        "<300ms"
    } else if ms < 900 {
        "<900ms"
    } else if ms < 2800 {
        "<2.8s"
    } else {
        ">=2.8s"
    }
}

fn sha8(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))[..8].to_string()
}

async fn plain_transcript() -> Vec<String> {
    use prost::Message;
    let mut out = Vec::new();
    let mut r = raw().await;
    let cache = seam::connect(&url()).await;
    let hub = AgentHub::new();
    // ---- the write: sizes, read back with a raw client
    for (name, size) in [
        ("0", 0usize),
        ("1", 1),
        ("1k", 1_024),
        ("64k", 65_536),
        ("1m", 1_048_576),
        ("4m", 4_194_304),
    ] {
        let server = Uuid::new_v4();
        let s = sample(size);
        publish_telemetry_to_redis(&hub, &cache, server, &s).await;
        let key = format!("vezha:telemetry:{server}");
        let stored: Vec<u8> = redis::cmd("GET")
            .arg(&key)
            .query_async(&mut r)
            .await
            .unwrap();
        let ttl: i64 = redis::cmd("TTL")
            .arg(&key)
            .query_async(&mut r)
            .await
            .unwrap();
        let strlen: usize = redis::cmd("STRLEN")
            .arg(&key)
            .query_async(&mut r)
            .await
            .unwrap();
        let kind: String = redis::cmd("TYPE")
            .arg(&key)
            .query_async(&mut r)
            .await
            .unwrap();
        out.push(format!(
            "RW.size-{name} | type={kind} | strlen={strlen} | bytes_equal={} | sha={} | ttl_in_range={}",
            stored == s.encode_to_vec(),
            sha8(&stored),
            (25..=30).contains(&ttl)
        ));
    }
    // ---- the read
    let put = |r: &mut redis::aio::ConnectionManager, server: Uuid, value: Vec<u8>| {
        let key = format!("vezha:telemetry:{server}");
        let mut r = r.clone();
        async move {
            redis::cmd("SET")
                .arg(&key)
                .arg(value)
                .query_async::<()>(&mut r)
                .await
                .unwrap()
        }
    };
    let cases: Vec<(&str, Option<Vec<u8>>)> = vec![
        ("miss", None),
        ("hit-small", Some(sample(10).encode_to_vec())),
        ("hit-64k", Some(sample(65_536).encode_to_vec())),
        ("hit-16m", Some(sample(16_777_216).encode_to_vec())),
        ("empty-value", Some(Vec::new())),
        ("garbage", Some(vec![0xff; 16])),
        (
            "unknown-field",
            Some({
                let mut b = sample(5).encode_to_vec();
                b.extend([0xa8, 0x06, 0x01]);
                b
            }),
        ),
    ];
    for (name, value) in cases {
        let server = Uuid::new_v4();
        if let Some(value) = value {
            put(&mut r, server, value).await;
        }
        let got = crate::read_telemetry_from_redis(&cache, server).await;
        out.push(format!("RR.{name} | got={}", read_text(got)));
    }
    // a key of the wrong type (a list)
    let server = Uuid::new_v4();
    let _: i64 = redis::cmd("LPUSH")
        .arg(format!("vezha:telemetry:{server}"))
        .arg("x")
        .query_async(&mut r)
        .await
        .unwrap();
    out.push(format!(
        "RR.wrong-type-list | got={}",
        read_text(crate::read_telemetry_from_redis(&cache, server).await)
    ));
    // the live stream frame, a miss and a hit
    let server = Uuid::new_v4();
    let frame = |e: axum::response::sse::Event| async move {
        use axum::response::IntoResponse;
        let response = axum::response::sse::Sse::new(futures_util::stream::iter([Ok::<
            _,
            std::convert::Infallible,
        >(e)]))
        .into_response();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let mut text = String::from_utf8(bytes.to_vec()).unwrap();
        if let Some(at) = text.find("\"timestamp\":\"") {
            let from = at + 13;
            if let Some(len) = text[from..].find('"') {
                text.replace_range(from..from + len, "<now>");
            }
        }
        text
    };
    let sections = crate::http::telemetry_live::TelemetrySections {
        processes: true,
        services: true,
        containers: true,
        web_stats: true,
        stream_web: true,
    };
    let miss = frame(
        crate::build_sse_event(
            &crate::grpc_modes::LocalAgentDirectory::new(hub.clone()),
            &cache,
            server,
            sections,
            true,
        )
        .await,
    )
    .await;
    out.push(format!("RS.miss | frame={miss:?}"));
    put(&mut r, server, sample(10).encode_to_vec()).await;
    let sections = crate::http::telemetry_live::TelemetrySections {
        processes: true,
        services: true,
        containers: true,
        web_stats: true,
        stream_web: true,
    };
    let hit = frame(
        crate::build_sse_event(
            &crate::grpc_modes::LocalAgentDirectory::new(hub.clone()),
            &cache,
            server,
            sections,
            true,
        )
        .await,
    )
    .await;
    out.push(format!("RS.hit | frame={hit:?}"));
    // ---- the hello claims, two replicas over one real server
    let long = "n".repeat(65_536);
    let vectors: Vec<(&str, String, i64)> = vec![
        ("first", "fresh-nonce".into(), 0),
        ("unicode", "n\u{f6}nce-\u{2603}".into(), 0),
        ("empty", String::new(), 0),
        ("len-65536", long, 0),
        ("ts-minus-119", "t-119".into(), -119),
        ("ts-plus-121", "t+121".into(), 121),
        ("ts-max", "tmax".into(), i64::MAX / 2),
    ];
    for (name, nonce, delta) in vectors {
        let server = Uuid::new_v4();
        let one = guard(seam::connect(&url()).await);
        let two = guard(seam::connect(&url()).await);
        let a = one.admit(server, &nonce, T0 + delta).await;
        let b = two.admit_closed(server, &nonce, T0 + delta).await;
        let c = one.admit(server, &nonce, T0 + delta).await;
        let key = format!(
            "vezha:hello-nonce:{server}:{}",
            hex::encode(&Sha256::digest(nonce.as_bytes())[..16])
        );
        let ttl: i64 = redis::cmd("TTL")
            .arg(&key)
            .query_async(&mut r)
            .await
            .unwrap();
        let value: String = redis::cmd("GET")
            .arg(&key)
            .query_async(&mut r)
            .await
            .unwrap_or_default();
        let nkeys: usize = {
            let keys: Vec<String> = redis::cmd("KEYS")
                .arg(format!("vezha:hello-nonce:{server}:*"))
                .query_async(&mut r)
                .await
                .unwrap();
            keys.len()
        };
        out.push(format!(
            "RH.{name} | {} {} {} | key_digest_found={} | value={value:?} | keys_for_server={nkeys} | ttl_expected={}",
            v_open(a),
            v_closed(b),
            v_open(c),
            ttl > 0,
            // EX the guard asks for: the clamped timestamp + 120 + 30 - now
            (0..=1).contains(&((T0 + delta).clamp(T0 - 120, T0 + 120) + 150 - T0 - ttl))
        ));
    }
    // another server, same nonce; and a claim after the server expired the key (the key's life cut to 50 ms)
    let nonce = "shared-nonce";
    let (s1, s2) = (Uuid::new_v4(), Uuid::new_v4());
    let g = guard(seam::connect(&url()).await);
    let a = g.admit(s1, nonce, T0).await;
    let b = guard(seam::connect(&url()).await)
        .admit_closed(s2, nonce, T0)
        .await;
    out.push(format!(
        "RH.same-nonce-other-server | {} {}",
        v_open(a),
        v_closed(b)
    ));
    let server = Uuid::new_v4();
    let a = guard(seam::connect(&url()).await)
        .admit(server, "expiring", T0)
        .await;
    let key = format!(
        "vezha:hello-nonce:{server}:{}",
        hex::encode(&Sha256::digest(b"expiring")[..16])
    );
    let _: i64 = redis::cmd("PEXPIRE")
        .arg(&key)
        .arg(50)
        .query_async(&mut r)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    let c = guard(seam::connect(&url()).await)
        .admit_closed(server, "expiring", T0)
        .await;
    out.push(format!("RH.after-expiry | {} {}", v_open(a), v_closed(c)));
    out
}

fn compare(lines: &[String]) -> Vec<String> {
    let golden = include_str!("qa_o2b_real_golden.txt");
    let by_id: std::collections::HashMap<&str, &str> = golden
        .lines()
        .map(|l| (l.split(" | ").next().unwrap_or(l), l))
        .collect();
    let known: std::collections::HashMap<&str, &str> = KNOWN.iter().copied().collect();
    let mut diffs = Vec::new();
    for line in lines {
        let id = line.split(" | ").next().unwrap_or(line);
        match (by_id.get(id), known.get(id)) {
            (Some(old), None) if old == line => {}
            (Some(_), Some(expected)) if *expected == line.as_str() => {}
            (Some(old), _) => diffs.push(format!("{id}\n  old: {old}\n  new: {line}")),
            (None, _) => diffs.push(format!("{id}: not in the golden")),
        }
    }
    for id in by_id.keys() {
        if !lines.iter().any(|l| l.split(" | ").next() == Some(id)) {
            diffs.push(format!("{id}: in the golden, not produced"));
        }
    }
    diffs
}

/// The differences from the OLD transcript against a real Redis: none since F-J of the integration batch (a miss, `RR.miss` and `RS.miss`, was
/// the one difference of O2b: the call site maps the port's miss back to the empty sample, so both lines equal the old transcript).
const KNOWN: &[(&str, &str)] = &[];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_REDIS_URL (a disposable Redis): scripts/ci/adapter-redis-tests.sh"]
async fn qa_o2b_real_redis_differential_against_the_old_transcript() {
    let lines = plain_transcript().await;
    if let Ok(path) = std::env::var("QA_O2B_OUT") {
        std::fs::write(format!("{path}.real"), lines.join("\n") + "\n").unwrap();
        return;
    }
    let diffs = compare(&lines);
    assert!(
        diffs.is_empty(),
        "{} differences from the code before O2b:\n{}",
        diffs.len(),
        diffs.join("\n")
    );
}

// ------------------------------------------------------------------------------------------------ the faults

async fn fault_case(id: &str, connect_first: bool, setup: &[&[&str]], undo: &[&[&str]]) -> String {
    let mut r = raw().await;
    // the connections the call sites hold: before the fault (an established connection meets it) or after (a new one does)
    async fn make() -> (seam::Cache, ReplayGuard, ReplayGuard) {
        (
            seam::connect(&url()).await,
            guard(seam::connect(&url()).await),
            guard(seam::connect(&url()).await),
        )
    }
    let pre = if connect_first {
        Some(make().await)
    } else {
        None
    };
    for cmd in setup {
        if let Some(name) = cmd[0].strip_prefix('!') {
            // a command that blocks the server: on a connection of its own
            let args: Vec<String> = cmd[1..].iter().map(|a| a.to_string()).collect();
            let name = name.to_string();
            tokio::spawn(async move {
                let mut side = raw().await;
                let mut c = redis::cmd(&name);
                for a in &args {
                    c.arg(a);
                }
                let _: redis::RedisResult<redis::Value> = c.query_async(&mut side).await;
            });
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        }
        let mut c = redis::cmd(cmd[0]);
        for a in &cmd[1..] {
            c.arg(*a);
        }
        let _: redis::RedisResult<redis::Value> = c.query_async(&mut r).await;
    }
    let (cache, one, two) = match pre {
        Some(made) => made,
        None => make().await,
    };
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let started = std::time::Instant::now();
    publish_telemetry_to_redis(&hub, &cache, server, &sample(100)).await;
    let t_write = started.elapsed();
    let started = std::time::Instant::now();
    let got = crate::read_telemetry_from_redis(&cache, server).await;
    let t_read = started.elapsed();
    let started = std::time::Instant::now();
    let open = one.admit(server, "fault-nonce", T0).await;
    let closed = two.admit_closed(server, "fault-nonce-2", T0).await;
    let t_claims = started.elapsed();
    let dropped = hub.tunnel_relay_stats().redis_publish_dropped;
    for cmd in undo {
        let mut c = redis::cmd(cmd[0]);
        for a in &cmd[1..] {
            c.arg(*a);
        }
        let _: redis::RedisResult<redis::Value> = c.query_async(&mut r).await;
    }
    format!(
        "{id} | write dropped={dropped} t={} | read={} t={} | open={} closed={} t={} | ctr1={:?}/{} ctr2={:?}/{}",
        bucket(t_write),
        read_text(got),
        bucket(t_read),
        v_open(open),
        v_closed(closed),
        bucket(t_claims),
        one.redis_counters(),
        one.redis_fail_closed(),
        two.redis_counters(),
        two.redis_fail_closed()
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "changes the configuration of the server: QA_O2B_FAULTS=1 on a Redis of your own"]
async fn qa_o2b_real_redis_faults_through_both_versions() {
    if std::env::var("QA_O2B_FAULTS").is_err() {
        return;
    }
    let mut out = Vec::new();
    out.push(fault_case("RF.healthy", true, &[], &[]).await);
    out.push(
        fault_case(
            "RF.oom",
            true,
            &[
                &["CONFIG", "SET", "maxmemory-policy", "noeviction"],
                &["CONFIG", "SET", "maxmemory", "1"],
            ],
            &[&["CONFIG", "SET", "maxmemory", "0"]],
        )
        .await,
    );
    out.push(
        fault_case(
            "RF.readonly",
            true,
            &[&["REPLICAOF", "192.0.2.1", "6379"]],
            &[&["REPLICAOF", "NO", "ONE"]],
        )
        .await,
    );
    out.push(
        fault_case(
            "RF.noauth-new-connections",
            false,
            &[&["CONFIG", "SET", "requirepass", "qa-fault-pass"]],
            &[
                &["AUTH", "qa-fault-pass"],
                &["CONFIG", "SET", "requirepass", ""],
            ],
        )
        .await,
    );
    // CLIENT PAUSE ... WRITE: writes block for 3 s, reads are served
    out.push(
        fault_case(
            "RF.pause-write-3s",
            true,
            &[&["CLIENT", "PAUSE", "3000", "WRITE"]],
            &[],
        )
        .await,
    );
    tokio::time::sleep(Duration::from_secs(4)).await;
    // the server is frozen for 4 s (DEBUG SLEEP) with the connections ESTABLISHED
    out.push(
        fault_case(
            "RF.debug-sleep-4s-established",
            true,
            &[&["!DEBUG", "SLEEP", "4"]],
            &[],
        )
        .await,
    );
    tokio::time::sleep(Duration::from_secs(4)).await;
    // and with the connections made while it is frozen
    out.push(
        fault_case(
            "RF.debug-sleep-4s-new-connections",
            false,
            &[&["!DEBUG", "SLEEP", "4"]],
            &[],
        )
        .await,
    );
    tokio::time::sleep(Duration::from_secs(4)).await;
    if let Ok(path) = std::env::var("QA_O2B_OUT") {
        std::fs::write(format!("{path}.faults"), out.join("\n") + "\n").unwrap();
    }
    for line in &out {
        eprintln!("{line}");
    }
}
