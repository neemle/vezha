//! VEZHA-161 TL review (F5): `TRUSTED_PROXY_CIDRS` reaches the agent ingress.
//!
//! Dropping `.with_trusted_proxies(...)` at either construction site of the ingress runtime
//! (`MODE=ingress` through `build_grpc_runtime_state`, the ingress embedded in the API process
//! through `start_embedded_grpc`) left every test green: the tests of the resolver and of the
//! ingress hand the set to the runtime themselves. Both sites now build the runtime through ONE
//! function, `grpc_runtime_from_parts`, and these tests start that function as the process does,
//! with the environment given by a lookup, and read the set the runtime places a hello by:
//!
//! * `TRUSTED_PROXY_CIDRS=none`: a peer on the loopback address with `X-Forwarded-For` is judged as
//!   the peer (nobody is trusted);
//! * unset: the default set (the loopback peer is a proxy, its header is read);
//! * a custom value: only its networks are proxies;
//! * `MODE=enrollment` (no ingress guard) does not read the variable at all, so a malformed value
//!   does not stop it (the choice recorded in `TESTING.md`, "VEZHA-161").
//!
//! The runtimes are built on a pool of the fake database (`db_fault_harness`), so these tests run
//! in every `cargo test`.

use std::net::IpAddr;
use std::sync::Arc;

use axum::http::{HeaderMap, HeaderValue};

use crate::PgPool;
use crate::db_fault_harness::FaultyPostgres;
use crate::grpc_modes::{AgentHub, EnrolmentGuard, EnrolmentLimits, IngressGuard, IngressLimits};

fn ip(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

fn xff(value: &str) -> HeaderMap {
    let mut map = HeaderMap::new();
    map.insert(
        "x-forwarded-for",
        HeaderValue::from_str(value).expect("a header value"),
    );
    map
}

async fn runtime(
    cidrs: Option<&'static str>,
    ingress: bool,
) -> Result<crate::grpc_modes::GrpcRuntimeState, String> {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let pool = PgPool::new(fake.url(), "vezha161-wiring").await.unwrap();
    let lookup = move |key: &str| {
        (key == "TRUSTED_PROXY_CIDRS")
            .then(|| cidrs.map(str::to_string))
            .flatten()
    };
    crate::grpc_runtime_from_parts(
        pool,
        AgentHub::new(),
        None,
        crate::redis_stub::disabled_cache(),
        None,
        (!ingress).then(|| Arc::new(EnrolmentGuard::new(EnrolmentLimits::default(), 0))),
        ingress.then(|| Arc::new(IngressGuard::new(IngressLimits::default(), 0))),
        crate::app_state::unwired_ports().mcp_store.clone(),
        crate::app_state::unwired_ports().agent_runtime.clone(),
        &lookup,
    )
}

/// The address the runtime places a hello by, as `agent_stream` asks it.
fn placed(state: &crate::grpc_modes::GrpcRuntimeState, header: &str, peer: &str) -> Option<IpAddr> {
    state
        .trusted_proxies()
        .client_address(&xff(header), Some(ip(peer)))
}

#[tokio::test]
async fn the_ingress_runtime_is_built_with_the_variable_none_a_custom_value_and_the_default() {
    // none: the loopback peer is the client whatever it writes
    let none = runtime(Some("none"), true).await.expect("none");
    assert_eq!(
        placed(&none, "198.51.100.7", "127.0.0.1"),
        Some(ip("127.0.0.1")),
        "TRUSTED_PROXY_CIDRS=none did not reach the runtime (a runtime built without \
         .with_trusted_proxies reads the default set and trusts the loopback peer)"
    );
    assert_eq!(
        placed(&none, "198.51.100.7", "10.0.0.2"),
        Some(ip("10.0.0.2"))
    );

    // a custom value: only its networks are proxies
    let custom = runtime(Some("192.0.2.0/24"), true).await.expect("custom");
    assert_eq!(
        placed(&custom, "198.51.100.7", "127.0.0.1"),
        Some(ip("127.0.0.1")),
        "the loopback peer is not in the custom set"
    );
    assert_eq!(
        placed(&custom, "203.0.113.9, 198.51.100.7", "192.0.2.5"),
        Some(ip("198.51.100.7")),
        "a proxy of the custom set: the right-most untrusted entry"
    );

    // unset and blank: the default set
    for unset in [None, Some("  ")] {
        let default = runtime(unset, true).await.expect("default");
        assert_eq!(
            placed(&default, "198.51.100.7", "127.0.0.1"),
            Some(ip("198.51.100.7")),
            "{unset:?}"
        );
    }
}

#[tokio::test]
async fn a_malformed_value_stops_the_ingress_runtime_and_is_not_read_by_the_enrolment_one() {
    for bad in ["not-a-network", "0.0.0.0/0", "::/0", "10.0.0.0/8,"] {
        let error = runtime(Some(bad), true)
            .await
            .err()
            .unwrap_or_else(|| panic!("the ingress must not start on {bad:?}"));
        assert!(error.contains("TRUSTED_PROXY_CIDRS"), "{error}");
        // MODE=enrollment never places a hello: the variable is not read, the runtime is built
        let enrolment = runtime(Some(bad), false)
            .await
            .unwrap_or_else(|e| panic!("the enrolment service must start on {bad:?}: {e}"));
        // and it carries the default set, which nothing in the enrolment service reads
        assert_eq!(
            *enrolment.trusted_proxies(),
            crate::client_ip::TrustedProxies::default()
        );
    }
}

/// Both construction sites of an ingress runtime go through `grpc_runtime_from_parts`: no other
/// place of the process builds a `GrpcRuntimeState`, so none can leave the set out.
#[test]
fn both_sites_build_the_runtime_through_the_one_function() {
    let source = crate::source_corpus::MAIN;
    assert_eq!(
        source.matches("grpc_modes::GrpcRuntimeState::new(").count(),
        1,
        "a second construction site of the runtime: it would have to wire the trusted proxies itself"
    );
    assert_eq!(
        source.matches("grpc_runtime_from_parts(").count(),
        // the definition, `build_grpc_runtime_state` (MODE=ingress / enrollment) and
        // `start_embedded_grpc`
        3,
        "the two sites call grpc_runtime_from_parts"
    );
    assert_eq!(
        source.matches(".with_trusted_proxies(").count(),
        1,
        "the set is wired in the one function"
    );
}
