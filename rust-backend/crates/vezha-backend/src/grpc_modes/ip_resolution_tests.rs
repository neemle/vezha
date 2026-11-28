//! VEZHA-161: which address a hello is placed by, and what the agent's own `agent_public_ip` is
//! still good for. The end-to-end proof over the real ingress and a GeoIP database is in
//! `grpc_ingress_tests/geo_fail_closed_tests.rs` (database tier); the resolver is in
//! `client_ip_tests/trusted_proxies.rs`.

use super::*;

fn hello_with(agent_ip: &str) -> grpc::Hello {
    grpc::Hello {
        server_id: String::new(),
        agent_version: String::new(),
        hostname: String::new(),
        os: String::new(),
        os_version: String::new(),
        arch: String::new(),
        proxy_in_use: false,
        proxy_type: String::new(),
        agent_public_ip: agent_ip.to_string(),
        local_ips: Vec::new(),
        session_id: String::new(),
        has_gui: false,
        identity_hmac_hex: String::new(),
        identity_nonce_hex: String::new(),
        identity_timestamp: 0,
        capabilities: Vec::new(),
    }
}

#[test]
fn the_claim_is_only_what_last_ip_shows_never_a_decision() {
    let client: IpAddr = "198.51.100.9".parse().unwrap();
    // a valid claim is STORED (shown to the owner) ...
    assert_eq!(
        effective_ip_for_record(&hello_with("203.0.113.7"), Some(client)),
        Some("203.0.113.7".to_string()),
    );
    // ... a claim that is not an address is not, the resolved address is
    assert_eq!(
        effective_ip_for_record(&hello_with("not-an-ip"), Some(client)),
        Some("198.51.100.9".to_string()),
    );
    assert_eq!(
        effective_ip_for_record(&hello_with(""), Some(client)),
        Some("198.51.100.9".to_string()),
    );
    assert_eq!(effective_ip_for_record(&hello_with(""), None), None);
}

/// The production half of `grpc_modes.rs` (before its test modules).
fn production() -> &'static str {
    let source = include_str!("../grpc_modes.rs");
    source
        .split("\n#[cfg(test)]\nmod ip_resolution_tests;")
        .next()
        .expect("the production part")
}

fn body_of(source: &'static str, start: &str) -> &'static str {
    let rest = source
        .split(start)
        .nth(1)
        .unwrap_or_else(|| panic!("`{start}` is in the source"));
    rest.split("\n}\n").next().expect("a function body")
}

/// A source pin next to the behavioural tests: the agent's claim is read in ONE place, the
/// display value, and not by anything that decides (a mutation that puts it back into the geo
/// decision is also caught by `claim_cannot_change_the_decision` over the real ingress).
#[test]
fn nothing_that_decides_reads_agent_public_ip() {
    let source = production();
    let readers: Vec<_> = source.match_indices("agent_public_ip").collect();
    let record = body_of(source, "fn effective_ip_for_record(");
    let in_record = record.matches("agent_public_ip").count();
    // the one function that shows the claim, and the doc line above it that names the field
    assert_eq!(
        readers.len(),
        in_record + source.matches("`agent_public_ip`").count(),
        "agent_public_ip is read outside `effective_ip_for_record`"
    );
    for decider in [
        // VEZHA-34 D2: `check_geo_blocks` and `decide_geo` became the loader (`load_geo_facts`,
        // `lookup_geo_place`) and the pure decision in the domain crate, which has no claim to read
        "async fn load_geo_facts(",
        "fn lookup_geo_place(",
        "async fn load_geo_rules(",
        "async fn load_policy_facts(",
        "async fn resolve_server_policy(",
        "async fn run_policy_loop(",
    ] {
        assert!(
            !body_of(source, decider).contains("agent_public_ip"),
            "{decider} reads the agent's claim"
        );
    }
}

/// VEZHA-161 TL review: which causes a LIVE stream's refresh treats as permanent (the stream ends
/// with the refusal) and which as transient (it keeps its last geo state for the tick).
#[test]
fn only_a_cause_that_may_pass_keeps_a_live_stream() {
    assert!(GeoUndecided::RulesUnreadable.is_transient());
    assert!(GeoUndecided::LookupFailed.is_transient());
    for permanent in [
        GeoUndecided::NoDatabase,
        GeoUndecided::NoAddress,
        GeoUndecided::AddressNotFound,
        GeoUndecided::Ipv6AgainstIpv4Database,
    ] {
        assert!(!permanent.is_transient(), "{permanent:?}");
    }
}

#[test]
fn the_refusal_is_one_fixed_text_that_names_no_cause() {
    for cause in [
        GeoUndecided::RulesUnreadable,
        GeoUndecided::NoDatabase,
        GeoUndecided::NoAddress,
        GeoUndecided::AddressNotFound,
        GeoUndecided::Ipv6AgainstIpv4Database,
        GeoUndecided::LookupFailed,
    ] {
        let status = cause.status();
        assert_eq!(status.code(), Code::Unavailable, "{cause:?}");
        assert_eq!(status.message(), GEO_UNDECIDED_TEXT, "{cause:?}");
        // the cause goes to the server log only
        assert!(!status.message().contains(cause.as_str()), "{cause:?}");
    }
    assert!(GEO_UNDECIDED_TEXT.starts_with("[0x000C0019] "));
    // F6 of the VEZHA-161 review: the text told an authenticated agent that its owner has geo
    // rules ("geo blocks"); it now says nothing of what is checked, or against what
    for word in [
        "geo_blocks",
        "geo",
        "block",
        "database",
        "table",
        "IPv6",
        "country",
        "rule",
        "checked against",
    ] {
        assert!(
            !GEO_UNDECIDED_TEXT.contains(word),
            "the refusal text leaks `{word}`"
        );
    }
}
