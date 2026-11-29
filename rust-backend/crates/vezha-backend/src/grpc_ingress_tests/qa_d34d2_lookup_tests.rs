//! VEZHA-34 D2 QA: the GeoIP lookup (`lookup_geo_place`, the half of the old `decide_geo` that asks the database for
//! an address) against the OLD tail of `decide_geo` (copied below as the oracle), for databases of both address
//! families, a record that cannot be decoded and a search tree that cannot be walked, over addresses of every kind
//! (loopback, private, unspecified, link local, IPv4-mapped, IPv4-compatible, NAT64, IPv6 inside and outside the
//! database). No PostgreSQL is needed: these are plain tests.

use super::*;
use vezha_domain::policy::{
    GeoDecision, GeoLookup, GeoPlace, GeoRule, GeoRuleSet, GeoUndecided, decide_geo,
};

use crate::grpc_modes::lookup_geo_place_probe;

// -- a MaxMind DB writer for both address families (the author's `build_geoip` is IPv4 only) ----------------

/// The bits of `a.b.c.d/len` in an IPv4 tree.
fn v4_path(cidr: &str) -> Vec<bool> {
    let (ip, len) = cidr.split_once('/').expect("a CIDR");
    let bits = u32::from(ip.parse::<std::net::Ipv4Addr>().expect("an IPv4 prefix"));
    let len: u32 = len.parse().expect("a prefix length");
    (0..len).map(|d| (bits >> (31 - d)) & 1 == 1).collect()
}

/// The bits of an IPv4 prefix in an IPv6 tree: `::/96` first (how the reader finds IPv4 addresses).
fn v4_in_v6_path(cidr: &str) -> Vec<bool> {
    let mut path = vec![false; 96];
    path.extend(v4_path(cidr));
    path
}

fn v6_path(cidr: &str) -> Vec<bool> {
    let (ip, len) = cidr.split_once('/').expect("a CIDR");
    let bits = u128::from(ip.parse::<std::net::Ipv6Addr>().expect("an IPv6 prefix"));
    let len: u32 = len.parse().expect("a prefix length");
    (0..len).map(|d| (bits >> (127 - d)) & 1 == 1).collect()
}

/// The record of the test database as the City model reads it, with any number of subdivisions.
fn record(continent: &str, country: &str, subdivisions: &[&str], city: &str) -> Vec<u8> {
    let mut entries = vec![
        ("continent", mmdb_map(vec![("code", mmdb_str(continent))])),
        ("country", mmdb_map(vec![("iso_code", mmdb_str(country))])),
    ];
    if !subdivisions.is_empty() {
        entries.push((
            "subdivisions",
            mmdb_array(
                subdivisions
                    .iter()
                    .map(|s| mmdb_map(vec![("iso_code", mmdb_str(s))]))
                    .collect(),
            ),
        ));
    }
    if !city.is_empty() {
        entries.push((
            "city",
            mmdb_map(vec![("names", mmdb_map(vec![("en", mmdb_str(city))]))]),
        ));
    }
    mmdb_map(entries)
}

/// A database of `ip_version` 4 or 6 holding `entries` (a path in the tree and the bytes of a record). With
/// `bad_pointer` every record pointer points far past the end of the data section, which no reader can follow.
/// (A pointer into the 16 bytes between the tree and the data section makes the reader panic on an overflow in a
/// debug build, in the library, old code and new alike: not a case of this slice.)
fn build_db(
    ip_version: u8,
    entries: &[(Vec<bool>, Vec<u8>)],
    bad_pointer: bool,
) -> maxminddb::Reader<Vec<u8>> {
    let mut nodes: Vec<[Child; 2]> = vec![[Child::Empty; 2]];
    let mut data: Vec<u8> = Vec::new();
    let mut offsets: Vec<usize> = Vec::new();
    for (index, (path, bytes)) in entries.iter().enumerate() {
        offsets.push(data.len());
        data.extend(bytes);
        let mut current = 0usize;
        for (depth, bit) in path.iter().enumerate() {
            let bit = *bit as usize;
            if depth == path.len() - 1 {
                nodes[current][bit] = Child::Data(index);
            } else {
                match nodes[current][bit] {
                    Child::Node(next) => current = next,
                    Child::Empty => {
                        nodes.push([Child::Empty; 2]);
                        let next = nodes.len() - 1;
                        nodes[current][bit] = Child::Node(next);
                        current = next;
                    }
                    Child::Data(_) => panic!("overlapping prefixes"),
                }
            }
        }
    }
    let node_count = nodes.len();
    let record_value = |child: Child| -> u32 {
        match child {
            Child::Empty => node_count as u32,
            Child::Node(n) => n as u32,
            Child::Data(_) if bad_pointer => (node_count + 16 + 100_000) as u32,
            Child::Data(d) => (node_count + 16 + offsets[d]) as u32,
        }
    };
    let mut bytes: Vec<u8> = Vec::new();
    for node in &nodes {
        for child in node {
            bytes.extend_from_slice(&record_value(*child).to_be_bytes()[1..]);
        }
    }
    bytes.extend_from_slice(&[0u8; 16]);
    bytes.extend(data);
    bytes.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
    bytes.extend(mmdb_map(vec![
        ("binary_format_major_version", mmdb_uint(5, 2)),
        ("binary_format_minor_version", mmdb_uint(5, 0)),
        ("build_epoch", mmdb_uint(9, 1_700_000_000)),
        ("database_type", mmdb_str("GeoIP2-City")),
        ("description", mmdb_map(vec![("en", mmdb_str("vezha qa"))])),
        ("ip_version", mmdb_uint(5, ip_version as u64)),
        ("languages", mmdb_array(vec![mmdb_str("en")])),
        ("node_count", mmdb_uint(6, node_count as u64)),
        ("record_size", mmdb_uint(5, 24)),
    ]));
    maxminddb::Reader::from_source(bytes).expect("the hand-built GeoIP database is readable")
}

/// A record the City model cannot decode: `country` is a string, not a map.
fn undecodable() -> Vec<u8> {
    mmdb_map(vec![("country", mmdb_str("DE"))])
}

fn the_v4_database() -> maxminddb::Reader<Vec<u8>> {
    build_db(
        4,
        &[
            (
                v4_path("127.0.0.0/8"),
                record("EU", "RU", &["MOW"], "Moscow"),
            ),
            (
                v4_path("192.0.2.0/24"),
                // two subdivisions: only the first is read
                record("EU", "RU", &["MOW", "SPE"], "Moscow"),
            ),
            (
                v4_path("198.51.100.0/24"),
                record("EU", "DE", &["BY"], "Munich"),
            ),
            (v4_path("203.0.113.0/24"), undecodable()),
            (v4_path("100.64.0.0/16"), mmdb_map(vec![])),
        ],
        false,
    )
}

fn the_v6_database() -> maxminddb::Reader<Vec<u8>> {
    build_db(
        6,
        &[
            (
                v4_in_v6_path("198.51.100.0/24"),
                record("EU", "DE", &["BY"], "Munich"),
            ),
            (
                v4_in_v6_path("192.0.2.0/24"),
                record("EU", "RU", &["MOW", "SPE"], "Moscow"),
            ),
            (
                v6_path("2001:db8::/48"),
                record("EU", "DE", &["BY"], "Munich"),
            ),
            (
                v6_path("2001:db8:1::/48"),
                record("EU", "FR", &["IDF"], "Paris"),
            ),
            (v6_path("2001:db8:2::/48"), undecodable()),
        ],
        false,
    )
}

fn the_database_with_a_broken_tree() -> maxminddb::Reader<Vec<u8>> {
    build_db(
        4,
        &[(
            v4_path("198.51.100.0/24"),
            record("EU", "DE", &["BY"], "Munich"),
        )],
        true,
    )
}

// -- the oracle: the tail of the old `decide_geo` ------------------------------------------------------------------

/// `fn matches_geo(level, code, city)` of `grpc_modes.rs` at `b5f4347b`, body unchanged.
#[allow(clippy::unnecessary_map_or)]
fn old_matches_geo(level: &str, code: &str, city: &maxminddb::geoip2::City<'_>) -> bool {
    match level {
        "Continent" => city.continent.code.map_or(false, |c| c == code),
        "Country" => city.country.iso_code.map_or(false, |c| c == code),
        "Subdivision" => city
            .subdivisions
            .first()
            .and_then(|s| s.iso_code)
            .map_or(false, |c| c == code),
        "City" => city.city.names.english.map_or(false, |c| c == code),
        _ => false,
    }
}

/// `decide_geo` of `b5f4347b` from the moment the rules are known to be non-empty: the database, the address, the
/// family, the lookup, the decoding, the record, the rules.
fn old_decide_geo_with_rules(
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
    client_ip: Option<std::net::IpAddr>,
    rules: &[GeoRule],
) -> Result<bool, GeoUndecided> {
    let reader = geoip.ok_or(GeoUndecided::NoDatabase)?;
    let ip = client_ip.ok_or(GeoUndecided::NoAddress)?.to_canonical();
    if ip.is_ipv6() && reader.metadata.ip_version == 4 {
        return Err(GeoUndecided::Ipv6AgainstIpv4Database);
    }
    let city: maxminddb::geoip2::City = reader
        .lookup(ip)
        .map_err(|_| GeoUndecided::LookupFailed)?
        .decode()
        .map_err(|_| GeoUndecided::LookupFailed)?
        .ok_or(GeoUndecided::AddressNotFound)?;
    Ok(rules
        .iter()
        .any(|r| old_matches_geo(&r.level, &r.code, &city)))
}

fn rule(level: &str, code: &str) -> GeoRule {
    GeoRule {
        level: level.into(),
        code: code.into(),
    }
}

fn new_decide_geo_with_rules(
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
    client_ip: Option<std::net::IpAddr>,
    rules: Vec<GeoRule>,
) -> Result<bool, GeoUndecided> {
    match decide_geo(&GeoRuleSet::Rules {
        rules,
        lookup: lookup_geo_place_probe(geoip, client_ip),
    }) {
        GeoDecision::Blocked => Ok(true),
        GeoDecision::Allowed => Ok(false),
        GeoDecision::Undecided(cause) => Err(cause),
    }
}

const ADDRESSES: &[&str] = &[
    "127.0.0.1",
    "127.255.255.254",
    "10.1.2.3",
    "172.16.0.1",
    "192.168.1.1",
    "0.0.0.0",
    "255.255.255.255",
    "169.254.1.1",
    "100.64.1.1",
    "192.0.2.5",
    "198.51.100.7",
    "198.51.101.7",
    "203.0.113.9",
    "::1",
    "::",
    "fe80::1",
    "::ffff:127.0.0.1",
    "::ffff:192.0.2.5",
    "::ffff:198.51.100.7",
    "::ffff:10.1.2.3",
    "::198.51.100.7",
    "64:ff9b::c633:6407",
    "2001:db8::1",
    "2001:db8:1::1",
    "2001:db8:2::1",
    "2001:db9::1",
    "2002:c633:6407::1",
];

fn rule_sets() -> Vec<Vec<GeoRule>> {
    vec![
        vec![rule("Country", "DE")],
        vec![rule("Country", "RU")],
        vec![rule("Country", "FR"), rule("Continent", "EU")],
        vec![rule("Subdivision", "MOW")],
        vec![rule("Subdivision", "SPE")],
        vec![rule("City", "Munich"), rule("City", "Paris")],
        vec![rule("Planet", "EU")],
        vec![rule("Country", "XX")],
    ]
}

#[test]
fn qa_the_lookup_and_the_decision_equal_the_old_decide_geo_for_every_database_and_address() {
    let v4 = the_v4_database();
    let v6 = the_v6_database();
    let broken = the_database_with_a_broken_tree();
    let databases: [(&str, Option<&maxminddb::Reader<Vec<u8>>>); 4] = [
        ("no database", None),
        ("IPv4 database", Some(&v4)),
        ("IPv6 database", Some(&v6)),
        ("broken tree", Some(&broken)),
    ];
    let mut seen: std::collections::BTreeMap<String, usize> = Default::default();
    for (label, db) in databases {
        for address in std::iter::once(None).chain(ADDRESSES.iter().map(|a| Some(*a))) {
            let ip = address.map(|a| a.parse::<std::net::IpAddr>().expect("an address"));
            for rules in rule_sets() {
                let old = old_decide_geo_with_rules(db, ip, &rules);
                let new = new_decide_geo_with_rules(db, ip, rules.clone());
                assert_eq!(new, old, "{label}, {address:?}, {rules:?}");
                *seen.entry(format!("{old:?}")).or_default() += 1;
            }
        }
    }
    // every way the old code could answer was reached, or the comparison proves little
    for answer in [
        "Ok(true)",
        "Ok(false)",
        "Err(NoDatabase)",
        "Err(NoAddress)",
        "Err(Ipv6AgainstIpv4Database)",
        "Err(LookupFailed)",
        "Err(AddressNotFound)",
    ] {
        assert!(
            seen.contains_key(answer),
            "never reached: {answer}: {seen:?}"
        );
    }
}

#[test]
fn qa_what_the_lookup_says_for_the_addresses_that_matter() {
    let v4 = the_v4_database();
    let v6 = the_v6_database();
    let broken = the_database_with_a_broken_tree();
    let ask = |db: Option<&maxminddb::Reader<Vec<u8>>>, ip: Option<&str>| {
        lookup_geo_place_probe(db, ip.map(|i| i.parse().expect("an address")))
    };
    let munich = || {
        GeoLookup::Found(GeoPlace {
            continent: Some("EU".into()),
            country: Some("DE".into()),
            subdivision: Some("BY".into()),
            city: Some("Munich".into()),
        })
    };
    // the two first questions, whatever the database
    assert_eq!(ask(None, Some("198.51.100.7")), GeoLookup::NoDatabase);
    assert_eq!(
        ask(None, None),
        GeoLookup::NoDatabase,
        "no database wins over no address"
    );
    assert_eq!(ask(Some(&v4), None), GeoLookup::NoAddress);
    // an IPv4 database
    assert_eq!(ask(Some(&v4), Some("198.51.100.7")), munich());
    assert_eq!(
        ask(Some(&v4), Some("::ffff:198.51.100.7")),
        munich(),
        "IPv4-mapped is the IPv4 address"
    );
    assert_eq!(
        ask(Some(&v4), Some("10.1.2.3")),
        GeoLookup::NotFound,
        "a private address is not in the database"
    );
    assert_eq!(ask(Some(&v4), Some("0.0.0.0")), GeoLookup::NotFound);
    assert_eq!(ask(Some(&v4), Some("255.255.255.255")), GeoLookup::NotFound);
    assert_eq!(
        ask(Some(&v4), Some("::1")),
        GeoLookup::Ipv6AgainstIpv4Database
    );
    assert_eq!(
        ask(Some(&v4), Some("2001:db8::1")),
        GeoLookup::Ipv6AgainstIpv4Database
    );
    assert_eq!(
        ask(Some(&v4), Some("::198.51.100.7")),
        GeoLookup::Ipv6AgainstIpv4Database,
        "an IPv4-compatible address is NOT canonicalised: it is IPv6"
    );
    assert_eq!(
        ask(Some(&v4), Some("64:ff9b::c633:6407")),
        GeoLookup::Ipv6AgainstIpv4Database,
        "NAT64 is IPv6"
    );
    // only the first subdivision is read
    assert_eq!(
        ask(Some(&v4), Some("192.0.2.5")),
        GeoLookup::Found(GeoPlace {
            continent: Some("EU".into()),
            country: Some("RU".into()),
            subdivision: Some("MOW".into()),
            city: Some("Moscow".into()),
        })
    );
    // a record that has nothing in it is a place with nothing in it, not "not found"
    assert_eq!(
        ask(Some(&v4), Some("100.64.1.1")),
        GeoLookup::Found(GeoPlace::default())
    );
    // a record that cannot be decoded is a failed lookup (a cause that may pass at the next refresh)
    assert_eq!(ask(Some(&v4), Some("203.0.113.9")), GeoLookup::LookupFailed);
    // an IPv6 database answers both families
    assert_eq!(ask(Some(&v6), Some("198.51.100.7")), munich());
    assert_eq!(ask(Some(&v6), Some("::ffff:198.51.100.7")), munich());
    assert_eq!(ask(Some(&v6), Some("2001:db8::1")), munich());
    assert_eq!(
        ask(Some(&v6), Some("2001:db8:1::1")),
        GeoLookup::Found(GeoPlace {
            continent: Some("EU".into()),
            country: Some("FR".into()),
            subdivision: Some("IDF".into()),
            city: Some("Paris".into()),
        })
    );
    assert_eq!(
        ask(Some(&v6), Some("2001:db8:2::1")),
        GeoLookup::LookupFailed
    );
    assert_eq!(ask(Some(&v6), Some("2001:db9::1")), GeoLookup::NotFound);
    assert_eq!(
        ask(Some(&v6), Some("::1")),
        GeoLookup::NotFound,
        "loopback v6 is not in the database"
    );
    assert_eq!(ask(Some(&v6), Some("fe80::1")), GeoLookup::NotFound);
    assert_eq!(ask(Some(&v6), Some("10.1.2.3")), GeoLookup::NotFound);
    // a tree that cannot be walked
    let answer = ask(Some(&broken), Some("198.51.100.7"));
    assert!(
        matches!(answer, GeoLookup::LookupFailed | GeoLookup::NotFound),
        "a broken tree gave {answer:?}"
    );
}

#[test]
fn qa_an_undecodable_record_never_lets_a_rule_set_through() {
    // FAIL CLOSED: the record exists but cannot be read; the decision is undecided (a hello is refused), not allowed
    let v4 = the_v4_database();
    let got = new_decide_geo_with_rules(
        Some(&v4),
        Some("203.0.113.9".parse().expect("an address")),
        vec![rule("Country", "DE")],
    );
    assert_eq!(got, Err(GeoUndecided::LookupFailed));
    assert!(GeoUndecided::LookupFailed.is_transient());
}

/// The source scans (`production_code_only`: the licence clock scan, the upstream-text guard) cut a file at the first
/// `#[cfg(test)]` line that is followed by a `mod ` line. A test module declared above the production code of
/// `grpc_modes.rs` (`mod policy_probes;` was at line 44) leaves them reading its 43 lines of `use`: a clock call or a
/// status built from an upstream error planted in a loader is then not found (finding Q1 of the QA review).
#[test]
fn qa_the_source_scans_read_the_whole_production_code_of_grpc_modes() {
    let code = super::production_code_only(crate::source_corpus::GRPC_MODES_PRODUCTION);
    for name in [
        "fn load_policy_facts(",
        "fn lookup_geo_place(",
        "async fn run_policy_loop(",
        "fn is_undefined_column(",
    ] {
        assert!(
            code.contains(name),
            "the scans do not see `{name}`: a `#[cfg(test)]` `mod` line stands above the production code of grpc_modes.rs"
        );
    }
}
