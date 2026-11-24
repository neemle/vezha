//! VEZHA-1 QA (independent), plain tier: the pure parts of the sort and of the address decision
//! looked at again from outside (TESTING.md, "VEZHA-1 QA (independent)").

use std::cmp::Ordering;
use std::net::IpAddr;

use crate::AdminServerRow;
use crate::admin_server_sort::{AdminServerSort, SortKey, SortOrder};
use crate::ip_stick::{is_mismatch, pinned_text};

fn ip(text: &str) -> Option<IpAddr> {
    Some(text.parse().expect("an address"))
}

/// Every spelling a proxy or an administrator can produce for one address is that address.
#[test]
fn spellings_of_one_address_are_never_a_mismatch_and_different_addresses_always_are() {
    let same: [(&str, &str); 14] = [
        ("203.0.113.50", "203.0.113.50"),
        (" 203.0.113.50 ", "203.0.113.50"),
        ("203.0.113.50", "::ffff:203.0.113.50"),
        ("::ffff:203.0.113.50", "203.0.113.50"),
        ("::ffff:cb00:7132", "203.0.113.50"),
        ("203.0.113.50:443", "203.0.113.50"),
        ("[::1]:8080", "::1"),
        ("0:0:0:0:0:0:0:1", "::1"),
        ("::1", "0000:0000:0000:0000:0000:0000:0000:0001"),
        ("2001:DB8:0:0:0:0:0:ABCD", "2001:db8::abcd"),
        ("[2001:db8::abcd]", "2001:db8::abcd"),
        ("[2001:db8::abcd]:1", "2001:db8:0::abcd"),
        ("2001:db8::", "2001:db8:0:0:0:0:0:0"),
        ("::", "0:0:0:0:0:0:0:0"),
    ];
    for (pinned, effective) in same {
        assert!(
            !is_mismatch(false, pinned, ip(effective)),
            "{pinned} and {effective} are one address"
        );
    }
    let different: [(&str, &str); 9] = [
        ("203.0.113.50", "203.0.113.51"),
        ("203.0.113.50", "203.0.113.5"),
        ("203.0.113.50", "::ffff:203.0.113.51"),
        // IPv4-compatible (deprecated) is not IPv4-mapped: a different address
        ("203.0.113.50", "::203.0.113.50"),
        // the NAT64 form of the address is another address
        ("203.0.113.50", "64:ff9b::203.0.113.50"),
        ("::1", "::2"),
        ("::1", "127.0.0.1"),
        // one /64, two interface identifiers (a privacy-address rotation)
        (
            "2001:db8:1:2:aaaa:bbbb:cccc:dddd",
            "2001:db8:1:2:1111:2222:3333:4444",
        ),
        ("2001:db8::1", "2001:db8:0:1::1"),
    ];
    for (pinned, effective) in different {
        assert!(
            is_mismatch(false, pinned, ip(effective)),
            "{pinned} and {effective} are two addresses"
        );
    }
    // with the stick ON nothing is ever a mismatch, whatever the two are
    for (pinned, effective) in different {
        assert!(
            !is_mismatch(true, pinned, ip(effective)),
            "{pinned} / {effective}"
        );
    }
}

/// What is stored is read back as the same address, for every shape of address, and the stored
/// text is a fixed point (the pin of a steady stream is not rewritten at every refresh).
#[test]
fn the_pinned_text_reads_back_as_the_same_address_and_is_a_fixed_point() {
    let samples = [
        "0.0.0.0",
        "127.0.0.1",
        "203.0.113.50",
        "255.255.255.255",
        "::",
        "::1",
        "2001:db8::1",
        "2001:0db8:0000:0000:0000:ff00:0042:8329",
        "fe80::1",
        "::ffff:203.0.113.50",
        "::ffff:0:0",
        "64:ff9b::1.2.3.4",
        "fd00::dead:beef",
    ];
    for text in samples {
        let address: IpAddr = text.parse().unwrap();
        let stored = pinned_text(address);
        let back = crate::client_ip::parse_address(&stored).expect("the stored text is an address");
        assert_eq!(back, address.to_canonical(), "{text} -> {stored}");
        assert_eq!(pinned_text(back), stored, "{text}: not a fixed point");
        assert!(
            !is_mismatch(false, &stored, Some(address)),
            "{text}: the pin itself"
        );
        assert!(stored.len() <= 45, "{stored}");
        assert_eq!(stored, stored.to_ascii_lowercase(), "{stored}");
    }
}

/// A pin text that is no address, however it was written, is never a mismatch (never written by
/// the hub: only a direct database edit makes one) and never panics.
#[test]
fn a_pin_that_is_not_an_address_never_decides_anything() {
    for bad in [
        "",
        " ",
        "unknown",
        "203.0.113",
        "203.0.113.256",
        "203.000.113.050",
        "203.0.113.50/24",
        "203.0.113.50, 198.51.100.9",
        "fe80::1%eth0",
        "[::1",
        "::1]",
        "0x7f000001",
        "２０３.0.113.50",
        "203.0.113.50\0",
    ] {
        assert!(!is_mismatch(false, bad, ip("198.51.100.9")), "{bad:?}");
        assert!(!is_mismatch(false, bad, None), "{bad:?}");
    }
    let long = "1".repeat(5000);
    assert!(!is_mismatch(false, &long, ip("198.51.100.9")));
}

fn row(id: u32, name: &str, cluster: &str, owner: &str) -> AdminServerRow {
    AdminServerRow {
        id: format!("{id:08}"),
        name: name.to_string(),
        alias: None,
        hostname: None,
        os: None,
        cluster_id: String::new(),
        cluster_name: cluster.to_string(),
        owner_id: String::new(),
        owner_email: owner.to_string(),
        platform_paused: false,
        ip_stick_mode: true,
        ingest_mode: "Active".to_string(),
        active_license_level: None,
        active_license_id: None,
        license_days_remaining: None,
        active_ssh_session: false,
        active_vnc_session: false,
        pinned_ip: None,
        ip_mismatch_ignored: false,
        created_at: String::new(),
    }
}

fn every_sort() -> Vec<AdminServerSort> {
    let mut all = Vec::new();
    for key in [SortKey::Customer, SortKey::Cluster, SortKey::Name] {
        for order in [SortOrder::Asc, SortOrder::Desc] {
            all.push(AdminServerSort { key, order });
        }
    }
    all
}

/// A small deterministic generator (no new dependency).
fn next(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *state >> 33
}

/// The comparator is a strict total order whatever the data: input order never matters,
/// ties are the name then the id, and the direction reverses only the primary key.
#[test]
fn the_comparator_is_a_total_order_that_input_order_cannot_change() {
    let words = ["a", "B", "b", "Ä", "_", "x", "x", "m", ""];
    let mut state = 7;
    let mut rows = Vec::new();
    for id in 0..60u32 {
        let pick = |state: &mut u64| words[(next(state) % words.len() as u64) as usize];
        let (n, c, o) = (pick(&mut state), pick(&mut state), pick(&mut state));
        rows.push(row(id, n, c, &format!("{o}@x")));
    }
    for sort in every_sort() {
        let mut reference: Vec<&AdminServerRow> = rows.iter().collect();
        reference.sort_by(|a, b| sort.compare(a, b));
        let reference: Vec<&str> = reference.iter().map(|r| r.id.as_str()).collect();
        // a few shuffles (Fisher-Yates over the generator) give the same list
        for _ in 0..5 {
            let mut shuffled: Vec<&AdminServerRow> = rows.iter().collect();
            for i in (1..shuffled.len()).rev() {
                let j = (next(&mut state) % (i as u64 + 1)) as usize;
                shuffled.swap(i, j);
            }
            shuffled.sort_by(|a, b| sort.compare(a, b));
            let got: Vec<&str> = shuffled.iter().map(|r| r.id.as_str()).collect();
            assert_eq!(got, reference, "{sort:?}");
        }
        // strict: no two different rows compare equal, and the order is antisymmetric
        for a in &rows {
            for b in &rows {
                let ab = sort.compare(a, b);
                assert_eq!(ab, sort.compare(b, a).reverse(), "{sort:?}");
                assert_eq!(ab == Ordering::Equal, a.id == b.id, "{sort:?}");
            }
        }
    }
    // descending reverses the primary key only: rows with an equal primary key keep the same
    // (name, id) order in both directions
    for key in [SortKey::Customer, SortKey::Cluster] {
        let asc = AdminServerSort {
            key,
            order: SortOrder::Asc,
        };
        let desc = AdminServerSort {
            key,
            order: SortOrder::Desc,
        };
        for a in &rows {
            for b in &rows {
                let primary = |r: &AdminServerRow| match key {
                    SortKey::Customer => r.owner_email.clone(),
                    _ => r.cluster_name.clone(),
                };
                if primary(a) == primary(b) {
                    assert_eq!(asc.compare(a, b), desc.compare(a, b), "{key:?}");
                } else {
                    assert_eq!(asc.compare(a, b), desc.compare(a, b).reverse(), "{key:?}");
                }
            }
        }
    }
}

/// DOCUMENTED (TESTING.md): the in-memory store compares bytes. 'B' < 'a' < 'Ä'. The database
/// orders by its collation; `qa_vezha1::the_database_orders_case_and_accents_like_the_in_memory_comparator`
/// compares the two over a real database.
#[test]
fn the_in_memory_customer_order_is_bytewise() {
    let rows = [
        row(1, "s", "c", "a@x"),
        row(2, "s", "c", "Ä@x"),
        row(3, "s", "c", "B@x"),
    ];
    let sort = AdminServerSort {
        key: SortKey::Customer,
        order: SortOrder::Asc,
    };
    let mut sorted: Vec<&AdminServerRow> = rows.iter().collect();
    sorted.sort_by(|a, b| sort.compare(a, b));
    let emails: Vec<&str> = sorted.iter().map(|r| r.owner_email.as_str()).collect();
    assert_eq!(emails, ["B@x", "a@x", "Ä@x"]);
}

/// The six clauses are fixed text built from identifiers only: nothing in them can carry a value.
///
/// FLIPPED ROW (run 3, F9): `sort=name` orders by what the column shows, so the clauses now hold
/// ONE function call, the exact literal expression `COALESCE(s.alias, s.name)` (identifiers
/// only, no value). The test removes that one literal and holds the rest to the former rules, so
/// parentheses stay forbidden everywhere else (a second call, a cast, a sub-select).
#[test]
fn the_six_order_by_clauses_are_identifiers_commas_and_two_keywords_only() {
    const DISPLAYED_NAME: &str = "COALESCE(s.alias, s.name)";
    let mut seen = std::collections::BTreeSet::new();
    for sort in every_sort() {
        let sql = sort.order_by_sql();
        seen.insert(sql);
        assert!(
            sql.matches(DISPLAYED_NAME).count() <= 1,
            "{sql}: the displayed name appears at most once"
        );
        let rest = sql.replace(DISPLAYED_NAME, "s.displayed");
        assert!(
            rest.chars()
                .all(|c| c.is_ascii_alphanumeric() || " ,._".contains(c)),
            "{sql}"
        );
        for forbidden in [
            "$", "'", "\"", ";", "--", "/*", "(", ")", "NULLS", "LIMIT", "COLLATE",
        ] {
            assert!(!rest.contains(forbidden), "{sql}: {forbidden}");
        }
        // the id comes last and ascending: the order is total
        assert!(sql.ends_with("s.id ASC"), "{sql}");
    }
    assert_eq!(seen.len(), 6);
}
