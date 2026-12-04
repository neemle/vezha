//! The format of an SNMP definition and the four MIB profiles of the catalog (VEZHA-208 S4b): the
//! definition's accepted and refused shapes, and each profile run against a fake device whose MIB is
//! written from the public RFC text the profile cites, with the values the points must have, the
//! errors a device can give, and the caps that hold on a big device.
//!
//! The OID lists below (`*_OIDS`) are a SECOND copy of what each profile reads, typed from the cited
//! standard's tables and compared with the profile's text: a typo in either is a red test.

use std::collections::BTreeMap;
use std::time::Instant;

use super::message::{Value, VarBind};
use super::source::SnmpSource;
use super::source_tests::RunRows;
use super::testkit::*;
use crate::adapters::declarative::catalog::{self, descriptors, BUILTIN};
use crate::adapters::declarative::definition::{Definition, SourceDef};
use crate::adapters::declarative::emit::Emitter;
use crate::adapters::declarative::pack::policy::check_definition;
use crate::adapters::declarative::sources::{Source, SourceError};
use crate::adapters::declarative::testkit::{row, try_plan, value_of};

pub const PROFILES: [&str; 4] = [
    "snmp_host_resources",
    "snmp_if_mib",
    "snmp_system",
    "snmp_ucd_snmp",
];

fn text(id: &str) -> &'static str {
    BUILTIN.iter().find(|(i, _)| *i == id).unwrap().1
}

fn def(id: &str) -> Definition {
    Definition::from_toml(text(id)).unwrap_or_else(|e| panic!("{id}: {e}"))
}

// ---- the format ----------------------------------------------------------------------------------------------

fn def_text(source: &str, metrics: &str) -> String {
    format!(
        "schema = 1\nid = \"snmp_t\"\nname = \"t\"\ncategory = \"test\"\n[source]\nkind = \"snmp\"\n{source}\n{metrics}\n"
    )
}

const TABLES: &str = "[source.tables.t]\nindex_label = \"idx\"\n";

#[test]
fn what_an_snmp_definition_may_say() {
    let ok: Vec<(&str, String)> = vec![
        (
            "a scalar",
            def_text("", "[metrics.a]\nexpr = \"get 1.3.6.1.2.1.1.3.0\""),
        ),
        (
            "a scalar with a leading dot",
            def_text("", "[metrics.a]\nexpr = \"get .1.3.6.1.2.1.1.3.0\""),
        ),
        (
            "scaled",
            def_text(
                "",
                "[metrics.a]\nexpr = \"get 1.3.6.1.2.1.1.3.0 scale 0.01\"",
            ),
        ),
        (
            "a negative scale",
            def_text("", "[metrics.a]\nexpr = \"get 1.3.6.1.2.1.1.3.0 scale -1\""),
        ),
        (
            "a rate",
            def_text(
                "",
                "[metrics.a]\nkind = \"rate\"\nexpr = \"get 1.3.6.1.2.1.11.1.0\"",
            ),
        ),
        (
            "a counter",
            def_text(
                "",
                "[metrics.a]\nkind = \"counter\"\nexpr = \"get 1.3.6.1.2.1.11.1.0\"",
            ),
        ),
        (
            "a map",
            def_text(
                "",
                "[metrics.a]\nexpr = \"get 1.3.6.1.2.1.1.7.0 map 1=1,2=0,*=-1\"",
            ),
        ),
        (
            "text",
            def_text(
                "",
                "[metrics.a]\nexpr = \"get 1.3.6.1.4.1.2021.10.1.3.1 text\"",
            ),
        ),
        (
            "info",
            def_text(
                "",
                "[metrics.a]\nexpr = \"get 1.3.6.1.2.1.1.1.0 info descr\"",
            ),
        ),
        (
            "words in any order",
            def_text(
                "",
                "[metrics.a]\nexpr = \"get 1.3.6.1.2.1.1.7.0 map 1=1 scale 2\"",
            ),
        ),
        (
            "a table column",
            def_text(TABLES, "[metrics.a]\nexpr = \"col t 1.3.6.1.2.1.2.2.1.10\""),
        ),
        (
            "a table with a name column",
            def_text(
                "[source.tables.t]\nname_oid = \"1.3.6.1.2.1.2.2.1.2\"\nname_label = \"descr\"",
                "[metrics.a]\nexpr = \"col t 1.3.6.1.2.1.2.2.1.10\"",
            ),
        ),
        (
            "the limits at their edges",
            def_text(
                "max_repetitions = 50\nmax_varbinds = 5000\nmax_rows = 1000",
                "[metrics.a]\nexpr = \"get 1.3.6.1.2.1.1.3.0\"",
            ),
        ),
        (
            "the limits at their lows",
            def_text(
                "max_repetitions = 1\nmax_varbinds = 1\nmax_rows = 1",
                "[metrics.a]\nexpr = \"get 1.3.6.1.2.1.1.3.0\"",
            ),
        ),
    ];
    for (what, t) in ok {
        Definition::from_toml(&t).unwrap_or_else(|e| panic!("{what}: {e}"));
    }
}

#[test]
fn what_an_snmp_definition_may_not_say() {
    // a table is declared only for an expr that reads one (an unused table is an error of its own, and
    // would make every other case fail for that reason)
    let g = |expr: &str| {
        let source = if expr.starts_with("col t ") {
            TABLES
        } else {
            ""
        };
        def_text(source, &format!("[metrics.a]\nexpr = \"{expr}\""))
    };
    let mut bad: Vec<(String, String)> = Vec::new();
    for expr in [
        "",
        "get",
        "get 1",
        "get 1.3.6.1.2.1.1.3.0.x",
        "get x",
        "get 1.3.6.1.2.1.1.3.0 extra",
        "walk 1.3.6.1.2.1",
        "set 1.3.6.1.2.1.1.5.0",
        "col",
        "col t",
        "col t 1",
        "col T 1.3.6.1.2.1.2.2.1.10",
        "col nope 1.3.6.1.2.1.2.2.1.10",
        "col t 1.3.6.1.2.1.2.2.1.10 col t 1.3.6.1.2.1.2.2.1.11",
        "get 1.3.6.1.2.1.1.3.0 scale",
        "get 1.3.6.1.2.1.1.3.0 scale 0",
        "get 1.3.6.1.2.1.1.3.0 scale nan",
        "get 1.3.6.1.2.1.1.3.0 scale inf",
        "get 1.3.6.1.2.1.1.3.0 scale 1e13",
        "get 1.3.6.1.2.1.1.3.0 scale 1e-13",
        "get 1.3.6.1.2.1.1.3.0 scale abc",
        "get 1.3.6.1.2.1.1.3.0 scale 2 scale 3",
        "get 1.3.6.1.2.1.1.3.0 map",
        "get 1.3.6.1.2.1.1.3.0 map 1",
        "get 1.3.6.1.2.1.1.3.0 map 1=x",
        "get 1.3.6.1.2.1.1.3.0 map x=1",
        "get 1.3.6.1.2.1.1.3.0 map 1=1,1=2",
        "get 1.3.6.1.2.1.1.3.0 map *=1,*=2",
        "get 1.3.6.1.2.1.1.3.0 map 1=nan",
        "get 1.3.6.1.2.1.1.3.0 map 1=1,",
        "get 1.3.6.1.2.1.1.3.0 map 1=1 text",
        "get 1.3.6.1.2.1.1.3.0 info",
        "get 1.3.6.1.2.1.1.3.0 info instance",
        "get 1.3.6.1.2.1.1.3.0 info token",
        "get 1.3.6.1.2.1.1.3.0 info Bad-Label",
        "get 1.3.6.1.2.1.1.3.0 info 9a",
        "get 1.3.6.1.2.1.1.3.0 info a scale 2",
        "get 1.3.6.1.2.1.1.3.0 info a text",
        "get 1.3.6.1.2.1.1.3.0 info a map 1=1",
        "get 1.3.6.1.2.1.1.3.0 text text",
    ] {
        bad.push((format!("expr `{expr}`"), g(expr)));
    }
    let many_pairs: String = (0..40)
        .map(|i| format!("{i}={i}"))
        .collect::<Vec<_>>()
        .join(",");
    bad.push((
        "33 map entries".into(),
        g(&format!("get 1.3.6.1.2.1.1.3.0 map {many_pairs}")),
    ));
    let long_oid = vec!["1"; 130].join(".");
    bad.push((
        "an OID of 130 sub-identifiers".into(),
        g(&format!("get {long_oid}")),
    ));
    for (what, source, metric) in [
        ("max_repetitions 0", "max_repetitions = 0", "expr = \"get 1.3.6.1.2.1.1.3.0\""),
        ("max_repetitions 51", "max_repetitions = 51", "expr = \"get 1.3.6.1.2.1.1.3.0\""),
        ("max_varbinds 0", "max_varbinds = 0", "expr = \"get 1.3.6.1.2.1.1.3.0\""),
        ("max_varbinds 5001", "max_varbinds = 5001", "expr = \"get 1.3.6.1.2.1.1.3.0\""),
        ("max_rows 0", "max_rows = 0", "expr = \"get 1.3.6.1.2.1.1.3.0\""),
        ("max_rows 1001", "max_rows = 1001", "expr = \"get 1.3.6.1.2.1.1.3.0\""),
        ("max_rows negative", "max_rows = -1", "expr = \"get 1.3.6.1.2.1.1.3.0\""),
        ("an unused table", TABLES, "expr = \"get 1.3.6.1.2.1.1.3.0\""),
        ("a table whose index label is instance", "[source.tables.t]\nindex_label = \"instance\"", "expr = \"col t 1.3.6.1.2.1.2.2.1.10\""),
        ("a table whose index label is a credential", "[source.tables.t]\nindex_label = \"password\"", "expr = \"col t 1.3.6.1.2.1.2.2.1.10\""),
        ("a name_oid with no label", "[source.tables.t]\nname_oid = \"1.3.6.1.2.1.2.2.1.2\"", "expr = \"col t 1.3.6.1.2.1.2.2.1.10\""),
        ("a name_label with no oid", "[source.tables.t]\nname_label = \"n\"", "expr = \"col t 1.3.6.1.2.1.2.2.1.10\""),
        ("a name_label that is the index label", "[source.tables.t]\nindex_label = \"n\"\nname_oid = \"1.3.6.1.2.1.2.2.1.2\"\nname_label = \"n\"", "expr = \"col t 1.3.6.1.2.1.2.2.1.10\""),
        ("a bad name_oid", "[source.tables.t]\nname_oid = \"x\"\nname_label = \"n\"", "expr = \"col t 1.3.6.1.2.1.2.2.1.10\""),
        ("an unknown table key", "[source.tables.t]\nwalk = true", "expr = \"col t 1.3.6.1.2.1.2.2.1.10\""),
        ("a table name in capitals", "[source.tables.T]\nindex_label = \"i\"", "expr = \"col T 1.3.6.1.2.1.2.2.1.10\""),
        ("labels on a metric", TABLES, "expr = \"col t 1.3.6.1.2.1.2.2.1.10\"\nlabels = [\"x\"]"),
        ("labels as a map on a metric", TABLES, "expr = \"col t 1.3.6.1.2.1.2.2.1.10\"\nlabels = { x = \"y\" }"),
        ("a rate with a map", TABLES, "kind = \"rate\"\nexpr = \"col t 1.3.6.1.2.1.2.2.1.10 map 1=1\""),
        ("a rate with text", TABLES, "kind = \"rate\"\nexpr = \"col t 1.3.6.1.2.1.2.2.1.10 text\""),
        ("a rate of an info", "", "kind = \"rate\"\nexpr = \"get 1.3.6.1.2.1.1.1.0 info d\""),
        ("a counter of an info", "", "kind = \"counter\"\nexpr = \"get 1.3.6.1.2.1.1.1.0 info d\""),
    ] {
        bad.push((
            what.to_string(),
            def_text(source, &format!("[metrics.a]\n{metric}")),
        ));
    }
    // the table of a metric that the source does not declare, and a source key that does not exist
    bad.push((
        "an unknown source key".into(),
        def_text(
            "walk = true",
            "[metrics.a]\nexpr = \"get 1.3.6.1.2.1.1.3.0\"",
        ),
    ));
    bad.push(("more than 16 tables".into(), {
        let tables: String = (0..17)
            .map(|i| format!("[source.tables.t{i}]\nindex_label = \"i\"\n"))
            .collect();
        let metrics: String = (0..17)
            .map(|i| format!("[metrics.m{i}]\nexpr = \"col t{i} 1.3.6.1.2.1.2.2.1.10\"\n"))
            .collect();
        def_text(&tables, &metrics)
    }));
    for (what, t) in bad {
        let e = Definition::from_toml(&t)
            .err()
            .unwrap_or_else(|| panic!("{what} was accepted"));
        // refused for its own reason, not because a table nobody reads was declared beside it
        if !what.contains("unused table") && !what.contains("16 tables") {
            assert!(!e.0.contains("is read by no metric"), "{what}: {}", e.0);
        }
    }
}

#[test]
fn the_errors_of_a_definition_never_quote_its_values() {
    let e = Definition::from_toml(&def_text("", "[metrics.a]\nexpr = \"get hunter2-oid\""))
        .unwrap_err();
    assert!(!e.0.contains("hunter2"), "{}", e.0);
}

// ---- the four profiles -----------------------------------------------------------------------------------------

#[test]
fn the_four_profiles_are_in_the_catalog_valid_disabled_and_without_an_address() {
    let ids: Vec<&str> = BUILTIN
        .iter()
        .map(|(i, _)| *i)
        .filter(|i| i.starts_with("snmp_"))
        .collect();
    assert_eq!(ids, PROFILES.to_vec());
    let (defs, bad) = catalog::definitions();
    assert!(bad.is_empty(), "{bad:?}");
    for id in PROFILES {
        let d = def(id);
        assert!(matches!(d.source, SourceDef::Snmp { .. }), "{id}");
        assert_eq!(d.id, id);
        assert!(defs.iter().any(|x| x.id == id));
        let table: toml::Table = text(id).parse().unwrap();
        for key in [
            "target",
            "targets",
            "address",
            "community",
            "community_file",
            "snmp",
            "auth",
            "enabled",
            "listen",
        ] {
            assert!(!table.contains_key(key), "{id} has `{key}`");
        }
        let src = table["source"].as_table().unwrap();
        for key in src.keys() {
            assert!(
                [
                    "kind",
                    "max_repetitions",
                    "max_varbinds",
                    "max_rows",
                    "tables"
                ]
                .contains(&key.as_str()),
                "{id}: source key {key}"
            );
        }
        // no address of a device anywhere in the file: no dotted quad that is not an OID
        for line in text(id).lines() {
            let code = line.split('#').next().unwrap_or("");
            for word in code.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
                let parts: Vec<&str> = word.split('.').collect();
                if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
                    panic!("{id}: `{word}` looks like an address: {line}");
                }
            }
        }
        // the budget holds a series of every metric, the interval is not under the default minimum
        assert!(d.series_budget() >= d.metrics.len(), "{id}");
        assert!(d.interval_secs() >= 10, "{id}");
        // a signed pack may carry it: the policy of S3 accepts it
        assert!(
            check_definition(&format!("{id}.toml"), &d, 1).is_ok(),
            "{id}"
        );
    }
}

#[test]
fn every_profile_cites_the_public_standard_it_was_written_from() {
    for (id, cites) in [
        ("snmp_if_mib", "https://www.rfc-editor.org/rfc/rfc2863"),
        (
            "snmp_host_resources",
            "https://www.rfc-editor.org/rfc/rfc2790",
        ),
        ("snmp_system", "https://www.rfc-editor.org/rfc/rfc3418"),
        ("snmp_ucd_snmp", "UCD-SNMP-MIB"),
    ] {
        let header: String = text(id)
            .lines()
            .take_while(|l| l.starts_with('#') || l.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(header.contains(cites), "{id}");
        assert!(header.contains("Source (public documentation)"), "{id}");
        assert!(header.contains("DATA ONLY"), "{id}");
        // clean room: no vendor or monitoring-product text
        let lower = header.to_ascii_lowercase();
        for banned in [
            "netdata", "librenms", "zabbix", "cisco", "juniper", "huawei", "mikrotik",
        ] {
            assert!(!lower.contains(banned), "{id} names {banned}");
        }
    }
    // the section of the RFC is named where the module is
    assert!(text("snmp_if_mib").contains("section 6"));
    assert!(text("snmp_host_resources").contains("section 4"));
    assert!(text("snmp_system").contains("section 2"));
    assert!(text("snmp_system").contains("system group"));
}

fn oids_of(id: &str) -> BTreeMap<String, String> {
    let d = def(id);
    d.metrics
        .iter()
        .map(|(name, m)| {
            let words: Vec<&str> = m.expr.split_whitespace().collect();
            let at = if words[0] == "get" { 1 } else { 2 };
            (name.clone(), words[at].to_string())
        })
        .collect()
}

fn expect_oids(id: &str, expected: &[(&str, &str)]) {
    let have = oids_of(id);
    let want: BTreeMap<String, String> = expected
        .iter()
        .map(|(n, o)| (n.to_string(), o.to_string()))
        .collect();
    assert_eq!(have, want, "{id}");
}

#[test]
fn the_oids_of_the_profiles_are_the_ones_of_the_standards() {
    // RFC 2863: ifEntry 1.3.6.1.2.1.2.2.1 (ifAdminStatus 7, ifOperStatus 8, ifInDiscards 13, ifInErrors 14,
    // ifOutDiscards 19, ifOutErrors 20); ifXEntry 1.3.6.1.2.1.31.1.1.1 (ifHCInOctets 6, ifHCInUcastPkts 7,
    // ifHCOutOctets 10, ifHCOutUcastPkts 11, ifHighSpeed 15)
    expect_oids(
        "snmp_if_mib",
        &[
            ("if_in_bytes_per_s", "1.3.6.1.2.1.31.1.1.1.6"),
            ("if_out_bytes_per_s", "1.3.6.1.2.1.31.1.1.1.10"),
            ("if_in_packets_per_s", "1.3.6.1.2.1.31.1.1.1.7"),
            ("if_out_packets_per_s", "1.3.6.1.2.1.31.1.1.1.11"),
            ("if_in_errors_per_s", "1.3.6.1.2.1.2.2.1.14"),
            ("if_out_errors_per_s", "1.3.6.1.2.1.2.2.1.20"),
            ("if_in_discards_per_s", "1.3.6.1.2.1.2.2.1.13"),
            ("if_out_discards_per_s", "1.3.6.1.2.1.2.2.1.19"),
            ("if_oper_status", "1.3.6.1.2.1.2.2.1.8"),
            ("if_up", "1.3.6.1.2.1.2.2.1.8"),
            ("if_admin_up", "1.3.6.1.2.1.2.2.1.7"),
            ("if_speed_bits_per_s", "1.3.6.1.2.1.31.1.1.1.15"),
        ],
    );
    // RFC 2790: host 1.3.6.1.2.1.25
    expect_oids(
        "snmp_host_resources",
        &[
            ("system_uptime_s", "1.3.6.1.2.1.25.1.1.0"),
            ("system_users", "1.3.6.1.2.1.25.1.5.0"),
            ("system_processes", "1.3.6.1.2.1.25.1.6.0"),
            ("system_max_processes", "1.3.6.1.2.1.25.1.7.0"),
            ("memory_size_bytes", "1.3.6.1.2.1.25.2.2.0"),
            ("cpu_load_percent", "1.3.6.1.2.1.25.3.3.1.2"),
            ("storage_unit_bytes", "1.3.6.1.2.1.25.2.3.1.4"),
            ("storage_size_units", "1.3.6.1.2.1.25.2.3.1.5"),
            ("storage_used_units", "1.3.6.1.2.1.25.2.3.1.6"),
            ("storage_failures_per_s", "1.3.6.1.2.1.25.2.3.1.7"),
        ],
    );
    // RFC 3418: system 1.3.6.1.2.1.1, snmp 1.3.6.1.2.1.11
    expect_oids(
        "snmp_system",
        &[
            ("uptime_s", "1.3.6.1.2.1.1.3.0"),
            ("in_packets_per_s", "1.3.6.1.2.1.11.1.0"),
            ("bad_community_per_s", "1.3.6.1.2.1.11.4.0"),
            ("descr_info", "1.3.6.1.2.1.1.1.0"),
            ("name_info", "1.3.6.1.2.1.1.5.0"),
            ("object_id_info", "1.3.6.1.2.1.1.2.0"),
        ],
    );
    // UCD-SNMP-MIB: ucdavis 1.3.6.1.4.1.2021
    expect_oids(
        "snmp_ucd_snmp",
        &[
            ("load", "1.3.6.1.4.1.2021.10.1.3"),
            ("mem_total_bytes", "1.3.6.1.4.1.2021.4.5.0"),
            ("mem_available_bytes", "1.3.6.1.4.1.2021.4.6.0"),
            ("mem_buffer_bytes", "1.3.6.1.4.1.2021.4.14.0"),
            ("mem_cached_bytes", "1.3.6.1.4.1.2021.4.15.0"),
            ("swap_total_bytes", "1.3.6.1.4.1.2021.4.3.0"),
            ("swap_available_bytes", "1.3.6.1.4.1.2021.4.4.0"),
            ("disk_total_bytes", "1.3.6.1.4.1.2021.9.1.6"),
            ("disk_used_bytes", "1.3.6.1.4.1.2021.9.1.8"),
            ("disk_used_percent", "1.3.6.1.4.1.2021.9.1.9"),
            ("disk_inodes_used_percent", "1.3.6.1.4.1.2021.9.1.10"),
            ("cpu_user_ticks_per_s", "1.3.6.1.4.1.2021.11.50.0"),
            ("cpu_nice_ticks_per_s", "1.3.6.1.4.1.2021.11.51.0"),
            ("cpu_system_ticks_per_s", "1.3.6.1.4.1.2021.11.52.0"),
            ("cpu_idle_ticks_per_s", "1.3.6.1.4.1.2021.11.53.0"),
            ("cpu_wait_ticks_per_s", "1.3.6.1.4.1.2021.11.54.0"),
            ("interrupts_per_s", "1.3.6.1.4.1.2021.11.59.0"),
            ("context_switches_per_s", "1.3.6.1.4.1.2021.11.60.0"),
        ],
    );
}

#[test]
fn the_descriptors_of_the_profiles_list_the_labels_a_table_gives() {
    let entries = descriptors::builtin_entries();
    let entry = |id: &str| {
        entries
            .iter()
            .find(|e| e.id == id)
            .unwrap_or_else(|| panic!("{id}"))
    };
    let m = |e: &descriptors::CatalogEntry, name: &str| {
        e.metrics.iter().find(|m| m.name == name).unwrap().clone()
    };
    let e = entry("snmp_if_mib");
    assert_eq!(e.source, "snmp");
    let m1 = m(e, "if_in_bytes_per_s");
    assert_eq!(m1.key, "app.snmp_if_mib.if_in_bytes_per_s");
    assert_eq!((m1.kind, m1.unit.as_str()), ("rate", "bytes/s"));
    assert_eq!(m1.labels, vec!["ifindex", "ifname", "instance"]);
    let e = entry("snmp_system");
    assert_eq!(m(e, "uptime_s").labels, vec!["instance"]);
    assert_eq!(m(e, "descr_info").labels, vec!["descr", "instance"]);
    assert_eq!(m(e, "name_info").labels, vec!["instance", "sysname"]);
    let e = entry("snmp_ucd_snmp");
    assert_eq!(m(e, "load").labels, vec!["instance", "la", "window"]);
    assert_eq!(
        m(e, "disk_used_percent").labels,
        vec!["disk", "instance", "path"]
    );
    let e = entry("snmp_host_resources");
    assert_eq!(m(e, "cpu_load_percent").labels, vec!["device", "instance"]);
    assert_eq!(
        m(e, "storage_size_units").labels,
        vec!["descr", "instance", "storage"]
    );
    // and the JSON export carries them
    let json = descriptors::export_json(&entries);
    assert!(json.contains("\"source\": \"snmp\"") && json.contains("snmp_ucd_snmp"));
}

// ---- fake devices -----------------------------------------------------------------------------------------------

pub struct Device {
    pub agent: FakeAgent,
    pub mib: std::sync::Arc<std::sync::Mutex<Mib>>,
    pub source: SnmpSource,
    pub t0: Instant,
    _dir: tempfile::TempDir,
}

impl Device {
    pub fn new(id: &str, mib: Mib) -> Device {
        let dir = tempfile::tempdir().unwrap();
        let file = community_file(dir.path(), "lab-community");
        let responder = Responder::new(mib, "lab-community");
        let handle = std::sync::Arc::clone(&responder.mib);
        let agent = FakeAgent::serving(responder);
        let plan = try_plan("inst", text(id), &binding_toml(agent.addr, &file, ""))
            .unwrap_or_else(|e| panic!("{id}: {e}"));
        let source = SnmpSource::new(&plan).unwrap_or_else(|e| panic!("{id}: {e}"));
        Device {
            agent,
            mib: handle,
            source,
            t0: Instant::now(),
            _dir: dir,
        }
    }

    pub fn run(&self, id: &str, secs: u64) -> RunRows {
        let (r, em) = self.run_em(id, secs);
        let mut rows: Vec<_> = em.into_points().iter().map(row).collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        (r, rows)
    }

    pub fn run_em(&self, id: &str, secs: u64) -> (Result<(), SourceError>, Emitter) {
        let d = def(id);
        let mut em = Emitter::new(id, "inst", d.series_budget() + 3);
        let r = self
            .source
            .run(&mut em, self.t0 + std::time::Duration::from_secs(secs));
        (r, em)
    }
}

fn near(a: Option<f64>, b: f64) {
    let a = a.unwrap_or_else(|| panic!("no value, wanted {b}"));
    assert!((a - b).abs() < 1e-6 * b.abs().max(1.0), "{a} != {b}");
}

pub fn system_mib() -> Mib {
    Mib::new()
        .with(
            "1.3.6.1.2.1.1.1.0",
            s("Linux core-sw1 5.15.0 #1 SMP x86_64"),
        )
        .with(
            "1.3.6.1.2.1.1.2.0",
            Value::ObjectId(oid("1.3.6.1.4.1.8072.3.2.10")),
        )
        .with("1.3.6.1.2.1.1.3.0", Value::TimeTicks(8_640_000))
        .with("1.3.6.1.2.1.1.5.0", s("core-sw1"))
        .with("1.3.6.1.2.1.11.1.0", Value::Counter32(1000))
        .with("1.3.6.1.2.1.11.4.0", Value::Counter32(0))
}

#[test]
fn snmp_system_reads_uptime_identity_and_agent_counters() {
    let dev = Device::new("snmp_system", system_mib());
    let (r, rows) = dev.run("snmp_system", 0);
    assert_eq!(r, Ok(()));
    near(value_of(&rows, "app.snmp_system.uptime_s", ""), 86_400.0);
    near(
        value_of(
            &rows,
            "app.snmp_system.descr_info",
            "descr=Linux core-sw1 5.15.0 #1 SMP x86_64",
        ),
        1.0,
    );
    near(
        value_of(&rows, "app.snmp_system.name_info", "sysname=core-sw1"),
        1.0,
    );
    near(
        value_of(
            &rows,
            "app.snmp_system.object_id_info",
            "object_id=1.3.6.1.4.1.8072.3.2.10",
        ),
        1.0,
    );
    assert_eq!(
        value_of(&rows, "app.snmp_system.in_packets_per_s", ""),
        None,
        "no rate on the first run"
    );
    dev.mib
        .lock()
        .unwrap()
        .set("1.3.6.1.2.1.11.1.0", Value::Counter32(1300));
    dev.mib
        .lock()
        .unwrap()
        .set("1.3.6.1.2.1.11.4.0", Value::Counter32(6));
    let (_, rows) = dev.run("snmp_system", 30);
    near(
        value_of(&rows, "app.snmp_system.in_packets_per_s", ""),
        10.0,
    );
    near(
        value_of(&rows, "app.snmp_system.bad_community_per_s", ""),
        0.2,
    );
    // up, collect_ms and dropped_series are the collector's own points: not here (the source's emitter)
    assert!(rows
        .iter()
        .all(|(k, _, _)| k.starts_with("app.snmp_system.")));
}

#[test]
fn snmp_system_on_a_device_that_has_only_some_of_it() {
    let mib = Mib::new().with("1.3.6.1.2.1.1.3.0", Value::TimeTicks(100));
    let dev = Device::new("snmp_system", mib);
    let (r, rows) = dev.run("snmp_system", 0);
    assert_eq!(r, Ok(()));
    assert_eq!(rows.len(), 1);
    near(value_of(&rows, "app.snmp_system.uptime_s", ""), 1.0);
}

pub fn if_mib(n: u32, with_x: bool) -> Mib {
    let mut m = Mib::new();
    for i in 1..=n {
        let name = format!("Gi0/{i}");
        m.set(&format!("1.3.6.1.2.1.2.2.1.7.{i}"), Value::Integer(1));
        m.set(
            &format!("1.3.6.1.2.1.2.2.1.8.{i}"),
            Value::Integer(if i == 2 { 2 } else { 1 }),
        );
        m.set(
            &format!("1.3.6.1.2.1.2.2.1.13.{i}"),
            Value::Counter32(100 * i),
        );
        m.set(
            &format!("1.3.6.1.2.1.2.2.1.14.{i}"),
            Value::Counter32(10 * i),
        );
        m.set(
            &format!("1.3.6.1.2.1.2.2.1.19.{i}"),
            Value::Counter32(5 * i),
        );
        m.set(&format!("1.3.6.1.2.1.2.2.1.20.{i}"), Value::Counter32(i));
        if with_x {
            m.set(&format!("1.3.6.1.2.1.31.1.1.1.1.{i}"), s(&name));
            m.set(
                &format!("1.3.6.1.2.1.31.1.1.1.6.{i}"),
                Value::Counter64(u64::from(i) * 10_000_000_000),
            );
            m.set(
                &format!("1.3.6.1.2.1.31.1.1.1.7.{i}"),
                Value::Counter64(u64::from(i) * 1_000_000),
            );
            m.set(
                &format!("1.3.6.1.2.1.31.1.1.1.10.{i}"),
                Value::Counter64(u64::from(i) * 20_000_000_000),
            );
            m.set(
                &format!("1.3.6.1.2.1.31.1.1.1.11.{i}"),
                Value::Counter64(u64::from(i) * 2_000_000),
            );
            m.set(
                &format!("1.3.6.1.2.1.31.1.1.1.15.{i}"),
                Value::Gauge32(1000),
            );
        }
    }
    m
}

#[test]
fn snmp_if_mib_reads_traffic_errors_state_and_speed_per_interface() {
    let dev = Device::new("snmp_if_mib", if_mib(3, true));
    let (r, rows) = dev.run("snmp_if_mib", 0);
    assert_eq!(r, Ok(()));
    let l = |i: u32| format!("ifindex={i},ifname=Gi0/{i}");
    for i in 1..=3u32 {
        near(
            value_of(&rows, "app.snmp_if_mib.if_speed_bits_per_s", &l(i)),
            1e9,
        );
        near(value_of(&rows, "app.snmp_if_mib.if_admin_up", &l(i)), 1.0);
        near(
            value_of(&rows, "app.snmp_if_mib.if_oper_status", &l(i)),
            if i == 2 { 2.0 } else { 1.0 },
        );
        near(
            value_of(&rows, "app.snmp_if_mib.if_up", &l(i)),
            if i == 2 { 0.0 } else { 1.0 },
        );
    }
    // 12 metrics, the 8 rates have no value yet: 4 x 3 points
    assert_eq!(rows.len(), 4 * 3);
    // thirty seconds later: 64-bit octets, 32-bit errors
    {
        let mut m = dev.mib.lock().unwrap();
        for i in 1..=3u64 {
            m.set(
                &format!("1.3.6.1.2.1.31.1.1.1.6.{i}"),
                Value::Counter64(i * 10_000_000_000 + i * 3_000_000_000),
            );
            m.set(
                &format!("1.3.6.1.2.1.31.1.1.1.10.{i}"),
                Value::Counter64(i * 20_000_000_000 + 6_000_000_000),
            );
            m.set(
                &format!("1.3.6.1.2.1.31.1.1.1.7.{i}"),
                Value::Counter64(i * 1_000_000 + 30_000),
            );
            m.set(
                &format!("1.3.6.1.2.1.31.1.1.1.11.{i}"),
                Value::Counter64(i * 2_000_000 + 60_000),
            );
            m.set(
                &format!("1.3.6.1.2.1.2.2.1.14.{i}"),
                Value::Counter32(10 * i as u32 + 60),
            );
            m.set(
                &format!("1.3.6.1.2.1.2.2.1.20.{i}"),
                Value::Counter32(i as u32),
            );
            m.set(
                &format!("1.3.6.1.2.1.2.2.1.13.{i}"),
                Value::Counter32(100 * i as u32 + 3),
            );
            m.set(
                &format!("1.3.6.1.2.1.2.2.1.19.{i}"),
                Value::Counter32(5 * i as u32 + 9),
            );
        }
    }
    let (_, rows) = dev.run("snmp_if_mib", 30);
    for i in 1..=3u32 {
        near(
            value_of(&rows, "app.snmp_if_mib.if_in_bytes_per_s", &l(i)),
            f64::from(i) * 3e9 / 30.0,
        );
        near(
            value_of(&rows, "app.snmp_if_mib.if_out_bytes_per_s", &l(i)),
            6e9 / 30.0,
        );
        near(
            value_of(&rows, "app.snmp_if_mib.if_in_packets_per_s", &l(i)),
            1000.0,
        );
        near(
            value_of(&rows, "app.snmp_if_mib.if_out_packets_per_s", &l(i)),
            2000.0,
        );
        near(
            value_of(&rows, "app.snmp_if_mib.if_in_errors_per_s", &l(i)),
            2.0,
        );
        near(
            value_of(&rows, "app.snmp_if_mib.if_out_errors_per_s", &l(i)),
            0.0,
        );
        near(
            value_of(&rows, "app.snmp_if_mib.if_in_discards_per_s", &l(i)),
            0.1,
        );
        near(
            value_of(&rows, "app.snmp_if_mib.if_out_discards_per_s", &l(i)),
            0.3,
        );
    }
    assert_eq!(rows.len(), 12 * 3);
}

#[test]
fn snmp_if_mib_on_a_device_with_no_ifxtable_gives_state_and_errors_by_index() {
    let dev = Device::new("snmp_if_mib", if_mib(2, false));
    let (r, rows) = dev.run("snmp_if_mib", 0);
    assert_eq!(r, Ok(()));
    near(value_of(&rows, "app.snmp_if_mib.if_up", "ifindex=1"), 1.0);
    near(value_of(&rows, "app.snmp_if_mib.if_up", "ifindex=2"), 0.0);
    assert!(rows
        .iter()
        .all(|(k, _, _)| !k.contains("bytes") && !k.contains("speed")));
    assert!(rows.iter().all(|(_, l, _)| !l.contains("ifname")));
}

#[test]
fn snmp_if_mib_on_a_device_with_nothing_is_empty_and_not_an_error() {
    let dev = Device::new(
        "snmp_if_mib",
        Mib::new().with("1.3.6.1.2.1.1.3.0", Value::TimeTicks(1)),
    );
    let (r, rows) = dev.run("snmp_if_mib", 0);
    assert_eq!(r, Ok(()));
    assert!(rows.is_empty());
}

#[test]
fn snmp_if_mib_on_a_big_switch_is_cut_at_its_row_cap_and_its_varbind_cap() {
    let dev = Device::new("snmp_if_mib", if_mib(400, true));
    let (r, em) = dev.run_em("snmp_if_mib", 0);
    // 100 rows x 7 metrics with a value on the first run, and the cut counted once
    assert_eq!(r, Ok(()), "a table cut by max_rows is not a failure");
    assert_eq!(em.dropped, 1);
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    let ups = rows
        .iter()
        .filter(|(k, _, _)| k.ends_with(".if_up"))
        .count();
    assert_eq!(ups, 100);
    // what the device was asked: bulk requests of at most 8 columns, a few dozen of them, never a walk of 400
    let asked = dev.agent.requests();
    assert!(asked.len() < 60, "{} requests", asked.len());
    assert!(asked.iter().all(|p| p.oids.len() <= 8));
}

#[test]
fn snmp_if_mib_reads_a_huge_device_in_a_few_requests() {
    // a device with 5000 rows of one column: the row cap ends the walk long before the 2000-binding cap
    let mut m = Mib::new();
    for i in 1..=5000u32 {
        m.set(&format!("1.3.6.1.2.1.2.2.1.8.{i}"), Value::Integer(1));
    }
    let dev = Device::new("snmp_if_mib", m);
    let (r, em) = dev.run_em("snmp_if_mib", 0);
    assert_eq!(r, Ok(()));
    assert!(em.dropped >= 1);
    let asked = dev.agent.requests().len();
    assert!(asked < 100, "{asked} requests for a device of 5000 rows");
}

pub fn host_mib() -> Mib {
    let mut m = Mib::new()
        .with("1.3.6.1.2.1.25.1.1.0", Value::TimeTicks(360_000))
        .with("1.3.6.1.2.1.25.1.5.0", Value::Gauge32(3))
        .with("1.3.6.1.2.1.25.1.6.0", Value::Gauge32(212))
        .with("1.3.6.1.2.1.25.1.7.0", Value::Integer(0))
        .with("1.3.6.1.2.1.25.2.2.0", Value::Integer(16_384_000));
    for (dev, load) in [(768, 12), (769, 87)] {
        m.set(
            &format!("1.3.6.1.2.1.25.3.3.1.2.{dev}"),
            Value::Integer(load),
        );
    }
    for (i, (descr, unit, size, used)) in [
        (1, ("Physical memory", 1024, 16_384_000, 4_000_000)),
        (3, ("Virtual memory", 1024, 18_432_000, 4_100_000)),
        (31, ("/", 4096, 25_000_000, 10_000_000)),
        (32, ("/boot", 4096, 250_000, 100_000)),
    ] {
        m.set(&format!("1.3.6.1.2.1.25.2.3.1.3.{i}"), s(descr));
        m.set(&format!("1.3.6.1.2.1.25.2.3.1.4.{i}"), Value::Integer(unit));
        m.set(&format!("1.3.6.1.2.1.25.2.3.1.5.{i}"), Value::Integer(size));
        m.set(&format!("1.3.6.1.2.1.25.2.3.1.6.{i}"), Value::Integer(used));
        m.set(&format!("1.3.6.1.2.1.25.2.3.1.7.{i}"), Value::Counter32(0));
    }
    m
}

#[test]
fn snmp_host_resources_reads_processors_memory_and_storage() {
    let dev = Device::new("snmp_host_resources", host_mib());
    let (r, rows) = dev.run("snmp_host_resources", 0);
    assert_eq!(r, Ok(()));
    let k = |n: &str| format!("app.snmp_host_resources.{n}");
    near(value_of(&rows, &k("system_uptime_s"), ""), 3600.0);
    near(value_of(&rows, &k("system_users"), ""), 3.0);
    near(value_of(&rows, &k("system_processes"), ""), 212.0);
    near(value_of(&rows, &k("system_max_processes"), ""), 0.0);
    near(
        value_of(&rows, &k("memory_size_bytes"), ""),
        16_384_000.0 * 1024.0,
    );
    near(value_of(&rows, &k("cpu_load_percent"), "device=768"), 12.0);
    near(value_of(&rows, &k("cpu_load_percent"), "device=769"), 87.0);
    near(
        value_of(&rows, &k("storage_unit_bytes"), "descr=/,storage=31"),
        4096.0,
    );
    near(
        value_of(&rows, &k("storage_size_units"), "descr=/,storage=31"),
        25_000_000.0,
    );
    near(
        value_of(&rows, &k("storage_used_units"), "descr=/,storage=31"),
        10_000_000.0,
    );
    near(
        value_of(
            &rows,
            &k("storage_used_units"),
            "descr=Physical memory,storage=1",
        ),
        4_000_000.0,
    );
    near(
        value_of(&rows, &k("storage_size_units"), "descr=/boot,storage=32"),
        250_000.0,
    );
    // the same storage row's three numbers belong to one label set
    let sets: std::collections::BTreeSet<&str> = rows
        .iter()
        .filter(|(key, _, _)| key.ends_with("storage_used_units"))
        .map(|(_, l, _)| l.as_str())
        .collect();
    assert_eq!(sets.len(), 4);
}

#[test]
fn snmp_host_resources_counts_allocation_failures_as_a_rate() {
    let dev = Device::new("snmp_host_resources", host_mib());
    let _ = dev.run("snmp_host_resources", 0);
    dev.mib
        .lock()
        .unwrap()
        .set("1.3.6.1.2.1.25.2.3.1.7.31", Value::Counter32(30));
    let (_, rows) = dev.run("snmp_host_resources", 30);
    near(
        value_of(
            &rows,
            "app.snmp_host_resources.storage_failures_per_s",
            "descr=/,storage=31",
        ),
        1.0,
    );
    near(
        value_of(
            &rows,
            "app.snmp_host_resources.storage_failures_per_s",
            "descr=/boot,storage=32",
        ),
        0.0,
    );
}

pub fn ucd_mib() -> Mib {
    let mut m = Mib::new()
        .with("1.3.6.1.4.1.2021.4.3.0", Value::Integer(2_097_148))
        .with("1.3.6.1.4.1.2021.4.4.0", Value::Integer(2_000_000))
        .with("1.3.6.1.4.1.2021.4.5.0", Value::Integer(16_384_000))
        .with("1.3.6.1.4.1.2021.4.6.0", Value::Integer(9_000_000))
        .with("1.3.6.1.4.1.2021.4.14.0", Value::Integer(500_000))
        .with("1.3.6.1.4.1.2021.4.15.0", Value::Integer(3_000_000))
        .with("1.3.6.1.4.1.2021.11.50.0", Value::Counter32(1_000_000))
        .with("1.3.6.1.4.1.2021.11.51.0", Value::Counter32(100))
        .with("1.3.6.1.4.1.2021.11.52.0", Value::Counter32(500_000))
        .with("1.3.6.1.4.1.2021.11.53.0", Value::Counter32(9_000_000))
        .with("1.3.6.1.4.1.2021.11.54.0", Value::Counter32(20_000))
        .with("1.3.6.1.4.1.2021.11.59.0", Value::Counter32(77_000))
        .with("1.3.6.1.4.1.2021.11.60.0", Value::Counter32(88_000));
    for (i, (name, load)) in [
        (1, ("Load-1", "0.15")),
        (2, ("Load-5", "0.40")),
        (3, ("Load-15", "1.25")),
    ] {
        m.set(&format!("1.3.6.1.4.1.2021.10.1.2.{i}"), s(name));
        m.set(&format!("1.3.6.1.4.1.2021.10.1.3.{i}"), s(load));
        m.set(
            &format!("1.3.6.1.4.1.2021.10.1.5.{i}"),
            Value::Integer((load.parse::<f64>().unwrap() * 100.0) as i32),
        );
    }
    for (i, (path, total, used, pct, inodes)) in [
        (1, ("/", 51_474_044, 20_000_000, 41, 7)),
        (2, ("/data", 1_000_000_000, 950_000_000, 95, 12)),
    ] {
        m.set(&format!("1.3.6.1.4.1.2021.9.1.1.{i}"), Value::Integer(i));
        m.set(&format!("1.3.6.1.4.1.2021.9.1.2.{i}"), s(path));
        m.set(
            &format!("1.3.6.1.4.1.2021.9.1.6.{i}"),
            Value::Integer(total),
        );
        m.set(&format!("1.3.6.1.4.1.2021.9.1.8.{i}"), Value::Integer(used));
        m.set(&format!("1.3.6.1.4.1.2021.9.1.9.{i}"), Value::Integer(pct));
        m.set(
            &format!("1.3.6.1.4.1.2021.9.1.10.{i}"),
            Value::Integer(inodes),
        );
    }
    m
}

#[test]
fn snmp_ucd_snmp_reads_load_as_numbers_memory_in_bytes_disks_by_path_and_cpu_as_rates() {
    let dev = Device::new("snmp_ucd_snmp", ucd_mib());
    let (r, rows) = dev.run("snmp_ucd_snmp", 0);
    assert_eq!(r, Ok(()));
    let k = |n: &str| format!("app.snmp_ucd_snmp.{n}");
    near(value_of(&rows, &k("load"), "la=1,window=Load-1"), 0.15);
    near(value_of(&rows, &k("load"), "la=2,window=Load-5"), 0.40);
    near(value_of(&rows, &k("load"), "la=3,window=Load-15"), 1.25);
    near(
        value_of(&rows, &k("mem_total_bytes"), ""),
        16_384_000.0 * 1024.0,
    );
    near(
        value_of(&rows, &k("mem_available_bytes"), ""),
        9_000_000.0 * 1024.0,
    );
    near(
        value_of(&rows, &k("mem_buffer_bytes"), ""),
        500_000.0 * 1024.0,
    );
    near(
        value_of(&rows, &k("mem_cached_bytes"), ""),
        3_000_000.0 * 1024.0,
    );
    near(
        value_of(&rows, &k("swap_total_bytes"), ""),
        2_097_148.0 * 1024.0,
    );
    near(
        value_of(&rows, &k("swap_available_bytes"), ""),
        2_000_000.0 * 1024.0,
    );
    near(
        value_of(&rows, &k("disk_used_percent"), "disk=1,path=/"),
        41.0,
    );
    near(
        value_of(&rows, &k("disk_used_percent"), "disk=2,path=/data"),
        95.0,
    );
    near(
        value_of(&rows, &k("disk_inodes_used_percent"), "disk=2,path=/data"),
        12.0,
    );
    near(
        value_of(&rows, &k("disk_total_bytes"), "disk=1,path=/"),
        51_474_044.0 * 1024.0,
    );
    near(
        value_of(&rows, &k("disk_used_bytes"), "disk=2,path=/data"),
        950_000_000.0 * 1024.0,
    );
    // 5 CPU counters, 2 more counters: rates need a second run
    assert!(rows.iter().all(|(key, _, _)| !key.ends_with("_per_s")));
    dev.mib.lock().unwrap().set(
        "1.3.6.1.4.1.2021.11.50.0",
        Value::Counter32(1_000_000 + 3_000),
    );
    dev.mib.lock().unwrap().set(
        "1.3.6.1.4.1.2021.11.53.0",
        Value::Counter32(9_000_000 + 27_000),
    );
    dev.mib
        .lock()
        .unwrap()
        .set("1.3.6.1.4.1.2021.11.60.0", Value::Counter32(88_000 + 900));
    let (_, rows) = dev.run("snmp_ucd_snmp", 30);
    near(value_of(&rows, &k("cpu_user_ticks_per_s"), ""), 100.0);
    near(value_of(&rows, &k("cpu_idle_ticks_per_s"), ""), 900.0);
    near(value_of(&rows, &k("context_switches_per_s"), ""), 30.0);
    near(value_of(&rows, &k("cpu_nice_ticks_per_s"), ""), 0.0);
}

#[test]
fn snmp_ucd_snmp_on_a_device_without_the_extension_is_empty() {
    // a Cisco-style device answers noSuchObject (here: simply no entries) for the whole of ucdavis
    let dev = Device::new("snmp_ucd_snmp", system_mib());
    let (r, rows) = dev.run("snmp_ucd_snmp", 0);
    assert_eq!(r, Ok(()));
    assert!(rows.is_empty());
}

#[test]
fn a_load_that_is_not_a_number_is_dropped_not_zeroed() {
    let mut mib = ucd_mib();
    mib.set("1.3.6.1.4.1.2021.10.1.3.2", s("n/a"));
    mib.set("1.3.6.1.4.1.2021.10.1.3.3", s("NaN"));
    let dev = Device::new("snmp_ucd_snmp", mib);
    let (_, em) = dev.run_em("snmp_ucd_snmp", 0);
    assert_eq!(em.invalid, 2);
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    assert!(value_of(&rows, "app.snmp_ucd_snmp.load", "la=1,window=Load-1").is_some());
    assert!(value_of(&rows, "app.snmp_ucd_snmp.load", "la=2,window=Load-5").is_none());
    assert!(value_of(&rows, "app.snmp_ucd_snmp.load", "la=3,window=Load-15").is_none());
}

#[test]
fn a_device_that_loops_in_the_storage_table_loses_that_table_and_keeps_the_rest() {
    let looping = FakeAgent::start(|datagram, socket, src| {
        let Some(req) = parse_request(datagram) else {
            return;
        };
        let responder = Responder::new(host_mib(), "lab-community");
        let vbs: Vec<VarBind> = if req.tag == 0xA5
            && req
                .oids
                .iter()
                .any(|o| o.to_string().starts_with("1.3.6.1.2.1.25.2.3"))
        {
            req.oids
                .iter()
                .map(|_| VarBind {
                    name: oid("1.3.6.1.2.1.25.2.3.1.3.1"),
                    value: s("Physical memory"),
                })
                .collect()
        } else {
            responder.varbinds(&req)
        };
        let _ = socket.send_to(
            &encode_response(b"lab-community", req.request_id, 0, 0, &vbs),
            src,
        );
    });
    let dir = tempfile::tempdir().unwrap();
    let file = community_file(dir.path(), "lab-community");
    let plan = try_plan(
        "inst",
        text("snmp_host_resources"),
        &binding_toml(looping.addr, &file, ""),
    )
    .unwrap();
    let source = SnmpSource::new(&plan).unwrap();
    let mut em = Emitter::new("snmp_host_resources", "inst", 400);
    assert_eq!(
        source.run(&mut em, Instant::now()),
        Err(SourceError("walk_loop"))
    );
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    assert!(value_of(&rows, "app.snmp_host_resources.system_processes", "").is_some());
    assert!(
        value_of(
            &rows,
            "app.snmp_host_resources.cpu_load_percent",
            "device=769"
        )
        .is_some(),
        "the processor table was walked before"
    );
    assert!(rows.iter().all(|(k, _, _)| !k.contains("storage_")));
}
