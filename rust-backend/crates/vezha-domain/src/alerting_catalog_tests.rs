//! VEZHA-208 S11a, decision (a) of the S1c QA: which metric keys an alert rule may be made on. The table, the pure
//! check, the policy for unknown keys and the check the rule form makes (the 400 it maps to is the backend's). The
//! comparison of the table with the agent's own descriptor table is a source scan in `vezha-backend`
//! (`alert_catalog_scan_tests.rs`): the crates are separate trees.

use crate::alert_rule::validate_alert_rule_metric;
use crate::alerting_catalog::*;
use std::collections::HashSet;

const S1_KEYS: [&str; 17] = [
    "cpu.total_pct",
    "cpu.core_pct",
    "cpu.iowait_pct",
    "cpu.core_iowait_pct",
    "mem.ram_used_mib",
    "mem.ram_total_mib",
    "mem.free_mib",
    "mem.free_pct",
    "net.rx_kib_s",
    "net.tx_kib_s",
    "disk.read_iops",
    "disk.write_iops",
    "disk.read_kib_s",
    "disk.write_kib_s",
    "fs.total_mib",
    "fs.free_mib",
    "fs.free_pct",
];

fn count(class: DefaultClass) -> usize {
    ALERT_CATALOG.iter().filter(|r| r.class == class).count()
}

#[test]
fn the_catalog_has_each_key_once() {
    let keys: HashSet<&str> = ALERT_CATALOG.iter().map(|r| r.key).collect();
    assert_eq!(keys.len(), ALERT_CATALOG.len());
}

#[test]
fn the_catalog_is_115_host_rows_and_14_other_always_rows() {
    assert_eq!(ALERT_CATALOG.len(), 129);
    // the 115 rows of HOST_METRICS: 30 always, 66 slow, 19 opt-in; plus ssl (1), web (7), process (5), licence (1)
    assert_eq!(count(DefaultClass::Always), 30 + 14);
    assert_eq!(count(DefaultClass::Slow), 66);
    assert_eq!(count(DefaultClass::OptIn), 19);
}

#[test]
fn a_key_is_alertable_exactly_when_it_is_collected_every_second() {
    for row in ALERT_CATALOG {
        assert_eq!(
            row.alertable,
            row.class == DefaultClass::Always,
            "{}",
            row.key
        );
    }
}

#[test]
fn the_seventeen_keys_of_s1_are_all_alertable_and_always() {
    for key in S1_KEYS {
        assert_eq!(
            is_evaluable(key, ALERT_CATALOG),
            Evaluability::Evaluable,
            "{key}"
        );
        let row = ALERT_CATALOG.iter().find(|r| r.key == key).expect(key);
        assert_eq!(row.class, DefaultClass::Always, "{key}");
    }
}

#[test]
fn the_keys_the_alert_picker_offers_today_are_alertable() {
    // the frontend seed (metric-catalog.seed.ts) offers these beyond the S1 keys; a rule on them must stay possible
    for key in [
        "ssl.days_until_expiry",
        "web.requests_per_min",
        "web.requests_per_sec",
        "web.error_rate_pct",
        "web.2xx_per_min",
        "web.3xx_per_min",
        "web.4xx_per_min",
        "web.5xx_per_min",
        "license.days_until_expiry",
        "proc.cpu_pct",
        "proc.rss_mib",
        "proc.iowait_ticks",
        "proc.read_kib_s",
        "proc.write_kib_s",
    ] {
        assert_eq!(
            is_evaluable(key, ALERT_CATALOG),
            Evaluability::Evaluable,
            "{key}"
        );
    }
}

#[test]
fn the_nine_cpu_states_swap_rates_faults_and_oom_are_always_keys() {
    for key in [
        "cpu.user_pct",
        "cpu.nice_pct",
        "cpu.system_pct",
        "cpu.idle_pct",
        "cpu.iowait_now_pct",
        "cpu.irq_pct",
        "cpu.softirq_pct",
        "cpu.steal_pct",
        "cpu.guest_pct",
        "swap.in_kib_s",
        "swap.out_kib_s",
        "vm.major_faults_s",
        "vm.oom_kills_s",
    ] {
        assert_eq!(
            is_evaluable(key, ALERT_CATALOG),
            Evaluability::Evaluable,
            "{key}"
        );
    }
}

#[test]
fn a_slow_key_is_not_alertable_and_says_it_is_slow() {
    for key in [
        "load.avg_1m",
        "mem.available_mib",
        "net.rx_packets_s",
        "disk.util_pct",
        "tcp.connections",
    ] {
        assert_eq!(
            is_evaluable(key, ALERT_CATALOG),
            Evaluability::NotAlertable(DefaultClass::Slow),
            "{key}"
        );
    }
}

#[test]
fn an_opt_in_key_is_not_alertable_and_says_it_is_opt_in() {
    for key in [
        "mem.hugepages_total",
        "disk.read_merged_s",
        "psi.full_pct",
        "sys.entropy_bits",
    ] {
        assert_eq!(
            is_evaluable(key, ALERT_CATALOG),
            Evaluability::NotAlertable(DefaultClass::OptIn),
            "{key}"
        );
    }
}

#[test]
fn a_key_the_catalog_does_not_know_is_unknown_and_the_match_is_exact() {
    for key in [
        "",
        "cpu.total",
        "mem.used",
        "CPU.TOTAL_PCT",
        " cpu.total_pct",
        "cpu.total_pct ",
        "cpu.total_pct\n",
        "x",
    ] {
        assert_eq!(
            is_evaluable(key, ALERT_CATALOG),
            Evaluability::Unknown,
            "{key:?}"
        );
    }
}

#[test]
fn the_data_flag_is_the_switch_a_slow_key_becomes_alertable_by_its_row() {
    let flipped = [
        CatalogKey {
            key: "load.avg_1m",
            class: DefaultClass::Slow,
            alertable: true,
        },
        CatalogKey {
            key: "cpu.total_pct",
            class: DefaultClass::Always,
            alertable: false,
        },
    ];
    assert_eq!(
        is_evaluable("load.avg_1m", &flipped),
        Evaluability::Evaluable
    );
    assert_eq!(
        is_evaluable("cpu.total_pct", &flipped),
        Evaluability::NotAlertable(DefaultClass::Always),
        "the flag, not the class, decides"
    );
    assert_eq!(is_evaluable("load.avg_5m", &flipped), Evaluability::Unknown);
    assert_eq!(is_evaluable("anything", &[]), Evaluability::Unknown);
}

#[test]
fn the_policy_for_unknown_keys_is_allow_today_and_can_refuse() {
    assert_eq!(UNKNOWN_KEYS, UnknownKeys::Allow);
    assert_eq!(
        check_alertable_key("cpu.total", ALERT_CATALOG, UnknownKeys::Allow),
        Ok(())
    );
    assert_eq!(
        check_alertable_key("cpu.total", ALERT_CATALOG, UnknownKeys::Refuse),
        Err(KeyRefusal::Unknown)
    );
    for policy in [UnknownKeys::Allow, UnknownKeys::Refuse] {
        assert_eq!(
            check_alertable_key("cpu.total_pct", ALERT_CATALOG, policy),
            Ok(())
        );
        assert_eq!(
            check_alertable_key("load.avg_1m", ALERT_CATALOG, policy),
            Err(KeyRefusal::NotAlertable(DefaultClass::Slow))
        );
    }
}

#[test]
fn the_rule_form_refuses_a_slow_key_on_create_with_the_not_alertable_error() {
    assert_eq!(
        validate_alert_rule_metric(Some("load.avg_1m"), None),
        Err(KeyRefusal::NotAlertable(DefaultClass::Slow))
    );
    assert_eq!(
        validate_alert_rule_metric(Some("psi.full_pct"), None),
        Err(KeyRefusal::NotAlertable(DefaultClass::OptIn))
    );
    assert_eq!(
        validate_alert_rule_metric(Some("cpu.total_pct"), None),
        Ok(())
    );
    assert_eq!(
        validate_alert_rule_metric(Some("cpu.total"), None),
        Ok(()),
        "unknown keys are allowed today"
    );
}

#[test]
fn an_update_looks_at_the_key_only_when_it_changes() {
    // absent: not looked at
    assert_eq!(
        validate_alert_rule_metric(None, Some("load.avg_1m")),
        Ok(())
    );
    // repeated (the edit form sends every field back): a rule stored on a slow key stays editable
    assert_eq!(
        validate_alert_rule_metric(Some("load.avg_1m"), Some("load.avg_1m")),
        Ok(())
    );
    // changed to a slow key: refused
    assert_eq!(
        validate_alert_rule_metric(Some("load.avg_1m"), Some("cpu.total_pct")),
        Err(KeyRefusal::NotAlertable(DefaultClass::Slow))
    );
    // changed from a slow key to an alertable one: allowed
    assert_eq!(
        validate_alert_rule_metric(Some("cpu.total_pct"), Some("load.avg_1m")),
        Ok(())
    );
}

#[test]
fn a_slow_or_opt_in_key_learns_its_cadence_starting_at_ten_and_every_other_key_is_fixed() {
    use crate::alerting_cadence::CadencePolicy::{Fixed, Learn};
    assert_eq!(
        cadence_policy_for("load.avg_1m", ALERT_CATALOG),
        Learn { start: 10 }
    );
    assert_eq!(
        cadence_policy_for("mem.available_mib", ALERT_CATALOG),
        Learn { start: 10 }
    );
    assert_eq!(
        cadence_policy_for("psi.full_pct", ALERT_CATALOG),
        Learn { start: 10 }
    );
    assert_eq!(
        cadence_policy_for("mem.hugepages_total", ALERT_CATALOG),
        Learn { start: 10 }
    );
    for key in S1_KEYS {
        assert_eq!(cadence_policy_for(key, ALERT_CATALOG), Fixed, "{key}");
    }
    for key in [
        "cpu.user_pct",
        "swap.in_kib_s",
        "ssl.days_until_expiry",
        "web.5xx_per_min",
        "proc.cpu_pct",
    ] {
        assert_eq!(cadence_policy_for(key, ALERT_CATALOG), Fixed, "{key}");
    }
    // a key nobody listed keeps the successor rule it always had: this is what keeps every existing stream as it was
    for key in ["", "cpu.total", "mem.used", "load.1m", "x", "CPU.TOTAL_PCT"] {
        assert_eq!(cadence_policy_for(key, ALERT_CATALOG), Fixed, "{key:?}");
    }
    assert_eq!(cadence_policy_for("load.avg_1m", &[]), Fixed);
}

#[test]
fn the_cadence_policy_follows_the_class_and_not_the_alertable_flag() {
    use crate::alerting_cadence::CadencePolicy::{Fixed, Learn};
    let flipped = [
        CatalogKey {
            key: "load.avg_1m",
            class: DefaultClass::Slow,
            alertable: true,
        },
        CatalogKey {
            key: "cpu.total_pct",
            class: DefaultClass::Always,
            alertable: false,
        },
        CatalogKey {
            key: "psi.full_pct",
            class: DefaultClass::OptIn,
            alertable: false,
        },
    ];
    assert_eq!(
        cadence_policy_for("load.avg_1m", &flipped),
        Learn { start: 10 }
    );
    assert_eq!(cadence_policy_for("cpu.total_pct", &flipped), Fixed);
    assert_eq!(
        cadence_policy_for("psi.full_pct", &flipped),
        Learn { start: 10 }
    );
}

#[test]
fn the_interval_of_a_class_is_what_the_agent_sends_it_at() {
    assert_eq!(DefaultClass::Always.interval_ticks(), 1);
    assert_eq!(DefaultClass::Slow.interval_ticks(), 10);
    assert_eq!(DefaultClass::OptIn.interval_ticks(), 10);
    for class in [
        DefaultClass::Always,
        DefaultClass::Slow,
        DefaultClass::OptIn,
    ] {
        assert!(crate::alerting_cadence::CADENCES.contains(&class.interval_ticks()));
    }
}

#[test]
fn every_key_is_lowercase_ascii_with_dots_digits_and_underscores() {
    for row in ALERT_CATALOG {
        assert!(!row.key.is_empty() && row.key.len() <= 64, "{}", row.key);
        assert!(
            row.key
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_'),
            "{}",
            row.key
        );
        assert!(row.key.contains('.'), "{}", row.key);
    }
}
