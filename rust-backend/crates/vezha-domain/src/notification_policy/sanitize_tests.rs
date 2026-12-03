//! The text rules of the evaluator's boundary (VEZHA-208 S9b-2, S9b QA F-5): a NUL and a long dimension. The golden
//! hashes were computed OUTSIDE the code, with `printf` and `sha256sum` (coreutils), from the bytes the module
//! documents.
use super::fixtures_tests::*;
use super::*;
use std::collections::BTreeMap;

const HASH_OF_X_NUL_Y: &str =
    "sha256:ce3890a816f5237a17aa7e1436113bbac398dfe216cf965537cd035bdbad900a";
const HASH_OF_513_D: &str =
    "sha256:f6c7901a36c8436f0390ea5201e3a137d6596fc5f68539e165b8beb0bbab5ce7";

fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    let pair = |(name, value): &(&str, &str)| (name.to_string(), value.to_string());
    pairs.iter().map(pair).collect()
}

#[test]
fn a_nul_in_a_label_becomes_the_replacement_character_and_nothing_else_changes() {
    assert_eq!(clean_text("a\0b"), "a\u{FFFD}b");
    assert_eq!(clean_text("\0\0"), "\u{FFFD}\u{FFFD}");
    assert_eq!(
        clean_text("plain \u{1F6E0} \"quoted\" '; DROP"),
        "plain \u{1F6E0} \"quoted\" '; DROP"
    );
    let long = "é".repeat(2_048);
    assert_eq!(clean_text(&long), long, "a long label value is kept");
}

#[test]
fn a_dimension_with_a_nul_or_over_the_limit_is_its_hash_and_any_other_is_untouched() {
    assert_eq!(clean_dim("x\0y"), HASH_OF_X_NUL_Y);
    assert_eq!(clean_dim(&"d".repeat(513)), HASH_OF_513_D);
    assert_eq!(
        clean_dim(&"d".repeat(512)),
        "d".repeat(512),
        "the limit is exact"
    );
    assert_eq!(clean_dim("0123456789abcdef"), "0123456789abcdef");
    assert_eq!(clean_dim(""), "");
    assert_eq!(MAX_DIM_BYTES, 512);
    assert_eq!(HASHED_DIM_PREFIX, "sha256:");
}

#[test]
fn the_limit_counts_bytes_not_characters() {
    let two_bytes = "é".repeat(256);
    assert_eq!(two_bytes.len(), 512);
    assert_eq!(clean_dim(&two_bytes), two_bytes);
    let over = "é".repeat(257);
    assert!(clean_dim(&over).starts_with("sha256:"), "514 bytes");
}

#[test]
fn two_different_long_dimensions_stay_two_alerts_and_the_rule_is_stable() {
    let (one, two) = (
        format!("{}a", "d".repeat(600)),
        format!("{}b", "d".repeat(600)),
    );
    assert_ne!(clean_dim(&one), clean_dim(&two));
    assert_eq!(clean_dim(&one), clean_dim(&one));
    assert_eq!(clean_dim(&one).len(), 71, "a hashed dimension is short");
}

#[test]
fn a_cleaned_key_keeps_its_ids_and_is_a_fixed_point() {
    let dirty = key(10, "x\0y");
    let clean = clean_key(&dirty);
    assert_eq!(
        (clean.cluster, clean.server, clean.rule),
        (id(1), id(2), id(10))
    );
    assert_eq!(clean.dim, HASH_OF_X_NUL_Y);
    assert_eq!(clean_key(&clean), clean, "cleaning twice changes nothing");
    assert!(clean.dedupe_key().len() < 2_000);
}

#[test]
fn every_event_that_names_a_key_is_cleaned_the_same_way() {
    let dirty = key(10, "x\0y");
    let alert = Alert {
        key: dirty.clone(),
        severity: Severity::Warning,
        labels: labels(&[("h\0", "a\0b"), ("ok", "v")]),
        flapping: true,
    };
    let Event::Breach(breach) = clean_event(Event::Breach(alert)) else {
        panic!("a breach stays a breach");
    };
    assert_eq!(breach.key.dim, HASH_OF_X_NUL_Y);
    assert_eq!(
        breach.labels,
        labels(&[("h\u{FFFD}", "a\u{FFFD}b"), ("ok", "v")])
    );
    assert!(breach.flapping && breach.severity == Severity::Warning);
    let cleared = clean_event(Event::Clear(dirty.clone()));
    assert_eq!(cleared, Event::Clear(breach.key.clone()));
    let by = AckSource::User(id(7));
    let acked = clean_event(Event::Ack { key: dirty, by });
    assert_eq!(
        acked,
        Event::Ack {
            key: breach.key,
            by
        }
    );
    assert_eq!(clean_event(Event::Tick), Event::Tick);
}

#[test]
fn labels_that_collide_after_cleaning_keep_one_deterministically() {
    let alert = Alert {
        key: key(10, "d"),
        severity: Severity::Warning,
        labels: labels(&[("a\0", "first"), ("a\u{FFFD}", "second")]),
        flapping: false,
    };
    let once = clean_alert(alert.clone());
    assert_eq!(once.labels.len(), 1);
    assert_eq!(
        clean_alert(alert).labels,
        once.labels,
        "the same answer every time"
    );
}

#[test]
fn a_cleaned_alert_goes_through_the_engine_like_any_other() {
    let mut sim = Sim::new(PolicySet::routed(vec![route(1, vec![ch(1)])]));
    let dirty = key(10, "x\0y");
    let alert = Alert {
        key: dirty.clone(),
        severity: Severity::Warning,
        labels: labels(&[("host", "a\0b")]),
        flapping: false,
    };
    let Event::Breach(cleaned) = clean_event(Event::Breach(alert)) else {
        panic!("a breach");
    };
    let key = cleaned.key.clone();
    let opened = sim.breach(100, &key, Severity::Warning);
    assert_eq!(opened.sends().len(), 1);
    let Event::Clear(cleared) = clean_event(Event::Clear(dirty)) else {
        panic!("a clear");
    };
    assert_eq!(cleared, key, "the clear finds the alert the breach stored");
    assert_eq!(sim.clear(200, &cleared).sends().len(), 1);
    assert!(sim.state.alerts.is_empty());
}
