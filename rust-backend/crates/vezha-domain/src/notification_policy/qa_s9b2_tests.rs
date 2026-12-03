//! QA of S9b-2 (VEZHA-208): the identity of a notice and the cleaning of the text of an event, attacked from outside
//! the code. The goldens of the first group were computed with Python `hashlib` (and checked with `openssl dgst` and
//! Perl `Digest::SHA`), not with the `sha256sum` the author used; the identity is also spelled a second time here, from
//! the documented text, and compared on random notices.
use super::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use uuid::Uuid;

/// A xorshift64 generator: the same sequence on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

fn uid(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn akey(c: u128, s: u128, r: u128, dim: &str) -> AlertKey {
    AlertKey {
        cluster: uid(c),
        server: uid(s),
        rule: uid(r),
        dim: dim.to_string(),
    }
}

fn notice_of(kind: NoticeKind, keys: Vec<AlertKey>, severity: Severity) -> Notice {
    Notice {
        kind,
        keys,
        severity,
        target: Target::Channel(uid(2)),
        route: Some(uid(1)),
        step: 0,
        opened_at: 100,
    }
}

fn kind_text(kind: NoticeKind) -> &'static str {
    match kind {
        NoticeKind::Alert => "alert",
        NoticeKind::Escalation => "escalation",
        NoticeKind::Repeat => "repeat",
        NoticeKind::Clear => "clear",
        NoticeKind::Digest => "digest",
    }
}

fn role_text(role: Role) -> &'static str {
    match role {
        Role::Owner => "role:owner",
        Role::Admin => "role:admin",
        Role::Manager => "role:manager",
        Role::Viewer => "role:viewer",
    }
}

fn target_text_again(target: &Target) -> String {
    match target {
        Target::Channel(id) => format!("channel:{id}"),
        Target::Selection(id) => format!("selection:{id}"),
        Target::Role(role) => role_text(*role).to_string(),
    }
}

/// The documented text of an identity, spelled again here with literal words.
fn spelled(n: &Notice) -> String {
    let route = n.route.map_or("-".to_string(), |r| r.to_string());
    let severity = if n.severity == Severity::Critical {
        "critical"
    } else {
        "warning"
    };
    let (kind, opened) = (kind_text(n.kind), n.opened_at.to_string());
    let head = [kind, &opened, &route, &target_text_again(&n.target)].join("\n");
    let mut text = format!("{head}\n{}\n{severity}\n", n.step);
    for k in &n.keys {
        let line = format!("{}/{}/{}/{}\n", k.cluster, k.server, k.rule, k.dim);
        text.push_str(&line);
    }
    text
}

fn hex_of(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn random_dim(rng: &mut Rng) -> String {
    let pool = ["a", "é", "中", "😀", "/", "\n", "0"];
    let n = rng.below(4);
    (0..n)
        .map(|_| pool[rng.below(pool.len() as u64) as usize])
        .collect()
}

fn random_target(rng: &mut Rng) -> Target {
    let roles = [Role::Owner, Role::Admin, Role::Manager, Role::Viewer];
    match rng.below(3) {
        0 => Target::Channel(uid(rng.next().into())),
        1 => Target::Selection(uid(rng.next().into())),
        _ => Target::Role(roles[rng.below(4) as usize]),
    }
}

fn random_keys(rng: &mut Rng) -> Vec<AlertKey> {
    let count = rng.below(4);
    let mut keys = Vec::new();
    for _ in 0..count {
        let (cluster, rule) = (rng.below(3), rng.below(5));
        keys.push(akey(cluster.into(), 2, rule.into(), &random_dim(rng)));
    }
    keys
}

fn random_notice(rng: &mut Rng) -> Notice {
    let kinds = [
        NoticeKind::Alert,
        NoticeKind::Escalation,
        NoticeKind::Repeat,
        NoticeKind::Clear,
        NoticeKind::Digest,
    ];
    let critical = rng.below(2) == 0;
    Notice {
        kind: kinds[rng.below(5) as usize],
        keys: random_keys(rng),
        severity: if critical {
            Severity::Critical
        } else {
            Severity::Warning
        },
        target: random_target(rng),
        route: (rng.below(2) == 0).then(|| uid(rng.next().into())),
        step: rng.below(1 << 32) as u32,
        opened_at: rng.next() as i64,
    }
}

#[test]
fn the_identity_equals_an_independent_spelling_of_the_documented_text() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..4_000 {
        let n = random_notice(&mut rng);
        assert_eq!(notice_identity(&n), hex_of(spelled(&n).as_bytes()), "{n:?}");
    }
}

fn golden_escalation() -> Notice {
    let keys = vec![akey(1, 2, 30, "abcdef0123456789")];
    let mut n = notice_of(NoticeKind::Escalation, keys, Severity::Critical);
    (n.opened_at, n.route, n.step) = (1_700_000_000, Some(uid(7)), 3);
    n.target = Target::Selection(uid(9));
    n
}

fn golden_repeat() -> Notice {
    let keys = vec![akey(5, 6, 7, "")];
    let mut n = notice_of(NoticeKind::Repeat, keys, Severity::Warning);
    (n.opened_at, n.route, n.step) = (0, None, 12);
    n.target = Target::Role(Role::Owner);
    n
}

fn golden_clear() -> Notice {
    let keys = vec![akey(1, 2, 3, "x"), akey(1, 2, 4, "y"), akey(1, 2, 5, "z")];
    let mut n = notice_of(NoticeKind::Clear, keys, Severity::Critical);
    (n.opened_at, n.route) = (42, Some(uid(0xffff)));
    n.target = Target::Channel(uid(0x1234));
    n
}

fn golden_digest() -> Notice {
    let mut n = notice_of(NoticeKind::Digest, Vec::new(), Severity::Warning);
    (n.opened_at, n.route, n.step) = (i64::MAX, None, u32::MAX);
    n.target = Target::Role(Role::Viewer);
    n
}

fn golden_hashed() -> Notice {
    let keys = vec![akey(1, 2, 3, &format!("sha256:{}", "ab".repeat(32)))];
    let mut n = notice_of(NoticeKind::Alert, keys, Severity::Critical);
    (n.route, n.step) = (None, 1);
    n.target = Target::Role(Role::Manager);
    n
}

#[test]
fn the_identity_matches_goldens_computed_with_python() {
    let table = [
        (
            golden_escalation(),
            "d7262dec5b894d304844b6b81ce8f2e8c000e391f10bf05acdce73ad8d6d4777",
        ),
        (
            golden_repeat(),
            "f766f7e640f9883db07be8ce26c6cf8f34f0b71392e8d5e5e38909c89f6b4a6e",
        ),
        (
            golden_clear(),
            "1db341e96e12a4d562ebd091f5d50dacf593d9e3b135b081c0b95c6d0e8d170a",
        ),
        (
            golden_digest(),
            "9eb0049d09ecb92beab70f20e1e8bbcf05e4d96e7a36e1d2d215c84e804da88b",
        ),
        (
            golden_hashed(),
            "8ebf48dd211288c9b1d980d410a88adf365efb9d6d6f89f5191148af0babe8a3",
        ),
    ];
    for (notice, golden) in &table {
        assert_eq!(notice_identity(notice), *golden, "{notice:?}");
    }
}

#[test]
fn the_identity_of_every_field_variant_is_distinct_over_a_random_population() {
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let mut seen: BTreeMap<String, Notice> = BTreeMap::new();
    for _ in 0..20_000 {
        let n = random_notice(&mut rng);
        if let Some(earlier) = seen.insert(notice_identity(&n), n.clone()) {
            assert_eq!(earlier, n, "two different notices, one identity");
        }
    }
}

fn dirty_text(rng: &mut Rng) -> String {
    let pool = ["a", "é", "中", "😀", "\0", "\u{FFFD}", "/", "\n", "s"];
    let want =
        [0, 1, 7, 255, 500, 509, 510, 511, 512, 513, 514, 520, 1_030][rng.below(13) as usize];
    let mut text = String::new();
    while text.len() < want {
        text.push_str(pool[rng.below(pool.len() as u64) as usize]);
    }
    text
}

#[test]
fn a_cleaned_dimension_is_bounded_nul_free_a_fixed_point_and_the_hash_of_its_original() {
    let mut rng = Rng(0x2545_F491_4F6C_DD1D);
    for _ in 0..30_000 {
        let raw = dirty_text(&mut rng);
        let clean = clean_dim(&raw);
        assert!(!clean.contains('\0') && clean.len() <= 512, "{raw:?}");
        assert_eq!(clean_dim(&clean), clean, "a fixed point: {raw:?}");
        if raw.len() <= 512 && !raw.contains('\0') {
            assert_eq!(clean, raw);
        } else {
            assert_eq!(
                clean,
                format!("sha256:{}", hex_of(raw.as_bytes())),
                "{raw:?}"
            );
            assert_eq!(clean.len(), 71);
        }
    }
}

#[test]
fn a_dimension_of_512_wide_bytes_is_kept_and_one_more_byte_is_hashed() {
    let wide = [("é", 256), ("中", 170), ("😀", 128)];
    for (glyph, times) in wide {
        let kept = glyph.repeat(times) + &"a".repeat(512 - glyph.len() * times);
        assert_eq!(kept.len(), 512);
        assert_eq!(clean_dim(&kept), kept, "{glyph}");
        let over = format!("{kept}a");
        assert_eq!(
            clean_dim(&over),
            format!("sha256:{}", hex_of(over.as_bytes()))
        );
    }
    let straddling = "a".repeat(511) + "é";
    assert_eq!(straddling.len(), 513, "a character that crosses the limit");
    assert!(clean_dim(&straddling).starts_with("sha256:"));
}

#[test]
fn two_raw_dimensions_clean_to_one_key_only_when_one_spells_the_hash_of_the_other() {
    let raw = "x\0y";
    let spelled_hash = clean_dim(raw);
    assert_ne!(raw, spelled_hash);
    assert_eq!(clean_dim(&spelled_hash), spelled_hash);
    let mut rng = Rng(0xBF58_476D_1CE4_E5B9);
    let mut owner: BTreeMap<String, String> = BTreeMap::new();
    for _ in 0..30_000 {
        let text = dirty_text(&mut rng);
        let clean = clean_dim(&text);
        let first = owner.entry(clean.clone()).or_insert_with(|| text.clone());
        assert_eq!(
            *first, text,
            "random text collided with another one: {clean}"
        );
    }
}

#[test]
fn the_row_key_of_a_cleaned_key_stays_far_under_the_two_thousand_bytes_the_store_allows() {
    for dim in [
        String::new(),
        "é".repeat(300),
        "x".repeat(100_000),
        "\0".repeat(5_000),
    ] {
        let key = clean_key(&akey(u128::MAX, u128::MAX, u128::MAX, &dim));
        assert!(
            key.dedupe_key().len() <= 111 + 512,
            "{}",
            key.dedupe_key().len()
        );
    }
}

fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect()
}

fn alert_with(labels: BTreeMap<String, String>, dim: &str) -> Alert {
    Alert {
        key: akey(1, 2, 3, dim),
        severity: Severity::Warning,
        labels,
        flapping: false,
    }
}

#[test]
fn two_labels_that_clean_to_one_name_are_one_label_and_the_fffd_spelling_wins() {
    let dirty = labels(&[("k\0", "from-nul"), ("k\u{FFFD}", "from-fffd")]);
    let cleaned = clean_alert(alert_with(dirty, "d"));
    assert_eq!(cleaned.labels, labels(&[("k\u{FFFD}", "from-fffd")]));
    let two_values = clean_alert(alert_with(labels(&[("a", "x\0"), ("b", "x\u{FFFD}")]), "d"));
    assert_eq!(two_values.labels["a"], two_values.labels["b"]);
}

#[test]
fn a_dirty_and_a_clean_alert_with_different_raw_dimensions_stay_two_alerts() {
    let a = clean_alert(alert_with(labels(&[("p", "a\0b")]), "0123456789abcdef"));
    let b = clean_alert(alert_with(
        labels(&[("p", "a\u{FFFD}b")]),
        "fedcba9876543210",
    ));
    assert_eq!(a.labels, b.labels, "the labels merge in value");
    assert_ne!(
        a.key, b.key,
        "the dimension, which the caller computes from the raw labels, keeps them apart"
    );
}

fn random_event(rng: &mut Rng) -> Event {
    let key = akey(1, 2, 3, &dirty_text(rng));
    match rng.below(4) {
        0 => Event::Breach(alert_with(labels(&[("n\0", &dirty_text(rng))]), &key.dim)),
        1 => Event::Clear(key),
        2 => Event::Ack {
            key,
            by: AckSource::User(uid(9)),
        },
        _ => Event::Tick,
    }
}

#[test]
fn cleaning_an_event_twice_is_cleaning_it_once_and_leaves_no_nul_anywhere() {
    let mut rng = Rng(0x94D0_49BB_1331_11EB);
    let mut kinds = std::collections::HashSet::new();
    for _ in 0..3_000 {
        let once = clean_event(random_event(&mut rng));
        assert_eq!(clean_event(once.clone()), once);
        let text = format!("{once:?}");
        assert!(!text.contains("\\0") && !text.contains("\\u{0}"), "{text}");
        kinds.insert(std::mem::discriminant(&once));
    }
    assert_eq!(kinds.len(), 4, "every kind of event was drawn");
}

#[test]
fn a_newline_in_a_dimension_forges_a_second_key_in_the_identity_text() {
    let forged = format!("{}/{}/{}/y", uid(1), uid(2), uid(4));
    let one = notice_of(
        NoticeKind::Alert,
        vec![akey(1, 2, 3, &format!("x\n{forged}"))],
        Severity::Warning,
    );
    let two = notice_of(
        NoticeKind::Alert,
        vec![akey(1, 2, 3, "x"), akey(1, 2, 4, "y")],
        Severity::Warning,
    );
    assert_eq!(notice_identity(&one), notice_identity(&two));
    assert_eq!(clean_dim(&format!("x\n{forged}")), format!("x\n{forged}"));
}
