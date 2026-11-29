//! VEZHA-132: an incident is notified to the recipient and through the channels the rule asks for
//! (`NotifyTo`, `parse_channel_selection`, `resolve_recipient_channels`,
//! `send_notification_requests`); the rules are in `TESTING.md` ("Who an incident is sent to").
//! A child module of the evaluator tests (shares `world()`).
//!
//! Plain tier: the selection parser and the resolver, with no database. Database tier: real
//! incidents (`fire_incident`, `fire_group_incident`, `resolve_stale_incidents`) and what reached
//! the NATS stub and the log.

use super::*;
use std::sync::atomic::Ordering::Relaxed;

// ---------------------------------------------------------------------------
// Pure logic
// ---------------------------------------------------------------------------

pub(super) fn ids(n: usize) -> Vec<Uuid> {
    (0..n).map(|_| Uuid::new_v4()).collect()
}

pub(super) fn json_of(ids: &[Uuid]) -> String {
    serde_json::to_string(&ids.iter().map(Uuid::to_string).collect::<Vec<_>>()).unwrap()
}

#[test]
fn no_selection_is_absent_empty_blank_null_or_an_empty_list() {
    for raw in [
        None,
        Some(""),
        Some("   "),
        Some("null"),
        Some("[]"),
        Some(" [ ] "),
    ] {
        assert_eq!(
            parse_channel_selection(raw),
            ChannelSelection::All,
            "{raw:?}"
        );
    }
}

#[test]
fn a_selection_is_the_distinct_uuids_in_the_order_listed() {
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let raw = format!(r#"["{a}", " {b} ", "{a}", "{}"]"#, a.simple());
    assert_eq!(
        parse_channel_selection(Some(&raw)),
        ChannelSelection::Listed {
            ids: vec![a, b],
            invalid_entries: 0
        },
        "a repeat, in any uuid spelling, counts once"
    );
    // entries that are strings but no uuid are ignored and counted, next to a real one
    let raw = format!(r#"["{a}", "email", ""]"#);
    assert_eq!(
        parse_channel_selection(Some(&raw)),
        ChannelSelection::Listed {
            ids: vec![a],
            invalid_entries: 2
        }
    );
}

#[test]
fn a_value_that_cannot_be_a_list_of_channel_ids_is_unusable_and_never_panics() {
    let a = Uuid::new_v4();
    let with_number = format!(r#"["{a}", 5]"#);
    let with_null = format!(r#"["{a}", null]"#);
    let with_object = format!(r#"["{a}", {{"id":"{a}"}}]"#);
    for raw in [
        "{broken",
        "[",
        "not json at all",
        r#""just a string""#,
        "7",
        "true",
        r#"{"channels":["x"]}"#,
        r#"["email"]"#,
        r#"["telegram", "email"]"#,
        r#"[""]"#,
        "[1, 2]",
        "[null]",
        "[[]]",
        &with_number,
        &with_null,
        &with_object,
    ] {
        assert_eq!(
            parse_channel_selection(Some(raw)),
            ChannelSelection::Unusable,
            "{raw}"
        );
    }
}

#[test]
fn a_hostile_list_is_cut_at_the_cap() {
    let many = ids(MAX_LISTED_CHANNELS + 44);
    match parse_channel_selection(Some(&json_of(&many))) {
        ChannelSelection::Listed {
            ids,
            invalid_entries,
        } => {
            assert_eq!(ids, many[..MAX_LISTED_CHANNELS]);
            assert_eq!(invalid_entries, 44);
        }
        other => panic!("{other:?}"),
    }
}

pub(super) fn row(owner: Uuid, verified: bool, kind: &str, address: &str) -> ChannelRow {
    ChannelRow {
        id: Uuid::new_v4(),
        owner,
        verified,
        kind: kind.to_string(),
        config_json: Some(address.to_string()),
    }
}

pub(super) fn used(rows: &[&ChannelRow]) -> Vec<Uuid> {
    rows.iter().map(|row| row.id).collect()
}

#[test]
fn the_recipient_is_the_target_when_there_is_one_else_the_creator() {
    let (creator, target) = (Uuid::new_v4(), Uuid::new_v4());
    let mut rule = rule_with("Above", Some(1), None);
    rule.user_id = creator;
    assert_eq!(NotifyTo::rule(&rule).recipient(), creator);
    rule.target_user_id = Some(target);
    assert_eq!(NotifyTo::rule(&rule).recipient(), target);
    rule.target_user_id = Some(creator);
    assert_eq!(NotifyTo::rule(&rule).recipient(), creator);
    let group = AlertRuleGroup {
        id: Uuid::new_v4(),
        user_id: creator,
        name: "g".to_string(),
        cooldown_seconds: 300,
        channels_json: None,
    };
    assert_eq!(
        NotifyTo::group(&group, Uuid::new_v4()).recipient(),
        creator,
        "a group has no target"
    );
}

#[test]
fn the_resolver_uses_a_channel_only_when_the_recipient_owns_it_and_it_is_verified() {
    let me = Uuid::new_v4();
    let stranger = Uuid::new_v4();
    let mine_email = row(me, true, "Email", "mine-email");
    let mine_unverified = row(me, false, "Email", "mine-unverified");
    let mine_telegram = row(me, true, "Telegram", "mine-telegram");
    let theirs = row(stranger, true, "Email", "");
    let rows = vec![
        mine_email.clone(),
        mine_unverified.clone(),
        mine_telegram.clone(),
        theirs.clone(),
    ];
    let gone = Uuid::new_v4();

    // no selection: every verified channel of the recipient, and not the stranger's
    let (picked, skips) = resolve_recipient_channels(me, &ChannelSelection::All, &rows);
    assert_eq!(used(&picked), [mine_email.id, mine_telegram.id]);
    assert_eq!(skips, DispatchSkips::default());

    // an unusable selection acts as none and says so
    let (picked, skips) = resolve_recipient_channels(me, &ChannelSelection::Unusable, &rows);
    assert_eq!(used(&picked), [mine_email.id, mine_telegram.id]);
    assert_eq!(
        skips,
        DispatchSkips {
            invalid_selection: true,
            ..DispatchSkips::default()
        }
    );

    // a subset
    let listed = |list: &[Uuid], invalid_entries| ChannelSelection::Listed {
        ids: list.to_vec(),
        invalid_entries,
    };
    let (picked, skips) = resolve_recipient_channels(me, &listed(&[mine_telegram.id], 0), &rows);
    assert_eq!(used(&picked), [mine_telegram.id]);
    assert_eq!(skips, DispatchSkips::default());

    // the order of the list, and nothing else of the recipient's
    let (picked, _) =
        resolve_recipient_channels(me, &listed(&[mine_telegram.id, mine_email.id], 0), &rows);
    assert_eq!(used(&picked), [mine_telegram.id, mine_email.id]);

    // every way a listed channel is not used, counted by reason
    let (picked, skips) = resolve_recipient_channels(
        me,
        &listed(&[mine_unverified.id, theirs.id, gone, mine_email.id], 3),
        &rows,
    );
    assert_eq!(used(&picked), [mine_email.id]);
    assert_eq!(
        skips,
        DispatchSkips {
            unknown: 1,
            foreign: 1,
            unverified: 1,
            invalid_entries: 3,
            invalid_selection: false,
            non_member: false
        }
    );

    // a list that matches nothing uses nothing: it never falls back to the recipient's others
    let (picked, skips) = resolve_recipient_channels(me, &listed(&[theirs.id], 0), &rows);
    assert!(picked.is_empty());
    assert_eq!(skips.foreign, 1);
}

/// The safety rule as a property: whatever the selection, a channel that does not belong to the
/// recipient is never in the result.
#[test]
fn a_channel_of_another_user_is_never_used_whatever_the_selection() {
    let me = Uuid::new_v4();
    let stranger = Uuid::new_v4();
    let theirs: Vec<ChannelRow> = (0..3).map(|_| row(stranger, true, "Email", "")).collect();
    let mine = row(me, true, "Telegram", "mine");
    let rows: Vec<ChannelRow> = theirs.iter().cloned().chain([mine.clone()]).collect();
    let their_ids: Vec<Uuid> = theirs.iter().map(|row| row.id).collect();
    let mut selections = vec![
        ChannelSelection::All,
        ChannelSelection::Unusable,
        ChannelSelection::Listed {
            ids: their_ids.clone(),
            invalid_entries: 0,
        },
    ];
    let mut mixed = their_ids.clone();
    mixed.push(mine.id);
    selections.push(ChannelSelection::Listed {
        ids: mixed,
        invalid_entries: 0,
    });
    for selection in &selections {
        let (picked, _) = resolve_recipient_channels(me, selection, &rows);
        assert!(
            picked.iter().all(|row| row.owner == me),
            "{selection:?} reached a stranger"
        );
        // and the other way round: the stranger as the recipient never gets mine
        let (picked, _) = resolve_recipient_channels(stranger, selection, &rows);
        assert!(picked.iter().all(|row| row.owner == stranger));
    }
}

// ---------------------------------------------------------------------------
// The database layer
// ---------------------------------------------------------------------------

/// A channel of `owner` with a distinctive address, so that a leak is found by text.
pub(super) async fn channel(
    w: &World,
    owner: Uuid,
    kind: &str,
    config: &str,
    verified: bool,
) -> Uuid {
    let id = Uuid::new_v4();
    w.biz
        .execute(
            "INSERT INTO notification_channels (id, user_id, type, config_json, verified)
             VALUES ($1, $2, $3, $4, $5)",
            &[&id, &owner, &kind, &config, &verified],
        )
        .await
        .unwrap();
    id
}

/// A stored rule of the owner with a channel selection and a target.
pub(super) async fn rule_for(
    w: &World,
    metric: &str,
    channels_json: Option<&str>,
    target: Option<Uuid>,
) -> EvaluatorRule {
    let mut rule = w.rule(metric, "Above", Some(80), None, 300, None).await;
    w.biz
        .execute(
            "UPDATE alert_rules SET channels_json = $2, target_user_id = $3 WHERE id = $1",
            &[&rule.id, &channels_json, &target],
        )
        .await
        .unwrap();
    rule.channels_json = channels_json.map(str::to_string);
    rule.target_user_id = target;
    rule
}

/// What went out on `vezha.notification.request`: (recipient, type, config), sorted.
pub(super) async fn sent(w: &World) -> Vec<(Uuid, String, String)> {
    let mut out: Vec<(Uuid, String, String)> = w
        .published("vezha.notification.request")
        .await
        .iter()
        .map(|p| {
            let json = p.json();
            (
                json["user_id"].as_str().unwrap().parse().unwrap(),
                json["channel_type"].as_str().unwrap().to_string(),
                json["config_json"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    out.sort();
    out
}

/// An expectation in the order `sent` returns.
pub(super) fn sorted(mut expected: Vec<(Uuid, String, String)>) -> Vec<(Uuid, String, String)> {
    expected.sort();
    expected
}

/// `world()` with the warning capture installed first, so that no line is missed.
pub(super) async fn world132() -> World {
    capture_warnings();
    world().await
}

pub(super) async fn fire_rule(w: &World, rule: &EvaluatorRule) {
    fire(w, rule, w.id("server_id"), "default").await;
}

/// The one warning line about `source`, which must exist.
pub(super) fn warning_of(source: Uuid) -> String {
    let lines = capture_warnings().lines_about(source);
    assert_eq!(
        lines.len(),
        1,
        "exactly one warning about {source}: {lines:?}"
    );
    lines[0].clone()
}

pub(super) fn no_warning_about(source: Uuid) {
    let lines = capture_warnings().lines_about(source);
    assert!(lines.is_empty(), "{lines:?}");
}

pub(super) fn email(address: &str) -> String {
    format!(r#"{{"email":"{address}"}}"#)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn channels_json_selects_a_subset_of_the_creators_channels() {
    let w = world132().await;
    let owner = w.id("owner_user_id");
    let a = channel(&w, owner, "Email", &email("dev132-a@vezha.test"), true).await;
    let _b = channel(&w, owner, "Email", &email("dev132-b@vezha.test"), true).await;
    let c = channel(&w, owner, "Telegram", r#"{"chat_id":132132}"#, true).await;
    let rule = rule_for(&w, "cpu.total", Some(&json_of(&[a, c])), None).await;

    fire_rule(&w, &rule).await;

    assert_eq!(
        sent(&w).await,
        [
            (owner, "Email".to_string(), email("dev132-a@vezha.test")),
            (
                owner,
                "Telegram".to_string(),
                r#"{"chat_id":132132}"#.to_string()
            ),
        ],
        "the two listed channels, not the third verified one"
    );
    no_warning_about(rule.id);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_unverified_channel_in_the_list_is_skipped_and_counted() {
    let w = world132().await;
    let owner = w.id("owner_user_id");
    let verified = channel(&w, owner, "Telegram", r#"{"chat_id":1321}"#, true).await;
    let unverified = channel(
        &w,
        owner,
        "Email",
        &email("dev132-unverified@vezha.test"),
        false,
    )
    .await;
    let rule = rule_for(
        &w,
        "cpu.total",
        Some(&json_of(&[unverified, verified])),
        None,
    )
    .await;

    fire_rule(&w, &rule).await;

    assert_eq!(
        sent(&w).await,
        [(
            owner,
            "Telegram".to_string(),
            r#"{"chat_id":1321}"#.to_string()
        )]
    );
    let line = warning_of(rule.id);
    assert!(
        line.contains("unverified=1") && line.contains("used=1"),
        "{line}"
    );
    assert!(
        !line.contains("dev132-unverified"),
        "no address in the log: {line}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_target_is_the_recipient_and_the_creators_channels_stay_quiet() {
    let w = world132().await;
    let owner = w.id("owner_user_id");
    let manager = w.id("manager_user_id");
    channel(&w, owner, "Email", &email("dev132-owner@vezha.test"), true).await;
    channel(
        &w,
        manager,
        "Email",
        &email("dev132-manager@vezha.test"),
        true,
    )
    .await;
    channel(&w, manager, "Telegram", r#"{"chat_id":1322}"#, true).await;
    channel(
        &w,
        manager,
        "Email",
        &email("dev132-manager-unverified@vezha.test"),
        false,
    )
    .await;
    let rule = rule_for(&w, "cpu.total", None, Some(manager)).await;

    fire_rule(&w, &rule).await;

    assert_eq!(
        sent(&w).await,
        [
            (
                manager,
                "Email".to_string(),
                email("dev132-manager@vezha.test")
            ),
            (
                manager,
                "Telegram".to_string(),
                r#"{"chat_id":1322}"#.to_string()
            ),
        ],
        "every verified channel of the target and nothing of the creator"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_target_and_a_list_of_the_targets_channels_notify_exactly_those() {
    let w = world132().await;
    let owner = w.id("owner_user_id");
    let manager = w.id("manager_user_id");
    channel(&w, owner, "Email", &email("dev132-owner@vezha.test"), true).await;
    let wanted = channel(&w, manager, "Telegram", r#"{"chat_id":1323}"#, true).await;
    channel(
        &w,
        manager,
        "Email",
        &email("dev132-manager@vezha.test"),
        true,
    )
    .await;
    let rule = rule_for(&w, "cpu.total", Some(&json_of(&[wanted])), Some(manager)).await;

    fire_rule(&w, &rule).await;

    assert_eq!(
        sent(&w).await,
        [(
            manager,
            "Telegram".to_string(),
            r#"{"chat_id":1323}"#.to_string()
        )]
    );
}

/// The safety rule: a channel that is not the recipient's is never used, whatever the list says,
/// and its address never leaves the database (not in a request, not in a log line).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_channel_of_a_stranger_in_the_list_is_never_notified() {
    let w = world132().await;
    let owner = w.id("owner_user_id");
    let manager = w.id("manager_user_id");
    let stranger = w.id("other_owner_user_id");
    let strangers = channel(
        &w,
        stranger,
        "Email",
        &email("dev132-stranger-secret@vezha.test"),
        true,
    )
    .await;
    let mine = channel(&w, owner, "Telegram", r#"{"chat_id":1324}"#, true).await;
    let managers = channel(
        &w,
        manager,
        "Email",
        &email("dev132-manager@vezha.test"),
        true,
    )
    .await;

    // 1. the creator's list names a stranger's channel next to the creator's own
    let mixed = rule_for(&w, "cpu.total", Some(&json_of(&[strangers, mine])), None).await;
    fire_rule(&w, &mixed).await;
    assert_eq!(
        sent(&w).await,
        [(
            owner,
            "Telegram".to_string(),
            r#"{"chat_id":1324}"#.to_string()
        )]
    );
    let line = warning_of(mixed.id);
    assert!(
        line.contains("foreign=1") && line.contains("used=1"),
        "{line}"
    );

    // 2. the list names ONLY the stranger's: nobody is notified, not even the creator
    let only = rule_for(&w, "mem.used_pct", Some(&json_of(&[strangers])), None).await;
    fire_rule(&w, &only).await;
    // 3. the target is the manager and the list names the creator's channel (all that the rule
    //    form can offer: it lists the creator's channels) and the manager's: only the manager's
    let for_manager = rule_for(
        &w,
        "load.1m",
        Some(&json_of(&[mine, managers])),
        Some(manager),
    )
    .await;
    fire_rule(&w, &for_manager).await;
    // 4. the target is the manager and the list names only the creator's channel: nobody
    let creators_only = rule_for(&w, "disk.used_pct", Some(&json_of(&[mine])), Some(manager)).await;
    fire_rule(&w, &creators_only).await;

    let all = sent(&w).await;
    assert_eq!(
        all,
        sorted(vec![
            (
                owner,
                "Telegram".to_string(),
                r#"{"chat_id":1324}"#.to_string()
            ),
            (
                manager,
                "Email".to_string(),
                email("dev132-manager@vezha.test")
            ),
        ]),
        "one request for rule 1 and one for rule 3; none for rules 2 and 4"
    );
    let published = format!("{all:?}");
    assert!(!published.contains("dev132-stranger-secret"));
    assert!(
        w.nats
            .published_on("vezha.notification.request")
            .iter()
            .all(|p| !p.text().contains("dev132-stranger-secret")),
        "the stranger's address is in no request"
    );
    for rule in [&mixed, &only, &for_manager, &creators_only] {
        let line = warning_of(rule.id);
        assert!(
            !line.contains("secret") && !line.contains("@vezha.test"),
            "{line}"
        );
    }
    let line = warning_of(only.id);
    assert!(
        line.contains("no usable notification channel") && line.contains("foreign=1"),
        "{line}"
    );
    let line = warning_of(creators_only.id);
    assert!(
        line.contains("no usable notification channel") && line.contains("foreign=1"),
        "{line}"
    );
    let line = warning_of(for_manager.id);
    assert!(
        line.contains("foreign=1") && line.contains("used=1"),
        "{line}"
    );
    // every incident was still raised: the lack of a channel is not an error
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 4);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn without_a_selection_or_a_target_the_creators_verified_channels_are_notified_as_before() {
    let w = world132().await;
    let owner = w.id("owner_user_id");
    w.channels().await; // the owner's verified email, unverified email, verified Telegram
    channel(
        &w,
        w.id("manager_user_id"),
        "Email",
        &email("dev132-manager@vezha.test"),
        true,
    )
    .await;
    let plain = rule_for(&w, "cpu.total", None, None).await;
    let empty = rule_for(&w, "mem.used_pct", Some("[]"), None).await;
    let self_target = rule_for(&w, "load.1m", None, Some(owner)).await;
    for rule in [&plain, &empty, &self_target] {
        fire_rule(&w, rule).await;
    }

    let email_request = (
        owner,
        "Email".to_string(),
        r#"{"email":"owner@vezha.test"}"#.to_string(),
    );
    let telegram_request = (
        owner,
        "Telegram".to_string(),
        r#"{"chat_id":424242}"#.to_string(),
    );
    let all = sent(&w).await;
    assert_eq!(
        all,
        sorted(vec![
            email_request.clone(),
            email_request.clone(),
            email_request,
            telegram_request.clone(),
            telegram_request.clone(),
            telegram_request,
        ]),
        "both verified channels, once per rule, and nothing of the manager"
    );
    for rule in [&plain, &empty, &self_target] {
        no_warning_about(rule.id);
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_incident_follows_the_same_selection() {
    let w = world132().await;
    let owner = w.id("owner_user_id");
    let stranger = w.id("other_owner_user_id");
    let email_id = channel(&w, owner, "Email", &email("dev132-owner@vezha.test"), true).await;
    let telegram = channel(&w, owner, "Telegram", r#"{"chat_id":1325}"#, true).await;
    let strangers = channel(
        &w,
        stranger,
        "Email",
        &email("dev132-stranger-secret@vezha.test"),
        true,
    )
    .await;
    let make = |name: &'static str, channels: Option<String>| {
        let w = &w;
        async move {
            let id = Uuid::new_v4();
            w.biz
                .execute(
                    "INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds, channels_json)
                     VALUES ($1, $2, $3, $4, 300, $5)",
                    &[&id, &owner, &w.id("cluster_id"), &name, &channels],
                )
                .await
                .unwrap();
            AlertRuleGroup {
                id,
                user_id: owner,
                name: name.to_string(),
                cooldown_seconds: 300,
                channels_json: channels,
            }
        }
    };
    let fire_group = |group: &AlertRuleGroup| {
        let w = &w;
        let group = group.clone();
        async move {
            // the one breaching rule of the group (VEZHA-111: the incident is written from the
            // triggers of its rules; a warning, as the severity passed before)
            let rule = rule_with("Above", Some(1), None);
            let breach = trigger(&rule, Severity::Warn, 2.0);
            fire_group_incident(
                &w.biz_pool,
                &w.met_pool,
                &w.client,
                &group,
                &[&breach],
                w.id("server_id"),
                w.id("cluster_id"),
            )
            .await
        }
    };

    // a subset
    let subset = make("subset", Some(json_of(&[telegram]))).await;
    fire_group(&subset).await;
    assert_eq!(
        sent(&w).await,
        [(
            owner,
            "Telegram".to_string(),
            r#"{"chat_id":1325}"#.to_string()
        )]
    );
    no_warning_about(subset.id);

    // a stranger's channel next to the owner's: only the owner's
    let mixed = make("mixed", Some(json_of(&[strangers, email_id]))).await;
    fire_group(&mixed).await;
    let all = sent(&w).await;
    assert_eq!(all.len(), 2, "{all:?}");
    assert!(all.contains(&(owner, "Email".to_string(), email("dev132-owner@vezha.test"))));
    let line = warning_of(mixed.id);
    assert!(
        line.contains("foreign=1") && line.contains("group"),
        "{line}"
    );

    // only the stranger's: nobody, and the incident is still raised
    let only = make("only", Some(json_of(&[strangers]))).await;
    fire_group(&only).await;
    assert_eq!(sent(&w).await.len(), 2, "nothing more was sent");
    assert!(warning_of(only.id).contains("no usable notification channel"));
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE title = 'Alert group ''only'' triggered'")
            .await,
        1
    );

    // no selection: every verified channel of the group's creator (unchanged)
    let plain = make("plain", None).await;
    fire_group(&plain).await;
    assert_eq!(sent(&w).await.len(), 4);
    no_warning_about(plain.id);
    assert!(
        !format!("{:?}", sent(&w).await).contains("dev132-stranger-secret"),
        "the stranger's address was sent nowhere"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_unusable_channels_json_falls_back_to_the_recipients_channels_and_is_counted() {
    let w = world132().await;
    let owner = w.id("owner_user_id");
    let manager = w.id("manager_user_id");
    channel(&w, owner, "Email", &email("dev132-owner@vezha.test"), true).await;
    channel(&w, manager, "Telegram", r#"{"chat_id":1326}"#, true).await;
    channel(
        &w,
        manager,
        "Email",
        &email("dev132-manager@vezha.test"),
        false,
    )
    .await;
    let broken = [
        ("cpu.total", "{broken"),
        ("mem.used_pct", r#"{"channels":["x"]}"#),
        ("load.1m", "[1,2]"),
        ("disk.used_pct", r#"["email"]"#),
        ("net.in", r#""a string""#),
    ];
    let mut rules = Vec::new();
    for (metric, raw) in broken {
        // the creator's own channels, and the same value for a rule that targets the manager
        let rule = rule_for(&w, metric, Some(raw), None).await;
        let targeted = rule_for(&w, &format!("{metric}.t"), Some(raw), Some(manager)).await;
        fire_rule(&w, &rule).await;
        fire_rule(&w, &targeted).await;
        rules.push(rule);
        rules.push(targeted);
    }

    let all = sent(&w).await;
    let creators = all.iter().filter(|(user, ..)| *user == owner).count();
    let managers = all.iter().filter(|(user, ..)| *user == manager).count();
    assert_eq!(
        (creators, managers),
        (5, 5),
        "one verified channel each, per rule: {all:?}"
    );
    assert_eq!(all.len(), 10);
    for rule in &rules {
        let line = warning_of(rule.id);
        assert!(
            line.contains("invalid_selection=true") && line.contains("used=1"),
            "{line}"
        );
        assert!(!line.contains("@vezha.test"), "{line}");
    }
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 10);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_incident_with_no_usable_channel_is_counted_and_logged_not_an_error() {
    let w = world132().await;
    let outsider = w.id("user_id"); // a member (the viewer) with no channels at all
    // the owner has channels, but the rule is for the outsider
    w.channels().await;
    let unverified = channel(
        &w,
        outsider,
        "Email",
        &email("dev132-outsider@vezha.test"),
        false,
    )
    .await;
    let none_verified = rule_for(&w, "cpu.total", None, Some(outsider)).await;
    let listed_unverified = rule_for(
        &w,
        "mem.used_pct",
        Some(&json_of(&[unverified])),
        Some(outsider),
    )
    .await;
    let before = DISPATCH_SKIPS.no_channel.load(Relaxed);
    let before_unverified = DISPATCH_SKIPS.unverified.load(Relaxed);

    fire_rule(&w, &none_verified).await;
    fire_rule(&w, &listed_unverified).await;

    assert!(
        sent(&w).await.is_empty(),
        "the owner's channels are not the outsider's"
    );
    assert!(
        DISPATCH_SKIPS.no_channel.load(Relaxed) >= before + 2,
        "both dispatches were counted"
    );
    assert!(DISPATCH_SKIPS.unverified.load(Relaxed) > before_unverified);
    let line = warning_of(none_verified.id);
    assert!(
        line.contains("no usable notification channel") && line.contains("used=0"),
        "{line}"
    );
    assert!(
        line.contains(&outsider.to_string()),
        "names the recipient: {line}"
    );
    let line = warning_of(listed_unverified.id);
    assert!(line.contains("unverified=1"), "{line}");
    assert!(!line.contains("@vezha.test"), "{line}");
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        2,
        "the incidents exist"
    );
    assert_eq!(
        w.count("SELECT count(*) FROM incident_events WHERE event_type = 'AlertTriggered'")
            .await,
        2
    );
}

/// The notice that an incident is over goes where its alert went.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_resolved_notice_follows_the_rules_recipient_and_selection() {
    let w = world132().await;
    let owner = w.id("owner_user_id");
    let manager = w.id("manager_user_id");
    let web = w.id("server_id");
    let cluster = w.id("cluster_id");
    channel(&w, owner, "Email", &email("dev132-owner@vezha.test"), true).await;
    let wanted = channel(&w, manager, "Telegram", r#"{"chat_id":1327}"#, true).await;
    channel(
        &w,
        manager,
        "Email",
        &email("dev132-manager@vezha.test"),
        true,
    )
    .await;
    let rule = rule_for(&w, "cpu.total", Some(&json_of(&[wanted])), Some(manager)).await;
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global,
                                    started_at, metadata_json)
             VALUES ($1, $2, $3, 't', 'MetricAlert', 'Warning', false, NOW() - interval '400 seconds', $4)",
            &[
                &Uuid::new_v4(),
                &cluster,
                &web,
                &format!(
                    r#"{{"rule_id":"{}","metric_key":"cpu.total","avg_value":90.0,"threshold":80}}"#,
                    rule.id
                ),
            ],
        )
        .await
        .unwrap();

    let telemetry = w.telemetry("server_id", 1, &[]);
    let clear = all_rules_clear(&w).await;
    resolve_stale_incidents(&w.biz_pool, &w.met_pool, &w.client, &telemetry, &clear).await;

    assert_eq!(
        sent(&w).await,
        [(
            manager,
            "Telegram".to_string(),
            r#"{"chat_id":1327}"#.to_string()
        )],
        "the manager's selected channel, not the creator's email nor the manager's other channel"
    );
    let requests = w.published("vezha.notification.request").await;
    assert_eq!(requests[0].json()["subject"], "Resolved: cpu.total");
}
