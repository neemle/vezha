//! VEZHA-132 independent QA: the attack on the recipient and channel selection of an incident
//! (`TESTING.md`, "Who an incident is sent to"). Sibling of `dev132` (shares its helpers).
//!
//! Plain tier: hostile `channels_json` text (size, nesting, spelling of uuids). Database tier: a
//! target that is no longer of the cluster, the query that must not read a stranger's address,
//! the resolved notice after an edit, the volume bound, and the request the notification worker
//! consumes.

use super::dev132::*;
use super::*;
use std::sync::atomic::Ordering::Relaxed;

// ---------------------------------------------------------------------------
// Pure logic
// ---------------------------------------------------------------------------

#[test]
fn a_selection_text_past_the_size_cap_is_not_parsed_and_is_unusable() {
    let one = Uuid::new_v4();
    // a list of the most ids that are looked up is far below the cap
    let at_cap = json_of(&ids(MAX_LISTED_CHANNELS));
    assert!(at_cap.len() < MAX_SELECTION_BYTES / 4, "{}", at_cap.len());
    assert!(matches!(
        parse_channel_selection(Some(&at_cap)),
        ChannelSelection::Listed { .. }
    ));

    // valid ids, padded with whitespace past the cap: never parsed
    let padded = format!(
        r#"["{one}"]{}"#,
        " ".repeat(MAX_SELECTION_BYTES + 1 - format!(r#"["{one}"]"#).len())
    );
    assert_eq!(padded.trim().len(), format!(r#"["{one}"]"#).len());
    // the padding is trimmed first, so this is still a selection: the cap is on the TRIMMED text
    assert!(matches!(
        parse_channel_selection(Some(&padded)),
        ChannelSelection::Listed { .. }
    ));

    // a trimmed text past the cap, however valid its content
    let many = json_of(&ids(3000));
    assert!(many.len() > MAX_SELECTION_BYTES);
    assert_eq!(
        parse_channel_selection(Some(&many)),
        ChannelSelection::Unusable
    );

    // one huge string element, an enormous number list, a deeply nested array: no panic, no
    // list, and none of them is built into a tree first
    let huge_string = format!(r#"["{}"]"#, "a".repeat(5_000_000));
    assert_eq!(
        parse_channel_selection(Some(&huge_string)),
        ChannelSelection::Unusable
    );
    let numbers = format!("[{}0]", "0,".repeat(2_000_000));
    assert_eq!(
        parse_channel_selection(Some(&numbers)),
        ChannelSelection::Unusable
    );
    let nested = format!("{}{}", "[".repeat(50_000), "]".repeat(50_000));
    assert_eq!(
        parse_channel_selection(Some(&nested)),
        ChannelSelection::Unusable
    );
    // and a nesting that fits the cap is refused by the parser's own recursion limit
    let nested = format!("{}{}", "[".repeat(20_000), "]".repeat(20_000));
    assert!(nested.len() < MAX_SELECTION_BYTES);
    assert_eq!(
        parse_channel_selection(Some(&nested)),
        ChannelSelection::Unusable
    );
}

#[test]
fn uppercase_padded_and_alternate_spellings_of_one_uuid_are_one_channel() {
    let id = Uuid::new_v4();
    let hyphenated = id.to_string();
    let spellings = [
        hyphenated.clone(),
        hyphenated.to_uppercase(),
        format!("  {hyphenated}\n\t"),
        id.simple().to_string(),
        format!("{{{hyphenated}}}"),
        id.urn().to_string(),
    ];
    let text = serde_json::to_string(&spellings).unwrap();
    assert_eq!(
        parse_channel_selection(Some(&text)),
        ChannelSelection::Listed {
            ids: vec![id],
            invalid_entries: 0
        },
        "one distinct id, so one request per channel and nothing counted"
    );
}

#[test]
fn objects_nested_lists_and_non_string_entries_are_unusable_not_partly_used() {
    let id = Uuid::new_v4();
    for text in [
        r#"{}"#.to_string(),
        format!(r#"{{"id":"{id}"}}"#),
        format!(r#"[["{id}"]]"#),
        format!(r#"["{id}", 5]"#),
        format!(r#"["{id}", null]"#),
        format!(r#"["{id}", {{"id":"{id}"}}]"#),
        r#"[""]"#.to_string(),
        r#"[" "]"#.to_string(),
        r#"["email","telegram"]"#.to_string(),
        r#""just a string""#.to_string(),
        "true".to_string(),
        "0".to_string(),
    ] {
        assert_eq!(
            parse_channel_selection(Some(&text)),
            ChannelSelection::Unusable,
            "{text}"
        );
    }
}

#[test]
fn an_unusable_selection_never_widens_past_the_recipients_own_verified_channels() {
    // The fallback of an unusable value is the recipient's verified channels, never anything
    // else: a stranger's channel and the recipient's unverified one stay out.
    let me = Uuid::new_v4();
    let stranger = Uuid::new_v4();
    let rows = [
        row(me, true, "Email", "mine"),
        row(me, false, "Email", "unverified"),
        row(stranger, true, "Email", "stranger"),
    ];
    let (picked, skips) = resolve_recipient_channels(me, &ChannelSelection::Unusable, &rows);
    assert_eq!(used(&picked), [rows[0].id]);
    assert!(skips.invalid_selection);
}

// ---------------------------------------------------------------------------
// The database layer
// ---------------------------------------------------------------------------

pub(super) async fn resolve_all(w: &World) {
    let telemetry = w.telemetry("server_id", 1, &[]);
    let clear = all_rules_clear(w).await;
    resolve_stale_incidents(&w.biz_pool, &w.met_pool, &w.bus, &telemetry, &clear).await;
}

/// Makes the incidents raised so far old enough to be resolved by `resolve_all`.
pub(super) async fn age_incidents(w: &World) {
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - interval '400 seconds', last_notified_at = NOW() - interval '400 seconds'
             WHERE ended_at IS NULL",
            &[],
        )
        .await
        .unwrap();
}

/// Requests whose subject starts with `prefix`: (recipient, type, config).
pub(super) async fn sent_with(w: &World, prefix: &str) -> Vec<(Uuid, String, String)> {
    let mut out: Vec<(Uuid, String, String)> = w
        .published("vezha.notification.request")
        .await
        .iter()
        .map(|p| p.json())
        .filter(|json| json["subject"].as_str().unwrap().starts_with(prefix))
        .map(|json| {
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

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_channel_query_returns_an_address_for_the_recipients_rows_only() {
    let w = world132().await;
    let me = w.id("owner_user_id");
    let stranger = w.id("other_owner_user_id");
    let mine = channel(&w, me, "Email", &email("qa132-mine@vezha.test"), true).await;
    let theirs = channel(
        &w,
        stranger,
        "Email",
        &email("qa132-secret@vezha.test"),
        true,
    )
    .await;
    // the listed id of the stranger's channel, and a stranger's channel that is not listed
    let theirs_unlisted = channel(&w, stranger, "Telegram", r#"{"chat_id":777}"#, true).await;
    let rows = w
        .biz
        .query(RECIPIENT_CHANNELS_SQL, &[&me, &vec![theirs, mine]])
        .await
        .unwrap();
    let by_id = |id: Uuid| rows.iter().find(|row| row.get::<_, Uuid>("id") == id);
    assert_eq!(
        rows.len(),
        2,
        "the recipient's row and the listed foreign row"
    );
    assert_eq!(
        by_id(mine).unwrap().get::<_, Option<String>>("config_json"),
        Some(email("qa132-mine@vezha.test"))
    );
    let foreign = by_id(theirs).expect("a listed foreign row is read, to be counted");
    assert_eq!(
        foreign.get::<_, Option<String>>("config_json"),
        None,
        "the stranger's address never leaves the database"
    );
    assert!(
        by_id(theirs_unlisted).is_none(),
        "an unlisted foreign row is not read at all"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_target_that_is_not_of_the_cluster_gets_nothing_and_the_creator_gets_nothing_instead() {
    let w = world132().await;
    let owner = w.id("owner_user_id");
    let outsider = w.id("outsider_user_id");
    let cluster = w.id("cluster_id");
    channel(&w, owner, "Email", &email("qa132-creator@vezha.test"), true).await;
    let outsiders = channel(
        &w,
        outsider,
        "Email",
        &email("qa132-outsider-secret@vezha.test"),
        true,
    )
    .await;
    let before = DISPATCH_SKIPS.non_member.load(Relaxed);

    // 1. a user who never belonged to the cluster, with and without a list
    let plain = rule_for(&w, "cpu.total", None, Some(outsider)).await;
    fire_rule(&w, &plain).await;
    let listed = rule_for(
        &w,
        "mem.used_pct",
        Some(&json_of(&[outsiders])),
        Some(outsider),
    )
    .await;
    fire_rule(&w, &listed).await;

    // 2. a member who was removed afterwards (the case of VEZHA-108)
    w.biz
        .execute(
            "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ($1, $2, 'Viewer')",
            &[&cluster, &outsider],
        )
        .await
        .unwrap();
    let removed = rule_for(&w, "load.1m", None, Some(outsider)).await;
    fire_rule(&w, &removed).await;
    assert_eq!(
        sent(&w).await,
        [(
            outsider,
            "Email".to_string(),
            email("qa132-outsider-secret@vezha.test")
        )],
        "while the target is a member its channel is notified"
    );
    w.biz
        .execute(
            "DELETE FROM cluster_members WHERE cluster_id = $1 AND user_id = $2",
            &[&cluster, &outsider],
        )
        .await
        .unwrap();
    let after_removal = rule_for(&w, "disk.used_pct", None, Some(outsider)).await;
    fire_rule(&w, &after_removal).await;

    assert_eq!(
        sent(&w).await.len(),
        1,
        "no request for the outsider rules and none for the creator's channel instead: {:?}",
        sent(&w).await
    );
    assert!(
        DISPATCH_SKIPS.non_member.load(Relaxed) - before >= 3,
        "the three refused dispatches are counted"
    );
    for rule in [&plain, &listed, &after_removal] {
        let line = warning_of(rule.id);
        assert!(line.contains("not a member of the cluster"), "{line}");
        assert!(
            !line.contains("secret") && !line.contains("@vezha.test"),
            "{line}"
        );
    }
    no_warning_about(removed.id);
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        4,
        "every incident was still raised"
    );

    // the resolved notice of a rule whose target has left follows the same rule
    age_incidents(&w).await;
    resolve_all(&w).await;
    assert!(
        sent_with(&w, "Resolved").await.is_empty(),
        "all four targets have left by now: no resolved notice goes to them or to the creator"
    );
    assert!(
        DISPATCH_SKIPS.non_member.load(Relaxed) - before >= 7,
        "the four resolved notices are refused and counted too"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_cluster_owner_admin_member_grant_holder_and_platform_admin_are_all_valid_targets() {
    let w = world132().await;
    let cluster = w.id("cluster_id");
    let outsider = w.id("outsider_user_id");
    let targets = [
        ("owner", w.id("owner_user_id")),
        ("admin", w.id("admin_user_id")),
        ("manager", w.id("manager_user_id")),
        ("viewer", w.id("user_id")),
        ("platform admin", w.id("platform_admin_user_id")),
        ("grant holder", outsider),
    ];
    // a grant holder: the table is optional in the schema, so it is created here (the other
    // tests show an absent table is the same as no grant)
    w.biz
        .batch_execute("CREATE TABLE IF NOT EXISTS cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL)")
        .await
        .unwrap();
    w.biz
        .execute(
            "INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ($1, $2)",
            &[&cluster, &outsider],
        )
        .await
        .unwrap();
    let mut expected = Vec::new();
    for (i, (name, user)) in targets.iter().enumerate() {
        let address = email(&format!("qa132-{i}@vezha.test"));
        channel(&w, *user, "Email", &address, true).await;
        let rule = rule_for(&w, &format!("qa132.metric{i}"), None, Some(*user)).await;
        fire_rule(&w, &rule).await;
        expected.push((*user, "Email".to_string(), address));
        assert_eq!(
            sent(&w).await,
            sorted(expected.clone()),
            "{name} is a valid target"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_resolved_notice_goes_where_the_alert_went_and_an_edit_in_between_wins() {
    let w = world132().await;
    let owner = w.id("owner_user_id");
    let manager = w.id("manager_user_id");
    let first = channel(&w, manager, "Telegram", r#"{"chat_id":1321}"#, true).await;
    let second = channel(
        &w,
        manager,
        "Email",
        &email("qa132-second@vezha.test"),
        true,
    )
    .await;
    channel(&w, owner, "Email", &email("qa132-owner@vezha.test"), true).await;

    // no edit: the alert and the resolved notice reach the same channel
    let rule = rule_for(&w, "cpu.total", Some(&json_of(&[first])), Some(manager)).await;
    fire_rule(&w, &rule).await;
    age_incidents(&w).await;
    resolve_all(&w).await;
    let fired = sent_with(&w, "Alert").await;
    let resolved = sent_with(&w, "Resolved").await;
    assert_eq!(fired, resolved, "the same recipient and channel");
    assert_eq!(
        fired,
        [(
            manager,
            "Telegram".to_string(),
            r#"{"chat_id":1321}"#.to_string()
        )]
    );

    // an edit between the alert and the resolution: the resolved notice follows the rule as it
    // is WHEN IT RESOLVES (the incident does not keep a copy of the selection)
    let rule = rule_for(&w, "mem.used_pct", Some(&json_of(&[first])), Some(manager)).await;
    fire_rule(&w, &rule).await;
    w.biz
        .execute(
            "UPDATE alert_rules SET channels_json = $2 WHERE id = $1",
            &[&rule.id, &json_of(&[second])],
        )
        .await
        .unwrap();
    age_incidents(&w).await;
    resolve_all(&w).await;
    let resolved = sent_with(&w, "Resolved").await;
    assert_eq!(resolved.len(), 2);
    assert!(
        resolved.contains(&(
            manager,
            "Email".to_string(),
            email("qa132-second@vezha.test")
        )),
        "the edited selection wins at resolution: {resolved:?}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn one_incident_never_makes_more_requests_than_the_cap_whatever_the_list_or_the_channels() {
    let w = world132().await;
    let owner = w.id("owner_user_id");
    let mut owned = Vec::new();
    for i in 0..300 {
        owned.push(
            channel(
                &w,
                owner,
                "Email",
                &email(&format!("qa132-{i}@vezha.test")),
                true,
            )
            .await,
        );
    }

    // every one of 300 own channels listed: the first 256 are looked up
    let listed = rule_for(&w, "cpu.total", Some(&json_of(&owned)), None).await;
    fire_rule(&w, &listed).await;
    let requests = w.published("vezha.notification.request").await.len();
    assert_eq!(requests, MAX_LISTED_CHANNELS, "cut at the cap");
    let line = warning_of(listed.id);
    assert!(line.contains("invalid_entries=44"), "{line}");

    // 5000 ids, one of them real and last: past the cap, so nothing is looked up for it
    let mut hostile = ids(5000);
    hostile.push(owned[0]);
    let text = json_of(&hostile);
    assert!(text.len() > MAX_SELECTION_BYTES, "{}", text.len());
    let rule = rule_for(&w, "mem.used_pct", Some(&text), None).await;
    fire_rule(&w, &rule).await;
    // a text past the size cap is unusable: it acts as no selection (all of the creator's
    // verified channels: the 300 it owns), which is the documented fallback, not 5001 requests
    let after = w.published("vezha.notification.request").await.len();
    assert_eq!(after - requests, 300, "the owner's own channels, no more");
    assert!(warning_of(rule.id).contains("invalid_selection=true"));

    // a short hostile list: 1000 random ids and one real, real last
    let mut short = ids(1000);
    short.push(owned[1]);
    let text = json_of(&short);
    assert!(text.len() < MAX_SELECTION_BYTES, "{}", text.len());
    let rule = rule_for(&w, "load.1m", Some(&text), None).await;
    fire_rule(&w, &rule).await;
    assert_eq!(
        w.published("vezha.notification.request").await.len(),
        after,
        "the real id is past the cap: nothing is sent, counted as ignored"
    );
    assert!(warning_of(rule.id).contains("no usable notification channel"));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_published_request_still_reaches_the_targets_channel_through_the_worker() {
    let w = world132().await;
    let owner = w.id("owner_user_id");
    let manager = w.id("manager_user_id");
    let bot = crate::telegram_stub::TelegramStub::start().await;
    let stats = std::sync::Arc::new(crate::notify::DeliveryStats::default());
    let worker = tokio::spawn(crate::notify::run_with(
        crate::notify::DeliveryLimits::PRODUCTION,
        stats.clone(),
        w.bus.clone(),
        crate::mail_stub::mailer_of(None),
        Some(bot.token.clone()),
    ));
    crate::alert_pipeline::wait_until("the worker to subscribe", || {
        w.nats
            .subscriptions()
            .iter()
            .any(|s| s == "vezha.notification.request")
    })
    .await;
    let wanted = channel(&w, manager, "Telegram", r#"{"chat_id":1329}"#, true).await;
    channel(&w, owner, "Telegram", r#"{"chat_id":1330}"#, true).await;
    let rule = rule_for(&w, "cpu.total", Some(&json_of(&[wanted])), Some(manager)).await;
    fire_rule(&w, &rule).await;
    crate::alert_pipeline::wait_until("the Telegram call", || {
        !bot.calls_of("sendMessage").is_empty()
    })
    .await;
    let _ = w.published("vezha.notification.request").await;
    let calls = bot.calls_of("sendMessage");
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0].json()["chat_id"], 1329);
    crate::alert_pipeline::wait_until("the delivery to be counted", || {
        stats.delivered.load(Relaxed) == 1
    })
    .await;
    worker.abort();
}
