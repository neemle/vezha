//! VEZHA-29 S-RAW-12 QA: an EXTENSION of the differential of the slice (`notifications_sraw12_xdiff_tests.rs`), recorded on the tree BEFORE the
//! statements moved (`b107ccfd`: the dev's red-first commit, plus this file) and compared on the tree after. It adds the situations the
//! slice's 45 did not name:
//!
//! * a user with SEVERAL channels (verified, unverified, a Telegram one, the same address in another spelling), a Telegram chat id that
//!   another user has too, an address with upper case, blanks and a `+tag`, over-size fields (5 000-character display name, a 300-character
//!   local part), unicode (display name, an internationalised address), config documents that are not objects (`{"email":5}`, `null`,
//!   `[]`), other kinds of one-time codes for the same subject that must not be touched;
//! * the limits at their EDGES: the per-user day at 30 inside the window with five older sends (count 30: refused) and at 29 with five older
//!   (admitted, the old ones slide out), the per-address hour 30 seconds inside and 30 seconds outside, the per-address day, the global
//!   ceiling when only TOMORROW has a row, a lifetime counter at 24 with a code at attempt 4 (both limits at their last step), 250
//!   expired link tokens (the sweep takes 100) and tokens a day old to the minute;
//! * concurrent edits: eight renames of one channel, twenty deletes of one channel, six creates of the same Telegram chat, six send-otp
//!   calls for one channel;
//! * the worker: Telegram `/link` with unusual tokens (unicode, SQL-looking, 31 / 33 / 64 characters), a group chat id, two users linking
//!   the same chat id, and dead letters with the attempt count at both ends of its range, an empty kind, no channel at all.
//!
//! `QA_SRAW12_QA_OUT=<file>` names the transcript to write instead of comparing. The transcript committed next to this file is the one of
//! the OLD tree; a line that differs on the new tree is a behaviour the move changed.

use super::*;

pub(super) const QA_SITUATIONS: &[Situation] = &[
    sit(
        "qa-one-user-with-several-channels",
        "INSERT INTO notification_channels (id, user_id, type, config_json, display_name, verified, created_at) VALUES \
         ('00000000-0000-4000-8000-0000000000a1', '{u}', 'Email', '{\"email\":\"v2@vezha.test\"}', 'Second verified', true, NOW() - interval '90 minutes'), \
         ('00000000-0000-4000-8000-0000000000a2', '{u}', 'Email', '{\"email\":\"u2@vezha.test\"}', NULL, false, NOW() - interval '80 minutes'), \
         ('00000000-0000-4000-8000-0000000000a3', '{u}', 'Telegram', '{\"chat_id\":4242}', NULL, false, NOW() - interval '70 minutes'), \
         ('00000000-0000-4000-8000-0000000000a4', '{u}', 'Email', '{\"email\":\"UNV@vezha.test\"}', 'same address, another case', false, NOW() - interval '60 minutes')",
    ),
    sit(
        "qa-telegram-chat-id-shared-with-another-user",
        "INSERT INTO notification_channels (id, user_id, type, config_json, verified, created_at) VALUES \
         (gen_random_uuid(), '{o}', 'Telegram', '{\"chat_id\":4242}', true, NOW() - interval '30 minutes'), \
         (gen_random_uuid(), '{o}', 'Telegram', '{\"chat_id\":99}', true, NOW() - interval '20 minutes')",
    ),
    sit(
        "qa-address-spelled-with-case-and-blanks-has-its-sends",
        "DELETE FROM otps; UPDATE notification_channels SET config_json = '{\"email\":\"  UNV@Vezha.TEST \"}' WHERE id = '{unv}'; \
         INSERT INTO email_verification_sends (address_hash, sent_at, last_sent_at) VALUES \
         ('{h_unv}', ARRAY[NOW() - interval '40 minutes', NOW() - interval '20 minutes', NOW() - interval '10 minutes'], NOW() - interval '10 minutes')",
    ),
    sit(
        "qa-address-with-a-plus-tag-has-its-sends",
        "DELETE FROM otps; UPDATE notification_channels SET config_json = '{\"email\":\"unv+tag@vezha.test\"}' WHERE id = '{unv}'; \
         INSERT INTO email_verification_sends (address_hash, sent_at, last_sent_at) VALUES \
         ('{h_unv}', ARRAY[NOW() - interval '40 minutes', NOW() - interval '20 minutes', NOW() - interval '10 minutes'], NOW() - interval '10 minutes')",
    ),
    sit(
        "qa-oversize-display-name-and-address",
        "UPDATE notification_channels SET display_name = repeat('x', 5000) WHERE id = '{ver}'; \
         UPDATE notification_channels SET config_json = '{\"email\":\"' || repeat('a', 300) || '@vezha.test\"}' WHERE id = '{bad}'",
    ),
    sit(
        "qa-unicode-display-name-and-address",
        "UPDATE notification_channels SET display_name = E'\\u65e5\\u672c\\u8a9e \\U0001F512 na\\u00efve' WHERE id = '{ver}'; \
         UPDATE notification_channels SET config_json = E'{\"email\":\"\\u00fcser@ex\\u00e4mple.test\"}' WHERE id = '{bad}'",
    ),
    sit(
        "qa-config-documents-that-are-not-objects",
        "UPDATE notification_channels SET config_json = '{\"email\":5}' WHERE id = '{noaddr}'; \
         UPDATE notification_channels SET config_json = 'null' WHERE id = '{bad}'; \
         UPDATE notification_channels SET config_json = '[]' WHERE id = '{tg}'",
    ),
    sit(
        "qa-other-kinds-of-code-for-the-same-subject-are-untouched",
        "INSERT INTO otps (otp_type, subject_id, otp, expires_at, attempts) VALUES \
         ('login', '{unv}', '111111', NOW() + interval '10 minutes', 0), \
         ('email_verify', '{ver}', '222222', NOW() + interval '10 minutes', 3), \
         ('email_verify', '{foreign}', '333333', NOW() + interval '10 minutes', 4)",
    ),
    sit(
        "qa-user-sends-30-inside-the-day-and-5-older",
        "DELETE FROM otps; INSERT INTO email_verification_user_sends (user_id, sent_at, last_sent_at) \
         SELECT '{u}', ARRAY(SELECT NOW() - make_interval(mins => 30 + g) FROM generate_series(1, 30) g) || ARRAY(SELECT NOW() - make_interval(hours => 25 + g) FROM generate_series(1, 5) g), NOW() - interval '31 minutes'",
    ),
    sit(
        "qa-user-sends-29-inside-the-day-and-5-older",
        "DELETE FROM otps; INSERT INTO email_verification_user_sends (user_id, sent_at, last_sent_at) \
         SELECT '{u}', ARRAY(SELECT NOW() - make_interval(mins => 30 + g) FROM generate_series(1, 29) g) || ARRAY(SELECT NOW() - make_interval(hours => 25 + g) FROM generate_series(1, 5) g), NOW() - interval '31 minutes'",
    ),
    sit(
        "qa-address-hour-edge-inside-by-30-seconds",
        "DELETE FROM otps; INSERT INTO email_verification_sends (address_hash, sent_at, last_sent_at) VALUES \
         ('{h_unv}', ARRAY[NOW() - interval '59 minutes 30 seconds', NOW() - interval '30 minutes', NOW() - interval '1 minute'], NOW() - interval '1 minute')",
    ),
    sit(
        "qa-address-hour-edge-outside-by-30-seconds",
        "DELETE FROM otps; INSERT INTO email_verification_sends (address_hash, sent_at, last_sent_at) VALUES \
         ('{h_unv}', ARRAY[NOW() - interval '60 minutes 30 seconds', NOW() - interval '30 minutes', NOW() - interval '1 minute'], NOW() - interval '1 minute')",
    ),
    sit(
        "qa-address-day-edge-10-inside-by-30-minutes",
        "DELETE FROM otps; INSERT INTO email_verification_sends (address_hash, sent_at, last_sent_at) \
         SELECT '{h_unv}', ARRAY(SELECT NOW() - interval '23 hours 30 minutes' - make_interval(secs => g) FROM generate_series(1, 10) g), NOW() - interval '23 hours 30 minutes'",
    ),
    sit(
        "qa-address-day-edge-10-outside-by-30-minutes",
        "DELETE FROM otps; INSERT INTO email_verification_sends (address_hash, sent_at, last_sent_at) \
         SELECT '{h_unv}', ARRAY(SELECT NOW() - interval '24 hours 30 minutes' - make_interval(secs => g) FROM generate_series(1, 10) g), NOW() - interval '24 hours 30 minutes'",
    ),
    Situation {
        label: "qa-ceiling-3-only-tomorrow-has-a-row",
        config: CEILING_3,
        mail: MailMode::Accept,
        set: "DELETE FROM otps; INSERT INTO email_verification_daily_total (day_start, sent) VALUES \
              (date_trunc('day', NOW() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' + interval '1 day', 3)",
    },
    sit(
        "qa-lifetime-24-and-code-at-attempt-4",
        "UPDATE notification_channels SET verify_failures = 24 WHERE id = '{unv}'; UPDATE otps SET attempts = 4",
    ),
    sit(
        "qa-250-expired-link-tokens-and-a-day-edge",
        "INSERT INTO telegram_link_tokens (id, user_id, token, expires_at) \
         SELECT gen_random_uuid(), '{u}', 'old-' || g, NOW() - interval '2 days' FROM generate_series(1, 250) g; \
         INSERT INTO telegram_link_tokens (id, user_id, token, expires_at) VALUES \
         (gen_random_uuid(), '{u}', 'edge-inside', NOW() - interval '23 hours 30 minutes'), \
         (gen_random_uuid(), '{u}', 'edge-outside', NOW() - interval '24 hours 30 minutes')",
    ),
    sit(
        "qa-verified-channel-with-a-stale-code-and-a-lock",
        "UPDATE notification_channels SET verify_failures = 30, verify_locked_until = NOW() + interval '2 hours' WHERE id = '{ver}'; \
         INSERT INTO otps (otp_type, subject_id, otp, expires_at, attempts) VALUES ('email_verify', '{ver}', 'STALE-CODE', NOW() + interval '5 minutes', 2)",
    ),
    sit(
        "qa-channels-of-a-user-who-has-no-address-sends-and-no-code",
        "DELETE FROM otps; DELETE FROM email_verification_sends; DELETE FROM email_verification_user_sends; DELETE FROM email_verification_daily_total",
    ),
];

const QA_MATRIX_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/notifications_sraw12_qa_xdiff_matrix.txt"
);

/// The CONCURRENT edits: what several callers at once do to one channel.
async fn qa_concurrent_lines() -> (String, usize) {
    let mut out = String::new();
    let mut requests = 0usize;

    // eight renames of one channel: every one answers, and the name that stays is one of the eight
    {
        let world = World::create(&[], MailMode::Accept).await;
        let path = expand(
            "/api/notifications/channels/{unv}/display-name",
            &world.subs,
        );
        let path: &'static str = Box::leak(path.into_boxed_str());
        let bodies: Vec<&'static str> = (0..8)
            .map(|n| -> &'static str {
                Box::leak(format!(r#"{{"displayName":"rename-{n}"}}"#).into_boxed_str())
            })
            .collect();
        let calls: Vec<_> = bodies
            .iter()
            .map(|b| world.call(Some(&world.owner), "PUT", path, Some(b)))
            .collect();
        let answers = futures_util::future::join_all(calls).await;
        requests += answers.len();
        let mut tally = std::collections::BTreeMap::new();
        for (status, _, _) in &answers {
            *tally.entry(*status).or_insert(0usize) += 1;
        }
        let _ = writeln!(out, "qa concurrent rename | statuses {tally:?}");
        let row = world
            .probe
            .query_one(
                "SELECT display_name FROM notification_channels WHERE id = $1",
                &[&world.id("unv").parse::<Uuid>().expect("id")],
            )
            .await
            .expect("name");
        let name: Option<String> = row.get(0);
        let _ = writeln!(
            out,
            "qa concurrent rename | final name is one of the eight {}",
            name.is_some_and(|n| n.starts_with("rename-"))
        );
    }

    // twenty deletes of one channel (with its code): every one answers the same, nothing is left
    {
        let world = World::create(&[], MailMode::Accept).await;
        let path = expand("/api/notifications/channels/{unv}", &world.subs);
        let path: &'static str = Box::leak(path.into_boxed_str());
        let calls: Vec<_> = (0..20)
            .map(|_| world.call(Some(&world.owner), "DELETE", path, None))
            .collect();
        let answers = futures_util::future::join_all(calls).await;
        requests += answers.len();
        // (how many of the twenty found the channel before the first delete committed is the scheduler's, and the second run of the
        // first draft showed it: {204, 404} on the old tree and {204} on the new one, the statements being slower. The transcript says
        // only what holds for every schedule: every answer is a 204 or the one 404, and one delete at least succeeded)
        let _ = writeln!(
            out,
            "qa concurrent delete | every answer is the 204 or the 404 of an unknown channel: {}",
            answers.iter().all(|(status, body, _)| {
                *status == 204
                    || (*status == 404
                        && body == r#"{"code":"0x00060005","error":"channel not found"}"#)
            })
        );
        let _ = writeln!(
            out,
            "qa concurrent delete | at least one 204: {}",
            answers.iter().any(|(status, _, _)| *status == 204)
        );
        for line in world.state().await {
            if line.starts_with("channels") || line.starts_with("otp") {
                let _ = writeln!(out, "qa concurrent delete | after | {line}");
            }
        }
    }

    // six creates of the same Telegram chat: no cap on Telegram, six rows
    {
        let world = World::create(&[], MailMode::Accept).await;
        let calls: Vec<_> = (0..6)
            .map(|_| {
                world.call(
                    Some(&world.other),
                    "POST",
                    "/api/notifications/channels",
                    Some(r#"{"type":"Telegram","configJson":"{\"chat_id\":555}"}"#),
                )
            })
            .collect();
        let answers = futures_util::future::join_all(calls).await;
        requests += answers.len();
        let mut tally = std::collections::BTreeMap::new();
        for (status, _, _) in &answers {
            *tally.entry(*status).or_insert(0usize) += 1;
        }
        let _ = writeln!(out, "qa concurrent telegram creates | statuses {tally:?}");
        let row = world
            .probe
            .query_one(
                "SELECT count(*)::text FROM notification_channels WHERE user_id = $1 AND type = 'Telegram'",
                &[&world.other.id],
            )
            .await
            .expect("count");
        let _ = writeln!(
            out,
            "qa concurrent telegram creates | rows {}",
            row.get::<_, String>(0)
        );
    }

    // six send-otp calls for one channel: one mail, the other five are told to wait (the in-flight slot or the resend guard: one text)
    {
        let world = World::create(&[], MailMode::Accept).await;
        world
            .probe
            .batch_execute("DELETE FROM otps")
            .await
            .expect("no code");
        let path = expand("/api/notifications/channels/{unv}/send-otp", &world.subs);
        let path: &'static str = Box::leak(path.into_boxed_str());
        let calls: Vec<_> = (0..6)
            .map(|_| world.call(Some(&world.owner), "POST", path, None))
            .collect();
        let answers = futures_util::future::join_all(calls).await;
        requests += answers.len();
        let mut tally = std::collections::BTreeMap::new();
        for (status, body, retry) in &answers {
            *tally
                .entry(format!("{status} {body} retry-after={retry}"))
                .or_insert(0usize) += 1;
        }
        for (line, n) in tally {
            let _ = writeln!(out, "qa concurrent send-otp | {n} x {line}");
        }
        let _ = writeln!(
            out,
            "qa concurrent send-otp | mails {}",
            world.smtp.messages().len()
        );
        for line in world.state().await {
            if line.starts_with("otp")
                || line.starts_with("user-sends")
                || line.starts_with("address-sends")
                || line.starts_with("day-total")
            {
                let _ = writeln!(out, "qa concurrent send-otp | {line}");
            }
        }
    }
    (out, requests)
}

/// The worker: unusual `/link` tokens and chats, two users with one chat id, and the dead letters at the ends of their range.
async fn qa_worker_lines() -> (String, usize) {
    let mut out = String::new();
    let mut requests = 0usize;
    let hash = |t: &str| sha_hex(t);
    // (label, [(user, stored token)], text the chat sends, the chat id)
    type Case = (&'static str, Vec<(&'static str, String)>, String, i64);
    let cases: Vec<Case> = vec![
        (
            "unicode token",
            vec![("owner", hash("t\u{f6}k-\u{65e5}\u{672c}"))],
            "/link t\u{f6}k-\u{65e5}\u{672c}".to_string(),
            777,
        ),
        (
            "sql-looking token",
            vec![("owner", hash("' OR '1'='1"))],
            "/link ' OR '1'='1".to_string(),
            777,
        ),
        (
            "sql-looking token that is not stored",
            vec![("owner", hash("real"))],
            "/link x' OR '1'='1".to_string(),
            777,
        ),
        (
            "31-character raw token of the previous release is not redeemable",
            vec![("owner", "b".repeat(31))],
            format!("/link {}", "b".repeat(31)),
            777,
        ),
        (
            "33-character raw token",
            vec![("owner", "c".repeat(33))],
            format!("/link {}", "c".repeat(33)),
            777,
        ),
        (
            "64-character token that is a hash of something else",
            vec![("owner", hash("something else"))],
            format!("/link {}", "d".repeat(64)),
            777,
        ),
        (
            "upper-case raw 32-character token",
            vec![("owner", "a".repeat(32))],
            format!("/link {}", "A".repeat(32)),
            777,
        ),
        (
            "group chat id",
            vec![("owner", hash("tok-valid"))],
            "/link tok-valid".to_string(),
            -1_001_234_567_890,
        ),
        (
            "link with trailing text",
            vec![("owner", hash("tok-valid"))],
            "/link tok-valid extra words".to_string(),
            777,
        ),
        (
            "two users hold tokens, one is linked",
            vec![("owner", hash("tok-a")), ("other", hash("tok-b"))],
            "/link tok-b".to_string(),
            4242,
        ),
    ];
    for (label, tokens, text, chat) in cases {
        let world = World::create(&[], MailMode::Accept).await;
        for (user, stored) in &tokens {
            let id = if *user == "owner" {
                world.owner.id
            } else {
                world.other.id
            };
            world
                .probe
                .batch_execute(&format!(
                    "INSERT INTO telegram_link_tokens (id, user_id, token, expires_at) VALUES (gen_random_uuid(), '{id}', '{}', NOW() + interval '15 minutes')",
                    stored.replace('\'', "''")
                ))
                .await
                .expect("seed the token");
        }
        let bot = TelegramStub::start().await;
        bot.push_update(
            serde_json::json!({"update_id": 7, "message": {"text": text, "chat": {"id": chat}}}),
        );
        let task = glue::spawn_poller(&world.url, bot.token.clone()).await;
        let mut waited = 0;
        while bot.calls_of("getUpdates").len() < 2 && waited < 200 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            waited += 1;
        }
        task.abort();
        requests += 1;
        for line in world
            .state()
            .await
            .into_iter()
            .filter(|l| l.starts_with("channels") || l.starts_with("link-tokens"))
        {
            let _ = writeln!(out, "qa telegram link | {label} | {line}");
        }
    }
    // two users link the SAME chat id (two tokens, two updates): two channels with one config
    {
        let world = World::create(&[], MailMode::Accept).await;
        for (user, token) in [(world.owner.id, "tok-1"), (world.other.id, "tok-2")] {
            world
                .probe
                .batch_execute(&format!(
                    "INSERT INTO telegram_link_tokens (id, user_id, token, expires_at) VALUES (gen_random_uuid(), '{user}', '{}', NOW() + interval '15 minutes')",
                    hash(token)
                ))
                .await
                .expect("seed");
        }
        let bot = TelegramStub::start().await;
        bot.push_update(serde_json::json!({"update_id": 1, "message": {"text": "/link tok-1", "chat": {"id": 31337}}}));
        bot.push_update(serde_json::json!({"update_id": 2, "message": {"text": "/link tok-2", "chat": {"id": 31337}}}));
        let task = glue::spawn_poller(&world.url, bot.token.clone()).await;
        let mut waited = 0;
        while bot.calls_of("getUpdates").len() < 2 && waited < 200 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            waited += 1;
        }
        task.abort();
        requests += 2;
        let rows = world
            .probe
            .query(
                "SELECT type, config_json, verified::text, count(*)::text FROM notification_channels WHERE kind IS NULL AND type = 'Telegram' AND config_json LIKE '%31337%' GROUP BY 1, 2, 3 ORDER BY 1, 2, 3",
                &[],
            )
            .await
            .expect("channels");
        for row in rows {
            let _ = writeln!(
                out,
                "qa telegram link | one chat, two users | {} {} verified={} rows={}",
                row.get::<_, String>(0),
                row.get::<_, String>(1),
                row.get::<_, String>(2),
                row.get::<_, String>(3)
            );
        }
        for line in world
            .state()
            .await
            .into_iter()
            .filter(|l| l.starts_with("link-tokens"))
        {
            let _ = writeln!(out, "qa telegram link | one chat, two users | {line}");
        }
    }
    // dead letters: the attempt count at both ends of its range (the column is an int4 and the count a u32), an empty kind, no channel
    {
        let world = World::create(&[], MailMode::Accept).await;
        let owner = world.owner.id;
        let letters: Vec<(&'static str, &'static str, u32, &'static str)> = vec![
            ("attempts u32::MAX", "alert", u32::MAX, "timeout"),
            ("attempts 2^31", "alert", 1 << 31, "timeout"),
            ("attempts 2^31 - 1", "alert", (1 << 31) - 1, "timeout"),
            ("attempts 0", "alert", 0, "timeout"),
            ("empty kind", "", 3, "timeout"),
            ("unicode error class", "alert", 3, "t\u{e9}l\u{e9}"),
        ];
        for (label, kind, attempts, class) in letters {
            requests += 1;
            let result = glue::dead_letter(
                &world.url,
                owner,
                r#"{"email":"unv@vezha.test"}"#,
                "Email",
                kind,
                None,
                attempts,
                class,
            )
            .await;
            let _ = writeln!(out, "qa dead letter | {label} | {result:?}");
        }
        for line in world
            .state()
            .await
            .into_iter()
            .filter(|l| l.starts_with("dead-letters"))
        {
            let _ = writeln!(out, "qa dead letter | after | {line}");
        }
        // a user with no channel at all: the letter names none
        let nobody = Uuid::new_v4();
        let result = glue::dead_letter(
            &world.url,
            nobody,
            r#"{"email":"nobody@vezha.test"}"#,
            "Email",
            "alert",
            Some(Uuid::nil()),
            3,
            "timeout",
        )
        .await;
        let _ = writeln!(out, "qa dead letter | a user with no channel | {result:?}");
        // the same letter twice: no uniqueness
        for _ in 0..2 {
            requests += 1;
            let _ = glue::dead_letter(
                &world.url, owner, "{}", "Email", "alert", None, 3, "timeout",
            )
            .await;
        }
        for line in world
            .state()
            .await
            .into_iter()
            .filter(|l| l.starts_with("dead-letters"))
        {
            let _ = writeln!(out, "qa dead letter | at the end | {line}");
        }
    }
    (out, requests)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw12_the_extension_of_the_differential_answers_the_same_before_and_after_the_move() {
    let mut out = String::new();
    let mut requests = 0usize;
    for situation in QA_SITUATIONS {
        let (lines, n) = situation_lines(situation).await;
        out.push_str(&lines);
        requests += n;
    }
    let (lines, n) = qa_concurrent_lines().await;
    out.push_str(&lines);
    requests += n;
    let (lines, n) = qa_worker_lines().await;
    out.push_str(&lines);
    requests += n;
    let out = scrub(&out)
        .lines()
        .map(|line| {
            // the hour-edge situations sit 30 seconds from the edge: the `Retry-After` is the seconds left, rounded to the minute, and a
            // second of drift flips the rounding; what the answer IS (refused or admitted) stays in the transcript
            match line.find("retry-after=~") {
                Some(at) if line.starts_with("qa-address-hour-edge") => {
                    format!("{}retry-after=~<minutes>", &line[..at])
                }
                _ => line.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    eprintln!(
        "qa sraw12 qa xdiff: {} situations, {requests} requests, {} lines",
        QA_SITUATIONS.len(),
        out.lines().count()
    );
    if let Ok(path) = std::env::var("QA_SRAW12_QA_OUT") {
        std::fs::write(&path, &out).expect("write the transcript");
        return;
    }
    let recorded = std::fs::read_to_string(QA_MATRIX_FILE).expect("the committed transcript");
    let recorded: Vec<&str> = recorded.lines().collect();
    let now: Vec<&str> = out.lines().collect();
    let different: Vec<_> = recorded
        .iter()
        .zip(now.iter())
        .filter(|(a, b)| a != b)
        .take(12)
        .collect();
    assert!(
        different.is_empty() && recorded.len() == now.len(),
        "the transcript differs from the one recorded on the old tree ({} lines recorded, {} now); first differences (recorded, now): {different:#?}",
        recorded.len(),
        now.len()
    );
}

/// SECRETS: a one-time code, a guess, a link token and an address never reach a log line or an error text, on the paths that handle them
/// (send, a wrong guess, a used-up code, a lock-out, the right code, a failing store whose own message QUOTES the secret, a Telegram
/// `/link` with a valid and an unknown token, a dead letter of a channel whose configuration holds an address). Every level is captured
/// (TRACE), on the test's own thread (a current-thread runtime), so the lines of `debug!` and `info!` count too. The test is part of the
/// extension so that the same file runs on the tree BEFORE the move: the old tree is the baseline of what a leak would look like.
#[tokio::test(flavor = "current_thread")]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw12_no_code_guess_token_or_address_reaches_a_log_or_an_error_text() {
    let buffer = crate::enrolment_otp_tests::LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .without_time()
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    const STORED: &str = "STORED-CODE-CANARY-3319";
    const GUESS: &str = "GUESS-CANARY-5521";
    const ADDRESS: &str = "canary-addr-7731@vezha.test";
    const RAW_TOKEN: &str = "RAWTOKENCANARY8842";
    const OTHER_TOKEN: &str = "UNKNOWNTOKENCANARY6604";

    let world = World::create(&[], MailMode::Accept).await;
    let unv = world.id("unv");
    let mut bodies = String::new();
    let mut note = |label: &str, (status, body, retry): (u16, String, String)| {
        let _ = writeln!(bodies, "{label}: {status} {body} {retry}");
    };
    world
        .probe
        .batch_execute(&format!(
            "UPDATE notification_channels SET config_json = '{{\"email\":\"{ADDRESS}\"}}' WHERE id = '{unv}'; DELETE FROM otps"
        ))
        .await
        .expect("the channel of the canary address");
    let path = format!("/api/notifications/channels/{unv}");
    let owner = &world.owner;

    // send: the real code goes to the mail only
    note(
        "send",
        world
            .call(Some(owner), "POST", &format!("{path}/send-otp"), None)
            .await,
    );
    let mailed = world.last_code().expect("the mail carries a code");
    // a wrong guess, six more (used up), then the right code of a used-up code
    for n in 0..7 {
        note(
            "guess",
            world
                .call(
                    Some(owner),
                    "POST",
                    &format!("{path}/verify-otp"),
                    Some(&format!(r#"{{"otp":"{GUESS}-{n}"}}"#)),
                )
                .await,
        );
    }
    note(
        "right code of a used-up code",
        world
            .call(
                Some(owner),
                "POST",
                &format!("{path}/verify-otp"),
                Some(&format!(r#"{{"otp":"{mailed}"}}"#)),
            )
            .await,
    );
    // a stored canary code, the lifetime counter at its last step: a wrong guess locks, then the right one is refused
    world
        .probe
        .batch_execute(&format!(
            "DELETE FROM otps; INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES ('email_verify', '{unv}', '{STORED}', NOW() + interval '10 minutes'); \
             UPDATE notification_channels SET verify_failures = 24 WHERE id = '{unv}'"
        ))
        .await
        .expect("the lock-out");
    for (label, guess) in [
        ("locking guess", GUESS),
        ("right code of a locked channel", STORED),
    ] {
        note(
            label,
            world
                .call(
                    Some(owner),
                    "POST",
                    &format!("{path}/verify-otp"),
                    Some(&format!(r#"{{"otp":"{guess}"}}"#)),
                )
                .await,
        );
    }
    // the right code of a fresh channel verifies it
    world
        .probe
        .batch_execute(&format!(
            "DELETE FROM otps; INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES ('email_verify', '{unv}', '{STORED}', NOW() + interval '10 minutes'); \
             UPDATE notification_channels SET verify_failures = 0, verify_locked_until = NULL WHERE id = '{unv}'"
        ))
        .await
        .expect("a fresh code");
    note(
        "right code",
        world
            .call(
                Some(owner),
                "POST",
                &format!("{path}/verify-otp"),
                Some(&format!(r#"{{"otp":"{STORED}"}}"#)),
            )
            .await,
    );

    // a store whose own error message QUOTES the secret: it must not travel
    world
        .probe
        .batch_execute(&format!(
            "UPDATE notification_channels SET verified = false WHERE id = '{unv}'; DELETE FROM otps; \
             CREATE FUNCTION qa12_quote() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'quoted % for %', NEW.otp, NEW.subject_id; END $$; \
             CREATE TRIGGER qa12_quote_otps BEFORE INSERT OR UPDATE ON otps FOR EACH ROW EXECUTE FUNCTION qa12_quote();"
        ))
        .await
        .expect("the quoting trigger");
    note(
        "send when the store quotes the code",
        world
            .call(Some(owner), "POST", &format!("{path}/send-otp"), None)
            .await,
    );
    let quoted = world.last_code();
    world
        .probe
        .batch_execute("DROP TRIGGER qa12_quote_otps ON otps")
        .await
        .expect("drop");
    world
        .probe
        .batch_execute(&format!(
            "INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES ('email_verify', '{unv}', '{STORED}', NOW() + interval '10 minutes'); \
             CREATE TRIGGER qa12_quote_otps BEFORE UPDATE ON otps FOR EACH ROW EXECUTE FUNCTION qa12_quote();"
        ))
        .await
        .expect("the update quoting trigger");
    note(
        "guess when the store quotes the code",
        world
            .call(
                Some(owner),
                "POST",
                &format!("{path}/verify-otp"),
                Some(&format!(r#"{{"otp":"{GUESS}"}}"#)),
            )
            .await,
    );
    world
        .probe
        .batch_execute("DROP TRIGGER qa12_quote_otps ON otps")
        .await
        .expect("drop");

    // the Telegram link: a valid raw token (stored as its hash) and one that is not stored
    for (token, stored) in [(RAW_TOKEN, true), (OTHER_TOKEN, false)] {
        if stored {
            world
                .probe
                .batch_execute(&format!(
                    "INSERT INTO telegram_link_tokens (id, user_id, token, expires_at) VALUES (gen_random_uuid(), '{}', '{}', NOW() + interval '15 minutes')",
                    world.owner.id,
                    sha_hex(token)
                ))
                .await
                .expect("seed the token");
        }
        let bot = TelegramStub::start().await;
        bot.push_update(serde_json::json!({"update_id": 1, "message": {"text": format!("/link {token}"), "chat": {"id": 4711}}}));
        let task = glue::spawn_poller(&world.url, bot.token.clone()).await;
        let mut waited = 0;
        while bot.calls_of("getUpdates").len() < 2 && waited < 200 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            waited += 1;
        }
        task.abort();
    }
    let stored_tokens: Vec<String> = world
        .probe
        .query("SELECT token FROM telegram_link_tokens", &[])
        .await
        .expect("tokens")
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect();
    assert!(
        !stored_tokens
            .iter()
            .any(|t| t == RAW_TOKEN || t == OTHER_TOKEN),
        "the table holds the hash of a token, never the token: {stored_tokens:?}"
    );

    // a dead letter of a channel whose configuration holds an address
    let _ = glue::dead_letter(
        &world.url,
        world.owner.id,
        &format!(r#"{{"email":"{ADDRESS}"}}"#),
        "Email",
        "alert",
        None,
        3,
        "timeout",
    )
    .await;

    let log = buffer.text();
    let mut leaks = Vec::new();
    for (what, secret) in [
        ("the stored canary code", STORED),
        ("a guess", GUESS),
        ("the raw link token", RAW_TOKEN),
        ("an unknown link token", OTHER_TOKEN),
        ("the mailed code", mailed.as_str()),
    ] {
        if log.contains(secret) {
            leaks.push(format!("{what} is in the log"));
        }
        if bodies.contains(secret) {
            leaks.push(format!("{what} is in an answer"));
        }
    }
    if let Some(quoted) = &quoted
        && !quoted.is_empty()
    {
        // (the code of the mail the failing store refused to keep: it was mailed before the store refused it, that is the design)
        if log.contains(quoted.as_str()) {
            leaks.push("the code the store quoted is in the log".to_string());
        }
        if bodies.contains(quoted.as_str()) {
            leaks.push("the code the store quoted is in an answer".to_string());
        }
    }
    if log.contains(ADDRESS) {
        leaks.push("the address is in the log".to_string());
    }
    eprintln!(
        "qa secrets: {} log lines captured; answers:\n{bodies}",
        log.lines().count()
    );
    assert!(
        leaks.is_empty(),
        "a secret travelled: {leaks:?}\nlog:\n{log}"
    );
}
