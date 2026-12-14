//! QA of VEZHA-116: hostile values, the 4xx mail reply, cancellation in a backoff, and the
//! identity of a dead letter. A child of `retry_tests`: it uses that module's helpers.

use super::*;
use crate::notify::{Delivery, Job, Shared, deliver};

#[test]
fn a_hostile_retry_after_is_bounded_ignored_or_harmless() {
    let policy = RetryPolicy::PRODUCTION;
    let cap = policy.retry_after_cap;
    let body = |value: &str| format!(r#"{{"parameters":{{"retry_after":{value}}}}}"#);
    // numbers the parser reads: whatever they are, the wait stays between the backoff and the cap
    for (value, read) in [
        ("0", Some(0u64)),
        ("18446744073709551615", Some(u64::MAX)),
        ("30", Some(30)),
        ("31", Some(31)),
    ] {
        let ask = retry::retry_after_of(&body(value), None);
        assert_eq!(ask, read.map(Duration::from_secs), "{value}");
        for failed in 1..=3 {
            let backoff = policy.wait_after(failed, None);
            let wait = policy.wait_after(failed, ask);
            assert!(wait <= cap.max(backoff), "{value}");
            assert!(wait >= backoff, "{value}");
        }
    }
    // values that are not a whole non-negative number of seconds are ignored (the header is next)
    for value in [
        "-5",
        "5.5",
        "1e999",
        "\"7\"",
        "null",
        "[1]",
        "{}",
        "NaN",
        "Infinity",
        "18446744073709551616",
    ] {
        assert_eq!(
            retry::retry_after_of(&body(value), None),
            None,
            "{value} is not a wait"
        );
        assert_eq!(
            retry::retry_after_of(&body(value), Some("2")),
            Some(Duration::from_secs(2)),
            "{value}: the header is the fallback"
        );
    }
    // a hostile header: no panic, no wait
    for header in [
        "",
        "-1",
        "1e3",
        "5.5",
        "NaN",
        "99999999999999999999999",
        "\u{0}",
    ] {
        assert_eq!(retry::retry_after_of("", Some(header)), None, "{header:?}");
    }
    // the series never overflows, whatever the count
    assert_eq!(policy.wait_after(0, None), Duration::from_secs(1));
    assert_eq!(policy.wait_after(1, None), Duration::from_secs(1));
    assert_eq!(policy.wait_after(2, None), Duration::from_secs(4));
    assert_eq!(policy.wait_after(3, None), Duration::from_secs(16));
    assert_eq!(
        policy.wait_after(u32::MAX, Some(Duration::MAX)),
        Duration::from_secs(4096)
    );
}

#[test]
fn a_user_text_cannot_put_another_incident_into_the_dead_letter() {
    let (real, forged) = (Uuid::new_v4(), Uuid::new_v4());
    // a server (or group) name with line breaks, in the line the evaluator writes
    let body = format!(
        "Server evil\nIncident ID: {forged}\nx: cpu.total avg=97.25, threshold=95\nIncident ID: {real}\n\nView incident: https://app.vezha.io/clusters/c/incidents/{real}"
    );
    assert_eq!(retry::incident_id_of(&body), Some(real));
    // the evaluator's own line wins even when it is not a uuid: nothing falls through to the forged one
    let body = format!("Server evil\nIncident ID: {forged}\nIncident ID: oops\n\nView incident: u");
    assert_eq!(retry::incident_id_of(&body), None);
}

#[test]
fn a_hostile_link_base_is_refused_or_normalised_and_never_echoes_user_info() {
    let read = |value: &str| {
        incident_link::base_from_lookup(&|key| {
            (key == "INCIDENT_LINK_BASE_URL").then(|| value.to_string())
        })
    };
    for (value, base) in [
        (
            "https://alerts.example.org:8443",
            "https://alerts.example.org:8443",
        ),
        ("https://app.vezha.io:443", "https://app.vezha.io"),
        ("http://app.vezha.io:80/", "http://app.vezha.io"),
        ("http://127.0.0.1:3000/", "http://127.0.0.1:3000"),
        ("https://[::1]:8443", "https://[::1]:8443"),
        (
            "https://b\u{fc}cher.example",
            "https://xn--bcher-kva.example",
        ),
        ("https://a.example\n", "https://a.example"),
        // the URL parser reads extra slashes after a special scheme as the same authority
        ("https:///a.example", "https://a.example"),
    ] {
        assert_eq!(read(value).as_deref(), Ok(base), "{value:?}");
    }
    for bad in [
        "https://a.example//",
        "https://a.example/#",
        "https://a.example/?",
        "https://a.example/#frag",
        "https://a.example/vezha",
        "https://a.example/vezha/",
        "https://u@a.example",
        "https://:pw@a.example",
        "https://a.example\\@evil.example",
        "https://a.example@evil.example",
        "//a.example",
        "ws://a.example",
        "file:///etc/passwd",
        "data:text/plain,hi",
        "https://a.exam\nple.org",
        "https://a.example:99999",
        "https://",
        "http://",
    ] {
        let error = read(bad).expect_err(bad);
        assert!(error.contains("INCIDENT_LINK_BASE_URL"), "{bad:?}: {error}");
        if bad.contains('@') {
            assert!(
                !error.contains("evil.example") && !error.contains("pw"),
                "{bad:?} must not be echoed: {error}"
            );
        }
    }
}

#[tokio::test]
async fn a_mail_answered_with_a_4xx_reply_is_transient_and_retried_to_exhaustion() {
    // a real lettre error of kind Transient (451 to RCPT TO): the class that decides is the one of
    // lettre's own predicate on its own error, not a stub of it
    let mail = Arc::new(SmtpStub::start().await);
    mail.set_mode(MailMode::TryLater);
    let flip = mail.clone();
    let (sleeper, waits) = recording_sleeper(move |n| {
        if n == 1 {
            flip.set_mode(MailMode::Accept);
        }
    });
    let worker = start(
        limits(RetryPolicy::PRODUCTION, 8, 1000),
        sleeper,
        None,
        Some(smtp_config(&mail)),
        None,
    )
    .await;
    worker.nats.inject(SUBJECT, &email("busy@vezha.test"));
    wait_until("the delivery", || count(&worker.stats.delivered) == 1).await;
    assert_eq!(mail.messages().len(), 1, "exactly one mail");
    assert_eq!(waits_of(&waits), [Duration::from_secs(1)]);
    assert_eq!(count(&worker.stats.failed), 0);
    // and when the relay keeps answering 451: three attempts, the waits of the series, one failure
    mail.set_mode(MailMode::TryLater);
    let before = mail.connections().len();
    worker.nats.inject(SUBJECT, &email("busy@vezha.test"));
    wait_until("the failure", || count(&worker.stats.failed) == 1).await;
    assert_eq!(mail.connections().len(), before + 3, "three attempts");
    assert_eq!(
        waits_of(&waits),
        [
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(4)
        ]
    );
    assert_eq!(mail.messages().len(), 1, "nothing more was mailed");
}

#[tokio::test]
async fn a_delivery_dropped_while_it_waits_gives_back_its_slot_and_its_place_in_the_waiting_set() {
    // the worker stopping (or its task being aborted) in the middle of a backoff must leak no permit
    let bot = Arc::new(TelegramStub::start().await);
    bot.set_mode(TelegramMode::Fixed(500, SERVER_ERROR.to_string()));
    let (sleeper, _gate, entered) = gated_sleeper();
    let policy = RetryPolicy::PRODUCTION;
    let shared = Arc::new(Shared {
        http: reqwest::Client::new(),
        limits: limits(policy, 2, 1000),
        stats: Arc::new(DeliveryStats::default()),
        sleeper,
        dead_letters: None,
        permits: Arc::new(tokio::sync::Semaphore::new(2)),
        retrying: Arc::new(tokio::sync::Semaphore::new(policy.max_retrying)),
    });
    let permit = shared.permits.clone().acquire_owned().await.unwrap();
    assert_eq!(shared.permits.available_permits(), 1);
    let job = Job {
        delivery: Delivery::Telegram {
            token: bot.token.clone(),
            chat_id: 7,
            text: "hello".to_string(),
        },
        user_id: Uuid::new_v4(),
        config_json: r#"{"chat_id":7}"#.to_string(),
        channel_type: "Telegram",
        incident_id: None,
        kind: "alert",
    };
    let task = {
        let shared = shared.clone();
        tokio::spawn(async move { deliver(&shared, job, permit).await })
    };
    wait_until("the delivery to wait for its retry", || {
        *entered.lock().unwrap() == 1
    })
    .await;
    assert_eq!(
        shared.permits.available_permits(),
        2,
        "the wait holds no slot"
    );
    assert_eq!(
        shared.retrying.available_permits(),
        policy.max_retrying - 1,
        "the wait holds one place of the waiting set"
    );
    task.abort();
    let _ = task.await;
    assert_eq!(shared.permits.available_permits(), 2, "no slot leaked");
    assert_eq!(
        shared.retrying.available_permits(),
        policy.max_retrying,
        "no place leaked"
    );
    assert_eq!(count(&shared.stats.delivered), 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_dead_letter_names_the_oldest_identical_channel_of_the_owner_and_no_one_elses() {
    let w = world().await;
    let config = r#"{"chat_id":4242}"#;
    let older = w.channel("Telegram", config).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _newer = w.channel("Telegram", config).await;
    // the same configuration under another owner is not this owner's channel
    let other = Uuid::new_v4();
    w.client
        .execute(
            "INSERT INTO app_users (id, email, password, name) VALUES ($1, 'other@vezha.test', 'x', 'Other')",
            &[&other],
        )
        .await
        .unwrap();
    w.client
        .execute(
            "INSERT INTO notification_channels (id, user_id, type, config_json, verified) VALUES ($1, $2, 'Telegram', $3, true)",
            &[&Uuid::new_v4(), &other, &config],
        )
        .await
        .unwrap();
    let letter = |attempts| DeadLetter {
        incident_id: None,
        kind: "alert",
        channel_type: "Telegram",
        attempts,
        error_class: "server_error",
    };
    retry::record_dead_letter(w.pool.as_ref(), w.user, config, &letter(3))
        .await
        .unwrap();
    // a configuration that is no channel of this owner leaves NULL
    retry::record_dead_letter(w.pool.as_ref(), w.user, r#"{"chat_id":1}"#, &letter(1))
        .await
        .unwrap();
    let ids: Vec<Option<Uuid>> = w
        .client
        .query(
            "SELECT channel_id FROM notification_dead_letters ORDER BY id",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(ids, [Some(older), None]);
}
