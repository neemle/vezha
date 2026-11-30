//! QA attack on the VEZHA-127 channel validation: the address check against what the mail sender
//! really does, the Telegram chat ids against what `notify` reads, legacy rows and the body cap.

use super::channel_config::is_mailable_address;

/// What the SMTP adapter does with the stored text, END TO END (VEZHA-36 O4b: the oracle used to be a `lettre` message built here; the
/// backend names no mail library now, so the oracle is the real `SmtpMailer` sending to the in-process relay): the untrimmed mailbox parse
/// of `to`, the message build and its checks, the dialogue. Returns the message the relay received (headers, blank line, body) when the
/// sender gets that far, `None` when it refuses the address before any connection.
fn sender_message(to: &str) -> Option<Vec<u8>> {
    use vezha_application::{Mail, MailError, MailLimits, MailStage};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        // (a relay that takes an internationalised address: the corpus has IDN recipients, which need SMTPUTF8)
        let stub = crate::mail_stub::SmtpStub::start_with_smtputf8().await;
        let mailer = crate::mail_stub::SmtpConfig {
            host: stub.host().to_string(),
            port: stub.port(),
            user: "u".to_string(),
            pass: "p".to_string(),
            from: "Vezha <noreply@vezha.test>".to_string(),
        }
        .mailer();
        let mail = Mail {
            to: to.to_string(),
            subject: "subject".to_string(),
            body: "body".to_string(),
        };
        let limits = MailLimits {
            connect_timeout: std::time::Duration::from_secs(2),
            total_timeout: std::time::Duration::from_secs(5),
        };
        match mailer.send(&mail, limits).await {
            Ok(()) => stub
                .messages()
                .into_iter()
                .next()
                .map(|message| message.data.into_bytes()),
            Err(MailError::Failed {
                stage: MailStage::InvalidFrom | MailStage::InvalidTo | MailStage::BuildMessage,
                ..
            }) => None,
            Err(other) => panic!("the relay should have taken {to:?}: {other:?}"),
        }
    })
}

fn corpus() -> Vec<String> {
    let mut all: Vec<String> = [
        "ops@vezha.test",
        "Name <a@x.test>",
        "\"Name, With Comma\" <a@x.test>",
        "Name <a@x.test",
        "<a@x.test>",
        "a@x.test>",
        "\"quoted local\"@x.test",
        "\"quoted@at\"@x.test",
        "\"a\\\"b\"@x.test",
        "a+tag+more@x.test",
        "a.b.c@x.test",
        ".a@x.test",
        "a.@x.test",
        "a..b@x.test",
        "a@x..test",
        "a@x.test.",
        "a@.x.test",
        "a@-x.test",
        "a@x-.test",
        "a@x_y.test",
        "a@xn--mnchen-3ya.de",
        "a@m\u{fc}nchen.de",
        "a@\u{43f}\u{440}\u{438}\u{43c}\u{435}\u{440}.\u{440}\u{444}",
        "\u{43f}\u{43e}\u{447}\u{442}\u{430}@\u{43f}\u{440}\u{438}\u{43c}\u{435}\u{440}.\u{440}\u{444}",
        "\u{fc}ser@x.test",
        "a@[127.0.0.1]",
        "a@127.0.0.1",
        "a@[IPv6:::1]",
        "a@::1",
        "a@localhost",
        "Dr. Who <a@localhost>",
        "a@b",
        "a@b.c",
        "a(comment)@x.test",
        "a@x.test(comment)",
        "(comment)a@x.test",
        "Name (c) <a@x.test>",
        "a b@x.test",
        "a@x .test",
        "a@@x.test",
        "@x.test",
        "a@",
        "@",
        "",
        " ",
        "a",
        "a@x.test b@y.test",
        "a@x.test,b@y.test",
        "Group: a@x.test, b@y.test;",
        " a@x.test",
        "a@x.test ",
        "\ta@x.test",
        "a@x.test\t",
        "a@x.test\n",
        "a@x.test\r\n",
        "a@x.test\r\nBcc: v@y.test",
        "a@x.test\0",
        "a\0@x.test",
        "Name\0 <a@x.test>",
        "Name\n <a@x.test>",
        "Na\u{7f}me <a@x.test>",
        "\u{a0}a@x.test",
        "a@x.test\u{a0}",
        "a@x.test\u{2003}",
        "a@x.test\u{200b}",
        "a\u{200b}@x.test",
        "a@x\u{200b}.test",
        "a@x.test\u{2028}",
        "\u{feff}a@x.test",
        "a@x.test\u{feff}",
        "a@\u{ff21}.test",
        "a@x.\u{ff54}est",
        "\u{202e}a@x.test",
        "Name \u{1f600} <a@x.test>",
        "a\u{1f600}@x.test",
        "a@x.\u{1f600}",
        "\"\" <a@x.test>",
        "\" \" <a@x.test>",
        "<>",
        "<a@x.test><b@y.test>",
        "Na<me <a@x.test>",
        "Name <a@x.test> <b@y.test>",
        "mailto:a@x.test",
        "a%40x.test",
        "a@x.test?subject=1",
        "a!#$%&'*+/=?^_`{|}~-@x.test",
        "a;b@x.test",
        "a,b@x.test",
        "a:b@x.test",
        "a<b@x.test",
        "a>b@x.test",
        "a[b]@x.test",
        "a\\b@x.test",
        "\"a\\\"@x.test",
        "\"unterminated@x.test",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    // lengths: local part 63..66, domain 253..256, labels 63/64
    for local in [1usize, 63, 64, 65, 66, 255] {
        all.push(format!("{}@x.test", "a".repeat(local)));
    }
    for total in [250usize, 253, 254, 255, 256, 300] {
        // labels of at most 63 characters joined to the wanted total length, ending in `.test`
        let mut domain = String::new();
        while domain.len() + 5 < total {
            let room = total - domain.len() - 5;
            let label = room.saturating_sub(1).clamp(1, 63);
            domain.push_str(&"d".repeat(label));
            domain.push('.');
        }
        domain.push_str("test");
        all.push(format!("a@{domain}"));
    }
    for label in [62usize, 63, 64, 65] {
        all.push(format!("a@{}.test", "l".repeat(label)));
    }
    for len in [200usize, 254, 300, 1000, 5000, 8000, 8191, 9000, 70_000] {
        all.push(format!("{}@x.test", "a".repeat(len)));
        all.push(format!("{} <a@x.test>", "N".repeat(len)));
        all.push(format!("\"{}\" <a@x.test>", "N ".repeat(len / 2)));
        all.push(format!("a@{}.test", "a.".repeat(len / 2)));
        all.push(format!("{}a@x.test", "(".repeat(len)));
        all.push(format!("a@x.test{}", ")".repeat(len)));
        all.push("<".repeat(len));
        all.push(format!("{}a@x.test", " ".repeat(len)));
    }
    all
}

fn show(s: &str) -> String {
    let mut t: String = s.chars().take(60).flat_map(|c| c.escape_debug()).collect();
    if s.chars().count() > 60 {
        t.push_str(&format!("...({} bytes)", s.len()));
    }
    t
}

/// The header names of a formatted message (continuation lines folded away).
fn header_names(formatted: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(formatted);
    let head = text.split("\r\n\r\n").next().unwrap_or("");
    head.split("\r\n")
        .filter(|line| !line.starts_with([' ', '\t']))
        .map(|line| line.split(':').next().unwrap_or("").to_string())
        .collect()
}

/// Differential, one way: nothing the sender cannot read is ever stored. Every address the check
/// accepts is one `send_email` builds a message for (the untrimmed mailbox parse and the message
/// build), and that message carries the headers of a plain notification only (no second `To`, no
/// `Bcc`, nothing injected through the address).
#[test]
fn every_accepted_address_is_one_the_sender_builds_a_message_for() {
    let corpus = corpus();
    assert!(
        corpus.len() > 150,
        "the corpus is a real one: {}",
        corpus.len()
    );
    let mut accepted_count = 0;
    for address in &corpus {
        if !is_mailable_address(address) {
            continue;
        }
        accepted_count += 1;
        // (VEZHA-36 O4b QA, D2: the adapter REFUSES a header line over 998 octets (`BuildMessage`, `0x00FF000A` for `send-otp`), where lettre wrote
        // the long `To:` line and the relay decided. The dev's version of this test let a text whose `To:` line passes the limit through as a
        // known exception; `parse_mailbox` now says no to such a text, so NOTHING the check accepts is refused by the sender any more.)
        let formatted = sender_message(address)
            .unwrap_or_else(|| panic!("accepted but the sender fails on it: {}", show(address)));
        let names = header_names(&formatted);
        assert_eq!(
            names.iter().filter(|name| name.as_str() == "To").count(),
            1,
            "{}: {names:?}",
            show(address)
        );
        for name in &names {
            assert!(
                matches!(
                    name.as_str(),
                    "From"
                        | "To"
                        | "Subject"
                        | "Date"
                        | "MIME-Version"
                        | "Content-Type"
                        | "Content-Transfer-Encoding"
                        | "Message-ID"
                ),
                "{}: an unexpected header {name:?}",
                show(address)
            );
        }
    }
    assert!(accepted_count > 40, "{accepted_count}");
    // D2 (VEZHA-36 O4b QA): the corpus holds display names whose `To:` line passes 998 octets; the check refuses every one of them now
    // (a name of one unbroken word, which the header writer cannot fold; a name with blanks is folded and sent)
    let over_long: Vec<&String> = corpus
        .iter()
        .filter(|a| {
            "To: ".len() + a.len() > 998
                && a.strip_suffix(" <a@x.test>")
                    .is_some_and(|name| !name.is_empty() && name.chars().all(|c| c == 'N'))
        })
        .collect();
    assert!(
        !over_long.is_empty(),
        "the corpus has an over-long display name"
    );
    for address in &over_long {
        assert!(
            !is_mailable_address(address),
            "an over-long display name is stored: {}",
            show(address)
        );
    }
}

/// D2 through the route's own validation: a display name that makes the `To:` line pass 998 octets is refused when the channel is created
/// (`invalid email address`), not stored and refused at every send (the worker would dead-letter the alert, `send-otp` would answer 500).
#[test]
fn a_display_name_that_the_sender_cannot_send_is_refused_when_the_channel_is_created() {
    use super::channel_config::{Refusal, validate_new_channel};
    let long = format!("{} <ops@vezha.test>", "N".repeat(1000));
    assert_eq!(
        validate_new_channel("Email", Some(&long), "").err(),
        Some(Refusal::EmailAddress)
    );
    let as_config = serde_json::json!({ "email": long }).to_string();
    assert_eq!(
        validate_new_channel("Email", None, &as_config).err(),
        Some(Refusal::EmailConfig)
    );
    // the longest one the sender sends is stored, and is mailable
    let fine = format!("{} <ops@vezha.test>", "N".repeat(900));
    assert!(validate_new_channel("Email", Some(&fine), "").is_ok());
}

/// Differential, the other way: nothing the sender reads and the old check accepted is refused,
/// except what the ticket removes on purpose (a control character anywhere in the address). The
/// old check was `contains('@') && contains('.')`.
#[test]
fn no_address_the_sender_reads_and_the_old_check_accepted_is_refused_without_a_control_character() {
    let mut refused_on_purpose = Vec::new();
    for address in corpus() {
        let old_accepts = address.contains('@') && address.contains('.');
        if !old_accepts || sender_message(&address).is_none() || is_mailable_address(&address) {
            continue;
        }
        assert!(
            address.chars().any(char::is_control),
            "refused although the sender reads it and the old check accepted it: {}",
            show(&address)
        );
        refused_on_purpose.push(address);
    }
    // the shapes that make a mail header out of the address: trailing / leading CR, LF, TAB
    for shape in ["a@x.test\r\n", "a@x.test\n", "a@x.test\t", "\ta@x.test"] {
        assert!(
            refused_on_purpose.iter().any(|a| a == shape),
            "{shape:?} is read by the sender and is refused here on purpose"
        );
    }
}

/// What the sender takes and the check keeps accepting, by name: the realistic shapes (display
/// names, quoted local parts, plus-addressing, IDN in both spellings, IP-domain without brackets,
/// local part of 64 bytes, a domain of 254).
#[test]
fn the_realistic_shapes_the_sender_reads_stay_accepted() {
    for address in [
        "Name <a@x.test>",
        "\"Name, With Comma\" <a@x.test>",
        "<a@x.test>",
        "\"quoted local\"@x.test",
        "a+tag+more@x.test",
        "a.b.c@x.test",
        "a@xn--mnchen-3ya.de",
        "a@m\u{fc}nchen.de",
        "\u{43f}\u{43e}\u{447}\u{442}\u{430}@\u{43f}\u{440}\u{438}\u{43c}\u{435}\u{440}.\u{440}\u{444}",
        "a@127.0.0.1",
        "a!#$%&'*+/=?^_`{|}~-@x.test",
    ] {
        assert!(is_mailable_address(address), "{}", show(address));
    }
    let local_64 = format!("{}@x.test", "a".repeat(64));
    assert!(is_mailable_address(&local_64));
    // what the sender cannot read is refused: 65 bytes of local part, a 255-byte domain, a label of
    // 64, trailing dot, empty label, a list, trailing text
    for address in [
        format!("{}@x.test", "a".repeat(65)),
        format!("a@{}.test", "l".repeat(64)),
        "a@x.test.".to_string(),
        "a@x..test".to_string(),
        ".a@x.test".to_string(),
        "a..b@x.test".to_string(),
        "a@x.test,b@y.test".to_string(),
        "a@x.test b@y.test".to_string(),
        "a@[IPv6:::1]".to_string(),
        "<>".to_string(),
        "a@@x.test".to_string(),
    ] {
        assert!(
            sender_message(&address).is_none() == !is_mailable_address(&address),
            "the check and the sender disagree on {}",
            show(&address)
        );
        assert!(!is_mailable_address(&address), "{}", show(&address));
    }
}

/// The cap is measured on the string that is STORED: for the address field that is the config
/// built from it, whose JSON escapes (the quotes of a display name) are longer than the address.
/// The boundary is exact on the built config, not on the address.
#[test]
fn the_cap_is_exact_on_the_config_built_from_the_address_field() {
    use super::channel_config::{MAX_CONFIG_JSON_BYTES, Refusal, validate_new_channel};
    // "<N N N...>" <a@x.test> : two quotes that the config escapes, 10 + 2 bytes of JSON around. The name has a blank at every other
    // position (VEZHA-36 O4b QA, D2: a long name WITHOUT blanks makes a `To:` line past 998 octets that the sender refuses and the
    // check therefore refuses too; the header writer folds a name with blanks)
    let address = |fill: usize| {
        let name: String = (0..fill)
            .map(|i| if i % 2 == 1 { ' ' } else { 'N' })
            .collect();
        format!("\"{name}\" <a@x.test>")
    };
    let built_len = |fill: usize| {
        serde_json::json!({ "email": address(fill) })
            .to_string()
            .len()
    };
    let fill_at_cap = (0..MAX_CONFIG_JSON_BYTES)
        .rev()
        .find(|fill| built_len(*fill) == MAX_CONFIG_JSON_BYTES)
        .expect("a fill whose built config is exactly 8 KiB");
    assert!(
        address(fill_at_cap).len() < MAX_CONFIG_JSON_BYTES - 2,
        "the address itself is shorter than the stored config (escapes)"
    );
    let at_cap = validate_new_channel("Email", Some(&address(fill_at_cap)), "")
        .expect("exactly 8 KiB of stored config is accepted");
    assert_eq!(at_cap.config_json.len(), MAX_CONFIG_JSON_BYTES);
    assert_eq!(
        validate_new_channel("Email", Some(&address(fill_at_cap + 1)), ""),
        Err(Refusal::ConfigTooLarge),
        "one byte more of stored config is refused although the address is under 8 KiB"
    );
}

// ---- route probes -----------------------------------------------------------------------------

use super::characterization::{
    Env, TestDirs, Who, assert_clean_environment, build_unconnected_app,
    build_unseeded_database_app, token_spec,
};
use super::http_harness::{HttpResponse, TestRequest, next_client_ip};

async fn post_raw(built: &super::characterization::Built, raw: Vec<u8>) -> HttpResponse {
    let token = built
        .app
        .stub
        .mint(&token_spec(Who::User, built.fixture.as_ref()));
    let request = TestRequest::new("POST", "/api/notifications/channels")
        .client_ip(&next_client_ip())
        .bearer(&token)
        .body("application/json", raw);
    built.app.fetch(request).await
}

/// The request body limit (axum's 2 MiB default, no `DefaultBodyLimit` override in the router) is
/// what refuses a huge body, BEFORE the handler runs: a 5 MiB body is a 413 from the extractor (no
/// JSON parse, no channel work, nothing echoed), while a body just under 2 MiB reaches the
/// handler, is parsed and meets the 8 KiB cap as a fixed 400 0x00060021.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_huge_body_is_refused_by_the_body_limit_and_a_big_one_by_the_cap() {
    assert_clean_environment();
    let built = build_unseeded_database_app(Env::Plain, &TestDirs::create()).await;
    let five = format!(
        r#"{{"type":"Telegram","configJson":"{}"}}"#,
        "needle".repeat(5 * 1024 * 1024 / 6)
    );
    assert!(five.len() > 5_000_000);
    let huge = post_raw(&built, five.into_bytes()).await;
    assert_eq!(huge.status, axum::http::StatusCode::PAYLOAD_TOO_LARGE);
    assert!(!huge.text().contains("needle"), "{:.200}", huge.text());
    assert!(huge.text().len() < 200, "a short fixed text");

    let under = format!(
        r#"{{"type":"Telegram","configJson":"{}"}}"#,
        "a".repeat(2 * 1024 * 1024 - 200)
    );
    let big = post_raw(&built, under.into_bytes()).await;
    assert_eq!(
        (big.status, code_of(&big).as_deref()),
        (axum::http::StatusCode::BAD_REQUEST, Some("0x00060021")),
        "{:.200}",
        big.text()
    );
}

/// The extractor's own answers for a wrongly typed field (422) and for broken JSON (400) name the
/// field and the TYPE that was expected. serde also quotes a SCALAR that has the wrong type
/// (`integer `5``), which is why this test only pins what matters for a secret: a string, an
/// array and an object (an address, a config, a token) are never repeated.
#[tokio::test]
async fn a_mistyped_field_is_a_422_that_never_repeats_a_string_or_a_structure() {
    assert_clean_environment();
    let built = build_unconnected_app(Env::Plain, &TestDirs::create()).await;
    for (raw, secret) in [
        (
            r#"{"type":"Email","email":{"a":"s3cret-token-1"}}"#,
            "s3cret-token-1",
        ),
        (
            r#"{"type":"Email","email":["s3cret-token-2"]}"#,
            "s3cret-token-2",
        ),
        (
            r#"{"type":"Telegram","configJson":{"chat_id":5,"t":"s3cret-token-3"}}"#,
            "s3cret-token-3",
        ),
        (
            r#"{"type":["s3cret-token-4"],"email":"a@x.test"}"#,
            "s3cret-token-4",
        ),
        (
            r#"{"type":"Email","displayName":["s3cret-token-5"]}"#,
            "s3cret-token-5",
        ),
    ] {
        let response = post_raw(&built, raw.as_bytes().to_vec()).await;
        assert_eq!(
            response.status,
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "{raw}: {}",
            response.text()
        );
        // VEZHA-64 (6): the framework text is dropped, the answer is the envelope with the
        // fixed code of a body that does not fit
        assert!(
            response.text().contains("0x00FF0013"),
            "{}",
            response.text()
        );
        assert!(!response.text().contains(secret), "{}", response.text());
    }
    // broken JSON: the position, never the text
    let broken = post_raw(
        &built,
        br#"{"type":"Email","email":"s3cret-token-6"#.to_vec(),
    )
    .await;
    assert_eq!(broken.status, axum::http::StatusCode::BAD_REQUEST);
    assert!(
        !broken.text().contains("s3cret-token-6"),
        "{}",
        broken.text()
    );
}

/// Telegram chat ids as the route sees them: a group or channel id is negative
/// (`-1001234567890`), the i64 limits are accepted, and what the consumer cannot read as a
/// non-zero i64 (0, an exponent or a fraction, past i64) is refused with the stable code.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn telegram_chat_ids_at_the_route_are_exactly_what_the_consumer_reads() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let post = |config: &str| {
        let body = serde_json::json!({ "type": "tElEgRaM", "configJson": config }).to_string();
        let built = &built;
        async move { post_raw(built, body.into_bytes()).await }
    };
    for id in [
        "-1001234567890",
        "1",
        "-1",
        "9223372036854775807",
        "-9223372036854775808",
    ] {
        let config = format!(r#"{{"chat_id":{id}}}"#);
        let answer = post(&config).await;
        assert_eq!(
            answer.status,
            axum::http::StatusCode::OK,
            "{id}: {}",
            answer.text()
        );
        assert_eq!(answer.json()["type"], "Telegram");
        assert_eq!(
            answer.json()["configJson"],
            config.as_str(),
            "stored as submitted"
        );
        let stored: serde_json::Value =
            serde_json::from_str(answer.json()["configJson"].as_str().unwrap()).unwrap();
        assert_eq!(
            stored["chat_id"].as_i64().map(|n| n.to_string()).as_deref(),
            Some(id)
        );
    }
    for id in [
        "0",
        "-0",
        "1e3",
        "1E3",
        "5.0",
        "-1.5e2",
        "9223372036854775808",
        "-9223372036854775809",
        "\"-1001234567890\"",
        "null",
    ] {
        let answer = post(&format!(r#"{{"chat_id":{id}}}"#)).await;
        assert_eq!(
            (answer.status, code_of(&answer).as_deref()),
            (axum::http::StatusCode::BAD_REQUEST, Some("0x00060023")),
            "{id}: {}",
            answer.text()
        );
    }
}

// ---- legacy rows (database tier) --------------------------------------------------------------

use super::characterization::{build_database_app, call, code_of};
use super::http_characterization_alerts_tests::SUITE;
use super::mail_stub::MailMode;

/// Channels stored before the validation (a type in another letter case, a config it would
/// refuse) are listed exactly as stored and met by send-otp the way they always were: no panic, no
/// mail for a row that is not an Email channel or has no address, a failure (not a 2xx) for an
/// address the sender cannot read.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn legacy_channel_rows_are_listed_unchanged_and_met_by_send_otp_without_a_panic() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    let owner = built.fixture.as_ref().unwrap().id("owner_user_id");
    let client = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "qa127-legacy-seed",
    )
    .await
    .expect("connect the seeding connection");
    // (type, config, send-otp status, send-otp code)
    let legacy: [(&str, &str, u16, &str); 8] = [
        (
            "email",
            r#"{"email":"legacy-lower@vezha.test"}"#,
            400,
            "0x0006000D",
        ),
        ("EMAIL", r#"{"email":"#, 400, "0x0006000D"),
        ("Telegram", "{}", 400, "0x0006000D"),
        ("telegram", r#"{"chat_id":"7"}"#, 400, "0x0006000D"),
        ("Webhook", "{}", 400, "0x0006000D"),
        ("Email", "not json", 400, "0x00060010"),
        ("Email", r#"{"email":5}"#, 400, "0x00060010"),
        ("Email", r#"{"email":"not an address"}"#, 500, "0x00FF0009"),
    ];
    let mut ids = Vec::new();
    for (kind, config, _, _) in legacy {
        let id = uuid::Uuid::new_v4();
        client
            .execute(
                "INSERT INTO notification_channels (id, user_id, type, config_json, verified) \
                 VALUES ($1, $2, $3, $4, false)",
                &[&id, &owner, &kind, &config],
            )
            .await
            .expect("a legacy row");
        ids.push(id.to_string());
    }

    let list = call(
        &built,
        Some(Who::Owner),
        "GET",
        "/api/notifications/channels",
        None,
    )
    .await;
    assert_eq!(list.status, axum::http::StatusCode::OK, "{}", list.text());
    let listed = list.json();
    for ((kind, config, _, _), id) in legacy.iter().zip(&ids) {
        let row = listed
            .as_array()
            .unwrap()
            .iter()
            .find(|channel| channel["id"] == id.as_str())
            .unwrap_or_else(|| panic!("{kind} {config}: not listed"));
        assert_eq!(row["type"], *kind, "the listing shows the type as stored");
        assert_eq!(
            row["configJson"], *config,
            "the listing shows the config as stored"
        );
        assert_eq!(row["verified"], false);
    }

    for ((kind, config, status, code), id) in legacy.iter().zip(&ids) {
        let path = format!("/api/notifications/channels/{id}/send-otp");
        let answer = call(&built, Some(Who::Owner), "POST", &path, None).await;
        assert_eq!(
            (answer.status.as_u16(), code_of(&answer).as_deref()),
            (*status, Some(*code)),
            "{kind} {config}: {}",
            answer.text()
        );
    }
    assert!(
        built
            .mail
            .as_ref()
            .expect("a mail env")
            .messages()
            .is_empty(),
        "no mail went out for a legacy row"
    );
}
