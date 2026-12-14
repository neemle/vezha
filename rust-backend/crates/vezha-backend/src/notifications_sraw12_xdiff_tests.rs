//! VEZHA-29 S-RAW-12: the differential of the legacy per-user Email / Telegram channel path, recorded on the tree BEFORE its SQL moved
//! behind the `PersonalChannels` and `MailGuard` ports (`17ee4c99`: `http/notifications.rs`, `notify.rs`, `notify/retry.rs` and
//! `verification_mail_guard.rs` still holding the 28 statements) and committed as `notifications_sraw12_xdiff_matrix.txt`; the tree
//! that moves the statements runs the SAME file against that transcript, so a line that changes is a line the move owns (TESTING.md
//! `## VEZHA-29 S-RAW-12` lists every one). Nothing here names a statement or a port: the HTTP stack, the probe connection (SQL of the
//! test's own) and `sraw12_xdiff_glue.rs` (the one file that is not the same on both trees: it hands the worker its database).
//!
//! The harness learned from the S-RAW-3 QA: the snapshot of the tables is taken AFTER a situation was applied (QF-1) and put back after
//! every write, so every request of a situation runs on the situation and not on the fixture.
//!
//! Per situation (a world of its own: a database, an app, an SMTP stub):
//!
//! * the SEVEN routes (`list`, `create`, `delete`, `display-name`, `telegram link`, `send-otp`, `verify-otp`) for four callers
//!   (anonymous, the owner of the channels, another user, a platform admin) on the six kinds of channel (unverified Email, verified
//!   Email, Telegram, an Email with no usable address, an Email with no address, the other user's channel, a CLUSTER channel that the
//!   personal routes must not touch, an id nobody has), after every write the rows of the nine tables the path reads and writes;
//! * the mail the stub received (recipient, subject; the code of a mail is `<code>`);
//! * flows: send a code and verify it with the code of the mail, the ladder of wrong guesses up to the lock-out of the code.
//!
//! Situations: the fixture, every boundary of every limit (the per-address hour and day, the per-user day, the global day ceiling, the
//! unverified-channel cap, the five guesses of a code, the 25 lifetime failures and their lock, the resend guard at 8 minutes), the
//! relay refusing the recipient, and every table or column of the path missing (a failed read must fail CLOSED: no mail, no verified
//! channel, no code compared). Then the CONCURRENT parts (12 sends racing for one address cap, one daily ceiling, one unverified-channel
//! cap, 20 wrong guesses racing for 5 attempts) and the WORKER: the Telegram `/link` redemption (through the poller and the bot stub)
//! and the dead letter with its prune.
//!
//! `QA_SRAW12_OUT=<file>` names the transcript to write instead of comparing.

use std::fmt::Write as _;
use std::time::Duration;

use serde_json::Value;
use sha2::Digest;
use uuid::Uuid;

use crate::connect_postgres;
use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::mail_stub::{MailMode, SmtpStub};
use crate::oidc_stub::SeedUser;
use crate::pg_test_harness::TestDb;
use crate::sraw12_xdiff_glue as glue;
use crate::telegram_stub::TelegramStub;

const MATRIX_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/notifications_sraw12_xdiff_matrix.txt"
);

/// The tables of the path, copied after a situation and put back after a write.
const TABLES: &[&str] = &[
    "notification_channels",
    "otps",
    "email_verification_sends",
    "email_verification_user_sends",
    "email_verification_daily_total",
    "telegram_link_tokens",
    "notification_dead_letters",
];

struct Situation {
    label: &'static str,
    config: &'static [(&'static str, &'static str)],
    mail: MailMode,
    /// SQL run after the fixture; `{name}` placeholders are the ids and the hashes of the world.
    set: &'static str,
}

const fn sit(label: &'static str, set: &'static str) -> Situation {
    Situation {
        label,
        config: &[],
        mail: MailMode::Accept,
        set,
    }
}

const CEILING_3: &[(&str, &str)] = &[("VERIFICATION_MAIL_DAILY_CEILING", "3")];

/// A day's total row for TODAY (UTC) with `sent` mails.
macro_rules! today_total {
    ($sent:literal) => {
        concat!(
            "INSERT INTO email_verification_daily_total (day_start, sent) VALUES \
             (date_trunc('day', NOW() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC', ",
            $sent,
            ")"
        )
    };
}

const SITUATIONS: &[Situation] = &[
    sit("fixture", ""),
    sit(
        "no-channels",
        "DELETE FROM otps; DELETE FROM notification_channels WHERE kind IS NULL",
    ),
    sit("no-code", "DELETE FROM otps"),
    sit(
        "code-expired",
        "UPDATE otps SET expires_at = NOW() - interval '1 minute'",
    ),
    sit(
        "code-expires-in-9-minutes-resend-blocked",
        "UPDATE otps SET expires_at = NOW() + interval '9 minutes'",
    ),
    sit(
        "code-expires-in-7-minutes-resend-allowed",
        "UPDATE otps SET expires_at = NOW() + interval '7 minutes'",
    ),
    sit("code-attempts-4", "UPDATE otps SET attempts = 4"),
    sit("code-attempts-5-used-up", "UPDATE otps SET attempts = 5"),
    sit(
        "lifetime-failures-24",
        "UPDATE notification_channels SET verify_failures = 24 WHERE id = '{unv}'",
    ),
    sit(
        "lifetime-locked-future",
        "UPDATE notification_channels SET verify_failures = 25, verify_locked_until = NOW() + interval '1 hour' WHERE id = '{unv}'",
    ),
    sit(
        "lifetime-lock-ran-out",
        "UPDATE notification_channels SET verify_failures = 25, verify_locked_until = NOW() - interval '1 hour' WHERE id = '{unv}'",
    ),
    sit(
        "channel-already-verified-with-a-code",
        "UPDATE notification_channels SET verified = TRUE WHERE id = '{unv}'",
    ),
    sit(
        "unverified-emails-9",
        "INSERT INTO notification_channels (id, user_id, type, config_json, verified, created_at) \
         SELECT gen_random_uuid(), '{u}', 'Email', '{\"email\":\"cap-' || g || '@vezha.test\"}', FALSE, NOW() \
         FROM generate_series(1, 6) g",
    ),
    sit(
        "unverified-emails-10",
        "INSERT INTO notification_channels (id, user_id, type, config_json, verified, created_at) \
         SELECT gen_random_uuid(), '{u}', 'Email', '{\"email\":\"cap-' || g || '@vezha.test\"}', FALSE, NOW() \
         FROM generate_series(1, 7) g",
    ),
    sit(
        "unverified-emails-10-but-verified-ones-do-not-count",
        "INSERT INTO notification_channels (id, user_id, type, config_json, verified, created_at) \
         SELECT gen_random_uuid(), '{u}', 'Email', '{\"email\":\"cap-' || g || '@vezha.test\"}', g > 7, NOW() \
         FROM generate_series(1, 20) g",
    ),
    sit(
        "address-sends-2-in-the-hour",
        "DELETE FROM otps; INSERT INTO email_verification_sends (address_hash, sent_at, last_sent_at) VALUES \
         ('{h_unv}', ARRAY[NOW() - interval '20 minutes', NOW() - interval '10 minutes'], NOW() - interval '10 minutes')",
    ),
    sit(
        "address-sends-3-in-the-hour",
        "DELETE FROM otps; INSERT INTO email_verification_sends (address_hash, sent_at, last_sent_at) VALUES \
         ('{h_unv}', ARRAY[NOW() - interval '40 minutes', NOW() - interval '20 minutes', NOW() - interval '10 minutes'], NOW() - interval '10 minutes')",
    ),
    sit(
        "address-sends-9-in-the-day",
        "DELETE FROM otps; INSERT INTO email_verification_sends (address_hash, sent_at, last_sent_at) \
         SELECT '{h_unv}', ARRAY(SELECT NOW() - make_interval(hours => 2 + g) FROM generate_series(1, 9) g), NOW() - interval '3 hours'",
    ),
    sit(
        "address-sends-10-in-the-day",
        "DELETE FROM otps; INSERT INTO email_verification_sends (address_hash, sent_at, last_sent_at) \
         SELECT '{h_unv}', ARRAY(SELECT NOW() - make_interval(hours => 2 + g) FROM generate_series(1, 10) g), NOW() - interval '3 hours'",
    ),
    sit(
        "address-sends-older-than-a-day",
        "DELETE FROM otps; INSERT INTO email_verification_sends (address_hash, sent_at, last_sent_at) VALUES \
         ('{h_unv}', ARRAY[NOW() - interval '30 hours', NOW() - interval '26 hours'], NOW() - interval '26 hours'), \
         ('{h_ver}', ARRAY[NOW() - interval '2 minutes'], NOW() - interval '2 minutes')",
    ),
    sit(
        "address-sends-at-the-edge-of-the-hour-and-of-the-day",
        "DELETE FROM otps; INSERT INTO email_verification_sends (address_hash, sent_at, last_sent_at) VALUES \
         ('{h_unv}', ARRAY[NOW() - interval '61 minutes', NOW() - interval '59 minutes', NOW() - interval '30 minutes', NOW() - interval '25 hours'], NOW() - interval '30 minutes')",
    ),
    sit(
        "user-sends-29-in-the-day",
        "DELETE FROM otps; INSERT INTO email_verification_user_sends (user_id, sent_at, last_sent_at) \
         SELECT '{u}', ARRAY(SELECT NOW() - make_interval(mins => 30 + g) FROM generate_series(1, 29) g), NOW() - interval '31 minutes'",
    ),
    sit(
        "user-sends-30-in-the-day",
        "DELETE FROM otps; INSERT INTO email_verification_user_sends (user_id, sent_at, last_sent_at) \
         SELECT '{u}', ARRAY(SELECT NOW() - make_interval(mins => 30 + g) FROM generate_series(1, 30) g), NOW() - interval '31 minutes'",
    ),
    Situation {
        label: "ceiling-3-none-taken",
        config: CEILING_3,
        mail: MailMode::Accept,
        set: "DELETE FROM otps",
    },
    Situation {
        label: "ceiling-3-two-taken",
        config: CEILING_3,
        mail: MailMode::Accept,
        set: concat!("DELETE FROM otps; ", today_total!("2")),
    },
    Situation {
        label: "ceiling-3-all-taken",
        config: CEILING_3,
        mail: MailMode::Accept,
        set: concat!("DELETE FROM otps; ", today_total!("3")),
    },
    Situation {
        label: "ceiling-3-yesterdays-total-and-old-rows",
        config: CEILING_3,
        mail: MailMode::Accept,
        set: "DELETE FROM otps; INSERT INTO email_verification_daily_total (day_start, sent) VALUES \
              (date_trunc('day', NOW() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '1 day', 3), \
              (date_trunc('day', NOW() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '6 days', 3), \
              (date_trunc('day', NOW() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '9 days', 3)",
    },
    Situation {
        label: "ceiling-off",
        config: &[("VERIFICATION_MAIL_DAILY_CEILING", "0")],
        mail: MailMode::Accept,
        set: "DELETE FROM otps",
    },
    Situation {
        label: "relay-refuses-the-recipient",
        config: &[],
        mail: MailMode::RefuseRecipient,
        set: "DELETE FROM otps",
    },
    Situation {
        label: "relay-answers-4xx",
        config: &[],
        mail: MailMode::TryLater,
        set: "DELETE FROM otps",
    },
    sit(
        "link-tokens-old-and-new",
        "INSERT INTO telegram_link_tokens (id, user_id, token, expires_at, used_at) VALUES \
         (gen_random_uuid(), '{u}', 'old-expired-2d', NOW() - interval '2 days', NULL), \
         (gen_random_uuid(), '{o}', 'old-used-2d', NOW() - interval '2 days', NOW() - interval '2 days'), \
         (gen_random_uuid(), '{u}', 'expired-12h', NOW() - interval '12 hours', NULL), \
         (gen_random_uuid(), '{u}', 'live-15m', NOW() + interval '15 minutes', NULL)",
    ),
    sit(
        "owner-is-the-only-account",
        "DELETE FROM otps; DELETE FROM notification_channels WHERE user_id = '{o}'",
    ),
    // ---- tables and columns of the path that are missing: a failed read must fail CLOSED ----
    sit(
        "table-missing-otps",
        "ALTER TABLE otps RENAME TO qa12_gone_otps",
    ),
    sit(
        "table-missing-notification-channels",
        "ALTER TABLE notification_channels RENAME TO qa12_gone_channels",
    ),
    sit(
        "table-missing-daily-total",
        "DELETE FROM otps; ALTER TABLE email_verification_daily_total RENAME TO qa12_gone_total",
    ),
    sit(
        "table-missing-address-sends",
        "DELETE FROM otps; ALTER TABLE email_verification_sends RENAME TO qa12_gone_sends",
    ),
    sit(
        "table-missing-user-sends",
        "DELETE FROM otps; ALTER TABLE email_verification_user_sends RENAME TO qa12_gone_user_sends",
    ),
    sit(
        "table-missing-link-tokens",
        "ALTER TABLE telegram_link_tokens RENAME TO qa12_gone_tokens",
    ),
    sit(
        "column-missing-otps-attempts",
        "ALTER TABLE otps RENAME COLUMN attempts TO qa12_attempts",
    ),
    sit(
        "column-missing-channels-verify-failures",
        "ALTER TABLE notification_channels RENAME COLUMN verify_failures TO qa12_failures",
    ),
    sit(
        "column-missing-channels-display-name",
        "ALTER TABLE notification_channels RENAME COLUMN display_name TO qa12_display",
    ),
    sit(
        "column-missing-sends-last-sent-at",
        "DELETE FROM otps; ALTER TABLE email_verification_sends RENAME COLUMN last_sent_at TO qa12_last",
    ),
    // a trigger that refuses the write of the second statement of a unit: the unit must leave nothing behind
    sit(
        "otps-delete-refused",
        "CREATE FUNCTION qa12_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'qa12 refuses'; END $$; \
         CREATE TRIGGER qa12_refuse_otps BEFORE DELETE ON otps FOR EACH ROW EXECUTE FUNCTION qa12_refuse()",
    ),
    sit(
        "channel-update-refused",
        "CREATE FUNCTION qa12_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'qa12 refuses'; END $$; \
         CREATE TRIGGER qa12_refuse_upd BEFORE UPDATE ON notification_channels FOR EACH ROW EXECUTE FUNCTION qa12_refuse()",
    ),
    sit(
        "channel-insert-refused",
        "CREATE FUNCTION qa12_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'qa12 refuses'; END $$; \
         CREATE TRIGGER qa12_refuse_ins BEFORE INSERT ON notification_channels FOR EACH ROW EXECUTE FUNCTION qa12_refuse()",
    ),
];

const FIXTURE: &str = "\
INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{u}', 'xd-cluster', 300);
INSERT INTO notification_channels (id, user_id, type, config_json, display_name, verified, created_at) VALUES
  ('{unv}', '{u}', 'Email', '{\"email\":\"unv@vezha.test\"}', NULL, false, NOW() - interval '6 hours'),
  ('{ver}', '{u}', 'Email', '{\"email\":\"ver@vezha.test\"}', 'Verified one', true, NOW() - interval '5 hours'),
  ('{tg}', '{u}', 'Telegram', '{\"chat_id\":4242}', NULL, true, NOW() - interval '4 hours'),
  ('{bad}', '{u}', 'Email', '{\"email\":\"not an address\"}', NULL, false, NOW() - interval '3 hours'),
  ('{noaddr}', '{u}', 'Email', '{}', NULL, false, NOW() - interval '2 hours'),
  ('{foreign}', '{o}', 'Email', '{\"email\":\"foreign@vezha.test\"}', NULL, false, NOW() - interval '1 hour');
INSERT INTO notification_channels (id, user_id, cluster_id, type, config_json, kind, secrets_sealed, created_by, created_at)
  VALUES ('{cl}', NULL, '{cluster}', 'Webhook', '{}', 'webhook', '{}', '{u}', NOW());
INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES
  ('email_verify', '{unv}', 'TEST-CODE', NOW() + interval '10 minutes');
";

struct World {
    app: TestApp,
    probe: tokio_postgres::Client,
    smtp: SmtpStub,
    url: String,
    owner: SeedUser,
    other: SeedUser,
    admin: SeedUser,
    names: Vec<(String, String)>,
    subs: Vec<(String, String)>,
    seen_mails: std::cell::Cell<usize>,
}

fn show(names: &[(String, String)], text: &str) -> String {
    let mut shown = text.to_string();
    for (uuid, name) in names {
        shown = shown.replace(uuid, &format!("<{name}>"));
    }
    shown
}

fn sha_hex(text: &str) -> String {
    hex::encode(sha2::Sha256::digest(text.as_bytes()))
}

fn expand(template: &str, subs: &[(String, String)]) -> String {
    let mut out = template.to_string();
    for (key, value) in subs {
        out = out.replace(&format!("{{{key}}}"), value);
    }
    out
}

impl World {
    async fn create(config: &[(&str, &str)], mail: MailMode) -> World {
        let db = TestDb::create().await.expect("create the test database");
        let url = db.url().to_string();
        let probe = connect_postgres(&url, "sraw12-xdiff-probe")
            .await
            .expect("probe connection");
        let owner = SeedUser::new("owner@sraw12.test");
        let other = SeedUser::new("other@sraw12.test");
        let admin = SeedUser::new("admin@sraw12.test").platform_admin();
        for user in [&owner, &other, &admin] {
            user.insert(&probe).await;
        }
        let smtp = SmtpStub::start().await;
        smtp.set_mode(mail);
        let port = smtp.port().to_string();
        let mut builder = TestApp::builder()
            .database(db)
            .config_value("SMTP_HOST", smtp.host())
            .config_value("SMTP_PORT", &port)
            .config_value("SMTP_FROM", "Vezha <v@vezha.test>");
        for (key, value) in config {
            builder = builder.config_value(key, value);
        }
        let app = builder.build().await;
        let ids: Vec<(&str, Uuid)> = [
            "cluster", "unv", "ver", "tg", "bad", "noaddr", "foreign", "cl",
        ]
        .into_iter()
        .map(|n| (n, Uuid::new_v4()))
        .collect();
        let mut names: Vec<(String, String)> = ids
            .iter()
            .map(|(n, id)| (id.to_string(), (*n).to_string()))
            .collect();
        names.push((owner.id.to_string(), "owner".to_string()));
        names.push((other.id.to_string(), "other".to_string()));
        names.push((admin.id.to_string(), "admin".to_string()));
        let mut subs: Vec<(String, String)> = ids
            .iter()
            .map(|(n, id)| ((*n).to_string(), id.to_string()))
            .collect();
        subs.push(("u".into(), owner.id.to_string()));
        subs.push(("o".into(), other.id.to_string()));
        subs.push(("a".into(), admin.id.to_string()));
        for (label, address) in [
            ("h_unv", "unv@vezha.test"),
            ("h_ver", "ver@vezha.test"),
            ("h_new", "new-address@vezha.test"),
        ] {
            subs.push((label.into(), sha_hex(address)));
        }
        probe
            .batch_execute(&expand(FIXTURE, &subs))
            .await
            .expect("seed the fixture");
        World {
            app,
            probe,
            smtp,
            url,
            owner,
            other,
            admin,
            names,
            subs,
            seen_mails: std::cell::Cell::new(0),
        }
    }

    fn id(&self, name: &str) -> String {
        self.subs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| panic!("no id {name}"))
    }

    /// Takes the copy of every table of the path (AFTER the situation was applied).
    async fn snapshot(&self) {
        for table in TABLES {
            let _ = self
                .probe
                .batch_execute(&format!(
                    "DROP TABLE IF EXISTS pg_temp.qa12_{table}; CREATE TEMP TABLE qa12_{table} AS SELECT * FROM {table}"
                ))
                .await;
        }
    }

    /// Puts the copy back (errors ignored: a situation may have renamed a table or a column).
    async fn restore(&self) {
        for table in TABLES {
            let _ = self
                .probe
                .batch_execute(&format!(
                    "DELETE FROM {table}; INSERT INTO {table} SELECT * FROM pg_temp.qa12_{table}"
                ))
                .await;
        }
    }

    async fn call(
        &self,
        who: Option<&SeedUser>,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> (u16, String, String) {
        let mut request = TestRequest::new(method, path).client_ip(&next_client_ip());
        if let Some(user) = who {
            let spec = user.token_spec();
            let token = self
                .app
                .stub
                .mint(&if user.is_admin { spec.admin() } else { spec });
            request = request.bearer_fresh(&token);
        }
        if let Some(body) = body {
            request = request.json_body(body);
        }
        let response = self.app.fetch(request).await;
        let retry = response
            .header("retry-after")
            .and_then(|v| v.parse::<u64>().ok())
            // (the wait is the seconds until a send of the log leaves its window: whole minutes are what the seeds name)
            .map_or("-".to_string(), |s| format!("~{}min", (s + 30) / 60));
        (
            response.status.as_u16(),
            normal_body(&response.text(), &self.names),
            retry,
        )
    }

    /// The rows of the nine tables as lines.
    async fn state(&self) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        let mut push = |tag: &str,
                        rows: Result<Vec<tokio_postgres::Row>, tokio_postgres::Error>,
                        f: &dyn Fn(&tokio_postgres::Row) -> String,
                        sorted: bool| {
            match rows {
                Ok(rows) => {
                    let mut part: Vec<String> = rows
                        .iter()
                        .map(|r| scrub(&format!("{tag} {}", show(&self.names, &f(r)))))
                        .collect();
                    if sorted {
                        part.sort();
                    }
                    if part.is_empty() {
                        part.push(format!("{tag} -"));
                    }
                    lines.extend(part);
                }
                Err(_) => lines.push(format!("{tag} ERR")),
            }
        };
        push(
            "channels",
            self.probe
                .query(
                    "SELECT id::text, COALESCE(user_id::text, '~'), type, config_json, COALESCE(display_name, '~'), verified::text, \
                            verify_failures::text, CASE WHEN verify_locked_until IS NULL THEN 'none' ELSE round(extract(epoch FROM verify_locked_until - NOW()) / 3600)::int::text || 'h' END, \
                            COALESCE(kind, '~') FROM notification_channels",
                    &[],
                )
                .await,
            &|r| {
                (0..9)
                    .map(|i| r.get::<_, String>(i))
                    .collect::<Vec<_>>()
                    .join(" | ")
            },
            true,
        );
        push(
            "otp",
            self.probe
                .query(
                    "SELECT otp_type, subject_id::text, otp, attempts::text, round(extract(epoch FROM expires_at - NOW()) / 60)::int::text FROM otps",
                    &[],
                )
                .await,
            &|r| {
                let code: String = r.get(2);
                let code = if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) {
                    "<code>".to_string()
                } else {
                    code
                };
                format!(
                    "{} | {} | {code} | attempts {} | expires in {} min",
                    r.get::<_, String>(0),
                    r.get::<_, String>(1),
                    r.get::<_, String>(3),
                    r.get::<_, String>(4)
                )
            },
            true,
        );
        push(
            "address-sends",
            self.probe
                .query(
                    "SELECT address_hash, cardinality(sent_at)::text, round(extract(epoch FROM NOW() - last_sent_at) / 60)::int::text FROM email_verification_sends",
                    &[],
                )
                .await,
            &|r| {
                // (the key of an address the test did not name is a hash nobody chose: which of 12 racing senders won it is not a fact)
                let hash = r.get::<_, String>(0);
                let key = self
                    .subs
                    .iter()
                    .find(|(k, v)| k.starts_with("h_") && *v == hash)
                    .map_or_else(|| "<hash>".to_string(), |(k, _)| k.clone());
                format!(
                    "{key} | {} sends | last {} min ago",
                    r.get::<_, String>(1),
                    r.get::<_, String>(2)
                )
            },
            true,
        );
        push(
            "user-sends",
            self.probe
                .query(
                    "SELECT user_id::text, cardinality(sent_at)::text, round(extract(epoch FROM NOW() - last_sent_at) / 60)::int::text FROM email_verification_user_sends",
                    &[],
                )
                .await,
            &|r| {
                format!(
                    "{} | {} sends | last {} min ago",
                    r.get::<_, String>(0),
                    r.get::<_, String>(1),
                    r.get::<_, String>(2)
                )
            },
            true,
        );
        push(
            "day-total",
            self.probe
                .query(
                    "SELECT sent::text, round(extract(epoch FROM (date_trunc('day', NOW() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC') - day_start) / 86400)::int::text FROM email_verification_daily_total",
                    &[],
                )
                .await,
            &|r| {
                format!(
                    "sent {} | {} days ago",
                    r.get::<_, String>(0),
                    r.get::<_, String>(1)
                )
            },
            true,
        );
        push(
            "link-tokens",
            self.probe
                .query(
                    "SELECT user_id::text, length(token)::text, (used_at IS NOT NULL)::text, round(extract(epoch FROM expires_at - NOW()) / 3600)::int::text FROM telegram_link_tokens",
                    &[],
                )
                .await,
            &|r| {
                format!(
                    "{} | token of {} chars | used {} | expires in {} h",
                    r.get::<_, String>(0),
                    r.get::<_, String>(1),
                    r.get::<_, String>(2),
                    r.get::<_, String>(3)
                )
            },
            true,
        );
        push(
            "dead-letters",
            self.probe
                .query(
                    "SELECT COALESCE(channel_id::text, '~'), COALESCE(incident_id::text, '~'), kind, channel_type, attempts::text, error_class FROM notification_dead_letters ORDER BY id",
                    &[],
                )
                .await,
            &|r| {
                (0..6)
                    .map(|i| r.get::<_, String>(i))
                    .collect::<Vec<_>>()
                    .join(" | ")
            },
            false,
        );
        lines
    }

    /// The mail the stub received since the last call, one line each (the code of a mail is `<code>`).
    fn new_mail(&self) -> Vec<String> {
        let messages = self.smtp.messages();
        let fresh: Vec<String> = messages[self.seen_mails.get().min(messages.len())..]
            .iter()
            .map(|m| {
                let body = m.body();
                let has_code = body.contains("verification code is: ");
                format!(
                    "mail to {:?} subject {:?} code-in-body {has_code}",
                    m.rcpt_to,
                    m.header("subject").unwrap_or_default()
                )
            })
            .collect();
        self.seen_mails.set(messages.len());
        fresh
    }

    /// The code of the newest mail.
    fn last_code(&self) -> Option<String> {
        let messages = self.smtp.messages();
        let body = messages.last()?.body();
        let rest = body.split("verification code is: ").nth(1)?;
        Some(rest.chars().take_while(char::is_ascii_digit).collect())
    }
}

/// The lines of `now` that `base` does not have (`+`) and the lines of `base` that `now` lost (`-`): what a request did to the tables.
fn delta(base: &[String], now: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest: Vec<&String> = base.iter().collect();
    for line in now {
        match rest.iter().position(|b| *b == line) {
            Some(at) => {
                rest.remove(at);
            }
            None => out.push(format!("+ {line}")),
        }
    }
    out.extend(rest.into_iter().map(|line| format!("- {line}")));
    out
}

fn looks_like_uuid(text: &str) -> bool {
    text.len() == 36
        && text.chars().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

fn looks_like_timestamp(text: &str) -> bool {
    text.len() >= 20
        && text.as_bytes()[4] == b'-'
        && text.as_bytes()[10] == b'T'
        && (text.ends_with('Z') || text.contains('+'))
}

fn normal_body(body: &str, names: &[(String, String)]) -> String {
    fn walk(value: &Value, key: &str, names: &[(String, String)]) -> Value {
        match value {
            Value::String(text) => {
                if key == "token" {
                    Value::String("<token>".to_string())
                } else if looks_like_timestamp(text) {
                    Value::String("<ts>".to_string())
                } else {
                    let shown = show(names, text);
                    if looks_like_uuid(&shown) {
                        Value::String("<uuid>".to_string())
                    } else {
                        Value::String(shown)
                    }
                }
            }
            Value::Array(items) => {
                Value::Array(items.iter().map(|v| walk(v, key, names)).collect())
            }
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(k, v)| (k.clone(), walk(v, k, names)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }
    let shown = match serde_json::from_str::<Value>(body) {
        Ok(value) => walk(&value, "", names).to_string(),
        Err(_) => format!("text {body:?}"),
    };
    shown[..shown.len().min(500)].to_string()
}

/// A step of the script: the route, the body and the callers that run it.
struct Step {
    label: &'static str,
    method: &'static str,
    path: &'static str,
    body: Option<&'static str>,
    callers: &'static [&'static str],
    writes: bool,
}

const ALL: &[&str] = &["anonymous", "owner", "other", "admin"];
const OWNER: &[&str] = &["owner"];
const FOUR_WRITERS: &[&str] = &["anonymous", "owner", "other", "admin"];

const STEPS: &[Step] = &[
    Step {
        label: "list",
        method: "GET",
        path: "/api/notifications/channels",
        body: None,
        callers: ALL,
        writes: false,
    },
    Step {
        label: "create email",
        method: "POST",
        path: "/api/notifications/channels",
        body: Some(
            r#"{"type":"Email","email":"new-address@vezha.test","displayName":"Night shift"}"#,
        ),
        callers: FOUR_WRITERS,
        writes: true,
    },
    Step {
        label: "create email twice",
        method: "POST",
        path: "/api/notifications/channels",
        body: Some(r#"{"type":"email","configJson":"{\"email\":\"second@vezha.test\"}"}"#),
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "create telegram",
        method: "POST",
        path: "/api/notifications/channels",
        body: Some(r#"{"type":"Telegram","configJson":"{\"chat_id\":99}"}"#),
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "create refused type",
        method: "POST",
        path: "/api/notifications/channels",
        body: Some(r#"{"type":"Sms","configJson":"{}"}"#),
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "create refused address",
        method: "POST",
        path: "/api/notifications/channels",
        body: Some(r#"{"type":"Email","email":"nope"}"#),
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "display-name unverified",
        method: "PUT",
        path: "/api/notifications/channels/{unv}/display-name",
        body: Some(r#"{"displayName":"Renamed"}"#),
        callers: ALL,
        writes: true,
    },
    Step {
        label: "display-name cluster channel",
        method: "PUT",
        path: "/api/notifications/channels/{cl}/display-name",
        body: Some(r#"{"displayName":"Hijack"}"#),
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "display-name foreign",
        method: "PUT",
        path: "/api/notifications/channels/{foreign}/display-name",
        body: Some(r#"{"displayName":"Hijack"}"#),
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "display-name unknown",
        method: "PUT",
        path: "/api/notifications/channels/00000000-0000-4000-8000-000000000001/display-name",
        body: Some(r#"{"displayName":"x"}"#),
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "display-name cleared",
        method: "PUT",
        path: "/api/notifications/channels/{ver}/display-name",
        body: Some(r#"{"displayName":null}"#),
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "delete unverified",
        method: "DELETE",
        path: "/api/notifications/channels/{unv}",
        body: None,
        callers: ALL,
        writes: true,
    },
    Step {
        label: "delete verified",
        method: "DELETE",
        path: "/api/notifications/channels/{ver}",
        body: None,
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "delete foreign",
        method: "DELETE",
        path: "/api/notifications/channels/{foreign}",
        body: None,
        callers: &["owner", "admin"],
        writes: true,
    },
    Step {
        label: "delete cluster channel",
        method: "DELETE",
        path: "/api/notifications/channels/{cl}",
        body: None,
        callers: &["owner", "admin"],
        writes: true,
    },
    Step {
        label: "delete unknown",
        method: "DELETE",
        path: "/api/notifications/channels/00000000-0000-4000-8000-000000000001",
        body: None,
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "delete not a uuid",
        method: "DELETE",
        path: "/api/notifications/channels/not-a-uuid",
        body: None,
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "telegram link",
        method: "POST",
        path: "/api/notifications/telegram/link",
        body: None,
        callers: &["anonymous", "owner", "other"],
        writes: true,
    },
    Step {
        label: "send-otp unverified",
        method: "POST",
        path: "/api/notifications/channels/{unv}/send-otp",
        body: None,
        callers: ALL,
        writes: true,
    },
    Step {
        label: "send-otp unverified (again)",
        method: "POST",
        path: "/api/notifications/channels/{unv}/send-otp",
        body: None,
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "send-otp verified",
        method: "POST",
        path: "/api/notifications/channels/{ver}/send-otp",
        body: None,
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "send-otp telegram",
        method: "POST",
        path: "/api/notifications/channels/{tg}/send-otp",
        body: None,
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "send-otp bad address",
        method: "POST",
        path: "/api/notifications/channels/{bad}/send-otp",
        body: None,
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "send-otp no address",
        method: "POST",
        path: "/api/notifications/channels/{noaddr}/send-otp",
        body: None,
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "send-otp foreign",
        method: "POST",
        path: "/api/notifications/channels/{foreign}/send-otp",
        body: None,
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "send-otp cluster channel",
        method: "POST",
        path: "/api/notifications/channels/{cl}/send-otp",
        body: None,
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "send-otp unknown",
        method: "POST",
        path: "/api/notifications/channels/00000000-0000-4000-8000-000000000001/send-otp",
        body: None,
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "verify-otp right",
        method: "POST",
        path: "/api/notifications/channels/{unv}/verify-otp",
        body: Some(r#"{"otp":"TEST-CODE"}"#),
        callers: ALL,
        writes: true,
    },
    Step {
        label: "verify-otp wrong",
        method: "POST",
        path: "/api/notifications/channels/{unv}/verify-otp",
        body: Some(r#"{"otp":"000000"}"#),
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "verify-otp verified",
        method: "POST",
        path: "/api/notifications/channels/{ver}/verify-otp",
        body: Some(r#"{"otp":"TEST-CODE"}"#),
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "verify-otp telegram",
        method: "POST",
        path: "/api/notifications/channels/{tg}/verify-otp",
        body: Some(r#"{"otp":"TEST-CODE"}"#),
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "verify-otp no code",
        method: "POST",
        path: "/api/notifications/channels/{noaddr}/verify-otp",
        body: Some(r#"{"otp":"TEST-CODE"}"#),
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "verify-otp foreign",
        method: "POST",
        path: "/api/notifications/channels/{foreign}/verify-otp",
        body: Some(r#"{"otp":"TEST-CODE"}"#),
        callers: OWNER,
        writes: true,
    },
    Step {
        label: "verify-otp cluster channel",
        method: "POST",
        path: "/api/notifications/channels/{cl}/verify-otp",
        body: Some(r#"{"otp":"TEST-CODE"}"#),
        callers: OWNER,
        writes: true,
    },
];

fn who<'a>(world: &'a World, caller: &str) -> Option<&'a SeedUser> {
    match caller {
        "owner" => Some(&world.owner),
        "other" => Some(&world.other),
        "admin" => Some(&world.admin),
        _ => None,
    }
}

async fn situation_lines(situation: &Situation) -> (String, usize) {
    let world = World::create(situation.config, situation.mail).await;
    let mut out = String::new();
    let mut requests = 0usize;
    let label = situation.label;
    let set = expand(situation.set, &world.subs);
    if !set.is_empty() {
        let _ = writeln!(
            out,
            "{label} | setup | {}",
            match world.probe.batch_execute(&set).await {
                Ok(()) => "ok".to_string(),
                Err(_) => "ERR".to_string(),
            }
        );
    }
    // QF-1 of the S-RAW-3 QA: the copy is taken AFTER the situation
    world.snapshot().await;
    let base = world.state().await;
    let _ = writeln!(out, "{label} | state after setup\n{}", base.join("\n"));

    for step in STEPS {
        let path = expand(step.path, &world.subs);
        for caller in step.callers {
            requests += 1;
            let user = who(&world, caller);
            let (status, body, retry) = world.call(user, step.method, &path, step.body).await;
            let _ = writeln!(
                out,
                "{label} | {} | {caller} | {status} {body} retry-after={retry}",
                step.label
            );
            for mail in world.new_mail() {
                let _ = writeln!(out, "{label} | {} | {caller} | {mail}", step.label);
            }
            if step.writes {
                for line in delta(&base, &world.state().await) {
                    let _ = writeln!(out, "{label} | {} | {caller} | state {line}", step.label);
                }
                world.restore().await;
            }
        }
    }

    // flows
    let unv = expand("/api/notifications/channels/{unv}", &world.subs);
    let _ = world
        .probe
        .batch_execute(&format!(
            "DELETE FROM otps WHERE subject_id = '{}'",
            world.id("unv")
        ))
        .await;
    world.snapshot().await;
    let base = world.state().await;
    let owner = &world.owner;
    {
        let (status, body, retry) = world
            .call(Some(owner), "POST", &format!("{unv}/send-otp"), None)
            .await;
        let _ = writeln!(
            out,
            "{label} | flow send | {status} {body} retry-after={retry}"
        );
        for mail in world.new_mail() {
            let _ = writeln!(out, "{label} | flow send | {mail}");
        }
        let code = world.last_code();
        let sent = code.is_some();
        let _ = writeln!(out, "{label} | flow send | a code was mailed {sent}");
        for line in delta(&base, &world.state().await) {
            let _ = writeln!(out, "{label} | flow send | state {line}");
        }
        if let Some(code) = code {
            let body = format!(r#"{{"otp":"{code}"}}"#);
            for attempt in ["right", "again"] {
                let (status, body, retry) = world
                    .call(
                        Some(owner),
                        "POST",
                        &format!("{unv}/verify-otp"),
                        Some(&body),
                    )
                    .await;
                requests += 1;
                let _ = writeln!(
                    out,
                    "{label} | flow verify {attempt} | {status} {body} retry-after={retry}"
                );
                for line in delta(&base, &world.state().await) {
                    let _ = writeln!(out, "{label} | flow verify {attempt} | state {line}");
                }
            }
        }
        requests += 1;
    }
    world.restore().await;
    // the ladder of wrong guesses (the stored code is TEST-CODE after the restore of the fixture)
    let _ = world
        .probe
        .batch_execute(&format!(
            "DELETE FROM otps WHERE subject_id = '{u}'; INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES ('email_verify', '{u}', 'TEST-CODE', NOW() + interval '10 minutes')",
            u = world.id("unv")
        ))
        .await;
    world.snapshot().await;
    let base = world.state().await;
    for guess in 1..=7 {
        requests += 1;
        let (status, body, retry) = world
            .call(
                Some(owner),
                "POST",
                &format!("{unv}/verify-otp"),
                Some(r#"{"otp":"999999"}"#),
            )
            .await;
        let _ = writeln!(
            out,
            "{label} | ladder guess {guess} | {status} {body} retry-after={retry}"
        );
        for line in delta(&base, &world.state().await) {
            let _ = writeln!(out, "{label} | ladder guess {guess} | state {line}");
        }
    }
    let (status, body, retry) = world
        .call(
            Some(owner),
            "POST",
            &format!("{unv}/verify-otp"),
            Some(r#"{"otp":"TEST-CODE"}"#),
        )
        .await;
    let _ = writeln!(
        out,
        "{label} | ladder the right code after the lock-out | {status} {body} retry-after={retry}"
    );
    (out, requests)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw12_the_personal_channel_path_answers_the_same_before_and_after_its_statements_moved_behind_the_ports()
 {
    let mut out = String::new();
    let mut requests = 0usize;
    for situation in SITUATIONS {
        let (lines, n) = situation_lines(situation).await;
        out.push_str(&lines);
        requests += n;
    }
    let (lines, n) = concurrent_lines().await;
    out.push_str(&lines);
    requests += n;
    let (lines, n) = worker_lines().await;
    out.push_str(&lines);
    requests += n;
    let out = scrub(&out);
    eprintln!(
        "qa sraw12 xdiff: {requests} requests, {} lines",
        out.lines().count()
    );
    if let Ok(path) = std::env::var("QA_SRAW12_OUT") {
        std::fs::write(&path, &out).expect("write the transcript");
        return;
    }
    // The committed transcript is the one of the code BEFORE S-RAW-12 (`17ee4c99`): a line that differs is a line this slice owns, and the
    // ones it owns are pinned here, each with its reason (TESTING.md `## VEZHA-29 S-RAW-12`, section "the differential"):
    //
    // 1. the TEXT of four fixed 500 answers whose statements the move merged into one unit of the port (the status and the code of the
    //    answer are the same except the create's, whose 0x00060004 was the answer to a table with no config column): the delete of a
    //    channel and of its code ("failed to remove the verification code of a deleted channel" -> "failed to delete notification
    //    channel"), the verification ("failed to consume the verification code" -> "failed to verify channel"), the create on a table that
    //    is gone;
    // 2. the situation `column-missing-channels-display-name`: the OLD routes tolerated a table with no `display_name` column on the reads
    //    (`try_get(..).ok()`); the typed reads select it, so every read of a channel of such a table is a FAILED READ (a 500), never an
    //    answer: they fail closed. The column is created by the baseline migration at every start (`ADD COLUMN IF NOT EXISTS`), so a
    //    service whose table lacks it did not start. The new answers are committed in `..._display_name_new.txt`.
    let recorded = std::fs::read_to_string(MATRIX_FILE).expect("the committed transcript");
    let display_name_new = std::fs::read_to_string(DISPLAY_NAME_NEW_FILE)
        .expect("the committed answers of the display-name situation");
    let situation = |line: &&str| line.starts_with(DISPLAY_NAME_SITUATION);
    let recorded: Vec<String> = recorded
        .lines()
        .filter(|l| !situation(l))
        .map(known_difference)
        .collect();
    let now: Vec<String> = out
        .lines()
        .filter(|l| !situation(l))
        .map(known_difference)
        .collect();
    let different: Vec<_> = recorded
        .iter()
        .zip(now.iter())
        .filter(|(a, b)| a != b)
        .take(12)
        .collect();
    assert!(
        different.is_empty() && recorded.len() == now.len(),
        "the transcript differs from the committed one ({} lines recorded, {} now); first differences (recorded, now): {different:#?}",
        recorded.len(),
        now.len()
    );
    let new_lines: Vec<&str> = out.lines().filter(situation).collect();
    assert_eq!(
        new_lines,
        display_name_new.lines().collect::<Vec<_>>(),
        "the display-name situation changed"
    );
}

const DISPLAY_NAME_NEW_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/notifications_sraw12_xdiff_display_name_new.txt"
);

const DISPLAY_NAME_SITUATION: &str = "column-missing-channels-display-name |";

/// A line with the text of the four answers the move changed (and nothing else of it) put into one spelling, whichever tree wrote it.
fn known_difference(line: &str) -> String {
    line.replace(
        "failed to remove the verification code of a deleted channel",
        "<delete failed>",
    )
    .replace("failed to delete notification channel", "<delete failed>")
    .replace("failed to consume the verification code", "<verify failed>")
    .replace("failed to verify channel", "<verify failed>")
    .replace(
        r#"{"code":"0x00060004","error":"notification_channels table is missing config/config_json column"}"#,
        "<create failed>",
    )
    .replace(
        r#"{"code":"0x00FF0002","error":"failed to create notification channel"}"#,
        "<create failed>",
    )
}

/// What nothing about a run decides: an id nobody named is `<uuid>`, a SHA-256 that is not a known address key stays (the keys of the
/// seeded addresses are the same on both trees and are what the lines say).
fn scrub(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 36 <= bytes.len()
            && text.is_char_boundary(i)
            && text.is_char_boundary(i + 36)
            && looks_like_uuid(&text[i..i + 36])
        {
            out.push_str("<uuid>");
            i += 36;
            continue;
        }
        let ch = text[i..].chars().next().expect("a char");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// The CONCURRENT parts: what a limit that one statement decides lets through when callers race for it.
async fn concurrent_lines() -> (String, usize) {
    let mut out = String::new();
    let mut requests = 0usize;

    // 12 channels of the owner with ONE address: the address cap (3 an hour) lets exactly three mails through
    {
        let world = World::create(&[], MailMode::Accept).await;
        let owner = &world.owner;
        let mut ids = Vec::new();
        for n in 0..12 {
            let id = Uuid::new_v4();
            ids.push(id);
            world
                .probe
                .execute(
                    "INSERT INTO notification_channels (id, user_id, type, config_json, verified, created_at) VALUES ($1, $2, 'Email', $3, false, NOW() - make_interval(secs => $4::float8))",
                    &[&id, &owner.id, &r#"{"email":"shared@vezha.test"}"#, &(100.0 + n as f64)],
                )
                .await
                .expect("seed channels");
        }
        let calls: Vec<_> = ids
            .iter()
            .map(|id| {
                world.call(
                    Some(owner),
                    "POST",
                    Box::leak(
                        format!("/api/notifications/channels/{id}/send-otp").into_boxed_str(),
                    ),
                    None,
                )
            })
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
            let _ = writeln!(out, "concurrent address cap | {n} x {line}");
        }
        let _ = writeln!(
            out,
            "concurrent address cap | state\n{}",
            world.state().await.join("\n")
        );
        let _ = writeln!(
            out,
            "concurrent address cap | mails delivered {}",
            world.smtp.messages().len()
        );
    }

    // 12 senders to 12 distinct addresses under a ceiling of 5 a day: exactly five go through
    {
        let world = World::create(
            &[("VERIFICATION_MAIL_DAILY_CEILING", "5")],
            MailMode::Accept,
        )
        .await;
        let owner = &world.owner;
        let mut ids = Vec::new();
        for n in 0..12 {
            let id = Uuid::new_v4();
            ids.push(id);
            let config = format!(r#"{{"email":"a{n}@d{n}.test"}}"#);
            world
                .probe
                .execute(
                    "INSERT INTO notification_channels (id, user_id, type, config_json, verified, created_at) VALUES ($1, $2, 'Email', $3, false, NOW() - make_interval(secs => $4::float8))",
                    &[&id, &owner.id, &config, &(100.0 + n as f64)],
                )
                .await
                .expect("seed channels");
        }
        let calls: Vec<_> = ids
            .iter()
            .map(|id| {
                world.call(
                    Some(owner),
                    "POST",
                    Box::leak(
                        format!("/api/notifications/channels/{id}/send-otp").into_boxed_str(),
                    ),
                    None,
                )
            })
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
            let _ = writeln!(out, "concurrent day ceiling | {n} x {line}");
        }
        let _ = writeln!(
            out,
            "concurrent day ceiling | state\n{}",
            world.state().await.join("\n")
        );
        let _ = writeln!(
            out,
            "concurrent day ceiling | mails delivered {}",
            world.smtp.messages().len()
        );
    }

    // 12 creates of an Email channel for a user who has 9 unverified ones: exactly one is stored
    {
        let world = World::create(&[], MailMode::Accept).await;
        let owner = &world.owner;
        world
            .probe
            .batch_execute(&expand(
                "DELETE FROM notification_channels WHERE kind IS NULL AND user_id = '{u}'; \
                 INSERT INTO notification_channels (id, user_id, type, config_json, verified, created_at) \
                 SELECT gen_random_uuid(), '{u}', 'Email', '{\"email\":\"cap-' || g || '@vezha.test\"}', FALSE, NOW() FROM generate_series(1, 9) g",
                &world.subs,
            ))
            .await
            .expect("seed");
        let calls: Vec<_> = (0..12)
            .map(|n| {
                let body: &'static str = Box::leak(
                    format!(r#"{{"type":"Email","email":"race-{n}@vezha.test"}}"#).into_boxed_str(),
                );
                world.call(
                    Some(owner),
                    "POST",
                    "/api/notifications/channels",
                    Some(body),
                )
            })
            .collect();
        let answers = futures_util::future::join_all(calls).await;
        requests += answers.len();
        let mut tally = std::collections::BTreeMap::new();
        for (status, body, _) in &answers {
            // (the created channel names its own id and address: the status and the code are what the cap decides)
            let shown = if *status == 200 {
                "created".to_string()
            } else {
                body.clone()
            };
            *tally.entry(format!("{status} {shown}")).or_insert(0usize) += 1;
        }
        for (line, n) in tally {
            let _ = writeln!(out, "concurrent channel cap | {n} x {line}");
        }
        let count: i64 = world
            .probe
            .query_one(
                "SELECT count(*) FROM notification_channels WHERE user_id = $1 AND type = 'Email' AND verified = false",
                &[&owner.id],
            )
            .await
            .map(|r| r.get(0))
            .unwrap_or(-1);
        let _ = writeln!(
            out,
            "concurrent channel cap | unverified email channels {count}"
        );
    }

    // 20 wrong guesses at one code: exactly five are compared
    {
        let world = World::create(&[], MailMode::Accept).await;
        let owner = &world.owner;
        let path = expand("/api/notifications/channels/{unv}/verify-otp", &world.subs);
        let calls: Vec<_> = (0..20)
            .map(|_| world.call(Some(owner), "POST", &path, Some(r#"{"otp":"999999"}"#)))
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
            let _ = writeln!(out, "concurrent guesses | {n} x {line}");
        }
        let _ = writeln!(
            out,
            "concurrent guesses | state\n{}",
            world.state().await.join("\n")
        );
    }
    (out, requests)
}

/// The WORKER: the Telegram `/link` redemption through the poller and the bot stub, and the dead letter with its prune.
async fn worker_lines() -> (String, usize) {
    let mut out = String::new();
    let mut requests = 0usize;
    let hash = |t: &str| sha_hex(t);
    // (label, stored token column, text the chat sends)
    let cases: Vec<(&str, Option<String>, &str, &str)> = vec![
        (
            "valid hash",
            Some(hash("tok-valid")),
            "/link tok-valid",
            "live",
        ),
        (
            "valid hash, padded",
            Some(hash("tok-valid")),
            "/link   tok-valid  ",
            "live",
        ),
        (
            "raw 32-char token of the previous release",
            Some("a".repeat(32)),
            &"/link aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "live",
        ),
        (
            "the stored hash itself is not redeemable",
            Some(hash("tok-valid")),
            &"/link 0000",
            "live",
        ),
        ("expired", Some(hash("tok-old")), "/link tok-old", "expired"),
        (
            "already used",
            Some(hash("tok-used")),
            "/link tok-used",
            "used",
        ),
        ("unknown token", None, "/link nobody-minted-this", "live"),
        ("empty token", Some(hash("tok-valid")), "/link ", "live"),
        (
            "not a link command",
            Some(hash("tok-valid")),
            "hello",
            "live",
        ),
    ];
    for (label, stored, text, kind) in cases {
        let world = World::create(&[], MailMode::Accept).await;
        if let Some(stored) = &stored {
            let (expires, used) = match kind {
                "expired" => ("NOW() - interval '1 minute'", "NULL"),
                "used" => (
                    "NOW() + interval '5 minutes'",
                    "NOW() - interval '1 minute'",
                ),
                _ => ("NOW() + interval '15 minutes'", "NULL"),
            };
            world
                .probe
                .batch_execute(&format!(
                    "INSERT INTO telegram_link_tokens (id, user_id, token, expires_at, used_at) VALUES (gen_random_uuid(), '{}', '{stored}', {expires}, {used})",
                    world.owner.id
                ))
                .await
                .expect("seed the token");
        }
        // the hash of "tok-valid" typed as the token: the table holds the hash, the hash typed is hashed again and finds nothing
        let text = if label.starts_with("the stored hash") {
            format!("/link {}", hash("tok-valid"))
        } else {
            text.to_string()
        };
        let bot = TelegramStub::start().await;
        bot.push_update(
            serde_json::json!({"update_id": 7, "message": {"text": text, "chat": {"id": 777}}}),
        );
        let task = glue::spawn_poller(&world.url, bot.token.clone()).await;
        let mut waited = 0;
        while bot.calls_of("getUpdates").len() < 2 && waited < 200 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            waited += 1;
        }
        task.abort();
        requests += 1;
        let _ = writeln!(
            out,
            "telegram link | {label} | polls {}",
            bot.calls_of("getUpdates").len()
        );
        for line in world
            .state()
            .await
            .into_iter()
            .filter(|l| l.starts_with("channels") || l.starts_with("link-tokens"))
        {
            let _ = writeln!(out, "telegram link | {label} | {line}");
        }
    }
    // the same token twice in one update batch and two pollers racing for one token
    {
        let world = World::create(&[], MailMode::Accept).await;
        world
            .probe
            .batch_execute(&format!(
                "INSERT INTO telegram_link_tokens (id, user_id, token, expires_at) VALUES (gen_random_uuid(), '{}', '{}', NOW() + interval '15 minutes')",
                world.owner.id,
                hash("tok-race")
            ))
            .await
            .expect("seed");
        let mut bots = Vec::new();
        let mut tasks = Vec::new();
        for chat in 0..4 {
            let bot = TelegramStub::start().await;
            bot.push_update(serde_json::json!({"update_id": 1, "message": {"text": "/link tok-race", "chat": {"id": 1000 + chat}}}));
            tasks.push(glue::spawn_poller(&world.url, bot.token.clone()).await);
            bots.push(bot);
        }
        for bot in &bots {
            let mut waited = 0;
            while bot.calls_of("getUpdates").len() < 2 && waited < 200 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                waited += 1;
            }
        }
        for task in tasks {
            task.abort();
        }
        requests += 4;
        let rows = world
            .probe
            .query(
                "SELECT type, verified::text, count(*)::text FROM notification_channels WHERE kind IS NULL GROUP BY 1, 2 ORDER BY 1, 2",
                &[],
            )
            .await
            .expect("channels");
        for row in rows {
            let _ = writeln!(
                out,
                "telegram link race | 4 pollers, one token | {} verified={} rows={}",
                row.get::<_, String>(0),
                row.get::<_, String>(1),
                row.get::<_, String>(2)
            );
        }
        for line in world
            .state()
            .await
            .into_iter()
            .filter(|l| l.starts_with("link-tokens"))
        {
            let _ = writeln!(out, "telegram link race | {line}");
        }
    }

    // the dead letter
    {
        let world = World::create(&[], MailMode::Accept).await;
        let owner = world.owner.id;
        let incident = Uuid::new_v4();
        let letters: Vec<(
            &str,
            &str,
            &str,
            &'static str,
            &'static str,
            Option<Uuid>,
            u32,
            &'static str,
        )> = vec![
            (
                "email of a known channel",
                "owner",
                r#"{"email":"unv@vezha.test"}"#,
                "Email",
                "alert",
                Some(incident),
                3,
                "smtp_transient",
            ),
            (
                "telegram of a known channel",
                "owner",
                r#"{"chat_id":4242}"#,
                "Telegram",
                "resolved",
                None,
                1,
                "client_error",
            ),
            (
                "a channel deleted since",
                "owner",
                r#"{"email":"deleted@vezha.test"}"#,
                "Email",
                "group_alert",
                Some(incident),
                3,
                "timeout",
            ),
            (
                "another user's channel",
                "other",
                r#"{"email":"unv@vezha.test"}"#,
                "Email",
                "other",
                None,
                2,
                "network",
            ),
        ];
        for (label, user, config, channel_type, kind, incident_id, attempts, class) in letters {
            let user_id = if user == "owner" {
                owner
            } else {
                world.other.id
            };
            requests += 1;
            let result = glue::dead_letter(
                &world.url,
                user_id,
                config,
                channel_type,
                kind,
                incident_id,
                attempts,
                class,
            )
            .await;
            let _ = writeln!(out, "dead letter | {label} | {result:?}");
        }
        // two identical channels: the oldest is named
        world
            .probe
            .batch_execute(&format!(
                "INSERT INTO notification_channels (id, user_id, type, config_json, verified, created_at) VALUES \
                 ('{a}', '{u}', 'Email', '{{\"email\":\"twin@vezha.test\"}}', true, NOW() - interval '2 days'), \
                 ('{b}', '{u}', 'Email', '{{\"email\":\"twin@vezha.test\"}}', true, NOW() - interval '1 day')",
                a = Uuid::new_v4(),
                b = Uuid::new_v4(),
                u = owner
            ))
            .await
            .expect("twins");
        let _ = writeln!(
            out,
            "dead letter | twins | {:?}",
            glue::dead_letter(
                &world.url,
                owner,
                r#"{"email":"twin@vezha.test"}"#,
                "Email",
                "alert",
                None,
                3,
                "timeout"
            )
            .await
        );
        for line in world
            .state()
            .await
            .into_iter()
            .filter(|l| l.starts_with("dead-letters"))
        {
            let _ = writeln!(out, "dead letter | after the first letters | {line}");
        }
        // the table keeps the newest 1000: from 998 rows, three more letters
        let _ = world
            .probe
            .batch_execute("DELETE FROM notification_dead_letters")
            .await;
        let _ = world
            .probe
            .batch_execute("INSERT INTO notification_dead_letters (channel_id, incident_id, kind, channel_type, attempts, error_class) SELECT NULL, NULL, 'seed', 'Email', 1, 'timeout' FROM generate_series(1, 998)")
            .await;
        for n in 0..4 {
            requests += 1;
            let _ = glue::dead_letter(
                &world.url,
                owner,
                "{}",
                "Email",
                "alert",
                None,
                3 + n,
                "timeout",
            )
            .await;
            let row = world
                .probe
                .query_one(
                    "SELECT count(*)::text, count(*) FILTER (WHERE kind = 'seed')::text, count(*) FILTER (WHERE kind = 'alert')::text FROM notification_dead_letters",
                    &[],
                )
                .await
                .expect("count");
            let _ = writeln!(
                out,
                "dead letter | prune after letter {} | rows {} seeds {} letters {}",
                n + 1,
                row.get::<_, String>(0),
                row.get::<_, String>(1),
                row.get::<_, String>(2)
            );
        }
        // the table missing: an error, not a panic
        let _ = world
            .probe
            .batch_execute("ALTER TABLE notification_dead_letters RENAME TO qa12_gone_letters")
            .await;
        let result = glue::dead_letter(
            &world.url, owner, "{}", "Email", "alert", None, 3, "timeout",
        )
        .await;
        let _ = writeln!(
            out,
            "dead letter | table missing | is_err {}",
            result.is_err()
        );
    }
    (out, requests)
}
