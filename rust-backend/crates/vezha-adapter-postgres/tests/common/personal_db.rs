//! The fixtures of the personal-channel and mail-guard contract suites over the REAL tables (VEZHA-29 S-RAW-12): the accounts, the
//! cluster channels, the code / link / dead-letter / counter rows the ports do not make, and the readings of what they stored. Typed
//! DSL throughout: the fixtures add no SQL string.

use async_trait::async_trait;
use diesel::dsl::now;
use diesel::pg::data_types::PgInterval;
use diesel::prelude::*;
use diesel::sql_types::Timestamptz;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use time::OffsetDateTime;
use uuid::Uuid;
use vezha_adapter_postgres::schema::{
    app_users, clusters, email_verification_daily_total as daily,
    email_verification_sends as address_log, email_verification_user_sends as user_log,
    notification_channels as nc, notification_dead_letters as dead, otps,
    telegram_link_tokens as links,
};
use vezha_application::mail_guard::SendKey;
use vezha_application::testing::{
    MailGuardFixture, PersonalFixture, StoredChannel, StoredCode, StoredLetter, StoredLink,
};
use vezha_domain::datetime::{self, Timestamp};

macro_rules! clock {
    () => {
        now.into_sql::<Timestamptz>()
    };
}

fn odt(at: Timestamp) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(datetime::unix_secs(at))
        .expect("an instant")
        .replace_nanosecond(datetime::subsec_nanos(at) / 1000 * 1000)
        .expect("nanoseconds")
}

fn ts(at: OffsetDateTime) -> Timestamp {
    datetime::from_unix(at.unix_timestamp(), at.nanosecond()).expect("an instant")
}

/// The fixture over one connection of its own.
pub struct RealPersonalFixture {
    conn: tokio::sync::Mutex<AsyncPgConnection>,
}

impl RealPersonalFixture {
    pub async fn connect(url: &str) -> Self {
        Self {
            conn: tokio::sync::Mutex::new(
                AsyncPgConnection::establish(url)
                    .await
                    .expect("the fixture's connection"),
            ),
        }
    }
}

#[async_trait]
impl PersonalFixture for RealPersonalFixture {
    async fn user(&self) -> Uuid {
        let id = Uuid::new_v4();
        let mut conn = self.conn.lock().await;
        diesel::insert_into(app_users::table)
            .values((
                app_users::id.eq(id),
                app_users::email.eq(format!("{id}@sraw12.test")),
                app_users::password.eq("x"),
                app_users::name.eq("sraw12"),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a user");
        id
    }

    async fn id(&self) -> Uuid {
        Uuid::new_v4()
    }

    async fn cluster_channel(&self, creator: Uuid) -> Uuid {
        let cluster = Uuid::new_v4();
        let id = Uuid::new_v4();
        let mut conn = self.conn.lock().await;
        diesel::insert_into(clusters::table)
            .values((
                clusters::id.eq(cluster),
                clusters::owner_id.eq(creator),
                clusters::name.eq("sraw12"),
                clusters::offline_threshold_seconds.eq(60),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a cluster");
        // the worst case for the personal routes: a cluster channel whose `user_id` IS the creator (what S7b-1 stored)
        diesel::insert_into(nc::table)
            .values((
                nc::id.eq(id),
                nc::user_id.eq(creator),
                nc::cluster_id.eq(cluster),
                nc::type_.eq("Email"),
                nc::config_json.eq(r#"{"email":"cluster@vezha.test"}"#),
                nc::kind.eq("webhook"),
                nc::secrets_sealed.eq("{}"),
                nc::created_by.eq(creator),
                nc::display_name.eq("the cluster's pager"),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a cluster channel");
        id
    }

    async fn channel(&self, id: Uuid) -> Option<StoredChannel> {
        let mut conn = self.conn.lock().await;
        nc::table
            .filter(nc::id.eq(id))
            .select((
                nc::verified,
                nc::verify_failures,
                nc::verify_locked_until,
                nc::display_name,
                nc::kind,
            ))
            .first::<(
                bool,
                i32,
                Option<OffsetDateTime>,
                Option<String>,
                Option<String>,
            )>(&mut *conn)
            .await
            .optional()
            .expect("read a channel")
            .map(
                |(verified, failures, locked, display_name, kind)| StoredChannel {
                    verified,
                    failures,
                    locked_until: locked.map(ts),
                    display_name,
                    cluster: kind.is_some(),
                },
            )
    }

    async fn set_verified(&self, id: Uuid, verified: bool) {
        let mut conn = self.conn.lock().await;
        diesel::update(nc::table.filter(nc::id.eq(id)))
            .set(nc::verified.eq(verified))
            .execute(&mut *conn)
            .await
            .expect("set verified");
    }

    async fn set_failures(&self, id: Uuid, failures: i32) {
        let mut conn = self.conn.lock().await;
        diesel::update(nc::table.filter(nc::id.eq(id)))
            .set(nc::verify_failures.eq(failures))
            .execute(&mut *conn)
            .await
            .expect("set failures");
    }

    async fn code(&self, channel: Uuid) -> Option<StoredCode> {
        let mut conn = self.conn.lock().await;
        otps::table
            .filter(otps::subject_id.eq(channel))
            .select((otps::otp, otps::attempts, otps::expires_at))
            .first::<(String, i32, OffsetDateTime)>(&mut *conn)
            .await
            .optional()
            .expect("read a code")
            .map(|(code, attempts, expires_at)| StoredCode {
                code,
                attempts,
                expires_at: ts(expires_at),
            })
    }

    async fn put_code(&self, channel: Uuid, code: &str, expires_at: Timestamp, attempts: i32) {
        let mut conn = self.conn.lock().await;
        diesel::insert_into(otps::table)
            .values((
                otps::otp_type.eq("email_verify"),
                otps::subject_id.eq(channel),
                otps::otp.eq(code),
                otps::expires_at.eq(odt(expires_at)),
                otps::attempts.eq(attempts),
            ))
            .on_conflict((otps::otp_type, otps::subject_id))
            .do_update()
            .set((
                otps::otp.eq(code),
                otps::expires_at.eq(odt(expires_at)),
                otps::attempts.eq(attempts),
            ))
            .execute(&mut *conn)
            .await
            .expect("put a code");
    }

    async fn links(&self) -> Vec<StoredLink> {
        let mut conn = self.conn.lock().await;
        links::table
            .select((links::user_id, links::token, links::used_at.is_not_null()))
            .load::<(Uuid, String, bool)>(&mut *conn)
            .await
            .expect("read the link tokens")
            .into_iter()
            .map(|(user, token, used)| StoredLink { user, token, used })
            .collect()
    }

    async fn put_link(&self, user: Uuid, token: &str, expires_in_secs: i64, used: bool) {
        let mut conn = self.conn.lock().await;
        diesel::insert_into(links::table)
            .values((
                links::id.eq(Uuid::new_v4()),
                links::user_id.eq(user),
                links::token.eq(token),
                links::expires_at
                    .eq(clock!() + PgInterval::from_microseconds(expires_in_secs * 1_000_000)),
                links::used_at.eq(used.then(|| OffsetDateTime::now_utc())),
            ))
            .execute(&mut *conn)
            .await
            .expect("put a link token");
    }

    async fn letters(&self) -> Vec<StoredLetter> {
        let mut conn = self.conn.lock().await;
        dead::table
            .order(dead::id.asc())
            .select((
                dead::channel_id,
                dead::incident_id,
                dead::kind,
                dead::channel_type,
                dead::attempts,
                dead::error_class,
            ))
            .load::<(Option<Uuid>, Option<Uuid>, String, String, i32, String)>(&mut *conn)
            .await
            .expect("read the dead letters")
            .into_iter()
            .map(
                |(channel, incident, kind, channel_type, attempts, error_class)| StoredLetter {
                    channel,
                    incident,
                    kind,
                    channel_type,
                    attempts,
                    error_class,
                },
            )
            .collect()
    }

    async fn seed_letters(&self, count: usize) {
        let mut conn = self.conn.lock().await;
        for _ in 0..count {
            diesel::insert_into(dead::table)
                .values((
                    dead::kind.eq("seed"),
                    dead::channel_type.eq("Email"),
                    dead::attempts.eq(1),
                    dead::error_class.eq("timeout"),
                ))
                .execute(&mut *conn)
                .await
                .expect("seed a dead letter");
        }
    }

    async fn db_now(&self) -> Timestamp {
        // (a whole second: the contract compares instants exactly)
        datetime::from_unix(OffsetDateTime::now_utc().unix_timestamp(), 0).expect("an instant")
    }
}

/// The mail-guard fixture over the real tables.
pub struct RealMailFixture {
    conn: tokio::sync::Mutex<AsyncPgConnection>,
}

impl RealMailFixture {
    pub async fn connect(url: &str) -> Self {
        Self {
            conn: tokio::sync::Mutex::new(
                AsyncPgConnection::establish(url)
                    .await
                    .expect("the fixture's connection"),
            ),
        }
    }
}

#[async_trait]
impl MailGuardFixture for RealMailFixture {
    async fn user(&self) -> Uuid {
        let id = Uuid::new_v4();
        let mut conn = self.conn.lock().await;
        diesel::insert_into(app_users::table)
            .values((
                app_users::id.eq(id),
                app_users::email.eq(format!("{id}@sraw12.test")),
                app_users::password.eq("x"),
                app_users::name.eq("sraw12"),
            ))
            .execute(&mut *conn)
            .await
            .expect("insert a user");
        id
    }

    async fn day_total(&self, day_start: Timestamp) -> Option<i64> {
        let mut conn = self.conn.lock().await;
        daily::table
            .filter(daily::day_start.eq(odt(day_start)))
            .select(daily::sent)
            .first::<i64>(&mut *conn)
            .await
            .optional()
            .expect("read a day")
    }

    async fn put_day(&self, day_start: Timestamp, sent: i64) {
        let mut conn = self.conn.lock().await;
        diesel::insert_into(daily::table)
            .values((daily::day_start.eq(odt(day_start)), daily::sent.eq(sent)))
            .on_conflict(daily::day_start)
            .do_update()
            .set(daily::sent.eq(sent))
            .execute(&mut *conn)
            .await
            .expect("put a day");
    }

    async fn sends(&self, key: &SendKey) -> Option<(Vec<Timestamp>, Timestamp)> {
        let mut conn = self.conn.lock().await;
        let row = match key {
            SendKey::Address(hash) => address_log::table
                .filter(address_log::address_hash.eq(hash))
                .select((address_log::sent_at, address_log::last_sent_at))
                .first::<(Vec<OffsetDateTime>, OffsetDateTime)>(&mut *conn)
                .await
                .optional(),
            SendKey::User(user) => user_log::table
                .filter(user_log::user_id.eq(user))
                .select((user_log::sent_at, user_log::last_sent_at))
                .first::<(Vec<OffsetDateTime>, OffsetDateTime)>(&mut *conn)
                .await
                .optional(),
        }
        .expect("read a send log");
        row.map(|(sent, last)| (sent.into_iter().map(ts).collect(), ts(last)))
    }

    async fn put_sends(&self, key: &SendKey, sent_at: Vec<Timestamp>, last_sent_at: Timestamp) {
        let sent: Vec<OffsetDateTime> = sent_at.into_iter().map(odt).collect();
        let last = odt(last_sent_at);
        let mut conn = self.conn.lock().await;
        match key {
            SendKey::Address(hash) => {
                diesel::insert_into(address_log::table)
                    .values((
                        address_log::address_hash.eq(hash),
                        address_log::sent_at.eq(&sent),
                        address_log::last_sent_at.eq(last),
                    ))
                    .on_conflict(address_log::address_hash)
                    .do_update()
                    .set((
                        address_log::sent_at.eq(&sent),
                        address_log::last_sent_at.eq(last),
                    ))
                    .execute(&mut *conn)
                    .await
            }
            SendKey::User(user) => {
                diesel::insert_into(user_log::table)
                    .values((
                        user_log::user_id.eq(user),
                        user_log::sent_at.eq(&sent),
                        user_log::last_sent_at.eq(last),
                    ))
                    .on_conflict(user_log::user_id)
                    .do_update()
                    .set((user_log::sent_at.eq(&sent), user_log::last_sent_at.eq(last)))
                    .execute(&mut *conn)
                    .await
            }
        }
        .expect("put a send log");
    }
}

/// A pool on a port nobody listens on (built lazily, never dialled until a call): every call of a store over it fails as `Unavailable`.
pub fn dead_pool() -> vezha_adapter_postgres::PgPool {
    let mut config =
        vezha_adapter_postgres::PgConfig::new("postgres://postgres@127.0.0.1:1/postgres", 1)
            .expect("a connection string");
    config.connect_timeout = std::time::Duration::from_millis(300);
    config.acquire_timeout = std::time::Duration::from_millis(300);
    vezha_adapter_postgres::PgPool::build(&config).expect("a lazy pool")
}
